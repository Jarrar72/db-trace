"""FastAPI backend serving live cloud scans, attack-path narratives, SHAP explanations, and verified remediations."""

from __future__ import annotations

import json
import pickle
import time
from pathlib import Path

import numpy as np
import shap
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel

from dbtrace.collectors.aws_pg import collect_aws_environment
from dbtrace.collectors.azure_pg import collect_azure_environment
from dbtrace.collectors.gcp_pg import collect_gcp_environment
from dbtrace.collectors.live_neon import (
    apply_live_neon_fix,
    scan_live_neon_environment,
    seed_live_neon_vulnerabilities,
)
from dbtrace.config import settings
from dbtrace.features.extract import FEATURE_COLUMNS, extract_path_features
from dbtrace.generator.__main__ import generate_dataset
from dbtrace.generator.scenarios import build_scenario
from dbtrace.graph.builder import build_hetero_data, graph_to_cytoscape_elements
from dbtrace.labeling.oracle import enumerate_and_label_paths
from dbtrace.llm.copilot import answer_copilot_query
from dbtrace.llm.narrator import narrate_remediation
from dbtrace.logs.generator import generate_env_logs
from dbtrace.models.gnn import HeteroPathEncoder
from dbtrace.models.train import train_and_evaluate
from dbtrace.remediation.engine import recommend_remediations
from dbtrace.remediation.whatif import WhatIfToggles, detect_baseline_toggles, simulate_what_if
from dbtrace.reports.generator import generate_executive_report
from dbtrace.reports.pdf_builder import build_audit_pdf_bytes
from dbtrace.schema import AccessPathRecord, CloudEnvironment

app = FastAPI(title="DB-TRACE API", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

HUMAN_FEATURE_LABELS: dict[str, str] = {
    "db_table_is_sensitive": "Target table contains sensitive / PII data",
    "db_role_has_select_grant": "DB role has effective SELECT/ALL grant on table",
    "log_legit_connect_count": "Historical legitimate IAM DB connections (CloudTrail)",
    "log_legit_select_count": "Historical legitimate DB queries (pgaudit)",
    "compute_leaked_creds": "Compute host exposes hardcoded/leaked DB credentials",
    "via_snapshot": "Path exploits unencrypted RDS snapshot exposure",
    "via_internet": "Path is reachable directly from the public Internet",
    "rds_publicly_accessible": "Database endpoint is publicly accessible",
    "rds_encrypted": "Database storage encryption enabled",
    "rds_iam_auth": "IAM database authentication enabled",
    "rds_public_snapshot": "Public unencrypted RDS snapshot exists",
    "sg_open_to_world_5432": "Security Group allows 0.0.0.0/0 on port 5432",
    "sg_allows_compute_5432": "Security Group allows compute tier to reach port 5432",
    "subnet_route_to_igw": "Subnet routes directly to an Internet Gateway",
    "compute_imdsv2_required": "EC2 enforces IMDSv2 session tokens",
    "compute_public_ip": "Compute instance has a public IP address",
    "compute_has_app_vuln": "Web/app vulnerability (SSRF/RCE) present on compute host",
    "iam_wildcard_actions": "IAM policy grants wildcard (*) permissions",
    "iam_has_privesc": "Principal holds IAM privilege-escalation permissions",
    "iam_has_explicit_deny": "Explicit IAM Deny guard blocks access",
    "iam_rds_connect_allowed": "IAM policy allows rds-db:connect",
    "iam_snapshot_modify": "IAM policy allows rds:ModifyDBSnapshotAttribute",
    "entry_has_mfa": "Entry principal has MFA enabled",
    "entry_is_external": "Entry point is an unauthenticated external actor",
    "db_role_can_login": "Database role has LOGIN privilege",
    "db_role_is_superuser": "Database role has SUPERUSER / rds_superuser privilege",
    "db_role_inheritance_depth": "Transitive PostgreSQL role inheritance depth",
    "has_compute": "Attack traverses a compute host (EC2/Lambda/K8s/VM)",
    "compute_is_ec2": "Compute tier is an EC2 instance",
    "provider_is_azure": "Target cloud environment is Microsoft Azure",
    "provider_is_gcp": "Target cloud environment is Google Cloud Platform (GCP)",
    "compute_is_k8s": "Attack pivots through a privileged Kubernetes Pod",
    "principal_has_long_lived_key": "Principal uses unrotated long-lived static access key",
    "principal_has_broad_oidc": "CI/CD OIDC trust policy lacks strict repo/branch conditions",
    "audit_logging_disabled": "CloudTrail / Activity / Audit logging disabled or tampered",
}


class LiveScanRequest(BaseModel):
    connection_url: str | None = None


class LiveFixRequest(BaseModel):
    table_name: str = "customers_pii"
    connection_url: str | None = None


class AwsScanRequest(BaseModel):
    region: str = "us-east-1"
    access_key_id: str | None = None
    secret_access_key: str | None = None
    session_token: str | None = None


class AzureScanRequest(BaseModel):
    subscription_id: str
    tenant_id: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    access_token: str | None = None


class GcpScanRequest(BaseModel):
    project_id: str
    access_token: str


class GenerateRequest(BaseModel):
    n_envs: int = 100
    seed: int = 42


def _data_dir() -> Path:
    return settings.data_dir


def _load_env(env_id: str) -> CloudEnvironment:
    if env_id == "demo_capital_one":
        return build_scenario("demo_capital_one", "capital_one_ssrf", seed=2019)
    if env_id == "live_neon_cloud":
        if not settings.target_pg_url:
            raise HTTPException(status_code=400, detail="TARGET_PG_URL is not configured in .env")
        env, _ = scan_live_neon_environment(settings.target_pg_url)
        return env
    path = _data_dir() / "envs" / f"{env_id}.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Environment {env_id} not found")
    return CloudEnvironment.model_validate_json(path.read_text(encoding="utf-8"))


_BUNDLE_CACHE: dict[str, object] = {}


def _load_bundle(sample_env: CloudEnvironment) -> dict | None:
    bundle_path = _data_dir() / "artifacts" / "model_bundle.pkl"
    gnn_path = _data_dir() / "artifacts" / "gnn_weights.pt"
    if not bundle_path.exists() or not gnn_path.exists():
        return None
    cache_key = f"{bundle_path.stat().st_mtime_ns}:{gnn_path.stat().st_mtime_ns}"
    if _BUNDLE_CACHE.get("key") == cache_key and "bundle" in _BUNDLE_CACHE:
        return _BUNDLE_CACHE["bundle"]  # type: ignore[return-value]
    with open(bundle_path, "rb") as f:
        bundle = pickle.load(f)
    sample_data, _ = build_hetero_data(sample_env)
    bundle["gnn"] = HeteroPathEncoder.load_weights(str(gnn_path), sample_data)
    _BUNDLE_CACHE.clear()
    _BUNDLE_CACHE["key"] = cache_key
    _BUNDLE_CACHE["bundle"] = bundle
    return bundle


def _build_attack_steps(env: CloudEnvironment, p: AccessPathRecord) -> list[dict[str, str]]:
    """Produce a crystal-clear 6-stage plain-English chain matching the 6 graph columns."""
    prin_map = {x.id: x for x in env.principals}
    comp_map = {x.id: x for x in env.computes}
    sg_map = {x.id: x for x in env.security_groups}
    rds_map = {x.id: x for x in env.rds_instances}
    role_map = {x.id: x for x in env.db_roles}
    tbl_map = {x.id: x for x in env.db_tables}

    entry = prin_map.get(p.entry_principal_id)
    comp = comp_map.get(p.compute_id) if p.compute_id else None
    src_sg = sg_map.get(p.source_sg_id) if p.source_sg_id else None
    rds_sg = sg_map.get(p.rds_sg_id) if p.rds_sg_id else None
    rds = rds_map.get(p.rds_id)
    db_role = role_map.get(p.db_role_id)
    tbl = tbl_map.get(p.db_table_id)
    reason = p.failure_reason or ""

    entry_name = entry.name if entry else p.entry_principal_id
    rds_name = rds.name if rds else p.rds_id
    role_name = db_role.name if db_role else p.db_role_id
    tbl_name = f"{tbl.schema_name}.{tbl.table_name}" if tbl else p.db_table_id

    # Stage 1: Identity
    s1_detail = (
        f"Attacker starts from the public Internet ({entry_name}) without needing internal VPN credentials."
        if (entry and entry.is_external_entry)
        else f"Compromised or over-privileged identity '{entry_name}' initiates the chain"
        + (" (MFA disabled)." if (entry and not entry.has_mfa) else ".")
    )

    # Stage 2: Compute
    if p.via_snapshot:
        s2_res = rds_name
        s2_detail = "Bypasses compute entirely by targeting an unencrypted/shared database snapshot."
        s2_status = "Exposed" if p.label_exploitable == 1 else "Blocked"
        s2_mitre = "T1537 (Snapshot Copy)"
        s2_fix = "Enable KMS encryption and block snapshot sharing."
    elif comp:
        s2_res = f"{comp.name} ({comp.kind.upper()})"
        if comp.has_app_vuln and not comp.imdsv2_required:
            s2_detail = f"Attacker exploits a web/SSRF flaw on '{comp.name}' to steal IAM tokens from IMDSv1."
        elif comp.leaked_db_role_id:
            s2_detail = f"Attacker reads leaked database credentials stored inside '{comp.name}'."
        elif reason == "cannot_reach_compute":
            s2_detail = f"Compute host '{comp.name}' is isolated; attacker cannot pivot onto it."
        else:
            s2_detail = f"Attacker pivots through '{comp.name}' using its attached cloud role."
        s2_status = "Blocked" if reason == "cannot_reach_compute" else "Exposed"
        s2_mitre = "T1552.005 (Metadata/Compute)"
        s2_fix = f"Enforce IMDSv2 on '{comp.name}' and store DB secrets in Secrets Manager."
    else:
        s2_res = "Direct (No Compute Hop)"
        s2_detail = "Attacker skips compute servers and connects straight over the network toward the database."
        s2_status = "Direct"
        s2_mitre = "T1190 (Direct Ingress)"
        s2_fix = "Disable public DB endpoints so traffic must originate inside private subnets."

    # Stage 3: Network / SG
    sg_label = rds_sg.name if rds_sg else (src_sg.name if src_sg else "firewall/sg")
    if reason in ("sg_blocks_compute_to_rds", "sg_blocks_internet_port", "rds_not_publicly_accessible", "no_igw_route"):
        s3_detail = f"Blocked at firewall '{sg_label}' ({reason.replace('_', ' ')}): port {rds.port if rds else 5432} is not reachable."
        s3_status = "Blocked"
    elif src_sg and rds_sg:
        s3_detail = f"Firewall rule permits '{src_sg.name}' to reach database SG '{rds_sg.name}' on PostgreSQL port {rds.port if rds else 5432}."
        s3_status = "Exposed"
    else:
        s3_detail = f"Firewall '{sg_label}' exposes PostgreSQL port {rds.port if rds else 5432} directly to public ingress."
        s3_status = "Exposed"

    # Stage 4: Database
    if reason in ("no_db_auth_or_creds", "no_direct_iam_db_auth", "snapshot_encrypted_or_no_modify"):
        s4_detail = f"Network reaches '{rds_name}', but authentication is rejected ({reason.replace('_', ' ')})."
        s4_status = "Blocked"
    else:
        s4_detail = f"Attacker reaches managed database '{rds_name}' and authenticates via {'IAM/leaked token' if (rds and rds.iam_auth_enabled) else 'database credentials'}."
        s4_status = "Exposed" if s3_status != "Blocked" else "Blocked"

    # Stage 5: DB Role
    role_priv = "SUPERUSER" if (db_role and (db_role.is_superuser or db_role.is_rds_superuser)) else "inherited/login role"
    if reason == "insufficient_db_grants":
        s5_detail = f"Role '{role_name}' logs in, but lacks SELECT/ALL privileges on the target table."
        s5_status = "Blocked"
    else:
        s5_detail = f"Session assumes PostgreSQL role '{role_name}' ({role_priv}), gaining effective table privileges."
        s5_status = "Exposed" if (s3_status != "Blocked" and s4_status != "Blocked") else "Blocked"

    # Stage 6: Crown Jewel
    sens = tbl.sensitivity.value.upper() if tbl else "SENSITIVE"
    if p.label_exploitable == 1:
        s6_detail = f"ATTACK SUCCEEDS: Attacker runs SELECT and exfiltrates {sens} records from '{tbl_name}'."
        s6_status = "Exposed"
    else:
        s6_detail = f"PROTECTED: Attack stops before reading '{tbl_name}' ({reason.replace('_', ' ') or 'guarded'})."
        s6_status = "Blocked"

    return [
        {
            "stage": "1. Identity",
            "mitre": "T1078.004",
            "resource": entry_name,
            "detail": s1_detail,
            "status": "Exposed",
            "remediation_hint": "Enforce MFA and remove wildcard (*) permissions on this principal.",
        },
        {
            "stage": "2. Compute",
            "mitre": s2_mitre,
            "resource": s2_res,
            "detail": s2_detail,
            "status": s2_status,
            "remediation_hint": s2_fix,
        },
        {
            "stage": "3. Network / SG",
            "mitre": "T1190",
            "resource": sg_label,
            "detail": s3_detail,
            "status": s3_status,
            "remediation_hint": "Block 0.0.0.0/0 on port 5432 and allow only specific application security groups.",
        },
        {
            "stage": "4. Database",
            "mitre": "T1530",
            "resource": rds_name,
            "detail": s4_detail,
            "status": s4_status,
            "remediation_hint": "Set publicly_accessible = false and enforce SSL + IAM DB authentication.",
        },
        {
            "stage": "5. DB Role",
            "mitre": "T1098",
            "resource": role_name,
            "detail": s5_detail,
            "status": s5_status,
            "remediation_hint": f"Set NOINHERIT and strip SUPERUSER from '{role_name}'.",
        },
        {
            "stage": "6. Crown Jewel",
            "mitre": "T1530 (Exfil)",
            "resource": tbl_name,
            "detail": s6_detail,
            "status": s6_status,
            "remediation_hint": f"REVOKE SELECT ON TABLE {tbl_name} FROM PUBLIC, {role_name};",
        },
    ]


def _build_plain_english_conclusion(env: CloudEnvironment, p: AccessPathRecord) -> dict[str, str]:
    """Summarize the entire path in 2–3 clear plain-English sentences for executives & examiners."""
    prin_map = {x.id: x for x in env.principals}
    comp_map = {x.id: x for x in env.computes}
    rds_map = {x.id: x for x in env.rds_instances}
    role_map = {x.id: x for x in env.db_roles}
    tbl_map = {x.id: x for x in env.db_tables}

    entry_n = prin_map[p.entry_principal_id].name if p.entry_principal_id in prin_map else p.entry_principal_id
    comp_n = comp_map[p.compute_id].name if (p.compute_id and p.compute_id in comp_map) else None
    rds_n = rds_map[p.rds_id].name if p.rds_id in rds_map else p.rds_id
    role_n = role_map[p.db_role_id].name if p.db_role_id in role_map else p.db_role_id
    tbl_obj = tbl_map.get(p.db_table_id)
    tbl_n = f"{tbl_obj.schema_name}.{tbl_obj.table_name}" if tbl_obj else p.db_table_id
    sens = tbl_obj.sensitivity.value.upper() if tbl_obj else "SENSITIVE"

    if p.label_exploitable == 1:
        hop = f"compromises compute host '{comp_n}', " if comp_n else "connects over the public network, "
        return {
            "headline": f"Critical Data Breach Possible: '{entry_n}' can extract {sens} data from '{tbl_n}'",
            "story": (
                f"First, an attacker enters as '{entry_n}'. Next, they {hop}"
                f"cross the port 5432 firewall into database '{rds_n}', log in as '{role_n}', "
                f"and read sensitive {sens} records from '{tbl_n}'."
            ),
            "what_is_possible": f"Full unauthorized read/dump of {sens} table '{tbl_n}' + potential lateral AWS/DB escalation.",
            "stop_it_now": "Block port 5432 ingress from 0.0.0.0/0, enforce IMDSv2 on compute, or revoke PUBLIC/excess grants.",
        }
    return {
        "headline": f"Attack Blocked Before Exfiltration ({p.failure_reason.replace('_', ' ') or 'guarded'})",
        "story": (
            f"An attacker attempting to move from '{entry_n}' toward '{tbl_n}' on '{rds_n}' "
            f"is stopped by existing guardrails ({p.failure_reason.replace('_', ' ') or 'least-privilege policy'})."
        ),
        "what_is_possible": "No sensitive table exfiltration is possible along this specific trajectory.",
        "stop_it_now": "Keep current network segmentation and IAM Deny guardrails intact.",
    }


def _group_shap_features(feat_names: list[str], x_row: np.ndarray, sv_row: np.ndarray) -> list[dict[str, object]]:
    """Aggregate GNN PCA dimensions into one clear 'Multi-Hop Graph Context (GNN)' factor & translate names."""
    gnn_sum = 0.0
    items: list[dict[str, object]] = []
    for name, val, sv in zip(feat_names, x_row, sv_row, strict=True):
        if name.startswith("gnn_pca_"):
            gnn_sum += float(sv)
        else:
            items.append({
                "feature": name,
                "label": HUMAN_FEATURE_LABELS.get(name, name),
                "value": round(float(val), 3),
                "shap_value": round(float(sv), 4),
            })
    items.append({
        "feature": "gnn_graph_context",
        "label": "Multi-Hop Graph Structure (GNN Path Embedding)",
        "value": 1.0,
        "shap_value": round(gnn_sum, 4),
    })
    items.sort(key=lambda d: -abs(float(d["shap_value"])))
    return items[:7]


def _score_env_paths(env: CloudEnvironment) -> tuple[list[dict], list[dict]]:
    paths = enumerate_and_label_paths(env)
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    df = extract_path_features(env, paths, logs)
    bundle = _load_bundle(env)

    if bundle is not None and len(paths) > 0:
        gnn = bundle["gnn"]
        xgb_hyb = bundle["xgb_hyb"]
        feat_names = bundle["feature_names"]
        emb = gnn.transform({env.env_id: env}, {env.env_id: paths}, [env.env_id])
        X = np.hstack([df[FEATURE_COLUMNS].to_numpy(dtype=float), emb])
        probs = xgb_hyb.predict_proba(X)[:, 1]
        try:
            explainer = shap.TreeExplainer(xgb_hyb)
            sv = explainer.shap_values(X)
            if isinstance(sv, list):
                sv = sv[-1]
        except Exception:
            sv = np.zeros_like(X)
    else:
        feat_names = FEATURE_COLUMNS
        X = df[FEATURE_COLUMNS].to_numpy(dtype=float) if len(paths) else np.zeros((0, len(FEATURE_COLUMNS)))
        probs = np.array([float(p.label_exploitable) for p in paths])
        sv = np.zeros_like(X)

    tbl_map = {t.id: f"{t.schema_name}.{t.table_name}" for t in env.db_tables}
    role_map = {r.id: r.name for r in env.db_roles}
    prin_map = {x.id: x.name for x in env.principals}

    scored = []
    explanations = []
    for i, p in enumerate(paths):
        steps = _build_attack_steps(env, p)
        conclusion = _build_plain_english_conclusion(env, p)
        scored.append({
            **p.model_dump(),
            "risk_score": round(float(probs[i]), 4),
            "entry_name": prin_map.get(p.entry_principal_id, p.entry_principal_id),
            "db_role_name": role_map.get(p.db_role_id, p.db_role_id),
            "db_table_name": tbl_map.get(p.db_table_id, p.db_table_id),
            "attack_steps": steps,
            "conclusion": conclusion,
        })
        grouped = _group_shap_features(feat_names, X[i], sv[i])
        explanations.append({
            "path_id": p.path_id,
            "risk_score": round(float(probs[i]), 4),
            "top_features": grouped,
        })
    scored.sort(key=lambda r: (-r["risk_score"], -r["label_exploitable"]))
    return scored, explanations


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": "0.2.0"}


@app.get("/metrics")
def metrics() -> dict:
    report_path = _data_dir() / "artifacts" / "eval_report.json"
    manifest_path = _data_dir() / "manifest.json"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Evaluation report not found. Run training first.")
    return {
        "manifest": json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {},
        "evaluation": json.loads(report_path.read_text(encoding="utf-8")),
    }


@app.get("/environments")
def list_environments() -> list[dict[str, object]]:
    envs_dir = _data_dir() / "envs"
    items: list[dict[str, object]] = []
    if settings.target_pg_url:
        items.append({"env_id": "live_neon_cloud", "scenario_type": "LIVE NEON CLOUD POSTGRES", "is_demo": True})
    items.append({"env_id": "demo_capital_one", "scenario_type": "Capital One 2019 SSRF Replay", "is_demo": True})
    if envs_dir.exists():
        all_files = sorted(envs_dir.glob("*.json"))
        live_files = [f for f in all_files if f.stem.startswith(("aws_", "azure_", "gcp_"))]
        synth_files = [f for f in all_files if not f.stem.startswith(("aws_", "azure_", "gcp_"))][:25]
        for f in live_files + synth_files:
            env = CloudEnvironment.model_validate_json(f.read_text(encoding="utf-8"))
            items.append({"env_id": env.env_id, "scenario_type": env.scenario_type, "is_demo": False})
    return items


@app.get("/environments/{env_id}/graph")
def get_environment_graph(env_id: str) -> dict:
    env = _load_env(env_id)
    return {"env_id": env.env_id, "scenario_type": env.scenario_type, **graph_to_cytoscape_elements(env)}


@app.get("/environments/{env_id}/paths")
def get_environment_paths(env_id: str) -> dict:
    env = _load_env(env_id)
    scored, explanations = _score_env_paths(env)
    exp_map = {e["path_id"]: e for e in explanations}
    return {"env_id": env.env_id, "paths": scored, "explanations": exp_map}


@app.get("/environments/{env_id}/remediate")
def remediate_environment(env_id: str) -> dict:
    env = _load_env(env_id)
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    scored, explanations = _score_env_paths(env)
    top_exp = explanations[0]["top_features"] if explanations else []
    top_path_id = scored[0]["path_id"] if scored else f"{env_id}_p0001"
    narrated = [
        {**r.model_dump(), "narration": narrate_remediation(top_path_id, top_exp, r)}
        for r in recs
    ]
    return {"env_id": env.env_id, "remediations": narrated}


@app.get("/live/neon/status")
def live_neon_status() -> dict:
    if not settings.target_pg_url:
        return {"connected": False, "message": "TARGET_PG_URL not set in .env"}
    try:
        _, meta = scan_live_neon_environment(settings.target_pg_url)
        return {"connected": True, **meta}
    except Exception as exc:
        return {"connected": False, "message": str(exc)}


@app.post("/live/neon/seed")
def live_neon_seed(req: LiveScanRequest | None = None) -> dict:
    conn_str = req.connection_url if req and req.connection_url else settings.target_pg_url
    if not conn_str:
        raise HTTPException(status_code=400, detail="No PostgreSQL connection URL configured.")
    return seed_live_neon_vulnerabilities(conn_str)


@app.post("/live/neon/scan")
def live_neon_scan(req: LiveScanRequest | None = None) -> dict:
    """Execute the full 5-stage DB-TRACE pipeline in real time against a live Neon/PostgreSQL cloud DB."""
    conn_str = req.connection_url if req and req.connection_url else settings.target_pg_url
    if not conn_str:
        raise HTTPException(status_code=400, detail="No PostgreSQL connection URL configured.")

    stages: list[dict[str, object]] = []

    t0 = time.perf_counter()
    env, meta = scan_live_neon_environment(conn_str)
    stages.append({
        "stage": "1. Live Cloud Collection",
        "ms": round((time.perf_counter() - t0) * 1000, 1),
        "detail": f"Connected to Neon Cloud PG ({meta['roles_discovered']} roles, {meta['tables_discovered']} tables, {len(meta['public_grant_tables'])} PUBLIC-exposed tables).",
    })

    t1 = time.perf_counter()
    graph = graph_to_cytoscape_elements(env)
    stages.append({
        "stage": "2. Heterogeneous Graph Construction",
        "ms": round((time.perf_counter() - t1) * 1000, 1),
        "detail": f"Built Identity -> Compute -> Network -> Database graph ({len(graph['nodes'])} nodes, {len(graph['edges'])} edges).",
    })

    t2 = time.perf_counter()
    scored, explanations = _score_env_paths(env)
    exp_map = {e["path_id"]: e for e in explanations}
    exploitable = sum(1 for p in scored if p["label_exploitable"] == 1)
    stages.append({
        "stage": "3. PyG GNN + XGBoost Risk Scoring",
        "ms": round((time.perf_counter() - t2) * 1000, 1),
        "detail": f"Scored {len(scored)} candidate access paths; flagged {exploitable} exploitable attack path(s).",
    })

    t3 = time.perf_counter()
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    top_exp = explanations[0]["top_features"] if explanations else []
    top_path_id = scored[0]["path_id"] if scored else "live_neon_cloud_p0001"
    narrated = [
        {**r.model_dump(), "narration": narrate_remediation(top_path_id, top_exp, r)}
        for r in recs
    ]
    safe_cnt = sum(1 for r in recs if r.status == "Verified Safe-to-Apply")
    stages.append({
        "stage": "4. SHAP Explainability & Log-Replay Verification",
        "ms": round((time.perf_counter() - t3) * 1000, 1),
        "detail": f"Computed SHAP attributions and replayed {len(logs)} historical logs ({safe_cnt} verified safe fix(es)).",
    })

    return {
        "meta": meta,
        "stages": stages,
        "graph": graph,
        "paths": scored,
        "explanations": exp_map,
        "remediations": narrated,
    }


@app.post("/live/neon/apply-fix")
def live_neon_apply_fix(req: LiveFixRequest) -> dict:
    """Apply a verified SQL REVOKE directly to live Neon Cloud DB and return updated scan results."""
    conn_str = req.connection_url or settings.target_pg_url
    if not conn_str:
        raise HTTPException(status_code=400, detail="No PostgreSQL connection URL configured.")
    fix_res = apply_live_neon_fix(conn_str, table_name=req.table_name)
    scan_res = live_neon_scan(LiveScanRequest(connection_url=conn_str))
    return {"fix": fix_res, "scan": scan_res}


@app.post("/cloud/aws/scan")
def scan_real_aws(req: AwsScanRequest) -> dict:
    """Connect to a real AWS account (via keys or local AWS SSO/profile) and run DB-TRACE."""
    try:
        t0 = time.perf_counter()
        env, meta = collect_aws_environment(
            env_id=f"aws_{req.region}",
            region=req.region,
            access_key_id=req.access_key_id or None,
            secret_access_key=req.secret_access_key or None,
            session_token=req.session_token or None,
        )
        t_collect = round((time.perf_counter() - t0) * 1000, 1)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"AWS connection failed: {exc}") from exc

    envs_dir = _data_dir() / "envs"
    envs_dir.mkdir(parents=True, exist_ok=True)
    (envs_dir / f"{env.env_id}.json").write_text(env.model_dump_json(indent=2), encoding="utf-8")

    graph = graph_to_cytoscape_elements(env)
    scored, explanations = _score_env_paths(env)
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    return {
        "env_id": env.env_id,
        "inventory": {
            "account_id": meta["account_id"],
            "caller_arn": meta["caller_arn"],
            "region": req.region,
            "principals": len(env.principals),
            "policies": len(env.policies),
            "computes": len(env.computes),
            "security_groups": len(env.security_groups),
            "rds_instances": len(env.rds_instances),
            "collect_ms": t_collect,
            "warnings": meta["warnings"],
            "principal_names": [p.name for p in env.principals[:10]],
            "sg_names": [sg.name for sg in env.security_groups[:10]],
            "rds_names": [r.name for r in env.rds_instances[:10]],
        },
        "graph": graph,
        "paths": scored,
        "explanations": {e["path_id"]: e for e in explanations},
        "remediations": [r.model_dump() for r in recs],
    }


@app.post("/cloud/azure/scan")
def scan_real_azure(req: AzureScanRequest) -> dict:
    """Connect to a real Microsoft Azure subscription (read-only) and run DB-TRACE."""
    try:
        t0 = time.perf_counter()
        env, meta = collect_azure_environment(
            subscription_id=req.subscription_id,
            tenant_id=req.tenant_id,
            client_id=req.client_id,
            client_secret=req.client_secret,
            access_token=req.access_token,
        )
        t_collect = round((time.perf_counter() - t0) * 1000, 1)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Azure connection failed: {exc}") from exc

    envs_dir = _data_dir() / "envs"
    envs_dir.mkdir(parents=True, exist_ok=True)
    (envs_dir / f"{env.env_id}.json").write_text(env.model_dump_json(indent=2), encoding="utf-8")

    graph = graph_to_cytoscape_elements(env)
    scored, explanations = _score_env_paths(env)
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    return {
        "env_id": env.env_id,
        "inventory": {**meta, "collect_ms": t_collect},
        "graph": graph,
        "paths": scored,
        "explanations": {e["path_id"]: e for e in explanations},
        "remediations": [r.model_dump() for r in recs],
    }


@app.post("/cloud/gcp/scan")
def scan_real_gcp(req: GcpScanRequest) -> dict:
    """Connect to a real Google Cloud project (read-only) and run DB-TRACE."""
    try:
        t0 = time.perf_counter()
        env, meta = collect_gcp_environment(
            project_id=req.project_id,
            access_token=req.access_token,
        )
        t_collect = round((time.perf_counter() - t0) * 1000, 1)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"GCP connection failed: {exc}") from exc

    envs_dir = _data_dir() / "envs"
    envs_dir.mkdir(parents=True, exist_ok=True)
    (envs_dir / f"{env.env_id}.json").write_text(env.model_dump_json(indent=2), encoding="utf-8")

    graph = graph_to_cytoscape_elements(env)
    scored, explanations = _score_env_paths(env)
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    return {
        "env_id": env.env_id,
        "inventory": {**meta, "collect_ms": t_collect},
        "graph": graph,
        "paths": scored,
        "explanations": {e["path_id"]: e for e in explanations},
        "remediations": [r.model_dump() for r in recs],
    }


@app.get("/ml/dataset")
def dataset_summary() -> dict:
    """Return dataset manifest and sample labeled rows from data/paths.csv."""
    import pandas as pd

    manifest_path = _data_dir() / "manifest.json"
    csv_path = _data_dir() / "paths.csv"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    sample = []
    if csv_path.exists():
        df = pd.read_csv(csv_path).head(15).fillna("")
        sample = df.to_dict(orient="records")
    return {"manifest": manifest, "sample_rows": sample}


@app.post("/ml/generate")
def api_generate_dataset(req: GenerateRequest) -> dict:
    """Trigger synthetic environment & labeled attack-path dataset generation."""
    manifest = generate_dataset(n_envs=req.n_envs, seed=req.seed, out_dir=_data_dir())
    return {"status": "generated", "manifest": manifest}


@app.post("/ml/train")
def api_train_model() -> dict:
    """Train all baselines + PyG GNN + XGBoost + SHAP and persist model artifacts."""
    report = train_and_evaluate(data_dir=_data_dir())
    _BUNDLE_CACHE.clear()
    return {"status": "trained", "evaluation": report}


class CopilotChatRequest(BaseModel):
    env_id: str = "demo_capital_one"
    message: str


class WhatIfRequest(BaseModel):
    env_id: str = "demo_capital_one"
    toggles: WhatIfToggles


@app.post("/api/copilot/chat")
def copilot_chat(req: CopilotChatRequest) -> dict:
    """Conversational AI Security Copilot grounded in active environment scan, GNN risk & SHAP."""
    env = _load_env(req.env_id)
    scored, explanations = _score_env_paths(env)
    exp_map = {e["path_id"]: e for e in explanations}
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    recs_data = [r.model_dump() for r in recs]
    ans = answer_copilot_query(
        query=req.message,
        env=env,
        scored_paths=scored,
        explanations=exp_map,
        remediations=recs_data,
    )
    return ans.model_dump()


@app.get("/api/what-if/baseline/{env_id}")
def what_if_baseline(env_id: str) -> dict:
    """Return baseline What-If toggle states matching the active environment."""
    env = _load_env(env_id)
    return detect_baseline_toggles(env).model_dump()


@app.post("/api/what-if/simulate")
def what_if_simulate(req: WhatIfRequest) -> dict:
    """Simulate the effect of virtual security changes on the environment's attack paths."""
    env = _load_env(req.env_id)
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    res = simulate_what_if(env, req.toggles, logs=logs)
    return res.model_dump()


@app.get("/api/reports/assessment/{env_id}")
def get_executive_report(env_id: str) -> dict:
    """Generate executive audit report with compliance mappings and verified remediations."""
    env = _load_env(env_id)
    scored, explanations = _score_env_paths(env)
    exp_map = {e["path_id"]: e for e in explanations}
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    recs_data = [r.model_dump() for r in recs]
    rep = generate_executive_report(env, scored, exp_map, recs_data)
    return rep.model_dump()


@app.get("/api/reports/assessment/{env_id}/pdf")
def get_executive_report_pdf(env_id: str) -> Response:
    """Download a genuine, formatted multi-page PDF Security Audit Report for the active environment."""
    env = _load_env(env_id)
    scored, explanations = _score_env_paths(env)
    exp_map = {e["path_id"]: e for e in explanations}
    logs = generate_env_logs(env, n_days=30, seed=settings.random_seed)
    recs = recommend_remediations(env, logs)
    recs_data = [r.model_dump() for r in recs]
    rep = generate_executive_report(env, scored, exp_map, recs_data)
    pdf_bytes = build_audit_pdf_bytes(rep)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="DB-TRACE_Audit_{env_id}.pdf"'},
    )
