"""What-If Security Simulation Engine for DB-TRACE.

Allows interactive modification of cloud and database security controls
and evaluates real-time risk delta, eliminated attack paths, and operational breakage.
"""

from __future__ import annotations

import copy
from typing import Any

from pydantic import BaseModel

from dbtrace.graph.builder import graph_to_cytoscape_elements
from dbtrace.labeling.iam_eval import get_principal_statements, has_privesc_capability
from dbtrace.labeling.oracle import db_role_can_read_table, enumerate_and_label_paths
from dbtrace.logs.generator import AccessLogEvent
from dbtrace.schema import CloudEnvironment, SensitivityLevel


class WhatIfToggles(BaseModel):
    port_5432_open: bool = True
    iam_admin_access: bool = True
    db_role_inheritance: bool = True
    rds_public: bool = True
    imdsv2_required: bool = False


class WhatIfSimulationResult(BaseModel):
    baseline_risk_score: float
    simulated_risk_score: float
    risk_delta: float
    paths_before: int
    paths_after: int
    paths_eliminated: int
    elimination_rate: float
    legit_total: int
    legit_broken: int
    false_breakage_rate: float
    status: str
    impact_narrative: str
    applied_changes: list[str]
    active_exploitable_path_ids: list[str]
    highlighted_node_ids: list[str]
    graph_elements: dict[str, Any]


def detect_baseline_toggles(env: CloudEnvironment) -> WhatIfToggles:
    """Inspect the active environment's real state to initialize What-If switches accurately."""
    policy_map = {p.id: p for p in env.policies}
    port_5432_open = any(
        r.from_port <= 5432 <= r.to_port
        for sg in env.security_groups
        for r in sg.ingress_rules
    )
    iam_admin_access = any(
        has_privesc_capability(prin, policy_map)
        or any(
            stmt.effect == "Allow"
            and any(a in ("*", "iam:*", "rds-db:connect") for a in stmt.actions)
            for stmt in get_principal_statements(prin, policy_map)
        )
        for prin in env.principals
        if not prin.is_external_entry
    )
    db_role_inheritance = any(
        bool(r.member_of_ids) or (r.is_superuser and not r.is_rds_superuser)
        for r in env.db_roles
    ) or any(
        bool(t.grants)
        for t in env.db_tables
        if t.sensitivity in (SensitivityLevel.HIGH, SensitivityLevel.PII)
    )
    rds_public = any(r.publicly_accessible for r in env.rds_instances) or any(
        r.from_port <= 5432 <= r.to_port and r.cidr == "0.0.0.0/0"
        for sg in env.security_groups
        for r in sg.ingress_rules
    )
    imdsv2_required = (
        all(c.imdsv2_required and not c.has_app_vuln and not c.leaked_db_role_id for c in env.computes)
        if env.computes
        else True
    )
    return WhatIfToggles(
        port_5432_open=port_5432_open,
        iam_admin_access=iam_admin_access,
        db_role_inheritance=db_role_inheritance,
        rds_public=rds_public,
        imdsv2_required=imdsv2_required,
    )


def simulate_what_if(
    env: CloudEnvironment,
    toggles: WhatIfToggles,
    logs: list[AccessLogEvent] | None = None,
) -> WhatIfSimulationResult:
    """Simulate the effect of virtual security policy changes on the cloud environment."""
    baseline_paths = enumerate_and_label_paths(env)
    baseline_exploitable = [p for p in baseline_paths if p.label_exploitable == 1]
    baseline_cnt = len(baseline_exploitable)
    baseline_score = 100.0 if baseline_cnt > 0 else 10.0

    # Clone environment to mutate in-memory
    sim_env = copy.deepcopy(env)
    changes_made: list[str] = []

    # 1. Port 5432 ingress restriction
    if not toggles.port_5432_open:
        for sg in sim_env.security_groups:
            sg.ingress_rules = [r for r in sg.ingress_rules if not (r.from_port <= 5432 <= r.to_port)]
        changes_made.append("Blocked all ingress rules targeting TCP port 5432 across all Security Groups / NSGs.")

    # 2. IAM Admin / Privesc / Wildcard DB Connect revocation
    if not toggles.iam_admin_access:
        stripped_acts = {
            "*",
            "iam:*",
            "rds:*",
            "rds-db:connect",
            "iam:PassRole",
            "iam:CreatePolicyVersion",
            "iam:SetDefaultPolicyVersion",
            "iam:AttachRolePolicy",
            "iam:AttachUserPolicy",
            "iam:PutRolePolicy",
            "iam:UpdateAssumeRolePolicy",
            "sts:AssumeRole",
            "rds:ModifyDBSnapshotAttribute",
        }
        for pol in sim_env.policies:
            for stmt in pol.statements:
                if stmt.effect == "Allow":
                    stmt.actions = [a for a in stmt.actions if a not in stripped_acts]
        for prin in sim_env.principals:
            for stmt in prin.inline_statements:
                if stmt.effect == "Allow":
                    stmt.actions = [a for a in stmt.actions if a not in stripped_acts]
        changes_made.append("Revoked IAM wildcard actions (*), privilege escalation primitives, and broad rds-db:connect.")

    # 3. Database role inheritance & excess PII grants
    if not toggles.db_role_inheritance:
        admin_ids = {r.id for r in sim_env.db_roles if r.is_rds_superuser}
        for role in sim_env.db_roles:
            role.member_of_ids = []
            role.inherit = False
            if not role.is_rds_superuser:
                role.is_superuser = False
        for tbl in sim_env.db_tables:
            if tbl.sensitivity in (SensitivityLevel.HIGH, SensitivityLevel.PII):
                tbl.grants = {rid: privs for rid, privs in tbl.grants.items() if rid in admin_ids}
        changes_made.append("Enforced NOINHERIT, removed non-admin SUPERUSER flags, and revoked excess PII table grants.")

    # 4. RDS Public Accessibility & 0.0.0.0/0 CIDR exposure
    if not toggles.rds_public:
        for rds in sim_env.rds_instances:
            rds.publicly_accessible = False
        for sg in sim_env.security_groups:
            sg.ingress_rules = [
                r for r in sg.ingress_rules if not (r.from_port <= 5432 <= r.to_port and r.cidr == "0.0.0.0/0")
            ]
        changes_made.append("Disabled DB public accessibility and removed 0.0.0.0/0 internet CIDR ingress on port 5432.")

    # 5. Compute IMDSv2 Enforcement & App Hardening (EC2, Lambda, K8s, Azure VM, GCP GCE)
    if toggles.imdsv2_required:
        for c in sim_env.computes:
            c.imdsv2_required = True
            c.has_app_vuln = False
            c.leaked_db_role_id = None
        changes_made.append("Enforced IMDSv2 tokens and neutralized SSRF/RCE/leaked-secret pivots on all compute nodes.")

    # Re-evaluate all paths through the deterministic oracle
    sim_paths = enumerate_and_label_paths(sim_env)
    sim_exploitable = [p for p in sim_paths if p.label_exploitable == 1]
    sim_cnt = len(sim_exploitable)
    paths_eliminated = max(0, baseline_cnt - sim_cnt)
    elim_rate = (paths_eliminated / max(1, baseline_cnt)) * 100.0 if baseline_cnt > 0 else 0.0

    if baseline_cnt == 0:
        sim_score = 10.0
    else:
        sim_score = round((sim_cnt / baseline_cnt) * 100.0, 1)

    risk_delta = round(sim_score - baseline_score, 1)

    # Collect unique graph node IDs belonging to any remaining exploitable path
    hl_nodes: list[str] = []
    seen_hl: set[str] = set()
    for p in sim_exploitable:
        for nid in (
            p.entry_principal_id,
            p.compute_id,
            p.source_sg_id,
            p.rds_sg_id,
            p.rds_id,
            p.db_role_id,
            p.db_table_id,
        ):
            if nid and nid not in seen_hl:
                seen_hl.add(nid)
                hl_nodes.append(nid)

    # Historical log-replay breakage estimation
    legit_total = 0
    legit_broken = 0
    if logs:
        legit_logs = [e for e in logs if e.is_legitimate]
        legit_total = len(legit_logs)
        role_map = {r.id: r for r in sim_env.db_roles}
        sg_map = {sg.id: sg for sg in sim_env.security_groups}
        rds_map = {r.id: r for r in sim_env.rds_instances}
        for log in legit_logs:
            if log.source == "pgaudit" and log.table_id and log.db_role_id:
                tbl = next((t for t in sim_env.db_tables if t.id == log.table_id), None)
                role = role_map.get(log.db_role_id)
                rds = rds_map.get(log.rds_id or "")
                net_ok = True
                if rds and log.source_sg_id:
                    net_ok = any(
                        r.from_port <= rds.port <= r.to_port
                        and (r.source_sg_id == log.source_sg_id or r.cidr == "0.0.0.0/0")
                        for sg_id in rds.security_group_ids
                        if sg_id in sg_map
                        for r in sg_map[sg_id].ingress_rules
                    )
                if not net_ok or (role and tbl and not db_role_can_read_table(role, tbl, role_map)):
                    legit_broken += 1

    false_breakage_rate = round((legit_broken / max(1, legit_total)) * 100.0, 2)

    if baseline_cnt == 0:
        status = "Already Hardened"
        impact_narrative = "No exploitable paths existed at baseline; simulated controls preserve hardened posture."
    elif sim_cnt == 0 and legit_broken == 0:
        status = "Verified Safe-to-Apply"
        impact_narrative = (
            f"All {baseline_cnt} exploitable attack path(s) eliminated (100% reduction) with "
            f"0/{legit_total} legitimate production queries broken."
        )
    elif sim_cnt == 0 and legit_broken > 0:
        status = "Warning: Potential Breakage"
        impact_narrative = (
            f"All {baseline_cnt} attack path(s) eliminated, but {legit_broken}/{legit_total} legitimate business "
            f"transaction(s) would be blocked. Prefer scoping Security Groups or IMDSv2 instead of blanket revokes."
        )
    elif sim_cnt < baseline_cnt:
        status = "Partial Mitigation"
        impact_narrative = (
            f"Eliminated {paths_eliminated} of {baseline_cnt} attack path(s) ({elim_rate:.0f}% reduction). "
            f"{sim_cnt} path(s) remain active via secondary vectors."
        )
    else:
        status = "No Significant Risk Reduction"
        impact_narrative = (
            f"Active changes did not break the primary bottleneck across the {baseline_cnt} remaining attack path(s). "
            "Try restricting Port 5432, enforcing IMDSv2, or disabling Role Inheritance."
        )

    graph_elements = graph_to_cytoscape_elements(sim_env)

    return WhatIfSimulationResult(
        baseline_risk_score=baseline_score,
        simulated_risk_score=sim_score,
        risk_delta=risk_delta,
        paths_before=baseline_cnt,
        paths_after=sim_cnt,
        paths_eliminated=paths_eliminated,
        elimination_rate=round(elim_rate, 1),
        legit_total=legit_total,
        legit_broken=legit_broken,
        false_breakage_rate=false_breakage_rate,
        status=status,
        impact_narrative=impact_narrative,
        applied_changes=changes_made,
        active_exploitable_path_ids=[p.path_id for p in sim_exploitable],
        highlighted_node_ids=hl_nodes,
        graph_elements=graph_elements,
    )
