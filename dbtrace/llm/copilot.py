"""AI Security Operations Copilot for DB-TRACE.

Provides deep, zero-hallucination forensic answers grounded strictly in the active
CloudEnvironment inventory (AWS / Azure / GCP / Neon / Synthetic), scored attack paths,
TreeSHAP attributions, compliance posture, and verified remediation simulations.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from pydantic import BaseModel

from dbtrace.config import settings
from dbtrace.labeling.iam_eval import get_principal_statements, has_privesc_capability
from dbtrace.schema import CloudEnvironment, SensitivityLevel


class CopilotEvidenceItem(BaseModel):
    category: str  # "Network" | "IAM" | "Database" | "Compute" | "Crown Jewel" | "Posture"
    finding: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
    resource_id: str


class CopilotResponse(BaseModel):
    answer: str
    key_findings: list[str]
    evidence: list[CopilotEvidenceItem]
    citations: list[str]
    suggested_action: str
    suggested_followups: list[str]
    confidence_label: str
    action_button: dict[str, str] | None = None


def _polish_with_optional_llm(query: str, grounded_draft: str) -> str:
    """Optionally polish grounded draft when a local/external LLM provider is configured."""
    if settings.llm_provider == "none" or not settings.llm_base_url:
        return grounded_draft
    prompt = (
        "You are DB-TRACE AI Security Copilot. Rewrite the verified forensic report below into crisp, "
        "executive-ready markdown. Preserve EVERY resource name, number, risk score, and status verbatim. "
        "Do NOT invent any resource, account, or role names.\n\n"
        f"User question: {query}\n\nVerified forensic facts:\n{grounded_draft}"
    )
    try:
        req = urllib.request.Request(
            f"{settings.llm_base_url.rstrip('/')}/chat/completions",
            data=json.dumps({
                "model": settings.llm_model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.1,
            }).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                **({"Authorization": f"Bearer {settings.llm_api_key}"} if settings.llm_api_key else {}),
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            text = body["choices"][0]["message"]["content"].strip()
            return text or grounded_draft
    except Exception:
        return grounded_draft


def _collect_live_evidence(
    env: CloudEnvironment,
    policy_map: dict[str, Any],
) -> tuple[list[CopilotEvidenceItem], dict[str, Any]]:
    """Inspect every layer of the active CloudEnvironment and collect exact evidence."""
    evidence: list[CopilotEvidenceItem] = []

    open_sgs = [
        sg for sg in env.security_groups
        if any(r.from_port <= 5432 <= r.to_port and r.cidr == "0.0.0.0/0" for r in sg.ingress_rules)
    ]
    all_5432_sgs = [
        sg for sg in env.security_groups
        if any(r.from_port <= 5432 <= r.to_port for r in sg.ingress_rules)
    ]
    public_rds = [r for r in env.rds_instances if r.publicly_accessible]
    vuln_computes = [c for c in env.computes if c.has_app_vuln or not c.imdsv2_required or c.leaked_db_role_id]
    overpriv_principals = [
        prin for prin in env.principals
        if not prin.is_external_entry
        and (
            has_privesc_capability(prin, policy_map)
            or any(
                stmt.effect == "Allow" and any(a in ("*", "iam:*", "rds:*") for a in stmt.actions)
                for stmt in get_principal_statements(prin, policy_map)
            )
        )
    ]
    super_roles = [r for r in env.db_roles if r.is_superuser or r.is_rds_superuser]
    pii_tables = [t for t in env.db_tables if t.sensitivity in (SensitivityLevel.HIGH, SensitivityLevel.PII)]

    for sg in open_sgs[:3]:
        evidence.append(CopilotEvidenceItem(
            category="Network",
            finding=f"Security Group/Firewall '{sg.name}' allows 0.0.0.0/0 ingress on PostgreSQL port 5432.",
            severity="CRITICAL",
            resource_id=sg.id,
        ))
    for rds in public_rds[:3]:
        evidence.append(CopilotEvidenceItem(
            category="Database",
            finding=f"Managed database '{rds.name}' has public network accessibility enabled.",
            severity="HIGH",
            resource_id=rds.id,
        ))
    for comp in vuln_computes[:3]:
        reasons = []
        if not comp.imdsv2_required:
            reasons.append("IMDSv1 metadata enabled")
        if comp.has_app_vuln:
            reasons.append("internet-facing SSRF/RCE flag")
        if comp.leaked_db_role_id:
            reasons.append("leaked DB credentials on host")
        evidence.append(CopilotEvidenceItem(
            category="Compute",
            finding=f"Workload '{comp.name}' ({comp.kind.upper()}): {', '.join(reasons)}.",
            severity="CRITICAL" if not comp.imdsv2_required else "HIGH",
            resource_id=comp.id,
        ))
    for prin in overpriv_principals[:3]:
        evidence.append(CopilotEvidenceItem(
            category="IAM",
            finding=f"Principal '{prin.name}' ({prin.kind}) holds wildcard (*) or privilege-escalation permissions.",
            severity="CRITICAL" if has_privesc_capability(prin, policy_map) else "HIGH",
            resource_id=prin.id,
        ))
    for role in super_roles[:2]:
        evidence.append(CopilotEvidenceItem(
            category="Database",
            finding=f"Database role '{role.name}' holds {'rds_superuser' if role.is_rds_superuser else 'SUPERUSER'} privileges.",
            severity="HIGH",
            resource_id=role.id,
        ))
    for tbl in pii_tables[:3]:
        evidence.append(CopilotEvidenceItem(
            category="Crown Jewel",
            finding=f"Sensitive {tbl.sensitivity.value.upper()} table '{tbl.schema_name}.{tbl.table_name}' contains protected data.",
            severity="HIGH",
            resource_id=tbl.id,
        ))

    if not evidence:
        evidence.append(CopilotEvidenceItem(
            category="Posture",
            finding=f"Scanned {len(env.principals)} principals, {len(env.security_groups)} SGs, and {len(env.rds_instances)} DBs — no critical misconfigurations detected.",
            severity="INFO",
            resource_id=env.env_id,
        ))

    ctx = {
        "open_sgs": open_sgs,
        "all_5432_sgs": all_5432_sgs,
        "public_rds": public_rds,
        "vuln_computes": vuln_computes,
        "overpriv_principals": overpriv_principals,
        "super_roles": super_roles,
        "pii_tables": pii_tables,
    }
    return evidence, ctx


def _find_named_resource_response(
    q_lower: str,
    env: CloudEnvironment,
    scored_paths: list[dict[str, Any]],
    policy_map: dict[str, Any],
    evidence: list[CopilotEvidenceItem],
) -> CopilotResponse | None:
    """If the user asks about a specific resource by name in the active scan, explain that exact resource."""
    # Check principals
    for prin in env.principals:
        if len(prin.name) > 2 and prin.name.lower() in q_lower:
            stmts = get_principal_statements(prin, policy_map)
            actions = sorted({a for s in stmts if s.effect == "Allow" for a in s.actions})
            related_paths = [p for p in scored_paths if prin.id in (p.get("entry_principal_id"), p.get("target_role_id"))]
            exp_cnt = sum(1 for p in related_paths if p.get("label_exploitable") == 1)
            return CopilotResponse(
                answer=(
                    f"### Forensic Profile: Principal `{prin.name}` (`{env.provider.upper()}`)\n\n"
                    f"- **ARN / Identifier**: `{prin.arn}`\n"
                    f"- **Type**: `{prin.kind}` | **MFA Enabled**: `{prin.has_mfa}` | **PrivEsc Capable**: `{has_privesc_capability(prin, policy_map)}`\n"
                    f"- **Permitted Actions**: `{', '.join(actions[:10]) if actions else 'No explicit Allow statements'}`\n"
                    f"- **Attack Paths Involving This Principal**: **{len(related_paths)} total** (**{exp_cnt} exploitable**)"
                ),
                key_findings=[
                    f"Principal: {prin.name} ({prin.kind})",
                    f"MFA: {'Enabled' if prin.has_mfa else 'Disabled'}",
                    f"Exploitable paths linked: {exp_cnt}",
                ],
                evidence=evidence[:5],
                citations=[p["path_id"] for p in related_paths[:3]],
                suggested_action="Scope attached IAM policies to least privilege and remove wildcard actions.",
                suggested_followups=[
                    "Show me the most dangerous attack path.",
                    "How can I fix this vulnerability?",
                    "Audit my connected cloud scan inventory.",
                ],
                confidence_label=f"Grounded in {env.env_id} live IAM graph",
                action_button={"label": "Inspect in Attack Graph", "target_tab": "explorer", "path_id": ""},
            )

    # Check RDS / Databases
    for rds in env.rds_instances:
        if len(rds.name) > 2 and rds.name.lower() in q_lower:
            related = [p for p in scored_paths if p.get("rds_id") == rds.id]
            exp_cnt = sum(1 for p in related if p.get("label_exploitable") == 1)
            return CopilotResponse(
                answer=(
                    f"### Forensic Profile: Database `{rds.name}` (`{env.provider.upper()}`)\n\n"
                    f"- **Publicly Accessible**: `{rds.publicly_accessible}` | **Encrypted**: `{rds.encrypted}` | **IAM Auth**: `{rds.iam_auth_enabled}`\n"
                    f"- **Port**: `{rds.port}` | **Attached Security Groups**: `{', '.join(rds.security_group_ids) or 'None'}`\n"
                    f"- **Paths Targeting This DB**: **{len(related)} evaluated** (**{exp_cnt} exploitable**)"
                ),
                key_findings=[
                    f"Public access: {'ENABLED' if rds.publicly_accessible else 'Private VPC'}",
                    f"Encryption at rest: {'Enabled' if rds.encrypted else 'Disabled'}",
                    f"Exploitable paths: {exp_cnt}",
                ],
                evidence=evidence[:5],
                citations=[p["path_id"] for p in related[:3]],
                suggested_action="Disable public accessibility and restrict port 5432 security group ingress.",
                suggested_followups=[
                    "Why is my database at critical risk?",
                    "How can I fix this vulnerability?",
                ],
                confidence_label=f"Grounded in {env.env_id} database inventory",
                action_button={"label": "Open What-If Digital Twin", "target_tab": "whatif", "path_id": ""},
            )

    # Check Security Groups / Firewalls
    for sg in env.security_groups:
        if len(sg.name) > 2 and sg.name.lower() in q_lower:
            rules_desc = [
                f"TCP {r.from_port}-{r.to_port} from `{r.cidr or r.source_sg_id}`"
                for r in sg.ingress_rules[:8]
            ]
            return CopilotResponse(
                answer=(
                    f"### Forensic Profile: Firewall / SG `{sg.name}`\n\n"
                    f"- **Resource ID**: `{sg.id}` | **VPC/VNet**: `{sg.vpc_id}`\n"
                    f"- **Ingress Rules**: {('; '.join(rules_desc) if rules_desc else 'No inbound allow rules detected')}"
                ),
                key_findings=[f"SG: {sg.name}", f"Ingress rules count: {len(sg.ingress_rules)}"],
                evidence=evidence[:5],
                citations=[],
                suggested_action="Restrict port 5432 rules strictly to internal application security groups.",
                suggested_followups=["Which security groups or ports are open?", "How can I fix this vulnerability?"],
                confidence_label=f"Grounded in {env.env_id} network inventory",
                action_button={"label": "Test Port Block in What-If", "target_tab": "whatif", "path_id": ""},
            )
    return None


def answer_copilot_query(
    query: str,
    env: CloudEnvironment,
    scored_paths: list[dict[str, Any]],
    explanations: dict[str, Any],
    remediations: list[dict[str, Any]],
) -> CopilotResponse:
    """Answer security questions with strict grounding in the active environment's live scan data."""
    q_lower = query.lower()
    provider_name = env.provider.upper()
    policy_map = {p.id: p for p in env.policies}
    exploitable_paths = [p for p in scored_paths if p.get("label_exploitable") == 1]
    top_path = exploitable_paths[0] if exploitable_paths else (scored_paths[0] if scored_paths else None)
    top_exp = explanations.get(top_path["path_id"], {}).get("top_features", []) if top_path else []
    top_shap_names = [str(f.get("label") or f.get("feature")) for f in top_exp[:3]] or ["No positive risk drivers"]

    evidence, ctx = _collect_live_evidence(env, policy_map)

    # 0. Specific resource name match
    named_res = _find_named_resource_response(q_lower, env, scored_paths, policy_map, evidence)
    if named_res is not None:
        named_res.answer = _polish_with_optional_llm(query, named_res.answer)
        return named_res

    safe_recs = [r for r in remediations if r.get("status") == "Verified Safe-to-Apply"]
    unsafe_recs = [r for r in remediations if "Unsafe" in str(r.get("status", ""))]
    best_rec = safe_recs[0] if safe_recs else (remediations[0] if remediations else None)

    # 1. Scan Summary / Inventory ("what did you find", "audit my connected", "summarize", "inventory")
    if any(k in q_lower for k in ["inventory", "audit my", "summary", "summarize", "what did you find", "connected", "scanned", "tell me about"]):
        p_names = ", ".join(p.name for p in env.principals[:6]) or "None"
        c_names = ", ".join(c.name for c in env.computes[:5]) or "None discovered"
        sg_names = ", ".join(sg.name for sg in env.security_groups[:5]) or "None"
        db_names = ", ".join(r.name for r in env.rds_instances[:4]) or "None"
        tbl_names = ", ".join(f"{t.schema_name}.{t.table_name}" for t in env.db_tables[:5]) or "None"
        answer = (
            f"### Live Scan Inventory for `{env.env_id}` ({provider_name})\n\n"
            f"- **Scan Type**: `{env.scenario_type}`\n"
            f"- **IAM Principals ({len(env.principals)})**: `{p_names}`\n"
            f"- **Compute Workloads ({len(env.computes)})**: `{c_names}`\n"
            f"- **Security Groups / Firewalls ({len(env.security_groups)})**: `{sg_names}`\n"
            f"- **Database Instances ({len(env.rds_instances)})**: `{db_names}`\n"
            f"- **Database Tables ({len(env.db_tables)})**: `{tbl_names}`\n\n"
            f"**AI Risk Verdict**: Evaluated **{len(scored_paths)}** candidate attack paths and flagged "
            f"**{len(exploitable_paths)} exploitable kill-chain(s)**."
        )
        key_findings = [
            f"Cloud Provider: {provider_name} ({env.env_id})",
            f"Assets: {len(env.principals)} principals, {len(env.security_groups)} SGs, {len(env.rds_instances)} DBs",
            f"Exploitable paths: {len(exploitable_paths)} / {len(scored_paths)}",
        ]
        suggested_action = (
            f"Apply '{best_rec.get('title')}' to neutralize active exposure."
            if exploitable_paths and best_rec
            else "Download the PDF Audit Report to archive this scan."
        )
        suggested_followups = [
            "Why is my database at critical risk?",
            "Which IAM role has excessive privileges?",
            "Which security groups or ports are open?",
        ]
        action_button = {"label": "Open Audit PDF Report", "target_tab": "reports", "path_id": ""}

    # 2. Risk Diagnosis ("why", "critical", "risk", "safe", "secure")
    elif any(k in q_lower for k in ["why", "critical", "risk", "reason", "safe", "secure", "status"]):
        if exploitable_paths and top_path:
            peak_pct = round(float(top_path.get("risk_score", 1.0)) * 100, 1)
            chain_notes = []
            if ctx["open_sgs"]:
                chain_notes.append(f"1. **Public Port 5432 Ingress**: Firewall `{ctx['open_sgs'][0].name}` accepts `0.0.0.0/0` traffic on port 5432.")
            if ctx["vuln_computes"]:
                chain_notes.append(f"2. **Compute Pivot Risk**: Workload `{ctx['vuln_computes'][0].name}` permits credential/app pivoting (`IMDSv2={ctx['vuln_computes'][0].imdsv2_required}`).")
            if ctx["overpriv_principals"]:
                chain_notes.append(f"3. **Excessive IAM Authority**: Principal `{ctx['overpriv_principals'][0].name}` carries wildcard or privilege-escalation permissions.")
            chain_notes.append(
                f"4. **Sensitive Data Reachable**: Role `{top_path.get('db_role_name', top_path.get('db_role_id'))}` can read sensitive table `{top_path.get('db_table_name', top_path.get('db_table_id'))}`."
            )
            answer = (
                f"### Critical Risk Diagnosis for `{env.env_id}` ({provider_name})\n\n"
                f"Your environment is at **CRITICAL RISK** (Peak AI Score: **{peak_pct}%**) because "
                f"**{len(exploitable_paths)} end-to-end attack path(s)** successfully bridge cloud identity, network, and database controls:\n\n"
                + "\n".join(chain_notes)
                + f"\n\n**Top TreeSHAP Risk Driver**: `{top_shap_names[0]}`."
            )
            suggested_action = (
                f"Deploy '{best_rec.get('title')}' (Verified {best_rec.get('legit_broken', 0)}/{best_rec.get('legit_total', 0)} broken calls)."
                if best_rec
                else "Restrict Security Group port 5432 ingress and scope IAM permissions."
            )
        else:
            answer = (
                f"### Low Risk Assessment for `{env.env_id}` ({provider_name})\n\n"
                f"Your environment currently has **0 exploitable attack paths** out of **{len(scored_paths)}** evaluated paths.\n\n"
                f"Existing guardrails (private database subnets, blocked port 5432 ingress, explicit IAM Deny policies, or restricted table grants) prevent an attacker from reaching sensitive tables."
            )
            suggested_action = "Export the Audit Report for compliance evidence and keep monitoring for drift."
        key_findings = [
            f"Exploitable paths: {len(exploitable_paths)} / {len(scored_paths)}",
            f"Open 0.0.0.0/0 port 5432 SGs: {len(ctx['open_sgs'])}",
            f"Top SHAP factor: {top_shap_names[0]}",
        ]
        suggested_followups = [
            "Show me the most dangerous attack path.",
            "How can I fix this vulnerability?",
            "What will happen if I revoke database permissions?",
        ]
        action_button = {"label": "Inspect Top Attack Path", "target_tab": "explorer", "path_id": top_path["path_id"] if top_path else ""}

    # 3. Most Dangerous Attack Path / Attacker Story
    elif any(k in q_lower for k in ["dangerous", "most", "path", "vector", "kill", "how can an attacker", "story"]):
        if top_path:
            steps_md = "\n".join(
                f"- **{s['stage']}** (`{s.get('mitre', '')}`) — `{s['resource']}`: {s['detail']}"
                for s in (top_path.get("attack_steps") or [])
            )
            concl = top_path.get("conclusion", {})
            story_line = concl.get("story") or f"Traverses `{top_path.get('entry_name')}` -> `{top_path.get('db_role_name')}` -> `{top_path.get('db_table_name')}`."
            answer = (
                f"### Highest-Risk Path: `{top_path['path_id']}` ({provider_name})\n\n"
                f"**Calibrated AI Risk**: **{round(float(top_path.get('risk_score', 0.0)) * 100, 1)}%** | "
                f"**Status**: `{'EXPLOITABLE' if top_path.get('label_exploitable') == 1 else 'BLOCKED (' + top_path.get('failure_reason', '') + ')'}`\n\n"
                f"**Attacker Conclusion**: {story_line}\n\n"
                f"**Step-by-Step Kill Chain:**\n{steps_md}"
            )
            key_findings = [
                f"Path: {top_path['path_id']}",
                f"Entry: {top_path.get('entry_name', top_path.get('entry_principal_id'))}",
                f"Target: {top_path.get('db_table_name', top_path.get('db_table_id'))}",
            ]
        else:
            answer = f"### No Candidate Attack Paths Found\n\nEnvironment `{env.env_id}` currently contains no enumerated database access paths."
            key_findings = [f"Environment {env.env_id} has 0 enumerated paths"]
        suggested_action = "Open the Attack Path Graph to run the interactive 6-step attack simulator."
        suggested_followups = [
            "How can I fix this vulnerability?",
            "Why did the AI score this path high?",
            "Compare security before and after remediation.",
        ]
        action_button = {"label": "Simulate Attack Step-by-Step", "target_tab": "explorer", "path_id": top_path["path_id"] if top_path else ""}

    # 4. IAM & Excessive Privileges
    elif any(k in q_lower for k in ["iam", "principal", "excessive", "admin", "entra", "service account"]):
        privs = ctx["overpriv_principals"]
        if privs:
            details = []
            for prin in privs[:5]:
                acts = sorted({a for s in get_principal_statements(prin, policy_map) if s.effect == "Allow" for a in s.actions})
                details.append(f"- **`{prin.name}`** (`{prin.kind}`, MFA=`{prin.has_mfa}`): allows `{', '.join(acts[:6])}`")
            answer = (
                f"### IAM & Identity Risk Analysis for `{env.env_id}` ({provider_name})\n\n"
                f"Detected **{len(privs)}** over-privileged principal(s) out of **{len(env.principals)}** scanned identities:\n\n"
                + "\n".join(details)
            )
        else:
            all_names = ", ".join(p.name for p in env.principals[:6]) or "None"
            answer = (
                f"### IAM & Identity Risk Analysis for `{env.env_id}` ({provider_name})\n\n"
                f"None of the **{len(env.principals)}** scanned principals (`{all_names}`) hold wildcard `*` or known privilege-escalation actions."
            )
        key_findings = [
            f"Over-privileged principals: {len(privs)} / {len(env.principals)}",
            f"Principals without MFA: {sum(1 for p in env.principals if not p.is_external_entry and not p.has_mfa)}",
        ]
        suggested_action = "Apply IAM least-privilege boundaries and remove wildcard actions."
        suggested_followups = [
            "Which security groups or ports are open?",
            "How can I fix this vulnerability?",
            "Audit my connected cloud scan inventory.",
        ]
        action_button = {"label": "Test IAM Least Privilege in Twin", "target_tab": "whatif", "path_id": ""}

    # 5. Network & Port Exposure
    elif any(k in q_lower for k in ["network", "port", "5432", "security group", "nsg", "firewall", "public"]):
        if ctx["all_5432_sgs"] or ctx["public_rds"]:
            sg_lines = [
                f"- **`{sg.name}`**: " + ", ".join(
                    f"Port {r.from_port}-{r.to_port} from `{r.cidr or r.source_sg_id}`"
                    for r in sg.ingress_rules
                    if r.from_port <= 5432 <= r.to_port
                )
                for sg in ctx["all_5432_sgs"][:5]
            ]
            answer = (
                f"### Network & Firewall Exposure for `{env.env_id}` ({provider_name})\n\n"
                f"- **Security Groups allowing port 5432**: **{len(ctx['all_5432_sgs'])}** (**{len(ctx['open_sgs'])} open to `0.0.0.0/0`**)\n"
                f"- **Publicly Accessible Databases**: `{', '.join(r.name for r in ctx['public_rds']) or 'None'}`\n\n"
                + "\n".join(sg_lines)
            )
        else:
            answer = f"### Network Exposure Check (`{env.env_id}`)\n\nNo Security Groups or Firewalls permit inbound traffic on PostgreSQL port `5432`."
        key_findings = [
            f"0.0.0.0/0 Port 5432 SGs: {len(ctx['open_sgs'])}",
            f"Public DB endpoints: {len(ctx['public_rds'])}",
        ]
        suggested_action = "Restrict port 5432 ingress to private VPC subnets or internal application security groups."
        suggested_followups = ["How can I fix this vulnerability?", "Show me the most dangerous attack path."]
        action_button = {"label": "Block Port 5432 in Digital Twin", "target_tab": "whatif", "path_id": ""}

    # 6. Permission Revocation / Breakage Simulation
    elif any(k in q_lower for k in ["revoke", "break", "happen", "disrupt", "production", "safe to apply"]):
        lines = []
        for r in remediations[:4]:
            lines.append(
                f"- **`{r.get('title')}`**: Eliminates **{r.get('paths_eliminated', 0)}** path(s) | "
                f"30-Day Replay Broken: **{r.get('legit_broken', 0)}/{r.get('legit_total', 0)}** → `{r.get('status')}`"
            )
        answer = (
            f"### Operational Breakage Simulation (30-Day CloudTrail & `pgaudit` Replay)\n\n"
            f"Before applying any fix on `{env.env_id}`, DB-TRACE replayed 30 days of historical traffic across every candidate patch:\n\n"
            + ("\n".join(lines) if lines else "- No candidate patches generated for this environment.")
            + (
                f"\n\n**Warning Detected**: `{unsafe_recs[0].get('title')}` breaks legitimate application queries (`{unsafe_recs[0].get('legit_broken')}/{unsafe_recs[0].get('legit_total')}`). Use **{best_rec.get('title') if best_rec else 'network/IMDSv2 hardening'}** instead."
                if unsafe_recs
                else "\n\n**All top recommended patches break 0 legitimate production queries.**"
            )
        )
        key_findings = [
            f"Safe fixes available: {len(safe_recs)}",
            f"Unsafe (production-breaking) fixes flagged: {len(unsafe_recs)}",
        ]
        suggested_action = "Choose only 'Verified Safe-to-Apply' fixes from the Remediation tab."
        suggested_followups = ["How can I fix this vulnerability?", "Compare security before and after remediation."]
        action_button = {"label": "Open Remediation Center", "target_tab": "remediation", "path_id": ""}

    # 7. Exact Remediation Plan
    elif any(k in q_lower for k in ["fix", "remediat", "solution", "patch", "terraform", "sql"]):
        if best_rec:
            answer = (
                f"### Verified Remediation Plan for `{env.env_id}` ({provider_name})\n\n"
                f"**Recommended Fix**: `{best_rec.get('title')}`\n"
                f"- **Attack Paths Eliminated**: **{best_rec.get('paths_eliminated', 0)}** (`{best_rec.get('paths_before', 0)}` → `{best_rec.get('paths_after', 0)}`)\n"
                f"- **Production Breakage**: **{best_rec.get('legit_broken', 0)}/{best_rec.get('legit_total', 0)}** legitimate queries broken (`{best_rec.get('status')}`)\n\n"
                f"```hcl\n{best_rec.get('patch_snippet', '')}\n```"
            )
        else:
            answer = f"### Remediation Status\n\nNo urgent patches required for `{env.env_id}`."
        key_findings = [
            f"Recommended Fix: {best_rec.get('title') if best_rec else 'None'}",
            f"Status: {best_rec.get('status') if best_rec else 'Clean'}",
        ]
        suggested_action = "Copy the verified Terraform/SQL patch or apply live on Neon Cloud."
        suggested_followups = ["Compare security before and after remediation.", "What will happen if I revoke database permissions?"]
        action_button = {"label": "Open Verified Remediation", "target_tab": "remediation", "path_id": ""}

    # 8. Before vs After Posture Comparison
    elif any(k in q_lower for k in ["compare", "before", "after", "posture", "delta"]):
        before_exp = len(exploitable_paths)
        after_exp = best_rec.get("paths_after", 0) if best_rec else before_exp
        before_score = f"{round(float(top_path.get('risk_score', 0.0)) * 100, 1)}%" if (before_exp > 0 and top_path) else "10.0%"
        after_score = "0.0%" if after_exp == 0 else f"{round((after_exp / max(1, before_exp)) * 100, 1)}%"
        broken_str = f"{best_rec.get('legit_broken', 0)}/{best_rec.get('legit_total', 0)}" if best_rec else "0/0"
        answer = (
            f"### Security Posture Comparison (`{env.env_id}` — {provider_name})\n\n"
            f"- **Exploitable Attack Paths**: `{before_exp}` (Before) → **`{after_exp}`** (After `{best_rec.get('title') if best_rec else 'Patch'}`)\n"
            f"- **Peak AI Risk Score**: `{before_score}` → **`{after_score}`**\n"
            f"- **Legitimate Business Calls Broken**: **`{broken_str}`**\n"
            f"- **Verification Verdict**: `{best_rec.get('status') if best_rec else 'Already Hardened'}`"
        )
        key_findings = [
            f"Paths reduced: {before_exp} -> {after_exp}",
            f"Risk score: {before_score} -> {after_score}",
            f"Operational breakage: {broken_str}",
        ]
        suggested_action = "Test custom combinations interactively in the What-If Digital Twin."
        suggested_followups = ["Why is my database at critical risk?", "How can I fix this vulnerability?"]
        action_button = {"label": "Open What-If Digital Twin", "target_tab": "whatif", "path_id": ""}

    # 9. SHAP / AI Explainability / Compliance
    elif any(k in q_lower for k in ["shap", "score", "model", "gnn", "compliance", "cis", "nist", "iso"]):
        shap_lines = [
            f"- **`{f.get('label', f.get('feature'))}`** (val=`{f.get('value')}`): SHAP log-odds = `{float(f.get('shap_value', 0)):+.4f}`"
            for f in top_exp[:5]
        ]
        answer = (
            f"### AI Explainability (TreeSHAP + GNN) for `{env.env_id}`\n\n"
            f"For path `{top_path['path_id'] if top_path else 'N/A'}`, the PyG GNN + XGBoost model attributes risk to:\n\n"
            + ("\n".join(shap_lines) if shap_lines else "- No significant risk contributors detected.")
        )
        key_findings = [f"Top SHAP contributor: {top_shap_names[0]}"]
        suggested_action = "View full SHAP Waterfall and 6-model benchmark comparison in the Explainability tab."
        suggested_followups = ["Why is my database at critical risk?", "Audit my connected cloud scan inventory."]
        action_button = {"label": "Open Explainability Lab", "target_tab": "explainability", "path_id": ""}

    # 10. General fallback — still 100% live scan grounded
    else:
        answer = (
            f"### Live Forensic Overview for `{env.env_id}` ({provider_name})\n\n"
            f"In response to *\"{query}\"*, here is the real-time state of your scanned environment:\n\n"
            f"- **Discovered Inventory**: `{len(env.principals)}` principals, `{len(env.computes)}` compute workloads, `{len(env.security_groups)}` security groups, `{len(env.rds_instances)}` DBs, `{len(env.db_tables)}` tables.\n"
            f"- **Exploitable Paths**: **{len(exploitable_paths)}** active out of **{len(scored_paths)}** evaluated.\n"
            f"- **Top SHAP Driver**: `{top_shap_names[0]}`.\n"
            f"- **Best Verified Fix**: `{best_rec.get('title') if best_rec else 'None needed'}` (`{best_rec.get('status') if best_rec else 'Clean'}`)."
        )
        key_findings = [
            f"Environment: {env.env_id} ({provider_name})",
            f"Exploitable paths: {len(exploitable_paths)} / {len(scored_paths)}",
        ]
        suggested_action = "Select a follow-up question below to drill into IAM, Network, Attack Paths, or Fixes."
        suggested_followups = [
            "Audit my connected cloud scan inventory.",
            "Why is my database at critical risk?",
            "Show me the most dangerous attack path.",
            "How can I fix this vulnerability?",
        ]
        action_button = {"label": "Explore Attack Paths", "target_tab": "explorer", "path_id": ""}

    final_answer = _polish_with_optional_llm(query, answer)
    return CopilotResponse(
        answer=final_answer,
        key_findings=key_findings,
        evidence=evidence[:6],
        citations=[top_path["path_id"]] if top_path else [],
        suggested_action=suggested_action,
        suggested_followups=suggested_followups,
        confidence_label=f"Grounded in {env.env_id} ({provider_name}) Live Scan & SHAP",
        action_button=action_button,
    )
