"""Tests for AI Security Copilot, What-If Simulator, and Executive Report Generator."""

from fastapi.testclient import TestClient

from dbtrace.api.app import app
from dbtrace.generator.scenarios import build_scenario
from dbtrace.labeling.oracle import enumerate_and_label_paths
from dbtrace.llm.copilot import answer_copilot_query
from dbtrace.remediation.whatif import WhatIfToggles, simulate_what_if
from dbtrace.reports.generator import generate_executive_report

client = TestClient(app)


def test_copilot_grounded_response():
    env = build_scenario("demo_test_copilot", "capital_one_ssrf", seed=101)
    paths = [p.model_dump() for p in enumerate_and_label_paths(env)]
    explanations = {
        paths[0]["path_id"]: {
            "top_features": [
                {"feature": "sg_open_to_world_5432", "label": "Security Group allows 0.0.0.0/0 on port 5432", "shap_value": 0.42},
                {"feature": "compute_imdsv2_required", "label": "EC2 enforces IMDSv2 session tokens", "shap_value": -0.15},
            ]
        }
    }
    remediations = [
        {
            "fix_id": "fix_sg_01",
            "title": "Restrict Public RDS Security Group",
            "description": "Revoke 0.0.0.0/0 ingress",
            "patch_snippet": "resource \"aws_security_group\" ...",
            "paths_eliminated": 1,
            "legit_broken": 0,
            "legit_total": 50,
            "status": "Verified Safe-to-Apply",
        }
    ]

    res = answer_copilot_query("Why is my database at critical risk?", env, paths, explanations, remediations)
    assert "CRITICAL RISK" in res.answer or "Critical Risk" in res.answer
    assert len(res.evidence) > 0
    assert len(res.suggested_followups) > 0
    assert res.confidence_label != ""


def test_what_if_simulation_engine():
    env = build_scenario("demo_test_whatif", "capital_one_ssrf", seed=102)
    toggles = WhatIfToggles(
        port_5432_open=False,  # Close port 5432
        iam_admin_access=True,
        db_role_inheritance=True,
        rds_public=True,
        imdsv2_required=False,
    )
    result = simulate_what_if(env, toggles)
    assert result.paths_eliminated >= 1
    assert result.simulated_risk_score < result.baseline_risk_score
    assert result.risk_delta < 0
    assert "eliminated" in result.impact_narrative.lower()


def test_executive_report_generator():
    env = build_scenario("demo_test_report", "capital_one_ssrf", seed=103)
    paths = [p.model_dump() for p in enumerate_and_label_paths(env)]
    rep = generate_executive_report(env, paths, {}, [])
    assert rep.environment_id == "demo_test_report"
    assert rep.risk_level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    assert len(rep.compliance_findings) > 0
    assert "CIS AWS Benchmark" in rep.compliance_findings[0].framework or "NIST" in rep.compliance_findings[0].framework


def test_api_copilot_and_whatif_endpoints():
    r_chat = client.post("/api/copilot/chat", json={"env_id": "demo_capital_one", "message": "Why is my database at risk?"})
    assert r_chat.status_code == 200
    d_chat = r_chat.json()
    assert "answer" in d_chat
    assert len(d_chat["evidence"]) > 0

    r_base = client.get("/api/what-if/baseline/demo_capital_one")
    assert r_base.status_code == 200
    base_tog = r_base.json()
    assert "port_5432_open" in base_tog

    # Test toggling individual controls on and back off
    r_whatif_imdsv2 = client.post("/api/what-if/simulate", json={
        "env_id": "demo_capital_one",
        "toggles": {**base_tog, "imdsv2_required": True},
    })
    assert r_whatif_imdsv2.status_code == 200
    assert r_whatif_imdsv2.json()["paths_eliminated"] >= 1

    r_whatif = client.post("/api/what-if/simulate", json={
        "env_id": "demo_capital_one",
        "toggles": {
            "port_5432_open": False,
            "iam_admin_access": False,
            "db_role_inheritance": False,
            "rds_public": False,
            "imdsv2_required": True,
        }
    })
    assert r_whatif.status_code == 200
    d_whatif = r_whatif.json()
    assert d_whatif["paths_eliminated"] >= 1
    assert "highlighted_node_ids" in d_whatif

    r_rep = client.get("/api/reports/assessment/demo_capital_one")
    assert r_rep.status_code == 200
    d_rep = r_rep.json()
    assert d_rep["risk_level"] == "CRITICAL"
    assert len(d_rep["compliance_findings"]) >= 5
    assert "resource_inventory" in d_rep

    r_pdf = client.get("/api/reports/assessment/demo_capital_one/pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")

    # Copilot named-resource forensic query + clean environment check
    r_named = client.post("/api/copilot/chat", json={"env_id": "demo_capital_one", "message": "Tell me about waf-ec2-role"})
    assert r_named.status_code == 200
    assert "waf-ec2-role" in r_named.json()["answer"]

    clean_env = build_scenario("demo_clean_test", "benign_least_privilege", seed=77)
    clean_paths = [p.model_dump() for p in enumerate_and_label_paths(clean_env)]
    clean_ans = answer_copilot_query("Why is my database at risk?", clean_env, clean_paths, {}, [])
    assert "0 exploitable" in clean_ans.answer


def test_azure_and_gcp_collector_edge_cases(monkeypatch):
    from dbtrace.collectors.azure_pg import _parse_azure_port_ranges, collect_azure_environment
    from dbtrace.collectors.gcp_pg import collect_gcp_environment

    # Ensure complex Azure NSG port strings never crash parser
    assert _parse_azure_port_ranges({"destinationPortRange": ""}) == [(0, 65535)]
    assert _parse_azure_port_ranges({"destinationPortRanges": ["5432", "8000-8080", "invalid"]}) == [
        (5432, 5432),
        (8000, 8080),
    ]

    def fake_arm_get(url: str, token: str):
        if "networkSecurityGroups" in url:
            return {
                "value": [
                    {
                        "id": "/subs/1/nsgs/pg-nsg",
                        "name": "pg-nsg",
                        "properties": {
                            "securityRules": [
                                {
                                    "properties": {
                                        "direction": "Inbound",
                                        "access": "Allow",
                                        "destinationPortRanges": ["5432"],
                                        "sourceAddressPrefix": "*",
                                        "protocol": "Tcp",
                                    }
                                }
                            ]
                        },
                    }
                ]
            }
        if "flexibleServers" in url:
            return {
                "value": [
                    {
                        "id": "/subs/1/pg/prod-flex",
                        "name": "prod-flex",
                        "properties": {"network": {"publicNetworkAccess": "Enabled"}, "authConfig": {}},
                    }
                ]
            }
        return {"value": []}

    monkeypatch.setattr("dbtrace.collectors.azure_pg._arm_get", fake_arm_get)
    az_env, az_meta = collect_azure_environment("11111111-2222-3333-4444-555555555555", access_token="fake")
    assert az_meta["provider"] == "azure"
    assert any(p.is_external_entry for p in az_env.principals)
    assert len(enumerate_and_label_paths(az_env)) >= 1

    def fake_gcp_req(url: str, token: str, method: str = "GET", body=None):
        if "firewalls" in url:
            return {
                "items": [
                    {
                        "id": "fw1",
                        "name": "allow-pg",
                        "direction": "INGRESS",
                        "disabled": False,
                        "sourceRanges": ["0.0.0.0/0"],
                        "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}],
                    }
                ]
            }
        if "sqladmin" in url:
            return {
                "items": [
                    {
                        "name": "prod-sql",
                        "settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]}},
                    }
                ]
            }
        if "getIamPolicy" in url:
            return {"bindings": [{"role": "roles/owner", "members": ["serviceAccount:app@proj.iam.gserviceaccount.com"]}]}
        return {"items": {}}

    monkeypatch.setattr("dbtrace.collectors.gcp_pg._gcp_req", fake_gcp_req)
    gcp_env, gcp_meta = collect_gcp_environment("my-test-project", access_token="fake")
    assert gcp_meta["provider"] == "gcp"
    assert any(p.is_external_entry for p in gcp_env.principals)
    assert len(enumerate_and_label_paths(gcp_env)) >= 1
