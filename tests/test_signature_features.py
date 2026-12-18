"""Tests for the 6 Signature Features endpoints in b1gate.app."""

from __future__ import annotations

from fastapi.testclient import TestClient

from b1gate.app import app

client = TestClient(app)


def _tokens() -> dict[str, str]:
    r = client.get("/api/demo/sessions")
    assert r.status_code == 200
    return r.json()


def test_journey_endpoint_passes_and_blocks() -> None:
    toks = _tokens()
    ok_resp = client.post(
        "/api/journey",
        headers={"Authorization": f"Bearer {toks['Support']}"},
        json={"sql": "SELECT ticket_id, customer_id, ticket_text FROM support_tickets LIMIT 2;", "backend": "sqlite"},
    )
    assert ok_resp.status_code == 200
    data = ok_resp.json()
    assert data["blocked"] is False
    assert len(data["stages"]) == 6
    assert data["stages"][0]["status"] == "PASSED"

    blk_resp = client.post(
        "/api/journey",
        headers={"Authorization": f"Bearer {toks['Analyst']}"},
        json={"sql": "SELECT customer_id FROM kyc_records WHERE pan_no = 'ABCDE0000F';", "backend": "sqlite"},
    )
    assert blk_resp.status_code == 200
    assert blk_resp.json()["blocked"] is True


def test_lineage_endpoint_returns_inherited_tags() -> None:
    resp = client.post(
        "/api/lineage",
        json={"sql": "SELECT aadhaar_no AS x, substr(pan_no, 1, 8) AS p FROM kyc_records LIMIT 2;", "backend": "sqlite"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["lineage"]) == 2
    for node in body["lineage"]:
        assert node["inherited_tag"] == "PII_HIGH"
        assert set(node["role_policies"].keys()) == {"Admin", "Support", "Analyst", "Auditor"}


def test_threat_simulation_arena_scenarios() -> None:
    toks = _tokens()
    for scenario in ("alias_bypass", "metadata_probe", "where_inference", "role_escalation", "dml_mutation"):
        resp = client.post(
            "/api/threats/simulate",
            headers={"Authorization": f"Bearer {toks['Analyst']}"},
            json={"scenario_id": scenario, "backend": "sqlite"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("blocked") is True or body.get("mitigated") is True


def test_integrity_tamper_demo_is_non_destructive() -> None:
    toks = _tokens()
    before = client.get("/api/integrity?backend=sqlite").json()["snapshot"]
    tamper = client.post(
        "/api/integrity/tamper-demo?backend=sqlite&table=customers",
        headers={"Authorization": f"Bearer {toks['Admin']}"},
    )
    assert tamper.status_code == 200
    t_body = tamper.json()
    assert t_body["status"] == "INTEGRITY VIOLATION DETECTED"
    assert t_body["non_destructive"] is True
    after = client.get("/api/integrity?backend=sqlite").json()["snapshot"]
    assert before == after


def test_security_intelligence_endpoint() -> None:
    resp = client.get("/api/ai/intelligence?backend=sqlite")
    assert resp.status_code == 200
    body = resp.json()
    assert "audit_chain_valid" in body
    assert "vault_stats" in body
    assert body["integrity_status"] == "INTEGRITY VERIFIED"
