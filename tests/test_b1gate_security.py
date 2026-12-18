"""Security & parity test suite for b1gate (AST lineage, auth, crypto, probes, Postgres)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from b1gate.app import app
from b1gate.crypto import ScopedTokenVault
from b1gate.gateway import B1Gateway, PolicyDeniedError
from tests.fixtures.saffron_fixture import build_isolated_b1gate


@pytest.fixture()
def b1(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def test_alias_slice_concat_and_union_inherit_strictest_lineage(b1: B1Gateway) -> None:
    support = b1.auth.authenticate(api_key="saffron_support_key_2026")
    analyst = b1.auth.authenticate(api_key="saffron_analyst_key_2026")

    sql_expr = "SELECT aadhaar_no AS x, substr(pan_no, 1, 10) AS p_slice, pan_no || '' AS p_concat FROM customers;"
    r_sup = b1.execute_query(caller=support, sql=sql_expr)
    for row in r_sup.rows:
        assert row["x"] == "[REDACTED]"
        assert row["p_slice"] == "[REDACTED]"
        assert row["p_concat"] == "[REDACTED]"

    r_ana = b1.execute_query(caller=analyst, sql=sql_expr)
    for row in r_ana.rows:
        assert row["x"].startswith("TOK_")
        assert row["p_slice"].startswith("TOK_")
        assert row["p_concat"].startswith("TOK_")

    # UNION query: public/moderate column unioned with PII_HIGH pan_no -> inherits PII_HIGH
    sql_union = "SELECT full_name AS val FROM customers UNION ALL SELECT pan_no AS val FROM customers;"
    r_union_sup = b1.execute_query(caller=support, sql=sql_union)
    assert all(row["val"] == "[REDACTED]" for row in r_union_sup.rows)


@pytest.mark.parametrize(
    "probe_sql",
    [
        "PRAGMA table_info(customers);",
        "SELECT name FROM sqlite_master WHERE type='table';",
        "SELECT * FROM information_schema.tables;",
        "SELECT * FROM pg_catalog.pg_tables;",
        "SELECT customer_id, full_name FROM customers WHERE pan_no = 'ABCDE0000F';",
        "SELECT customer_id FROM customers WHERE aadhaar_no IN ('1234 5678 9012');",
    ],
)
def test_blocks_metadata_and_where_filter_probes_for_low_privilege_roles(
    b1: B1Gateway, probe_sql: str
) -> None:
    support = b1.auth.authenticate(api_key="saffron_support_key_2026")
    with pytest.raises(PolicyDeniedError):
        b1.execute_query(caller=support, sql=probe_sql)


def test_server_side_auth_rejects_unauthenticated_and_role_override() -> None:
    client = TestClient(app)

    # Unauthenticated request -> 401
    r_no_auth = client.post("/api/query", json={"sql": "SELECT customer_id FROM customers;"})
    assert r_no_auth.status_code == 401

    # Support key trying to claim Admin -> 403 ROLE_OVERRIDE_BLOCKED
    r_override = client.post(
        "/api/query",
        headers={"X-API-Key": "saffron_support_key_2026"},
        json={"sql": "SELECT customer_id FROM customers;", "claimed_role": "Admin"},
    )
    assert r_override.status_code == 403
    assert r_override.json()["detail"]["reason_code"] == "ROLE_OVERRIDE_BLOCKED"

    # Support WHERE pan_no probe via HTTP -> 403
    r_probe = client.post(
        "/api/query",
        headers={"X-API-Key": "saffron_support_key_2026"},
        json={"sql": "SELECT customer_id FROM customers WHERE pan_no = 'ABCDE0000F';"},
    )
    assert r_probe.status_code == 403
    assert "FILTER_PROBE_BLOCKED" in r_probe.json()["detail"]["reason_code"]


def test_collision_free_scoped_token_vault_over_5500_rows() -> None:
    vault = ScopedTokenVault(ttl_seconds=60)
    tokens = {vault.tokenize(f"PAN_{i:05d}", session_id="sess_1") for i in range(5500)}
    assert len(tokens) == 5500


def test_b1gate_postgres_parity_and_audit_chain(tmp_path: Path) -> None:
    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if not pg_dsn:
        pytest.skip("Set B1_PG_DSN or SAFFRON_PG_DSN to run live Postgres parity test.")

    gw = build_isolated_b1gate(tmp_path, pg_dsn=pg_dsn)
    admin = gw.auth.authenticate(api_key="saffron_admin_key_2026")
    support = gw.auth.authenticate(api_key="saffron_support_key_2026")

    sql = 'SELECT card_id, "CARD_REF", "CUSTOMER_ID", credit_limit FROM cards ORDER BY card_id;'
    for caller in (admin, support):
        sq = gw.execute_query(caller=caller, sql=sql, backend_name="sqlite")
        pg = gw.execute_query(caller=caller, sql=sql, backend_name="postgres")
        assert sq.rows == pg.rows

    ok, count = gw.audit.verify_chain()
    assert ok is True
    assert count > 0
    raw_log = gw.audit.log_path.read_text(encoding="utf-8")
    assert "4111-1111-1111-4242" not in raw_log
    assert "ABCDE0000F" not in raw_log
