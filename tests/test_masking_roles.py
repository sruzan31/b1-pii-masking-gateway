"""Tests for role-based masking, quoted UPPER-CASE identifiers, token vault, and hot-reload."""

import json
import shutil
import time
from pathlib import Path

import pytest

from src.backends.sqlite_backend import SQLiteBackend
from src.gateway import ZeroTrustGateway
from src.seed_data import seed_all
from src.token_vault import EphemeralTokenVault

BASE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture()
def isolated_gateway(tmp_path: Path) -> ZeroTrustGateway:
    cfg_dir = tmp_path / "config"
    shutil.copytree(BASE_DIR / "config", cfg_dir)
    seed_all(tmp_path)
    return ZeroTrustGateway(
        config_dir=cfg_dir,
        audit_log_path=tmp_path / "logs" / "audit.jsonl",
        backends={"sqlite": SQLiteBackend(tmp_path / "data" / "saffron_bank.db")},
    )


def test_role_differentiation_and_quoted_uppercase_columns(isolated_gateway: ZeroTrustGateway) -> None:
    sql = 'SELECT card_id, "CARD_REF", "CUSTOMER_ID", credit_limit FROM cards ORDER BY card_id;'
    comp = isolated_gateway.compare_roles(sql=sql)
    assert comp["integrity_preserved"] is True

    admin_row = comp["results"]["Admin"]["rows"][0]
    support_row = comp["results"]["Support"]["rows"][0]
    analyst_row = comp["results"]["Analyst"]["rows"][0]

    assert admin_row["CARD_REF"] == "4111-1111-1111-4242"
    assert support_row["CARD_REF"] == "4111-****-****-4242"
    assert support_row["credit_limit"] == "[REDACTED]"
    assert analyst_row["CARD_REF"].startswith("TOK_")
    assert analyst_row["CUSTOMER_ID"].startswith("PSEUDO_")
    assert analyst_row["credit_limit"] == "100K - 500K"


def test_analyst_join_key_determinism(isolated_gateway: ZeroTrustGateway) -> None:
    r1 = isolated_gateway.execute_query(
        sql="SELECT customer_id FROM customers ORDER BY customer_id;",
        role="Analyst",
    )
    r2 = isolated_gateway.execute_query(
        sql="SELECT customer_id FROM accounts ORDER BY account_no;",
        role="Analyst",
    )
    cust_hashes = {row["customer_id"] for row in r1.rows}
    acct_hashes = {row["customer_id"] for row in r2.rows}
    assert cust_hashes == acct_hashes
    assert all(h.startswith("PSEUDO_") for h in cust_hashes)


def test_ephemeral_token_vault_expiry_and_purge() -> None:
    vault = EphemeralTokenVault(ttl_seconds=1)
    tok = vault.tokenize("ABCDE0000F")
    assert tok.startswith("TOK_")
    assert vault.stats()["active_tokens"] == 1
    time.sleep(1.1)
    purged = vault.purge_expired()
    assert purged == 1
    assert vault.stats()["active_tokens"] == 0
    assert vault.stats()["total_purged"] == 1


def test_hot_reload_live_twist(isolated_gateway: ZeroTrustGateway) -> None:
    cfg_path = isolated_gateway.policy_engine.config_dir / "masking_policy.json"
    with cfg_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["roles"]["Support"]["column_overrides"]["card_ref"] = "REDACT"
    with cfg_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f)

    isolated_gateway.reload_policies()
    res = isolated_gateway.execute_query(
        sql='SELECT "CARD_REF" FROM cards LIMIT 1;',
        role="Support",
    )
    assert res.rows[0]["CARD_REF"] == "[REDACTED]"
