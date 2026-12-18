"""Tests for burst guard, purpose-drift, anti-inference, and zero-PII audit chain."""

import json
import shutil
from pathlib import Path

import pytest

from src.backends.sqlite_backend import SQLiteBackend
from src.gateway import ZeroTrustGateway
from src.seed_data import seed_all

BASE_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture()
def sec_gateway(tmp_path: Path) -> ZeroTrustGateway:
    cfg_dir = tmp_path / "config"
    shutil.copytree(BASE_DIR / "config", cfg_dir)
    # Lower burst threshold for fast deterministic testing
    policy_path = cfg_dir / "masking_policy.json"
    with policy_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["security"]["burst_max_rows_per_role"]["Support"] = 6
    with policy_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f)

    seed_all(tmp_path)
    return ZeroTrustGateway(
        config_dir=cfg_dir,
        audit_log_path=tmp_path / "logs" / "audit.jsonl",
        backends={"sqlite": SQLiteBackend(tmp_path / "data" / "saffron_bank.db")},
    )


def test_purpose_mismatch_downgrades_support(sec_gateway: ZeroTrustGateway) -> None:
    res = sec_gateway.execute_query(
        sql='SELECT "CARD_REF", phone FROM cards JOIN customers ON cards."CUSTOMER_ID" = customers.customer_id;',
        role="Support",
        purpose="bulk_export",
    )
    assert res.security_flags["purpose_mismatch"] is True
    assert res.rows[0]["CARD_REF"] == "[REDACTED]"
    assert res.rows[0]["phone"] == "[REDACTED]"
    assert res.column_metadata["CARD_REF"]["reason_code"] == "PURPOSE_MISMATCH"


def test_burst_guard_downgrades_support(sec_gateway: ZeroTrustGateway) -> None:
    # First query: 5 rows (<= 6) -> normal PARTIAL
    r1 = sec_gateway.execute_query(
        sql="SELECT phone FROM customers;",
        role="Support",
        actor="agent_burst",
        purpose="ticket_resolution",
    )
    assert r1.security_flags["burst_triggered"] is False
    assert r1.rows[0]["phone"].startswith("******")

    # Second query: +5 rows = 10 > 6 -> BURST_DOWNGRADE to REDACT
    r2 = sec_gateway.execute_query(
        sql="SELECT phone FROM customers;",
        role="Support",
        actor="agent_burst",
        purpose="ticket_resolution",
    )
    assert r2.security_flags["burst_triggered"] is True
    assert r2.rows[0]["phone"] == "[REDACTED]"


def test_anti_inference_on_narrow_nri_probe(sec_gateway: ZeroTrustGateway) -> None:
    res = sec_gateway.execute_query(
        sql="SELECT intl_id, ssn, us_addr, tax_form FROM international_customers WHERE intl_id = 'INTL01';",
        role="Analyst",
        purpose="risk_modeling",
    )
    assert res.security_flags["anti_inference_triggered"] is True
    assert res.rows[0]["us_addr"] == "[REDACTED]"
    assert res.rows[0]["tax_form"] == "[REDACTED]"


def test_audit_trail_tamper_evident_and_zero_raw_pii(sec_gateway: ZeroTrustGateway) -> None:
    sec_gateway.execute_query(
        sql="SELECT customer_id, pan_no, aadhaar_no, phone FROM customers;",
        role="Admin",
        actor="auditor_1",
    )
    ok, count = sec_gateway.audit_logger.verify_chain()
    assert ok is True
    assert count == 4

    raw_log = sec_gateway.audit_logger.log_path.read_text(encoding="utf-8")
    for sensitive in ["ABCDE0000F", "1234 5678 9012", "9000012345", "Aarav Sharma"]:
        assert sensitive not in raw_log
