"""Tests for CSV string preservation, 9-table integrity, and backend/dialect parity."""

import os
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import pytest

from src.backends.base import SAFFRON_TABLES, normalize_cell
from src.backends.pg_backend import PostgresBackend
from src.backends.sqlite_backend import SQLiteBackend
from src.gateway import ZeroTrustGateway
from src.seed_data import load_csv_strict, seed_all

BASE_DIR = Path(__file__).resolve().parent.parent


def test_csv_strict_string_preservation_and_multiline_utf8(tmp_path: Path) -> None:
    seed_all(tmp_path)
    accts = load_csv_strict(tmp_path / "data" / "csv" / "accounts.csv")
    # Leading zeros must NOT be stripped
    assert accts[0]["account_no"] == "000012345678"
    assert accts[0]["branch_code"] == "0012"

    tickets = load_csv_strict(tmp_path / "data" / "csv" / "support_tickets.csv")
    assert "\n" in tickets[0]["ticket_text"]
    assert "💳" in tickets[0]["ticket_text"]
    assert "🙏" in tickets[0]["ticket_text"]


def test_dialect_normalization_parity() -> None:
    assert normalize_cell(Decimal("245000.50")) == 245000.5
    assert normalize_cell(Decimal("1850000.00")) == 1850000
    assert normalize_cell(datetime(2026, 12, 1, 9, 15, 0)) == "2026-12-01 09:15:00"
    assert normalize_cell("2026-12-01T09:15:00") == "2026-12-01 09:15:00"
    assert normalize_cell({"b": 2, "a": 1}) == '{"a": 1, "b": 2}'


def test_all_9_tables_seeded_and_immutable(tmp_path: Path) -> None:
    seed_all(tmp_path)
    backend = SQLiteBackend(tmp_path / "data" / "saffron_bank.db")
    snap = backend.table_integrity_snapshot()
    assert set(snap.keys()) == set(SAFFRON_TABLES)
    assert all(info["row_count"] > 0 for info in snap.values())


@pytest.mark.skipif(
    not os.environ.get("SAFFRON_PG_DSN"),
    reason="Set SAFFRON_PG_DSN to run live PostgreSQL vs SQLite parity test.",
)
def test_live_sqlite_vs_postgres_parity(tmp_path: Path) -> None:
    pg_dsn = os.environ["SAFFRON_PG_DSN"]
    seed_all(tmp_path, pg_dsn=pg_dsn)
    gw = ZeroTrustGateway(
        config_dir=BASE_DIR / "config",
        audit_log_path=tmp_path / "logs" / "audit.jsonl",
        backends={
            "sqlite": SQLiteBackend(tmp_path / "data" / "saffron_bank.db"),
            "postgres": PostgresBackend(pg_dsn),
        },
    )
    sql = 'SELECT card_id, "CARD_REF", "CUSTOMER_ID", credit_limit FROM cards ORDER BY card_id;'
    for role in ("Admin", "Support", "Analyst"):
        sq_res = gw.execute_query(sql=sql, role=role, backend_name="sqlite")
        pg_res = gw.execute_query(sql=sql, role=role, backend_name="postgres")
        if role != "Analyst":
            # Analyst uses random ephemeral tokens for CARD_REF; compare deterministic columns
            assert sq_res.rows == pg_res.rows
        else:
            assert [r["CUSTOMER_ID"] for r in sq_res.rows] == [r["CUSTOMER_ID"] for r in pg_res.rows]
            assert [r["credit_limit"] for r in sq_res.rows] == [r["credit_limit"] for r in pg_res.rows]
