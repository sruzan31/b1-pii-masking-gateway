"""Reproducible CLI entrypoint for Saffron Bank (BFSI-01) Zero-Trust Gateway."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from src.backends.pg_backend import PostgresBackend
from src.backends.sqlite_backend import SQLiteBackend
from src.gateway import ZeroTrustGateway
from src.seed_data import seed_all

BASE_DIR = Path(__file__).resolve().parent


def build_gateway(pg_dsn: str | None = None) -> ZeroTrustGateway:
    backends = {"sqlite": SQLiteBackend(BASE_DIR / "data" / "saffron_bank.db")}
    if pg_dsn:
        backends["postgres"] = PostgresBackend(pg_dsn)
    return ZeroTrustGateway(
        config_dir=BASE_DIR / "config",
        audit_log_path=BASE_DIR / "logs" / "audit_trail.jsonl",
        backends=backends,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Saffron Bank Zero-Trust PII Masking Gateway CLI")
    parser.add_argument("--pg-dsn", default=os.environ.get("SAFFRON_PG_DSN"), help="Optional PostgreSQL DSN")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("seed", help="Generate synthetic CSVs and seed SQLite (and PostgreSQL if --pg-dsn set)")

    q_p = sub.add_parser("query", help="Execute a read-only SQL query under a role")
    q_p.add_argument("--sql", required=True)
    q_p.add_argument("--role", default="Support", choices=["Admin", "Support", "Analyst"])
    q_p.add_argument("--backend", default="sqlite")
    q_p.add_argument("--purpose", default=None)

    c_p = sub.add_parser("compare", help="Compare Admin vs Support vs Analyst on the same SQL")
    c_p.add_argument("--sql", required=True)
    c_p.add_argument("--backend", default="sqlite")

    sub.add_parser("integrity", help="Verify raw table row counts & SHA-256 checksums")
    sub.add_parser("verify-audit", help="Verify tamper-evident audit hash chain")

    args = parser.parse_args()

    if args.cmd == "seed":
        res = seed_all(BASE_DIR, pg_dsn=args.pg_dsn)
        print(json.dumps(res, indent=2))
        return

    gw = build_gateway(args.pg_dsn)

    if args.cmd == "query":
        res = gw.execute_query(sql=args.sql, role=args.role, backend_name=args.backend, purpose=args.purpose)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    elif args.cmd == "compare":
        res = gw.compare_roles(sql=args.sql, backend_name=args.backend)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "integrity":
        out = {name: b.table_integrity_snapshot() for name, b in gw.backends.items()}
        print(json.dumps(out, indent=2))
    elif args.cmd == "verify-audit":
        ok, count = gw.audit_logger.verify_chain()
        print(json.dumps({"chain_valid": ok, "entries_verified": count}, indent=2))


if __name__ == "__main__":
    main()
