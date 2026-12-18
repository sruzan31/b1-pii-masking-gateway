"""Portable synthetic 9-table Saffron Bank fixture for CI, Docker, and local parity tests."""

from __future__ import annotations

import shutil
from pathlib import Path

from b1gate.backends.postgres_backend import PostgresBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.gateway import B1Gateway
from src.seed_data import seed_all


REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def build_isolated_b1gate(tmp_path: Path, pg_dsn: str | None = None) -> B1Gateway:
    cfg_dir = tmp_path / "config"
    shutil.copytree(REPO_ROOT / "config", cfg_dir)
    seed_all(tmp_path, pg_dsn=pg_dsn)
    backends = {"sqlite": SQLiteBackend(tmp_path / "data" / "saffron_bank.db")}
    if pg_dsn:
        backends["postgres"] = PostgresBackend(pg_dsn)
    return B1Gateway(
        config_dir=cfg_dir,
        audit_log_path=tmp_path / "logs" / "b1gate_audit.jsonl",
        backends=backends,
    )
