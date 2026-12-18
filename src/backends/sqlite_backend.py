"""SQLite backend with URI read-only enforcement and integrity snapshots."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from .base import DatabaseBackend, SAFFRON_TABLES, normalize_cell


class SQLiteBackend(DatabaseBackend):
    """Read-only SQLite backend for Saffron Bank."""

    name = "sqlite"

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)

    def _connect_readonly(self) -> sqlite3.Connection:
        uri = f"file:{self.db_path.resolve()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        return conn

    def execute_select(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        conn = self._connect_readonly()
        try:
            cur = conn.execute(sql)
            columns = [desc[0] for desc in cur.description] if cur.description else []
            rows = []
            for r in cur.fetchall():
                row_dict = {col: normalize_cell(r[idx]) for idx, col in enumerate(columns)}
                rows.append(row_dict)
            return columns, rows
        finally:
            conn.close()

    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        conn = self._connect_readonly()
        snapshot: dict[str, dict[str, Any]] = {}
        try:
            for tbl in SAFFRON_TABLES:
                cur = conn.execute(f'SELECT * FROM "{tbl}" ORDER BY 1')
                cols = [d[0] for d in cur.description]
                rows = [{c: normalize_cell(r[i]) for i, c in enumerate(cols)} for r in cur.fetchall()]
                snapshot[tbl] = {
                    "row_count": len(rows),
                    "sha256": self.hash_rows(rows),
                }
            return snapshot
        finally:
            conn.close()
