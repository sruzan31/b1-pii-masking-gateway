"""SQLite read-only backend for b1gate."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from .base import APPROVED_TABLES, DatabaseBackend, normalize_cell


class SQLiteBackend(DatabaseBackend):
    name = "sqlite"
    dialect = "sqlite"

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
            columns = [d[0] for d in cur.description] if cur.description else []
            rows = [{c: normalize_cell(r[i]) for i, c in enumerate(columns)} for r in cur.fetchall()]
            return columns, rows
        finally:
            conn.close()

    def get_schema_map(self) -> dict[str, list[str]]:
        conn = self._connect_readonly()
        schema: dict[str, list[str]] = {}
        try:
            for tbl in APPROVED_TABLES:
                cur = conn.execute(f'SELECT * FROM "{tbl}" LIMIT 0;')
                schema[tbl] = [d[0].lower() for d in cur.description] if cur.description else []
            return schema
        finally:
            conn.close()

    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        conn = self._connect_readonly()
        snap: dict[str, dict[str, Any]] = {}
        try:
            for tbl in APPROVED_TABLES:
                cur = conn.execute(f'SELECT * FROM "{tbl}" ORDER BY 1;')
                cols = [d[0] for d in cur.description]
                rows = [{c: normalize_cell(r[i]) for i, c in enumerate(cols)} for r in cur.fetchall()]
                snap[tbl] = {"row_count": len(rows), "sha256": self.hash_rows(rows)}
            return snap
        finally:
            conn.close()
