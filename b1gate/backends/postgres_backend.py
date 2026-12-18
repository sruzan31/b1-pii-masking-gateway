"""PostgreSQL read-only backend for b1gate."""

from __future__ import annotations

from typing import Any

from .base import APPROVED_TABLES, DatabaseBackend, normalize_cell

try:
    import psycopg2
except ImportError:  # pragma: no cover
    psycopg2 = None


class PostgresBackend(DatabaseBackend):
    name = "postgres"
    dialect = "postgres"

    def __init__(self, dsn: str) -> None:
        if psycopg2 is None:
            raise RuntimeError("psycopg2 is not installed.")
        self.dsn = dsn

    def _connect_readonly(self):
        conn = psycopg2.connect(self.dsn)
        conn.set_session(readonly=True, autocommit=True)
        return conn

    def execute_select(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        conn = self._connect_readonly()
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                columns = [d[0] for d in cur.description] if cur.description else []
                rows = [{c: normalize_cell(t[i]) for i, c in enumerate(columns)} for t in cur.fetchall()]
                return columns, rows
        finally:
            conn.close()

    def get_schema_map(self) -> dict[str, list[str]]:
        conn = self._connect_readonly()
        schema: dict[str, list[str]] = {}
        try:
            with conn.cursor() as cur:
                for tbl in APPROVED_TABLES:
                    cur.execute(f'SELECT * FROM "{tbl}" LIMIT 0;')
                    schema[tbl] = [d[0].lower() for d in cur.description] if cur.description else []
                return schema
        finally:
            conn.close()

    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        conn = self._connect_readonly()
        snap: dict[str, dict[str, Any]] = {}
        try:
            with conn.cursor() as cur:
                for tbl in APPROVED_TABLES:
                    cur.execute(f'SELECT * FROM "{tbl}" ORDER BY 1;')
                    cols = [d[0] for d in cur.description]
                    rows = [{c: normalize_cell(t[i]) for i, c in enumerate(cols)} for t in cur.fetchall()]
                    snap[tbl] = {"row_count": len(rows), "sha256": self.hash_rows(rows)}
                return snap
        finally:
            conn.close()
