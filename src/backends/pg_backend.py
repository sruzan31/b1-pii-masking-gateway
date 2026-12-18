"""PostgreSQL backend with read-only transaction enforcement and dialect parity."""

from __future__ import annotations

from typing import Any

from .base import DatabaseBackend, SAFFRON_TABLES, normalize_cell

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None


class PostgresBackend(DatabaseBackend):
    """Read-only PostgreSQL backend for Saffron Bank."""

    name = "postgres"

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
                columns = [desc[0] for desc in cur.description] if cur.description else []
                rows = []
                for tup in cur.fetchall():
                    row_dict = {col: normalize_cell(tup[idx]) for idx, col in enumerate(columns)}
                    rows.append(row_dict)
                return columns, rows
        finally:
            conn.close()

    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        conn = self._connect_readonly()
        snapshot: dict[str, dict[str, Any]] = {}
        try:
            with conn.cursor() as cur:
                for tbl in SAFFRON_TABLES:
                    cur.execute(f'SELECT * FROM "{tbl}" ORDER BY 1')
                    cols = [d[0] for d in cur.description]
                    rows = [
                        {c: normalize_cell(tup[i]) for i, c in enumerate(cols)}
                        for tup in cur.fetchall()
                    ]
                    snapshot[tbl] = {
                        "row_count": len(rows),
                        "sha256": self.hash_rows(rows),
                    }
                return snapshot
        finally:
            conn.close()
