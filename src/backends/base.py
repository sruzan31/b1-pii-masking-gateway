"""Abstract backend interface, dialect normalization, and integrity snapshots."""

from __future__ import annotations

import hashlib
import json
import re
from abc import ABC, abstractmethod
from datetime import date, datetime
from decimal import Decimal
from typing import Any


SAFFRON_TABLES = [
    "customers",
    "accounts",
    "cards",
    "transactions",
    "loan_applications",
    "support_tickets",
    "international_customers",
    "kyc_documents",
    "beneficiaries",
]


def normalize_cell(value: Any) -> Any:
    """Normalize dialect differences (Decimal, datetime T vs space, JSONB dict) for parity."""
    if value is None:
        return None
    if isinstance(value, Decimal):
        # Match SQLite numeric display cleanly
        f = float(value)
        return int(f) if f.is_integer() else f
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, str):
        # Normalize ISO timestamp 'T' separator to space for parity
        if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", value):
            return value.replace("T", " ", 1)
    return value


class DatabaseBackend(ABC):
    """Read-only query + integrity inspection interface."""

    name: str

    @abstractmethod
    def execute_select(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        """Execute a validated read-only SELECT and return (columns, normalized_rows)."""

    @abstractmethod
    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        """Return row_count and deterministic SHA-256 checksum for all 9 Saffron Bank tables."""

    @staticmethod
    def hash_rows(rows: list[dict[str, Any]]) -> str:
        canonical = json.dumps(rows, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
