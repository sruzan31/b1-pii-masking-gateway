"""Tamper-evident hash-chained append-only audit log with zero raw PII."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class HashChainedAuditLog:
    """Append-only JSONL audit log with prev_hash -> entry_hash continuity."""

    def __init__(self, log_path: Path | str) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.log_path.exists():
            return "GENESIS_0000000000000000"
        last = ""
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line.strip()
        if not last:
            return "GENESIS_0000000000000000"
        try:
            return json.loads(last).get("entry_hash", "GENESIS_0000000000000000")
        except json.JSONDecodeError:
            return "GENESIS_0000000000000000"

    @staticmethod
    def _compute_hash(payload: dict[str, Any], prev_hash: str) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()

    def log_event(
        self,
        *,
        actor: str,
        role: str,
        backend: str,
        column: str,
        lineage_tags: list[str],
        sensitivity_tag: str,
        action: str,
        reason_code: str,
        query_digest: str,
    ) -> dict[str, Any]:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "role": role,
            "backend": backend,
            "column": column,
            "lineage_tags": sorted(lineage_tags),
            "sensitivity_tag": sensitivity_tag,
            "action": action,
            "reason_code": reason_code,
            "query_digest": query_digest,
        }
        with self._lock:
            entry_hash = self._compute_hash(payload, self._prev_hash)
            record = {**payload, "prev_hash": self._prev_hash, "entry_hash": entry_hash}
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._prev_hash = entry_hash
            return record

    def read_recent(self, limit: int = 30) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
        return [json.loads(ln) for ln in lines[-limit:]][::-1]

    def verify_chain(self) -> tuple[bool, int]:
        if not self.log_path.exists():
            return True, 0
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
        expected_prev = "GENESIS_0000000000000000"
        for idx, ln in enumerate(lines):
            rec = json.loads(ln)
            if rec.get("prev_hash") != expected_prev:
                return False, idx
            payload = {k: v for k, v in rec.items() if k not in {"prev_hash", "entry_hash"}}
            if self._compute_hash(payload, expected_prev) != rec.get("entry_hash"):
                return False, idx
            expected_prev = rec["entry_hash"]
        return True, len(lines)
