"""Zero-Trust PII Masking Gateway orchestrator (b1gate)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .audit import HashChainedAuditLog
from .auth import AuthenticatedCaller, AuthResolver
from .backends.base import APPROVED_TABLES, DatabaseBackend
from .crypto import CryptoMasker, ScopedTokenVault
from .lineage import analyze_query
from .scanner import PolicyScanner


class PolicyDeniedError(PermissionError):
    """Raised when AST lineage, metadata probe, or WHERE filter probe violates policy."""

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


@dataclass
class GatewayResponse:
    backend: str
    actor: str
    role: str
    tenant_id: str
    purpose: str | None
    query_digest: str
    row_count: int
    columns: list[str]
    rows: list[dict[str, Any]]
    column_metadata: dict[str, dict[str, Any]]
    security_flags: dict[str, Any]
    audit_records: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class B1Gateway:
    """Zero-trust boundary with AST column-lineage, server-side auth, and crypto masking."""

    def __init__(
        self,
        *,
        config_dir: Path | str,
        audit_log_path: Path | str,
        backends: dict[str, DatabaseBackend],
    ) -> None:
        self.config_dir = Path(config_dir)
        self.auth = AuthResolver(self.config_dir / "users.json")
        self.scanner = PolicyScanner(self.config_dir)
        sec_cfg = self.scanner.get_security_config()
        self.vault = ScopedTokenVault(ttl_seconds=int(sec_cfg.get("token_ttl_seconds", 300)))
        self.masker = CryptoMasker(self.scanner, self.vault)
        self.audit = HashChainedAuditLog(audit_log_path)
        self.backends = backends
        self._lock = threading.Lock()
        self._burst_history: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)

    def reload_policies(self) -> dict[str, Any]:
        self.auth.reload()
        info = self.scanner.reload()
        sec_cfg = self.scanner.get_security_config()
        self.vault.set_ttl(int(sec_cfg.get("token_ttl_seconds", 300)))
        return info

    def _check_burst_and_purpose(
        self, *, caller: AuthenticatedCaller, purpose: str | None, row_count: int
    ) -> tuple[bool, bool]:
        sec_cfg = self.scanner.get_security_config()
        window_sec = int(sec_cfg.get("burst_window_seconds", 60))
        max_rows = int(sec_cfg.get("burst_max_rows_per_role", {}).get(caller.role, 500))
        allowed_purposes = sec_cfg.get("allowed_purposes", {}).get(caller.role, [])

        now = time.monotonic()
        burst_triggered = False
        with self._lock:
            dq = self._burst_history[(caller.actor, caller.role)]
            while dq and (now - dq[0][0]) > window_sec:
                dq.popleft()
            dq.append((now, row_count))
            if caller.role != "Admin" and sum(r for _, r in dq) > max_rows:
                burst_triggered = True

        purpose_mismatch = bool(
            caller.role != "Admin" and purpose and allowed_purposes and purpose not in allowed_purposes
        )
        return burst_triggered, purpose_mismatch

    def execute_query(
        self,
        *,
        caller: AuthenticatedCaller,
        sql: str,
        backend_name: str = "sqlite",
        purpose: str | None = None,
        session_id: str | None = None,
    ) -> GatewayResponse:
        if backend_name not in self.backends:
            raise ValueError(f"Unknown backend '{backend_name}'.")
        backend = self.backends[backend_name]
        schema_map = backend.get_schema_map()
        blocked_probes = self.scanner.blocked_probe_sources(caller.role, schema_map)

        decision = analyze_query(
            sql,
            dialect=backend.dialect,
            approved_tables=APPROVED_TABLES,
            schema_map=schema_map,
            blocked_probe_sources=blocked_probes,
        )
        if not decision.allowed:
            self.audit.log_event(
                actor=caller.actor,
                role=caller.role,
                backend=backend_name,
                column="*",
                lineage_tags=[],
                sensitivity_tag="RESTRICTED",
                action="BLOCK",
                reason_code=decision.reason,
                query_digest=decision.query_digest or "BLOCKED",
            )
            raise PolicyDeniedError(f"Query denied by zero-trust policy: {decision.reason}", decision.reason)

        columns, raw_rows = backend.execute_select(sql)
        burst_triggered, purpose_mismatch = self._check_burst_and_purpose(
            caller=caller, purpose=purpose, row_count=len(raw_rows)
        )

        # Case-insensitive lookup for AST projected_sources
        proj_lower = {k.lower(): v for k, v in decision.projected_sources.items()}
        eff_session = session_id or f"{caller.actor}:{decision.query_digest}"

        col_meta: dict[str, dict[str, Any]] = {}
        col_actions: dict[str, str] = {}
        for col in columns:
            ancestors = decision.projected_sources.get(col) or proj_lower.get(col.lower()) or set()
            samples = [r.get(col) for r in raw_rows[:25]]
            evidence = self.scanner.scan_lineage(col, ancestors, samples)
            action, reason = self.scanner.resolve_action(
                caller.role, ancestors, col, evidence.sensitivity_tag
            )

            if (burst_triggered or purpose_mismatch) and evidence.sensitivity_tag != "PUBLIC":
                if action in {"ALLOW", "PARTIAL", "BUCKET"}:
                    action = "REDACT"
                    reason = "BURST_DOWNGRADE" if burst_triggered else "PURPOSE_MISMATCH"

            col_meta[col] = {
                "sensitivity_tag": evidence.sensitivity_tag,
                "policy_action": action,
                "reason_code": reason,
                "lineage": sorted(f"{t}.{c}" for t, c in ancestors),
                "evidence": {
                    "column_hint": evidence.column_hint,
                    "pattern_id": evidence.pattern_id,
                    "checksum_status": evidence.checksum_status,
                    "confidence": evidence.confidence,
                },
            }
            col_actions[col] = action

        masked_rows: list[dict[str, Any]] = []
        for raw_row in raw_rows:
            out_row: dict[str, Any] = {}
            for col in columns:
                out_row[col] = self.masker.mask_value(
                    raw_row.get(col),
                    column_name=col,
                    action=col_actions[col],
                    session_id=eff_session,
                    tenant_id=caller.tenant_id,
                )
            masked_rows.append(out_row)

        masked_rows, sweep_hits = self.masker.outbound_leak_sweep(masked_rows, caller.role, col_actions)

        audit_records = []
        for col in columns:
            meta = col_meta[col]
            rec = self.audit.log_event(
                actor=caller.actor,
                role=caller.role,
                backend=backend_name,
                column=col,
                lineage_tags=meta["lineage"],
                sensitivity_tag=meta["sensitivity_tag"],
                action=meta["policy_action"],
                reason_code=meta["reason_code"],
                query_digest=decision.query_digest,
            )
            audit_records.append(rec)

        return GatewayResponse(
            backend=backend_name,
            actor=caller.actor,
            role=caller.role,
            tenant_id=caller.tenant_id,
            purpose=purpose,
            query_digest=decision.query_digest,
            row_count=len(masked_rows),
            columns=columns,
            rows=masked_rows,
            column_metadata=col_meta,
            security_flags={
                "burst_triggered": burst_triggered,
                "purpose_mismatch": purpose_mismatch,
                "outbound_sweep_hits": sweep_hits,
            },
            audit_records=audit_records,
        )

    def compare_roles(
        self,
        *,
        callers: list[AuthenticatedCaller],
        sql: str,
        backend_name: str = "sqlite",
    ) -> dict[str, Any]:
        backend = self.backends[backend_name]
        before_snap = backend.table_integrity_snapshot()
        results: dict[str, Any] = {}
        for caller in callers:
            res = self.execute_query(caller=caller, sql=sql, backend_name=backend_name)
            results[caller.role] = res.to_dict()
        after_snap = backend.table_integrity_snapshot()
        return {
            "backend": backend_name,
            "integrity_preserved": before_snap == after_snap,
            "before_snapshot": before_snap,
            "after_snapshot": after_snap,
            "results": results,
        }
