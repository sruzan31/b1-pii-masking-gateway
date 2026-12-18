"""Zero-Trust PII Masking Gateway orchestrator."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .audit_logger import AuditLogger
from .backends.base import DatabaseBackend
from .classifier import DataClassifier
from .masker import Masker
from .policy_engine import PolicyEngine
from .security_monitor import SecurityMonitor
from .sql_guard import SQLValidationError, validate_readonly_sql
from .token_vault import EphemeralTokenVault


@dataclass
class GatewayResult:
    backend: str
    role: str
    actor: str
    purpose: str | None
    query_hash: str
    row_count: int
    columns: list[str]
    rows: list[dict[str, Any]]
    column_metadata: dict[str, dict[str, str]]
    security_flags: dict[str, Any]
    audit_records: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ZeroTrustGateway:
    """Zero-trust data boundary for Saffron Bank (BFSI-01)."""

    def __init__(
        self,
        *,
        config_dir: Path | str,
        audit_log_path: Path | str,
        backends: dict[str, DatabaseBackend],
    ) -> None:
        self.policy_engine = PolicyEngine(config_dir)
        sec_cfg = self.policy_engine.get_security_config()
        self.token_vault = EphemeralTokenVault(ttl_seconds=int(sec_cfg.get("token_ttl_seconds", 300)))
        self.classifier = DataClassifier(self.policy_engine)
        self.masker = Masker(self.policy_engine, self.token_vault)
        self.audit_logger = AuditLogger(audit_log_path)
        self.security_monitor = SecurityMonitor(self.policy_engine)
        self.backends = backends

    def reload_policies(self) -> dict[str, Any]:
        info = self.policy_engine.reload()
        sec_cfg = self.policy_engine.get_security_config()
        self.token_vault.set_ttl(int(sec_cfg.get("token_ttl_seconds", 300)))
        return info

    def execute_query(
        self,
        *,
        sql: str,
        role: str,
        actor: str = "demo_user",
        backend_name: str = "sqlite",
        purpose: str | None = None,
    ) -> GatewayResult:
        if backend_name not in self.backends:
            raise ValueError(f"Unknown backend '{backend_name}'. Available: {list(self.backends.keys())}")
        # Validate role exists before running anything
        self.policy_engine.get_role_policy(role)

        try:
            validated = validate_readonly_sql(sql)
        except SQLValidationError as exc:
            self.audit_logger.log_event(
                actor=actor,
                role=role,
                backend=backend_name,
                table="UNKNOWN",
                column="*",
                sensitivity_tag="UNKNOWN",
                policy_action="BLOCK",
                reason_code=exc.reason_code,
                query_hash="BLOCKED",
            )
            raise

        backend = self.backends[backend_name]
        columns, raw_rows = backend.execute_select(validated.sql)

        assessment = self.security_monitor.evaluate(
            actor=actor,
            role=role,
            purpose=purpose,
            validated_query=validated,
            row_count=len(raw_rows),
        )

        # Classify columns using schema hints + sample values
        col_meta: dict[str, dict[str, str]] = {}
        col_actions: dict[str, str] = {}
        for col in columns:
            samples = [r.get(col) for r in raw_rows[:25]]
            tag = self.classifier.classify_column(col, samples)
            action, reason = self.policy_engine.resolve_action(role, col, tag)
            downgraded_action, downgrade_reason = self.security_monitor.apply_downgrade(
                action, tag, assessment
            )
            if downgrade_reason:
                action = downgraded_action
                reason = downgrade_reason
            col_meta[col] = {
                "sensitivity_tag": tag,
                "policy_action": action,
                "reason_code": reason,
            }
            col_actions[col] = action

        # Apply masking row by row with per-cell defense-in-depth
        masked_rows: list[dict[str, Any]] = []
        for raw_row in raw_rows:
            masked_row: dict[str, Any] = {}
            for col in columns:
                val = raw_row.get(col)
                meta = col_meta[col]
                cell_tag = self.classifier.classify_value(col, val, meta["sensitivity_tag"])
                cell_action = meta["policy_action"]
                if cell_tag != meta["sensitivity_tag"] and role != "Admin":
                    upgraded_action, _ = self.policy_engine.resolve_action(role, col, cell_tag)
                    upgraded_action, _ = self.security_monitor.apply_downgrade(
                        upgraded_action, cell_tag, assessment
                    )
                    cell_action = upgraded_action
                masked_row[col] = self.masker.mask_value(val, col, cell_action, cell_tag)
            masked_rows.append(masked_row)

        # Final outbound leak sweep
        masked_rows, sweep_hits = self.masker.outbound_leak_sweep(masked_rows, role, col_actions)

        table_label = ",".join(validated.tables_referenced) if validated.tables_referenced else "UNKNOWN"
        audit_records = []
        for col in columns:
            meta = col_meta[col]
            rec = self.audit_logger.log_event(
                actor=actor,
                role=role,
                backend=backend_name,
                table=table_label,
                column=col,
                sensitivity_tag=meta["sensitivity_tag"],
                policy_action=meta["policy_action"],
                reason_code=meta["reason_code"],
                query_hash=validated.query_hash,
            )
            audit_records.append(rec)

        return GatewayResult(
            backend=backend_name,
            role=role,
            actor=actor,
            purpose=purpose,
            query_hash=validated.query_hash,
            row_count=len(masked_rows),
            columns=columns,
            rows=masked_rows,
            column_metadata=col_meta,
            security_flags={
                "burst_triggered": assessment.burst_triggered,
                "purpose_mismatch": assessment.purpose_mismatch,
                "anti_inference_triggered": assessment.anti_inference_triggered,
                "outbound_sweep_hits": sweep_hits,
            },
            audit_records=audit_records,
        )

    def compare_roles(
        self,
        *,
        sql: str,
        backend_name: str = "sqlite",
        roles: tuple[str, ...] = ("Admin", "Support", "Analyst"),
    ) -> dict[str, Any]:
        """Run the exact same SQL query across Admin, Support, and Analyst for side-by-side comparison."""
        backend = self.backends[backend_name]
        before_snapshot = backend.table_integrity_snapshot()
        results: dict[str, Any] = {}
        for role in roles:
            res = self.execute_query(
                sql=sql,
                role=role,
                actor=f"jury_{role.lower()}",
                backend_name=backend_name,
            )
            results[role] = res.to_dict()
        after_snapshot = backend.table_integrity_snapshot()
        integrity_preserved = before_snapshot == after_snapshot
        return {
            "backend": backend_name,
            "integrity_preserved": integrity_preserved,
            "before_snapshot": before_snapshot,
            "after_snapshot": after_snapshot,
            "results": results,
        }
