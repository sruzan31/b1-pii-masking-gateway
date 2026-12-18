"""Burst, purpose-drift, and anti-inference security guards."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from .policy_engine import PolicyEngine
from .sql_guard import ValidatedQuery


@dataclass
class SecurityAssessment:
    burst_triggered: bool = False
    purpose_mismatch: bool = False
    anti_inference_triggered: bool = False
    downgrade_reason: str | None = None


class SecurityMonitor:
    """Monitors query bursts, purpose drift, and high-granularity anti-inference risks."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self.policy_engine = policy_engine
        self._lock = threading.Lock()
        self._history: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._history.clear()

    def evaluate(
        self,
        *,
        actor: str,
        role: str,
        purpose: str | None,
        validated_query: ValidatedQuery,
        row_count: int,
    ) -> SecurityAssessment:
        sec_cfg = self.policy_engine.get_security_config()
        window_sec = int(sec_cfg.get("burst_window_seconds", 60))
        max_rows = int(sec_cfg.get("burst_max_rows_per_role", {}).get(role, 500))
        allowed_purposes = sec_cfg.get("allowed_purposes", {}).get(role, [])
        min_cohort = int(sec_cfg.get("anti_inference_min_cohort_size", 3))

        now = time.monotonic()
        burst_triggered = False
        with self._lock:
            dq = self._history[(actor, role)]
            while dq and (now - dq[0][0]) > window_sec:
                dq.popleft()
            dq.append((now, row_count))
            total_rows = sum(r for _, r in dq)
            if role != "Admin" and total_rows > max_rows:
                burst_triggered = True

        purpose_mismatch = False
        if role != "Admin" and purpose:
            if allowed_purposes and purpose not in allowed_purposes:
                purpose_mismatch = True

        anti_inference = False
        if role == "Analyst" and row_count > 0:
            small_cohort = row_count < min_cohort
            narrow_probe = validated_query.has_where_clause or validated_query.limit_value == 1
            if small_cohort and narrow_probe:
                anti_inference = True

        reason = None
        if burst_triggered:
            reason = "BURST_DOWNGRADE"
        elif purpose_mismatch:
            reason = "PURPOSE_MISMATCH"
        elif anti_inference:
            reason = "ANTI_INFERENCE"

        return SecurityAssessment(
            burst_triggered=burst_triggered,
            purpose_mismatch=purpose_mismatch,
            anti_inference_triggered=anti_inference,
            downgrade_reason=reason,
        )

    @staticmethod
    def apply_downgrade(action: str, sensitivity_tag: str, assessment: SecurityAssessment) -> tuple[str, str | None]:
        """Downgrade permissive actions when burst, purpose drift, or anti-inference triggers."""
        if not assessment.downgrade_reason:
            return action, None

        if assessment.burst_triggered or assessment.purpose_mismatch:
            if action in {"ALLOW", "PARTIAL"} and sensitivity_tag != "PUBLIC":
                return "REDACT", assessment.downgrade_reason
            if action == "BUCKET":
                return "REDACT", assessment.downgrade_reason

        if assessment.anti_inference_triggered:
            if action in {"ALLOW", "PARTIAL", "BUCKET"} and sensitivity_tag in {
                "PII_HIGH",
                "PII_MODERATE",
                "FINANCIAL_CONFIDENTIAL",
            }:
                return "REDACT", "ANTI_INFERENCE"

        return action, None
