"""Defense-in-depth PII & Financial Confidentiality classifier."""

from __future__ import annotations

from typing import Any

from .policy_engine import PolicyEngine


TAG_PRIORITY = {
    "PII_HIGH": 5,
    "FINANCIAL_CONFIDENTIAL": 4,
    "PII_MODERATE": 3,
    "JOIN_KEY": 2,
    "FREE_TEXT": 1,
    "PUBLIC": 0,
}


class DataClassifier:
    """Combines schema/column hints with value-pattern inspection (synthetic-aware)."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self.policy_engine = policy_engine

    def classify_column(self, column_name: str, sample_values: list[Any] | None = None) -> str:
        """Determine sensitivity tag for a column using hints + value-pattern checks."""
        col_key = column_name.strip('"').lower()
        hint_tag = self.policy_engine.column_to_tag.get(col_key, "PUBLIC")

        # Free-text fields keep FREE_TEXT so they undergo surgical inline scrubbing
        if hint_tag == "FREE_TEXT":
            return "FREE_TEXT"

        best_tag = hint_tag
        if sample_values:
            for val in sample_values:
                if val is None:
                    continue
                text = str(val).strip()
                if not text:
                    continue
                for pat in self.policy_engine.compiled_patterns:
                    if pat.regex.search(text):
                        if TAG_PRIORITY.get(pat.sensitivity_tag, 0) > TAG_PRIORITY.get(best_tag, 0):
                            best_tag = pat.sensitivity_tag
        return best_tag

    def classify_value(self, column_name: str, value: Any, column_tag: str) -> str:
        """Per-cell defense-in-depth check in case a column has mixed values."""
        if column_tag == "FREE_TEXT" or value is None:
            return column_tag
        text = str(value).strip()
        if not text:
            return column_tag
        best_tag = column_tag
        for pat in self.policy_engine.compiled_patterns:
            if pat.regex.search(text):
                if TAG_PRIORITY.get(pat.sensitivity_tag, 0) > TAG_PRIORITY.get(best_tag, 0):
                    best_tag = pat.sensitivity_tag
        return best_tag
