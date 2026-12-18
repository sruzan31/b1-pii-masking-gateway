"""Evidence-based PII & Financial Confidentiality scanner (synthetic-format aware)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


TAG_PRIORITY = {
    "PII_HIGH": 5,
    "FINANCIAL_CONFIDENTIAL": 4,
    "PII_MODERATE": 3,
    "JOIN_KEY": 2,
    "FREE_TEXT": 1,
    "PUBLIC": 0,
}


@dataclass(frozen=True)
class CompiledPattern:
    name: str
    sensitivity_tag: str
    regex: re.Pattern[str]


@dataclass(frozen=True)
class ScanEvidence:
    sensitivity_tag: str
    column_hint: str | None
    pattern_id: str | None
    checksum_status: str
    confidence: float


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 13:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class PolicyScanner:
    """Loads pii_patterns.json & masking_policy.json and classifies columns/values with evidence."""

    def __init__(self, config_dir: Path | str) -> None:
        self.config_dir = Path(config_dir)
        self.patterns_config: dict[str, Any] = {}
        self.policy_config: dict[str, Any] = {}
        self.compiled_patterns: list[CompiledPattern] = []
        self.column_to_tag: dict[str, str] = {}
        self.reload()

    def reload(self) -> dict[str, Any]:
        with (self.config_dir / "pii_patterns.json").open("r", encoding="utf-8") as f:
            self.patterns_config = json.load(f)
        with (self.config_dir / "masking_policy.json").open("r", encoding="utf-8") as f:
            self.policy_config = json.load(f)

        self.compiled_patterns = [
            CompiledPattern(
                name=p["name"],
                sensitivity_tag=p["sensitivity_tag"],
                regex=re.compile(p["regex"]),
            )
            for p in self.patterns_config.get("patterns", [])
        ]
        col_map: dict[str, str] = {}
        for tag, cols in self.patterns_config.get("column_hints", {}).items():
            for col in cols:
                col_map[col.lower()] = tag
        self.column_to_tag = col_map

        return {
            "patterns_version": self.patterns_config.get("version", "unknown"),
            "policy_version": self.policy_config.get("version", "unknown"),
            "pattern_count": len(self.compiled_patterns),
            "column_hint_count": len(col_map),
        }

    def get_role_policy(self, role: str) -> dict[str, Any]:
        roles = self.policy_config.get("roles", {})
        if role not in roles:
            raise ValueError(f"Unknown role '{role}'.")
        return roles[role]

    def get_security_config(self) -> dict[str, Any]:
        return dict(self.policy_config.get("security", {}))

    def blocked_probe_sources(self, role: str, schema_map: dict[str, list[str]]) -> set[tuple[str, str]]:
        """Return {(table, col), ...} that low-privilege roles cannot directly probe in WHERE/HAVING."""
        if role == "Admin":
            return set()
        blocked: set[tuple[str, str]] = set()
        for table, cols in schema_map.items():
            for col in cols:
                tag = self.column_to_tag.get(col.lower(), "PUBLIC")
                if tag == "PII_HIGH":
                    blocked.add((table.lower(), col.lower()))
        return blocked

    def scan_lineage(
        self,
        output_col: str,
        ancestors: set[tuple[str, str]],
        sample_values: list[Any],
    ) -> ScanEvidence:
        """Inherit strictest sensitivity tag from AST ancestors + value-pattern evidence."""
        best_tag = "PUBLIC"
        best_hint: str | None = None

        # 1. Inherit strictest tag across all AST ancestor columns
        for tbl, col in ancestors:
            hint_tag = self.column_to_tag.get(col.lower())
            if hint_tag and TAG_PRIORITY.get(hint_tag, 0) > TAG_PRIORITY.get(best_tag, 0):
                best_tag = hint_tag
                best_hint = f"{tbl}.{col}"

        # Also check output_col name if no ancestors resolved
        if not ancestors:
            out_hint = self.column_to_tag.get(output_col.strip('"').lower())
            if out_hint and TAG_PRIORITY.get(out_hint, 0) > TAG_PRIORITY.get(best_tag, 0):
                best_tag = out_hint
                best_hint = output_col.strip('"').lower()

        if best_tag == "FREE_TEXT":
            return ScanEvidence("FREE_TEXT", best_hint, None, "NOT_APPLICABLE", 0.99)

        # 2. Value-pattern inspection (catches misnamed columns & synthetic formats)
        matched_pattern: str | None = None
        checksum_status = "NOT_APPLICABLE"
        for val in sample_values:
            if val is None:
                continue
            text = str(val).strip()
            if not text:
                continue
            for pat in self.compiled_patterns:
                m = pat.regex.search(text)
                if m:
                    if pat.name == "CARD_NUMBER":
                        digits = re.sub(r"\D", "", m.group(0))
                        checksum_status = "VALID" if _luhn_valid(digits) else "SYNTHETIC_BYPASS"
                    elif pat.name == "AADHAAR":
                        checksum_status = "SYNTHETIC_BYPASS"
                    if TAG_PRIORITY.get(pat.sensitivity_tag, 0) >= TAG_PRIORITY.get(best_tag, 0):
                        best_tag = pat.sensitivity_tag
                        matched_pattern = pat.name

        confidence = 0.99 if (best_hint and matched_pattern) else (0.95 if matched_pattern else (0.9 if best_hint else 0.5))
        return ScanEvidence(best_tag, best_hint, matched_pattern, checksum_status, confidence)

    def resolve_action(
        self,
        role: str,
        ancestors: set[tuple[str, str]],
        output_col: str,
        sensitivity_tag: str,
    ) -> tuple[str, str]:
        """Resolve strictest (action, reason_code) across all ancestor columns."""
        role_cfg = self.get_role_policy(role)
        overrides = {k.lower(): v for k, v in role_cfg.get("column_overrides", {}).items()}

        # Action strictness ranking so UNION / CONCAT / ALIAS never weakens a policy
        action_rank = {
            "ALLOW": 0,
            "BUCKET": 1,
            "HASH": 2,
            "PARTIAL": 3,
            "FREE_TEXT_SCRUB": 4,
            "TOKENIZE": 5,
            "REDACT": 6,
            "BLOCK": 7,
        }

        chosen = role_cfg.get("tag_actions", {}).get(
            sensitivity_tag, role_cfg.get("default_action", "ALLOW")
        )
        for _, col in ancestors:
            if col.lower() in overrides:
                cand = overrides[col.lower()]
                if action_rank.get(cand, 0) > action_rank.get(chosen, 0):
                    chosen = cand
        if not ancestors and output_col.strip('"').lower() in overrides:
            cand = overrides[output_col.strip('"').lower()]
            if action_rank.get(cand, 0) > action_rank.get(chosen, 0):
                chosen = cand

        if chosen == "ALLOW":
            reason = "POLICY_ALLOW"
        elif chosen == "FREE_TEXT_SCRUB":
            reason = "FREE_TEXT_SCRUB"
        elif sensitivity_tag in {"PII_HIGH", "FINANCIAL_CONFIDENTIAL"}:
            reason = sensitivity_tag
        else:
            reason = "ROLE_RESTRICTED"
        return chosen, reason
