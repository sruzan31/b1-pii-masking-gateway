"""Hot-reloadable policy and pattern configuration loader."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CompiledPattern:
    name: str
    sensitivity_tag: str
    regex: re.Pattern[str]


class PolicyEngine:
    """Loads and hot-reloads masking_policy.json and pii_patterns.json."""

    def __init__(self, config_dir: Path | str) -> None:
        self.config_dir = Path(config_dir)
        self._lock = threading.RLock()
        self.patterns_config: dict[str, Any] = {}
        self.policy_config: dict[str, Any] = {}
        self.compiled_patterns: list[CompiledPattern] = []
        self.column_to_tag: dict[str, str] = {}
        self.reload()

    def reload(self) -> dict[str, Any]:
        """Reload both JSON config files from disk and recompile regexes."""
        patterns_path = self.config_dir / "pii_patterns.json"
        policy_path = self.config_dir / "masking_policy.json"

        with patterns_path.open("r", encoding="utf-8") as f:
            patterns_data = json.load(f)
        with policy_path.open("r", encoding="utf-8") as f:
            policy_data = json.load(f)

        compiled = [
            CompiledPattern(
                name=p["name"],
                sensitivity_tag=p["sensitivity_tag"],
                regex=re.compile(p["regex"]),
            )
            for p in patterns_data.get("patterns", [])
        ]

        col_map: dict[str, str] = {}
        for tag, cols in patterns_data.get("column_hints", {}).items():
            for col in cols:
                col_map[col.lower()] = tag

        with self._lock:
            self.patterns_config = patterns_data
            self.policy_config = policy_data
            self.compiled_patterns = compiled
            self.column_to_tag = col_map

        return {
            "patterns_version": patterns_data.get("version", "unknown"),
            "policy_version": policy_data.get("version", "unknown"),
            "pattern_count": len(compiled),
            "column_hint_count": len(col_map),
            "roles": list(policy_data.get("roles", {}).keys()),
        }

    def get_role_policy(self, role: str) -> dict[str, Any]:
        with self._lock:
            roles = self.policy_config.get("roles", {})
            if role not in roles:
                raise ValueError(f"Unknown role '{role}'. Allowed: {list(roles.keys())}")
            return roles[role]

    def get_security_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self.policy_config.get("security", {}))

    def resolve_action(self, role: str, column_name: str, sensitivity_tag: str) -> tuple[str, str]:
        """Resolve (policy_action, reason_code) for a given role, column, and sensitivity tag."""
        role_cfg = self.get_role_policy(role)
        col_key = column_name.strip('"').lower()
        overrides = {k.lower(): v for k, v in role_cfg.get("column_overrides", {}).items()}

        if col_key in overrides:
            action = overrides[col_key]
        else:
            action = role_cfg.get("tag_actions", {}).get(
                sensitivity_tag, role_cfg.get("default_action", "ALLOW")
            )

        reason_code = self._derive_reason_code(action, sensitivity_tag)
        return action, reason_code

    @staticmethod
    def _derive_reason_code(action: str, sensitivity_tag: str) -> str:
        if action == "ALLOW":
            return "POLICY_ALLOW"
        if action == "FREE_TEXT_SCRUB":
            return "FREE_TEXT_SCRUB"
        if sensitivity_tag in {"PII_HIGH", "FINANCIAL_CONFIDENTIAL"}:
            return sensitivity_tag
        return "ROLE_RESTRICTED"
