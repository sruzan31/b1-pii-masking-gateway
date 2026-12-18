"""Zero-trust masking transformations and outbound leak sweep."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

from .policy_engine import PolicyEngine
from .token_vault import EphemeralTokenVault


class Masker:
    """Applies deterministic, role-aware masking and final outbound leak sweeps."""

    def __init__(
        self,
        policy_engine: PolicyEngine,
        token_vault: EphemeralTokenVault,
        hmac_secret: str = "saffron-bank-zenith26-zero-trust-salt",
    ) -> None:
        self.policy_engine = policy_engine
        self.token_vault = token_vault
        self._hmac_key = hmac_secret.encode("utf-8")

    def mask_value(
        self,
        value: Any,
        column_name: str,
        action: str,
        sensitivity_tag: str,
    ) -> Any:
        if value is None:
            return None
        if action == "ALLOW":
            return value
        if action == "REDACT":
            return "[REDACTED]"
        if action == "BLOCK":
            return "[BLOCKED]"

        text = str(value)
        if not text:
            return text

        if action == "HASH":
            digest = hmac.new(self._hmac_key, text.encode("utf-8"), hashlib.sha256).hexdigest()[:12].upper()
            return f"PSEUDO_{digest}"

        if action == "TOKENIZE":
            return self.token_vault.tokenize(text, prefix="TOK")

        if action == "BUCKET":
            return self._bucket_financial(text)

        if action == "PARTIAL":
            return self._partial_mask(text, column_name)

        if action == "FREE_TEXT_SCRUB":
            return self.scrub_free_text(text)

        return "[REDACTED]"

    def scrub_free_text(self, text: str) -> str:
        """Surgically scrub PII embedded inside Hinglish, emojis, typos, or JSON strings."""
        scrubbed = text
        for pat in self.policy_engine.compiled_patterns:
            scrubbed = pat.regex.sub(f"[{pat.name}_REDACTED]", scrubbed)
        return scrubbed

    def outbound_leak_sweep(
        self,
        rows: list[dict[str, Any]],
        role: str,
        column_actions: dict[str, str],
    ) -> tuple[list[dict[str, Any]], int]:
        """Final defense-in-depth sweep on API/LLM outbound payloads for non-Admin roles."""
        if role == "Admin":
            return rows, 0

        sweep_hits = 0
        cleaned_rows: list[dict[str, Any]] = []
        for row in rows:
            new_row: dict[str, Any] = {}
            for col, val in row.items():
                if isinstance(val, str) and val and column_actions.get(col) != "PARTIAL":
                    # Skip our own safe synthetic prefixes
                    if not (
                        val.startswith("PSEUDO_")
                        or val.startswith("TOK_")
                        or val in {"[REDACTED]", "[BLOCKED]"}
                    ):
                        swept = self.scrub_free_text(val)
                        if swept != val:
                            sweep_hits += 1
                            val = swept
                new_row[col] = val
            cleaned_rows.append(new_row)
        return cleaned_rows, sweep_hits

    @staticmethod
    def _bucket_financial(text: str) -> str:
        try:
            num = float(text.replace(",", ""))
        except ValueError:
            return "[REDACTED]"
        if num < 10_000:
            return "0 - 10K"
        if num < 100_000:
            return "10K - 100K"
        if num < 500_000:
            return "100K - 500K"
        if num < 2_000_000:
            return "500K - 2M"
        return "2M+"

    @staticmethod
    def _partial_mask(text: str, column_name: str) -> str:
        col = column_name.strip('"').lower()
        digits = re.sub(r"\D", "", text)

        if "card" in col or (13 <= len(digits) <= 19 and re.match(r"^[\d\s-]+$", text)):
            if len(digits) >= 8:
                return f"{digits[:4]}-****-****-{digits[-4:]}"
            return "****"

        if "email" in col or ("@" in text and "." in text.split("@")[-1]):
            local, _, domain = text.partition("@")
            prefix = local[0] if local else "*"
            return f"{prefix}***@{domain}"

        if "phone" in col or (len(digits) >= 10 and re.match(r"^[+\d\s()-]+$", text)):
            return f"******{digits[-4:]}"

        if "name" in col:
            parts = text.split()
            return " ".join(f"{p[0]}***" if len(p) > 1 else "*" for p in parts)

        if "account" in col:
            return f"****{text[-4:]}" if len(text) > 4 else "****"

        if "addr" in col:
            parts = [p.strip() for p in text.split(",") if p.strip()]
            return f"***, {parts[-1]}" if len(parts) > 1 else "[PARTIAL_ADDR]"

        if len(text) <= 4:
            return "****"
        return f"{text[0]}***{text[-2:]}"
