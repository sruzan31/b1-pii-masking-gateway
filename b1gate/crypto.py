"""Keyed HMAC-SHA256 hashing, partial formatters, and collision-free scoped token vault."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from .scanner import PolicyScanner


@dataclass
class _TokenEntry:
    raw_value: str
    expires_at: float


class ScopedTokenVault:
    """Collision-free per-session RAM token vault using 96-bit CSPRNG tokens + TTL."""

    def __init__(self, ttl_seconds: int = 300) -> None:
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._scoped_to_token: dict[tuple[str, str], str] = {}
        self._token_to_entry: dict[str, tuple[tuple[str, str], _TokenEntry]] = {}
        self.total_issued = 0
        self.total_purged = 0

    def set_ttl(self, ttl_seconds: int) -> None:
        with self._lock:
            self.ttl_seconds = ttl_seconds

    def tokenize(self, value: str, session_id: str = "default") -> str:
        now = time.monotonic()
        key = (session_id, value)
        with self._lock:
            self._purge_expired_locked(now)
            existing = self._scoped_to_token.get(key)
            if existing:
                rec = self._token_to_entry.get(existing)
                if rec and rec[1].expires_at > now:
                    return existing
            # 12 bytes = 96 bits -> collision-free across millions of rows
            token = f"TOK_{secrets.token_urlsafe(12)}"
            self._scoped_to_token[key] = token
            self._token_to_entry[token] = (
                key,
                _TokenEntry(raw_value=value, expires_at=now + self.ttl_seconds),
            )
            self.total_issued += 1
            return token

    def purge_expired(self) -> int:
        with self._lock:
            return self._purge_expired_locked(time.monotonic())

    def _purge_expired_locked(self, now: float) -> int:
        expired = [tok for tok, (_, entry) in self._token_to_entry.items() if entry.expires_at <= now]
        for tok in expired:
            key, _ = self._token_to_entry.pop(tok)
            if self._scoped_to_token.get(key) == tok:
                self._scoped_to_token.pop(key, None)
        self.total_purged += len(expired)
        return len(expired)

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._purge_expired_locked(time.monotonic())
            return {
                "active_tokens": len(self._token_to_entry),
                "total_issued": self.total_issued,
                "total_purged": self.total_purged,
                "ttl_seconds": self.ttl_seconds,
            }


class CryptoMasker:
    """Applies keyed HMAC-SHA256, collision-free tokenization, partial masks, and outbound sweeps."""

    def __init__(self, scanner: PolicyScanner, vault: ScopedTokenVault, pepper: str | None = None) -> None:
        self.scanner = scanner
        self.vault = vault
        self._pepper = (
            pepper
            or os.environ.get("B1_HMAC_PEPPER")
            or "b1gate-saffron-server-pepper-zenith26"
        ).encode("utf-8")

    def keyed_hmac(self, value: str, tenant_id: str = "saffron_in") -> str:
        msg = f"{tenant_id}|{value}".encode("utf-8")
        digest = hmac.new(self._pepper, msg, hashlib.sha256).hexdigest()[:20].upper()
        return f"PSEUDO_{digest}"

    def mask_value(
        self,
        value: Any,
        *,
        column_name: str,
        action: str,
        session_id: str = "default",
        tenant_id: str = "saffron_in",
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
            return self.keyed_hmac(text, tenant_id=tenant_id)
        if action == "TOKENIZE":
            return self.vault.tokenize(text, session_id=session_id)
        if action == "BUCKET":
            return self._bucket_financial(text)
        if action == "PARTIAL":
            return self._partial_mask(text, column_name)
        if action == "FREE_TEXT_SCRUB":
            return self.scrub_free_text(text)
        return "[REDACTED]"

    def scrub_free_text(self, text: str) -> str:
        scrubbed = text
        for pat in self.scanner.compiled_patterns:
            scrubbed = pat.regex.sub(f"[{pat.name}_REDACTED]", scrubbed)
        return scrubbed

    def outbound_leak_sweep(
        self,
        rows: list[dict[str, Any]],
        role: str,
        column_actions: dict[str, str],
    ) -> tuple[list[dict[str, Any]], int]:
        if role == "Admin":
            return rows, 0
        hits = 0
        cleaned: list[dict[str, Any]] = []
        for row in rows:
            out_row: dict[str, Any] = {}
            for col, val in row.items():
                if isinstance(val, str) and val and column_actions.get(col) != "PARTIAL":
                    if not (
                        val.startswith("PSEUDO_")
                        or val.startswith("TOK_")
                        or val in {"[REDACTED]", "[BLOCKED]"}
                    ):
                        swept = self.scrub_free_text(val)
                        if swept != val:
                            hits += 1
                            val = swept
                out_row[col] = val
            cleaned.append(out_row)
        return cleaned, hits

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
            return f"{digits[:4]}-****-****-{digits[-4:]}" if len(digits) >= 8 else "****"
        if "email" in col or ("@" in text and "." in text.split("@")[-1]):
            local, _, domain = text.partition("@")
            return f"{local[0] if local else '*'}***@{domain}"
        if "phone" in col or (len(digits) >= 10 and re.match(r"^[+\d\s()-]+$", text)):
            return f"******{digits[-4:]}"
        if "name" in col:
            return " ".join(f"{p[0]}***" if len(p) > 1 else "*" for p in text.split())
        if "account" in col:
            return f"****{text[-4:]}" if len(text) > 4 else "****"
        if "addr" in col:
            parts = [p.strip() for p in text.split(",") if p.strip()]
            return f"***, {parts[-1]}" if len(parts) > 1 else "[PARTIAL_ADDR]"
        return "****" if len(text) <= 4 else f"{text[0]}***{text[-2:]}"
