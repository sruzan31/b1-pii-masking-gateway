"""Ephemeral in-memory short-TTL token vault (never persisted to disk)."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass


@dataclass
class _TokenEntry:
    raw_value: str
    expires_at: float


class EphemeralTokenVault:
    """Short-TTL RAM-only token-to-value mapping with explicit expiry and purge counters."""

    def __init__(self, ttl_seconds: int = 300) -> None:
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._value_to_token: dict[str, str] = {}
        self._token_to_entry: dict[str, _TokenEntry] = {}
        self.total_issued = 0
        self.total_purged = 0

    def set_ttl(self, ttl_seconds: int) -> None:
        with self._lock:
            self.ttl_seconds = ttl_seconds

    def tokenize(self, value: str, prefix: str = "TOK") -> str:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            existing = self._value_to_token.get(value)
            if existing:
                entry = self._token_to_entry.get(existing)
                if entry and entry.expires_at > now:
                    return existing
            token = f"{prefix}_{secrets.token_hex(6).upper()}"
            self._value_to_token[value] = token
            self._token_to_entry[token] = _TokenEntry(
                raw_value=value, expires_at=now + self.ttl_seconds
            )
            self.total_issued += 1
            return token

    def purge_expired(self) -> int:
        with self._lock:
            return self._purge_expired_locked(time.monotonic())

    def _purge_expired_locked(self, now: float) -> int:
        expired = [tok for tok, entry in self._token_to_entry.items() if entry.expires_at <= now]
        for tok in expired:
            entry = self._token_to_entry.pop(tok)
            if self._value_to_token.get(entry.raw_value) == tok:
                self._value_to_token.pop(entry.raw_value, None)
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
