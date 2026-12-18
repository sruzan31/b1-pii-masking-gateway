"""Server-side identity & role resolver (rejects bare client-supplied role overrides)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class AuthenticationError(PermissionError):
    """Raised when caller credentials are missing, invalid, or expired."""

    def __init__(self, message: str, reason_code: str = "AUTH_REQUIRED") -> None:
        super().__init__(message)
        self.reason_code = reason_code


@dataclass(frozen=True)
class AuthenticatedCaller:
    actor: str
    role: str
    tenant_id: str
    auth_method: str


class AuthResolver:
    """Resolves caller identity & role strictly from server-side store or signed tokens."""

    def __init__(self, users_path: Path | str, signing_secret: str | None = None) -> None:
        self.users_path = Path(users_path)
        self._secret = (
            signing_secret
            or os.environ.get("B1_AUTH_SECRET")
            or "b1gate-dev-auth-signing-secret-2026"
        ).encode("utf-8")
        self._api_keys: dict[str, dict[str, str]] = {}
        self.reload()

    def reload(self) -> None:
        with self.users_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        self._api_keys = dict(data.get("users", {}))

    def issue_signed_token(self, actor: str, role: str, tenant_id: str = "saffron_in", ttl_seconds: int = 3600) -> str:
        payload = {
            "actor": actor,
            "role": role,
            "tenant_id": tenant_id,
            "exp": int(time.time()) + ttl_seconds,
        }
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"b1.{payload_b64}.{sig}"

    def verify_signed_token(self, token: str) -> AuthenticatedCaller:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "b1":
            raise AuthenticationError("Malformed signed session token.", "AUTH_INVALID_TOKEN")
        _, payload_b64, sig = parts
        expected_sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise AuthenticationError("Invalid token signature.", "AUTH_BAD_SIGNATURE")
        try:
            payload: dict[str, Any] = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")))
        except Exception as exc:
            raise AuthenticationError("Corrupt token payload.", "AUTH_INVALID_TOKEN") from exc
        if int(payload.get("exp", 0)) < int(time.time()):
            raise AuthenticationError("Session token expired.", "AUTH_EXPIRED")
        return AuthenticatedCaller(
            actor=str(payload["actor"]),
            role=str(payload["role"]),
            tenant_id=str(payload.get("tenant_id", "saffron_in")),
            auth_method="signed_token",
        )

    def authenticate(
        self,
        *,
        authorization: str | None = None,
        api_key: str | None = None,
        claimed_role: str | None = None,
    ) -> AuthenticatedCaller:
        """Authenticate caller and reject any unauthenticated or mismatched role claim."""
        caller: AuthenticatedCaller | None = None

        if api_key and api_key in self._api_keys:
            rec = self._api_keys[api_key]
            caller = AuthenticatedCaller(
                actor=rec["actor"],
                role=rec["role"],
                tenant_id=rec.get("tenant_id", "saffron_in"),
                auth_method="api_key",
            )
        elif authorization:
            scheme, _, token = authorization.partition(" ")
            if scheme.lower() == "bearer" and token:
                if token in self._api_keys:
                    rec = self._api_keys[token]
                    caller = AuthenticatedCaller(
                        actor=rec["actor"],
                        role=rec["role"],
                        tenant_id=rec.get("tenant_id", "saffron_in"),
                        auth_method="bearer_key",
                    )
                else:
                    caller = self.verify_signed_token(token)

        if caller is None:
            raise AuthenticationError(
                "Missing or invalid server-side credentials (API key or signed Bearer token required).",
                "AUTH_REQUIRED",
            )

        if claimed_role and claimed_role != caller.role:
            raise AuthenticationError(
                f"Role override rejected: caller '{caller.actor}' is '{caller.role}', cannot claim '{claimed_role}'.",
                "ROLE_OVERRIDE_BLOCKED",
            )

        return caller
