"""FastAPI server for b1gate (portable paths, server-side auth, 403 policy enforcement)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .auth import AuthenticationError
from .backends.postgres_backend import PostgresBackend
from .backends.sqlite_backend import SQLiteBackend
from .gateway import B1Gateway, PolicyDeniedError

PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent
DATA_DIR = Path(os.environ.get("B1_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.environ.get("B1_DB_PATH", DATA_DIR / "saffron_bank.db"))
CONFIG_DIR = Path(os.environ.get("B1_CONFIG_DIR", BASE_DIR / "config"))
AUDIT_LOG = Path(os.environ.get("B1_AUDIT_LOG", BASE_DIR / "logs" / "b1gate_audit.jsonl"))
STATIC_DIR = BASE_DIR / "static"


def _build_backends() -> dict[str, Any]:
    if not DB_PATH.exists():
        from src.seed_data import seed_all

        seed_all(BASE_DIR)
    backends: dict[str, Any] = {"sqlite": SQLiteBackend(DB_PATH)}
    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if pg_dsn:
        try:
            backends["postgres"] = PostgresBackend(pg_dsn)
        except Exception:
            pass
    return backends


gateway = B1Gateway(
    config_dir=CONFIG_DIR,
    audit_log_path=AUDIT_LOG,
    backends=_build_backends(),
)

app = FastAPI(title="b1gate — Saffron Bank Zero-Trust PII Masking Gateway")
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class QueryRequest(BaseModel):
    sql: str
    backend: str = "sqlite"
    purpose: Optional[str] = None
    claimed_role: Optional[str] = None


class CompareRequest(BaseModel):
    sql: str
    backend: str = "sqlite"
    api_keys: list[str]


class TwistRequest(BaseModel):
    column: str = "card_ref"
    action: str = "REDACT"


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "backends": list(gateway.backends.keys()), "engine": "b1gate-ast"}


@app.post("/api/query")
def run_query(
    req: QueryRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(
            authorization=authorization,
            api_key=x_api_key,
            claimed_role=req.claimed_role,
        )
    except AuthenticationError as exc:
        raise HTTPException(status_code=401 if exc.reason_code == "AUTH_REQUIRED" else 403, detail={"error": str(exc), "reason_code": exc.reason_code})

    try:
        res = gateway.execute_query(
            caller=caller,
            sql=req.sql,
            backend_name=req.backend,
            purpose=req.purpose,
        )
        return res.to_dict()
    except PolicyDeniedError as exc:
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.post("/api/compare")
def compare_roles(req: CompareRequest) -> dict[str, Any]:
    callers = []
    for key in req.api_keys:
        try:
            callers.append(gateway.auth.authenticate(api_key=key))
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    try:
        return gateway.compare_roles(callers=callers, sql=req.sql, backend_name=req.backend)
    except PolicyDeniedError as exc:
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.get("/api/integrity")
def integrity(backend: str = "sqlite") -> dict[str, Any]:
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")
    return {"backend": backend, "snapshot": gateway.backends[backend].table_integrity_snapshot()}


@app.get("/api/audit")
def get_audit(limit: int = 30) -> dict[str, Any]:
    ok, count = gateway.audit.verify_chain()
    return {"chain_valid": ok, "total_entries": count, "entries": gateway.audit.read_recent(limit=limit)}


@app.get("/api/vault/stats")
def vault_stats() -> dict[str, int]:
    return gateway.vault.stats()


@app.post("/api/policies/reload")
def reload_policies(x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    return {"reloaded": True, **gateway.reload_policies()}


@app.post("/api/twist/apply")
def apply_live_twist(req: TwistRequest, x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})

    policy_path = CONFIG_DIR / "masking_policy.json"
    with policy_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["roles"]["Support"].setdefault("column_overrides", {})[req.column] = req.action
    with policy_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    info = gateway.reload_policies()
    return {"twist_applied": True, "column": req.column, "action": req.action, **info}
