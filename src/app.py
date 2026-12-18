"""FastAPI server for Saffron Bank (BFSI-01) Jury Demo UI & Gateway API."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.backends.pg_backend import PostgresBackend
from src.backends.sqlite_backend import SQLiteBackend
from src.gateway import ZeroTrustGateway
from src.seed_data import seed_all
from src.sql_guard import SQLValidationError

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DB = BASE_DIR / "data" / "saffron_bank.db"
CONFIG_DIR = BASE_DIR / "config"
LOG_PATH = BASE_DIR / "logs" / "audit_trail.jsonl"
STATIC_DIR = BASE_DIR / "static"

# Ensure synthetic DB exists on startup
if not DATA_DB.exists():
    seed_all(BASE_DIR, pg_dsn=os.environ.get("SAFFRON_PG_DSN"))

backends: dict[str, Any] = {"sqlite": SQLiteBackend(DATA_DB)}
pg_dsn = os.environ.get("SAFFRON_PG_DSN")
if pg_dsn:
    try:
        backends["postgres"] = PostgresBackend(pg_dsn)
    except Exception:
        pass

gateway = ZeroTrustGateway(
    config_dir=CONFIG_DIR,
    audit_log_path=LOG_PATH,
    backends=backends,
)

app = FastAPI(title="Saffron Bank Zero-Trust PII Masking Gateway (BFSI-01)")
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class QueryRequest(BaseModel):
    sql: str
    role: str = "Support"
    actor: str = "jury_demo"
    backend: str = "sqlite"
    purpose: Optional[str] = None


class CompareRequest(BaseModel):
    sql: str
    backend: str = "sqlite"


class TwistRequest(BaseModel):
    role: str = "Support"
    column: str = "card_ref"
    action: str = "REDACT"


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "backends": list(gateway.backends.keys()),
        "roles": list(gateway.policy_engine.policy_config.get("roles", {}).keys()),
    }


@app.post("/api/query")
def run_query(req: QueryRequest) -> dict[str, Any]:
    try:
        res = gateway.execute_query(
            sql=req.sql,
            role=req.role,
            actor=req.actor,
            backend_name=req.backend,
            purpose=req.purpose,
        )
        return res.to_dict()
    except SQLValidationError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.post("/api/compare")
def compare_roles(req: CompareRequest) -> dict[str, Any]:
    try:
        return gateway.compare_roles(sql=req.sql, backend_name=req.backend)
    except SQLValidationError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.get("/api/integrity")
def integrity(backend: str = "sqlite") -> dict[str, Any]:
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")
    return {
        "backend": backend,
        "snapshot": gateway.backends[backend].table_integrity_snapshot(),
    }


@app.get("/api/audit")
def get_audit(limit: int = 30) -> dict[str, Any]:
    ok, count = gateway.audit_logger.verify_chain()
    return {
        "chain_valid": ok,
        "total_entries": count,
        "entries": gateway.audit_logger.read_recent(limit=limit),
    }


@app.get("/api/vault/stats")
def vault_stats() -> dict[str, int]:
    return gateway.token_vault.stats()


@app.post("/api/policies/reload")
def reload_policies() -> dict[str, Any]:
    return {"reloaded": True, **gateway.reload_policies()}


@app.post("/api/twist/apply")
def apply_live_twist(req: TwistRequest) -> dict[str, Any]:
    """2-Minute Live Twist Drill: update masking_policy.json on the fly and hot-reload."""
    policy_path = CONFIG_DIR / "masking_policy.json"
    with policy_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)

    if req.role not in cfg.get("roles", {}):
        raise HTTPException(status_code=400, detail=f"Unknown role '{req.role}'")

    cfg["roles"][req.role].setdefault("column_overrides", {})[req.column] = req.action
    with policy_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)

    info = gateway.reload_policies()
    return {"twist_applied": True, "role": req.role, "column": req.column, "action": req.action, **info}
