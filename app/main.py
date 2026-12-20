"""ConsentGuard FastAPI Application Entrypoint.
Guidance only, not legal advice.
"""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.breach_engine import list_access_logs, list_incidents
from app.config import DB_PATH, GUIDANCE_LABEL
from app.consent_engine import (
    get_consent_log,
    get_consent_matrix,
    set_consent,
    tamper_log_entry_for_demo,
    verify_consent_chain,
)
from app.crypto_utils import ensure_keypair
from app.db import get_connection, init_db
from app.erasure_engine import (
    advance_simulated_time,
    erase_user_data,
    get_erasure_certificate,
    get_retention_status,
    list_erasure_certificates,
    load_data_map,
    purge_expired_fields,
    render_certificate_html,
)
from app.middleware import ConsentGuardMiddleware
from app.seed_app import router as shop_router
from seed import seed_all

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_keypair()
    init_db()
    # Auto-seed if database is empty on first boot
    conn = get_connection()
    try:
        count = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
    finally:
        conn.close()
    if count == 0:
        seed_all(reset=False)
    yield


app = FastAPI(
    title="ConsentGuard",
    description=f"Privacy governance middleware and dashboard. {GUIDANCE_LABEL}.",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(ConsentGuardMiddleware)
app.include_router(shop_router)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ConsentToggleRequest(BaseModel):
    user_id: str
    field: str
    purpose: str
    granted: bool
    actor: str = "dashboard_user"


class AdvanceTimeRequest(BaseModel):
    days: int


class EraseRequest(BaseModel):
    mode: str = "tombstone"
    reason: str = "user_erasure_request"


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    return RedirectResponse(url="/static/index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "status": "ok",
        "db_path": str(DB_PATH),
    }


# ---------------- CONSENT ENGINE ---------------- #


@app.get("/api/consent/matrix")
def api_consent_matrix() -> dict[str, Any]:
    conn = get_connection()
    try:
        return get_consent_matrix(conn)
    finally:
        conn.close()


@app.post("/api/consent")
def api_set_consent(body: ConsentToggleRequest) -> dict[str, Any]:
    conn = get_connection()
    try:
        return set_consent(
            conn=conn,
            user_id=body.user_id,
            field=body.field,
            purpose=body.purpose,
            granted=body.granted,
            actor=body.actor,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        conn.close()


@app.get("/api/consent/log")
def api_consent_log(limit: int = 50) -> dict[str, Any]:
    conn = get_connection()
    try:
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "entries": get_consent_log(conn, limit=limit),
        }
    finally:
        conn.close()


@app.get("/api/consent/verify")
def api_verify_chain() -> dict[str, Any]:
    conn = get_connection()
    try:
        return verify_consent_chain(conn)
    finally:
        conn.close()


@app.post("/api/consent/tamper-demo")
def api_tamper_demo() -> dict[str, Any]:
    conn = get_connection()
    try:
        return tamper_log_entry_for_demo(conn)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        conn.close()


# ---------------- ERASURE & RETENTION ENGINE ---------------- #


@app.get("/api/erasure/data-map")
def api_data_map() -> dict[str, Any]:
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "data_map": load_data_map(),
    }


@app.post("/api/erasure/erase/{user_id}")
def api_erase_user(user_id: str, body: EraseRequest | None = None) -> dict[str, Any]:
    req = body or EraseRequest()
    conn = get_connection()
    try:
        return erase_user_data(conn, user_id=user_id, mode=req.mode, reason=req.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    finally:
        conn.close()


@app.get("/api/erasure/certificates")
def api_list_certificates() -> dict[str, Any]:
    conn = get_connection()
    try:
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "certificates": list_erasure_certificates(conn),
        }
    finally:
        conn.close()


@app.get("/api/erasure/certificates/{certificate_id}")
def api_get_certificate(certificate_id: str) -> dict[str, Any]:
    conn = get_connection()
    try:
        cert = get_erasure_certificate(conn, certificate_id)
        if cert is None:
            raise HTTPException(status_code=404, detail="Certificate not found")
        return cert
    finally:
        conn.close()


@app.get("/api/erasure/certificates/{certificate_id}/html", response_class=HTMLResponse)
def api_get_certificate_html(certificate_id: str) -> HTMLResponse:
    conn = get_connection()
    try:
        cert = get_erasure_certificate(conn, certificate_id)
        if cert is None:
            raise HTTPException(status_code=404, detail="Certificate not found")
        return HTMLResponse(content=render_certificate_html(cert))
    finally:
        conn.close()


@app.get("/api/retention/status")
def api_retention_status() -> dict[str, Any]:
    conn = get_connection()
    try:
        return get_retention_status(conn)
    finally:
        conn.close()


@app.post("/api/retention/advance")
def api_retention_advance(body: AdvanceTimeRequest) -> dict[str, Any]:
    conn = get_connection()
    try:
        return advance_simulated_time(conn, days=body.days)
    finally:
        conn.close()


@app.post("/api/retention/purge")
def api_retention_purge() -> dict[str, Any]:
    conn = get_connection()
    try:
        return purge_expired_fields(conn)
    finally:
        conn.close()


# ---------------- BREACH DETECTION ---------------- #


@app.get("/api/breach/incidents")
def api_list_incidents() -> dict[str, Any]:
    conn = get_connection()
    try:
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "incidents": list_incidents(conn),
        }
    finally:
        conn.close()


@app.get("/api/breach/access-logs")
def api_list_access_logs(limit: int = 30) -> dict[str, Any]:
    conn = get_connection()
    try:
        return {
            "guidance_notice": GUIDANCE_LABEL,
            "logs": list_access_logs(conn, limit=limit),
        }
    finally:
        conn.close()


# ---------------- DEMO RESET ---------------- #


@app.post("/api/demo/reseed")
def api_demo_reseed() -> dict[str, Any]:
    summary = seed_all(reset=True)
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "status": "reseeded",
        "summary": summary,
    }
