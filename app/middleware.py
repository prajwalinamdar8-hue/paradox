"""ConsentGuard FastAPI Middleware:
1. Enforces granular field/purpose consent before protected actions (returns 403 if withdrawn).
2. Records data access events and evaluates breach detection rules in real time.
Guidance only, not legal advice.
"""

import re
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.breach_engine import record_and_evaluate_access
from app.config import GUIDANCE_LABEL
from app.consent_engine import check_consent
from app.db import get_connection

# Route patterns -> (field, purpose) required by ConsentGuard
CONSENT_ROUTE_RULES: list[tuple[re.Pattern[str], tuple[str, str]]] = [
    (re.compile(r"^/shop/users/([^/]+)/send-promo$"), ("email", "marketing")),
    (re.compile(r"^/shop/users/([^/]+)/send-order-update$"), ("email", "order_updates")),
    (re.compile(r"^/shop/users/([^/]+)/delivery-sms$"), ("phone", "delivery")),
    (re.compile(r"^/shop/users/([^/]+)/track-location$"), ("location", "analytics")),
]


class ConsentGuardMiddleware(BaseHTTPMiddleware):
    """Middleware that enforces consent and logs personal data access for breach detection."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        # 1. Pre-execution consent enforcement for protected /shop/ actions
        for pattern, (field, purpose) in CONSENT_ROUTE_RULES:
            match = pattern.match(path)
            if match:
                user_id = match.group(1)
                conn = get_connection()
                try:
                    allowed = check_consent(conn, user_id=user_id, field=field, purpose=purpose)
                finally:
                    conn.close()

                if not allowed:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "guidance_notice": GUIDANCE_LABEL,
                            "detail": (
                                f"Action blocked by ConsentGuard middleware: "
                                f"consent for {field}/{purpose} is withdrawn or user {user_id} is erased."
                            ),
                            "blocked_by": "ConsentGuardMiddleware",
                            "user_id": user_id,
                            "required_consent": {"field": field, "purpose": purpose},
                        },
                    )

        # Initialize access metadata holder on request.state
        request.state.cg_access = None

        response = await call_next(request)

        # 2. Post-execution access logging & breach detection for /shop/ endpoints
        cg_access = getattr(request.state, "cg_access", None)
        if cg_access and response.status_code < 400:
            actor = request.headers.get("X-Actor", "web_app_service")
            sim_hour_raw = request.headers.get("X-Simulated-Hour")
            sim_hour = int(sim_hour_raw) if sim_hour_raw is not None and sim_hour_raw.isdigit() else None

            conn = get_connection()
            try:
                eval_result = record_and_evaluate_access(
                    conn=conn,
                    actor=actor,
                    endpoint=path,
                    method=request.method,
                    user_ids=cg_access.get("user_ids", []),
                    fields=cg_access.get("fields", []),
                    row_count=cg_access.get("row_count", 0),
                    is_export=bool(cg_access.get("is_export", False)),
                    simulated_hour_utc=sim_hour,
                )
                if eval_result.get("incident"):
                    response.headers["X-ConsentGuard-Incident"] = eval_result["incident"]["incident_id"]
            finally:
                conn.close()

        return response
