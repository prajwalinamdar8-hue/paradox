"""HTTP Router for Privacy Governance Control Room & APIs."""
import json
import os
from typing import Any, Optional
from .consent import (
    get_audit_log,
    get_user_consents,
    process_consent_manager_webhook,
    publish_policy_update,
    set_user_consent,
    simulate_audit_tamper,
    verify_audit_log_integrity,
)
from .db import reset_demo_data
from .erasure import (
    discover_user_footprint,
    execute_smart_erasure,
    get_latest_certificate,
    get_retention_policy,
    render_certificate_html,
    send_retention_advance_notice,
    trigger_retention_expiry,
)

DASHBOARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")


def _read_json_body(handler: Any) -> dict:
    length = int(handler.headers.get("Content-Length", "0") or "0")
    if length <= 0:
        return {}
    raw = handler.rfile.read(length).decode("utf-8")
    return json.loads(raw) if raw.strip() else {}


def _send_html(handler: Any, code: int, html_text: str) -> None:
    b = html_text.encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.end_headers()
    handler.wfile.write(b)


def handle_privacy_get(handler: Any) -> bool:
    """Returns True if the request was handled by the privacy router."""
    raw_path = handler.path
    path_only = raw_path.split("?")[0]
    query = raw_path.split("?", 1)[1] if "?" in raw_path else ""
    parts = path_only.strip("/").split("/") if path_only.strip("/") else []

    if path_only in ("/", "/dashboard"):
        with open(DASHBOARD_PATH, "r", encoding="utf-8") as f:
            _send_html(handler, 200, f.read())
        return True

    if parts[:2] != ["api", "privacy"]:
        return False

    try:
        if parts == ["api", "privacy", "consents"] or (
            len(parts) == 4 and parts[:3] == ["api", "privacy", "consents"]
        ):
            uid = parts[3] if len(parts) == 4 else "user_402"
            handler.out(200, {"user_id": uid, "consents": get_user_consents(uid)})
            return True

        if parts == ["api", "privacy", "audit"]:
            uid: Optional[str] = None
            for kv in query.split("&"):
                if kv.startswith("user_id="):
                    uid = kv.split("=", 1)[1]
            handler.out(200, {"entries": get_audit_log(user_id=uid)})
            return True

        if parts == ["api", "privacy", "audit", "verify"]:
            handler.out(200, verify_audit_log_integrity())
            return True

        if len(parts) == 4 and parts[:3] == ["api", "privacy", "footprint"]:
            handler.out(200, discover_user_footprint(parts[3]))
            return True

        if len(parts) == 4 and parts[:3] == ["api", "privacy", "retention"]:
            handler.out(200, get_retention_policy(parts[3]))
            return True

        if len(parts) == 4 and parts[:3] == ["api", "privacy", "certificate"]:
            cert = get_latest_certificate(parts[3])
            if not cert:
                if "format=html" in query:
                    _send_html(
                        handler,
                        404,
                        f"<html><body style='font-family:system-ui;background:#0b1120;color:#e2e8f0;padding:32px'>"
                        f"<h2>No Erasure Certificate Found</h2>"
                        f"<p>User <code>{parts[3]}</code> has not been erased yet. Run <strong>Execute On-Demand Erasure</strong> or <strong>Trigger Retention Expiry</strong> first.</p>"
                        f"</body></html>",
                    )
                else:
                    handler.out(404, {"error": "No erasure certificate found", "user_id": parts[3], "hint": "Run erasure first to generate a certificate."})
                return True
            if "format=html" in query:
                _send_html(handler, 200, render_certificate_html(cert))
            elif "download=1" in query or "download=true" in query:
                b = json.dumps(cert, indent=2).encode("utf-8")
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json; charset=utf-8")
                handler.send_header("Content-Disposition", f'attachment; filename="erasure_certificate_{parts[3]}.json"')
                handler.end_headers()
                handler.wfile.write(b)
            else:
                handler.out(200, cert)
            return True

        handler.out(404, {"error": "Privacy endpoint not found"})
        return True
    except Exception as exc:
        handler.out(400, {"error": str(exc)})
        return True


def handle_privacy_post(handler: Any) -> bool:
    """Returns True if the request was handled by the privacy router."""
    path_only = handler.path.split("?")[0]
    parts = path_only.strip("/").split("/") if path_only.strip("/") else []

    if parts == ["api", "consent-manager", "webhook"]:
        try:
            body = _read_json_body(handler)
            handler.out(200, process_consent_manager_webhook(body))
        except Exception as exc:
            handler.out(400, {"error": str(exc)})
        return True

    if parts[:2] != ["api", "privacy"]:
        return False

    try:
        if len(parts) == 4 and parts[:3] == ["api", "privacy", "consents"]:
            body = _read_json_body(handler)
            res = set_user_consent(
                user_id=parts[3],
                data_field=body["data_field"],
                purpose=body["purpose"],
                granted=bool(body["granted"]),
            )
            handler.out(200, res)
            return True

        if parts == ["api", "privacy", "audit", "tamper-demo"]:
            handler.out(200, simulate_audit_tamper())
            return True

        if parts == ["api", "privacy", "policy", "publish"]:
            body = _read_json_body(handler)
            handler.out(200, publish_policy_update(body.get("version", "v2.0")))
            return True

        if parts == ["api", "privacy", "reset-demo"]:
            try:
                reset_demo_data()
                handler.out(200, {"reset": True, "message": "Demo database, JSON layers, logs, and user_402 governance state reset cleanly from snapshot."})
            except Exception as reset_exc:
                handler.out(500, {"reset": False, "error": f"Reset failed: {reset_exc}"})
            return True

        if len(parts) == 4 and parts[:3] == ["api", "privacy", "erasure"]:
            res = execute_smart_erasure(parts[3], trigger_type="on_demand")
            handler.out(200, res)
            return True

        if len(parts) == 5 and parts[:3] == ["api", "privacy", "retention"] and parts[4] == "notice":
            handler.out(200, send_retention_advance_notice(parts[3]))
            return True

        if len(parts) == 5 and parts[:3] == ["api", "privacy", "retention"] and parts[4] == "expire":
            handler.out(200, trigger_retention_expiry(parts[3]))
            return True

        handler.out(404, {"error": "Privacy endpoint not found"})
        return True
    except Exception as exc:
        handler.out(400, {"error": str(exc)})
        return True
