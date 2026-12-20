"""Active Middleware Enforcement for Seed App API Routes."""
from typing import Any, Dict, List, Optional, Tuple
from .consent import append_audit_entry, get_consent_record
from .db import get_active_notice_version, get_conn


def is_user_erased(user_id: str) -> bool:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT name FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row and str(row["name"]).startswith("ANONYMIZED_"):
            return True
        cert = conn.execute(
            "SELECT certificate_id FROM erasure_certificates WHERE user_id = ? LIMIT 1",
            (user_id,),
        ).fetchone()
        return cert is not None
    finally:
        conn.close()


def check_marketing_send(user_id: str) -> Tuple[bool, int, Optional[Dict[str, Any]]]:
    """Intercepts POST /api/marketing/send/<id>.

    Returns (allowed, status_code, error_payload).
    """
    conn = get_conn()
    try:
        user = conn.execute("SELECT id, name, phone FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()

    if not user:
        return False, 404, {"error": "User not found", "user_id": user_id}

    if is_user_erased(user_id) or str(user["name"]).startswith("ANONYMIZED_"):
        reason = f"Blocked: User {user_id} has been anonymized/erased under privacy governance."
        append_audit_entry(
            user_id=user_id,
            data_field="phone",
            purpose="marketing_sms",
            action="BLOCKED_ACTION",
            details=f"POST /api/marketing/send/{user_id} blocked (user erased)",
        )
        return False, 403, {
            "blocked": True,
            "reason": reason,
            "user_id": user_id,
            "data_field": "phone",
            "purpose": "marketing_sms",
            "policy": "erasure_enforced",
        }

    rec = get_consent_record(user_id, "phone", "marketing_sms")
    active_ver = get_active_notice_version()
    if rec.get("requires_reconsent") and rec.get("granted"):
        reason = (
            f"Blocked by Privacy Middleware: {user_id} consented under notice {rec.get('notice_version')}, "
            f"but active notice is {active_ver}. Re-consent required."
        )
        append_audit_entry(
            user_id=user_id,
            data_field="phone",
            purpose="marketing_sms",
            action="BLOCKED_ACTION",
            details=f"POST /api/marketing/send/{user_id} blocked (re-consent required for {active_ver})",
        )
        return False, 403, {
            "blocked": True,
            "reason": reason,
            "user_id": user_id,
            "data_field": "phone",
            "purpose": "marketing_sms",
            "notice_version": rec.get("notice_version"),
            "active_notice_version": active_ver,
            "policy": "notice_version_reconsent_gate",
        }

    if not rec.get("granted"):
        reason = f"Blocked by Privacy Middleware: {user_id} withdrew consent for phone -> marketing_sms."
        append_audit_entry(
            user_id=user_id,
            data_field="phone",
            purpose="marketing_sms",
            action="BLOCKED_ACTION",
            details=f"POST /api/marketing/send/{user_id} actively blocked (consent withdrawn)",
        )
        return False, 403, {
            "blocked": True,
            "reason": reason,
            "user_id": user_id,
            "data_field": "phone",
            "purpose": "marketing_sms",
            "policy": "granular_consent_kill_switch",
        }

    return True, 200, None


def filter_admin_export(table: str, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Redacts PII in /api/admin/export for users who withdrew admin_export consent."""
    conn = get_conn()
    try:
        withdrawn_rows = conn.execute(
            "SELECT user_id FROM consents WHERE data_field = 'support_history' AND purpose = 'admin_export' AND granted = 0"
        ).fetchall()
        withdrawn_users = {r["user_id"] for r in withdrawn_rows}
    finally:
        conn.close()

    if not withdrawn_users:
        return rows

    filtered = []
    for row in rows:
        item = dict(row)
        uid = item.get("id") if table == "users" else item.get("user_id")
        if uid in withdrawn_users:
            if table == "users":
                for f in ("name", "email", "phone", "dob", "address", "city", "pincode"):
                    if f in item:
                        item[f] = "REDACTED_NO_CONSENT"
            elif table == "orders":
                for f in ("ship_address", "ship_phone"):
                    if f in item:
                        item[f] = "REDACTED_NO_CONSENT"
            elif table == "tickets":
                if "message" in item:
                    item["message"] = "REDACTED_NO_CONSENT"
        filtered.append(item)
    return filtered
