"""Granular Consent Manager & SHA-256 Hash-Chained Audit Log."""
import hashlib
import json
from typing import Any, Dict, List, Optional
from .db import CONSENT_CATALOG, ensure_user_consents, get_active_notice_version, get_conn, utc_now_iso

GENESIS_HASH = "GENESIS"


def compute_entry_hash(
    prev_hash: str,
    user_id: str,
    data_field: str,
    purpose: str,
    action: str,
    timestamp: str,
    details: str,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "user_id": user_id,
        "data_field": data_field,
        "purpose": purpose,
        "action": action,
        "timestamp": timestamp,
        "details": details,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_entry(
    user_id: str,
    data_field: str,
    purpose: str,
    action: str,
    details: str = "",
) -> Dict[str, Any]:
    conn = get_conn()
    try:
        last = conn.execute(
            "SELECT entry_hash FROM consent_audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["entry_hash"] if last else GENESIS_HASH
        ts = utc_now_iso()
        entry_hash = compute_entry_hash(
            prev_hash, user_id, data_field, purpose, action, ts, details
        )
        cur = conn.execute(
            """
            INSERT INTO consent_audit_log
                (user_id, data_field, purpose, action, timestamp, details, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, data_field, purpose, action, ts, details, prev_hash, entry_hash),
        )
        conn.commit()
        return {
            "id": cur.lastrowid,
            "user_id": user_id,
            "data_field": data_field,
            "purpose": purpose,
            "action": action,
            "timestamp": ts,
            "details": details,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
    finally:
        conn.close()


def get_user_consents(user_id: str) -> List[Dict[str, Any]]:
    ensure_user_consents(user_id)
    active_ver = get_active_notice_version()
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT data_field, purpose, granted, notice_version, requires_reconsent, updated_at FROM consents WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        by_key = {(r["data_field"], r["purpose"]): dict(r) for r in rows}
        result = []
        for item in CONSENT_CATALOG:
            key = (item["data_field"], item["purpose"])
            row = by_key.get(key, {})
            result.append(
                {
                    "user_id": user_id,
                    "data_field": item["data_field"],
                    "purpose": item["purpose"],
                    "label": item["label"],
                    "description": item["description"],
                    "granted": bool(row.get("granted", 0)),
                    "notice_version": row.get("notice_version", "v1.0"),
                    "requires_reconsent": bool(row.get("requires_reconsent", 0)),
                    "active_notice_version": active_ver,
                    "updated_at": row.get("updated_at", ""),
                }
            )
        return result
    finally:
        conn.close()


def get_consent_record(user_id: str, data_field: str, purpose: str) -> Dict[str, Any]:
    ensure_user_consents(user_id)
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT granted, notice_version, requires_reconsent FROM consents WHERE user_id = ? AND data_field = ? AND purpose = ?",
            (user_id, data_field, purpose),
        ).fetchone()
        return dict(row) if row else {"granted": 0, "notice_version": "v1.0", "requires_reconsent": 0}
    finally:
        conn.close()


def is_consent_granted(user_id: str, data_field: str, purpose: str) -> bool:
    ensure_user_consents(user_id)
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT granted FROM consents WHERE user_id = ? AND data_field = ? AND purpose = ?",
            (user_id, data_field, purpose),
        ).fetchone()
        return bool(row["granted"]) if row else False
    finally:
        conn.close()


def set_user_consent(
    user_id: str, data_field: str, purpose: str, granted: bool
) -> Dict[str, Any]:
    ensure_user_consents(user_id)
    valid_keys = {(c["data_field"], c["purpose"]) for c in CONSENT_CATALOG}
    if (data_field, purpose) not in valid_keys:
        raise ValueError(f"Unknown consent pair: {data_field} -> {purpose}")

    now = utc_now_iso()
    ver = get_active_notice_version()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO consents (user_id, data_field, purpose, granted, notice_version, requires_reconsent, updated_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(user_id, data_field, purpose)
            DO UPDATE SET granted = excluded.granted, notice_version = excluded.notice_version, requires_reconsent = 0, updated_at = excluded.updated_at
            """,
            (user_id, data_field, purpose, 1 if granted else 0, ver, now),
        )
        conn.commit()
    finally:
        conn.close()

    action = "GRANT" if granted else "WITHDRAW"
    audit = append_audit_entry(
        user_id=user_id,
        data_field=data_field,
        purpose=purpose,
        action=action,
        details=f"User {action.lower()}ed consent for {data_field} -> {purpose} (notice {ver})",
    )
    return {
        "user_id": user_id,
        "data_field": data_field,
        "purpose": purpose,
        "granted": bool(granted),
        "notice_version": ver,
        "requires_reconsent": False,
        "updated_at": now,
        "audit_entry": audit,
    }


def publish_policy_update(version: str = "v2.0") -> Dict[str, Any]:
    """Publishes a new privacy notice version and flags marketing/analytics consents for re-consent."""
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO governance_meta (key, value) VALUES ('active_notice_version', ?)",
            (version,),
        )
        flagged = conn.execute(
            """
            UPDATE consents
            SET requires_reconsent = 1, updated_at = ?
            WHERE purpose IN ('marketing_sms', 'marketing_promotions', 'behavioral_analytics')
              AND notice_version != ?
            """,
            (now, version),
        ).rowcount
        conn.commit()
    finally:
        conn.close()

    audit = append_audit_entry(
        user_id="SYSTEM",
        data_field="privacy_notice",
        purpose="policy_versioning",
        action="POLICY_PUBLISHED",
        details=f"Published notice {version}; flagged {flagged} consent records as RE-CONSENT REQUIRED",
    )
    return {
        "active_notice_version": version,
        "flagged_consents": flagged,
        "audit_entry": audit,
    }


def process_consent_manager_webhook(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Handles signed DPDP Consent Manager webhook notifications."""
    cm_id = payload.get("consent_manager_id", "dpdp_cm_india_01")
    user_id = payload.get("user_id", "user_402")
    data_field = payload.get("data_field", "phone")
    purpose = payload.get("purpose", "marketing_sms")
    action = str(payload.get("action", "WITHDRAW")).upper()
    granted = action == "GRANT"

    ensure_user_consents(user_id)
    now = utc_now_iso()
    ver = get_active_notice_version()
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT INTO consents (user_id, data_field, purpose, granted, notice_version, requires_reconsent, updated_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(user_id, data_field, purpose)
            DO UPDATE SET granted = excluded.granted, notice_version = excluded.notice_version, requires_reconsent = 0, updated_at = excluded.updated_at
            """,
            (user_id, data_field, purpose, 1 if granted else 0, ver, now),
        )
        conn.commit()
    finally:
        conn.close()

    audit_action = f"CM_WEBHOOK_{'GRANT' if granted else 'WITHDRAW'}"
    audit = append_audit_entry(
        user_id=user_id,
        data_field=data_field,
        purpose=purpose,
        action=audit_action,
        details=f"External DPDP Consent Manager ({cm_id}) triggered {action} for {data_field} -> {purpose}",
    )
    return {
        "webhook_processed": True,
        "consent_manager_id": cm_id,
        "user_id": user_id,
        "data_field": data_field,
        "purpose": purpose,
        "granted": granted,
        "audit_entry": audit,
    }


def get_audit_log(user_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        if user_id:
            rows = conn.execute(
                "SELECT * FROM consent_audit_log WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM consent_audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def verify_audit_log_integrity() -> Dict[str, Any]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM consent_audit_log ORDER BY id ASC"
        ).fetchall()
        total = len(rows)
        expected_prev = GENESIS_HASH
        for idx, r in enumerate(rows):
            if r["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "total_entries": total,
                    "checked_entries": idx + 1,
                    "tampered_row_id": r["id"],
                    "reason": f"Hash chain broken at row #{r['id']}: prev_hash mismatch",
                }
            recomputed = compute_entry_hash(
                r["prev_hash"],
                r["user_id"],
                r["data_field"],
                r["purpose"],
                r["action"],
                r["timestamp"],
                r["details"],
            )
            if r["entry_hash"] != recomputed:
                return {
                    "valid": False,
                    "total_entries": total,
                    "checked_entries": idx + 1,
                    "tampered_row_id": r["id"],
                    "reason": f"Payload tampered at row #{r['id']}: SHA-256 mismatch (stored {r['entry_hash'][:12]}... != computed {recomputed[:12]}...)",
                }
            expected_prev = r["entry_hash"]

        return {
            "valid": True,
            "total_entries": total,
            "checked_entries": total,
            "tampered_row_id": None,
            "head_hash": expected_prev,
            "reason": "All SHA-256 hash links and payloads verified intact.",
        }
    finally:
        conn.close()


def simulate_audit_tamper() -> Dict[str, Any]:
    """Demo helper: directly mutates an existing audit row without updating hashes."""
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT id, action, details FROM consent_audit_log ORDER BY id ASC LIMIT 1"
        ).fetchone()
        if not row:
            return {"tampered": False, "reason": "No audit entries to tamper with."}
        new_details = "[TAMPERED_BY_ADMIN] " + row["details"]
        conn.execute(
            "UPDATE consent_audit_log SET details = ? WHERE id = ?",
            (new_details, row["id"]),
        )
        conn.commit()
        return {
            "tampered": True,
            "row_id": row["id"],
            "message": f"Directly altered row #{row['id']} in SQLite without updating SHA-256 chain.",
        }
    finally:
        conn.close()
