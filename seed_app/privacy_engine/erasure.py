"""Smart Multi-Layer PII Discovery, Retention Scheduler, Erasure & Certificate Generator."""
import datetime as dt
import glob
import hashlib
import hmac
import html
import json
import os
from typing import Any, Dict, List, Optional
from .consent import append_audit_entry
from .db import SEED_DIR, ensure_user_consents, get_conn, utc_now_iso

SIGNING_SECRET = b"codebharat-ps6-privacy-governance-key-2026"


def _phone_variants(phone: str) -> List[str]:
    digits = "".join(ch for ch in (phone or "") if ch.isdigit())
    if len(digits) < 10:
        return [phone] if phone else []
    p = digits[-10:]
    return list(
        dict.fromkeys(
            [
                phone,
                p,
                f"+91 {p[:5]} {p[5:]}",
                f"0{p[:5]}-{p[5:]}",
                f"+91-{p}",
            ]
        )
    )


def _anon_token(user_id: str) -> str:
    suffix = user_id.split("_")[-1] if "_" in user_id else user_id
    return f"ANONYMIZED_{suffix}"


def _load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_json(path: str, data: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)


def discover_user_footprint(user_id: str) -> Dict[str, Any]:
    """Maps where a user's PII currently lives across all storage layers."""
    conn = get_conn()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        user_dict = dict(user) if user else None
        orders_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM orders WHERE user_id = ?", (user_id,)
        ).fetchone()["c"]
        tickets_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM tickets WHERE user_id = ?", (user_id,)
        ).fetchone()["c"]

        marketing_cnt = 0
        if user_dict:
            variants = _phone_variants(user_dict.get("phone", ""))
            placeholders = ",".join("?" for _ in variants) if variants else "''"
            sql = f"SELECT COUNT(*) AS c FROM marketing_list WHERE email = ? OR name = ?"
            params: List[Any] = [user_dict.get("email", ""), user_dict.get("name", "")]
            if variants:
                sql += f" OR phone IN ({placeholders})"
                params.extend(variants)
            marketing_cnt = conn.execute(sql, params).fetchone()["c"]
    finally:
        conn.close()

    # Layer 2: Session cache
    cache_path = os.path.join(SEED_DIR, "data", "cache", "session_cache.json")
    cache_hits = 0
    if os.path.exists(cache_path):
        cache_data = _load_json(cache_path)
        if user_id in cache_data:
            cache_hits = 1

    # Layer 3: Analytics JSON files
    analytics_files = sorted(
        glob.glob(os.path.join(SEED_DIR, "data", "analytics", "events_*.json"))
    )
    analytics_hits = 0
    for af in analytics_files:
        events = _load_json(af)
        analytics_hits += sum(1 for ev in events if ev.get("user") == user_id)

    # Layer 4: Orders export JSON
    export_path = os.path.join(
        SEED_DIR, "data", "exports", "orders_export_2026-11.json"
    )
    export_hits = 0
    if os.path.exists(export_path):
        exp_data = _load_json(export_path)
        export_hits = sum(1 for o in exp_data if o.get("user_id") == user_id)

    # Layer 5: Users backup JSON
    backup_path = os.path.join(
        SEED_DIR, "data", "backups", "users_backup_2026-10-31.json"
    )
    backup_hits = 0
    if os.path.exists(backup_path):
        bkp_data = _load_json(backup_path)
        backup_hits = sum(
            1
            for u in bkp_data
            if u.get("id") == user_id and not str(u.get("name", "")).startswith("ANONYMIZED_")
        )

    # Layer 6: Flat logs
    log_hits = 0
    for lf in ("app.log", "access.log"):
        lp = os.path.join(SEED_DIR, "logs", lf)
        if os.path.exists(lp):
            with open(lp, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if user_id in line:
                        log_hits += 1

    is_anonymized = bool(
        user_dict and str(user_dict.get("name", "")).startswith("ANONYMIZED_")
    )

    return {
        "user_id": user_id,
        "is_anonymized": is_anonymized,
        "user_profile": user_dict,
        "layers": {
            "sqlite_primary": {
                "users": 1 if user_dict else 0,
                "orders": orders_cnt,
                "tickets": tickets_cnt,
                "marketing_list": marketing_cnt,
            },
            "session_cache_json": cache_hits,
            "analytics_events_json": analytics_hits,
            "orders_export_json": export_hits,
            "users_backup_json": backup_hits,
            "flat_logs": log_hits,
        },
    }


def execute_smart_erasure(
    user_id: str, trigger_type: str = "on_demand"
) -> Dict[str, Any]:
    """Anonymizes user PII across SQLite + 5 file/JSON layers with zero broken links."""
    ensure_user_consents(user_id)
    anon_name = _anon_token(user_id)
    anon_email = f"{anon_name.lower()}@redacted.local"
    now = utc_now_iso()

    conn = get_conn()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            raise ValueError(f"User {user_id} not found")
        user_dict = dict(user)

        orig_name = user_dict["name"]
        orig_email = user_dict["email"]
        orig_phone = user_dict["phone"]
        orig_address = user_dict["address"]
        phone_variants = _phone_variants(orig_phone)

        # 1. SQLite Primary DB (Anonymize PII, preserve PK & FK relationships)
        conn.execute(
            """
            UPDATE users
            SET name = ?, email = ?, phone = '0000000000', dob = 'REDACTED',
                city = 'REDACTED', pincode = '000000', address = 'REDACTED'
            WHERE id = ?
            """,
            (anon_name, anon_email, user_id),
        )
        orders_updated = conn.execute(
            "UPDATE orders SET ship_address = 'REDACTED', ship_phone = '0000000000' WHERE user_id = ?",
            (user_id,),
        ).rowcount
        tickets_updated = conn.execute(
            "UPDATE tickets SET message = '[PII REDACTED BY PRIVACY GOVERNANCE]' WHERE user_id = ?",
            (user_id,),
        ).rowcount

        # Remove from marketing_list
        mkt_deleted = 0
        if not orig_name.startswith("ANONYMIZED_"):
            placeholders = ",".join("?" for _ in phone_variants)
            sql = "DELETE FROM marketing_list WHERE email = ? OR name = ?"
            params: List[Any] = [orig_email, orig_name]
            if phone_variants:
                sql += f" OR phone IN ({placeholders})"
                params.extend(phone_variants)
            mkt_deleted = conn.execute(sql, params).rowcount

        # Withdraw all consents & mark retention policy erased
        conn.execute(
            "UPDATE consents SET granted = 0, updated_at = ? WHERE user_id = ?",
            (now, user_id),
        )
        conn.execute(
            "UPDATE retention_policies SET status = 'erased', updated_at = ? WHERE user_id = ?",
            (now, user_id),
        )
        conn.commit()

        fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        orders_preserved = conn.execute(
            "SELECT COUNT(*) AS c FROM orders WHERE user_id = ?", (user_id,)
        ).fetchone()["c"]
    finally:
        conn.close()

    # 2. Session Cache JSON
    cache_cleared = 0
    cache_path = os.path.join(SEED_DIR, "data", "cache", "session_cache.json")
    if os.path.exists(cache_path):
        cache_data = _load_json(cache_path)
        if user_id in cache_data:
            del cache_data[user_id]
            _save_json(cache_path, cache_data)
            cache_cleared = 1

    # 3. Analytics Events JSON
    analytics_anonymized = 0
    analytics_files = sorted(
        glob.glob(os.path.join(SEED_DIR, "data", "analytics", "events_*.json"))
    )
    for af in analytics_files:
        events = _load_json(af)
        changed = False
        for ev in events:
            if ev.get("user") == user_id:
                ev["user"] = anon_name
                ev["phone_hash_hint"] = "REDACTED"
                ev["city"] = "REDACTED"
                analytics_anonymized += 1
                changed = True
        if changed:
            _save_json(af, events)

    # 4. Orders Export JSON
    export_anonymized = 0
    export_path = os.path.join(
        SEED_DIR, "data", "exports", "orders_export_2026-11.json"
    )
    if os.path.exists(export_path):
        exp_data = _load_json(export_path)
        changed = False
        for o in exp_data:
            if o.get("user_id") == user_id:
                o["ship_address"] = "REDACTED"
                o["ship_phone"] = "0000000000"
                export_anonymized += 1
                changed = True
        if changed:
            _save_json(export_path, exp_data)

    # 5. Users Backup JSON
    backup_anonymized = 0
    backup_path = os.path.join(
        SEED_DIR, "data", "backups", "users_backup_2026-10-31.json"
    )
    if os.path.exists(backup_path):
        bkp_data = _load_json(backup_path)
        changed = False
        for u in bkp_data:
            if u.get("id") == user_id:
                u["name"] = anon_name
                u["email"] = anon_email
                u["phone"] = "0000000000"
                u["dob"] = "REDACTED"
                u["city"] = "REDACTED"
                u["pincode"] = "000000"
                u["address"] = "REDACTED"
                backup_anonymized += 1
                changed = True
        if changed:
            _save_json(backup_path, bkp_data)

    # 6. Flat Logs (app.log & access.log)
    logs_scrubbed = 0
    pii_tokens = [
        t
        for t in [orig_name, orig_email, orig_address] + phone_variants
        if t and not t.startswith("ANONYMIZED_") and t != "REDACTED" and t != "0000000000"
    ]
    for lf in ("app.log", "access.log"):
        lp = os.path.join(SEED_DIR, "logs", lf)
        if not os.path.exists(lp):
            continue
        with open(lp, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        new_lines = []
        file_changed = False
        for line in lines:
            if user_id in line or any(tok in line for tok in pii_tokens):
                updated = line
                for tok in pii_tokens:
                    if tok in updated:
                        updated = updated.replace(tok, "[REDACTED_PII]")
                if user_id in updated:
                    updated = updated.replace(user_id, anon_name)
                if updated != line:
                    logs_scrubbed += 1
                    file_changed = True
                new_lines.append(updated)
            else:
                new_lines.append(line)
        if file_changed:
            with open(lp, "w", encoding="utf-8") as f:
                f.writelines(new_lines)

    # Record tamper-evident audit entry
    append_audit_entry(
        user_id=user_id,
        data_field="ALL_PII",
        purpose="right_to_erasure",
        action="ERASURE",
        details=f"Multi-layer smart erasure completed ({trigger_type}); anonymized to {anon_name}",
    )

    cert_id = f"CERT-{user_id.upper()}-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S')}"
    payload = {
        "certificate_id": cert_id,
        "user_id": user_id,
        "anonymized_identifier": anon_name,
        "issued_at": now,
        "trigger": trigger_type,
        "storage_layers_cleared": [
            {
                "layer": "SQLite Primary Database (shop.db)",
                "tables": ["users", "orders", "tickets", "marketing_list"],
                "records_affected": 1 + orders_updated + tickets_updated + mkt_deleted,
            },
            {
                "layer": "Session Cache (data/cache/session_cache.json)",
                "records_affected": cache_cleared,
            },
            {
                "layer": "Analytics Telemetry (data/analytics/events_*.json)",
                "records_affected": analytics_anonymized,
            },
            {
                "layer": "Orders Export (data/exports/orders_export_2026-11.json)",
                "records_affected": export_anonymized,
            },
            {
                "layer": "Users Backup (data/backups/users_backup_2026-10-31.json)",
                "records_affected": backup_anonymized,
            },
            {
                "layer": "Flat Application & Access Logs (logs/app.log, logs/access.log)",
                "records_affected": logs_scrubbed,
            },
        ],
        "fields_anonymized": [
            "name",
            "email",
            "phone (all 4 format variants)",
            "dob",
            "city",
            "pincode",
            "address",
            "ship_address",
            "ship_phone",
            "ticket_message_pii",
        ],
        "integrity_checks": {
            "foreign_keys_intact": len(fk_violations) == 0,
            "foreign_key_violations": len(fk_violations),
            "orders_preserved": orders_preserved,
            "zero_broken_links": len(fk_violations) == 0,
        },
        "notice": "GUIDANCE ONLY — This certificate is a technical audit artifact and does not constitute a legal compliance certification.",
        "scope_limitations": [
            "Covers only mapped internal storage layers managed by this engine.",
            "Does not cover data copies already exported to or held by external third parties.",
            "Does not cover offline cold backups outside the configured backup directory.",
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(SIGNING_SECRET, canonical, hashlib.sha256).hexdigest()
    payload["signature"] = signature
    payload["signature_algorithm"] = "HMAC-SHA256"

    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO erasure_certificates
                (certificate_id, user_id, issued_at, trigger_type, payload_json, signature)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (cert_id, user_id, now, trigger_type, json.dumps(payload), signature),
        )
        conn.commit()
    finally:
        conn.close()

    return payload


def get_latest_certificate(user_id: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT payload_json FROM erasure_certificates WHERE user_id = ? ORDER BY issued_at DESC LIMIT 1",
            (user_id,),
        ).fetchone()
        return json.loads(row["payload_json"]) if row else None
    finally:
        conn.close()


def render_certificate_html(cert: Dict[str, Any]) -> str:
    layers_rows = "".join(
        f"<tr><td>{html.escape(str(l['layer']))}</td><td>{l['records_affected']}</td></tr>"
        for l in cert.get("storage_layers_cleared", [])
    )
    fields_badges = "".join(
        f"<span class='badge'>{html.escape(f)}</span>"
        for f in cert.get("fields_anonymized", [])
    )
    ic = cert.get("integrity_checks", {})
    notice_html = html.escape(cert.get("notice", ""))
    scope_items = "".join(
        f"<li>{html.escape(item)}</li>"
        for item in cert.get("scope_limitations", [])
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Erasure Certificate - {html.escape(cert['certificate_id'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; padding: 32px; }}
  .card {{ max-width: 820px; margin: 0 auto; background: #111827; border: 1px solid #334155; border-radius: 14px; padding: 28px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; color: #38bdf8; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; font-size: 14px; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  .badge {{ display: inline-block; background: #1e293b; border: 1px solid #334155; padding: 4px 9px; border-radius: 999px; font-size: 12px; margin: 3px; }}
  .sig {{ background: #0f172a; border: 1px solid #1e293b; padding: 12px; border-radius: 8px; font-family: monospace; font-size: 12px; word-break: break-all; color: #34d399; }}
  .ok {{ color: #34d399; font-weight: 600; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Cryptographic Data Erasure Certificate</h1>
    <div class="meta">Certificate ID: <strong>{html.escape(cert['certificate_id'])}</strong> &bull; Issued: {html.escape(cert['issued_at'])} &bull; Trigger: {html.escape(cert['trigger'])}</div>
    <p><strong>Subject:</strong> {html.escape(cert['user_id'])} &rarr; <code>{html.escape(cert['anonymized_identifier'])}</code></p>
    <p><strong>Referential Integrity:</strong> <span class="ok">{'PASSED (Zero Broken Links)' if ic.get('zero_broken_links') else 'FAILED'}</span> &bull; Orders Preserved: {ic.get('orders_preserved', 0)}</p>
    <h3>Storage Layers Cleared</h3>
    <table>
      <thead><tr><th>Storage Layer</th><th>Records / Lines Scrubbed</th></tr></thead>
      <tbody>{layers_rows}</tbody>
    </table>
    <h3>Fields Anonymized</h3>
    <div>{fields_badges}</div>
    <h3>HMAC-SHA256 Signature</h3>
    <div class="sig">{html.escape(cert['signature'])}</div>
    <h3>Scope &amp; Legal Notice</h3>
    <p style="font-size:13px;color:#fbbf24;background:#1e293b;padding:10px 12px;border-radius:8px;border:1px solid #334155;">{notice_html}</p>
    <ul style="font-size:13px;color:#94a3b8;padding-left:20px;">{scope_items}</ul>
  </div>
</body>
</html>"""


def get_retention_policy(user_id: str) -> Dict[str, Any]:
    ensure_user_consents(user_id)
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM retention_policies WHERE user_id = ?", (user_id,)
        ).fetchone()
        return dict(row)
    finally:
        conn.close()


def update_retention_policy(user_id: str, retention_days: int) -> Dict[str, Any]:
    ensure_user_consents(user_id)
    now = utc_now_iso()
    expires_at = (
        dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=retention_days)
    ).replace(microsecond=0).isoformat()
    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE retention_policies
            SET retention_days = ?, expires_at = ?, notice_sent = 0, notice_sent_at = NULL, updated_at = ?
            WHERE user_id = ?
            """,
            (retention_days, expires_at, now, user_id),
        )
        conn.commit()
    finally:
        conn.close()
    return get_retention_policy(user_id)


def send_retention_advance_notice(user_id: str) -> Dict[str, Any]:
    ensure_user_consents(user_id)
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE retention_policies SET notice_sent = 1, notice_sent_at = ?, updated_at = ? WHERE user_id = ?",
            (now, now, user_id),
        )
        conn.commit()
    finally:
        conn.close()
    append_audit_entry(
        user_id=user_id,
        data_field="ALL_PII",
        purpose="retention_policy",
        action="RETENTION_NOTICE",
        details=f"Advance notice dispatched to {user_id} prior to scheduled retention expiry",
    )
    return {
        "notice_dispatched": True,
        "user_id": user_id,
        "sent_at": now,
        "message": f"Advance Notice: Personal data for {user_id} is scheduled for automatic anonymization upon retention expiry.",
        "policy": get_retention_policy(user_id),
    }


def trigger_retention_expiry(user_id: str) -> Dict[str, Any]:
    pol = get_retention_policy(user_id)
    if not pol.get("notice_sent"):
        send_retention_advance_notice(user_id)
    now = utc_now_iso()
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE retention_policies SET expires_at = ?, updated_at = ? WHERE user_id = ?",
            (now, now, user_id),
        )
        conn.commit()
    finally:
        conn.close()
    return execute_smart_erasure(user_id, trigger_type="scheduled_retention_expiry")
