"""Erasure Engine: YAML data map, tombstoned erasure, retention scheduler, and signed certificates.
Guidance only, not legal advice.
"""

import hashlib
import html
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from app.config import (
    CERTIFICATES_DIR,
    DATA_MAP_PATH,
    GUIDANCE_LABEL,
    JSON_STORE_DIR,
    KEYS_DIR,
)
from app.crypto_utils import canonical_json, get_public_key_pem, sign_hex
from app.db import (
    delete_json_profile,
    get_effective_now,
    get_simulated_day_offset,
    read_json_profile,
    set_simulated_day_offset,
    write_json_profile,
)


def load_data_map(data_map_path: Path = DATA_MAP_PATH) -> dict[str, Any]:
    """Load the YAML data map describing storage layers and retention_days."""
    return yaml.safe_load(data_map_path.read_text(encoding="utf-8"))


def erase_user_data(
    conn: sqlite3.Connection,
    user_id: str,
    mode: str = "tombstone",
    reason: str = "user_erasure_request",
    json_store_dir: Path = JSON_STORE_DIR,
    certificates_dir: Path = CERTIFICATES_DIR,
    keys_dir: Path = KEYS_DIR,
) -> dict[str, Any]:
    """Erase or anonymise a user's personal data across SQLite and JSON store,
    preserving orders and foreign-key integrity via tombstoned user rows.
    """
    user_row = conn.execute(
        "SELECT * FROM users WHERE user_id = ?", (user_id,)
    ).fetchone()
    if user_row is None:
        raise KeyError(f"User not found: {user_id}")

    now_iso = datetime.now(timezone.utc).isoformat()
    pseudo_hash = hashlib.sha256(user_id.encode("utf-8")).hexdigest()[:10]
    tombstone_email = f"erased_{pseudo_hash}@tombstone.local"

    # Layer 1: SQLite tombstoning (preserves user_id FK for orders)
    conn.execute(
        """
        UPDATE users
        SET name = '[ERASED]',
            email = ?,
            phone = NULL,
            address = NULL,
            is_erased = 1,
            erased_at = ?
        WHERE user_id = ?
        """,
        (tombstone_email, now_iso, user_id),
    )

    orders_updated = conn.execute(
        """
        UPDATE orders
        SET shipping_note = '[ERASED]'
        WHERE user_id = ?
        """,
        (user_id,),
    ).rowcount

    consents_withdrawn = conn.execute(
        """
        UPDATE consents
        SET granted = 0, updated_at = ?
        WHERE user_id = ?
        """,
        (now_iso, user_id),
    ).rowcount

    conn.commit()

    # Layer 2: JSON file store deletion
    json_deleted = delete_json_profile(user_id, json_store_dir=json_store_dir)

    # Verification queries across both storage layers
    remaining_pii_sqlite = conn.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM users
        WHERE user_id = ?
          AND (is_erased = 0 OR name != '[ERASED]' OR phone IS NOT NULL OR address IS NOT NULL)
        """,
        (user_id,),
    ).fetchone()["cnt"]

    remaining_orders = conn.execute(
        "SELECT COUNT(*) AS cnt FROM orders WHERE user_id = ?", (user_id,)
    ).fetchone()["cnt"]

    remaining_json = 1 if read_json_profile(user_id, json_store_dir=json_store_dir) is not None else 0
    total_pii_remaining = int(remaining_pii_sqlite) + int(remaining_json)

    cert_id = f"cert_{uuid.uuid4().hex[:12]}"
    cert_payload = {
        "guidance_notice": GUIDANCE_LABEL,
        "certificate_id": cert_id,
        "user_id": user_id,
        "mode": mode,
        "reason": reason,
        "issued_at": now_iso,
        "storage_layers": [
            {
                "layer": "sqlite",
                "tables_affected": {
                    "users": 1,
                    "orders_shipping_notes_cleared": int(orders_updated),
                    "consents_revoked": int(consents_withdrawn),
                },
                "foreign_keys_preserved": {
                    "orders_intact": int(remaining_orders),
                },
            },
            {
                "layer": "json_store",
                "collection": "user_profiles",
                "files_deleted": 1 if json_deleted else 0,
            },
        ],
        "rows_affected": 1 + int(orders_updated) + (1 if json_deleted else 0),
        "verification": {
            "sqlite_unmasked_pii_rows_remaining": int(remaining_pii_sqlite),
            "json_store_documents_remaining": int(remaining_json),
            "total_pii_rows_remaining": total_pii_remaining,
            "verified_zero_remaining": total_pii_remaining == 0,
        },
    }

    canonical_cert = canonical_json(cert_payload)
    cert_hash = hashlib.sha256(canonical_cert.encode("utf-8")).hexdigest()
    signature = sign_hex(cert_hash, keys_dir=keys_dir)

    full_cert = {
        **cert_payload,
        "certificate_hash": cert_hash,
        "signature_ed25519": signature,
        "public_key_pem": get_public_key_pem(keys_dir=keys_dir),
    }

    certificates_dir.mkdir(parents=True, exist_ok=True)
    cert_file = certificates_dir / f"{cert_id}.json"
    cert_file.write_text(json.dumps(full_cert, indent=2), encoding="utf-8")

    conn.execute(
        """
        INSERT INTO erasure_certificates (
            certificate_id, user_id, mode, issued_at, certificate_json, entry_hash, signature
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            cert_id,
            user_id,
            mode,
            now_iso,
            json.dumps(full_cert),
            cert_hash,
            signature,
        ),
    )
    conn.commit()
    return full_cert


def list_erasure_certificates(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all issued erasure certificates (newest first)."""
    rows = conn.execute(
        """
        SELECT certificate_id, user_id, mode, issued_at, certificate_json, entry_hash, signature
        FROM erasure_certificates
        ORDER BY issued_at DESC
        """
    ).fetchall()
    return [json.loads(r["certificate_json"]) for r in rows]


def get_erasure_certificate(
    conn: sqlite3.Connection, certificate_id: str
) -> dict[str, Any] | None:
    """Return a single erasure certificate by ID."""
    row = conn.execute(
        "SELECT certificate_json FROM erasure_certificates WHERE certificate_id = ?",
        (certificate_id,),
    ).fetchone()
    return json.loads(row["certificate_json"]) if row else None


def render_certificate_html(cert: dict[str, Any]) -> str:
    """Render a printable HTML/PDF-ready erasure certificate."""
    layers_rows = ""
    for layer in cert.get("storage_layers", []):
        layers_rows += (
            f"<tr><td>{html.escape(str(layer.get('layer')))}</td>"
            f"<td><pre>{html.escape(json.dumps(layer, indent=2))}</pre></td></tr>"
        )

    verif = cert.get("verification", {})
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Erasure Certificate - {html.escape(cert['certificate_id'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111827; }}
  .banner {{ background: #fef3c7; border: 1px solid #f59e0b; padding: 0.75rem 1rem; border-radius: 6px; font-weight: 600; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
  th, td {{ border: 1px solid #d1d5db; padding: 0.6rem; text-align: left; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  pre {{ margin: 0; white-space: pre-wrap; font-size: 0.85rem; }}
  .sig {{ word-break: break-all; font-family: monospace; font-size: 0.8rem; background: #f9fafb; padding: 0.5rem; border: 1px solid #e5e7eb; }}
  @media print {{ .no-print {{ display: none; }} }}
</style>
</head>
<body>
  <div class="banner">{html.escape(GUIDANCE_LABEL)}</div>
  <button class="no-print" onclick="window.print()" style="padding:0.5rem 1rem;margin-bottom:1rem;cursor:pointer;">Print / Save as PDF</button>
  <h1>ConsentGuard Erasure Certificate</h1>
  <table>
    <tr><th>Certificate ID</th><td>{html.escape(cert['certificate_id'])}</td></tr>
    <tr><th>User ID</th><td>{html.escape(cert['user_id'])}</td></tr>
    <tr><th>Mode / Reason</th><td>{html.escape(cert['mode'])} / {html.escape(cert['reason'])}</td></tr>
    <tr><th>Issued At (UTC)</th><td>{html.escape(cert['issued_at'])}</td></tr>
    <tr><th>Total Rows Affected</th><td>{cert['rows_affected']}</td></tr>
    <tr><th>Verification Query Result</th><td><strong>{verif.get('total_pii_rows_remaining')} rows remaining</strong> (verified_zero_remaining={verif.get('verified_zero_remaining')})</td></tr>
  </table>
  <h2>Storage Layers</h2>
  <table>
    <tr><th>Layer</th><th>Details</th></tr>
    {layers_rows}
  </table>
  <h2>Cryptographic Integrity</h2>
  <p><strong>SHA-256 Hash:</strong></p>
  <div class="sig">{html.escape(cert['certificate_hash'])}</div>
  <p><strong>Ed25519 Signature:</strong></p>
  <div class="sig">{html.escape(cert['signature_ed25519'])}</div>
  <p style="margin-top:2rem;font-size:0.85rem;color:#6b7280;">{html.escape(GUIDANCE_LABEL)}</p>
</body>
</html>"""


def get_retention_status(
    conn: sqlite3.Connection,
    data_map_path: Path = DATA_MAP_PATH,
    json_store_dir: Path = JSON_STORE_DIR,
) -> dict[str, Any]:
    """Compute retention status and 7-day advance notices for all non-erased users."""
    data_map = load_data_map(data_map_path)
    effective_now = get_effective_now(conn)
    offset_days = get_simulated_day_offset(conn)

    users = conn.execute(
        "SELECT user_id, name, phone, address, created_at, is_erased FROM users WHERE is_erased = 0 ORDER BY user_id"
    ).fetchall()

    sqlite_user_fields = data_map["storage_layers"]["sqlite"]["tables"]["users"]["fields"]
    json_fields = data_map["storage_layers"]["json_store"]["collections"]["user_profiles"]["fields"]

    items: list[dict[str, Any]] = []
    for u in users:
        uid = u["user_id"]
        created_dt = datetime.fromisoformat(u["created_at"])
        age_days = (effective_now - created_dt).days

        # Check SQLite user fields that still hold data
        for field_name, meta in sqlite_user_fields.items():
            if field_name in ("phone", "address") and u[field_name] is None:
                continue
            ret_days = int(meta["retention_days"])
            days_remaining = ret_days - age_days
            if days_remaining <= 0:
                status = "expired"
            elif days_remaining <= 7:
                status = "notice_7d"
            else:
                status = "active"
            if status in ("expired", "notice_7d"):
                items.append(
                    {
                        "user_id": uid,
                        "layer": "sqlite",
                        "field": field_name,
                        "retention_days": ret_days,
                        "age_days": age_days,
                        "days_remaining": days_remaining,
                        "status": status,
                        "notice": (
                            f"7-day advance notice: {uid}.{field_name} expires in {days_remaining} day(s)"
                            if status == "notice_7d"
                            else f"Expired by {abs(days_remaining)} day(s): {uid}.{field_name} ready for purge"
                        ),
                    }
                )

        # Check JSON store fields
        profile = read_json_profile(uid, json_store_dir=json_store_dir)
        if profile:
            for field_name, meta in json_fields.items():
                if profile.get(field_name) is None:
                    continue
                ret_days = int(meta["retention_days"])
                days_remaining = ret_days - age_days
                if days_remaining <= 0:
                    status = "expired"
                elif days_remaining <= 7:
                    status = "notice_7d"
                else:
                    status = "active"
                if status in ("expired", "notice_7d"):
                    items.append(
                        {
                            "user_id": uid,
                            "layer": "json_store",
                            "field": field_name,
                            "retention_days": ret_days,
                            "age_days": age_days,
                            "days_remaining": days_remaining,
                            "status": status,
                            "notice": (
                                f"7-day advance notice: {uid}.{field_name} expires in {days_remaining} day(s)"
                                if status == "notice_7d"
                                else f"Expired by {abs(days_remaining)} day(s): {uid}.{field_name} ready for purge"
                            ),
                        }
                    )

    items.sort(key=lambda x: x["days_remaining"])
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "effective_now_utc": effective_now.isoformat(),
        "simulated_day_offset": offset_days,
        "upcoming_notices_count": sum(1 for i in items if i["status"] == "notice_7d"),
        "expired_count": sum(1 for i in items if i["status"] == "expired"),
        "items": items,
    }


def advance_simulated_time(
    conn: sqlite3.Connection,
    days: int,
    json_store_dir: Path = JSON_STORE_DIR,
) -> dict[str, Any]:
    """Advance the simulated retention clock by N days and return updated retention status."""
    current = get_simulated_day_offset(conn)
    new_offset = set_simulated_day_offset(conn, current + days)
    status = get_retention_status(conn, json_store_dir=json_store_dir)
    status["advanced_by_days"] = days
    status["simulated_day_offset"] = new_offset
    return status


def purge_expired_fields(
    conn: sqlite3.Connection,
    json_store_dir: Path = JSON_STORE_DIR,
) -> dict[str, Any]:
    """Purge all fields whose retention_days have expired under the effective clock."""
    status = get_retention_status(conn, json_store_dir=json_store_dir)
    expired = [i for i in status["items"] if i["status"] == "expired"]

    purged: list[dict[str, Any]] = []
    for item in expired:
        uid = item["user_id"]
        field = item["field"]
        if item["layer"] == "sqlite":
            if field in ("phone", "address"):
                conn.execute(f"UPDATE users SET {field} = NULL WHERE user_id = ?", (uid,))
                purged.append(item)
            elif field == "name":
                conn.execute("UPDATE users SET name = '[RETENTION_PURGED]' WHERE user_id = ?", (uid,))
                purged.append(item)
        elif item["layer"] == "json_store":
            profile = read_json_profile(uid, json_store_dir=json_store_dir)
            if profile and field in profile:
                profile[field] = None
                write_json_profile(uid, profile, json_store_dir=json_store_dir)
                purged.append(item)

    conn.commit()
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "purged_count": len(purged),
        "purged_items": purged,
    }
