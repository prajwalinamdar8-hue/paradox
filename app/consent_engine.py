"""Consent Engine: granular field-purpose consents + tamper-evident Ed25519 hash chain.
Guidance only, not legal advice.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from app.config import DATA_MAP_PATH, GUIDANCE_LABEL, KEYS_DIR
from app.crypto_utils import (
    GENESIS_HASH,
    canonical_json,
    compute_chain_hash,
    get_public_key_pem,
    sign_hex,
    verify_hex,
)


def load_consent_purposes(data_map_path: Path = DATA_MAP_PATH) -> list[dict[str, Any]]:
    """Load the canonical list of field + purpose pairs from data_map.yaml."""
    raw = yaml.safe_load(data_map_path.read_text(encoding="utf-8"))
    return raw.get("consent_purposes", [])


def is_valid_pair(field: str, purpose: str, data_map_path: Path = DATA_MAP_PATH) -> bool:
    """Return True if (field, purpose) is defined in data_map.yaml."""
    for item in load_consent_purposes(data_map_path):
        if item["field"] == field and item["purpose"] == purpose:
            return True
    return False


def get_user_consents(conn: sqlite3.Connection, user_id: str) -> list[dict[str, Any]]:
    """Return all consent states for a single user."""
    rows = conn.execute(
        """
        SELECT user_id, field, purpose, granted, updated_at
        FROM consents
        WHERE user_id = ?
        ORDER BY field, purpose
        """,
        (user_id,),
    ).fetchall()
    return [
        {
            "user_id": r["user_id"],
            "field": r["field"],
            "purpose": r["purpose"],
            "granted": bool(r["granted"]),
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def get_consent_matrix(conn: sqlite3.Connection) -> dict[str, Any]:
    """Return full consent matrix across all non-erased and erased users."""
    purposes = load_consent_purposes()
    users = conn.execute(
        "SELECT user_id, name, email, is_erased FROM users ORDER BY user_id"
    ).fetchall()
    consent_rows = conn.execute(
        "SELECT user_id, field, purpose, granted, updated_at FROM consents"
    ).fetchall()

    lookup: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in consent_rows:
        lookup[(r["user_id"], r["field"], r["purpose"])] = {
            "granted": bool(r["granted"]),
            "updated_at": r["updated_at"],
        }

    matrix = []
    for u in users:
        uid = u["user_id"]
        items = {}
        for p in purposes:
            key = f"{p['field']}/{p['purpose']}"
            entry = lookup.get((uid, p["field"], p["purpose"]))
            items[key] = {
                "field": p["field"],
                "purpose": p["purpose"],
                "granted": entry["granted"] if entry else False,
                "updated_at": entry["updated_at"] if entry else None,
            }
        matrix.append(
            {
                "user_id": uid,
                "name": u["name"],
                "email": u["email"],
                "is_erased": bool(u["is_erased"]),
                "consents": items,
            }
        )

    return {
        "guidance_notice": GUIDANCE_LABEL,
        "purposes": purposes,
        "users": matrix,
    }


def check_consent(
    conn: sqlite3.Connection, user_id: str, field: str, purpose: str
) -> bool:
    """Return True if consent is currently granted for (user_id, field, purpose)."""
    row = conn.execute(
        """
        SELECT c.granted, u.is_erased
        FROM consents c
        JOIN users u ON u.user_id = c.user_id
        WHERE c.user_id = ? AND c.field = ? AND c.purpose = ?
        """,
        (user_id, field, purpose),
    ).fetchone()
    if row is None or row["is_erased"]:
        return False
    return bool(row["granted"])


def set_consent(
    conn: sqlite3.Connection,
    user_id: str,
    field: str,
    purpose: str,
    granted: bool,
    actor: str = "user_self_service",
    keys_dir: Path = KEYS_DIR,
) -> dict[str, Any]:
    """Grant or withdraw consent for a single (field, purpose) and append to tamper-evident log."""
    if not is_valid_pair(field, purpose):
        raise ValueError(f"Unknown consent pair: {field}/{purpose}")

    user_row = conn.execute(
        "SELECT user_id, is_erased FROM users WHERE user_id = ?", (user_id,)
    ).fetchone()
    if user_row is None:
        raise KeyError(f"User not found: {user_id}")
    if user_row["is_erased"]:
        raise ValueError(f"Cannot modify consent for erased user: {user_id}")

    now = datetime.now(timezone.utc).isoformat()
    granted_int = 1 if granted else 0

    conn.execute(
        """
        INSERT INTO consents (user_id, field, purpose, granted, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(user_id, field, purpose)
        DO UPDATE SET granted = excluded.granted, updated_at = excluded.updated_at
        """,
        (user_id, field, purpose, granted_int, now),
    )

    last_log = conn.execute(
        "SELECT entry_hash FROM consent_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    previous_hash = last_log["entry_hash"] if last_log else GENESIS_HASH

    event_obj = {
        "user_id": user_id,
        "field": field,
        "purpose": purpose,
        "granted": bool(granted),
        "actor": actor,
        "timestamp": now,
    }
    event_payload = canonical_json(event_obj)
    entry_hash = compute_chain_hash(previous_hash, event_payload)
    signature = sign_hex(entry_hash, keys_dir=keys_dir)

    cursor = conn.execute(
        """
        INSERT INTO consent_log (
            user_id, field, purpose, granted, actor, timestamp,
            event_payload, previous_hash, entry_hash, signature
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            field,
            purpose,
            granted_int,
            actor,
            now,
            event_payload,
            previous_hash,
            entry_hash,
            signature,
        ),
    )
    conn.commit()

    return {
        "guidance_notice": GUIDANCE_LABEL,
        "log_id": cursor.lastrowid,
        "user_id": user_id,
        "field": field,
        "purpose": purpose,
        "granted": bool(granted),
        "timestamp": now,
        "previous_hash": previous_hash,
        "entry_hash": entry_hash,
        "signature": signature,
    }


def get_consent_log(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent consent log entries (newest first)."""
    rows = conn.execute(
        """
        SELECT id, user_id, field, purpose, granted, actor, timestamp,
               previous_hash, entry_hash, signature
        FROM consent_log
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def verify_consent_chain(
    conn: sqlite3.Connection, keys_dir: Path = KEYS_DIR
) -> dict[str, Any]:
    """Verify the entire SHA-256 hash chain and Ed25519 signatures of consent_log."""
    rows = conn.execute(
        """
        SELECT id, user_id, field, purpose, granted, actor, timestamp,
               event_payload, previous_hash, entry_hash, signature
        FROM consent_log
        ORDER BY id ASC
        """
    ).fetchall()

    expected_prev = GENESIS_HASH
    broken_links: list[dict[str, Any]] = []

    for r in rows:
        reasons: list[str] = []
        if r["previous_hash"] != expected_prev:
            reasons.append("previous_hash mismatch")

        # Recompute canonical event payload from columns so manual SQL edits to columns are also caught
        reconstructed_payload = canonical_json(
            {
                "user_id": r["user_id"],
                "field": r["field"],
                "purpose": r["purpose"],
                "granted": bool(r["granted"]),
                "actor": r["actor"],
                "timestamp": r["timestamp"],
            }
        )
        if reconstructed_payload != r["event_payload"]:
            reasons.append("row columns diverge from signed event_payload")

        recomputed_hash = compute_chain_hash(r["previous_hash"], r["event_payload"])
        if recomputed_hash != r["entry_hash"]:
            reasons.append("entry_hash mismatch")

        if not verify_hex(r["entry_hash"], r["signature"], keys_dir=keys_dir):
            reasons.append("Ed25519 signature invalid")

        if reasons:
            broken_links.append(
                {
                    "log_id": r["id"],
                    "user_id": r["user_id"],
                    "field": r["field"],
                    "purpose": r["purpose"],
                    "reasons": reasons,
                }
            )
        expected_prev = r["entry_hash"]

    return {
        "guidance_notice": GUIDANCE_LABEL,
        "valid": len(broken_links) == 0,
        "total_entries": len(rows),
        "broken_count": len(broken_links),
        "broken_links": broken_links,
        "public_key_pem": get_public_key_pem(keys_dir=keys_dir),
    }


def tamper_log_entry_for_demo(conn: sqlite3.Connection) -> dict[str, Any]:
    """Demo helper: manually mutate the latest consent_log row in SQLite without re-signing."""
    row = conn.execute(
        "SELECT id, user_id, field, purpose, granted FROM consent_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        raise ValueError("No consent_log entries exist to tamper with.")

    new_granted = 0 if row["granted"] else 1
    conn.execute(
        "UPDATE consent_log SET granted = ? WHERE id = ?",
        (new_granted, row["id"]),
    )
    conn.commit()
    return {
        "guidance_notice": GUIDANCE_LABEL,
        "tampered_log_id": row["id"],
        "user_id": row["user_id"],
        "field": row["field"],
        "purpose": row["purpose"],
        "mutated_granted_to": bool(new_granted),
        "note": "Row mutated directly in SQLite without updating hash or Ed25519 signature.",
    }
