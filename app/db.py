"""SQLite (Layer 1) and JSON file store (Layer 2) helpers for ConsentGuard.
Guidance only, not legal advice.
"""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.config import CERTIFICATES_DIR, DB_PATH, JSON_STORE_DIR


def ensure_dirs(
    db_path: Path = DB_PATH,
    json_store_dir: Path = JSON_STORE_DIR,
    certificates_dir: Path = CERTIFICATES_DIR,
) -> None:
    """Ensure runtime data directories exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    json_store_dir.mkdir(parents=True, exist_ok=True)
    certificates_dir.mkdir(parents=True, exist_ok=True)


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled and Row factory."""
    ensure_dirs(db_path=db_path)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Create all SQLite tables if they do not exist."""
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT,
                address TEXT,
                created_at TEXT NOT NULL,
                is_erased INTEGER NOT NULL DEFAULT 0,
                erased_at TEXT
            );

            CREATE TABLE IF NOT EXISTS orders (
                order_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                item_summary TEXT NOT NULL,
                total_amount REAL NOT NULL,
                status TEXT NOT NULL,
                shipping_note TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS consents (
                user_id TEXT NOT NULL,
                field TEXT NOT NULL,
                purpose TEXT NOT NULL,
                granted INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, field, purpose),
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS consent_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                field TEXT NOT NULL,
                purpose TEXT NOT NULL,
                granted INTEGER NOT NULL,
                actor TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                event_payload TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS erasure_certificates (
                certificate_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                mode TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                certificate_json TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                method TEXT NOT NULL,
                user_ids_json TEXT NOT NULL,
                fields_json TEXT NOT NULL,
                row_count INTEGER NOT NULL,
                is_export INTEGER NOT NULL DEFAULT 0,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS breach_incidents (
                incident_id TEXT PRIMARY KEY,
                detected_at TEXT NOT NULL,
                rule_triggered TEXT NOT NULL,
                severity TEXT NOT NULL,
                actor TEXT NOT NULL,
                affected_users_json TEXT NOT NULL,
                exposed_fields_json TEXT NOT NULL,
                user_alerts_json TEXT NOT NULL,
                regulator_report_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_state (key, value) VALUES ('simulated_day_offset', '0')"
        )
        conn.commit()
    finally:
        conn.close()


def get_simulated_day_offset(conn: sqlite3.Connection) -> int:
    """Return the persisted simulated clock offset in days."""
    row = conn.execute(
        "SELECT value FROM system_state WHERE key = 'simulated_day_offset'"
    ).fetchone()
    return int(row["value"]) if row else 0


def set_simulated_day_offset(conn: sqlite3.Connection, offset_days: int) -> int:
    """Persist the simulated clock offset in days."""
    conn.execute(
        "INSERT INTO system_state (key, value) VALUES ('simulated_day_offset', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(offset_days),),
    )
    conn.commit()
    return offset_days


def get_effective_now(conn: sqlite3.Connection) -> datetime:
    """Return current UTC time shifted by simulated_day_offset."""
    offset = get_simulated_day_offset(conn)
    return datetime.now(timezone.utc) + timedelta(days=offset)


def json_profile_path(user_id: str, json_store_dir: Path = JSON_STORE_DIR) -> Path:
    """Return path to a user's Layer-2 JSON profile document."""
    json_store_dir.mkdir(parents=True, exist_ok=True)
    return json_store_dir / f"{user_id}.json"


def read_json_profile(
    user_id: str, json_store_dir: Path = JSON_STORE_DIR
) -> dict[str, Any] | None:
    """Read a user's Layer-2 JSON profile document if it exists."""
    path = json_profile_path(user_id, json_store_dir)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def write_json_profile(
    user_id: str, data: dict[str, Any], json_store_dir: Path = JSON_STORE_DIR
) -> Path:
    """Write a user's Layer-2 JSON profile document."""
    path = json_profile_path(user_id, json_store_dir)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def delete_json_profile(user_id: str, json_store_dir: Path = JSON_STORE_DIR) -> bool:
    """Delete a user's Layer-2 JSON profile document. Returns True if deleted."""
    path = json_profile_path(user_id, json_store_dir)
    if path.exists():
        path.unlink()
        return True
    return False
