"""SQLite governance schema & connection helpers for Privacy Governance Engine."""
import os
import shutil
import sqlite3
import datetime as dt

SOURCE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _resolve_runtime_dir() -> str:
    if os.environ.get("VERCEL") == "1" or not os.access(SOURCE_DIR, os.W_OK):
        tmp_dir = os.path.join("/tmp", "paradox_seed_app")
        if not os.path.exists(os.path.join(tmp_dir, "shop.db")):
            os.makedirs(tmp_dir, exist_ok=True)
            for fname in ("shop.db", "seed.py"):
                src_f = os.path.join(SOURCE_DIR, fname)
                if os.path.exists(src_f):
                    shutil.copy2(src_f, os.path.join(tmp_dir, fname))
            for folder in ("data", "logs"):
                src_d = os.path.join(SOURCE_DIR, folder)
                dst_d = os.path.join(tmp_dir, folder)
                if os.path.exists(src_d):
                    for root, _, files in os.walk(src_d):
                        rel = os.path.relpath(root, src_d)
                        troot = dst_d if rel == "." else os.path.join(dst_d, rel)
                        os.makedirs(troot, exist_ok=True)
                        for fn in files:
                            shutil.copy2(os.path.join(root, fn), os.path.join(troot, fn))
        return tmp_dir
    return SOURCE_DIR


SEED_DIR = _resolve_runtime_dir()
DB_PATH = os.path.join(SEED_DIR, "shop.db")
SNAPSHOT_DIR = os.path.join(SEED_DIR, "_clean_snapshot")

CONSENT_CATALOG = [
    {
        "data_field": "phone",
        "purpose": "marketing_sms",
        "label": "Phone -> Marketing SMS",
        "description": "Promotional offers and festive SMS campaigns",
        "default_granted": True,
    },
    {
        "data_field": "email",
        "purpose": "marketing_promotions",
        "label": "Email -> Marketing Promotions",
        "description": "Discount emails, newsletters, and product launches",
        "default_granted": True,
    },
    {
        "data_field": "phone",
        "purpose": "delivery_updates",
        "label": "Phone -> Delivery Updates",
        "description": "Order dispatch and courier delivery alerts",
        "default_granted": True,
    },
    {
        "data_field": "address",
        "purpose": "order_fulfillment",
        "label": "Address -> Order Fulfillment",
        "description": "Physical shipping and return pickups",
        "default_granted": True,
    },
    {
        "data_field": "dob",
        "purpose": "age_verification",
        "label": "DOB -> Age Verification",
        "description": "Age eligibility and compliance checks",
        "default_granted": True,
    },
    {
        "data_field": "analytics_profile",
        "purpose": "behavioral_analytics",
        "label": "Profile -> Behavioral Analytics",
        "description": "Clickstream events and session telemetry",
        "default_granted": True,
    },
    {
        "data_field": "support_history",
        "purpose": "admin_export",
        "label": "Profile -> Admin Export",
        "description": "Allow inclusion of PII in staff bulk exports",
        "default_granted": True,
    },
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _copy_tree_files(src_dir: str, dst_dir: str) -> None:
    for root, _, files in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir)
        target_root = dst_dir if rel == "." else os.path.join(dst_dir, rel)
        os.makedirs(target_root, exist_ok=True)
        for fname in files:
            shutil.copy2(os.path.join(root, fname), os.path.join(target_root, fname))


def ensure_clean_snapshot() -> None:
    """Saves a clean snapshot of shop.db, data/, and logs/ on first run."""
    snap_db = os.path.join(SNAPSHOT_DIR, "shop.db")
    if os.path.exists(snap_db):
        return
    os.makedirs(SNAPSHOT_DIR, exist_ok=True)
    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(snap_db)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    for folder in ("data", "logs"):
        src_folder = os.path.join(SEED_DIR, folder)
        if os.path.exists(src_folder):
            _copy_tree_files(src_folder, os.path.join(SNAPSHOT_DIR, folder))


def init_governance_tables() -> None:
    ensure_clean_snapshot()
    conn = get_conn()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS consents (
                user_id TEXT NOT NULL,
                data_field TEXT NOT NULL,
                purpose TEXT NOT NULL,
                granted INTEGER NOT NULL,
                notice_version TEXT NOT NULL DEFAULT 'v1.0',
                requires_reconsent INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, data_field, purpose)
            );

            CREATE TABLE IF NOT EXISTS governance_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS consent_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                data_field TEXT NOT NULL,
                purpose TEXT NOT NULL,
                action TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS retention_policies (
                user_id TEXT PRIMARY KEY,
                retention_days INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                notice_sent INTEGER NOT NULL DEFAULT 0,
                notice_sent_at TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS erasure_certificates (
                certificate_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                trigger_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                signature TEXT NOT NULL
            );
            """
        )
        # Safe column migration for existing DBs
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(consents)").fetchall()}
        if "notice_version" not in cols:
            conn.execute("ALTER TABLE consents ADD COLUMN notice_version TEXT NOT NULL DEFAULT 'v1.0'")
        if "requires_reconsent" not in cols:
            conn.execute("ALTER TABLE consents ADD COLUMN requires_reconsent INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            "INSERT OR IGNORE INTO governance_meta (key, value) VALUES ('active_notice_version', 'v1.0')"
        )
        conn.commit()
    finally:
        conn.close()


def get_active_notice_version() -> str:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT value FROM governance_meta WHERE key = 'active_notice_version'"
        ).fetchone()
        return row["value"] if row else "v1.0"
    finally:
        conn.close()


def reset_demo_data() -> None:
    """Restores shop.db via SQLite backup() and copies clean data/ and logs/ from _clean_snapshot/."""
    ensure_clean_snapshot()
    snap_db = os.path.join(SNAPSHOT_DIR, "shop.db")

    src = sqlite3.connect(snap_db)
    dst = sqlite3.connect(DB_PATH)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    for folder in ("data", "logs"):
        snap_folder = os.path.join(SNAPSHOT_DIR, folder)
        if os.path.exists(snap_folder):
            _copy_tree_files(snap_folder, os.path.join(SEED_DIR, folder))

    init_governance_tables()
    ensure_user_consents("user_402")


def ensure_user_consents(user_id: str) -> None:
    """Seed granular consents and default retention policy for a user if absent."""
    from .consent import append_audit_entry

    conn = get_conn()
    try:
        now = utc_now_iso()
        existing = conn.execute(
            "SELECT COUNT(*) AS c FROM consents WHERE user_id = ?", (user_id,)
        ).fetchone()["c"]
        if existing == 0:
            ver = get_active_notice_version()
            for item in CONSENT_CATALOG:
                granted = 1 if item["default_granted"] else 0
                conn.execute(
                    "INSERT INTO consents (user_id, data_field, purpose, granted, notice_version, requires_reconsent, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
                    (user_id, item["data_field"], item["purpose"], granted, ver, now),
                )
            conn.commit()
            for item in CONSENT_CATALOG:
                append_audit_entry(
                    user_id=user_id,
                    data_field=item["data_field"],
                    purpose=item["purpose"],
                    action="GRANT" if item["default_granted"] else "WITHDRAW",
                    details="Initial granular consent state seeded",
                )

        pol = conn.execute(
            "SELECT user_id FROM retention_policies WHERE user_id = ?", (user_id,)
        ).fetchone()
        if not pol:
            expires_at = (
                dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)
            ).replace(microsecond=0).isoformat()
            conn.execute(
                """
                INSERT INTO retention_policies (user_id, retention_days, expires_at, notice_sent, notice_sent_at, status, updated_at)
                VALUES (?, ?, ?, 0, NULL, 'active', ?)
                """,
                (user_id, 30, expires_at, now),
            )
            conn.commit()
    finally:
        conn.close()


def reset_demo_data() -> None:
    """Restores shop.db via SQLite backup() and copies clean data/ and logs/ from _clean_snapshot/."""
    ensure_clean_snapshot()
    snap_db = os.path.join(SNAPSHOT_DIR, "shop.db")

    src = sqlite3.connect(snap_db)
    dst = sqlite3.connect(DB_PATH)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    for folder in ("data", "logs"):
        snap_folder = os.path.join(SNAPSHOT_DIR, folder)
        if os.path.exists(snap_folder):
            _copy_tree_files(snap_folder, os.path.join(SEED_DIR, folder))

    init_governance_tables()
    ensure_user_consents("user_402")
