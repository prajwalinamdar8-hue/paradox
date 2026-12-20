"""Seed script for ConsentGuard: creates 20 synthetic users (including user_402),
orders, granular consents, and Layer-2 JSON store profiles.
Guidance only, not legal advice.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import CERTIFICATES_DIR, DB_PATH, JSON_STORE_DIR, KEYS_DIR
from app.consent_engine import load_consent_purposes, set_consent
from app.crypto_utils import ensure_keypair
from app.db import (
    get_connection,
    init_db,
    set_simulated_day_offset,
    write_json_profile,
)

SYNTHETIC_USERS = [
    ("user_401", "Aarav Mehta", "aarav.mehta@example.invalid", "+1-555-0101", "101 Maple Ave, Springfield"),
    ("user_402", "Priya Nair", "priya.nair@example.invalid", "+1-555-0102", "402 Oak St, Riverdale"),
    ("user_403", "Liam O'Connor", "liam.oconnor@example.invalid", "+1-555-0103", "403 Pine Rd, Lakeside"),
    ("user_404", "Sofia Rossi", "sofia.rossi@example.invalid", "+1-555-0104", "404 Cedar Blvd, Fairview"),
    ("user_405", "Noah Kim", "noah.kim@example.invalid", "+1-555-0105", "405 Birch Ln, Oakridge"),
    ("user_406", "Maya Patel", "maya.patel@example.invalid", "+1-555-0106", "406 Elm Ct, Brookside"),
    ("user_407", "Ethan Brooks", "ethan.brooks@example.invalid", "+1-555-0107", "407 Walnut Way, Hilltop"),
    ("user_408", "Zara Al-Mansoor", "zara.almansoor@example.invalid", "+1-555-0108", "408 Spruce Dr, Westview"),
    ("user_409", "Lucas Silva", "lucas.silva@example.invalid", "+1-555-0109", "409 Chestnut Pl, Greenfield"),
    ("user_410", "Chloe Dubois", "chloe.dubois@example.invalid", "+1-555-0110", "410 Ash St, Meadowbrook"),
    ("user_411", "Mateo Garcia", "mateo.garcia@example.invalid", "+1-555-0111", "411 Poplar Ave, Sunnyside"),
    ("user_412", "Hannah Weber", "hannah.weber@example.invalid", "+1-555-0112", "412 Willow Rd, Clearview"),
    ("user_413", "Daniel Cho", "daniel.cho@example.invalid", "+1-555-0113", "413 Sycamore Ln, Pinehurst"),
    ("user_414", "Amara Okafor", "amara.okafor@example.invalid", "+1-555-0114", "414 Magnolia Dr, Woodside"),
    ("user_415", "Oliver Grant", "oliver.grant@example.invalid", "+1-555-0115", "415 Redwood Ct, Bayside"),
    ("user_416", "Elena Novak", "elena.novak@example.invalid", "+1-555-0116", "416 Cypress Way, Northgate"),
    ("user_417", "Kenji Tanaka", "kenji.tanaka@example.invalid", "+1-555-0117", "417 Juniper Pl, Eastside"),
    ("user_418", "Nadia Haddad", "nadia.haddad@example.invalid", "+1-555-0118", "418 Hazel St, Southpark"),
    ("user_419", "Samuel Lindqvist", "samuel.lindqvist@example.invalid", "+1-555-0119", "419 Alder Ave, Crestview"),
    ("user_420", "Isabella Cruz", "isabella.cruz@example.invalid", "+1-555-0120", "420 Laurel Rd, Harborview"),
]

SAMPLE_ITEMS = [
    ("Wireless Headphones", 79.99),
    ("Mechanical Keyboard", 129.50),
    ("USB-C Hub", 39.00),
    ("Ergonomic Mouse", 54.25),
    ("Laptop Stand", 45.00),
]


def seed_all(
    reset: bool = True,
    db_path: Path = DB_PATH,
    json_store_dir: Path = JSON_STORE_DIR,
    certificates_dir: Path = CERTIFICATES_DIR,
    keys_dir: Path = KEYS_DIR,
) -> dict[str, int]:
    """Reset (optional) and populate SQLite + JSON store with 20 synthetic users."""
    if reset:
        if db_path.exists():
            db_path.unlink()
        if json_store_dir.exists():
            for f in json_store_dir.glob("*.json"):
                f.unlink()
        if certificates_dir.exists():
            for f in certificates_dir.glob("*.json"):
                f.unlink()

    ensure_keypair(keys_dir)
    init_db(db_path)

    conn = get_connection(db_path)
    try:
        set_simulated_day_offset(conn, 0)
        now = datetime.now(timezone.utc)
        purposes = load_consent_purposes()

        orders_count = 0
        for idx, (uid, name, email, phone, address) in enumerate(SYNTHETIC_USERS):
            # Stagger created_at ages so retention scheduler shows upcoming expiries immediately:
            # e.g. user_401 is 25 days old (location_ping retention=30 -> expires in 5 days -> 7-day notice!),
            # user_403 is 27 days old (expires in 3 days), user_402 is 10 days old.
            if idx == 0:
                age_days = 25
            elif idx == 2:
                age_days = 27
            elif idx == 4:
                age_days = 175  # phone/address retention=180 -> expires in 5 days!
            else:
                age_days = 5 + (idx % 12)

            created_at = (now - timedelta(days=age_days)).isoformat()

            conn.execute(
                """
                INSERT INTO users (user_id, name, email, phone, address, created_at, is_erased, erased_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, NULL)
                """,
                (uid, name, email, phone, address, created_at),
            )

            # Create 1-2 synthetic orders per user
            num_orders = 2 if idx % 2 == 0 else 1
            for o_idx in range(num_orders):
                item_name, price = SAMPLE_ITEMS[(idx + o_idx) % len(SAMPLE_ITEMS)]
                order_id = f"ord_{uid}_{o_idx + 1}"
                order_created = (now - timedelta(days=max(1, age_days - 1))).isoformat()
                conn.execute(
                    """
                    INSERT INTO orders (order_id, user_id, item_summary, total_amount, status, shipping_note, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        order_id,
                        uid,
                        item_name,
                        price,
                        "delivered" if o_idx == 0 else "processing",
                        f"Leave parcel at front porch for {name.split()[0]}",
                        order_created,
                    ),
                )
                orders_count += 1

            # Seed Layer-2 JSON store profile
            write_json_profile(
                uid,
                {
                    "user_id": uid,
                    "created_at": created_at,
                    "location_ping": {
                        "city": address.split(",")[-1].strip(),
                        "lat": round(37.70 + idx * 0.01, 4),
                        "lon": round(-122.40 - idx * 0.01, 4),
                    },
                    "marketing_segments": ["electronics", "seasonal_deals"] if idx % 2 == 0 else ["accessories"],
                    "device_fingerprint": f"fp_synth_{uid}_v1",
                },
                json_store_dir=json_store_dir,
            )

        conn.commit()

        # Seed granular consents via consent_engine so the Ed25519 hash chain is valid from entry #1
        for uid, *_ in SYNTHETIC_USERS:
            for p in purposes:
                set_consent(
                    conn,
                    user_id=uid,
                    field=p["field"],
                    purpose=p["purpose"],
                    granted=bool(p["default_granted"]),
                    actor="seed_script",
                    keys_dir=keys_dir,
                )

        # Seed a baseline of normal access_logs so z-score anomaly detection has a realistic baseline
        for i in range(6):
            ts = (now - timedelta(hours=i + 2)).isoformat()
            conn.execute(
                """
                INSERT INTO access_logs (actor, endpoint, method, user_ids_json, fields_json, row_count, is_export, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "support_agent_1",
                    "/shop/users/user_402",
                    "GET",
                    '["user_402"]',
                    '["name","email"]',
                    1,
                    0,
                    ts,
                ),
            )
        conn.commit()

        return {
            "users_seeded": len(SYNTHETIC_USERS),
            "orders_seeded": orders_count,
            "json_profiles_seeded": len(SYNTHETIC_USERS),
        }
    finally:
        conn.close()


if __name__ == "__main__":
    summary = seed_all(reset=True)
    print(f"Seed complete (Guidance only, not legal advice): {summary}")
