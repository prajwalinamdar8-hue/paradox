"""End-to-end tests for ConsentGuard.
Guidance only, not legal advice.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from seed import seed_all


@pytest.fixture(autouse=True)
def fresh_seed():
    seed_all(reset=True)
    yield


def test_seed_and_consent_enforcement():
    client = TestClient(app)

    # 1. Verify 20 users seeded including user_402
    res = client.get("/shop/users?limit=25")
    assert res.status_code == 200
    body = res.json()
    assert body["count"] == 20
    assert body["guidance_notice"] == "Guidance only, not legal advice"
    assert any(u["user_id"] == "user_402" for u in body["users"])

    # 2. Send promo email succeeds initially for user_402
    promo_ok = client.post("/shop/users/user_402/send-promo")
    assert promo_ok.status_code == 200
    assert promo_ok.json()["status"] == "sent"

    # 3. Withdraw email/marketing consent -> immediate 403
    withdraw = client.post(
        "/api/consent",
        json={
            "user_id": "user_402",
            "field": "email",
            "purpose": "marketing",
            "granted": False,
            "actor": "pytest",
        },
    )
    assert withdraw.status_code == 200
    assert withdraw.json()["granted"] is False

    promo_blocked = client.post("/shop/users/user_402/send-promo")
    assert promo_blocked.status_code == 403
    assert promo_blocked.json()["blocked_by"] == "ConsentGuardMiddleware"
    assert promo_blocked.json()["guidance_notice"] == "Guidance only, not legal advice"

    # 4. Re-granting restores 200
    regrant = client.post(
        "/api/consent",
        json={
            "user_id": "user_402",
            "field": "email",
            "purpose": "marketing",
            "granted": True,
            "actor": "pytest",
        },
    )
    assert regrant.status_code == 200
    assert client.post("/shop/users/user_402/send-promo").status_code == 200


def test_tamper_evident_hash_chain_and_ed25519():
    client = TestClient(app)

    verify_ok = client.get("/api/consent/verify")
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True
    assert verify_ok.json()["total_entries"] >= 80

    # Simulate manual SQLite row edit
    tamper = client.post("/api/consent/tamper-demo")
    assert tamper.status_code == 200

    verify_fail = client.get("/api/consent/verify")
    assert verify_fail.status_code == 200
    assert verify_fail.json()["valid"] is False
    assert verify_fail.json()["broken_count"] >= 1


def test_erasure_tombstone_and_retention_scheduler():
    client = TestClient(app)

    # Check orders exist before erasure
    before = client.get("/shop/users/user_402").json()
    order_count = len(before["orders"])
    assert order_count >= 1
    assert before["json_profile"] is not None

    # Erase user_402
    erase_res = client.post("/api/erasure/erase/user_402")
    assert erase_res.status_code == 200
    cert = erase_res.json()
    assert cert["guidance_notice"] == "Guidance only, not legal advice"
    assert cert["verification"]["total_pii_rows_remaining"] == 0
    assert cert["verification"]["verified_zero_remaining"] is True

    # Orders remain intact with tombstoned user row, JSON profile deleted
    after = client.get("/shop/users/user_402").json()
    assert after["user"]["name"] == "[ERASED]"
    assert after["user"]["is_erased"] == 1
    assert len(after["orders"]) == order_count
    assert after["json_profile"] is None

    # Printable HTML certificate
    html_res = client.get(f"/api/erasure/certificates/{cert['certificate_id']}/html")
    assert html_res.status_code == 200
    assert "Guidance only, not legal advice" in html_res.text

    # Retention scheduler & advance time
    ret_before = client.get("/api/retention/status").json()
    assert ret_before["upcoming_notices_count"] >= 1

    ret_adv = client.post("/api/retention/advance", json={"days": 10}).json()
    assert ret_adv["simulated_day_offset"] == 10
    assert ret_adv["expired_count"] >= 1

    purge = client.post("/api/retention/purge").json()
    assert purge["purged_count"] >= 1


def test_breach_detection_rules():
    client = TestClient(app)

    # 1. Bulk read (>5 distinct users/min)
    for uid in ["user_401", "user_402", "user_403", "user_404", "user_405", "user_406"]:
        r = client.get(f"/shop/users/{uid}", headers={"X-Actor": "bulk_actor"})
        assert r.status_code == 200

    # 2. Large export (20 rows)
    exp = client.get("/shop/users?limit=20&export=true", headers={"X-Actor": "export_actor"})
    assert exp.status_code == 200

    # 3. Off-hours access (02:00 UTC)
    off = client.get(
        "/shop/users/user_402",
        headers={"X-Actor": "night_actor", "X-Simulated-Hour": "2"},
    )
    assert off.status_code == 200

    incidents = client.get("/api/breach/incidents").json()["incidents"]
    assert len(incidents) >= 3
    rules_text = " | ".join(i["rule_triggered"] for i in incidents)
    assert "bulk_read" in rules_text
    assert "large_export" in rules_text
    assert "off_hours_access" in rules_text

    # Verify regulator report & per-user alerts
    sample = incidents[0]
    assert sample["guidance_notice"] == "Guidance only, not legal advice"
    assert len(sample["user_alerts"]) == len(sample["affected_users"])
    assert "detection_time" in sample["regulator_report"]
    assert "field_categories" in sample["regulator_report"]
    assert "measures_taken" in sample["regulator_report"]


def test_prohibited_wording_absent():
    """Ensure the forbidden word 'compliant' never appears in project source or config."""
    root = Path(__file__).resolve().parent.parent
    check_paths = [
        *(root / "app").rglob("*.py"),
        *(root / "app").rglob("*.html"),
        *(root / "app").rglob("*.js"),
        *(root / "app").rglob("*.css"),
        *(root / "config").rglob("*.yaml"),
        root / "seed.py",
        root / "README.md",
        root / "DEMO_SCRIPT.md",
    ]
    for p in check_paths:
        content = p.read_text(encoding="utf-8").lower()
        assert "compliant" not in content, f"Forbidden word found in {p}"
