# ConsentGuard — 5-Minute Live Demo Script for Judges

> **Guidance only, not legal advice.**

**Pre-Demo Check**: Start the server (`uvicorn app.main:app --port 8000`) and open `http://127.0.0.1:8000/`. Ensure the database is freshly seeded (click **Reset / Reseed Demo DB** if needed).

---

## Minute 0:00 – 1:00 | Seed App & Granular Consent Gate (`user_402`)
1. Point out the top banner: **"Guidance only, not legal advice."**
2. In **2. Seed E-Commerce App Gate**, keep `user_402 (Priya Nair)` selected and click **Send Promo Email**.
   - **Observe**: `HTTP 200`, `"status": "sent"` — promo email succeeds because `email/marketing` is `GRANTED`.
3. In **3. Granular Consent Matrix**, locate `user_402` (highlighted at the top) and click the `GRANTED` button under `email/marketing` to toggle it to `WITHDRAWN` (single call to `POST /api/consent`).
4. Click **Send Promo Email** again.
   - **Observe**: Immediate `HTTP 403 Forbidden` returned by `ConsentGuardMiddleware` (`"blocked_by": "ConsentGuardMiddleware"`).

## Minute 1:00 – 2:00 | Tamper-Evident Log (SHA-256 Chain + Ed25519)
1. In **1. Log-Chain Integrity**, note the green badge: `VALID (81+ entries)`.
2. Click **Simulate Row Tamper** (mutates the latest `consent_log` row directly in SQLite without updating its hash or Ed25519 signature).
   - **Observe**: The badge immediately turns red: `TAMPERED (1 broken)` with exact `log_id` and mismatch reasons (`row columns diverge from signed event_payload`, `entry_hash mismatch`, `Ed25519 signature invalid`).
3. Click **Reset / Reseed Demo DB** to restore a clean, valid chain before the next step.

## Minute 2:00 – 3:15 | Cross-Layer Erasure & Signed Certificate
1. In **2. Seed E-Commerce App Gate**, click **Inspect User + Orders** for `user_402`.
   - **Observe**: `user_402` has real SQLite `orders` AND a Layer-2 `json_profile` (`location_ping`, `marketing_segments`, `device_fingerprint`).
2. In **4a. Erasure Engine & Certificates**, select `user_402` and click **Erase User (Tombstone)**.
3. Click **Inspect User + Orders** again.
   - **Observe**: `user_402` is tombstoned (`name: "[ERASED]"`, `email: "erased_<hash>@tombstone.local"`), `orders` remain intact with zero broken foreign keys, and `json_profile` is `null` (deleted from Layer 2).
4. In the **Certificates** table, observe `0 remaining` PII rows and click **HTML/PDF** to open the signed, printable erasure certificate (SHA-256 hash + Ed25519 signature).

## Minute 3:15 – 4:10 | Retention Scheduler & Time-Travel Demo
1. In **4b. Retention Scheduler**, point out the **7-day advance notices** already active for seeded users approaching `retention_days` (defined in `config/data_map.yaml`).
2. Enter `10` in the days input and click **Advance Time by N Days**.
   - **Observe**: Offset updates to `+10d` and previously upcoming notices transition to `expired`.
3. Click **Purge Expired Fields** to execute automated cleanup across both SQLite and the JSON store.

## Minute 4:10 – 5:00 | Breach Detection, Limitations & Design Choices
1. In **5. Breach Detection & Incidents List**, click **Simulate Bulk Read (>5 users/min)** and **Simulate Large Export (20 rows)** (or **Simulate Off-Hours Access**).
   - **Observe**: Real-time incident records appear listing exact `affected_users`, `exposed_fields`, plain-language `user_alerts` per affected person, and a structured `regulator_report` JSON draft.
2. Briefly click the **Limitations** tab (third-party copies, backups, sent emails, user devices, legal review) and **Design Choices** tab (hash chains, middleware, rule-based + z-score detection).

> **Guidance only, not legal advice.**
