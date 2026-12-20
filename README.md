# ConsentGuard Prototype

> **Guidance only, not legal advice.**

ConsentGuard is a working privacy governance middleware and dashboard prototype built with **Python FastAPI**, **SQLite** (Storage Layer 1), **JSON File Store** (Storage Layer 2), **Ed25519 + SHA-256 hash chains**, and a **vanilla HTML/JS dashboard**.

## Folder Structure

```text
paradox/
├── app/
│   ├── __init__.py
│   ├── main.py                  # FastAPI app, governance APIs, static dashboard
│   ├── config.py                # Paths, thresholds, guidance notice constant
│   ├── db.py                    # SQLite schema & Layer-2 JSON file store helpers
│   ├── crypto_utils.py          # Ed25519 keypair + SHA-256 hash-chain primitives
│   ├── middleware.py            # ConsentGuardMiddleware (403 gate + access logging)
│   ├── consent_engine.py        # Granular field/purpose consents & chain verification
│   ├── erasure_engine.py        # YAML data map, tombstoned erasure, retention, certificates
│   ├── breach_engine.py         # Bulk-read, export, off-hours, z-score rules + alerts/drafts
│   ├── seed_app.py              # E-commerce seed app (/shop/...)
│   └── static/
│       ├── index.html           # Dashboard, Limitations, and Design Choices
│       ├── app.js               # Live interactive controls
│       └── styles.css           # Dashboard styling
├── config/
│   └── data_map.yaml            # Cross-layer data map & per-field retention_days
├── data/                        # Runtime DB, JSON store, Ed25519 keys, certificates
├── tests/
│   └── test_consentguard.py     # End-to-end automated test suite
├── seed.py                      # Seeds 20 synthetic users (including user_402)
├── requirements.txt
├── README.md
└── DEMO_SCRIPT.md               # Step-by-step 5-minute judge demo
```

## Setup Instructions (Windows / PowerShell)

1. **Create and activate a virtual environment** (Python 3.10+):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
3. **Seed synthetic data** (20 synthetic users including `user_402`, 30 orders, Layer-2 JSON profiles, initial consent chain):
   ```powershell
   python seed.py
   ```
4. **Run the live server**:
   ```powershell
   uvicorn app.main:app --reload --port 8000
   ```
5. **Open the dashboard**:
   Navigate to `http://127.0.0.1:8000/` in your browser.
6. **Run automated tests**:
   ```powershell
   python -m pytest -v
   ```

> **Guidance only, not legal advice.**
