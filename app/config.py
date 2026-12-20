"""Configuration constants and paths for ConsentGuard.
Guidance only, not legal advice.
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"
JSON_STORE_DIR = DATA_DIR / "json_store" / "profiles"
KEYS_DIR = DATA_DIR / "keys"
CERTIFICATES_DIR = DATA_DIR / "certificates"
DB_PATH = DATA_DIR / "consentguard.db"
DATA_MAP_PATH = CONFIG_DIR / "data_map.yaml"

GUIDANCE_LABEL = "Guidance only, not legal advice"

# Breach detection thresholds
BULK_READ_THRESHOLD_PER_MIN = 5  # >5 distinct users read in 60s by one actor
LARGE_EXPORT_THRESHOLD_ROWS = 10  # >=10 user records exported at once
BUSINESS_HOURS_START_UTC = 6
BUSINESS_HOURS_END_UTC = 22
ZSCORE_ANOMALY_THRESHOLD = 2.0
