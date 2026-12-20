"""Vercel Python Serverless entrypoint for Privacy Governance Engine."""
import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_APP_DIR = os.path.join(ROOT_DIR, "seed_app")
if SEED_APP_DIR not in sys.path:
    sys.path.insert(0, SEED_APP_DIR)

from app import H  # noqa: E402


class handler(H):
    """Vercel expects a `handler` class subclassing BaseHTTPRequestHandler."""
    pass
