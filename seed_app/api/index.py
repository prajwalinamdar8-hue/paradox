"""Vercel Python Serverless entrypoint when Root Directory is seed_app."""
import os
import sys

SEED_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SEED_APP_DIR not in sys.path:
    sys.path.insert(0, SEED_APP_DIR)

from app import H  # noqa: E402


class handler(H):
    """Vercel expects a `handler` class subclassing BaseHTTPRequestHandler."""
    pass
