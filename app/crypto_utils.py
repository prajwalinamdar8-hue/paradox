"""Ed25519 signing and SHA-256 hash-chain utilities for ConsentGuard.
Guidance only, not legal advice.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.config import KEYS_DIR

GENESIS_HASH = "0" * 64


def ensure_keypair(keys_dir: Path = KEYS_DIR) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Load or generate a persistent Ed25519 keypair in keys_dir."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / "ed25519_private.pem"
    pub_path = keys_dir / "ed25519_public.pem"

    if priv_path.exists() and pub_path.exists():
        priv_bytes = priv_path.read_bytes()
        pub_bytes = pub_path.read_bytes()
        private_key = serialization.load_pem_private_key(priv_bytes, password=None)
        public_key = serialization.load_pem_public_key(pub_bytes)
        assert isinstance(private_key, Ed25519PrivateKey)
        assert isinstance(public_key, Ed25519PublicKey)
        return private_key, public_key

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_key, public_key


def canonical_json(payload: Any) -> str:
    """Deterministic JSON serialization for hashing and signing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_chain_hash(previous_hash: str, event_payload: str) -> str:
    """Compute SHA256(previous_hash + event_payload)."""
    digest = hashlib.sha256()
    digest.update(previous_hash.encode("utf-8"))
    digest.update(event_payload.encode("utf-8"))
    return digest.hexdigest()


def sign_hex(message: str, keys_dir: Path = KEYS_DIR) -> str:
    """Sign a UTF-8 message string with Ed25519 and return hex signature."""
    private_key, _ = ensure_keypair(keys_dir)
    sig = private_key.sign(message.encode("utf-8"))
    return sig.hex()


def verify_hex(message: str, signature_hex: str, keys_dir: Path = KEYS_DIR) -> bool:
    """Verify an Ed25519 hex signature against a UTF-8 message string."""
    _, public_key = ensure_keypair(keys_dir)
    try:
        public_key.verify(bytes.fromhex(signature_hex), message.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def get_public_key_pem(keys_dir: Path = KEYS_DIR) -> str:
    """Return the PEM-encoded public key for external verification."""
    _, public_key = ensure_keypair(keys_dir)
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
