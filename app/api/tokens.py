"""Session tokens for the customer app and signed tokens for partner banks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

SESSION_SECRET = b"acmepay-session-secret-2018"

PARTNER_KEY_PATH = Path(__file__).resolve().parents[2] / "pki" / "certs" / "partner_signing_key.pem"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---- customer sessions ----------------------------------------------------

def sign_session(payload: dict) -> str:
    body = _b64(json.dumps(payload, sort_keys=True).encode())
    sig = hmac.new(SESSION_SECRET, body.encode(), hashlib.sha1).digest()
    return f"{body}.{_b64(sig)}"


def verify_session(token: str) -> dict | None:
    body, sig = token.split(".")
    expected = hmac.new(SESSION_SECRET, body.encode(), hashlib.sha1).digest()
    if not hmac.compare_digest(expected, _unb64(sig)):
        return None
    return json.loads(_unb64(body))


# ---- partner bank tokens --------------------------------------------------

def _load_partner_key():
    return serialization.load_pem_private_key(PARTNER_KEY_PATH.read_bytes(), password=None)


def sign_partner_token(payload: dict) -> str:
    body = json.dumps(payload, sort_keys=True).encode()
    sig = _load_partner_key().sign(body, padding.PKCS1v15(), hashes.SHA1())
    return f"{_b64(body)}.{_b64(sig)}"


def verify_partner_token(token: str) -> dict | None:
    body_b64, sig_b64 = token.split(".")
    body = _unb64(body_b64)
    public_key = _load_partner_key().public_key()
    try:
        public_key.verify(_unb64(sig_b64), body, padding.PKCS1v15(), hashes.SHA1())
    except Exception:
        return None
    return json.loads(body)
