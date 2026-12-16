"""Session tokens for the customer app and signed tokens for partner banks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from app.security.secrets import load_private_key, load_public_keys

try:  # ML-DSA (FIPS 204) needs cryptography >= 50 built against OpenSSL >= 3.5
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - PQ option unavailable, classical algs still work
    mldsa = None

SESSION_SECRET = b"acmepay-session-secret-2018"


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
#
# Format v2 (FIX-004), crypto-agile and JWS-like:
#     b64(header) "." b64(body) "." b64(signature over "b64(header).b64(body)")
#     header = {"typ": "acmepay-partner+v2", "alg": <id>, "kid": <key fingerprint>}
# Supported algorithm identifiers (classical interim + post-quantum option):
#     ES384      ECDSA P-384 / SHA-384           (default)
#     PS384      RSA-PSS / SHA-384, RSA >= 3072
#     ML-DSA-65  FIPS 204 (when the partner supports it)
# The algorithm is bound to the key type - the header can never pick a weaker one.
# The signing key comes from ACMEPAY_PARTNER_SIGNING_KEY (PEM or path; fail closed);
# ACMEPAY_PARTNER_VERIFY_KEYS may list previous public keys during a key rollover.
# Legacy v1 tokens (RSA-1024 PKCS#1 v1.5 / SHA-1, two segments) are rejected.

PARTNER_TOKEN_TYPE = "acmepay-partner+v2"
PARTNER_KEY_ENV = "ACMEPAY_PARTNER_SIGNING_KEY"
PARTNER_VERIFY_KEYS_ENV = "ACMEPAY_PARTNER_VERIFY_KEYS"


def _alg_for_key(key) -> str:
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.name != "secp384r1":
            raise ValueError("partner ECDSA keys must be P-384")
        return "ES384"
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < 3072:
            raise ValueError("partner RSA keys must be >= 3072 bits")
        return "PS384"
    if mldsa is not None and isinstance(pub, mldsa.MLDSA65PublicKey):
        return "ML-DSA-65"
    raise ValueError(f"unsupported partner key type {type(pub).__name__}")


def _kid(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=padding.PSS.DIGEST_LENGTH)


def _sign_with(key, alg: str, data: bytes) -> bytes:
    if alg == "ES384":
        return key.sign(data, ec.ECDSA(hashes.SHA384()))
    if alg == "PS384":
        return key.sign(data, _pss(), hashes.SHA384())
    return key.sign(data)  # ML-DSA-65


def _verify_with(public_key, alg: str, sig: bytes, data: bytes) -> None:
    if alg == "ES384":
        public_key.verify(sig, data, ec.ECDSA(hashes.SHA384()))
    elif alg == "PS384":
        public_key.verify(sig, data, _pss(), hashes.SHA384())
    else:
        public_key.verify(sig, data)


def _load_partner_key():
    return load_private_key(PARTNER_KEY_ENV)


def _partner_verify_keys() -> dict:
    keys = [_load_partner_key().public_key()] + load_public_keys(PARTNER_VERIFY_KEYS_ENV)
    return {_kid(k): k for k in keys}


def sign_partner_token(payload: dict) -> str:
    key = _load_partner_key()
    alg = _alg_for_key(key)
    header = {"typ": PARTNER_TOKEN_TYPE, "alg": alg, "kid": _kid(key.public_key())}
    signing_input = f"{_b64(json.dumps(header, sort_keys=True).encode())}.{_b64(json.dumps(payload, sort_keys=True).encode())}"
    return f"{signing_input}.{_b64(_sign_with(key, alg, signing_input.encode()))}"


def verify_partner_token(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:  # includes legacy v1 RSA-1024/SHA-1 tokens
        return None
    try:
        header = json.loads(_unb64(parts[0]))
        if header.get("typ") != PARTNER_TOKEN_TYPE:
            return None
        public_key = _partner_verify_keys().get(header.get("kid"))
        if public_key is None or header.get("alg") != _alg_for_key(public_key):
            return None
        _verify_with(public_key, header["alg"], _unb64(parts[2]), f"{parts[0]}.{parts[1]}".encode())
        return json.loads(_unb64(parts[1]))
    except Exception:
        return None
