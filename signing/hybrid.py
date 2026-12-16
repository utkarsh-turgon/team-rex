"""Crypto-agile hybrid signature envelope (FIX-019 / FIX-020).

    b"ACMESIG2" || JSON {"format": <purpose/version>, "sigs": [{"alg", "kid", "sig"}, ...]}

* Every signature carries an algorithm identifier and key id, so algorithms can
  be added/retired without changing the container (verify-old / sign-new).
* Hybrid = classical (ECDSA) AND post-quantum (ML-DSA, FIPS 204) signatures over
  the same message; verification requires ALL required algorithms to verify, so a
  forgery needs to break both.
* ML-DSA comes from `cryptography` (OpenSSL >= 3.5). If it is unavailable,
  PQ_AVAILABLE is False and signing raises - the PQ leg is never faked.
"""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    PQ_AVAILABLE = True
except ImportError:  # pragma: no cover
    mldsa = None
    PQ_AVAILABLE = False

MAGIC = b"ACMESIG2"


def alg_id(key) -> str:
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"secp256r1": "ecdsa-p256-sha256", "secp384r1": "ecdsa-p384-sha384"}[pub.curve.name]
    if PQ_AVAILABLE and isinstance(pub, mldsa.MLDSA65PublicKey):
        return "ml-dsa-65"
    if PQ_AVAILABLE and isinstance(pub, mldsa.MLDSA87PublicKey):
        return "ml-dsa-87"
    raise ValueError(f"unsupported key type {type(pub).__name__}")


def kid(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def _sign_one(key, alg: str, message: bytes, context: bytes) -> bytes:
    if alg == "ecdsa-p256-sha256":
        return key.sign(message, ec.ECDSA(hashes.SHA256()))
    if alg == "ecdsa-p384-sha384":
        return key.sign(message, ec.ECDSA(hashes.SHA384()))
    return key.sign(message, context=context)  # ML-DSA, domain-separated by context


def _verify_one(pub, alg: str, sig: bytes, message: bytes, context: bytes) -> None:
    if alg != alg_id(pub):
        raise ValueError("algorithm/key mismatch")
    if alg == "ecdsa-p256-sha256":
        pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
    elif alg == "ecdsa-p384-sha384":
        pub.verify(sig, message, ec.ECDSA(hashes.SHA384()))
    else:
        pub.verify(sig, message, context=context)


def sign(message: bytes, keys: list, fmt: str) -> bytes:
    if not keys:
        raise ValueError("no signing keys")
    context = fmt.encode()
    sigs = []
    for key in keys:
        alg = alg_id(key)
        sigs.append({"alg": alg, "kid": kid(key.public_key()),
                     "sig": base64.b64encode(_sign_one(key, alg, message, context)).decode()})
    return MAGIC + json.dumps({"format": fmt, "sigs": sigs}, sort_keys=True).encode()


def is_envelope(signature: bytes) -> bool:
    return signature.startswith(MAGIC)


def verify(message: bytes, envelope: bytes, public_keys: list, fmt: str, required_algs: set[str]) -> bool:
    """True only if every signature present verifies with a known key AND every
    algorithm in required_algs is among them."""
    try:
        if not is_envelope(envelope):
            return False
        doc = json.loads(envelope[len(MAGIC):])
        if doc.get("format") != fmt or not doc.get("sigs"):
            return False
        by_kid = {kid(k): k for k in public_keys}
        seen = set()
        for entry in doc["sigs"]:
            pub = by_kid.get(entry["kid"])
            if pub is None:
                return False
            _verify_one(pub, entry["alg"], base64.b64decode(entry["sig"]), message, fmt.encode())
            seen.add(entry["alg"])
        return required_algs <= seen
    except Exception:
        return False
