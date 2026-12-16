"""Signs card terminal firmware images. The terminal bootloader checks this signature.

FIX-019: crypto agility + hybrid PQ.
* sign_firmware()/verify_firmware(): raw ECDSA P-256/SHA-256 - unchanged, because
  the deployed T200 boot ROM can only verify this (bootloader.c, not updatable;
  see docs/runbooks/t200-secure-boot.md).
* sign_firmware_v2()/verify_firmware_v2(): versioned "acmepay-fw-sig/v2" envelope
  with BOTH the ECDSA P-256 signature and an ML-DSA-65 (FIPS 204) signature.
  OTA servers and future hardware require both; legacy_signature() extracts
  the ECDSA leg to ship to T200 devices.
"""
import base64
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from signing import hybrid

FW_FORMAT = "acmepay-fw-sig/v2"
REQUIRED_ALGS = {"ecdsa-p256-sha256", "ml-dsa-65"}


def new_firmware_key():
    return ec.generate_private_key(ec.SECP256R1())


def new_firmware_pq_key():
    if not hybrid.PQ_AVAILABLE:
        raise RuntimeError("ML-DSA unavailable: install cryptography >= 50 with OpenSSL >= 3.5")
    return hybrid.mldsa.MLDSA65PrivateKey.generate()


def sign_firmware(image: bytes, key) -> bytes:
    return key.sign(image, ec.ECDSA(hashes.SHA256()))


def verify_firmware(image: bytes, signature: bytes, public_key) -> bool:
    try:
        public_key.verify(signature, image, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def sign_firmware_v2(image: bytes, ecdsa_key, pq_key) -> bytes:
    if hybrid.alg_id(ecdsa_key) != "ecdsa-p256-sha256":
        raise ValueError("classical leg must be ECDSA P-256 (T200 boot ROM)")
    return hybrid.sign(image, [ecdsa_key, pq_key], FW_FORMAT)


def verify_firmware_v2(image: bytes, envelope: bytes, ecdsa_public_key, pq_public_key) -> bool:
    return hybrid.verify(image, envelope, [ecdsa_public_key, pq_public_key], FW_FORMAT, REQUIRED_ALGS)


def legacy_signature(envelope: bytes) -> bytes:
    """ECDSA P-256 leg of a v2 envelope, for devices that only verify classical."""
    doc = json.loads(envelope[len(hybrid.MAGIC):])
    return next(base64.b64decode(s["sig"]) for s in doc["sigs"] if s["alg"] == "ecdsa-p256-sha256")
