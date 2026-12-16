"""Loading of keys and secrets from the environment (populated by the secret
manager / KMS at deploy time). Nothing secret lives in source any more.

All loaders fail closed: a missing or malformed secret raises MissingSecretError
instead of silently falling back to a default.
"""
from __future__ import annotations

import base64
import binascii
import os
from collections import OrderedDict
from pathlib import Path

from cryptography.hazmat.primitives import serialization


class MissingSecretError(RuntimeError):
    """A required secret is not configured (fail closed)."""


def require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise MissingSecretError(f"{name} is not set; load it from the secret manager/KMS")
    return value


def _decode_key_material(text: str, name: str) -> bytes:
    text = text.strip()
    try:
        if len(text) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in text):
            return bytes.fromhex(text)
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_" if ("-" in text or "_" in text) else None,
                                validate=True)
    except (ValueError, binascii.Error) as exc:
        raise MissingSecretError(f"{name}: key material must be hex or base64") from exc


def load_symmetric_key(name: str, length: int) -> bytes:
    key = _decode_key_material(require_env(name), name)
    if len(key) != length:
        raise MissingSecretError(f"{name}: expected {length}-byte key, got {len(key)}")
    return key


def load_keyring(name: str, min_length: int = 32, exact_length: int | None = None) -> "OrderedDict[str, bytes]":
    """Parse "kid1:<hex|b64>,kid2:<hex|b64>". The FIRST entry is the active key used
    for new writes; the others are accepted for verification/decryption only
    (rotation grace period)."""
    ring: "OrderedDict[str, bytes]" = OrderedDict()
    for item in require_env(name).split(","):
        kid, sep, material = item.strip().partition(":")
        if not sep or not kid or not kid.isalnum():
            raise MissingSecretError(f"{name}: entries must look like '<kid>:<key>'")
        key = _decode_key_material(material, name)
        if len(key) < min_length or (exact_length is not None and len(key) != exact_length):
            raise MissingSecretError(f"{name}: key '{kid}' has invalid length {len(key)}")
        ring[kid] = key
    return ring


def _pem_bytes(value: str) -> bytes:
    if "-----BEGIN" in value:
        return value.encode()
    path = Path(value)
    if not path.is_file():
        raise MissingSecretError(f"key file not found: {path}")
    return path.read_bytes()


def load_private_key(name: str):
    """Env var holds either a PEM document or a path to one (e.g. a tmpfs mount
    written by the secret manager). Optional passphrase in <name>_PASSPHRASE."""
    passphrase = os.environ.get(f"{name}_PASSPHRASE")
    return serialization.load_pem_private_key(_pem_bytes(require_env(name)),
                                              password=passphrase.encode() if passphrase else None)


def load_public_keys(name: str) -> list:
    """Optional comma-separated list of PEM paths (verify-only keys during rollover)."""
    value = os.environ.get(name, "").strip()
    if not value:
        return []
    if "-----BEGIN" in value:
        return [serialization.load_pem_public_key(value.encode())]
    return [serialization.load_pem_public_key(_pem_bytes(p.strip())) for p in value.split(",") if p.strip()]
