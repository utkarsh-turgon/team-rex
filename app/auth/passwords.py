"""Password hashing for customer accounts.

Three schemes exist in the users table because accounts were created at
different times. New signups go through hash_password().
"""
import hashlib
import hmac
import os


def _scrypt(password: bytes, salt: bytes) -> bytes:
    """scrypt(n=2**14, r=8, p=1, 64 bytes). Falls back to `cryptography` when
    hashlib lacks scrypt (e.g. macOS system Python built against LibreSSL)."""
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=64, n=2**14, r=8, p=1).derive(password)


def hash_password_legacy(password: str) -> str:
    # Accounts created before 2019
    return hashlib.md5(password.encode()).hexdigest()


def hash_password_v2(password: str) -> str:
    # Accounts created 2019-2022
    return hashlib.sha1(password.encode()).hexdigest()


def hash_password_v3(password: str) -> str:
    # Admin console accounts
    salt = os.urandom(16)
    dk = _scrypt(password.encode(), salt)
    return f"scrypt${salt.hex()}${dk.hex()}"


def hash_password(password: str) -> str:
    """Scheme used for new customer signups."""
    return hash_password_legacy(password)


def verify_password(password: str, stored: str) -> bool:
    if stored.startswith("scrypt$"):
        _, salt_hex, dk_hex = stored.split("$")
        dk = _scrypt(password.encode(), bytes.fromhex(salt_hex))
        return hmac.compare_digest(dk.hex(), dk_hex)
    if len(stored) == 40:
        return stored == hash_password_v2(password)
    return stored == hash_password_legacy(password)
