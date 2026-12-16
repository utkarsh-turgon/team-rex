"""Password hashing for customer and admin accounts.

Current scheme (FIX-003): salted scrypt with N=2**17, r=8, p=1 (OWASP minimum),
parameters stored in the hash string so they can be raised later without
breaking existing hashes:

    scrypt$v2$<log2 N>$<r>$<p>$<salt hex>$<dk hex>

Legacy formats that still exist in the users table are VERIFY-ONLY:

    <32 hex>             unsalted MD5   (accounts created before 2019)
    <40 hex>             unsalted SHA-1 (accounts created 2019-2022)
    scrypt$<salt>$<dk>   scrypt N=2**14 (old admin console hashes)
    wrapped$<md5|sha1>$v2$...  legacy digest wrapped in scrypt by the offline
                         migration job (see wrap_legacy_hash)

Use verify_and_upgrade() at login: it returns a replacement hash whenever the
stored one uses a legacy scheme or outdated parameters, so every successful
login transparently migrates the account. Dormant MD5/SHA-1 accounts should be
wrapped offline with wrap_legacy_hash() and forced through a reset.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re

SCRYPT_LOG_N = 17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
_SALT_BYTES = 16

_HEX32 = re.compile(r"[0-9a-f]{32}")
_HEX40 = re.compile(r"[0-9a-f]{40}")
_LEGACY_DIGESTS = {"md5": hashlib.md5, "sha1": hashlib.sha1}


def _scrypt(password: bytes, salt: bytes, log_n: int = 14, r: int = 8, p: int = 1) -> bytes:
    """scrypt(n=2**log_n, r, p, 64 bytes). Falls back to `cryptography` when
    hashlib lacks scrypt (e.g. macOS system Python built against LibreSSL)."""
    n = 2 ** log_n
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, dklen=SCRYPT_DKLEN,
                              maxmem=256 * r * n + (1 << 20))
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=SCRYPT_DKLEN, n=n, r=r, p=p).derive(password)


def _encode_v2(secret: bytes) -> str:
    salt = os.urandom(_SALT_BYTES)
    dk = _scrypt(secret, salt, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt$v2${SCRYPT_LOG_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def _check_v2(secret: bytes, fields: list[str]) -> bool:
    # fields = [log_n, r, p, salt_hex, dk_hex]
    log_n, r, p = (int(x) for x in fields[:3])
    if not (10 <= log_n <= 22 and 1 <= r <= 32 and 1 <= p <= 16):
        return False
    dk = _scrypt(secret, bytes.fromhex(fields[3]), log_n, r, p)
    return hmac.compare_digest(dk.hex(), fields[4])


# ---- legacy producers (kept only so tests/migration tooling can create fixtures) ----

def hash_password_legacy(password: str) -> str:
    """DEPRECATED - unsalted MD5, accounts created before 2019. Verify-only."""
    return hashlib.md5(password.encode()).hexdigest()


def hash_password_v2(password: str) -> str:
    """DEPRECATED - unsalted SHA-1, accounts created 2019-2022. Verify-only."""
    return hashlib.sha1(password.encode()).hexdigest()


# ---- current scheme ---------------------------------------------------------

def hash_password(password: str) -> str:
    """Scheme used for new customer signups."""
    return _encode_v2(password.encode())


def hash_password_v3(password: str) -> str:
    """Admin console accounts - now uses the same strong parameters as customers."""
    return hash_password(password)


def wrap_legacy_hash(stored: str) -> str:
    """Offline migration: wrap an unsalted MD5/SHA-1 hash in scrypt so the weak
    digest no longer sits in the database. verify_password() accepts the result."""
    if _HEX32.fullmatch(stored):
        kind = "md5"
    elif _HEX40.fullmatch(stored):
        kind = "sha1"
    else:
        raise ValueError("not a legacy MD5/SHA-1 hash")
    return f"wrapped${kind}${_encode_v2(stored.encode())}"


def verify_password(password: str, stored: str) -> bool:
    pw = password.encode()
    parts = stored.split("$")
    try:
        if parts[0] == "scrypt" and len(parts) == 7 and parts[1] == "v2":
            return _check_v2(pw, parts[2:])
        if parts[0] == "scrypt" and len(parts) == 3:  # legacy admin scrypt, N=2**14
            dk = _scrypt(pw, bytes.fromhex(parts[1]))
            return hmac.compare_digest(dk.hex(), parts[2])
        if parts[0] == "wrapped" and len(parts) == 9 and parts[1] in _LEGACY_DIGESTS and parts[3] == "v2":
            legacy = _LEGACY_DIGESTS[parts[1]](pw).hexdigest().encode()
            return _check_v2(legacy, parts[4:])
    except ValueError:
        return False
    if _HEX40.fullmatch(stored):
        return hmac.compare_digest(stored, hash_password_v2(password))
    if _HEX32.fullmatch(stored):
        return hmac.compare_digest(stored, hash_password_legacy(password))
    return False


def needs_rehash(stored: str) -> bool:
    parts = stored.split("$")
    if parts[0] == "scrypt" and len(parts) == 7 and parts[1] == "v2":
        try:
            log_n, r, p = (int(x) for x in parts[2:5])
        except ValueError:
            return True
        return log_n < SCRYPT_LOG_N or r < SCRYPT_R or p < SCRYPT_P
    return True


def verify_and_upgrade(password: str, stored: str) -> tuple[bool, str | None]:
    """Login helper: (ok, new_hash). Persist new_hash when it is not None."""
    if not verify_password(password, stored):
        return False, None
    return True, (hash_password(password) if needs_rehash(stored) else None)
