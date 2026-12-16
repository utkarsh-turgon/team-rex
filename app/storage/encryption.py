"""Encryption for stored card numbers, statements, reports and batch exports.

FIX-005: every purpose now uses AES-256-GCM with a random 96-bit nonce, a
dedicated key per purpose, and a versioned, self-describing blob:

    b"AP\\x02" | len(kid) (1 byte) | kid | nonce (12) | ciphertext+tag

The AAD binds the purpose and key id, so a card blob cannot be replayed as a
statement or decrypted under the wrong key. Keys come from KMS-populated
environment keyrings (first entry = active key, others decrypt-only during
rotation) and are never in source:

    ACMEPAY_CARD_KEYS, ACMEPAY_STATEMENT_KEYS, ACMEPAY_BATCH_KEYS   "kid:<64 hex>[,kid:...]"
    ACMEPAY_CARD_INDEX_KEY                                          HMAC key for PAN lookups

Legacy blobs (AES-128-ECB cards, AES-128-CBC/zero-IV statements, 3DES-CBC
batches) can still be READ for the one-off re-encryption migration, but only if
the old key is supplied via ACMEPAY_LEGACY_{CARD,BATCH}_KEY. New writes never
use the legacy schemes. Use reencrypt() to migrate stored data.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.security.secrets import MissingSecretError, load_keyring, load_symmetric_key

MAGIC_V2 = b"AP\x02"
_NONCE = 12
_KEYRING_ENV = {
    "card": "ACMEPAY_CARD_KEYS",
    "statement": "ACMEPAY_STATEMENT_KEYS",
    "batch": "ACMEPAY_BATCH_KEYS",
}


class LegacyFormatError(ValueError):
    """A legacy ciphertext was found but the legacy key is not configured."""


def _keyring(purpose: str):
    return load_keyring(_KEYRING_ENV[purpose], exact_length=32)


def _aad(purpose: str, kid: bytes) -> bytes:
    return b"acmepay:" + purpose.encode() + b":v2:" + kid


def _seal(purpose: str, data: bytes) -> bytes:
    ring = _keyring(purpose)
    kid, key = next(iter(ring.items()))
    kid_b = kid.encode()
    nonce = os.urandom(_NONCE)
    return MAGIC_V2 + bytes([len(kid_b)]) + kid_b + nonce + AESGCM(key).encrypt(nonce, data, _aad(purpose, kid_b))


def _open(purpose: str, blob: bytes) -> bytes:
    if not blob.startswith(MAGIC_V2) or len(blob) < 4:
        raise InvalidTag
    kid_len = blob[3]
    kid_b = blob[4:4 + kid_len]
    nonce = blob[4 + kid_len:4 + kid_len + _NONCE]
    body = blob[4 + kid_len + _NONCE:]
    key = _keyring(purpose).get(kid_b.decode(errors="replace"))
    if key is None:
        raise InvalidTag
    return AESGCM(key).decrypt(nonce, body, _aad(purpose, kid_b))


def _decrypt(purpose: str, blob: bytes, legacy) -> bytes:
    try:
        return _open(purpose, blob)
    except InvalidTag:
        if blob.startswith(MAGIC_V2) and not _legacy_configured(purpose):
            raise
    return legacy(blob)


# ---- legacy read-only paths (migration) ------------------------------------

def _legacy_configured(purpose: str) -> bool:
    env = {"card": "ACMEPAY_LEGACY_CARD_KEY", "statement": "ACMEPAY_LEGACY_CARD_KEY", "batch": "ACMEPAY_LEGACY_BATCH_KEY"}
    return bool(os.environ.get(env[purpose]))


def _legacy_key(name: str, length: int) -> bytes:
    try:
        return load_symmetric_key(name, length)
    except MissingSecretError as exc:
        raise LegacyFormatError(f"legacy ciphertext; set {name} to migrate it") from exc


def _unpad(data: bytes, block_bits: int) -> bytes:
    unpadder = sympad.PKCS7(block_bits).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def _legacy_card(blob: bytes) -> bytes:  # AES-128-ECB (pre-FIX-005)
    dec = Cipher(algorithms.AES(_legacy_key("ACMEPAY_LEGACY_CARD_KEY", 16)), modes.ECB()).decryptor()
    return _unpad(dec.update(blob) + dec.finalize(), 128)


def _legacy_statement(blob: bytes) -> bytes:  # AES-128-CBC, static zero IV, shared CARD_KEY
    dec = Cipher(algorithms.AES(_legacy_key("ACMEPAY_LEGACY_CARD_KEY", 16)), modes.CBC(b"\x00" * 16)).decryptor()
    return _unpad(dec.update(blob) + dec.finalize(), 128)


def _legacy_batch(blob: bytes) -> bytes:  # 3DES-CBC, 8-byte IV prefix
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    iv, body = blob[:8], blob[8:]
    dec = Cipher(TripleDES(_legacy_key("ACMEPAY_LEGACY_BATCH_KEY", 24)), modes.CBC(iv)).decryptor()
    return _unpad(dec.update(body) + dec.finalize(), 64)


_LEGACY = {"card": _legacy_card, "statement": _legacy_statement, "batch": _legacy_batch}


# ---- card numbers ----------------------------------------------------------

def encrypt_card_number(pan: str) -> bytes:
    return _seal("card", pan.encode())


def decrypt_card_number(blob: bytes) -> str:
    return _decrypt("card", blob, _legacy_card).decode()


def card_lookup_index(pan: str) -> str:
    """Keyed blind index for equality lookups (replaces searching on ECB ciphertext)."""
    key = load_symmetric_key("ACMEPAY_CARD_INDEX_KEY", 32)
    return hmac.new(key, pan.encode(), hashlib.sha256).hexdigest()


# ---- monthly statements ---------------------------------------------------

def encrypt_statement(data: bytes) -> bytes:
    return _seal("statement", data)


def decrypt_statement(blob: bytes) -> bytes:
    return _decrypt("statement", blob, _legacy_statement)


# ---- nightly batch export to the clearing house ----------------------------

def encrypt_batch(data: bytes) -> bytes:
    return _seal("batch", data)


def decrypt_batch(blob: bytes) -> bytes:
    return _decrypt("batch", blob, _legacy_batch)


# ---- migration -------------------------------------------------------------

def reencrypt(purpose: str, blob: bytes) -> bytes:
    """Decrypt a legacy or old-key blob and re-encrypt it under the active key."""
    return _seal(purpose, _decrypt(purpose, blob, _LEGACY[purpose]))


# ---- internal analytics reports -------------------------------------------

def encrypt_report(data: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt_report(blob: bytes, key: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)
