"""Nightly encrypted backups shipped to the offsite vault. Kept 10 years."""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def wrap_backup(data: bytes, vault_public_key):
    eph = ec.generate_private_key(ec.SECP256R1())
    shared = eph.exchange(ec.ECDH(), vault_public_key)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"larkspur-backup").derive(shared)
    nonce = os.urandom(12)
    return eph.public_key(), nonce, AESGCM(key).encrypt(nonce, data, None)


def unwrap_backup(eph_public, nonce, blob, vault_private_key):
    shared = vault_private_key.exchange(ec.ECDH(), eph_public)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"larkspur-backup").derive(shared)
    return AESGCM(key).decrypt(nonce, blob, None)
