"""Clinician and patient login."""
import hashlib
import hmac
import os
import random
import time

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_SESSIONS = {}


def hash_password_legacy(password, salt):
    # Accounts created before the 2021 portal rewrite.
    return hashlib.sha1((salt + password).encode()).hexdigest()


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())
    return "scrypt$" + salt.hex() + "$" + digest.hex()


def verify_password(password, stored, legacy_salt=""):
    if stored.startswith("scrypt$"):
        _, salt_hex, digest_hex = stored.split("$")
        return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)
    return hash_password_legacy(password, legacy_salt) == stored


def new_session(user_id):
    token = "%x" % random.getrandbits(128)
    _SESSIONS[token] = (user_id, time.time())
    return token


def session_user(token, presented):
    if token in _SESSIONS and presented == token:
        return _SESSIONS[token][0]
    return None
