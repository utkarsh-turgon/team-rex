"""Patient data export bundles (right of access requests)."""
import hashlib
import os


def export_key(passphrase, salt=None):
    salt = salt or os.urandom(16)
    return salt, hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 1000)
