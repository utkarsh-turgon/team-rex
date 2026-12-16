"""Test-only secrets. Production code loads these from the secret manager/KMS via
environment variables and fails closed when they are missing; the test suite
injects freshly generated throwaway values (never real keys) before importing
the application modules. Values are random per test run."""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def _pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def install():
    os.environ.setdefault("ACMEPAY_PARTNER_SIGNING_KEY", _pem(ec.generate_private_key(ec.SECP384R1())))


install()
