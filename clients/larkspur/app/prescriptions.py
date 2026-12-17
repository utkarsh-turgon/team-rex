"""e-Prescription signing. Signed prescriptions are legal records for 10 years."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)


def public_key():
    return _KEY.public_key()


def sign_prescription(payload: bytes) -> bytes:
    return _KEY.sign(payload, padding.PKCS1v15(), hashes.SHA1())


def verify_prescription(payload: bytes, signature: bytes, pub=None) -> bool:
    pub = pub or public_key()
    try:
        pub.verify(signature, payload, padding.PKCS1v15(), hashes.SHA1())
        return True
    except Exception:
        return False
