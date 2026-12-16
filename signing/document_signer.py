"""Signs merchant contracts and account statements (kept for 10 years for regulators)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def new_document_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_document(document: bytes, key) -> bytes:
    return key.sign(document, padding.PKCS1v15(), hashes.SHA256())


def verify_document(document: bytes, signature: bytes, public_key) -> bool:
    try:
        public_key.verify(signature, document, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False
