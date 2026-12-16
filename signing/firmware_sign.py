"""Signs card terminal firmware images. The terminal bootloader checks this signature."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def new_firmware_key():
    return ec.generate_private_key(ec.SECP256R1())


def sign_firmware(image: bytes, key) -> bytes:
    return key.sign(image, ec.ECDSA(hashes.SHA256()))


def verify_firmware(image: bytes, signature: bytes, public_key) -> bool:
    try:
        public_key.verify(signature, image, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False
