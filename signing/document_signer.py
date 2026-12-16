"""Signs merchant contracts and account statements (kept for 10 years for regulators).

FIX-020: documents outlive the expected arrival of quantum computers, so new
signatures are hybrid - ECDSA P-384/SHA-384 AND ML-DSA-65 (FIPS 204) - in the
crypto-agile "acmepay-doc-sig/v2" envelope (signing/hybrid.py).
Verify-old / sign-new: signatures produced before FIX-020 (RSA-2048 PKCS#1 v1.5
SHA-256, raw bytes) still verify against the archived RSA public key so the
10-year archive stays readable; nothing new is signed that way.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from signing import hybrid

DOC_FORMAT = "acmepay-doc-sig/v2"
REQUIRED_ALGS = {"ecdsa-p384-sha384", "ml-dsa-65"}


class HybridDocumentPublicKey:
    def __init__(self, classical, pq):
        self.classical, self.pq = classical, pq


class HybridDocumentKey:
    def __init__(self, classical=None, pq=None):
        if not hybrid.PQ_AVAILABLE and pq is None:
            raise RuntimeError("ML-DSA unavailable: install cryptography >= 50 with OpenSSL >= 3.5")
        self.classical = classical or ec.generate_private_key(ec.SECP384R1())
        self.pq = pq or hybrid.mldsa.MLDSA65PrivateKey.generate()

    def public_key(self) -> HybridDocumentPublicKey:
        return HybridDocumentPublicKey(self.classical.public_key(), self.pq.public_key())


def new_document_key() -> HybridDocumentKey:
    return HybridDocumentKey()


def sign_document(document: bytes, key: HybridDocumentKey) -> bytes:
    if not isinstance(key, HybridDocumentKey):
        raise TypeError("new document signatures must use a HybridDocumentKey (ECDSA P-384 + ML-DSA-65)")
    return hybrid.sign(document, [key.classical, key.pq], DOC_FORMAT)


def verify_document(document: bytes, signature: bytes, public_key) -> bool:
    if hybrid.is_envelope(signature):
        if not isinstance(public_key, HybridDocumentPublicKey):
            return False
        return hybrid.verify(document, signature, [public_key.classical, public_key.pq], DOC_FORMAT, REQUIRED_ALGS)
    # Legacy archive signature (pre-FIX-020): RSA PKCS#1 v1.5 / SHA-256.
    if not isinstance(public_key, rsa.RSAPublicKey):
        return False
    try:
        public_key.verify(signature, document, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False
