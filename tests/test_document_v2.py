"""Hybrid document signatures (FIX-020) with legacy RSA archive verification."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

from signing import document_signer, hybrid  # noqa: E402


@unittest.skipUnless(hybrid.PQ_AVAILABLE, "ML-DSA not available")
class DocumentV2Tests(unittest.TestCase):
    def test_new_signatures_are_hybrid(self):
        key = document_signer.new_document_key()
        sig = document_signer.sign_document(b"contract", key)
        doc = json.loads(sig[len(hybrid.MAGIC):])
        self.assertEqual({s["alg"] for s in doc["sigs"]}, {"ecdsa-p384-sha384", "ml-dsa-65"})
        self.assertTrue(document_signer.verify_document(b"contract", sig, key.public_key()))
        self.assertFalse(document_signer.verify_document(b"contract v2", sig, key.public_key()))

    def test_legacy_rsa_archive_signature_still_verifies(self):
        old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        legacy_sig = old.sign(b"2019 statement", padding.PKCS1v15(), hashes.SHA256())
        self.assertTrue(document_signer.verify_document(b"2019 statement", legacy_sig, old.public_key()))
        self.assertFalse(document_signer.verify_document(b"edited", legacy_sig, old.public_key()))

    def test_rsa_keys_cannot_sign_new_documents(self):
        old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(TypeError):
            document_signer.sign_document(b"contract", old)

    def test_envelope_not_accepted_with_rsa_key(self):
        key = document_signer.new_document_key()
        sig = document_signer.sign_document(b"contract", key)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.assertFalse(document_signer.verify_document(b"contract", sig, other.public_key()))


if __name__ == "__main__":
    unittest.main()
