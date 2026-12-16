import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import testenv  # noqa: E402,F401  (test-only secrets via env; app code fails closed without them)

from app.auth import passwords  # noqa: E402
from app.api import tokens  # noqa: E402
from app.files import checksum  # noqa: E402
from app.storage import encryption  # noqa: E402
from kms import key_rotation  # noqa: E402
from signing import document_signer, firmware_sign  # noqa: E402


class PasswordTests(unittest.TestCase):
    def test_new_signup_round_trip(self):
        stored = passwords.hash_password("correct horse")
        self.assertTrue(passwords.verify_password("correct horse", stored))
        self.assertFalse(passwords.verify_password("wrong", stored))

    def test_existing_schemes_still_verify(self):
        for make in (passwords.hash_password_legacy, passwords.hash_password_v2, passwords.hash_password_v3):
            stored = make("s3cret")
            self.assertTrue(passwords.verify_password("s3cret", stored))
            self.assertFalse(passwords.verify_password("nope", stored))


class TokenTests(unittest.TestCase):
    def test_session_round_trip(self):
        token = tokens.sign_session({"user": 42})
        self.assertEqual(tokens.verify_session(token), {"user": 42})

    def test_session_tamper_rejected(self):
        token = tokens.sign_session({"user": 42})
        body, sig = token.split(".")
        forged = tokens._b64(b'{"user": 1}') + "." + sig
        self.assertIsNone(tokens.verify_session(forged))

    def test_partner_token_round_trip(self):
        token = tokens.sign_partner_token({"account": "GB00TEST"})
        self.assertEqual(tokens.verify_partner_token(token), {"account": "GB00TEST"})


class EncryptionTests(unittest.TestCase):
    def test_card_round_trip(self):
        blob = encryption.encrypt_card_number("4111111111111111")
        self.assertEqual(encryption.decrypt_card_number(blob), "4111111111111111")

    def test_statement_round_trip(self):
        blob = encryption.encrypt_statement(b"statement for March")
        self.assertEqual(encryption.decrypt_statement(blob), b"statement for March")

    def test_batch_round_trip(self):
        blob = encryption.encrypt_batch(b"batch 2026-12-16")
        self.assertEqual(encryption.decrypt_batch(blob), b"batch 2026-12-16")

    def test_report_round_trip(self):
        key = os.urandom(32)
        blob = encryption.encrypt_report(b"q4 report", key)
        self.assertEqual(encryption.decrypt_report(blob, key), b"q4 report")


class ChecksumTests(unittest.TestCase):
    def test_upload_integrity(self):
        stored = checksum.upload_checksum(b"passport scan")
        self.assertTrue(checksum.is_upload_intact(b"passport scan", stored))
        self.assertFalse(checksum.is_upload_intact(b"edited scan", stored))

    def test_cache_key_stable(self):
        self.assertEqual(checksum.cache_key(1, "monthly"), checksum.cache_key(1, "monthly"))


class SigningTests(unittest.TestCase):
    def test_firmware_signature(self):
        key = firmware_sign.new_firmware_key()
        sig = firmware_sign.sign_firmware(b"fw-1.0", key)
        self.assertTrue(firmware_sign.verify_firmware(b"fw-1.0", sig, key.public_key()))
        self.assertFalse(firmware_sign.verify_firmware(b"fw-1.1", sig, key.public_key()))

    def test_document_signature(self):
        key = document_signer.new_document_key()
        sig = document_signer.sign_document(b"contract", key)
        self.assertTrue(document_signer.verify_document(b"contract", sig, key.public_key()))


class RotationTests(unittest.TestCase):
    def test_rotation_job_runs(self):
        keys = [{"label": "a", "rotation_days": 30, "created_days": 0}]
        self.assertIsInstance(key_rotation.keys_due_for_rotation(keys, 100), list)


if __name__ == "__main__":
    unittest.main()
