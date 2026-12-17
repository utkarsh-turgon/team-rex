import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from app import auth, backup, cache, export, notes, prescriptions, webhooks  # noqa: E402


class AuthTests(unittest.TestCase):
    def test_new_hash_roundtrip(self):
        stored = auth.hash_password("correct horse")
        self.assertTrue(auth.verify_password("correct horse", stored))
        self.assertFalse(auth.verify_password("wrong", stored))

    def test_legacy_hash_still_verifies(self):
        stored = auth.hash_password_legacy("pw2019", "s1")
        self.assertTrue(auth.verify_password("pw2019", stored, legacy_salt="s1"))

    def test_session(self):
        tok = auth.new_session("u1")
        self.assertEqual(auth.session_user(tok, tok), "u1")
        self.assertIsNone(auth.session_user("nope", "nope"))


class NotesTests(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(notes.decrypt_note(notes.encrypt_note("BP 120/80")), "BP 120/80")


class PrescriptionTests(unittest.TestCase):
    def test_sign_verify(self):
        sig = prescriptions.sign_prescription(b"rx:amoxicillin 500mg")
        self.assertTrue(prescriptions.verify_prescription(b"rx:amoxicillin 500mg", sig))
        self.assertFalse(prescriptions.verify_prescription(b"rx:tampered", sig))


class BackupTests(unittest.TestCase):
    def test_roundtrip(self):
        vault = ec.generate_private_key(ec.SECP256R1())
        eph, nonce, blob = backup.wrap_backup(b"db-dump", vault.public_key())
        self.assertEqual(backup.unwrap_backup(eph, nonce, blob, vault), b"db-dump")


class MiscTests(unittest.TestCase):
    def test_export_key_len(self):
        salt, key = export.export_key("pass")
        self.assertEqual(len(key), 32)

    def test_cache_path_stable(self):
        self.assertEqual(cache.cache_path("t", {"a": 1}), cache.cache_path("t", {"a": 1}))

    def test_webhook(self):
        import hashlib
        import hmac
        os.environ["BOOKING_WEBHOOK_SECRET"] = "x"
        sig = hmac.new(b"x", b"body", hashlib.sha256).hexdigest()
        self.assertTrue(webhooks.verify_webhook(b"body", sig))


if __name__ == "__main__":
    unittest.main()
