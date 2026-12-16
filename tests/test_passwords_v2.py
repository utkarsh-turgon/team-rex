"""Password hashing upgrade (FIX-003): strong salted scrypt for new hashes,
legacy hashes verify-only with transparent rehash-on-login."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import passwords  # noqa: E402


class PasswordUpgradeTests(unittest.TestCase):
    def test_new_hash_is_salted_scrypt_with_strong_params(self):
        a, b = passwords.hash_password("pw"), passwords.hash_password("pw")
        self.assertNotEqual(a, b)  # salted
        parts = a.split("$")
        self.assertEqual(parts[:2], ["scrypt", "v2"])
        self.assertGreaterEqual(int(parts[2]), 17)
        self.assertNotEqual(a, hashlib.md5(b"pw").hexdigest())
        self.assertFalse(passwords.needs_rehash(a))

    def test_admin_hash_uses_strong_params(self):
        self.assertGreaterEqual(int(passwords.hash_password_v3("pw").split("$")[2]), 17)

    def test_legacy_hashes_rehashed_on_login(self):
        old_scrypt = "scrypt$" + "00" * 16 + "$" + passwords._scrypt(b"pw", b"\x00" * 16).hex()
        for stored in (passwords.hash_password_legacy("pw"), passwords.hash_password_v2("pw"), old_scrypt):
            self.assertTrue(passwords.needs_rehash(stored))
            ok, new = passwords.verify_and_upgrade("pw", stored)
            self.assertTrue(ok)
            self.assertTrue(new.startswith("scrypt$v2$"))
            self.assertTrue(passwords.verify_password("pw", new))
            self.assertEqual(passwords.verify_and_upgrade("bad", stored), (False, None))

    def test_current_hash_not_rehashed(self):
        stored = passwords.hash_password("pw")
        self.assertEqual(passwords.verify_and_upgrade("pw", stored), (True, None))

    def test_offline_wrapped_legacy_hash(self):
        for legacy in (passwords.hash_password_legacy("pw"), passwords.hash_password_v2("pw")):
            wrapped = passwords.wrap_legacy_hash(legacy)
            self.assertNotIn(legacy, wrapped)
            self.assertTrue(passwords.verify_password("pw", wrapped))
            self.assertFalse(passwords.verify_password("nope", wrapped))
            self.assertTrue(passwords.needs_rehash(wrapped))

    def test_garbage_hash_rejected(self):
        for stored in ("", "plaintext", "scrypt$zz$yy", "scrypt$v2$x$8$1$00$00", "wrapped$md5$junk"):
            self.assertFalse(passwords.verify_password("pw", stored))


if __name__ == "__main__":
    unittest.main()
