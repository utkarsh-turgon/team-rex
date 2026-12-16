"""Storage encryption v2 (FIX-005): AES-256-GCM, random nonces, per-purpose keys
from env keyrings, legacy blobs readable only for migration."""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import testenv  # noqa: E402,F401
from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives import padding as sympad  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

from app.security.secrets import MissingSecretError  # noqa: E402
from app.storage import encryption  # noqa: E402

# The pre-FIX-005 demo keys, used here ONLY to fabricate legacy ciphertexts.
OLD_CARD_KEY = "00112233445566778899aabbccddeeff"
OLD_BATCH_KEY = "0123456789abcdeffedcba98765432100123456789abcdef"


def _pad(data, bits):
    p = sympad.PKCS7(bits).padder()
    return p.update(data) + p.finalize()


def _legacy_card_blob(pan):
    enc = Cipher(algorithms.AES(bytes.fromhex(OLD_CARD_KEY)), modes.ECB()).encryptor()
    return enc.update(_pad(pan.encode(), 128)) + enc.finalize()


def _legacy_batch_blob(data):
    iv = os.urandom(8)
    enc = Cipher(TripleDES(bytes.fromhex(OLD_BATCH_KEY)), modes.CBC(iv)).encryptor()
    return iv + enc.update(_pad(data, 64)) + enc.finalize()


class EncryptionV2Tests(unittest.TestCase):
    def test_format_is_versioned_gcm_with_random_nonce(self):
        a = encryption.encrypt_card_number("4111111111111111")
        b = encryption.encrypt_card_number("4111111111111111")
        self.assertTrue(a.startswith(encryption.MAGIC_V2))
        self.assertNotEqual(a, b)  # no ECB determinism
        s1, s2 = encryption.encrypt_statement(b"x" * 32), encryption.encrypt_statement(b"x" * 32)
        self.assertNotEqual(s1, s2)  # no static IV

    def test_tamper_detected(self):
        blob = bytearray(encryption.encrypt_statement(b"statement"))
        blob[-1] ^= 1
        with self.assertRaises(InvalidTag):
            encryption.decrypt_statement(bytes(blob))

    def test_purpose_binding(self):
        with mock.patch.dict(os.environ, {"ACMEPAY_STATEMENT_KEYS": os.environ["ACMEPAY_CARD_KEYS"]}):
            card = encryption.encrypt_card_number("4111111111111111")
            with self.assertRaises(InvalidTag):
                encryption.decrypt_statement(card)

    def test_key_rotation_old_kid_still_decrypts(self):
        old = "k1:" + os.urandom(32).hex()
        with mock.patch.dict(os.environ, {"ACMEPAY_CARD_KEYS": old}):
            blob = encryption.encrypt_card_number("4000000000000002")
        new_ring = "k2:" + os.urandom(32).hex() + "," + old
        with mock.patch.dict(os.environ, {"ACMEPAY_CARD_KEYS": new_ring}):
            self.assertEqual(encryption.decrypt_card_number(blob), "4000000000000002")
            rewrapped = encryption.reencrypt("card", blob)
            self.assertIn(b"k2", rewrapped[:8])

    def test_missing_or_short_key_fails_closed(self):
        for value in ("", "k1:" + "00" * 16, "nonsense"):
            with mock.patch.dict(os.environ, {"ACMEPAY_CARD_KEYS": value}):
                with self.assertRaises(MissingSecretError):
                    encryption.encrypt_card_number("4111111111111111")

    def test_legacy_blobs_need_legacy_key_and_migrate(self):
        legacy_card = _legacy_card_blob("4111111111111111")
        legacy_batch = _legacy_batch_blob(b"batch 2026-12-15")
        with mock.patch.dict(os.environ, {"ACMEPAY_LEGACY_CARD_KEY": "", "ACMEPAY_LEGACY_BATCH_KEY": ""}):
            with self.assertRaises(encryption.LegacyFormatError):
                encryption.decrypt_card_number(legacy_card)
        with mock.patch.dict(os.environ, {"ACMEPAY_LEGACY_CARD_KEY": OLD_CARD_KEY, "ACMEPAY_LEGACY_BATCH_KEY": OLD_BATCH_KEY}):
            self.assertEqual(encryption.decrypt_card_number(legacy_card), "4111111111111111")
            self.assertEqual(encryption.decrypt_batch(legacy_batch), b"batch 2026-12-15")
            migrated = encryption.reencrypt("card", legacy_card)
            self.assertTrue(migrated.startswith(encryption.MAGIC_V2))
        self.assertEqual(encryption.decrypt_card_number(migrated), "4111111111111111")

    def test_card_lookup_index(self):
        a = encryption.card_lookup_index("4111111111111111")
        self.assertEqual(a, encryption.card_lookup_index("4111111111111111"))
        self.assertNotEqual(a, encryption.card_lookup_index("4111111111111112"))

    def test_no_hardcoded_keys_in_source(self):
        src = Path(encryption.__file__).read_text()
        self.assertNotIn(OLD_CARD_KEY, src)
        self.assertNotIn(OLD_BATCH_KEY, src)
        self.assertNotIn("modes.ECB()).encryptor", src)


if __name__ == "__main__":
    unittest.main()
