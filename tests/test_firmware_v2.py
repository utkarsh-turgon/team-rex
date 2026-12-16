"""Hybrid firmware signing (FIX-019): ECDSA P-256 (T200 ROM) + ML-DSA-65 envelope."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from signing import firmware_sign, hybrid  # noqa: E402


@unittest.skipUnless(hybrid.PQ_AVAILABLE, "ML-DSA not available")
class FirmwareV2Tests(unittest.TestCase):
    def setUp(self):
        self.ec = firmware_sign.new_firmware_key()
        self.pq = firmware_sign.new_firmware_pq_key()
        self.env = firmware_sign.sign_firmware_v2(b"fw-2.0", self.ec, self.pq)

    def _verify(self, image=b"fw-2.0", env=None):
        return firmware_sign.verify_firmware_v2(image, env or self.env, self.ec.public_key(), self.pq.public_key())

    def test_round_trip_and_algorithm_ids(self):
        self.assertTrue(self._verify())
        doc = json.loads(self.env[len(hybrid.MAGIC):])
        self.assertEqual(doc["format"], "acmepay-fw-sig/v2")
        self.assertEqual({s["alg"] for s in doc["sigs"]}, {"ecdsa-p256-sha256", "ml-dsa-65"})

    def test_tampered_image_rejected(self):
        self.assertFalse(self._verify(image=b"fw-2.0-evil"))

    def test_stripping_pq_leg_rejected(self):
        doc = json.loads(self.env[len(hybrid.MAGIC):])
        doc["sigs"] = [s for s in doc["sigs"] if s["alg"] != "ml-dsa-65"]
        self.assertFalse(self._verify(env=hybrid.MAGIC + json.dumps(doc).encode()))

    def test_legacy_leg_still_verifies_on_t200_path(self):
        sig = firmware_sign.legacy_signature(self.env)
        self.assertTrue(firmware_sign.verify_firmware(b"fw-2.0", sig, self.ec.public_key()))

    def test_wrong_pq_key_rejected(self):
        other = firmware_sign.new_firmware_pq_key()
        self.assertFalse(firmware_sign.verify_firmware_v2(b"fw-2.0", self.env, self.ec.public_key(), other.public_key()))

    def test_document_context_cannot_be_reused_for_firmware(self):
        doc_env = hybrid.sign(b"fw-2.0", [self.ec, self.pq], "acmepay-doc-sig/v2")
        self.assertFalse(self._verify(env=doc_env))


if __name__ == "__main__":
    unittest.main()
