"""T200 record format v2 backend (FIX-007 preparatory): per-device keys + AES-CCM."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.exceptions import InvalidTag  # noqa: E402

from iot.backend import records  # noqa: E402


class IotRecordTests(unittest.TestCase):
    def setUp(self):
        self.bdk = os.urandom(32)
        self.dev = b"T200-001"

    def test_round_trip_and_per_device_keys(self):
        k = records.derive_device_key(self.bdk, self.dev)
        self.assertNotEqual(k, records.derive_device_key(self.bdk, b"T200-002"))
        blob = records.seal_record_v2(k, self.dev, 5, b"txn 12.50 GBP")
        self.assertEqual(records.open_record_v2(self.bdk, blob, 4), (b"txn 12.50 GBP", 5))

    def test_tamper_replay_and_wrong_device_rejected(self):
        k = records.derive_device_key(self.bdk, self.dev)
        blob = records.seal_record_v2(k, self.dev, 5, b"txn")
        with self.assertRaises(InvalidTag):
            records.open_record_v2(self.bdk, blob[:-1] + bytes([blob[-1] ^ 1]), 0)
        with self.assertRaises(ValueError):
            records.open_record_v2(self.bdk, blob, 5)
        other = records.seal_record_v2(records.derive_device_key(self.bdk, b"T200-999"), self.dev, 6, b"txn")
        with self.assertRaises(InvalidTag):
            records.open_record_v2(self.bdk, other, 0)


if __name__ == "__main__":
    unittest.main()
