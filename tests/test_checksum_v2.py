"""Checksums (FIX-018): SHA-256 with algorithm prefix; MD5 not trusted by default."""
import hashlib
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.files import checksum  # noqa: E402


class ChecksumV2Tests(unittest.TestCase):
    def test_sha256_prefixed(self):
        self.assertEqual(checksum.upload_checksum(b"x"), "sha256:" + hashlib.sha256(b"x").hexdigest())
        self.assertEqual(len(checksum.cache_key(1, "m")), 64)

    def test_legacy_md5_rejected_unless_migration_window(self):
        legacy = hashlib.md5(b"scan").hexdigest()
        with mock.patch.dict(os.environ, {"ACMEPAY_ACCEPT_LEGACY_MD5_CHECKSUMS": ""}):
            self.assertFalse(checksum.is_upload_intact(b"scan", legacy))
        with mock.patch.dict(os.environ, {"ACMEPAY_ACCEPT_LEGACY_MD5_CHECKSUMS": "1"}):
            self.assertTrue(checksum.is_upload_intact(b"scan", legacy))
            self.assertFalse(checksum.is_upload_intact(b"edited", legacy))

    def test_upgrade_checksum(self):
        legacy = hashlib.md5(b"scan").hexdigest()
        self.assertEqual(checksum.upgrade_checksum(b"scan", legacy), checksum.upload_checksum(b"scan"))
        self.assertIsNone(checksum.upgrade_checksum(b"edited", legacy))


if __name__ == "__main__":
    unittest.main()
