"""Key rotation job (FIX-010): enabled by default, 'never' keys flagged, master key fail-closed."""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kms import key_rotation  # noqa: E402
from app.security.secrets import MissingSecretError  # noqa: E402


class RotationV2Tests(unittest.TestCase):
    def test_enabled_and_reports_due_keys(self):
        self.assertTrue(key_rotation.ROTATION_ENABLED)
        keys = [{"label": "old", "rotation_days": 30, "created_days": 0},
                {"label": "fresh", "rotation_days": 365, "created_days": 90},
                {"label": "never", "rotation_days": "never", "created_days": 0}]
        with self.assertLogs("kms.key_rotation", "WARNING"):
            self.assertEqual(key_rotation.keys_due_for_rotation(keys, 100), ["old", "never"])

    def test_master_key_fails_closed(self):
        with mock.patch.dict(os.environ, {"APP_MASTER_KEY": ""}):
            with self.assertRaises(MissingSecretError):
                key_rotation.get_app_master_key()
        with mock.patch.dict(os.environ, {"APP_MASTER_KEY": "acmepay-master-key-do-not-share"}):
            with self.assertRaises(MissingSecretError):
                key_rotation.get_app_master_key()
        k = os.urandom(32)
        with mock.patch.dict(os.environ, {"APP_MASTER_KEY": k.hex()}):
            self.assertEqual(key_rotation.get_app_master_key(), k)

    def test_no_default_secret_in_source(self):
        self.assertNotIn("acmepay-master-key", Path(key_rotation.__file__).read_text())


if __name__ == "__main__":
    unittest.main()
