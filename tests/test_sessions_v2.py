"""Session tokens v2 (FIX-006): HMAC-SHA256, env keyring with key ids, fail closed."""
import base64
import hashlib
import hmac
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import testenv  # noqa: E402,F401
from app.api import tokens  # noqa: E402
from app.security.secrets import MissingSecretError  # noqa: E402


class SessionV2Tests(unittest.TestCase):
    def test_uses_hmac_sha256_with_kid(self):
        token = tokens.sign_session({"user": 7})
        body, sig = token.split(".")
        env = json.loads(tokens._unb64(body))
        self.assertEqual((env["v"], env["alg"]), (2, "HS256"))
        self.assertEqual(len(tokens._unb64(sig)), 32)

    def test_legacy_sha1_token_with_old_secret_rejected(self):
        body = tokens._b64(json.dumps({"user": 1}, sort_keys=True).encode())
        sig = hmac.new(b"acmepay-session-secret-2018", body.encode(), hashlib.sha1).digest()
        self.assertIsNone(tokens.verify_session(f"{body}.{tokens._b64(sig)}"))

    def test_rotation_grace_period(self):
        old = "a1:" + os.urandom(32).hex()
        with mock.patch.dict(os.environ, {"ACMEPAY_SESSION_KEYS": old}):
            token = tokens.sign_session({"user": 3})
        with mock.patch.dict(os.environ, {"ACMEPAY_SESSION_KEYS": "a2:" + os.urandom(32).hex() + "," + old}):
            self.assertEqual(tokens.verify_session(token), {"user": 3})
        with mock.patch.dict(os.environ, {"ACMEPAY_SESSION_KEYS": "a2:" + os.urandom(32).hex()}):
            self.assertIsNone(tokens.verify_session(token))

    def test_kid_swap_and_malformed_rejected(self):
        token = tokens.sign_session({"user": 3})
        for bad in ("", "a.b.c", "!!!.???", token + "x", base64.urlsafe_b64encode(b"[]").decode() + ".AA"):
            self.assertIsNone(tokens.verify_session(bad))

    def test_missing_or_weak_secret_fails_closed(self):
        for value in ("", "k:" + "00" * 8):
            with mock.patch.dict(os.environ, {"ACMEPAY_SESSION_KEYS": value}):
                with self.assertRaises(MissingSecretError):
                    tokens.sign_session({"user": 1})

    def test_no_secret_in_source(self):
        self.assertNotIn("acmepay-session-secret", Path(tokens.__file__).read_text())


if __name__ == "__main__":
    unittest.main()
