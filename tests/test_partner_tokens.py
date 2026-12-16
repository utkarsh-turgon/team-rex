"""Partner bank tokens v2 (FIX-004): ES384 / PS384 / ML-DSA-65 with algorithm
identifiers and key ids, key from env (fail closed), legacy RSA-1024/SHA-1 rejected."""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import testenv  # noqa: E402,F401
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402

from app.api import tokens  # noqa: E402
from app.security.secrets import MissingSecretError  # noqa: E402


def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def _with_key(key):
    return mock.patch.dict(os.environ, {"ACMEPAY_PARTNER_SIGNING_KEY": _pem(key)})


class PartnerTokenTests(unittest.TestCase):
    def test_default_alg_is_es384_with_kid(self):
        token = tokens.sign_partner_token({"a": 1})
        header = json.loads(tokens._unb64(token.split(".")[0]))
        self.assertEqual(header["alg"], "ES384")
        self.assertEqual(header["typ"], "acmepay-partner+v2")
        self.assertEqual(len(header["kid"]), 16)

    def test_rsa_pss_3072(self):
        with _with_key(rsa.generate_private_key(public_exponent=65537, key_size=3072)):
            token = tokens.sign_partner_token({"a": 1})
            self.assertEqual(json.loads(tokens._unb64(token.split(".")[0]))["alg"], "PS384")
            self.assertEqual(tokens.verify_partner_token(token), {"a": 1})

    @unittest.skipIf(tokens.mldsa is None, "ML-DSA not available in this cryptography build")
    def test_ml_dsa_65_option(self):
        with _with_key(tokens.mldsa.MLDSA65PrivateKey.generate()):
            token = tokens.sign_partner_token({"a": 1})
            self.assertEqual(json.loads(tokens._unb64(token.split(".")[0]))["alg"], "ML-DSA-65")
            self.assertEqual(tokens.verify_partner_token(token), {"a": 1})

    def test_weak_keys_refused(self):
        for weak in (rsa.generate_private_key(public_exponent=65537, key_size=1024), ec.generate_private_key(ec.SECP256R1())):
            with _with_key(weak), self.assertRaises(ValueError):
                tokens.sign_partner_token({"a": 1})

    def test_tampered_body_and_alg_swap_rejected(self):
        token = tokens.sign_partner_token({"a": 1})
        h, b, s = token.split(".")
        forged_body = tokens._b64(json.dumps({"a": 2}).encode())
        self.assertIsNone(tokens.verify_partner_token(f"{h}.{forged_body}.{s}"))
        hdr = json.loads(tokens._unb64(h))
        hdr["alg"] = "PS384"
        self.assertIsNone(tokens.verify_partner_token(f"{tokens._b64(json.dumps(hdr).encode())}.{b}.{s}"))

    def test_legacy_rsa1024_sha1_token_rejected(self):
        old = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        body = json.dumps({"a": 1}).encode()
        legacy = f"{tokens._b64(body)}.{tokens._b64(old.sign(body, padding.PKCS1v15(), hashes.SHA1()))}"
        self.assertIsNone(tokens.verify_partner_token(legacy))

    def test_rollover_old_key_verify_only(self):
        old_key = ec.generate_private_key(ec.SECP384R1())
        with _with_key(old_key):
            old_token = tokens.sign_partner_token({"a": 1})
        self.assertIsNone(tokens.verify_partner_token(old_token))
        pub = old_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with mock.patch.dict(os.environ, {"ACMEPAY_PARTNER_VERIFY_KEYS": pub.decode()}):
            self.assertEqual(tokens.verify_partner_token(old_token), {"a": 1})

    def test_missing_key_fails_closed(self):
        with mock.patch.dict(os.environ, {"ACMEPAY_PARTNER_SIGNING_KEY": ""}):
            with self.assertRaises(MissingSecretError):
                tokens.sign_partner_token({"a": 1})


if __name__ == "__main__":
    unittest.main()
