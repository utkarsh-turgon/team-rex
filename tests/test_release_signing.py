"""Release signing v2 (FIX-002): hybrid ECDSA-P384 + ML-DSA-65, SHA-256 checksums,
keys from environment, fail closed."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIGN = ROOT / "signing" / "sign_release.sh"
VERIFY = ROOT / "signing" / "verify_release.sh"


def _openssl_has_mldsa():
    if not shutil.which("openssl"):
        return False
    out = subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True).stdout
    return "ML-DSA-65" in out


@unittest.skipUnless(shutil.which("bash") and _openssl_has_mldsa(), "needs bash + OpenSSL with ML-DSA")
class ReleaseSigningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        run = lambda *a: subprocess.run(a, check=True, capture_output=True)  # noqa: E731
        self.ec_key, self.pq_key = self.tmp / "ec.key", self.tmp / "pq.key"
        self.ec_pub, self.pq_pub = self.tmp / "ec.pub", self.tmp / "pq.pub"
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", str(self.ec_key))
        run("openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", str(self.pq_key))
        run("openssl", "pkey", "-in", str(self.ec_key), "-pubout", "-out", str(self.ec_pub))
        run("openssl", "pkey", "-in", str(self.pq_key), "-pubout", "-out", str(self.pq_pub))
        self.artifact = self.tmp / "acmepay-agent-4.2.0.tar.gz"
        self.artifact.write_bytes(b"release payload")

    def _env(self, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("RELEASE_")}
        env.update(extra)
        return env

    def _sign(self, **env):
        return subprocess.run(["bash", str(SIGN), str(self.artifact)], env=self._env(**env), capture_output=True, text=True)

    def _verify(self, **env):
        base = dict(RELEASE_VERIFY_KEY=str(self.ec_pub), RELEASE_VERIFY_KEY_PQ=str(self.pq_pub))
        base.update(env)
        return subprocess.run(["bash", str(VERIFY), str(self.artifact)], env=self._env(**base), capture_output=True, text=True)

    def test_hybrid_sign_and_verify(self):
        r = self._sign(RELEASE_SIGNING_KEY=str(self.ec_key), RELEASE_SIGNING_KEY_PQ=str(self.pq_key))
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest = (self.tmp / (self.artifact.name + ".sigmanifest")).read_text()
        self.assertIn("ecdsa-p384-sha384", manifest)
        self.assertIn("ml-dsa-65", manifest)
        self.assertTrue((self.tmp / (self.artifact.name + ".sha256")).exists())
        self.assertFalse((self.tmp / (self.artifact.name + ".md5")).exists())
        self.assertEqual(self._verify().returncode, 0)

    def test_tampered_artifact_rejected(self):
        self._sign(RELEASE_SIGNING_KEY=str(self.ec_key), RELEASE_SIGNING_KEY_PQ=str(self.pq_key))
        self.artifact.write_bytes(b"release payload + backdoor")
        self.assertNotEqual(self._verify().returncode, 0)

    def test_stripped_pq_signature_rejected(self):
        self._sign(RELEASE_SIGNING_KEY=str(self.ec_key), RELEASE_SIGNING_KEY_PQ=str(self.pq_key))
        m = self.tmp / (self.artifact.name + ".sigmanifest")
        m.write_text("".join(line for line in m.read_text().splitlines(True) if "ml-dsa" not in line))
        self.assertNotEqual(self._verify().returncode, 0)

    def test_fails_closed_without_keys(self):
        r = self._sign()
        self.assertNotEqual(r.returncode, 0)
        r = self._sign(RELEASE_SIGNING_KEY=str(self.ec_key))
        self.assertNotEqual(r.returncode, 0)

    def test_weak_rsa_key_refused(self):
        weak = self.tmp / "rsa2048.key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(weak)],
                       check=True, capture_output=True)
        r = self._sign(RELEASE_SIGNING_KEY=str(weak), RELEASE_SIGNING_KEY_PQ=str(self.pq_key))
        self.assertNotEqual(r.returncode, 0)

    def test_unsigned_legacy_release_rejected_by_default(self):
        self.assertNotEqual(self._verify().returncode, 0)

    def test_script_has_no_sha1_or_md5(self):
        text = SIGN.read_text()
        self.assertNotIn("-sha1", text)
        self.assertNotIn("md5sum", text)
        self.assertNotIn("pki/certs/release_signing_key.pem", text)


if __name__ == "__main__":
    unittest.main()
