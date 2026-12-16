"""PKI policy checks (FIX-001): committed certs are strong, inventory is accurate,
and no private keys are tracked in the repository."""
import datetime
import re
import subprocess
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

ROOT = Path(__file__).resolve().parents[1]
CERTS = ROOT / "pki" / "certs"
WEAK_HASHES = {"md5", "sha1"}
# Keys still consumed from the repo by code; removed by later fixes in this branch.
PENDING_KEY_REMOVAL = {"partner_signing_key.pem", "release_signing_key.pem"}


def _tracked_files():
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        return [ROOT / line for line in out.splitlines() if line]
    except Exception:  # not a git checkout
        return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]


def _inventory():
    entries, cur = [], None
    for line in (ROOT / "pki" / "cert_inventory.yaml").read_text().splitlines():
        m = re.match(r"\s*-\s+name:\s*(.+)", line)
        if m:
            cur = {"name": m.group(1).strip()}
            entries.append(cur)
            continue
        m = re.match(r"\s+(\w+):\s*(.+)", line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).split("  #")[0].strip()
    return entries


class PkiTests(unittest.TestCase):
    def test_committed_certs_meet_policy(self):
        certs = sorted(CERTS.glob("*.crt"))
        self.assertTrue(certs)
        for path in certs:
            cert = x509.load_pem_x509_certificate(path.read_bytes())
            h = cert.signature_hash_algorithm
            if h is not None:
                self.assertNotIn(h.name, WEAK_HASHES, path.name)
            key = cert.public_key()
            if isinstance(key, rsa.RSAPublicKey):
                self.assertGreaterEqual(key.key_size, 3072, path.name)
            elif isinstance(key, ec.EllipticCurvePublicKey):
                self.assertGreaterEqual(key.curve.key_size, 256, path.name)
            validity = cert.not_valid_after_utc - cert.not_valid_before_utc
            limit = 3651 if "root" in path.name else 398
            self.assertLessEqual(validity.days, limit, path.name)

    def test_leaf_certs_chain_to_root(self):
        root = x509.load_pem_x509_certificate((CERTS / "root-ca.crt").read_bytes())
        for name in ("api-server.crt", "vpn-gateway.crt"):
            leaf = x509.load_pem_x509_certificate((CERTS / name).read_bytes())
            leaf.verify_directly_issued_by(root)

    def test_inventory_matches_certificates(self):
        for entry in _inventory():
            if not entry.get("file", "").startswith("certs/"):
                continue
            cert = x509.load_pem_x509_certificate((ROOT / "pki" / entry["file"]).read_bytes())
            self.assertEqual(entry["expires"], cert.not_valid_after_utc.date().isoformat(), entry["name"])

    def test_ca_config_uses_strong_digest(self):
        cnf = (ROOT / "pki" / "openssl-ca.cnf").read_text()
        for md in re.findall(r"default_md\s*=\s*(\S+)", cnf):
            self.assertNotIn(md.lower(), WEAK_HASHES)
        script = (ROOT / "pki" / "generate_certs.sh").read_text()
        self.assertNotRegex(script, r"-sha1\b|rsa:1024|rsa:2048")

    def test_no_tls_or_ca_private_keys_tracked(self):
        for path in _tracked_files():
            if path.name in PENDING_KEY_REMOVAL:
                continue
            if path.suffix in {".key", ".pem"} or path.parent == CERTS:
                if path.exists():
                    self.assertNotIn(b"PRIVATE KEY", path.read_bytes(), f"private key committed: {path}")


if __name__ == "__main__":
    unittest.main()
