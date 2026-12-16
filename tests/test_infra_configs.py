"""Static checks on infrastructure configs (FIX-008 onwards)."""
import re
import unittest
from pathlib import Path

INFRA = Path(__file__).resolve().parents[1] / "infra"


def _conns(text):
    conns, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"conn\s+(\S+)", line)
        if m:
            cur = conns.setdefault(m.group(1), {})
            continue
        m = re.match(r"\s+(\w+)=(.*)", line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).strip()
    return conns


class IpsecTests(unittest.TestCase):
    def test_v2_tunnel_staged_with_hybrid_pq_and_aead(self):
        v2 = _conns((INFRA / "ipsec.conf").read_text())["clearing-house-v2"]
        self.assertEqual(v2["keyexchange"], "ikev2")
        self.assertIn("ke1_mlkem768", v2["ike"])
        for proposal in (v2["ike"], v2["esp"]):
            self.assertNotRegex(proposal, r"3des|sha1|modp1024|md5")
            self.assertIn("aes256gcm16", proposal)


if __name__ == "__main__":
    unittest.main()


def _directive(text, name):
    m = re.search(rf"^\s*{name}\s+([^;]+);", text, re.M)
    return m.group(1).split() if m else []


class NginxPublicTests(unittest.TestCase):
    def setUp(self):
        self.conf = (INFRA / "nginx-public.conf").read_text()

    def test_only_tls12_and_tls13(self):
        self.assertEqual(set(_directive(self.conf, "ssl_protocols")), {"TLSv1.2", "TLSv1.3"})

    def test_only_ecdhe_aead_ciphers(self):
        for suite in _directive(self.conf, "ssl_ciphers")[0].split(":"):
            self.assertTrue(suite.startswith("ECDHE-"), suite)
            self.assertRegex(suite, r"GCM|CHACHA20-POLY1305")

    def test_hybrid_pq_group_and_no_weak_dh(self):
        self.assertEqual(_directive(self.conf, "ssl_ecdh_curve")[0].split(":")[0], "X25519MLKEM768")
        self.assertNotIn("ssl_dhparam", self.conf)
