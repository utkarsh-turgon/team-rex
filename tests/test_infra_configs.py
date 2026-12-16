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


def _ovpn(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            k, _, v = line.partition(" ")
            out[k] = v.strip()
    return out


class OpenVpnTests(unittest.TestCase):
    def setUp(self):
        self.conf = _ovpn((INFRA / "openvpn-server.conf").read_text())

    def test_aead_data_ciphers_only(self):
        self.assertNotIn("cipher", self.conf)  # legacy BF-CBC directive gone
        for c in self.conf["data-ciphers"].split(":"):
            self.assertIn(c, {"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"})

    def test_tls_and_dh(self):
        self.assertIn(self.conf["tls-version-min"].split()[0], {"1.2", "1.3"})
        self.assertEqual(self.conf["dh"], "none")
        self.assertNotIn(self.conf["auth"].upper(), {"SHA1", "MD5"})


class SshdTests(unittest.TestCase):
    def setUp(self):
        self.conf = {}
        self.hostkeys = []
        for line in (INFRA / "sshd_config").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                k, _, v = line.strip().partition(" ")
                if k == "HostKey":
                    self.hostkeys.append(v)
                self.conf[k] = v.strip()

    def _list(self, key):
        return self.conf[key].split(",")

    def test_pq_hybrid_kex_first_and_no_sha1_groups(self):
        kex = self._list("KexAlgorithms")
        self.assertEqual(kex[0], "mlkem768x25519-sha256")
        self.assertFalse([k for k in kex if "sha1" in k or "group1-" in k])

    def test_ciphers_macs_hostkeys(self):
        self.assertFalse([c for c in self._list("Ciphers") if "cbc" in c or "3des" in c])
        self.assertFalse([m for m in self._list("MACs") if "sha1" in m or "md5" in m])
        for key in ("HostKeyAlgorithms", "PubkeyAcceptedAlgorithms"):
            self.assertNotIn("ssh-rsa", self._list(key))
            self.assertNotIn("ssh-dss", self._list(key))
        self.assertFalse([h for h in self.hostkeys if "dsa" in h and "ecdsa" not in h])
