"""Dependency pins (FIX-012 / FIX-017): no known-broken crypto libraries."""
import json
import re
import unittest
from pathlib import Path

TP = Path(__file__).resolve().parents[1] / "third_party"


def _v(text):
    return tuple(int(x) for x in re.findall(r"\d+", text)[:3])


class PythonDependencyTests(unittest.TestCase):
    def setUp(self):
        self.pins = dict(re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)", (TP / "requirements.txt").read_text(), re.M))

    def test_pycrypto_replaced(self):
        self.assertNotIn("pycrypto", self.pins)
        self.assertIn("pycryptodome", self.pins)

    def test_minimum_versions(self):
        minimum = {"cryptography": (42,), "PyJWT": (2, 8), "paramiko": (3, 4)}
        for name, floor in minimum.items():
            self.assertGreaterEqual(_v(self.pins[name]), floor, name)


class NodeDependencyTests(unittest.TestCase):
    def setUp(self):
        self.deps = json.loads((TP / "package.json").read_text())["dependencies"]

    def test_minimum_versions(self):
        minimum = {"jsonwebtoken": (9, 0, 2), "crypto-js": (4, 2, 0), "node-rsa": (1, 1, 1)}
        for name, floor in minimum.items():
            self.assertGreaterEqual(_v(self.deps[name]), floor, name)


    def test_md5_package_is_fenced_until_removed(self):
        if "md5" in self.deps:  # deferred removal (FIX-021): new imports must be blocked
            policy = json.loads((TP / "eslint-crypto-policy.json").read_text())
            self.assertIn("md5", json.dumps(policy["rules"]["no-restricted-imports"]))


if __name__ == "__main__":
    unittest.main()
