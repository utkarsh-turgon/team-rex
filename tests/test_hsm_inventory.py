"""HSM inventory (FIX-015): never-rotated keys are flagged by the nightly job and
every key with a quantum-vulnerable/weak algorithm carries a migration target."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kms import key_rotation  # noqa: E402


def _keys():
    keys, cur = [], None
    for line in (ROOT / "kms" / "hsm_config.yaml").read_text().splitlines():
        m = re.match(r"\s+-\s+label:\s*(\S+)", line)
        if m:
            cur = {"label": m.group(1)}
            keys.append(cur)
            continue
        m = re.match(r"\s+(\w+):\s*(.+)", line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2).strip()
    return keys


class HsmInventoryTests(unittest.TestCase):
    def test_never_rotated_keys_flagged(self):
        keys = []
        for k in _keys():
            days = k.get("rotation_days")
            keys.append({"label": k["label"], "created_days": 0,
                         "rotation_days": int(days) if days and days.isdigit() else days})
        due = key_rotation.keys_due_for_rotation(keys, 1)
        self.assertIn("master-wrapping-key", due)
        self.assertIn("pin-encryption-key", due)
        self.assertNotIn("card-data-key", due)

    def test_weak_or_quantum_vulnerable_keys_have_migration_target(self):
        for k in _keys():
            if k.get("type") in {"RSA", "3DES", "ECDSA"}:
                self.assertIn("migration_target", k, k["label"])


if __name__ == "__main__":
    unittest.main()
