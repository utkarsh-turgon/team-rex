"""No password hashes or tokens in committed data exports (FIX-011)."""
import csv
import re
import unittest
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"


class DataHygieneTests(unittest.TestCase):
    def test_users_export_redacted(self):
        with open(DATA / "users.csv", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row["password_hash"], "REDACTED")
            self.assertEqual(row["api_token"], "REDACTED")

    def test_no_hex_digests_anywhere_in_data(self):
        for path in DATA.glob("*.csv"):
            self.assertIsNone(re.search(r"\b[0-9a-f]{32,64}\b", path.read_text()), path.name)


if __name__ == "__main__":
    unittest.main()
