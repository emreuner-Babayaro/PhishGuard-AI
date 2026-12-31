import csv
import tempfile
from pathlib import Path
import unittest
from phishguard.phase7_inspect import inspect


class TestPhase7Inspection(unittest.TestCase):
    def file(self, rows):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        p = Path(temp.name) / "sample.csv"
        with p.open("w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows(rows)
        return p

    def test_counts_and_no_urls(self):
        result = inspect(self.file([["URL", "Label"], ["https://example.org", "0"],
                                    ["https://example.test/path", "1"], ["https://example.net", "1"]]))
        self.assertEqual(result["rows"], 3)
        self.assertEqual(result["candidate_label_counts"][0]["counts"], {"0": 1, "1": 2})
        self.assertNotIn("example", str(result))
        self.assertFalse(result["predictions_run"])

    def test_unknown_label_suppressed(self):
        result = inspect(self.file([["URL", "Label"], ["item", "private-token"]]))
        self.assertNotIn("private-token", str(result))
        self.assertEqual(result["candidate_label_counts"][0]["counts"], {"[other]": 1})

    def test_malformed_row(self):
        result = inspect(self.file([["url", "label"], ["one"], ["two", "0"]]))
        self.assertEqual(result["malformed_records"], 1)

    def test_no_header_values_exposed(self):
        result = inspect(self.file([["https://example.org/path", "label"], ["item", "1"]]))
        self.assertEqual(result["header"][0]["name"], "[unrecognized header]")
        self.assertNotIn("example.org", str(result))

    def test_no_guess(self):
        result = inspect(self.file([["data", "unknown"], ["text", "1"]]))
        self.assertEqual(result["label_column_candidates"], [])
        self.assertEqual(result["candidate_label_counts"], [])


if __name__ == "__main__":
    unittest.main()
