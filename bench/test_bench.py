"""Tests of the scoring in run.py (no containers): `python3 -I -m unittest bench/test_bench.py` from the repo root."""
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run  # noqa: E402

CLASSES = run.load_classes()


class Scoring(unittest.TestCase):
    def test_csv_truth(self):
        t = run.truth_from_csv("# test name, category, real vulnerability, cwe\nBenchmarkTest00001, sqli, true, 89\n"
                               "BenchmarkTest00002, sqli, false, 89\n")
        self.assertEqual([e["id"] for e in t["vulns"]], ["BenchmarkTest00001"])
        self.assertEqual([e["id"] for e in t["safe"]], ["BenchmarkTest00002"])

    def test_score(self):
        t = run.truth_from_csv("BenchmarkTest00001, sqli, true, 89\nBenchmarkTest00002, sqli, false, 89\n"
                               "BenchmarkTest00003, xss, true, 79\n")
        f = [("sqli", "active-sqli-error", "/benchmark/BenchmarkTest00001"),
             ("sqli", "active-sqli-error", "/benchmark/BenchmarkTest00002"),
             (None, "missing-csp", "/benchmark/BenchmarkTest00003")]
        s = run.score(f, t)
        self.assertEqual((s["true_positives"], s["false_positives"]), (1, 1))
        self.assertEqual(s["detection_rate"], 0.5)
        self.assertEqual(s["false_positive_rate"], 1.0)

    def test_no_truth_is_null(self):
        s = run.score([("sqli", "x", "/a")], {"vulns": [], "safe": []})
        self.assertIsNone(s["detection_rate"])
        self.assertIsNone(s["false_positive_rate"])

    def test_parsers(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "b.sarif").write_text(json.dumps({"runs": [{"results": [{"ruleId": "active-xss-reflected", "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "http://h/a?q=1"}}}]}]}]}))
            (d / "z.json").write_text(json.dumps({"site": [{"alerts": [{"alert": "SQL Injection", "cweid": "89",
                "instances": [{"uri": "http://h/b"}]}]}]}))
            self.assertEqual(run.findings_bosun(d / "b.sarif", CLASSES), [("xss", "active-xss-reflected", "/a")])
            self.assertEqual(run.findings_zap(d / "z.json", CLASSES), [("sqli", "SQL Injection", "/b")])

    def test_memory(self):
        self.assertEqual(run.parse_mem("123.5MiB "), 123.5 * 2**20)


if __name__ == "__main__":
    unittest.main()
