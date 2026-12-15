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

    def test_truth_files_are_wellformed(self):
        targets = json.loads((run.HERE / "targets.json").read_text())
        for name, t in targets.items():
            if "truth_from_container" in t:
                continue
            truth = json.loads((run.HERE / t["truth"]).read_text())
            self.assertEqual(truth["status"], "populated", name)
            self.assertTrue(truth["vulns"], name)
            for e in truth["vulns"] + truth["safe"]:
                self.assertIn(e["class"], CLASSES, f"{name}: {e}")
                self.assertTrue(e["path"].startswith("/"), f"{name}: {e}")
            if "login" in t:
                self.assertIn(t["login"], run.LOGINS)

    def test_retry_gives_up_and_returns_the_first_success(self):
        calls = []
        self.assertEqual(run._retry("x", lambda: calls.append(1) or (len(calls) > 1 and "ok"), tries=3), "ok")
        with self.assertRaises(SystemExit):
            run._retry("x", lambda: None, tries=1)

    def test_memory(self):
        self.assertEqual(run.parse_mem("123.5MiB "), 123.5 * 2**20)

    def test_anon_memory_excludes_the_page_cache(self):
        stat = "anon 105594880\nfile 552222720\nfile_mapped 65536\nanon_thp 0\n"
        self.assertEqual(run.anon_bytes(stat), 105594880.0)  # not `anon_thp`, not `file`
        self.assertEqual(run.anon_bytes("file 1\n"), 0.0)

    def test_probe_url_follows_tls(self):
        self.assertEqual(run.probe_url(18443, tls=True), "https://127.0.0.1:18443/")
        self.assertEqual(run.probe_url(13000), "http://127.0.0.1:13000/")

    def test_wait_port_answers_a_self_signed_tls_target(self):
        # Regression: the probe used plain http, so the Benchmark (TLS only) never counted as up and the run
        # waited out the full timeout.
        import http.server
        import shutil
        import ssl
        import subprocess
        import threading

        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        with tempfile.TemporaryDirectory() as d:
            key, crt = f"{d}/k.pem", f"{d}/c.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                            "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
            srv = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            port = srv.server_address[1]
            try:
                run.wait_port(port, timeout=10, tls=True)
                with self.assertRaises(SystemExit):
                    run.wait_port(port, timeout=1)
            finally:
                srv.shutdown()


if __name__ == "__main__":
    unittest.main()
