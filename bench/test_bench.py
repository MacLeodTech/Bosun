"""Tests of the scoring in run.py (no containers): `python3 -I -m unittest bench/test_bench.py` from the repo root."""
import json
import pathlib
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run  # noqa: E402

CLASSES = run.load_classes()


class QuickTarget(unittest.TestCase):
    """`dvwa-impossible` without its slow brute-force page: what is not scanned is not counted as clean."""

    def test_a_skipped_page_is_neither_scanned_nor_scored(self):
        t = run.load_targets()["dvwa-impossible-quick"]
        self.assertIn("/vulnerabilities/brute/", t["exclude"])
        self.assertIn("logout", t["exclude"])
        full = json.loads((run.HERE / t["truth"]).read_text())
        scored = run.leave_out(t, full)
        self.assertNotIn("/vulnerabilities/brute/", [c["path"] for c in scored["safe"]])
        self.assertEqual(len(scored["safe"]), len(full["safe"]) - 1)

    def test_it_runs_only_when_named(self):
        names = run.default_targets(run.load_targets())
        self.assertIn("dvwa-impossible", names)
        self.assertNotIn("dvwa-impossible-quick", names)


class Scoring(unittest.TestCase):
    @staticmethod
    def _recall(**kw):
        r = {"expected": 1, "found": 0, "missed": [], "unstable": [], "new": [], "unlisted": 0}
        r.update(kw)
        return {"targets": {"webgoat": {"tools": {"bosun": {"recall": r}}}}}

    def test_gate_fails_on_a_missed_expected_case(self):
        problems, _ = run.gate(self._recall(missed=[["sqli", "/a"]]))
        self.assertEqual(len(problems), 1)
        for word in ("webgoat", "sqli", "/a"):
            self.assertIn(word, problems[0])

    def test_gate_ignores_unstable_cases(self):
        problems, _ = run.gate(self._recall(unstable=[["sqli", "/a"]]))
        self.assertEqual(problems, [])

    def test_gate_fails_on_a_target_that_did_not_run(self):
        problems, _ = run.gate({"targets": {"webgoat": {"error": "no sign-in"}}})
        self.assertEqual(len(problems), 1)
        self.assertIn("webgoat", problems[0])
        self.assertIn("did not run", problems[0])

    def test_gate_notes_a_target_without_a_baseline(self):
        problems, notes = run.gate({"targets": {"x": {"tools": {"bosun": {}}}}})
        self.assertEqual(problems, [])
        self.assertEqual(len(notes), 1)
        self.assertIn("no baseline", notes[0])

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

    def test_an_unreachable_case_counts_against_the_rate_but_not_the_reachable_rate(self):
        truth = {"vulns": [{"class": "xss", "path": "/a"}, {"class": "xss", "path": "/dom", "reachable": False}], "safe": []}
        s = run.score([("xss", "x", "/a")], truth)
        self.assertEqual(s["detection_rate"], 0.5)
        self.assertEqual(s["detection_rate_reachable"], 1.0)
        self.assertEqual(s["truth_unreachable"], 1)

    def test_a_throwaway_target_is_scanned_as_a_test_system(self):
        seen = []
        real, run.run_container = run.run_container, lambda _n, _i, args, *_a, **_k: seen.append(args)
        try:
            run.scan_bosun("a", {"url": "http://a", "test_system": True}, pathlib.Path("/out"))
            run.scan_bosun("b", {"url": "http://b"}, pathlib.Path("/out"))
        finally:
            run.run_container = real
        self.assertIn("--test-system", seen[0])
        self.assertNotIn("--test-system", seen[1])

    def test_every_registered_check_is_scored_or_cannot_be(self):
        src = run.HERE.parent / "crates" / "bosun-active" / "src"
        checks = {m for f in src.glob("*.rs") for m in re.findall(r'"(active-[a-z0-9-]+)"', f.read_text())}
        c = run.coverage({}, run.load_classes(), checks)
        self.assertEqual(c["unmapped_checks"], [])
        self.assertEqual(sorted(run.NO_TRUTH), ["active-custom-yaml", "active-timing-hint"])

    def test_a_bearer_login_is_sent_as_its_own_header(self):
        seen = []
        real, run.run_container = run.run_container, lambda _n, _i, args, *_a, **_k: seen.append(args)
        try:
            run.scan_bosun("a", {"url": "http://a"}, pathlib.Path("/out"), "Authorization: Bearer x.y.z")
            run.scan_bosun("b", {"url": "http://b"}, pathlib.Path("/out"), "sid=1")
        finally:
            run.run_container = real
        self.assertIn("Authorization: Bearer x.y.z", seen[0])
        self.assertIn("Cookie: sid=1", seen[1])

    def test_coverage_names_classes_and_checks_nothing_measures(self):
        classes = {"sqli": {"bosun": ["^active-sqli-"]}, "ssti": {"bosun": ["^active-ssti$"]}}
        truths = {"t": {"vulns": [{"class": "sqli", "path": "/a"}], "safe": []}}
        c = run.coverage(truths, classes, ["active-sqli-error", "active-cors"])
        self.assertEqual(c["no_real"], ["ssti"])
        self.assertEqual(c["no_safe"], ["sqli", "ssti"])
        self.assertEqual(c["unmapped_checks"], ["active-cors"])
        self.assertEqual(c["per_class"]["sqli"]["t"], {"vulns": 1, "safe": 0})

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
            self.assertTrue(truth["vulns"] or truth["safe"], name)
            for e in truth["vulns"] + truth["safe"]:
                self.assertIn(e["class"], CLASSES, f"{name}: {e}")
                self.assertTrue(e["path"].startswith("/"), f"{name}: {e}")
            if "login" in t:
                self.assertIn(t["login"], run.LOGINS)

    def test_recall_splits_found_missed_and_new(self):
        truth = {"vulns": [{"class": "sqli", "path": "/a"}, {"class": "sqli", "path": "/b"}, {"class": "xss", "path": "/c"}],
                 "safe": [{"class": "xss", "path": "/ok"}]}
        expected = {"expected": [{"class": "sqli", "path": "/a"}, {"class": "xss", "path": "/c"}]}
        findings = [("sqli", "r", "/a"), ("sqli", "r", "/b"), ("xss", "r", "/elsewhere")]
        r = run.recall(findings, truth, expected)
        self.assertEqual((r["expected"], r["found"]), (2, 1))
        self.assertEqual(r["missed"], [["xss", "/c"]])  # expected and gone: lost recall
        self.assertEqual(r["new"], [["sqli", "/b"]])  # a truth case found now that the file does not list
        self.assertEqual(r["unlisted"], 1)  # the xss finding lands on no case

    def test_a_flaky_expected_case_that_is_not_found_is_unstable_not_missed(self):
        truth = {"vulns": [{"class": "sqli", "path": "/a"}, {"class": "sqli", "path": "/b"}]}
        expected = {"expected": [{"class": "sqli", "path": "/a", "flaky": True}, {"class": "sqli", "path": "/b"}]}
        r = run.recall([], truth, expected)
        self.assertEqual((r["missed"], r["unstable"]), ([["sqli", "/b"]], [["sqli", "/a"]]))

    def test_reach_says_how_far_each_case_got(self):
        truth = {"vulns": [{"class": "sqli", "path": "/t"}, {"class": "sqli", "path": "/p"}, {"class": "sqli", "path": "/c"},
                           {"class": "sqli", "path": "/m"}]}
        trace = {"targets": [{"method": "GET", "url": "http://h/t?id=1"}],
                 "pages": [{"url": "http://h/t", "status": 200}, {"url": "http://h/p", "status": 200}],
                 "calls": [{"method": "POST", "url": "http://h/c"}], "forms": []}
        r = run.reach(truth, trace, [("sqli", "x", "/t")])
        self.assertEqual([c["reach"] for c in r["cases"]], ["tested", "reached", "called", "missed"])
        self.assertEqual([c["found"] for c in r["cases"]], [True, False, False, False])
        self.assertEqual(r["counts"], {"tested": 1, "reached": 1, "called": 1, "missed": 1})
        self.assertIsNone(run.reach(truth, None, []))

    def test_expected_files_name_real_truth_cases(self):
        targets = json.loads((run.HERE / "targets.json").read_text())
        for f in sorted((run.HERE / "truth" / "expected").glob("*.json")):
            self.assertIn(f.stem, targets, f.name)
            t = targets[f.stem]
            if "truth_from_container" in t:
                continue  # the Benchmark's cases are read from its image
            truth = json.loads((run.HERE / t["truth"]).read_text())
            cases = {(e["class"], e["path"]) for e in truth["vulns"]}
            for e in json.loads(f.read_text())["expected"]:
                self.assertIn((e["class"], e["path"]), cases, f"{f.name}: {e}")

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


class GateWorkflow(unittest.TestCase):
    """The gate passes a target that has no expected file with only a note, so a typo would gate on nothing."""

    def test_every_gated_target_exists_and_has_expected_cases(self):
        here = pathlib.Path(__file__).resolve().parent
        workflow = (here.parent / ".github/workflows/bench.yml").read_text()
        targets = json.loads((here / "targets.json").read_text())
        # The gate is split into shards, each a matrix entry naming its targets.
        self.assertIn("GATE_TARGETS: ${{ matrix.targets }}", workflow)
        shards = re.findall(r"- \{shard: [\w-]+, targets: \"?([\w,-]+)\"?\}", workflow)
        gated = [n for m in shards for n in m.split(",")]
        self.assertGreaterEqual(len(gated), 3)
        for name in gated:
            self.assertIn(name, targets)
            expected = here / "truth" / "expected" / f"{name}.json"
            self.assertTrue(expected.is_file(), f"{name} has no expected file")
            self.assertIn("path", expected.read_text(), f"{name} expects nothing")


if __name__ == "__main__":
    unittest.main()
