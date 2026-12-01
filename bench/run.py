#!/usr/bin/env python3
"""Scanner benchmarks (WP-72): Bosun and ZAP against local vulnerable targets. See docs/benchmarks.md.

    bench/run.py run   [--targets a,b] [--tools bosun,zap] [--out DIR]   start targets, scan, score, report
    bench/run.py score [--out DIR]                                        re-score saved scanner output
    bench/run.py report [--out DIR]                                       rewrite results.md from results.json
    bench/run.py down                                                     stop and remove every target

Everything runs in local containers on the `bosun-bench` compose network; targets are published on 127.0.0.1 only.
Needs docker (with compose) and the Bosun image (`scripts/bosun.sh container`, tag bosun:local, or BOSUN_IMAGE).
Standard library only. Numbers are measured, never filled in: a missing ground truth gives null, shown as n/a.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

HERE = pathlib.Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml")]
NETWORK = "bosun-bench_default"
BOSUN_IMAGE = os.environ.get("BOSUN_IMAGE", "bosun:local")
ZAP_IMAGE = os.environ.get("ZAP_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
MAX_REQUESTS = os.environ.get("BENCH_MAX_REQUESTS", "20000")
SCAN_TIMEOUT = int(os.environ.get("BENCH_SCAN_TIMEOUT", "3600"))
TOOLS = ("bosun", "zap")


def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, text=True, capture_output=True, **kw)


# ---- measurement -----------------------------------------------------------------------------------------------

UNITS = {"b": 1, "kib": 2**10, "mib": 2**20, "gib": 2**30, "kb": 1e3, "mb": 1e6, "gb": 1e9}


def parse_mem(s):
    m = re.match(r"\s*([\d.]+)\s*([A-Za-z]+)", s)
    return float(m.group(1)) * UNITS.get(m.group(2).lower(), 1) if m else 0.0


def run_container(name, image, args, mounts, user=None):
    """Run one scanner container to the end. Returns (seconds, peak_rss_mib, exit_code, log tail)."""
    cmd = ["docker", "run", "-d", "--name", name, "--network", NETWORK]
    if user:
        cmd += ["--user", user]
    for host, ctr in mounts:
        cmd += ["-v", f"{host}:{ctr}"]
    sh(cmd + [image] + args)
    start, peak = time.monotonic(), 0.0
    try:
        while True:
            state = sh(["docker", "inspect", "-f", "{{.State.Running}}", name]).stdout.strip()
            if state != "true":
                break
            if time.monotonic() - start > SCAN_TIMEOUT:
                sh(["docker", "kill", name], check=False)
                break
            st = sh(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", name], check=False).stdout
            peak = max(peak, parse_mem(st.split("/")[0]) if st.strip() else 0.0)
            time.sleep(1)
        secs = time.monotonic() - start
        code = int(sh(["docker", "inspect", "-f", "{{.State.ExitCode}}", name]).stdout.strip())
        tail = sh(["docker", "logs", "--tail", "20", name], check=False)
        return secs, peak / 2**20, code, (tail.stdout + tail.stderr)[-2000:]
    finally:
        sh(["docker", "rm", "-f", name], check=False)


def image_digest(image):
    r = sh(["docker", "image", "inspect", "-f", "{{index .RepoDigests 0}}", image], check=False)
    return r.stdout.strip() or image


# ---- running the scanners ----------------------------------------------------------------------------------------


def wait_port(port, timeout=600):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3)
            return
        except urllib.error.HTTPError:
            return  # it answered
        except Exception:
            time.sleep(3)
    raise SystemExit(f"target on port {port} did not come up")


def scan_bosun(name, t, out):
    args = ["scan", "--allow-private", "--fail-on", "none", "--quiet", "--max-requests", MAX_REQUESTS,
            "--timeout", str(SCAN_TIMEOUT), "--sarif", "/out/bosun.sarif", "--json", "/out/bosun.json"]
    # TLS certificates of the target are not verified unless --verify-tls is given (the Benchmark is self-signed).
    if "import" in t:
        spec = urlparse(t["import"]).path
        urllib.request.urlretrieve(f"http://127.0.0.1:{t['port']}{spec}", out / "spec.json")
        args += ["--import", "/out/spec.json", "--import-format", t["import_format"], "--base-url", t["url"]]
    else:
        args += [t["url"]]
    return run_container(f"bench-bosun-{name}", BOSUN_IMAGE, args, [(out, "/out")], user="0:0")


def scan_zap(name, t, out):
    # The full scan (spider, passive and active) is the fair comparison for an active scanner. -I: do not fail on alerts.
    args = ["zap-full-scan.py", "-t", t["url"], "-J", "zap.json", "-I", "-m", "10"]
    return run_container(f"bench-zap-{name}", ZAP_IMAGE, args, [(out, "/zap/wrk")], user="0:0")


# ---- normalising the findings -------------------------------------------------------------------------------------


def load_classes():
    return json.loads((HERE / "classes.json").read_text())


def findings_bosun(path, classes):
    """SARIF results to [(class or None, rule id, url path)]."""
    if not path.exists():
        return []
    res = []
    for run in json.loads(path.read_text()).get("runs", []):
        for r in run.get("results", []):
            rid = r.get("ruleId", "")
            cls = next((c for c, d in classes.items() if any(re.search(p, rid) for p in d["bosun"])), None)
            uri = (r.get("locations") or [{}])[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
            res.append((cls, rid, urlparse(uri).path))
    return res


def findings_zap(path, classes):
    """ZAP traditional JSON to the same shape, classed by CWE id."""
    if not path.exists():
        return []
    by_cwe = {cwe: c for c, d in classes.items() for cwe in d["cwe"]}
    res = []
    for site in json.loads(path.read_text()).get("site", []):
        for a in site.get("alerts", []):
            cls = by_cwe.get(int(a.get("cweid") or 0))
            for i in a.get("instances") or [{}]:
                res.append((cls, a.get("alert", ""), urlparse(i.get("uri", "")).path))
    return res


def truth_from_csv(text):
    """OWASP Benchmark expectedresults: `# header` then `test name, category, real vulnerability, cwe`."""
    t = {"vulns": [], "safe": []}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, cat, real, _cwe = [x.strip() for x in line.split(",")[:4]]
        t["vulns" if real.lower() == "true" else "safe"].append({"id": name, "class": cat, "path": name})
    return t


def score(findings, truth):
    """Detection rate over real issues and false positives over safe cases; null when there is no truth."""
    vulns, safe = truth.get("vulns", []), truth.get("safe", [])
    hit = lambda e: any(c == e["class"] and e["path"] in p for c, _r, p in findings)
    tp = sum(1 for e in vulns if hit(e))
    fp = sum(1 for e in safe if hit(e))
    return {
        "findings": len(findings),
        "classified": sum(1 for f in findings if f[0]),
        "true_positives": tp if vulns else None,
        "detection_rate": tp / len(vulns) if vulns else None,
        "false_positives": fp if safe else None,
        "false_positive_rate": fp / len(safe) if safe else None,
        "truth_vulns": len(vulns),
        "truth_safe": len(safe),
    }


# ---- commands ----------------------------------------------------------------------------------------------------


def cmd_run(a):
    targets = json.loads((HERE / "targets.json").read_text())
    names = a.targets.split(",") if a.targets else list(targets)
    tools = a.tools.split(",")
    out_root = pathlib.Path(a.out).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    classes = load_classes()
    results = {"date": time.strftime("%Y-%m-%d"), "images": {}, "targets": {}}
    for tool, img in (("bosun", BOSUN_IMAGE), ("zap", ZAP_IMAGE)):
        if tool in tools:
            results["images"][tool] = image_digest(img)
    for name in names:
        t = targets[name]
        out = out_root / name
        out.mkdir(exist_ok=True)
        out.chmod(0o777)
        sh(COMPOSE + ["--profile", name, "up", "-d", "--build"])
        try:
            wait_port(t["port"])
            if "truth_from_container" in t:
                cid = sh(COMPOSE + ["--profile", name, "ps", "-q", name]).stdout.strip()
                sh(["docker", "cp", f"{cid}:{t['truth_from_container']}", str(out / "expected.csv")])
                truth = truth_from_csv((out / "expected.csv").read_text())
            else:
                truth = json.loads((HERE / t["truth"]).read_text())
            res = {"truth_status": truth.get("status", "populated"), "tools": {}}
            for tool in tools:
                secs, rss, code, log = (scan_bosun if tool == "bosun" else scan_zap)(name, t, out)
                (out / f"{tool}.log").write_text(log)
                f = (findings_bosun(out / "bosun.sarif", classes) if tool == "bosun"
                     else findings_zap(out / "zap.json", classes))
                res["tools"][tool] = {"seconds": round(secs, 1), "peak_memory_mib": round(rss, 1),
                                      "exit_code": code, **score(f, truth)}
            results["targets"][name] = res
        finally:
            sh(COMPOSE + ["--profile", name, "down", "-v"], check=False)
    write_results(out_root, results)


def cmd_score(a):
    out_root = pathlib.Path(a.out).resolve()
    results = json.loads((out_root / "results.json").read_text())
    classes = load_classes()
    targets = json.loads((HERE / "targets.json").read_text())
    for name, res in results["targets"].items():
        out = out_root / name
        t = targets[name]
        truth = (truth_from_csv((out / "expected.csv").read_text()) if "truth_from_container" in t
                 else json.loads((HERE / t["truth"]).read_text()))
        for tool, m in res["tools"].items():
            f = (findings_bosun(out / "bosun.sarif", classes) if tool == "bosun"
                 else findings_zap(out / "zap.json", classes))
            m.update(score(f, truth))
    write_results(out_root, results)


def cmd_report(a):
    out_root = pathlib.Path(a.out).resolve()
    write_results(out_root, json.loads((out_root / "results.json").read_text()))


def cmd_down(_a):
    sh(COMPOSE + ["--profile", "*", "down", "-v"], check=False)


def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def write_results(out_root, results):
    (out_root / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    lines = [f"# Scanner benchmark results ({results['date']})", "",
             "Images: " + ", ".join(f"{k} `{v}`" for k, v in results["images"].items()), "",
             "| Target | Tool | Detection rate | False positives | Findings | Time (s) | Peak memory (MiB) |",
             "|---|---|---|---|---|---|---|"]
    for name, res in results["targets"].items():
        for tool, m in res["tools"].items():
            fp = "n/a" if m["false_positives"] is None else f"{m['false_positives']} ({pct(m['false_positive_rate'])})"
            lines.append(f"| {name} | {tool} | {pct(m['detection_rate'])} | {fp} | {m['findings']} "
                         f"| {m['seconds']} | {m['peak_memory_mib']} |")
    lines += ["", "n/a: the target has no ground truth in `bench/truth/` yet, so the figure is not computed.", ""]
    (out_root / "results.md").write_text("\n".join(lines))
    print("\n".join(lines))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for n, fn in (("run", cmd_run), ("score", cmd_score), ("report", cmd_report), ("down", cmd_down)):
        s = sub.add_parser(n)
        s.set_defaults(fn=fn)
        if n != "down":
            s.add_argument("--out", default=str(HERE / "results"))
        if n == "run":
            s.add_argument("--targets")
            s.add_argument("--tools", default=",".join(TOOLS))
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
