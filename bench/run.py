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
import ssl
import subprocess
import sys
import time
import glob
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import urlparse

HERE = pathlib.Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml")]
NETWORK = "bosun-bench_default"
BOSUN_IMAGE = os.environ.get("BOSUN_IMAGE", "bosun:local")
ZAP_IMAGE = os.environ.get("ZAP_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
MAX_REQUESTS = os.environ.get("BENCH_MAX_REQUESTS", "0")
SCAN_TIMEOUT = int(os.environ.get("BENCH_SCAN_TIMEOUT", "3600"))
MAX_PAGES = os.environ.get("BENCH_MAX_PAGES", "5000")  # the Benchmark has ~2,700 pages; 200 stops the crawl at a tenth of it
TOOLS = ("bosun", "zap")


def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, text=True, capture_output=True, **kw)


# ---- measurement -----------------------------------------------------------------------------------------------

UNITS = {"b": 1, "kib": 2**10, "mib": 2**20, "gib": 2**30, "kb": 1e3, "mb": 1e6, "gb": 1e9}


def parse_mem(s):
    m = re.match(r"\s*([\d.]+)\s*([A-Za-z]+)", s)
    return float(m.group(1)) * UNITS.get(m.group(2).lower(), 1) if m else 0.0


def anon_bytes(stat):
    """The `anon` line of a cgroup v2 `memory.stat`: the memory the processes themselves hold (heap, stacks), without
    the page cache and other file-backed memory the kernel can drop. 0 when there is no such line."""
    m = re.search(r"^anon (\d+)$", stat, re.M)
    return float(m.group(1)) if m else 0.0


def run_container(name, image, args, mounts, user=None):
    """Run one scanner container to the end.
    Returns (seconds, peak_cgroup_mib, peak_anon_mib, exit_code, log tail). The cgroup peak includes page cache
    (a scan's own database written to the container's disk counts); the anon peak is what the processes hold."""
    cmd = ["docker", "run", "-d", "--name", name, "--network", NETWORK]
    if user:
        cmd += ["--user", user]
    for host, ctr in mounts:
        cmd += ["-v", f"{host}:{ctr}"]
    sh(cmd + [image] + args)
    start, peak, anon = time.monotonic(), 0.0, 0.0
    # cgroup v2 keeps the container's high-water mark in memory.peak, which catches short spikes and scans that
    # end within a second (a `docker stats` call takes about that long); `docker stats` is the fallback.
    cid = sh(["docker", "inspect", "-f", "{{.Id}}", name]).stdout.strip()
    peak_files = glob.glob(f"/sys/fs/cgroup/**/docker-{cid}.scope/memory.peak", recursive=True)
    stat_files = glob.glob(f"/sys/fs/cgroup/**/docker-{cid}.scope/memory.stat", recursive=True)
    try:
        while True:
            if peak_files:
                try:
                    peak = max(peak, float(pathlib.Path(peak_files[0]).read_text()))
                except (OSError, ValueError):
                    pass
            if stat_files:  # anon has no high-water mark of its own: the highest of the polls
                try:
                    anon = max(anon, anon_bytes(pathlib.Path(stat_files[0]).read_text()))
                except OSError:
                    pass
            if time.monotonic() - start > SCAN_TIMEOUT:
                sh(["docker", "kill", name], check=False)
                break
            if not peak_files:
                st = sh(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", name], check=False).stdout
                peak = max(peak, parse_mem(st.split("/")[0]) if st.strip() else 0.0)
            else:
                time.sleep(0.25)
            if sh(["docker", "inspect", "-f", "{{.State.Running}}", name]).stdout.strip() != "true":
                break
        secs = time.monotonic() - start
        code = int(sh(["docker", "inspect", "-f", "{{.State.ExitCode}}", name]).stdout.strip())
        tail = sh(["docker", "logs", "--tail", "20", name], check=False)
        return secs, peak / 2**20, anon / 2**20, code, (tail.stdout + tail.stderr)[-2000:]
    finally:
        sh(["docker", "rm", "-f", name], check=False)


def image_digest(image):
    r = sh(["docker", "image", "inspect", "-f", "{{index .RepoDigests 0}}", image], check=False)
    return r.stdout.strip() or image


# ---- running the scanners ----------------------------------------------------------------------------------------


def probe_url(port, tls=False):
    return f"{'https' if tls else 'http'}://127.0.0.1:{port}/"


def wait_port(port, timeout=600, tls=False):
    """Wait until the target answers. A TLS target (the Benchmark) is probed over https without verifying its
    self-signed certificate; plain http to it never counts as an answer."""
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            urllib.request.urlopen(probe_url(port, tls), timeout=3, context=ctx)
            return
        except urllib.error.HTTPError:
            return  # it answered
        except Exception:
            time.sleep(3)
    raise SystemExit(f"target on port {port} did not come up")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _session(port):
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPCookieProcessor(jar))

    def call(path, form=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        try:
            with op.open(f"http://127.0.0.1:{port}{path}", data, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:  # redirects are not followed: the cookie is what we want
            return e.read().decode("utf-8", "replace")
    return jar, call


def _retry(what, attempt, tries=40):
    """The target is listening before its database or app is ready: keep trying a login until it holds."""
    for _ in range(tries):
        try:
            got = attempt()
            if got:
                return got
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(3)
    raise SystemExit(f"{what} login failed")


def login_dvwa(port):
    """Create DVWA's database, sign in as admin and set the security level to low. Returns a Cookie header value."""
    def token(html):
        m = re.search(r"user_token' value='([0-9a-f]+)", html)
        return m.group(1) if m else ""

    def attempt():
        jar, call = _session(port)
        call("/setup.php", {"create_db": "Create / Reset Database", "user_token": token(call("/setup.php"))})
        call("/login.php", {"username": "admin", "password": "password", "Login": "Login",
                            "user_token": token(call("/login.php"))})
        sid = {c.name: c.value for c in jar}.get("PHPSESSID")
        # Signed in only if a page behind the login answers (it redirects to login.php otherwise).
        return sid and "Logout" in call("/index.php") and f"PHPSESSID={sid};security=low"  # no space: ZAP splits on it
    return _retry("DVWA", attempt)


def login_webgoat(port):
    """Register a user and sign in to WebGoat. Returns a Cookie header value."""
    def attempt():
        jar, call = _session(port)
        call("/WebGoat/register.mvc", {"username": "benchuser", "password": "benchpass1",
                                       "matchingPassword": "benchpass1", "agree": "agree"})
        call("/WebGoat/login", {"username": "benchuser", "password": "benchpass1"})
        sid = {c.name: c.value for c in jar}.get("JSESSIONID")
        return sid and "logout" in call("/WebGoat/start.mvc").lower() and f"JSESSIONID={sid}"
    return _retry("WebGoat", attempt)


LOGINS = {"dvwa": login_dvwa, "webgoat": login_webgoat}


def scan_bosun(name, t, out, cookie=None):
    args = ["scan", "--allow-private", "--fail-on", "none", "--quiet", "--max-requests", MAX_REQUESTS,
            "--max-pages", MAX_PAGES,
            "--timeout", str(SCAN_TIMEOUT), "--post-forms", "--ignore-robots", "--sarif", "/out/bosun.sarif", "--json", "/out/bosun.json"]
    if cookie:
        args += ["-H", f"Cookie: {cookie}"]
    for x in t.get("exclude", []):  # URLs that would end the session or reset the target
        args += ["--exclude", x]
    # TLS certificates of the target are not verified unless --verify-tls is given (the Benchmark is self-signed).
    if "import" in t:
        spec = urlparse(t["import"]).path
        urllib.request.urlretrieve(f"http://127.0.0.1:{t['port']}{spec}", out / "spec.json")
        args += ["--import", "/out/spec.json", "--import-format", t["import_format"], "--base-url", t["url"]]
    else:
        args += [t["url"]]
    return run_container(f"bench-bosun-{name}", BOSUN_IMAGE, args, [(out, "/out")], user="0:0")


def scan_zap(name, t, out, cookie=None):
    # The full scan (spider, passive and active) is the fair comparison for an active scanner. -I: do not fail on alerts.
    args = ["zap-full-scan.py", "-t", t["url"], "-J", "zap.json", "-I", "-m", "10"]
    if "import" in t:  # an API: ZAP gets the same definition Bosun does, with the server override
        spec = out / "spec-zap.json"  # the definition with its server filled in (VAmPI's is empty)
        urllib.request.urlretrieve(f"http://127.0.0.1:{t['port']}{urlparse(t['import']).path}", spec)
        d = json.loads(spec.read_text())
        d["servers"] = [{"url": t["url"]}]
        spec.write_text(json.dumps(d))
        args = ["zap-api-scan.py", "-t", "/zap/wrk/spec-zap.json", "-f", t["import_format"], "-J", "zap.json", "-I"]
    if cookie:  # every request, spider and scanner alike, carries the session
        r = "replacer.full_list(0)"
        args += ["-z", f"-config {r}.description=bench -config {r}.enabled=true -config {r}.matchtype=REQ_HEADER "
                       f"-config {r}.matchstr=Cookie -config {r}.regex=false -config {r}.replacement={cookie}"]
    zc = " ".join(f"-config globalexcludeurl.url_list.url({i}).regex=.*{re.escape(x)}.* "
                  f"-config globalexcludeurl.url_list.url({i}).enabled=true"
                  for i, x in enumerate(t.get("exclude", [])))
    if zc:
        z = args.index("-z") if "-z" in args else None
        if z is None:
            args += ["-z", zc]
        else:
            args[z + 1] += " " + zc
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
    previous = out_root / "results.json"  # a run of some targets adds to the earlier runs' results
    if previous.exists():
        results["targets"] = json.loads(previous.read_text()).get("targets", {})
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
            wait_port(t["port"], tls=bool(t.get("tls")))
            if "truth_from_container" in t:
                cid = sh(COMPOSE + ["--profile", name, "ps", "-q", name]).stdout.strip()
                sh(["docker", "cp", f"{cid}:{t['truth_from_container']}", str(out / "expected.csv")])
                truth = truth_from_csv((out / "expected.csv").read_text())
            else:
                truth = json.loads((HERE / t["truth"]).read_text())
            cookie = LOGINS[t["login"]](t["port"]) if "login" in t else None
            res = {"truth_status": truth.get("status", "populated"), "tools": {}}
            for tool in tools:
                for stale in ("bosun.sarif", "bosun.json", "zap.json"):  # never score an earlier run's output
                    if stale.startswith(tool):
                        (out / stale).unlink(missing_ok=True)
                secs, rss, heap, code, log = (scan_bosun if tool == "bosun" else scan_zap)(name, t, out, cookie)
                (out / f"{tool}.log").write_text(log)
                f = (findings_bosun(out / "bosun.sarif", classes) if tool == "bosun"
                     else findings_zap(out / "zap.json", classes))
                res["tools"][tool] = {"seconds": round(secs, 1), "peak_memory_mib": round(rss, 1),
                                      "peak_anon_mib": round(heap, 1),
                                      "exit_code": code, "timed_out": secs >= SCAN_TIMEOUT, **score(f, truth)}
            results["targets"][name] = res
        except SystemExit as e:  # one target that will not start or sign in must not lose the others' results
            results["targets"][name] = {"error": str(e)}
        finally:
            sh(COMPOSE + ["--profile", name, "down", "-v"], check=False)
        write_results(out_root, results)


def cmd_score(a):
    out_root = pathlib.Path(a.out).resolve()
    results = json.loads((out_root / "results.json").read_text())
    classes = load_classes()
    targets = json.loads((HERE / "targets.json").read_text())
    for name, res in results["targets"].items():
        if "error" in res:
            continue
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
             "| Target | Tool | Detection rate | False positives | Findings | Time (s) | Peak memory (MiB) | Peak process memory (MiB) |",
             "|---|---|---|---|---|---|---|---|"]
    for name, res in results["targets"].items():
        if "error" in res:
            lines.append(f"| {name} | both | not run: {res['error']} | | | | | |")
            continue
        for tool, m in res["tools"].items():
            fp = "n/a" if m["false_positives"] is None else f"{m['false_positives']} ({pct(m['false_positive_rate'])})"
            det = "n/a" if m["detection_rate"] is None else f"{m['true_positives']}/{m['truth_vulns']} ({pct(m['detection_rate'])})"
            if m.get("timed_out"):
                det += " (stopped at the time limit: findings so far may be lost)"
            lines.append(f"| {name} | {tool} | {det} | {fp} | {m['findings']} "
                         f"| {m['seconds']} | {m['peak_memory_mib']} | {m.get('peak_anon_mib', 'n/a')} |")
    lines += ["", "n/a: no figure: the truth has no real or no safe cases of this kind (see `bench/truth/`).", ""]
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
