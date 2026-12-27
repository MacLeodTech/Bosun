#!/usr/bin/env python3
"""Scanner benchmarks (WP-72): Bosun and ZAP against local vulnerable targets. See docs/benchmarks.md.

    bench/run.py run   [--targets a,b] [--tools bosun,zap] [--out DIR]   start targets, scan, score, report
    bench/run.py score [--out DIR]                                        re-score saved scanner output
    bench/run.py report [--out DIR]                                       rewrite results.md from results.json
    bench/run.py baseline [--targets a,b] [--out DIR]                     write truth/expected/ from a run's findings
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
BROWSER_IMAGE = os.environ.get("BOSUN_BROWSER_IMAGE", "bosun-bench-browser:local")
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


def run_container(name, image, args, mounts, user=None, opts=()):
    """Run one scanner container to the end.
    Returns (seconds, peak_cgroup_mib, peak_anon_mib, exit_code, log tail). The cgroup peak includes page cache
    (a scan's own database written to the container's disk counts); the anon peak is what the processes hold."""
    cmd = ["docker", "run", "-d", "--name", name, "--network", NETWORK]
    if user:
        cmd += ["--user", user]
    cmd += list(opts)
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


def login_dvwa(port, level="low", user="admin", password="password"):
    """Create DVWA's database, sign in as admin and set the security level (the `security` cookie). Returns a Cookie
    header value."""
    def token(html):
        m = re.search(r"user_token' value='([0-9a-f]+)", html)
        return m.group(1) if m else ""

    def attempt():
        jar, call = _session(port)
        call("/setup.php", {"create_db": "Create / Reset Database", "user_token": token(call("/setup.php"))})
        call("/login.php", {"username": user, "password": password, "Login": "Login",
                            "user_token": token(call("/login.php"))})
        sid = {c.name: c.value for c in jar}.get("PHPSESSID")
        # Signed in only if a page behind the login answers (it redirects to login.php otherwise).
        return sid and "Logout" in call("/index.php") and f"PHPSESSID={sid};security={level}"  # no space: ZAP splits on it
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


def login_juice_shop(port):
    """Sign in as Juice Shop's documented administrator. Returns an Authorization header."""
    def attempt():
        req = urllib.request.Request(f"http://127.0.0.1:{port}/rest/user/login", headers={"Content-Type": "application/json"},
                                     data=json.dumps({"email": "admin@juice-sh.op", "password": "admin123"}).encode())
        with urllib.request.urlopen(req, timeout=30) as r:
            return "Authorization: Bearer " + json.loads(r.read())["authentication"]["token"]
    return _retry("Juice Shop", attempt)


LOGINS = {"dvwa": login_dvwa, "webgoat": login_webgoat, "juice-shop": login_juice_shop}


def scan_bosun(name, t, out, cookie=None, other=None):
    args = ["scan", "--allow-private", "--fail-on", "none", "--quiet", "--max-requests", MAX_REQUESTS,
            "--max-pages", MAX_PAGES,
            "--timeout", str(SCAN_TIMEOUT), "--post-forms", "--ignore-robots", "--sarif", "/out/bosun.sarif", "--json", "/out/bosun.json",
            "--trace", "/out/trace.json"]
    if t.get("test_system"):  # a throwaway container: the checks that save data may run on it
        args.insert(1, "--test-system")
    if t.get("browser"):  # crawl with headless Chromium: single-page apps show nothing to a link crawler
        args.insert(1, "--browser")
    if cookie:  # a login gives a cookie, or a whole Authorization header
        args += ["-H", cookie if cookie.startswith("Authorization:") else f"Cookie: {cookie}"]
    if other:  # a second account: the scan also tests what it can reach of what the first was shown
        args += ["--other-header", other if other.startswith("Authorization:") else f"Cookie: {other}"]
    for x in t.get("exclude", []):  # URLs that would end the session or reset the target
        args += ["--exclude", x]
    # TLS certificates of the target are not verified unless --verify-tls is given (the Benchmark is self-signed).
    if "import" in t:
        spec = urlparse(t["import"]).path
        urllib.request.urlretrieve(f"http://127.0.0.1:{t['port']}{spec}", out / "spec.json")
        args += ["--import", "/out/spec.json", "--import-format", t["import_format"], "--base-url", t["url"]]
    else:
        args += [t["url"]]
    if t.get("browser"):
        build_browser_image()
        seccomp = HERE.parent / "deploy" / "seccomp" / "bosun-browser.json"
        return run_container(f"bench-bosun-{name}", BROWSER_IMAGE, args, [(out, "/out")],
                             user=f"{os.getuid()}:{os.getgid()}", opts=["--security-opt", f"seccomp={seccomp}"])
    return run_container(f"bench-bosun-{name}", BOSUN_IMAGE, args, [(out, "/out")], user="0:0")


def build_browser_image():
    """The scanner image plus Chromium, built from the current bosun image (cheap when nothing changed)."""
    sh(["docker", "build", "-q", "-f", str(HERE / "browser.Dockerfile"), "--build-arg", f"BOSUN_IMAGE={BOSUN_IMAGE}",
        "-t", BROWSER_IMAGE, str(HERE)])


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
        header, value = ("Authorization", cookie.split(" ", 1)[1].replace(" ", "\\ ")) if cookie.startswith("Authorization:") else ("Cookie", cookie)
        r = "replacer.full_list(0)"
        args += ["-z", f"-config {r}.description=bench -config {r}.enabled=true -config {r}.matchtype=REQ_HEADER "
                       f"-config {r}.matchstr={header} -config {r}.regex=false -config {r}.replacement={value}"]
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


def load_expected(name):
    """The findings a target's scan is expected to keep making (`truth/expected/<name>.json`), or None. Each is a real
    case of the truth that an earlier measured run found: a scan that stops finding one has lost recall."""
    f = HERE / "truth" / "expected" / f"{name}.json"
    return json.loads(f.read_text()) if f.exists() else None


def recall(findings, truth, expected):
    """Found, missed and new against the expected file. `found` and `missed` split the expected cases by whether a
    finding of the same class lands on the case's path; `new` is a real case of the truth found now that the file
    does not list (a gain to add to it with `baseline`); `unlisted` counts classified findings that land on no case of
    the truth at all (a false positive or something the truth does not measure). An expected case marked `flaky` that is
    not found goes to `unstable` and not to `missed`."""
    hit = lambda c, path: any(fc == c and path in p for fc, _r, p in findings)
    key = lambda e: (e["class"], e["path"])
    want = {key(e) for e in expected["expected"]}
    flaky = {key(e) for e in expected["expected"] if e.get("flaky")}
    found = sorted(k for k in want if hit(*k))
    missed = sorted(want - set(found) - flaky)
    unstable = sorted(flaky - set(found))  # a case that three runs of one build disagreed on: not a lost recall
    new = sorted(key(e) for e in truth.get("vulns", []) if key(e) not in want and hit(*key(e)))
    cases = truth.get("vulns", []) + truth.get("safe", [])
    unlisted = {(c, p) for c, _r, p in findings if c and not any(c == e["class"] and e["path"] in p for e in cases)}
    return {"expected": len(want), "found": len(found), "missed": [list(k) for k in missed],
            "unstable": [list(k) for k in unstable], "new": [list(k) for k in new], "unlisted": len(unlisted)}


def reach(truth, trace, findings):
    """Per truth case, how far the scan got, from the crawl's trace (`bosun scan --trace`). One of:
    `tested` (a target on the case's path went to the scan), `reached` (a page or a form's action was seen there but
    no target was made of it), `called` (only a script's request was seen there, and it was not made a target: a
    POST without --post-forms, say), `missed` (nothing). `found` says whether a finding of the case's class came.
    Matching is by path, as `score` does. Returns None without a trace."""
    if not trace:
        return None
    path = lambda u: urlparse(u).path
    seen = {
        "tested": [path(t["url"]) for t in trace.get("targets", [])],
        "reached": [path(x["url"]) for x in trace.get("pages", []) + trace.get("forms", [])],
        "called": [path(x["url"]) for x in trace.get("calls", [])],
    }
    rows = []
    for e in truth.get("vulns", []):
        level = next((lv for lv in ("tested", "reached", "called") if any(e["path"] in p for p in seen[lv])), "missed")
        rows.append({"class": e["class"], "path": e["path"], "reach": level,
                     "found": any(c == e["class"] and e["path"] in p for c, _r, p in findings)})
    counts = {lv: sum(1 for r in rows if r["reach"] == lv) for lv in ("tested", "reached", "called", "missed")}
    return {"counts": counts, "cases": rows}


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
    """Detection rate over real issues and false positives over safe cases; null when there is no truth. A real issue
    marked `reachable: false` (client-side, or a second-order flow) counts against the rate, as it would for a user,
    and is also left out of `detection_rate_reachable`, so a gap in the scanner shows apart from one in the method."""
    vulns, safe = truth.get("vulns", []), truth.get("safe", [])
    hit = lambda e: any(c == e["class"] and e["path"] in p for c, _r, p in findings)
    tp = sum(1 for e in vulns if hit(e))
    fp = sum(1 for e in safe if hit(e))
    reach = [e for e in vulns if e.get("reachable", True)]
    tp_reach = sum(1 for e in reach if hit(e))
    return {
        "findings": len(findings),
        "classified": sum(1 for f in findings if f[0]),
        "true_positives": tp if vulns else None,
        "detection_rate": tp / len(vulns) if vulns else None,
        "detection_rate_reachable": tp_reach / len(reach) if reach else None,
        "false_positives": fp if safe else None,
        "false_positive_rate": fp / len(safe) if safe else None,
        "truth_vulns": len(vulns),
        "truth_unreachable": len(vulns) - len(reach),
        "truth_safe": len(safe),
    }


# Checks no truth can measure, and why.
NO_TRUTH = {
    "active-custom-yaml": "runs the project's own YAML checks",
    "active-timing-hint": "a hint that steers other checks, never a finding",
}


def coverage(truths, classes, checks):
    """What the truth files measure. `truths` maps a target to its truth, `classes` is classes.json, `checks` the
    registered check ids. Returns the real and safe cases per class and target, the classes with no real cases and
    no safe cases anywhere, and the checks that map to no class (so no truth can measure them)."""
    per = {c: {} for c in classes}
    for target, truth in truths.items():
        for kind in ("vulns", "safe"):
            for e in truth.get(kind, []):
                if e["class"] in per:
                    cell = per[e["class"]].setdefault(target, {"vulns": 0, "safe": 0})
                    cell[kind] += 1
    mapped = [re.compile(rx) for c in classes.values() for rx in c.get("bosun", [])]
    return {
        "per_class": per,
        "no_real": sorted(c for c, t in per.items() if not any(v["vulns"] for v in t.values())),
        "no_safe": sorted(c for c, t in per.items() if not any(v["safe"] for v in t.values())),
        "unmapped_checks": sorted(c for c in checks if c not in NO_TRUTH and not any(m.search(c) for m in mapped)),
    }


# ---- commands ----------------------------------------------------------------------------------------------------


def extras(name, tool, out, findings, truth):
    """What a Bosun run adds to its score: request counters, recall against the expected file, and the reach trace.
    The reach cases go to `reach.json` beside the scan's output; the results keep the counts."""
    if tool != "bosun":
        return {}
    x = {}
    if (out / "bosun.json").exists():
        d = json.loads((out / "bosun.json").read_text())
        x.update({k: d[k] for k in ("requests", "fixed_points", "choice_points", "inert_points", "quiet_points") if k in d})
    expected = load_expected(name)
    if expected:
        x["recall"] = recall(findings, truth, expected)
    trace = out / "trace.json"
    r = reach(truth, json.loads(trace.read_text()) if trace.exists() else None, findings)
    if r:
        (out / "reach.json").write_text(json.dumps(r, indent=2) + "\n")
        x["reach"] = r["counts"]
    return x


def cmd_baseline(a):
    """Write the expected file of each target in a run from what that run found: `bench/run.py baseline --out DIR`.
    Review the diff before keeping it: it says what the scan is expected to keep finding."""
    out_root = pathlib.Path(a.out).resolve()
    classes = load_classes()
    targets = load_targets()
    names = a.targets.split(",") if a.targets else [n for n in targets if (out_root / n / "bosun.sarif").exists()]
    for name in names:
        t = targets[name]
        out = out_root / name
        truth = (truth_from_csv((out / "expected.csv").read_text()) if "truth_from_container" in t
                 else leave_out(t, json.loads((HERE / t["truth"]).read_text())))
        f = findings_bosun(out / "bosun.sarif", classes)
        exp = [{"class": e["class"], "path": e["path"]} for e in truth.get("vulns", [])
               if any(c == e["class"] and e["path"] in p for c, _r, p in f)]
        dest = HERE / "truth" / "expected" / f"{name}.json"
        dest.parent.mkdir(exist_ok=True)
        dest.write_text(json.dumps({"target": name, "source": f"{out_root.name}, {time.strftime('%Y-%m-%d')}",
                                    "expected": exp}, indent=1) + "\n")
        print(f"{name}: {len(exp)} of {len(truth.get('vulns', []))} cases expected -> {dest}")


def load_targets():
    """targets.json, with each target's `skip` pages added to what its scan excludes."""
    targets = json.loads((HERE / "targets.json").read_text())
    for t in targets.values():
        if t.get("skip"):
            t["exclude"] = t.get("exclude", []) + t["skip"]
    return targets


def default_targets(targets):
    """What a run with no --targets scans: every target but those only worth running when named."""
    return [n for n, t in targets.items() if not t.get("on_request")]


def leave_out(t, truth):
    """The truth without the cases on pages the target skips: a page not scanned is neither found nor clean."""
    skip = t.get("skip", [])
    return {**truth, **{k: [c for c in truth.get(k, []) if not any(s in c["path"] for s in skip)]
                        for k in ("vulns", "safe")}}


def cmd_run(a):
    targets = load_targets()
    names = a.targets.split(",") if a.targets else default_targets(targets)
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
        service = t.get("service", name)  # several targets (DVWA's levels) can be one container
        sh(COMPOSE + ["--profile", service, "up", "-d", "--build"])
        try:
            wait_port(t["port"], tls=bool(t.get("tls")))
            if "truth_from_container" in t:
                cid = sh(COMPOSE + ["--profile", service, "ps", "-q", service]).stdout.strip()
                sh(["docker", "cp", f"{cid}:{t['truth_from_container']}", str(out / "expected.csv")])
                truth = truth_from_csv((out / "expected.csv").read_text())
            else:
                truth = leave_out(t, json.loads((HERE / t["truth"]).read_text()))
            cookie = (LOGINS[t["login"]](t["port"], **({"level": t["level"]} if "level" in t else {}))
                      if "login" in t else None)
            other = (LOGINS[t["login"]](t["port"], **({"level": t["level"]} if "level" in t else {}), **t["second_login"])
                     if "second_login" in t else None)
            res = {"truth_status": truth.get("status", "populated"), "tools": {}}
            for tool in tools:
                for stale in ("bosun.sarif", "bosun.json", "zap.json"):  # never score an earlier run's output
                    if stale.startswith(tool):
                        (out / stale).unlink(missing_ok=True)
                secs, rss, heap, code, log = (
                    scan_bosun(name, t, out, cookie, other) if tool == "bosun" else scan_zap(name, t, out, cookie))
                (out / f"{tool}.log").write_text(log)
                f = (findings_bosun(out / "bosun.sarif", classes) if tool == "bosun"
                     else findings_zap(out / "zap.json", classes))
                res["tools"][tool] = {"seconds": round(secs, 1), "peak_memory_mib": round(rss, 1),
                                      "peak_anon_mib": round(heap, 1),
                                      "exit_code": code, "timed_out": secs >= SCAN_TIMEOUT, **score(f, truth),
                                      **extras(name, tool, out, f, truth)}
            results["targets"][name] = res
        except SystemExit as e:  # one target that will not start or sign in must not lose the others' results
            results["targets"][name] = {"error": str(e)}
        finally:
            sh(COMPOSE + ["--profile", service, "down", "-v"], check=False)
        write_results(out_root, results)


def gate(results):
    """Judge saved results: (problems, notes). A target that did not run, or an expected case Bosun no longer finds,
    is a problem; a target with no expected file is only a note; unstable (flaky) cases never count."""
    problems, notes = [], []
    for name, res in results["targets"].items():
        if "error" in res:
            problems.append(f"{name}: did not run ({res['error']})")
            continue
        r = res.get("tools", {}).get("bosun", {}).get("recall")
        if r is None:
            notes.append(f"{name}: no baseline (no expected file), nothing to gate on")
            continue
        for cls, path in r["missed"]:
            problems.append(f"{name}: expected {cls} at {path} was not found")
        notes.append(f"{name}: {r['found']} of {r['expected']} expected cases found"
                     + (f", {len(r['unstable'])} unstable" if r["unstable"] else ""))
    return problems, notes


def cmd_gate(a):
    problems, notes = gate(json.loads((pathlib.Path(a.out).resolve() / "results.json").read_text()))
    for n in notes:
        print(n)
    for p in problems:
        print("FAIL:", p)
    if problems:
        sys.exit(1)


def cmd_score(a):
    out_root = pathlib.Path(a.out).resolve()
    results = json.loads((out_root / "results.json").read_text())
    classes = load_classes()
    targets = load_targets()
    for name, res in results["targets"].items():
        if "error" in res:
            continue
        out = out_root / name
        t = targets[name]
        truth = (truth_from_csv((out / "expected.csv").read_text()) if "truth_from_container" in t
                 else leave_out(t, json.loads((HERE / t["truth"]).read_text())))
        for tool, m in res["tools"].items():
            f = (findings_bosun(out / "bosun.sarif", classes) if tool == "bosun"
                 else findings_zap(out / "zap.json", classes))
            m.update(score(f, truth))
            m.update(extras(name, tool, out, f, truth))
    write_results(out_root, results)


def cmd_report(a):
    out_root = pathlib.Path(a.out).resolve()
    write_results(out_root, json.loads((out_root / "results.json").read_text()))


def cmd_coverage(_a):
    """Print what the truth files measure and what they do not: `python3 bench/run.py coverage`."""
    classes = load_classes()
    targets = load_targets()
    truths = {}
    for name, t in targets.items():
        if "truth_from_container" not in t:  # the Benchmark's truth is its own file, read at run time
            truths[name] = leave_out(t, json.loads((HERE / t["truth"]).read_text()))
    src = HERE.parent / "crates" / "bosun-active" / "src"
    checks = sorted({m for f in src.glob("*.rs") for m in re.findall(r'"(active-[a-z0-9-]+)"', f.read_text())})
    c = coverage(truths, classes, checks)
    print("Cases in the truth files, per class (real/safe), without the OWASP Benchmark (its truth is read from the image):")
    for cls, per in c["per_class"].items():
        cells = ", ".join(f"{t} {v['vulns']}/{v['safe']}" for t, v in per.items()) or "none"
        print(f"  {cls}: {cells}")
    print("Classes with no real case in any truth file:", ", ".join(c["no_real"]) or "none")
    print("Classes with no safe case in any truth file:", ", ".join(c["no_safe"]) or "none")
    print(f"Checks no class maps to, so no truth measures them ({len(c['unmapped_checks'])}):")
    print("  " + ", ".join(c["unmapped_checks"]))
    print("Checks no truth can measure:", "; ".join(f"{k} ({v})" for k, v in NO_TRUTH.items()))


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
    for name, res in results["targets"].items():
        m = res.get("tools", {}).get("bosun") if "error" not in res else None
        if not m or not any(k in m for k in ("recall", "reach", "requests")):
            continue
        lines += ["", f"### {name}: Bosun"]
        if "requests" in m:
            lines.append(f"- requests {m['requests']}, fixed points {m.get('fixed_points', 0)}, "
                         f"choice points {m.get('choice_points', 0)}, inert points {m.get('inert_points', 0)}, "
                         f"quiet points {m.get('quiet_points', 0)}")
        if "recall" in m:
            r = m["recall"]
            lines.append(f"- recall: {r['found']}/{r['expected']} expected found, {len(r['missed'])} missed, "
                         f"{len(r.get('unstable', []))} unstable, {len(r['new'])} new, {r['unlisted']} findings on no truth case")
            lines += [f"  - missed: {c} {p}" for c, p in r["missed"][:20]]
            lines += [f"  - new: {c} {p}" for c, p in r["new"][:20]]
        if "reach" in m:
            lines.append("- reach of the truth cases: " + ", ".join(f"{k} {v}" for k, v in m["reach"].items())
                         + " (cases in `reach.json`)")
    lines += ["", "n/a: no figure: the truth has no real or no safe cases of this kind (see `bench/truth/`).", ""]
    (out_root / "results.md").write_text("\n".join(lines))
    print("\n".join(lines))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for n, fn in (("run", cmd_run), ("score", cmd_score), ("report", cmd_report), ("baseline", cmd_baseline), ("gate", cmd_gate), ("down", cmd_down),
                    ("coverage", cmd_coverage)):
        s = sub.add_parser(n)
        s.set_defaults(fn=fn)
        if n not in ("down", "coverage"):
            s.add_argument("--out", default=str(HERE / "results"))
        if n in ("run", "baseline"):
            s.add_argument("--targets")
        if n == "run":
            s.add_argument("--tools", default=",".join(TOOLS))
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
