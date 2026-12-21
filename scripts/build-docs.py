#!/usr/bin/env python3
"""Builds the docs site into an output directory (default: docs-site/). Standard library only.

    python3 scripts/build-docs.py [OUT_DIR]

Pages are Markdown files in docs/ (the newer ones live in docs/site/). NAV below is the table of contents and the reading
order. The landing page is built here (landing() below); its look is scripts/site/style.css, and scripts/site/site.js adds
search, copy buttons and the theme toggle. The API reference is generated from docs/openapi.json. The build fails on a
missing page, a link to a page that is not there, a link to a repository file that does not exist, or a landing-page
link to nowhere, so the site cannot drift quietly. The output has no inline script and no style attributes.
"""
import html
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
ASSETS = Path(__file__).resolve().parent / "site"
REPO = "https://github.com/MacLeodTech/Bosun/"
REPO_URL = REPO + "blob/main/"
SITE_URL = "https://macleodtech.github.io/Bosun/"
# Bump with each release; shown on the landing page.
RELEASE = ("v0.5.0", "2026-12-10")

# (section, [(source file relative to docs/ or None for the generated API page, output name, title override)])
# The order is the reading order: the sidebar and the previous/next links both follow it.
NAV = [
    ("Start here", [
        ("site/overview.md", "overview", None),
        ("site/install.md", "install", None),
        ("site/first-session.md", "first-session", None),
        ("site/tools.md", "tools", None),
        ("site/proxy-and-ca.md", "proxy-and-ca", None),
        ("site/phones-and-emulators.md", "phones-and-emulators", None),
    ]),
    ("Guides", [
        ("query-language.md", "query-language", None),
        ("login-flows.md", "login-flows", None),
        ("migration.md", "migration", "Migrating from Burp and ZAP"),
        ("site/desktop-and-cli.md", "desktop-and-cli", None),
        ("site/writing-checks.md", "writing-checks", None),
    ]),
    ("Run it", [
        ("containers.md", "containers", "Containers: Docker, Podman, Quadlet"),
        ("ui-tls.md", "ui-tls", None),
        ("site/reverse-proxy.md", "reverse-proxy", "Behind a reverse proxy"),
        ("ci.md", "ci-scan", "Scanning from CI"),
        ("releases-verify.md", "releases-verify", None),
    ]),
    ("Reference", [
        ("api.md", "api", "The API: rules and conventions"),
        (None, "api-reference", "API reference (generated)"),
        ("architecture.md", "architecture", None),
        ("threat-model.md", "threat-model", None),
        ("benchmarks.md", "benchmarks", None),
        ("testing.md", "testing", None),
    ]),
    ("Project", [
        ("releases.md", "releases", "Release notes"),
        ("desktop-updates.md", "desktop-updates", "Desktop updates (design)"),
        ("site/plugins.md", "plugins", "Plugins"),
        ("site/plugin-sdk.md", "plugin-sdk", "Plugin SDK"),
    ]),
]

PAGES = {}  # docs-relative source path -> output name
TITLES = {}


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"<[^>]+>", "", text).lower()).strip("-") or "section"


def fail(msg):
    sys.exit(f"build-docs: {msg}")


def resolve_link(href, src):
    """Map a Markdown link target found in docs/<src> to a site or repository URL."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", href) or href.startswith("#"):
        return href
    target, _, frag = href.partition("#")
    path = (DOCS / src).parent.joinpath(target).resolve()
    try:
        rel = path.relative_to(DOCS).as_posix()
    except ValueError:
        rel = None
    if rel in PAGES:
        return PAGES[rel] + ".html" + ("#" + frag if frag else "")
    if not path.exists():
        fail(f"docs/{src}: link target does not exist: {href}")
    if path.is_dir():
        return REPO_URL.replace("/blob/", "/tree/") + path.relative_to(ROOT).as_posix()
    return REPO_URL + path.relative_to(ROOT).as_posix() + ("#" + frag if frag else "")


def inline(text, src):
    codes = []

    def stash(m):
        codes.append("<code>" + html.escape(m.group(1)) + "</code>")
        return f"\0{len(codes) - 1}\0"

    text = re.sub(r"`([^`]+)`", stash, text)
    text = html.escape(text, quote=False)

    def link(m):
        return '<a href="%s">%s</a>' % (html.escape(resolve_link(html.unescape(m.group(2)), src)), m.group(1))

    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, text)
    text = re.sub(r"(?<![\w*])\*\*(.+?)\*\*(?![\w*])", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\s][^*]*?)\*(?![\w*])", r"<em>\1</em>", text)
    return re.sub(r"\0(\d+)\0", lambda m: codes[int(m.group(1))], text)


def split_row(line):
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line)]


LIST_RE = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")


def render_list(lines, i, src):
    """Renders the list starting at lines[i]; returns (html, next index)."""
    base = len(LIST_RE.match(lines[i]).group(1))
    tag = "ol" if lines[i].lstrip()[0].isdigit() else "ul"
    out = [f"<{tag}>"]
    while i < len(lines):
        m = LIST_RE.match(lines[i])
        if not m or len(m.group(1)) != base:
            break
        body = [m.group(3)]
        i += 1
        sub = ""
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                # a blank line continues the item only if an indented line follows
                if i + 1 < len(lines) and lines[i + 1].startswith(" " * (base + 2)):
                    i += 1
                    continue
                break
            n = LIST_RE.match(line)
            if n and len(n.group(1)) > base:
                sub, i = render_list(lines, i, src)
                continue
            if n:
                break
            if line.startswith(" " * (base + 1)):
                body.append(line.strip())
                i += 1
                continue
            break
        out.append("<li>" + inline(" ".join(body), src) + sub + "</li>")
    out.append(f"</{tag}>")
    return "".join(out), i


def render_md(text, src):
    """A small Markdown renderer: headings, paragraphs, lists, fences, tables, quotes, inline code/links/emphasis."""
    lines = text.split("\n")
    out, i, title, heads = [], 0, None, []
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            fence = line[3:].strip()
            i += 1
            buf = []
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            lang = f' data-lang="{html.escape(fence)}"' if fence else ""
            out.append(f"<pre{lang}><code>" + html.escape("\n".join(buf)) + "</code></pre>")
        elif not line.strip():
            i += 1
        elif m := re.match(r"^(#{1,4})\s+(.*)$", line):
            n, t = len(m.group(1)), m.group(2)
            if n == 1 and title is None:
                title = re.sub(r"[`*]", "", t)
            if n == 1:
                out.append(f'<h1 id="{slug(t)}">{inline(t, src)}</h1>')
            else:
                if n in (2, 3):
                    heads.append((n, slug(t), re.sub(r"[`*]", "", t)))
                out.append(f'<h{n} id="{slug(t)}">{inline(t, src)}<a class="anchor" href="#{slug(t)}" '
                           f'aria-label="Link to this section">#</a></h{n}>')
            i += 1
        elif line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|?\s*:?-+", lines[i + 1]):
            head = split_row(line)
            i += 2
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            t = "<table><thead><tr>" + "".join(f"<th>{inline(c, src)}</th>" for c in head) + "</tr></thead><tbody>"
            for r in rows:
                t += "<tr>" + "".join(f"<td>{inline(c, src)}</td>" for c in r) + "</tr>"
            out.append('<div class="table-wrap">' + t + "</tbody></table></div>")
        elif LIST_RE.match(line):
            h, i = render_list(lines, i, src)
            out.append(h)
        elif line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(lines[i][1:].strip())
                i += 1
            text = " ".join(buf)
            kind = ""
            if re.match(r"\*\*(Warning|Caution|Danger)\b", text):
                kind = ' class="callout warn"'
            elif re.match(r"\*\*(Note|Tip|Important|Use|Only)\b", text):
                kind = ' class="callout"'
            out.append(f"<blockquote{kind}><p>" + inline(text, src) + "</p></blockquote>")
        else:
            buf = []
            while i < len(lines) and lines[i].strip() and not lines[i].startswith(("```", "#", "|", ">")) \
                    and not LIST_RE.match(lines[i]):
                buf.append(lines[i].strip())
                i += 1
            if not buf:
                buf, i = [line.strip()], i + 1
            out.append("<p>" + inline(" ".join(buf), src) + "</p>")
    return "\n".join(out), title, heads


# ---- API reference, generated from docs/openapi.json ----

def type_of(s):
    if not isinstance(s, dict):
        return "any"
    if "$ref" in s:
        n = s["$ref"].rsplit("/", 1)[-1]
        return f'<a href="#schema-{slug(n)}">{html.escape(n)}</a>'
    for k in ("oneOf", "anyOf"):
        if k in s:
            return " or ".join(type_of(x) for x in s[k])
    if "allOf" in s:
        return " and ".join(type_of(x) for x in s["allOf"])
    t = s.get("type")
    if isinstance(t, list):
        return " or ".join(html.escape(x) for x in t if x != "null") + (" or null" if "null" in t else "")
    if t == "array":
        return "array of " + type_of(s.get("items", {}))
    if t == "object" and isinstance(s.get("additionalProperties"), dict):
        return "map of " + type_of(s["additionalProperties"])
    if "enum" in s:
        return "one of " + ", ".join(f"<code>{html.escape(str(e))}</code>" for e in s["enum"])
    return html.escape(str(t or "any")) + (f" ({html.escape(s['format'])})" if s.get("format") else "")


def desc(s):
    return inline(s, "api.md") if s else ""


def build_api_reference(spec):
    out = ["<h1>API reference</h1>",
           f"<p>{desc(spec['info'].get('description', ''))} Version {html.escape(spec['info']['version'])}. "
           f'Generated from <a href="{REPO_URL}docs/openapi.json">docs/openapi.json</a>; the rules for changing the '
           'API are in <a href="api.html">The API: rules and conventions</a>.</p>']
    by_tag = {}
    for path, item in sorted(spec["paths"].items()):
        for method, op in item.items():
            if method not in ("get", "post", "put", "patch", "delete", "head"):
                continue
            by_tag.setdefault((op.get("tags") or ["other"])[0], []).append((path, method, op))
    out.append('<h2 id="groups">Groups</h2><ul>' + "".join(
        f'<li><a href="#tag-{slug(t)}">{html.escape(t)}</a> ({len(v)})</li>' for t, v in sorted(by_tag.items())) + "</ul>")
    for tag, ops in sorted(by_tag.items()):
        out.append(f'<h2 id="tag-{slug(tag)}">{html.escape(tag)}</h2>')
        for path, method, op in ops:
            oid = op.get("operationId", method + path)
            out.append(f'<div class="op" id="op-{slug(oid)}"><h3><span class="m">{method.upper()}</span> '
                       f"<code>{html.escape(path)}</code></h3>")
            out.append(f"<p>{desc(op.get('description') or op.get('summary'))}</p>")
            if op.get("parameters"):
                out.append("<h4>Parameters</h4><table><thead><tr><th>Name</th><th>In</th><th>Type</th><th>Required</th>"
                           "<th>Description</th></tr></thead><tbody>")
                for p in op["parameters"]:
                    out.append(f"<tr><td><code>{html.escape(p['name'])}</code></td><td>{p['in']}</td>"
                               f"<td>{type_of(p.get('schema', {}))}</td><td>{'yes' if p.get('required') else 'no'}</td>"
                               f"<td>{desc(p.get('description'))}</td></tr>")
                out.append("</tbody></table>")
            rb = op.get("requestBody")
            if rb:
                for ct, c in rb.get("content", {}).items():
                    out.append(f"<h4>Request body</h4><p><code>{html.escape(ct)}</code>: "
                               f"{type_of(c.get('schema', {}))}{' (required)' if rb.get('required') else ''}</p>")
            out.append("<h4>Responses</h4><ul>")
            for code, r in sorted(op.get("responses", {}).items()):
                body = ""
                for ct, c in r.get("content", {}).items():
                    body = f" &mdash; <code>{html.escape(ct)}</code>: {type_of(c.get('schema', {}))}"
                out.append(f"<li><strong>{html.escape(code)}</strong> {desc(r.get('description'))}{body}</li>")
            out.append("</ul></div>")
    out.append('<h2 id="schemas">Schemas</h2>')
    for name, s in sorted(spec.get("components", {}).get("schemas", {}).items()):
        out.append(f'<h3 id="schema-{slug(name)}">{html.escape(name)}</h3>')
        if s.get("description"):
            out.append(f"<p>{desc(s['description'])}</p>")
        props = s.get("properties")
        if props:
            req = set(s.get("required", []))
            out.append("<table><thead><tr><th>Field</th><th>Type</th><th>Required</th><th>Description</th></tr></thead><tbody>")
            for k, v in props.items():
                out.append(f"<tr><td><code>{html.escape(k)}</code></td><td>{type_of(v)}</td>"
                           f"<td>{'yes' if k in req else 'no'}</td>"
                           f"<td>{desc(v.get('description') if isinstance(v, dict) else '')}</td></tr>")
            out.append("</tbody></table>")
        else:
            out.append(f"<p>{type_of(s)}</p>")
    heads = [(2, "groups", "Groups")] + [(2, f"tag-{slug(t)}", t) for t in sorted(by_tag)] + [(2, "schemas", "Schemas")]
    return "\n".join(out), "API reference", heads




# ---- page furniture ----

MARK = ('<svg class="mark" viewBox="0 0 64 64" aria-hidden="true" fill="none" stroke-width="3.6" stroke-linecap="round" '
        'stroke-linejoin="round"><circle cx="32" cy="13" r="4.5" stroke="#e8743a"/><path d="M32 17.5V50M22 26h20" stroke="currentColor"/>'
        '<path d="M12 38c2 11 11 16 20 16s18-5 20-16M12 38l-4 6M12 38l7 2M52 38l4 6M52 38l-7 2" stroke="#e8743a"/>'
        '<circle cx="22" cy="26" r="3" fill="#35c2dc" stroke="none"/><circle cx="42" cy="26" r="3" fill="#35c2dc" stroke="none"/></svg>')
ICON_SEARCH = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>'
ICON_MOON = '<svg class="theme-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 13.5A8.5 8.5 0 1 1 10.5 3a7 7 0 0 0 10.5 10.5z"/></svg>'
ICON_SUN = ('<svg class="theme-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/>'
            '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>')
ICON_MENU = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>'

ORDER = [n for _, items in NAV for _, n, _ in items]


def head(title, desc, current_is_home=False):
    full = "Bosun: a free, fast web security proxy and scanner" if current_is_home else f"{title} - Bosun docs"
    d = html.escape(desc, quote=True)
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="site-root" content="">'
            f'<title>{html.escape(full)}</title><meta name="description" content="{d}">'
            f'<meta property="og:title" content="{html.escape(full, quote=True)}"><meta property="og:description" content="{d}">'
            f'<meta property="og:type" content="website"><meta property="og:image" content="{SITE_URL}brand.jpg">'
            '<meta name="twitter:card" content="summary_large_image">'
            '<link rel="icon" type="image/svg+xml" href="favicon.svg"><link rel="stylesheet" href="style.css">'
            '<script src="theme.js"></script></head>')


def header(current):
    def a(label, href, key=None):
        cur = ' aria-current="page"' if key and key == current else ""
        ext = ' rel="noopener"' if href.startswith("http") else ""
        return f'<a href="{href}"{cur}{ext}>{label}</a>'
    return ('<a class="skip" href="#content">Skip to the content</a>'
            '<header class="top"><label class="menu-btn btn-ico" for="nav-toggle" aria-label="Menu">' + ICON_MENU + '</label>'
            f'<a class="brand" href="index.html">{MARK}Bosun <small>docs</small></a><span class="grow"></span>'
            '<nav class="links" aria-label="Site">'
            + a("Docs", "overview.html", "docs") + a("Releases", REPO + "releases") + a("Roadmap", REPO_URL + "roadmap.md")
            + a("GitHub", REPO) + '</nav>'
            f'<button type="button" class="search-open" data-search-open aria-label="Search the docs">{ICON_SEARCH}<span>Search</span><kbd>/</kbd></button>'
            f'<button type="button" class="btn-ico" id="theme-toggle" aria-label="Switch between light and dark">{ICON_MOON}{ICON_SUN}</button></header>')


SEARCH_DIALOG = ('<dialog id="search" aria-label="Search the docs"><input type="search" placeholder="Search the docs" '
                 'aria-label="Search the docs" autocomplete="off"><ul></ul>'
                 '<p class="hint">Up and down to choose, Enter to open, Esc to close.</p></dialog>')


def footer():
    return ('<footer class="foot">Bosun is licensed Apache-2.0. Use it only on systems you are allowed to test. '
            f'<a href="{REPO}">Source on GitHub</a> &middot; built from the <code>docs/</code> directory of the repository.</footer>'
            '<script src="site.js" defer></script>')


def doc_page(title, body, current, heads, section, src):
    side = []
    for sec, items in NAV:
        side.append(f"<h2>{html.escape(sec)}</h2>")
        for _, n, _ in items:
            cur = ' aria-current="page"' if n == current else ""
            side.append(f'<a href="{n}.html"{cur}>{html.escape(TITLES[n])}</a>')
    toc = ""
    if len(heads) >= 3:
        toc = ('<aside class="toc" aria-label="On this page"><h2>On this page</h2>'
               + "".join(f'<a class="l{lv}" href="#{i}">{html.escape(t)}</a>' for lv, i, t in heads) + "</aside>")
    pos = ORDER.index(current)
    pager = '<nav class="pager" aria-label="Previous and next page">'
    pager += (f'<a class="prev" href="{ORDER[pos - 1]}.html"><small>Previous</small>{html.escape(TITLES[ORDER[pos - 1]])}</a>'
              if pos > 0 else "<span></span>")
    if pos + 1 < len(ORDER):
        pager += f'<a class="next" href="{ORDER[pos + 1]}.html"><small>Next</small>{html.escape(TITLES[ORDER[pos + 1]])}</a>'
    pager += "</nav>"
    edit = (f'<p class="edit"><a href="{REPO}edit/main/docs/{src}">Edit this page on GitHub</a>. Found something wrong or '
            f'unclear? <a href="{REPO}issues/new">Open an issue</a>.</p>' if src else
            f'<p class="edit">Generated from <a href="{REPO_URL}docs/openapi.json">docs/openapi.json</a>.</p>')
    m = re.search(r"<p>(.*?)</p>", body, re.S)
    desc = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", m.group(1)))).strip() if m else "Bosun documentation"
    desc = desc if len(desc) <= 170 else desc[:167].rsplit(" ", 1)[0] + "..."
    return (head(title, desc) + '<body><input type="checkbox" id="nav-toggle" aria-hidden="true" tabindex="-1">' + header("docs")
            + '<div class="shell"><nav class="side" aria-label="Documentation">' + "".join(side) + "</nav>"
            f'<main id="content"><article><div class="crumb">{html.escape(section)}</div>{body}{edit}{pager}</article></main>{toc}</div>'
            + footer() + SEARCH_DIALOG + "</body></html>")


# ---- the landing page ----

def diagram():
    def box(x, y, w, h, title, sub, hl=False):
        cls = "hl" if hl else "box"
        return (f'<rect class="{cls}" x="{x}" y="{y}" width="{w}" height="{h}" rx="12"/>'
                f'<text x="{x + w / 2}" y="{y + 31}" text-anchor="middle">{title}</text>'
                f'<text class="s" x="{x + w / 2}" y="{y + 52}" text-anchor="middle">{sub}</text>')

    def arrow(x1, y1, x2, y2):
        return f'<path class="ln" d="M{x1} {y1}L{x2} {y2}" marker-end="url(#ah)"/>'
    return ('<svg viewBox="0 0 960 272" role="img" aria-label="How Bosun fits together: a browser sends traffic through the '
            'Bosun proxy to the target; the proxy records into the project; the web UI, desktop app and CLI use the API">'
            '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
            '<path class="arr" d="M0 0L10 5L0 10z"/></marker></defs>'
            + box(20, 30, 190, 74, "Browser or device", "uses the proxy")
            + box(310, 30, 220, 74, "Bosun proxy", "127.0.0.1:8080", True)
            + box(640, 30, 220, 74, "The target", "only what is in scope")
            + arrow(210, 67, 308, 67) + arrow(530, 67, 638, 67)
            + box(310, 180, 220, 74, "Project and tools", "history, scope, Repeater, scanner")
            + arrow(420, 104, 420, 178)
            + box(600, 180, 170, 74, "API and web UI", "127.0.0.1:8090", True)
            + arrow(530, 217, 598, 217)
            + box(810, 180, 130, 74, "You", "web, desktop, CLI")
            + arrow(810, 217, 772, 217) + "</svg>")


FEATURES = [
    ("Intercepting proxy", "HTTP/1.1, HTTP/2, WebSockets and HTTPS through a per-install CA. Hold a request, edit it as raw text, forward or drop it.", "proxy-and-ca"),
    ("History you can search", "Every message kept, with full-text search and a typed query language. Stays fast with millions of rows.", "query-language"),
    ("Repeater and Decoder", "Send requests byte for byte, diff the responses, and chain encoders, decoders and hashes.", "tools#probe-by-hand"),
    ("Intruder and discovery", "Attack marked positions with payload lists, and find hidden paths with wordlists.", "tools#automate"),
    ("Scanner and your own checks", "Passive checks on every message, active checks you opt into, and custom checks written in YAML.", "writing-checks"),
    ("Out-of-band testing", "Catch blind callbacks with Bosun's self-hostable Lookout server or an interactsh server.", "tools#automate"),
    ("A browser that just works", "Launch a browser with its own profile, already using the proxy and trusting the CA. Nothing to install on your system.", "first-session"),
    ("Bring your history", "Import HAR, Burp XML, OpenAPI, GraphQL and Postman, and keep working.", "migration"),
]
PATHS = [
    ("New to this", "I want to try it", "A ten-minute walkthrough from install to your first replayed request.", "first-session"),
    ("Burp or ZAP user", "I know the other tools", "What you know, mapped to where it lives in Bosun, and what behaves differently.", "migration"),
    ("Labs and teams", "I want to run it on a server", "Docker, Podman, TLS for the UI, and running behind a reverse proxy.", "containers"),
    ("Pipelines", "I want it in CI", "Crawl and scan from a pipeline, fail the build on a severity, write SARIF.", "ci-scan"),
    ("Extending", "I want my own checks", "Write checks in YAML, or write a plugin in Rust and run it as a check, a payload source or a panel.", "writing-checks"),
    ("Integrating", "I want to script it", "Every front end uses the same authenticated API, and it is all documented.", "api-reference"),
]
SAFE = [
    ("Loopback first", "Everything listens on 127.0.0.1 until you change it, and the proxy never acts as an open proxy."),
    ("Scope gate", "Every request an active tool sends is checked against your scope, with a global stop switch."),
    ("Accounts always", "The UI needs a login even on localhost, and resists CSRF, DNS rebinding and hostile pages."),
    ("Target content stays out", "What a target sends is never rendered in the UI's own origin."),
    ("Secrets sealed", "The CA key and stored secrets are encrypted at rest. Changes to scope, rules and accounts are audited."),
    ("No unsafe code", "The workspace forbids unsafe Rust, and fuzzing and property tests run in CI."),
]


def landing():
    def page_link(target):
        return target.split("#")[0] + ".html" + ("#" + target.split("#")[1] if "#" in target else "")
    feats = "".join(f'<a class="card" href="{page_link(t)}"><h3>{html.escape(h)}</h3><p>{html.escape(p)}</p></a>'
                    for h, p, t in FEATURES)
    paths = "".join(f'<a class="card" href="{page_link(t)}"><span class="tag">{html.escape(tag)}</span><h3>{html.escape(h)}</h3>'
                    f'<p>{html.escape(p)}</p><span class="go">Go &rarr;</span></a>' for tag, h, p, t in PATHS)
    safe = "".join(f"<li><strong>{html.escape(h)}</strong>{html.escape(p)}</li>" for h, p in SAFE)
    ways = (
        '<a class="card" href="install.html#a-release-binary"><span class="tag">Release binary</span><h3>Download and run</h3>'
        '<p>An archive per platform on GitHub, with checksums and signatures. No system libraries needed.</p>'
        '<pre><code>./bosun serve</code></pre></a>'
        '<a class="card" href="install.html#docker"><span class="tag">Container</span><h3>Docker or Podman</h3>'
        '<p>A signed image for amd64 and arm64, read-only, with every capability dropped.</p>'
        '<pre><code>docker compose -f compose.example.yaml up -d</code></pre></a>'
        '<a class="card" href="install.html#from-source"><span class="tag">From source</span><h3>Build it yourself</h3>'
        '<p>The toolchain is pinned, so the build matches what CI builds.</p>'
        '<pre><code>cargo build --release -p bosun</code></pre></a>')
    term = ('<div class="term" aria-label="Starting Bosun"><div class="bar"><i></i><i></i><i></i></div><pre><code>'
            '<span class="p">$</span> bosun serve\n<span class="c"># prints a one-time setup link: open it and create\n# the admin account</span>\n\n'
            '<span class="p">$</span> bosun doctor\n<span class="c"># permissions, keys, CA trust, what is exposed</span>\n\n'
            '<span class="p">$</span> bosun scan <span class="o">https://staging.example.test</span> \\\n    --fail-on high\n'
            '<span class="c"># the same engine, from CI</span></code></pre></div>')
    body = header("") + (
        '<main id="content">'
        '<section class="hero"><div class="inner"><div>' + MARK
        + '<h1>Find the weak spots <span>before the weather does.</span></h1>'
        '<p class="lede">Bosun is a free, fast, low-memory intercepting proxy and web security scanner, written in Rust. '
        'One engine, driven from a web UI, a desktop app or the command line.</p>'
        '<div class="cta"><a class="btn primary" href="install.html">Install Bosun</a>'
        '<a class="btn" href="first-session.html">Your first session</a><a class="btn" href="overview.html">What is Bosun?</a></div>'
        f'<ul class="badges"><li>{RELEASE[0]} released {RELEASE[1]}</li><li>Apache-2.0</li><li>Linux, macOS, Windows</li>'
        '<li>Rust, no unsafe code</li></ul></div>' + term + '</div></section>'
        '<section class="band"><h2>What you can do with it</h2><p class="sub">The ground that Burp Suite Professional and OWASP ZAP '
        'cover for one tester, in a single tool that you can run on a laptop, a server or in a pipeline.</p>'
        f'<div class="grid">{feats}</div></section>'
        '<section class="band"><h2>Where do you want to start?</h2><p class="sub">The documentation is arranged by what you are '
        'trying to do. Pick the one that sounds like you.</p>'
        f'<div class="grid paths">{paths}</div></section>'
        '<section class="band"><h2>How it fits together</h2><p class="sub">The engine does the work. The proxy sits between '
        'your browser and the target; the web UI, the desktop app and the CLI are all clients of the same authenticated API, '
        'so none of them can do what another cannot.</p>'
        f'<div class="diagram">{diagram()}</div></section>'
        '<section class="band"><h2>Safe by default</h2><p class="sub">A security tool is a target too. The defaults assume '
        'hostile content and a shared machine, and the threat model says what is and is not covered.</p>'
        f'<ul class="safe">{safe}</ul><p><a href="threat-model.html">Read the threat model &rarr;</a></p></section>'
        '<section class="band"><h2>Three ways in</h2><p class="sub">All three run the same engine. The first run prints a '
        'one-time setup code that you use to create the admin account.</p>'
        f'<div class="grid">{ways}</div>'
        f'<p class="sub">Bosun is young. {RELEASE[0]} ships the engine, the web UI, the CLI, the container images and the desktop installers (unsigned for now: '
        f'expect a SmartScreen or Gatekeeper prompt). The <a href="{REPO_URL}roadmap.md">roadmap</a> lists what is '
        'next.</p></section>'
        '<section class="final"><div class="box"><h2>Ready when you are</h2>'
        '<p>Use it on systems you own or have written permission to test.</p><div class="cta">'
        '<a class="btn primary" href="install.html">Install Bosun</a>'
        f'<a class="btn" href="{REPO}">Star it on GitHub</a><a class="btn" href="migration.html">Coming from Burp or ZAP</a></div></div></section>'
        '</main>')
    desc = ("A free, fast, low-memory intercepting proxy and web security scanner written in Rust, for homelabbers, hobbyists "
            "and individual security testers.")
    return head("Bosun", desc, True) + '<body class="home">' + body + footer() + SEARCH_DIALOG + "</body></html>"


# ---- search index ----

def sections(name, title, body, cap):
    """One entry per heading: the page, the heading, its anchor and the text under it."""
    parts = re.split(r'(<h[1-4] id="[^"]+">.*?</h[1-4]>)', body, flags=re.S)
    out, cur = [], {"p": title, "h": title, "u": name + ".html", "a": "", "t": ""}
    for part in parts:
        m = re.match(r'<h([1-4]) id="([^"]+)">(.*?)</h[1-4]>', part, re.S)
        if m:
            out.append(cur)
            text = html.unescape(re.sub(r"<[^>]+>", "", re.sub(r'<a class="anchor".*?</a>', "", m.group(3))))
            cur = {"p": title, "h": text, "u": name + ".html", "a": "" if m.group(1) == "1" else m.group(2), "t": ""}
        else:
            t = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", part))).strip()
            cur["t"] = (cur["t"] + " " + t).strip()[:cap]
    out.append(cur)
    return [e for e in out if e["h"]]


def check_landing_links(page, names):
    for href in re.findall(r'href="([^"#:]+)\.html(?:#[^"]*)?"', page):
        if href not in names:
            fail(f"the landing page links to a page that does not exist: {href}.html")


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs-site"
    for sec, items in NAV:
        for src, out_name, _ in items:
            if src:
                if not (DOCS / src).is_file():
                    fail(f"missing source page docs/{src}")
                PAGES[src] = out_name
    PAGES["api-reference.md"] = "api-reference"  # generated, has no source file
    rendered, index = {}, []
    spec = json.loads((DOCS / "openapi.json").read_text())
    for sec, items in NAV:
        for src, out_name, override in items:
            body, title, heads = render_md((DOCS / src).read_text(), src) if src else build_api_reference(spec)
            TITLES[out_name] = override or title or out_name
            rendered[out_name] = (TITLES[out_name], body, heads, sec, src)
    out_dir.mkdir(parents=True, exist_ok=True)
    for f in ("style.css", "site.js", "theme.js", "favicon.svg"):
        shutil.copyfile(ASSETS / f, out_dir / f)
    shutil.copyfile(ROOT / "assets" / "bosun_branding.jpg", out_dir / "brand.jpg")
    for out_name, (title, body, heads, sec, src) in rendered.items():
        (out_dir / f"{out_name}.html").write_text(doc_page(title, body, out_name, heads, sec, src))
        cap = 150 if out_name == "api-reference" else 400 if out_name == "releases" else 1500
        index += sections(out_name, title, body, cap)
    home = landing()
    check_landing_links(home, set(rendered) | {"index"})
    (out_dir / "index.html").write_text(home)
    index.insert(0, {"p": "Bosun", "h": "Bosun", "u": "index.html", "a": "",
                     "t": "A free, fast, low-memory intercepting proxy and web security scanner written in Rust."})
    (out_dir / "search-index.json").write_text(json.dumps(index, separators=(",", ":")))
    (out_dir / ".nojekyll").write_text("")
    print(f"build-docs: wrote {len(rendered) + 1} pages and a search index of {len(index)} entries to {out_dir}")


if __name__ == "__main__":
    main()
