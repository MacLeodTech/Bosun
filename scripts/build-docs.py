#!/usr/bin/env python3
"""Builds the docs site into an output directory (default: docs-site/). Standard library only.

    python3 scripts/build-docs.py [OUT_DIR]

Pages are Markdown files in docs/ (the new ones live in docs/site/). NAV below is the table of contents. The API
reference is generated from docs/openapi.json. The build fails on a missing page, a link to a page that is not
there, or a link to a repository file that does not exist, so the site cannot drift quietly.
"""
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
REPO_URL = "https://github.com/MacLeodTech/Bosun/blob/main/"

# (section, [(source file relative to docs/ or None for the generated API page, output name, title override)])
NAV = [
    ("Get started", [
        ("site/index.md", "index", None),
        ("site/install.md", "install", None),
        ("site/proxy-and-ca.md", "proxy-and-ca", None),
        ("site/desktop-and-cli.md", "desktop-and-cli", None),
    ]),
    ("Run it", [
        ("containers.md", "containers", "Containers: Docker, Podman, Quadlet"),
        ("ui-tls.md", "ui-tls", None),
        ("site/reverse-proxy.md", "reverse-proxy", "Behind a reverse proxy"),
        ("releases-verify.md", "releases-verify", None),
        ("ci.md", "ci-scan", "Scanning from CI"),
    ]),
    ("Use it", [
        ("query-language.md", "query-language", None),
        ("login-flows.md", "login-flows", None),
        ("migration.md", "migration", "Migrating from Burp and ZAP"),
        ("site/writing-checks.md", "writing-checks", None),
    ]),
    ("Planned", [
        ("site/plugins.md", "plugins", "Plugins (planned design)"),
    ]),
    ("Reference", [
        ("api.md", "api", "The API: rules and conventions"),
        (None, "api-reference", "API reference (generated)"),
        ("architecture.md", "architecture", None),
        ("threat-model.md", "threat-model", None),
        ("benchmarks.md", "benchmarks", None),
        ("testing.md", "testing", None),
    ]),
]

CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1b1f24;--mut:#57606a;--line:#d0d7de;--acc:#0b5cad;--code:#f3f5f7}
@media(prefers-color-scheme:dark){:root{--bg:#14181d;--fg:#e4e8ec;--mut:#9aa5b1;--line:#2d343c;--acc:#6cb2f5;--code:#1d232a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,sans-serif;display:flex;min-height:100vh}
nav{width:17rem;flex:none;padding:1.5rem 1rem;border-right:1px solid var(--line);position:sticky;top:0;align-self:flex-start;max-height:100vh;overflow:auto}
nav .brand{font-weight:700;font-size:1.2rem;display:block;margin-bottom:1rem}
nav h2{font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:var(--mut);margin:1.2rem 0 .3rem;border:0}
nav a{display:block;padding:.15rem 0;text-decoration:none}nav a[aria-current=page]{font-weight:700}
main{max-width:56rem;padding:2rem 2.5rem;min-width:0;flex:1}
a{color:var(--acc)}h1,h2,h3,h4{line-height:1.25}h2{border-bottom:1px solid var(--line);padding-bottom:.2rem;margin-top:2rem}
code{background:var(--code);padding:.1em .3em;border-radius:3px;font-size:.9em}
pre{background:var(--code);padding:.8rem 1rem;overflow:auto;border-radius:6px}pre code{padding:0;background:none}
table{border-collapse:collapse;display:block;overflow:auto}th,td{border:1px solid var(--line);padding:.3rem .6rem;text-align:left;vertical-align:top}
blockquote{margin:1rem 0;padding:.1rem 1rem;border-left:4px solid var(--line);color:var(--mut)}
.op{border:1px solid var(--line);border-radius:6px;padding:.2rem 1rem 1rem;margin:1rem 0}
.op h4{margin:.8rem 0 .3rem}.m{display:inline-block;min-width:4.5rem;font-weight:700;font-family:monospace}
.foot{margin-top:3rem;color:var(--mut);font-size:.85rem}
@media(max-width:800px){body{display:block}nav{width:auto;position:static;max-height:none;border-right:0;border-bottom:1px solid var(--line)}main{padding:1rem}}
"""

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
    out, i, title = [], 0, None
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            i += 1
            buf = []
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + html.escape("\n".join(buf)) + "</code></pre>")
        elif not line.strip():
            i += 1
        elif m := re.match(r"^(#{1,4})\s+(.*)$", line):
            n, t = len(m.group(1)), m.group(2)
            if n == 1 and title is None:
                title = re.sub(r"[`*]", "", t)
            out.append(f'<h{n} id="{slug(t)}">{inline(t, src)}</h{n}>')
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
            out.append(t + "</tbody></table>")
        elif LIST_RE.match(line):
            h, i = render_list(lines, i, src)
            out.append(h)
        elif line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(lines[i][1:].strip())
                i += 1
            out.append("<blockquote><p>" + inline(" ".join(buf), src) + "</p></blockquote>")
        else:
            buf = []
            while i < len(lines) and lines[i].strip() and not lines[i].startswith(("```", "#", "|", ">")) \
                    and not LIST_RE.match(lines[i]):
                buf.append(lines[i].strip())
                i += 1
            if not buf:
                buf, i = [line.strip()], i + 1
            out.append("<p>" + inline(" ".join(buf), src) + "</p>")
    return "\n".join(out), title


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
    return "\n".join(out), "API reference"


def layout(title, body, current):
    nav = ['<a class="brand" href="index.html">Bosun docs</a>']
    for section, items in NAV:
        nav.append(f"<h2>{html.escape(section)}</h2>")
        for _, out_name, _ in items:
            cur = ' aria-current="page"' if out_name == current else ""
            nav.append(f'<a href="{out_name}.html"{cur}>{html.escape(TITLES[out_name])}</a>')
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{html.escape(title)} - Bosun docs</title>'
            f'<link rel="stylesheet" href="style.css"></head><body><nav aria-label="Documentation">{"".join(nav)}</nav>'
            f'<main>{body}<p class="foot">Licensed Apache-2.0. Built from the repository\'s docs/ directory.</p>'
            "</main></body></html>")


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs-site"
    for _, items in NAV:
        for src, out_name, _ in items:
            if src:
                if not (DOCS / src).is_file():
                    fail(f"missing source page docs/{src}")
                PAGES[src] = out_name
    PAGES["api-reference.md"] = "api-reference"  # generated, has no source file
    rendered = {}
    spec = json.loads((DOCS / "openapi.json").read_text())
    for _, items in NAV:
        for src, out_name, override in items:
            body, title = render_md((DOCS / src).read_text(), src) if src else build_api_reference(spec)
            TITLES[out_name] = override or title or out_name
            rendered[out_name] = (TITLES[out_name], body)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "style.css").write_text(CSS.strip() + "\n")
    for out_name, (title, body) in rendered.items():
        (out_dir / f"{out_name}.html").write_text(layout(title, body, out_name))
    print(f"build-docs: wrote {len(rendered)} pages to {out_dir}")


if __name__ == "__main__":
    main()
