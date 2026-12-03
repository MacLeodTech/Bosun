//! The YAML examples in `docs/site/writing-checks.md` are real: each ```yaml block loads, and the ones the page
//! describes as matching (or not matching) a sample response do.

#![allow(clippy::unwrap_used)]

use bosun_checks::lang::{Compiled, Message, parse};

fn page() -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/site/writing-checks.md");
    std::fs::read_to_string(p).unwrap()
}

/// Every fenced ```yaml block that starts with `version:`, in order.
fn examples() -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in page().lines() {
        match (&mut cur, line.trim_end()) {
            (None, "```yaml") => cur = Some(String::new()),
            (Some(_), "```") => {
                let b = cur.take().unwrap();
                if b.starts_with("version:") {
                    out.push(b);
                }
            }
            (Some(b), l) => {
                b.push_str(l);
                b.push('\n');
            }
            _ => {}
        }
    }
    out
}

fn example(id: &str) -> Compiled {
    let c = examples()
        .into_iter()
        .map(|y| parse(&y).unwrap_or_else(|e| panic!("{e}\n{y}")))
        .find(|c| c.check.id == id)
        .unwrap_or_else(|| panic!("no example with id {id}"));
    assert!(c.is_passive());
    c
}

fn hit(c: &Compiled, response: &str, status: u16) -> Option<bosun_checks::lang::Hit> {
    c.eval_passive(&Message {
        request: b"GET / HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        response: response.as_bytes(),
        status,
        interaction: None,
    })
}

#[test]
fn every_example_on_the_page_loads() {
    let all = examples();
    assert!(all.len() >= 4, "the page lost its examples");
    for y in all {
        parse(&y).unwrap_or_else(|e| panic!("{e}\n{y}"));
    }
}

#[test]
fn the_debug_banner_example() {
    let c = example("debug-banner");
    assert!(hit(&c, "HTTP/1.1 200 OK\r\n\r\n<p>DEBUG MODE ON</p>", 200).is_some());
    assert!(hit(&c, "HTTP/1.1 200 OK\r\n\r\n<p>debug mode on</p>", 200).is_none());
}

#[test]
fn the_missing_csp_example() {
    let c = example("html-without-csp");
    let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>hi</h1>";
    assert!(hit(&c, html, 200).is_some());
    let with = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'\r\n\r\n<h1>hi</h1>";
    assert!(hit(&c, with, 200).is_none());
    assert!(hit(&c, html, 404).is_none(), "only a 200");
    let json = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
    assert!(hit(&c, json, 200).is_none());
}

#[test]
fn the_apache_version_example_extracts_the_version() {
    let c = example("apache-version");
    let h = hit(&c, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n", 200).unwrap();
    assert_eq!(h.extracted, vec![("version".to_string(), "2.4.49".to_string())]);
    assert!(hit(&c, "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n", 200).is_none());
}

#[test]
fn the_look_around_example() {
    let c = example("external-script-without-integrity");
    let bad = "HTTP/1.1 200 OK\r\n\r\n<script src=\"https://cdn.test/a.js\"></script>";
    let good =
        "HTTP/1.1 200 OK\r\n\r\n<script src=\"https://cdn.test/a.js\" integrity=\"sha384-x\"></script>";
    let own = "HTTP/1.1 200 OK\r\n\r\n<script src=\"/a.js\"></script>";
    assert!(hit(&c, bad, 200).is_some());
    assert!(hit(&c, good, 200).is_none());
    assert!(hit(&c, own, 200).is_none());
}

#[test]
fn the_size_example() {
    let c = example("large-error-page");
    let big = format!("HTTP/1.1 500 X\r\n\r\n{}", "x".repeat(6000));
    assert!(hit(&c, &big, 500).is_some());
    assert!(hit(&c, &big, 200).is_none());
    assert!(hit(&c, "HTTP/1.1 500 X\r\n\r\nshort", 500).is_none());
}

#[test]
fn the_errors_the_page_quotes_are_what_the_loader_says() {
    let page = page();
    let bad_id = "version: 1\nid: Debug_Banner\ninfo: {name: T, severity: low}\npassive: {matchers: [{type: status, status: [200]}]}\n";
    let e = parse(bad_id).unwrap_err().0;
    assert!(page.contains(&e), "the page should quote: {e}");
    let both = "version: 1\nid: t\ninfo: {name: T, severity: low}\npassive: {matchers: [{type: status, status: [200]}]}\nrequests: [{path: ['/'], matchers: [{type: status, status: [200]}]}]\n";
    let e = parse(both).unwrap_err().0;
    assert!(page.contains(&e), "the page should quote: {e}");
    let typo = "version: 1\nid: t\ninfo: {name: T, severity: low}\npassive: {matcher: []}\n";
    let e = parse(typo).unwrap_err().0;
    assert!(e.contains("unknown field"), "{e}");
    assert!(page.contains("unknown field"));
    let v2 = "version: 2\nid: t\ninfo: {name: T, severity: low}\npassive: {matchers: [{type: status, status: [200]}]}\n";
    assert!(page.contains(&parse(v2).unwrap_err().0));
}
