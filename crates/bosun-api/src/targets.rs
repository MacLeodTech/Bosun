//! Turning what Bosun has seen (a crawl, a request in the history) into the requests a scan tests.

use std::collections::{BTreeMap, HashSet};

use bosun_crawl::{Page, Report};

use crate::scan::ScanTarget;
use crate::shapes::body_names;

/// A request as a scan target. `Content-Type` moves to its own field with its parameters (a multipart body cannot be
/// read without its boundary); `Content-Length` is dropped, as the engine writes its own.
pub fn from_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<String>,
    fields: &[(String, String)],
) -> ScanTarget {
    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let headers = headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length"))
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    ScanTarget {
        url: url.to_string(),
        method: Some(method.to_string()),
        headers,
        body,
        content_type,
        fields: fields.iter().cloned().collect::<BTreeMap<_, _>>(),
    }
}

/// A script, style sheet, image, font or source map: the browser loads it, but there is nothing in it to attack
/// (scripts are read for the addresses they name, which the crawler does).
fn is_static_file(path: &str) -> bool {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|f| f.rsplit_once('.'))
        .map_or("", |(_, e)| e);
    [
        "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "woff", "woff2", "ttf",
        "eot",
    ]
    .iter()
    .any(|x| ext.eq_ignore_ascii_case(x))
}

fn is_page(p: &Page) -> bool {
    let ok = p.status.is_some_and(|s| (200..400).contains(&s));
    let ct = p.content_type.as_deref().unwrap_or("").to_ascii_lowercase();
    ok && p.method == "GET"
        && (ct.is_empty()
            || ["html", "json", "xml", "text/plain"]
                .iter()
                .any(|k| ct.contains(k)))
}

const BOUNDARY: &str = "----bosunform";

/// A form's fields as a `multipart/form-data` body. A file field gets a small text file. Field names come from the
/// target's page, so what could end the part header is taken out of them.
fn multipart(fields: &[bosun_crawl::Field]) -> String {
    let mut out = String::new();
    for f in fields.iter().filter(|f| !f.name.is_empty()) {
        let name = f.name.replace(['"', '\r', '\n'], "");
        out.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\""
        ));
        if f.kind == "file" {
            out.push_str("; filename=\"bosun.txt\"\r\nContent-Type: text/plain\r\n\r\nbosun\r\n");
        } else {
            out.push_str(&format!("\r\n\r\n{}\r\n", f.value));
        }
    }
    out.push_str(&format!("--{BOUNDARY}--\r\n"));
    out
}

#[derive(Default)]
struct Found {
    out: Vec<ScanTarget>,
    seen: HashSet<String>,
}

impl Found {
    /// Keeps the first target of each method, address, set of query names and set of body field names.
    fn add(&mut self, target: ScanTarget, mut fields: Vec<String>) {
        let Ok(u) = url::Url::parse(&target.url) else {
            return;
        };
        if is_static_file(u.path()) {
            return;
        }
        let mut query: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
        query.sort();
        fields.sort();
        fields.dedup();
        let key = format!(
            "{} {}://{}:{}{}?{} [{}]",
            target.method.as_deref().unwrap_or("GET"),
            u.scheme(),
            u.host_str().unwrap_or(""),
            u.port_or_known_default().unwrap_or(0),
            u.path(),
            query.join("&"),
            fields.join("&"),
        );
        if self.seen.insert(key) {
            self.out.push(target);
        }
    }
}

/// What to scan after a crawl: its pages, the requests its scripts made, and its forms filled with their default
/// values. Requests with a body, forms and script calls alike, only when `post_forms` allows sending them.
pub fn from_crawl(report: &Report, post_forms: bool) -> Vec<ScanTarget> {
    let mut found = Found::default();
    for p in report.pages.iter().filter(|p| is_page(p)) {
        found.add(from_request("GET", &p.url, &[], None, &[]), Vec::new());
    }
    for c in &report.calls {
        match c.method.as_str() {
            "GET" => found.add(from_request("GET", &c.url, &[], None, &[]), Vec::new()),
            m @ ("POST" | "PUT" | "PATCH") if post_forms => {
                let headers: Vec<(String, String)> = c
                    .content_type
                    .iter()
                    .map(|t| ("Content-Type".to_string(), t.clone()))
                    .collect();
                let t = from_request(m, &c.url, &headers, c.body.clone(), &[]);
                let names = body_names(&t);
                found.add(t, names);
            }
            _ => {}
        }
    }
    for f in &report.forms {
        let method = f.method.to_ascii_uppercase();
        let fields: Vec<&bosun_crawl::Field> = f.fields.iter().filter(|x| !x.name.is_empty()).collect();
        let pairs: Vec<(&str, &str)> = fields
            .iter()
            .map(|x| (x.name.as_str(), x.value.as_str()))
            .collect();
        let kinds: Vec<(String, String)> = fields.iter().map(|x| (x.name.clone(), x.kind.clone())).collect();
        let mut headers = Vec::new();
        // Cookies the form's page says it uses: sent with a placeholder value, which makes each an insertion point.
        if !f.cookies.is_empty() {
            let jar: Vec<String> = f.cookies.iter().map(|n| format!("{n}=test")).collect();
            headers.push(("Cookie".to_string(), jar.join("; ")));
        }
        if method == "GET" {
            let Ok(mut u) = url::Url::parse(&f.action) else {
                continue;
            };
            u.set_query(None);
            u.query_pairs_mut().extend_pairs(pairs.iter().copied());
            found.add(
                from_request("GET", u.as_str(), &headers, None, &kinds),
                Vec::new(),
            );
        } else if method == "POST" && post_forms {
            let (content_type, body) = if f.enctype.contains("multipart") {
                (
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                    multipart(&f.fields),
                )
            } else {
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs.iter().copied())
                    .finish();
                ("application/x-www-form-urlencoded".to_string(), body)
            };
            headers.insert(0, ("Content-Type".to_string(), content_type));
            let names = fields.iter().map(|x| x.name.clone()).collect();
            found.add(
                from_request("POST", &f.action, &headers, Some(body), &kinds),
                names,
            );
        }
    }
    found.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosun_crawl::{Call, Field, FormFound, Page, Report};
    use serde_json::json;

    fn parse<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> T {
        serde_json::from_value(v).unwrap()
    }
    fn page(url: &str, content_type: &str) -> Page {
        parse(
            json!({"url": url, "method": "GET", "depth": 0, "bytes": 0, "status": 200, "content_type": content_type}),
        )
    }
    fn call(method: &str, url: &str, content_type: Option<&str>, body: Option<&str>) -> Call {
        parse(
            json!({"page": "http://x/", "method": method, "url": url, "content_type": content_type, "body": body}),
        )
    }
    fn field(name: &str, value: &str, kind: &str) -> Field {
        parse(json!({"name": name, "value": value, "kind": kind, "submitted": true}))
    }
    fn form(method: &str, action: &str, enctype: &str, fields: Vec<Field>, cookies: &[&str]) -> FormFound {
        parse(
            json!({"page": action, "action": action, "method": method, "enctype": enctype,
                     "fields": fields, "cookies": cookies}),
        )
    }
    fn forms(forms: Vec<FormFound>) -> Report {
        Report {
            forms,
            ..Default::default()
        }
    }

    #[test]
    fn requests_a_page_script_made_become_targets() {
        let r = Report {
            calls: vec![
                call("GET", "http://x/rest/products/search?q=", None, None),
                call(
                    "POST",
                    "http://x/rest/user/login",
                    Some("application/json"),
                    Some(r#"{"email":"a"}"#),
                ),
                call("DELETE", "http://x/api/x/1", None, None),
            ],
            ..Default::default()
        };
        let get_only = from_crawl(&r, false);
        assert_eq!(get_only.len(), 1);
        assert_eq!(get_only[0].url, "http://x/rest/products/search?q=");
        let all = from_crawl(&r, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].method.as_deref(), Some("POST"));
        assert_eq!(all[1].content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn static_files_are_not_targets_but_pages_and_endpoints_are() {
        for p in [
            "/js/app.js",
            "/a/b.CSS",
            "/x/logo.png",
            "/m.js.map",
            "/f/font.woff2",
        ] {
            assert!(is_static_file(p), "{p}");
        }
        for p in [
            "/",
            "/page.html",
            "/rest/products/search",
            "/v1.2/users",
            "/a.b/c",
            "/lesson/x.lesson",
        ] {
            assert!(!is_static_file(p), "{p}");
        }
    }

    #[test]
    fn a_crawl_with_static_files_and_many_products_yields_few_targets() {
        let mut pages: Vec<Page> = (1..=50)
            .map(|n| page(&format!("http://x/product/{n}?ref=a"), "text/html"))
            .collect();
        pages.push(page("http://x/app.js", "text/plain"));
        pages.push(page("http://x/logo.png", "image/png"));
        let r = Report {
            pages,
            ..Default::default()
        };
        let (kept, s) = crate::shapes::group(from_crawl(&r, false), 3);
        assert_eq!((s.seen, s.kept), (50, 3));
        assert_eq!(kept.len(), 3);
    }

    #[test]
    fn a_forms_field_types_go_with_its_target() {
        let t = from_crawl(
            &forms(vec![form(
                "GET",
                "http://x/q",
                "",
                vec![field("q", "boat", "text"), field("go", "Go", "submit")],
                &[],
            )]),
            false,
        );
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].url, "http://x/q?q=boat&go=Go");
        assert_eq!(t[0].fields.get("q").map(String::as_str), Some("text"));
        assert_eq!(t[0].fields.get("go").map(String::as_str), Some("submit"));
    }

    #[test]
    fn a_form_that_names_a_cookie_is_scanned_with_it() {
        let t = from_crawl(
            &forms(vec![
                form("POST", "http://x/dl", "", vec![], &["a-1", "b"]),
                form("POST", "http://x/plain", "", vec![], &[]),
            ]),
            true,
        );
        assert_eq!(t.len(), 2);
        assert!(
            t[0].headers.contains(&"Cookie: a-1=test; b=test".to_string()),
            "{:?}",
            t[0].headers
        );
        assert!(!t[1].headers.iter().any(|h| h.starts_with("Cookie:")));
    }

    fn upload() -> Report {
        forms(vec![form(
            "POST",
            "http://x/up",
            "multipart/form-data",
            vec![field("title", "hi", "text"), field("photo", "", "file")],
            &[],
        )])
    }

    #[test]
    fn a_multipart_form_becomes_a_target_only_when_posting() {
        assert!(from_crawl(&upload(), false).is_empty());
        let t = from_crawl(&upload(), true);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].method.as_deref(), Some("POST"));
        assert!(
            t[0].content_type
                .as_deref()
                .unwrap()
                .starts_with("multipart/form-data; boundary=")
        );
        let req = bosun_active::Req::from_target(&t[0].to_target().ok().unwrap(), &[]).unwrap();
        let labels: Vec<String> = req
            .points(bosun_active::Strength::Medium)
            .iter()
            .map(|p| req.label(p))
            .collect();
        assert!(labels.contains(&"multipart:title".to_string()), "{labels:?}");
        assert!(!labels.iter().any(|l| l.contains("photo")), "{labels:?}");
    }

    #[test]
    fn a_hostile_field_name_cannot_add_a_header() {
        let r = forms(vec![form(
            "POST",
            "http://x/up",
            "multipart/form-data",
            vec![field("a\"\r\nX-Evil: 1", "v", "text")],
            &[],
        )]);
        let t = from_crawl(&r, true);
        let body = t[0].body.as_deref().unwrap();
        assert!(!body.lines().any(|l| l.starts_with("X-Evil")), "{body}");
    }

    #[test]
    fn a_script_call_keeps_its_xml_content_type() {
        let r = Report {
            calls: vec![call(
                "POST",
                "http://x/api",
                Some("application/xml"),
                Some("<a>1</a>"),
            )],
            ..Default::default()
        };
        assert_eq!(
            from_crawl(&r, true)[0].content_type.as_deref(),
            Some("application/xml")
        );
    }

    #[test]
    fn two_forms_on_one_address_with_different_fields_are_both_targets() {
        let r = forms(vec![
            form(
                "POST",
                "http://s.test/index.php",
                "",
                vec![field("q", "", "text")],
                &[],
            ),
            form(
                "POST",
                "http://s.test/index.php",
                "",
                vec![field("user", "", "text")],
                &[],
            ),
        ]);
        assert_eq!(from_crawl(&r, true).len(), 2);
    }
}
