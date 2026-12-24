#![allow(clippy::unwrap_used)]
//! WP-54: insertion points in XML and multipart bodies, in values with a Base64 or JSON layer, and in GraphQL
//! variables. Each has a planted testbed endpoint, a safe twin that escapes (no false positive), and the scope gate
//! applies to every request.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bosun_active::{Control, Options, Point, Req, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

fn engine(port: u16) -> Engine {
    let rule = RuleSpec {
        scheme: None,
        host: "127.0.0.1".into(),
        port: Some(port),
        path: None,
        allow_private: true,
    };
    let scope = Scope::compile(ScopeSpec {
        include: vec![rule],
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn get(url: String) -> Target {
    Target {
        method: None,
        url,
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    }
}

fn post(url: String, content_type: &str, body: &str) -> Target {
    Target {
        method: Some("POST".into()),
        body: Some(body.into()),
        content_type: Some(content_type.into()),
        ..get(url)
    }
}

const XML: &str = r#"<?xml version="1.0"?><order id="7"><name>sam</name><qty>2</qty></order>"#;
const GQL: &str = r#"{"query":"query Q($name: String) { hi(name: $name) }","operationName":"Q","variables":{"name":"sam"}}"#;
const JSON_DOC: &str = r#"{"user":{"name":"sam"},"n":1}"#;

fn multipart() -> (String, String) {
    (
        "multipart/form-data; boundary=XyZ".into(),
        "--XyZ\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nsam\r\n--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"pic\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nfile text\r\n--XyZ--\r\n"
            .into(),
    )
}

fn all(base: &str, twin: &str) -> Vec<Target> {
    let (mct, mbody) = multipart();
    vec![
        post(format!("{base}/xml/echo{twin}"), "application/xml", XML),
        post(format!("{base}/multipart/echo{twin}"), &mct, &mbody),
        get(format!(
            "{base}/nested/b64{twin}?token={}",
            enc(&STANDARD.encode("hello world"))
        )),
        get(format!("{base}/nested/json{twin}?filter={}", enc(JSON_DOC))),
        get(format!(
            "{base}/nested/b64json{twin}?data={}",
            enc(&URL_SAFE_NO_PAD.encode(JSON_DOC))
        )),
        post(format!("{base}/graphql-vars{twin}"), "application/json", GQL),
    ]
}

async fn run(
    targets: &[Target],
    port: u16,
    strength: Strength,
) -> (Vec<(String, String)>, bosun_active::Report) {
    let opts = Options {
        checks: vec!["active-xss-reflected".into()],
        strength,
        concurrency: 8,
        ..Options::default()
    };
    let r = scan(&engine(port), &opts, targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Vec<(String, String)> = r
        .findings
        .iter()
        .map(|f| {
            (
                f.url.rsplit_once(&port.to_string()).unwrap().1.to_string(),
                f.point.clone(),
            )
        })
        .collect();
    got.sort();
    (got, r)
}

fn pair(a: &str, b: &str) -> (String, String) {
    (a.into(), b.into())
}

#[tokio::test]
async fn every_new_insertion_point_finds_its_planted_issue_and_the_twins_stay_quiet() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let base = format!("http://127.0.0.1:{port}");
    let (got, r) = run(&all(&base, ""), port, Strength::Medium).await;
    assert_eq!(
        got,
        [
            pair("/graphql-vars", "graphql:/variables/name"),
            pair("/multipart/echo", "multipart:name"),
            pair("/nested/b64", "query:token>base64"),
            pair("/nested/b64json", "query:data>base64>json:/user/name"),
            pair("/nested/json", "query:filter>json:/user/name"),
            pair("/xml/echo", "xml:#1"),
            pair("/xml/echo", "xml:#2"),
        ]
    );
    assert!(r.refused.is_empty());
    // The twins escape the value: nothing is found, though every point is still probed.
    let (got, r) = run(&all(&base, "-safe"), port, Strength::Medium).await;
    assert!(got.is_empty(), "{got:?}");
    assert!(r.requests > 6);
}

#[tokio::test]
async fn the_gate_refuses_every_new_kind_of_target_outside_the_scope() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let outside = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", outside.addr.port());
    let t = all(&base, "");
    let r = scan(
        &engine(tb.addr.port()),
        &Options::default(),
        &t,
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(outside.hits().is_empty(), "{:?}", outside.hits());
    assert_eq!(r.refused.len(), t.len());
    assert!(r.findings.is_empty());
}

fn req(t: &Target) -> Req {
    Req::from_target(t, &[]).unwrap()
}

#[test]
fn points_skip_files_the_query_text_and_plain_values() {
    let (mct, mbody) = multipart();
    let m = req(&post("http://h/x".into(), &mct, &mbody));
    let labels: Vec<String> = m.points(Strength::Low).iter().map(|p| m.label(p)).collect();
    assert_eq!(labels, ["multipart:name", "multipart:note"]);
    // The file part and the headers stay as they were when a value changes.
    let p = &m.points(Strength::Low)[0];
    let out = String::from_utf8(m.bytes(Some((p, "a'b\r\nc")))).unwrap();
    assert!(out.contains("name=\"name\"\r\n\r\na'b\r\nc\r\n--XyZ"), "{out}");
    assert!(out.contains("filename=\"a.txt\"") && out.contains("file text"));
    assert!(out.contains("Content-Type: multipart/form-data; boundary=XyZ"));

    let g = req(&post("http://h/g".into(), "application/json", GQL));
    let pts = g.points(Strength::High);
    assert!(pts.iter().any(|p| *p == Point::GraphQl("/variables/name".into())));
    assert!(
        pts.iter().all(|p| !matches!(p, Point::Json(_))),
        "the query text and operation name are not values: {pts:?}"
    );
    // A JSON body that only has a `query` field is not GraphQL.
    let s = req(&post(
        "http://h/s".into(),
        "application/json",
        r#"{"query":"boat","limit":3}"#,
    ));
    assert_eq!(s.points(Strength::Low).len(), 2);

    // Plain words, short tokens and ordinary query values are not layers.
    let q = req(&get(
        "http://h/p?a=boat&b=administrator&c=12345678&d=%7B%7D".into()
    ));
    assert!(
        q.points(Strength::Low)
            .iter()
            .all(|p| matches!(p, Point::Query(_)))
    );
    assert_eq!(q.points(Strength::Low).len(), 4);
}

#[test]
fn xml_values_are_escaped_when_a_payload_goes_in_and_resolved_when_read() {
    let r = req(&post(
        "http://h/x".into(),
        "text/xml; charset=utf-8",
        r#"<a k="&quot;v&quot;"><b>x &amp; y</b><!-- no --><c><![CDATA[raw]]></c></a>"#,
    ));
    let pts = r.points(Strength::Low);
    assert_eq!(pts, [Point::Xml(0), Point::Xml(1)]);
    assert_eq!(r.value(&pts[0]), "\"v\"");
    assert_eq!(r.value(&pts[1]), "x & y");
    let out = String::from_utf8(r.bytes(Some((&pts[1], "<i>'\"&")))).unwrap();
    assert!(
        out.ends_with(r#"<b>&lt;i&gt;'"&amp;</b><!-- no --><c><![CDATA[raw]]></c></a>"#),
        "{out}"
    );
    let out = String::from_utf8(r.bytes(Some((&pts[0], "a\"b'<")))).unwrap();
    assert!(out.contains(r#"k="a&quot;b&apos;&lt;""#), "{out}");
    // A body that is not XML has no points and is sent as it came.
    let junk = req(&post("http://h/x".into(), "application/xml", "<a b=\"x"));
    assert!(junk.points(Strength::Low).is_empty());
    assert!(String::from_utf8(junk.bytes(None)).unwrap().ends_with("<a b=\"x"));
}

#[test]
fn a_nested_value_is_put_back_in_its_encoding() {
    let b = STANDARD.encode("id=5&x=y");
    let r = req(&get(format!("http://h/p?t={}", enc(&b))));
    let pts = r.points(Strength::Low);
    assert_eq!(pts.len(), 1);
    assert_eq!(r.value(&pts[0]), "id=5&x=y");
    let raw = String::from_utf8(r.bytes(Some((&pts[0], "q'")))).unwrap();
    let want = format!("t={}", enc(&STANDARD.encode("q'")));
    assert!(raw.starts_with(&format!("GET /p?{want} HTTP/1.1")), "{raw}");
    // Cookies and JSON string leaves can carry a layer too.
    let t = Target {
        headers: vec![("Cookie".into(), format!("s={}", URL_SAFE_NO_PAD.encode(JSON_DOC)))],
        ..post(
            "http://h/j".into(),
            "application/json",
            &serde_json::json!({"blob": JSON_DOC}).to_string(),
        )
    };
    let r = req(&t);
    let labels: Vec<String> = r.points(Strength::Medium).iter().map(|p| r.label(p)).collect();
    assert_eq!(
        labels,
        [
            "json:/blob>json:/n",
            "json:/blob>json:/user/name",
            "cookie:s>base64>json:/n",
            "cookie:s>base64>json:/user/name"
        ]
    );
}
