//! The body readers behind the scanner's insertion points (WP-54): XML values, multipart parts, GraphQL variables
//! and values with a Base64 or JSON layer, plus the XXE probe documents and the JWT finder (WP-55). Whatever the
//! bytes, reading them, listing the points and writing the request again with a value in each must not panic, and the work must stay bounded.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (first, body) = text.split_once('\n').unwrap_or((&text, ""));
    // The first line stands in for a query value, a cookie value and a multipart boundary.
    let boundary: String = first.chars().filter(|c| c.is_ascii_alphanumeric()).take(20).collect();
    let _ = bosun_active::fuzz_probes(&text);
    let multipart = format!("multipart/form-data; boundary={boundary}");
    let query = first.replace(['&', '#', ' ', '\r', '\n', '\0'], "");
    for content_type in [
        "application/xml",
        "text/xml; charset=utf-8",
        multipart.as_str(),
        "application/json",
    ] {
        let t = bosun_active::Target {
            method: Some("POST".into()),
            url: format!("http://example.test/a/b?q={query}"),
            headers: vec![("Cookie".into(), format!("c={}", first.replace([';', '\r', '\n'], "")))],
            body: Some(body.to_string()),
            content_type: Some(content_type.to_string()),
            fields: Default::default(),
        };
        let Ok(req) = bosun_active::Req::from_target(&t, &[]) else { continue };
        for p in req.points(bosun_active::Strength::High) {
            let _ = req.label(&p);
            let v = req.value(&p);
            let _ = req.bytes(Some((&p, &format!("{v}'\"<>&;\r\n"))));
        }
        let _ = req.bytes(None);
        let _ = req.body_text();
    }
});
