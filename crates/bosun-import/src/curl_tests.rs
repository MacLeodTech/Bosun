// The command lines in these tests are taken from the test suite of Yaak's curl importer
// (plugins/importer-curl/tests/index.test.ts, https://github.com/mountain-loop/yaak). The expected results are
// Bosun's own. Yaak's license:
//
// MIT License
//
// Copyright (c) 2024 Yaak
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use crate::curl::{CurlError, Draft, NoteKind, Parsed, parse_curl};
use proptest::prelude::*;

fn parsed(cmd: &str) -> Parsed {
    parse_curl(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"))
}

fn one(cmd: &str) -> Draft {
    let mut p = parsed(cmd);
    assert!(p.rejected.is_empty(), "{cmd:?} was rejected: {:?}", p.rejected);
    assert_eq!(p.requests.len(), 1, "{cmd:?}");
    p.requests.remove(0)
}

fn headers(d: &Draft) -> Vec<(&str, &str)> {
    d.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

fn body(d: &Draft) -> String {
    String::from_utf8_lossy(&d.body).into_owned()
}

fn has_note(d: &Draft, kind: NoteKind, flag: &str) -> bool {
    d.notes.iter().any(|n| n.kind == kind && n.flag.starts_with(flag))
}

/// The flags of the refused notes of the one rejected command of `cmd`.
fn refused(cmd: &str) -> Vec<String> {
    let p = parsed(cmd);
    assert!(p.requests.is_empty(), "{cmd:?} gave a request: {:?}", p.requests);
    assert_eq!(p.rejected.len(), 1, "{cmd:?}");
    p.rejected[0]
        .notes
        .iter()
        .filter(|n| n.kind == NoteKind::Refused)
        .map(|n| n.flag.clone())
        .collect()
}

const FORM_URLENCODED: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

// ---- the ported corpus -------------------------------------------------------------------------------------

#[test]
fn basic_get() {
    let d = one("curl https://yaak.app");
    assert_eq!((d.method.as_str(), d.url.as_str()), ("GET", "https://yaak.app"));
    assert!(d.headers.is_empty() && d.body.is_empty() && d.notes.is_empty());
}

#[test]
fn a_url_without_a_scheme_is_http() {
    assert_eq!(one("curl example.com").url, "http://example.com");
    assert_eq!(one("curl localhost:8080/x").url, "http://localhost:8080/x");
}

#[test]
fn clustered_short_flags_are_not_a_url() {
    let d = one("curl -fsSL https://yaak.app");
    assert_eq!(d.url, "https://yaak.app");
    for f in ["-f", "-s", "-S", "-L"] {
        assert!(has_note(&d, NoteKind::Ignored, f), "{f}");
    }
}

#[test]
fn a_cluster_ending_in_a_value_flag() {
    let d = one("curl -sSXPOST https://yaak.app");
    assert_eq!((d.method.as_str(), d.url.as_str()), ("POST", "https://yaak.app"));
}

#[test]
fn explicit_url() {
    assert_eq!(one("curl --url https://yaak.app").url, "https://yaak.app");
}

#[test]
fn missing_url_is_rejected_with_a_reason() {
    let p = parsed("curl -X POST");
    assert!(p.requests.is_empty());
    assert_eq!(p.rejected.len(), 1);
    assert!(
        p.rejected[0]
            .notes
            .iter()
            .any(|n| n.kind == NoteKind::Refused && n.reason.contains("no URL"))
    );
}

#[test]
fn url_before_and_after_flags() {
    let d = one("curl -v https://yaak.app -X POST");
    assert_eq!((d.method.as_str(), d.url.as_str()), ("POST", "https://yaak.app"));
    assert!(has_note(&d, NoteKind::Ignored, "-v"));
}

#[test]
fn unknown_flags_are_listed_not_fatal() {
    let d = one("curl --random -Z -Y -S --foo https://yaak.app");
    assert_eq!(d.url, "https://yaak.app");
    assert!(has_note(&d, NoteKind::Ignored, "--random"));
    assert!(has_note(&d, NoteKind::Ignored, "--foo"));
}

#[test]
fn request_flag_forms() {
    assert_eq!(one("curl --request POST https://yaak.app").method, "POST");
    assert_eq!(one("curl -XPOST --request POST https://yaak.app").method, "POST");
    assert_eq!(
        one("curl -X PUT -X DELETE https://yaak.app").method,
        "DELETE",
        "the last one wins"
    );
    let d = one("curl -X 'BAD METHOD' https://yaak.app");
    assert_eq!(d.method, "GET");
    assert!(has_note(&d, NoteKind::Ignored, "-X"));
}

#[test]
fn several_requests_in_one_paste() {
    let p = parsed("curl \\\n  https://yaak.app\necho \"foo\"\ncurl example.com;curl foo.com");
    let urls: Vec<_> = p.requests.iter().map(|d| d.url.as_str()).collect();
    assert_eq!(urls, ["https://yaak.app", "http://example.com", "http://foo.com"]);
    let cmds: Vec<_> = p.requests.iter().map(|d| d.command).collect();
    assert_eq!(cmds, [1, 2, 3]);
}

#[test]
fn separators_and_pipes() {
    let p = parsed("curl a.test && curl b.test || curl c.test | jq . ; curl d.test & curl e.test");
    assert_eq!(p.requests.len(), 5);
    let p = parsed("curl a.test > out.json 2>&1\ncurl b.test 2> err.log");
    assert_eq!(p.requests.len(), 2);
    assert!(p.rejected.is_empty());
    assert!(
        p.requests.iter().all(|d| d.notes.is_empty()),
        "an output redirection is not an argument"
    );
}

#[test]
fn line_continuations_with_trailing_whitespace() {
    let d = one(
        "curl -X POST https://yaak.app \\ \n  -H 'Content-Type: application/json' \\\t\n  --data '{\"a\":1}' \\ \r\n  -H 'Accept: application/json'",
    );
    assert_eq!(d.method, "POST");
    assert_eq!(d.url, "https://yaak.app");
    assert_eq!(
        headers(&d),
        [
            ("Content-Type", "application/json"),
            ("Accept", "application/json")
        ]
    );
    assert_eq!(body(&d), "{\"a\":1}");
}

#[test]
fn windows_line_endings() {
    let d = one("curl \\\r\n  -X POST \\\r\n  https://yaak.app");
    assert_eq!((d.method.as_str(), d.url.as_str()), ("POST", "https://yaak.app"));
    let p = parsed("curl a.test\r\ncurl b.test\r\n");
    assert_eq!(p.requests.len(), 2);
}

#[test]
fn malformed_quotes_are_a_clean_error() {
    let e = parse_curl("curl -X POST -F \"a=aaa\" -F b=bbb\" https://yaak.app").unwrap_err();
    assert!(
        matches!(e, CurlError::Syntax(ref m) if m.contains("unterminated double quote")),
        "{e}"
    );
    assert!(matches!(parse_curl("curl 'oops"), Err(CurlError::Syntax(_))));
    assert!(matches!(parse_curl("curl $'oops"), Err(CurlError::Syntax(_))));
    let e = parse_curl("curl a.test\ncurl \"x").unwrap_err();
    assert!(e.to_string().contains("line 2"), "{e}");
}

#[test]
fn form_data_becomes_multipart() {
    let d = one("curl -X POST -F \"a=aaa\" -F b=bbb https://yaak.app");
    assert_eq!(d.method, "POST");
    let ct = &d.headers[0];
    assert_eq!(ct.0, "Content-Type");
    let boundary =
        ct.1.strip_prefix("multipart/form-data; boundary=")
            .expect("multipart");
    let want = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\naaa\r\n--{b}\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nbbb\r\n--{b}--\r\n",
        b = boundary
    );
    assert_eq!(body(&d), want);
}

#[test]
fn form_without_x_is_a_post_and_keeps_equals() {
    let d = one("curl -F \"t=eyJhIjoxfQ==\" -F \"q=a=b\" https://yaak.app");
    assert_eq!(d.method, "POST");
    let b = body(&d);
    assert!(b.contains("name=\"t\"\r\n\r\neyJhIjoxfQ==\r\n"), "{b}");
    assert!(b.contains("name=\"q\"\r\n\r\na=b\r\n"), "{b}");
}

#[test]
fn form_part_options() {
    let d = one(
        "curl -F 'f=hello;type=text/plain;filename=\"a b.txt\"' --form-string 's=@not-a-file' https://yaak.app",
    );
    let b = body(&d);
    assert!(
        b.contains("name=\"f\"; filename=\"a b.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n"),
        "{b}"
    );
    assert!(
        b.contains("name=\"s\"\r\n\r\n@not-a-file\r\n"),
        "--form-string never reads a file"
    );
    let d = one("curl -F 'x=\"a;b\"' https://yaak.app");
    assert!(
        body(&d).contains("\r\n\r\na;b\r\n"),
        "a quoted value may hold a semicolon"
    );
    let d = one("curl -F 'x=a;b' https://yaak.app");
    assert!(
        body(&d).contains("\r\n\r\na;b\r\n"),
        "an unknown option is part of the value"
    );
}

#[test]
fn form_names_cannot_split_a_part() {
    let d = one("curl -F $'a\"\\r\\nX: y=1' https://yaak.app");
    assert!(body(&d).contains("name=\"a%22%0D%0AX: y\""), "{}", body(&d));
}

#[test]
fn a_boundary_is_never_in_the_data() {
    let d = one("curl -F 'a=----BosunFormBoundary00000000' https://yaak.app");
    assert!(headers(&d)[0].1.ends_with("00000001"), "{:?}", headers(&d));
}

#[test]
fn an_explicit_content_type_is_replaced_for_multipart() {
    let d = one("curl -H 'content-type: multipart/form-data' -F a=1 https://yaak.app");
    assert_eq!(d.headers.len(), 1);
    assert!(d.headers[0].1.contains("boundary="));
    assert!(has_note(&d, NoteKind::Dropped, "-H Content-Type"));
}

#[test]
fn data_params_are_joined_with_ampersands() {
    let d = one("curl -d a -d b -d c=ccc https://yaak.app");
    assert_eq!(d.method, "POST");
    assert_eq!(body(&d), "a&b&c=ccc");
    assert_eq!(headers(&d), [FORM_URLENCODED]);
    assert_eq!(
        body(&one("curl -d 'a=aaa&b=bbb&c' https://yaak.app")),
        "a=aaa&b=bbb&c"
    );
}

#[test]
fn data_with_an_explicit_content_type() {
    let d = one("curl -H Content-Type:text/plain -d a -d b -d c=ccc https://yaak.app");
    assert_eq!(headers(&d), [("Content-Type", "text/plain")]);
    assert_eq!(body(&d), "a&b&c=ccc");
}

#[test]
fn data_urlencode_keeps_a_value_whole() {
    let d = one("curl --data-urlencode 'q=a&b=c' https://yaak.app");
    assert_eq!(body(&d), "q=a%26b%3Dc");
    assert_eq!(headers(&d), [FORM_URLENCODED]);
}

#[test]
fn data_urlencode_forms() {
    assert_eq!(
        body(&one("curl --data-urlencode 'a b' https://yaak.app")),
        "a%20b"
    );
    assert_eq!(
        body(&one("curl --data-urlencode '=a b' https://yaak.app")),
        "a%20b"
    );
    assert_eq!(
        body(&one("curl --data-urlencode 'n=caf\u{e9}~-._' https://yaak.app")),
        "n=caf%C3%A9~-._"
    );
    assert_eq!(
        body(&one("curl --data-urlencode 'n=@x' https://yaak.app")),
        "n=%40x",
        "the `=` form is literal"
    );
}

#[test]
fn data_is_sent_as_given_even_with_percent_signs() {
    assert_eq!(body(&one("curl -d 'a=100%' https://yaak.app")), "a=100%");
    assert_eq!(
        body(&one("curl -d 'a=50%25 and 100%' https://yaak.app")),
        "a=50%25 and 100%"
    );
}

#[test]
fn get_moves_data_into_the_query() {
    let d = one("curl -G https://api.stripe.com/v1/payment_links -d limit=3");
    assert_eq!(d.method, "GET");
    assert_eq!(d.url, "https://api.stripe.com/v1/payment_links?limit=3");
    assert!(d.body.is_empty() && d.headers.is_empty());
    let d = one("curl -G --data-urlencode 'q=a&b' 'https://yaak.app/s?x=1#top'");
    assert_eq!(d.url, "https://yaak.app/s?x=1&q=a%26b#top");
}

#[test]
fn multi_line_json() {
    let d = one("curl -H Content-Type:application/json -d $'{\n  \"foo\":\"bar\"\n}' https://yaak.app");
    assert_eq!(d.method, "POST");
    assert_eq!(headers(&d), [("Content-Type", "application/json")]);
    assert_eq!(body(&d), "{\n  \"foo\":\"bar\"\n}");
}

#[test]
fn multiple_headers() {
    let d = one("curl -H Foo:bar --header Name -H AAA:bbb -H :ccc https://yaak.app");
    assert_eq!(headers(&d), [("Foo", "bar"), ("AAA", "bbb")]);
    assert!(
        has_note(&d, NoteKind::Ignored, "--header"),
        "a header with no colon"
    );
    assert!(has_note(&d, NoteKind::Dropped, "-H"), "an empty name");
}

#[test]
fn header_edge_forms() {
    let d = one("curl -H 'X-Empty;' -H 'X-Gone:' -H 'X-Space :   v  ' https://yaak.app");
    assert_eq!(headers(&d), [("X-Empty", ""), ("X-Space", "v")]);
    assert!(has_note(&d, NoteKind::Ignored, "-H"));
}

#[test]
fn basic_auth_from_user() {
    let d = one("curl --user user:pass https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Basic dXNlcjpwYXNz")]);
    let d = one("curl -u user https://yaak.app");
    assert_eq!(
        headers(&d),
        [("Authorization", "Basic dXNlcjo=")],
        "no password: empty, as curl does without a prompt"
    );
}

#[test]
fn digest_is_not_sent_as_basic() {
    let d = one("curl --digest --user user:pass https://yaak.app");
    assert!(d.headers.is_empty());
    assert!(has_note(&d, NoteKind::Ignored, "-u"));
    let d = one("curl -u user:pass --ntlm https://yaak.app");
    assert!(d.headers.is_empty());
}

#[test]
fn authorization_headers_pass_through_as_written() {
    let d = one("curl -H \"Authorization: Bearer token123\" https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Bearer token123")]);
    let d = one("curl -H \"Authorization: Bearer    token123\" https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Bearer    token123")]);
    let d = one("curl -H \"Authorization: Basic dXNlcjpwYXNzd29yZA==\" https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Basic dXNlcjpwYXNzd29yZA==")]);
    let d = one("curl -H \"Authorization: Basic not-valid-base64!!!\" https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Basic not-valid-base64!!!")]);
}

#[test]
fn an_explicit_authorization_header_beats_user() {
    let d = one("curl -u admin:secret -H \"Authorization: Bearer token123\" https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Bearer token123")]);
    assert!(has_note(&d, NoteKind::Ignored, "-u"));
    let d = one("curl -H \"authorization: bearer lowercaseToken\" -u a:b https://yaak.app");
    assert_eq!(headers(&d), [("authorization", "bearer lowercaseToken")]);
    let d = one("curl -H \"Authorization: Bearer token123\" -H \"X-Custom: value\" https://yaak.app");
    assert_eq!(
        headers(&d),
        [("Authorization", "Bearer token123"), ("X-Custom", "value")]
    );
}

#[test]
fn bearer_option() {
    let d = one("curl --oauth2-bearer abc https://yaak.app");
    assert_eq!(headers(&d), [("Authorization", "Bearer abc")]);
}

#[test]
fn cookie_string_becomes_a_header() {
    let d = one("curl --cookie \"foo=bar\" https://yaak.app");
    assert_eq!(headers(&d), [("Cookie", "foo=bar")]);
    let d = one("curl -b 'a=1; b=2' -H 'Cookie: z=9' https://yaak.app");
    assert_eq!(headers(&d), [("Cookie", "z=9")]);
    assert!(has_note(&d, NoteKind::Ignored, "-b"));
}

#[test]
fn user_agent_referer_and_compressed() {
    let d = one("curl -A 'Mozilla/5.0' -e 'https://r.example/;auto' --compressed https://yaak.app");
    assert_eq!(
        headers(&d),
        [
            ("User-Agent", "Mozilla/5.0"),
            ("Referer", "https://r.example/"),
            ("Accept-Encoding", "gzip, deflate")
        ]
    );
    let d = one("curl -A x -H 'user-agent: mine' https://yaak.app");
    assert_eq!(headers(&d), [("user-agent", "mine")]);
}

#[test]
fn head_and_get_methods() {
    assert_eq!(one("curl -I https://yaak.app").method, "HEAD");
    assert_eq!(one("curl -I -X GET https://yaak.app").method, "GET");
    assert_eq!(one("curl -G https://yaak.app").method, "GET");
    assert_eq!(
        one("curl -X GET -d a=1 https://yaak.app").method,
        "GET",
        "an explicit method wins"
    );
}

#[test]
fn query_params() {
    let d = one("curl \"https://yaak.app\" --url-query foo=bar --url-query baz=qux");
    assert_eq!(d.url, "https://yaak.app?foo=bar&baz=qux");
    let d = one("curl --url-query \"filter=type=book\" --url-query \"t=eyJhIjoxfQ==\" https://yaak.app");
    assert_eq!(d.url, "https://yaak.app?filter=type%3Dbook&t=eyJhIjoxfQ%3D%3D");
    let d = one("curl --url-query '+raw=a=b' https://yaak.app/p?x=1");
    assert_eq!(d.url, "https://yaak.app/p?x=1&raw=a=b");
}

#[test]
fn query_in_the_url_is_kept_as_typed() {
    assert_eq!(
        one("curl \"https://yaak.app?foo=bar&baz=a%20a\"").url,
        "https://yaak.app?foo=bar&baz=a%20a"
    );
}

#[test]
fn a_body_with_equals_signs() {
    let d = one("curl 'https://yaak.app' -X POST --data-raw 'foo=bar=baz'");
    assert_eq!(body(&d), "foo=bar=baz");
    assert_eq!(headers(&d), [FORM_URLENCODED]);
}

#[test]
fn unicode_escapes_in_dollar_quotes() {
    let d = one(
        "curl 'https://yaak.app' -H 'Content-Type: application/json' --data-raw $'{\"query\":\"SearchQueryInput\\u0021\"}' -X POST",
    );
    assert_eq!(body(&d), "{\"query\":\"SearchQueryInput!\"}");
    let d = one("curl 'https://yaak.app' --data-raw $'Line1\\nLine2\\tTab\\u0021Exclamation' -X POST");
    assert_eq!(body(&d), "Line1\nLine2\tTab!Exclamation");
}

#[test]
fn more_dollar_quote_escapes() {
    let d =
        one("curl --data-raw $'\\x41\\101\\u00e9\\ud83d\\ude00\\U0001F600\\a\\e\\q\\\\' https://yaak.app");
    assert_eq!(body(&d), "AA\u{e9}\u{1f600}\u{1f600}\u{7}\u{1b}\\q\\");
    let d = one("curl --data-binary $'\\xff\\x00' https://yaak.app");
    assert_eq!(d.body, [0xff, 0], "a raw byte from \\x is kept as a byte");
}

#[test]
fn chrome_copy_as_curl_json_body() {
    let d = one(
        "curl 'https://yaak.app' -H 'Content-Type: application/json' --data-raw $'{\\n  \"foo\": \"bar\",\\n  \"baz\": \"qux\"\\n}' -X POST",
    );
    assert_eq!(body(&d), "{\n  \"foo\": \"bar\",\n  \"baz\": \"qux\"\n}");
}

#[test]
fn chrome_copy_as_curl_multipart_body_is_kept_as_bytes() {
    let cmd = "curl 'http://localhost:8080/system' \\\n  -H 'Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryHwsXKi4rKA6P5VBd' \\\n  --data-raw $'------WebKitFormBoundaryHwsXKi4rKA6P5VBd\\r\\nContent-Disposition: form-data; name=\"username\"\\r\\n\\r\\njsgj\\r\\n------WebKitFormBoundaryHwsXKi4rKA6P5VBd\\r\\nContent-Disposition: form-data; name=\"captcha\"; filename=\"test.xlsx\"\\r\\nContent-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\\r\\n\\r\\n\\r\\n------WebKitFormBoundaryHwsXKi4rKA6P5VBd--\\r\\n'";
    let d = one(cmd);
    assert_eq!(d.method, "POST");
    assert_eq!(
        headers(&d),
        [(
            "Content-Type",
            "multipart/form-data; boundary=----WebKitFormBoundaryHwsXKi4rKA6P5VBd"
        )]
    );
    let b = body(&d);
    assert!(b.starts_with("------WebKitFormBoundaryHwsXKi4rKA6P5VBd\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\njsgj\r\n"));
    assert!(b.ends_with("\r\n------WebKitFormBoundaryHwsXKi4rKA6P5VBd--\r\n"));
    let text = "curl 'http://example.com/api' \\\n  -H 'Content-Type: multipart/form-data; boundary=----FormBoundary123' \\\n  --data-raw $'------FormBoundary123\\r\\nContent-Disposition: form-data; name=\"field1\"\\r\\n\\r\\nvalue1\\r\\n------FormBoundary123--\\r\\n'";
    assert!(body(&one(text)).contains("name=\"field1\"\r\n\r\nvalue1\r\n"));
}

#[test]
fn a_chrome_request_with_the_usual_headers() {
    let cmd = "curl 'https://example.com/api?x=1' \\\n  -H 'accept: */*' \\\n  -H 'accept-language: en-US,en;q=0.9' \\\n  -H ':authority: example.com' \\\n  -H 'cookie: a=1; b=2' \\\n  -H 'user-agent: Mozilla/5.0' \\\n  -H 'Connection: keep-alive' \\\n  -H 'Host: example.com' \\\n  -H 'Content-Length: 5' \\\n  --compressed";
    let d = one(cmd);
    let names: Vec<_> = d.headers.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        [
            "accept",
            "accept-language",
            "cookie",
            "user-agent",
            "Accept-Encoding"
        ]
    );
    let dropped: Vec<_> = d
        .notes
        .iter()
        .filter(|n| n.kind == NoteKind::Dropped)
        .map(|n| n.flag.as_str())
        .collect();
    assert_eq!(dropped, ["-H", "-H Connection", "-H Host", "-H Content-Length"]);
    assert!(d.notes.iter().all(|n| !n.reason.is_empty()));
}

#[test]
fn double_quoted_string_ending_in_even_backslashes() {
    let p = parsed("curl -d \"C:\\\\\" https://yaak.app;curl https://example.com");
    assert_eq!(p.requests.len(), 2);
    assert_eq!(body(&p.requests[0]), "C:\\");
    assert_eq!(p.requests[1].url, "https://example.com");
    assert_eq!(p.requests[1].method, "GET");
}

#[test]
fn dollar_quoted_string_ending_in_a_backslash() {
    let p = parsed("curl -d $'C:\\\\' https://yaak.app;curl https://example.com");
    assert_eq!(p.requests.len(), 2);
    assert_eq!(body(&p.requests[0]), "C:\\");
}

#[test]
fn dollar_quoted_header_with_an_escaped_quote() {
    let d = one("curl https://yaak.app -H $'X-Custom: it\\'s a test'");
    assert_eq!(headers(&d), [("X-Custom", "it's a test")]);
}

#[test]
fn an_escaped_semicolon_does_not_split() {
    assert_eq!(
        one("curl https://yaak.app?a=1\\;b=2").url,
        "https://yaak.app?a=1;b=2"
    );
}

// ---- Bosun's own policy ------------------------------------------------------------------------------------

#[test]
fn every_file_read_is_refused() {
    for (cmd, flag) in [
        ("curl -d @body.json https://a.test", "-d"),
        ("curl --data @body.json https://a.test", "--data"),
        ("curl --data-ascii @body.json https://a.test", "--data-ascii"),
        ("curl --data-binary @body.json https://a.test", "--data-binary"),
        ("curl --data-binary @- https://a.test", "--data-binary"),
        ("curl -d@body.json https://a.test", "-d"),
        ("curl --data-urlencode @f https://a.test", "--data-urlencode"),
        ("curl --data-urlencode name@f https://a.test", "--data-urlencode"),
        ("curl --json @f.json https://a.test", "--json"),
        ("curl -F f=@filepath https://a.test", "-F"),
        ("curl -F 'f=@filepath;type=text/plain' https://a.test", "-F"),
        ("curl -F 'f=<filepath' https://a.test", "-F"),
        ("curl -T upload.bin https://a.test", "-T"),
        ("curl --upload-file upload.bin https://a.test", "--upload-file"),
        ("curl -K curl.cfg https://a.test", "-K"),
        ("curl --config curl.cfg https://a.test", "--config"),
        ("curl -n https://a.test", "-n"),
        ("curl --netrc https://a.test", "--netrc"),
        ("curl --netrc-file ~/.netrc https://a.test", "--netrc-file"),
        ("curl -H @headers.txt https://a.test", "-H"),
        ("curl -b cookies.txt https://a.test", "-b"),
        ("curl --url-query name@f https://a.test", "--url-query"),
        ("curl https://a.test < input.txt", "<"),
    ] {
        let flags = refused(cmd);
        assert!(flags.iter().any(|f| f == flag), "{cmd}: {flags:?}");
    }
}

#[test]
fn data_raw_never_reads_a_file() {
    assert_eq!(body(&one("curl --data-raw @literal https://a.test")), "@literal");
}

#[test]
fn only_http_and_https_urls_are_accepted() {
    for u in [
        "file:///etc/passwd",
        "ftp://example.com/x",
        "gopher://example.com/",
        "dict://example.com/",
        "ldap://example.com/",
        "smb://h/s",
        "http://",
        "http://a b.test",
        "https://exa\u{1}mple.test",
    ] {
        let p = parsed(&format!("curl '{u}'"));
        assert!(p.requests.is_empty(), "{u}");
        assert_eq!(p.rejected.len(), 1, "{u}");
    }
    let p = parsed("curl file:///etc/passwd https://ok.test");
    assert_eq!(
        (p.requests.len(), p.rejected.len()),
        (1, 1),
        "one bad URL does not take the good one with it"
    );
}

#[test]
fn a_refusal_rejects_the_command_but_not_the_others() {
    let p = parsed("curl -d @f https://a.test; curl https://b.test");
    assert_eq!(p.requests.len(), 1);
    assert_eq!(p.requests[0].url, "https://b.test");
    assert_eq!(p.rejected.len(), 1);
    assert_eq!(p.rejected[0].command, 1);
}

#[test]
fn proxy_tls_and_routing_options_are_ignored_and_listed() {
    let d = one(
        "curl -k -x http://proxy:3128 --proxy-user a:b --cacert ca.pem --cert c.pem --key k.pem --resolve a.test:443:10.0.0.1 --connect-to a:1:b:2 --socks5 h:1080 -o out -c jar -D hdr --http2 --tlsv1.2 --max-time 5 -L https://a.test",
    );
    assert_eq!(d.url, "https://a.test");
    assert!(d.headers.is_empty() && d.body.is_empty());
    for f in [
        "-k",
        "-x",
        "--proxy-user",
        "--cacert",
        "--cert",
        "--key",
        "--resolve",
        "--connect-to",
        "--socks5",
        "-o",
        "-c",
        "-D",
        "--http2",
        "--tlsv1.2",
        "--max-time",
        "-L",
    ] {
        assert!(has_note(&d, NoteKind::Ignored, f), "{f}: {:?}", d.notes);
    }
    assert!(
        d.notes
            .iter()
            .any(|n| n.flag == "-x" && n.reason.contains("proxy"))
    );
    assert!(d.notes.iter().any(|n| n.flag == "-k" && n.reason.contains("TLS")));
}

#[test]
fn hop_by_hop_headers_are_dropped_with_reasons() {
    let d = one(
        "curl -H 'Host: evil' -H 'Content-Length: 99' -H 'Connection: close' -H 'Transfer-Encoding: chunked' -H 'Keep-Alive: 5' -H 'TE: trailers' -H 'Upgrade: websocket' -H 'Proxy-Authorization: Basic x' -H 'Proxy-Connection: keep-alive' -H 'X-Keep: 1' https://a.test",
    );
    assert_eq!(headers(&d), [("X-Keep", "1")]);
    assert_eq!(d.notes.iter().filter(|n| n.kind == NoteKind::Dropped).count(), 9);
}

#[test]
fn header_values_cannot_carry_line_breaks() {
    let d = one("curl -H $'X-A: b\\r\\nInjected: 1' -H $'X\\nY: z' https://a.test");
    assert!(d.headers.is_empty());
    assert_eq!(d.notes.iter().filter(|n| n.kind == NoteKind::Dropped).count(), 2);
    let d = one("curl -A $'a\\r\\nb' https://a.test");
    assert!(d.headers.is_empty());
}

#[test]
fn next_starts_a_new_request() {
    let p = parsed("curl -X POST -d a=1 https://a.test --next https://b.test");
    assert_eq!(p.requests.len(), 2);
    assert_eq!(
        (p.requests[0].method.as_str(), p.requests[1].method.as_str()),
        ("POST", "GET")
    );
    let p = parsed("curl https://a.test https://b.test -H 'X: 1'");
    assert_eq!(p.requests.len(), 2, "several URLs share the options");
    assert!(p.requests.iter().all(|d| d.headers.len() == 1));
}

#[test]
fn json_option() {
    let d = one("curl --json '{\"a\":1}' https://a.test");
    assert_eq!(d.method, "POST");
    assert_eq!(
        headers(&d),
        [
            ("Content-Type", "application/json"),
            ("Accept", "application/json")
        ]
    );
    assert_eq!(body(&d), "{\"a\":1}");
}

#[test]
fn comments_prompts_and_unexpanded_variables() {
    let p = parsed("# fetch it\n$ curl 'https://a.test/$HOME/$(id)' # trailing\n");
    assert_eq!(p.requests.len(), 1);
    assert_eq!(p.requests[0].url, "https://a.test/$HOME/$(id)");
    let d = one("curl -d '`id`' https://a.test");
    assert_eq!(body(&d), "`id`");
    assert_eq!(one("/usr/bin/curl https://a.test").url, "https://a.test");
    assert_eq!(one("curl.exe https://a.test").url, "https://a.test");
}

#[test]
fn double_dash_ends_the_options() {
    let d = one("curl -- -weird.test");
    assert_eq!(d.url, "http://-weird.test");
}

/// The fuzz target's seed inputs (`fuzz/seeds/curl_parse`) satisfy the invariants the target asserts.
#[test]
fn the_fuzz_seeds_parse_within_the_target_invariants() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/curl_parse");
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(e.unwrap().path()).unwrap();
        n += 1;
        let Ok(p) = parse_curl(&text) else { continue };
        for d in &p.requests {
            assert!(d.url.starts_with("http://") || d.url.starts_with("https://"));
            assert!(d.notes.iter().all(|n| n.kind != NoteKind::Refused));
        }
        for r in &p.rejected {
            assert!(r.notes.iter().any(|n| n.kind == NoteKind::Refused));
        }
    }
    assert!(n >= 40, "seeds found: {n}");
}

// Found by the fuzz target: a URL the parser reads differently from how it was typed is shown in the parser's form.
#[test]
fn a_url_that_is_not_written_canonically_is_shown_canonically() {
    assert_eq!(one("curl https:/ttps://yaak.app").url, "https://ttps//yaak.app");
    assert_eq!(
        one("curl 'http://a.test\\b@c.test/'").url,
        "http://a.test/b@c.test/"
    );
}

// Found by the fuzz target: control characters in query data cannot reach the request line.
#[test]
fn query_data_is_percent_encoded_where_it_cannot_be_sent() {
    let d = one("curl https://a.test --url-query $'f\\x00\\x01oo=b ar\\xc3\\xa9'");
    assert_eq!(d.url, "https://a.test?f%00%01oo=b%20ar%C3%A9");
    let d = one("curl -G -d 'a=b c' https://a.test/p");
    assert_eq!(d.url, "https://a.test/p?a=b%20c");
}

#[test]
fn nothing_to_parse() {
    assert!(matches!(parse_curl(""), Err(CurlError::NoCommand)));
    assert!(matches!(parse_curl("echo hi\nls -l"), Err(CurlError::NoCommand)));
    assert!(matches!(
        parse_curl(&"a".repeat(crate::MAX_COMMAND + 1)),
        Err(CurlError::TooLarge)
    ));
}

#[test]
fn the_request_count_is_capped() {
    let cmd = "curl https://a.test\n".repeat(crate::MAX_REQUESTS + 20);
    let p = parsed(&cmd);
    assert_eq!(p.requests.len(), crate::MAX_REQUESTS);
    assert!(!p.rejected.is_empty());
}

#[test]
fn head_drops_a_body_it_cannot_carry() {
    let d = one("curl -I -d a=1 https://a.test");
    assert_eq!(d.method, "HEAD");
    assert!(d.body.is_empty());
    assert!(has_note(&d, NoteKind::Ignored, "-I"));
}

#[test]
fn form_and_data_together_keep_the_form() {
    let d = one("curl -F a=1 -d b=2 https://a.test");
    assert!(body(&d).contains("name=\"a\""));
    assert!(has_note(&d, NoteKind::Ignored, "-d"));
}

#[test]
fn a_form_that_grows_past_the_body_cap_is_rejected() {
    // Each tiny `-F` field becomes about a hundred bytes of multipart.
    let cmd = format!("curl https://a.test {}", "-F a=b ".repeat(20_000));
    let p = parsed(&cmd);
    assert!(p.requests.is_empty());
    assert!(
        p.rejected[0]
            .notes
            .iter()
            .any(|n| n.reason.contains("larger than"))
    );
}

proptest! {
    #[test]
    fn arbitrary_text_never_panics(s in ".{0,400}") {
        let _ = parse_curl(&s);
    }

    #[test]
    fn arbitrary_curl_flavoured_text_only_yields_safe_requests(
        parts in proptest::collection::vec(
            prop_oneof![
                Just("curl".to_string()), Just("-d".to_string()), Just("-H".to_string()), Just("-F".to_string()),
                Just("-u".to_string()), Just("--data-urlencode".to_string()), Just("-G".to_string()),
                Just("$'".to_string()), Just("'".to_string()), Just("\"".to_string()), Just("\\\n".to_string()),
                Just("\\ \r\n".to_string()), Just(";".to_string()), Just("&&".to_string()), Just("@".to_string()),
                Just("=".to_string()), Just("<".to_string()), Just("\\u00".to_string()), Just("\\x".to_string()),
                ".{0,12}",
            ],
            0..40,
        ),
        sep in prop_oneof![Just(" "), Just(""), Just("\n")],
    ) {
        let s = parts.join(sep);
        if let Ok(p) = parse_curl(&s) {
            for d in p.requests {
                prop_assert!(d.url.starts_with("http://") || d.url.starts_with("https://"));
                for (k, v) in &d.headers {
                    prop_assert!(!k.is_empty() && !k.contains(['\r', '\n', ':']));
                    prop_assert!(!v.contains(['\r', '\n', '\0']));
                }
            }
        }
    }
}
