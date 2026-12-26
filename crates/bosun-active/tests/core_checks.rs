#![allow(clippy::unwrap_used)]
//! WP-55: the core active checks, each against a planted testbed endpoint and its safe twin (no false positive).

use std::sync::Arc;

use bosun_active::{Control, Options, Report, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

type Found = Vec<(String, String, String)>;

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

/// Scan `paths` (GET, or `POST /path body`) with the given checks (none: the defaults). The findings as
/// `(check, path, point)`, sorted.
async fn found(
    checks: &[&str],
    strength: Strength,
    paths: &[&str],
) -> (Found, Report, bosun_testbed::Testbed) {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let t: Vec<Target> = paths
        .iter()
        .map(|p| match p.strip_prefix("POST ") {
            Some(r) => {
                let (path, body) = r.split_once(' ').unwrap();
                Target {
                    method: Some("POST".into()),
                    body: Some(body.into()),
                    ..get(format!("{base}{path}"))
                }
            }
            None => get(format!("{base}{p}")),
        })
        .collect();
    let opts = Options {
        checks: checks.iter().map(|c| (*c).to_string()).collect(),
        strength,
        concurrency: 8,
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Found = r
        .findings
        .iter()
        .map(|f| {
            (
                f.check.clone(),
                f.url.strip_prefix(&base).unwrap().to_string(),
                f.point.clone(),
            )
        })
        .collect();
    got.sort();
    (got, r, tb)
}

fn want(check: &str, path: &str, point: &str) -> Found {
    vec![(check.into(), path.into(), point.into())]
}

#[tokio::test]
async fn boolean_blind_sqli_is_found_and_not_in_the_twins() {
    let (got, ..) = found(
        &["active-sqli-boolean"],
        Strength::Medium,
        &[
            "/user?id=1",
            "/user-safe?id=1",
            "/item?id=1",
            "/safe?id=1",
            "/search?q=boat",
            "/about",
        ],
    )
    .await;
    assert_eq!(got, want("active-sqli-boolean", "/user", "query:id"));
}

#[tokio::test]
async fn time_based_sqli_is_found_and_not_in_the_twins() {
    let (got, ..) = found(
        &["active-sqli-time"],
        Strength::Low,
        &["/report?id=1", "/report-safe?id=1", "/user?id=1"],
    )
    .await;
    assert_eq!(got, want("active-sqli-time", "/report", "query:id"));
}

#[tokio::test]
async fn stored_xss_is_destructive_off_by_default_and_found_when_named() {
    let t = ["POST /guestbook msg=hi", "POST /notes msg=hi"];
    // Named: found in the guest book, not in the escaping twin.
    let (got, _, tb) = found(&["active-xss-stored"], Strength::Medium, &t).await;
    assert_eq!(got, want("active-xss-stored", "/guestbook", "form:msg"));
    assert!(tb.hits().iter().any(|h| h.starts_with("POST /guestbook")));
    // Not named: the defaults never save data. The guest book is vulnerable, so any stored-XSS probe would be found;
    // nothing is. (Each page is still read once with a GET to learn the cookies it sets, which changes nothing.)
    let (got, r, _) = found(&[], Strength::Medium, &t).await;
    assert!(got.is_empty(), "{got:?}");
    assert!(r.requests > 0);
    assert!(bosun_active::is_destructive("active-xss-stored"));
    assert!(
        bosun_active::DESTRUCTIVE
            .iter()
            .all(|d| bosun_active::CHECKS.iter().any(|(id, _)| id == d))
    );
}

#[tokio::test]
async fn template_injection_is_found_and_not_in_the_twins() {
    let (got, ..) = found(
        &["active-ssti"],
        Strength::Medium,
        &[
            "/render?name=sam",
            "/render-safe?name=sam",
            "/greet?name=sam",
            "/search?q=boat",
        ],
    )
    .await;
    assert_eq!(got, want("active-ssti", "/render", "query:name"));
}

#[tokio::test]
async fn command_injection_is_found_by_echo_and_by_time_and_not_in_the_twin() {
    let (got, r, _) = found(
        &["active-cmd-injection"],
        Strength::Medium,
        &[
            "/ping?host=localhost",
            "/ping-safe?host=localhost",
            "/search?q=boat",
        ],
    )
    .await;
    assert_eq!(got, want("active-cmd-injection", "/ping", "query:host"));
    assert_eq!(r.findings[0].title, "OS command injection");
    // Blind: nothing printed, only the delay.
    let (got, r, _) = found(
        &["active-cmd-injection"],
        Strength::Low,
        &["/ping-blind?host=localhost"],
    )
    .await;
    assert_eq!(got, want("active-cmd-injection", "/ping-blind", "query:host"));
    assert!(r.findings[0].title.contains("time based"));
}

#[tokio::test]
async fn path_traversal_is_found_and_not_in_the_twins() {
    let (got, ..) = found(
        &["active-path-traversal"],
        Strength::Medium,
        &[
            "/download?file=report.txt",
            "/download-safe?file=report.txt",
            "/files/readme.txt",
            "/search?q=boat",
        ],
    )
    .await;
    assert_eq!(got, want("active-path-traversal", "/download", "query:file"));
}

/// The OWASP Benchmark prints what it reads with every punctuation mark as a character reference, so the file's
/// text is only there once the page is decoded.
#[tokio::test]
async fn path_traversal_is_found_in_a_page_that_encodes_what_it_prints() {
    let (got, ..) = found(
        &["active-path-traversal"],
        Strength::Medium,
        &[
            "/download-enc?file=report.txt",
            "/download-enc-safe?file=report.txt",
        ],
    )
    .await;
    assert_eq!(got, want("active-path-traversal", "/download-enc", "query:file"));
}

/// A page that opens the file it is given and prints only whether that worked shows the traversal only as a
/// difference between a path that exists (`/dev/null`) and one below it. Pages that echo the input, or ignore it,
/// are not read as that.
#[tokio::test]
async fn path_traversal_is_found_by_whether_a_file_opens_when_nothing_is_printed() {
    let (got, ..) = found(
        &["active-path-traversal"],
        Strength::Medium,
        &[
            "/open?file=last.txt",
            "/open-safe?file=last.txt",
            "/search?q=last.txt",
            "/download-safe?file=report.txt",
            "/greet?name=last.txt",
        ],
    )
    .await;
    assert_eq!(got, want("active-path-traversal", "/open", "query:file"));
}

/// A form field the app reads as a request header, and a cookie it reads that the page only names in its text:
/// both are insertion points, the safe twins give nothing.
#[tokio::test]
async fn path_traversal_is_found_in_a_header_and_a_cookie_the_app_reads() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let post = |path: &str, body: Option<&str>, cookie: Option<&str>| Target {
        method: Some("POST".into()),
        body: body.map(Into::into),
        headers: cookie
            .map(|c| vec![("Cookie".to_string(), c.to_string())])
            .unwrap_or_default(),
        ..get(format!("{base}{path}"))
    };
    let targets = vec![
        post("/download-hdr", Some("X-File=report.txt"), None),
        post("/download-hdr-safe", Some("X-File=report.txt"), None),
        post("/download-cookie", None, Some("dlfile=report.txt")),
        post("/download-cookie-safe", None, Some("dlfile=report.txt")),
    ];
    let opts = Options {
        checks: vec!["active-path-traversal".into()],
        strength: Strength::Medium,
        concurrency: 8,
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &targets,
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    let mut got: Found = r
        .findings
        .iter()
        .map(|f| {
            (
                f.check.clone(),
                f.url.strip_prefix(&base).unwrap().to_string(),
                f.point.clone(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            (
                "active-path-traversal".to_string(),
                "/download-cookie".to_string(),
                "cookie:dlfile".to_string()
            ),
            (
                "active-path-traversal".to_string(),
                "/download-hdr".to_string(),
                "header:X-File".to_string()
            ),
        ]
    );
}

/// A page that prints the query it ran: the boolean check blanks out its own input, and Java error pages (a
/// Spring `BadSqlGrammarException`, encoded) count as database errors. The safe twin doubles the quotes.
#[tokio::test]
async fn sqli_is_found_in_a_page_that_echoes_the_query() {
    let (got, ..) = found(
        &["active-sqli-error", "active-sqli-boolean"],
        Strength::Medium,
        &["/sqlecho?name=foo", "/sqlecho-safe?name=foo"],
    )
    .await;
    assert_eq!(
        got,
        vec![
            (
                "active-sqli-boolean".to_string(),
                "/sqlecho".to_string(),
                "query:name".to_string()
            ),
            (
                "active-sqli-error".to_string(),
                "/sqlecho".to_string(),
                "query:name".to_string()
            ),
        ]
    );
}

#[tokio::test]
async fn open_redirect_is_found_and_not_in_the_twin() {
    let (got, ..) = found(
        &["active-open-redirect"],
        Strength::Medium,
        &["/go?url=/home", "/go-safe?url=/home", "/search?q=boat"],
    )
    .await;
    assert_eq!(got, want("active-open-redirect", "/go", "query:url"));
}

#[tokio::test]
async fn crlf_injection_is_found_and_not_in_the_twin() {
    let (got, ..) = found(
        &["active-crlf-injection"],
        Strength::Medium,
        &["/lang?set=en", "/lang-safe?set=en", "/search?q=boat"],
    )
    .await;
    assert_eq!(got, want("active-crlf-injection", "/lang", "query:set"));
}

#[tokio::test]
async fn cors_misconfiguration_is_found_and_not_in_the_safe_endpoints() {
    let (got, ..) = found(
        &["active-cors"],
        Strength::Medium,
        &[
            "/api/profile",
            "/api/profile-safe",
            "/api/public",
            "/search?q=boat",
        ],
    )
    .await;
    assert_eq!(got, want("active-cors", "/api/profile", "request"));
}

#[tokio::test]
async fn host_header_attack_is_found_and_not_in_the_twin() {
    let (got, ..) = found(
        &["active-host-header"],
        Strength::Medium,
        &["/reset", "/reset-safe", "/search?q=boat"],
    )
    .await;
    assert_eq!(got, want("active-host-header", "/reset", "request"));
}

#[tokio::test]
async fn a_default_scan_of_every_endpoint_finds_exactly_the_planted_issues() {
    let all = [
        "/user?id=1",
        "/user-safe?id=1",
        "/report?id=1",
        "/report-safe?id=1",
        "/render?name=sam",
        "/render-safe?name=sam",
        "/ping?host=localhost",
        "/ping-safe?host=localhost",
        "/download?file=report.txt",
        "/download-safe?file=report.txt",
        "/go?url=/home",
        "/go-safe?url=/home",
        "/lang?set=en",
        "/lang-safe?set=en",
        "/api/profile",
        "/api/profile-safe",
        "/api/public",
        "/reset",
        "/reset-safe",
        "POST /guestbook msg=hi",
        "POST /notes msg=hi",
    ];
    let (got, r, tb) = found(&[], Strength::Medium, &all).await;
    let mut w: Found = [
        ("active-sqli-boolean", "/user", "query:id"),
        ("active-sqli-time", "/report", "query:id"),
        ("active-ssti", "/render", "query:name"),
        ("active-cmd-injection", "/ping", "query:host"),
        ("active-path-traversal", "/download", "query:file"),
        ("active-open-redirect", "/go", "query:url"),
        ("active-crlf-injection", "/lang", "query:set"),
        ("active-cors", "/api/profile", "request"),
        ("active-host-header", "/reset", "request"),
    ]
    .iter()
    .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
    .collect();
    w.sort();
    assert_eq!(got, w);
    assert!(r.units_done == r.units_total && !r.truncated);
    assert!(r.requests > 0 && tb.hits().len() as u64 == r.requests);
}

#[tokio::test]
async fn the_new_checks_respect_the_request_cap_and_the_scope() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let outside = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let t = vec![
        get(format!("http://127.0.0.1:{}/reset", outside.addr.port())),
        get(format!("{base}/user?id=1")),
        get(format!("{base}/api/profile")),
    ];
    let opts = Options {
        max_requests: 7,
        concurrency: 1,
        strength: Strength::High,
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert!(outside.hits().is_empty());
    assert_eq!(r.refused.len(), 1);
    assert!(r.truncated && r.requests == 7 && tb.hits().len() == 7);
}

#[tokio::test]
async fn cache_poisoning_is_found_and_not_in_the_keyed_twin() {
    let (got, ..) = found(
        &["active-cache-poisoning"],
        Strength::Medium,
        &["/cached", "/cached-safe", "/reset", "/search?q=boat"],
    )
    .await;
    assert_eq!(got, want("active-cache-poisoning", "/cached", "request"));
}

#[tokio::test]
async fn cache_deception_is_found_for_a_signed_in_page_and_not_in_the_private_twin() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let signed_in = |p: &str| Target {
        headers: vec![("Cookie".into(), "user=alice".into())],
        ..get(format!("{base}{p}"))
    };
    let t = vec![
        signed_in("/account/overview"),
        signed_in("/account-safe/overview"),
        // Public, so nothing personal to leak even though it is cached the same way.
        signed_in("/cached"),
        // No login at all: the check has nothing to compare.
        get(format!("{base}/account/anonymous")),
    ];
    let opts = Options {
        checks: vec!["active-cache-deception".into()],
        strength: Strength::Medium,
        concurrency: 1,
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let got: Vec<_> = r
        .findings
        .iter()
        .map(|f| {
            (
                f.check.as_str(),
                f.url.strip_prefix(&base).unwrap(),
                f.point.as_str(),
            )
        })
        .collect();
    assert_eq!(got, [("active-cache-deception", "/account/overview", "request")]);
    assert_eq!(r.findings[0].cwe, vec![524]);
}

/// The smuggling check against servers that read a request body in different ways. Returns the findings.
async fn smuggle(mode: bosun_testbed::Framing, strength: Strength) -> Vec<bosun_active::Finding> {
    smuggle_signed_in(mode, strength, None).await
}

/// [`smuggle`] with a rule for what a lost session looks like, as a scan that signed in has.
async fn smuggle_signed_in(
    mode: bosun_testbed::Framing,
    strength: Strength,
    logged_out: Option<bosun_auth::Expiry>,
) -> Vec<bosun_active::Finding> {
    let tb = bosun_testbed::start_framing(mode).await.unwrap();
    let t = vec![get(format!("http://127.0.0.1:{}/", tb.addr.port()))];
    let opts = Options {
        checks: vec!["active-request-smuggling".into()],
        strength,
        timeout_secs: 10,
        logged_out,
        ..Options::default()
    };
    scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap()
        .findings
}

#[tokio::test]
async fn request_smuggling_is_found_when_front_and_back_end_disagree() {
    use bosun_testbed::Framing;
    let f = smuggle(Framing::ClTe, Strength::Medium).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].cwe, vec![444]);
    assert!(f[0].detail.contains("CL.TE"), "{}", f[0].detail);
    // TE.CL is only tried at high strength, as it can eat a byte of someone else's request.
    assert!(smuggle(Framing::TeCl, Strength::Medium).await.is_empty());
    let f = smuggle(Framing::TeCl, Strength::High).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("TE.CL"), "{}", f[0].detail);
    // Servers that agree with themselves are quiet.
    assert!(smuggle(Framing::Strict, Strength::High).await.is_empty());
}

#[tokio::test]
async fn a_signed_in_scan_still_chains_the_smuggling_confirmation() {
    // Signing in turns on the session-loss judging in `send_core`; the confirmation must still go over the kept
    // connection (`reuse`), or it never meets the prefix the first request left and stays "Possible".
    let rule = bosun_auth::Expiry {
        statuses: vec![],
        redirect_contains: Some("login".into()),
        body_contains: None,
        logged_in_contains: None,
    };
    let f = smuggle_signed_in(bosun_testbed::Framing::ClTe, Strength::Medium, Some(rule)).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].title, "HTTP request smuggling");
    assert!(f[0].detail.contains("Confirmed"), "{}", f[0].detail);
}

#[tokio::test]
async fn smuggling_is_confirmed_by_a_request_that_the_back_end_reads_as_two() {
    use bosun_testbed::Framing;
    for mode in [Framing::ClTe, Framing::ClTeObfuscated] {
        let f = smuggle(mode, Strength::Medium).await;
        assert_eq!(f.len(), 1, "{mode:?}: {f:?}");
        assert_eq!(f[0].title, "HTTP request smuggling", "{mode:?}");
        assert_eq!(f[0].confidence, bosun_active::Confidence::Certain, "{mode:?}");
        assert!(f[0].detail.contains("Confirmed"), "{}", f[0].detail);
    }
    // Low strength never leaves half a request on the connection: timing only.
    let f = smuggle(Framing::ClTe, Strength::Low).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].title, "Possible HTTP request smuggling");
    // TE.CL has no confirming request: it stays a timing finding.
    let f = smuggle(Framing::TeCl, Strength::High).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].title, "Possible HTTP request smuggling");
    assert_eq!(f[0].confidence, bosun_active::Confidence::Firm);
    assert!(f[0].detail.contains("Timing only"), "{}", f[0].detail);
}

#[tokio::test]
async fn request_smuggling_runs_only_when_named() {
    assert!(bosun_active::is_opt_in("active-request-smuggling"));
}

#[tokio::test]
async fn oauth_redirect_uri_is_found_when_unchecked_or_checked_by_prefix_and_not_when_exact() {
    let q = "?client_id=web&response_type=code&state=s&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";
    let anywhere = format!("/oauth/authorize{q}");
    let prefix = format!("/oauth-prefix/authorize{q}");
    let exact = format!("/oauth-safe/authorize{q}");
    let (got, r, _) = found(
        &["active-oauth-redirect-uri"],
        Strength::Medium,
        &[&anywhere, &prefix, &exact, "/search?q=boat"],
    )
    .await;
    let mut want = vec![
        (
            "active-oauth-redirect-uri".to_string(),
            "/oauth/authorize".to_string(),
            "query:redirect_uri".to_string(),
        ),
        (
            "active-oauth-redirect-uri".to_string(),
            "/oauth-prefix/authorize".to_string(),
            "query:redirect_uri".to_string(),
        ),
    ];
    want.sort();
    assert_eq!(got, want, "{:?}", r.findings);
    // At low strength only the unregistered host is tried, so the prefix check is not caught.
    let (low, ..) = found(
        &["active-oauth-redirect-uri"],
        Strength::Low,
        &[&anywhere, &prefix, &exact],
    )
    .await;
    assert_eq!(low.len(), 1, "{low:?}");
}

#[tokio::test]
async fn the_openid_provider_document_is_read_once_and_its_weak_options_reported() {
    let tb = bosun_testbed::start_with_oidc("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let t = vec![get(format!("{base}/search?q=boat")), get(format!("{base}/about"))];
    let opts = Options {
        checks: vec!["active-oidc-config".into()],
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut points: Vec<_> = r.findings.iter().map(|f| f.point.as_str()).collect();
    points.sort_unstable();
    assert_eq!(
        points,
        [
            "code_challenge_methods_supported",
            "id_token_signing_alg_values_supported",
            "response_types_supported"
        ],
        "{:?}",
        r.findings
    );
}

#[tokio::test]
async fn a_race_on_a_single_use_action_is_found_and_the_atomic_twin_is_quiet() {
    let t = [
        "POST /redeem code=a1",
        "POST /redeem-safe code=a1",
        "POST /notes msg=hi",
    ];
    let (got, ..) = found(&["active-race-condition"], Strength::Medium, &t).await;
    assert_eq!(got, want("active-race-condition", "/redeem", "request"));
    // State-changing, so a default scan never sends the burst.
    assert!(bosun_active::is_destructive("active-race-condition"));
    let (got, r, _) = found(&[], Strength::Medium, &t).await;
    assert!(
        got.iter().all(|g| g.0 != "active-race-condition"),
        "{:?}",
        r.findings
    );
}

#[tokio::test]
async fn cache_deception_finds_a_delimiter_the_origin_ignores_and_the_extra_segment_variant_misses() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let t = vec![Target {
        headers: vec![("Cookie".into(), "user=alice".into())],
        ..get(format!("{base}/profile"))
    }];
    let run = |strength| {
        let opts = Options {
            checks: vec!["active-cache-deception".into()],
            strength,
            concurrency: 1,
            ..Options::default()
        };
        let (e, t) = (engine(tb.addr.port()), t.clone());
        async move { scan(&e, &opts, &t, Arc::new(()), &Control::new()).await.unwrap() }
    };
    // `/profile/x.css` is a 404 here: only the delimiters reach the page, and low strength tries `/` only.
    assert!(run(Strength::Low).await.findings.is_empty());
    let r = run(Strength::Medium).await;
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    assert!(
        r.findings[0].payload.contains("/profile;"),
        "{}",
        r.findings[0].payload
    );
    assert!(r.findings[0].detail.contains("`;`"));
}

#[tokio::test]
async fn cache_poisoning_tries_the_less_common_unkeyed_headers() {
    let (got, ..) = found(
        &["active-cache-poisoning"],
        Strength::Medium,
        &["/cached-alt", "/cached-safe"],
    )
    .await;
    assert_eq!(got, want("active-cache-poisoning", "/cached-alt", "request"));
    // Low strength sends the first header only, which this page does not read.
    let (low, ..) = found(&["active-cache-poisoning"], Strength::Low, &["/cached-alt"]).await;
    assert!(low.is_empty(), "{low:?}");
}

#[tokio::test]
async fn smuggling_finds_an_obfuscated_transfer_encoding_only_a_lenient_back_end_reads() {
    use bosun_testbed::Framing;
    let f = smuggle(Framing::ClTeObfuscated, Strength::Medium).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("xchunked"), "{}", f[0].detail);
    // Low strength sends the plain probe only, which this server reads strictly.
    assert!(smuggle(Framing::ClTeObfuscated, Strength::Low).await.is_empty());
    // Servers that read every spelling the same way stay quiet.
    assert!(smuggle(Framing::Strict, Strength::Medium).await.is_empty());
    assert!(smuggle(Framing::TeCl, Strength::Medium).await.is_empty());
}

#[tokio::test]
async fn the_oauth_authorization_request_is_checked_for_state_pkce_and_response_type() {
    let loose =
        "/oauth2/authorize?client_id=web&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";
    let with_pkce = "/oauth2/authorize?client_id=web&response_type=code&state=s&code_challenge=abc&code_challenge_method=S256";
    let strict = "/oauth2-safe/authorize?client_id=web&response_type=code&state=s&code_challenge=abc";
    let (got, r, _) = found(
        &["active-oauth-authorization"],
        Strength::Medium,
        &[loose, with_pkce, strict, "/search?q=boat"],
    )
    .await;
    // The first request lacks state and PKCE; the second names PKCE but the server does not need it. Both are
    // offered the implicit flow.
    let mut expect: Found = [
        ("/oauth2/authorize", "state"),
        ("/oauth2/authorize", "code_challenge"),
        ("/oauth2/authorize", "response_type"),
        ("/oauth2/authorize", "code_challenge"),
        ("/oauth2/authorize", "response_type"),
    ]
    .iter()
    .map(|(p, pt)| {
        (
            "active-oauth-authorization".to_string(),
            (*p).to_string(),
            (*pt).to_string(),
        )
    })
    .collect();
    expect.sort();
    assert_eq!(got, expect, "{:?}", r.findings);
    // Low strength: no response_type probe.
    let (low, ..) = found(&["active-oauth-authorization"], Strength::Low, &[loose]).await;
    assert!(
        low.iter().all(|f| f.2 != "response_type") && low.len() == 2,
        "{low:?}"
    );
}

#[tokio::test]
async fn a_race_on_a_counter_is_found_by_its_repeated_values_and_the_atomic_counter_is_quiet() {
    let t = ["POST /likes post=1", "POST /likes-safe post=1"];
    let (got, r, _) = found(&["active-race-condition"], Strength::Medium, &t).await;
    assert_eq!(
        got,
        want("active-race-condition", "/likes", "request"),
        "{:?}",
        r.findings
    );
    assert!(r.findings[0].title.contains("counter"));
}

// --- How real pages differ from the plain testbed echo: partial escaping, hidden errors, other redirects. ---

#[tokio::test]
async fn reflected_xss_is_found_by_the_character_the_context_needs() {
    let (got, ..) = found(
        &["active-xss-reflected"],
        Strength::Medium,
        &[
            "/xss-attr?v=a",
            "/xss-attr-safe?v=a",
            "/xss-text?v=a",
            "/xss-text-safe?v=a",
            "/xss-script?v=a",
            "/xss-script-safe?v=a",
        ],
    )
    .await;
    let paths: Vec<&str> = got.iter().map(|(_, p, _)| p.as_str()).collect();
    assert_eq!(paths, ["/xss-attr", "/xss-script", "/xss-text"], "{got:?}");
}

#[tokio::test]
async fn sql_injection_is_found_when_the_page_hides_the_error_and_not_when_it_rejects_every_quote() {
    let (got, ..) = found(
        &["active-sqli-error"],
        Strength::Medium,
        &["/err-generic?id=1", "/err-validate?id=1"],
    )
    .await;
    assert_eq!(got, want("active-sqli-error", "/err-generic", "query:id"));
}

#[tokio::test]
async fn open_redirect_is_found_in_a_meta_refresh_and_a_refresh_header() {
    let (got, ..) = found(
        &["active-open-redirect"],
        Strength::Medium,
        &[
            "/go-meta?url=/a",
            "/go-refresh?url=/a",
            "/go-meta-safe?url=/a",
            "/go-safe?url=/a",
        ],
    )
    .await;
    let paths: Vec<&str> = got.iter().map(|(_, p, _)| p.as_str()).collect();
    assert_eq!(paths, ["/go-meta", "/go-refresh"], "{got:?}");
}

#[tokio::test]
async fn a_page_with_the_word_null_in_it_is_not_a_file_that_opens() {
    // DVWA's pages carry `null` in their script; the open-or-not probe for /dev/null ends in the same word.
    let (got, ..) = found(
        &["active-path-traversal"],
        Strength::Medium,
        &["/open-noise?file=a", "/open?file=a"],
    )
    .await;
    assert_eq!(got, want("active-path-traversal", "/open", "query:file"));
}

#[tokio::test]
async fn a_field_that_only_checks_its_format_is_not_ldap_injection() {
    // `*` is not a valid character, and neither is a bracket; a value of letters and digits is. The page tells the
    // two kinds apart, as a session cookie's format check does, without any filter in it.
    let (got, ..) = found(
        &["active-ldap-injection"],
        Strength::Medium,
        &["/lookup-format?id=abc1"],
    )
    .await;
    assert!(got.is_empty(), "{got:?}");
}

#[tokio::test]
async fn path_traversal_is_found_through_a_file_url_when_the_name_must_start_with_file() {
    let (got, ..) = found(
        &["active-path-traversal"],
        Strength::Medium,
        &["/include?page=file1.php", "/include-safe?page=file1.php"],
    )
    .await;
    assert_eq!(got, want("active-path-traversal", "/include", "query:page"));
}

#[tokio::test]
async fn open_redirect_is_found_when_the_target_must_still_contain_the_apps_own_path() {
    let (got, ..) = found(
        &["active-open-redirect"],
        Strength::Medium,
        &["/go-contains?url=/app/home", "/go-safe?url=/app/home"],
    )
    .await;
    assert_eq!(got, want("active-open-redirect", "/go-contains", "query:url"));
}

/// A cookie the application hands out only in answer to a form post, and reads on the page next to that form (DVWA's
/// blind SQL injection reads an `id` cookie its popup sets): the scan posts the form once, keeps the cookie it
/// gets, and tests it on the pages of the same folder. The safe twin keeps only the digits.
#[tokio::test]
async fn a_cookie_only_a_form_post_sets_is_tested_on_the_pages_beside_it() {
    let (got, ..) = found(
        &["active-sqli-boolean"],
        Strength::Medium,
        &[
            "POST /lab/set id=",
            "/lab/view",
            "POST /lab-safe/set id=",
            "/lab-safe/view",
        ],
    )
    .await;
    assert_eq!(got, want("active-sqli-boolean", "/lab/view", "cookie:id"));
}

/// An error page that prints the path it was sent, percent-encoded, differs between the two probes of the file-open
/// check only in what they say: that is not a file opening.
#[tokio::test]
async fn an_error_page_that_prints_the_encoded_path_is_not_a_file_that_opens() {
    let (got, ..) = found(&["active-path-traversal"], Strength::Medium, &["/echo404/thing"]).await;
    assert!(got.is_empty(), "{got:?}");
}

/// An order tracker that answers with the id it was given cut down to its letters and digits repeats the probe in a
/// form that is not the probe: the two answers differ only in what they say, which is not a file opening.
#[tokio::test]
async fn an_answer_that_repeats_only_the_letters_and_digits_of_the_path_is_not_a_file_that_opens() {
    let (got, ..) = found(&["active-path-traversal"], Strength::Medium, &["/track/42"]).await;
    assert!(got.is_empty(), "{got:?}");
}

/// A search whose query closes a quote and two brackets and needs a comment to end (Juice Shop's product search): the
/// plain `AND 1=1` forms break its syntax and the page answers "no products" for them, so only a comment-terminated
/// form shows the difference. The safe twin doubles the quotes.
#[tokio::test]
async fn boolean_sqli_is_found_in_a_query_that_needs_its_brackets_closed_and_a_comment() {
    let (got, ..) = found(
        &["active-sqli-boolean"],
        Strength::Medium,
        &["/products?q=", "/products-safe?q="],
    )
    .await;
    assert_eq!(got, want("active-sqli-boolean", "/products", "query:q"));
}

/// A server that drops a cookie holding a raw space (as Java servers do) and percent-decodes the value before it
/// hands it to a shell: the injected command only arrives encoded.
#[tokio::test]
async fn command_injection_is_found_in_a_cookie_that_must_be_percent_encoded() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let raw = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Cookie: c="))
                    .filter(|v| !v.contains(' '))
                    .unwrap_or("none");
                let value = raw.replace("%20", " ").replace("%3B", ";");
                // With `/exec`, the value is the whole command, run without a shell.
                let out = if head.starts_with("GET /exec") {
                    match value.split(' ').collect::<Vec<_>>().as_slice() {
                        ["expr", a, "-", b] => {
                            Some(a.parse::<u64>().unwrap_or(0) - b.parse::<u64>().unwrap_or(0))
                        }
                        _ => None,
                    }
                } else {
                    value
                        .split_once(";echo $((")
                        .and_then(|(_, r)| r.split_once("))"))
                        .and_then(|(sum, _)| sum.split_once('*'))
                        .and_then(|(a, b)| Some(a.parse::<u64>().ok()? * b.parse::<u64>().ok()?))
                }
                .map_or_else(String::new, |p| p.to_string());
                let body = format!("done {out}");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    let targets: Vec<Target> = ["run", "exec"]
        .iter()
        .map(|p| Target {
            headers: vec![("Cookie".into(), "c=x".into())],
            ..get(format!("http://127.0.0.1:{port}/{p}"))
        })
        .collect();
    let opts = Options {
        checks: vec!["active-cmd-injection".into()],
        concurrency: 2,
        ..Options::default()
    };
    let r = scan(&engine(port), &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Vec<(&str, &str)> = r
        .findings
        .iter()
        .filter_map(|f| Some((f.url.rsplit('/').next()?, f.point.as_str())))
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [("exec", "cookie:c"), ("run", "cookie:c")],
        "{:?}",
        r.findings
    );
}

/// Three places a value reaches a shell or a process where `;` after it does nothing: inside single quotes, behind a
/// filter that lets a new line through, and as the whole command with no shell at all.
#[tokio::test]
async fn command_injection_is_found_inside_quotes_after_a_new_line_and_as_the_command_itself() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn decode(s: &str) -> String {
        let mut out = s.replace('+', " ");
        for (code, c) in [
            ("%20", " "),
            ("%0A", "\n"),
            ("%22", "\""),
            ("%24", "$"),
            ("%26", "&"),
            ("%27", "'"),
            ("%28", "("),
            ("%29", ")"),
            ("%2A", "*"),
            ("%2B", "+"),
            ("%2D", "-"),
            ("%3B", ";"),
            ("%7C", "|"),
        ] {
            out = out.replace(code, c);
        }
        out
    }
    fn product(cmd: &str) -> Option<String> {
        let (a, b) = cmd
            .strip_prefix("echo $((")?
            .split_once("))")?
            .0
            .split_once('*')?;
        Some((a.parse::<u64>().ok()? * b.parse::<u64>().ok()?).to_string())
    }
    fn run(path: &str, v: &str) -> Option<String> {
        match path {
            // sh -c "ping '$v'"
            "/quoted" => product(v.split_once("';")?.1),
            // sh -c "ping $v", with ; | & refused
            "/lines" if !v.contains([';', '|', '&']) && !v.contains("$(echo") => {
                product(v.split_once('\n')?.1)
            }
            // exec(v): split on spaces, no shell
            "/exec" => {
                let w: Vec<&str> = v.split(' ').collect();
                match w.as_slice() {
                    ["expr", a, "-", b] => {
                        Some((a.parse::<u64>().ok()? - b.parse::<u64>().ok()?).to_string())
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let value = decode(query.strip_prefix("c=").unwrap_or(""));
                let body = format!("done {}", run(path, &value).unwrap_or_default());
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    let targets: Vec<Target> = ["quoted", "lines", "exec"]
        .iter()
        .map(|p| get(format!("http://127.0.0.1:{port}/{p}?c=x")))
        .collect();
    let opts = Options {
        checks: vec!["active-cmd-injection".into()],
        concurrency: 2,
        ..Options::default()
    };
    let r = scan(&engine(port), &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Vec<&str> = r
        .findings
        .iter()
        .filter_map(|f| f.url.rsplit('/').next())
        .collect();
    got.sort_unstable();
    assert_eq!(got, ["exec", "lines", "quoted"], "{:?}", r.findings);
}

/// Time-based injection where the two older shapes do nothing: each path delays only for the text its database and
/// place in the query would run.
#[tokio::test]
async fn time_based_sqli_is_found_for_more_databases_and_places() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Whether the value `v`, put into the query of `path`, would make that database sleep.
    fn sleeps(path: &str, v: &str) -> bool {
        match path {
            // PostgreSQL through a driver that runs one statement
            "/pg-string" => v.starts_with("x' AND 1=(SELECT 1 FROM PG_SLEEP(2))--"),
            "/pg-number" => v.starts_with("7 AND 1=(SELECT 1 FROM PG_SLEEP(2))--"),
            "/mssql-number" => v.starts_with("7;WAITFOR DELAY '0:0:2'--"),
            "/oracle-string" => v.starts_with("x' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',2)--"),
            "/oracle-number" => v.starts_with("7 AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',2)--"),
            "/mysql-double" => v.starts_with("x\" AND SLEEP(2)--"),
            _ => false,
        }
    }
    fn decode(s: &str) -> String {
        let b = s.as_bytes();
        let (mut out, mut i) = (Vec::new(), 0);
        while i < b.len() {
            match b[i] {
                b'%' if i + 2 < b.len() => {
                    out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                    i += 2;
                }
                b'+' => out.push(b' '),
                c => out.push(c),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                if sleeps(path, &decode(query.strip_prefix("v=").unwrap_or(""))) {
                    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    let cases = [
        ("pg-string", "x"),
        ("pg-number", "7"),
        ("mssql-number", "7"),
        ("oracle-string", "x"),
        ("oracle-number", "7"),
        ("mysql-double", "x"),
        ("safe", "7"),
    ];
    let targets: Vec<Target> = cases
        .iter()
        .map(|(p, v)| get(format!("http://127.0.0.1:{port}/{p}?v={v}")))
        .collect();
    let opts = Options {
        checks: vec!["active-sqli-time".into()],
        concurrency: 8,
        ..Options::default()
    };
    let r = scan(&engine(port), &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Vec<&str> = r
        .findings
        .iter()
        .filter_map(|f| f.url.rsplit('/').next()?.split('?').next())
        .collect();
    got.sort_unstable();
    let mut want: Vec<&str> = cases.iter().map(|(p, _)| *p).filter(|p| *p != "safe").collect();
    want.sort_unstable();
    assert_eq!(got, want, "{:?}", r.findings);
}

/// `test_system` says the target may be changed: the checks that save data join the default ones. Naming checks
/// still runs only those.
#[tokio::test]
async fn a_test_system_also_gets_the_checks_that_save_data_unless_checks_are_named() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let t = Target {
        method: Some("POST".into()),
        body: Some("msg=hi".into()),
        ..get(format!("http://127.0.0.1:{port}/guestbook"))
    };
    for (test_system, checks, stored) in [
        (true, vec![], true),
        (false, vec![], false),
        (true, vec!["active-sqli-error".to_string()], false),
    ] {
        let opts = Options {
            checks: checks.clone(),
            test_system,
            ..Options::default()
        };
        let r = scan(
            &engine(port),
            &opts,
            std::slice::from_ref(&t),
            Arc::new(()),
            &Control::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            r.findings.iter().any(|f| f.check == "active-xss-stored"),
            stored,
            "test_system {test_system}, checks {checks:?}: {:?}",
            r.findings
        );
    }
}

#[tokio::test]
async fn nosql_operators_are_found_in_queries_and_json_and_not_in_the_twins() {
    let (got, ..) = found(
        &["active-nosqli"],
        Strength::Medium,
        &[
            "/members?name=sam",
            "/members-safe?name=sam",
            "/search?q=boat",
            "/about",
        ],
    )
    .await;
    assert_eq!(got, want("active-nosqli", "/members", "query:name"));
}

#[tokio::test]
async fn code_injection_is_found_and_not_by_a_calculator() {
    let (got, ..) = found(
        &["active-code-injection"],
        Strength::Medium,
        &["/eval?x=1", "/eval-safe?x=1", "/calc?x=1", "/search?q=boat"],
    )
    .await;
    assert_eq!(got, want("active-code-injection", "/eval", "query:x"));
}

#[tokio::test]
async fn remote_file_inclusion_is_found_when_the_data_runs_and_not_in_the_twin() {
    let (got, ..) = found(
        &["active-rfi"],
        Strength::Medium,
        &["/plugin?page=home", "/plugin-safe?page=home", "/search?q=boat"],
    )
    .await;
    assert_eq!(got, want("active-rfi", "/plugin", "query:page"));
}

#[tokio::test]
async fn nosql_operators_are_put_in_place_of_json_values() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let json = |path: &str| Target {
        method: Some("POST".into()),
        body: Some(r#"{"name":"sam"}"#.into()),
        content_type: Some("application/json".into()),
        ..get(format!("{base}{path}"))
    };
    let opts = Options {
        checks: vec!["active-nosqli".into()],
        ..Options::default()
    };
    let t = [json("/api/members"), json("/api/members-safe")];
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let got: Vec<&str> = r
        .findings
        .iter()
        .map(|f| f.url.strip_prefix(&base).unwrap())
        .collect();
    assert_eq!(got, ["/api/members"]);
}

/// Scans `(method, path, body)` with the CSRF check, sending `header` with every request. `(path, confidence)` of
/// each finding, sorted.
async fn forged(
    header: (&str, &str),
    test_system: bool,
    requests: &[(&str, &str, &str)],
) -> Vec<(String, String)> {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let targets: Vec<Target> = requests
        .iter()
        .map(|(method, path, body)| Target {
            method: Some((*method).into()),
            body: (!body.is_empty()).then(|| (*body).into()),
            content_type: (!body.is_empty()).then(|| {
                if body.starts_with('{') {
                    "application/json".into()
                } else {
                    "application/x-www-form-urlencoded".into()
                }
            }),
            ..get(format!("{base}{path}"))
        })
        .collect();
    let opts = Options {
        checks: vec!["active-csrf".into()],
        test_system,
        headers: vec![(header.0.into(), header.1.into())],
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &targets,
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    let mut got: Vec<(String, String)> = r
        .findings
        .iter()
        .map(|f| {
            (
                f.url
                    .trim_start_matches(&base)
                    .split('?')
                    .next()
                    .unwrap()
                    .to_string(),
                format!("{:?}", f.confidence),
            )
        })
        .collect();
    got.sort();
    got
}

const COOKIE: (&str, &str) = ("Cookie", "sid=abcdef0123456789");

const CHANGES: [(&str, &str, &str); 7] = [
    ("POST", "/settings/email", "email=a%40b.test"),
    ("POST", "/settings/email-origin", "email=a%40b.test"),
    (
        "POST",
        "/settings/email-token",
        "email=a%40b.test&csrf_token=abc123",
    ),
    ("POST", "/strict/email", "email=a%40b.test"),
    (
        "GET",
        "/settings/password?password_new=a&password_conf=a&Change=Change",
        "",
    ),
    // A login and a search: nothing of the signed-in user's changes.
    ("POST", "/login", "user=a&password=b"),
    ("GET", "/search?q=boat", ""),
];

#[tokio::test]
async fn a_change_with_no_token_and_a_cross_site_cookie_is_reported_and_not_the_twins() {
    let paths = |v: Vec<(String, String)>| v.into_iter().map(|(p, c)| format!("{p} {c}")).collect::<Vec<_>>();
    // Without a test system nothing is re-sent, so a server's own origin check cannot be seen.
    assert_eq!(
        paths(forged(COOKIE, false, &CHANGES).await),
        [
            "/settings/email Tentative",
            "/settings/email-origin Tentative",
            "/settings/password Tentative",
        ]
    );
    // Sent again from a foreign origin: accepted is firm, refused is not a finding.
    assert_eq!(
        paths(forged(COOKIE, true, &CHANGES).await),
        ["/settings/email Firm", "/settings/password Firm"]
    );
}

#[tokio::test]
async fn csrf_needs_a_cookie_login_and_a_request_another_site_can_send() {
    let bearer = ("Authorization", "Bearer abcdef0123456789");
    assert!(forged(bearer, true, &CHANGES).await.is_empty());
    let json = [("POST", "/settings/email", r#"{"email":"a@b.test"}"#)];
    assert!(forged(COOKIE, true, &json).await.is_empty());
}

const LOGIN_CHECKS: [&str; 3] = [
    "active-default-credentials",
    "active-user-enumeration",
    "active-no-lockout",
];

/// What a login scan is told: the second account's name, its own, and the headers it sends.
#[derive(Default, Clone, Copy)]
struct Who<'a> {
    second: Option<&'a str>,
    own: Option<&'a str>,
    cookie: Option<&'a str>,
}

/// Scans the login forms of one server with the three login checks. `check path` of each finding, sorted.
async fn login_findings(who: Who<'_>, paths: &[&str]) -> Vec<String> {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let targets: Vec<Target> = paths
        .iter()
        .map(|p| match p.strip_prefix("POST ") {
            Some(path) => Target {
                method: Some("POST".into()),
                body: Some("user=&pass=".into()),
                content_type: Some("application/x-www-form-urlencoded".into()),
                ..get(format!("{base}{path}"))
            },
            None => get(format!("{base}{p}")),
        })
        .collect();
    let opts = Options {
        checks: LOGIN_CHECKS.map(String::from).to_vec(),
        lockout_user: who.second.map(String::from),
        own_user: who.own.map(String::from),
        headers: who
            .cookie
            .map(|c| ("Cookie".to_string(), c.to_string()))
            .into_iter()
            .collect(),
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &targets,
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    let mut got: Vec<String> = r
        .findings
        .iter()
        .map(|f| {
            let path = f
                .url
                .trim_start_matches(&base)
                .split('?')
                .next()
                .unwrap()
                .to_string();
            format!("{} {path}", f.check)
        })
        .collect();
    got.sort();
    got
}

const CAROL: Who<'static> = Who {
    second: Some("carol"),
    own: None,
    cookie: None,
};

#[tokio::test]
async fn login_weaknesses_are_found_and_not_on_the_hardened_twin() {
    assert_eq!(
        login_findings(CAROL, &["POST /portal/login"]).await,
        [
            "active-default-credentials /portal/login",
            "active-no-lockout /portal/login",
            "active-user-enumeration /portal/login",
        ]
    );
    // A crawler also records the form without its button, which the page ignores.
    assert_eq!(
        login_findings(
            CAROL,
            &[
                "/portal/brute?username=&password=",
                "/portal/brute?username=&password=&Login=Login",
            ]
        )
        .await,
        [
            "active-default-credentials /portal/brute",
            "active-no-lockout /portal/brute"
        ]
    );
    for safe in ["POST /portal-safe/login", "/search?q=boat"] {
        assert_eq!(
            login_findings(CAROL, &[safe]).await,
            Vec::<String>::new(),
            "{safe}"
        );
    }
}

/// The lockout check locks accounts: it runs only for the second account it is given.
#[tokio::test]
async fn without_a_second_account_no_account_is_hammered() {
    let got = login_findings(Who::default(), &["POST /portal/login"]).await;
    assert!(!got.iter().any(|f| f.starts_with("active-no-lockout")), "{got:?}");
}

/// A short well-known password answered by a length rule is not a sign-in.
#[tokio::test]
async fn a_minimum_length_message_is_not_a_default_login() {
    let got = login_findings(Who::default(), &["POST /portal-short/login"]).await;
    assert_eq!(got, Vec::<String>::new());
}

/// A form that makes accounts looks like a login form, and trying it would create them.
#[tokio::test]
async fn an_add_user_form_is_not_tried() {
    let got = login_findings(CAROL, &["POST /portal/users"]).await;
    assert_eq!(got, Vec::<String>::new());
}

/// Wrong passwords for the account the scan is signed in as could lock it out.
#[tokio::test]
async fn the_scans_own_account_is_never_tried() {
    let who = Who {
        own: Some("Admin"),
        ..Who::default()
    };
    assert_eq!(
        login_findings(who, &["POST /portal/login"]).await,
        Vec::<String>::new()
    );
}

/// The attempt limits are for an account, so they cannot start again with every form that signs in to it.
#[tokio::test]
async fn one_login_form_of_a_server_is_tried() {
    let got = login_findings(CAROL, &["POST /portal/login", "POST /portal2/login"]).await;
    assert_eq!(got.len(), 3, "{got:?}");
}

/// A login page that sends a signed-in visitor away is tried as a visitor.
#[tokio::test]
async fn a_login_is_tried_without_the_scans_session() {
    let who = Who {
        cookie: Some("sid=abcdef0123456789"),
        ..Who::default()
    };
    let got = login_findings(who, &["POST /portal-away/login"]).await;
    assert_eq!(got, ["active-default-credentials /portal-away/login"]);
}

#[tokio::test]
async fn a_stale_token_answer_is_not_a_missing_lockout() {
    let got = login_findings(CAROL, &["POST /portal-stale/login"]).await;
    assert_eq!(got, Vec::<String>::new());
}

/// A refusal can be one line of a large page that is otherwise the same.
#[tokio::test]
async fn a_forged_request_refused_inside_the_page_is_not_reported() {
    let got = forged(
        COOKIE,
        true,
        &[("POST", "/settings/email-inline", "email=a%40b.test")],
    )
    .await;
    assert_eq!(got, []);
}

/// A visitor's own session cookie is not a login.
#[tokio::test]
async fn a_scan_that_is_not_signed_in_reports_no_forgery() {
    let got = forged(
        ("X-Test", "1"),
        true,
        &[("POST", "/settings/email", "email=a%40b.test")],
    )
    .await;
    assert_eq!(got, []);
}

/// When no visit shows how the session cookie is set, an accepted request is not proof a browser would send it.
#[tokio::test]
async fn an_unseen_samesite_stays_tentative() {
    let got = forged(COOKIE, true, &[("POST", "/quiet/email", "email=a%40b.test")]).await;
    assert_eq!(got, [("/quiet/email".to_string(), "Tentative".to_string())]);
}

/// A login form with an anti-forgery token is tried with a fresh one, or every attempt would be refused alike.
#[tokio::test]
async fn a_login_behind_an_anti_forgery_token_is_still_tried() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let target = Target {
        method: Some("POST".into()),
        body: Some("csrf_token=stale&user=&pass=".into()),
        content_type: Some("application/x-www-form-urlencoded".into()),
        headers: vec![("Cookie".into(), "psid=abc".into())],
        ..get(format!("{base}/portal-token/login"))
    };
    let opts = Options {
        checks: vec!["active-default-credentials".into()],
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &[target],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    assert_eq!(r.findings[0].payload, "admin / admin");
}

/// A `SameSite=Lax` cookie is still sent when another site sends its visitor to a `GET` address.
#[tokio::test]
async fn a_lax_cookie_protects_a_post_and_not_a_get() {
    let got = forged(
        ("Cookie", "sid=abc"),
        true,
        &[
            ("POST", "/lax/email", "email=a%40b.example"),
            ("GET", "/lax/password?password_new=&password_conf=", ""),
            (
                "GET",
                "/lax/password?password_new=&password_conf=&Change=Change",
                "",
            ),
        ],
    )
    .await;
    assert_eq!(got, [("/lax/password".to_string(), "Firm".to_string())]);
}

#[tokio::test]
async fn risky_methods_and_open_consoles_are_reported_once_and_not_their_lookalikes() {
    let checks = ["active-http-methods", "active-exposed-console"];
    let scanned = |exposed: bool| async move {
        let tb = bosun_testbed::start_with_consoles("127.0.0.1:0", exposed)
            .await
            .unwrap();
        let base = format!("http://127.0.0.1:{}", tb.addr.port());
        let t = vec![get(format!("{base}/about")), get(format!("{base}/search?q=boat"))];
        let opts = Options {
            checks: checks.iter().map(|c| (*c).to_string()).collect(),
            ..Options::default()
        };
        let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
            .await
            .unwrap();
        let mut got: Vec<(String, String)> = r
            .findings
            .iter()
            .map(|f| (f.check.clone(), f.point.clone()))
            .collect();
        got.sort();
        (got, tb.hits())
    };
    let (got, hits) = scanned(true).await;
    let pair = |c: &str, p: &str| (c.to_string(), p.to_string());
    assert_eq!(
        got,
        vec![
            pair("active-exposed-console", "console:apache-status"),
            pair("active-exposed-console", "console:h2"),
            pair("active-exposed-console", "console:phpmyadmin"),
            pair("active-exposed-console", "console:prometheus"),
            pair("active-exposed-console", "console:spring-env"),
            pair("active-http-methods", "methods:trace"),
            pair("active-http-methods", "methods:webdav"),
        ]
    );
    // Once per host, and nothing that could change anything.
    assert_eq!(
        hits.iter().filter(|h| h.starts_with("TRACE ")).count(),
        1,
        "{hits:?}"
    );
    assert!(
        !hits
            .iter()
            .any(|h| h.starts_with("PUT ") || h.starts_with("DELETE "))
    );
    let (got, _) = scanned(false).await;
    assert!(got.is_empty(), "{got:?}");
}

#[tokio::test]
async fn session_ids_that_count_up_are_reported_and_scattered_ones_are_not() {
    let (got, r, tb) = found(&["active-predictable-session"], Strength::Medium, &["/ticket"]).await;
    assert_eq!(got, want("active-predictable-session", "/ticket", "cookie:sid"));
    assert!(r.requests <= 25, "{}", r.requests);
    // Once per host: the same cookie from a second page is not sampled again.
    drop(tb);
    let (got, ..) = found(
        &["active-predictable-session"],
        Strength::Medium,
        &["/ticket-safe"],
    )
    .await;
    assert!(got.is_empty(), "{got:?}");
    let (got, r, _) = found(&["active-predictable-session"], Strength::Medium, &["/about"]).await;
    assert!(got.is_empty() && r.requests <= 2, "{got:?} {}", r.requests);
}

#[tokio::test]
async fn includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins() {
    for (check, flawed, safe, point) in [
        ("active-ssi", "/ssi?x=sam", "/ssi-safe?x=sam", "query:x"),
        ("active-el-injection", "/el?x=sam", "/el-safe?x=sam", "query:x"),
        (
            "active-xslt",
            "/transform?style=a",
            "/transform-safe?style=a",
            "query:style",
        ),
        (
            "active-parameter-pollution",
            "/link?from=home",
            "/link-safe?from=home",
            "query:from",
        ),
        (
            "active-mail-injection",
            "/mail?email=a@b.test",
            "/mail-safe?email=a@b.test",
            "query:email",
        ),
        (
            "active-csv-injection",
            "/export?name=sam",
            "/export-safe?name=sam",
            "query:name",
        ),
    ] {
        let (got, ..) = found(&[check], Strength::Medium, &[flawed, safe]).await;
        assert_eq!(
            got,
            want(check, flawed.split('?').next().unwrap(), point),
            "{check}"
        );
    }
}

/// The new probes go only where they could work: nothing extra for a value the page never shows, a name that has
/// nothing to do with mail or stylesheets, or an answer that is not a CSV download.
#[tokio::test]
async fn probes_for_output_flaws_are_not_spent_where_they_cannot_work() {
    let checks = [
        "active-ssi",
        "active-el-injection",
        "active-xslt",
        "active-parameter-pollution",
        "active-mail-injection",
        "active-csv-injection",
    ];
    let (got, _, tb) = found(&checks, Strength::Medium, &["/about?id=1"]).await;
    assert!(got.is_empty(), "{got:?}");
    let sent = tb.hits().iter().filter(|h| h.contains("/about?")).count();
    // The scan's own read of the page, one look for the value coming back, one at the page's type.
    assert!(sent <= 3, "{sent}: {:?}", tb.hits());
}

#[tokio::test]
async fn a_field_that_grants_rights_is_reported_when_the_request_can_set_it() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let t: Vec<Target> = ["/api/account", "/api/account-safe"]
        .iter()
        .map(|path| Target {
            method: Some("POST".into()),
            body: Some(r#"{"name":"a"}"#.into()),
            content_type: Some("application/json".into()),
            ..get(format!("{base}{path}"))
        })
        .collect();
    let opts = Options {
        checks: vec!["active-mass-assignment".into()],
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Vec<(&str, &str)> = r
        .findings
        .iter()
        .map(|f| (f.url.strip_prefix(&base).unwrap(), f.point.as_str()))
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        vec![("/api/account", "field:isAdmin"), ("/api/account", "field:role")]
    );
}

/// Scan the testbed's `(method, path, form body)` targets with one check.
async fn form_findings(check: &str, test_system: bool, targets: &[(&str, &str, &str)]) -> Found {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let t: Vec<Target> = targets
        .iter()
        .map(|(method, path, body)| Target {
            method: Some((*method).into()),
            body: (!body.is_empty()).then(|| (*body).into()),
            content_type: (!body.is_empty()).then(|| "application/x-www-form-urlencoded".into()),
            ..get(format!("{base}{path}"))
        })
        .collect();
    let opts = Options {
        checks: vec![check.into()],
        test_system,
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Found = r
        .findings
        .iter()
        .map(|f| {
            let path = f.url.strip_prefix(&base).unwrap().to_string();
            (f.check.clone(), path, f.point.clone())
        })
        .collect();
    got.sort();
    got
}

#[tokio::test]
async fn a_saved_formula_is_found_in_the_download_and_only_saved_on_a_test_system() {
    let targets = [
        ("POST", "/contacts", "name=sam"),
        ("GET", "/contacts/export", ""),
        ("POST", "/contacts-safe", "name=sam"),
        ("GET", "/contacts-safe/export", ""),
    ];
    assert!(
        form_findings("active-csv-injection", false, &targets)
            .await
            .is_empty()
    );
    assert_eq!(
        form_findings("active-csv-injection", true, &targets).await,
        want("active-csv-injection", "/contacts", "form:name")
    );
}

#[tokio::test]
async fn a_form_that_takes_a_field_it_does_not_offer_is_found_by_reading_the_record_back() {
    let got = form_findings(
        "active-mass-assignment",
        false,
        &[
            ("POST", "/api/preferences", "name=alice"),
            ("POST", "/api/preferences-safe", "name=alice"),
        ],
    )
    .await;
    assert_eq!(
        got,
        want("active-mass-assignment", "/api/preferences", "field:isAdmin")
    );
}
