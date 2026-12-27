#![allow(clippy::unwrap_used)]
//! Drives a real Chromium-family browser against a tiny local site. Skips (passes, with a note) when no browser
//! is available: set `BOSUN_BROWSER`, or have chromium/chrome on `PATH`, or a Playwright download in
//! `~/.cache/ms-playwright`.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bosun_browser::crawl::{Options, crawl_recorded};
use bosun_browser::engine::GatePolicy;
use bosun_browser::engine::{BrowserError, RequestPolicy};
use bosun_browser::launch::{LaunchConfig, Pins, ProcessEngine};
use bosun_browser::pool::Pool;
use bosun_crawl::Stop;
use bosun_scope::{Gate, Resolver, RuleSpec, Scope, ScopeSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn find_browser() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("BOSUN_BROWSER").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    for dir in std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default()
    {
        for n in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "chrome-headless-shell",
        ] {
            let p = dir.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let pw = PathBuf::from(std::env::var_os("HOME")?).join(".cache/ms-playwright");
    let mut found: Vec<PathBuf> = std::fs::read_dir(pw)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("chromium"))
        })
        .flat_map(|d| {
            [
                d.join("chrome-headless-shell-linux64/chrome-headless-shell"),
                d.join("chrome-linux64/chrome"),
                d.join("chrome-linux/chrome"),
            ]
        })
        .filter(|p| p.is_file())
        .collect();
    found.sort();
    found.pop()
}

#[derive(Debug)]
struct Fixed;
impl Resolver for Fixed {
    fn resolve(&self, host: &str, _: u16) -> std::io::Result<Vec<IpAddr>> {
        if host == "app.test" {
            Ok(vec!["127.0.0.1".parse().unwrap()])
        } else {
            Err(std::io::Error::other("no such host"))
        }
    }
}

async fn serve() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = match path.as_str() {
                    "/" => {
                        "<html><title>home</title><body><script>\
                         var a=document.createElement('a');a.href='/built-by-script';a.textContent='x';\
                         document.body.appendChild(a);\
                         var r=document.createElement('a');r.href='#/shop';r.textContent='shop';\
                         document.body.appendChild(r);fetch('/data.json');</script></body></html>"
                    }
                    "/data.json" => "{\"ok\":true}",
                    "/change-password" => {
                        "<html><title>change</title><body><form><input type=password name=new>\
                         <input type=password name=conf><button>Change</button></form></body></html>"
                    }
                    "/built-by-script" => "<html><title>script</title><body>ok</body></html>",
                    _ => "<html><title>other</title></html>",
                };
                let ct = if path == "/data.json" {
                    "application/json"
                } else {
                    "text/html"
                };
                let r = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(r.as_bytes()).await;
            });
        }
    });
    port
}

struct Open;
impl RequestPolicy for Open {
    fn check(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

fn gate() -> Gate {
    Gate::with_resolver(
        Scope::compile(ScopeSpec {
            include: vec![RuleSpec {
                host: "app.test".into(),
                // The test site is on loopback.
                allow_private: true,
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap(),
        Box::new(Fixed),
    )
}

fn clean_env() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    ["PATH", "HOME", "TMPDIR", "LANG"]
        .iter()
        .filter_map(|k| std::env::var_os(k).map(|v| ((*k).into(), v)))
        .collect()
}

/// The sandbox may be unavailable where tests run (containers, AppArmor); the test site is on loopback, so try
/// again without it rather than fail.
async fn start(bin: &PathBuf, pins: Pins) -> Option<Pool<ProcessEngine>> {
    for sandbox in [true, false] {
        let mut cfg = LaunchConfig::new(bin, clean_env(), pins.clone());
        cfg.sandbox = sandbox;
        cfg.local_network = true;
        cfg.cdp.settle = Duration::from_millis(300);
        let pool = Pool::new(ProcessEngine::new(cfg), 2);
        match pool.page(Arc::new(Open)).await {
            Ok(p) => {
                drop(p);
                return Some(pool);
            }
            Err(BrowserError::Launch(e)) => eprintln!("launch (sandbox {sandbox}) failed: {e}"),
            Err(e) => panic!("{e}"),
        }
    }
    None
}

#[tokio::test]
async fn crawls_script_built_links_and_resolves_only_what_the_gate_approved() {
    let Some(bin) = find_browser() else {
        eprintln!("skipped: no Chromium-family browser found (set BOSUN_BROWSER)");
        return;
    };
    let port = serve().await;
    let gate = gate();
    let pins = tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || Pins::resolve(&gate, &[format!("http://app.test:{port}/")])
    })
    .await
    .unwrap();
    assert_eq!(pins.pins.len(), 1, "{:?}", pins.refused);

    let Some(pool) = start(&bin, pins).await else {
        eprintln!("skipped: the browser would not start here");
        return;
    };

    // Regression (DNS rebinding): the name the gate approved resolves, to the approved address only...
    let mut p = pool.page(Arc::new(Open)).await.unwrap();
    let snap = p.navigate(&format!("http://app.test:{port}/")).await.unwrap();
    assert_eq!(snap.title, "home");
    // ...and any other name does not, even one the system resolves (`localhost`) and even though the page is
    // right there and the policy lets everything through. Without `--host-resolver-rules` this succeeds.
    let err = p.navigate(&format!("http://localhost:{port}/")).await;
    assert!(err.is_err(), "localhost resolved: {err:?}");
    drop(p);

    // The crawl finds the link the script built.
    let opts = Options {
        start: vec![format!("http://app.test:{port}/")],
        max_depth: 2,
        max_pages: 10,
        concurrency: 2,
        submit_get_forms: false,
        submit_forms: false,
        headers: Vec::new(),
        exclude: Vec::new(),
    };
    let told = std::sync::Mutex::new(Vec::new());
    let report = crawl_recorded(
        &pool,
        &gate,
        Arc::new(GatePolicy::new(gate.clone())),
        &opts,
        &Stop::new(),
        &|_| {},
        &|o| told.lock().unwrap().push(o.clone()),
    )
    .await
    .unwrap();
    let urls: Vec<&str> = report.pages.iter().map(|p| p.url.as_str()).collect();
    assert!(
        urls.contains(&format!("http://app.test:{port}/built-by-script").as_str()),
        "{urls:?} {:?}",
        report.pages
    );
    // A route in the fragment is a page of its own, and the page has its status and size.
    assert!(
        urls.contains(&format!("http://app.test:{port}/#/shop").as_str()),
        "{urls:?}"
    );
    let home = &report.pages[0];
    assert_eq!(home.status, Some(200), "{home:?}");
    assert!(home.bytes > 0, "{home:?}");
    // What the page fetched on its own is reported with its status and decoded body.
    let told = told.into_inner().unwrap();
    let data = told
        .iter()
        .find(|o| o.url.ends_with("/data.json"))
        .expect("the script's request");
    assert_eq!(
        (data.status, data.body.as_slice()),
        (Some(200), b"{\"ok\":true}".as_slice())
    );
    assert!(
        report.pages.iter().all(|p| p.error.is_none()),
        "{:?}",
        report.pages
    );

    // Idle browsers are stopped.
    pool.shutdown().await;
    assert!(!pool.running());
}

/// A form of password boxes only is a change of password: two matching values would change it.
#[tokio::test]
async fn a_script_free_change_password_form_is_filled_with_two_different_values() {
    let Some(bin) = find_browser() else {
        eprintln!("skipped: no Chromium-family browser found (set BOSUN_BROWSER)");
        return;
    };
    let port = serve().await;
    let gate = gate();
    let url = format!("http://app.test:{port}/change-password");
    let pins = tokio::task::spawn_blocking({
        let (gate, url) = (gate.clone(), url.clone());
        move || Pins::resolve(&gate, &[url])
    })
    .await
    .unwrap();
    let Some(pool) = start(&bin, pins).await else {
        eprintln!("skipped: the browser would not start here");
        return;
    };
    let mut p = pool.page(Arc::new(Open)).await.unwrap();
    let sent = p.submit_forms(&url, &Default::default()).await.unwrap();
    assert!(
        sent.iter().any(|o| o
            .url
            .ends_with("/change-password?new=Bosun-Test-1&conf=Bosun-Test-2")),
        "{:?}",
        sent.iter().map(|o| &o.url).collect::<Vec<_>>()
    );
    drop(p);
    pool.shutdown().await;
}

/// Buttons are clicked on a fresh load each, and what they send is reported: not the ones that look destructive, and
/// a confirmation is declined.
#[tokio::test]
async fn buttons_are_clicked_and_their_requests_reported_but_not_destructive_ones() {
    let Some(bin) = find_browser() else {
        eprintln!("skipped: no Chromium-family browser found (set BOSUN_BROWSER)");
        return;
    };
    let bed = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://app.test:{}/clicks", bed.addr.port());
    let gate = gate();
    let pins = tokio::task::spawn_blocking({
        let (gate, url) = (gate.clone(), url.clone());
        move || Pins::resolve(&gate, &[url])
    })
    .await
    .unwrap();
    let Some(pool) = start(&bin, pins).await else {
        eprintln!("skipped: the browser would not start here");
        return;
    };
    let mut p = pool.page(Arc::new(Open)).await.unwrap();
    let sent = p.submit_forms(&url, &Default::default()).await.unwrap();
    let paths: Vec<&str> = sent
        .iter()
        .filter_map(|o| o.url.split_once("/clicks/").map(|x| x.1))
        .collect();
    for want in ["save", "details", "panel", "after-alert"] {
        assert!(paths.contains(&want), "{want}: {paths:?}");
    }
    for never in [
        "delete",
        "logout",
        "confirmed",
        "form",
        "checkout",
        "payment",
        "deposit",
    ] {
        assert!(!paths.contains(&never), "{never}: {paths:?}");
    }
    let save = sent.iter().find(|o| o.url.ends_with("/clicks/save")).unwrap();
    assert_eq!(save.post_data.as_deref(), Some("secretName=bosun"));
    drop(p);
    pool.shutdown().await;
}

/// A button that two pages showed to send nothing new is not clicked on the pages after them; one that sends
/// something new each time is clicked on every page.
#[tokio::test]
async fn a_button_that_stays_silent_on_two_pages_is_not_clicked_again() {
    let Some(bin) = find_browser() else {
        eprintln!("skipped: no Chromium-family browser found (set BOSUN_BROWSER)");
        return;
    };
    let bed = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://app.test:{}/toolbar", bed.addr.port());
    let gate = gate();
    let pins = tokio::task::spawn_blocking({
        let (gate, url) = (gate.clone(), url.clone());
        move || Pins::resolve(&gate, &[url])
    })
    .await
    .unwrap();
    let Some(pool) = start(&bin, pins).await else {
        eprintln!("skipped: the browser would not start here");
        return;
    };
    let opts = Options {
        start: vec![url],
        max_depth: 1,
        max_pages: 10,
        concurrency: 1,
        submit_forms: true,
        ..Options::default()
    };
    let told = std::sync::Mutex::new(Vec::new());
    crawl_recorded(
        &pool,
        &gate,
        Arc::new(GatePolicy::new(gate.clone())),
        &opts,
        &Stop::new(),
        &|_| {},
        &|o| told.lock().unwrap().push(o.url.clone()),
    )
    .await
    .unwrap();
    let told = told.into_inner().unwrap();
    let count = |end: &str| told.iter().filter(|u| u.ends_with(end)).count();
    // Sent once as something new, then silent on the two pages that follow, and not on the fourth.
    assert_eq!(count("/toolbar/ping"), 3, "{told:?}");
    assert_eq!(count("/data"), 4, "{told:?}");
    pool.shutdown().await;
}

/// DOM XSS against the testbed's pages in the real browser: the injected script sees the sinks, and the payloads
/// run there. The safe twins have nothing.
#[tokio::test]
async fn dom_xss_finds_the_sinks_the_testbed_plants_and_not_their_safe_twins() {
    use bosun_browser::domxss::{Limits, Source, scan_url};

    let Some(bin) = find_browser() else {
        eprintln!("skipped: no Chromium-family browser found (set BOSUN_BROWSER)");
        return;
    };
    let bed = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = bed.addr.port();
    let gate = gate();
    let pins = tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || Pins::resolve(&gate, &[format!("http://app.test:{port}/")])
    })
    .await
    .unwrap();
    let Some(pool) = start(&bin, pins).await else {
        eprintln!("skipped: the browser would not start here");
        return;
    };
    let scan = |path: &str| {
        let (pool, url) = (pool.clone(), format!("http://app.test:{port}{path}"));
        async move {
            scan_url(&pool, Arc::new(Open), &url, &[], 11, Limits::default(), &|| false)
                .await
                .xss
        }
    };

    // A page behind a login is reached with the scan's cookie, and not without it.
    assert!(scan("/dom/private-query?q=x").await.is_empty());
    let cookie = [("Cookie".to_string(), "s=1".to_string())];
    let url = format!("http://app.test:{port}/dom/private-query?q=x");
    let private = scan_url(
        &pool,
        Arc::new(Open),
        &url,
        &cookie,
        11,
        Limits::default(),
        &|| false,
    )
    .await
    .xss;
    assert_eq!(private.len(), 1, "{private:?}");
    assert!(private[0].proven, "{private:?}");

    let hash = scan("/dom/hash").await;
    assert_eq!(hash.len(), 1, "{hash:?}");
    assert_eq!(
        (hash[0].source.clone(), hash[0].sink.as_str()),
        (Source::Fragment, "innerHTML")
    );
    assert!(hash[0].proven, "{hash:?}");

    let query = scan("/dom/query?q=x").await;
    assert_eq!(query.len(), 1, "{query:?}");
    assert_eq!(
        (query[0].source.clone(), query[0].sink.as_str()),
        (Source::Query("q".into()), "document.write")
    );
    assert!(query[0].proven, "{query:?}");

    let select = scan("/dom/select?q=x").await;
    assert_eq!(select.len(), 1, "{select:?}");
    assert!(select[0].proven, "{select:?}");

    let route = scan("/dom/route#/search?q=1").await;
    assert_eq!(route.len(), 1, "{route:?}");
    assert_eq!(
        (route[0].source.clone(), route[0].sink.as_str()),
        (Source::HashQuery("q".into()), "innerHTML")
    );
    assert!(route[0].proven, "{route:?}");

    let name = scan("/dom/name").await;
    assert_eq!(name.len(), 1, "{name:?}");
    assert_eq!(
        (name[0].source.clone(), name[0].sink.as_str()),
        (Source::WindowName, "eval")
    );
    assert!(name[0].proven, "{name:?}");

    let message = scan("/dom/message").await;
    assert_eq!(message.len(), 1, "{message:?}");
    assert_eq!(
        (message[0].source.clone(), message[0].sink.as_str()),
        (Source::Message, "innerHTML")
    );
    assert!(message[0].proven, "{message:?}");

    let referrer = scan("/dom/referrer").await;
    assert_eq!(referrer.len(), 1, "{referrer:?}");
    assert_eq!(referrer[0].source, Source::Referrer);
    assert!(referrer[0].proven, "{referrer:?}");

    let encoded = scan("/dom/referrer-safe").await;
    assert!(encoded.iter().all(|f| !f.proven), "{encoded:?}");

    let links = scan_url(
        &pool,
        Arc::new(Open),
        &format!("http://app.test:{port}/dom/links"),
        &[],
        11,
        Limits::default(),
        &|| false,
    )
    .await;
    assert_eq!(links.openers, ["http://other.test/with-opener"], "{links:?}");

    for safe in [
        "/dom/message-safe",
        "/dom/hash-safe",
        "/dom/query-safe?q=x",
        "/dom/name-safe",
        "/dom/route-safe#/search?q=1",
    ] {
        let f = scan(safe).await;
        assert!(f.is_empty(), "{safe}: {f:?}");
    }
    pool.shutdown().await;
}

/// Client-side desync in the real browser: the vulnerable testbed server answers the POST without reading its body,
/// and the browser's next request on that connection gets the answer to the smuggled one. The twin reads it.
#[tokio::test]
async fn client_side_desync_finds_the_server_that_leaves_the_body_and_not_its_twin() {
    use bosun_browser::desync::scan_url;

    let Some(bin) = find_browser() else {
        eprintln!("skipped: no Chromium-family browser found (set BOSUN_BROWSER)");
        return;
    };
    let bad = bosun_testbed::start_desync(true).await.unwrap();
    let good = bosun_testbed::start_desync(false).await.unwrap();
    let (bp, gp) = (bad.addr.port(), good.addr.port());
    let gate = gate();
    let pins = tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || {
            Pins::resolve(
                &gate,
                &[format!("http://app.test:{bp}/"), format!("http://app.test:{gp}/")],
            )
        }
    })
    .await
    .unwrap();
    let Some(pool) = start(&bin, pins).await else {
        eprintln!("skipped: the browser would not start here");
        return;
    };
    let found = scan_url(
        &pool,
        Arc::new(Open),
        &format!("http://app.test:{bp}/app"),
        &[],
        3,
    )
    .await
    .unwrap()
    .expect("the vulnerable server shows the desync");
    assert_eq!(
        (found.baseline_status, found.poisoned_status),
        (200, 404),
        "{found:?}"
    );
    let twin = scan_url(
        &pool,
        Arc::new(Open),
        &format!("http://app.test:{gp}/app"),
        &[],
        4,
    )
    .await
    .unwrap();
    assert!(twin.is_none(), "{twin:?}");
    pool.shutdown().await;
}
