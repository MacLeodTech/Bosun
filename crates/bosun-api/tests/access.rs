//! Access control in a scan: what a visitor and a second account can reach of what the scan's login was shown.
#![allow(clippy::unwrap_used)]
mod common;

use std::time::Duration;

use common::{Stack, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};

struct Ctx {
    s: Stack,
    c: reqwest::Client,
    csrf: String,
    base: String,
    _tb: bosun_testbed::Testbed,
}

impl Ctx {
    async fn new() -> Self {
        let s = stack(true).await;
        let (c, csrf) = s.admin().await;
        let r = c
            .put(s.url("/scope"))
            .header("x-csrf-token", &csrf)
            .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
        let base = format!("http://127.0.0.1:{}", tb.addr.port());
        Self {
            s,
            c,
            csrf,
            base,
            _tb: tb,
        }
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let r = self
            .c
            .post(self.s.url(path))
            .header("x-csrf-token", &self.csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Value {
        self.c
            .get(self.s.url(path))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn ended(&self, path: &str) -> Value {
        for _ in 0..600 {
            let v = self.get(path).await;
            if !matches!(v["state"].as_str(), Some("running" | "queued" | "paused")) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{path} did not end");
    }

    async fn sign_in(&self, user: &str) -> String {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let r = http
            .post(format!("{}/login", self.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("user={user}&pass={user}pw"))
            .send()
            .await
            .unwrap();
        let cookie = r.headers()["set-cookie"].to_str().unwrap();
        format!("Cookie: {}", cookie.split(';').next().unwrap())
    }

    async fn crawl(&self, headers: &[&str], max_pages: u32) -> u64 {
        let start = [format!("{}/app", self.base), format!("{}/login", self.base)];
        let (st, v) = self
            .post(
                "/crawl/crawls",
                json!({ "start": start, "max_depth": 2, "max_pages": max_pages, "headers": headers }),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let id = v["id"].as_u64().unwrap();
        self.ended(&format!("/crawl/crawls/{id}")).await;
        id
    }

    async fn scan(&self, body: Value) -> Value {
        let (st, v) = self.post("/scan/scans", body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let id = v["id"].as_u64().unwrap();
        let d = self.ended(&format!("/scan/scans/{id}")).await;
        assert_eq!(d["state"], "done", "{d}");
        d
    }
}

const ACCESS: [&str; 2] = ["active-missing-auth", "active-broken-access"];

/// `check path confidence` for every finding, sorted.
fn found(d: &Value, base: &str) -> Vec<String> {
    let mut out: Vec<String> = d["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {} {}",
                f["check"].as_str().unwrap(),
                f["url"].as_str().unwrap().trim_start_matches(base),
                f["confidence"].as_str().unwrap()
            )
        })
        .collect();
    out.sort();
    out
}

#[tokio::test]
async fn a_signed_in_scan_reports_what_a_visitor_and_a_second_account_can_reach() {
    let x = Ctx::new().await;
    let (a, b) = (x.sign_in("alice").await, x.sign_in("bob").await);
    let (ca, cv, cb) = (
        x.crawl(&[&a], 30).await,
        x.crawl(&[], 30).await,
        x.crawl(&[&b], 30).await,
    );
    let body = |marker: Option<&str>| {
        json!({
            "from_crawl": ca, "checks": ACCESS, "headers": [a],
            "access": { "visitor_crawl": cv, "other_crawl": cb, "other_headers": [b], "owner_marker": marker },
        })
    };
    let d = x.scan(body(Some("alice"))).await;
    // Not the safe twins, the public help page, the page that answers any number or the login page.
    assert_eq!(
        found(&d, &x.base),
        [
            "active-broken-access /app/orders/1 firm",
            "active-broken-access /app/staff tentative",
            "active-missing-auth /app/report firm",
        ],
        "{d}"
    );
    assert!(d["access"]["warnings"].as_array().unwrap().is_empty(), "{d}");
    // Both sides of each finding are flows: the one it carries and the owner's, named in the detail.
    for f in d["results"].as_array().unwrap() {
        let other = f["flow_id"].as_i64().unwrap();
        let detail = f["detail"].as_str().unwrap();
        let own: i64 = detail
            .split("flow #")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no flow in {detail}"));
        assert_ne!(own, other);
        for id in [own, other] {
            assert!(x.get(&format!("/flows/{id}")).await.is_object());
        }
    }
    assert!(x.get("/audit").await.to_string().contains("access checks"));
    // Without a marker nothing says whose data the answer holds.
    let d = x.scan(body(None)).await;
    assert_eq!(
        found(&d, &x.base),
        [
            "active-broken-access /app/orders/1 tentative",
            "active-broken-access /app/staff tentative",
            "active-missing-auth /app/report tentative",
        ]
    );
}

#[tokio::test]
async fn a_second_account_whose_crawl_cannot_be_trusted_is_not_compared() {
    let x = Ctx::new().await;
    let a = x.sign_in("alice").await;
    let (ca, cv) = (x.crawl(&[&a], 30).await, x.crawl(&[], 30).await);
    let gone = "Cookie: sid=nobody";
    let short = x.crawl(&[&x.sign_in("bob").await], 1).await;
    for (cb, why) in [(x.crawl(&[gone], 30).await, "session"), (short, "page limit")] {
        let d = x
            .scan(json!({
                "from_crawl": ca, "checks": ACCESS, "headers": [a],
                "access": { "visitor_crawl": cv, "other_crawl": cb, "other_headers": [gone] },
            }))
            .await;
        assert_eq!(
            found(&d, &x.base),
            ["active-missing-auth /app/report tentative"],
            "{d}"
        );
        assert!(d["access"]["warnings"].to_string().contains(why), "{why}: {d}");
    }
}

#[tokio::test]
async fn access_needs_a_crawl_credentials_and_a_way_to_be_the_second_account() {
    let x = Ctx::new().await;
    let a = x.sign_in("alice").await;
    let (ca, cv) = (x.crawl(&[&a], 30).await, x.crawl(&[], 30).await);
    let access = json!({ "visitor_crawl": cv });
    for (body, says) in [
        (
            json!({ "targets": [{ "url": format!("{}/app", x.base) }], "headers": [a], "access": access }),
            "from_crawl",
        ),
        (json!({ "from_crawl": ca, "access": access }), "credentials"),
        (
            json!({ "from_crawl": ca, "headers": [a], "access": { "visitor_crawl": cv, "other_crawl": cv } }),
            "other_headers",
        ),
        (
            json!({ "from_crawl": ca, "headers": [a], "access": { "visitor_crawl": 999 } }),
            "no such crawl",
        ),
    ] {
        let (st, v) = x.post("/scan/scans", body.clone()).await;
        assert!(st.is_client_error(), "{body}: {st}");
        assert!(v["error"].as_str().unwrap().contains(says), "{says}: {v}");
    }
    let (st, v) = x
        .post(
            "/scan/schedules",
            json!({ "name": "n", "every_secs": 3600, "scan": { "from_crawl": ca, "headers": [a], "access": access } }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("access"), "{v}");
}

/// Review I5 and I2: access requests count against the limit and are reported.
#[tokio::test]
async fn access_checks_stay_within_the_request_limit_and_are_counted() {
    let x = Ctx::new().await;
    let a = x.sign_in("alice").await;
    let (ca, cv) = (x.crawl(&[&a], 30).await, x.crawl(&[], 30).await);
    let body = |max: u64| {
        json!({ "from_crawl": ca, "checks": ACCESS, "headers": [a], "max_requests": max,
                "access": { "visitor_crawl": cv } })
    };
    let d = x.scan(body(0)).await;
    assert!(d["requests"].as_u64().unwrap() >= 4, "{d}");
    let d = x.scan(body(3)).await;
    assert!(d["requests"].as_u64().unwrap() <= 3, "{d}");
    assert!(
        d["access"]["warnings"].to_string().contains("request limit"),
        "{d}"
    );
}

/// Review I2: a second account whose session ends before the comparison is said, not reported as clean.
#[tokio::test]
async fn a_second_session_that_has_ended_is_said() {
    let x = Ctx::new().await;
    let (a, b) = (x.sign_in("alice").await, x.sign_in("bob").await);
    let (ca, cv, cb) = (
        x.crawl(&[&a], 30).await,
        x.crawl(&[], 30).await,
        x.crawl(&[&b], 30).await,
    );
    let d = x
        .scan(json!({
            "from_crawl": ca, "checks": ACCESS, "headers": [a],
            "access": { "visitor_crawl": cv, "other_crawl": cb, "other_headers": ["Cookie: sid=ended"] },
        }))
        .await;
    assert!(
        d["access"]["warnings"].to_string().contains("second account"),
        "{d}"
    );
}

/// Review I6: a run stopped during the access checks is shown as stopped, not as a finished one.
#[tokio::test]
async fn stopping_during_the_access_checks_is_shown_as_stopped() {
    let x = Ctx::new().await;
    let a = x.sign_in("alice").await;
    let (ca, cv) = (x.crawl(&[&a], 30).await, x.crawl(&[], 30).await);
    let (st, v) = x
        .post(
            "/scan/scans",
            json!({ "from_crawl": ca, "checks": ACCESS, "headers": [a], "delay_ms": 1000,
                    "access": { "visitor_crawl": cv } }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (st, v) = x.post(&format!("/scan/scans/{id}/stop"), json!({})).await;
    assert!(st.is_success(), "{st} {v}");
    let d = x.ended(&format!("/scan/scans/{id}")).await;
    assert_eq!(d["state"], "stopped", "{d}");
    assert!(
        d["access"]["warnings"].to_string().contains("they were stopped"),
        "{d}"
    );
}

/// The lockout check tries the second account's name, and never the account the scan signs in with.
#[tokio::test]
async fn lockout_is_tried_on_the_second_account_only() {
    let x = Ctx::new().await;
    let a = x.sign_in("alice").await;
    let b = x.sign_in("bob").await;
    let (ca, cv, cb) = (
        x.crawl(&[&a], 30).await,
        x.crawl(&[], 30).await,
        x.crawl(&[&b], 30).await,
    );
    let login = |user: &str| {
        json!({ "login": { "url": format!("{}/login", x.base), "body": format!("user={user}&pass={user}pw") },
                "capture": { "kind": "cookies" } })
    };
    let body = |own: &str, other: &str| {
        json!({
            "from_crawl": ca, "post_forms": true, "checks": ["active-no-lockout"], "session": login(own),
            "access": { "visitor_crawl": cv, "other_crawl": cb, "other_session": login(other) },
        })
    };
    let d = x.scan(body("alice", "bob")).await;
    let found = d["results"].as_array().unwrap();
    assert!(
        found
            .iter()
            .any(|f| f["check"] == "active-no-lockout" && f["payload"].as_str().unwrap().starts_with("bob:")),
        "{d}"
    );
    let d = x.scan(body("alice", "alice")).await;
    assert_eq!(d["results"].as_array().unwrap().len(), 0, "{d}");
}

/// Signed in by a header, the scan's own user name is unknown: the second login could be the same account.
#[tokio::test]
async fn lockout_is_not_tried_when_the_own_account_is_unknown() {
    let x = Ctx::new().await;
    let (a, b) = (x.sign_in("alice").await, x.sign_in("bob").await);
    let (ca, cv, cb) = (
        x.crawl(&[&a], 30).await,
        x.crawl(&[], 30).await,
        x.crawl(&[&b], 30).await,
    );
    let d = x
        .scan(json!({
            "from_crawl": ca, "post_forms": true, "checks": ["active-no-lockout"], "headers": [a],
            "access": { "visitor_crawl": cv, "other_crawl": cb, "other_session": {
                "login": { "url": format!("{}/login", x.base), "body": "user=bob&pass=bobpw" },
                "capture": { "kind": "cookies" } } },
        }))
        .await;
    assert_eq!(d["results"].as_array().unwrap().len(), 0, "{d}");
}
