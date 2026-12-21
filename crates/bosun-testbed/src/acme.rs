//! A small ACME server for tests (like Pebble, but in-process): enough of RFC 8555 to issue a wildcard certificate
//! with DNS-01 to a client that does the protocol properly. It is strict where a real CA is strict: every request
//! must be a JWS with a fresh nonce and the right `url`, signed by the account key (`jwk` for `newAccount`, `kid`
//! after), and the finalize CSR must ask for exactly the names ordered. The challenge is checked by asking the DNS
//! server it was pointed at ([`AcmeMock::set_dns`]) for the TXT record, like a real CA would.
//!
//! It speaks plain HTTP on loopback, which a client must accept for a loopback directory. Never expose it.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// What a test can change about the CA.
#[derive(Debug, Clone)]
pub struct AcmeOptions {
    /// Validity of the certificates it issues.
    pub cert_lifetime_secs: u64,
    /// Answer the first this-many signed requests with `badNonce` (a client must retry with the new nonce).
    pub bad_nonce_first: usize,
}

impl Default for AcmeOptions {
    fn default() -> Self {
        Self {
            cert_lifetime_secs: 90 * 24 * 3600,
            bad_nonce_first: 0,
        }
    }
}

/// Counters a test can look at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcmeStats {
    pub accounts: usize,
    pub orders: usize,
    pub challenges_valid: usize,
    pub challenges_invalid: usize,
    pub issued: usize,
    pub bad_nonces_sent: usize,
}

struct Order {
    account: usize,
    names: Vec<String>,
    valid: bool,
    cert: Option<String>,
}

struct Authz {
    order: usize,
    domain: String,
    token: String,
    status: &'static str,
}

struct Inner {
    nonces: HashSet<String>,
    /// Account id to (public point, thumbprint).
    accounts: Vec<(Vec<u8>, String)>,
    orders: Vec<Order>,
    authzs: Vec<Authz>,
    counter: u64,
    stats: AcmeStats,
    reject_orders: bool,
    bad_nonce_left: usize,
    dns: Option<SocketAddr>,
}

struct Shared {
    base: String,
    opts: AcmeOptions,
    ca_key: KeyPair,
    ca_params: CertificateParams,
    ca_pem: String,
    inner: Mutex<Inner>,
}

/// A running mock CA.
#[derive(Clone)]
pub struct AcmeMock {
    shared: Arc<Shared>,
}

impl AcmeMock {
    /// The directory URL to give a client.
    pub fn directory_url(&self) -> String {
        format!("{}/dir", self.shared.base)
    }

    /// The CA certificate, PEM: what a client must trust to verify what it was issued.
    pub fn ca_pem(&self) -> String {
        self.shared.ca_pem.clone()
    }

    /// The DNS server (UDP) to ask for `_acme-challenge` TXT records.
    pub fn set_dns(&self, addr: SocketAddr) {
        self.lock().dns = Some(addr);
    }

    /// While set, every new order is refused (rate limited).
    pub fn reject_orders(&self, on: bool) {
        self.lock().reject_orders = on;
    }

    pub fn stats(&self) -> AcmeStats {
        self.lock().stats
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.shared.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Start the mock CA on a free loopback port.
pub async fn start_acme(opts: AcmeOptions) -> std::io::Result<AcmeMock> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(std::io::Error::other)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(std::io::Error::other)?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Mock ACME CA");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).map_err(std::io::Error::other)?;
    let shared = Arc::new(Shared {
        base: format!("http://{addr}"),
        ca_pem: ca_cert.pem(),
        ca_key,
        ca_params,
        inner: Mutex::new(Inner {
            nonces: HashSet::new(),
            accounts: Vec::new(),
            orders: Vec::new(),
            authzs: Vec::new(),
            counter: 0,
            stats: AcmeStats::default(),
            reject_orders: false,
            bad_nonce_left: opts.bad_nonce_first,
            dns: None,
        }),
        opts,
    });
    let s = shared.clone();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = l.accept().await else { return };
            let s = s.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(20), serve(c, s)).await;
            });
        }
    });
    Ok(AcmeMock { shared })
}

struct Req {
    method: String,
    path: String,
    accept: String,
    body: Vec<u8>,
}

async fn read_request(c: &mut TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 64 << 10 {
            return None;
        }
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let (mut len, mut accept) = (0usize, String::new());
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().ok()?,
                "accept" => accept = v.trim().to_owned(),
                _ => {}
            }
        }
    }
    if len > 64 << 10 {
        return None;
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some(Req {
        method,
        path,
        accept,
        body,
    })
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Reply {
    fn json(status: u16, v: &Value) -> Self {
        Self {
            status,
            headers: Vec::new(),
            content_type: "application/json",
            body: v.to_string().into_bytes(),
        }
    }

    fn problem(status: u16, kind: &str, detail: &str) -> Self {
        let mut r = Self::json(
            status,
            &json!({"type": format!("urn:ietf:params:acme:error:{kind}"), "detail": detail}),
        );
        r.content_type = "application/problem+json";
        r
    }

    fn with(mut self, k: &'static str, v: String) -> Self {
        self.headers.push((k, v));
        self
    }
}

async fn serve(mut c: TcpStream, s: Arc<Shared>) {
    let Some(req) = read_request(&mut c).await else {
        return;
    };
    let head_only = req.method == "HEAD";
    let mut reply = route(&s, &req).await;
    // Every reply carries a fresh nonce.
    reply = reply.with("Replay-Nonce", new_nonce(&s));
    let mut out = format!(
        "HTTP/1.1 {} X\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n",
        reply.status,
        reply.content_type,
        reply.body.len()
    );
    for (k, v) in &reply.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if !head_only {
        bytes.extend_from_slice(&reply.body);
    }
    let _ = c.write_all(&bytes).await;
    let _ = c.shutdown().await;
}

fn new_nonce(s: &Shared) -> String {
    let mut g = s.inner.lock().unwrap_or_else(PoisonError::into_inner);
    g.counter += 1;
    let n = B64.encode(Sha256::digest(format!(
        "nonce-{}-{:?}",
        g.counter,
        std::time::SystemTime::now()
    )));
    g.nonces.insert(n.clone());
    n
}

async fn route(s: &Arc<Shared>, req: &Req) -> Reply {
    let path = req.path.as_str();
    match (req.method.as_str(), path) {
        ("GET", "/dir") => {
            let b = &s.base;
            return Reply::json(
                200,
                &json!({
                    "newNonce": format!("{b}/nonce"),
                    "newAccount": format!("{b}/acct"),
                    "newOrder": format!("{b}/order"),
                    "meta": {"termsOfService": format!("{b}/terms")},
                }),
            );
        }
        ("HEAD" | "GET", "/nonce") => return Reply::json(200, &json!({})),
        ("POST", _) => {}
        _ => return Reply::problem(404, "malformed", "no such resource"),
    }
    let url = format!("{}{path}", s.base);
    let (account, payload) = match verify(s, &url, &req.body) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match seg.as_slice() {
        ["acct"] => new_account(s, account.1, &payload),
        _ if account.0.is_none() => Reply::problem(400, "malformed", "this URL needs a kid"),
        ["order"] => new_order(s, account.0.unwrap_or(0), &payload),
        ["authz", n] => get_authz(s, n),
        ["chall", n] => answer_challenge(s, n).await,
        ["finalize", n] => finalize(s, account.0.unwrap_or(0), n, &payload),
        ["order", n] => get_order(s, n),
        ["cert", n] => get_cert(s, n, &req.accept),
        _ => Reply::problem(404, "malformed", "no such resource"),
    }
}

/// Checks the JWS. Returns (account id if the request used `kid`, the JWK point if it used `jwk`) and the payload.
#[allow(clippy::type_complexity)]
fn verify(s: &Arc<Shared>, url: &str, body: &[u8]) -> Result<((Option<usize>, Vec<u8>), Vec<u8>), Reply> {
    let bad = |d: &str| Reply::problem(400, "malformed", d);
    let v: Value = serde_json::from_slice(body).map_err(|_| bad("not JSON"))?;
    let part = |k: &str| {
        v[k].as_str()
            .and_then(|t| B64.decode(t).ok())
            .ok_or_else(|| bad(&format!("bad {k}")))
    };
    let protected_raw = v["protected"]
        .as_str()
        .ok_or_else(|| bad("no protected header"))?;
    let protected: Value = serde_json::from_slice(&part("protected")?).map_err(|_| bad("bad header"))?;
    let payload = part("payload")?;
    let sig = part("signature")?;
    if protected["alg"] != "ES256" {
        return Err(bad("alg must be ES256"));
    }
    if protected["url"].as_str() != Some(url) {
        return Err(bad("the url in the header is not the request URL"));
    }
    let nonce = protected["nonce"].as_str().unwrap_or("").to_owned();
    let mut g = s.inner.lock().unwrap_or_else(PoisonError::into_inner);
    if !g.nonces.remove(&nonce) {
        g.stats.bad_nonces_sent += 1;
        return Err(Reply::problem(400, "badNonce", "unknown or reused nonce"));
    }
    if g.bad_nonce_left > 0 {
        g.bad_nonce_left -= 1;
        g.stats.bad_nonces_sent += 1;
        return Err(Reply::problem(400, "badNonce", "injected failure"));
    }
    let (account, point) = match (protected.get("jwk"), protected["kid"].as_str()) {
        (Some(jwk), None) => {
            let dec = |k: &str| jwk[k].as_str().and_then(|t| B64.decode(t).ok());
            let (Some(x), Some(y)) = (dec("x"), dec("y")) else {
                return Err(bad("bad jwk"));
            };
            if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || x.len() != 32 || y.len() != 32 {
                return Err(bad("the jwk is not a P-256 key"));
            }
            let mut p = vec![4];
            p.extend(x);
            p.extend(y);
            (None, p)
        }
        (None, Some(kid)) => {
            let id = kid
                .strip_prefix(&format!("{}/acct/", s.base))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| *n < g.accounts.len())
                .ok_or_else(|| Reply::problem(400, "accountDoesNotExist", "unknown kid"))?;
            (Some(id), g.accounts[id].0.clone())
        }
        _ => return Err(bad("exactly one of jwk and kid is required")),
    };
    drop(g);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(
            format!("{protected_raw}.{}", v["payload"].as_str().unwrap_or("")).as_bytes(),
            &sig,
        )
        .map_err(|_| Reply::problem(400, "malformed", "the signature does not verify"))?;
    Ok(((account, point), payload))
}

fn lock(s: &Shared) -> MutexGuard<'_, Inner> {
    s.inner.lock().unwrap_or_else(PoisonError::into_inner)
}

fn new_account(s: &Arc<Shared>, point: Vec<u8>, payload: &[u8]) -> Reply {
    let p: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
    if p["termsOfServiceAgreed"] != true {
        return Reply::problem(403, "userActionRequired", "agree to the terms of service");
    }
    let mut g = lock(s);
    let (id, created) = match g.accounts.iter().position(|a| a.0 == point) {
        Some(i) => (i, false),
        None => {
            // RFC 7638: the SHA-256 of the JWK with its members in lexicographic order.
            let jwk = format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                B64.encode(&point[1..33]),
                B64.encode(&point[33..65])
            );
            g.accounts
                .push((point.clone(), B64.encode(Sha256::digest(jwk.as_bytes()))));
            g.stats.accounts += 1;
            (g.accounts.len() - 1, true)
        }
    };
    Reply::json(if created { 201 } else { 200 }, &json!({"status": "valid"}))
        .with("Location", format!("{}/acct/{id}", s.base))
}

fn order_json(s: &Shared, g: &Inner, id: usize) -> Value {
    let o = &g.orders[id];
    let b = &s.base;
    let mut v = json!({
        "status": if o.valid { "valid" } else if g.authzs.iter().any(|a| a.order == id && a.status == "valid") { "ready" } else { "pending" },
        "identifiers": o.names.iter().map(|n| json!({"type": "dns", "value": n})).collect::<Vec<_>>(),
        "authorizations": [format!("{b}/authz/{id}")],
        "finalize": format!("{b}/finalize/{id}"),
    });
    if o.cert.is_some() {
        v["certificate"] = json!(format!("{b}/cert/{id}"));
    }
    v
}

fn new_order(s: &Arc<Shared>, account: usize, payload: &[u8]) -> Reply {
    let p: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
    let names: Vec<String> = p["identifiers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|i| i["type"] == "dns")
                .filter_map(|i| i["value"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    // One wildcard name only: that is all Lookout orders, and a different order is a client bug.
    let [name] = names.as_slice() else {
        return Reply::problem(400, "malformed", "expected exactly one dns identifier");
    };
    let Some(domain) = name.strip_prefix("*.") else {
        return Reply::problem(400, "rejectedIdentifier", "this mock only issues wildcard names");
    };
    let mut g = lock(s);
    if g.reject_orders {
        return Reply::problem(429, "rateLimited", "too many new orders (injected)");
    }
    let id = g.orders.len();
    g.orders.push(Order {
        account,
        names: names.clone(),
        valid: false,
        cert: None,
    });
    g.authzs.push(Authz {
        order: id,
        domain: domain.to_owned(),
        token: B64.encode(Sha256::digest(format!("token-{id}-{domain}"))),
        status: "pending",
    });
    g.stats.orders += 1;
    Reply::json(201, &order_json(s, &g, id)).with("Location", format!("{}/order/{id}", s.base))
}

fn get_authz(s: &Arc<Shared>, n: &str) -> Reply {
    let g = lock(s);
    let Some(a) = n.parse::<usize>().ok().and_then(|i| g.authzs.get(i)) else {
        return Reply::problem(404, "malformed", "no such authorization");
    };
    let b = &s.base;
    Reply::json(
        200,
        &json!({
            "status": a.status,
            "identifier": {"type": "dns", "value": a.domain},
            "wildcard": true,
            "challenges": [
                {"type": "http-01", "url": format!("{b}/chall/{n}x"), "token": "unused", "status": "pending"},
                {"type": "dns-01", "url": format!("{b}/chall/{n}"), "token": a.token, "status": a.status},
            ],
        }),
    )
}

async fn answer_challenge(s: &Arc<Shared>, n: &str) -> Reply {
    let (id, domain, token, dns, thumb) = {
        let g = lock(s);
        let Some(id) = n.parse::<usize>().ok().filter(|i| *i < g.authzs.len()) else {
            return Reply::problem(404, "malformed", "no such challenge");
        };
        let a = &g.authzs[id];
        let acct = g.orders[a.order].account;
        (
            id,
            a.domain.clone(),
            a.token.clone(),
            g.dns,
            g.accounts[acct].1.clone(),
        )
    };
    let want = B64.encode(Sha256::digest(format!("{token}.{thumb}").as_bytes()));
    let seen = match dns {
        Some(d) => txt_lookup(d, &format!("_acme-challenge.{domain}")).await,
        None => None,
    };
    let ok = seen.as_deref() == Some(want.as_str());
    {
        let mut g = lock(s);
        g.authzs[id].status = if ok { "valid" } else { "invalid" };
        if ok {
            g.stats.challenges_valid += 1;
        } else {
            g.stats.challenges_invalid += 1;
        }
    }
    Reply::json(
        200,
        &json!({"type": "dns-01", "url": format!("{}/chall/{n}", s.base), "token": token, "status": if ok { "valid" } else { "invalid" }}),
    )
}

fn finalize(s: &Arc<Shared>, account: usize, n: &str, payload: &[u8]) -> Reply {
    let mut g = lock(s);
    let Some(id) = n.parse::<usize>().ok().filter(|i| *i < g.orders.len()) else {
        return Reply::problem(404, "malformed", "no such order");
    };
    if g.orders[id].account != account {
        return Reply::problem(403, "unauthorized", "not your order");
    }
    if !g.authzs.iter().any(|a| a.order == id && a.status == "valid") {
        return Reply::problem(403, "orderNotReady", "the order is not ready");
    }
    let p: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
    let Some(der) = p["csr"].as_str().and_then(|c| B64.decode(c).ok()) else {
        return Reply::problem(400, "badCSR", "no csr");
    };
    let Ok(mut csr) = CertificateSigningRequestParams::from_der(&der.into()) else {
        return Reply::problem(400, "badCSR", "the CSR does not parse or its signature is bad");
    };
    let asked: Vec<String> = csr
        .params
        .subject_alt_names
        .iter()
        .filter_map(|n| match n {
            SanType::DnsName(d) => Some(d.as_str().to_owned()),
            _ => None,
        })
        .collect();
    if asked != g.orders[id].names || csr.params.subject_alt_names.len() != asked.len() {
        return Reply::problem(400, "badCSR", "the CSR names are not the ordered names");
    }
    let now = time::OffsetDateTime::now_utc();
    csr.params.not_before = now - time::Duration::seconds(5);
    csr.params.not_after =
        now + time::Duration::seconds(i64::try_from(s.opts.cert_lifetime_secs).unwrap_or(i64::MAX / 4));
    let issuer = Issuer::new(s.ca_params.clone(), &s.ca_key);
    let Ok(cert) = csr.signed_by(&issuer) else {
        return Reply::problem(500, "serverInternal", "signing failed");
    };
    g.orders[id].cert = Some(format!("{}{}", cert.pem(), s.ca_pem));
    g.orders[id].valid = true;
    g.stats.issued += 1;
    Reply::json(200, &order_json(s, &g, id))
}

fn get_order(s: &Arc<Shared>, n: &str) -> Reply {
    let g = lock(s);
    match n.parse::<usize>().ok().filter(|i| *i < g.orders.len()) {
        Some(id) => Reply::json(200, &order_json(s, &g, id)),
        None => Reply::problem(404, "malformed", "no such order"),
    }
}

fn get_cert(s: &Arc<Shared>, n: &str, accept: &str) -> Reply {
    let g = lock(s);
    let Some(pem) = n
        .parse::<usize>()
        .ok()
        .and_then(|i| g.orders.get(i))
        .and_then(|o| o.cert.clone())
    else {
        return Reply::problem(404, "malformed", "no such certificate");
    };
    if !accept.contains("application/pem-certificate-chain") {
        return Reply::problem(406, "malformed", "ask for application/pem-certificate-chain");
    }
    Reply {
        status: 200,
        headers: Vec::new(),
        content_type: "application/pem-certificate-chain",
        body: pem.into_bytes(),
    }
}

/// Asks `server` (UDP) for the TXT record at `name`, the way a CA validating DNS-01 does. Returns its text.
async fn txt_lookup(server: SocketAddr, name: &str) -> Option<String> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(u8::try_from(l.len()).ok()?);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 16, 0, 1]);
    let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    sock.send_to(&q, server).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let r = &buf[..n];
    if r.len() < 12 || r[0..2] != q[0..2] || r[3] & 0x0F != 0 || r[7] == 0 {
        return None;
    }
    // Skip the echoed question, then read the first answer: a name (a pointer here), type, class, ttl, rdata.
    let mut pos = 12 + (q.len() - 12);
    if r.get(pos) == Some(&0xC0) {
        pos += 2;
    } else {
        return None;
    }
    if r.get(pos..pos + 2)? != [0, 16] {
        return None;
    }
    let rdlen = usize::from(u16::from_be_bytes([*r.get(pos + 8)?, *r.get(pos + 9)?]));
    let rdata = r.get(pos + 10..pos + 10 + rdlen)?;
    let mut out = Vec::new();
    let mut i = 0;
    while i < rdata.len() {
        let l = usize::from(rdata[i]);
        out.extend_from_slice(rdata.get(i + 1..i + 1 + l)?);
        i += 1 + l;
    }
    String::from_utf8(out).ok()
}
