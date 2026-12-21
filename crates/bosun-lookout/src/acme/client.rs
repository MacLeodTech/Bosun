//! The ACME protocol (RFC 8555) as far as Lookout needs it: one account, one order for the wildcard name
//! `*.<domain>`, validated with DNS-01 (Lookout is the zone's authoritative server, so it publishes the value itself).

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use hyper::Method;
use serde_json::{Value, json};

use super::audit::clean;
use super::http::{HttpClient, Response, check_url};
use super::jws::{AccountKey, b64};
use crate::dns::ChallengeSlot;

const JOSE: &str = "application/jose+json";
const CHAIN: &str = "application/pem-certificate-chain";
/// Longest a poll waits between tries, whatever the CA's `Retry-After` says.
const MAX_POLL_WAIT: Duration = Duration::from_secs(5);
const MAX_POLLS: usize = 40;
const MAX_BAD_NONCE_RETRIES: usize = 3;

struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

/// A certificate the CA issued and the key it was issued for.
pub struct Issued {
    /// PEM, leaf first.
    pub chain_pem: String,
    /// PEM, PKCS#8.
    pub key_pem: String,
}

pub struct Client<'a> {
    http: &'a HttpClient,
    dir: Directory,
    key: &'a AccountKey,
    kid: Option<String>,
    nonce: Option<String>,
    poll_wait: Duration,
}

/// Whether the account was created by this call (so the caller can audit it).
pub struct Registered {
    pub created: bool,
}

fn problem(resp: &Response) -> String {
    let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    let kind = v["type"].as_str().unwrap_or("");
    let detail = v["detail"].as_str().unwrap_or("");
    clean(&format!("HTTP {}: {kind} {detail}", resp.status))
}

fn is_bad_nonce(resp: &Response) -> bool {
    resp.status == 400
        && serde_json::from_slice::<Value>(&resp.body)
            .is_ok_and(|v| v["type"].as_str() == Some("urn:ietf:params:acme:error:badNonce"))
}

/// A challenge token goes into a key authorization; it must be base64url, as RFC 8555 section 8.1 requires.
fn valid_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 256
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl<'a> Client<'a> {
    pub async fn connect(http: &'a HttpClient, directory_url: &str, key: &'a AccountKey) -> Result<Self> {
        check_url(directory_url)?;
        let resp = http
            .request(Method::GET, directory_url, None, None, None)
            .await
            .context("fetching the directory")?;
        if resp.status != 200 {
            bail!("the directory answered {}", problem(&resp));
        }
        let v: Value = serde_json::from_slice(&resp.body).context("the directory is not JSON")?;
        let field = |name: &str| -> Result<String> {
            let u = v[name]
                .as_str()
                .ok_or_else(|| anyhow!("the directory has no `{name}`"))?;
            check_url(u).with_context(|| format!("directory `{name}`"))?;
            Ok(u.to_owned())
        };
        Ok(Self {
            http,
            dir: Directory {
                new_nonce: field("newNonce")?,
                new_account: field("newAccount")?,
                new_order: field("newOrder")?,
            },
            key,
            kid: None,
            nonce: None,
            poll_wait: Duration::from_secs(1),
        })
    }

    /// How long to wait between polls when the CA names no `Retry-After` (tests shorten it).
    pub fn with_poll_wait(mut self, d: Duration) -> Self {
        self.poll_wait = d;
        self
    }

    async fn fresh_nonce(&mut self) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = self
            .http
            .request(Method::HEAD, &self.dir.new_nonce, None, None, None)
            .await
            .context("asking for a nonce")?;
        resp.header("replay-nonce")
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("the CA sent no nonce"))
    }

    /// A signed POST (`payload` `None` is POST-as-GET). Retries on `badNonce` with the nonce the error carries.
    async fn post(&mut self, url: &str, payload: Option<&Value>, accept: Option<&str>) -> Result<Response> {
        check_url(url)?;
        for attempt in 0..=MAX_BAD_NONCE_RETRIES {
            let nonce = self.fresh_nonce().await?;
            let body = self.key.jws(url, &nonce, self.kid.as_deref(), payload)?;
            let resp = self
                .http
                .request(Method::POST, url, Some(JOSE), accept, Some(body))
                .await?;
            self.nonce = resp.header("replay-nonce").map(str::to_owned);
            if is_bad_nonce(&resp) && attempt < MAX_BAD_NONCE_RETRIES {
                continue;
            }
            return Ok(resp);
        }
        bail!("the CA kept refusing the nonce")
    }

    /// Creates the account, or finds the existing one for this key. `contact` is a `mailto:` URI.
    pub async fn register(&mut self, contact: Option<&str>) -> Result<Registered> {
        let mut payload = json!({"termsOfServiceAgreed": true});
        if let Some(c) = contact {
            payload["contact"] = json!([c]);
        }
        self.kid = None;
        let url = self.dir.new_account.clone();
        let resp = self.post(&url, Some(&payload), None).await?;
        if resp.status != 200 && resp.status != 201 {
            bail!("account registration failed: {}", problem(&resp));
        }
        let kid = resp
            .header("location")
            .ok_or_else(|| anyhow!("the CA gave no account URL"))?;
        check_url(kid)?;
        self.kid = Some(kid.to_owned());
        Ok(Registered {
            created: resp.status == 201,
        })
    }

    async fn get_json(&mut self, url: &str) -> Result<(Value, Response)> {
        let resp = self.post(url, None, None).await?;
        if resp.status != 200 {
            bail!("{}", problem(&resp));
        }
        let v = serde_json::from_slice(&resp.body).context("the CA's answer is not JSON")?;
        Ok((v, resp))
    }

    fn wait_for(&self, resp: &Response) -> Duration {
        resp.header("retry-after")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map_or(self.poll_wait, Duration::from_secs)
            .min(MAX_POLL_WAIT)
    }

    /// Polls `url` until its `status` is one of `done`, failing on `invalid`.
    async fn poll(&mut self, url: &str, what: &str, done: &[&str]) -> Result<Value> {
        for _ in 0..MAX_POLLS {
            let (v, resp) = self.get_json(url).await?;
            let status = v["status"].as_str().unwrap_or("");
            if done.contains(&status) {
                return Ok(v);
            }
            if status == "invalid" {
                let err = v["error"]["detail"]
                    .as_str()
                    .or_else(|| v["challenges"][0]["error"]["detail"].as_str())
                    .unwrap_or("no reason given");
                bail!("the {what} became invalid: {}", clean(err));
            }
            tokio::time::sleep(self.wait_for(&resp)).await;
        }
        bail!("the {what} was still not ready after {MAX_POLLS} polls")
    }

    /// Orders a certificate for `*.<domain>`, proves control with DNS-01 through `slot`, and downloads the chain.
    /// The slot is emptied again whatever happens.
    pub async fn issue(&mut self, domain: &str, slot: &ChallengeSlot) -> Result<Issued> {
        let wildcard = format!("*.{domain}");
        let order_url = self.dir.new_order.clone();
        let payload = json!({"identifiers": [{"type": "dns", "value": wildcard}]});
        let resp = self.post(&order_url, Some(&payload), None).await?;
        if resp.status != 201 {
            bail!("the order was refused: {}", problem(&resp));
        }
        let order_loc = resp
            .header("location")
            .ok_or_else(|| anyhow!("the CA gave no order URL"))?
            .to_owned();
        check_url(&order_loc)?;
        let order: Value = serde_json::from_slice(&resp.body).context("the order is not JSON")?;
        let finalize = order["finalize"]
            .as_str()
            .ok_or_else(|| anyhow!("the order has no finalize URL"))?
            .to_owned();
        check_url(&finalize)?;
        let authzs = order["authorizations"]
            .as_array()
            .ok_or_else(|| anyhow!("the order lists no authorizations"))?
            .clone();
        if authzs.len() != 1 {
            bail!("expected one authorization, the CA listed {}", authzs.len());
        }
        let authz_url = authzs[0]
            .as_str()
            .ok_or_else(|| anyhow!("bad authorization URL"))?;
        let result = self.authorize(authz_url, domain, slot).await;
        slot.clear();
        result?;

        // A fresh key for every certificate; the account key is never a certificate key.
        let cert_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| anyhow!("generating the certificate key: {e}"))?;
        let params = rcgen::CertificateParams::new(vec![wildcard.clone()])
            .map_err(|e| anyhow!("building the request: {e}"))?;
        let csr = params
            .serialize_request(&cert_key)
            .map_err(|e| anyhow!("building the request: {e}"))?;
        let resp = self
            .post(&finalize, Some(&json!({"csr": b64(csr.der())})), None)
            .await?;
        if resp.status != 200 {
            bail!("finalizing failed: {}", problem(&resp));
        }
        let order = self.poll(&order_loc, "order", &["valid"]).await?;
        let cert_url = order["certificate"]
            .as_str()
            .ok_or_else(|| anyhow!("the valid order has no certificate URL"))?
            .to_owned();
        check_url(&cert_url)?;
        let resp = self.post(&cert_url, None, Some(CHAIN)).await?;
        if resp.status != 200 {
            bail!("downloading the certificate failed: {}", problem(&resp));
        }
        Ok(Issued {
            chain_pem: String::from_utf8(resp.body).context("the certificate is not text")?,
            key_pem: cert_key.serialize_pem(),
        })
    }

    async fn authorize(&mut self, url: &str, domain: &str, slot: &ChallengeSlot) -> Result<()> {
        let (authz, _) = self.get_json(url).await?;
        let ident = &authz["identifier"];
        if ident["type"] != "dns" || ident["value"].as_str() != Some(domain) || authz["wildcard"] != true {
            bail!("the authorization is not for the wildcard of {domain}");
        }
        if authz["status"] == "valid" {
            return Ok(());
        }
        let ch = authz["challenges"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["type"] == "dns-01"))
            .ok_or_else(|| anyhow!("the CA offers no dns-01 challenge"))?;
        let token = ch["token"].as_str().unwrap_or("");
        if !valid_token(token) {
            bail!("the dns-01 challenge has a malformed token");
        }
        let ch_url = ch["url"]
            .as_str()
            .ok_or_else(|| anyhow!("the challenge has no URL"))?
            .to_owned();
        check_url(&ch_url)?;
        slot.set(&self.key.dns01_value(token));
        let resp = self.post(&ch_url, Some(&json!({})), None).await?;
        if resp.status != 200 {
            bail!("answering the challenge failed: {}", problem(&resp));
        }
        self.poll(url, "authorization", &["valid"]).await?;
        Ok(())
    }
}
