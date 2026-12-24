//! Starting the browser process, with the gate's decision about names written into its command line.
//!
//! The gate resolves a name itself and approves the addresses ([`bosun_scope::Pinned`]). A browser resolves
//! names on its own, so a hostile DNS server could answer the gate with a public address and the browser a
//! moment later with `127.0.0.1` or `169.254.169.254` (DNS rebinding). [`Pins`] closes that: the addresses the
//! gate approved are handed to the browser as `--host-resolver-rules`, which maps each approved name to exactly
//! those addresses and maps every other name to "not found". The browser then has no way to resolve a name to
//! anything the gate did not approve, however its DNS answers change.
//!
//! The rules are fixed when the browser starts, so a name the crawl meets later (one that was not a start URL's
//! host and not a literal host of the scope) does not resolve and its requests fail. That is the safe direction.
//! The per-request check ([`crate::engine::GatePolicy`]) still runs and resolves again, so it can only narrow.
//!
//! The process is started from an empty environment plus what the caller allows (WP-01's clean environment), with
//! its own profile directory that is removed when the browser stops, and with the sandbox on unless the caller
//! turns it off.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use bosun_model::FlowSource;
use bosun_scope::Gate;

use crate::driver::{CdpBrowser, CdpConfig, CdpEngine};
use crate::engine::{Browser, BrowserEngine, BrowserError, RequestPolicy};
use crate::transport::WsConnector;

/// A name the gate approved and the one address the browser may resolve it to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub host: String,
    pub addr: IpAddr,
}

/// What the gate approved for a crawl, and what it refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    pub pins: Vec<Pin>,
    /// Hosts the gate refused (out of scope, internal address, unresolvable), with the reason. They get no rule,
    /// so the browser cannot resolve them either.
    pub refused: Vec<(String, String)>,
}

/// Only plain host names go into a rule: the rules string is comma separated, and a name with a comma, a space or
/// a `*` in it would add rules of its own.
fn rule_safe_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && !h.starts_with('.')
}

impl Pins {
    /// Ask `gate` (as source `crawler`) about each host of `urls`, and about the literal hosts of its scope's
    /// include rules, and keep the first address of each approved one (IPv4 first). Blocking: it resolves names.
    pub fn resolve(gate: &Gate, urls: &[String]) -> Pins {
        let mut targets: Vec<(bosun_model::Scheme, String, u16)> = Vec::new();
        for u in urls {
            if let Some(p) = bosun_crawl::parse_url(u) {
                targets.push((p.scheme, p.host.to_ascii_lowercase(), p.port));
            }
        }
        for r in &gate.scope().spec().include {
            let h = r.host.trim().to_ascii_lowercase();
            if h.is_empty() || h.contains('*') || h.contains(':') {
                continue;
            }
            let scheme = r.scheme.unwrap_or(bosun_model::Scheme::Https);
            let port = r.port.unwrap_or(if scheme == bosun_model::Scheme::Https {
                443
            } else {
                80
            });
            targets.push((scheme, h, port));
        }
        let mut out = Pins::default();
        for (scheme, host, port) in targets {
            if out.pins.iter().any(|p| p.host == host) || out.refused.iter().any(|(h, _)| *h == host) {
                continue;
            }
            match gate.check(FlowSource::Crawler, scheme, &host, port, "/") {
                Ok(p) => {
                    let mut addrs: Vec<IpAddr> = p.addrs.iter().map(|a| a.ip()).collect();
                    addrs.sort_by_key(|a| a.is_ipv6());
                    match addrs.first() {
                        Some(a) => out.pins.push(Pin {
                            host: host.clone(),
                            addr: *a,
                        }),
                        None => out.refused.push((host, "no addresses".into())),
                    }
                }
                Err(e) => out.refused.push((host, e.to_string())),
            }
        }
        out
    }

    /// The value for `--host-resolver-rules`: each approved name to its address, then everything else to
    /// "not found". Rules are tried in order and the first match wins.
    pub fn rules(&self) -> String {
        host_resolver_rules(&self.pins)
    }
}

/// See [`Pins::rules`]. Names that are not plain host names are left out, so they end up unresolvable.
pub fn host_resolver_rules(pins: &[Pin]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for p in pins {
        if !rule_safe_host(&p.host) {
            continue;
        }
        let addr = match p.addr {
            IpAddr::V4(a) => a.to_string(),
            IpAddr::V6(a) => format!("[{a}]"),
        };
        parts.push(format!("MAP {} {}", p.host, addr));
    }
    parts.push("MAP * ~NOTFOUND".into());
    parts.join(", ")
}

/// How to start the browser.
#[derive(Debug, Clone)]
pub struct LaunchConfig {
    pub binary: PathBuf,
    /// The whole environment of the process (callers pass an allowlisted one, never their own).
    pub env: Vec<(OsString, OsString)>,
    pub pins: Pins,
    /// Keep the browser's own sandbox on. Turn it off only where it cannot work (some containers) and the
    /// container itself confines the browser; the sandbox is the first layer and the seccomp profile the second.
    pub sandbox: bool,
    /// Let a page with no origin of its own (the probe page of the client-side desync check) request addresses on
    /// the local network. Chromium blocks that by default (Local Network Access), which would hide every internal
    /// target. The gate and the pinned names still decide which addresses can be reached at all.
    pub local_network: bool,
    /// Refuse a certificate the browser does not trust (the default). A crawl or scan turns this off unless it was
    /// asked to verify, as its other requests do. The browser can still reach only the pinned names.
    pub verify_tls: bool,
    /// How long the browser has to start listening.
    pub startup: Duration,
    pub cdp: CdpConfig,
}

impl LaunchConfig {
    pub fn new(binary: impl Into<PathBuf>, env: Vec<(OsString, OsString)>, pins: Pins) -> Self {
        Self {
            binary: binary.into(),
            env,
            pins,
            sandbox: true,
            local_network: false,
            verify_tls: true,
            startup: Duration::from_secs(20),
            // Replaced with the real endpoint once the browser is up.
            cdp: CdpConfig::new(String::new()),
        }
    }
}

/// The command line, without the program. `profile` is the browser's own user-data directory.
pub fn browser_args(cfg: &LaunchConfig, profile: &Path) -> Vec<String> {
    let mut a = vec![
        "--headless".to_string(),
        "--remote-debugging-port=0".into(),
        "--remote-debugging-address=127.0.0.1".into(),
        format!("--user-data-dir={}", profile.display()),
        format!("--host-resolver-rules={}", cfg.pins.rules()),
        // A proxy would resolve names itself and sidestep the rules.
        "--no-proxy-server".into(),
        // Direct UDP (WebRTC) would reach addresses the gate never saw.
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        "--disable-extensions".into(),
        "--disable-breakpad".into(),
        "--disable-domain-reliability".into(),
        "--mute-audio".into(),
    ];
    if cfg.local_network {
        a.push("--disable-features=LocalNetworkAccessChecks,BlockInsecurePrivateNetworkRequests".into());
    }
    if !cfg.verify_tls {
        a.push("--ignore-certificate-errors".into());
    }
    if !cfg.sandbox {
        a.push("--no-sandbox".into());
    }
    a.push("about:blank".into());
    a
}

/// A browser started by Bosun.
pub struct ProcessEngine {
    cfg: LaunchConfig,
}

impl ProcessEngine {
    pub fn new(cfg: LaunchConfig) -> Self {
        Self { cfg }
    }
}

fn fresh_profile_dir() -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("bosun-browser-{}-{nanos}", std::process::id()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    // Owner-only on Unix; on Windows the temp directory is already private to the user.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&dir)?;
    Ok(dir)
}

/// The DevTools WebSocket URL from the `DevToolsActivePort` file the browser writes (port, then path).
pub fn parse_active_port(text: &str) -> Option<String> {
    let mut lines = text.lines();
    let port: u16 = lines.next()?.trim().parse().ok()?;
    let path = lines.next()?.trim();
    (port != 0 && path.starts_with('/')).then(|| format!("ws://127.0.0.1:{port}{path}"))
}

impl BrowserEngine for ProcessEngine {
    type Browser = ProcessBrowser;

    async fn launch(&self) -> Result<ProcessBrowser, BrowserError> {
        let profile =
            fresh_profile_dir().map_err(|e| BrowserError::Launch(format!("profile directory: {e}")))?;
        let mut cmd = tokio::process::Command::new(&self.cfg.binary);
        cmd.env_clear()
            .envs(self.cfg.env.iter().map(|(k, v)| (k, v)))
            .args(browser_args(&self.cfg, &profile))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&profile);
                return Err(BrowserError::Launch(format!(
                    "cannot start {}: {e}",
                    self.cfg.binary.display()
                )));
            }
        };
        let mut guard = Guard {
            child: Some(child),
            profile,
        };
        let url = guard.wait_for_endpoint(self.cfg.startup).await?;
        let mut cdp = self.cfg.cdp.clone();
        cdp.ws_url = url;
        let inner = CdpEngine::new(WsConnector, cdp).launch().await?;
        Ok(ProcessBrowser {
            inner,
            guard: Mutex::new(Some(guard)),
        })
    }
}

/// Owns the child and its profile directory: dropping it kills the one and removes the other.
struct Guard {
    child: Option<tokio::process::Child>,
    profile: PathBuf,
}

impl Guard {
    async fn wait_for_endpoint(&mut self, within: Duration) -> Result<String, BrowserError> {
        let file = self.profile.join("DevToolsActivePort");
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Ok(t) = std::fs::read_to_string(&file)
                && let Some(u) = parse_active_port(&t)
            {
                return Ok(u);
            }
            if let Some(c) = self.child.as_mut()
                && let Ok(Some(status)) = c.try_wait()
            {
                return Err(BrowserError::Launch(format!(
                    "the browser exited at start up ({status}); if the sandbox cannot start here, see the \
                     sandbox option"
                )));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(BrowserError::Launch(
                    "the browser did not start listening in time".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    async fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill().await;
        }
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.start_kill();
        }
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

pub struct ProcessBrowser {
    inner: CdpBrowser<WsConnector>,
    guard: Mutex<Option<Guard>>,
}

impl Browser for ProcessBrowser {
    type Page = <CdpBrowser<WsConnector> as Browser>::Page;

    async fn new_page(&self, policy: Arc<dyn RequestPolicy>) -> Result<Self::Page, BrowserError> {
        self.inner.new_page(policy).await
    }

    async fn close(&self) {
        let g = self.guard.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut g) = g {
            g.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(h: &str, a: &str) -> Pin {
        Pin {
            host: h.into(),
            addr: a.parse().unwrap(),
        }
    }

    #[test]
    fn rules_map_approved_names_and_refuse_the_rest() {
        let r = host_resolver_rules(&[pin("a.test", "93.184.216.34"), pin("b.test", "2001:db8::1")]);
        assert_eq!(
            r,
            "MAP a.test 93.184.216.34, MAP b.test [2001:db8::1], MAP * ~NOTFOUND"
        );
        // With nothing approved, nothing resolves.
        assert_eq!(host_resolver_rules(&[]), "MAP * ~NOTFOUND");
    }

    #[test]
    fn a_host_cannot_add_rules() {
        let r = host_resolver_rules(&[
            pin("x.test, MAP * 127.0.0.1", "93.184.216.34"),
            pin("*", "127.0.0.1"),
            pin("", "127.0.0.1"),
        ]);
        assert_eq!(r, "MAP * ~NOTFOUND");
    }

    #[test]
    fn the_command_line_carries_the_rules_and_keeps_the_sandbox() {
        let pins = Pins {
            pins: vec![pin("a.test", "93.184.216.34")],
            refused: Vec::new(),
        };
        let mut cfg = LaunchConfig::new("/bin/chrome", Vec::new(), pins);
        let a = browser_args(&cfg, Path::new("/tmp/p"));
        assert!(a.contains(&"--host-resolver-rules=MAP a.test 93.184.216.34, MAP * ~NOTFOUND".to_string()));
        assert!(a.contains(&"--no-proxy-server".to_string()));
        assert!(a.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(!a.iter().any(|x| x == "--no-sandbox"));
        assert!(!a.iter().any(|x| x.contains("LocalNetworkAccess")));
        let mut open = cfg.clone();
        open.local_network = true;
        assert!(
            browser_args(&open, Path::new("/tmp/p"))
                .iter()
                .any(|x| x.contains("LocalNetworkAccessChecks"))
        );
        cfg.sandbox = false;
        assert!(browser_args(&cfg, Path::new("/tmp/p")).contains(&"--no-sandbox".to_string()));
    }

    #[test]
    fn certificates_are_verified_unless_the_caller_turns_it_off() {
        let pins = Pins {
            pins: Vec::new(),
            refused: Vec::new(),
        };
        let mut cfg = LaunchConfig::new("/bin/chrome", Vec::new(), pins);
        let flag = "--ignore-certificate-errors".to_string();
        assert!(!browser_args(&cfg, Path::new("/tmp/p")).contains(&flag));
        cfg.verify_tls = false;
        assert!(browser_args(&cfg, Path::new("/tmp/p")).contains(&flag));
    }

    #[test]
    fn active_port_file() {
        assert_eq!(
            parse_active_port("9222\n/devtools/browser/abc\n").as_deref(),
            Some("ws://127.0.0.1:9222/devtools/browser/abc")
        );
        for bad in ["", "0\n/x", "x\n/y", "9222\n", "9222\nno-slash"] {
            assert_eq!(parse_active_port(bad), None, "{bad:?}");
        }
    }

    use bosun_scope::{Resolver, RuleSpec, Scope, ScopeSpec};

    /// Answers the first lookup of a name with a public address and every later one with loopback: a rebinder.
    #[derive(Debug)]
    struct Rebinder(Mutex<u32>);
    impl Resolver for Rebinder {
        fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<IpAddr>> {
            let mut n = self.0.lock().unwrap();
            *n += 1;
            Ok(vec![if *n == 1 {
                "93.184.216.34".parse().unwrap()
            } else {
                "127.0.0.1".parse().unwrap()
            }])
        }
    }

    fn scope(hosts: &[&str]) -> Scope {
        Scope::compile(ScopeSpec {
            include: hosts
                .iter()
                .map(|h| RuleSpec {
                    host: (*h).into(),
                    ..RuleSpec::default()
                })
                .collect(),
            exclude: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn pins_are_what_the_gate_approved_not_what_dns_says_later() {
        let gate = Gate::with_resolver(scope(&["rebind.test"]), Box::new(Rebinder(Mutex::new(0))));
        let pins = Pins::resolve(&gate, &["http://rebind.test/".into()]);
        assert_eq!(pins.pins, vec![pin("rebind.test", "93.184.216.34")]);
        // The browser is told that address and no other, whatever a second lookup would give.
        assert_eq!(pins.rules(), "MAP rebind.test 93.184.216.34, MAP * ~NOTFOUND");
        assert!(!pins.rules().contains("127.0.0.1"));
        // And the second answer really is the internal one the gate would refuse.
        assert!(
            gate.check(
                FlowSource::Crawler,
                bosun_model::Scheme::Http,
                "rebind.test",
                80,
                "/"
            )
            .is_err()
        );
    }

    #[test]
    fn refused_and_out_of_scope_hosts_get_no_rule() {
        let gate = Gate::with_resolver(scope(&["in.test"]), Box::new(Rebinder(Mutex::new(1))));
        // The only answer is loopback: refused. The other host is out of scope.
        let pins = Pins::resolve(&gate, &["http://in.test/".into(), "http://out.test/".into()]);
        assert!(pins.pins.is_empty());
        assert_eq!(pins.refused.len(), 2);
        assert_eq!(pins.rules(), "MAP * ~NOTFOUND");
    }
}
