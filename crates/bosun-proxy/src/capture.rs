//! Per-OS local capture (WP-78): the firewall rules (or proxy settings) that send this machine's own web traffic
//! to an invisible Bosun listener.
//!
//! This module only generates text. It never runs a command, never touches the firewall and never needs root; the
//! owner reads the plan and pastes it into a root shell. Because the output is shell text, every value that goes
//! into it is parsed into a type first (a loopback address, ports as `u16`, a user name that matches
//! [`valid_user`]) and the text is built from those parsed values, never from the raw input.
//!
//! * Linux: an nftables table of its own (`inet bosun_capture`), so teardown is one command, with an exemption for
//!   the user Bosun runs as (otherwise the proxy's own upstream connections would be redirected back into it).
//! * macOS: a pf anchor with `rdr` on `lo0` and `route-to lo0`, with the same user exemption.
//! * Windows: explicit proxy settings only (`netsh winhttp` and the per-user Internet Settings). True transparent
//!   capture needs a WFP driver, which is not planned.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

/// Most ports one plan may capture.
pub const MAX_PORTS: usize = 16;
/// The ports captured when none are given.
pub const DEFAULT_PORTS: [u16; 2] = [80, 443];
/// The nftables table, the pf anchor and the name used in comments.
const NAME: &str = "bosun_capture";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    Linux,
    Macos,
    Windows,
}

impl std::str::FromStr for TargetOs {
    type Err = CaptureError;
    fn from_str(s: &str) -> Result<Self, CaptureError> {
        match s.to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" | "mac" => Ok(Self::Macos),
            "windows" | "win" => Ok(Self::Windows),
            _ => Err(CaptureError::Os),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptureError {
    #[error("the operating system must be linux, macos or windows")]
    Os,
    #[error("the listener must be a loopback address with a port, such as 127.0.0.1:8081")]
    Listener,
    #[error("the port list needs 1 to {MAX_PORTS} ports, each 1 to 65535, and not the listener's own port")]
    Ports,
    #[error("the user name must match ^[A-Za-z_][A-Za-z0-9._-]{{0,31}}$")]
    User,
}

/// What to capture and where to send it.
#[derive(Debug, Clone)]
pub struct CaptureRequest {
    pub os: TargetOs,
    /// The invisible listener the traffic goes to. Loopback only.
    pub listener: SocketAddr,
    /// The user Bosun runs as; its own traffic is not captured. Unused for Windows.
    pub run_as: String,
    /// Destination TCP ports to capture.
    pub ports: Vec<u16>,
}

/// The generated plan. All of it is text for a person to read and run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CapturePlan {
    pub os: TargetOs,
    pub listener: String,
    pub ports: Vec<u16>,
    /// Commands that turn capture on (run as root, or as the user for Windows' per-user settings).
    pub setup: String,
    /// Commands that turn it off again.
    pub teardown: String,
    /// What the plan does not do, and what to check.
    pub notes: Vec<String>,
}

/// A user name as the generated text may contain it: letters, digits, `_`, `-` and `.` (macOS short names such as
/// `jane.doe` and `Jane.Doe` are common), starting with a letter or `_`, at most 32 characters.
pub fn valid_user(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0] == b'_' || b[0].is_ascii_alphabetic())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'-' | b'.'))
}

/// Check the ports: 1 to [`MAX_PORTS`] distinct values, none zero. Sorted and de-duplicated.
pub fn clean_ports(ports: &[u16]) -> Result<Vec<u16>, CaptureError> {
    let mut v = ports.to_vec();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() || v.len() > MAX_PORTS || v[0] == 0 {
        return Err(CaptureError::Ports);
    }
    Ok(v)
}

/// Parse a comma-separated port list such as `80,443` (for the CLI and the API).
pub fn parse_ports(s: &str) -> Result<Vec<u16>, CaptureError> {
    let mut v = Vec::new();
    for p in s.split(',') {
        v.push(p.trim().parse::<u16>().map_err(|_| CaptureError::Ports)?);
    }
    clean_ports(&v)
}

fn port_set(ports: &[u16]) -> String {
    ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

/// Build the plan, or say why the input is refused.
pub fn plan(req: &CaptureRequest) -> Result<CapturePlan, CaptureError> {
    if !req.listener.ip().is_loopback() || req.listener.port() == 0 {
        return Err(CaptureError::Listener);
    }
    let ports = clean_ports(&req.ports)?;
    if ports.contains(&req.listener.port()) {
        return Err(CaptureError::Ports);
    }
    if req.os != TargetOs::Windows && !valid_user(&req.run_as) {
        return Err(CaptureError::User);
    }
    let (setup, teardown, notes) = match req.os {
        TargetOs::Linux => linux(req.listener, &req.run_as, &ports),
        TargetOs::Macos => macos(req.listener, &req.run_as, &ports),
        TargetOs::Windows => windows(req.listener, &ports),
    };
    Ok(CapturePlan {
        os: req.os,
        listener: req.listener.to_string(),
        ports,
        setup,
        teardown,
        notes,
    })
}

fn linux(l: SocketAddr, user: &str, ports: &[u16]) -> (String, String, Vec<String>) {
    let (fam, any_loop, other) = match l.ip() {
        IpAddr::V4(_) => ("ipv4", "ip daddr 127.0.0.0/8 return", "IPv6"),
        IpAddr::V6(_) => ("ipv6", "ip6 daddr ::1 return", "IPv4"),
    };
    let setup = format!(
        "sudo nft -f - <<'EOF'\n\
         table inet {NAME} {{\n\
         \x20 chain output {{\n\
         \x20   type nat hook output priority -100; policy accept;\n\
         \x20   meta skuid \"{user}\" return\n\
         \x20   {any_loop}\n\
         \x20   meta nfproto {fam} tcp dport {{ {ports} }} redirect to :{port}\n\
         \x20 }}\n\
         }}\n\
         EOF\n",
        ports = port_set(ports),
        port = l.port(),
    );
    let teardown = format!("sudo nft delete table inet {NAME}\n");
    let notes = vec![
        format!(
            "Traffic made by the user \"{user}\" is not captured, so run Bosun as that user (its upstream connections would otherwise loop back into the listener)."
        ),
        format!("Only this machine's own {fam} traffic is captured; {other} traffic and forwarded traffic (containers, other hosts) are not."),
        format!("The rules live in their own table, so `sudo nft delete table inet {NAME}` removes all of them and nothing else; they do not survive a reboot."),
        "The listener must have `invisible` on; Bosun reads the original destination from the kernel (SO_ORIGINAL_DST).".to_string(),
        "Clients must trust the Bosun CA for HTTPS. Not tested against a live firewall in CI (needs root).".to_string(),
    ];
    (setup, teardown, notes)
}

fn macos(l: SocketAddr, user: &str, ports: &[u16]) -> (String, String, Vec<String>) {
    let (inet, addr) = match l.ip() {
        IpAddr::V4(a) => ("inet", a.to_string()),
        IpAddr::V6(a) => ("inet6", a.to_string()),
    };
    let ps = port_set(ports);
    let port = l.port();
    let setup = format!(
        "# Once: add these two lines to /etc/pf.conf (translation anchors before filter anchors), then `sudo pfctl -f /etc/pf.conf`:\n\
         #   rdr-anchor \"{NAME}\"\n\
         #   anchor \"{NAME}\"\n\
         sudo pfctl -E\n\
         sudo pfctl -a {NAME} -f - <<'EOF'\n\
         rdr pass on lo0 {inet} proto tcp from any to any port {{ {ps} }} -> {addr} port {port}\n\
         pass out route-to (lo0 {addr}) {inet} proto tcp from any to any port {{ {ps} }} user != {user} keep state\n\
         EOF\n"
    );
    let teardown =
        format!("sudo pfctl -a {NAME} -F all\n# then, if you enabled pf only for this: sudo pfctl -d\n");
    let notes = vec![
        format!("Traffic made by the user \"{user}\" is not captured, so run Bosun as that user."),
        "macOS has no SO_ORIGINAL_DST: Bosun does not yet look up the original destination through pf, so the listener works out the target from the TLS server name or the Host header. Traffic without either, and non-standard ports, cannot be recovered.".to_string(),
        format!("The rules are in the anchor \"{NAME}\"; `-F all` empties it. They do not survive a reboot unless /etc/pf.conf is changed to load them."),
        "Clients must trust the Bosun CA for HTTPS. Not tested against a live pf (needs root and macOS).".to_string(),
    ];
    (setup, teardown, notes)
}

fn windows(l: SocketAddr, ports: &[u16]) -> (String, String, Vec<String>) {
    let server = match l.ip() {
        IpAddr::V4(a) => format!("{a}:{}", l.port()),
        IpAddr::V6(a) => format!("[{a}]:{}", l.port()),
    };
    let setup = format!(
        "rem Run in an elevated prompt (netsh) and as the user (reg):\n\
         netsh winhttp set proxy proxy-server=\"{server}\" bypass-list=\"<local>\"\n\
         reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyServer /t REG_SZ /d \"{server}\" /f\n\
         reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyEnable /t REG_DWORD /d 1 /f\n"
    );
    let teardown = "netsh winhttp reset proxy\n\
         reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyEnable /t REG_DWORD /d 0 /f\n"
        .to_string();
    let notes = vec![
        "Windows gets an explicit proxy only: applications that honour the system proxy (browsers, WinHTTP and WinINet clients) use it; others ignore it. True transparent capture needs a WFP driver, which is not planned.".to_string(),
        format!(
            "System proxy settings cover all HTTP and HTTPS, not just the ports {}; the listener does not need `invisible`.",
            port_set(ports)
        ),
        "Nothing exempts Bosun's own traffic: set no upstream proxy for it, or it may loop through the system proxy. Clients must trust the Bosun CA. Not tested on Windows.".to_string(),
    ];
    (setup, teardown, notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(os: TargetOs) -> CaptureRequest {
        CaptureRequest {
            os,
            listener: "127.0.0.1:8081".parse().unwrap(),
            run_as: "bosun".into(),
            ports: DEFAULT_PORTS.to_vec(),
        }
    }

    #[test]
    fn linux_plan_has_its_own_table_exemption_and_teardown() {
        let p = plan(&req(TargetOs::Linux)).unwrap();
        assert!(p.setup.contains("table inet bosun_capture"));
        assert!(p.setup.contains("meta skuid \"bosun\" return"));
        assert!(p.setup.contains("tcp dport { 80, 443 } redirect to :8081"));
        assert_eq!(p.teardown.trim(), "sudo nft delete table inet bosun_capture");
    }

    #[test]
    fn macos_plan_redirects_and_exempts_the_user() {
        let p = plan(&req(TargetOs::Macos)).unwrap();
        assert!(p.setup.contains("rdr pass on lo0 inet proto tcp"));
        assert!(p.setup.contains("-> 127.0.0.1 port 8081"));
        assert!(p.setup.contains("route-to (lo0 127.0.0.1)"));
        assert!(p.setup.contains("user != bosun"));
        assert!(p.teardown.contains("pfctl -a bosun_capture -F all"));
    }

    #[test]
    fn windows_plan_is_an_explicit_proxy() {
        let mut r = req(TargetOs::Windows);
        r.run_as = "Not A Unix Name".into(); // unused on Windows
        let p = plan(&r).unwrap();
        assert!(
            p.setup
                .contains("netsh winhttp set proxy proxy-server=\"127.0.0.1:8081\"")
        );
        assert!(p.setup.contains("ProxyEnable"));
        assert!(p.teardown.contains("netsh winhttp reset proxy"));
        assert!(!p.setup.contains("Not A Unix Name"));
    }

    #[test]
    fn ipv6_listener_uses_the_ipv6_family() {
        let mut r = req(TargetOs::Linux);
        r.listener = "[::1]:8081".parse().unwrap();
        let p = plan(&r).unwrap();
        assert!(p.setup.contains("meta nfproto ipv6"));
        assert!(p.setup.contains("ip6 daddr ::1 return"));
    }

    /// Regression: the plan is shell text, so nothing a caller types may reach it unchecked.
    #[test]
    fn hostile_input_is_refused() {
        for bad in [
            "bosun; rm -rf /",
            "bosun\" return\n flush ruleset #",
            "$(id)",
            "`id`",
            "1bosun",
            "-bosun",
            ".bosun",
            "bo sun",
            "bosun/../x",
            "",
            "a b",
            "bosun\n",
            &"a".repeat(33),
        ] {
            for os in [TargetOs::Linux, TargetOs::Macos] {
                let mut r = req(os);
                r.run_as = bad.to_string();
                assert_eq!(plan(&r), Err(CaptureError::User), "{bad:?}");
            }
        }
        for os in ["linux; id", "bsd", ""] {
            assert!(os.parse::<TargetOs>().is_err());
        }
    }

    #[test]
    fn listener_must_be_loopback_with_a_port() {
        for l in [
            "0.0.0.0:8081",
            "192.168.1.5:8081",
            "[::]:8081",
            "8.8.8.8:80",
            "127.0.0.1:0",
        ] {
            let mut r = req(TargetOs::Linux);
            r.listener = l.parse().unwrap();
            assert_eq!(plan(&r), Err(CaptureError::Listener), "{l}");
        }
        assert!(parse_ports("80;id").is_err());
    }

    #[test]
    fn ports_are_bounded() {
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("65536").is_err());
        assert!(parse_ports("").is_err());
        assert!(parse_ports("-1").is_err());
        let many = (1..=17).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        assert!(parse_ports(&many).is_err());
        let ok = (1..=16).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        assert_eq!(parse_ports(&ok).unwrap().len(), 16);
        assert_eq!(parse_ports("443, 80,443").unwrap(), vec![80, 443]);
        let mut r = req(TargetOs::Linux);
        r.ports = vec![8081];
        assert_eq!(plan(&r), Err(CaptureError::Ports));
    }

    #[test]
    fn user_rule_matches_the_documented_pattern() {
        for ok in [
            "bosun",
            "_apt",
            "a",
            "svc-bosun_1",
            "Scott.MacLeod",
            "jane.doe",
            &"a".repeat(32),
        ] {
            assert!(valid_user(ok), "{ok}");
        }
    }
}
