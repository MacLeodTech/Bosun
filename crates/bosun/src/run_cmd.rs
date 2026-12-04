//! `bosun run -- <command>`: start one process with the proxy and the CA made visible to it through environment
//! variables, for that process only. Nothing is installed into the system trust store and no system proxy changes.
//!
//! The proxy is either one that is already listening (a running `bosun serve`, or `--proxy`), or, when nothing is,
//! a record-only engine that this command starts for the length of the run and stops afterwards.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::{Config, Paths};

/// The variables that point a program at the CA. Each runtime reads its own; most replace the built-in bundle,
/// which is fine because every certificate the program sees comes from the proxy.
pub const CA_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "AWS_CA_BUNDLE",
    "CARGO_HTTP_CAINFO",
    "PIP_CERT",
    "npm_config_cafile",
    "DENO_CERT",
];

/// The proxy variables, upper- and lower-case (tools differ on which they read).
pub const PROXY_VARS: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

/// Everything set in the child's environment, in order. `java_opts` is the child's own `JAVA_TOOL_OPTIONS`, if any.
pub fn child_env(
    proxy: SocketAddr,
    ca: &Path,
    no_proxy: &str,
    java_opts: Option<&str>,
) -> Vec<(String, String)> {
    let url = format!("http://{proxy}");
    let mut v = Vec::new();
    for name in PROXY_VARS {
        v.push(((*name).to_string(), url.clone()));
        v.push((name.to_lowercase(), url.clone()));
    }
    v.push(("NO_PROXY".into(), no_proxy.into()));
    v.push(("no_proxy".into(), no_proxy.into()));
    let ca = ca.display().to_string();
    for name in CA_VARS {
        v.push(((*name).to_string(), ca.clone()));
    }
    // The JVM ignores the variables above. It reads proxy settings from system properties, and its default list of
    // hosts that skip the proxy (localhost, 127.*) is cleared so the app under test is not silently bypassed. The
    // trust store is a Java key store, which this command does not build: see the docs.
    let (host, port) = (proxy.ip(), proxy.port());
    let ours = format!(
        "-Dhttp.proxyHost={host} -Dhttp.proxyPort={port} -Dhttps.proxyHost={host} -Dhttps.proxyPort={port} \
         -Dhttp.nonProxyHosts= -Dhttps.nonProxyHosts="
    );
    let java = match java_opts {
        Some(own) if !own.trim().is_empty() => format!("{own} {ours}"),
        _ => ours,
    };
    v.push(("JAVA_TOOL_OPTIONS".into(), java));
    v
}

/// What the child's exit status becomes as ours: its code, or 128 + the signal that ended it.
pub fn exit_code(status: std::process::ExitStatus) -> u8 {
    if let Some(c) = status.code() {
        return (c & 0xff) as u8;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(s) = status.signal() {
            return (128 + s).clamp(0, 255) as u8;
        }
    }
    1
}

pub struct RunArgs {
    pub proxy: Option<SocketAddr>,
    pub no_proxy: String,
    pub command: Vec<OsString>,
    /// `--config`, passed on to the engine this command may start.
    pub config_file: Option<PathBuf>,
}

fn reachable(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

/// An engine started for this run. Closing its stdin is what stops it.
struct Engine {
    child: std::process::Child,
}

impl Engine {
    fn start(paths: &Paths, config_file: Option<&Path>) -> Result<(Self, SocketAddr)> {
        let exe = std::env::current_exe().context("cannot find the bosun program to start its engine")?;
        let mut c = Command::new(exe);
        c.arg("--data-dir").arg(&paths.data);
        if let Some(f) = config_file {
            c.arg("--config").arg(f);
        }
        c.args(["serve", "--embedded"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().context("cannot start the engine")?;
        let mut line = String::new();
        let read = BufReader::new(child.stdout.take().context("no engine output")?).read_line(&mut line);
        let proxy = read
            .ok()
            .filter(|n| *n > 0)
            .and_then(|_| serde_json::from_str::<serde_json::Value>(&line).ok())
            .and_then(|v| {
                v["proxy_addr"]
                    .as_str()
                    .and_then(|a| a.parse::<SocketAddr>().ok())
            });
        let Some(proxy) = proxy else {
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut err);
            }
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "the engine did not start. If `bosun serve` is already running on this data directory, start the \
                 command with --proxy <its proxy address>.\n{}",
                err.trim()
            );
        };
        // Keep the engine's log from filling its pipe.
        if let Some(mut e) = child.stderr.take() {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut e, &mut std::io::sink());
            });
        }
        Ok((Self { child }, proxy))
    }

    fn stop(mut self) {
        drop(self.child.stdin.take());
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn run(args: RunArgs, cfg: &Config, paths: &Paths) -> Result<ExitCode> {
    let Some((program, rest)) = args.command.split_first() else {
        bail!("give a command after `--`, for example: bosun run -- curl https://example.com");
    };
    crate::private_dir(&paths.data).map_err(|e| crate::portable::not_writable(&paths.data, &e))?;
    let ca = crate::load_ca(cfg, paths)?;
    let dir = paths.data.join("run");
    crate::private_dir(&dir)?;
    let ca_file = dir.join("bosun-ca.pem");
    std::fs::write(&ca_file, ca.cert_pem()).with_context(|| format!("cannot write {}", ca_file.display()))?;

    let (engine, proxy, how) = match args.proxy {
        Some(p) => {
            if !reachable(p) {
                bail!("nothing is listening on {p}. Start `bosun serve` first, or leave out --proxy.");
            }
            (None, p, format!("the proxy you named, {p}"))
        }
        None if reachable(cfg.proxy.listen) => (
            None,
            cfg.proxy.listen,
            format!("the proxy already listening on {}", cfg.proxy.listen),
        ),
        None => {
            let (e, p) = Engine::start(paths, args.config_file.as_deref())?;
            (
                Some(e),
                p,
                format!(
                    "a record-only engine started for this run on {p} (view the flows later with `bosun serve`)"
                ),
            )
        }
    };

    let env = child_env(
        proxy,
        &ca_file,
        &args.no_proxy,
        std::env::var("JAVA_TOOL_OPTIONS").ok().as_deref(),
    );
    eprintln!("bosun run: using {how}");
    eprintln!("  proxy variables  HTTP_PROXY, HTTPS_PROXY, ALL_PROXY (and lower-case) = http://{proxy}");
    eprintln!(
        "  skip the proxy   NO_PROXY = {}",
        if args.no_proxy.is_empty() {
            "(nothing: localhost is proxied too)"
        } else {
            &args.no_proxy
        }
    );
    eprintln!(
        "  trust only the Bosun CA ({}) via {}",
        ca_file.display(),
        CA_VARS.join(", ")
    );
    eprintln!("  Java: proxy properties set; its trust store is not changed (see the docs)");
    eprintln!("  nothing was changed on this machine outside this process");

    let mut child = match Command::new(program).args(rest).envs(env).spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(engine) = engine {
                engine.stop();
            }
            bail!("cannot start `{}`: {e}", program.to_string_lossy());
        }
    };
    // Ctrl-C reaches the child too (same terminal); this command waits for it to finish.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let status = rt.block_on(async {
        let mut wait = tokio::task::spawn_blocking(move || child.wait());
        loop {
            tokio::select! {
                r = &mut wait => break r,
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    });
    if let Some(engine) = engine {
        engine.stop();
    }
    let status = status
        .context("waiting for the command")?
        .context("waiting for the command")?;
    Ok(ExitCode::from(exit_code(status)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(env: &'a [(String, String)], k: &str) -> Option<&'a str> {
        env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    #[test]
    fn proxy_and_ca_variables_are_all_set() {
        let p: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let env = child_env(p, Path::new("/x/ca.pem"), "", None);
        for n in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            assert_eq!(get(&env, n), Some("http://127.0.0.1:8080"), "{n}");
        }
        for n in CA_VARS {
            assert_eq!(get(&env, n), Some("/x/ca.pem"), "{n}");
        }
        assert_eq!(get(&env, "NO_PROXY"), Some(""));
        assert_eq!(get(&env, "no_proxy"), Some(""));
    }

    #[test]
    fn java_options_are_added_to_the_childs_own() {
        let p: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let env = child_env(p, Path::new("ca"), "", Some("-Xmx1g"));
        let j = get(&env, "JAVA_TOOL_OPTIONS").unwrap();
        assert!(j.starts_with("-Xmx1g "), "{j}");
        assert!(j.contains("-Dhttps.proxyPort=9"), "{j}");
        assert!(j.contains("-Dhttp.nonProxyHosts= "), "{j}");
    }

    #[test]
    fn a_normal_exit_code_passes_through() {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(exit_code(std::process::ExitStatus::from_raw(7 << 8)), 7);
            // Killed by SIGKILL (9).
            assert_eq!(exit_code(std::process::ExitStatus::from_raw(9)), 137);
        }
    }
}
