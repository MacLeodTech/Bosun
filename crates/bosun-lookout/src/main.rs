//! The `bosun-lookout` command.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use bosun_lookout::token::{hash_key, new_client_key};
use bosun_lookout::{Config, start};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "bosun-lookout",
    version,
    about = "Lookout: Bosun's out-of-band (OAST) interaction server"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the DNS, HTTP(S) and SMTP listeners and the polling API.
    Serve {
        /// Configuration file (TOML).
        #[arg(short, long, env = "LOOKOUT_CONFIG")]
        config: PathBuf,
    },
    /// Make a client key: prints the key (give it to the client, once) and the `[[client]]` entry for the config.
    Keygen {
        /// A name for the client, shown in logs.
        name: String,
    },
    /// Exit 0 when the API answers its health check (for container HEALTHCHECK; no curl needed).
    Healthcheck {
        /// The API address to ask (default: the one in the config, else 127.0.0.1:8090).
        #[arg(short, long, env = "LOOKOUT_CONFIG")]
        config: Option<PathBuf>,
    },
}

fn load(path: &PathBuf) -> Result<Config> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Config::parse(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

fn healthcheck(api: SocketAddr) -> bool {
    use std::io::{Read, Write};
    let ip = if api.ip().is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        api.ip()
    };
    let addr = SocketAddr::new(ip, api.port());
    let t = std::time::Duration::from_secs(3);
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, t) else {
        return false;
    };
    s.set_read_timeout(Some(t)).ok();
    s.set_write_timeout(Some(t)).ok();
    if s.write_all(format!("GET /healthz HTTP/1.0\r\nHost: {addr}\r\n\r\n").as_bytes())
        .is_err()
    {
        return false;
    }
    let mut buf = Vec::new();
    let _ = s.take(1024).read_to_end(&mut buf);
    buf.starts_with(b"HTTP/1.0 200") || buf.starts_with(b"HTTP/1.1 200")
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("bosun-lookout: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { name } => {
            let key = new_client_key();
            println!("key: {key}");
            println!();
            println!("[[client]]");
            println!("name = {name:?}");
            println!("key_sha256 = \"{}\"", hash_key(&key));
            eprintln!(
                "\nGive the client the key above; only its hash goes in the config. The key is not stored anywhere."
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Healthcheck { config } => {
            let api = match config {
                Some(p) => load(&p)?.api_listen,
                None => SocketAddr::from((Ipv4Addr::LOCALHOST, 8090)),
            };
            Ok(if healthcheck(api) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Cmd::Serve { config } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_env("LOOKOUT_LOG")
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();
            let cfg = load(&config)?;
            let mut lookout = start(&cfg).await?;
            tracing::info!(domain = %cfg.domain, addrs = ?lookout.addrs, "Lookout is listening");
            if cfg.public_ipv4.is_none() && cfg.public_ipv6.is_none() {
                tracing::warn!(
                    "neither public_ipv4 nor public_ipv6 is set: DNS answers will be empty, so HTTP and SMTP callbacks cannot reach this server by name"
                );
            }
            tokio::select! {
                () = lookout.wait() => anyhow::bail!("a listener stopped"),
                () = shutdown_signal() => {}
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Ctrl-C, or SIGTERM (what `docker stop` and systemd send).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
