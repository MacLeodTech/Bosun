//! `bosun-testbed [ADDR [FETCH_TO]]`: run the planted-vulnerability server (default `127.0.0.1:8099`).
//!
//! `FETCH_TO` (an address such as `127.0.0.1:8080`) turns the blind SSRF on: `/fetch?url=` then connects there
//! for any `http://` URL it is given, whatever the host name (the out-of-band end-to-end test points it at a
//! Lookout). Without it `/fetch` fetches nothing.

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let bind = args.next().unwrap_or_else(|| "127.0.0.1:8099".into());
    let fetch_to = match args.next() {
        Some(a) => Some(a.parse().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("FETCH_TO {a:?}: {e}"))
        })?),
        None => None,
    };
    let t = bosun_testbed::start_with_fetch(&bind, None, fetch_to).await?;
    eprintln!("testbed on http://{}", t.addr);
    std::future::pending::<()>().await;
    Ok(())
}
