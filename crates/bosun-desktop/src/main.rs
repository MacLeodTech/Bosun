//! The desktop app: a native window on the web UI, with the engine as a child process.
//!
//! It starts `bosun serve --embedded` (loopback only, ends when this process's end of its stdin closes, so it never
//! outlives the app) and signs in with the one-time ticket from the engine's handshake: no password is asked for.
//! The window has no Tauri IPC commands at all, so a bug in the UI cannot reach anything beyond what the
//! authenticated API already allows, and it may only navigate to the engine's own origin.
//!
//! Only one instance runs per data directory: a second launch focuses the first window and exits (`single`).
//!
//! Sign-in happens inside the webview, on a page the engine serves without any script (`/healthz`): the shell
//! evaluates one synchronous request to `POST /api/v1/auth/ticket` there, so the session cookie is stored by the
//! webview's own cookie jar from the engine's `Set-Cookie` (HttpOnly, SameSite=Strict) and the shell never has to
//! write cookies through the platform's cookie APIs. Then it navigates to the UI and shows the window.
//!
//! When a run ends because the engine died (or could not start), the reason is left in `desktop-error.txt`; the next
//! launch shows it once in a small window of its own (`notice`).
//!
//! `BOSUN_DESKTOP_SMOKE=1` is for CI: once the UI has loaded it asks the page's own origin for `/auth/me` with the
//! webview's cookie, and exits 0 if that answers 200 (1 otherwise). It needs a display (`xvfb-run` on Linux).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod checker;
mod engine;
mod notice;
mod single;
mod update;

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

use engine::Engine;

/// The smoke run's verdict: 0 pending, 1 passed, 2 failed.
static SMOKE: AtomicI32 = AtomicI32::new(0);

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("BOSUN_LOG")
                .unwrap_or_else(|_| "info,hyper=warn".into()),
        )
        .init();
    if let Err(e) = run() {
        fail(&format!("{e:#}"));
        std::process::exit(1);
    }
}

/// A release build on Windows has no console, so leave the reason where a person can find it.
fn fail(msg: &str) {
    tracing::error!("{msg}");
    let _ = std::fs::write(engine::data_dir().join("desktop-error.txt"), msg);
    eprintln!("bosun-desktop: {msg}");
}

/// A synchronous request on the engine's own page: the ticket goes straight from the shell into the request body and
/// the page has no script that could read it. Returns the HTTP status.
fn sign_in_script(ticket: &str) -> String {
    let body = serde_json::json!({ "ticket": ticket }).to_string();
    let body = serde_json::to_string(&body).unwrap_or_default();
    format!(
        "(() => {{ var x = new XMLHttpRequest(); x.open('POST', '/api/v1/auth/ticket', false); \
         x.setRequestHeader('content-type', 'application/json'); x.send({body}); return x.status; }})()"
    )
}

fn run() -> Result<()> {
    let smoke = std::env::var_os("BOSUN_DESKTOP_SMOKE").is_some();
    let data = engine::data_dir();
    let guard = match single::acquire(&data)? {
        single::Instance::Running => {
            tracing::info!("Bosun is already running; asked it to show its window");
            return Ok(());
        }
        single::Instance::First(g) => g,
    };

    let engine: Arc<Mutex<Option<Engine>>> = Arc::new(Mutex::new(None));
    let stopping = Arc::new(AtomicBool::new(false));

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup({
            let (engine, stopping, data) = (engine.clone(), stopping.clone(), data.clone());
            move |app| {
                // Start the engine as late as possible: its login ticket only lasts a minute.
                // A smoke run has no OS keychain to rely on; it keeps the data key in a file.
                let env: &[(&str, &str)] = if smoke { &[("BOSUN_DATA_KEY_STORE", "file")] } else { &[] };
                let bin = engine::find_engine();
                tracing::info!(engine = %bin.display(), data = %data.display(), "starting the engine");
                let started = Engine::start(&bin, &data, env, Duration::from_secs(120))?;
                let hs = started.handshake.clone();
                tracing::info!(version = %hs.version, api = %hs.api_url, proxy = %hs.proxy_addr, "the engine is ready");
                *engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(started);

                let root: tauri::Url = format!("{}/", hs.api_url.trim_end_matches('/'))
                    .parse()
                    .context("bad UI URL")?;
                let origin = format!("{}://{}", root.scheme(), root.authority());
                let ticket = Mutex::new(Some(hs.login_ticket));

                // `/healthz` first: a page of the engine's own origin with no script, to sign in from. The window
                // stays hidden until the session cookie is in and the UI has loaded.
                let probe = root.join("healthz")?;
                let uiroot = root.clone();
                WebviewWindowBuilder::new(app, "main", WebviewUrl::External(probe))
                    .title("Bosun")
                    .inner_size(1400.0, 900.0)
                    .min_inner_size(900.0, 600.0)
                    .visible(false)
                    // Only our own UI may load in this window; anything else (a link in a response) is refused.
                    .on_navigation(move |u| format!("{}://{}", u.scheme(), u.authority()) == origin)
                    .on_page_load(move |w, p| {
                        if !matches!(p.event(), PageLoadEvent::Finished) {
                            return;
                        }
                        match p.url().path() {
                            "/healthz" => {
                                let Some(t) = ticket.lock().ok().and_then(|mut t| t.take()) else {
                                    return;
                                };
                                let (win, next) = (w.clone(), uiroot.clone());
                                let _ = w.eval_with_callback(sign_in_script(&t), move |status| {
                                    if status.trim() == "200" {
                                        let _ = win.navigate(next.clone());
                                    } else {
                                        fail(&format!("the engine refused the login ticket (HTTP {status})"));
                                        win.app_handle().exit(1);
                                    }
                                });
                            }
                            "/" => {
                                if !smoke {
                                    let _ = w.show();
                                    return;
                                }
                                let js = "(() => { var x = new XMLHttpRequest(); x.open('GET', '/api/v1/auth/me', false); \
                                          x.send(); return x.status; })()";
                                let _ = w.eval_with_callback(js, |r| {
                                    tracing::info!(answer = %r, "smoke run: /auth/me from inside the webview");
                                    SMOKE.store(if r.trim() == "200" { 1 } else { 2 }, Ordering::SeqCst);
                                });
                            }
                            _ => {}
                        }
                    })
                    .build()?;

                // Say why the last run ended, if it left a reason. A smoke run has no one to read it.
                if !smoke && let Some(reason) = notice::take_last_error(&data) {
                    show_notice(app, &reason);
                }

                // A second launch brings this window forward.
                let handle = app.handle().clone();
                let install_data = data.clone();
                guard.serve_requests(move |req| match req {
                    single::Request::Focus => {
                        let h = handle.clone();
                        let _ = handle.run_on_main_thread(move || {
                            if let Some(w) = h.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        });
                    }
                    // Not in a smoke run: nothing there has asked a person.
                    single::Request::Install if !smoke => {
                        let (h, d) = (handle.clone(), install_data.clone());
                        tauri::async_runtime::spawn(async move { checker::install(&h, &d).await });
                    }
                    single::Request::Install => {}
                });

                watch_engine(app.handle().clone(), engine.clone(), stopping.clone());
                if !smoke {
                    checker::start(app.handle(), data.clone());
                }
                if smoke {
                    watch_smoke(app.handle().clone());
                }
                Ok(())
            }
        })
        .build(tauri::generate_context!())
        .context("cannot start the window")?;

    let code = app.run_return({
        let (engine, stopping) = (engine.clone(), stopping.clone());
        move |app, event| {
            // Closing the main window ends the app even if the notice window is still open.
            if let RunEvent::WindowEvent {
                label,
                event: tauri::WindowEvent::Destroyed,
                ..
            } = &event
                && label == "main"
            {
                app.exit(0);
            }
            if let RunEvent::Exit = event {
                stopping.store(true, Ordering::SeqCst);
                if let Some(e) = engine.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                    e.shutdown(Duration::from_secs(10));
                }
            }
        }
    });
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

/// A small window with the reason the last run ended. It has no IPC and may only show its own `data:` page.
fn show_notice(app: &tauri::App, reason: &str) {
    let built = tauri::Url::parse(&notice::data_url(&notice::page(reason)))
        .map_err(anyhow::Error::from)
        .and_then(|url| {
            WebviewWindowBuilder::new(app, "notice", WebviewUrl::External(url))
                .title("Bosun")
                .inner_size(520.0, 260.0)
                .on_navigation(|u| u.scheme() == "data")
                .build()
                .map_err(anyhow::Error::from)
        });
    if let Err(e) = built {
        // Nothing more to be done: the reason was logged when it happened.
        tracing::warn!("cannot show the last run's reason: {e:#}");
    }
}

/// If the engine dies under us, say so and quit rather than show a window that cannot work.
fn watch_engine(handle: AppHandle, engine: Arc<Mutex<Option<Engine>>>, stopping: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if stopping.load(Ordering::SeqCst) {
                return;
            }
            let status = engine
                .lock()
                .ok()
                .and_then(|mut e| e.as_mut().and_then(Engine::exited));
            if let Some(s) = status {
                fail(&format!(
                    "the engine stopped unexpectedly ({s}); start Bosun again"
                ));
                handle.exit(1);
                return;
            }
        }
    });
}

/// The smoke run ends when the page has answered, or after a minute.
fn watch_smoke(handle: AppHandle) {
    std::thread::spawn(move || {
        for _ in 0..120 {
            std::thread::sleep(Duration::from_millis(500));
            match SMOKE.load(Ordering::SeqCst) {
                1 => return handle.exit(0),
                2 => return handle.exit(1),
                _ => {}
            }
        }
        fail("smoke run: the page did not answer in time");
        handle.exit(1);
    });
}
