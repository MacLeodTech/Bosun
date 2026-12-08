//! The example plugins in `sdk/examples`, built for WebAssembly and run through the host: one test per hook.
//!
//! The build needs the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`). Without it
//! these tests skip locally and fail under CI (where `CI` is set), so a missing target cannot hide a broken SDK.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use bosun_plugin::hooks::{self as h, names};
use bosun_plugin::{Capability, Host, Limits, Net, NetReply, Plugin, Trust};
use bosun_scope::{Gate, Pinned};

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdk/examples")
}

/// Build the examples once; `None` (and a note) when this machine cannot.
fn built() -> Option<PathBuf> {
    static BUILT: OnceLock<Option<PathBuf>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let dir = examples();
            let out = Command::new(env!("CARGO"))
                .args([
                    "build",
                    "--release",
                    "--target",
                    "wasm32-unknown-unknown",
                    "--quiet",
                ])
                .current_dir(&dir)
                // cargo-llvm-cov instruments its own build through the environment; the wasm build has no profiler runtime.
                .env_clear()
                .envs(std::env::vars().filter(|(k, _)| !coverage_env(k)))
                .output()
                .unwrap();
            if out.status.success() {
                return Some(dir.join("target/wasm32-unknown-unknown/release"));
            }
            let why = String::from_utf8_lossy(&out.stderr);
            assert!(
                std::env::var_os("CI").is_none(),
                "the example plugins do not build: {why}"
            );
            eprintln!("skipping: the example plugins do not build here: {why}");
            None
        })
        .clone()
}

struct NoNet;

/// Answers every request with a Git head and counts what it was asked.
struct Canned(std::sync::Mutex<Vec<String>>);
impl Net for Canned {
    fn send(&self, p: &Pinned, r: &bosun_plugin::HttpRequest, _: &[u8]) -> Result<NetReply, String> {
        self.0
            .lock()
            .unwrap()
            .push(format!("{}:{} {} {}", p.host, p.port, r.method, r.url));
        Ok((200, vec![], b"ref: refs/heads/main\n".to_vec()))
    }
}
impl Net for NoNet {
    fn send(&self, _: &Pinned, _: &bosun_plugin::HttpRequest, _: &[u8]) -> Result<NetReply, String> {
        Err("no network in this test".into())
    }
}

fn load(file: &str, hooks: &[&str]) -> Option<Plugin> {
    let dir = built()?;
    let wasm = std::fs::read(dir.join(file)).unwrap();
    let list = hooks
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(",");
    let manifest = format!(r#"{{"name":"example","version":"1.0.0","abi":1,"hooks":[{list}]}}"#);
    Some(
        Plugin::load(
            manifest.as_bytes(),
            &wasm,
            None,
            &Trust::default(),
            &[] as &[Capability],
            Limits::default(),
        )
        .unwrap(),
    )
}

fn call<I: serde::Serialize, O: serde::de::DeserializeOwned>(
    p: &Plugin,
    hook: &str,
    input: &I,
) -> Result<O, bosun_plugin::PluginError> {
    let gate = Gate::default();
    p.hook(
        hook,
        input,
        &Host {
            gate: &gate,
            net: &NoNet,
        },
    )
}

fn b64(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s)
}

fn flow(response: &str) -> h::Flow {
    h::Flow {
        id: 1,
        scheme: "http".into(),
        host: "example.test".into(),
        port: 80,
        method: "GET".into(),
        path: "/".into(),
        status: Some(200),
        request: b64("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"),
        response: Some(b64(response)),
    }
}

#[test]
fn passive_check_reports_a_debug_header_and_nothing_otherwise() {
    let Some(p) = load("header_audit.wasm", &[names::PASSIVE_CHECK]) else {
        return;
    };
    let hit: h::PassiveOutput = call(
        &p,
        names::PASSIVE_CHECK,
        &h::PassiveInput {
            flow: flow("HTTP/1.1 200 OK\r\nX-Debug: on\r\n\r\nhi"),
        },
    )
    .unwrap();
    assert_eq!(hit.findings.len(), 1);
    assert_eq!(hit.findings[0].key, "x-debug");
    assert_eq!(hit.findings[0].severity, h::Severity::Low);
    let none: h::PassiveOutput = call(
        &p,
        names::PASSIVE_CHECK,
        &h::PassiveInput {
            flow: flow("HTTP/1.1 200 OK\r\n\r\nhi"),
        },
    )
    .unwrap();
    assert!(none.findings.is_empty());
}

#[test]
fn payload_generate_honours_the_limit_and_process_transforms() {
    let Some(p) = load(
        "payload_tools.wasm",
        &[names::PAYLOAD_GENERATE, names::PAYLOAD_PROCESS],
    ) else {
        return;
    };
    let g: h::GenerateOutput = call(&p, names::PAYLOAD_GENERATE, &h::GenerateInput { limit: 2 }).unwrap();
    assert_eq!(g.payloads.len(), 2);
    let o: h::ProcessOutput = call(
        &p,
        names::PAYLOAD_PROCESS,
        &h::ProcessInput {
            payload: "abc".into(),
        },
    )
    .unwrap();
    assert_eq!(o.payload, "x-ABC");
}

#[test]
fn message_hooks_edit_view_and_act() {
    let Some(p) = load(
        "message_tools.wasm",
        &[names::MESSAGE_EDIT, names::MESSAGE_VIEW, names::CONTEXT_ACTION],
    ) else {
        return;
    };
    let req = h::MessageInput {
        direction: h::Direction::Request,
        message: b64("POST / HTTP/1.1\r\nHost: a\r\n\r\nbody"),
    };
    let e: h::EditOutput = call(&p, names::MESSAGE_EDIT, &req).unwrap();
    use base64::Engine as _;
    let edited = base64::engine::general_purpose::STANDARD
        .decode(e.message.unwrap())
        .unwrap();
    assert_eq!(
        edited,
        b"POST / HTTP/1.1\r\nHost: a\r\nX-Tested-By: message-tools\r\n\r\nbody"
    );
    let resp = h::MessageInput {
        direction: h::Direction::Response,
        message: req.message.clone(),
    };
    assert_eq!(
        call::<_, h::EditOutput>(&p, names::MESSAGE_EDIT, &resp)
            .unwrap()
            .message,
        None
    );

    let v: h::ViewOutput = call(&p, names::MESSAGE_VIEW, &req).unwrap();
    assert_eq!(
        (v.title.as_deref(), v.text.as_str()),
        (Some("Body size"), "4 bytes")
    );

    let a: h::ActionOutput = call(
        &p,
        names::CONTEXT_ACTION,
        &h::ActionInput {
            action: "count-headers".into(),
            flow: flow("HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n"),
        },
    )
    .unwrap();
    assert_eq!(a.message, "2 response headers");
    let bad = call::<_, h::ActionOutput>(
        &p,
        names::CONTEXT_ACTION,
        &h::ActionInput {
            action: "nope".into(),
            flow: flow("HTTP/1.1 200 OK\r\n\r\n"),
        },
    );
    assert!(matches!(bad, Err(bosun_plugin::PluginError::Failed(m)) if m.contains("unknown action")));
}

#[test]
fn a_hook_the_plugin_does_not_list_is_not_called() {
    let Some(p) = load("payload_tools.wasm", &[names::PAYLOAD_GENERATE]) else {
        return;
    };
    let r = call::<_, h::ProcessOutput>(
        &p,
        names::PAYLOAD_PROCESS,
        &h::ProcessInput { payload: "a".into() },
    );
    assert!(matches!(r, Err(bosun_plugin::PluginError::UnknownHook(_))));
}

#[test]
fn active_check_sends_its_probe_through_the_host_and_reports_what_it_finds() {
    let Some(dir) = built() else {
        return;
    };
    let wasm = std::fs::read(dir.join("exposed_files.wasm")).unwrap();
    let manifest =
        br#"{"name":"example","version":"1.0.0","abi":1,"hooks":["active_check"],"capabilities":["http"]}"#;
    let p = Plugin::load(
        manifest,
        &wasm,
        None,
        &Trust::default(),
        &[Capability::Http],
        Limits::default(),
    )
    .unwrap();
    let gate = Gate::new(
        bosun_scope::Scope::compile(bosun_scope::ScopeSpec {
            include: vec![bosun_scope::RuleSpec {
                host: "203.0.113.9".into(),
                ..Default::default()
            }],
            exclude: vec![],
        })
        .unwrap(),
    );
    let net = Canned(Default::default());
    let mut f = flow("HTTP/1.1 200 OK\r\n\r\nhi");
    f.host = "203.0.113.9".into();
    let out: h::ActiveOutput = p
        .hook(
            names::ACTIVE_CHECK,
            &h::ActiveInput { flow: f },
            &Host {
                gate: &gate,
                net: &net,
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].key, "git-head");
    assert_eq!(
        *net.0.lock().unwrap(),
        ["203.0.113.9:80 GET http://203.0.113.9:80/.git/HEAD"]
    );

    // A host outside the scope is refused by the gate before the net is asked, and the plugin reports an error.
    let mut other = flow("HTTP/1.1 200 OK\r\n\r\nhi");
    other.host = "198.51.100.7".into();
    let refused = p.hook::<_, h::ActiveOutput>(
        names::ACTIVE_CHECK,
        &h::ActiveInput { flow: other },
        &Host {
            gate: &gate,
            net: &net,
        },
    );
    assert!(refused.is_err());
    assert_eq!(net.0.lock().unwrap().len(), 1);
}

/// Variables a coverage run sets that must not reach the nested wasm build.
fn coverage_env(name: &str) -> bool {
    name.contains("RUSTFLAGS")
        || name.starts_with("CARGO_LLVM_COV")
        || name == "LLVM_PROFILE_FILE"
        || name.starts_with("RUSTC_")
}

/// The per-call cost of `Plugin::call` (a fresh instance each call), measured on the real example modules. Not run by
/// default (the number only means something in a release build):
///
/// `cargo test -p bosun-plugin --release --test examples -- --ignored --nocapture per_call_cost`
#[test]
#[ignore = "a measurement, not a check"]
fn per_call_cost_of_a_fresh_instance() {
    for (file, hook) in [
        ("header_audit.wasm", names::PASSIVE_CHECK),
        ("payload_tools.wasm", names::PAYLOAD_GENERATE),
    ] {
        let Some(p) = load(file, &[hook]) else {
            return;
        };
        let size = std::fs::read(built().unwrap().join(file)).unwrap().len();
        let input = if hook == names::PASSIVE_CHECK {
            serde_json::to_value(h::PassiveInput {
                flow: flow("HTTP/1.1 200 OK\r\nX-Debug: on\r\n\r\nhi"),
            })
            .unwrap()
        } else {
            serde_json::to_value(h::GenerateInput { limit: 2 }).unwrap()
        };
        let gate = Gate::default();
        let host = Host {
            gate: &gate,
            net: &NoNet,
        };
        for _ in 0..50 {
            p.call(hook, &input, &host).unwrap();
        }
        let n = 2000u32;
        let t = std::time::Instant::now();
        for _ in 0..n {
            p.call(hook, &input, &host).unwrap();
        }
        let per = t.elapsed() / n;
        println!("per-call cost: {file} ({size} bytes) {hook}: {per:?} per call over {n} calls");
    }
}
