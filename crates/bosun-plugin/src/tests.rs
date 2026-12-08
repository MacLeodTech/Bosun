#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicU32, Ordering};

use bosun_scope::{RuleSpec, Scope, ScopeSpec};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;

/// A guest with the plumbing every plugin needs (a bump allocator and the memory) and `body` as `bosun_call`.
fn guest(imports: &str, memory: &str, extra: &str, body: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
          {imports}
          {memory}
          (global $bump (mut i32) (i32.const 4096))
          (func (export "bosun_alloc") (param $n i32) (result i32) (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.add (global.get $bump) (local.get $n)))
            (local.get $p))
          {extra}
          (func (export "bosun_call") (param $p i32) (param $n i32) (result i64) {body}))"#
    ))
    .unwrap()
}

const MEM: &str = r#"(memory (export "memory") 1)"#;
/// Returns its input unchanged: the packed pointer is `(p << 32) | n`.
const ECHO: &str =
    "(i64.or (i64.shl (i64.extend_i32_u (local.get $p)) (i64.const 32)) (i64.extend_i32_u (local.get $n)))";

fn manifest(caps: &[&str], limits: &str) -> Vec<u8> {
    let caps = caps
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"name":"test-plugin","version":"1.0.0","abi":1,"capabilities":[{caps}],"hooks":["passive","other"]{limits}}}"#
    )
    .into_bytes()
}

fn load(wasm: &[u8], caps: &[&str], approved: &[Capability]) -> Result<Plugin, PluginError> {
    Plugin::load(
        &manifest(caps, ""),
        wasm,
        None,
        &Trust::default(),
        approved,
        Limits::default(),
    )
}

struct FakeNet(AtomicU32);
impl Net for FakeNet {
    fn send(
        &self,
        _p: &Pinned,
        _r: &HttpRequest,
        _b: &[u8],
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok((
            200,
            vec![("x-test".into(), "1".into())],
            b"hello from the target".to_vec(),
        ))
    }
}

fn gate_for(host: &str) -> Gate {
    Gate::new(
        Scope::compile(ScopeSpec {
            include: vec![RuleSpec {
                host: host.into(),
                allow_private: true,
                ..RuleSpec::default()
            }],
            exclude: vec![],
        })
        .unwrap(),
    )
}

fn call(p: &Plugin, input: &Value) -> Result<Value, PluginError> {
    let (gate, net) = (gate_for("127.0.0.1"), FakeNet(AtomicU32::new(0)));
    p.call(
        "passive",
        input,
        &Host {
            gate: &gate,
            net: &net,
        },
    )
}

#[test]
fn a_plugin_gets_its_input_and_answers() {
    let p = load(&guest("", MEM, "", ECHO), &[], &[]).unwrap();
    let out = call(&p, &json!({"status": 200})).unwrap();
    assert_eq!(out, json!({"hook": "passive", "input": {"status": 200}}));
}

#[test]
fn a_hook_the_manifest_does_not_list_is_refused() {
    let p = load(&guest("", MEM, "", ECHO), &[], &[]).unwrap();
    let (gate, net) = (gate_for("x"), FakeNet(AtomicU32::new(0)));
    let e = p
        .call(
            "secret",
            &json!(null),
            &Host {
                gate: &gate,
                net: &net,
            },
        )
        .unwrap_err();
    assert!(matches!(e, PluginError::UnknownHook(_)));
}

#[test]
fn a_runaway_loop_runs_out_of_fuel() {
    let wasm = guest("", MEM, "", "(loop $l (br $l)) (i64.const 0)");
    let p = Plugin::load(
        &manifest(&[], ""),
        &wasm,
        None,
        &Trust::default(),
        &[],
        Limits {
            fuel: 100_000,
            ..Limits::default()
        },
    )
    .unwrap();
    assert!(matches!(call(&p, &json!(1)), Err(PluginError::OutOfFuel)));
}

#[test]
fn the_manifest_can_lower_the_limits_but_not_raise_them() {
    let wasm = guest("", MEM, "", ECHO);
    let m = manifest(&[], r#","limits":{"fuel":1000}"#);
    let p = Plugin::load(&m, &wasm, None, &Trust::default(), &[], Limits::default()).unwrap();
    assert_eq!(p.limits().fuel, 1000);
    let m = manifest(
        &[],
        r#","limits":{"fuel":18446744073709551615,"memory_bytes":18446744073709551615}"#,
    );
    let p = Plugin::load(&m, &wasm, None, &Trust::default(), &[], Limits::default()).unwrap();
    assert_eq!(p.limits(), Limits::default());
}

#[test]
fn memory_cannot_grow_past_the_cap() {
    // Asks for 1000 more pages (64 MiB); answers "denied" if the host said no.
    let body = r#"(if (result i64) (i32.eq (memory.grow (i32.const 1000)) (i32.const -1))
        (then (i64.or (i64.shl (i64.const 16) (i64.const 32)) (i64.const 8)))
        (else (i64.or (i64.shl (i64.const 32) (i64.const 32)) (i64.const 5))))"#;
    let extra = r#"(data (i32.const 16) "\"denied\"") (data (i32.const 32) "\"yes\"")"#;
    let p = load(&guest("", MEM, extra, body), &[], &[]).unwrap();
    assert_eq!(call(&p, &json!(null)).unwrap(), json!("denied"));
}

#[test]
fn a_module_that_starts_bigger_than_the_cap_does_not_run() {
    // 400 pages = 25 MiB, over the 16 MiB default.
    let wasm = guest("", r#"(memory (export "memory") 400)"#, "", ECHO);
    let p = load(&wasm, &[], &[]).unwrap();
    assert!(call(&p, &json!(null)).is_err());
}

/// A byte budget like the engine's: `cap` bytes, `used` now, `peak` at the most, `refused` requests turned away.
struct FakeBudget {
    cap: usize,
    used: std::sync::Mutex<usize>,
    peak: AtomicU32,
    refused: AtomicU32,
}

struct Held(Arc<FakeBudget>, usize);
impl Drop for Held {
    fn drop(&mut self) {
        *self.0.used.lock().unwrap() -= self.1;
    }
}

impl FakeBudget {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            used: std::sync::Mutex::new(0),
            peak: AtomicU32::new(0),
            refused: AtomicU32::new(0),
        })
    }
    fn used(&self) -> usize {
        *self.used.lock().unwrap()
    }
}

struct Account(Arc<FakeBudget>);
impl MemoryAccount for Account {
    fn reserve(&self, bytes: usize) -> Option<Box<dyn Send>> {
        let mut used = self.0.used.lock().unwrap();
        if *used + bytes > self.0.cap {
            self.0.refused.fetch_add(1, Ordering::SeqCst);
            return None;
        }
        *used += bytes;
        self.0
            .peak
            .fetch_max(u32::try_from(*used).unwrap(), Ordering::SeqCst);
        Some(Box::new(Held(self.0.clone(), bytes)))
    }
}

#[test]
fn a_plugins_memory_is_counted_against_the_budget_and_given_back() {
    let budget = FakeBudget::new(1 << 20);
    let p = load(&guest("", MEM, "", ECHO), &[], &[])
        .unwrap()
        .with_memory_account(Arc::new(Account(budget.clone())));
    assert_eq!(call(&p, &json!(1)).unwrap()["input"], json!(1));
    // One 64 KiB page was held during the call, and none is held after it.
    assert_eq!(budget.peak.load(Ordering::SeqCst), 65536);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_spent_budget_stops_a_call_even_though_the_plugin_is_within_its_own_limit() {
    // Regression test: without the account, this plugin (1 page, far under its 16 MiB ceiling) ran regardless of
    // what the process had left for buffering.
    let budget = FakeBudget::new(1000);
    let p = load(&guest("", MEM, "", ECHO), &[], &[])
        .unwrap()
        .with_memory_account(Arc::new(Account(budget.clone())));
    assert!(matches!(call(&p, &json!(null)), Err(PluginError::OverBudget)));
    assert_eq!(budget.refused.load(Ordering::SeqCst), 1);
    assert_eq!(budget.used(), 0);
    // The same plugin without an account is not affected.
    let alone = load(&guest("", MEM, "", ECHO), &[], &[]).unwrap();
    assert!(call(&alone, &json!(null)).is_ok());
}

#[test]
fn growing_past_what_the_budget_has_left_is_denied_to_the_guest_and_released() {
    // Grows by 10 pages (640 KiB): the guest answers "denied" when the host said no.
    let body = r#"(if (result i64) (i32.eq (memory.grow (i32.const 10)) (i32.const -1))
        (then (i64.or (i64.shl (i64.const 16) (i64.const 32)) (i64.const 8)))
        (else (i64.or (i64.shl (i64.const 32) (i64.const 32)) (i64.const 5))))"#;
    let extra = r#"(data (i32.const 16) "\"denied\"") (data (i32.const 32) "\"yes\"")"#;
    let wasm = guest("", MEM, extra, body);
    for (cap, want) in [(256 * 1024, "denied"), (2 << 20, "yes")] {
        let budget = FakeBudget::new(cap);
        let p = load(&wasm, &[], &[])
            .unwrap()
            .with_memory_account(Arc::new(Account(budget.clone())));
        assert_eq!(call(&p, &json!(null)).unwrap(), json!(want), "cap {cap}");
        assert!(budget.peak.load(Ordering::SeqCst) as usize <= cap);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn a_plugins_own_ceiling_still_applies_with_a_budget_to_spare() {
    // A manifest that lowers the ceiling to one page keeps a growing guest to one page, whatever the budget has.
    let body = r#"(if (result i64) (i32.eq (memory.grow (i32.const 1)) (i32.const -1))
        (then (i64.or (i64.shl (i64.const 16) (i64.const 32)) (i64.const 8)))
        (else (i64.or (i64.shl (i64.const 32) (i64.const 32)) (i64.const 5))))"#;
    let extra = r#"(data (i32.const 16) "\"denied\"") (data (i32.const 32) "\"yes\"")"#;
    let m = manifest(&[], r#","limits":{"memory_bytes":65536}"#);
    let p = Plugin::load(
        &m,
        &guest("", MEM, extra, body),
        None,
        &Trust::default(),
        &[],
        Limits::default(),
    )
    .unwrap()
    .with_memory_account(Arc::new(Account(FakeBudget::new(usize::MAX / 2))));
    assert_eq!(call(&p, &json!(null)).unwrap(), json!("denied"));
}

#[test]
#[ignore = "a measurement, not a check: cargo test -p bosun-plugin --release -- --ignored --nocapture"]
fn per_call_cost_of_the_smallest_guest() {
    let p = load(&guest("", MEM, "", ECHO), &[], &[]).unwrap();
    let input = json!({"status": 200});
    for _ in 0..200 {
        call(&p, &input).unwrap();
    }
    let n = 20_000u32;
    let t = std::time::Instant::now();
    for _ in 0..n {
        call(&p, &input).unwrap();
    }
    println!(
        "per-call cost, minimal guest: {:?} over {n} calls",
        t.elapsed() / n
    );
}

#[test]
fn a_reply_longer_than_the_cap_or_outside_memory_is_refused() {
    // 2 MiB claimed at address 0.
    let big = "(i64.const 2097152)";
    let p = load(&guest("", MEM, "", big), &[], &[]).unwrap();
    assert!(matches!(call(&p, &json!(null)), Err(PluginError::TooLarge(_))));
    // 100 bytes at the very end of memory.
    let out_of_range = "(i64.or (i64.shl (i64.const 65500) (i64.const 32)) (i64.const 100))";
    let p = load(&guest("", MEM, "", out_of_range), &[], &[]).unwrap();
    assert!(matches!(call(&p, &json!(null)), Err(PluginError::BadOutput(_))));
}

#[test]
fn no_wasi_and_no_undeclared_host_calls() {
    let wasi = guest(
        r#"(import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))"#,
        MEM,
        "",
        ECHO,
    );
    assert!(matches!(load(&wasi, &[], &[]), Err(PluginError::BadImport(_))));
    // `http_request` imported, but the manifest does not declare the capability.
    let http = guest(
        r#"(import "bosun" "http_request" (func (param i32 i32) (result i64)))"#,
        MEM,
        "",
        ECHO,
    );
    assert!(matches!(
        load(&http, &[], &[Capability::Http]),
        Err(PluginError::BadImport(_))
    ));
    // Not in the host's list at all.
    let other = guest(
        r#"(import "bosun" "read_file" (func (param i32 i32) (result i64)))"#,
        MEM,
        "",
        ECHO,
    );
    assert!(matches!(
        load(&other, &["http"], &[Capability::Http]),
        Err(PluginError::BadImport(_))
    ));
}

#[test]
fn a_capability_must_be_approved() {
    let wasm = guest("", MEM, "", ECHO);
    assert!(matches!(
        load(&wasm, &["http"], &[Capability::Log]),
        Err(PluginError::NotApproved(Capability::Http))
    ));
    assert!(load(&wasm, &["http"], &[Capability::Http]).is_ok());
}

const HTTP_IMPORT: &str = r#"(import "bosun" "http_request" (func $http (param i32 i32) (result i64)))"#;

fn http_guest(request: &str) -> Vec<u8> {
    let escaped = request.replace('\\', "\\\\").replace('"', "\\\"");
    let extra = format!(r#"(data (i32.const 16) "{escaped}")"#);
    let body = format!("(call $http (i32.const 16) (i32.const {}))", request.len());
    guest(HTTP_IMPORT, MEM, &extra, &body)
}

#[test]
fn a_request_to_an_in_scope_host_goes_through_the_gate_and_the_net() {
    let wasm = http_guest(r#"{"method":"GET","url":"http://127.0.0.1:8099/x"}"#);
    let p = load(&wasm, &["http"], &[Capability::Http]).unwrap();
    let (gate, net) = (gate_for("127.0.0.1"), FakeNet(AtomicU32::new(0)));
    let out = p
        .call(
            "passive",
            &json!(null),
            &Host {
                gate: &gate,
                net: &net,
            },
        )
        .unwrap();
    assert_eq!(out["status"], 200);
    assert_eq!(
        STANDARD.decode(out["body"].as_str().unwrap()).unwrap(),
        b"hello from the target"
    );
    assert_eq!(net.0.load(Ordering::SeqCst), 1);
}

#[test]
fn a_request_outside_scope_never_reaches_the_net() {
    let wasm = http_guest(r#"{"method":"GET","url":"http://127.0.0.1:8099/x"}"#);
    let p = load(&wasm, &["http"], &[Capability::Http]).unwrap();
    let (gate, net) = (gate_for("only-this.example"), FakeNet(AtomicU32::new(0)));
    let out = p
        .call(
            "passive",
            &json!(null),
            &Host {
                gate: &gate,
                net: &net,
            },
        )
        .unwrap();
    assert!(out["error"].as_str().unwrap().contains("scope"), "{out}");
    assert_eq!(net.0.load(Ordering::SeqCst), 0);
}

#[test]
fn the_stop_switch_stops_a_plugins_requests_too() {
    let wasm = http_guest(r#"{"method":"GET","url":"http://127.0.0.1:8099/x"}"#);
    let p = load(&wasm, &["http"], &[Capability::Http]).unwrap();
    let (gate, net) = (gate_for("127.0.0.1"), FakeNet(AtomicU32::new(0)));
    gate.set_stopped(true);
    let out = p
        .call(
            "passive",
            &json!(null),
            &Host {
                gate: &gate,
                net: &net,
            },
        )
        .unwrap();
    assert!(out["error"].is_string(), "{out}");
    assert_eq!(net.0.load(Ordering::SeqCst), 0);
}

#[test]
fn malformed_requests_and_other_schemes_are_refused_before_the_gate() {
    for req in [
        r#"{"method":"GET","url":"file:///etc/passwd"}"#,
        r#"{"method":"GET","url":"gopher://127.0.0.1/"}"#,
        r#"{"method":"GET","url":"not a url"}"#,
        r#"{"method":"G ET","url":"http://127.0.0.1/"}"#,
        r#"{"method":"GET","url":"http://127.0.0.1/","body":"!!"}"#,
        r#"nonsense"#,
    ] {
        let p = load(&http_guest(req), &["http"], &[Capability::Http]).unwrap();
        let (gate, net) = (gate_for("127.0.0.1"), FakeNet(AtomicU32::new(0)));
        let out = p
            .call(
                "passive",
                &json!(null),
                &Host {
                    gate: &gate,
                    net: &net,
                },
            )
            .unwrap();
        assert!(out["error"].is_string(), "{req}: {out}");
        assert_eq!(net.0.load(Ordering::SeqCst), 0, "{req}");
    }
}

#[test]
fn the_number_of_requests_per_call_is_capped() {
    // Calls twice, answers with the second reply.
    let req = r#"{"method":"GET","url":"http://127.0.0.1:8099/x"}"#;
    let extra = format!(r#"(data (i32.const 16) "{}")"#, req.replace('"', "\\\""));
    let body = format!(
        "(drop (call $http (i32.const 16) (i32.const {n}))) (call $http (i32.const 16) (i32.const {n}))",
        n = req.len()
    );
    let wasm = guest(HTTP_IMPORT, MEM, &extra, &body);
    let p = Plugin::load(
        &manifest(&["http"], ""),
        &wasm,
        None,
        &Trust::default(),
        &[Capability::Http],
        Limits {
            max_http_calls: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    let (gate, net) = (gate_for("127.0.0.1"), FakeNet(AtomicU32::new(0)));
    let out = p
        .call(
            "passive",
            &json!(null),
            &Host {
                gate: &gate,
                net: &net,
            },
        )
        .unwrap();
    assert!(out["error"].as_str().unwrap().contains("at most 1"), "{out}");
    assert_eq!(net.0.load(Ordering::SeqCst), 1);
}

fn keypair() -> (Ed25519KeyPair, String) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let public = STANDARD.encode(kp.public_key().as_ref());
    (kp, public)
}

fn sign(kp: &Ed25519KeyPair, m: &[u8], w: &[u8]) -> String {
    STANDARD.encode(kp.sign(&signed_payload(m, w)).as_ref())
}

#[test]
fn signatures_are_required_checked_and_cover_the_manifest() {
    let wasm = guest("", MEM, "", ECHO);
    let m = manifest(&[], "");
    let (kp, public) = keypair();
    let (_other, other_public) = keypair();
    let strict = Trust {
        keys: vec![public.clone()],
        require_signature: true,
    };
    let load =
        |m: &[u8], w: &[u8], s: Option<&str>, t: &Trust| Plugin::load(m, w, s, t, &[], Limits::default());
    let sig = sign(&kp, &m, &wasm);

    assert!(load(&m, &wasm, Some(&sig), &strict).is_ok());
    assert!(matches!(
        load(&m, &wasm, None, &strict),
        Err(PluginError::Unsigned)
    ));
    // A changed module, or a changed manifest over the same module.
    let mut tampered = wasm.clone();
    tampered.push(0);
    assert!(matches!(
        load(&m, &tampered, Some(&sig), &strict),
        Err(PluginError::BadSignature)
    ));
    let m2 = manifest(&["http"], "");
    assert!(matches!(
        load(&m2, &wasm, Some(&sig), &strict),
        Err(PluginError::BadSignature)
    ));
    // Someone else's key, and garbage.
    let other = Trust {
        keys: vec![other_public],
        require_signature: true,
    };
    assert!(matches!(
        load(&m, &wasm, Some(&sig), &other),
        Err(PluginError::BadSignature)
    ));
    assert!(matches!(
        load(&m, &wasm, Some("AAAA"), &strict),
        Err(PluginError::BadSignature)
    ));
    // Not required: unsigned loads, but a signature that is there must still verify.
    let lax = Trust {
        keys: vec![public],
        require_signature: false,
    };
    assert!(load(&m, &wasm, None, &lax).is_ok());
    assert!(matches!(
        load(&m, &tampered, Some(&sig), &lax),
        Err(PluginError::BadSignature)
    ));
    // Required with no keys configured: nothing can verify.
    let none = Trust {
        keys: vec![],
        require_signature: true,
    };
    assert!(load(&m, &wasm, Some(&sig), &none).is_err());
}

#[test]
fn bad_packages_are_refused() {
    let wasm = guest("", MEM, "", ECHO);
    let l = |m: &[u8], w: &[u8]| Plugin::load(m, w, None, &Trust::default(), &[], Limits::default());
    assert!(matches!(
        l(&manifest(&[], ""), b"not wasm"),
        Err(PluginError::InvalidModule(_))
    ));
    assert!(matches!(l(b"{", &wasm), Err(PluginError::BadManifest(_))));
    assert!(matches!(
        l(br#"{"name":"Bad Name","version":"1","abi":1}"#, &wasm),
        Err(PluginError::BadManifest(_))
    ));
    assert!(matches!(
        l(br#"{"name":"x","version":"1","abi":1,"surprise":true}"#, &wasm),
        Err(PluginError::BadManifest(_))
    ));
    assert!(matches!(
        l(br#"{"name":"x","version":"1","abi":2}"#, &wasm),
        Err(PluginError::UnsupportedAbi(2))
    ));
    let no_alloc = wat::parse_str(r#"(module (memory (export "memory") 1))"#).unwrap();
    assert!(matches!(
        l(&manifest(&[], ""), &no_alloc),
        Err(PluginError::MissingExport(_))
    ));
    let huge = vec![0u8; MAX_WASM_BYTES + 1];
    assert!(matches!(
        l(&manifest(&[], ""), &huge),
        Err(PluginError::TooLarge(_))
    ));
}

#[test]
fn a_trap_is_an_error_not_a_crash() {
    let p = load(&guest("", MEM, "", "unreachable"), &[], &[]).unwrap();
    assert!(matches!(call(&p, &json!(null)), Err(PluginError::Trap(_))));
}

#[test]
fn a_plugin_cannot_see_the_previous_calls_state() {
    // Counts calls in a global and answers with a string that has the count's digit; each call is a fresh instance.
    let extra = r#"(global $n (mut i32) (i32.const 0)) (data (i32.const 16) "0123456789")"#;
    let body = r#"(global.set $n (i32.add (global.get $n) (i32.const 1)))
        (i64.or (i64.shl (i64.extend_i32_u (i32.add (i32.const 16) (global.get $n))) (i64.const 32)) (i64.const 1))"#;
    let p = load(&guest("", MEM, extra, body), &[], &[]).unwrap();
    let first = call(&p, &json!(null)).unwrap();
    let second = call(&p, &json!(null)).unwrap();
    assert_eq!(first, second, "state leaked between calls");
}

#[test]
fn logging_needs_the_capability_and_works_with_it() {
    let imports = r#"(import "bosun" "log" (func $log (param i32 i32)))"#;
    let extra = r#"(data (i32.const 16) "hi from a plugin")"#;
    let body = format!("(call $log (i32.const 16) (i32.const 16)) {ECHO}");
    let wasm = guest(imports, MEM, extra, &body);
    assert!(matches!(load(&wasm, &[], &[]), Err(PluginError::BadImport(_))));
    let p = load(&wasm, &["log"], &[Capability::Log]).unwrap();
    assert!(call(&p, &json!(1)).is_ok());
}
