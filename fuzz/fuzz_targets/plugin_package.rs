//! The plugin host's boundary: a package is untrusted bytes. Loading and calling any module, under any manifest, must
//! not panic, hang (fuel stops it) or reach the network (the net here refuses everything). The input is split on the
//! first NUL into a manifest and a module.
#![no_main]
use bosun_plugin::{Capability, Host, HttpRequest, Limits, Net, Plugin, Trust};
use bosun_scope::{Gate, Pinned, Scope};
use libfuzzer_sys::fuzz_target;

struct NoNet;
impl Net for NoNet {
    fn send(&self, _: &Pinned, _: &HttpRequest, _: &[u8]) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
        panic!("a plugin reached the network through an empty scope");
    }
}

fuzz_target!(|data: &[u8]| {
    let (manifest, wasm) = match data.iter().position(|b| *b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (&br#"{"name":"f","version":"1","abi":1,"capabilities":["http","log"],"hooks":["h"]}"#[..], data),
    };
    let limits = Limits {
        fuel: 200_000,
        memory_bytes: 4 * 1024 * 1024,
        ..Limits::default()
    };
    if let Ok(p) = Plugin::load(
        manifest,
        wasm,
        None,
        &Trust::default(),
        &[Capability::Http, Capability::Log],
        limits,
    ) {
        // An empty scope: every request is refused by the gate before the net is asked.
        let gate = Gate::new(Scope::default());
        let host = Host { gate: &gate, net: &NoNet };
        for hook in p.manifest().hooks.clone() {
            let _ = p.call(&hook, &serde_json::json!({"a": [1, 2, 3]}), &host);
        }
    }
});
