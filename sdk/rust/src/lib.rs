//! A Rust SDK for Bosun plugins (ABI 1).
//!
//! ```ignore
//! use bosun_plugin_sdk::{api, export_plugin, Hooks};
//!
//! struct Mine;
//! impl Hooks for Mine {
//!     fn passive_check(&self, input: api::PassiveInput) -> Result<api::PassiveOutput, String> {
//!         Ok(api::PassiveOutput::default())
//!     }
//! }
//! export_plugin!(Mine);
//! ```
//!
//! Build with `cargo build --release --target wasm32-unknown-unknown` (crate type `cdylib`), list the hooks the
//! plugin answers in `manifest.json`, and put both files in `<data>/plugins/<name>/`.
//!
//! The only unsafe code here is the glue between the module's memory and the host: the host writes a request into
//! memory this module allocated, and reads the reply from memory this module leaves behind. Each call runs in a
//! fresh instance, so nothing needs freeing.
#![allow(unsafe_code)]

pub use bosun_plugin_api as api;
use bosun_plugin_api::names;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// What a plugin implements. A hook left alone answers "not implemented"; list in the manifest only the ones the
/// plugin does implement.
pub trait Hooks {
    fn passive_check(&self, _: api::PassiveInput) -> Result<api::PassiveOutput, String> {
        Err("passive_check is not implemented".into())
    }
    fn active_check(&self, _: api::ActiveInput) -> Result<api::ActiveOutput, String> {
        Err("active_check is not implemented".into())
    }
    fn ui_panel(&self, _: api::PanelInput) -> Result<api::PanelOutput, String> {
        Err("ui_panel is not implemented".into())
    }
    fn payload_generate(&self, _: api::GenerateInput) -> Result<api::GenerateOutput, String> {
        Err("payload_generate is not implemented".into())
    }
    fn payload_process(&self, _: api::ProcessInput) -> Result<api::ProcessOutput, String> {
        Err("payload_process is not implemented".into())
    }
    fn message_edit(&self, _: api::MessageInput) -> Result<api::EditOutput, String> {
        Err("message_edit is not implemented".into())
    }
    fn message_view(&self, _: api::MessageInput) -> Result<api::ViewOutput, String> {
        Err("message_view is not implemented".into())
    }
    fn context_action(&self, _: api::ActionInput) -> Result<api::ActionOutput, String> {
        Err("context_action is not implemented".into())
    }
}

fn run<I, O>(input: Value, f: impl FnOnce(I) -> Result<O, String>) -> Result<Value, String>
where
    I: for<'de> Deserialize<'de>,
    O: Serialize,
{
    let i = serde_json::from_value(input).map_err(|e| format!("bad input: {e}"))?;
    serde_json::to_value(f(i)?).map_err(|e| e.to_string())
}

/// Route a call's JSON (`{"hook", "input"}`) to the implementation and build the reply JSON: the hook's output,
/// or `{"error": "..."}`.
pub fn dispatch<H: Hooks>(h: &H, request: &[u8]) -> Vec<u8> {
    let out = (|| {
        let v: Value = serde_json::from_slice(request).map_err(|e| format!("bad request: {e}"))?;
        let hook = v
            .get("hook")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let input = v.get("input").cloned().unwrap_or(Value::Null);
        match hook.as_str() {
            names::PASSIVE_CHECK => run(input, |i| h.passive_check(i)),
            names::ACTIVE_CHECK => run(input, |i| h.active_check(i)),
            names::UI_PANEL => run(input, |i| h.ui_panel(i)),
            names::PAYLOAD_GENERATE => run(input, |i| h.payload_generate(i)),
            names::PAYLOAD_PROCESS => run(input, |i| h.payload_process(i)),
            names::MESSAGE_EDIT => run(input, |i| h.message_edit(i)),
            names::MESSAGE_VIEW => run(input, |i| h.message_view(i)),
            names::CONTEXT_ACTION => run(input, |i| h.context_action(i)),
            other => Err(format!("unknown hook {other}")),
        }
    })();
    serde_json::to_vec(&out.unwrap_or_else(|e| json!({ "error": e })))
        .unwrap_or_else(|_| b"{\"error\":\"?\"}".to_vec())
}

/// `bosun_alloc`: memory for the host to write the request into. Leaked on purpose (one call per instance).
pub fn alloc(len: usize) -> usize {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr() as usize;
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr..ptr+len` must be memory the host wrote through [`alloc`].
pub unsafe fn input_at<'a>(ptr: usize, len: usize) -> &'a [u8] {
    // SAFETY: the caller promises the range came from `alloc` and was filled by the host.
    unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }
}

/// Leave the reply in memory and return where it is, packed as `(ptr << 32) | len`.
pub fn reply(bytes: Vec<u8>) -> i64 {
    let b = bytes.into_boxed_slice();
    let len = b.len();
    let ptr = b.as_ptr() as usize;
    std::mem::forget(b);
    (((ptr as u64) << 32) | (len as u64 & 0xffff_ffff)) as i64
}

/// Export `bosun_alloc` and `bosun_call` for a type that implements [`Hooks`] (which must be `Default`-free:
/// pass an expression, as in `export_plugin!(Mine)` for a unit struct, or `export_plugin!(Mine::new())`).
#[macro_export]
macro_rules! export_plugin {
    ($instance:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn bosun_alloc(len: i32) -> i32 {
            $crate::alloc(len.max(0) as usize) as i32
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn bosun_call(ptr: i32, len: i32) -> i64 {
            // SAFETY: the host wrote `len` bytes at `ptr`, which it got from `bosun_alloc`.
            let request = unsafe { $crate::input_at(ptr as usize, len.max(0) as usize) };
            $crate::reply($crate::dispatch(&$instance, request))
        }
    };
}

#[cfg(target_arch = "wasm32")]
mod imports {
    #[link(wasm_import_module = "bosun")]
    unsafe extern "C" {
        pub fn log(ptr: i32, len: i32);
        pub fn http_request(ptr: i32, len: i32) -> i64;
    }
}

/// Write a line to Bosun's log. Needs the `log` capability, declared and approved; without it the module does not
/// load. Outside WebAssembly (in a unit test of your plugin) it prints to stderr.
pub fn log(msg: &str) {
    #[cfg(target_arch = "wasm32")]
    // SAFETY: the pointer and length describe `msg`, which is alive for the call.
    unsafe {
        imports::log(msg.as_ptr() as i32, msg.len() as i32)
    }
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("{msg}");
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    /// Base64.
    pub body: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Base64.
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub truncated: bool,
}

/// Send a request through Bosun's scope gate. Needs the `http` capability; the gate refuses out-of-scope hosts.
#[cfg(target_arch = "wasm32")]
pub fn http_request(req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    // SAFETY: the pointer and length describe `body`, alive for the call.
    let packed = unsafe { imports::http_request(body.as_ptr() as i32, body.len() as i32) };
    let (ptr, len) = (
        ((packed as u64) >> 32) as usize,
        (packed as u64 & 0xffff_ffff) as usize,
    );
    // SAFETY: the host wrote `len` bytes at `ptr`, memory it got from `bosun_alloc`.
    let bytes = unsafe { input_at(ptr, len) };
    let v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(e.to_string());
    }
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Base64 helpers for the message fields.
pub mod b64 {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    pub fn decode(s: &str) -> Vec<u8> {
        STANDARD.decode(s.trim()).unwrap_or_default()
    }

    pub fn encode(b: &[u8]) -> String {
        STANDARD.encode(b)
    }
}

/// The header block and the body of a raw message.
pub fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &[]),
    }
}
