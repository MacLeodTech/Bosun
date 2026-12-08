//! The plugin host (WP-61): runs WebAssembly plugins in a sandbox.
//!
//! * **No ambient authority.** A plugin is a core WebAssembly module with no WASI: it has no file system, clock,
//!   environment or sockets. The only things it can call are the host functions in the `bosun` import module, and
//!   only those its manifest asks for and the user approved ([`Capability`]).
//! * **Caps.** Every call gets a fuel budget (a runaway loop is stopped) and a linear-memory ceiling (it counts
//!   against the process, not the plugin's wish), plus caps on output size and on the number and size of requests.
//! * **The network goes through the scope gate.** The `http_request` host function calls
//!   [`bosun_scope::Gate::check`] (source `plugin`) before anything is sent, and the [`Net`] that sends is only
//!   handed the address the gate pinned. A plugin cannot reach a [`Net`] without passing the gate.
//! * **Signed packages.** A package is `manifest.json` + `plugin.wasm` + a detached Ed25519 signature over both.
//!   When signatures are required ([`Trust::require_signature`]), an unsigned or wrongly signed package does not
//!   load, and a signature that is present must always verify.
//!
//! # ABI (version 1)
//!
//! The module exports `memory`, `bosun_alloc(len: i32) -> i32` and `bosun_call(ptr: i32, len: i32) -> i64`. The
//! host writes the input JSON `{"hook": "...", "input": ...}` into memory it got from `bosun_alloc`, calls
//! `bosun_call`, and reads the reply JSON from the packed result `(ptr << 32) | len`. Host functions (module
//! `bosun`): `log(ptr, len)` writes a message to Bosun's log (capability `log`); `http_request(ptr, len) -> i64`
//! takes `{"method", "url", "headers": [[name, value]], "body": base64}` and returns, in memory from `bosun_alloc`,
//! `{"status", "headers", "body": base64, "truncated"}` or `{"error": "..."}` (capability `http`).

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bosun_model::{FlowSource, Scheme};
use bosun_scope::{Gate, Pinned};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasmi::{Caller, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

/// The hook contract: names and the JSON each takes and returns (shared with the SDK).
pub use bosun_plugin_api as hooks;

pub const ABI_VERSION: u32 = 1;
/// The import module a plugin's host calls live in.
pub const IMPORT_MODULE: &str = "bosun";

const MAX_WASM_BYTES: usize = 8 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_LOG_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("{0} is too large")]
    TooLarge(&'static str),
    #[error("bad manifest: {0}")]
    BadManifest(String),
    #[error("the plugin was built for ABI {0}, this Bosun runs ABI {ABI_VERSION}")]
    UnsupportedAbi(u32),
    #[error("the plugin is not signed and signatures are required")]
    Unsigned,
    #[error("the signature does not match the plugin under any trusted key")]
    BadSignature,
    #[error("the plugin asks for the `{0:?}` capability, which has not been approved")]
    NotApproved(Capability),
    #[error("not a valid WebAssembly module: {0}")]
    InvalidModule(String),
    #[error("the plugin imports `{0}`, which Bosun does not provide or the manifest does not declare")]
    BadImport(String),
    #[error("the plugin does not export `{0}` as expected")]
    MissingExport(&'static str),
    #[error("the manifest does not list the hook `{0}`")]
    UnknownHook(String),
    #[error("the plugin ran out of its fuel budget")]
    OutOfFuel,
    #[error("the memory budget is spent")]
    OverBudget,
    #[error("the plugin trapped: {0}")]
    Trap(String),
    #[error("the plugin reported an error: {0}")]
    Failed(String),
    #[error("the plugin's reply is not usable: {0}")]
    BadOutput(String),
}

/// What a plugin may ask the host to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Capability {
    /// Send HTTP requests, through the scope gate.
    Http,
    /// Write to Bosun's log.
    Log,
}

impl Capability {
    pub const ALL: [Capability; 2] = [Capability::Http, Capability::Log];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Log => "log",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// The ceilings for one call. The manifest may ask for less than the host's limits, never more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// WebAssembly instructions, roughly (wasmi's fuel units).
    pub fuel: u64,
    pub memory_bytes: usize,
    pub max_output_bytes: usize,
    pub max_http_calls: u32,
    pub max_http_request_bytes: usize,
    pub max_http_response_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: 20_000_000,
            memory_bytes: 16 * 1024 * 1024,
            max_output_bytes: 1024 * 1024,
            max_http_calls: 8,
            max_http_request_bytes: 256 * 1024,
            max_http_response_bytes: 1024 * 1024,
        }
    }
}

impl Limits {
    fn lowered_by(self, ask: Self) -> Self {
        Self {
            fuel: self.fuel.min(ask.fuel),
            memory_bytes: self.memory_bytes.min(ask.memory_bytes),
            max_output_bytes: self.max_output_bytes.min(ask.max_output_bytes),
            max_http_calls: self.max_http_calls.min(ask.max_http_calls),
            max_http_request_bytes: self.max_http_request_bytes.min(ask.max_http_request_bytes),
            max_http_response_bytes: self.max_http_response_bytes.min(ask.max_http_response_bytes),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub abi: u32,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// The hook names this plugin answers (what the host may pass to `call`).
    #[serde(default)]
    pub hooks: Vec<String>,
    /// Lower limits than the host's, if the plugin wants them.
    #[serde(default)]
    pub limits: Option<Limits>,
    /// The entries this plugin adds to a flow's menu (for the `context_action` hook).
    #[serde(default)]
    pub actions: Vec<Action>,
    /// The panels this plugin draws (for the `ui_panel` hook).
    #[serde(default)]
    pub panels: Vec<Panel>,
}

/// A panel a plugin draws in the "Plugins" tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Panel {
    /// What the plugin is told when it is drawn: lower-case letters, digits, `-` and `_`.
    pub id: String,
    /// What the tab shows (plain text, at most 64 characters).
    pub title: String,
}

/// A menu entry a plugin adds to flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// What the plugin is told when the entry is chosen: lower-case letters, digits, `-` and `_`.
    pub id: String,
    /// What the menu shows (plain text, at most 64 characters).
    pub label: String,
}

/// Who may sign plugins, and whether a signature is needed.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    /// Base64 Ed25519 public keys.
    pub keys: Vec<String>,
    pub require_signature: bool,
}

/// The bytes a package signature covers: a domain tag, the manifest's length, the manifest and the module, so a
/// manifest cannot be swapped for another one over the same module.
pub fn signed_payload(manifest: &[u8], wasm: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(manifest.len() + wasm.len() + 32);
    v.extend_from_slice(b"bosun-plugin-v1\0");
    v.extend_from_slice(&(manifest.len() as u64).to_le_bytes());
    v.extend_from_slice(manifest);
    v.extend_from_slice(wasm);
    v
}

fn verify(manifest: &[u8], wasm: &[u8], signature: &str, keys: &[String]) -> bool {
    let Some(sig) = STANDARD.decode(signature.trim()).ok().filter(|s| s.len() == 64) else {
        return false;
    };
    let payload = signed_payload(manifest, wasm);
    keys.iter().any(|k| {
        STANDARD
            .decode(k.trim())
            .ok()
            .filter(|b| b.len() == 32)
            .is_some_and(|raw| {
                UnparsedPublicKey::new(&ED25519, &raw)
                    .verify(&payload, &sig)
                    .is_ok()
            })
    })
}

/// A plain HTTP request a plugin asked for, after the gate allowed it.
#[derive(Debug, Clone, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Base64.
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Base64.
    pub body: String,
    pub truncated: bool,
}

/// Status, headers and body of what the target answered.
pub type NetReply = (u16, Vec<(String, String)>, Vec<u8>);

/// Sends a request the gate has already allowed. Connect to `pinned.addrs` (or the literal host), not to a name
/// looked up again.
pub trait Net: Send + Sync {
    fn send(&self, pinned: &Pinned, request: &HttpRequest, body: &[u8]) -> Result<NetReply, String>;
}

/// What a call may use: the gate, and what sends. The gate is not optional.
pub struct Host<'a> {
    pub gate: &'a Gate,
    pub net: &'a dyn Net,
}

/// Where the memory a plugin's instance holds is counted (WP-05's shared byte budget). `reserve` returns a guard that
/// gives the bytes back when dropped, or `None` when the budget is spent. A plugin is held to its own ceiling
/// ([`Limits::memory_bytes`]) and, on top of that, to what the whole process has left.
pub trait MemoryAccount: Send + Sync {
    fn reserve(&self, bytes: usize) -> Option<Box<dyn Send>>;
}

/// The store's limiter: the plugin's own ceiling first, then the shared budget. Every byte of linear memory the
/// instance gets (its initial memory and each growth) is reserved before it is allocated and released when the call
/// ends, so what plugins hold at any moment is visible in, and capped by, the budget.
struct Meter {
    inner: StoreLimits,
    account: Option<Arc<dyn MemoryAccount>>,
    held: Vec<Box<dyn Send>>,
    /// Set when the shared budget (not the plugin's own ceiling) said no.
    refused: bool,
}

impl wasmi::ResourceLimiter for Meter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmi::errors::LimiterError> {
        if !self.inner.memory_growing(current, desired, maximum)? {
            return Ok(false);
        }
        if let Some(account) = &self.account {
            match account.reserve(desired.saturating_sub(current)) {
                Some(guard) => self.held.push(guard),
                None => {
                    self.refused = true;
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmi::errors::LimiterError> {
        self.inner.table_growing(current, desired, maximum)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

struct State<'a> {
    limits: Meter,
    name: String,
    host: &'a Host<'a>,
    cfg: Limits,
    http_calls: u32,
}

/// A loaded, verified plugin. Cheap to call repeatedly: each call is a fresh instance.
pub struct Plugin {
    manifest: Manifest,
    engine: Engine,
    module: Module,
    limits: Limits,
    account: Option<Arc<dyn MemoryAccount>>,
}

impl std::fmt::Debug for Plugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plugin")
            .field("manifest", &self.manifest)
            .finish_non_exhaustive()
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl Plugin {
    /// Check a package and load it. `approved` is what the user allowed this plugin to do; `host_limits` are the
    /// ceilings the manifest can only lower.
    pub fn load(
        manifest_bytes: &[u8],
        wasm: &[u8],
        signature: Option<&str>,
        trust: &Trust,
        approved: &[Capability],
        host_limits: Limits,
    ) -> Result<Self, PluginError> {
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(PluginError::TooLarge("the manifest"));
        }
        if wasm.len() > MAX_WASM_BYTES {
            return Err(PluginError::TooLarge("the module"));
        }
        match signature {
            Some(sig) if !verify(manifest_bytes, wasm, sig, &trust.keys) => {
                return Err(PluginError::BadSignature);
            }
            None if trust.require_signature => return Err(PluginError::Unsigned),
            _ => {}
        }
        let manifest: Manifest =
            serde_json::from_slice(manifest_bytes).map_err(|e| PluginError::BadManifest(e.to_string()))?;
        if !valid_name(&manifest.name) {
            return Err(PluginError::BadManifest(
                "the name is 1 to 64 characters: lower-case letters, digits, '-' and '_'".into(),
            ));
        }
        if manifest.actions.len() > 16
            || manifest
                .actions
                .iter()
                .any(|a| !valid_name(&a.id) || a.label.is_empty() || a.label.chars().count() > 64)
        {
            return Err(PluginError::BadManifest(
                "at most 16 actions, each with an id like a plugin name and a label of 1 to 64 characters"
                    .into(),
            ));
        }
        if manifest.panels.len() > 8
            || manifest
                .panels
                .iter()
                .any(|a| !valid_name(&a.id) || a.title.is_empty() || a.title.chars().count() > 64)
        {
            return Err(PluginError::BadManifest(
                "at most 8 panels, each with an id like a plugin name and a title of 1 to 64 characters"
                    .into(),
            ));
        }
        if manifest.abi != ABI_VERSION {
            return Err(PluginError::UnsupportedAbi(manifest.abi));
        }
        for c in &manifest.capabilities {
            if !approved.contains(c) {
                return Err(PluginError::NotApproved(*c));
            }
        }
        let limits = match manifest.limits {
            Some(ask) => host_limits.lowered_by(ask),
            None => host_limits,
        };

        let mut cfg = wasmi::Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        let module = Module::new(&engine, wasm).map_err(|e| PluginError::InvalidModule(e.to_string()))?;

        // Only the declared host functions may be imported: no WASI, no memory or table from outside.
        for imp in module.imports() {
            let ok = imp.module() == IMPORT_MODULE
                && match imp.name() {
                    "log" => manifest.capabilities.contains(&Capability::Log),
                    "http_request" => manifest.capabilities.contains(&Capability::Http),
                    _ => false,
                };
            if !ok {
                return Err(PluginError::BadImport(format!("{}.{}", imp.module(), imp.name())));
            }
        }
        for need in ["memory", "bosun_alloc", "bosun_call"] {
            if module.get_export(need).is_none() {
                return Err(PluginError::MissingExport(match need {
                    "memory" => "memory",
                    "bosun_alloc" => "bosun_alloc",
                    _ => "bosun_call",
                }));
            }
        }
        Ok(Self {
            manifest,
            engine,
            module,
            limits,
            account: None,
        })
    }

    /// Count the linear memory of every call against `account` (the process's memory budget). Without one, only the
    /// plugin's own ceiling applies.
    #[must_use]
    pub fn with_memory_account(mut self, account: Arc<dyn MemoryAccount>) -> Self {
        self.account = Some(account);
        self
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The limits in force (the host's, lowered by the manifest).
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Run one hook with typed input and output (the contract in [`hooks`]). A reply of `{"error": "..."}` is an
    /// error; any other reply must parse as `O` (unknown fields are refused). Blocks like [`Plugin::call`].
    pub fn hook<I: Serialize, O: serde::de::DeserializeOwned>(
        &self,
        hook: &str,
        input: &I,
        host: &Host<'_>,
    ) -> Result<O, PluginError> {
        let input = serde_json::to_value(input).map_err(|e| PluginError::BadOutput(e.to_string()))?;
        let reply = self.call(hook, &input, host)?;
        if let Some(e) = reply
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.get("error"))
        {
            return Err(PluginError::Failed(
                e.as_str().unwrap_or("an error").chars().take(500).collect(),
            ));
        }
        serde_json::from_value(reply).map_err(|e| PluginError::BadOutput(e.to_string()))
    }

    /// Run one hook. Blocks (the scope gate resolves names): call it from `spawn_blocking`.
    pub fn call(&self, hook: &str, input: &Value, host: &Host<'_>) -> Result<Value, PluginError> {
        if !self.manifest.hooks.iter().any(|h| h == hook) {
            return Err(PluginError::UnknownHook(hook.to_string()));
        }
        let payload = serde_json::to_vec(&json!({ "hook": hook, "input": input }))
            .map_err(|e| PluginError::BadOutput(e.to_string()))?;
        if payload.len() > self.limits.max_output_bytes {
            return Err(PluginError::TooLarge("the input"));
        }
        let state = State {
            limits: Meter {
                inner: StoreLimitsBuilder::new()
                    .memory_size(self.limits.memory_bytes)
                    .memories(1)
                    .tables(1)
                    .table_elements(10_000)
                    .instances(1)
                    .trap_on_grow_failure(false)
                    .build(),
                account: self.account.clone(),
                held: Vec::new(),
                refused: false,
            },
            name: self.manifest.name.clone(),
            host,
            cfg: self.limits,
            http_calls: 0,
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.limits.fuel)
            .map_err(|e| PluginError::Trap(e.to_string()))?;
        match self.run(&mut store, &payload) {
            // Whatever the guest saw (a failed allocation, a trap), the cause is the budget.
            Err(_) if store.data().limits.refused => Err(PluginError::OverBudget),
            r => r,
        }
    }

    fn run(&self, store: &mut Store<State<'_>>, payload: &[u8]) -> Result<Value, PluginError> {
        let mut linker = <Linker<State<'_>>>::new(&self.engine);
        if self.manifest.capabilities.contains(&Capability::Log) {
            linker
                .func_wrap(IMPORT_MODULE, "log", host_log)
                .map_err(|e| PluginError::Trap(e.to_string()))?;
        }
        if self.manifest.capabilities.contains(&Capability::Http) {
            linker
                .func_wrap(IMPORT_MODULE, "http_request", host_http)
                .map_err(|e| PluginError::Trap(e.to_string()))?;
        }
        let instance = linker
            .instantiate_and_start(&mut *store, &self.module)
            .map_err(map_error)?;
        let memory = instance
            .get_memory(&*store, "memory")
            .ok_or(PluginError::MissingExport("memory"))?;
        let alloc: TypedFunc<i32, i32> = instance
            .get_typed_func(&*store, "bosun_alloc")
            .map_err(|_| PluginError::MissingExport("bosun_alloc"))?;
        let entry: TypedFunc<(i32, i32), i64> = instance
            .get_typed_func(&*store, "bosun_call")
            .map_err(|_| PluginError::MissingExport("bosun_call"))?;

        let len = i32::try_from(payload.len()).map_err(|_| PluginError::TooLarge("the input"))?;
        let ptr = alloc.call(&mut *store, len).map_err(map_error)?;
        memory
            .write(
                &mut *store,
                usize::try_from(ptr).map_err(|_| bad("a negative address"))?,
                payload,
            )
            .map_err(|_| bad("bosun_alloc returned memory outside the plugin"))?;
        let packed = entry.call(&mut *store, (ptr, len)).map_err(map_error)?;
        let (out_ptr, out_len) = unpack(packed);
        if out_len > self.limits.max_output_bytes {
            return Err(PluginError::TooLarge("the plugin's reply"));
        }
        let mut out = vec![0u8; out_len];
        memory
            .read(&*store, out_ptr, &mut out)
            .map_err(|_| bad("the reply points outside the plugin's memory"))?;
        serde_json::from_slice(&out).map_err(|e| bad(&format!("not JSON: {e}")))
    }
}

fn bad(s: &str) -> PluginError {
    PluginError::BadOutput(s.to_string())
}

fn unpack(v: i64) -> (usize, usize) {
    let v = v as u64;
    ((v >> 32) as usize, (v & 0xffff_ffff) as usize)
}

fn pack(ptr: u32, len: usize) -> i64 {
    ((u64::from(ptr) << 32) | (len as u64 & 0xffff_ffff)) as i64
}

fn map_error(e: wasmi::Error) -> PluginError {
    match e.as_trap_code() {
        Some(wasmi::TrapCode::OutOfFuel) => PluginError::OutOfFuel,
        _ => PluginError::Trap(e.to_string()),
    }
}

/// Read `len` bytes at `ptr` of the guest's memory, refusing more than `max`.
fn read_guest(
    caller: &Caller<'_, State<'_>>,
    memory: Memory,
    ptr: i32,
    len: i32,
    max: usize,
) -> Option<Vec<u8>> {
    let (ptr, len) = (usize::try_from(ptr).ok()?, usize::try_from(len).ok()?);
    if len > max {
        return None;
    }
    let mut buf = vec![0u8; len];
    memory.read(caller, ptr, &mut buf).ok()?;
    Some(buf)
}

fn guest_memory(caller: &mut Caller<'_, State<'_>>) -> Option<Memory> {
    caller.get_export("memory")?.into_memory()
}

fn host_log(mut caller: Caller<'_, State<'_>>, ptr: i32, len: i32) {
    let Some(memory) = guest_memory(&mut caller) else {
        return;
    };
    if let Some(bytes) = read_guest(&caller, memory, ptr, len, MAX_LOG_BYTES) {
        let msg = String::from_utf8_lossy(&bytes);
        tracing::info!(target: "bosun_plugin", plugin = %caller.data().name, "{}", msg.escape_debug());
    }
}

/// Hand `value` to the guest: copy it into memory from the guest's `bosun_alloc`, return the packed address.
fn give(caller: &mut Caller<'_, State<'_>>, memory: Memory, value: &Value) -> Result<i64, wasmi::Error> {
    let bytes = serde_json::to_vec(value).map_err(|e| wasmi::Error::new(e.to_string()))?;
    let alloc = caller
        .get_export("bosun_alloc")
        .and_then(wasmi::Extern::into_func)
        .ok_or_else(|| wasmi::Error::new("no bosun_alloc"))?
        .typed::<i32, i32>(&caller)?;
    let len = i32::try_from(bytes.len()).map_err(|_| wasmi::Error::new("reply too large"))?;
    let ptr = alloc.call(&mut *caller, len)?;
    memory
        .write(
            &mut *caller,
            usize::try_from(ptr).map_err(|_| wasmi::Error::new("bad address"))?,
            &bytes,
        )
        .map_err(|e| wasmi::Error::new(e.to_string()))?;
    Ok(pack(ptr as u32, bytes.len()))
}

fn host_http(mut caller: Caller<'_, State<'_>>, ptr: i32, len: i32) -> Result<i64, wasmi::Error> {
    let memory = guest_memory(&mut caller).ok_or_else(|| wasmi::Error::new("no memory"))?;
    let max_req = caller.data().cfg.max_http_request_bytes;
    let raw = read_guest(&caller, memory, ptr, len, max_req + 64 * 1024);
    caller.data_mut().http_calls += 1;
    let reply = match raw {
        None => json!({ "error": "the request is too large or outside memory" }),
        Some(raw) => http_reply(caller.data(), &raw).unwrap_or_else(|e| json!({ "error": e })),
    };
    give(&mut caller, memory, &reply)
}

fn http_reply(st: &State<'_>, raw: &[u8]) -> Result<Value, String> {
    if st.http_calls > st.cfg.max_http_calls {
        return Err(format!("at most {} requests per call", st.cfg.max_http_calls));
    }
    let req: HttpRequest = serde_json::from_slice(raw).map_err(|e| format!("bad request: {e}"))?;
    let body = STANDARD
        .decode(req.body.as_bytes())
        .map_err(|_| "the body is not base64".to_string())?;
    if body.len() > st.cfg.max_http_request_bytes {
        return Err("the request body is too large".into());
    }
    http::Method::from_bytes(req.method.as_bytes()).map_err(|_| "bad method".to_string())?;
    let uri: http::Uri = req.url.parse().map_err(|_| "bad url".to_string())?;
    let scheme = match uri.scheme_str() {
        Some("http") => Scheme::Http,
        Some("https") => Scheme::Https,
        _ => return Err("only http and https URLs".into()),
    };
    let host = uri.host().ok_or("the url has no host")?;
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == Scheme::Https { 443 } else { 80 });
    let path = uri.path();
    // The gate: out of scope, the stop switch, rate limits and private-address rules all end here.
    let pinned = st
        .host
        .gate
        .check(FlowSource::Plugin, scheme, host, port, path)
        .map_err(|e| e.to_string())?;
    let (status, headers, mut data) = st.host.net.send(&pinned, &req, &body)?;
    let truncated = data.len() > st.cfg.max_http_response_bytes;
    data.truncate(st.cfg.max_http_response_bytes);
    serde_json::to_value(HttpResponse {
        status,
        headers,
        body: STANDARD.encode(&data),
        truncated,
    })
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
