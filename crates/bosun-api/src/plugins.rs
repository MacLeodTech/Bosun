//! Plugins (WP-61): which packages are installed, which signing keys are trusted, and what the admin approved each
//! one to do.
//!
//! Packages are files the operator puts in `<data>/plugins/<name>/` (`manifest.json`, `plugin.wasm`, and
//! `plugin.sig` when signed). Nothing is fetched and nothing is uploaded through the API. An approval is bound to the
//! SHA-256 of the manifest and module together: replacing either file makes the plugin unapproved until an admin
//! approves what is now on disk. By default signatures are required and no key is trusted, so no plugin loads until
//! an admin trusts a key (or deliberately turns the requirement off). Every change is audited.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, RwLock};

use axum::Json;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use bosun_plugin::{Capability, Limits, Manifest, MemoryAccount, Plugin, Trust};
use bosun_proxy::budget::MemoryBudget;
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::auth::Caller;
use crate::security::reject;
use crate::{AppState, Inner};

type R = Result<Response, Response>;

const META_TRUST: &str = "plugins.trust";
const META_APPROVED: &str = "plugins.approved";
const MAX_PACKAGES: usize = 64;
const MAX_KEYS: usize = 5;
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_MODULE: u64 = 8 * 1024 * 1024;

/// The plugins that loaded. Hooks (WP-62) take them from here.
#[derive(Default)]
pub struct Registry {
    loaded: RwLock<HashMap<String, Arc<Plugin>>>,
}

impl Registry {
    pub fn get(&self, name: &str) -> Option<Arc<Plugin>> {
        self.loaded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .loaded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    }

    fn replace(&self, m: HashMap<String, Arc<Plugin>>) {
        *self.loaded.write().unwrap_or_else(|e| e.into_inner()) = m;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustCfg {
    keys: Vec<String>,
    require_signature: bool,
}

impl Default for TrustCfg {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            require_signature: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Approval {
    sha256: String,
    capabilities: Vec<String>,
}

type Approved = BTreeMap<String, Approval>;

fn trust_cfg(inner: &Inner) -> TrustCfg {
    inner
        .app
        .meta(META_TRUST)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn approved(inner: &Inner) -> Approved {
    inner
        .app
        .meta(META_APPROVED)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// A package as found on disk.
struct Package {
    dir: String,
    manifest: Vec<u8>,
    wasm: Vec<u8>,
    signature: Option<String>,
}

fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let md = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !md.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if md.len() > max {
        return Err(format!("{} is larger than {} KiB", path.display(), max / 1024));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The packages below `dir` (one level; links are not followed), and the problems with ones that cannot be read.
fn scan(dir: &Path) -> (Vec<Package>, Vec<(String, String)>) {
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (ok, bad);
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries.into_iter().take(MAX_PACKAGES) {
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let p = e.path();
        let read = (|| -> Result<Package, String> {
            Ok(Package {
                dir: name.clone(),
                manifest: read_limited(&p.join("manifest.json"), MAX_MANIFEST)?,
                wasm: read_limited(&p.join("plugin.wasm"), MAX_MODULE)?,
                signature: match read_limited(&p.join("plugin.sig"), 1024) {
                    Ok(b) => Some(String::from_utf8_lossy(&b).trim().to_string()),
                    Err(_) => None,
                },
            })
        })();
        match read {
            Ok(pkg) => ok.push(pkg),
            Err(msg) => bad.push((name, msg)),
        }
    }
    (ok, bad)
}

fn digest(pkg: &Package) -> String {
    let d = Sha256::digest(bosun_plugin::signed_payload(&pkg.manifest, &pkg.wasm));
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = PluginAction)]
pub struct PluginAction {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = PluginPanel)]
pub struct PluginPanel {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = PluginInfo)]
pub struct Info {
    /// The folder name, which must equal the manifest's name to load.
    pub name: String,
    pub version: Option<String>,
    pub hooks: Vec<String>,
    /// The flow menu entries it adds (`id`, `label`).
    pub actions: Vec<PluginAction>,
    /// The panels it draws (`id`, `title`).
    pub panels: Vec<PluginPanel>,
    /// What the manifest asks for (`http`, `log`).
    pub requested: Vec<String>,
    /// What an admin approved for this exact package.
    pub approved: Vec<String>,
    /// SHA-256 (hex) of the manifest and module together: what an approval is bound to.
    pub sha256: Option<String>,
    pub signed: bool,
    /// The most linear memory one call may hold, in bytes (the host's ceiling, lowered by the manifest). Set once
    /// loaded. Every call reserves what it holds from the shared memory budget and gives it back when it ends.
    pub memory_limit_bytes: Option<u64>,
    pub loaded: bool,
    /// Why it did not load.
    pub error: Option<String>,
}

/// The engine's memory budget (WP-05) as a plugin's memory account.
struct BudgetAccount(MemoryBudget);

impl MemoryAccount for BudgetAccount {
    fn reserve(&self, bytes: usize) -> Option<Box<dyn Send>> {
        self.0.reserve(bytes).map(|r| Box::new(r) as Box<dyn Send>)
    }
}

/// Look at every package and (when `store`) replace the loaded set with what loads.
fn evaluate(inner: &Inner, store: bool) -> Vec<Info> {
    let Some(dir) = inner.plugin_dir.clone() else {
        if store {
            inner.plugins.replace(HashMap::new());
        }
        return Vec::new();
    };
    let trust = trust_cfg(inner);
    let approvals = approved(inner);
    let trust_for_load = Trust {
        keys: trust.keys.clone(),
        require_signature: trust.require_signature,
    };
    let (packages, unreadable) = scan(&dir);
    let mut infos = Vec::new();
    let mut loaded = HashMap::new();
    for pkg in &packages {
        let sha = digest(pkg);
        let manifest: Result<Manifest, _> = serde_json::from_slice(&pkg.manifest);
        let approved_caps: Vec<String> = approvals
            .get(&pkg.dir)
            .filter(|a| a.sha256 == sha)
            .map(|a| a.capabilities.clone())
            .unwrap_or_default();
        let mut info = Info {
            name: pkg.dir.clone(),
            version: None,
            hooks: Vec::new(),
            actions: Vec::new(),
            panels: Vec::new(),
            requested: Vec::new(),
            approved: approved_caps.clone(),
            sha256: Some(sha),
            signed: pkg.signature.is_some(),
            memory_limit_bytes: None,
            loaded: false,
            error: None,
        };
        match manifest {
            Err(e) => info.error = Some(format!("bad manifest: {e}")),
            Ok(m) => {
                info.version = Some(m.version.clone());
                info.hooks = m.hooks.clone();
                info.actions = m
                    .actions
                    .iter()
                    .map(|a| PluginAction {
                        id: a.id.clone(),
                        label: a.label.clone(),
                    })
                    .collect();
                info.panels = m
                    .panels
                    .iter()
                    .map(|a| PluginPanel {
                        id: a.id.clone(),
                        title: a.title.clone(),
                    })
                    .collect();
                info.requested = m.capabilities.iter().map(|c| c.as_str().to_string()).collect();
                if m.name != pkg.dir {
                    info.error = Some(format!(
                        "the folder is `{}` but the manifest's name is `{}`",
                        pkg.dir, m.name
                    ));
                } else {
                    let caps: Vec<Capability> = approved_caps
                        .iter()
                        .filter_map(|c| Capability::parse(c))
                        .collect();
                    match Plugin::load(
                        &pkg.manifest,
                        &pkg.wasm,
                        pkg.signature.as_deref(),
                        &trust_for_load,
                        &caps,
                        Limits::default(),
                    ) {
                        Ok(p) => {
                            // What a call holds counts against the shared budget (WP-05).
                            let p = p.with_memory_account(Arc::new(BudgetAccount(inner.proxy.budget())));
                            info.memory_limit_bytes = Some(p.limits().memory_bytes as u64);
                            info.loaded = true;
                            loaded.insert(pkg.dir.clone(), Arc::new(p));
                        }
                        Err(e) => info.error = Some(e.to_string()),
                    }
                }
            }
        }
        infos.push(info);
    }
    for (name, msg) in unreadable {
        infos.push(Info {
            name,
            version: None,
            hooks: Vec::new(),
            actions: Vec::new(),
            panels: Vec::new(),
            requested: Vec::new(),
            approved: Vec::new(),
            sha256: None,
            signed: false,
            memory_limit_bytes: None,
            loaded: false,
            error: Some(msg),
        });
    }
    if store {
        inner.plugins.replace(loaded);
    }
    infos
}

/// Load the packages on disk (at start-up and after a change). Blocks: it compiles modules.
pub fn reload(inner: &Inner) -> Vec<Info> {
    evaluate(inner, true)
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!(error = %e, "a plugin task failed");
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error (see the server log)",
    )
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(internal)
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginList)]
pub struct List {
    /// False when the server has no plugin directory.
    pub enabled: bool,
    pub plugins: Vec<Info>,
    /// Base64 Ed25519 public keys whose signatures are accepted.
    pub trusted_keys: Vec<String>,
    /// When true (the default) an unsigned plugin does not load.
    pub require_signature: bool,
}

fn list_of(inner: &Inner, plugins: Vec<Info>) -> List {
    let t = trust_cfg(inner);
    List {
        enabled: inner.plugin_dir.is_some(),
        plugins,
        trusted_keys: t.keys,
        require_signature: t.require_signature,
    }
}

pub async fn list(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let s = st.clone();
    let out = blocking(move || list_of(&s.inner, evaluate(&s.inner, false))).await?;
    Ok(Json(out).into_response())
}

pub async fn reload_now(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Admin)?;
    let s = st.clone();
    let out = blocking(move || list_of(&s.inner, reload(&s.inner))).await?;
    let n = out.plugins.iter().filter(|p| p.loaded).count();
    caller.audit(&st, "plugins.reload", &format!("{n} loaded")).await;
    Ok(Json(out).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginTrustBody)]
pub struct TrustBody {
    /// Base64 Ed25519 public keys (32 bytes each), at most 5.
    pub keys: Vec<String>,
    /// Turning this off lets unsigned plugins load once approved. Leave it on unless you wrote the plugin.
    pub require_signature: bool,
}

pub async fn put_trust(State(st): State<AppState>, caller: Caller, Json(b): Json<TrustBody>) -> R {
    caller.require(Role::Admin)?;
    if b.keys.len() > MAX_KEYS {
        return Err(reject(StatusCode::BAD_REQUEST, "at most 5 keys"));
    }
    let keys: Vec<String> = b.keys.iter().map(|k| k.trim().to_string()).collect();
    let engine = base64::engine::general_purpose::STANDARD;
    if keys
        .iter()
        .any(|k| engine.decode(k).map_or(true, |raw| raw.len() != 32))
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "a key is not a base64 Ed25519 public key (32 bytes)",
        ));
    }
    let detail = format!(
        "{} trusted key(s), signatures required: {}",
        keys.len(),
        b.require_signature
    );
    let cfg = TrustCfg {
        keys,
        require_signature: b.require_signature,
    };
    let s = st.clone();
    let out = blocking(move || -> Result<List, bosun_store::StoreError> {
        s.inner
            .app
            .set_meta(META_TRUST, &serde_json::to_string(&cfg).unwrap_or_default())?;
        Ok(list_of(&s.inner, reload(&s.inner)))
    })
    .await?
    .map_err(internal)?;
    caller.audit(&st, "plugins.trust", &detail).await;
    Ok(Json(out).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginApprovalBody)]
pub struct ApprovalBody {
    /// The `sha256` the list showed. The approval applies to exactly that package, so it is refused if the files
    /// changed since.
    pub sha256: String,
    /// What to allow, a subset of what the manifest asks for. An empty list withdraws the approval.
    pub capabilities: Vec<String>,
}

pub async fn put_approval(
    State(st): State<AppState>,
    caller: Caller,
    UrlPath(name): UrlPath<String>,
    Json(b): Json<ApprovalBody>,
) -> R {
    caller.require(Role::Admin)?;
    let s = st.clone();
    let name2 = name.clone();
    let out = blocking(
        move || -> Result<Result<List, (StatusCode, String)>, bosun_store::StoreError> {
            let Some(dir) = s.inner.plugin_dir.clone() else {
                return Ok(Err((
                    StatusCode::NOT_FOUND,
                    "plugins are off on this server".into(),
                )));
            };
            let (packages, _) = scan(&dir);
            let Some(pkg) = packages.iter().find(|p| p.dir == name2) else {
                return Ok(Err((StatusCode::NOT_FOUND, "no such plugin".into())));
            };
            if digest(pkg) != b.sha256 {
                return Ok(Err((
                    StatusCode::CONFLICT,
                    "the plugin changed since you looked at it; review it again".into(),
                )));
            }
            let Ok(manifest) = serde_json::from_slice::<Manifest>(&pkg.manifest) else {
                return Ok(Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "the manifest is not valid".into(),
                )));
            };
            let mut caps = Vec::new();
            for c in &b.capabilities {
                let Some(cap) = Capability::parse(c) else {
                    return Ok(Err((
                        StatusCode::BAD_REQUEST,
                        format!("unknown capability `{c}`"),
                    )));
                };
                if !manifest.capabilities.contains(&cap) {
                    return Ok(Err((
                        StatusCode::BAD_REQUEST,
                        format!("the plugin does not ask for `{c}`"),
                    )));
                }
                if !caps.contains(&c.as_str()) {
                    caps.push(c.as_str());
                }
            }
            let mut all = approved(&s.inner);
            if caps.is_empty() {
                all.remove(&name2);
            } else {
                all.insert(
                    name2.clone(),
                    Approval {
                        sha256: b.sha256.clone(),
                        capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
                    },
                );
            }
            s.inner
                .app
                .set_meta(META_APPROVED, &serde_json::to_string(&all).unwrap_or_default())?;
            Ok(Ok(list_of(&s.inner, reload(&s.inner))))
        },
    )
    .await?
    .map_err(internal)?;
    match out {
        Ok(list) => {
            let now = list
                .plugins
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.approved.join(","))
                .unwrap_or_default();
            caller
                .audit(&st, "plugins.approve", &format!("{name}: [{now}]"))
                .await;
            Ok(Json(list).into_response())
        }
        Err((status, msg)) => Err(reject(status, &msg)),
    }
}
