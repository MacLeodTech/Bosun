//! Encrypted projects (WP-29): turn encryption on and off, lock and unlock, change the passphrase, replace the key.
//!
//! The passphrase is only ever in a request body: it is not logged, not audited and not returned. All of these are
//! admin actions and are audited (never with a passphrase). While an encrypted project is locked, [`gate`] answers
//! 423 to every route that would read or write the project's content, so nothing half-works; the routes to sign
//! in, to manage projects and to unlock stay open.

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bosun_model::now_ms;
use bosun_store::crypt::MIN_PASSPHRASE;
use bosun_store::{EncryptionInfo, Role, StoreError};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

/// The longest passphrase taken (Argon2 would take more, but there is no reason to).
const MAX_PASSPHRASE: usize = 1024;
/// How long a wrong passphrase waits before it is answered, so guessing through the API is slow as well as costly.
const WRONG_DELAY: std::time::Duration = std::time::Duration::from_millis(1000);

#[derive(Debug, Deserialize, ToSchema)]
pub struct Passphrase {
    /// At least 12 characters.
    pub passphrase: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ChangePassphrase {
    pub old_passphrase: String,
    /// At least 12 characters.
    pub new_passphrase: String,
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!(error = %e, "an encryption task failed");
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error (see the server log)",
    )
}

fn store_err(e: StoreError) -> Response {
    match e {
        StoreError::WrongPassphrase => reject(StatusCode::FORBIDDEN, "wrong passphrase"),
        StoreError::ProjectLocked => locked(),
        StoreError::Conflict(m) | StoreError::Locked(m) => reject(StatusCode::CONFLICT, &m),
        StoreError::Untrusted(m) => reject(StatusCode::UNPROCESSABLE_ENTITY, &m),
        e => internal(e),
    }
}

fn locked() -> Response {
    reject(
        StatusCode::LOCKED,
        "this project is encrypted and locked: unlock it with its passphrase",
    )
}

fn check_new(p: &str) -> Result<(), Response> {
    let n = p.chars().count();
    if n < MIN_PASSPHRASE || p.len() > MAX_PASSPHRASE {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            &format!("the passphrase must be {MIN_PASSPHRASE} to {MAX_PASSPHRASE} characters"),
        ));
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(internal)
}

/// 423 for every route that touches the open project's content, while that project is encrypted and locked.
pub async fn gate(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    let open = [
        "/status",
        "/setup",
        "/auth",
        "/projects",
        "/encryption",
        "/users",
        "/tokens",
        "/audit",
    ]
    .iter()
    .any(|p| path == *p || path.starts_with(&format!("{p}/")));
    if !open && st.project().is_locked() {
        return locked();
    }
    next.run(req).await
}

/// The project's encryption state: whether it is encrypted, whether it is locked, and the cost of its key
/// derivation. Never a key.
pub async fn status(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let info = blocking(move || p.encryption_info()).await?.map_err(store_err)?;
    Ok(Json::<EncryptionInfo>(info).into_response())
}

/// Encrypt the open project. Converts what is stored, so it can take a while on a large project.
pub async fn enable(State(st): State<AppState>, caller: Caller, Json(b): Json<Passphrase>) -> R {
    caller.require(Role::Admin)?;
    check_new(&b.passphrase)?;
    let (p, kdf) = (st.project(), st.inner.project_kdf);
    let pass = b.passphrase;
    blocking(move || p.enable_encryption(&pass, kdf, now_ms()))
        .await?
        .map_err(store_err)?;
    caller
        .audit(
            &st,
            "project.encrypt",
            "encryption turned on for the open project (bodies, header blocks, WebSocket payloads and text fields sealed; search text dropped)",
        )
        .await;
    status(State(st), caller).await
}

/// Unlock the open project with its passphrase.
pub async fn unlock(State(st): State<AppState>, caller: Caller, Json(b): Json<Passphrase>) -> R {
    caller.require(Role::Admin)?;
    let p = st.project();
    let pass = b.passphrase;
    let r = blocking(move || p.unlock(&pass)).await?;
    match r {
        Ok(()) => {
            // The map rules are sealed in an encrypted project, so they could not be loaded while it was locked.
            let proxy = st.inner.proxy.clone();
            if let Err(e) = blocking(move || crate::maprules::reload(&proxy)).await? {
                tracing::warn!(error = %e, "loading the project's map rules after unlocking failed");
            }
            caller
                .audit(&st, "project.unlock", "the open project was unlocked")
                .await;
            status(State(st), caller).await
        }
        Err(StoreError::WrongPassphrase) => {
            caller
                .audit(
                    &st,
                    "project.unlock_failed",
                    "wrong passphrase for the open project",
                )
                .await;
            tokio::time::sleep(WRONG_DELAY).await;
            Err(store_err(StoreError::WrongPassphrase))
        }
        Err(e) => Err(store_err(e)),
    }
}

/// Lock the open project: the key leaves memory and content stops being served until the next unlock.
pub async fn lock(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Admin)?;
    let p = st.project();
    blocking(move || p.lock()).await?.map_err(store_err)?;
    caller
        .audit(&st, "project.lock", "the open project was locked")
        .await;
    status(State(st), caller).await
}

/// Change the passphrase. The project key and the stored data are untouched.
pub async fn change_passphrase(
    State(st): State<AppState>,
    caller: Caller,
    Json(b): Json<ChangePassphrase>,
) -> R {
    caller.require(Role::Admin)?;
    check_new(&b.new_passphrase)?;
    let (p, kdf) = (st.project(), st.inner.project_kdf);
    let r =
        blocking(move || p.change_passphrase(&b.old_passphrase, &b.new_passphrase, kdf, now_ms())).await?;
    match r {
        Ok(()) => {
            caller
                .audit(
                    &st,
                    "project.passphrase",
                    "the passphrase of the open project was changed",
                )
                .await;
            status(State(st), caller).await
        }
        Err(StoreError::WrongPassphrase) => {
            caller
                .audit(
                    &st,
                    "project.passphrase_failed",
                    "wrong passphrase for the open project",
                )
                .await;
            tokio::time::sleep(WRONG_DELAY).await;
            Err(store_err(StoreError::WrongPassphrase))
        }
        Err(e) => Err(store_err(e)),
    }
}

/// Replace the project key and re-seal everything under it (for a key that may have leaked). The passphrase is
/// checked first and stays the same; the project is unlocked afterwards.
pub async fn rotate(State(st): State<AppState>, caller: Caller, Json(b): Json<Passphrase>) -> R {
    caller.require(Role::Admin)?;
    let (p, kdf) = (st.project(), st.inner.project_kdf);
    let pass = b.passphrase;
    let r = blocking(move || p.rotate_key(&pass, kdf, now_ms())).await?;
    match r {
        Ok(()) => {
            caller
                .audit(
                    &st,
                    "project.rotate_key",
                    "the key of the open project was replaced",
                )
                .await;
            status(State(st), caller).await
        }
        Err(StoreError::WrongPassphrase) => {
            caller
                .audit(
                    &st,
                    "project.rotate_key_failed",
                    "wrong passphrase for the open project",
                )
                .await;
            tokio::time::sleep(WRONG_DELAY).await;
            Err(store_err(StoreError::WrongPassphrase))
        }
        Err(e) => Err(store_err(e)),
    }
}

/// Turn encryption off. Needs the passphrase (it works on a locked project too); everything is stored as plain
/// text again and the search index is rebuilt, so it can take a while on a large project.
pub async fn decrypt(State(st): State<AppState>, caller: Caller, Json(b): Json<Passphrase>) -> R {
    caller.require(Role::Admin)?;
    let p = st.project();
    let pass = b.passphrase;
    let r = blocking(move || p.disable_encryption(&pass)).await?;
    match r {
        Ok(()) => {
            // Map rules were sealed and may not have been loaded (a locked project): load them now.
            let proxy = st.inner.proxy.clone();
            if let Err(e) = blocking(move || crate::maprules::reload(&proxy)).await? {
                tracing::warn!(error = %e, "loading the project's map rules after decrypting failed");
            }
            caller
                .audit(
                    &st,
                    "project.decrypt",
                    "encryption turned off for the open project (everything stored as plain text again)",
                )
                .await;
            status(State(st), caller).await
        }
        Err(StoreError::WrongPassphrase) => {
            caller
                .audit(
                    &st,
                    "project.decrypt_failed",
                    "wrong passphrase for the open project",
                )
                .await;
            tokio::time::sleep(WRONG_DELAY).await;
            Err(store_err(StoreError::WrongPassphrase))
        }
        Err(e) => Err(store_err(e)),
    }
}
