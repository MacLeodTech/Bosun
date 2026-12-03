//! Sealed fields (WP-29): text and byte columns that an encrypted project seals one value at a time.
//!
//! A sealed value is a `BPE1` record (see [`crate::crypt`]) stored in the column itself, bound to the table, the
//! column and the row it sits in, so it cannot be copied to another cell and still open. A plain project holds
//! the text as it is. The two are told apart by the type SQLite stores (text or blob), and the project's state
//! decides which one is acceptable:
//!
//! - encrypted and unlocked: every non-empty value must be a sealed blob; plain text there was put in by
//!   someone else and is refused;
//! - plain: a sealed blob is refused (it cannot be read, and it is not ours).

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, Value, ValueRef};

use crate::StoreError;
use crate::crypt::ProjectKey;

/// A sealed column's value as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Cell {
    Null,
    Text(String),
    Sealed(Vec<u8>),
}

impl FromSql for Cell {
    fn column_result(v: ValueRef<'_>) -> FromSqlResult<Self> {
        match v {
            ValueRef::Null => Ok(Self::Null),
            ValueRef::Text(t) => std::str::from_utf8(t)
                .map(|s| Self::Text(s.to_string()))
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            ValueRef::Blob(b) => Ok(Self::Sealed(b.to_vec())),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// What a sealed value is bound to: `field:<table.column>:<row>`.
pub(super) fn aad(what: &str, row: impl std::fmt::Display) -> Vec<u8> {
    format!("field:{what}:{row}").into_bytes()
}

/// A text value ready to store: the text itself in a plain project, a sealed blob in an encrypted one.
pub(super) fn seal_text(key: Option<&ProjectKey>, aad: &[u8], s: &str) -> Result<Value, StoreError> {
    match key {
        None => Ok(Value::Text(s.to_string())),
        Some(k) => Ok(Value::Blob(k.seal(aad, s.as_bytes())?)),
    }
}

/// Like [`seal_text`], and `None` stays NULL.
pub(super) fn seal_opt(key: Option<&ProjectKey>, aad: &[u8], s: Option<&str>) -> Result<Value, StoreError> {
    match s {
        Some(s) => seal_text(key, aad, s),
        None => Ok(Value::Null),
    }
}

/// A byte value (a BLOB column) ready to store.
pub(super) fn seal_bytes(key: Option<&ProjectKey>, aad: &[u8], b: &[u8]) -> Result<Vec<u8>, StoreError> {
    match key {
        None => Ok(b.to_vec()),
        Some(k) => k.seal(aad, b),
    }
}

fn refuse_plain() -> StoreError {
    StoreError::Untrusted("an encrypted project holds plain text where a sealed value belongs".into())
}

fn refuse_sealed() -> StoreError {
    StoreError::Untrusted("a sealed value in a project that is not encrypted".into())
}

/// Open a stored text value. NULL stays `None`.
pub(super) fn open_opt(
    key: Option<&ProjectKey>,
    aad: &[u8],
    cell: Cell,
) -> Result<Option<String>, StoreError> {
    match (key, cell) {
        (_, Cell::Null) => Ok(None),
        (None, Cell::Text(s)) => Ok(Some(s)),
        (None, Cell::Sealed(_)) => Err(refuse_sealed()),
        // An empty string carries nothing, and some columns default to it.
        (Some(_), Cell::Text(s)) if s.is_empty() => Ok(Some(s)),
        (Some(_), Cell::Text(_)) => Err(refuse_plain()),
        (Some(k), Cell::Sealed(b)) => String::from_utf8(k.open(aad, &b)?)
            .map(Some)
            .map_err(|_| StoreError::Untrusted("a sealed value is not text".into())),
    }
}

/// Open a stored text value that may not be NULL.
pub(super) fn open_text(key: Option<&ProjectKey>, aad: &[u8], cell: Cell) -> Result<String, StoreError> {
    open_opt(key, aad, cell)?.ok_or_else(|| StoreError::Untrusted("a required value is missing".into()))
}

/// Open a stored byte value (a BLOB column).
pub(super) fn open_bytes(key: Option<&ProjectKey>, aad: &[u8], b: Vec<u8>) -> Result<Vec<u8>, StoreError> {
    match key {
        None if b.starts_with(b"BPE1") => Err(refuse_sealed()),
        None => Ok(b),
        Some(k) => k.open(aad, &b),
    }
}

/// Settings that an encrypted project seals. Every other setting is configuration read before the project can be
/// unlocked (scope, rules, intercept and what the proxy starts with) or configuration without captured content
/// (destinations, trust keys, feeds), and stays readable.
pub(super) const SEALED_SETTINGS: &[&str] = &["repeater_tabs", "saved_filters", "proto_schema"];

pub(super) fn setting_is_sealed(key: &str) -> bool {
    SEALED_SETTINGS.contains(&key)
}
