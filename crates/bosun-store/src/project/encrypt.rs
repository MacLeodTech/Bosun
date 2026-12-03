//! Encrypted projects (WP-29): the state machine (plain, locked, unlocked) and the conversions between states.
//!
//! What is sealed: every body, every header block and every WebSocket payload, each compressed and then sealed
//! with the project key (see [`crate::crypt`]), and the text columns listed in `FIELDS` (a flow's query string,
//! note and error; the issues' path, detail and evidence; the Intruder's requests, configurations and results;
//! Organizer notes, scheduled-scan findings, OAST callback details, map rules and the Repeater, saved-filter and
//! protobuf-schema settings), one value at a time (see `super::seal`). The search index is not kept (it would be
//! the text in the clear).
//! What is not: the columns that indexes, filters and the site map need (host, port, scheme, method, path without
//! its query string, status, sizes, times, mime, tags, scope), counters and names, and the settings the project
//! needs before it can be unlocked; `docs/threat-model.md` lists them. The credential vault is sealed with the
//! install's data key, as before.

use std::collections::HashMap;
use std::sync::{Arc, RwLockReadGuard, RwLockWriteGuard};

use rusqlite::types::Value;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::seal::{self, Cell};
use super::{Crypt, MAX_BLOB, MAX_WS_PAYLOAD, Project, bounded_decode, ws_aad};
use crate::StoreError;
use crate::crypt::{self, Kdf, ProjectKey, Wrapped};

/// What the API shows about a project's encryption. Never a key.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct EncryptionInfo {
    pub encrypted: bool,
    /// Encrypted and the key is not in memory: bodies cannot be read and nothing new can be recorded.
    pub locked: bool,
    pub created_ms: Option<i64>,
    /// When the passphrase or the key last changed.
    pub changed_ms: Option<i64>,
    /// Argon2id memory in KiB, passes and lanes.
    pub kdf_m_kib: Option<u32>,
    pub kdf_t: Option<u32>,
    pub kdf_p: Option<u32>,
}

impl Project {
    pub(super) fn crypt_read(&self) -> RwLockReadGuard<'_, Crypt> {
        self.crypt.read().unwrap_or_else(|e| e.into_inner())
    }

    fn crypt_write(&self) -> RwLockWriteGuard<'_, Crypt> {
        self.crypt.write().unwrap_or_else(|e| e.into_inner())
    }

    /// The key to seal with: none for a plain project, an error while locked.
    pub(super) fn write_key(c: &Crypt) -> Result<Option<Arc<ProjectKey>>, StoreError> {
        match c {
            Crypt::Plain => Ok(None),
            Crypt::Locked => Err(StoreError::ProjectLocked),
            Crypt::Unlocked(k) => Ok(Some(k.clone())),
        }
    }

    /// The key to open with (the same rule as for writing).
    pub(super) fn read_key(&self) -> Result<Option<Arc<ProjectKey>>, StoreError> {
        Self::write_key(&self.crypt_read())
    }

    pub fn is_locked(&self) -> bool {
        matches!(*self.crypt_read(), Crypt::Locked)
    }

    pub fn is_encrypted(&self) -> bool {
        !matches!(*self.crypt_read(), Crypt::Plain)
    }

    pub fn encryption_info(&self) -> Result<EncryptionInfo, StoreError> {
        let locked = self.is_locked();
        let row = self
            .db
            .read()?
            .query_row(
                "SELECT created_ms, changed_ms, m_kib, t, p FROM encryption WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, u32>(4)?,
                    ))
                },
            )
            .optional()?;
        Ok(EncryptionInfo {
            encrypted: row.is_some(),
            locked,
            created_ms: row.map(|r| r.0),
            changed_ms: row.map(|r| r.1),
            kdf_m_kib: row.map(|r| r.2),
            kdf_t: row.map(|r| r.3),
            kdf_p: row.map(|r| r.4),
        })
    }

    fn load_wrapped(&self) -> Result<Wrapped, StoreError> {
        let (salt, m, t, p, wrapped): (Vec<u8>, u32, u32, u32, Vec<u8>) = self
            .db
            .read()?
            .query_row(
                "SELECT salt, m_kib, t, p, wrapped FROM encryption WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::Conflict("this project is not encrypted".into()))?;
        let kdf = Kdf { m_kib: m, t, p };
        kdf.check()?;
        Ok(Wrapped { salt, kdf, wrapped })
    }

    /// Unwrap the project key with `passphrase`. Slow on purpose (Argon2id); call it off the async workers.
    fn open_key(&self, passphrase: &str) -> Result<ProjectKey, StoreError> {
        ProjectKey::unwrap(&self.load_wrapped()?, passphrase)?.ok_or(StoreError::WrongPassphrase)
    }

    /// Unlock an encrypted project. A wrong passphrase leaves it locked.
    pub fn unlock(&self, passphrase: &str) -> Result<(), StoreError> {
        if !self.is_encrypted() {
            return Err(StoreError::Conflict("this project is not encrypted".into()));
        }
        let key = self.open_key(passphrase)?;
        let mut state = self.crypt_write();
        self.seal_fields_once(&key)?;
        *state = Crypt::Unlocked(Arc::new(key));
        Ok(())
    }

    /// A project encrypted before its text fields were sealed is brought up to date the first time its key is
    /// available: the fields are sealed and the file is compacted. Does nothing once that has been done.
    fn seal_fields_once(&self, key: &ProjectKey) -> Result<(), StoreError> {
        let done: i64 =
            self.db
                .read()?
                .query_row("SELECT sealed_fields FROM encryption WHERE id = 1", [], |r| {
                    r.get(0)
                })?;
        if done != 0 {
            return Ok(());
        }
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        split_paths(&tx)?;
        reseal_fields(&tx, None, Some(key))?;
        tx.execute("UPDATE encryption SET sealed_fields = 1 WHERE id = 1", [])?;
        tx.commit()?;
        scrub(&conn)
    }

    /// Forget the key. Reads that hold it finish; everything after fails until the next unlock.
    pub fn lock(&self) -> Result<(), StoreError> {
        let mut c = self.crypt_write();
        if matches!(*c, Crypt::Plain) {
            return Err(StoreError::Conflict("this project is not encrypted".into()));
        }
        *c = Crypt::Locked;
        Ok(())
    }

    /// Encrypt a plain project: every stored body, header block, payload and sealed field is re-sealed in one
    /// transaction, the search index is dropped and the file is compacted so the old pages are not left behind.
    pub fn enable_encryption(&self, passphrase: &str, kdf: Kdf, now_ms: i64) -> Result<(), StoreError> {
        let key = ProjectKey::generate();
        let wrapped = key.wrap(passphrase, kdf)?;
        let mut state = self.crypt_write();
        if !matches!(*state, Crypt::Plain) {
            return Err(StoreError::Conflict("this project is already encrypted".into()));
        }
        {
            let mut conn = self.db.write();
            let tx = conn.transaction()?;
            split_paths(&tx)?;
            reseal_all(&tx, None, Some(&key))?;
            // The index holds the text of every body and header block.
            tx.execute("DELETE FROM flow_text", [])?;
            tx.execute(
                "INSERT INTO encryption (id, salt, m_kib, t, p, wrapped, created_ms, changed_ms, sealed_fields)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?6, 1)",
                params![
                    wrapped.salt,
                    wrapped.kdf.m_kib,
                    wrapped.kdf.t,
                    wrapped.kdf.p,
                    wrapped.wrapped,
                    now_ms
                ],
            )?;
            tx.commit()?;
            scrub(&conn)?;
        }
        *state = Crypt::Unlocked(Arc::new(key));
        Ok(())
    }

    /// Change the passphrase: the same project key, wrapped again under a new salt. Needs the old passphrase, and
    /// works on a locked project (it does not unlock it).
    pub fn change_passphrase(&self, old: &str, new: &str, kdf: Kdf, now_ms: i64) -> Result<(), StoreError> {
        let key = self.open_key(old)?;
        let w = key.wrap(new, kdf)?;
        let _state = self.crypt_write();
        self.store_wrapped(&w, now_ms)
    }

    /// Replace the project key itself: every body, header block and payload is re-sealed under a new key, which is
    /// wrapped under `passphrase` (checked first). For a key that may have leaked; an old copy of the file still
    /// opens with the old key.
    pub fn rotate_key(&self, passphrase: &str, kdf: Kdf, now_ms: i64) -> Result<(), StoreError> {
        let old = self.open_key(passphrase)?;
        let new = ProjectKey::generate();
        let w = new.wrap(passphrase, kdf)?;
        let mut state = self.crypt_write();
        self.seal_fields_once(&old)?;
        {
            let mut conn = self.db.write();
            let tx = conn.transaction()?;
            reseal_all(&tx, Some(&old), Some(&new))?;
            tx.execute(
                "UPDATE encryption SET salt = ?1, m_kib = ?2, t = ?3, p = ?4, wrapped = ?5, changed_ms = ?6
                 WHERE id = 1",
                params![w.salt, w.kdf.m_kib, w.kdf.t, w.kdf.p, w.wrapped, now_ms],
            )?;
            tx.commit()?;
            scrub(&conn)?;
        }
        *state = Crypt::Unlocked(Arc::new(new));
        Ok(())
    }

    /// Turn encryption off: everything is re-sealed to plain text under the project's own passphrase (checked
    /// first; it works on a locked project too), the search index is rebuilt, the wrapped key is deleted and the
    /// file is compacted so no sealed page is left. Afterwards the project is an ordinary one.
    pub fn disable_encryption(&self, passphrase: &str) -> Result<(), StoreError> {
        let key = self.open_key(passphrase)?;
        let mut state = self.crypt_write();
        if matches!(*state, Crypt::Plain) {
            return Err(StoreError::Conflict("this project is not encrypted".into()));
        }
        self.seal_fields_once(&key)?;
        {
            let mut conn = self.db.write();
            let tx = conn.transaction()?;
            reseal_all(&tx, Some(&key), None)?;
            join_paths(&tx)?;
            reindex(&tx)?;
            tx.execute("DELETE FROM encryption", [])?;
            tx.commit()?;
            scrub(&conn)?;
        }
        *state = Crypt::Plain;
        Ok(())
    }

    fn store_wrapped(&self, w: &Wrapped, now_ms: i64) -> Result<(), StoreError> {
        self.db.write().execute(
            "UPDATE encryption SET salt = ?1, m_kib = ?2, t = ?3, p = ?4, wrapped = ?5, changed_ms = ?6
             WHERE id = 1",
            params![w.salt, w.kdf.m_kib, w.kdf.t, w.kdf.p, w.wrapped, now_ms],
        )?;
        Ok(())
    }
}

/// Drop the old pages: checkpoint the log, then compact the file. (`secure_delete` already zeroes freed pages.)
fn scrub(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
    Ok(())
}

/// A sealed text or byte column: where it is, and which columns name its row (what its value is bound to).
struct Field {
    table: &'static str,
    col: &'static str,
    rows: &'static [&'static str],
    /// A BLOB column (the rest are text).
    bytes: bool,
    /// Restricts the rows (`WHERE ...`), for a table only some of whose rows are sealed.
    filter: &'static str,
}

const fn field(table: &'static str, col: &'static str, rows: &'static [&'static str]) -> Field {
    Field {
        table,
        col,
        rows,
        bytes: false,
        filter: "",
    }
}

/// Every field an encrypted project seals one value at a time. The identity of a row is its key columns joined
/// with `:` (see the readers and writers, which build the same associated data).
const FIELDS: &[Field] = &[
    field("flows", "path_q", &["id"]),
    field("flows", "note", &["id"]),
    field("flows", "error", &["id"]),
    field("organizer", "note", &["id"]),
    field("issues", "path", &["fingerprint"]),
    field("issues", "detail", &["fingerprint"]),
    field("issues", "evidence", &["fingerprint"]),
    Field {
        bytes: true,
        ..field("intruder_attacks", "request", &["id"])
    },
    field("intruder_attacks", "config", &["id"]),
    field("intruder_results", "payloads", &["attack_id", "idx"]),
    field("intruder_results", "matches", &["attack_id", "idx"]),
    field("intruder_results", "extracts", &["attack_id", "idx"]),
    field("scan_runs", "findings", &["id"]),
    field("oast_callbacks", "remote", &["id"]),
    field("oast_callbacks", "summary", &["id"]),
    field("map_rules", "spec", &["position"]),
    Field {
        filter: "WHERE key IN ('repeater_tabs', 'saved_filters', 'proto_schema')",
        ..field("settings", "value", &["key"])
    },
];

fn show(v: &Value) -> String {
    match v {
        Value::Integer(i) => i.to_string(),
        Value::Text(t) => t.clone(),
        Value::Real(r) => r.to_string(),
        Value::Null => String::new(),
        Value::Blob(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
    }
}

/// Re-seal every field from `from` (`None` for plain text) to `to`.
fn reseal_fields(
    tx: &rusqlite::Transaction<'_>,
    from: Option<&ProjectKey>,
    to: Option<&ProjectKey>,
) -> Result<(), StoreError> {
    for f in FIELDS {
        let ids = f.rows.join(", ");
        let rows: Vec<(Vec<Value>, Value)> = {
            let mut st = tx.prepare(&format!("SELECT {ids}, {} FROM {} {}", f.col, f.table, f.filter))?;
            let n = f.rows.len();
            st.query_map([], |r| {
                Ok((
                    (0..n)
                        .map(|i| r.get::<_, Value>(i))
                        .collect::<Result<Vec<_>, _>>()?,
                    r.get::<_, Value>(n)?,
                ))
            })?
            .collect::<Result<_, _>>()?
        };
        let wher = f
            .rows
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c} = ?{}", i + 2))
            .collect::<Vec<_>>()
            .join(" AND ");
        let mut up = tx.prepare(&format!("UPDATE {} SET {} = ?1 WHERE {wher}", f.table, f.col))?;
        let what = format!("{}.{}", f.table, f.col);
        for (id, cell) in rows {
            let aad = seal::aad(&what, id.iter().map(show).collect::<Vec<_>>().join(":"));
            let new = match (f.bytes, cell) {
                (_, Value::Null) => continue,
                (true, Value::Blob(b)) => {
                    let plain = seal::open_bytes(from, &aad, b)?;
                    Value::Blob(seal::seal_bytes(to, &aad, &plain)?)
                }
                // Deleting a flow clears its issues' evidence to a plain `[]`, which says nothing.
                (false, Value::Text(t)) if f.col == "evidence" && t == "[]" => continue,
                (false, Value::Text(t)) => {
                    seal::seal_text(to, &aad, &seal::open_text(from, &aad, Cell::Text(t))?)?
                }
                (false, Value::Blob(b)) => {
                    seal::seal_text(to, &aad, &seal::open_text(from, &aad, Cell::Sealed(b))?)?
                }
                _ => return Err(StoreError::Untrusted(format!("an unexpected value in {what}"))),
            };
            let mut args: Vec<Value> = vec![new];
            args.extend(id);
            up.execute(rusqlite::params_from_iter(args))?;
        }
    }
    Ok(())
}

/// Move the query string and fragment of every request target out of `flows.path` into `flows.path_q` (as plain
/// text; [`reseal_fields`] seals it), so the path stays searchable and the part that carries tokens does not.
fn split_paths(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let rows: Vec<(i64, String)> = {
        let mut st = tx.prepare(
            "SELECT id, path FROM flows WHERE path_q IS NULL AND (instr(path, '?') > 0 OR instr(path, '#') > 0)",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut up = tx.prepare("UPDATE flows SET path = ?2, path_q = ?3 WHERE id = ?1")?;
    for (id, path) in rows {
        let (base, rest) = super::split_query(&path);
        up.execute(params![id, base, rest])?;
    }
    Ok(())
}

/// The reverse of [`split_paths`], once the query strings are plain text again.
fn join_paths(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE flows SET path = path || path_q, path_q = NULL WHERE path_q IS NOT NULL",
        [],
    )?;
    Ok(())
}

/// Rebuild the search index of a project that has just stopped being encrypted.
fn reindex(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute("DELETE FROM flow_text", [])?;
    let ids: Vec<i64> = {
        let mut st = tx.prepare("SELECT id FROM flows ORDER BY id")?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for id in ids {
        let sql = format!("SELECT id, {} FROM flows WHERE id = ?1", super::MSG_COLS);
        let [req, _, resp, _] = tx.query_row(&sql, [id], |r| super::msg_refs(r, 1))?;
        let req = req.ok_or_else(|| StoreError::Untrusted("a flow has no request".into()))?;
        let request = super::get_message(tx, &req, None)?;
        let response = resp.map(|m| super::get_message(tx, &m, None)).transpose()?;
        let parsed = response
            .as_deref()
            .and_then(|r| super::RawResponse::parse(r).ok());
        tx.execute(
            "INSERT INTO flow_text (rowid, body) VALUES (?1, ?2)",
            params![id, super::index_text(&request, parsed.as_ref())],
        )?;
    }
    Ok(())
}

/// Re-seal everything the project seals, from `from` (`None` for plain) to `to` (`None` for plain). Bodies are
/// renamed (their name is a keyed hash), so the flows that refer to them are updated in the same transaction;
/// foreign keys are checked at the commit.
fn reseal_all(
    tx: &rusqlite::Transaction<'_>,
    from: Option<&ProjectKey>,
    to: Option<&ProjectKey>,
) -> Result<(), StoreError> {
    reseal_bodies(tx, from, to)?;
    reseal_fields(tx, from, to)
}

fn reseal_bodies(
    tx: &rusqlite::Transaction<'_>,
    from: Option<&ProjectKey>,
    to: Option<&ProjectKey>,
) -> Result<(), StoreError> {
    let seal_z = |aad: &[u8], z: Vec<u8>| -> Result<Vec<u8>, StoreError> {
        match to {
            Some(k) => k.seal(aad, &z),
            None => Ok(z),
        }
    };
    tx.pragma_update(None, "defer_foreign_keys", true)?;
    // Bodies.
    let ids: Vec<i64> = {
        let mut st = tx.prepare("SELECT id FROM blobs")?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    let mut renamed: HashMap<Vec<u8>, Vec<u8>> = HashMap::with_capacity(ids.len());
    for id in ids {
        let (hash, size, data): (Vec<u8>, i64, Vec<u8>) =
            tx.query_row("SELECT hash, size, data FROM blobs WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        let z = match from {
            Some(k) => k.open(&crypt::aad_blob(&hash), &data)?,
            None => data,
        };
        let size = u64::try_from(size).map_err(|_| StoreError::Untrusted("negative blob size".into()))?;
        let plain = bounded_decode(&z, MAX_BLOB, Some(size))?;
        let name = match to {
            Some(k) => k.name(&plain),
            None => Sha256::digest(&plain).to_vec(),
        };
        let sealed = seal_z(&crypt::aad_blob(&name), z)?;
        tx.execute(
            "UPDATE blobs SET hash = ?1, data = ?2 WHERE id = ?3",
            params![name, sealed, id],
        )?;
        renamed.insert(hash, name);
    }
    // Flows: the body names and the header blocks.
    const SLOTS: [(&str, &str); 4] = [
        ("req_blob", "req_head"),
        ("orig_req_blob", "orig_req_head"),
        ("resp_blob", "resp_head"),
        ("orig_resp_blob", "orig_resp_head"),
    ];
    let flow_ids: Vec<i64> = {
        let mut st = tx.prepare("SELECT id FROM flows")?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for fid in flow_ids {
        for (slot, (blob_col, head_col)) in SLOTS.iter().enumerate() {
            let (blob, head): (Option<Vec<u8>>, Option<Vec<u8>>) = tx.query_row(
                &format!("SELECT {blob_col}, {head_col} FROM flows WHERE id = ?1"),
                [fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let Some(blob) = blob else { continue };
            let new_blob = renamed
                .get(&blob)
                .ok_or_else(|| StoreError::Untrusted("a flow refers to a body that is not stored".into()))?;
            let new_head = match head {
                Some(h) => {
                    let aad = crypt::aad_head(fid, slot as u8);
                    let z = match from {
                        Some(k) => k.open(&aad, &h)?,
                        None => h,
                    };
                    Some(seal_z(&aad, z)?)
                }
                None => None,
            };
            tx.execute(
                &format!("UPDATE flows SET {blob_col} = ?1, {head_col} = ?2 WHERE id = ?3"),
                params![new_blob, new_head, fid],
            )?;
        }
    }
    // WebSocket payloads.
    let ws_ids: Vec<i64> = {
        let mut st = tx.prepare("SELECT id FROM ws_messages")?;
        st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
    };
    for id in ws_ids {
        let (flow, time_ms, dir, opcode, payload): (i64, i64, i64, u8, Vec<u8>) = tx.query_row(
            "SELECT flow_id, time_ms, direction, opcode, payload FROM ws_messages WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        let aad = ws_aad(flow, time_ms, opcode, dir);
        let z = match from {
            Some(k) => k.open(&aad, &payload)?,
            None => payload,
        };
        // Check it decodes before it is sealed again, so damage is found now and not on a later read.
        bounded_decode(&z, MAX_WS_PAYLOAD, None)?;
        tx.execute(
            "UPDATE ws_messages SET payload = ?1 WHERE id = ?2",
            params![seal_z(&aad, z)?, id],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::path::Path;

    use bosun_model::{Direction, FlowSource, Scheme};

    use super::*;
    use crate::project::{NewFlow, NewWsMessage, Which};

    const SECRET: &str = "SECRET-SESSION-TOKEN-8f3a91";
    const PASS: &str = "correct horse battery";

    fn flow(p: &Project, path: &str, body: &str) -> NewFlow {
        NewFlow {
            id: p.next_flow_id(),
            source: FlowSource::Proxy,
            started_ms: 1,
            duration_ms: Some(5),
            ttfb_ms: None,
            scheme: Scheme::Https,
            host: "app.test".into(),
            port: 443,
            method: "POST".into(),
            path: path.into(),
            http_version: "HTTP/1.1".into(),
            status: Some(200),
            in_scope: true,
            edited: false,
            error: None,
            request: format!(
                "POST {path} HTTP/1.1\r\nHost: app.test\r\nCookie: sid={SECRET}\r\n\r\npassword={SECRET}"
            )
            .into_bytes(),
            original_request: None,
            response: Some(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid={SECRET}\r\n\r\n{body}"
                )
                .into_bytes(),
            ),
            original_response: None,
            response_truncated: false,
        }
    }

    fn ws(flow_id: i64, text: &str) -> NewWsMessage {
        NewWsMessage {
            flow_id,
            time_ms: 7,
            direction: Direction::ServerToClient,
            opcode: 1,
            payload: text.as_bytes().to_vec(),
            truncated: false,
        }
    }

    fn read_all(p: &Project, id: i64, which: Which) -> Vec<u8> {
        p.with_message(id, which, |m| {
            let mut out = Vec::new();
            let Some(m) = m else { return Ok(out) };
            m.reader()?.read_to_end(&mut out).map_err(StoreError::Compress)?;
            Ok(out)
        })
        .unwrap()
    }

    /// Everything the project keeps on disk (the file and its log), for looking for plaintext.
    fn disk_bytes(path: &Path) -> Vec<u8> {
        let mut out = std::fs::read(path).unwrap();
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        out.extend(std::fs::read(wal).unwrap_or_default());
        out
    }

    fn has(hay: &[u8], needle: &str) -> bool {
        hay.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    fn raw(path: &Path) -> rusqlite::Connection {
        rusqlite::Connection::open(path).unwrap()
    }

    /// A project with a recorded flow and WebSocket message, then encrypted and closed.
    fn encrypted(dir: &Path) -> (std::path::PathBuf, i64) {
        let path = dir.join("p.bosun");
        let p = Project::open(&path).unwrap();
        let f = flow(&p, "/login", "<html>welcome</html>");
        let id = f.id;
        p.write_batch(&[f], &[ws(id, SECRET)]).unwrap();
        p.enable_encryption(PASS, Kdf::for_tests(), 100).unwrap();
        drop(p);
        (path, id)
    }

    #[test]
    fn encrypting_an_existing_project_leaves_no_plaintext_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let f = flow(&p, "/login", "<html>welcome</html>");
        let id = f.id;
        p.write_batch(&[f], &[ws(id, SECRET)]).unwrap();
        // Before: the search text holds the secret in the clear.
        assert!(has(&disk_bytes(&path), SECRET));
        p.enable_encryption(PASS, Kdf::for_tests(), 100).unwrap();
        // A new flow after encryption is sealed on the way in.
        let g = flow(&p, "/later", "<html>later</html>");
        let gid = g.id;
        p.write_batch(&[g], &[]).unwrap();
        for (i, token) in [(id, "welcome"), (gid, "later")] {
            let d = p.get_flow(i).unwrap().unwrap();
            assert!(has(&d.response.unwrap(), token));
            assert!(has(&read_all(&p, i, Which::Request), SECRET));
        }
        assert_eq!(p.ws_messages(id, None, 10).unwrap()[0].payload, SECRET.as_bytes());
        drop(p);
        let bytes = disk_bytes(&path);
        assert!(!has(&bytes, SECRET), "the secret is still in the file");
        assert!(!has(&bytes, "welcome"));
        assert!(!has(&bytes, "Set-Cookie"));
        // The index is gone, so a body search finds nothing rather than leaking the text.
        let n: i64 = raw(&path)
            .query_row("SELECT count(*) FROM flow_text", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_reopened_project_is_locked_until_the_right_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let (path, id) = encrypted(dir.path());
        let p = Project::open(&path).unwrap();
        let info = p.encryption_info().unwrap();
        assert!(info.encrypted && info.locked);
        // Metadata still lists; the content does not open, and nothing can be recorded.
        assert_eq!(p.flow_count().unwrap(), 1);
        assert!(matches!(p.get_flow(id), Err(StoreError::ProjectLocked)));
        assert!(matches!(
            p.ws_messages(id, None, 5),
            Err(StoreError::ProjectLocked)
        ));
        assert!(matches!(
            p.with_message(id, Which::Request, |_| Ok(())),
            Err(StoreError::ProjectLocked)
        ));
        let f = flow(&p, "/x", "x");
        assert!(matches!(p.write_batch(&[f], &[]), Err(StoreError::ProjectLocked)));
        // Wrong passphrases, including a near miss, leave it locked.
        for bad in ["", "wrong passphrase!", "correct horse batterY"] {
            assert!(matches!(p.unlock(bad), Err(StoreError::WrongPassphrase)), "{bad}");
        }
        assert!(p.is_locked());
        p.unlock(PASS).unwrap();
        assert!(!p.encryption_info().unwrap().locked);
        assert!(has(&p.get_flow(id).unwrap().unwrap().request, SECRET));
        p.lock().unwrap();
        assert!(matches!(p.get_flow(id), Err(StoreError::ProjectLocked)));
    }

    #[test]
    fn a_changed_byte_in_a_body_a_header_or_a_payload_is_refused() {
        for (table, col) in [
            ("blobs", "data"),
            ("flows", "req_head"),
            ("ws_messages", "payload"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (path, id) = encrypted(dir.path());
            {
                let c = raw(&path);
                let mut v: Vec<u8> = c
                    .query_row(&format!("SELECT {col} FROM {table} LIMIT 1"), [], |r| r.get(0))
                    .unwrap();
                let at = v.len() - 3;
                v[at] ^= 1;
                c.execute(
                    &format!("UPDATE {table} SET {col} = ?1 WHERE rowid = (SELECT min(rowid) FROM {table})"),
                    [v],
                )
                .unwrap();
            }
            let p = Project::open(&path).unwrap();
            p.unlock(PASS).unwrap();
            let r = p
                .get_flow(id)
                .map(|_| ())
                .and_then(|()| p.ws_messages(id, None, 5).map(|_| ()));
            assert!(matches!(r, Err(StoreError::Untrusted(_))), "{table}.{col}: {r:?}");
        }
    }

    #[test]
    fn sealed_records_cannot_be_swapped_between_places() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let (a, b) = (flow(&p, "/a", "alpha body"), flow(&p, "/b", "bravo body"));
        let (ia, ib) = (a.id, b.id);
        p.write_batch(&[a, b], &[]).unwrap();
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        assert!(p.get_flow(ia).unwrap().is_some());
        drop(p);
        // Put flow B's response header block on flow A: it is sealed for B, so it must not open there.
        let c = raw(&path);
        let b_head: Vec<u8> = c
            .query_row("SELECT resp_head FROM flows WHERE id = ?1", [ib], |r| r.get(0))
            .unwrap();
        c.execute(
            "UPDATE flows SET resp_head = ?1 WHERE id = ?2",
            rusqlite::params![b_head, ia],
        )
        .unwrap();
        drop(c);
        let p = Project::open(&path).unwrap();
        p.unlock(PASS).unwrap();
        assert!(matches!(p.get_flow(ia), Err(StoreError::Untrusted(_))));
        assert!(p.get_flow(ib).unwrap().is_some());
    }

    #[test]
    fn a_tampered_wrapped_key_or_cost_does_not_unlock() {
        for sql in [
            "UPDATE encryption SET wrapped = zeroblob(length(wrapped))",
            "UPDATE encryption SET salt = zeroblob(16)",
            // The cost is part of what the wrapped key is bound to.
            "UPDATE encryption SET t = 2",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (path, _) = encrypted(dir.path());
            raw(&path).execute(sql, []).unwrap();
            let p = Project::open(&path).unwrap();
            assert!(
                matches!(p.unlock(PASS), Err(StoreError::WrongPassphrase)),
                "{sql}"
            );
        }
    }

    #[test]
    fn a_hostile_cost_in_the_file_is_refused_before_it_is_run() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = encrypted(dir.path());
        raw(&path)
            .execute("UPDATE encryption SET m_kib = 4000000000", [])
            .unwrap();
        let p = Project::open(&path).unwrap();
        assert!(matches!(p.unlock(PASS), Err(StoreError::Untrusted(_))));
    }

    #[test]
    fn changing_the_passphrase_keeps_the_data_and_works_while_locked() {
        let dir = tempfile::tempdir().unwrap();
        let (path, id) = encrypted(dir.path());
        let p = Project::open(&path).unwrap();
        let first_body = |path: &Path| -> Vec<u8> {
            raw(path)
                .query_row("SELECT data FROM blobs ORDER BY id LIMIT 1", [], |r| r.get(0))
                .unwrap()
        };
        let before = first_body(&path);
        assert!(matches!(
            p.change_passphrase("not it", "a brand new phrase", Kdf::for_tests(), 5),
            Err(StoreError::WrongPassphrase)
        ));
        p.change_passphrase(PASS, "a brand new phrase", Kdf::for_tests(), 5)
            .unwrap();
        assert!(p.is_locked(), "changing the passphrase does not unlock");
        assert!(matches!(p.unlock(PASS), Err(StoreError::WrongPassphrase)));
        p.unlock("a brand new phrase").unwrap();
        assert!(has(&p.get_flow(id).unwrap().unwrap().request, SECRET));
        // The same project key: no body was touched.
        assert_eq!(before, first_body(&path));
        assert_eq!(p.encryption_info().unwrap().changed_ms, Some(5));
    }

    #[test]
    fn rotating_the_key_reseals_everything_and_keeps_it_readable() {
        let dir = tempfile::tempdir().unwrap();
        let (path, id) = encrypted(dir.path());
        let snapshot = |sql: &str| -> Vec<Vec<u8>> {
            raw(&path)
                .prepare(sql)
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let (names, heads, payloads) = (
            snapshot("SELECT hash FROM blobs ORDER BY id"),
            snapshot("SELECT req_head FROM flows"),
            snapshot("SELECT payload FROM ws_messages"),
        );
        let p = Project::open(&path).unwrap();
        assert!(matches!(
            p.rotate_key("nope", Kdf::for_tests(), 9),
            Err(StoreError::WrongPassphrase)
        ));
        // Rotating needs the key in memory to re-seal: it is a locked project's passphrase that unwraps it.
        p.rotate_key(PASS, Kdf::for_tests(), 9).unwrap();
        assert!(has(&p.get_flow(id).unwrap().unwrap().request, SECRET));
        assert_eq!(p.ws_messages(id, None, 5).unwrap()[0].payload, SECRET.as_bytes());
        assert_ne!(names, snapshot("SELECT hash FROM blobs ORDER BY id"));
        assert_ne!(heads, snapshot("SELECT req_head FROM flows"));
        assert_ne!(payloads, snapshot("SELECT payload FROM ws_messages"));
        drop(p);
        // After a restart, the same passphrase opens the re-keyed project.
        let p = Project::open(&path).unwrap();
        p.unlock(PASS).unwrap();
        assert!(has(&p.get_flow(id).unwrap().unwrap().request, SECRET));
        assert!(!has(&disk_bytes(&path), SECRET));
    }

    #[test]
    fn a_copy_of_the_project_holds_ciphertext_only_and_opens_with_the_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let (path, id) = encrypted(dir.path());
        let p = Project::open(&path).unwrap();
        p.unlock(PASS).unwrap();
        // Record more while unlocked, then take the copy the export and backup endpoints take.
        let g = flow(&p, "/more", "more");
        p.write_batch(&[g], &[]).unwrap();
        let copy = dir.path().join("copy.bosun");
        p.backup_to(&copy).unwrap();
        let bytes = std::fs::read(&copy).unwrap();
        assert!(!has(&bytes, SECRET) && !has(&bytes, "Set-Cookie"));
        let q = Project::open(&copy).unwrap();
        assert!(q.is_locked());
        q.unlock(PASS).unwrap();
        assert!(has(&q.get_flow(id).unwrap().unwrap().request, SECRET));
    }

    #[test]
    fn identical_bodies_are_still_stored_once_and_named_by_a_keyed_hash() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        let (a, b) = (flow(&p, "/a", "same script"), flow(&p, "/b", "same script"));
        p.write_batch(&[a, b], &[]).unwrap();
        let c = raw(&path);
        let n: i64 = c
            .query_row("SELECT count(*) FROM blobs WHERE size = 11", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        let plain_name = Sha256::digest(b"same script").to_vec();
        let found: i64 = c
            .query_row("SELECT count(*) FROM blobs WHERE hash = ?1", [plain_name], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(found, 0, "a known file's hash must not find it in the project");
    }

    #[test]
    fn deleting_flows_works_on_a_locked_project() {
        let dir = tempfile::tempdir().unwrap();
        let (path, id) = encrypted(dir.path());
        let p = Project::open(&path).unwrap();
        assert_eq!(p.delete_flows(&[id]).unwrap(), 1);
        let n: i64 = raw(&path)
            .query_row("SELECT count(*) FROM blobs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn encrypting_twice_or_unlocking_a_plain_project_is_refused() {
        let p = Project::open_in_memory().unwrap();
        assert!(matches!(p.unlock(PASS), Err(StoreError::Conflict(_))));
        assert!(matches!(p.lock(), Err(StoreError::Conflict(_))));
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        assert!(matches!(
            p.enable_encryption(PASS, Kdf::for_tests(), 1),
            Err(StoreError::Conflict(_))
        ));
    }

    // ---- Sealed fields and turning encryption off -----------------------------------------------------------

    use crate::project::intruder::{NewAttack, StoredRow};
    use crate::project::issues::{Confidence, IssueFilter, NewIssue, Severity};
    use crate::project::oast::{CallbackFilter, NewCallback};
    use crate::project::{FlowFilter, OrganizerStatus};

    const QS: &str = "?api_key=QUERY-SECRET-77d2&user=alice";
    const NOTE: &str = "NOTE-SECRET-91ab";
    const ERR: &str = "ERROR-SECRET-3c4d connection reset";

    /// A plain project with something in every table that an encrypted project seals. Returns the flow's id.
    fn rich(p: &Project) -> i64 {
        let mut f = flow(p, &format!("/account{QS}"), "<html>welcome</html>");
        f.error = Some(ERR.into());
        let id = f.id;
        p.write_batch(&[f], &[ws(id, SECRET)]).unwrap();
        p.set_annotations(id, None, Some(NOTE)).unwrap();
        p.organizer_add(&[id], 1).unwrap();
        let item = p.organizer_list().unwrap()[0].id;
        p.organizer_update(
            item,
            Some(OrganizerStatus::InProgress),
            Some("ORGANIZER-SECRET-55e1"),
            2,
        )
        .unwrap();
        p.scan_commit(
            &[id],
            &[NewIssue {
                rule: "cookie".into(),
                title: "A cookie".into(),
                severity: Severity::Low,
                confidence: Confidence::Firm,
                flow_id: id,
                scheme: "https".into(),
                host: "app.test".into(),
                port: 443,
                path: format!("/account{QS}"),
                detail: "ISSUE-DETAIL-SECRET-0a9f".into(),
                evidence: vec![crate::project::issues::Evidence {
                    part: crate::project::issues::EvidencePart::Response,
                    start: 3,
                    end: 9,
                }],
                remediation: "fix it".into(),
                cwe: vec![614],
                owasp: vec![],
                fingerprint: "fp-1".into(),
                time_ms: 5,
            }],
        )
        .unwrap();
        let attack = p
            .intruder_create(&NewAttack {
                name: "login".into(),
                created_ms: 1,
                scheme: "https".into(),
                host: "app.test".into(),
                port: 443,
                kind: "sniper".into(),
                request: b"POST /login HTTP/1.1\r\nCookie: ATTACK-REQ-SECRET-12ff\r\n\r\n".to_vec(),
                config: r#"{"note":"ATTACK-CFG-SECRET-8e8e"}"#.into(),
                total: 1,
            })
            .unwrap();
        p.intruder_add_rows(
            attack,
            &[StoredRow {
                index: 0,
                position: Some(0),
                payloads: vec!["PAYLOAD-SECRET-6b6b".into()],
                status: Some(200),
                length: 10,
                time_ms: 4,
                flow_id: Some(id),
                error: None,
                matches: vec![true],
                extracts: vec![Some("EXTRACT-SECRET-4d4d".into())],
                attempts: 1,
            }],
        )
        .unwrap();
        p.scan_run_add(1, None, 7, "done", r#"["FINDINGS-SECRET-2e2e"]"#)
            .unwrap();
        p.oast_callback_add(&NewCallback {
            tag: "tag1".into(),
            protocol: "http".into(),
            name: "x.oast.test".into(),
            remote: "203.0.113.77:4444".into(),
            summary: "GET /CALLBACK-SECRET-7a7a".into(),
            at_ms: 9,
        })
        .unwrap();
        p.set_map_rule_specs(&[r#"{"url":"https://MAPRULE-SECRET-1c1c.test/"}"#.into()])
            .unwrap();
        p.set_setting("repeater_tabs", &"REPEATER-SECRET-9d9d cookie")
            .unwrap();
        // Configuration the project needs before it can be unlocked stays readable.
        p.set_setting("scope", &"in-scope.example").unwrap();
        id
    }

    const SECRETS: [&str; 14] = [
        "QUERY-SECRET-77d2",
        NOTE,
        "ERROR-SECRET-3c4d",
        "ORGANIZER-SECRET-55e1",
        "ISSUE-DETAIL-SECRET-0a9f",
        "ATTACK-REQ-SECRET-12ff",
        "ATTACK-CFG-SECRET-8e8e",
        "PAYLOAD-SECRET-6b6b",
        "EXTRACT-SECRET-4d4d",
        "FINDINGS-SECRET-2e2e",
        "CALLBACK-SECRET-7a7a",
        "203.0.113.77",
        "MAPRULE-SECRET-1c1c",
        "REPEATER-SECRET-9d9d",
    ];

    /// What the helper stored, read back through the API (the same in a plain and in an unlocked project).
    fn check_rich(p: &Project, id: i64) {
        let d = p.get_flow(id).unwrap().unwrap().summary;
        assert_eq!(d.path, format!("/account{QS}"));
        assert_eq!(d.note.as_deref(), Some(NOTE));
        assert_eq!(d.error.as_deref(), Some(ERR));
        let listed = p.list_flows(&FlowFilter::default()).unwrap();
        assert_eq!(
            listed.iter().find(|f| f.id == id).unwrap().path,
            format!("/account{QS}")
        );
        assert_eq!(p.summaries(&[id]).unwrap()[0].note.as_deref(), Some(NOTE));
        assert_eq!(
            p.host_requests("app.test", None, 5)
                .unwrap()
                .iter()
                .find(|h| h.id == id)
                .unwrap()
                .path,
            format!("/account{QS}")
        );
        assert_eq!(p.organizer_list().unwrap()[0].note, "ORGANIZER-SECRET-55e1");
        let issue = &p.issues(&IssueFilter::default()).unwrap()[0];
        assert_eq!(issue.detail, "ISSUE-DETAIL-SECRET-0a9f");
        assert_eq!(issue.path, format!("/account{QS}"));
        assert_eq!(issue.evidence.len(), 1);
        assert_eq!(p.issue(issue.id).unwrap().unwrap().detail, issue.detail);
        let a = &p.intruder_attacks().unwrap()[0];
        assert!(has(&a.request, "ATTACK-REQ-SECRET-12ff") && a.config.contains("ATTACK-CFG-SECRET-8e8e"));
        assert_eq!(p.intruder_attack(a.id).unwrap().unwrap().config, a.config);
        let rows = p.intruder_rows(a.id, 0, 10).unwrap();
        assert_eq!(rows[0].payloads, ["PAYLOAD-SECRET-6b6b"]);
        assert_eq!(rows[0].matches, [true]);
        assert_eq!(rows[0].extracts, [Some("EXTRACT-SECRET-4d4d".to_string())]);
        assert!(
            p.scan_run_list(None, 5).unwrap()[0]
                .findings
                .contains("FINDINGS-SECRET-2e2e")
        );
        assert!(
            p.scan_run_get(1)
                .unwrap()
                .unwrap()
                .findings
                .contains("FINDINGS-SECRET-2e2e")
        );
        let cb = &p.oast_callbacks(&CallbackFilter::default()).unwrap()[0];
        assert_eq!(
            (cb.remote.as_str(), cb.summary.as_str()),
            ("203.0.113.77:4444", "GET /CALLBACK-SECRET-7a7a")
        );
        assert_eq!(
            p.oast_callbacks_without_issue("tag1").unwrap()[0].summary,
            cb.summary
        );
        assert!(p.map_rule_specs().unwrap()[0].contains("MAPRULE-SECRET-1c1c"));
        assert_eq!(
            p.setting::<String>("repeater_tabs").unwrap().as_deref(),
            Some("REPEATER-SECRET-9d9d cookie")
        );
    }

    #[test]
    fn encrypting_seals_the_text_fields_and_they_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let id = rich(&p);
        check_rich(&p, id);
        // Before: the secrets are in the file.
        let before = disk_bytes(&path);
        assert!(
            SECRETS.iter().all(|s| has(&before, s)),
            "the helper must put every secret in the file"
        );
        p.enable_encryption(PASS, Kdf::for_tests(), 100).unwrap();
        check_rich(&p, id);
        // The path column holds the path only; the query string is a sealed blob.
        let c = raw(&path);
        let (stored, q): (String, rusqlite::types::Value) = c
            .query_row("SELECT path, path_q FROM flows WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(stored, "/account");
        assert!(matches!(q, rusqlite::types::Value::Blob(_)));
        // The path filter still finds the flow by its path.
        let found = p
            .list_flows(&FlowFilter {
                query: Some(crate::query::parse("path:/account").expr.unwrap()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(found.len(), 1);
        drop(c);
        // A flow recorded afterwards is sealed on the way in.
        let mut g = flow(&p, "/later?token=LATER-QUERY-SECRET", "later");
        g.error = Some("LATER-ERROR-SECRET".into());
        let gid = g.id;
        p.write_batch(&[g], &[]).unwrap();
        assert_eq!(
            p.get_flow(gid).unwrap().unwrap().summary.path,
            "/later?token=LATER-QUERY-SECRET"
        );
        p.set_annotations(gid, None, Some("LATER-NOTE-SECRET")).unwrap();
        drop(p);
        let bytes = disk_bytes(&path);
        for s in SECRETS
            .iter()
            .chain(&["LATER-QUERY-SECRET", "LATER-ERROR-SECRET", "LATER-NOTE-SECRET"])
        {
            assert!(!has(&bytes, s), "{s} is still in the file");
        }
        // What an encrypted project still holds in the clear is only what filters and the site map need.
        assert!(has(&bytes, "app.test") && has(&bytes, "in-scope.example"));
    }

    #[test]
    fn a_locked_project_serves_no_sealed_field_but_keeps_its_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let id = rich(&p);
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        drop(p);
        let p = Project::open(&path).unwrap();
        assert!(matches!(
            p.list_flows(&FlowFilter::default()),
            Err(StoreError::ProjectLocked)
        ));
        assert!(matches!(p.summaries(&[id]), Err(StoreError::ProjectLocked)));
        assert!(matches!(
            p.issues(&IssueFilter::default()),
            Err(StoreError::ProjectLocked)
        ));
        assert!(matches!(p.intruder_attacks(), Err(StoreError::ProjectLocked)));
        assert!(matches!(
            p.oast_callbacks(&CallbackFilter::default()),
            Err(StoreError::ProjectLocked)
        ));
        assert!(matches!(p.map_rule_specs(), Err(StoreError::ProjectLocked)));
        assert!(matches!(
            p.set_annotations(id, None, Some("x")),
            Err(StoreError::ProjectLocked)
        ));
        assert!(matches!(
            p.setting::<String>("repeater_tabs"),
            Err(StoreError::ProjectLocked)
        ));
        // The scope is read when the project is opened, before anyone can unlock it.
        assert_eq!(
            p.setting::<String>("scope").unwrap().as_deref(),
            Some("in-scope.example")
        );
        p.unlock(PASS).unwrap();
        check_rich(&p, id);
    }

    #[test]
    fn a_sealed_field_cannot_be_moved_or_replaced_by_plain_text() {
        for (table, col, other) in [
            ("flows", "note", None),
            ("flows", "error", None),
            ("organizer", "note", None),
            ("issues", "detail", None),
            ("intruder_attacks", "config", None),
            ("scan_runs", "findings", None),
            ("oast_callbacks", "summary", None),
            ("settings", "value", Some("repeater_tabs")),
        ] {
            // Plain text in place of a sealed value.
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("p.bosun");
            let p = Project::open(&path).unwrap();
            let id = rich(&p);
            p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
            drop(p);
            let sql = format!(
                "UPDATE {table} SET {col} = 'planted text'{}",
                other.map_or(String::new(), |k| format!(" WHERE key = '{k}'"))
            );
            raw(&path).execute(&sql, []).unwrap();
            let p = Project::open(&path).unwrap();
            p.unlock(PASS).unwrap();
            let r = (|| -> Result<(), StoreError> {
                p.get_flow(id)?;
                p.organizer_list()?;
                p.issues(&IssueFilter::default())?;
                p.intruder_attacks()?;
                p.scan_run_list(None, 5)?;
                p.oast_callbacks(&CallbackFilter::default())?;
                p.setting::<String>("repeater_tabs")?;
                Ok(())
            })();
            assert!(matches!(r, Err(StoreError::Untrusted(_))), "{table}.{col}: {r:?}");
        }
        // A sealed value copied from one row to another does not open there.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let (a, b) = (flow(&p, "/a", "a"), flow(&p, "/b", "b"));
        let (ia, ib) = (a.id, b.id);
        p.write_batch(&[a, b], &[]).unwrap();
        p.set_annotations(ia, None, Some("note a")).unwrap();
        p.set_annotations(ib, None, Some("note b")).unwrap();
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        drop(p);
        let c = raw(&path);
        let nb: Vec<u8> = c
            .query_row("SELECT note FROM flows WHERE id = ?1", [ib], |r| r.get(0))
            .unwrap();
        c.execute(
            "UPDATE flows SET note = ?1 WHERE id = ?2",
            rusqlite::params![nb, ia],
        )
        .unwrap();
        drop(c);
        let p = Project::open(&path).unwrap();
        p.unlock(PASS).unwrap();
        assert!(matches!(p.get_flow(ia), Err(StoreError::Untrusted(_))));
        assert_eq!(
            p.get_flow(ib).unwrap().unwrap().summary.note.as_deref(),
            Some("note b")
        );
    }

    #[test]
    fn a_sealed_blob_in_a_plain_project_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let id = rich(&p);
        drop(p);
        raw(&path)
            .execute("UPDATE flows SET note = x'42504531000000000000000000000000000000000000000000000000000000000000000000000000'", [])
            .unwrap();
        let p = Project::open(&path).unwrap();
        assert!(matches!(p.get_flow(id), Err(StoreError::Untrusted(_))));
    }

    #[test]
    fn rotating_the_key_reseals_the_fields_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let id = rich(&p);
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        let note = |path: &Path| -> Vec<u8> {
            raw(path)
                .query_row("SELECT note FROM flows", [], |r| r.get(0))
                .unwrap()
        };
        let before = note(&path);
        p.rotate_key(PASS, Kdf::for_tests(), 2).unwrap();
        assert_ne!(before, note(&path));
        check_rich(&p, id);
        drop(p);
        let p = Project::open(&path).unwrap();
        p.unlock(PASS).unwrap();
        check_rich(&p, id);
    }

    #[test]
    fn turning_encryption_off_restores_a_plain_searchable_project() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let id = rich(&p);
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        drop(p);
        // It works on a locked project, with the passphrase and not without it.
        let p = Project::open(&path).unwrap();
        assert!(p.is_locked());
        for bad in ["", "wrong passphrase!"] {
            assert!(
                matches!(p.disable_encryption(bad), Err(StoreError::WrongPassphrase)),
                "{bad}"
            );
        }
        assert!(p.is_locked() && p.is_encrypted());
        p.disable_encryption(PASS).unwrap();
        assert!(!p.is_encrypted() && !p.is_locked());
        assert!(!p.encryption_info().unwrap().encrypted);
        check_rich(&p, id);
        assert!(matches!(p.disable_encryption(PASS), Err(StoreError::Conflict(_))));
        // The body search works again, and new flows are indexed.
        let search = |p: &Project, t: &str| {
            p.list_flows(&FlowFilter {
                text: Some(t.into()),
                ..Default::default()
            })
            .unwrap()
            .len()
        };
        assert_eq!(search(&p, "welcome"), 1);
        let g = flow(&p, "/new", "brand new text");
        p.write_batch(&[g], &[]).unwrap();
        assert_eq!(search(&p, "brand new"), 1);
        drop(p);
        // Nothing sealed is left, and the project opens as an ordinary one.
        let bytes = disk_bytes(&path);
        assert!(!has(&bytes, "BPE1"), "a sealed record is left in the file");
        let c = raw(&path);
        let n: i64 = c
            .query_row("SELECT count(*) FROM encryption", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        let q: Option<String> = c
            .query_row("SELECT path_q FROM flows WHERE id = ?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(q, None);
        let again = Project::open(&path).unwrap();
        assert!(!again.is_encrypted());
        check_rich(&again, id);
        // And it can be encrypted again.
        again
            .enable_encryption("another passphrase", Kdf::for_tests(), 3)
            .unwrap();
        check_rich(&again, id);
    }

    #[test]
    fn a_project_encrypted_before_its_fields_were_sealed_is_upgraded_on_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let p = Project::open(&path).unwrap();
        let id = rich(&p);
        p.enable_encryption(PASS, Kdf::for_tests(), 1).unwrap();
        // Put it back as an earlier release left it: bodies sealed, the text fields plain.
        {
            let key = p.open_key(PASS).unwrap();
            let mut conn = p.db.write();
            let tx = conn.transaction().unwrap();
            reseal_fields(&tx, Some(&key), None).unwrap();
            join_paths(&tx).unwrap();
            tx.execute("UPDATE encryption SET sealed_fields = 0", []).unwrap();
            tx.commit().unwrap();
        }
        drop(p);
        assert!(has(&disk_bytes(&path), "ISSUE-DETAIL-SECRET-0a9f"));
        let p = Project::open(&path).unwrap();
        p.unlock(PASS).unwrap();
        check_rich(&p, id);
        drop(p);
        let bytes = disk_bytes(&path);
        assert!(SECRETS.iter().all(|s| !has(&bytes, s)));
    }
}
