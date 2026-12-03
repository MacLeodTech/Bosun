//! A project file: recorded flows, bodies, WebSocket messages and project settings in one SQLite database.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};

use bosun_model::{
    Direction, FlowDetail, FlowId, FlowSource, FlowSummary, RawRequest, RawResponse, Scheme, WsMessage,
};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypt::{self, ProjectKey};
use crate::pool::Db;
use crate::{StoreError, codec, migrate};

/// The most a stored body may claim to be once decompressed. The proxy never records more than its buffer caps
/// (64 MiB), so a larger claim means a corrupt or hostile file.
const MAX_BLOB: u64 = 128 * 1024 * 1024;
/// The most a stored WebSocket payload may decompress to (the proxy records up to 1 MiB per message).
const MAX_WS_PAYLOAD: u64 = 4 * 1024 * 1024;
/// How much decoded text per flow goes into the search index.
const INDEX_TEXT_LIMIT: usize = 64 * 1024;
/// The longest a history query may run.
const QUERY_TIME: std::time::Duration = std::time::Duration::from_secs(5);

/// A finished flow, ready to be written.
#[derive(Debug, Clone)]
pub struct NewFlow {
    pub id: FlowId,
    pub source: FlowSource,
    pub started_ms: i64,
    pub duration_ms: Option<i64>,
    /// Milliseconds from the request being received to the response head arriving.
    pub ttfb_ms: Option<i64>,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub http_version: String,
    pub status: Option<u16>,
    pub in_scope: bool,
    pub edited: bool,
    pub error: Option<String>,
    pub request: Vec<u8>,
    pub original_request: Option<Vec<u8>>,
    pub response: Option<Vec<u8>>,
    pub original_response: Option<Vec<u8>>,
    pub response_truncated: bool,
}

#[derive(Debug, Clone)]
pub struct NewWsMessage {
    pub flow_id: FlowId,
    pub time_ms: i64,
    pub direction: Direction,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub truncated: bool,
}

/// What the history list is ordered by. Ties break on the id, in the same direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlowSort {
    #[default]
    Id,
    Time,
    Method,
    Host,
    Path,
    Status,
    Size,
    Duration,
    Ttfb,
    ReqSize,
    Mime,
}

impl FlowSort {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "id" => Self::Id,
            "time" => Self::Time,
            "method" => Self::Method,
            "host" => Self::Host,
            "path" => Self::Path,
            "status" => Self::Status,
            "size" => Self::Size,
            "duration" => Self::Duration,
            "ttfb" => Self::Ttfb,
            "req_size" => Self::ReqSize,
            "mime" => Self::Mime,
            _ => return None,
        })
    }

    /// The column, from a fixed list: never text from a caller.
    fn column(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Time => "started_ms",
            Self::Method => "method",
            Self::Host => "host",
            Self::Path => "path",
            Self::Status => "status",
            Self::Size => "response_len",
            Self::Duration => "duration_ms",
            Self::Ttfb => "ttfb_ms",
            Self::ReqSize => "request_len",
            Self::Mime => "mime",
        }
    }
}

/// Where a saved request stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrganizerStatus {
    #[default]
    Todo,
    InProgress,
    Done,
    Ignored,
}

impl OrganizerStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Todo => "todo",
            Self::InProgress => "in_progress",
            Self::Done => "done",
            Self::Ignored => "ignored",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "in_progress" => Self::InProgress,
            "done" => Self::Done,
            "ignored" => Self::Ignored,
            _ => Self::Todo,
        }
    }
}

/// A request kept in the Organizer, with the summary of the flow it points at.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OrganizerItem {
    pub id: i64,
    pub flow_id: FlowId,
    pub status: OrganizerStatus,
    pub note: String,
    pub added_ms: i64,
    pub updated_ms: i64,
    pub flow: FlowSummary,
}

pub mod checks;
pub mod clientcerts;
pub mod encrypt;
pub mod intruder;
pub mod issues;
pub mod maprules;
pub mod oast;
pub mod scanq;
pub mod schedule;
mod seal;
pub mod vault;

/// The most items the Organizer lists, and the longest note.
pub const MAX_ORGANIZER_ITEMS: usize = 5_000;
pub const MAX_ORGANIZER_NOTE: usize = 10_000;

/// History filter. Every field is optional; results are newest first unless `sort` says otherwise.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowFilter {
    /// Full-text (substring) search over the request line, headers and decoded text bodies.
    pub text: Option<String>,
    pub host: Option<String>,
    pub methods: Option<Vec<String>>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    #[serde(default)]
    pub in_scope_only: bool,
    pub source: Option<FlowSource>,
    /// File extensions to hide, e.g. `["png", "css", "woff2"]`.
    pub hide_extensions: Option<Vec<String>>,
    /// Only flows with an id below this (for paging backwards).
    pub before_id: Option<FlowId>,
    /// Only flows with an id above this (for polling for new ones).
    pub after_id: Option<FlowId>,
    pub limit: Option<u32>,
    /// The order of the results. The default is the id, newest first.
    #[serde(default)]
    pub sort: FlowSort,
    /// Oldest or smallest first.
    #[serde(default)]
    pub ascending: bool,
    /// Rows to skip, for paging through a sorted list (the id order pages with `before_id`).
    #[serde(default)]
    pub offset: Option<u32>,
    /// A parsed history query (see [`crate::query`]), combined with the fields above by `and`.
    #[serde(default)]
    pub query: Option<crate::query::Expr>,
}

/// A host and the paths seen on it, for the site map.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SiteMapEntry {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub methods: Vec<String>,
    pub last_status: Option<u16>,
    pub count: i64,
    pub in_scope: bool,
}

/// One request of a host, for the target analysis.
#[derive(Debug, Clone)]
pub struct HostRequest {
    pub id: FlowId,
    pub method: String,
    /// Path and query as sent.
    pub path: String,
    pub status: Option<u16>,
}

#[derive(Debug)]
pub struct Project {
    db: Db,
    next_id: AtomicI64,
    /// Held for as long as the project is open; the OS releases it if we die.
    _lock: Option<std::fs::File>,
    /// Whether the project is encrypted, and whether its key is in memory (WP-29, `project/encrypt.rs`).
    crypt: std::sync::RwLock<Crypt>,
}

/// The encryption state of an open project.
#[derive(Debug, Clone)]
pub(crate) enum Crypt {
    /// Nothing is encrypted.
    Plain,
    /// Encrypted, and the key is not in memory: bodies, headers and payloads cannot be read or written.
    Locked,
    Unlocked(std::sync::Arc<crate::crypt::ProjectKey>),
}

/// The project file's history. Never edit an entry that has shipped; add a new one at the end.
const MIGRATIONS: &[migrate::Migration] = &[
    migrate::Migration {
        version: 1,
        rebuild: false,
        what: "flows, blobs, WebSocket messages, settings",
        sql: r#"
    CREATE TABLE blobs (
        hash BLOB PRIMARY KEY,
        size INTEGER NOT NULL,
        data BLOB NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE flows (
        id INTEGER PRIMARY KEY,
        source TEXT NOT NULL,
        started_ms INTEGER NOT NULL,
        duration_ms INTEGER,
        scheme TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        base_path TEXT NOT NULL,
        http_version TEXT NOT NULL,
        status INTEGER,
        request_len INTEGER NOT NULL,
        response_len INTEGER,
        mime TEXT,
        in_scope INTEGER NOT NULL,
        edited INTEGER NOT NULL,
        error TEXT,
        tags TEXT NOT NULL DEFAULT '[]',
        note TEXT,
        req_blob BLOB NOT NULL REFERENCES blobs(hash),
        orig_req_blob BLOB REFERENCES blobs(hash),
        resp_blob BLOB REFERENCES blobs(hash),
        orig_resp_blob BLOB REFERENCES blobs(hash),
        resp_truncated INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX flows_host ON flows(host);
    CREATE INDEX flows_site ON flows(scheme, host, port, base_path);
    CREATE VIRTUAL TABLE flow_text USING fts5(body, content='', contentless_delete=1, tokenize='trigram');
    CREATE TABLE ws_messages (
        id INTEGER PRIMARY KEY,
        flow_id INTEGER NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
        time_ms INTEGER NOT NULL,
        direction INTEGER NOT NULL,
        opcode INTEGER NOT NULL,
        payload BLOB NOT NULL,
        truncated INTEGER NOT NULL
    );
    CREATE INDEX ws_by_flow ON ws_messages(flow_id);
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
"#,
    },
    migrate::Migration {
        version: 2,
        rebuild: true,
        what: "blobs get a rowid so large bodies can be read in pieces",
        // SQLite reads a blob incrementally only from a table with a rowid. The hash stays unique and is still
        // what the flows refer to. The runner switches reference checks off for the rebuild and checks them after.
        sql: r#"
            CREATE TABLE blobs_v2 (
                id INTEGER PRIMARY KEY,
                hash BLOB NOT NULL UNIQUE,
                size INTEGER NOT NULL,
                data BLOB NOT NULL
            );
            INSERT INTO blobs_v2 (hash, size, data) SELECT hash, size, data FROM blobs;
            DROP TABLE blobs;
            ALTER TABLE blobs_v2 RENAME TO blobs;
        "#,
    },
    migrate::Migration {
        version: 3,
        rebuild: false,
        what: "the Organizer: requests kept for follow-up, with a status and a note",
        // One row per flow. No foreign key (the store does not switch them on): deleting a flow deletes its item.
        sql: r#"
            CREATE TABLE organizer (
                id INTEGER PRIMARY KEY,
                flow_id INTEGER NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'todo',
                note TEXT NOT NULL DEFAULT '',
                added_ms INTEGER NOT NULL,
                updated_ms INTEGER NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 4,
        rebuild: false,
        what: "the Intruder: attacks and their results",
        // Results refer to the flow that was recorded for the request by id only (as the organizer does).
        sql: r#"
            CREATE TABLE intruder_attacks (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                created_ms INTEGER NOT NULL,
                finished_ms INTEGER,
                state TEXT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                kind TEXT NOT NULL,
                request BLOB NOT NULL,
                config TEXT NOT NULL,
                total INTEGER NOT NULL,
                done INTEGER NOT NULL DEFAULT 0,
                skipped INTEGER NOT NULL DEFAULT 0,
                errors INTEGER NOT NULL DEFAULT 0,
                error TEXT
            );
            CREATE TABLE intruder_results (
                attack_id INTEGER NOT NULL,
                idx INTEGER NOT NULL,
                position INTEGER,
                payloads TEXT NOT NULL,
                status INTEGER,
                length INTEGER NOT NULL,
                time_ms INTEGER NOT NULL,
                flow_id INTEGER,
                error TEXT,
                matches TEXT NOT NULL,
                extracts TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                PRIMARY KEY (attack_id, idx)
            ) WITHOUT ROWID;
        "#,
    },
    migrate::Migration {
        version: 5,
        rebuild: false,
        what: "time to first byte in history",
        sql: "ALTER TABLE flows ADD COLUMN ttfb_ms INTEGER;",
    },
    migrate::Migration {
        version: 6,
        rebuild: false,
        what: "passive scanner: issues, and a mark on flows the scanner has not read yet",
        // `scanned` starts at 0 for every existing flow, so a project's backlog is scanned once the scanner runs.
        // Issues refer to their evidence flow by id only; deleting the flow clears the reference.
        sql: r#"
            ALTER TABLE flows ADD COLUMN scanned INTEGER NOT NULL DEFAULT 0;
            CREATE INDEX flows_unscanned ON flows(id) WHERE scanned = 0;
            CREATE TABLE issues (
                id INTEGER PRIMARY KEY,
                fingerprint TEXT NOT NULL UNIQUE,
                rule TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'new',
                flow_id INTEGER,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                path TEXT NOT NULL,
                detail TEXT NOT NULL,
                evidence TEXT NOT NULL,
                remediation TEXT NOT NULL,
                cwe TEXT NOT NULL,
                owasp TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 1,
                first_seen_ms INTEGER NOT NULL,
                last_seen_ms INTEGER NOT NULL
            );
            CREATE INDEX issues_by_flow ON issues(flow_id);
        "#,
    },
    migrate::Migration {
        version: 7,
        rebuild: false,
        what: "custom passive checks (YAML) kept per project",
        sql: r#"
            CREATE TABLE checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                check_id TEXT NOT NULL UNIQUE,
                yaml TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                rev INTEGER NOT NULL,
                created_ms INTEGER NOT NULL,
                updated_ms INTEGER NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 8,
        rebuild: false,
        what: "client certificates for mutual-TLS targets (private key sealed with the data key)",
        sql: r#"
            CREATE TABLE client_certs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL UNIQUE,
                subject TEXT NOT NULL,
                not_after_ms INTEGER NOT NULL,
                chain BLOB NOT NULL,
                sealed_key BLOB NOT NULL,
                created_ms INTEGER NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 9,
        rebuild: false,
        what: "Map Local, Map Remote and throttle rules (JSON, in the order they are tried)",
        sql: r#"
            CREATE TABLE map_rules (
                position INTEGER PRIMARY KEY,
                spec TEXT NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 10,
        rebuild: false,
        what: "credential vault (named secrets sealed with the data key by the API layer)",
        sql: r#"
            CREATE TABLE vault (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL,
                sealed BLOB NOT NULL,
                hint TEXT NOT NULL,
                created_ms INTEGER NOT NULL,
                updated_ms INTEGER NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 11,
        rebuild: false,
        what: "flows.ext: the lower-case extension of the last path segment, indexed for extension filters",
        sql: r#"
            ALTER TABLE flows ADD COLUMN ext TEXT GENERATED ALWAYS AS (CASE WHEN instr(substr(base_path, length(rtrim(base_path, replace(base_path, '/', ''))) + 1), '.') > 0 THEN lower(substr(substr(base_path, length(rtrim(base_path, replace(base_path, '/', ''))) + 1), length(rtrim(substr(base_path, length(rtrim(base_path, replace(base_path, '/', ''))) + 1), replace(substr(base_path, length(rtrim(base_path, replace(base_path, '/', ''))) + 1), '.', ''))) + 1)) ELSE '' END) VIRTUAL;
            CREATE INDEX flows_ext ON flows(ext);
        "#,
    },
    migrate::Migration {
        version: 12,
        rebuild: false,
        what: "heads kept on the flow, bodies shared and counted",
        // New flows keep each message's head on their own row and only the body in `blobs`, so identical bodies
        // are stored once whatever their headers say. A flow written before this has no head column value and its
        // blob is the whole message, which still reads. `refs` counts the flow columns that hold a blob, so a
        // delete touches only the blobs of the flows it removes.
        sql: r#"
            ALTER TABLE flows ADD COLUMN req_head BLOB;
            ALTER TABLE flows ADD COLUMN orig_req_head BLOB;
            ALTER TABLE flows ADD COLUMN resp_head BLOB;
            ALTER TABLE flows ADD COLUMN orig_resp_head BLOB;
            ALTER TABLE blobs ADD COLUMN refs INTEGER NOT NULL DEFAULT 0;
            WITH held(h) AS (
                SELECT req_blob FROM flows
                UNION ALL SELECT orig_req_blob FROM flows WHERE orig_req_blob IS NOT NULL
                UNION ALL SELECT resp_blob FROM flows WHERE resp_blob IS NOT NULL
                UNION ALL SELECT orig_resp_blob FROM flows WHERE orig_resp_blob IS NOT NULL
            ), counted(h, n) AS (SELECT h, count(*) FROM held GROUP BY h)
            UPDATE blobs SET refs = counted.n FROM counted WHERE blobs.hash = counted.h;
        "#,
    },
    migrate::Migration {
        version: 13,
        rebuild: false,
        what: "scan queue: accepted active scans that are waiting or running (request sealed with the data key)",
        sql: r#"
            CREATE TABLE scan_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_ms INTEGER NOT NULL,
                running INTEGER NOT NULL DEFAULT 0,
                sealed BLOB NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 14,
        rebuild: false,
        what: "issue tracker links: the tracker issue created for an issue, so a second push is not a duplicate",
        sql: r#"
            CREATE TABLE issue_links (
                issue_id INTEGER NOT NULL,
                tracker TEXT NOT NULL,
                key TEXT NOT NULL,
                url TEXT NOT NULL,
                created_ms INTEGER NOT NULL,
                PRIMARY KEY (issue_id, tracker)
            );
        "#,
    },
    migrate::Migration {
        version: 15,
        rebuild: false,
        what: "out-of-band probes (a tag put in a payload, and the flow that carried it) and the callbacks they got",
        sql: r#"
            CREATE TABLE oast_probes (
                tag TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                flow_id INTEGER,
                label TEXT NOT NULL,
                created_ms INTEGER NOT NULL
            );
            CREATE INDEX oast_probes_flow ON oast_probes(flow_id);
            CREATE TABLE oast_callbacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tag TEXT NOT NULL,
                protocol TEXT NOT NULL,
                name TEXT NOT NULL,
                remote TEXT NOT NULL,
                summary TEXT NOT NULL,
                at_ms INTEGER NOT NULL,
                issue_id INTEGER
            );
            CREATE INDEX oast_callbacks_tag ON oast_callbacks(tag);
        "#,
    },
    migrate::Migration {
        version: 16,
        rebuild: false,
        what: "scheduled scans (the request sealed with the data key) and the findings of each finished scan, for diffs",
        sql: r#"
            CREATE TABLE scan_schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                every_secs INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                next_ms INTEGER NOT NULL,
                last_ms INTEGER,
                sealed BLOB NOT NULL
            );
            CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                schedule_id INTEGER,
                created_ms INTEGER NOT NULL,
                state TEXT NOT NULL,
                findings TEXT NOT NULL
            );
            CREATE INDEX scan_runs_schedule ON scan_runs(schedule_id);
        "#,
    },
    migrate::Migration {
        version: 17,
        rebuild: false,
        what: "cron-style times for scan schedules (UTC; NULL means every_secs applies)",
        sql: r#"
            ALTER TABLE scan_schedules ADD COLUMN cron TEXT;
        "#,
    },
    migrate::Migration {
        version: 18,
        rebuild: false,
        what: "encrypted projects: the project key, wrapped by a key made from a passphrase (one row, when encrypted)",
        sql: r#"
            CREATE TABLE encryption (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt BLOB NOT NULL,
                m_kib INTEGER NOT NULL,
                t INTEGER NOT NULL,
                p INTEGER NOT NULL,
                wrapped BLOB NOT NULL,
                created_ms INTEGER NOT NULL,
                changed_ms INTEGER NOT NULL
            );
        "#,
    },
    migrate::Migration {
        version: 19,
        rebuild: false,
        what: "sealed fields in encrypted projects: flows.path_q (the query string and fragment, so path holds the path only) and a mark on the encryption row saying the fields are sealed",
        // `sealed_fields` is 0 for a project encrypted before the fields were sealed: the next unlock seals them.
        sql: r#"
            ALTER TABLE flows ADD COLUMN path_q TEXT;
            ALTER TABLE encryption ADD COLUMN sealed_fields INTEGER NOT NULL DEFAULT 0;
        "#,
    },
];

/// The schema objects in a database as (type, name, sql), ignoring SQLite's own bookkeeping tables.
fn schema_objects(conn: &Connection) -> Result<BTreeSet<(String, String, String)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT type, name, coalesce(sql, '') FROM sqlite_master WHERE substr(name, 1, 7) <> 'sqlite_'",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A project file may come from someone else: refuse anything that is not exactly the schema its own version
/// has (the migrations up to that version, run on an empty database). Triggers and views in particular run SQL of the file author's choosing on our connection.
fn verify_schema(conn: &Connection, version: i64) -> Result<(), StoreError> {
    let mut expected = Connection::open_in_memory()?;
    migrate::run(&mut expected, &MIGRATIONS[..version as usize])?;
    let want = schema_objects(&expected)?;
    let have = schema_objects(conn)?;
    if let Some(extra) = have.difference(&want).next() {
        return Err(StoreError::Untrusted(format!(
            "unexpected {} `{}`",
            extra.0, extra.1
        )));
    }
    if let Some(missing) = want.difference(&have).next() {
        return Err(StoreError::Untrusted(format!(
            "missing or altered {} `{}`",
            missing.0, missing.1
        )));
    }
    Ok(())
}

/// Decompress a stored body, refusing to produce more than `limit` bytes. `expect` is the size the file claims.
/// Public so the fuzz targets can reach it.
pub fn bounded_decode(data: &[u8], limit: u64, expect: Option<u64>) -> Result<Vec<u8>, StoreError> {
    let corrupt = |why: &str| {
        StoreError::Compress(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            why.to_string(),
        ))
    };
    if let Some(n) = expect
        && n > limit
    {
        return Err(corrupt("stored size exceeds the limit"));
    }
    let cap = expect.unwrap_or(limit);
    let mut out = Vec::new();
    let dec = zstd::stream::read::Decoder::new(data).map_err(StoreError::Compress)?;
    dec.take(cap + 1)
        .read_to_end(&mut out)
        .map_err(StoreError::Compress)?;
    if out.len() as u64 > cap {
        return Err(corrupt("decompressed data is larger than recorded"));
    }
    if let Some(n) = expect
        && out.len() as u64 != n
    {
        return Err(corrupt("decompressed size does not match the recorded size"));
    }
    Ok(out)
}

/// The lock file beside a project: `<project>.lock`.
fn lock_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

fn take_lock(path: &Path) -> Result<std::fs::File, StoreError> {
    use std::io::Write;
    let lp = lock_path(path);
    let io = |e| StoreError::Io(lp.display().to_string(), e);
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lp)
        .map_err(io)?;
    match f.try_lock() {
        Ok(()) => {
            let _ = f.set_len(0);
            let _ = write!(f, "{}", std::process::id());
            Ok(f)
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let mut who = String::new();
            let _ = f.read_to_string(&mut who);
            let who = who.trim();
            Err(StoreError::Locked(if who.is_empty() {
                format!("{} is open in another Bosun process", path.display())
            } else {
                format!("{} is open in another Bosun process (pid {who})", path.display())
            }))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(io(e)),
    }
}

/// Settings for every connection to a project file, read or write.
fn harden(conn: &Connection) -> rusqlite::Result<()> {
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    conn.pragma_update(None, "cell_size_check", "ON")?;
    Ok(())
}

/// An exclusive hold on a project file that is not open, for deleting or renaming it. Released on drop.
#[derive(Debug)]
pub struct ProjectLock {
    _file: std::fs::File,
    path: PathBuf,
}

impl ProjectLock {
    /// Take the project's lock, or say who has it.
    pub fn take(path: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            _file: take_lock(path)?,
            path: path.to_path_buf(),
        })
    }

    /// Remove the project file and what SQLite keeps beside it. The lock file goes when the lock is dropped
    /// (a held file cannot be deleted on Windows).
    pub fn delete_files(&self) -> Result<(), StoreError> {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut p = self.path.as_os_str().to_owned();
            p.push(suffix);
            match std::fs::remove_file(PathBuf::from(&p)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::Io(PathBuf::from(p).display().to_string(), e)),
            }
        }
        Ok(())
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        // Best effort: a stale lock file is harmless (the lock is on the file handle, not its existence).
        let _ = std::fs::remove_file(lock_path(&self.path));
    }
}

/// Make a stale write-ahead log part of the database and remove it, so the file can be moved or copied on its own.
/// The caller holds the project's lock.
pub fn settle(path: &Path) -> Result<(), StoreError> {
    let conn = Connection::open(path)?;
    harden(&conn)?;
    conn.pragma_update(None, "wal_checkpoint", "TRUNCATE").ok();
    drop(conn);
    for suffix in ["-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    Ok(())
}

/// Check a file that came from outside and copy what it holds into a new file of ours at `dest` (which must not
/// exist). The source is opened read-only with the same hardening as any project, must have exactly this
/// version's schema (no triggers, views or other objects), and pass SQLite's own consistency check. The copy is
/// made by SQLite (`VACUUM INTO`), so only live content is carried over, rebuilt into a fresh file: free pages,
/// stale data and anything else hiding in the source do not come along. Open `dest` with [`Project::open`]
/// afterwards, which migrates it to the current schema.
pub fn import_foreign(src: &Path, dest: &Path) -> Result<(), StoreError> {
    let conn = Connection::open_with_flags(
        src,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| StoreError::Untrusted("not a Bosun project (cannot be opened as a database)".into()))?;
    harden(&conn)?;
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| StoreError::Untrusted("not a Bosun project (not a database file)".into()))?;
    if version > migrate::latest(MIGRATIONS) {
        return Err(StoreError::NewerSchema(version));
    }
    if version < 1 {
        return Err(StoreError::Untrusted("not a Bosun project".into()));
    }
    verify_schema(&conn, version)?;
    let check: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| StoreError::Untrusted(format!("the file is damaged: {e}")))?;
    if check != "ok" {
        return Err(StoreError::Untrusted(format!("the file is damaged: {check}")));
    }
    conn.execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()])?;
    Ok(())
}

impl Project {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let lock = take_lock(path)?;
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Projects hold credentials and session tokens captured from targets.
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Self::init(conn, Some(lock), Some(path.to_path_buf()))
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?, None, None)
    }

    /// Write a consistent copy of the project to `dest`, which must not exist. The project can be in use: the copy
    /// is a snapshot, made by SQLite (`VACUUM INTO`), and comes out compacted. Anything the recorder still holds
    /// in memory is not in it (flush the recorder first if that matters).
    pub fn backup_to(&self, dest: &Path) -> Result<(), StoreError> {
        let conn = self.db.read()?;
        // Readers are read-only connections (the file is opened read-only, and `query_only` is on as a second
        // fence); VACUUM INTO only writes the copy, which `query_only` would refuse, so lift it for this statement.
        // (An in-memory project reads through its one writer connection, which never had it on.)
        let pooled = matches!(conn, crate::pool::Reader::Pooled { .. });
        if pooled {
            conn.pragma_update(None, "query_only", "OFF")?;
        }
        let r = conn.execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()]);
        if pooled {
            conn.pragma_update(None, "query_only", "ON")?;
        }
        r?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn init(
        mut conn: Connection,
        lock: Option<std::fs::File>,
        path: Option<PathBuf>,
    ) -> Result<Self, StoreError> {
        // The file may be hostile: no SQL stored in it (triggers, views, generated columns) may call
        // functions that have side effects, corrupt pages must not be followed, and the connection must not
        // allow the schema to be rewritten from under us.
        harden(&conn)?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _)
                    if matches!(
                        f.code,
                        rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
                    ) =>
                {
                    StoreError::Untrusted("not a Bosun project (not a database file, or damaged)".into())
                }
                e => StoreError::Sqlite(e),
            })?;
        if version > migrate::latest(MIGRATIONS) {
            return Err(StoreError::NewerSchema(version));
        }
        if version >= 1 {
            verify_schema(&conn, version)?;
        } else if !schema_objects(&conn)?.is_empty() {
            return Err(StoreError::Untrusted("not a Bosun project".into()));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        migrate::run(&mut conn, MIGRATIONS)?;
        // An attack that was running when the engine died is not running now.
        conn.execute(
            "UPDATE intruder_attacks SET state = 'interrupted' WHERE state = 'running'",
            [],
        )?;
        let max: Option<i64> = conn.query_row("SELECT max(id) FROM flows", [], |r| r.get(0))?;
        let encrypted: i64 = conn.query_row("SELECT count(*) FROM encryption", [], |r| r.get(0))?;
        Ok(Self {
            db: Db::new(conn, path, harden),
            next_id: AtomicI64::new(max.unwrap_or(0) + 1),
            _lock: lock,
            crypt: std::sync::RwLock::new(if encrypted > 0 {
                Crypt::Locked
            } else {
                Crypt::Plain
            }),
        })
    }

    /// Reserve an id for a flow that will be written later (so WebSocket messages and events can refer to it).
    pub fn next_flow_id(&self) -> FlowId {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Write a batch of flows and WebSocket messages in one transaction.
    pub fn write_batch(&self, flows: &[NewFlow], ws: &[NewWsMessage]) -> Result<(), StoreError> {
        // Hash, compress and index before taking the writer, so a batch of large bodies does not hold up
        // anything else for the time that takes. Only the inserts run under the write lock.
        //
        // The encryption state is held (shared) until the batch is committed, so a project cannot be switched
        // between plain and encrypted, or re-keyed, between the sealing and the insert.
        let crypt = self.crypt_read();
        let key = Self::write_key(&crypt)?;
        let key = key.as_deref();
        let prepared = flows
            .iter()
            .map(|f| prepare_flow(f, key))
            .collect::<Result<Vec<_>, _>>()?;
        let ws_payloads = ws
            .iter()
            .map(|m| {
                let z = zstd::encode_all(&m.payload[..], 1).map_err(StoreError::Compress)?;
                match key {
                    Some(k) => k.seal(&ws_aad(m.flow_id, m.time_ms, m.opcode, ws_dir(m.direction)), &z),
                    None => Ok(z),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        for (f, p) in flows.iter().zip(&prepared) {
            for m in [
                Some(&p.req),
                p.orig_req.as_ref(),
                p.resp.as_ref(),
                p.orig_resp.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                insert_blob(&tx, &m.body)?;
            }
            let hash = |m: Option<&PreparedMsg>| m.map(|m| m.body.hash.clone());
            let head = |m: Option<&PreparedMsg>| m.map(|m| m.head.clone());
            let (req, orig_req, resp, orig_resp) = (
                &p.req.body.hash,
                hash(p.orig_req.as_ref()),
                hash(p.resp.as_ref()),
                hash(p.orig_resp.as_ref()),
            );
            let (req_head, orig_req_head, resp_head, orig_resp_head) = (
                &p.req.head,
                head(p.orig_req.as_ref()),
                head(p.resp.as_ref()),
                head(p.orig_resp.as_ref()),
            );
            let mime = &p.mime;
            // An encrypted project seals the query string (it carries tokens and identifiers) and the error text.
            let (path, query) = match key {
                Some(_) => split_query(&f.path),
                None => (f.path.as_str(), ""),
            };
            let path_q = if query.is_empty() {
                rusqlite::types::Value::Null
            } else {
                seal::seal_text(key, &seal::aad("flows.path_q", f.id), query)?
            };
            let error = seal::seal_opt(key, &seal::aad("flows.error", f.id), f.error.as_deref())?;
            tx.execute(
                "INSERT INTO flows (id, source, started_ms, duration_ms, scheme, host, port, method, path,
                    base_path, http_version, status, request_len, response_len, mime, in_scope, edited, error,
                    req_blob, orig_req_blob, resp_blob, orig_resp_blob, resp_truncated, ttfb_ms,
                    req_head, orig_req_head, resp_head, orig_resp_head, path_q)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                    ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29)",
                params![
                    f.id,
                    f.source.as_str(),
                    f.started_ms,
                    f.duration_ms,
                    f.scheme.as_str(),
                    f.host,
                    f.port,
                    f.method,
                    path,
                    base_path(&f.path),
                    f.http_version,
                    f.status,
                    f.request.len() as i64,
                    f.response.as_ref().map(|r| r.len() as i64),
                    mime,
                    f.in_scope,
                    f.edited,
                    error,
                    req,
                    orig_req,
                    resp,
                    orig_resp,
                    f.response_truncated,
                    f.ttfb_ms,
                    req_head,
                    orig_req_head,
                    resp_head,
                    orig_resp_head,
                    path_q,
                ],
            )?;
            // An encrypted project keeps no search text (it would be the bodies in the clear).
            if key.is_none() {
                tx.execute(
                    "INSERT INTO flow_text (rowid, body) VALUES (?1, ?2)",
                    params![f.id, p.text],
                )?;
            }
        }
        for (m, payload) in ws.iter().zip(&ws_payloads) {
            tx.execute(
                "INSERT INTO ws_messages (flow_id, time_ms, direction, opcode, payload, truncated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    m.flow_id,
                    m.time_ms,
                    matches!(m.direction, Direction::ServerToClient) as i64,
                    m.opcode,
                    payload,
                    m.truncated
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_flows(&self, f: &FlowFilter) -> Result<Vec<FlowSummary>, StoreError> {
        let key = self.read_key()?;
        let mut sql = String::from("SELECT ");
        sql.push_str(SUMMARY_COLS);
        sql.push_str(" FROM flows WHERE 1=1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        use rusqlite::types::Value as V;
        if let Some(t) = f.text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            // The trigram tokenizer needs at least three characters; shorter terms fall back to the URL.
            if t.chars().count() >= 3 {
                sql.push_str(" AND id IN (SELECT rowid FROM flow_text WHERE flow_text MATCH ?)");
                args.push(V::Text(format!("\"{}\"", t.replace('"', "\"\""))));
            } else {
                sql.push_str(" AND (host || path) LIKE ? ESCAPE '\\'");
                args.push(V::Text(format!("%{}%", like_escape(t))));
            }
        }
        if let Some(h) = f.host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
            sql.push_str(" AND host LIKE ? ESCAPE '\\'");
            args.push(V::Text(format!("%{}%", like_escape(&h.to_ascii_lowercase()))));
        }
        if let Some(ms) = f.methods.as_ref().filter(|m| !m.is_empty()) {
            sql.push_str(" AND method IN (");
            sql.push_str(&vec!["?"; ms.len()].join(","));
            sql.push(')');
            args.extend(ms.iter().map(|m| V::Text(m.to_ascii_uppercase())));
        }
        if let Some(s) = f.status_min {
            sql.push_str(" AND status >= ?");
            args.push(V::Integer(s.into()));
        }
        if let Some(s) = f.status_max {
            sql.push_str(" AND status <= ?");
            args.push(V::Integer(s.into()));
        }
        if f.in_scope_only {
            sql.push_str(" AND in_scope = 1");
        }
        if let Some(s) = f.source {
            sql.push_str(" AND source = ?");
            args.push(V::Text(s.as_str().into()));
        }
        if let Some(exts) = f.hide_extensions.as_ref() {
            for e in exts
                .iter()
                .filter(|e| e.chars().all(|c| c.is_ascii_alphanumeric()) && !e.is_empty())
            {
                sql.push_str(" AND ext <> ?");
                args.push(V::Text(e.to_ascii_lowercase()));
            }
        }
        if let Some(q) = &f.query {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            let (cond, params) = crate::query::compile(q, now);
            sql.push_str(" AND ");
            sql.push_str(&cond);
            args.extend(params.into_iter().map(|p| match p {
                crate::query::Param::Text(t) => V::Text(t),
                crate::query::Param::Int(i) => V::Integer(i),
            }));
        }
        if let Some(b) = f.before_id {
            sql.push_str(" AND id < ?");
            args.push(V::Integer(b));
        }
        if let Some(a) = f.after_id {
            sql.push_str(" AND id > ?");
            args.push(V::Integer(a));
        }
        let dir = if f.ascending { "ASC" } else { "DESC" };
        // Missing values (no response yet) go last in either direction.
        let col = f.sort.column();
        if f.sort == FlowSort::Id {
            sql.push_str(&format!(" ORDER BY id {dir} LIMIT ?"));
        } else {
            sql.push_str(&format!(" ORDER BY {col} IS NULL, {col} {dir}, id {dir} LIMIT ?"));
        }
        args.push(V::Integer(f.limit.unwrap_or(200).clamp(1, 5000).into()));
        if let Some(o) = f.offset.filter(|o| *o > 0) {
            sql.push_str(" OFFSET ?");
            args.push(V::Integer(o.into()));
        }
        let mut conn = self.db.read()?;
        // A query may not hold the connection for long: past the deadline SQLite stops it with an error.
        let deadline = std::time::Instant::now() + QUERY_TIME;
        conn.progress_handler(20_000, Some(move || std::time::Instant::now() > deadline))?;
        let rows = conn.prepare(&sql).and_then(|mut stmt| {
            stmt.query_map(params_from_iter(args), summary_from_row)
                .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
        });
        let _ = conn.progress_handler(20_000, None::<fn() -> bool>);
        match rows {
            Ok(r) => open_summaries(r, key.as_deref()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::OperationInterrupted =>
            {
                Err(StoreError::Conflict(format!(
                    "the query took longer than {} seconds; narrow it down",
                    QUERY_TIME.as_secs()
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Summaries for specific flows, in id order.
    pub fn summaries(&self, ids: &[FlowId]) -> Result<Vec<FlowSummary>, StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(500) {
            let sql = format!(
                "SELECT {SUMMARY_COLS} FROM flows WHERE id IN ({}) ORDER BY id",
                vec!["?"; chunk.len()].join(",")
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(chunk.iter()), summary_from_row)?;
            for r in rows {
                out.push(r?.open(key.as_deref())?);
            }
        }
        Ok(out)
    }

    pub fn get_flow(&self, id: FlowId) -> Result<Option<FlowDetail>, StoreError> {
        let key = self.read_key()?;
        let key = key.as_deref();
        let conn = self.db.read()?;
        let sql = format!("SELECT {SUMMARY_COLS}, {MSG_COLS}, resp_truncated FROM flows WHERE id = ?1");
        let row = conn
            .query_row(&sql, [id], |r| {
                Ok((
                    summary_from_row(r)?,
                    msg_refs(r, MSG_AT)?,
                    r.get::<_, bool>(TRUNCATED_AT)?,
                ))
            })
            .optional()?;
        let Some((summary, [req, orig_req, resp, orig_resp], truncated)) = row else {
            return Ok(None);
        };
        let summary = summary.open(key)?;
        let get = |m: Option<MsgRef>| m.map(|m| get_message(&conn, &m, key)).transpose();
        Ok(Some(FlowDetail {
            summary,
            request: get_message(
                &conn,
                &req.ok_or_else(|| StoreError::Untrusted("a flow has no request".into()))?,
                key,
            )?,
            original_request: get(orig_req)?,
            response: get(resp)?,
            original_response: get(orig_resp)?,
            response_truncated: truncated,
        }))
    }

    pub fn set_annotations(
        &self,
        id: FlowId,
        tags: Option<&[String]>,
        note: Option<&str>,
    ) -> Result<bool, StoreError> {
        let crypt = self.crypt_read();
        let key = Self::write_key(&crypt)?;
        let conn = self.db.write();
        let mut n = 0;
        if let Some(t) = tags {
            n = conn.execute(
                "UPDATE flows SET tags = ?1 WHERE id = ?2",
                params![serde_json::to_string(t).map_err(StoreError::Json)?, id],
            )?;
        }
        if let Some(note) = note {
            let note = if note.is_empty() { None } else { Some(note) };
            let note = seal::seal_opt(key.as_deref(), &seal::aad("flows.note", id), note)?;
            n = conn.execute("UPDATE flows SET note = ?1 WHERE id = ?2", params![note, id])?;
        }
        Ok(n > 0)
    }

    /// Add and remove tags on many flows in one transaction. Tags compare without regard to case; a flow keeps at
    /// most `max_tags` (extra additions are dropped). Returns how many flows changed.
    pub fn change_tags(
        &self,
        ids: &[FlowId],
        add: &[String],
        remove: &[String],
        max_tags: usize,
    ) -> Result<usize, StoreError> {
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        let mut changed = 0;
        for id in ids {
            let Some(old): Option<String> = tx
                .query_row("SELECT tags FROM flows WHERE id = ?1", [id], |r| r.get(0))
                .optional()?
            else {
                continue;
            };
            let old: Vec<String> = serde_json::from_str(&old).unwrap_or_default();
            let mut next: Vec<String> = old
                .iter()
                .filter(|t| !remove.iter().any(|r| r.eq_ignore_ascii_case(t)))
                .cloned()
                .collect();
            for a in add {
                if next.len() < max_tags && !next.iter().any(|t| t.eq_ignore_ascii_case(a)) {
                    next.push(a.clone());
                }
            }
            if next != old {
                tx.execute(
                    "UPDATE flows SET tags = ?1 WHERE id = ?2",
                    params![serde_json::to_string(&next).map_err(StoreError::Json)?, id],
                )?;
                changed += 1;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Keep these flows in the Organizer (ones already there are left as they are). Returns how many were added.
    pub fn organizer_add(&self, ids: &[FlowId], now_ms: i64) -> Result<usize, StoreError> {
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        let mut room =
            MAX_ORGANIZER_ITEMS.saturating_sub(
                tx.query_row("SELECT count(*) FROM organizer", [], |r| r.get::<_, i64>(0))? as usize,
            );
        let mut added = 0;
        for id in ids {
            if room == 0 {
                break;
            }
            let n = tx.execute(
                "INSERT INTO organizer (flow_id, added_ms, updated_ms)
                 SELECT id, ?2, ?2 FROM flows WHERE id = ?1
                 ON CONFLICT(flow_id) DO NOTHING",
                params![id, now_ms],
            )?;
            added += n;
            room -= n;
        }
        tx.commit()?;
        Ok(added)
    }

    /// Newest first.
    pub fn organizer_list(&self) -> Result<Vec<OrganizerItem>, StoreError> {
        let key = self.read_key()?;
        let rows: Vec<(i64, FlowId, String, seal::Cell, i64, i64)> = {
            let conn = self.db.read()?;
            let mut stmt = conn.prepare(
                "SELECT id, flow_id, status, note, added_ms, updated_ms FROM organizer ORDER BY id DESC LIMIT ?1",
            )?;
            let it = stmt.query_map([MAX_ORGANIZER_ITEMS as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })?;
            it.collect::<Result<_, _>>()?
        };
        let ids: Vec<FlowId> = rows.iter().map(|r| r.1).collect();
        let flows: std::collections::HashMap<FlowId, FlowSummary> =
            self.summaries(&ids)?.into_iter().map(|f| (f.id, f)).collect();
        let mut out = Vec::with_capacity(rows.len());
        for (id, flow_id, status, note, added_ms, updated_ms) in rows {
            let Some(flow) = flows.get(&flow_id) else { continue };
            out.push(OrganizerItem {
                id,
                flow_id,
                status: OrganizerStatus::parse(&status),
                note: seal::open_text(key.as_deref(), &seal::aad("organizer.note", id), note)?,
                added_ms,
                updated_ms,
                flow: flow.clone(),
            });
        }
        Ok(out)
    }

    /// Change an item's status and/or note. False if there is no such item.
    pub fn organizer_update(
        &self,
        id: i64,
        status: Option<OrganizerStatus>,
        note: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let crypt = self.crypt_read();
        let key = Self::write_key(&crypt)?;
        let conn = self.db.write();
        let mut n = 0;
        if let Some(s) = status {
            n = conn.execute(
                "UPDATE organizer SET status = ?1, updated_ms = ?2 WHERE id = ?3",
                params![s.as_str(), now_ms, id],
            )?;
        }
        if let Some(note) = note {
            let note = seal::seal_text(key.as_deref(), &seal::aad("organizer.note", id), note)?;
            n = conn.execute(
                "UPDATE organizer SET note = ?1, updated_ms = ?2 WHERE id = ?3",
                params![note, now_ms, id],
            )?;
        }
        Ok(n > 0)
    }

    pub fn organizer_delete(&self, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .db
            .write()
            .execute("DELETE FROM organizer WHERE id = ?1", [id])?
            > 0)
    }

    /// Delete flows (and blobs nothing refers to any more).
    pub fn delete_flows(&self, ids: &[FlowId]) -> Result<usize, StoreError> {
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        let mut n = 0;
        for id in ids {
            tx.execute("DELETE FROM flow_text WHERE rowid = ?1", [id])?;
            tx.execute("DELETE FROM organizer WHERE flow_id = ?1", [id])?;
            tx.execute(
                "UPDATE issues SET flow_id = NULL, evidence = '[]' WHERE flow_id = ?1",
                [id],
            )?;
            let hashes: Vec<Vec<u8>> = tx
                .query_row(
                    "SELECT req_blob, orig_req_blob, resp_blob, orig_resp_blob FROM flows WHERE id = ?1",
                    [id],
                    |r| {
                        Ok([r.get::<_, Option<Vec<u8>>>(0)?, r.get(1)?, r.get(2)?, r.get(3)?]
                            .into_iter()
                            .flatten()
                            .collect())
                    },
                )
                .optional()?
                .unwrap_or_default();
            n += tx.execute("DELETE FROM flows WHERE id = ?1", [id])?;
            // Each body counts the flows that hold it, so only the ones this flow held are looked at.
            for h in hashes {
                tx.execute("UPDATE blobs SET refs = refs - 1 WHERE hash = ?1", [&h])?;
                tx.execute("DELETE FROM blobs WHERE hash = ?1 AND refs <= 0", [&h])?;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn ws_messages(
        &self,
        flow_id: FlowId,
        after: Option<i64>,
        limit: u32,
    ) -> Result<Vec<WsMessage>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(
            "SELECT id, flow_id, time_ms, direction, opcode, payload, truncated FROM ws_messages
             WHERE flow_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![flow_id, after.unwrap_or(0), limit.clamp(1, 5000)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, u8>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, bool>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, flow_id, time_ms, dir, opcode, payload, truncated) = row?;
            out.push(WsMessage {
                id,
                flow_id,
                time_ms,
                direction: if dir == 1 {
                    Direction::ServerToClient
                } else {
                    Direction::ClientToServer
                },
                opcode,
                payload: match &key {
                    Some(k) => bounded_decode(
                        &k.open(&ws_aad(flow_id, time_ms, opcode, dir), &payload)?,
                        MAX_WS_PAYLOAD,
                        None,
                    )?,
                    None => bounded_decode(&payload, MAX_WS_PAYLOAD, None)?,
                },
                truncated,
            });
        }
        Ok(out)
    }

    /// The site map: one entry per distinct (origin, path without query).
    pub fn site_map(&self, host: Option<&str>) -> Result<Vec<SiteMapEntry>, StoreError> {
        let conn = self.db.read()?;
        // The bare `status` column in an aggregate with max(id) takes its value from the newest row (SQLite's
        // documented min/max bare-column behaviour).
        let mut stmt = conn.prepare(
            "SELECT scheme, host, port, base_path, group_concat(DISTINCT method), status, count(*), max(in_scope),
                    max(id)
             FROM flows WHERE (?1 IS NULL OR host = ?1)
             GROUP BY scheme, host, port, base_path ORDER BY host, port, base_path LIMIT 100000",
        )?;
        let rows = stmt.query_map([host], |r| {
            let scheme: String = r.get(0)?;
            Ok(SiteMapEntry {
                scheme: Scheme::parse(&scheme).unwrap_or(Scheme::Http),
                host: r.get(1)?,
                port: r.get(2)?,
                path: r.get(3)?,
                methods: r
                    .get::<_, String>(4)?
                    .split(',')
                    .map(str::to_string)
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                last_status: r.get(5)?,
                count: r.get(6)?,
                in_scope: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest `limit` requests to exactly this host (any port unless `port` is given), newest first.
    pub fn host_requests(
        &self,
        host: &str,
        port: Option<u16>,
        limit: u32,
    ) -> Result<Vec<HostRequest>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(
            "SELECT id, method, path, status, path_q FROM flows
             WHERE host = ?1 AND (?2 IS NULL OR port = ?2) ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![host.to_ascii_lowercase(), port, limit], |r| {
            Ok((
                HostRequest {
                    id: r.get(0)?,
                    method: r.get(1)?,
                    path: r.get(2)?,
                    status: r.get(3)?,
                },
                r.get::<_, seal::Cell>(4)?,
            ))
        })?;
        rows.map(|r| {
            let (mut h, q) = r?;
            if let Some(q) = seal::open_opt(key.as_deref(), &seal::aad("flows.path_q", h.id), q)? {
                h.path.push_str(&q);
            }
            Ok(h)
        })
        .collect()
    }

    pub fn setting<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StoreError> {
        let sealed = seal::setting_is_sealed(key);
        let k = if sealed { self.read_key()? } else { None };
        let conn = self.db.read()?;
        let v: Option<seal::Cell> = conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        let v = match (v, sealed) {
            (Some(c), true) => seal::open_opt(k.as_deref(), &seal::aad("settings.value", key), c)?,
            // A setting that is not sealed is plain text in every project; a sealed blob there is not ours.
            (Some(seal::Cell::Text(t)), false) => Some(t),
            (Some(_), false) => return Err(StoreError::Untrusted("an unexpected value in a setting".into())),
            (None, _) => None,
        };
        v.map(|v| serde_json::from_str(&v).map_err(StoreError::Json))
            .transpose()
    }

    pub fn set_setting<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StoreError> {
        let v = serde_json::to_string(value).map_err(StoreError::Json)?;
        let crypt = self.crypt_read();
        let v = if seal::setting_is_sealed(key) {
            let k = Self::write_key(&crypt)?;
            seal::seal_text(k.as_deref(), &seal::aad("settings.value", key), &v)?
        } else {
            rusqlite::types::Value::Text(v)
        };
        self.db.write().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, v],
        )?;
        Ok(())
    }

    /// Remove a setting (nothing happens when it is not set).
    pub fn delete_setting(&self, key: &str) -> Result<(), StoreError> {
        self.db
            .write()
            .execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn flow_count(&self) -> Result<i64, StoreError> {
        Ok(self
            .db
            .read()?
            .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))?)
    }
}

const SUMMARY_COLS: &str = "id, source, started_ms, duration_ms, scheme, host, port, method, path, http_version, \
     status, request_len, response_len, mime, in_scope, edited, error, tags, note, ttfb_ms, path_q";

/// Where the message columns start in a query that reads [`SUMMARY_COLS`] and then [`MSG_COLS`], and where
/// `resp_truncated` is after them.
const MSG_AT: usize = 21;
const TRUNCATED_AT: usize = MSG_AT + 8;

/// A flow's summary as the row holds it: the three sealed columns are not opened yet.
struct RawSummary {
    summary: FlowSummary,
    path_q: seal::Cell,
    note: seal::Cell,
    error: seal::Cell,
}

impl RawSummary {
    /// Open the sealed columns (`key` is `None` for a plain project) and finish the summary: the path is the
    /// stored path followed by the sealed query string.
    fn open(self, key: Option<&ProjectKey>) -> Result<FlowSummary, StoreError> {
        let mut s = self.summary;
        let id = s.id;
        if let Some(q) = seal::open_opt(key, &seal::aad("flows.path_q", id), self.path_q)? {
            s.path.push_str(&q);
        }
        s.note = seal::open_opt(key, &seal::aad("flows.note", id), self.note)?;
        s.error = seal::open_opt(key, &seal::aad("flows.error", id), self.error)?;
        Ok(s)
    }
}

fn open_summaries(raw: Vec<RawSummary>, key: Option<&ProjectKey>) -> Result<Vec<FlowSummary>, StoreError> {
    raw.into_iter().map(|r| r.open(key)).collect()
}

fn summary_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawSummary> {
    let source: String = r.get(1)?;
    let scheme: String = r.get(4)?;
    let tags: String = r.get(17)?;
    Ok(RawSummary {
        path_q: r.get(20)?,
        note: r.get(18)?,
        error: r.get(16)?,
        summary: FlowSummary {
            id: r.get(0)?,
            source: FlowSource::parse(&source).unwrap_or(FlowSource::Proxy),
            started_ms: r.get(2)?,
            duration_ms: r.get(3)?,
            scheme: Scheme::parse(&scheme).unwrap_or(Scheme::Http),
            host: r.get(5)?,
            port: r.get(6)?,
            method: r.get(7)?,
            path: r.get(8)?,
            http_version: r.get(9)?,
            status: r.get(10)?,
            request_len: r.get(11)?,
            response_len: r.get(12)?,
            mime: r.get(13)?,
            in_scope: r.get(14)?,
            edited: r.get(15)?,
            error: None,
            tags: serde_json::from_str(&tags).unwrap_or_default(),
            note: None,
            ttfb_ms: r.get(19)?,
        },
    })
}

/// A request target split into the path and what follows it (the query string and fragment, with their `?`/`#`).
fn split_query(path: &str) -> (&str, &str) {
    path.split_at(path.find(['?', '#']).unwrap_or(path.len()))
}

fn base_path(path: &str) -> &str {
    let p = path.split(['?', '#']).next().unwrap_or("");
    if p.is_empty() { "/" } else { p }
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Content-addressed, zstd-compressed body storage. Identical bodies (the same script on every page) are kept
/// once.
/// A body ready to store: its hash and compressed bytes, made without holding the writer.
struct PreparedBlob {
    hash: Vec<u8>,
    size: i64,
    data: Vec<u8>,
}

/// In an encrypted project the body is named by a keyed hash and its compressed bytes are sealed, bound to that
/// name; `size` stays the plaintext size (it is also what the flow table records).
fn prepare_blob(data: &[u8], key: Option<&ProjectKey>) -> Result<PreparedBlob, StoreError> {
    let z = zstd::encode_all(data, 3).map_err(StoreError::Compress)?;
    let (hash, data_out) = match key {
        Some(k) => {
            let hash = k.name(data);
            let sealed = k.seal(&crypt::aad_blob(&hash), &z)?;
            (hash, sealed)
        }
        None => (Sha256::digest(data).to_vec(), z),
    };
    Ok(PreparedBlob {
        hash,
        size: data.len() as i64,
        data: data_out,
    })
}

fn insert_blob(tx: &rusqlite::Transaction<'_>, b: &PreparedBlob) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO blobs (hash, size, data, refs) VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(hash) DO UPDATE SET refs = refs + 1",
        params![b.hash, b.size, b.data],
    )?;
    Ok(())
}

/// A message split in two: its head (compressed, kept on the flow's own row) and its body (a shared blob, so the
/// same script or image on many flows is stored once).
struct PreparedMsg {
    head: Vec<u8>,
    body: PreparedBlob,
}

fn prepare_msg(
    data: &[u8],
    key: Option<&ProjectKey>,
    flow: FlowId,
    slot: u8,
) -> Result<PreparedMsg, StoreError> {
    let (head, body) = data.split_at(split_at(data));
    let head = zstd::encode_all(head, 3).map_err(StoreError::Compress)?;
    Ok(PreparedMsg {
        head: match key {
            Some(k) => k.seal(&crypt::aad_head(flow, slot), &head)?,
            None => head,
        },
        body: prepare_blob(body, key)?,
    })
}

fn ws_dir(d: Direction) -> i64 {
    matches!(d, Direction::ServerToClient) as i64
}

fn ws_aad(flow: FlowId, time_ms: i64, opcode: u8, dir: i64) -> Vec<u8> {
    crypt::aad_ws(flow, time_ms, opcode, dir)
}

/// Where a message's head ends. The same rule [`Message::head`] applies to messages stored whole.
fn split_at(data: &[u8]) -> usize {
    let window = &data[..data.len().min(MAX_HEAD)];
    head_end(window).unwrap_or(window.len())
}

/// Everything about a flow that does not need the database to work out.
struct PreparedFlow {
    req: PreparedMsg,
    orig_req: Option<PreparedMsg>,
    resp: Option<PreparedMsg>,
    orig_resp: Option<PreparedMsg>,
    mime: Option<String>,
    text: String,
}

fn prepare_flow(f: &NewFlow, key: Option<&ProjectKey>) -> Result<PreparedFlow, StoreError> {
    let parsed_resp = f.response.as_deref().and_then(|r| RawResponse::parse(r).ok());
    let mime = parsed_resp.as_ref().and_then(|r| {
        r.header("content-type").map(|v| {
            String::from_utf8_lossy(v)
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
    });
    Ok(PreparedFlow {
        req: prepare_msg(&f.request, key, f.id, 0)?,
        orig_req: f
            .original_request
            .as_deref()
            .map(|d| prepare_msg(d, key, f.id, 1))
            .transpose()?,
        resp: f
            .response
            .as_deref()
            .map(|d| prepare_msg(d, key, f.id, 2))
            .transpose()?,
        orig_resp: f
            .original_response
            .as_deref()
            .map(|d| prepare_msg(d, key, f.id, 3))
            .transpose()?,
        mime,
        text: if key.is_some() {
            String::new()
        } else {
            index_text(&f.request, parsed_resp.as_ref())
        },
    })
}

/// The columns that say where each of a flow's four messages is: the body's hash, then the head (absent on a
/// flow stored before migration 12, whose blob is the whole message).
const MSG_COLS: &str =
    "req_blob, req_head, orig_req_blob, orig_req_head, resp_blob, resp_head, orig_resp_blob, orig_resp_head";

/// A message's body hash and head, as the columns hold them.
type MsgCols = (Option<Vec<u8>>, Option<Vec<u8>>);

struct MsgRef {
    blob: Vec<u8>,
    head: Option<Vec<u8>>,
    /// Which flow and which of its four messages this is: what a sealed head is bound to.
    flow: FlowId,
    slot: u8,
}

/// A stored head, opened (in an encrypted project) and decompressed.
fn decode_head(m: &MsgRef, h: &[u8], key: Option<&ProjectKey>) -> Result<Vec<u8>, StoreError> {
    match key {
        Some(k) => bounded_decode(
            &k.open(&crypt::aad_head(m.flow, m.slot), h)?,
            MAX_HEAD as u64,
            None,
        ),
        None => bounded_decode(h, MAX_HEAD as u64, None),
    }
}

/// Read the four messages' columns, in request, original request, response, original response order.
fn msg_refs(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<[Option<MsgRef>; 4]> {
    // Every query that reads these starts with the flow's id (SUMMARY_COLS).
    let flow: FlowId = r.get(0)?;
    let one = |i: usize| -> rusqlite::Result<Option<MsgRef>> {
        let blob: Option<Vec<u8>> = r.get(at + 2 * i)?;
        match blob {
            Some(blob) => Ok(Some(MsgRef {
                blob,
                head: r.get(at + 2 * i + 1)?,
                flow,
                slot: i as u8,
            })),
            None => Ok(None),
        }
    };
    Ok([one(0)?, one(1)?, one(2)?, one(3)?])
}

fn get_message(conn: &Connection, m: &MsgRef, key: Option<&ProjectKey>) -> Result<Vec<u8>, StoreError> {
    let (size, data): (i64, Vec<u8>) =
        conn.query_row("SELECT size, data FROM blobs WHERE hash = ?1", [&m.blob], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let size = u64::try_from(size).map_err(|_| StoreError::Untrusted("negative blob size".into()))?;
    let mut out = match &m.head {
        Some(h) => decode_head(m, h, key)?,
        None => Vec::new(),
    };
    let z = match key {
        Some(k) => k.open(&crypt::aad_blob(&m.blob), &data)?,
        None => data,
    };
    out.extend(bounded_decode(
        &z,
        MAX_BLOB.saturating_sub(out.len() as u64),
        Some(size),
    )?);
    Ok(out)
}

// ---- Reading messages in pieces -----------------------------------------------------------------------------

/// The most of a message that is searched for the blank line that ends its head.
const MAX_HEAD: usize = 256 * 1024;

/// Which of a flow's stored messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Which {
    Request = 0,
    OriginalRequest = 1,
    Response = 2,
    OriginalResponse = 3,
}

/// One stored message, opened for reading. Nothing is loaded until it is read, and reading goes through SQLite's
/// incremental blob interface and a streaming decompressor, so memory use does not depend on the message's size.
pub struct Message<'a> {
    conn: &'a Connection,
    rowid: i64,
    /// The decoded head, for a message stored as head and body. `None` for one stored whole.
    head: Option<Vec<u8>>,
    /// Bytes in the whole message (head and body), as recorded.
    pub size: u64,
    /// The project key, in an encrypted project, and the body's name (what its sealed bytes are bound to).
    key: Option<std::sync::Arc<ProjectKey>>,
    hash: Vec<u8>,
}

impl Message<'_> {
    /// A reader over the whole decompressed message. It fails rather than yield more or fewer bytes than the
    /// recorded size, so a corrupt or hostile file cannot make it run on.
    pub fn reader(&self) -> Result<impl Read + '_, StoreError> {
        let blob = self
            .conn
            .blob_open(rusqlite::MAIN_DB, "blobs", "data", self.rowid, true)?;
        let stored: Box<dyn Read + '_> = match &self.key {
            None => Box::new(blob),
            Some(k) => {
                // A sealed body is opened whole (it is one record); what is held is its compressed size.
                let mut sealed = Vec::new();
                blob.take(MAX_BLOB + crypt::OVERHEAD as u64 + 1)
                    .read_to_end(&mut sealed)
                    .map_err(StoreError::Compress)?;
                Box::new(std::io::Cursor::new(
                    k.open(&crypt::aad_blob(&self.hash), &sealed)?,
                ))
            }
        };
        let dec = zstd::stream::read::Decoder::new(stored).map_err(StoreError::Compress)?;
        let head = self.head.as_deref().unwrap_or_default();
        Ok(std::io::Cursor::new(head).chain(SizeChecked {
            inner: dec,
            seen: 0,
            size: self.size - head.len() as u64,
        }))
    }

    /// The head (through its blank line) and the number of bytes it takes. Without a blank line in the first
    /// `MAX_HEAD` bytes, that much (or the whole message, if shorter) counts as the head.
    pub fn head(&self) -> Result<Vec<u8>, StoreError> {
        if let Some(h) = &self.head {
            return Ok(h.clone());
        }
        let mut buf = Vec::new();
        self.reader()?
            .take(MAX_HEAD as u64)
            .read_to_end(&mut buf)
            .map_err(StoreError::Compress)?;
        if let Some(end) = head_end(&buf) {
            buf.truncate(end);
        }
        Ok(buf)
    }

    /// A reader over `len` bytes of the body starting `start` bytes into it (`None` for the rest).
    pub fn body(&self, head_len: u64, start: u64, len: Option<u64>) -> Result<impl Read + '_, StoreError> {
        let mut r = self.reader()?;
        std::io::copy(&mut (&mut r).take(head_len + start), &mut std::io::sink())
            .map_err(StoreError::Compress)?;
        Ok(r.take(len.unwrap_or(u64::MAX)))
    }
}

/// Where the head ends: just past the first blank line.
fn head_end(buf: &[u8]) -> Option<usize> {
    let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

struct SizeChecked<R> {
    inner: R,
    seen: u64,
    size: u64,
}

impl<R: Read> Read for SizeChecked<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let bad = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, why.to_string());
        let room = self.size.saturating_sub(self.seen);
        if room == 0 {
            // Anything left in the stream means the recorded size is wrong.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(bad("decompressed data is larger than recorded")),
            };
        }
        let cap = out.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut out[..cap])?;
        if n == 0 {
            return Err(bad("decompressed data is shorter than recorded"));
        }
        self.seen += n as u64;
        Ok(n)
    }
}

/// The head of one stored message and how big it is, which is all the flow overview needs.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct PartInfo {
    #[serde(with = "bosun_model::b64")]
    #[schema(value_type = String, format = Byte)]
    pub head: Vec<u8>,
    /// The whole message in bytes.
    pub total_len: u64,
    /// The body alone: `total_len` less the head.
    pub body_len: u64,
}

/// A flow without its bodies: its summary, and each stored message's head and size.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct FlowMeta {
    #[serde(flatten)]
    pub summary: FlowSummary,
    pub request: PartInfo,
    pub original_request: Option<PartInfo>,
    pub response: Option<PartInfo>,
    pub original_response: Option<PartInfo>,
    /// The body was larger than the recording limit, so only the start of it is stored.
    pub response_truncated: bool,
}

impl Project {
    /// Run `f` on one of a flow's messages. `None` when the flow has no such message.
    pub fn with_message<T>(
        &self,
        id: FlowId,
        which: Which,
        f: impl FnOnce(Option<&Message<'_>>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let (blob, head) = match which {
            Which::Request => ("req_blob", "req_head"),
            Which::OriginalRequest => ("orig_req_blob", "orig_req_head"),
            Which::Response => ("resp_blob", "resp_head"),
            Which::OriginalResponse => ("orig_resp_blob", "orig_resp_head"),
        };
        let found: Option<MsgCols> = conn
            .query_row(
                &format!("SELECT {blob}, {head} FROM flows WHERE id = ?1"),
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((Some(hash), head)) = found else {
            return f(None);
        };
        let slot = which as u8;
        let msg = open_message(
            &conn,
            &MsgRef {
                blob: hash,
                head,
                flow: id,
                slot,
            },
            key,
        )?;
        f(Some(&msg))
    }

    /// Summary, header blocks and sizes of one flow, without reading any body.
    pub fn flow_meta(&self, id: FlowId) -> Result<Option<FlowMeta>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let sql = format!("SELECT {SUMMARY_COLS}, {MSG_COLS}, resp_truncated FROM flows WHERE id = ?1");
        let row = conn
            .query_row(&sql, [id], |r| {
                Ok((
                    summary_from_row(r)?,
                    msg_refs(r, MSG_AT)?,
                    r.get::<_, bool>(TRUNCATED_AT)?,
                ))
            })
            .optional()?;
        let Some((summary, [req, orig_req, resp, orig_resp], truncated)) = row else {
            return Ok(None);
        };
        let summary = summary.open(key.as_deref())?;
        let part = |m: MsgRef| -> Result<PartInfo, StoreError> {
            let m = open_message(&conn, &m, key.clone())?;
            let head = m.head()?;
            Ok(PartInfo {
                total_len: m.size,
                body_len: m.size - head.len() as u64,
                head,
            })
        };
        let opt = |m: Option<MsgRef>| m.map(part).transpose();
        Ok(Some(FlowMeta {
            request: part(req.ok_or_else(|| StoreError::Untrusted("a flow has no request".into()))?)?,
            original_request: opt(orig_req)?,
            response: opt(resp)?,
            original_response: opt(orig_resp)?,
            response_truncated: truncated,
            summary,
        }))
    }
}

fn open_message<'a>(
    conn: &'a Connection,
    m: &MsgRef,
    key: Option<std::sync::Arc<ProjectKey>>,
) -> Result<Message<'a>, StoreError> {
    let (rowid, size): (i64, i64) =
        conn.query_row("SELECT id, size FROM blobs WHERE hash = ?1", [&m.blob], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let head = m
        .head
        .as_deref()
        .map(|h| decode_head(m, h, key.as_deref()))
        .transpose()?;
    let size = u64::try_from(size)
        .ok()
        .map(|n| n + head.as_ref().map_or(0, |h| h.len() as u64))
        .filter(|n| *n <= MAX_BLOB)
        .ok_or_else(|| StoreError::Untrusted("a stored size is out of range".into()))?;
    Ok(Message {
        conn,
        rowid,
        head,
        size,
        key,
        hash: m.blob.clone(),
    })
}

/// What gets indexed for search: the request (head and text body) and the response (head and decoded text
/// body), capped.
fn index_text(request: &[u8], resp: Option<&RawResponse>) -> String {
    let mut out = String::new();
    let mut push = |bytes: &[u8]| {
        if out.len() < INDEX_TEXT_LIMIT {
            let room = INDEX_TEXT_LIMIT - out.len();
            let s = String::from_utf8_lossy(&bytes[..bytes.len().min(room)]);
            out.push_str(&s);
            out.push('\n');
        }
    };
    match RawRequest::parse(request) {
        Ok(r) => {
            push(format!("{} {} {}\n", r.method, r.target, r.version).as_bytes());
            for (n, v) in &r.headers {
                push(format!("{n}: {}", String::from_utf8_lossy(v)).as_bytes());
            }
            if is_text(r.header_str("content-type")) {
                push(&r.body);
            }
        }
        Err(_) => push(request),
    }
    if let Some(r) = resp {
        push(format!("{} {} {}", r.version, r.status, r.reason).as_bytes());
        for (n, v) in &r.headers {
            push(format!("{n}: {}", String::from_utf8_lossy(v)).as_bytes());
        }
        let ct = r
            .header("content-type")
            .map(|v| String::from_utf8_lossy(v).to_string());
        if is_text(ct.as_deref()) {
            let ce = r
                .header("content-encoding")
                .map(|v| String::from_utf8_lossy(v).to_string());
            match codec::decode(ce.as_deref(), &r.body, INDEX_TEXT_LIMIT) {
                codec::Decoded::Plain => push(&r.body),
                codec::Decoded::Ok { data, .. } => push(&data),
                _ => {}
            }
        }
    }
    out
}

fn is_text(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else { return true };
    let ct = ct.to_ascii_lowercase();
    ct.starts_with("text/")
        || [
            "json",
            "xml",
            "javascript",
            "x-www-form-urlencoded",
            "graphql",
            "yaml",
            "csv",
        ]
        .iter()
        .any(|t| ct.contains(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(p: &Project, host: &str, path: &str, status: u16, body: &str) -> NewFlow {
        NewFlow {
            id: p.next_flow_id(),
            source: FlowSource::Proxy,
            started_ms: 1,
            duration_ms: Some(5),
            ttfb_ms: None,
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
            method: "GET".into(),
            path: path.into(),
            http_version: "HTTP/1.1".into(),
            status: Some(status),
            in_scope: host.ends_with("in.test"),
            edited: false,
            error: None,
            request: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            original_request: None,
            response: Some(
                format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes(),
            ),
            original_response: None,
            response_truncated: false,
        }
    }

    #[test]
    fn reads_go_on_while_the_writer_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let p = std::sync::Arc::new(Project::open(&dir.path().join("p.db")).unwrap());
        let a = flow(&p, "a.in.test", "/one", 200, "first");
        p.write_batch(std::slice::from_ref(&a), &[]).unwrap();

        // Hold the write connection inside an open transaction, as a long recorder batch does.
        let writer = p.db.write();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = p.clone();
        let id = a.id;
        std::thread::spawn(move || {
            let list = reader.list_flows(&FlowFilter::default()).unwrap();
            let one = reader.get_flow(id).unwrap();
            let n = reader.flow_count().unwrap();
            let _ = tx.send((list.len(), one.is_some(), n));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reads must not wait for the writer");
        assert_eq!(got, (1, true, 1));
        writer.execute_batch("ROLLBACK").unwrap();
        drop(writer);

        // And the writer is not held up by an open reader either.
        let r = p.db.read().unwrap();
        let mut stmt = r.prepare("SELECT id FROM flows").unwrap();
        let mut rows = stmt.query([]).unwrap();
        assert!(rows.next().unwrap().is_some());
        let b = flow(&p, "b.in.test", "/two", 200, "second");
        p.write_batch(&[b], &[]).unwrap();
    }

    #[test]
    fn a_batch_with_repeated_bodies_stores_each_body_once() {
        let p = Project::open_in_memory().unwrap();
        let a = flow(&p, "a.in.test", "/x", 200, "same body");
        let mut b = a.clone();
        b.id = p.next_flow_id();
        p.write_batch(&[a, b], &[]).unwrap();
        let n: i64 =
            p.db.read()
                .unwrap()
                .query_row("SELECT count(*) FROM blobs", [], |r| r.get(0))
                .unwrap();
        assert_eq!(n, 2, "one request body and one response body");
    }

    fn big_flow(p: &Project, body: &[u8]) -> NewFlow {
        let mut f = flow(p, "a.in.test", "/big", 200, "");
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(body);
        f.response = Some(resp);
        f
    }

    #[test]
    fn a_large_body_is_read_in_pieces_without_loading_it() {
        let p = Project::open_in_memory().unwrap();
        let body: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let f = big_flow(&p, &body);
        p.write_batch(std::slice::from_ref(&f), &[]).unwrap();

        let meta = p.flow_meta(f.id).unwrap().unwrap();
        let resp = meta.response.unwrap();
        assert!(resp.head.starts_with(b"HTTP/1.1 200 OK\r\n") && resp.head.ends_with(b"\r\n\r\n"));
        assert_eq!(resp.body_len, body.len() as u64);
        assert!(meta.original_response.is_none());

        let head_len = resp.head.len() as u64;
        p.with_message(f.id, Which::Response, |m| {
            let m = m.unwrap();
            let mut got = Vec::new();
            m.body(head_len, 1_000_000, Some(10))
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, &body[1_000_000..1_000_010]);
            let mut tail = Vec::new();
            m.body(head_len, 2_999_990, None)
                .unwrap()
                .read_to_end(&mut tail)
                .unwrap();
            assert_eq!(tail, &body[2_999_990..]);
            Ok(())
        })
        .unwrap();
        // A message the flow does not have.
        p.with_message(f.id, Which::OriginalResponse, |m| {
            assert!(m.is_none());
            Ok(())
        })
        .unwrap();
        assert!(p.flow_meta(9999).unwrap().is_none());
    }

    #[test]
    fn the_streaming_reader_refuses_a_wrong_size_or_a_bomb() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let id = {
            let p = Project::open(&path).unwrap();
            let f = flow(&p, "a.test", "/", 200, "hello");
            p.write_batch(std::slice::from_ref(&f), &[]).unwrap();
            f.id
        };
        let bomb = zstd::encode_all(std::io::repeat(0).take(50 * 1024 * 1024), 3).unwrap();
        raw(&path)
            .execute("UPDATE blobs SET data = ?1, size = 10", [bomb])
            .unwrap();
        let p = Project::open(&path).unwrap();
        let err = p
            .with_message(id, Which::Response, |m| {
                let mut sink = Vec::new();
                m.unwrap()
                    .reader()?
                    .read_to_end(&mut sink)
                    .map_err(StoreError::Compress)?;
                Ok(sink.len())
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::Compress(_)), "{err:?}");
        // Too short for the claim is corruption too.
        let short = zstd::encode_all(&b"hi"[..], 3).unwrap();
        raw(&path)
            .execute("UPDATE blobs SET data = ?1, size = 50", [short])
            .unwrap();
        // The head is on the flow's row, so it is the body read that notices.
        let err = p
            .with_message(id, Which::Response, |m| {
                let mut sink = Vec::new();
                m.unwrap()
                    .reader()?
                    .read_to_end(&mut sink)
                    .map_err(StoreError::Compress)?;
                Ok(sink.len())
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::Compress(_)), "{err:?}");
    }

    #[test]
    fn bodies_are_shared_across_flows_counted_and_old_flows_still_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let old_msg = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold";
        {
            // A v11 file whose one flow holds its response whole, as before migration 12.
            let mut c = Connection::open(&path).unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
            migrate::run(&mut c, &MIGRATIONS[..11]).unwrap();
            let req_plain = b"GET /o HTTP/1.1\r\n\r\n";
            let req = zstd::encode_all(&req_plain[..], 3).unwrap();
            let resp = zstd::encode_all(&old_msg[..], 3).unwrap();
            c.execute(
                "INSERT INTO blobs (hash, size, data) VALUES (x'01', ?1, ?2)",
                params![req_plain.len() as i64, req],
            )
            .unwrap();
            c.execute(
                "INSERT INTO blobs (hash, size, data) VALUES (x'02', ?1, ?2)",
                params![old_msg.len() as i64, resp],
            )
            .unwrap();
            c.execute(
                "INSERT INTO flows (id, source, started_ms, scheme, host, port, method, path, base_path,
                    http_version, request_len, in_scope, edited, req_blob, resp_blob)
                 VALUES (1, 'proxy', 1, 'http', 'a.test', 80, 'GET', '/o', '/o', 'HTTP/1.1', 19, 1, 0, x'01', x'02')",
                [],
            )
            .unwrap();
        }
        let p = Project::open(&path).unwrap();
        let blobs = |p: &Project| -> i64 {
            p.db.read()
                .unwrap()
                .query_row("SELECT count(*) FROM blobs", [], |r| r.get(0))
                .unwrap()
        };
        // The old flow still reads, whole and in pieces.
        assert_eq!(p.get_flow(1).unwrap().unwrap().response.unwrap(), old_msg);
        let meta = p.flow_meta(1).unwrap().unwrap();
        assert_eq!(meta.response.unwrap().body_len, 3);
        // Two new flows with different headers and the same body keep that body once.
        let body = "same script ".repeat(50);
        let (a, b) = (
            flow(&p, "a.test", "/a.js", 200, &body),
            flow(&p, "b.test", "/b.js", 200, &body),
        );
        let (ia, ib) = (a.id, b.id);
        let before = blobs(&p);
        p.write_batch(&[a.clone(), b.clone()], &[]).unwrap();
        // The empty request body is shared too: one new blob for the response body, one for the empty request body.
        assert_eq!(blobs(&p), before + 2);
        let got = p.get_flow(ib).unwrap().unwrap();
        assert_eq!(got.response.as_deref(), b.response.as_deref());
        assert_eq!(got.request, b.request);
        let meta = p.flow_meta(ib).unwrap().unwrap();
        assert_eq!(meta.response.as_ref().unwrap().body_len, body.len() as u64);
        let head = p
            .with_message(ib, Which::Response, |m| m.unwrap().head())
            .unwrap();
        assert_eq!(head, meta.response.unwrap().head);
        assert!(head.starts_with(b"HTTP/1.1 200"));
        // Deleting one flow keeps the shared body; deleting the last one drops it.
        p.delete_flows(&[ia]).unwrap();
        assert_eq!(blobs(&p), before + 2);
        assert_eq!(
            p.get_flow(ib).unwrap().unwrap().response.as_deref(),
            b.response.as_deref()
        );
        p.delete_flows(&[ib]).unwrap();
        assert_eq!(blobs(&p), before);
        // Deleting the migrated flow drops its blobs, which migration 12 counted.
        p.delete_flows(&[1]).unwrap();
        assert_eq!(blobs(&p), 0);
    }

    #[test]
    fn ext_is_the_extension_of_the_last_segment_and_is_indexed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        {
            let mut c = Connection::open(&path).unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
            migrate::run(&mut c, &MIGRATIONS[..10]).unwrap();
            c.execute(
                "INSERT INTO blobs (hash, size, data) VALUES (x'aa', 1, x'00')",
                [],
            )
            .unwrap();
            for (i, bp) in ["/a/App.JS", "/v1.2/users", "/x.tar.gz", "/", "/noext"]
                .iter()
                .enumerate()
            {
                c.execute(
                    "INSERT INTO flows (id, source, started_ms, scheme, host, port, method, path, base_path,
                        http_version, request_len, in_scope, edited, req_blob)
                     VALUES (?1, 'proxy', 1, 'http', 'a.test', 80, 'GET', ?2, ?2, 'HTTP/1.1', 1, 1, 0, x'aa')",
                    params![i as i64 + 1, bp],
                )
                .unwrap();
            }
        }
        let p = Project::open(&path).unwrap();
        let c = Connection::open(&path).unwrap();
        let exts: Vec<String> = c
            .prepare("SELECT ext FROM flows ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(exts, ["js", "", "gz", "", ""]);
        let plan: String = c
            .query_row(
                "EXPLAIN QUERY PLAN SELECT id FROM flows WHERE ext = 'js'",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("flows_ext"), "{plan}");
        drop(p);
    }

    #[test]
    fn a_v1_project_with_flows_moves_to_the_rowid_blob_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        {
            let mut c = Connection::open(&path).unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
            migrate::run(&mut c, &MIGRATIONS[..1]).unwrap();
            let blob = zstd::encode_all(&b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"[..], 3).unwrap();
            c.execute(
                "INSERT INTO blobs (hash, size, data) VALUES (x'aa', 32, ?1)",
                [blob],
            )
            .unwrap();
            c.execute(
                "INSERT INTO flows (id, source, started_ms, scheme, host, port, method, path, base_path,
                    http_version, request_len, in_scope, edited, req_blob)
                 VALUES (1, 'proxy', 1, 'http', 'a.test', 80, 'GET', '/', '/', 'HTTP/1.1', 32, 1, 0, x'aa')",
                [],
            )
            .unwrap();
        }
        let p = Project::open(&path).unwrap();
        let d = p.get_flow(1).unwrap().unwrap();
        assert_eq!(d.request, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
        assert_eq!(p.flow_meta(1).unwrap().unwrap().request.body_len, 0);
        // References still hold: a flow cannot point at a missing blob.
        assert!(
            p.db.write()
                .execute("UPDATE flows SET req_blob = x'bb' WHERE id = 1", [])
                .is_err()
        );
        // And the file as it was before is kept.
        let old = Connection::open(migrate::backup_path(path.to_str().unwrap(), 1)).unwrap();
        let v: i64 = old
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn write_list_filter_get_delete() {
        let p = Project::open_in_memory().unwrap();
        let a = flow(&p, "a.in.test", "/login?x=1", 200, "<p>secret-token-123</p>");
        let b = flow(&p, "b.out.test", "/img/logo.png", 404, "nope");
        let c = flow(&p, "a.in.test", "/login", 302, "same");
        p.write_batch(&[a.clone(), b.clone(), c.clone()], &[]).unwrap();
        assert_eq!(p.flow_count().unwrap(), 3);

        let all = p.list_flows(&FlowFilter::default()).unwrap();
        assert_eq!(
            all.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec![c.id, b.id, a.id]
        );
        assert_eq!(all[0].mime.as_deref(), Some("text/html"));

        let hits = p
            .list_flows(&FlowFilter {
                text: Some("token-123".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, a.id);
        let scoped = p
            .list_flows(&FlowFilter {
                in_scope_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(scoped.len(), 2);
        let no_png = p
            .list_flows(&FlowFilter {
                hide_extensions: Some(vec!["png".into()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(no_png.len(), 2);
        let errs = p
            .list_flows(&FlowFilter {
                status_min: Some(400),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(errs.len(), 1);
        // A quote or SQL in the search box is just text.
        p.list_flows(&FlowFilter {
            text: Some("\"') OR 1=1 --".into()),
            ..Default::default()
        })
        .unwrap();

        let d = p.get_flow(a.id).unwrap().unwrap();
        assert_eq!(d.request, a.request);
        assert_eq!(d.response, a.response);

        let site = p.site_map(Some("a.in.test")).unwrap();
        assert_eq!(site.len(), 1, "query strings collapse into one site-map path");
        assert_eq!(site[0].count, 2);
        assert_eq!(site[0].last_status, Some(302));

        assert!(
            p.set_annotations(a.id, Some(&["auth".into()]), Some("check this"))
                .unwrap()
        );
        let d = p.get_flow(a.id).unwrap().unwrap();
        assert_eq!(d.summary.tags, vec!["auth"]);
        assert_eq!(d.summary.note.as_deref(), Some("check this"));

        assert_eq!(p.delete_flows(&[a.id, b.id]).unwrap(), 2);
        assert!(p.get_flow(a.id).unwrap().is_none());
        assert_eq!(
            p.list_flows(&FlowFilter {
                text: Some("token-123".into()),
                ..Default::default()
            })
            .unwrap()
            .len(),
            0
        );
    }

    #[test]
    fn ids_continue_after_reopen_and_settings_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let id = {
            let p = Project::open(&path).unwrap();
            let f = flow(&p, "x.test", "/", 200, "");
            p.write_batch(std::slice::from_ref(&f), &[]).unwrap();
            p.set_setting("scope", &vec!["a"]).unwrap();
            f.id
        };
        let p = Project::open(&path).unwrap();
        assert!(p.next_flow_id() > id);
        assert_eq!(
            p.setting::<Vec<String>>("scope").unwrap(),
            Some(vec!["a".to_string()])
        );
    }

    #[test]
    fn websocket_messages_round_trip() {
        let p = Project::open_in_memory().unwrap();
        let f = flow(&p, "ws.test", "/socket", 101, "");
        let msg = NewWsMessage {
            flow_id: f.id,
            time_ms: 2,
            direction: Direction::ServerToClient,
            opcode: 1,
            payload: b"{\"hi\":1}".to_vec(),
            truncated: false,
        };
        p.write_batch(
            std::slice::from_ref(&f),
            &[
                msg.clone(),
                NewWsMessage {
                    direction: Direction::ClientToServer,
                    ..msg
                },
            ],
        )
        .unwrap();
        let got = p.ws_messages(f.id, None, 10).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].direction, Direction::ServerToClient);
        assert_eq!(got[1].payload, b"{\"hi\":1}");
        assert_eq!(p.ws_messages(f.id, Some(got[0].id), 10).unwrap().len(), 1);
    }

    fn raw(path: &Path) -> Connection {
        Connection::open(path).unwrap()
    }

    #[test]
    fn a_zstd_bomb_in_a_blob_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let hash = {
            let p = Project::open(&path).unwrap();
            let f = flow(&p, "a.test", "/", 200, "hello");
            let id = f.id;
            p.write_batch(&[f], &[]).unwrap();
            p.get_flow(id).unwrap().unwrap();
            let c = raw(&path);
            c.query_row("SELECT req_blob FROM flows", [], |r| r.get::<_, Vec<u8>>(0))
                .unwrap()
        };
        // 200 MiB of zeros compresses to a few KiB; claim it is small.
        let bomb = zstd::encode_all(std::io::repeat(0).take(200 * 1024 * 1024), 3).unwrap();
        assert!(bomb.len() < 64 * 1024);
        let c = raw(&path);
        c.execute(
            "UPDATE blobs SET data = ?1, size = 10 WHERE hash = ?2",
            params![bomb, hash],
        )
        .unwrap();
        drop(c);
        let p = Project::open(&path).unwrap();
        assert!(matches!(p.get_flow(1).unwrap_err(), StoreError::Compress(_)));
        // Claiming an enormous size is refused before decoding anything.
        raw(&path)
            .execute("UPDATE blobs SET size = 9000000000", [])
            .unwrap();
        assert!(matches!(p.get_flow(1).unwrap_err(), StoreError::Compress(_)));
        // A size that disagrees with the data is corruption too.
        let ok = zstd::encode_all(&b"hello"[..], 3).unwrap();
        raw(&path)
            .execute("UPDATE blobs SET data = ?1, size = 99", [ok])
            .unwrap();
        assert!(matches!(p.get_flow(1).unwrap_err(), StoreError::Compress(_)));
    }

    #[test]
    fn a_zstd_bomb_in_a_websocket_payload_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        {
            let p = Project::open(&path).unwrap();
            let f = flow(&p, "a.test", "/ws", 101, "");
            let id = f.id;
            let m = NewWsMessage {
                flow_id: id,
                time_ms: 1,
                direction: Direction::ClientToServer,
                opcode: 1,
                payload: b"hi".to_vec(),
                truncated: false,
            };
            p.write_batch(&[f], &[m]).unwrap();
        }
        let bomb = zstd::encode_all(std::io::repeat(0).take(64 * 1024 * 1024), 3).unwrap();
        raw(&path)
            .execute("UPDATE ws_messages SET payload = ?1", [bomb])
            .unwrap();
        let p = Project::open(&path).unwrap();
        assert!(matches!(
            p.ws_messages(1, None, 10).unwrap_err(),
            StoreError::Compress(_)
        ));
    }

    #[test]
    fn files_with_extra_triggers_views_or_tables_are_refused() {
        for (n, sql) in [
            (
                "trigger",
                "CREATE TRIGGER t AFTER INSERT ON settings BEGIN DELETE FROM flows; END",
            ),
            ("view", "CREATE VIEW v AS SELECT * FROM settings"),
            ("table", "CREATE TABLE extra (x)"),
            ("index", "CREATE INDEX extra_idx ON settings(value)"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("p.bosun");
            drop(Project::open(&path).unwrap());
            raw(&path).execute_batch(sql).unwrap();
            let err = Project::open(&path).unwrap_err();
            assert!(matches!(err, StoreError::Untrusted(_)), "{n}: {err}");
        }
    }

    #[test]
    fn a_changed_column_is_refused_and_foreign_databases_are_not_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        drop(Project::open(&path).unwrap());
        raw(&path)
            .execute_batch("ALTER TABLE settings ADD COLUMN sneaky TEXT")
            .unwrap();
        assert!(matches!(
            Project::open(&path).unwrap_err(),
            StoreError::Untrusted(_)
        ));
        // Some other application's database (user_version 0, but has tables) is not a project.
        let other = dir.path().join("other.db");
        raw(&other).execute_batch("CREATE TABLE people (name)").unwrap();
        assert!(matches!(
            Project::open(&other).unwrap_err(),
            StoreError::Untrusted(_)
        ));
    }

    #[test]
    fn a_second_open_of_a_locked_project_is_refused_until_the_first_closes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        let first = Project::open(&path).unwrap();
        let err = Project::open(&path).unwrap_err();
        assert!(matches!(err, StoreError::Locked(_)), "{err}");
        // Windows refuses to read a byte-range-locked file, so only elsewhere can the other pid be named.
        #[cfg(unix)]
        assert!(err.to_string().contains(&std::process::id().to_string()), "{err}");
        drop(first);
        Project::open(&path).unwrap();
    }

    /// Run a query line against a project and return the matching paths, newest first.
    fn ask(p: &Project, q: &str) -> Vec<String> {
        let parsed = crate::query::parse(q);
        assert!(parsed.errors.is_empty(), "{q}: {:?}", parsed.errors);
        let list = p
            .list_flows(&FlowFilter {
                query: parsed.expr,
                ..Default::default()
            })
            .unwrap();
        list.into_iter().map(|f| f.path).collect()
    }

    #[test]
    fn the_organizer_keeps_requests_with_a_status_and_a_note() {
        let p = Project::open_in_memory().unwrap();
        let flows: Vec<_> = (0..3)
            .map(|i| flow(&p, "a.test", &format!("/{i}"), 200, "x"))
            .collect();
        p.write_batch(&flows, &[]).unwrap();
        let ids: Vec<_> = flows.iter().map(|f| f.id).collect();
        // Adding twice keeps one item per flow; an unknown flow is not added.
        assert_eq!(p.organizer_add(&[ids[0], ids[1], ids[0], 9999], 5).unwrap(), 2);
        assert_eq!(p.organizer_add(&[ids[0]], 6).unwrap(), 0);
        let list = p.organizer_list().unwrap();
        assert_eq!(
            list.iter().map(|i| i.flow.path.as_str()).collect::<Vec<_>>(),
            ["/1", "/0"]
        );
        assert!(
            list.iter()
                .all(|i| i.status == OrganizerStatus::Todo && i.note.is_empty())
        );
        let id = list[1].id;
        assert!(
            p.organizer_update(id, Some(OrganizerStatus::InProgress), Some("check the cookie"), 9)
                .unwrap()
        );
        assert!(
            !p.organizer_update(12345, Some(OrganizerStatus::Done), None, 9)
                .unwrap()
        );
        let item = &p.organizer_list().unwrap()[1];
        assert_eq!(
            (item.status, item.note.as_str(), item.updated_ms),
            (OrganizerStatus::InProgress, "check the cookie", 9)
        );
        // Deleting the flow takes its item with it; deleting an item leaves the flow.
        p.delete_flows(&[ids[0]]).unwrap();
        assert_eq!(p.organizer_list().unwrap().len(), 1);
        assert!(p.organizer_delete(p.organizer_list().unwrap()[0].id).unwrap());
        assert!(p.organizer_list().unwrap().is_empty());
        assert_eq!(p.summaries(&[ids[1]]).unwrap().len(), 1);
    }

    #[test]
    fn tags_change_in_bulk_without_case_duplicates_and_within_the_cap() {
        let p = Project::open_in_memory().unwrap();
        let flows: Vec<_> = (0..3)
            .map(|i| flow(&p, "a.test", &format!("/{i}"), 200, "x"))
            .collect();
        p.write_batch(&flows, &[]).unwrap();
        let ids: Vec<_> = flows.iter().map(|f| f.id).collect();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(p.change_tags(&ids, &s(&["Review", "review"]), &[], 4).unwrap(), 3);
        let tags = |id| p.summaries(&[id]).unwrap()[0].tags.clone();
        assert_eq!(tags(ids[0]), ["Review"], "one tag, whatever the case");
        // Adding again changes nothing; removing is case-insensitive; the cap holds.
        assert_eq!(p.change_tags(&ids, &s(&["REVIEW"]), &[], 4).unwrap(), 0);
        assert_eq!(
            p.change_tags(&ids[..1], &s(&["a", "b", "c", "d"]), &[], 4)
                .unwrap(),
            1
        );
        assert_eq!(tags(ids[0]), ["Review", "a", "b", "c"]);
        assert_eq!(p.change_tags(&ids, &[], &s(&["review"]), 4).unwrap(), 3);
        assert_eq!(tags(ids[1]), Vec::<String>::new());
        // Ids that do not exist are skipped.
        assert_eq!(p.change_tags(&[9999], &s(&["x"]), &[], 4).unwrap(), 0);
    }

    #[test]
    fn the_query_language_runs_against_the_store() {
        let p = Project::open_in_memory().unwrap();
        let mut a = flow(&p, "a.in.test", "/login", 200, "<p>welcome back</p>");
        a.request = b"GET /login HTTP/1.1\r\nHost: a.in.test\r\nX-Api-Key: k-777\r\n\r\n".to_vec();
        let b = flow(&p, "b.out.test", "/img/logo.png", 404, "nope");
        let mut c = flow(&p, "a.in.test", "/admin", 302, "moved");
        c.method = "POST".into();
        c.started_ms = 10_000_000_000_000;
        let mut d = flow(&p, "c.in.test", "/pending", 0, "");
        d.status = None; // no response yet
        d.response = None;
        p.write_batch(&[a.clone(), b.clone(), c.clone(), d.clone()], &[])
            .unwrap();
        p.set_annotations(a.id, Some(&["Interesting".to_string()]), Some("check this"))
            .unwrap();

        assert_eq!(ask(&p, ""), ["/pending", "/admin", "/img/logo.png", "/login"]);
        assert_eq!(ask(&p, "host:a.in.test"), ["/admin", "/login"]);
        assert_eq!(
            ask(&p, "host:b.out.test,c.in.test"),
            ["/pending", "/img/logo.png"]
        );
        assert_eq!(ask(&p, "method:post"), ["/admin"]);
        assert_eq!(ask(&p, "status:4xx or status:302"), ["/admin", "/img/logo.png"]);
        assert_eq!(ask(&p, "status:>=300"), ["/admin", "/img/logo.png"]);
        assert_eq!(ask(&p, "scope:out"), ["/img/logo.png"]);
        assert_eq!(ask(&p, "-ext:png"), ["/pending", "/admin", "/login"]);
        assert_eq!(ask(&p, "ext:png"), ["/img/logo.png"]);
        // NOT keeps flows that have no status at all.
        assert_eq!(ask(&p, "not status:4xx"), ["/pending", "/admin", "/login"]);
        assert_eq!(ask(&p, "-(host:a.in.test or host:b.out.test)"), ["/pending"]);
        assert_eq!(ask(&p, "welcome"), ["/login"]);
        assert_eq!(ask(&p, "login or moved"), ["/admin", "/login"]);
        assert_eq!(ask(&p, "header:x-api-key"), ["/login"]);
        assert_eq!(ask(&p, "header:x-api-key=k-777"), ["/login"]);
        assert!(ask(&p, "header:x-api-key=other").is_empty());
        assert_eq!(ask(&p, "tag:interesting"), ["/login"]);
        assert_eq!(ask(&p, "has:note"), ["/login"]);
        assert_eq!(ask(&p, "note:check"), ["/login"]);
        assert_eq!(ask(&p, "has:response"), ["/admin", "/img/logo.png", "/login"]);
        assert_eq!(ask(&p, "size:>10"), ["/admin", "/img/logo.png", "/login"]);
        assert!(ask(&p, "size:>1m").is_empty());
        assert_eq!(ask(&p, "source:proxy port:443 scheme:https mime:html").len(), 3);
        assert_eq!(ask(&p, "path:/img"), ["/img/logo.png"]);
        // Time: `c` started far in the future, the rest at the start of 1970.
        assert_eq!(ask(&p, "since:1d"), ["/admin"]);
        assert_eq!(
            ask(&p, "until:2000-01-01"),
            ["/pending", "/img/logo.png", "/login"]
        );
        // Combined with the plain fields.
        let parsed = crate::query::parse("host:a.in.test");
        let list = p
            .list_flows(&FlowFilter {
                query: parsed.expr,
                methods: Some(vec!["GET".into()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn hostile_query_text_cannot_change_the_statement() {
        let p = Project::open_in_memory().unwrap();
        let a = flow(&p, "a.in.test", "/one", 200, "x");
        p.write_batch(std::slice::from_ref(&a), &[]).unwrap();
        for q in [
            "host:\"a'; DROP TABLE flows; --\"",
            "\"') OR 1=1 --\"",
            "tag:\"x') OR ('1'='1\"",
            "header:\"x%_\\\"",
            "note:%",
        ] {
            let parsed = crate::query::parse(q);
            p.list_flows(&FlowFilter {
                query: parsed.expr,
                ..Default::default()
            })
            .unwrap();
        }
        assert_eq!(p.flow_count().unwrap(), 1);
        assert_eq!(ask(&p, "note:%"), Vec::<String>::new());
    }
}
