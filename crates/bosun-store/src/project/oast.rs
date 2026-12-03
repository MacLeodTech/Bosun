//! Out-of-band probes and the callbacks they got (WP-59). A probe is a tag put in a payload (by Repeater, Intruder
//! or a scan); a callback is something the OAST server saw for that tag. The tag is what links a callback back to
//! the flow that carried the payload.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::{Project, seal};
use crate::StoreError;

/// Probes and callbacks kept; the oldest go first.
pub const MAX_PROBES: i64 = 200_000;
pub const MAX_CALLBACKS: i64 = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OastProbe {
    pub tag: String,
    /// `repeater`, `intruder`, `scan` or `manual`.
    pub source: String,
    /// The flow that carried the payload, once it is known.
    pub flow_id: Option<i64>,
    /// Where in the request the payload went.
    pub label: String,
    pub created_ms: i64,
}

#[derive(Debug, Clone)]
pub struct NewCallback {
    pub tag: String,
    /// `dns`, `http` or `smtp`.
    pub protocol: String,
    pub name: String,
    pub remote: String,
    pub summary: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OastCallback {
    pub id: i64,
    pub tag: String,
    pub protocol: String,
    pub name: String,
    pub remote: String,
    pub summary: String,
    pub at_ms: i64,
    /// The probe's source and flow, when the probe is known.
    pub source: Option<String>,
    pub flow_id: Option<i64>,
    pub label: Option<String>,
    /// The issue raised for this callback.
    pub issue_id: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct CallbackFilter {
    pub flow_id: Option<i64>,
    pub tag: Option<String>,
    /// Only callbacks with an id above this one.
    pub after: Option<i64>,
    pub limit: Option<u32>,
}

const CB_COLS: &str =
    "c.id, c.tag, c.protocol, c.name, c.remote, c.summary, c.at_ms, p.source, p.flow_id, p.label, c.issue_id";

/// A callback as the row holds it: the remote address and the summary are sealed in an encrypted project.
struct RawCallback {
    cb: OastCallback,
    remote: seal::Cell,
    summary: seal::Cell,
}

impl RawCallback {
    fn open(self, key: Option<&crate::crypt::ProjectKey>) -> Result<OastCallback, StoreError> {
        let mut c = self.cb;
        c.remote = seal::open_text(key, &seal::aad("oast_callbacks.remote", c.id), self.remote)?;
        c.summary = seal::open_text(key, &seal::aad("oast_callbacks.summary", c.id), self.summary)?;
        Ok(c)
    }
}

fn callback(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawCallback> {
    Ok(RawCallback {
        remote: r.get(4)?,
        summary: r.get(5)?,
        cb: OastCallback {
            id: r.get(0)?,
            tag: r.get(1)?,
            protocol: r.get(2)?,
            name: r.get(3)?,
            remote: String::new(),
            summary: String::new(),
            at_ms: r.get(6)?,
            source: r.get(7)?,
            flow_id: r.get(8)?,
            label: r.get(9)?,
            issue_id: r.get(10)?,
        },
    })
}

impl Project {
    /// Record that `tag` was sent in `flow_id`. A second note for the same tag fills in what the first lacked.
    pub fn oast_probe_note(
        &self,
        tag: &str,
        source: &str,
        flow_id: Option<i64>,
        label: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO oast_probes (tag, source, flow_id, label, created_ms) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tag) DO UPDATE SET flow_id = coalesce(excluded.flow_id, flow_id),
                label = CASE WHEN excluded.label = '' THEN label ELSE excluded.label END",
            params![tag, source, flow_id, label, now_ms],
        )?;
        tx.execute(
            "DELETE FROM oast_probes WHERE rowid IN (SELECT rowid FROM oast_probes ORDER BY rowid LIMIT
                max((SELECT count(*) FROM oast_probes) - ?1, 0))",
            [MAX_PROBES],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn oast_probe(&self, tag: &str) -> Result<Option<OastProbe>, StoreError> {
        let conn = self.db.read()?;
        Ok(conn
            .query_row(
                "SELECT tag, source, flow_id, label, created_ms FROM oast_probes WHERE tag = ?1",
                [tag],
                |r| {
                    Ok(OastProbe {
                        tag: r.get(0)?,
                        source: r.get(1)?,
                        flow_id: r.get(2)?,
                        label: r.get(3)?,
                        created_ms: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// Store a callback; returns its id.
    pub fn oast_callback_add(&self, c: &NewCallback) -> Result<i64, StoreError> {
        let crypt = self.crypt_read();
        let key = Self::write_key(&crypt)?;
        let key = key.as_deref();
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO oast_callbacks (tag, protocol, name, remote, summary, at_ms) VALUES (?1, ?2, ?3, '', '', ?4)",
            params![c.tag, c.protocol, c.name, c.at_ms],
        )?;
        let id = tx.last_insert_rowid();
        // The sealed values are bound to the row, so they are written once its id is known.
        tx.execute(
            "UPDATE oast_callbacks SET remote = ?2, summary = ?3 WHERE id = ?1",
            params![
                id,
                seal::seal_text(key, &seal::aad("oast_callbacks.remote", id), &c.remote)?,
                seal::seal_text(key, &seal::aad("oast_callbacks.summary", id), &c.summary)?
            ],
        )?;
        tx.execute(
            "DELETE FROM oast_callbacks WHERE id <= ?1 - ?2",
            params![id, MAX_CALLBACKS],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Callbacks, newest first.
    pub fn oast_callbacks(&self, f: &CallbackFilter) -> Result<Vec<OastCallback>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {CB_COLS} FROM oast_callbacks c LEFT JOIN oast_probes p ON p.tag = c.tag
             WHERE (?1 IS NULL OR p.flow_id = ?1) AND (?2 IS NULL OR c.tag = ?2) AND c.id > ?3
             ORDER BY c.id DESC LIMIT ?4"
        ))?;
        let rows = stmt.query_map(
            params![
                f.flow_id,
                f.tag,
                f.after.unwrap_or(0),
                i64::from(f.limit.unwrap_or(200).min(1000))
            ],
            callback,
        )?;
        rows.map(|r| r?.open(key.as_deref())).collect()
    }

    /// The callbacks of `tag` that no issue was raised for, oldest first.
    pub fn oast_callbacks_without_issue(&self, tag: &str) -> Result<Vec<OastCallback>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {CB_COLS} FROM oast_callbacks c LEFT JOIN oast_probes p ON p.tag = c.tag
             WHERE c.tag = ?1 AND c.issue_id IS NULL ORDER BY c.id"
        ))?;
        let rows = stmt.query_map([tag], callback)?;
        rows.map(|r| r?.open(key.as_deref())).collect()
    }

    /// Say which issue was raised for the callbacks of `tag`.
    pub fn oast_callbacks_set_issue(&self, tag: &str, issue_id: i64) -> Result<(), StoreError> {
        self.db.write().execute(
            "UPDATE oast_callbacks SET issue_id = ?2 WHERE tag = ?1 AND issue_id IS NULL",
            params![tag, issue_id],
        )?;
        Ok(())
    }

    /// How many probes and callbacks there are.
    pub fn oast_counts(&self) -> Result<(i64, i64), StoreError> {
        let conn = self.db.read()?;
        let p = conn.query_row("SELECT count(*) FROM oast_probes", [], |r| r.get(0))?;
        let c = conn.query_row("SELECT count(*) FROM oast_callbacks", [], |r| r.get(0))?;
        Ok((p, c))
    }

    /// The id of the issue with this fingerprint, if there is one.
    pub fn issue_id_by_fingerprint(&self, fingerprint: &str) -> Result<Option<i64>, StoreError> {
        let conn = self.db.read()?;
        Ok(conn
            .query_row(
                "SELECT id FROM issues WHERE fingerprint = ?1",
                [fingerprint],
                |r| r.get(0),
            )
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cb(tag: &str, n: i64) -> NewCallback {
        NewCallback {
            tag: tag.into(),
            protocol: "http".into(),
            name: format!("{tag}.x"),
            remote: "1.2.3.4".into(),
            summary: "GET /".into(),
            at_ms: n,
        }
    }

    #[test]
    fn a_callback_finds_its_flow_through_the_tag() {
        let p = Project::open_in_memory().unwrap();
        p.oast_probe_note("aaa", "repeater", None, "", 1).unwrap();
        let id = p.oast_callback_add(&cb("aaa", 5)).unwrap();
        p.oast_callback_add(&cb("zzz", 6)).unwrap();
        // The flow arrives after the callback did.
        p.oast_probe_note("aaa", "repeater", Some(42), "Host header", 2)
            .unwrap();
        let by_flow = p
            .oast_callbacks(&CallbackFilter {
                flow_id: Some(42),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_flow.len(), 1);
        assert_eq!(by_flow[0].id, id);
        assert_eq!(by_flow[0].source.as_deref(), Some("repeater"));
        assert_eq!(by_flow[0].label.as_deref(), Some("Host header"));
        let all = p.oast_callbacks(&CallbackFilter::default()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].tag, "zzz", "newest first");
        assert_eq!(all[0].flow_id, None, "an unknown probe still lists");
        // A later note without a flow keeps the one it has.
        p.oast_probe_note("aaa", "repeater", None, "", 3).unwrap();
        let probe = p.oast_probe("aaa").unwrap().unwrap();
        assert_eq!((probe.flow_id, probe.label.as_str()), (Some(42), "Host header"));
    }

    #[test]
    fn issues_are_linked_once() {
        let p = Project::open_in_memory().unwrap();
        p.oast_callback_add(&cb("aaa", 1)).unwrap();
        p.oast_callback_add(&cb("aaa", 2)).unwrap();
        assert_eq!(p.oast_callbacks_without_issue("aaa").unwrap().len(), 2);
        p.oast_callbacks_set_issue("aaa", 9).unwrap();
        assert!(p.oast_callbacks_without_issue("aaa").unwrap().is_empty());
        p.oast_callback_add(&cb("aaa", 3)).unwrap();
        assert_eq!(p.oast_callbacks_without_issue("aaa").unwrap().len(), 1);
        assert_eq!(p.oast_counts().unwrap(), (0, 3));
    }

    #[test]
    fn the_list_can_be_paged_and_is_capped() {
        let p = Project::open_in_memory().unwrap();
        for i in 0..5 {
            p.oast_callback_add(&cb("t", i)).unwrap();
        }
        let f = CallbackFilter {
            after: Some(3),
            ..Default::default()
        };
        assert_eq!(p.oast_callbacks(&f).unwrap().len(), 2);
        let f = CallbackFilter {
            limit: Some(1),
            ..Default::default()
        };
        assert_eq!(p.oast_callbacks(&f).unwrap()[0].at_ms, 4);
    }
}
