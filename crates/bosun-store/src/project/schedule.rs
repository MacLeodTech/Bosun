//! Scheduled scans and the record of finished scans. A schedule holds a scan request (sealed with the data key by the
//! API layer, because it may name vault entries) and how often to run it. A run is the findings of one finished scan,
//! kept so two runs can be compared after a restart.

use rusqlite::{OptionalExtension, params};

use super::{Project, seal};
use crate::StoreError;

/// Schedules a project may hold.
pub const MAX_SCHEDULES: i64 = 50;
/// Runs kept; the oldest go first.
pub const MAX_RUNS: i64 = 200;

#[derive(Debug, Clone)]
pub struct Schedule {
    pub id: i64,
    pub name: String,
    pub every_secs: i64,
    pub enabled: bool,
    pub next_ms: i64,
    pub last_ms: Option<i64>,
    pub sealed: Vec<u8>,
    /// A cron expression (UTC) when the schedule runs at clock times; then `every_secs` is 0.
    pub cron: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScanRun {
    pub id: i64,
    pub scan_id: i64,
    pub schedule_id: Option<i64>,
    pub created_ms: i64,
    pub state: String,
    /// JSON array of the findings (check, title, severity, url, point).
    pub findings: String,
}

fn schedule_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<Schedule> {
    Ok(Schedule {
        id: r.get(0)?,
        name: r.get(1)?,
        every_secs: r.get(2)?,
        enabled: r.get::<_, i64>(3)? != 0,
        next_ms: r.get(4)?,
        last_ms: r.get(5)?,
        sealed: r.get(6)?,
        cron: r.get(7)?,
    })
}

const SCHEDULE_COLS: &str = "id, name, every_secs, enabled, next_ms, last_ms, sealed, cron";

impl Project {
    /// Add a schedule. `seal` gets the new row's id (so the ciphertext is bound to it) and returns the sealed request.
    pub fn schedule_add(
        &self,
        name: &str,
        every_secs: i64,
        cron: Option<&str>,
        first_ms: i64,
        seal: impl FnOnce(i64) -> Result<Vec<u8>, StoreError>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        let n: i64 = tx.query_row("SELECT count(*) FROM scan_schedules", [], |r| r.get(0))?;
        if n >= MAX_SCHEDULES {
            return Err(StoreError::Conflict(format!(
                "at most {MAX_SCHEDULES} scan schedules"
            )));
        }
        tx.execute(
            "INSERT INTO scan_schedules (name, every_secs, next_ms, sealed, cron) VALUES (?1, ?2, ?3, x'', ?4)",
            params![name, every_secs, first_ms, cron],
        )?;
        let id = tx.last_insert_rowid();
        let sealed = seal(id)?;
        tx.execute(
            "UPDATE scan_schedules SET sealed = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn schedule_list(&self) -> Result<Vec<Schedule>, StoreError> {
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(&format!("SELECT {SCHEDULE_COLS} FROM scan_schedules ORDER BY id"))?;
        let rows = stmt.query_map([], schedule_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn schedule_get(&self, id: i64) -> Result<Option<Schedule>, StoreError> {
        let conn = self.db.read()?;
        Ok(conn
            .query_row(
                &format!("SELECT {SCHEDULE_COLS} FROM scan_schedules WHERE id = ?1"),
                [id],
                schedule_of,
            )
            .optional()?)
    }

    /// Enabled schedules whose time has come, oldest due first.
    pub fn schedule_due(&self, now_ms: i64) -> Result<Vec<Schedule>, StoreError> {
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {SCHEDULE_COLS} FROM scan_schedules WHERE enabled = 1 AND next_ms <= ?1 ORDER BY next_ms, id"
        ))?;
        let rows = stmt.query_map([now_ms], schedule_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// A run began: remember when, and set the next time (the caller works it out from now: an interval after it, or
    /// the next cron time after it, so a server that was off does not catch up with a burst of runs).
    pub fn schedule_ran(&self, id: i64, now_ms: i64, next_ms: i64) -> Result<(), StoreError> {
        self.db.write().execute(
            "UPDATE scan_schedules SET last_ms = ?2, next_ms = ?3 WHERE id = ?1",
            params![id, now_ms, next_ms],
        )?;
        Ok(())
    }

    /// Switch a schedule on or off. Switching on sets the next run to `next_ms` (the caller works it out).
    pub fn schedule_set_enabled(&self, id: i64, enabled: bool, next_ms: i64) -> Result<bool, StoreError> {
        let n = self.db.write().execute(
            "UPDATE scan_schedules SET enabled = ?2, next_ms = CASE WHEN ?2 = 1 THEN ?3 ELSE next_ms END WHERE id = ?1",
            params![id, i64::from(enabled), next_ms],
        )?;
        Ok(n > 0)
    }

    pub fn schedule_remove(&self, id: i64) -> Result<bool, StoreError> {
        let n = self
            .db
            .write()
            .execute("DELETE FROM scan_schedules WHERE id = ?1", [id])?;
        Ok(n > 0)
    }

    /// Record a finished scan.
    pub fn scan_run_add(
        &self,
        scan_id: i64,
        schedule_id: Option<i64>,
        now_ms: i64,
        state: &str,
        findings: &str,
    ) -> Result<i64, StoreError> {
        let crypt = self.crypt_read();
        let key = Self::write_key(&crypt)?;
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO scan_runs (scan_id, schedule_id, created_ms, state, findings) VALUES (?1, ?2, ?3, ?4, '')",
            params![scan_id, schedule_id, now_ms, state],
        )?;
        let id = tx.last_insert_rowid();
        // The findings are bound to the row, so they are written once its id is known.
        tx.execute(
            "UPDATE scan_runs SET findings = ?2 WHERE id = ?1",
            params![
                id,
                seal::seal_text(key.as_deref(), &seal::aad("scan_runs.findings", id), findings)?
            ],
        )?;
        tx.execute(
            "DELETE FROM scan_runs WHERE id <= (SELECT id FROM scan_runs ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            [MAX_RUNS],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Newest first; `schedule` narrows to one schedule's runs.
    pub fn scan_run_list(&self, schedule: Option<i64>, limit: i64) -> Result<Vec<ScanRun>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, schedule_id, created_ms, state, findings FROM scan_runs \
             WHERE (?1 IS NULL OR schedule_id = ?1) ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![schedule, limit], run_of)?;
        rows.map(|r| r?.open(key.as_deref())).collect()
    }

    pub fn scan_run_get(&self, id: i64) -> Result<Option<ScanRun>, StoreError> {
        let key = self.read_key()?;
        let conn = self.db.read()?;
        conn.query_row(
            "SELECT id, scan_id, schedule_id, created_ms, state, findings FROM scan_runs WHERE id = ?1",
            [id],
            run_of,
        )
        .optional()?
        .map(|r| r.open(key.as_deref()))
        .transpose()
    }
}

/// A run as the row holds it: the findings are sealed in an encrypted project.
struct RawRun {
    run: ScanRun,
    findings: seal::Cell,
}

impl RawRun {
    fn open(self, key: Option<&crate::crypt::ProjectKey>) -> Result<ScanRun, StoreError> {
        let mut run = self.run;
        run.findings = seal::open_text(key, &seal::aad("scan_runs.findings", run.id), self.findings)?;
        Ok(run)
    }
}

fn run_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRun> {
    Ok(RawRun {
        findings: r.get(5)?,
        run: ScanRun {
            id: r.get(0)?,
            scan_id: r.get(1)?,
            schedule_id: r.get(2)?,
            created_ms: r.get(3)?,
            state: r.get(4)?,
            findings: String::new(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_are_bound_to_their_id_due_by_time_and_do_not_catch_up() {
        let p = Project::open_in_memory().unwrap();
        let a = p
            .schedule_add("nightly", 3600, None, 1_000, |id| {
                Ok(format!("sealed-{id}").into_bytes())
            })
            .unwrap();
        let b = p
            .schedule_add("weekly", 7200, None, 9_000_000, |_| Ok(vec![1]))
            .unwrap();
        assert_eq!(
            p.schedule_get(a).unwrap().unwrap().sealed,
            format!("sealed-{a}").into_bytes()
        );
        assert_eq!(
            p.schedule_due(5_000)
                .unwrap()
                .iter()
                .map(|s| s.id)
                .collect::<Vec<_>>(),
            [a]
        );
        // The server was off for a day: one run is due, and the next is an interval after now.
        let now = 86_400_000;
        assert_eq!(p.schedule_due(now).unwrap().len(), 2);
        p.schedule_ran(a, now, now + 3_600_000).unwrap();
        let s = p.schedule_get(a).unwrap().unwrap();
        assert_eq!((s.last_ms, s.next_ms), (Some(now), now + 3_600_000));
        assert_eq!(
            p.schedule_due(now)
                .unwrap()
                .iter()
                .map(|s| s.id)
                .collect::<Vec<_>>(),
            [b]
        );
        // Off means never due; on again waits a full interval.
        assert!(p.schedule_set_enabled(b, false, 0).unwrap());
        assert!(p.schedule_due(i64::MAX / 2).unwrap().iter().all(|s| s.id != b));
        assert!(p.schedule_set_enabled(b, true, now + 7_200_000).unwrap());
        assert_eq!(p.schedule_get(b).unwrap().unwrap().next_ms, now + 7_200_000);
        assert!(p.schedule_remove(b).unwrap() && !p.schedule_remove(b).unwrap());
        // A failed seal leaves no row; the count is capped.
        assert!(
            p.schedule_add("x", 60, None, 0, |_| Err(StoreError::Locked("x".into())))
                .is_err()
        );
        for _ in 0..MAX_SCHEDULES - 1 {
            p.schedule_add("x", 60, None, 0, |_| Ok(vec![1])).unwrap();
        }
        assert!(matches!(
            p.schedule_add("x", 60, None, 0, |_| Ok(vec![1])),
            Err(StoreError::Conflict(_))
        ));
    }

    #[test]
    fn schedules_and_runs_survive_closing_and_reopening_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bosun");
        {
            let p = Project::open(&path).unwrap();
            p.schedule_add("nightly", 3600, Some("0 3 * * *"), 5_000, |_| {
                Ok(b"sealed".to_vec())
            })
            .unwrap();
            p.scan_run_add(4, Some(1), 10, "done", "[]").unwrap();
        }
        let p = Project::open(&path).unwrap();
        let s = p.schedule_list().unwrap();
        assert_eq!((s.len(), s[0].name.as_str(), s[0].next_ms), (1, "nightly", 5_000));
        assert_eq!(s[0].cron.as_deref(), Some("0 3 * * *"));
        assert_eq!(p.schedule_due(5_000).unwrap().len(), 1);
        assert_eq!(p.scan_run_list(Some(1), 5).unwrap().len(), 1);
    }

    #[test]
    fn runs_are_listed_newest_first_by_schedule_and_the_oldest_are_dropped() {
        let p = Project::open_in_memory().unwrap();
        let r1 = p.scan_run_add(1, Some(7), 10, "done", "[]").unwrap();
        let r2 = p.scan_run_add(2, None, 20, "done", "[1]").unwrap();
        let r3 = p.scan_run_add(3, Some(7), 30, "stopped", "[]").unwrap();
        let all: Vec<_> = p.scan_run_list(None, 10).unwrap().iter().map(|r| r.id).collect();
        assert_eq!(all, [r3, r2, r1]);
        let seven: Vec<_> = p
            .scan_run_list(Some(7), 10)
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(seven, [r3, r1]);
        assert_eq!(p.scan_run_get(r2).unwrap().unwrap().findings, "[1]");
        for i in 0..MAX_RUNS + 5 {
            p.scan_run_add(i, None, i, "done", "[]").unwrap();
        }
        assert_eq!(p.scan_run_list(None, 1000).unwrap().len() as i64, MAX_RUNS);
        assert!(p.scan_run_get(r1).unwrap().is_none());
    }
}
