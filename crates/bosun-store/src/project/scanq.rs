//! The scan queue: active scans that were accepted and have not ended. The request (targets, options and the login
//! macro, which may name vault entries) is sealed with the data key by the API layer before it gets here, so the
//! project file holds ciphertext only. A row is added when a scan is accepted, marked running when it starts and
//! removed when it ends, so after a restart what is left is the work that was waiting (or was cut off).

use rusqlite::params;

use super::Project;
use crate::StoreError;

/// Scans that may be waiting or running at once.
pub const MAX_QUEUED_SCANS: i64 = 50;

#[derive(Debug, Clone)]
pub struct QueuedScan {
    pub id: i64,
    pub created_ms: i64,
    /// It had started when the server last stopped (so it was cut off).
    pub running: bool,
    pub sealed: Vec<u8>,
}

impl Project {
    /// Add a scan. `seal` gets the new row's id (so the ciphertext can be bound to it) and returns the sealed request.
    pub fn scan_queue_add(
        &self,
        now_ms: i64,
        seal: impl FnOnce(i64) -> Result<Vec<u8>, StoreError>,
    ) -> Result<i64, StoreError> {
        let mut conn = self.db.write();
        let tx = conn.transaction()?;
        let n: i64 = tx.query_row("SELECT count(*) FROM scan_queue", [], |r| r.get(0))?;
        if n >= MAX_QUEUED_SCANS {
            return Err(StoreError::Conflict(format!(
                "at most {MAX_QUEUED_SCANS} scans may be waiting or running"
            )));
        }
        tx.execute(
            "INSERT INTO scan_queue (created_ms, running, sealed) VALUES (?1, 0, x'')",
            [now_ms],
        )?;
        let id = tx.last_insert_rowid();
        let sealed = seal(id)?;
        tx.execute(
            "UPDATE scan_queue SET sealed = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn scan_queue_mark_running(&self, id: i64) -> Result<(), StoreError> {
        self.db
            .write()
            .execute("UPDATE scan_queue SET running = 1 WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn scan_queue_remove(&self, id: i64) -> Result<(), StoreError> {
        self.db
            .write()
            .execute("DELETE FROM scan_queue WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Every row, oldest first.
    pub fn scan_queue_list(&self) -> Result<Vec<QueuedScan>, StoreError> {
        let conn = self.db.read()?;
        let mut stmt = conn.prepare("SELECT id, created_ms, running, sealed FROM scan_queue ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok(QueuedScan {
                id: r.get(0)?,
                created_ms: r.get(1)?,
                running: r.get::<_, i64>(2)? != 0,
                sealed: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_bound_to_their_id_marked_and_removed_and_capped() {
        let p = Project::open_in_memory().unwrap();
        let a = p
            .scan_queue_add(1, |id| Ok(format!("sealed-{id}").into_bytes()))
            .unwrap();
        let b = p.scan_queue_add(2, |_| Ok(vec![9])).unwrap();
        assert!(b > a);
        p.scan_queue_mark_running(a).unwrap();
        let l = p.scan_queue_list().unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].sealed, format!("sealed-{a}").into_bytes());
        assert!(l[0].running && !l[1].running);
        p.scan_queue_remove(a).unwrap();
        assert_eq!(p.scan_queue_list().unwrap().len(), 1);
        // A failed seal leaves no row behind.
        assert!(
            p.scan_queue_add(3, |_| Err(StoreError::Locked("x".into())))
                .is_err()
        );
        assert_eq!(p.scan_queue_list().unwrap().len(), 1);
        // Ids are not reused.
        let c = p.scan_queue_add(4, |_| Ok(vec![1])).unwrap();
        assert!(c > b);
        for _ in 0..MAX_QUEUED_SCANS - 2 {
            p.scan_queue_add(5, |_| Ok(vec![1])).unwrap();
        }
        assert!(matches!(
            p.scan_queue_add(6, |_| Ok(vec![1])),
            Err(StoreError::Conflict(_))
        ));
    }
}
