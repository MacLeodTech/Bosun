//! One OAST session shared by several users (Repeater, Intruder and scans of one project).
//!
//! A [`Session`] keeps a single cursor on the server, so two users polling it would each take the other's hits.
//! The [`Hub`] polls it for everybody, keeps what came back in a short log and hands each user a [`View`] with its
//! own place in that log. An [`Observer`] (the API layer) sees every hit once, and every probe that is sent.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bosun_scope::Gate;

use crate::{BoxFuture, Hit, OastError, Payload, Session};

/// The most hits kept in the log; a view that falls further behind than this misses the oldest.
const MAX_LOG: usize = 5000;
/// Two refreshes closer than this are one.
const MIN_GAP: Duration = Duration::from_millis(200);

/// Told about what the shared session sees. The API layer implements it to match callbacks to flows.
pub trait Observer: Send + Sync {
    /// A probe tag was handed out to `source` (`repeater`, `intruder`, `scan`). Called before the probe is sent, so
    /// it must not wait.
    fn minted(&self, source: &str, tag: &str);
    /// Hits that just came back from the server, each seen once, oldest first.
    fn hits<'a>(&'a self, hits: &'a [Hit]) -> BoxFuture<'a, ()>;
    /// The probe `tag` of `source` was sent in the flow `flow_id`.
    fn note<'a>(&'a self, source: &'a str, tag: &'a str, flow_id: i64, label: &'a str) -> BoxFuture<'a, ()>;
}

struct Log {
    hits: VecDeque<(u64, Hit)>,
    /// The number the next hit gets.
    next: u64,
    last: Option<Instant>,
}

pub struct Hub {
    session: Arc<dyn Session>,
    observer: Arc<dyn Observer>,
    log: tokio::sync::Mutex<Log>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Hub {
    pub fn new(session: Arc<dyn Session>, observer: Arc<dyn Observer>) -> Arc<Self> {
        Arc::new(Self {
            session,
            observer,
            log: tokio::sync::Mutex::new(Log {
                hits: VecDeque::new(),
                next: 0,
                last: None,
            }),
        })
    }

    pub fn session(&self) -> &Arc<dyn Session> {
        &self.session
    }

    /// Ask the server for what is new. Several callers at once take turns; one that comes right after another
    /// gets that one's answer instead of a second request.
    pub async fn refresh(&self, gate: &Gate) -> Result<(), OastError> {
        let mut log = self.log.lock().await;
        if log.last.is_some_and(|t| t.elapsed() < MIN_GAP) {
            return Ok(());
        }
        let hits = self.session.poll(gate).await?;
        log.last = Some(Instant::now());
        if hits.is_empty() {
            return Ok(());
        }
        self.observer.hits(&hits).await;
        for h in hits {
            let n = log.next;
            log.next += 1;
            log.hits.push_back((n, h));
            if log.hits.len() > MAX_LOG {
                log.hits.pop_front();
            }
        }
        Ok(())
    }

    /// A view that starts at the end of the log: it sees only what comes back from now on.
    pub async fn view(self: &Arc<Self>, source: &'static str) -> View {
        let start = self.log.lock().await.next;
        View {
            hub: self.clone(),
            source,
            cursor: tokio::sync::Mutex::new(start),
        }
    }

    pub async fn close(&self, gate: &Gate) {
        self.session.close(gate).await;
    }
}

/// One user's window on a [`Hub`]: a [`Session`] whose `poll` returns what the hub has seen since this view last
/// asked.
pub struct View {
    hub: Arc<Hub>,
    source: &'static str,
    cursor: tokio::sync::Mutex<u64>,
}

impl std::fmt::Debug for View {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("View")
            .field("source", &self.source)
            .field("session", &self.hub.session)
            .finish()
    }
}

impl Session for View {
    fn backend(&self) -> &'static str {
        self.hub.session.backend()
    }
    fn tag_len(&self) -> usize {
        self.hub.session.tag_len()
    }
    fn host_parts(&self) -> (String, String) {
        self.hub.session.host_parts()
    }
    fn payload(&self, tag: &str) -> Payload {
        let p = self.hub.session.payload(tag);
        self.hub.observer.minted(self.source, &p.tag);
        p
    }
    fn poll<'a>(&'a self, gate: &'a Gate) -> BoxFuture<'a, Result<Vec<Hit>, OastError>> {
        Box::pin(async move {
            self.hub.refresh(gate).await?;
            let log = self.hub.log.lock().await;
            let mut cursor = self.cursor.lock().await;
            let out: Vec<Hit> = log
                .hits
                .iter()
                .filter(|(n, _)| *n >= *cursor)
                .map(|(_, h)| h.clone())
                .collect();
            *cursor = log.next;
            Ok(out)
        })
    }
    /// A view never closes the shared session: the project owns it.
    fn close<'a>(&'a self, _gate: &'a Gate) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn note<'a>(&'a self, tag: &'a str, flow_id: i64, label: &'a str) -> BoxFuture<'a, ()> {
        self.hub.observer.note(self.source, tag, flow_id, label)
    }
}
