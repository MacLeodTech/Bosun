//! Sessions and the interactions recorded under them. In memory only: Lookout keeps nothing on disk, and
//! everything here expires.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::config::Limits;
use crate::token::{TOKEN_LEN, looks_like_token, new_token};

/// Milliseconds since the Unix epoch; replaceable in tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    })
}

/// What was observed. Strings are already capped by the listener that built them.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum Detail {
    Dns {
        name: String,
        qtype: String,
    },
    Http {
        tls: bool,
        method: String,
        target: String,
        host: String,
        headers: Vec<(String, String)>,
        body: String,
        body_truncated: bool,
    },
    Smtp {
        helo: String,
        mail_from: String,
        rcpt_to: Vec<String>,
        data: String,
        data_truncated: bool,
    },
}

impl Detail {
    fn approx_bytes(&self) -> usize {
        64 + match self {
            Self::Dns { name, qtype } => name.len() + qtype.len(),
            Self::Http {
                method,
                target,
                host,
                headers,
                body,
                ..
            } => {
                method.len()
                    + target.len()
                    + host.len()
                    + body.len()
                    + headers.iter().map(|(k, v)| k.len() + v.len() + 16).sum::<usize>()
            }
            Self::Smtp {
                helo,
                mail_from,
                rcpt_to,
                data,
                ..
            } => {
                helo.len() + mail_from.len() + data.len() + rcpt_to.iter().map(|r| r.len() + 8).sum::<usize>()
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Interaction {
    /// Increases by one per interaction in a session; a client polls with the last one it has seen.
    pub seq: u64,
    pub at_ms: u64,
    /// The source address, as seen by Lookout.
    pub remote: String,
    #[serde(flatten)]
    pub detail: Detail,
}

struct Session {
    owner: String,
    expires_ms: u64,
    next_seq: u64,
    dropped: u64,
    bytes: usize,
    interactions: VecDeque<(Interaction, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    TooManySessions,
    TooManyForClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    Stored,
    /// The token is not (or no longer) registered.
    NoSession,
    /// Over the byte budget; counted in the session's `dropped`.
    Dropped,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub token: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Poll {
    pub interactions: Vec<Interaction>,
    /// Pass this as `after` next time.
    pub next: u64,
    /// Interactions lost to the caps so far (oldest evicted, or over the byte budget).
    pub dropped: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Stats {
    pub sessions: usize,
    pub stored_bytes: usize,
    pub dropped_total: u64,
}

struct Inner {
    sessions: HashMap<String, Session>,
    bytes: usize,
    dropped_total: u64,
}

pub struct Store {
    limits: Limits,
    clock: Clock,
    inner: Mutex<Inner>,
}

impl Store {
    pub fn new(limits: Limits, clock: Clock) -> Self {
        Self {
            limits,
            clock,
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                bytes: 0,
                dropped_total: 0,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn register(&self, client: &str) -> Result<SessionInfo, RegisterError> {
        let now = (self.clock)();
        let mut g = self.lock();
        if g.sessions.len() >= self.limits.max_sessions {
            return Err(RegisterError::TooManySessions);
        }
        if g.sessions.values().filter(|s| s.owner == client).count() >= self.limits.max_sessions_per_client {
            return Err(RegisterError::TooManyForClient);
        }
        let token = loop {
            let t = new_token();
            if !g.sessions.contains_key(&t) {
                break t;
            }
        };
        let expires_ms = now.saturating_add(self.limits.session_ttl_secs.saturating_mul(1000));
        g.sessions.insert(
            token.clone(),
            Session {
                owner: client.to_string(),
                expires_ms,
                next_seq: 1,
                dropped: 0,
                bytes: 0,
                interactions: VecDeque::new(),
            },
        );
        Ok(SessionInfo {
            token,
            expires_at_ms: expires_ms,
        })
    }

    /// Whether `label` is a live session token. Cheap enough to call for every label of every name.
    pub fn contains(&self, label: &str) -> bool {
        if !looks_like_token(label) {
            return false;
        }
        let now = (self.clock)();
        self.lock()
            .sessions
            .get(label)
            .is_some_and(|s| s.expires_ms > now)
    }

    /// The first label of `name` (a lowercase host name, or a mail domain) under `domain` that is a live token.
    pub fn token_in(&self, name: &str, domain: &str) -> Option<String> {
        let rest = name.strip_suffix(domain)?;
        let rest = rest.strip_suffix('.')?;
        rest.rsplit('.').find(|l| self.contains(l)).map(str::to_string)
    }

    pub fn record(&self, token: &str, remote: String, detail: Detail) -> Recorded {
        let now = (self.clock)();
        let size = detail.approx_bytes() + remote.len();
        let max_per = self.limits.max_interactions_per_session;
        let budget = self.limits.max_stored_bytes;
        let mut g = self.lock();
        let g = &mut *g;
        let Some(s) = g.sessions.get_mut(token).filter(|s| s.expires_ms > now) else {
            return Recorded::NoSession;
        };
        while s.interactions.len() >= max_per {
            if let Some((_, b)) = s.interactions.pop_front() {
                s.bytes -= b;
                g.bytes -= b;
                s.dropped += 1;
                g.dropped_total += 1;
            }
        }
        if g.bytes + size > budget {
            s.dropped += 1;
            g.dropped_total += 1;
            return Recorded::Dropped;
        }
        let seq = s.next_seq;
        s.next_seq += 1;
        s.bytes += size;
        g.bytes += size;
        s.interactions.push_back((
            Interaction {
                seq,
                at_ms: now,
                remote,
                detail,
            },
            size,
        ));
        Recorded::Stored
    }

    /// Interactions with `seq > after`, at most `limit`. `None` when the session does not exist, has expired,
    /// or belongs to another client (the three look the same on purpose).
    pub fn poll(&self, token: &str, client: &str, after: u64, limit: usize) -> Option<Poll> {
        let now = (self.clock)();
        let g = self.lock();
        let s = g
            .sessions
            .get(token)
            .filter(|s| s.owner == client && s.expires_ms > now)?;
        let interactions: Vec<Interaction> = s
            .interactions
            .iter()
            .filter(|(i, _)| i.seq > after)
            .take(limit)
            .map(|(i, _)| i.clone())
            .collect();
        let next = interactions.last().map_or(after, |i| i.seq);
        Some(Poll {
            interactions,
            next,
            dropped: s.dropped,
            expires_at_ms: s.expires_ms,
        })
    }

    pub fn delete(&self, token: &str, client: &str) -> bool {
        let mut g = self.lock();
        if g.sessions.get(token).is_none_or(|s| s.owner != client) {
            return false;
        }
        if let Some(s) = g.sessions.remove(token) {
            g.bytes -= s.bytes;
        }
        true
    }

    /// Remove expired sessions and interactions older than the interaction TTL. Returns how many sessions went.
    pub fn purge(&self) -> usize {
        let now = (self.clock)();
        let keep_from = now.saturating_sub(self.limits.interaction_ttl_secs.saturating_mul(1000));
        let mut g = self.lock();
        let g = &mut *g;
        let before = g.sessions.len();
        g.sessions.retain(|_, s| {
            if s.expires_ms <= now {
                g.bytes -= s.bytes;
                return false;
            }
            while s.interactions.front().is_some_and(|(i, _)| i.at_ms < keep_from) {
                if let Some((_, b)) = s.interactions.pop_front() {
                    s.bytes -= b;
                    g.bytes -= b;
                }
            }
            true
        });
        before - g.sessions.len()
    }

    pub fn stats(&self) -> Stats {
        let g = self.lock();
        Stats {
            sessions: g.sessions.len(),
            stored_bytes: g.bytes,
            dropped_total: g.dropped_total,
        }
    }
}

/// Tokens have a fixed length, so a stray label can be rejected without a lookup.
const _: () = assert!(TOKEN_LEN <= 63);

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn store(limits: Limits) -> (Store, Arc<AtomicU64>) {
        let t = Arc::new(AtomicU64::new(1_000_000));
        let t2 = t.clone();
        (Store::new(limits, Arc::new(move || t2.load(Ordering::SeqCst))), t)
    }

    fn dns(n: &str) -> Detail {
        Detail::Dns {
            name: n.into(),
            qtype: "A".into(),
        }
    }

    #[test]
    fn records_and_polls_with_a_cursor() {
        let (s, _) = store(Limits::default());
        let tok = s.register("alice").unwrap().token;
        assert_eq!(s.record(&tok, "1.2.3.4".into(), dns("a")), Recorded::Stored);
        assert_eq!(s.record(&tok, "1.2.3.4".into(), dns("b")), Recorded::Stored);
        let p = s.poll(&tok, "alice", 0, 10).unwrap();
        assert_eq!(p.interactions.len(), 2);
        assert_eq!(p.next, 2);
        let p = s.poll(&tok, "alice", p.next, 10).unwrap();
        assert!(p.interactions.is_empty());
        assert_eq!(p.next, 2);
        assert_eq!(s.poll(&tok, "alice", 0, 1).unwrap().interactions.len(), 1);
    }

    #[test]
    fn another_client_sees_nothing() {
        let (s, _) = store(Limits::default());
        let tok = s.register("alice").unwrap().token;
        assert!(s.poll(&tok, "bob", 0, 10).is_none());
        assert!(!s.delete(&tok, "bob"));
        assert!(s.delete(&tok, "alice"));
        assert!(s.poll(&tok, "alice", 0, 10).is_none());
        assert_eq!(s.stats().stored_bytes, 0);
    }

    #[test]
    fn unknown_tokens_record_nothing() {
        let (s, _) = store(Limits::default());
        assert_eq!(
            s.record("aaaaaaaaaaaaaaaaaaaaaaaa", "x".into(), dns("a")),
            Recorded::NoSession
        );
        assert!(!s.contains("aaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn finds_the_token_in_any_label() {
        let (s, _) = store(Limits::default());
        let tok = s.register("alice").unwrap().token;
        let d = "oast.example.com";
        assert_eq!(s.token_in(&format!("{tok}.{d}"), d), Some(tok.clone()));
        assert_eq!(s.token_in(&format!("x.y.{tok}.{d}"), d), Some(tok.clone()));
        assert_eq!(s.token_in(&format!("{tok}.x.{d}"), d), Some(tok.clone()));
        assert_eq!(s.token_in(d, d), None);
        assert_eq!(s.token_in(&format!("{tok}.other.test"), d), None);
        assert_eq!(s.token_in(&format!("{tok}{d}"), d), None);
        assert_eq!(s.token_in(&format!("x.{d}"), d), None);
    }

    #[test]
    fn expiry_removes_sessions_and_old_interactions() {
        let limits = Limits {
            session_ttl_secs: 100,
            interaction_ttl_secs: 10,
            ..Limits::default()
        };
        let (s, t) = store(limits);
        let tok = s.register("alice").unwrap().token;
        s.record(&tok, "x".into(), dns("old"));
        t.fetch_add(11_000, Ordering::SeqCst);
        s.record(&tok, "x".into(), dns("new"));
        s.purge();
        let p = s.poll(&tok, "alice", 0, 10).unwrap();
        assert_eq!(p.interactions.len(), 1);
        assert_eq!(p.interactions[0].seq, 2);
        t.fetch_add(100_000, Ordering::SeqCst);
        // Expired sessions stop recording and polling even before the purge runs.
        assert!(!s.contains(&tok));
        assert_eq!(s.record(&tok, "x".into(), dns("late")), Recorded::NoSession);
        assert!(s.poll(&tok, "alice", 0, 10).is_none());
        assert_eq!(s.purge(), 1);
        assert_eq!((s.stats().sessions, s.stats().stored_bytes), (0, 0));
    }

    #[test]
    fn caps_bound_memory() {
        let limits = Limits {
            max_interactions_per_session: 3,
            max_sessions: 2,
            max_sessions_per_client: 1,
            ..Limits::default()
        };
        let (s, _) = store(limits);
        let tok = s.register("alice").unwrap().token;
        assert_eq!(s.register("alice"), Err(RegisterError::TooManyForClient));
        let _ = s.register("bob").unwrap();
        assert_eq!(s.register("carol"), Err(RegisterError::TooManySessions));
        for i in 0..5 {
            s.record(&tok, "x".into(), dns(&i.to_string()));
        }
        let p = s.poll(&tok, "alice", 0, 100).unwrap();
        assert_eq!(p.interactions.len(), 3);
        assert_eq!(p.interactions[0].seq, 3, "the oldest were evicted");
        assert_eq!(p.dropped, 2);
    }

    #[test]
    fn the_byte_budget_drops_new_interactions() {
        let limits = Limits {
            max_stored_bytes: 300,
            ..Limits::default()
        };
        let (s, _) = store(limits);
        let tok = s.register("alice").unwrap().token;
        let mut stored = 0;
        for _ in 0..20 {
            if s.record(&tok, "x".into(), dns("n")) == Recorded::Stored {
                stored += 1;
            }
        }
        assert!(stored > 0 && stored < 20);
        assert!(s.stats().stored_bytes <= 300);
        assert_eq!(s.stats().dropped_total, 20 - stored);
    }
}
