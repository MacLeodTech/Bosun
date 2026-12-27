//! One browser, started on first use, with a page per task and a cap on pages open at once. When no page has
//! been open for `ttl` the browser is stopped; the next page starts it again.

use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::engine::{Browser, BrowserEngine, BrowserError, BrowserPage, PageSnapshot, RequestPolicy};

type PageOf<E> = <<E as BrowserEngine>::Browser as Browser>::Page;

struct Inner<E: BrowserEngine> {
    engine: E,
    permits: Arc<Semaphore>,
    /// Held across launch and reap, so neither races a page being handed out.
    browser: tokio::sync::Mutex<Option<Arc<E::Browser>>>,
    meta: Mutex<Meta>,
}

struct Meta {
    active: usize,
    last_used: Instant,
}

pub struct Pool<E: BrowserEngine> {
    inner: Arc<Inner<E>>,
}

impl<E: BrowserEngine> Clone for Pool<E> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

/// A page checked out of the pool. Dropping it discards the page and frees its slot.
pub struct PooledPage<E: BrowserEngine> {
    // Declared first so the page is dropped before the slot is given back.
    page: Option<PageOf<E>>,
    inner: Arc<Inner<E>>,
    _permit: OwnedSemaphorePermit,
}

impl<E: BrowserEngine> PooledPage<E> {
    pub async fn navigate(&mut self, url: &str) -> Result<PageSnapshot, BrowserError> {
        match self.page.as_mut() {
            Some(p) => p.navigate(url).await,
            None => Err(BrowserError::Protocol("page already released".into())),
        }
    }
}

impl<E: BrowserEngine> PooledPage<E> {
    /// See [`BrowserPage::trace`].
    pub async fn trace(
        &mut self,
        probe: &crate::domxss::Probe,
        canary: &str,
    ) -> Result<crate::domxss::Trace, BrowserError> {
        match self.page.as_mut() {
            Some(p) => p.trace(probe, canary).await,
            None => Err(BrowserError::Protocol("page already released".into())),
        }
    }
}

impl<E: BrowserEngine> PooledPage<E> {
    /// See [`BrowserPage::fetches`].
    pub async fn fetches(
        &mut self,
        target: &str,
        script: &str,
    ) -> Result<Vec<crate::observe::Observed>, BrowserError> {
        match self.page.as_mut() {
            Some(p) => p.fetches(target, script).await,
            None => Err(BrowserError::Protocol("page already released".into())),
        }
    }
}

impl<E: BrowserEngine> PooledPage<E> {
    /// See [`BrowserPage::login`].
    pub async fn login(
        &mut self,
        url: &str,
        fill: &crate::login::LoginFill,
    ) -> Result<Vec<crate::observe::Observed>, BrowserError> {
        match self.page.as_mut() {
            Some(p) => p.login(url, fill).await,
            None => Err(BrowserError::Protocol("page already released".into())),
        }
    }
}

impl<E: BrowserEngine> PooledPage<E> {
    /// See [`BrowserPage::set_headers`].
    pub async fn set_headers(&mut self, url: &str, headers: &[(String, String)]) -> Result<(), BrowserError> {
        match self.page.as_mut() {
            Some(p) => p.set_headers(url, headers).await,
            None => Err(BrowserError::Protocol("page already released".into())),
        }
    }
}

impl<E: BrowserEngine> PooledPage<E> {
    /// See [`BrowserPage::submit_forms`].
    pub async fn submit_forms(
        &mut self,
        url: &str,
        memory: &crate::clicks::ClickMemory,
    ) -> Result<Vec<crate::observe::Observed>, BrowserError> {
        match self.page.as_mut() {
            Some(p) => p.submit_forms(url, memory).await,
            None => Err(BrowserError::Protocol("page already released".into())),
        }
    }
}

impl<E: BrowserEngine> Drop for PooledPage<E> {
    fn drop(&mut self) {
        drop(self.page.take());
        let mut m = self.inner.meta.lock().unwrap_or_else(|e| e.into_inner());
        m.active = m.active.saturating_sub(1);
        m.last_used = Instant::now();
    }
}

impl<E: BrowserEngine> Pool<E> {
    /// At most `max_pages` (at least 1) pages open at once.
    pub fn new(engine: E, max_pages: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                engine,
                permits: Arc::new(Semaphore::new(max_pages.max(1))),
                browser: tokio::sync::Mutex::new(None),
                meta: Mutex::new(Meta {
                    active: 0,
                    last_used: Instant::now(),
                }),
            }),
        }
    }

    /// A new isolated page, waiting for a free slot and starting the browser if it is not running.
    pub async fn page(&self, policy: Arc<dyn RequestPolicy>) -> Result<PooledPage<E>, BrowserError> {
        let permit = self
            .inner
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BrowserError::Launch("the pool is closed".into()))?;
        let browser = {
            let mut slot = self.inner.browser.lock().await;
            if slot.is_none() {
                *slot = Some(Arc::new(self.inner.engine.launch().await?));
            }
            self.inner.meta.lock().unwrap_or_else(|e| e.into_inner()).active += 1;
            slot.clone()
        };
        // `slot` was just filled, so this is always `Some`.
        let guard = |inner: &Arc<Inner<E>>| {
            let mut m = inner.meta.lock().unwrap_or_else(|e| e.into_inner());
            m.active = m.active.saturating_sub(1);
            m.last_used = Instant::now();
        };
        let Some(browser) = browser else {
            guard(&self.inner);
            return Err(BrowserError::Launch("no browser".into()));
        };
        match browser.new_page(policy).await {
            Ok(page) => Ok(PooledPage {
                page: Some(page),
                inner: self.inner.clone(),
                _permit: permit,
            }),
            Err(e) => {
                guard(&self.inner);
                Err(e)
            }
        }
    }

    pub fn running(&self) -> bool {
        self.inner.browser.try_lock().map(|b| b.is_some()).unwrap_or(true)
    }

    /// Stop the browser if no page is open and none has been for `ttl` as of `now`. True if it was stopped.
    pub async fn reap_idle_at(&self, now: Instant, ttl: Duration) -> bool {
        let mut slot = self.inner.browser.lock().await;
        if slot.is_none() {
            return false;
        }
        let idle = {
            let m = self.inner.meta.lock().unwrap_or_else(|e| e.into_inner());
            m.active == 0 && now.saturating_duration_since(m.last_used) >= ttl
        };
        if !idle {
            return false;
        }
        if let Some(b) = slot.take() {
            b.close().await;
        }
        true
    }

    /// Stop the browser now, whatever is open.
    pub async fn shutdown(&self) {
        self.inner.permits.close();
        if let Some(b) = self.inner.browser.lock().await.take() {
            b.close().await;
        }
    }

    /// A task that checks for idleness every `ttl / 2` and ends when the pool is gone.
    pub fn spawn_reaper(&self, ttl: Duration) -> tokio::task::JoinHandle<()> {
        let weak: Weak<Inner<E>> = Arc::downgrade(&self.inner);
        let tick = (ttl / 2).max(Duration::from_millis(10));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                let Some(inner) = weak.upgrade() else { return };
                Pool { inner }.reap_idle_at(Instant::now(), ttl).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockEngine, MockPage};

    struct Open;
    impl RequestPolicy for Open {
        fn check(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
    }

    fn engine() -> MockEngine {
        MockEngine::new([("http://a.test/".to_string(), MockPage::default())])
    }

    #[tokio::test]
    async fn starts_on_demand_and_stops_when_idle() {
        let e = engine();
        let pool = Pool::new(e.clone(), 2);
        assert_eq!(e.launches(), 0);
        assert!(!pool.running());

        let mut p = pool.page(Arc::new(Open)).await.unwrap();
        p.navigate("http://a.test/").await.unwrap();
        assert_eq!(e.launches(), 1);

        // A page is open: not idle, however late it is.
        let later = Instant::now() + Duration::from_secs(3600);
        assert!(!pool.reap_idle_at(later, Duration::from_secs(60)).await);
        drop(p);
        // Just closed: not idle for long enough yet.
        assert!(!pool.reap_idle_at(Instant::now(), Duration::from_secs(60)).await);
        assert!(pool.reap_idle_at(later, Duration::from_secs(60)).await);
        assert_eq!(e.closes(), 1);
        assert!(!pool.running());

        // The next page starts a new browser.
        let _p = pool.page(Arc::new(Open)).await.unwrap();
        assert_eq!(e.launches(), 2);
    }

    #[tokio::test]
    async fn caps_open_pages() {
        let e = engine();
        let pool = Pool::new(e.clone(), 2);
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                let mut p = pool.page(Arc::new(Open)).await.unwrap();
                p.navigate("http://a.test/").await.unwrap();
                tokio::task::yield_now().await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert!(e.max_open_pages() <= 2);
        assert_eq!(e.launches(), 1);
    }

    #[tokio::test]
    async fn reaper_stops_idle_browser() {
        let e = engine();
        let pool = Pool::new(e.clone(), 1);
        drop(pool.page(Arc::new(Open)).await.unwrap());
        let h = pool.spawn_reaper(Duration::from_millis(40));
        for _ in 0..100 {
            if e.closes() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(e.closes(), 1);
        h.abort();
    }

    #[tokio::test]
    async fn shutdown_refuses_new_pages() {
        let e = engine();
        let pool = Pool::new(e.clone(), 1);
        drop(pool.page(Arc::new(Open)).await.unwrap());
        pool.shutdown().await;
        assert_eq!(e.closes(), 1);
        assert!(pool.page(Arc::new(Open)).await.is_err());
    }
}
