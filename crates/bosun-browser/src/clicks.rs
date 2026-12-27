//! What a crawl remembers about the buttons it has clicked, so that one which does nothing new (a menu in a toolbar
//! that every page has) is not clicked on every page.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use bosun_crawl::parse_url;

use crate::observe::Observed;

/// A button is left alone once it has been clicked on this many pages in a row without sending anything new.
pub const SILENT_PAGES: usize = 2;

/// Buttons and requests remembered, at most: both are named by the target.
const MAX_REMEMBERED: usize = 20_000;

/// What tells one request from another in a crawl: the method, the path and the names in the query. Only what a
/// script sent has one (values change from load to load, and documents and files are not calls).
pub fn call_key(o: &Observed) -> Option<String> {
    if !matches!(o.resource.as_str(), "XHR" | "Fetch") {
        return None;
    }
    let u = parse_url(&o.url)?;
    let (path, query) = u.path.split_once('?').unwrap_or((&u.path, ""));
    let mut names: Vec<&str> = query
        .split('&')
        .map(|p| p.split('=').next().unwrap_or(""))
        .collect();
    names.sort_unstable();
    Some(format!(
        "{} {}{path}?{}",
        o.method,
        u.authority(),
        names.join("&")
    ))
}

#[derive(Debug, Default)]
struct Inner {
    /// Each button's pages on which it sent nothing new, since the last time it did.
    silent: HashMap<String, HashSet<String>>,
    calls: HashSet<String>,
}

/// Shared by the pages of one crawl.
#[derive(Debug, Clone, Default)]
pub struct ClickMemory(Arc<Mutex<Inner>>);

impl ClickMemory {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether clicking `button` again may still tell the crawl something.
    pub fn wanted(&self, button: &str) -> bool {
        self.inner()
            .silent
            .get(button)
            .is_none_or(|pages| pages.len() < SILENT_PAGES)
    }

    /// Note requests the crawl has seen other than through a click (a page load, a submitted form).
    pub fn learn(&self, sent: &[Observed]) {
        self.inner().learn(sent);
    }

    /// Note what a click on `button`, on `page`, sent.
    pub fn clicked(&self, button: &str, page: &str, sent: &[Observed]) {
        let mut m = self.inner();
        if m.learn(sent) {
            m.silent.remove(button);
        } else if m.silent.len() < MAX_REMEMBERED || m.silent.contains_key(button) {
            let pages = m.silent.entry(button.to_string()).or_default();
            if pages.len() < SILENT_PAGES {
                pages.insert(page.to_string());
            }
        }
    }
}

impl Inner {
    /// Remember these requests, and say whether any was not remembered yet.
    fn learn(&mut self, sent: &[Observed]) -> bool {
        let mut new = false;
        for key in sent.iter().filter_map(call_key) {
            if self.calls.len() < MAX_REMEMBERED {
                new |= self.calls.insert(key);
            }
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xhr(method: &str, url: &str) -> Observed {
        Observed {
            method: method.into(),
            url: url.into(),
            resource: "XHR".into(),
            ..Observed::default()
        }
    }

    #[test]
    fn a_button_is_left_alone_after_two_pages_where_it_sent_nothing() {
        let m = ClickMemory::default();
        assert!(m.wanted("menu"));
        m.clicked("menu", "/a", &[]);
        assert!(m.wanted("menu"));
        // Several of the same button on one page are one page.
        m.clicked("menu", "/a", &[]);
        assert!(m.wanted("menu"));
        m.clicked("menu", "/b", &[]);
        assert!(!m.wanted("menu"));
        assert!(m.wanted("another"));
    }

    #[test]
    fn a_request_not_seen_before_starts_the_count_again() {
        let m = ClickMemory::default();
        m.clicked("add", "/a", &[]);
        m.clicked("add", "/b", &[xhr("GET", "http://a.test/item/1")]);
        m.clicked("add", "/c", &[]);
        assert!(m.wanted("add"));
        m.clicked("add", "/d", &[xhr("GET", "http://a.test/item/1")]);
        assert!(!m.wanted("add"));
    }

    #[test]
    fn what_the_crawl_already_saw_and_new_values_are_not_new() {
        let m = ClickMemory::default();
        m.learn(&[xhr("GET", "http://a.test/search?q=a")]);
        m.clicked("home", "/a", &[xhr("GET", "http://a.test/search?q=b")]);
        // A picture is not a call.
        let image = Observed {
            resource: "Image".into(),
            ..xhr("GET", "http://a.test/new.png")
        };
        m.clicked("home", "/b", &[image]);
        assert!(!m.wanted("home"));
    }
}
