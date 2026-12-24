//! Keeping a crawl from going round in circles or through a catalog one page at a time.
//!
//! [`is_loop`] spots addresses that a link generator or a relative-link mistake keeps making longer
//! (`/cal/next/cal/next/cal/next`, a calendar that always has a next month inside a path). [`shape_key`] names the page a URL is an
//! instance of (`/product/{id}`), so a crawl can stop after [`MAX_PER_SHAPE`] pages of one shape.

use bosun_http::redirect::Url;

/// Pages of one shape fetched before the rest of that shape are left alone. The scan tests a few of each shape
/// anyway, and a crawl of a million products would never end.
pub const MAX_PER_SHAPE: u32 = 30;

/// A path this deep, or a query this long, is a link generator at work, not a site's design.
const MAX_SEGMENTS: usize = 16;
const MAX_QUERY: usize = 1500;

fn is_id(seg: &str) -> bool {
    !seg.is_empty()
        && (seg.bytes().all(|b| b.is_ascii_digit())
            || (seg.len() >= 12 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
            || (seg.len() == 36
                && seg.bytes().filter(|b| *b == b'-').count() == 4
                && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')))
}

/// `true` when the address looks like a loop: too many segments, a very long query, or one named segment three
/// times or more (`/a/b/a/b/a`). Ids may repeat (`/user/1/friend/1`), and a short segment (`/en/x/en`) is fine twice.
pub fn is_loop(path_and_query: &str) -> bool {
    let (path, query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
    if query.len() > MAX_QUERY {
        return true;
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() > MAX_SEGMENTS {
        return true;
    }
    segs.iter()
        .filter(|s| s.len() >= 3 && !is_id(s))
        .any(|s| segs.iter().filter(|t| *t == s).count() >= 3)
}

/// The page a URL is an instance of: scheme, host, port, the path with ids replaced, and the query's parameter names.
pub fn shape_key(u: &Url) -> String {
    let (path, query) = u.path.split_once('?').unwrap_or((&u.path, ""));
    let path: Vec<&str> = path
        .split('/')
        .map(|s| if is_id(s) { "{id}" } else { s })
        .collect();
    let mut names: Vec<&str> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split('=').next().unwrap_or(""))
        .collect();
    names.sort_unstable();
    names.dedup();
    format!(
        "{}://{}{}?{}",
        u.scheme.as_str(),
        u.authority(),
        path.join("/"),
        names.join("&")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_url as parse;

    #[test]
    fn a_path_that_repeats_a_named_segment_or_grows_without_end_is_a_loop() {
        assert!(is_loop("/cal/next/cal/next/cal/next"));
        assert!(is_loop("/abc/abc/abc"));
        assert!(is_loop(&format!("/{}", vec!["d"; 17].join("/"))));
        assert!(is_loop(&format!("/p?r={}", "a".repeat(2000))));
    }

    #[test]
    fn ordinary_paths_are_not_loops() {
        assert!(!is_loop("/"));
        assert!(!is_loop("/user/1/friend/1/friend/1"), "ids may repeat");
        assert!(!is_loop("/cal/next/cal"), "twice is fine");
        assert!(!is_loop("/en/x/en/y/en"), "short segments are not counted");
        assert!(!is_loop("/shop/category/shoes/page/2?sort=price"));
    }

    #[test]
    fn products_share_a_shape_and_query_values_do_not_matter() {
        let k = |s: &str| shape_key(&parse(s).unwrap());
        assert_eq!(k("http://a.test/p/1?x=1&y=2"), k("http://a.test/p/99?y=5&x=6"));
        assert_ne!(k("http://a.test/p/1"), k("http://a.test/q/1"));
        assert_ne!(k("http://a.test/p/1?x=1"), k("http://a.test/p/1?z=1"));
    }
}
