//! Group crawled targets by shape, so a site with a million product pages is tested through a few of them.
//!
//! A shape is the method, host, path with its variable parts replaced by a placeholder, the query parameter names and
//! the body field names. `/product/8841?ref=a` and `/product/9912?ref=b` have the same shape: the same code answers
//! them. Variable parts are numbers, UUIDs and long hex strings anywhere, and a path segment that takes many
//! different hyphenated values (a slug) while everything else in the path stays the same. Distinct handlers such as
//! `/lesson/attack5a` and `/lesson/attack8` are never merged: they are not ids and have no hyphen.
//!
//! Each group keeps a few members that differ from each other, and the rest are left out and counted.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::scan::ScanTarget;

/// A segment with this many different slug-like values among otherwise identical paths is a variable.
const SLUG_SIBLINGS: usize = 6;

/// What grouping did, for the scan summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Summary {
    pub seen: usize,
    pub shapes: usize,
    pub kept: usize,
    /// The largest groups, most members first: the shape and how many were seen.
    pub largest: Vec<(String, usize)>,
}

/// A path segment that is an identifier whatever its siblings are: digits, a UUID, or a long hex string.
fn is_id(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let hex = seg.bytes().all(|b| b.is_ascii_hexdigit());
    if hex && seg.len() >= 12 {
        return true;
    }
    // 8-4-4-4-12
    let parts: Vec<&str> = seg.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(n, p)| p.len() == *n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A segment that reads like a slug: words joined by hyphens, long enough not to be a short keyword.
fn is_slug(seg: &str) -> bool {
    seg.len() >= 8 && seg.contains('-') && !seg.starts_with('-') && !seg.ends_with('-')
}

struct Item {
    /// The index in the targets given.
    at: usize,
    method: String,
    authority: String,
    segs: Vec<String>,
    query: Vec<String>,
    body: Vec<String>,
}

pub(crate) fn body_names(t: &ScanTarget) -> Vec<String> {
    let Some(body) = t.body.as_deref() else {
        return Vec::new();
    };
    let json = t
        .content_type
        .as_deref()
        .is_some_and(|c| c.starts_with("application/json"));
    let multipart = t
        .content_type
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().starts_with("multipart/"));
    let mut v: Vec<String> = if multipart {
        part_names(body, t.content_type.as_deref().unwrap_or(""))
    } else if json {
        match serde_json::from_str::<serde_json::Value>(body) {
            Ok(serde_json::Value::Object(m)) => m.keys().cloned().collect(),
            _ => Vec::new(),
        }
    } else {
        url::form_urlencoded::parse(body.as_bytes())
            .map(|(k, _)| k.into_owned())
            .collect()
    };
    v.sort();
    v.dedup();
    v
}

/// The field names of a multipart body: each part's `Content-Disposition` header, never its content.
fn part_names(body: &str, content_type: &str) -> Vec<String> {
    let Some(boundary) = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"'))
        .filter(|b| !b.is_empty())
    else {
        return Vec::new();
    };
    body.split(&format!("--{boundary}"))
        .filter_map(|part| {
            let head = part.split("\r\n\r\n").next()?;
            head.lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))?
                .split(';')
                .find_map(|p| p.trim().strip_prefix("name="))
                .map(|n| n.trim_matches('"').to_string())
        })
        .collect()
}

fn item(at: usize, t: &ScanTarget) -> Option<Item> {
    let u = url::Url::parse(&t.url).ok()?;
    let mut query: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
    query.sort();
    query.dedup();
    let mut route_path = Vec::new();
    let names = bosun_browser::domxss::hash_query_names(&t.url);
    if let Some((path, _)) = bosun_browser::domxss::hash_route(&t.url)
        && !names.is_empty()
    {
        route_path.push("#".to_string());
        route_path.extend(
            path.split('/')
                .skip(1)
                .map(|s| if is_id(s) { "{id}" } else { s }.to_string()),
        );
        query.extend(names.iter().map(|n| format!("#{n}")));
    }
    Some(Item {
        at,
        method: t.method.clone().unwrap_or_else(|| "GET".into()),
        authority: format!(
            "{}://{}:{}",
            u.scheme(),
            u.host_str().unwrap_or(""),
            u.port_or_known_default().unwrap_or(0)
        ),
        segs: u
            .path()
            .split('/')
            .skip(1)
            .map(|s| {
                if is_id(s) {
                    "{id}".to_string()
                } else {
                    s.to_string()
                }
            })
            .chain(route_path)
            .collect(),
        query,
        body: body_names(t),
    })
}

/// The key a group is known by.
fn key(i: &Item) -> String {
    format!(
        "{} {}/{}?{}{}",
        i.method,
        i.authority,
        i.segs.join("/"),
        i.query.join("&"),
        if i.body.is_empty() {
            String::new()
        } else {
            format!(" [{}]", i.body.join("&"))
        }
    )
}

/// Turn slug segments into `{slug}` where many different ones sit in the same place of otherwise identical paths.
fn generalise_slugs(items: &mut [Item]) {
    let depth = items.iter().map(|i| i.segs.len()).max().unwrap_or(0);
    for pos in 0..depth {
        // Everything but the segment at `pos`: the same handler if the rest is the same.
        let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
        for (n, i) in items.iter().enumerate() {
            if i.segs.get(pos).is_some_and(|s| is_slug(s)) {
                let mut rest = i.segs.clone();
                rest[pos] = String::new();
                let k = format!(
                    "{} {} {} {:?} {:?}",
                    i.method,
                    i.authority,
                    rest.join("/"),
                    i.query,
                    i.body
                );
                groups.entry(k).or_default().push(n);
            }
        }
        for members in groups.into_values() {
            let mut values: Vec<&str> = members.iter().map(|n| items[*n].segs[pos].as_str()).collect();
            values.sort_unstable();
            values.dedup();
            if values.len() >= SLUG_SIBLINGS {
                for n in members {
                    items[n].segs[pos] = "{slug}".into();
                }
            }
        }
    }
}

/// The members to keep from a group: the first, the last and the middle in path order, up to `samples`, spread out.
fn pick(members: &[usize], targets: &[ScanTarget], samples: usize) -> Vec<usize> {
    let mut sorted: Vec<usize> = members.to_vec();
    let sort_key = |n: &usize| {
        let u = targets[*n].url.as_str();
        // Numbers compare as numbers, so the smallest and largest id are both picked.
        let digits: String = u.chars().filter(char::is_ascii_digit).collect();
        (digits.len(), digits, u.to_string())
    };
    sorted.sort_by_key(sort_key);
    if sorted.len() <= samples {
        return sorted;
    }
    let last = sorted.len() - 1;
    let mut out = Vec::new();
    for k in 0..samples {
        let at = if samples == 1 { 0 } else { k * last / (samples - 1) };
        if !out.contains(&sorted[at]) {
            out.push(sorted[at]);
        }
    }
    out
}

/// Keep up to `samples` targets of each shape, in the order they came. Targets that cannot be read stay.
pub fn group(targets: Vec<ScanTarget>, samples: usize) -> (Vec<ScanTarget>, Summary) {
    let samples = samples.max(1);
    let mut items: Vec<Item> = targets
        .iter()
        .enumerate()
        .filter_map(|(n, t)| item(n, t))
        .collect();
    generalise_slugs(&mut items);
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for i in &items {
        let k = key(i);
        if !groups.contains_key(&k) {
            order.push(k.clone());
        }
        groups.entry(k).or_default().push(i.at);
    }
    let mut keep = vec![false; targets.len()];
    let mut summary = Summary {
        seen: targets.len(),
        shapes: groups.len(),
        ..Summary::default()
    };
    let readable: std::collections::HashSet<usize> = items.iter().map(|i| i.at).collect();
    for (n, k) in keep.iter_mut().enumerate() {
        *k = !readable.contains(&n);
    }
    let mut sizes: Vec<(String, usize)> = Vec::new();
    for k in &order {
        let members = &groups[k];
        for n in pick(members, &targets, samples) {
            keep[n] = true;
        }
        if members.len() > samples {
            sizes.push((k.clone(), members.len()));
        }
    }
    sizes.sort_by_key(|s| std::cmp::Reverse(s.1));
    sizes.truncate(10);
    summary.largest = sizes;
    let out: Vec<ScanTarget> = targets
        .into_iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(t, _)| t)
        .collect();
    summary.kept = out.len();
    (out, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target(v: serde_json::Value) -> ScanTarget {
        serde_json::from_value(v).unwrap()
    }
    fn get(u: &str) -> ScanTarget {
        target(json!({"method": "GET", "url": u}))
    }
    fn urls(v: &[ScanTarget]) -> Vec<String> {
        v.iter().map(|t| t.url.clone()).collect()
    }

    #[test]
    fn a_thousand_product_pages_become_a_few_samples_with_the_smallest_and_largest_id() {
        let t: Vec<ScanTarget> = (1..=1000)
            .map(|n| get(&format!("http://s.test/product/{n}?ref=a")))
            .collect();
        let (kept, s) = group(t, 3);
        assert_eq!((s.seen, s.shapes, s.kept), (1000, 1, 3));
        let u = urls(&kept);
        assert!(u.contains(&"http://s.test/product/1?ref=a".to_string()), "{u:?}");
        assert!(
            u.contains(&"http://s.test/product/1000?ref=a".to_string()),
            "{u:?}"
        );
        assert_eq!(s.largest[0].1, 1000);
    }

    #[test]
    fn different_values_of_the_same_parameter_are_one_shape_and_different_names_are_not() {
        let (kept, s) = group(
            vec![
                get("http://s.test/list?sort=a"),
                get("http://s.test/list?sort=b"),
                get("http://s.test/list?q=a"),
            ],
            1,
        );
        assert_eq!(s.shapes, 2);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn named_pages_and_distinct_handlers_stay_separate() {
        let t = vec![
            get("http://s.test/about"),
            get("http://s.test/pricing"),
            get("http://s.test/L/attack5a"),
            get("http://s.test/L/attack8"),
            get("http://s.test/L/attack9"),
            get("http://s.test/L/attack10"),
            get("http://s.test/L/attack11"),
            get("http://s.test/L/attack12"),
            get("http://s.test/L/attack13"),
        ];
        let (kept, s) = group(t, 1);
        assert_eq!((s.shapes, kept.len()), (9, 9));
    }

    #[test]
    fn many_hyphenated_slugs_in_one_place_are_one_shape_but_a_few_are_not() {
        let slugs = [
            "red-running-shoes",
            "blue-running-shoes",
            "green-hiking-boots",
            "black-leather-belt",
            "white-cotton-socks",
            "grey-wool-scarf",
        ];
        let many: Vec<ScanTarget> = slugs
            .iter()
            .map(|s| get(&format!("http://s.test/p/{s}")))
            .collect();
        let (kept, s) = group(many, 2);
        assert_eq!((s.shapes, kept.len()), (1, 2));
        let few: Vec<ScanTarget> = slugs[..3]
            .iter()
            .map(|s| get(&format!("http://s.test/p/{s}")))
            .collect();
        assert_eq!(group(few, 1).1.shapes, 3);
    }

    #[test]
    fn uuids_and_long_hex_are_ids_and_methods_and_bodies_split_shapes() {
        let a = get("http://s.test/o/123e4567-e89b-12d3-a456-426614174000");
        let b = get("http://s.test/o/00000000-0000-0000-0000-000000000001");
        let post = target(
            json!({"method": "POST", "url": "http://s.test/o/1", "body": "a=1", "content_type": "application/x-www-form-urlencoded"}),
        );
        let post2 = target(
            json!({"method": "POST", "url": "http://s.test/o/2", "body": "a=2", "content_type": "application/x-www-form-urlencoded"}),
        );
        let post3 = target(
            json!({"method": "POST", "url": "http://s.test/o/3", "body": "b=2", "content_type": "application/x-www-form-urlencoded"}),
        );
        let (_, s) = group(vec![a, b, post, post2, post3], 1);
        assert_eq!(s.shapes, 3);
    }

    #[test]
    fn an_unreadable_target_is_kept() {
        let (kept, _) = group(vec![target(json!({"method": "GET", "url": "not a url"}))], 1);
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn a_json_content_type_with_a_charset_still_groups_by_body_keys() {
        let post = |body: &str| {
            target(json!({"method": "POST", "url": "http://s.test/a", "body": body,
                          "content_type": "application/json; charset=utf-8"}))
        };
        let (_, s) = group(vec![post(r#"{"a":1}"#), post(r#"{"a":2}"#)], 1);
        assert_eq!(s.shapes, 1);
    }

    /// Upload forms are told apart by their part names, not by the multipart text before the first `=`.
    #[test]
    fn multipart_bodies_are_grouped_by_their_field_names() {
        let form = |url: &str, name: &str, value: &str| {
            target(json!({
                "method": "POST", "url": url, "content_type": "multipart/form-data; boundary=zz",
                "body": format!("--zz\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n--zz--\r\n"),
            }))
        };
        let different: Vec<ScanTarget> = ["a", "b", "c", "d", "e", "f"]
            .iter()
            .map(|n| form("http://s.test/index.php", n, "1"))
            .collect();
        let (kept, _) = group(different, 3);
        assert_eq!(kept.len(), 6);
        let alike: Vec<ScanTarget> = (1..=50)
            .map(|n| {
                form(
                    &format!("http://s.test/item/{n}/edit"),
                    "title",
                    &format!("x&{n}=y"),
                )
            })
            .collect();
        let (kept, _) = group(alike, 3);
        assert_eq!(kept.len(), 3);
    }
}
