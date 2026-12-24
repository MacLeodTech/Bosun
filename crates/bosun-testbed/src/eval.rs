//! Planted evaluation flaws, each with a safe twin: a document store that reads operators out of a parameter
//! (`/members`, `POST /api/members`), a value run as code (`/eval`), and a file name that may be a `data:` address
//! (`/plugin`). `/calc` does arithmetic and nothing else.

use super::{Reply, Rq, escape, html};

const MEMBERS: &[&str] = &["alice", "bob", "carol"];

fn decode(s: &str) -> String {
    super::param(&format!("v={s}"), "v")
}

fn pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

fn list(names: &[&str]) -> Reply {
    html(&format!("{} members: {}", names.len(), names.join(", ")))
}

/// What a MongoDB-style `find({name: <value>})` returns, when the value may be an operator object.
fn find(op: Option<&str>, value: &str) -> Reply {
    let keep = |f: &dyn Fn(&str) -> bool| list(&MEMBERS.iter().copied().filter(|m| f(m)).collect::<Vec<_>>());
    match op {
        None | Some("$eq") => keep(&|m| m == value),
        Some("$ne") => keep(&|m| m != value),
        Some(other) => Reply::new(
            500,
            "text/html",
            format!("MongoServerError: unknown operator: {}", escape(other)),
        ),
    }
}

fn members(query: &str) -> Reply {
    for (k, v) in pairs(query) {
        if k == "name" {
            return find(None, &v);
        }
        if let Some(op) = k.strip_prefix("name[").and_then(|r| r.strip_suffix(']')) {
            return find(Some(op), &v);
        }
    }
    list(&[])
}

/// The body `{"name": "x"}` or `{"name": {"$op": "x"}}`.
fn members_json(body: &str, operators: bool) -> Reply {
    let Some((_, rest)) = body.split_once("\"name\"") else {
        return list(&[]);
    };
    let rest = rest.trim_start_matches([':', ' ']);
    let quoted = |s: &str| s.split('"').nth(1).unwrap_or("").to_string();
    if let Some(object) = rest.strip_prefix('{') {
        if !operators {
            return Reply::new(400, "text/html", "name must be text");
        }
        let op = quoted(object);
        let value = object
            .split_once(':')
            .map_or_else(String::new, |(_, v)| quoted(v));
        return find(Some(&op), &value);
    }
    find(None, &quoted(rest))
}

/// `print(1234*5678)` somewhere in the value, evaluated as PHP's `eval` would print it.
fn printed(value: &str) -> Option<u64> {
    let (_, rest) = value.split_once("print(")?;
    let (a, b) = rest.split_once(')')?.0.split_once('*')?;
    a.parse::<u64>().ok()?.checked_mul(b.parse().ok()?)
}

/// The text of a `data://text/plain;base64,` address.
fn data_of(address: &str) -> Option<String> {
    use base64::Engine as _;
    let b64 = address.strip_prefix("data://text/plain;base64,")?;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    String::from_utf8(raw).ok()
}

pub fn route(rq: &Rq<'_>) -> Option<Reply> {
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    let q = |name: &str| super::param(query, name);
    Some(match (rq.method, path) {
        ("GET", "/members") => members(query),
        ("GET", "/members-safe") => find(None, &q("name")),
        ("POST", "/api/members") => members_json(rq.body, true),
        ("POST", "/api/members-safe") => members_json(rq.body, false),
        ("GET", "/eval") => match printed(&q("x")) {
            Some(n) => html(&format!("Result: {n}")),
            None => html("Result: nothing"),
        },
        ("GET", "/eval-safe") => html(&format!("Result: {}", escape(&q("x")))),
        // Arithmetic is its job: it takes the first two numbers whatever surrounds them.
        ("GET", "/calc") => {
            let n: Vec<u64> = q("x")
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|s| s.parse().ok())
                .collect();
            let product = n.first().zip(n.get(1)).and_then(|(a, b)| a.checked_mul(*b));
            html(&format!(
                "= {}",
                product.map_or_else(|| "?".into(), |p| p.to_string())
            ))
        }
        ("GET", "/plugin") => match data_of(&q("page")) {
            Some(code) => html(&printed(&code).map_or(code, |n| n.to_string())),
            None => html("No such page"),
        },
        ("GET", "/plugin-safe") => html(&format!("No such page: {}", escape(&q("page")))),
        _ => return None,
    })
}
