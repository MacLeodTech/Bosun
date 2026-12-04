//! OpenAPI 3.x and Swagger 2.0 (JSON or YAML): one request per operation, with example values filled in.

use serde_json::{Map, Value};

use crate::schema::{deref, example, scalar_text};
use crate::{ImportError, Options, Out, form_body, has_header, json_body, text};

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "patch", "head", "options", "trace",
];

pub fn parse(input: &[u8], opts: &Options, out: &mut Out) -> Result<(), ImportError> {
    let doc = load(input)?;
    let v3 = text(&doc, "openapi").is_some_and(|v| v.starts_with("3."));
    let v2 = text(&doc, "swagger") == Some("2.0");
    if !v3 && !v2 {
        return Err(ImportError::Unsupported(
            "not an OpenAPI 3.x or Swagger 2.0 document".into(),
        ));
    }
    let base = base_url(&doc, v3, opts)?;
    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Ok(());
    };
    for (path, item) in paths {
        let Some(item) = deref(&doc, item).as_object() else {
            continue;
        };
        for m in METHODS {
            let Some(op) = item.get(m).and_then(Value::as_object) else {
                continue;
            };
            if out.full() {
                out.dropped += 1;
                continue;
            }
            operation(&doc, v3, &base, path, m, item, op, out);
        }
    }
    Ok(())
}

/// JSON, or YAML turned into the same value. YAML aliases are refused: expanding them is how a small file becomes
/// a huge one.
fn load(input: &[u8]) -> Result<Value, ImportError> {
    let first = input.iter().find(|b| !b.is_ascii_whitespace());
    if matches!(first, Some(b'{')) {
        return serde_json::from_slice(input).map_err(|e| ImportError::Syntax(format!("invalid JSON: {e}")));
    }
    let text = std::str::from_utf8(input).map_err(|_| ImportError::Syntax("not UTF-8 text".into()))?;
    if has_alias(text) {
        return Err(ImportError::Unsupported(
            "YAML anchors and aliases are not accepted; expand them or use JSON".into(),
        ));
    }
    let y: Loose =
        serde_saphyr::from_str(text).map_err(|e| ImportError::Syntax(format!("invalid YAML: {e}")))?;
    Ok(y.0)
}

/// True when a YAML node starts with `&anchor` or `*alias` (or a `<<` merge key is used).
fn has_alias(text: &str) -> bool {
    let b = text.as_bytes();
    let name = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    for (i, &c) in b.iter().enumerate() {
        if (c == b'*' || c == b'&')
            && b.get(i + 1).is_some_and(|&n| name(n))
            && (i == 0
                || matches!(
                    b[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b'[' | b'{' | b',' | b'-' | b':'
                ))
        {
            return true;
        }
    }
    text.contains("<<:")
}

/// A YAML document read as JSON. OpenAPI documents key responses by number (`200:`), which `serde_json::Value`
/// refuses, so keys that are numbers or booleans become their text. Tags are ignored and a key that is not a scalar
/// becomes the empty string. Nesting deeper than 64 reads as null.
struct Loose(Value);

impl<'de> serde::Deserialize<'de> for Loose {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde::de::DeserializeSeed::deserialize(Node(0), d).map(Loose)
    }
}

#[derive(Clone, Copy)]
struct Node(u8);

impl<'de> serde::de::DeserializeSeed<'de> for Node {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

/// A map key of any scalar type, as text.
struct KeyText(String);

impl<'de> serde::Deserialize<'de> for KeyText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = KeyText;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map key")
            }
            fn visit_str<E>(self, v: &str) -> Result<KeyText, E> {
                Ok(KeyText(v.to_string()))
            }
            fn visit_bool<E>(self, v: bool) -> Result<KeyText, E> {
                Ok(KeyText(v.to_string()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<KeyText, E> {
                Ok(KeyText(v.to_string()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<KeyText, E> {
                Ok(KeyText(v.to_string()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<KeyText, E> {
                Ok(KeyText(v.to_string()))
            }
            fn visit_unit<E>(self) -> Result<KeyText, E> {
                Ok(KeyText(String::new()))
            }
        }
        d.deserialize_any(V)
    }
}

impl<'de> serde::de::Visitor<'de> for Node {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a YAML value")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.deserialize_inner(d)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let deeper = Node(self.0.saturating_add(1));
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(deeper)? {
            out.push(v);
        }
        Ok(if self.0 > 64 {
            Value::Null
        } else {
            Value::Array(out)
        })
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let deeper = Node(self.0.saturating_add(1));
        let mut out = serde_json::Map::new();
        while let Some(k) = map.next_key::<KeyText>()? {
            out.insert(k.0, map.next_value_seed(deeper)?);
        }
        Ok(if self.0 > 64 {
            Value::Null
        } else {
            Value::Object(out)
        })
    }
}

impl Node {
    fn deserialize_inner<'de, D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

fn base_url(doc: &Value, v3: bool, opts: &Options) -> Result<String, ImportError> {
    if let Some(b) = opts.base_url.as_deref().filter(|b| !b.trim().is_empty()) {
        return Ok(b.trim().trim_end_matches('/').to_string());
    }
    if v3 {
        let server = doc
            .get("servers")
            .and_then(Value::as_array)
            .and_then(|s| s.first())
            .ok_or(ImportError::NoBaseUrl)?;
        let mut url = text(server, "url").ok_or(ImportError::NoBaseUrl)?.to_string();
        if let Some(vars) = server.get("variables").and_then(Value::as_object) {
            for (k, v) in vars {
                if let Some(d) = text(v, "default") {
                    url = url.replace(&format!("{{{k}}}"), d);
                }
            }
        }
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(ImportError::NoBaseUrl);
        }
        Ok(url.trim_end_matches('/').to_string())
    } else {
        let host = text(doc, "host").ok_or(ImportError::NoBaseUrl)?;
        let schemes: Vec<&str> = doc
            .get("schemes")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let scheme = if schemes.contains(&"https") || schemes.is_empty() {
            "https"
        } else {
            schemes[0]
        };
        let base = text(doc, "basePath").unwrap_or("").trim_end_matches('/');
        let base = if base.is_empty() || base.starts_with('/') {
            base.to_string()
        } else {
            format!("/{base}")
        };
        Ok(format!("{scheme}://{host}{base}"))
    }
}

fn param_value(doc: &Value, p: &Value) -> String {
    // v3 keeps the schema under `schema`, v2 on the parameter itself.
    let e = p
        .get("example")
        .cloned()
        .unwrap_or_else(|| match p.get("schema") {
            Some(s) => example(doc, s, 0),
            None => example(doc, p, 0),
        });
    scalar_text(&e)
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

#[allow(clippy::too_many_arguments)]
fn operation(
    doc: &Value,
    v3: bool,
    base: &str,
    path: &str,
    method: &str,
    item: &Map<String, Value>,
    op: &Map<String, Value>,
    out: &mut Out,
) {
    let name = op.get("operationId").and_then(Value::as_str).map_or_else(
        || format!("{} {path}", method.to_ascii_uppercase()),
        str::to_string,
    );
    // Path-level parameters first; an operation's own parameter of the same name and place replaces them.
    let mut params: Vec<&Value> = Vec::new();
    for list in [item.get("parameters"), op.get("parameters")] {
        for p in list.and_then(Value::as_array).into_iter().flatten().take(200) {
            let p = deref(doc, p);
            let key = (text(p, "name"), text(p, "in"));
            params.retain(|q| (text(q, "name"), text(q, "in")) != key);
            params.push(p);
        }
    }
    let mut url_path = path.to_string();
    let mut query: Vec<(String, String)> = Vec::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut form: Vec<(String, String)> = Vec::new();
    let mut body: Option<(String, Vec<u8>)> = None;
    for p in params {
        let (Some(pname), Some(place)) = (text(p, "name"), text(p, "in")) else {
            continue;
        };
        let required = p.get("required").and_then(Value::as_bool).unwrap_or(false);
        match place {
            "path" => url_path = url_path.replace(&format!("{{{pname}}}"), &enc(&param_value(doc, p))),
            "query" if required || p.get("example").is_some() => {
                query.push((pname.into(), param_value(doc, p)))
            }
            "header" if required => headers.push((pname.into(), param_value(doc, p))),
            "formData" if required => form.push((pname.into(), param_value(doc, p))),
            "body" => {
                let s = p.get("schema").map(|s| example(doc, s, 0)).unwrap_or(Value::Null);
                body = Some(("application/json".into(), json_body(&s)));
            }
            _ => {}
        }
    }
    if !form.is_empty() && body.is_none() {
        body = Some(("application/x-www-form-urlencoded".into(), form_body(&form)));
    }
    if v3 && let Some(rb) = op.get("requestBody").map(|r| deref(doc, r)) {
        body = request_body(doc, rb);
    }
    let mut url = format!("{base}{url_path}");
    if !query.is_empty() {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&String::from_utf8_lossy(&form_body(&query)));
    }
    if let Some((ct, bytes)) = body {
        if !has_header(&headers, "content-type") {
            headers.push(("Content-Type".into(), ct));
        }
        out.push(&name, method, &url, headers, bytes);
    } else {
        out.push(&name, method, &url, headers, Vec::new());
    }
}

fn request_body(doc: &Value, rb: &Value) -> Option<(String, Vec<u8>)> {
    let content = rb.get("content")?.as_object()?;
    let (ct, media) = content.iter().find(|(k, _)| k.contains("json")).or_else(|| {
        content
            .iter()
            .find(|(k, _)| k.as_str() == "application/x-www-form-urlencoded")
    })?;
    let ex = media
        .get("example")
        .cloned()
        .or_else(|| {
            media
                .get("examples")?
                .as_object()?
                .values()
                .next()
                .and_then(|e| deref(doc, e).get("value").cloned())
        })
        .or_else(|| media.get("schema").map(|s| example(doc, s, 0)))
        .unwrap_or(Value::Null);
    let bytes = if ct.contains("json") {
        json_body(&ex)
    } else {
        let pairs: Vec<(String, String)> = ex
            .as_object()
            .map(|o| o.iter().map(|(k, v)| (k.clone(), scalar_text(v))).collect())
            .unwrap_or_default();
        form_body(&pairs)
    };
    Some((ct.clone(), bytes))
}
