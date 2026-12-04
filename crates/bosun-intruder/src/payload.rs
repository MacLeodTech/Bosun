//! Where payloads come from, and what is done to them on the way.

use bosun_codec::Op;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{MAX_ITEMS, MAX_PAYLOAD, MAX_REQUESTS, PlanError, invalid};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NumberBase {
    #[default]
    Decimal,
    /// Lower-case hex digits.
    Hex,
}

/// A source of payloads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PayloadSource {
    /// These strings, in order.
    List { items: Vec<String> },
    /// `from` to `to` (inclusive) in steps of `step`; a negative step counts down.
    Numbers {
        from: i64,
        to: i64,
        #[serde(default = "one")]
        step: i64,
        #[serde(default)]
        base: NumberBase,
        /// Pad with leading zeros to this many digits.
        #[serde(default)]
        min_digits: u8,
    },
    /// Every string of `min_len` to `max_len` characters from `charset`.
    BruteForce {
        charset: String,
        min_len: u8,
        max_len: u8,
    },
    /// `count` empty payloads: send the same request many times.
    Null { count: u64 },
    /// Each item as it is, in lower case, in upper case, capitalised and with its case swapped.
    CaseChanges { items: Vec<String> },
    /// Calendar dates from `from` to `to` (inclusive, `YYYY-MM-DD`), every `step_days` days (negative counts down).
    /// `format` uses `%Y`, `%m` and `%d` (default `%Y-%m-%d`).
    Dates {
        from: String,
        to: String,
        #[serde(default = "one")]
        step_days: i64,
        #[serde(default)]
        format: Option<String>,
    },
    /// Each item with every combination of the substitutions applied (`a` to `@`, `o` to `0`, ...). Each rule
    /// replaces all of its character in the item; at most 8 rules apply to one item.
    CharSubstitution {
        items: Vec<String>,
        rules: Vec<Substitution>,
    },
    /// A small wordlist that ships with Bosun: `passwords`, `usernames`, `paths` or `numbers-0-99`.
    Builtin { name: String },
    /// Values taken from the results of an earlier attack in the same project: the payloads it used or the values
    /// its grep extract rules pulled out, optionally only from rows with a given status or a matching grep rule,
    /// each value once, in the order it first appeared. The API replaces this with a `List` before the plan is
    /// built, so the engine itself never reads results (compiling it here is an error).
    /// A chain: the first request uses `initial`, each later one the value grep extract rule `extract` (0-based)
    /// found in the previous response (for a token, a cursor or a next-page link). The attack sends one request at
    /// a time and ends when a response has no such value or after `count` requests. Not for cluster bomb.
    RecursiveGrep {
        initial: String,
        extract: u32,
        count: u64,
    },
    /// The lines of a wordlist file in the server's wordlist directory (SecLists and the like), named by its path
    /// below that directory. Without a `limit` a list longer than the per-set maximum is refused; with one, its first
    /// `limit` lines are used. The API reads the file and replaces this with a `List` before the plan is built.
    Wordlist {
        name: String,
        #[serde(default)]
        limit: Option<u64>,
    },
    /// `count` fresh out-of-band payloads from the project's OAST session, each with a tag of its own, so a callback
    /// says which request caused it. The API starts the session if it is not running and fills in `layout` before the
    /// plan is built; compiling it without one is an error.
    Oast {
        count: u64,
        #[serde(default)]
        form: OastForm,
        #[serde(skip)]
        #[schema(ignore)]
        layout: Option<OastLayout>,
    },
    /// Payloads from a plugin's `payload_generate` hook, at most `limit` (and never more than the per-set maximum).
    /// The API calls the plugin and replaces this with a `List` before the plan is built.
    Plugin {
        plugin: String,
        #[serde(default)]
        limit: Option<u64>,
    },
    PreviousAttack {
        attack_id: i64,
        #[serde(default)]
        field: PreviousField,
        /// Only rows with this response status.
        #[serde(default)]
        status: Option<u16>,
        /// Only rows where this grep match rule (0-based) matched.
        #[serde(default)]
        matched: Option<u32>,
    },
}

/// How an OAST payload is written around its host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OastForm {
    /// The bare host name, `<tag>.<token>.<domain>`.
    #[default]
    Host,
    /// `http://<host>/`
    HttpUrl,
    /// `https://<host>/`
    HttpsUrl,
    /// `bosun@<host>`
    Email,
}

/// The host layout of the project's OAST session, which the API fills in before the plan is built: a host is
/// `prefix + tag + suffix`, and a tag is `nonce` followed by the request's number in base 36 (four digits), so
/// every payload of an attack carries a tag of its own and the nonce keeps attacks apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OastLayout {
    pub prefix: String,
    pub suffix: String,
    pub nonce: String,
}

/// Digits of the request number in a tag; 36^4 is more than the most requests an attack may make.
const OAST_INDEX_DIGITS: usize = 4;

impl OastLayout {
    /// The length of the tag, for a nonce of this length: `nonce` plus the index digits.
    pub fn tag_len(nonce_len: usize) -> usize {
        nonce_len + OAST_INDEX_DIGITS
    }

    pub fn tag(&self, i: u64) -> String {
        const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let mut d = [b'0'; OAST_INDEX_DIGITS];
        let mut rest = i;
        for slot in d.iter_mut().rev() {
            *slot = DIGITS[(rest % 36) as usize];
            rest /= 36;
        }
        format!("{}{}", self.nonce, String::from_utf8_lossy(&d))
    }

    pub fn host(&self, i: u64) -> String {
        format!("{}{}{}", self.prefix, self.tag(i), self.suffix)
    }

    /// The tag in `payload`, when it carries one of this layout's.
    pub fn tag_in(&self, payload: &str) -> Option<String> {
        let at = payload.find(&self.nonce)?;
        let end = at + self.nonce.len() + OAST_INDEX_DIGITS;
        let t = payload.get(at..end)?;
        t.bytes()
            .all(|b| b.is_ascii_alphanumeric())
            .then(|| t.to_string())
    }
}

/// Which value of an earlier attack's row to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PreviousField {
    /// The payload used at this position (0-based; 0 for sniper and battering ram).
    Payload { index: u32 },
    /// The value this grep extract rule (0-based) pulled out; rows where it found nothing are left out.
    Extract { index: u32 },
}

/// The payloads an earlier attack's `rows` give a [`PayloadSource::PreviousAttack`]: each distinct value once, in
/// the order it first appeared.
pub fn previous_values(
    rows: &[crate::Row],
    field: PreviousField,
    status: Option<u16>,
    matched: Option<u32>,
) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for r in rows {
        if status.is_some_and(|s| r.status != Some(s)) {
            continue;
        }
        if matched.is_some_and(|m| !r.matches.get(m as usize).copied().unwrap_or(false)) {
            continue;
        }
        let value = match field {
            PreviousField::Payload { index } => r.payloads.get(index as usize).cloned(),
            PreviousField::Extract { index } => r.extracts.get(index as usize).cloned().flatten(),
        };
        if let Some(v) = value
            && seen.insert(v.clone())
        {
            out.push(v);
        }
    }
    out
}

impl Default for PreviousField {
    fn default() -> Self {
        Self::Payload { index: 0 }
    }
}

/// One character-substitution rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct Substitution {
    pub from: char,
    pub to: String,
}

const PASSWORDS: &str = include_str!("../wordlists/passwords.txt");
const USERNAMES: &str = include_str!("../wordlists/usernames.txt");
const PATHS: &str = include_str!("../wordlists/paths.txt");

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn parse_date(s: &str) -> Result<i64, PlanError> {
    let bad = || PlanError::Invalid(format!("`{s}` is not a date (use YYYY-MM-DD)"));
    let mut it = s.split('-');
    let (Some(y), Some(m), Some(d), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(bad());
    };
    let (y, m, d): (i64, i64, i64) = (
        y.parse().map_err(|_| bad())?,
        m.parse().map_err(|_| bad())?,
        d.parse().map_err(|_| bad())?,
    );
    if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    let days = days_from_civil(y, m, d);
    if civil_from_days(days) != (y, m, d) {
        return Err(bad());
    }
    Ok(days)
}

fn format_date(days: i64, format: &str) -> String {
    let (y, m, d) = civil_from_days(days);
    format
        .replace("%Y", &format!("{y:04}"))
        .replace("%m", &format!("{m:02}"))
        .replace("%d", &format!("{d:02}"))
}

fn substitutions(item: &str, rules: &[Substitution]) -> Vec<String> {
    let mut applicable: Vec<&Substitution> = Vec::new();
    for r in rules {
        if item.contains(r.from) && !applicable.iter().any(|a| a.from == r.from) {
            applicable.push(r);
        }
    }
    applicable.truncate(8);
    (0u32..1 << applicable.len())
        .map(|mask| {
            item.chars()
                .map(|c| {
                    applicable
                        .iter()
                        .enumerate()
                        .find(|(i, r)| r.from == c && mask & (1 << i) != 0)
                        .map_or_else(|| c.to_string(), |(_, r)| r.to.clone())
                })
                .collect()
        })
        .collect()
}

fn one() -> i64 {
    1
}

/// A step applied to every payload, in order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Processing {
    Prefix {
        value: String,
    },
    Suffix {
        value: String,
    },
    /// Encode, escape or hash with one of the Decoder's operations (URL, HTML, Base64, hex, SHA-256, ...).
    Encode {
        op: Op,
    },
    /// Replace every match of the regular expression; `$1` in the replacement is the first group.
    ReplaceRegex {
        pattern: String,
        replacement: String,
    },
    /// Leave out any payload that matches the regular expression.
    SkipIfMatches {
        pattern: String,
    },
    /// Pass each payload through a plugin's `payload_process` hook. The API applies it (and everything before it)
    /// before the plan is built, so a set with this step must be a size the server can hold in memory.
    Plugin {
        plugin: String,
    },
}

/// A source and the processing for what it yields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct PayloadSet {
    pub source: PayloadSource,
    #[serde(default)]
    pub processing: Vec<Processing>,
}

enum Source {
    Items(Vec<Vec<u8>>),
    Numbers {
        from: i64,
        step: i64,
        count: u64,
        hex: bool,
        digits: usize,
    },
    Brute {
        chars: Vec<char>,
        min: u32,
        /// `bounds[k]` is how many strings are shorter than `min + k`.
        bounds: Vec<u64>,
        count: u64,
    },
    Null(u64),
    Recursive {
        initial: Vec<u8>,
        extract: u32,
        count: u64,
    },
    Oast {
        layout: OastLayout,
        form: OastForm,
        count: u64,
    },
}

enum Step {
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    Encode(Op),
    Replace(Regex, Vec<u8>),
    Skip(Regex),
}

/// A payload set ready to be indexed.
pub struct CompiledSet {
    source: Source,
    steps: Vec<Step>,
}

impl std::fmt::Debug for CompiledSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledSet").field("len", &self.len()).finish()
    }
}

fn regex(pattern: &str) -> Result<Regex, PlanError> {
    if pattern.len() > 4096 {
        return invalid("a regular expression is over 4096 bytes");
    }
    RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(4 << 20)
        .build()
        .map_err(|e| PlanError::Invalid(format!("not a valid regular expression ({pattern:?}): {e}")))
}

fn case_variants(s: &str) -> Vec<String> {
    let mut chars = s.chars();
    let capital: String = match chars.next() {
        Some(c) => c
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    };
    let swapped: String = s
        .chars()
        .flat_map(|c| {
            if c.is_uppercase() {
                c.to_lowercase().collect::<Vec<_>>()
            } else {
                c.to_uppercase().collect()
            }
        })
        .collect();
    let mut out: Vec<String> = Vec::with_capacity(5);
    for v in [
        s.to_string(),
        s.to_lowercase(),
        s.to_uppercase(),
        capital,
        swapped,
    ] {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

impl PayloadSource {
    /// The OAST layout this source was given, if it is an OAST source.
    pub fn oast_layout(&self) -> Option<&OastLayout> {
        match self {
            Self::Oast { layout, .. } => layout.as_ref(),
            _ => None,
        }
    }
}

impl PayloadSet {
    pub fn compile(&self) -> Result<CompiledSet, PlanError> {
        let source = match &self.source {
            PayloadSource::List { items } => {
                if items.len() > MAX_ITEMS {
                    return invalid(format!("a list holds at most {MAX_ITEMS} payloads"));
                }
                Source::Items(items.iter().map(|s| s.as_bytes().to_vec()).collect())
            }
            PayloadSource::CaseChanges { items } => {
                if items.len() > MAX_ITEMS / 5 {
                    return invalid(format!("case changes take at most {} items", MAX_ITEMS / 5));
                }
                Source::Items(
                    items
                        .iter()
                        .flat_map(|s| case_variants(s))
                        .map(String::into_bytes)
                        .collect(),
                )
            }
            PayloadSource::Dates {
                from,
                to,
                step_days,
                format,
            } => {
                if *step_days == 0 {
                    return invalid("the step of a date range cannot be 0");
                }
                let (a, b) = (parse_date(from)?, parse_date(to)?);
                let span = b - a;
                if span != 0 && (span > 0) != (*step_days > 0) {
                    return Ok(CompiledSet {
                        source: Source::Items(Vec::new()),
                        steps: Vec::new(),
                    });
                }
                let count = span.unsigned_abs() / step_days.unsigned_abs() + 1;
                if count > MAX_REQUESTS {
                    return invalid("that date range is over a million payloads");
                }
                let format = format.as_deref().unwrap_or("%Y-%m-%d");
                Source::Items(
                    (0..count as i64)
                        .map(|i| format_date(a + i * step_days, format).into_bytes())
                        .collect(),
                )
            }
            PayloadSource::CharSubstitution { items, rules } => {
                if items.len() > MAX_ITEMS / 8 || rules.len() > 64 {
                    return invalid("too many items or substitution rules");
                }
                Source::Items(
                    items
                        .iter()
                        .flat_map(|s| substitutions(s, rules))
                        .map(String::into_bytes)
                        .collect(),
                )
            }
            PayloadSource::Wordlist { .. } => {
                return invalid("a wordlist must be read by the server before the plan is built");
            }
            PayloadSource::PreviousAttack { .. } => {
                return invalid("results of an earlier attack must be resolved before the plan is built");
            }
            PayloadSource::Plugin { .. } => {
                return invalid("a plugin's payloads must be fetched by the server before the plan is built");
            }
            PayloadSource::Builtin { name } => {
                let text = match name.as_str() {
                    "passwords" => PASSWORDS,
                    "usernames" => USERNAMES,
                    "paths" => PATHS,
                    "numbers-0-99" => "",
                    _ => return invalid("unknown built-in wordlist"),
                };
                if name == "numbers-0-99" {
                    Source::Items((0..100).map(|n| n.to_string().into_bytes()).collect())
                } else {
                    Source::Items(
                        text.lines()
                            .filter(|l| !l.is_empty())
                            .map(|l| l.as_bytes().to_vec())
                            .collect(),
                    )
                }
            }
            PayloadSource::Numbers {
                from,
                to,
                step,
                base,
                min_digits,
            } => {
                if *step == 0 {
                    return invalid("the step of a number range cannot be 0");
                }
                let span = i128::from(*to) - i128::from(*from);
                let count = if span == 0 || (span > 0) == (*step > 0) {
                    (span.unsigned_abs() / u128::from(step.unsigned_abs())) + 1
                } else {
                    0
                };
                if count > u128::from(MAX_REQUESTS) {
                    return invalid("that number range is over a million payloads");
                }
                Source::Numbers {
                    from: *from,
                    step: *step,
                    count: count as u64,
                    hex: *base == NumberBase::Hex,
                    digits: usize::from(*min_digits).min(32),
                }
            }
            PayloadSource::BruteForce {
                charset,
                min_len,
                max_len,
            } => {
                let mut chars: Vec<char> = Vec::new();
                for c in charset.chars() {
                    if !chars.contains(&c) {
                        chars.push(c);
                    }
                }
                if chars.is_empty() {
                    return invalid("the brute-force character set is empty");
                }
                if *min_len == 0 || min_len > max_len || *max_len > 16 {
                    return invalid("brute-force lengths go from 1 to at most 16, shortest first");
                }
                let too_many =
                    || PlanError::Invalid("that brute-force range is over a million payloads".into());
                let mut bounds = vec![0u64];
                let mut total: u64 = 0;
                for len in u32::from(*min_len)..=u32::from(*max_len) {
                    let n = (chars.len() as u64)
                        .checked_pow(len)
                        .filter(|n| *n <= MAX_REQUESTS)
                        .ok_or_else(too_many)?;
                    total += n;
                    if total > MAX_REQUESTS {
                        return Err(too_many());
                    }
                    bounds.push(total);
                }
                Source::Brute {
                    chars,
                    min: u32::from(*min_len),
                    bounds,
                    count: total,
                }
            }
            PayloadSource::RecursiveGrep {
                initial,
                extract,
                count,
            } => {
                if *count == 0 || *count > MAX_REQUESTS {
                    return invalid("a recursive grep chain is 1 to a million requests long");
                }
                Source::Recursive {
                    initial: initial.as_bytes().to_vec(),
                    extract: *extract,
                    count: *count,
                }
            }
            PayloadSource::Oast { count, form, layout } => {
                let Some(layout) = layout else {
                    return invalid(
                        "an OAST payload set needs the project's OAST session, which the server opens",
                    );
                };
                if *count == 0 || *count > MAX_REQUESTS {
                    return invalid("OAST payloads are 1 to a million");
                }
                Source::Oast {
                    layout: layout.clone(),
                    form: *form,
                    count: *count,
                }
            }
            PayloadSource::Null { count } => {
                if *count > MAX_REQUESTS {
                    return invalid("null payloads are limited to a million");
                }
                Source::Null(*count)
            }
        };
        if self.processing.len() > 20 {
            return invalid("at most 20 processing rules");
        }
        let steps = self
            .processing
            .iter()
            .map(|p| {
                Ok(match p {
                    Processing::Prefix { value } => Step::Prefix(value.as_bytes().to_vec()),
                    Processing::Suffix { value } => Step::Suffix(value.as_bytes().to_vec()),
                    Processing::Encode { op } => Step::Encode(*op),
                    Processing::ReplaceRegex { pattern, replacement } => {
                        Step::Replace(regex(pattern)?, replacement.as_bytes().to_vec())
                    }
                    Processing::SkipIfMatches { pattern } => Step::Skip(regex(pattern)?),
                    Processing::Plugin { .. } => {
                        return invalid(
                            "a plugin's processing must be applied by the server before the plan is built",
                        );
                    }
                })
            })
            .collect::<Result<_, PlanError>>()?;
        Ok(CompiledSet { source, steps })
    }
}

impl CompiledSet {
    /// How many payloads the source has (before any are skipped).
    pub fn len(&self) -> u64 {
        match &self.source {
            Source::Items(v) => v.len() as u64,
            Source::Numbers { count, .. } => *count,
            Source::Brute { count, .. } => *count,
            Source::Null(n) => *n,
            Source::Recursive { count, .. } => *count,
            Source::Oast { count, .. } => *count,
        }
    }

    /// The grep extract rule whose value feeds the next request, for a recursive-grep set.
    pub fn recursive_extract(&self) -> Option<u32> {
        match &self.source {
            Source::Recursive { extract, .. } => Some(*extract),
            _ => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn raw(&self, i: u64, seed: Option<&[u8]>) -> Option<Vec<u8>> {
        if i >= self.len() {
            return None;
        }
        Some(match &self.source {
            Source::Items(v) => v[i as usize].clone(),
            Source::Numbers {
                from,
                step,
                hex,
                digits,
                ..
            } => {
                let n = i128::from(*from) + i128::from(i) * i128::from(*step);
                let (neg, mag) = (n < 0, n.unsigned_abs());
                let body = if *hex { format!("{mag:x}") } else { mag.to_string() };
                let pad = digits.saturating_sub(body.len());
                format!("{}{}{body}", if neg { "-" } else { "" }, "0".repeat(pad)).into_bytes()
            }
            Source::Brute {
                chars, min, bounds, ..
            } => {
                // Find the length this index falls in, then write the rest of it as digits in the alphabet.
                let k = bounds.iter().rposition(|b| *b <= i).unwrap_or(0);
                let len = *min as usize + k;
                let mut rest = i - bounds[k];
                let base = chars.len() as u64;
                let mut out = vec![chars[0]; len];
                for slot in out.iter_mut().rev() {
                    *slot = chars[(rest % base) as usize];
                    rest /= base;
                }
                out.into_iter().collect::<String>().into_bytes()
            }
            Source::Null(_) => Vec::new(),
            Source::Oast { layout, form, .. } => {
                let host = layout.host(i);
                match form {
                    OastForm::Host => host,
                    OastForm::HttpUrl => format!("http://{host}/"),
                    OastForm::HttpsUrl => format!("https://{host}/"),
                    OastForm::Email => format!("bosun@{host}"),
                }
                .into_bytes()
            }
            Source::Recursive { initial, .. } => {
                if i == 0 {
                    initial.clone()
                } else {
                    seed?.to_vec()
                }
            }
        })
    }

    /// The `i`-th payload after processing. `None` when it is out of range, skipped by a rule, or cannot be
    /// processed (an encoding that fails): the request is left out.
    pub fn get(&self, i: u64) -> Option<Vec<u8>> {
        self.get_with(i, None)
    }

    /// Like [`get`](Self::get); `seed` is what a recursive-grep set takes after its first payload (the value found in
    /// the previous response). Other sets ignore it.
    pub fn get_with(&self, i: u64, seed: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut p = self.raw(i, seed)?;
        for s in &self.steps {
            match s {
                Step::Prefix(x) => {
                    let mut v = x.clone();
                    v.extend_from_slice(&p);
                    p = v;
                }
                Step::Suffix(x) => p.extend_from_slice(x),
                Step::Encode(op) => p = bosun_codec::apply(*op, &p, MAX_PAYLOAD).ok()?,
                Step::Replace(re, with) => p = re.replace_all(&p, with.as_slice()).into_owned(),
                Step::Skip(re) => {
                    if re.is_match(&p) {
                        return None;
                    }
                }
            }
            if p.len() > MAX_PAYLOAD {
                return None;
            }
        }
        Some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(index: u64, payload: &str, status: u16, hit: bool, extract: Option<&str>) -> crate::Row {
        crate::Row {
            index,
            position: None,
            payloads: vec![payload.into()],
            status: Some(status),
            length: 0,
            time_ms: 0,
            flow_id: None,
            error: None,
            matches: vec![hit],
            extracts: vec![extract.map(String::from)],
            attempts: 1,
        }
    }

    #[test]
    fn previous_attack_values_filter_and_deduplicate() {
        let rows = [
            row(0, "a", 200, true, Some("t1")),
            row(1, "b", 404, false, None),
            row(2, "a", 200, false, Some("t1")),
            row(3, "c", 200, true, Some("t2")),
        ];
        let any = PreviousField::default();
        assert_eq!(previous_values(&rows, any, None, None), ["a", "b", "c"]);
        assert_eq!(previous_values(&rows, any, Some(200), None), ["a", "c"]);
        assert_eq!(previous_values(&rows, any, None, Some(0)), ["a", "c"]);
        assert_eq!(
            previous_values(&rows, any, Some(404), Some(0)),
            Vec::<String>::new()
        );
        let ex = PreviousField::Extract { index: 0 };
        assert_eq!(previous_values(&rows, ex, None, None), ["t1", "t2"]);
        // A rule or position that does not exist gives nothing rather than an error.
        assert!(previous_values(&rows, PreviousField::Extract { index: 5 }, None, None).is_empty());
        assert!(previous_values(&rows, any, None, Some(9)).is_empty());
    }

    #[test]
    fn an_unresolved_previous_attack_source_is_refused() {
        let s = PayloadSet {
            source: PayloadSource::PreviousAttack {
                attack_id: 1,
                field: PreviousField::default(),
                status: None,
                matched: None,
            },
            processing: vec![],
        };
        assert!(s.compile().is_err());
    }

    fn set(source: PayloadSource, processing: Vec<Processing>) -> CompiledSet {
        PayloadSet { source, processing }.compile().unwrap()
    }

    fn all(s: &CompiledSet) -> Vec<String> {
        (0..s.len())
            .filter_map(|i| s.get(i))
            .map(|p| String::from_utf8(p).unwrap())
            .collect()
    }

    #[test]
    fn dates_and_substitutions_and_builtin() {
        let d = |from: &str, to: &str, step, format: Option<&str>| {
            PayloadSet {
                source: PayloadSource::Dates {
                    from: from.into(),
                    to: to.into(),
                    step_days: step,
                    format: format.map(Into::into),
                },
                processing: vec![],
            }
            .compile()
        };
        assert_eq!(
            all(&d("2024-02-28", "2024-03-01", 1, None).unwrap()),
            ["2024-02-28", "2024-02-29", "2024-03-01"]
        );
        assert_eq!(
            all(&d("2023-03-01", "2023-02-27", -1, Some("%d/%m/%Y")).unwrap()),
            ["01/03/2023", "28/02/2023", "27/02/2023"]
        );
        assert!(d("2023-02-30", "2023-03-01", 1, None).is_err());
        assert!(d("2023-01-01", "2023-01-02", 0, None).is_err());
        assert!(all(&d("2023-01-02", "2023-01-01", 1, None).unwrap()).is_empty());
        let sub = set(
            PayloadSource::CharSubstitution {
                items: vec!["foo".into(), "xyz".into()],
                rules: vec![
                    Substitution {
                        from: 'o',
                        to: "0".into(),
                    },
                    Substitution {
                        from: 'f',
                        to: "ph".into(),
                    },
                ],
            },
            vec![],
        );
        assert_eq!(all(&sub), ["foo", "f00", "phoo", "ph00", "xyz"]);
        let b = set(
            PayloadSource::Builtin {
                name: "passwords".into(),
            },
            vec![],
        );
        assert!(b.len() >= 20);
        assert!(
            PayloadSet {
                source: PayloadSource::Builtin { name: "nope".into() },
                processing: vec![]
            }
            .compile()
            .is_err()
        );
        assert_eq!(
            set(
                PayloadSource::Builtin {
                    name: "numbers-0-99".into()
                },
                vec![]
            )
            .len(),
            100
        );
    }

    fn numbers(from: i64, to: i64, step: i64, base: NumberBase, min_digits: u8) -> Vec<String> {
        all(&set(
            PayloadSource::Numbers {
                from,
                to,
                step,
                base,
                min_digits,
            },
            vec![],
        ))
    }

    #[test]
    fn numbers_count_up_down_pad_and_use_hex() {
        assert_eq!(numbers(1, 7, 3, NumberBase::Decimal, 0), ["1", "4", "7"]);
        assert_eq!(numbers(3, 1, -1, NumberBase::Decimal, 2), ["03", "02", "01"]);
        assert_eq!(numbers(250, 256, 3, NumberBase::Hex, 0), ["fa", "fd", "100"]);
        assert_eq!(numbers(-1, 1, 1, NumberBase::Decimal, 0), ["-1", "0", "1"]);
        // The wrong direction is empty, not an endless range.
        assert!(numbers(5, 1, 1, NumberBase::Decimal, 0).is_empty());
    }

    #[test]
    fn brute_force_lists_every_string_shortest_first() {
        let s = set(
            PayloadSource::BruteForce {
                charset: "abba".into(),
                min_len: 1,
                max_len: 2,
            },
            vec![],
        );
        assert_eq!(all(&s), ["a", "b", "aa", "ab", "ba", "bb"]);
    }

    #[test]
    fn brute_force_that_is_too_large_is_refused() {
        let r = PayloadSet {
            source: PayloadSource::BruteForce {
                charset: "abcdefghijklmnopqrstuvwxyz".into(),
                min_len: 1,
                max_len: 8,
            },
            processing: vec![],
        }
        .compile();
        assert!(r.is_err());
    }

    #[test]
    fn case_changes_and_null_payloads() {
        let s = set(
            PayloadSource::CaseChanges {
                items: vec!["aDmin".into(), "1".into()],
            },
            vec![],
        );
        assert_eq!(all(&s), ["aDmin", "admin", "ADMIN", "Admin", "AdMIN", "1"]);
        assert_eq!(all(&set(PayloadSource::Null { count: 3 }, vec![])), ["", "", ""]);
    }

    #[test]
    fn processing_runs_in_order_and_skips() {
        let s = set(
            PayloadSource::List {
                items: vec!["a b".into(), "skip".into(), "c".into()],
            },
            vec![
                Processing::SkipIfMatches {
                    pattern: "^skip".into(),
                },
                Processing::Prefix { value: "<".into() },
                Processing::Encode { op: Op::UrlEncode },
                Processing::Suffix { value: ">".into() },
                Processing::ReplaceRegex {
                    pattern: "%20".into(),
                    replacement: "+".into(),
                },
            ],
        );
        assert_eq!(all(&s), ["%3Ca+b>", "%3Cc>"]);
        let h = set(
            PayloadSource::List {
                items: vec!["a".into()],
            },
            vec![Processing::Encode { op: Op::Sha256 }],
        );
        assert!(!h.get(0).unwrap().is_empty());
    }

    #[test]
    fn bad_input_is_refused() {
        let bad = |source, processing| PayloadSet { source, processing }.compile().is_err();
        assert!(bad(
            PayloadSource::Numbers {
                from: 0,
                to: 1,
                step: 0,
                base: NumberBase::Decimal,
                min_digits: 0
            },
            vec![]
        ));
        assert!(bad(PayloadSource::Null { count: u64::MAX }, vec![]));
        assert!(bad(
            PayloadSource::Null { count: 1 },
            vec![Processing::SkipIfMatches { pattern: "(".into() }]
        ));
        assert!(bad(
            PayloadSource::Numbers {
                from: i64::MIN,
                to: i64::MAX,
                step: 1,
                base: NumberBase::Decimal,
                min_digits: 0
            },
            vec![]
        ));
    }

    fn oast_set(count: u64, form: OastForm, layout: bool) -> PayloadSet {
        PayloadSet {
            source: PayloadSource::Oast {
                count,
                form,
                layout: layout.then(|| OastLayout {
                    prefix: String::new(),
                    suffix: ".tok.oast.test".into(),
                    nonce: "n3k9x2q7a".into(),
                }),
            },
            processing: vec![],
        }
    }

    #[test]
    fn oast_payloads_each_carry_a_tag_of_their_own() {
        let c = oast_set(40, OastForm::HttpUrl, true).compile().unwrap();
        assert_eq!(c.len(), 40);
        let a = String::from_utf8(c.get(0).unwrap()).unwrap();
        let b = String::from_utf8(c.get(37).unwrap()).unwrap();
        assert_eq!(a, "http://n3k9x2q7a0000.tok.oast.test/");
        assert_eq!(b, "http://n3k9x2q7a0011.tok.oast.test/");
        assert_eq!(
            String::from_utf8(
                oast_set(1, OastForm::Email, true)
                    .compile()
                    .unwrap()
                    .get(0)
                    .unwrap()
            )
            .unwrap(),
            "bosun@n3k9x2q7a0000.tok.oast.test"
        );
        let l = oast_set(1, OastForm::Host, true)
            .source
            .oast_layout()
            .cloned()
            .unwrap();
        assert_eq!(l.tag_in(&a).as_deref(), Some("n3k9x2q7a0000"));
        assert_eq!(l.tag_in("nothing here"), None);
        assert_eq!(l.tag(1_000_000), "n3k9x2q7alfls");
    }

    #[test]
    fn an_oast_set_without_a_session_or_with_a_bad_count_is_refused() {
        assert!(oast_set(3, OastForm::Host, false).compile().is_err());
        assert!(oast_set(0, OastForm::Host, true).compile().is_err());
        assert!(
            oast_set(MAX_REQUESTS + 1, OastForm::Host, true)
                .compile()
                .is_err()
        );
    }

    #[test]
    fn plugin_sources_and_steps_must_be_resolved_by_the_server_first() {
        let src = PayloadSet {
            source: PayloadSource::Plugin {
                plugin: "p".into(),
                limit: None,
            },
            processing: vec![],
        };
        assert!(src.compile().is_err());
        let step = PayloadSet {
            source: PayloadSource::List {
                items: vec!["a".into()],
            },
            processing: vec![Processing::Plugin { plugin: "p".into() }],
        };
        assert!(step.compile().is_err());
    }
}
