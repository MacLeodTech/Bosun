//! A pasted `curl` command line turned into request drafts ("paste a curl command" in the UI and the CLI).
//!
//! This only parses text. It never sends anything, never expands a shell variable or a command substitution
//! (`$HOME`, `$(...)` and backticks stay literal text), and never reads or writes a file. What comes out are
//! [`Draft`]s that the caller shows and sends later like any other request (through the scope gate).
//!
//! # Flag policy
//!
//! A pasted command is untrusted text, so the options split into four groups.
//!
//! * **Honoured** (they shape the request itself): `-X/--request`, `--url`, `-H/--header`, `-d/--data/--data-ascii/
//!   --data-raw/--data-binary/--data-urlencode`, `--json`, `-F/--form/--form-string` (as a `multipart/form-data` body),
//!   `-G/--get`, `-I/--head`, `-u/--user` (`Authorization: Basic`), `--oauth2-bearer`, `-b/--cookie` (a cookie string
//!   only), `-A/--user-agent`, `-e/--referer`, `--url-query`, `--compressed` (adds `Accept-Encoding`), `--next`.
//!   Several data options are joined with `&`, as curl does. An explicit header always beats the option that
//!   would set the same header (`Authorization` beats `-u`, `Cookie` beats `-b`, and so on).
//! * **Refused** (the whole command yields no request, and the reason says why): anything that makes curl read a
//!   file or stdin: `-d @file`, `--data-binary @-`, `--data-urlencode name@file`, `-F name=@file` or `<file`,
//!   `--json @file`, `-H @file`, `-T/--upload-file`, `-K/--config`, `-n/--netrc`, `--netrc-file`, `-b file` (a
//!   cookie jar to read), `< file` redirection, and every URL that is not `http` or `https` (`file://`, `ftp://`, ...).
//!   The engine never opens a file named in pasted text.
//! * **Ignored and listed**: options that would change how or where the request travels, or that write files:
//!   proxies, TLS verification and client certificates, `--resolve`, `--connect-to`, `--interface`, protocol
//!   versions, redirects, timeouts, `-o`, `-O`, `-c`, `-D`, verbosity. Pasted text never configures a proxy, the
//!   TLS checks or the connection. Unknown options are ignored and listed too, never fatal.
//! * **Dropped headers**: hop-by-hop headers and the ones the sender sets itself (`Host`, `Content-Length`,
//!   `Connection`, `Keep-Alive`, `Transfer-Encoding`, `TE`, `Upgrade`, `Trailer`, `Proxy-*`), HTTP/2 pseudo
//!   headers and headers whose name or value could not be sent safely (control characters). Each is reported
//!   with the reason.
//!
//! The shell side is a small tokenizer: single quotes, double quotes, `$'...'` escapes, backslash line
//! continuations (a trailing space or CRLF after the backslash is tolerated, as pasted text often has one),
//! comments, and `;`, `&&`, `||`, `|`, `&` and newlines as command separators. Words that are not `curl`
//! commands (`echo`, `jq`) are skipped. Malformed quotes are an error.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Serialize;
use utoipa::ToSchema;

/// The longest command text accepted, bytes.
pub const MAX_COMMAND: usize = 256 << 10;
/// The most requests one paste yields; the rest are left out with a note.
pub const MAX_REQUESTS: usize = 100;
/// The most notes kept per request.
const MAX_NOTES: usize = 100;
/// The largest body of one request, and of all the requests of one paste together, bytes. (A `-F` field or a
/// `--data-urlencode` value grows when it is written out, so the input cap alone does not bound a body.)
const MAX_BODY: usize = 1 << 20;
const MAX_TOTAL_BODY: usize = 16 << 20;
const MAX_HEADER_NAME: usize = 256;
const MAX_HEADER_VALUE: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NoteKind {
    /// An option that was left out (or not understood) and does not change the request that was built.
    Ignored,
    /// A header or part that was dropped.
    Dropped,
    /// Something the engine will not do (read a file, use another protocol): the command yields no request.
    Refused,
}

/// Why something in the pasted command was not carried over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Note {
    pub kind: NoteKind,
    /// The option as typed (`-k`, `--proxy`, `-H`), or an empty string when no option is involved.
    pub flag: String,
    pub reason: String,
}

/// One request read from a command. Nothing has been sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// Which `curl` command of the paste this came from, counting from 1.
    pub command: usize,
    pub method: String,
    /// An absolute `http` or `https` URL with a host.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub notes: Vec<Note>,
}

/// A `curl` command that yielded no request, with the reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub command: usize,
    pub notes: Vec<Note>,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub requests: Vec<Draft>,
    pub rejected: Vec<Rejected>,
}

#[derive(Debug, thiserror::Error)]
pub enum CurlError {
    #[error("the command is larger than {} KiB", MAX_COMMAND >> 10)]
    TooLarge,
    #[error("{0}")]
    Syntax(String),
    #[error("no curl command was found")]
    NoCommand,
}

/// Parse a pasted shell text with one or more `curl` commands.
pub fn parse_curl(input: &str) -> Result<Parsed, CurlError> {
    if input.len() > MAX_COMMAND {
        return Err(CurlError::TooLarge);
    }
    let toks = tokenize(input.as_bytes())?;
    let mut out = Parsed::default();
    let mut commands = 0usize;
    for cmd in split_commands(toks) {
        let mut words = cmd.words.into_iter().peekable();
        // A prompt character copied along with the command.
        while words.peek().is_some_and(|w| w == b"$" || w == b"%") {
            words.next();
        }
        let Some(first) = words.next() else { continue };
        if !is_curl(&first) {
            continue;
        }
        commands += 1;
        let args: Vec<Vec<u8>> = words.collect();
        let mut extra = cmd.notes;
        build(commands, &args, &mut extra, &mut out);
    }
    if commands == 0 {
        return Err(CurlError::NoCommand);
    }
    Ok(out)
}

fn is_curl(w: &[u8]) -> bool {
    let name = w.rsplit(|b| *b == b'/' || *b == b'\\').next().unwrap_or(w);
    name.eq_ignore_ascii_case(b"curl") || name.eq_ignore_ascii_case(b"curl.exe")
}

// ---------------------------------------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Word(Vec<u8>),
    /// `;`, `&&`, `||`, `|`, `&`, a newline, a parenthesis.
    Sep,
    /// `>`, `>>`, `<`...: the next word is the redirection's target, not an argument.
    Redir(&'static str),
}

struct Command {
    words: Vec<Vec<u8>>,
    notes: Vec<Note>,
}

fn syntax(msg: &str, input: &[u8], at: usize) -> CurlError {
    let line = 1 + input[..at.min(input.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count();
    CurlError::Syntax(format!("{msg} (line {line})"))
}

/// Where a backslash at `i` is a line continuation: spaces, tabs and a CR may sit between it and the newline.
fn continuation(s: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while matches!(s.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    if s.get(j) == Some(&b'\r') {
        j += 1;
    }
    (s.get(j) == Some(&b'\n')).then_some(j + 1)
}

fn is_op(b: u8) -> bool {
    matches!(b, b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' | b'\n')
}

fn tokenize(s: &[u8]) -> Result<Vec<Tok>, CurlError> {
    let mut toks = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        match b {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\\' if continuation(s, i).is_some() => i = continuation(s, i).unwrap_or(i + 1),
            b'\n' | b';' | b'(' | b')' => {
                toks.push(Tok::Sep);
                i += 1;
            }
            b'&' | b'|' => {
                // `&>` and `&>>` redirect; the rest separate commands.
                if b == b'&' && s.get(i + 1) == Some(&b'>') {
                    toks.push(Tok::Redir(">"));
                    i += 2;
                    if s.get(i) == Some(&b'>') {
                        i += 1;
                    }
                } else {
                    toks.push(Tok::Sep);
                    i += 1;
                    if s.get(i) == Some(&b) {
                        i += 1;
                    }
                }
            }
            b'>' => {
                toks.push(Tok::Redir(">"));
                i += 1;
                if matches!(s.get(i), Some(b'>' | b'&')) {
                    i += 1;
                }
            }
            b'<' => {
                toks.push(Tok::Redir("<"));
                i += 1;
                while s.get(i) == Some(&b'<') {
                    i += 1;
                }
            }
            b'#' => {
                while i < s.len() && s[i] != b'\n' {
                    i += 1;
                }
            }
            _ => {
                // A file descriptor number in front of a redirection (`2>&1`) is not a word.
                let digits = s[i..].iter().take_while(|b| b.is_ascii_digit()).count();
                if digits > 0 && matches!(s.get(i + digits), Some(b'<' | b'>')) {
                    i += digits;
                    continue;
                }
                let (word, next) = read_word(s, i)?;
                toks.push(Tok::Word(word));
                i = next;
            }
        }
    }
    Ok(toks)
}

fn read_word(s: &[u8], mut i: usize) -> Result<(Vec<u8>, usize), CurlError> {
    let mut w = Vec::new();
    while i < s.len() {
        let b = s[i];
        match b {
            b' ' | b'\t' | b'\r' => break,
            _ if is_op(b) => break,
            b'\'' => {
                let start = i;
                i += 1;
                let end = s[i..]
                    .iter()
                    .position(|c| *c == b'\'')
                    .ok_or_else(|| syntax("unterminated single quote", s, start))?;
                w.extend_from_slice(&s[i..i + end]);
                i += end + 1;
            }
            b'"' => i = read_double(s, i, &mut w)?,
            b'$' if s.get(i + 1) == Some(&b'\'') => i = read_ansi_c(s, i, &mut w)?,
            b'$' if s.get(i + 1) == Some(&b'"') => i = read_double(s, i + 1, &mut w)?,
            b'\\' => {
                if let Some(next) = continuation(s, i) {
                    i = next;
                } else if let Some(c) = s.get(i + 1) {
                    w.push(*c);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                w.push(b);
                i += 1;
            }
        }
    }
    Ok((w, i))
}

/// A double-quoted string starting at the opening quote; returns the index after the closing one.
fn read_double(s: &[u8], start: usize, w: &mut Vec<u8>) -> Result<usize, CurlError> {
    let mut i = start + 1;
    while i < s.len() {
        match s[i] {
            b'"' => return Ok(i + 1),
            b'\\' => {
                if let Some(next) = continuation(s, i) {
                    i = next;
                } else {
                    match s.get(i + 1) {
                        Some(c @ (b'"' | b'\\' | b'$' | b'`')) => {
                            w.push(*c);
                            i += 2;
                        }
                        _ => {
                            w.push(b'\\');
                            i += 1;
                        }
                    }
                }
            }
            c => {
                w.push(c);
                i += 1;
            }
        }
    }
    Err(syntax("unterminated double quote", s, start))
}

fn hex_run(s: &[u8], i: usize, max: usize) -> (u32, usize) {
    let mut v = 0u32;
    let mut n = 0;
    while n < max
        && let Some(d) = s.get(i + n).and_then(|c| (*c as char).to_digit(16))
    {
        v = v * 16 + d;
        n += 1;
    }
    (v, n)
}

fn push_char(w: &mut Vec<u8>, v: u32) {
    let c = char::from_u32(v).unwrap_or('\u{fffd}');
    let mut buf = [0u8; 4];
    w.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// `$'...'` starting at the `$`; returns the index after the closing quote.
fn read_ansi_c(s: &[u8], start: usize, w: &mut Vec<u8>) -> Result<usize, CurlError> {
    let mut i = start + 2;
    while i < s.len() {
        match s[i] {
            b'\'' => return Ok(i + 1),
            b'\\' => {
                i += 1;
                let Some(c) = s.get(i).copied() else { break };
                i += 1;
                match c {
                    b'n' => w.push(b'\n'),
                    b't' => w.push(b'\t'),
                    b'r' => w.push(b'\r'),
                    b'a' => w.push(7),
                    b'b' => w.push(8),
                    b'e' | b'E' => w.push(27),
                    b'f' => w.push(12),
                    b'v' => w.push(11),
                    b'\\' | b'\'' | b'"' | b'?' => w.push(c),
                    b'x' => {
                        let (v, n) = hex_run(s, i, 2);
                        if n == 0 {
                            w.extend_from_slice(b"\\x");
                        } else {
                            w.push(v as u8);
                            i += n;
                        }
                    }
                    b'u' | b'U' => {
                        let (mut v, n) = hex_run(s, i, if c == b'u' { 4 } else { 8 });
                        if n == 0 {
                            w.push(b'\\');
                            w.push(c);
                        } else {
                            i += n;
                            // A UTF-16 surrogate pair written as two `\u` escapes (what some browsers emit).
                            if (0xd800..0xdc00).contains(&v)
                                && s.get(i) == Some(&b'\\')
                                && s.get(i + 1) == Some(&b'u')
                            {
                                let (lo, m) = hex_run(s, i + 2, 4);
                                if m == 4 && (0xdc00..0xe000).contains(&lo) {
                                    v = 0x10000 + ((v - 0xd800) << 10) + (lo - 0xdc00);
                                    i += 6;
                                }
                            }
                            push_char(w, v);
                        }
                    }
                    b'0'..=b'7' => {
                        let mut v = u32::from(c - b'0');
                        let mut n = 1;
                        while n < 3
                            && let Some(d @ b'0'..=b'7') = s.get(i).copied()
                        {
                            v = v * 8 + u32::from(d - b'0');
                            i += 1;
                            n += 1;
                        }
                        w.push(v as u8);
                    }
                    other => {
                        w.push(b'\\');
                        w.push(other);
                    }
                }
            }
            c => {
                w.push(c);
                i += 1;
            }
        }
    }
    Err(syntax("unterminated $'...' quote", s, start))
}

fn split_commands(toks: Vec<Tok>) -> Vec<Command> {
    let mut out = Vec::new();
    let mut cur = Command {
        words: Vec::new(),
        notes: Vec::new(),
    };
    let mut redir: Option<&'static str> = None;
    for t in toks {
        match t {
            Tok::Word(w) => match redir.take() {
                Some("<") => cur.notes.push(Note {
                    kind: NoteKind::Refused,
                    flag: "<".into(),
                    reason: "input redirection reads a file or stdin; the engine never reads a file named in pasted text"
                        .into(),
                }),
                Some(_) => {} // Output redirection: nothing is written, nothing to note.
                None => cur.words.push(w),
            },
            Tok::Redir(r) => redir = Some(r),
            Tok::Sep => {
                redir = None;
                out.push(std::mem::replace(
                    &mut cur,
                    Command {
                        words: Vec::new(),
                        notes: Vec::new(),
                    },
                ));
            }
        }
    }
    out.push(cur);
    out
}

// ---------------------------------------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------------------------------------

/// How an option that is not honoured is explained.
#[derive(Clone, Copy)]
enum Why {
    Tls,
    Proxy,
    Route,
    File,
    Plain,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Why::Tls => "TLS checks and client certificates are never taken from pasted text",
            Why::Proxy => "a proxy is never configured from pasted text",
            Why::Route => "how and where the connection is made is decided by Bosun, not by pasted text",
            Why::File => "it writes a file; the engine never writes a file named in pasted text",
            Why::Plain => "it does not change the request that is built",
        }
    }
}

#[derive(Clone, Copy)]
enum Flag {
    Request,
    Url,
    Header,
    Data(DataKind),
    Form,
    FormString,
    Get,
    Head,
    User,
    Bearer,
    Cookie,
    UserAgent,
    Referer,
    UrlQuery,
    Compressed,
    Next,
    /// `--digest`, `--ntlm`, ...: the credentials in `-u` cannot be sent as Basic.
    AuthOther,
    /// Reads a file or stdin by design.
    Refuse(&'static str),
    Ignore(Why),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DataKind {
    /// `-d`, `--data`, `--data-ascii`: `@file` reads a file.
    Plain,
    /// `--data-raw`: `@` is literal.
    Raw,
    /// `--data-binary`.
    Binary,
    Urlencode,
    Json,
}

const READS_FILE: &str = "curl reads a file here; the engine never reads a file named in pasted text";

/// The options by long name: whether it takes a value, and what it means here.
fn lookup_long(name: &str) -> (bool, Flag) {
    use Flag::{Ignore, Refuse};
    use Why::{File, Plain, Proxy, Route, Tls};
    match name {
        "request" => (true, Flag::Request),
        "url" => (true, Flag::Url),
        "header" => (true, Flag::Header),
        "data" | "data-ascii" => (true, Flag::Data(DataKind::Plain)),
        "data-raw" => (true, Flag::Data(DataKind::Raw)),
        "data-binary" => (true, Flag::Data(DataKind::Binary)),
        "data-urlencode" => (true, Flag::Data(DataKind::Urlencode)),
        "json" => (true, Flag::Data(DataKind::Json)),
        "form" => (true, Flag::Form),
        "form-string" => (true, Flag::FormString),
        "get" => (false, Flag::Get),
        "head" => (false, Flag::Head),
        "user" => (true, Flag::User),
        "oauth2-bearer" => (true, Flag::Bearer),
        "cookie" => (true, Flag::Cookie),
        "user-agent" => (true, Flag::UserAgent),
        "referer" => (true, Flag::Referer),
        "url-query" => (true, Flag::UrlQuery),
        "compressed" => (false, Flag::Compressed),
        "next" => (false, Flag::Next),
        "basic" => (false, Ignore(Plain)),
        "digest" | "ntlm" | "negotiate" | "anyauth" | "ntlm-wb" => (false, Flag::AuthOther),
        "aws-sigv4" => (true, Flag::AuthOther),
        // Options that read a file or stdin.
        "upload-file" | "config" | "netrc-file" => (true, Refuse(READS_FILE)),
        "netrc" | "netrc-optional" => (false, Refuse(READS_FILE)),
        // Proxies.
        "proxy"
        | "preproxy"
        | "noproxy"
        | "proxy-user"
        | "proxy-header"
        | "proxy-cacert"
        | "proxy-cert"
        | "proxy-key"
        | "proxy-pass"
        | "proxy-ciphers"
        | "proxy-capath"
        | "proxy-crlfile"
        | "proxy-tlsuser"
        | "proxy-tlspassword"
        | "proxy-service-name"
        | "proxy-pinnedpubkey"
        | "proxy-cert-type"
        | "proxy-key-type"
        | "proxy-tls13-ciphers"
        | "socks4"
        | "socks4a"
        | "socks5"
        | "socks5-hostname"
        | "socks5-gssapi-service"
        | "haproxy-clientip" => (true, Ignore(Proxy)),
        "proxytunnel"
        | "suppress-connect-headers"
        | "proxy-http2"
        | "proxy-negotiate"
        | "proxy-ntlm"
        | "proxy-digest"
        | "proxy-basic"
        | "proxy-anyauth"
        | "proxy-ssl-allow-beast"
        | "proxy-insecure"
        | "socks5-gssapi-nec"
        | "socks5-basic"
        | "socks5-gssapi"
        | "haproxy-protocol"
        | "proxy-ssl-auto-client-cert" => (false, Ignore(Proxy)),
        // TLS.
        "insecure"
        | "doh-insecure"
        | "ssl"
        | "ssl-reqd"
        | "ssl-allow-beast"
        | "ssl-no-revoke"
        | "ssl-revoke-best-effort"
        | "tlsv1"
        | "tlsv1.0"
        | "tlsv1.1"
        | "tlsv1.2"
        | "tlsv1.3"
        | "sslv2"
        | "sslv3"
        | "false-start"
        | "cert-status"
        | "no-alpn"
        | "no-npn"
        | "ssl-auto-client-cert" => (false, Ignore(Tls)),
        "cacert" | "capath" | "cert" | "key" | "cert-type" | "key-type" | "pass" | "ciphers"
        | "tls13-ciphers" | "tls-max" | "crlfile" | "pinnedpubkey" | "tlsuser" | "tlspassword"
        | "tlsauthtype" | "curves" | "engine" | "random-file" | "egd-file" | "ssl-sessions" | "ech"
        | "hostpubsha256" | "hostpubmd5" | "pubkey" | "login-options" => (true, Ignore(Tls)),
        // Routing.
        "resolve"
        | "connect-to"
        | "interface"
        | "local-port"
        | "dns-servers"
        | "dns-interface"
        | "dns-ipv4-addr"
        | "dns-ipv6-addr"
        | "doh-url"
        | "unix-socket"
        | "abstract-unix-socket"
        | "connect-timeout"
        | "happy-eyeballs-timeout-ms"
        | "alt-svc"
        | "hsts"
        | "ip-tos"
        | "vlan-priority"
        | "keepalive-time" => (true, Ignore(Route)),
        "ipv4"
        | "ipv6"
        | "http1.0"
        | "http1.1"
        | "http2"
        | "http2-prior-knowledge"
        | "http3"
        | "http3-only"
        | "tcp-nodelay"
        | "tcp-fastopen"
        | "no-keepalive"
        | "path-as-is"
        | "disallow-username-in-url" => (false, Ignore(Route)),
        // Files written.
        "output" | "dump-header" | "cookie-jar" | "trace" | "trace-ascii" | "stderr" | "output-dir"
        | "libcurl" | "etag-save" | "etag-compare" => (true, Ignore(File)),
        "remote-name" | "remote-name-all" | "remote-header-name" | "create-dirs" | "remote-time"
        | "xattr" | "no-clobber" | "trace-time" | "trace-ids" => (false, Ignore(File)),
        // Other options that take a value and do not change the request.
        "max-time"
        | "retry"
        | "retry-delay"
        | "retry-max-time"
        | "max-redirs"
        | "limit-rate"
        | "max-filesize"
        | "range"
        | "continue-at"
        | "time-cond"
        | "speed-time"
        | "speed-limit"
        | "expect100-timeout"
        | "request-target"
        | "variable"
        | "rate"
        | "parallel-max"
        | "service-name"
        | "delegation"
        | "mail-from"
        | "mail-rcpt"
        | "mail-auth"
        | "ftp-port"
        | "ftp-account"
        | "ftp-alternative-to-user"
        | "ftp-method"
        | "ftp-ssl-ccc-mode"
        | "quote"
        | "telnet-option"
        | "krb"
        | "sasl-authzid"
        | "proto"
        | "proto-redir"
        | "proto-default"
        | "tftp-blksize"
        | "write-out" => (true, Ignore(Plain)),
        // Other switches.
        "silent"
        | "show-error"
        | "verbose"
        | "fail"
        | "fail-with-body"
        | "fail-early"
        | "include"
        | "location"
        | "location-trusted"
        | "globoff"
        | "no-buffer"
        | "progress-bar"
        | "no-progress-meter"
        | "junk-session-cookies"
        | "list-only"
        | "append"
        | "manual"
        | "help"
        | "version"
        | "disable"
        | "parallel"
        | "parallel-immediate"
        | "no-sessionid"
        | "raw"
        | "post301"
        | "post302"
        | "post303"
        | "tr-encoding"
        | "ignore-content-length"
        | "styled-output"
        | "show-headers"
        | "ftp-pasv"
        | "ftp-create-dirs"
        | "ftp-pret"
        | "ftp-skip-pasv-ip"
        | "ftp-ssl-control"
        | "ftp-ssl-ccc"
        | "disable-eprt"
        | "disable-epsv"
        | "crlf"
        | "mail-rcpt-allowfails"
        | "sasl-ir"
        | "retry-connrefused"
        | "retry-all-errors"
        | "tftp-no-options"
        | "use-ascii"
        | "save-headers"
        | "skip-existing" => (false, Ignore(Plain)),
        _ => (false, Flag::Unknown),
    }
}

fn short_to_long(c: char) -> Option<&'static str> {
    Some(match c {
        'a' => "append",
        'A' => "user-agent",
        'b' => "cookie",
        'B' => "use-ascii",
        'c' => "cookie-jar",
        'C' => "continue-at",
        'd' => "data",
        'D' => "dump-header",
        'e' => "referer",
        'E' => "cert",
        'f' => "fail",
        'F' => "form",
        'g' => "globoff",
        'G' => "get",
        'h' => "help",
        'H' => "header",
        'i' => "include",
        'I' => "head",
        'j' => "junk-session-cookies",
        'J' => "remote-header-name",
        'k' => "insecure",
        'K' => "config",
        'l' => "list-only",
        'L' => "location",
        'm' => "max-time",
        'M' => "manual",
        'n' => "netrc",
        'N' => "no-buffer",
        'o' => "output",
        'O' => "remote-name",
        'p' => "proxytunnel",
        'P' => "ftp-port",
        'q' => "disable",
        'Q' => "quote",
        'r' => "range",
        'R' => "remote-time",
        's' => "silent",
        'S' => "show-error",
        't' => "telnet-option",
        'T' => "upload-file",
        'u' => "user",
        'U' => "proxy-user",
        'v' => "verbose",
        'V' => "version",
        'w' => "write-out",
        'x' => "proxy",
        'X' => "request",
        'y' => "speed-time",
        'Y' => "speed-limit",
        'z' => "time-cond",
        'Z' => "parallel",
        '0' => "http1.0",
        '1' => "tlsv1",
        '2' => "sslv2",
        '3' => "sslv3",
        '4' => "ipv4",
        '6' => "ipv6",
        '#' => "progress-bar",
        ':' => "next",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------------------
// Building requests
// ---------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Part {
    name: String,
    value: Vec<u8>,
    filename: Option<String>,
    ctype: Option<String>,
}

/// The options of one command (or of one `--next` section).
#[derive(Default)]
struct Seg {
    urls: Vec<(String, String)>,
    method: Option<String>,
    headers: Vec<(String, String)>,
    data: Vec<Vec<u8>>,
    has_data: bool,
    json: bool,
    form: Vec<Part>,
    get: bool,
    head: bool,
    user: Option<Vec<u8>>,
    bearer: Option<String>,
    non_basic: Option<String>,
    cookie: Option<(String, String)>,
    user_agent: Option<String>,
    referer: Option<String>,
    url_query: Vec<Vec<u8>>,
    compressed: bool,
    notes: Vec<Note>,
    seen: Vec<String>,
}

impl Seg {
    fn note(&mut self, kind: NoteKind, flag: &str, reason: &str) {
        if self.notes.len() < MAX_NOTES {
            self.notes.push(Note {
                kind,
                flag: flag.to_string(),
                reason: reason.to_string(),
            });
        }
    }

    /// An option that is not honoured: listed once per option.
    fn ignored(&mut self, flag: &str, reason: &str) {
        if !self.seen.iter().any(|f| f == flag) {
            self.seen.push(flag.to_string());
            self.note(NoteKind::Ignored, flag, reason);
        }
    }

    fn refuse(&mut self, flag: &str, reason: &str) {
        self.note(NoteKind::Refused, flag, reason);
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn build(index: usize, args: &[Vec<u8>], extra: &mut Vec<Note>, out: &mut Parsed) {
    let mut segs = vec![Seg::default()];
    for n in extra.drain(..) {
        segs[0].notes.push(n);
    }
    let mut i = 0;
    let mut options_done = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        let Some(seg) = segs.last_mut() else { return };
        if options_done || a.len() < 2 || a[0] != b'-' {
            seg.urls.push((String::new(), lossy(a)));
            continue;
        }
        if a == b"--" {
            options_done = true;
            continue;
        }
        if a.starts_with(b"--") {
            let name = lossy(&a[2..]);
            let shown = format!("--{name}");
            let (takes, flag) = lookup_long(&name);
            let value = if takes {
                let v = args.get(i).cloned();
                if v.is_some() {
                    i += 1;
                }
                v
            } else {
                None
            };
            if takes && value.is_none() {
                seg.ignored(&shown, "the option needs a value and none followed");
                continue;
            }
            if matches!(flag, Flag::Next) {
                segs.push(Seg::default());
                continue;
            }
            apply(seg, &shown, flag, value);
        } else {
            // A cluster of short options; one that takes a value ends it (`-sSXPOST`, `-H'A: b'`).
            let cluster = lossy(&a[1..]);
            let chars: Vec<(usize, char)> = cluster.char_indices().collect();
            let mut next_seg = false;
            for (k, c) in chars {
                let shown = format!("-{c}");
                let Some(long) = short_to_long(c) else {
                    seg.ignored(&shown, "unknown option");
                    continue;
                };
                let (takes, flag) = lookup_long(long);
                if matches!(flag, Flag::Next) {
                    next_seg = true;
                    continue;
                }
                if takes {
                    let rest = &a[1 + k + c.len_utf8()..];
                    let value = if rest.is_empty() {
                        let v = args.get(i).cloned();
                        if v.is_some() {
                            i += 1;
                        }
                        v
                    } else {
                        Some(rest.to_vec())
                    };
                    match value {
                        Some(v) => apply(seg, &shown, flag, Some(v)),
                        None => seg.ignored(&shown, "the option needs a value and none followed"),
                    }
                    break;
                }
                apply(seg, &shown, flag, None);
            }
            if next_seg {
                segs.push(Seg::default());
            }
        }
    }
    for seg in segs {
        finish(index, seg, out);
    }
}

fn apply(seg: &mut Seg, shown: &str, flag: Flag, value: Option<Vec<u8>>) {
    let v = value.unwrap_or_default();
    match flag {
        Flag::Request => {
            let m = lossy(&v);
            if !m.is_empty()
                && m.len() <= 32
                && m.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            {
                seg.method = Some(m);
            } else {
                seg.ignored(shown, "not a valid HTTP method");
            }
        }
        Flag::Url => seg.urls.push((shown.to_string(), lossy(&v))),
        Flag::Header => header(seg, shown, &lossy(&v)),
        Flag::Data(kind) => data(seg, shown, kind, v),
        Flag::Form => form(seg, shown, &v, true),
        Flag::FormString => form(seg, shown, &v, false),
        Flag::Get => seg.get = true,
        Flag::Head => seg.head = true,
        Flag::User => seg.user = Some(v),
        Flag::Bearer => seg.bearer = Some(lossy(&v)),
        Flag::Cookie => {
            let c = lossy(&v);
            if c.is_empty() {
                return;
            }
            if c.contains('=') {
                seg.cookie = Some((shown.to_string(), c));
            } else {
                seg.refuse(shown, "a cookie argument without `=` names a file curl would read; the engine never reads a file named in pasted text");
            }
        }
        Flag::UserAgent => seg.user_agent = Some(lossy(&v)),
        Flag::Referer => seg.referer = Some(lossy(&v).split(';').next().unwrap_or_default().to_string()),
        Flag::UrlQuery => {
            if let Some(rest) = v.strip_prefix(b"+") {
                seg.url_query.push(rest.to_vec());
            } else {
                match urlencode_arg(&v) {
                    Ok(q) => seg.url_query.push(q),
                    Err(()) => seg.refuse(shown, READS_FILE),
                }
            }
        }
        Flag::Compressed => seg.compressed = true,
        Flag::Next => {}
        Flag::AuthOther => {
            seg.non_basic = Some(shown.to_string());
        }
        Flag::Refuse(why) => seg.refuse(shown, why),
        Flag::Ignore(why) => seg.ignored(shown, why.text()),
        Flag::Unknown => seg.ignored(shown, "unknown option"),
    }
}

fn data(seg: &mut Seg, shown: &str, kind: DataKind, v: Vec<u8>) {
    match kind {
        DataKind::Raw => seg.data.push(v),
        DataKind::Plain | DataKind::Binary | DataKind::Json => {
            if v.first() == Some(&b'@') {
                return seg.refuse(shown, READS_FILE);
            }
            if kind == DataKind::Json {
                seg.json = true;
            }
            seg.data.push(v);
        }
        DataKind::Urlencode => match urlencode_arg(&v) {
            Ok(e) => seg.data.push(e),
            Err(()) => return seg.refuse(shown, READS_FILE),
        },
    }
    seg.has_data = true;
}

/// curl's percent-encoding (`curl_easy_escape`): everything but letters, digits and `-._~`.
fn percent_encode(v: &[u8], out: &mut Vec<u8>) {
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(b"0123456789ABCDEF"[usize::from(b >> 4)]);
            out.push(b"0123456789ABCDEF"[usize::from(b & 15)]);
        }
    }
}

/// `--data-urlencode`'s argument: `content`, `=content`, `name=content` (the content is encoded) and the file
/// forms `@file` and `name@file`, which are refused (`Err`).
fn urlencode_arg(v: &[u8]) -> Result<Vec<u8>, ()> {
    let sep = v
        .iter()
        .position(|b| *b == b'=')
        .or_else(|| v.iter().position(|b| *b == b'@'));
    let mut out = Vec::new();
    match sep {
        Some(p) if v[p] == b'@' => return Err(()),
        Some(p) => {
            if p > 0 {
                out.extend_from_slice(&v[..p]);
                out.push(b'=');
            }
            percent_encode(&v[p + 1..], &mut out);
        }
        None => percent_encode(v, &mut out),
    }
    Ok(out)
}

fn forbidden_header(lower: &str) -> Option<&'static str> {
    Some(match lower {
        "host" => "the sender takes Host from the URL",
        "content-length" => "the sender sets Content-Length from the body",
        "connection" | "keep-alive" | "transfer-encoding" | "te" | "upgrade" | "trailer" => {
            "a hop-by-hop header: it describes one connection, not the request"
        }
        l if l.starts_with("proxy-") => "a proxy header; no proxy is configured from pasted text",
        _ => return None,
    })
}

fn header(seg: &mut Seg, shown: &str, line: &str) {
    if line.starts_with('@') {
        return seg.refuse(shown, READS_FILE);
    }
    let (name, value) = match line.split_once(':') {
        Some((n, v)) => (n.trim(), v.trim()),
        None => match line.trim().strip_suffix(';') {
            Some(n) => (n.trim(), ""),
            None => {
                return seg.ignored(shown, "a header with no colon: curl sends nothing for it");
            }
        },
    };
    if name.is_empty() {
        return seg.note(
            NoteKind::Dropped,
            shown,
            "an empty header name (an HTTP/2 pseudo-header such as :authority is not a header)",
        );
    }
    let bad_name = name.len() > MAX_HEADER_NAME || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':');
    if bad_name {
        return seg.note(
            NoteKind::Dropped,
            &format!("{shown} {}", name.chars().take(40).collect::<String>()),
            "not a valid header name",
        );
    }
    if let Some(why) = forbidden_header(&name.to_ascii_lowercase()) {
        return seg.note(NoteKind::Dropped, &format!("{shown} {name}"), why);
    }
    if value.is_empty() && line.contains(':') {
        return seg.ignored(
            shown,
            "curl removes a built-in header with this form; there is nothing to remove here",
        );
    }
    if value.len() > MAX_HEADER_VALUE || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return seg.note(
            NoteKind::Dropped,
            &format!("{shown} {name}"),
            "the value is too long or has control characters",
        );
    }
    seg.headers.push((name.to_string(), value.to_string()));
}

fn form(seg: &mut Seg, shown: &str, v: &[u8], parse_extras: bool) {
    let Some(eq) = v.iter().position(|b| *b == b'=') else {
        return seg.ignored(shown, "a form field with no `=`");
    };
    let name = lossy(&v[..eq]);
    let rest = &v[eq + 1..];
    let mut part = Part {
        name,
        ..Part::default()
    };
    if !parse_extras {
        part.value = rest.to_vec();
        seg.form.push(part);
        return;
    }
    if matches!(rest.first(), Some(b'@' | b'<')) {
        return seg.refuse(shown, READS_FILE);
    }
    let (value, params) = split_form_value(rest);
    part.value = value;
    for (k, pv) in params {
        match k.as_str() {
            "type" if !pv.bytes().any(|b| b < 0x20 || b == 0x7f) => part.ctype = Some(pv),
            "filename" => part.filename = Some(pv),
            _ => seg.ignored(
                &format!("{shown} ;{k}="),
                "a form field option that is not carried over",
            ),
        }
    }
    seg.form.push(part);
}

/// `value;type=...;filename=...`. A value in double quotes may hold `;`; unquoted, a `;` ends the value only
/// where a known option follows.
fn split_form_value(rest: &[u8]) -> (Vec<u8>, Vec<(String, String)>) {
    let (value, tail): (Vec<u8>, &[u8]) = if rest.first() == Some(&b'"') {
        let mut v = Vec::new();
        let mut i = 1;
        while i < rest.len() && rest[i] != b'"' {
            if rest[i] == b'\\' && matches!(rest.get(i + 1), Some(b'"' | b'\\')) {
                i += 1;
            }
            v.push(rest[i]);
            i += 1;
        }
        (v, rest.get(i + 1..).unwrap_or_default())
    } else {
        let mut cut = rest.len();
        for (p, b) in rest.iter().enumerate() {
            if *b == b';' {
                let after = lossy(&rest[p + 1..]).to_ascii_lowercase();
                if ["type=", "filename=", "headers=", "encoder="]
                    .iter()
                    .any(|k| after.starts_with(k))
                {
                    cut = p;
                    break;
                }
            }
        }
        (rest[..cut].to_vec(), &rest[cut..])
    };
    let mut params = Vec::new();
    for piece in lossy(tail).split(';') {
        if let Some((k, v)) = piece.split_once('=') {
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v);
            params.push((k.trim().to_ascii_lowercase(), v.to_string()));
        }
    }
    (value, params)
}

/// A boundary that appears in no part.
fn boundary(parts: &[Part]) -> String {
    let mut n = 0u32;
    loop {
        let b = format!("----BosunFormBoundary{n:08}");
        let hit = parts
            .iter()
            .any(|p| p.value.windows(b.len()).any(|w| w == b.as_bytes()) || p.name.contains(&b));
        if !hit {
            return b;
        }
        n += 1;
    }
}

fn quote_form(s: &str) -> String {
    s.replace('"', "%22").replace('\r', "%0D").replace('\n', "%0A")
}

fn multipart(parts: &[Part]) -> (String, Vec<u8>) {
    let b = boundary(parts);
    let mut body = Vec::new();
    for p in parts {
        let mut head = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"{}\"",
            quote_form(&p.name)
        );
        if let Some(f) = &p.filename {
            let _ = write!(head, "; filename=\"{}\"", quote_form(f));
        }
        head.push_str("\r\n");
        if let Some(t) = &p.ctype {
            let _ = write!(head, "Content-Type: {t}\r\n");
        }
        head.push_str("\r\n");
        body.extend_from_slice(head.as_bytes());
        body.extend_from_slice(&p.value);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{b}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={b}"), body)
}

/// A URL curl was given: add `http://` when there is no scheme, accept only http and https, and refuse
/// anything with whitespace or control characters.
fn normalize_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("an empty URL".into());
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("the URL has spaces or control characters".into());
    }
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{}", raw.trim_start_matches('/'))
    };
    let u = url::Url::parse(&candidate).map_err(|_| "not a valid URL".to_string())?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!(
            "only http and https URLs are accepted (curl would also use `{}`, which can read files or reach other services)",
            u.scheme()
        ));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("the URL has no host".into());
    }
    // The URL as typed when the parser reads it the same way (it only adds the `/` of an empty path); otherwise
    // the parser's own form, so that what is shown is what any later parse of it sees.
    let normal = u.to_string();
    let mut as_typed = normal.clone();
    if u.path() == "/"
        && let Some(start) = as_typed.find("://").map(|i| i + 3)
        && let Some(slash) = as_typed[start..].find('/')
    {
        as_typed.remove(start + slash);
    }
    Ok(if candidate == normal || candidate == as_typed {
        candidate
    } else {
        normal
    })
}

fn append_query(url: &str, extra: &str) -> String {
    let (base, frag) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let mut s = base.to_string();
    s.push(if base.contains('?') { '&' } else { '?' });
    s.push_str(extra);
    if let Some(f) = frag {
        s.push('#');
        s.push_str(f);
    }
    s
}

fn finish(index: usize, mut seg: Seg, out: &mut Parsed) {
    if seg.urls.is_empty()
        && seg.notes.is_empty()
        && seg.method.is_none()
        && !seg.has_data
        && seg.form.is_empty()
    {
        // An empty `--next` section.
        return;
    }
    if seg.urls.is_empty() {
        seg.refuse("", "there is no URL in the curl command");
    }
    if seg.notes.iter().any(|n| n.kind == NoteKind::Refused) {
        out.rejected.push(Rejected {
            command: index,
            notes: seg.notes,
        });
        return;
    }

    // The body and what goes with it.
    let mut headers = seg.headers.clone();
    let mut body: Vec<u8> = Vec::new();
    let mut query_data: Option<String> = None;
    if !seg.form.is_empty() {
        if seg.has_data {
            seg.ignored(
                "-d",
                "form fields (-F) and data (-d) cannot be combined; the form wins",
            );
        }
        let (ctype, b) = multipart(&seg.form);
        body = b;
        match headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            Some(p) => {
                if !headers[p].1.to_ascii_lowercase().contains("boundary=") {
                    seg.note(
                        NoteKind::Dropped,
                        "-H Content-Type",
                        "replaced: a multipart body needs its boundary",
                    );
                    headers[p].1 = ctype;
                } else {
                    seg.note(
                        NoteKind::Dropped,
                        "-H Content-Type",
                        "replaced: the boundary has to match the body that was built",
                    );
                    headers[p].1 = ctype;
                }
            }
            None => headers.push(("Content-Type".into(), ctype)),
        }
    } else if seg.has_data {
        let joined = seg.data.join(&b'&');
        if seg.get {
            query_data = Some(lossy(&joined));
        } else if seg.head && seg.method.is_none() {
            seg.ignored("-I", "a HEAD request carries no body; the data was left out");
        } else {
            body = joined;
            if seg.json {
                if !seg.has_header("content-type") {
                    headers.push(("Content-Type".into(), "application/json".into()));
                }
                if !seg.has_header("accept") {
                    headers.push(("Accept".into(), "application/json".into()));
                }
            } else if !seg.has_header("content-type") {
                headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
            }
        }
    }

    // Headers that options set, unless an explicit header is there.
    let set = |seg: &mut Seg, headers: &mut Vec<(String, String)>, flag: &str, name: &str, value: String| {
        if headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            seg.ignored(flag, &format!("an explicit {name} header takes precedence"));
        } else if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            seg.note(NoteKind::Dropped, flag, "the value has control characters");
        } else {
            headers.push((name.to_string(), value));
        }
    };
    if let Some(u) = seg.user.clone() {
        if let Some(f) = seg.non_basic.clone() {
            seg.ignored(
                "-u",
                &format!("{f} needs a challenge from the server; the credentials are not sent as Basic"),
            );
        } else {
            let mut cred = u;
            if !cred.contains(&b':') {
                cred.push(b':');
            }
            set(
                &mut seg,
                &mut headers,
                "-u",
                "Authorization",
                format!("Basic {}", B64.encode(cred)),
            );
        }
    }
    if let Some(t) = seg.bearer.clone() {
        set(
            &mut seg,
            &mut headers,
            "--oauth2-bearer",
            "Authorization",
            format!("Bearer {t}"),
        );
    }
    if let Some((flag, c)) = seg.cookie.clone() {
        set(&mut seg, &mut headers, &flag, "Cookie", c);
    }
    if let Some(a) = seg.user_agent.clone() {
        set(&mut seg, &mut headers, "-A", "User-Agent", a);
    }
    if let Some(r) = seg.referer.clone() {
        set(&mut seg, &mut headers, "-e", "Referer", r);
    }
    if seg.compressed
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
    {
        headers.push(("Accept-Encoding".into(), "gzip, deflate".into()));
    }

    if body.len() > MAX_BODY {
        seg.refuse("", &format!("the body is larger than {} MiB", MAX_BODY >> 20));
        out.rejected.push(Rejected {
            command: index,
            notes: seg.notes,
        });
        return;
    }
    let method = seg.method.clone().unwrap_or_else(|| {
        if seg.head {
            "HEAD"
        } else if seg.get {
            "GET"
        } else if !body.is_empty() || !seg.form.is_empty() || seg.has_data {
            "POST"
        } else {
            "GET"
        }
        .to_string()
    });
    let mut extra_query: Vec<Vec<u8>> = seg.url_query.clone();
    if let Some(q) = &query_data {
        extra_query.push(q.clone().into_bytes());
    }
    // Spaces, control characters and non-ASCII bytes cannot sit in a request line: they are percent-encoded.
    let mut extra = String::new();
    for b in extra_query.join(&b'&') {
        if b <= 0x20 || b >= 0x7f {
            let _ = write!(extra, "%{b:02X}");
        } else {
            extra.push(char::from(b));
        }
    }
    let extra_query = extra;

    for (flag, raw) in &seg.urls {
        let mut notes = seg.notes.clone();
        let url = match normalize_url(raw) {
            Ok(u) => u,
            Err(why) => {
                notes.push(Note {
                    kind: NoteKind::Refused,
                    flag: flag.clone(),
                    reason: why,
                });
                out.rejected.push(Rejected {
                    command: index,
                    notes,
                });
                continue;
            }
        };
        let total: usize = out.requests.iter().map(|d| d.body.len()).sum();
        if out.requests.len() >= MAX_REQUESTS || total + body.len() > MAX_TOTAL_BODY {
            if out.rejected.len() < MAX_REQUESTS {
                out.rejected.push(Rejected {
                    command: index,
                    notes: vec![Note {
                        kind: NoteKind::Refused,
                        flag: String::new(),
                        reason: format!(
                            "at most {MAX_REQUESTS} requests, or {} MiB of bodies, are read from one paste",
                            MAX_TOTAL_BODY >> 20
                        ),
                    }],
                });
            }
            return;
        }
        let url = if extra_query.is_empty() {
            url
        } else {
            match normalize_url(&append_query(&url, &extra_query)) {
                Ok(u) => u,
                Err(why) => {
                    notes.push(Note {
                        kind: NoteKind::Refused,
                        flag: flag.clone(),
                        reason: why,
                    });
                    out.rejected.push(Rejected {
                        command: index,
                        notes,
                    });
                    continue;
                }
            }
        };
        out.requests.push(Draft {
            command: index,
            method: method.clone(),
            url,
            headers: headers.clone(),
            body: body.clone(),
            notes,
        });
    }
}
