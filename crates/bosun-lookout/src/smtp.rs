//! A receive-only SMTP dialogue, as a state machine with no I/O.
//!
//! [`Session::feed`] is the parser of untrusted input (fuzzed). It accepts mail for names in the zone and delivers
//! it nowhere: a finished message is handed to the caller as a [`Mail`] to record. It never relays, never
//! connects out, has no STARTTLS and no authentication, and every size it grows with is capped.

/// Longest command line accepted (RFC 5321 says 512; some clients send more). Longer closes the connection.
pub const MAX_LINE: usize = 1024;
const MAX_RCPT: usize = 100;
const MAX_COMMANDS: u32 = 300;

/// A message the dialogue completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    pub helo: String,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    /// The message as received, dot-unstuffed.
    pub data: Vec<u8>,
}

/// What came out of feeding bytes in.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Feed {
    /// Bytes to send to the client.
    pub reply: Vec<u8>,
    pub mails: Vec<Mail>,
    /// Close the connection after sending `reply`.
    pub close: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Commands,
    Data,
    /// The message was too big: swallow it up to the end-of-data line.
    Discard,
    Closed,
}

pub struct Session {
    domain: String,
    max_message: usize,
    state: State,
    buf: Vec<u8>,
    commands: u32,
    helo: String,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    data: Vec<u8>,
}

impl Session {
    /// `domain` is the zone: recipients must be under it.
    pub fn new(domain: &str, max_message: usize) -> Self {
        Self {
            domain: domain.to_string(),
            max_message,
            state: State::Commands,
            buf: Vec::new(),
            commands: 0,
            helo: String::new(),
            mail_from: None,
            rcpt_to: Vec::new(),
            data: Vec::new(),
        }
    }

    pub fn greeting(&self) -> Vec<u8> {
        format!("220 {} ESMTP ready\r\n", self.domain).into_bytes()
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// Feed bytes received from the client, in any piece sizes.
    pub fn feed(&mut self, bytes: &[u8]) -> Feed {
        let mut out = Feed::default();
        if self.state == State::Closed {
            out.close = true;
            return out;
        }
        self.buf.extend_from_slice(bytes);
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=nl).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.line(&line, &mut out);
            if self.state == State::Closed {
                out.close = true;
                self.buf.clear();
                return out;
            }
        }
        if self.buf.len() > MAX_LINE {
            out.reply.extend_from_slice(b"500 line too long\r\n");
            self.close(&mut out);
        }
        out
    }

    fn close(&mut self, out: &mut Feed) {
        self.state = State::Closed;
        out.close = true;
        self.buf.clear();
        self.data.clear();
    }

    fn reply(out: &mut Feed, s: &str) {
        out.reply.extend_from_slice(s.as_bytes());
        out.reply.extend_from_slice(b"\r\n");
    }

    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
        self.data.clear();
    }

    fn line(&mut self, line: &[u8], out: &mut Feed) {
        match self.state {
            State::Data => self.data_line(line, out),
            State::Discard => {
                if line == b"." {
                    self.state = State::Commands;
                    self.reset_transaction();
                }
            }
            State::Commands => self.command(line, out),
            State::Closed => {}
        }
    }

    fn data_line(&mut self, line: &[u8], out: &mut Feed) {
        if line == b"." {
            self.state = State::Commands;
            let mail = Mail {
                helo: self.helo.clone(),
                mail_from: self.mail_from.take().unwrap_or_default(),
                rcpt_to: std::mem::take(&mut self.rcpt_to),
                data: std::mem::take(&mut self.data),
            };
            out.mails.push(mail);
            Self::reply(out, "250 OK");
            return;
        }
        let line = line
            .strip_prefix(b".")
            .filter(|_| line.starts_with(b".."))
            .unwrap_or(line);
        if self.data.len() + line.len() + 2 > self.max_message {
            self.data.clear();
            self.state = State::Discard;
            Self::reply(out, "552 message too large");
            return;
        }
        self.data.extend_from_slice(line);
        self.data.extend_from_slice(b"\r\n");
    }

    fn command(&mut self, line: &[u8], out: &mut Feed) {
        self.commands += 1;
        if self.commands > MAX_COMMANDS {
            Self::reply(out, "421 too many commands");
            self.close(out);
            return;
        }
        let text = String::from_utf8_lossy(line);
        let text = text.trim();
        let (verb, rest) = text.split_once([' ', '\t']).unwrap_or((text, ""));
        let rest = rest.trim();
        match verb.to_ascii_uppercase().as_str() {
            "HELO" | "EHLO" => {
                self.reset_transaction();
                self.helo = cap(rest, 255);
                if verb.eq_ignore_ascii_case("EHLO") {
                    out.reply.extend_from_slice(
                        format!(
                            "250-{}\r\n250-8BITMIME\r\n250 SIZE {}\r\n",
                            self.domain, self.max_message
                        )
                        .as_bytes(),
                    );
                } else {
                    Self::reply(out, &format!("250 {}", self.domain));
                }
            }
            "MAIL" => {
                let Some(addr) = path_after(rest, "FROM:") else {
                    return Self::reply(out, "501 syntax: MAIL FROM:<address>");
                };
                self.reset_transaction();
                self.mail_from = Some(cap(&addr, 320));
                Self::reply(out, "250 OK");
            }
            "RCPT" => {
                let Some(addr) = path_after(rest, "TO:") else {
                    return Self::reply(out, "501 syntax: RCPT TO:<address>");
                };
                if self.mail_from.is_none() {
                    return Self::reply(out, "503 MAIL first");
                }
                if self.rcpt_to.len() >= MAX_RCPT {
                    return Self::reply(out, "452 too many recipients");
                }
                let host = addr.rsplit_once('@').map_or("", |(_, h)| h).to_ascii_lowercase();
                let ours = host == self.domain || host.ends_with(&format!(".{}", self.domain));
                if !ours {
                    // Not a relay.
                    return Self::reply(out, "550 relay not permitted");
                }
                self.rcpt_to.push(cap(&addr, 320));
                Self::reply(out, "250 OK");
            }
            "DATA" => {
                if self.mail_from.is_none() || self.rcpt_to.is_empty() {
                    return Self::reply(out, "503 MAIL and RCPT first");
                }
                self.state = State::Data;
                Self::reply(out, "354 end data with <CR><LF>.<CR><LF>");
            }
            "RSET" => {
                self.reset_transaction();
                Self::reply(out, "250 OK");
            }
            "NOOP" => Self::reply(out, "250 OK"),
            "VRFY" | "EXPN" => Self::reply(out, "252 cannot verify"),
            "QUIT" => {
                Self::reply(out, "221 bye");
                self.close(out);
            }
            "STARTTLS" => Self::reply(out, "502 not supported"),
            "" => Self::reply(out, "500 empty command"),
            _ => Self::reply(out, "500 unrecognised command"),
        }
    }
}

/// The address of `FROM:<a@b> SIZE=1` or `TO: <a@b>`, without the brackets; the empty string for `<>`.
fn path_after(rest: &str, key: &str) -> Option<String> {
    let head = rest.get(..key.len())?;
    if !head.eq_ignore_ascii_case(key) {
        return None;
    }
    let tail = rest[key.len()..].trim_start();
    if let Some(inner) = tail.strip_prefix('<') {
        let (addr, _) = inner.split_once('>')?;
        Some(addr.to_string())
    } else {
        let addr = tail.split_whitespace().next()?;
        Some(addr.to_string())
    }
}

fn cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn run(s: &mut Session, input: &str) -> Feed {
        s.feed(input.as_bytes())
    }

    fn text(f: &Feed) -> String {
        String::from_utf8_lossy(&f.reply).into_owned()
    }

    #[test]
    fn a_full_dialogue_yields_a_mail() {
        let mut s = Session::new("oast.test", 10_000);
        assert!(
            String::from_utf8(s.greeting())
                .unwrap()
                .starts_with("220 oast.test")
        );
        let f = run(
            &mut s,
            "EHLO client.example\r\nMAIL FROM:<a@b.example> SIZE=5\r\nRCPT TO:<Bob@Tok.oast.test>\r\nDATA\r\n",
        );
        let t = text(&f);
        assert!(t.contains("250-oast.test") && t.contains("354 "), "{t}");
        let f = run(&mut s, "Subject: hi\r\n..dotted\r\n\r\nbody\r\n.\r\nQUIT\r\n");
        assert_eq!(f.mails.len(), 1);
        let m = &f.mails[0];
        assert_eq!(m.helo, "client.example");
        assert_eq!(m.mail_from, "a@b.example");
        assert_eq!(m.rcpt_to, vec!["Bob@Tok.oast.test"]);
        assert_eq!(m.data, b"Subject: hi\r\n.dotted\r\n\r\nbody\r\n");
        assert!(f.close && s.is_closed());
        assert!(text(&f).contains("221"));
    }

    #[test]
    fn bytes_may_arrive_one_at_a_time() {
        let mut s = Session::new("oast.test", 10_000);
        let input = "HELO x\r\nMAIL FROM:<>\r\nRCPT TO:<u@t.oast.test>\r\nDATA\r\nhello\r\n.\r\n";
        let mut mails = 0;
        for b in input.bytes() {
            mails += s.feed(&[b]).mails.len();
        }
        assert_eq!(mails, 1);
    }

    #[test]
    fn relaying_and_bad_order_are_refused() {
        let mut s = Session::new("oast.test", 10_000);
        assert!(text(&run(&mut s, "RCPT TO:<a@oast.test>\r\n")).starts_with("503"));
        assert!(text(&run(&mut s, "DATA\r\n")).starts_with("503"));
        run(&mut s, "MAIL FROM:<a@b>\r\n");
        assert!(text(&run(&mut s, "RCPT TO:<a@evil.test>\r\n")).starts_with("550"));
        assert!(text(&run(&mut s, "RCPT TO:<a@notoast.test>\r\n")).starts_with("550"));
        assert!(text(&run(&mut s, "RCPT TO:<a@oast.test.evil.com>\r\n")).starts_with("550"));
        assert!(text(&run(&mut s, "DATA\r\n")).starts_with("503"));
        assert!(text(&run(&mut s, "MAIL TO:<a>\r\n")).starts_with("501"));
        assert!(text(&run(&mut s, "BOGUS\r\n")).starts_with("500"));
        assert!(text(&run(&mut s, "STARTTLS\r\n")).starts_with("502"));
    }

    #[test]
    fn oversize_messages_are_refused_and_swallowed() {
        let mut s = Session::new("oast.test", 100);
        run(&mut s, "MAIL FROM:<a@b>\r\nRCPT TO:<a@t.oast.test>\r\nDATA\r\n");
        let big = "x".repeat(60);
        let f = run(&mut s, &format!("{big}\r\n{big}\r\n{big}\r\n.\r\nNOOP\r\n"));
        assert!(f.mails.is_empty());
        let t = text(&f);
        assert!(t.contains("552") && t.contains("250 OK"), "{t}");
        assert!(!s.is_closed());
    }

    #[test]
    fn long_lines_and_command_floods_close_the_connection() {
        let mut s = Session::new("oast.test", 100);
        let f = s.feed(&vec![b'a'; MAX_LINE + 1]);
        assert!(f.close && text(&f).starts_with("500"));
        assert!(s.feed(b"NOOP\r\n").close);
        let mut s = Session::new("oast.test", 100);
        let mut closed = false;
        for _ in 0..=MAX_COMMANDS {
            closed = s.feed(b"NOOP\r\n").close;
        }
        assert!(closed);
    }

    #[test]
    fn recipient_count_is_capped() {
        let mut s = Session::new("oast.test", 100);
        run(&mut s, "MAIL FROM:<a@b>\r\n");
        let mut last = String::new();
        for i in 0..=MAX_RCPT {
            last = text(&run(&mut s, &format!("RCPT TO:<u{i}@t.oast.test>\r\n")));
        }
        assert!(last.starts_with("452"));
    }

    proptest! {
        #[test]
        fn never_panics_and_stays_bounded(chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..20)) {
            let mut s = Session::new("oast.test", 500);
            for c in &chunks {
                s.feed(c);
                prop_assert!(s.buf.len() <= MAX_LINE + 300);
                prop_assert!(s.data.len() <= 500);
            }
        }
    }
}
