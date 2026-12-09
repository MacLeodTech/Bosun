//! HTTP request smuggling, found by timing. Nothing is smuggled: the probe is a request whose `Content-Length` and
//! `Transfer-Encoding: chunked` disagree about where the body ends, built so that one reading of it is complete and
//! the other is not. A server (or a front end and back end in a row) that reads the incomplete way waits for bytes
//! that never come; the others answer at once. Two hangs, each framed by a request that is answered at once, are
//! the evidence.

use std::time::{Duration, Instant};

use crate::checks::{Hit, report};
use crate::{Confidence, Point, Req, Severity, Shared, Strength};

pub const REQUEST_SMUGGLING: &str = "active-request-smuggling";

/// How long a request may be left unanswered before it counts as waiting.
const HANG: Duration = Duration::from_secs(4);

/// The two framings the check tries. Each is `(name, headers, body)`: the body is complete under the framing the
/// *first* server reads and short under the other.
struct Probe {
    name: &'static str,
    headers: &'static [&'static str],
    body: &'static str,
    /// What the hang means.
    meaning: &'static str,
}

/// A front end that frames by `Content-Length` (4 bytes: `1\r\nA`) in front of a back end that frames by
/// `Transfer-Encoding`: the back end is left waiting for the rest of the chunk. A server that reads the chunks
/// itself finds `X` is not a chunk size and answers 400.
const CL_TE: Probe = Probe {
    name: "CL.TE",
    headers: &["Transfer-Encoding: chunked", "Content-Length: 4"],
    body: "1\r\nA\r\nX\r\n",
    meaning: "the front end reads the body by Content-Length and the back end by Transfer-Encoding",
};

/// [`CL_TE`] with the `Transfer-Encoding` header written so that a strict front end does not recognise it (and so
/// frames by `Content-Length`) while a lenient back end still does. Tried at medium strength and up.
const OBFUSCATED: &[Probe] = &[
    Probe {
        name: "CL.TE (`Transfer-Encoding: xchunked`)",
        headers: &["Transfer-Encoding: xchunked", "Content-Length: 4"],
        ..CL_TE
    },
    Probe {
        name: "CL.TE (a space before the colon)",
        headers: &["Transfer-Encoding : chunked", "Content-Length: 4"],
        ..CL_TE
    },
    Probe {
        name: "CL.TE (a tab before the value)",
        headers: &["Transfer-Encoding:\tchunked", "Content-Length: 4"],
        ..CL_TE
    },
    Probe {
        name: "CL.TE (a second `Transfer-Encoding` header)",
        headers: &[
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: identity",
            "Content-Length: 4",
        ],
        ..CL_TE
    },
];

/// A front end that frames by `Transfer-Encoding` (the chunks end at `0`) in front of a back end that frames by
/// `Content-Length` (6): the back end is left waiting for one more byte. Riskier than [`CL_TE`]: a back-end
/// connection left waiting for a byte takes the first byte of the next request sent over it, so it runs only at
/// high strength.
const TE_CL: Probe = Probe {
    name: "TE.CL",
    headers: &["Transfer-Encoding: chunked", "Content-Length: 6"],
    body: "0\r\n\r\nX",
    meaning: "the front end reads the body by Transfer-Encoding and the back end by Content-Length",
};

/// A request with an ordinary body, to know the server answers promptly at all: the id of its flow if it did.
async fn answered_at_once(sh: &Shared, req: &Req) -> Option<i64> {
    let raw = req.framing_probe(&["Content-Type: text/plain", "Content-Length: 3"], "bsn");
    let started = Instant::now();
    let a = sh.send_framed(req, raw, HANG).await?;
    (started.elapsed() < HANG / 2).then_some(a.flow_id)
}

/// Whether the request is left unanswered for the whole of [`HANG`].
async fn hangs(sh: &Shared, req: &Req, p: &Probe) -> Option<bool> {
    let started = Instant::now();
    let a = sh.send_framed(req, p.raw(req), HANG).await;
    if a.is_some() {
        return Some(false);
    }
    // No answer: only a wait that ran its course is a hang. A refusal or a stop comes back at once.
    (started.elapsed() >= HANG - Duration::from_millis(500)).then_some(true)
}

impl Probe {
    fn raw(&self, req: &Req) -> Vec<u8> {
        req.framing_probe(self.headers, self.body)
    }
}

pub(crate) async fn smuggling(sh: &Shared, req: &Req) {
    if !sh.first_smuggle(req) {
        return;
    }
    http1(sh, req).await;
    if req.scheme == bosun_model::Scheme::Https {
        downgrade(sh, req).await;
    }
}

async fn http1(sh: &Shared, req: &Req) {
    let mut probes: Vec<&Probe> = vec![&CL_TE];
    if sh.opts.strength == Strength::High {
        probes.push(&TE_CL);
    }
    if sh.opts.strength != Strength::Low {
        probes.extend(OBFUSCATED);
    }
    for p in probes {
        if answered_at_once(sh, req).await.is_none() {
            return;
        }
        // Two hangs, so one slow answer is not taken for one, and a request after them that is answered at once,
        // so a server that went down in between is not either.
        if hangs(sh, req, p).await != Some(true) || hangs(sh, req, p).await != Some(true) {
            continue;
        }
        // The flow that is linked is that last ordinary request: the hung ones leave no answer to record.
        let Some(flow) = answered_at_once(sh, req).await else {
            return;
        };
        let raw = p.raw(req);
        report(
            sh,
            req,
            &Point::Whole,
            flow,
            Hit {
                check: REQUEST_SMUGGLING,
                title: "Possible HTTP request smuggling",
                severity: Severity::High,
                confidence: Confidence::Firm,
                payload: String::from_utf8_lossy(&raw).replace("\r\n", "\\r\\n"),
                detail: format!(
                    "A request with both `Content-Length` and `Transfer-Encoding: chunked`, built so that a server \
                     reading one of them sees the whole body and a server reading the other sees it cut short, was \
                     left unanswered for {} seconds twice, while an ordinary request was answered at once before \
                     and after. That fits a pair of servers that disagree about where a request ends: {} ({}). \
                     Timing only: nothing was smuggled, so confirm it with a request that is read as two.",
                    HANG.as_secs(),
                    p.name,
                    p.meaning
                ),
                remediation: "Make the front end and the back end agree on one framing: reject requests that carry both Content-Length and Transfer-Encoding, refuse obfuscated Transfer-Encoding, prefer HTTP/2 end to end, and do not reuse back-end connections across users.",
                cwe: 444,
            },
        );
        return;
    }
}

/// How a request is sent over HTTP/2 for the downgrade probes.
struct H2Probe {
    name: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static [u8],
    meaning: &'static str,
    /// Only at high strength: the back end is left waiting for bytes that are not coming, and takes the first of the
    /// next request on its connection.
    high_only: bool,
}

/// A front end that speaks HTTP/2 to the client and HTTP/1.1 to the back end, and passes `Transfer-Encoding` through
/// (HTTP/2 forbids it): the back end finds a chunked body that never ends.
const H2_TE: H2Probe = H2Probe {
    name: "H2.TE",
    headers: &[("content-type", "text/plain"), ("transfer-encoding", "chunked")],
    body: b"1\r\nA\r\n",
    meaning: "the front end accepts a `transfer-encoding` header over HTTP/2 and passes it to a back end that reads it",
    high_only: false,
};

/// The same front end passing a `content-length` that is longer than the body it saw (HTTP/2 frames the body by
/// itself and a front end should reject the mismatch): the back end waits for the rest.
const H2_CL: H2Probe = H2Probe {
    name: "H2.CL",
    headers: &[("content-type", "text/plain"), ("content-length", "10")],
    body: b"A",
    meaning: "the front end passes a `content-length` that does not match the body over HTTP/2 to a back end that reads it",
    high_only: true,
};

fn h2_control(req: &Req) -> bosun_http::h2::H2Request {
    req.h2_probe(&[("content-type", "text/plain"), ("content-length", "3")], b"bsn")
}

/// An ordinary HTTP/2 request answered at once: the id of its flow.
async fn h2_at_once(sh: &Shared, req: &Req) -> Option<i64> {
    let started = Instant::now();
    let a = sh.send_h2_framed(req, h2_control(req), HANG).await?;
    (started.elapsed() < HANG / 2).then_some(a.flow_id)
}

async fn h2_hangs(sh: &Shared, req: &Req, p: &H2Probe) -> bool {
    let started = Instant::now();
    let a = sh
        .send_h2_framed(req, req.h2_probe(p.headers, p.body), HANG)
        .await;
    a.is_none() && started.elapsed() >= HANG - Duration::from_millis(500)
}

/// HTTP/2 downgrade smuggling by timing, on a target that negotiates h2. As for HTTP/1.1: two hangs between requests
/// that are answered at once. A target without h2 gives no answer to the control request and is left alone.
async fn downgrade(sh: &Shared, req: &Req) {
    for p in [&H2_TE, &H2_CL] {
        if p.high_only && sh.opts.strength != Strength::High {
            continue;
        }
        if h2_at_once(sh, req).await.is_none() {
            return;
        }
        if !h2_hangs(sh, req, p).await || !h2_hangs(sh, req, p).await {
            continue;
        }
        let Some(flow) = h2_at_once(sh, req).await else {
            return;
        };
        let heads: Vec<String> = p.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        report(
            sh,
            req,
            &Point::Whole,
            flow,
            Hit {
                check: REQUEST_SMUGGLING,
                title: "Possible HTTP/2 request smuggling (downgrade)",
                severity: Severity::High,
                confidence: Confidence::Firm,
                payload: format!(
                    "HTTP/2 POST, {}, body {:?}",
                    heads.join(", "),
                    String::from_utf8_lossy(p.body)
                ),
                detail: format!(
                    "An HTTP/2 request whose framing headers disagree with its body was left unanswered for {} \
                     seconds twice, while an ordinary HTTP/2 request was answered at once before and after. That \
                     fits a front end that downgrades HTTP/2 to HTTP/1.1 without checking them: {} ({}). Timing \
                     only: nothing was smuggled, so confirm it with a request that is read as two.",
                    HANG.as_secs(),
                    p.name,
                    p.meaning
                ),
                remediation: "Reject HTTP/2 requests that carry transfer-encoding or a content-length that differs from the body, rebuild the framing when downgrading, or use HTTP/2 to the back end.",
                cwe: 444,
            },
        );
        return;
    }
}
