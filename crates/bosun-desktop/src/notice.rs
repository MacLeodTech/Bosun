//! Telling the person why the last run ended. A release build has no console, and when the engine dies the window
//! closes with nothing on screen, so `fail` leaves the reason in `desktop-error.txt`. The next launch reads it once,
//! deletes it and shows it in a small window of its own.
//!
//! The page is a `data:` URL with no script and a CSP that allows none, in a window that has no IPC (see
//! `capabilities/default.json`) and may not navigate anywhere. Everything in the text is escaped: the reason can
//! carry the engine's own words.

use std::path::Path;

/// The file `fail` writes in the data directory.
pub const FILE: &str = "desktop-error.txt";
/// Longer reasons are cut: this is a notice, not a log.
const MAX_BYTES: usize = 4096;

/// The reason the last run ended, if one was left. The file is removed, so it is shown once.
pub fn take_last_error(dir: &Path) -> Option<String> {
    let path = dir.join(FILE);
    let bytes = std::fs::read(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_BYTES)]);
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The notice as a complete HTML page.
pub fn page(reason: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>Bosun</title>\
         <style>body{{font:14px -apple-system,Segoe UI,sans-serif;margin:24px;color:#222}}\
         h1{{font-size:16px;margin:0 0 12px}}pre{{white-space:pre-wrap;background:#f4f4f4;padding:10px;border-radius:4px}}\
         @media (prefers-color-scheme:dark){{body{{background:#1e1e1e;color:#ddd}}pre{{background:#2a2a2a}}}}</style>\
         </head><body><h1>Bosun stopped the last time it ran</h1><pre>{}</pre>\
         <p>You can close this window. Starting Bosun again is safe: nothing was lost.</p></body></html>",
        escape(reason)
    )
}

/// `data:` URL for a page: every byte that is not unreserved is percent-encoded.
pub fn data_url(html: &str) -> String {
    let mut out = String::from("data:text/html;charset=utf-8,");
    for b in html.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("bosun-notice-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_reason_is_read_once_and_the_file_removed() {
        let d = tmp(&format!("{}", line!()));
        assert_eq!(take_last_error(&d), None);
        std::fs::write(d.join(FILE), "the engine stopped unexpectedly (signal: 9)\n").unwrap();
        assert_eq!(
            take_last_error(&d).as_deref(),
            Some("the engine stopped unexpectedly (signal: 9)")
        );
        assert!(!&d.join(FILE).exists());
        assert_eq!(take_last_error(&d), None);
    }

    #[test]
    fn an_empty_or_blank_file_shows_nothing_but_is_still_removed() {
        let d = tmp(&format!("{}", line!()));
        std::fs::write(d.join(FILE), "  \n").unwrap();
        assert_eq!(take_last_error(&d), None);
        assert!(!&d.join(FILE).exists());
    }

    #[test]
    fn a_long_reason_is_cut() {
        let d = tmp(&format!("{}", line!()));
        std::fs::write(d.join(FILE), "x".repeat(100_000)).unwrap();
        assert_eq!(take_last_error(&d).unwrap().len(), MAX_BYTES);
    }

    #[test]
    fn markup_in_the_reason_cannot_reach_the_page() {
        let evil = "</pre><script>alert(1)</script><img src=x onerror=alert(2)> \"'&";
        let html = page(evil);
        assert!(!html.contains("<script"), "{html}");
        assert!(!html.contains("<img"), "{html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("default-src 'none'"));
    }

    #[test]
    fn the_data_url_has_no_raw_markup_or_spaces() {
        let u = data_url(&page("a b <c>"));
        let body = u.strip_prefix("data:text/html;charset=utf-8,").unwrap();
        assert!(
            body.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b))
        );
        assert!(body.contains("%3Cpre%3E"));
    }
}
