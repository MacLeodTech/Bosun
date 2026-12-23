# Scanner gaps against OWASP and MITRE lists, 2026-12-23

Method: the lists were compared with the check ids and a text search of the source on `scanner-improvements`
(655086f). "No check" means the search found none, not that a run proved it. A user can also run external Nuclei
templates, which may cover some exposures; that is not counted here.

Lists used:
- OWASP Web Security Testing Guide, development checklist (latest stable release is 4.2):
  https://github.com/OWASP/wstg/blob/master/checklists/checklist.md
- MITRE CWE Top 25, 2026: https://cwe.mitre.org/top25/
- OWASP API Security Top 10, 2023 (latest): API list, from the edition page and our existing notes
- `docs/owasp-top10.md` (our own Top 10:2025 map; its Gitea line is out of date)

## Found by item 7 (bugs in what exists)

1. Boolean and time SQL injection skip `<select>` fields (DVWA medium, both pages).
2. DOM XSS and desync browser checks get no `-H` session.
3. A hash-route parameter (`#/search?q=`) is not a DOM XSS source.
4. The upload check sends no image `Content-Type`.
5. The weak JWT secret list has 20 entries.

## Gaps against the lists

| Gap | Lists | What exists |
|---|---|---|
| Access control is not part of a scan: missing authentication, IDOR, function-level authorisation | CWE 284, 306, 862, 863, 288, 269; WSTG ATHZ-02..04; API1, API5 | Authorisation matrix, run separately in the UI/API |
| Forced browsing is not part of a scan: backups, admin pages, unlinked files | WSTG CONF-03, CONF-04 | Discovery tool, run separately |
| CSRF | WSTG SESS-05 | Token handling only; no finding |
| NoSQL injection | WSTG INJT-02 | No check |
| Code injection (`eval`) and remote file include | CWE 94, 98; WSTG INJT-05 | Template injection only |
| SSRF without a callback server | CWE 918; WSTG INJT-23 | `active-ssrf-oast` needs `--oast` |
| Mass assignment, parameter pollution | WSTG INJT-16, INJT-18; API3 | No check |
| Login weaknesses: default credentials, no lockout, account enumeration | WSTG ATHN-01, ATHN-02, IDNT-04 | No check (session fixation and JWT exist) |
| Exposed source maps, browser storage, `postMessage`, reverse tabnabbing | WSTG INFO-05, CLNT-10, 11, 13 | No check |
| SSI, CSV and mail injection, HTTP methods, subdomain takeover, cloud storage | WSTG INJT-08, 12, 22; CONF-05, 08, 09 | No check |

Out of reach or out of scope for a web scanner: memory safety (CWE 416, 787, 125, 121, 122), WebAssembly tests,
business logic that needs the requirements, logging and alerting.

## Not useful as yardsticks
MITRE ATT&CK describes attacker behaviour, not web weaknesses. CAPEC and OWASP ASVS are usable but add little
over the testing guide for a scanner: ASVS is a requirements list for developers and auditors.

## Suggested order
1. Gaps 1 and 2 (bugs; they make existing checks miss).
2. Access control in the scan (needs a design; overlaps WP-97).
3. CSRF, discovery as a scan stage, NoSQL, code injection.
4. Gaps 3 to 5, then the rest of the table.
5. A coverage page that maps every WSTG id to a check or a stated reason, so this stays measured.
