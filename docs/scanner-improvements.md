# Scanner improvements: order of work (2026-12-22)

Ten areas, in the order to take them: first what protects and measures the rest, then misses in checks that exist,
then new capability. Sizes are relative (S, M, L). Each item gets a test that fails without it, and a check against
real application behaviour, never one shaped to a benchmark page.

| Order | Item | Size | Done when |
|---|---|---|---|
| 1 | Recall gate on every pull request that touches the scanner; OWASP Benchmark weekly | S | A lost expected case fails the check |
| 2 | Score what is already detected (insecure cookie has no rule mapped in the bench) | S | The class is scored from real findings, or shown to be a real miss |
| 3 | Notice a lost session without a logged-out rule; pass a form's page on to the scan | M | A scan that is signed out says so |
| 4 | Sample the 265 missed injection cases; add command injection payloads that break out of quotes and use new lines | M | Causes written down; recall up with no new false positive |
| 5 | Time-based SQL injection for more databases | M | Testbed cases per database |
| 6 | One clear switch for checks that change data ("this is a test system") | S | Stored XSS and upload checks run when it is on, audited |
| 7 | A truth case for each of the checks that has none | L | `python3 bench/run.py coverage` shows no untested check |
| 8 | Access control: scan with two logins and compare what each reaches | L | Design approved first |
| 9 | APIs: full OpenAPI/GraphQL import, page tokens, WebSocket messages (WP-108) | L | Design approved first |
| 10 | DOM issues and signed-in single-page apps (WP-109, WP-110) | L | Design approved first |
