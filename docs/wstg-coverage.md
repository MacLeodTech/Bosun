# What Bosun checks, against the OWASP testing guide

One row per test in the [OWASP Web Security Testing Guide 4.2](https://owasp.org/www-project-web-security-testing-guide/v42/),
with the ids from its checklist. Last reviewed 2026-12-26.

- **Yes**: a scan or the passive rules look for it. It does not mean every form of the flaw is found;
  `docs/benchmarks.md` says what is measured.
- **Partly**: something looks for part of it; the note says what is missing.
- **Manual**: Bosun has a tool that helps, and a person has to judge.
- **Planned**: a task in `docs/superpowers/plans/` (phase 4 or 5).
- **No**: not checked, with the reason.

Ids starting `active-` are sent by `bosun scan`; several run only when named, on a test system or with an OAST
server (`bosun scan --help`). Other ids are passive rules, applied to traffic that is already there.

## Information gathering

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-INFO-01 | Search engine leaks | No | Needs third-party search engines; a scan stays in scope |
| WSTG-INFO-02 | Web server fingerprint | Yes | `version-disclosure`, `backend-server-disclosure`, `technology-fingerprint` |
| WSTG-INFO-03 | Metafiles | Partly | The crawler reads `robots.txt` and sitemaps and discovery asks for the usual files; nothing judges what they reveal |
| WSTG-INFO-04 | Applications on the server | No | Other ports and virtual hosts are outside the scope a user gave |
| WSTG-INFO-05 | Leaks in page content | Partly | `suspicious-comments`, `private-ip-disclosure`, `email-disclosure`, `aws-access-key-id`, `private-key`, `source-map-disclosure`, `package-file-disclosure` |
| WSTG-INFO-06 | Entry points | Yes | Crawler, browser crawl, API description import, parameter discovery |
| WSTG-INFO-07 | Execution paths | Manual | Sitemap and history |
| WSTG-INFO-08 | Framework fingerprint | Yes | `technology-fingerprint`, `vulnerable-component`, `vulnerable-js-library`, `x-aspnet-version-header`, `x-debug-token-header` |
| WSTG-INFO-09 | Application fingerprint | Partly | As above; no database of applications |
| WSTG-INFO-10 | Architecture | Manual | A person reads it from the above |

## Configuration and deployment

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-CONF-01 | Network infrastructure | No | Not a web scanner's job |
| WSTG-CONF-02 | Platform configuration | Partly | `directory-listing`, `debug-page`, `stack-trace-disclosure`, `active-host-header`; `active-exposed-console` |
| WSTG-CONF-03 | File extension handling | Partly | `php-source-disclosure`, `server-page-source-disclosure`; no probe per extension |
| WSTG-CONF-04 | Backup and unlinked files | Yes | `active-exposed-file` (discovery), `git-metadata-disclosure` |
| WSTG-CONF-05 | Admin interfaces | Partly | `active-exposed-console` (six well-known ones); other admin pages are found by discovery, not judged |
| WSTG-CONF-06 | HTTP methods | Partly | `active-http-methods` (`TRACE`, WebDAV); nothing is tried that could change data |
| WSTG-CONF-07 | Strict transport security | Yes | `hsts-missing` |
| WSTG-CONF-08 | Cross-domain policy files | Partly | Discovery asks for them; their content is not judged |
| WSTG-CONF-09 | File permissions | No | Needs access to the server |
| WSTG-CONF-10 | Subdomain takeover | Partly | `subdomain-takeover` (the provider's "nothing here" page on a name the scan visits; DNS records are not read) |
| WSTG-CONF-11 | Cloud storage | Partly | `open-cloud-storage` (a listing the scan is answered with; bucket names are not guessed) |

## Identity management

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-IDNT-01 | Role definitions | Manual | The authorisation matrix compares the roles the user names |
| WSTG-IDNT-02 | Registration | No | Needs the application's own rules |
| WSTG-IDNT-03 | Account provisioning | No | Needs the application's own rules |
| WSTG-IDNT-04 | Account enumeration | Yes | `active-user-enumeration` (the login form; not registration or password reset) |
| WSTG-IDNT-05 | User name policy | No | Needs registration |

## Authentication

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-ATHN-01 | Credentials over plain HTTP | Yes | `cleartext-credentials`, `mixed-content-active` |
| WSTG-ATHN-02 | Default credentials | Yes | `active-default-credentials` |
| WSTG-ATHN-03 | Lock out | Yes | `active-no-lockout` |
| WSTG-ATHN-04 | Bypassing authentication | Partly | `active-missing-auth`, `active-sqli-boolean` on login forms |
| WSTG-ATHN-05 | Remember password | Partly | `password-autocomplete` |
| WSTG-ATHN-06 | Browser cache | Yes | `cacheable-sensitive-response` |
| WSTG-ATHN-07 | Password policy | No | Needs registration or a password change, which changes data |
| WSTG-ATHN-08 | Security questions | No | A person judges the questions |
| WSTG-ATHN-09 | Password change and reset | Partly | `active-csrf`, `active-host-header` (reset links); the reset flow itself is not followed |
| WSTG-ATHN-10 | Other login channels | Manual | Add the other channel to the scope and scan it |

## Authorisation

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-ATHZ-01 | Directory traversal and file include | Yes | `active-path-traversal`, `active-rfi` |
| WSTG-ATHZ-02 | Bypassing authorisation | Yes | `active-missing-auth`, `active-broken-access` |
| WSTG-ATHZ-03 | Privilege escalation | Partly | `active-broken-access` with a lower-privilege second account; a role sent in the request is not changed |
| WSTG-ATHZ-04 | Insecure direct object references | Partly | `active-broken-access` for what the second account was never shown; ids are not guessed |

## Session management

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-SESS-01 | Session scheme | Partly | `active-predictable-session` (ids that repeat, count up or hardly vary); the Sequencer judges how random they are |
| WSTG-SESS-02 | Cookie attributes | Yes | `active-session`, `cookie-no-secure`, `cookie-no-httponly`, `cookie-no-samesite`, `loosely-scoped-cookie` |
| WSTG-SESS-03 | Session fixation | Yes | `active-session` |
| WSTG-SESS-04 | Exposed session variables | Partly | `sensitive-info-in-url`, `cacheable-sensitive-response`, `token-in-browser-storage` |
| WSTG-SESS-05 | Cross-site request forgery | Yes | `active-csrf` |
| WSTG-SESS-06 | Logout | No | Signing out ends the scan's own session |
| WSTG-SESS-07 | Session timeout | No | Needs hours of waiting |
| WSTG-SESS-08 | Session puzzling | No | Needs the application's own rules |
| WSTG-SESS-09 | Session hijacking | Partly | `hsts-missing`, `cookie-no-secure` |

## Input validation

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-INPV-01 | Reflected XSS | Yes | `active-xss-reflected` |
| WSTG-INPV-02 | Stored XSS | Yes | `active-xss-stored`, `active-xss-blind` |
| WSTG-INPV-03 | HTTP verb tampering | No | Proof needs sending a method that changes data |
| WSTG-INPV-04 | Parameter pollution | Partly | `active-parameter-pollution` (a value added to a link on the page; server-side merging is not judged) |
| WSTG-INPV-05 | SQL injection, NoSQL and ORM | Yes | `active-sqli-error`, `active-sqli-boolean`, `active-sqli-time`, `active-sqli-oast`, `active-sqli-fingerprint`, `active-nosqli`, `sql-error-disclosure` |
| WSTG-INPV-06 | LDAP injection | Yes | `active-ldap-injection` |
| WSTG-INPV-07 | XML injection | Partly | `active-xxe`, `active-xxe-oast`, `active-xpath-injection`, `active-xslt`; no check for injected XML tags |
| WSTG-INPV-08 | SSI injection | Yes | `active-ssi` |
| WSTG-INPV-09 | XPath injection | Yes | `active-xpath-injection` |
| WSTG-INPV-10 | Mail command injection | Partly | `active-mail-injection` (proven when a callback server receives the added recipient; otherwise needs the mail server's error to show) |
| WSTG-INPV-11 | Code injection and file inclusion | Yes | `active-code-injection`, `active-rfi`, `active-path-traversal` |
| WSTG-INPV-12 | Command injection | Yes | `active-cmd-injection`, `active-cmdi-oast` |
| WSTG-INPV-13 | Buffer overflow, format string | No | Memory safety is out of reach over HTTP |
| WSTG-INPV-14 | Stored, later-triggered flaws | Partly | `active-xss-stored`, `active-xss-blind` and the OAST checks |
| WSTG-INPV-15 | Response splitting and smuggling | Yes | `active-crlf-injection`, `active-request-smuggling`, `active-client-side-desync` |
| WSTG-INPV-16 | Watching incoming requests | Manual | The proxy and history |
| WSTG-INPV-17 | Host header injection | Yes | `active-host-header`, `active-cache-poisoning`, `active-dns-rebinding-oast` |
| WSTG-INPV-18 | Server-side template injection | Yes | `active-ssti`, `active-el-injection` |
| WSTG-INPV-19 | Server-side request forgery | Partly | `active-ssrf-oast` needs an OAST server the target can reach |

## Error handling and cryptography

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-ERRH-01 | Improper error handling | Yes | `application-error-disclosure` |
| WSTG-ERRH-02 | Stack traces | Yes | `stack-trace-disclosure`, `debug-page` |
| WSTG-CRYP-01 | Weak TLS | Yes | `active-tls` |
| WSTG-CRYP-02 | Padding oracle | No | Not planned |
| WSTG-CRYP-03 | Sensitive data over plain channels | Yes | `cleartext-credentials` |
| WSTG-CRYP-04 | Weak encryption | Partly | `active-jwt`, `jwt-weak-secret`, `jwt-alg-none`; other values are not analysed |

## Business logic

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-BUSL-01 | Data validation | No | Needs the application's rules |
| WSTG-BUSL-02 | Forging requests | Manual | Repeater and intercept |
| WSTG-BUSL-03 | Integrity checks | No | Needs the application's rules |
| WSTG-BUSL-04 | Process timing | No | Needs the application's rules; `active-timing-hint` is for injection only |
| WSTG-BUSL-05 | Use limits | Partly | `active-race-condition` |
| WSTG-BUSL-06 | Skipping steps in a flow | No | Needs the application's rules |
| WSTG-BUSL-07 | Defences against misuse | No | Needs the application's rules |
| WSTG-BUSL-08 | Unexpected file types | Partly | `active-file-upload` |
| WSTG-BUSL-09 | Malicious files | Partly | `active-file-upload` (a script extension); no malware samples |

## Client side

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-CLNT-01 | DOM XSS | Partly | `active-dom-xss` (browser; sources: query and hash parameters, fragment, `window.name`, messages, referrer); signed-in single-page apps are phase 5 |
| WSTG-CLNT-02 | JavaScript execution | Partly | `active-dom-xss` |
| WSTG-CLNT-03 | HTML injection | Partly | `active-xss-reflected` |
| WSTG-CLNT-04 | Client-side redirect | Partly | `open-redirect-hint`, `active-open-redirect` (server redirects) |
| WSTG-CLNT-05 | CSS injection | No | Not planned |
| WSTG-CLNT-06 | Resource manipulation | Partly | `sri-missing`, `mixed-content-active`, `mixed-content-passive` |
| WSTG-CLNT-07 | Cross-origin resource sharing | Yes | `active-cors`, `cors-wildcard-credentials`, `cors-reflected-origin` |
| WSTG-CLNT-08 | Flash | No | Flash is gone from browsers |
| WSTG-CLNT-09 | Clickjacking | Yes | `framing-unprotected` |
| WSTG-CLNT-10 | WebSockets | Manual | The proxy records them; no scan checks |
| WSTG-CLNT-11 | Web messaging | Partly | `active-dom-xss` sends a message from another origin and follows it into script sinks |
| WSTG-CLNT-12 | Browser storage | Partly | `token-in-browser-storage` reads what scripts write; the browser's storage itself is not read |
| WSTG-CLNT-13 | Cross-site script inclusion | No | Not planned |

## API

| Test | What it asks | Status | How |
|---|---|---|---|
| WSTG-APIT-01 | GraphQL | Yes | `active-graphql` |

## Added since 4.2

The guide's development version has newer tests. Those Bosun touches:

| Subject | How |
|---|---|
| Content Security Policy, other browser controls | `csp-missing`, `csp-weak`, `nosniff-missing`, `referrer-policy-missing`, `referrer-policy-weak`, `permissions-policy-missing` |
| Web cache poisoning and deception | `active-cache-poisoning`, `active-cache-deception` |
| OAuth and OpenID Connect | `active-oauth-redirect-uri`, `active-oauth-authorization`, `active-oidc-config` |
| JSON Web Tokens | `active-jwt`, `active-jwt-jku-oast`, `jwt-alg-none`, `jwt-no-expiry`, `jwt-secret`, `jwt-sensitive-claim` |
| Reverse tabnabbing | `reverse-tabnabbing` (only a link that asks for `rel="opener"`; browsers give none otherwise; links that scripts build are read by `active-dom-xss`) |
| Deserialization, prototype pollution | `active-deserialization`, `java-serialized-object`, `active-prototype-pollution` |
| Mass assignment, CSV injection | `active-mass-assignment` (writes whose record names a role or admin field), `active-csv-injection` (a value in a CSV download; on a test system also one saved and downloaded later) |

## Outside the guide

`active-custom-yaml` runs the project's own checks, and `big-redirect` flags a redirect that carries a page body.
