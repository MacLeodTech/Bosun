# What Bosun checks against the OWASP Top 10:2025

Which of the ten categories Bosun scans for, what it cannot see from outside, and what is still to build.

**Status: working draft (2026-12-26).** The "have" lists come from reading the check ids and rule files, not yet from
a measured run. Work package WP-112 checks every line against the code and gives each category at least one measured
case on a benchmark target. Until then, treat "have" as "the check exists", not "it is proven to find it".

Categories are from the OWASP Top 10:2025 list. A scanner that talks to a running app sees some categories well
(injection, access control, misconfiguration) and others hardly at all (logging, supply chain inside the build). Where
Bosun cannot see something, this page says so instead of implying coverage.

## A01 Broken Access Control (includes SSRF)

- **Have:** access control in a signed-in scan (`active-missing-auth`, `active-broken-access`), cross-site request
  forgery (`active-csrf`), authorisation matrix across accounts, server-side request forgery with out-of-band callback
  (`active-ssrf-oast`), CORS (`active-cors`), path traversal (`active-path-traversal`), web cache deception
  (`active-cache-deception`), open redirect (`active-open-redirect`).
- **Also have:** mass assignment (`active-mass-assignment`), open cloud storage listings (`open-cloud-storage`).
- **To build:** object ids the crawl never saw, GraphQL authorisation through aliases and batching.
- **Cannot see:** business rules that are not visible in responses.

## A02 Security Misconfiguration

- **Have:** header audit (`header-audit`: CSP, HSTS, framing, content-type sniffing, referrer and permissions policy),
  cookie flags, debug pages and phpinfo (`debug-page`), exposed git metadata, directory listing, backend and version
  disclosure, host header handling (`active-host-header`), TLS (`active-tls`), served backups and secrets found by
  guessing names (`active-exposed-file`), default credentials (`active-default-credentials`).
- **Also have:** open consoles and metrics (`active-exposed-console`), `TRACE` and WebDAV (`active-http-methods`),
  takeover pages (`subdomain-takeover`).
- **To build:** more consoles and host-level exposures (WP-93).

## A03 Software Supply Chain Failures

- **Have:** known-vulnerable components from response fingerprints with a bundled advisory feed, missing
  subresource integrity (`sri-missing`).
- **Also have:** served source maps and package manifests or lock files (`source-map-disclosure`,
  `package-file-disclosure`).
- **To build:** an inventory of third-party scripts and other build artifacts.
- **Cannot see:** a dependency tree or build pipeline that does not appear in responses. Say so in reports.

## A04 Cryptographic Failures

- **Have:** TLS configuration, secure and HttpOnly cookie flags, mixed content, AWS access keys in responses
  (`aws-access-key-id`).
- **Also have:** credentials over plain HTTP (`cleartext-credentials`), predictable session ids
  (`active-predictable-session`).
- **To build:** weak hashes and tokens in responses.
- The OWASP Benchmark's weak-hash, weak-random, crypto and trust-boundary cases are classes Bosun cannot detect over
  HTTP; the benchmark docs report them separately.

## A05 Injection

- **Have:** SQL injection (error, boolean, time, out-of-band), reflected, stored, blind and DOM cross-site scripting,
  command injection, path traversal, XXE, server-side template injection, LDAP, XPath, CRLF, deserialization,
  prototype pollution, file upload, GraphQL, request smuggling, NoSQL operators (`active-nosqli`), code injection
  (`active-code-injection`), remote file inclusion (`active-rfi`).
- **Also have:** server-side includes (`active-ssi`), expression language (`active-el-injection`), XSLT
  (`active-xslt`), parameter pollution, mail and CSV formula injection.
- **To build:** error-based and polyglot template injection probes (WP-94);
  stack-driven payloads to cut request cost (WP-95); DOM taint tracking and browser proof (WP-109).

## A06 Insecure Design

- **Have:** race conditions (`active-race-condition`), timing hints (`active-timing-hint`), missing login lockout
  (`active-no-lockout`).
- **To build:** missing rate limits elsewhere, skipped workflow steps, price and quantity tampering as opt-in guided
  checks.
- **Cannot see:** design flaws that only a human reading the requirements can judge.

## A07 Authentication Failures

- **Have:** session handling (`active-session`), JWT (`active-jwt`, `active-jwt-jku-oast`), OAuth and OIDC
  (`active-oauth-authorization`, `active-oauth-redirect-uri`, `active-oidc-config`), password autocomplete, default
  credentials, user enumeration and lockout on login forms (test systems).
- **To build:** session fixation (WP-96), reset-flow weaknesses, multi-factor bypass hints.

## A08 Software or Data Integrity Failures

- **Have:** insecure deserialization (`active-deserialization`, `java-serialized-object`), missing subresource
  integrity, JWT signature checks.
- **To build:** client-trusted state (hidden fields, unsigned cookies), unsigned update and configuration endpoints.

## A09 Security Logging and Alerting Failures

- **Mostly cannot see.** Whether an attack is logged or alerted on is not visible in responses.
- **Have or to build:** exposed log files and monitoring consoles as a misconfiguration check (A02).
- Reports state this limit instead of reporting a clean result.

## A10 Mishandling of Exceptional Conditions (new in 2025)

- **Have:** error, stack trace and SQL error disclosure (`application-error-disclosure`, `stack-trace-disclosure`,
  `sql-error-disclosure`).
- **To build (WP-111):** a deliberate malformed-input pass that sends oversize values, wrong types, null bytes, bad
  encodings and truncated bodies, and reports unhandled exceptions, fail-open responses and inconsistent states.
  The pass uses the same pacing and scope gate as every other check and does not run against a target the user has not
  put in scope.

## How a category counts as covered for 1.0

1. Every check named above has a truth case on a benchmark or a test app, or the page says why it cannot.
2. Each category has at least one measured case in `bench/truth/` on Juice Shop, DVWA, WebGoat, VAmPI or crAPI.
3. The false-positive count on the clean apps (clean applications) does not rise.
