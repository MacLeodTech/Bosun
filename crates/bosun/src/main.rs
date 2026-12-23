//! The `bosun` command.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use bosun::{Config, Engine, Paths, doctor};
use bosun_store::{AppDb, Role};
use clap::{CommandFactory, Parser, Subcommand};

mod admin_cmd;
mod advisory_cmd;
mod banner;
mod client_cmd;
mod client_data;
mod scan_cmd;

#[derive(Parser, Debug)]
#[command(
    name = "bosun",
    version,
    about = "A free, low-footprint intercepting proxy and DAST toolkit"
)]
struct Cli {
    /// Configuration file (TOML). Default: $BOSUN_CONFIG, else built-in defaults.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Data directory (overrides the config file and $BOSUN_DATA_DIR).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Keep all state (config, projects, the CA, the browser download, saved logins) in a `bosun-data` folder beside
    /// the program, and nothing in your user profile or keychain. The same happens when a file named
    /// `bosun.portable` sits beside the program. `--data-dir` wins over it.
    #[arg(long, global = true)]
    portable: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the proxy and the web UI/API.
    Serve {
        /// Project name or path to a .bosun file.
        #[arg(short, long)]
        project: Option<String>,
        /// Proxy listen address.
        #[arg(long)]
        proxy: Option<std::net::SocketAddr>,
        /// UI/API listen address.
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        /// Run as the child process of a desktop app: listen on loopback (random ports unless --proxy and --listen
        /// are given), print one JSON line on stdout with `api_url`, `proxy_addr`, `ca_spki` and `login_ticket`,
        /// log to stderr only, and exit when stdin closes.
        #[arg(long)]
        embedded: bool,
        /// Record only: run the proxy without the web UI/API (no accounts, no listener for them).
        #[arg(long, conflicts_with = "embedded")]
        no_ui: bool,
        /// Reverse-proxy mode: the proxy listener sits in front of this one upstream (`http://host[:port]` or
        /// `https://host[:port]`) and sends every request to it, with `Host` rewritten. The upstream must be in
        /// scope. Clients use the listener as if it were the upstream, not as a proxy.
        #[arg(long, value_name = "URL")]
        reverse_upstream: Option<String>,
        /// With --reverse-upstream: pass the client's `Host` header through instead of rewriting it.
        #[arg(long, requires = "reverse_upstream")]
        reverse_keep_host: bool,
        /// Write the TLS secrets of the proxy's TLS connections to FILE in SSLKEYLOGFILE format (for Wireshark).
        /// WARNING: anyone with this file and a capture can decrypt that traffic, passwords and tokens included.
        /// Off by default; the file is created readable by you only. Delete it when done.
        #[arg(long, value_name = "FILE")]
        tls_key_log: Option<PathBuf>,
        /// With a TLS key log (--tls-key-log or `proxy.tls_key_log_file`): also log the TLS secrets of the tools'
        /// connections (Repeater, Intruder, scanners, crawler) to the same file. Off by default; the same warning
        /// applies, and the file then decrypts the requests you send as well.
        #[arg(long)]
        tls_key_log_tools: bool,
    },
    /// Check the install for common problems.
    Doctor,
    /// Download Chrome for Testing into the data directory, for the browser crawler and "Open browser". The file is
    /// fetched over HTTPS from Google's storage bucket and checked against the size and SHA-256 pinned in this
    /// release before anything is unpacked.
    InstallBrowser {
        /// Don't ask first.
        #[arg(short, long)]
        yes: bool,
    },
    /// Exit 0 when the running server answers its health check (for container HEALTHCHECK; no curl needed).
    Healthcheck,
    /// The install's certificate authority.
    Ca {
        #[command(subcommand)]
        cmd: CaCmd,
    },
    /// Where the data key lives.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Manage UI accounts.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Manage projects in the data directory (no engine needed; refuses when a running Bosun has the project).
    Project {
        #[command(subcommand)]
        cmd: admin_cmd::ProjectCmd,
    },
    /// Manage API tokens.
    Token {
        #[command(subcommand)]
        cmd: admin_cmd::TokenCmd,
    },
    /// Show the audit log.
    Audit(admin_cmd::AuditArgs),
    /// Make keys for, and sign, an advisory feed (needs no engine). Load a feed with `PUT /advisories/trust` and
    /// `POST /advisories/feed`.
    Advisory {
        #[command(subcommand)]
        cmd: AdvisoryCmd,
    },
    /// Run one command with its traffic routed through Bosun, changing nothing on this machine: the proxy and the CA are
    /// passed to that process only, through environment variables (HTTP_PROXY, HTTPS_PROXY, SSL_CERT_FILE and the
    /// like). Uses the proxy that is already listening, else starts a record-only engine for the run. Exits with the
    /// command's own exit code. Programs that ignore these variables (some native apps, pinned certificates) need
    /// `serve --reverse-upstream` or `capture print`.
    Run {
        /// Use the proxy at this address instead of the configured one or a new engine.
        #[arg(long, value_name = "ADDR")]
        proxy: Option<std::net::SocketAddr>,
        /// Hosts the command should reach directly, not through Bosun (NO_PROXY). Empty by default, so the app under
        /// test on localhost is captured too.
        #[arg(long, value_name = "LIST", default_value = "")]
        no_proxy: String,
        /// The command and its arguments, after `--`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1.., required = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Per-OS local capture (needs no engine and runs nothing): print the firewall rules or proxy settings that send
    /// this machine's traffic to an invisible listener.
    Capture {
        #[command(subcommand)]
        cmd: CaptureCmd,
    },
    /// Print a shell completion script.
    Completions { shell: clap_complete::Shell },
    /// Write man pages (bosun.1 and one per subcommand) to a directory.
    Man {
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
    },
    /// Print an example configuration file.
    ExampleConfig,
    /// Sign in to an engine (local or a server) and keep an API token in a profile.
    Login {
        #[arg(long)]
        server: String,
        /// Name for the saved profile.
        #[arg(long, default_value = "default")]
        profile: String,
        /// Username (asked for when omitted; the password is read from stdin).
        #[arg(short, long)]
        username: Option<String>,
    },
    /// Show the engine you are signed in to.
    Status {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// A report of the engine's issues: html (a file with no script), json, sarif, junit or markdown. Secrets are
    /// redacted unless --no-redact (tester role, audited). With --input it renders a JSON file of report-shaped
    /// issues offline instead of asking an engine.
    Report {
        #[command(flatten)]
        conn: Conn,
        /// Render this JSON file of issues (or `-` for stdin) offline instead of asking an engine.
        #[arg(long, short)]
        input: Option<String>,
        #[arg(long, short, default_value = "html")]
        format: String,
        /// Write the report here (else stdout).
        #[arg(long, short)]
        output: Option<std::path::PathBuf>,
        /// Keep secrets (cookies, tokens, passwords) in the report.
        #[arg(long)]
        no_redact: bool,
    },
    /// Run the Decoder on a file or stdin, offline (no engine needed). The result goes to stdout.
    ///
    /// STEPS are Decoder operations, applied in order: url_decode, base64_decode, gzip_decode, sha256 and so on
    /// (`--list` shows them all). With `--smart` and no steps, the layers are peeled automatically.
    Decode {
        /// The operations, in order.
        steps: Vec<String>,
        /// Read this file instead of stdin.
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Peel layers automatically (only when no steps are given).
        #[arg(long)]
        smart: bool,
        /// Print the operation names and exit.
        #[arg(long)]
        list: bool,
        /// Largest output of any step, in bytes.
        #[arg(long, default_value_t = 16 << 20)]
        limit: usize,
    },
    /// Browse and export the recorded traffic of an engine.
    History {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: HistoryCmd,
    },
    /// Show or change the scope of an engine.
    Scope {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: ScopeCmd,
    },
    /// Show or change the match-and-replace rules of an engine.
    Rules {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Custom YAML checks: import a Nuclei template as a check.
    Check {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: CheckCmd,
    },
    /// Optional AI assistance (needs an endpoint an admin set up): test ideas for a request, and check drafting.
    /// Each command shows what would be sent first and sends only with `--send`.
    Ai {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: AiCmd,
    },
    /// Show and manage the plugins an engine found (trust keys, reload, approve capabilities).
    Plugin {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: PluginCmd,
    },
    /// Control interception on an engine.
    Intercept {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        #[command(subcommand)]
        cmd: InterceptCmd,
    },
    /// Print the engine's events as JSON lines.
    Events {
        #[command(flatten)]
        conn: Conn,
        #[command(flatten)]
        out: client_data::Out,
        /// Keep going (reconnecting) instead of stopping after the engine's hello.
        #[arg(short, long)]
        follow: bool,
        /// Stop after this many messages.
        #[arg(long)]
        count: Option<u64>,
    },
    /// Import requests from an OpenAPI, GraphQL introspection, Postman, HAR, URL list or Burp XML file as Repeater
    /// tabs. Nothing is sent: tabs are sent later from the Repeater, through the scope gate.
    Import {
        /// openapi, graphql, postman, har, urls or burp.
        #[arg(value_parser = ["openapi", "graphql", "postman", "har", "urls", "burp"])]
        format: String,
        /// The file; `-` or omitted reads stdin.
        file: Option<PathBuf>,
        #[command(flatten)]
        conn: Conn,
        /// The server or endpoint to use when the file has none (required for graphql).
        #[arg(long)]
        base_url: Option<String>,
        /// Show what would be imported without saving it.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Issues the scanner found.
    Issue {
        #[command(subcommand)]
        cmd: IssueCmd,
    },
    /// The project's OAST server (out-of-band callbacks): set it, make payloads, read what came back.
    Oast {
        #[command(subcommand)]
        cmd: OastCmd,
    },
    /// Scans on a schedule, and the comparison of two runs.
    Schedule {
        #[command(subcommand)]
        cmd: ScheduleCmd,
    },
    /// The Repeater: send a request again.
    Repeater {
        #[command(subcommand)]
        cmd: RepeaterCmd,
    },
    /// Scan a site (or an API definition) headlessly, for CI: crawl, run the active checks inside the scope of the
    /// target's host, print the findings, write SARIF, and exit 2 when one is at or above --fail-on.
    ///
    /// Runs an engine inside this process unless --server (or $BOSUN_SERVER) names one. Exit codes: 0 clean,
    /// 1 error, 2 findings at or above the threshold, 4 the scan did not finish.
    Scan(Box<scan_cmd::ScanArgs>),
    /// Spider: crawl a site from start URLs, inside the scope.
    Crawl {
        #[command(subcommand)]
        cmd: CrawlCmd,
    },
    /// Intruder: run an attack from a plan file.
    Intruder {
        #[command(subcommand)]
        cmd: IntruderCmd,
    },
}

/// Which engine a client command talks to (else `$BOSUN_SERVER`/`$BOSUN_TOKEN`, else the default profile).
#[derive(clap::Args, Debug)]
struct Conn {
    #[arg(long, global = true)]
    server: Option<String>,
    #[arg(long, global = true)]
    profile: Option<String>,
}

/// Which flows `history` commands look at.
#[derive(clap::Args, Debug, Clone)]
struct FlowFilter {
    /// A history query, such as `host:example.com status:4xx -ext:png login`.
    #[arg(long)]
    query: Option<String>,
    #[arg(long)]
    host: Option<String>,
    /// Comma-separated, such as GET,POST.
    #[arg(long)]
    method: Option<String>,
    #[arg(long)]
    status_min: Option<u16>,
    #[arg(long)]
    status_max: Option<u16>,
    /// Only flows in scope.
    #[arg(long)]
    in_scope: bool,
    /// proxy, repeater, intruder, ...
    #[arg(long)]
    source: Option<String>,
    /// How many flows at most.
    #[arg(long, default_value_t = 50)]
    limit: u32,
    /// id (default), time, method, host, path, status, size, duration or mime.
    #[arg(long)]
    sort: Option<String>,
    /// Oldest or smallest first.
    #[arg(long)]
    asc: bool,
}

impl FlowFilter {
    fn into_filter(self, query: Option<String>) -> client_data::Filter {
        client_data::Filter {
            query: query.or(self.query),
            host: self.host,
            method: self.method,
            status_min: self.status_min,
            status_max: self.status_max,
            in_scope: self.in_scope,
            source: self.source,
            limit: self.limit,
            sort: self.sort,
            asc: self.asc,
        }
    }
}

#[derive(Subcommand, Debug)]
enum HistoryCmd {
    /// List recent flows.
    List {
        #[command(flatten)]
        f: FlowFilter,
    },
    /// Search with a history query. Exit code 4 when nothing matches.
    Search {
        #[arg(value_name = "QUERY")]
        terms: String,
        #[command(flatten)]
        f: FlowFilter,
    },
    /// Show one flow: the summary and the message heads, or a message with `--part`.
    Show {
        id: i64,
        /// request, response, original-request or original-response: print that message.
        #[arg(long)]
        part: Option<String>,
        /// With --part: the body only, without the head.
        #[arg(long)]
        body_only: bool,
        /// With --part: undo the Content-Encoding.
        #[arg(long)]
        decoded: bool,
    },
    /// Write flows as HAR 1.2 or ndjson (oldest first).
    Export {
        #[arg(long, default_value = "har", value_parser = ["har", "ndjson"])]
        format: String,
        /// Output file; omitted or `-` is stdout.
        #[arg(short, long)]
        file: Option<PathBuf>,
        #[command(flatten)]
        f: FlowFilter,
    },
}

#[derive(Subcommand, Debug)]
enum ScopeCmd {
    /// Show the include and exclude rules.
    Get,
    /// Replace the scope with JSON (`{"include": [...], "exclude": [...]}`) from FILE or stdin (`-`).
    Set { file: PathBuf },
    /// Add a host to the include list (or the exclude list with --exclude).
    Add {
        host: String,
        #[arg(long)]
        exclude: bool,
        #[arg(long, value_parser = ["http", "https"])]
        scheme: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        path: Option<String>,
        /// Let the rule match loopback and private addresses.
        #[arg(long)]
        allow_private: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CheckCmd {
    /// Convert a Nuclei template (a file, or `-` for stdin) into a YAML check with the library importer and save it
    /// (Tester role; audited). A template with a feature the importer cannot do is refused by name. The check is
    /// opt-in: it runs only in an active scan that names `active-custom-yaml` or its own id.
    Import {
        file: PathBuf,
        /// Convert and validate, print the check, save nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AiCmd {
    /// Suggest test ideas for one recorded flow. The request (secrets redacted) and the response are shown, and
    /// sent to the model only with `--send`. The answer is untrusted text: nothing in it is run or sent.
    Ideas {
        /// The flow id (from `history`).
        flow_id: i64,
        /// Send the text shown, instead of only showing it.
        #[arg(long)]
        send: bool,
    },
    /// Draft a YAML check from a finding and/or a description. Shown first, sent only with `--send`. The draft is
    /// printed, never saved or run.
    Draft {
        /// An issue id to draft from.
        #[arg(long)]
        finding: Option<i64>,
        /// What the check should find, in your words.
        #[arg(long, default_value = "")]
        description: String,
        /// Send the text shown, instead of only showing it.
        #[arg(long)]
        send: bool,
        /// Write the drafted YAML to this file instead of printing it.
        #[arg(long)]
        to: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum RulesCmd {
    /// Show the rules.
    Get,
    /// Replace the rules with a JSON array from FILE or stdin (`-`).
    Set { file: PathBuf },
    /// Add the rules in a JSON array (FILE or `-`) after the existing ones.
    Import { file: PathBuf },
}

#[derive(Subcommand, Debug)]
enum PluginCmd {
    /// List the plugin packages: what each asks for, what is approved, whether it loaded and why not.
    List,
    /// Set the Ed25519 public keys (base64) plugins may be signed with, replacing the current ones; none clears them.
    /// Admin only; reloads the plugins.
    Trust {
        /// A trusted public key (repeat for more; at most 5).
        #[arg(long = "key")]
        keys: Vec<String>,
        /// Accept unsigned plugins (a signature that is present must still verify).
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Read the engine's plugin directory again. Admin only.
    Reload,
    /// Approve the capabilities (`http`, `log`) of one plugin package, or withdraw approval when none is given.
    /// The approval is for exactly the package whose SHA-256 `plugin list` showed. Admin only.
    Approve {
        /// The plugin's folder name.
        name: String,
        /// The SHA-256 from `plugin list` (the approval is refused if the files changed since).
        #[arg(long)]
        sha256: String,
        /// A capability to approve (repeat for more).
        #[arg(long = "capability", value_parser = ["http", "log"])]
        capabilities: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum InterceptCmd {
    /// Hold requests (and responses with --responses).
    On {
        #[arg(long)]
        responses: bool,
        /// Only hold flows in scope.
        #[arg(long)]
        in_scope_only: Option<bool>,
    },
    /// Hold nothing.
    Off,
    /// Show whether interception is on.
    Status,
    /// List the held messages.
    Queue,
    /// Forward a held message by id, or everything held when no id is given.
    Forward { id: Option<u64> },
    /// Drop a held message.
    Drop { id: u64 },
}

#[derive(Subcommand, Debug)]
enum CrawlCmd {
    /// Crawl from the START URLs, wait for it and print the pages found (CSV or JSON). Every request goes through the
    /// scope gate and is recorded in the history. Exit code 0 when it completed, 4 when it failed or was stopped.
    Run {
        #[arg(required = true)]
        start: Vec<String>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long, default_value_t = 5)]
        max_depth: u32,
        #[arg(long, default_value_t = 1000)]
        max_pages: u32,
        #[arg(long, default_value_t = 5)]
        concurrency: u32,
        /// Ignore robots.txt.
        #[arg(long)]
        ignore_robots: bool,
        /// Do not read sitemaps.
        #[arg(long)]
        no_sitemap: bool,
        /// Also send POST forms with their default values (they can change data).
        #[arg(long)]
        submit_post_forms: bool,
        /// An extra request header, `Name: value` (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        #[arg(long, default_value = "csv", value_parser = ["csv", "json"])]
        format: String,
        /// Write the results here instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Crawl with a real browser (finds links and forms that scripts build). Bosun starts the browser itself, from a
    /// clean environment, and the browser can resolve only the names the scope gate approved. Needs a Chromium-based
    /// browser (browser.path, BOSUN_BROWSER, or on PATH). Same output and exit codes as `run`.
    Browser {
        #[arg(required = true)]
        start: Vec<String>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long, default_value_t = 5)]
        max_depth: u32,
        #[arg(long, default_value_t = 500)]
        max_pages: u32,
        /// Pages open at once (1 to 8).
        #[arg(long, default_value_t = 2)]
        concurrency: u32,
        /// Also load GET forms with the values the page gives them.
        #[arg(long)]
        submit_get_forms: bool,
        /// Fill in and submit forms that scripts handle, with made-up values, to learn the requests they make.
        /// The target sees real POSTs.
        #[arg(long)]
        submit_forms: bool,
        /// Refuse certificates the browser does not trust (they are accepted otherwise, as in scans).
        #[arg(long)]
        verify_tls: bool,
        #[arg(long, default_value = "csv", value_parser = ["csv", "json"])]
        format: String,
        /// Write the results here instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum IntruderCmd {
    /// Run the attack in PLAN (the JSON body of `POST /intruder/attacks`; `request_file` may name the raw request),
    /// wait for it and write the results. Exit code 0 when it completed, 4 when it failed or was stopped.
    Run {
        plan: PathBuf,
        #[command(flatten)]
        conn: Conn,
        #[arg(long, default_value = "csv", value_parser = ["csv", "json"])]
        format: String,
        /// Write the results here instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Send a `request_file` as it is: no LF to CRLF.
        #[arg(long)]
        exact: bool,
        /// Keep only the results whose recorded flow matches this history query (`docs/query-language.md`).
        #[arg(long)]
        query: Option<String>,
    },
    /// Write the stored results of attack ID, built by the engine, optionally filtered with a history query
    /// (for example `status:5xx` or `header:set-cookie`). Exit code 0 on success, 4 when the file was cut at the
    /// engine's row cap.
    Export {
        id: i64,
        #[command(flatten)]
        conn: Conn,
        #[arg(long, default_value = "csv", value_parser = ["csv", "json", "ndjson"])]
        format: String,
        /// Keep only the results whose recorded flow matches this history query.
        #[arg(long)]
        query: Option<String>,
        /// Write the results here instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum IssueCmd {
    /// Create issue ID in GitHub, Jira or Linear using the settings an admin saved (`PUT /trackers`) and the vault
    /// credential. The issue text leaves Bosun: secrets are redacted unless --no-redact. Pushing the same issue to
    /// the same tracker again sends nothing and prints the first link. Tester role; audited.
    Push {
        /// The issue's id (see the Issues page or `GET /issues`).
        id: i64,
        /// github, jira or linear.
        #[arg(long, short, value_parser = ["github", "jira", "linear"])]
        tracker: String,
        #[command(flatten)]
        conn: Conn,
        /// Keep secrets (cookies, tokens, passwords) in the issue text.
        #[arg(long)]
        no_redact: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ScheduleCmd {
    /// List the schedules, with the next run and whether a scan is running.
    List {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Run a scan every so often or at cron times (Tester role; audited). The first run is one interval from now.
    Add {
        /// A label.
        name: String,
        /// Time between runs, such as 30m, 6h or 1d (5 minutes to 30 days).
        #[arg(long, required_unless_present = "cron", conflicts_with = "cron")]
        every: Option<String>,
        /// Or cron times in UTC: "minute hour day-of-month month day-of-week", such as "0 3 * * *" or "@daily"
        /// (at least 5 minutes apart).
        #[arg(long)]
        cron: Option<String>,
        /// A file with the scan request: the JSON of `POST /scan/scans` (targets, checks, strength, session, ...).
        #[arg(long)]
        scan: PathBuf,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// The destinations told when a scheduled scan ends (Admin role): list them, replace them from a JSON file
    /// (`{"destinations": [{"name", "url", "format", "when", "vault_id", "allow_private"}]}`), or send a test message.
    Notify {
        /// Replace the destinations with this file's.
        #[arg(long, conflicts_with = "test")]
        set: Option<PathBuf>,
        /// Send a test message to the destination with this name.
        #[arg(long)]
        test: Option<String>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Switch a schedule on.
    On {
        id: i64,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Switch a schedule off.
    Off {
        id: i64,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Remove a schedule; its past runs stay.
    Remove {
        id: i64,
        #[command(flatten)]
        conn: Conn,
    },
    /// Start a schedule's scan now.
    Run {
        id: i64,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Finished scans, newest first (by hand or scheduled).
    Runs {
        /// Only this schedule's runs.
        #[arg(long)]
        schedule: Option<i64>,
        #[arg(long)]
        limit: Option<u32>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Compare two runs (ids from `runs`), or with only --schedule a schedule's last two runs: what is new, fixed
    /// and unchanged. Exits 1 when something is new, so a pipeline can fail on a regression.
    Diff {
        /// The earlier run.
        #[arg(long, requires = "to", conflicts_with = "schedule")]
        from: Option<i64>,
        /// The later run.
        #[arg(long, requires = "from")]
        to: Option<i64>,
        /// Compare this schedule's last two runs.
        #[arg(long)]
        schedule: Option<i64>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum OastCmd {
    /// The project's OAST server, whether its session runs, and the probe and callback counts.
    Status {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Set the project's OAST server (Tester role; audited). The address must be in scope. A Lookout server needs
    /// --vault-key (an `oast_key` vault entry); an interactsh server may have one for its access token.
    Set {
        /// The server's API address, `http://host:port` or `https://host`.
        #[arg(long)]
        api_url: String,
        #[arg(long, default_value = "lookout", value_parser = ["lookout", "interactsh"])]
        backend: String,
        /// The vault entry id with the API key or token.
        #[arg(long)]
        vault_key: Option<i64>,
        /// interactsh only: the domain payload hosts end in, when it is not the server's host name.
        #[arg(long)]
        domain: Option<String>,
        /// How long a scan waits for callbacks after its last probe, seconds (1 to 300).
        #[arg(long)]
        wait_secs: Option<u32>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Remove the project's OAST server and close its session (Tester role; audited).
    Clear {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Make a fresh out-of-band payload (a host, URLs and an address with a tag of its own).
    Payload {
        /// A note on where the payload will go, shown with its callbacks.
        #[arg(long)]
        label: Option<String>,
        /// The flow it was sent in, when it already was.
        #[arg(long)]
        flow_id: Option<i64>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// Ask the OAST server for new callbacks now.
    Poll {
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
    /// List callbacks, newest first.
    Callbacks {
        #[arg(long)]
        flow_id: Option<i64>,
        #[arg(long)]
        tag: Option<String>,
        /// Only callbacks with an id above this one.
        #[arg(long)]
        after: Option<i64>,
        #[arg(long)]
        limit: Option<u32>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum RepeaterCmd {
    /// Send a raw request file (or stdin) to TARGET (`https://host[:port]`) and print the response body.
    /// The status line goes to stderr. Exit code 0 when a response arrived, 3 when the scope refused it, 4 when
    /// nothing came back.
    Send {
        target: String,
        /// The raw request; `-` or omitted reads stdin.
        file: Option<PathBuf>,
        #[command(flatten)]
        conn: Conn,
        #[arg(long)]
        http2: bool,
        /// Send over HTTP/3 (QUIC, UDP). `https` targets only; the request is converted as for `--http2`, and a
        /// malformed request cannot be sent this way.
        #[arg(long, conflicts_with = "http2")]
        http3: bool,
        /// Send it this many times (a group).
        #[arg(long, default_value_t = 1)]
        count: u32,
        /// sequential, parallel or single-packet.
        #[arg(long, default_value = "sequential", value_parser = ["sequential", "parallel", "single-packet"])]
        mode: String,
        #[arg(long)]
        update_content_length: bool,
        #[arg(long)]
        verify_tls: bool,
        #[arg(long)]
        follow_redirects: bool,
        /// Send the bytes as they are: no LF to CRLF.
        #[arg(long)]
        exact: bool,
        /// Print the status line and headers too, as curl -i does.
        #[arg(short = 'i', long)]
        include: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CaCmd {
    /// Print the CA certificate (PEM) or write it to a file.
    Export {
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// DER instead of PEM.
        #[arg(long)]
        der: bool,
        /// With --server, --profile or $BOSUN_SERVER: fetch the CA (PEM) from that engine instead of the local data directory.
        #[command(flatten)]
        conn: Conn,
    },
    /// Show the fingerprint, SPKI hash, expiry and name constraint.
    Info,
    /// Replace the CA with a new one. The old certificate is kept under `ca/previous/`, its key is deleted.
    /// Restart Bosun afterwards; the launched browser is pinned to the new key the next time it starts.
    Rotate {
        /// Make the new CA name-constrained: usable only for this domain and its subdomains (repeatable),
        /// never for IP addresses. For installing on test devices.
        #[arg(long = "permit-domain", value_name = "DOMAIN")]
        permit_domain: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum KeyCmd {
    /// Move the data key between the data directory (`file`) and the OS keychain. The key itself does not
    /// change; the CA key is opened with it at the new location before the old copy is removed.
    Migrate {
        #[arg(long, value_parser = ["file", "keychain"])]
        to: String,
    },
}

#[derive(Subcommand, Debug)]
enum CaptureCmd {
    /// Print the setup and teardown commands as text. Nothing is run; read them, then run them as root yourself.
    Print {
        /// linux (nftables), macos (pf) or windows (explicit proxy only).
        #[arg(long)]
        os: String,
        /// The invisible listener to send traffic to; must be a loopback address.
        #[arg(long, default_value = "127.0.0.1:8081")]
        listener: std::net::SocketAddr,
        /// The user Bosun runs as; its own traffic is not captured (^[A-Za-z_][A-Za-z0-9._-]{0,31}$; unused for windows).
        #[arg(long, default_value = "bosun")]
        run_as: String,
        /// Destination TCP ports to capture, comma-separated (at most 16).
        #[arg(long, default_value = "80,443")]
        ports: String,
    },
}

#[derive(Subcommand, Debug)]
enum AdvisoryCmd {
    /// Make an Ed25519 key pair: the private key goes to a new file (owner-only), the public key is printed.
    Keygen { out: PathBuf },
    /// Print the base64 detached signature of a feed file (the feed is checked first).
    Sign { key: PathBuf, feed: PathBuf },
    /// Print the public key (base64) of a key file made by `keygen`.
    Pubkey { key: PathBuf },
    /// Check a feed file against its detached signature (a file with the base64 signature) under a public key;
    /// prints the feed's sequence. Exits non-zero when it does not verify.
    Verify {
        public_key: String,
        feed: PathBuf,
        signature: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum UserCmd {
    /// Add an account (the password is read from stdin).
    Add {
        username: String,
        #[arg(long, default_value = "tester")]
        role: String,
    },
    /// Set a password (read from stdin); signs the user out everywhere.
    Passwd { username: String },
    /// List the accounts.
    List {
        #[arg(long)]
        json: bool,
    },
    #[command(flatten)]
    Admin(admin_cmd::UserAdminCmd),
    /// Remove a user's TOTP second factor and recovery codes (a lost device); signs the user out everywhere.
    TotpReset { username: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter =
        tracing_subscriber::EnvFilter::try_from_env("BOSUN_LOG").unwrap_or_else(|_| "info,hyper=warn".into());
    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    // BOSUN_LOG_FORMAT=json: one JSON object per line, for log collectors.
    if std::env::var("BOSUN_LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json")) {
        log.json().init();
    } else {
        log.init();
    }
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            admin_cmd::exit_code(&e)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let mut cfg = Config::load(cli.config.as_deref())?;
    let explicit_data_dir = cli.data_dir.clone();
    if let Some(d) = cli.data_dir {
        cfg.data_dir = Some(d);
    }
    cfg.portable = cli.portable;
    let (data, source) = cfg.data_dir_source();
    let paths = Paths::new(data);
    if source.is_portable() {
        if cfg.data_key_store == Some(bosun::keychain::KeySource::Keychain) {
            bail!(
                "portable mode keeps everything in {}, and data_key_store = keychain would put the key in the OS \
                 keychain. Remove that setting, or use --data-dir to leave portable mode",
                paths.data.display()
            );
        }
        // Saved logins (`bosun login`) go beside the rest, not to the user's config directory or keychain.
        client_cmd::use_portable_dir(paths.data.join("client"));
        if matches!(cli.cmd, Cmd::Serve { .. }) {
            bosun::private_dir(&paths.data).map_err(|e| bosun::portable::not_writable(&paths.data, &e))?;
        }
    }
    match cli.cmd {
        Cmd::Serve {
            project,
            proxy,
            listen,
            embedded,
            no_ui,
            reverse_upstream,
            reverse_keep_host,
            tls_key_log,
            tls_key_log_tools,
        } => {
            if let Some(p) = project {
                cfg.project = p;
            }
            if let Some(p) = proxy {
                cfg.proxy.listen = p;
            }
            if let Some(l) = listen {
                cfg.api.listen = l;
            }
            if let Some(upstream) = reverse_upstream {
                cfg.proxy.reverse = Some(bosun_proxy::ReverseSpec {
                    upstream,
                    rewrite_host: !reverse_keep_host,
                });
            }
            if let Some(f) = tls_key_log {
                cfg.proxy.tls_key_log_file = Some(f);
            }
            if tls_key_log_tools {
                cfg.proxy.tls_key_log_tools = true;
            }
            if let Some(f) = &cfg.proxy.tls_key_log_file {
                if cfg.proxy.tls_key_log_tools {
                    eprintln!(
                        "WARNING: the TLS key log also covers the tools' connections (Repeater, Intruder, scanners): \
                         the file decrypts the requests you send as well."
                    );
                }
                eprintln!(
                    "WARNING: TLS key logging is on ({}). That file holds the secrets of every TLS session the proxy \
                     handles: anyone with it and a capture can decrypt the traffic. Keep it private and delete it \
                     when you are done.",
                    f.display()
                );
            }
            if embedded {
                // The parent talks to the engine over loopback only, whatever the config file says.
                cfg.proxy.listen = proxy.unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
                cfg.api.listen = listen.unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
                cfg.api.tls = false;
                if !cfg.proxy.listen.ip().is_loopback() || !cfg.api.listen.ip().is_loopback() {
                    bail!("--embedded only listens on loopback addresses");
                }
            }
            cfg.proxy.validate().map_err(anyhow::Error::msg)?;
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let r = if no_ui {
                rt.block_on(serve_no_ui(cfg))
            } else if embedded {
                rt.block_on(serve_embedded(cfg))
            } else {
                rt.block_on(serve(cfg))
            };
            // A read of stdin may still be waiting on its thread; do not wait for it.
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
            r?;
        }
        Cmd::Scan(a) => {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let r = rt.block_on(scan_cmd::run(*a, cfg, explicit_data_dir));
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
            return r;
        }
        Cmd::Run {
            proxy,
            no_proxy,
            command,
        } => {
            return bosun::run_cmd::run(
                bosun::run_cmd::RunArgs {
                    proxy,
                    no_proxy,
                    command,
                    config_file: cli.config.clone(),
                },
                &cfg,
                &paths,
            );
        }
        Cmd::Healthcheck => {
            return Ok(if bosun::server_mode::healthcheck(cfg.api.listen, cfg.api.tls) {
                ExitCode::SUCCESS
            } else {
                eprintln!("unhealthy: no answer from {}", cfg.api.listen);
                ExitCode::FAILURE
            });
        }
        Cmd::InstallBrowser { yes } => {
            let Some(rel) = bosun::provision::platform().and_then(bosun::provision::release_for) else {
                eprintln!("{}", bosun::provision::Error::Unsupported);
                return Ok(ExitCode::FAILURE);
            };
            let dir = paths.data.join("browser");
            println!(
                "Chrome for Testing {} ({}, about {} MB)\nfrom {}\ninto {}",
                rel.version,
                rel.platform,
                rel.size / 1_000_000,
                rel.url,
                dir.display()
            );
            if !yes {
                use std::io::Write;
                print!("Download it? [y/N] ");
                std::io::stdout().flush()?;
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                if !matches!(line.trim(), "y" | "Y" | "yes") {
                    eprintln!("Not downloaded.");
                    return Ok(ExitCode::FAILURE);
                }
            }
            bosun::private_dir(&paths.data)?;
            let rt = tokio::runtime::Runtime::new()?;
            match rt.block_on(bosun::provision::install(&dir, rel)) {
                Ok(v) => println!("Installed Chrome for Testing {v} in {}", dir.display()),
                Err(e) => {
                    eprintln!("install failed: {e}");
                    return Ok(ExitCode::FAILURE);
                }
            }
        }
        Cmd::Doctor => {
            let mut worst = doctor::Level::Ok;
            for f in doctor::run(&cfg) {
                let tag = match f.level {
                    doctor::Level::Ok => "  ok ",
                    doctor::Level::Warn => "warn ",
                    doctor::Level::Fail => "FAIL ",
                };
                println!("{tag} {}", f.what);
                if f.level == doctor::Level::Fail
                    || (f.level == doctor::Level::Warn && worst == doctor::Level::Ok)
                {
                    worst = f.level;
                }
            }
            if worst == doctor::Level::Fail {
                return Ok(ExitCode::FAILURE);
            }
        }
        Cmd::Ca {
            cmd: CaCmd::Export { out, conn, .. },
        } if conn.server.is_some()
            || conn.profile.is_some()
            || std::env::var_os("BOSUN_SERVER").is_some() =>
        {
            return tokio::runtime::Runtime::new()?.block_on(client_data::ca_export(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                out,
            ));
        }
        Cmd::Ca { cmd } => {
            bosun::private_dir(&paths.data)?;
            let ca = bosun::load_ca(&cfg, &paths)?;
            if let CaCmd::Rotate { permit_domain } = &cmd {
                let opts = bosun_ca::CaOptions {
                    permitted_domains: permit_domain.clone(),
                };
                let (new, r) = bosun::rotate_ca(&cfg, &paths, &opts)?;
                println!(
                    "old CA:       {} (certificate kept in {})",
                    r.old_fingerprint,
                    r.archived_cert.display()
                );
                println!("new CA:       {}", new.fingerprint());
                println!("SPKI SHA-256: {}", new.spki_hash());
                if !new.permitted_domains().is_empty() {
                    println!("limited to:   {}", new.permitted_domains().join(", "));
                }
                println!(
                    "Restart Bosun to use it. Browsers launched from Bosun pick up the new pin; a CA you installed \
                     anywhere else (system store, test devices) must be replaced with `bosun ca export`."
                );
                return Ok(ExitCode::SUCCESS);
            }
            match cmd {
                CaCmd::Export { out, der, .. } => {
                    let bytes: Vec<u8> = if der {
                        ca.cert_der().to_vec()
                    } else {
                        ca.cert_pem().as_bytes().to_vec()
                    };
                    match out {
                        Some(p) => std::fs::write(&p, bytes)
                            .with_context(|| format!("cannot write {}", p.display()))?,
                        None if der => bail!("DER is binary; use --out"),
                        None => std::io::stdout().write_all(&bytes)?,
                    }
                }
                CaCmd::Info => {
                    println!("certificate:  {}", ca.cert_path().display());
                    println!("SHA-256:      {}", ca.fingerprint());
                    println!("SPKI SHA-256: {}", ca.spki_hash());
                    println!(
                        "expires:      {} ({} days left)",
                        ca.not_after().date(),
                        ca.days_left()
                    );
                    if ca.permitted_domains().is_empty() {
                        println!("constraint:   none (valid for any name)");
                    } else {
                        println!("constraint:   {}", ca.permitted_domains().join(", "));
                    }
                }
                CaCmd::Rotate { .. } => {}
            }
        }
        Cmd::Key {
            cmd: KeyCmd::Migrate { to },
        } => {
            bosun::private_dir(&paths.data)?;
            let to = bosun::keychain::KeySource::parse(&to).context("--to must be file or keychain")?;
            let store = bosun::keychain::OsKeychain::for_paths(&paths);
            println!("{}", bosun::keychain::migrate(&cfg, &paths, to, &store)?);
            println!(
                "Set data_key_store = \"{}\" (or BOSUN_DATA_KEY_STORE) if this install should stay there.",
                to.as_str()
            );
        }
        Cmd::User { cmd } => {
            bosun::private_dir(&paths.data)?;
            let app = AppDb::open(&paths.app_db())?;
            match cmd {
                UserCmd::Add { username, role } => {
                    let role = Role::parse(&role).context("role must be viewer, tester or admin")?;
                    bosun_api::auth::check_username(&username).map_err(anyhow::Error::msg)?;
                    let pw = read_password()?;
                    let hash = bosun_api::auth::hash_password(&pw).map_err(anyhow::Error::msg)?;
                    let u = app.create_user(&username, &hash, role)?;
                    app.audit(
                        None,
                        "user.create",
                        &format!("{} ({}) via CLI", u.username, role.as_str()),
                        None,
                    )?;
                    println!("created {} ({})", u.username, role.as_str());
                }
                UserCmd::Passwd { username } => {
                    let Some((u, _)) = app.user_for_login(&username)? else {
                        bail!("no such user")
                    };
                    let pw = read_password()?;
                    let hash = bosun_api::auth::hash_password(&pw).map_err(anyhow::Error::msg)?;
                    app.set_password(u.id, &hash, true)?;
                    app.audit(None, "user.password", &format!("{} via CLI", u.username), None)?;
                    println!(
                        "password changed; {} is signed out everywhere and its API tokens are revoked",
                        u.username
                    );
                }
                UserCmd::List { json: true } => return admin_cmd::user_list_json(&paths),
                UserCmd::Admin(a) => return admin_cmd::user(&paths, a),
                UserCmd::TotpReset { username } => {
                    let Some((u, _)) = app.user_for_login(&username)? else {
                        bail!("no such user")
                    };
                    if !app.totp_remove(u.id)? {
                        bail!("{} has no second factor", u.username);
                    }
                    app.revoke_sessions(u.id)?;
                    app.audit(None, "user.totp.reset", &format!("{} via CLI", u.username), None)?;
                    println!(
                        "second factor removed; {} is signed out everywhere and can set up a new one in Settings",
                        u.username
                    );
                }
                UserCmd::List { json: false } => {
                    for u in app.list_users()? {
                        println!("{:>4}  {:<24} {}", u.id, u.username, u.role.as_str());
                    }
                }
            }
        }
        Cmd::Login {
            server,
            profile,
            username,
        } => {
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::login(&server, &profile, username));
        }
        Cmd::Report {
            conn,
            input,
            format,
            output,
            no_redact,
        } => {
            return match input {
                Some(input) => client_cmd::report(&input, &format, output.as_deref(), no_redact),
                None => tokio::runtime::Runtime::new()?.block_on(client_cmd::report_remote(
                    conn.server.as_deref(),
                    conn.profile.as_deref(),
                    &format,
                    output.as_deref(),
                    no_redact,
                )),
            };
        }
        Cmd::Status { conn, json } => {
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::status(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                json,
            ));
        }
        Cmd::History { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    HistoryCmd::List { f } => {
                        client_data::history_list(sv, pf, out, f.into_filter(None), false).await
                    }
                    HistoryCmd::Search { terms, f } => {
                        client_data::history_list(sv, pf, out, f.into_filter(Some(terms)), true).await
                    }
                    HistoryCmd::Show {
                        id,
                        part,
                        body_only,
                        decoded,
                    } => client_data::history_show(sv, pf, out, id, part, body_only, decoded).await,
                    HistoryCmd::Export { format, file, f } => {
                        client_data::history_export(sv, pf, out, f.into_filter(None), &format, file).await
                    }
                }
            });
        }
        Cmd::Scope { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    ScopeCmd::Get => client_data::scope_get(sv, pf, out).await,
                    ScopeCmd::Set { file } => client_data::scope_set(sv, pf, out, &file).await,
                    ScopeCmd::Add {
                        host,
                        exclude,
                        scheme,
                        port,
                        path,
                        allow_private,
                    } => {
                        client_data::scope_add(
                            sv,
                            pf,
                            out,
                            client_data::ScopeAdd {
                                host,
                                exclude,
                                scheme,
                                port,
                                path,
                                allow_private,
                            },
                        )
                        .await
                    }
                }
            });
        }
        Cmd::Check { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    CheckCmd::Import { file, dry_run } => {
                        client_data::check_import(sv, pf, out, &file, dry_run).await
                    }
                }
            });
        }
        Cmd::Ai { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    AiCmd::Ideas { flow_id, send } => client_data::ai_ideas(sv, pf, out, flow_id, send).await,
                    AiCmd::Draft {
                        finding,
                        description,
                        send,
                        to,
                    } => client_data::ai_draft(sv, pf, out, finding, &description, send, to.as_deref()).await,
                }
            });
        }
        Cmd::Rules { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    RulesCmd::Get => client_data::rules_get(sv, pf, out).await,
                    RulesCmd::Set { file } => client_data::rules_write(sv, pf, out, &file, false).await,
                    RulesCmd::Import { file } => client_data::rules_write(sv, pf, out, &file, true).await,
                }
            });
        }
        Cmd::Plugin { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    PluginCmd::List => client_data::plugin_list(sv, pf, out).await,
                    PluginCmd::Trust { keys, allow_unsigned } => {
                        client_data::plugin_trust(sv, pf, out, &keys, !allow_unsigned).await
                    }
                    PluginCmd::Reload => client_data::plugin_reload(sv, pf, out).await,
                    PluginCmd::Approve {
                        name,
                        sha256,
                        capabilities,
                    } => client_data::plugin_approve(sv, pf, out, &name, &sha256, &capabilities).await,
                }
            });
        }
        Cmd::Intercept { conn, out, cmd } => {
            let (sv, pf) = (conn.server.as_deref(), conn.profile.as_deref());
            return tokio::runtime::Runtime::new()?.block_on(async {
                match cmd {
                    InterceptCmd::On {
                        responses,
                        in_scope_only,
                    } => {
                        client_data::intercept_set(
                            sv,
                            pf,
                            out,
                            Some(client_data::InterceptOn {
                                responses,
                                in_scope_only,
                            }),
                        )
                        .await
                    }
                    InterceptCmd::Off => client_data::intercept_set(sv, pf, out, None).await,
                    InterceptCmd::Status => client_data::intercept_status(sv, pf, out).await,
                    InterceptCmd::Queue => client_data::intercept_queue(sv, pf, out).await,
                    InterceptCmd::Forward { id } => client_data::intercept_forward(sv, pf, out, id).await,
                    InterceptCmd::Drop { id } => client_data::intercept_drop(sv, pf, out, id).await,
                }
            });
        }
        Cmd::Events {
            conn,
            out,
            follow,
            count,
        } => {
            return tokio::runtime::Runtime::new()?.block_on(client_data::events(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                out,
                follow,
                count,
            ));
        }
        Cmd::Crawl {
            cmd:
                CrawlCmd::Run {
                    start,
                    conn,
                    max_depth,
                    max_pages,
                    concurrency,
                    ignore_robots,
                    no_sitemap,
                    submit_post_forms,
                    headers,
                    format,
                    out,
                },
        } => {
            let body = serde_json::json!({
                "start": start, "max_depth": max_depth, "max_pages": max_pages, "concurrency": concurrency,
                "respect_robots": !ignore_robots, "use_sitemap": !no_sitemap,
                "submit_post_forms": submit_post_forms, "headers": headers,
            });
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::crawl_run(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                &body,
                &format,
                out.as_deref(),
                false,
            ));
        }
        Cmd::Crawl {
            cmd:
                CrawlCmd::Browser {
                    start,
                    conn,
                    max_depth,
                    max_pages,
                    concurrency,
                    submit_get_forms,
                    submit_forms,
                    verify_tls,
                    format,
                    out,
                },
        } => {
            let body = serde_json::json!({
                "start": start, "max_depth": max_depth, "max_pages": max_pages, "concurrency": concurrency,
                "submit_get_forms": submit_get_forms, "submit_forms": submit_forms, "verify_tls": verify_tls,
            });
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::crawl_run(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                &body,
                &format,
                out.as_deref(),
                true,
            ));
        }
        Cmd::Intruder {
            cmd:
                IntruderCmd::Run {
                    plan,
                    conn,
                    format,
                    out,
                    exact,
                    query,
                },
        } => {
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::intruder_run(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                &plan,
                exact,
                &format,
                out.as_deref(),
                query.as_deref(),
            ));
        }
        Cmd::Intruder {
            cmd:
                IntruderCmd::Export {
                    id,
                    conn,
                    format,
                    query,
                    out,
                },
        } => {
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::intruder_export(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                id,
                &format,
                query.as_deref(),
                out.as_deref(),
            ));
        }
        Cmd::Import {
            format,
            file,
            conn,
            base_url,
            dry_run,
            json,
        } => {
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::import(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                client_cmd::ImportArgs {
                    format,
                    file,
                    base_url,
                    dry_run,
                    json_out: json,
                },
            ));
        }
        Cmd::Repeater {
            cmd:
                RepeaterCmd::Send {
                    target,
                    file,
                    conn,
                    http2,
                    http3,
                    count,
                    mode,
                    update_content_length,
                    verify_tls,
                    follow_redirects,
                    exact,
                    include,
                    json,
                },
        } => {
            let a = client_cmd::SendArgs {
                include,
                target,
                file,
                http2,
                http3,
                count,
                mode,
                update_content_length,
                verify_tls,
                follow: follow_redirects,
                exact,
                json_out: json,
            };
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::repeater_send(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                a,
            ));
        }
        Cmd::Issue {
            cmd:
                IssueCmd::Push {
                    id,
                    tracker,
                    conn,
                    no_redact,
                    json,
                },
        } => {
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::issue_push(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                id,
                &tracker,
                !no_redact,
                json,
            ));
        }
        Cmd::Schedule { cmd } => {
            let (conn, json, op) = match cmd {
                ScheduleCmd::List { conn, json } => (conn, json, client_cmd::ScheduleOp::List),
                ScheduleCmd::Notify {
                    set,
                    test,
                    conn,
                    json,
                } => {
                    let op = match (set, test) {
                        (Some(f), _) => {
                            let text = std::fs::read_to_string(&f)
                                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", f.display()))?;
                            client_cmd::NotifyOp::Set(
                                serde_json::from_str(&text)
                                    .map_err(|e| anyhow::anyhow!("{} is not JSON: {e}", f.display()))?,
                            )
                        }
                        (None, Some(n)) => client_cmd::NotifyOp::Test(n),
                        (None, None) => client_cmd::NotifyOp::List,
                    };
                    (conn, json, client_cmd::ScheduleOp::Notify(op))
                }
                ScheduleCmd::Add {
                    name,
                    every,
                    cron,
                    scan,
                    conn,
                    json,
                } => {
                    let when = match (every, cron) {
                        (Some(e), None) => client_cmd::When::Every(client_cmd::parse_interval(&e)?),
                        (None, Some(c)) => client_cmd::When::Cron(c),
                        _ => anyhow::bail!("give --every or --cron"),
                    };
                    let text = std::fs::read_to_string(&scan)
                        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", scan.display()))?;
                    let scan: serde_json::Value = serde_json::from_str(&text)
                        .map_err(|e| anyhow::anyhow!("{} is not JSON: {e}", scan.display()))?;
                    (conn, json, client_cmd::ScheduleOp::Add(name, when, scan))
                }
                ScheduleCmd::On { id, conn, json } => (conn, json, client_cmd::ScheduleOp::Enable(id, true)),
                ScheduleCmd::Off { id, conn, json } => {
                    (conn, json, client_cmd::ScheduleOp::Enable(id, false))
                }
                ScheduleCmd::Remove { id, conn } => (conn, false, client_cmd::ScheduleOp::Remove(id)),
                ScheduleCmd::Run { id, conn, json } => (conn, json, client_cmd::ScheduleOp::Run(id)),
                ScheduleCmd::Runs {
                    schedule,
                    limit,
                    conn,
                    json,
                } => (conn, json, client_cmd::ScheduleOp::Runs(schedule, limit)),
                ScheduleCmd::Diff {
                    from,
                    to,
                    schedule,
                    conn,
                    json,
                } => {
                    let by = match (from, to, schedule) {
                        (Some(f), Some(t), None) => client_cmd::DiffBy::Runs(f, t),
                        (None, None, Some(s)) => client_cmd::DiffBy::Schedule(s),
                        _ => anyhow::bail!("give --from and --to, or --schedule"),
                    };
                    (conn, json, client_cmd::ScheduleOp::Diff(by))
                }
            };
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::schedule(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                op,
                json,
            ));
        }
        Cmd::Oast { cmd } => {
            let (conn, json, op) = match cmd {
                OastCmd::Status { conn, json } => (conn, json, client_cmd::OastOp::Status),
                OastCmd::Set {
                    api_url,
                    backend,
                    vault_key,
                    domain,
                    wait_secs,
                    conn,
                    json,
                } => (
                    conn,
                    json,
                    client_cmd::OastOp::Set(serde_json::json!({
                        "api_url": api_url,
                        "backend": backend,
                        "vault_key": vault_key,
                        "domain": domain,
                        "wait_secs": wait_secs,
                    })),
                ),
                OastCmd::Clear { conn, json } => (conn, json, client_cmd::OastOp::Clear),
                OastCmd::Payload {
                    label,
                    flow_id,
                    conn,
                    json,
                } => (
                    conn,
                    json,
                    client_cmd::OastOp::Payload(serde_json::json!({ "label": label, "flow_id": flow_id })),
                ),
                OastCmd::Poll { conn, json } => (conn, json, client_cmd::OastOp::Poll),
                OastCmd::Callbacks {
                    flow_id,
                    tag,
                    after,
                    limit,
                    conn,
                    json,
                } => {
                    let mut q = Vec::new();
                    if let Some(f) = flow_id {
                        q.push(format!("flow_id={f}"));
                    }
                    if let Some(t) = tag {
                        q.push(format!("tag={}", client_cmd::query_value(&t)));
                    }
                    if let Some(a) = after {
                        q.push(format!("after={a}"));
                    }
                    if let Some(l) = limit {
                        q.push(format!("limit={l}"));
                    }
                    (conn, json, client_cmd::OastOp::Callbacks(q.join("&")))
                }
            };
            return tokio::runtime::Runtime::new()?.block_on(client_cmd::oast(
                conn.server.as_deref(),
                conn.profile.as_deref(),
                op,
                json,
            ));
        }
        Cmd::Decode {
            steps,
            file,
            smart,
            list,
            limit,
        } => return decode_cmd(&steps, file.as_deref(), smart, list, limit),
        Cmd::Project { cmd } => return admin_cmd::project(&paths, cmd),
        Cmd::Token { cmd } => return admin_cmd::token(&paths, cmd),
        Cmd::Audit(a) => return admin_cmd::audit_log(&paths, a),
        Cmd::Advisory { cmd } => match cmd {
            AdvisoryCmd::Keygen { out } => println!("{}", advisory_cmd::keygen(&out)?),
            AdvisoryCmd::Sign { key, feed } => println!("{}", advisory_cmd::sign(&key, &feed)?),
            AdvisoryCmd::Pubkey { key } => println!("{}", advisory_cmd::pubkey(&key)?),
            AdvisoryCmd::Verify {
                public_key,
                feed,
                signature,
            } => println!("{}", advisory_cmd::verify(&public_key, &feed, &signature)?),
        },
        Cmd::Capture {
            cmd:
                CaptureCmd::Print {
                    os,
                    listener,
                    run_as,
                    ports,
                },
        } => {
            use bosun_proxy::capture;
            let plan = capture::plan(&capture::CaptureRequest {
                os: os.parse()?,
                listener,
                run_as,
                ports: capture::parse_ports(&ports)?,
            })?;
            println!("# Set up\n{}\n# Tear down\n{}", plan.setup, plan.teardown);
            for n in &plan.notes {
                println!("# Note: {n}");
            }
        }
        Cmd::Completions { shell } => return admin_cmd::completions(shell, Cli::command()),
        Cmd::Man { out } => return admin_cmd::man_pages(Cli::command(), &out),
        Cmd::ExampleConfig => print!("{}", include_str!("../../../bosun.toml.example")),
    }
    Ok(ExitCode::SUCCESS)
}

/// `bosun decode`: the Decoder's chain on stdin or a file. Exit code 0 on success, 2 on a failed step.
fn decode_cmd(
    steps: &[String],
    file: Option<&std::path::Path>,
    smart: bool,
    list: bool,
    limit: usize,
) -> Result<ExitCode> {
    use std::io::Read;
    if list {
        for op in bosun_codec::Op::ALL {
            println!("{}", op.name());
        }
        return Ok(ExitCode::SUCCESS);
    }
    let ops = steps
        .iter()
        .map(|s| {
            bosun_codec::Op::from_name(s).with_context(|| format!("unknown operation `{s}` (see --list)"))
        })
        .collect::<Result<Vec<_>>>()?;
    if smart && !ops.is_empty() {
        bail!("--smart is for when no steps are given");
    }
    let mut input = Vec::new();
    match file {
        Some(p) => input = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?,
        None => {
            std::io::stdin()
                .lock()
                .take(limit as u64 + 1)
                .read_to_end(&mut input)?;
        }
    }
    if input.len() > limit {
        bail!("the input is larger than the {limit}-byte limit");
    }
    let out = if smart || ops.is_empty() {
        let layers = bosun_codec::smart_decode(&input, limit, 16);
        for (op, _) in &layers {
            eprintln!("{}", op.name());
        }
        layers.into_iter().last().map_or(input, |(_, o)| o)
    } else {
        let (mut outs, err) = bosun_codec::apply_chain(&ops, &input, limit);
        if let Some((step, e)) = err {
            eprintln!("step {} ({}): {e}", step + 1, ops[step].name());
            return Ok(ExitCode::from(2));
        }
        outs.pop().unwrap_or(input)
    };
    std::io::stdout().lock().write_all(&out)?;
    Ok(ExitCode::SUCCESS)
}

fn read_password() -> Result<String> {
    use std::io::IsTerminal;
    let pw = if std::io::stdin().is_terminal() {
        // Typed at a terminal: not echoed.
        rpassword::prompt_password("password (min 8 characters): ")?
    } else {
        eprint!("password (min 8 characters, read from stdin): ");
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    };
    bosun_api::auth::check_password_policy(&pw).map_err(anyhow::Error::msg)?;
    Ok(pw)
}

async fn serve(cfg: Config) -> Result<()> {
    let engine = Engine::start(&cfg).await?;
    banner::print();
    eprintln!();
    eprintln!("  Bosun {}", env!("CARGO_PKG_VERSION"));
    eprintln!("  proxy     http://{}", engine.proxy_addr);
    eprintln!("  web UI    {}", engine.ui_url());
    eprintln!("  project   {}", engine.project_path.display());
    let (data, source) = cfg.data_dir_source();
    if source.is_portable() {
        eprintln!(
            "  portable  all state is in {} (nothing in your user profile)",
            data.display()
        );
    } else {
        eprintln!("  data      {}", data.display());
    }
    if let Some(f) = &engine.ui_fingerprint {
        eprintln!("  UI cert   {f}");
    }
    eprintln!("  CA        {}", engine.ca_fingerprint);
    if let Some(code) = &engine.setup_code {
        eprintln!();
        eprintln!("  First run: open the link above, or enter this one-time setup code: {code}");
    }
    eprintln!();
    shutdown_signal().await;
    eprintln!("shutting down");
    engine.shutdown().await;
    Ok(())
}

/// `bosun serve --no-ui`: the proxy and the recorder only.
async fn serve_no_ui(cfg: Config) -> Result<()> {
    let engine = Engine::start_opts(&cfg, false, true).await?;
    eprintln!(
        "  Bosun {} (recording only, no web UI)",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!("  proxy     http://{}", engine.proxy_addr);
    eprintln!("  project   {}", engine.project_path.display());
    eprintln!("  CA        {}", engine.ca_fingerprint);
    shutdown_signal().await;
    eprintln!("shutting down");
    engine.shutdown().await;
    Ok(())
}

/// The embedded mode of `bosun serve`: the parent app reads one JSON line, and ending its end of our stdin (or
/// dying, which closes it) stops the engine.
async fn serve_embedded(cfg: Config) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let engine = Engine::start_with(&cfg, true).await?;
    let handshake = serde_json::json!({
        "api_url": engine.api_url(),
        "proxy_addr": engine.proxy_addr.to_string(),
        "ca_spki": engine.ca_spki,
        "login_ticket": engine.login_ticket,
        "version": env!("CARGO_PKG_VERSION"),
    });
    {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{handshake}")?;
        out.flush()?;
    }
    let parent_gone = async {
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 256];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    tokio::select! {
        () = parent_gone => tracing::info!("the parent process closed stdin; shutting down"),
        () = shutdown_signal() => {}
    }
    engine.shutdown().await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        // Ctrl-C, Ctrl-Break, closing the console window, logging off and shutting down all mean "stop cleanly".
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        match (ctrl_break(), ctrl_close(), ctrl_shutdown()) {
            (Ok(mut brk), Ok(mut close), Ok(mut down)) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = brk.recv() => {}
                    _ = close.recv() => {}
                    _ = down.recv() => {}
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
