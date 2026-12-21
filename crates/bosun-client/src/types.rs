//! The shapes the API sends and receives. They mirror `docs/openapi.json`; the tests run each one against a real
//! engine, so a change on the server that this crate does not follow fails there.

use bosun_model::{b64, b64_opt};
use serde::{Deserialize, Serialize};

pub use bosun_model::{Direction, FlowId, FlowSource, FlowSummary, Scheme, WsMessage};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Tester,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub created_ms: i64,
}

/// The signed-in user. `csrf` is set for cookie sessions (the client sends it for you).
#[derive(Debug, Clone, Deserialize)]
pub struct Me {
    pub user: User,
    pub csrf: Option<String>,
}

/// Your second-factor state (`GET /auth/totp`).
#[derive(Debug, Clone, Deserialize)]
pub struct TotpStatus {
    pub enabled: bool,
    pub enrolling: bool,
    pub recovery_codes_left: i64,
    pub required: bool,
    pub setup_required: bool,
}

/// A new TOTP secret to put in an authenticator app.
#[derive(Debug, Clone, Deserialize)]
pub struct TotpEnrolment {
    /// Base32.
    pub secret: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Status {
    pub name: String,
    pub version: String,
    pub setup_required: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SsoButton {
    pub name: String,
    pub login: String,
    pub edge: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SsoInfo {
    pub sso: Option<SsoButton>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenScope {
    Read,
    #[default]
    Full,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    pub user_id: i64,
    pub created_ms: i64,
    pub last_used_ms: Option<i64>,
    pub expires_ms: Option<i64>,
    pub scope: TokenScope,
}

/// A token as created: the secret is shown once.
#[derive(Debug, Clone, Deserialize)]
pub struct NewToken {
    pub token: String,
    pub info: ApiToken,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub user_id: i64,
    pub created_ms: i64,
    pub expires_ms: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub time_ms: i64,
    pub username: Option<String>,
    pub action: String,
    pub detail: String,
    pub remote: Option<String>,
}

/// An update the desktop app found.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateAvailable {
    pub version: String,
    pub notes: String,
}

/// `GET /desktop/update`: the desktop app's update status.
#[derive(Debug, Clone, Deserialize)]
pub struct DesktopUpdate {
    pub desktop: bool,
    pub enabled: bool,
    pub locked: bool,
    pub reason: String,
    pub current: String,
    pub checked_at: u64,
    pub available: Option<UpdateAvailable>,
    pub error: Option<String>,
}

/// Filters for `GET /flows`. Everything is optional.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FlowQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Comma-separated, such as `GET,POST`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_min: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_max: Option<u16>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub in_scope_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Comma-separated extensions to hide, such as `png,css`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_ext: Option<String>,
    /// Flows older than this id (for paging).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<FlowId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<FlowId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// `id` (the default), `time`, `method`, `host`, `path`, `status`, `size`, `duration` or `mime`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
    /// Oldest or smallest first.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub asc: bool,
    /// Rows to skip, for paging a list sorted by something other than the id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// A history query, such as `host:example.com status:4xx -ext:png login`. A mistake in it is an error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
}

/// One stored message: its header block and sizes. The body comes from [`Client::flow_body`](crate::Client::flow_body).
#[derive(Debug, Clone, Deserialize)]
pub struct PartInfo {
    #[serde(with = "b64")]
    pub head: Vec<u8>,
    pub total_len: u64,
    pub body_len: u64,
}

/// A flow without bodies (`GET /flows/{id}`).
#[derive(Debug, Clone, Deserialize)]
pub struct FlowMeta {
    #[serde(flatten)]
    pub summary: FlowSummary,
    pub request: PartInfo,
    pub original_request: Option<PartInfo>,
    pub response: Option<PartInfo>,
    pub original_response: Option<PartInfo>,
    pub response_truncated: bool,
    /// The response's `Content-Encoding`, if it has one.
    pub response_encoding: Option<String>,
}

/// Which stored message of a flow to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Request,
    Response,
    OriginalRequest,
    OriginalResponse,
}

impl Part {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::OriginalRequest => "original-request",
            Self::OriginalResponse => "original-response",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SiteMapEntry {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub methods: Vec<String>,
    pub last_status: Option<u16>,
    pub count: i64,
    pub in_scope: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScopeRule {
    #[serde(default)]
    pub scheme: Option<Scheme>,
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub allow_private: bool,
}

impl ScopeRule {
    /// A rule for one host name (any scheme, port and path).
    pub fn host(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScopeSpec {
    #[serde(default)]
    pub include: Vec<ScopeRule>,
    #[serde(default)]
    pub exclude: Vec<ScopeRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    RequestFirstLine,
    RequestHeader,
    RequestBody,
    ResponseFirstLine,
    ResponseHeader,
    ResponseBody,
}

/// The project's `.proto` schema, with the messages and gRPC calls it defines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoSchema {
    pub source: String,
    #[serde(default)]
    pub messages: Vec<String>,
    /// gRPC call paths (`/package.Service/Method`).
    #[serde(default)]
    pub calls: Vec<String>,
}

/// A match-and-replace rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchRule {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub target: RuleTarget,
    #[serde(rename = "match", default)]
    pub pattern: String,
    #[serde(default)]
    pub replace: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub comment: String,
    /// Body rules only: fire only on a GraphQL request with an operation of this name. Empty: always.
    #[serde(default)]
    pub operation: String,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapKind {
    MapLocal,
    MapRemote,
    Throttle,
}

/// A Map Local, Map Remote or throttle rule. The fields a kind does not use are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRule {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub kind: MapKind,
    /// A host, `*.example.com`, or empty for any host.
    #[serde(default)]
    pub host: String,
    /// Match paths that start with this; empty matches all.
    #[serde(default)]
    pub path_prefix: String,
    /// Map Local: the directory files are served from.
    #[serde(default)]
    pub directory: String,
    /// Map Remote: the origin to send the request to, such as `https://staging.example.com`.
    #[serde(default)]
    pub target: String,
    /// Throttle: milliseconds added before the request is sent.
    #[serde(default)]
    pub latency_ms: u32,
    /// Throttle: response bytes a second; 0 is unlimited.
    #[serde(default)]
    pub bytes_per_sec: u32,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptSettings {
    pub requests: bool,
    pub responses: bool,
    pub in_scope_only: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Which responses are held when response interception is on (every condition set must match).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseFilter {
    #[serde(default)]
    pub statuses: Vec<String>,
    #[serde(default)]
    pub mime_contains: Vec<String>,
    #[serde(default)]
    pub header_contains: Option<String>,
    #[serde(default)]
    pub body_contains: Option<String>,
    #[serde(default)]
    pub only_if_request_held: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Request,
    Response,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptSummary {
    pub id: u64,
    pub flow_id: FlowId,
    pub phase: Phase,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub queued_ms: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InterceptItem {
    #[serde(flatten)]
    pub summary: InterceptSummary,
    /// The held message as HTTP/1.1-style text.
    #[serde(with = "b64")]
    pub raw: Vec<u8>,
}

/// What to do with a held message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Decision {
    /// Forward it, with these bytes instead if given.
    Forward {
        #[serde(skip_serializing_if = "Option::is_none", with = "b64_opt")]
        raw: Option<Vec<u8>>,
    },
    Drop,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyStats {
    pub memory_budget: usize,
    pub memory_used: usize,
    pub memory_refused: u64,
    pub connections_refused: u64,
    #[serde(default)]
    pub client_tls_failures: u64,
    pub recorder_bodies_dropped: u64,
    pub recorder_records_dropped: u64,
    pub recorder_write_failures: u64,
    pub recorder_records_lost: u64,
    pub intercept_refused: u64,
    pub intercept_queued_bytes: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyInfo {
    pub listen: String,
    pub http2: bool,
    pub invisible: bool,
    pub verify_upstream_tls: bool,
    pub upstream: Option<String>,
    pub tls_passthrough: Vec<String>,
    pub auth_required: bool,
    pub record_out_of_scope: bool,
    pub tools_stopped: bool,
    pub stats: ProxyStats,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaQr {
    pub text: String,
    pub size: i32,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaInfo {
    pub fingerprint_sha256: String,
    pub spki_sha256: String,
    pub pem: String,
    pub not_after: i64,
    pub days_left: i64,
    pub expiring: bool,
    pub permitted_domains: Vec<String>,
}

/// Which browser the server would use, and the Chrome for Testing it can download.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BrowserInfo {
    /// `configured`, `bundled`, `downloaded`, `system`, `per_user`, `packaged` or `path`; none when nothing was found.
    pub source: Option<String>,
    pub path: Option<String>,
    pub version: Option<String>,
    pub pinned_version: Option<String>,
    pub pinned_newer: bool,
    pub can_install: bool,
    pub download_bytes: Option<u64>,
    pub installing: bool,
    pub install_error: Option<String>,
}

/// One message on the event stream, without its sequence number (see [`crate::Sequenced`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// First message of a connection: this engine run's name and the latest sequence number.
    Hello {
        epoch: String,
        seq: u64,
    },
    /// Events were missed that cannot be replayed: fetch the data again.
    Reload,
    Flow {
        flow: FlowSummary,
    },
    WsMessage {
        flow_id: FlowId,
        direction: Direction,
        opcode: u8,
        len: usize,
    },
    InterceptQueued {
        item: InterceptSummary,
    },
    InterceptResolved {
        id: u64,
    },
    InterceptRefused {
        reason: String,
    },
    RecorderFailed {
        lost: u64,
        error: String,
    },
    InterceptState {
        requests: bool,
        responses: bool,
    },
    /// Another project is open: everything held from the old one is stale.
    ProjectSwitched {
        name: Option<String>,
        temporary: bool,
    },
    /// The passive scanner found something or caught up: fetch the issues again.
    IssuesChanged,
    /// An Intruder attack started, moved on or ended.
    IntruderState {
        attack_id: i64,
        state: String,
        total: u64,
        done: u64,
        skipped: u64,
        errors: u64,
        error: Option<String>,
    },
    /// One request of an Intruder attack finished.
    IntruderResult {
        attack_id: i64,
        index: u64,
        position: Option<u32>,
        payloads: Vec<String>,
        status: Option<u16>,
        length: u64,
        time_ms: u64,
        flow_id: Option<i64>,
        error: Option<String>,
        matches: Vec<bool>,
        extracts: Vec<Option<String>>,
        attempts: u32,
    },
    /// A crawl was accepted and is running.
    CrawlStarted {
        id: u64,
        start: Vec<String>,
    },
    /// A running crawl has more pages.
    CrawlProgress {
        id: u64,
        pages: u64,
        requests: u64,
    },
    /// A crawl ended: `state` is `done`, `stopped` or `failed`.
    CrawlDone {
        id: u64,
        state: String,
        pages: u64,
        requests: u64,
        error: Option<String>,
    },
    /// An active scan was accepted and is running.
    ScanStarted {
        id: u64,
        targets: u64,
    },
    /// A running active scan moved on (at most four a second).
    ScanProgress {
        id: u64,
        units_done: u64,
        units_total: u64,
        requests: u64,
        findings: u64,
    },
    /// An active scan ended: `state` is `done`, `stopped` or `failed`.
    ScanDone {
        id: u64,
        state: String,
        requests: u64,
        findings: u64,
        error: Option<String>,
    },
    /// An event of a kind this client does not know (a newer engine). Ignore it.
    #[serde(other)]
    Unknown,
}

/// The project that is open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentProject {
    /// None for the temporary project.
    pub name: Option<String>,
    pub temporary: bool,
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub name: String,
    pub size_bytes: u64,
    pub modified_ms: i64,
    pub current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectList {
    pub current: CurrentProject,
    pub projects: Vec<ProjectInfo>,
    pub recent: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    pub path: String,
    pub size_bytes: u64,
}

/// A term of a history query that the server recognised.
#[derive(Debug, Clone, Deserialize)]
pub struct QueryTerm {
    pub key: String,
    pub label: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QueryProblem {
    pub message: String,
    pub start: usize,
    pub end: usize,
}

/// The result of `check_flow_query`.
#[derive(Debug, Clone, Deserialize)]
pub struct QueryCheck {
    pub terms: Vec<QueryTerm>,
    pub errors: Vec<QueryProblem>,
}

/// A history query kept under a name for the whole project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFilter {
    pub name: String,
    pub query: String,
}

/// Where a request in the Organizer stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizerStatus {
    #[default]
    Todo,
    InProgress,
    Done,
    Ignored,
}

/// A request kept in the Organizer.
#[derive(Debug, Clone, Deserialize)]
pub struct OrganizerItem {
    pub id: i64,
    pub flow_id: FlowId,
    pub status: OrganizerStatus,
    pub note: String,
    pub added_ms: i64,
    pub updated_ms: i64,
    pub flow: FlowSummary,
}

/// What a response holds that is worth a look (WP-45).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Comment,
    InlineScript,
    ScriptSrc,
    Link,
    FormAction,
    Resource,
    Url,
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub value: String,
    pub offset: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamWhere {
    Query,
    Form,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    #[serde(rename = "where")]
    pub location: ParamWhere,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngageReport {
    pub findings: Vec<Finding>,
    pub params: Vec<Param>,
    pub truncated: bool,
    pub undecoded: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StatusCount {
    pub status: u16,
    pub count: u32,
}

/// One endpoint of a host: a method and a path with its ids replaced.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EndpointStat {
    pub method: String,
    pub path: String,
    pub count: u32,
    pub statuses: Vec<StatusCount>,
    pub params: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ParamStat {
    pub name: String,
    #[serde(rename = "where")]
    pub location: ParamWhere,
    pub count: u32,
    pub endpoints: u32,
    pub values: Vec<String>,
    pub more_values: bool,
}

/// The endpoints and parameters of one host across the history (WP-45).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HostAnalysis {
    pub host: String,
    pub port: Option<u16>,
    pub capped: bool,
    pub requests: u32,
    pub endpoints: Vec<EndpointStat>,
    pub params: Vec<ParamStat>,
    pub truncated: bool,
}

// --- issue tracker push (WP-85) -------------------------------------------------------------------------------

/// How a tracker credential is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    /// The tracker's own scheme (GitHub bearer, Linear API key, Jira basic credentials).
    #[default]
    Token,
    /// `Authorization: Bearer`: a Jira Server/Data Center personal access token or an OAuth access token.
    Bearer,
}

/// How the refresh request is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    /// Form-encoded, as RFC 6749 says.
    #[default]
    Form,
    /// JSON, as Atlassian's token endpoint wants.
    Json,
}

/// Refreshing an OAuth access token on a 401 through the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OAuthRefresh {
    pub token_url: String,
    pub client_id: String,
    /// Vault entry holding the client secret; none for a public client.
    #[serde(default)]
    pub client_secret_vault_id: Option<i64>,
    /// Vault entry holding the refresh token.
    pub refresh_vault_id: i64,
    #[serde(default)]
    pub token_format: TokenFormat,
}

/// Where issues go in GitHub.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GithubDest {
    /// The API base URL; empty means the public GitHub API.
    #[serde(default)]
    pub base_url: Option<String>,
    /// `owner/name`.
    pub repo: String,
    pub vault_id: i64,
    #[serde(default)]
    pub auth: AuthKind,
    #[serde(default)]
    pub oauth: Option<OAuthRefresh>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JiraDest {
    pub base_url: String,
    pub project_key: String,
    pub issue_type: String,
    #[serde(default)]
    pub email: String,
    pub vault_id: i64,
    #[serde(default)]
    pub auth: AuthKind,
    #[serde(default)]
    pub oauth: Option<OAuthRefresh>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LinearDest {
    /// The GraphQL endpoint; empty means Linear's public one.
    #[serde(default)]
    pub base_url: Option<String>,
    pub team_id: String,
    pub vault_id: i64,
    #[serde(default)]
    pub auth: AuthKind,
    #[serde(default)]
    pub oauth: Option<OAuthRefresh>,
}

/// The issue tracker settings. Credentials are vault entries, referred to by id.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrackerConfig {
    /// The only hosts an issue may be sent to (a rule without a scheme means https).
    #[serde(default)]
    pub allowed_hosts: Vec<ScopeRule>,
    #[serde(default)]
    pub github: Option<GithubDest>,
    #[serde(default)]
    pub jira: Option<JiraDest>,
    #[serde(default)]
    pub linear: Option<LinearDest>,
}

/// The issue a push created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushedIssue {
    pub tracker: String,
    /// The tracker's reference, such as `#12` or `SEC-7`.
    pub key: String,
    pub url: String,
    /// `true` when the issue had been pushed before: nothing was sent and this is the first push's link.
    #[serde(default)]
    pub already: bool,
}

/// A tracker issue kept for a Bosun issue by a push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueLink {
    pub tracker: String,
    pub key: String,
    pub url: String,
    pub created_ms: i64,
}

// --- optional AI assistance (WP-86) ----------------------------------------------------------------------------

/// The API a model endpoint speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiKind {
    /// OpenAI-compatible chat completions (Ollama, llama.cpp, hosted services).
    #[default]
    Openai,
    /// Anthropic Messages.
    Anthropic,
}

/// The AI settings. The key is a vault entry. An empty `url` means off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub kind: AiKind,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub vault_id: Option<i64>,
    /// A local endpoint: private addresses and plain http are allowed.
    #[serde(default)]
    pub allow_private: bool,
    pub monthly_call_cap: u32,
    /// The most tokens a month, input and output together.
    #[serde(default = "default_ai_token_cap")]
    pub monthly_token_cap: u32,
    pub max_body_bytes: u32,
    /// The longest one call may take, in seconds (1 to 900).
    #[serde(default = "default_ai_timeout")]
    pub timeout_secs: u32,
    /// Hosts whose content is never sent to a model.
    #[serde(default)]
    pub never_send: Vec<ScopeRule>,
}

fn default_ai_token_cap() -> u32 {
    1_000_000
}

fn default_ai_timeout() -> u32 {
    30
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            kind: AiKind::Openai,
            model: String::new(),
            vault_id: None,
            allow_private: false,
            monthly_call_cap: 50,
            monthly_token_cap: 1_000_000,
            max_body_bytes: 32 * 1024,
            timeout_secs: 30,
            never_send: Vec::new(),
        }
    }
}

/// The settings with this month's use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiState {
    #[serde(flatten)]
    pub config: AiConfig,
    pub configured: bool,
    pub calls_used: u32,
    #[serde(default)]
    pub tokens_used: u64,
}

/// What an explain call would send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiPreview {
    pub system: String,
    pub text: String,
    pub bytes: usize,
    pub max_bytes: u32,
    pub truncated: bool,
    pub endpoint: String,
    pub model: String,
    pub local: bool,
    pub calls_used: u32,
    pub calls_cap: u32,
    #[serde(default)]
    pub tokens_used: u64,
    #[serde(default)]
    pub tokens_cap: u32,
}

/// The model's answer: untrusted plain text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiExplanation {
    pub text: String,
    pub truncated: bool,
    pub bytes_sent: usize,
    pub calls_used: u32,
    pub calls_cap: u32,
    #[serde(default)]
    pub tokens_used: u64,
    #[serde(default)]
    pub tokens_cap: u32,
}

/// A drafted check: untrusted text for the user to read. Never stored by the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiDraft {
    pub yaml: String,
    pub valid: bool,
    pub error: Option<String>,
    pub check_id: Option<String>,
    pub name: Option<String>,
    pub bytes_sent: usize,
    pub calls_used: u32,
    pub calls_cap: u32,
    #[serde(default)]
    pub tokens_used: u64,
    #[serde(default)]
    pub tokens_cap: u32,
}

#[cfg(test)]
mod event_tests {
    use super::Event;

    #[test]
    fn scan_events_parse_and_a_kind_this_client_does_not_know_is_not_an_error() {
        let done: Event = serde_json::from_str(
            r#"{"type":"scan_done","seq":7,"id":3,"state":"done","requests":10,"findings":2,"error":null}"#,
        )
        .unwrap();
        assert!(matches!(
            done,
            Event::ScanDone {
                id: 3,
                findings: 2,
                ..
            }
        ));
        let p: Event = serde_json::from_str(
            r#"{"type":"scan_progress","id":3,"units_done":1,"units_total":4,"requests":9,"findings":0}"#,
        )
        .unwrap();
        assert!(matches!(p, Event::ScanProgress { units_total: 4, .. }));
        let c: Event =
            serde_json::from_str(r#"{"type":"crawl_done","id":1,"state":"done","pages":2,"requests":3}"#)
                .unwrap();
        assert!(matches!(c, Event::CrawlDone { pages: 2, .. }));
        let u: Event = serde_json::from_str(r#"{"type":"from_the_future","x":1}"#).unwrap();
        assert!(matches!(u, Event::Unknown));
    }
}
