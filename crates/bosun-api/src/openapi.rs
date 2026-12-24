//! The API's OpenAPI description, built from the types the handlers use.
//!
//! `docs/openapi.json` is generated from this (`cargo test -p bosun-api --test openapi` rewrites it with
//! `BLESS=1`), and CI fails if the two differ. The test also calls every documented route on the real router,
//! so a path that is documented but not served is caught. Handlers are not annotated one by one: the
//! operations live here, next to the response shapes that the handlers build with `json!`.

#![allow(dead_code)]

use serde::Serialize;
use utoipa::OpenApi;
use utoipa::ToSchema;

use bosun_model::{FlowSummary, WsMessage};
use bosun_proxy::intercept::{Decision, InterceptItem, InterceptSettings, InterceptSummary, ResponseFilter};
use bosun_proxy::{ProxyEvent, ProxyStats};
use bosun_store::{ApiToken, AuditEntry, FlowMeta, Role, SessionInfo, SiteMapEntry, TokenScope, User};

use crate::advisories::{
    FeedBody as AdvisoryFeedBody, Status as AdvisoryStatus, TrustBody as AdvisoryTrustBody,
};
use crate::authmatrix::{MatrixBody, MatrixResult};
use crate::browsercrawl::BrowserCrawlStartBody;
use crate::checks::{
    CheckBody, CheckEnabled, CheckImportBody, CheckImported, CheckList, CheckValidation, CheckView,
};
use crate::clientcerts::{ClientCertBody, ClientCertList};
use crate::codec::{DecodeBody, DecodeReply, DiffBody, SmartBody};
use crate::crawl::{CrawlDetail, CrawlInfo, CrawlList, CrawlStartBody, CrawlStopReply};
use crate::desktop::{DesktopUpdate, UpdateSetting};
use crate::discover::{
    Detail as DiscoverDetail, Info as DiscoverInfo, List as DiscoverList, StartBody as DiscoverStartBody,
    StopReply as DiscoverStopReply,
};
use crate::handlers::{
    ChangeTags, FlowOverview, OrganizerAdd, OrganizerChange, ProtoSchema, ProtoSchemaBody, QueryCheck,
    SavedFilter,
};
use crate::intruder::{AttackDetail, AttackInfo, AttackList, PlanReply, ResultsReply, StartBody, StopReply};
use crate::issues::{IssueChange, IssueList};
use crate::listeners::ProxyConfigView;
use crate::loginrec::{LoginMacroList, RecordLoginBody, RecordLoginResult};
use crate::plugin_hooks::{
    ActionBody as PluginActionBody, ActionResult as PluginActionResult, Direction as PluginDirection,
    EditBody as PluginEditBody, Edited as PluginEdited, PanelBody as PluginPanelBody,
    PanelPage as PluginPanelPage, ScanBody as PluginScanBody, ScanResult as PluginScanResult,
    View as PluginView, ViewBody as PluginViewBody, Views as PluginViews,
};
use crate::plugins::{
    ApprovalBody as PluginApprovalBody, Info as PluginInfo, List as PluginList, PluginAction, PluginPanel,
    TrustBody as PluginTrustBody,
};
use crate::projects::{BackupInfo, CurrentProject, NewProject, ProjectInfo, ProjectList, RenameProject};
use crate::repeater::{RepeaterSettings, SendBody, SendReply, TabsDoc, WsBody, WsReply};
use crate::scan::{OastSpec, ScanChecks, ScanControlReply, ScanDetail, ScanInfo, ScanList, ScanStartBody};
use crate::sequencer::{AnalyzeBody, CaptureBody, CaptureStarted, CaptureStatus};
use crate::sessionspec::SessionSpec;
use crate::uiprefs::{PrefBody, PrefsReply, ScopeLabel, ScopeSummary};
use crate::vault::{VaultCreate, VaultList, VaultUpdate};
use crate::wordlists::{WordlistInfo, WordlistList};
use bosun_proxy::mapping::MapRule;
use bosun_proxy::rules::RuleSpec as MatchRule;
use bosun_proxy::{ListenerInfo, ListenerSpec, LiveSettings};
use bosun_scope::ScopeSpec;

#[derive(ToSchema, Serialize)]
pub struct Error {
    pub error: String,
}
#[derive(ToSchema, Serialize)]
pub struct Status {
    pub name: String,
    pub version: String,
    pub setup_required: bool,
}
#[derive(ToSchema, Serialize)]
pub struct Me {
    pub user: User,
    /** Present for cookie sessions: send it as `x-csrf-token` on changes. */
    pub csrf: Option<String>,
}
#[derive(ToSchema, Serialize)]
pub struct SsoButton {
    pub name: String,
    pub login: String,
    pub edge: Option<String>,
}
#[derive(ToSchema, Serialize)]
pub struct SsoInfo {
    pub sso: Option<SsoButton>,
}
#[derive(ToSchema, Serialize)]
pub struct Deleted {
    pub deleted: u64,
}
#[derive(ToSchema, Serialize)]
pub struct AddedCount {
    pub added: u64,
}
#[derive(ToSchema, Serialize)]
pub struct ChangedCount {
    pub changed: u64,
}
#[derive(ToSchema, Serialize)]
pub struct Forwarded {
    pub forwarded: u64,
}
#[derive(ToSchema, Serialize)]
pub struct Revoked {
    pub revoked: u64,
}
#[derive(ToSchema, Serialize)]
pub struct Stopped {
    pub stopped: bool,
}
#[derive(ToSchema, Serialize)]
pub struct Started {
    pub started: bool,
}
#[derive(ToSchema, Serialize)]
pub struct Launched {
    pub launched: String,
}
#[derive(ToSchema, Serialize)]
pub struct CaQr {
    /// What the code holds: the CA page address a device opens through the proxy.
    pub text: String,
    /// Side of the square in modules, including the quiet zone.
    pub size: i32,
    /// SVG path data: one unit square per dark module, in a `size` by `size` view box.
    pub path: String,
}
#[derive(ToSchema, Serialize)]
pub struct CaInfo {
    pub fingerprint_sha256: String,
    pub spki_sha256: String,
    pub pem: String,
    /// Expiry, seconds since the Unix epoch.
    pub not_after: i64,
    /// Whole days until expiry (negative once expired).
    pub days_left: i64,
    /// True when the CA expires within 30 days or already has.
    pub expiring: bool,
    /// Domains a name-constrained CA is limited to; empty when unconstrained.
    pub permitted_domains: Vec<String>,
}
#[derive(ToSchema, Serialize)]
pub struct NewTokenReply {
    pub token: String,
    pub info: ApiToken,
}
#[derive(ToSchema, Serialize)]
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
#[derive(ToSchema, Serialize)]
pub struct SetupBody {
    pub code: String,
    pub username: String,
    pub password: String,
}
#[derive(ToSchema, Serialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
}
#[derive(ToSchema, Serialize)]
pub struct TicketBody {
    /** The single-use ticket an embedded engine printed for its parent. */
    pub ticket: String,
}
#[derive(ToSchema, Serialize)]
pub struct PasswordBody {
    pub current: String,
    pub new: String,
    /** Also end the user's API tokens (default true). */
    pub revoke_tokens: Option<bool>,
}
#[derive(ToSchema, Serialize)]
pub struct SecondFactor {
    /** The kind of second factor to present: `totp`. */
    pub second_factor: String,
    /** Send this with the code to `POST /auth/login/totp`. Valid for five minutes, from the same address. */
    pub pending: String,
}
/// The answer to a password sign-in: a session, or a request for the second factor (no session yet).
#[derive(ToSchema, Serialize)]
#[serde(untagged)]
pub enum LoginReply {
    Signed(Me),
    SecondFactor(SecondFactor),
}
#[derive(ToSchema, Serialize)]
pub struct TotpLoginBody {
    pub pending: String,
    /** A 6-digit code, or an unused recovery code. */
    pub code: String,
}
#[derive(ToSchema, Serialize)]
pub struct TotpCodeBody {
    /** A 6-digit code (a recovery code also works where the operation allows it). */
    pub code: String,
}
#[derive(ToSchema, Serialize)]
pub struct TotpStatus {
    /** A confirmed second factor is on for this account. */
    pub enabled: bool,
    /** A secret was made but no code has confirmed it yet. */
    pub enrolling: bool,
    pub recovery_codes_left: i64,
    /** An admin requires every password account to have a second factor. */
    pub required: bool,
    /** This account must set up a second factor before it can do anything else. */
    pub setup_required: bool,
}
#[derive(ToSchema, Serialize)]
pub struct TotpEnrolment {
    /** The shared secret, base32. Shown once. */
    pub secret: String,
    /** The same secret as an `otpauth://` URI. */
    pub otpauth_uri: String,
}
#[derive(ToSchema, Serialize)]
pub struct RecoveryCodes {
    /** Shown once; each works once. */
    pub recovery_codes: Vec<String>,
}
#[derive(ToSchema, Serialize)]
pub struct TotpRequiredBody {
    pub required: bool,
}
#[derive(ToSchema, Serialize)]
pub struct DeleteFlows {
    pub ids: Vec<i64>,
}
#[derive(ToSchema, Serialize)]
pub struct Annotate {
    pub tags: Option<Vec<String>>,
    pub note: Option<String>,
}
#[derive(ToSchema, Serialize)]
pub struct StopBody {
    pub stopped: bool,
}
#[derive(ToSchema, Serialize)]
pub struct NewToken {
    pub name: String,
    pub expires_days: Option<u32>,
    pub scope: Option<TokenScope>,
}
#[derive(ToSchema, Serialize)]
pub struct NewUser {
    pub username: String,
    pub password: String,
    pub role: Role,
}
#[derive(ToSchema, Serialize)]
pub struct RoleBody {
    pub role: Role,
}
/// Not JSON: raw bytes.
#[derive(ToSchema, Serialize)]
#[schema(value_type = String, format = Binary)]
pub struct Bytes(Vec<u8>);

#[utoipa::path(get, path = "/status", operation_id = "status", tag = "session", description = "Server name, version and whether first-run setup is pending. No sign-in needed.", responses((status = 200, description = "OK", body = Status), (status = 400, description = "Bad request", body = Error), (status = 429, description = "Too many attempts", body = Error), (status = 404, description = "No such item", body = Error)))]
fn status() {}

#[utoipa::path(post, path = "/setup", operation_id = "setup", tag = "session", description = "Create the first admin account with the code printed at startup. No sign-in needed.", request_body = SetupBody, responses((status = 200, description = "OK", body = Me), (status = 400, description = "Bad request", body = Error), (status = 429, description = "Too many attempts", body = Error), (status = 404, description = "No such item", body = Error)))]
fn setup() {}

#[utoipa::path(post, path = "/auth/login", operation_id = "login", tag = "session", description = "Sign in with a username and password. Sets the session cookie, unless the account has a second factor: then the answer holds a `pending` token for `POST /auth/login/totp` and no cookie is set. No sign-in needed.", request_body = LoginBody, responses((status = 200, description = "A session (cookie set), or `second_factor` and `pending` when the account has a second factor: no session exists until `POST /auth/login/totp`", body = LoginReply), (status = 400, description = "Bad request", body = Error), (status = 429, description = "Too many attempts", body = Error), (status = 404, description = "No such item", body = Error)))]
fn login() {}

#[utoipa::path(post, path = "/auth/login/totp", operation_id = "login_totp", tag = "session", description = "Finish a sign-in that asked for a second factor: the `pending` token and a TOTP code (or an unused recovery code). Each code works once; wrong codes count against the sign-in limits (429 with Retry-After). No sign-in needed.", request_body = TotpLoginBody, responses((status = 200, description = "OK", body = Me), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Wrong code, or the pending sign-in expired", body = Error), (status = 429, description = "Too many attempts", body = Error), (status = 404, description = "No such item", body = Error)))]
fn login_totp() {}

#[utoipa::path(post, path = "/auth/logout", operation_id = "logout", tag = "session", description = "End the current session. Needs the viewer role or above.", responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn logout() {}

#[utoipa::path(get, path = "/auth/me", operation_id = "me", tag = "session", description = "The signed-in user and the CSRF token for cookie sessions. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Me), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn me() {}

#[utoipa::path(post, path = "/auth/ticket", operation_id = "login_ticket", tag = "session", description = "Exchange the single-use, 60-second login ticket of an embedded engine (`bosun serve --embedded`) for an admin session. Loopback only; the exchange is audited. No sign-in needed.", request_body = TicketBody, responses((status = 200, description = "OK", body = Me), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Ticket not valid", body = Error), (status = 429, description = "Too many attempts", body = Error), (status = 404, description = "No such item", body = Error)))]
fn login_ticket() {}

#[utoipa::path(get, path = "/auth/sso", operation_id = "sso_config", tag = "session", description = "Single sign-on button details, if configured. No sign-in needed.", responses((status = 200, description = "OK", body = SsoInfo), (status = 400, description = "Bad request", body = Error), (status = 429, description = "Too many attempts", body = Error), (status = 404, description = "No such item", body = Error)))]
fn sso_config() {}

#[utoipa::path(post, path = "/auth/password", operation_id = "change_password", tag = "session", description = "Change your own password. Needs the viewer role or above.", request_body = PasswordBody, responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn change_password() {}

#[utoipa::path(get, path = "/auth/totp", operation_id = "totp_status", tag = "session", description = "Your own second-factor state. Needs the viewer role or above.", responses((status = 200, description = "OK", body = TotpStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn totp_status() {}

#[utoipa::path(post, path = "/auth/totp/enroll", operation_id = "totp_enroll", tag = "session", description = "Make a TOTP secret for your account (base32 and an `otpauth://` URI). Nothing asks for a code until `POST /auth/totp/confirm` receives a valid one; enrolling again before that replaces the secret. 409 when a second factor is already on. Audited. Needs the viewer role or above.", responses((status = 200, description = "OK", body = TotpEnrolment), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "Already set up", body = Error)))]
fn totp_enroll() {}

#[utoipa::path(post, path = "/auth/totp/confirm", operation_id = "totp_confirm", tag = "session", description = "Turn the second factor on with the first valid code, and get ten one-time recovery codes (shown once). Audited. Needs the viewer role or above.", request_body = TotpCodeBody, responses((status = 200, description = "OK", body = RecoveryCodes), (status = 400, description = "Wrong code, or no enrolment in progress", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "Already set up", body = Error), (status = 429, description = "Too many attempts", body = Error)))]
fn totp_confirm() {}

#[utoipa::path(post, path = "/auth/totp/disable", operation_id = "totp_disable", tag = "session", description = "Turn your own second factor off. Needs a valid code or an unused recovery code. Audited. Needs the viewer role or above.", request_body = TotpCodeBody, responses((status = 204, description = "Done"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Wrong code, or not allowed", body = Error), (status = 429, description = "Too many attempts", body = Error)))]
fn totp_disable() {}

#[utoipa::path(post, path = "/auth/totp/recovery-codes", operation_id = "totp_recovery_codes", tag = "session", description = "Make a new set of ten recovery codes; the old ones stop working. Needs a valid code or an unused recovery code. Audited. Needs the viewer role or above.", request_body = TotpCodeBody, responses((status = 200, description = "OK", body = RecoveryCodes), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Wrong code, or not allowed", body = Error), (status = 429, description = "Too many attempts", body = Error)))]
fn totp_recovery_codes() {}

#[utoipa::path(put, path = "/auth/totp/required", operation_id = "totp_set_required", tag = "accounts", description = "Require a second factor of every password account (single sign-on accounts and the desktop ticket are not asked). Accounts without one can then only reach the pages that set it up. Audited. Needs the admin role.", request_body = TotpRequiredBody, responses((status = 200, description = "OK", body = TotpStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn totp_set_required() {}

#[utoipa::path(delete, path = "/users/{id}/totp", operation_id = "reset_user_totp", tag = "accounts", description = "Remove a user's second factor and recovery codes (a lost device) and end their sessions. Audited. Needs the admin role.", params(("id" = i64, Path, description = "User id")), responses((status = 204, description = "Done"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "That user has no second factor", body = Error)))]
fn reset_user_totp() {}

#[utoipa::path(get, path = "/flows", operation_id = "list_flows", tag = "history", description = "List recorded flows, newest first unless sorted. Needs the viewer role or above.", params(("text" = Option<String>, Query), ("host" = Option<String>, Query), ("methods" = Option<String>, Query), ("status_min" = Option<i64>, Query), ("status_max" = Option<i64>, Query), ("in_scope_only" = Option<bool>, Query), ("source" = Option<String>, Query), ("hide_ext" = Option<String>, Query), ("before" = Option<i64>, Query), ("after" = Option<i64>, Query), ("limit" = Option<i64>, Query), ("sort" = Option<String>, Query, description = "id (default), time, method, host, path, status, size, duration or mime. Ties break on the id."), ("asc" = Option<bool>, Query, description = "Oldest or smallest first."), ("offset" = Option<i64>, Query, description = "Rows to skip, for paging a list sorted by something other than id."), ("q" = Option<String>, Query, description = "A history query (docs/query-language.md), combined with the other filters by and. A mistake in it is a 400.")), responses((status = 200, description = "OK", body = Vec<FlowSummary>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_flows() {}

#[utoipa::path(get, path = "/flows/query", operation_id = "check_flow_query", tag = "history", description = "Check a history query without running it: the recognised terms with their positions, and every mistake. Needs the viewer role or above.", params(("q" = Option<String>, Query)), responses((status = 200, description = "OK", body = QueryCheck), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn check_flow_query() {}

#[utoipa::path(post, path = "/flows/tags", operation_id = "change_tags", tag = "history", description = "Add and remove tags on many flows in one step (tags compare without regard to case; a flow keeps at most 32). Answers how many flows changed. Needs the tester role or above.", request_body = ChangeTags, responses((status = 200, description = "OK", body = ChangedCount), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn change_tags() {}

#[utoipa::path(get, path = "/organizer", operation_id = "list_organizer", tag = "organizer", description = "Requests kept for follow-up, newest first, each with its status, note and the flow's summary. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<bosun_store::OrganizerItem>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_organizer() {}

#[utoipa::path(post, path = "/organizer", operation_id = "add_to_organizer", tag = "organizer", description = "Keep requests in the Organizer (ones already there are left alone). Answers how many were new. Needs the tester role or above.", request_body = OrganizerAdd, responses((status = 200, description = "OK", body = AddedCount), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn add_to_organizer() {}

#[utoipa::path(patch, path = "/organizer/{id}", operation_id = "update_organizer_item", tag = "organizer", description = "Change an item's status and/or note. Needs the tester role or above.", params(("id" = i64, Path)), request_body = OrganizerChange, responses((status = 204, description = "Changed"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn update_organizer_item() {}

#[utoipa::path(delete, path = "/organizer/{id}", operation_id = "delete_organizer_item", tag = "organizer", description = "Remove an item (the request stays in the history). Needs the tester role or above.", params(("id" = i64, Path)), responses((status = 204, description = "Removed"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn delete_organizer_item() {}

#[utoipa::path(get, path = "/saved-filters", operation_id = "get_saved_filters", tag = "history", description = "The project's saved history filters. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<SavedFilter>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_saved_filters() {}

#[utoipa::path(put, path = "/saved-filters", operation_id = "put_saved_filters", tag = "history", description = "Replace the saved filters. Every query must be valid. Needs the tester role or above.", request_body = Vec<SavedFilter>, responses((status = 200, description = "OK", body = Vec<SavedFilter>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_saved_filters() {}

#[utoipa::path(delete, path = "/flows", operation_id = "delete_flows", tag = "history", description = "Delete flows by id. Needs the tester role or above.", request_body = DeleteFlows, responses((status = 200, description = "OK", body = Deleted), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn delete_flows() {}

#[utoipa::path(get, path = "/flows/{id}", operation_id = "get_flow", tag = "history", description = "One flow without bodies. Needs the viewer role or above.", params(("id" = i64, Path)), responses((status = 200, description = "OK", body = FlowOverview), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_flow() {}

#[utoipa::path(patch, path = "/flows/{id}", operation_id = "annotate_flow", tag = "history", description = "Set tags and note. Needs the tester role or above.", params(("id" = i64, Path)), request_body = Annotate, responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn annotate_flow() {}

#[utoipa::path(get, path = "/flows/{id}/ws", operation_id = "ws_messages", tag = "history", description = "WebSocket messages of an upgraded flow. Needs the viewer role or above.", params(("id" = i64, Path), ("after" = Option<i64>, Query), ("limit" = Option<i64>, Query)), responses((status = 200, description = "OK", body = Vec<WsMessage>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn ws_messages() {}

#[utoipa::path(get, path = "/flows/{id}/{part}/body", operation_id = "flow_body", tag = "history", description = "A message body, streamed. Supports a single Range; ?decoded=1 undoes Content-Encoding (parts: request, response, original-request, original-response). Needs the viewer role or above.", params(("id" = i64, Path), ("part" = String, Path), ("decoded" = Option<String>, Query)), responses((status = 200, description = "Bytes", body = Bytes, content_type = "application/octet-stream"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn flow_body() {}

#[utoipa::path(get, path = "/sitemap", operation_id = "site_map", tag = "history", description = "Distinct hosts and paths seen. Needs the viewer role or above.", params(("host" = Option<String>, Query)), responses((status = 200, description = "OK", body = Vec<SiteMapEntry>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn site_map() {}

#[utoipa::path(get, path = "/scope", operation_id = "get_scope", tag = "scope", description = "The target scope. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ScopeSpec), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_scope() {}

#[utoipa::path(put, path = "/scope", operation_id = "put_scope", tag = "scope", description = "Replace the target scope (audited). Needs the tester role or above.", request_body = ScopeSpec, responses((status = 200, description = "OK", body = ScopeSpec), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_scope() {}

#[utoipa::path(get, path = "/scope/label", operation_id = "get_scope_label", tag = "scope", description = "The project's scope label (empty name when unset). Needs the viewer role or above.", responses((status = 200, description = "OK", body = ScopeLabel), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_scope_label() {}

#[utoipa::path(put, path = "/scope/label", operation_id = "put_scope_label", tag = "scope", description = "Set the scope label: a name of 1 to 60 characters and an optional colour (red, orange, yellow, green, teal, blue, purple, grey). Audited. Needs the tester role or above.", request_body = ScopeLabel, responses((status = 200, description = "OK", body = ScopeLabel), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_scope_label() {}

#[utoipa::path(get, path = "/scope/summary", operation_id = "scope_summary", tag = "scope", description = "The scope label, the number of include and exclude rules, and how many distinct hosts in history the scope covers. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ScopeSummary), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn scope_summary() {}

#[utoipa::path(get, path = "/me/prefs", operation_id = "get_prefs", tag = "auth", description = "The signed-in user's interface preferences. Needs the viewer role or above.", responses((status = 200, description = "OK", body = PrefsReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_prefs() {}

#[utoipa::path(put, path = "/me/prefs/{key}", operation_id = "put_pref", tag = "auth", description = "Store one preference of the signed-in user. Only known keys (theme, density, tableDensity, uiFontSize, editorFontSize, prefs, bindings, rail, firstRun, historyView); a value is up to 16 KiB and 16 levels deep, all of a user's preferences up to 64 KiB (413 otherwise). Not audited. Not allowed for read-only API tokens. Needs the viewer role or above.", params(("key" = String, Path)), request_body = PrefBody, responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_pref() {}

#[utoipa::path(delete, path = "/me/prefs/{key}", operation_id = "delete_pref", tag = "auth", description = "Remove one preference of the signed-in user. Not allowed for read-only API tokens. Needs the viewer role or above.", params(("key" = String, Path)), responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn delete_pref() {}

#[utoipa::path(get, path = "/rules", operation_id = "get_rules", tag = "rules", description = "Match and replace rules. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<MatchRule>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_rules() {}

#[utoipa::path(put, path = "/rules", operation_id = "put_rules", tag = "rules", description = "Replace the rules (audited). Needs the tester role or above.", request_body = Vec<MatchRule>, responses((status = 200, description = "OK", body = Vec<MatchRule>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_rules() {}

#[utoipa::path(get, path = "/map-rules", operation_id = "get_map_rules", tag = "rules", description = "Map Local, Map Remote and throttle rules, in the order they are tried. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<MapRule>), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_map_rules() {}

#[utoipa::path(put, path = "/map-rules", operation_id = "put_map_rules", tag = "rules", description = "Replace the Map Local, Map Remote and throttle rules (audited). A Map Local directory must exist and a Map Remote target must pass the scope gate, or the whole list is refused with a 400 that names the rule. Needs the tester role or above, and the admin role when the list holds a Map Local rule (it serves files from this machine).", request_body = Vec<MapRule>, responses((status = 200, description = "OK", body = Vec<MapRule>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn put_map_rules() {}

#[utoipa::path(get, path = "/intercept", operation_id = "get_intercept", tag = "intercept", description = "Interception settings. Needs the viewer role or above.", responses((status = 200, description = "OK", body = InterceptSettings), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_intercept() {}

#[utoipa::path(put, path = "/intercept", operation_id = "put_intercept", tag = "intercept", description = "Change interception settings. Needs the tester role or above.", request_body = InterceptSettings, responses((status = 200, description = "OK", body = InterceptSettings), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_intercept() {}

#[utoipa::path(get, path = "/intercept/response-filter", operation_id = "get_response_filter", tag = "intercept", description = "Which responses are held when response interception is on. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ResponseFilter), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_response_filter() {}

#[utoipa::path(put, path = "/intercept/response-filter", operation_id = "put_response_filter", tag = "intercept", description = "Change which responses are held (audited). Needs the tester role or above.", request_body = ResponseFilter, responses((status = 200, description = "OK", body = ResponseFilter), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_response_filter() {}

#[utoipa::path(get, path = "/intercept/queue", operation_id = "intercept_queue", tag = "intercept", description = "Held messages. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<InterceptSummary>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn intercept_queue() {}

#[utoipa::path(get, path = "/intercept/queue/{id}", operation_id = "intercept_item", tag = "intercept", description = "One held message. Needs the viewer role or above.", params(("id" = i64, Path)), responses((status = 200, description = "OK", body = InterceptItem), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn intercept_item() {}

#[utoipa::path(post, path = "/intercept/queue/{id}", operation_id = "intercept_decide", tag = "intercept", description = "Forward (optionally edited) or drop a held message. Needs the tester role or above.", params(("id" = i64, Path)), request_body = Decision, responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn intercept_decide() {}

#[utoipa::path(post, path = "/intercept/forward-all", operation_id = "intercept_forward_all", tag = "intercept", description = "Forward everything held. Needs the tester role or above.", responses((status = 200, description = "OK", body = Forwarded), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn intercept_forward_all() {}

#[utoipa::path(get, path = "/proxy", operation_id = "proxy_info", tag = "proxy", description = "Proxy settings and resource counters. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ProxyInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn proxy_info() {}

#[utoipa::path(get, path = "/proxy/listeners", operation_id = "list_listeners", tag = "proxy", description = "The proxy listeners and their options (passwords are never returned). Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<ListenerInfo>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_listeners() {}

#[utoipa::path(post, path = "/proxy/listeners", operation_id = "add_listener", tag = "proxy", description = "Start another proxy listener without a restart (audited). Needs the admin role.", request_body = ListenerSpec, responses((status = 200, description = "OK", body = ListenerInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn add_listener() {}

#[utoipa::path(put, path = "/proxy/listeners/{id}", operation_id = "update_listener", tag = "proxy", description = "Change a listener's options live (audited); an empty password keeps the current one. Only an added listener can move to another address. Needs the admin role.", request_body = ListenerSpec, responses((status = 200, description = "OK", body = ListenerInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn update_listener() {}

#[utoipa::path(delete, path = "/proxy/listeners/{id}", operation_id = "remove_listener", tag = "proxy", description = "Stop an added listener (audited); connections it already accepted run to their end. Needs the admin role.", responses((status = 204, description = "Removed"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn remove_listener() {}

#[utoipa::path(get, path = "/proxy/capture-plan", operation_id = "proxy_capture_plan", tag = "proxy", description = "The firewall rules (Linux nftables, macOS pf) or system proxy settings (Windows) that send this machine's own traffic to an invisible listener, as text to review and run; nothing is run or changed. The notes say when no invisible listener is configured. Needs the viewer role or above.", params(crate::listeners::CapturePlanQuery), responses((status = 200, description = "OK", body = bosun_proxy::capture::CapturePlan), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn proxy_capture_plan() {}

#[utoipa::path(get, path = "/proxy/config", operation_id = "get_proxy_config", tag = "proxy", description = "The proxy settings that change live, and the names of those that need a restart. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ProxyConfigView), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_proxy_config() {}

#[utoipa::path(put, path = "/proxy/config", operation_id = "put_proxy_config", tag = "proxy", description = "Change live proxy settings without a restart (audited). A setting that needs a restart is refused with 409. Needs the admin role.", request_body = LiveSettings, responses((status = 200, description = "OK", body = ProxyConfigView), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_proxy_config() {}

#[utoipa::path(put, path = "/tools/stop", operation_id = "set_stopped", tag = "proxy", description = "The kill switch for all tool traffic. Needs the tester role or above.", request_body = StopBody, responses((status = 200, description = "OK", body = Stopped), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn set_stopped() {}

#[utoipa::path(get, path = "/ca", operation_id = "ca_info", tag = "proxy", description = "The CA certificate's fingerprints and PEM. Needs the viewer role or above.", responses((status = 200, description = "OK", body = CaInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn ca_info() {}
#[utoipa::path(get, path = "/ca/qr", operation_id = "ca_qr", tag = "proxy", description = "A QR code of the CA page address (http://bosun/), as SVG path data for the phone setup panel. Needs the viewer role or above.", responses((status = 200, description = "OK", body = CaQr), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn ca_qr() {}

#[utoipa::path(get, path = "/ca/cert.pem", operation_id = "ca_pem", tag = "proxy", description = "The CA certificate for download. Needs the viewer role or above.", responses((status = 200, description = "Bytes", body = Bytes, content_type = "application/octet-stream"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn ca_pem() {}

#[utoipa::path(get, path = "/browser", operation_id = "browser_info", tag = "proxy", description = "Which browser would be used (its source, path and version), the Chrome for Testing version this server can download, and whether that is newer. Needs the tester role or above.", responses((status = 200, description = "OK", body = crate::browser::BrowserInfo), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn browser_info() {}
#[utoipa::path(post, path = "/browser/install", operation_id = "install_browser", tag = "proxy", description = "Download or update the pinned Chrome for Testing into the data directory, in the background; poll GET /browser for progress. Needs the admin role.", responses((status = 202, description = "Started", body = Started), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No build for this platform", body = Error), (status = 409, description = "Already running", body = Error)))]
fn install_browser() {}
#[utoipa::path(post, path = "/browser/launch", operation_id = "launch_browser", tag = "proxy", description = "Start a browser preconfigured for the proxy (loopback servers only). Needs the tester role or above.", responses((status = 200, description = "OK", body = Launched), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn launch_browser() {}

#[utoipa::path(get, path = "/tokens", operation_id = "list_tokens", tag = "accounts", description = "Your API tokens. Needs the viewer role or above.", responses((status = 200, description = "OK", body = Vec<ApiToken>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_tokens() {}

#[utoipa::path(post, path = "/tokens", operation_id = "create_token", tag = "accounts", description = "Create an API token; the secret is shown once. Needs the viewer role or above.", request_body = NewToken, responses((status = 201, description = "OK", body = NewTokenReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn create_token() {}

#[utoipa::path(delete, path = "/tokens/{id}", operation_id = "delete_token", tag = "accounts", description = "Revoke one of your tokens. Needs the viewer role or above.", params(("id" = i64, Path)), responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn delete_token() {}

#[utoipa::path(get, path = "/users", operation_id = "list_users", tag = "accounts", description = "All users. Needs the admin role or above.", responses((status = 200, description = "OK", body = Vec<User>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_users() {}

#[utoipa::path(post, path = "/users", operation_id = "create_user", tag = "accounts", description = "Create a user. Needs the admin role or above.", request_body = NewUser, responses((status = 201, description = "OK", body = User), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn create_user() {}

#[utoipa::path(delete, path = "/users/{id}", operation_id = "delete_user", tag = "accounts", description = "Delete a user. Needs the admin role or above.", params(("id" = i64, Path)), responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn delete_user() {}

#[utoipa::path(put, path = "/users/{id}/role", operation_id = "set_user_role", tag = "accounts", description = "Change a user's role. Needs the admin role or above.", params(("id" = i64, Path)), request_body = RoleBody, responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn set_user_role() {}

#[utoipa::path(get, path = "/users/{id}/sessions", operation_id = "list_user_sessions", tag = "accounts", description = "A user's sessions. Needs the admin role or above.", params(("id" = i64, Path)), responses((status = 200, description = "OK", body = Vec<SessionInfo>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_user_sessions() {}

#[utoipa::path(delete, path = "/users/{id}/sessions", operation_id = "revoke_user_sessions", tag = "accounts", description = "End all of a user's sessions. Needs the admin role or above.", params(("id" = i64, Path)), responses((status = 200, description = "OK", body = Revoked), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn revoke_user_sessions() {}

#[utoipa::path(delete, path = "/users/{id}/sessions/{sid}", operation_id = "revoke_user_session", tag = "accounts", description = "End one session. Needs the admin role or above.", params(("id" = i64, Path), ("sid" = String, Path)), responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn revoke_user_session() {}

#[utoipa::path(get, path = "/users/{id}/tokens", operation_id = "list_user_tokens", tag = "accounts", description = "A user's API tokens. Needs the admin role or above.", params(("id" = i64, Path)), responses((status = 200, description = "OK", body = Vec<ApiToken>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn list_user_tokens() {}

#[utoipa::path(delete, path = "/users/{id}/tokens/{tid}", operation_id = "revoke_user_token", tag = "accounts", description = "Revoke a user's token. Needs the admin role or above.", params(("id" = i64, Path), ("tid" = i64, Path)), responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn revoke_user_token() {}

#[utoipa::path(get, path = "/projects", operation_id = "list_projects", tag = "projects", description = "The projects in the projects folder, the one that is open, and recently opened names. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ProjectList), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn list_projects() {}

#[utoipa::path(post, path = "/projects", operation_id = "create_project", tag = "projects", description = "Create a project, and open it if asked. Needs the admin role or above; audited.", request_body = NewProject, responses((status = 201, description = "Created", body = ProjectInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn create_project() {}

#[utoipa::path(post, path = "/projects/close", operation_id = "close_project", tag = "projects", description = "Close the project: a temporary in-memory one opens in its place. Connected clients are told to reload. Needs the admin role or above; audited.", responses((status = 200, description = "OK", body = CurrentProject), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn close_project() {}

#[utoipa::path(post, path = "/projects/import", operation_id = "import_project", tag = "projects", description = "Import a project file sent as the request body (application/octet-stream). The file is never opened as it is: it is checked, then its content is copied into a new project. Needs the admin role or above; audited.", params(("name" = String, Query), ("open" = Option<bool>, Query)), responses((status = 201, description = "Created", body = ProjectInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn import_project() {}

#[utoipa::path(delete, path = "/projects/{name}", operation_id = "delete_project", tag = "projects", description = "Delete a project that is not open. Needs the admin role or above; audited.", params(("name" = String, Path)), responses((status = 204, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn delete_project() {}

#[utoipa::path(post, path = "/projects/{name}/open", operation_id = "open_project", tag = "projects", description = "Switch to a project. Held intercept messages are dropped, interception starts off, and connected clients are told to reload. Needs the admin role or above; audited.", params(("name" = String, Path)), responses((status = 200, description = "OK", body = CurrentProject), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn open_project() {}

#[utoipa::path(post, path = "/projects/{name}/rename", operation_id = "rename_project", tag = "projects", description = "Rename a project that is not open. Needs the admin role or above; audited.", params(("name" = String, Path)), request_body = RenameProject, responses((status = 200, description = "OK", body = ProjectInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn rename_project() {}

#[utoipa::path(get, path = "/projects/{name}/export", operation_id = "export_project", tag = "projects", description = "Download a consistent copy of a project (including the open one) as a file. Needs the admin role or above; audited.", params(("name" = String, Path)), responses((status = 200, description = "The project file", content_type = "application/octet-stream"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn export_project() {}

#[utoipa::path(post, path = "/projects/{name}/backup", operation_id = "backup_project", tag = "projects", description = "Save a copy of a project in the backups folder. Needs the admin role or above; audited.", params(("name" = String, Path)), responses((status = 200, description = "OK", body = BackupInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Conflict (name taken, project locked or open)", body = Error)))]
fn backup_project() {}

#[utoipa::path(get, path = "/client-certs", operation_id = "list_client_certs", tag = "clientcerts", description = "The project's client certificates for mutual-TLS targets: host pattern, subject and expiry. Private keys are never returned. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ClientCertList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn list_client_certs() {}
#[utoipa::path(post, path = "/client-certs", operation_id = "add_client_cert", tag = "clientcerts", description = "Add a client certificate (PEM with certificate and key, or PKCS#12 in base64 with its password) for a host pattern; the proxy and every tool present it to that host. The key is sealed with the data key. Needs the admin role; audited as `clientcert.add`.", request_body = ClientCertBody, responses((status = 201, description = "Added", body = bosun_store::ClientCertMeta), (status = 400, description = "Not a usable certificate or host; the message says what is wrong", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "The host already has a certificate, or the project holds the most", body = Error)))]
fn add_client_cert() {}
#[utoipa::path(delete, path = "/client-certs/{id}", operation_id = "delete_client_cert", tag = "clientcerts", description = "Remove a client certificate. Needs the admin role; audited as `clientcert.remove`.", params(("id" = i64, Path, description = "Row id")), responses((status = 204, description = "Removed"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such certificate", body = Error)))]
fn delete_client_cert() {}
#[utoipa::path(get, path = "/vault", operation_id = "list_vault", tag = "vault", description = "The vault's named secrets: id, name, kind, timestamps and a masked hint. The secret itself is never returned. Needs the viewer role or above.", responses((status = 200, description = "OK", body = VaultList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn list_vault() {}
#[utoipa::path(post, path = "/vault", operation_id = "create_vault_entry", tag = "vault", description = "Store a named secret, sealed with the data key. Needs the admin role; audited as `vault.create` (by name, never by value).", request_body = VaultCreate, responses((status = 201, description = "Created", body = bosun_store::VaultEntry), (status = 400, description = "Bad name, kind or secret", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "The name is taken, or the vault is full", body = Error)))]
fn create_vault_entry() {}
#[utoipa::path(patch, path = "/vault/{id}", operation_id = "update_vault_entry", tag = "vault", description = "Rename an entry, change its kind or replace its secret (left out keeps it). Needs the admin role; audited as `vault.update`.", params(("id" = i64, Path, description = "Entry id")), request_body = VaultUpdate, responses((status = 200, description = "Updated", body = bosun_store::VaultEntry), (status = 400, description = "Bad name, kind or secret", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such entry", body = Error), (status = 409, description = "The name is taken", body = Error)))]
fn update_vault_entry() {}
#[utoipa::path(delete, path = "/vault/{id}", operation_id = "delete_vault_entry", tag = "vault", description = "Delete an entry. Needs the admin role; audited as `vault.delete`.", params(("id" = i64, Path, description = "Entry id")), responses((status = 204, description = "Deleted"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such entry", body = Error)))]
fn delete_vault_entry() {}
#[utoipa::path(get, path = "/encryption", operation_id = "get_encryption", tag = "encryption", description = "Whether the open project is encrypted, whether it is locked (its key is not in memory), and the cost of its key derivation. Never a key. Needs the viewer role or above.", responses((status = 200, description = "OK", body = bosun_store::EncryptionInfo), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_encryption() {}
#[utoipa::path(post, path = "/encryption/enable", operation_id = "enable_encryption", tag = "encryption", description = "Encrypt the open project with a passphrase of at least 8 characters: every stored body, header block and WebSocket payload is sealed with a new project key (wrapped by an Argon2id key made from the passphrase), and so are the query strings, notes and errors of flows, the issues' paths, details and evidence, Intruder requests, configurations and results, Organizer notes, scheduled-scan findings, OAST callback details, map rules and the Repeater tabs, saved filters and protobuf schema. The search text is dropped (there is no body search in an encrypted project) and the file is compacted. Host, port, scheme, method, path without its query string, status, sizes, times, mime, tags and scope stay in the clear (see docs/threat-model.md). The project is unlocked afterwards. Needs the admin role; audited as `project.encrypt`.", request_body = crate::encryption::Passphrase, responses((status = 200, description = "Encrypted", body = bosun_store::EncryptionInfo), (status = 400, description = "The passphrase is too short or too long", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "Already encrypted", body = Error), (status = 423, description = "Locked", body = Error)))]
fn enable_encryption() {}
#[utoipa::path(post, path = "/encryption/unlock", operation_id = "unlock_project", tag = "encryption", description = "Unlock the open, encrypted project. A wrong passphrase answers 403 after a delay and leaves it locked. While a project is locked every route that reads or writes its content answers 423; sign-in, project management and the encryption routes stay open, and the proxy cannot record into it. Needs the admin role; audited as `project.unlock` and `project.unlock_failed` (never with the passphrase).", request_body = crate::encryption::Passphrase, responses((status = 200, description = "Unlocked", body = bosun_store::EncryptionInfo), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Wrong passphrase, or not allowed", body = Error), (status = 409, description = "The project is not encrypted", body = Error), (status = 422, description = "The file's key settings are out of range", body = Error)))]
fn unlock_project() {}
#[utoipa::path(post, path = "/encryption/lock", operation_id = "lock_project", tag = "encryption", description = "Lock the open, encrypted project: the key leaves memory and its content is not served until the next unlock. Needs the admin role; audited as `project.lock`.", responses((status = 200, description = "Locked", body = bosun_store::EncryptionInfo), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "The project is not encrypted", body = Error)))]
fn lock_project() {}
#[utoipa::path(post, path = "/encryption/passphrase", operation_id = "change_project_passphrase", tag = "encryption", description = "Change the passphrase: the same project key wrapped again under a new salt, so no stored body is touched. Needs the old passphrase; works on a locked project without unlocking it. Needs the admin role; audited as `project.passphrase`.", request_body = crate::encryption::ChangePassphrase, responses((status = 200, description = "Changed", body = bosun_store::EncryptionInfo), (status = 400, description = "The new passphrase is too short or too long", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Wrong passphrase, or not allowed", body = Error), (status = 409, description = "The project is not encrypted", body = Error)))]
fn change_project_passphrase() {}
#[utoipa::path(post, path = "/encryption/rotate", operation_id = "rotate_project_key", tag = "encryption", description = "Replace the project key and re-seal every body, header block, WebSocket payload and sealed field under it (for a key that may have leaked). The passphrase is checked first and stays the same; the project is unlocked afterwards. A copy of the file made before still opens with the old key. Needs the admin role; audited as `project.rotate_key`.", request_body = crate::encryption::Passphrase, responses((status = 200, description = "Re-keyed", body = bosun_store::EncryptionInfo), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Wrong passphrase, or not allowed", body = Error), (status = 409, description = "The project is not encrypted", body = Error)))]
fn rotate_project_key() {}
#[utoipa::path(post, path = "/encryption/decrypt", operation_id = "decrypt_project", tag = "encryption", description = "Turn encryption off for the open project: every sealed body, header block, payload and field is stored as plain text again, the search text is rebuilt, the wrapped key is deleted and the file is compacted. Needs the passphrase (it works on a locked project too, and a wrong one answers 403 after a delay). Can take a while on a large project. Needs the admin role; audited as `project.decrypt` and `project.decrypt_failed`.", request_body = crate::encryption::Passphrase, responses((status = 200, description = "Decrypted", body = bosun_store::EncryptionInfo), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Wrong passphrase, or not allowed", body = Error), (status = 409, description = "The project is not encrypted", body = Error), (status = 422, description = "The file's key settings or a sealed record are damaged", body = Error)))]
fn decrypt_project() {}
#[utoipa::path(get, path = "/checks", operation_id = "list_checks", tag = "checks", description = "The project's custom passive checks. Needs the viewer role or above.", responses((status = 200, description = "OK", body = CheckList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn list_checks() {}
#[utoipa::path(post, path = "/checks", operation_id = "add_check", tag = "checks", description = "Add a custom passive check written in the YAML check language. The text is validated with the check loader (size and pattern limits, a `passive` section, an id that is not a built-in's); a new check applies to new traffic at once and to recorded traffic after a rescan. Needs the tester role or above; audited.", request_body = CheckBody, responses((status = 201, description = "Added", body = CheckView), (status = 400, description = "Not a valid check; the message says what is wrong", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "The id is taken, or the project holds the most checks", body = Error)))]
fn add_check() {}
#[utoipa::path(post, path = "/checks/validate", operation_id = "validate_check", tag = "checks", description = "Check a custom check's YAML without storing it. Always 200: `valid` and, when false, `error`. Needs the tester role or above.", request_body = CheckBody, responses((status = 200, description = "OK", body = CheckValidation), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn validate_check() {}
#[utoipa::path(post, path = "/checks/import", operation_id = "import_check", tag = "checks", description = "Convert a Nuclei template (a compatible subset: http requests with word, regex and status matchers; anything else is refused by name) into a check in the YAML check language, validate it like any stored check and, unless `save` is false, store it. The stored check is an active check: it runs only in active scans that name `active-custom-yaml` or its own id. Needs the tester role or above; audited when saved.", request_body = CheckImportBody, responses((status = 200, description = "Converted, not stored (`save` was false)", body = CheckImported), (status = 201, description = "Converted and stored", body = CheckImported), (status = 400, description = "Not a template this build can convert; the message says why", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "The id is taken, or the project holds the most checks", body = Error)))]
fn import_check() {}
#[utoipa::path(put, path = "/checks/{id}", operation_id = "replace_check", tag = "checks", description = "Replace a custom check's YAML (validated like a new one). Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Check row id")), request_body = CheckBody, responses((status = 200, description = "Replaced", body = CheckView), (status = 400, description = "Not a valid check", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such check", body = Error), (status = 409, description = "The id is taken", body = Error)))]
fn replace_check() {}
#[utoipa::path(patch, path = "/checks/{id}", operation_id = "set_check_enabled", tag = "checks", description = "Switch a custom check on or off. Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Check row id")), request_body = CheckEnabled, responses((status = 204, description = "Changed"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such check", body = Error)))]
fn set_check_enabled() {}
#[utoipa::path(delete, path = "/checks/{id}", operation_id = "delete_check", tag = "checks", description = "Delete a custom check. Issues it already found stay. Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Check row id")), responses((status = 204, description = "Deleted"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such check", body = Error)))]
fn delete_check() {}
#[utoipa::path(get, path = "/issues", operation_id = "list_issues", tag = "issues", description = "Issues the passive scanner found in recorded traffic, newest sighting first, with the number of flows it has not read yet. Filter by status, severity, confidence, rule, host, evidence flow or text. Needs the viewer role or above.", params(("status" = Option<String>, Query, description = "new, confirmed or false_positive"), ("severity" = Option<String>, Query, description = "info, low, medium or high"), ("confidence" = Option<String>, Query, description = "tentative, firm or certain"), ("rule" = Option<String>, Query), ("host" = Option<String>, Query), ("flow_id" = Option<i64>, Query), ("q" = Option<String>, Query, description = "Text in the title, detail or path"), ("limit" = Option<u32>, Query, description = "Up to 5000; default 1000")), responses((status = 200, description = "OK", body = IssueList), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn list_issues() {}
#[utoipa::path(get, path = "/issues/report", operation_id = "issues_report", tag = "issues", description = "The issues (same filters as the list) as a report file: format html (default), json, sarif, junit or markdown. Always an attachment with a CSP that lets nothing run. Secrets (cookies, tokens, passwords) are redacted unless redact=0, which needs the tester role and is audited. Needs the viewer role or above.", params(("format" = Option<String>, Query, description = "html, json, sarif, junit or markdown"), ("redact" = Option<String>, Query, description = "0 keeps secrets"), ("status" = Option<String>, Query), ("severity" = Option<String>, Query), ("confidence" = Option<String>, Query), ("rule" = Option<String>, Query), ("host" = Option<String>, Query), ("q" = Option<String>, Query), ("scan" = Option<u64>, Query, description = "Only the issues this active scan found")), responses((status = 200, description = "A report file", content_type = "text/html", body = String), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn issues_report() {}
#[utoipa::path(get, path = "/issues/{id}/tracker", operation_id = "issue_tracker", tag = "issues", description = "One issue prepared for GitHub, Jira or Linear: title, Markdown body, labels and the JSON body of the tracker's create-issue call, to copy or post by hand. Bosun makes no request to the tracker. Secrets are redacted unless redact=0. Needs the tester role; every export is audited.", params(("id" = i64, Path), ("tracker" = Option<String>, Query, description = "github (default), jira or linear"), ("redact" = Option<String>, Query, description = "0 keeps secrets")), responses((status = 200, description = "OK", body = crate::issues::TrackerReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such issue", body = Error)))]
fn issue_tracker() {}
#[utoipa::path(get, path = "/trackers", operation_id = "get_trackers", tag = "issues", description = "The issue tracker settings: the hosts Bosun may send an issue to, and for each of GitHub, Jira and Linear where issues go and which vault entry holds the credential. Never a secret. Needs the viewer role or above.", responses((status = 200, description = "OK", body = crate::trackers::Config), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_trackers() {}
#[utoipa::path(put, path = "/trackers", operation_id = "put_trackers", tag = "issues", description = "Replace the issue tracker settings. Every destination's host must be on the allowed hosts list (a rule without a scheme means https) and every vault_id must exist. A tracker's `auth` is `token` (its own scheme) or `bearer` (a Jira Server/Data Center personal access token or an OAuth access token); `oauth` adds a token endpoint (also on the allowed list) used to refresh the access token on a 401. Needs the admin role; audited.", request_body = crate::trackers::Config, responses((status = 200, description = "Saved", body = crate::trackers::Config), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn put_trackers() {}
#[utoipa::path(get, path = "/ai", operation_id = "get_ai", tag = "ai", description = "The optional AI assistance settings and this month's calls. Off until an admin saves an endpoint (`configured` is false); no connection is made before that. The API key is a vault entry and is never returned. Needs the viewer role or above.", responses((status = 200, description = "OK", body = crate::ai::AiState), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_ai() {}
#[utoipa::path(put, path = "/ai", operation_id = "put_ai", tag = "ai", description = "Replace the AI assistance settings: a local or remote OpenAI-compatible or Anthropic endpoint, the model, the vault entry holding its key, a monthly call cap, a cap on the bytes of target data per call, the call timeout and the hosts whose content is never sent to a model. An empty url turns the feature off. Plain http needs `allow_private` (a local endpoint). Needs the admin role; audited.", request_body = crate::ai::Config, responses((status = 200, description = "Saved", body = crate::ai::AiState), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn put_ai() {}
#[utoipa::path(post, path = "/ai/preview", operation_id = "ai_preview", tag = "ai", description = "Exactly what an explain call about one flow would send: the fixed instruction and the response (request line, headers, start of the body) with secrets redacted and cut to the byte cap. Makes no connection and uses no call. 409 when AI assistance is not set up. Needs the tester role.", request_body = crate::ai::PreviewBody, responses((status = 200, description = "OK", body = crate::ai::PreviewReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error), (status = 409, description = "AI assistance is not set up", body = Error)))]
fn ai_preview() {}
#[utoipa::path(post, path = "/ai/explain", operation_id = "ai_explain", tag = "ai", description = "Send the approved text (the preview, possibly shortened) to the configured model and return its answer as untrusted plain text. The text is redacted again and refused over the byte cap (413). The call is counted before it is sent and refused (429) once the project's monthly cap is reached. The request goes through the scope gate restricted to the endpoint's own host. Every attempt is audited with the byte count and a hash, never the text or the key. 409 when AI assistance is not set up: nothing is sent. Needs the tester role.", request_body = crate::ai::ExplainBody, responses((status = 200, description = "OK", body = crate::ai::ExplainReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed, or the host is refused by the gate", body = Error), (status = 404, description = "No such flow", body = Error), (status = 409, description = "AI assistance is not set up", body = Error), (status = 413, description = "Over the byte cap", body = Error), (status = 429, description = "The monthly call cap is reached", body = Error), (status = 502, description = "The endpoint did not answer usably", body = Error)))]
fn ai_explain() {}
#[utoipa::path(post, path = "/ai/ideas/preview", operation_id = "ai_ideas_preview", tag = "ai", description = "Show exactly what a test-ideas call about a flow would send: the instruction, and the request and response redacted and cut to the byte cap. Makes no connection and uses no call. Same refusals as explain preview. Needs the tester role.", request_body = crate::ai::PreviewBody, responses((status = 200, description = "OK", body = crate::ai::PreviewReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed, or the host is marked never send to a model", body = Error), (status = 404, description = "No such flow", body = Error), (status = 409, description = "AI assistance is not set up", body = Error)))]
fn ai_ideas_preview() {}
#[utoipa::path(post, path = "/ai/ideas", operation_id = "ai_ideas", tag = "ai", description = "Send the approved text to the configured model and return its test ideas as plain text. The answer is untrusted: it is cut to a fixed size, stripped of control characters, never run, never rendered as HTML, and no request it describes is made; the tester sends one themselves through the Repeater, which goes through the scope gate. Same refusals and caps as explain: 403 for a flow on, or text naming, a host marked never send to a model; 413 over the byte cap; 429 at the monthly call or token cap; 409 when not set up. Audited with a byte count and a hash. Needs the tester role.", request_body = crate::ai::ExplainBody, responses((status = 200, description = "OK", body = crate::ai::ExplainReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed, or the host is marked never send to a model", body = Error), (status = 404, description = "No such flow", body = Error), (status = 409, description = "AI assistance is not set up", body = Error), (status = 413, description = "Over the byte cap", body = Error), (status = 429, description = "The monthly call or token cap is reached", body = Error), (status = 502, description = "The endpoint did not answer usably", body = Error)))]
fn ai_ideas() {}
#[utoipa::path(post, path = "/ai/draft/preview", operation_id = "ai_draft_preview", tag = "ai", description = "Exactly what a check-drafting call would send: the fixed instruction and the text built from a finding (its text and the response of its flow) and/or the user's own description, with secrets redacted and cut to the byte cap. Makes no connection and uses no call. 403 when the finding is on a host marked never send to a model; 409 when AI assistance is not set up. Needs the tester role.", request_body = crate::ai::DraftPreviewBody, responses((status = 200, description = "OK", body = crate::ai::PreviewReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed, or the host is marked never send to a model", body = Error), (status = 404, description = "No such finding", body = Error), (status = 409, description = "AI assistance is not set up", body = Error)))]
fn ai_draft_preview() {}
#[utoipa::path(post, path = "/ai/draft", operation_id = "ai_draft", tag = "ai", description = "Send the approved text to the configured model and return the YAML check it drafts, validated with the same loader as a hand-written check. The draft is never stored and never run: the user reads it and saves it with `POST /checks`. Same refusals as explain: 403 for a finding on, or text naming, a host marked never send to a model; 413 over the byte cap; 429 at the monthly cap; 409 when not set up. Audited with a byte count and a hash. Needs the tester role.", request_body = crate::ai::DraftBody, responses((status = 200, description = "OK", body = crate::ai::DraftReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed, or the host is marked never send to a model", body = Error), (status = 404, description = "No such finding", body = Error), (status = 409, description = "AI assistance is not set up", body = Error), (status = 413, description = "Over the byte cap", body = Error), (status = 429, description = "The monthly call cap is reached", body = Error), (status = 502, description = "The endpoint did not answer usably", body = Error)))]
fn ai_draft() {}
#[utoipa::path(get, path = "/notifications", operation_id = "get_notifications", tag = "scan", description = "The notification destinations: webhook URLs that are told when a scheduled scan ends. Admin only, because a webhook URL can carry a secret in its path.", responses((status = 200, description = "OK", body = crate::notify::Config), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_notifications() {}
#[utoipa::path(put, path = "/notifications", operation_id = "put_notifications", tag = "scan", description = "Replace the notification destinations (at most 10). Each is a webhook URL (http or https, no credentials, query or fragment) whose host becomes the whole allow list for notifications; `when` is `new_findings` (a run that ended normally with findings the previous finished run lacked; the first run counts all as new) or `every_run`; `format` is `json` or `slack`; `vault_id` names a secret sent as a bearer token; `allow_private` lets it be on loopback or a private network. Needs the admin role; audited.", request_body = crate::notify::Config, responses((status = 200, description = "Saved", body = crate::notify::Config), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn put_notifications() {}
#[utoipa::path(post, path = "/notifications/test", operation_id = "notifications_test", tag = "scan", description = "Send a test message to one destination through the same gated path as a real notification. Needs the admin role; audited.", request_body = crate::notify::TestBody, responses((status = 200, description = "Delivered", body = crate::notify::Sent), (status = 404, description = "No such destination", body = Error), (status = 502, description = "Not delivered", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn notifications_test() {}
#[utoipa::path(post, path = "/issues/{id}/push", operation_id = "push_issue", tag = "issues", description = "Create the issue in GitHub, Jira or Linear (once: a second push of the same issue to the same tracker sends nothing and returns the kept link with already=true), using the settings and the vault credential of PUT /trackers (a 401 with an `oauth` refresh configured refreshes the token once and retries). Two pushes of one issue at once cannot both reach the tracker. The request goes through the scope gate restricted to the allowed hosts list: a host that is not on it, or that resolves to a private address its rule does not allow, is refused (403). Secrets in the text are redacted unless redact is false. Needs the tester role; every push is audited, failures too.", params(("id" = i64, Path)), request_body = crate::trackers::PushBody, responses((status = 200, description = "Created", body = crate::trackers::PushReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed, or the host is refused by the gate", body = Error), (status = 404, description = "No such issue", body = Error), (status = 409, description = "That tracker is not set up", body = Error), (status = 502, description = "The tracker did not create the issue", body = Error)))]
fn push_issue() {}
#[utoipa::path(get, path = "/issues/{id}/links", operation_id = "issue_links", tag = "issues", description = "The tracker issues already created for this issue by a push (tracker, key, link). Needs the viewer role or above.", params(("id" = i64, Path)), responses((status = 200, description = "OK", body = Vec<bosun_store::IssueLink>), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn issue_links() {}
#[utoipa::path(post, path = "/issues/rescan", operation_id = "rescan_issues", tag = "issues", description = "Queue every recorded flow for the scanner again (after a rule changed). Counts start over; statuses are kept. Needs the tester role or above; audited.", responses((status = 204, description = "Queued"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn rescan_issues() {}
#[utoipa::path(get, path = "/issues/{id}", operation_id = "get_issue", tag = "issues", description = "One issue with its evidence ranges and remediation. Needs the viewer role or above.", params(("id" = i64, Path, description = "Issue id")), responses((status = 200, description = "OK", body = bosun_store::Issue), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such issue", body = Error)))]
fn get_issue() {}
#[utoipa::path(patch, path = "/issues/{id}", operation_id = "change_issue", tag = "issues", description = "Set an issue's status (new, confirmed or false_positive). Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Issue id")), request_body = IssueChange, responses((status = 204, description = "Changed"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such issue", body = Error)))]
fn change_issue() {}

#[utoipa::path(get, path = "/desktop/update", operation_id = "desktop_update", tag = "desktop", description = "Whether the desktop app checks for updates and what its last check found. `desktop` is false when no desktop app runs this engine. Read-only; the app checks and downloads in its own process. Needs the viewer role.", responses((status = 200, description = "OK", body = DesktopUpdate), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn desktop_update() {}

#[utoipa::path(put, path = "/desktop/update/settings", operation_id = "desktop_update_setting", tag = "desktop", description = "Turn the desktop app's update checks on or off. Refused (409) when machine policy or the install type decides it. Needs the admin role; audited.", request_body = UpdateSetting, responses((status = 204, description = "Saved"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No desktop app here", body = Error), (status = 409, description = "Set by policy", body = Error)))]
fn desktop_update_setting() {}

#[utoipa::path(post, path = "/desktop/update/install", operation_id = "desktop_update_install", tag = "desktop", description = "Ask the desktop app to download, verify and install the update it found, then restart. The app checks the signature itself and refuses a file that does not match; the engine only passes the request on. Refused (409) when no update is waiting or updates are off. Needs the admin role; audited.", responses((status = 202, description = "The app was asked"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No desktop app here", body = Error), (status = 409, description = "No update waiting, or updates are off", body = Error), (status = 502, description = "The app did not answer", body = Error)))]
fn desktop_update_install() {}

#[utoipa::path(get, path = "/audit", operation_id = "audit_log", tag = "accounts", description = "The audit log, newest first. Needs the admin role or above.", params(("before" = Option<i64>, Query), ("limit" = Option<i64>, Query)), responses((status = 200, description = "OK", body = Vec<AuditEntry>), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn audit_log() {}

#[utoipa::path(get, path = "/flows/{id}/engage", operation_id = "flow_engage", tag = "history", description = "Comments, scripts, references and URLs in the response, and the parameters of the request, for finding what to test next. Scans up to 2 MiB of each body. Needs the viewer role.", params(("id" = i64, Path, description = "Flow id")), responses((status = 200, description = "OK", body = crate::engage::EngageReport), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error)))]
fn flow_engage() {}

#[utoipa::path(get, path = "/analysis", operation_id = "host_analysis", tag = "history", description = "The distinct endpoints (ids in paths replaced by {n}, {uuid} and {hex}) and parameters of one host across the history, with counts, status codes and example values. Reads the newest 5,000 requests of the host (?limit up to 20,000); `capped` says there were more. Needs the viewer role.", params(("host" = String, Query, description = "Exact host name"), ("port" = Option<u16>, Query, description = "Only this port"), ("limit" = Option<u32>, Query, description = "How many of the newest requests to read")), responses((status = 200, description = "OK", body = crate::engage::HostAnalysis), (status = 400, description = "No host given", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn host_analysis() {}

#[utoipa::path(get, path = "/flows/{id}/csrf-poc", operation_id = "flow_csrf_poc", tag = "history", description = "A cross-site request forgery proof of concept for the recorded request, as an HTML attachment to open in a test browser that is signed in to the target. Only a GET or POST with a form, JSON-object or multipart body can be reproduced; anything else is a 422 that says why. ?auto=1 submits on load. Needs the viewer role.", params(("id" = i64, Path, description = "Flow id"), ("auto" = Option<String>, Query, description = "1 to submit on load")), responses((status = 200, description = "An HTML file", content_type = "text/html", body = String), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error), (status = 422, description = "The request cannot be reproduced by a form", body = Error)))]
fn flow_csrf_poc() {}

#[utoipa::path(get, path = "/events", operation_id = "events", tag = "events", description = "WebSocket event stream. ?since=N&epoch=E resumes after event N of that engine run (see ProxyEvent). Needs the viewer role or above.", params(("since" = Option<i64>, Query), ("epoch" = Option<String>, Query)), responses((status = 101, description = "Done"), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn events() {}

#[utoipa::path(get, path = "/proto/schema", operation_id = "get_proto_schema", tag = "decoder", description = "The project's .proto schema, with the messages and gRPC calls it defines. Needs the viewer role or above.", responses((status = 200, description = "OK", body = ProtoSchema), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_proto_schema() {}

#[utoipa::path(put, path = "/proto/schema", operation_id = "put_proto_schema", tag = "decoder", description = "Replace the project's .proto schema (up to 256 KiB; empty clears it). It must parse. Audited. Needs the tester role or above.", request_body = ProtoSchemaBody, responses((status = 200, description = "OK", body = ProtoSchema), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn put_proto_schema() {}

#[utoipa::path(post, path = "/decoder/apply", operation_id = "decoder_apply", tag = "decoder", description = "Run a chain of up to 16 decoders or encoders (URL, HTML, Base64, hex, gzip, deflate, brotli, zstd, JWT, Unicode escapes, hashes, protobuf, gRPC, GraphQL) on base64 input. The protobuf and gRPC steps take an optional .proto schema (and a message or a gRPC call path) to show field names and types. Returns each step's output (the last in full); a failing step is reported and the steps before it are still returned. Input and each output are limited to 4 MiB. Needs the viewer role.", request_body = DecodeBody, responses((status = 200, description = "OK", body = DecodeReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "Input too large", body = Error)))]
fn decoder_apply() {}
#[utoipa::path(post, path = "/decoder/smart", operation_id = "decoder_smart", tag = "decoder", description = "Guess and apply a chain of decoders (up to 16 layers). Plain text is returned with no steps. Needs the viewer role.", request_body = SmartBody, responses((status = 200, description = "OK", body = DecodeReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "Input too large", body = Error)))]
fn decoder_smart() {}
#[utoipa::path(post, path = "/comparer/diff", operation_id = "comparer_diff", tag = "decoder", description = "Compare two inputs (up to 1 MiB each, base64) by word or by byte. Returns runs of equal, deleted and inserted bytes with their offsets. Very different large inputs are reported coarsely. Needs the viewer role.", request_body = DiffBody, responses((status = 200, description = "OK", body = bosun_codec::DiffResult), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "Input too large", body = Error)))]
fn comparer_diff() {}
#[utoipa::path(post, path = "/import", operation_id = "import_requests", tag = "repeater", description = "Import request definitions from an OpenAPI or Swagger file, a GraphQL introspection result, a Postman collection, a HAR file, a list of URLs or a Burp XML export, and save them as Repeater tabs. The file is only parsed: nothing is sent, and a tab is sent later through the Repeater, which passes the scope gate. The one exception is a GraphQL import with introspection_url, which POSTs the introspection query to that endpoint through the same gate (an out-of-scope endpoint is refused with 403) and records the fetch as a Repeater flow. HAR and Burp responses are stored as flows (source import, nothing sent) only when store_responses is set. Files over 32 MiB, YAML aliases, XML entities and deeply nested input are refused. The reply lists the hosts the requests go to. The import is audited. Needs the tester role or above.", request_body = crate::imports::ImportBody, responses((status = 200, description = "OK", body = crate::imports::ImportReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "Too large", body = Error), (status = 422, description = "The file could not be imported", body = Error)))]
fn import_requests() {}
#[utoipa::path(post, path = "/tools/curl/parse", operation_id = "curl_parse", tag = "repeater", description = "Turn pasted curl commands into request drafts. Parse only: nothing is sent, no file is read and no proxy or TLS option from the text is honoured. The text may hold several commands (separated by newlines, `;`, `&&` or `|`; other commands such as echo are skipped). Honoured: -X, --url, -H, -d and the other data options (joined with `&`), --json, -F as a multipart body, -G, -I, -u (Authorization Basic, unless an explicit Authorization header is given), -b with a cookie string, -A, -e, --url-query, --compressed, --next. Ignored and listed: proxies, TLS options, --resolve, --connect-to, redirects, output files and unknown options. Hop-by-hop headers and the ones the sender sets itself (Host, Content-Length, Connection, Transfer-Encoding, Keep-Alive, TE, Upgrade, Proxy-*) are dropped with a reason. A command that would read a file or stdin (-d @file, -F name=@file, -T, -K, --netrc, -b file, < file) or use another protocol (file://, ftp://) is refused and listed under `rejected`. The command is at most 256 KiB. A draft is sent later through the Repeater, which passes the scope gate. Needs the viewer role or above.", request_body = crate::curlparse::CurlParseBody, responses((status = 200, description = "OK", body = crate::curlparse::CurlParseReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "Too large", body = Error), (status = 422, description = "Malformed quotes, or no curl command in the text", body = Error)))]
fn curl_parse() {}
#[utoipa::path(post, path = "/repeater/send", operation_id = "repeater_send", tag = "repeater", description = "Send a raw request once or many times (sequentially, in parallel, or as an HTTP/2 single-packet batch). Every send passes the scope gate and is recorded as a flow with source repeater. A send that is refused or fails comes back as a result with an error, not as an HTTP error. Needs the tester role or above.", request_body = SendBody, responses((status = 200, description = "OK", body = SendReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn repeater_send() {}
#[utoipa::path(get, path = "/repeater/settings", operation_id = "get_repeater_settings", tag = "repeater", description = "Whether the Repeater may send out of scope.", responses((status = 200, description = "OK", body = RepeaterSettings), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn get_repeater_settings() {}
#[utoipa::path(put, path = "/repeater/settings", operation_id = "put_repeater_settings", tag = "repeater", description = "Allow or refuse out-of-scope sends from the Repeater (audited; goes back to refuse when a project is opened). Needs the tester role or above.", request_body = RepeaterSettings, responses((status = 200, description = "OK", body = RepeaterSettings), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn put_repeater_settings() {}
#[utoipa::path(get, path = "/repeater/tabs", operation_id = "get_repeater_tabs", tag = "repeater", description = "The Repeater's tabs as saved in the open project (requests and options; responses are not stored).", responses((status = 200, description = "OK", body = TabsDoc), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn get_repeater_tabs() {}
#[utoipa::path(post, path = "/repeater/ws", operation_id = "repeater_ws", tag = "repeater", description = "Open a WebSocket with a raw handshake, send frames exactly as described (any opcode, reserved bits, FIN and mask), listen for a while, then close. The handshake is recorded as a flow with source repeater and the frames as its messages. Passes the scope gate. A refused or failed connection comes back as a reply with an error. Needs the tester role or above.", request_body = WsBody, responses((status = 200, description = "OK", body = WsReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn repeater_ws() {}
#[utoipa::path(put, path = "/repeater/tabs", operation_id = "put_repeater_tabs", tag = "repeater", description = "Replace the Repeater's saved tabs (at most 500). Needs the tester role or above.", request_body = TabsDoc, responses((status = 200, description = "OK", body = TabsDoc), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "Too large", body = Error)))]
fn put_repeater_tabs() {}
#[utoipa::path(post, path = "/sequencer/analyze", operation_id = "sequencer_analyze", tag = "sequencer", description = "Analyse how random a set of tokens is (20 to 10000, each up to 1024 characters): per-position character statistics, bit-level bias, FIPS 140-2 (monobit, poker, runs, long run) on blocks of 20000 bits, an entropy estimate, checks for repeats and counters, and a verdict (excellent, good, poor, not_random). The result is the export. Needs the viewer role.", request_body = AnalyzeBody, responses((status = 200, description = "OK", body = bosun_sequencer::Analysis), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn sequencer_analyze() {}
#[utoipa::path(post, path = "/sequencer/capture", operation_id = "sequencer_capture", tag = "sequencer", description = "Start collecting tokens: send a request up to 5000 times (one after another, with an optional pause) and take the token from a response header, a Set-Cookie cookie or a regular expression over the body. Every request passes the scope gate (scope, kill switch, per-host rate limit; a rate-limit refusal is waited out) through the Repeater's engine and is recorded as a flow with source repeater. At most two captures run at once. Poll /sequencer/capture/{id}. Needs the tester role or above.", request_body = CaptureBody, responses((status = 202, description = "Started", body = CaptureStarted), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 429, description = "Too many running", body = Error)))]
fn sequencer_capture() {}
#[utoipa::path(get, path = "/sequencer/capture/{id}", operation_id = "sequencer_capture_status", tag = "sequencer", description = "The progress of a capture and its tokens from index `from` on. Needs the viewer role.", params(("id" = u64, Path, description = "Capture id"), ("from" = Option<usize>, Query, description = "Return tokens from this index on")), responses((status = 200, description = "OK", body = CaptureStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such capture", body = Error)))]
fn sequencer_capture_status() {}
#[utoipa::path(post, path = "/sequencer/capture/{id}/stop", operation_id = "sequencer_capture_stop", tag = "sequencer", description = "The stop switch: the capture ends after the request in flight. Needs the tester role or above.", params(("id" = u64, Path, description = "Capture id")), responses((status = 200, description = "OK", body = CaptureStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such capture", body = Error)))]
fn sequencer_capture_stop() {}

#[utoipa::path(post, path = "/intruder/plan", operation_id = "intruder_plan", tag = "intruder", description = "Check an attack without sending anything: the request's positions, the payload sets, the options and the grep rules are validated, and the number of requests and the first `limit` requests' payloads (default 10, at most 1000) come back. A problem is a 400 that says what. Needs the tester role or above.", params(("limit" = Option<u32>, Query, description = "How many requests to list, 10 by default, 1000 at most.")), request_body = StartBody, responses((status = 200, description = "OK", body = PlanReply), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error)))]
fn intruder_plan() {}
#[utoipa::path(get, path = "/intruder/wordlists", operation_id = "intruder_wordlists", tag = "intruder", description = "The wordlist files an attack can use as a payload source (`wordlist`), named by their path below the server's `api.wordlist_dir`; `enabled` is false when the server has none. Links are not followed. Needs the tester role or above.", responses((status = 200, description = "OK", body = WordlistList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn intruder_wordlists() {}
#[utoipa::path(post, path = "/intruder/attacks", operation_id = "intruder_start", tag = "intruder", description = "Start an attack: fill the marked positions of a request with payloads (sniper, battering ram, pitchfork or cluster bomb) and send every request through the scope gate (the target must be in scope; there is no out-of-scope setting), recorded as flows with source intruder. Results are stored in the project and sent on the event stream (intruder_result, intruder_state). Up to three attacks run at once. Needs the tester role or above; audited.", request_body = StartBody, responses((status = 200, description = "The attack, running", body = AttackInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such item", body = Error), (status = 409, description = "Too many attacks running or stored", body = Error)))]
fn intruder_start() {}
#[utoipa::path(get, path = "/intruder/attacks", operation_id = "intruder_attacks", tag = "intruder", description = "The project's attacks, newest first, with live progress for running ones.", responses((status = 200, description = "OK", body = AttackList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn intruder_attacks() {}
#[utoipa::path(get, path = "/intruder/attacks/{id}", operation_id = "intruder_attack", tag = "intruder", description = "One attack, with its request (position markers included) and the configuration it was started with.", params(("id" = i64, Path, description = "Attack id")), responses((status = 200, description = "OK", body = AttackDetail), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such attack", body = Error)))]
fn intruder_attack() {}
#[utoipa::path(delete, path = "/intruder/attacks/{id}", operation_id = "intruder_delete", tag = "intruder", description = "Delete an attack and its results (the flows it recorded stay in history). A running attack is a 409. Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Attack id")), responses((status = 204, description = "Deleted"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such attack", body = Error), (status = 409, description = "The attack is running", body = Error)))]
fn intruder_delete() {}
#[utoipa::path(get, path = "/intruder/attacks/{id}/results", operation_id = "intruder_results", tag = "intruder", description = "An attack's results in request order, up to 5000 per page (?offset and ?limit). `q` is a history query (see docs/query-language.md) run on the flow recorded for each result, so `status:5xx`, `header:set-cookie`, `path:/admin` or a word from the response body all work; a result with no flow (an error, a skipped request) matches no query. A mistake in the query is a 400.", params(("id" = i64, Path, description = "Attack id"), ("offset" = Option<i64>, Query), ("limit" = Option<i64>, Query), ("q" = Option<String>, Query, description = "History query over each result's flow.")), responses((status = 200, description = "OK", body = ResultsReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such attack", body = Error)))]
fn intruder_results() {}
#[utoipa::path(get, path = "/intruder/attacks/{id}/export", operation_id = "intruder_export", tag = "intruder", description = "Download an attack's results as a file: `format` csv (default; payloads joined by |, formula-looking cells defused), json or ndjson, in request order. `q` is a history query that keeps only the results whose flow matches (as for the results listing). At most 250000 rows; when more matched, the header `x-bosun-truncated: true` is set. Needs the viewer role or above.", params(("id" = i64, Path, description = "Attack id"), ("format" = Option<String>, Query, description = "csv, json or ndjson."), ("q" = Option<String>, Query, description = "History query over each result's flow.")), responses((status = 200, description = "The file", content_type = "text/csv", body = String), (status = 400, description = "Bad format or query", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such attack", body = Error)))]
fn intruder_export() {}
#[utoipa::path(post, path = "/intruder/attacks/{id}/stop", operation_id = "intruder_stop", tag = "intruder", description = "The stop switch: no further request is sent and the ones in flight are dropped, at once. `stopped` is false when the attack was not running. (The kill switch, PUT /tools/stop, ends every attack too.) Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Attack id")), responses((status = 200, description = "OK", body = StopReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such attack", body = Error)))]
fn intruder_stop() {}
#[utoipa::path(post, path = "/crawl/crawls", operation_id = "crawl_start", tag = "crawl", description = "Start a spider crawl from one or more URLs: it follows links, frames, redirects, GET forms, robots.txt and sitemaps, up to a depth and a page limit. Every request goes through the scope gate (a link outside the scope is listed in out_of_scope, never requested) and is recorded as a flow with source crawler, so the pages appear in the history and site map. POST forms are sent only with submit_post_forms. Two crawls run at once. Needs the tester role or above; audited.", request_body = CrawlStartBody, responses((status = 200, description = "The crawl, running", body = CrawlInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 429, description = "Too many crawls running", body = Error)))]
fn crawl_start() {}
#[utoipa::path(post, path = "/crawl/browser", operation_id = "crawl_browser_start", tag = "crawl", description = "Start a browser crawl (Deckhand): the pages are loaded in a real browser that Bosun starts for the crawl, so links and forms that scripts build are found. The browser runs from a clean environment with its own profile directory and its sandbox on (unless browser.no_sandbox is set), and can resolve only the host names the scope gate approved when the crawl started: a name that is not a start URL host or a literal host in the scope does not resolve. Every request the page makes goes through the scope gate (refused ones are listed in out_of_scope and never leave); WebSockets are blocked. POST forms are listed, never sent; forms that scripts handle are filled in and submitted with made-up values only when submit_forms is set. Progress and results are read from the crawl list and detail endpoints like the spider's; the engine field says which crawler ran. Shares the limit of two running crawls. Needs the tester role or above; audited.", request_body = BrowserCrawlStartBody, responses((status = 200, description = "The crawl, running", body = CrawlInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "No browser found, or not available", body = Error), (status = 429, description = "Too many crawls running", body = Error)))]
fn crawl_browser_start() {}
#[utoipa::path(get, path = "/crawl/crawls", operation_id = "crawl_list", tag = "crawl", description = "The crawls of this run of the server, newest first, with live counts. Progress is also sent on the event stream (crawl_started, crawl_progress, crawl_done).", responses((status = 200, description = "OK", body = CrawlList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn crawl_list() {}
#[utoipa::path(get, path = "/crawl/crawls/{id}", operation_id = "crawl_get", tag = "crawl", description = "One crawl: its state, the pages found so far from index ?from on, and, once it has ended, forms, out-of-scope links, robots and sitemap findings.", params(("id" = u64, Path, description = "Crawl id"), ("from" = Option<u64>, Query)), responses((status = 200, description = "OK", body = CrawlDetail), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such crawl", body = Error)))]
fn crawl_get() {}
#[utoipa::path(post, path = "/crawl/crawls/{id}/stop", operation_id = "crawl_stop", tag = "crawl", description = "The stop switch: no further request is sent. `stopped` is false when the crawl was not running. Needs the tester role or above; audited.", params(("id" = u64, Path, description = "Crawl id")), responses((status = 200, description = "OK", body = CrawlStopReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such crawl", body = Error)))]
fn crawl_stop() {}
#[utoipa::path(post, path = "/discover/runs", operation_id = "discover_start", tag = "discover", description = "Start content or parameter discovery (forced browsing). Mode paths tries a wordlist (and optional extensions) below a directory URL and probes the directories it finds; mode params tries parameter names on one page. Before probing, random names that cannot exist are requested to learn what not found looks like, so a site that answers 200 to everything gives no hits, and many hits with the same answer are dropped as a wildcard (counted in noise). Every request goes through the scope gate and the per-host rate limit; only hits are recorded as flows (source intruder). The words can come from the request, from a file below api.wordlist_dir (wordlist) or from a vault entry (vault_wordlist); a built-in list of a few hundred names is used when none is given. Params mode can send names in batches (batch) and split a batch that answers differently. A session signs in first (login request with optional vault placeholders) and stays signed in. Two runs at once. Needs the tester role or above; audited (the audit entry says a list or login was used, never what it held).", request_body = DiscoverStartBody, responses((status = 200, description = "The run, started", body = DiscoverInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 429, description = "Too many runs", body = Error)))]
fn discover_start() {}
#[utoipa::path(get, path = "/plugins", operation_id = "plugins_list", tag = "plugins", description = "The plugin packages in the server's plugin directory: what each asks for, what an admin approved (bound to the package's SHA-256), whether it loaded and why not, plus the trusted signing keys and whether signatures are required. Needs the viewer role or above.", responses((status = 200, description = "OK", body = PluginList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn plugins_list() {}
#[utoipa::path(put, path = "/plugins/trust", operation_id = "plugins_trust", tag = "plugins", description = "Set the Ed25519 public keys (base64, at most 5) whose signatures plugins may carry, and whether signatures are required (default yes). Reloads the plugins. Needs the admin role; audited.", request_body = PluginTrustBody, responses((status = 200, description = "Saved", body = PluginList), (status = 400, description = "A key is not valid", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn plugins_trust() {}
#[utoipa::path(post, path = "/plugins/reload", operation_id = "plugins_reload", tag = "plugins", description = "Read the plugin directory again and load what verifies and is approved. Needs the admin role; audited.", responses((status = 200, description = "OK", body = PluginList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn plugins_reload() {}
#[utoipa::path(put, path = "/plugins/{name}/approval", operation_id = "plugins_approve", tag = "plugins", description = "Approve a plugin to use some of the capabilities its manifest asks for, or withdraw approval with an empty list. The body carries the `sha256` the list showed: the approval is for exactly that package and is refused if the files changed. Needs the admin role; audited.", params(("name" = String, Path, description = "The plugin's folder name")), request_body = PluginApprovalBody, responses((status = 200, description = "Saved", body = PluginList), (status = 400, description = "Unknown capability, or one the plugin does not ask for", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such plugin", body = Error), (status = 409, description = "The plugin changed since it was listed", body = Error), (status = 422, description = "The manifest is not valid", body = Error)))]
fn plugins_approve() {}
#[utoipa::path(post, path = "/plugins/view", operation_id = "plugins_view", tag = "plugins", description = "Ask every loaded plugin that answers the `message_view` hook to render one message of a flow as text. A plugin with nothing to show, or that fails, is left out. The text is for display as text. Needs the viewer role or above.", request_body = PluginViewBody, responses((status = 200, description = "OK", body = PluginViews), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error)))]
fn plugins_view() {}
#[utoipa::path(post, path = "/plugins/edit", operation_id = "plugins_edit", tag = "plugins", description = "Run one plugin's `message_edit` hook over a raw message (base64) the user is about to send. Returns the message to send instead, or null to leave it. Nothing is sent. Needs the tester role or above.", request_body = PluginEditBody, responses((status = 200, description = "OK", body = PluginEdited), (status = 400, description = "The plugin is not loaded, does not answer the hook, or failed", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 413, description = "The message is too large for a plugin", body = Error)))]
fn plugins_edit() {}
#[utoipa::path(post, path = "/plugins/action", operation_id = "plugins_action", tag = "plugins", description = "Run a menu action a plugin's manifest lists on a flow (the `context_action` hook). Returns the plugin's message, as text. Needs the tester role or above.", request_body = PluginActionBody, responses((status = 200, description = "OK", body = PluginActionResult), (status = 400, description = "The plugin is not loaded, has no such action, or failed", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error)))]
fn plugins_action() {}

#[utoipa::path(post, path = "/plugins/scan", operation_id = "plugins_scan", tag = "plugins", description = "Run a plugin's `active_check` from a flow. The plugin sends requests of its own, each through the scope gate, and what it reports becomes issues named `plugin:<name>`. Needs the tester role or above, and the plugin must be approved for the `http` capability.", request_body = PluginScanBody, responses((status = 200, description = "OK", body = PluginScanResult), (status = 400, description = "The plugin is not loaded, has no active check, or failed", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error)))]
fn plugins_scan() {}

#[utoipa::path(post, path = "/plugins/panel", operation_id = "plugins_panel", tag = "plugins", description = "Draw a panel a plugin's manifest lists (the `ui_panel` hook). Returns static HTML that the UI shows in a sandboxed frame without scripts; it is never rendered in the UI's own page. Needs the viewer role or above.", request_body = PluginPanelBody, responses((status = 200, description = "OK", body = PluginPanelPage), (status = 400, description = "The plugin is not loaded, has no such panel, or failed", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error)))]
fn plugins_panel() {}

#[utoipa::path(get, path = "/discover/runs", operation_id = "discover_list", tag = "discover", description = "The discovery runs of this run of the server, newest first, with live counts.", responses((status = 200, description = "OK", body = DiscoverList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn discover_list() {}
#[utoipa::path(get, path = "/discover/runs/{id}", operation_id = "discover_get", tag = "discover", description = "One discovery run: its state and the hits found so far (once it has ended also the directories probed, the wildcard noise dropped and whether the request limit cut it short).", params(("id" = u64, Path, description = "Run id")), responses((status = 200, description = "OK", body = DiscoverDetail), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such run", body = Error)))]
fn discover_get() {}
#[utoipa::path(post, path = "/discover/runs/{id}/stop", operation_id = "discover_stop", tag = "discover", description = "The stop switch: no further request is sent. `stopped` is false when the run was not running. Needs the tester role or above; audited.", params(("id" = u64, Path, description = "Run id")), responses((status = 200, description = "OK", body = DiscoverStopReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such run", body = Error)))]
fn discover_stop() {}
#[utoipa::path(get, path = "/advisories", operation_id = "advisories_status", tag = "advisories", description = "Which advisory database the passive scanner matches detected component versions against: the small built-in one or a loaded feed, with its sequence, date, size and the public keys that may sign a feed.", responses((status = 200, description = "OK", body = AdvisoryStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn advisories_status() {}
#[utoipa::path(put, path = "/advisories/trust", operation_id = "advisories_trust", tag = "advisories", description = "Set the Ed25519 public keys (base64, 32 bytes each, at most 5) that may sign an advisory feed. An empty list means no feed can be loaded. Needs the admin role; audited.", request_body = AdvisoryTrustBody, responses((status = 204, description = "Saved"), (status = 400, description = "A key is not valid", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn advisories_trust() {}
#[utoipa::path(post, path = "/advisories/feed", operation_id = "advisories_load_feed", tag = "advisories", description = "Load an offline advisory feed: the file as text and its detached Ed25519 signature (base64). It is accepted only when the signature verifies under a trusted key and its sequence is higher than the database in force; it then replaces the built-in advisories and, by default, every recorded flow is queued for the scanner again. Nothing is fetched from a third party. Needs the admin role; audited (refusals too).", request_body = AdvisoryFeedBody, responses((status = 200, description = "Loaded", body = AdvisoryStatus), (status = 400, description = "Not a valid feed or signature", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "The sequence is not higher than the one in force", body = Error), (status = 422, description = "No trusted key, or the signature does not verify", body = Error)))]
fn advisories_load_feed() {}
#[utoipa::path(delete, path = "/advisories/feed", operation_id = "advisories_reset", tag = "advisories", description = "Drop the loaded feed and go back to the built-in advisories. Needs the admin role; audited.", responses((status = 204, description = "Done"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn advisories_reset() {}
#[utoipa::path(post, path = "/auth-matrix", operation_id = "auth_matrix", tag = "scan", description = "The authorisation matrix: replay recorded flows as each of the given accounts and as nobody, and compare each answer with the owner's. An account that gets the same answer and is neither the owner nor listed in allowed is a finding (broken access control; missing authentication for no login). Account headers are given inline or taken from a vault entry opened on the server. Every send goes through the scope gate. Up to 200 probes and 20 accounts. With save_issues each finding is also saved as an issue. Needs the tester role or above; audited.", request_body = MatrixBody, responses((status = 200, description = "OK", body = MatrixResult), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such flow", body = Error)))]
fn auth_matrix() {}

#[utoipa::path(post, path = "/login-recordings", operation_id = "record_login", tag = "scan", description = "Record a browser login (WP-56). Bosun opens the login page in its own browser, types the username and the password (a vault entry, opened on the server) into the form, submits it, and returns the requests the browser made with every place the password appears replaced by a {{vault:ID}} placeholder, plus a draft session (login request and capture rule) to review and save. A recording that would still hold the password is refused (422). Every request goes through the scope gate; the requests are not stored as flows. Needs a browser (409 without one) and the tester role or above; audited as auth.record_login by URL and vault entry id, never by value.", request_body = RecordLoginBody, responses((status = 200, description = "OK", body = RecordLoginResult), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "No browser available", body = Error), (status = 422, description = "The password could not be removed from the recording", body = Error), (status = 502, description = "The browser could not record the login", body = Error)))]
fn record_login() {}

#[utoipa::path(get, path = "/login-macros", operation_id = "list_login_macros", tag = "scan", description = "The saved login macros of the project, by name. They hold vault placeholders, never secrets. Needs the viewer role or above.", responses((status = 200, description = "OK", body = LoginMacroList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn list_login_macros() {}

#[utoipa::path(put, path = "/login-macros/{name}", operation_id = "put_login_macro", tag = "scan", description = "Save (or replace) a login macro: the same session description a scan takes (login request, capture, expiry, refresh). It is checked as a scan checks it, including that every vault placeholder names an existing entry. At most 50 per project. Needs the tester role or above; audited as auth.login_macro_save.", params(("name" = String, Path, description = "1 to 64 characters")), request_body = SessionSpec, responses((status = 204, description = "Saved"), (status = 400, description = "Bad macro or name", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 409, description = "Too many macros", body = Error)))]
fn put_login_macro() {}

#[utoipa::path(delete, path = "/login-macros/{name}", operation_id = "delete_login_macro", tag = "scan", description = "Delete a login macro. Needs the tester role or above; audited as auth.login_macro_delete.", params(("name" = String, Path, description = "The macro's name")), responses((status = 204, description = "Deleted"), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such macro", body = Error)))]
fn delete_login_macro() {}
#[utoipa::path(post, path = "/scan/scans", operation_id = "scan_start", tag = "scan", description = "Start an active scan of the given requests: each query, form or JSON value, cookie and (by strength) the last path segment or a header is probed by the enabled checks (see scan_checks). Every request goes through the scope gate (a target outside the scope is listed in refused, never contacted), is rate limited by the gate and the scan's own delay, and is recorded as a flow with source scanner. Findings become issues. Two scans run at once; more wait (state `queued`, up to 50 in all) and start oldest first. A waiting scan is kept in the project file with its request sealed with the data key, and starts again after a restart; one that was running when the server stopped is listed as failed. Needs the tester role or above; audited.", request_body = ScanStartBody, responses((status = 200, description = "The scan, queued or running", body = ScanInfo), (status = 400, description = "Bad request", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 429, description = "Too many scans waiting or running", body = Error)))]
fn scan_start() {}
#[utoipa::path(get, path = "/scan/scans", operation_id = "scan_list", tag = "scan", description = "The scans of this run of the server, newest first, with live progress (units finished of planned, requests, findings).", responses((status = 200, description = "OK", body = ScanList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn scan_list() {}
#[utoipa::path(get, path = "/oast", operation_id = "oast_status", tag = "oast", description = "The project's out-of-band (OAST) server and session: the setting, whether the session is running (it starts on first use and is shared by Repeater, Intruder and scans), the zone payload hosts end in, how many probes were sent and callbacks came back, and whether this build can talk to an interactsh server. Needs the viewer role or above.", responses((status = 200, description = "OK", body = crate::oast::OastStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn oast_status() {}
#[utoipa::path(put, path = "/oast", operation_id = "oast_set", tag = "oast", description = "Set the project's OAST server: Lookout, or an interactsh-compatible server. The key is a vault entry of kind `oast_key`. A running session for the old setting is closed; the new one starts on first use. The server's API address must be in scope. Needs the tester role or above; audited.", request_body = crate::oast::OastSettings, responses((status = 200, description = "The new state", body = crate::oast::OastStatus), (status = 400, description = "Not valid, or the vault entry does not exist", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn oast_set() {}
#[utoipa::path(delete, path = "/oast", operation_id = "oast_clear", tag = "oast", description = "Remove the project's OAST server and close its session. Probes and callbacks already recorded stay. Needs the tester role or above; audited.", responses((status = 200, description = "The new state", body = crate::oast::OastStatus), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn oast_clear() {}
#[utoipa::path(post, path = "/oast/payload", operation_id = "oast_payload", tag = "oast", description = "A fresh out-of-band payload with a tag of its own, for pasting by hand; starts the session if it is not running. Requests sent by Repeater can use `{{oast}}`, `{{oast:http}}`, `{{oast:https}}` and `{{oast:email}}` instead, each replaced by its own payload at send time. Needs the tester role or above; audited.", request_body = crate::oast::PayloadBody, responses((status = 200, description = "The payload", body = crate::oast::PayloadReply), (status = 400, description = "No OAST server is set", body = Error), (status = 502, description = "The server could not be reached or refused", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn oast_payload() {}
#[utoipa::path(post, path = "/oast/poll", operation_id = "oast_poll", tag = "oast", description = "Ask the OAST server for new callbacks now. The session is read every few seconds for ten minutes after the last probe; this reads it later. Does nothing when no session is running. Needs the tester role or above.", responses((status = 200, description = "OK", body = crate::oast::PollReply), (status = 502, description = "The server could not be reached", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn oast_poll() {}
#[utoipa::path(get, path = "/oast/callbacks", operation_id = "oast_callbacks", tag = "oast", description = "What the OAST server saw for the project's probes, newest first, each with the flow that carried the payload (matched by tag) and the issue raised for it. Needs the viewer role or above.", params(("flow_id" = Option<i64>, Query, description = "Only callbacks for payloads sent in this flow"), ("tag" = Option<String>, Query), ("after" = Option<i64>, Query, description = "Only callbacks with a larger id"), ("limit" = Option<u32>, Query, description = "Up to 1000; default 200")), responses((status = 200, description = "OK", body = crate::oast::CallbackList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn oast_callbacks() {}
#[utoipa::path(get, path = "/scan/checks", operation_id = "scan_checks", tag = "scan", description = "The active checks the scanner has: id, what each looks for, and whether it is destructive (saves data in the target, so it runs only when named in the scan's checks).", responses((status = 200, description = "OK", body = ScanChecks), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn scan_checks() {}
#[utoipa::path(get, path = "/scan/scans/{id}", operation_id = "scan_get", tag = "scan", description = "One scan: its state, progress, the findings so far and, once it has ended, the refused targets.", params(("id" = u64, Path, description = "Scan id")), responses((status = 200, description = "OK", body = ScanDetail), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such scan", body = Error)))]
fn scan_get() {}
#[utoipa::path(get, path = "/scan/scans/{id}/passive", operation_id = "scan_passive", tag = "scan", description = "What the passive scanner reported on the sites this scan tests, since its targets were seen. `pending` counts flows not read yet: ask again until it is 0.", params(("id" = u64, Path, description = "Scan id"), ("min_confidence" = Option<String>, Query, description = "tentative, firm or certain")), responses((status = 200, description = "OK", body = crate::scan::PassiveFindings), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such scan", body = Error)))]
fn scan_passive() {}
#[utoipa::path(post, path = "/scan/scans/{id}/stop", operation_id = "scan_stop", tag = "scan", description = "The stop switch: no further request is sent. `changed` is false when the scan had ended. Needs the tester role or above; audited.", params(("id" = u64, Path, description = "Scan id")), responses((status = 200, description = "OK", body = ScanControlReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such scan", body = Error)))]
fn scan_stop() {}
#[utoipa::path(post, path = "/scan/scans/{id}/pause", operation_id = "scan_pause", tag = "scan", description = "No request starts until the scan is resumed; requests in flight finish. `changed` is false when the scan had ended or was paused already. Needs the tester role or above; audited.", params(("id" = u64, Path, description = "Scan id")), responses((status = 200, description = "OK", body = ScanControlReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such scan", body = Error)))]
fn scan_pause() {}
#[utoipa::path(post, path = "/scan/scans/{id}/resume", operation_id = "scan_resume", tag = "scan", description = "Continue a paused scan where it stopped. `changed` is false when it was not paused. Needs the tester role or above; audited.", params(("id" = u64, Path, description = "Scan id")), responses((status = 200, description = "OK", body = ScanControlReply), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error), (status = 404, description = "No such scan", body = Error)))]
fn scan_resume() {}
#[utoipa::path(get, path = "/scan/schedules", operation_id = "schedule_list", tag = "scan", description = "The scan schedules of the project: interval, next run, and whether a scan it started is still running. Needs the viewer role or above.", responses((status = 200, description = "OK", body = crate::schedule::ScheduleList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn schedule_list() {}
#[utoipa::path(post, path = "/scan/schedules", operation_id = "schedule_add", tag = "scan", description = "Run a scan every so often (300 seconds to 30 days). The scan request is checked as for `POST /scan/scans`, sealed with the data key, and the first run is one interval from now. A schedule never starts a second scan while its last one is still running. Needs the tester role or above; audited.", request_body = crate::schedule::ScheduleBody, responses((status = 200, description = "OK", body = crate::schedule::ScheduleInfo), (status = 400, description = "The request is not valid", body = Error), (status = 429, description = "Too many schedules", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn schedule_add() {}
#[utoipa::path(put, path = "/scan/schedules/{id}", operation_id = "schedule_enable", tag = "scan", description = "Switch a schedule on or off. Switching on waits one interval for the next run. Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Schedule id")), request_body = crate::schedule::EnabledBody, responses((status = 200, description = "OK", body = crate::schedule::ScheduleInfo), (status = 404, description = "No such schedule", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn schedule_enable() {}
#[utoipa::path(delete, path = "/scan/schedules/{id}", operation_id = "schedule_delete", tag = "scan", description = "Remove a schedule. Its past runs stay. Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Schedule id")), responses((status = 204, description = "Removed"), (status = 404, description = "No such schedule", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn schedule_delete() {}
#[utoipa::path(post, path = "/scan/schedules/{id}/run", operation_id = "schedule_run", tag = "scan", description = "Start the schedule's scan now and set the next run an interval from now. Refused while its last scan is still running. Needs the tester role or above; audited.", params(("id" = i64, Path, description = "Schedule id")), responses((status = 200, description = "OK", body = crate::schedule::Fired), (status = 404, description = "No such schedule", body = Error), (status = 409, description = "Its last scan is still running", body = Error), (status = 422, description = "The stored request can no longer be used", body = Error), (status = 429, description = "Too many scans are waiting or running", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn schedule_run() {}
#[utoipa::path(get, path = "/scan/schedules/{id}/diff", operation_id = "schedule_diff", tag = "scan", description = "The schedule's last two runs compared: new, fixed and unchanged findings. Needs the viewer role or above.", params(("id" = i64, Path, description = "Schedule id")), responses((status = 200, description = "OK", body = crate::schedule::Diff), (status = 409, description = "Fewer than two runs", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn schedule_diff() {}
#[utoipa::path(get, path = "/scan/runs", operation_id = "scan_runs", tag = "scan", description = "Finished scans (by hand or scheduled), newest first, kept in the project file (the last 200). Needs the viewer role or above.", params(("schedule" = Option<i64>, Query, description = "Only this schedule's runs"), ("limit" = Option<i64>, Query, description = "Up to 200; default 50")), responses((status = 200, description = "OK", body = crate::schedule::RunList), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn scan_runs() {}
#[utoipa::path(get, path = "/scan/diff", operation_id = "scan_diff", tag = "scan", description = "Two runs compared by check, URL and insertion point: new (only in `to`), fixed (only in `from`) and unchanged. `complete` is false when either run was stopped or failed, because a run that saw less makes things look fixed. Needs the viewer role or above.", params(("from" = i64, Query, description = "The earlier run"), ("to" = i64, Query, description = "The later run")), responses((status = 200, description = "OK", body = crate::schedule::Diff), (status = 404, description = "No such run", body = Error), (status = 401, description = "Not signed in", body = Error), (status = 403, description = "Not allowed", body = Error)))]
fn scan_diff() {}

#[derive(OpenApi)]
#[openapi(
    info(title = "Bosun API", version = env!("CARGO_PKG_VERSION"),
        description = "Local API of the Bosun engine. Sign in with a session cookie (send the CSRF token on changes) or an API token (`Authorization: Bearer bosun_…`)."),
    paths(status, setup, login, login_totp, logout, me, login_ticket, sso_config, change_password, totp_status, totp_enroll, totp_confirm, totp_disable, totp_recovery_codes, totp_set_required, reset_user_totp, list_flows, check_flow_query, change_tags, list_organizer, add_to_organizer, update_organizer_item, delete_organizer_item, get_saved_filters, put_saved_filters, delete_flows, get_flow, annotate_flow, ws_messages, flow_body, flow_engage, flow_csrf_poc, host_analysis, site_map, get_scope, put_scope, get_scope_label, put_scope_label, scope_summary, get_prefs, put_pref, delete_pref, curl_parse, get_rules, put_rules, get_proto_schema, put_proto_schema, get_map_rules, put_map_rules, get_intercept, put_intercept, get_response_filter, put_response_filter, intercept_queue, intercept_item, intercept_decide, intercept_forward_all, list_listeners, add_listener, update_listener, remove_listener, get_proxy_config, put_proxy_config, proxy_info, proxy_capture_plan, set_stopped, decoder_apply, decoder_smart, comparer_diff, import_requests, repeater_send, get_repeater_settings, put_repeater_settings, get_repeater_tabs, put_repeater_tabs, repeater_ws, intruder_plan, intruder_wordlists, intruder_start, intruder_attacks, intruder_attack, intruder_delete, intruder_results, intruder_export, intruder_stop, crawl_start, crawl_browser_start, crawl_list, crawl_get, crawl_stop, discover_start, discover_list, discover_get, discover_stop, plugins_list, plugins_trust, plugins_reload, plugins_approve, plugins_view, plugins_edit, plugins_action, plugins_scan, plugins_panel, advisories_status, advisories_trust, advisories_load_feed, advisories_reset, auth_matrix, record_login, list_login_macros, put_login_macro, delete_login_macro, oast_status, oast_set, oast_clear, oast_payload, oast_poll, oast_callbacks, scan_start, scan_list, scan_checks, scan_get, scan_passive, scan_stop, scan_pause, scan_resume, schedule_list, schedule_add, schedule_enable, schedule_delete, schedule_run, schedule_diff, scan_runs, scan_diff, issues_report, issue_tracker, push_issue, issue_links, get_trackers, put_trackers, get_ai, put_ai, ai_preview, ai_explain, ai_ideas_preview, ai_ideas, ai_draft_preview, ai_draft, get_notifications, put_notifications, notifications_test, list_checks, add_check, validate_check, import_check, replace_check, set_check_enabled, delete_check, list_issues, rescan_issues, get_issue, change_issue, sequencer_analyze, sequencer_capture, sequencer_capture_status, sequencer_capture_stop, ca_info, ca_qr, ca_pem, browser_info, install_browser, launch_browser, list_tokens, create_token, delete_token, list_users, create_user, delete_user, set_user_role, list_user_sessions, revoke_user_sessions, revoke_user_session, list_user_tokens, revoke_user_token, list_projects, create_project, close_project, import_project, delete_project, open_project, rename_project, export_project, backup_project, audit_log, desktop_update, desktop_update_setting, desktop_update_install, add_client_cert, delete_client_cert, list_client_certs, list_vault, create_vault_entry, update_vault_entry, delete_vault_entry, get_encryption, enable_encryption, unlock_project, lock_project, change_project_passphrase, rotate_project_key, decrypt_project, events),
    components(schemas(CaQr, PluginList, PluginInfo, PluginAction, PluginViewBody, PluginView, PluginViews, PluginEditBody, PluginEdited, PluginActionBody, PluginActionResult, PluginScanBody, PluginScanResult, PluginPanelBody, PluginPanelPage, PluginPanel, PluginDirection, PluginTrustBody, PluginApprovalBody, crate::encryption::Passphrase, crate::encryption::ChangePassphrase, bosun_store::EncryptionInfo, OastSpec, crate::oast::OastSettings, crate::oast::BackendKind, crate::oast::OastStatus, crate::oast::PayloadBody, crate::oast::PayloadReply, crate::oast::PollReply, crate::oast::CallbackList, bosun_store::OastCallback, bosun_intruder::OastForm, WordlistInfo, WordlistList, bosun_proxy::ListenerSpec, bosun_proxy::ListenerInfo, bosun_proxy::LiveSettings, bosun_proxy::ProxyAuth, bosun_proxy::ReverseSpec, crate::listeners::ProxyConfigView, crate::imports::ImportBody, crate::imports::ImportReply, bosun_import::Format, ResponseFilter, bosun_store::Issue, bosun_store::Severity, bosun_store::Confidence, bosun_store::IssueStatus, bosun_store::Evidence, bosun_store::EvidencePart, bosun_store::IssueLink, LoginReply, SecondFactor, TotpStatus, TotpEnrolment, RecoveryCodes, crate::engage::EngageReport, crate::engage::HostAnalysis, bosun_codec::engage::TargetAnalysis, bosun_codec::engage::EndpointStat, bosun_codec::engage::StatusCount, bosun_codec::engage::ParamStat, bosun_codec::engage::Finding, bosun_codec::engage::FindingKind, bosun_codec::engage::Param, bosun_codec::engage::ParamWhere, OrganizerAdd, OrganizerChange, AddedCount, bosun_store::OrganizerItem, bosun_store::OrganizerStatus, ChangeTags, ChangedCount, QueryCheck, SavedFilter, crate::curlparse::CurlParseBody, crate::curlparse::CurlParseReply, crate::curlparse::CurlRequest, crate::curlparse::CurlRejected, bosun_import::Note, bosun_import::NoteKind, ScopeLabel, ScopeSummary, PrefsReply, PrefBody, bosun_store::query::TermSpan, bosun_store::query::QueryError, ProjectInfo, CurrentProject, ProjectList, NewProject, RenameProject, BackupInfo, ProxyEvent, FlowMeta, FlowSummary, WsMessage, InterceptItem, InterceptSummary, Decision)),
    tags((name = "session"), (name = "history"), (name = "scope"), (name = "rules"), (name = "intercept"), (name = "proxy"), (name = "repeater"), (name = "decoder"), (name = "intruder"), (name = "crawl"), (name = "discover"), (name = "advisories"), (name = "plugins"), (name = "scan"), (name = "oast"), (name = "issues"), (name = "ai"), (name = "checks"), (name = "clientcerts"), (name = "vault"), (name = "encryption"), (name = "sequencer"), (name = "accounts"), (name = "projects"), (name = "events"))
)]
pub struct Api;

/// The description as pretty JSON, the form committed in `docs/openapi.json`.
pub fn json() -> String {
    let mut s = Api::openapi()
        .to_pretty_json()
        .expect("the description serialises");
    s.push('\n');
    s
}

/// Every documented (method, path), for checking against the router.
pub const OPERATIONS: &[(&str, &str)] = &[
    ("get", "/status"),
    ("post", "/setup"),
    ("post", "/auth/login"),
    ("post", "/auth/logout"),
    ("get", "/auth/me"),
    ("post", "/auth/ticket"),
    ("get", "/auth/sso"),
    ("post", "/auth/password"),
    ("post", "/auth/login/totp"),
    ("get", "/auth/totp"),
    ("post", "/auth/totp/enroll"),
    ("post", "/auth/totp/confirm"),
    ("post", "/auth/totp/disable"),
    ("post", "/auth/totp/recovery-codes"),
    ("put", "/auth/totp/required"),
    ("delete", "/users/{id}/totp"),
    ("get", "/flows"),
    ("get", "/flows/query"),
    ("post", "/flows/tags"),
    ("get", "/organizer"),
    ("post", "/organizer"),
    ("patch", "/organizer/{id}"),
    ("delete", "/organizer/{id}"),
    ("get", "/saved-filters"),
    ("put", "/saved-filters"),
    ("delete", "/flows"),
    ("get", "/flows/{id}"),
    ("patch", "/flows/{id}"),
    ("get", "/flows/{id}/ws"),
    ("get", "/flows/{id}/engage"),
    ("get", "/flows/{id}/csrf-poc"),
    ("get", "/analysis"),
    ("get", "/flows/{id}/{part}/body"),
    ("get", "/sitemap"),
    ("get", "/scope"),
    ("put", "/scope"),
    ("get", "/scope/label"),
    ("put", "/scope/label"),
    ("get", "/scope/summary"),
    ("get", "/me/prefs"),
    ("put", "/me/prefs/{key}"),
    ("delete", "/me/prefs/{key}"),
    ("get", "/rules"),
    ("put", "/rules"),
    ("get", "/proto/schema"),
    ("put", "/proto/schema"),
    ("get", "/map-rules"),
    ("put", "/map-rules"),
    ("get", "/intercept"),
    ("put", "/intercept"),
    ("get", "/intercept/response-filter"),
    ("put", "/intercept/response-filter"),
    ("get", "/intercept/queue"),
    ("get", "/intercept/queue/{id}"),
    ("post", "/intercept/queue/{id}"),
    ("post", "/intercept/forward-all"),
    ("get", "/proxy"),
    ("get", "/proxy/listeners"),
    ("post", "/proxy/listeners"),
    ("put", "/proxy/listeners/{id}"),
    ("delete", "/proxy/listeners/{id}"),
    ("get", "/proxy/config"),
    ("put", "/proxy/config"),
    ("get", "/proxy/capture-plan"),
    ("put", "/tools/stop"),
    ("post", "/decoder/apply"),
    ("post", "/decoder/smart"),
    ("post", "/comparer/diff"),
    ("post", "/import"),
    ("post", "/tools/curl/parse"),
    ("post", "/repeater/send"),
    ("get", "/repeater/settings"),
    ("put", "/repeater/settings"),
    ("post", "/repeater/ws"),
    ("get", "/repeater/tabs"),
    ("put", "/repeater/tabs"),
    ("post", "/sequencer/analyze"),
    ("post", "/sequencer/capture"),
    ("get", "/sequencer/capture/{id}"),
    ("post", "/sequencer/capture/{id}/stop"),
    ("post", "/intruder/plan"),
    ("get", "/intruder/wordlists"),
    ("post", "/intruder/attacks"),
    ("get", "/intruder/attacks"),
    ("get", "/intruder/attacks/{id}"),
    ("delete", "/intruder/attacks/{id}"),
    ("get", "/intruder/attacks/{id}/results"),
    ("get", "/intruder/attacks/{id}/export"),
    ("post", "/intruder/attacks/{id}/stop"),
    ("post", "/crawl/crawls"),
    ("post", "/crawl/browser"),
    ("get", "/crawl/crawls"),
    ("get", "/crawl/crawls/{id}"),
    ("post", "/crawl/crawls/{id}/stop"),
    ("post", "/discover/runs"),
    ("get", "/discover/runs"),
    ("get", "/discover/runs/{id}"),
    ("post", "/discover/runs/{id}/stop"),
    ("get", "/plugins"),
    ("put", "/plugins/trust"),
    ("post", "/plugins/reload"),
    ("post", "/plugins/view"),
    ("post", "/plugins/edit"),
    ("post", "/plugins/action"),
    ("post", "/plugins/scan"),
    ("post", "/plugins/panel"),
    ("put", "/plugins/{name}/approval"),
    ("get", "/advisories"),
    ("put", "/advisories/trust"),
    ("post", "/advisories/feed"),
    ("delete", "/advisories/feed"),
    ("post", "/auth-matrix"),
    ("post", "/login-recordings"),
    ("get", "/login-macros"),
    ("put", "/login-macros/{name}"),
    ("delete", "/login-macros/{name}"),
    ("get", "/oast"),
    ("put", "/oast"),
    ("delete", "/oast"),
    ("post", "/oast/payload"),
    ("post", "/oast/poll"),
    ("get", "/oast/callbacks"),
    ("post", "/scan/scans"),
    ("get", "/scan/scans"),
    ("get", "/scan/checks"),
    ("get", "/scan/scans/{id}"),
    ("get", "/scan/scans/{id}/passive"),
    ("post", "/scan/scans/{id}/stop"),
    ("post", "/scan/scans/{id}/pause"),
    ("post", "/scan/scans/{id}/resume"),
    ("get", "/scan/schedules"),
    ("post", "/scan/schedules"),
    ("put", "/scan/schedules/{id}"),
    ("delete", "/scan/schedules/{id}"),
    ("post", "/scan/schedules/{id}/run"),
    ("get", "/scan/schedules/{id}/diff"),
    ("get", "/scan/runs"),
    ("get", "/scan/diff"),
    ("get", "/ca"),
    ("get", "/ca/qr"),
    ("get", "/ca/cert.pem"),
    ("get", "/browser"),
    ("post", "/browser/install"),
    ("post", "/browser/launch"),
    ("get", "/tokens"),
    ("post", "/tokens"),
    ("delete", "/tokens/{id}"),
    ("get", "/users"),
    ("post", "/users"),
    ("delete", "/users/{id}"),
    ("put", "/users/{id}/role"),
    ("get", "/users/{id}/sessions"),
    ("delete", "/users/{id}/sessions"),
    ("delete", "/users/{id}/sessions/{sid}"),
    ("get", "/users/{id}/tokens"),
    ("delete", "/users/{id}/tokens/{tid}"),
    ("get", "/projects"),
    ("post", "/projects"),
    ("post", "/projects/close"),
    ("post", "/projects/import"),
    ("delete", "/projects/{name}"),
    ("post", "/projects/{name}/open"),
    ("post", "/projects/{name}/rename"),
    ("get", "/projects/{name}/export"),
    ("post", "/projects/{name}/backup"),
    ("get", "/client-certs"),
    ("post", "/client-certs"),
    ("delete", "/client-certs/{id}"),
    ("get", "/vault"),
    ("post", "/vault"),
    ("patch", "/vault/{id}"),
    ("delete", "/vault/{id}"),
    ("get", "/encryption"),
    ("post", "/encryption/enable"),
    ("post", "/encryption/unlock"),
    ("post", "/encryption/lock"),
    ("post", "/encryption/passphrase"),
    ("post", "/encryption/rotate"),
    ("post", "/encryption/decrypt"),
    ("get", "/checks"),
    ("post", "/checks"),
    ("post", "/checks/validate"),
    ("post", "/checks/import"),
    ("put", "/checks/{id}"),
    ("patch", "/checks/{id}"),
    ("delete", "/checks/{id}"),
    ("get", "/issues"),
    ("get", "/issues/report"),
    ("get", "/issues/{id}/tracker"),
    ("post", "/issues/{id}/push"),
    ("get", "/issues/{id}/links"),
    ("get", "/trackers"),
    ("put", "/trackers"),
    ("get", "/ai"),
    ("put", "/ai"),
    ("post", "/ai/preview"),
    ("post", "/ai/explain"),
    ("post", "/ai/ideas/preview"),
    ("post", "/ai/ideas"),
    ("post", "/ai/draft/preview"),
    ("post", "/ai/draft"),
    ("get", "/notifications"),
    ("put", "/notifications"),
    ("post", "/notifications/test"),
    ("post", "/issues/rescan"),
    ("get", "/issues/{id}"),
    ("patch", "/issues/{id}"),
    ("get", "/audit"),
    ("get", "/desktop/update"),
    ("put", "/desktop/update/settings"),
    ("post", "/desktop/update/install"),
    ("get", "/events"),
];
