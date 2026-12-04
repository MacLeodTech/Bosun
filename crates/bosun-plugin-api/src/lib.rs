//! The plugin contract (WP-62): what each hook is called, what the host passes in and what it accepts back.
//!
//! Every hook is a JSON value in and a JSON value out over ABI 1 (see `bosun-plugin`). A hook a plugin answers is
//! listed in its manifest, and the host calls only those. Adding a hook adds a name and a pair of types here; it
//! does not change the ABI. Binary data (messages, bodies) is base64 text in JSON.
//!
//! The host treats everything a plugin returns as untrusted: it is size-capped, parsed into these types (unknown
//! fields are an error) and bounded again where it lands (an issue's fields are truncated like a custom check's).
//! Text a plugin returns for display is shown as text, never as HTML.

use serde::{Deserialize, Serialize};

/// Hook names, as they appear in a manifest's `hooks`.
pub mod names {
    /// Look at a recorded flow and report issues.
    pub const PASSIVE_CHECK: &str = "passive_check";
    /// Produce payloads for Intruder.
    pub const PAYLOAD_GENERATE: &str = "payload_generate";
    /// Transform one Intruder payload (an encoder, a signature, a prefix).
    pub const PAYLOAD_PROCESS: &str = "payload_process";
    /// Edit a request or response as it is sent from a tool.
    pub const MESSAGE_EDIT: &str = "message_edit";
    /// Render a message as text in the viewer, in a tab of its own.
    pub const MESSAGE_VIEW: &str = "message_view";
    /// A menu entry on a flow that runs the plugin.
    pub const CONTEXT_ACTION: &str = "context_action";
    /// Probe a target by sending requests of its own (capability `http`), started by the user on a flow.
    pub const ACTIVE_CHECK: &str = "active_check";
    /// The HTML of a panel the plugin lists in its manifest, shown in a sandboxed frame.
    pub const UI_PANEL: &str = "ui_panel";
    /// Every hook the host knows.
    pub const ALL: [&str; 8] = [
        UI_PANEL,
        PASSIVE_CHECK,
        ACTIVE_CHECK,
        PAYLOAD_GENERATE,
        PAYLOAD_PROCESS,
        MESSAGE_EDIT,
        MESSAGE_VIEW,
        CONTEXT_ACTION,
    ];
}

/// The recorded flow a hook looks at.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    /// The raw request, base64.
    pub request: String,
    /// The raw response, base64, when there is one.
    pub response: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Tentative,
    Firm,
    Certain,
}

/// One finding from `passive_check`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Findings with the same key at one origin are one issue seen again.
    pub key: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub detail: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub cwe: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PassiveInput {
    pub flow: Flow,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PassiveOutput {
    #[serde(default)]
    pub findings: Vec<Finding>,
}

/// What an active check is given: the flow the user chose to probe from. Its requests go out through `http`, which
/// asks the scope gate each time.
pub type ActiveInput = PassiveInput;
/// What an active check found: findings, like a passive check's.
pub type ActiveOutput = PassiveOutput;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerateInput {
    /// The most payloads wanted; the host drops any beyond it.
    pub limit: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerateOutput {
    #[serde(default)]
    pub payloads: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessInput {
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessOutput {
    pub payload: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Request,
    Response,
}

/// A raw message, base64.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MessageInput {
    pub direction: Direction,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditOutput {
    /// The message to send instead, base64. `None` leaves it as it is.
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ViewOutput {
    /// The tab's label; `None` if the plugin has nothing to show for this message.
    pub title: Option<String>,
    /// Plain text.
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActionInput {
    /// Which of the plugin's actions was chosen.
    pub action: String,
    pub flow: Flow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActionOutput {
    /// Plain text shown to the user.
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PanelInput {
    /// Which of the plugin's panels is being drawn.
    pub panel: String,
    /// The flow the user has open, if any.
    pub flow: Option<Flow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PanelOutput {
    /// A page of static HTML. It is shown in a frame with no scripts, no network and no access to Bosun (an opaque
    /// origin under the UI's own content security policy), so it can use markup and nothing else: no `<script>`,
    /// no inline `style`, no remote images or links that load. Cut off at 256 KiB.
    pub html: String,
}
