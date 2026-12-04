//! Hooks: `message_edit` (adds a header to a request), `message_view` (shows the body's length) and
//! `context_action` (counts a flow's response headers) and `ui_panel` (lists them in a table).
use bosun_plugin_sdk::api::{ActionInput, ActionOutput, Direction, EditOutput, MessageInput, PanelInput, PanelOutput, ViewOutput};
use bosun_plugin_sdk::{Hooks, b64, export_plugin, split_message};

struct MessageTools;

impl Hooks for MessageTools {
    fn message_edit(&self, input: MessageInput) -> Result<EditOutput, String> {
        if input.direction != Direction::Request {
            return Ok(EditOutput { message: None });
        }
        let raw = b64::decode(&input.message);
        let (head, body) = split_message(&raw);
        let mut out = head.to_vec();
        out.extend_from_slice(b"\r\nX-Tested-By: message-tools\r\n\r\n");
        out.extend_from_slice(body);
        Ok(EditOutput {
            message: Some(b64::encode(&out)),
        })
    }

    fn message_view(&self, input: MessageInput) -> Result<ViewOutput, String> {
        let raw = b64::decode(&input.message);
        let (_, body) = split_message(&raw);
        if body.is_empty() {
            return Ok(ViewOutput {
                title: None,
                text: String::new(),
            });
        }
        Ok(ViewOutput {
            title: Some("Body size".into()),
            text: format!("{} bytes", body.len()),
        })
    }

    fn ui_panel(&self, input: PanelInput) -> Result<PanelOutput, String> {
        if input.panel != "headers" {
            return Err(format!("unknown panel {}", input.panel));
        }
        let Some(flow) = input.flow else {
            return Ok(PanelOutput {
                html: "<p>Open a request to see its response headers.</p>".into(),
            });
        };
        let raw = b64::decode(&flow.response.unwrap_or_default());
        let (head, _) = split_message(&raw);
        let rows: String = String::from_utf8_lossy(head)
            .lines()
            .skip(1)
            .map(|l| {
                let (k, v) = l.split_once(':').unwrap_or((l, ""));
                format!("<tr><th>{}</th><td>{}</td></tr>", escape(k), escape(v.trim()))
            })
            .collect();
        Ok(PanelOutput {
            html: format!("<h3>{}</h3><table>{rows}</table>", escape(&flow.path)),
        })
    }

    fn context_action(&self, input: ActionInput) -> Result<ActionOutput, String> {
        if input.action != "count-headers" {
            return Err(format!("unknown action {}", input.action));
        }
        let raw = b64::decode(&input.flow.response.unwrap_or_default());
        let (head, _) = split_message(&raw);
        let n = String::from_utf8_lossy(head).lines().skip(1).count();
        Ok(ActionOutput {
            message: format!("{n} response headers"),
        })
    }
}

/// Everything that came from the target goes through this before it is part of the page.
fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

export_plugin!(MessageTools);
