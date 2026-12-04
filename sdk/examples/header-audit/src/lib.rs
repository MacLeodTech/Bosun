//! Hook: `passive_check`. Reports a response that carries an `X-Debug` header: a deliberately small rule to show
//! the shape of a check.
use bosun_plugin_sdk::api::{Confidence, Finding, PassiveInput, PassiveOutput, Severity};
use bosun_plugin_sdk::{Hooks, b64, export_plugin, split_message};

struct HeaderAudit;

impl Hooks for HeaderAudit {
    fn passive_check(&self, input: PassiveInput) -> Result<PassiveOutput, String> {
        let Some(response) = input.flow.response else {
            return Ok(PassiveOutput::default());
        };
        let raw = b64::decode(&response);
        let (head, _) = split_message(&raw);
        let head = String::from_utf8_lossy(head).to_ascii_lowercase();
        let findings = head
            .lines()
            .filter(|l| l.starts_with("x-debug:"))
            .map(|l| Finding {
                key: "x-debug".into(),
                title: "Debug header in a response".into(),
                severity: Severity::Low,
                confidence: Confidence::Certain,
                detail: format!("The response carries `{}`.", l.trim()),
                remediation: "Remove debug headers from production responses.".into(),
                cwe: vec![200],
            })
            .take(1)
            .collect();
        Ok(PassiveOutput { findings })
    }
}

export_plugin!(HeaderAudit);
