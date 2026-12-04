//! Hook: `active_check` (needs the `http` capability). Asks the flow's origin for `/.git/HEAD` and reports it when
//! the answer looks like a Git head: a small probe to show how an active check sends its own requests. The request
//! goes through Bosun's scope gate, so a host outside the scope is refused and the check reports nothing.
use bosun_plugin_sdk::api::{ActiveInput, ActiveOutput, Confidence, Finding, Severity};
use bosun_plugin_sdk::{Hooks, HttpRequest, b64, export_plugin, http_request};

struct ExposedFiles;

impl Hooks for ExposedFiles {
    fn active_check(&self, input: ActiveInput) -> Result<ActiveOutput, String> {
        let f = input.flow;
        let url = format!("{}://{}:{}/.git/HEAD", f.scheme, f.host, f.port);
        let answer = http_request(&HttpRequest {
            method: "GET".into(),
            url: url.clone(),
            headers: vec![],
            body: String::new(),
        })?;
        let body = String::from_utf8_lossy(&b64::decode(&answer.body)).into_owned();
        if answer.status != 200 || !body.starts_with("ref: refs/") {
            return Ok(ActiveOutput::default());
        }
        Ok(ActiveOutput {
            findings: vec![Finding {
                key: "git-head".into(),
                title: "Git repository exposed".into(),
                severity: Severity::Medium,
                confidence: Confidence::Certain,
                detail: format!("`{url}` answers `{}`.", body.lines().next().unwrap_or("")),
                remediation: "Do not deploy the .git directory, or refuse requests for it.".into(),
                cwe: vec![538],
            }],
        })
    }
}

export_plugin!(ExposedFiles);
