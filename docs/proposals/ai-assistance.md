# Proposal: optional AI assistance (WP-86)

Status: built (WP-86): explain, check drafting, test ideas, the call cap and a token cap, and `bosun ai ideas|draft`.
The text below is the original proposal.

## What it would do

Three helpers, each started by a button the user presses, never in the background:

1. **Explain this response.** Summarise a captured response: what the page is, which headers matter, anything odd.
2. **Suggest test ideas.** For a selected request, list things to try (parameters to fuzz, auth cases, likely
   weaknesses), as text.
3. **Draft a check from a finding.** Turn a finding and its evidence into a draft check in the existing check format,
   shown as a diff for the user to edit and save by hand.

Not included: an agent that sends requests on its own, auto-fixing, auto-triage of whole scans, or anything that runs
without a click. Agent mode would need its own proposal.

## Off by default, and bring your own model

- There is no Bosun-hosted model and no default endpoint. Until an admin enters an endpoint and key in settings, the
  buttons are absent and the engine makes no AI-related connection. A test asserts this.
- The endpoint is any OpenAI-compatible or Anthropic-style HTTP API: a local model (Ollama, llama.cpp) or a remote
  service the user pays for. Local keeps everything on the machine.
- The API key is stored like other secrets (encrypted at rest, never returned by the API, never logged).

## What data leaves the machine

Only what the user is shown and approves, per request:

- A **preview step** lists exactly what will be sent (the response body, headers, the finding text) before anything
  leaves. The user can trim it and must press Send.
- Redaction runs first: cookies, `Authorization` headers, session tokens and anything matching the project's secret
  patterns are replaced with placeholders. The preview shows the redacted text.
- Bodies are capped (default 32 KiB) and the cap is shown.
- A **remote endpoint is a disclosure of target data to a third party.** The settings page says so, and the project
  can mark a scope as "never send to a model" (client engagements often forbid it); that scope's data never reaches
  the preview.
- Every call writes an audit entry: who, which endpoint, byte count, a hash of what was sent (not the content).

## Treating model output as untrusted

- Output is plain text or Markdown rendered without raw HTML, in the UI origin's usual strict CSP; links are inert.
- It is never executed. A drafted check is validated by the same parser as a hand-written one and saved only on an
  explicit click.
- Any request the output proposes goes through `bosun_scope::Gate::check` and needs the user's approval, like any
  other outbound request. Target content in the prompt may try to inject instructions; since the model has no tools
  and only returns text, an injection can mislead the reader but cannot act.

## Cost

- **To the user:** zero with a local model. With a remote one, they pay per token. A typical explain call is roughly
  3,000 to 10,000 input tokens and a few hundred output; the UI shows the estimated size before sending.
  A per-project monthly cap on calls or tokens is part of the design.
- **To the project:** no running cost (no hosted service). Build cost is about one L work package: a settings page,
  the preview and redaction layer, three prompts, tests, and the threat-model section. A first slice (the endpoint
  setting, preview, redaction and "explain this response") is about a third of that.

## Tests the work would add

- Nothing is sent, and no connection is attempted, when no endpoint is configured.
- The preview matches the bytes actually sent; redaction removes seeded secrets.
- Scopes marked "never send" are excluded.
- Hostile model output (script tags, a proposed out-of-scope request) is rendered inert or blocked by the gate.
- Audit entries are written; the key never appears in any API response or log.

## Questions for the owner

1. Remote endpoints at all, or local models only for the first release? (Recommended: allow both, remote behind the
   disclosure and the per-scope block.)
2. Which three helpers first? (Recommended: explain, then check drafting; test ideas last.)
3. Is a per-project spend cap wanted in the first slice? (Recommended: yes, a simple call cap.)
