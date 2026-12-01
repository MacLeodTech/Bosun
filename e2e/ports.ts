// Fixed local ports, overridable when something else already uses them.
const port = (name: string, fallback: number) => Number(process.env[name] ?? fallback);

export const UI_PORT = port('BOSUN_E2E_UI_PORT', 18090);
export const PROXY_PORT = port('BOSUN_E2E_PROXY_PORT', 18080);
export const TARGET_PORT = port('BOSUN_E2E_TARGET_PORT', 18099);

// The out-of-band tests: the planted-vulnerability testbed (its blind SSRF connects to Lookout's HTTP listener),
// Lookout itself, and a second engine that has no browser (the spider test for the "no browser" answer).
export const TESTBED_PORT = port('BOSUN_E2E_TESTBED_PORT', 18098);
export const LOOKOUT_API_PORT = port('BOSUN_E2E_LOOKOUT_API_PORT', 18190);
export const LOOKOUT_HTTP_PORT = port('BOSUN_E2E_LOOKOUT_HTTP_PORT', 18180);
export const LOOKOUT_DNS_PORT = port('BOSUN_E2E_LOOKOUT_DNS_PORT', 18153);
export const LOOKOUT_SMTP_PORT = port('BOSUN_E2E_LOOKOUT_SMTP_PORT', 18125);
export const TRACKER_PORT = port('BOSUN_E2E_TRACKER_PORT', 18097);
export const BARE_UI_PORT = port('BOSUN_E2E_BARE_UI_PORT', 18091);
export const BARE_PROXY_PORT = port('BOSUN_E2E_BARE_PROXY_PORT', 18081);
