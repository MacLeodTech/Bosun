// The first-run panel and the History context strip share one person-tier value (`firstRun`): whether the panel was
// dismissed, whether this person has fetched the CA certificate, and which strip causes they dismissed. This file is the
// pure part (parse, decide); `firstrun.svelte.ts` holds the state.

export interface FirstRunValue {
  /** The panel was dismissed with "Hide". */
  dismissed: boolean;
  /** The CA certificate was downloaded, or a browser that trusts it was opened, from this UI. */
  ca: boolean;
  /** Strip causes the person dismissed, each with the detail that was current then (a changed detail shows it again). */
  strips: Record<string, string>;
}

export const EMPTY_FIRST_RUN: FirstRunValue = { dismissed: false, ca: false, strips: {} };

export function parseFirstRun(raw: unknown): FirstRunValue {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { ...EMPTY_FIRST_RUN, strips: {} };
  const o = raw as Record<string, unknown>;
  const strips: Record<string, string> = {};
  if (typeof o.strips === 'object' && o.strips !== null && !Array.isArray(o.strips)) {
    for (const [k, v] of Object.entries(o.strips as Record<string, unknown>)) {
      if (typeof v === 'string' && v.length <= 512 && Object.keys(strips).length < 16) strips[k] = v;
    }
  }
  return { dismissed: o.dismissed === true, ca: o.ca === true, strips };
}

export interface SetupState {
  /** At least one request is recorded in the open project. */
  flows: boolean;
  /** The CA is known to be trusted by something: it was downloaded here, or a captured HTTPS request went through. */
  ca: boolean;
}

export const setupComplete = (s: SetupState) => s.flows && s.ca;

/** Show the panel while setup is incomplete and it was not dismissed, or when it was asked for by name. */
export function showFirstRun(v: FirstRunValue, s: SetupState | null, forced: boolean): boolean {
  if (forced) return true;
  if (v.dismissed || s === null) return false;
  return !setupComplete(s);
}

/** Whether a strip cause is hidden: dismissed, and nothing about it has changed since. */
export const stripDismissed = (v: FirstRunValue, cause: string, detail: string) => v.strips[cause] === detail;

export interface ProxyFacts { listen?: string; tools_stopped: boolean; tls_passthrough: string[]; stats?: { client_tls_failures?: number } }
export interface Cause { id: 'stopped' | 'ca' | 'passthrough'; detail: string }

/**
 * What needs fixing, from the proxy's own facts, most urgent first. `trusted` is whether any decrypted HTTPS request has
 * been seen: client handshakes that failed are only a sign of an untrusted CA while none has worked.
 */
export function causes(p: ProxyFacts | null, trusted = false): Cause[] {
  if (!p) return [];
  const out: Cause[] = [];
  if (p.tools_stopped) out.push({ id: 'stopped', detail: 'stopped' });
  if (!trusted && (p.stats?.client_tls_failures ?? 0) > 0) out.push({ id: 'ca', detail: 'untrusted' });
  if (p.tls_passthrough.length) out.push({ id: 'passthrough', detail: [...p.tls_passthrough].sort().join(',') });
  return out;
}

/** Whether a recorded request proves a client trusts the CA: an HTTPS request the proxy decrypted without an error. */
export const provesTrust = (f: { scheme: string; error?: string | null; source: string }) => f.scheme === 'https' && !f.error && f.source === 'proxy';
