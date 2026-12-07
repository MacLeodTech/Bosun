// The query string of a request line as a list of parameters, and back, without touching bytes the tester did not edit.
//
// Rules (tested in tests/params.test.ts):
//  - The target is split at the first `#` (fragment, kept verbatim) and then at the first `?`.
//  - The query is split on every `&`. Each piece is kept as the raw text it was: order, duplicates, empty pieces
//    (`a&&b`, a trailing `&`), `+` against `%20`, invalid or lower-case percent escapes and non-ASCII bytes all survive.
//  - A piece is `name=value` split at its first `=`; a piece with no `=` has no value (`a` is not `a=`).
//  - Serialising joins the enabled pieces with `&`. A disabled piece stays in the list (and in the UI) but is left out
//    of the target. With nothing enabled the `?` goes too, unless the original query was exactly `?` (one empty piece).

export interface Param {
  /** The text of this piece exactly as it is in the URL (name, `=` and value). */
  raw: string;
  enabled: boolean;
}

export interface Target {
  /** Everything before the `?` (or before the `#` when there is no query). */
  path: string;
  params: Param[];
  /** The fragment with its `#`, or an empty string. */
  fragment: string;
}

export function parseTarget(target: string): Target {
  const h = target.indexOf('#');
  const fragment = h < 0 ? '' : target.slice(h);
  const before = h < 0 ? target : target.slice(0, h);
  const q = before.indexOf('?');
  if (q < 0) return { path: before, params: [], fragment };
  return { path: before.slice(0, q), params: before.slice(q + 1).split('&').map((raw) => ({ raw, enabled: true })), fragment };
}

export function serialiseTarget(t: Target): string {
  if (!t.params.length) return t.path + t.fragment;
  const on = t.params.filter((p) => p.enabled);
  if (!on.length) return t.path + t.fragment;
  return `${t.path}?${on.map((p) => p.raw).join('&')}${t.fragment}`;
}

/** Name and value of a piece, both raw. `value` is null when there is no `=`. */
export function splitParam(raw: string): { name: string; value: string | null } {
  const i = raw.indexOf('=');
  return i < 0 ? { name: raw, value: null } : { name: raw.slice(0, i), value: raw.slice(i + 1) };
}

export function joinParam(name: string, value: string | null): string {
  return value === null ? name : `${name}=${value}`;
}

/** For display only: `+` as a space and valid `%XX` escapes decoded as UTF-8; anything invalid is shown as written. */
export function decodeForDisplay(s: string): string {
  const plus = s.replace(/\+/g, ' ');
  try {
    return decodeURIComponent(plus);
  } catch {
    return plus.replace(/(?:%[0-9a-fA-F]{2})+/g, (m) => {
      try { return decodeURIComponent(m); } catch { return m; }
    });
  }
}

// ---- the request line inside a raw request

export interface RequestLine { method: string; target: string; version: string; start: number; end: number }

/** The first line of a raw request as `METHOD target VERSION`, or null when it is not in that shape. */
export function requestLine(request: string): RequestLine | null {
  const m = /^([^\r\n]*)/.exec(request);
  const line = m?.[1] ?? '';
  const a = line.indexOf(' ');
  const b = line.lastIndexOf(' ');
  if (a <= 0 || b <= a) return null;
  const target = line.slice(a + 1, b);
  if (!target || /\s/.test(target) || b === line.length - 1) return null;
  return { method: line.slice(0, a), target, version: line.slice(b + 1), start: a + 1, end: b };
}

/** The request with only its target replaced. */
export function withTarget(request: string, target: string): string {
  const l = requestLine(request);
  return l ? request.slice(0, l.start) + target + request.slice(l.end) : request;
}

/**
 * The parameter list kept beside a request. Disabled parameters are not in the request, so they live here. When the
 * request line is edited by hand (its target no longer equals `sig`) the list is read again from it.
 */
export interface ParamState { params: Param[]; sig: string }

export function reconcile(request: string, state: ParamState | undefined): { target: Target; params: Param[] } | null {
  const l = requestLine(request);
  if (!l) return null;
  const parsed = parseTarget(l.target);
  if (state && state.sig === l.target) return { target: parsed, params: state.params };
  return { target: parsed, params: parsed.params };
}

/** Apply a new parameter list: the new request text and the state that goes with it. */
export function applyParams(request: string, target: Target, params: Param[]): { request: string; state: ParamState } | null {
  if (!requestLine(request)) return null;
  const next = serialiseTarget({ ...target, params });
  return { request: withTarget(request, next), state: { params, sig: next } };
}
