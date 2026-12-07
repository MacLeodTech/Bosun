// The API client. Cookie sessions need the CSRF token on every state-changing request.

import type { Me } from './types';
import type { Transport } from './store';
import type { components } from './api-types';

let csrf: string | null = null;

export function setCsrf(token: string | null) {
  csrf = token;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

async function call<T>(method: Method, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['x-csrf-token'] = csrf;
  const r = await fetch(`/api/v1${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
  });
  if (r.status === 204) return undefined as T;
  const text = await r.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!r.ok) {
    const err = data && typeof data === 'object' && 'error' in data ? String((data as { error: unknown }).error) : '';
    const msg = err || r.statusText || `HTTP ${r.status}`;
    if (r.status === 401) onUnauthorized();
    if (r.status === 423) lockedHandler();
    throw new ApiError(r.status, msg);
  }
  return data as T;
}

/** Called when a request is refused because the open project is encrypted and locked. */
let lockedHandler: () => void = () => {};
export function onLockedDo(f: () => void) {
  lockedHandler = f;
}

let unauthorizedHandler: () => void = () => {};
export function onUnauthorizedDo(f: () => void) {
  unauthorizedHandler = f;
}
function onUnauthorized() {
  unauthorizedHandler();
}

export const api = {
  get: <T>(p: string) => call<T>('GET', p),
  post: <T>(p: string, b?: unknown) => call<T>('POST', p, b ?? {}),
  put: <T>(p: string, b: unknown) => call<T>('PUT', p, b),
  patch: <T>(p: string, b: unknown) => call<T>('PATCH', p, b),
  del: <T>(p: string, b?: unknown) => call<T>('DELETE', p, b),
};

export type CurlParseReply = components['schemas']['CurlParseReply'];
export type CurlRequest = components['schemas']['CurlRequest'];
export type CurlNote = components['schemas']['Note'];

/** Read pasted curl commands into request drafts. Parse only: the server sends nothing and reads no file. */
export const parseCurl = (command: string) => api.post<CurlParseReply>('/tools/curl/parse', { command });

/** The person tier of the preference store: `GET /me/prefs`, `PUT` and `DELETE /me/prefs/{key}` (own account only). */
export const prefsApi: Transport = {
  list: async () => (await api.get<{ prefs: Record<string, unknown> }>('/me/prefs')).prefs ?? {},
  put: async (key, value) => {
    await api.put<void>(`/me/prefs/${encodeURIComponent(key)}`, { value });
  },
  del: async (key) => {
    await api.del<void>(`/me/prefs/${encodeURIComponent(key)}`);
  },
};

/** Send a file as the raw body (a project import). */
export async function upload<T>(path: string, file: File): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json', 'content-type': 'application/octet-stream' };
  if (csrf) headers['x-csrf-token'] = csrf;
  const r = await fetch(`/api/v1${path}`, { method: 'POST', headers, body: file, credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
  const text = await r.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!r.ok) {
    const err = data && typeof data === 'object' && 'error' in data ? String((data as { error: unknown }).error) : '';
    if (r.status === 401) onUnauthorized();
    throw new ApiError(r.status, err || r.statusText || `HTTP ${r.status}`);
  }
  return data as T;
}

/** A password sign-in either gives a session, or asks for a second factor first (no session exists yet). */
export async function login(username: string, password: string): Promise<Me | { pending: string }> {
  const r = await api.post<Me | { second_factor: string; pending: string }>('/auth/login', { username, password });
  if ('pending' in r) return { pending: r.pending };
  setCsrf(r.csrf);
  return r;
}

/** The second step: the pending token and a 6-digit code (or a recovery code). */
export async function loginTotp(pending: string, code: string): Promise<Me> {
  const me = await api.post<Me>('/auth/login/totp', { pending, code });
  setCsrf(me.csrf);
  return me;
}

export async function setup(code: string, username: string, password: string): Promise<Me> {
  const me = await api.post<Me>('/setup', { code, username, password });
  setCsrf(me.csrf);
  return me;
}

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '' && v !== false) u.set(k, String(v));
  }
  const s = u.toString();
  return s ? `?${s}` : '';
}
