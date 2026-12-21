import type { components } from './api-types';

type SessionSpec = components['schemas']['SessionSpec'];

/**
 * The `session` of a scan or crawl that signs in with a typed login request (cookies kept). When both `tokenUrl` and
 * `tokenPattern` are given, the login page is read first and the pattern's first capture group goes into the login
 * body where it says `{{token}}`, `{{token|url}}` or `{{token|json}}`.
 */
export function loginSession(url: string, body: string, tokenUrl = '', tokenPattern = ''): SessionSpec {
  const spec: SessionSpec = { login: { url: url.trim(), body }, capture: { kind: 'cookies' } };
  if (tokenUrl.trim() && tokenPattern.trim()) {
    spec.prefetch = { request: { url: tokenUrl.trim() }, pattern: tokenPattern };
  }
  return spec;
}
