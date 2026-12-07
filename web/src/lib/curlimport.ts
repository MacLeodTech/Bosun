// A parsed curl command (from POST /tools/curl/parse) as the fields of a Repeater tab. Nothing is sent from here.

import { b64ToBytes, bytesToText, textToBytes, type TextMode } from './bytes.ts';

export interface CurlDraft {
  method: string;
  url: string;
  headers: string[][];
  body_base64: string;
}

export interface TabFields {
  scheme: 'http' | 'https';
  host: string;
  port: number;
  request: string;
  mode: TextMode;
  updateLength: boolean;
}

/** Null when the URL is not an absolute http(s) URL (the server only returns those, but this is the boundary). */
export function draftToTab(d: CurlDraft): TabFields | null {
  const m = /^(https?):\/\/([^/?#]*)([^#]*)/i.exec(d.url);
  if (!m) return null;
  const scheme = m[1]!.toLowerCase() as 'http' | 'https';
  const auth = m[2]!.slice(m[2]!.lastIndexOf('@') + 1);
  const hp = /^(\[[^\]]*\]|[^:]*)(?::(\d*))?$/.exec(auth);
  if (!hp || !hp[1]) return null;
  const host = hp[1];
  const port = hp[2] ? Number(hp[2]) : scheme === 'http' ? 80 : 443;
  if (!(port >= 1 && port <= 65535)) return null;
  let path = m[3] ?? '';
  if (!path.startsWith('/')) path = '/' + path;
  const hostHeader = hp[2] && port !== (scheme === 'http' ? 80 : 443) ? `${host}:${port}` : host;
  const headers = d.headers.filter(([k]) => k?.toLowerCase() !== 'host');
  const head = [`${d.method} ${path} HTTP/1.1`, `Host: ${hostHeader}`, ...headers.map(([k, v]) => `${k}: ${v ?? ''}`)].join('\r\n') + '\r\n\r\n';
  const body = b64ToBytes(d.body_base64);
  const h = textToBytes(head, 'utf8');
  const all = new Uint8Array(h.length + body.length);
  all.set(h);
  all.set(body, h.length);
  const t = bytesToText(all);
  return { scheme, host, port, request: t.text, mode: t.mode, updateLength: body.length > 0 };
}
