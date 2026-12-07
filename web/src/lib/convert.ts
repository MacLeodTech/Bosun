// "Convert body format": form-urlencoded, JSON and XML, for simple bodies only. Anything that would lose or invent
// information (nesting, attributes, mixed content, non-string types in a form) is refused with a reason, not guessed.

export type BodyFormat = 'form' | 'json' | 'xml';

export const FORMAT_LABEL: Record<BodyFormat, string> = { form: 'form (urlencoded)', json: 'JSON', xml: 'XML' };
const CONTENT_TYPE: Record<BodyFormat, string> = { form: 'application/x-www-form-urlencoded', json: 'application/json', xml: 'application/xml' };

type Fields = [string, string][];
export type Converted = { ok: true; body: string } | { ok: false; reason: string };
const no = (reason: string): Converted => ({ ok: false, reason });

/** Which format a body is, from its Content-Type when that names one, else from its shape. */
export function detectFormat(contentType: string | null, body: string): BodyFormat | null {
  const ct = (contentType ?? '').toLowerCase();
  if (ct.includes('x-www-form-urlencoded')) return 'form';
  if (ct.includes('json')) return 'json';
  if (ct.includes('xml')) return 'xml';
  const t = body.trim();
  if (/^[{[]/.test(t)) return 'json';
  if (/^<\?xml|^<[A-Za-z_]/.test(t)) return 'xml';
  if (/^[^\s=&]*=/.test(t)) return 'form';
  return null;
}

const dec = (s: string): string | null => {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return null; }
};
const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, '+').replace(/[!'()*~]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

function fromForm(body: string): Fields | string {
  const out: Fields = [];
  const t = body.trim();
  if (!t) return 'The body is empty.';
  for (const piece of t.split('&')) {
    if (!piece) continue;
    const i = piece.indexOf('=');
    const k = dec(i < 0 ? piece : piece.slice(0, i));
    const v = i < 0 ? '' : dec(piece.slice(i + 1));
    if (k === null || v === null) return 'A parameter has an invalid percent escape.';
    out.push([k, v]);
  }
  return out;
}

function fromJson(body: string): Fields | string {
  let v: unknown;
  try { v = JSON.parse(body); } catch { return 'The body is not valid JSON.'; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return 'Only a flat JSON object can be converted.';
  const out: Fields = [];
  for (const [k, x] of Object.entries(v)) {
    const items = Array.isArray(x) ? x : [x];
    for (const y of items) {
      if (y !== null && typeof y === 'object') return `"${k}" is nested; only flat values can be converted.`;
      out.push([k, y === null ? '' : String(y)]);
    }
  }
  return out;
}

const unesc = (s: string) => s.replace(/&(lt|gt|amp|quot|apos);/g, (_, n: string) => ({ lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" })[n]!);
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

function fromXml(body: string): Fields | string {
  let t = body.trim().replace(/^<\?xml[^>]*\?>\s*/, '');
  if (/<!|<\?|<!\[CDATA\[/.test(t)) return 'DOCTYPE, comments, CDATA and processing instructions are not converted.';
  const root = /^<([A-Za-z_][\w.-]*)>([\s\S]*)<\/\1>$/.exec(t);
  if (!root) return 'Only one root element with no attributes can be converted.';
  t = root[2]!;
  const out: Fields = [];
  const re = /\s*<([A-Za-z_][\w.-]*)>([^<]*)<\/\1>/gy;
  let at = 0;
  for (let m = re.exec(t); m; m = re.exec(t)) { out.push([m[1]!, unesc(m[2]!)]); at = re.lastIndex; }
  if (t.slice(at).trim() !== '') return 'The XML has attributes, nesting or mixed text; only flat elements can be converted.';
  if (/&(?!(lt|gt|amp|quot|apos);)/.test(t)) return 'The XML has an entity that is not one of the five basic ones.';
  return out;
}

function toForm(f: Fields): Converted {
  return { ok: true, body: f.map(([k, v]) => `${enc(k)}=${enc(v)}`).join('&') };
}
function toJson(f: Fields): Converted {
  const o: Record<string, string | string[]> = Object.create(null) as Record<string, string | string[]>;
  for (const [k, v] of f) {
    const had = o[k];
    o[k] = had === undefined ? v : Array.isArray(had) ? [...had, v] : [had, v];
  }
  return { ok: true, body: JSON.stringify(o, null, 2) };
}
function toXml(f: Fields): Converted {
  for (const [k] of f) if (!NAME.test(k)) return no(`"${k}" is not a valid XML element name.`);
  return { ok: true, body: `<?xml version="1.0" encoding="UTF-8"?>\n<root>\n${f.map(([k, v]) => `  <${k}>${esc(v)}</${k}>`).join('\n')}\n</root>` };
}

export function convertBody(body: string, from: BodyFormat, to: BodyFormat): Converted {
  if (from === to) return no('The body is already in that format.');
  const f = from === 'form' ? fromForm(body) : from === 'json' ? fromJson(body) : fromXml(body);
  if (typeof f === 'string') return no(f);
  return to === 'form' ? toForm(f) : to === 'json' ? toJson(f) : toXml(f);
}

/** Convert the body of a whole raw request and set its Content-Type. Content-Length is left to "Update Content-Length". */
export function convertRequest(text: string, to: BodyFormat): { ok: true; text: string; from: BodyFormat } | { ok: false; reason: string } {
  const m = /\r?\n\r?\n/.exec(text);
  if (!m) return { ok: false, reason: 'The request has no body.' };
  const head = text.slice(0, m.index);
  const body = text.slice(m.index + m[0].length);
  if (!body.trim()) return { ok: false, reason: 'The request has no body.' };
  const nl = /\r\n/.test(head) ? '\r\n' : '\n';
  const lines = head.split(/\r?\n/);
  const ctAt = lines.findIndex((l, i) => i > 0 && /^content-type\s*:/i.test(l));
  const from = detectFormat(ctAt < 0 ? null : lines[ctAt]!.replace(/^[^:]*:/, ''), body);
  if (!from) return { ok: false, reason: 'The body is not form, JSON or XML.' };
  const r = convertBody(body, from, to);
  if (!r.ok) return r;
  const ctLine = `Content-Type: ${CONTENT_TYPE[to]}`;
  if (ctAt < 0) lines.push(ctLine);
  else lines[ctAt] = ctLine;
  return { ok: true, from, text: lines.join(nl) + m[0] + r.body };
}
