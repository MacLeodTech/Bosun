// The request switcher: the palette's "requests" mode. It searches by URL, host, method and note. The server does the
// finding (the same `/flows` list History uses, so scope, roles and audit apply); this module builds the queries and
// ranks what comes back, and has no UI in it.

import { fuzzy } from './fuzzy.ts';
import type { FlowSummary } from './types';

/** The palette prefix that selects this mode. */
export const SWITCHER_PREFIX = '~';
export const SWITCHER_LIMIT = 30;
export const SWITCH_DEBOUNCE_MS = 200;

const METHOD = /^(get|post|put|patch|delete|head|options|trace|connect)$/i;

const quote = (w: string) => `"${w.replace(/["\\]/g, '')}"`;

/**
 * The `q=` lines to ask the server, for what was typed. A method word becomes `method:`; the other words are free text
 * (which the server finds in the URL and the rest of the text index); one more line looks for the first word as a host,
 * since a host is the most common thing to type. Empty input asks for the newest requests.
 */
export function switcherQueries(text: string): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const methods = words.filter((w) => METHOD.test(w)).map((w) => w.toLowerCase());
  const rest = words.filter((w) => !METHOD.test(w)).map((w) => w.replace(/["\\]/g, '')).filter(Boolean);
  const m = methods.length ? `method:${[...new Set(methods)].join(',')}` : '';
  if (!rest.length) return [m];
  const lines = [[m, ...rest.map(quote)].filter(Boolean).join(' ')];
  const host = rest[0]!;
  if (/^[a-z0-9.-]+$/i.test(host)) lines.push([m, `host:${host.toLowerCase()}`].filter(Boolean).join(' '));
  return lines;
}

/** What a result row reads, and what is matched against. */
export const flowTarget = (f: FlowSummary) => `${f.scheme}://${f.host}${f.port === (f.scheme === 'https' ? 443 : 80) ? '' : `:${f.port}`}${f.path}`;
export const flowLabel = (f: FlowSummary) => `${f.method} ${flowTarget(f)} ${f.note ?? ''}`.trim();

/** Merge the answers (one flow once), keep the ones that match every word, best first; the server's order breaks ties. */
export function rankFlows(lists: FlowSummary[][], text: string, limit = SWITCHER_LIMIT): { flow: FlowSummary; idx: number[] }[] {
  const seen = new Set<number>();
  const all: FlowSummary[] = [];
  for (const l of lists) for (const f of l) if (!seen.has(f.id)) (seen.add(f.id), all.push(f));
  const words = text.split(/\s+/).filter(Boolean);
  if (!words.length) return all.slice(0, limit).map((flow) => ({ flow, idx: [] }));
  const out: { flow: FlowSummary; score: number; idx: number[]; order: number }[] = [];
  all.forEach((flow, order) => {
    const h = flowLabel(flow);
    let score = 0;
    const idx: number[] = [];
    for (const w of words) {
      const m = fuzzy(w, h);
      if (!m) return;
      score += m.score;
      idx.push(...m.idx);
    }
    out.push({ flow, score, idx, order });
  });
  return out.sort((a, b) => b.score - a.score || a.order - b.order).slice(0, limit).map(({ flow, idx }) => ({ flow, idx }));
}
