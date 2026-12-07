// The navigation rail's layout, as plain data: which groups there are, which panel sits where, what is pinned or hidden.
// Pure functions only (no Svelte, no store), so the tests can drive them. `railprefs.svelte.ts` keeps the state and
// stores it. A stored layout is read over the defaults: unknown panels are dropped, panels added by a later version
// are appended to their default group, so nothing a person did is lost and nothing new is hidden from them.
import { isObj } from './store.ts';

/** The group a panel belongs to by default. `bottom` panels are fixed at the foot of the rail and not customizable. */
export type GroupId = 'capture' | 'test' | 'scan' | 'project' | 'bottom';
export const GROUP_TITLES: Record<Exclude<GroupId, 'bottom'>, string> = { capture: 'Capture', test: 'Test', scan: 'Scan', project: 'Project' };
const DEFAULT_GROUPS = ['capture', 'test', 'scan', 'project'] as const;

export interface CatalogEntry { id: string; group: GroupId }
export interface RailGroup { id: string; title: string; items: string[] }
export interface RailLayout {
  groups: RailGroup[];
  /** Shown first, in this order, above the groups (and not again inside them). */
  pinned: string[];
  hidden: string[];
  hiddenGroups: string[];
}

export const MAX_GROUPS = 12;
export const MAX_TITLE = 32;
const ID_RE = /^[a-z0-9_-]{1,40}$/;

const movable = (catalog: CatalogEntry[]) => catalog.filter((c) => c.group !== 'bottom');

export function defaultLayout(catalog: CatalogEntry[]): RailLayout {
  return {
    groups: DEFAULT_GROUPS.map((g) => ({ id: g, title: GROUP_TITLES[g], items: movable(catalog).filter((c) => c.group === g).map((c) => c.id) })),
    pinned: [],
    hidden: [],
    hiddenGroups: [],
  };
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
const uniq = <T>(xs: T[]): T[] => [...new Set(xs)];

/** Read a stored layout over the defaults. Anything that does not fit falls back to the defaults for that part. */
export function validateLayout(raw: unknown, catalog: CatalogEntry[]): RailLayout {
  const def = defaultLayout(catalog);
  if (!isObj(raw) || raw.v !== 1) return def;
  const known = new Set(movable(catalog).map((c) => c.id));
  const seen = new Set<string>();
  const groups: RailGroup[] = [];
  const gids = new Set<string>();
  for (const g of Array.isArray(raw.groups) ? raw.groups.slice(0, MAX_GROUPS) : []) {
    if (!isObj(g) || typeof g.id !== 'string' || !ID_RE.test(g.id) || gids.has(g.id)) continue;
    const title = typeof g.title === 'string' ? g.title.trim().slice(0, MAX_TITLE) : '';
    if (!title) continue;
    const items: string[] = [];
    for (const id of strings(g.items)) if (known.has(id) && !seen.has(id)) (seen.add(id), items.push(id));
    gids.add(g.id);
    groups.push({ id: g.id, title, items });
  }
  if (!groups.length) return def;
  for (const c of movable(catalog)) {
    if (seen.has(c.id)) continue;
    (groups.find((g) => g.id === c.group) ?? groups[0]!).items.push(c.id);
  }
  return {
    groups,
    pinned: uniq(strings(raw.pinned).filter((id) => known.has(id))),
    hidden: uniq(strings(raw.hidden).filter((id) => known.has(id))),
    hiddenGroups: uniq(strings(raw.hiddenGroups).filter((id) => gids.has(id))),
  };
}

export const serialize = (l: RailLayout) => ({ v: 1, ...l });

// ---- edits (each returns a new layout)

// JSON, not structuredClone: the layout may be a Svelte state proxy, which structuredClone refuses.
const clone = (l: RailLayout): RailLayout => JSON.parse(JSON.stringify(l));
const toggle = (xs: string[], x: string) => (xs.includes(x) ? xs.filter((y) => y !== x) : [...xs, x]);

export function togglePin(l: RailLayout, id: string): RailLayout {
  return { ...clone(l), pinned: toggle(l.pinned, id) };
}
export function toggleHidden(l: RailLayout, id: string): RailLayout {
  return { ...clone(l), hidden: toggle(l.hidden, id) };
}
export function toggleGroupHidden(l: RailLayout, gid: string): RailLayout {
  return { ...clone(l), hiddenGroups: toggle(l.hiddenGroups, gid) };
}

/** Put `id` into group `gid` at `index` (clamped); it leaves wherever it was. */
export function moveItem(l: RailLayout, id: string, gid: string, index: number): RailLayout {
  const n = clone(l);
  const to = n.groups.find((g) => g.id === gid);
  if (!to || !n.groups.some((g) => g.items.includes(id))) return l;
  for (const g of n.groups) g.items = g.items.filter((x) => x !== id);
  to.items.splice(Math.max(0, Math.min(index, to.items.length)), 0, id);
  return n;
}

/** Keyboard move: one place up or down; past the end of a group it enters the next (or previous) one. */
export function nudgeItem(l: RailLayout, id: string, delta: -1 | 1): RailLayout {
  const gi = l.groups.findIndex((g) => g.items.includes(id));
  if (gi < 0) return l;
  const at = l.groups[gi]!.items.indexOf(id);
  const to = at + delta;
  if (to >= 0 && to < l.groups[gi]!.items.length) return moveItem(l, id, l.groups[gi]!.id, to);
  const ng = l.groups[gi + delta];
  if (!ng) return l;
  return moveItem(l, id, ng.id, delta === 1 ? 0 : ng.items.length);
}

/** Move a pinned panel within the pinned list. */
export function nudgePinned(l: RailLayout, id: string, delta: -1 | 1): RailLayout {
  const i = l.pinned.indexOf(id);
  const j = i + delta;
  if (i < 0 || j < 0 || j >= l.pinned.length) return l;
  const n = clone(l);
  [n.pinned[i], n.pinned[j]] = [n.pinned[j]!, n.pinned[i]!];
  return n;
}

export function moveGroup(l: RailLayout, gid: string, delta: -1 | 1): RailLayout {
  const i = l.groups.findIndex((g) => g.id === gid);
  const j = i + delta;
  if (i < 0 || j < 0 || j >= l.groups.length) return l;
  const n = clone(l);
  [n.groups[i], n.groups[j]] = [n.groups[j]!, n.groups[i]!];
  return n;
}

export function addGroup(l: RailLayout, title: string): RailLayout {
  const t = title.trim().slice(0, MAX_TITLE);
  if (!t || l.groups.length >= MAX_GROUPS) return l;
  let id = '';
  do id = `g${Math.random().toString(36).slice(2, 8)}`;
  while (l.groups.some((g) => g.id === id));
  const n = clone(l);
  n.groups.push({ id, title: t, items: [] });
  return n;
}

export function renameGroup(l: RailLayout, gid: string, title: string): RailLayout {
  const t = title.trim().slice(0, MAX_TITLE);
  if (!t) return l;
  const n = clone(l);
  const g = n.groups.find((x) => x.id === gid);
  if (g) g.title = t;
  return n;
}

/** Remove a group; its panels go back to their default group (or the first one left). */
export function removeGroup(l: RailLayout, gid: string, catalog: CatalogEntry[]): RailLayout {
  const n = clone(l);
  const g = n.groups.find((x) => x.id === gid);
  if (!g || n.groups.length < 2) return l;
  n.groups = n.groups.filter((x) => x.id !== gid);
  n.hiddenGroups = n.hiddenGroups.filter((x) => x !== gid);
  for (const id of g.items) {
    const home = catalog.find((c) => c.id === id)?.group;
    (n.groups.find((x) => x.id === home) ?? n.groups[0]!).items.push(id);
  }
  return n;
}

/** What the rail shows, in order: pinned first, then each visible group's visible, unpinned panels. */
export function visibleSections(l: RailLayout): { id: string; title: string; items: string[] }[] {
  const out: { id: string; title: string; items: string[] }[] = [];
  const pinned = l.pinned.filter((id) => !l.hidden.includes(id));
  if (pinned.length) out.push({ id: 'pinned', title: 'Pinned', items: pinned });
  for (const g of l.groups) {
    if (l.hiddenGroups.includes(g.id)) continue;
    const items = g.items.filter((id) => !l.hidden.includes(id) && !l.pinned.includes(id));
    if (items.length) out.push({ id: g.id, title: g.title, items });
  }
  return out;
}
