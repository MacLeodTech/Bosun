// The dock's state: which panels are open and how they are arranged. The tree and every operation on it live in
// layout.ts (pure and tested); this class holds the current tree, remembers it, and keeps the presets.
//
// Stored in the device tier of store.ts (localStorage `bosun.u<id>.workspace.v2`, per user and browser; the payload is
// schema version 2; version 1 is read and rewritten as 2). Anything read back goes through
// `validate`, and a layout that fails it is replaced by Triage rather than trusted.

import {
  activate, addTab, findGroup, group, groupOfTab, groups, LAYOUT_VERSION, moveTab, moveTabDirection, newId, readStored, removeTab, flipPair, pairDir, setPinned, setSizes, split, tab, tabs, validate,
  type Dir, type Node, type Zone,
} from './layout';
import { tick } from 'svelte';
import { wantFocus } from './tabfocus';
import { contextMenu } from './contextmenu.svelte';
import { isPanelId } from './panelids';
import { parsePopout, windowName } from './popout';
import { device, store } from './store';

const NAME = 'workspace';

export type BuiltinPreset = 'triage' | 'triage-stacked' | 'intercept' | 'focus';
export const builtinPresets: { id: BuiltinPreset; label: string; hint: string }[] = [
  { id: 'triage', label: 'Triage', hint: 'History on the left, the open request on the right' },
  { id: 'triage-stacked', label: 'Triage, stacked', hint: 'History on top, the open request below' },
  { id: 'intercept', label: 'Intercept', hint: 'The intercept queue on top, History below' },
  { id: 'focus', label: 'Focus', hint: 'Everything open in one tabbed pane' },
];

function builtin(id: BuiltinPreset, open: string[] = []): Node {
  switch (id) {
    case 'triage':
      return split('row', [group([tab('history')]), group([tab('flow')])], [0.5, 0.5]);
    case 'triage-stacked':
      return split('col', [group([tab('history')]), group([tab('flow')])], [0.45, 0.55]);
    case 'intercept':
      return split('col', [group([tab('intercept')]), split('row', [group([tab('history')]), group([tab('flow')])], [0.5, 0.5])], [0.6, 0.4]);
    case 'focus': {
      const ids = open.length ? open : ['history'];
      return group(ids.map((p) => tab(p)));
    }
  }
}

/** A copy of a layout with fresh node ids, so applying a preset never shares ids with the live tree. */
function reid(n: Node): Node {
  return n.kind === 'group'
    ? { ...n, id: newId('g'), tabs: n.tabs.map((t) => ({ ...t })) }
    : { ...n, id: newId('s'), sizes: [...n.sizes], children: n.children.map(reid) };
}

/** What is read back from storage, before `validate`. */
type Stored = { version?: unknown; root?: unknown; presets?: unknown } | null | undefined;

class Workspace {
  /** Where this window keeps its layout (a device-tier name): the main window and each pop-out have their own. */
  private name: string;
  /** The layout a window starts with when nothing valid is stored. */
  private fallback: () => Node;

  /** null when every panel is closed. */
  root = $state.raw<Node | null>(null);
  /** The group the user last worked in: where a newly opened panel goes. */
  focused = $state('');
  /** A group shown over the whole dock (the others stay mounted underneath). */
  maximized = $state<string | null>(null);
  /** Layouts the user saved, by name. */
  presets = $state.raw<Record<string, Node>>({});
  /** Set when a stored layout was rejected, so the shell can say so. */
  notice = $state('');
  /** Name of the preset applied last, if the layout has not been changed since. */
  applied = $state('');

  private timer: ReturnType<typeof setTimeout> | undefined;

  constructor(name: string = NAME, fallback: () => Node = () => builtin('triage')) {
    this.name = name;
    this.fallback = fallback;
    // The layout is the signed-in user's: loaded when the session binds one, put away when it ends.
    store.onBind((uid) => {
      if (uid === null) {
        this.flush();
        this.root = null;
        this.presets = {};
        this.focused = '';
        this.maximized = null;
      } else this.load();
    });
    // The save is debounced while a divider is dragged; make sure a pending one is not lost on reload or close.
    window.addEventListener('pagehide', () => this.flush());
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') this.flush();
    });
  }

  // ---- reading

  /** Whether a panel has a tab, and whether that tab is the visible one in its group. */
  isOpen(panel: string): boolean {
    return !!this.root && tabs(this.root).some((t) => t.panel === panel);
  }
  isActive(panel: string): boolean {
    return !!this.root && groups(this.root).some((g) => g.tabs.some((t) => t.panel === panel && g.active === t.id));
  }

  // ---- persistence

  private load() {
    let ok = false;
    this.presets = {};
    this.notice = '';
    try {
      const data = device.get(this.name) as Stored;
      if (data !== undefined) {
        const read = readStored(data, isPanelId);
        if (read.root) {
          this.root = read.root;
          ok = true;
          // Written back as the current version.
          if ((data as { version?: unknown } | null)?.version !== LAYOUT_VERSION) this.save();
        } else {
          this.notice = 'The saved layout was not valid, so the default layout is shown.';
          console.warn('bosun: discarded an invalid saved layout');
        }
        this.presets = read.presets;
      }
    } catch {
      // Unreadable storage: start from the default.
    }
    if (!ok) this.root = this.fallback();
    this.focused = (this.root && groups(this.root)[0]?.id) || '';
  }

  private save() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.flush(), 150);
  }

  flush() {
    if (this.timer === undefined) return;
    clearTimeout(this.timer);
    this.timer = undefined;
    // Storage may be full or blocked (set returns false); the layout then lasts until reload.
    device.set(this.name, { version: LAYOUT_VERSION, root: this.root, presets: this.presets });
  }

  private set(root: Node | null, keepApplied = false) {
    this.root = root;
    // A menu opened over the old arrangement would point at tabs that may have moved or gone.
    contextMenu.close(false);
    if (!keepApplied) this.applied = '';
    if (this.maximized && (!root || !findGroup(root, this.maximized))) this.maximized = null;
    if (root && !findGroup(root, this.focused)) this.focused = groups(root)[0]?.id ?? '';
    this.save();
  }

  /** The visible tab of the group the user is working in. */
  activeTabId(): string | null {
    const g = this.root ? findGroup(this.root, this.focused) ?? groups(this.root)[0] : undefined;
    return g?.active ?? null;
  }

  groupCount(): number {
    return this.root ? groups(this.root).length : 0;
  }

  /** Work in the nth group (0-based, in layout order), and put keyboard focus on its tab. */
  focusGroup(n: number) {
    const g = this.root ? groups(this.root)[n] : undefined;
    if (!g) return;
    this.focused = g.id;
    document.getElementById(`tab-${g.active}`)?.focus();
  }

  /** Move the active tab of the focused group one step in a direction (a keyboard way to dock). */
  moveActive(dir: Dir) {
    const id = this.activeTabId();
    if (!id) return;
    // Moved from a focused tab (by the key chord): keep focus on that tab, which may be re-created in its new group.
    const hadFocus = document.activeElement?.id === `tab-${id}`;
    this.moveDirection(id, dir);
    if (hadFocus) {
      wantFocus(id);
      void tick().then(() => document.getElementById(`tab-${id}`)?.focus());
    }
  }

  /**
   * Show a panel at a place: as a tab in `groupId` (centre), or in a new split beside it (an edge), or at the window
   * edge (`groupId` null). If the panel is already open its tab is moved there.
   */
  openAt(panel: string, groupId: string | null, zone: Zone, index?: number) {
    if (!isPanelId(panel)) return;
    const root = this.root;
    if (!root) return this.open(panel);
    const existing = tabs(root).find((t) => t.panel === panel);
    if (existing) {
      this.move(existing.id, groupId, zone, index);
      this.select(existing.id);
      return;
    }
    const target = (groupId && findGroup(root, groupId)) || groups(root)[0];
    if (!target) return this.open(panel);
    let next = addTab(root, tab(panel), target.id);
    if (zone !== 'center' || groupId === null) next = moveTab(next, panel, groupId, zone, index);
    this.set(next);
    const g = groupOfTab(next, panel);
    if (g) this.focused = g.id;
  }

  // ---- panels

  focus(groupId: string) {
    this.focused = groupId;
  }

  /** Show a panel: bring its tab forward if it is open, otherwise add a tab to the focused group. */
  open(panel: string) {
    if (!isPanelId(panel)) return;
    const root = this.root;
    if (!root) {
      const g = group([tab(panel)]);
      this.set(g);
      this.focused = g.id;
      return;
    }
    const existing = tabs(root).find((t) => t.panel === panel);
    if (existing) {
      this.set(activate(root, existing.id), true);
      this.focused = groupOfTab(root, existing.id)?.id ?? this.focused;
      return;
    }
    this.set(addTab(root, tab(panel), this.focused));
  }

  /**
   * Make sure `panel` is on screen without covering `beside`: if it is closed it opens as a split to the right of
   * `beside`, and if it is a hidden tab in the same group as `beside` it is left alone.
   */
  reveal(panel: string, beside: string) {
    const root = this.root;
    if (!root || !isPanelId(panel)) return;
    const mine = tabs(root).find((t) => t.panel === panel);
    const anchor = tabs(root).find((t) => t.panel === beside);
    if (mine) {
      const gm = groupOfTab(root, mine.id);
      if (gm && anchor && groupOfTab(root, anchor.id)?.id === gm.id) return;
      this.set(activate(root, mine.id), true);
      return;
    }
    if (!anchor) return this.open(panel);
    const g = groupOfTab(root, anchor.id)!;
    this.set(moveTab(addTab(root, tab(panel), g.id), panel, g.id, 'right'));
  }

  close(tabId: string) {
    if (!this.root) return;
    this.set(removeTab(this.root, tabId));
  }

  select(tabId: string) {
    if (!this.root) return;
    this.set(activate(this.root, tabId), true);
    const g = groupOfTab(this.root, tabId);
    if (g) this.focused = g.id;
  }

  pin(tabId: string, pinned: boolean) {
    if (!this.root) return;
    const next = setPinned(this.root, tabId, pinned);
    if (next !== this.root) this.set(next, true);
  }

  move(tabId: string, groupId: string | null, zone: Zone, index?: number) {
    if (!this.root) return;
    const next = moveTab(this.root, tabId, groupId, zone, index);
    if (next === this.root) return;
    this.set(next);
    const g = groupOfTab(next, tabId);
    if (g) this.focused = g.id;
  }

  moveDirection(tabId: string, dir: Dir) {
    if (!this.root) return;
    const next = moveTabDirection(this.root, tabId, dir);
    if (next === this.root) return;
    this.set(next);
    const g = groupOfTab(next, tabId);
    if (g) this.focused = g.id;
  }

  resize(splitId: string, sizes: number[]) {
    if (!this.root) return;
    this.set(setSizes(this.root, splitId, sizes), true);
  }

  toggleMaximize(groupId: string) {
    this.maximized = this.maximized === groupId ? null : groupId;
  }

  // ---- presets

  apply(id: BuiltinPreset) {
    const open = this.root ? tabs(this.root).map((t) => t.panel) : [];
    this.set(reid(builtin(id, open)));
    this.applied = id;
  }

  applyUser(name: string) {
    const p = this.presets[name];
    if (!p) return;
    this.set(reid(p));
    this.applied = name;
  }

  /** Flip the focused group's pair between side by side and stacked. Saved with the layout, so it survives a reload. */
  flipPair() {
    if (!this.root) return;
    const id = findGroup(this.root, this.focused)?.id ?? groups(this.root)[0]?.id;
    if (id) this.set(flipPair(this.root, id));
  }

  /** Whether the focused group has a pair to flip, and which way it lies now. */
  pairDir(): 'row' | 'col' | null {
    if (!this.root) return null;
    const id = findGroup(this.root, this.focused)?.id ?? groups(this.root)[0]?.id;
    return id ? pairDir(this.root, id) : null;
  }

  reset() {
    this.set(reid(builtin('triage')));
    this.applied = 'triage';
    this.notice = '';
  }

  saveAs(name: string): boolean {
    const n = name.trim();
    if (!n || n.length > 60 || !this.root) return false;
    this.presets = { ...this.presets, [n]: reid(this.root) };
    this.applied = n;
    this.save();
    return true;
  }

  rename(from: string, to: string): boolean {
    const n = to.trim();
    if (!n || n.length > 60 || !this.presets[from] || (n !== from && this.presets[n])) return false;
    const next: Record<string, Node> = {};
    for (const [k, v] of Object.entries(this.presets)) next[k === from ? n : k] = v;
    this.presets = next;
    this.save();
    return true;
  }

  remove(name: string) {
    const { [name]: _gone, ...rest } = this.presets;
    this.presets = rest;
    this.save();
  }

  /** The user's presets as JSON, to copy or download. */
  exportJson(): string {
    return JSON.stringify({ version: LAYOUT_VERSION, presets: this.presets }, null, 2);
  }

  /** Add presets from JSON made by `exportJson`. Returns how many were added, or an error message. */
  importJson(text: string): { added: number } | { error: string } {
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      return { error: 'That is not valid JSON.' };
    }
    const src = (data as { version?: unknown; presets?: unknown } | null);
    if (!src || (src.version !== 1 && src.version !== LAYOUT_VERSION) || typeof src.presets !== 'object' || src.presets === null) return { error: 'That is not a Bosun layout file.' };
    const next = { ...this.presets };
    let added = 0;
    for (const [name, p] of Object.entries(src.presets as Record<string, unknown>)) {
      const v = validate(p, isPanelId);
      if (v && name.trim() && name.length <= 60) {
        next[name.trim()] = reid(v);
        added++;
      }
    }
    if (!added) return { error: 'No valid layouts were found in that file.' };
    this.presets = next;
    this.save();
    return { added };
  }
}

/** Panels in a pop-out window's stored layout (and forget that layout). Used when a pop-out comes back to the main window. */
export function takeWindow(id: string): string[] {
  const name = windowName(id);
  let panels: string[] = [];
  try {
    const data = device.get(name) as Stored;
    const root = readStored(data, isPanelId).root;
    if (root) panels = tabs(root).map((t) => t.panel);
    device.remove(name);
  } catch {
    // Unreadable: nothing to bring back.
  }
  return panels;
}

/** Create a pop-out window's layout (one panel), before the window opens. */
export function seedWindow(id: string, panel: string): boolean {
  return device.set(windowName(id), { version: LAYOUT_VERSION, root: group([tab(panel)]), presets: {} });
}

/** The pop-out this window is, if it is one. */
export const POPOUT_ID = typeof location === 'undefined' ? null : parsePopout(location.hash);

export const workspace = POPOUT_ID ? new Workspace(windowName(POPOUT_ID), () => group([tab('history')])) : new Workspace();
