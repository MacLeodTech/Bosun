// One registry of things the user can do. The palette, the keyboard shortcuts, the context menus and the help overlay
// are all views onto it, so a new tool registers its commands once and appears in all of them.
//
// A command receives ids only (never message bodies): anything it needs it fetches from the API, where the scope gate,
// the audit log and the role checks apply. `when` is a convenience for hiding what cannot work; it is not the check.

import { historyView } from './historyView.svelte';
import { device, person, store } from './store';
import { canonical, mayFire, matches, parseKeys, validateBindings, type Key, type TargetLike, type UserBindings } from './shortcuts';

export interface Ctx {
  /** The selected flows (or the focused one). */
  flows: number[];
  focus: number | null;
}

export interface Command {
  id: string;
  title: string;
  /** Shown in the palette and the help overlay: "Panels", "Layout", "Request", ... */
  group: string;
  /** The default binding, "Ctrl+K". Leave out for a command that is palette-only. The person's own bindings replace it. */
  keys?: string;
  /** Kept for old callers: a chord with Ctrl, Cmd or Alt now always fires, and a bare key never fires while typing. */
  anywhere?: boolean;
  when?: (c: Ctx) => boolean;
  run: (c: Ctx) => void | Promise<void>;
}

const RECENT = 'recent';
const RECENT_MAX = 12;

function readRecent(): string[] {
  try {
    const v = device.get(RECENT);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, RECENT_MAX) : [];
  } catch {
    return [];
  }
}

export function currentCtx(): Ctx {
  return { flows: historyView.ids, focus: historyView.selectedId };
}

class Commands {
  private list = $state.raw<Command[]>([]);
  /** Ids of the commands used last, newest first. */
  recent = $state<string[]>([]);
  private keyCache = new Map<string, Key | null>();
  /** The person's bindings, as stored (only well-formed specs; ids are checked against the registry when read). */
  private overrides = $state.raw<UserBindings>({});
  /** A key capture is in progress (Settings > Shortcuts): the global shortcuts stand aside. */
  capturing = $state(false);

  constructor() {
    person.subscribe('bindings', (raw) => {
      this.overrides = validateBindings(raw);
    });
    // Palette recents belong to the screen (device tier) of whoever is signed in.
    store.onBind((uid) => {
      this.recent = uid === null ? [] : readRecent();
    });
  }

  get all(): Command[] {
    return this.list;
  }

  /** Add commands (replacing any with the same id). Returns a function that removes them again. */
  register(cmds: Command[]): () => void {
    const ids = new Set(cmds.map((c) => c.id));
    this.list = [...this.list.filter((c) => !ids.has(c.id)), ...cmds];
    return () => {
      this.list = this.list.filter((c) => !ids.has(c.id) || !cmds.includes(c));
    };
  }

  find(id: string): Command | undefined {
    return this.list.find((c) => c.id === id);
  }

  isEnabled(c: Command, ctx: Ctx): boolean {
    return !c.when || c.when(ctx);
  }

  enabled(ctx: Ctx): Command[] {
    return this.list.filter((c) => this.isEnabled(c, ctx));
  }

  async run(id: string, ctx: Ctx = currentCtx()): Promise<boolean> {
    const c = this.find(id);
    if (!c || !this.isEnabled(c, ctx)) return false;
    this.recent = [id, ...this.recent.filter((r) => r !== id)].slice(0, RECENT_MAX);
    device.set(RECENT, this.recent);
    await c.run(ctx);
    return true;
  }

  private parsed(spec: string): Key | null {
    let k = this.keyCache.get(spec);
    if (k === undefined) {
      k = parseKeys(spec);
      this.keyCache.set(spec, k);
    }
    return k;
  }

  /** The bindings in force for a command: the person's, or else its default. */
  keysOf(c: Command): string[] {
    return this.overrides[c.id] ?? (c.keys ? [c.keys] : []);
  }

  defaultKeys(c: Command): string[] {
    return c.keys ? [c.keys] : [];
  }

  /** The first binding, for showing next to a row. */
  keyLabel(c: Command | undefined): string | undefined {
    return c ? this.keysOf(c)[0] : undefined;
  }

  isCustom(c: Command): boolean {
    return c.id in this.overrides;
  }

  /** Replace a command's bindings ([] unbinds it). Setting the defaults again forgets the override. */
  setKeys(id: string, keys: string[]) {
    const c = this.find(id);
    if (!c) return;
    const next = { ...this.overrides };
    const dflt = this.defaultKeys(c);
    if (keys.length === dflt.length && keys.every((k, i) => k === dflt[i])) delete next[id];
    else next[id] = keys;
    this.store(next);
  }

  /** Back to the default binding(s) of one command, or of all of them. */
  reset(id?: string) {
    if (id === undefined) return this.store({});
    const next = { ...this.overrides };
    delete next[id];
    this.store(next);
  }

  private store(next: UserBindings) {
    // Ids that no longer exist are dropped on the way out, so the stored value stays small.
    this.overrides = validateBindings(next, (id) => this.list.some((c) => c.id === id) || id in this.overrides);
    if (Object.keys(this.overrides).length) person.set('bindings', this.overrides);
    else person.remove('bindings');
  }

  /**
   * The enabled command whose shortcut this event is, if any. A chord with Ctrl, Cmd or Alt matches wherever focus
   * is; a bare key matches only when `typing` is false (and, if the target is known, it is not an editor).
   */
  forEvent(e: KeyboardEvent, ctx: Ctx, typing: boolean, target?: TargetLike | null): Command | undefined {
    for (const c of this.list) {
      for (const spec of this.keysOf(c)) {
        const k = this.parsed(spec);
        if (!k || !matches(e, k)) continue;
        if (typing && !mayFire(k, null)) continue;
        if (target !== undefined && !mayFire(k, target)) continue;
        if (this.isEnabled(c, ctx)) return c;
      }
    }
    return undefined;
  }

  /** Every binding in force, for the conflict report. */
  bindings() {
    return this.list.flatMap((c) => this.keysOf(c).map((keys) => ({ id: c.id, keys })));
  }

  canonicalKeys(c: Command): string {
    const k = c.keys ? parseKeys(c.keys) : null;
    return k ? canonical(k) : '';
  }
}

export const commands = new Commands();
