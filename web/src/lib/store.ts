// Where preferences live (docs/ui-overhaul-plan.md, section 4a). Three tiers, chosen by what a setting describes:
//
//   person  How someone works, whatever screen they are on (theme, density, bindings, ...). Stored on the server per
//           user (`/me/prefs/{key}`), with a copy in localStorage (`bosun.u<id>.person.<key>`) so the first paint is
//           right before the fetch returns. The server wins once it has answered.
//   device  What depends on the screen (dock layout, pop-outs, palette recents, filter history). localStorage only,
//           under `bosun.u<id>.<name>.v2`, so two accounts in one browser keep separate state.
//   cache   The localStorage copy of the person tier, above.
//
// Rules: every value is read through a validator over defaults that drops what it does not understand (the callers
// own their validators); person values are wrapped as `{v: 1, d: value}` so a later shape change can be told apart;
// server writes are debounced, last write wins per key, retried, and a failure is only logged: a preference is never
// worth an error dialog. Nothing here imports the app: the session binds the user id and hands over a transport.

/** The only keys the server accepts (see `/me/prefs`). */
export const PERSON_KEYS = ['theme', 'density', 'tableDensity', 'uiFontSize', 'editorFontSize', 'prefs', 'bindings', 'rail', 'firstRun', 'historyView'] as const;
export type PersonKey = (typeof PERSON_KEYS)[number];

/** The server refuses a value larger than this. */
export const MAX_VALUE_BYTES = 16 * 1024;
const VERSION = 1;
const DEBOUNCE_MS = 400;
const RETRY_MS = [1000, 4000, 15000, 60000];

/** What talks to the server. Failures reject; the store only logs them. */
export interface Transport {
  list(): Promise<Record<string, unknown>>;
  put(key: string, value: unknown): Promise<void>;
  del(key: string): Promise<void>;
}

/** The part of `Storage` the store uses (so tests can pass a fake). */
export interface Backend {
  readonly length: number;
  key(i: number): string | null;
  getItem(k: string): string | null;
  setItem(k: string, v: string): void;
  removeItem(k: string): void;
}

/** A `Backend` that lives in memory. */
export function memoryBackend(): Backend {
  const m = new Map<string, string>();
  return {
    get length() { return m.size; },
    key: (i) => [...m.keys()][i] ?? null,
    getItem: (k) => m.get(k) ?? null,
    setItem: (k, v) => void m.set(k, v),
    removeItem: (k) => void m.delete(k),
  };
}

// ---- validator helpers (the `pick()` pattern: read over defaults, drop what has the wrong type)

export const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
export const pickEnum = <T extends string>(v: unknown, allowed: readonly T[], dflt: T): T => (allowed.includes(v as T) ? (v as T) : dflt);
export const pickBool = (v: unknown, dflt: boolean): boolean => (typeof v === 'boolean' ? v : dflt);
export const pickNum = (v: unknown, lo: number, hi: number, dflt: number): number =>
  typeof v === 'number' && Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : dflt;

// ---- the keys the app used before this store existed

const LEGACY = {
  prefs: 'bosun.prefs.v1',
  columns: 'bosun.history.columns.v1',
  theme: 'bosun.theme',
  workspace: 'bosun.workspace.v1',
  recent: 'bosun.recent.v1',
  pastQueries: 'bosun.pastQueries.v1',
} as const;
/** The unkeyed theme copy: kept (not migrated away) because it is what the page can read before anyone signs in. */
export const THEME_COPY_KEY = LEGACY.theme;
const LEGACY_DEVICE: [string, string][] = [
  [LEGACY.workspace, 'workspace'],
  [LEGACY.recent, 'recent'],
  [LEGACY.pastQueries, 'pastQueries'],
];
const LEGACY_WINDOW = /^bosun\.window\.([A-Za-z0-9_-]{4,40})\.v1$/;

const wrap = (d: unknown) => ({ v: VERSION, d });
/** The value inside an envelope, or undefined if this is not one of ours (or from another version). */
function unwrap(raw: unknown): unknown {
  return isObj(raw) && raw.v === VERSION && 'd' in raw ? raw.d : undefined;
}
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const isKey = (k: string): k is PersonKey => (PERSON_KEYS as readonly string[]).includes(k);

function parse(s: string | null): unknown {
  if (s === null) return undefined;
  try {
    return JSON.parse(s);
  } catch {
    return undefined;
  }
}

interface Options {
  backend?: Backend | null;
  /** Debounce and retry timing, replaceable in tests. */
  debounceMs?: number;
  retryMs?: number[];
  log?: (msg: string, err?: unknown) => void;
}

export class Store {
  private backend: Backend | null;
  private debounceMs: number;
  private retryMs: number[];
  private log: (msg: string, err?: unknown) => void;
  private _uid: number | null = null;
  private transport: Transport | null = null;
  private values = new Map<PersonKey, unknown>();
  private subs = new Map<PersonKey, Set<(raw: unknown) => void>>();
  private binders = new Set<(uid: number | null) => void>();
  /** Keys whose latest value has not reached the server (kept in storage too, so a reload does not lose them). */
  private dirty = new Map<PersonKey, { seq: number; remove: boolean }>();
  private inflight = new Set<PersonKey>();
  private attempts = new Map<PersonKey, number>();
  private seq = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private frozen = false;

  constructor(o: Options = {}) {
    this.backend = o.backend === undefined ? defaultBackend() : o.backend;
    this.debounceMs = o.debounceMs ?? DEBOUNCE_MS;
    this.retryMs = o.retryMs ?? RETRY_MS;
    this.log = o.log ?? ((m, e) => console.debug(`bosun: ${m}`, e ?? ''));
    if (typeof window !== 'undefined') {
      // A change made in another window (a pop-out, say) shows here too.
      window.addEventListener('storage', (e) => {
        if (e.key) this.onStorage(e.key, e.newValue);
      });
    }
  }

  get uid(): number | null {
    return this._uid;
  }

  // ---- binding to the signed-in user

  /** The session calls this once it knows who is signed in. Reads the cache and device state now, the server soon. */
  bind(uid: number, transport: Transport): Promise<void> {
    if (this._uid === uid) {
      this.transport = transport;
      return this.sync();
    }
    if (this._uid !== null) this.unbind();
    this._uid = uid;
    this.transport = transport;
    this.frozen = false;
    this.migrateDevice();
    for (const k of PERSON_KEYS) {
      const v = unwrap(parse(this.backend?.getItem(this.cacheKey(k)) ?? null));
      if (v !== undefined) this.values.set(k, v);
    }
    const pending = parse(this.backend?.getItem(this.pendingKey()) ?? null);
    if (Array.isArray(pending)) for (const k of pending) if (typeof k === 'string' && isKey(k)) this.dirty.set(k, { seq: ++this.seq, remove: !this.values.has(k) });
    for (const b of this.binders) b(uid);
    for (const k of PERSON_KEYS) this.notify(k);
    return this.sync();
  }

  /** Sign-out: stop writing, drop what was loaded. (Device state is flushed by its owners first, see `onBind`.) */
  unbind() {
    if (this._uid === null) return;
    for (const b of this.binders) b(null);
    void this.flush(); // Sends what is waiting before the session goes; whatever fails stays in the pending list.
    clearTimeout(this.timer);
    this.timer = undefined;
    this._uid = null;
    this.transport = null;
    this.values.clear();
    this.dirty.clear();
    this.attempts.clear();
    for (const k of PERSON_KEYS) this.notify(k);
  }

  /** Called with the user id on sign-in and with null on sign-out (the old user is still current while it runs). */
  onBind(fn: (uid: number | null) => void): () => void {
    this.binders.add(fn);
    if (this._uid !== null) fn(this._uid);
    return () => this.binders.delete(fn);
  }

  // ---- person tier

  readonly person = {
    /** `fn` gets the stored value (unvalidated; undefined when there is none) now if signed in, and on every change. */
    subscribe: (key: PersonKey, fn: (raw: unknown) => void): (() => void) => {
      let s = this.subs.get(key);
      if (!s) this.subs.set(key, (s = new Set()));
      s.add(fn);
      if (this._uid !== null) fn(this.values.get(key));
      return () => s.delete(fn);
    },
    get: (key: PersonKey): unknown => this.values.get(key),
    /** Remember `value` (cache now, server soon). Ignored before sign-in. */
    set: (key: PersonKey, value: unknown) => {
      if (this._uid === null || this.frozen || !isKey(key)) return;
      this.values.set(key, value);
      this.cacheWrite(key, value);
      this.markDirty(key, false);
    },
    /** Forget `value` everywhere (the default applies again). */
    remove: (key: PersonKey) => {
      if (this._uid === null || this.frozen || !isKey(key)) return;
      this.values.delete(key);
      this.backend?.removeItem(this.cacheKey(key));
      this.markDirty(key, true);
    },
  };

  /** Send what is waiting to the server now. Resolves when the attempt is over (it may have failed). */
  async flush(): Promise<void> {
    clearTimeout(this.timer);
    this.timer = undefined;
    const t = this.transport;
    const uid = this._uid;
    if (!t || uid === null) return;
    await Promise.all(
      [...this.dirty].map(async ([key, d]) => {
        if (this.inflight.has(key)) return;
        this.inflight.add(key);
        try {
          if (d.remove) await t.del(key);
          else {
            const body = wrap(this.values.get(key));
            if (JSON.stringify(body).length > MAX_VALUE_BYTES) {
              this.log(`preference ${key} is too large to sync; kept on this device`);
            } else await t.put(key, body);
          }
          if (this._uid === uid) {
            this.attempts.delete(key);
            if (this.dirty.get(key)?.seq === d.seq) {
              this.dirty.delete(key);
              this.persistPending();
            } else this.schedule(this.debounceMs);
          }
        } catch (e) {
          this.log(`could not save preference ${key}`, e);
          if (this._uid === uid) {
            const n = (this.attempts.get(key) ?? 0) + 1;
            this.attempts.set(key, n);
            // Keeps trying with growing gaps; after the last, the next change or sign-in tries again.
            if (n <= this.retryMs.length) this.schedule(this.retryMs[n - 1]!);
          }
        } finally {
          this.inflight.delete(key);
        }
      }),
    );
  }

  /** Fetch what the server has and reconcile (the server wins, except for keys with a change still waiting). */
  private async sync(attempt = 0): Promise<void> {
    const t = this.transport;
    const uid = this._uid;
    if (!t || uid === null) return;
    let all: Record<string, unknown>;
    try {
      all = await t.list();
    } catch (e) {
      this.log('could not load preferences from the server', e);
      if (attempt < this.retryMs.length) {
        const t = setTimeout(() => void this.sync(attempt + 1), this.retryMs[attempt]);
        (t as { unref?: () => void }).unref?.();
      }
      return;
    }
    if (this._uid !== uid) return;
    const serverEmpty = Object.keys(all).length === 0;
    for (const k of PERSON_KEYS) {
      if (this.dirty.has(k)) continue;
      if (k in all) {
        const v = unwrap(all[k]);
        if (v !== undefined && !same(v, this.values.get(k))) {
          this.values.set(k, v);
          this.cacheWrite(k, v);
          this.notify(k);
        }
      } else if (this.values.has(k)) {
        // The cache has what the server lacks (an earlier write never landed): send it.
        this.markDirty(k, false);
      }
    }
    this.migratePerson(serverEmpty);
    await this.flush();
  }

  // ---- device tier

  readonly device = {
    key: (name: string): string => `bosun.u${this._uid}.${name}.v2`,
    /** The stored JSON for `name`, or undefined (nothing stored, unreadable, or nobody signed in). */
    get: (name: string): unknown => (this._uid === null ? undefined : parse(this.backend?.getItem(this.device.key(name)) ?? null)),
    set: (name: string, value: unknown): boolean => {
      if (this._uid === null || this.frozen || !this.backend) return false;
      try {
        this.backend.setItem(this.device.key(name), JSON.stringify(value));
        return true;
      } catch {
        return false; // Storage may be full or blocked: the state then lasts until reload.
      }
    },
    remove: (name: string) => {
      if (this._uid !== null) this.backend?.removeItem(this.device.key(name));
    },
    /** Names of the stored device values that start with `prefix`. */
    names: (prefix: string): string[] => {
      const b = this.backend;
      if (this._uid === null || !b) return [];
      const head = `bosun.u${this._uid}.`;
      const out: string[] = [];
      for (let i = 0; i < b.length; i++) {
        const k = b.key(i) ?? '';
        if (k.startsWith(head) && k.endsWith('.v2')) {
          const n = k.slice(head.length, -3);
          if (n.startsWith(prefix)) out.push(n);
        }
      }
      return out;
    },
  };

  /**
   * "Reset interface": forget this user's device state (layout, pop-outs, recents, history). Person settings stay.
   * Later writes are ignored so a page that is about to reload cannot write the old state back.
   */
  resetDevice() {
    const b = this.backend;
    if (this._uid === null || !b) return;
    const head = `bosun.u${this._uid}.`;
    const doomed: string[] = [];
    for (let i = 0; i < b.length; i++) {
      const k = b.key(i) ?? '';
      if (k.startsWith(head) && k.endsWith('.v2')) doomed.push(k);
    }
    for (const k of doomed) b.removeItem(k);
    this.frozen = true;
  }

  // ---- internals

  private cacheKey = (k: PersonKey) => `bosun.u${this._uid}.person.${k}`;
  private pendingKey = () => `bosun.u${this._uid}.pending`;

  private cacheWrite(k: PersonKey, v: unknown) {
    try {
      this.backend?.setItem(this.cacheKey(k), JSON.stringify(wrap(v)));
    } catch {
      // The cache is only a convenience.
    }
  }

  private notify(k: PersonKey) {
    const v = this.values.get(k);
    for (const f of this.subs.get(k) ?? []) {
      try {
        f(v);
      } catch (e) {
        this.log(`a subscriber to ${k} failed`, e);
      }
    }
  }

  private markDirty(k: PersonKey, remove: boolean) {
    this.dirty.set(k, { seq: ++this.seq, remove });
    this.attempts.delete(k);
    this.persistPending();
    this.schedule(this.debounceMs);
  }

  private schedule(ms: number) {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => void this.flush(), ms);
    (this.timer as { unref?: () => void }).unref?.(); // never keeps a process (a test run) alive
  }

  private persistPending() {
    try {
      if (this.dirty.size) this.backend?.setItem(this.pendingKey(), JSON.stringify([...this.dirty.keys()]));
      else this.backend?.removeItem(this.pendingKey());
    } catch {
      // Ignore.
    }
  }

  /** The `storage` event: another window changed a cached person value. */
  onStorage(key: string, newValue: string | null) {
    if (this._uid === null) return;
    const head = `bosun.u${this._uid}.person.`;
    if (!key.startsWith(head)) return;
    const k = key.slice(head.length);
    if (!isKey(k)) return;
    const v = unwrap(parse(newValue));
    if (v === undefined) this.values.delete(k);
    else if (same(v, this.values.get(k))) return;
    else this.values.set(k, v);
    this.notify(k);
  }

  /** Device state of the pre-store versions (global keys): the first user to sign in claims it. */
  private migrateDevice() {
    const b = this.backend;
    if (!b) return;
    const moves: [string, string][] = [...LEGACY_DEVICE];
    for (let i = 0; i < b.length; i++) {
      const m = LEGACY_WINDOW.exec(b.key(i) ?? '');
      if (m) moves.push([b.key(i)!, `window.${m[1]}`]);
    }
    for (const [from, name] of moves) {
      const raw = b.getItem(from);
      if (raw === null) continue;
      try {
        if (b.getItem(this.device.key(name)) === null) b.setItem(this.device.key(name), raw);
        b.removeItem(from);
      } catch {
        // Leave the old key where it is; it is tried again next time.
      }
    }
  }

  /** Person state of the pre-store versions: uploaded when the server has nothing for this user. */
  private migratePerson(serverEmpty: boolean) {
    const b = this.backend;
    if (!b) return;
    if (serverEmpty) {
      const prefs = parse(b.getItem(LEGACY.prefs));
      if (isObj(prefs) && !this.values.has('prefs')) this.person.set('prefs', prefs);
      const cols = parse(b.getItem(LEGACY.columns));
      if (Array.isArray(cols) && !this.values.has('historyView')) this.person.set('historyView', { cols });
      const theme = b.getItem(LEGACY.theme);
      if ((theme === 'dark' || theme === 'light' || theme === 'system') && !this.values.has('theme')) this.person.set('theme', theme);
    }
    // Either way they are done with: the server (or the user's own earlier choices) is the truth now.
    b.removeItem(LEGACY.prefs);
    b.removeItem(LEGACY.columns);
    if (serverEmpty) for (const k of ['prefs', 'historyView', 'theme'] as const) this.notify(k);
  }
}

function defaultBackend(): Backend | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
}

export const store = new Store();
export const { person, device } = store;
