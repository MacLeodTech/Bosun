// Keyboard shortcuts as data: parse "Ctrl+Shift+S", match a KeyboardEvent against it, show it, and report conflicts
// (two commands on one key, or a key the browser or the desktop shell keeps for itself).

export interface Key { ctrl: boolean; shift: boolean; alt: boolean; key: string }

const ALIASES: Record<string, string> = { esc: 'escape', del: 'delete', return: 'enter', space: ' ', up: 'arrowup', down: 'arrowdown', left: 'arrowleft', right: 'arrowright' };

/** "Ctrl+Shift+S" to a Key; null when it has no key or an unknown modifier. Ctrl also stands for Cmd. */
export function parseKeys(spec: string): Key | null {
  const parts = spec.split('+').map((p) => p.trim());
  // A literal "+" key is written "Ctrl++": the split leaves an empty last part.
  const last = spec.endsWith('++') ? '+' : parts[parts.length - 1]!;
  const mods = spec.endsWith('++') ? parts.slice(0, -2) : parts.slice(0, -1);
  const k: Key = { ctrl: false, shift: false, alt: false, key: '' };
  for (const m of mods) {
    const l = m.toLowerCase();
    if (l === 'ctrl' || l === 'cmd' || l === 'meta') k.ctrl = true;
    else if (l === 'shift') k.shift = true;
    else if (l === 'alt' || l === 'option') k.alt = true;
    else return null;
  }
  if (!last) return null;
  const l = last.toLowerCase();
  k.key = ALIASES[l] ?? l;
  return k;
}

export const canonical = (k: Key) => [k.ctrl ? 'ctrl' : '', k.alt ? 'alt' : '', k.shift ? 'shift' : '', k.key].filter(Boolean).join('+');

interface KeyEventLike { key: string; code?: string; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean; altKey: boolean }

/** Whether an event is exactly this key and these modifiers. Digits also match by physical key, for Alt+1 on a Mac. */
export function matches(e: KeyEventLike, k: Key): boolean {
  if ((e.ctrlKey || e.metaKey) !== k.ctrl || e.shiftKey !== k.shift || e.altKey !== k.alt) return false;
  if (e.key.toLowerCase() === k.key) return true;
  if (/^[0-9]$/.test(k.key)) return e.code === `Digit${k.key}`;
  // With Alt held a Mac types another character (Option+H is a dot), so a letter also matches by physical key.
  return k.alt && /^[a-z]$/.test(k.key) && e.code === `Key${k.key.toUpperCase()}`;
}

/** What to show for a spec, e.g. "Ctrl+Shift+S". */
export function format(spec: string): string {
  return spec.replace(/\bArrow(Up|Down|Left|Right)\b/g, (_, d: string) => ({ Up: '↑', Down: '↓', Left: '←', Right: '→' })[d]!);
}

export type Platform = 'mac' | 'other';

/** The platform this page runs on (for the chords the operating system keeps). */
export function detectPlatform(nav: { platform?: string; userAgent?: string } | undefined = typeof navigator === 'undefined' ? undefined : navigator): Platform {
  return /mac|iphone|ipad/i.test(nav?.platform || nav?.userAgent || '') ? 'mac' : 'other';
}

/** Keys that a browser (or the desktop webview) handles before the page sees them, and what they do: binding one is refused. */
export const RESERVED: Record<string, string> = {
  'ctrl+t': 'new browser tab', 'ctrl+w': 'close browser tab', 'ctrl+n': 'new browser window', 'ctrl+shift+n': 'new private window',
  'ctrl+shift+t': 'reopen closed tab', 'ctrl+shift+w': 'close browser window', 'ctrl+tab': 'next browser tab', 'ctrl+l': 'address bar',
  'ctrl+shift+i': 'developer tools', 'ctrl+shift+j': 'developer console', 'ctrl+shift+c': 'inspect element', 'f5': 'reload', 'f11': 'full screen',
  'f12': 'developer tools', 'ctrl+q': 'quit browser', 'alt+arrowleft': 'browser back', 'alt+arrowright': 'browser forward', 'alt+f4': 'close window',
};

/**
 * On macOS the app menu and the system take these Cmd chords (Cmd also reads as Ctrl here), so the page never sees
 * them: Cmd+H hide, Cmd+M minimise, Cmd+Q quit, Cmd+, preferences, Cmd+Space Spotlight, Cmd+` next window.
 */
export const RESERVED_MAC: Record<string, string> = {
  'ctrl+h': 'hide the app (macOS)', 'ctrl+m': 'minimise the window (macOS)', 'ctrl+q': 'quit the app (macOS)', 'ctrl+,': 'app preferences (macOS)',
  'ctrl+ ': 'Spotlight (macOS)', 'ctrl+`': 'next window of the app (macOS)', 'ctrl+shift+3': 'screenshot (macOS)', 'ctrl+shift+4': 'screenshot (macOS)',
  'ctrl+shift+5': 'screenshot (macOS)', 'ctrl+alt+escape': 'force quit (macOS)', 'ctrl+alt+d': 'show or hide the Dock (macOS)',
};

/**
 * Chords a browser uses but a page can take over with preventDefault, and that the desktop app does not use at all.
 * Binding one works, with a warning: it hides the browser's own action while the page has focus.
 */
export const BROWSER_ONLY: Record<string, string> = {
  'ctrl+p': 'print', 'ctrl+s': 'save page', 'ctrl+f': 'find in page', 'ctrl+d': 'bookmark', 'ctrl+h': 'browser history', 'ctrl+r': 'reload',
  'ctrl+shift+r': 'hard reload', 'ctrl+g': 'find next', 'ctrl+u': 'view source', 'ctrl+o': 'open file', 'ctrl+j': 'downloads',
  'ctrl+shift+delete': 'clear browsing data', 'ctrl+e': 'search bar', 'ctrl+a': 'select all', 'ctrl+c': 'copy',
  'ctrl+v': 'paste', 'ctrl+x': 'cut', 'ctrl+z': 'undo', 'ctrl+y': 'redo', 'alt+d': 'address bar', 'alt+home': 'home page', 'f1': 'help', 'f3': 'find next',
  'alt+f': 'browser menu', 'alt+e': 'browser menu', 'ctrl+shift+b': 'bookmarks bar', 'ctrl+shift+o': 'bookmarks', 'ctrl+0': 'reset zoom',
};

export type Severity = 'blocked' | 'browser';

/** What keeps this key (a canonical spec), if anything: `blocked` never reaches the page, `browser` can be taken over. */
export function reservedFor(canon: string, platform: Platform = detectPlatform()): { severity: Severity; why: string } | null {
  const hard = (platform === 'mac' ? RESERVED_MAC[canon] : undefined) ?? RESERVED[canon];
  if (hard) return { severity: 'blocked', why: hard };
  const soft = BROWSER_ONLY[canon];
  return soft ? { severity: 'browser', why: soft } : null;
}

/** Whether a spec such as "Ctrl+P" is held by the browser or system. */
export function isReserved(spec: string, platform: Platform = detectPlatform()): boolean {
  const k = parseKeys(spec);
  return !!k && reservedFor(canonical(k), platform) !== null;
}

/** A chord with Ctrl, Cmd or Alt (or a function key) is safe to take while typing; a bare key or Shift+key is a character. */
export function hasModifier(k: Key): boolean {
  return k.ctrl || k.alt || /^f([1-9]|1[0-2])$/.test(k.key);
}

// ---- which events a binding may take

/** The part of an event target that the editable test looks at (so tests can pass a fake). */
export interface TargetLike { tagName?: string; isContentEditable?: boolean; closest?: (sel: string) => unknown }

const EDITOR_SELECTOR = 'input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role="textbox"], .cm-editor, .CodeMirror, .monaco-editor';

/** Whether a key pressed on this target is going into a text field or editor. */
export function isEditable(t: TargetLike | null | undefined): boolean {
  if (!t) return false;
  const tag = (t.tagName ?? '').toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || t.isContentEditable) return true;
  try {
    return !!t.closest?.(EDITOR_SELECTOR);
  } catch {
    return false;
  }
}

/** The real target of an event, looking through shadow roots (the raw editor lives in one). */
export function eventTarget(e: { composedPath?: () => unknown[]; target?: unknown }): TargetLike | null {
  return ((e.composedPath?.()[0] ?? e.target) as TargetLike | null) ?? null;
}

/** May a binding fire for an event on this target? Chords with a modifier always; a bare key only outside editors. */
export function mayFire(k: Key, target: TargetLike | null | undefined): boolean {
  return hasModifier(k) || !isEditable(target);
}

// ---- capturing a chord

const MODIFIER_KEYS = new Set(['control', 'shift', 'alt', 'meta', 'altgraph', 'os', 'capslock', 'dead', 'process', 'unidentified']);
const NAMES: Record<string, string> = { ' ': 'Space', arrowup: 'ArrowUp', arrowdown: 'ArrowDown', arrowleft: 'ArrowLeft', arrowright: 'ArrowRight' };

/** The spec for a key press ("Ctrl+Shift+S"), or null while only modifiers are down. */
export function eventToSpec(e: KeyEventLike): string | null {
  let key = e.key;
  if (!key || MODIFIER_KEYS.has(key.toLowerCase())) return null;
  // Alt (Option) can change the character, so name the physical key.
  if (e.altKey && /^Key[A-Z]$/.test(e.code ?? '')) key = e.code!.slice(3);
  else if (e.altKey && /^Digit[0-9]$/.test(e.code ?? '')) key = e.code!.slice(5);
  const name = NAMES[key.toLowerCase()] ?? (key.length === 1 ? key.toUpperCase() : key[0]!.toUpperCase() + key.slice(1));
  const mods = [e.ctrlKey || e.metaKey ? 'Ctrl' : '', e.altKey ? 'Alt' : '', e.shiftKey ? 'Shift' : ''].filter(Boolean);
  if (name === '+' && !mods.length) return null; // a bare "+" cannot be written as a spec
  return [...mods, name].join('+');
}

export interface Binding { id: string; keys: string }
export interface Conflicts {
  /** Several commands on the same key. */
  duplicates: { keys: string; ids: string[] }[];
  /** Commands on a key the browser or system keeps: the page never sees it. */
  reserved: { id: string; keys: string; why: string }[];
  /** Commands on a key only the browser uses (print, save, find ...): it works here, and hides that action. */
  browserOnly: { id: string; keys: string; why: string }[];
  /** A spec that could not be read. */
  invalid: { id: string; keys: string }[];
}

export function conflicts(bindings: Binding[], platform: Platform = detectPlatform()): Conflicts {
  const by = new Map<string, string[]>();
  const out: Conflicts = { duplicates: [], reserved: [], browserOnly: [], invalid: [] };
  for (const b of bindings) {
    const k = parseKeys(b.keys);
    if (!k) {
      out.invalid.push({ id: b.id, keys: b.keys });
      continue;
    }
    const c = canonical(k);
    by.set(c, [...(by.get(c) ?? []), b.id]);
    const r = reservedFor(c, platform);
    if (r) (r.severity === 'blocked' ? out.reserved : out.browserOnly).push({ id: b.id, keys: b.keys, why: r.why });
  }
  for (const [keys, ids] of by) if (ids.length > 1) out.duplicates.push({ keys, ids });
  return out;
}

// ---- user bindings (person tier, key `bindings`): { [command id]: [spec, ...] }, [] meaning "unbound"

export type UserBindings = Record<string, string[]>;
export const MAX_KEYS_PER_COMMAND = 4;

/** Read stored bindings: ids `known` rejects, unreadable specs and bad shapes are dropped (the default then applies). */
export function validateBindings(raw: unknown, known: (id: string) => boolean = () => true): UserBindings {
  const out: UserBindings = {};
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return out;
  for (const [id, v] of Object.entries(raw)) {
    if (id.length > 100 || !known(id) || !Array.isArray(v)) continue;
    const seen = new Set<string>();
    const specs: string[] = [];
    for (const s of v) {
      if (typeof s !== 'string' || s.length > 40) continue;
      const k = parseKeys(s);
      if (!k || seen.has(canonical(k))) continue;
      seen.add(canonical(k));
      specs.push(s);
      if (specs.length >= MAX_KEYS_PER_COMMAND) break;
    }
    // An all-bad list is dropped (default applies), but an empty list written by the user stays: "unbound".
    if (specs.length || v.length === 0) out[id] = specs;
  }
  return out;
}
