// Appearance settings: how big and how dense the interface is. This module only holds the values and applies them
// to <html>; where they are stored is the preference store's business (it calls `hydrate` with what it read and
// `snapshot` for what to write).
//
// Applied as `data-density` / `data-table-density` attributes plus the custom properties --ui-fs, --editor-fs and
// --row-h (see tokens.css). Setting properties through the CSSOM is allowed by the strict CSP, like the `css` action.
import { rowHeight, type TableDensity } from './rowheight';
import { person } from './store';

export type Density = 'comfortable' | 'compact';
export interface AppearanceValues {
  density: Density;
  tableDensity: TableDensity;
  uiFontSize: number;
  editorFontSize: number;
}

export const UI_FONT = { min: 12, max: 20 } as const;
export const EDITOR_FONT = { min: 11, max: 20 } as const;
export const DEFAULTS: AppearanceValues = { density: 'comfortable', tableDensity: 'compact', uiFontSize: 13, editorFontSize: 13 };

const clamp = (n: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, Math.round(n)));

/** Each field read over `base`; a value of the wrong type is dropped, a number out of range is clamped. */
export function validate(raw: unknown, base: AppearanceValues = DEFAULTS): AppearanceValues {
  const out = { ...base };
  if (typeof raw !== 'object' || raw === null) return out;
  const r = raw as Record<string, unknown>;
  if (r.density === 'comfortable' || r.density === 'compact') out.density = r.density;
  if (r.tableDensity === 'comfortable' || r.tableDensity === 'compact') out.tableDensity = r.tableDensity;
  if (typeof r.uiFontSize === 'number' && Number.isFinite(r.uiFontSize)) out.uiFontSize = clamp(r.uiFontSize, UI_FONT.min, UI_FONT.max);
  if (typeof r.editorFontSize === 'number' && Number.isFinite(r.editorFontSize)) out.editorFontSize = clamp(r.editorFontSize, EDITOR_FONT.min, EDITOR_FONT.max);
  return out;
}

class Appearance {
  density = $state<Density>(DEFAULTS.density);
  tableDensity = $state<TableDensity>(DEFAULTS.tableDensity);
  uiFontSize = $state(DEFAULTS.uiFontSize);
  editorFontSize = $state(DEFAULTS.editorFontSize);

  constructor() {
    this.apply();
    // Person tier: one key per field. A stored value is re-validated over the current one, so a bad value is dropped.
    for (const key of Object.keys(DEFAULTS) as (keyof AppearanceValues)[]) {
      person.subscribe(key, (raw) => this.assign(validate({ [key]: raw }, { ...this.snapshot(), [key]: DEFAULTS[key] })));
    }
  }

  /** Row height in px for tables at the current settings: pass to VirtualList's `rowHeight` and to `--row-h`. */
  get rowH(): number {
    return rowHeight(this.tableDensity, this.editorFontSize);
  }

  snapshot(): AppearanceValues {
    return { density: this.density, tableDensity: this.tableDensity, uiFontSize: this.uiFontSize, editorFontSize: this.editorFontSize };
  }

  /** Change some fields (validated; bad values are ignored) and apply. */
  set(partial: Partial<AppearanceValues>) {
    const before = this.snapshot();
    this.assign(validate(partial, before));
    const after = this.snapshot();
    for (const key of Object.keys(after) as (keyof AppearanceValues)[]) if (after[key] !== before[key]) person.set(key, after[key]);
  }

  /** Replace everything from stored data: each field over the defaults, bad values dropped. */
  hydrate(raw: unknown) {
    this.assign(validate(raw));
  }

  private assign(v: AppearanceValues) {
    this.density = v.density;
    this.tableDensity = v.tableDensity;
    this.uiFontSize = v.uiFontSize;
    this.editorFontSize = v.editorFontSize;
    this.apply();
  }

  private apply() {
    if (typeof document === 'undefined') return;
    const el = document.documentElement;
    el.dataset.density = this.density;
    el.dataset.tableDensity = this.tableDensity;
    el.style.setProperty('--ui-fs', `${this.uiFontSize}px`);
    el.style.setProperty('--editor-fs', `${this.editorFontSize}px`);
    el.style.setProperty('--row-h', `${this.rowH}px`);
  }
}

export const appearance = new Appearance();
