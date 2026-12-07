// Theme preference: "system" follows the OS (dark or light); "dark", "dark-hc" (higher-contrast dark) and "light" force one.
// An unknown stored value (an older or newer build) reads as "system". The choice is a person setting (store.ts,
// key `theme`); an unkeyed copy in localStorage is what the page reads before anyone has signed in, so it does not flash.
// CSS only knows data-theme="dark|light" (see tokens.css), so "system" is resolved here.

import { person, pickEnum, THEME_COPY_KEY } from './store';

export type ThemePref = 'system' | 'dark' | 'dark-hc' | 'light';
export type ThemeName = 'dark' | 'dark-hc' | 'light';
const KEY = THEME_COPY_KEY;
const order: ThemePref[] = ['system', 'dark', 'dark-hc', 'light'];
/** The choices for a menu, in order. */
export const themeChoices: [ThemePref, string][] = [['system', 'System'], ['dark', 'Dark'], ['dark-hc', 'Dark, high contrast'], ['light', 'Light']];

function read(): ThemePref {
  try {
    return pickEnum(localStorage.getItem(KEY), order, 'system');
  } catch {
    return 'system';
  }
}

class Theme {
  pref = $state<ThemePref>(read());
  /** What is actually showing: a theme name, with "system" looked up. */
  resolved = $state<ThemeName>('dark');
  /** The CSS colour scheme of the resolved theme (for a `color-scheme` meta in a sandboxed frame). */
  get scheme(): 'dark' | 'light' {
    return this.resolved === 'light' ? 'light' : 'dark';
  }
  private mql = window.matchMedia('(prefers-color-scheme: light)');

  constructor() {
    this.apply();
    this.mql.addEventListener('change', () => this.apply());
    // A change made in another window (a pop-out, say) shows here too.
    window.addEventListener('storage', (e) => {
      if (e.key !== KEY) return;
      this.pref = read();
      this.apply();
    });
    // The signed-in user's own choice (cache, then server) replaces the copy; with none stored, the copy stands.
    person.subscribe('theme', (raw) => {
      if (typeof raw !== 'string' || !order.includes(raw as ThemePref) || raw === this.pref) return;
      this.pref = raw as ThemePref;
      this.copy();
      this.apply();
    });
  }

  private copy() {
    try {
      localStorage.setItem(KEY, this.pref);
    } catch {
      // Storage may be unavailable; the choice then lasts until reload.
    }
  }

  private apply() {
    const resolved: ThemeName = this.pref === 'system' ? (this.mql.matches ? 'light' : 'dark') : this.pref;
    this.resolved = resolved;
    document.documentElement.dataset.theme = resolved;
  }

  /** Choose a theme, or system. */
  set(pref: ThemePref) {
    this.pref = pref;
    this.copy();
    person.set('theme', pref);
    this.apply();
  }

  cycle() {
    this.pref = order[(order.indexOf(this.pref) + 1) % order.length]!;
    this.copy();
    person.set('theme', this.pref);
    this.apply();
  }
}

export const theme = new Theme();
