// Small UI preferences that outlive a page switch and a reload: the person tier of store.ts (server, per user). Failures
// to read or write are ignored: a preference is never worth an error.

import { isObj, person } from './store';

export type MessageViewMode = 'raw' | 'pretty' | 'headers' | 'hex' | 'render';
export type PaneRole = 'request' | 'response' | 'intercept';

const modes: MessageViewMode[] = ['raw', 'pretty', 'headers', 'hex', 'render'];

class Prefs {
  /** Which view each kind of message pane shows (raw, pretty, headers, hex, render), so it stops resetting per flow. */
  view = $state<Record<PaneRole, MessageViewMode>>({ request: 'raw', response: 'raw', intercept: 'raw' });
  /** Long lines wrap in the message viewer (very long bodies are shown unwrapped regardless). */
  wrap = $state(true);

  /** Copies and exports keep cookies and authorization values. Off unless the person asks (docs: WP-77). */
  exportSecrets = $state(false);

  constructor() {
    person.subscribe('prefs', (raw) => this.hydrate(raw));
  }

  /** Read a stored value over the defaults; anything of the wrong type falls back. */
  hydrate(raw: unknown) {
    const s = isObj(raw) ? raw : {};
    const v = isObj(s.view) ? s.view : {};
    this.view = { request: pick(v.request), response: pick(v.response), intercept: pick(v.intercept) };
    this.wrap = s.wrap !== false;
    this.exportSecrets = s.exportSecrets === true;
  }

  setExportSecrets(on: boolean) {
    this.exportSecrets = on;
    this.save();
  }

  setView(role: PaneRole, mode: MessageViewMode) {
    this.view[role] = mode;
    this.save();
  }

  setWrap(on: boolean) {
    this.wrap = on;
    this.save();
  }

  private save() {
    person.set('prefs', { view: { ...this.view }, wrap: this.wrap, exportSecrets: this.exportSecrets });
  }
}

function pick(v: unknown): MessageViewMode {
  return modes.includes(v as MessageViewMode) ? (v as MessageViewMode) : 'raw';
}

export const prefs = new Prefs();
