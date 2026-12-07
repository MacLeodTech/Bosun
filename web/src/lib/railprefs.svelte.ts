// The rail's state. Its layout (groups, order, pins, hidden) follows the person across browsers (person tier, key
// `rail`); whether it is open follows the screen (device tier, `rail.open`). Nothing is stored until the person changes
// something, so a later version's new panels and defaults reach everyone who never customized.
import { person, device, store } from './store';
import { panels } from './panels';
import { defaultLayout, validateLayout, serialize, type RailLayout } from './railmodel';
import * as m from './railmodel';

const catalog = panels.map((p) => ({ id: p.id, group: p.group }));
/** Below this width the rail starts collapsed (a person's own choice, once made, wins). */
export const NARROW_PX = 1000;

class RailPrefs {
  layout = $state<RailLayout>(defaultLayout(catalog));
  /** Edit mode: reorder, pin, hide, add groups. */
  customizing = $state(false);
  private _open = $state<boolean | null>(null);

  constructor() {
    person.subscribe('rail', (raw) => {
      this.layout = raw === undefined ? defaultLayout(catalog) : validateLayout(raw, catalog);
    });
    store.onBind(() => {
      const v = device.get('rail.open');
      this._open = typeof v === 'boolean' ? v : null;
    });
  }

  /** Expanded (labels shown) or collapsed to icons. */
  get open(): boolean {
    return this._open ?? (typeof window === 'undefined' ? true : window.innerWidth >= NARROW_PX);
  }
  setOpen(v: boolean) {
    this._open = v;
    device.set('rail.open', v);
  }
  toggle() {
    this.setOpen(!this.open);
  }

  private commit(next: RailLayout) {
    if (next === this.layout) return;
    this.layout = next;
    person.set('rail', serialize(next));
  }

  togglePin = (id: string) => this.commit(m.togglePin(this.layout, id));
  toggleHidden = (id: string) => this.commit(m.toggleHidden(this.layout, id));
  toggleGroupHidden = (gid: string) => this.commit(m.toggleGroupHidden(this.layout, gid));
  moveItem = (id: string, gid: string, index: number) => this.commit(m.moveItem(this.layout, id, gid, index));
  nudgeItem = (id: string, d: -1 | 1) => this.commit(m.nudgeItem(this.layout, id, d));
  nudgePinned = (id: string, d: -1 | 1) => this.commit(m.nudgePinned(this.layout, id, d));
  moveGroup = (gid: string, d: -1 | 1) => this.commit(m.moveGroup(this.layout, gid, d));
  addGroup = (title: string) => this.commit(m.addGroup(this.layout, title));
  renameGroup = (gid: string, title: string) => this.commit(m.renameGroup(this.layout, gid, title));
  removeGroup = (gid: string) => this.commit(m.removeGroup(this.layout, gid, catalog));
  reset() {
    this.layout = defaultLayout(catalog);
    person.remove('rail');
  }
}

export const rail = new RailPrefs();
