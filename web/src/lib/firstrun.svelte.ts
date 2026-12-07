// State for the first-run panel and the context strip. See firstrun.ts for the rules.
import { api } from './api';
import { person } from './store';
import { EMPTY_FIRST_RUN, causes, parseFirstRun, provesTrust, showFirstRun, stripDismissed, type Cause, type FirstRunValue, type ProxyFacts, type SetupState } from './firstrun';
import type { FlowSummary } from './types';

class FirstRun {
  value = $state<FirstRunValue>({ ...EMPTY_FIRST_RUN, strips: {} });
  private seen = $state<{ flows: boolean; trusted: boolean } | null>(null);
  proxy = $state<ProxyFacts | null>(null);
  /** Asked for by the "Show the first-run guide" command: shown even when setup is complete or it was dismissed. */
  forced = $state(false);

  constructor() {
    person.subscribe('firstRun', (raw) => {
      this.value = parseFirstRun(raw);
    });
  }

  /** What is done so far (null until the first look). */
  get setup(): SetupState | null {
    return this.seen && { flows: this.seen.flows, ca: this.value.ca || this.seen.trusted };
  }
  get visible(): boolean {
    return showFirstRun(this.value, this.setup, this.forced);
  }
  get causes(): Cause[] {
    return causes(this.proxy, this.seen?.trusted ?? false).filter((c) => !stripDismissed(this.value, c.id, c.detail));
  }

  private save(v: FirstRunValue) {
    this.value = v;
    person.set('firstRun', v);
  }
  dismiss() {
    this.forced = false;
    this.save({ ...this.value, dismissed: true });
  }
  /** Reopen the panel (from the palette). */
  show() {
    this.forced = true;
    if (this.value.dismissed) this.save({ ...this.value, dismissed: false });
  }
  caSeen() {
    if (!this.value.ca) this.save({ ...this.value, ca: true });
  }
  dismissCause(c: Cause) {
    this.save({ ...this.value, strips: { ...this.value.strips, [c.id]: c.detail } });
  }

  /** Look at the project and the proxy again. Cheap: one flow page and the proxy settings. */
  async refresh(): Promise<void> {
    try {
      const [flows, proxy] = await Promise.all([api.get<FlowSummary[]>('/flows?limit=100'), api.get<ProxyFacts>('/proxy')]);
      this.seen = { flows: flows.length > 0, trusted: flows.some(provesTrust) };
      this.proxy = proxy;
    } catch {
      // Not signed in or locked: leave what is shown.
    }
  }

  /** Poll while mounted. Returns the stop function. */
  start(everyMs = 10_000): () => void {
    void this.refresh();
    const t = setInterval(() => { if (document.visibilityState !== 'hidden') void this.refresh(); }, everyMs);
    return () => clearInterval(t);
  }
}

export const firstRun = new FirstRun();
