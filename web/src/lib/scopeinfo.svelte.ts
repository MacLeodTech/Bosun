// The scope facts the header chip and the status bar show: the target's name and colour and how many rules and hosts
// there are. Loaded when someone signs in or another project opens, and then at most every 30 seconds while the page is
// visible; anything that edits the scope can call `refresh()` to update it sooner (it is throttled to once a second).
import type { components } from './api-types';
import { api } from './api';

export type ScopeSummary = components['schemas']['ScopeSummary'];
export const COLOURS = ['red', 'orange', 'yellow', 'green', 'teal', 'blue', 'purple', 'grey'] as const;
export type Colour = (typeof COLOURS)[number];
export const isColour = (c: unknown): c is Colour => (COLOURS as readonly string[]).includes(c as string);

export const POLL_MS = 30_000;

class ScopeInfo {
  summary = $state<ScopeSummary | null>(null);
  private last = 0;
  private timer: ReturnType<typeof setInterval> | undefined;

  get name(): string {
    return this.summary?.label.name.trim() ?? '';
  }
  get colour(): Colour | null {
    const c = this.summary?.label.colour;
    return isColour(c) ? c : null;
  }
  /** What the chip says: the name, or why there is none. */
  get text(): string {
    if (!this.summary) return 'Scope';
    if (this.summary.include_rules === 0) return this.name ? `${this.name} (no scope set)` : 'No scope set';
    return this.name || 'Unnamed scope';
  }

  async refresh(force = false): Promise<void> {
    const now = Date.now();
    if (!force && now - this.last < 1000) return;
    this.last = now;
    try {
      this.summary = await api.get<ScopeSummary>('/scope/summary');
    } catch {
      // Not signed in, or locked: keep what is shown.
    }
  }

  /** Save a new name and colour (tester role). */
  async save(name: string, colour: Colour | null): Promise<void> {
    await api.put('/scope/label', { name: name.trim(), colour });
    await this.refresh(true);
  }

  start() {
    void this.refresh(true);
    this.timer = setInterval(() => {
      if (document.visibilityState === 'visible') void this.refresh(true);
    }, POLL_MS);
    return () => {
      clearInterval(this.timer);
      this.timer = undefined;
    };
  }
}

export const scopeInfo = new ScopeInfo();
