import AxeBuilder from '@axe-core/playwright';
import { type Browser, type Page, expect, test } from '@playwright/test';
import crypto from 'node:crypto';
import { TESTBED_PORT, TARGET_PORT } from './ports';

export const USER = 'admin';
export const PASSWORD = 'correct horse battery staple';
export const TARGET = `http://127.0.0.1:${TARGET_PORT}`;

/// The one signed-in page every numbered spec file works in. The files run in order in one worker and build on each
/// other (the first creates the account, later ones use the history it recorded), so the page is created once and kept.
export let page: Page;
let shared: Page | undefined;
/// Script errors of the page that nothing caught (a test can assert there were none while it ran).
export const pageErrors: string[] = [];

/// Call at the top of each spec file: runs the file's tests in order, on the shared page.
export function useSharedPage() {
  test.describe.configure({ mode: 'serial' });
  test.beforeAll(async ({ browser }: { browser: Browser }) => {
    if (!shared) {
      shared = await (await browser.newContext()).newPage();
      shared.on('pageerror', (e) => pageErrors.push(e.message));
    }
    page = shared;
  });
}

export async function signedIn() {
  await expect(page.getByText(`${USER} (admin)`)).toBeVisible();
}

/** Sign out lives in the account menu (the button labelled with the user name). */
export async function signOut(p: Page = page) {
  await p.getByRole('banner').getByRole('button', { name: /\(admin\)|\(tester\)|\(viewer\)/ }).click();
  await p.getByRole('menuitem', { name: 'Sign out' }).click();
}

/// Switch request interception on or off and wait until the server has saved it. The checkbox flips in the browser at
/// once, but the proxy only holds requests after the `PUT /intercept` has returned.
export async function setIntercept(on: boolean) {
  const box = page.getByLabel('Intercept requests');
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && /\/intercept$/.test(r.url()));
  await box.setChecked(on);
  expect((await saved).ok()).toBe(true);
  await expect(box).toBeChecked({ checked: on });
}

// ---- the dock -------------------------------------------------------------------------------------------------

export async function layoutMenu(item: string) {
  await page.getByRole('button', { name: 'Layout', exact: false }).filter({ hasText: 'Layout' }).first().click();
  await page.getByRole('menuitem', { name: item }).or(page.getByRole('menuitemradio', { name: item })).first().click();
}

export const TWELVE = ['history', 'repeater', 'intruder', 'organizer', 'issues', 'checks', 'findings', 'technology', 'decoder', 'comparer', 'sequencer', 'spider'];

/** Replaces the stored layout (a version 1 payload, as older builds wrote it) with one group of these panels, then reloads. */
export async function seedOneGroup(panels: string[]) {
  await page.waitForTimeout(400); // a debounced save must not overwrite what is injected
  const root = { kind: 'group', id: 'g1', active: panels[0], tabs: panels.map((p) => ({ id: p, panel: p })) };
  await page.evaluate((r) => localStorage.setItem('bosun.u1.workspace.v2', JSON.stringify({ version: 1, root: r, presets: {} })), root);
  await page.reload();
  await signedIn();
}

// ---- the viewer -----------------------------------------------------------------------------------------------

export async function openFlow(path: string) {
  // New rows are held back while the pointer is over the list (so the list never moves under it): keep it elsewhere.
  await page.mouse.move(2, 2);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  // Match the path cell exactly: a MIME of application/json would otherwise match "/json" too.
  await page.locator('.row', { has: page.locator('.c-path', { hasText: new RegExp(`^${path}$`) }) }).first().click();
}

// ---- commands, filter, selection, menus, drag and drop -----------------------------------------------------------

export const filterBox = () => page.getByLabel('Filter', { exact: true });
export async function applyFilter(q: string) {
  await filterBox().fill(q);
  await filterBox().press('Enter');
}

// ---- accessibility ----------------------------------------------------------------------------------------------

/** Structural checks that need no extra package: every control has a name, every ARIA reference resolves, no id twice. */
export async function a11yIssues(): Promise<string[]> {
  return page.evaluate(() => {
    const issues: string[] = [];
    const nameOf = (el: Element): string => {
      const aria = el.getAttribute('aria-label')?.trim();
      if (aria) return aria;
      const by = el.getAttribute('aria-labelledby');
      if (by) {
        const t = by.split(/\s+/).map((id) => document.getElementById(id)?.textContent ?? '').join(' ').trim();
        if (t) return t;
      }
      if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
        const l = el.labels ? [...el.labels].map((x) => x.textContent ?? '').join(' ').trim() : '';
        if (l) return l;
      }
      if (el instanceof HTMLImageElement) return el.alt;
      return (el.textContent ?? '').trim() || (el.getAttribute('title') ?? '').trim();
    };
    const shown = (el: Element) => !!(el as HTMLElement).offsetParent || getComputedStyle(el).position === 'fixed' || !!el.closest('dialog[open]');
    const sel = 'button, a[href], input:not([type=hidden]), select, textarea, [role=tab], [role=option], [role=menuitem], [role=menuitemradio], [role=separator][tabindex], [role=textbox], [role=combobox], [role=listbox], [role=tabpanel], [role=tablist], [role=menu], dialog[open]';
    for (const el of document.querySelectorAll(sel)) {
      if (el.closest('[hidden]') || !shown(el)) continue;
      if (!nameOf(el)) issues.push(`no accessible name: <${el.tagName.toLowerCase()} class="${el.getAttribute('class') ?? ''}" role="${el.getAttribute('role') ?? ''}">`);
    }
    const seen = new Map<string, number>();
    document.querySelectorAll('[id]').forEach((e) => seen.set(e.id, (seen.get(e.id) ?? 0) + 1));
    for (const [id, n] of seen) if (n > 1) issues.push(`duplicate id: ${id}`);
    for (const el of document.querySelectorAll('[aria-controls],[aria-labelledby],[aria-activedescendant]')) {
      for (const attr of ['aria-controls', 'aria-labelledby', 'aria-activedescendant']) {
        for (const id of (el.getAttribute(attr) ?? '').split(/\s+/).filter(Boolean)) {
          if (!document.getElementById(id)) issues.push(`${attr} points at a missing #${id} on <${el.tagName.toLowerCase()}>`);
        }
      }
    }
    for (const img of document.querySelectorAll('img')) if (!img.hasAttribute('alt')) issues.push('image without alt');
    // A focusable thing inside something aria-hidden is unreachable to a screen reader but not to the keyboard.
    for (const el of document.querySelectorAll('[aria-hidden="true"] :is(button, a[href], input, select, textarea, [tabindex="0"])')) issues.push(`focusable inside aria-hidden: <${el.tagName.toLowerCase()}>`);
    return issues;
  });
}

/** The axe-core scan: WCAG 2.0 to 2.2 A and AA plus axe's best practices, on whatever is on screen now. */
export async function axeViolations(): Promise<string[]> {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze();
  return r.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`);
}

/** Scans the screen as it is and adds what axe finds, labelled, so one run lists every problem. */
export async function scan(found: string[], label: string) {
  for (const v of await axeViolations()) found.push(`${label}: ${v}`);
}

/** RFC 6238 (SHA-1, 6 digits, 30 s) for the step that contains `atMs`. */
export function totpCode(secretB32: string, atMs: number): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of secretB32.toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(atMs / 1000 / 30)));
  const h = crypto.createHmac('sha1', key).update(counter).digest();
  const off = h[h.length - 1] & 0xf;
  const n = h.readUInt32BE(off) & 0x7fffffff;
  return String(n % 1_000_000).padStart(6, '0');
}

/// Store a secret in the vault through the Vault page.
export async function addVault(name: string, kind: string, secret: string) {
  await page.getByRole('navigation').getByRole('button', { name: 'Vault' }).click();
  const vp = page.getByRole('tabpanel', { name: 'Vault', exact: true });
  await vp.getByLabel('Vault entry name').fill(name);
  await vp.getByLabel('Vault entry kind').selectOption(kind);
  await vp.getByLabel('Vault entry secret').fill(secret);
  await vp.getByRole('button', { name: 'Add to vault' }).click();
  await expect(vp.getByRole('status')).toContainText('Stored');
  await expect(vp.getByRole('table', { name: 'Vault entries' })).toContainText(name);
}

/// POST to the API from the signed-in page, with the CSRF token the UI itself uses.
export async function apiPost(url: string, body: unknown) {
  return page.evaluate(
    async ([u, b]) => {
      const me = await (await fetch('/api/v1/auth/me', { credentials: 'same-origin' })).json();
      const r = await fetch(`/api/v1${u}`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json', 'x-csrf-token': me.csrf },
        body: JSON.stringify(b),
      });
      return { status: r.status, body: await r.json() };
    },
    [url, body] as const,
  );
}

export const TESTBED = `http://127.0.0.1:${TESTBED_PORT}`;
/// Text of the OAST callbacks table in the Scans panel, one entry per row.
export const oastRows = () => page.getByRole('tabpanel', { name: 'Scans', exact: true }).getByTestId('oast-callbacks').locator('tbody tr');

/// Where a real browser for the Spider comes from: BOSUN_BROWSER, else the Chromium Playwright installed (global
/// setup hands it to the engine; an empty value means there is none, and the test that needs one is skipped).
export const BROWSER = process.env.BOSUN_E2E_BROWSER ?? '';
