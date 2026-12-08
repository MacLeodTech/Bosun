import AxeBuilder from '@axe-core/playwright';
import { type Page, expect, test } from '@playwright/test';
import { BARE_PROXY_PORT, BARE_UI_PORT, LOOKOUT_API_PORT, PROXY_PORT, TARGET_PORT, TESTBED_PORT, TRACKER_PORT } from '../ports';
import { startEngine } from '../engine';
import { EXPIRED, FRESH, JIRA_FRESH, LINEAR_KEY, startTracker } from '../tracker';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { hits, seen, viaProxy } from '../target';

// One engine and one account for the whole file; the tests build on each other in order.
test.describe.configure({ mode: 'serial' });

const USER = 'admin';
const PASSWORD = 'correct horse battery staple';
const TARGET = `http://127.0.0.1:${TARGET_PORT}`;

let page: Page;
/// Script errors of the page that nothing caught (a test can assert there were none while it ran).
const pageErrors: string[] = [];

test.beforeAll(async ({ browser }) => {
  page = await (await browser.newContext()).newPage();
  page.on('pageerror', (e) => pageErrors.push(e.message));
});
test.afterAll(async () => {
  await page.context().close();
});

async function signedIn() {
  await expect(page.getByText(`${USER} (admin)`)).toBeVisible();
}

test('first run: the setup code creates the admin account', async () => {
  // The link carries the code in the fragment, so it never reaches the server.
  await page.goto(`/#setup=${process.env.BOSUN_E2E_SETUP_CODE}`);
  await page.getByLabel('Username').fill(USER);
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create admin' }).click();
  await signedIn();
  expect(page.url()).not.toContain('setup=');
});

test('Open browser is in the top bar and starts the browser without a trip to Settings', async () => {
  // The launch is stubbed: the point is where the button is and what it asks for, not a real Chromium.
  let launches = 0;
  await page.route('**/api/v1/browser/launch', async (route) => {
    launches++;
    await route.fulfill({ status: 204 });
  });
  const button = page.getByRole('banner').getByRole('button', { name: 'Open browser' });
  await expect(button).toBeVisible();
  await button.click();
  await expect(page.getByText('Browser started.')).toBeVisible();
  expect(launches).toBe(1);
  await page.unroute('**/api/v1/browser/launch');
});

test('first-run guide: shows until hidden and comes back from the palette; Settings sections are deep links', async () => {
  const guide = page.getByRole('region', { name: 'Getting started' });
  await expect(guide).toBeVisible();
  await guide.getByRole('button', { name: 'Hide this guide' }).click();
  await expect(guide).toHaveCount(0);

  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('Control+k');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await dlg.getByRole('combobox').fill('first-run guide');
  await page.keyboard.press('Enter');
  await expect(guide).toBeVisible();
  await guide.getByRole('button', { name: 'Hide this guide' }).click();
  await expect(guide).toHaveCount(0);

  await page.goto('/#settings?section=tokens');
  const nav = page.getByRole('navigation', { name: 'Settings sections' });
  await expect(nav.getByRole('link', { name: 'Tokens' })).toHaveAttribute('aria-current', 'location');
  await expect(page.getByRole('heading', { name: 'API tokens' })).toBeInViewport();
  await nav.getByRole('link', { name: 'Proxy' }).click();
  await expect(nav.getByRole('link', { name: 'Proxy' })).toHaveAttribute('aria-current', 'location');
  await page.getByRole('navigation', { name: 'Panels' }).getByRole('button', { name: 'HTTP history' }).click();
});

/** Sign out lives in the account menu (the button labelled with the user name). */
async function signOut(p: Page = page) {
  await p.getByRole('banner').getByRole('button', { name: /\(admin\)|\(tester\)|\(viewer\)/ }).click();
  await p.getByRole('menuitem', { name: 'Sign out' }).click();
}

test('sign out, a wrong password is refused, the right one signs in', async () => {
  await signOut();
  await page.getByLabel('Username').fill(USER);
  await page.getByLabel('Password').fill('not the password at all');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.locator('.error')).toBeVisible();
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await signedIn();
});

test('scope: an include rule is saved and survives a reload', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
  await page.getByRole('button', { name: 'Add include rule' }).click();
  await page.locator('section.scope tbody tr').first().locator('input.mono').first().fill('127.0.0.1');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('Scope saved.')).toBeVisible();
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
  await expect(page.locator('section.scope input.mono').first()).toHaveValue('127.0.0.1');
});

test('history: a request through the proxy appears without a reload', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  const reply = await viaProxy(PROXY_PORT, `${TARGET}/hello-history`);
  expect(reply).toEqual({ status: 200, body: 'hello from /hello-history' });
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();
});

test('history: a large response is shown a page at a time', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/big`);
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/big' }).click();
  const resp = page.locator('.msg').nth(1);
  await expect(resp.locator('.code')).toContainText('START-MARK');
  await expect(resp.locator('.code')).not.toContainText('END-MARK');
  await expect(resp.getByText(/of the body not loaded/)).toBeVisible();
  // Two more pages bring in the rest.
  await resp.getByRole('button', { name: 'Load more' }).click();
  await resp.getByRole('button', { name: 'Load more' }).click();
  await expect(resp.locator('.code')).toContainText('END-MARK');
  await expect(resp.getByRole('button', { name: 'Load more' })).toHaveCount(0);
  await expect(resp.getByRole('link', { name: 'download body' })).toHaveAttribute('href', /\/response\/body$/);
});

test('history: the open flow and the filters survive a visit to another page', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  const filter = page.getByLabel('Filter', { exact: true });
  await filter.fill('host:127.0.0.1');
  await filter.press('Enter');
  await page.locator('.row', { hasText: '/hello-history' }).click();
  await expect(page.locator('.row.active', { hasText: '/hello-history' })).toBeVisible();
  await nav.getByRole('button', { name: 'Match & replace' }).click();
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(filter).toHaveValue('host:127.0.0.1');
  await expect(page.locator('.row.active', { hasText: '/hello-history' })).toBeVisible();
  await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from /hello-history');
  await filter.fill('');
  await filter.press('Enter');
});

test('history: the keyboard moves the selection', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  // /big came after /hello-history, so it is the row above it (newest first).
  await page.locator('.row', { hasText: '/hello-history' }).click();
  const here = await page.locator('.row.active').getAttribute('id');
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('k');
  await expect(page.locator('.row.active')).toHaveCount(1);
  await expect(page.locator('.row.active')).not.toHaveAttribute('id', here!);
  await expect(page.locator('.row.active', { hasText: '/big' })).toBeVisible();
  await page.keyboard.press('j');
  await expect(page.locator('.row.active')).toHaveAttribute('id', here!);
});

test('the render view cannot run script from a hostile page', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/evil`);
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/evil' }).click();
  // Request pane first, response pane second: the response is what hostile servers control.
  await page.getByRole('button', { name: 'render', exact: true }).nth(1).click();

  const frame = page.locator('iframe.render');
  await expect(frame).toBeVisible();
  // The sandbox attribute must be present and empty: no scripts, no same-origin, no forms, no popups. The UI's
  // CSP (inherited by srcdoc) would also stop inline script, so this assertion is what guards the sandbox on its
  // own: weakening it fails here even though the call-back check below would still pass.
  await expect(frame).toHaveAttribute('sandbox', '');
  // The page is shown (so a "pass" is not just an empty frame)...
  await expect(page.frameLocator('iframe.render').locator('#evil-heading')).toHaveText('evil page');
  // ...and none of its script, event handlers or javascript: links called back.
  await page.waitForTimeout(1500);
  expect(hits).toEqual([]);
  expect(seen.some((s) => s.path === '/hit')).toBe(false);
});

/// Switch request interception on or off and wait until the server has saved it. The checkbox flips in the browser at
/// once, but the proxy only holds requests after the `PUT /intercept` has returned.
async function setIntercept(on: boolean) {
  const box = page.getByLabel('Intercept requests');
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && /\/intercept$/.test(r.url()));
  await box.setChecked(on);
  expect((await saved).ok()).toBe(true);
  await expect(box).toBeChecked({ checked: on });
}

test('intercept: hold a request, edit it, forward it, and the target sees the edit', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Intercept' }).click();
  await setIntercept(true);

  const pending = viaProxy(PROXY_PORT, `${TARGET}/echo`);
  await expect(page.locator('.list li button', { hasText: '/echo' })).toBeVisible();

  // The raw editor is CodeMirror (in a shadow root); the message ends with a blank line, so one line up from the
  // end is the gap between the headers and the body, and a new header goes there.
  const editor = page.getByRole('textbox', { name: /^request #\d+/i });
  await expect(editor).toContainText('GET /echo');
  await editor.click();
  await page.keyboard.press('ControlOrMeta+End');
  await page.keyboard.press('ArrowUp');
  await page.keyboard.type('X-Edited-By-Test: yes');
  await page.getByRole('button', { name: 'Forward', exact: true }).click();

  const reply = await pending;
  expect(reply.status).toBe(200);
  expect(JSON.parse(reply.body)['x-edited-by-test']).toBe('yes');

  await setIntercept(false);
});

test('intercept: dropping a request answers the client with an error', async () => {
  await setIntercept(true);
  const pending = viaProxy(PROXY_PORT, `${TARGET}/dropped`).catch((e) => ({ status: 0, body: String(e) }));
  await expect(page.locator('.list li button', { hasText: '/dropped' })).toBeVisible();
  await page.getByRole('button', { name: 'Drop', exact: true }).click();
  const reply = await pending;
  expect(reply.status).not.toBe(200);
  expect(seen.some((s) => s.path === '/dropped')).toBe(false);
  await setIntercept(false);
});

test('intercept: a response filter holds only the matching responses', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Intercept' }).click();
  const box = page.getByLabel('Intercept responses');
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && /\/intercept$/.test(r.url()));
  await box.setChecked(true);
  expect((await saved).ok()).toBe(true);
  const filterSaved = page.waitForResponse((r) => r.request().method() === 'PUT' && /response-filter$/.test(r.url()));
  await page.getByLabel('MIME filter').fill('json');
  await page.getByLabel('MIME filter').press('Tab');
  expect((await filterSaved).ok()).toBe(true);

  // Plain text is not held; JSON is.
  const plain = await viaProxy(PROXY_PORT, `${TARGET}/not-held`);
  expect(plain.status).toBe(200);
  const pending = viaProxy(PROXY_PORT, `${TARGET}/hits`);
  await expect(page.locator('.list li button', { hasText: '/hits' })).toBeVisible();
  await page.getByRole('button', { name: 'Forward', exact: true }).click();
  expect((await pending).status).toBe(200);

  const off = page.waitForResponse((r) => r.request().method() === 'PUT' && /\/intercept$/.test(r.url()));
  await box.setChecked(false);
  await off;
});

test('repeater: send by hand, again with a change, diff the two, and the sends are recorded', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Repeater' }).click();
  // Panels stay mounted in the background, so labels are only unique within one panel.
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByLabel('Scheme').selectOption('http');
  await rp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await rp.getByLabel('Port').fill(String(TARGET_PORT));
  await rp.getByLabel('Request').fill('GET /rp-one HTTP/1.1\nHost: 127.0.0.1\n\n');
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.locator('.out')).toContainText('hello from /rp-one');
  await expect(rp.getByText('send 1 of 1')).toBeVisible();

  await rp.getByLabel('Request').fill('GET /rp-two HTTP/1.1\nHost: 127.0.0.1\n\n');
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.locator('.out')).toContainText('hello from /rp-two');
  await rp.getByLabel('Diff with previous').check();
  await expect(rp.locator('.out .del', { hasText: 'hello from /rp-one' })).toBeVisible();
  await expect(rp.locator('.out .add', { hasText: 'hello from /rp-two' })).toBeVisible();

  // Many at once: a group shows how many different answers it produced.
  await rp.getByLabel('Count').fill('5');
  await rp.getByLabel('Mode').selectOption('parallel');
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.getByRole('status')).toContainText('5 results, 1 different');

  // The sends are in the history as the Repeater's.
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/rp-two' }).first()).toBeVisible();

  // Out-of-scope targets are refused until the setting is turned on.
  await nav.getByRole('button', { name: 'Repeater' }).click();
  await rp.getByLabel('Host', { exact: true }).fill('localhost');
  await rp.getByLabel('Count').fill('1');
  await rp.getByLabel('Mode').selectOption('sequential');
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.getByText('refused').first()).toBeVisible();
});

test('message editor: CodeMirror runs under the unchanged CSP, pretty-prints, edits as hex, and the edit is what is sent', async () => {
  // The policy has no nonce and no 'unsafe-inline': the editor gets its styles from a constructed stylesheet.
  const csp = (await page.request.get('/')).headers()['content-security-policy'] ?? '';
  expect(csp).toContain("style-src 'self';");
  expect(csp).not.toMatch(/unsafe-inline|nonce-/);
  // Stylesheets are what the editor needs. (When typing replaces a selection, Chromium's own editing can try to
  // write an inline style attribute, which the policy blocks and the editor does not rely on, so
  // `style-src-attr` is not counted here; any other blocked style is.)
  await page.evaluate(() => {
    (window as unknown as { __csp: string[] }).__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => { if (e.violatedDirective !== 'style-src-attr') (window as unknown as { __csp: string[] }).__csp.push(`${e.violatedDirective} ${e.blockedURI}`); });
  });

  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByRole('button', { name: '+', exact: true }).click(); // a fresh tab builds a fresh editor
  await rp.getByLabel('Scheme').selectOption('http');
  await rp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await rp.getByLabel('Port').fill(String(TARGET_PORT));
  const editor = rp.getByLabel('Request', { exact: true });
  // Real key presses: Playwright's fill() goes through an editing command that writes inline styles into a
  // contenteditable, which the policy (rightly) blocks, and nobody types that way.
  await editor.click();
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('POST /rp-json HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n\n{"a":1,"b":[1,2]}');

  // Its styles applied (line numbers and colours), and nothing was blocked.
  await expect(rp.locator('.cm-lineNumbers')).toBeVisible();
  await expect(rp.locator('.cm-gutters')).not.toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
  await expect(rp.locator('.sx-hname').first()).toHaveCSS('color', /rgb/);
  expect(await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp)).toEqual([]);

  // Pretty-print re-indents the body as text.
  await rp.getByRole('button', { name: 'pretty-print body' }).click();
  await expect(editor).toContainText('"a": 1');

  // Hex: the same bytes, editable. POST becomes PUT.
  await rp.getByRole('button', { name: 'hex', exact: true }).click();
  const hex = rp.getByLabel('Request', { exact: true });
  await expect(hex).toHaveValue(/^50 4f 53 54 20 2f 72 70/);
  await hex.fill((await hex.inputValue()).replace(/^50 4f 53 54/, '50 55 54'));
  await rp.getByRole('button', { name: 'text', exact: true }).click();
  await expect(editor).toContainText('PUT /rp-json');

  // What is sent is the edited message.
  await rp.getByLabel('Request', { exact: true }).click();
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.locator('.out')).toContainText('hello from /rp-json');
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/rp-json' }).first().click();
  await expect(page.locator('.row', { hasText: '/rp-json' }).first()).toContainText('PUT');

  expect(await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp)).toEqual([]);
});

test('repeater: a WebSocket tab sends frames, shows what came back, and the frames are recorded', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByRole('button', { name: '+', exact: true }).click();
  await rp.getByLabel('Kind').selectOption('ws');
  await rp.getByLabel('Scheme').selectOption('http');
  await rp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await rp.getByLabel('Port').fill(String(TARGET_PORT));
  const editor = rp.getByLabel('Request', { exact: true });
  await editor.click();
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('GET /ws HTTP/1.1\nHost: 127.0.0.1\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\n');
  await rp.getByRole('button', { name: 'Add frame' }).click();
  await rp.getByLabel('Frame 1 payload').fill('ping-pong');
  await rp.getByLabel('Listen time').fill('500');
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  const log = rp.getByRole('log', { name: 'WebSocket frames' });
  await expect(log).toContainText('echo: ping-pong');
  await expect(log).toContainText('→');
  await expect(log).toContainText('←');
  await expect(rp.locator('b', { hasText: '101' })).toBeVisible();
  // It is in the history as a Repeater flow, with its messages.
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/ws' }).first()).toBeVisible();
});

test('repeater: the tabs are saved in the project, not just in the page', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByLabel('Host', { exact: true }).fill('saved.example');
  await rp.getByLabel('Request').fill('GET /kept HTTP/1.1\nHost: saved.example\n\n');
  // Saving waits for typing to settle, then the server holds the tab (the responses are not stored).
  await expect
    .poll(async () => {
      const r = await page.request.get('/api/v1/repeater/tabs');
      const doc = (await r.json()) as { tabs: { host: string; request: string; history: unknown[] }[] };
      return doc.tabs.some((t) => t.host === 'saved.example' && t.request.includes('/kept') && t.history.length === 0);
    })
    .toBe(true);
});

test('repeater: params keep untouched bytes, a disabled param leaves the request, and pasted curl makes tabs without sending', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByRole('button', { name: '+', exact: true }).click(); // a fresh HTTP tab: earlier tests leave the active one in another state
  await rp.getByLabel('Request').fill('GET /p?a=1&b=x+y%zz&a=2 HTTP/1.1\nHost: 127.0.0.1\n\n');
  await rp.getByRole('button', { name: /^Params/ }).click();
  await rp.getByLabel('Parameter 1 value').fill('9');
  await rp.getByLabel('Send parameter 2').uncheck();
  await rp.getByRole('button', { name: 'Message' }).click();
  await expect(rp.getByLabel('Request')).toContainText('GET /p?a=9&a=2 HTTP/1.1');
  await rp.getByRole('button', { name: /^Params/ }).click();
  await rp.getByLabel('Send parameter 2').check();
  await rp.getByRole('button', { name: 'Message' }).click();
  await expect(rp.getByLabel('Request')).toContainText('GET /p?a=9&b=x+y%zz&a=2 HTTP/1.1');

  // Paste curl: notes are listed, a refused command is not created, nothing is sent.
  const before = await rp.locator('.tabs button').count();
  await rp.getByRole('button', { name: 'Paste curl' }).click();
  const dlg = page.getByRole('dialog', { name: 'Paste curl' });
  await dlg.getByLabel('curl command').fill("curl -k -X POST https://example.test:8443/x?y=1 -H 'X-A: b' -d 'k=v'\ncurl -d @/etc/passwd https://example.test/");
  await dlg.getByRole('button', { name: 'Read command' }).click();
  await expect(dlg.getByText('was not created')).toBeVisible();
  await expect(dlg.locator('.note[data-kind="ignored"]').first()).toBeVisible();
  await dlg.getByRole('button', { name: /^Create 1 tab/ }).click();
  await expect(dlg.getByRole('status')).toContainText('1 tab created, not sent');
  await dlg.getByRole('button', { name: 'Close' }).click();
  await expect(rp.locator('.tabs button')).toHaveCount(before + 1);
  await expect(rp.getByLabel('Host', { exact: true })).toHaveValue('example.test');
  await expect(rp.getByLabel('Port')).toHaveValue('8443');
});

test('decoder and comparer: a chain decodes, smart decode peels layers, and the diff marks what changed', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Decoder' }).click();
  const dp = page.getByRole('tabpanel', { name: 'Decoder', exact: true });
  await dp.getByLabel('Decoder input').fill('aGVsbG8lMjB3b3JsZA==');
  await dp.getByLabel('Step to add').selectOption('base64_decode');
  await dp.getByRole('button', { name: 'Add step' }).click();
  await dp.getByLabel('Step to add').selectOption('url_decode');
  await dp.getByRole('button', { name: 'Add step' }).click();
  await expect(dp.locator('.out').last()).toHaveText('hello world');
  // Smart decode finds the same layers without being told.
  await dp.getByRole('button', { name: 'Clear steps' }).click();
  await dp.getByRole('button', { name: 'Smart decode' }).click();
  await expect(dp.locator('.out').last()).toHaveText('hello world');

  await nav.getByRole('button', { name: 'Comparer' }).click();
  const cp = page.getByRole('tabpanel', { name: 'Comparer', exact: true });
  await cp.getByLabel('Left side').fill('the quick brown fox');
  await cp.getByLabel('Right side').fill('the slow brown fox');
  await expect(cp.locator('del')).toContainText('quick');
  await expect(cp.locator('ins')).toContainText('slow');
});

test('projects: a new project starts empty, and the first one comes back with its history', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Projects' }).click();
  await expect(page.getByText('Open: default')).toBeVisible();

  await page.getByLabel('Project name').fill('second');
  await page.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(page.getByRole('tabpanel', { name: 'Projects', exact: true }).locator('tbody tr', { hasText: 'second' })).toBeVisible();
  // "open it" is on by default.
  await expect(page.getByText('Open: second')).toBeVisible();

  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toHaveCount(0);

  await nav.getByRole('button', { name: 'Projects' }).click();
  await page.locator('tbody tr', { hasText: 'default' }).getByRole('button', { name: 'Open' }).click();
  await expect(page.getByText('Open: default')).toBeVisible();
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/hello-history' }).first()).toBeVisible();
});

// ---- the dock -------------------------------------------------------------------------------------------------

async function layoutMenu(item: string) {
  await page.getByRole('button', { name: 'Layout', exact: false }).filter({ hasText: 'Layout' }).first().click();
  await page.getByRole('menuitem', { name: item }).or(page.getByRole('menuitemradio', { name: item })).first().click();
}

test('dock: a layout survives a reload, and a corrupt one falls back with a notice', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Target' }).click();
  await expect(page.getByRole('tab', { name: 'Target' })).toHaveAttribute('aria-selected', 'true');
  await layoutMenu('Intercept');
  // The Intercept preset has the queue on top and History below.
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await page.reload();
  await signedIn();
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await expect(page.getByRole('tab', { name: 'Intercept' })).toBeVisible();

  // Opening #target at startup schedules a debounced save; let it land so it cannot overwrite what is injected next.
  await page.waitForTimeout(400);
  await page.evaluate(() => localStorage.setItem('bosun.u1.workspace.v2', JSON.stringify({ version: 1, root: { kind: 'split', id: 'x', dir: 'row', sizes: [1, 1], children: [{ kind: 'bogus' }] } })));
  await page.reload();
  await signedIn();
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Request / response' })).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'saved layout was not valid' })).toBeVisible();
});

test('dock: the keyboard moves a tab into a split of its own and resizes the divider', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const tab = page.getByRole('tab', { name: 'Settings' });
  await expect(page.getByRole('tablist')).toHaveCount(2);
  await tab.focus();
  await page.keyboard.press('Alt+Shift+ArrowDown');
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await expect(page.getByRole('tab', { name: 'Settings' })).toBeFocused();

  const sep = page.getByRole('separator', { name: 'Resize panels' }).first();
  await sep.focus();
  const before = Number(await sep.getAttribute('aria-valuenow'));
  await page.keyboard.press('Shift+ArrowDown');
  await expect.poll(async () => Number(await sep.getAttribute('aria-valuenow'))).toBeGreaterThan(before);
  await page.keyboard.press('Enter');
  await expect(sep).toHaveAttribute('aria-valuenow', '50');
});

const TWELVE = ['history', 'repeater', 'intruder', 'organizer', 'issues', 'checks', 'findings', 'technology', 'decoder', 'comparer', 'sequencer', 'spider'];

/** Replaces the stored layout (a version 1 payload, as older builds wrote it) with one group of these panels, then reloads. */
async function seedOneGroup(panels: string[]) {
  await page.waitForTimeout(400); // a debounced save must not overwrite what is injected
  const root = { kind: 'group', id: 'g1', active: panels[0], tabs: panels.map((p) => ({ id: p, panel: p })) };
  await page.evaluate((r) => localStorage.setItem('bosun.u1.workspace.v2', JSON.stringify({ version: 1, root: r, presets: {} })), root);
  await page.reload();
  await signedIn();
}

test('tab strip: 12 tabs at 900px stay on one row, never overlap the rail, and every tab is reachable', async () => {
  await page.setViewportSize({ width: 900, height: 600 });
  await seedOneGroup(TWELVE); // also shows a stored version 1 layout still loads
  const tablist = page.getByRole('tablist', { name: 'Panels' });
  await expect(page.getByRole('tab')).toHaveCount(12);
  const strip = (await tablist.boundingBox())!;
  const rail = (await page.getByRole('navigation').first().boundingBox())!;
  expect(strip.x).toBeGreaterThanOrEqual(rail.x + rail.width - 1);
  const first = (await page.getByRole('tab').first().boundingBox())!;
  const last = (await page.getByRole('tab').last().boundingBox())!;
  expect(Math.abs(first.y - last.y)).toBeLessThan(2); // one row

  // By keyboard: End moves to the last tab and scrolls it into view.
  await page.getByRole('tab', { name: 'HTTP history' }).focus();
  await page.keyboard.press('End');
  await expect(page.getByRole('tab', { name: 'Spider' })).toBeFocused();
  const box = (await page.getByRole('tab', { name: 'Spider' }).boundingBox())!;
  const view = (await tablist.boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(view.x + view.width + 1);

  // By mouse: the all-tabs menu lists every tab with the active one marked, and picks one.
  await page.getByRole('button', { name: 'All tabs' }).click();
  const menu = page.getByRole('menu', { name: 'All tabs' });
  await expect(menu.getByRole('menuitemradio')).toHaveCount(12);
  await expect(menu.getByRole('menuitemradio', { name: 'Spider' })).toHaveAttribute('aria-checked', 'true');
  await menu.getByRole('menuitemradio', { name: 'Repeater' }).click();
  await expect(page.getByRole('tab', { name: 'Repeater' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('tab', { name: 'Repeater' })).toBeInViewport();
  expect(await axeViolations()).toEqual([]);
  await page.setViewportSize({ width: 1280, height: 720 });
});

test('tab strip: a pinned tab shows no label, ignores Delete and middle-click, and closes from its menu', async () => {
  await seedOneGroup(['history', 'repeater', 'decoder']);
  await page.getByRole('tab', { name: 'Decoder' }).click({ button: 'right' });
  await page.getByRole('menuitem', { name: 'Pin' }).click();
  const pinned = page.getByRole('tab', { name: 'Decoder' });
  await expect(pinned).toHaveText('');
  await expect(page.getByRole('tab').first()).toHaveAttribute('id', 'tab-decoder'); // pinned tabs lead
  await pinned.focus();
  await page.keyboard.press('Delete');
  await pinned.click({ button: 'middle' });
  await expect(page.getByRole('tab')).toHaveCount(3);
  await pinned.click({ button: 'right' });
  await page.getByRole('menuitem', { name: 'Close' }).click();
  await expect(page.getByRole('tab')).toHaveCount(2);
});

test('tab strip: the context menu stays on screen near the bottom right, and a panel switch closes it', async () => {
  await seedOneGroup(['history', 'repeater']);
  await page.getByRole('tab', { name: 'Repeater' }).click({ button: 'right', position: { x: 10, y: 10 } });
  const menu = page.getByRole('menu', { name: 'Tab actions' });
  await expect(menu).toBeVisible();
  await page.keyboard.press('Escape');
  // Open it with the pointer in the bottom right corner (dispatched, since no tab is there).
  await page.evaluate(() => {
    const t = document.getElementById('tab-repeater')!;
    t.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: innerWidth - 2, clientY: innerHeight - 2 }));
  });
  await expect(menu).toBeVisible();
  const m = (await menu.boundingBox())!;
  const vp = page.viewportSize()!;
  expect(m.x).toBeGreaterThanOrEqual(0);
  expect(m.y).toBeGreaterThanOrEqual(0);
  expect(m.x + m.width).toBeLessThanOrEqual(vp.width);
  expect(m.y + m.height).toBeLessThanOrEqual(vp.height);
  // Opening another panel from the rail closes the menu.
  await page.getByRole('navigation').getByRole('button', { name: 'Decoder' }).click();
  await expect(menu).toHaveCount(0);
});

test('dock: dragging a tab onto the lower edge of a pane splits it, and Escape cancels a drag', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Match & replace' }).click();
  await expect(page.getByRole('tablist')).toHaveCount(2);

  const tab = await page.getByRole('tab', { name: 'Match & replace' }).boundingBox();
  const target = await page.locator('#pane-flow').boundingBox();
  expect(tab && target).toBeTruthy();
  const drag = async (release: () => Promise<void>) => {
    await page.mouse.move(tab!.x + tab!.width / 2, tab!.y + tab!.height / 2);
    await page.mouse.down();
    await page.mouse.move(tab!.x + tab!.width / 2 + 20, tab!.y + 30, { steps: 4 });
    await page.mouse.move(target!.x + target!.width / 2, target!.y + target!.height - 12, { steps: 8 });
    await release();
  };
  // Escape: nothing moves.
  await drag(async () => {
    await page.keyboard.press('Escape');
    await page.mouse.up();
  });
  await expect(page.getByRole('tablist')).toHaveCount(2);
  // Drop: the pane under the pointer splits and the tab lands in the new half.
  await drag(() => page.mouse.up());
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await expect(page.getByRole('tab', { name: 'Match & replace' })).toHaveAttribute('aria-selected', 'true');
});

test('dock: a panel in the background ignores keys meant for the one on screen', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Intercept' }).click();
  await setIntercept(true);
  const pending = viaProxy(PROXY_PORT, `${TARGET}/background-keys`);
  const item = page.locator('.list li button', { hasText: '/background-keys' });
  await expect(item).toBeVisible();

  // History is in front now; Intercept is mounted but hidden. D would drop the request if it listened.
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.getByRole('tab', { name: 'Intercept' })).toHaveAttribute('aria-selected', 'false');
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('d');
  await page.keyboard.press('Shift+F');
  await page.waitForTimeout(400);

  await nav.getByRole('button', { name: 'Intercept' }).click();
  await expect(item).toBeVisible();
  await page.getByRole('button', { name: 'Forward', exact: true }).click();
  expect((await pending).status).toBe(200);
  await setIntercept(false);
});

test('dock: layouts can be saved, exported and imported', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
  await layoutMenu('Save or manage layouts…');
  const dlg = page.getByRole('dialog', { name: 'Layouts' });
  await dlg.getByLabel('Name for the current layout').fill('mine');
  await dlg.getByRole('button', { name: 'Save current layout' }).click();
  await expect(dlg.getByText('Saved “mine”.')).toBeVisible();
  await dlg.getByRole('button', { name: 'Delete' }).click();
  await expect(dlg.getByText('Nothing saved yet.')).toBeVisible();

  await dlg.getByLabel('Paste layouts to import').fill('{"nope":1}');
  await dlg.getByRole('button', { name: 'Import pasted text' }).click();
  await expect(dlg.getByRole('status')).toContainText('not a Bosun layout file');
  const good = { version: 1, presets: { imported: { kind: 'group', id: 'g1', active: 'repeater', tabs: [{ id: 'repeater', panel: 'repeater' }] } } };
  await dlg.getByLabel('Paste layouts to import').fill(JSON.stringify(good));
  await dlg.getByRole('button', { name: 'Import pasted text' }).click();
  await expect(dlg.getByRole('status')).toContainText('Imported 1 layout');
  await dlg.getByRole('button', { name: 'Apply' }).last().click();
  await expect(page.getByRole('tablist')).toHaveCount(1);
  await expect(page.getByRole('tab', { name: 'Repeater' })).toBeVisible();
  await page.keyboard.press('Escape');
  await layoutMenu('Reset layout');
});

// ---- the viewer -----------------------------------------------------------------------------------------------

async function openFlow(path: string) {
  // New rows are held back while the pointer is over the list (so the list never moves under it): keep it elsewhere.
  await page.mouse.move(2, 2);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  // Match the path cell exactly: a MIME of application/json would otherwise match "/json" too.
  await page.locator('.row', { has: page.locator('.c-path', { hasText: new RegExp(`^${path}$`) }) }).first().click();
}

test('viewer: a large JSON body is pretty-printed, windowed, searchable and scrolls quickly', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/json`);
  await openFlow('/json');
  const resp = page.locator('.msg').nth(1);
  await resp.getByRole('button', { name: 'pretty', exact: true }).click();
  const code = resp.getByRole('textbox', { name: 'Response' });
  await expect(code).toContainText('"item-0"');
  // Tens of thousands of lines, but only the ones on screen are in the page.
  const rows = await resp.locator('.ln-row').count();
  expect(rows).toBeGreaterThan(5);
  expect(rows).toBeLessThan(200);
  // Syntax colour comes from spans, not markup.
  await expect(resp.locator('.sx-key').first()).toBeVisible();

  // Scroll through the whole body in steps; every frame must settle quickly and the window must stay small.
  const ms = await code.evaluate(async (el) => {
    const t0 = performance.now();
    for (let i = 0; i <= 60; i++) {
      el.scrollTop = (el.scrollHeight - el.clientHeight) * (i / 60);
      await new Promise((r) => requestAnimationFrame(() => r(null)));
    }
    return performance.now() - t0;
  });
  expect(ms).toBeLessThan(4000);
  await expect(resp.locator('.ln-row').last()).toContainText('}');
  expect(await resp.locator('.ln-row').count()).toBeLessThan(200);

  // Ctrl+F searches the whole text, including lines that are not in the page.
  await code.focus();
  await page.keyboard.press('Control+f');
  await resp.getByLabel('Find in message').fill('item-2400"');
  await expect(resp.getByRole('status').filter({ hasText: /of 1$/ })).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(code).toContainText('"item-2400"');
  await expect(resp.locator('.hit.cur')).toBeVisible();
  await page.keyboard.press('Escape');
});

test('viewer: a gRPC response shows its fields, a project schema names them, and the Repeater edits the frames as text', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/shop.v1.Shop/Get`);
  await openFlow('/shop.v1.Shop/Get');
  const resp = page.locator('.msg').nth(1);
  await resp.getByRole('button', { name: 'pretty', exact: true }).click();
  const code = resp.getByRole('textbox', { name: 'Response' });
  await expect(code).toContainText('1: 7');
  await expect(code).toContainText('2: "hi"');
  await expect(code).toContainText('@trailers');

  // A schema, kept in the project, gives the fields their names.
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Decoder' }).click();
  const dp = page.getByRole('tabpanel', { name: 'Decoder', exact: true });
  await dp.locator('summary').click();
  await dp.getByLabel('Protobuf schema').fill(
    'syntax = "proto3"; package shop.v1; message Item { int32 id = 1; string name = 2; } service Shop { rpc Get (Item) returns (Item); }',
  );
  await dp.getByRole('button', { name: 'Save to project' }).click();
  await expect(dp.getByText('Saved to the project.')).toBeVisible();
  await openFlow('/shop.v1.Shop/Get');
  const named = page.locator('.msg').nth(1);
  await named.getByRole('button', { name: 'pretty', exact: true }).click();
  await expect(named.getByRole('textbox', { name: 'Response' })).toContainText('name: "hi"');

  // In the Repeater a gRPC request is edited as text and goes out as frames.
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByRole('button', { name: '+', exact: true }).click();
  await rp.getByLabel('Scheme').selectOption('http');
  await rp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await rp.getByLabel('Port').fill(String(TARGET_PORT));
  const editor = rp.getByLabel('Request', { exact: true });
  await editor.click();
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('POST /shop.v1.Shop/Get HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/grpc\n\n');
  await rp.getByRole('button', { name: 'gRPC', exact: true }).click();
  const decoded = rp.getByLabel('Request (gRPC messages)');
  await decoded.click();
  await page.keyboard.type('@message\nid: 9\nname: "yo"\n');
  await rp.getByRole('button', { name: 'hex', exact: true }).click();
  await expect(rp.getByLabel('Request', { exact: true })).toHaveValue(/00 00 00 00 06 08 09 12 02 79 6f/);
  // Back in the gRPC view the frames read as text again.
  await rp.getByRole('button', { name: 'gRPC', exact: true }).click();
  await expect(rp.getByLabel('Request (gRPC messages)')).toContainText('name: "yo"');
});

test('viewer: the edited request shows what changed, and a header can filter the history', async () => {
  await openFlow('/echo');
  await page.getByRole('button', { name: 'Changes' }).click();
  const added = page.locator('.diff .add', { hasText: 'X-Edited-By-Test' });
  await expect(added).toBeVisible();
  await expect(page.locator('.diff .w', { hasText: 'X-Edited-By-Test' }).or(added).first()).toBeVisible();

  await page.getByRole('button', { name: 'Request / Response', exact: true }).click();
  const req = page.locator('.msg').first();
  await req.getByRole('button', { name: 'headers', exact: true }).click();
  await req.getByRole('button', { name: 'Filter history by X-Edited-By-Test' }).click();
  await expect(page.getByLabel('Filter', { exact: true })).toHaveValue(/"X-Edited-By-Test: yes"/);
  await expect(page.locator('.row', { hasText: '/echo' })).toBeVisible();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toHaveCount(0);
  await page.getByLabel('Filter', { exact: true }).fill('');
  await page.getByLabel('Filter', { exact: true }).press('Enter');
  await req.getByRole('button', { name: 'raw', exact: true }).click();
});

test('viewer: the render view follows the UI theme and stays sandboxed', async () => {
  await openFlow('/evil');
  await page.getByRole('button', { name: 'render', exact: true }).nth(1).click();
  const frame = page.locator('iframe.render');
  await expect(frame).toHaveAttribute('sandbox', '');
  const doc = await frame.getAttribute('srcdoc');
  // The scheme is a <meta> placed after the doctype (before it, the page would fall into quirks mode).
  expect(doc).toMatch(/^<!doctype html><meta name="color-scheme" content="(dark|light)">/i);
  await page.locator('.msg').nth(1).getByRole('button', { name: 'raw', exact: true }).click();
});

// ---- commands, filter, selection, menus, drag and drop -----------------------------------------------------------

const filterBox = () => page.getByLabel('Filter', { exact: true });
async function applyFilter(q: string) {
  await filterBox().fill(q);
  await filterBox().press('Enter');
}

test('palette: Ctrl+K runs a command, opens a request by number, and Escape closes it', async () => {
  await layoutMenu('Reset layout');
  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('Control+k');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await expect(dlg).toBeVisible();
  await dlg.getByRole('combobox').fill('open sett');
  await expect(dlg.getByRole('option').first()).toContainText('Open Settings');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('tab', { name: 'Settings' })).toHaveAttribute('aria-selected', 'true');

  await page.keyboard.press('Control+k');
  await dlg.getByRole('combobox').fill('#1');
  await expect(dlg.getByRole('option').first()).toContainText('Open request #1');
  await page.keyboard.press('Enter');
  await expect(page.locator('footer')).toContainText('Request #1');

  await page.keyboard.press('Control+k');
  await expect(dlg).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();
});

test('shortcuts: Alt+H opens History, Alt+P is the request switcher, a nonsense search shows the term', async () => {
  await layoutMenu('Reset layout');
  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('Alt+h');
  await expect(page.getByRole('tab', { name: /history/i }).first()).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Alt+p');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await expect(dlg).toBeVisible();
  await expect(dlg.getByRole('combobox')).toHaveValue('~');
  await dlg.getByRole('combobox').fill('~zzqxnomatch');
  await expect(dlg.getByRole('status')).toContainText('No request matches “zzqxnomatch”');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Control+k');
  await dlg.getByRole('combobox').fill('qqzzxx');
  await expect(dlg.getByRole('status')).toContainText('Nothing matches “qqzzxx”');
  await page.keyboard.press('Escape');
});

test('shortcuts: a bare-key binding does not fire while typing; Settings rebinds with the keyboard and resets', async () => {
  await page.keyboard.press('Control+k');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await dlg.getByRole('combobox').fill('open settings');
  await page.keyboard.press('Enter');
  const sec = page.getByTestId('shortcuts');
  await sec.getByLabel('Filter shortcuts').fill('Open Intruder');
  await sec.getByRole('button', { name: 'Add a binding for Open Intruder' }).click();
  await page.keyboard.press('Alt+g');
  await expect(sec.getByRole('status')).toContainText('Bound Alt+G to Open Intruder');
  await expect(sec.locator('kbd', { hasText: 'Alt+G' })).toBeVisible();
  // Typing in the filter box (a text field) with a modifier chord still reaches the app.
  await sec.getByLabel('Filter shortcuts').focus();
  await page.keyboard.press('Alt+g');
  await expect(page.getByRole('tab', { name: 'Intruder' })).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click(); // the chord opened Intruder over Settings
  await sec.getByRole('button', { name: 'Reset Open Intruder to default' }).click();
  await expect(sec.getByRole('status')).toContainText('back to its default');
  // A key the browser keeps is refused.
  await sec.getByRole('button', { name: 'Add a binding for Open Intruder' }).click();
  await page.keyboard.press('Control+t');
  await expect(sec.getByRole('status')).toContainText('would never reach Bosun');
  await page.keyboard.press('Escape');
});

test('filter bar: terms become chips, a bad term is explained, and filters can be saved', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();

  await applyFilter('method:POST');
  await expect(page.locator('.chip', { hasText: 'method:POST' })).toBeVisible();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Remove method:POST' }).click();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();

  await filterBox().fill('status:abc');
  await expect(page.getByText(/status: expects/)).toBeVisible();

  await applyFilter('host:127.0.0.1 status:2xx');
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Save the applied filter as…' }).click();
  await page.getByLabel('Name for this filter').fill('local ok');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await applyFilter('');
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'local ok', exact: true }).click();
  await expect(filterBox()).toHaveValue('host:127.0.0.1 status:2xx');
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Delete “local ok”' }).click();
  await applyFilter('');
});

test('query bar: or, not and groups run on the server, keys complete, a mistake is refused, saved filters outlive a reload', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/q-alpha`);
  await viaProxy(PROXY_PORT, `${TARGET}/q-beta`);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  const alpha = page.locator('.row', { hasText: '/q-alpha' });
  const beta = page.locator('.row', { hasText: '/q-beta' });
  await applyFilter('');
  await expect(alpha).toBeVisible();
  await expect(beta).toBeVisible();

  // Operators, groups and a newer key (path:) are the server's.
  await applyFilter('(path:q-alpha or path:nothing-like-it) -ext:css');
  await expect(alpha).toBeVisible();
  await expect(beta).toHaveCount(0);
  await applyFilter('host:127.0.0.1 not path:q-alpha path:q-');
  await expect(beta).toBeVisible();
  await expect(alpha).toHaveCount(0);
  await expect(page.locator('.chip', { hasText: 'path:q-' }).first()).toBeVisible();

  // Completion: a key from a prefix, then a value; Tab takes the first suggestion.
  await filterBox().fill('meth');
  await expect(page.getByRole('listbox', { name: 'Suggestions' }).getByRole('option', { name: /method:/ })).toBeVisible();
  await filterBox().press('Tab');
  await expect(filterBox()).toHaveValue('method:');
  await expect(page.getByRole('listbox', { name: 'Suggestions' }).getByRole('option', { name: /^GET/ })).toBeVisible();
  await filterBox().press('ArrowDown');
  await filterBox().press('Enter');
  await expect(filterBox()).toHaveValue('method:GET');
  await filterBox().press('Enter');
  await expect(alpha).toBeVisible();
  await expect(beta).toBeVisible();

  // A mistake is explained and nothing is applied: the list and the applied line stay as they were.
  await filterBox().fill('status:banana path:q-alpha');
  await filterBox().press('Enter');
  await expect(page.getByRole('alert')).toContainText('status: expects');
  await expect(beta).toBeVisible();
  await expect(page.locator('.chip', { hasText: 'method:GET' })).toBeVisible();

  // Saved on the server, so a reload (which drops everything the page held) still has it, and it re-runs.
  await applyFilter('path:q-alpha or path:q-beta');
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Save the applied filter as…' }).click();
  await page.getByLabel('Name for this filter').fill('both q');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await page.evaluate(() => localStorage.clear());
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:q-alpha');
  await expect(beta).toHaveCount(0);
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'both q', exact: true }).click();
  await expect(filterBox()).toHaveValue('path:q-alpha or path:q-beta');
  await expect(alpha).toBeVisible();
  await expect(beta).toBeVisible();
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Delete “both q”' }).click();
  await applyFilter('');
});

test('history table: sort by a column on the server, choose columns, highlight and tag the selection', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/t-alpha`);
  await viaProxy(PROXY_PORT, `${TARGET}/t-beta`);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:/t-');
  const rows = page.getByRole('listbox', { name: 'HTTP history' }).getByRole('option');
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText('/t-beta'); // newest first

  // Sorting is the server's: descending first, then ascending, then back to the newest-first order.
  const pathHead = page.getByRole('columnheader', { name: /^Path/ });
  await pathHead.getByRole('button').click();
  await expect(pathHead).toHaveAttribute('aria-sort', 'descending');
  await expect(rows.first()).toContainText('/t-beta');
  await pathHead.getByRole('button').click();
  await expect(pathHead).toHaveAttribute('aria-sort', 'ascending');
  await expect(rows.first()).toContainText('/t-alpha');
  await pathHead.getByRole('button').click();
  await expect(pathHead).toHaveAttribute('aria-sort', 'none');
  await expect(rows.first()).toContainText('/t-beta');

  // Columns: Host can go, Duration can come, and the choice survives a reload (it is a preference of the browser).
  await expect(page.getByRole('columnheader', { name: 'Host' })).toBeVisible();
  await page.getByRole('button', { name: 'Columns' }).click();
  await page.getByRole('menuitemradio', { name: 'Host' }).click();
  await expect(page.getByRole('columnheader', { name: 'Host' })).toHaveCount(0);
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.getByRole('columnheader', { name: 'Host' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Columns' }).click();
  await page.getByRole('menuitemradio', { name: 'Host' }).click();
  await expect(page.getByRole('columnheader', { name: 'Host' })).toBeVisible();

  // Highlight one row from its menu, tag both from the selection bar, and find them again by tag.
  await applyFilter('path:/t-');
  await rows.first().click({ button: 'right' });
  await page.getByRole('menuitem', { name: 'Green', exact: true }).click();
  await expect(rows.first()).toHaveAttribute('data-hl', 'green');
  await rows.first().click();
  await rows.nth(1).click({ modifiers: ['Shift'] });
  await page.getByRole('button', { name: 'Tag…' }).click();
  await page.getByLabel(/Tag for 2 requests/).fill('review');
  await page.getByRole('button', { name: 'Add tag' }).click();
  await applyFilter('tag:review');
  await expect(rows).toHaveCount(2);
  await applyFilter('tag:hl:green');
  await expect(rows).toHaveCount(1);
  await applyFilter('');
});

test('history: shift-click and Ctrl+A select several, delete can be undone, and an undone delete changes nothing', async () => {
  await page.mouse.move(2, 2);
  for (const p of ['ms-a', 'ms-b', 'ms-c']) await viaProxy(PROXY_PORT, `${TARGET}/${p}`);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const row = (p: string) => page.locator('.row', { hasText: `/${p}` });
  await row('ms-c').click();
  await row('ms-a').click({ modifiers: ['Shift'] });
  await expect(page.getByRole('region', { name: 'Selection' })).toContainText('3 selected');

  await page.getByRole('region', { name: 'Selection' }).getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(row('ms-a')).toHaveCount(0);
  await page.getByRole('button', { name: 'Undo' }).click();
  await expect(row('ms-a')).toBeVisible();
  await expect(row('ms-c')).toBeVisible();

  // Ctrl+A in the list selects every row; Escape drops back to one.
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Control+a');
  await expect(page.getByRole('region', { name: 'Selection' })).toContainText('selected');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('region', { name: 'Selection' })).toHaveCount(0);

  // Let a delete run its course: after the undo window the flows are gone from the server too.
  await row('ms-b').click();
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Delete');
  await expect(row('ms-b')).toHaveCount(0);
  await expect(page.getByText('Deleted 1 request.')).toBeHidden({ timeout: 9000 });
  await page.reload();
  await signedIn();
  await expect(row('ms-b')).toHaveCount(0);
  await expect(row('ms-a')).toBeVisible();
});

test('context menu: a row offers its actions, Escape closes it, and Send to Repeater fills the Repeater', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const r = page.locator('.row', { hasText: '/hello-history' });
  await r.click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Request actions' });
  await expect(menu).toBeVisible();
  for (const name of ['Repeater', 'URL', 'as cURL', 'Add host to scope', 'Delete']) await expect(menu.getByRole('menuitem', { name, exact: true })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(menu).toBeHidden();

  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Repeater', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Repeater' })).toHaveAttribute('aria-selected', 'true');
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await expect(rp.getByLabel('Host', { exact: true })).toHaveValue('127.0.0.1');
  await expect(rp.getByLabel('Request')).toContainText('GET /hello-history');
});

test('context menu: Send to Access matrix lists the request as a probe', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Access matrix', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Access matrix' })).toHaveAttribute('aria-selected', 'true');
  const mp = page.getByRole('tabpanel', { name: 'Access matrix', exact: true });
  await expect(mp.getByLabel('Probes')).toHaveValue(/\d+ alice - GET \/hello-history/);
  await expect(mp.getByRole('button', { name: 'Run matrix' })).toBeEnabled();
});

test('send to: a response body goes to the Decoder, and a request and a response to the two sides of the Comparer', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const r = page.locator('.row', { hasText: '/hello-history' });
  const menu = page.getByRole('menu', { name: 'Request actions' });

  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Decoder: response', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Decoder' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByLabel('Decoder input')).toHaveValue('hello from /hello-history');

  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Comparer: request as A', exact: true }).click();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Comparer: response as B', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Comparer' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByLabel('Left side')).toHaveValue(/^GET \/hello-history/);
  await expect(page.getByLabel('Right side')).toHaveValue(/^HTTP\/1\.1 200/);
});

test('export: a HAR file is saved with secrets redacted, and keeps them only when asked', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/export-me?x=1`, { cookie: 'sid=topsecret', authorization: 'Bearer tok123' });
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:/export-me');
  const row = page.locator('.row', { hasText: '/export-me' });
  await expect(row).toBeVisible();
  const menu = page.getByRole('menu', { name: 'Request actions' });
  const download = async () => {
    await row.click({ button: 'right' });
    const [dl] = await Promise.all([page.waitForEvent('download'), menu.getByRole('menuitem', { name: 'Export as HAR…' }).click()]);
    expect(dl.suggestedFilename()).toMatch(/\.har$/);
    return fs.readFileSync((await dl.path())!, 'utf8');
  };
  const redacted = await download();
  const har = JSON.parse(redacted);
  expect(har.log.version).toBe('1.2');
  expect(har.log.entries).toHaveLength(1);
  expect(har.log.entries[0].request.url).toBe(`${TARGET}/export-me?x=1`);
  expect(har.log.entries[0].request.queryString).toEqual([{ name: 'x', value: '1' }]);
  expect(har.log.entries[0].response.content.text).toBe('hello from /export-me');
  expect(redacted).not.toContain('topsecret');
  expect(redacted).not.toContain('tok123');
  expect(redacted).toContain('sid=REDACTED');

  await row.click({ button: 'right' });
  await menu.getByRole('menuitemradio', { name: 'Keep cookies and authorization values' }).click();
  const kept = await download();
  expect(kept).toContain('topsecret');
  expect(kept).toContain('Bearer tok123');
  // Put the preference back so later tests start from the default.
  await row.click({ button: 'right' });
  await expect(menu.getByRole('menuitemradio', { name: 'Keep cookies and authorization values' })).toHaveAttribute('aria-checked', 'true');
  await menu.getByRole('menuitemradio', { name: 'Keep cookies and authorization values' }).click();
  await applyFilter('');
});

test('findings: a response is searched for scripts and resources, shown as text, and a CSRF page is downloaded', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:/evil');
  const row = page.locator('.row', { hasText: '/evil' }).first();
  await expect(row).toBeVisible();
  const before = hits.length;
  await row.click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Request actions' });
  await menu.getByRole('menuitem', { name: 'Comments, scripts and references' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Findings' });
  await expect(panel.getByRole('row', { name: /Inline script.*from=inline-script/ })).toBeVisible();
  await expect(panel.getByRole('row', { name: /Resource.*\/missing\.png/ })).toBeVisible();
  // The hostile page's text is only text: nothing in it ran or was fetched.
  await page.waitForTimeout(300);
  expect(hits.length).toBe(before);
  await panel.getByRole('searchbox', { name: 'Filter findings' }).fill('missing');
  await expect(panel.getByRole('row', { name: /Inline script/ })).toHaveCount(0);

  const [dl] = await Promise.all([page.waitForEvent('download'), panel.getByRole('button', { name: 'CSRF proof of concept' }).click()]);
  expect(dl.suggestedFilename()).toMatch(/^csrf-poc-\d+\.html$/);
  const html = fs.readFileSync((await dl.path())!, 'utf8');
  expect(html).toContain('method="get"');
  expect(html).not.toContain('<script>');
  await applyFilter('');
});

test('host analysis: the endpoints and parameters of a host are counted across the history', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  // Three requests to one endpoint with different ids, so the analysis folds them into one row.
  for (const n of [11, 12, 13]) {
    expect(await viaProxy(PROXY_PORT, `${TARGET}/analysis-probe/${n}?page=${n}&sort=asc`)).toMatchObject({ status: 200 });
  }
  // The proxy answers before the recorder has written the flow, and a server-side filter holds late arrivals behind
  // "N new", so apply the filter again until the three are in the list.
  const row = page.locator('.row', { hasText: '/analysis-probe/13' }).first();
  await expect(async () => {
    await applyFilter('path:/analysis-probe');
    await expect(row).toBeVisible({ timeout: 1500 });
  }).toPass({ timeout: 15_000 });
  await row.click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Analyse this host…' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Host analysis' });
  const endpoint = panel.getByRole('table', { name: 'Endpoints' }).getByRole('row', { name: /\/analysis-probe\/\{n\}/ });
  await expect(endpoint).toBeVisible();
  await expect(endpoint).toContainText('GET');
  await expect(endpoint.getByRole('cell').nth(2)).toHaveText('3');
  await expect(endpoint).toContainText('page, sort');
  const page_ = panel.getByRole('table', { name: 'Parameters' }).getByRole('row', { name: /^query page / });
  await expect(page_).toContainText('11 · 12 · 13');
  await panel.getByRole('searchbox', { name: 'Filter the analysis' }).fill('nothing-like-this');
  await expect(panel.getByRole('table', { name: 'Endpoints' }).getByText('Nothing matches.')).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
});

test('organizer: a request is saved for follow-up with a status and a note, and both survive a reload', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Organizer', exact: true }).click();
  await expect(page.getByText('Saved 1 request to the Organizer.')).toBeVisible();

  await page.getByRole('navigation').getByRole('button', { name: 'Organizer' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Organizer', exact: true });
  const row = panel.getByRole('row', { name: /hello-history/ });
  await expect(row).toBeVisible();
  await row.getByRole('combobox', { name: /Status of request/ }).selectOption('in_progress');
  await row.getByLabel(/Note for request/).fill('check the cache headers');
  await row.getByLabel(/Note for request/).blur();
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'Organizer' }).click();
  const again = page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByRole('row', { name: /hello-history/ });
  await expect(again.getByRole('combobox', { name: /Status of request/ })).toHaveValue('in_progress');
  await expect(again.getByLabel(/Note for request/)).toHaveValue('check the cache headers');

  // The status filter, then Remove (the request stays in the history).
  await page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByLabel('Show').selectOption('done');
  await expect(page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByText('Nothing is done.')).toBeVisible();
  await page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByLabel('Show').selectOption('all');
  await again.getByRole('button', { name: /Remove request/ }).click();
  await expect(page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByText('Nothing saved yet.')).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();
});

test('intruder: a request sent from the history menu is attacked with a list, grep, sort and filter', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Intruder', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Intruder' })).toHaveAttribute('aria-selected', 'true');
  const ip = page.getByRole('tabpanel', { name: 'Intruder', exact: true });
  await expect(ip.getByLabel('Host', { exact: true })).toHaveValue('127.0.0.1');
  await expect(ip.getByLabel('Request with positions')).toHaveValue(/^GET \/hello-history/);

  // Mark a position by hand and give three payloads.
  await ip.getByLabel('Request with positions').fill('GET /intr-§one§ HTTP/1.1\nHost: 127.0.0.1\n\n');
  await expect(ip.getByTestId('intruder-positions')).toHaveText('1 position');
  await ip.getByLabel('Payloads 1').fill('alpha\nbeta\ngamma');
  await ip.getByRole('button', { name: 'Add match rule' }).click();
  await ip.getByLabel('Match text 1').fill('intr-beta');
  await ip.getByRole('button', { name: 'Preview' }).click();
  await expect(ip.getByTestId('intruder-plan')).toContainText('3 requests');

  await ip.getByTestId('intruder-start').click();
  await expect(ip.getByTestId('intruder-state')).toContainText('completed: 3 of 3');
  const results = ip.getByTestId('intruder-results');
  for (const p of ['alpha', 'beta', 'gamma']) await expect(results.getByRole('option', { name: new RegExp(p) })).toContainText('200');

  // The grep rule matched the one answer that has the text, and the filter narrows to it.
  await ip.getByLabel('Filter results').fill('match');
  await expect(results.getByRole('option')).toHaveCount(1);
  await expect(results.getByRole('option').first()).toContainText('beta');
  await ip.getByLabel('Filter results').fill('');

  // Sorting by payload, descending, puts gamma first.
  await ip.getByRole('button', { name: /^Payload/ }).click();
  await ip.getByRole('button', { name: /^Payload/ }).click();
  await expect(results.getByRole('option').first()).toContainText('gamma');

  // The history query bar's language runs on the server over each result's flow.
  await ip.getByTestId('intruder-query').fill('path:beta');
  await ip.getByTestId('intruder-query').press('Enter');
  await expect(results.getByRole('option')).toHaveCount(1);
  await expect(results.getByRole('option').first()).toContainText('beta');
  await ip.getByTestId('intruder-query').fill('status:abc');
  await ip.getByTestId('intruder-query').press('Enter');
  await expect(ip.getByText(/query:/)).toBeVisible();
  await ip.getByTestId('intruder-query').fill('');
  await ip.getByTestId('intruder-query').press('Enter');
  await expect(results.getByRole('option')).toHaveCount(3);

  // The sends are in the history as the Intruder's.
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/intr-alpha' }).first()).toBeVisible();
});

test('shortcuts: Ctrl+R sends to the Repeater without reloading, and ? lists every shortcut and any conflict', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/hello-history' }).click();
  await page.evaluate(() => ((window as unknown as { __mark: number }).__mark = 1));
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Control+r');
  await expect(page.getByRole('tab', { name: 'Repeater' })).toHaveAttribute('aria-selected', 'true');
  expect(await page.evaluate(() => (window as unknown as { __mark?: number }).__mark)).toBe(1);

  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('?');
  const help = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
  await expect(help).toBeVisible();
  await expect(help).toContainText('Command palette');
  await expect(help).toContainText('Send to Repeater');
  await expect(help.getByRole('heading', { name: 'Conflicts' })).toBeVisible();
  await expect(help).toContainText('None');
  await page.keyboard.press('Escape');
  await expect(help).toBeHidden();
});

test('drag and drop: dropping requests on a pane opens the Repeater there with one tab each', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const src = page.locator('.row', { hasText: '/hello-history' }).first();
  const target = await page.locator('#pane-flow').boundingBox();
  expect(target).toBeTruthy();
  await src.dragTo(page.locator('#pane-flow'), { targetPosition: { x: target!.width / 2, y: target!.height - 10 } });
  await expect(page.getByRole('tablist')).toHaveCount(3);
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await expect(rp.getByLabel('Request')).toContainText('GET /hello-history');
});

test('deep link: the address names the open request and a reload brings it back', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).first().click();
  await expect.poll(() => page.url()).toMatch(/#history\?flow=\d+$/);
  const id = /flow=(\d+)/.exec(page.url())![1];
  await page.reload();
  await signedIn();
  await expect(page.locator('footer')).toContainText(`Request #${id}`);
  await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from /hello-history');
});

// ---- pop-out windows ---------------------------------------------------------------------------------------------

test('pop-out: a tab moves to its own window, follows the selection, and comes back', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  // The request panel leaves the main window.
  await page.getByRole('tab', { name: 'Request / response' }).click({ button: 'right' });
  const popupPromise = page.context().waitForEvent('page');
  await page.getByRole('menuitem', { name: 'Move to a new window' }).click();
  const popup = await popupPromise;
  await popup.waitForLoadState('domcontentloaded');
  await expect(page.getByRole('tab', { name: 'Request / response' })).toHaveCount(0);

  // It is the same app, signed in through the shared session, showing only that panel.
  await expect(popup.getByRole('tab', { name: 'Request / response' })).toBeVisible();
  await expect(popup.getByRole('button', { name: 'Return to main window' })).toBeVisible();
  expect(popup.url()).toContain('#/popout/');

  // Selecting a request in the main window shows it in the pop-out (ids travel, the pop-out fetches the bodies).
  await page.locator('.row', { hasText: '/hello-history' }).first().click();
  await expect(popup.locator('.msg').nth(1).locator('.code')).toContainText('hello from /hello-history', { timeout: 10000 });

  // Return: the window closes and the panel is back in the main window.
  const closed = popup.waitForEvent('close');
  await popup.getByRole('button', { name: 'Return to main window' }).click();
  await closed;
  await expect(page.getByRole('tab', { name: 'Request / response' })).toBeVisible({ timeout: 5000 });
});

test('pop-out: closing the window by hand also brings its panel back', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('tab', { name: 'Request / response' }).click({ button: 'right' });
  const popupPromise = page.context().waitForEvent('page');
  await page.getByRole('menuitem', { name: 'Move to a new window' }).click();
  const popup = await popupPromise;
  await popup.waitForLoadState('domcontentloaded');
  await expect(page.getByRole('tab', { name: 'Request / response' })).toHaveCount(0);
  await popup.close();
  await expect(page.getByRole('tab', { name: 'Request / response' })).toBeVisible({ timeout: 8000 });
});

// ---- accessibility ----------------------------------------------------------------------------------------------

/** Structural checks that need no extra package: every control has a name, every ARIA reference resolves, no id twice. */
async function a11yIssues(): Promise<string[]> {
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

for (const theme of ['dark', 'dark-hc', 'light'] as const) {
  test(`accessibility (${theme}): controls have names, references resolve, dialogs and menus are labelled`, async () => {
    await page.evaluate((t) => localStorage.setItem('bosun.theme', t), theme);
    await page.reload();
    await signedIn();
    await layoutMenu('Reset layout');
    await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
    await applyFilter('host:127.0.0.1');
    await page.locator('.row', { hasText: '/hello-history' }).first().click();
    await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from');

    expect(await a11yIssues(), 'main view').toEqual([]);

    await page.locator('.row', { hasText: '/hello-history' }).first().click({ button: 'right' });
    await expect(page.getByRole('menu', { name: 'Request actions' })).toBeVisible();
    expect(await a11yIssues(), 'context menu').toEqual([]);
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Layout' }).click();
    await expect(page.getByRole('menu', { name: 'Layout' })).toBeVisible();
    expect(await a11yIssues(), 'layout menu').toEqual([]);
    await page.keyboard.press('Escape');

    for (const [open, dialog] of [['Control+k', 'Command palette'], ['?', 'Keyboard shortcuts']] as const) {
      await page.locator('body').click({ position: { x: 3, y: 3 } });
      await page.keyboard.press(open);
      await expect(page.getByRole('dialog', { name: dialog })).toBeVisible();
      expect(await a11yIssues(), dialog).toEqual([]);
      await page.keyboard.press('Escape');
    }

    await layoutMenu('Save or manage layouts…');
    await expect(page.getByRole('dialog', { name: 'Layouts' })).toBeVisible();
    expect(await a11yIssues(), 'layouts dialog').toEqual([]);
    await page.keyboard.press('Escape');

    for (const panel of ['Intercept', 'Repeater', 'Intruder', 'Match & replace', 'Target', 'Projects', 'Settings']) {
      await page.getByRole('navigation').getByRole('button', { name: panel }).click();
      expect(await a11yIssues(), panel).toEqual([]);
    }
    await page.evaluate(() => localStorage.removeItem('bosun.theme'));
  });
}

test('themes: the account menu offers every theme, an unknown stored value reads as system, and forced colors still render', async () => {
  const pick = async (name: string) => {
    await page.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
    await page.getByRole('menuitemradio', { name, exact: true }).click();
  };
  await pick('Dark, high contrast');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark-hc');
  expect(await page.evaluate(() => localStorage.getItem('bosun.theme'))).toBe('dark-hc');
  await page.reload();
  await signedIn();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark-hc');

  // Forced colors replace the palette; the chrome must still be there.
  for (const t of ['Dark, high contrast', 'Light']) {
    await pick(t);
    await page.emulateMedia({ forcedColors: 'active' });
    await expect(page.getByRole('navigation', { name: 'Panels' })).toBeVisible();
    await expect(page.getByRole('tab').first()).toBeVisible();
    await expect(page.getByRole('banner')).toBeVisible(); // axe cannot judge colour contrast here: the browser owns the palette
    await page.emulateMedia({ forcedColors: 'none' });
  }

  // A value this build does not know (from a newer one) falls back to the system theme instead of breaking.
  await page.evaluate(() => localStorage.setItem('bosun.theme', 'solarized'));
  await page.reload();
  await signedIn();
  await expect(page.locator('html')).toHaveAttribute('data-theme', /^(dark|light)$/);
  await pick('Dark');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
});

test('layout: Triage, stacked, and the flip in the Layout menu, survive a reload', async () => {
  const dir = async () => (await page.locator('.split').first().getAttribute('class')) ?? '';
  await layoutMenu('Reset layout');
  expect(await dir()).toContain('horiz');
  await layoutMenu('Stack top and bottom');
  expect(await dir()).not.toContain('horiz');
  await page.waitForTimeout(600);
  await page.reload();
  await signedIn();
  expect(await dir()).not.toContain('horiz');
  await layoutMenu('Side by side');
  expect(await dir()).toContain('horiz');
  await layoutMenu('Triage, stacked');
  expect(await dir()).not.toContain('horiz');
  await layoutMenu('Reset layout');
});

/** The axe-core scan: WCAG 2.0 to 2.2 A and AA plus axe's best practices, on whatever is on screen now. */
async function axeViolations(): Promise<string[]> {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze();
  return r.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`);
}

/** Scans the screen as it is and adds what axe finds, labelled, so one run lists every problem. */
async function scan(found: string[], label: string) {
  for (const v of await axeViolations()) found.push(`${label}: ${v}`);
}

for (const theme of ['dark', 'dark-hc', 'light'] as const) {
  test(`axe-core (${theme}): no violations on the main views, menus and dialogs`, async () => {
    test.setTimeout(180_000); // about twenty full-page scans
    const found: string[] = [];
    await page.evaluate((t) => localStorage.setItem('bosun.theme', t), theme);
    await page.reload();
    await signedIn();
    await layoutMenu('Reset layout');
    await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
    await applyFilter('host:127.0.0.1');
    await page.locator('.row', { hasText: '/hello-history' }).first().click();
    await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from');
    await scan(found, 'main view');

    await page.locator('.row', { hasText: '/hello-history' }).first().click({ button: 'right' });
    await expect(page.getByRole('menu', { name: 'Request actions' })).toBeVisible();
    await scan(found, 'context menu');
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Layout' }).click();
    await expect(page.getByRole('menu', { name: 'Layout' })).toBeVisible();
    await scan(found, 'layout menu');
    await page.keyboard.press('Escape');

    for (const [open, dialog] of [['Control+k', 'Command palette'], ['?', 'Keyboard shortcuts']] as const) {
      await page.locator('body').click({ position: { x: 3, y: 3 } });
      await page.keyboard.press(open);
      await expect(page.getByRole('dialog', { name: dialog })).toBeVisible();
      await scan(found, dialog);
      await page.keyboard.press('Escape');
    }

    await layoutMenu('Save or manage layouts…');
    await expect(page.getByRole('dialog', { name: 'Layouts' })).toBeVisible();
    await scan(found, 'layouts dialog');
    await page.keyboard.press('Escape');

    // Every panel the rail offers, so a new panel is scanned without touching this test.
    const nav = page.getByRole('navigation', { name: 'Panels' }).locator('button[data-panel]');
    const count = await nav.count();
    expect(count).toBeGreaterThan(8);
    for (let i = 0; i < count; i++) {
      const name = (await nav.nth(i).getAttribute('aria-label')) ?? '';
      await nav.nth(i).click();
      if (name === 'Repeater') await expect(page.getByRole('tabpanel', { name: 'Repeater', exact: true }).locator('.cm-content').first()).toBeVisible(); // the editor loads lazily
      await scan(found, name);
    }
    await page.evaluate(() => localStorage.removeItem('bosun.theme'));
    expect(found).toEqual([]);
  });
}

test('keyboard only: panes, tabs, the palette and the history list can be driven without a mouse', async () => {
  await layoutMenu('Reset layout');
  await page.locator('body').click({ position: { x: 3, y: 3 } });
  // Alt+1 puts focus on the first pane's active tab (Settings, just opened); the arrows move between its tabs.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await page.keyboard.press('Alt+1');
  await expect(page.getByRole('tab', { name: 'Settings' })).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toBeFocused();
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('End');
  await expect(page.getByRole('tab', { name: 'Settings' })).toBeFocused();
  await page.keyboard.press('Home');
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toBeFocused();

  // The list: / focuses the filter, Escape leaves it.
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('/');
  await expect(filterBox()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(filterBox()).not.toBeFocused();

  // The palette returns focus to where it was.
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Control+k');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('listbox', { name: 'HTTP history' })).toBeFocused();

  // A menu opens from the keyboard, Escape closes it and focus comes back to its button.
  const layoutBtn = page.getByRole('button', { name: 'Layout' });
  await layoutBtn.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('menu', { name: 'Layout' })).toBeVisible();
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('menu', { name: 'Layout' })).toBeHidden();
  await expect(layoutBtn).toBeFocused();
});

/** RFC 6238 (SHA-1, 6 digits, 30 s) for the step that contains `atMs`. */
function totpCode(secretB32: string, atMs: number): string {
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

test('second factor: enrol in Settings, sign in with a code, a wrong code is refused, a recovery code turns it off', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await page.getByRole('button', { name: 'Set up second factor' }).click();
  const secret = (await page.getByTestId('totp-secret').innerText()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  await expect(page.getByTestId('totp-uri')).toContainText(`otpauth://totp/Bosun:${USER}?secret=${secret}`);

  // A wrong code does not turn it on; the right one does and shows the recovery codes once.
  await page.getByLabel('Authentication code').fill('000000');
  await page.getByRole('button', { name: 'Confirm and turn on' }).click();
  await expect(page.locator('.error')).toBeVisible();
  await page.getByLabel('Authentication code').fill(totpCode(secret, Date.now()));
  await page.getByRole('button', { name: 'Confirm and turn on' }).click();
  await expect(page.getByText('Second factor is on.', { exact: true })).toBeVisible();
  const recovery = page.getByRole('list', { name: 'Recovery codes' }).locator('code');
  await expect(recovery).toHaveCount(10);
  const codes = await recovery.allInnerTexts();

  // Sign in again: the password alone gives no session, a wrong code is refused, the right code signs in.
  await signOut();
  await page.getByLabel('Username').fill(USER);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByLabel('Authentication code')).toBeVisible();
  await expect(page.getByText(`${USER} (admin)`)).toHaveCount(0);
  await page.getByLabel('Authentication code').fill('000000');
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.locator('.error')).toBeVisible();
  // The current step was used by the confirmation; the next one is inside the window.
  await page.getByLabel('Authentication code').fill(totpCode(secret, Date.now() + 30_000));
  await page.getByRole('button', { name: 'Verify' }).click();
  await signedIn();

  // Turn it off with a recovery code, so the tests after this one sign in with a password alone.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await expect(page.getByText(/Recovery codes left: \d+/)).toBeVisible();
  await page.getByLabel('Code to confirm').fill(codes[0]);
  await page.getByRole('button', { name: 'Turn off second factor' }).click();
  await expect(page.getByText('Second factor is off.', { exact: true })).toBeVisible();
  await layoutMenu('Reset layout');
});

test('sequencer: a live capture of random cookies is rated well, a counter is not random, and manual load works', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Sequencer' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Sequencer', exact: true });
  await sp.getByLabel('Scheme').selectOption('http');
  await sp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await sp.getByLabel('Port').fill(String(TARGET_PORT));
  await sp.getByLabel('Name or pattern').fill('seqid');
  await sp.getByLabel('Count', { exact: true }).fill('60');

  await sp.getByLabel('Request').fill('GET /seq-random HTTP/1.1\nHost: 127.0.0.1\n\n');
  await sp.getByRole('button', { name: 'Start capture' }).click();
  await expect(sp.getByRole('status')).toContainText('Done: sent 60 of 60, 60 tokens');
  await expect(sp.locator('[data-verdict]')).toHaveAttribute('data-verdict', 'excellent');
  await expect(sp.getByRole('table', { name: 'Positions' }).locator('tbody tr')).toHaveCount(32);

  await sp.getByLabel('Request').fill('GET /seq-counter HTTP/1.1\nHost: 127.0.0.1\n\n');
  await sp.getByRole('button', { name: 'Start capture' }).click();
  await expect(sp.getByRole('status')).toContainText('Done: sent 60 of 60');
  await expect(sp.locator('[data-verdict]')).toHaveAttribute('data-verdict', 'not_random');
  await expect(sp.getByText('they count up')).toBeVisible();

  // The export is the result as JSON.
  const dl = page.waitForEvent('download');
  await sp.getByRole('button', { name: 'Export JSON' }).click();
  expect((await dl).suggestedFilename()).toBe('bosun-sequencer.json');

  // Manual load: a counter typed in; and the stop switch ends a slow capture.
  await sp.getByRole('button', { name: 'Manual load' }).click();
  await sp.getByLabel('Tokens').fill(Array.from({ length: 40 }, (_, i) => String(1000 + i)).join('\n'));
  await sp.getByRole('button', { name: 'Analyse', exact: true }).click();
  await expect(sp.locator('[data-verdict]')).toHaveAttribute('data-verdict', 'not_random');
  await sp.getByRole('button', { name: 'Live capture' }).click();
  await sp.getByLabel('Pause').fill('200');
  await sp.getByLabel('Count', { exact: true }).fill('500');
  await sp.getByRole('button', { name: 'Start capture' }).click();
  await expect(sp.getByRole('status')).toContainText('Capturing');
  await sp.getByRole('button', { name: 'Stop', exact: true }).click();
  await expect(sp.getByRole('status')).toContainText('Stopped');

  // The requests are in the history as the Repeater's.
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/seq-counter' }).first()).toBeVisible();
});

test('issues: the passive scanner reports what recorded traffic shows, with evidence, and triage survives a reload', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  expect(await viaProxy(PROXY_PORT, `${TARGET}/leaky`)).toMatchObject({ status: 200 });
  await nav.getByRole('button', { name: 'Issues' }).click();
  const panel = () => page.getByRole('tabpanel', { name: 'Issues', exact: true });
  const key = () => panel().getByRole('row', { name: /Private key in a response/ });
  await expect(key()).toBeVisible({ timeout: 20_000 });
  await expect(panel().getByRole('row', { name: /Cookie set without the HttpOnly flag/ }).first()).toBeVisible();
  await expect(panel().getByRole('row', { name: /Server software and version disclosed/ })).toBeVisible();

  // The details show the matched text, highlighted.
  await key().getByRole('button', { name: /Show issue/ }).click();
  const details = panel().getByRole('region', { name: 'Issue details' });
  await expect(details.locator('mark')).toHaveText('-----BEGIN RSA PRIVATE KEY-----');
  await expect(details.getByText('CWE-200')).toBeVisible();

  // Filters and grouping.
  await panel().getByLabel('Severity').selectOption('high');
  await expect(panel().getByRole('row', { name: /Server software/ })).toHaveCount(0);
  await panel().getByLabel('Severity').selectOption('all');
  await panel().getByLabel('Group by').selectOption('rule');
  await expect(panel().getByRole('row', { name: /Private key in a response \(/ })).toBeVisible();
  await panel().getByLabel('Group by').selectOption('none');

  // Triage is stored on the server.
  await details.getByRole('button', { name: 'Mark false positive' }).click();
  await expect(key()).toContainText('False positive');
  await page.reload();
  await nav.getByRole('button', { name: 'Issues' }).click();
  await expect(key()).toContainText('False positive');
  await panel().getByLabel('Status').selectOption('new');
  await expect(key()).toHaveCount(0);

  // The link back to the request.
  await panel().getByLabel('Status').selectOption('all');
  await panel().getByRole('button', { name: /Show issue: Private key/ }).click();
  await panel().getByRole('button', { name: 'Open request' }).click();
  await expect(page.getByText('BEGIN RSA PRIVATE KEY').first()).toBeVisible();
  // The flow viewer marks the evidence as plain text.
  await expect(page.locator('span.ev').first()).toHaveText('-----BEGIN RSA PRIVATE KEY-----');
});

test('checks: a custom check is validated, saved, and after a rescan reports on recorded traffic', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Checks' }).click();
  const panel = () => page.getByRole('tabpanel', { name: 'Checks', exact: true });
  await panel().getByRole('button', { name: 'Add check' }).click();

  // A broken check is refused with the loader's message.
  await panel().getByLabel('New check (YAML)').fill('version: 1\nid: custom-rsa\n');
  await panel().getByRole('button', { name: 'Validate' }).click();
  await expect(panel().getByRole('alert')).toContainText(/not a valid check|missing/i);
  await panel().getByRole('button', { name: 'Save' }).click();
  await expect(panel().getByRole('alert')).toBeVisible();

  await panel().getByLabel('New check (YAML)').fill(
    [
      'version: 1',
      'id: custom-rsa-marker',
      'info:',
      '  name: RSA marker in a response',
      '  severity: medium',
      'passive:',
      '  matchers:',
      '    - type: word',
      '      part: body',
      '      words: ["RSA PRIVATE KEY"]',
      '',
    ].join('\n'),
  );
  await panel().getByRole('button', { name: 'Validate' }).click();
  await expect(panel().getByText('Valid: RSA marker in a response')).toBeVisible();
  await panel().getByRole('button', { name: 'Save' }).click();
  const row = () => panel().getByRole('row', { name: /custom-rsa-marker/ });
  await expect(row()).toBeVisible();

  // Rescan the recorded history; the check fires on /leaky.
  expect(await viaProxy(PROXY_PORT, `${TARGET}/leaky`)).toMatchObject({ status: 200 });
  await panel().getByRole('button', { name: 'Rescan history' }).click();
  await nav.getByRole('button', { name: 'Issues' }).click();
  const issues = page.getByRole('tabpanel', { name: 'Issues', exact: true });
  await expect(issues.getByRole('row', { name: /RSA marker in a response/ })).toBeVisible({ timeout: 20_000 });

  // Switch it off and delete it.
  await nav.getByRole('button', { name: 'Checks' }).click();
  await row().getByLabel('custom-rsa-marker: enabled').uncheck();
  await expect(row().getByLabel('custom-rsa-marker: enabled')).not.toBeChecked();
  page.once('dialog', (d) => d.accept());
  await row().getByRole('button', { name: 'Delete custom-rsa-marker' }).click();
  await expect(row()).toHaveCount(0);
});

test('listeners: one is added and removed live, and a live setting is saved', async () => {
  const extra = PROXY_PORT + 7;
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const box = page.getByTestId('listeners');
  await expect(box.getByTestId('listener-row')).toHaveCount(1);

  await box.getByLabel('Listener address').fill(`127.0.0.1:${extra}`);
  await box.getByRole('button', { name: 'Add listener' }).click();
  await expect(box.getByTestId('listener-row')).toHaveCount(2);
  await expect(box.getByText(`127.0.0.1:${extra}`)).toBeVisible();

  // Traffic through the new listener reaches the target at once, with no restart.
  const r = await viaProxy(extra, `${TARGET}/listener-check`);
  expect(r.status).toBe(200);

  // A non-loopback listener without credentials is refused.
  await box.getByLabel('Listener address').fill('0.0.0.0:0');
  await box.getByRole('button', { name: 'Add listener' }).click();
  await expect(box.getByRole('alert')).toContainText('not on loopback');

  // A live setting is saved and kept across a reload.
  await box.getByLabel('Max connections').fill('512');
  await box.getByRole('button', { name: 'Save' }).click();
  await expect(box.getByText('in effect now')).toBeVisible();
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await expect(page.getByTestId('listeners').getByLabel('Max connections')).toHaveValue('512');

  // Stopping it closes the port.
  const rows = page.getByTestId('listeners').getByTestId('listener-row');
  await rows.filter({ hasText: `127.0.0.1:${extra}` }).getByRole('button', { name: 'Stop' }).click();
  await expect(rows).toHaveCount(1);
  await expect.poll(() => viaProxy(extra, `${TARGET}/listener-check`).then(() => 'open', () => 'closed')).toBe('closed');
});

test('issues: the saved HTML report runs no script and keeps no secrets', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Issues' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Issues', exact: true });
  await panel.getByLabel('Report format').selectOption('html');
  const [download] = await Promise.all([page.waitForEvent('download'), panel.getByRole('button', { name: 'Save report' }).click()]);
  expect(download.suggestedFilename()).toBe('bosun-report.html');
  const path = await download.path();
  const html = fs.readFileSync(path, 'utf8');
  expect(html).toContain('Private key in a response');
  expect(html).not.toMatch(/<script|<a |href=|\son\w+=/i);
  expect(html).not.toContain('leaky=1');

  // Open the file as a browser would, in a page of its own, and watch for script and for network calls.
  const viewer = await page.context().browser()!.newContext();
  const vp = await viewer.newPage();
  const calls: string[] = [];
  const violations: string[] = [];
  vp.on('request', (r) => calls.push(r.url()));
  vp.on('console', (m) => m.text().includes('Content Security Policy') && violations.push(m.text()));
  await vp.route('http://report.invalid/**', (r) => r.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html }));
  await vp.goto('http://report.invalid/report.html');
  await expect(vp.getByRole('heading', { name: 'Bosun issues report' })).toBeVisible();
  expect(await vp.evaluate(() => document.scripts.length)).toBe(0);
  expect(calls.filter((u) => !u.startsWith('http://report.invalid/'))).toEqual([]);
  expect(violations).toEqual([]);
  await viewer.close();
});

test('import: a file from the UI becomes Repeater tabs without a reload', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Import' }).click();
  const ip = page.getByRole('tabpanel', { name: 'Import', exact: true });
  await ip.getByLabel('Import format').selectOption('urls');
  await ip.getByLabel('Import file').setInputFiles({
    name: 'urls.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from(`${TARGET}/imp-one\n${TARGET}/imp-two\n`),
  });
  await ip.getByRole('button', { name: 'Preview' }).click();
  const prev = ip.getByRole('region', { name: 'Import preview' });
  await expect(prev).toContainText('2 requests found');
  await expect(prev).toContainText(`127.0.0.1:${TARGET_PORT}`);
  await expect(prev).toContainText('Check the scope');
  await ip.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(ip.getByRole('status')).toContainText('Imported 2 of 2');
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  // The imported tabs are the last two, named by host.
  await rp.locator('.tabs button').last().click();
  await expect(rp.getByLabel('Request')).toContainText("GET /imp-two ");
  await rp.locator('.tabs button').nth(-2).click();
  await expect(rp.getByLabel('Request')).toContainText("GET /imp-one ");
});

test('spider: a crawl finds the linked pages, leaves the out-of-scope link alone and records the pages in the history', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Spider', exact: true });
  await sp.getByLabel('Start URL').fill(`${TARGET}/spider`);
  pageErrors.length = 0;
  await sp.getByTestId('spider-start').click();
  await expect(sp.getByTestId('spider-state')).toContainText('Done:');
  // The page reads the crawl's lists before the first answer has arrived; that used to throw.
  expect(pageErrors).toEqual([]);
  const rows = sp.getByTestId('spider-pages');
  await expect(rows).toContainText(`${TARGET}/spider/a`);
  await expect(rows).toContainText(`${TARGET}/spider/c`);
  await expect(rows).toContainText('Spider A');
  await expect(sp.getByTestId('spider-out')).toContainText('http://other.invalid/x');
  // The POST form is listed, not sent.
  // The pages are in the history as the crawler's.
  const hist = await page.evaluate(async () => (await fetch('/api/v1/flows?limit=200', { credentials: 'same-origin' })).text());
  expect(hist).toContain('/spider/a');
  expect(hist).toContain('crawler');
  expect(hist).not.toContain('/spider/post');
});

test('scans: a queued scan shows live progress, ends in Done and its probes are in the history as the scanner\'s', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await sc.getByLabel('URLs to scan').fill(`${TARGET}/spider/a?q=boat`);
  await sc.getByTestId('scans-start').click();
  const list = sc.getByTestId('scans-list');
  await expect(list.getByTestId('scan-state').first()).toContainText('Done');
  await expect(list.getByRole('progressbar').first()).toHaveAttribute('aria-valuenow', '100');
  const hist = await page.evaluate(async () => (await fetch('/api/v1/flows?limit=200', { credentials: 'same-origin' })).text());
  expect(hist).toContain('scanner');
});

test('discover: finds the real page on a site that answers 200 to everything, and reports nothing for made-up names', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Discover content' }).click();
  const dp = page.getByRole('tabpanel', { name: 'Discover content', exact: true });
  await dp.getByLabel('Base URL').fill(`${TARGET}/spider/`);
  await dp.getByLabel('Words').fill('a nothing-here missing');
  await dp.getByTestId('discover-start').click();
  await expect(dp.getByTestId('discover-state')).toContainText('Done:');
  const hits = dp.getByTestId('discover-hits');
  await expect(hits).toContainText(`${TARGET}/spider/a`);
  await expect(hits).not.toContainText('nothing-here');
  await expect(dp.getByTestId('discover-state')).toContainText('1 found');
});

test('map rules: Map Local answers from a file, and a path outside the directory is refused', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bosun-e2e-map-'));
  fs.writeFileSync(path.join(dir, 'hello.txt'), 'from a local file');
  fs.writeFileSync(path.join(path.dirname(dir), 'bosun-e2e-secret.txt'), 'outside the directory');
  await page.getByRole('navigation').getByRole('button', { name: 'Match & replace' }).click();
  await page.getByRole('button', { name: 'Add map rule' }).click();
  await page.getByLabel('Map rule 1: kind').selectOption('map_local');
  await page.getByLabel('Map rule 1: host').fill('127.0.0.1');
  await page.getByLabel('Map rule 1: path prefix').fill('/e2e-map');
  await page.getByLabel('Map rule 1: directory').fill(dir);
  await page.getByRole('button', { name: 'Save map rules' }).click();
  await expect(page.getByText('Saved. The rules apply to new requests.')).toBeVisible();

  expect(await viaProxy(PROXY_PORT, `${TARGET}/e2e-map/hello.txt`)).toEqual({ status: 200, body: 'from a local file' });
  const out = await viaProxy(PROXY_PORT, `${TARGET}/e2e-map/%2e%2e/bosun-e2e-secret.txt`);
  expect(out.status).toBe(403);
  expect(out.body).not.toContain('outside the directory');

  // A directory that does not exist is explained, and a reload keeps what was saved.
  await page.getByLabel('Map rule 1: directory').fill(path.join(dir, 'nope'));
  await page.getByRole('button', { name: 'Save map rules' }).click();
  await expect(page.locator('.error')).toContainText('rule 1');
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'Match & replace' }).click();
  await expect(page.getByLabel('Map rule 1: directory')).toHaveValue(dir);
});

test('vault: a secret is stored, shown as a masked hint only, replaced and deleted', async () => {
  const secret = 'e2e-vault-secret-VALUE-1234567890';
  await page.getByRole('navigation').getByRole('button', { name: 'Vault' }).click();
  const vp = page.getByRole('tabpanel', { name: 'Vault', exact: true });
  await vp.getByLabel('Vault entry name').fill('e2e api key');
  await vp.getByLabel('Vault entry kind').selectOption('api_key');
  await vp.getByLabel('Vault entry secret').fill(secret);
  await vp.getByRole('button', { name: 'Add to vault' }).click();
  await expect(vp.getByRole('status')).toContainText('Stored');
  const table = vp.getByRole('table', { name: 'Vault entries' });
  await expect(table).toContainText('e2e api key');
  await expect(table).toContainText('••••90');
  // The secret is not on the page, and the API does not return it.
  await expect(page.locator('body')).not.toContainText(secret);
  const listed = await page.evaluate(async () => (await fetch('/api/v1/vault', { credentials: 'same-origin' })).text());
  expect(listed).toContain('e2e api key');
  expect(listed).not.toContain(secret);

  await vp.getByRole('button', { name: 'Replace secret of e2e api key' }).click();
  await vp.getByLabel('New secret for e2e api key').fill('another-secret-value-ABCDEF');
  await vp.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(table).toContainText('••••EF');

  await vp.getByRole('button', { name: 'Delete e2e api key' }).click();
  await expect(vp.getByText('The vault is empty.')).toBeVisible();
});

/// Store a secret in the vault through the Vault page.
async function addVault(name: string, kind: string, secret: string) {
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
async function apiPost(url: string, body: unknown) {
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

test('issue trackers: a token and an OAuth refresh are saved from vault entries, an issue is pushed once and its link is kept', async () => {
  const tracker = await startTracker(TRACKER_PORT);
  try {
    await layoutMenu('Reset layout');
    const nav = page.getByRole('navigation');
    await addVault('tracker token', 'api_key', 'plain-token');
    await addVault('tracker access', 'token', EXPIRED);
    await addVault('tracker refresh', 'token', 'refresh-token-one');
    await addVault('tracker client secret', 'api_key', 'client-secret-1');

    // The settings: one allowed host (the mock, a loopback address), GitHub with a plain token.
    await nav.getByRole('button', { name: 'Settings' }).click();
    const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true });
    await sp.getByLabel('Allowed hosts, one per line').fill(`http://127.0.0.1:${TRACKER_PORT}`);
    await sp.getByLabel('These hosts may be private or loopback addresses').check();
    await sp.getByLabel('GitHub', { exact: true }).check();
    await sp.getByLabel('GitHub repository').fill('acme/web');
    await sp.getByLabel('GitHub API URL').fill(`http://127.0.0.1:${TRACKER_PORT}`);
    // The credential is picked from the vault, never typed: the list has the entries just stored.
    // (The list was empty, and the page threw, while it read the vault as an array instead of `{ entries }`.)
    await expect(sp.getByLabel('GitHub token (vault entry)').locator('option')).toHaveCount(5);
    await expect(sp.getByLabel('GitHub token (vault entry)')).toContainText('tracker token (api_key)');
    await sp.getByLabel('GitHub token (vault entry)').selectOption({ label: 'tracker token (api_key)' });
    await sp.getByRole('button', { name: 'Save tracker settings' }).click();
    await expect(page.getByText('Tracker settings saved.')).toBeVisible();
    await page.reload();
    await nav.getByRole('button', { name: 'Settings' }).click();
    await expect(sp.getByLabel('GitHub repository')).toHaveValue('acme/web');
    await expect(sp.getByLabel('GitHub authentication')).toHaveValue('token');
    await expect(sp.getByLabel('GitHub token (vault entry)').locator('option:checked')).toHaveText('tracker token (api_key)');

    // An issue from recorded traffic, pushed: the button becomes "In GitHub" and the link is shown.
    expect(await viaProxy(PROXY_PORT, `${TARGET}/leaky`)).toMatchObject({ status: 200 });
    await nav.getByRole('button', { name: 'Issues' }).click();
    const ip = page.getByRole('tabpanel', { name: 'Issues', exact: true });
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    const details = ip.getByRole('region', { name: 'Issue details' });
    await details.getByRole('button', { name: 'Push to GitHub' }).click();
    await expect(details.getByRole('button', { name: 'In GitHub' })).toBeDisabled();
    const link = details.getByRole('link', { name: 'github #1' });
    await expect(link).toHaveAttribute('href', `http://127.0.0.1:${TRACKER_PORT}/acme/web/issues/1`);
    await expect(link).toHaveAttribute('rel', /noopener/);
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([['/repos/acme/web/issues', 'Bearer plain-token']]);
    expect(JSON.parse(tracker.calls[0]!.body).title).toContain('Private key');
    // A second push (the UI disables the button, so the API) makes no request and returns the first link.
    const issueId = await page.evaluate(async () => {
      const l = await (await fetch('/api/v1/issues?limit=5000', { credentials: 'same-origin' })).json();
      return (l.issues as { id: number; title: string }[]).find((i) => i.title.startsWith('Private key'))?.id ?? -1;
    });
    expect(issueId).toBeGreaterThan(0);
    const again = await apiPost(`/issues/${issueId}/push`, { tracker: 'github' });
    expect(again.status).toBe(200);
    expect(again.body).toMatchObject({ already: true, key: '#1', url: `http://127.0.0.1:${TRACKER_PORT}/acme/web/issues/1` });
    expect(tracker.calls).toHaveLength(1);
    // The pushed state is kept: a reload still shows it.
    await page.reload();
    await nav.getByRole('button', { name: 'Issues' }).click();
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    await expect(details.getByRole('button', { name: 'In GitHub' })).toBeDisabled();

    // Now an OAuth access token (already expired) with a refresh token and a client secret from the vault.
    await nav.getByRole('button', { name: 'Settings' }).click();
    await sp.getByLabel('GitHub token (vault entry)').selectOption({ label: 'tracker access (token)' });
    await sp.getByLabel('GitHub authentication').selectOption('bearer');
    await sp.getByLabel('Refresh the OAuth token when it is refused').check();
    await sp.getByLabel('GitHub OAuth token endpoint').fill(`http://127.0.0.1:${TRACKER_PORT}/oauth/token`);
    await sp.getByLabel('GitHub OAuth client id').fill('bosun-e2e');
    await sp.getByLabel('GitHub OAuth refresh token (vault entry)').selectOption({ label: 'tracker refresh (token)' });
    await sp.getByLabel('GitHub OAuth client secret (vault entry)').selectOption({ label: 'tracker client secret (api_key)' });
    await sp.getByRole('button', { name: 'Save tracker settings' }).click();
    await expect(page.getByText('Tracker settings saved.')).toBeVisible();
    await page.reload();
    await nav.getByRole('button', { name: 'Settings' }).click();
    await expect(sp.getByLabel('GitHub authentication')).toHaveValue('bearer');
    await expect(sp.getByLabel('GitHub OAuth client id')).toHaveValue('bosun-e2e');
    await expect(sp.getByLabel('GitHub OAuth token endpoint')).toHaveValue(`http://127.0.0.1:${TRACKER_PORT}/oauth/token`);
    await expect(sp.getByLabel('GitHub OAuth refresh token (vault entry)').locator('option:checked')).toHaveText('tracker refresh (token)');
    await expect(sp.getByLabel('GitHub OAuth client secret (vault entry)').locator('option:checked')).toHaveText('tracker client secret (api_key)');

    // A different issue: the tracker refuses the expired token (401), Bosun refreshes it and tries once more.
    tracker.calls.length = 0;
    await nav.getByRole('button', { name: 'Issues' }).click();
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Server software/ }).click();
    await details.getByRole('button', { name: 'Push to GitHub' }).click();
    await expect(details.getByRole('button', { name: 'In GitHub' })).toBeDisabled();
    await expect(details.getByRole('link', { name: 'github #2' })).toBeVisible();
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([
      ['/repos/acme/web/issues', `Bearer ${EXPIRED}`],
      ['/oauth/token', undefined],
      ['/repos/acme/web/issues', `Bearer ${FRESH}`],
    ]);
    // The new access token and the rotated refresh token replaced the vault entries (the page shows the last two characters).
    await page.reload();
    await nav.getByRole('button', { name: 'Vault' }).click();
    const table = page.getByRole('tabpanel', { name: 'Vault', exact: true }).getByRole('table', { name: 'Vault entries' });
    await expect(table.getByRole('row', { name: /tracker access/ })).toContainText('••••ss');
    await expect(table.getByRole('row', { name: /tracker refresh/ })).toContainText('••••wo');
    await expect(page.locator('body')).not.toContainText(FRESH);
  } finally {
    await tracker.stop();
  }
});

test('issue trackers: Jira refreshes its OAuth token with a JSON request, and Linear takes a personal API key', async () => {
  const tracker = await startTracker(TRACKER_PORT);
  try {
    await layoutMenu('Reset layout');
    const nav = page.getByRole('navigation');
    await addVault('jira access', 'token', EXPIRED);
    await addVault('jira refresh', 'token', 'jira-refresh-1');
    await addVault('jira secret', 'api_key', 'jira "secret" & more');
    await addVault('linear key', 'api_key', LINEAR_KEY);
    const base = `http://127.0.0.1:${TRACKER_PORT}`;

    await nav.getByRole('button', { name: 'Settings' }).click();
    const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true });
    await sp.getByLabel('Jira', { exact: true }).check();
    await sp.getByLabel('Jira site URL').fill(base);
    await sp.getByLabel('Jira project key').fill('SEC');
    await sp.getByLabel('Jira issue type').fill('Bug');
    await sp.getByLabel('Jira API token (vault entry)').selectOption({ label: 'jira access (token)' });
    await sp.getByLabel('Jira authentication').selectOption('bearer');
    const jira = sp.getByRole('group', { name: 'Jira' });
    await jira.getByLabel('Refresh the OAuth token when it is refused').check();
    await sp.getByLabel('Jira OAuth token endpoint').fill(`${base}/oauth/json`);
    await sp.getByLabel('Jira OAuth client id').fill('bosun-jira');
    await sp.getByLabel('Jira OAuth token request format').selectOption('json');
    await sp.getByLabel('Jira OAuth refresh token (vault entry)').selectOption({ label: 'jira refresh (token)' });
    await sp.getByLabel('Jira OAuth client secret (vault entry)').selectOption({ label: 'jira secret (api_key)' });
    await sp.getByLabel('Linear', { exact: true }).check();
    await sp.getByLabel('Linear team id').fill('team-1');
    await sp.getByLabel('Linear API URL').fill(`${base}/graphql`);
    await sp.getByLabel('Linear API key (vault entry)').selectOption({ label: 'linear key (api_key)' });
    await sp.getByRole('button', { name: 'Save tracker settings' }).click();
    await expect(page.getByText('Tracker settings saved.')).toBeVisible();
    // The format is kept: a reload shows JSON, not the default.
    await page.reload();
    await nav.getByRole('button', { name: 'Settings' }).click();
    await expect(sp.getByLabel('Jira OAuth token request format')).toHaveValue('json');
    await expect(sp.getByLabel('Jira OAuth client id')).toHaveValue('bosun-jira');
    await expect(sp.getByLabel('Linear team id')).toHaveValue('team-1');

    // Jira: the expired token is refused, the refresh is a JSON request, and the retry carries the new token.
    await nav.getByRole('button', { name: 'Issues' }).click();
    const ip = page.getByRole('tabpanel', { name: 'Issues', exact: true });
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    const details = ip.getByRole('region', { name: 'Issue details' });
    await details.getByRole('button', { name: 'Push to Jira' }).click();
    await expect(details.getByRole('button', { name: 'In Jira' })).toBeDisabled();
    const jiraLink = details.getByRole('link', { name: /^jira SEC-\d+$/ });
    await expect(jiraLink).toHaveAttribute('href', new RegExp(`^${base}/browse/SEC-\\d+$`));
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([
      ['/rest/api/3/issue', `Bearer ${EXPIRED}`],
      ['/oauth/json', undefined],
      ['/rest/api/3/issue', `Bearer ${JIRA_FRESH}`],
    ]);
    expect(tracker.calls[1]!.contentType).toContain('application/json');

    // Linear: the key goes in the Authorization header as it is.
    tracker.calls.length = 0;
    await ip.getByRole('button', { name: /Show issue: Server software/ }).click();
    await details.getByRole('button', { name: 'Push to Linear' }).click();
    await expect(details.getByRole('button', { name: 'In Linear' })).toBeDisabled();
    await expect(details.getByRole('link', { name: /^linear ENG-\d+$/ })).toBeVisible();
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([['/graphql', LINEAR_KEY]]);
    await expect(page.locator('body')).not.toContainText(JIRA_FRESH);
  } finally {
    await tracker.stop();
  }
});

const TESTBED = `http://127.0.0.1:${TESTBED_PORT}`;
/// Text of the OAST callbacks table in the Scans panel, one entry per row.
const oastRows = () => page.getByRole('tabpanel', { name: 'Scans', exact: true }).getByTestId('oast-callbacks').locator('tbody tr');

test('oast: the server is set in Scans from a vault key, and Repeater tokens are matched to their request', async () => {
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await addVault('lookout key', 'oast_key', process.env.BOSUN_E2E_OAST_KEY!);

  await nav.getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  const panel = sc.getByTestId('oast-panel');
  await expect(panel.locator('summary')).toContainText('none set');
  await panel.locator('summary').click();
  // Nothing set and nothing running: nothing to remove or check.
  await expect(panel.getByRole('button', { name: 'Check now' })).toBeDisabled();
  await expect(panel.getByRole('button', { name: 'Remove' })).toBeDisabled();
  await panel.getByLabel('OAST server API address').fill(`http://127.0.0.1:${LOOKOUT_API_PORT}`);
  await expect(panel.getByLabel('OAST key')).toContainText('lookout key');
  await panel.getByLabel('OAST key').selectOption({ label: 'lookout key' });
  await panel.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(panel.locator('summary')).toContainText(`http://127.0.0.1:${LOOKOUT_API_PORT} (session starts on first use)`);
  await expect(panel.getByText('No callbacks yet.')).toBeVisible();
  await expect(sc.getByLabel('Out-of-band checks')).toBeEnabled();
  // The key is not on the page.
  await expect(page.locator('body')).not.toContainText(process.env.BOSUN_E2E_OAST_KEY!);

  // Repeater: the token is copied, pasted into a request to the testbed's blind SSRF, and replaced on send.
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByLabel('Scheme').selectOption('http');
  await rp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await rp.getByLabel('Port').fill(String(TESTBED_PORT));
  await rp.getByLabel('OAST payload token').selectOption({ label: '{{oast:http}} http:// URL' });
  await expect(rp.getByLabel('OAST payload token')).toHaveValue('');
  const token = await page.evaluate(() => navigator.clipboard.readText());
  expect(token).toBe('{{oast:http}}');
  await rp.getByLabel('Request').fill(`GET /fetch?url=${token} HTTP/1.1\nHost: testbed\n\n`);
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.locator('.out')).toContainText('HTTP/1.1 200');
  // The twin never fetches what it is given.
  await rp.getByLabel('Request').fill(`GET /fetch-safe?url=${token} HTTP/1.1\nHost: testbed\n\n`);
  await rp.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(rp.locator('.out')).toContainText('HTTP/1.1 200');

  // Back in Scans the session runs; Check now fetches the callbacks and the table lists exactly the planted one.
  await nav.getByRole('button', { name: 'Scans' }).click();
  await expect(panel.locator('summary')).toContainText('session running, ');
  await expect(async () => {
    await panel.getByRole('button', { name: 'Check now' }).click();
    await expect(oastRows()).toHaveCount(1, { timeout: 1000 });
  }).toPass({ timeout: 15_000 });
  const row = oastRows().first();
  await expect(row).toContainText('repeater');
  await expect(row).toContainText('http');
  await expect(row).toContainText(/\.oast\.test/);
  await expect(row.getByRole('link', { name: /^flow \d+$/ })).toBeVisible();

  // The flow carries the callback: its link opens it in the history, and the viewer lists the callback.
  await row.getByRole('link', { name: /^flow \d+$/ }).click();
  await expect(page.locator('.row.active', { hasText: '/fetch?url=' })).toBeVisible();
  await expect(page.getByTestId('flow-callbacks')).toContainText('Out-of-band callbacks (1)');
  await expect(page.getByTestId('flow-callbacks')).toContainText('.oast.test');
  // The twin's flow has none.
  await page.locator('.row', { hasText: '/fetch-safe' }).first().click();
  await expect(page.locator('.row.active', { hasText: '/fetch-safe' })).toBeVisible();
  await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('queued');
  await expect(page.getByTestId('flow-callbacks')).toHaveCount(0);
});

test('oast: an Intruder OAST payload set sends a host of its own per request, and each callback names its attack', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Intruder' }).click();
  const ip = page.getByRole('tabpanel', { name: 'Intruder', exact: true });
  await ip.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await ip.getByLabel('Scheme').selectOption('http'); // (it resets the port, so it comes first)
  await ip.getByLabel('Port').fill(String(TESTBED_PORT));
  await ip.getByLabel('Request with positions').fill('GET /fetch?url=§x§ HTTP/1.1\nHost: testbed\n\n');
  await ip.getByLabel('Payload source 1').selectOption({ label: 'OAST payloads' });
  await ip.getByLabel('OAST payload count 1').fill('3');
  await ip.getByLabel('OAST payload form 1').selectOption('http_url');
  await ip.getByRole('button', { name: 'Preview' }).click();
  await expect(ip.getByTestId('intruder-plan')).toContainText('3 requests');
  await ip.getByTestId('intruder-start').click();
  await expect(ip.getByTestId('intruder-state')).toContainText('completed: 3 of 3');
  // Every request carried a different host.
  const payloads = ip.getByTestId('intruder-results').getByRole('option');
  await expect(payloads).toHaveCount(3);
  const text = (await payloads.allTextContents()).join('\n');
  const hosts = new Set(text.match(/http:\/\/[a-z0-9.]+\.oast\.test/g));
  expect(hosts.size).toBe(3);

  // The callbacks of the three requests are listed with their attack, next to the Repeater's.
  await nav.getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await expect(async () => {
    await sc.getByTestId('oast-panel').getByRole('button', { name: 'Check now' }).click();
    await expect(oastRows()).toHaveCount(4, { timeout: 1000 });
  }).toPass({ timeout: 15_000 });
  const intruderRows = oastRows().filter({ hasText: 'intruder' });
  await expect(intruderRows).toHaveCount(3);
  await expect(intruderRows.first()).toContainText(/flow \d+/);
});

test('scans: a schedule runs a scan, finished scans are kept as runs, and two runs compare into new, fixed and unchanged', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  const panel = sc.getByTestId('schedules-panel');
  await sc.getByLabel('URLs to scan').fill(`${TESTBED}/search?q=boat`);
  await panel.locator('summary').first().click();
  await panel.getByLabel('Schedule name').fill('nightly');
  await panel.getByRole('button', { name: 'Schedule this scan' }).click();
  const row = panel.getByTestId('schedules').getByRole('row', { name: /nightly/ });
  await expect(row).toContainText('1440 min');
  await expect(row).toContainText('never');
  // Run it now: the scan ends Done, and the schedule shows when it last ran.
  await row.getByRole('button', { name: 'Run now' }).click();
  const list = sc.getByTestId('scans-list');
  const newest = async () => (await list.getByRole('row').nth(1).getByRole('button').first().innerText()).trim();
  await expect(list.getByTestId('scan-state').first()).toContainText('Done', { timeout: 30_000 });
  await expect(row).not.toContainText('never');
  const scheduled = await newest();
  const later = panel.getByLabel('Later run');
  await expect(later.locator('option').nth(1)).toContainText(`scan ${scheduled},`);
  // A scan by hand with a second vulnerable page: its run has a finding the scheduled run did not.
  await sc.getByLabel('URLs to scan').fill(`${TESTBED}/search?q=boat\n${TESTBED}/item?id=1`);
  await sc.getByTestId('scans-start').click();
  await expect.poll(newest, { timeout: 30_000 }).not.toBe(scheduled);
  const manual = await newest();
  await expect(list.getByTestId('scan-state').first()).toContainText('Done', { timeout: 30_000 });
  await expect(later.locator('option').nth(1)).toContainText(`scan ${manual},`);
  // The newest run is the later one, the scheduled run the earlier one.
  await panel.getByLabel('Earlier run').selectOption({ index: 2 });
  await later.selectOption({ index: 1 });
  await panel.getByRole('button', { name: 'Compare' }).click();
  const diff = panel.getByTestId('scan-diff');
  await expect(diff.getByRole('row', { name: /^new .*sql/i })).toBeVisible();
  await expect(diff.getByRole('row', { name: /^unchanged/ }).first()).toBeVisible();
  await expect(diff.getByRole('row', { name: /^fixed/ })).toHaveCount(0);
  // Removing the schedule keeps the runs.
  await row.getByRole('button', { name: 'Remove' }).click();
  await expect(panel.getByTestId('schedules')).toHaveCount(0);
  await expect(later.locator('option').nth(1)).toContainText(`scan ${manual},`);
  await expect(later.locator('option').nth(2)).toContainText(`scan ${scheduled},`);
});

test('oast: a scan with out-of-band checks finds the blind SSRF, and removing the server ends the session', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await sc.getByLabel('URLs to scan').fill(`${TESTBED}/fetch?url=http://example.com/`);
  await sc.getByText('Checks (all that are not destructive)').click();
  await sc.getByLabel('active-ssrf-oast', { exact: false }).check();
  await sc.getByLabel('Out-of-band checks').check();
  await sc.getByLabel('OAST wait seconds').fill('3');
  await sc.getByTestId('scans-start').click();
  const list = sc.getByTestId('scans-list');
  await expect(list.getByTestId('scan-state').first()).toContainText('Done', { timeout: 30_000 });
  // (The scan just queued is the selected one, so its findings are shown.)
  await expect(sc.getByTestId('scans-findings')).toContainText('active-ssrf-oast');
  // Its callbacks are listed with the scan as the source.
  await sc.getByTestId('oast-panel').getByRole('button', { name: 'Check now' }).click();
  await expect(oastRows().filter({ hasText: 'scan' }).first()).toBeVisible();

  // Removing the setting clears the table and closes the session; the checkbox is off.
  await sc.getByTestId('oast-panel').getByRole('button', { name: 'Remove' }).click();
  await expect(sc.getByTestId('oast-panel').locator('summary')).toContainText('none set');
  await expect(sc.getByTestId('oast-callbacks')).toHaveCount(0);
  await expect(sc.getByLabel('Out-of-band checks')).toBeDisabled();
  await expect(sc.getByLabel('Out-of-band checks')).not.toBeChecked();
});

test('scans: the SQL injection fingerprint is opt-in, needs the targets confirmed, and reports a proof only', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await sc.getByLabel('URLs to scan').fill(`${TESTBED}/sqli/error/mssql?id=1`);
  const start = sc.getByTestId('scans-start');
  await sc.getByText('Checks (all that are not destructive)').click();
  // Not named: no confirmation asked for, and the scan can start.
  await expect(sc.getByTestId('confirm-intrusive')).toHaveCount(0);
  await expect(start).toBeEnabled();
  // Named: the confirmation appears and the scan cannot start until it is ticked.
  await sc.getByLabel('active-sqli-fingerprint', { exact: false }).check();
  await expect(sc.getByTestId('confirm-intrusive')).toBeVisible();
  await expect(start).toBeDisabled();
  await sc.getByLabel('Confirm the SQL injection fingerprint targets').check();
  await expect(start).toBeEnabled();
  await start.click();
  await expect(sc.getByTestId('scans-list').getByTestId('scan-state').first()).toContainText('Done', { timeout: 60_000 });
  const found = sc.getByTestId('scans-findings');
  await expect(found).toContainText('active-sqli-fingerprint');
  // The payload column shows the proof: SQL Server's own conversion error, carrying only the version expression.
  await expect(found).toContainText('CONVERT(INT');
});

/// Where a real browser for the Spider comes from: BOSUN_BROWSER, else the Chromium Playwright installed (global
/// setup hands it to the engine; an empty value means there is none, and the test that needs one is skipped).
const BROWSER = process.env.BOSUN_E2E_BROWSER ?? '';

test('spider: "Use a real browser" crawls pages with the browser the engine found', async () => {
  test.skip(!BROWSER, 'no browser: set BOSUN_BROWSER or run `npx playwright install chromium`');
  test.setTimeout(90_000);
  await page.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Spider', exact: true });
  await sp.getByLabel('Start URL').fill(`${TARGET}/spider`);
  await sp.getByLabel('Use a real browser').check();
  // The spider's own options give way to the browser's.
  await expect(sp.getByLabel('Respect robots.txt')).toHaveCount(0);
  await expect(sp.getByLabel('Submit POST forms')).toHaveCount(0);
  await expect(sp.getByLabel('Load GET forms')).toBeVisible();
  pageErrors.length = 0;
  await sp.getByTestId('spider-start').click();
  await expect(sp.getByTestId('spider-state')).toContainText('Done:', { timeout: 60_000 });
  const rows = sp.getByTestId('spider-pages');
  await expect(rows).toContainText(`${TARGET}/spider/a`);
  await expect(rows).toContainText('Spider A');
  expect(pageErrors).toEqual([]);
  // The pages are in the history as the crawler's.
  const hist = await page.evaluate(async () => (await fetch('/api/v1/flows?limit=200', { credentials: 'same-origin' })).text());
  expect(hist).toContain('crawler');
  await sp.getByLabel('Use a real browser').uncheck();
});

test('spider: with no browser on the machine the real-browser crawl says so', async ({ browser }) => {
  // A second engine, started without a browser (BOSUN_BROWSER names nothing, and an explicit setting is the only
  // place tried), so the answer does not depend on what is installed here.
  const bare = await startEngine({
    proxyPort: BARE_PROXY_PORT,
    uiPort: BARE_UI_PORT,
    logName: 'bosun-server-bare.log',
    env: { BOSUN_BROWSER: '/nonexistent/bosun-e2e-no-browser' },
  });
  const ctx = await browser.newContext();
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${BARE_UI_PORT}/#setup=${bare.setupCode}`);
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await p.getByLabel('Confirm password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Create admin' }).click();
    await expect(p.getByText(`${USER} (admin)`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
    const sp = p.getByRole('tabpanel', { name: 'Spider', exact: true });
    await sp.getByLabel('Start URL').fill(`${TARGET}/spider`);
    await sp.getByLabel('Use a real browser').check();
    await sp.getByTestId('spider-start').click();
    await expect(sp.getByRole('alert')).toContainText('no Chromium-based browser found');
    await expect(sp.getByTestId('spider-state')).toHaveCount(0);
    // The plain spider is not affected: the same engine still crawls without the browser.
    await sp.getByLabel('Use a real browser').uncheck();
    await expect(sp.getByLabel('Respect robots.txt')).toBeVisible();
  } finally {
    await ctx.close();
    await bare.stop();
  }
});

test('encryption: a locked project shows the unlock bar, a wrong passphrase is refused, and encryption can be turned off again', async ({
  browser,
}) => {
  // Its own engine and project, so locking one does not disturb the tests above.
  const eng = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-encryption.log' });
  const ctx = await browser.newContext();
  const PASS = 'a long enough passphrase';
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${BARE_UI_PORT}/#setup=${eng.setupCode}`);
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await p.getByLabel('Confirm password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Create admin' }).click();
    await expect(p.getByText(`${USER} (admin)`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Projects' }).click();
    const panel = p.getByRole('tabpanel', { name: 'Projects', exact: true });
    p.on('dialog', (d) => void d.accept());

    // Turn it on: the two passphrases must agree, and the panel then offers lock, key replacement and turning it off.
    await panel.getByLabel('New passphrase').fill(PASS);
    await panel.getByLabel('Repeat the passphrase').fill('another long passphrase');
    await panel.getByRole('button', { name: 'Encrypt this project' }).click();
    await expect(panel.getByText('The two passphrases differ.')).toBeVisible();
    await panel.getByLabel('Repeat the passphrase').fill(PASS);
    await panel.getByRole('button', { name: 'Encrypt this project' }).click();
    await expect(panel.getByText('Encrypted.', { exact: true })).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Turn encryption off' })).toBeVisible();

    // Lock: the bar appears; a wrong passphrase leaves it locked, the right one removes the bar.
    await panel.getByRole('button', { name: 'Lock now' }).click();
    const bar = p.getByRole('alert').filter({ hasText: 'This project is encrypted and locked.' });
    await expect(bar).toBeVisible();
    await bar.getByLabel('Project passphrase').fill('not the passphrase!');
    await bar.getByRole('button', { name: 'Unlock' }).click();
    await expect(bar.getByText(/passphrase/i).last()).toBeVisible();
    await expect(bar).toBeVisible();
    await bar.getByLabel('Project passphrase').fill(PASS);
    await bar.getByRole('button', { name: 'Unlock' }).click();
    await expect(bar).toHaveCount(0);

    // Turn it off with the passphrase: the panel offers to encrypt again.
    await panel.getByLabel('Project passphrase').fill(PASS);
    await panel.getByRole('button', { name: 'Turn encryption off' }).click();
    await expect(panel.getByText(/Decrypted\./)).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Encrypt this project' })).toBeVisible();
  } finally {
    await ctx.close();
    await eng.stop();
  }
});

test('settings: the browser row shows which browser is used and offers an update only for a downloaded one', async ({ browser }) => {
  // The main engine was started with an explicit browser (when this machine has one): it is shown as such, and a
  // newer Chrome for Testing is not offered, because the user chose that browser.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const row = page.getByTestId('browser-row');
  if (process.env.BOSUN_E2E_BROWSER) {
    await expect(row).toContainText('set in the configuration');
    await expect(row).toContainText(process.env.BOSUN_E2E_BROWSER);
    await expect(page.getByTestId('browser-update')).toHaveCount(0);
    await expect(row.getByRole('button', { name: /Chrome for Testing/ })).toHaveCount(0);
  }

  // A second engine whose data directory holds an old download (a file named like the unpacked browser and a
  // VERSION file; nothing is run). The pinned version is newer, so the row says so and offers the update. The
  // button is not pressed: it would fetch about 200 MB from Google.
  const dl = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-download.log', env: {} });
  fs.mkdirSync(path.join(dl.dataDir, 'browser'), { recursive: true });
  fs.writeFileSync(path.join(dl.dataDir, 'browser', 'chrome'), '');
  fs.writeFileSync(path.join(dl.dataDir, 'browser', 'chrome.exe'), '');
  fs.writeFileSync(path.join(dl.dataDir, 'browser', 'VERSION'), '100.0.0.1\n');
  const ctx = await browser.newContext();
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${BARE_UI_PORT}/#setup=${dl.setupCode}`);
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await p.getByLabel('Confirm password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Create admin' }).click();
    await expect(p.getByText(`${USER} (admin)`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
    const r = p.getByTestId('browser-row');
    await expect(r).toContainText('downloaded by Bosun');
    await expect(r).toContainText('Chrome for Testing 100.0.0.1');
    await expect(p.getByTestId('browser-update')).toContainText('A newer Chrome for Testing is available: 158.');
    await expect(r.getByRole('button', { name: /^Update Chrome for Testing 158\./ })).toBeEnabled();
    // The browser API agrees with what the page shows, and a non-admin could not start the download (see the
    // client tests); here the admin's request is only looked at.
    const info = await p.evaluate(async () => (await fetch('/api/v1/browser', { credentials: 'same-origin' })).json());
    expect(info).toMatchObject({ source: 'downloaded', version: '100.0.0.1', pinned_newer: true, can_install: true });
  } finally {
    await ctx.close();
    await dl.stop();
  }
});

test('appearance: no row overlaps and the header does not clip, at both densities and the largest font', async () => {
  await page.setViewportSize({ width: 900, height: 600 });
  await viaProxy(PROXY_PORT, `${TARGET}/hello-history`);
  const nav = page.getByRole('navigation');
  const app = page.getByTestId('appearance');
  const apply = async (density: string, table: string, ui: string, editor: string) => {
    await nav.getByRole('button', { name: 'Settings' }).click();
    await app.getByRole('combobox', { name: 'Density', exact: true }).selectOption({ label: density });
    await app.getByRole('combobox', { name: 'Table density' }).selectOption({ label: table });
    await app.getByLabel('Interface font size (px)').fill(ui);
    await app.getByLabel('Interface font size (px)').blur();
    await app.getByLabel('Editor and table font size (px)').fill(editor);
    await app.getByLabel('Editor and table font size (px)').blur();
  };
  const cases: [string, string, string, string][] = [
    ['Comfortable', 'Compact', '13', '13'],
    ['Compact', 'Comfortable', '13', '13'],
    ['Comfortable', 'Comfortable', '20', '20'],
    ['Compact', 'Compact', '20', '20'],
  ];
  for (const c of cases) {
    await apply(...c);
    // The header: nothing wider than its box, and no header control clipped or pushed off screen.
    const bad = await page.evaluate(() => {
      const h = document.querySelector('header')!;
      const out: string[] = [];
      if (h.scrollWidth > h.clientWidth) out.push('header overflows');
      for (const el of h.querySelectorAll<HTMLElement>('button, span, h1')) {
        if (el.scrollWidth > el.clientWidth + 1) out.push(`clipped: ${el.textContent}`);
        if (el.getBoundingClientRect().right > document.documentElement.clientWidth + 1) out.push(`off screen: ${el.textContent}`);
      }
      return out;
    });
    expect(bad, c.join('/')).toEqual([]);
    await nav.getByRole('button', { name: 'HTTP history' }).click();
    const rows = page.locator('[role="option"][id^="hist-row-"]');
    await expect(rows.first()).toBeVisible();
    const boxes = await rows.evaluateAll((els) => els.map((e) => {
      const r = e.getBoundingClientRect();
      return [r.top, r.bottom, e.scrollHeight, e.clientHeight];
    }));
    boxes.forEach(([top, bottom, sh, ch], i) => {
      expect(sh, `${c.join('/')}: row ${i} content clipped`).toBeLessThanOrEqual(ch + 1);
      expect(bottom).toBeGreaterThan(top);
      if (i > 0) expect(top, `${c.join('/')}: row ${i} overlaps the previous`).toBeGreaterThanOrEqual(boxes[i - 1][1] - 0.5);
    });
  }
  await apply('Comfortable', 'Compact', '13', '13');
  await page.setViewportSize({ width: 1280, height: 720 });
});

test('two accounts in one browser keep separate layouts and preferences', async ({ browser }) => {
  // A second account, made from Settings in the shared page.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await page.getByLabel('New user name').fill('second');
  await page.getByLabel('New user password (8 or more characters)').fill('another long password');
  await page.getByLabel('New user role').selectOption('tester');
  await page.getByRole('button', { name: 'Add user' }).click();
  await expect(page.getByRole('cell', { name: 'second', exact: true }).first()).toBeVisible();

  // One browser context (one localStorage) for both people.
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  const signIn = async (user: string, password: string) => {
    await p.goto('/');
    await p.getByLabel('Username').fill(user);
    await p.getByLabel('Password').fill(password);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p.getByText(`${user} (`)).toBeVisible();
  };
  try {
    await signIn(USER, PASSWORD);
    await p.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
    await expect(p.getByRole('tab', { name: 'Target' })).toBeVisible();
    await p.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click(); // account menu: theme system -> dark, a person setting
    await p.getByRole('menuitemradio', { name: 'Dark', exact: true }).click();
    await p.waitForTimeout(600); // the layout save is debounced, and so is the server write
    await signOut(p);

    // The other person starts from the default layout, not the admin's.
    await signIn('second', 'another long password');
    await expect(p.getByRole('tab', { name: 'Target' })).toHaveCount(0);
    await p.getByRole('banner').getByRole('button', { name: /\(/ }).click();
    await p.getByRole('menuitem', { name: 'Sign out' }).click();

    // And the admin's own state is still there, from the cache and the server.
    await signIn(USER, PASSWORD);
    await expect(p.getByRole('tab', { name: 'Target' })).toBeVisible();
    await expect(p.locator('html')).toHaveAttribute('data-theme', 'dark');
    await p.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
    await expect(p.getByRole('menuitemradio', { name: 'Dark', exact: true })).toHaveAttribute('aria-checked', 'true');
  } finally {
    await ctx.close();
  }
});

test('a panel that cannot load says so and offers to try again', async ({ browser }) => {
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  try {
    let fail = true;
    await p.route('**/api/v1/organizer', async (route) => {
      if (fail && route.request().method() === 'GET') await route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"disk is full"}' });
      else await route.continue();
    });
    await p.goto('/');
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p.getByText(`${USER} (`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Organizer' }).click();
    const alert = p.getByRole('alert').filter({ hasText: 'Could not load the Organizer' });
    await expect(alert).toBeVisible();
    fail = false;
    await alert.getByRole('button', { name: 'Try again' }).click();
    await expect(alert).toHaveCount(0);
    await expect(p.getByText('Nothing saved yet.')).toBeVisible();
  } finally {
    await ctx.close();
  }
});

// Review artefacts, not a gate: `BOSUN_E2E_SHOTS=1 npm test` writes screenshots of the main views at the desktop minimum
// and a roomy size, in both themes and both densities, to `e2e/review/` (see docs/ui-overhaul-plan.md, UI-9).
test('review screenshots: main views at two sizes, both themes and both densities', async () => {
  test.skip(!process.env.BOSUN_E2E_SHOTS, 'set BOSUN_E2E_SHOTS=1 to take the review screenshots');
  test.setTimeout(240_000);
  const dir = path.join(process.cwd(), 'review');
  fs.mkdirSync(dir, { recursive: true });
  const nav = page.getByRole('navigation');
  for (const theme of ['dark', 'light'] as const) {
    await page.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
    await page.getByRole('menuitemradio', { name: theme === 'dark' ? 'Dark' : 'Light', exact: true }).click();
    await page.keyboard.press('Escape');
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
    for (const density of ['Comfortable', 'Compact'] as const) {
      await nav.getByRole('button', { name: 'Settings' }).click();
      await page.getByTestId('appearance').getByRole('combobox', { name: 'Density', exact: true }).selectOption({ label: density });
      for (const [w, h] of [[900, 600], [1440, 900]] as const) {
        await page.setViewportSize({ width: w, height: h });
        for (const view of ['HTTP history', 'Settings', 'Repeater', 'Issues'] as const) {
          await nav.getByRole('button', { name: view }).click();
          await page.waitForTimeout(250);
          await page.screenshot({ path: path.join(dir, `${view.toLowerCase().replace(/\W+/g, '-')}-${theme}-${density.toLowerCase()}-${w}x${h}.png`) });
        }
      }
    }
  }
  await nav.getByRole('button', { name: 'Settings' }).click();
  await page.getByTestId('appearance').getByRole('combobox', { name: 'Density', exact: true }).selectOption({ label: 'Comfortable' });
  await page.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
  await page.getByRole('menuitemradio', { name: 'Dark', exact: true }).click();
  await page.keyboard.press('Escape');
  await page.setViewportSize({ width: 1280, height: 720 });
});

test('rail: at the smallest window every panel button can be scrolled fully into view above the footer', async () => {
  for (const size of [{ width: 900, height: 600 }, { width: 1440, height: 900 }]) {
    await page.setViewportSize(size);
    for (const open of [false, true]) {
      const toggle = page.getByRole('button', { name: /(Collapse|Expand) the panel list/ });
      if ((await toggle.getAttribute('aria-expanded')) !== String(open)) await toggle.click();
      const info = await page.evaluate(() => {
        const nav = document.querySelector('nav.rail')!;
        const scroll = nav.querySelector<HTMLElement>('.scroll')!;
        const foot = nav.querySelector<HTMLElement>('.foot')!.getBoundingClientRect();
        const out: string[] = [];
        for (const el of scroll.querySelectorAll<HTMLElement>('[data-rail-item]')) {
          el.scrollIntoView({ block: 'nearest' });
          const r = el.getBoundingClientRect();
          const box = scroll.getBoundingClientRect();
          if (r.height < 20 || r.top < box.top - 1 || r.bottom > box.bottom + 1 || r.bottom > foot.top + 1) out.push(`${el.getAttribute('aria-label') ?? el.textContent?.trim()} ${Math.round(r.top)}-${Math.round(r.bottom)} in ${Math.round(box.top)}-${Math.round(box.bottom)}`);
        }
        scroll.scrollTop = 0;
        return { out, over: nav.scrollHeight > nav.clientHeight + 1 };
      });
      expect(info.out, `${size.width}x${size.height} open=${open}`).toEqual([]);
      expect(info.over, 'the rail itself must not overflow').toBe(false);
    }
  }
  await page.setViewportSize({ width: 1280, height: 720 });
});
