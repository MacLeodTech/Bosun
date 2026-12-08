import { expect, test } from '@playwright/test';
import { PROXY_PORT, TARGET_PORT } from '../ports';
import { hits, seen, viaProxy } from '../target';
import { useSharedPage, page, setIntercept, TARGET } from '../helpers';

useSharedPage();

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
