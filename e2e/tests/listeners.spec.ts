import { X509Certificate, createHash } from 'node:crypto';
import { type Page, chromium, expect, test } from '@playwright/test';
import { BARE_PROXY_PORT, BARE_UI_PORT, TARGET_PORT } from '../ports';
import { type Engine, startEngine } from '../engine';
import { viaProxy } from '../target';

// The reverse listener form in Settings. Its own engine and account (like plugins.spec.ts), so it does not depend on
// the history the long file records.
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple';
const UI = `http://127.0.0.1:${BARE_UI_PORT}`;
const UPSTREAM = `http://127.0.0.1:${TARGET_PORT}`;
const REVERSE_PORT = BARE_PROXY_PORT + 7;

let engine: Engine;
let page: Page;

test.beforeAll(async ({ browser }) => {
  engine = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-listeners.log' });
  page = await (await browser.newContext()).newPage();
});

test.afterAll(async () => {
  await page?.context().close();
  await engine?.stop();
});

test('reverse listener: the form adds one that sends everything to its upstream, gated by scope', async () => {
  await page.goto(`${UI}/#setup=${engine.setupCode}`);
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create admin' }).click();
  await expect(page.getByText('admin (admin)')).toBeVisible();

  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const box = page.getByTestId('listeners');
  await expect(box.getByTestId('listener-row')).toHaveCount(1);

  // The proxy login and the invisible option do not apply once an upstream is typed.
  await expect(box.getByLabel('Proxy user name')).toBeEnabled();
  await box.getByLabel('Reverse proxy upstream').fill(UPSTREAM);
  await expect(box.getByLabel('Proxy user name')).toBeDisabled();
  await expect(box.getByLabel('Proxy password')).toBeDisabled();
  await expect(box.getByLabel('invisible')).toBeDisabled();

  // A path in the upstream is refused with the server's reason.
  await box.getByLabel('Listener address').fill(`127.0.0.1:${REVERSE_PORT}`);
  await box.getByLabel('Reverse proxy upstream').fill(`${UPSTREAM}/app`);
  await box.getByRole('button', { name: 'Add listener' }).click();
  await expect(box.getByRole('alert')).toContainText('reverse.upstream');
  await expect(box.getByTestId('listener-row')).toHaveCount(1);

  await box.getByLabel('Reverse proxy upstream').fill(UPSTREAM);
  await box.getByRole('button', { name: 'Add listener' }).click();
  const row = box.getByTestId('listener-row').filter({ hasText: `127.0.0.1:${REVERSE_PORT}` });
  await expect(row).toContainText(`reverse proxy to ${UPSTREAM}`);
  // The form is cleared and a reverse listener has no "invisible" toggle.
  await expect(box.getByLabel('Reverse proxy upstream')).toHaveValue('');
  await expect(row.getByRole('button', { name: /invisible/ })).toHaveCount(0);

  // Out of scope: the gate refuses, nothing is sent.
  const refused = await viaProxy(REVERSE_PORT, 'http://elsewhere.invalid/echo');
  expect(refused.status).toBe(403);

  // Allow the upstream in the scope; the same request now reaches it, with the Host of the upstream.
  await page.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
  await page.getByRole('button', { name: 'Add include rule' }).click();
  await page.locator('section.scope tbody tr').first().locator('input.mono').first().fill('127.0.0.1');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('Scope saved.')).toBeVisible();
  const ok = await viaProxy(REVERSE_PORT, 'http://elsewhere.invalid/echo');
  expect(ok.status).toBe(200);
  expect(JSON.parse(ok.body).host).toBe(`127.0.0.1:${TARGET_PORT}`);
});

test('reverse listener: keeping the client Host is shown and passed through', async () => {
  const port = REVERSE_PORT + 1;
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const box = page.getByTestId('listeners');
  await box.getByLabel('Listener address').fill(`127.0.0.1:${port}`);
  await box.getByLabel('Reverse proxy upstream').fill(UPSTREAM);
  await box.getByLabel("keep the client's Host").check();
  await box.getByRole('button', { name: 'Add listener' }).click();
  const row = box.getByTestId('listener-row').filter({ hasText: `127.0.0.1:${port}` });
  await expect(row).toContainText('client Host kept');
  const r = await viaProxy(port, 'http://app.client.invalid/echo');
  expect(r.status).toBe(200);
  expect(JSON.parse(r.body).host).toBe('app.client.invalid');

  // Stopping it closes the port.
  await row.getByRole('button', { name: 'Stop' }).click();
  await expect(box.getByTestId('listener-row').filter({ hasText: `127.0.0.1:${port}` })).toHaveCount(0);
  await expect.poll(() => viaProxy(port, 'http://app.client.invalid/echo').then(() => 'open', () => 'closed')).toBe('closed');
});

test('HTTP/3: a reverse listener with the UDP side takes a QUIC browser, and History shows the version', async () => {
  const port = BARE_PROXY_PORT + 40;
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const box = page.getByTestId('listeners');
  // The checkbox needs a reverse upstream or the invisible option.
  await expect(box.getByLabel('HTTP/3 (UDP)')).toBeDisabled();
  await box.getByLabel('Listener address').fill(`127.0.0.1:${port}`);
  await box.getByLabel('Reverse proxy upstream').fill(UPSTREAM);
  await expect(box.getByLabel('HTTP/3 (UDP)')).toBeEnabled();
  await box.getByLabel('HTTP/3 (UDP)').check();
  await box.getByRole('button', { name: 'Add listener' }).click();
  const row = box.getByTestId('listener-row').filter({ hasText: `127.0.0.1:${port}` });
  await expect(row).toContainText('HTTP/3 on UDP');

  // A second Chromium that is made to use QUIC for that origin (a normal one would not try it through a proxy
  // listener) and to accept the Bosun CA.
  const ca = await viaProxy(BARE_PROXY_PORT, 'http://bosun/cert.pem');
  const spki = createHash('sha256')
    .update(new X509Certificate(ca.body).publicKey.export({ type: 'spki', format: 'der' }))
    .digest('base64');
  const quic = await chromium.launch({
    args: ['--enable-quic', `--origin-to-force-quic-on=127.0.0.1:${port}`, `--ignore-certificate-errors-spki-list=${spki}`],
  });
  try {
    const p = await quic.newPage();
    const resp = await p.goto(`https://127.0.0.1:${port}/echo`);
    expect(resp?.status()).toBe(200);
    expect(await p.evaluate(() => (performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming).nextHopProtocol)).toBe('h3');
  } finally {
    await quic.close();
  }

  // The flow was recorded, and the request is shown as HTTP/3.
  await expect
    .poll(async () => {
      const list = await (await page.request.get(`${UI}/api/v1/flows?limit=50`)).json();
      const flows: { path: string; http_version: string }[] = Array.isArray(list) ? list : list.flows;
      return flows.some((f) => f.path.startsWith('/echo') && f.http_version === 'HTTP/3');
    })
    .toBe(true);

  // Turning the UDP side off from the row closes it: the same browser cannot use QUIC any more.
  await row.getByRole('button', { name: 'Turn HTTP/3 off' }).click();
  await expect(row).not.toContainText('HTTP/3 on UDP');
});
