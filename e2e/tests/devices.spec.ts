import { type Page, expect, test } from '@playwright/test';
import { BARE_PROXY_PORT, BARE_UI_PORT, TARGET_PORT } from '../ports';
import { type Engine, startEngine } from '../engine';
import { viaProxy } from '../target';

// Guided phone and emulator setup (WP-78): the steps follow the chosen device, the CA address is the proxy's own page,
// and the check confirms a test client's request was recorded. Its own engine and account, like listeners.spec.ts.
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple';
const UI = `http://127.0.0.1:${BARE_UI_PORT}`;

let engine: Engine;
let page: Page;

test.beforeAll(async ({ browser }) => {
  engine = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-devices.log' });
  page = await (await browser.newContext()).newPage();
});

test.afterAll(async () => {
  await page?.context().close();
  await engine?.stop();
});

test('device setup: steps per platform, the CA page, and a check that sees the test client', async () => {
  await page.goto(`${UI}/#setup=${engine.setupCode}`);
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create admin' }).click();
  await expect(page.getByText('admin (admin)')).toBeVisible();

  await page.getByRole('navigation').getByRole('button', { name: 'Phone & emulator setup' }).click();
  const box = page.getByTestId('devices');
  await expect(box.getByTestId('listen')).toContainText(`${BARE_PROXY_PORT}`);
  await expect(box.getByTestId('ca-url')).toHaveText('http://bosun/');
  await expect(box.getByTestId('ca-fingerprint')).not.toBeEmpty();
  await expect(box.getByTestId('ca-qr')).toHaveAttribute('aria-label', 'QR code of http://bosun/');
  expect(await box.getByTestId('ca-qr').locator('path').getAttribute('d')).toMatch(/^M\d+,\d+h1v1h-1z/);

  // A phone needs a reachable address: the loopback proxy is called out and the address typed in is used.
  await expect(box.getByTestId('loopback-note')).toBeVisible();
  await box.getByLabel('Address of this computer').fill('192.168.1.20');
  await expect(box.getByTestId('device-proxy')).toHaveText(`192.168.1.20:${BARE_PROXY_PORT}`);
  await expect(box.getByTestId('steps')).toContainText('Certificate Trust Settings');

  // An emulator goes through adb reverse, so loopback is right and no address is needed.
  await box.getByLabel('Android emulator').check();
  await expect(box.getByTestId('steps')).toContainText(`adb reverse tcp:${BARE_PROXY_PORT} tcp:${BARE_PROXY_PORT}`);
  await expect(box.getByTestId('steps')).toContainText(`http_proxy 127.0.0.1:${BARE_PROXY_PORT}`);
  await expect(box.getByTestId('loopback-note')).toHaveCount(0);
  await box.getByLabel('iOS Simulator').check();
  await expect(box.getByTestId('steps')).toContainText('xcrun simctl keychain booted add-root-cert');

  // The check waits, then reports the request a test client makes through the proxy.
  await box.getByRole('button', { name: 'Start check' }).click();
  await expect(box.getByRole('button', { name: 'Waiting for a request...' })).toBeDisabled();
  await expect(box.getByTestId('check-result')).toContainText('Nothing yet');
  const sent = await viaProxy(BARE_PROXY_PORT, `http://127.0.0.1:${TARGET_PORT}/device-check`);
  expect(sent.status).toBe(200);
  await expect(box.getByTestId('check-result')).toContainText('Received: GET http://127.0.0.1', { timeout: 15_000 });
  await expect(box.getByTestId('check-result')).toContainText('/device-check');
});
