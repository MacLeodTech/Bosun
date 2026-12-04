import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { type Page, expect, test } from '@playwright/test';
import { BARE_PROXY_PORT, BARE_UI_PORT, TARGET_PORT } from '../ports';
import { type Engine, root, startEngine } from '../engine';
import { viaProxy } from '../target';

// The plugin hooks in the UI, with the example plugins from sdk/examples built for WebAssembly and installed in the
// engine's plugin folder. Its own engine and account, so it does not depend on the order of the other file.
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple';
const TARGET = `http://127.0.0.1:${TARGET_PORT}`;
const UI = `http://127.0.0.1:${BARE_UI_PORT}`;

let engine: Engine;
let page: Page;

const MANIFESTS: Record<string, object> = {
  'message-tools': {
    name: 'message-tools', version: '1.0.0', abi: 1,
    hooks: ['message_edit', 'message_view', 'context_action', 'ui_panel'],
    actions: [{ id: 'count-headers', label: 'Count the response headers' }],
    panels: [{ id: 'headers', title: 'Response headers' }],
  },
  'payload-tools': { name: 'payload-tools', version: '1.0.0', abi: 1, hooks: ['payload_generate', 'payload_process'] },
  'exposed-files': { name: 'exposed-files', version: '1.0.0', abi: 1, hooks: ['active_check'], capabilities: ['http'] },
  'header-audit': { name: 'header-audit', version: '1.0.0', abi: 1, hooks: ['passive_check'] },
};

test.beforeAll(async ({ browser }) => {
  test.setTimeout(240_000);
  // Build the examples (a no-op when they are current). The target is part of the toolchain: see rust-toolchain.toml.
  const examples = path.join(root, 'sdk', 'examples');
  execFileSync('cargo', ['build', '--release', '--target', 'wasm32-unknown-unknown', '--quiet'], { cwd: examples, stdio: 'inherit' });
  engine = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-plugins.log' });
  for (const [name, manifest] of Object.entries(MANIFESTS)) {
    const dir = path.join(engine.dataDir, 'plugins', name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
    fs.copyFileSync(path.join(examples, 'target', 'wasm32-unknown-unknown', 'release', `${name.replace('-', '_')}.wasm`), path.join(dir, 'plugin.wasm'));
  }
  page = await (await browser.newContext()).newPage();
});

test.afterAll(async () => {
  await page?.context().close();
  await engine?.stop();
});

test('plugins: an admin lets unsigned plugins load, and they are listed as loaded', async () => {
  await page.goto(`${UI}/#setup=${engine.setupCode}`);
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create admin' }).click();
  await expect(page.getByText('admin (admin)')).toBeVisible();

  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true }).locator('section', { has: page.getByRole('heading', { name: 'Plugins', exact: true }) });
  // No key is trusted and signatures are required, so nothing loads yet.
  await expect(sp.getByText('message-tools')).toBeVisible();
  await sp.getByLabel(/Require a signature/).uncheck();
  await sp.getByRole('button', { name: 'Save', exact: true }).click();
  await sp.getByRole('button', { name: 'Read the plugin folder again' }).click();
  for (const n of Object.keys(MANIFESTS)) await expect(sp.getByText(n).first()).toBeVisible();

  // The one that asks to send requests is not loaded until an admin approves exactly that.
  const probe = sp.locator('.plugin', { hasText: 'exposed-files' });
  await expect(probe).toContainText('not loaded');
  await probe.getByRole('checkbox').check();
  await probe.getByRole('button', { name: 'Approve the ticked' }).click();
  await expect(probe).toContainText(/\bloaded/);
  await expect(probe).not.toContainText('not loaded');
});

test('plugins: a flow shows the plugin views and its menu runs the plugin action', async () => {
  // A response with a body and a few headers.
  const r = await viaProxy(BARE_PROXY_PORT, `${TARGET}/echo?plugins=1`);
  expect(r.status).toBe(200);
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  const row = page.locator('.row', { hasText: '/echo?plugins=1' });
  await expect(row).toBeVisible();
  await row.click();
  // The plugin's view of the response: a title and text, shown as text.
  const views = page.getByTestId('plugin-views');
  await expect(views).toContainText('Response: Body size');
  await expect(views).toContainText('(message-tools)');

  await row.click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Request actions' });
  await menu.getByRole('menuitem', { name: 'Count the response headers (message-tools)' }).click();
  await expect(page.getByText(/^message-tools: \d+ response headers$/)).toBeVisible();
});

test('plugins: the Repeater edits the request with a plugin and sends nothing', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/echo?plugins=1' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Repeater', exact: true }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await expect(rp.getByLabel('Request')).toContainText('GET /echo?plugins=1');
  await rp.getByLabel('Edit with a plugin').selectOption('message-tools');
  await expect(rp.getByLabel('Request')).toContainText('X-Tested-By: message-tools');
});

test('plugins: the target is put in scope, which attacks need', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
  await page.getByRole('button', { name: 'Add include rule' }).click();
  await page.locator('section.scope tbody tr').first().locator('input.mono').first().fill('127.0.0.1');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('Scope saved.')).toBeVisible();
});

test('plugins: a panel is drawn in a frame that cannot run script', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/echo?plugins=1' }).click();
  await page.getByRole('navigation').getByRole('button', { name: 'Plugins', exact: true }).click();
  const frame = page.getByTestId('plugin-panel');
  await expect(frame).toHaveAttribute('sandbox', '');
  await expect(page.frameLocator('[data-testid="plugin-panel"]').locator('th', { hasText: 'content-type' })).toBeVisible();
});

test('plugins: an active check runs from the menu, its probe stays in scope, and the finding is an issue', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/echo?plugins=1' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: /^Scan with exposed-files/ }).click();
  await expect(page.getByText('exposed-files: 1 finding.')).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'Issues', exact: true }).click();
  await expect(page.getByText('Git repository exposed').first()).toBeVisible();
});

test('plugins: Intruder takes payloads from a plugin and passes them through another step', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/echo?plugins=1' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Intruder', exact: true }).click();
  const ip = page.getByRole('tabpanel', { name: 'Intruder', exact: true });
  await ip.getByLabel('Request with positions').fill('GET /intr-§one§ HTTP/1.1\nHost: 127.0.0.1\n\n');
  await ip.getByLabel('Payload source 1').selectOption('plugin');
  await ip.getByLabel('Payload plugin 1').selectOption('payload-tools');
  await ip.getByLabel('Plugin payload limit 1').fill('2');
  await ip.getByLabel('Add a processing rule').selectOption('plugin');
  await ip.getByLabel('Processing plugin').selectOption('payload-tools');
  await ip.getByRole('button', { name: 'Preview' }).click();
  const plan = ip.getByTestId('intruder-plan');
  await expect(plan).toContainText('2 requests');
  // Run it: each payload came from the plugin and went through its processor (prefix and upper case).
  await ip.getByTestId('intruder-start').click();
  await expect(ip.getByTestId('intruder-state')).toContainText('completed: 2 of 2');
  const results = ip.getByTestId('intruder-results');
  await expect(results.getByRole('option', { name: /x-\.\.\/ETC\/PASSWD/ })).toHaveCount(1);
  await expect(results.getByRole('option', { name: /x-\.\.\\WINDOWS\\WIN\.INI/ })).toHaveCount(1);
});
