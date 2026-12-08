import { type Page, expect, test } from '@playwright/test';
import { BARE_PROXY_PORT, BARE_UI_PORT } from '../ports';
import { type Engine, startEngine } from '../engine';

// Spider, Discover and Access matrix read the vault list only to fill a drop-down. When that read fails they used to
// show an empty drop-down and nothing else; now they say so (docs/ui-overhaul-plan.md: the ErrorState decision).
// Its own engine and account, like plugins.spec.ts.
test.describe.configure({ mode: 'serial' });

const PASSWORD = 'correct horse battery staple';
const UI = `http://127.0.0.1:${BARE_UI_PORT}`;

let engine: Engine;
let page: Page;

test.beforeAll(async ({ browser }) => {
  engine = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-vault-list.log' });
  page = await (await browser.newContext()).newPage();
});

test.afterAll(async () => {
  await page?.context().close();
  await engine?.stop();
});

test('panels that fill a drop-down from the vault say so when the vault list cannot be loaded', async () => {
  let fail = true;
  await page.route('**/api/v1/vault', async (route) => {
    if (fail && route.request().method() === 'GET') {
      await route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"vault is locked"}' });
    } else {
      await route.continue();
    }
  });
  await page.goto(`${UI}/#setup=${engine.setupCode}`);
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create admin' }).click();
  await expect(page.getByText('admin (admin)')).toBeVisible();

  for (const name of ['Spider', 'Discover content', 'Access matrix']) {
    await page.getByRole('navigation').getByRole('button', { name }).click();
    const panel = page.getByRole('tabpanel', { name, exact: true });
    await expect(panel.getByRole('alert')).toContainText('The vault list could not be loaded');
    await expect(panel.getByRole('alert')).toContainText('vault is locked');
  }

  // With the vault readable again, the panels open without the message.
  fail = false;
  await page.reload();
  for (const name of ['Spider', 'Discover content', 'Access matrix']) {
    await page.getByRole('navigation').getByRole('button', { name }).click();
    const panel = page.getByRole('tabpanel', { name, exact: true });
    await expect(panel).toBeVisible();
    await expect(panel.getByRole('alert')).toHaveCount(0);
  }
});
