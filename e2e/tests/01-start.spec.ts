import { expect, test } from '@playwright/test';
import { PROXY_PORT } from '../ports';
import { hits, seen, viaProxy } from '../target';
import { useSharedPage, page, signOut, signedIn, USER, PASSWORD, TARGET } from '../helpers';

useSharedPage();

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
