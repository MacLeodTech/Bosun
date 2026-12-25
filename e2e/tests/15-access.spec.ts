import { expect, test } from '@playwright/test';
import { TESTBED_PORT } from '../ports';
import { useSharedPage, page, layoutMenu } from '../helpers';

useSharedPage();

const BED = `http://127.0.0.1:${TESTBED_PORT}`;

test('spider: the scan of a signed-in crawl signs in, and tests access as a visitor and a second account', async () => {
  test.setTimeout(120_000);
  await page.evaluate(async () => {
    const me = await (await fetch('/api/v1/auth/me', { credentials: 'same-origin' })).json();
    const headers = { 'content-type': 'application/json', 'x-csrf-token': me.csrf };
    const scope = await (await fetch('/api/v1/scope', { credentials: 'same-origin' })).json();
    scope.include.push({ host: '127.0.0.1', allow_private: true });
    await fetch('/api/v1/scope', { method: 'PUT', credentials: 'same-origin', headers, body: JSON.stringify(scope) });
  });
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Spider', exact: true });
  await sp.getByLabel('Start URL').fill(`${BED}/app`);
  // Nothing to compare without a login.
  await expect(sp.getByLabel('Test access control')).toHaveCount(0);
  await sp.getByLabel('Sign in first').check();
  await sp.getByLabel('Login URL', { exact: true }).fill(`${BED}/login`);
  await sp.getByLabel('Login body', { exact: true }).fill('user=alice&pass=alicepw');
  await sp.getByTestId('spider-start').click();
  await expect(sp.getByTestId('spider-state')).toContainText('Done:');
  await expect(sp.getByLabel('Test access control')).toBeChecked();
  await sp.getByLabel('Second account login body').fill('user=bob&pass=bobpw');
  await sp.getByLabel('Text that belongs to the first account').fill('alice');

  const crawls: { exclude?: string[] }[] = [];
  page.on('request', (r) => { if (r.url().endsWith('/api/v1/crawl/crawls') && r.method() === 'POST') crawls.push(r.postDataJSON()); });
  const request = page.waitForRequest((r) => r.url().endsWith('/api/v1/scan/scans') && r.method() === 'POST', { timeout: 60_000 });
  await sp.getByTestId('spider-scan').click();
  const sent = await request;
  const body = sent.postDataJSON();
  const { id } = await (await sent.response())!.json();
  // The scan signs in as the crawl did (without this it ran signed out).
  expect(body.session.login.body).toBe('user=alice&pass=alicepw');
  expect(body.access.other_session.login.body).toBe('user=bob&pass=bobpw');

  // The second account's crawl is the last: it leaves every spelling of a sign-out link alone.
  expect(crawls.at(-1)?.exclude).toEqual(expect.arrayContaining(['logout', 'Logout', 'LogOff', 'log-out', 'sign_out']));

  const scans = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await expect(scans).toBeVisible();
  // By number: the list is newest first and holds the scans of earlier tests.
  await scans.getByTestId('scans-list').getByRole('row', { name: new RegExp(`^${id} `) }).getByRole('button').first().click();
  const findings = scans.getByTestId('scans-findings');
  await expect(findings.getByRole('row', { name: /active-missing-auth.*\/app\/report / })).toBeVisible({ timeout: 90_000 });
  await expect(findings.getByRole('row', { name: /active-broken-access.*\/app\/orders\/1/ })).toBeVisible();
  await expect(scans.getByTestId('scan-access')).toContainText('as a second account');
});

test('spider: stopping while the other identities crawl stops that crawl and starts no scan', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Spider', exact: true });
  // The testbed crawls too fast to catch: the comparison crawl is shown as running until it is told to stop.
  const stopped: string[] = [];
  let scans = 0;
  await page.route(/\/api\/v1\/crawl\/crawls\/\d+\?from=1000000$/, (route) =>
    route.fulfill({ json: { state: stopped.length ? 'stopped' : 'running', results: [] } }));
  page.on('request', (r) => {
    if (r.method() !== 'POST') return;
    const stop = r.url().match(/\/api\/v1\/crawl\/crawls\/(\d+)\/stop$/);
    if (stop) stopped.push(stop[1]);
    if (r.url().endsWith('/api/v1/scan/scans')) scans++;
  });
  const visitor = page.waitForResponse((r) => r.url().endsWith('/api/v1/crawl/crawls') && r.request().method() === 'POST');
  await sp.getByTestId('spider-scan').click();
  const { id } = await (await visitor).json();
  await expect(sp.getByRole('status').filter({ hasText: 'as a visitor' })).toBeVisible();
  await sp.getByTestId('spider-stop').click();
  await expect(sp.getByRole('alert')).toContainText('no scan was started');
  expect(stopped).toEqual([String(id)]);
  expect(scans).toBe(0);
  await expect(sp.getByTestId('spider-scan')).toBeEnabled();
  await page.unroute(/\/api\/v1\/crawl\/crawls\/\d+\?from=1000000$/);
});

test('scans: looking for unlinked files follows the test system box unless set itself', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const scans = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  const box = scans.getByLabel('Look for unlinked files');
  await expect(box).not.toBeChecked();
  await scans.getByLabel('This is a test system').check();
  await expect(box).toBeChecked();
  await box.uncheck();
  await scans.getByLabel('This is a test system').uncheck();
  await expect(box).not.toBeChecked();
});
