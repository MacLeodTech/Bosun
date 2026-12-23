import { expect, test } from '@playwright/test';
import { PROXY_PORT, TARGET_PORT } from '../ports';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { hits, viaProxy } from '../target';
import { useSharedPage, page, layoutMenu, scan, TARGET, pageErrors } from '../helpers';

useSharedPage();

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

test('checks: a pasted Nuclei template is converted for review, refused by name when it cannot run, and saved only on a press', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Checks' }).click();
  const panel = () => page.getByRole('tabpanel', { name: 'Checks', exact: true });
  await panel().getByRole('button', { name: 'Import Nuclei template' }).click();
  const box = panel().getByLabel(/^Nuclei template/);

  // A feature Bosun cannot run is refused by name, and nothing is added.
  await box.fill('id: dns-thing\ninfo: {name: DNS thing, severity: low}\ndns:\n  - name: x\n');
  await panel().getByRole('button', { name: 'Convert' }).click();
  await expect(panel().getByRole('alert')).toContainText('dns');
  await expect(panel().getByRole('row', { name: /nuclei-e2e-marker/ })).toHaveCount(0);

  // A runnable one is converted and shown in the editor; it is not saved until Save.
  await box.fill(
    [
      'id: nuclei-e2e-marker',
      'info:',
      '  name: Nuclei e2e marker',
      '  severity: low',
      'http:',
      '  - method: GET',
      '    path:',
      '      - "{{BaseURL}}/marker"',
      '    matchers:',
      '      - type: word',
      '        words: ["marker-e2e"]',
      '',
    ].join('\n'),
  );
  await panel().getByRole('button', { name: 'Convert' }).click();
  await expect(panel().getByText(/Converted: Nuclei e2e marker/)).toBeVisible();
  await expect(panel().getByLabel('New check (YAML)')).toHaveValue(/nuclei-e2e-marker/);
  await expect(panel().getByRole('row', { name: /nuclei-e2e-marker/ })).toHaveCount(0);
  await panel().getByRole('button', { name: 'Save' }).click();
  const row = () => panel().getByRole('row', { name: /nuclei-e2e-marker/ });
  await expect(row()).toBeVisible();
  page.once('dialog', (d) => d.accept());
  await row().getByRole('button', { name: /^Delete .*nuclei-e2e-marker/ }).click();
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

test('scans: ticking "test system" asks the engine for the checks that change data, and only then', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await sc.getByLabel('URLs to scan').fill(`${TARGET}/spider/a?q=boat`);
  const sent = async () => {
    const request = page.waitForRequest((r) => r.url().endsWith('/scan/scans') && r.method() === 'POST');
    await sc.getByTestId('scans-start').click();
    return (await request).postDataJSON();
  };
  expect((await sent()).test_system).toBe(false);
  await sc.getByLabel('This is a test system').check();
  await expect(sc.getByText('Checks (all, including those that save data)')).toBeVisible();
  expect((await sent()).test_system).toBe(true);
  await sc.getByLabel('This is a test system').uncheck();
});

test('scans: a sign-in may read a token from the login page first, and the form sends it as `prefetch`', async () => {
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await sc.getByLabel('URLs to scan').fill(`${TARGET}/spider/a?q=boat`);
  await sc.getByLabel('Sign in first').check();
  await sc.getByLabel('Login URL', { exact: true }).fill(`${TARGET}/csrf/login`);
  await sc.getByLabel('Login body', { exact: true }).fill('token={{token|url}}&user=a&pass=b');
  await sc.getByLabel('Token page URL').fill(`${TARGET}/csrf/login`);
  await sc.getByLabel('Token pattern').fill('name="token" value="([^"]+)"');
  // Look at the request the form sends, and answer it ourselves so no scan is started.
  let sent: any;
  await page.route('**/api/v1/scan/scans', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    sent = route.request().postDataJSON();
    await route.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"stub"}' });
  });
  await sc.getByTestId('scans-start').click();
  await expect.poll(() => sent).toBeTruthy();
  await page.unroute('**/api/v1/scan/scans');
  expect(sent.session.login).toEqual({ url: `${TARGET}/csrf/login`, body: 'token={{token|url}}&user=a&pass=b' });
  expect(sent.session.prefetch).toEqual({ request: { url: `${TARGET}/csrf/login` }, pattern: 'name="token" value="([^"]+)"' });
  // The stubbed answer left an error on the panel; start the next test clean.
  await page.reload();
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
