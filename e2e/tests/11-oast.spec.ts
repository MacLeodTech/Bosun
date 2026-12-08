import { expect, test } from '@playwright/test';
import { LOOKOUT_API_PORT, TESTBED_PORT } from '../ports';
import { useSharedPage, page, layoutMenu, scan, addVault, TESTBED, oastRows } from '../helpers';

useSharedPage();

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
