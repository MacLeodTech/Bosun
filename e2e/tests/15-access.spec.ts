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

  const request = page.waitForRequest((r) => r.url().endsWith('/api/v1/scan/scans') && r.method() === 'POST', { timeout: 60_000 });
  await sp.getByTestId('spider-scan').click();
  const body = (await request).postDataJSON();
  // The scan signs in as the crawl did (without this it ran signed out).
  expect(body.session.login.body).toBe('user=alice&pass=alicepw');
  expect(body.access.other_session.login.body).toBe('user=bob&pass=bobpw');

  const scans = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await expect(scans).toBeVisible();
  await scans.getByTestId('scans-list').getByRole('row').last().getByRole('button').first().click();
  const findings = scans.getByTestId('scans-findings');
  await expect(findings.getByRole('row', { name: /active-missing-auth.*\/app\/report / })).toBeVisible({ timeout: 90_000 });
  await expect(findings.getByRole('row', { name: /active-broken-access.*\/app\/orders\/1/ })).toBeVisible();
  await expect(scans.getByTestId('scan-access')).toContainText('as a second account');
});
