import { expect, test } from '@playwright/test';
import { PROXY_PORT, TRACKER_PORT } from '../ports';
import { EXPIRED, FRESH, JIRA_FRESH, LINEAR_KEY, startTracker } from '../tracker';
import { viaProxy } from '../target';
import { useSharedPage, page, layoutMenu, addVault, apiPost, TARGET } from '../helpers';

useSharedPage();

test('vault: a secret is stored, shown as a masked hint only, replaced and deleted', async () => {
  const secret = 'e2e-vault-secret-VALUE-1234567890';
  await page.getByRole('navigation').getByRole('button', { name: 'Vault' }).click();
  const vp = page.getByRole('tabpanel', { name: 'Vault', exact: true });
  await vp.getByLabel('Vault entry name').fill('e2e api key');
  await vp.getByLabel('Vault entry kind').selectOption('api_key');
  await vp.getByLabel('Vault entry secret').fill(secret);
  await vp.getByRole('button', { name: 'Add to vault' }).click();
  await expect(vp.getByRole('status')).toContainText('Stored');
  const table = vp.getByRole('table', { name: 'Vault entries' });
  await expect(table).toContainText('e2e api key');
  await expect(table).toContainText('••••90');
  // The secret is not on the page, and the API does not return it.
  await expect(page.locator('body')).not.toContainText(secret);
  const listed = await page.evaluate(async () => (await fetch('/api/v1/vault', { credentials: 'same-origin' })).text());
  expect(listed).toContain('e2e api key');
  expect(listed).not.toContain(secret);

  await vp.getByRole('button', { name: 'Replace secret of e2e api key' }).click();
  await vp.getByLabel('New secret for e2e api key').fill('another-secret-value-ABCDEF');
  await vp.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(table).toContainText('••••EF');

  await vp.getByRole('button', { name: 'Delete e2e api key' }).click();
  await expect(vp.getByText('The vault is empty.')).toBeVisible();
});

test('issue trackers: a token and an OAuth refresh are saved from vault entries, an issue is pushed once and its link is kept', async () => {
  const tracker = await startTracker(TRACKER_PORT);
  try {
    await layoutMenu('Reset layout');
    const nav = page.getByRole('navigation');
    await addVault('tracker token', 'api_key', 'plain-token');
    await addVault('tracker access', 'token', EXPIRED);
    await addVault('tracker refresh', 'token', 'refresh-token-one');
    await addVault('tracker client secret', 'api_key', 'client-secret-1');

    // The settings: one allowed host (the mock, a loopback address), GitHub with a plain token.
    await nav.getByRole('button', { name: 'Settings' }).click();
    const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true });
    await sp.getByLabel('Allowed hosts, one per line').fill(`http://127.0.0.1:${TRACKER_PORT}`);
    await sp.getByLabel('These hosts may be private or loopback addresses').check();
    await sp.getByLabel('GitHub', { exact: true }).check();
    await sp.getByLabel('GitHub repository').fill('acme/web');
    await sp.getByLabel('GitHub API URL').fill(`http://127.0.0.1:${TRACKER_PORT}`);
    // The credential is picked from the vault, never typed: the list has the entries just stored.
    // (The list was empty, and the page threw, while it read the vault as an array instead of `{ entries }`.)
    await expect(sp.getByLabel('GitHub token (vault entry)').locator('option')).toHaveCount(5);
    await expect(sp.getByLabel('GitHub token (vault entry)')).toContainText('tracker token (api_key)');
    await sp.getByLabel('GitHub token (vault entry)').selectOption({ label: 'tracker token (api_key)' });
    await sp.getByRole('button', { name: 'Save tracker settings' }).click();
    await expect(page.getByText('Tracker settings saved.')).toBeVisible();
    await page.reload();
    await nav.getByRole('button', { name: 'Settings' }).click();
    await expect(sp.getByLabel('GitHub repository')).toHaveValue('acme/web');
    await expect(sp.getByLabel('GitHub authentication')).toHaveValue('token');
    await expect(sp.getByLabel('GitHub token (vault entry)').locator('option:checked')).toHaveText('tracker token (api_key)');

    // An issue from recorded traffic, pushed: the button becomes "In GitHub" and the link is shown.
    expect(await viaProxy(PROXY_PORT, `${TARGET}/leaky`)).toMatchObject({ status: 200 });
    await nav.getByRole('button', { name: 'Issues' }).click();
    const ip = page.getByRole('tabpanel', { name: 'Issues', exact: true });
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    const details = ip.getByRole('region', { name: 'Issue details' });
    await details.getByRole('button', { name: 'Push to GitHub' }).click();
    await expect(details.getByRole('button', { name: 'In GitHub' })).toBeDisabled();
    const link = details.getByRole('link', { name: 'github #1' });
    await expect(link).toHaveAttribute('href', `http://127.0.0.1:${TRACKER_PORT}/acme/web/issues/1`);
    await expect(link).toHaveAttribute('rel', /noopener/);
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([['/repos/acme/web/issues', 'Bearer plain-token']]);
    expect(JSON.parse(tracker.calls[0]!.body).title).toContain('Private key');
    // A second push (the UI disables the button, so the API) makes no request and returns the first link.
    const issueId = await page.evaluate(async () => {
      const l = await (await fetch('/api/v1/issues?limit=5000', { credentials: 'same-origin' })).json();
      return (l.issues as { id: number; title: string }[]).find((i) => i.title.startsWith('Private key'))?.id ?? -1;
    });
    expect(issueId).toBeGreaterThan(0);
    const again = await apiPost(`/issues/${issueId}/push`, { tracker: 'github' });
    expect(again.status).toBe(200);
    expect(again.body).toMatchObject({ already: true, key: '#1', url: `http://127.0.0.1:${TRACKER_PORT}/acme/web/issues/1` });
    expect(tracker.calls).toHaveLength(1);
    // The pushed state is kept: a reload still shows it.
    await page.reload();
    await nav.getByRole('button', { name: 'Issues' }).click();
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    await expect(details.getByRole('button', { name: 'In GitHub' })).toBeDisabled();

    // Now an OAuth access token (already expired) with a refresh token and a client secret from the vault.
    await nav.getByRole('button', { name: 'Settings' }).click();
    await sp.getByLabel('GitHub token (vault entry)').selectOption({ label: 'tracker access (token)' });
    await sp.getByLabel('GitHub authentication').selectOption('bearer');
    await sp.getByLabel('Refresh the OAuth token when it is refused').check();
    await sp.getByLabel('GitHub OAuth token endpoint').fill(`http://127.0.0.1:${TRACKER_PORT}/oauth/token`);
    await sp.getByLabel('GitHub OAuth client id').fill('bosun-e2e');
    await sp.getByLabel('GitHub OAuth refresh token (vault entry)').selectOption({ label: 'tracker refresh (token)' });
    await sp.getByLabel('GitHub OAuth client secret (vault entry)').selectOption({ label: 'tracker client secret (api_key)' });
    await sp.getByRole('button', { name: 'Save tracker settings' }).click();
    await expect(page.getByText('Tracker settings saved.')).toBeVisible();
    await page.reload();
    await nav.getByRole('button', { name: 'Settings' }).click();
    await expect(sp.getByLabel('GitHub authentication')).toHaveValue('bearer');
    await expect(sp.getByLabel('GitHub OAuth client id')).toHaveValue('bosun-e2e');
    await expect(sp.getByLabel('GitHub OAuth token endpoint')).toHaveValue(`http://127.0.0.1:${TRACKER_PORT}/oauth/token`);
    await expect(sp.getByLabel('GitHub OAuth refresh token (vault entry)').locator('option:checked')).toHaveText('tracker refresh (token)');
    await expect(sp.getByLabel('GitHub OAuth client secret (vault entry)').locator('option:checked')).toHaveText('tracker client secret (api_key)');

    // A different issue: the tracker refuses the expired token (401), Bosun refreshes it and tries once more.
    tracker.calls.length = 0;
    await nav.getByRole('button', { name: 'Issues' }).click();
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Server software/ }).click();
    await details.getByRole('button', { name: 'Push to GitHub' }).click();
    await expect(details.getByRole('button', { name: 'In GitHub' })).toBeDisabled();
    await expect(details.getByRole('link', { name: 'github #2' })).toBeVisible();
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([
      ['/repos/acme/web/issues', `Bearer ${EXPIRED}`],
      ['/oauth/token', undefined],
      ['/repos/acme/web/issues', `Bearer ${FRESH}`],
    ]);
    // The new access token and the rotated refresh token replaced the vault entries (the page shows the last two characters).
    await page.reload();
    await nav.getByRole('button', { name: 'Vault' }).click();
    const table = page.getByRole('tabpanel', { name: 'Vault', exact: true }).getByRole('table', { name: 'Vault entries' });
    await expect(table.getByRole('row', { name: /tracker access/ })).toContainText('••••ss');
    await expect(table.getByRole('row', { name: /tracker refresh/ })).toContainText('••••wo');
    await expect(page.locator('body')).not.toContainText(FRESH);
  } finally {
    await tracker.stop();
  }
});

test('issue trackers: Jira refreshes its OAuth token with a JSON request, and Linear takes a personal API key', async () => {
  const tracker = await startTracker(TRACKER_PORT);
  try {
    await layoutMenu('Reset layout');
    const nav = page.getByRole('navigation');
    await addVault('jira access', 'token', EXPIRED);
    await addVault('jira refresh', 'token', 'jira-refresh-1');
    await addVault('jira secret', 'api_key', 'jira "secret" & more');
    await addVault('linear key', 'api_key', LINEAR_KEY);
    const base = `http://127.0.0.1:${TRACKER_PORT}`;

    await nav.getByRole('button', { name: 'Settings' }).click();
    const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true });
    await sp.getByLabel('Jira', { exact: true }).check();
    await sp.getByLabel('Jira site URL').fill(base);
    await sp.getByLabel('Jira project key').fill('SEC');
    await sp.getByLabel('Jira issue type').fill('Bug');
    await sp.getByLabel('Jira API token (vault entry)').selectOption({ label: 'jira access (token)' });
    await sp.getByLabel('Jira authentication').selectOption('bearer');
    const jira = sp.getByRole('group', { name: 'Jira' });
    await jira.getByLabel('Refresh the OAuth token when it is refused').check();
    await sp.getByLabel('Jira OAuth token endpoint').fill(`${base}/oauth/json`);
    await sp.getByLabel('Jira OAuth client id').fill('bosun-jira');
    await sp.getByLabel('Jira OAuth token request format').selectOption('json');
    await sp.getByLabel('Jira OAuth refresh token (vault entry)').selectOption({ label: 'jira refresh (token)' });
    await sp.getByLabel('Jira OAuth client secret (vault entry)').selectOption({ label: 'jira secret (api_key)' });
    await sp.getByLabel('Linear', { exact: true }).check();
    await sp.getByLabel('Linear team id').fill('team-1');
    await sp.getByLabel('Linear API URL').fill(`${base}/graphql`);
    await sp.getByLabel('Linear API key (vault entry)').selectOption({ label: 'linear key (api_key)' });
    await sp.getByRole('button', { name: 'Save tracker settings' }).click();
    await expect(page.getByText('Tracker settings saved.')).toBeVisible();
    // The format is kept: a reload shows JSON, not the default.
    await page.reload();
    await nav.getByRole('button', { name: 'Settings' }).click();
    await expect(sp.getByLabel('Jira OAuth token request format')).toHaveValue('json');
    await expect(sp.getByLabel('Jira OAuth client id')).toHaveValue('bosun-jira');
    await expect(sp.getByLabel('Linear team id')).toHaveValue('team-1');

    // Jira: the expired token is refused, the refresh is a JSON request, and the retry carries the new token.
    await nav.getByRole('button', { name: 'Issues' }).click();
    const ip = page.getByRole('tabpanel', { name: 'Issues', exact: true });
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    const details = ip.getByRole('region', { name: 'Issue details' });
    await details.getByRole('button', { name: 'Push to Jira' }).click();
    await expect(details.getByRole('button', { name: 'In Jira' })).toBeDisabled();
    const jiraLink = details.getByRole('link', { name: /^jira SEC-\d+$/ });
    await expect(jiraLink).toHaveAttribute('href', new RegExp(`^${base}/browse/SEC-\\d+$`));
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([
      ['/rest/api/3/issue', `Bearer ${EXPIRED}`],
      ['/oauth/json', undefined],
      ['/rest/api/3/issue', `Bearer ${JIRA_FRESH}`],
    ]);
    expect(tracker.calls[1]!.contentType).toContain('application/json');

    // Linear: the key goes in the Authorization header as it is.
    tracker.calls.length = 0;
    await ip.getByRole('button', { name: /Show issue: Server software/ }).click();
    await details.getByRole('button', { name: 'Push to Linear' }).click();
    await expect(details.getByRole('button', { name: 'In Linear' })).toBeDisabled();
    await expect(details.getByRole('link', { name: /^linear ENG-\d+$/ })).toBeVisible();
    expect(tracker.calls.map((c) => [c.path, c.authorization])).toEqual([['/graphql', LINEAR_KEY]]);
    await expect(page.locator('body')).not.toContainText(JIRA_FRESH);
  } finally {
    await tracker.stop();
  }
});

test('recorded logins: a macro with a vault placeholder is saved, listed and deleted; no secret is on the page', async () => {
  const secret = 'e2e-login-password-VALUE-77';
  await addVault('e2e login password', 'password', secret);
  const entries = await page.evaluate(async () => (await (await fetch('/api/v1/vault', { credentials: 'same-origin' })).json()).entries);
  const id = entries.find((e: { name: string }) => e.name === 'e2e login password').id;
  await page.getByRole('navigation').getByRole('button', { name: 'Recorded logins' }).click();
  const p = page.getByRole('tabpanel', { name: 'Recorded logins', exact: true });
  await expect(p.getByRole('button', { name: 'Record login' })).toBeDisabled();
  await p.getByLabel('URL', { exact: true }).fill('http://shop.example/login');
  await p.getByLabel('Body', { exact: true }).fill(`user=alice&pw={{vault:${id}|url}}`);
  await p.getByLabel('Macro name').fill('e2e login');
  await p.getByRole('button', { name: 'Save macro' }).click();
  await expect(p.getByRole('status')).toContainText('Saved');
  const list = p.getByRole('list', { name: 'Saved macros' });
  await expect(list).toContainText('e2e login');
  await expect(page.locator('body')).not.toContainText(secret);
  await list.getByRole('button', { name: 'Delete' }).click();
  await expect(p.getByText('No saved login macros.')).toBeVisible();
});
