import { expect, test } from '@playwright/test';
import { TARGET_PORT } from '../ports';
import { useSharedPage, page, signOut, layoutMenu, totpCode, signedIn, USER, PASSWORD } from '../helpers';

useSharedPage();

test('second factor: enrol in Settings, sign in with a code, a wrong code is refused, a recovery code turns it off', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await page.getByRole('button', { name: 'Set up second factor' }).click();
  const secret = (await page.getByTestId('totp-secret').innerText()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  await expect(page.getByTestId('totp-uri')).toContainText(`otpauth://totp/Bosun:${USER}?secret=${secret}`);

  // A wrong code does not turn it on; the right one does and shows the recovery codes once.
  await page.getByLabel('Authentication code').fill('000000');
  await page.getByRole('button', { name: 'Confirm and turn on' }).click();
  await expect(page.locator('.error')).toBeVisible();
  await page.getByLabel('Authentication code').fill(totpCode(secret, Date.now()));
  await page.getByRole('button', { name: 'Confirm and turn on' }).click();
  await expect(page.getByText('Second factor is on.', { exact: true })).toBeVisible();
  const recovery = page.getByRole('list', { name: 'Recovery codes' }).locator('code');
  await expect(recovery).toHaveCount(10);
  const codes = await recovery.allInnerTexts();

  // Sign in again: the password alone gives no session, a wrong code is refused, the right code signs in.
  await signOut();
  await page.getByLabel('Username').fill(USER);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByLabel('Authentication code')).toBeVisible();
  await expect(page.getByText(`${USER} (admin)`)).toHaveCount(0);
  await page.getByLabel('Authentication code').fill('000000');
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.locator('.error')).toBeVisible();
  // The current step was used by the confirmation; the next one is inside the window.
  await page.getByLabel('Authentication code').fill(totpCode(secret, Date.now() + 30_000));
  await page.getByRole('button', { name: 'Verify' }).click();
  await signedIn();

  // Turn it off with a recovery code, so the tests after this one sign in with a password alone.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await expect(page.getByText(/Recovery codes left: \d+/)).toBeVisible();
  await page.getByLabel('Code to confirm').fill(codes[0]);
  await page.getByRole('button', { name: 'Turn off second factor' }).click();
  await expect(page.getByText('Second factor is off.', { exact: true })).toBeVisible();
  await layoutMenu('Reset layout');
});

test('sequencer: a live capture of random cookies is rated well, a counter is not random, and manual load works', async () => {
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Sequencer' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Sequencer', exact: true });
  await sp.getByLabel('Scheme').selectOption('http');
  await sp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await sp.getByLabel('Port').fill(String(TARGET_PORT));
  await sp.getByLabel('Name or pattern').fill('seqid');
  await sp.getByLabel('Count', { exact: true }).fill('60');

  await sp.getByLabel('Request').fill('GET /seq-random HTTP/1.1\nHost: 127.0.0.1\n\n');
  await sp.getByRole('button', { name: 'Start capture' }).click();
  await expect(sp.getByRole('status')).toContainText('Done: sent 60 of 60, 60 tokens');
  await expect(sp.locator('[data-verdict]')).toHaveAttribute('data-verdict', 'excellent');
  await expect(sp.getByRole('table', { name: 'Positions' }).locator('tbody tr')).toHaveCount(32);

  await sp.getByLabel('Request').fill('GET /seq-counter HTTP/1.1\nHost: 127.0.0.1\n\n');
  await sp.getByRole('button', { name: 'Start capture' }).click();
  await expect(sp.getByRole('status')).toContainText('Done: sent 60 of 60');
  await expect(sp.locator('[data-verdict]')).toHaveAttribute('data-verdict', 'not_random');
  await expect(sp.getByText('they count up')).toBeVisible();

  // The export is the result as JSON.
  const dl = page.waitForEvent('download');
  await sp.getByRole('button', { name: 'Export JSON' }).click();
  expect((await dl).suggestedFilename()).toBe('bosun-sequencer.json');

  // Manual load: a counter typed in; and the stop switch ends a slow capture.
  await sp.getByRole('button', { name: 'Manual load' }).click();
  await sp.getByLabel('Tokens').fill(Array.from({ length: 40 }, (_, i) => String(1000 + i)).join('\n'));
  await sp.getByRole('button', { name: 'Analyse', exact: true }).click();
  await expect(sp.locator('[data-verdict]')).toHaveAttribute('data-verdict', 'not_random');
  await sp.getByRole('button', { name: 'Live capture' }).click();
  await sp.getByLabel('Pause').fill('200');
  await sp.getByLabel('Count', { exact: true }).fill('500');
  await sp.getByRole('button', { name: 'Start capture' }).click();
  await expect(sp.getByRole('status')).toContainText('Capturing');
  await sp.getByRole('button', { name: 'Stop', exact: true }).click();
  await expect(sp.getByRole('status')).toContainText('Stopped');

  // The requests are in the history as the Repeater's.
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/seq-counter' }).first()).toBeVisible();
});
