import { expect, test } from '@playwright/test';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { binary } from '../engine';
import { useSharedPage, page, openFlow, TARGET } from '../helpers';

useSharedPage();

type Started = { targets: number; source: { targets: { method: string; url: string }[] } };
const lines = (t: { method: string; url: string }[]) => t.map((x) => `${x.method} ${x.url}`).sort();

/** Put the test target in the scope, as a user does before testing it. */
async function inScope() {
  await page.evaluate(async () => {
    const me = await (await fetch('/api/v1/auth/me', { credentials: 'same-origin' })).json();
    const headers = { 'content-type': 'application/json', 'x-csrf-token': me.csrf };
    const scope = await (await fetch('/api/v1/scope', { credentials: 'same-origin' })).json();
    scope.include.push({ host: '127.0.0.1', allow_private: true });
    await fetch('/api/v1/scope', { method: 'PUT', credentials: 'same-origin', headers, body: JSON.stringify(scope) });
  });
}

const started = () => page.waitForResponse((r) => r.url().endsWith('/api/v1/scan/scans') && r.request().method() === 'POST');

test('scan parity: the UI and the command line scan the same targets', async () => {
  test.setTimeout(120_000);
  await inScope();
  await page.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Spider', exact: true });
  await sp.getByLabel('Start URL').fill(`${TARGET}/spider`);
  await sp.getByTestId('spider-start').click();
  await expect(sp.getByTestId('spider-state')).toContainText('Done:');
  const reply = started();
  await sp.getByTestId('spider-scan').click();
  const ui = (await (await reply).json()) as Started;
  expect(ui.source.targets.length).toBeGreaterThan(1);

  const trace = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bosun-parity-')), 'trace.json');
  // The UI's crawl defaults, given to the command line: the same request must then mean the same targets.
  await promisify(execFile)(binary('bosun', 'BOSUN_BIN'), ['scan', `${TARGET}/spider`, '--allow-private', '--fail-on', 'none', '--max-depth', '5', '--max-pages', '1000', '--trace', trace]);
  const cli = JSON.parse(fs.readFileSync(trace, 'utf8')) as { targets: { method: string; url: string }[] };
  expect(lines(cli.targets)).toEqual(lines(ui.source.targets));
});

test('scan parity: scanning a history request starts a scan of it', async () => {
  await openFlow('/spider/a');
  await page.locator('.row', { has: page.locator('.c-path', { hasText: /^\/spider\/a$/ }) }).first().click({ button: 'right' });
  const reply = started();
  await page.getByRole('menuitem', { name: 'Scan', exact: true }).click();
  const got = (await (await reply).json()) as Started;
  expect(got.targets).toBe(1);
  await expect(page.getByRole('tabpanel', { name: 'Scans', exact: true })).toBeVisible();
});
