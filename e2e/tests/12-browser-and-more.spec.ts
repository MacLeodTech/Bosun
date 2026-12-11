import { expect, test } from '@playwright/test';
import { BARE_PROXY_PORT, BARE_UI_PORT, PROXY_PORT } from '../ports';
import { startEngine } from '../engine';
import fs from 'node:fs';
import path from 'node:path';
import { viaProxy } from '../target';
import { useSharedPage, page, signOut, BROWSER, USER, PASSWORD, TARGET, TESTBED, pageErrors, layoutMenu } from '../helpers';

useSharedPage();

test('spider: "Use a real browser" crawls pages with the browser the engine found', async () => {
  test.skip(!BROWSER, 'no browser: set BOSUN_BROWSER or run `npx playwright install chromium`');
  test.setTimeout(90_000);
  await page.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
  const sp = page.getByRole('tabpanel', { name: 'Spider', exact: true });
  await sp.getByLabel('Start URL').fill(`${TARGET}/spider`);
  await sp.getByLabel('Use a real browser').check();
  // The spider's own options give way to the browser's.
  await expect(sp.getByLabel('Respect robots.txt')).toHaveCount(0);
  await expect(sp.getByLabel('Submit POST forms')).toHaveCount(0);
  await expect(sp.getByLabel('Load GET forms')).toBeVisible();
  pageErrors.length = 0;
  await sp.getByTestId('spider-start').click();
  await expect(sp.getByTestId('spider-state')).toContainText('Done:', { timeout: 60_000 });
  const rows = sp.getByTestId('spider-pages');
  await expect(rows).toContainText(`${TARGET}/spider/a`);
  await expect(rows).toContainText('Spider A');
  expect(pageErrors).toEqual([]);
  // The pages are in the history as the crawler's.
  const hist = await page.evaluate(async () => (await fetch('/api/v1/flows?limit=200', { credentials: 'same-origin' })).text());
  expect(hist).toContain('crawler');
  await sp.getByLabel('Use a real browser').uncheck();
});

test('scans: the DOM XSS check runs in a real browser, reports the page that writes the fragment into the DOM and not its safe twin', async () => {
  test.skip(!BROWSER, 'no browser: set BOSUN_BROWSER or run `npx playwright install chromium`');
  test.setTimeout(120_000);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Scans' }).click();
  const sc = page.getByRole('tabpanel', { name: 'Scans', exact: true });
  await sc.getByLabel('URLs to scan').fill(`${TESTBED}/dom/hash\n${TESTBED}/dom/hash-safe`);
  await sc.getByText('Checks (all that are not destructive)').click();
  await sc.getByLabel('active-dom-xss', { exact: false }).check();
  await sc.getByTestId('scans-start').click();
  await expect(sc.getByTestId('scans-list').getByTestId('scan-state').first()).toContainText('Done', { timeout: 100_000 });
  const found = sc.getByTestId('scans-findings');
  await expect(found).toContainText('active-dom-xss');
  await expect(found).toContainText(`${TESTBED}/dom/hash`);
  // Only the page that writes into the DOM is reported; the twin that uses textContent is not.
  await expect(found.getByRole('row', { name: /dom\/hash-safe/ })).toHaveCount(0);
});

test('spider: with no browser on the machine the real-browser crawl says so', async ({ browser }) => {
  // A second engine, started without a browser (BOSUN_BROWSER names nothing, and an explicit setting is the only
  // place tried), so the answer does not depend on what is installed here.
  const bare = await startEngine({
    proxyPort: BARE_PROXY_PORT,
    uiPort: BARE_UI_PORT,
    logName: 'bosun-server-bare.log',
    env: { BOSUN_BROWSER: '/nonexistent/bosun-e2e-no-browser' },
  });
  const ctx = await browser.newContext();
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${BARE_UI_PORT}/#setup=${bare.setupCode}`);
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await p.getByLabel('Confirm password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Create admin' }).click();
    await expect(p.getByText(`${USER} (admin)`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Spider' }).click();
    const sp = p.getByRole('tabpanel', { name: 'Spider', exact: true });
    await sp.getByLabel('Start URL').fill(`${TARGET}/spider`);
    await sp.getByLabel('Use a real browser').check();
    await sp.getByTestId('spider-start').click();
    await expect(sp.getByRole('alert')).toContainText('no Chromium-based browser found');
    await expect(sp.getByTestId('spider-state')).toHaveCount(0);
    // The plain spider is not affected: the same engine still crawls without the browser.
    await sp.getByLabel('Use a real browser').uncheck();
    await expect(sp.getByLabel('Respect robots.txt')).toBeVisible();
  } finally {
    await ctx.close();
    await bare.stop();
  }
});

test('encryption: a locked project shows the unlock bar, a wrong passphrase is refused, and encryption can be turned off again', async ({
  browser,
}) => {
  // Its own engine and project, so locking one does not disturb the tests above.
  const eng = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-encryption.log' });
  const ctx = await browser.newContext();
  const PASS = 'a long enough passphrase';
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${BARE_UI_PORT}/#setup=${eng.setupCode}`);
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await p.getByLabel('Confirm password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Create admin' }).click();
    await expect(p.getByText(`${USER} (admin)`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Projects' }).click();
    const panel = p.getByRole('tabpanel', { name: 'Projects', exact: true });
    p.on('dialog', (d) => void d.accept());

    // Turn it on: the two passphrases must agree, and the panel then offers lock, key replacement and turning it off.
    await panel.getByLabel('New passphrase').fill(PASS);
    await panel.getByLabel('Repeat the passphrase').fill('another long passphrase');
    await panel.getByRole('button', { name: 'Encrypt this project' }).click();
    await expect(panel.getByText('The two passphrases differ.')).toBeVisible();
    await panel.getByLabel('Repeat the passphrase').fill(PASS);
    await panel.getByRole('button', { name: 'Encrypt this project' }).click();
    await expect(panel.getByText('Encrypted.', { exact: true })).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Turn encryption off' })).toBeVisible();

    // Lock: the bar appears; a wrong passphrase leaves it locked, the right one removes the bar.
    await panel.getByRole('button', { name: 'Lock now' }).click();
    const bar = p.getByRole('alert').filter({ hasText: 'This project is encrypted and locked.' });
    await expect(bar).toBeVisible();
    await bar.getByLabel('Project passphrase').fill('not the passphrase!');
    await bar.getByRole('button', { name: 'Unlock' }).click();
    await expect(bar.getByText(/passphrase/i).last()).toBeVisible();
    await expect(bar).toBeVisible();
    await bar.getByLabel('Project passphrase').fill(PASS);
    await bar.getByRole('button', { name: 'Unlock' }).click();
    await expect(bar).toHaveCount(0);

    // Turn it off with the passphrase: the panel offers to encrypt again.
    await panel.getByLabel('Project passphrase').fill(PASS);
    await panel.getByRole('button', { name: 'Turn encryption off' }).click();
    await expect(panel.getByText(/Decrypted\./)).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Encrypt this project' })).toBeVisible();
  } finally {
    await ctx.close();
    await eng.stop();
  }
});

test('settings: the browser row shows which browser is used and offers an update only for a downloaded one', async ({ browser }) => {
  // The main engine was started with an explicit browser (when this machine has one): it is shown as such, and a
  // newer Chrome for Testing is not offered, because the user chose that browser.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const row = page.getByTestId('browser-row');
  if (process.env.BOSUN_E2E_BROWSER) {
    await expect(row).toContainText('set in the configuration');
    await expect(row).toContainText(process.env.BOSUN_E2E_BROWSER);
    await expect(page.getByTestId('browser-update')).toHaveCount(0);
    await expect(row.getByRole('button', { name: /Chrome for Testing/ })).toHaveCount(0);
  }

  // A second engine whose data directory holds an old download (a file named like the unpacked browser and a
  // VERSION file; nothing is run). The pinned version is newer, so the row says so and offers the update. The
  // button is not pressed: it would fetch about 200 MB from Google.
  const dl = await startEngine({ proxyPort: BARE_PROXY_PORT, uiPort: BARE_UI_PORT, logName: 'bosun-server-download.log', env: {} });
  fs.mkdirSync(path.join(dl.dataDir, 'browser'), { recursive: true });
  fs.writeFileSync(path.join(dl.dataDir, 'browser', 'chrome'), '');
  fs.writeFileSync(path.join(dl.dataDir, 'browser', 'chrome.exe'), '');
  fs.writeFileSync(path.join(dl.dataDir, 'browser', 'VERSION'), '100.0.0.1\n');
  const ctx = await browser.newContext();
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${BARE_UI_PORT}/#setup=${dl.setupCode}`);
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await p.getByLabel('Confirm password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Create admin' }).click();
    await expect(p.getByText(`${USER} (admin)`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
    const r = p.getByTestId('browser-row');
    await expect(r).toContainText('downloaded by Bosun');
    await expect(r).toContainText('Chrome for Testing 100.0.0.1');
    await expect(p.getByTestId('browser-update')).toContainText('A newer Chrome for Testing is available: 158.');
    await expect(r.getByRole('button', { name: /^Update Chrome for Testing 158\./ })).toBeEnabled();
    // The browser API agrees with what the page shows, and a non-admin could not start the download (see the
    // client tests); here the admin's request is only looked at.
    const info = await p.evaluate(async () => (await fetch('/api/v1/browser', { credentials: 'same-origin' })).json());
    expect(info).toMatchObject({ source: 'downloaded', version: '100.0.0.1', pinned_newer: true, can_install: true });
  } finally {
    await ctx.close();
    await dl.stop();
  }
});

test('appearance: no row overlaps and the header does not clip, at both densities and the largest font', async () => {
  await page.setViewportSize({ width: 900, height: 600 });
  await viaProxy(PROXY_PORT, `${TARGET}/hello-history`);
  const nav = page.getByRole('navigation');
  const app = page.getByTestId('appearance');
  const apply = async (density: string, table: string, ui: string, editor: string) => {
    await nav.getByRole('button', { name: 'Settings' }).click();
    await app.getByRole('combobox', { name: 'Density', exact: true }).selectOption({ label: density });
    await app.getByRole('combobox', { name: 'Table density' }).selectOption({ label: table });
    await app.getByLabel('Interface font size (px)').fill(ui);
    await app.getByLabel('Interface font size (px)').blur();
    await app.getByLabel('Editor and table font size (px)').fill(editor);
    await app.getByLabel('Editor and table font size (px)').blur();
  };
  const cases: [string, string, string, string][] = [
    ['Comfortable', 'Compact', '13', '13'],
    ['Compact', 'Comfortable', '13', '13'],
    ['Comfortable', 'Comfortable', '20', '20'],
    ['Compact', 'Compact', '20', '20'],
  ];
  for (const c of cases) {
    await apply(...c);
    // The header: nothing wider than its box, and no header control clipped or pushed off screen.
    const bad = await page.evaluate(() => {
      const h = document.querySelector('header')!;
      const out: string[] = [];
      if (h.scrollWidth > h.clientWidth) out.push('header overflows');
      for (const el of h.querySelectorAll<HTMLElement>('button, span, h1')) {
        if (el.scrollWidth > el.clientWidth + 1) out.push(`clipped: ${el.textContent}`);
        if (el.getBoundingClientRect().right > document.documentElement.clientWidth + 1) out.push(`off screen: ${el.textContent}`);
      }
      return out;
    });
    expect(bad, c.join('/')).toEqual([]);
    await nav.getByRole('button', { name: 'HTTP history' }).click();
    const rows = page.locator('[role="option"][id^="hist-row-"]');
    await expect(rows.first()).toBeVisible();
    const boxes = await rows.evaluateAll((els) => els.map((e) => {
      const r = e.getBoundingClientRect();
      return [r.top, r.bottom, e.scrollHeight, e.clientHeight];
    }));
    boxes.forEach(([top, bottom, sh, ch], i) => {
      expect(sh, `${c.join('/')}: row ${i} content clipped`).toBeLessThanOrEqual(ch + 1);
      expect(bottom).toBeGreaterThan(top);
      if (i > 0) expect(top, `${c.join('/')}: row ${i} overlaps the previous`).toBeGreaterThanOrEqual(boxes[i - 1][1] - 0.5);
    });
  }
  await apply('Comfortable', 'Compact', '13', '13');
  await page.setViewportSize({ width: 1280, height: 720 });
});

test('two accounts in one browser keep separate layouts and preferences', async ({ browser }) => {
  // A second account, made from Settings in the shared page.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await page.getByLabel('New user name').fill('second');
  await page.getByLabel('New user password (8 or more characters)').fill('another long password');
  await page.getByLabel('New user role').selectOption('tester');
  await page.getByRole('button', { name: 'Add user' }).click();
  await expect(page.getByRole('cell', { name: 'second', exact: true }).first()).toBeVisible();

  // One browser context (one localStorage) for both people.
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  const signIn = async (user: string, password: string) => {
    await p.goto('/');
    await p.getByLabel('Username').fill(user);
    await p.getByLabel('Password').fill(password);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p.getByText(`${user} (`)).toBeVisible();
  };
  try {
    await signIn(USER, PASSWORD);
    await p.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
    await expect(p.getByRole('tab', { name: 'Target' })).toBeVisible();
    await p.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click(); // account menu: theme system -> dark, a person setting
    await p.getByRole('menuitemradio', { name: 'Dark', exact: true }).click();
    await p.waitForTimeout(600); // the layout save is debounced, and so is the server write
    await signOut(p);

    // The other person starts from the default layout, not the admin's.
    await signIn('second', 'another long password');
    await expect(p.getByRole('tab', { name: 'Target' })).toHaveCount(0);
    await p.getByRole('banner').getByRole('button', { name: /\(/ }).click();
    await p.getByRole('menuitem', { name: 'Sign out' }).click();

    // And the admin's own state is still there, from the cache and the server.
    await signIn(USER, PASSWORD);
    await expect(p.getByRole('tab', { name: 'Target' })).toBeVisible();
    await expect(p.locator('html')).toHaveAttribute('data-theme', 'dark');
    await p.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
    await expect(p.getByRole('menuitemradio', { name: 'Dark', exact: true })).toHaveAttribute('aria-checked', 'true');
  } finally {
    await ctx.close();
  }
});

test('a panel that cannot load says so and offers to try again', async ({ browser }) => {
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  try {
    let fail = true;
    await p.route('**/api/v1/organizer', async (route) => {
      if (fail && route.request().method() === 'GET') await route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"disk is full"}' });
      else await route.continue();
    });
    await p.goto('/');
    await p.getByLabel('Username').fill(USER);
    await p.getByLabel('Password').fill(PASSWORD);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p.getByText(`${USER} (`)).toBeVisible();
    await p.getByRole('navigation').getByRole('button', { name: 'Organizer' }).click();
    const alert = p.getByRole('alert').filter({ hasText: 'Could not load the Organizer' });
    await expect(alert).toBeVisible();
    fail = false;
    await alert.getByRole('button', { name: 'Try again' }).click();
    await expect(alert).toHaveCount(0);
    await expect(p.getByText('Nothing saved yet.')).toBeVisible();
  } finally {
    await ctx.close();
  }
});

// Review artefacts, not a gate: `BOSUN_E2E_SHOTS=1 npm test` writes screenshots of the main views at the desktop minimum
// and a roomy size, in both themes and both densities, to `e2e/review/` (see docs/ui-overhaul-plan.md, UI-9).
test('review screenshots: main views at two sizes, both themes and both densities', async () => {
  test.skip(!process.env.BOSUN_E2E_SHOTS, 'set BOSUN_E2E_SHOTS=1 to take the review screenshots');
  test.setTimeout(240_000);
  const dir = path.join(process.cwd(), 'review');
  fs.mkdirSync(dir, { recursive: true });
  const nav = page.getByRole('navigation');
  for (const theme of ['dark', 'light'] as const) {
    await page.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
    await page.getByRole('menuitemradio', { name: theme === 'dark' ? 'Dark' : 'Light', exact: true }).click();
    await page.keyboard.press('Escape');
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
    for (const density of ['Comfortable', 'Compact'] as const) {
      await nav.getByRole('button', { name: 'Settings' }).click();
      await page.getByTestId('appearance').getByRole('combobox', { name: 'Density', exact: true }).selectOption({ label: density });
      for (const [w, h] of [[900, 600], [1440, 900]] as const) {
        await page.setViewportSize({ width: w, height: h });
        for (const view of ['HTTP history', 'Settings', 'Repeater', 'Issues'] as const) {
          await nav.getByRole('button', { name: view }).click();
          await page.waitForTimeout(250);
          await page.screenshot({ path: path.join(dir, `${view.toLowerCase().replace(/\W+/g, '-')}-${theme}-${density.toLowerCase()}-${w}x${h}.png`) });
        }
      }
    }
  }
  await nav.getByRole('button', { name: 'Settings' }).click();
  await page.getByTestId('appearance').getByRole('combobox', { name: 'Density', exact: true }).selectOption({ label: 'Comfortable' });
  await page.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
  await page.getByRole('menuitemradio', { name: 'Dark', exact: true }).click();
  await page.keyboard.press('Escape');
  await page.setViewportSize({ width: 1280, height: 720 });
});

test('rail: at the smallest window every panel button can be scrolled fully into view above the footer', async () => {
  for (const size of [{ width: 900, height: 600 }, { width: 1440, height: 900 }]) {
    await page.setViewportSize(size);
    for (const open of [false, true]) {
      const toggle = page.getByRole('button', { name: /(Collapse|Expand) the panel list/ });
      if ((await toggle.getAttribute('aria-expanded')) !== String(open)) await toggle.click();
      const info = await page.evaluate(() => {
        const nav = document.querySelector('nav.rail')!;
        const scroll = nav.querySelector<HTMLElement>('.scroll')!;
        const foot = nav.querySelector<HTMLElement>('.foot')!.getBoundingClientRect();
        const out: string[] = [];
        for (const el of scroll.querySelectorAll<HTMLElement>('[data-rail-item]')) {
          el.scrollIntoView({ block: 'nearest' });
          const r = el.getBoundingClientRect();
          const box = scroll.getBoundingClientRect();
          if (r.height < 20 || r.top < box.top - 1 || r.bottom > box.bottom + 1 || r.bottom > foot.top + 1) out.push(`${el.getAttribute('aria-label') ?? el.textContent?.trim()} ${Math.round(r.top)}-${Math.round(r.bottom)} in ${Math.round(box.top)}-${Math.round(box.bottom)}`);
        }
        scroll.scrollTop = 0;
        return { out, over: nav.scrollHeight > nav.clientHeight + 1 };
      });
      expect(info.out, `${size.width}x${size.height} open=${open}`).toEqual([]);
      expect(info.over, 'the rail itself must not overflow').toBe(false);
    }
  }
  await page.setViewportSize({ width: 1280, height: 720 });
});
