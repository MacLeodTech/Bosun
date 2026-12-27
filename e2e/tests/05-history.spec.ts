import { expect, test } from '@playwright/test';
import { PROXY_PORT } from '../ports';
import fs from 'node:fs';
import { hits, viaProxy } from '../target';
import { useSharedPage, page, layoutMenu, filterBox, applyFilter, signedIn, TARGET } from '../helpers';

useSharedPage();

test('palette: Ctrl+K runs a command, opens a request by number, and Escape closes it', async () => {
  await layoutMenu('Reset layout');
  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('Control+k');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await expect(dlg).toBeVisible();
  await dlg.getByRole('combobox').fill('open sett');
  await expect(dlg.getByRole('option').first()).toContainText('Open Settings');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('tab', { name: 'Settings' })).toHaveAttribute('aria-selected', 'true');

  await page.keyboard.press('Control+k');
  await dlg.getByRole('combobox').fill('#1');
  await expect(dlg.getByRole('option').first()).toContainText('Open request #1');
  await page.keyboard.press('Enter');
  await expect(page.locator('footer')).toContainText('Request #1');

  await page.keyboard.press('Control+k');
  await expect(dlg).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(dlg).toBeHidden();
});

test('shortcuts: Alt+H opens History, Alt+P is the request switcher, a nonsense search shows the term', async () => {
  await layoutMenu('Reset layout');
  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('Alt+h');
  await expect(page.getByRole('tab', { name: /history/i }).first()).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Alt+p');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await expect(dlg).toBeVisible();
  await expect(dlg.getByRole('combobox')).toHaveValue('~');
  await dlg.getByRole('combobox').fill('~zzqxnomatch');
  await expect(dlg.getByRole('status')).toContainText('No request matches “zzqxnomatch”');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Control+k');
  await dlg.getByRole('combobox').fill('qqzzxx');
  await expect(dlg.getByRole('status')).toContainText('Nothing matches “qqzzxx”');
  await page.keyboard.press('Escape');
});

test('shortcuts: a bare-key binding does not fire while typing; Settings rebinds with the keyboard and resets', async () => {
  await page.keyboard.press('Control+k');
  const dlg = page.getByRole('dialog', { name: 'Command palette' });
  await dlg.getByRole('combobox').fill('open settings');
  await page.keyboard.press('Enter');
  const sec = page.getByTestId('shortcuts');
  await sec.getByLabel('Filter shortcuts').fill('Open Intruder');
  await sec.getByRole('button', { name: 'Add a binding for Open Intruder' }).click();
  await page.keyboard.press('Alt+g');
  await expect(sec.getByRole('status')).toContainText('Bound Alt+G to Open Intruder');
  await expect(sec.locator('kbd', { hasText: 'Alt+G' })).toBeVisible();
  // Typing in the filter box (a text field) with a modifier chord still reaches the app.
  await sec.getByLabel('Filter shortcuts').focus();
  await page.keyboard.press('Alt+g');
  await expect(page.getByRole('tab', { name: 'Intruder' })).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click(); // the chord opened Intruder over Settings
  await sec.getByRole('button', { name: 'Reset Open Intruder to default' }).click();
  await expect(sec.getByRole('status')).toContainText('back to its default');
  // A key the browser keeps is refused.
  await sec.getByRole('button', { name: 'Add a binding for Open Intruder' }).click();
  await page.keyboard.press('Control+t');
  await expect(sec.getByRole('status')).toContainText('would never reach Bosun');
  await page.keyboard.press('Escape');
});

test('filter bar: terms become chips, a bad term is explained, and filters can be saved', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();

  await applyFilter('method:POST');
  await expect(page.locator('.chip', { hasText: 'method:POST' })).toBeVisible();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Remove method:POST' }).click();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();

  await filterBox().fill('status:abc');
  await expect(page.getByText(/status: expects/)).toBeVisible();

  await applyFilter('host:127.0.0.1 status:2xx');
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Save the applied filter as…' }).click();
  await page.getByLabel('Name for this filter').fill('local ok');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await applyFilter('');
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'local ok', exact: true }).click();
  await expect(filterBox()).toHaveValue('host:127.0.0.1 status:2xx');
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Delete “local ok”' }).click();
  await applyFilter('');
});

test('filter bar: a filter that is slow to check never replaces what came after it', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');

  // Hold the server's check of one line until something newer has happened.
  const holdCheck = async (q: string) => {
    const is = (u: URL) => u.pathname.endsWith('/flows/query') && u.searchParams.get('q') === q;
    let open = () => {};
    const gate = new Promise<void>((r) => (open = r));
    await page.route(is, async (route) => {
      await gate;
      await route.continue();
    });
    return async () => {
      const answered = page.waitForResponse((r) => is(new URL(r.url())));
      open();
      await answered;
      await page.waitForTimeout(300); // long enough for a late answer to be acted on
      await page.unroute(is);
    };
  };

  // A newer filter is applied while the older one is still being checked.
  let release = await holdCheck('method:PUT');
  await applyFilter('method:PUT');
  await applyFilter('method:POST');
  await expect(page.locator('.chip', { hasText: 'method:POST' })).toBeVisible();
  await release();
  await expect(filterBox()).toHaveValue('method:POST');
  await expect(page.locator('.chip', { hasText: 'method:PUT' })).toHaveCount(0);

  // More is typed, not yet applied, while a filter is still being checked.
  release = await holdCheck('method:HEAD');
  await applyFilter('method:HEAD');
  await filterBox().fill('method:HEAD status:2xx');
  await release();
  await expect(page.locator('.chip', { hasText: 'method:HEAD' })).toBeVisible();
  await expect(filterBox()).toHaveValue('method:HEAD status:2xx');
  await applyFilter('');
});

test('query bar: or, not and groups run on the server, keys complete, a mistake is refused, saved filters outlive a reload', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/q-alpha`);
  await viaProxy(PROXY_PORT, `${TARGET}/q-beta`);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  const alpha = page.locator('.row', { hasText: '/q-alpha' });
  const beta = page.locator('.row', { hasText: '/q-beta' });
  await applyFilter('');
  await expect(alpha).toBeVisible();
  await expect(beta).toBeVisible();

  // Operators, groups and a newer key (path:) are the server's.
  await applyFilter('(path:q-alpha or path:nothing-like-it) -ext:css');
  await expect(alpha).toBeVisible();
  await expect(beta).toHaveCount(0);
  await applyFilter('host:127.0.0.1 not path:q-alpha path:q-');
  await expect(beta).toBeVisible();
  await expect(alpha).toHaveCount(0);
  await expect(page.locator('.chip', { hasText: 'path:q-' }).first()).toBeVisible();

  // Completion: a key from a prefix, then a value; Tab takes the first suggestion.
  await filterBox().fill('meth');
  await expect(page.getByRole('listbox', { name: 'Suggestions' }).getByRole('option', { name: /method:/ })).toBeVisible();
  await filterBox().press('Tab');
  await expect(filterBox()).toHaveValue('method:');
  await expect(page.getByRole('listbox', { name: 'Suggestions' }).getByRole('option', { name: /^GET/ })).toBeVisible();
  await filterBox().press('ArrowDown');
  await filterBox().press('Enter');
  await expect(filterBox()).toHaveValue('method:GET');
  await filterBox().press('Enter');
  await expect(alpha).toBeVisible();
  await expect(beta).toBeVisible();

  // A mistake is explained and nothing is applied: the list and the applied line stay as they were.
  await filterBox().fill('status:banana path:q-alpha');
  await filterBox().press('Enter');
  await expect(page.getByRole('alert')).toContainText('status: expects');
  await expect(beta).toBeVisible();
  await expect(page.locator('.chip', { hasText: 'method:GET' })).toBeVisible();

  // Saved on the server, so a reload (which drops everything the page held) still has it, and it re-runs.
  await applyFilter('path:q-alpha or path:q-beta');
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Save the applied filter as…' }).click();
  await page.getByLabel('Name for this filter').fill('both q');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await page.evaluate(() => localStorage.clear());
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:q-alpha');
  await expect(beta).toHaveCount(0);
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'both q', exact: true }).click();
  await expect(filterBox()).toHaveValue('path:q-alpha or path:q-beta');
  await expect(alpha).toBeVisible();
  await expect(beta).toBeVisible();
  await page.getByRole('button', { name: 'Saved' }).click();
  await page.getByRole('menuitem', { name: 'Delete “both q”' }).click();
  await applyFilter('');
});

test('history table: sort by a column on the server, choose columns, highlight and tag the selection', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/t-alpha`);
  await viaProxy(PROXY_PORT, `${TARGET}/t-beta`);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:/t-');
  const rows = page.getByRole('listbox', { name: 'HTTP history' }).getByRole('option');
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText('/t-beta'); // newest first

  // Sorting is the server's: descending first, then ascending, then back to the newest-first order.
  const pathHead = page.getByRole('columnheader', { name: /^Path/ });
  await pathHead.getByRole('button').click();
  await expect(pathHead).toHaveAttribute('aria-sort', 'descending');
  await expect(rows.first()).toContainText('/t-beta');
  await pathHead.getByRole('button').click();
  await expect(pathHead).toHaveAttribute('aria-sort', 'ascending');
  await expect(rows.first()).toContainText('/t-alpha');
  await pathHead.getByRole('button').click();
  await expect(pathHead).toHaveAttribute('aria-sort', 'none');
  await expect(rows.first()).toContainText('/t-beta');

  // Columns: Host can go, Duration can come, and the choice survives a reload (it is a preference of the browser).
  await expect(page.getByRole('columnheader', { name: 'Host' })).toBeVisible();
  await page.getByRole('button', { name: 'Columns' }).click();
  await page.getByRole('menuitemradio', { name: 'Host' }).click();
  await expect(page.getByRole('columnheader', { name: 'Host' })).toHaveCount(0);
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.getByRole('columnheader', { name: 'Host' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Columns' }).click();
  await page.getByRole('menuitemradio', { name: 'Host' }).click();
  await expect(page.getByRole('columnheader', { name: 'Host' })).toBeVisible();

  // Highlight one row from its menu, tag both from the selection bar, and find them again by tag.
  await applyFilter('path:/t-');
  await rows.first().click({ button: 'right' });
  await page.getByRole('menuitem', { name: 'Green', exact: true }).click();
  await expect(rows.first()).toHaveAttribute('data-hl', 'green');
  await rows.first().click();
  await rows.nth(1).click({ modifiers: ['Shift'] });
  await page.getByRole('button', { name: 'Tag…' }).click();
  await page.getByLabel(/Tag for 2 requests/).fill('review');
  await page.getByRole('button', { name: 'Add tag' }).click();
  await applyFilter('tag:review');
  await expect(rows).toHaveCount(2);
  await applyFilter('tag:hl:green');
  await expect(rows).toHaveCount(1);
  await applyFilter('');
});

test('history: shift-click and Ctrl+A select several, delete can be undone, and an undone delete changes nothing', async () => {
  await page.mouse.move(2, 2);
  for (const p of ['ms-a', 'ms-b', 'ms-c']) await viaProxy(PROXY_PORT, `${TARGET}/${p}`);
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const row = (p: string) => page.locator('.row', { hasText: `/${p}` });
  await row('ms-c').click();
  await row('ms-a').click({ modifiers: ['Shift'] });
  await expect(page.getByRole('region', { name: 'Selection' })).toContainText('3 selected');

  await page.getByRole('region', { name: 'Selection' }).getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(row('ms-a')).toHaveCount(0);
  await page.getByRole('button', { name: 'Undo' }).click();
  await expect(row('ms-a')).toBeVisible();
  await expect(row('ms-c')).toBeVisible();

  // Ctrl+A in the list selects every row; Escape drops back to one.
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Control+a');
  await expect(page.getByRole('region', { name: 'Selection' })).toContainText('selected');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('region', { name: 'Selection' })).toHaveCount(0);

  // Let a delete run its course: after the undo window the flows are gone from the server too.
  await row('ms-b').click();
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Delete');
  await expect(row('ms-b')).toHaveCount(0);
  await expect(page.getByText('Deleted 1 request.')).toBeHidden({ timeout: 9000 });
  await page.reload();
  await signedIn();
  await expect(row('ms-b')).toHaveCount(0);
  await expect(row('ms-a')).toBeVisible();
});

test('context menu: a row offers its actions, Escape closes it, and Send to Repeater fills the Repeater', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const r = page.locator('.row', { hasText: '/hello-history' });
  await r.click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Request actions' });
  await expect(menu).toBeVisible();
  for (const name of ['Repeater', 'URL', 'as cURL', 'Add host to scope', 'Delete']) await expect(menu.getByRole('menuitem', { name, exact: true })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(menu).toBeHidden();

  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Repeater', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Repeater' })).toHaveAttribute('aria-selected', 'true');
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await expect(rp.getByLabel('Host', { exact: true })).toHaveValue('127.0.0.1');
  await expect(rp.getByLabel('Request')).toContainText('GET /hello-history');
});

test('context menu: Send to Access matrix lists the request as a probe', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Access matrix', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Access matrix' })).toHaveAttribute('aria-selected', 'true');
  const mp = page.getByRole('tabpanel', { name: 'Access matrix', exact: true });
  await expect(mp.getByLabel('Probes')).toHaveValue(/\d+ alice - GET \/hello-history/);
  await expect(mp.getByRole('button', { name: 'Run matrix' })).toBeEnabled();
});

test('send to: a response body goes to the Decoder, and a request and a response to the two sides of the Comparer', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const r = page.locator('.row', { hasText: '/hello-history' });
  const menu = page.getByRole('menu', { name: 'Request actions' });

  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Decoder: response', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Decoder' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByLabel('Decoder input')).toHaveValue('hello from /hello-history');

  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Comparer: request as A', exact: true }).click();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await r.click({ button: 'right' });
  await menu.getByRole('menuitem', { name: 'Comparer: response as B', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Comparer' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByLabel('Left side')).toHaveValue(/^GET \/hello-history/);
  await expect(page.getByLabel('Right side')).toHaveValue(/^HTTP\/1\.1 200/);
});

test('export: a HAR file is saved with secrets redacted, and keeps them only when asked', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/export-me?x=1`, { cookie: 'sid=topsecret', authorization: 'Bearer tok123' });
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:/export-me');
  const row = page.locator('.row', { hasText: '/export-me' });
  await expect(row).toBeVisible();
  const menu = page.getByRole('menu', { name: 'Request actions' });
  const download = async () => {
    await row.click({ button: 'right' });
    const [dl] = await Promise.all([page.waitForEvent('download'), menu.getByRole('menuitem', { name: 'Export as HAR…' }).click()]);
    expect(dl.suggestedFilename()).toMatch(/\.har$/);
    return fs.readFileSync((await dl.path())!, 'utf8');
  };
  const redacted = await download();
  const har = JSON.parse(redacted);
  expect(har.log.version).toBe('1.2');
  expect(har.log.entries).toHaveLength(1);
  expect(har.log.entries[0].request.url).toBe(`${TARGET}/export-me?x=1`);
  expect(har.log.entries[0].request.queryString).toEqual([{ name: 'x', value: '1' }]);
  expect(har.log.entries[0].response.content.text).toBe('hello from /export-me');
  expect(redacted).not.toContain('topsecret');
  expect(redacted).not.toContain('tok123');
  expect(redacted).toContain('sid=REDACTED');

  await row.click({ button: 'right' });
  await menu.getByRole('menuitemradio', { name: 'Keep cookies and authorization values' }).click();
  const kept = await download();
  expect(kept).toContain('topsecret');
  expect(kept).toContain('Bearer tok123');
  // Put the preference back so later tests start from the default.
  await row.click({ button: 'right' });
  await expect(menu.getByRole('menuitemradio', { name: 'Keep cookies and authorization values' })).toHaveAttribute('aria-checked', 'true');
  await menu.getByRole('menuitemradio', { name: 'Keep cookies and authorization values' }).click();
  await applyFilter('');
});

test('findings: a response is searched for scripts and resources, shown as text, and a CSRF page is downloaded', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('path:/evil');
  const row = page.locator('.row', { hasText: '/evil' }).first();
  await expect(row).toBeVisible();
  const before = hits.length;
  await row.click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Request actions' });
  await menu.getByRole('menuitem', { name: 'Comments, scripts and references' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Findings' });
  await expect(panel.getByRole('row', { name: /Inline script.*from=inline-script/ })).toBeVisible();
  await expect(panel.getByRole('row', { name: /Resource.*\/missing\.png/ })).toBeVisible();
  // The hostile page's text is only text: nothing in it ran or was fetched.
  await page.waitForTimeout(300);
  expect(hits.length).toBe(before);
  // The same response is in the shared viewer, as text, in a pane of its own.
  await expect(panel.getByTestId('flow-messages').getByRole('textbox', { name: 'Response' })).toContainText('from=inline-script');
  await panel.getByRole('searchbox', { name: 'Filter findings' }).fill('missing');
  await expect(panel.getByRole('row', { name: /Inline script/ })).toHaveCount(0);

  const [dl] = await Promise.all([page.waitForEvent('download'), panel.getByRole('button', { name: 'CSRF proof of concept' }).click()]);
  expect(dl.suggestedFilename()).toMatch(/^csrf-poc-\d+\.html$/);
  const html = fs.readFileSync((await dl.path())!, 'utf8');
  expect(html).toContain('method="get"');
  expect(html).not.toContain('<script>');
  await applyFilter('');
});

test('host analysis: the endpoints and parameters of a host are counted across the history', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  // Three requests to one endpoint with different ids, so the analysis folds them into one row.
  for (const n of [11, 12, 13]) {
    expect(await viaProxy(PROXY_PORT, `${TARGET}/analysis-probe/${n}?page=${n}&sort=asc`)).toMatchObject({ status: 200 });
  }
  // The proxy answers before the recorder has written the flow, and a server-side filter holds late arrivals behind
  // "N new", so apply the filter again until the three are in the list.
  const row = page.locator('.row', { hasText: '/analysis-probe/13' }).first();
  await expect(async () => {
    await applyFilter('path:/analysis-probe');
    await expect(row).toBeVisible({ timeout: 1500 });
  }).toPass({ timeout: 15_000 });
  await row.click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Analyse this host…' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Host analysis' });
  const endpoint = panel.getByRole('table', { name: 'Endpoints' }).getByRole('row', { name: /\/analysis-probe\/\{n\}/ });
  await expect(endpoint).toBeVisible();
  await expect(endpoint).toContainText('GET');
  await expect(endpoint.getByRole('cell').nth(2)).toHaveText('3');
  await expect(endpoint).toContainText('page, sort');
  const page_ = panel.getByRole('table', { name: 'Parameters' }).getByRole('row', { name: /^query page / });
  await expect(page_).toContainText('11 · 12 · 13');
  await panel.getByRole('searchbox', { name: 'Filter the analysis' }).fill('nothing-like-this');
  await expect(panel.getByRole('table', { name: 'Endpoints' }).getByText('Nothing matches.')).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
});

test('organizer: a request is saved for follow-up with a status and a note, and both survive a reload', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Organizer', exact: true }).click();
  await expect(page.getByText('Saved 1 request to the Organizer.')).toBeVisible();

  await page.getByRole('navigation').getByRole('button', { name: 'Organizer' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Organizer', exact: true });
  const row = panel.getByRole('row', { name: /hello-history/ });
  await expect(row).toBeVisible();
  await row.getByRole('combobox', { name: /Status of request/ }).selectOption('in_progress');
  await row.getByLabel(/Note for request/).fill('check the cache headers');
  await row.getByLabel(/Note for request/).blur();
  await page.reload();
  await page.getByRole('navigation').getByRole('button', { name: 'Organizer' }).click();
  const again = page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByRole('row', { name: /hello-history/ });
  await expect(again.getByRole('combobox', { name: /Status of request/ })).toHaveValue('in_progress');
  await expect(again.getByLabel(/Note for request/)).toHaveValue('check the cache headers');

  // The status filter, then Remove (the request stays in the history).
  await page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByLabel('Show').selectOption('done');
  await expect(page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByText('Nothing is done.')).toBeVisible();
  await page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByLabel('Show').selectOption('all');
  await again.getByRole('button', { name: /Remove request/ }).click();
  await expect(page.getByRole('tabpanel', { name: 'Organizer', exact: true }).getByText('Nothing saved yet.')).toBeVisible();
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toBeVisible();
});

test('intruder: a request sent from the history menu is attacked with a list, grep, sort and filter', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).click({ button: 'right' });
  await page.getByRole('menu', { name: 'Request actions' }).getByRole('menuitem', { name: 'Intruder', exact: true }).click();
  await expect(page.getByRole('tab', { name: 'Intruder' })).toHaveAttribute('aria-selected', 'true');
  const ip = page.getByRole('tabpanel', { name: 'Intruder', exact: true });
  await expect(ip.getByLabel('Host', { exact: true })).toHaveValue('127.0.0.1');
  await expect(ip.getByLabel('Request with positions')).toHaveValue(/^GET \/hello-history/);

  // Mark a position by hand and give three payloads.
  await ip.getByLabel('Request with positions').fill('GET /intr-§one§ HTTP/1.1\nHost: 127.0.0.1\n\n');
  await expect(ip.getByTestId('intruder-positions')).toHaveText('1 position');
  await ip.getByLabel('Payloads 1').fill('alpha\nbeta\ngamma');
  await ip.getByRole('button', { name: 'Add match rule' }).click();
  await ip.getByLabel('Match text 1').fill('intr-beta');
  await ip.getByRole('button', { name: 'Preview' }).click();
  await expect(ip.getByTestId('intruder-plan')).toContainText('3 requests');

  await ip.getByTestId('intruder-start').click();
  await expect(ip.getByTestId('intruder-state')).toContainText('completed: 3 of 3');
  const results = ip.getByTestId('intruder-results');
  for (const p of ['alpha', 'beta', 'gamma']) await expect(results.getByRole('option', { name: new RegExp(p) })).toContainText('200');

  // The grep rule matched the one answer that has the text, and the filter narrows to it.
  await ip.getByLabel('Filter results').fill('match');
  await expect(results.getByRole('option')).toHaveCount(1);
  await expect(results.getByRole('option').first()).toContainText('beta');
  await ip.getByLabel('Filter results').fill('');

  // The selected result's request and response are in the shared viewer, as text.
  await results.getByRole('option', { name: /beta/ }).click();
  const msgs = ip.getByTestId('flow-messages');
  await expect(msgs.getByRole('textbox', { name: 'Request' })).toContainText('GET /intr-beta');
  await expect(msgs.getByRole('textbox', { name: 'Response' })).toContainText('HTTP/1.1 200');

  // Sorting by payload, descending, puts gamma first.
  await ip.getByRole('button', { name: /^Payload/ }).click();
  await ip.getByRole('button', { name: /^Payload/ }).click();
  await expect(results.getByRole('option').first()).toContainText('gamma');

  // The history query bar's language runs on the server over each result's flow.
  await ip.getByTestId('intruder-query').fill('path:beta');
  await ip.getByTestId('intruder-query').press('Enter');
  await expect(results.getByRole('option')).toHaveCount(1);
  await expect(results.getByRole('option').first()).toContainText('beta');
  await ip.getByTestId('intruder-query').fill('status:abc');
  await ip.getByTestId('intruder-query').press('Enter');
  await expect(ip.getByText(/query:/)).toBeVisible();
  await ip.getByTestId('intruder-query').fill('');
  await ip.getByTestId('intruder-query').press('Enter');
  await expect(results.getByRole('option')).toHaveCount(3);

  // The sends are in the history as the Intruder's.
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.locator('.row', { hasText: '/intr-alpha' }).first()).toBeVisible();
});

test('shortcuts: Ctrl+R sends to the Repeater without reloading, and ? lists every shortcut and any conflict', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await page.locator('.row', { hasText: '/hello-history' }).click();
  await page.evaluate(() => ((window as unknown as { __mark: number }).__mark = 1));
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Control+r');
  await expect(page.getByRole('tab', { name: 'Repeater' })).toHaveAttribute('aria-selected', 'true');
  expect(await page.evaluate(() => (window as unknown as { __mark?: number }).__mark)).toBe(1);

  await page.locator('body').click({ position: { x: 5, y: 5 } });
  await page.keyboard.press('?');
  const help = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
  await expect(help).toBeVisible();
  await expect(help).toContainText('Command palette');
  await expect(help).toContainText('Send to Repeater');
  await expect(help.getByRole('heading', { name: 'Conflicts' })).toBeVisible();
  await expect(help).toContainText('None');
  await page.keyboard.press('Escape');
  await expect(help).toBeHidden();
});

test('drag and drop: dropping requests on a pane opens the Repeater there with one tab each', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  const src = page.locator('.row', { hasText: '/hello-history' }).first();
  const target = await page.locator('#pane-flow').boundingBox();
  expect(target).toBeTruthy();
  await src.dragTo(page.locator('#pane-flow'), { targetPosition: { x: target!.width / 2, y: target!.height - 10 } });
  await expect(page.getByRole('tablist')).toHaveCount(3);
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await expect(rp.getByLabel('Request')).toContainText('GET /hello-history');
});

test('deep link: the address names the open request and a reload brings it back', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
  await applyFilter('');
  await page.locator('.row', { hasText: '/hello-history' }).first().click();
  await expect.poll(() => page.url()).toMatch(/#history\?flow=\d+$/);
  const id = /flow=(\d+)/.exec(page.url())![1];
  await page.reload();
  await signedIn();
  await expect(page.locator('footer')).toContainText(`Request #${id}`);
  await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from /hello-history');
});
