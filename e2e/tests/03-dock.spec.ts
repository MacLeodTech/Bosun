import { expect, test } from '@playwright/test';
import { PROXY_PORT } from '../ports';
import { viaProxy } from '../target';
import { useSharedPage, page, setIntercept, layoutMenu, TWELVE, seedOneGroup, axeViolations, signedIn, TARGET } from '../helpers';

useSharedPage();

test('dock: a layout survives a reload, and a corrupt one falls back with a notice', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Target' }).click();
  await expect(page.getByRole('tab', { name: 'Target' })).toHaveAttribute('aria-selected', 'true');
  await layoutMenu('Intercept');
  // The Intercept preset has the queue on top and History below.
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await page.reload();
  await signedIn();
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await expect(page.getByRole('tab', { name: 'Intercept' })).toBeVisible();

  // Opening #target at startup schedules a debounced save; let it land so it cannot overwrite what is injected next.
  await page.waitForTimeout(400);
  await page.evaluate(() => localStorage.setItem('bosun.u1.workspace.v2', JSON.stringify({ version: 1, root: { kind: 'split', id: 'x', dir: 'row', sizes: [1, 1], children: [{ kind: 'bogus' }] } })));
  await page.reload();
  await signedIn();
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Request / response' })).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: 'saved layout was not valid' })).toBeVisible();
});

test('dock: the keyboard moves a tab into a split of its own and resizes the divider', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  const tab = page.getByRole('tab', { name: 'Settings' });
  await expect(page.getByRole('tablist')).toHaveCount(2);
  await tab.focus();
  await page.keyboard.press('Alt+Shift+ArrowDown');
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await expect(page.getByRole('tab', { name: 'Settings' })).toBeFocused();

  const sep = page.getByRole('separator', { name: 'Resize panels' }).first();
  await sep.focus();
  const before = Number(await sep.getAttribute('aria-valuenow'));
  await page.keyboard.press('Shift+ArrowDown');
  await expect.poll(async () => Number(await sep.getAttribute('aria-valuenow'))).toBeGreaterThan(before);
  await page.keyboard.press('Enter');
  await expect(sep).toHaveAttribute('aria-valuenow', '50');
});

test('tab strip: 12 tabs at 900px stay on one row, never overlap the rail, and every tab is reachable', async () => {
  await page.setViewportSize({ width: 900, height: 600 });
  await seedOneGroup(TWELVE); // also shows a stored version 1 layout still loads
  const tablist = page.getByRole('tablist', { name: 'Panels' });
  await expect(page.getByRole('tab')).toHaveCount(12);
  const strip = (await tablist.boundingBox())!;
  const rail = (await page.getByRole('navigation').first().boundingBox())!;
  expect(strip.x).toBeGreaterThanOrEqual(rail.x + rail.width - 1);
  const first = (await page.getByRole('tab').first().boundingBox())!;
  const last = (await page.getByRole('tab').last().boundingBox())!;
  expect(Math.abs(first.y - last.y)).toBeLessThan(2); // one row

  // By keyboard: End moves to the last tab and scrolls it into view.
  await page.getByRole('tab', { name: 'HTTP history' }).focus();
  await page.keyboard.press('End');
  await expect(page.getByRole('tab', { name: 'Spider' })).toBeFocused();
  const box = (await page.getByRole('tab', { name: 'Spider' }).boundingBox())!;
  const view = (await tablist.boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(view.x + view.width + 1);

  // By mouse: the all-tabs menu lists every tab with the active one marked, and picks one.
  await page.getByRole('button', { name: 'All tabs' }).click();
  const menu = page.getByRole('menu', { name: 'All tabs' });
  await expect(menu.getByRole('menuitemradio')).toHaveCount(12);
  await expect(menu.getByRole('menuitemradio', { name: 'Spider' })).toHaveAttribute('aria-checked', 'true');
  await menu.getByRole('menuitemradio', { name: 'Repeater' }).click();
  await expect(page.getByRole('tab', { name: 'Repeater' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('tab', { name: 'Repeater' })).toBeInViewport();
  expect(await axeViolations()).toEqual([]);
  await page.setViewportSize({ width: 1280, height: 720 });
});

test('tab strip: a pinned tab shows no label, ignores Delete and middle-click, and closes from its menu', async () => {
  await seedOneGroup(['history', 'repeater', 'decoder']);
  await page.getByRole('tab', { name: 'Decoder' }).click({ button: 'right' });
  await page.getByRole('menuitem', { name: 'Pin' }).click();
  const pinned = page.getByRole('tab', { name: 'Decoder' });
  await expect(pinned).toHaveText('');
  await expect(page.getByRole('tab').first()).toHaveAttribute('id', 'tab-decoder'); // pinned tabs lead
  await pinned.focus();
  await page.keyboard.press('Delete');
  await pinned.click({ button: 'middle' });
  await expect(page.getByRole('tab')).toHaveCount(3);
  await pinned.click({ button: 'right' });
  await page.getByRole('menuitem', { name: 'Close' }).click();
  await expect(page.getByRole('tab')).toHaveCount(2);
});

test('tab strip: the context menu stays on screen near the bottom right, and a panel switch closes it', async () => {
  await seedOneGroup(['history', 'repeater']);
  await page.getByRole('tab', { name: 'Repeater' }).click({ button: 'right', position: { x: 10, y: 10 } });
  const menu = page.getByRole('menu', { name: 'Tab actions' });
  await expect(menu).toBeVisible();
  await page.keyboard.press('Escape');
  // Open it with the pointer in the bottom right corner (dispatched, since no tab is there).
  await page.evaluate(() => {
    const t = document.getElementById('tab-repeater')!;
    t.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: innerWidth - 2, clientY: innerHeight - 2 }));
  });
  await expect(menu).toBeVisible();
  const m = (await menu.boundingBox())!;
  const vp = page.viewportSize()!;
  expect(m.x).toBeGreaterThanOrEqual(0);
  expect(m.y).toBeGreaterThanOrEqual(0);
  expect(m.x + m.width).toBeLessThanOrEqual(vp.width);
  expect(m.y + m.height).toBeLessThanOrEqual(vp.height);
  // Opening another panel from the rail closes the menu.
  await page.getByRole('navigation').getByRole('button', { name: 'Decoder' }).click();
  await expect(menu).toHaveCount(0);
});

test('dock: dragging a tab onto the lower edge of a pane splits it, and Escape cancels a drag', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Match & replace' }).click();
  await expect(page.getByRole('tablist')).toHaveCount(2);

  const tab = await page.getByRole('tab', { name: 'Match & replace' }).boundingBox();
  const target = await page.locator('#pane-flow').boundingBox();
  expect(tab && target).toBeTruthy();
  const drag = async (release: () => Promise<void>) => {
    await page.mouse.move(tab!.x + tab!.width / 2, tab!.y + tab!.height / 2);
    await page.mouse.down();
    await page.mouse.move(tab!.x + tab!.width / 2 + 20, tab!.y + 30, { steps: 4 });
    await page.mouse.move(target!.x + target!.width / 2, target!.y + target!.height - 12, { steps: 8 });
    await release();
  };
  // Escape: nothing moves.
  await drag(async () => {
    await page.keyboard.press('Escape');
    await page.mouse.up();
  });
  await expect(page.getByRole('tablist')).toHaveCount(2);
  // Drop: the pane under the pointer splits and the tab lands in the new half.
  await drag(() => page.mouse.up());
  await expect(page.getByRole('tablist')).toHaveCount(3);
  await expect(page.getByRole('tab', { name: 'Match & replace' })).toHaveAttribute('aria-selected', 'true');
});

test('dock: a panel in the background ignores keys meant for the one on screen', async () => {
  await layoutMenu('Reset layout');
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Intercept' }).click();
  await setIntercept(true);
  const pending = viaProxy(PROXY_PORT, `${TARGET}/background-keys`);
  const item = page.locator('.list li button', { hasText: '/background-keys' });
  await expect(item).toBeVisible();

  // History is in front now; Intercept is mounted but hidden. D would drop the request if it listened.
  await nav.getByRole('button', { name: 'HTTP history' }).click();
  await expect(page.getByRole('tab', { name: 'Intercept' })).toHaveAttribute('aria-selected', 'false');
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('d');
  await page.keyboard.press('Shift+F');
  await page.waitForTimeout(400);

  await nav.getByRole('button', { name: 'Intercept' }).click();
  await expect(item).toBeVisible();
  await page.getByRole('button', { name: 'Forward', exact: true }).click();
  expect((await pending).status).toBe(200);
  await setIntercept(false);
});

test('dock: layouts can be saved, exported and imported', async () => {
  await layoutMenu('Reset layout');
  await page.getByRole('navigation').getByRole('button', { name: 'Target' }).click();
  await layoutMenu('Save or manage layouts…');
  const dlg = page.getByRole('dialog', { name: 'Layouts' });
  await dlg.getByLabel('Name for the current layout').fill('mine');
  await dlg.getByRole('button', { name: 'Save current layout' }).click();
  await expect(dlg.getByText('Saved “mine”.')).toBeVisible();
  await dlg.getByRole('button', { name: 'Delete' }).click();
  await expect(dlg.getByText('Nothing saved yet.')).toBeVisible();

  await dlg.getByLabel('Paste layouts to import').fill('{"nope":1}');
  await dlg.getByRole('button', { name: 'Import pasted text' }).click();
  await expect(dlg.getByRole('status')).toContainText('not a Bosun layout file');
  const good = { version: 1, presets: { imported: { kind: 'group', id: 'g1', active: 'repeater', tabs: [{ id: 'repeater', panel: 'repeater' }] } } };
  await dlg.getByLabel('Paste layouts to import').fill(JSON.stringify(good));
  await dlg.getByRole('button', { name: 'Import pasted text' }).click();
  await expect(dlg.getByRole('status')).toContainText('Imported 1 layout');
  await dlg.getByRole('button', { name: 'Apply' }).last().click();
  await expect(page.getByRole('tablist')).toHaveCount(1);
  await expect(page.getByRole('tab', { name: 'Repeater' })).toBeVisible();
  await page.keyboard.press('Escape');
  await layoutMenu('Reset layout');
});
