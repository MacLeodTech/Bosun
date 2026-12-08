import { expect, test } from '@playwright/test';
import { useSharedPage, page, layoutMenu, filterBox, applyFilter, a11yIssues, scan, signedIn } from '../helpers';

useSharedPage();

for (const theme of ['dark', 'dark-hc', 'light'] as const) {
  test(`accessibility (${theme}): controls have names, references resolve, dialogs and menus are labelled`, async () => {
    await page.evaluate((t) => localStorage.setItem('bosun.theme', t), theme);
    await page.reload();
    await signedIn();
    await layoutMenu('Reset layout');
    await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
    await applyFilter('host:127.0.0.1');
    await page.locator('.row', { hasText: '/hello-history' }).first().click();
    await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from');

    expect(await a11yIssues(), 'main view').toEqual([]);

    await page.locator('.row', { hasText: '/hello-history' }).first().click({ button: 'right' });
    await expect(page.getByRole('menu', { name: 'Request actions' })).toBeVisible();
    expect(await a11yIssues(), 'context menu').toEqual([]);
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Layout' }).click();
    await expect(page.getByRole('menu', { name: 'Layout' })).toBeVisible();
    expect(await a11yIssues(), 'layout menu').toEqual([]);
    await page.keyboard.press('Escape');

    for (const [open, dialog] of [['Control+k', 'Command palette'], ['?', 'Keyboard shortcuts']] as const) {
      await page.locator('body').click({ position: { x: 3, y: 3 } });
      await page.keyboard.press(open);
      await expect(page.getByRole('dialog', { name: dialog })).toBeVisible();
      expect(await a11yIssues(), dialog).toEqual([]);
      await page.keyboard.press('Escape');
    }

    await layoutMenu('Save or manage layouts…');
    await expect(page.getByRole('dialog', { name: 'Layouts' })).toBeVisible();
    expect(await a11yIssues(), 'layouts dialog').toEqual([]);
    await page.keyboard.press('Escape');

    for (const panel of ['Intercept', 'Repeater', 'Intruder', 'Match & replace', 'Target', 'Projects', 'Settings']) {
      await page.getByRole('navigation').getByRole('button', { name: panel }).click();
      expect(await a11yIssues(), panel).toEqual([]);
    }
    await page.evaluate(() => localStorage.removeItem('bosun.theme'));
  });
}

test('themes: the account menu offers every theme, an unknown stored value reads as system, and forced colors still render', async () => {
  const pick = async (name: string) => {
    await page.getByRole('banner').getByRole('button', { name: /\(admin\)/ }).click();
    await page.getByRole('menuitemradio', { name, exact: true }).click();
  };
  await pick('Dark, high contrast');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark-hc');
  expect(await page.evaluate(() => localStorage.getItem('bosun.theme'))).toBe('dark-hc');
  await page.reload();
  await signedIn();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark-hc');

  // Forced colors replace the palette; the chrome must still be there.
  for (const t of ['Dark, high contrast', 'Light']) {
    await pick(t);
    await page.emulateMedia({ forcedColors: 'active' });
    await expect(page.getByRole('navigation', { name: 'Panels' })).toBeVisible();
    await expect(page.getByRole('tab').first()).toBeVisible();
    await expect(page.getByRole('banner')).toBeVisible(); // axe cannot judge colour contrast here: the browser owns the palette
    await page.emulateMedia({ forcedColors: 'none' });
  }

  // A value this build does not know (from a newer one) falls back to the system theme instead of breaking.
  await page.evaluate(() => localStorage.setItem('bosun.theme', 'solarized'));
  await page.reload();
  await signedIn();
  await expect(page.locator('html')).toHaveAttribute('data-theme', /^(dark|light)$/);
  await pick('Dark');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
});

test('layout: Triage, stacked, and the flip in the Layout menu, survive a reload', async () => {
  const dir = async () => (await page.locator('.split').first().getAttribute('class')) ?? '';
  await layoutMenu('Reset layout');
  expect(await dir()).toContain('horiz');
  await layoutMenu('Stack top and bottom');
  expect(await dir()).not.toContain('horiz');
  await page.waitForTimeout(600);
  await page.reload();
  await signedIn();
  expect(await dir()).not.toContain('horiz');
  await layoutMenu('Side by side');
  expect(await dir()).toContain('horiz');
  await layoutMenu('Triage, stacked');
  expect(await dir()).not.toContain('horiz');
  await layoutMenu('Reset layout');
});

for (const theme of ['dark', 'dark-hc', 'light'] as const) {
  test(`axe-core (${theme}): no violations on the main views, menus and dialogs`, async () => {
    test.setTimeout(180_000); // about twenty full-page scans
    const found: string[] = [];
    await page.evaluate((t) => localStorage.setItem('bosun.theme', t), theme);
    await page.reload();
    await signedIn();
    await layoutMenu('Reset layout');
    await page.getByRole('navigation').getByRole('button', { name: 'HTTP history' }).click();
    await applyFilter('host:127.0.0.1');
    await page.locator('.row', { hasText: '/hello-history' }).first().click();
    await expect(page.locator('.msg').nth(1).locator('.code')).toContainText('hello from');
    await scan(found, 'main view');

    await page.locator('.row', { hasText: '/hello-history' }).first().click({ button: 'right' });
    await expect(page.getByRole('menu', { name: 'Request actions' })).toBeVisible();
    await scan(found, 'context menu');
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Layout' }).click();
    await expect(page.getByRole('menu', { name: 'Layout' })).toBeVisible();
    await scan(found, 'layout menu');
    await page.keyboard.press('Escape');

    for (const [open, dialog] of [['Control+k', 'Command palette'], ['?', 'Keyboard shortcuts']] as const) {
      await page.locator('body').click({ position: { x: 3, y: 3 } });
      await page.keyboard.press(open);
      await expect(page.getByRole('dialog', { name: dialog })).toBeVisible();
      await scan(found, dialog);
      await page.keyboard.press('Escape');
    }

    await layoutMenu('Save or manage layouts…');
    await expect(page.getByRole('dialog', { name: 'Layouts' })).toBeVisible();
    await scan(found, 'layouts dialog');
    await page.keyboard.press('Escape');

    // Every panel the rail offers, so a new panel is scanned without touching this test.
    const nav = page.getByRole('navigation', { name: 'Panels' }).locator('button[data-panel]');
    const count = await nav.count();
    expect(count).toBeGreaterThan(8);
    for (let i = 0; i < count; i++) {
      const name = (await nav.nth(i).getAttribute('aria-label')) ?? '';
      await nav.nth(i).click();
      if (name === 'Repeater') await expect(page.getByRole('tabpanel', { name: 'Repeater', exact: true }).locator('.cm-content').first()).toBeVisible(); // the editor loads lazily
      await scan(found, name);
    }
    await page.evaluate(() => localStorage.removeItem('bosun.theme'));
    expect(found).toEqual([]);
  });
}

test('keyboard only: panes, tabs, the palette and the history list can be driven without a mouse', async () => {
  await layoutMenu('Reset layout');
  await page.locator('body').click({ position: { x: 3, y: 3 } });
  // Alt+1 puts focus on the first pane's active tab (Settings, just opened); the arrows move between its tabs.
  await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
  await page.keyboard.press('Alt+1');
  await expect(page.getByRole('tab', { name: 'Settings' })).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toBeFocused();
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('End');
  await expect(page.getByRole('tab', { name: 'Settings' })).toBeFocused();
  await page.keyboard.press('Home');
  await expect(page.getByRole('tab', { name: 'HTTP history' })).toBeFocused();

  // The list: / focuses the filter, Escape leaves it.
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('/');
  await expect(filterBox()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(filterBox()).not.toBeFocused();

  // The palette returns focus to where it was.
  await page.getByRole('listbox', { name: 'HTTP history' }).focus();
  await page.keyboard.press('Control+k');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('listbox', { name: 'HTTP history' })).toBeFocused();

  // A menu opens from the keyboard, Escape closes it and focus comes back to its button.
  const layoutBtn = page.getByRole('button', { name: 'Layout' });
  await layoutBtn.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('menu', { name: 'Layout' })).toBeVisible();
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('menu', { name: 'Layout' })).toBeHidden();
  await expect(layoutBtn).toBeFocused();
});
