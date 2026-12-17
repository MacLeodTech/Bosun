import { expect, test } from '@playwright/test';
import { PROXY_PORT, TARGET_PORT } from '../ports';
import { viaProxy } from '../target';
import { useSharedPage, page, openFlow, TARGET } from '../helpers';

useSharedPage();

test('viewer: a large JSON body is pretty-printed, windowed, searchable and scrolls quickly', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/json`);
  await openFlow('/json');
  const resp = page.locator('.msg').nth(1);
  await resp.getByRole('button', { name: 'pretty', exact: true }).click();
  const code = resp.getByRole('textbox', { name: 'Response' });
  await expect(code).toContainText('"item-0"');
  // Tens of thousands of lines, but only the ones on screen are in the page.
  const rows = await resp.locator('.ln-row').count();
  expect(rows).toBeGreaterThan(5);
  expect(rows).toBeLessThan(200);
  // Syntax colour comes from spans, not markup.
  await expect(resp.locator('.sx-key').first()).toBeVisible();

  // Scroll through the whole body in steps; every frame must settle quickly and the window must stay small.
  const ms = await code.evaluate(async (el) => {
    const t0 = performance.now();
    for (let i = 0; i <= 60; i++) {
      el.scrollTop = (el.scrollHeight - el.clientHeight) * (i / 60);
      await new Promise((r) => requestAnimationFrame(() => r(null)));
    }
    return performance.now() - t0;
  });
  expect(ms).toBeLessThan(4000);
  await expect(resp.locator('.ln-row').last()).toContainText('}');
  expect(await resp.locator('.ln-row').count()).toBeLessThan(200);

  // Ctrl+F searches the whole text, including lines that are not in the page.
  await code.focus();
  await page.keyboard.press('Control+f');
  await resp.getByLabel('Find in message').fill('item-2400"');
  await expect(resp.getByRole('status').filter({ hasText: /of 1$/ })).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(code).toContainText('"item-2400"');
  await expect(resp.locator('.hit.cur')).toBeVisible();
  await page.keyboard.press('Escape');
});

test('viewer: a gRPC response shows its fields, a project schema names them, and the Repeater edits the frames as text', async () => {
  await viaProxy(PROXY_PORT, `${TARGET}/shop.v1.Shop/Get`);
  await openFlow('/shop.v1.Shop/Get');
  const resp = page.locator('.msg').nth(1);
  await resp.getByRole('button', { name: 'pretty', exact: true }).click();
  const code = resp.getByRole('textbox', { name: 'Response' });
  await expect(code).toContainText('1: 7');
  await expect(code).toContainText('2: "hi"');
  await expect(code).toContainText('@trailers');

  // A schema, kept in the project, gives the fields their names.
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Decoder' }).click();
  const dp = page.getByRole('tabpanel', { name: 'Decoder', exact: true });
  await dp.locator('summary').click();
  await dp.getByLabel('Protobuf schema').fill(
    'syntax = "proto3"; package shop.v1; message Item { int32 id = 1; string name = 2; } service Shop { rpc Get (Item) returns (Item); }',
  );
  await dp.getByRole('button', { name: 'Save to project' }).click();
  await expect(dp.getByText('Saved to the project.')).toBeVisible();
  await openFlow('/shop.v1.Shop/Get');
  const named = page.locator('.msg').nth(1);
  await named.getByRole('button', { name: 'pretty', exact: true }).click();
  await expect(named.getByRole('textbox', { name: 'Response' })).toContainText('name: "hi"');

  // In the Repeater a gRPC request is edited as text and goes out as frames.
  await nav.getByRole('button', { name: 'Repeater' }).click();
  const rp = page.getByRole('tabpanel', { name: 'Repeater', exact: true });
  await rp.getByRole('button', { name: '+', exact: true }).click();
  await rp.getByLabel('Scheme').selectOption('http');
  await rp.getByLabel('Host', { exact: true }).fill('127.0.0.1');
  await rp.getByLabel('Port').fill(String(TARGET_PORT));
  const editor = rp.getByLabel('Request', { exact: true });
  await editor.click();
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('POST /shop.v1.Shop/Get HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/grpc\n\n');
  // Opening the gRPC view decodes the (empty) body in the engine. On a slow machine that answer can arrive while the
  // person is typing: it must not replace what they have typed. Hold it back and type slowly so it lands mid-edit.
  await page.route('**/decoder/apply', async (route) => {
    if ((route.request().postData() ?? '').includes('grpc_decode')) await new Promise((r) => setTimeout(r, 400));
    await route.fulfill({ response: await route.fetch() });
  });
  await rp.getByRole('button', { name: 'gRPC', exact: true }).click();
  const decoded = rp.getByLabel('Request (gRPC messages)');
  await decoded.click();
  await page.keyboard.type('@message\nid: 9\nname: "yo"\n', { delay: 40 });
  await rp.getByRole('button', { name: 'hex', exact: true }).click();
  await expect(rp.getByLabel('Request', { exact: true })).toHaveValue(/00 00 00 00 06 08 09 12 02 79 6f/);
  // Back in the gRPC view the frames read as text again.
  await rp.getByRole('button', { name: 'gRPC', exact: true }).click();
  await expect(rp.getByLabel('Request (gRPC messages)')).toContainText('name: "yo"');
  await page.unrouteAll({ behavior: 'wait' });
});

test('viewer: the edited request shows what changed, and a header can filter the history', async () => {
  await openFlow('/echo');
  await page.getByRole('button', { name: 'Changes' }).click();
  const added = page.locator('.diff .add', { hasText: 'X-Edited-By-Test' });
  await expect(added).toBeVisible();
  await expect(page.locator('.diff .w', { hasText: 'X-Edited-By-Test' }).or(added).first()).toBeVisible();

  await page.getByRole('button', { name: 'Request / Response', exact: true }).click();
  const req = page.locator('.msg').first();
  await req.getByRole('button', { name: 'headers', exact: true }).click();
  await req.getByRole('button', { name: 'Filter history by X-Edited-By-Test' }).click();
  await expect(page.getByLabel('Filter', { exact: true })).toHaveValue(/"X-Edited-By-Test: yes"/);
  await expect(page.locator('.row', { hasText: '/echo' })).toBeVisible();
  await expect(page.locator('.row', { hasText: '/hello-history' })).toHaveCount(0);
  await page.getByLabel('Filter', { exact: true }).fill('');
  await page.getByLabel('Filter', { exact: true }).press('Enter');
  await req.getByRole('button', { name: 'raw', exact: true }).click();
});

test('viewer: the render view follows the UI theme and stays sandboxed', async () => {
  await openFlow('/evil');
  await page.getByRole('button', { name: 'render', exact: true }).nth(1).click();
  const frame = page.locator('iframe.render');
  await expect(frame).toHaveAttribute('sandbox', '');
  const doc = await frame.getAttribute('srcdoc');
  // The scheme is a <meta> placed after the doctype (before it, the page would fall into quirks mode).
  expect(doc).toMatch(/^<!doctype html><meta name="color-scheme" content="(dark|light)">/i);
  await page.locator('.msg').nth(1).getByRole('button', { name: 'raw', exact: true }).click();
});
