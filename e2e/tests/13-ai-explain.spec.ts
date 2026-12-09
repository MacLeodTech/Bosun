import { expect, test } from '@playwright/test';
import http from 'node:http';
import { PROXY_PORT, TRACKER_PORT } from '../ports';
import { viaProxy } from '../target';
import { useSharedPage, page, addVault, openFlow, TARGET } from '../helpers';

useSharedPage();

// A stand-in model endpoint (OpenAI-compatible). It keeps every request it gets and answers with hostile text.
function startModel(port: number, answer = 'A plain-text page. <img src=x onerror=alert(1)> <b>bold</b>') {
  const calls: { path: string; authorization: string | undefined; body: string }[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      calls.push({ path: req.url ?? '', authorization: req.headers.authorization, body: Buffer.concat(chunks).toString() });
      res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ choices: [{ message: { content: answer } }] }));
    });
  });
  return new Promise<{ calls: typeof calls; close: () => void }>((resolve) =>
    server.listen(port, '127.0.0.1', () => resolve({ calls, close: () => server.close() })),
  );
}

test('AI explain: absent until configured, then previewed, sent once approved, answered as inert text and capped', async () => {
  const model = await startModel(TRACKER_PORT);
  try {
    await viaProxy(PROXY_PORT, `${TARGET}/leaky`);
    await openFlow('/leaky');
    // Nothing is configured: no button, and the stand-in model has heard nothing.
    await expect(page.getByRole('button', { name: 'Send to Repeater' }).first()).toBeVisible();
    await expect(page.getByRole('button', { name: 'Explain with AI' })).toHaveCount(0);
    expect(model.calls).toHaveLength(0);

    // An admin saves a local endpoint with a key from the vault and a cap of one call.
    await addVault('model key', 'api_key', 'model-key-e2e-123456');
    await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
    const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true });
    await sp.getByLabel('AI endpoint URL').fill(`http://127.0.0.1:${TRACKER_PORT}/v1`);
    await sp.getByLabel('AI model').fill('e2e-model');
    await sp.getByLabel('AI API key (vault entry)').selectOption({ label: 'model key (api_key)' });
    await sp.getByLabel('AI local endpoint').check();
    await sp.getByLabel('AI monthly call cap').fill('1');
    await sp.getByRole('button', { name: 'Save AI settings' }).click();
    await expect(page.getByText('AI settings saved.').last()).toBeVisible();
    expect(model.calls).toHaveLength(0);

    // The button appears; the preview shows what would be sent (secrets redacted) and nothing is sent yet.
    await page.reload();
    await openFlow('/leaky');
    await page.getByRole('button', { name: 'Explain with AI' }).click();
    const box = page.getByRole('region', { name: 'Explain with AI' });
    const text = box.getByLabel('Text to send');
    await expect(text).toHaveValue(/nginx\/1\.18\.0/);
    await expect(text).not.toHaveValue(/leaky=1/);
    await expect(box).toContainText('Nothing has been sent yet');
    await expect(box).toContainText('Call 1 of 1 this month');
    expect(model.calls).toHaveLength(0);
    const shown = await text.inputValue();

    // Send: the bytes on the wire are the text in the box, the key is in the header only.
    await box.getByRole('button', { name: 'Send' }).click();
    const answer = box.getByLabel('Model answer');
    await expect(answer).toContainText('A plain-text page.');
    expect(model.calls).toHaveLength(1);
    expect(model.calls[0]!.path).toBe('/v1/chat/completions');
    expect(model.calls[0]!.authorization).toBe('Bearer model-key-e2e-123456');
    expect(JSON.parse(model.calls[0]!.body).messages[1].content).toBe(shown);
    expect(model.calls[0]!.body).not.toContain('model-key-e2e-123456');

    // The answer is text: the markup in it is shown as characters, never created as elements, and nothing ran.
    await expect(answer).toContainText('<img src=x onerror=alert(1)>');
    await expect(answer.locator('img, b')).toHaveCount(0);

    // The cap of one call is used up: the second send is refused and nothing more reaches the model.
    await box.getByRole('button', { name: 'Send' }).click();
    await expect(box.getByRole('alert')).toContainText('monthly cap');
    expect(model.calls).toHaveLength(1);
  } finally {
    model.close();
  }
});

const DRAFT = [
  'Here is a check:',
  '```yaml',
  'version: 1',
  'id: private-key-in-body',
  'info:',
  '  name: Private key in a response',
  '  severity: high',
  'passive:',
  '  matchers:',
  '    - type: word',
  '      words: ["BEGIN RSA PRIVATE KEY"]',
  '```',
].join('\n');

test('AI check drafting: previewed, sent once approved, shown as an editable draft, saved only on a press; a never-send host is refused', async () => {
  test.setTimeout(90_000);
  const model = await startModel(TRACKER_PORT, DRAFT);
  try {
    // The endpoint from the test above stays saved; raise its call cap.
    await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
    const sp = page.getByRole('tabpanel', { name: 'Settings', exact: true });
    await sp.getByLabel('AI monthly call cap').fill('5');
    await sp.getByRole('button', { name: 'Save AI settings' }).click();
    await expect(page.getByText('AI settings saved.').last()).toBeVisible();

    await viaProxy(PROXY_PORT, `${TARGET}/leaky`);
    await page.getByRole('navigation').getByRole('button', { name: 'Issues' }).click();
    const ip = page.getByRole('tabpanel', { name: 'Issues', exact: true });
    await ip.getByLabel('Status').selectOption('all');
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    const details = ip.getByRole('region', { name: 'Issue details' });
    await details.getByRole('button', { name: 'Draft a check with AI' }).click();
    const box = details.getByRole('region', { name: 'Draft a check with AI' });
    await box.getByRole('button', { name: 'Preview what will be sent' }).click();
    await expect(box.getByLabel('Text to send')).toHaveValue(/Private key/);
    await expect(box).toContainText('Nothing has been sent yet');
    expect(model.calls).toHaveLength(0);

    await box.getByRole('button', { name: 'Send' }).click();
    const draft = box.getByLabel('Drafted check');
    await expect(draft).toHaveValue(/^version: 1\nid: private-key-in-body/);
    await expect(box).toContainText('It loads as a check: Private key in a response');
    expect(model.calls).toHaveLength(1);
    // Not stored by the draft: the custom check list is still empty.
    const customChecks = () =>
      page.evaluate(async () => ((await (await fetch('/api/v1/checks', { credentials: 'same-origin' })).json()) as { checks: unknown[] }).checks.length);
    expect(await customChecks()).toBe(0);
    await box.getByRole('button', { name: 'Save as a check' }).click();
    await expect(box.getByRole('button', { name: 'Saved' })).toBeDisabled();
    expect(await customChecks()).toBe(1);

    // A host marked never-send: the preview is refused and nothing more reaches the model.
    await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
    await sp.getByLabel('Hosts never sent to a model').fill('127.0.0.1');
    await sp.getByRole('button', { name: 'Save AI settings' }).click();
    await expect(page.getByText('AI settings saved.').last()).toBeVisible();
    await page.getByRole('navigation').getByRole('button', { name: 'Issues' }).click();
    await ip.getByRole('button', { name: /Show issue: Private key/ }).click();
    const opener = details.getByRole('button', { name: 'Draft a check with AI' });
    if ((await opener.getAttribute('aria-expanded')) !== 'true') await opener.click();
    await details.getByRole('region', { name: 'Draft a check with AI' }).getByRole('button', { name: 'Preview what will be sent' }).click();
    await expect(details.getByRole('alert')).toContainText('never send to a model');
    expect(model.calls).toHaveLength(1);

    // Put the settings back so later specs are unaffected.
    await page.getByRole('navigation').getByRole('button', { name: 'Settings' }).click();
    await sp.getByLabel('Hosts never sent to a model').fill('');
    await sp.getByRole('button', { name: 'Save AI settings' }).click();
    await expect(page.getByText('AI settings saved.').last()).toBeVisible();
  } finally {
    model.close();
  }
});

test('AI test ideas: previewed, sent once approved, and the answer is inert text; no request is made from it', async () => {
  test.setTimeout(90_000);
  const model = await startModel(TRACKER_PORT, 'Try ../../etc/passwd on `a`. <img src=x onerror=alert(1)>');
  try {
    // The endpoint stays saved from the specs above (call cap 5).
    await viaProxy(PROXY_PORT, `${TARGET}/leaky`);
    await openFlow('/leaky');
    await page.getByRole('button', { name: 'Test ideas' }).click();
    const box = page.getByRole('region', { name: 'Test ideas from AI' });
    const text = box.getByLabel('Text to send');
    await expect(text).toHaveValue(/nginx\/1\.18\.0/);
    await expect(box).toContainText('Nothing has been sent yet');
    expect(model.calls).toHaveLength(0);
    const shown = await text.inputValue();

    await box.getByRole('button', { name: 'Send' }).click();
    const answer = box.getByLabel('Model answer');
    await expect(answer).toContainText('Try ../../etc/passwd');
    expect(model.calls).toHaveLength(1);
    expect(JSON.parse(model.calls[0]!.body).messages[1].content).toBe(shown);
    await expect(answer).toContainText('<img src=x onerror=alert(1)>');
    await expect(answer.locator('img')).toHaveCount(0);
    await expect(box).toContainText('Nothing here has been sent or run');
  } finally {
    model.close();
  }
});
