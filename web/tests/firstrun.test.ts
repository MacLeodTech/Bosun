// The first-run panel and context strip rules, and the Settings section address.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { causes, parseFirstRun, provesTrust, showFirstRun, stripDismissed } from '../src/lib/firstrun.ts';
import { buildHash, parseHash } from '../src/lib/deeplink.ts';

const panel = (id: string) => ['settings', 'history'].includes(id);

test('the guide shows while setup is incomplete, not before the first look, not once dismissed', () => {
  const v = parseFirstRun(undefined);
  assert.equal(showFirstRun(v, null, false), false);
  assert.equal(showFirstRun(v, { flows: false, ca: false }, false), true);
  assert.equal(showFirstRun(v, { flows: true, ca: false }, false), true);
  assert.equal(showFirstRun(v, { flows: true, ca: true }, false), false);
  assert.equal(showFirstRun({ ...v, dismissed: true }, { flows: false, ca: false }, false), false);
  assert.equal(showFirstRun({ ...v, dismissed: true }, { flows: true, ca: true }, true), true);
});

test('stored values of the wrong shape are ignored', () => {
  assert.deepEqual(parseFirstRun('x'), { dismissed: false, ca: false, strips: {} });
  assert.deepEqual(parseFirstRun({ dismissed: 'yes', ca: 1, strips: { a: 3, b: 'ok' } }), { dismissed: false, ca: false, strips: { b: 'ok' } });
});

test('a dismissed cause comes back when its detail changes', () => {
  const v = parseFirstRun({ strips: { passthrough: 'a.com' } });
  assert.equal(stripDismissed(v, 'passthrough', 'a.com'), true);
  assert.equal(stripDismissed(v, 'passthrough', 'a.com,b.com'), false);
});

test('causes: stopped first, passthrough hosts sorted, nothing when fine', () => {
  assert.deepEqual(causes(null), []);
  assert.deepEqual(causes({ tools_stopped: false, tls_passthrough: [] }), []);
  assert.deepEqual(causes({ tools_stopped: true, tls_passthrough: ['b.com', 'a.com'] }), [
    { id: 'stopped', detail: 'stopped' },
    { id: 'passthrough', detail: 'a.com,b.com' },
  ]);
});

test('causes: failed client handshakes show the CA strip until a decrypted HTTPS request has been seen', () => {
  const p = { tools_stopped: false, tls_passthrough: [], stats: { client_tls_failures: 3 } };
  assert.deepEqual(causes(p), [{ id: 'ca', detail: 'untrusted' }]);
  assert.deepEqual(causes(p, true), []);
  assert.deepEqual(causes({ ...p, stats: { client_tls_failures: 0 } }), []);
  assert.deepEqual(causes({ tools_stopped: false, tls_passthrough: [] }), []);
});

test('only a decrypted HTTPS proxy request proves the CA is trusted', () => {
  assert.equal(provesTrust({ scheme: 'https', source: 'proxy', error: null }), true);
  assert.equal(provesTrust({ scheme: 'https', source: 'proxy', error: 'x' }), false);
  assert.equal(provesTrust({ scheme: 'http', source: 'proxy' }), false);
  assert.equal(provesTrust({ scheme: 'https', source: 'repeater' }), false);
});

test('settings sections are addressable and round-trip', () => {
  assert.equal(parseHash('#settings?section=proxy', panel).section, 'proxy');
  assert.equal(parseHash('#settings?section=Bad', panel).section, null);
  assert.equal(parseHash('#history?flow=4', panel).flow, 4);
  assert.equal(buildHash('settings', null, 'proxy'), '#settings?section=proxy');
  assert.equal(buildHash('history', 7, 'proxy'), '#history?flow=7');
  assert.equal(buildHash('history', null), '#history');
});
