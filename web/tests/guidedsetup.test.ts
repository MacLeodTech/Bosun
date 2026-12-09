import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PLATFORMS, newerProxyFlow, proxyText, reachableFromDevice, splitAddr, steps, validHost } from '../src/lib/guidedsetup.ts';

test('splitAddr reads host and port, and refuses the rest', () => {
  assert.deepEqual(splitAddr('127.0.0.1:8080'), { host: '127.0.0.1', port: 8080 });
  assert.deepEqual(splitAddr('[::1]:9'), { host: '::1', port: 9 });
  assert.equal(splitAddr('example.test'), null);
  assert.equal(splitAddr('a:70000'), null);
});

test('a loopback listener is not reachable from a device; the proxy text brackets IPv6', () => {
  assert.equal(reachableFromDevice('127.0.0.1:8080'), false);
  assert.equal(reachableFromDevice('0.0.0.0:8080'), true);
  assert.equal(proxyText({ host: '::1', port: 8080 }), '[::1]:8080');
});

test('every platform has steps that carry the port and the CA page', () => {
  for (const p of PLATFORMS) {
    const text = JSON.stringify(steps(p.id, { host: '192.168.1.5', port: 8080 }));
    assert.ok(text.includes('8080'), p.id);
    assert.ok(text.includes('http://bosun/'), p.id);
  }
  const adb = steps('android-emulator', { host: '127.0.0.1', port: 8123 }).map((s) => s.code).join('\n');
  assert.match(adb, /adb reverse tcp:8123 tcp:8123/);
  assert.match(adb, /http_proxy 127\.0\.0\.1:8123/);
});

test('the connectivity check takes the oldest proxy flow after the baseline', () => {
  const flows = [
    { id: 9, source: 'proxy' }, { id: 8, source: 'repeater' }, { id: 7, source: 'proxy' }, { id: 5, source: 'proxy' },
  ];
  assert.equal(newerProxyFlow(flows, 5)?.id, 7);
  assert.equal(newerProxyFlow(flows, 9), null);
  assert.equal(newerProxyFlow([{ id: 8, source: 'repeater' }], 0), null);
});

test('a device host is a name or an address, never shell text', () => {
  for (const ok of ['192.168.1.20', 'my-mac.local', 'fe80::1']) assert.ok(validHost(ok), ok);
  for (const bad of ['', 'a; rm -rf /', '$(id)', 'a b', '"x"', '-x-']) assert.ok(!validHost(bad), bad);
});
