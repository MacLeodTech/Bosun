// The preference store (section 4a of the UI plan): migration from today's global keys, two accounts in one browser,
// values of the wrong type or version, and the debounced, retried, last-write-wins server writes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store, memoryBackend, pickBool, pickEnum, pickNum, type Backend, type Transport } from '../src/lib/store.ts';

class FakeServer implements Transport {
  data: Record<string, unknown> = {};
  puts: [string, unknown][] = [];
  dels: string[] = [];
  failPuts = 0;
  failList = false;
  async list() {
    if (this.failList) throw new Error('down');
    return structuredClone(this.data);
  }
  async put(key: string, value: unknown) {
    if (this.failPuts > 0) {
      this.failPuts--;
      throw new Error('503');
    }
    this.puts.push([key, value]);
    this.data[key] = value;
  }
  async del(key: string) {
    this.dels.push(key);
    delete this.data[key];
  }
}

function make(backend: Backend = memoryBackend()) {
  // Retries and the debounce are driven by `flush()` in tests, so the real timers are made too long to fire.
  const logs: string[] = [];
  const mk = () => {
    const s = new Store({ backend, debounceMs: 3_600_000, retryMs: [3_600_000], log: (m) => logs.push(m) });
    return s;
  };
  return { backend, logs, mk };
}

/** What a browser holds just before the first load after the upgrade. */
function legacyFixture(b: Backend) {
  b.setItem('bosun.prefs.v1', JSON.stringify({ view: { request: 'pretty', response: 'hex' }, wrap: false, exportSecrets: true }));
  b.setItem('bosun.history.columns.v1', JSON.stringify(['id', 'host', 'status']));
  b.setItem('bosun.theme', 'light');
  b.setItem('bosun.workspace.v1', JSON.stringify({ version: 1, root: { kind: 'group', id: 'g1', tabs: [], active: '' }, presets: {} }));
  b.setItem('bosun.recent.v1', JSON.stringify(['panel.open.history']));
  b.setItem('bosun.pastQueries.v1', JSON.stringify(['host:example.com']));
  b.setItem('bosun.window.abcd1234.v1', JSON.stringify({ version: 1, root: null, presets: {} }));
}

test('migration: person values are uploaded, device values move to the user-keyed names, old keys go', async () => {
  const { backend, mk } = make();
  legacyFixture(backend);
  const s = mk();
  const srv = new FakeServer();
  await s.bind(5, srv);

  const put = Object.fromEntries(srv.puts);
  assert.deepEqual(put.prefs, { v: 1, d: { view: { request: 'pretty', response: 'hex' }, wrap: false, exportSecrets: true } });
  assert.deepEqual(put.historyView, { v: 1, d: { cols: ['id', 'host', 'status'] } });
  assert.deepEqual(put.theme, { v: 1, d: 'light' });

  assert.deepEqual(s.device.get('recent'), ['panel.open.history']);
  assert.deepEqual(s.device.get('pastQueries'), ['host:example.com']);
  assert.equal((s.device.get('workspace') as { version: number }).version, 1);
  assert.ok(s.device.get('window.abcd1234'));
  assert.equal(backend.getItem('bosun.u5.recent.v2'), JSON.stringify(['panel.open.history']));

  for (const old of ['bosun.prefs.v1', 'bosun.history.columns.v1', 'bosun.workspace.v1', 'bosun.recent.v1', 'bosun.pastQueries.v1', 'bosun.window.abcd1234.v1']) {
    assert.equal(backend.getItem(old), null, old);
  }
  // The unkeyed theme copy stays: it is what the login page reads.
  assert.equal(backend.getItem('bosun.theme'), 'light');
  // The upload landed, so nothing is left pending.
  assert.equal(backend.getItem('bosun.u5.pending'), null);
});

test('migration: a user who already has server preferences keeps them; the old person keys are not uploaded', async () => {
  const { backend, mk } = make();
  legacyFixture(backend);
  const srv = new FakeServer();
  srv.data.prefs = { v: 1, d: { wrap: true } };
  const s = mk();
  await s.bind(5, srv);
  assert.deepEqual(srv.puts, []);
  assert.deepEqual(s.person.get('prefs'), { wrap: true });
  assert.equal(backend.getItem('bosun.prefs.v1'), null);
});

test('migration does not overwrite device state the user already has', async () => {
  const { backend, mk } = make();
  legacyFixture(backend);
  backend.setItem('bosun.u5.recent.v2', JSON.stringify(['mine']));
  const s = mk();
  await s.bind(5, new FakeServer());
  assert.deepEqual(s.device.get('recent'), ['mine']);
});

test('two users in one browser keep separate person and device state', async () => {
  const { backend, mk } = make();
  const s = mk();
  const srv = new FakeServer();
  const other = new FakeServer();
  await s.bind(1, srv);
  s.person.set('rail', { pins: ['history'] });
  s.device.set('recent', ['a']);
  await s.flush();
  s.unbind();

  await s.bind(2, other);
  assert.equal(s.person.get('rail'), undefined);
  assert.equal(s.device.get('recent'), undefined);
  s.person.set('rail', { pins: ['repeater'] });
  s.device.set('recent', ['b']);
  await s.flush();
  s.unbind();

  // A fresh page load for user 1 reads user 1's cache before the server answers.
  const s2 = mk();
  const seen: unknown[] = [];
  s2.person.subscribe('rail', (v) => seen.push(v));
  const p = s2.bind(1, srv);
  assert.deepEqual(seen.at(-1), { pins: ['history'] });
  assert.deepEqual(s2.device.get('recent'), ['a']);
  await p;
  assert.deepEqual(srv.data.rail, { v: 1, d: { pins: ['history'] } });
  assert.deepEqual(other.data.rail, { v: 1, d: { pins: ['repeater'] } });
  assert.ok(backend.getItem('bosun.u1.person.rail') && backend.getItem('bosun.u2.person.rail'));
});

test('state written while nobody is signed in is ignored', () => {
  const { backend, mk } = make();
  const s = mk();
  s.person.set('theme', 'dark');
  assert.equal(s.device.set('recent', []), false);
  assert.equal(backend.length, 0);
});

test('wrong-typed, wrong-version and corrupt values are dropped', async () => {
  const { backend, mk } = make();
  backend.setItem('bosun.u3.person.theme', '{not json');
  backend.setItem('bosun.u3.person.density', JSON.stringify({ v: 2, d: 'compact' }));
  backend.setItem('bosun.u3.person.prefs', JSON.stringify('bare'));
  backend.setItem('bosun.u3.recent.v2', '{oops');
  const s = mk();
  const srv = new FakeServer();
  srv.data = { rail: { v: 9, d: 1 }, firstRun: 'junk', uiFontSize: { v: 1, d: 14 } };
  await s.bind(3, srv);
  for (const k of ['theme', 'density', 'prefs', 'rail', 'firstRun'] as const) assert.equal(s.person.get(k), undefined, k);
  assert.equal(s.person.get('uiFontSize'), 14);
  assert.equal(s.device.get('recent'), undefined);
  // The validators callers use over defaults:
  assert.equal(pickEnum('huge', ['compact', 'comfortable'] as const, 'comfortable'), 'comfortable');
  assert.equal(pickBool('yes', true), true);
  assert.equal(pickNum('14', 10, 20, 12), 12);
  assert.equal(pickNum(99, 10, 20, 12), 20);
  assert.equal(pickNum(NaN, 10, 20, 12), 12);
});

test('writes: last write wins, one request per key, and the cache is written at once', async () => {
  const { backend, mk } = make();
  const s = mk();
  const srv = new FakeServer();
  await s.bind(1, srv);
  s.person.set('theme', 'dark');
  s.person.set('theme', 'light');
  s.person.set('density', 'compact');
  assert.equal(backend.getItem('bosun.u1.person.theme'), JSON.stringify({ v: 1, d: 'light' }));
  assert.deepEqual((JSON.parse(backend.getItem('bosun.u1.pending')!) as string[]).sort(), ['density', 'theme']);
  await s.flush();
  assert.deepEqual(srv.puts.filter(([k]) => k === 'theme'), [['theme', { v: 1, d: 'light' }]]);
  assert.equal(backend.getItem('bosun.u1.pending'), null);
});

test('a failed write is retried, only logged, and survives a reload', async () => {
  const { backend, logs, mk } = make();
  const s = mk();
  const srv = new FakeServer();
  await s.bind(1, srv);
  srv.failPuts = 1;
  s.person.set('theme', 'dark');
  await s.flush();
  assert.equal(srv.puts.length, 0);
  assert.ok(logs.some((l) => l.includes('theme')));
  assert.deepEqual(JSON.parse(backend.getItem('bosun.u1.pending')!), ['theme']);

  // The page reloads before the retry: the pending change is sent, and the stale server value does not replace it.
  const s2 = mk();
  await s2.bind(1, srv);
  assert.equal(s2.person.get('theme'), 'dark');
  assert.deepEqual(srv.puts, [['theme', { v: 1, d: 'dark' }]]);
});

test('a server that is down leaves the cache in charge, without throwing', async () => {
  const { backend, logs, mk } = make();
  backend.setItem('bosun.u1.person.theme', JSON.stringify({ v: 1, d: 'light' }));
  const s = mk();
  const srv = new FakeServer();
  srv.failList = true;
  await s.bind(1, srv);
  assert.equal(s.person.get('theme'), 'light');
  assert.ok(logs.length > 0);
});

test('the server wins over the cache, and subscribers hear about it', async () => {
  const { backend, mk } = make();
  backend.setItem('bosun.u1.person.theme', JSON.stringify({ v: 1, d: 'light' }));
  const s = mk();
  const srv = new FakeServer();
  srv.data.theme = { v: 1, d: 'dark' };
  const seen: unknown[] = [];
  s.person.subscribe('theme', (v) => seen.push(v));
  await s.bind(1, srv);
  assert.deepEqual(seen.filter((v) => v !== undefined), ['light', 'dark']);
  assert.equal(backend.getItem('bosun.u1.person.theme'), JSON.stringify({ v: 1, d: 'dark' }));
});

test('a cached value the server lacks is sent up; remove deletes on both sides', async () => {
  const { backend, mk } = make();
  backend.setItem('bosun.u1.person.rail', JSON.stringify({ v: 1, d: { pins: [] } }));
  const s = mk();
  const srv = new FakeServer();
  await s.bind(1, srv);
  assert.deepEqual(srv.data.rail, { v: 1, d: { pins: [] } });
  s.person.remove('rail');
  await s.flush();
  assert.deepEqual(srv.dels, ['rail']);
  assert.equal(backend.getItem('bosun.u1.person.rail'), null);
});

test('a change in another window arrives through the storage event', async () => {
  const { mk } = make();
  const s = mk();
  await s.bind(1, new FakeServer());
  const seen: unknown[] = [];
  s.person.subscribe('theme', (v) => seen.push(v));
  s.onStorage('bosun.u1.person.theme', JSON.stringify({ v: 1, d: 'dark' }));
  s.onStorage('bosun.u2.person.theme', JSON.stringify({ v: 1, d: 'light' })); // someone else's
  s.onStorage('bosun.u1.person.theme', JSON.stringify({ v: 1, d: 'dark' })); // no change
  s.onStorage('bosun.u1.person.nonsense', '1');
  assert.deepEqual(seen, [undefined, 'dark']);
});

test("reset interface clears this user's device state only, and later writes do not bring it back", async () => {
  const { backend, mk } = make();
  const s = mk();
  await s.bind(1, new FakeServer());
  s.device.set('workspace', { version: 1 });
  s.device.set('recent', ['x']);
  s.person.set('theme', 'dark');
  backend.setItem('bosun.u2.recent.v2', '["y"]');
  s.resetDevice();
  assert.equal(s.device.set('workspace', { version: 1 }), false);
  assert.equal(s.device.get('workspace'), undefined);
  assert.equal(s.device.get('recent'), undefined);
  assert.equal(backend.getItem('bosun.u2.recent.v2'), '["y"]');
  assert.equal(s.person.get('theme'), 'dark');
});

test('oversized values are kept locally and not sent', async () => {
  const { logs, mk } = make();
  const s = mk();
  const srv = new FakeServer();
  await s.bind(1, srv);
  s.person.set('bindings', 'x'.repeat(20_000));
  await s.flush();
  assert.equal(srv.puts.length, 0);
  assert.ok(logs.some((l) => l.includes('too large')));
});
