// The pure parts of Phase 3: the filter query, shortcut matching and conflict report, fuzzy scoring, cURL.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_QUERY, matchesFlow, parseQuery, removeChip, withTerm, withText } from '../src/lib/query.ts';
import { canonical, conflicts, eventToSpec, format, hasModifier, isEditable, isReserved, matches, mayFire, parseKeys, reservedFor, validateBindings } from '../src/lib/shortcuts.ts';
import { flowLabel, rankFlows, switcherQueries } from '../src/lib/switcher.ts';
import { fuzzy } from '../src/lib/fuzzy.ts';

function rng(seed: number) {
  let s = seed >>> 0;
  return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32);
}

// ---- query

test('every kind of term lands in the structured filter', () => {
  const p = parseQuery('host:Example.com method:get,post status:400-499 scope:in -ext:PNG,css login "two words"');
  assert.deepEqual(p.errors, []);
  assert.equal(p.filter.host, 'example.com');
  assert.equal(p.filter.methods, 'GET,POST');
  assert.equal(p.filter.statusMin, 400);
  assert.equal(p.filter.statusMax, 499);
  assert.equal(p.filter.inScopeOnly, true);
  assert.equal(p.filter.hideExt, 'png,css');
  assert.equal(p.filter.text, 'login two words');
  assert.equal(p.chips.length, 7);
});

test('status forms', () => {
  const s = (v: string) => { const f = parseQuery(`status:${v}`).filter; return [f.statusMin, f.statusMax]; };
  assert.deepEqual(s('404'), [404, 404]);
  assert.deepEqual(s('4xx'), [400, 499]);
  assert.deepEqual(s('>=500'), [500, undefined]);
  assert.deepEqual(s('>500'), [501, undefined]);
  assert.deepEqual(s('<400'), [undefined, 399]);
  assert.deepEqual(s('<=400'), [undefined, 400]);
  assert.equal(parseQuery('status:abc').errors.length, 1);
  assert.equal(parseQuery('status:500-400').errors.length, 1);
});

test('bad terms are reported, not thrown, and unknown keys are plain text', () => {
  assert.equal(parseQuery('scope:out').errors.length, 0);
  assert.equal(parseQuery('scope:out').filter.serverOnly, true);
  assert.equal(parseQuery('ext:png').errors.length, 1);
  assert.equal(parseQuery('-host:x').errors.length, 1);
  assert.equal(parseQuery('method:').errors.length, 1);
  assert.equal(parseQuery('method:"G E T"').errors.length, 1);
  const p = parseQuery('foo:bar');
  assert.equal(p.filter.text, 'foo:bar');
  assert.deepEqual(p.errors, []);
});

test('terms only the server knows keep the live tail from matching on this side', () => {
  for (const q of ['tag:x', 'a or b', 'not a', '(a b)', '-(a)', 'header:x=y', 'size:>1k', 'since:1h']) {
    const p = parseQuery(q);
    assert.equal(p.filter.serverOnly, true, q);
  }
  for (const q of ['host:a.com', 'login', 'order status', DEFAULT_QUERY]) assert.equal(parseQuery(q).filter.serverOnly, false, q);
  // Such a term is never taken for free text, so replacing the text leaves it alone.
  assert.equal(withText('tag:x login', 'other'), 'tag:x other');
});

test('the default query hides the usual static extensions', () => {
  const f = parseQuery(DEFAULT_QUERY).filter;
  assert.ok(f.hideExt.split(',').includes('woff2'));
  assert.equal(f.text, '');
});

test('removing a chip and setting terms', () => {
  const q = 'host:a.com status:4xx login';
  const p = parseQuery(q);
  assert.equal(removeChip(q, p.chips[0]!), 'status:4xx login');
  assert.equal(removeChip(q, p.chips[2]!), 'host:a.com status:4xx');
  assert.equal(withTerm(q, 'host', 'b.com'), 'status:4xx login host:b.com');
  assert.equal(withTerm('', 'status', '404'), 'status:404');
  assert.equal(withText(q, 'X-Test: yes'), 'host:a.com status:4xx "X-Test: yes"');
  assert.equal(withText('login', ''), '');
  assert.equal(parseQuery(withText('', 'a b')).filter.text, 'a b');
});

test('parseQuery is total on random input', () => {
  const alphabet = ['host:', 'status:', '-ext:', '"', ' ', 'a', '4xx', ',', '-', ':', '>=', '5', 'scope:in', 'm:', '\\', '\n'];
  for (let seed = 1; seed <= 400; seed++) {
    const r = rng(seed);
    let q = '';
    for (let i = 0; i < Math.floor(r() * 30); i++) q += alphabet[Math.floor(r() * alphabet.length)];
    const p = parseQuery(q);
    for (const c of p.chips) assert.ok(c.start >= 0 && c.end <= q.length && c.start < c.end, `chip range ${seed}`);
    removeChip(q, p.chips[0] ?? { key: 'text', label: '', start: 0, end: 0 });
  }
});

test('matchesFlow applies the structured filter', () => {
  const f = parseQuery('host:ex method:GET status:2xx scope:in -ext:png').filter;
  const base = { host: 'www.example.com', method: 'GET', status: 200, in_scope: true, path: '/a.js?x=1' };
  assert.ok(matchesFlow(f, base));
  assert.ok(!matchesFlow(f, { ...base, host: 'other.org' }));
  assert.ok(!matchesFlow(f, { ...base, method: 'POST' }));
  assert.ok(!matchesFlow(f, { ...base, status: 404 }));
  assert.ok(!matchesFlow(f, { ...base, in_scope: false }));
  assert.ok(!matchesFlow(f, { ...base, path: '/logo.png?v=2' }));
});

// ---- shortcuts

test('parseKeys and matches', () => {
  const k = parseKeys('Ctrl+Shift+S')!;
  assert.deepEqual(k, { ctrl: true, shift: true, alt: false, key: 's' });
  const ev = (o: object) => ({ key: '', code: '', ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, ...o });
  assert.ok(matches(ev({ key: 'S', ctrlKey: true, shiftKey: true }), k));
  assert.ok(matches(ev({ key: 's', metaKey: true, shiftKey: true }), k), 'Cmd counts as Ctrl');
  assert.ok(!matches(ev({ key: 's', ctrlKey: true }), k), 'Shift must match');
  assert.ok(!matches(ev({ key: 's', ctrlKey: true, shiftKey: true, altKey: true }), k), 'extra modifier');
  const digit = parseKeys('Alt+1')!;
  assert.ok(matches(ev({ key: '¡', code: 'Digit1', altKey: true }), digit), 'a digit matches by physical key');
  assert.equal(parseKeys('Ctrl+'), null);
  assert.equal(parseKeys('Hyper+K'), null);
  assert.deepEqual(parseKeys('Ctrl+\\'), { ctrl: true, shift: false, alt: false, key: '\\' });
  assert.equal(canonical(parseKeys('shift+ctrl+K')!), 'ctrl+shift+k');
  assert.equal(format('Alt+Shift+ArrowLeft'), 'Alt+Shift+←');
});

test('the conflict report finds duplicates, browser-reserved keys and unreadable specs', () => {
  const c = conflicts([
    { id: 'a', keys: 'Ctrl+K' }, { id: 'b', keys: 'ctrl+k' }, { id: 'c', keys: 'Ctrl+Shift+I' }, { id: 'd', keys: 'Ctrl+R' }, { id: 'e', keys: 'Bogus+X' }, { id: 'f', keys: 'F5' },
  ], 'other');
  assert.deepEqual(c.browserOnly.map((r) => r.id), ['d'], 'Ctrl+R is warned about, not refused');
  assert.deepEqual(c.duplicates, [{ keys: 'ctrl+k', ids: ['a', 'b'] }]);
  assert.deepEqual(c.reserved.map((r) => r.id).sort(), ['c', 'f']);
  assert.deepEqual(c.invalid, [{ id: 'e', keys: 'Bogus+X' }]);
});

// ---- fuzzy

test('fuzzy: order is required, substrings win, word starts help', () => {
  assert.equal(fuzzy('zq', 'HTTP history'), null);
  assert.equal(fuzzy('hy', 'history')?.idx.length, 2);
  const sub = fuzzy('hist', 'Open HTTP history')!;
  const scattered = fuzzy('hist', 'He is struck')!;
  assert.ok(sub.score > scattered.score);
  const start = fuzzy('rep', 'Repeater')!;
  const mid = fuzzy('rep', 'Prepare')!;
  assert.ok(start.score > mid.score);
  assert.deepEqual(fuzzy('', 'anything'), { score: 0, idx: [] });
  assert.deepEqual(fuzzy('ope', 'Open')!.idx, [0, 1, 2]);
});

test('fuzzy never throws and its indices are in range and increasing', () => {
  const r = rng(99);
  const chars = 'abc de-/#@ éX';
  for (let i = 0; i < 500; i++) {
    const mk = (n: number) => Array.from({ length: n }, () => chars[Math.floor(r() * chars.length)]).join('');
    const text = mk(Math.floor(r() * 30));
    const m = fuzzy(mk(Math.floor(r() * 5)), text);
    if (m) {
      assert.ok(m.idx.every((x, k) => x >= 0 && x < text.length && (k === 0 || x > m.idx[k - 1]!)));
    }
  }
});

// ---- deep links

import { buildHash, parseHash } from '../src/lib/deeplink.ts';

test('deep links: panel and request, and nothing else', () => {
  const isPanel = (p: string) => ['history', 'repeater'].includes(p);
  assert.deepEqual(parseHash('#history?flow=1234', isPanel), { panel: 'history', flow: 1234, section: null });
  assert.deepEqual(parseHash('#repeater', isPanel), { panel: 'repeater', flow: null, section: null });
  assert.deepEqual(parseHash('#setup=abc', isPanel), { panel: null, flow: null, section: null });
  assert.deepEqual(parseHash('#history?flow=abc', isPanel), { panel: 'history', flow: null, section: null });
  assert.deepEqual(parseHash('#history?flow=12&x=1', isPanel), { panel: 'history', flow: null, section: null });
  assert.deepEqual(parseHash('#nope?flow=1', isPanel), { panel: null, flow: null, section: null });
  assert.deepEqual(parseHash('', isPanel), { panel: null, flow: null, section: null });
  assert.equal(buildHash('history', 5), '#history?flow=5');
  assert.equal(buildHash('repeater', null), '#repeater');
  assert.deepEqual(parseHash(buildHash('history', 99), isPanel), { panel: 'history', flow: 99, section: null });
});

// ---- pop-out windows

import { idFromKey, isWindowId, parseMsg, parsePopout, popoutHash, windowKey } from '../src/lib/popout.ts';

test('pop-out addresses, keys and ids', () => {
  assert.equal(parsePopout('#/popout/abc123def'), 'abc123def');
  assert.equal(parsePopout(popoutHash('Ab-_9xyz')), 'Ab-_9xyz');
  for (const bad of ['#/popout/', '#/popout/ab', '#/popout/a b c d', '#/popout/../x', '#history', '', '#/popout/abcd/extra', '#/popout/abcd?x=1']) assert.equal(parsePopout(bad), null, bad);
  assert.equal(isWindowId('abcd'), true);
  assert.equal(isWindowId('abc'), false);
  assert.equal(isWindowId('x'.repeat(41)), false);
  assert.equal(isWindowId(5), false);
  assert.equal(idFromKey(windowKey('abc12345')), 'abc12345');
  assert.equal(idFromKey('bosun.workspace.v1'), null);
  assert.equal(idFromKey('bosun.window.ab.v1'), null);
});

test('only well-formed messages get through, and they carry ids only', () => {
  const ok = parseMsg({ type: 'select', from: 'abcd1234', selected: [1, 2], selectedId: 2, openId: null });
  assert.deepEqual(ok, { type: 'select', from: 'abcd1234', selected: [1, 2], selectedId: 2, openId: null });
  assert.deepEqual(parseMsg({ type: 'alive', id: 'abcd1234' }), { type: 'alive', id: 'abcd1234' });
  assert.deepEqual(parseMsg({ type: 'return', id: 'abcd1234', extra: '<script>' }), { type: 'return', id: 'abcd1234' });
  for (const bad of [null, 5, 'x', [], {}, { type: 'select' }, { type: 'select', from: 'abcd1234', selected: [1.5], selectedId: null, openId: null },
    { type: 'select', from: 'abcd1234', selected: [-1], selectedId: null, openId: null }, { type: 'select', from: 'abcd1234', selected: [1], selectedId: 'x', openId: null },
    { type: 'select', from: 'abcd1234', selected: new Array(6000).fill(1), selectedId: null, openId: null }, { type: 'alive', id: 'no' }, { type: 'other', id: 'abcd1234' }]) {
    assert.equal(parseMsg(bad), null, JSON.stringify(bad)?.slice(0, 60));
  }
});

// ---- the query bar

import { applyCompletion, byteToIndex, complete, MAX_PAST, remember } from '../src/lib/querybar.ts';

test('keys complete from a prefix, and values after the colon', () => {
  const c = complete('host:a he', 9);
  assert.deepEqual(c.items.map((i) => i.insert), ['header:']);
  assert.equal(applyCompletion('host:a he', c, c.items[0]!).line, 'host:a header:');
  const m = complete('method:GET,PO', 13);
  assert.deepEqual(m.items.map((i) => i.insert), ['POST']);
  assert.equal(applyCompletion('method:GET,PO', m, m.items[0]!).line, 'method:GET,POST');
  assert.deepEqual(complete('-sta', 4).items.map((i) => i.insert), ['status:']);
  assert.deepEqual(complete('(sco', 4).items.map((i) => i.insert), ['scope:']);
});

test('nothing is offered inside quotes, after a full word or for free-form keys', () => {
  assert.deepEqual(complete('"host', 5).items, []);
  assert.deepEqual(complete('host', 4).items, []);
  assert.deepEqual(complete('tag:x', 5).items, []);
  assert.deepEqual(complete('', 0).items, []);
  assert.deepEqual(complete('login ', 6).items, []);
});

test('completion never throws and stays inside the line', () => {
  const r = rng(7);
  const chars = ' abcdefmhst:,-("é\u{1f600}';
  for (let n = 0; n < 2000; n++) {
    const line = Array.from({ length: Math.floor(r() * 20) }, () => chars[Math.floor(r() * chars.length)]!).join('');
    const caret = Math.floor(r() * (line.length + 3)) - 1;
    const c = complete(line, caret);
    assert.ok(c.from >= 0 && c.from <= c.to && c.to <= line.length, `${JSON.stringify(line)} ${caret}`);
    for (const s of c.items) applyCompletion(line, c, s);
  }
});

test('past queries: newest first, no repeats, capped, blanks dropped', () => {
  let p: string[] = [];
  for (let i = 0; i < 40; i++) p = remember(p, `q${i}`);
  assert.equal(p.length, MAX_PAST);
  assert.equal(p[0], 'q39');
  p = remember(p, 'q30');
  assert.equal(p[0], 'q30');
  assert.equal(p.filter((x) => x === 'q30').length, 1);
  assert.equal(remember(p, '   '), p);
});

test('server byte offsets map to string positions', () => {
  const s = 'aé\u{1f600}b';
  assert.equal(byteToIndex(s, 0), 0);
  assert.equal(byteToIndex(s, 1), 1);
  assert.equal(byteToIndex(s, 3), 2);
  assert.equal(byteToIndex(s, 7), 4);
  assert.equal(byteToIndex(s, 99), s.length);
});

// ---- the History table

import { COLS, DEFAULT_COLS, HL_COLORS, highlightOf, nextSort, normalizeCols, plainTags, template } from '../src/lib/histcols.ts';

test('a stored column list is made safe: known, unique, in table order, path kept', () => {
  assert.deepEqual(normalizeCols(undefined), DEFAULT_COLS);
  assert.deepEqual(normalizeCols([]), DEFAULT_COLS);
  assert.deepEqual(normalizeCols('x'), DEFAULT_COLS);
  assert.deepEqual(normalizeCols(['time', 'host', 'host', 'nope', 7]), ['host', 'path', 'time']);
  assert.deepEqual(normalizeCols(['tags']), ['path', 'tags']);
  const r = rng(3);
  for (let n = 0; n < 500; n++) {
    const pool = [...COLS.map((c) => c.key), 'zzz', 5, null];
    const got = normalizeCols(Array.from({ length: Math.floor(r() * 8) }, () => pool[Math.floor(r() * pool.length)]));
    assert.ok(got.includes('path'));
    assert.equal(new Set(got).size, got.length);
  }
  assert.ok(template(['id', 'path']).includes('minmax(8rem, 1fr)'));
});

test('highlights are reserved tags and stay out of the editable tag list', () => {
  assert.equal(highlightOf(['x', 'hl:Red']), 'red');
  assert.equal(highlightOf(['hl:pink']), null);
  assert.equal(highlightOf(undefined), null);
  assert.deepEqual(plainTags(['a', 'hl:red', 'HL:blue', 'b']), ['a', 'b']);
  assert.equal(HL_COLORS.length, 6);
});

test('clicking a header: descending, ascending, then back to the id order', () => {
  let s = { key: 'id' as const, asc: false } as { key: import('../src/lib/histcols.ts').SortKey; asc: boolean };
  s = nextSort(s, 'status');
  assert.deepEqual(s, { key: 'status', asc: false });
  s = nextSort(s, 'status');
  assert.deepEqual(s, { key: 'status', asc: true });
  s = nextSort(s, 'status');
  assert.deepEqual(s, { key: 'id', asc: false });
  s = nextSort(s, 'id');
  assert.deepEqual(s, { key: 'id', asc: true });
  s = nextSort(s, 'host');
  assert.deepEqual(s, { key: 'host', asc: false });
  s = nextSort(s, 'path');
  assert.deepEqual(s, { key: 'path', asc: false });
});

// ---- UI-4: platforms, editors, bindings, the switcher

const kev = (o: object) => ({ key: '', code: '', ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, ...o });

test('reserved keys differ per platform; browser-only ones warn', () => {
  assert.equal(reservedFor('ctrl+h', 'mac')?.severity, 'blocked', 'Cmd+H hides the app on a Mac');
  assert.equal(reservedFor('ctrl+h', 'other')?.severity, 'browser', 'Ctrl+H is browser history elsewhere');
  for (const k of ['ctrl+m', 'ctrl+q', 'ctrl+,']) assert.equal(reservedFor(k, 'mac')?.severity, 'blocked', k);
  assert.equal(reservedFor('ctrl+m', 'other'), null);
  for (const k of ['ctrl+p', 'ctrl+s', 'ctrl+f', 'ctrl+d', 'ctrl+h', 'ctrl+r']) assert.equal(reservedFor(k, 'other')?.severity, 'browser', k);
  assert.equal(reservedFor('ctrl+t', 'other')?.severity, 'blocked');
  assert.equal(reservedFor('ctrl+k', 'other'), null, 'the palette key is free');
  assert.equal(reservedFor('alt+p', 'mac'), null);
  assert.ok(isReserved('Ctrl+P', 'other'));
  const c = conflicts([{ id: 'x', keys: 'Cmd+H' }], 'mac');
  assert.equal(c.reserved.length, 1);
  assert.equal(conflicts([{ id: 'x', keys: 'Cmd+H' }], 'other').reserved.length, 0);
});

test('the default panel keys are not reserved on any platform and do not clash', () => {
  const keys = ['Alt+H', 'Alt+R', 'Alt+I', 'Alt+U', 'Alt+T', 'Alt+S', 'Alt+P', 'Ctrl+K', ...[1, 2, 3, 4, 5, 6, 7, 8, 9].map((n) => `Alt+${n}`)];
  for (const platform of ['mac', 'other'] as const) {
    const c = conflicts(keys.map((k) => ({ id: k, keys: k })), platform);
    assert.deepEqual([c.reserved, c.browserOnly, c.duplicates, c.invalid], [[], [], [], []], platform);
  }
});

test('Alt+letter matches by physical key, for a Mac where Option+H types a dot', () => {
  const k = parseKeys('Alt+H')!;
  assert.ok(matches(kev({ key: '˙', code: 'KeyH', altKey: true }), k));
  assert.ok(!matches(kev({ key: '˙', code: 'KeyJ', altKey: true }), k));
  assert.ok(!matches(kev({ key: 'h', code: 'KeyH' }), k), 'no Alt, no match');
});

test('modifier chords fire anywhere; bare keys only outside editors', () => {
  const node = (tagName: string, extra: object = {}) => ({ tagName, ...extra });
  const input = node('INPUT');
  const cm = node('DIV', { closest: (sel: string) => (sel.includes('.cm-editor') ? {} : null) });
  const plain = node('DIV', { closest: () => null });
  const ce = node('DIV', { isContentEditable: true });
  for (const t of [input, node('TEXTAREA'), node('SELECT'), cm, ce]) assert.ok(isEditable(t));
  assert.ok(!isEditable(plain));
  assert.ok(!isEditable(null));
  const alt = parseKeys('Alt+H')!, ctrl = parseKeys('Ctrl+K')!, bare = parseKeys('J')!, shifted = parseKeys('Shift+F')!, f = parseKeys('F2')!;
  for (const t of [input, cm, ce, plain]) assert.ok(mayFire(alt, t) && mayFire(ctrl, t) && mayFire(f, t));
  for (const t of [input, cm, ce]) assert.ok(!mayFire(bare, t) && !mayFire(shifted, t), 'typing is never hijacked');
  assert.ok(mayFire(bare, plain) && mayFire(shifted, plain));
  assert.ok(!hasModifier(bare) && hasModifier(ctrl));
  // A target whose closest() throws is treated as not editable rather than crashing the key handler.
  assert.ok(!isEditable({ tagName: 'DIV', closest: () => { throw new Error('x'); } }));
});

test('eventToSpec names a key press so that parseKeys reads it back', () => {
  assert.equal(eventToSpec(kev({ key: 'Control', ctrlKey: true })), null);
  assert.equal(eventToSpec(kev({ key: 's', ctrlKey: true, shiftKey: true })), 'Ctrl+Shift+S');
  assert.equal(eventToSpec(kev({ key: '˙', code: 'KeyH', altKey: true })), 'Alt+H');
  assert.equal(eventToSpec(kev({ key: 'ArrowLeft', altKey: true, shiftKey: true })), 'Alt+Shift+ArrowLeft');
  assert.equal(eventToSpec(kev({ key: ' ', ctrlKey: true })), 'Ctrl+Space');
  assert.equal(eventToSpec(kev({ key: '+', ctrlKey: true })), 'Ctrl++');
  assert.equal(eventToSpec(kev({ key: '+' })), null);
  assert.equal(eventToSpec(kev({ key: '\\', metaKey: true })), 'Ctrl+\\');
  for (const o of [{ key: 'k', ctrlKey: true }, { key: 'F5' }, { key: '1', code: 'Digit1', altKey: true }, { key: ',', metaKey: true }, { key: 'Enter', ctrlKey: true }]) {
    const spec = eventToSpec(kev(o))!;
    assert.ok(matches(kev(o), parseKeys(spec)!), spec);
  }
});

test('stored bindings: unknown ids, unreadable specs, bad shapes dropped; [] means unbound', () => {
  const known = (id: string) => id !== 'gone';
  assert.deepEqual(validateBindings(undefined), {});
  assert.deepEqual(validateBindings([1, 2]), {});
  assert.deepEqual(validateBindings('x'), {});
  const v = validateBindings({
    ok: ['Alt+H', 'alt+h', 'Ctrl+K'], gone: ['Alt+X'], bad: ['Bogus+X', 7, null], none: [], notlist: 'Alt+Z', long: ['x'.repeat(100)],
    many: ['A', 'B', 'C', 'D', 'E', 'F'],
  }, known);
  assert.deepEqual(v.ok, ['Alt+H', 'Ctrl+K'], 'duplicates by meaning are dropped');
  assert.ok(!('gone' in v) && !('bad' in v) && !('notlist' in v) && !('long' in v));
  assert.deepEqual(v.none, []);
  assert.equal(v.many!.length, 4);
});

test('switcher queries and ranking', () => {
  assert.deepEqual(switcherQueries(''), ['']);
  assert.deepEqual(switcherQueries('post'), ['method:post']);
  assert.deepEqual(switcherQueries('example.com'), ['"example.com"', 'host:example.com']);
  assert.deepEqual(switcherQueries('POST login "x'), ['method:post "login" "x"', 'method:post host:login']);
  assert.deepEqual(switcherQueries('/api/v1'), ['"/api/v1"']);
  const fl = (id: number, o: object = {}) => ({ id, source: 'proxy', started_ms: 0, scheme: 'https', host: 'a.test', port: 443, method: 'GET', path: '/', http_version: '1.1', request_len: 0, in_scope: true, edited: false, tags: [], ...o }) as never;
  const a = fl(1, { path: '/login' }), b = fl(2, { host: 'b.test', method: 'POST', path: '/x', note: 'password reset flow' }), c = fl(3, { port: 8443, path: '/other' });
  assert.equal(flowLabel(c), 'GET https://a.test:8443/other');
  assert.equal(flowLabel(b), 'POST https://b.test/x password reset flow');
  assert.deepEqual(rankFlows([[a, b], [b, c]], '').map((r) => r.flow.id), [1, 2, 3], 'merged, once each');
  assert.deepEqual(rankFlows([[a, b, c]], 'password').map((r) => r.flow.id), [2], 'the note is searched');
  assert.deepEqual(rankFlows([[a, b, c]], 'b.test post').map((r) => r.flow.id), [2], 'host and method');
  assert.deepEqual(rankFlows([[a, b, c]], 'login').map((r) => r.flow.id), [1]);
  assert.deepEqual(rankFlows([[a, b, c]], 'zzz'), []);
});
