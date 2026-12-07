import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyParams, parseTarget, reconcile, requestLine, serialiseTarget, splitParam, joinParam, withTarget } from '../src/lib/params.ts';

const rt = (s: string) => serialiseTarget(parseTarget(s));

test('round trip keeps every byte of awkward queries', () => {
  for (const s of [
    '/', '/a', '/a?', '/a?x', '/a?x=', '/a?=v', '/a?a=1&a=2&a=1', '/a?a&&b', '/a?a=1&', '/a?&a', '/a?q=a+b&r=a%20b',
    '/a?x=%zz&y=%2', '/a?x=%2f%2F', '/a?x=é&y=\u0000', '/a?x=1#frag?y=2', '/a#f', '/a?x=1?y=2', '/a?x==&=',
    'http://h:1/p?a=b', '*', '/a?%', '/a;b?c',
  ]) assert.equal(rt(s), s, s);
});

test('property: parse then serialise returns the input, over many seeded strings', () => {
  let seed = 123456789;
  const rnd = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32);
  const alphabet = ['a', 'B', '0', '=', '&', '&', '=', '%', '+', '?', '#', '/', '%20', '%zz', '%2', ' ', 'é', ';', '.', '[', ']', '\u{1F600}'];
  for (let n = 0; n < 5000; n++) {
    let s = '';
    const len = Math.floor(rnd() * 24);
    for (let i = 0; i < len; i++) s += alphabet[Math.floor(rnd() * alphabet.length)];
    assert.equal(rt(s), s, JSON.stringify(s));
  }
});

test('editing one parameter changes only that piece', () => {
  const target = '/a?x=1&y=a+b&x=%zz&&z';
  const p = parseTarget(target);
  p.params[0]!.raw = joinParam('x', '2');
  assert.equal(serialiseTarget(p), '/a?x=2&y=a+b&x=%zz&&z');
  assert.deepEqual(splitParam('a=b=c'), { name: 'a', value: 'b=c' });
  assert.deepEqual(splitParam('a'), { name: 'a', value: null });
});

test('a disabled parameter leaves the URL and comes back unchanged', () => {
  const p = parseTarget('/a?x=1&y=a+b&x=2');
  p.params[1]!.enabled = false;
  assert.equal(serialiseTarget(p), '/a?x=1&x=2');
  p.params[1]!.enabled = true;
  assert.equal(serialiseTarget(p), '/a?x=1&y=a+b&x=2');
  for (const q of p.params) q.enabled = false;
  assert.equal(serialiseTarget(p), '/a');
});

test('the request line: the target is replaced and nothing else is touched', () => {
  const req = 'POST /a?x=1 HTTP/1.1\r\nHost: h\r\n\r\nbody?x=1';
  assert.equal(requestLine(req)!.target, '/a?x=1');
  assert.equal(withTarget(req, '/b'), 'POST /b HTTP/1.1\r\nHost: h\r\n\r\nbody?x=1');
  assert.equal(requestLine('garbage'), null);
  assert.equal(requestLine('GET / '), null);
  assert.equal(withTarget('garbage', '/x'), 'garbage');
  assert.equal(requestLine('GET /a?x=1\nHost: h'), null, 'no version on the line');
});

test('state: disabled parameters survive edits, and a hand edit of the line reads the list again', () => {
  let req = 'GET /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\n\r\n';
  let r = reconcile(req, undefined)!;
  const params = r.params.map((p) => ({ ...p }));
  params[0]!.enabled = false;
  const a = applyParams(req, r.target, params)!;
  assert.equal(a.request, 'GET /a?y=2 HTTP/1.1\r\nHost: h\r\n\r\n');
  r = reconcile(a.request, a.state)!;
  assert.equal(r.params.length, 2, 'the disabled one is still listed');
  assert.equal(r.params[0]!.enabled, false);
  req = a.request.replace('/a?y=2', '/a?z=3');
  r = reconcile(req, a.state)!;
  assert.deepEqual(r.params, [{ raw: 'z=3', enabled: true }]);
});
