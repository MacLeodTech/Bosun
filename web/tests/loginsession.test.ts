// The session a scan or crawl form builds for a typed login.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loginSession } from '../src/lib/loginsession.ts';

test('a plain login has no prefetch', () => {
  const s = loginSession(' http://h/login ', 'user=a&pass=b');
  assert.deepEqual(s, { login: { url: 'http://h/login', body: 'user=a&pass=b' }, capture: { kind: 'cookies' } });
});

test('a token page and a pattern together add a prefetch; one alone does not', () => {
  const s = loginSession('http://h/login', 'token={{token|url}}', ' http://h/login ', 'value="([^"]+)"');
  assert.deepEqual(s.prefetch, { request: { url: 'http://h/login' }, pattern: 'value="([^"]+)"' });
  assert.equal(loginSession('http://h/login', 'x', 'http://h/login', '').prefetch, undefined);
  assert.equal(loginSession('http://h/login', 'x', '', 'p').prefetch, undefined);
});
