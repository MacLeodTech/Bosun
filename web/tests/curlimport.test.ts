import { test } from 'node:test';
import assert from 'node:assert/strict';
import { draftToTab } from '../src/lib/curlimport.ts';

test('a draft becomes tab fields, with a Host header and the body bytes', () => {
  const t = draftToTab({ method: 'POST', url: 'http://u:p@example.com:8080/a?b=1#f', headers: [['Content-Type', 'application/json'], ['host', 'x']], body_base64: btoa('{"a":1}') })!;
  assert.equal(t.scheme, 'http');
  assert.equal(t.host, 'example.com');
  assert.equal(t.port, 8080);
  assert.equal(t.request, 'POST /a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\nContent-Type: application/json\r\n\r\n{"a":1}');
  assert.equal(t.updateLength, true);
});
test('defaults and refusals', () => {
  const t = draftToTab({ method: 'GET', url: 'https://example.com', headers: [], body_base64: '' })!;
  assert.equal(t.port, 443);
  assert.equal(t.request, 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n');
  assert.equal(draftToTab({ method: 'GET', url: 'ftp://x/', headers: [], body_base64: '' }), null);
  assert.equal(draftToTab({ method: 'GET', url: 'http://x:99999/', headers: [], body_base64: '' }), null);
});
