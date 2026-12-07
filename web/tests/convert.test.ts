import { test } from 'node:test';
import assert from 'node:assert/strict';
import { convertBody, convertRequest, detectFormat } from '../src/lib/convert.ts';

const body = (r: ReturnType<typeof convertBody>) => (r.ok ? r.body : `ERR ${r.reason}`);

test('form to JSON and back', () => {
  assert.equal(body(convertBody('a=1&b=x+y%21&a=2', 'form', 'json')), '{\n  "a": [\n    "1",\n    "2"\n  ],\n  "b": "x y!"\n}');
  assert.equal(body(convertBody('{"a":"1","b":"x y!","c":2,"d":null,"e":["p","q"]}', 'json', 'form')), 'a=1&b=x+y%21&c=2&d=&e=p&e=q');
});
test('JSON to XML and XML to JSON', () => {
  const x = body(convertBody('{"a":"<1>","b":"x"}', 'json', 'xml'));
  assert.equal(x, '<?xml version="1.0" encoding="UTF-8"?>\n<root>\n  <a>&lt;1&gt;</a>\n  <b>x</b>\n</root>');
  assert.equal(body(convertBody(x, 'xml', 'json')), '{\n  "a": "<1>",\n  "b": "x"\n}');
});
test('anything that would lose information is refused', () => {
  assert.match(body(convertBody('{"a":{"b":1}}', 'json', 'form')), /^ERR .*nested/);
  assert.match(body(convertBody('[1]', 'json', 'form')), /^ERR/);
  assert.match(body(convertBody('<r a="1"><x>1</x></r>', 'xml', 'json')), /^ERR/);
  assert.match(body(convertBody('<r><x><y>1</y></x></r>', 'xml', 'json')), /^ERR/);
  assert.match(body(convertBody('<r><x>&foo;</x></r>', 'xml', 'json')), /^ERR/);
  assert.match(body(convertBody('a=%zz', 'form', 'json')), /^ERR/);
  assert.match(body(convertBody('{"1a":"x"}', 'json', 'xml')), /^ERR .*element name/);
  assert.match(body(convertBody('{"a":1', 'json', 'form')), /^ERR/);
});
test('a whole request: Content-Type is set, line endings and the rest of the head are kept', () => {
  const r = convertRequest('POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2', 'json');
  assert.ok(r.ok);
  assert.equal(r.text, 'POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\n  "a": "1",\n  "b": "2"\n}');
  const r2 = convertRequest('POST /x HTTP/1.1\nHost: h\n\n{"a":"1"}', 'form');
  assert.ok(r2.ok);
  assert.equal(r2.text, 'POST /x HTTP/1.1\nHost: h\nContent-Type: application/x-www-form-urlencoded\n\na=1');
  assert.equal(convertRequest('GET / HTTP/1.1\r\nHost: h\r\n\r\n', 'json').ok, false);
  assert.equal(detectFormat(null, 'hello'), null);
});
