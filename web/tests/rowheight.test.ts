// Run with `npm test`. Rows must be tall enough for their text at every density and font size, and the function
// must be monotonic so a bigger font never gives a shorter row. (The no-overlap check in a real browser is the
// e2e test "appearance: no row overlaps and the header does not clip".)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { lineHeight, rowHeight } from '../src/lib/rowheight.ts';

test('History default stays 22px', () => assert.equal(rowHeight('compact', 13), 22));

test('a row always holds one line of text plus padding, at every density and size', () => {
  for (const d of ['compact', 'comfortable'] as const) {
    let prev = 0;
    for (let fs = 11; fs <= 20; fs++) {
      const h = rowHeight(d, fs);
      assert.ok(Number.isInteger(h));
      assert.ok(h >= lineHeight(fs) + 3, `${d} ${fs}px: ${h} clips a ${lineHeight(fs)}px line`);
      assert.ok(h >= 20);
      assert.ok(h >= prev, 'monotonic in font size');
      prev = h;
    }
  }
  for (let fs = 11; fs <= 20; fs++) assert.ok(rowHeight('comfortable', fs) > rowHeight('compact', fs));
});
