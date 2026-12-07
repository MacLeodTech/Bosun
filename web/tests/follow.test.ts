// The row under the pointer never moves while traffic arrives: followed, held (paused or scrolled away) and sorted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mayFollow, type FollowState } from '../src/lib/follow.ts';

const live: FollowState = { paused: false, hovering: false, atTop: true, sorted: false };

test('a live list at the top follows', () => assert.equal(mayFollow(live), true));
test('the pointer over the list stops following', () => assert.equal(mayFollow({ ...live, hovering: true }), false));
test('a paused list holds', () => assert.equal(mayFollow({ ...live, paused: true }), false));
test('a list scrolled away from the newest end holds, and resumes when scrolled back', () => {
  assert.equal(mayFollow({ ...live, atTop: false }), false);
  assert.equal(mayFollow({ ...live, atTop: true }), true);
});
test('a sorted list never follows, whatever else is true', () => {
  assert.equal(mayFollow({ ...live, sorted: true }), false);
  assert.equal(mayFollow({ paused: false, hovering: false, atTop: true, sorted: true }), false);
});

// A steady stream: rows shown only change at a moment mayFollow allows, so a pointer-held list never shifts.
test('steady traffic never changes the shown rows while the pointer is on the list or the list is sorted', () => {
  for (const state of [{ ...live, hovering: true }, { ...live, sorted: true }, { ...live, paused: true }]) {
    let shown = 0;
    let held = 0;
    for (let i = 0; i < 1000; i++) {
      held++;
      if (mayFollow(state)) { shown += held; held = 0; }
    }
    assert.equal(shown, 0);
    assert.equal(held, 1000);
  }
});
