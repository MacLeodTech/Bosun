// The rail layout: defaults, reading a stored layout over them, and the edits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as m from '../src/lib/railmodel.ts';

const catalog: m.CatalogEntry[] = [
  { id: 'a', group: 'capture' }, { id: 'b', group: 'capture' }, { id: 'c', group: 'test' },
  { id: 'd', group: 'scan' }, { id: 'e', group: 'project' }, { id: 'projects', group: 'bottom' },
];
const def = m.defaultLayout(catalog);

test('defaults: four groups in order, bottom panels left out', () => {
  assert.deepEqual(def.groups.map((g) => g.id), ['capture', 'test', 'scan', 'project']);
  assert.deepEqual(def.groups[0]!.items, ['a', 'b']);
  assert.ok(!def.groups.some((g) => g.items.includes('projects')));
});

test('a stored layout is read over the defaults: unknown dropped, new ones appended (to the first group when their own is gone), bad shapes ignored', () => {
  const stored = { v: 1, groups: [{ id: 'capture', title: 'Capture', items: ['b', 'zzz', 'b'] }, { id: 'x1', title: ' Mine ', items: ['d'] }], pinned: ['d', 'q', 'd'], hidden: ['a', 7], hiddenGroups: ['nope', 'x1'] };
  const l = m.validateLayout(stored, catalog);
  assert.deepEqual(l.groups.map((g) => [g.id, g.title, g.items]), [['capture', 'Capture', ['b', 'a', 'c', 'e']], ['x1', 'Mine', ['d']]]);
  assert.deepEqual(l.pinned, ['d']);
  assert.deepEqual(l.hidden, ['a']);
  assert.deepEqual(l.hiddenGroups, ['x1']);
});

test('wrong version or shape gives the defaults', () => {
  assert.deepEqual(m.validateLayout({ v: 2, groups: [] }, catalog), def);
  assert.deepEqual(m.validateLayout('x', catalog), def);
  assert.deepEqual(m.validateLayout({ v: 1, groups: 'x' }, catalog), def);
});

test('moves: drag target, keyboard nudge across a group edge, and no change at the ends', () => {
  let l = m.moveItem(def, 'e', 'capture', 1);
  assert.deepEqual(l.groups[0]!.items, ['a', 'e', 'b']);
  assert.deepEqual(l.groups[3]!.items, []);
  l = m.nudgeItem(def, 'b', 1);
  assert.deepEqual(l.groups[1]!.items, ['b', 'c']);
  assert.equal(m.nudgeItem(def, 'a', -1), def);
  assert.equal(m.nudgeItem(def, 'e', 1), def);
});

test('pin, hide, and what the rail shows', () => {
  let l = m.togglePin(def, 'c');
  l = m.toggleHidden(l, 'a');
  l = m.toggleGroupHidden(l, 'scan');
  assert.deepEqual(m.visibleSections(l).map((s) => [s.id, s.items]), [['pinned', ['c']], ['capture', ['b']], ['project', ['e']]]);
  assert.deepEqual(m.togglePin(l, 'c').pinned, []);
});

test('groups: add, rename, move, remove returns panels home', () => {
  let l = m.addGroup(def, '  Extra ');
  const id = l.groups[4]!.id;
  assert.equal(l.groups[4]!.title, 'Extra');
  assert.equal(m.addGroup(def, '   '), def);
  l = m.moveItem(l, 'a', id, 0);
  l = m.renameGroup(l, id, 'Mine');
  l = m.moveGroup(l, id, -1);
  assert.equal(l.groups[3]!.id, id);
  l = m.removeGroup(l, id, catalog);
  assert.equal(l.groups.length, 4);
  assert.ok(l.groups[0]!.items.includes('a'));
});
