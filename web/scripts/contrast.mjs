// Fails when a text token is below 4.5:1 against the surfaces it is drawn on, in every theme.
// Reads web/src/tokens.css (one block per theme), so there is nothing to keep in step by hand.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const css = readFileSync(fileURLToPath(new URL('../src/tokens.css', import.meta.url)), 'utf8');

function block(selectorStart) {
  const i = css.indexOf(selectorStart);
  if (i < 0) throw new Error(`tokens.css: no block starting ${selectorStart}`);
  const body = css.slice(css.indexOf('{', i) + 1, css.indexOf('}', i));
  const out = {};
  for (const m of body.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[m[1]] = m[2];
  return out;
}

// Every `:root[data-theme='x']` block is a theme; adding one to tokens.css adds it here.
const names = [...css.matchAll(/:root\[data-theme='([\w-]+)'\]\s*\{/g)].map((m) => m[1]);
if (names.length < 3) throw new Error(`tokens.css: expected at least three themes, found ${names.join(', ')}`);
const themes = Object.fromEntries(names.map((n) => [n, block(`:root[data-theme='${n}'] {`)]));
// Body text in the higher-contrast theme is held to AAA.
const strict = { 'dark-hc': ['text-1', 'text-2', 'accent'] };

const lum = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r, g, b] = c.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

const surfaces = ['surface-0', 'surface-1', 'surface-2', 'surface-sel'];
const text = ['text-1', 'text-2', 'accent', 'ok', 'info', 'warn', 'bad',
  'm-get', 'm-post', 'm-put', 'm-patch', 'm-delete', 'm-other',
  'st-2xx', 'st-3xx', 'st-4xx', 'st-5xx', 'st-err',
  'sx-key', 'sx-string', 'sx-number', 'sx-bool', 'sx-punct', 'sx-hname', 'sx-hvalue', 'sx-tag', 'sx-attr', 'sx-comment'];
// Diff backgrounds carry text too: the body text on all four, and the (dimmer) gutter text on the two line shades.
const diffBg = ['df-add-bg', 'df-del-bg', 'df-add-word', 'df-del-word'];
const pairs = [
  ...text.flatMap((t) => surfaces.map((s) => [t, s])),
  ['on-accent', 'accent'],
  ...diffBg.map((b) => ['text-1', b]),
  ...['df-add-bg', 'df-del-bg'].map((b) => ['text-2', b]),
];

let failed = 0;
for (const [name, t] of Object.entries(themes)) {
  for (const [fg, bg] of pairs) {
    if (!t[fg] || !t[bg]) throw new Error(`${name}: token --${fg} or --${bg} missing`);
    const r = ratio(t[fg], t[bg]);
    const need = strict[name]?.includes(fg) && surfaces.includes(bg) ? 7 : 4.5;
    if (r < need) {
      failed++;
      console.error(`${name}: --${fg} on --${bg} is ${r.toFixed(2)}:1 (needs ${need})`);
    }
  }
}
// Non-text: the focus ring and the strong border must be visible on every surface (3:1).
for (const [name, t] of Object.entries(themes)) {
  for (const s of surfaces) {
    for (const tok of ['focus-ring', 'border-strong']) {
      if (tok === 'border-strong' && name !== 'dark-hc') continue;
      const r = ratio(t[tok], t[s]);
      if (r < 3) {
        failed++;
        console.error(`${name}: --${tok} on --${s} is ${r.toFixed(2)}:1 (needs 3)`);
      }
    }
  }
}
if (failed) {
  console.error(`${failed} contrast failure(s)`);
  process.exit(1);
}
console.log(`contrast ok (${names.join(', ')})`);
