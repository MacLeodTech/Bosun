// The commands that ship with the UI. A tool panel registers its own the same way (`commands.register([...])`), and
// removes them when it goes. Commands that need a panel which does not exist yet (Decoder, Compare) are simply absent.

import { api } from './api';
import { openBrowser } from './browser';
import { openCurlPaste } from './curlpaste.svelte';
import { rail } from './railprefs.svelte';
import { commands, currentCtx, type Command } from './commands.svelte';
import { copyAsCurl, copyMessage, copyRequestAs, copyUrls, deleteFlows, analyseHost, downloadCsrfPoc, exportHar, saveToOrganizer, scopeHosts, sendToComparer, sendToDecoder, sendToIntruder, sendToMatrix, sendToRepeater } from './flowactions';
import { SNIPPETS } from './export';
import { SWITCHER_PREFIX } from './switcher';
import { historyView } from './historyView.svelte';
import { firstRun } from './firstrun.svelte';
import { panels } from './panels';
import { prefs } from './prefs.svelte';
import { session } from './session.svelte';
import { eventTarget, isEditable, isReserved } from './shortcuts';
import { shell } from './shell.svelte';
import { startScan } from './startscan';
import { toasts } from './toasts.svelte';
import { store } from './store';
import { theme } from './theme.svelte';
import { windows } from './windows.svelte';
import { builtinPresets, workspace } from './workspace.svelte';
import type { InterceptSettings } from './types';

/**
 * Direct keys for the main panels. Alt+letter: not in RESERVED, not a browser chord that matters, and a chord with Alt
 * reaches the app even while an editor has focus. All are rebindable in Settings > Shortcuts.
 */
const PANEL_KEYS: Record<string, string> = { history: 'Alt+H', repeater: 'Alt+R', intercept: 'Alt+I', intruder: 'Alt+U', target: 'Alt+T', issues: 'Alt+S' };

/**
 * The request switcher key. Plan decision 3 tried Ctrl+P first; browsers keep it for print (it is in BROWSER_ONLY, and
 * a page that takes it hides Print), so the browser build uses Alt+P. This picks whichever the tables allow, so the
 * answer follows the tables rather than a comment.
 */
export const SWITCHER_KEYS = isReserved('Ctrl+P') ? 'Alt+P' : 'Ctrl+P';

const tester = () => session.can('tester');
const hasFlows = (c: { flows: number[] }) => c.flows.length > 0;

export function registerBuiltins(): () => void {
  const list: Command[] = [];

  // Panels: open one, and Alt+1..9 to go to the nth pane.
  for (const p of panels) {
    list.push({ id: `panel.open.${p.id}`, title: `Open ${p.title}`, group: 'Panels', keys: PANEL_KEYS[p.id], run: () => workspace.open(p.id) });
  }
  for (let n = 1; n <= 9; n++) {
    list.push({ id: `pane.focus.${n}`, title: `Focus pane ${n}`, group: 'Panels', keys: `Alt+${n}`, anywhere: true, when: () => workspace.groupCount() >= n, run: () => workspace.focusGroup(n - 1) });
  }

  // Layout.
  for (const p of builtinPresets) {
    list.push({ id: `layout.preset.${p.id}`, title: `Layout: ${p.label}`, group: 'Layout', run: () => workspace.apply(p.id) });
  }
  list.push(
    { id: 'proxy.open-browser', title: 'Open browser (its own profile, using this proxy)', group: 'Proxy', when: () => session.can('tester'), run: () => void openBrowser() },
    { id: 'layout.reset', title: 'Layout: reset to the default', group: 'Layout', run: () => workspace.reset() },
    {
      id: 'interface.reset',
      title: 'Reset interface (layout, pop-outs, recents and history on this screen; settings stay)',
      group: 'Layout',
      run: () => {
        store.resetDevice();
        location.reload();
      },
    },
    { id: 'repeater.pasteCurl', title: 'Repeater: paste a curl command', group: 'Repeater', run: () => openCurlPaste() },
    { id: 'rail.toggle', title: 'Navigation rail: expand or collapse', group: 'Layout', run: () => rail.toggle() },
    { id: 'layout.manage', title: 'Layout: save or manage layouts', group: 'Layout', run: () => { shell.layoutDialog = true; } },
    { id: 'layout.split-right', title: 'Move this tab into a pane on the right', group: 'Layout', keys: 'Ctrl+\\', anywhere: true, run: () => workspace.moveActive('right') },
    { id: 'layout.move-left', title: 'Move this tab left', group: 'Layout', keys: 'Alt+Shift+ArrowLeft', anywhere: true, run: () => workspace.moveActive('left') },
    { id: 'layout.move-right', title: 'Move this tab right', group: 'Layout', keys: 'Alt+Shift+ArrowRight', anywhere: true, run: () => workspace.moveActive('right') },
    { id: 'layout.move-up', title: 'Move this tab up', group: 'Layout', keys: 'Alt+Shift+ArrowUp', anywhere: true, run: () => workspace.moveActive('up') },
    { id: 'layout.move-down', title: 'Move this tab down', group: 'Layout', keys: 'Alt+Shift+ArrowDown', anywhere: true, run: () => workspace.moveActive('down') },
    {
      id: 'layout.maximize',
      title: 'Maximise or restore this pane',
      group: 'Layout',
      keys: 'Ctrl+Shift+\\',
      anywhere: true,
      run: () => {
        const g = workspace.root && workspace.focused;
        if (g) workspace.toggleMaximize(g);
      },
    },
    {
      id: 'window.popout',
      title: 'Move this tab to a new window',
      group: 'Layout',
      when: () => !windows.isPopout && workspace.activeTabId() !== null,
      run: () => {
        const t = workspace.activeTabId();
        if (t) windows.popOut(t);
      },
    },
    { id: 'window.return', title: 'Return this window to the main window', group: 'Layout', when: () => windows.isPopout, run: () => windows.returnToMain() },
    { id: 'layout.close-tab', title: 'Close this tab', group: 'Layout', run: () => { const t = workspace.activeTabId(); if (t) workspace.close(t); } },
  );

  // General.
  list.push(
    { id: 'palette.open', title: 'Command palette', group: 'General', keys: 'Ctrl+K', anywhere: true, run: () => { shell.paletteStart = ''; shell.palette = true; } },
    { id: 'switcher.open', title: 'Go to request (search by URL, host, method or note)', group: 'General', keys: SWITCHER_KEYS, run: () => { shell.paletteStart = SWITCHER_PREFIX; shell.palette = true; } },
    { id: 'firstrun.show', title: 'Show the first-run guide', group: 'General', run: () => { firstRun.show(); workspace.open('history'); } },
    { id: 'help.shortcuts', title: 'Keyboard shortcuts', group: 'General', run: () => { shell.help = true; } },
    { id: 'theme.cycle', title: 'Change the colour theme', group: 'General', run: () => theme.cycle() },
    {
      id: 'intercept.toggle',
      title: 'Turn request interception on or off',
      group: 'Intercept',
      keys: 'Ctrl+Alt+I',
      anywhere: true,
      when: tester,
      run: async () => {
        const s = await api.get<InterceptSettings>('/intercept');
        await api.put('/intercept', { ...s, requests: !s.requests });
      },
    },
    {
      id: 'history.focus-filter',
      title: 'Focus the History filter',
      group: 'History',
      run: () => {
        workspace.open('history');
        setTimeout(() => document.querySelector<HTMLInputElement>('input[aria-label="Filter"]')?.focus(), 0);
      },
    },
  );

  // Requests: these act on the selected flows (ids only).
  list.push(
    {
      id: 'flow.repeater',
      title: 'Send to Repeater',
      group: 'Request',
      keys: 'Ctrl+R',
      when: (c) => tester() && hasFlows(c),
      run: async (c) => {
        await sendToRepeater(c.flows);
        workspace.open('repeater');
      },
    },
    {
      id: 'flow.intruder',
      title: 'Send to Intruder',
      group: 'Request',
      when: (c) => tester() && c.flows.length > 0,
      run: async (c) => {
        if (await sendToIntruder(c.flows)) workspace.open('intruder');
      },
    },
    {
      id: 'flow.matrix',
      title: 'Send to access matrix',
      group: 'Request',
      when: (c) => tester() && c.flows.length > 0,
      run: async (c) => {
        if (await sendToMatrix(c.flows)) workspace.open('authmatrix');
      },
    },
    ...(['request', 'response'] as const).map((part): Command => ({
      id: `flow.decoder.${part}`,
      title: `Send ${part} to Decoder`,
      group: 'Request',
      when: (c) => c.focus !== null,
      run: async (c) => {
        if (await sendToDecoder(c.focus!, part)) workspace.open('decoder');
      },
    })),
    ...(['request', 'response'] as const).flatMap((part) =>
      (['a', 'b'] as const).map((side): Command => ({
        id: `flow.comparer.${part}.${side}`,
        title: `Send ${part} to Comparer as ${side.toUpperCase()}`,
        group: 'Request',
        when: (c) => c.focus !== null,
        run: async (c) => {
          if (await sendToComparer(c.focus!, part, side)) workspace.open('comparer');
        },
      })),
    ),
    { id: 'flow.scan', title: 'Scan the selected requests', group: 'Request', when: (c) => tester() && hasFlows(c), run: (c) => startScan({ from_flows: c.flows }).catch((e) => { toasts.push({ text: `Could not scan: ${e instanceof Error ? e.message : e}`, ms: 8000 }); }) },
    { id: 'flow.organize', title: 'Save to Organizer', group: 'Request', when: (c) => tester() && hasFlows(c), run: (c) => saveToOrganizer(c.flows) },
    { id: 'flow.findings', title: 'Find comments, scripts and references', group: 'Request', when: (c) => c.focus !== null, run: (c) => { historyView.openId = c.focus; workspace.reveal('findings', 'flow'); } },
    { id: 'flow.analyse-host', title: 'Analyse this host: endpoints and parameters', group: 'Request', when: (c) => c.focus !== null, run: (c) => analyseHost(c.focus!) },
    { id: 'flow.csrf-poc', title: 'Download CSRF proof of concept', group: 'Request', when: (c) => c.focus !== null, run: (c) => downloadCsrfPoc(c.focus!, false) },
    { id: 'flow.csrf-poc-auto', title: 'Download CSRF proof of concept (submits on load)', group: 'Request', when: (c) => c.focus !== null, run: (c) => downloadCsrfPoc(c.focus!, true) },
    { id: 'flow.copy-curl-powershell', title: 'Copy as PowerShell command', group: 'Request', when: (c) => c.focus !== null, run: (c) => copyRequestAs(c.focus!, 'curl-powershell') },
    ...SNIPPETS.map((sn): Command => ({ id: `flow.snippet.${sn.id}`, title: `Copy as ${sn.label}`, group: 'Request', when: (c) => c.focus !== null, run: (c) => copyRequestAs(c.focus!, sn.id) })),
    { id: 'flow.export-har', title: 'Export requests as HAR', group: 'Request', when: hasFlows, run: (c) => exportHar(c.flows) },
    { id: 'export.secrets', title: 'Toggle keeping cookies and authorization values in copies and exports', group: 'Request', run: () => prefs.setExportSecrets(!prefs.exportSecrets) },
    { id: 'flow.copy-url', title: 'Copy URL', group: 'Request', when: hasFlows, run: (c) => copyUrls(c.flows) },
    { id: 'flow.copy-curl', title: 'Copy as cURL', group: 'Request', when: (c) => c.focus !== null, run: (c) => copyAsCurl(c.focus!) },
    { id: 'flow.copy-request', title: 'Copy request', group: 'Request', when: (c) => c.focus !== null, run: (c) => copyMessage(c.focus!, 'request') },
    { id: 'flow.copy-response', title: 'Copy response', group: 'Request', when: (c) => c.focus !== null, run: (c) => copyMessage(c.focus!, 'response') },
    { id: 'flow.scope.include', title: 'Add host to scope', group: 'Request', keys: 'Ctrl+Shift+S', when: (c) => tester() && hasFlows(c), run: (c) => scopeHosts(c.flows, 'include') },
    { id: 'flow.scope.exclude', title: 'Exclude host from scope', group: 'Request', when: (c) => tester() && hasFlows(c), run: (c) => scopeHosts(c.flows, 'exclude') },
    { id: 'flow.delete', title: 'Delete requests', group: 'Request', when: (c) => tester() && hasFlows(c), run: (c) => deleteFlows(c.flows) },
  );

  const unregister = commands.register(list);
  window.addEventListener('keydown', onKeyCapture, true);
  return () => {
    window.removeEventListener('keydown', onKeyCapture, true);
    unregister();
  };
}

/**
 * The one keydown listener for shortcuts, on the capture phase: a chord with Ctrl, Cmd or Alt reaches the app before a
 * text editor (CodeMirror, the raw editor's shadow root) can swallow it, and a bare key fires only when focus is not
 * in a field or editor. A dialog that is open owns the keyboard, and so does a key capture in Settings.
 */
function onKeyCapture(e: KeyboardEvent) {
  if (e.defaultPrevented || e.isComposing || commands.capturing || !session.me) return;
  if (document.querySelector('dialog[open]')) return;
  const ctx = currentCtx();
  const c = commands.forEvent(e, ctx, isEditable(eventTarget(e)));
  if (!c) return;
  e.preventDefault();
  e.stopPropagation();
  void commands.run(c.id, ctx);
}
