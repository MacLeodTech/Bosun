<script lang="ts">
  import { isTyping } from './lib/typing';
  import { onMount } from 'svelte';
  import { api, onLockedDo } from './lib/api';
  import { session } from './lib/session.svelte';
  import TotpPanel from './components/TotpPanel.svelte';
  import { historyView } from './lib/historyView.svelte';
  import { shell } from './lib/shell.svelte';
  import { workspace, builtinPresets, POPOUT_ID } from './lib/workspace.svelte';
  import { windows } from './lib/windows.svelte';
  import { scopeInfo } from './lib/scopeinfo.svelte';
  import { isPanelId } from './lib/panelids';
  import { commands, currentCtx } from './lib/commands.svelte';
  import { registerBuiltins } from './lib/builtin';
  import { openBrowser } from './lib/browser';
  import { buildHash, parseHash } from './lib/deeplink';
  import type { MenuItem } from './lib/menu';
  import Auth from './pages/Auth.svelte';
  import Dock from './components/dock/Dock.svelte';
  import Menu from './components/Menu.svelte';
  import Rail from './components/Rail.svelte';
  import ScopeChip from './components/ScopeChip.svelte';
  import AccountMenu from './components/AccountMenu.svelte';
  import StatusBar from './components/StatusBar.svelte';
  import LayoutDialog from './components/LayoutDialog.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import ShortcutsHelp from './components/ShortcutsHelp.svelte';
  import ContextMenu from './components/ContextMenu.svelte';
  import Toasts from './components/Toasts.svelte';
  import EncryptionPanel from './components/EncryptionPanel.svelte';
  import type { EncryptionInfo } from './lib/types';

  /** The skip link: focus the main area without touching the address (which names the open panel). */
  function skipToMain(e: Event) {
    e.preventDefault();
    document.getElementById('main')?.focus();
  }

  /** Open what an address names: a panel, and a request in it. */
  function followHash() {
    const link = parseHash(location.hash, isPanelId);
    if (!link.panel) return;
    if (link.flow !== null && link.flow !== historyView.openId) {
      historyView.select([link.flow], link.flow);
      historyView.openId = link.flow;
      workspace.reveal('flow', 'history');
    }
    workspace.open(link.panel);
  }

  async function loadProject() {
    try {
      const l = await api.get<{ current: { name?: string | null; temporary: boolean } }>('/projects');
      shell.project = l.current.temporary ? 'temporary project' : (l.current.name ?? '');
      shell.temporary = l.current.temporary;
      shell.encryption = await api.get<EncryptionInfo>('/encryption');
    } catch {
      // Not signed in yet.
    }
  }

  $effect(() => {
    if (session.me) loadProject();
  });

  // The scope chip and status bar: loaded once signed in, then every 30 s while visible. Leaving Target (where scope is
  // edited) refreshes it at once.
  $effect(() => {
    if (!session.me) return;
    return scopeInfo.start();
  });
  let wasOnTarget = false;
  $effect(() => {
    const on = workspace.isActive('target');
    if (wasOnTarget && !on) void scopeInfo.refresh();
    wasOnTarget = on;
  });

  // The address follows the open request: #history?flow=1234.
  $effect(() => {
    const id = historyView.openId;
    if (!session.me || POPOUT_ID) return;
    const link = parseHash(location.hash, isPanelId);
    const next = buildHash(link.panel ?? 'history', id, link.section);
    if (location.hash !== next) history.replaceState(null, '', next);
  });

  // The windows share what is selected and open (ids only), so a pop-out follows the list in the main window.
  $effect(() => {
    if (session.me) windows.broadcastSelection();
  });

  /** Plain keys belong to whatever has focus; commands with a modifier work from anywhere that is not a text field. */
  function onKey(e: KeyboardEvent) {
    if (e.defaultPrevented || !session.me) return;
    const typing = isTyping(e);
    // An open dialog (palette, help, layouts) owns the keyboard.
    if (document.querySelector('dialog[open]')) return;
    if (e.key === '?' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      shell.help = true;
      return;
    }
    const ctx = currentCtx();
    const c = commands.forEvent(e, ctx, typing);
    if (!c) return;
    e.preventDefault();
    void commands.run(c.id, ctx);
  }

  const layoutItems = $derived<MenuItem[]>([
    { kind: 'heading', label: 'Layouts' },
    ...builtinPresets.map((p): MenuItem => ({ label: p.label, hint: p.hint.split(',')[0], checked: workspace.applied === p.id, run: () => workspace.apply(p.id) })),
    ...(Object.keys(workspace.presets).length
      ? [{ kind: 'sep' } as MenuItem, ...Object.keys(workspace.presets).sort().map((n): MenuItem => ({ label: n, checked: workspace.applied === n, run: () => workspace.applyUser(n) }))]
      : []),
    { kind: 'sep' },
    {
      label: workspace.pairDir() === 'col' ? 'Side by side' : 'Stack top and bottom',
      hint: 'Flip the focused pair',
      disabled: workspace.pairDir() === null,
      run: () => workspace.flipPair(),
    },
    { label: 'Save or manage layouts…', run: () => (shell.layoutDialog = true) },
    { label: 'Reset layout', run: () => workspace.reset() },
  ]);

  onMount(() => {
    session.init();
    const unregister = registerBuiltins();
    const stopWindows = windows.start();
    if (POPOUT_ID) document.title = 'Bosun (pop-out)';
    else {
      // A link such as #repeater, or #history?flow=12, opens that panel and request.
      followHash();
      window.addEventListener('hashchange', followHash);
    }
    // A request refused with 423 means the open project is locked: show the unlock bar.
    onLockedDo(() => {
      shell.encryption = { ...(shell.encryption ?? {}), encrypted: true, locked: true };
    });
    const off = session.on((e) => {
      if (e.type === 'reload') {
        api.get<{ requests: boolean; responses: boolean }>('/intercept').then((s: { requests: boolean; responses: boolean }) => (shell.held = (s.requests ? 1 : 0) + (s.responses ? 1 : 0)));
      } else if (e.type === 'project_switched') {
        shell.generation++;
        historyView.reset();
        shell.project = e.temporary ? 'temporary project' : (e.name ?? '');
        shell.temporary = !!e.temporary;
        void scopeInfo.refresh(true);
        shell.held = 0;
        void loadProject();
      } else if (e.type === 'intercept_state') shell.held = (e.requests ? 1 : 0) + (e.responses ? 1 : 0);
      else if (e.type === 'recorder_failed') shell.lost = { n: (shell.lost?.n ?? 0) + e.lost, error: e.error };
    });
    return () => {
      off();
      unregister();
      stopWindows();
      window.removeEventListener('hashchange', followHash);
    };
  });
</script>

<svelte:window onkeydown={onKey} />

{#if !session.ready}
  <div class="loading">Loading…</div>
{:else if !session.me}
  <Auth />
{:else if session.totpSetup}
  <div class="setup">
    <h1>Set up a second factor</h1>
    <p>An administrator requires a second factor for every account. Set one up to continue.</p>
    <TotpPanel forced onchange={() => { session.totpSetup = false; }} />
    <p><button onclick={() => session.logout()}>Sign out</button></p>
  </div>
{:else}
  <a class="skip" href="#main" onclick={skipToMain}>Skip to main content</a>
  <div class="app">
    <header>
      <h1 class="brand"><img src="/apple-touch-icon.png" alt="" width="24" height="24" />Bosun</h1>
      {#if !POPOUT_ID}
        <span class="project" title="The open project">{shell.project || 'no project'}</span>
        <ScopeChip />
      {/if}
      <span class="spacer"></span>
      {#if session.can('tester') && !POPOUT_ID}
        <button class="primary" data-testid="open-browser" title="Start a browser with its own profile, already using this proxy and trusting this CA. Nothing on the machine is changed." onclick={openBrowser}>Open browser</button>
      {/if}
      <button class="ghost" title="Command palette (Ctrl+K)" onclick={() => { shell.paletteStart = ''; shell.palette = true; }}>Commands <kbd>Ctrl+K</kbd></button>
      {#if POPOUT_ID}
        <button onclick={() => windows.returnToMain()} title="Close this window and put its panels back in the main window">Return to main window</button>
      {:else}
        <Menu label="Layout" title="Arrange the panels" items={layoutItems} />
        <AccountMenu />
      {/if}
    </header>
    {#if shell.lost}
      <div class="lost" role="alert">
        History could not be saved: {shell.lost.n} item{shell.lost.n === 1 ? '' : 's'} lost ({shell.lost.error}).
        <button onclick={() => (shell.lost = null)}>Dismiss</button>
      </div>
    {/if}
    <EncryptionPanel compact />
    <div class="body">
      {#if !POPOUT_ID}<Rail />{/if}
      <main id="main" tabindex="-1">
        <Dock />
        <!-- Inside <main> so the menu is in a landmark; it is position: fixed, so it still opens at the pointer. -->
        <ContextMenu />
      </main>
    </div>
    <StatusBar />
  </div>
  <LayoutDialog />
  <CommandPalette />
  <ShortcutsHelp />
  <Toasts />
{/if}

<style>
  .app { display: flex; flex-direction: column; height: 100vh; }
  header { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-2) var(--sp-3); padding: var(--sp-1) var(--sp-3); min-height: calc(var(--ctl-h) + 2 * var(--sp-1)); background: var(--surface-1); border-bottom: 1px solid var(--border-subtle); }
  .brand { margin: 0; font-size: inherit; display: inline-flex; align-items: center; gap: .45rem; font-weight: 700; color: var(--accent); letter-spacing: .02em; }
  .brand img { border-radius: 5px; }
  .project { max-width: 16rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text-2); }
  .body { flex: 1; display: flex; min-height: 0; }
  main { flex: 1; display: flex; min-height: 0; min-width: 0; }
  main:focus { outline: none; }
  .skip { position: absolute; left: var(--sp-2); top: -100px; z-index: 100; padding: var(--sp-2) var(--sp-3); background: var(--surface-1); color: var(--text-1); border-radius: var(--radius); box-shadow: var(--elev-menu); }
  .skip:focus { top: var(--sp-2); }
  .lost { padding: .3rem .75rem; background: var(--bad); color: var(--on-accent); display: flex; gap: .75rem; align-items: center; }
  .setup { max-width: 34rem; margin: 3rem auto; padding: 0 1rem; }
  .loading { padding: 2rem; color: var(--muted); }
</style>
