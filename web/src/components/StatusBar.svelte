<script lang="ts">
  // Always-visible facts: the open project, the target's scope, the intercept state, the open request and the live connection.
  import { session } from '../lib/session.svelte';
  import { shell } from '../lib/shell.svelte';
  import { historyView } from '../lib/historyView.svelte';
  import { workspace } from '../lib/workspace.svelte';
  import { scopeInfo } from '../lib/scopeinfo.svelte';

  const s = $derived(scopeInfo.summary);
</script>

<footer>
  <span title="The open project">{shell.project || 'no project'}</span>
  {#if shell.temporary}<span class="warn" title="This project is deleted when Bosun closes">(temporary)</span>{/if}
  <span class="sep" aria-hidden="true">·</span>
  {#if s}
    <span title="Hosts seen in history that the scope covers, and that it does not">
      Scope: {scopeInfo.text}{#if s.include_rules > 0} <span class="tnum">({s.hosts_in_scope} in, {s.hosts_out_of_scope} out)</span>{/if}
    </span>
    <span class="sep" aria-hidden="true">·</span>
  {/if}
  <span class:warn={shell.held > 0}>Intercept {shell.held ? `on (${shell.held})` : 'off'}</span>
  {#if historyView.openId !== null}
    <span class="sep" aria-hidden="true">·</span>
    <span class="tnum">Request #{historyView.openId}</span>
  {/if}
  <span class="spacer"></span>
  {#if workspace.notice}<span class="warn" role="status">{workspace.notice}</span>{/if}
  {#if workspace.applied}<span class="muted" title="The layout applied last">Layout: {workspace.applied}</span>{/if}
  <span class="dot" class:on={session.connected} aria-hidden="true"></span>
  <span>{session.connected ? 'Live' : 'Reconnecting…'}</span>
</footer>

<style>
  footer { display: flex; align-items: center; gap: .5rem; flex: none; min-height: 22px; padding: 0 .6rem; background: var(--surface-1); border-top: 1px solid var(--border-subtle); font-size: var(--fs-xs); color: var(--text-2); }
  .sep { opacity: .5; }
  .warn { color: var(--warn); }
  .dot { width: .5rem; height: .5rem; border-radius: 50%; background: var(--bad); }
  .dot.on { background: var(--ok); }
</style>
