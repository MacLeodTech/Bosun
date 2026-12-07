<script lang="ts">
  // Above History: the first-run guide while setup is incomplete, then one line for each thing that needs fixing, each
  // with one action. Nothing is drawn when all is well. Dismissing a line is remembered per cause (person tier) and
  // lasts until its detail changes (a new host passed through shows it again).
  // "CA not trusted": the proxy counts failed client TLS handshakes (`stats.client_tls_failures`); the strip shows while
  // some failed and no decrypted HTTPS request has been seen.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { firstRun } from '../lib/firstrun.svelte';
  import { session } from '../lib/session.svelte';
  import type { Cause } from '../lib/firstrun';
  import FirstRun from './FirstRun.svelte';

  onMount(() => firstRun.start());

  const hosts = (c: Cause) => c.detail.split(',');
  const resume = async () => {
    await api.put('/tools/stop', { stopped: false });
    await firstRun.refresh();
  };
</script>

{#if firstRun.visible}<FirstRun />{/if}
{#if firstRun.causes.length}
  <div class="strips" role="region" aria-label="Needs attention">
    {#each firstRun.causes as c (c.id)}
      <div class="strip">
        {#if c.id === 'stopped'}
          <span class="msg"><strong>All tool traffic is stopped.</strong> Repeater, Intruder, scans and the other tools send nothing until it is resumed.</span>
          {#if session.can('tester')}<button type="button" onclick={resume}>Resume</button>{/if}
        {:else if c.id === 'ca'}
          <span class="msg"><strong>A client refused the proxy's certificate.</strong> It probably does not trust the Bosun CA yet, so its HTTPS requests are not shown.</span>
          <a class="btn" href="#settings?section=certificates">Get the CA certificate</a>
        {:else}
          <span class="msg"><strong>{hosts(c).length === 1 ? '1 host is' : `${hosts(c).length} hosts are`} passed through undecrypted:</strong> <code>{hosts(c).slice(0, 3).join(', ')}{hosts(c).length > 3 ? ', …' : ''}</code>. Their requests are not shown here.</span>
          <a class="btn" href="#settings?section=proxy">Review in Settings</a>
        {/if}
        <button type="button" class="ghost x" aria-label="Dismiss: {c.id === 'stopped' ? 'tool traffic stopped' : c.id === 'ca' ? 'CA not trusted' : 'hosts passed through'}" title="Dismiss until this changes" onclick={() => firstRun.dismissCause(c)}>×</button>
      </div>
    {/each}
  </div>
{/if}

<style>
  .strips { display: flex; flex-direction: column; }
  .strip { display: flex; align-items: center; gap: var(--sp-3); padding: var(--sp-1) var(--sp-3); background: var(--surface-1); border-bottom: 1px solid var(--border-subtle); border-left: 3px solid var(--warn); }
  .msg { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .btn { display: inline-flex; align-items: center; min-height: 24px; padding: .2rem var(--sp-2); }
  .x { min-width: 24px; min-height: 24px; padding: 0; }
</style>
