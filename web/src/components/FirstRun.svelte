<script lang="ts">
  // The first-run guide: shown above History while setup is incomplete (no request recorded in this project, or the CA
  // not known to be trusted), unless dismissed. "Show the first-run guide" in the palette brings it back.
  import { openBrowser } from '../lib/browser';
  import { firstRun } from '../lib/firstrun.svelte';
  import { session } from '../lib/session.svelte';

  const setup = $derived(firstRun.setup);
  /** Once requests are flowing the guide shrinks to one line, so it does not take room from the list. */
  const compact = $derived(setup?.flows === true && !firstRun.forced);
  const steps = $derived([
    { done: setup?.ca ?? false, text: 'Trust the Bosun CA in a browser profile of its own, or let Bosun open one that already does.' },
    { done: setup?.flows ?? false, text: 'Point that browser at the proxy and browse the target: requests appear here as you go.' },
    { done: false, text: 'Find a request with the filter above, open it, and press Alt+R (or use its right-click menu) to send it to Repeater.' },
  ]);
</script>

<section class="first" class:compact aria-label="Getting started">
  <div class="head">
    <h2>Getting started</h2>
    {#if compact}<span class="small muted grow">Requests are arriving. Still to do: trust the Bosun CA so HTTPS can be read.</span>{/if}
    {#if compact}
      {#if session.can('tester')}<button type="button" class="primary" onclick={() => { void openBrowser(); firstRun.caSeen(); }}>Open browser</button>{/if}
      <a class="btn" href="/api/v1/ca/cert.pem" download onclick={() => firstRun.caSeen()}>Download the CA certificate</a>
    {/if}
    <button type="button" class="ghost" onclick={() => firstRun.dismiss()}>Hide this guide</button>
  </div>
  {#if !compact}
  <ol>
    {#each steps as s, i (i)}
      <li class:done={s.done}>
        <span class="mark" aria-hidden="true">{s.done ? '✓' : i + 1}</span>
        <span>{s.text}{#if s.done}<span class="sr-only"> (done)</span>{/if}</span>
      </li>
    {/each}
  </ol>
  <div class="acts">
    {#if session.can('tester')}<button type="button" class="primary" onclick={() => { void openBrowser(); firstRun.caSeen(); }}>Open browser</button>{/if}
    <a class="btn" href="/api/v1/ca/cert.pem" download onclick={() => firstRun.caSeen()}>Download the CA certificate</a>
    <a class="btn" href="#settings?section=proxy">Proxy settings</a>
    <span class="muted small">Bring it back from the command palette: "Show the first-run guide".</span>
  </div>
  {/if}
</section>

<style>
  .first { margin: var(--sp-2); padding: var(--sp-3) var(--sp-4); background: var(--surface-1); border: 1px solid var(--border-subtle); border-radius: var(--radius); }
  .head { display: flex; align-items: center; gap: var(--sp-3); flex-wrap: wrap; }
  .head h2 { margin-right: auto; }
  .grow { flex: 1; }
  .compact { padding: var(--sp-1) var(--sp-3); }
  h2 { margin: 0; font-size: 1.05rem; }
  ol { list-style: none; margin: var(--sp-2) 0; padding: 0; display: flex; flex-direction: column; gap: var(--sp-1); }
  li { display: flex; gap: var(--sp-3); align-items: baseline; }
  .mark { flex: none; width: 1.5rem; text-align: center; color: var(--text-2); font-variant-numeric: tabular-nums; }
  li.done .mark { color: var(--ok); }
  .acts { display: flex; flex-wrap: wrap; gap: var(--sp-2) var(--sp-3); align-items: center; }
  .btn { display: inline-flex; align-items: center; min-height: 24px; padding: .2rem var(--sp-2); }
</style>
