<script lang="ts">
  import EmptyState from './EmptyState.svelte';
  // Plugins: the packages in the server's plugin folder, who may sign them, and what an admin lets each one do.
  // Everyone can see the list; trusting keys and approving are for admins (the server checks and audits them).
  // An approval is for the exact files shown (their SHA-256): if a plugin changes on disk it is unapproved again.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { plugins } from '../lib/plugins.svelte';
  import type { components } from '../lib/api-types';

  type List = components['schemas']['PluginList'];
  type Info = components['schemas']['PluginInfo'];

  const canEdit = $derived(session.can('admin'));

  let list = $state<List | null>(null);
  let busy = $state(false);
  /** One base64 Ed25519 public key per line. */
  let keys = $state('');
  let requireSignature = $state(true);
  /** What is ticked for each plugin that is not approved yet. */
  let picks = $state<Record<string, Record<string, boolean>>>({});

  function take(l: List) {
    list = l;
    keys = l.trusted_keys.join('\n');
    requireSignature = l.require_signature;
  }

  async function load() {
    try {
      take(await api.get<List>('/plugins'));
    } catch (e) {
      toasts.push({ text: `Could not load the plugins: ${e instanceof Error ? e.message : e}` });
    }
  }

  async function act(f: () => Promise<List>, done: string) {
    busy = true;
    try {
      take(await f());
      void plugins.load(true);
      toasts.push({ text: done });
    } catch (e) {
      toasts.push({ text: `Could not do that: ${e instanceof Error ? e.message : e}` });
    } finally {
      busy = false;
    }
  }

  const saveTrust = () =>
    act(
      () =>
        api.put<List>('/plugins/trust', {
          keys: keys.split('\n').map((k) => k.trim()).filter(Boolean),
          require_signature: requireSignature,
        }),
      'Plugin trust saved.',
    );

  const reload = () => act(() => api.post<List>('/plugins/reload'), 'Plugins reloaded.');

  function approve(p: Info, caps: string[]) {
    return act(
      () => api.put<List>(`/plugins/${encodeURIComponent(p.name)}/approval`, { sha256: p.sha256 ?? '', capabilities: caps }),
      caps.length ? `Approved ${p.name}.` : `Withdrew the approval of ${p.name}.`,
    );
  }

  const chosen = (p: Info) => p.requested.filter((c) => picks[p.name]?.[c]);
  const WHAT: Record<string, string> = { http: 'send requests (only to targets in scope)', log: 'write to the Bosun log' };

  onMount(load);
</script>

{#if list && !list.enabled}
  <p class="small muted">Plugins are off on this server.</p>
{:else if list}
  <p class="small muted">
    A plugin is a small sandboxed program. It cannot read files, use the network on its own or run for long; what it asks to do is
    listed here and nothing is allowed until an admin approves it. Put packages in the server's plugin folder.
  </p>
  {#if list.plugins.length === 0}
    <EmptyState title="No plugins found.">Plugins are read from the plugins folder of the data directory.</EmptyState>
  {/if}
  {#each list.plugins as p (p.name)}
    <div class="plugin">
      <strong>{p.name}</strong> {p.version ?? ''}
      <span class="small {p.loaded ? 'ok' : 'muted'}">{p.loaded ? 'loaded' : 'not loaded'}</span>
      <span class="small muted">{p.signed ? 'signed' : 'unsigned'}</span>
      {#if p.error}<div class="small error">{p.error}</div>{/if}
      {#if p.requested.length === 0}
        <div class="small muted">Asks for no permissions.</div>
      {:else}
        <div class="small">Asks to:</div>
        {#each p.requested as c (c)}
          <label class="small">
            <input
              type="checkbox"
              disabled={!canEdit || busy}
              checked={p.approved.includes(c) || !!picks[p.name]?.[c]}
              onchange={(e) => {
                picks[p.name] = { ...picks[p.name], [c]: e.currentTarget.checked };
              }}
            />
            {WHAT[c] ?? c}
          </label>
        {/each}
        {#if canEdit}
          <button disabled={busy || chosen(p).length === 0} onclick={() => approve(p, chosen(p))}>Approve the ticked</button>
          {#if p.approved.length}
            <button disabled={busy} onclick={() => approve(p, [])}>Withdraw approval</button>
          {/if}
        {/if}
      {/if}
      {#if p.sha256}<div class="small muted">Package SHA-256 <code class="sel">{p.sha256}</code></div>{/if}
    </div>
  {/each}

  {#if canEdit}
    <h3>Who may sign plugins</h3>
    <label class="small"
      >Public keys (base64 Ed25519, one per line, at most 5)
      <textarea rows="3" bind:value={keys} spellcheck="false"></textarea>
    </label>
    <label class="small">
      <input type="checkbox" bind:checked={requireSignature} />
      Require a signature (leave this on unless you wrote the plugin yourself)
    </label>
    <button disabled={busy} onclick={saveTrust}>Save</button>
    <button disabled={busy} onclick={reload}>Read the plugin folder again</button>
  {/if}
{/if}
