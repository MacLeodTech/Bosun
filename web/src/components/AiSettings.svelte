<script lang="ts">
  // Optional AI assistance settings. Off until an endpoint is saved; nothing is sent before that. The key is a vault
  // entry (never typed here). Everyone can read the settings; saving is for admins (the server checks and audits).
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import type { components } from '../lib/api-types';

  type Cfg = components['schemas']['AiConfig'];
  type State = components['schemas']['AiState'];
  type Vault = components['schemas']['VaultEntry'];

  const canEdit = $derived(session.can('admin'));

  let vault = $state<Vault[]>([]);
  let loaded = $state(false);
  let busy = $state(false);
  let used = $state(0);
  let tokensUsed = $state(0);
  let f = $state<Required<Pick<Cfg, 'url' | 'model' | 'kind' | 'allow_private' | 'monthly_call_cap' | 'monthly_token_cap' | 'max_body_bytes' | 'timeout_secs'>> & { vault_id: number }>({
    url: '',
    model: '',
    kind: 'openai',
    allow_private: false,
    monthly_call_cap: 50,
    monthly_token_cap: 1000000,
    max_body_bytes: 32768,
    timeout_secs: 30,
    vault_id: 0,
  });
  // One host per line; `*.example.com` covers one level of sub-domain.
  let never = $state('');

  function fill(s: State) {
    f = {
      url: s.url ?? '',
      model: s.model ?? '',
      kind: s.kind ?? 'openai',
      allow_private: !!s.allow_private,
      monthly_call_cap: s.monthly_call_cap ?? 50,
      monthly_token_cap: s.monthly_token_cap ?? 1000000,
      max_body_bytes: s.max_body_bytes ?? 32768,
      timeout_secs: s.timeout_secs ?? 30,
      vault_id: s.vault_id ?? 0,
    };
    never = (s.never_send ?? []).map((r) => r.host).join('\n');
    used = s.calls_used;
    tokensUsed = s.tokens_used ?? 0;
  }

  async function load() {
    try {
      fill(await api.get<State>('/ai'));
      if (canEdit) vault = (await api.get<{ entries: Vault[] }>('/vault')).entries;
      loaded = true;
    } catch (e) {
      toasts.push({ text: `Could not load the AI settings: ${e instanceof Error ? e.message : e}` });
    }
  }

  const neverRules = () =>
    never
      .split('\n')
      .map((h) => h.trim())
      .filter(Boolean)
      .map((host) => ({ host }));

  async function save(off = false) {
    busy = true;
    try {
      const body: Cfg = off
        ? { url: '', model: '', kind: 'openai', monthly_call_cap: f.monthly_call_cap, monthly_token_cap: f.monthly_token_cap, max_body_bytes: f.max_body_bytes, timeout_secs: f.timeout_secs, never_send: neverRules() }
        : { ...f, url: f.url.trim(), model: f.model.trim(), vault_id: f.vault_id || null, never_send: neverRules() };
      fill(await api.put<State>('/ai', body));
      toasts.push({ text: off ? 'AI assistance is off.' : 'AI settings saved.' });
    } catch (e) {
      toasts.push({ text: `Could not save: ${e instanceof Error ? e.message : e}` });
    } finally {
      busy = false;
    }
  }

  onMount(load);
</script>

<p class="small muted">
  Off by default: until an endpoint is saved here, no button appears and nothing is sent anywhere. With an endpoint, the
  "Explain with AI" button on a request and the "Draft a check with AI" button on an issue shows exactly what will be sent (secrets redacted, cut to the byte cap) and sends
  it only when you press Send. A <strong>remote</strong> endpoint is a disclosure of target data to a third party; a
  local model (Ollama, llama.cpp) keeps it on your network. The answer is shown as plain text and never run.
</p>
{#if !loaded}
  <p class="muted small">Loading…</p>
{:else}
  <form class="ai" onsubmit={(e) => { e.preventDefault(); save(); }}>
    <fieldset disabled={!canEdit}>
      <div class="row">
        <select aria-label="AI endpoint API" bind:value={f.kind}>
          <option value="openai">OpenAI-compatible (Ollama, llama.cpp, hosted)</option>
          <option value="anthropic">Anthropic</option>
        </select>
        <input class="wide" placeholder="Endpoint URL, e.g. http://localhost:11434/v1" aria-label="AI endpoint URL" bind:value={f.url} />
        <input placeholder="Model" aria-label="AI model" bind:value={f.model} />
      </div>
      <div class="row">
        <select aria-label="AI API key (vault entry)" bind:value={f.vault_id}>
          <option value={0}>No key (a local model)</option>
          {#each vault as v (v.id)}<option value={v.id}>{v.name} ({v.kind})</option>{/each}
        </select>
        <label class="small"><input type="checkbox" aria-label="AI local endpoint" bind:checked={f.allow_private} /> Local endpoint (private addresses and plain http allowed)</label>
      </div>
      <div class="row">
        <label class="small">Calls a month
          <input type="number" min="1" max="100000" aria-label="AI monthly call cap" bind:value={f.monthly_call_cap} />
        </label>
        <label class="small">Tokens a month
          <input type="number" min="1000" max="1000000000" aria-label="AI monthly token cap" bind:value={f.monthly_token_cap} />
        </label>
        <label class="small">Bytes a call
          <input type="number" min="1024" max="262144" aria-label="AI byte cap" bind:value={f.max_body_bytes} />
        </label>
        <label class="small">Timeout (seconds)
          <input type="number" min="1" max="900" aria-label="AI call timeout" bind:value={f.timeout_secs} />
        </label>
        <span class="small muted tnum">{used} of {f.monthly_call_cap} calls and {tokensUsed} of {f.monthly_token_cap} tokens used this month</span>
      </div>
      <label class="small never">Never send to a model (one host per line, for example <code>client.example.com</code> or <code>*.corp.example</code>)
        <textarea rows="3" aria-label="Hosts never sent to a model" bind:value={never}></textarea>
      </label>
      <p class="small muted">
        Every AI call refuses a request or finding on these hosts, and refuses any text that names one. Changing the list is audited.
      </p>
    </fieldset>
    {#if canEdit}
      <div class="row">
        <button disabled={busy}>Save AI settings</button>
        <button type="button" disabled={busy} onclick={() => save(true)}>Turn off</button>
      </div>
    {:else}
      <p class="small muted">Only an admin can change these.</p>
    {/if}
  </form>
{/if}

<style>
  .ai { display: flex; flex-direction: column; gap: .4rem; max-width: 50rem; }
  fieldset { border: 1px solid var(--border-subtle); padding: .3rem .6rem; margin: 0; }
  .row { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin: .3rem 0; }
  .wide { flex: 1; min-width: 14rem; }
  input[type='number'] { width: 6rem; }
  .never { display: flex; flex-direction: column; gap: .2rem; }
  .never textarea { font-family: var(--font-mono); max-width: 30rem; }
</style>
