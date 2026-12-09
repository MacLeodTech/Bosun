<script lang="ts">
  // "Draft a check with AI": the user presses Preview to see exactly what would be sent (the finding and its response,
  // secrets redacted, cut to the byte cap), edits it, and presses Send. The model's draft comes back as plain text in
  // an editable box with the validator's verdict. It is never saved or run by itself: Save is a separate press that
  // goes through the ordinary checks API (the same validation and the audit entry as a hand-written check).
  import { api } from '../lib/api';
  import { toasts } from '../lib/toasts.svelte';
  import type { components } from '../lib/api-types';

  type Preview = components['schemas']['PreviewReply'];
  type Draft = components['schemas']['DraftReply'];

  let { findingId, onclose }: { findingId: number; onclose: () => void } = $props();

  let description = $state('');
  let pv = $state<Preview | null>(null);
  let text = $state('');
  let draft = $state<Draft | null>(null);
  let yaml = $state('');
  let error = $state('');
  let busy = $state(false);
  let saved = $state(false);

  const bytes = $derived(new TextEncoder().encode(text).length);
  const over = $derived(pv !== null && bytes > pv.max_bytes);

  // Another finding: start again. The id goes through a derived value so that the list reloading (which makes a new
  // object for the same finding) does not throw the draft away; only a different id does.
  const current = $derived(findingId);
  $effect(() => {
    void current;
    pv = null;
    draft = null;
    yaml = '';
    error = '';
    saved = false;
  });

  const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

  async function preview() {
    busy = true;
    error = '';
    draft = null;
    try {
      pv = await api.post<Preview>('/ai/draft/preview', { finding_id: findingId, description });
      text = pv.text;
    } catch (e) {
      error = msg(e);
    } finally {
      busy = false;
    }
  }

  async function send() {
    busy = true;
    error = '';
    saved = false;
    try {
      draft = await api.post<Draft>('/ai/draft', { finding_id: findingId, text });
      yaml = draft.yaml;
      if (pv) pv.calls_used = draft.calls_used;
    } catch (e) {
      error = msg(e);
    } finally {
      busy = false;
    }
  }

  async function save() {
    busy = true;
    error = '';
    try {
      await api.post('/checks', { yaml });
      saved = true;
      toasts.push({ text: 'Check saved. It applies to new traffic; rescan the history to apply it to recorded flows.' });
    } catch (e) {
      error = msg(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="ai" aria-label="Draft a check with AI">
  <div class="head">
    <strong>Draft a check with AI</strong>
    <span class="spacer"></span>
    <button type="button" onclick={onclose}>Close</button>
  </div>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  <label class="small">What should the check look for? (optional, in your words)
    <input class="wide" aria-label="Check description" bind:value={description} maxlength="4000" />
  </label>
  <div class="row">
    <button disabled={busy} onclick={preview}>Preview what will be sent</button>
  </div>
  {#if pv}
    <p class="small">
      Nothing has been sent yet. Pressing Send sends the text below (and the fixed instruction) to
      <strong>{pv.endpoint}</strong> (model {pv.model}).
      {#if pv.local}
        This is a local endpoint.
      {:else}
        <strong>This is a remote endpoint: the text goes to a third party.</strong>
      {/if}
    </p>
    <details class="small">
      <summary>The instruction sent with it</summary>
      <pre class="plain">{pv.system}</pre>
    </details>
    <textarea rows="8" aria-label="Text to send" bind:value={text}></textarea>
    <div class="row small">
      <span class="tnum" class:error={over}>{bytes} of {pv.max_bytes} bytes{pv.truncated ? ' (cut to the cap)' : ''}</span>
      <span class="tnum muted">Call {pv.calls_used + 1} of {pv.calls_cap} this month</span>
      <span class="spacer"></span>
      <button class="primary" disabled={busy || over || !text.trim()} onclick={send}>Send</button>
    </div>
  {/if}
  {#if draft}
    <h4>Draft (plain text from the model; read it before you save it)</h4>
    <textarea rows="12" aria-label="Drafted check" bind:value={yaml}></textarea>
    {#if draft.valid}
      <p class="small">It loads as a check{draft.name ? `: ${draft.name}` : ''}. Edit freely; Save checks it again.</p>
    {:else}
      <p class="small error">It does not load as a check yet: {draft.error}</p>
    {/if}
    <div class="row">
      <button class="primary" disabled={busy || !yaml.trim() || saved} onclick={save}>{saved ? 'Saved' : 'Save as a check'}</button>
      <span class="small muted">Not saved or run until you press this.</span>
    </div>
  {/if}
</section>

<style>
  .ai { border-top: 1px solid var(--border-subtle); padding: .4rem 0; display: flex; flex-direction: column; gap: .3rem; }
  .head, .row { display: flex; gap: .5rem; align-items: center; }
  textarea { font-family: var(--font-mono); width: 100%; box-sizing: border-box; }
  .wide { width: 100%; box-sizing: border-box; }
  .plain { white-space: pre-wrap; overflow-wrap: anywhere; margin: .2rem 0; }
  h4 { margin: .3rem 0 0; }
</style>
