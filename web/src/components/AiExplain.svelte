<script lang="ts">
  // "Explain this response" and "Suggest test ideas" (`mode`): shows exactly what would be sent (redacted, cut to the byte cap) in an editable box, and
  // sends it only when Send is pressed. The answer is untrusted and is shown as plain text in a <pre>: it is never
  // rendered as HTML and never run.
  import { api } from '../lib/api';
  import type { components } from '../lib/api-types';

  type Preview = components['schemas']['PreviewReply'];
  type Reply = components['schemas']['ExplainReply'];

  let { flowId, onclose, mode = 'explain' }: { flowId: number; onclose: () => void; mode?: 'explain' | 'ideas' } = $props();
  const path = $derived(mode === 'ideas' ? '/ai/ideas' : '/ai/explain');
  const title = $derived(mode === 'ideas' ? 'Test ideas from AI' : 'Explain with AI');

  let pv = $state<Preview | null>(null);
  let text = $state('');
  let answer = $state<Reply | null>(null);
  let error = $state('');
  let busy = $state(false);

  const bytes = $derived(new TextEncoder().encode(text).length);
  const over = $derived(pv !== null && bytes > pv.max_bytes);

  $effect(() => {
    const id = flowId;
    pv = null;
    answer = null;
    error = '';
    let live = true;
    api
      .post<Preview>(mode === 'ideas' ? '/ai/ideas/preview' : '/ai/preview', { flow_id: id })
      .then((p) => {
        if (!live) return;
        pv = p;
        text = p.text;
      })
      .catch((e) => {
        if (live) error = e instanceof Error ? e.message : String(e);
      });
    return () => {
      live = false;
    };
  });

  async function send() {
    busy = true;
    error = '';
    try {
      answer = await api.post<Reply>(path, { flow_id: flowId, text });
      if (pv) pv.calls_used = answer.calls_used;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="ai" aria-label={title}>
  <div class="head">
    <strong>{title}</strong>
    <span class="spacer"></span>
    <button type="button" onclick={onclose}>Close</button>
  </div>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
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
    <textarea rows="10" aria-label="Text to send" bind:value={text}></textarea>
    <div class="row small">
      <span class="tnum" class:error={over}>{bytes} of {pv.max_bytes} bytes{pv.truncated ? ' (cut to the cap)' : ''}</span>
      <span class="tnum muted">Call {pv.calls_used + 1} of {pv.calls_cap} this month, {pv.tokens_used} of {pv.tokens_cap} tokens used</span>
      <span class="spacer"></span>
      <button class="primary" disabled={busy || over || !text.trim()} onclick={send}>Send</button>
    </div>
    {#if answer}
      <h4>{mode === 'ideas' ? 'Ideas' : 'Answer'} (plain text from the model; treat it as untrusted)</h4>
      {#if mode === 'ideas'}<p class="small muted">Nothing here has been sent or run. To try an idea, build the request yourself in the Repeater; it goes through the scope.</p>{/if}
      <pre class="plain answer" aria-label="Model answer">{answer.text}</pre>
      {#if answer.truncated}<p class="small muted">The answer was cut to the size limit.</p>{/if}
    {/if}
  {:else if !error}
    <p class="muted small">Preparing the preview…</p>
  {/if}
</section>

<style>
  .ai { border-bottom: 1px solid var(--border-subtle); padding: .4rem .6rem; display: flex; flex-direction: column; gap: .3rem; max-height: 22rem; overflow: auto; }
  .head, .row { display: flex; gap: .5rem; align-items: center; }
  textarea { font-family: var(--font-mono); width: 100%; box-sizing: border-box; }
  .plain { white-space: pre-wrap; overflow-wrap: anywhere; margin: .2rem 0; }
  .answer { border-left: 3px solid var(--info); padding-left: .5rem; }
  h4 { margin: .3rem 0 0; }
</style>
