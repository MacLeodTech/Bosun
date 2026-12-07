<script lang="ts">
  // "Paste curl": the text goes to the server's parser (parse only; nothing is sent, no file is read), the result is
  // shown with everything that was ignored, dropped or refused and why, and only then does the person create tabs.
  import { parseCurl, type CurlParseReply } from '../lib/api';
  import { curlPaste } from '../lib/curlpaste.svelte';

  let { oncreate }: { oncreate: (requests: CurlParseReply['requests']) => number } = $props();

  let dlg = $state<HTMLDialogElement | undefined>();
  let box = $state<HTMLTextAreaElement | undefined>();
  let text = $state('');
  let busy = $state(false);
  let error = $state('');
  let result = $state<CurlParseReply | null>(null);
  let made = $state<number | null>(null);

  $effect(() => {
    if (!dlg) return;
    if (curlPaste.open && !dlg.open) {
      text = curlPaste.text;
      error = '';
      result = null;
      made = null;
      dlg.showModal();
      box?.focus();
    } else if (!curlPaste.open && dlg.open) dlg.close();
  });

  async function parse() {
    error = '';
    result = null;
    made = null;
    busy = true;
    try {
      result = await parseCurl(text);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
  function create() {
    if (!result) return;
    made = oncreate(result.requests);
    if (made > 0 && !result.rejected.length) curlPaste.open = false;
  }
  const noteLabel = { ignored: 'ignored', dropped: 'dropped', refused: 'refused' } as const;
</script>

<dialog bind:this={dlg} aria-labelledby="curl-title" onclose={() => (curlPaste.open = false)}>
  <h2 id="curl-title">Paste curl</h2>
  <p class="small muted">Paste one or more curl commands. They are only read here: nothing is sent, and no file the command names is read. Each one becomes a Repeater tab for you to review and send.</p>
  <textarea bind:this={box} class="mono" rows="6" aria-label="curl command" spellcheck="false" bind:value={text}
    onkeydown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void parse(); } }}></textarea>
  <div class="actions">
    <button class="primary" disabled={busy || !text.trim()} onclick={parse}>{busy ? 'Reading…' : 'Read command'}</button>
    <span class="small muted">Ctrl+Enter</span>
    <span class="spacer"></span>
    <button onclick={() => (curlPaste.open = false)}>Close</button>
  </div>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if result}
    <div class="result" role="region" aria-label="What was read">
      {#each result.requests as r, i (i)}
        <div class="req">
          <div><b>{r.method}</b> <span class="mono">{r.url}</span> <span class="muted small">(command {r.command})</span></div>
          {#each r.notes as n, k (k)}
            <div class="note small" data-kind={n.kind}><span class="kind">{noteLabel[n.kind]}</span> {#if n.flag}<code>{n.flag}</code>{/if} {n.reason}</div>
          {/each}
        </div>
      {/each}
      {#each result.rejected as r, i (i)}
        <div class="req refused">
          <div><b>Command {r.command} was not created.</b></div>
          {#each r.notes as n, k (k)}
            <div class="note small" data-kind={n.kind}><span class="kind">{noteLabel[n.kind]}</span> {#if n.flag}<code>{n.flag}</code>{/if} {n.reason}</div>
          {/each}
        </div>
      {/each}
      {#if !result.requests.length && !result.rejected.length}<p class="muted">No curl command was found in the text.</p>{/if}
      {#if result.requests.length}
        <div class="actions">
          <button class="primary" onclick={create}>Create {result.requests.length} tab{result.requests.length === 1 ? '' : 's'}</button>
          {#if made !== null}<span role="status" class="small">{made} tab{made === 1 ? '' : 's'} created, not sent.</span>{/if}
        </div>
      {/if}
    </div>
  {/if}
</dialog>

<style>
  dialog { width: min(48rem, 92vw); max-height: 85vh; overflow: auto; padding: .75rem 1rem 1rem; color: var(--text-1); background: var(--surface-1); border: 1px solid var(--border-strong); border-radius: var(--radius); }
  dialog::backdrop { background: rgb(0 0 0 / .45); }
  textarea { width: 100%; box-sizing: border-box; resize: vertical; }
  .actions { display: flex; gap: .5rem; align-items: center; margin-top: .5rem; }
  .result { margin-top: .5rem; display: flex; flex-direction: column; gap: .5rem; }
  .req { border: 1px solid var(--border-subtle); border-radius: 4px; padding: .35rem .5rem; word-break: break-all; }
  .req.refused { border-color: var(--bad); }
  .note { padding-left: .5rem; }
  .kind { display: inline-block; min-width: 4.5rem; font-weight: 600; }
  .note[data-kind='refused'] .kind { color: var(--bad); }
</style>
