<script lang="ts">
  // The target's scope at a glance, in the header: a colour dot AND the text of its state (colour never carries
  // meaning alone), with a warning when interception is on or the project is temporary. Click opens Target; the pencil
  // (tester role) edits the name and colour in a small popover.
  import { shell } from '../lib/shell.svelte';
  import { session } from '../lib/session.svelte';
  import { workspace } from '../lib/workspace.svelte';
  import { historyView } from '../lib/historyView.svelte';
  import { buildHash } from '../lib/deeplink';
  import { scopeInfo, COLOURS, type Colour } from '../lib/scopeinfo.svelte';

  let editing = $state(false);
  let name = $state('');
  let colour = $state<Colour | ''>('');
  let err = $state('');
  let host = $state<HTMLElement | undefined>();
  let pencil = $state<HTMLButtonElement | undefined>();
  let nameInput = $state<HTMLInputElement | undefined>();

  const s = $derived(scopeInfo.summary);
  const detail = $derived(
    s
      ? `${scopeInfo.name || 'Unnamed scope'}${scopeInfo.colour ? `, ${scopeInfo.colour}` : ''}. ${s.include_rules} include and ${s.exclude_rules} exclude rules; ${s.hosts_in_scope} hosts in scope, ${s.hosts_out_of_scope} out. Open Target.`
      : 'Open Target',
  );

  function openTarget() {
    workspace.open('target');
    history.replaceState(null, '', buildHash('target', historyView.openId));
  }

  async function edit() {
    name = scopeInfo.name;
    colour = scopeInfo.colour ?? '';
    err = '';
    editing = true;
    await Promise.resolve();
    nameInput?.focus();
  }
  function close(refocus = true) {
    editing = false;
    if (refocus) pencil?.focus();
  }
  async function save() {
    try {
      await scopeInfo.save(name, colour || null);
      close();
    } catch (e) {
      err = e instanceof Error ? e.message : 'Could not save.';
    }
  }
  function onPointer(e: PointerEvent) {
    if (editing && host && !host.contains(e.target as globalThis.Node)) close(false);
  }
</script>

<svelte:window onpointerdown={onPointer} />

<span class="scope" bind:this={host}>
  <button type="button" class="chip" title={detail} onclick={openTarget}>
    {#if scopeInfo.colour}<span class="dot c-{scopeInfo.colour}" role="img" aria-label={scopeInfo.colour}></span>{:else}<span class="dot c-none" aria-hidden="true"></span>{/if}
    <span class="txt" class:dim={!s || s.include_rules === 0}>{scopeInfo.text}</span>
    {#if shell.held > 0}<span class="warn">Intercept on</span>{/if}
    {#if shell.temporary}<span class="warn">Temporary project</span>{/if}
  </button>
  {#if session.can('tester')}
    <button type="button" class="ghost edit" aria-label="Edit scope name and colour" title="Edit scope name and colour" aria-expanded={editing} bind:this={pencil} onclick={() => (editing ? close() : edit())}>✎</button>
  {/if}
  {#if editing}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <form class="pop" aria-label="Scope name and colour" onsubmit={(e) => { e.preventDefault(); void save(); }} onkeydown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } }}>
      <label>Name <input bind:this={nameInput} bind:value={name} maxlength="60" placeholder="Unnamed scope" /></label>
      <label>Colour
        <select bind:value={colour}>
          <option value="">None</option>
          {#each COLOURS as c (c)}<option value={c}>{c[0]!.toUpperCase() + c.slice(1)}</option>{/each}
        </select>
      </label>
      {#if err}<p class="error" role="alert">{err}</p>{/if}
      <div class="btns"><button type="button" onclick={() => close()}>Cancel</button><button class="primary" type="submit">Save</button></div>
    </form>
  {/if}
</span>

<style>
  .scope { position: relative; display: inline-flex; align-items: center; min-width: 0; }
  .chip { display: inline-flex; align-items: center; gap: var(--sp-2); min-height: var(--ctl-h); max-width: 28rem; min-width: 0; padding: 0 var(--sp-3); background: var(--surface-2); }
  .txt { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .txt.dim { color: var(--text-2); }
  .warn { flex: none; padding: 0 var(--sp-2); border: 1px solid var(--warn); border-radius: 8px; color: var(--warn); font-size: var(--fs-xs); white-space: nowrap; }
  .dot { flex: none; width: 10px; height: 10px; border-radius: 50%; box-shadow: 0 0 0 1px var(--border-strong); }
  .c-none { background: transparent; }
  .c-red { background: #e5534b; } .c-orange { background: #e8883a; } .c-yellow { background: #d4b11f; } .c-green { background: #3fb950; }
  .c-teal { background: #2bb5a5; } .c-blue { background: #4c8dff; } .c-purple { background: #a371f7; } .c-grey { background: #8b949e; }
  .edit { min-width: var(--ctl-h); min-height: var(--ctl-h); }
  .pop { position: absolute; left: 0; top: 100%; margin-top: 2px; z-index: 50; display: grid; gap: var(--sp-2); padding: var(--sp-3); min-width: 16rem; background: var(--surface-1); border-radius: var(--radius); box-shadow: var(--elev-menu); }
  label { display: grid; gap: var(--sp-1); }
  .btns { display: flex; justify-content: flex-end; gap: var(--sp-2); }
  .error { margin: 0; }
  @media (forced-colors: active) { .dot { forced-color-adjust: none; } }
</style>
