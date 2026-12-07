<script lang="ts">
  import EmptyState from './EmptyState.svelte';
  // The query parameters of the request line, one row each. A row is the raw text of that piece of the URL, so editing
  // one row never changes another (see lib/params.ts). Unticking a row takes it out of the sent URL but keeps it here.
  import { decodeForDisplay, joinParam, splitParam, type Param } from '../lib/params';

  let { params, readOnly = false, onchange }: { params: Param[]; readOnly?: boolean; onchange: (p: Param[]) => void } = $props();

  const set = (i: number, patch: Partial<Param>) => onchange(params.map((p, k) => (k === i ? { ...p, ...patch } : p)));
  function edit(i: number, part: 'name' | 'value', v: string) {
    const cur = splitParam(params[i]!.raw);
    set(i, { raw: part === 'name' ? joinParam(v, cur.value) : joinParam(cur.name, v) });
  }
  const add = () => onchange([...params, { raw: '=', enabled: true }]);
  const remove = (i: number) => onchange(params.filter((_, k) => k !== i));
</script>

<div class="params">
  <div class="small muted pad">
    Query parameters of the request line, as written (<code>+</code>, <code>%20</code> and bad escapes are kept). Untick one to leave it out of the sent request without losing it.
  </div>
  <div class="rows" role="group" aria-label="Query parameters">
    {#each params as p, i (i)}
      {@const kv = splitParam(p.raw)}
      <div class="row" class:off={!p.enabled}>
        <input type="checkbox" checked={p.enabled} disabled={readOnly} aria-label="Send parameter {i + 1}" onchange={(e) => set(i, { enabled: e.currentTarget.checked })} />
        <input class="mono name" value={kv.name} disabled={readOnly} placeholder="name" aria-label="Parameter {i + 1} name" title={decodeForDisplay(kv.name)} oninput={(e) => edit(i, 'name', e.currentTarget.value)} />
        <input class="mono val" value={kv.value ?? ''} disabled={readOnly} placeholder={kv.value === null ? 'no value' : 'value'} aria-label="Parameter {i + 1} value" title={decodeForDisplay(kv.value ?? '')} oninput={(e) => edit(i, 'value', e.currentTarget.value)} />
        <button class="ghost" disabled={readOnly} aria-label="Remove parameter {i + 1}" onclick={() => remove(i)}>×</button>
      </div>
    {:else}
      <EmptyState title="No query parameters.">Add one below, or edit the request line.</EmptyState>
    {/each}
  </div>
  <div class="pad"><button disabled={readOnly} onclick={add}>Add parameter</button></div>
</div>

<style>
  .params { display: flex; flex-direction: column; min-height: 0; overflow: auto; flex: 1; }
  .rows { display: flex; flex-direction: column; gap: .2rem; padding: .25rem .5rem; }
  .row { display: flex; gap: .4rem; align-items: center; }
  .row.off .name, .row.off .val { opacity: .55; text-decoration: line-through; }
  .name { flex: 1 1 30%; min-width: 0; }
  .val { flex: 2 1 50%; min-width: 0; }
  .pad { padding: .25rem .5rem; }
</style>
