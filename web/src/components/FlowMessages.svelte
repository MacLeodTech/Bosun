<script lang="ts">
  // The request and response of one stored flow in the shared message viewer, loaded the way the History detail
  // does it (head and first page, more on demand). Used by the Intruder results and the Findings panel.
  import { api } from '../lib/api';
  import { bytesToB64 } from '../lib/bytes';
  import { bodyUrl, loadMore, loadPart, type Loaded } from '../lib/flowbody';
  import type { FlowMeta } from '../lib/types';
  import MessageView from './MessageView.svelte';

  let { flowId }: { flowId: number } = $props();

  let meta = $state<FlowMeta | null>(null);
  let req = $state<Loaded | null>(null);
  let resp = $state<Loaded | null>(null);
  let error = $state('');

  const join = (l: Loaded) => {
    const out = new Uint8Array(l.head.length + l.body.length);
    out.set(l.head, 0);
    out.set(l.body, l.head.length);
    return out;
  };
  const toB64 = (l: Loaded | null) => (l ? bytesToB64(join(l)) : null);

  $effect(() => {
    const id = flowId;
    let live = true;
    meta = null;
    req = null;
    resp = null;
    error = '';
    (async () => {
      try {
        const m = await api.get<FlowMeta>(`/flows/${id}`);
        const [a, b] = await Promise.all([loadPart(m, 'request', m.request), m.response ? loadPart(m, 'response', m.response) : null]);
        if (!live) return;
        meta = m;
        req = a;
        resp = b;
      } catch (e) {
        if (live) error = e instanceof Error ? e.message : String(e);
      }
    })();
    return () => {
      live = false;
    };
  });

  async function more(which: 'req' | 'resp', decoded: boolean) {
    const m = meta;
    const cur = which === 'req' ? req : resp;
    if (!m || !cur) return;
    const next = await loadMore(m, which === 'req' ? 'request' : 'response', cur, decoded);
    if (meta !== m) return;
    if (which === 'req') req = next;
    else resp = next;
  }
</script>

{#if error}
  <p class="muted pad" role="alert">{error}</p>
{:else if !meta}
  <p class="muted pad">Loading…</p>
{:else}
  <div class="pair" data-testid="flow-messages">
    <MessageView
      title="Request"
      role="request"
      scheme={meta.scheme}
      raw={toB64(req)}
      rawRemaining={req ? req.bodyLen - req.body.length : 0}
      onMore={(d) => more('req', d)}
      downloadHref={bodyUrl(meta.id, 'request')}
    />
    <MessageView
      title={meta.response_truncated ? 'Response (truncated)' : 'Response'}
      role="response"
      rpcPath={meta.path.split(/[?#]/)[0]}
      raw={toB64(resp)}
      decodedBody={resp?.decoded ? bytesToB64(resp.decoded) : null}
      rawRemaining={resp ? resp.bodyLen - resp.body.length : 0}
      decodedMore={resp?.decodedMore ?? false}
      onMore={(d) => more('resp', d)}
      downloadHref={resp ? bodyUrl(meta.id, 'response') : ''}
    />
  </div>
{/if}

<style>
  .pad { padding: .5rem .75rem; margin: 0; }
  .pair { display: grid; grid-template-columns: 1fr 1fr; gap: .5rem; height: 22rem; min-height: 0; padding: .5rem; }
</style>
