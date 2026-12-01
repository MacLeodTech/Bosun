<script lang="ts">
  // The evidence of an issue: the text around each highlighted range, read from the stored message. Shared by the
  // Issues and Technology panels. Everything shown is the target's text, rendered as text only (never as markup).
  import { api } from '../lib/api';
  import { b64ToBytes } from '../lib/bytes';
  import { concat, loadPart, type PartName } from '../lib/flowbody';
  import type { FlowMeta } from '../lib/types';
  import type { components } from '../lib/api-types';

  type Evidence = components['schemas']['Evidence'];
  let { flowId, evidence }: { flowId: number | null | undefined; evidence: Evidence[] } = $props();

  interface Excerpt {
    part: string;
    before: string;
    hit: string;
    after: string;
    note: string;
  }
  let excerpts = $state<Excerpt[]>([]);
  let excerptNote = $state('');
  const CONTEXT = 160;
  const dec = new TextDecoder('utf-8', { fatal: false });

  function cut(bytes: Uint8Array, ev: Evidence, part: string): Excerpt {
    const s = Math.min(ev.start, bytes.length);
    const e = Math.min(Math.max(ev.end, s), bytes.length);
    if (e <= s) return { part, before: '', hit: '', after: '', note: 'This part of the message is not loaded here; open the request.' };
    const a = Math.max(0, s - CONTEXT);
    const b = Math.min(bytes.length, e + CONTEXT);
    return {
      part,
      before: (a > 0 ? '… ' : '') + dec.decode(bytes.subarray(a, s)),
      hit: dec.decode(bytes.subarray(s, Math.min(e, s + 2000))),
      after: dec.decode(bytes.subarray(e, b)) + (b < bytes.length ? ' …' : ''),
      note: '',
    };
  }

  $effect(() => {
    const id = flowId;
    const ranges = evidence;
    excerpts = [];
    excerptNote = '';
    if (id == null) {
      excerptNote = 'The request this was found in has been deleted.';
      return;
    }
    if (!ranges.length) {
      excerptNote = 'Nothing to highlight: the problem is something the response lacks.';
      return;
    }
    let live = true;
    (async () => {
      try {
        const meta = await api.get<FlowMeta>(`/flows/${id}`);
        const loaded = new Map<string, Uint8Array>();
        const out: Excerpt[] = [];
        for (const ev of ranges) {
          const part: PartName = ev.part === 'request' ? 'request' : 'response';
          const info = meta[part];
          if (!info) continue;
          if (!loaded.has(part)) {
            const l = await loadPart(meta, part, info);
            loaded.set(part, concat(b64ToBytes(info.head), l.body));
          }
          out.push(cut(loaded.get(part)!, ev, part));
        }
        if (live) excerpts = out;
      } catch (e) {
        if (live) excerptNote = `Could not load the evidence: ${e instanceof Error ? e.message : e}`;
      }
    })();
    return () => {
      live = false;
    };
  });
</script>

{#each excerpts as x, n (n)}
  <pre class="ev" aria-label="Evidence in the {x.part}">{x.before}<mark>{x.hit}</mark>{x.after}{#if x.note}{x.note}{/if}</pre>
{/each}
{#if excerptNote}<p class="muted small">{excerptNote}</p>{/if}

<style>
  .ev { font-family: var(--font-mono); font-size: var(--fs-data); white-space: pre-wrap; overflow-wrap: anywhere; border: 1px solid var(--border-subtle); padding: .4rem; margin: .3rem 0; }
  .ev mark { background: var(--warn); color: var(--on-accent); }
</style>
