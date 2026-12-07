<script lang="ts">
  // What a panel shows when it has nothing yet: what is missing, why, and the one thing to do next.
  import type { Snippet } from 'svelte';

  let { title, children, actions, busy = false }: { title: string; children?: Snippet; actions?: Snippet; busy?: boolean } = $props();
</script>

<div class="empty-state" role={busy ? 'status' : undefined} aria-busy={busy || undefined}>
  <p class="title">{#if busy}<span class="spin" aria-hidden="true"></span>{/if}{title}</p>
  {#if children}<p class="why muted small">{@render children()}</p>{/if}
  {#if actions}<div class="acts">{@render actions()}</div>{/if}
</div>

<style>
  .empty-state { padding: var(--sp-5) var(--sp-4); display: flex; flex-direction: column; gap: var(--sp-2); align-items: flex-start; max-width: 40rem; }
  .title { margin: 0; font-weight: 600; }
  .why { margin: 0; }
  .acts { display: flex; gap: var(--sp-2); flex-wrap: wrap; margin-top: var(--sp-1); }
  .spin { display: inline-block; width: .9em; height: .9em; margin-right: var(--sp-2); vertical-align: -.1em; border: 2px solid var(--border-strong); border-top-color: var(--accent); border-radius: 50%; animation: es-spin 1s linear infinite; }
  @keyframes es-spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spin { animation: none; } }
</style>
