<script lang="ts">
  // What a panel shows when loading failed: what happened, and one action (usually "Try again").
  import type { Snippet } from 'svelte';

  let { title, detail = '', retry, children }: { title: string; detail?: string; retry?: () => void; children?: Snippet } = $props();
</script>

<div class="error-state" role="alert">
  <p class="title">{title}</p>
  {#if detail}<p class="muted small detail">{detail}</p>{/if}
  {#if children}<p class="muted small">{@render children()}</p>{/if}
  {#if retry}<div><button type="button" onclick={retry}>Try again</button></div>{/if}
</div>

<style>
  .error-state { padding: var(--sp-5) var(--sp-4); display: flex; flex-direction: column; gap: var(--sp-2); align-items: flex-start; max-width: 40rem; }
  .title { margin: 0; font-weight: 600; color: var(--bad); }
  .detail { margin: 0; overflow-wrap: anywhere; }
  p { margin: 0; }
</style>
