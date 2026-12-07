<script lang="ts">
  // The header row of a panel: one primary action (give it `class="primary"`), then quiet ghost actions, then the rest
  // behind a "More" menu. Put controls in `children`, and anything that belongs at the right edge in `end`.
  // Targets are at least 24 px (WCAG 2.2, 2.5.8): see `.toolbar` in app.css.
  import type { Snippet } from 'svelte';
  import type { MenuItem } from '../lib/menu';
  import Menu from './Menu.svelte';

  let { label, children, end, overflow = [], small = false }: { label: string; children?: Snippet; end?: Snippet; overflow?: MenuItem[]; small?: boolean } = $props();
</script>

<div class="toolbar" class:small role="group" aria-label={label}>
  {@render children?.()}
  {#if end || overflow.length}<span class="spacer"></span>{/if}
  {@render end?.()}
  {#if overflow.length}<Menu label="More" title="More actions" items={overflow} />{/if}
</div>
