<script lang="ts">
  // One icon: a list of SVG path strings on the 24-unit grid, drawn with a 1.75 round stroke in the current colour.
  let { d, size = 20 }: { d: readonly string[]; size?: number } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
  {#each d as p, i (i)}<path d={p} />{/each}
</svg>
