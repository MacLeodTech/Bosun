// Small pure helpers for the tab strip (no DOM, so web/tests can run them).

/**
 * Scroll speed (px per frame, negative = left) for a pointer at `x` over a strip spanning `left`..`right`: zero in
 * the middle, rising to `max` at the very edge, within `zone` px of it.
 */
export function edgeSpeed(x: number, left: number, right: number, zone = 40, max = 16): number {
  if (right - left < zone * 2) return 0;
  if (x < left + zone) return -Math.min(max, Math.ceil(((left + zone - x) / zone) * max));
  if (x > right - zone) return Math.min(max, Math.ceil(((x - (right - zone)) / zone) * max));
  return 0;
}

/** The scrollLeft that brings an item (offset and width inside the scroller) fully into view, or the current one. */
export function revealOffset(scrollLeft: number, viewport: number, itemLeft: number, itemWidth: number): number {
  if (itemLeft < scrollLeft) return itemLeft;
  if (itemLeft + itemWidth > scrollLeft + viewport) return itemLeft + itemWidth - viewport;
  return scrollLeft;
}
