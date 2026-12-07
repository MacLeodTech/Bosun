// The one row-height function. VirtualList positions rows from a fixed px height, so the list maths (the
// `rowHeight` prop) and the row CSS (`--row-h`, set through the `css` action) must come from the same number, or
// rows clip or overlap when the density or the editor font size changes.

export type TableDensity = 'compact' | 'comfortable';

/** Line box of one text line: the data font at 1.4, rounded up to a whole px. */
export function lineHeight(editorFontSize: number): number {
  return Math.ceil(editorFontSize * 1.4);
}

/** Row height in px for a table of the given density and data font size. Never below 20 (a pointer target). */
export function rowHeight(tableDensity: TableDensity, editorFontSize: number): number {
  const pad = tableDensity === 'comfortable' ? 9 : 3;
  return Math.max(20, lineHeight(editorFontSize) + pad);
}
