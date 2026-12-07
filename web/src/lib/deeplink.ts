// Addresses of the form `#<panel>`, `#<panel>?flow=<id>` or `#<panel>?section=<name>` (a section of Settings), so a link
// or a reload opens the same panel and request.
// Anything else (such as the first-run `#setup=...` link) is not ours and parses to nothing.

export interface Link { panel: string | null; flow: number | null; section: string | null }

export function parseHash(hash: string, isPanel: (id: string) => boolean): Link {
  const h = hash.replace(/^#/, '');
  const q = h.indexOf('?');
  const name = q < 0 ? h : h.slice(0, q);
  const panel = isPanel(name) ? name : null;
  let flow: number | null = null;
  let section: string | null = null;
  if (panel && q >= 0) {
    const rest = h.slice(q + 1);
    const m = /^flow=(\d{1,12})$/.exec(rest);
    if (m) flow = Number(m[1]);
    const s = /^section=([a-z][a-z0-9-]{0,31})$/.exec(rest);
    if (s) section = s[1]!;
  }
  return { panel, flow, section };
}

export function buildHash(panel: string, flow: number | null, section: string | null = null): string {
  return `#${panel}${flow !== null ? `?flow=${flow}` : section ? `?section=${section}` : ''}`;
}
