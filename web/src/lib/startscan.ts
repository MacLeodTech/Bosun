// Start a scan of what Bosun has already seen (a finished crawl, or chosen history requests) and show it.
// The engine builds the targets, the same way it does for `bosun scan`.
import { api } from './api';
import { toasts } from './toasts.svelte';
import { workspace } from './workspace.svelte';
import type { components } from './api-types';

type Scan = components['schemas']['ScanStartBody'];
// A crawl's own sign-in and the access checks go with a scan of it.
type Source =
  | { from_crawl: number; post_forms: boolean; session?: Scan['session']; session_macro?: Scan['session_macro']; access?: Scan['access'] }
  | { from_flows: number[] };

export async function startScan(source: Source): Promise<void> {
  const r = await api.post<components['schemas']['ScanInfo']>('/scan/scans', source);
  const s = r.source;
  const parts = [`Scan started: ${r.targets} target${r.targets === 1 ? '' : 's'}`];
  if (s?.out_of_scope) parts.push(`${s.out_of_scope} outside the scope`);
  if (s?.private_address) parts.push(`${s.private_address} to a private address (the scope rule needs allow private)`);
  if (s?.unusable) parts.push(`${s.unusable} could not be used`);
  toasts.push({ text: `${parts.join(', ')}.`, ms: 8000 });
  workspace.open('scans');
}
