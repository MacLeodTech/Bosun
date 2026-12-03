// "Open browser": the server starts a Chromium with its own profile that already uses the proxy and trusts the CA, so
// nothing on the machine is changed. Reachable from the top bar and the command palette as well as Settings.

import { api } from './api';
import { toasts } from './toasts.svelte';

export async function openBrowser(): Promise<void> {
  try {
    await api.post('/browser/launch');
    toasts.push({
      text: 'Browser started. It shows a bar about an unsupported command-line flag: that is expected, it is how this browser trusts only Bosun\'s CA, with nothing installed on the machine.',
      ms: 12000,
    });
  } catch (e) {
    toasts.push({ text: `Could not open the browser: ${e instanceof Error ? e.message : String(e)}`, ms: 8000 });
  }
}
