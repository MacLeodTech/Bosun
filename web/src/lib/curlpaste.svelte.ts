// State of the "Paste curl" dialog of the Repeater, and the one function the command palette calls to open it.

import { workspace } from './workspace.svelte';

class CurlPaste {
  open = $state(false);
  /** Text to start the dialog with (a paste that looked like a curl command). */
  text = $state('');
}

export const curlPaste = new CurlPaste();

/** Show the Repeater with the "Paste curl" dialog open. Parses and creates nothing until the person asks. */
export function openCurlPaste(text = ''): void {
  curlPaste.text = text;
  curlPaste.open = true;
  workspace.open('repeater');
}

/** True when pasted text is worth offering to read as curl. */
export const looksLikeCurl = (s: string) => /^\s*(\$\s+)?curl(\s|$)/.test(s);
