// State of the application shell that panels, the header and the status bar all read.

import type { EncryptionInfo } from './types';

class Shell {
  /** Intercept queues that are switched on (shown as a count on the Intercept tab). */
  held = $state(0);
  /** Bumped when another project is opened: every panel remounts with the new project's data. */
  generation = $state(0);
  project = $state('');
  /** The open project is temporary: it is gone when Bosun closes. */
  temporary = $state(false);
  lost = $state<{ n: number; error: string } | null>(null);
  /** The Layouts dialog is open. */
  layoutDialog = $state(false);
  /** The command palette is open, and what it starts with ("" or a mode prefix such as "#"). */
  palette = $state(false);
  paletteStart = $state('');
  /** The keyboard shortcuts overlay is open. */
  help = $state(false);
  /** The open project's encryption state (null until loaded). A locked project serves no content. */
  encryption = $state<EncryptionInfo | null>(null);
}

export const shell = new Shell();
