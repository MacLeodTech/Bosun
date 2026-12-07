<script lang="ts">
  // Who is signed in, the colour theme (system, dark, high-contrast dark, light) and sign out, in one menu.
  import { session } from '../lib/session.svelte';
  import { theme, themeChoices } from '../lib/theme.svelte';
  import type { MenuItem } from '../lib/menu';
  import Menu from './Menu.svelte';

  const items = $derived<MenuItem[]>([
    { kind: 'heading', label: 'Theme' },
    ...themeChoices.map(([v, label]): MenuItem => ({ label, checked: theme.pref === v, run: () => theme.set(v) })),
    { kind: 'sep' },
    { label: 'Sign out', run: () => session.logout() },
  ]);
  const who = $derived(session.me ? `${session.me.user.username} (${session.me.user.role})` : 'Account');
</script>

<Menu label={who} title="Account: theme and sign out" {items} />
