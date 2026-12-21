<script lang="ts">
  // The desktop app's update checks. The app checks in its own process and only tells; installing needs an admin's
  // click here (two steps), and the app itself downloads the file and checks its signature. The switch is an admin's; machine policy and package installs lock it (the server refuses a change then).
  // The notes of a release are shown as text, never as links or markup.
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import type { components } from '../lib/api-types';

  type Status = components['schemas']['DesktopUpdate'];

  let { status = $bindable() }: { status: Status } = $props();
  let busy = $state(false);
  let confirming = $state(false);
  let installing = $state(false);

  const canEdit = $derived(session.can('admin') && !status.locked);
  const when = $derived(status.checked_at ? new Date(status.checked_at * 1000).toLocaleString() : 'not yet');

  async function set(on: boolean) {
    busy = true;
    try {
      await api.put('/desktop/update/settings', { check_updates: on });
      status = { ...status, enabled: on, reason: 'your setting' };
      toasts.push({ text: on ? 'Update checks are on.' : 'Update checks are off.' });
    } catch (e) {
      toasts.push({ text: `Could not change that: ${e instanceof Error ? e.message : e}` });
    } finally {
      busy = false;
    }
  }

  async function install() {
    busy = true;
    try {
      await api.post('/desktop/update/install', {});
      installing = true;
      confirming = false;
      toasts.push({ text: 'Downloading the update. Bosun restarts when it is installed.' });
    } catch (e) {
      toasts.push({ text: `Could not start the update: ${e instanceof Error ? e.message : e}` });
    } finally {
      busy = false;
    }
  }
</script>

<p class="small muted">
  Bosun checks once a day for a newer signed release and tells you here. It never installs one by itself (you confirm first), and with checks off
  it makes no request at all.
</p>
<label class="small">
  <input type="checkbox" checked={status.enabled} disabled={!canEdit || busy} onchange={(e) => set(e.currentTarget.checked)} />
  Check for updates
</label>
<div class="small muted">{status.reason}{status.locked ? ' (it cannot be changed here)' : ''}</div>
<div class="small">Version {status.current}. Last check: {when}.</div>
{#if status.available}
  <div class="small" data-testid="update-available">
    <strong>Version {status.available.version} is available.</strong>
    {#if status.available.notes}<pre class="sel">{status.available.notes}</pre>{/if}
    {#if installing}
      <div class="muted">Installing. The app restarts by itself; if it does not, an error appears below after the next check.</div>
    {:else if !session.can('admin')}
      <div class="muted">An admin can install it.</div>
    {:else if !confirming}
      <button type="button" disabled={busy} onclick={() => (confirming = true)}>Install and restart…</button>
    {:else}
      <div>
        Bosun downloads the signed update, checks its signature, installs it and restarts. Anything running stops.
        <button class="primary" data-testid="update-install-confirm" disabled={busy} onclick={install}>Install now</button>
        <button type="button" disabled={busy} onclick={() => (confirming = false)}>Cancel</button>
      </div>
    {/if}
  </div>
{/if}
{#if status.error}<div class="small error">{status.error}</div>{/if}
