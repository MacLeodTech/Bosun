<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { shell } from '../lib/shell.svelte';
  import { session } from '../lib/session.svelte';
  import { fmtTime } from '../lib/bytes';
  import type { EncryptionInfo } from '../lib/types';

  /** Only the unlock box, for the bar shown while a project is locked. */
  let { compact = false }: { compact?: boolean } = $props();

  const admin = $derived(session.can('admin'));
  const info = $derived(shell.encryption);
  let pass = $state('');
  let pass2 = $state('');
  let oldPass = $state('');
  let newPass = $state('');
  let msg = $state('');
  let error = $state('');
  let busy = $state(false);

  export async function refresh() {
    shell.encryption = await api.get<EncryptionInfo>('/encryption');
  }
  onMount(() => {
    refresh().catch(() => {});
  });

  async function run(f: () => Promise<EncryptionInfo>, ok: string) {
    error = '';
    msg = '';
    busy = true;
    try {
      const was = shell.encryption?.locked;
      shell.encryption = await f();
      pass = pass2 = oldPass = newPass = '';
      msg = ok;
      // Panels reload their data once content is served again.
      if (was && !shell.encryption.locked) shell.generation++;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  const unlock = () => run(() => api.post<EncryptionInfo>('/encryption/unlock', { passphrase: pass }), 'Unlocked.');
  const lock = () => run(() => api.post<EncryptionInfo>('/encryption/lock'), 'Locked. Nothing is served or recorded until it is unlocked.');
  const enable = () => {
    if (pass !== pass2) {
      error = 'The two passphrases differ.';
      return;
    }
    if (!confirm('Encrypt this project? There is no way to open it without the passphrase: if you lose it, the recorded bodies are gone.')) return;
    return run(() => api.post<EncryptionInfo>('/encryption/enable', { passphrase: pass }), 'Encrypted.');
  };
  const decrypt = () => {
    if (!confirm('Turn encryption off? Everything recorded is stored as plain text again, so a copy of the project file can be read by anyone. This can take a while on a large project.')) return;
    return run(() => api.post<EncryptionInfo>('/encryption/decrypt', { passphrase: pass }), 'Decrypted. This project is stored as plain text again.');
  };
  const change = () => run(() => api.post<EncryptionInfo>('/encryption/passphrase', { old_passphrase: oldPass, new_passphrase: newPass }), 'Passphrase changed.');
  const rotate = () => {
    if (!confirm('Replace the project key and re-seal everything? This can take a while on a large project.')) return;
    return run(() => api.post<EncryptionInfo>('/encryption/rotate', { passphrase: pass }), 'Key replaced.');
  };
</script>

{#if compact}
  {#if info?.locked}
    <div class="bar" role="alert">
      <strong>This project is encrypted and locked.</strong>
      {#if admin}
        <form onsubmit={(e) => { e.preventDefault(); void unlock(); }}>
          <input type="password" bind:value={pass} placeholder="Passphrase" aria-label="Project passphrase" autocomplete="off" />
          <button class="primary" disabled={busy || !pass}>Unlock</button>
        </form>
      {:else}
        <span>An administrator must unlock it.</span>
      {/if}
      {#if error}<span class="err">{error}</span>{/if}
    </div>
  {/if}
{:else if info}
  <h2>Encryption</h2>
  <div class="box">
    {#if !info.encrypted}
      <p class="muted small">
        Not encrypted. Encrypting seals every recorded body, header block and WebSocket payload, and the text fields that can carry secrets
        (query strings, notes, issue details, Intruder and scan results, Repeater tabs), with a key that only the passphrase opens, so a copy of
        the project file holds ciphertext only. Search inside bodies is turned off (the index would be the text). Host, port, method, path
        without its query string, status, sizes, times and tags stay readable, so the history and the site map still filter. Proxy recording
        and the engine's own reads need the project unlocked.
      </p>
      {#if admin}
        <div class="row">
          <input type="password" bind:value={pass} placeholder="Passphrase (12 or more characters)" aria-label="New passphrase" autocomplete="new-password" />
          <input type="password" bind:value={pass2} placeholder="Repeat" aria-label="Repeat the passphrase" autocomplete="new-password" />
          <button class="primary" onclick={enable} disabled={busy || pass.length < 12 || !pass2}>Encrypt this project</button>
        </div>
      {/if}
    {:else}
      <p>
        Encrypted, <strong>{info.locked ? 'locked' : 'unlocked'}</strong>.
        {#if info.changed_ms}<span class="muted small">Key or passphrase last changed {fmtTime(info.changed_ms)}.</span>{/if}
        <span class="muted small">Argon2id, {Math.round((info.kdf_m_kib ?? 0) / 1024)} MiB, {info.kdf_t} passes.</span>
      </p>
      {#if admin}
        <div class="row">
          <input type="password" bind:value={pass} placeholder="Passphrase" aria-label="Project passphrase" autocomplete="off" />
          {#if info.locked}
            <button class="primary" onclick={unlock} disabled={busy || !pass}>Unlock</button>
          {:else}
            <button onclick={lock} disabled={busy}>Lock now</button>
          {/if}
          <button onclick={rotate} disabled={busy || !pass} title="Replace the project key and re-seal everything (needs the passphrase above)">Replace key</button>
          <button onclick={decrypt} disabled={busy || !pass} title="Store everything as plain text again and rebuild the search index (needs the passphrase above)">Turn encryption off</button>
        </div>
        <div class="row">
          <input type="password" bind:value={oldPass} placeholder="Current passphrase" aria-label="Current passphrase" autocomplete="off" />
          <input type="password" bind:value={newPass} placeholder="New passphrase (12 or more)" aria-label="New passphrase" autocomplete="new-password" />
          <button onclick={change} disabled={busy || !oldPass || newPass.length < 12}>Change passphrase</button>
        </div>
      {/if}
    {/if}
    {#if error}<p class="error">{error}</p>{/if}
    {#if msg}<p class="ok">{msg}</p>{/if}
  </div>
{/if}

<style>
  .bar { padding: .3rem .75rem; background: var(--bad); color: var(--on-accent); display: flex; gap: .75rem; align-items: center; flex-wrap: wrap; }
  .bar form { display: flex; gap: .4rem; align-items: center; }
  .err { font-size: .85rem; }
  .box { padding: 0 .5rem; }
  .row { display: flex; gap: .5rem; align-items: center; padding: .25rem 0; flex-wrap: wrap; }
  h2 { margin: 1rem .5rem .25rem; }
</style>
