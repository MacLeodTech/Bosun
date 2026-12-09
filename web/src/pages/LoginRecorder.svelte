<script lang="ts">
  import EmptyState from '../components/EmptyState.svelte';
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import type { components } from '../lib/api-types';

  type Recording = components['schemas']['Recording'];
  type Step = components['schemas']['RecordedStep'];
  type Spec = components['schemas']['SessionSpec'];
  type Result = components['schemas']['RecordLoginResult'];
  interface VaultEntry { id: number; name: string; kind: string; hint: string }
  interface Saved { name: string; session: Spec }

  let vault = $state<VaultEntry[]>([]);
  let saved = $state<Saved[]>([]);
  let loginUrl = $state('');
  let username = $state('');
  let usernameVault = $state('');
  let passwordVault = $state('');
  let recording = $state<Recording | null>(null);
  let picked = $state<number | null>(null);
  let busy = $state(false);
  let error = $state('');
  let notice = $state('');

  // The macro being edited. Text only: the browser's requests are shown as text, never rendered.
  let name = $state('');
  let method = $state('POST');
  let url = $state('');
  let headers = $state('');
  let body = $state('');
  let contentType = $state('');
  let capture = $state<'cookies' | 'body' | 'header'>('cookies');
  let pattern = $state('');
  let from = $state('');
  let captureHeader = $state('Authorization');
  let prefix = $state('Bearer ');
  let expStatuses = $state('401');
  let expRedirect = $state('login');
  let expBody = $state('');

  const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

  function load(s: Spec) {
    method = s.login.method ?? 'POST';
    url = s.login.url;
    headers = (s.login.headers ?? []).join('\n');
    body = s.login.body ?? '';
    contentType = s.login.content_type ?? '';
    const c = s.capture;
    capture = c.kind === 'cookies' ? 'cookies' : c.kind === 'body' ? 'body' : 'header';
    pattern = c.kind === 'body' ? c.pattern : '';
    from = c.kind === 'header' ? c.from : '';
    captureHeader = c.kind === 'cookies' ? 'Authorization' : c.header;
    prefix = c.kind === 'cookies' ? 'Bearer ' : (c.prefix ?? '');
    expStatuses = (s.expiry?.statuses ?? [401]).join(',');
    expRedirect = s.expiry?.redirect_contains ?? 'login';
    expBody = s.expiry?.body_contains ?? '';
  }

  function pick(i: number) {
    const s: Step | undefined = recording?.steps[i];
    if (!s) return;
    picked = i;
    method = s.method;
    url = s.url;
    headers = s.headers.join('\n');
    body = s.body ?? '';
    contentType = s.content_type ?? '';
  }

  function spec(): Spec {
    const cap: Spec['capture'] =
      capture === 'cookies'
        ? { kind: 'cookies' }
        : capture === 'body'
          ? { kind: 'body', pattern, header: captureHeader, prefix }
          : { kind: 'header', from, header: captureHeader, prefix };
    const statuses = expStatuses
      .split(',')
      .map((x) => Number(x.trim()))
      .filter((n) => Number.isInteger(n) && n > 0);
    return {
      login: {
        url: url.trim(),
        method: method.trim() || 'POST',
        headers: headers.split('\n').map((h) => h.trim()).filter(Boolean),
        body: body === '' ? null : body,
        content_type: contentType.trim() || null,
      },
      capture: cap,
      expiry: { statuses, redirect_contains: expRedirect.trim() || null, body_contains: expBody || null },
    };
  }

  async function refresh() {
    try {
      vault = (await api.get<{ entries: VaultEntry[] }>('/vault')).entries;
      saved = (await api.get<{ macros: Saved[] }>('/login-macros')).macros;
    } catch (e) {
      error = `Could not load the vault or the saved macros (${msg(e)}).`;
    }
  }

  async function record() {
    error = '';
    notice = '';
    recording = null;
    picked = null;
    busy = true;
    try {
      const r = await api.post<Result>('/login-recordings', {
        url: loginUrl.trim(),
        username: usernameVault ? undefined : username,
        username_vault_id: usernameVault ? Number(usernameVault) : undefined,
        password_vault_id: Number(passwordVault),
      });
      recording = r.recording;
      if (r.draft) {
        load(r.draft);
        picked = r.recording.login_step ?? null;
      } else {
        notice = 'No request with the password was seen. Pick a request below, or check the page and the credentials.';
      }
    } catch (e) {
      error = msg(e);
    } finally {
      busy = false;
    }
  }

  async function save() {
    error = '';
    notice = '';
    busy = true;
    try {
      await api.put(`/login-macros/${encodeURIComponent(name.trim())}`, spec());
      notice = `Saved "${name.trim()}".`;
      await refresh();
    } catch (e) {
      error = msg(e);
    } finally {
      busy = false;
    }
  }

  async function remove(n: string) {
    error = '';
    try {
      await api.del(`/login-macros/${encodeURIComponent(n)}`);
      await refresh();
    } catch (e) {
      error = msg(e);
    }
  }

  const canRecord = $derived(session.can('tester') && !busy && !!loginUrl.trim() && !!passwordVault && (!!usernameVault || !!username.trim()));

  onMount(refresh);
</script>

<div class="rec">
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if notice}<p class="small" role="status">{notice}</p>{/if}
  <h2>Recorded logins</h2>
  <p class="small muted">
    Bosun opens the login page in its own browser, types the credentials from the vault into the form and submits it.
    The requests it made are listed below with the password replaced by a vault placeholder: the password is never
    shown or saved, and the recording is not added to the history. Every request goes through the scope gate.
  </p>

  <h3>Record</h3>
  <div class="row">
    <input aria-label="Login page URL" placeholder="https://app.example/login" bind:value={loginUrl} />
  </div>
  <div class="row">
    <input aria-label="Username" placeholder="username" autocomplete="off" bind:value={username} disabled={!!usernameVault} />
    <select aria-label="Username vault entry" bind:value={usernameVault}>
      <option value="">username typed here</option>
      {#each vault as v (v.id)}<option value={String(v.id)}>vault: {v.name}</option>{/each}
    </select>
    <select aria-label="Password vault entry" bind:value={passwordVault}>
      <option value="">password: choose a vault entry</option>
      {#each vault as v (v.id)}<option value={String(v.id)}>vault: {v.name}</option>{/each}
    </select>
    <button class="primary" onclick={record} disabled={!canRecord}>{busy ? 'Working…' : 'Record login'}</button>
  </div>
  {#if vault.length === 0}<p class="small muted">Add the password to the Vault first.</p>{/if}

  {#if recording}
    <h3>Recorded requests ({recording.steps.length})</h3>
    {#if recording.steps.length === 0}
      <EmptyState title="The browser made no request that a login needs." />
    {:else}
      <table class="grid" aria-label="Recorded requests">
        <thead><tr><th>Login</th><th>Method</th><th>URL</th><th>Status</th><th>Notes</th></tr></thead>
        <tbody>
          {#each recording.steps as s (s.index)}
            <tr class:picked={picked === s.index}>
              <td><input type="radio" name="login-step" aria-label="Use request {s.index + 1} as the login" checked={picked === s.index} onchange={() => pick(s.index)} /></td>
              <td>{s.method}</td>
              <td class="url">{s.url}</td>
              <td>{s.status ?? ''}</td>
              <td>{[s.has_secret ? 'sends the password' : '', s.sets_cookie ? 'sets a cookie' : ''].filter(Boolean).join(', ')}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  {/if}

  <h3>Login request</h3>
  <p class="small muted">
    <code>{'{{vault:ID}}'}</code> is the password as it is, <code>{'{{vault:ID|url}}'}</code> percent-encoded,
    <code>{'{{vault:ID|json}}'}</code> escaped for JSON. Edit anything; it is checked when you save.
  </p>
  <div class="row">
    <input aria-label="Method" class="short" bind:value={method} />
    <input aria-label="URL" class="wide" bind:value={url} />
  </div>
  <label class="small" for="lr-headers">Headers, one per line (<code>Name: value</code>)</label>
  <textarea id="lr-headers" rows="3" bind:value={headers}></textarea>
  <label class="small" for="lr-body">Body</label>
  <textarea id="lr-body" rows="4" bind:value={body}></textarea>
  <div class="row">
    <input aria-label="Content type" placeholder="content type" bind:value={contentType} />
  </div>

  <h3>Keep from the answer</h3>
  <div class="row">
    <select aria-label="Capture kind" bind:value={capture}>
      <option value="cookies">every cookie it sets</option>
      <option value="body">a token from the body</option>
      <option value="header">a response header</option>
    </select>
    {#if capture === 'body'}<input aria-label="Body pattern" placeholder="regex with one group" bind:value={pattern} />{/if}
    {#if capture === 'header'}<input aria-label="From header" placeholder="response header" bind:value={from} />{/if}
    {#if capture !== 'cookies'}
      <input aria-label="Send as header" placeholder="header" bind:value={captureHeader} />
      <input aria-label="Prefix" placeholder="prefix" bind:value={prefix} />
    {/if}
  </div>

  <h3>The session has ended when</h3>
  <div class="row">
    <input aria-label="Expired statuses" placeholder="statuses, e.g. 401" bind:value={expStatuses} />
    <input aria-label="Expired redirect contains" placeholder="redirect to a URL containing" bind:value={expRedirect} />
    <input aria-label="Expired body contains" placeholder="body contains" bind:value={expBody} />
  </div>

  <h3>Save</h3>
  <div class="row">
    <input aria-label="Macro name" placeholder="name" bind:value={name} />
    <button class="primary" onclick={save} disabled={busy || !session.can('tester') || !name.trim() || !url.trim()}>Save macro</button>
  </div>

  <h3>Saved macros ({saved.length})</h3>
  {#if saved.length === 0}
    <EmptyState title="No saved login macros." />
  {:else}
    <ul aria-label="Saved macros">
      {#each saved as m (m.name)}
        <li class="row">
          <strong>{m.name}</strong> <span class="muted">{m.session.login.method ?? 'POST'} {m.session.login.url}</span>
          <button onclick={() => { name = m.name; load(m.session); }}>Edit</button>
          <button onclick={() => remove(m.name)} disabled={!session.can('tester')}>Delete</button>
        </li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .rec { overflow: auto; padding: 1rem 1.5rem; flex: 1; max-width: 70rem; }
  h2 { font-size: 1.05rem; color: var(--accent); margin: 0 0 .5rem; }
  h3 { font-size: .95rem; margin: 1rem 0 .4rem; }
  .row { display: flex; gap: .5rem; align-items: center; margin: .4rem 0; flex-wrap: wrap; }
  .row input { min-width: 12rem; }
  .row input.short { min-width: 0; width: 6rem; }
  .row input.wide { flex: 1; }
  textarea { width: 100%; font-family: var(--mono, monospace); }
  td.url { word-break: break-all; font-family: var(--mono, monospace); }
  tr.picked td { background: var(--row-selected, rgba(127, 127, 127, .15)); }
</style>
