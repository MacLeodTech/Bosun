<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';

  interface Listener {
    id: number;
    primary: boolean;
    addr: string;
    invisible: boolean;
    tls_passthrough: string[];
    allow_clients: string[];
    max_connections?: number | null;
    reverse?: { upstream: string; rewrite_host?: boolean } | null;
    http3?: boolean;
    auth_required: boolean;
    auth?: { username: string } | null;
    accepted: number;
  }
  interface Live {
    max_request_body: number;
    record_body_limit: number;
    max_buffered_response: number;
    record_out_of_scope: boolean;
    upstream_timeout_secs: number;
    header_timeout_secs: number;
    http2: boolean;
    max_connections: number;
  }

  let listeners = $state<Listener[]>([]);
  let live = $state<Live | null>(null);
  let restart = $state<string[]>([]);
  let error = $state('');
  let note = $state('');
  const admin = $derived(session.can('admin'));

  let form = $state({ addr: '127.0.0.1:8081', invisible: false, passthrough: '', allow: '', cap: '', user: '', password: '', upstream: '', keepHost: false, http3: false });
  // A reverse listener sends everything to one upstream: it cannot be invisible and has no proxy login.
  const isReverse = $derived(form.upstream.trim() !== '');
  // HTTP/3 (UDP) is for reverse and transparent listeners only: a browser cannot send QUIC through an explicit proxy.
  const canHttp3 = $derived(isReverse || form.invisible);

  const lines = (s: string) => s.split(/[\s,]+/).filter(Boolean);

  async function load() {
    listeners = await api.get<Listener[]>('/proxy/listeners');
    const c = await api.get<{ live: Live; restart_required: string[] }>('/proxy/config');
    live = c.live;
    restart = c.restart_required;
  }

  async function run(f: () => Promise<unknown>, ok = '') {
    error = '';
    note = '';
    try {
      await f();
      note = ok;
      await load();
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
  }

  const spec = (l: Pick<Listener, 'addr' | 'invisible' | 'tls_passthrough' | 'allow_clients' | 'max_connections' | 'reverse' | 'http3'>, user = '', password = '') => ({
    addr: l.addr,
    invisible: l.invisible,
    tls_passthrough: l.tls_passthrough,
    allow_clients: l.allow_clients,
    max_connections: l.max_connections ?? null,
    reverse: l.reverse ?? null,
    http3: l.http3 ?? false,
    auth: user ? { username: user, password } : null,
  });

  const add = () =>
    run(async () => {
      await api.post('/proxy/listeners', spec({ addr: form.addr, invisible: form.invisible && !isReverse, tls_passthrough: lines(form.passthrough), allow_clients: lines(form.allow), max_connections: form.cap ? Number(form.cap) : null, reverse: isReverse ? { upstream: form.upstream.trim(), rewrite_host: !form.keepHost } : null, http3: canHttp3 && form.http3 }, isReverse ? '' : form.user, isReverse ? '' : form.password));
      form = { ...form, passthrough: '', allow: '', cap: '', user: '', password: '', invisible: false, upstream: '', keepHost: false, http3: false };
    }, 'Listener started.');
  const toggleInvisible = (l: Listener) =>
    run(() => api.put(`/proxy/listeners/${l.id}`, spec({ ...l, invisible: !l.invisible, http3: l.invisible ? false : l.http3 }, l.auth_required ? (l.auth?.username ?? '') : '', '')), 'Listener changed.');
  const toggleHttp3 = (l: Listener) =>
    run(() => api.put(`/proxy/listeners/${l.id}`, spec({ ...l, http3: !l.http3 }, l.auth_required ? (l.auth?.username ?? '') : '', '')), 'Listener changed.');
  const remove = (l: Listener) => run(() => api.del(`/proxy/listeners/${l.id}`), 'Listener stopped.');
  const saveLive = () => run(async () => { if (live) await api.put('/proxy/config', live); }, 'Saved; in effect now.');

  onMount(() => { load().catch((e) => { error = e instanceof Error ? e.message : String(e); }); });
</script>

<div data-testid="listeners">
  <h3>Listeners</h3>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if note}<p class="ok">{note}</p>{/if}
  <table class="grid"><tbody>
    {#each listeners as l (l.id)}
      <tr data-testid="listener-row">
        <td><code>{l.addr}</code>{l.primary ? ' (configured)' : ''}</td>
        <td class="small muted">{l.auth_required ? 'auth' : 'no auth'}{l.invisible ? ', invisible' : ''}{l.reverse ? `, reverse proxy to ${l.reverse.upstream}${l.reverse.rewrite_host === false ? ' (client Host kept)' : ''}` : ''}{l.http3 ? ', HTTP/3 on UDP' : ''}{l.tls_passthrough.length ? `, ${l.tls_passthrough.length} pass-through` : ''}{l.allow_clients.length ? `, only ${l.allow_clients.join(' ')}` : ''}{l.max_connections ? `, max ${l.max_connections} connections` : ''}</td>
        <td class="small muted">{l.accepted} connections</td>
        <td>
          {#if admin}
            {#if !l.reverse}<button onclick={() => toggleInvisible(l)}>{l.invisible ? 'Turn invisible off' : 'Turn invisible on'}</button>{/if}
            {#if l.reverse || l.invisible}<button onclick={() => toggleHttp3(l)}>{l.http3 ? 'Turn HTTP/3 off' : 'Turn HTTP/3 on'}</button>{/if}
            {#if !l.primary}<button onclick={() => remove(l)}>Stop</button>{/if}
          {/if}
        </td>
      </tr>
    {/each}
  </tbody></table>
  {#if admin}
    <form class="row" onsubmit={(e) => { e.preventDefault(); add(); }}>
      <input aria-label="Listener address" bind:value={form.addr} required />
      <input aria-label="Pass-through hosts" placeholder="pass-through hosts" bind:value={form.passthrough} />
      <input aria-label="Allowed client networks" placeholder="allowed networks (CIDR)" bind:value={form.allow} />
      <input type="number" min="1" aria-label="Listener connection cap" placeholder="max connections" bind:value={form.cap} />
      <input aria-label="Reverse proxy upstream" placeholder="reverse proxy to (https://app.example)" bind:value={form.upstream} />
      <label class="small"><input type="checkbox" bind:checked={form.keepHost} disabled={!isReverse} /> keep the client's Host</label>
      <input aria-label="Proxy user name" placeholder="user" bind:value={form.user} disabled={isReverse} />
      <input type="password" aria-label="Proxy password" placeholder="password (8+)" bind:value={form.password} autocomplete="new-password" disabled={isReverse} />
      <label class="small"><input type="checkbox" bind:checked={form.invisible} disabled={isReverse} /> invisible</label>
      <label class="small"><input type="checkbox" bind:checked={form.http3} disabled={!canHttp3} /> HTTP/3 (UDP)</label>
      <button>Add listener</button>
    </form>
    <p class="small muted">A listener not on loopback needs credentials or allowed networks. Changes apply at once; no restart.
      A reverse listener sends every request to its one upstream (an origin, no path), needs the scope to allow that upstream, and on a non-loopback address needs allowed networks; it cannot be invisible or use a proxy login.
      HTTP/3 adds a UDP socket on the same port for a reverse or invisible listener (clients must trust the Bosun CA); the configured listener's setting is <code>proxy.http3</code> in the config file.</p>
  {/if}

  {#if live}
    <h3>Live settings</h3>
    <form class="row" onsubmit={(e) => { e.preventDefault(); saveLive(); }}>
      <label class="small">Max connections <input type="number" min="1" bind:value={live.max_connections} disabled={!admin} /></label>
      <label class="small">Upstream timeout (s) <input type="number" min="1" bind:value={live.upstream_timeout_secs} disabled={!admin} /></label>
      <label class="small">Header timeout (s) <input type="number" min="1" bind:value={live.header_timeout_secs} disabled={!admin} /></label>
      <label class="small"><input type="checkbox" bind:checked={live.http2} disabled={!admin} /> HTTP/2</label>
      <label class="small"><input type="checkbox" bind:checked={live.record_out_of_scope} disabled={!admin} /> record out-of-scope</label>
      {#if admin}<button>Save</button>{/if}
    </form>
    <p class="small muted">These need a restart (edit the config file): {restart.join(', ')}.</p>
  {/if}
</div>
