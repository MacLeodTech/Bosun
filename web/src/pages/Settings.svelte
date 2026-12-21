<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { api } from '../lib/api';
  import { openBrowser } from '../lib/browser';
  import { session } from '../lib/session.svelte';
  import { usePanel } from '../lib/panelctx';
  import { parseHash } from '../lib/deeplink';
  import { isPanelId } from '../lib/panelids';
  import { firstRun } from '../lib/firstrun.svelte';
  import { fmtTime } from '../lib/bytes';
  import type { components } from '../lib/api-types';
  import DesktopUpdateSettings from '../components/DesktopUpdateSettings.svelte';
  import TotpPanel from '../components/TotpPanel.svelte';
  import ProxyListeners from '../components/ProxyListeners.svelte';
  import TrackerSettings from '../components/TrackerSettings.svelte';
  import AiSettings from '../components/AiSettings.svelte';
  import PluginSettings from '../components/PluginSettings.svelte';
  import ShortcutSettings from '../components/ShortcutSettings.svelte';
  import { appearance, UI_FONT, EDITOR_FONT } from '../lib/appearance.svelte';
  import type { ApiToken, AuditEntry, BrowserInfo, Role, SessionInfo, User } from '../lib/types';

  interface ProxyInfo { listen: string; http2: boolean; invisible: boolean; verify_upstream_tls: boolean; auth_required: boolean; tools_stopped: boolean; tls_passthrough: string[] }
  interface CaInfo { fingerprint_sha256: string; spki_sha256: string; days_left: number; expiring: boolean; permitted_domains: string[] }

  /** The sections, in page order. Which ones a person sees depends on their role: presentation only, the server decides. */
  const SECTIONS = [
    { id: 'appearance', label: 'Appearance' },
    { id: 'shortcuts', label: 'Shortcuts' },
    { id: 'proxy', label: 'Proxy' },
    { id: 'browser', label: 'Browser' },
    { id: 'certificates', label: 'Certificates' },
    { id: 'trackers', label: 'Trackers' },
    { id: 'ai', label: 'AI' },
    { id: 'plugins', label: 'Plugins' },
    { id: 'updates', label: 'Updates' },
    { id: 'tokens', label: 'Tokens' },
    { id: 'account', label: 'Account' },
    { id: 'admin', label: 'Admin' },
  ] as const;
  const panel = usePanel();
  let current = $state<string>('appearance');
  let page = $state<HTMLElement | undefined>();
  const shownSections = $derived(SECTIONS.filter((x) => (x.id === 'browser' ? session.can('tester') && !!browser : x.id === 'admin' ? session.can('admin') : x.id === 'updates' ? !!desktopUpdate?.desktop : true)));

  /** Scroll to the section an address names (`#settings?section=proxy`), if it exists. */
  async function goToSection(id: string | null) {
    if (!id || !SECTIONS.some((x) => x.id === id)) return;
    current = id;
    await tick();
    if (panel.visible) page?.querySelector(`#settings-${id}`)?.scrollIntoView({ block: 'start' });
  }
  const onHash = () => void goToSection(parseHash(location.hash, isPanelId).section);

  let proxy = $state<ProxyInfo | null>(null);
  let browser = $state<BrowserInfo | null>(null);
  let desktopUpdate = $state<components['schemas']['DesktopUpdate'] | null>(null);
  let browserPoll: ReturnType<typeof setInterval> | undefined;
  const SOURCES: Record<string, string> = { configured: 'set in the configuration', bundled: 'shipped with Bosun', downloaded: 'downloaded by Bosun', system: 'installed on this system', per_user: 'installed for this user', packaged: 'snap or flatpak', path: 'found on PATH' };
  let ca = $state<CaInfo | null>(null);
  let tokens = $state<ApiToken[]>([]);
  let users = $state<User[]>([]);
  let audit = $state<AuditEntry[]>([]);
  let sessions = $state<SessionInfo[]>([]);
  let newToken = $state('');
  let tokenScope = $state<'read' | 'full'>('full');
  let tokenDays = $state<number | null>(null);
  let revokeTokens = $state(true);
  let shownToken = $state('');
  interface ClientCert { id: number; host: string; subject: string; not_after_ms: number }
  let certs = $state<ClientCert[]>([]);
  let cc = $state({ host: '', password: '' });
  let ccFile = $state<File | null>(null);
  let note = $state('');
  let error = $state('');
  let pw = $state({ current: '', next: '' });
  let totpRequired = $state(false);
  let nu = $state<{ username: string; password: string; role: Role }>({ username: '', password: '', role: 'tester' });

  async function run(f: () => Promise<unknown>, ok = '') {
    error = '';
    note = '';
    try {
      await f();
      note = ok;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
  }

  async function load() {
    const me = session.me?.user.id;
    [proxy, ca, tokens, sessions] = await Promise.all([api.get<ProxyInfo>('/proxy'), api.get<CaInfo>('/ca'), api.get<ApiToken[]>('/tokens'), api.get<SessionInfo[]>(`/users/${me}/sessions`)]);
    certs = (await api.get<{ certs: ClientCert[] }>('/client-certs')).certs;
    totpRequired = (await api.get<{ required: boolean }>('/auth/totp')).required;
    if (session.can('admin')) [users, audit] = await Promise.all([api.get<User[]>('/users'), api.get<AuditEntry[]>('/audit')]);
  }

  async function loadDesktopUpdate() {
    try {
      desktopUpdate = await api.get('/desktop/update');
    } catch {
      desktopUpdate = null;
    }
  }

  async function loadBrowser() {
    if (!session.can('tester')) return;
    try {
      browser = await api.get<BrowserInfo>('/browser');
    } catch {
      browser = null;
    }
    // While a download runs, look again every few seconds; stop once it ends.
    if (browser?.installing && !browserPoll) browserPoll = setInterval(loadBrowser, 3000);
    if (!browser?.installing && browserPoll) {
      clearInterval(browserPoll);
      browserPoll = undefined;
    }
  }
  const installBrowser = () => run(async () => { await api.post('/browser/install'); await loadBrowser(); });
  const mb = (n: number) => `${Math.round(n / 1_000_000)} MB`;
  const launch = () => { void openBrowser(); };
  const stop = (stopped: boolean) => run(async () => { await api.put('/tools/stop', { stopped }); await load(); });
  const createToken = () =>
    run(async () => {
      const r = await api.post<{ token: string }>('/tokens', { name: newToken, scope: tokenScope, expires_days: tokenDays || null });
      shownToken = r.token;
      newToken = '';
      tokenDays = null;
      tokens = await api.get<ApiToken[]>('/tokens');
    });
  const addCert = () =>
    run(async () => {
      if (!ccFile) throw new Error('Choose a certificate file.');
      const bytes = new Uint8Array(await ccFile.arrayBuffer());
      const text = new TextDecoder().decode(bytes);
      const body: Record<string, string> = { host: cc.host, password: cc.password };
      if (text.includes('-----BEGIN ')) body.pem = text;
      else {
        let bin = '';
        for (const b of bytes) bin += String.fromCharCode(b);
        body.pkcs12_base64 = btoa(bin);
      }
      await api.post('/client-certs', body);
      cc = { host: '', password: '' };
      ccFile = null;
      await load();
    }, 'Client certificate added.');
  const deleteCert = (id: number) => run(async () => { await api.del(`/client-certs/${id}`); await load(); });
  const deleteToken = (id: number) => run(async () => { await api.del(`/tokens/${id}`); tokens = await api.get<ApiToken[]>('/tokens'); });
  const changePw = () =>
    run(async () => {
      await api.post('/auth/password', { current: pw.current, new: pw.next, revoke_tokens: revokeTokens });
      pw = { current: '', next: '' };
    }, 'Password changed. Other sessions were signed out.');
  const addUser = () =>
    run(async () => {
      await api.post('/users', nu);
      nu = { username: '', password: '', role: 'tester' };
      await load();
    }, 'User created.');
  const setRole = (id: number, role: Role) => run(async () => { await api.put(`/users/${id}/role`, { role }); await load(); }, 'Role changed; that user was signed out.');
  const revokeSession = (id: string) => run(async () => { await api.del(`/users/${session.me?.user.id}/sessions/${id}`); await load(); });
  const revokeOthers = () => run(async () => { await api.del(`/users/${session.me?.user.id}/sessions`); await load(); }, 'All sessions ended, including this one.');
  const setTotpRequired = (required: boolean) => run(async () => { await api.put('/auth/totp/required', { required }); await load(); }, required ? 'A second factor is now required of every password account.' : 'A second factor is optional again.');
  const resetTotp = (id: number) => run(async () => { await api.del(`/users/${id}/totp`); await load(); }, 'Second factor removed; that user was signed out.');
  const delUser = (id: number) => run(async () => { await api.del(`/users/${id}`); await load(); });

  onMount(() => {
    load().then(onHash, onHash);
    loadBrowser();
    loadDesktopUpdate();
    return () => clearInterval(browserPoll);
  });

  // The section the page is at: the one whose top is in the upper quarter of the page. Sections that appear later (the
  // Browser one, once it has loaded) are picked up because this re-runs when the list of sections changes.
  $effect(() => {
    void shownSections;
    if (!page || typeof IntersectionObserver === 'undefined') return;
    const spy = new IntersectionObserver(
      (entries) => {
        for (const e of entries) if (e.isIntersecting) current = (e.target as HTMLElement).dataset.section ?? current;
      },
      { root: page, rootMargin: '0px 0px -75% 0px' },
    );
    for (const el of page.querySelectorAll('[data-section]')) spy.observe(el);
    return () => spy.disconnect();
  });
</script>

<svelte:window onhashchange={onHash} />

<div class="shell">
<nav class="sections" aria-label="Settings sections">
  <ul>
    {#each shownSections as x (x.id)}
      <li><a href="#settings?section={x.id}" aria-current={current === x.id ? 'location' : undefined} class:on={current === x.id}>{x.label}</a></li>
    {/each}
  </ul>
</nav>
<div class="settings" bind:this={page}>
  {#if error}<p class="error">{error}</p>{/if}
  {#if note}<p class="ok">{note}</p>{/if}

  <section id="settings-appearance" data-section="appearance" data-testid="appearance">
    <h2>Appearance</h2>
    <p class="row">
      <label>Density
        <select value={appearance.density} onchange={(e) => appearance.set({ density: e.currentTarget.value as 'comfortable' | 'compact' })}>
          <option value="comfortable">Comfortable</option>
          <option value="compact">Compact</option>
        </select>
      </label>
      <label>Table density
        <select value={appearance.tableDensity} onchange={(e) => appearance.set({ tableDensity: e.currentTarget.value as 'comfortable' | 'compact' })}>
          <option value="compact">Compact</option>
          <option value="comfortable">Comfortable</option>
        </select>
      </label>
      <label>Interface font size (px)
        <input type="number" min={UI_FONT.min} max={UI_FONT.max} step="1" value={appearance.uiFontSize}
          onchange={(e) => { appearance.set({ uiFontSize: e.currentTarget.valueAsNumber }); e.currentTarget.value = String(appearance.uiFontSize); }} />
      </label>
      <label>Editor and table font size (px)
        <input type="number" min={EDITOR_FONT.min} max={EDITOR_FONT.max} step="1" value={appearance.editorFontSize}
          onchange={(e) => { appearance.set({ editorFontSize: e.currentTarget.valueAsNumber }); e.currentTarget.value = String(appearance.editorFontSize); }} />
      </label>
    </p>
    <p class="muted small">These scale Bosun's own sizes; browser or desktop-app zoom still scales everything on top.</p>
  </section>

  <section id="settings-shortcuts" data-section="shortcuts" data-testid="shortcuts"><h2>Shortcuts</h2><ShortcutSettings /></section>

  <section id="settings-proxy" data-section="proxy">
    <h2>Proxy</h2>
    {#if proxy}
      <p>Listening on <code>{proxy.listen}</code>{proxy.auth_required ? ' (authentication required)' : ''}. HTTP/2 {proxy.http2 ? 'on' : 'off'}; upstream TLS verification {proxy.verify_upstream_tls ? 'on' : 'off'}.</p>
      {#if session.can('tester')}
        <div class="row">
          <button class="primary" onclick={launch}>Open browser</button>
          <span class="small muted">Starts a Chromium with its own profile, already using this proxy and trusting this CA (only when the UI runs on loopback).</span>
        </div>
        <div class="row">
          {#if proxy.tools_stopped}
            <span class="badge bad">All tool traffic stopped</span><button onclick={() => stop(false)}>Resume</button>
          {:else}
            <button class="danger" onclick={() => stop(true)}>Stop all tool traffic</button>
          {/if}
        </div>
      {/if}
      <ProxyListeners />
    {/if}
  </section>

  {#if session.can('tester') && browser}
    <section id="settings-browser" data-section="browser" data-testid="browser-row">
      <h2>Browser</h2>
      {#if browser.source}
        <p>
          Used for "Open browser" and the browser crawler: <code>{browser.path}</code>
          ({SOURCES[browser.source] ?? browser.source}{browser.version ? `, Chrome for Testing ${browser.version}` : ''}).
        </p>
      {:else}
        <p data-testid="browser-none">No Chromium-based browser was found. Install Chromium or Chrome, set <code>browser.path</code>{browser.can_install ? ', or download one below' : ''}.</p>
      {/if}
      <p class="small muted" data-testid="browser-infobar-note">
        The browser Bosun starts shows a bar about an unsupported command-line flag (<code>--ignore-certificate-errors-spki-list</code>).
        That is expected: the flag is how it trusts only Bosun's CA, in its own profile, with nothing installed on the machine. Do not use that profile for everyday browsing.
      </p>
      {#if browser.pinned_newer}
        <p class="ok" data-testid="browser-update">A newer Chrome for Testing is available: {browser.pinned_version}{browser.version ? ` (you have ${browser.version})` : ''}.</p>
      {/if}
      {#if browser.installing}
        <p role="status" data-testid="browser-installing">Downloading Chrome for Testing {browser.pinned_version}…</p>
      {/if}
      {#if browser.install_error}
        <p class="error" role="alert">The last download failed: {browser.install_error}</p>
      {/if}
      {#if browser.can_install && session.can('admin') && !browser.installing && (browser.pinned_newer || !browser.source)}
        <div class="row">
          <button class="primary" onclick={installBrowser}>{browser.pinned_newer ? 'Update' : 'Download'} Chrome for Testing {browser.pinned_version}</button>
          <span class="small muted">About {mb(browser.download_bytes ?? 0)} from Google's Chrome for Testing storage; the file is checked against a SHA-256 built into Bosun before it is unpacked into the data directory.</span>
        </div>
      {:else if browser.can_install && !session.can('admin') && (browser.pinned_newer || !browser.source)}
        <p class="small muted">An admin can download it from this page, or run <code>bosun install-browser</code> on the server.</p>
      {/if}
    </section>
  {/if}

  <div id="settings-certificates" data-section="certificates">
  <section>
    <h2>Certificate authority</h2>
    {#if ca}
      <p class="small">SHA-256 <code>{ca.fingerprint_sha256}</code></p>
      {#if ca.expiring}
        <p class="error" role="alert" data-testid="ca-expiring">{ca.days_left < 0 ? 'This CA has expired.' : `This CA expires in ${ca.days_left} days.`} Run <code>bosun ca rotate</code>, restart Bosun, and replace the CA wherever you installed it.</p>
      {/if}
      {#if ca.permitted_domains.length > 0}
        <p class="small">Name-constrained to: <code>{ca.permitted_domains.join(', ')}</code></p>
      {/if}
      <p><a href="/api/v1/ca/cert.pem" download onclick={() => firstRun.caSeen()}>Download CA certificate (PEM)</a> or browse to <code>http://bosun/</code> through the proxy.</p>
      <p class="small muted">This CA is unique to this install. Install it only in a separate browser profile, never system-wide; anyone with the data key could impersonate any site to a device that trusts it.</p>
    {/if}
  </section>

  <section>
    <h2>Client certificates</h2>
    <p class="small muted">For targets that require mutual TLS. Presented to hosts matching the pattern, by the proxy and every tool. The key is stored sealed and never shown again.</p>
    <table class="grid"><tbody>
      {#each certs as c (c.id)}
        <tr><td>{c.host}</td><td class="small muted">{c.subject}</td><td class="small muted">expires {new Date(c.not_after_ms).toLocaleDateString()}</td>{#if session.can('admin')}<td><button onclick={() => deleteCert(c.id)}>Remove</button></td>{/if}</tr>
      {/each}
    </tbody></table>
    {#if session.can('admin')}
      <form class="row" onsubmit={(e) => { e.preventDefault(); addCert(); }}>
        <input placeholder="host, or *.example.com" aria-label="Client certificate host" bind:value={cc.host} required maxlength="253" />
        <input type="file" aria-label="Client certificate file (PEM or PKCS#12)" accept=".pem,.crt,.p12,.pfx" onchange={(e) => { ccFile = e.currentTarget.files?.[0] ?? null; }} />
        <input type="password" placeholder="PKCS#12 password" aria-label="PKCS#12 password" autocomplete="off" bind:value={cc.password} />
        <button>Add certificate</button>
      </form>
    {/if}
  </section>

  </div>

  <section id="settings-trackers" data-section="trackers">
    <h2>Issue trackers</h2>
    <TrackerSettings />
  </section>

  <section id="settings-ai" data-section="ai">
    <h2>AI assistance</h2>
    <AiSettings />
  </section>

  <section id="settings-plugins" data-section="plugins">
    <h2>Plugins</h2>
    <PluginSettings />
  </section>

  {#if desktopUpdate?.desktop}
    <section id="settings-updates" data-section="updates" data-testid="updates">
      <h2>Updates</h2>
      <DesktopUpdateSettings bind:status={desktopUpdate} />
    </section>
  {/if}

  <section id="settings-tokens" data-section="tokens">
    <h2>API tokens</h2>
    <p class="small muted">For scripts and the CLI: send <code>Authorization: Bearer &lt;token&gt;</code>. A token has your role.</p>
    {#if shownToken}<p class="ok">New token (shown once): <code class="sel">{shownToken}</code></p>{/if}
    <table class="grid"><tbody>
      {#each tokens as t (t.id)}
        <tr><td>{t.name}</td><td class="small muted">created {new Date(t.created_ms).toLocaleString()}</td><td class="small muted">{t.scope}{t.expires_ms ? ', expires ' + new Date(t.expires_ms).toLocaleDateString() : ''}</td><td class="small muted">{t.last_used_ms ? 'used ' + new Date(t.last_used_ms).toLocaleString() : 'never used'}</td><td><button onclick={() => deleteToken(t.id)}>Revoke</button></td></tr>
      {/each}
    </tbody></table>
    <form class="row" onsubmit={(e) => { e.preventDefault(); createToken(); }}>
      <input placeholder="token name" aria-label="Token name" bind:value={newToken} required maxlength="64" />
      <select bind:value={tokenScope} aria-label="Token access"><option value="full">full access</option><option value="read">read only</option></select>
      <input type="number" min="1" max="3650" placeholder="expires in days (optional)" aria-label="Token expires in days (optional)" bind:value={tokenDays} />
      <button>Create token</button>
    </form>
  </section>

  <div id="settings-account" data-section="account">
  <section>
    <h2>Password</h2>
    <form class="row" onsubmit={(e) => { e.preventDefault(); changePw(); }}>
      <input type="password" placeholder="current" aria-label="Current password" bind:value={pw.current} autocomplete="current-password" required />
      <input type="password" placeholder="new (8+ characters)" aria-label="New password (8 or more characters)" bind:value={pw.next} autocomplete="new-password" minlength="8" required />
      <label class="small"><input type="checkbox" bind:checked={revokeTokens} /> also revoke my API tokens</label>
      <button>Change</button>
    </form>
  </section>

  <section>
    <h2>Second factor</h2>
    <TotpPanel onchange={load} />
  </section>

  <section>
    <h2>Your sessions</h2>
    <table class="grid"><tbody>
      {#each sessions as s (s.id)}
        <tr><td class="small muted">signed in {new Date(s.created_ms).toLocaleString()}</td><td class="small muted">idle expiry {new Date(s.expires_ms).toLocaleString()}</td><td><button onclick={() => revokeSession(s.id)}>End</button></td></tr>
      {/each}
    </tbody></table>
    <div class="row"><button class="danger" onclick={revokeOthers}>End all sessions</button></div>
  </section>
  </div>

  {#if session.can('admin')}
    <div id="settings-admin" data-section="admin">
    <section>
      <h2>Users</h2>
      <table class="grid"><tbody>
        {#each users as u (u.id)}
          <tr><td>{u.username}</td><td><select value={u.role} aria-label="Role of {u.username}" onchange={(e) => setRole(u.id, e.currentTarget.value as Role)}><option value="viewer">viewer</option><option value="tester">tester</option><option value="admin">admin</option></select></td><td><button onclick={() => resetTotp(u.id)} title="Remove this user's second factor (a lost device) and sign them out">Reset second factor</button></td><td>{#if u.id !== session.me?.user.id}<button onclick={() => delUser(u.id)}>Delete</button>{/if}</td></tr>
        {/each}
      </tbody></table>
      <label class="small"><input type="checkbox" checked={totpRequired} onchange={(e) => setTotpRequired(e.currentTarget.checked)} /> Require a second factor of every password account</label>
      <form class="row" onsubmit={(e) => { e.preventDefault(); addUser(); }}>
        <input placeholder="username" aria-label="New user name" bind:value={nu.username} required />
        <input type="password" placeholder="password (8+)" aria-label="New user password (8 or more characters)" bind:value={nu.password} minlength="8" autocomplete="new-password" required />
        <select bind:value={nu.role} aria-label="New user role"><option value="viewer">viewer</option><option value="tester">tester</option><option value="admin">admin</option></select>
        <button>Add user</button>
      </form>
    </section>
    <section>
      <h2>Audit log</h2>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex (a scrollable region must be reachable by keyboard, WCAG 2.1.1) -->
      <div class="audit" tabindex="0" role="region" aria-label="Audit log entries">
        <table class="grid small"><tbody>
          {#each audit as a (a.id)}
            <tr><td>{new Date(a.time_ms).toLocaleDateString()} {fmtTime(a.time_ms)}</td><td>{a.username ?? '-'}</td><td>{a.action}</td><td>{a.detail}</td><td class="muted">{a.remote ?? ''}</td></tr>
          {/each}
        </tbody></table>
      </div>
    </section>
    </div>
  {/if}
</div>
</div>

<style>
  .shell { display: flex; flex: 1; min-height: 0; container-type: inline-size; }
  .sections { flex: none; width: 11rem; padding: var(--sp-3) var(--sp-2); border-right: 1px solid var(--border-subtle); overflow-y: auto; }
  .sections ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; position: sticky; top: 0; }
  .sections a { display: flex; align-items: center; min-height: 28px; padding: 0 var(--sp-3); border-radius: var(--radius); color: var(--text-1); text-decoration: none; border-left: 3px solid transparent; }
  .sections a:hover { background: var(--surface-2); }
  .sections a.on { background: var(--surface-sel); border-left-color: var(--accent); font-weight: 600; }
  @container (max-width: 42rem) {
    .shell { flex-direction: column; }
    .sections { width: auto; border-right: 0; border-bottom: 1px solid var(--border-subtle); padding: var(--sp-1) var(--sp-2); }
    .sections ul { flex-direction: row; flex-wrap: wrap; position: static; }
  }
  .settings { overflow: auto; padding: 1rem 1.5rem; flex: 1; min-width: 0; max-width: 70rem; }
  [data-section] { scroll-margin-top: var(--sp-2); }
  section { margin-bottom: 1.5rem; }
  .row { display: flex; flex-wrap: wrap; gap: var(--sp-3) var(--sp-4); margin: 0 0 var(--sp-2); }
  .row label { display: flex; flex-direction: column; gap: var(--sp-1); }
  h2 { font-size: 1.05rem; color: var(--accent); margin: 0 0 .5rem; }
  .row { display: flex; gap: .5rem; align-items: center; margin: .5rem 0; flex-wrap: wrap; }
  .audit { max-height: 20rem; overflow: auto; }
  .sel { user-select: all; }
</style>
