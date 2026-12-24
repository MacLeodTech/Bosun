<script lang="ts">
  // The spider: crawl a site from a start URL, following links, GET forms, robots.txt and sitemaps inside the scope.
  // The server does the crawling (`/crawl/crawls`): every request goes through the scope gate and is recorded in the
  // history (source `crawler`), so the pages also show up in the site map. POST forms are sent only when ticked.
  // "Use a real browser" (`/crawl/browser`, Deckhand) loads each page in a browser the server starts, so links and forms
  // that scripts build are found; robots, sitemaps, POST forms and sign-in are the spider's and are hidden then.
  // Everything from the target is shown as text.
  // Progress arrives as `crawl_*` events on the event stream; a slow poll stays on as a fallback in case the stream
  // is down. The page list is fetched incrementally (`from`), so an event only says "there is more".
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import type { components } from '../lib/api-types';
  import { loginSession } from '../lib/loginsession';
  import { startScan } from '../lib/startscan';

  type Detail = components['schemas']['CrawlDetail'];
  type Page = components['schemas']['CrawlPage'];

  const canSend = $derived(session.can('tester'));
  const LABELS: Record<Detail['state'], string> = { running: 'Crawling', done: 'Done', stopped: 'Stopped', failed: 'Failed' };

  let url = $state('http://');
  let depth = $state(5);
  let maxPages = $state(1000);
  let robots = $state(true);
  let sitemap = $state(true);
  let postForms = $state(false);
  let browser = $state(false);
  let getForms = $state(false);
  let signIn = $state(false);
  let loginUrl = $state('http://');
  let loginBody = $state('user=&pass=');
  // A one-time token (CSRF) read from the login page first; it goes where the body says `{{token}}`.
  let tokenUrl = $state('');
  let tokenPattern = $state('');
  let vault = $state<{ id: number; name: string }[]>([]);
  /** Saved login macros (Recorded logins); one chosen is named in the request instead of typing a login. */
  let macros = $state<string[]>([]);
  let macro = $state('');
  let error = $state('');
  let status = $state<Detail | null>(null);
  // POST forms in the scan of what was found: they can change data, so they are asked for each time.
  let scanPost = $state(false);
  // What the last crawl was asked and how it signed in: a scan of it signs in the same way, whatever the form says now.
  type Login = { session?: ReturnType<typeof loginSession>; session_macro?: string };
  let crawled = $state<{ options: Record<string, unknown>; login: Login; signInAs: (body: string) => ReturnType<typeof loginSession> } | null>(null);
  const signedIn = $derived(!!(crawled?.login.session || crawled?.login.session_macro));
  let testAccess = $state(true);
  let otherBody = $state('');
  let otherMacro = $state('');
  let marker = $state('');
  let comparing = $state('');
  // The crawl as another identity that is running now, and whether Stop was pressed while comparing.
  let comparingId = $state<number | null>(null);
  let cancelled = false;
  let pages = $state<Page[]>([]);
  let timer: ReturnType<typeof setInterval> | undefined;

  const fail = (e: unknown) => { error = e instanceof Error ? e.message : String(e); };
  const running = $derived(status?.state === 'running');

  let polling = false;
  let again = false;
  const stopTimer = () => { clearInterval(timer); timer = undefined; };

  async function poll(id: number) {
    // One fetch at a time; an event that arrives meanwhile asks for another.
    if (polling) { again = true; return; }
    polling = true;
    try {
      const d = await api.get<Detail>(`/crawl/crawls/${id}?from=${pages.length}`);
      pages = pages.concat(d.results);
      status = { ...d, results: [] };
      if (d.state !== 'running') stopTimer();
    } catch (e) {
      stopTimer();
      fail(e);
    } finally {
      polling = false;
      if (again) { again = false; if (status?.state === 'running') void poll(id); }
    }
  }

  const off = session.on((e) => {
    if (e.type === 'reload' && status) void poll(status.id);
    else if ((e.type === 'crawl_progress' || e.type === 'crawl_done') && status && e.id === status.id) void poll(e.id);
  });

  async function start() {
    error = '';
    pages = [];
    status = null;
    const options = { start: [url.trim()], max_depth: depth, max_pages: maxPages, respect_robots: robots, use_sitemap: sitemap, submit_post_forms: postForms };
    // Sign in with the login request (cookies kept), and again when the session ends. A password is a vault entry.
    const login: Login = browser || !signIn ? {} : macro ? { session_macro: macro } : { session: loginSession(loginUrl, loginBody, tokenUrl, tokenPattern) };
    crawled = null;
    try {
      const i = browser
        ? await api.post<{ id: number }>('/crawl/browser', {
            start: [url.trim()], max_depth: depth, max_pages: Math.min(maxPages, 5000), submit_get_forms: getForms,
          })
        : await api.post<{ id: number }>('/crawl/crawls', { ...options, ...login });
      // The second account signs in at the same address as the first did, whatever the form says later.
      const [at, token, pattern] = [loginUrl, tokenUrl, tokenPattern];
      crawled = { options, login, signInAs: (body) => loginSession(at, body, token, pattern) };
      // Until the first answer arrives the page reads these lists (`out_of_scope.length`), so they start empty.
      status = { id: i.id, state: 'running', pages: 0, requests: 0, out_of_scope: [], forms: [], truncated: false, results: [] } as unknown as Detail;
      timer = setInterval(() => void poll(i.id), 5000);
      await poll(i.id);
    } catch (e) {
      fail(e);
    }
  }

  /** Crawl again as another identity, and wait for it to end. */
  async function crawlAs(options: Record<string, unknown>, login: Login, who: string): Promise<number> {
    comparing = `Crawling ${who}…`;
    const { id } = await api.post<{ id: number }>('/crawl/crawls', { ...options, ...login });
    comparingId = id;
    // Stop may have been pressed while the crawl was being started.
    if (cancelled) await api.post(`/crawl/crawls/${id}/stop`);
    for (;;) {
      const d = await api.get<Detail>(`/crawl/crawls/${id}?from=1000000`);
      if (d.state === 'failed') throw new Error(`The crawl ${who} failed: ${d.error ?? 'unknown error'}`);
      if (cancelled || d.state === 'stopped') throw new Error(`Stopped while crawling ${who}: no scan was started.`);
      if (d.state !== 'running') return id;
      await new Promise((r) => setTimeout(r, 500));
    }
  }

  async function access({ options, signInAs }: NonNullable<typeof crawled>) {
    const visitor = await crawlAs(options, {}, 'as a visitor');
    const other: Login = otherMacro ? { session_macro: otherMacro } : otherBody.trim() ? { session: signInAs(otherBody) } : {};
    const spec = { visitor_crawl: visitor, owner_marker: marker.trim() || undefined };
    if (!other.session && !other.session_macro) return spec;
    // Following a sign-out link would end the session the comparison needs.
    const exclude = ['logout', 'Logout', 'LogOut', 'log-out', 'log_out', 'logoff', 'Logoff', 'LogOff', 'signout', 'Signout', 'SignOut', 'sign-out', 'sign_out', 'sign_off'];
    const second = await crawlAs({ ...options, exclude }, other, 'as the second account');
    return { ...spec, other_crawl: second, other_session: other.session, other_session_macro: other.session_macro };
  }

  async function scanFound() {
    if (!status || comparing) return;
    error = '';
    cancelled = false;
    const id = status.id;
    try {
      const spec = crawled && signedIn && testAccess ? await access(crawled) : undefined;
      await startScan({ from_crawl: id, post_forms: scanPost, ...crawled?.login, access: spec });
    } catch (e) { fail(e); } finally { comparing = ''; comparingId = null; }
  }

  async function stop() {
    if (comparing) cancelled = true;
    const id = comparing ? comparingId : status?.id;
    if (id == null) return;
    try { await api.post(`/crawl/crawls/${id}/stop`); } catch (e) { fail(e); }
  }

  onMount(async () => {
    try { macros = (await api.get<{ macros: { name: string }[] }>('/login-macros')).macros.map((m) => m.name); } catch { macros = []; }
    try { vault = (await api.get<{ entries: { id: number; name: string }[] }>('/vault')).entries; } catch (e) { vault = []; error = `The vault list could not be loaded (${e instanceof Error ? e.message : String(e)}). The vault choices are not shown.`; }
  });
  onDestroy(() => { stopTimer(); off(); });
</script>

<div class="toolbar">
  <input class="mono grow" aria-label="Start URL" placeholder="https://host/" bind:value={url} />
  <label class="small">Depth <input class="num" type="number" min="0" max="100" aria-label="Depth" bind:value={depth} /></label>
  <label class="small">Pages <input class="num" type="number" min="1" max="20000" aria-label="Page limit" bind:value={maxPages} /></label>
  <button class="primary" data-testid="spider-start" disabled={!canSend || running || url.trim().length < 8} onclick={start}>Start</button>
  <button data-testid="spider-stop" disabled={!running && !comparing} onclick={stop}>Stop</button>
  <button data-testid="spider-scan" disabled={!canSend || !!comparing || !(status?.state === 'done' || status?.state === 'stopped')} onclick={scanFound}>Scan what was found</button>
  <label class="small"><input type="checkbox" aria-label="Include POST forms in the scan" bind:checked={scanPost} /> Include POST forms (can change data)</label>
</div>
<div class="toolbar">
  <label class="small"><input type="checkbox" aria-label="Use a real browser" data-testid="spider-browser" bind:checked={browser} /> Use a real browser (finds links that scripts build)</label>
  {#if browser}
    <label class="small"><input type="checkbox" aria-label="Load GET forms" bind:checked={getForms} /> Load GET forms</label>
  {:else}
    <label class="small"><input type="checkbox" bind:checked={robots} /> Respect robots.txt</label>
    <label class="small"><input type="checkbox" bind:checked={sitemap} /> Read sitemaps</label>
    <label class="small"><input type="checkbox" aria-label="Submit POST forms" bind:checked={postForms} /> Submit POST forms (can change data)</label>
  {/if}
</div>
<div class="toolbar">
  {#if !browser}<label class="small"><input type="checkbox" aria-label="Sign in first" bind:checked={signIn} /> Sign in first</label>{/if}
  {#if signIn && !browser}
    {#if macros.length}
      <select aria-label="Saved login macro" bind:value={macro}>
        <option value="">Type a login below</option>
        {#each macros as m (m)}<option value={m}>{m}</option>{/each}
      </select>
    {/if}
    <input class="mono grow" aria-label="Login URL" placeholder="https://host/login" bind:value={loginUrl} />
    <input class="mono grow" aria-label="Login body" autocomplete="off" bind:value={loginBody} />
    <select aria-label="Add a vault secret to the login body" onchange={(e) => { const v = e.currentTarget.value; if (v) loginBody += `{{vault:${v}|url}}`; e.currentTarget.value = ''; }}>
      <option value="">add a vault secret…</option>
      {#each vault as v (v.id)}<option value={String(v.id)}>{v.name}</option>{/each}
    </select>
    {#if !macro}
      <input class="mono grow" aria-label="Token page URL" placeholder="token page URL (optional, for a CSRF token)" bind:value={tokenUrl} />
      <input class="mono grow" aria-label="Token pattern" placeholder={'pattern with one group, e.g. name="csrf" value="([^"]+)"'} autocomplete="off" bind:value={tokenPattern} />
    {/if}
  {/if}
</div>
{#if signedIn}
  <div class="toolbar">
    <label class="small"><input type="checkbox" aria-label="Test access control" bind:checked={testAccess} /> Test access control (also crawl as a visitor)</label>
    {#if testAccess}
      {#if macros.length}
        <select aria-label="Second account login macro" bind:value={otherMacro}>
          <option value="">Second account: type a login</option>
          {#each macros as m (m)}<option value={m}>{m}</option>{/each}
        </select>
      {/if}
      {#if !otherMacro}
        <input class="mono grow" aria-label="Second account login body" autocomplete="off" placeholder="second account: the login body for the same login URL (optional)" bind:value={otherBody} />
      {/if}
      <input class="mono" aria-label="Text that belongs to the first account" placeholder="first account's name or e-mail (optional)" bind:value={marker} />
    {/if}
    {#if comparing}<span class="small" role="status">{comparing}</span>{/if}
  </div>
{/if}
{#if error}<p class="error" role="alert">{error}</p>{/if}

<div class="body">
  {#if status}
    <p class="small pad" role="status" data-testid="spider-state">
      {LABELS[status.state]}: {status.pages} pages, {status.requests} requests, {status.out_of_scope.length} links outside the scope{#if status.truncated}, stopped at the page limit{/if}.
      {#if status.error}<span class="bad">{status.error}</span>{/if}
    </p>
  {:else}
    <p class="small muted pad">Follows links, GET forms, robots.txt and sitemaps from the start URL. Every request goes through the scope gate, so nothing outside the scope is requested, and is recorded in the history.</p>
  {/if}
  {#if pages.length}
    <table class="grid" aria-label="Pages" data-testid="spider-pages">
      <thead><tr><th>Status</th><th>Method</th><th>URL</th><th>Title</th><th>Depth</th><th>Found on</th></tr></thead>
      <tbody>
        {#each pages as p, i (i)}
          <tr>
            <td class="tnum" class:bad={!p.status || p.status >= 400}>{p.status ?? p.error ?? ''}</td>
            <td>{p.method}</td>
            <td class="mono">{p.url}</td>
            <td>{p.title ?? ''}</td>
            <td class="tnum">{p.depth}</td>
            <td class="mono">{p.found_on ?? ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if status && status.out_of_scope.length}
    <h4>Outside the scope (not requested)</h4>
    <ul class="mono" data-testid="spider-out">{#each status.out_of_scope as u (u)}<li>{u}</li>{/each}</ul>
  {/if}
  {#if status && status.forms.length}
    <h4>Forms</h4>
    <ul class="mono">{#each status.forms as f, i (i)}<li>{f.method} {f.action} ({f.fields.map((x) => x.name).join(', ')})</li>{/each}</ul>
  {/if}
</div>

<style>
  .body { flex: 1; min-height: 0; overflow: auto; display: flex; flex-direction: column; }
  .num { width: 5rem; }
  h4 { margin: .8rem .5rem .3rem; }
  ul { margin: .2rem 0; padding-left: 1.7rem; }
  .bad { color: var(--bad); }
</style>
