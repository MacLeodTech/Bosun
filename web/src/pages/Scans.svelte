<script lang="ts">
  // Active scans: queue a scan of some requests, watch the queue and the running scans move, pause, resume or stop them.
  // The server does the work (`/scan/scans`): every request goes through the scope gate and is recorded in the history
  // (source `scanner`), and each finding becomes an issue. At most two scans run at once; the rest wait here and are
  // kept in the project file, so they survive a restart. Progress arrives as `scan_*` events on the event stream; a
  // slow poll stays on in case the stream is down. Everything from the target is shown as text.
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { css } from '../lib/style';
  import { session } from '../lib/session.svelte';
  import type { components } from '../lib/api-types';
  import { loginSession } from '../lib/loginsession';
  import Toolbar from '../components/Toolbar.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import ErrorState from '../components/ErrorState.svelte';

  type Info = components['schemas']['ScanInfo'];
  type Detail = components['schemas']['ScanDetail'];
  type Check = components['schemas']['ScanCheck'];
  type OastStatus = components['schemas']['OastStatus'];
  type Callback = components['schemas']['OastCallback'];
  type Schedule = components['schemas']['ScheduleInfo'];
  type Run = components['schemas']['RunInfo'];
  type Diff = components['schemas']['Diff'];

  const canSend = $derived(session.can('tester'));
  const LABELS: Record<Info['state'], string> = { queued: 'Waiting', running: 'Running', paused: 'Paused', done: 'Done', stopped: 'Stopped', failed: 'Failed' };

  let urls = $state('http://');
  let strength = $state<'low' | 'medium' | 'high'>('medium');
  let maxRequests = $state(0);
  let checks = $state<Check[]>([]);
  let named = $state<string[]>([]);
  let testSystem = $state(false);
  // Unlinked files are looked for on a test system unless the box says otherwise.
  let discover = $state<boolean | null>(null);
  // The intrusive checks (the SQL injection fingerprint) need the person to confirm the targets of this scan.
  let confirmIntrusive = $state(false);
  const intrusiveNamed = $derived(checks.some((c) => c.intrusive && named.includes(c.id)));
  function hostPort(url: string): string | null {
    try {
      const u = new URL(url);
      return `${u.hostname}:${u.port || (u.protocol === 'https:' ? '443' : '80')}`;
    } catch {
      return null;
    }
  }
  let signIn = $state(false);
  let loginUrl = $state('http://');
  let loginBody = $state('user=&pass=');
  // A one-time token (CSRF) read from the login page first; it goes where the body says `{{token}}`.
  let tokenUrl = $state('');
  let tokenPattern = $state('');
  let vault = $state<{ id: number; name: string; kind: string }[]>([]);
  /** Saved login macros (Recorded logins); one chosen is named in the request instead of typing a login. */
  let macros = $state<string[]>([]);
  let macro = $state('');
  let useOast = $state(false);
  let oastUrl = $state('http://');
  let oastKey = $state('');
  let oastWait = $state(20);
  let oast = $state<OastStatus | null>(null);
  let callbacks = $state<Callback[]>([]);
  let editOast = $state(false);
  let error = $state('');
  let scans = $state<Info[]>([]);
  let selected = $state<number | null>(null);
  let detail = $state<Detail | null>(null);
  let timer: ReturnType<typeof setInterval> | undefined;
  let schedules = $state<Schedule[]>([]);
  let runs = $state<Run[]>([]);
  let schedName = $state('');
  let everyMins = $state(1440);
  let repeat = $state<'every' | 'cron'>('every');
  let cronText = $state('0 3 * * *');
  // Notification destinations (admin only: a webhook URL can carry a secret). Edited as JSON, so every field is there.
  let notifyText = $state('');
  let notifyNote = $state('');
  let notifyNames = $state<string[]>([]);
  let diffFrom = $state('');
  let diffTo = $state('');
  let diff = $state<Diff | null>(null);
  // Open at first sight when there are schedules; after that it is the person's to open and close.
  let schedOpen = $state(false);
  let schedSeen = false;

  const fail = (e: unknown) => { error = e instanceof Error ? e.message : String(e); };
  const live = (s: Info) => s.state === 'queued' || s.state === 'running' || s.state === 'paused';
  const pct = (s: Info) => (s.units_total > 0 ? Math.min(100, Math.round((s.units_done / s.units_total) * 100)) : s.state === 'done' ? 100 : 0);

  let loadError = $state('');
  async function refresh() {
    try {
      scans = (await api.get<{ scans: Info[] }>('/scan/scans')).scans;
      loadError = '';
      await refreshSchedules();
      if (selected !== null) detail = await api.get<Detail>(`/scan/scans/${selected}`).catch(() => null);
    } catch (e) {
      loadError = e instanceof Error ? e.message : String(e);
    }
  }

  // Events say "something moved"; one fetch at a time, and an event that arrives meanwhile asks for another.
  let fetching = false;
  let again = false;
  async function refreshSoon() {
    if (fetching) { again = true; return; }
    fetching = true;
    try { await refresh(); } finally {
      fetching = false;
      if (again) { again = false; void refreshSoon(); }
    }
  }

  const off = session.on((e) => {
    if (e.type === 'reload' || e.type === 'scan_started' || e.type === 'scan_done') void refreshSoon();
    else if (e.type === 'oast_callback') void refreshOast();
    else if (e.type === 'scan_progress') {
      // Move the bar from the event itself; the detail (findings) is fetched at most as fast as events arrive.
      scans = scans.map((s) => (s.id === e.id ? { ...s, state: s.state === 'queued' ? 'running' : s.state, units_done: e.units_done, units_total: e.units_total, requests: e.requests, findings: e.findings } : s));
      if (e.id === selected) void refreshSoon();
      else if (!scans.some((s) => s.id === e.id)) void refreshSoon();
    }
  });

  // What a scan (or a schedule) is asked to do, from the form.
  function scanBody() {
    const targets = urls.split('\n').map((l) => l.trim()).filter((l) => l.length > 7).map((url) => ({ url }));
    return {
      targets,
      strength,
      max_requests: maxRequests,
      checks: named,
      test_system: testSystem,
      discover: discover ?? undefined,
      confirm_fingerprint: intrusiveNamed && confirmIntrusive ? [...new Set(targets.map((t) => hostPort(t.url)).filter((h): h is string => !!h))] : [],
      // Sign in with the login request (cookies kept), and again when the session ends. A password is a vault entry.
      session: signIn && !macro ? loginSession(loginUrl, loginBody, tokenUrl, tokenPattern) : undefined,
      session_macro: signIn && macro ? macro : undefined,
      // Out-of-band checks: the Lookout server's API address and the vault entry holding its key.
      oast: useOast && oast?.settings ? { wait_secs: oastWait } : undefined,
    };
  }

  async function start() {
    error = '';
    try {
      const i = await api.post<Info>('/scan/scans', scanBody());
      selected = i.id;
      await refresh();
    } catch (e) {
      fail(e);
    }
  }

  async function refreshSchedules() {
    schedules = (await api.get<{ schedules: Schedule[] }>('/scan/schedules')).schedules;
    runs = (await api.get<{ runs: Run[] }>('/scan/runs?limit=50')).runs;
    if (!schedSeen) { schedSeen = true; schedOpen = schedules.length > 0; }
  }
  async function addSchedule() {
    error = '';
    try {
      const when = repeat === 'cron' ? { cron: cronText.trim() } : { every_secs: Math.round(everyMins) * 60 };
      await api.post('/scan/schedules', { name: schedName.trim(), ...when, scan: scanBody() });
      schedName = '';
      await refreshSchedules();
    } catch (e) { fail(e); }
  }
  async function loadNotify() {
    if (!session.can('admin')) return;
    try {
      const c = await api.get<{ destinations: { name: string }[] }>('/notifications');
      notifyText = JSON.stringify(c, null, 2);
      notifyNames = c.destinations.map((d) => d.name);
    } catch (e) { fail(e); }
  }
  async function saveNotify() {
    error = ''; notifyNote = '';
    try {
      const c = await api.put<{ destinations: { name: string }[] }>('/notifications', JSON.parse(notifyText));
      notifyText = JSON.stringify(c, null, 2);
      notifyNames = c.destinations.map((d) => d.name);
      notifyNote = 'Saved.';
    } catch (e) { fail(e); }
  }
  async function testNotify(name: string) {
    error = ''; notifyNote = '';
    try {
      const r = await api.post<{ status: number }>('/notifications/test', { name });
      notifyNote = `${name}: delivered (HTTP ${r.status}).`;
    } catch (e) { fail(e); }
  }
  async function scheduleDo(s: Schedule, what: 'on' | 'off' | 'run' | 'remove') {
    error = '';
    try {
      if (what === 'run') await api.post(`/scan/schedules/${s.id}/run`);
      else if (what === 'remove') await api.del(`/scan/schedules/${s.id}`);
      else await api.put(`/scan/schedules/${s.id}`, { enabled: what === 'on' });
      await refresh();
    } catch (e) { fail(e); }
  }
  async function compare() {
    error = '';
    try { diff = await api.get<Diff>(`/scan/diff?from=${diffFrom}&to=${diffTo}`); } catch (e) { diff = null; fail(e); }
  }
  const diffRows = $derived(
    diff ? [...diff.new.map((f) => ({ label: 'new', f })), ...diff.fixed.map((f) => ({ label: 'fixed', f })), ...diff.unchanged.map((f) => ({ label: 'unchanged', f }))] : [],
  );
  const when = (ms: number | null | undefined) => (ms ? new Date(ms).toLocaleString() : 'never');

  // The project's one OAST session: the same server serves scans, Repeater (`{{oast}}`) and Intruder (an OAST payload set).
  async function refreshOast() {
    try {
      oast = await api.get<OastStatus>('/oast');
      callbacks = (await api.get<{ callbacks: Callback[] }>('/oast/callbacks?limit=200')).callbacks;
      if (oast.settings && !editOast) { oastUrl = oast.settings.api_url; oastKey = oast.settings.vault_key ? String(oast.settings.vault_key) : ''; oastWait = oast.settings.wait_secs ?? 20; }
    } catch (e) {
      fail(e);
    }
  }
  async function saveOast() {
    error = '';
    try {
      oast = await api.put<OastStatus>('/oast', { api_url: oastUrl.trim(), vault_key: Number(oastKey), wait_secs: oastWait });
      editOast = false;
      await refreshOast();
    } catch (e) { fail(e); }
  }
  async function clearOast() {
    try { oast = await api.del<OastStatus>('/oast'); callbacks = []; useOast = false; } catch (e) { fail(e); }
  }
  async function checkNow() {
    try { await api.post('/oast/poll'); await refreshOast(); } catch (e) { fail(e); }
  }

  async function control(s: Info, what: 'pause' | 'resume' | 'stop') {
    try { await api.post(`/scan/scans/${s.id}/${what}`); await refresh(); } catch (e) { fail(e); }
  }

  async function select(id: number) {
    selected = id;
    detail = await api.get<Detail>(`/scan/scans/${id}`).catch(() => null);
  }

  onMount(async () => {
    try { macros = (await api.get<{ macros: { name: string }[] }>('/login-macros')).macros.map((m) => m.name); } catch { macros = []; }
    await refresh();
    await refreshOast();
    timer = setInterval(() => { if (scans.some(live)) void refreshSoon(); }, 5000);
    try { checks = (await api.get<{ checks: Check[] }>('/scan/checks')).checks; } catch { checks = []; }
    try { vault = (await api.get<{ entries: { id: number; name: string; kind: string }[] }>('/vault')).entries; } catch { vault = []; }
  });
  onDestroy(() => { clearInterval(timer); off(); });
</script>

<Toolbar label="Scan options">
  <label class="small">Strength
    <select aria-label="Strength" bind:value={strength}>
      <option value="low">low</option><option value="medium">medium</option><option value="high">high</option>
    </select>
  </label>
  <label class="small">Requests <input class="num" type="number" min="0" aria-label="Request limit (0 for none)" bind:value={maxRequests} /></label>
  <label class="small check"><input type="checkbox" aria-label="This is a test system" bind:checked={testSystem} /> This is a test system (also run checks that change data)</label>
  <label class="small check"><input type="checkbox" aria-label="Look for unlinked files" checked={discover ?? testSystem} onchange={(e) => (discover = e.currentTarget.checked)} /> Look for unlinked files (backups, secrets and pages nothing links to)</label>
  <button class="primary" data-testid="scans-start" disabled={!canSend || urls.trim().length < 8 || (intrusiveNamed && !confirmIntrusive)} onclick={start}>Queue scan</button>
</Toolbar>
<Toolbar label="Scan targets">
  <textarea class="mono grow" rows="3" aria-label="URLs to scan" placeholder="One URL per line; its query values are tested" bind:value={urls}></textarea>
</Toolbar>
<Toolbar label="Scan login">
  <label class="small"><input type="checkbox" aria-label="Sign in first" bind:checked={signIn} /> Sign in first</label>
  {#if signIn}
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
</Toolbar>
<Toolbar label="OAST options for this scan">
  <label class="small"><input type="checkbox" aria-label="Out-of-band checks" disabled={!oast?.settings} bind:checked={useOast} /> Out-of-band checks (the project's OAST server)</label>
  <label class="small">Wait (s) <input class="num" type="number" min="1" max="300" aria-label="OAST wait seconds" bind:value={oastWait} /></label>
</Toolbar>
<details class="small pad" data-testid="oast-panel" open={!!oast?.settings || editOast}>
  <summary>OAST server: {oast?.settings ? `${oast.settings.api_url} (${oast.running ? `session running, ${oast.zone ?? ''}` : 'session starts on first use'})` : 'none set'}</summary>
  <p class="muted">One session per project, shared by scans, Repeater (<span class="mono">{'{{oast}}'}</span>, <span class="mono">{'{{oast:http}}'}</span>, <span class="mono">{'{{oast:https}}'}</span>, <span class="mono">{'{{oast:email}}'}</span>) and Intruder (an OAST payload set). Every payload has a tag of its own; a callback is matched to the request that carried it and becomes an issue.</p>
  <Toolbar label="OAST server">
    <input class="mono grow" aria-label="OAST server API address" placeholder="https://oast.example:8443" oninput={() => (editOast = true)} bind:value={oastUrl} />
    <select aria-label="OAST key" onchange={() => (editOast = true)} bind:value={oastKey}>
      <option value="">key from the vault…</option>
      {#each vault.filter((v) => v.kind === 'oast_key') as v (v.id)}<option value={String(v.id)}>{v.name}</option>{/each}
    </select>
    <button disabled={!canSend || !oastKey || oastUrl.trim().length < 8} onclick={saveOast}>Save</button>
    <button disabled={!canSend || !oast?.settings} onclick={clearOast}>Remove</button>
    <button disabled={!canSend || !oast?.running} onclick={checkNow}>Check now</button>
  </Toolbar>
  {#if callbacks.length}
    <table class="grid" aria-label="OAST callbacks" data-testid="oast-callbacks">
      <thead><tr><th>Time</th><th>From</th><th>Protocol</th><th>Name</th><th>Seen</th><th>Request</th></tr></thead>
      <tbody>
        {#each callbacks as c (c.id)}
          <tr>
            <td class="tnum">{new Date(c.at_ms).toLocaleTimeString()}</td>
            <td>{c.source ?? ''}</td>
            <td>{c.protocol}</td>
            <td class="mono">{c.name}</td>
            <td class="mono">{c.summary}</td>
            <td class="tnum">{#if c.flow_id}<a href={`#history?flow=${c.flow_id}`}>flow {c.flow_id}</a>{:else}{c.label ?? ''}{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else if oast?.settings}
    <EmptyState title="No callbacks yet.">A callback appears here when a target contacts the OAST server with the token of a request that Bosun sent.</EmptyState>
  {/if}
</details>
{#if checks.length}
  <details class="small pad">
    <summary>Checks ({named.length ? `${named.length} named` : testSystem ? 'all, including those that save data' : 'all that are not destructive'})</summary>
    {#each checks as c (c.id)}
      <label class="check"><input type="checkbox" value={c.id} bind:group={named} /> <span class="mono">{c.id}</span> {c.description}{#if c.destructive} <span class="bad">(saves data in the target: runs only when ticked, or on a test system)</span>{/if}{#if c.intrusive} <span class="bad">(intrusive: sends many requests, makes the server sleep, and reads the database type, version, name and user. Runs only when ticked and the targets are confirmed below)</span>{:else if c.opt_in && !c.destructive} <span class="bad">(runs only when ticked)</span>{/if}</label>
    {/each}
    {#if intrusiveNamed}
      <label class="check" data-testid="confirm-intrusive"><input type="checkbox" aria-label="Confirm the SQL injection fingerprint targets" bind:checked={confirmIntrusive} /> I am allowed to probe every target above for SQL injection. Confirmed for this scan only. It proves the injection and names the DBMS, its version, the current database and user; it never reads tables, rows, credentials or files.</label>
    {/if}
  </details>
{/if}
<details class="small pad" data-testid="schedules-panel" bind:open={schedOpen}>
  <summary>Schedules ({schedules.length}) and runs ({runs.length})</summary>
  <p class="muted">Run the scan in the form above every so often. A schedule never starts a scan while its last one is still running. Every finished scan, scheduled or not, is kept as a run that can be compared with another.</p>
  <Toolbar label="Schedule">
    <input aria-label="Schedule name" placeholder="Name" bind:value={schedName} />
    <label class="small">Repeat
      <select aria-label="How the schedule repeats" bind:value={repeat}>
        <option value="every">every so many minutes</option>
        <option value="cron">at cron times (UTC)</option>
      </select>
    </label>
    {#if repeat === 'cron'}
      <input class="mono" aria-label="Cron expression" placeholder="0 3 * * *" bind:value={cronText} />
    {:else}
      <label class="small">Every (minutes) <input class="num" type="number" min="5" max="43200" aria-label="Minutes between runs" bind:value={everyMins} /></label>
    {/if}
    <button disabled={!canSend || !schedName.trim() || urls.trim().length < 8} onclick={addSchedule}>Schedule this scan</button>
  </Toolbar>
  {#if schedules.length}
    <table class="grid" aria-label="Schedules" data-testid="schedules">
      <thead><tr><th>Name</th><th>When</th><th>Targets</th><th>Next run</th><th>Last run</th><th><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>
        {#each schedules as s (s.id)}
          <tr data-testid={`schedule-${s.id}`}>
            <td>{s.name}{#if !s.enabled} <span class="muted">(off)</span>{/if}{#if s.running} <span class="muted">(running)</span>{/if}</td>
            <td class="tnum">{s.cron ? `cron ${s.cron} (UTC)` : `${s.every_secs / 60} min`}</td>
            <td class="tnum">{s.targets}</td>
            <td class="tnum">{s.enabled ? when(s.next_ms) : '-'}</td>
            <td class="tnum">{when(s.last_ms)}</td>
            <td>
              <button disabled={!canSend || s.running} onclick={() => scheduleDo(s, 'run')}>Run now</button>
              <button disabled={!canSend} onclick={() => scheduleDo(s, s.enabled ? 'off' : 'on')}>{s.enabled ? 'Switch off' : 'Switch on'}</button>
              <button disabled={!canSend} onclick={() => scheduleDo(s, 'remove')}>Remove</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if session.can('admin')}
    <details class="small" data-testid="notify-panel" ontoggle={loadNotify}>
      <summary>Notifications ({notifyNames.length || 'admin'})</summary>
      <p class="muted">Webhooks told when a scheduled scan ends. <code>when</code> is <code>new_findings</code> (findings the previous finished run lacked) or <code>every_run</code>; <code>format</code> is <code>json</code> or <code>slack</code>; <code>vault_id</code> is a secret sent as a bearer token. Only these hosts are ever contacted, through the scope gate, and each message and failure is audited.</p>
      <textarea class="mono" rows="8" aria-label="Notification destinations (JSON)" bind:value={notifyText}></textarea>
      <Toolbar label="Notification destinations">
        <button onclick={saveNotify}>Save destinations</button>
        {#each notifyNames as n (n)}<button onclick={() => testNotify(n)}>Test {n}</button>{/each}
      </Toolbar>
      {#if notifyNote}<p class="small" role="status">{notifyNote}</p>{/if}
    </details>
  {/if}
  {#if runs.length > 1}
    <Toolbar label="Compare runs">
      <label class="small">Compare
        <select aria-label="Earlier run" bind:value={diffFrom}>
          <option value="">earlier run…</option>
          {#each runs as r (r.id)}<option value={String(r.id)}>run {r.id}: scan {r.scan_id}, {when(r.created_ms)}, {r.findings} findings</option>{/each}
        </select>
      </label>
      <label class="small">with
        <select aria-label="Later run" bind:value={diffTo}>
          <option value="">later run…</option>
          {#each runs as r (r.id)}<option value={String(r.id)}>run {r.id}: scan {r.scan_id}, {when(r.created_ms)}, {r.findings} findings</option>{/each}
        </select>
      </label>
      <button disabled={!diffFrom || !diffTo} onclick={compare}>Compare</button>
    </Toolbar>
  {/if}
  {#if diff}
    <div data-testid="scan-diff">
      <h4>Run {diff.from.id} to run {diff.to.id}: {diff.new.length} new, {diff.fixed.length} fixed, {diff.unchanged.length} unchanged</h4>
      {#if !diff.complete}<p class="small bad">A run was stopped or failed, so a finding that looks fixed may only be unvisited.</p>{/if}
      <table class="grid" aria-label="Differences">
        <thead><tr><th>Change</th><th>Severity</th><th>Check</th><th>URL</th><th>Point</th></tr></thead>
        <tbody>
          {#each diffRows as r, i (i)}
            <tr><td>{r.label}</td><td>{r.f.severity}</td><td class="mono">{r.f.check}</td><td class="mono">{r.f.url}</td><td class="mono">{r.f.point}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</details>
{#if error}<p class="error" role="alert">{error}</p>{/if}

<div class="body">
  {#if loadError}
    <ErrorState title="Could not load the scans." detail={loadError} retry={refresh} />
  {:else if scans.length === 0}
    <EmptyState title="No scans queued.">
      Paste URLs above and press "Queue scan". Two scans run at once and the rest wait here, oldest first. Every request goes through the scope gate, so nothing outside the scope is requested, and is recorded in the history. Findings become issues.
    </EmptyState>
  {:else}
    <table class="grid" aria-label="Scans" data-testid="scans-list">
      <thead><tr><th>#</th><th>State</th><th>Progress</th><th>Requests</th><th>Findings</th><th><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>
        {#each scans as s (s.id)}
          <tr class:sel={s.id === selected} data-testid={`scan-${s.id}`}>
            <td class="tnum"><button class="link" onclick={() => select(s.id)}>{s.id}</button></td>
            <td data-testid="scan-state" class:bad={s.state === 'failed'}>{LABELS[s.state]}{#if s.error}: {s.error}{/if}</td>
            <td>
              <div class="bar" role="progressbar" aria-label={`Scan ${s.id} progress`} aria-valuemin="0" aria-valuemax="100" aria-valuenow={pct(s)}><div class="fill" use:css={{ width: `${pct(s)}%` }}></div></div>
              <span class="small tnum">{s.units_done} of {s.units_total}</span>
            </td>
            <td class="tnum">{s.requests}</td>
            <td class="tnum">{s.findings}</td>
            <td>
              {#if s.state === 'paused'}<button disabled={!canSend} onclick={() => control(s, 'resume')}>Resume</button>{/if}
              {#if s.state === 'running'}<button disabled={!canSend} onclick={() => control(s, 'pause')}>Pause</button>{/if}
              {#if live(s)}<button disabled={!canSend} onclick={() => control(s, 'stop')}>{s.state === 'queued' ? 'Remove' : 'Stop'}</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if detail}
    <h4>Scan {detail.id}: {detail.results.length} findings</h4>
    {#if detail.results.length}
      <table class="grid" aria-label="Findings" data-testid="scans-findings">
        <thead><tr><th>Severity</th><th>Check</th><th>URL</th><th>Point</th><th>Payload</th></tr></thead>
        <tbody>
          {#each detail.results as f, i (i)}
            <tr><td>{f.severity}</td><td class="mono">{f.check}</td><td class="mono">{f.url}</td><td class="mono">{f.point}</td><td class="mono">{f.payload}</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}
    {#if detail.access}
      <p class="small pad" data-testid="scan-access">Access checks: {detail.access.without_login} requests replayed without a login, {detail.access.as_second_account} as a second account.</p>
      {#each detail.access.warnings as w (w)}<p class="small pad bad">{w}</p>{/each}
    {/if}
    {#if detail.refused.length}
      <h4>Outside the scope (not requested)</h4>
      <ul class="mono">{#each detail.refused as u (u)}<li>{u}</li>{/each}</ul>
    {/if}
    {#if detail.session_ended}<p class="small pad bad">The session ended during the scan (<span class="mono">{detail.session_ended}</span> now refuses it), so part of the scan ran signed out.</p>{/if}
    {#if detail.oast_error}<p class="small pad bad">The OAST server could not be polled, so callbacks may have been missed: {detail.oast_error}</p>{/if}
    {#if detail.truncated}<p class="small pad">Stopped at the request limit with work left.</p>{/if}
  {/if}
</div>

<style>
  .body { flex: 1; min-height: 0; overflow: auto; display: flex; flex-direction: column; }
  .num { width: 6rem; }
  textarea { resize: vertical; }
  h4 { margin: .8rem .5rem .3rem; }
  ul { margin: .2rem 0; padding-left: 1.7rem; }
  .bad { color: var(--bad); }
  .check { display: block; margin: .15rem 0; }
  .bar { width: 10rem; height: .5rem; background: var(--border, #8884); border-radius: .25rem; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: .5rem; }
  .fill { height: 100%; width: 0; background: var(--accent, #4a8); }
  tr.sel { background: var(--hover, #8882); }
  .link { background: none; border: 0; padding: 0; color: inherit; text-decoration: underline; cursor: pointer; }
</style>
