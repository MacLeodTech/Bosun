<script lang="ts">
  // Issues: what the passive scanner found in recorded traffic. The scanner reads flows after the proxy has stored
  // them (it never sits on the traffic path), so a long history takes a while to work through; the count of flows it
  // has not read yet is shown. Everything here is the target's text or the scanner's own, shown only as text.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { fmtTime } from '../lib/bytes';
  import { historyView } from '../lib/historyView.svelte';
  import { session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { workspace } from '../lib/workspace.svelte';
  import AiDraft from '../components/AiDraft.svelte';
  import IssueEvidence from '../components/IssueEvidence.svelte';
  import Toolbar from '../components/Toolbar.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import ErrorState from '../components/ErrorState.svelte';
  import type { components } from '../lib/api-types';

  type Issue = components['schemas']['Issue'];
  type List = components['schemas']['IssueList'];
  type Status = components['schemas']['IssueStatus'];
  type Severity = components['schemas']['Severity'];
  type Link = components['schemas']['IssueLink'];
  type TrackerConfig = components['schemas']['TrackerConfig'];
  type Pushed = components['schemas']['PushReply'];

  // The draft helper is offered only when an endpoint is configured and the user can act on it.
  let aiOn = $state(false);
  let draftOpen = $state(false);

  const TRACKERS: { id: 'github' | 'jira' | 'linear'; label: string }[] = [
    { id: 'github', label: 'GitHub' },
    { id: 'jira', label: 'Jira' },
    { id: 'linear', label: 'Linear' },
  ];

  const STATUSES: { id: Status; label: string }[] = [
    { id: 'new', label: 'New' },
    { id: 'confirmed', label: 'Confirmed' },
    { id: 'false_positive', label: 'False positive' },
  ];
  const SEVERITIES: Severity[] = ['high', 'medium', 'low', 'info'];
  const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1, info: 0 };
  const statusLabel = (s: Status) => STATUSES.find((x) => x.id === s)?.label ?? s;

  let issues = $state<Issue[]>([]);
  let rules = $state<string[]>([]);
  let pending = $state(0);
  let loaded = $state(false);
  let loadError = $state('');
  let status = $state<'all' | Status>('all');
  let severity = $state<'all' | Severity>('all');
  let rule = $state('all');
  // At least this sure: tentative shows all, firm hides tentative, certain shows only proven ones.
  let confidence = $state<'tentative' | 'firm' | 'certain'>('tentative');
  const SURE: Record<string, number> = { tentative: 0, firm: 1, certain: 2 };
  let text = $state('');
  let group = $state<'none' | 'rule' | 'host' | 'severity'>('none');
  let selectedId = $state<number | null>(null);
  let links = $state<Link[]>([]);
  let setup = $state<TrackerConfig>({});
  let pushing = $state(false);

  const canEdit = $derived(session.can('tester'));
  const shown = $derived(
    issues
      .filter(
        (i) =>
          (status === 'all' || i.status === status) &&
          (severity === 'all' || i.severity === severity) &&
          (rule === 'all' || i.rule === rule) &&
          (SURE[i.confidence] ?? 0) >= (SURE[confidence] ?? 0) &&
          (!text || `${i.title} ${i.host} ${i.path} ${i.detail}`.toLowerCase().includes(text.toLowerCase())),
      )
      .sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.last_seen_ms - a.last_seen_ms),
  );
  const groups = $derived.by(() => {
    if (group === 'none') return [{ key: '', items: shown }];
    const by = new Map<string, Issue[]>();
    for (const i of shown) {
      const k = group === 'rule' ? i.title : group === 'host' ? `${i.scheme}://${i.host}:${i.port}` : i.severity;
      by.set(k, [...(by.get(k) ?? []), i]);
    }
    return [...by.entries()].map(([key, items]) => ({ key, items }));
  });
  const selected = $derived(issues.find((i) => i.id === selectedId) ?? null);
  const configured = $derived(TRACKERS.filter((t) => setup[t.id] != null));
  const linkOf = (t: string) => links.find((l) => l.tracker === t);

  async function loadLinks(id: number | null) {
    links = [];
    if (id == null) return;
    try {
      const l = await api.get<Link[]>(`/issues/${id}/links`);
      if (id === selectedId) links = l;
    } catch {
      // The links are a convenience; the issue itself is still shown.
    }
  }
  $effect(() => {
    loadLinks(selectedId);
  });

  async function loadSetup() {
    try {
      setup = await api.get<TrackerConfig>('/trackers');
    } catch {
      setup = {};
    }
  }

  /** Creates the issue in the tracker (secrets in its text are redacted). A second push only shows the first link. */
  async function push(i: Issue, tracker: string, label: string) {
    pushing = true;
    try {
      const r = await api.post<Pushed>(`/issues/${i.id}/push`, { tracker });
      toasts.push({ text: r.already ? `Already in ${label} as ${r.key}.` : `Created ${r.key} in ${label}.` });
      await loadLinks(i.id);
    } catch (e) {
      toasts.push({ text: `Could not push to ${label}: ${e instanceof Error ? e.message : e}` });
    }
    pushing = false;
  }

  async function load() {
    try {
      const r = await api.get<List>('/issues?limit=5000');
      issues = r.issues;
      rules = r.rules;
      pending = r.pending;
      loadError = '';
    } catch (e) {
      loadError = e instanceof Error ? e.message : String(e);
    }
    loaded = true;
  }

  onMount(() => {
    load();
    if (session.can('tester')) api.get<{ configured: boolean }>('/ai').then((s) => (aiOn = s.configured)).catch(() => {});
    loadSetup();
    // The scanner says when it found something or caught up; look again then (not on every event of a burst).
    let timer: ReturnType<typeof setTimeout> | undefined;
    const off = session.on((e) => {
      if (e.type === 'reload') load();
      else if (e.type === 'issues_changed' && !timer) {
        timer = setTimeout(() => {
          timer = undefined;
          load();
        }, 400);
      }
    });
    return () => {
      clearTimeout(timer);
      off();
    };
  });

  async function setStatus(i: Issue, s: Status) {
    try {
      await api.patch(`/issues/${i.id}`, { status: s });
      issues = issues.map((x) => (x.id === i.id ? { ...x, status: s } : x));
    } catch (e) {
      toasts.push({ text: `Could not save: ${e instanceof Error ? e.message : e}` });
      load();
    }
  }

  let reportFormat = $state('html');

  /** Saves a report of all issues as a file (never opened here: it has target content in it). */
  async function saveReport() {
    try {
      const r = await fetch(`/api/v1/issues/report?format=${encodeURIComponent(reportFormat)}`, { credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const url = URL.createObjectURL(new Blob([await r.arrayBuffer()], { type: 'application/octet-stream' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = `bosun-report.${reportFormat === 'junit' ? 'xml' : reportFormat === 'markdown' ? 'md' : reportFormat}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toasts.push({ text: 'Report saved. Secrets in it are redacted.' });
    } catch (e) {
      toasts.push({ text: `Could not save the report: ${e instanceof Error ? e.message : e}` });
    }
  }

  async function rescan() {
    try {
      await api.post('/issues/rescan', {});
      toasts.push({ text: 'Every request is queued for the scanner again.' });
      load();
    } catch (e) {
      toasts.push({ text: `Could not rescan: ${e instanceof Error ? e.message : e}` });
    }
  }

  function open(i: Issue) {
    if (i.flow_id == null) return;
    historyView.select([i.flow_id], i.flow_id);
    historyView.evidence = { flowId: i.flow_id, ranges: i.evidence };
    historyView.openId = i.flow_id;
    workspace.reveal('flow', 'issues');
  }
</script>

<Toolbar label="Issue filters and report">
  <label class="small" for="iss-status">Status</label>
  <select id="iss-status" bind:value={status}>
    <option value="all">All</option>
    {#each STATUSES as s (s.id)}<option value={s.id}>{s.label}</option>{/each}
  </select>
  <label class="small" for="iss-sev">Severity</label>
  <select id="iss-sev" bind:value={severity}>
    <option value="all">All</option>
    {#each SEVERITIES as s (s)}<option value={s}>{s}</option>{/each}
  </select>
  <label class="small" for="iss-conf">Confidence</label>
  <select id="iss-conf" bind:value={confidence}>
    <option value="tentative">Any</option>
    <option value="firm">Firm or certain</option>
    <option value="certain">Certain only</option>
  </select>
  <label class="small" for="iss-rule">Check</label>
  <select id="iss-rule" bind:value={rule}>
    <option value="all">All</option>
    {#each rules as r (r)}<option value={r}>{r}</option>{/each}
  </select>
  <label class="small" for="iss-group">Group by</label>
  <select id="iss-group" bind:value={group}>
    <option value="none">Nothing</option>
    <option value="rule">Issue type</option>
    <option value="host">Host</option>
    <option value="severity">Severity</option>
  </select>
  <input class="grow" type="search" placeholder="Search issues" aria-label="Search issues" bind:value={text} />
  <span class="muted small" aria-live="polite">
    {shown.length} of {issues.length}{#if pending > 0}; {pending} request{pending === 1 ? '' : 's'} still to scan{/if}
  </span>
  <select aria-label="Report format" bind:value={reportFormat}>
    <option value="html">HTML</option>
    <option value="json">JSON</option>
    <option value="sarif">SARIF</option>
    <option value="junit">JUnit</option>
    <option value="markdown">Markdown</option>
  </select>
  <button class="primary" onclick={saveReport} title="Save a report of all issues, secrets redacted">Save report</button>
  {#if canEdit}<button class="ghost" onclick={rescan} title="Scan the whole history again with the current checks">Rescan</button>{/if}
</Toolbar>
<div class="body">
  <div class="scroll">
    <table class="grid">
      <thead><tr><th>Severity</th><th>Confidence</th><th>Issue</th><th>Where</th><th>Seen</th><th>Status</th></tr></thead>
      {#each groups as g (g.key)}
        <tbody>
          {#if group !== 'none'}
            <tr class="group"><th colspan="6">{g.key} <span class="muted">({g.items.length})</span></th></tr>
          {/if}
          {#each g.items as i (i.id)}
            <tr class:sel={i.id === selectedId} class:fp={i.status === 'false_positive'} onclick={() => (selectedId = i.id)}>
              <td class="sev {i.severity}">{i.severity}</td>
              <td>{i.confidence}</td>
              <td>
                <button class="link" aria-label="Show issue: {i.title}" onclick={(e) => { e.stopPropagation(); selectedId = i.id; }}>{i.title}</button>
              </td>
              <td class="where" title="{i.scheme}://{i.host}:{i.port}{i.path}">{i.host}{i.path}</td>
              <td class="tnum">{i.count}×</td>
              <td>{statusLabel(i.status)}</td>
            </tr>
          {/each}
        </tbody>
      {:else}
        <tbody><tr><td colspan="6">
          {#if !loaded}
            <EmptyState title="Loading issues…" busy />
          {:else if loadError}
            <ErrorState title="Could not load the issues." detail={loadError} retry={load} />
          {:else if issues.length}
            <EmptyState title="No issue matches these filters.">Loosen a filter, or clear the search box.</EmptyState>
          {:else if pending > 0}
            <EmptyState title="Scanning…" busy>{pending} request{pending === 1 ? '' : 's'} still to read. Findings appear here as they are found.</EmptyState>
          {:else}
            <EmptyState title="No issues found yet.">The passive scanner reads recorded traffic. Browse the target through the proxy, or run a scan from the Scans panel.</EmptyState>
          {/if}
        </td></tr></tbody>
      {/each}
    </table>
  </div>
  {#if selected}
    <section class="detail" aria-label="Issue details">
      <h3>{selected.title}</h3>
      <p class="muted small">
        <span class="sev {selected.severity}">{selected.severity}</span> severity, {selected.confidence} confidence.
        Seen in {selected.count} request{selected.count === 1 ? '' : 's'}, first {fmtTime(selected.first_seen_ms)}, last {fmtTime(selected.last_seen_ms)}.
      </p>
      <p>{selected.detail}</p>
      <h4>Remediation</h4>
      <p>{selected.remediation}</p>
      <p class="small">
        {#each selected.cwe as c (c)}<span class="badge">CWE-{c}</span>{' '}{/each}
        {#each selected.owasp as o (o)}<span class="badge">{o}</span>{' '}{/each}
      </p>
      <h4>Evidence</h4>
      <IssueEvidence flowId={selected.flow_id} evidence={selected.evidence} />
      <div class="acts">
        <button onclick={() => open(selected)} disabled={selected.flow_id == null}>Open request</button>
        {#if canEdit}
          {#each STATUSES.filter((s) => s.id !== selected.status) as s (s.id)}
            <button onclick={() => setStatus(selected, s.id)}>Mark {s.label.toLowerCase()}</button>
          {/each}
        {/if}
        {#if aiOn}
          <button onclick={() => (draftOpen = !draftOpen)} aria-expanded={draftOpen}>Draft a check with AI</button>
        {/if}
        {#if canEdit}
          {#each configured as t (t.id)}
            <button onclick={() => push(selected, t.id, t.label)} disabled={pushing || !!linkOf(t.id)} title="Create this issue in {t.label}; secrets in the text are redacted">
              {linkOf(t.id) ? `In ${t.label}` : `Push to ${t.label}`}
            </button>
          {/each}
        {/if}
      </div>
      {#if draftOpen && aiOn}<AiDraft findingId={selected.id} onclose={() => (draftOpen = false)} />{/if}
      {#if links.length}
        <p class="small">
          Tracked in:
          {#each links as l (l.tracker)}
            <a href={l.url} target="_blank" rel="noopener noreferrer">{l.tracker} {l.key}</a>{' '}
          {/each}
        </p>
      {/if}
    </section>
  {/if}
</div>

<style>
  .body { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .scroll { overflow: auto; flex: 1; min-height: 6rem; }
  .detail { overflow: auto; max-height: 55%; border-top: 1px solid var(--border-subtle); padding: .4rem .75rem; }
  h3 { margin: .2rem 0; }
  h4 { margin: .6rem 0 .2rem; }
  .sev { font-weight: 600; text-transform: capitalize; }
  .sev.high { color: var(--bad); }
  .sev.medium { color: var(--warn); }
  .sev.low { color: var(--info); }
  .sev.info { color: var(--text-2); }
  .where { font-family: var(--font-mono); font-size: var(--fs-data); max-width: 24rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .group th { text-align: left; background: var(--surface-sel); }
  tr.sel { background: var(--surface-sel); }
  tr.fp { opacity: .6; }
  .link { background: none; border: 0; padding: 0; color: inherit; text-decoration: underline; cursor: pointer; font: inherit; text-align: left; }
  .acts { display: flex; gap: .4rem; flex-wrap: wrap; margin: .5rem 0; }
</style>
