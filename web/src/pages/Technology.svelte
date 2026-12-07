<script lang="ts">
  import EmptyState from '../components/EmptyState.svelte';
  import ErrorState from '../components/ErrorState.svelte';
  // Technology: what the servers' own responses say about their stack (servers, frameworks, libraries) and which
  // known-vulnerable versions that matches. The passive scanner reads the recorded traffic and matches versions
  // against an advisory database held on this machine (the built-in one, or a signed feed the admin loaded):
  // nothing is looked up at a third party. A version in a banner is a claim, and a distribution package may have
  // back-ported the fix, so those findings are marked as leads. Every value is the target's text, shown as text.
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import IssueEvidence from '../components/IssueEvidence.svelte';
  import { commands } from '../lib/commands.svelte';
  import { historyView } from '../lib/historyView.svelte';
  import { session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { RULE_TECH, RULE_VULN, technologies, type IssueLike, type Tech } from '../lib/technology';
  import { workspace } from '../lib/workspace.svelte';
  import type { components } from '../lib/api-types';

  type List = components['schemas']['IssueList'];
  type Status = components['schemas']['AdvisoryStatus'];

  let issues = $state<IssueLike[]>([]);
  let full = $state<components['schemas']['Issue'][]>([]);
  let db = $state<Status | null>(null);
  let loaded = $state(false);
  let loadError = $state('');
  let text = $state('');
  let onlyVulnerable = $state(false);
  let selectedId = $state<number | null>(null);

  const canEdit = $derived(session.can('tester'));
  const isAdmin = $derived(session.can('admin'));
  const all = $derived(technologies(issues));
  const shown = $derived(
    all.filter(
      (t) =>
        (!onlyVulnerable || t.vulns.length > 0) &&
        (!text || `${t.site} ${t.product} ${t.version ?? ''} ${t.vulns.map((v) => v.advisory).join(' ')}`.toLowerCase().includes(text.toLowerCase())),
    ),
  );
  const vulnerableCount = $derived(all.filter((t) => t.vulns.length).length);
  const selected = $derived(all.find((t) => t.issue.id === selectedId) ?? null);
  const detail = (i: IssueLike) => full.find((f) => f.id === i.id);

  async function load() {
    try {
      const [a, b, s] = await Promise.all([
        api.get<List>(`/issues?rule=${RULE_TECH}&limit=5000`),
        api.get<List>(`/issues?rule=${RULE_VULN}&limit=5000`),
        api.get<Status>('/advisories'),
      ]);
      full = [...a.issues, ...b.issues];
      issues = full;
      db = s;
      loadError = '';
    } catch (e) {
      loadError = e instanceof Error ? e.message : String(e);
    }
    loaded = true;
  }

  async function rescan() {
    try {
      await api.post('/issues/rescan', {});
      toasts.push({ text: 'Every request is queued for the scanner again.' });
    } catch (e) {
      toasts.push({ text: `Could not rescan: ${e instanceof Error ? e.message : e}` });
    }
  }

  function open(t: Tech | { issue: IssueLike }) {
    const f = detail(t.issue);
    if (!f || f.flow_id == null) return;
    historyView.select([f.flow_id], f.flow_id);
    historyView.evidence = { flowId: f.flow_id, ranges: f.evidence };
    historyView.openId = f.flow_id;
    workspace.reveal('flow', 'technology');
  }

  // Loading a signed feed from files (admin). The engine checks the signature against the trusted keys and refuses an
  // older feed; nothing is fetched from anywhere.
  let feedFile = $state<File | null>(null);
  let sigFile = $state<File | null>(null);
  let newKey = $state('');
  const pick = (e: Event) => (e.currentTarget as HTMLInputElement).files?.[0] ?? null;

  async function loadFeed() {
    if (!feedFile || !sigFile) return;
    try {
      const [feed, signature] = await Promise.all([feedFile.text(), sigFile.text()]);
      const s = await api.post<Status>('/advisories/feed', { feed, signature: signature.trim(), rescan: true });
      db = s;
      toasts.push({ text: `Advisories updated to sequence ${s.sequence} (${s.advisories} advisories). The history is queued for the scanner again.` });
    } catch (e) {
      toasts.push({ text: `The feed was refused: ${e instanceof Error ? e.message : e}` });
    }
  }

  async function trust() {
    const key = newKey.trim();
    if (!key || !db) return;
    try {
      await api.put('/advisories/trust', { keys: [...new Set([...db.trusted_keys, key])] });
      newKey = '';
      await load();
      toasts.push({ text: 'The key may now sign advisory feeds.' });
    } catch (e) {
      toasts.push({ text: `Could not save the key: ${e instanceof Error ? e.message : e}` });
    }
  }

  onMount(() => {
    load();
    const off = session.on((e) => {
      if (e.type === 'reload') load();
    });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const offIssues = session.on((e) => {
      if (e.type === 'issues_changed' && !timer) {
        timer = setTimeout(() => {
          timer = undefined;
          load();
        }, 400);
      }
    });
    const offCommands = commands.register([
      { id: 'technology.vulnerable', title: 'Technology: show only vulnerable components', group: 'Technology', run: () => { onlyVulnerable = true; workspace.open('technology'); } },
      { id: 'technology.rescan', title: 'Technology: scan the history again with the current advisories', group: 'Technology', when: () => session.can('tester'), run: rescan },
    ]);
    return () => {
      clearTimeout(timer);
      off();
      offIssues();
      offCommands();
    };
  });

  const sevClass = (t: Tech) => t.vulns[0]?.issue.severity ?? 'info';
</script>

<div class="toolbar">
  <input class="grow" type="search" placeholder="Search technologies and advisories" aria-label="Search technologies" bind:value={text} />
  <label class="small"><input type="checkbox" bind:checked={onlyVulnerable} /> Only vulnerable</label>
  <span class="muted small" aria-live="polite">{shown.length} of {all.length}; {vulnerableCount} with known vulnerabilities</span>
  {#if canEdit}<button onclick={rescan} title="Scan the whole history again with the current advisories">Rescan</button>{/if}
</div>
<div class="body">
  <p class="small muted pad" data-testid="advisory-db">
    {#if db}
      Matched against the {db.source === 'feed' ? 'loaded advisory feed' : 'built-in advisories'}: {db.advisories} advisories, sequence {db.sequence}, made {db.generated}. Nothing is looked up at a third party.
    {:else}
      Loading the advisory database…
    {/if}
  </p>
  <div class="scroll">
    <table class="grid" aria-label="Technologies" data-testid="technology-table">
      <thead><tr><th>Site</th><th>Technology</th><th>Version</th><th>Known vulnerabilities</th></tr></thead>
      <tbody>
        {#each shown as t (t.issue.id)}
          <tr class:sel={t.issue.id === selectedId} onclick={() => (selectedId = t.issue.id)}>
            <td class="mono where" title={t.site}>{t.site}</td>
            <td>
              <button class="link" aria-label="Show technology: {t.product}" onclick={(e) => { e.stopPropagation(); selectedId = t.issue.id; }}>{t.product}</button>
              {#if t.distro}<span class="badge" title="A distribution package: fixes are often back-ported">{t.distro}</span>{/if}
            </td>
            <td class="mono">{t.version ?? ''}</td>
            <td>
              {#if t.vulns.length}
                <span class="sev {sevClass(t)}">{t.vulns.length}</span>
                {t.vulns.map((v) => v.advisory).slice(0, 3).join(', ')}{t.vulns.length > 3 ? ', …' : ''}
              {:else}<span class="muted">none known</span>{/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="4">
            {#if !loaded}<EmptyState title="Loading…" busy />
            {:else if loadError}<ErrorState title="Could not load the technologies." detail={loadError} retry={load} />
            {:else if all.length}<EmptyState title="Nothing matches these filters.">Loosen a filter.</EmptyState>
            {:else}<EmptyState title="No technology seen yet.">It is read from the Server and X-Powered-By headers, framework cookies, generator tags and versioned script files of recorded traffic. Browse the target through the proxy.</EmptyState>{/if}
          </td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if selected}
    <section class="detail" aria-label="Technology details">
      <h3>{selected.product}{selected.version ? ` ${selected.version}` : ''} <span class="muted small">on {selected.site}</span></h3>
      <p>{selected.issue.detail}</p>
      {#each selected.vulns as v (v.issue.id)}
        <div class="vuln">
          <p>
            <strong class="sev {v.issue.severity}">{v.issue.severity}</strong> {v.advisory}
            {#if v.backportLikely}<span class="badge">check for a back-port</span>{/if}
          </p>
          <p class="small">{v.issue.detail}</p>
        </div>
      {/each}
      <h4>Evidence</h4>
      <IssueEvidence flowId={detail(selected.issue)?.flow_id} evidence={detail(selected.issue)?.evidence ?? []} />
      <div class="acts"><button onclick={() => open(selected)} disabled={detail(selected.issue)?.flow_id == null}>Open request</button></div>
    </section>
  {/if}
  {#if isAdmin}
    <details class="feed">
      <summary>Update the advisories from a signed feed</summary>
      <p class="small muted">Choose the feed file and its signature file (published with each release). The signature must verify under a trusted key, and the feed must be newer than the one in use.</p>
      <div class="toolbar">
        <label class="small">Feed <input type="file" aria-label="Advisory feed file" onchange={(e) => (feedFile = pick(e))} /></label>
        <label class="small">Signature <input type="file" aria-label="Advisory feed signature file" onchange={(e) => (sigFile = pick(e))} /></label>
        <button disabled={!feedFile || !sigFile} onclick={loadFeed}>Load feed</button>
      </div>
      <div class="toolbar">
        <input class="mono grow" aria-label="Public key to trust" placeholder="base64 Ed25519 public key allowed to sign feeds" bind:value={newKey} />
        <button disabled={!newKey.trim()} onclick={trust}>Trust key</button>
      </div>
      {#if db}<p class="small muted">Trusted keys: {db.trusted_keys.length ? db.trusted_keys.length : 'none (no feed can be loaded)'}.</p>{/if}
    </details>
  {/if}
</div>

<style>
  .body { display: flex; flex-direction: column; flex: 1; min-height: 0; overflow: auto; }
  .scroll { overflow: auto; flex: 1; min-height: 6rem; }
  .pad { padding: .3rem .75rem; margin: 0; }
  .detail { overflow: auto; max-height: 55%; border-top: 1px solid var(--border-subtle); padding: .4rem .75rem; }
  .feed { border-top: 1px solid var(--border-subtle); padding: .4rem .75rem; }
  h3 { margin: .2rem 0; }
  h4 { margin: .6rem 0 .2rem; }
  .vuln { border-left: 3px solid var(--border-subtle); padding-left: .5rem; margin: .4rem 0; }
  .sev { font-weight: 600; text-transform: capitalize; }
  .sev.high { color: var(--bad); }
  .sev.medium { color: var(--warn); }
  .sev.low { color: var(--info); }
  .sev.info { color: var(--text-2); }
  .where { font-size: var(--fs-data); max-width: 22rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  tr.sel { background: var(--surface-sel); }
  .link { background: none; border: 0; padding: 0; color: inherit; text-decoration: underline; cursor: pointer; font: inherit; text-align: left; }
  .acts { display: flex; gap: .4rem; flex-wrap: wrap; margin: .5rem 0; }
</style>
