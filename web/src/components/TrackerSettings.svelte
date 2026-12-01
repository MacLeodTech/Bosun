<script lang="ts">
  // Issue tracker settings: which hosts Bosun may send an issue to, and where GitHub, Jira and Linear issues go.
  // No credential is typed here: each tracker names a vault entry. Everyone can read the settings; saving is for
  // admins (the server checks that too, and audits the change).
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import type { components } from '../lib/api-types';

  type Config = components['schemas']['TrackerConfig'];
  type Rule = components['schemas']['ScopeRule'];
  type Vault = components['schemas']['VaultEntry'];

  const canEdit = $derived(session.can('admin'));

  let vault = $state<Vault[]>([]);
  let loaded = $state(false);
  let busy = $state(false);
  /** One allowed host per line: `[http://|https://]host[:port]`. */
  let hosts = $state('');
  let allowPrivate = $state(false);

  let gh = $state({ on: false, base_url: '', repo: '', vault_id: 0 });
  let jira = $state({ on: false, base_url: '', project_key: '', issue_type: 'Bug', email: '', vault_id: 0 });
  let lin = $state({ on: false, base_url: '', team_id: '', vault_id: 0 });

  function ruleText(r: Rule): string {
    const scheme = r.scheme ? `${r.scheme}://` : '';
    return `${scheme}${r.host}${r.port ? `:${r.port}` : ''}`;
  }

  function parseRule(line: string): Rule {
    let rest = line.trim();
    let scheme: Rule['scheme'] = undefined;
    const m = /^(https?):\/\//i.exec(rest);
    if (m) {
      scheme = (m[1] ?? 'https').toLowerCase() as 'http' | 'https';
      rest = rest.slice(m[0].length);
    }
    let port: number | undefined;
    const p = /^(.*):(\d{1,5})$/.exec(rest);
    if (p) {
      rest = p[1] ?? rest;
      port = Number(p[2]);
    }
    return { host: rest.replace(/\/+$/, ''), scheme, port, allow_private: allowPrivate };
  }

  function fill(c: Config) {
    hosts = (c.allowed_hosts ?? []).map(ruleText).join('\n');
    allowPrivate = (c.allowed_hosts ?? []).some((r) => r.allow_private);
    gh = c.github
      ? { on: true, base_url: c.github.base_url ?? '', repo: c.github.repo, vault_id: c.github.vault_id }
      : { on: false, base_url: '', repo: '', vault_id: 0 };
    jira = c.jira
      ? { on: true, base_url: c.jira.base_url, project_key: c.jira.project_key, issue_type: c.jira.issue_type, email: c.jira.email, vault_id: c.jira.vault_id }
      : { on: false, base_url: '', project_key: '', issue_type: 'Bug', email: '', vault_id: 0 };
    lin = c.linear
      ? { on: true, base_url: c.linear.base_url ?? '', team_id: c.linear.team_id, vault_id: c.linear.vault_id }
      : { on: false, base_url: '', team_id: '', vault_id: 0 };
  }

  async function load() {
    try {
      fill(await api.get<Config>('/trackers'));
      if (canEdit) vault = await api.get<Vault[]>('/vault');
    } catch (e) {
      toasts.push({ text: `Could not load the tracker settings: ${e instanceof Error ? e.message : e}` });
    }
    loaded = true;
  }

  onMount(load);

  async function save() {
    const cfg: Config = {
      allowed_hosts: hosts.split('\n').filter((l) => l.trim()).map(parseRule),
      github: gh.on ? { base_url: gh.base_url.trim() || null, repo: gh.repo.trim(), vault_id: gh.vault_id } : null,
      jira: jira.on
        ? { base_url: jira.base_url.trim(), project_key: jira.project_key.trim(), issue_type: jira.issue_type.trim(), email: jira.email.trim(), vault_id: jira.vault_id }
        : null,
      linear: lin.on ? { base_url: lin.base_url.trim() || null, team_id: lin.team_id.trim(), vault_id: lin.vault_id } : null,
    };
    busy = true;
    try {
      fill(await api.put<Config>('/trackers', cfg));
      toasts.push({ text: 'Tracker settings saved.' });
    } catch (e) {
      toasts.push({ text: `Could not save: ${e instanceof Error ? e.message : e}` });
    }
    busy = false;
  }
</script>

<p class="small muted">
  Where an issue can be sent from the Issues page or <code>bosun issue push</code>. A request goes only to a host listed here (no scheme means https),
  and private or loopback addresses stay refused unless allowed below. The credential is a vault entry; it is never shown.
</p>
{#if !loaded}
  <p class="muted small">Loading…</p>
{:else}
  <form class="trackers" onsubmit={(e) => { e.preventDefault(); save(); }}>
    <label class="small" for="trk-hosts">Allowed hosts, one per line</label>
    <textarea id="trk-hosts" rows="3" bind:value={hosts} disabled={!canEdit} placeholder="api.github.com"></textarea>
    <label class="small"><input type="checkbox" bind:checked={allowPrivate} disabled={!canEdit} /> These hosts may be private or loopback addresses (an internal tracker)</label>

    <fieldset disabled={!canEdit}>
      <legend><label><input type="checkbox" bind:checked={gh.on} /> GitHub</label></legend>
      {#if gh.on}
        <div class="row">
          <input placeholder="owner/name" aria-label="GitHub repository" bind:value={gh.repo} required />
          <input placeholder="API URL (blank: api.github.com)" aria-label="GitHub API URL" bind:value={gh.base_url} />
          <select aria-label="GitHub token (vault entry)" bind:value={gh.vault_id} required>
            <option value={0} disabled>Token in the vault…</option>
            {#each vault as v (v.id)}<option value={v.id}>{v.name} ({v.kind})</option>{/each}
          </select>
        </div>
      {/if}
    </fieldset>

    <fieldset disabled={!canEdit}>
      <legend><label><input type="checkbox" bind:checked={jira.on} /> Jira</label></legend>
      {#if jira.on}
        <div class="row">
          <input placeholder="https://example.atlassian.net" aria-label="Jira site URL" bind:value={jira.base_url} required />
          <input placeholder="Project key" aria-label="Jira project key" bind:value={jira.project_key} required />
          <input placeholder="Issue type" aria-label="Jira issue type" bind:value={jira.issue_type} required />
          <input type="email" placeholder="Account email" aria-label="Jira account email" bind:value={jira.email} required />
          <select aria-label="Jira API token (vault entry)" bind:value={jira.vault_id} required>
            <option value={0} disabled>API token in the vault…</option>
            {#each vault as v (v.id)}<option value={v.id}>{v.name} ({v.kind})</option>{/each}
          </select>
        </div>
      {/if}
    </fieldset>

    <fieldset disabled={!canEdit}>
      <legend><label><input type="checkbox" bind:checked={lin.on} /> Linear</label></legend>
      {#if lin.on}
        <div class="row">
          <input placeholder="Team id" aria-label="Linear team id" bind:value={lin.team_id} required />
          <input placeholder="API URL (blank: api.linear.app)" aria-label="Linear API URL" bind:value={lin.base_url} />
          <select aria-label="Linear API key (vault entry)" bind:value={lin.vault_id} required>
            <option value={0} disabled>API key in the vault…</option>
            {#each vault as v (v.id)}<option value={v.id}>{v.name} ({v.kind})</option>{/each}
          </select>
        </div>
      {/if}
    </fieldset>

    {#if canEdit}
      <div class="row"><button disabled={busy}>Save tracker settings</button></div>
    {:else}
      <p class="small muted">Only an admin can change these.</p>
    {/if}
  </form>
{/if}

<style>
  .trackers { display: flex; flex-direction: column; gap: .4rem; max-width: 50rem; }
  textarea { font-family: var(--font-mono); }
  fieldset { border: 1px solid var(--border-subtle); padding: .3rem .6rem; margin: 0; }
  .row { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin: .3rem 0; }
</style>
