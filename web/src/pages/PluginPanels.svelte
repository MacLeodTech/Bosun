<script lang="ts">
  import EmptyState from '../components/EmptyState.svelte';
  // Plugins: the panels that plugins draw (the `ui_panel` hook). A plugin returns a page of static HTML; it is shown
  // in a frame with no scripts, no network and an opaque origin, under the UI's own content security policy, so it can
  // show markup and nothing else. It is never put into this page. The panel follows the request open in the history.
  import { api } from '../lib/api';
  import { historyView as v } from '../lib/historyView.svelte';
  import { plugins } from '../lib/plugins.svelte';
  import { theme } from '../lib/theme.svelte';
  import type { components } from '../lib/api-types';
  import { onMount } from 'svelte';

  type Page = components['schemas']['PluginPanelPage'];

  let pick = $state('');
  let html = $state('');
  let error = $state('');
  let ticket = 0;

  onMount(() => void plugins.load());

  const all = $derived(plugins.panels);
  const chosen = $derived(all.find((p) => `${p.plugin}/${p.id}` === pick) ?? all[0] ?? null);

  $effect(() => {
    const c = chosen;
    const flow = v.openId;
    if (!c) {
      html = '';
      return;
    }
    const mine = ++ticket;
    api
      .post<Page>('/plugins/panel', { plugin: c.plugin, panel: c.id, flow_id: flow })
      .then((r) => {
        if (mine === ticket) {
          html = r.html;
          error = '';
        }
      })
      .catch((e) => {
        if (mine === ticket) {
          html = '';
          error = e instanceof Error ? e.message : String(e);
        }
      });
  });

  /** Only a <meta>: the policy bars inline <style>, and a doctype must stay first (as in the render view). */
  const srcdoc = $derived.by(() => {
    const meta = `<meta name="color-scheme" content="${theme.scheme}">`;
    const d = /^\s*<!doctype[^>]*>/i.exec(html);
    return d ? d[0] + meta + html.slice(d[0].length) : meta + html;
  });
</script>

<div class="toolbar">
  <label class="small">
    Panel
    <select bind:value={pick} aria-label="Plugin panel" disabled={all.length === 0}>
      {#each all as p (`${p.plugin}/${p.id}`)}
        <option value={`${p.plugin}/${p.id}`}>{p.title} ({p.plugin})</option>
      {/each}
    </select>
  </label>
  <span class="small muted">Follows the request open in the history. Shown without scripts; a plugin cannot reach Bosun from here.</span>
</div>
{#if all.length === 0}
  <EmptyState title="No loaded plugin draws a panel.">
    Plugins are approved in Settings.
    {#snippet actions()}<a href="#settings?section=plugins">Open plugin settings</a>{/snippet}
  </EmptyState>
{:else if error}
  <p class="error" role="alert">{error}</p>
{:else}
  <iframe class="plugin" data-testid="plugin-panel" title="Plugin panel (sandboxed, no scripts)" sandbox="" referrerpolicy="no-referrer" {srcdoc}></iframe>
{/if}

<style>
  .plugin { flex: 1; min-height: 0; width: 100%; border: 0; background: var(--bg-1); }
</style>
