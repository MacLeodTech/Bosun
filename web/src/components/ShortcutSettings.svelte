<script lang="ts">
  import EmptyState from './EmptyState.svelte';
  // Settings > Shortcuts: every command with its binding(s). Add a binding by pressing the keys, remove one, reset
  // one command or all of them. Conflicts are warned about, not hidden: two commands on one key, a key only the
  // browser uses (works, with a note), and a key the browser or system keeps (refused: the page would never see it).
  import { tick } from 'svelte';
  import { commands } from '../lib/commands.svelte';
  import { canonical, conflicts, eventToSpec, format, hasModifier, MAX_KEYS_PER_COMMAND, parseKeys, reservedFor } from '../lib/shortcuts';

  let filter = $state('');
  /** The command id waiting for a key press. */
  let capturing = $state<string | null>(null);
  let message = $state('');

  const rows = $derived.by(() => {
    const f = filter.trim().toLowerCase();
    return [...commands.all]
      .filter((c) => !f || `${c.group} ${c.title} ${commands.keysOf(c).join(' ')}`.toLowerCase().includes(f))
      .sort((a, b) => a.group.localeCompare(b.group) || a.title.localeCompare(b.title));
  });
  const report = $derived(conflicts(commands.bindings()));
  const titleOf = (id: string) => commands.find(id)?.title ?? id;

  /** Warnings for one binding, as plain sentences. */
  function warnings(id: string, spec: string): string[] {
    const k = parseKeys(spec);
    if (!k) return ['This key cannot be read.'];
    const canon = canonical(k);
    const out: string[] = [];
    const dup = report.duplicates.find((d) => d.keys === canon && d.ids.includes(id));
    if (dup) out.push(`Also used by ${dup.ids.filter((x) => x !== id).map(titleOf).join(', ')}.`);
    const r = reservedFor(canon);
    if (r?.severity === 'blocked') out.push(`The browser or system keeps this key (${r.why}); it may not reach the page.`);
    else if (r) out.push(`The browser uses this key for ${r.why}; here it hides that.`);
    if (!hasModifier(k)) out.push('A key without Ctrl, Cmd or Alt works only when focus is not in a text field.');
    return out;
  }

  function stop() {
    capturing = null;
    commands.capturing = false;
  }

  async function begin(id: string) {
    message = '';
    capturing = id;
    commands.capturing = true;
    await tick();
    document.getElementById(`cap-${id}`)?.focus();
  }

  function onCapture(e: KeyboardEvent, id: string) {
    if (e.key === 'Tab' && !e.ctrlKey && !e.altKey && !e.metaKey) return stop(); // let focus move on
    e.preventDefault();
    e.stopPropagation();
    if (e.key === 'Escape' && !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey) {
      stop();
      document.getElementById(`add-${id}`)?.focus();
      return;
    }
    const spec = eventToSpec(e);
    if (!spec) return; // only a modifier so far
    const c = commands.find(id);
    const k = parseKeys(spec);
    if (!c || !k) return;
    const r = reservedFor(canonical(k));
    if (r?.severity === 'blocked') {
      message = `${spec} is kept by the browser or system (${r.why}), so it would never reach Bosun. Press another key.`;
      return;
    }
    const have = commands.keysOf(c);
    if (!have.some((h) => parseKeys(h) && canonical(parseKeys(h)!) === canonical(k))) commands.setKeys(id, [...have, spec]);
    message = `Bound ${spec} to ${c.title}.`;
    stop();
    tick().then(() => document.getElementById(`add-${id}`)?.focus());
  }

  function remove(id: string, spec: string) {
    const c = commands.find(id);
    if (!c) return;
    commands.setKeys(id, commands.keysOf(c).filter((k) => k !== spec));
    message = `Removed ${spec} from ${c.title}.`;
  }

  const resetAll = () => {
    commands.reset();
    message = 'All shortcuts are back to their defaults.';
  };
</script>

<div class="head">
  <input type="search" aria-label="Filter shortcuts" placeholder="Filter by command, group or key" bind:value={filter} />
  <button onclick={resetAll} disabled={!commands.all.some((c) => commands.isCustom(c))}>Reset all to default</button>
</div>
<p class="muted small">Add a binding, press the keys you want; Escape cancels. Keys with Ctrl, Cmd or Alt work in text editors too; a bare key works only outside them.</p>
<p class="small" role="status" aria-live="polite">{message}</p>
{#if rows.length === 0}
  <EmptyState title="No command matches “{filter}”.">Try fewer letters.</EmptyState>
{:else}
  <table class="keys">
    <thead><tr><th>Command</th><th>Keys</th><th><span class="sr">Actions</span></th></tr></thead>
    <tbody>
      {#each rows as c (c.id)}
        {@const keys = commands.keysOf(c)}
        <tr>
          <td><span class="muted small">{c.group}</span> {c.title}</td>
          <td>
            {#each keys as k (k)}
              <span class="chip">
                <kbd>{format(k)}</kbd>
                <button class="ghost" aria-label="Remove {k} from {c.title}" onclick={() => remove(c.id, k)}>×</button>
              </span>
              {#each warnings(c.id, k) as w (w)}<div class="warn small">{w}</div>{/each}
            {:else}
              <span class="muted small">None</span>
            {/each}
          </td>
          <td class="act">
            {#if capturing === c.id}
              <button id="cap-{c.id}" class="primary" aria-label="Press the keys for {c.title}, or Escape to cancel" onkeydown={(e) => onCapture(e, c.id)} onblur={stop}>Press keys…</button>
            {:else if keys.length < MAX_KEYS_PER_COMMAND}
              <button id="add-{c.id}" aria-label="Add a binding for {c.title}" onclick={() => begin(c.id)}>Add</button>
            {/if}
            {#if commands.isCustom(c)}<button aria-label="Reset {c.title} to default" onclick={() => { commands.reset(c.id); message = `${c.title} is back to its default.`; }}>Reset</button>{/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
{/if}

<style>
  .head { display: flex; gap: .5rem; margin-bottom: .4rem; }
  .head input { flex: 1; }
  table { width: 100%; border-collapse: collapse; }
  th { text-align: left; font-weight: 500; color: var(--text-2); }
  td, th { padding: .2rem .4rem; vertical-align: top; border-bottom: 1px solid var(--border-subtle); }
  .act { white-space: nowrap; text-align: right; }
  .chip { display: inline-flex; align-items: center; gap: .1rem; margin-right: .3rem; }
  .warn { color: var(--warn, var(--text-2)); }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
</style>
