<script lang="ts">
  // The navigation rail: the page's only <nav>. Four groups of panel buttons (Capture, Test, Scan, Project) and, at the
  // foot, Projects and Settings. 48px with icons only, or about 208px with labels; either way each button's accessible
  // name is the panel's title (plus its badge: "Intercept, 3 held"), so it reads the same collapsed and expanded.
  //
  // Keyboard: ONE tab stop for the whole rail (roving tabindex). Tab enters at the open panel's button (or the one
  // last used), Up/Down/Home/End move between buttons, Enter or Space opens a panel, "[" collapses or expands.
  // Customize mode (the pencil at the foot) swaps the list for an editor where plain Tab order applies, since it holds
  // many small controls: each panel row has Move up / Move down, Pin, Hide buttons; each group has the same plus
  // rename. Rows can also be dragged. Everything stays in `rail` (railprefs.svelte.ts).
  import { tick } from 'svelte';
  import { panels, panelById } from '../lib/panels';
  import { workspace } from '../lib/workspace.svelte';
  import { historyView } from '../lib/historyView.svelte';
  import { buildHash } from '../lib/deeplink';
  import { rail } from '../lib/railprefs.svelte';
  import { visibleSections, MAX_GROUPS } from '../lib/railmodel';
  import Icon from './icons/Icon.svelte';
  import { icons } from './icons/paths';

  const fixed = panels.filter((p) => p.group === 'bottom');
  const sections = $derived(visibleSections(rail.layout));
  const expanded = $derived(rail.open || rail.customizing);

  function go(id: string) {
    workspace.open(id);
    history.replaceState(null, '', buildHash(id, historyView.openId));
  }

  function nameOf(id: string): string {
    const p = panelById(id)!;
    const n = p.badge?.() ?? 0;
    return n ? `${p.title}, ${n}${p.badgeNoun ? ` ${p.badgeNoun}` : ''}` : p.title;
  }

  // ---- roving tabindex
  let nav = $state<HTMLElement | undefined>();
  let lastKey = $state<string | null>(null);
  const keys = $derived([
    'toggle',
    ...sections.flatMap((s) => s.items).map((id) => `p:${id}`),
    ...fixed.map((p) => `p:${p.id}`),
    'customize',
  ]);
  const activeKey = $derived(keys.find((k) => k.startsWith('p:') && workspace.isActive(k.slice(2))) ?? keys[0]!);
  const stop = $derived(lastKey && keys.includes(lastKey) ? lastKey : activeKey);

  const items = () => [...(nav?.querySelectorAll<HTMLButtonElement>('button[data-rail-item]') ?? [])];
  function onKey(e: KeyboardEvent) {
    if (rail.customizing) return;
    const t = e.target as HTMLElement;
    if (t.closest('input, textarea, select')) return;
    if (e.key === '[' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      rail.toggle();
      return;
    }
    const bs = items();
    const at = bs.indexOf(t as HTMLButtonElement);
    if (at < 0) return;
    let to = -1;
    if (e.key === 'ArrowDown') to = Math.min(bs.length - 1, at + 1);
    else if (e.key === 'ArrowUp') to = Math.max(0, at - 1);
    else if (e.key === 'Home') to = 0;
    else if (e.key === 'End') to = bs.length - 1;
    if (to < 0) return;
    e.preventDefault();
    bs[to]!.focus();
  }

  async function toggleCustomize() {
    rail.customizing = !rail.customizing;
    await tick();
    // Focus follows the control that is now on screen.
    nav?.querySelector<HTMLElement>(rail.customizing ? '[data-done]' : '[data-customize]')?.focus();
  }

  // ---- customize: drag and drop
  let dragId = $state<string | null>(null);
  let overKey = $state<string | null>(null);
  function dropOn(gid: string, index: number) {
    if (dragId) rail.moveItem(dragId, gid, index);
    dragId = overKey = null;
  }

  let newGroup = $state('');
  function addGroup() {
    rail.addGroup(newGroup);
    newGroup = '';
  }
</script>

{#snippet item(id: string)}
  {@const p = panelById(id)!}
  {@const n = p.badge?.() ?? 0}
  <button
    type="button"
    class="item"
    class:active={workspace.isActive(id)}
    data-rail-item
    data-panel={id}
    aria-label={nameOf(id)}
    aria-current={workspace.isActive(id) ? 'page' : undefined}
    title={expanded ? undefined : nameOf(id)}
    tabindex={stop === `p:${id}` ? 0 : -1}
    onclick={() => go(id)}
  >
    <span class="ico">
      <Icon d={p.icon} />
      {#if p.dot?.()}<span class="on-dot" aria-hidden="true"></span>{/if}
      {#if n}<span class="count" aria-hidden="true">{n}</span>{/if}
    </span>
    {#if expanded}<span class="label">{p.title}</span>{/if}
  </button>
{/snippet}

{#snippet ctl(name: string, label: string, disabled = false, onclick: () => void = () => {}, pressed?: boolean)}
  <button type="button" class="mini" aria-label={label} title={label} {disabled} aria-pressed={pressed} {onclick}><Icon d={icons[name as keyof typeof icons]} size={16} /></button>
{/snippet}

<!-- Key and focus events bubble up from the buttons inside: the roving tabindex lives here. -->
<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<nav class="rail" class:open={expanded} aria-label="Panels" bind:this={nav} onkeydown={onKey} onfocusin={(e) => { const k = (e.target as HTMLElement).closest<HTMLElement>('[data-rail-key]')?.dataset.railKey; if (k) lastKey = k; }}>
  {#if rail.customizing}
    <div class="edit">
      <div class="edit-head">
        <strong>Customize</strong>
        <button type="button" data-done onclick={toggleCustomize}>Done</button>
      </div>
      <p class="hint">Drag a panel, or use the arrow buttons. Hidden panels stay in the command palette.</p>

      {#if rail.layout.pinned.length}
        <section aria-label="Pinned panels">
          <h2>Pinned</h2>
          {#each rail.layout.pinned as id, i (id)}
            <div class="row">
              <Icon d={panelById(id)!.icon} size={16} /><span class="t">{panelById(id)!.title}</span>
              {@render ctl('up', `Move ${panelById(id)!.title} up in Pinned`, i === 0, () => rail.nudgePinned(id, -1))}
              {@render ctl('down', `Move ${panelById(id)!.title} down in Pinned`, i === rail.layout.pinned.length - 1, () => rail.nudgePinned(id, 1))}
              {@render ctl('pin', `Unpin ${panelById(id)!.title}`, false, () => rail.togglePin(id), true)}
            </div>
          {/each}
        </section>
      {/if}

      {#each rail.layout.groups as g, gi (g.id)}
        {@const gh = rail.layout.hiddenGroups.includes(g.id)}
        <section aria-label="Group {g.title}" class:off={gh}>
          <div class="row ghead" role="presentation" ondragover={(e) => { if (dragId) { e.preventDefault(); overKey = `g:${g.id}`; } }} ondrop={(e) => { e.preventDefault(); dropOn(g.id, 0); }} class:over={overKey === `g:${g.id}`}>
            <input class="gname" aria-label="Name of group {g.title}" value={g.title} maxlength="32" onchange={(e) => rail.renameGroup(g.id, e.currentTarget.value)} />
            {@render ctl('up', `Move group ${g.title} up`, gi === 0, () => rail.moveGroup(g.id, -1))}
            {@render ctl('down', `Move group ${g.title} down`, gi === rail.layout.groups.length - 1, () => rail.moveGroup(g.id, 1))}
            {@render ctl(gh ? 'show' : 'hide', gh ? `Show group ${g.title}` : `Hide group ${g.title}`, false, () => rail.toggleGroupHidden(g.id), gh)}
            {@render ctl('trash', `Remove group ${g.title}`, rail.layout.groups.length < 2, () => rail.removeGroup(g.id))}
          </div>
          {#each g.items as id, i (id)}
            {@const p = panelById(id)!}
            {@const hid = rail.layout.hidden.includes(id)}
            {@const pin = rail.layout.pinned.includes(id)}
            <div
              class="row"
              class:off={hid}
              class:over={overKey === `i:${id}`}
              role="presentation"
              draggable="true"
              ondragstart={(e) => { dragId = id; e.dataTransfer?.setData('text/plain', id); if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move'; }}
              ondragend={() => (dragId = overKey = null)}
              ondragover={(e) => { if (dragId) { e.preventDefault(); overKey = `i:${id}`; } }}
              ondrop={(e) => { e.preventDefault(); dropOn(g.id, i); }}
            >
              <span class="grip" aria-hidden="true"><Icon d={icons.grip} size={16} /></span>
              <Icon d={p.icon} size={16} /><span class="t">{p.title}</span>
              {@render ctl('up', `Move ${p.title} up`, gi === 0 && i === 0, () => rail.nudgeItem(id, -1))}
              {@render ctl('down', `Move ${p.title} down`, gi === rail.layout.groups.length - 1 && i === g.items.length - 1, () => rail.nudgeItem(id, 1))}
              {@render ctl('pin', pin ? `Unpin ${p.title}` : `Pin ${p.title}`, false, () => rail.togglePin(id), pin)}
              {@render ctl(hid ? 'show' : 'hide', hid ? `Show ${p.title}` : `Hide ${p.title}`, false, () => rail.toggleHidden(id), hid)}
            </div>
          {/each}
        </section>
      {/each}

      <form class="add" onsubmit={(e) => { e.preventDefault(); addGroup(); }}>
        <input aria-label="New group name" placeholder="New group" maxlength="32" bind:value={newGroup} />
        <button type="submit" disabled={!newGroup.trim() || rail.layout.groups.length >= MAX_GROUPS}>Add group</button>
      </form>
      <button type="button" class="reset" onclick={() => rail.reset()}>Reset to defaults</button>
    </div>
  {:else}
    <div class="top">
      <button type="button" class="item" data-rail-item data-rail-key="toggle" aria-expanded={rail.open} aria-label={rail.open ? 'Collapse the panel list' : 'Expand the panel list'} title="{rail.open ? 'Collapse' : 'Expand'} the panel list ([)" tabindex={stop === 'toggle' ? 0 : -1} onclick={() => rail.toggle()}>
        <span class="ico"><Icon d={rail.open ? icons.collapse : icons.expand} /></span>
        {#if expanded}<span class="label muted">Collapse</span>{/if}
      </button>
    </div>
    <div class="scroll">
      {#each sections as s, si (s.id)}
        <div class="group" role="group" aria-label={s.title}>
          {#if expanded}<div class="gt" aria-hidden="true">{s.title}</div>{:else if si > 0}<hr />{/if}
          {#each s.items as id (id)}
            <span data-rail-key="p:{id}" class="k">{@render item(id)}</span>
          {/each}
        </div>
      {/each}
    </div>
    <div class="foot">
      {#each fixed as p (p.id)}
        <span data-rail-key="p:{p.id}" class="k">{@render item(p.id)}</span>
      {/each}
      <span data-rail-key="customize" class="k">
        <button type="button" class="item" data-rail-item data-customize aria-label="Customize the panel list" title={expanded ? undefined : 'Customize the panel list'} tabindex={stop === 'customize' ? 0 : -1} onclick={toggleCustomize}>
          <span class="ico"><Icon d={icons.customize} /></span>
          {#if expanded}<span class="label">Customize</span>{/if}
        </button>
      </span>
    </div>
  {/if}
</nav>

<style>
  .rail { flex: none; display: flex; flex-direction: column; width: var(--rail-w); min-height: 0; background: var(--surface-1); border-right: 1px solid var(--border-subtle); overflow: hidden; }
  .rail.open { width: var(--rail-w-open); }
  @media (prefers-reduced-motion: no-preference) {
    .rail { transition: width .12s ease-out; }
  }
  .top, .foot { flex: none; padding: var(--sp-1); }
  .foot { border-top: 1px solid var(--border-subtle); }
  .scroll { flex: 1; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 0 var(--sp-1); }
  .k { display: block; }
  hr { border: 0; border-top: 1px solid var(--border-subtle); margin: var(--sp-1) var(--sp-2); }
  .gt { padding: var(--sp-3) var(--sp-2) var(--sp-1); font-size: var(--fs-xs); text-transform: uppercase; letter-spacing: .06em; color: var(--text-2); white-space: nowrap; }
  .item { position: relative; display: flex; align-items: center; gap: var(--sp-3); width: 100%; min-height: max(var(--ctl-h), 32px); padding: 0 calc((var(--rail-w) - 2 * var(--sp-1) - 20px) / 2); background: none; border: 0; border-radius: var(--radius); color: var(--text-1); text-align: left; white-space: nowrap; }
  .item:hover { background: var(--surface-2); }
  .item.active { background: var(--surface-sel); box-shadow: inset 3px 0 0 var(--accent); }
  .item:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: -2px; }
  .ico { position: relative; display: inline-flex; flex: none; }
  .label { flex: 1; overflow: hidden; text-overflow: ellipsis; }
  .muted { color: var(--text-2); }
  .count { position: absolute; top: -6px; right: -9px; min-width: 16px; padding: 0 4px; border-radius: 8px; background: var(--accent); color: var(--on-accent); font-size: var(--fs-badge); line-height: 16px; text-align: center; }
  .on-dot { position: absolute; bottom: -2px; left: -3px; width: 8px; height: 8px; border-radius: 50%; background: var(--warn); border: 1px solid var(--surface-1); }

  .edit { flex: 1; min-height: 0; overflow-y: auto; padding: var(--sp-2); }
  .edit-head { display: flex; align-items: center; justify-content: space-between; }
  .hint { margin: var(--sp-1) 0 var(--sp-2); font-size: var(--fs-xs); color: var(--text-2); white-space: normal; }
  h2 { margin: var(--sp-2) 0 var(--sp-1); font-size: var(--fs-xs); text-transform: uppercase; letter-spacing: .06em; color: var(--text-2); }
  section { margin-bottom: var(--sp-2); }
  section.off .gname { opacity: .6; }
  .row { display: flex; align-items: center; gap: var(--sp-1); min-height: 28px; padding: 0 2px; border-radius: var(--radius); border: 1px solid transparent; }
  .row[draggable='true'] { cursor: grab; }
  .row.over { border-color: var(--accent); }
  .row.off .t { text-decoration: line-through; opacity: .7; }
  .t { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .grip { display: inline-flex; color: var(--text-2); }
  .gname { flex: 1; min-width: 0; font-weight: 600; }
  .mini { display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; padding: 0; background: none; }
  .mini[aria-pressed='true'] { background: var(--surface-sel); }
  .add { display: flex; gap: var(--sp-1); margin: var(--sp-2) 0; }
  .add input { flex: 1; min-width: 0; }
  .reset { width: 100%; }
</style>
