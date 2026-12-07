<script lang="ts">
  // One tab stack: the tab strip and the panels. Every panel stays mounted while its tab is in the background
  // (hidden, not removed), so a half-typed request or a scroll position is still there when the tab comes back.
  import IconSvg from '../icons/Icon.svelte';
  import { takeFocus, wantFocus } from '../../lib/tabfocus';
  import { tick, type Component } from 'svelte';
  import type { Group } from '../../lib/layout';
  import { workspace } from '../../lib/workspace.svelte';
  import { dockDrag } from '../../lib/dockdrag.svelte';
  import { contextMenu } from '../../lib/contextmenu.svelte';
  import { windows } from '../../lib/windows.svelte';
  import type { MenuItem } from '../../lib/menu';
  import { panelById } from '../../lib/panels';
  import { revealOffset } from '../../lib/tabstrip';
  import PanelHost from './PanelHost.svelte';

  let { group }: { group: Group } = $props();
  let strip = $state<HTMLElement | undefined>();
  let body = $state<HTMLElement | undefined>();

  $effect(() => {
    if (strip && body) return dockDrag.registerGroup(group.id, strip, body);
  });

  const focused = $derived(workspace.focused === group.id);
  const maximized = $derived(workspace.maximized === group.id);
  const title = (panel: string) => panelById(panel)?.title ?? panel;
  // The rail's icon paths for a panel; a tab without one shows text only.
  const iconOf = (panel: string) => panelById(panel)?.icon;

  // ---- overflow: the strip is one row; what does not fit scrolls, with arrows and an "all tabs" menu.
  let scroller = $state<HTMLElement | undefined>();
  let canLeft = $state(false);
  let canRight = $state(false);
  const overflowing = $derived(canLeft || canRight);

  function measure() {
    if (!scroller) return;
    canLeft = scroller.scrollLeft > 1;
    canRight = scroller.scrollLeft + scroller.clientWidth < scroller.scrollWidth - 1;
  }
  $effect(() => {
    if (!scroller) return;
    const ro = new ResizeObserver(measure);
    ro.observe(scroller);
    for (const c of scroller.children) ro.observe(c);
    measure();
    return () => ro.disconnect();
  });
  // Tabs added, closed or pinned change the content; the active one is brought into view.
  $effect(() => {
    void group.tabs.length;
    const active = group.active;
    void group.tabs.map((t) => t.pinned).join();
    void tick().then(() => {
      const el = scroller?.querySelector<HTMLElement>(`[data-tab="${CSS.escape(active)}"]`);
      if (!scroller || !el) return;
      const sr = scroller.getBoundingClientRect();
      const er = el.getBoundingClientRect();
      scroller.scrollLeft = revealOffset(scroller.scrollLeft, scroller.clientWidth, er.left - sr.left + scroller.scrollLeft, er.width);
      measure();
    });
  });
  function scrollBy(dir: -1 | 1) {
    scroller?.scrollBy({ left: dir * Math.max(80, (scroller.clientWidth * 3) / 4), behavior: 'smooth' });
  }
  function allTabs(e: MouseEvent) {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    contextMenu.show(
      group.tabs.map((t) => ({ label: title(t.panel), checked: t.id === group.active, run: () => { workspace.select(t.id); refocus(t.id); } })),
      r.right,
      r.bottom,
      'All tabs',
    );
  }

  async function refocus(tabId: string) {
    // A moved tab is re-created in its new group, so the button may not exist yet: whichever button mounts with this
    // id takes the focus (`takeFocus`), and one that already exists is focused now.
    wantFocus(tabId);
    await tick();
    document.getElementById(`tab-${tabId}`)?.focus();
  }

  function onTabKey(e: KeyboardEvent, id: string, i: number) {
    const n = group.tabs.length;
    if (e.altKey && e.shiftKey && e.key.startsWith('Arrow')) {
      e.preventDefault();
      workspace.moveDirection(id, e.key === 'ArrowLeft' ? 'left' : e.key === 'ArrowRight' ? 'right' : e.key === 'ArrowUp' ? 'up' : 'down');
      refocus(id);
      return;
    }
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    let to = -1;
    if (e.key === 'ArrowRight') to = (i + 1) % n;
    else if (e.key === 'ArrowLeft') to = (i - 1 + n) % n;
    else if (e.key === 'Home') to = 0;
    else if (e.key === 'End') to = n - 1;
    else if (e.key === 'Delete') {
      e.preventDefault();
      if (!group.tabs[i]?.pinned) workspace.close(id);
      return;
    }
    if (to < 0) return;
    e.preventDefault();
    const next = group.tabs[to]!.id;
    workspace.select(next);
    refocus(next);
  }

  function tabMenu(id: string): MenuItem[] {
    const pinned = !!group.tabs.find((t) => t.id === id)?.pinned;
    return [
      { label: pinned ? 'Unpin' : 'Pin', run: () => workspace.pin(id, !pinned) },
      { label: 'Close', run: () => workspace.close(id) },
      { kind: 'sep' },
      { label: 'Move left', run: () => workspace.moveDirection(id, 'left'), hint: 'Alt+Shift+←' },
      { label: 'Move right', run: () => workspace.moveDirection(id, 'right'), hint: 'Alt+Shift+→' },
      { label: 'Move up', run: () => workspace.moveDirection(id, 'up'), hint: 'Alt+Shift+↑' },
      { label: 'Move down', run: () => workspace.moveDirection(id, 'down'), hint: 'Alt+Shift+↓' },
      { kind: 'sep' },
      { label: maximized ? 'Restore pane size' : 'Maximise pane', run: () => workspace.toggleMaximize(group.id) },
      ...(windows.isPopout ? [] : [{ kind: 'sep' } as MenuItem, { label: 'Move to a new window', run: () => windows.popOut(id) }]),
    ];
  }

  function onTabContext(e: MouseEvent, id: string) {
    e.preventDefault();
    workspace.select(id);
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    // From the keyboard the event has no pointer position: open under the tab.
    const fromKey = e.clientX === 0 && e.clientY === 0;
    contextMenu.show(tabMenu(id), fromKey ? r.left : e.clientX, fromKey ? r.bottom : e.clientY, 'Tab actions');
  }

  function onClick(id: string) {
    if (dockDrag.justDragged) return;
    workspace.select(id);
  }
</script>

<div class="group" class:focused class:max={maximized} data-group={group.id}>
  <div class="strip" bind:this={strip} role="presentation" ondblclick={() => workspace.toggleMaximize(group.id)}>
   {#if overflowing}
    <button class="nav" aria-label="Scroll tabs left" disabled={!canLeft} onclick={() => scrollBy(-1)} ondblclick={(e) => e.stopPropagation()}>{@render chevron('M10 3 5 8l5 5')}</button>
   {/if}
   <!-- Only tabs may sit in the tablist; the close buttons are mouse-only (Delete closes a focused tab), so they are hidden from it. -->
   <div class="tabs" role="tablist" aria-label="Panels" tabindex="-1" bind:this={scroller} onscroll={measure}>
    {#each group.tabs as t, i (t.id)}
      {@const def = panelById(t.panel)}
      {@const n = def?.badge?.() ?? 0}
      {@const active = group.active === t.id}
      {@const Icon = iconOf(t.panel)}
      <div class="tab" class:active class:pinned={t.pinned} data-tab={t.id} role="presentation">
        <button
          class="label"
          role="tab"
          use:takeFocus={t.id}
          id="tab-{t.id}"
          title={title(t.panel) + (t.pinned ? ' (pinned)' : '')}
          aria-label={t.pinned ? title(t.panel) : undefined}
          aria-selected={active}
          aria-controls="pane-{t.id}"
          aria-keyshortcuts={t.pinned ? 'Alt+Shift+ArrowLeft Alt+Shift+ArrowRight Alt+Shift+ArrowUp Alt+Shift+ArrowDown' : 'Alt+Shift+ArrowLeft Alt+Shift+ArrowRight Alt+Shift+ArrowUp Alt+Shift+ArrowDown Delete'}
          tabindex={active ? 0 : -1}
          onclick={() => onClick(t.id)}
          onkeydown={(e) => onTabKey(e, t.id, i)}
          onpointerdown={(e) => dockDrag.begin(e, t.id, title(t.panel))}
          oncontextmenu={(e) => onTabContext(e, t.id)}
          onauxclick={(e) => { if (e.button === 1) { e.preventDefault(); if (!t.pinned) workspace.close(t.id); } }}
        >
          {#if Icon}<span class="ico" aria-hidden="true"><IconSvg d={Icon} size={16} /></span>{:else if t.pinned}<span class="ico mono" aria-hidden="true">{title(t.panel).charAt(0)}</span>{/if}
          {#if !t.pinned}<span class="name">{title(t.panel)}</span>{/if}
          {#if n}<span class="count">{n}</span>{/if}
        </button>
        {#if !t.pinned}
          <button class="x" tabindex="-1" aria-hidden="true" aria-label="Close {title(t.panel)}" onclick={() => workspace.close(t.id)}>{@render cross()}</button>
        {/if}
      </div>
    {/each}
   </div>
   {#if overflowing}
    <button class="nav" aria-label="Scroll tabs right" disabled={!canRight} onclick={() => scrollBy(1)} ondblclick={(e) => e.stopPropagation()}>{@render chevron('M6 3l5 5-5 5')}</button>
   {/if}
   <span class="fill" role="presentation"></span>
   {#if overflowing}
    <button class="ctl" aria-label="All tabs" aria-haspopup="menu" title="All tabs ({group.tabs.length})" onclick={allTabs} ondblclick={(e) => e.stopPropagation()}>{@render chevron('M3 6l5 5 5-5')}</button>
   {/if}
   <button
    class="ctl max"
    aria-label={maximized ? 'Restore panel size' : 'Maximise this pane'}
    aria-pressed={maximized}
    title={maximized ? 'Restore (double-click the tab bar)' : 'Maximise (double-click the tab bar)'}
    onclick={() => workspace.toggleMaximize(group.id)}
    ondblclick={(e) => e.stopPropagation()}
   >
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      {#if maximized}<path d="M6 2v4H2M10 14v-4h4M6 6 2 2M10 10l4 4" />{:else}<path d="M2 6V2h4M14 10v4h-4M2 2l4 4M14 14l-4-4" />{/if}
    </svg>
   </button>
  </div>
  <!-- The group is the drop target; focus follows the pointer so the next opened panel lands where the user is working. -->
  <div class="body" bind:this={body} role="presentation" onpointerdowncapture={() => workspace.focus(group.id)}>
    {#each group.tabs as t (t.id)}
      <div class="pane" role="tabpanel" id="pane-{t.id}" aria-labelledby="tab-{t.id}" hidden={group.active !== t.id}>
        <PanelHost panel={t.panel} visible={group.active === t.id} />
      </div>
    {/each}
  </div>
</div>

{#snippet chevron(d: string)}
  <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path {d} /></svg>
{/snippet}
{#snippet cross()}
  <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8" /></svg>
{/snippet}

<style>
  .group { display: flex; flex-direction: column; flex: 1; min-width: 0; min-height: 0; background: var(--surface-0); }
  .group.max { position: absolute; inset: 0; z-index: 20; }
  .strip { display: flex; align-items: stretch; height: var(--tab-h); flex: none; background: var(--surface-1); border-bottom: 1px solid var(--border-subtle); overflow: hidden; font-size: 13px; }
  /* One row, never wrapping: what does not fit scrolls (no scrollbar; the arrows and the all-tabs menu are the controls). */
  .tabs { display: flex; flex-wrap: nowrap; align-items: stretch; flex: 0 1 auto; min-width: 0; overflow-x: hidden; overflow-y: hidden; }
  .tab { display: flex; align-items: center; flex: 0 1 auto; min-width: 9.5rem; max-width: 13rem; border-right: 1px solid var(--border-subtle); color: var(--text-2); position: relative; }
  .tab.pinned { flex: none; min-width: 0; max-width: none; width: calc(var(--tab-h) + 6px); justify-content: center; }
  .tab.active { background: var(--surface-0); color: var(--text-1); box-shadow: inset 0 -1px 0 var(--surface-0); }
  .group.focused .tab.active::before { content: ''; position: absolute; left: 0; right: 0; top: 0; height: 2px; background: var(--accent); }
  .tab button { background: none; border: 0; border-radius: 0; color: inherit; font-size: inherit; }
  .tab button.label { display: flex; align-items: center; gap: var(--sp-2); flex: 1; min-width: 0; align-self: stretch; padding: 0 var(--sp-2) 0 var(--sp-3); cursor: default; white-space: nowrap; }
  .tab.pinned button.label { flex: none; justify-content: center; padding: 0 var(--sp-2); }
  .name { overflow: hidden; text-overflow: ellipsis; min-width: 0; }
  .ico { display: inline-flex; flex: none; width: 16px; height: 16px; }
  .ico.mono { justify-content: center; align-items: center; font-weight: 600; }
  .tab:hover:not(.active) { background: var(--surface-2); }
  /* Close: 24x24, always there on the active tab, on hover or focus for the others. */
  .tab .x { flex: none; display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; min-height: 24px; padding: 0; margin-right: 2px; border-radius: var(--radius); color: var(--text-2); opacity: 0; }
  .tab:hover .x, .tab.active .x, .tab:focus-within .x { opacity: 1; }
  .tab .x:hover { color: var(--text-1); background: var(--surface-2); }
  .nav, .ctl { flex: none; display: inline-flex; align-items: center; justify-content: center; width: 26px; min-height: 24px; padding: 0; background: none; border: 0; border-radius: 0; color: var(--text-2); }
  .nav:hover:not(:disabled), .ctl:hover { color: var(--text-1); background: var(--surface-2); }
  .nav:disabled { opacity: .35; }
  .ctl { margin: 0; align-self: stretch; width: var(--tab-h); }
  .fill { flex: 1 1 0; min-width: 0; }
  .count { flex: none; background: var(--accent); color: var(--on-accent); border-radius: 8px; padding: 0 var(--sp-2); font-size: var(--fs-badge); }
  .body { position: relative; display: flex; flex-direction: column; flex: 1; min-height: 0; min-width: 0; }
  .pane { display: flex; flex-direction: column; flex: 1; min-height: 0; min-width: 0; overflow: auto; }
  .pane[hidden] { display: none; }
</style>
