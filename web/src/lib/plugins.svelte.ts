// The plugins the server has loaded, for the places that offer their hooks: menu actions on flows, extra tabs in the
// message viewer and "edit with a plugin" in the Repeater. The server decides what runs; this only lists the names.
// Everything a plugin returns is shown as text.

import { api } from './api';
import { toasts } from './toasts.svelte';
import type { components } from './api-types';

type S = components['schemas'];

const STALE_MS = 30_000;

class Plugins {
  list = $state<S['PluginInfo'][]>([]);
  private at = 0;

  /** Read the list again unless it is fresh. Any role may read it; a failure leaves the list as it was. */
  async load(force = false): Promise<void> {
    if (!force && Date.now() - this.at < STALE_MS) return;
    this.at = Date.now();
    try {
      this.list = (await api.get<S['PluginList']>('/plugins')).plugins.filter((p) => p.loaded);
    } catch {
      /* no plugin menu without the list */
    }
  }

  private with(hook: string) {
    return this.list.filter((p) => p.hooks.includes(hook));
  }

  get editors(): string[] {
    return this.with('message_edit').map((p) => p.name);
  }

  get hasViews(): boolean {
    return this.with('message_view').length > 0;
  }

  /** Every panel a loaded plugin draws, with the plugin's name. */
  get panels(): { plugin: string; id: string; title: string }[] {
    return this.with('ui_panel').flatMap((p) => p.panels.map((a) => ({ plugin: p.name, id: a.id, title: a.title })));
  }

  /** Plugins that probe a target from a flow (`active_check`); they send requests, so the menu says so. */
  get scanners(): string[] {
    return this.with('active_check').map((p) => p.name);
  }

  /** Menu entries: the plugin, the action's id and its label. */
  get actions(): { plugin: string; id: string; label: string }[] {
    return this.with('context_action').flatMap((p) => p.actions.map((a) => ({ plugin: p.name, id: a.id, label: a.label })));
  }
}

export const plugins = new Plugins();

/** Run a plugin's menu action on a flow and show what it says. */
export async function runPluginAction(plugin: string, action: string, flowId: number): Promise<void> {
  try {
    const r = await api.post<S['PluginActionResult']>('/plugins/action', { plugin, action, flow_id: flowId });
    toasts.push({ text: `${plugin}: ${r.message.slice(0, 300)}`, ms: 8000 });
  } catch (e) {
    toasts.push({ text: e instanceof Error ? e.message : String(e) });
  }
}

/** Run a plugin's active check from a flow; its findings appear in Issues. */
export async function runPluginScan(plugin: string, flowId: number): Promise<void> {
  try {
    const r = await api.post<S['PluginScanResult']>('/plugins/scan', { plugin, flow_id: flowId });
    toasts.push({ text: `${plugin}: ${r.findings} finding${r.findings === 1 ? '' : 's'}.`, ms: 6000 });
  } catch (e) {
    toasts.push({ text: e instanceof Error ? e.message : String(e) });
  }
}

/** What the plugins make of one message of a flow (empty when none has anything to show). */
export async function pluginViews(flowId: number, direction: 'request' | 'response'): Promise<S['PluginView'][]> {
  try {
    return (await api.post<S['PluginViews']>('/plugins/view', { flow_id: flowId, direction })).views;
  } catch {
    return [];
  }
}
