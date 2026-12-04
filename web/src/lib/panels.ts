// The panel registry: every kind of panel the dock can host. Adding a tool is one entry here (plus its component).
import type { Component } from 'svelte';
import History from '../pages/History.svelte';
import FlowDetail from '../pages/FlowDetail.svelte';
import Intercept from '../pages/Intercept.svelte';
import Repeater from '../pages/Repeater.svelte';
import Intruder from '../pages/Intruder.svelte';
import Decoder from '../pages/Decoder.svelte';
import Comparer from '../pages/Comparer.svelte';
import Sequencer from '../pages/Sequencer.svelte';
import Spider from '../pages/Spider.svelte';
import Scans from '../pages/Scans.svelte';
import Discover from '../pages/Discover.svelte';
import Findings from '../pages/Findings.svelte';
import Issues from '../pages/Issues.svelte';
import Checks from '../pages/Checks.svelte';
import Technology from '../pages/Technology.svelte';
import Analysis from '../pages/Analysis.svelte';
import Organizer from '../pages/Organizer.svelte';
import Import from '../pages/Import.svelte';
import Rules from '../pages/Rules.svelte';
import Target from '../pages/Target.svelte';
import Projects from '../pages/Projects.svelte';
import AuthMatrix from '../pages/AuthMatrix.svelte';
import Vault from '../pages/Vault.svelte';
import PluginPanels from '../pages/PluginPanels.svelte';
import Settings from '../pages/Settings.svelte';
import { shell } from './shell.svelte';

export interface PanelDef {
  id: string;
  title: string;
  component: Component;
  /** A number shown on the tab and the launcher button; 0 shows nothing. */
  badge?: () => number;
}

/** In launcher order. All panels are singletons for now: one tab per kind. */
export const panels: PanelDef[] = [
  { id: 'intercept', title: 'Intercept', component: Intercept, badge: () => shell.held },
  { id: 'history', title: 'HTTP history', component: History },
  { id: 'flow', title: 'Request / response', component: FlowDetail },
  { id: 'repeater', title: 'Repeater', component: Repeater },
  { id: 'intruder', title: 'Intruder', component: Intruder },
  { id: 'organizer', title: 'Organizer', component: Organizer },
  { id: 'import', title: 'Import', component: Import },
  { id: 'issues', title: 'Issues', component: Issues },
  { id: 'checks', title: 'Checks', component: Checks },
  { id: 'findings', title: 'Findings', component: Findings },
  { id: 'technology', title: 'Technology', component: Technology },
  { id: 'analysis', title: 'Host analysis', component: Analysis },
  { id: 'decoder', title: 'Decoder', component: Decoder },
  { id: 'comparer', title: 'Comparer', component: Comparer },
  { id: 'sequencer', title: 'Sequencer', component: Sequencer },
  { id: 'spider', title: 'Spider', component: Spider },
  { id: 'scans', title: 'Scans', component: Scans },
  { id: 'discover', title: 'Discover content', component: Discover },
  { id: 'rules', title: 'Match & replace', component: Rules },
  { id: 'target', title: 'Target', component: Target },
  { id: 'projects', title: 'Projects', component: Projects },
  { id: 'authmatrix', title: 'Access matrix', component: AuthMatrix },
  { id: 'vault', title: 'Vault', component: Vault },
  { id: 'plugins', title: 'Plugins', component: PluginPanels },
  { id: 'settings', title: 'Settings', component: Settings },
];

export const panelById = (id: string): PanelDef | undefined => panels.find((p) => p.id === id);
