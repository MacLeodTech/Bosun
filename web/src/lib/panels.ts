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
import LoginRecorder from '../pages/LoginRecorder.svelte';
import Devices from '../pages/Devices.svelte';
import Vault from '../pages/Vault.svelte';
import PluginPanels from '../pages/PluginPanels.svelte';
import Settings from '../pages/Settings.svelte';
import { shell } from './shell.svelte';

import { icons, type IconPaths } from '../components/icons/paths';
import type { GroupId } from './railmodel';
export interface PanelDef {
  id: string;
  title: string;
  component: Component;
  /** Where the rail puts it by default. `bottom` ones are pinned to the foot of the rail and cannot be moved. */
  group: GroupId;
  icon: IconPaths;
  /** A number shown on the tab and the rail button; 0 shows nothing. */
  badge?: () => number;
  /** Said after the number in the button's accessible name: "Intercept, 3 held". */
  badgeNoun?: string;
  /** A dot on the rail button (interception is on); part of the name only through the badge. */
  dot?: () => boolean;
}

/** In rail order (the rail groups by `group`; the palette lists them in this order). All panels are singletons: one tab per kind. */
export const panels: PanelDef[] = [
  { id: 'intercept', title: 'Intercept', component: Intercept, group: 'capture', icon: icons.intercept, badge: () => shell.held, badgeNoun: 'held', dot: () => shell.held > 0 },
  { id: 'history', title: 'HTTP history', component: History, group: 'capture', icon: icons.history },
  { id: 'devices', title: 'Phone & emulator setup', component: Devices, group: 'capture', icon: icons.devices },
  { id: 'flow', title: 'Request / response', component: FlowDetail, group: 'capture', icon: icons.flow },
  { id: 'repeater', title: 'Repeater', component: Repeater, group: 'test', icon: icons.repeater },
  { id: 'intruder', title: 'Intruder', component: Intruder, group: 'test', icon: icons.intruder },
  { id: 'sequencer', title: 'Sequencer', component: Sequencer, group: 'test', icon: icons.sequencer },
  { id: 'decoder', title: 'Decoder', component: Decoder, group: 'test', icon: icons.decoder },
  { id: 'comparer', title: 'Comparer', component: Comparer, group: 'test', icon: icons.comparer },
  { id: 'scans', title: 'Scans', component: Scans, group: 'scan', icon: icons.scans },
  { id: 'issues', title: 'Issues', component: Issues, group: 'scan', icon: icons.issues },
  { id: 'findings', title: 'Findings', component: Findings, group: 'scan', icon: icons.findings },
  { id: 'checks', title: 'Checks', component: Checks, group: 'scan', icon: icons.checks },
  { id: 'spider', title: 'Spider', component: Spider, group: 'scan', icon: icons.spider },
  { id: 'discover', title: 'Discover content', component: Discover, group: 'scan', icon: icons.discover },
  { id: 'technology', title: 'Technology', component: Technology, group: 'scan', icon: icons.technology },
  { id: 'analysis', title: 'Host analysis', component: Analysis, group: 'scan', icon: icons.analysis },
  { id: 'authmatrix', title: 'Access matrix', component: AuthMatrix, group: 'scan', icon: icons.authmatrix },
  { id: 'loginrec', title: 'Recorded logins', component: LoginRecorder, group: 'scan', icon: icons.loginrec },
  { id: 'target', title: 'Target', component: Target, group: 'project', icon: icons.target },
  { id: 'organizer', title: 'Organizer', component: Organizer, group: 'project', icon: icons.organizer },
  { id: 'import', title: 'Import', component: Import, group: 'project', icon: icons.import },
  { id: 'rules', title: 'Match & replace', component: Rules, group: 'project', icon: icons.rules },
  { id: 'vault', title: 'Vault', component: Vault, group: 'project', icon: icons.vault },
  { id: 'plugins', title: 'Plugins', component: PluginPanels, group: 'project', icon: icons.plugins },
  { id: 'projects', title: 'Projects', component: Projects, group: 'bottom', icon: icons.projects },
  { id: 'settings', title: 'Settings', component: Settings, group: 'bottom', icon: icons.settings },
];

export const panelById = (id: string): PanelDef | undefined => panels.find((p) => p.id === id);
