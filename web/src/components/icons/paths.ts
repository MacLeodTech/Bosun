// Icons for the navigation rail and its controls.
//
// Family: 24x24 grid, 1.75 stroke, round caps and joins, no fill (the same conventions as Lucide, https://lucide.dev,
// ISC licence). EVERY icon below is drawn for this project: no path is copied from Lucide or any other set, so no
// third-party notice is owed and no dependency is added. If a path is ever taken from Lucide, add its ISC notice
// here and mark that icon. Each icon is a list of `d` strings drawn by Icon.svelte.

export type IconPaths = readonly string[];

export const icons = {
  // Capture
  intercept: ['M8 3h8l5 5v8l-5 5H8l-5-5V8z', 'M10 9v6', 'M14 9v6'],
  history: ['M3 12a9 9 0 1 0 3-6.7', 'M3 4v5h5', 'M12 7v5l3 2'],
  flow: ['M4 8h14', 'M14 4l4 4-4 4', 'M20 16H6', 'M10 12l-4 4 4 4'],
  // Test
  repeater: ['M17 2l4 4-4 4', 'M3 11V9a3 3 0 0 1 3-3h15', 'M7 22l-4-4 4-4', 'M21 13v2a3 3 0 0 1-3 3H3'],
  intruder: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18', 'M12 2v4', 'M12 18v4', 'M2 12h4', 'M18 12h4', 'M12 11.5v1'],
  sequencer: ['M3 12h3l2-6 4 12 3-9 2 3h4'],
  decoder: ['M8 7l-5 5 5 5', 'M16 7l5 5-5 5', 'M13 5l-2 14'],
  comparer: ['M10 4H4v16h6', 'M14 4h6v16h-6', 'M12 2v20'],
  // Scan
  scans: ['M12 3a9 9 0 1 0 9 9', 'M12 7a5 5 0 1 0 5 5', 'M12 12l5-5'],
  issues: ['M12 3l10 18H2z', 'M12 10v4', 'M12 17.5v.5'],
  findings: ['M5 21V4', 'M5 4h12l-2 4 2 4H5'],
  checks: ['M4 4h16v16H4z', 'M8 12l3 3 5-6'],
  spider: ['M12 10a3 3 0 1 0 0 6 3 3 0 0 0 0-6', 'M12 3v4', 'M9 8L5 5', 'M15 8l4-3', 'M9 14H3', 'M15 14h6', 'M9 16l-4 4', 'M15 16l4 4'],
  discover: ['M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14', 'M16 16l5 5'],
  technology: ['M12 2l10 5-10 5L2 7z', 'M2 12l10 5 10-5', 'M2 17l10 5 10-5'],
  analysis: ['M3 12a9 9 0 1 0 18 0 9 9 0 0 0-18 0', 'M3 12h18', 'M12 3c3 3 3 15 0 18', 'M12 3c-3 3-3 15 0 18'],
  loginrec: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18', 'M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4'],
  authmatrix: ['M3 3h18v18H3z', 'M3 9h18', 'M3 15h18', 'M9 3v18', 'M15 3v18'],
  // Project
  target: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18', 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8', 'M12 12v.01'],
  organizer: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  import: ['M12 3v12', 'M7 10l5 5 5-5', 'M4 20h16'],
  rules: ['M4 6h8', 'M18 6h2', 'M4 12h2', 'M12 12h8', 'M4 18h10', 'M20 18h0', 'M15 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4', 'M9 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4', 'M17 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4'],
  devices: ['M7 2h10v20H7z', 'M11 18h2'],
  vault: ['M5 11h14v10H5z', 'M8 11V7a4 4 0 0 1 8 0v4', 'M12 15v2'],
  plugins: ['M9 2v5', 'M15 2v5', 'M6 7h12v5a6 6 0 0 1-12 0z', 'M12 18v4'],
  // Fixed at the foot of the rail
  projects: ['M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z', 'M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6', 'M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6'],
  settings: ['M12 5a7 7 0 1 0 0 14 7 7 0 0 0 0-14', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6', 'M12 2v3', 'M12 19v3', 'M2 12h3', 'M19 12h3'],
  // Controls
  expand: ['M4 4h16v16H4z', 'M9 4v16', 'M14 9l3 3-3 3'],
  collapse: ['M4 4h16v16H4z', 'M9 4v16', 'M17 9l-3 3 3 3'],
  customize: ['M4 20h4L19 9l-4-4L4 16z', 'M13 7l4 4'],
  pin: ['M9 3h6l-1 6 3 3H7l3-3z', 'M12 12v9'],
  hide: ['M3 3l18 18', 'M10.6 6.2A9.6 9.6 0 0 1 12 6c5 0 8.5 4 10 6-.7 1-1.7 2.2-3 3.3', 'M6.2 7.5C4.5 8.8 3.2 10.5 2 12c1.5 2 5 6 10 6 1.4 0 2.6-.3 3.7-.8'],
  show: ['M2 12c1.5-2 5-6 10-6s8.5 4 10 6c-1.5 2-5 6-10 6S3.5 14 2 12z', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6'],
  up: ['M6 15l6-6 6 6'],
  down: ['M6 9l6 6 6-6'],
  plus: ['M12 5v14', 'M5 12h14'],
  trash: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
  reset: ['M3 12a9 9 0 1 0 3-6.7', 'M3 4v5h5'],
  grip: ['M9 6h.01', 'M15 6h.01', 'M9 12h.01', 'M15 12h.01', 'M9 18h.01', 'M15 18h.01'],
} as const satisfies Record<string, IconPaths>;

export type IconName = keyof typeof icons;
