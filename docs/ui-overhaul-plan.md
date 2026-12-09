# UI overhaul, round 2: navigation, density and flow

Status: proposal, written 2026-12-05, revised the same day after a review against the code and a read of Yaak's
source. Branch it from `main` (the working tree has unrelated changes).
Supersedes the open items of `docs/ui-ux-upgrade-plan.md` (2026-11-25), whose phases 0 to 5 have mostly shipped
(dock, tokens, palette, pop-out, shared selection, axe scan). Work through the packages below in order; each one
ends with something usable. Tick boxes as they land.

## Progress (2026-12-07, merged to `main` in PR #75)

Built and passing: `npm run check` (no warnings), 141 web unit tests, 92 e2e tests, clippy on the touched crates.
- **Done:** UI-1 (preference storage on the server and client, tokens, density, font sizes, row heights, reduced
  motion, forced colours), UI-2 (rail, slim header, account menu), UI-3 (tab strip, layout schema v2, pinned tabs),
  UI-4 (rebindable shortcuts, capture-phase listener, request switcher on Alt+P), UI-6 (scope label and summary API,
  header chip, CLI output, chip refresh on Target save), UI-7 (curl parser and endpoint with fuzz target, params tab,
  curl paste dialog, convert body, send history, reveal in History), UI-8 (dark, higher-contrast dark and light
  themes, "Triage, stacked" preset, flip a pair), UI-5 except the items below, and the docs, History stability and
  superseded-plan items of UI-9.
- **Left for next week:**
  1. **UI-0:** the owner's baseline (task script times, 900x600 and 1440x900 "before" screenshots). Until the owner
     has looked at the new UI in a browser, nothing here has been checked by eye.
  2. **UI-5 leftovers:** `ErrorState` is now in Issues, Technology, Organizer, Checks, Target, Projects, Vault, Scans
     and Rules (an e2e test covers Organizer). Not wired, on purpose: AuthMatrix, Spider and Discover, whose only load is
     an optional vault list, and the action panels, which already show the error beside the button.
     **Decided 2026-12-08: no `ErrorState` for AuthMatrix, Spider and Discover.** Their forms are always usable, so a
     failed load never leaves a blank panel, and every request they make already shows its error in the panel's alert
     line. The one gap was the vault list read, which swallowed its error and left an empty drop-down; the three
     panels now put "The vault list could not be loaded (...)" in that line (e2e: `vault-list.spec.ts`). Done in this stretch: the "CA not
     trusted" strip (the proxy counts failed client TLS handshakes in `ProxyStats.client_tls_failures`, shown while none
     has worked and no decrypted HTTPS request has been seen), every form row now on `Toolbar`, the axe loop covers
     `dark-hc`, and the Dock's "No panels are open." line is an `EmptyState`. The axe loop already scans every rail
     panel.
  3. **UI-9 leftovers:** the screenshots are now produced by `BOSUN_E2E_SHOTS=1 npm test` in `e2e/` (32 images in
     `e2e/review/`: four views, both sizes, both themes, both densities; not committed). What is still the owner's:
     the "before" set from UI-0 to compare against, the task script, then move shipped items to `docs/releases.md`
     and tick the roadmap. Looking at them found two things, fixed: tabs shrank to "H." in a narrow group (minimum
     width raised), and the History "METHOD" header was clipped (column widened).
  4. **Small:** the Rust fuzz target has not run in CI yet;
     `cargo deny` fails on advisories (not from this work); the e2e `ui.spec.ts` is split into numbered files (`e2e/tests/01-start.spec.ts` to `12-browser-and-more.spec.ts`). They run in order in one worker and share one signed-in page and the history earlier files recorded, through `e2e/helpers.ts` (`useSharedPage()`), so the order still matters.
  5. **Ship:** done. PR #75 merged with all CI checks green. Not yet in a tagged release.
- **Decisions made along the way:** the request switcher default is Alt+P (Ctrl+P is the print chord); Ctrl+R "send to
  Repeater" stays and is listed under "Keys a browser also uses", not as a conflict; no scope editing UI in Target
  (the chip popover does it); first-run progress and strip dismissals live inside the `firstRun` person key because the
  server's key allowlist is fixed.

## 1. Why this round

The owner finds the navigation and tab UI cramped and hard to reach. The code agrees:

- `App.svelte` renders all 24 panels as one wrapping row of header buttons. Nielsen Norman Group's tab guidance
  (as quoted by CXL) says multi-row tabs "destroy spatial memory": the rows move as the window resizes.
- The dock tab strip (`components/dock/GroupView.svelte`) is 26px high with 12px type and `overflow: hidden`. Tabs
  that do not fit are clipped, with no scroll and no list of what is open. The close button is invisible until
  hover and about 12px wide. The status bar is 22px with 11px type.
- There is no density or font-size setting. Settings is one long page (about ten `<h2>` sections, no section
  navigation). The theme control is a button that cycles system, dark, light.
- The header and status bar do not say what the tester is aiming at (scope), only the project and intercept state.

The desktop app is the Tauri shell around this same web UI (WP-18, WinUI, was dropped on 2026-12-02), so every
change here lands in both. Design for the desktop minimum window, 900x600 (`crates/bosun-desktop/src/main.rs`).

## 2. Research basis

Sources are in the conversation that produced this plan; the points that drive decisions:

- **The skinsfactory guide** is process advice: fix information architecture before visuals, keep detail one
  interaction away, design every state (empty, loading, error), keep colour for emphasis, design light and dark
  separately. It gives no numbers, so sizes below come from WCAG 2.2 (2.5.8: targets of at least 24x24 CSS px, or
  24px of spacing).
- **Density** (uxdesign.cc, Basis design system): dense is right for experts; the failure is density without
  hierarchy. A redesign that went airy was rejected by its users. So keep *data* panels compact and make the
  *chrome* (rail, tab strip, toolbars, dialogs) roomy, and let the user choose.
- **VS Code**: a fixed icon rail switches one sidebar at a time; views are draggable and the layout persists.
- **Caido** (docs and release notes, not hands-on): left sidebar grouped by category, with a "Customize" mode to
  reorder, pin, hide and add categories, plus Reset to defaults; Ctrl+K "Go to" for every page; direct shortcuts
  for the main tools; Replay sessions that record each send; saved HTTPQL presets; a Horizontal/Vertical layout
  toggle; separate UI and editor font sizes. Its changelog also shows the cost: overlap and z-index bugs between
  tabs and the sidebar, menus misaligned near the screen edge, popovers surviving navigation, tables that blink or
  jump while filtering. Test for those.
- **Yaak** (docs and README, not hands-on): "Nothing in your way"; a request switcher (Ctrl+P) separate from the
  command palette (Ctrl+K); fully rebindable shortcuts (several bindings per action, a filter box, Reset to
  Default); the active environment as a colour-coded dropdown in the header; a Params tab synced with the URL,
  with toggles to disable a param without deleting it; click a response header to copy; paste a curl command to
  make a request.
- **Yaak's source** (`github.com/mountain-loop/yaak`, MIT, read 2026-12-05). Yaak now ships its own intercepting
  proxy app (`apps/yaak-proxy`, `crates-proxy/yaak-proxy-lib`), so parts of it are a close comparison. It is
  React and TypeScript, so Bosun adopts ideas and test data, not code. What is worth taking:
  - *Shortcuts* (`apps/yaak-proxy/lib/hotkeys.ts`): one capture-phase `keydown` listener, so an app chord wins over
    the same chord in a focused editor; actions declare a default hotkey in metadata; per-component registrations
    with a priority. Adopted in UI-4.
  - *Settings* (`lib/settings.ts`, `lib/interfaceSettings.ts`): every stored value is read over a defaults object
    and dropped if its type does not match; changes are broadcast to every window. Separate interface (default
    15px) and editor (default 13px) font sizes. Adopted in UI-1.
  - *First run* (`lib/firstRun.ts`): the setup card shows while setup is *actually* incomplete (decided from state),
    not until dismissed. Adopted in UI-5.
  - *HTTPS strip* (`lib/httpsStrip.ts`): a strip above the traffic list that appears only when there is something
    to fix (encrypted traffic not decrypted, CA not trusted), with one action, and remembers being dismissed.
    Adopted in UI-5.
  - *List stability* (`lib/flowWindow.ts`, `lib/follow.ts`): while following, old rows are dropped a few hundred at
    a time rather than one per new row, so rows do not shift on every arrival; a held list resumes following only
    when scrolled back to its end, never while sorted. Checked against History in UI-9.
  - *Captured flow to request* (`convert.rs`): hop-by-hop headers and headers the sender sets itself are dropped,
    and the dialog lists what was dropped and why. Adopted in UI-7.
  - *curl import tests* (`plugins/importer-curl/tests`, about 60 cases): a ready corpus for Bosun's curl parser.
    Adopted in UI-7, with the owner's OK.
  - Ideas for later (section 9): back/forward "places", custom header/parameter columns, a traffic sidebar tree
    with counts, a per-flow timing timeline, themes derived from a few base colours, process attribution.

Not adopted: custom CSS or JS (the strict CSP forbids it), a plugin store, Yaak's one-file-per-request storage
(outside a UI overhaul), and Yaak's choice of keeping all settings in localStorage (right for a single-user desktop
app, wrong for Bosun's multi-user server; see section 4a).

## 3. Audit: Bosun against the list

Checked in the code on 2026-12-05. "Built" means it exists and needs no work here.

| Idea (source) | State | Evidence |
|---|---|---|
| Palette reaches every panel (Caido "Go to") | **Built** | `CommandPalette.svelte` lists "Open <panel>" for all panels; modes `>`, `#`, `/`, `@` |
| Palette recents first (Superhuman, VS Code) | **Built** | `commands.recent` ordering when the box is empty |
| Palette "Top result" section, category prefixes | Partial | Group labels exist; results are one flat ranked list (fine) |
| Separate request switcher (Yaak Ctrl+P) | Partial | `#1234` finds a request by number only; no search by URL or host from a switcher key |
| Shortcut registry, conflict detection, help overlay | **Built** | `lib/shortcuts.ts` (`conflicts`, `RESERVED`), `ShortcutsHelp.svelte` |
| Rebindable shortcuts (Yaak) | **Gap** | No user bindings store or editor; only `Alt+N` focuses a pane |
| Direct shortcuts to the main panels (Caido) | **Gap** | `builtin.ts` has none for History, Repeater, Intercept |
| Customizable grouped sidebar (Caido) | **Gap** | Flat wrapping header nav, registry order only (`panels.ts`) |
| Tab strip overflow, tab size, visible close | **Gap** | `GroupView.svelte` `.strip` 26px, `overflow: hidden`, close shown on hover only |
| Closing a tab selects its neighbour (Caido) | **Built** | `removeTab` in `lib/layout.ts` |
| Tab keyboard model, drag to dock, pop-out, presets | **Built** | `GroupView.svelte`, `dockdrag`, `windows`, `builtinPresets` (Triage, Intercept, Focus) |
| Horizontal/vertical layout toggle (Caido) | Partial | The dock can split either way by dragging; presets are side-by-side only |
| Follow/pause so the table does not move (Caido bugs) | **Built** | `History.svelte` follow, pause, "N new", hover guard |
| Row colours, sortable columns, per-role view memory | **Built** | `data-hl`, `.sorter`, `prefs.view` |
| Saved filters, filter history, autocomplete, chips | **Built** | `FilterBar.svelte`, `querybar.ts` (server-validated query line) |
| "Jump to row" / "Reveal in table" | Partial | `VirtualList.scrollToIndex` exists; no menu item for it |
| Replay history and compare | **Built** | `Repeater.svelte` `history` (30 sends) and `DiffView` |
| Params tab synced with URL, toggle params (Yaak) | **Gap** | Not in `Repeater.svelte` or `MessageEditor.svelte` |
| Paste curl to create a request (Yaak) | **Gap** | curl is export-only (`export.ts`, `flowactions.ts`) |
| Click a header to copy its value (Yaak) | Partial | A small "copy" button per header in `MessageView.svelte` |
| Convert body format in a context menu (Caido) | **Gap** | Not present |
| Active target/scope visible in the header (Yaak env) | **Gap** | Status bar shows project and intercept only. `GET /scope` returns the `ScopeSpec` rules only: no name, no in/out counts |
| UI font size and density setting (Caido, Basis) | **Gap** | No setting; fixed tokens in `tokens.css` |
| Named themes beyond light and dark (Yaak) | **Gap** | Two token blocks, cycle button |
| Settings navigation | **Gap** | One scrolling page |
| First-run guide, empty and error states | Partial | Most panels have one short empty line; no first-run page |
| Accessibility: contrast gate, axe scan | **Built** | `web/scripts/contrast.mjs`, e2e axe-core |
| Reduced motion, forced colours (Windows High Contrast) | **Gap** | No `prefers-reduced-motion` or `forced-colors` rule in `web/src` |
| Target size 24px on all controls | Unknown | Never audited; the tab close and header buttons look under |
| Preferences per user | **Gap** | Every key is global to the browser profile (`bosun.prefs.v1`, `bosun.workspace.v1`, `bosun.theme`, ...); two accounts on one browser share them |
| Table row height follows tokens | **Gap** | `VirtualList` takes a fixed px `rowHeight` (History `ROW_H = 22`, Intruder 24) |

## 4. Principles for every package

1. **One way in.** The rail opens panels; dock tabs show what is open; the palette reaches both. No second
   launcher.
2. **Roomy chrome, dense data.** Controls that are clicked get at least a 24px target (aim for 32px in the rail,
   tab strip and toolbars). Tables keep compact rows.
3. **Never move under the cursor.** No reflow, blink or scroll jump while the user reads or aims (see the Caido
   bug list).
4. **State is always visible**: intercept, scope, project, connection. Colour is never the only signal.
5. **Every state is designed**: empty, loading, error, disabled.
6. **CSP and threat model hold.** No inline style, no `{@html}` of target content. Use the `css` action
   (`web/src/lib/style.ts`) for dynamic sizes. Update `docs/threat-model.md` when behaviour that it covers
   changes; UI-1 (stored preferences) and UI-7 (curl parsing) both do.
7. **Keyboard parity.** Every new control is reachable and operable by keyboard, with labels for assistive tech.
   Anything that can be dragged can also be moved from the keyboard.
8. **Respect the platform.** Honour `prefers-reduced-motion`, `forced-colors`, browser zoom and text resize
   (WCAG 1.4.4 and 1.4.10). The font-size setting adds to these; it does not replace them.
9. **Stored state is versioned.** Anything persisted (preferences, layouts, bindings) carries a version, is read
   through a validator that drops what it does not understand, and has a migration and a test when its shape
   changes.

## 4a. Where preferences live

Today every preference is in localStorage under a global key. That is wrong for Bosun in three ways: two accounts
on one browser share a rail, bindings and layout; nothing follows a tester from the browser to the desktop app;
and the desktop app's origin is `http://127.0.0.1:<port>`, so changing the API port silently loses everything.

The design is three tiers, chosen by what the setting describes:

| Tier | What | Where |
|---|---|---|
| **Person** | How someone works, whatever screen they are on: key bindings, rail customisation (order, pins, hidden, groups), theme, density, UI and editor font sizes, message view modes, wrap, `exportSecrets`, first-run progress | Server, per user, in the account database |
| **Device** | What depends on the screen: dock layout and presets, pop-out windows, rail expanded or collapsed, History column widths, palette recents, filter history | localStorage, keyed by user id (`bosun.u<id>.workspace.v2`) |
| **Cache** | A copy of the person tier, so the first paint uses the right theme and density before the fetch returns | localStorage, keyed by user id |

How it works:

- **Server side.** A `user_prefs` table in the account database (`crates/bosun-store/src/app.rs`, a new migration
  at the end of `MIGRATIONS`), one row per user and key, `ON DELETE CASCADE` with `users`. `GET /me/prefs` and
  `PUT /me/prefs/{key}`. Both call `caller.require(Role::Viewer)` and always act on the caller's own id, so there
  is no user id in the path to tamper with. A read-only API token may read but not write. Only known keys are
  accepted, each value has a size cap (and the whole set one, say 64 KiB). Preferences change none of scope,
  rules, accounts or tokens, so they are not audited; say so in `docs/threat-model.md`, along with the fact that
  values are data: they reach the page only through validated, clamped token values via the `css` action, never as
  markup or raw CSS.
- **Client side.** One `prefs` store reads the cache, then the server; the server wins. Every value is read over
  defaults and dropped if its type is wrong (the current `pick()` pattern, and Yaak's `readSettingsValues`).
  Writes go to the cache at once and to the server debounced, last write wins per key. A failed write is
  retried and logged, never an error dialog (as `prefs.svelte.ts` says, a preference is never worth an error).
  Changes reach pop-outs through the `storage` event, as `theme.svelte.ts` already does.
- **Before sign-in** only the theme is known, from an unkeyed `bosun.theme` copy of the last user's choice, so the
  login page does not flash.
- **Migration.** On the first load after the upgrade, if the server has no preferences for this user and the old
  global keys exist, upload the person-tier values, rename the device-tier keys to the user-keyed names, then
  delete the old keys. Unit-test the migration with a fixture of today's keys.
- **Not server-only**, because a layout that suits a 1440px monitor is wrong at 900px. **Not local-only**,
  for the reasons above. Named dock presets could move to the person tier later if testers ask for it.

## 5. Work packages

Sizes are rough days for one person who knows the code. Each package lists the change, the files, and how you
know it is done. Rules from `CLAUDE.md` apply: a regression test for every bug fix, ask before adding a
dependency (none are needed here), run `scripts/preflight.sh` before a push, `npm run check` must pass with no
warnings.

### UI-0 Baseline (half a day, before anything else)
- [ ] The owner runs the task script from UI-9 on today's UI and records the times, so there is something to
  compare against.
- [ ] Take the 900x600 and 1440x900 screenshots of today's UI as the "before" set.

### UI-1 Preference storage, tokens, density and font size (4 to 5 days)
Do this first: later packages size things from these tokens and store their settings through this.
- [ ] Preference storage as in section 4a: migration, `user_prefs` table, `/me/prefs` handlers (with tests that a
  user cannot read or write another user's preferences and that a read-only token cannot write), OpenAPI entries,
  the client store, the cache, cross-window sync and the migration of today's keys. Move `prefs`, `theme`,
  `workspace`, `historyView`, `commands.recent` and `FilterBar` history onto it.
- [ ] Add spacing (`--sp-1` 4px to `--sp-6` 24px), control height (`--ctl-h`), tab height and rail width tokens to
  `tokens.css`, plus elevation tokens for menus and dialogs. Replace ad-hoc `rem` paddings in `app.css`.
- [ ] A density preference `comfortable | compact`, applied as `data-density` on `<html>` (like `data-theme`).
  Chrome sizes follow density; table row heights follow a separate "table density" so data stays compact by
  default.
- [ ] **Row heights follow the tokens.** `VirtualList` computes positions from a fixed px `rowHeight`, so a font
  or density change that does not also change it clips rows and breaks scrolling and `scrollToIndex`. Derive
  `rowHeight` from one function of (table density, editor font size), used by both the CSS (through the `css`
  action) and every `VirtualList` caller. Add a test that rows do not overlap or clip at each density and at the
  largest font size.
- [ ] Separate UI and editor font-size settings (Caido, Yaak), clamped to a safe range, feeding `--fs-*` and the
  code views. Decide and write down how they relate to browser and Tauri zoom: the setting scales the tokens; zoom
  still scales everything on top of it.
- [ ] Minimum text size 12px for anything a user reads (`--fs-xs` is 11px today); keep 11px only for badges.
  Consider 13px as the UI default (Yaak uses 15px for the interface and 13px for editors).
- [ ] `prefers-reduced-motion`: no animated rail or panel transitions when set. `forced-colors`: borders, focus
  rings and the active-tab marker stay visible (use `CanvasText`, `Highlight` and so on, not only tokens).
- [ ] Re-run `web/scripts/contrast.mjs` for any new token pair.
- **Done when:** both densities render every page with no clipped text at 900x600 and at 200% text size;
  preferences follow a user from one browser to another and do not leak between two users on one browser;
  contrast and axe pass.

### UI-2 Navigation rail (5 to 6 days)
- [ ] New `components/Rail.svelte`: vertical icon rail, 48px collapsed, about 208px expanded (device tier), left of
  `<main>`. Groups, in order:
  - **Capture:** Intercept, HTTP history, Request / response
  - **Test:** Repeater, Intruder, Sequencer, Decoder, Comparer
  - **Scan:** Scans, Issues, Findings, Checks, Spider, Discover content, Technology, Host analysis, Access matrix
  - **Project:** Target, Organizer, Import, Match & replace, Vault
  - pinned to the bottom: Projects, Settings, account
- [ ] **The rail is the page's only `<nav>`**, and each button's accessible name is the panel title even when
  collapsed (`aria-label`, plus a tooltip). About 70 e2e tests select panels with
  `getByRole('navigation').getByRole('button', { name: ... })`; this keeps most of them working. If the header
  needs another navigation landmark, give each a distinct `aria-label`, or Playwright's strict mode will fail on
  `getByRole('navigation')`.
- [ ] Rail accessibility: `aria-current="page"` on the active panel's button; one tab stop for the rail with arrow
  keys inside it (roving tabindex), or plain Tab order (pick one and document it in `ShortcutsHelp`); a keyboard
  toggle for expand and collapse; a skip link to `<main>`. Badges are part of the button's name ("Intercept, 3
  held"); they are not announced on every change.
- [ ] Extend `PanelDef` in `lib/panels.ts` with `group` and `icon` (inline SVG components; no icon dependency).
  **Icons** (decided, section 7a): paths from an icon set where one fits, drawn for the rest, all to the set's grid
  and stroke width so they read as one family. Keep the set's licence notice next to the icon components, mark
  which icons are drawn here, and check the licence lists still pass.
- [ ] "Customize" mode (Caido): reorder, pin, hide a panel or a group, add a group, Reset to defaults. Drag *and*
  keyboard (move up and down, move to group, from a menu on each item). Person tier, with a safe fallback when a
  stored id no longer exists and when a new panel appears that the stored order does not know.
- [ ] Badges and state on the rail: Intercept count and an "on" dot; Issues count if the API gives one.
- [ ] Slim the header to: brand, project name, target/scope chip (UI-6), palette trigger, layout menu, account menu.
  Move theme (a proper light / dark / system choice), username and sign out into the account menu.
- [ ] Remove the header panel buttons (`App.svelte` `<nav>`) so there is one launcher.
- [ ] Pop-out windows (`POPOUT_ID`) show no rail, and pick up rail customisation changes made in the main window.
- [ ] Below about 1000px wide the rail starts collapsed.
- **Done when:** every panel is reachable from the rail, by keyboard, and from the palette; the rail keeps its state
  across reload; the e2e suite passes with as few selector changes as possible.

### UI-3 Tab strip (2 to 3 days)
- [ ] Strip height 34px (comfortable) or 28px (compact); labels 13px; panel icon on each tab.
- [ ] A single row, never wrapping. Tabs have a min and max width with ellipsis and a full-name tooltip.
- [ ] Overflow: scroll arrows, and an "all tabs" dropdown listing every tab in the group (active marked).
  Dragging a tab near an edge scrolls the strip.
- [ ] Close button always visible on the active tab and on hover for others, at least 24x24. Keyboard behaviour
  (arrows, Home/End, Delete, Alt+Shift+arrows) is unchanged and must keep passing the axe scan.
- [ ] A visible maximise/restore control with a proper icon, not the text glyphs.
- [ ] Optional pin: a pinned tab shows its icon only, ignores middle-click close (which exists today,
  `GroupView.svelte` `onauxclick`) and Delete, and closes only from its menu. Test it.
- [ ] **Layout schema.** Adding `pinned` to `Tab` changes the persisted workspace (`version: 1` in
  `workspace.svelte.ts`). Bump to version 2 with a migration for the main layout, named presets and pop-out window
  keys, and a test that a stored version 1 layout still loads.
- [ ] Regression tests for the Caido-style bugs: tab strip never overlaps the rail; the context menu stays on
  screen near the bottom and right edges; no popover survives a panel switch.
- **Done when:** with 12 tabs in one group at 900px, every tab is reachable by mouse and keyboard.

### UI-4 Palette and shortcuts (3 to 4 days)
- [ ] Key bindings for the main panels, default and rebindable: History, Repeater, Intercept, Intruder, Target,
  Issues (avoid keys in `RESERVED`; `shortcuts.ts` already reports conflicts).
- [ ] **Extend `RESERVED` per platform before choosing defaults.** Today it lists Ctrl chords only, and
  `shortcuts.ts` treats Cmd and Meta as Ctrl. Add the macOS chords the OS or app menu takes (Cmd+H, Cmd+M, Cmd+Q,
  Cmd+, and others) and the browser chords missing today (Ctrl+P print, Ctrl+S, Ctrl+F, Ctrl+D, Ctrl+H, Ctrl+R).
  Warn rather than refuse for chords that only the browser keeps, since the desktop app does not.
- [ ] Settings > Shortcuts: a list of every command with its binding(s), a filter box, "Reset to default", several
  bindings per action, and conflict warnings reused from `conflicts()`. Bindings are person tier and are read
  through a validator (unknown command ids and unreadable specs are dropped, with the default used). Have
  `commands.forEvent` read them.
- [ ] **Editors and shortcuts** (after Yaak's `hotkeys.ts`): one capture-phase `keydown` listener, so a chord with
  Ctrl, Cmd or Alt reaches the app even when a text editor has focus; a binding without a modifier (a bare key)
  fires only when focus is not in a text field, editor or `contenteditable`.
- [ ] Request switcher: a key (for example Ctrl+P, if it does not clash in the Tauri webview) that opens the
  palette in a "requests" mode, searching URL, host, method and note, not only `#id`.
- [ ] Palette empty state shows the search term; show a "Top result" when a strong match sits in a lower group.
- [ ] Show the binding next to every row that has one (already done for commands; extend to panels).
- **Done when:** a user can rebind and reset a shortcut, a rebound key survives reload and reaches the desktop app,
  and typing in Repeater never triggers a bare-key binding.

### UI-5 Panel toolbars and states (3 to 4 days)
- [ ] A shared `Toolbar`/`PanelHeader` pattern: one primary action, secondary ghost actions, and a "⋯" overflow
  menu for the rest. Apply to History, Repeater, Intercept, Intruder, Scans, Issues first, then the rest.
- [ ] Shared `EmptyState` and `ErrorState` components (what happened, what to do next, one action) used by every
  panel; a skeleton or spinner for loading.
- [ ] Settings: a left section list (Proxy, Certificates, Trackers, Tokens, Account, Shortcuts, Appearance, Admin)
  with the current section highlighted; sections become anchors, deep-linkable through `deeplink.ts`. Sections the
  role cannot use are hidden; that is presentation only, and the server's `caller.require` checks stay the control.
- [ ] A first-run panel that points to the common routes (set a browser to the proxy, browse, find a request,
  send to Repeater). After Yaak's `firstRun.ts`, it shows while setup is actually incomplete (for example: no flow
  captured in this project yet, or the CA certificate never downloaded), not until a dismiss flag is set; it can
  still be dismissed (person tier) and reopened from the palette.
- [ ] A contextual strip above History (after Yaak's HTTPS strip) that appears only when something needs fixing,
  with one action: TLS handshakes failing in a way that suggests the CA is not trusted, hosts passed through
  undecrypted by `tls_passthrough`, or the proxy stopped. It remembers being dismissed per cause.
- [ ] Audit every control for 24px target size; fix the toolbar icon buttons and `summary` rows that fall short.
- **Done when:** no panel shows a bare "No ..." line; axe passes on every panel.

### UI-6 Target and scope indicator (3 to 4 days)
- [ ] **Scope name** (decided, section 7a). Each project's scope gets a name (for example "Acme external, Dec 2026")
  and an optional colour from a fixed list. Keep it *out of* `ScopeSpec`: that struct has 58 literal constructions
  across the crates, and the name has nothing to do with matching. Store it as its own project setting next to
  `SETTING_SCOPE` (a small `ScopeLabel { name, colour }`), with `GET` and `PUT /scope/label`. `PUT` calls
  `caller.require(Role::Tester)`, takes the settings guard, validates the name (1 to 60 characters, no control
  characters, as saved filters do) and writes a `scope.label` audit entry, because it changes scope metadata. A
  project with no label shows "Unnamed scope"; one with no include rules shows "No scope set" whatever its name.
  Name and colour go into project export and import, and into the CLI's scope output.
- [ ] **Counts.** `GET /scope` returns only the rules, so add a `GET /scope/summary` with the label, the number of
  include and exclude rules, and in-scope and out-of-scope host counts from the store. It calls
  `caller.require(Role::Viewer)`, gets an OpenAPI entry, and stays cheap on a large project (count from an index,
  or cache and refresh when the scope or the host list changes).
- [ ] A header chip showing the scope name and state, with a colour-coded tag that is also a text label (never
  colour alone). The name is user text: render it as text, truncate with a tooltip.
- [ ] Warn when interception is on or when the active project is a temporary one.
- [ ] Clicking it opens Target. Adds the same facts to the status bar.
- **Done when:** the scope state is visible from every panel without opening Target.

### UI-7 Repeater and message editing (5 to 6 days)
- [ ] Params tab synced with the request line: editing either updates the other; each param can be disabled
  without being deleted. Decide and test how duplicate keys, order, `+` against `%20`, and invalid percent
  escapes round-trip: editing one param must not change bytes the tester did not touch. Add a property test
  (parse then serialise returns the input) next to the existing proptests.
- [ ] Paste a curl command into the Repeater (or the palette) to create a tab, parsed in the engine (decision 4):
  - Decide which flags are honoured, ignored (and listed as ignored) or refused. `-k`, `--proxy`, `-u`,
    `--resolve`, `-b`/`-c` and `-d @file` / `--data-binary @file` need an explicit decision; reading a file named
    in pasted text must never happen on the engine host.
  - The created request is sent through `bosun_scope::Gate::check` like any other.
  - Credentials in the pasted command follow the `exportSecrets` and redaction rules when the request is later
    copied or exported.
  - Like Yaak's `convert.rs`, drop hop-by-hop headers and headers the sender sets itself, and show what was dropped
    and why.
  - A fuzz target in `fuzz/fuzz_targets/`, an entry in `fuzz/Cargo.toml` and the CI matrix.
  - **Yaak's curl tests as a checklist and corpus** (approved, section 7a). Yaak's
    `plugins/importer-curl/tests/index.test.ts` has about 50 cases, each a curl command and the request it should
    become; many carry a comment naming a real bug they caught. The inputs cover what pasted commands actually look
    like: clustered short flags (`-fsSL`, `-sSXPOST`, where a naive parser takes "sSL" for the URL), `--url`, the
    URL before or after the flags, unknown flags, several requests in one paste, `\` line continuations with
    trailing spaces, CRLF line endings, malformed quotes (must fail cleanly), `-F` form data, `-d` / `--data-raw` /
    `--data-urlencode` and how they combine, invalid and partial percent-encoding, `-G` moving data into the query,
    multi-line JSON, `-u` basic and digest auth, `Authorization` headers taking precedence over `-u`, invalid base64
    in Basic auth, cookies, Unicode and other escapes in `$'...'` strings, backslashes before `;`, Chrome DevTools'
    "Copy as cURL" multipart bodies, and `=` inside query and form values. Its `graphql.test.ts` has about 10 more
    on when a JSON body counts as GraphQL. Port the *inputs* and Bosun's own expected output to Rust unit tests
    (Yaak's expected output is in its own request model, so only the intent carries over), and add the inputs to
    the fuzz seed corpus. Keep Yaak's MIT notice at the top of the ported test file.
  - Update `docs/threat-model.md`: a new parser of untrusted input, and the file-read and scope decisions above.
- [ ] Click a response header's value to copy it (keep the explicit copy button for keyboard users).
- [ ] Context-menu "Convert body format" between form-urlencoded, JSON and XML (multipart only if simple).
- [ ] Send history shows the time and status per send, and "compare with previous" is one click.
- [ ] "Reveal in History" and "Jump to row" menu items using `scrollToIndex`.
- **Done when:** a tester can paste a curl, edit params with toggles, send, and compare to the previous send
  without leaving the keyboard.

### UI-8 Layout options and themes (2 days)
- [ ] A stacked ("Triage, stacked") preset next to the side-by-side one, and a quick toggle in the Layout menu
  to flip a request/response pair between horizontal and vertical.
- [ ] Two or three named themes (for example the current dark, a higher-contrast dark, light), each a token block
  that passes `contrast.mjs` and is checked under `forced-colors`. Replace the cycle button with a menu in the
  account menu.
- **Done when:** the layout flip survives reload and pop-out.

### UI-9 Verification and polish (2 days, and then ongoing)
- [ ] e2e screenshots at 900x600 and 1440x900, in light and dark and both densities, kept as review artefacts
  (not pixel-diff gates). Compare with the UI-0 set.
- [ ] The task script, run by the owner before (UI-0) and after: open Repeater, find Settings, switch to a hidden
  tab, change a shortcut, find the scope state. Record the time to complete each.
- [ ] A History stability check (after Yaak's `flowWindow.ts`): with traffic arriving at a steady rate and the
  list followed, held and sorted in turn, the row under the pointer never moves. Fix and add a regression test if
  it does.
- [ ] `docs/testing.md` and `docs/threat-model.md` updated for what changed (preference storage, curl parsing).
- [ ] User docs in `docs/site/` (`index.md`, `desktop-and-cli.md` and any page that says "click X in the header")
  updated for the rail, the account menu and Settings sections.
- [ ] Mark `docs/ui-ux-upgrade-plan.md` as superseded at its top, pointing here.
- [ ] Move shipped items to `docs/releases.md` and tick the roadmap.

## 6. Order and dependencies

UI-0 first (half a day). UI-1 next (storage and tokens). UI-2 and UI-3 can follow in either order; do UI-2 first
because it removes the largest source of clutter. UI-4 and UI-6 are independent (UI-4 needs UI-1's storage).
UI-5 builds on UI-1. UI-7 is independent of the shell work and can run in parallel. UI-8 and UI-9 last. About 30
to 37 days in total (the first estimate of 22 to 28 left out preference storage, scope names and counts, and the
curl parser's security work).

A reasonable first release: UI-1, UI-2, UI-3 (the visible fix for "cramped"), then ship and ask the owner to run
the task script before continuing. Ship it with a "Reset interface" command in the palette (clears device-tier
state and restores default rail, layout and density) in case a platform's webview misbehaves.

## 7. Decisions (resolved 2026-12-05)

1. **Rail default:** collapsed icons (48px); expanding to labels is one click and is remembered.
2. **Default density:** comfortable chrome with compact tables. The compact-everywhere option stays in settings.
3. **Request switcher key:** try Ctrl+P; verify it in the Tauri webview on Linux, macOS and Windows and in the
   browsers. If it clashes (print), fall back to Alt+P. Either way it is rebindable (UI-4).
4. **curl paste:** parsed in the engine, one parser shared by the CLI and the UI. It needs a fuzz target
   (`fuzz/fuzz_targets/`, `fuzz/Cargo.toml`, CI matrix) and an API handler that calls `caller.require(role)`.
5. **Hands-on trials of Caido and Yaak:** not a gate. The research is from docs, release notes and Yaak's source;
   the owner can still try them, but no package waits on it. Adjust UI-2 if a trial turns up something missed.
6. **Preference storage:** three tiers (section 4a): person settings on the server per user, screen-dependent
   state in localStorage keyed by user, and a local cache of the person settings for first paint.
7. **Icons:** from an icon set where one fits, drawn to match for the rest (UI-2).
8. **Scopes have names:** one named scope per project, with a name and colour stored beside the rules and audited
   (UI-6). Several saved scopes per project come later (section 9).
9. **Yaak's curl tests:** their inputs are ported, with Yaak's MIT notice, as tests and fuzz seeds (UI-7).

## 7a. Owner's answers and open questions

Answered 2026-12-05:

- **Icons:** both. Take what fits from an icon set (Lucide, ISC; Tabler, MIT) and draw the ones a set lacks
  (Intruder, Sequencer, Comparer, Access matrix are the likely ones). One visual style across both: the set's grid,
  stroke width and corner rules. (UI-2)
- **Scopes have names**: one named scope per project in this round (UI-6). Several saved scopes per project with
  one active is a later step that builds on it (section 9).
- **Yaak's curl tests:** yes, port the inputs as test and seed-corpus data with Yaak's MIT notice. (UI-7)

Nothing is open.

## 8. Risks

- **Selector churn:** the rail and tab changes break e2e selectors. Keeping the rail the only `<nav>`, with panel
  titles as accessible names, limits it; fix the rest locally before pushing (see `CLAUDE.md`).
- **Webview shortcut clashes:** the Tauri webview reserves some keys; verify bindings on all three platforms.
- **Layout bugs** like those in Caido's changelog (overlaps, menus near edges): covered by the UI-3 tests.
- **Lost or leaked state:** preference and layout migrations (UI-1, UI-3) can lose a tester's setup or show one
  user's setup to another. Covered by the migration fixtures and the two-users test; "Reset interface" is the
  escape hatch.
- **Virtual list geometry:** font and density settings break fixed row heights unless UI-1 ties them together.
- **Scope creep:** UI-7 touches the engine (curl parsing) and UI-6 the API; keep them separate from the shell work
  so a delay there does not hold up the rail.

## 9. Later: candidates from Yaak's proxy, not in this round

Each of these is worth a roadmap entry, not a place in this overhaul:

- **Back and forward through "places"** (`lib/places.ts`): a place is the filter applied, the selection and the
  open detail tabs; Back and Forward walk them. Alt+Left/Right are in `RESERVED` (browser back), so this needs
  other keys and the mouse back/forward buttons.
- **Custom columns** (`lib/columns.ts`, `AddColumnDialog.tsx`): add a History column for any request or response
  header or query parameter (for example `header.x-request-id`), sortable. `histcols.ts` has built-in columns only.
- **A traffic sidebar** (`lib/sidebarTree.ts`): saved searches and site, host and path rows with counts beside
  History. Bosun's Target site map and saved filters cover part of it.
- **A per-flow timing timeline** (`lib/phases.ts`): connect, TLS, request sent, first byte, end. Needs the proxy to
  record the phases.
- **Themes from a few base colours** (`packages/theme`, `yaakColor.ts`): makes extra named themes cheap; each still
  passes `contrast.mjs`.
- **Several saved scopes per project**, one active, switched from the header chip (like Yaak's environments, the
  owner's decision 8). Builds on UI-6's `ScopeLabel`. Switching changes what every tool may reach, so it asks for
  confirmation, names the old and new scope, writes a `scope.activate` audit entry, and is refused while a scan,
  crawl or Intruder attack is running unless that run is stopped first.
- **Process attribution** (`attribution.rs`): which local app opened each connection. Yaak does it on macOS only;
  an engine feature, not a UI one.
