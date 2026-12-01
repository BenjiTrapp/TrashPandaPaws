# The operator interface as darkened glass

**Date:** 2026-12-01
**Branch:** `feat/operator-shell-glass-look`, on `main` at `2e228b1`
**Status:** designed, planned
(`docs/superpowers/plans/2026-12-01-operator-shell-glass-look.md`)
**Predecessors:** `2026-11-12-operator-panel-layout-design.md` (the layout
this keeps), `2026-11-17-operator-shell-design.md`,
`2026-11-19-operator-shell-window-design.md`,
`2026-11-23-operator-shell-window-look-design.md` (the glass vocabulary the
operator-shell card already uses, now the page's). This changes **only how
the page is drawn**.

## Why now

Three things about the interface are true at `2e228b1` and were measured
there, not guessed:

| What | Measured | Where |
|---|---|---|
| The wallpaper is loaded and then hidden | `--surface:rgba(10,14,22,0.94)` — 94 % opaque — covers the header, the sidebar, the agent header and every panel, over a 2.3 MB raccoon photograph. A `body::after` scrim adds another `0.35`–`0.55` of flat black on top of it. The wallpaper survives in 8 px of gutter around the operator-shell card and nowhere else. | `server.py` `:root`, `body::after`, `header`, `.sidebar`, `.agent-header` |
| The icons are the operating system's emoji font | 50 distinct numeric entities and 25 literal emoji code points, about 150 sites. Each renders in whatever colour and weight the host's emoji font chooses, so the page's own red and its 11 px type have no say: the rocket is blue-grey on macOS, the gem is cyan, the satellite antenna is beige, and none of them take `color`. | the header's six buttons, the 16-button toolbar, every dialog heading, the file browser's type icons, the loot list |
| The agent action bar is 16 flat buttons in one wrapping row | At 1440 px the row wraps to two lines and `agent.js` appends a 17th, "Automated Attack", with `margin-left:auto` — so the primary control of the whole interface lands wherever the wrap left room. The row offers no grouping, no explanation of what any button does, and no keyboard route to any of them. | `renderAgentView`, `.toolbar`, `agent.css` `.ai-btn` |

Nothing here is a defect in behaviour. It is a look that says less than the
software does, and the documentation's figures say it to every reader first.

## Intent

An operator should see one surface language: panes of darkened glass lying
over the raccoon wallpaper, lit by the project's red with the olive green of
the raccoon's beret as the second accent, their icons drawn in the same hand
and taking the same colour as the text beside them. And the sixteen things
they can do to a host should be four groups they can read, each entry saying
what it does and which key reaches it.

The layout does not move. That is the point: this is a re-skin, and anyone
who knows the interface must still know it.

## Goals

- The wallpaper is visible **through** every surface, as blurred, darkened
  glass; `/static/wallpaper.jpg` stays the background and stays the only
  image the page loads.
- Red stays the lead. The beret's olive green becomes the second accent and
  is used for one thing — the agent action groups and what they open — so it
  means something.
- Every emoji that acts as an **icon** becomes an inline SVG drawn in this
  repository, taking `currentColor`.
- The 16 agent actions become four group menus: **Files**, **Recon**,
  **Lateral**, **Beacon**. Every entry carries a one-line subtitle and a
  keyboard shortcut that works.
- Side panels and every overlay — beacon generator, profile editor and
  library, Burp import, loot vault, listeners, tunnel, settings, server log,
  command reference, the Impacket / NetExec / Responder / RelayKing / RDP
  dialogs, and the agent layer's cards — share the glass vocabulary.
- Labels stay English.

## Non-goals

- No change to any endpoint, any request, any poll, any task verb.
- No change to the token gate: same storage key, same prompt, same 401 path,
  same no-token-in-a-URL rule.
- No change to the existing keyboard flows: `Tab`, `Enter`, `Escape`,
  `ArrowUp`, `ArrowDown` in the command input, and `Enter` in the token
  prompt, behave exactly as they do today.
- No new dependency, no CDN, no asset that is not already in the repository.
- The 12 ad-hoc figures (`02b`, `02c`, `03`, `14_profile_verification`, `21`,
  `30`–`37`) are not re-shot in this round.

## Anti-goals

Things that would make this a failure even if it looked right:

- **Glass that cannot be read.** A terminal whose output competes with a
  photograph of fur is worse than a flat panel. Legibility wins over the
  effect every time: the reading surfaces (terminal, code blocks, log rows)
  get the *darkest* glass, not the lightest.
- **An icon set that is a web font or a sprite sheet fetched from anywhere.**
- **A shortcut that shadows typing.** A single letter that opens a panel
  while the operator is typing a command is a bug dressed as a feature.
- **A promise kept by loosening a test.** Where a test pinned the old
  markup, the pin moves to the property it was really protecting and says so
  in its own words.

## Constraints

- Everything is one Python string, `_OPERATOR_HTML` in
  `software/c2/server.py`: one inline `<style>`, ~70 lines of markup, ~6500
  lines of JavaScript. `software/c2/static/agent.css` and `agent.js` are
  loaded after it and inherit its `:root`.
- **Browser floor Safari 14.1.** No `:has()`, no container queries, no
  `aspect-ratio`; `backdrop-filter` only with `-webkit-backdrop-filter`
  beside it. Pinned by
  `test_operator_shell.TestTheGlyphAndTheView.test_no_css_newer_than_the_browser_floor_is_used_unprefixed`.
- **Every `var(--x)` read without a fallback must be declared in `:root`.**
  Pinned page-wide by
  `test_operator_shell.test_no_custom_property_is_read_without_being_defined`.
- `--mono`, `--sans`, `--surface`, `--bg`, `--red`, `--text`, `--text2`,
  `--border` keep their names: `agent.css` inherits them and a test forbids
  it from redefining them.
- `.opshell-card` keeps exactly one rule with that selector and keeps
  `background:var(--surface)`.
- `#content .toolbar` must exist whenever an agent is open, and must be a
  direct child of `.terminal-wrap`: `agent.js` appends its button to it
  (`:245`) and inserts the agent stream after it (`:667`).
- `.loot-item`, `.loot-panel`, `.pcard*`, `.fd-btn` are shared by several
  panels; a change to one is a change to all of them.
- No `onclick` attribute may be built by concatenating a beacon-reported
  value into a JavaScript string literal. Pinned by
  `test_file_browser_handlers`.
- `tools/storyboards/*.json` may be adapted; the capture must stay
  reproducible from a clean checkout.

## Approaches

Three ways to get glass over the wallpaper were considered against the
constraint that the layout must not move.

1. **Re-point the existing surface tokens and add the blur there.**
   `--surface` and `--surface2` already carry every pane's background; drop
   their alpha, add `backdrop-filter` to the rules that use them, and darken
   the body scrim to pay for the legibility the alpha costs. One token
   change reaches the header, the sidebar, the agent header, the toasts, the
   notification and settings panels, the token gate and the operator-shell
   card at once. Trades off: the rules that hard-code
   `background:rgba(0,0,0,0.6)` — the terminal, the side panel body, the
   agent stream — are not reached and must be edited individually; and every
   one of those is a *reading* surface that wants a different, darker glass
   anyway, so the edit is wanted rather than merely necessary.

2. **A new wrapper element per pane with the blur on the wrapper.**
   Keeps the existing backgrounds untouched and puts the effect in one new
   class. Trades off: it adds a DOM node inside `.main`, `.content` and
   `.terminal-wrap`, which is exactly where `agent.js` walks the tree by
   `parentNode ===` identity (`:668`) and where the resizer and the panel
   measure widths. A re-skin that moves the boxes `agent.js` reaches into is
   not a re-skin.

3. **One translucent overlay over the whole `#app` and flat panes on top.**
   Cheapest to draw and the only option that costs one composited layer
   instead of twenty. Trades off: it is not glass — the wallpaper would be
   uniformly veiled behind everything, so the panes would not read as
   separate surfaces and the gutters would look the same as the panes. It
   loses the one thing the brief asks for.

**Chosen: (1).** It is the only one that leaves the element tree exactly as
`agent.js`, the resizer and `opshellMeasure` found it, and the surfaces it
does not reach are the ones that wanted their own treatment.

For the icons, two ways:

1. **One inline `<svg>` sprite of `<symbol>`s at the top of `<body>`, and
   `<svg class="ico"><use href="#i-name"/></svg>` everywhere.** The static
   markup and the JavaScript-built markup reference the same drawing, so
   there is one copy of each path. A helper `ico(name)` returns that string
   for the script. Trades off: `<use>` needs `href` (Safari 12+, our floor
   is 14.1) and the symbols are in the DOM whether or not they are used
   (~6 KB).
2. **A JavaScript map of full SVG strings, inlined at every site.** No
   `<use>`, no sprite. Trades off: the static header, the token gate and the
   server-log drawer are plain markup with no script run — they would need
   their own copies, so each of those drawings exists twice and can drift.

**Chosen: (1).**

For the action bar, two ways:

1. **Four group buttons in the existing `.toolbar`, each opening an absolute
   menu below it.** Reuses the `.nxc-menu` pattern the page already has for
   Impacket and NetExec, keeps `.toolbar` exactly where `agent.js` looks for
   it, and leaves the "Automated Attack" button its `margin-left:auto` spot
   at the right.
2. **A tab strip above the terminal with the actions as a second row.**
   Shows everything at once with no click. Trades off: it costs a row of
   vertical space the terminal has, permanently, and it is a layout change —
   the brief says the layout stays.

**Chosen: (1).**

## The look

### Tokens

`:root` keeps every name it has and gains the glass and olive families.
Values are chosen, not invented:

| Token | Value | Where it comes from |
|---|---|---|
| `--surface` | `rgba(11,15,23,0.58)` | the old `rgba(10,14,22,0.94)` hue, with the alpha that lets the wallpaper through |
| `--raised` | `rgba(13,17,26,0.97)` | what floats above a pane; see *What the build found* for why it is nearly opaque |
| `--surface2` | `rgba(19,25,36,0.72)` | the raised tone, one step lighter and more opaque |
| `--sunken` | `rgba(4,6,11,0.72)` | the reading surfaces; replaces nine hard-coded `rgba(0,0,0,0.6)` |
| `--glass` | `saturate(135%) blur(16px)` | the pane blur, one declaration so every pane blurs alike |
| `--glass-strong` | `saturate(120%) blur(26px)` | overlay scrims, which sit over the whole page |
| `--olive` | `#87af6a` | the beret, sampled from `static/logo.gif` and `static/wallpaper.jpg`: the dominant beret tone is `#4a5a40`, i.e. `hsl(98,15%,32%)`; this is the same hue lifted to `hsl(95,30%,55%)`, where it can carry 11 px text on glass |
| `--olive-dim` | `#536f3e` | its border weight, `hsl(95,28%,34%)` |
| `--olive-deep` | `#4a5a40` | the beret exactly as measured, for fills |
| `--olive-glow` | `rgba(135,175,106,0.32)` | `--olive` as a glow |
| `--hair` | `rgba(255,255,255,0.07)` | the hairline every pane divides itself with |

`--bg2`, `--bg3`, `--dim`, `--font`, `--blue` keep their 2026-11-25 values
and their comment: they exist because the page read them undefined for
months.

### The wallpaper

`body` keeps `background-image:url('/static/wallpaper.jpg')`, `cover`,
`center`, `fixed`. The `body::after` scrim goes from `0.35→0.55` to
`0.58→0.80`: the panes are now translucent, so the darkening the panes used
to do themselves has to happen once, underneath. Measured by eye in the
browser against the terminal's own glass, which is the hardest surface to
read.

### The panes

Every pane is `background:<a surface token>` plus
`backdrop-filter:var(--glass)` and its `-webkit-` twin, a `1px solid
var(--border)` or `var(--hair)` edge, and the shadow it already had. Which
token each pane takes:

- `--surface` — header, sidebar, agent header, toasts, notification panel,
  settings panel, token-gate box, operator-shell card, server-log drawer,
  agent drawer.
- `--surface2` — the group menus, the Impacket and NetExec menus, the
  dialogs' raised rows, pills, the file browser's path bar.
- `--sunken` — the terminal, the side-panel body, code blocks, the beacon
  generator's output, the profile editor's text area, the agent stream, the
  operator shell's screen.
- Overlay scrims (`.loot-overlay`, `.c2pe-overlay`, `.c2pe-lib-overlay`,
  `.burp-overlay`, `#token-gate`) get `--glass-strong` and a flat
  `rgba(4,6,11,0.62)`, so the page behind a dialog is recognisably still
  there and unreadable, which is what a modal wants to say.

### The icons

One `<svg id="icon-sprite">` at the top of `<body>`, hidden by a zero box
rather than `display:none`, holding one `<symbol viewBox="0 0 24 24">` per
icon, each a hand-drawn stroke drawing: `stroke="currentColor"`,
`stroke-width="1.6"`, round caps and joins, no fills except where a fill is
the drawing (the recording dot). 63 symbols, named `i-<thing>`.

`.ico` sizes them: `width:1em;height:1em`, `vertical-align:-0.14em`,
`flex:none`. Sites that want them bigger set a `font-size` on the parent, as
the emoji sites already did.

`ico(name)` in the script returns
`'<svg class="ico" aria-hidden="true"><use href="#i-' + name + '"/></svg>'`,
and refuses a name the sprite does not carry — a typo that silently draws
nothing is the failure mode of a sprite, so it throws in the page's own
console instead.

What stays type and is **not** an icon, deliberately: the shell prompt
`&#10095;` in the input bar and `.t-cmd::before`, the box-drawing runs in
the command reference, the em dash, the `→` in prose, and the operator
shell's `>_` glyph, which the stylesheet already explains at length.

### The action groups

`.toolbar` holds four buttons. Each is `<button class="act-group"
data-act-group="<key>" onclick="showActionGroup('<key>', this)">` with its
icon, its label, and a chevron. The menu is `.act-menu`, built by
`showActionGroup`, appended to `.toolbar`, closed by a document click that
is not inside it — the same shape as `showNxcMenu`.

| Group | Icon | Entries (subtitle, shortcut) |
|---|---|---|
| **Files** | folder | Browse host — *walk the filesystem, download, send to loot* — `Alt+F`; Upload a file — *push a local file onto the host* — `Alt+U`; Download a path — *pull a file off the host by path* — `Alt+D` |
| **Recon** | radar | whoami — *the user the beacon process runs as* — `Alt+W`; id — *groups and privileges behind that user* — `Alt+I`; sysinfo — *kernel, architecture and release* — `Alt+S`; Processes — *the process list, security tooling flagged* — `Alt+P`; AV / EDR — *which endpoint defences are present* — `Alt+E`; Netstat — *connections and listening ports* — `Alt+N` |
| **Lateral** | nodes | Pivot map — *beacons, routes and discovered hosts as a graph* — `Alt+M`; Impacket — *secretsdump, psexec, wmiexec and the rest* — `Alt+K`; RDP / VNC — *open a desktop session on a discovered host* — `Alt+R` |
| **Beacon** | sliders | Beacon config — *sleep, jitter, profile and persistence* — `Alt+B`; Loot vault — *everything collected, per beacon* — `Alt+L`; Agent log — *this beacon's own task log* — `Alt+G`; Command reference — *every beacon verb, with its syntax* — `Alt+H` |

Three of the sixteen keep a quirk worth writing down:

- **Impacket** needs an anchor element, because `showImpacketMenu(btn)`
  positions its menu inside `btn.parentElement` and sets that element's
  `position`. The menu entry therefore closes the group menu and hands
  `showImpacketMenu` the group's own toolbar button, so the Impacket menu
  lands where it has always landed — under the toolbar — and the group
  menu's absolute positioning is never overwritten.
- **Upload** opens a file picker; **Download** opens a `prompt()`. Both are
  unchanged.
- **Command reference** was called *Help*. The label changes because
  `showHelp` opens the 26 beacon verbs and not help about the interface; the
  function name does not change.

Shortcuts are `Alt`-chords and nothing else, handled by one listener on
`document` that returns immediately unless `altKey` is set and `ctrlKey` and
`metaKey` are not. `Alt` is free: the page had no document-level key handler
at all before this, and every existing flow is a bare key inside an input.
The chord is `preventDefault`ed so macOS does not insert `ƒ` into the
command line. A shortcut does nothing when no agent is selected, exactly as
the button does.

### The agent layer

`agent.css` keeps its two accents (`--ai`, `--op`) and gains nothing: the
stream, the drawer and the cards take `--sunken`, `--surface` and the shared
`backdrop-filter`, and the toolbar button is restyled to sit beside the four
group buttons rather than among sixteen.

## What the tests pin

New promises, each in the file that already reads that part of the page:

- `test_c2_hardening` — the wallpaper is still linked and still the only
  image in the stylesheet; the token gate's markup, key and 401 path are
  byte-for-byte what they were.
- `test_operator_shell` — every `backdrop-filter` in the stylesheet has its
  `-webkit-` twin (widened from the `opshell`-only scope, which is the
  property it was really after); no `var(--x)` is read undefined (already
  page-wide); the browser floor fence stands.
- `test_c2_server` — one new case: every `<use href="#i-...">` in the page
  resolves to a `<symbol id>` in the sprite, and every symbol is used; no
  emoji code point remains in the page outside the documented type
  exceptions; every `onclick="name(` resolves to a function the page or
  `agent.js` defines (no orphaned handlers).
- `test_c2_server` — the four groups exist, carry 16 entries between them,
  every entry has a subtitle and a shortcut, every shortcut is unique, and
  every entry's action is one of the sixteen the flat toolbar had.
- `test_listeners` — its `&#128225;` pin moves to the property it names:
  the Listeners button sits between the generator and the loot button and
  draws the antenna icon.
- `test_capture_sequence` — the storyboards' `wait` selectors and the
  function names their `js` calls both exist in the page.

## Open calls the builder makes

- Exact stroke geometry of each of the icons, within the stated 24×24,
  1.6 stroke, round-cap house style.
- The order of the entries within a group, beyond the table above.
- Whether a pane takes `var(--border)` or `var(--hair)` for its edge.

## What the build found

Three things only the browser could say, each measured on 2026-12-01 at
1440×900 in the same headless Chrome the figures are shot with:

- **A blurred bar cannot hold a blurred menu.** An element with a
  `backdrop-filter` is a *backdrop root*: a descendant's own
  `backdrop-filter` then samples only what is painted behind it *inside*
  that root, which for a menu hanging below its bar is nothing at all. The
  first action-group menu, at `--surface2` inside the blurred action bar,
  had the terminal's `uname -a` output running straight through its rows.
  Hence a fourth tone, `--raised` at `0.97`, for what floats above a pane:
  the group menus, the Impacket and NetExec menus, the notification and
  settings dropdowns, the autocomplete and the pivot map's host card. Each
  keeps its border, radius and shadow, which is what says it is above and
  not behind.
- **`backdrop-filter` also makes the bar a stacking context**, so the
  menu's own `z-index` can no longer lift it out. `.terminal` blurs too and
  comes later in the DOM, so it covered the open menu completely — the
  group button lit up olive and nothing appeared under it. `.toolbar` now
  carries `z-index:30`.
- **The agent capture could not reach its own knock card**, and had not been
  able to since the phase ceiling became the chain's. `tools/capture_figures.sh`
  injected a `local / qwen2.5-coder` fallback so the service panel would have a
  chain to show; `config.phase_tier` takes the ceiling from the weakest link the
  chain can reach, and a `local` provider never reaches `full` on a model name
  alone, so every run was held to phase 4 and the scripted exploitation was never
  proposed. Reproduced on `main` at `2e228b1`, so it is not this round's doing.
  The link is out — the lever `phase_tier`'s own docstring names first — and the
  service-panel frame says what the panel shows instead of claiming a chain.
- **Four form fields in the beacon generator were white.** The dialog
  stylesheet named `input[type="text"]`, `input[type="password"]` and a
  bare `input`, so the generator's `type="number"` interval and jitter and
  its `<select>` proxy mode kept the browser's own light boxes — visible in
  `docs/screenshots/02_beacon_generator.png` as shot before this round. The
  selector now covers every field except the checkbox, the radio and the
  obfuscation-layers range, which draw their own control.
