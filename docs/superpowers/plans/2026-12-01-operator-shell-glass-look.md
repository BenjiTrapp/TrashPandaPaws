# The operator interface as darkened glass — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The operator interface is drawn as panes of darkened glass over the raccoon wallpaper, lit by red with the beret's olive as the second accent, its icons drawn in this repository, and its sixteen agent actions grouped into four readable menus — without changing anything it does.

**Architecture:** One Python string, `_OPERATOR_HTML` in `software/c2/server.py`: one inline `<style>`, ~70 lines of markup, ~6500 lines of JavaScript, plus `software/c2/static/agent.css` and `agent.js`, which are loaded after it and inherit its `:root`. The glass arrives by re-pointing the surface tokens every pane already reads and adding `backdrop-filter` to those rules — not by adding a wrapper element, because `agent.js` walks that tree by `parentNode ===` identity. The icons arrive as one inline `<svg>` sprite of `<symbol>`s at the top of `<body>`, referenced with `<use href="#i-NAME">` from the markup and through a new `ico(name)` helper from the script. The action groups replace the contents of `.toolbar`, never the element.

**Tech Stack:** Python 3.9 (`unittest`), vanilla JS in the served page, node for the page's behavioural tests, Chrome through `tools/capture_sequence.py` for the figures. Browser floor: Safari 14.1.

**Spec:** `docs/superpowers/specs/2026-12-01-operator-shell-glass-look-design.md`

## Global Constraints

- `#content .toolbar` exists whenever an agent is open and stays a **direct child** of `.terminal-wrap`: `agent.js:245` appends its button to it and `agent.js:667` inserts the agent stream after it by `parentNode ===`.
- Every `backdrop-filter` is written with `-webkit-backdrop-filter` beside it. No `:has()`, no container queries, no `aspect-ratio`.
- Every `var(--x)` read without a fallback is declared in `:root`.
- `--bg`, `--red`, `--text`, `--text2`, `--border`, `--mono`, `--sans`, `--surface` keep their names; `agent.css` may not redefine them.
- `.opshell-card` keeps exactly one rule and keeps `background:var(--surface)`.
- No `onclick` is built by concatenating a beacon-reported value into a JavaScript string literal.
- The token gate is untouched: same key, same prompt markup, same 401 path, no token in a URL.
- `handleInputKey` keeps exactly its five keys. New shortcuts are `Alt` chords on one `document` listener that returns unless `altKey && !ctrlKey && !metaKey`.
- Labels stay English.

## Review Focus

- **A pane that is translucent without being blurred** — unreadable over a photograph, and the half-done case a per-rule check catches and a token check does not. (Task 1)
- **A `<use>` of a symbol nobody defined** — draws nothing and reports nothing. Both directions are checked, plus `ico()`'s own console report. (Task 2)
- **macOS `Alt`** — with Alt held, `event.key` is the character the chord types (`Alt+F` → `ƒ`), not the letter. Both spellings are accepted and the chord is `preventDefault`ed. (Task 3)
- **`showImpacketMenu`'s anchor** — it writes `btn.parentElement.style.position`, so it must be handed the toolbar button and not a menu entry. (Task 3)
- **A storyboard step that no longer finds its selector** — reports as a 30-second timeout hours later, attributed to the step after the one that broke. (Task 5)

---

## File Structure

- `software/c2/server.py` — `:root`, `body::after`, and ~45 pane rules in the inline `<style>`; the icon sprite and the header/token-gate/drawer markup; `ico()`, `ACT_GROUPS`, `actGroupBar`, `actAnchor`, `actClose`, `showActionGroup`, `actRun`, the Alt listener, `pivotDrawGlobe`, `pivotDrawMask`; ~150 emoji sites.
- `software/c2/static/agent.css` — the stream, the drawer, the knock card and the form take the same tones and the same blur.
- `software/tests/test_operator_look.py` — **new.** The round's own promises: the wallpaper shows, the panes are glass, the olive is the beret's hue, the sprite resolves both ways, no emoji is left, four groups hold sixteen entries, the keyboard flows are unchanged, no handler is orphaned, the storyboards still find what they reach for.
- `software/tests/test_operator_shell.py` — the `-webkit-` fence widens from this view's rules to the sheet; the node harness gains `ico` and the sprite's ids; the `.fd-btn` pin moves.
- `software/tests/test_listeners.py`, `software/tests/test_tunnel_gui.py`, `software/tests/test_file_browser_handlers.py` — three readers that pinned the old spelling, moved to the property each was after.
- `tools/storyboards/c2_tour.json` — the terminal frame opens a group menu; the Impacket frame asks the page for its anchor.
- `docs/C2_DEMO.md` — the 14-button table becomes the four groups with their subtitles and keys.

## Tasks

- [x] **Task 1 — The glass.** `:root` gains `--surface`/`--surface2`/`--sunken`, `--glass`/`--glass-strong`, `--hair` and the olive family; `body::after` darkens to pay for the translucency; every pane, menu, dialog, drawer and scrim takes a tone and a blur. No rule paints `background:rgba(0,0,0,...)` any more. Tests: `TestTheWallpaperIsVisibleThroughThePanes`.
- [x] **Task 2 — The icons.** One sprite, 63 symbols, `ico()`, and every emoji site converted — including the two the pivot map painted onto a canvas, which become `pivotDrawGlobe` and `pivotDrawMask`. Tests: `TestTheIconsAreDrawnInThisRepository`.
- [x] **Task 3 — The action groups.** `ACT_GROUPS`, the bar, the menu, the Alt chords. Tests: `TestTheAgentActionsAreFourGroups`, `TestTheKeyboardFlowsAreUnchanged`.
- [x] **Task 4 — The handlers.** Nothing an `onclick` names may be missing. Tests: `TestNoHandlerInThePageIsOrphaned`.
- [x] **Task 5 — The capture.** The storyboard shows a group menu where it used to show a flat bar, and asks the page for the Impacket anchor. Tests: `TestTheStoryboardsStillFindWhatTheyReachFor`, then `tools/capture_figures.sh stills` through all 22 steps.
- [x] **Task 6 — The figures, after acceptance.** The 22 stills copied into `docs/screenshots/` (20 replaced, `14_profile_lint` and `22_rdp_vnc` new and now referenced from `C2_DEMO.md`), both GIFs re-rendered, the badge at 36 stills and 2 GIFs. The 14 hand-taken figures are byte-identical, checked by md5.
- [x] **Task 7 — The agent capture, which had stopped reaching its knock.** Not caused by this round: reproduced on `main` at `2e228b1`. `tools/capture_figures.sh` injected a `local / qwen2.5-coder` fallback so the service panel would have a chain to show, and `config.phase_tier` takes the phase ceiling from the weakest link — so the run was held to phase 4, `set_phase(5)` was refused and no approval row was ever written. The link is out, the service-panel frame says what the panel shows instead, and `test_operator_look` fences both. Nothing about the tier system changed.

## Verification

- `python3 -m unittest discover -s software/tests -t .` — the whole suite, green.
- `tools/capture_figures.sh stills` — 22 PNGs, no step timing out.
