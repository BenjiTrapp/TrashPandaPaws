# The eye also arranges the windows

**Date:** 2026-12-08
**Branch:** `feat/operator-look-verified`, on top of the Goals tab, the
canvas citing, the region split and the View chooser (all uncommitted at
the time of writing).
**Status:** designed in conversation, **not built**

## Why

The View chooser answers *what is on the surface* and *of which
campaign*. The operator asked for a third thing in the same place: *how
the windows sit* — the plain beacon console, the AI surface, and the
arrangement of the two — each with a preview. Two drag affordances were
also asked for and agreed:

- **A** — the existing handles made visible and whole.
- **B** — the two stacked regions swapped by dragging.

Chosen on the mockup of 2026-12-08: **all five tiles**, including
side-by-side, and the choice **remembered permanently**.

## What exists already

| Thing | Where | State |
|---|---|---|
| `.ai-grip`, drags the pane/console split | `agent.js:dragGrip`, `agent.css` | works, 7px, transparent until hover — and **clamped to `window.innerHeight * 0.6` while the new default is 66% of the region, so it can only make the pane smaller than its default.** A defect introduced with the region split. |
| `.resizer`, drags the terminal/side-panel split | `server.py` | works, 6px, transparent until hover |
| `.ai-pane` above `.terminal-split` in the flex column `.terminal-wrap` | `agent.js:mountPane` | this is why the four stacked tiles are cheap |
| `.terminal-split`, a flex row of `.terminal-left`, `.resizer`, `.side-panel` | `server.py` markup | this is why side-by-side is not |

## The five tiles

| Tile | What it sets | Cost |
|---|---|---|
| AI over console | the shipped arrangement: pane 66%, console the rest | the default |
| Console over AI | the same two rows, order swapped | one flag, two CSS orders — this is **B** |
| Console only | the pane hidden, the console whole | already built as `A.paneHidden` |
| AI only | the console collapsed to its prompt | `.ai-pane-collapsed` exists in the other direction |
| **Side by side** | the AI surface *inside* `.terminal-split`, beside the terminal | **markup in `server.py`**, and the question below |

## The open question side-by-side raises

`.terminal-split` holds the terminal and **one** side-panel slot, and
every feature shares that slot: Files, Recon, Procs, Netstat, the pivot
map, the listener and tunnel consoles, the agent's own status panel. If
the AI surface moves into that row, three things are possible and the
operator has to choose:

1. The AI surface takes the side panel's place, and opening Files closes
   it. Cheapest, and it makes the two mutually exclusive.
2. A third column: terminal, AI surface, side panel. Three columns on a
   1400px window is about 450px each, which is narrower than the canvas
   wants and narrower than the pivot map was built for.
3. The AI surface replaces the **terminal** instead, and the console
   moves to the row below. Then side-by-side is really
   "AI beside the beacon panel, console underneath".

Nothing here picks one. It is the first thing to settle before the tile
is built.

## Persistence

`localStorage`, chosen. Note what that means and what it must not do:
the operator token lives in `sessionStorage` and is deliberately per-tab.
A layout key in `localStorage` is fine — it is a preference, not a
credential — and it must carry nothing else. One key, one string, no
object that could grow.

## Also agreed, and not built

- The `dragGrip` clamp follows the new default rather than
  `window.innerHeight * 0.6`.
- Both handles get a visible resting state, not only a hover one.

## Carried over, unfinished at the time of writing

- Documentation for the eye and the pane toggle.
- Figure 42 re-shot: it does not show the `View` button.
- The full suite has not run since the eye was added.
- The operator's *Enter* question on the scope tag field, with the
  recommendation recorded in the conversation of 2026-12-08: the typed
  range counts, `formProblem` checks it, `unleashSummary` shows it, the
  placeholder says Enter adds, and `excluded:` is always named — even as
  "none".
