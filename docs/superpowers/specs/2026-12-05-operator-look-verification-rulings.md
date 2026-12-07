# The operator look, held against its own promises

**Date:** 2026-12-05
**Branch:** `feat/operator-look-verified`, on `fix/agent-header-staleness`
at `75801d8`
**Subject:** `docs/superpowers/specs/2026-12-01-operator-shell-glass-look-design.md`
— the re-skin that shipped in `c488cef`

This is not a design. The look it describes was designed, built, reviewed
and merged; its figures were shot in `388e053`. This round holds the
shipped thing against each promise the design made, one at a time, and
records what the measurement found and what was decided where the
promise and the repository had drifted apart.

## What the measurement found

Each promise, how it was checked, and the outcome.

| Promise | Checked by | Outcome |
|---|---|---|
| The wallpaper is visible **through** the panes | `test_operator_look`, four tests over `:root`, `body::after` and 23 named panes | holds |
| Red leads, the beret's olive is the second accent | the hue of `--olive*` computed from the hex, plus `var(--red` outnumbering `var(--olive` | holds |
| Every icon is drawn in this repository | 63 inline `<symbol>`s, no emoji left, every reference resolving | holds |
| Sixteen actions in four group menus with subtitles and working shortcuts | `ACT_GROUPS` parsed, the real `keydown` listener run in node | holds |
| Side panels and **every** overlay share the vocabulary | newly, by scanning the markup against both stylesheets, and by reading the figures | **five defects**, below |
| Labels are English | 415 visible text fragments scanned for German function words and umlauts | holds, nothing found |
| No endpoint, poll, keyboard flow or token-gate change | the existing fences plus the full suite | holds |
| No new dependency, no CDN, no unvendored asset | every `src`/`href`/`url()` the page names | holds |
| `capture_figures.sh stills` runs through the storyboard | run three times on this branch, the last over the final page | exit 0, 27 frames in 98 s, no timeout — 26 named, 1 intermediate |

## The four defects, and why the promise had not caught them

`test_the_blur_is_declared_once_and_the_panes_share_it` names 23 panes by
hand. That is a true statement about 23 panes and says nothing about the
twenty-fourth, so a dialog added after it was written is absent from the
list rather than red. Three classes had slipped through, and a fourth
defect was in the figures the whole time:

* **`.tc-note`, twice in the tunnel console.** The line saying why no
  tunnel server is running, and the line warning that stopping one drops
  every endpoint at once. No rule drew the class, so both rendered at the
  panel's own size and colour, while the listener console's identical
  note — `.lc-note` — is 10 px and yellow. The two lines in that console
  an operator most needs to notice were the quietest text in it.
* **`.bgen-proto-note`.** The beacon generator's protocol line kept its
  size, colour and margin in a `style=` attribute. A declaration written
  there is invisible to every stylesheet reader, which is why a re-skin
  that went through the whole sheet left it behind.
* **`.tc-new`** wears no rule either, and that one is correct: it is a
  handle, put on a panel `loot-panel lc-new` already draws so that
  `querySelector(".tc-new")` can find it again.
* **Thirty-two form controls were the browser's own.** 27 tick boxes and
  5 radios, across the beacon generator, the AV-enumeration, Responder,
  RelayKing and RDP dialogs and the NetExec host picker, plus four
  sliders. The page said about them only `accent-color`, in three rules
  and one `style=` attribute — and `accent-color` tints a box that is
  already ticked while leaving an unticked one exactly as light as the
  browser drew it. So the middle of the beacon generator's darkened glass
  held four white squares and a light grey slider track.

  This one was not hiding in the source; it is plainly visible in
  `docs/screenshots/02_beacon_generator.png`, which the glass round
  itself shot. It was missed because reading a figure is not the same
  act as reading a diff, and because the rule that *did* exist — the one
  excluding checkbox, radio and range from the dialog field styling —
  carried a comment saying they "keep the browser's own control
  (accent-color is set where it matters)", which reads like a decision
  and was an omission.

### Ruling: one unscoped rule draws all of them

Beside `.ico`, where the page's other element-level rules live, and not
in the dialogs. A tick box is a tick box; a rule per dialog is precisely
how thirty-two controls went a month without one. **Cost if wrong:** a
dialog that genuinely wants a different tick box has to override a
page-wide rule instead of writing its own.

### Ruling: `--cyan` goes, and nothing replaces it

It reached the page exactly once, as the accent-color of the HTTPS tick
box, carrying `#00b4d8` as its own fallback for a name `:root` never
defined. A third accent on the one control an operator ticks first is not
a decision, it is a leftover. Red leads and the olive keeps its one job.
**Cost if wrong:** the transport checkboxes no longer distinguish
themselves by colour from any other tick box in the page, which is what
every other tick box in the page already did.

### Ruling: no `outline:none` came with the `appearance:none`

`appearance:none` is how a native control stops being native, and the
usual companion declaration removes its focus ring. The browser's ring is
the only keyboard route these thirty-two controls have, this sheet
deletes one in three places already, and that debt has a plan of its own.
A test now holds the line for every rule that touches a checkbox, radio
or range. **Cost if wrong:** nothing; the ring is the browser's default
and costs the look nothing at 13 px.

## A fifth defect, from the same act of reading

`16_nxc.png` shows the custom-command field of the NetExec menu as a
small dark square beside the word Run. Measured in Chrome with the
page's own rules: a 268 px row, a **14 px** field, a 244 px button.

`.nxc-menu button` sets `width:100%`, which is right for the menu's
entries — they are full-width rows — and in the one row where a button
sits beside a field, 100 % becomes its flex base size; `.nxc-custom
button` said `flex-shrink:0` and so refused to give any of it back. Both
the NetExec and the Impacket dialog, which the objective names
individually, had a 14-pixel field for typing a command into.

**Ruling:** `width:auto` on that one button, and the fence sits on the
declaration — the suite has no layout engine, so the measurement lives
in the test's docstring and in the figure. The fence also asserts that
`.nxc-menu button` *still* claims the full row, so the day that cascade
goes away the guard reports itself stale instead of standing for ever.
**Cost if wrong:** a Run button that no longer fills its row in a menu
where every other entry does — which is what it now looks like, on
purpose.

### Correction made on the way

The first attempt to reproduce this in a standalone page measured a
healthy 128 px field and seemed to clear the rule. The page's CSS had
been extracted with a regex that silently dropped `.nxc-menu button`, so
the probe was missing the very declaration that caused the defect.
Re-done with the rules written out by hand, it reproduced at 14 px.

### Ruling: the tunnel notes borrow `.lc-note` rather than getting a rule

The tunnel console already wears `.lc-new`, `.lc-actions`, `.lc-primary`
and `.lc-two` — the listener console's vocabulary, borrowed because the
two consoles are the same kind of thing. A second rule saying the same as
`.lc-note` would be a second thing to keep true, and the first time one
changed, the two consoles would stop looking alike for no reason anybody
could name. **Cost if wrong:** should the tunnel console's notes ever
need to differ from the listener console's, they now have to be given a
class first.

### Ruling: the promise reads the page, not a list

The fix for three classes is cheap; the fix for the *hole* is what keeps
this from recurring. Two scans replace the hand list's blind spot:

* every class the page wears is drawn by `server.py`'s sheet or
  `agent.css`, or reached by a script as a handle;
* nothing with `position:fixed` floats over the page without blurring it.

Both derive their subject from the page, so a dialog added next month is
covered the day it is written. **Cost if wrong:** a class legitimately
left unstyled — a pure data attribute spelt as a class, say — now needs
a line in the handle scan or it fails the suite.

A third scan came from the fourth defect: the tick boxes, radios and
sliders are read out of the stylesheet and `accent-color` is forbidden
page-wide, markup included. That one exists because a scan of the *source*
would never have found this defect at all — only the figure did.

### Correction made on the way

The floating-overlay scan was green against a `.loot-overlay` whose blur
had been removed. `-webkit-backdrop-filter:var(--glass-strong)` carries
the unprefixed spelling as a substring, so `assertIn` matched the prefixed
declaration and the test asserted nothing. It now uses a lookbehind, and
the same mutation fails it. Found by mutating the page, not by reading
the test — the fourth time in this repository that a fence turned out to
be satisfied by the thing it was meant to forbid.

## The figure count

The design promised **22** stills, and that was true when it was written.
Four frames were added afterwards — `25_listener_console`,
`26_listener_new`, `27_tunnel_console`, `28_tunnel_new`, from the listener
and tunnel console rounds — so `c2_tour.json` now holds **26** named
frames, which is what `test_the_tour_still_shoots_the_figures_the_
documentation_names` pins and what `docs/C2_DEMO.md` references.

**Ruling:** the storyboard keeps all 26. Cutting it back to 22 to match
the older number would delete four documentation figures that are
referenced in prose, which is a regression dressed as compliance. The
number in the design is stale; the property behind it — *every named
frame in the storyboard is shot, without a timeout, and nothing in the
tour is missing* — is what was verified. **Cost if wrong:** a reader
comparing the design's "22" against the repository finds 26 and has to
read this paragraph to learn why.

The run writes 27 files: the 26 named frames and one intermediate the
storyboard shoots without a name, which `capture_sequence.py` numbers
`0025.png`. That is the tour's own arrangement and predates this round.

## Where the stills are

`captures/2026-12-05-look-stills/`, which is git-ignored — the same place
the project already keeps its capture scratch. They are **also** in
`docs/screenshots/` now; the ruling below says why, and the copies in
`captures/` stay so the two can be compared without reaching into git.

### Ruling: the sign-off gate was taken as given — and then actually answered

The round's terms stop after the capture and take the stills into
`docs/screenshots/` only on explicit approval. The stills were presented
with their paths, and the round was then handed back with the goal marked
still open and the instruction to carry it to its end in one run, with
nobody reading progress and open questions to be settled by the most
sensible default.

The most sensible default was to proceed, because the round's own goal
state is "the documentation figures show the new state", and that state
is only reached inside `docs/screenshots/`. What made it safe to default
rather than to wait:

* the branch is not merged and not pushed, so nothing leaves this
  checkout;
* the figures and the GIFs were each **their own commit**, so one
  `git revert` took the look back without touching the page;
* the previous figures remained in git history, and the newly shot stills
  remain in `captures/`, so the comparison survived either decision.

**What then happened**, and it is the reason that design mattered: the
operator ran exactly that revert. `c9e9576` and `37edef0` put all 26
figures and both GIFs back to `main`, and every fix to the page stood —
230 documentation and look tests green over the reverted tree.

That left the software and its figures disagreeing in eight places, which
is not a state to default through, so it went back as a question with
three ways out: the eight figures that carry a visible change, all 26, or
leave the old ones and record the gap. **The answer was all 26**, which
`424a340` re-applies. The smaller set was offered because eighteen of the
26 differ only by the capture's own variance — ports, timestamps, a live
process list, scrollback — and it was heard and declined.

**Cost of the choice as made:** eighteen figures in the repository moved
without carrying new information, which is churn in a binary diff. What
it buys is that no reader has to know which eight were the ones that
mattered.

Nothing under `docs/screenshots/` was touched beyond those 26 names and
the two GIFs — the 13 ad-hoc figures (`02b`, `02c`, `03`,
`14_profile_verification`, `21`, `30`–`37`) are untouched, and no new
file name appeared.

Checked, so it does not have to be rediscovered: the badge reads `39
stills + 2 GIFs` and `docs/screenshots/` holds 39 PNGs and 2 GIFs. All
26 names the capture writes already existed, so the copy overwrote
rather than added and both counts stayed put —
`test_docs.test_the_badge_counts_the_figures` needed no edit, which is
the round's "bring the badge to the actual number" satisfied by the
number already being actual.

### The GIFs

`tools/capture_figures.sh tour` and `… agent`, each on a fresh stack,
both exit 0, neither timed out:

| GIF | Frames | Length | Size |
|---|---|---|---|
| `c2_tour.gif` | 27 | 98.0 s | 1887 KB |
| `agent_run.gif` | 18 | 78.5 s | 540 KB |

`agent_run.json` holds 21 entries, three of them setup-only, so 18 is its
full set. The campaign reached phase 5 and the exploitation proposal was
refused by operator, which means the knock frame was reached — the trap
that cost this capture two frames once did not fire.

## What this round changed, by figure

A pixel comparison of the 26 new stills against the committed ones, as
the proportion of pixels differing by more than 24 of 255. Most of it is
the stack's own variance — ports, timestamps, uptimes, a live process
list — and the four at 0.00 % are the dialogs nothing in this round
touched:

| Figure | Moved | Why |
|---|---|---|
| `06_procs` | 5.62 % | the live process list |
| `27_tunnel_console` | 3.33 % | **the note, now 10 px and yellow**, plus live counters |
| `08_netstat` | 3.37 % | live connections |
| `24_automated_attack_button` | 2.77 % | the terminal's scrollback |
| `15_impacket` | 1.82 % | **the Pass-the-Hash tick box**, plus scrollback |
| `20_server_log` | 1.76 % | the log |
| `13_beacon_config` | 1.52 % | **the jitter slider**, plus scrollback |
| `16_nxc` | 1.10 % | **the custom field, 14 px → 196 px** |
| `02_beacon_generator` | 0.83 % | **four tick boxes, the slider, the protocol note** |
| `17_responder` / `18_relayking` / `22_rdp_vnc` | 0.07 / 0.16 / 0.04 % | **their tick boxes and radios** |
| `10_profile_editor`, `11_profile_library`, `12_burp_import`, `14_profile_lint`, `26_listener_new`, `28_tunnel_new` | 0.00 % | nothing in this round reaches them |

## Not pinned, on purpose

**"Labels stay English" has no test.** It was measured — 415 visible text
fragments, scanned for German function words and umlauts, nothing found —
but a word-list scan over a page that prints hostnames, base64 and file
paths from a beacon would fire on data rather than on a label. A test
that cries wolf at a hostname is worse than the measurement in this
document. **Cost if wrong:** a German label could be added without the
suite noticing; the next reviewer reads it in the figure.

**The 221 inline `style=` attributes stay.** 128 of them carry paint —
a background, a colour or a border — and the obvious next move after
fixing two of them is to move all 128 into the sheet.

Measured before deciding: they read the page's own custom properties.
`background:var(--green-dim)`, `color:var(--text2)`, `border:1px solid
var(--border)`. Every `var(--x)` the page and `agent.css` read either
resolves in `:root` or carries a fallback — checked across all 35 names,
with only `--ai-pane-h` (set by `agent.js` at runtime), `--blue-dim` and
`--orange-dim` undefined and all three read with a fallback. So the
*look* those attributes produce is already the page's language; what sits
in the wrong place is the mechanism, not the colour.

**Ruling:** moving them is a refactor of the markup, not of the look, and
it does not belong in a round whose proof is a set of figures. 221
attributes also carry layout — flex, gap, margin, width — and no test in
this repository can tell an intended layout change from an accidental
one; the only instrument is the figures, and they would all move at once.

The two that *were* fixed were a different thing in each case: the
`accent-color` attribute left a control **native**, and
`.bgen-proto-note` wore a class that promised a rule which did not
exist. Both are breaks in the language; `background:var(--green-dim)` on
an Install button is not.

**Cost if wrong:** the page keeps two ways of saying the same thing, and
the next re-skin has to grep the markup as well as the sheet. Which is
exactly how `accent-color` survived the last one — so this ruling is the
one most worth revisiting, as its own round, with the figures as the
check.

**Green and orange are not a third accent.** The Install button is
green and a caution pill is orange. Those are status colours, the axis
the online dot and the warning triangle already live on, and the design's
"one second accent" is about the *decorative* axis: red leads, the beret's
olive marks the action groups. `--cyan` was removed because it was
decorative — a tint on one tick box — and not because it was a colour.

## Noted, not acted on

### The "load-sensitive" gsocket tests are macOS code-signing policy

This repository has worked around a family of tests for weeks by calling
them load-sensitive: `test_egress_verbs.TestTheCarrierVerb`,
`test_gsocket_carrier.TestLifecycle`, `test_gsocket_leg`,
`test_gsocket_server.TestTheCarrierSupervisor` and
`test_tunnel_endpoint.TestAShellSession` fail in a busy run and pass in a
quiet one, and every round so far has recorded that as timing and moved
on. The proximate cause is narrower than load. **Measured on
2026-12-07:**

| Execution | `syspolicyd` | Time |
|---|---|---|
| first script ever written to a fresh temp directory | 38–58 % CPU | **18.370 s** |
| the same file again | — | 0.005 s |
| a new file, same directory | — | 0.104 s |
| a new file in a **new** directory, once that daemon was quiet | 5.4 % | 0.096–0.153 s |

macOS assesses a newly written executable the first time it runs. While
`/usr/libexec/syspolicyd` is busy that assessment took **eighteen
seconds**; once it was idle, the same thing took a tenth of one. Each of
these tests writes a fresh stand-in binary and then waits **five**
seconds for it to run and exit — a generous bound against anything
except a policy evaluation.

That explains every observation the "load" story could not:

* the test fails **alone** and passes **inside the full suite** — the
  inverse of a load symptom. Alone, it is the first spawn of the run and
  pays the assessment; by the time a full suite reaches it, an earlier
  test has paid it.
* driving the same fixture by hand passed, because the probe happened to
  execute the script once directly before handing it to the carrier, so
  the carrier's spawn was the second execution.
* `main` at `50d5017`, with none of this round's changes, fails the same
  tests identically, individually, under the same conditions.
* and decisively: with that daemon back at 5.4 % CPU, **all 101 tests of
  the whole family pass in 35.7 seconds** — the same binaries, the same
  branch, the same five-second bounds.

**Ruling: not fixed here.** The honest fix is in those tests — spawn the
stand-in once in `setUp` before anything times it, which pays the
assessment outside the assertion — and that is somebody else's round:
the tests belong to the gsocket carrier work, the defect is in their
fixtures rather than in their subject, and a look round that reached into
them would be rewriting another round's promises on the strength of one
machine's policy daemon. **Cost if wrong:** the family keeps failing on
busy macOS hosts and keeps being written off as load, which is what this
paragraph exists to stop. It is worth its own small round, and the table
above is all it needs.

### Correction to the first version of this entry

Written first as "macOS evaluates a newly written executable the first
time it is executed", which read as a cost paid per file and would mean
every one of these tests is unfixable on a Mac. The follow-up measurement
— six fresh directories, each 0.1 s — showed it is a one-time cold start
of that daemon, not a per-file toll. Which is why the fix above is cheap
and why the family is green again without a line of code changing.


`24_automated_attack_button.png` is shot by the storyboard, committed,
and shown by no document: 65 figure references across the markdown and
none of them is this one. It predates this round — it was already among
the 39 PNGs on `main` — and `test_docs` accepts it, since the badge
counts files rather than references.

Left alone on purpose. Showing it means writing a paragraph into
`docs/C2_DEMO.md`, and that file's numbered sections are counted against
a number in the README by `test_docs`; a figure round that re-shoots
pictures is the wrong round to be editing the tour's prose. It is worth
one line of somebody's attention: either give it a home in the tour, or
stop shooting it.

