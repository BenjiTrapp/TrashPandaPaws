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
| Side panels and **every** overlay share the vocabulary | newly, by scanning the markup against both stylesheets | **three defects**, below |
| Labels are English | 415 visible text fragments scanned for German function words and umlauts | holds, nothing found |
| No endpoint, poll, keyboard flow or token-gate change | the existing fences plus the full suite | holds |
| No new dependency, no CDN, no unvendored asset | every `src`/`href`/`url()` the page names | holds |
| `capture_figures.sh stills` runs through the storyboard | run on this branch | see *The figure count* |

## The three defects, and why the promise had not caught them

`test_the_blur_is_declared_once_and_the_panes_share_it` names 23 panes by
hand. That is a true statement about 23 panes and says nothing about the
twenty-fourth, so a dialog added after it was written is absent from the
list rather than red. Three classes had slipped through:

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

## Not pinned, on purpose

**"Labels stay English" has no test.** It was measured — 415 visible text
fragments, scanned for German function words and umlauts, nothing found —
but a word-list scan over a page that prints hostnames, base64 and file
paths from a beacon would fire on data rather than on a label. A test
that cries wolf at a hostname is worse than the measurement in this
document. **Cost if wrong:** a German label could be added without the
suite noticing; the next reviewer reads it in the figure.
