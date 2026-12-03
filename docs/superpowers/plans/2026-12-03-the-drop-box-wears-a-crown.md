# The Drop-Box Wears a Crown — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mark the operator's own hardware implant in the tunnel console — a crown and gold text on its row and its card — on a fact the endpoint reports about itself rather than on a guess the server makes.

**Architecture:** `services/raccoon-tunnel.service` starts `software/c2/tunnel_standalone.py` and nothing else does; its own docstring says a drop-box that ran the other entry point would be a defect. So the drop-box is the one endpoint that knows it is one, at the moment it builds its HELLO. `TunnelEndpoint` gains a `standalone` flag that `tunnel_standalone.py` alone sets, and the HELLO's existing `features` list gains `"standalone"`. That list already reaches the channel, the endpoint row and `/api/server/tunnel` untouched (`tunnel/server.py:672-673`), so the server side needs no change at all — the whole of the rest is the page: a crown in the sprite, one gold accent in `:root`, and the two places an endpoint is drawn.

**Tech Stack:** Python 3.9 standard library; vanilla JS, the page's own SVG sprite and inline stylesheet in `_OPERATOR_HTML`; `unittest`.

**Spec:** none written. The operator asked for the tunnel console to show "only hardware implants", amended it to "the beacon explicitly highlighted, with a crown and in golden text", and then said "leg los" — opting out of the design conversation and the approval gate (2026-12-03). **The decisions that were mine are in "Decisions taken for the operator" below, and that section is the spec a reviewer should hold this against.**

## Global Constraints

- **No guessing about hardware.** The HELLO carries no architecture, no board model, no MAC, and nothing in `software/` reads `/proc/device-tree/model`. A detector built on `os` containing `-rpi`, or on `linked == false`, would crown a laptop whose beacon is merely late. The crown rests on the endpoint's own report and nothing else.
- **Colour is never the only carrier.** `listenerHealth` states the rule this page already follows: *"a colour an operator has to learn is a colour that says nothing at 3am."* The crown is an icon with a name, beside text, and the row keeps a readable sub-line.
- **Nothing is filtered or hidden.** The operator amended the request away from "only hardware implants": every endpoint keeps its row, and the sort stays theirs. No pinning either — the drop-box is an endpoint like the others.
- No new HELLO key, no new route, no new store. `features` exists, is already forwarded end to end, and an endpoint that sends nothing reads as "not known to be a drop-box" rather than as a claim.
- Labels in the interface stay **English**; comments and docs stay English. The operator writes German; the product does not.
- Python 3.9: no `X | Y` unions, no `match`.
- `${...}` in `_OPERATOR_HTML`'s static markup is literal text, not a call (pinned by `test_no_markup_carries_an_unevaluated_template`).
- Branch `feat/tunnel-crown`, off **`feat/tunnel-console`** and not off `main`: the console this draws in lives on that branch, which is open as PR #20 and unmerged. Commit per task, in the history's style. Whether this ends up folded into #20 or as a second, dependent pull request is the operator's call at the end, not an assumption here.

## Decisions taken for the operator

They said "leg los", so these were mine. Each is reversible and each is a sentence a reviewer can disagree with.

1. **The endpoint says so; the server never infers it.** `tunnel_standalone.py` is the drop-box's entry point by construction, so `TunnelEndpoint(config, standalone=True)` there and nowhere else. The alternative was `linked == false`, which is what the console can see today — and it is a *proxy* for "started from a unit with no beacon above it", not that fact: an endpoint whose beacon has not checked in yet, or whose `implant_id` does not match a fleet member, is unlinked too and would wear a crown it has not earned.
2. **It rides `features`, not a new HELLO key.** The list is already in the HELLO, already on the channel, already on the row and already in the route's answer. A new key would be four edits to carry one boolean. The cost: `features` has held capabilities (`shell`) and now holds one deployment fact, which is a small semantic mix stated here rather than discovered.
3. **The crown means the project's own word, not "hardware".** This codebase says *hardware implant* and *drop-box* throughout, and what the endpoint can honestly report is "I am the standalone endpoint, with no beacon above me". So the console's label is **drop-box**, and the title text says what that is. A laptop running `tunnel_standalone` would be crowned, and that is correct: it is then playing the drop-box's role.
4. **Gold is a third accent, declared like the second one was.** `--gold:#d4af37` and `--gold-dim`, with a comment in `:root` saying where it comes from and its one job — the discipline `--olive` was given. `--yellow:#ffcc00` is this page's warning colour and the server strip's missing-range band wears it; gold is darker and browner, and the crown carries an icon as well, so the distinction never rests on hue.
5. **Two places, not three.** The table row and the selected endpoint's card. **Not** the header pill: that pill is about the tunnel *server*, and a crown there would say the server is a drop-box, which it must never be.
6. **`demo_env --with-tunnel` passes `standalone=True`**, because it stands in for the drop-box — it runs an endpoint with no beacon above it, which is why its row already says `unlinked`. That is also what puts a crowned row in the figure.

## Review Focus

1. **An endpoint from an older image, which sends no `features` at all.** No crown, no gold, no empty space where a crown would be, and nothing that claims it is *not* a drop-box. → Task 2.
2. **A `features` list that is not a list of strings** — an endpoint, or something pretending to be one, sending `{"features": {"standalone": true}}` or `["standalone", 7]`. The row draws, the page does not throw, and nothing is crowned on a truthy object. → Task 1 and Task 2.
3. **A drop-box whose beacon later appears**, so the row is crowned *and* linked. Both are true and both show; the crown does not suppress the Fleet column and the endpoint controls still work. → Task 2.
4. **A disconnected drop-box.** The crown belongs to the identity, not to the connection, so it survives the endpoint going away — the row stays crowned and the state says `disconnected`. → Task 2.
5. **A hostile `features` entry**, since the list crosses the tunnel from whatever is at the far end: `["standalone<img src=x onerror=alert(1)>"]` reaches no attribute and no markup unescaped. → Task 2.

---

### Task 1: The drop-box announces itself

**Files:**
- Modify: `software/c2/beacon.py` — `TUNNEL_FEATURES` (`:1274`), `TunnelEndpoint.__init__` (`:5583`), `_hello` (`:5877-5886`)
- Modify: `software/c2/tunnel_standalone.py:88`
- Modify: `tools/demo_env.py:230`
- Test: `software/tests/test_tunnel_endpoint.py`; the moved fence at `:1022`

**Interfaces:**
- Produces:
  ```python
  TUNNEL_FEATURE_STANDALONE = "standalone"
  class TunnelEndpoint:
      def __init__(self, config: dict, standalone: bool = False)
      # self.standalone: bool
      # _hello()["features"] == list(TUNNEL_FEATURES) + ["standalone"]
      #                         when standalone, else list(TUNNEL_FEATURES)
  ```
  `tunnel_standalone.main()` builds `TunnelEndpoint(beacon_cfg, standalone=True)`. The generated artifact's bootstrap (`server.py:1601`) and the beacon's own tunnel child keep the default: they have a beacon above them.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheEndpointSaysWhichKindItIs(TunnelEndpointTestCase):
    def test_a_plain_endpoint_announces_only_its_capabilities(self):
        # ["shell"], unchanged: a build with a beacon above it is not a
        # drop-box and must not say it is.
    def test_a_standalone_endpoint_announces_itself(self):
        # "standalone" in the features of TunnelEndpoint(cfg, standalone=True)
    def test_the_flag_is_keyword_only_in_effect_and_defaults_off(self):
        # TunnelEndpoint(cfg).standalone is False -- every existing caller
    def test_the_standalone_unit_is_the_only_caller_that_sets_it(self):
        # source scan: `standalone=True` appears in tunnel_standalone.py
        # and tools/demo_env.py, and in no other non-test module. The
        # generated artifact's bootstrap in server.py must not.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_tunnel_endpoint -k SaysWhichKind -v`
Expected: FAIL — `TunnelEndpoint` takes no `standalone`.

- [ ] **Step 3: Implement the flag**

`TUNNEL_FEATURE_STANDALONE` beside `TUNNEL_FEATURES`. `__init__` stores `self.standalone = bool(standalone)`. `_hello` builds the list rather than copying the constant. Comment: why the drop-box is the only process that can answer this, and that `features` is an announcement an older endpoint simply omits.

- [ ] **Step 4: Move the fence at `test_tunnel_endpoint.py:1022`**

`assertEqual(endpoint._hello()["features"], ["shell"])` becomes two assertions — the plain endpoint's list unchanged, and the standalone one's. Keep `:1029`'s `assertNotIn("features", body)` for whatever it is about.

- [ ] **Step 5: Set it at the two call sites**

`tunnel_standalone.py:88` and `tools/demo_env.py:230`, each with one line saying why: the first is the drop-box's unit, the second stands in for it and has no beacon above it either.

- [ ] **Step 6: Run the tests**

Run: `python3 -m unittest software.tests.test_tunnel_endpoint software.tests.test_tunnel_gui software.tests.test_tunnel_console 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 7: Commit**

```bash
git add software/c2/beacon.py software/c2/tunnel_standalone.py tools/demo_env.py software/tests/test_tunnel_endpoint.py
git commit -m "feat(tunnel): the standalone endpoint says that it is one"
```

---

### Task 2: The crown, and the gold it is written in

**Files:**
- Modify: `software/c2/server.py` — the SVG sprite (beside `id="i-gem"`, `:7747`), `:root` (`:6095`), the `.tc-*` stylesheet block, `tunnelRowHtml`, `tunnelCard`
- Test: `software/tests/test_tunnel_console.py`

**Interfaces:**
- Consumes: `row.features`, already in `/api/server/tunnel`'s endpoint rows.
- Produces: `tunnelIsDropBox(row)` → bool; `#i-crown` in the sprite; `--gold` / `--gold-dim` in `:root`; `.tc-crown` and `tr.tc-royal` in the stylesheet.

- [ ] **Step 1: Write the failing fences**

```python
class TestTheDropBoxIsMarked(unittest.TestCase):
    def test_the_crown_rests_on_what_the_endpoint_said(self)
        # tunnelIsDropBox reads row.features and nothing else -- not
        # `linked`, not `os`, not `hostname`
    def test_nothing_infers_a_drop_box_from_the_kernel_or_the_link(self)
        # no "-rpi", no "raspberry", no "!row.linked" in the predicate
    def test_the_gold_is_declared_once_and_is_not_the_warning_colour(self)
        # --gold in :root, != --yellow's value, and the crown's rule
        # names --gold rather than a literal
    def test_the_crown_is_an_icon_with_a_name(self)
        # #i-crown exists in the sprite; the markup carries a title
    def test_the_header_pill_wears_no_crown(self)
        # Decision 5: a crowned server would be a lie about the server
```

- [ ] **Step 2: Write the failing node fences for the row builder**

Through `test_tunnel_console.py`'s existing `_ROW_FUNCTIONS` harness, with `tunnelIsDropBox` added to the list:

```python
def test_a_drop_box_row_is_crowned(self)
def test_an_ordinary_endpoint_row_is_not(self)
def test_an_endpoint_from_an_older_image_is_not_crowned(self)      # Focus 1
    # row without a `features` key at all
def test_features_that_are_not_a_list_crown_nothing(self)          # Focus 2
    # {"standalone": True} and ["standalone", 7]
def test_a_crowned_row_still_shows_its_fleet_agent(self)           # Focus 3
def test_a_disconnected_drop_box_keeps_its_crown(self)             # Focus 4
def test_a_hostile_feature_string_stays_text(self)                 # Focus 5
```

- [ ] **Step 3: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_tunnel_console -v`
Expected: FAIL.

- [ ] **Step 4: Add the crown and the gold**

`#i-crown` in the sprite, stroke-based at `stroke-width="1.6"` like its neighbours. `--gold:#d4af37;--gold-dim:#8a6f23` in `:root`, with the `--olive` comment's discipline: where the value comes from, and that its one job is the drop-box in the tunnel console. `.tc-crown{color:var(--gold)}` and `tr.tc-royal td:first-child strong{color:var(--gold)}`, plus a left border in `--gold-dim` so the row is marked without relying on hue.

- [ ] **Step 5: Draw it in the two places**

`tunnelIsDropBox(row)` — `Array.isArray(row.features) && row.features.indexOf("standalone") >= 0`, which answers false for a missing key and for a non-list. `tunnelRowHtml` adds `tc-royal` to the row's classes and the crown before the identity, with `title="drop-box — the endpoint itself, started from its own unit with no beacon above it"`. `tunnelCard` does the same in `.pcard-head`.

- [ ] **Step 6: Run the page suites**

Run: `python3 -m unittest software.tests.test_tunnel_console software.tests.test_tunnel_gui software.tests.test_operator_look 2>&1 | tail -4`
Expected: OK. `test_operator_look`'s icon and palette sweeps cover the new sprite entry and the new variable; if either refuses the addition, that rule is the one to read first.

- [ ] **Step 7: Commit**

```bash
git add software/c2/server.py software/tests/test_tunnel_console.py
git commit -m "feat(c2): the drop-box wears a crown in the tunnel console"
```

---

### Task 3: The documentation, and a figure with a crown in it

**Files:**
- Modify: `docs/TUNNEL.md` (*The shape of the console*, `:221-228`), `docs/C2_DEMO.md` (section 20)
- Modify: `docs/screenshots/27_tunnel_console.png`
- Test: `software/tests/test_docs.py`

- [ ] **Step 1: Write the failing documentation fences**

```python
def test_the_guide_says_what_the_crown_means(self)
    # "drop-box", "no beacon above it", and that the endpoint reports it
def test_the_guide_does_not_claim_hardware_detection(self)
    # absent: that the console detects a Raspberry Pi, an architecture
    # or a board -- it detects none of those and must not say it does
def test_the_guide_says_an_older_image_shows_no_crown(self)
def test_the_demo_shows_the_crowned_row(self)
```

- [ ] **Step 2: Write the prose**

One paragraph in each: what the crown marks, that the endpoint says so rather than the server guessing, and the one honest limitation — an endpoint from an image built before this shows no crown until the image is updated, because it announces nothing. `docs/TUNNEL.md`'s column table gains the crown in the **Endpoint** row.

- [ ] **Step 3: Re-shoot `27_tunnel_console`**

Run: `tools/capture_figures.sh stills`
The demo's endpoint is crowned from Task 1, so the existing frame shows it. Look at the still before copying it in — a crown that renders as a missing glyph, or gold that reads as the warning yellow beside the strip's band, is a figure to fix rather than to commit.

- [ ] **Step 4: Copy the still in, run the docs suite, commit**

Only `27_tunnel_console.png` needs replacing: nothing above the console changed, so the other stills are untouched. Confirm that with `cmp` rather than assuming it.

```bash
git add docs software/tests/test_docs.py
git commit -m "docs: what the crown in the tunnel console means"
```

---

### Task 4: The whole suite, a fresh reviewer, and the branch

- [ ] **Step 1: Run everything**

Run: `python3 -m unittest discover -s software/tests -t .`
Expected: OK. The load-sensitive family — `test_beacon_kill_command`, two in `test_tunnel_stager`, `test_agent_safety`'s linear-lookback timing, `test_tunnel_endpoint.TestAShellSession`, the gsocket spawn tests — passes in isolation; re-run any failure alone before calling it one.

- [ ] **Step 2: Live probe**

Bring the stack up with `--with-tunnel`, read the crowned row and its card, then confirm the other half by hand: build a `TunnelEndpoint` without the flag against the same server and check that its row is not crowned while the drop-box's still is.

- [ ] **Step 3: Whole-branch review by a fresh reviewer on the most capable model**

With this plan, its Decisions section and its Review Focus verbatim.

- [ ] **Step 4: Re-grade, one fix pass, each fix RED→GREEN, green suite**

- [ ] **Step 5: Finish the branch**

Use superpowers:finishing-a-development-branch. The operator authorised a push and a PR for the previous round and has not for this one, so the menu is presented rather than assumed — and because this branch sits on top of the unmerged `feat/tunnel-console`, the menu says plainly that the choice is between folding these commits into PR #20 and opening a second pull request that depends on it.
