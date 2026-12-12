# Five leftovers at the operator shell's own tool, closed out

**Date:** 2026-12-11
**Branch:** `fix/opshell-leftovers`, on `main` at `d3b205b`
**Subject:** the operator shell's device list and the suite's own output —
one noisy module, two defects in the poll's redraw, one test that held
nothing, and one hazard whose code was already right and whose premise
was never shown

Five items, deliberately different in kind, and the kind decides what
"closed" means for each. Two are defects in the page (a redraw that
destroys an open menu, and a put-back that cannot tell a pick from a
preselection). One is noise in the suite's own output. One is a test
that was a duplicate of its siblings and is now the only thing holding
two guards. One is a hazard whose fix shipped three weeks ago and whose
*premise* — that two hosts really can be handed the same fleet name —
nothing in the suite had ever performed.

## The five, and what each needed

| # | Site | State before this round | What it needed |
|---|---|---|---|
| 1 | `ShellFrontTestCase.setUp`, `test_tunnel_shell.py` | a fresh `KeyStore` per test, so `keys.py:299` said *no key store at …* 49 times in one module run — measured, beside `Ran 57 tests in 44.137s, OK` | the logger quietened for the module, the warning untouched |
| 2 | `opshellPoll`, the idle redraw | `body.innerHTML` every two seconds destroys the `<select>`; the **value** is put back, the **open menu** is not | the write held back while the operator is in the list |
| 3 | `opshellPoll`, the put-back | the list's value written back unconditionally, so a tab nobody touched held the designation it was drawn with against a strip naming the new one | put back only a value that differs from the last render's `state.target` |
| 4 | `test_the_placeholder_is_told_by_its_empty_value_not_its_label` | markup only, and every mutation it caught was caught by a sibling | reach the two readers that actually tell the placeholder by its value |
| 5 | `opshell_target()` and the register path | the id binding has been in the tree since `ba4249c`; every fleet in its tests is built by hand | the rewind performed, through `_assign_name` and `/r` |

## 1. The suite's output, and why a warning stays

`KeyStore` says *no key store at …, so a new static keypair was minted*
at WARNING on a first start, and it is right to. It is the only
diagnostic a deployment gets when the file holding the static private key
and every build's PSK has gone missing; the other symptom is a panel
reporting "0 builds registered" while endpoints fail to authenticate for
reasons nothing on either side explains. `test_tunnel_keys` holds both
halves: the line is said on a mint, and **not** said again on a reopen.

What was wrong is reading it 49 times in one module's output. A warning
repeated that often is a warning nobody reads, and the next real one
arrives into the same noise. `raccoon.tunnel.keys` is lifted to ERROR for
the duration of each test and put back by `addCleanup` — the shape
`test_listeners` already uses for werkzeug's request log — and it is
raised *before* the store is minted, or the line is already out.

Nothing in `keys.py` was touched.

## 2. An open menu is not a value

With nothing attached the poll rewrites `#opshell-body` every two
seconds. The operator's pick survives that, because it is put back
explicitly. The **open list** does not: a browser shuts a `<select>`'s
dropped-down list the moment the element is destroyed, so the list fell
back to the state before it was opened while `opshellOpen` went on acting
on a device that list had been showing.

**A browser has no API that says whether a list is dropped down.** What it
does say is which element has focus, and a dropped-down list is always on
the focused element, so `document.activeElement === #opshell-agent` is
the nearest thing to "the menu is open" this page can read. It is a
superset — a list merely focused also suppresses — and that is taken as
correct rather than tolerated: the arrow keys change the value of a
focused list, and a redraw under that loses the same thing. It is also
the argument the dock's guard twenty lines above already makes about its
own two buttons, where a write sends focus back to `<body>`.

**Only the write is held back.** The fetch and the `setTimeout` at the end
of `opshellPoll` are the claim's heartbeat — a poll that stops asking
stops holding the channel, which has twice been an outage — so the tick
still runs, still beats, and still redraws the card's title and the
parked label. The guard is spelled as a condition on the redraw branch
rather than an early `return` for exactly that reason: a second copy of
the reschedule line is a second place for it to be deleted.

**One exception, and it outranks the menu.** A live session this page
holds is drawn whatever has focus. `#opshell-term` enters the page only
through that write, so a body held back would leave `opshellAttach` with
nowhere to draw: the operator reading the picker over a root shell that
is up on the device, with this very poll holding the claim alive. That is
the shape of the anti-goal this feature exists for.

**And the `dispose()` in the held-back branch cannot strand a terminal**,
which is the question a reviewer should not have to re-derive: that
dispose is the fix for a terminal left non-null over a node that no
longer exists, and it broke three things when it was missing — the End
button's refusal went into a detached terminal, a refusal that arrived
while the card was parked was gone within two seconds, and every
open-end-open cycle leaked an xterm.

It cannot be stranded because `opshellTerm` is set in one place,
`opshellAttach`, which needs `#opshell-term`; that node is only in the
live markup, which carries no picker. **A picker in the page therefore
means a redraw has already run, and that redraw disposed.**
`opshellEndSession` clears `opshellAttached` while the live markup is
still up, so the first tick after a session ends finds no
`#opshell-agent`, suppresses nothing, and disposes. A render that drew a
picker beside a terminal would break that, and the comment beside the
guard says so.

The reachable half of that argument is a test, not prose:
`test_a_session_that_ended_still_has_its_terminal_disposed` puts the view
in the state `opshellEndSession` leaves — no session, not attached, the
terminal still to be taken down, the live markup still up — with the
operator's focus on the terminal itself. It discriminates: the guard
written as *hold the write back while anything has focus*, a plausible
generalisation, passes every other test in this file and fails that one,
and nothing else in the module catches it. The complement is held five
times over: a guard that ignores focus and holds the write back whenever
a list exists fails `..._redraws_again_once_the_menu_is_shut`, both
put-back tests and the two remnant tests.

## 3. A pick, and the markup's own selection

The put-back read the list and wrote its value back. A value is a value:
it could not tell a device the operator had just picked from the one the
markup had selected for them, which is `state.target`. So a tab nobody
had touched held its drawn designation on every tick — while the strip
two lines above, drawn fresh from the same state, named the one another
tab had since made. One view naming two devices, with Open acting on the
list: a narrow return of the contradiction the pick's own fix was written
against.

The difference between a pick and a preselection is that a value still
equal to what the last render selected was put there by that render and
nobody chose it. `opshellDrawnTarget` records that value and the
put-back now asks for a value that differs from it.

Two details that are decisions:

* It is written **beside the write it describes**, not once per tick, so a
  tick whose redraw item 2 suppressed leaves it naming what is actually
  still in the page.
* `""` rather than `null` for "nothing designated", because that is what
  the list's value is when the placeholder is the selected option, and
  the two are compared.

What did not change: a pick still outlives every tick, including ticks
carrying a new designation, and a value that has left the fleet is still
not put back. Both are pinned by tests that were green before and after.

## 4. A test that held nothing, and the two guards that now hold it

Asked of the whole 431-test module, one mutation at a time:

| Mutation in `opshellPicker` | Who caught it |
|---|---|
| the placeholder suppressed whenever the fleet is non-empty | the placeholder test **and** `..._a_fleet_with_no_designation_offers_nothing_to_open` **and** `..._a_designation_that_left_the_fleet_offers_nothing_to_open` |
| every option written with `value=""` | the placeholder test **and** `..._a_designation_in_the_fleet_is_selected_and_gets_no_placeholder` **and** both put-back tests |
| the placeholder's label changed | not the placeholder test at all — `..._a_fleet_with_no_designation...`, which asserts the whole element |
| the placeholder suppressed when a fleet entry carries its label | the placeholder test, alone |

Only the last is unique to it, and it is a label comparison written into
a function that has none: a mutation that has to be invented to match the
test's name. **As markup, the test was a duplicate**, and this document
says so rather than dressing that last row up as a kill.

The property the name claims lives on the reading side. Two places tell
*nothing chosen* from *a device*, and both do it by the emptiness of the
value: `opshellOpen`'s `if(pick && !agent)` and the put-back's `picked &&`.
Either could have been spelled with the label an operator can see, and
**both spellings survived the whole module**:

| Mutation | Before | After |
|---|---|---|
| `opshellOpen`: `if(pick && (!agent \|\| agent === "choose a device"))` | SURVIVED | the placeholder test, alone |
| `opshellPoll`: `picked !== "choose a device" && picked !== opshellDrawnTarget` | SURVIVED | the placeholder test, alone |

Both halves of that table are `tools/mutation_check.py` runs over
`software.tests.test_operator_shell`: against this branch's test file
(436 tests) `2 caught`, and against `d3b205b`'s (426 tests)
`0 caught, 2 survived`, with the baseline green before and after each.

The test keeps its markup assertions and now also picks that device, lets
a tick go by, and presses Open: the pick is still there and the request
body is `{"agent":"choose a device"}` with no refusal shown. No page code
changed for this item.

Why the input is reachable at all is in the test: fleet names come from
`_assign_name` as `raccoon-<word>`, so only a hand-edited `state.json`
puts this one in `agents` — which is the reason to weigh the value rather
than the words.

## 5. The rewind, performed

**The code was already right.** `ba4249c` (2026-11-26) put the implant id
in `opshell-target.json` and made `opshell_target()` resolve through it:
the device's current name, or `None` when the name on file is held by
another device. Nothing in `software/c2/` was changed for this item, and
this document records it as *evidenced*, not *fixed* — a fix written over
working code costs a round and buys nothing.

**What was missing was the premise.** `TestADesignationFollowsTheDevice`
builds every fleet by hand. That holds the resolver against each shape it
can be handed and takes on trust the thing that makes the shape possible:
that two different hosts really can be given the same fleet name. It is
three facts about `server.py` with no coincidence in them —
`_name_counter` is a module global read out of `state.json`;
`_save_state` runs on the scan and the result paths and **not** on the
register path; `_assign_name` answers
`AGENT_NAMES[_name_counter % len(AGENT_NAMES)]` — and nothing in the suite
had ever put them together.

`TestTheNameCounterRewinds` performs it. Both hosts arrive through the
real register route, and the counter and the fleet come back out of
`state.json` as a fresh process would read them:

| Test | What it holds |
|---|---|
| `test_the_counter_rewinds_and_hands_the_name_to_the_next_host` | the premise: after the restart the counter is 0 again, the fleet is empty, and host B is handed host A's name with host B's id |
| `test_the_reused_name_is_not_in_the_fleet_as_far_as_the_designation_goes` | the reused name is in `candidates` and `target` is `null`: *the name is in the fleet* and *the designation is that device* are different questions |
| `test_the_placeholder_is_what_the_operator_gets_after_a_rewind` | `/open` with no name is the placeholder's own 400 and queues nothing; and the picker, drawn by the page's own `opshellPicker` from the state the route answered, carries the placeholder with nothing selected and the reused name as an ordinary option |
| `test_the_same_host_registering_first_keeps_its_designation` | the same rewind, the other order: the id matches, `target` is the name, `/open` answers 200, and the markup marks it `selected` with no placeholder — a matching designation behaves exactly as before |
| `test_the_designation_follows_its_host_to_the_name_it_gets_instead` | host B first and host A second: the designation follows its device to the name it is given instead |

**What is modelled and what is not**, said out loud because a test that
claims a restart ought to name the limits of the one it performs. The
module's state — `agents`, `task_queues`, `history`, `_name_counter` — is
cleared and re-read from `state.json`, and both registrations go through
`/r` with the beacon's own envelope. The Flask app object is reused, so
the claim store is the same one. That is what a restart gets anyway:
`Claims.open` saves the ownership record *before* it answers, so
`opshell-owned.json` survives a restart that `state.json` did not.

`_picker_markup` is what lets one test span both halves. The picker is a
string builder over `esc`, so drawing a route's own answer with the
view's own function needs no DOM and none of `_NODE_ENV`; `js_function`
moved to a module-level `_js_function` so a helper outside a test case
can read the page too. Otherwise the two halves of this feature are only
ever checked apart — the routes against their JSON, the view against
states written by hand — which is exactly where "what the operator is
shown after the counter rewound" falls between them.

## The figure

`docs/screenshots/37_operator_shell_window.png` was captured on
2026-11-23 (`9dbf451`). `16c490a`, three days later, gave the picker its
placeholder. The figure therefore showed `raccoon-bandit` in the closed
device list beside a strip reading *no device chosen* — a picture of the
same contradiction item 3 is about, which is the one case a new recording
is for. Re-captured by that commit's own procedure at the same 1440x900
and scale 2 (`tools/demo_env.py` for a real server and a real beacon from
this host, `tools/capture_gui.py` driving headless Chrome over the
DevTools Protocol, `--hide #toast-container` because two toasts sat over
the card's window controls). The caption in `docs/TUNNEL.md` is unchanged
and still true; the still count the README badge carries is unchanged.

## Evidence

* **Each item falls before its change and holds after**, measured rather
  than asserted:
  * **1** — `python3 -m unittest software.tests.test_tunnel_shell -v`:
    `Ran 57 tests in 37.935s, OK`, and `grep -c "no key store"` over that
    output answers **0** where it answered **49**. `test_tunnel_keys`: 50
    tests, OK, so the warning is still said and still held.
  * **2** — `test_the_poll_does_not_redraw_under_an_open_menu` failed
    with `1 != 0 : the poll rewrote the body under an open menu`, and
    `test_the_poll_redraws_again_once_the_menu_is_shut` on the held tick
    already carrying the new state.
    `test_a_live_session_is_drawn_even_under_an_open_menu` was green
    before and after, so the guard cannot grow over the exception.
  * **3** — `test_a_designation_made_in_another_tab_is_not_held_off_by_the_markup`
    failed with `'parrot' != 'badger' : the tick held the designation it
    was drawn with`. `test_a_pick_outlives_a_designation_made_in_another_tab`
    was green before and after.
  * **4** — the two tables in § 4, each mutation applied on its own with
    the module re-run.
  * **5** — `opshell_target()` reverted to resolving by name only (the
    state before `ba4249c`) fails the three rewind tests above beside
    seven of the hand-built ones; a mismatched id keeping the name
    (`return named or None`) fails two of the rewind tests beside five
    hand-built ones. The premise test and the matching-designation test
    stay green under both, which is what they are for.
* **Mutation, ten of them, through the repository's own instrument.**
  `python3 tools/mutation_check.py software/c2/server.py
  software.tests.test_operator_shell <spec>` — `baseline green`, every
  one `caught`, `0 survived, 0 patterns missing, 0 with no verdict`,
  `baseline still green`. Eight in one spec over the finished tree and
  two more for the guard's own shape:

  | Mutation | Verdict |
  |---|---|
  | 2 — the idle redraw ignores an open menu | caught |
  | 2b — the guard holds the write back while **anything** has focus | caught, by `..._a_session_that_ended_still_has_its_terminal_disposed` alone |
  | 2c — the guard ignores focus and holds the write back whenever a list exists | caught, five times over |
  | 3 — the put-back writes the list's value back whatever it is | caught |
  | 4a — `opshellOpen` also refuses the placeholder's label | caught |
  | 4b — the put-back skips a pick that reads like the placeholder | caught |
  | 4c — the picker suppresses the placeholder when the fleet carries its label | caught |
  | 4d — the picker suppresses the placeholder for any non-empty fleet | caught |
  | 5a — `opshell_target()` resolves by name only | caught |
  | 5b — a mismatched id keeps the name instead of counting as not in the fleet | caught |

* **Unit, locally, Python 3.9.6.** The whole suite,
  `python3 -m unittest discover -s software/tests -t . -v` — **6345
  tests, OK, 3 skipped**, run against this branch's tip rather than an
  earlier tree. 6334 before this round, +11 for its tests. Each of the
  three skips is a property of this host and none is new: no `setsid(1)`,
  and twice no bash-completion.
* **`test_status_quo` green**, inside that run and again on its own — 19
  tests, OK — including the four pre-existing suites it re-runs in one
  process, which is where a round's interference between modules shows.
* **Linux CI is the authoritative run**, for the reason `ci.yml` gives
  about itself: two of four defects in an earlier round could not surface
  on macOS at all. Both jobs green on every push, with **nothing
  skipped** on that host:

  | Run | Commit | suite (python 3.9, linux) | end-to-end lab (docker, linux) |
  |---|---|---|---|
  | 48828308596 | `2ae4db3` | 14m16s, 6344 OK | 3m30s |
  | 48832202285 | `13e4e91` | 15m21s, 6344 OK | 3m30s |
  | 48835543057 | `7cc0e4d` | 15m39s, 6344 OK | 3m33s |
  | 48838939505 | `c3ab332` | 14m08s, 6344 OK | 3m27s |
  | 48847527030 | `ebd0416`, the last commit carrying anything but prose | 16m04s, **6345 OK** | 3m36s |

  The three skips the local run reports are zero there, which is the
  measurement that made this job authoritative in the first place. The run
  for the commit carrying this table is named in the branch's merge
  message, because a table cannot name the run of the commit that adds
  it.
* **Eleven tests added, none removed**, and the placeholder test rewritten
  in place.
* **No new dependency.** Neither requirements file is touched, and the
  promises this round was not allowed to spend were measured rather than
  assumed, counted in `server.py` at `d3b205b` and at the branch tip:

  | Counted | Before | After |
  |---|---|---|
  | `@app.route` | 51 | 51 |
  | `@require_auth` | 44 | 44 |
  | `setTimeout(opshellPoll, 2000)` — the claim's heartbeat, both call sites | 2 | 2 |
  | `opshell_target(` call sites | 7 | 7 |
  | `logger.warning(` | 26 | 26 |

  `software/c2/tunnel/keys.py` has no diff at all, so the warning item 1
  is about is untouched where it stands. The whole branch is four files:
  `server.py`, two test modules, and one replaced figure, beside this
  document.

## What this round leaves open

* **"The menu is open" is read as "the list has focus."** No browser at
  this page's baseline reports a dropped-down `<select>`, so the
  substitute is a superset: a list focused from the keyboard and not
  dropped down also holds the redraw. The cost is that the idle body
  waits while focus rests in the list — the title, the parked label and
  the heartbeat do not — and the benefit is that the keyboard case is
  covered by the same line. Measuring the real one needs a browser that
  tells the page, and none does.
* **Nothing holds item 1 against a future edit.** The quiet is a measured
  module run, not an assertion: deleting the two lines in `setUp` brings
  the 49 lines back and the suite stays green. A test for it means
  running the module in a subprocess and reading its stderr, about 40
  seconds for a property that a reader of `setUp` can see, and that trade
  was not taken.
* **The same noise is elsewhere, and was left there.** A whole-suite run
  still carries **233** `no key store` lines, from ten other modules that
  mint a store per test: `test_tunnel_endpoint` 107, `test_tunnel_console`
  94, `test_tunnel_server` 61, `test_tunnel_keys` 50 — which is the module
  that *asserts* the line and needs it — `test_tunnel_bundle` 40,
  `test_tunnel_config` 38, `test_tunnel_protocol` 35, `test_tunnel_socks`
  31, `test_tunnel_stager` 25, `test_tunnel_spawn` 23. The round's item
  named one module and one measurement, and nine `setUp`s in files this
  round otherwise does not touch is a different change with a different
  review. The argument for quietening them is the same one; the decision
  is the operator's.
* **The register path still does not save the counter.** This round binds
  the *designation* to the device, which is what stops the view opening
  onto the wrong host; the rewind itself is intact, and every other
  consumer of a fleet name across a restart that no save recorded is
  outside this round. `_TUNNEL_IDENTITY_BYTES` already carries that
  reasoning for the tunnel identity, which is why it is six random bytes
  and not a name.
* **`tools/capture_gui.py`'s docstring is wrong about the token** — it
  says the server injects the operator token into the page it serves, and
  the token lives in this tab's `sessionStorage` with the page asking for
  it, which is why the first capture attempt photographed the token gate.
  The storyboards in `tools/storyboards/` already set `raccoon_token`
  themselves. Left: it is a tool's prose, not the product's, and not this
  round's subject.
