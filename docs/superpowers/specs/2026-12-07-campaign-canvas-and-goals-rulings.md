# The campaign canvas and the operator's goals, held against their own promises

**Date:** 2026-12-07
**Branch:** `feat/operator-look-verified`, nine commits from `ee106c2`
**Subject:** `docs/superpowers/specs/2026-12-07-campaign-canvas-and-goals-design.md`
and the plan that argued it,
`docs/superpowers/plans/2026-12-07-campaign-canvas-and-goals.md`

This is not a design. The canvas and the goals were designed, planned and
built in nine commits; figure 42 was shot from a real run. This round
holds the built thing against each promise the design made, one at a
time, and records what the measurement found, what was decided where the
promise and the store had drifted apart, and what was fixed.

The review was done by a reader who did not write the code, on the most
capable model available, read-only on this checkout, with the spec, the
plan, the nine commits and the implementer's own ledger of rulings in
front of it. It ran the suite, wrote its own hostile fixtures, drove
`agent.js` under `node`, and read figure 42.

## What the measurement found

Each promise, how it was checked, and the outcome.

| Promise | Checked by | Outcome |
|---|---|---|
| The two tables appear in a store written before them; a new table needs no `_ADDED_COLUMNS` entry | `test_agent_goals`, the DDL read against the spec's lines 164-198 | holds — verbatim, comments included |
| `state` is a closed list, enforced by the column | `queries.update_goal(conn, gid, state="partially")` → refused, state still `open`, no transaction left open | holds |
| No foreign key on `goal_citations.ref_id`; the reader resolves it and reports a missing row as missing | the cited finding deleted, then the cited run; `citation_row` joins `runs`, so both read `present: False`, `label: None`, `kind` kept | holds |
| A citation whose row is gone is never dropped and never counted as present (Review Focus 2) | `test_a_citation_whose_row_is_gone_still_gets_an_edge` plus an independent probe; the count equals the edges, a stub is drawn, `citation-row` is in `gaps` | holds |
| `set_by` records that a person decided, and is not writable through the API | `POST /goals/<id>` with `{"set_by": "robot"}` → 400 naming the three fields; with a state beside it → 200 and `set_by` still `operator` | holds |
| Both a run goal and an engagement goal are drawn on one run's canvas | `test_both_a_run_goal_and_an_engagement_goal_are_drawn` | holds |
| A goal's citation count equals the `cites` edges plus the `elsewhere` stubs (Review Focus 4) | three tests plus a probe citing one row twice (count 2, edges 2) | holds, in all four shapes: met with nothing cited, an engagement goal citing only elsewhere, a row that is gone, a row beyond the cap |
| An `elsewhere` stub names the run and opens it | `test_a_citation_into_another_run_becomes_an_elsewhere_stub`; `detail.run_id == 2` | holds for the other-run case; **1 defect** in the third reason the stub covers |
| Every edge names the column it rests on; `wrote` is drawn from the run; nothing by timestamp | `test_every_edge_names_the_column_it_rests_on`, `test_only_a_task_source_finding_carries_the_missing_task`, `test_nothing_is_placed_by_timestamp` (eight `created_at` columns shifted, the edge set compared byte for byte) | holds for the nine families; **1 defect** in the `omitted` card's own basis |
| The attribution discipline is unchanged: the gaps from `views.GAPS`, the counterfactual dashed and not a row, an unmatched caller and an odd-source finding each given a node | `set(views.GAPS) == set(graph._GAP_ORDER)`, the sheet's dash patterns, `test_an_orphan_caller_and_an_odd_source_finding_each_get_a_node` | holds; **1 unfenced list** |
| The cap is a node, with both counts beside it | a run with 39 tasks in 24 phases: the card said **25 in the store** | **1 defect** |
| A node's payload is short; no evidence, no whole result, no prompt | `test_no_node_carries_heavy_text`; a 10,000-character goal: longest string in any node 87 | holds |
| Heavy text is fetched when a card is opened, through the three routes that already serve it; no new route | the route chooser run under `node` against every card of a real layout | **3 defects** |
| `GET /campaign/<id>/graph` and `GET /store/graph`; 404, 503 with a reason, no secret | `TestTheGraphRoutes`; `DELETE`/`PUT`/`PATCH` on a goal route → 405 each | holds |
| The answer stays under a stated ceiling so the four-second poll stays cheap | the campaign ceiling test; then `GET /store/graph` with 60 runs and 200 goals: **331,562 characters, 460 cards, no `omitted` card** | **1 defect** |
| 400 that names the closed list; 400 for a body naming no recognised field; never a silent no-op (Review Focus 5) | eleven hostile bodies through the real service | holds |
| 404 for an unknown goal or an unknown row; the cross-run refusal names both runs | all four `/goals/9999/*` → 404; the pinned-goal refusal names run 1 and run 2 | holds |
| `POST /goals` takes a named handful of fields | `run_id` as `true`, `false`, `1.0`, `1.5`, `"1"`: **`true` was accepted and the goal pinned to run 1** | **1 defect** |
| Nothing new is loaded; the four-asset list is unchanged | the equality at `test_operator_look.py:177-179`, plus a grep for seven graph libraries, `@font-face` and `<script src` over both files | holds |
| `software/c2/server.py` is not touched | `git diff ee106c2..HEAD -- software/c2/server.py` → 0 bytes | holds |
| `tools/campaign_graph.py` and figure 41 are not touched | the same command on both paths → 0 and 0 | holds |
| GET and POST only, no route on the beacon socket | the eight registrations are `web.get`/`web.post`; other verbs 405 | holds |
| Text from the target network reaches the DOM through `textContent` only | the two `innerHTML` occurrences in `agent.js` are pre-existing `= ""` clears, neither in the new blocks; the DOM-stub walk finds no `IMG` for a goal whose text is `<img src=x onerror=1>` | holds |
| The model is never told the goals; nothing derives a state | `git diff -- software/agent/prompts.py software/agent/orchestrator.py` → 0 bytes each | holds |
| The viewport and the filter survive a redraw; a world that grew does not refit | `graphCamFor` under `node` with a grown world → the camera unchanged | holds |
| An unchanged content hash redraws nothing | `graphShouldDraw` under `node` → `[False, True, True, False]`; `renderView` returns before it clears the host | holds |
| Fit-all does not divide by zero on a campaign that died at launch (Review Focus 1) | `graphFitAll` on the empty run's world, on `{0, 0}` and on `null` → finite, non-NaN; the layout draws the run and the authorisation and nothing else | holds; **1 defect** in what the zoom buttons then do |
| The degradation contract is unchanged | `server.py` untouched; the Graph button is inside `viewButtons`, gated on `A.avail === "ok"` | holds |
| Labels stay English | every new string in both assets, the module, the page and the nine commit subjects | holds, nothing found |
| The reference interface is named nowhere | thirty candidate product names, then every capitalised word of four or more letters in the added lines, by frequency | holds — nothing in code, comments, documentation, test names or commit messages |
| A run's report carries this run's goals and the engagement's, the latter marked; no section when neither | `TestTheReportsGoals`, nine tests | holds; **1 defect** in which campaign a citation came from |
| The documentation's facts are true | twelve tests against `GOAL_STATES`, `CITATION_KINDS`, `NODE_KINDS`, `FAMILIES`, `CAPS` and the eight registered routes, then re-checked by hand | holds; **2 assertions too weak to fail** |
| The figure shows what an operator sees | `docs/screenshots/42_agent_graph.png`, read | **1 defect** — card text ran across the goal column |
| `test_status_quo.py` stays green untouched | run with the service and store suites: 188 tests | holds |

## The nine defects, and why the existing tests did not catch them

Nothing here corrupted the store, leaked a secret, let operator text
reach `innerHTML`, told the model a goal, derived a state or broke an
existing fence. Five of the nine were green under the suite as shipped
because a test asserted a substring of the source where it meant to
assert a behaviour — the same failure the 2026-12-05 round named as "23
panes by hand", repeated in a new shape.

* **The `omitted` card for `task` reported a count that was not the count
  it named.** `_draw_phases_and_tasks` capped the phases first and then
  collected the tasks from **the capped phases only**, handing that
  length over as the store's total. A run with 39 tasks in 24 phases drew
  a card reading *25 in the store*, with `count(tasks.id)` named beside
  the number so a reader could check it. Fourteen tasks were neither
  drawn nor counted anywhere — the silent truncation the `omitted` kind
  exists to prevent, wearing the `omitted` kind's own badge. Three more
  bases named an expression that produced a bigger number than the card:
  `calls` and `orphan-calls` share a column and differ by which half of
  it they take, and `finding` and `odd-finding` share a table and differ
  by `source`.

  *Why the tests passed.* `test_a_run_over_the_cap_gets_an_omitted_node_with_both_counts`
  calls a helper that asserts there is *exactly one* `omitted` card, so
  the fixture could only ever have the finding one, whose count happened
  to be right. `test_the_omitted_node_hangs_off_the_run_and_names_its_count`
  asserted `"findings" in basis` — a substring of the family's label, not
  the number it produces. The ceiling test reaches every cap and
  therefore drew seven of these cards, and asserted only that the
  **drawn** counts equalled `CAPS`.

* **`GET /store/graph` had no cap and no `omitted` card.** `store()`
  called neither `_capped` nor `_omitted`. Sixty campaigns and two
  hundred goals answered 331,562 characters in 460 cards — two and a half
  times the ceiling this round states for one campaign — with nothing
  saying anything had been left out. The spec's sentence is unqualified:
  *the node count is capped per kind, and the cap is a node.*

  *Why the tests passed.* The store-wide tests have two runs and two
  goals, or none. The ceiling test, the one instrument that would have
  found this, was written against `/campaign/<id>/graph` alone.

* **Three of the eight "fetched" kinds never fetched, and one fetched and
  then denied itself.** `_FETCHED_KINDS` listed eight kinds whose `facts`
  `_Canvas.node` strips from the poll, and the browser's route chooser
  matched on `finding_id`, `caller_context`, `task_id` or `phase`. A
  `detection` carries a `score_event_id` nothing read and an `elsewhere`
  stub a citation id, so both had their detail table dropped from the
  poll and no route to bring it back — an empty detail panel for good. A
  `phase` matched on `phase != null`, spent a request on the whole path
  answer, and landed in the task reader, which searched for an undefined
  task id and printed *"The path answer carries no row for this card."*
  The path answer carries that phase.

  *Why the tests passed.* One test asserted `"facts" not in detail` and
  `detail["fetched"] is True` for every member of `_FETCHED_KINDS` — it
  pinned the stripping and took the fetching on trust from the same
  tuple. The other asserted that the three substrings `"/findings"`,
  `"/llm"` and `"/path"` appear somewhere inside the opener's source. All
  three did. Nothing ran the function, and nothing walked the eight kinds
  against the four conditions.

* **`POST /goals` with `run_id: true` silently pinned the goal to run 1.**
  `isinstance(True, int)` is True in Python, so a boolean passed the
  guard, bound as `1`, and an engagement goal — the kind that outlives a
  campaign — became run 1's goal, answered 200 and reported as
  `scope: "run"`. `false` answered *"no such run"*, which is a message
  about run 0. The round knew the trap: `cite_goal` and `uncite_goal`
  both carry `or isinstance(..., bool)`. `create_goal` was the one of the
  three left out.

  *Why the tests passed.* The route tests cover no `run_id`, a valid one
  and an unknown one. The conflation is only visible if you send a
  boolean, and nothing did.

* **After fit-all, zoom-out zoomed in.** Fit-all is deliberately allowed
  past the wheel's own minimum — a campaign larger than the pane has to
  be able to shrink to fit — and `graphZoomAt` clamped both ends at
  `GRAPH_ZOOM`. On a campaign at every cap fit-all returns 0.0915, and
  both zoom buttons and both wheel directions then landed on 0.35: *zoom
  out* made the drawing 3.8 times bigger, and the first press was
  unrecoverable without pressing `0` again. The design's own sentence for
  the wheel is *"the only kind of zoom that does not move what someone is
  reading"*.

  *Why the tests passed.* `test_the_zoom_is_clamped_at_both_ends` starts
  both loops at a scale of 1 — true, and silent about a camera that
  starts below the minimum. `test_fit_all_puts_a_world_inside_a_viewport`
  asserts a lower bound of zero on purpose. No test composed the two
  functions.

* **Card text ran across its neighbours, and figure 42 showed it.** The
  clips were two character ceilings, 72 and 96, against card widths of 86
  to 190 pixels and font sizes of 9.5 and 8.5 — two to three times a
  card's budget. SVG text neither wraps nor clips, and there was no
  `clip-path` and no `textLength` anywhere. Seven of 42 strings in the
  module's own fixture ran out of their card, and in
  `42_agent_graph.png` a finding's line crossed the gutter into the
  goals' own column and collided with *"Reach the domain controller"*.

  *Why the tests passed.* `test_no_node_carries_heavy_text` holds every
  string against a 160-character payload ceiling — a transfer-size rule,
  not a drawing rule, satisfied by strings three times too long to draw.
  The stylesheet tests check that every class worn has a rule and that no
  new colour is introduced; neither can measure a glyph. This is the
  fourth defect in this repository found by reading a figure rather than
  a diff, and the 2026-12-05 round had already written down why: reading
  a figure is not the same act as reading a diff.

* **The `undrawn` stub asserted a cap that had not bitten.** Its note was
  unconditional, so a cited `score_event` with `detected = 0` — never
  drawn at all, because the `detection` kind is the detected ones — got a
  card telling the operator a cap had bitten when none had. The same
  false note appeared for a task of a phase the drawing leaves out. On
  the one card family whose whole job is to keep a count honest, that is
  an invented attribution.

  *Why the tests passed.* The one test here cites a finding that
  genuinely is beyond its cap and asserts only that the title says *not
  drawn*. Nothing cited a row of a kind the canvas never draws, and
  nothing read the note.

* **`graph._GAP_ORDER` could silently drop a gap.** The canvas's gap
  footer is filtered through a hand-written tuple, so a gap a card or an
  edge collects but that tuple does not name is dropped without a word.
  The two sets agreed, and nothing kept them agreeing — in the module
  whose discipline is that an unnamed absence is the failure. The
  interface side of the same fence is set equality, and that fence is
  exactly what made Task 2 add the `citation-row` chip.

  *Why the tests passed.* The gap test asserts that four named ids are
  present or absent for one fixture. The derivation from `views.GAPS` was
  not made.

* **Five smaller things, each measured.** A goal's `text` and `note` had
  no ceiling where the neighbouring `set_finding_triage` has one, so a
  10,000-character goal reached the report's table cell whole; and
  `update_goal` relied on the column's CHECK, so a bad state would have
  surfaced through the service as *503, the store could not be read* —
  the wrong answer to a wrong value. The Goals band was read once per
  view and never refreshed, so a goal answered on the canvas left it
  stale. The store-wide findings panel offered cite controls for goals
  pinned to other campaigns, whose only possible answer is the service's
  400. An `orphan-calls` card for a `caller_context` of `""` had no title
  at all. And the report's citation cell did not say which campaign a
  cross-run citation came from, so an engagement goal's citations read as
  this run's own rows.

## Rulings

Every finding was decided. Fifteen were graded by effect rather than by
whether the spec named the input, and all fifteen were fixed: each is one
to ten lines plus the test that would have caught it, and leaving any of
them would have left the round's own discipline unapplied to itself.
Nothing was declined.

### Ruling: the omitted card asks the store, not the drawing

`graph.count_of_kind(conn, run_id, kind)` is one `SELECT COUNT` per kind,
and the `omitted` card's "in the store" comes from there and nowhere
else; `_COUNT_BASIS` now names the expression that produces exactly the
number the card prints, which for the two `calls` kinds and the two
finding kinds means naming the half of the column each takes. A count
collected by the drawing can only ever be a count of what the drawing
kept. **Checked by** `test_the_omitted_card_counts_the_rows_its_basis_names`
(39 tasks in 24 phases) and `test_every_omitted_card_counts_what_its_edge_names`,
which walks all nine cards of a run over every cap and compares each
against `count_of_kind` and against `_COUNT_BASIS`. **Cost if wrong:** one
extra query per capped kind, on a route that is polled.

### Ruling: the store-wide canvas gets a cap of its own, and a `run` kind in `CAPS`

`CAPS["run"] = 20`, and `store()` routes both its kinds through `_capped`
and emits the `omitted` cards. The alternative — leaving the store-wide
answer uncapped because the spec's cap sentence sits under the
per-campaign section — would have made the one route that grows with the
engagement the one route with no ceiling. **Checked by**
`test_the_store_layout_is_capped_and_says_so`, which builds 26 campaigns
and 55 goals and asserts both caps, both `omitted` totals and the 128 KiB
ceiling. **Cost if wrong:** an engagement with more than twenty campaigns
reads the rest off the `omitted` card and `/store/runs`.

### Ruling: a card is fetched only when a route can fill it

`_FETCHED_KINDS` is now the five kinds the route chooser actually serves,
and the chooser is a named pure function, `graphDetailRoute(rid, detail)`,
so the pairing can be walked. `detection`, `elsewhere` and `phase` carry
their own short facts again — a phase card has two numbers on it, and the
other two are bounded by small caps, so the poll can afford them.
**Checked by** `test_a_card_stripped_of_its_facts_has_a_route_to_fill_it`,
which runs the chooser under `node` over every card of a real layout and
asserts `fetched` ⇔ a route exists, in both directions; and
`test_a_fetched_card_finds_its_own_row_in_the_answer`, which runs the
finding reader against the real `views.findings` answer. **Cost if
wrong:** three kinds carry a facts table on the poll; measured at every
cap the answer is still under the ceiling.

### Ruling: a boolean is not a whole number, in all three writers

`create_goal` gained the guard `cite_goal` and `uncite_goal` already
carried. **Checked by** `test_a_run_id_that_is_not_a_whole_number_is_refused`
over `True`, `False`, `1.5`, `"1"` and `[1]`, with the store asserted
empty afterwards, and `test_a_citation_reference_that_is_a_boolean_is_refused`
for the other two. **Cost if wrong:** none; a boolean was never a
meaningful run id.

### Ruling: the zoom's floor is where the camera already is

`graphZoomAt` clamps above at `GRAPH_ZOOM.max` and below at
`min(GRAPH_ZOOM.min, cam.s)`. At exactly the fitted scale of a large
campaign *out* is then a no-op, and that is the right answer rather than
a shortcoming: the whole campaign is already on screen and further out is
margin. What it must not do is reverse. **Checked by**
`test_zooming_out_after_fit_all_does_not_zoom_in`, which composes
`graphFitAll` with `graphZoomAt` on the 1250×4700 world the original
ruling measured, asserts the fixture really does fit below the wheel's
minimum, and asserts that out never grows and that in still reaches the
ceiling. **Cost if wrong:** one button is inert at one camera position.

### Ruling: a card is as wide as what it says, and the clip comes from the width

The two character ceilings are gone. `CARD_MAX_W` bounds how wide a card
may grow, the title and line clips are derived from that width and the
sheet's own font sizes, and each card's `w` is then the width its clipped
content actually needs, above the kind's minimum. The badge is uppercase
sans with letter-spacing and needed its own advance — 0.6 em put
`AUTHORISATION` on top of the title beside it, which the first re-shot
figure showed. **Checked by** `test_every_string_fits_the_card_it_is_drawn_on`,
which reads the three font sizes out of `agent.css` and holds every
string of three layouts — the fixture, a run over every cap, and the
store-wide one — against its own card's pixel budget; and by figure 42,
re-shot twice. **Cost if wrong:** cards vary in width, which they already
did, and a very long goal sentence is clipped at about 39 characters with
the whole of it in the detail panel.

### Ruling: the stub says which of the two absences it is

A fourth reason, `no-card`, for a cited row of a kind this canvas draws
no card for at all, with a note that names the two ways that happens and
does not mention a cap. `_Canvas` records which kinds' caps actually bit,
which is what tells the two apart. **Checked by**
`test_a_cited_row_of_a_kind_this_canvas_never_draws_says_which`, which
cites an undetected score event and asserts the note does not claim a
cap, and the strengthened cap test, which asserts that the cap stub's note
does. **Cost if wrong:** one more sentence in a vocabulary of four.

### Ruling: the canvas's gap list is held against the service's

One assertion, `set(graph._GAP_ORDER) == set(views.GAPS)`, beside the
fence that already worked on the interface side. A hand list is a true
statement about its own entries and says nothing about the next one.
**Checked by** `test_the_gap_order_is_the_services_own_list`. **Cost if
wrong:** nothing; it is the fence working.

### Ruling: a goal is a sentence, and the store says so

`GOAL_TEXT_LIMIT` and `GOAL_NOTE_LIMIT` are 500 each, clipped on the way
in the way `TRIAGE_NOTE_LIMIT` clips the operator's other free text, and
`update_goal` raises `ValueError` naming the closed list rather than
letting the column's CHECK surface through the service as a 503. The
schema's own fence is kept and tested separately with a direct `UPDATE`,
so another writer still cannot put a bad state in. **Checked by**
`test_a_goal_longer_than_a_sentence_is_clipped_where_it_is_written`,
`test_the_state_list_is_closed` (now the `ValueError`) and
`test_the_column_itself_refuses_a_state_outside_the_list`. **Cost if
wrong:** a goal longer than 500 characters is cut; the detail panel and
the report show what is stored.

### Ruling: Refresh re-reads the goals, and the cite control offers only what may cite

The panel's Refresh clears `v.goals`, so the band is read again rather
than staying as it was after a verdict was set on the canvas; and
`goalCiteControl` filters to goals whose `run_id` is null or this row's,
because offering a goal pinned to another campaign is offering a control
whose only answer is a 400. **Checked by** `test_a_refresh_rereads_the_goals`,
which builds the real bar under the DOM stub and invokes the button's own
handler, and `test_the_cite_control_offers_only_goals_that_may_cite_this_row`.
**Cost if wrong:** Refresh costs one more request than it did.

### Ruling: a caller with no name is still named, and a cross-run citation says which run

`caller["caller_context"] or "no caller recorded"`, the idiom this module
already uses for a missing phase and a missing beacon; and the report's
citation cell appends `(run N)` when the cited row belongs to another
campaign and not otherwise — labelling every citation with the report's
own run would say nothing. **Checked by**
`test_a_caller_with_no_name_is_still_named`,
`test_a_citation_into_another_campaign_names_it` and
`test_a_citation_of_this_run_does_not_repeat_the_run`. **Cost if wrong:**
none.

### Ruling: two assertions that could not fail were replaced

`test_the_page_states_the_caps_the_module_holds` now parses the cap
table's own rows and compares the whole map to `graph.CAPS`; the three
numbers it used to look for occur in the section's prose as well, so
three of four caps could have been documented wrongly and passed. And
`test_the_readme_names_the_canvas_and_the_goals` now asserts a feature
row each with three claims in it, where `"goal" in readme.lower()` was
already true six times over before this round. **Checked by** both, run
against a deliberately wrong cap table. **Cost if wrong:** nothing.

## The reviewer's "declined to judge" list, ruled on

Eleven behaviours the reviewer set aside. None is dropped silently.

| Set aside | The ruling |
|---|---|
| The rank geometry, card sizes, gutters and the cap numbers | **Stands.** The spec's *What is left to the builder* assigns all four. The one place a *stated limit* contradicted a *chosen width* became a finding and was fixed. |
| The minimap as a scaled copy of the node rectangles | **Stands.** Explicitly either, and the viewport rectangle is draggable. |
| The citation picker's shape — button, picker, or absent | **Stands.** Explicitly the builder's, and one click is honoured in the case where it can be. |
| `note: null` storing `""` rather than NULL | **Stands.** A goal's note carries no meaning of its own, unlike a triage where "never triaged" and "triaged and concluded nothing" differ. |
| `include_engagement=False` unreachable through the API | **Stands.** No caller wants it; it stays reachable in Python, where the report and the layout use it. |
| aiohttp's plain-text 405 body rather than the service's JSON error shape | **Stands.** Pre-existing for every route in this service; changing it is a round about the service's error shape, not about goals. |
| `pollView`'s narrowed guard letting a poll move focus off a focused *button* | **Stands.** The consequence the ruling names, and the hash guard makes it rare on the tab that caused the change. The alternative froze the canvas the moment it was clicked. |
| `accent-color` on `.ai-leg-box` | **Stands.** The previous round's page-wide tick-box rule draws it, and `test_operator_look` is green. |
| `_COUNT_BASIS["detection"]` not being a runnable expression | **Acted on.** It is now `count(score_events.id) where detected = 1`, and every basis is held against the number its card prints. |
| `report._goals`, `views.goals` and `service._goal` each computing `scope` | **Stands.** Three lines of the same arithmetic over the same column; no disagreement is possible, and a shared helper would couple the report to the read model for one ternary. |
| The eight load-sensitive failures in `test_egress_verbs`, `test_gsocket_leg`, `test_tunnel_endpoint` and `test_tunnel_stager` | **Stands, and measured.** None of those four modules imports anything this round changed, each passes in isolation, and Linux CI is green. See *The suite*, below. |

## Where the plan and the store disagreed

The plan was followed task by task; nine places where it and the store
could not both be right were decided and carried in the ledger. The three
that changed what the round delivers:

* **`elsewhere` covers three reasons, not the spec's one** — another
  campaign's row, a row beyond the cap, and a row that is gone — because
  Review Focus 4 requires the stated count to equal the edges beneath it,
  and a capped or deleted row would otherwise drop an edge. The review
  found a fourth, and it is now four.
* **Citations are not capped**, and `CAPS` covers the kinds the agent
  writes in quantity. A capped citation list would put a goal's stated
  count out of step with its edges, which is the one thing this layout
  may not do.
* **The caps were lowered and a node's row is not re-sent on the poll.**
  The plan's own ceiling test forced the measurement: with a facts table
  on every kind, a run over every cap answered 131,175 characters, over
  the 128 KiB this round states. After both changes the worst case is
  about 100,000.

Three smaller ones are recorded in full in the ledger: the `approval`
citation label is clipped to a stated limit rather than "the way
`report._ev_of` clips", which formats a float and clips nothing; the
`task` label is `#<id> <tasks.name>`, because `tasks` has no `title`
column; and `citation_row` resolves each kind through a join against
`runs`, which is the only way a row whose run has gone can read as
absent.

## The suite

Locally, on macOS under Python 3.9.6, with the plan's own precondition
met — `pgrep -f "unittest discover"` empty and the load average at 3.66:

```
Ran 6174 tests in 740.549s

OK (skipped=3)
```

An earlier run of the same suite, taken while the load average sat
between 4.4 and 7.0 from a virtual machine, a browser and a voice client
that are the operator's own, reported eight failures — all in
`test_egress_verbs`, `test_gsocket_leg`, `test_tunnel_endpoint` and
`test_tunnel_stager`, and a different eight each time. None of those four
modules imports anything this round changed, and each passes when run
alone. The plan's Global Constraints name that family: *"the gsocket
tests pair on a shared secret and collide under load"*. The green run
above is the same command on the same tree once the machine was quiet,
which settles it.

On Linux, in CI, both jobs green:

| Job | Outcome |
|---|---|
| `suite (python 3.9, linux)` | success |
| `end-to-end lab (docker, linux)` | success |

`ci.yml` says why that is the run that counts: two of the four defects
that produced this workflow could not surface on macOS at all. The suite
had never run on Linux before that file existed.

## Figure 42

Shot on the first attempt, not three, on ports 18910, 18911 and 18912,
with the operator's own demo stack on 18700 untouched. Re-shot twice
after the card-width fix, because a figure is this documentation's claim
about what an operator sees and the first one was carrying the defect.

The capture is also this round's browser check, and the only one it had.
`tools/storyboards/agent_graph.json` drives the real GUI: it starts a real
campaign against a real beacon, denies the gate so both arms of the fork
exist, waits for the run to end and the manager to let go of it, opens
the finished run's Findings from the status panel, writes two goals
through the band an operator writes them in — one pinned to the campaign,
one the engagement's — cites the finding it is reading through the
control on that finding's own row, answers the first goal *met*, opens
the Graph tab, clicks the goal card and photographs it. So the five-tab
strip, the band, the citation, the state write, the canvas, the legend,
the minimap and the detail panel all ran in Chrome before any of this was
committed.

Nothing is seeded. Every card in that figure is a row that campaign
wrote, and both goals are rows the storyboard wrote through the service.
