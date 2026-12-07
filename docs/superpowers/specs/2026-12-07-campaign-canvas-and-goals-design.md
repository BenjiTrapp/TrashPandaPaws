# A campaign canvas, and goals the operator sets

**Date:** 2026-12-07
**Branch:** off `feat/operator-look-verified` at `a25042e`, after the
campaign-views round in
`2026-12-07-agent-campaign-views-design.md` — it needs
`software/agent/views.py`, the three view endpoints and the tab strip that
round introduced.
**Status:** designed
**Predecessors:** `2026-12-07-agent-campaign-views-design.md` (the three
views, the attribution discipline, `views.GAPS`),
`2026-12-01-operator-shell-glass-look-design.md` (the surface language),
and the pivot map in `server.py`, which is this repository's working
example of a pannable, zoomable, click-testable graph drawn without a
library.

## Why now

The operator asked for two things in one sentence: the campaign drawn as a
node canvas — typed cards, labelled edges, a legend, zoom, a minimap — and
**goals** with a state, as a reference interface they showed has.

The first is presentation and is free of consequence. The second is not:
the agent store has no goal, no objective and no met/unmet anywhere, and
the previous round's whole discipline was that an attribution the database
cannot carry gets named rather than drawn. A green *met* on a canvas, with
nothing behind it, is the exact failure that discipline exists to prevent.

So the operator was shown the vocabulary of the reference against the
columns of the store, and chose: introduce goals as real, operator-set
rows with a state and citations. That makes *met* honest — it is the
operator's word, beside the rows they cited for it — and it is a change to
what the store holds, which is why it gets its own design.

Four things measured on this branch:

| What | Measured | Where |
|---|---|---|
| There is no goal concept in the agent | `grep -rn "\bgoal\b\|objective"` over `software/agent/**` finds nothing but prose. `runs` has `trigger_type` and `trigger_data`; `trigger_data` is `None` for every campaign the GUI or the scheduler starts. The campaign's brief is *generated* from the configuration at launch by `prompts.orchestrator` and stored nowhere. | `orchestrator.py:294-296`, `prompts.py` |
| The repository already pans, zooms and hit-tests a graph | The pivot map is nineteen functions — `buildPivotGraph`, `drawPivotFrame`, `pivotWheel`, `pivotMouseDown/Move/Up`, `pivotScreenToWorld`, `pivotClick`, `pivotFitAll`, `pivotZoomIn/Out`, `startPivotAnim` — on one `<canvas>`, with a legend and a tooltip. No library. | `server.py`, `.pivot-canvas` and `.pivot-*` rules |
| The page loads exactly four assets, and a test counts them | `["/static/agent.css", "/static/agent.js", "/static/xterm.css", "/static/xterm.js"]`, asserted as an equality. And `server.py` may not contain `agent.js`'s markup, handlers or function names. | `test_operator_look.py:173-178`, `test_c2_agent_gui.test_server_py_only_names_the_two_assets` |
| The C2's proxy forwards GET and POST only | `@app.route("/api/ai/<path:p>", methods=["GET", "POST"])`. `DELETE /schedules/<id>` exists in the service and is therefore **unreachable from the GUI** — a latent dead route this design must not copy. | `server.py:5410`, `service.py` route table |

## Intent

An operator opens a campaign and sees it as a canvas: the run on the left,
its phases and tasks fanning out, the model calls each task spent, the
gated action as a fork with the branch that was taken and the one that was
not, the findings with their proof, the detections — and the **goals** they
set for the engagement, each citing the rows that satisfy it. They pan,
zoom, click a node to read what the store holds about it, and switch whole
edge families off when the canvas gets busy.

A goal is the operator's sentence, not the agent's. Its state is their
verdict. What makes the verdict more than an opinion is that it cites rows
that already exist — a finding, a task, a decision — and the canvas draws
those citations as edges. A goal marked met with nothing cited is drawn as
exactly that: met, cited by nothing.

## Goals

- **A goal is a row the operator writes.** Text, state, note, and
  citations pointing at findings, tasks, approvals or score events.
  Created, changed and closed from the interface.
- **`met` is labelled as whose it is.** `set_by` records that a person
  decided, so that a later automatic check is distinguishable from an
  operator's verdict — the same reason `approvals.decided_by` exists.
- **A goal spans the engagement or one run.** `run_id` nullable: NULL is
  the engagement's goal, a value pins it to one campaign. Citations
  always point at rows, and rows always belong to a run, so a
  cross-campaign goal cites across campaigns.
- **Both kinds are drawn on one run's canvas**, and a citation reaching a
  row in another campaign is drawn as a stub that says so and opens that
  campaign. Decided with the operator on 2026-12-07: a goal has to be
  visible where it is needed, and the citation count beside a goal has to
  agree with the edges under it — a count of three with one edge drawn is
  the kind of quiet disagreement this whole design exists against.
- **The canvas has its own layout and its own renderer.** The offline
  tool keeps the ones it already has (see the rulings below).
- **Pan, zoom, a minimap, clickable nodes, edge families switched off.**
  Following the pivot map's screen-to-world idiom, which already works
  here.
- **The attribution discipline is unchanged.** Every edge says which
  column carries it; the four the store does not carry stay named, from
  `views.GAPS`. The branch not taken stays dashed and stays labelled as
  not a row. A caller no task matches, and a finding whose source neither
  tool writes, each get a node rather than being dropped.
- **Nothing new is loaded.** No library, no font, no third asset. The
  page's four-asset list does not change and `server.py` is not touched.
- **The degradation contract is unchanged.** The C2 runs without the agent
  package; a missing agent service still costs one greyed-out button.
- Labels stay English.

## Non-goals

- **The model is never told the goals.** A goal is a read-back and
  reporting concept. Putting the operator's sentence into the brief would
  change what the agent does, and it would put operator-written text into
  a prompt — a different design with a safety argument of its own. The
  agent's write path is untouched; the only new writer is the operator.
- **No automatic met.** Nothing derives a goal's state from the rows. A
  rule that said "met when a finding of type X exists" would be a
  classifier nobody asked for, and its mistakes would wear the operator's
  name.
- **No re-layout in the browser.** The world is a fixed size the viewport
  pans over, which is what a minimap presupposes. Resizing the pane
  changes the viewport, not the layout.
- **No new transport, no route on the beacon socket.** Everything goes
  through the existing `/api/ai` proxy, GET and POST only.
- **The three existing tabs are not replaced.** Path stays the text tree:
  it is selectable, searchable with the browser's own find, and reachable
  by a screen reader, and the canvas is none of those.

## Approaches

**Where the layout is computed.** Three ways, and the choice decides
whether the two drawings can disagree.

*A. Layout in JavaScript, the tool embeds it.* The GUI lays out and draws;
the offline tool produces a page that loads the same code. One
implementation — but the GUI's renderer lives in `agent.js`, which the C2
serves as one of exactly four assets, and a page outside the C2 cannot
load it without either a third asset (changing the asset list and
`server.py`) or extracting named functions out of `agent.js` at generation
time, which is brittle in the way that only breaks months later.

*B. Layout in Python, one renderer for the canvas (chosen).*
`software/agent/graph.py` emits nodes with positions and typed edges; the
service hands that to the GUI, which draws it in SVG with pan, zoom and a
minimap. Layout sits beside `views.py`, where the attribution rules
already are, so a new node kind is added once and both the layout and its
gap sentence come from the same place.

*C. Layout in Python, two renderers, the tool moved onto the shared
layout.* This is what the first draft chose, and the builder check killed
it — see the rulings. One layout for a landscape pannable world and a
portrait static document figure served neither, and it would have
rewritten a green test block and a documentation section for nothing.

**SVG or canvas.** The pivot map is canvas, and it is the precedent for
drawing a graph here without a library. The canvas does not come along
this time: these nodes are cards of text with several lines each, they
have to be clickable, the text should be selectable and findable, and a
screen reader should reach it. On a canvas all four are work — glyph
layout, hit rectangles maintained by hand, no text to select, nothing in
the accessibility tree. In SVG all four are free, and the pan-zoom is one
`transform` on a group. What is taken from the pivot map is its
*arithmetic*: the screen-to-world conversion, the wheel handler that zooms
about the cursor, the drag that pans, and fit-all.

**What a goal cites.** Either free text ("because of the vsftpd finding")
or a reference to a row. References, because the point of the exercise is
that *met* rests on something, and a sentence naming a finding is not a
link to it. Free text stays available as the goal's note.

## The data

Two new tables. `schema.sql` is executed on every open with
`CREATE TABLE IF NOT EXISTS`, so a store written before this round gains
them the first time the agent opens it; a new table needs no entry in
`db._ADDED_COLUMNS` — that list is for columns added to a table that
already exists, which SQLite can only add in place.

```sql
CREATE TABLE IF NOT EXISTS goals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    -- NULL: the engagement's goal, which outlives any one campaign.
    -- A value pins it to one run.
    run_id      INTEGER REFERENCES runs(id),
    text        TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open'
                CHECK(state IN ('open','met','missed','abandoned')),
    note        TEXT,
    -- Who decided. Only the operator writes a goal today; the column is
    -- here so that a goal a later automatic check decides is told apart
    -- from one a person decided, which is why approvals.decided_by
    -- exists.
    set_by      TEXT NOT NULL DEFAULT 'operator',
    created_at  TEXT NOT NULL,
    decided_at  TEXT
);

CREATE TABLE IF NOT EXISTS goal_citations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    goal_id     INTEGER NOT NULL REFERENCES goals(id),
    -- Which table ref_id points into. Four, because those are the four
    -- kinds of row a goal can rest on; a fifth would need a reader here
    -- and a node kind on the canvas.
    kind        TEXT NOT NULL
                CHECK(kind IN ('finding','task','approval','score_event')),
    ref_id      INTEGER NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_goals_run_id ON goals(run_id);
CREATE INDEX IF NOT EXISTS idx_goal_citations_goal_id
    ON goal_citations(goal_id);
```

No foreign key on `goal_citations.ref_id`: it points into one of four
tables depending on `kind`, which SQLite cannot express. The reader
resolves it and reports a citation whose row is gone as exactly that —
a citation whose row is no longer there, which is information rather than
an error.

`state` is a closed list for the reason `proof_basis` and
`triage_status` are: the column exists to be comparable across
engagements.

| state | means |
|---|---|
| `open` | set, not yet answered |
| `met` | the operator says it was reached, and cites rows |
| `missed` | the operator says it was not reached |
| `abandoned` | no longer wanted; kept so the record shows it was dropped rather than forgotten |

## The layout

`software/agent/graph.py`. Reads through `views.path()`, `views.llm()` and
the new goal readers, and emits one structure:

```
{"world": {"width": …, "height": …},
 "nodes": [{"id": "task-1", "kind": "task", "x":…, "y":…, "w":…, "h":…,
            "title": …, "lines": [...], "badge": "task",
            "accent": "task", "gap": "task-beacon" | null,
            "detail": { … what the node opens … }}, …],
 "edges": [{"from": "phase-2", "to": "task-1", "family": "dispatch",
            "label": "tasks.phase", "style": "solid",
            "basis": "tasks.phase"}, …],
 "families": [{"id": "dispatch", "label": "Dispatch",
               "basis": "tasks.phase"}, …],
 "gaps": [ … views.GAPS entries the drawn nodes actually hit … ]}
```

Node kinds, each from rows and nothing else:

| kind | from | drawn as |
|---|---|---|
| `run` | `runs` | the leftmost card, the whole run on it |
| `authorisation` | `runs.config_json`: phases, scope, budgets | beside the run — what it was *allowed* to do. This is the honest stand-in for an intent the store does not hold, and its subtitle says so. |
| `phase` | `DISTINCT tasks.phase` | a small chip on the spine |
| `task` | `tasks` | a card with lane, status and its own closing sentence |
| `calls` | `llm_interactions` grouped by `caller_context` | a card with calls, tokens, the link that answered |
| `knock` | `approvals` | a card with the classifier's reason and the arithmetic |
| `decision` | `approvals.decision`, `decided_by` | a card, green for approved, red for refused |
| `counterfactual` | **nothing** | dashed, labelled *not taken*, and its detail says it is not a row |
| `finding` | `findings` | a card; `executed-*` solid, `inferred` hollow, the triage as a chip |
| `detection` | `score_events` where `detected = 1` | a card on the run, with the gap named |
| `orphan-calls` | `views.path`'s `unmatched_callers` — a `caller_context` no task of the run carries | a card on the run, with its sentence |
| `odd-finding` | `views.path`'s `unknown_source_findings` — `findings.source` is neither tool's value | a card on the run, with its sentence |
| `goal` | `goals` | the rightmost column, state as a chip, citation count beside it |
| `elsewhere` | **a citation whose row belongs to another run** | a stub beside the goal naming the run, which opens that run's canvas |
| `omitted` | the cap, when it bites | a card saying how many nodes of which kind are not drawn |

The last three are the ones a canvas is tempted to leave out. `elsewhere`
exists so a goal's citation count never disagrees with the edges under it.
`omitted` exists because an absence that is not named is the failure this
design is written against, and a canvas is exactly where a silent cap
would hide.

Edge families, which are what the legend lists and what the filter
switches:

| family | edge | carried by |
|---|---|---|
| `phase` | run → phase | `tasks.phase` |
| `dispatch` | phase → task | `tasks.phase` |
| `calls` | task → calls, run → the planning loop's calls | `llm_interactions.caller_context` |
| `gate` | phase → knock | `approvals.classification_json.phase` |
| `decision` | knock → decision | `approvals.decision` |
| `not-taken` | knock → counterfactual | nothing; dashed, and said |
| `wrote` | run → finding | `findings.source` |
| `cites` | finding/task/decision → goal | `goal_citations` |
| `unplaced` | run → detection | `score_events.run_id` |

`wrote` is the one that is half a guess and must not look whole: a finding
with `source = 'executor'` came from *some* task, and which one is not
recorded. It is drawn from the **run**, not from a task, and the edge
carries the gap. Nothing is placed by timestamp.

Layering is left to right by rank: run and authorisation at rank 0, phases
at 1, tasks at 2, calls and knocks at 3, decisions and findings at 4,
goals at 5. Within a rank, nodes stack in row order. The world is the
bounding box plus a margin.

### What the answer carries, and what it does not

A node's payload is **short**: its title, a handful of lines, its badge,
the column its edge rests on, and its gap id. The heavy text — a finding's
evidence, a task's whole result, a model call's prompt — is **not** in it.
Clicking a node fetches through the three endpoints that already serve
that text: `/campaign/<id>/findings`, `/campaign/<id>/llm/<call>`, and the
path answer. No new per-node route.

The reason is measured: the previous round found that 500 findings each
citing the stored 4,000 characters is two megabytes on a view that
refreshes every few seconds, which is why `views.FINDINGS_CAP` exists and
why a call's text has its own route. A canvas polls the same way and would
have made the same mistake twice.

The node count is capped per kind, and the cap is a node: *"412 findings
are not drawn"*, with the count that is in the store beside it. A canvas
that silently stopped at 200 findings would be the quietest possible
version of the thing this design is against.

## The interface

### A fifth tab

`Stream · Path · Findings · LLM · Graph`. The pane and the panel both get
it, the same way the other three are in both. It draws into an `<svg>`
sized to the region, with one `<g>` carrying the pan-zoom `transform`.

- **Pan** on drag, **zoom** on wheel about the cursor, buttons for in, out
  and fit-all — the pivot map's arithmetic, in SVG.
- **A minimap** in the corner: the world at a scale that fits, with the
  viewport as a rectangle, draggable.
- **Click a node** and the detail panel under the canvas shows what the
  store holds about it and the column it came from — the same shape the
  Path tab's rows already use. Heavy text is fetched when the node is
  opened, not carried by the poll.
- **The legend is the filter.** Each edge family is a toggle; switching
  one off hides its edges and greys the nodes nothing then reaches.
- Keyboard: the nodes are focusable in rank order, Enter opens the
  detail, the arrow keys pan, `+`/`-` zoom, `0` fits.

### How it survives the poll

The pane's contract from the previous round is that a view there follows
the run, and the Graph tab keeps it: it joins the existing four-second
`view` poll. Two things make that bearable, and both are the design, not
an afterthought:

- **It redraws only when the content changed.** The layout answer carries
  a content hash; an unchanged hash is a poll that costs one request and
  touches no DOM. A campaign between dispatches is most polls.
- **The viewport and the filter are the operator's, and survive a
  redraw.** The pan-zoom transform and the switched-off families live in
  the view's own state, not in the DOM, and are reapplied after every
  draw. When the world grows because a task was dispatched, the transform
  stays where it was — no refit under the cursor, which would move what
  someone was reading.

### The renderer, and how it is held

Split in two, so the half that decides *content* can be run without a
browser:

- a pure function turns the layout into a **draw list** — shapes,
  positions, labels, classes, and which node each belongs to;
- a thin builder turns the draw list into SVG with `createElementNS`,
  setting text through `textContent` only.

The node tests run the pure half, which is where every label and every
edge lives. The builder stays thin enough to read. `textContent` is not
a style choice here: node text carries hostnames, finding data and
command excerpts — strings from the target network — and `agent.js` has
never let those near `innerHTML`.

### Goals, where they are set

A goal is operator work, so it belongs beside the findings rather than
inside the canvas's chrome: the **Findings** tab grows a *Goals* band
above the list — add a goal, set its state, cite the row you are looking
at. Citing from a finding's row is one click, because that is where the
operator is when they decide a goal is met.

The canvas draws them and can change a state, but the place to write one
is where the evidence is.

### The report

A goal is the one thing in the deliverable that is the operator's own
objective, so the Markdown report grows a **Goals** section above
Findings: each goal with its state, its note, and the rows it cites, each
cited row named the way the findings section names it.

A run's report carries **this run's goals and the engagement's**, the
latter marked as the engagement's rather than the run's — an engagement
goal belongs to no campaign, and a report that dropped it would leave the
operator's own objective out of the only document anybody else reads. A
report with neither gets no section, the same rule the triage follows.

## The endpoints

All in the agent service, all through the existing `/api/ai` proxy, GET
and POST only — `DELETE` cannot reach the service through it, which is why
`DELETE /schedules/<id>` is already unreachable from the GUI and why
nothing here uses that verb.

| Route | Answers |
|---|---|
| `GET /campaign/{run_id}/graph` | the layout for one run |
| `GET /store/graph` | the engagement's goals and their citations, laid out across runs |
| `GET /goals` | every goal, with its citations resolved |
| `POST /goals` | `{"text", "run_id"?, "note"?}` → the new goal |
| `POST /goals/{id}` | `{"state"?, "text"?, "note"?}`; partial |
| `POST /goals/{id}/delete` | removes the goal and its citations |
| `POST /goals/{id}/cite` | `{"kind", "ref_id"}` |
| `POST /goals/{id}/uncite` | `{"citation_id"}` |

Shapes follow the service's existing rules: a named handful of fields, 400
for a form that cannot be used with the closed list named in the message,
404 for an unknown goal or an unknown row to cite, 503 with a reason for a
store that cannot be read.

A citation is refused when the row it names is not in the store, and
refused when `kind` and the row's own run disagree with a goal pinned to
another run — a goal pinned to run 4 may not cite run 9's finding, which
is a read across engagements in a store that holds several.

## Tests

| What | Where |
|---|---|
| The two tables appear in a store written before them; rows survive; opening twice is a no-op | `software/tests/test_agent_goals.py` |
| Goal CRUD, the closed state list, citations of all four kinds, a citation whose row is gone, the cross-run refusal, `decided_at` cleared when a decided goal is reopened | same file |
| The layout: every node kind from rows, every edge family, ranks left to right, the counterfactual present and marked, `wrote` drawn from the run, an orphan caller and an odd-source finding each given a node, the cap reported as a node, the gaps the drawn nodes hit | `software/tests/test_agent_graph.py` |
| The draw list, run in node: every node and every edge of a layout reaches it with its label; a switched-off family strands exactly the nodes it should; screen-to-world and its inverse round-trip; the zoom clamp; fit-all | `software/tests/test_c2_agent_gui.py` |
| The endpoints: shapes, 400s with the closed list named, 404s, no secret in any answer, a finished run answers, the content hash changes only when the content does | `test_agent_graph.py` |
| The GUI: the fifth tab exists and Stream stays default, the legend is the filter, the transform and the filter survive a redraw, the four-asset list is unchanged, `server.py` untouched | `test_c2_agent_gui.py` |
| The report's Goals section, an engagement goal marked as such, and no section when there are neither | `test_agent_report.py` |
| The documentation's facts: the state vocabulary, the route list, the node kinds, the figure count | `test_docs.py` |

`test_status_quo.py` stays green untouched, and so do the tests that pin
`tools/campaign_graph.py` and figure 41 — the tool is not touched by this
round.

## Figures

A still of the **tab** — the canvas with a campaign and two goals on it,
one met with citations and one open — captured by a storyboard through
`tools/capture_figures.sh`, so the documentation shows what an operator
sees. `tools/campaign_graph.py` and figure 41 stay as they are: the
offline reading of a store is a case of its own and its figure is good.

## Rulings from the builder check

A fresh reader was handed this document and asked what they would have to
guess. Seven things; one went to the operator, six were settled here. They
are written down because each is a place the first draft was thin.

| What was unanswered | The ruling |
|---|---|
| Does the Graph tab ride the `view` poll, and what happens to pan, zoom and the filter when it redraws? | It rides the poll. A content hash means an unchanged campaign redraws nothing; the transform and the filter live in the view's state and are reapplied after every draw; a world that grew does not refit. |
| Is the answer capped, and is a node's detail inline or fetched? | Capped per kind and the cap is a node that says so. Short payload inline, heavy text fetched through the three endpoints that already serve it. No new route. |
| What happens to `tools/campaign_graph.py` and figure 41? | **Nothing.** The first draft had the tool move onto the shared layout; that is reversed. A portrait, static, fully-expanded document figure and a landscape, pannable, condensed canvas want different layouts, and forcing one on both served neither — it would also have rewritten a green test block and a documentation section for no gain. Two layouts is the price, and a new node kind has to be carried to both. |
| Which goals does a run's report carry? | This run's and the engagement's, the latter marked as the engagement's. No section when there are neither. |
| How is an SVG renderer made inspectable under `node -e`, given `h()` cannot make SVG and `innerHTML` is barred? | Split: a pure function emits a draw list, a thin builder turns it into SVG with `createElementNS` and `textContent`. The node tests hold the draw list. |
| Where do `unmatched_callers` and `unknown_source_findings` go? | Each gets a node kind on the run, with its sentence. Dropping them quietly is the failure this design is written against. |
| Which goals belong on one run's canvas, and what is drawn for a citation reaching another run? | **The operator's call**, taken on 2026-12-07: both kinds are drawn, and an off-canvas citation becomes an `elsewhere` stub naming the run and opening it. The alternative — drawing engagement goals but not their outside edges — would let a citation count disagree with the edges beneath it. |

## What is left to the builder

- The exact rank geometry and card sizes, within the sheet's tokens.
- Whether the minimap is drawn as a scaled copy of the node rectangles or
  as a second `<svg>` with the same nodes at a small scale. Either; the
  viewport rectangle has to be draggable.
- The citation picker's shape in the Findings tab, as long as citing the
  row the operator is reading is one click.
- The per-kind cap numbers, as long as each is reported.
- Whether `views._run_facts` grows `scope_allow` for the `authorisation`
  node or `graph.py` reads `config_json` itself. `campaign_graph.py`
  already has a note on that trade; follow whichever it says.
- Whether `set_by` is writable through the API. It is not, this round:
  the operator is the only writer and the column exists for a later
  automatic check to be told apart.

