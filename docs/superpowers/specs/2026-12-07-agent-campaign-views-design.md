# Three views onto a campaign: the path, the findings, the model

**Date:** 2026-12-07
**Branch:** `feat/operator-look-verified`
**Status:** built
**Predecessors:** `2026-11-08-agent-llm-providers-design.md` (the
provider chain whose answering link these views name),
`2026-12-01-operator-shell-glass-look-design.md` (the surface language
and the sprite the new regions are drawn in),
`2026-12-02-listener-console-design.md` (the precedent for a dense,
live console mounted beside the terminal).

## Why now

Five things are true on this branch and were measured here.

| What | Measured | Where |
|---|---|---|
| A finished campaign has exactly one readable artefact | `/status` lists `recent` runs and the only thing hanging off them is the **Report** button; every other `/campaign/<id>/…` route resolves through `manager.get()`, which knows live campaigns only. A run that ended has no path, no finding list and no token accounting reachable from the interface. | `service.py:291-318`, `409-411`, `683-692` |
| The store holds far more than the drawer shows | `tasks` carries lane, phase, status and result; `findings` carries `evidence` and `proof_basis`; `approvals` carries the whole classification and the EV arithmetic with its decider; `score_events` carries every scored outcome and the detection flag; `llm_interactions` carries one row per model call with the provider and model that **answered**, the token counts, the latency, the status and the error. The drawer renders eleven numbers out of all of it. | `schema.sql:5-140`, `agent.js:869-924` |
| Some attributions are in the store and nothing reads them | `tasks.phase` places a task in a phase. `llm_interactions.caller_context` is `"orchestrator"` or `"executor:<task name>"`, so a model call can be attributed to the task it served. `approvals.classification_json` carries the risk table's `phase` for the action. `findings.source` is `"orchestrator"` or `"executor"`, which is the difference between a finding the planning loop wrote and one a dispatched task wrote. | `orchestrator.py:399`, `649`, `628`; `gate.py:282`; `safety.py:33-36`; `memory.py:102`; `recon.py:74` |
| Other attributions are **not** in the store | `findings` has no task and no phase column. `score_events` has only `run_id`. `tasks.beacon_agent_id` and `tasks.c2_task_id` exist in the schema and **nothing in `software/` ever writes them** — `create_task` does not take them. `llm_interactions.request_id` is the same: declared in `_LLM_FIELDS`, written by nobody. | `schema.sql:27-28`, `126`; `queries.py:105-112`, `492-505`; `grep` over `software/**.py` finds no writer |
| The token budget is knowable per run and is shown only while the run lives | `runs.config_json` holds `{"beacons", "restore_interval", "campaign": {…max_tokens_total…}, "agent": {provider, model, capability_tier}}`, and `get_run_token_summary` already sums the spend. The drawer puts the two together; nothing does once the campaign is out of the manager. | `orchestrator.py:794-812`, `queries.py:508-515`, `agent.js:905` |

None of this is a defect in behaviour. It is a campaign that records
carefully and then hands the operator a stream, eleven numbers and a
Markdown file — and four attributions sitting unread in columns that
already carry them.

## Intent

An operator opens a campaign — the one running now or one that ended
last week — and reads it back three ways.

**The path** draws what happened as a shape: the run, the phases it
moved through, the tasks each phase dispatched, and the model calls each
task spent. Findings, knocks and detections hang off that shape exactly
where the store can carry them, and where it cannot, the view says which
column is missing instead of guessing.

**The findings** are a working list, not a report appendix: grouped by
host, by phase and by type, each one's evidence one click away with its
`proof_basis` on the row, filterable, exportable, and carrying a triage
the operator sets — a status and a note — which then travels into the
Markdown deliverable.

**The model** is accounted for: what each run and each task spent, which
link of the fallback chain actually answered, how the spend stands
against the budget the run was started with, and the prompt and the
response **only where `llm_log_level` really wrote them** — with the
reason stated where they are absent.

Each of the three is reachable twice: as a tab beside the existing
stream for one campaign, and from a cross-run panel that spans every
campaign in the store.

## Goals

- **Three views, two ways in each.** A tab strip beside the stream for
  the campaign being watched; the same three views in the side panel for
  any run id in the store, running or finished; and a cross-run panel
  that answers for the whole store.
- **Read-only over what the agent already writes.** No new column the
  agent fills, no new write path in the orchestrator, no change to what
  a campaign records. The one exception is the operator's own triage,
  below.
- **Attribution is proved or named.** Every edge the path draws carries
  the column it rests on. Every missing edge is a sentence naming the
  column that would carry it. Nothing is placed by guesswork, and no
  view infers a link the database cannot support.
- **Triage is add-only and survives an old store.** Two nullable
  columns, `findings.triage_status` and `findings.triage_note`,
  registered in `db._ADDED_COLUMNS` so a store written before they
  existed opens, migrates in place and keeps every row. Read by the
  Markdown report.
- **The LLM view never invents text.** A prompt or a response is shown
  when the row has one. When it does not, the view says why: the log
  level was not `full` when the call was made, or the call failed and
  there was no response to write.
- **New endpoints in the agent service only.** Reached through the C2's
  existing `/api/ai/<path>` proxy. No route on the beacon-side socket,
  and `server.py` is not touched.
- **The degradation contract is unchanged.** The C2 imports and runs
  without `software/agent/`; a missing agent service still costs exactly
  one greyed-out button and nothing else; every request still goes
  through `aiCall()`, the single choke point.
- **No secret is visible.** No token, no API key, no prompt text that
  the run did not itself choose to store.
- **Nothing from outside this repository.** No third-party JavaScript,
  no font, no icon set. The canvas pivot map is the repository's
  precedent for drawing a graph without one.
- Labels stay English.

## Non-goals

- **No operator-drawn target canvas.** That is its own goal and is
  explicitly outside this cut.
- **No new attribution written by the agent.** Giving `findings` a
  `task_id`, or filling `tasks.beacon_agent_id`, would make two of the
  path's edges provable. It is the right fix and it is a change to what
  the agent records, which this round is not. The views name the gap so
  that the next round has a measured reason.
- **No editing of anything the agent wrote.** Triage is the operator's
  own column; a finding's data, evidence and proof basis are not
  editable here.
- **No live-tailing of the cross-run panel.** It is a snapshot with a
  Refresh button. Only the pane's active tab follows a running campaign.
- **No second report format.** The Markdown report stays the
  deliverable; the findings view's export is CSV for a spreadsheet and
  JSON for a pipeline, and neither is presented as the deliverable.

## Approaches

Three ways to get a campaign's history in front of the operator were
considered.

**A. Widen `/campaign/<id>` and render in the drawer.** Cheapest: no new
routes, no new regions. Rejected on two measurements. `campaign_status()`
is built by the live `Campaign` object, so it cannot answer for a
finished run at all — which is most of the runs an operator wants to
read. And the drawer is 270 px wide and already holds eleven rows and
the knock cards; a path tree and a findings list do not fit beside them
without taking the space the knocks must never lose.

**B. Three store-backed endpoints and a tab strip (chosen).** The views
read the store by `run_id` the way `report` already does, so a finished
run answers exactly as a running one does. They mount in the pane as
tabs beside the stream, and in the side panel for any run id — one
renderer, two mount points. Costs five new routes and a tab strip in a
head that already has a toggle. Buys the finished-run case, which is the
whole point, and keeps the drawer's job intact.

**C. Export-only: a richer report and a JSON dump.** No interface work
at all; the operator reads a file. Rejected because the question "which
task spent those 40k tokens, and on which link" is a navigation
question, and because the triage the findings view exists to collect has
nowhere to be entered in a file that is generated and thrown away.

**The path is drawn as a DOM tree, not on a canvas.** The canvas pivot
map is the repository's precedent for a graph, and it is the reason no
library is needed — but what the path shows is a strict hierarchy of
mostly-text nodes: task names, command excerpts, token counts, the
sentence naming a missing column. A nested list with CSS rails is
selectable, findable with the browser's own search, reachable by a
screen reader, reflows when the pane is resized, and needs no font
metrics. A canvas would buy free-form placement that a tree does not
need. If a later round draws the campaign as a real graph — one with
edges that cross — the pivot map is where to start.

## The data, and what it can carry

Everything below is read; nothing is written except the two triage
columns.

### What the store proves

| Edge | Carried by |
|---|---|
| run → phase | `DISTINCT tasks.phase` for the run, plus `runs.phase` as the phase it had reached |
| phase → task | `tasks.phase` |
| task → model calls | `llm_interactions.caller_context = 'executor:' \|\| tasks.name` |
| run → orchestrator's model calls | `llm_interactions.caller_context = 'orchestrator'` |
| phase → knock | `approvals.classification_json.phase` — the risk table's phase for that action class, written when the request was made |
| run → finding, planning side | `findings.source = 'orchestrator'`: `remember_finding` is an orchestrator tool, so the finding belongs to the planning loop and to no task |
| run → detection | `score_events.detected = 1` |
| answering chain link | `llm_interactions.provider` and `.model` are whichever link served that turn; `runs.config_json.agent` names the primary the run started with |
| spend against budget | `SUM(total_tokens)` against `runs.config_json.campaign.max_tokens_total` |

### What the store does not prove, and how each is said

| Missing edge | What the view does |
|---|---|
| **finding → task.** `findings` has `run_id`, `host` and `source`, and no task id. | A finding with `source = 'executor'` was written by *some* dispatched task; which one is not recorded. It hangs on the run under *Written by a task the store does not name*, with the sentence. It is **not** placed under a task by timestamp. |
| **finding → phase.** No phase column. | The findings view groups by phase using the same fact: `source = 'orchestrator'` findings are the planning loop's, the rest are a task's, and the bucket for the rest is *phase not recorded*. The column header says `phase (recorded?)` and the empty bucket carries the reason. |
| **task → beacon.** `tasks.beacon_agent_id` is in the schema and nothing writes it. | The task row shows `beacon: not recorded`, naming the column. The run's beacons are shown at the run node, from `config_json.beacons`, which is where the fact actually lives. |
| **model call → task, when two tasks of one run share a name.** `caller_context` carries the name, not the id. | The calls are attributed to every task with that name, and both task nodes carry *this name is shared by N tasks of this run, so these calls cannot be split between them*. Counted, so the ambiguity is visible rather than averaged away. |
| **detection → task or phase.** `score_events` has only `run_id`. | Detections hang on the run, with the column named. |
| **model call → request id.** `llm_interactions.request_id` is never written. | Not shown at all. A column that is always NULL is not a field; mentioning it would suggest it means something. |

That table is the view's own content, not only this document's: the
three endpoints each return a `gaps` list of exactly these sentences,
and the interface renders them where the gap is.

## The triage columns

```
findings.triage_status   TEXT   nullable
findings.triage_note     TEXT   nullable
```

Registered in `db._ADDED_COLUMNS`, which already carries `evidence` and
`proof_basis` for the same reason: `schema.sql` is
`CREATE TABLE IF NOT EXISTS`, so a store created before a column existed
keeps its old table and every insert fails on the new name — and an
agent that cannot open its store cannot start, with the operator's whole
history inside it. Add-only: nothing is dropped and nothing is retyped.

`triage_status` is one of a closed list, as `proof_basis` is, and for the
same reason — the column exists to make triage comparable across runs,
which free text is not:

| status | means |
|---|---|
| `confirmed` | reproduced, or accepted as real on the evidence recorded |
| `needs-proof` | plausible and not yet proven; the evidence is not enough |
| `false-positive` | checked, and not real |
| `out-of-scope` | real, and outside what this engagement authorises |
| `reported` | written into the deliverable |

Clearing a triage sets both columns back to NULL, so "never triaged" and
"triaged as nothing" stay distinguishable. The note is capped at 500
characters; it is shown in the interface and in the report and is never
given to the model.

The report reads both: a triaged finding carries `· triage: confirmed`
beside its proof basis and its note as an indented line, and the summary
counts how many findings have a triage at all. An untriaged finding is
not labelled — the same rule the proof basis follows, where silence
beats a default that upgrades a guess.

## The endpoints

All in `software/agent/service.py`, all reached through the C2's
existing `/api/ai/<path>` proxy, which forwards GET and POST. Nothing is
added to `server.py`.

| Route | Answers |
|---|---|
| `GET /campaign/{run_id}/path` | the path for one run, from the store |
| `GET /campaign/{run_id}/findings` | that run's findings, with triage and the phase bucket |
| `GET /campaign/{run_id}/llm` | that run's model telemetry, per link and per caller, with the per-call list carrying sizes only |
| `GET /campaign/{run_id}/llm/{call_id}` | one call's prompt and response, or the reason there is none |
| `POST /finding/{finding_id}/triage` | sets or clears the operator's triage |
| `GET /store/runs` | every run in the store with its counts — the cross-run path index |
| `GET /store/findings` | every run's findings, capped, with the cap reported |
| `GET /store/llm` | every run rolled up, and the chain links across all of them |

Shape rules, following the service's existing ones: a named handful of
fields rather than `SELECT *` passed through; `{"error": …}` with 400 for
a form that cannot be used, 404 for an unknown run, finding or call;
every route behind the same token middleware; and the per-call text
fetched separately from the list, the way `/campaign/<id>/event/<seq>`
already separates an event's unclipped detail from the polled stream.

Why the store routes are `/store/…` rather than `/campaigns/…`: they
read SQLite and answer for runs the manager has never heard of, which is
the opposite of every existing `/campaign/<id>` route. The prefix says
so.

## The interface

### In the pane: a tab strip

`.ai-pane-head` gains `.ai-tabs`: **Stream · Path · Findings · LLM**.
Stream is what the pane does today and stays the default; the existing
Agent/All toggle belongs to Stream and is shown only while Stream is
active, because it means nothing for the other three. The stream keeps
its own `.ai-pane-body` untouched — the append-only render path and the
tests that pin it are not disturbed — and the three views mount in a
sibling `.ai-view` that is shown in its place.

A fourth poll, `view`, joins `stream`, `drawer` and `approvals`, so the
active tab follows a running campaign through the same backoff and
give-up machinery as the rest; it is a no-op while Stream is active or
no campaign is being watched.

### In the side panel: the same three, for any run

The status panel's campaign rows and its **Finished** rows each gain
**Path · Findings · LLM** beside **Report**. They open the view in the
side panel for that run id, with their own tab strip — which is how a
finished campaign gets tabs at all, since its pane was torn down when
the grace period ended.

A new section, **Across all campaigns**, carries the same three buttons
and opens the cross-run views: the run index with per-run counts, the
whole store's findings, and the whole store's token accounting with the
chain links that served it.

A view in the panel is a snapshot with a Refresh button. A view in the
pane follows the run.

### What each view draws

**Path.** A nested tree with CSS rails. The run node carries mode,
status, the phases it reached, its beacons and the primary model. Each
phase node carries its tasks; each task node carries lane, status, its
result's size with an excerpt, its model-call rollup, and the beacon
line that names the unwritten column. Knocks hang on their phase with
the EV line and the decider. The last node is *Not attributable to a
task*, holding the orchestrator's own calls, the planning loop's
findings, the task-written findings whose task is not recorded, and the
detections — each with its sentence.

**Findings.** A dense list, grouped by **host**, **phase** or **type**,
with counts per group. A row shows type, proof basis, the data, the
triage status as a chip, and a disclosure that opens the evidence
verbatim in a `<pre>`. The filter takes free text plus host, type, proof
basis and triage. Export writes CSV or JSON of what the filter currently
shows — stated on the button, because an export of a filtered list that
claimed to be everything would be worse than no export. Triage is set
from the row: a status and a note, posted to the service, with the row
re-rendered from the answer.

**LLM.** Three bands. *Per run*: calls, tokens in and out, the spend
against the budget as a gauge, errors, and the links that answered with
a note where a link is not the primary the run started with. *Per
caller*: one line per `caller_context`, resolved to a task where the
name resolves, with the ambiguity named where it does not. *Per call*: a
table of time, link, caller, tokens, latency and status; a row opens the
prompt and the response, or the reason there is none.

### Drawing

New rules in `agent.css` only, in the sheet's existing language: it
inherits `:root` from the page's inline style and redefines nothing, so
a colour changed there follows through. No new asset. No emoji — the
page draws its own icons, and the new regions use the same `.ico`
sprite through the page's `ico()` where they need a glyph, or plain text
where they do not.

## Tests

| What | Where |
|---|---|
| The store queries: every edge above, each ambiguity, each empty case; the phase bucket; the triage round trip and its closed list | `software/tests/test_agent_views.py` |
| The migration: a store written without the triage columns opens, gains them, keeps its rows, and opening twice is not an error | same file, following `test_agent_evidence.py`'s shape |
| The endpoints: shapes, 404s, the cap, the `gaps` list, no secret in any answer, the text-absent reason, and that a **finished** run answers | same file, on `AioHTTPTestCase` as `test_agent_service.py` does |
| The report reads the triage, and an untriaged finding is not labelled | `test_agent_report.py` |
| The GUI: the tab strip exists and Stream stays default, every new request goes through the one choke point, the triage list matches Python's, the new classes have rules | `software/tests/test_c2_agent_gui.py` |
| The GUI's pure functions, run in node: the findings filter, the grouping, the CSV escaping, the text-absent reason, the tree flattening | same file, with the `_run_in_node` harness already there |
| The documentation's facts: the triage vocabulary, the route list, the figure count and the section count | `software/tests/test_docs.py` |

`test_status_quo.py` must stay green untouched: nothing here is in
`server.py`, and the C2 still imports without the agent package.

## Figures

Three stills — `38_agent_path.png`, `39_agent_findings.png`,
`40_agent_llm.png` — from a real run: `tools/demo_env.py` for the C2 and
a live beacon, `tools/scripted_model.py` as the model, the agent service
as shipped, and the views reading that run's SQLite. A new storyboard,
`tools/storyboards/agent_views.json`, walks the campaign and then the
three tabs, with `name` per step so the files come out under the names
`docs/C2_DEMO.md` references. A `views` target in
`tools/capture_figures.sh` runs it.

The LLM still is shot at the shipped `llm_log_level` — `off` — so what
it shows is the default state **and** the sentence that explains the
absent text, which is the property that matters. The present-text branch
is covered by tests rather than by a committed prompt dump.

## What is left to the builder

- The exact SQL of each query, and whether the path is assembled in one
  statement per level or one per run. Either is fine; the attribution
  rules above are the contract.
- The tree's rail geometry and the gauge's colours, within the sheet's
  existing tokens.
- Whether the cross-run findings cap is 500 or 1000. It is reported
  either way.
- The CSV's column order, as long as every field a row shows is in it.

## What building it changed

Written after the fact, because a design that does not say where it was
wrong is a design nobody checks against the code.

- **The agent layer's one button had no route to the status panel.**
  With the service up and no campaign running, `agentOnButton` opens the
  campaign form — so the panel, the finished runs and their **Report**
  buttons were unreachable in the state an operator is in most of the
  time. Found by photographing a finished campaign's findings and having
  the capture time out looking for the panel. The form now carries a
  first row with **Service panel** and the three store-wide views. This
  is a pre-existing defect the views only surfaced; it is fixed here
  because without it half of "reachable twice" is not reachable at all.
- **The store-wide buttons are drawn only when the service answers.**
  With it down, that panel is the one thing the greyed-out button shows,
  and three buttons that could only report the same outage would make a
  missing service cost more than the one button the design promises.
- **A gap is a short marker on its row and one sentence in a footer.**
  The first build printed the whole sentence under every row it applied
  to, which was the same forty words three times in one screen —
  photographed, read, and changed.
- **The path shows a finding's evidence size, not its text.** A tree that
  unrolled every evidence block stopped being a shape after three
  findings. Reading evidence is the Findings tab's job.
- **An opened model call's detail goes above the call table.** Appended
  below eighteen rows it was a detail the operator had to go looking for;
  the figure of it showed nothing but the table.
- **The read models live in `software/agent/views.py`, not in
  `queries.py`.** That module's docstring claims all SQL access, and the
  attribution reasoning is not SQL. `queries.py` grew the row readers;
  `views.py` decides where each thing belongs and owns the gap sentences.
- **The per-call list carries `has_prompt` and `has_response` flags.**
  Without them an operator learns that `llm_log_level` was off by
  clicking five rows and reading the same sentence in each.
- **The view buttons carry `data-run` and `data-view`.** The storyboard
  clicks one finished run's Findings, and a second campaign in the list
  would otherwise move it.
- **A single run's findings are capped too, at the same 500.** The design
  left the cap to the builder and only for the cross-run list. But one
  run's answer is the one that carries the evidence, so 500 findings each
  citing the stored 4,000 characters is two megabytes on a view that
  refreshes every few seconds. Both answers are capped and both state the
  true count.
- **A finished campaign gets the pane and its tabs, not only the panel.**
  The design put a finished run's tabs in the side panel alone, on the
  grounds that its pane was torn down when the grace period ended. That
  reading left the sentence *"as a tab beside the stream and the drawer
  for one campaign, running or finished"* half satisfied. So **Show** on
  a finished run pins it: the pane comes back, its three tabs read the
  store, the grace teardown is skipped and a **✕** in the head is the way
  out. The live half keeps its own memory — the manager holds the last
  `KEEP_FINISHED` campaigns — so a 404 there stops that one poll, prints
  the sentence in the stream's empty state and in the drawer, and leaves
  the tabs working. Verified against a real run twice: once with the
  manager still holding it (25 stream lines, drawer `completed`), and once
  after restarting the agent service so the manager had forgotten it
  (pane still up 20 seconds in, Findings tab reading the store).
- **Pause and Stop grey out on a run that has ended**, and the head grew
  a close. Both became visible the moment a finished run could sit in the
  pane for longer than twelve seconds.
