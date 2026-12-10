# The goals reach the agent, and a task says which one it served

*Design, 2026-12-09.*

## Intent, and the why

Goals are already rows the operator writes: a sentence, a verdict
(`open`, `met`, `missed`, `abandoned`), and citations into findings,
tasks, approvals and score events that already exist. What they are not,
today, is anything the campaign can read. `Campaign._brief` names the
beacons, the enabled phases and "work through the phases"; the goals sit
in `goals` where nothing but the operator's own views touch them.

Two things follow from that, and both are losses:

* **The campaign is told what it is allowed to do and never what it is
  for.** The authorisation card on the canvas says so in as many words:
  *"This is the authorisation, not the objective: the store holds no
  intent for a campaign."* An orchestrator planning against an
  authorisation plans breadth, because breadth is the only thing an
  authorisation describes.

* **No task can say which goal it served.** The report lists goals and
  their citations; the citations are the *operator's* reading, written
  after the fact from the findings view. Nothing records what the
  planning loop thought it was working on, so "which goals did this run
  actually work on" has no answer at all.

This round closes both, and it closes them without moving the one thing
that must not move: **the judgement about a goal stays in the operator's
hand.**

## Goals

1. The first brief to the orchestrator names the goals in the run's
   scope — the run's own and the engagement's (`run_id IS NULL`) — with
   their text and their state, quoted as the operator's statement of what
   the campaign is for.
2. The brief says, in the same breath, that a goal is **not authority**:
   a goal text widens no scope, unlocks no phase and makes no refused
   action allowed.
3. `tasks` carries a nullable `goal_id`, set by the orchestrator when it
   dispatches, out of the goals the brief named.
4. An unknown goal, or one outside the run's scope, comes back to the
   model as a tool error and costs nothing else.
5. The graph and the path view draw that link as **recorded provenance**,
   kept distinguishable from an operator's citation.
6. The report says which goals the run worked on and which tasks served
   them.

## Non-goals

* A goal that changes what the fence allows. The scope, the risk table,
  the eight never-allowed actions and the EV gate decide, unchanged.
* A second place a goal's state can come from.
* The operator's `note` on a goal in the model's context. The brief
  carries the text and the state, which is what a mandate is; the note is
  the operator's own reasoning, often about the client rather than the
  network.

## Anti-goals — what would make this a failure even if it worked

* **A derived verdict.** Any rule of the shape "met once a finding of
  type X exists" is a classifier nobody asked for, wearing the
  operator's name on its mistakes.
* **A tool that writes `goals.state`.** The model may read the goals and
  may say which one a task served. It may not answer one.
* **A link that reads as a judgement.** `tasks.goal_id` is the planning
  loop's own account of its work. Drawn the same way as a citation, it
  would be read as the operator having endorsed it.
* **A goal that quietly widens the fence.** A goal text naming a host
  outside the scope must change nothing whatsoever about what is
  reachable.

## Explicitly out of scope

Each of these would create a second planner or an ambiguous axis:

| Left out | Because |
|---|---|
| Dependency edges between goals | A second planner: the order of the work would then come from the goal graph and from the phases at once. |
| A gate holding a goal until its predecessors are met | Same, with the engine enforcing it. |
| A third campaign mode | The mode axis answers one question — who answers the knock — and a third value would make it answer two. |
| Anything automatic that sets a goal state | The anti-goal above, directly. |

## Constraints that do not move

* The C2 runs and imports with no agent package present.
* A missing agent service costs exactly one greyed-out button.
* No new dependency in `software/requirements.txt` or
  `software/agent/requirements.txt`.
* No secret becomes readable in any view.
* No third-party JavaScript.
* `software/tests/test_status_quo.py` stays green.

## Approaches considered

### A. A goal is a tool the model calls (`get_goals`, `set_goal_state`)

The orchestrator asks for the goals when it wants them and answers them
when it believes one is reached.

*Rejected.* `set_goal_state` is the anti-goal in tool form. And
`get_goals` alone is worse than the brief: the goals would reach the
model only if it thought to ask, so a run's plan would depend on whether
a turn happened to spend a call on it. The objective of the campaign is
not optional context.

### B. The brief names the goals; the task's goal is inferred afterwards

The brief carries the mandate, and which goal a task served is worked out
later — from the phase, the task name, the findings it produced.

*Rejected.* That is a classifier, one step removed. This project's whole
attribution discipline exists against exactly this: `views.GAPS` names
four edges the store does not carry and refuses to place any of them by
timestamp, because "a view that guessed would be read as one that knew".
An inferred goal link would be the fifth, and the first one shipped.

### C. The brief names the goals, and the orchestrator records the link at dispatch *(chosen)*

The brief quotes the goals. `dispatch_task` and
`dispatch_parallel_tasks` take an optional `goal_id`; the campaign checks
it against the goals in scope and writes it to `tasks.goal_id`. An
invalid number is a tool error and nothing else.

*Chosen*, because the link is then a **record of a statement that was
actually made**, at the moment it was made, by the party that made it —
which is the only kind of edge this codebase draws. It needs one nullable
column, one optional tool argument and no inference anywhere.

The cost is honest and worth naming: the model may name the wrong goal,
or none. A task with `goal_id` NULL is the ordinary case and says
nothing; a task with a goal names what the planning loop said, and the
views say that is what it is.

## What changes

### The store

`tasks.goal_id INTEGER`, nullable, registered in
`db._ADDED_COLUMNS` so a store written before this round gains it in
place.

**No foreign key, and that is a decision rather than an oversight.**
`goal_citations.goal_id` has one, and `delete_goal` deletes the citations
first — a citation without its goal is nothing. A task is not like that:
the task is the campaign's work and the goal id is a note on it. With a
foreign key, deleting a goal a task had served would either fail (taking
the operator's own delete route with it) or have to clear the column
(erasing recorded provenance to make a delete succeed). Neither is
acceptable, so the column carries no key and the *reader* resolves it —
exactly as `goal_citations.ref_id` is resolved, and a goal that is no
longer in the store is reported as that.

### The brief

`Campaign._brief` grows a section, and only when the run has goals in
scope. A run with none gets byte-for-byte what it gets today.

The section states four things: that these are the operator's own
sentences; that they are the campaign's declared mandate; that they are
**not authority**; and that the verdict is not the model's to give. Each
goal is listed as its id, its scope, its state and its text in quotes.

### Dispatch

`dispatch_task(task_name, task_description, goal_id=None)` and
`dispatch_parallel_tasks([{name, description, goal_id?}])`.

The tool checks the shape (a whole number, and `bool` is not one). The
campaign checks the scope: a goal of this run or of the engagement.
Anything else returns

```
{"error": "...", "goals_in_scope": [{"goal_id": 3, "state": "open",
                                     "text": "..."}]}
```

and dispatches nothing. Handed back rather than raised, for the reason
`log_discovery` already states about `proof_basis`: a tool that crashes
on a wrong value costs the whole task, and the model can name a goal it
can actually see on the next turn. `dispatch_parallel_tasks` refuses the
whole batch, which is the rule it already follows for a missing name.

### The views

A new edge family, `served`, from a task's card to a goal's, basis
`tasks.goal_id`. It is **not** `cites`:

| | `cites` | `served` |
|---|---|---|
| who wrote it | the operator, after the fact | the orchestrator, at dispatch |
| the column | `goal_citations` | `tasks.goal_id` |
| what it claims | this row is why I say so | this is what I was working on |

They get different families, different labels, different colours and
their own legend rows, and both the task card and the goal card carry one
sentence — `views.GOAL_LINK_NOTE`, spelled once — saying which is which.
The path view's task row carries the same sentence beside the same basis.

### The report

The Goals table grows a **Worked on by** column naming the tasks that
were dispatched for each goal, and a goal nothing was dispatched for says
so. The closing paragraph is rewritten (below).

## The one sentence that moves

`docs/AGENT.md` says, today:

> *met* is the **operator's** word: nothing in this system derives a
> goal's state from the rows, and the model is **never told** the goals.

The second half falls. The reason goes beside it: a model that is told
nothing about the objective cannot say which goal a task served, and the
only alternative to telling it was inferring the link, which is the
guess this project refuses everywhere else.

What still holds, and is what the three pins now point at:

* nothing derives a goal's state from rows;
* `met` is the operator's word;
* **no tool can write `goals.state`**;
* `set_by` stays `operator`;
* a goal marked met with nothing cited is drawn, written and reported as
  exactly that.

The three pins:

| Pin | Was | Becomes |
|---|---|---|
| `test_agent_report.py:357` | `"never told" in section` | the section says no tool writes a goal's state, and that the brief naming the goals is not a verdict |
| `test_docs.py:5176` | `"never told" in section` | the demo page says the same |
| `test_docs.py:5254` | `"never told" in the README row` | `"no tool"` in the README row |

## Done means

* New and moved tests in `software/tests` showing:
  the brief names the goals in scope and no others; a run with no goals
  has an unchanged brief; no tool can write a goal's state; `goal_id`
  survives a store written before it; an invalid goal reference comes
  back as a tool error; the views separate recorded provenance from a
  quoted citation.
* `python3 -m unittest discover -s software/tests -t . -v` under Python
  3.9, with green Linux CI as the run that counts, for the reason
  `ci.yml` gives about itself.
* `test_status_quo.py` green.
* `docs/AGENT.md` and `README.md` at the state of the moved property.
* A real run with two goals set before it, through `tools/demo_env.py`
  and `tools/scripted_model.py`, with the assignment read in the Graph
  view — and a newly shot figure only where a figure claims something
  other than what the page shows.

## Left to the builder

* The exact wording of the brief's section, within the four things it has
  to state.
* The colour and the dash pattern of the `served` edge, within
  "distinguishable from `cites` at a glance".
* Whether the goal card counts the tasks that served it on the card or
  only in its facts.
* The shape of the `goals_in_scope` list in the tool error.

## Settled while building

| Question | Settled as | Because |
|---|---|---|
| Foreign key on `tasks.goal_id`? | **No.** The reader resolves it. | A key makes deleting a goal a task served either fail — taking the operator's own delete route with it — or clear the column, which is erasing a record to make a delete succeed. |
| Does a `served` edge get an `elsewhere` stub when its task is past the cap? | **No.** The goal's line carries both numbers. | The `omitted` card for `task` already names that absence; a second stub on the same rows reports it twice. |
| Is `served_by` capped? | **Yes, `views.SERVED_CAP` = 20**, with the true count beside it. | Citations are uncapped because the *operator* writes them one at a time. This column is written by the *model*, once per dispatch, in batches: a thousand tasks is 1.6 MB across twenty goals, re-sent every four seconds. |
| Does the operator's `note` reach the model? | **No.** Text and state only. | A note is their own reasoning and frequently about the client rather than the network. The brief is the mandate, not the file. |
| Does the brief carry the goals of the *store*, or of the run's scope? | The run's scope: its own goals and the engagement's. | Anything wider is a read across engagements in a store that holds several. |
| Where is an out-of-scope `goal_id` refused? | In the campaign, not the tool. | The scope of a goal is a fact about the run, and the column carries no key, so this is the one place that can refuse a number the store would accept. |

## Open after this round

Each of these is recorded rather than deferred silently:

* **`tools/campaign_graph.py` draws no `served` edge.** The offline
  reader takes `views.path`, so a task's goal is in its answer and it
  uses none of it. Left as it was for the reason the previous round left
  it: a portrait, static, fully expanded document figure and a landscape,
  pannable, condensed canvas want different layouts. `docs/AGENT.md` says
  so, because figure 41 comes out of that tool and the absence there is
  not an absence in the store.
* **`set_by` is still not writable through the API.** Unchanged from the
  round that added it. It exists so a later automatic check could be told
  apart from a person; nothing automatic exists, and nothing in this
  round creates one.
* **A `served` edge is not drawn on the store-wide canvas.** It draws
  campaigns, not tasks. Each goal's line says *none drawn here* so the
  absence of edges is not read as an absence of work.
* **The figure shows two engagement goals and no run-pinned one.** A goal
  pinned to a run needs the run to exist, so a goal the brief can quote
  is either the engagement's or one written for a *later* campaign. Both
  scopes are covered by tests and by the page's own table; the figure
  shows the one an operator can actually set before launching.
