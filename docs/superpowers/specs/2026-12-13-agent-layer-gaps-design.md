# Five gaps in the agent layer, and the order to close them

**Date:** 2026-12-13
**Branch:** `main`, at `ea3215d`
**Subject:** what the autonomous agent layer (`software/agent/`) does not
record, does not preview and does not classify — six candidates with a
verdict, an effort estimate and the named collision with this
repository's hard promises and its documented Known limits, plus four
features that can only arrive behind a switch

**Deliverable:** this document. No runtime code, configuration,
dependency file or test changes.

---

## Where this came from, and what it rests on

This assessment began as an evaluation of an external reference
implementation of the same idea — an LLM-driven offensive agent with
scope enforcement, goal planning, tool metadata, a typed error taxonomy
and campaign reporting. **That comparison is deliberately not reproduced
here.** Most of what it turned up was either inactive upstream or
something this repository already does better, and naming a third
party's defects is not this document's job.

What survived the comparison is the part that is about *us*: six places
where the agent layer is thinner than it should be, each established
from this repository's own code. **Every claim below cites a file and a
symbol here**, and nothing rests on the external reading. Where an
external idea shaped a recommendation, the recommendation is still
implemented out of machinery this repository already has.

**No external code is proposed for reuse**, so no third-party
attribution obligation arises. That was checked deliberately: the one
candidate where copying would have been tempting (an out-of-scope CIDR
complement) is not recommended, and the rest are built from
`software/agent/`'s own parts.

### The three buckets

Findings stay visibly apart throughout:

- **Confirmed** — read in the code, cited by path and symbol.
- **Approximated** — inferred, with the basis named.
- **Unverifiable** — could not be settled, with the reason.

A verdict never rests on an approximated finding without saying so.

---

## The hard promises, and one that no test actually holds

Five promises constrain every candidate. Four are asserted by tests. The
fifth is asserted by a comment, and finding that out is the most useful
thing in this document.

| # | Promise | What holds it |
|---|---------|---------------|
| 1 | **The four pinned agent dependencies.** `aiohttp==3.13.5`, `croniter==7.0.0`, `requests==2.32.5`, `pyyaml==6.0.3` — `software/agent/requirements.txt:24-27` | The **form**: `software/tests/test_requirements_pins.py:64` `test_every_requirement_names_one_version`, `:74` `test_no_floor_or_range_survives_in_them`. The **presence** of the four and the absence of an SDK: `software/tests/test_agent_deployment.py:78` `test_the_agent_declares_what_it_actually_imports`, `:82` `test_no_vendor_llm_sdk_is_declared`. **The count: nothing — see below** |
| 2 | **The eight of the implant.** `scapy`, `pyaudio`, `numpy`, `pyyaml`, `requests`, `colorama`, `dnspython`, `cryptography` — `software/requirements.txt:31-38` | `software/tests/test_requirements_pins.py:122` `test_the_same_eight_distributions_and_no_more`, against `EXPECTED` at `:119-120` |
| 3 | **The stdlib-only beacon.** `software/c2/beacon.py:7` declares *"Zero external dependencies — stdlib only."* | `software/tests/test_way_out_handoff.py:1488` `test_the_beacons_module_level_imports_are_still_stdlib_only` — an **AST walk**, not a text search |
| 4 | **The C2 runs unchanged without the agent package.** | `software/tests/test_status_quo.py:98` `test_server_imports_with_the_agent_package_unavailable`; `:105` `test_server_source_has_no_agent_import`; `:127` `test_requirements_name_no_vendor_sdk`; `:231` `test_shipped_config_has_the_agent_block_disabled` |
| 5 | **Root privileges on the C2 host.** | `software/tests/test_shipped_image.py:471` `test_the_image_declares_a_non_root_user`; `:502` `test_the_compose_service_asks_for_root_in_one_visible_line`; `software/tests/test_agent_deployment.py:138` `test_the_image_does_not_run_as_root` |

### Promise 1's count is held by prose, and that is a finding

**Confirmed.** The document that started this assessment claimed a fifth
pinned agent dependency would turn
`software/tests/test_agent_deployment.py:78` red. **It would not.** That
test is an `assertIn` loop:

```python
# software/tests/test_agent_deployment.py:78-80
def test_the_agent_declares_what_it_actually_imports(self):
    for package in ("aiohttp", "croniter", "requests", "pyyaml"):
        self.assertIn(package, self.reqs, package)
```

It asserts the four are **present**, not that they are the **only** four.
`software/tests/test_requirements_pins.py:64` constrains the *form* of a
declaration — an exact `==` pin matches its regex whatever the package
is — and `:122` reads `software/requirements.txt`, not the agent's file,
where `cryptography` is already in `EXPECTED` (`:119-120`).

**No test in this repository counts the agent's distributions.** A fifth
exact pin leaves the whole suite green. What the promise actually rests
on is prose — `software/agent/requirements.txt:1-23` — plus the two tests
that keep the lists *separate* rather than *short*:
`software/tests/test_agent_deployment.py:90`
`test_the_file_says_why_it_is_separate` and `:95`
`TestTheC2SetDidNotGrow`.

The nearest real tripwire is unnamed in the table:
`software/tests/test_requirements_floors.py` goes red only if a new agent
pin **disagreed** with `software/requirements.txt:38`'s
`cryptography==50.0.2`, because a floor an exact pin satisfies is not a
conflict (`test_requirements_floors.py:110-118`).

**The consequence runs through the whole document.** Three of the four
switches in [the switches section](#the-four-that-can-only-arrive-behind-a-switch)
guard promise 1, so adopting any of them means **writing the test that is
missing**, in the shape of `test_requirements_pins.py:122`'s
`assertEqual(names, EXPECTED)` applied to the agent's file. That test is
worth writing on its own merits, independently of any candidate.

### Promise 5 is the other one that is easy to misread

**Confirmed.** The C2 service *does* run as root, deliberately and
visibly: `software/c2/docker-compose.yml:21` is `user: "0:0"`, and the
comment above it at `:19-20` says why — *"Responder and a raw-socket
`nmap -sS` are what stop"* without it.
`software/tests/test_shipped_image.py:502` requires that line to exist
**and** requires `NET_RAW` **and** requires something beside it to name
Responder. The shipped images nevertheless declare a non-root default
(`USER raccoon`, `software/agent/Dockerfile:55`), so *"privilege stops
being the default nobody chose"*
(`software/tests/test_shipped_image.py:457-462`).

So the promise is not "nothing may be root". It is: **the C2's root is
already spent, named and justified; the agent's is not.** A candidate
needing root cannot live in the agent, and putting it in the C2 collides
with promise 4 instead.

---

## The six gaps, measured

Each is a grep that comes back empty or nearly so, run against
`software/agent/`, `configs/` and `docs/AGENT.md` at `ea3215d`.

```openui-lang
root = Stack([hdr, tbl])
hdr = Text("**What the agent layer does not have.** Measured, not estimated — each row is a search that returns nothing.")
tbl = Table(["Gap", "Evidence", "Candidate"], [["No dry-run or preview of any kind", "0 hits for dry.run|dry_run|preview|what-if, beyond one event-stream clip length", "4.1 adopt"], ["Findings carry no task, no phase; tasks no beacon", "docs/AGENT.md:1649, five columns nobody writes", "2.4 adopt"], ["No MITRE technique anywhere", "0 hits for mitre|att&ck|T1nnn", "2.1 adopt"], ["Refusals are prose, not codes", "no refusal_code column or constant", "3.1 adapt"], ["No account-lockout tracking", "0 hits for lockout", "3.2 adapt"], ["Scope enforcement is in-process only", "1 hit for iptables|nftables|seccomp, a comment", "1.5 switch"]])
```

**Confirmed, each measured at `ea3215d`:**

- **No dry-run.** A grep for `dry.run|dry_run|preview|what-if` across
  `software/agent/` returns **zero** once `_DETAIL_PREVIEW` — an
  event-stream clip length at `software/agent/orchestrator.py:117` — is
  excluded. The nearest thing is `enforce_scan_limits` rewriting a
  command and reporting it back as `effective_command`
  (`software/agent/executor/__init__.py:36-39`).
- **No MITRE field.** A grep for `mitre|att&ck|T1[0-9]{3}` across
  `software/agent/`, `configs/` and `docs/AGENT.md` returns **zero**.
- **No lockout, honeypot, canary, tarpit or deception handling.** A grep
  across `software/agent/` returns **zero**. The nearest thing is the
  five-signal detection scanner at `software/agent/gate.py:140-155`
  (`_SIGNALS` at `:113-137`), which is a different axis.
- **No checkpointing.** A grep for `checkpoint` across `software/agent/`
  and `docs/AGENT.md` returns **zero**. Pause and resume exist and are
  real — `pause()` at `software/agent/orchestrator.py:326`, `resume()` at
  `:338`, crash recovery via `restore_orphans` at `:981` — but the
  conversation is deliberately not preserved: `_brief(resumed)`
  (`:496-504`) tells the model *"Your earlier conversation is gone, but
  the work is on record: read it first."*
- **No `cryptography` dependency.** A grep across `software/agent/`
  returns **zero**, and `software/agent/secret.py:20-22` imports only
  `os`, `stat` and `typing`.
- **No OS or transport-level scope enforcement.** A grep for
  `iptables|nftables|netns|seccomp|apparmor` returns exactly **one** hit,
  a comment at `software/agent/executor/router.py:148`.

### What is already strong, and must not be traded away

Three mechanisms set the bar that candidates below have to clear.

**Scope is total and fails closed.** `software/agent/scope.py` is 632
lines with no I/O, no DNS and no OS call except `socket.inet_aton` for
parsing (`:242`). `check` (`:525-541`) wraps the private `_check`
(`:543-579`) in `except Exception` and refuses (`:539-541`). `allow` is
parsed `strict=True` and `deny` `strict=False` (`:521-523`) — *"a typo
must not widen the authorisation"* (`:517`). The single enforcement call
is `software/agent/executor/router.py:415`, inside `_screen`
(`:392-462`), and `router.py:2-7` says why it lives there and not in a
tool: *"they live here, outside anything the model can call, so that it
cannot skip one by not asking."* `Router._resolve_host` (`:300-323`)
reads only this run's findings, because a lookup during an engagement
may go to the client's own resolver.

**Risk is priced, not labelled.** `safety.RISK_TABLE` rows are
`Classification` namedtuples carrying
`tier, action_key, action_class, points, p_success, p_detect, phase, reason`
(`software/agent/safety.py:33-36`, table at `:342-473`), matched by regex
inside the router, and `classify` (`:1152`) is where a phase ceiling and
a tier promotion actually bite. The gate computes
`ev = points * p_success - risk_coefficient * p_detect`
(`software/agent/gate.py:348-378`), with `p_detect` rising per recorded
detection (`:196-203`).

**Finding quality is categorical and partly the operator's.**
`PROOF_BASES = ("executed-live", "executed-lab", "inferred")`
(`software/agent/store/queries.py:139`) with the reason beside it —
*"Three values and no free text: the column exists to stop 'probably'
and 'seems to'"* (`:136-138`). `EVIDENCE_LIMIT = 4000` (`:144`) truncates
with a visible marker. `TRIAGE_STATUSES` (`:190-191`) is **operator-only**:
`software/agent/store/db.py:43-46` — *"written by nobody but the
operator… The agent never reads or writes these."*

---

## The candidates

Six candidates, ordered by the priority the evidence supports. Each
carries a verdict, a reason, an effort estimate and the named collision
with the hard promises and with `docs/AGENT.md`'s Known limits.

Effort is in engineer-days for implementation plus tests, assuming this
repository's test culture — a test per claim, with the reason written
beside it — which is most of the cost.

**How the order was derived.** Value over effort ranks
4.1 (9/4 = 2.25), 2.1 (8/4 = 2.0), 3.1 (6/5 = 1.2), 2.4 (8/9 = 0.89),
3.2 (6/7 = 0.86), 1.5 (7/14 = 0.5). That is then **topologically sorted
by dependency**, which moves two: 2.1 cannot precede 2.4, because a
technique on a finding carrying no task and no phase cannot be placed in
a run; and 3.1 earns most of its value only after 4.1, because a preview
that answers with a code is queryable where one that answers with prose
is not.

```openui-lang
root = Stack([hdr, chart])
hdr = Text("**Value against effort.** A candidate behind a switch keeps its effort so the cost of reconsidering it stays visible.")
chart = BarChart(["4.1 Dry-run", "2.1 MITRE field", "2.4 Attribution", "3.1 Refusal codes", "3.2 Lockout", "1.5 Scope firewall"], [Series("Value (1-10)", [9, 8, 8, 6, 6, 7]), Series("Effort (days)", [4, 4, 9, 5, 7, 14])])
```

---

### 4.1 — A dry-run preview of a command

**Verdict: ADOPT.** Highest priority.

> **Implemented on 2026-12-14.** `Router.preview_command`
> (`software/agent/executor/router.py`), `Gate.preview`
> (`software/agent/gate.py`) and
> `POST /api/ai/campaign/<id>/preview` (`software/agent/service.py`),
> documented at `docs/AGENT.md` under the approval gate. It came in at
> the estimated 4 days of work. **Three things the estimate did not
> foresee**, recorded here because the next candidate inherits all three:
>
> 1. What the screen learns has to travel on a `_ScreenNotes` the
>    **caller** owns rather than a field on the router, because
>    `dispatch_parallel_tasks` runs several executors against one `Router`
>    concurrently. Correct by construction, and **not** held by a test —
>    in preview mode `_screen` never awaits, so the race is latent and no
>    test can tell the two designs apart. Written down rather than
>    claimed, after a concurrency test that passed against the broken
>    design too.
> 2. The first agreement test ran every case against a gate that allowed
>    everything, so the one branch the preview got wrong was the one
>    branch no case reached — a gate refusal came back without a reason.
> 3. `Gate.preview` first duplicated `request`'s tier branch behind a
>    comment defending the duplication. The two copies disagreed about an
>    EV refusal's wording within a day; `_triage` and `_knock_route` now
>    decide once for both. **The lesson for 2.4 and 2.1: a second copy of
>    a decision drifts even when a comment says it will not.**
>
> The dependency-count test this document calls a prerequisite was written
> first, as `TestTheAgentsFileHasNotGrown` in
> `software/tests/test_requirements_pins.py`.

**Reason.** The best value over effort here, and the only candidate whose
mechanism is entirely this repository's own. There is no preview at all
today, and every piece one needs already exists and already runs before
execution.

The unit is a *command*, not a plan, and the two checks that decide its
fate — `safety.classify` (`software/agent/safety.py:1152`) and
`scope.check` (`software/agent/scope.py:525-541`) — are already called
inside `Router._screen` (`software/agent/executor/router.py:392-462`),
already outside the model's reach by design (`router.py:2-7`). A dry-run
is therefore: run `_screen` and stop before `_execute`. The answer it
returns — refused by scope and why, which tier, which `RISK_TABLE` row,
the computed EV, whether a knock would be raised, and the
`effective_command` after `enforce_scan_limits` rewrites it — is
assembled from functions that exist.

**Two precisions, because the obvious version of this is wrong.**

*They are not pure functions.* `scope.check` is invoked with
`self._resolve_host` (`router.py:300-323`), whose body runs
`queries.get_findings_by_host(...)` — a database read — and
`safety.classify` takes `self._uplink_check(beacon_id)`, a closure over
`self._uplinks`. What they are is **C2-free**: `target_kind`
(`router.py:263-282`) reads the in-memory `self._caps` and
`_uplink_check` (`:284-296`) reads `self._uplinks`, so neither makes a
round trip. That is the property a preview needs.

*Classification runs first, not scope.* The module docstring at
`router.py:20-22` describes the *decision* order — scope before the gate
— but the *call* order in `_screen` is `safety.classify` at `:412-413`
and then `self._scope.check` at `:415-418`, because
`_reaches_the_network(..., classified=classification.tier != safety.TIER_FREE)`
is an argument to the scope call. Only the refusal is returned
scope-first (the `if reason:` / `return blocked(reason)` pair at
`:420-421`, ahead of the tier checks at `:423`). So a preview classifies
every command it is shown, including out-of-scope ones — a property to
state rather than discover.

**The property that makes it worth having.** The preview must run the
*same* `_screen` the live path runs, not a parallel approximation of it.
That is the only version that cannot drift, and it needs a test: a
preview and a live run over the same command must reach the same verdict.

**Named conflict with the hard promises.** None. No new dependency, no C2
change, no beacon change. Eleven of the fifteen things considered in this
assessment were clean on promises, so that is not what distinguishes this
one — what does is being clean **and** first by value over effort **and**
dependent on nothing.

**Named conflict with the documented Known limits.** Two it helps with
and none it breaks. `docs/AGENT.md:1637` — the executor is not told the
C2 host's platform — becomes visible in a preview instead of at execution
time. `docs/AGENT.md:1635` — the model may set `timeout` and override a
better-informed per-program default — becomes inspectable before the
command runs.

**Effort: 4 days.** A `preview=True` path through `_screen`, a tool or
route to reach it, and tests. The two that matter: the preview reaches no
C2 (the shape `software/tests/test_agent_router.py:7-10` already uses —
*"the fake C2 saw nothing"*), and preview and live agree across every
tier in `RISK_TABLE`.

---

### 2.4 — The five attribution columns

**Verdict: ADOPT.** Second, and a precondition for two others.

**Reason.** `docs/AGENT.md:1649` records the gap in this repository's own
words — *"Four attributions a campaign could record and does not."* A
finding carries no task and no phase (`findings` has `run_id`, `host`
and `source`); a scored detection carries no task and no phase
(`score_events` has `run_id` and nothing narrower); a task carries no
beacon, although `tasks.beacon_agent_id` and `tasks.c2_task_id` are in
the schema with nothing writing them; and a model call names its task by
name rather than by id.

**Four attributions, five columns.** The document says "four" because two
land on the same table. `docs/AGENT.md:1667-1668` spells five out, and
`software/agent/views.py:137-169` `GAPS` names them with the ids the views
report: `finding-task`, `finding-phase`, `task-beacon`, `detection-task`,
`caller-name`. Two of the five already exist in the schema and merely
want writing.

**The fix has a precedent in the tree.** `docs/AGENT.md:1662-1663`:
*"`tasks.goal_id` is exactly it, for a fifth edge: the orchestrator
writes which of the operator's goals it dispatched a task for, at the
moment it writes the task, and the views draw the edge because a column
carries it."*

**Named conflict with the hard promises.** None — and the reason is worth
stating, because there is exactly one place this could have touched the
C2. Writing `tasks.c2_task_id` needs the agent to learn the C2's task id,
which could have meant a C2 API change and so a collision with promise 4.
It does not: `software/agent/c2client.py:311-324` `queue_task` already
*"Queue[s] a task on a beacon and return[s] its id"*, ending
`return self._expect_text(payload, "id", "the queued task")`.

**The migration contract, which is the part most easily missed.**
`software/agent/store/schema.sql` is `CREATE TABLE IF NOT EXISTS`, so an
existing store never re-runs it. The contract is `_ADDED_COLUMNS` at
`software/agent/store/db.py:39`, applied by `_add_missing_columns` at
`:61` — and it is tested by the very precedent this follows:
`software/tests/test_agent_goals.py:193` asserts
`assertIn(("tasks", "goal_id", "INTEGER"), db._ADDED_COLUMNS)`, and
`software/tests/test_agent_views.py:236` states it outright — *"The list
in db.py is the contract; schema.sql alone would leave…"*. **Each new
column is three edits, not one**: `schema.sql`, `db._ADDED_COLUMNS`, and
a test asserting the tuple is in that list.

**Named conflict with the documented Known limits — five artefacts, not
one.** This candidate *closes* `docs/AGENT.md:1649`, and the consequences
must be planned for rather than discovered:

1. `docs/AGENT.md:1649` — the bullet itself, deleted.
2. `software/tests/test_docs.py:5517`
   `test_the_known_limits_record_the_four_unwritten_columns`, which
   asserts `beacon_agent_id` and `score_events` appear under Known
   limits — the bullet may not be deleted while those columns stay
   unwritten, so this test goes with it.
3. `software/tests/test_docs.py:5497`
   `test_the_agent_page_names_every_gap_the_views_report`, which asserts
   `assertGreaterEqual(len(views_mod.GAPS), 5)` **and** loops over the
   column names in the *"Reading a campaign back"* prose. Closing this
   candidate removes **five of the seven** `GAPS` entries, leaving
   `knock-phase` and `citation-row` — so `2 < 5` and the test goes red in
   a way **no documentation edit can fix**. It must be rewritten.
4. `software/tests/test_docs.py:5513`
   `test_the_agent_page_does_not_promise_a_findings_phase` — false once
   the phase column lands.
5. `views.GAPS` itself and the prose it backs, with `GAPS` consumed
   through the `_gaps` helper at `software/agent/views.py:179-180` from
   six view builders.

The policy governing all of this is at
`software/tests/test_docs.py:3698`: *"The assertion states a limitation
as true. It fails when the limitation stops being true, which means the
fix has landed: delete the entry from Known limits, delete its predicate
here, and delete this record. Do not 'fix' the test by changing what it
asserts."* One honest caveat: that policy is written for
`_OPEN_AGENT_LIMITS` (`:3714`), whose only entry is the failover-tier
limit, and the four-attributions limit is **not** registered there. So
items 2 to 4 are covered by the policy's reasoning rather than by its
mechanism.

**Effort: 9 days.** Five columns × 3 edits each = 3 days; five write
sites = 2 days; `views.GAPS`, its six call sites and the `graph.py` edges
= 2 days; the five-artefact deletion = 2 days.

---

### 2.1 — A MITRE technique on the risk table

**Verdict: ADOPT the field.** Third; needs 2.4.

**Reason.** A confirmed gap: a grep for `mitre|att&ck|T1[0-9]{3}` across
`software/agent/`, `configs/` and `docs/AGENT.md` returns **zero**. A
campaign report that names no technique cannot be read against a client's
detection coverage, which is most of what an engagement report is for.

**Put it on the `RISK_TABLE` row, not on the tool.** The table already
carries `tier, action_key, action_class, points, p_success, p_detect,
phase, reason` (`software/agent/safety.py:33-36`) and is already the
thing matched against a command. A technique is one more field on a row
that already exists, in a table with a single source. That also gets the
granularity right: `run_command` is one tool reaching dozens of
techniques, so a technique on the *tool* would be meaningless.

**Approximated — why a per-tool field would rot.** The external
implementation carried its techniques on module classes *and* in a second
hardcoded map, and the two disagreed for roughly a third of the overlap,
with a large share of referenced ids absent from its own technique
library and silently dropped. *Basis:* a static AST diff of the two
sources in that tree; not executed, and not reproduced here. The lesson
taken is structural — one source or none.

**Named conflict with the hard promises.** None. A string field on an
existing namedtuple and a column on `findings` touch no dependency, no
beacon import and no C2 code.

**Named conflict with the documented Known limits.** This is the
candidate that makes `docs/AGENT.md:1649` **worse before it makes it
better**: a technique on a finding without a task or a phase is a
technique nobody can place in the run. It must land after 2.4.

**Effort: 4 days.** `RISK_TABLE`'s rows are `Classification` namedtuples,
so a new field touches every `_row(...)` construction plus the prompt,
service and docs generators that enumerate rows — the tuple is read
field-wise from at least `test_agent_config.py`, `test_agent_gate.py`,
`test_agent_prompts.py`, `test_agent_router.py`, `test_agent_safety.py`,
`test_agent_service.py`, `test_docs.py` and `test_way_out_gate.py`. The
technique string on the `findings` row is three edits per the migration
contract under 2.4. The test that matters: every `RISK_TABLE` row either
names a technique or says in its `reason` why it has none, so the table
cannot drift silently.

---

### 3.1 — Refusal codes beside the refusal text

**Verdict: ADAPT.** Fourth; needs 4.1. **Built on 2026-12-14** —
`REFUSAL_CODES` in `software/agent/executor/__init__.py`, twelve codes
across the eleven refusal sites in `software/agent/executor/router.py`,
and `CommandPreview.refusal_code`. Two of the twelve are provably
unreachable (step-6 guards covered by steps 1 and 2) and a test pins both
covers.

**Reason.** Today a refusal is prose. `software/agent/scope.py:190-191`
`_HINT`, `software/agent/gate.py:309-328` `_refuse_hard`, and
`software/agent/executor/__init__.py:67-77` each produce a good string
that names what would work instead — and nothing can count them. A
`refusal_code` beside the existing `blocked_reason`, as a closed tuple in
the shape of `PROOF_BASES` (`software/agent/store/queries.py:139`) or
`TRIAGE_STATUSES` (`:190-191`), both of which already prove the pattern
here, would make "how often did scope refuse, against the gate, against
metachars" a query rather than a grep.

**What not to take.** The external taxonomy this idea came from offered
thirty exception classes and a five-value action vocabulary
(`retry | skip | fallback | abort | pause`). The action half was inert
there — nothing branched on it — and it would be worse than inert here:
`software/agent/control.py:12-14` records what happened when control
signals were swallowed into tool results, *"the budget was measured as
spent and the run carried on regardless"*. So the vocabulary is worth
having as **data on a refusal the model already reads**, not as an
exception hierarchy that raises through the tool boundary.

**Named conflict with the hard promises.** None. A tuple of string
constants and one column. If the code is persisted it carries the
three-edit migration contract under 2.4.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1643` — answering a knock while the run is paused is not
wired, so *"the buttons resolve nothing"* — is where a code pays for
itself immediately, since a paused knock is currently indistinguishable
in the record from an answered one.

**Effort: 5 days.** The vocabulary is cheap; enumerating every existing
refusal site and giving each exactly one code is the work, and the test
that each site's code is unique and every code is reachable from some
site is the rest of it.

---

### 3.2 — An account-lockout counter

**Verdict: ADAPT.** Fifth; soft dependency on 2.4.

**Reason.** Nothing in `software/agent/` tracks authentication failures
per account — a grep for `lockout` returns **zero**, and the nearest
mention is a comment at `software/agent/safety.py:521` reading *"an
account that locked out"*, two words, which the one-word grep does not
find. An LLM-driven agent that can dispatch `remote_exec` — a TIER_KNOCK
row at `software/agent/safety.py:449-460` — across a fleet can lock out a
domain account across a client's estate, and the gate prices the *action*
while nothing prices the *cumulative effect on one account*. That is a
different axis from `p_detect`, which rises per detection, not per
account.

**The shape that works here.** Not a substring match on an exception. A
counter keyed on `(account, run)` in the agent's own store, consulted in
`Router._screen` **before** the gate — in the slot the existing comment
reserves (`software/agent/executor/router.py:20-22`): scope comes before
classification because an out-of-scope target is refused even when the
action is harmless, and the gate comes after because it prices an action
and needs the classification's numbers. A lockout counter belongs with
scope: it refuses on a fact, not on a price.

**Approximated — what the external implementation got wrong, and why it
shapes this.** Its live mechanism was a case-insensitive substring match
over seven indicator strings with a failure threshold of one, attached
*per module class*, so tripping one module's breaker did not stop
another, and nothing was persisted. *Basis:* reading that tree's
decorator and breaker; not executed. The design conclusion taken is that
the counter must be **per run and shared**, not per call site.

**Named conflict with the hard promises.** None directly. Note that
reading a real `lockoutThreshold` from a target domain — the thing that
would make a threshold honest rather than guessed — needs LDAP, and the
agent reaches nothing directly. It would have to be a finding the
executor recorded first, which is the constraint `Router._resolve_host`
(`:300-323`) already works under. So the threshold is operator-configured
or finding-derived, never looked up.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1649` again: a finding carries no task, so "which task
locked this account" is not answerable today. 2.4 is a soft
precondition.

**Effort: 7 days.** The counter and its store column are 2 days; the
honest part — deciding what counts as an authentication failure from
command output — is the other 5, most of it in tests enumerating what
must **not** count, in the shape of the written exclusion list at
`software/agent/gate.py:106-111`, whose cost is stated at `:102-103`:
*"A false positive is not free — it raises p_detect by 0.15 and spends
detection budget, which can end the run."*

---

### 1.5 — OS-level scope enforcement

**Verdict: ADAPT, behind a switch that ships off.** Last of the six.

**Reason.** The one genuinely new idea in the whole assessment: a
non-cooperative backstop that catches egress the cooperative layer never
saw. `software/agent/scope.py` is a pre-execution string check, and a
command that reaches the network by a route the check did not parse is
not caught by anything.

**Why it is last, and why it is a switch.** The agent opens no sockets to
targets. It posts to the C2 (`software/agent/c2client.py`) and the C2
tasks a beacon; commands run in `subprocess` on the beacon or on the C2
host. **An in-process socket hook in the agent would constrain nothing a
target ever sees** — which is precisely how the external implementation's
primary layer was bypassable, since `subprocess` is the bypass. Only real
OS rules would bite, and those need root.

**Named conflict with the hard promises.** Two, and they fork.

- **Promise 5, the agent half.** OS firewall rules need root. The agent
  image declares `USER raccoon`
  (`software/agent/Dockerfile:55`) and
  `software/tests/test_agent_deployment.py:138`
  `test_the_image_does_not_run_as_root` requires a non-root `USER`. **It
  cannot live in the agent without turning that named test red.**
- **Promise 4, the other fork, and it is weaker than it looks.** Putting
  it in the C2 — which does run as root — means the agent's scope policy
  reaching into the C2's network stack. **No existing test forbids
  that.** `software/tests/test_status_quo.py:105` is a literal substring
  check for `"software.agent"` in the server source, so a C2-side module
  importing nothing from the agent package leaves it green; `:98` only
  bites if the C2 imported agent code; and `:127` with
  `TestTheC2SetDidNotGrow` stay green if no dependency is added. So the
  collision is with the **design** promise that the C2 is agent-ignorant,
  not with a named test — and a candidate whose only guard is a design
  promise needs a new test written alongside it.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1637` — the executor is not told the C2 host's platform —
which this would make worse, since a platform-dependent firewall on an
unknown platform fails open exactly where it must not.

**Three properties it would have to have**, each one a defect observed in
the reference implementation rather than invented here:

1. **Fail closed on an unsupported platform**, not open. The reference
   accepted root on a platform it had no rule branch for, applied zero
   rules, and then reported itself active.
2. **A startup sweep for orphaned rules.** An `atexit` handler does not
   survive SIGKILL, and bookkeeping held in process memory with random
   rule names makes recovery impossible by construction. Rule names here
   would need to be derivable from the run id.
3. **Symmetric apply and delete argv**, or the teardown silently leaves
   rules behind.

**Effort: 14 days** for the C2-side variant, which is the one that
collides with promise 4. Breakdown: 3 days for the rule builder and its
platform matrix, 2 for the sweep and crash path, 3 for the agent↔C2
policy hand-off, 6 for tests — the platform matrix alone needs a
fail-closed assertion per unsupported platform, and the orphan sweep
needs a test that kills a process.

**Recommendation: do not build this now.** It is last by value over
effort (0.5), and the trigger that would change that is narrow and
nameable: the agent gaining a path that opens its own sockets to a
target. Today it has none.

---

## What was considered and rejected

Nine further ideas were assessed and are not recommended. They are listed
so a later reader does not re-open them, with the reason in one line
each. None collides with a hard promise unless noted.

| Idea | Why not |
|---|---|
| **Deterministic goal planning** from a goal to a module chain | Argues against this layer's design rather than extending it: `software/agent/orchestrator.py:548-557` states *"A goal is not authority. It widens nothing"* and *"The verdict is not yours either"*, and `software/agent/store/queries.py:232-233` says *"Nothing here derives a state from the rows."* A planner that synthesises a chain from a goal is a goal that *is* authority. ~20 days. |
| **A per-tool opsec label** | Already here, priced rather than labelled: `p_detect` per action (`safety.py:33-36`) with the gate's EV (`gate.py:348-378`) and the leash tightening per detection (`:196-203`). A number that changes what may run beats a label that changes a warning string. 0 days. |
| **A capability vocabulary** (`REQUIRES`/`OUTPUTS` between tasks) | Only worth having if something plans over it, which the row above rejects. `requires_caps` (`software/agent/tools/__init__.py:51`) already does the closed-enum job for beacon capabilities, read by `registry._select` (`software/agent/tools/registry.py:51-58`), which *"knows no tool by name"* (`:11`). 3 days if ever revisited. |
| **An artifact correlation engine** | Needs findings that can be placed, which is exactly what `docs/AGENT.md:1649` says is missing. 2.4 first; revisit after. ~11 days. |
| **A honeypot or deception detector** | No reachable prior art to take. If ever wanted it starts from `gate.scan_for_detection`'s exclusion-list discipline (`gate.py:106-111`), not from an error class. Bounded by `docs/AGENT.md:1649` (a detection carries no task) and `:1643` (a paused knock resolves nothing). 0 days. |
| **A numeric finding confidence** | `PROOF_BASES` (`queries.py:139`) refuses the trade deliberately. A float invites arithmetic across findings that carry no task and no phase (`docs/AGENT.md:1649`). 4 days. |
| **Automated false-positive filtering** | `TRIAGE_STATUSES` is operator-only by design (`db.py:43-46`); an agent marking its own findings false is an agent grading its own work. The prompt-side burden already exists at `software/agent/prompts.py:388-422`. 0 days. |
| **Checkpointed conversation state** | Pause and resume already relaunch a campaign (`orchestrator.py:338`) with a tested crash path (`restore_orphans`, `:981`). Encryption would need a fifth dependency — see the switches. 9 days. |
| **HTML and PDF reports** | `software/agent/report.py:43-44` already records the opposite decision and its reason: *"Markdown rather than HTML or PDF: it goes into tickets, chat and git, and the operator GUI can render it without a dependency."* The constraint on reports here is attribution (`docs/AGENT.md:1649`), not format. 8 days. |

---

## The four that can only arrive behind a switch

A promise collision is a reason to put a feature behind a switch, not a
reason to drop it. Four cannot arrive without breaking one, and each is
written up here as an **operator-controlled switch that ships off**,
naming the promise, what actually holds it, and what the operator is
choosing. None is recommended; the point is that the lever is documented,
so the decision is the operator's.

**Two of them collide for the same reason** — `cryptography`, which the
agent does not carry (a grep across `software/agent/` returns zero, and
`software/agent/secret.py:20-22` is stdlib-only). So encrypted
checkpoints and signed evidence arrive as **one** decision, not two.

| Switch | Feature | Promise | What actually holds it | Default |
|---|---|---|---|---|
| `agent.scope_firewall.enabled` | 1.5 OS-level scope rules | 5 (agent non-root), 4 by design | `test_agent_deployment.py:138` — a **real** named test; promise 4 has none, see 1.5 | **off** |
| `agent.checkpoint.enabled` | Encrypted checkpoints | 1 (dependency count) | **Prose only** (`software/agent/requirements.txt:1-23`). No named test | **off** |
| `agent.report.formats` | HTML/PDF export | 1 (specifier form), 2 if misfiled | `test_requirements_pins.py:74` and `:64` if the dependency arrives with a `>=` floor; `:122` if misfiled. Count: prose only | **off** (Markdown only) |
| `agent.evidence.signing` | Signed evidence records | 1 (dependency count) | **Prose only**. No named test | **off** |

**What each buys, and what it costs.**

- **OS-level scope rules.** Buys a non-cooperative egress backstop; costs
  root on the host that runs it. Off because the agent opens no sockets
  to targets, so the switch would enforce nothing in the only place it
  could legally live. Full write-up under 1.5.
- **Encrypted checkpoints.** Buys conversation-state resume across a
  restart; costs a fifth pinned dependency, because an unencrypted
  checkpoint of credentials and session state is not worth having. Off
  because pause/resume already relaunches a campaign with a tested crash
  path.
- **HTML/PDF export.** Buys branded deliverables; costs a template engine
  plus either a native rendering stack or a browser binary. Off for the
  reason already recorded at `software/agent/report.py:43-44`. **The JSON
  half needs no switch** — `json.dumps` is stdlib, so a machine-readable
  render of what `report.render` (`software/agent/report.py:208`) already
  assembles breaks no promise and can be built when an integration asks.
- **Signed evidence.** Buys evidence a third party could verify; costs the
  same fifth dependency. Off because key management has no answer in this
  layer yet. **A bare content hash needs nothing** — `hashlib` is stdlib
  — and delivers most of the integrity value without the decision, but it
  is bounded by `docs/AGENT.md:1649`: a digest over a finding that cannot
  be tied to the task that produced it proves the bytes have not changed,
  not that they came from the action claimed. `docs/AGENT.md:970`,
  *"What the store proves, and what it does not"*, already states that
  boundary.

**The rule these four share, and the test that comes first.** A switch
that is off by default is only honest if the off state is the tested one.
Each would need a test asserting that **with the switch off, the promise
holds**: that the shipped configuration leaves it off, that the agent
image still declares a non-root `USER`
(`test_agent_deployment.py:138` already does this), and that
`software/agent/requirements.txt` names **exactly** four distributions.

That last one did not exist when this was written and **now does**:
`TestTheAgentsFileHasNotGrown` in
`software/tests/test_requirements_pins.py`, in the shape of that file's
`assertEqual(names, EXPECTED)` for the implant's eight. It was built
first, on 2026-12-14, ahead of any switch, because the promise it holds
was worth pinning whether or not a switch is ever flipped.

For the shipped-default half the precedent is exact:
`software/tests/test_status_quo.py:231`
`test_shipped_config_has_the_agent_block_disabled` already uses it for
the agent as a whole — the feature may exist, and the shipped default
must not turn it on.

---

## The sequence for a later implementation run

```openui-lang
root = Stack([steps, note])
steps = Steps([{title: "Dry-run preview (4.1)", markdown: "4 days. DONE 2026-12-14.", status: "done"}, {title: "Five attribution columns (2.4)", markdown: "9 days. Closes docs/AGENT.md:1649. Precondition for 2.1. Five columns, each three edits; ends by deleting or rewriting five artefacts, including a GAPS assertion no doc edit can satisfy."}, {title: "MITRE technique on RISK_TABLE (2.1)", markdown: "4 days. Needs 2.4: a technique on a finding with no task or phase cannot be placed in the run."}, {title: "Refusal codes (3.1)", markdown: "5 days. DONE 2026-12-14.", status: "done"}, {title: "Account-lockout counter (3.2)", markdown: "7 days. Soft dependency on 2.4 for \"which task locked this account\"."}, {title: "OS-level scope rules (1.5)", markdown: "14 days, off by default. Collides with promise 5 by a named test and with promise 4 by design only. Revisit only if the agent ever opens its own sockets."}], "column")
note = Callout("Total for the first four: 22 days. 4.1 and 2.4 share no files, so they can run in parallel; 2.1 and 3.1 each wait on one of them.", "info", "Scope of the first run")
```

### What comes first, and why

**4.1, the dry-run — done, 2026-12-14.** It depended on nothing, touched
no file 2.4 touches, had no promise collision, and was the best value
over effort. Its mechanism was entirely this repository's own: `_screen`
already existed, already ran before execution, already sat outside the
model's reach. **The next item in the sequence is therefore 2.4.**

**2.4, the five attribution columns.** It closes a
documented limit, the fix has a precedent in the tree, and it is the
precondition for two later candidates. Its *completion* is largely
deletion — five artefacts, one of which
(`test_docs.py:5497`'s `assertGreaterEqual(len(views_mod.GAPS), 5)`)
cannot be satisfied by editing documentation and must be rewritten — so
it should be done while that mechanism is fresh in mind. Two sessions can
run these at once.

### What builds on it

**2.1** after 2.4, because a technique on a finding that carries no task
and no phase is a technique nobody can place in a run. **3.1** after 4.1,
because the preview is where a refusal code earns most of its value.
**3.2** after 2.4, softly: the counter works without the columns, but
"which task locked this account" does not.

**None of the four switches is in the sequence.** They ship off and are
not scheduled; three of them turn on one decision — whether the agent may
carry a fifth pinned dependency — and that decision is the operator's.

### Which tests that implementation would need

| Candidate | Tests |
|---|---|
| **4.1** | The preview reaches no C2 — the shape `software/tests/test_agent_router.py:7-10` already uses (*"the fake C2 saw nothing"*). Preview and live agree on the same command, across every tier in `safety.RISK_TABLE`. The preview is refused for an out-of-scope target exactly as the live path is. If it becomes a tool, `software/tests/test_agent_tools.py:241`'s executor surface grows by exactly one. |
| **2.4** | One per column asserting the value is written **at the moment the row is** (the `tasks.goal_id` shape, `software/tests/test_agent_goals.py:193`). One per column asserting its tuple is in `db._ADDED_COLUMNS` — the contract `software/tests/test_agent_views.py:236` calls *"the contract; schema.sql alone would leave…"*. `software/tests/test_agent_graph.py:313` `test_nothing_is_placed_by_timestamp` must stay green with the new edges. Five artefacts deleted or rewritten, per the list in 2.4. |
| **2.1** | Every `RISK_TABLE` row either names a technique or says in its `reason` why it has none. Every technique id matches `T[0-9]{4}(\.[0-9]{3})?`. The report names the technique for a finding that has one and omits the field for one that does not, in the shape of `software/tests/test_agent_report.py:110` `test_a_finding_with_no_basis_is_not_given_one`. |
| **3.1** | Every refusal site produces exactly one code; every code is reachable from some site, both directions, in the shape of `software/tests/test_agent_tools.py:279`. A hard-tier refusal's code survives into the approval row, so `software/tests/test_agent_gate.py:1047` `TestATierOneRefusalIsOnTheRecord` extends rather than duplicates. |
| **3.2** | A counter that does not count what must not be counted — one assertion per excluded output pattern, in the shape of `software/agent/gate.py:106-111`'s written exclusion list. The refusal happens **before** the gate, so no approval is spent on a command the counter would refuse (the ordering `software/tests/test_agent_router.py:244` `TestCheckOrder` already holds). The counter is per-run, and a second run does not inherit it. |
| **the four switches** | With the switch **off**, the promise holds: the shipped configuration leaves it off (the shape of `software/tests/test_status_quo.py:231`) and the agent image still declares a non-root `USER` (`test_agent_deployment.py:138`). Plus the dependency count, which **now has a test**: `TestTheAgentsFileHasNotGrown` in `test_requirements_pins.py`, built 2026-12-14. A switch whose off state is untested is not off. |
| **1.5** | Fail closed on every unsupported platform, one assertion per platform. Orphaned rules swept at startup, with a test that kills the process. Apply and delete argv symmetric. `software/tests/test_agent_deployment.py:138` and `software/tests/test_status_quo.py:105` must both stay green — which is the test that fails first, and the reason this is last. |

---

## How this was checked, and what stays open

Two fresh subagents reviewed the assessment this document condenses,
against the code rather than against its own prose. Between them they
opened about 210 cited locations. Their findings are incorporated; three
are worth recording because they changed conclusions rather than
citations.

1. **"Held by a test" was false for promise 1's count**, in four places.
   The claim that a fifth agent dependency turns
   `software/tests/test_agent_deployment.py:78` red does not survive
   reading the test, which is an `assertIn` loop. The reviewer simulated
   a fifth pin against every named test and found the suite green. This
   is why that promise now says "prose only" and why writing the missing
   test is a prerequisite rather than an afterthought. It was written on
   2026-12-14, before any of the work this document sequences.
2. **A collision was missed entirely** on the first pass: the agent
   carries no `cryptography` pin, so both encrypted checkpoints and
   signed evidence need a fifth dependency. That is what produced the
   switches section.
3. **One claim about the call order in `_screen` was backwards.** The
   docstring at `software/agent/executor/router.py:20-22` describes the
   decision order; the call order puts `safety.classify` first, because
   the classification's tier is an argument to the scope call. A preview
   therefore classifies out-of-scope commands too, which 4.1 now states.

### What stays open

Three things this assessment could not settle. None blocks the sequence.

1. **Whether an OS-level firewall's rules would actually filter packets
   as intended.** Needs an elevated Windows console or a root Linux
   kernel; the assessment ran read-only on macOS. Bears only on 1.5,
   which is last and behind a switch.
2. **Whether the teardown asymmetry observed in the reference
   implementation orphans rules in practice.** The apply/delete argv
   difference was confirmed by reading; the runtime consequence was not,
   and that tree's own tests mock the subprocess boundary. Also 1.5 only.
3. **Whether this repository's suite is green at `ea3215d`.** Nothing was
   executed — the deliverable is a document and the boundary forbade
   touching code or tests. Every test behaviour cited is read from
   source. The suite is
   `python3 -m unittest discover -s software/tests -t . -v`
   (`.github/workflows/ci.yml:164-168`), on Python 3.9, and
   `software/tests/test_status_quo.py:58` notes the status-quo guard
   alone takes about two minutes.

---

## See also

- [`docs/AGENT.md`](../../AGENT.md) — the agent layer's configuration
  guide, and the Known limits at `:1565`
- [`docs/superpowers/specs/2026-12-09-the-goals-reach-the-agent-design.md`](2026-12-09-the-goals-reach-the-agent-design.md)
  — `tasks.goal_id`, the precedent candidate 2.4 follows
- [`docs/superpowers/specs/2026-12-07-agent-campaign-views-design.md`](2026-12-07-agent-campaign-views-design.md)
  — the three campaign views and the gaps they report
- [`docs/superpowers/specs/2026-11-28-parked-items-rulings.md`](2026-11-28-parked-items-rulings.md)
  § 21 — the failover-tier ruling cited at `docs/AGENT.md:1603`
