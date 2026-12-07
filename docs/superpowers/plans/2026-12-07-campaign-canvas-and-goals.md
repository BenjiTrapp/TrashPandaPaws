# Campaign Canvas and Operator Goals Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the operator a campaign drawn as a pannable, clickable canvas whose every edge names the database column it rests on, and goals that are rows the operator writes — with a state that is their verdict and citations that point at rows which already exist.

**Architecture:** Two new tables (`goals`, `goal_citations`) in the agent store, read through `queries` and a `views.goals` read model. A new `software/agent/graph.py` computes the whole layout in Python — node positions, typed edges, a per-kind cap that reports itself, and a content hash — and two routes serve it. `software/c2/static/agent.js` grows a fifth tab that turns the layout into a draw list with a pure function and then into SVG with a thin `createElementNS` builder, so the half that decides content is testable under `node`. Goals are written where the evidence is: a band above the Findings list.

**Tech Stack:** Python 3.9 (stdlib + aiohttp, as the service already uses), SQLite via the store's own `sqlite3` wrappers, vanilla ES2017 in `agent.js`, inline SVG, `unittest`, `node` for the pure JavaScript tests.

**Spec:** `docs/superpowers/specs/2026-12-07-campaign-canvas-and-goals-design.md`

## Global Constraints

- **Python floor is 3.9.** The suite runs under 3.9.6. No `match`, no `X | Y` annotations, no `dict[str, int]` in annotations — use `typing`.
- **No new asset, no library, no font.** The page's asset list stays exactly `["/static/agent.css", "/static/agent.js", "/static/xterm.css", "/static/xterm.js"]`, which `test_operator_look.py:173-178` asserts as an equality.
- **`software/c2/server.py` is not touched.** `test_c2_agent_gui.test_server_py_only_names_the_two_assets` forbids `agent.js`'s markup, handlers and function names from appearing in it.
- **GET and POST only.** `@app.route("/api/ai/<path:p>", methods=["GET", "POST"])` in `server.py` forwards nothing else. No `DELETE`, no `PUT`, no `PATCH`. No route on the beacon socket.
- **Text from the target network reaches the DOM through `textContent` only, never `innerHTML`.** Goal text, node titles, hostnames, finding data and command excerpts all count.
- **Interface labels stay English.** Code comments and commit messages too.
- **The reference interface the operator showed is named nowhere** — not in code, comments, documentation, test names or commit messages. No markup, CSS, asset or code from it.
- **The C2 still runs without the agent package**, and a missing agent service still costs exactly one greyed-out button.
- **`tools/campaign_graph.py` and `docs/screenshots/41_agent_campaign_graph.png` are not touched.** Eleven assertions in `test_docs.py` pin them.
- **`set_by` is not writable through the API this round.** The operator is the only writer; the column exists so a later automatic check can be told apart.
- **The model is never told the goals**, and nothing derives a goal's state from rows. No automatic `met`.
- **This checkout is shared with other sessions.** `git add` only the exact paths the task names. Never `git add -A`, never `git commit -a` — a previous round swallowed 2718 lines of another session's work that way.
- **The suite must stay green:** `python3 -m unittest discover -s software/tests -t . -v`. Before a full run, wait until `pgrep -f "unittest discover"` is empty and load is under 4; the gsocket tests pair on a shared secret and collide under load.

## Review Focus

Five things the spec implies that no task's own happy path exercises. Each has a test added to the task that owns the code.

1. **A run with no tasks and no findings** — a campaign that died at launch. The layout must still emit the run and authorisation nodes, a world with non-zero width and height, and fit-all must not divide by zero. (Task 3, Task 5)
2. **A citation whose row is gone, or whose run is gone.** Resolved as absent and reported as "the row is no longer there" — never crashing, never silently dropped, and never counted as present. (Task 1)
3. **Operator text that is Markdown- or markup-significant**: a goal whose text carries `|`, `<`, a backtick or a newline. It must reach the SVG through `textContent`, reach the Markdown report with its pipes escaped so the table survives, and never reach `innerHTML`. (Task 7, Task 8)
4. **A goal marked `met` with zero citations, and an engagement goal whose citations all point at other runs.** The citation count beside the goal must equal the `cites` edges plus the `elsewhere` stubs drawn under it. A count that disagrees with the edges is the failure this design exists against. (Task 3)
5. **`POST /goals/<id>` with a body carrying no recognised field, or a state outside the closed list.** 400 that names the list. Never a silent no-op that reports success. (Task 2)

---

### Task 1: The two tables, and goals as rows

**Files:**
- Modify: `software/agent/store/schema.sql` (append)
- Modify: `software/agent/store/queries.py` (append readers and writers)
- Test: `software/tests/test_agent_goals.py` (create)

**Interfaces:**
- Consumes: the store's existing `sqlite3` connection with `row_factory` set, as every `queries` function already takes; `queries._now()` or the module's existing timestamp helper for `created_at`.
- Produces, in `software/agent/store/queries.py`:
  - `GOAL_STATES = ("open", "met", "missed", "abandoned")`
  - `CITATION_KINDS = ("finding", "task", "approval", "score_event")`
  - `create_goal(conn, text, run_id=None, note=None) -> int`
  - `get_goal(conn, goal_id) -> Optional[Dict[str, Any]]`
  - `list_goals(conn, run_id=None, include_engagement=False) -> List[Dict[str, Any]]` — `run_id=None, include_engagement=False` means every goal in the store; `run_id=4, include_engagement=True` means run 4's goals and the engagement's.
  - `update_goal(conn, goal_id, text=None, state=None, note=None) -> bool` — keyword-only after `goal_id`; `False` when there is no such goal. Sets `decided_at` when `state` moves off `open`, clears it when `state` returns to `open`.
  - `delete_goal(conn, goal_id) -> bool` — removes the goal and its citations.
  - `add_citation(conn, goal_id, kind, ref_id) -> int`
  - `remove_citation(conn, goal_id, citation_id) -> bool`
  - `citation_row(conn, kind, ref_id) -> Optional[Dict[str, Any]]` — the cited row's `{"run_id", "label"}`, or `None` when it is gone.
  - Every goal dict from `get_goal` and `list_goals` carries `"citations"`: a list of `{"id", "kind", "ref_id", "run_id", "label", "present"}`, with `present` false and `label` `None` when the row is gone.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheGoalTablesArriveInAnOlderStore(unittest.TestCase):
    def test_a_store_written_before_this_round_gains_both_tables(self):
        # Open a store, drop the two tables to simulate an older file,
        # close, reopen through the store's own open path.
        # Assert both tables and both indexes exist and no run was lost.

    def test_opening_twice_is_a_no_op(self):
        # Open, create a goal, close, reopen. The goal is still there.

class TestGoalsAreRowsTheOperatorWrites(unittest.TestCase):
    def test_a_new_goal_is_open_and_set_by_the_operator(self):
        gid = queries.create_goal(self.conn, "Prove the public services")
        row = queries.get_goal(self.conn, gid)
        self.assertEqual(row["state"], "open")
        self.assertEqual(row["set_by"], "operator")
        self.assertIsNone(row["run_id"])
        self.assertIsNone(row["decided_at"])
        self.assertEqual(row["citations"], [])

    def test_the_state_list_is_closed(self):
        gid = queries.create_goal(self.conn, "x")
        with self.assertRaises(sqlite3.IntegrityError):
            queries.update_goal(self.conn, gid, state="partially")

    def test_deciding_a_goal_stamps_it_and_reopening_clears_the_stamp(self):
        # state="met" sets decided_at; state="open" sets it back to None.

    def test_update_goal_reports_false_for_a_goal_that_is_not_there(self):
        self.assertFalse(queries.update_goal(self.conn, 9999, state="met"))

    def test_a_run_goal_and_an_engagement_goal_are_listed_apart(self):
        # create_goal(run_id=1) and create_goal(run_id=None).
        # list_goals(run_id=1) -> only the run's.
        # list_goals(run_id=1, include_engagement=True) -> both.
        # list_goals() -> both.

class TestCitationsPointAtRowsThatExist(unittest.TestCase):
    def test_all_four_kinds_resolve_to_their_row(self):
        for kind in queries.CITATION_KINDS:
            # add_citation, then read the goal back; present is True and
            # run_id is the cited row's run.

    def test_the_kind_list_is_closed(self):
        with self.assertRaises(sqlite3.IntegrityError):
            queries.add_citation(self.conn, gid, "memory", 1)

    def test_a_citation_whose_row_is_gone_is_reported_as_absent(self):
        # Cite a finding, DELETE the finding, read the goal back.
        c = queries.get_goal(self.conn, gid)["citations"][0]
        self.assertFalse(c["present"])
        self.assertIsNone(c["label"])
        self.assertEqual(c["kind"], "finding")   # still says what it was

    def test_a_citation_whose_run_is_gone_is_reported_as_absent(self):
        # Review Focus 2: the run row deleted under a cited finding.

    def test_deleting_a_goal_takes_its_citations_with_it(self):

    def test_remove_citation_refuses_a_citation_of_another_goal(self):
        # remove_citation(conn, other_goal_id, citation_id) -> False,
        # and the citation is still there.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_goals -v`
Expected: FAIL — `module 'software.agent.store.queries' has no attribute 'create_goal'`

- [ ] **Step 3: Append the two tables to `software/agent/store/schema.sql`**

The exact DDL is in the spec under *The data*, lines 164-198 — copy it verbatim, comments included. No foreign key on `goal_citations.ref_id`: it points into one of four tables depending on `kind`, which SQLite cannot express. New tables need no entry in `db._ADDED_COLUMNS`; that list is for columns added to a table that already exists.

- [ ] **Step 4: Implement the readers and writers in `software/agent/store/queries.py`**

Signatures exactly as the Interfaces block gives them, placed beside the other campaign readers and following their `_row_*` idiom. `citation_row` dispatches on `kind` to one `SELECT` per table, each returning the row's `run_id` and a short label the canvas and the report can both use:

| kind | table | label |
|---|---|---|
| `finding` | `findings` | `"%s · %s" % (finding_type, host)` |
| `task` | `tasks` | `"#%d %s" % (id, description_or_title)` |
| `approval` | `approvals` | the action, clipped the way `report._ev_of` clips |
| `score_event` | `score_events` | `"%s (%+d)" % (action, points)` |

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_goals -v`
Expected: PASS

- [ ] **Step 6: Run the store's existing suite to verify nothing moved**

Run: `python3 -m unittest software.tests.test_agent_store software.tests.test_agent_views -v`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add software/agent/store/schema.sql software/agent/store/queries.py software/tests/test_agent_goals.py
git commit -m "feat(agent): a goal is a row the operator writes"
```

---

### Task 2: The goals read model, and the six routes that write one

**Files:**
- Modify: `software/agent/views.py` (add `goals`)
- Modify: `software/agent/service.py` (add handlers and route registrations)
- Test: `software/tests/test_agent_goals.py` (append)

**Interfaces:**
- Consumes: Task 1's `queries.create_goal`, `get_goal`, `list_goals`, `update_goal`, `delete_goal`, `add_citation`, `remove_citation`, `citation_row`, `GOAL_STATES`, `CITATION_KINDS`.
- Produces:
  - `views.goals(conn, run_id=None, include_engagement=False) -> Dict[str, Any]` — `{"goals": [...], "counts": {state: n}, "gaps": [...]}`, each goal as Task 1 returns it plus `"scope"`: `"run"` or `"engagement"`.
  - Six routes on the agent service, registered beside the triage route at `service.py:845`:

| Route | Body | Answers |
|---|---|---|
| `GET /goals?run_id=N` | — | `views.goals(...)`; `run_id` absent means the whole store |
| `POST /goals` | `{"text", "run_id"?, "note"?}` | the new goal |
| `POST /goals/<id>` | `{"state"?, "text"?, "note"?}` | the changed goal; partial |
| `POST /goals/<id>/delete` | — | `{"id", "deleted": true}` |
| `POST /goals/<id>/cite` | `{"kind", "ref_id"}` | the goal, citations resolved |
| `POST /goals/<id>/uncite` | `{"citation_id"}` | the goal, citations resolved |

  - `service.GOAL_FIELDS = ("state", "text", "note")` — the fields `POST /goals/<id>` recognises, so the 400 can name them.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheGoalRoutes(AgentServiceCase):   # the file's existing harness
    def test_posting_a_goal_returns_it_open(self):
        r = await self.post("/goals", {"text": "Prove the services"})
        self.assertEqual(r.status, 200)
        self.assertEqual((await r.json())["state"], "open")

    def test_a_goal_with_no_text_is_refused(self):
        # 400, and the message says text is required.

    def test_a_state_outside_the_closed_list_is_refused_and_the_list_named(self):
        r = await self.post("/goals/%d" % gid, {"state": "partially"})
        self.assertEqual(r.status, 400)
        body = await r.json()
        for state in queries.GOAL_STATES:
            self.assertIn(state, body["error"])

    def test_a_body_with_no_recognised_field_is_refused(self):
        # Review Focus 5: {"stat": "met"} -> 400 naming GOAL_FIELDS,
        # and the goal is unchanged. Never a 200 that changed nothing.
        r = await self.post("/goals/%d" % gid, {"stat": "met"})
        self.assertEqual(r.status, 400)
        self.assertEqual(queries.get_goal(self.conn, gid)["state"], "open")

    def test_an_unknown_goal_is_a_404(self):
        # Each of /goals/<id>, /delete, /cite, /uncite.

    def test_citing_a_row_that_is_not_in_the_store_is_a_404(self):

    def test_citing_across_runs_is_refused_for_a_pinned_goal(self):
        # A goal with run_id=1 may not cite run 2's finding: 400, and the
        # message names both runs. A goal with run_id=None may.

    def test_uncite_removes_only_that_citation(self):

    def test_no_answer_carries_a_secret(self):
        # The file's existing secret-scan helper over every goal route.

    def test_a_store_that_cannot_be_read_is_a_503_with_a_reason(self):
        # The pattern service._store_error already follows.

class TestTheGoalsReadModel(unittest.TestCase):
    def test_scope_says_run_or_engagement(self):

    def test_counts_cover_every_state_including_the_empty_ones(self):
        self.assertEqual(set(answer["counts"]), set(queries.GOAL_STATES))
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_goals -v`
Expected: FAIL — 404 from the service for every goal route

- [ ] **Step 3: Implement `views.goals` in `software/agent/views.py`**

Beside `views.findings`, same shape: a dict with the rows, a counts rollup, and `_gaps(...)` for any gap the answer hits. A goal's citations are already resolved by Task 1; `views.goals` adds only `scope`.

- [ ] **Step 4: Implement the six handlers in `software/agent/service.py`**

Follow `triage_finding` at `service.py:595-628` exactly: read the JSON body, validate against the closed list and name it in the 400, `self._store_error(exc)` for a store that will not answer, `_json(...)` for the result. Register the routes beside the triage route.

The cross-run refusal: when the goal has a `run_id` and `citation_row`'s `run_id` differs, 400 naming both runs. A goal with `run_id` `None` may cite any run.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_goals -v`
Expected: PASS

- [ ] **Step 6: Run the service's suite**

Run: `python3 -m unittest software.tests.test_agent_service software.tests.test_agent_views -v`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add software/agent/views.py software/agent/service.py software/tests/test_agent_goals.py
git commit -m "feat(agent): six routes so the operator can set a goal"
```

---

### Task 3: The campaign layout

**Files:**
- Create: `software/agent/graph.py`
- Test: `software/tests/test_agent_graph.py` (create)

**Interfaces:**
- Consumes: `views.path(conn, run_id)`, `views.llm(conn, run_id)`, `views.findings(conn, run_id=...)`, `views.GAPS`, `views._gaps`, and Task 2's `views.goals(conn, run_id, include_engagement=True)`.
- Produces, in `software/agent/graph.py`:
  - `campaign(conn, run_id) -> Optional[Dict[str, Any]]` — `None` for an unknown run.
  - `store(conn) -> Dict[str, Any]` — the engagement's goals and their citations laid out across runs.
  - `NODE_KINDS` — the fifteen ids from the spec's table at lines 238-254: `run`, `authorisation`, `phase`, `task`, `calls`, `knock`, `decision`, `counterfactual`, `finding`, `detection`, `orphan-calls`, `odd-finding`, `goal`, `elsewhere`, `omitted`.
  - `FAMILIES` — the nine edge families from the spec's table at lines 265-275, each `{"id", "label", "basis"}`: `phase`, `dispatch`, `calls`, `gate`, `decision`, `not-taken`, `wrote`, `cites`, `unplaced`.
  - `RANKS` — the kind-to-rank map: run and authorisation 0, phase 1, task 2, calls and knock 3, decision and finding 4, goal 5.
  - `CAPS` — a per-kind node cap, `Dict[str, int]`.
  - The answer's shape is the spec's, lines 222-234, plus `"hash"`: a hex digest over the nodes and edges only, so a poll that changed nothing redraws nothing.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheLayoutDrawsOnlyWhatTheStoreHolds(unittest.TestCase):
    def test_every_node_kind_the_module_names_is_reachable_from_rows(self):
        # A fixture run that produces all fifteen; assert the set of kinds
        # drawn equals set(graph.NODE_KINDS).

    def test_every_family_the_module_names_appears_on_an_edge(self):

    def test_ranks_go_left_to_right(self):
        # For every edge, x of the source < x of the target, except the
        # not-taken edge, which is a fork at the same rank.

    def test_the_counterfactual_is_drawn_and_marked_as_not_a_row(self):
        node = self.node("counterfactual")
        self.assertIn("not taken", node["title"].lower())
        self.assertFalse(node["detail"]["is_row"])

    def test_wrote_runs_from_the_run_and_carries_the_gap(self):
        for e in self.edges("wrote"):
            self.assertEqual(e["from"], "run-1")
            self.assertEqual(e["basis"], "findings.source")
        # And the gap sentence is views.GAPS["finding-task"], verbatim.

    def test_nothing_is_placed_by_timestamp(self):
        # Re-read the layout with every created_at shifted; the edge set
        # is byte-identical.

    def test_an_orphan_caller_and_an_odd_source_finding_each_get_a_node(self):
        # views.path's unmatched_callers and unknown_source_findings.

class TestTheCapReportsItself(unittest.TestCase):
    def test_a_run_over_the_cap_gets_an_omitted_node_with_both_counts(self):
        # CAPS["finding"] + 12 findings. The omitted node names the kind,
        # how many are drawn and how many are in the store.
        self.assertEqual(len(self.nodes("finding")), graph.CAPS["finding"])
        om = self.node("omitted")
        self.assertIn(str(graph.CAPS["finding"] + 12), om["lines"][0])

    def test_a_run_under_the_cap_gets_no_omitted_node(self):

class TestGoalsOnACampaignCanvas(unittest.TestCase):
    def test_both_a_run_goal_and_an_engagement_goal_are_drawn(self):

    def test_a_citation_into_another_run_becomes_an_elsewhere_stub(self):
        node = self.node("elsewhere")
        self.assertIn("run 2", node["title"])
        self.assertEqual(node["detail"]["run_id"], 2)

    def test_the_citation_count_equals_the_edges_plus_the_stubs(self):
        # Review Focus 4. For every goal node: its stated citation count
        # equals the cites edges reaching it.
        for g in self.nodes("goal"):
            reaching = [e for e in self.edges("cites") if e["to"] == g["id"]]
            self.assertEqual(g["detail"]["citation_count"], len(reaching))

    def test_a_goal_met_with_nothing_cited_is_drawn_as_exactly_that(self):
        # Review Focus 4. state met, zero cites edges, and the node says
        # the count is zero rather than hiding it.

class TestTheEdgeCases(unittest.TestCase):
    def test_a_run_with_no_tasks_still_has_a_run_and_an_authorisation(self):
        # Review Focus 1: a campaign that died at launch.
        g = graph.campaign(self.conn, self.empty_run)
        self.assertEqual({n["kind"] for n in g["nodes"]},
                         {"run", "authorisation"})
        self.assertGreater(g["world"]["width"], 0)
        self.assertGreater(g["world"]["height"], 0)

    def test_an_unknown_run_is_none(self):
        self.assertIsNone(graph.campaign(self.conn, 9999))

    def test_the_hash_changes_when_a_task_arrives_and_not_otherwise(self):
        first = graph.campaign(self.conn, 1)["hash"]
        self.assertEqual(graph.campaign(self.conn, 1)["hash"], first)
        # insert a task
        self.assertNotEqual(graph.campaign(self.conn, 1)["hash"], first)

    def test_no_node_carries_heavy_text(self):
        # No string in any node exceeds a stated ceiling, and no node
        # carries a finding's evidence or a call's prompt verbatim.

    def test_the_gaps_are_only_the_ones_the_drawn_nodes_hit(self):
        # A run with no detections does not report detection-task.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_graph -v`
Expected: FAIL — `No module named 'software.agent.graph'`

- [ ] **Step 3: Implement `software/agent/graph.py`**

Rank geometry and card sizes are the builder's, within these fixed points: ranks run left to right in the order `RANKS` gives, nodes stack in row order within a rank, and the world is the bounding box plus a margin. The module's docstring states the two rules that are not obvious from the code: `wrote` runs from the run because which task wrote a finding is not recorded, and a node's payload is short because the heavy text has its own routes.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_graph -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/agent/graph.py software/tests/test_agent_graph.py
git commit -m "feat(agent): the campaign as a layout, every edge naming its column"
```

---

### Task 4: The two graph routes

**Files:**
- Modify: `software/agent/service.py`
- Test: `software/tests/test_agent_graph.py` (append)

**Interfaces:**
- Consumes: Task 3's `graph.campaign(conn, run_id)` and `graph.store(conn)`.
- Produces: `GET /campaign/<id>/graph` and `GET /store/graph`, registered beside the other store routes; both GET.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheGraphRoutes(AgentServiceCase):
    def test_a_finished_run_answers(self):
        # The route resolves through the store, not manager.get(), the
        # way the path, findings and llm routes already do.

    def test_an_unknown_run_is_a_404(self):

    def test_the_store_graph_answers_with_no_runs_at_all(self):

    def test_no_answer_carries_a_secret(self):

    def test_a_store_that_cannot_be_read_is_a_503_with_a_reason(self):

    def test_the_answer_stays_under_a_stated_ceiling(self):
        # A run at every cap; assert len(json.dumps(answer)) is under the
        # ceiling the test names, so the four-second poll stays cheap.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_graph -v`
Expected: FAIL — 404 from the service

- [ ] **Step 3: Implement the two handlers in `software/agent/service.py`**

Copy the shape of the `path` handler at `service.py:545-554`: resolve through `self.conn`, `self._store_error(exc)` on failure, 404 when the layout is `None`. Add both routes to the module docstring's route list at `service.py:17-25`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_graph software.tests.test_agent_service -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/agent/service.py software/tests/test_agent_graph.py
git commit -m "feat(agent): two routes serve the campaign layout"
```

---

### Task 5: The draw list, and the arithmetic

**Files:**
- Modify: `software/c2/static/agent.js` (pure functions only — no DOM in this task)
- Test: `software/tests/test_c2_agent_gui.py` (append)

**Interfaces:**
- Consumes: Task 3's layout shape, as the endpoint returns it.
- Produces, in `software/c2/static/agent.js`:
  - `const GRAPH_ZOOM = {min: 0.35, max: 2.2};`
  - `graphDrawList(layout, state) -> {edges: [...], nodes: [...], labels: [...]}` — every entry carries its class, its geometry and, for a node, `dim: true` when the live filter strands it. Pure: no `document`, no `window`.
  - `graphStranded(layout, off) -> [nodeId, ...]` — the nodes nothing reaches once the families in `off` are switched off. `run` and `authorisation` are always reached; a `goal` or `elsewhere` is reached while any un-switched edge touches it.
  - `graphScreenToWorld(cam, mx, my) -> {x, y}` and `graphWorldToScreen(cam, wx, wy) -> {x, y}`
  - `graphZoomAt(cam, mx, my, k) -> cam` — clamped to `GRAPH_ZOOM`, zooming about the cursor, which is the pivot map's arithmetic.
  - `graphFitAll(world, vw, vh) -> cam`

- [ ] **Step 1: Write the failing tests**

```python
class TestTheGraphDrawList(unittest.TestCase):
    NAMES = ["GRAPH_ZOOM", "graphDrawList", "graphStranded",
             "graphScreenToWorld", "graphWorldToScreen", "graphZoomAt",
             "graphFitAll"]

    def test_every_node_and_edge_of_a_layout_reaches_the_draw_list(self):
        # A layout with all fifteen kinds and all nine families in, run
        # through _run_in_node; assert the counts and every label match.

    def test_switching_a_family_off_strands_exactly_the_right_nodes(self):
        # off = {"cites": true} strands the goals and the elsewhere
        # stubs, and nothing else.

    def test_switching_everything_off_leaves_the_run_and_the_authorisation(self):

    def test_screen_to_world_and_back_round_trip(self):
        # For three cams, |round_trip - original| < 1e-9.

    def test_the_zoom_is_clamped_at_both_ends(self):
        # Ten zoom-ins stay at GRAPH_ZOOM.max; ten out at min.

    def test_zooming_keeps_the_point_under_the_cursor(self):
        # world point under (mx, my) before == after, within 1e-9.

    def test_fit_all_puts_a_world_inside_a_viewport(self):
        # For a tall world and a wide one: every corner lands inside.

    def test_fit_all_survives_a_world_with_one_node(self):
        # Review Focus 1: the empty campaign's two-node world. No
        # division by zero, scale is finite and inside GRAPH_ZOOM.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_c2_agent_gui.TestTheGraphDrawList -v`
Expected: FAIL — node reports `graphDrawList is not defined`

- [ ] **Step 3: Implement the pure functions in `software/c2/static/agent.js`**

Placed with the other view helpers. `graphStranded` is a fixed-point walk from the always-reached roots over the edges whose family is not in `off`. The comment above `graphDrawList` says why the split exists: the half that decides content must be runnable without a browser, because that is where every label and every edge lives.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_c2_agent_gui -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/c2/static/agent.js software/tests/test_c2_agent_gui.py
git commit -m "feat(c2): the canvas's content, decided where node can check it"
```

---

### Task 6: The fifth tab

**Files:**
- Modify: `software/c2/static/agent.js`
- Modify: `software/c2/static/agent.css`
- Test: `software/tests/test_c2_agent_gui.py` (append)
- Test: `software/tests/test_operator_look.py` (append)

**Interfaces:**
- Consumes: Task 4's `GET /campaign/<id>/graph` and `GET /store/graph` through the existing `aiCall` and `viewRoute`; Task 5's pure functions.
- Produces:
  - `TABS = ["stream", "path", "findings", "llm", "graph"]` and `TAB_LABELS.graph = "Graph"`, plus a `TAB_HELP.graph` line.
  - `newView` gains `graph: {cam: null, off: {}, sel: null, hash: "", detail: null}` — the transform, the switched-off families and the selection live in the view's state, not in the DOM, for the reason the existing comment at `newView` already gives.
  - `svgEl(tag, attrs, text) -> SVGElement` — `createElementNS`, text through `textContent` only.
  - `drawGraph(v, body, host)` — the thin builder, dispatched from `renderView` beside `drawPath`, `drawFindings` and `drawLlm`.
  - CSS under the free prefixes `.ai-g-`, `.ai-goal`, `.ai-mini`, `.ai-leg`.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheGraphTab(unittest.TestCase):
    def test_the_strip_has_five_tabs_and_stream_is_still_default(self):

    def test_both_the_pane_and_the_panel_carry_the_fifth_tab(self):
        # The other three are in both; so is this one.

    def test_the_canvas_can_change_a_goals_state(self):
        # The detail panel of a goal node offers exactly GOAL_STATES and
        # posts to /goals/<id>. Setting one is not where a goal is
        # written -- that is the Findings band -- but answering one here
        # is what an operator looking at the canvas wants.

    def test_an_elsewhere_stub_opens_the_run_it_names(self):
        # Clicking it switches the view to that run's canvas, which is
        # the only reason the stub is clickable.

    def test_the_page_still_loads_exactly_four_assets(self):
        # In test_operator_look.py: the equality at :173-178 is unchanged.

    def test_server_py_is_untouched(self):
        # The existing fence: no graph function name appears in it.

    def test_no_svg_text_goes_through_inner_html(self):
        # Scan the graph block for innerHTML; assert none.

    def test_the_legend_lists_one_toggle_per_family_with_its_basis(self):

    def test_an_unchanged_hash_does_not_redraw(self):
        # _run_in_node over the poll's guard: same hash -> the draw
        # function is not called; a changed hash -> it is.

    def test_the_transform_and_the_filter_survive_a_redraw(self):
        # Set cam and off, redraw with a grown world, assert cam is
        # unchanged and no refit happened.

    def test_a_campaign_with_no_tasks_renders_without_throwing(self):
        # Review Focus 1, through the builder.

    def test_the_keyboard_reaches_every_node_in_rank_order(self):
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_c2_agent_gui software.tests.test_operator_look -v`
Expected: FAIL — the strip has four tabs

- [ ] **Step 3: Implement the tab, the builder, the pan-zoom, the minimap and the detail panel**

`drawGraph` builds an `<svg>` sized to the region with one `<g>` carrying `transform`, appends the draw list through `svgEl`, wires drag to pan, wheel to `graphZoomAt`, three buttons to in/out/`graphFitAll`, and the legend's checkboxes to `v.graph.off`. Clicking a node sets `v.graph.sel` and fills the detail panel; heavy text is fetched from `/campaign/<id>/findings` or `/campaign/<id>/llm/<call>` when the node is opened, never carried by the poll. A goal node's detail offers its state, which posts to `POST /goals/<id>`. An `elsewhere` stub switches the view to the run it names. The minimap is the builder's choice — a scaled copy of the node rectangles or a second `<svg>` — as long as the viewport rectangle is draggable.

Keyboard: nodes focusable in rank order, Enter opens the detail, arrows pan, `+`/`-` zoom, `0` fits.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_c2_agent_gui software.tests.test_operator_look -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/c2/static/agent.js software/c2/static/agent.css software/tests/test_c2_agent_gui.py software/tests/test_operator_look.py
git commit -m "feat(c2): a fifth tab draws the campaign, and the operator keeps their viewport"
```

---

### Task 7: Goals, where the evidence is

**Files:**
- Modify: `software/c2/static/agent.js`
- Modify: `software/c2/static/agent.css`
- Test: `software/tests/test_c2_agent_gui.py` (append)

**Interfaces:**
- Consumes: Task 2's six goal routes; the Findings tab's existing `drawFindings(v, body, host)` and `findingRow`.
- Produces: a Goals band above the findings list — add a goal, set its state, cite the row being read in one click. The typed text lives in the view's state the way `v.notes` already does, because the view is rebuilt by its own poll.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheGoalsBand(unittest.TestCase):
    def test_the_findings_tab_carries_a_goals_band(self):

    def test_citing_the_row_being_read_is_one_click(self):
        # Every finding row offers a cite control once a goal exists.

    def test_a_typed_goal_survives_a_poll(self):
        # The same guarantee v.notes has: typed text is in state, and a
        # redraw does not lose it.

    def test_goal_text_from_the_target_network_never_reaches_inner_html(self):
        # Review Focus 3: a goal whose text is "<img src=x onerror=1>|`"
        # appears as text, the band contains no element from it, and the
        # graph node's title is the same string.

    def test_a_state_the_service_refuses_is_not_offered(self):
        # The band's state control offers exactly GOAL_STATES.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_c2_agent_gui -v`
Expected: FAIL — no goals band

- [ ] **Step 3: Implement the band in `software/c2/static/agent.js` and its rules in `software/c2/static/agent.css`**

Built with `h()`, which is `textContent`-only. The citation picker's shape is the builder's, as long as citing the row the operator is reading is one click.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_c2_agent_gui -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/c2/static/agent.js software/c2/static/agent.css software/tests/test_c2_agent_gui.py
git commit -m "feat(c2): a goal is set where its evidence is"
```

---

### Task 8: The report carries the operator's own objective

**Files:**
- Modify: `software/agent/report.py`
- Test: `software/tests/test_agent_report.py` (append)

**Interfaces:**
- Consumes: Task 1's `queries.list_goals(conn, run_id, include_engagement=True)`.
- Produces: a `## Goals` section in `report.render`, above `## Findings` at `report.py:175`.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheReportsGoals(unittest.TestCase):
    def test_a_run_goal_appears_with_its_state_and_its_citations(self):
        # Each cited row named the way the findings section names it.

    def test_an_engagement_goal_is_marked_as_the_engagements(self):

    def test_a_citation_whose_row_is_gone_says_so(self):

    def test_a_campaign_with_neither_kind_gets_no_section(self):
        self.assertNotIn("## Goals", report.render(self.conn, run_id))

    def test_a_goal_whose_text_carries_a_pipe_does_not_break_the_table(self):
        # Review Focus 3: text with "|", "<" and a newline. Every row of
        # the Goals table still has the same column count.

    def test_the_section_sits_above_findings(self):
        body = report.render(self.conn, run_id)
        self.assertLess(body.index("## Goals"), body.index("## Findings"))
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_report -v`
Expected: FAIL — `## Goals` not in the report

- [ ] **Step 3: Implement `_goals(conn, run_id)` and the section in `software/agent/report.py`**

`_goals` beside `_findings` at `report.py:87`; the section written with the module's `w()` idiom. Pipes in operator text are escaped so the Markdown table survives.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_report -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/agent/report.py software/tests/test_agent_report.py
git commit -m "feat(agent): the deliverable carries the goals the operator set"
```

---

### Task 9: The documentation, and the figure

**Files:**
- Modify: `docs/AGENT.md`, `docs/C2_DEMO.md`, `README.md`
- Create: `tools/storyboards/agent_graph.json`
- Modify: `tools/capture_figures.sh` (a `canvas` target)
- Create: `docs/screenshots/42_agent_graph.png`
- Test: `software/tests/test_docs.py` (append)

**Interfaces:**
- Consumes: everything above. The storyboard drives the real GUI, so the figure shows what an operator sees.
- Produces: figure 42, and documentation whose facts are pinned by tests.

- [ ] **Step 1: Write the failing tests**

```python
class TestTheCanvasAndGoalsAreDocumentedAsTheyBehave(unittest.TestCase):
    def test_the_page_lists_the_goal_states_the_store_takes(self):
        # Every queries.GOAL_STATES value, and none the service refuses.

    def test_the_page_lists_the_citation_kinds_the_store_takes(self):

    def test_the_page_lists_the_eight_new_routes(self):

    def test_the_page_lists_every_node_kind_and_every_family(self):
        # Against graph.NODE_KINDS and graph.FAMILIES, so a kind added
        # later cannot go undocumented.

    def test_the_page_says_that_met_is_the_operators_word(self):
        # The one sentence that must not be lost: nothing derives a
        # goal's state, and the model is never told the goals.

    def test_figure_42_is_referenced_and_present(self):

    def test_the_readme_badge_count_matches_the_screenshots(self):
        # The existing counter, bumped.

    def test_campaign_graph_and_figure_41_are_still_documented_unchanged(self):
        # The eleven existing assertions still hold.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_docs -v`
Expected: FAIL — the sections are not there

- [ ] **Step 3: Write the documentation and the storyboard**

A section in `docs/AGENT.md` on goals and the canvas; a walk-through step in `docs/C2_DEMO.md`; the README's figure counter. `tools/storyboards/agent_graph.json` follows `agent_views.json`, and the `canvas` target in `tools/capture_figures.sh` follows the `views` target — **on its own ports (18910/18911/18912)**, because the script kills by pattern on its own ports and a shared port once shot down a parallel session.

- [ ] **Step 4: Capture figure 42**

Run: `tools/capture_figures.sh canvas`
Expected: `docs/screenshots/42_agent_graph.png` written, showing the canvas with a campaign and two goals on it — one met with citations, one open.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python3 -m unittest software.tests.test_docs -v`
Expected: PASS

- [ ] **Step 6: Run the whole suite**

Wait until `pgrep -f "unittest discover"` is empty and `uptime` shows load under 4.
Run: `python3 -m unittest discover -s software/tests -t . -v`
Expected: OK, with the round's new tests in the count and no new skips.

- [ ] **Step 7: Commit**

```bash
git add docs/AGENT.md docs/C2_DEMO.md README.md tools/storyboards/agent_graph.json tools/capture_figures.sh docs/screenshots/42_agent_graph.png software/tests/test_docs.py
git commit -m "docs(agent): the canvas, the goals, and what neither will claim"
```
