# Dry-run preview Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An operator can ask what a command *would* do — scope, tier, EV, rewrite — without the command running and without spending an approval.

**Architecture:** One extra code path through the existing `Router._screen`, not a parallel implementation, so the preview cannot drift from the live decision. The gate's pure `_evaluate` is exposed as `Gate.preview` (writes no approval row); `_screen` takes a `preview` flag that reports at the one point it would otherwise call `gate.request`. Reached over HTTP on the running campaign's own router, not as a model tool.

**Tech Stack:** Python 3.9, stdlib + aiohttp (already pinned), `unittest`.

**Spec:** [`docs/superpowers/specs/2026-12-13-agent-layer-gaps-design.md`](../specs/2026-12-13-agent-layer-gaps-design.md) § candidate 4.1

## Global Constraints

- **No new dependency.** `software/agent/requirements.txt` stays at exactly four distributions (`aiohttp`, `croniter`, `requests`, `pyyaml`). Task 1 makes this testable.
- **No C2 change.** `software/c2/` is untouched; `_screen` already makes no C2 call (verified: no `self._c2` in `router.py:392-462`).
- **No beacon change.** `software/c2/beacon.py` is untouched; promise 3 holds.
- **The model's tool surface does not grow.** `software/tests/test_agent_tools.py:241` pins the executor surface by exact `assertEqual`; this feature is a route, so that list stays as it is. *(My call, recorded: a tool would change what the model sees and need prompt work, which candidate 4.1 did not scope.)*
- **A preview writes nothing.** No approval row, no task row, no score event.
- **Python 3.9**: no `match`, no `|` unions in annotations, no `functools.cache`.
- Runner: `python3 -m unittest discover -s software/tests -t .`

## Review Focus

Five inputs the spec implies and no task's happy path exercises. Each has its test in the owning task.

1. **A preview of a TIER_HARD command** must refuse with the table's reason and still write no approval row — the hard refusal path writes a row in the live gate (`gate.py:309-328` `_refuse_hard`), so the preview must not reach it. *(Task 3)*
2. **A preview in `supervised` mode** must not block waiting for an operator, and must not raise `GatePauseRequested` in `auto`+`pause` mode. *(Task 2, Task 3)*
3. **A preview whose command is refused by scope** must report the scope reason and never reach classification's gate step. *(Task 3)*
4. **A preview naming a beacon the campaign does not have** must report the route problem rather than an EV. *(Task 3)*
5. **A preview on a campaign that has not started** (no router yet) must answer 409, not crash with `AttributeError`. *(Task 4)*

---

### Task 1: Pin the agent's dependency count

Independent of the preview. Closes the gap the spec names: no test counts the agent's distributions, so promise 1's count rests on a comment.

**Files:**
- Modify: `software/tests/test_requirements_pins.py`

**Interfaces:**
- Consumes: nothing.
- Produces: nothing other tasks use.

- [ ] **Step 1: Write the failing test**

In `software/tests/test_requirements_pins.py`, add a class beside
`TestTheShippedSetIsTheSame`, in that file's style (a docstring saying
what the promise is and why the count is the thing pinned):

```python
class TestTheAgentSetIsTheSame(unittest.TestCase):
    EXPECTED = {"aiohttp", "croniter", "requests", "pyyaml"}

    def test_the_same_four_distributions_and_no_more(self):
        names = {re.split(r"[=<>~!]", line)[0].strip().lower()
                 for line in _requirement_lines("software/agent/requirements.txt")}
        self.assertEqual(names, self.EXPECTED)
```

- [ ] **Step 2: Run it and watch it pass, then prove it can fail**

Run: `python3 -m unittest software.tests.test_requirements_pins -v`
Expected: PASS. Then append `cryptography==50.0.2` to
`software/agent/requirements.txt`, re-run, expect FAIL naming
`cryptography`, and **revert the file**. A test that cannot fail pins
nothing.

- [ ] **Step 3: Commit**

```bash
git add software/tests/test_requirements_pins.py
git commit -m "test(agent): the agent's four distributions are pinned by count, not by comment"
```

---

### Task 2: `Gate.preview` — the numbers without the decision

**Files:**
- Modify: `software/agent/gate.py`
- Test: `software/tests/test_agent_gate.py`

**Interfaces:**
- Consumes: the existing `Gate._evaluate(classification, p_success_override)` (`gate.py:348`), which is pure and writes nothing.
- Produces: `Gate.preview(classification, *, p_success_override=None) -> GatePreview`, a `NamedTuple` with fields `tier: int`, `would_ask: bool`, `would_allow: Optional[bool]`, `reason: str`, `numbers: Optional[dict]`. `would_allow` is `None` exactly when the answer depends on an operator or a suspended run.

- [ ] **Step 1: Write the failing tests**

```python
class TestPreviewSpendsNothing(GateTestCase):
    def test_a_free_action_needs_no_approval_and_writes_no_row(self):
        p = self.gate.preview(_free_row())
        self.assertTrue(p.would_allow)
        self.assertFalse(p.would_ask)
        self.assertEqual(queries.pending(self.conn, self.run_id), [])

    def test_a_hard_action_is_refused_and_writes_no_row(self):
        p = self.gate.preview(_hard_row())
        self.assertFalse(p.would_allow)
        self.assertIn("irreversible", p.reason)
        self.assertEqual(count_approvals(self.conn, self.run_id), 0)

    def test_a_knock_reports_the_ev_the_gate_would_use(self):
        row = _knock_row()
        p = self.gate.preview(row)
        self.assertEqual(p.numbers, self.gate._evaluate(row, None))
        self.assertEqual(count_approvals(self.conn, self.run_id), 0)

    def test_supervised_mode_does_not_wait_for_an_operator(self):
        gate = self.make_gate(mode="supervised")
        p = gate.preview(_knock_row())
        self.assertTrue(p.would_ask)
        self.assertIsNone(p.would_allow)

    def test_auto_pause_does_not_raise(self):
        gate = self.make_gate(mode="auto", unattended_behavior="pause")
        p = gate.preview(_knock_row())          # must not raise
        self.assertIsNone(p.would_allow)

    def test_auto_skip_reports_the_skip(self):
        gate = self.make_gate(mode="auto", unattended_behavior="skip")
        p = gate.preview(_knock_row())
        self.assertFalse(p.would_allow)

    def test_a_detection_moves_the_previewed_ev(self):
        before = self.gate.preview(_knock_row()).numbers["p_detect_effective"]
        self.gate.note_detection("connection_reset")
        after = self.gate.preview(_knock_row()).numbers["p_detect_effective"]
        self.assertGreater(after, before)
```

Reuse the file's existing row builders and gate factory; `count_approvals`
is a one-line `SELECT COUNT(*)` helper if the file has none.

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_gate -v`
Expected: FAIL with `AttributeError: 'Gate' object has no attribute 'preview'`

- [ ] **Step 3: Implement `GatePreview` and `Gate.preview` in `software/agent/gate.py`**

Mirror `request`'s tier arithmetic (`gate.py:258-275`) exactly — compare
tier for equality against the three known values and treat anything else
as refused — but call **only** `_evaluate`, never `create_approval`,
`_refuse_hard`, `_skip` or `_ask_operator`. Put a comment above it
saying that it duplicates the tier branch deliberately because reusing
`request` would write a row, and that
`TestPreviewSpendsNothing` holds the no-write property.

- [ ] **Step 4: Run to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_gate -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add software/agent/gate.py software/tests/test_agent_gate.py
git commit -m "feat(agent): the gate can price an action without being asked for a decision"
```

---

### Task 3: `Router.preview_command` — one path, two endings

**Files:**
- Modify: `software/agent/executor/router.py`
- Test: `software/tests/test_agent_router.py`

**Interfaces:**
- Consumes: `Gate.preview` from Task 2; the existing `_screen`, `_Plan` (`router.py:230`), `blocked` and `ActionResult` (`executor/__init__.py:21`).
- Produces: `Router.preview_command(command, *, beacon_id=None, server_side=False, p_success_override=None) -> CommandPreview`, a `NamedTuple` with `allowed: Optional[bool]`, `blocked_reason: Optional[str]`, `tier: Optional[int]`, `action_key: str`, `path: str`, `effective_command: Optional[str]`, `gate: Optional[GatePreview]`.

- [ ] **Step 1: Write the failing tests**

The anti-drift test is the one that matters and goes first:

```python
class TestThePreviewAgreesWithTheLiveRun(RouterTestCase):
    # One command per tier in the risk table, so a change to the table
    # cannot leave the preview behind.
    def test_preview_and_live_reach_the_same_verdict(self):
        for command in self.commands_covering_every_tier():
            with self.subTest(command=command):
                pre = await_(self.router.preview_command(command, beacon_id="b1"))
                live = await_(self.router.run_command(command, beacon_id="b1"))
                self.assertEqual(bool(pre.blocked_reason),
                                 bool(live.blocked_reason))
                if pre.blocked_reason:
                    self.assertEqual(pre.blocked_reason, live.blocked_reason)


class TestThePreviewTouchesNothing(RouterTestCase):
    def test_the_fake_c2_saw_nothing(self):
        await_(self.router.preview_command("whoami", beacon_id="b1"))
        self.assertEqual(self.c2.calls, [])

    def test_no_approval_row_is_written(self):
        await_(self.router.preview_command(KNOCK_COMMAND, beacon_id="b1"))
        self.assertEqual(count_approvals(self.conn, self.run_id), 0)

    def test_a_tier_one_command_writes_no_row_either(self):
        p = await_(self.router.preview_command(HARD_COMMAND, beacon_id="b1"))
        self.assertIsNotNone(p.blocked_reason)
        self.assertEqual(count_approvals(self.conn, self.run_id), 0)


class TestThePreviewReportsWhatItChecked(RouterTestCase):
    def test_an_out_of_scope_target_reports_the_scope_reason(self):
        p = await_(self.router.preview_command("netscan 8.8.8.8", beacon_id="b1"))
        self.assertIn("scope", p.blocked_reason.lower())
        self.assertIsNone(p.gate)

    def test_an_unknown_beacon_reports_the_route_not_an_ev(self):
        p = await_(self.router.preview_command(KNOCK_COMMAND, beacon_id="nope"))
        self.assertIsNotNone(p.blocked_reason)
        self.assertIsNone(p.gate)

    def test_a_narrowed_scan_reports_the_command_that_would_run(self):
        p = await_(self.router.preview_command("nmap -p- 10.0.1.5", beacon_id="b1"))
        self.assertIsNotNone(p.effective_command)
        self.assertNotEqual(p.effective_command, "nmap -p- 10.0.1.5")

    def test_metachars_are_refused_before_anything_else(self):
        p = await_(self.router.preview_command("whoami; id", beacon_id="b1"))
        self.assertIn("shell syntax", p.blocked_reason)
```

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_router -v`
Expected: FAIL with `AttributeError: 'Router' object has no attribute 'preview_command'`

- [ ] **Step 3: Add the `preview` flag to `_screen` in `software/agent/executor/router.py`**

Signature becomes
`async def _screen(self, command, beacon_id, server_side, p_success_override, preview=False)`.
Exactly one branch changes: where the TIER_KNOCK path calls
`await self.gate.request(...)` (`router.py:437-442`), a preview instead
records `self.gate.preview(classification, p_success_override=...)` and
**does not refuse on it** — a preview reports, it does not decide. Every
other refusal (metachars, scope, tier 1, unrecognised tier, route) is
returned unchanged, so the two endings share all of them. Keep the
existing `run_command` call site passing `preview=False` explicitly.

Add to the module docstring's numbered order (`router.py:7-19`) a line
saying step 4 reports instead of asking when previewing, and that steps
7 to 9 do not run.

- [ ] **Step 4: Implement `CommandPreview` and `Router.preview_command`**

It calls `_screen(..., preview=True)` inside the same
`try/except ControlSignal/except Exception` shape `run_command` uses
(`router.py:351-366`), so a crashing check previews as a refusal rather
than raising, and then maps the `_Plan` or `ActionResult` onto
`CommandPreview`. It must not call `run_on_beacon`, `run_on_server`,
`scan_for_detection` or `truncate`.

- [ ] **Step 5: Run to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_router software.tests.test_agent_gate software.tests.test_agent_safety -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add software/agent/executor/router.py software/tests/test_agent_router.py
git commit -m "feat(agent): a command can be screened without being run"
```

---

### Task 4: Reach it over HTTP

**Files:**
- Modify: `software/agent/service.py`
- Test: `software/tests/test_agent_service.py`

**Interfaces:**
- Consumes: `Router.preview_command` from Task 3; the existing `_find`
  (`service.py:447`), `_json` (`:114`), `_error` (`:118`), `_loads` (`:122`).
- Produces: `POST /campaign/{run_id}/preview`, body
  `{"command": str, "beacon_id": str|null, "server_side": bool}`,
  answering the `CommandPreview` as JSON.

- [ ] **Step 1: Write the failing tests**

```python
class TestPreviewRoute(ServiceTestCase):
    def test_a_missing_campaign_is_404(self): ...
    def test_a_campaign_that_has_not_started_is_409(self):
        # Campaign._router is None until start(); this must not AttributeError.
    def test_a_missing_command_is_400(self): ...
    def test_a_non_string_command_is_400(self): ...
    def test_it_answers_the_tier_and_the_reason(self):
        body = self.post(f"/campaign/{self.run_id}/preview",
                         {"command": "whoami", "beacon_id": "b1"})
        self.assertIn("tier", body)
        self.assertIn("allowed", body)
    def test_it_requires_the_agent_token_like_every_other_route(self): ...
```

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m unittest software.tests.test_agent_service -v`
Expected: FAIL with 404 for the new path

- [ ] **Step 3: Implement `AgentService.preview_command` and register the route**

Handler beside `pause` (`service.py:522`) in that file's style: `_find`,
then 404 if absent, then 409 if `campaign._router is None` with a reason
naming that the campaign has not started, then `_loads`, then 400 if
`command` is absent or not a `str`. Register it in the `app.add_routes`
block (`service.py:1061`) as
`web.post(r"/campaign/{run_id:\d+}/preview", service.preview_command)`,
placed beside the other `campaign/{run_id}` POSTs.

- [ ] **Step 4: Run to verify they pass**

Run: `python3 -m unittest software.tests.test_agent_service -v`
Expected: PASS

- [ ] **Step 5: Run the whole agent suite**

Run: `python3 -m unittest discover -s software/tests -t . -p 'test_agent_*.py'`
Expected: PASS, and `test_agent_tools.py` still green — the executor
surface must not have grown.

- [ ] **Step 6: Commit**

```bash
git add software/agent/service.py software/tests/test_agent_service.py
git commit -m "feat(agent): POST /campaign/<id>/preview answers what a command would do"
```

---

### Task 5: Say it in the documentation

**Files:**
- Modify: `docs/AGENT.md`
- Test: `software/tests/test_docs.py`

- [ ] **Step 1: Write the failing test**

In `software/tests/test_docs.py`, beside the other endpoint assertions,
assert that `docs/AGENT.md` names the preview endpoint and says that it
spends no approval.

- [ ] **Step 2: Run to verify it fails**, then document the endpoint in
  `docs/AGENT.md`'s endpoints section, and **do not** touch the Known
  limits section — candidate 4.1 closes none of its entries.

- [ ] **Step 3: Run the full suite and commit**

```bash
git add docs/AGENT.md software/tests/test_docs.py
git commit -m "docs(agent): the preview endpoint, and what it does not spend"
```
