# The Agent Header Stops Going Stale — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The selected agent's header strip tells the truth while it is on screen — the uptime advances, and a new PID, a proxy coming up, a switch to DNS or a stuck report appear without the operator deselecting the agent and selecting it again.

**Architecture:** `renderAgentView` writes `#content.innerHTML` once, at selection, and the only recurring work for a selected agent reads the task history. So every fact in the strip is frozen at selection. The profile chip was given a drawer on 2026-12-03 that rides `refreshAgents` — which already runs every three seconds and already receives each agent's whole record — and this does the same for the rest of the strip: each changing fact gets its own element with a stable id, one builder per fact, and a drawer that writes an element only when its text changed. The uptime is the one fact that moves between polls, so it also ticks locally, from the value the record carries plus the time since this browser received it.

**Tech Stack:** vanilla JS in `_OPERATOR_HTML` (`software/c2/server.py`); `unittest`.

**Spec:** none written. This is the open item I named to the operator when the tunnel round finished — *"`up 0s` and `PID` in the agent header go stale for the same reason the chip did"* — and they said "leg los" (2026-12-04), opting out of the design conversation and the approval gate. **The decisions that were mine are in "Decisions taken for the operator" below, and that section is the spec a reviewer should hold this against.**

## Global Constraints

- **The strip is never re-rendered wholesale.** `renderAgentView` assigns `#content.innerHTML`, and a three-second poll doing that would take the terminal's scroll position, any open side panel and whatever was typed into it — and `software/c2/static/agent.js` mounts into `#content .toolbar` by `parentNode ===` identity, so it would lose its mount twice a minute. This is the constraint the chip's drawer was built around and the reason it exists.
- **Text selection survives a tick.** An operator copies `user@hostname` and the PID out of that line. Each element is written only when its own text changed, so a poll that changes nothing touches no element.
- **No second request.** Everything the strip shows is already in the record `refreshAgents` receives from `/api/agents`, which spreads the agent record: `arch`, `os`, `user`, `hostname`, `pid`, `uptime`, `proxy_active`, `last_channel`, `stuck`.
- Every value in the strip comes from a beacon's own payload and goes through `esc()`.
- Labels in the interface stay **English**; comments stay English.
- Python 3.9 for the test file: no `X | Y` unions, no `match`.
- Branch `fix/agent-header-staleness`, off `main` at `50d5017`. Commit per task.

## Decisions taken for the operator

They said "leg los", so these were mine. Each is reversible.

1. **One element per fact, not one for the strip.** The alternative — replacing `.agent-header`'s `innerHTML` on every poll — is less code and was rejected once already: it drops the text selection in the line carrying `user@hostname · PID`, which is a line people copy out of. Per-element writes cost a dozen lines and keep that.
2. **The uptime ticks locally.** `uptime` is what the beacon reported at its last check-in and does not advance between them, so a poll-only refresh would show a number that jumps by the check-in interval and sits still in between. It is drawn as the reported value plus the seconds since this browser received the record — accurate to within one poll, and it needs no comparison between the browser's clock and the server's. The header's check-in countdown already works this way (`listenerDrawCountdown`).
3. **The detail line is split in two.** `user@hostname · PID n` in one element and `up …` in another, because the second changes every second and the first almost never. One element for both would retouch the copyable half once a second.
4. **A changed PID is shown, not suppressed.** A new PID means the beacon restarted, and that is worth more than the selection it costs — a strip claiming a dead PID is the lie this change is about.
5. **`stuck` is drawn by the same drawer**, appearing and disappearing with the record. It is the page's only account of why a beacon cannot get out, and it was the most stale thing in the strip: a rescue that arrived after selection was invisible.

## Review Focus

1. **A beacon that re-registers with a new PID while its agent is selected** — the PID changes, the uptime restarts, and nothing else on the page is disturbed. → Task 1.
2. **An agent that goes offline while selected.** The poll keeps delivering the last record; the uptime must not keep climbing as though the beacon were still reporting. → Task 2.
3. **A `stuck` report arriving after selection** — it appears; and when it clears, it goes. → Task 1.
4. **A record where every optional fact is absent** (`proxy_active`, `last_channel`, `stuck` all missing, as a fresh registration has them) — no empty tags, no stray separators. → Task 1.
5. **The operator selecting, deselecting and re-selecting while the poll runs** — no drawer writes into a `#content` that `renderAgentView` has just replaced, and no interval survives a deselect. → Task 2.

---

### Task 1: Each fact owns its element, and the poll writes it

**Files:**
- Modify: `software/c2/server.py` — `renderAgentView`'s `.agent-header` block, and beside `agentProfileTag` / `agentDrawProfileTag`
- Test: `software/tests/test_c2_agent_gui.py`

**Interfaces:**
- Produces:
  ```js
  function agentHeaderFacts(info)   // {detail, uptime, proxy, dns, stuck}
                                    // each an HTML string or "" for absent
  function agentDrawHeader(info)    // writes only the elements whose text changed
  ```
  Element ids, spelled once in `agentHeaderFacts` and nowhere else: `agent-arch`, `agent-os`, `agent-detail`, `agent-uptime`, `agent-proxy`, `agent-dns`, `agent-stuck`.
- Consumes: the record `refreshAgents` already holds in `currentIds[selectedAgent]`, and `agentProfileTag` / `agentDrawProfileTag`, which stay as they are.

- [ ] **Step 1: Write the failing structure fences**

```python
def test_the_header_draws_every_changing_fact_through_one_builder(self)
    # renderAgentView contains no fact markup of its own
def test_each_fact_has_an_id_spelled_only_in_the_builder(self)
def test_the_poll_updates_the_header_and_does_not_redraw_the_view(self)
    # refreshAgents calls agentDrawHeader; neither it nor pollHistory
    # mentions renderAgentView
def test_the_drawer_writes_only_what_changed(self)
def test_every_value_in_the_strip_is_escaped(self)
```

- [ ] **Step 2: Write the failing node fences for the builder**

Through `test_c2_agent_gui.py`'s `_function` helper and a node run, the way `test_tunnel_console.py`'s row harness works:

```python
def test_a_full_record_draws_every_fact(self)
def test_a_fresh_registration_hides_the_facts_it_has_none_of(self)   # Focus 4
    # the elements exist and carry `hidden`; nothing visible, no stray
    # separator, and the drawer needs no anchor to put one back
def test_a_stuck_record_draws_its_summary(self)                # Focus 3
def test_a_cleared_stuck_record_draws_nothing(self)            # Focus 3
def test_a_hostile_hostname_stays_text(self)
```

- [ ] **Step 3: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_c2_agent_gui -v`
Expected: FAIL — no `agentHeaderFacts`.

- [ ] **Step 4: Build the builder and the drawer**

`agentHeaderFacts(info)` returns the five strings. **Every element is always rendered**, carrying `hidden` when its fact is absent — so the drawer only ever swaps an element's content and never has to insert one into a position it would need an anchor to find. That removes the whole class of "where does this go" bugs, and `hidden` means nothing is visible and no separator is left behind. `renderAgentView` interpolates them. `agentDrawHeader(info)` resolves each id, compares `outerHTML` to the drawn string and writes only on a difference — the shape `agentDrawProfileTag` already has.

- [ ] **Step 5: Call it from the poll**

In `refreshAgents`, beside the existing `agentDrawProfileTag` call, under the same `selectedAgent && currentIds[selectedAgent]` guard.

- [ ] **Step 6: Run the tests**

Run: `python3 -m unittest software.tests.test_c2_agent_gui software.tests.test_operator_look software.tests.test_operator_shell 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 7: Commit**

```bash
git add software/c2/server.py software/tests/test_c2_agent_gui.py
git commit -m "fix(c2): the agent header's facts follow the fleet poll"
```

---

### Task 2: The uptime advances between polls

**Files:**
- Modify: `software/c2/server.py` — `agentHeaderFacts`, `selectAgent`, and a tick beside `listenerCountdownTimer`
- Test: `software/tests/test_c2_agent_gui.py`

**Interfaces:**
- Produces:
  ```js
  let agentUptimeBase = null;   // {agent, reported, at} or null
  function agentTickUptime()    // writes #agent-uptime from the base
  ```
  `formatUptime` is reused unchanged.

- [ ] **Step 1: Write the failing fences**

```python
def test_the_uptime_is_drawn_from_the_record_plus_elapsed_time(self)
def test_the_base_is_reset_when_a_record_arrives(self)
def test_a_deselect_stops_the_tick(self)                       # Focus 5
def test_the_tick_does_not_climb_for_an_offline_agent(self)    # Focus 2
    # the status in the record is what gates it, not the clock
def test_the_tick_writes_only_the_uptime_element(self)
def test_there_is_one_tick_interval(self)
```

- [ ] **Step 2: Run them, then implement**

`agentUptimeBase` is set by `agentDrawHeader` whenever the reported value or the agent changes. `agentTickUptime` writes `#agent-uptime` once a second from `reported + (now - at)`, and stops at the last reported value when the record's `status` is not `online` — a beacon that is not checking in is not accruing uptime this page can vouch for. The interval is the one `listenerCountdownTimer` already runs at; add the call there rather than starting a second timer.

- [ ] **Step 3: Run the tests and commit**

Run: `python3 -m unittest software.tests.test_c2_agent_gui software.tests.test_listener_console 2>&1 | tail -3`

```bash
git add software/c2/server.py software/tests/test_c2_agent_gui.py
git commit -m "fix(c2): the agent header's uptime advances between check-ins"
```

---

### Task 3: The suite, a fresh reviewer, and the branch

- [ ] **Step 1: Run everything**

Run: `python3 -m unittest discover -s software/tests -t .`
Expected: OK. `test_beacon_kill_command`, two in `test_tunnel_stager`, `test_agent_safety`'s linear-lookback timing and the gsocket spawn tests are load-sensitive and pass in isolation; re-run any failure alone before calling it one.

- [ ] **Step 2: Live probe**

Bring a stack up, select an agent, and watch the uptime climb for half a minute without the terminal, an open side panel or a text selection in the detail line being disturbed. Then restart that beacon and confirm the PID and the uptime follow. Then deselect and confirm the tick stops.

- [ ] **Step 3: Whole-branch review by a fresh reviewer on the most capable model**

With this plan, its Decisions section and its Review Focus verbatim.

- [ ] **Step 4: Re-grade, one fix wave, each fix RED→GREEN, green suite**

- [ ] **Step 5: Finish the branch**

Use superpowers:finishing-a-development-branch. The operator authorised a merge and a push to `main` for the previous round and said "bau die offenen Dinge durch" for this one, which is authority to build and not to push — so the menu is presented.
