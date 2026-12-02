# Tunnel Console Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Tunnel panel what the Listeners panel became — a console beside the terminal with a live view, a tunnel server an operator can create without editing a file, and an empty state that points at the interface instead of at `configs/raccoon.yaml`.

**Architecture:** The tunnel is **one** object per deployment, not a table of them: one implant-facing port, one port table, one key store (`software/c2/tunnel/supervisor.py:8-19`). So the console is a **server strip** over an **endpoint table**, with the selected endpoint's existing `.pcard` as the detail area beneath it — the cards carry the SOCKS credential, the shell password and three attach commands, which is content a table row cannot hold and the reason they are cards. Server-side it gets what the listeners got: a store in `data_dir`, validation through the real validator, a boot pass, a teardown that includes it, and a one-second cache in front of the control socket.

**Tech Stack:** Python 3.9 standard library plus the project's existing Flask server; vanilla JS and the page's own SVG sprite in `_OPERATOR_HTML`; `unittest`.

**Spec:** none written — the operator asked for this "analog zu den Listenern" and opted out of the design conversation (2026-12-02). The template this argues from is `docs/superpowers/specs/2026-12-02-listener-console-design.md`, and the decisions that were this round's to make are in **Decisions taken for the operator** below. That section is the spec a reviewer should hold this against.

## Global Constraints

- **The console does not configure the shell port range.** It is a root shell on the implant host; `configs/raccoon.yaml:613-621` carries the warning, the absence of the range *is* the switch, and `docs/TUNNEL.md:536-539` promises in so many words: *"It will not edit `configs/raccoon.yaml`: a missing shell port range is reported as the reason, not fixed behind your back."* The console reports that it is missing and says where it goes. Same for `shell_transcript_dir`.
- **One tunnel server.** No second one, no table of them: `start()` refuses while one is alive, and the key store and port table are singular paths.
- `configs/raccoon.yaml` is never written. The operator's own tunnel server goes in `data_dir`, as the listeners' do.
- Every refusal the console shows is the validator's own sentence, unchanged — `tunnel_server_config` raises `ValueError` with the field named.
- **No secret in an answer.** No PSK, no control token, no Noise key. `test_tunnel_gui.py:1341` holds it and must keep holding it.
- `#content .toolbar` must remain the first `.toolbar` under `#content`: `agent.js` mounts there by `parentNode ===` identity.
- The `.pcard` vocabulary stays. Twelve CSS selectors and roughly fifteen fences describe it, and the card is the right shape for what it holds.
- Labels in the interface stay **English**; comments and docs stay English.
- Python 3.9: no `X | Y` unions, no `match`.
- Branch `feat/tunnel-console`, off `main` at `866988a`. Commit per task, in the history's style.

## Decisions taken for the operator

They said "leg los", so these were mine. Each is reversible and each is a sentence a reviewer can disagree with.

1. **The shell range stays a file act** (above). The console's server strip says *"no shell port range configured — add `shell_port_first`/`shell_port_last` to `c2.tunnel_server` and restart; it opens a root shell on the implant host"* and offers no control for it.
2. **A created tunnel server comes back serving**, the way a console listener does, and for the same reason: it was serving when the server stopped.
3. **The endpoint table plus one detail card**, not a list of cards. Five connected endpoints are five cards of about forty lines each today; the table is what makes them scannable, and the card is what makes one of them usable.
4. **`listenerHealth` is reused** rather than copied. The tunnel's `status()` speaks the same four states (`running`, `stopped`, `died`, `unmanaged`) and the same "did not answer" detail, because both supervisors were built on `listeners/child.py`. A second copy of that mapping would be a second thing to keep in step.
5. **The server strip is not a row in the endpoint table.** It is one object with a different shape, and a table row for it would have to be mostly empty.
6. **`/api/server/tunnel` gets the one-second cache** the listeners' route has. It re-asks the child's control socket on every request today, which is survivable at one request per panel open and not at one every two seconds.

## Review Focus

1. **A tunnel server created on a port that is already taken** — created, not started, and the bind failure reported. → Task 2.
2. **A `tunnel-server.json` an older version wrote, or a hand edit broke** — a logged warning and a server that starts, never a server that refuses to boot. → Task 1.
3. **The shipped default: no shell range.** The console must say what is missing and where it goes, must not offer a control that cannot work, and must not claim recording is on. → Task 3.
4. **Stopping the server with endpoints connected** — the count is said before it acts, and afterwards the endpoint rows say what happened to them. → Task 3.
5. **The console open while the operator selects, deselects and re-selects an agent** — `#content` comes back as `renderAgentView` left it. → Task 3.

---

### Task 1: The operator's own tunnel server, stored and restored

**Files:**
- Modify: `software/c2/server.py` — beside `load_stored_listeners`/`save_stored_listeners` (`:630-760`), and `_build_tunnel_supervisor` (`:14815-14850`), and `main()`'s boot pass (`:15044`) and `finally` (`:15125`)
- Test: Create `software/tests/test_tunnel_console.py`

**Interfaces:**
- Produces:
  ```python
  TUNNEL_STORE_FILE = "tunnel-server.json"
  tunnel_origin = {}                 # "yaml" | "console", by whose block is live
  tunnel_boot_failure = {}           # {"detail": str} or empty
  def load_stored_tunnel(data_dir) -> dict      # {} when absent; never raises
  def save_stored_tunnel(data_dir, block) -> None   # 0o600, os.replace
  def tunnel_block_from(config, stored) -> Optional[dict]
      # the validated block the deployment should run, or None
  def start_stored_tunnel(supervisor, stored) -> Optional[str]
      # starts it when the store says it was serving; the refusal, or None
  ```
  `_build_tunnel_supervisor(args, parser, data_dir)` — third parameter added; returns a `TunnelSupervisor` when **either** half has a block.

- [ ] **Step 1: Write the failing store tests**

```python
class TestTheTunnelStore(unittest.TestCase):
    def test_what_is_saved_comes_back(self)
    def test_nothing_saved_is_an_empty_block(self)
    def test_the_file_is_owner_only(self)                      # 0o600
    def test_a_corrupt_file_is_a_warning_and_no_block(self)
    def test_a_file_that_is_not_an_object_is_a_warning(self)
```

- [ ] **Step 2: Write the failing precedence and validation tests**

```python
class TestWhichBlockIsLive(unittest.TestCase):
    def test_the_yaml_block_wins_when_both_exist(self)
        # the deployment's own choice is not overridden by a file this
        # software wrote; the console says so rather than silently losing
    def test_the_store_is_used_when_the_yaml_has_none(self)
    def test_a_disabled_yaml_block_does_not_count_as_configured(self)
        # `tunnel_server_config` answers None for a falsey `enabled`, and
        # the shipped file ships `enabled: false` -- so the commonest
        # deployment has a block and no tunnel server, and the store must
        # be free to supply one there. This is the difference between
        # "the file mentions it" and "the file configures it".
    def test_origin_says_which_half_is_live(self)              # yaml | console
    def test_a_stored_block_the_validator_refuses_is_dropped_with_a_warning(self)
    def test_a_broken_yaml_block_is_still_fatal(self)
    def test_a_stored_block_may_not_carry_a_shell_range(self)
        # the console cannot write one, so a hand-edited store that
        # carries one is refused by name rather than opening a root shell
```

- [ ] **Step 3: Write the failing boot tests**

```python
class TestTheTunnelComesBackServing(unittest.TestCase):
    def test_a_stored_server_marked_enabled_is_started(self)
    def test_one_not_marked_enabled_is_left_alone(self)
    def test_a_yaml_block_is_not_started_at_boot(self)          # today's behaviour
    def test_a_port_taken_at_boot_is_reported_and_not_fatal(self)
    def test_the_refusal_reaches_the_event_log(self)
```

- [ ] **Step 4: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_tunnel_console -v`
Expected: FAIL with `AttributeError` on the new names.

- [ ] **Step 5: Implement the store and the precedence**

`load_stored_tunnel` / `save_stored_tunnel` follow `load_stored_listeners` / `save_stored_listeners` exactly — `0o600` through a temporary file and `os.replace`, every unreadable shape a warning naming the file and an empty result. `tunnel_block_from` runs the real `tunnel_server_config` over whichever half is live, refuses a stored block carrying `shell_port_first`, `shell_port_last` or `shell_transcript_dir`, and sets `tunnel_origin["origin"]`.

- [ ] **Step 6: Implement the boot pass and widen the teardown**

`start_stored_tunnel` mirrors `start_stored_listeners`: starts when the stored block says `enabled`, collects the refusal rather than raising, records it in `tunnel_boot_failure` and `_log_event("STARTUP", ...)`. `main()` calls it beside the listeners' pass. `app.raccoon_tunnel_supervisor` is published the way `app.raccoon_supervisor` is, and the `finally` reads it — a console-created supervisor would otherwise be invisible to the teardown that commit `866988a` fixed for the listeners.

- [ ] **Step 7: Run the tests**

Run: `python3 -m unittest software.tests.test_tunnel_console software.tests.test_tunnel_gui -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 8: Commit**

```bash
git add software/c2/server.py software/tests/test_tunnel_console.py
git commit -m "feat(c2): the operator's own tunnel server lives in the data dir and comes back serving"
```

---

### Task 2: The routes that create, remove and describe it

**Files:**
- Modify: `software/c2/server.py` — the tunnel block (`:2683-2874`)
- Test: `software/tests/test_tunnel_console.py`; the moved fence in `software/tests/test_tunnel_gui.py:1288`

**Interfaces:**
- Produces: `GET /api/server/tunnel` gains `origin`, `stored`, `boot_failure` and a one-second cache; `POST /api/server/tunnel` (create, optional `start`); `DELETE /api/server/tunnel`; the rewritten `_TUNNEL_UNCONFIGURED`.

- [ ] **Step 1: Write the failing route tests**

```python
def test_a_created_server_appears_and_is_stored(self)
def test_create_and_start_starts_it(self)
def test_create_and_start_on_a_taken_port_keeps_the_block(self)      # Focus 1
def test_the_validators_sentence_comes_back_unchanged(self)          # a bad port
def test_a_shell_range_in_the_request_is_refused_by_name(self)
def test_a_reversed_socks_range_is_refused(self)
def test_creating_one_while_the_yaml_configures_one_is_refused(self)
def test_delete_while_running_is_refused(self)
def test_delete_after_stop_takes_it_from_the_file(self)
def test_a_yaml_block_cannot_be_deleted_from_the_console(self)
def test_the_answer_carries_origin_and_the_boot_failure(self)
def test_two_reads_in_a_second_ask_the_child_once(self)
def test_the_empty_state_points_at_the_console_not_the_yaml(self)
def test_every_new_route_is_operator_socket_only(self)
def test_no_secret_is_in_any_answer(self)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_tunnel_console -v`
Expected: FAIL with 404/405 on the new routes.

- [ ] **Step 3: Implement the routes**

`POST` validates through `tunnel_block_from` over the request's block, refuses a YAML-configured deployment with a sentence naming the file, saves, publishes the supervisor on the app when it had to build one, and starts it when asked — a start that fails leaves the block created and answers `start_refused`, as the listeners' create does. `DELETE` refuses while running and refuses a YAML block. `api_tunnel` enriches and caches.

- [ ] **Step 4: Rewrite the empty state**

One sentence, pointing at *New tunnel server* first and naming `configs/raccoon.yaml` as the other half — the shape `_NOTHING_CONFIGURED` was given on 2026-12-02 (`server.py:2211-2226`). The three places that printed it go to one: the server strip. `test_tunnel_gui.py:1288` moves with the wording.

- [ ] **Step 5: Run the tests**

Run: `python3 -m unittest software.tests.test_tunnel_console software.tests.test_tunnel_gui software.tests.test_operator_shell -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 6: Commit**

```bash
git add software/c2/server.py software/tests/test_tunnel_console.py software/tests/test_tunnel_gui.py
git commit -m "feat(c2): create, describe and remove a tunnel server over the operator socket"
```

---

### Task 3: The console

**Files:**
- Modify: `software/c2/server.py` — `_OPERATOR_HTML`: the style block, the markup after `#listener-view`, and `showTunnel`/`drawTunnel` (`:12624-12961`)
- Test: `software/tests/test_tunnel_console.py`; move the fences listed in Step 5

**Interfaces:**
- Consumes: the enriched answer from Task 2.
- Produces: `#tunnel-view`, `showTunnelConsole(identity)`, `hideTunnelConsole()`, `tunnelConsoleOpen()`, `drawTunnelServer(server)`, `drawTunnelRows(rows)`, `tunnelRowHtml(row, selected)`, `tunnelSelect(identity)`, `tunnelCard(row)` (the existing card body, moved), `tunnelAction(action)`, `tunnelEndpointAction(action)`.

- [ ] **Step 1: Write the failing structure and behaviour fences**

```python
def test_the_console_is_under_main_and_outside_content(self)         # Focus 5
def test_content_toolbar_is_still_the_first_toolbar_under_content(self)
def test_the_console_needs_no_selected_agent(self)
def test_the_console_touches_content_only_through_display(self)
def test_the_header_button_opens_the_console(self)
def test_the_old_overlay_is_gone(self)                 # drawTunnel is not a function
def test_every_field_the_row_builder_reads_is_in_the_answer(self)
def test_the_server_strip_says_what_is_missing_without_offering_it(self)   # Focus 3
def test_the_strip_does_not_claim_recording_when_there_is_no_range(self)
def test_stopping_the_server_still_says_how_many_it_drops(self)      # Focus 4
def test_a_pending_endpoint_still_shows_the_expected_time(self)
def test_no_icon_only_control_is_nameless(self)
def test_no_emoji_returns_to_the_page(self)
def test_no_markup_carries_an_unevaluated_template(self)
```

- [ ] **Step 2: Write the failing node fences for the row builder**

Run in node the way `test_listener_console.py`'s `_ROW_FUNCTIONS` harness does:

```python
def test_a_connected_row_draws_its_identity_and_ports(self)
def test_a_disconnected_row_keeps_its_row(self)
def test_an_unlinked_row_offers_no_control_and_says_why(self)
def test_a_hostile_hostname_stays_text(self)
def test_the_selected_row_is_marked(self)
```

- [ ] **Step 3: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_tunnel_console -v`
Expected: FAIL.

- [ ] **Step 4: Build the view**

`#tunnel-view` as a sibling of `#content` under `.main`, hidden by default, following `#listener-view` exactly: its own header with the `Terminal | Tunnel` switcher, then the **server strip** (state, health dot, bind address, SOCKS range, crypto path, uptime, relay sessions, origin, and what is missing), then the toolbar — *New tunnel server*, *Start*, *Stop*, *Remove*, *Start endpoint*, *Stop endpoint* — then the endpoint table, then the selected endpoint's card. The card body is `tunnelCard(row)`, which is today's two-column `.pcard` content moved unchanged: the SOCKS credential, the shell block, the three attach commands, the refusals.

Endpoint table columns, each backed by a field the answer carries: identity, state, host/user, SOCKS port, shell port, in/out, sessions, fleet agent, pending.

- [ ] **Step 5: Move the fences the overlay owned**

`test_tunnel_gui.py`'s `TestTheTunnelPanel.setUpClass` slices on five literals that all disappear (`function showTunnel()`, `const kv =`, `let html = head`, `rows.forEach(row`, `panel.innerHTML = html;`); re-anchor them on the console's own markers and keep every assertion that still holds — the card's column order, the shell column's exclusivity, the three command boxes, the `esc()` sweep, the recording condition, the five-rows-five-cards count becomes five-rows-five-table-rows. `test_the_endpoint_rows_are_cards_and_no_longer_loot_items` loses its `panel-wide` and `loot-item` clauses; `test_operator_look.py:287-324` loses its last `.loot-item button:not([class])` wearer, so that CSS rule and its fence go together, as the comment there already says they should.

- [ ] **Step 6: Run the page suites**

Run: `python3 -m unittest software.tests.test_tunnel_console software.tests.test_tunnel_gui software.tests.test_operator_look software.tests.test_listener_console -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 7: Commit**

```bash
git add software/c2/server.py software/tests/test_tunnel_console.py software/tests/test_tunnel_gui.py software/tests/test_operator_look.py
git commit -m "feat(c2): the tunnel becomes a console beside the terminal"
```

---

### Task 4: Two fields and a tunnel server exists

**Files:**
- Modify: `software/c2/server.py` — `_OPERATOR_HTML`
- Test: `software/tests/test_tunnel_console.py`

**Interfaces:**
- Produces: `showTunnelNew()`, `tunnelNewChanged()`, `tunnelCreate(startIt)`.

- [ ] **Step 1: Write the failing form fences**

```python
def test_the_form_asks_for_a_port_and_nothing_else_outside_the_fold(self)
def test_the_socks_range_is_proposed_and_editable(self)
def test_the_form_says_the_shell_range_is_a_file_act(self)
def test_the_form_offers_no_shell_range_field(self)
def test_create_and_create_and_start_are_two_buttons(self)
def test_a_refusal_is_shown_verbatim_in_the_form(self)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_tunnel_console -v`
Expected: FAIL.

- [ ] **Step 3: Build the form**

A `.loot-overlay` over the console, in the `.lc-new` vocabulary the listeners' form already has. Outside the fold: **Bind port** (default 8446). Inside: bind host, SOCKS first/last (19050–19099), keepalive. A note, always visible, saying the shell port range and the transcript directory are not set from here, what they are, and where they go. Two buttons.

- [ ] **Step 4: Run the tests and commit**

Run: `python3 -m unittest software.tests.test_tunnel_console -v 2>&1 | tail -3`

```bash
git add software/c2/server.py software/tests/test_tunnel_console.py
git commit -m "feat(c2): a tunnel server from the console, without the root shell"
```

---

### Task 5: The header, and one poll for both consoles

**Files:**
- Modify: `software/c2/server.py` — the header markup (`:7220-7232`), `startListenerPoll` (`:11109-11140`), `refreshListeners`
- Test: `software/tests/test_tunnel_console.py`

**Interfaces:**
- Produces: `tunnelDrawPill(server, rows)`, and `refreshTunnel()` joined to the existing timer.

- [ ] **Step 1: Write the failing fences**

```python
def test_one_pill_says_the_tunnel_state_and_the_endpoint_count(self)
def test_the_pill_carries_the_reason_in_a_title(self)
def test_clicking_the_pill_opens_the_console(self)
def test_there_is_no_pill_when_nothing_is_configured(self)
def test_the_two_consoles_share_one_timer(self)
def test_the_poll_stops_while_the_tab_is_hidden(self)
def test_the_pill_uses_the_tables_own_health(self)       # listenerHealth, not a copy
```

- [ ] **Step 2: Run them, implement, run again**

One pill left of the listener pills: the plug icon, the health dot, `:<port>`, and `N endpoints`. `startListenerPoll` becomes the one timer both consoles ride, at the rates it already has; `refreshTunnel` is called beside `refreshListeners`.

- [ ] **Step 3: Commit**

```bash
git add software/c2/server.py software/tests/test_tunnel_console.py
git commit -m "feat(c2): the header says whether the tunnel is up, and both consoles share one poll"
```

---

### Task 6: The documentation and the figures

**Files:**
- Modify: `docs/TUNNEL.md`, `docs/C2_DEMO.md`, `README.md`, `tools/storyboards/c2_tour.json`
- Test: `software/tests/test_docs.py`

- [ ] **Step 1: Write the failing documentation fences**

```python
def test_the_guide_describes_the_console_and_the_store(self)
def test_the_guide_still_promises_not_to_write_the_shell_range(self)
def test_the_guide_says_a_console_server_comes_back_serving(self)
def test_the_demo_shows_the_tunnel_console(self)
def test_the_badge_counts_the_figures_that_exist(self)
```

- [ ] **Step 2: Write the prose**

`docs/TUNNEL.md`: *Configuring it* gains the store as the second source and keeps `:536-539`'s promise word for word; *The two objects* gains the console's shape; *Running it* names *New tunnel server*. `docs/C2_DEMO.md` gains a section with both figures beside the listener console's. The README's badge count and section count move with them.

- [ ] **Step 3: Add two storyboard frames and shoot**

`27_tunnel_console` (the console with the server up and an endpoint selected) and `28_tunnel_new` (the create form). `tools/demo_env.py` must bring a tunnel server up for them — check whether `--with-listeners` already does and add the switch if not. Replace `36_tunnel_panel.png` where `docs/TUNNEL.md:300` embeds it.

Run: `tools/capture_figures.sh stills`

- [ ] **Step 4: Look at every new and changed still before copying it in**

A figure showing an empty table or a half-drawn dialog is one to re-shoot, not to commit.

- [ ] **Step 5: Re-render the tour GIF, copy the stills in, run the docs suite, commit**

```bash
git add docs tools README.md software/tests/test_docs.py
git commit -m "docs: the tunnel console, its store, and the figures that show it"
```

---

### Task 7: The whole suite, a fresh reviewer, and the branch

- [ ] **Step 1: Run everything**

Run: `python3 -m unittest discover -s software/tests -t .`
Expected: OK. The load-sensitive family — `test_beacon_kill_command`, two in `test_tunnel_stager`, `test_agent_safety`'s linear-lookback timing, the gsocket spawn tests — passes in isolation; re-run any failure alone before calling it one.

- [ ] **Step 2: Live probe**

Bring a stack up, create a tunnel server from the console, start it, connect an endpoint, read the card, stop the server, and confirm the count was said and the rows say what happened. Then `pkill` the server and confirm the tunnel child does not outlive it.

- [ ] **Step 3: Whole-branch review by a fresh reviewer on the most capable model**

With this plan, its Decisions section, its Review Focus verbatim, and the ledger's rulings.

- [ ] **Step 4: Re-grade, one fix pass, each fix RED→GREEN, green suite**

- [ ] **Step 5: Finish the branch**

Use superpowers:finishing-a-development-branch. The operator authorised a merge and push to `main` for the previous round and has not for this one, so the menu is presented rather than assumed.
