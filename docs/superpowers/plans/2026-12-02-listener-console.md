# Listener Console Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the operator a console that shows every way a beacon can reach this server, lets them create and control listeners from two fields, and adds HTTPS as a real fourth transport that is indistinguishable from the team server.

**Architecture:** A new stdlib-only listener process (`listeners/https.py`) joins the three that exist, registered in the one transport table the system has. The team server grows the ability to be *given* a listener at runtime: the supervisor gains `add`/`remove`, the operator's own listeners live in `data_dir/listeners.json`, and they are validated by the same `load_listeners` call the YAML goes through. The operator page grows a full-area console beside the terminal — a sibling of `#content`, following the operator shell, because `renderAgentView` owns `#content` — plus one health pill per listener in the header.

**Tech Stack:** Python 3 standard library only inside `software/c2/listeners/`; Flask on the server side as today; vanilla JS and the page's own SVG sprite in `_OPERATOR_HTML`; `unittest`.

**Spec:** `docs/superpowers/specs/2026-12-02-listener-console-design.md`

## Global Constraints

- `software/c2/listeners/` is **standard library only** and may not import `beacon.py` or `server.py`. Enforced by AST over every module in the package: `software/tests/test_listeners.py:4031`.
- **No new dependency**, no CDN, no asset outside this repository.
- **No secret on a command line, ever.** Secrets reach a child through the environment (`supervisor.py:217-218`). `server_header` is not a secret.
- **A listener holds no key.** No `cryptography`, no `ServerCrypto`, no `AESGCM`, no `decode_key` in `https.py`.
- The cover answer is exactly `{"status":"ok","version":"2.1.0"}` with a trailing newline, 34 bytes, status `200`, `Content-Type: application/json`, keys sorted, separators `(",", ":")`.
- Labels in the interface stay **English**. Comments and docs stay English.
- `#content .toolbar` must remain the first `.toolbar` under `#content`: `agent.js` mounts there and compares `parentNode ===`.
- A disabled config entry is validated exactly as strictly as an enabled one (`registry.py:20-22`).
- Every refusal is a `ValueError` naming the listener, the offending value, and the consequence — the registry's house style.
- Branch: `feat/listener-console`, created off `feat/operator-shell-glass-look` at `f524aaf`. Commit per task, in the history's style.

## Review Focus

Five things the spec implies, that no task's happy path exercises, and that would bite a real operator. Each one's test is added to the task that owns the code.

1. **A listener on a port that is already taken.** `create and start` must leave the entry created and report the bind failure, not half-create. → Task 5.
2. **Two console listeners, one port, one wildcard.** `0.0.0.0:8443` and `10.0.0.1:8443` collide by the registry's rule; the console must refuse the second with that sentence. → Task 5.
3. **A `listeners.json` written by an older version, or by hand, with a key the transport does not take.** Must be a logged warning and a server that starts, never a server that refuses to boot. → Task 4.
4. **The console open while the operator selects, deselects and re-selects an agent.** `#content` must come back exactly as `renderAgentView` left it, and `agent.js` must still mount. → Task 6.
5. **A beacon POST whose body is a JSON array, or a 2 MB body, or a payload field holding a 40-character string that is not ciphertext.** The listener must answer the cover answer and stay up. → Task 1.

---

### Task 1: The HTTPS listener speaks the beacon's language

**Files:**
- Create: `software/c2/listeners/https.py`
- Modify: `software/c2/listeners/registry.py` (`_TRANSPORTS` at `:37-41`, `_check_settings` at `:229-243`)
- Modify: `software/c2/listeners/__main__.py:154` (the socket-kind line)
- Test: `software/tests/test_listeners.py` (new class `TestTheHttpsListener`, after `TestTheSmbListener`)

**Interfaces:**
- Consumes: `relay(payload, *, url, timeout)` and `_PAYLOAD_FIELDS` from `.relay`.
- Produces:
  ```python
  class HttpsListener:
      def __init__(self, bind_host: str, bind_port: int, *, relay_url: str,
                   cert_file: str = "", key_file: str = "",
                   server_header: str = "", max_body_bytes: str = "",
                   sock=None) -> None
      def start(self) -> None            # returns immediately, serves on a thread
      def shutdown(self) -> None         # idempotent, safe before start
      address: tuple                     # (host, port) from the bound socket
      relay_url: str
      def counters(self) -> dict         # requests_seen, exchanges_completed,
                                         # cover_answers_sent
  ```
  `_TRANSPORTS["https"] = (HttpsListener, (), ("cert_file", "key_file", "server_header", "max_body_bytes"))`
  Module constant `_DECOY_FIELDS` — a copy of `server.py:112-124`'s pool.

- [ ] **Step 1: Write the failing wire test**

In `TestTheHttpsListener`, using the real `ServerCrypto` the way `TestTheUdpListener` does (a stub relay target that decrypts and answers):

```python
def test_a_beacon_shaped_post_comes_back_decryptable(self):
    # payload under a random one of the fourteen names, on a random path,
    # with decoys around it
    answer = self._post(path="/x/y?_t=1", body=self._envelope({"action": "beacon"}))
    self.assertEqual(answer.status, 200)
    self.assertEqual(self._decrypt_answer(answer), {"tasks": []})

def test_the_answer_carries_the_payload_in_the_servers_shape(self):
    body = json.loads(self._post(...).read())
    carriers = [k for k in body if k in relay._PAYLOAD_FIELDS]
    self.assertEqual(len(carriers), 1)
    self.assertGreaterEqual(len(body) - 1, 3)   # three to seven decoys
    self.assertLessEqual(len(body) - 1, 7)
    self.assertEqual(list(body), sorted(body))
```

- [ ] **Step 2: Write the failing cover-answer test**

```python
_COVER = b'{"status":"ok","version":"2.1.0"}\n'

def test_everything_that_is_not_a_check_in_gets_the_cover_answer(self):
    for method, path, body in [
            ("GET", "/", None), ("GET", "/a" * 500, None),
            ("POST", "/", b"not json"), ("POST", "/", b"[]"),
            ("POST", "/", b'{"cpu_pct": 12}'),
            ("POST", "/", json.dumps({"session_token": "x" * 40}).encode()),
            ("OPTIONS", "/", None), ("DELETE", "/api/agents", None)]:
        with self.subTest(method=method, path=path[:20]):
            r = self._raw(method, path, body)
            self.assertEqual(r.status, 200)
            self.assertEqual(r.read(), self._COVER)
            self.assertEqual(r.headers["Content-Type"], "application/json")
            self.assertEqual(r.headers["Content-Length"], "34")

def test_a_body_over_the_cap_is_refused_and_the_listener_stays_up(self):
    self._raw("POST", "/", b"x" * (2 * 1024 * 1024))
    self.assertEqual(self._raw("GET", "/").read(), self._COVER)   # still serving
```

- [ ] **Step 3: Write the failing banner, version and TLS tests**

```python
def test_the_server_header_is_the_configured_banner(self)      # verbatim
def test_no_server_header_when_none_is_configured(self)
def test_it_serves_http_1_1(self)                              # r.version == 11
def test_a_certificate_pair_serves_tls(self)                   # minted in the test
def test_half_a_pair_is_refused_by_the_registry(self)          # names the missing one
def test_the_listener_holds_no_key(self)                       # the siblings' fence
```

- [ ] **Step 4: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listeners.TestTheHttpsListener -v`
Expected: FAIL / ERROR with `KeyError: 'https'` or `ImportError`.

- [ ] **Step 5: Implement `HttpsListener` in `software/c2/listeners/https.py`**

`ThreadingHTTPServer` + a `BaseHTTPRequestHandler` subclass, modelled on `smb.py`'s shape: `__init__` binds or adopts `sock`, sets `self.address`; `start()` spawns the daemon thread; `shutdown()` guards on a `_serving` event the way `smb.py:162-169` does and is safe before `start`. Set `protocol_version = "HTTP/1.1"`, override `version_string()` to return the configured banner (and suppress the header when empty), and override `log_message` to the module logger at debug so nothing reaches stderr. One handler path: read at most `max_body_bytes`, parse JSON, find the payload the way `ServerCrypto.unwrap` does (the fourteen names in order, then any string longer than 32), `relay(...)`, and answer. Anything else, and any failure, writes the cover answer through one `_cover()` helper so there is a single place the bytes come from. Caps: a stated default `max_body_bytes` and a bounded thread count, both class attributes.

- [ ] **Step 6: Register the transport and its settings rule**

In `registry.py`: add the `_TRANSPORTS` entry; in `_check_settings`, after the generic loops, a transport clause for `https` refusing `cert_file` without `key_file` (and the reverse) and a `max_body_bytes` that is not a positive integer in a string. House style for both messages.

- [ ] **Step 7: Make socket activation know four transports**

Replace `__main__.py:154`'s ternary with a module table `_SOCKET_KIND = {"smb": socket.SOCK_STREAM, "https": socket.SOCK_STREAM, "quic": socket.SOCK_DGRAM, "dns": socket.SOCK_DGRAM}`, keyed by `args.transport`, keeping the refusal text's shape and the kind it wanted in the sentence. Add the test that a stream descriptor is accepted for `https` and a datagram one refused.

- [ ] **Step 8: Run the whole listener suite**

Run: `python3 -m unittest software.tests.test_listeners -v 2>&1 | tail -5`
Expected: OK. `test_no_listener_module_imports_the_beacon_or_the_server` now covers ten modules; if it hardcodes nine, extend its list in the same step.

- [ ] **Step 9: Hold the decoy copy**

In `TestThePayloadFieldsAgree`, add `test_the_decoy_pool_matches_the_servers` comparing `https._DECOY_FIELDS` with `server.py`'s pool, with the same reasoning comment the payload-field copies carry.

- [ ] **Step 10: Commit**

```bash
git add software/c2/listeners/https.py software/c2/listeners/registry.py software/c2/listeners/__main__.py software/tests/test_listeners.py
git commit -m "feat(listeners): HTTPS as a fourth transport, indistinguishable from the server it fronts"
```

---

### Task 2: The transport joins the inventory

Thirteen existing fences key on `transport_names()`. Adding a key to `_TRANSPORTS` in Task 1 turns five of them red; this task is what makes them green, and they are its test.

**Files:**
- Modify: `software/c2/docker-compose.yml` (a `raccoon-listener-https` service beside its three siblings)
- Create: `services/raccoon-listener-https.socket`, `services/raccoon-listener-https.service`
- Modify: `tools/listener_lab.py` (`_BEACON_CONFIGS`, `_RELAY_SHAPE` at `:87-104`)
- Modify: `configs/raccoon.yaml` (a commented `enabled: false` example in `c2.listeners`)
- Modify: `docs/LISTENERS.md` (the transport table and a `### https` section)
- Test: the existing fences at `test_listeners.py:2314`, `:3736`, `:3897`, `:2124`, `test_c2_hardening.py:2455`, `test_docs.py:791`

**Interfaces:**
- Consumes: the transport name `https` and its settings from Task 1.

- [ ] **Step 1: Run the five fences to see them fail**

Run: `python3 -m unittest software.tests.test_listeners.TestTheListenerContainers software.tests.test_listeners.TestTheListenerUnits software.tests.test_listeners.TestTheListenerRegistry software.tests.test_docs 2>&1 | tail -6`
Expected: FAIL naming the missing compose service, the missing units, and the lab mismatch.

- [ ] **Step 2: Add the compose service**

Copy the posture of `raccoon-listener-smb` exactly: own image from `software/c2/listeners/Dockerfile`, `profiles:` gated, `network_mode` off host, published-not-bound port, `cap_drop: [ALL]`, `security_opt: no-new-privileges`, non-root `user:`, `extra_hosts` host-gateway, and **no key in `environment`**. Its command carries `--transport https` and `--setting` pairs, never a secret.

- [ ] **Step 3: Add the two systemd units**

`raccoon-listener-https.socket` declares the privileged port (443) so the service needs no capability; `.service` has `Requires=`/`After=` the socket, an unprivileged `User=`, `ExecStart=` running `-m software.c2.listeners` with no secret in argv, and `UMask=0077`. Model both on `raccoon-listener-smb.*`.

- [ ] **Step 4: Teach the lab the transport**

`available_transports()` is `set(transport_names()) & set(_BEACON_CONFIGS)` and a fence asserts it equals `transport_names()`. Add an `https` beacon config (the beacon's own HTTPS fallback shape, pointing at the listener's socket) and its relay shape.

- [ ] **Step 5: Add the shipped example and the guide section**

`configs/raccoon.yaml`: one `https` entry, `enabled: false`, with the two-blocks warning the file already carries and its settings commented. `docs/LISTENERS.md`: the transport in the table at `:47-54`, and a `### https` section covering the cover answer, the banner, TLS from files, and the relay-verification limit (constraint 17 in the spec) beside the existing note at `:302`.

- [ ] **Step 6: Run the fences and the hardening suite**

Run: `python3 -m unittest software.tests.test_listeners software.tests.test_docs software.tests.test_c2_hardening 2>&1 | tail -5`
Expected: OK.

- [ ] **Step 7: Commit**

```bash
git add software/c2/docker-compose.yml services/raccoon-listener-https.socket services/raccoon-listener-https.service tools/listener_lab.py configs/raccoon.yaml docs/LISTENERS.md
git commit -m "feat(listeners): the fourth transport joins the inventory, the lab and the guide"
```

---

### Task 3: The supervisor can be given and relieved of a listener

**Files:**
- Modify: `software/c2/listeners/supervisor.py` (`__init__` at `:66-79`, the four verbs at `:83-129`, `_Child.spawn` at `:204-225`)
- Test: `software/tests/test_listeners.py` (`TestTheSupervisor`)

**Interfaces:**
- Produces:
  ```python
  Supervisor(specs, *, managed=True, listener_token=None,
             server_header=None, python=None, cwd=None)
  def add(self, spec: ListenerSpec) -> dict     # the status row; refuses a duplicate name
  def remove(self, name: str) -> None           # refuses while the child is alive
  ```
  `spawn` adds `--setting server_header=<banner>` for an `https` spec that carries none.

- [ ] **Step 1: Write the failing tests**

```python
def test_a_listener_can_be_given_at_runtime(self)        # add then start, real child
def test_a_duplicate_name_is_refused_by_add(self)        # SupervisorError names it
def test_a_running_listener_cannot_be_removed(self)      # refusal says stop it first
def test_remove_takes_the_spec_away(self)                # gone from status()
def test_neither_verb_works_unmanaged(self)              # _require_managed's reason
def test_the_banner_reaches_an_https_child_as_a_setting(self)   # /proc cmdline or argv capture
def test_a_hand_set_banner_is_not_overridden(self)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listeners.TestTheSupervisor -v`
Expected: FAIL with `AttributeError: 'Supervisor' object has no attribute 'add'`.

- [ ] **Step 3: Implement `add`, `remove` and the banner injection**

Both verbs take `self._lock`, reuse `_require_managed`, and raise `SupervisorError` in the module's voice. `add` refuses a name already in `self.specs`; `remove` refuses while `self._children.get(name)` is alive and otherwise pops both dicts. In `spawn`, after the settings loop, append `--setting server_header=…` when `spec.transport == "https"` and `"server_header" not in spec.settings` and the supervisor has one.

- [ ] **Step 4: Run the suite**

Run: `python3 -m unittest software.tests.test_listeners -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 5: Commit**

```bash
git add software/c2/listeners/supervisor.py software/tests/test_listeners.py
git commit -m "feat(listeners): a supervisor can be given a listener and relieved of one"
```

---

### Task 4: The server stores, validates and restores the operator's listeners

**Files:**
- Modify: `software/c2/server.py` — `_build_supervisor` at `:13342-13388`, `main()` around `:13571` (after `data_dir` exists), and a new block of module-level helpers beside `_save_state` at `:577-595`
- Test: Create `software/tests/test_listener_console.py`

**Interfaces:**
- Produces:
  ```python
  LISTENER_STORE_FILE = "listeners.json"
  def load_stored_listeners(data_dir: Path) -> list          # entries, never raises
  def save_stored_listeners(data_dir: Path, entries: list) -> None   # 0o600, os.replace
  def refuse_dns_without_token(specs, listener_token) -> Optional[str]
      # the sentence main() used, or None
  def specs_from(config: Optional[dict], stored: list) -> list
      # one load_listeners call over the YAML's entries plus the stored ones
  ```
  `_build_supervisor(args, parser, data_dir)` — third parameter added; returns a `Supervisor` whenever there is anything to manage, `None` only when neither source has an entry.

- [ ] **Step 1: Write the failing store tests**

```python
class TestTheListenerStore(unittest.TestCase):
    def test_what_is_saved_comes_back(self)
    def test_the_file_is_owner_only(self)                  # 0o600
    def test_a_corrupt_file_is_a_warning_and_an_empty_list(self)
    def test_an_entry_with_an_unknown_setting_does_not_stop_the_server(self)
    def test_the_yaml_and_the_store_are_validated_together(self)
        # a stored name duplicating a YAML name is refused by load_listeners
    def test_a_stored_collision_names_both_listeners(self)
```

- [ ] **Step 2: Write the failing boot tests**

```python
class TestComingBackAfterARestart(unittest.TestCase):
    def test_a_stored_listener_marked_enabled_is_started(self)
    def test_a_yaml_listener_marked_enabled_is_not(self)       # today's behaviour, kept
    def test_a_port_taken_at_boot_leaves_the_server_running(self)
    def test_that_failure_is_in_the_startup_log_with_its_reason(self)
    def test_the_row_shows_died_with_the_bind_error(self)
```

- [ ] **Step 3: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listener_console -v`
Expected: FAIL with `ImportError` / `AttributeError` on the new names.

- [ ] **Step 4: Implement the store and the shared refusal**

`load_stored_listeners` reads the JSON, warns and returns `[]` on anything unreadable or not a list. `save_stored_listeners` writes through `tempfile.mkstemp` in the same directory, `0o600`, then `os.replace` — the shape `_save_sequence_floors` already uses at `:291-315`. `refuse_dns_without_token` holds the sentence that is currently inline in `_build_supervisor`, and `_build_supervisor` calls it instead of carrying it.

- [ ] **Step 5: Implement `specs_from` and the boot pass**

`specs_from` builds `{"c2": {"listeners": yaml_entries + stored_entries}}` and returns `load_listeners(...)` over the whole list, so every cross-entry rule applies across both sources. In `main()`, after `data_dir` is created and before serving: build the supervisor with the store, then start each stored spec whose entry says `enabled: true`, catching `SupervisorError` per listener into `_log_event("STARTUP", …)` and the server log, and continuing.

- [ ] **Step 6: Run the tests**

Run: `python3 -m unittest software.tests.test_listener_console software.tests.test_listeners -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 7: Commit**

```bash
git add software/c2/server.py software/tests/test_listener_console.py
git commit -m "feat(c2): the operator's own listeners live in the data dir and come back serving"
```

---

### Task 5: The routes that create, remove and describe

**Files:**
- Modify: `software/c2/server.py` — the listener block at `:1891-2030` (`api_listeners`, `api_listener_action`), and `tools/demo_env.py`'s supervisor stand-in
- Test: `software/tests/test_listener_console.py`, and the moved fence in `software/tests/test_listeners.py:3399`

**Interfaces:**
- Produces: `GET /api/server/listeners` rows gain `settings`, `relay_url`, `origin` (`"yaml"` | `"console"` | `"launch flag"`) and row zero for the built-in socket; `POST /api/server/listeners`; `DELETE /api/server/listeners/<name>`; `POST /api/server/listeners/certificate`.

- [ ] **Step 1: Write the failing route tests**

```python
def test_a_created_listener_appears_and_is_stored(self)
def test_the_validators_sentence_comes_back_unchanged(self)      # duplicate name
def test_a_wildcard_colliding_with_a_specific_bind_is_refused(self)   # Review Focus 2
def test_create_and_start_on_a_taken_port_keeps_the_entry(self)       # Review Focus 1
def test_a_dns_listener_is_refused_without_the_token(self)
def test_delete_while_running_is_409(self)
def test_delete_after_stop_takes_it_from_the_file(self)
def test_the_rows_carry_settings_relay_url_and_origin(self)
def test_row_zero_is_the_servers_own_socket_and_cannot_be_controlled(self)
def test_the_certificate_route_answers_paths_and_never_key_material(self)
def test_a_create_works_on_a_server_started_without_a_config(self)
def test_every_route_is_operator_socket_only(self)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listener_console -v`
Expected: FAIL with 404 / 405 on the new routes.

- [ ] **Step 3: Implement the routes**

`POST` validates through `specs_from` over YAML + stored + the new entry, calls `refuse_dns_without_token`, then `supervisor.add(spec)` and `save_stored_listeners`; `400` carries the `ValueError`'s text verbatim. `DELETE` is `409` while running, `404` when no source owns the name. The certificate route mints a pair with the machinery `--ssl` already uses, writes both files `0o600` under `data_dir`, and answers only paths. `api_listeners` enriches each row and prepends row zero built from `srv_config`. When `supervisor is None` and a create arrives, build one and keep it — the lazy-import property stays true because nothing is imported until an operator asks.

- [ ] **Step 4: Grow the interface fence, the empty state and the demo stand-in**

`TestThePanelActsThroughTheSupervisorInterface` lists the methods the route may touch; make it six (`start`, `stop`, `status`, `stop_all`, `add`, `remove`) and write the reason beside the list. `_NOTHING_CONFIGURED` stops being the end of the story: it becomes the empty state of a console that can act, so its wording and the fence at `test_listeners.py:3380` — which pins both that sentence and a `409` on any action for a bare server — move together, and the `409` stays only for `start`/`stop` on a name nothing owns. Give `tools/demo_env.py`'s façade the two new methods, or the console answers 500 under the one environment the figures are shot from.

- [ ] **Step 5: Run the tests**

Run: `python3 -m unittest software.tests.test_listener_console software.tests.test_listeners software.tests.test_gsocket_server -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 6: Commit**

```bash
git add software/c2/server.py tools/demo_env.py software/tests/test_listener_console.py software/tests/test_listeners.py
git commit -m "feat(c2): create, describe and remove a listener over the operator socket"
```

---

### Task 6: The console

**Files:**
- Modify: `software/c2/server.py` — `_OPERATOR_HTML`: the style block, the markup after `#content`, and the script (replacing `showListeners`/`drawListeners` at `:9801-9920`)
- Test: `software/tests/test_listener_console.py`; move the two dialog fences from `software/tests/test_listeners.py` (`TestThePanelMarkup`) and the antenna fence in `software/tests/test_operator_look.py`

**Interfaces:**
- Consumes: the enriched rows from Task 5.
- Produces: `showListenerConsole()`, `hideListenerConsole()`, `drawListenerRows(rows)`, `listenerSelect(name)`, `#listener-view`.

- [ ] **Step 1: Write the failing markup and behaviour fences**

```python
def test_the_console_is_a_sibling_of_content_not_inside_it(self)
def test_content_toolbar_is_still_the_first_toolbar_under_content(self)   # agent.js
def test_the_console_needs_no_selected_agent(self)        # Review Focus 4
def test_the_switcher_brings_content_back_untouched(self)
def test_every_column_reads_a_field_the_api_answers(self)
def test_restart_is_a_stop_then_a_start(self)             # two fetches, in order
def test_row_zero_carries_no_start_or_stop_control(self)
def test_the_health_dot_has_four_states_and_each_is_named(self)
def test_no_icon_only_control_is_nameless(self)           # the glass round's fence
def test_no_emoji_returns_to_the_page(self)
def test_the_old_overlay_is_gone(self)                    # showListeners is not a function
def test_new_asks_for_a_transport_and_a_port_and_nothing_else(self)
    # the two required fields are outside the folded section; the rest is inside it
def test_the_form_proposes_a_name_from_the_transport_and_the_port(self)
def test_the_relay_url_is_computed_and_not_asked(self)
def test_an_ssl_server_states_the_relay_verification_limit(self)
def test_create_and_create_and_start_are_two_buttons(self)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listener_console -v`
Expected: FAIL.

- [ ] **Step 3: Build the view**

Markup: `#listener-view` as a sibling of `#content` under `.main`, hidden by default, carrying its own header (the segmented switcher), the toolbar, a `<table>` and the detail line. Style in the page's existing vocabulary — `--surface`, `--surface2`, `--raised` for anything floating, `--hair` borders, the sprite's icons through `ico()`, and `backdrop-filter:var(--glass)` with its `-webkit-` twin on any new pane. Script: `showListenerConsole()` hides `#content` and shows the view, the way `showOperatorShell` does; the header's antenna button and the pills call it; *Terminal* reverses it. Sorting is client-side. Restart issues `stop` then `start` through the existing route.

- [ ] **Step 4: Build the create form**

`showListenerNew()` opens a `.loot-overlay` over the console with the spec's layout: **Transport** and **Port** outside the fold; bind host, relay URL, TLS mode, the transport's own setting and the body cap inside a `<details>`. The name is proposed as `<transport>-<port>` and recomputed while either field changes until the operator edits it. The relay URL is computed from `/api/server/config` — the socket root for `dns`, the full `/api/v1/beacon` path for the others — and shown read-only until the fold is open. On an `ssl` server the form carries the verification note the spec writes. Two buttons, *Create* and *Create and start*. A refusal from the route is shown verbatim, in the form, next to the field it names where that can be told.

- [ ] **Step 4: Move the fences the old dialog owned**

The two in `TestThePanelMarkup` (header button position, the DNS limit stated in words) and the antenna pin in `test_operator_look.py` now describe the console; move them to the property they still hold rather than deleting them.

- [ ] **Step 5: Run the page suites**

Run: `python3 -m unittest software.tests.test_listener_console software.tests.test_operator_look software.tests.test_listeners software.tests.test_file_browser_handlers -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 6: Commit**
```bash
git add software/c2/server.py software/tests/test_listener_console.py software/tests/test_operator_look.py software/tests/test_listeners.py
git commit -m "feat(c2): the listeners become a console beside the terminal"
```

---

### Task 7: The header, live

**Files:**
- Modify: `software/c2/server.py` — `_OPERATOR_HTML`: the header markup at `:6444-6454`, `refreshAgents` at `:6626-6662`, and a new shared poll
- Test: `software/tests/test_listener_console.py`

**Interfaces:**
- Produces: `listenerPillRow(rows)`, `nextCheckIn(agents)`, `startListenerPoll()`, `stopListenerPoll()`; server-side, `api_listeners` caches `status()` for one second.

- [ ] **Step 1: Write the failing tests**

```python
def test_one_pill_per_listener_with_a_health_dot(self)
def test_the_pills_collapse_past_four(self)
def test_a_pill_carries_its_counters_and_reason_in_a_title(self)
def test_clicking_a_pill_opens_the_console_at_that_row(self)
def test_the_countdown_is_the_next_due_check_in(self)        # last_seen + interval
def test_an_overdue_agent_turns_the_countdown_amber(self)
def test_one_poll_serves_the_header_and_the_console(self)    # a single timer
def test_the_poll_stops_while_the_tab_is_hidden(self)
def test_the_route_caches_status_for_a_second(self)          # two GETs, one status() call
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listener_console -v`
Expected: FAIL.

- [ ] **Step 3: Implement the pills, the countdown and the poll**

Pills left of the agent count, health dot in the four colours the console uses, `title` carrying counters, uptime and detail. The countdown is computed in the page from each agent's `last_seen` and `interval` and ticks locally between polls; the same figure goes on each agent card in `refreshAgents`. One timer: 2 s while `#listener-view` is visible, 5 s otherwise, cleared on `visibilitychange` when `document.hidden`. Server-side, `api_listeners` keeps the last `status()` result for one second, with the lock reasoning from the spec written next to it.

- [ ] **Step 4: Run the tests**

Run: `python3 -m unittest software.tests.test_listener_console software.tests.test_operator_look -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 5: Commit**

```bash
git add software/c2/server.py software/tests/test_listener_console.py
git commit -m "feat(c2): the header says which listeners are up and when the next check-in is due"
```

---

### Task 8: A payload that matches the listener

**Files:**
- Modify: `software/c2/server.py` — `showBeaconGen` at `:7771-7850` (an optional prefill argument), and the console's toolbar
- Test: `software/tests/test_listener_console.py`

**Interfaces:**
- Produces: `showBeaconGen(prefill)` where `prefill` is `{transport, host, port, settings}` or undefined; `beaconGenPrefillFrom(row)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_payload_from_a_dns_row_fills_the_domain_and_the_resolver(self)
def test_payload_from_an_smb_row_fills_the_pipe_and_the_server(self)
def test_payload_from_a_quic_row_fills_host_and_port(self)
def test_payload_from_an_https_row_fills_the_callback_url(self)
def test_the_generator_without_a_prefill_is_unchanged(self)   # byte-identical markup
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m unittest software.tests.test_listener_console -v`
Expected: FAIL.

- [ ] **Step 3: Implement the prefill**

`beaconGenPrefillFrom(row)` maps a row to the generator's fields: `settings.zone` → DNS domain, the row's `bind_port` → the resolver's port, `settings.pipe_name` → the SMB pipe, `bind_host`/`bind_port` → the QUIC and SMB server, and the row's socket → the HTTPS callback URL. `showBeaconGen(prefill)` ticks that transport's checkbox and writes the values; called with nothing it builds exactly the markup it builds today.

- [ ] **Step 4: Run the tests**

Run: `python3 -m unittest software.tests.test_listener_console software.tests.test_c2_hardening -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 5: Commit**

```bash
git add software/c2/server.py software/tests/test_listener_console.py
git commit -m "feat(c2): a payload generated from the listener it will reach"
```

---

### Task 9: The documentation and the figures

**Files:**
- Modify: `docs/LISTENERS.md` (the console, the store, the boot pass), `docs/C2_DEMO.md` (the console and the header), `README.md` (the figure count badge)
- Modify: `tools/storyboards/c2_tour.json` (steps for the console and the create form)
- Test: `software/tests/test_docs.py`

- [ ] **Step 1: Write the failing documentation fences**

```python
def test_the_guide_describes_the_console_and_the_store(self)
    # listeners.json, 0o600, the boot pass, and that YAML listeners do not autostart
def test_the_guide_states_the_relay_verification_limit(self)
def test_the_demo_shows_the_console_and_names_its_columns(self)
def test_the_badge_counts_the_figures_that_exist(self)
```

- [ ] **Step 2: Write the prose and the storyboard steps**

Two new frames in `c2_tour.json`: the console with rows and a health dot, and the create form open. Each names its file and waits on a selector the page actually sets. Replace the old `18_listeners.png` step with the console.

- [ ] **Step 3: Shoot the figures**

Run: `tools/capture_figures.sh stills`
Expected: every storyboard step produces a still; the count the README badge claims matches `ls docs/screenshots/*.png | wc -l`.

- [ ] **Step 4: Look at every new or changed still before copying it in**

Read each one. A figure that shows an empty table or a half-drawn dialog is a figure that has to be re-shot, not committed.

- [ ] **Step 5: Re-render the tour GIF and copy the stills in**

Run: `tools/capture_figures.sh gifs` (or the project's equivalent), then copy the approved stills into `docs/screenshots/`.

- [ ] **Step 6: Run the docs suite**

Run: `python3 -m unittest software.tests.test_docs -v 2>&1 | tail -4`
Expected: OK.

- [ ] **Step 7: Commit**

```bash
git add docs/LISTENERS.md docs/C2_DEMO.md README.md tools/storyboards/c2_tour.json docs/screenshots
git commit -m "docs: the listener console, its store, and the figures that show it"
```

---

### Task 10: The whole suite, then main

- [ ] **Step 1: Run everything**

Run: `python3 -m unittest discover -s software/tests -t .`
Expected: OK. The three load-sensitive subprocess tests (`test_beacon_kill_command`, two in `test_tunnel_stager`) pass in isolation if they time out under load — re-run those three alone before calling it a failure.

- [ ] **Step 2: Adversarial review of the branch**

Attack the round's own promises: mutate each load-bearing claim and confirm a named test catches it; probe the HTTPS listener with a real browser and a real `curl` for the cover answer; check the console in a live stack with no agents, with four, and while switching agents.

- [ ] **Step 3: Merge the predecessor and this branch into main**

```bash
git checkout main && git merge --no-ff feat/operator-shell-glass-look && git merge --no-ff feat/listener-console
```

- [ ] **Step 4: Run the whole suite on main, then push**

```bash
python3 -m unittest discover -s software/tests -t . 2>&1 | tail -3
git push origin main
```
