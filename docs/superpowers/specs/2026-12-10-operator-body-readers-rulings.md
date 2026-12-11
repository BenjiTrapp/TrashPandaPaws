# The operator interface's body readers, closed out

**Date:** 2026-12-10
**Branch:** `fix/c2-body-readers`, on `main` at `9a8ee69`
**Subject:** the error class `_json_object()` was written for — an
operator request whose JSON body parses but is not an object, and a route
that reads *nothing* in the body as *everything* in the fleet

`_json_object()` closed twelve routes. Two things were left over, and they
are different in kind: one route reads its body through a different reader
and kept the unguarded `.get` (a crash), and one of the twelve reads an
empty body as an instruction that reaches every implant (not a crash, and
therefore a decision). This round closes both and records the three
operator-shell sites as held by evidence rather than by reading.

## The three named sites, and what each needed

| Site | State before this round | What it needed |
|---|---|---|
| `api_create_task`, `/api/agents/<id>/task` | `data = request.json` then `data.get("lane", ...)`. **Every** non-object answered 500 — there is no `or {}` behind this reader, so `[]`, `0`, `""`, `false` and `null` crashed exactly as `[1]` did | the access guarded in place |
| `api_opshell_open`, `opshell_target()`, `api_opshell_close` | already closed in the tree: the helper, the `isinstance(designation, dict)` guard, and `_named()` on both sources | evidence, per site, by mutation |
| `api_c2_profile_push`, `/api/server/c2-profile/push` | `body.get("agent_ids", [])` and then `if not agent_ids: list(agents.keys())` — an absent body, `{}`, `[]`, `0`, `""` or `false` queued a `reconfig` on every implant and answered 200 | a decision: what an empty body means there |

### Which test sends which shape

One row per site, so that "each site has a test that sends exactly the
shape that breaks it, and pins the answer" can be checked from the
repository rather than taken on trust. `NOT_AN_OBJECT` is
`([1], "x", 7)`, the three truthy non-objects, defined once in
`test_c2_server.py` and imported by the shell's module.

| Site | Shapes sent | Answer pinned | Test |
|---|---|---|---|
| `api_create_task` | `[1]`, `"x"`, `7`, `[]`, `0`, `""`, `false`, `null`, each as the wire text it arrives as | 400 with an `error`, no traceback logged, nothing queued and nothing in the history | `TestHowTheTaskRouteReadsABodyThatIsNotAnObject.test_every_body_that_is_not_an_object_is_400_and_queues_nothing` |
| `api_create_task` | `{not json`, an absent body with a JSON content type, no content type at all | 400, 400, 415 — the framework's, none of them JSON of ours, nothing queued | `…test_json_that_does_not_parse_still_gets_the_frameworks_answer` |
| `api_create_task` | a valid object, and one with `lane: "nowhere"` | 200 with the task in the operator lane; the lane refusal, unchanged | `…test_an_object_body_still_queues_the_task`, `…test_a_lane_that_is_not_a_lane_is_still_the_lane_refusal` |
| `api_opshell_open` | `NOT_AN_OBJECT`, with a designation on file so a coerced body would have opened | 400, nothing queued, no traceback | `TestOpeningTheChannel.test_a_body_that_is_not_an_object_is_refused_not_a_crash` |
| `api_opshell_open` | `123`, `true`, `["badger"]`, `{"agent": "badger"}` as `agent` | 400, nothing queued | `TestOpeningTheChannel.test_an_agent_field_that_is_not_a_string_is_refused_not_a_crash` |
| `opshell_target()` | a state file holding `NOT_AN_OBJECT` | `open` is the 400 for naming nothing, `/state` reports `target: null`, no traceback, nothing queued | `TestOpeningTheChannel.test_a_designation_file_that_is_not_an_object_names_nothing` |
| `opshell_target()` | a state file holding `null`, `{`, nothing at all, `{"agent": }`, two NUL bytes | the same, which is the half `except (OSError, ValueError)` alone did not give | `…test_a_designation_file_of_null_or_broken_json_names_nothing` |
| `opshell_target()` | `agent` in the file as `["x"]`, `{"a": 1}`, `123`, `true`, asked of `/state`, `/stream`, `/open`, `/close`, with and without a session | every answer under 500, `target: null`, no traceback, nothing queued — `target not in agents` had raised `TypeError: unhashable type` | `…test_a_designation_naming_no_string_reaches_no_route_as_a_name` |
| `api_opshell_close` | `NOT_AN_OBJECT`, with a designation on file | 400, and the error is the body's rather than the session's, nothing queued | `TestClosingTheChannel.test_a_body_that_is_not_an_object_is_refused_not_a_crash` |
| `api_opshell_close` | `123`, `true`, `["badger"]`, `{"agent": "badger"}` as `agent` | 404 *nothing is open*, byte for byte the answer a body with no `agent` gets, nothing queued | `TestClosingTheChannel.test_an_agent_field_that_is_not_a_string_names_nothing` |
| `api_opshell_open`, `close`, `keys` | `[]`, `0`, `""`, `false` | each identical to the answer an absent body gets, no traceback | `TestHowNineRoutesReadABodyThatIsNotAnObject.test_a_falsy_non_object_still_means_an_empty_body`, which lists all three |
| `api_c2_profile_push` | an absent body, `{}`, `[]`, `0`, `""`, `false`, against a saved profile and a fleet of three | 400 naming `agent_ids` and `all`, no queue on any of the three, no history, no traceback | `TestTheFleetWidePushNamesItsScope.test_a_body_that_names_no_scope_reaches_no_agent` |
| `api_c2_profile_push` | `NOT_AN_OBJECT` | 400 before acting, and `task_queues == {}` asserted after the loop over every route | `TestHowNineRoutesReadABodyThatIsNotAnObject.test_each_route_answers_400_and_logs_no_traceback` |
| `api_c2_profile_push` | `agent_ids` as `[]`, `"raccoon-1"`, `{"raccoon-1": true}`, `7`, `[{"a": 1}]`, `["raccoon-1", 2]`, `["raccoon-1", ""]` | 400, nothing queued, no traceback — two of those answered 500 and one answered 200 with a count of 0 | `…test_an_empty_or_misshapen_agent_ids_reaches_no_agent` |
| `api_c2_profile_push` | `all: true`; `all: true` with `agent_ids`; `all` as `"yes"`, `"true"`, `"false"`, `1`, `[1]`, `{}`; `agent_ids` naming one agent and one stranger; an empty fleet; no saved profile | the fleet; the *not both* refusal; a refusal for each loose value; only the named agent; 200 with a count of 0; the profile refusal first | the remaining seven tests of `TestTheFleetWidePushNamesItsScope` |
| `beacon_handler`, the other socket | `[1]`, `"x"`, `7`, `[]`, `0`, `""`, `false`, `null` | 200 and the cover reply, unchanged — the measurement the guard's one exemption rests on | `TestProtocolEdgeCases.test_a_body_that_is_not_an_object_is_the_cover_reply` |

## 1. The thirteenth reader keeps its reader

`api_create_task` is **not** one of the twelve and is deliberately still
not. `request.json` raises on JSON that does not parse; the helper's
`get_json(silent=True)` answers None and `_json_object` reads that as
`{}`. Swapping the reader would have turned the framework's 400 for a
malformed body into a silent empty object — and an empty object here is
not harmless: it queues a task with an empty `cmd` on the named agent and
answers 200. So the reader stays and the line after it is guarded:

```python
data = request.json
if not isinstance(data, dict):
    return jsonify({"error": "the request body must be a JSON object"}), 400
```

Held by `TestHowTheTaskRouteReadsABodyThatIsNotAnObject` in
`software/tests/test_c2_server.py`: all eight non-object shapes as the
wire text they arrive as, the three answers the framework gives before the
route runs (`{not json` → 400, an absent body with a JSON content type →
400, no content type → 415), and the two status-quo answers the guard must
not swallow — an object body still queues its task, and a bad `lane` still
gets the lane refusal.

`TestTheTwelveBodyReadersUseTheHelper` in `test_c2_hardening.py` named
this route in its docstring as its one open exception. That sentence is
rewritten: the exception is closed, and the docstring now says why the
route must not join the twelve.

## 2. The three operator-shell sites were correct, and are now evidenced

Each was read against the code, and each was checked by putting the defect
back and watching the named test fail:

| Mutation | Test that failed |
|---|---|
| `api_opshell_open` reads `request.get_json(silent=True) or {}` itself | `TestOpeningTheChannel.test_a_body_that_is_not_an_object_is_refused_not_a_crash` |
| `opshell_target()` drops `if not isinstance(designation, dict)` | `TestOpeningTheChannel.test_a_designation_file_that_is_not_an_object_names_nothing` and `..._of_null_or_broken_json_names_nothing` |
| `api_opshell_close` takes back `(body.get("agent") or opshell_target() or "").strip()` | `TestClosingTheChannel.test_an_agent_field_that_is_not_a_string_names_nothing` and `test_a_whitespace_agent_falls_back_to_the_designation` |

Nothing was changed at these three sites. A fix written over working code
would have been a second round of the same defect's cost with none of its
benefit; what was missing was the proof, and that is what the table is.

## 3. The decision: a fleet-wide push names the agents it reaches

**Which of the twelve reach the fleet.** One. Read route by route, this is
what an empty body means at each, and what the route's effect reaches —
and the reading is held by a test rather than by this table alone
(`TestOnlyOneRouteReachesTheWholeFleet`, below):

| Route | An empty body means | Reaches |
|---|---|---|
| `/api/opshell/open` | the designated device, else 400 *choose a device first* | one device |
| `/api/opshell/close` | the designated device, then 400 *session is required* | one session |
| `/api/opshell/keys` | 404 *no such session* | one session |
| `/api/server/exec` | 400 *no command* | this server |
| `/api/server/avenum` | 400 *target required* | one named host |
| `/api/server/rdp` | 400 *target required* | one named host |
| `/api/server/beacon-gen` | 400 *c2_url required* | an artifact handed back |
| `/api/server/beacon-gist` | `gh auth status`, then 400 *c2_url required* | an artifact handed back |
| `/api/server/c2-profile/from-burp` | 400 *Request is empty* | an answer |
| `/api/server/c2-profile/lint` | 200, three empty lists | an answer |
| `/api/server/c2-profile/save` | 400 *No profile source provided* | this server's state |
| `/api/server/c2-profile/push` | **was: every agent in the fleet** | **every implant** |

`/api/agents/<id>/task` has no "all" to read: its agent is in the URL.

**What an empty body means on `push` from now on: it is refused.** The
scope is named or the request does not act.

* `agent_ids`, a non-empty list of non-empty strings — push to those. A
  name the fleet does not hold is still skipped, not refused; that is
  unchanged, and pinned.
* `all: true` — every agent. Exactly `true`: a `1` or a `"yes"` names
  nothing, because the one request that reaches every host should not
  arrive by coercion.
* Both together — refused, `give agent_ids or all, not both`, which is
  `api_server_exec`'s existing rule for `argv` and `cmd` and the same
  reason: a body with two readings would have one guessed, and the guess
  is about the whole fleet.
* A non-boolean `all` *beside* a usable `agent_ids` — the named agents,
  and the stray value ignored. That is not "both scopes": it is one scope
  and one value that names nothing, and taking the narrow reading means
  the way this check can be wrong is an operator who meant the fleet
  reaching one agent — which the count tells them — and never one who
  meant an agent reaching the fleet.
* Anything else, including an empty body, `{}`, `[]`, `0`, `""`, `false`,
  `{"agent_ids": []}` and a bare string where a list belongs — 400 naming
  what to send.

**Two side effects worth naming.** `{"agent_ids": [{"a": 1}]}` answered
500: a dict met `aid not in agents`, which needs a hashable. It is now
part of the same refusal. And `{"agent_ids": "raccoon-1"}` answered 200
with a count of 0, having iterated the string into characters that name no
agent — a push that reads like one that found nobody, where it was a
request nobody could read.

**The fleet-wide push is kept, not removed.** It is a real operator action
with a documented button (*Push to All*, `docs/C2_DEMO.md` § 11). Two of
the interface's three push call sites sent `JSON.stringify({})` to mean
the fleet; both now send `{all:true}`, and
`test_every_push_in_the_interface_names_its_scope` reads the page's call
sites so a body naming no scope cannot come back unnoticed.

**Where the next reader finds this.** Four places, deliberately: the
`_json_object()` docstring, which is where the falsy-body rule is written
and now says which single route could not live with it; the comment at
`push`'s own scope check; this document; and — because the route-by-route
reading above is the kind of answer that rots —
`TestOnlyOneRouteReachesTheWholeFleet` in `test_c2_hardening.py`, which
holds the determination itself: the only function in `server.py` that
both enumerates `agents` and appends to a `task_queues` entry is
`api_c2_profile_push`. A second one fails that check with a message
naming the decision to make, so "nothing means everything" cannot come
back by default in a route nobody classified. `_load_state` is the near
miss the check has to exclude and does: it enumerates the fleet and
creates each agent's empty queue, which is not queueing work.
`api_create_task` and `api_tunnel_endpoint_action` queue work on an agent
the *request* names, and are named in the wider set so that a new
queueing route is red until someone says which kind it is.

**What was not changed, and why.** The other eleven readers keep their
reading of a falsy body as `{}`. Only a *truthy* non-object ever crashed
there, and for each of the eleven an empty body means something an
operator asked for — a refusal naming what is missing, an empty answer,
or, on the shell's `open`, the device they had already designated — so
tightening them would be a validation change for clients that are valid
today, a second defect dressed as a fix. No auth or token path, no socket
boundary, and no endpoint was touched: the beacon socket's own reader
(`beacon_handler`) is outside this round by the same separation, and it is
not an operator route.

## Evidence

* **Unit, locally, Python 3.9.6:** the four modules this round touches —
  `test_c2_server`, `test_c2_hardening`, `test_c2_agent_support`,
  `test_operator_shell` — 719 tests, OK. The first commit's state was run
  on its own as well: 273 tests, OK, so each commit on the branch stands
  green by itself.
* **Whole suite, locally:** `python3 -m unittest discover -s software/tests
  -t . -v` — 6334 tests, OK, 3 skipped, each for a property of this host
  (no `setsid(1)`, no bash-completion) and none of them new. 6310 before
  this round, +24 for this round's tests.
* **Linux CI is the authoritative run**, for the reason `ci.yml` gives
  about itself: two of four defects in an earlier round could not surface
  on macOS at all. Every commit on this branch was pushed and measured,
  not one of them — 48603468344 on `4d8af71`, 48607153558 on `4e47fc1`,
  48613624967 on `168cf41` (6325 tests, OK, **nothing skipped** on that
  host), 48626721174 on `a004379`, and **48784682922 on `236874c`** —
  6334 tests, OK, nothing skipped — each with both jobs green: *suite
  (python 3.9, linux)* and *end-to-end lab (docker, linux)*. `236874c` is
  the branch's last commit carrying anything but prose.
* **`test_status_quo` green**, including the four pre-existing suites it
  re-runs in one process, which is where this round's only real failure
  surfaced — see the trap below.
* **No new dependency.** Neither requirements file is touched, and no
  endpoint was added or removed.
* **Mutation, ten in all, and every one re-run against the branch's
  final tree.** The three in § 2 — the helper reverted in
  `api_opshell_open`, the `isinstance` guard dropped from
  `opshell_target()`, the old `(… or "").strip()` line taken back in
  `api_opshell_close` — and seven on this round's own code: the task
  route's guard removed (eight subtests fail), its reader swapped for the
  silent one (the three framework answers become 200 and a task is
  queued), the push's `if not agent_ids: list(agents.keys())` put back
  (eight subtests), `all` read for truthiness instead of `is True` (five
  subtests), the string check dropped from `agent_ids` (three subtests,
  one of them the 500), the profile check moved behind the scope check
  (two subtests), the *not both* refusal widened to any `all` at all
  (four subtests), and a second fleet-wide route — `/api/server/
  sleep-all`, queueing a `sleep` over `agents.keys()` — added to
  `server.py`, which turns the determination check red by name and tells
  the reader what to decide. Each failure is the test the row above says
  should catch it, and no other.
* **Two more mutations, for the two guards written after the fix:** the
  `isinstance(data, list)` check taken out of `api_scan_save`, which
  `TestEveryOperatorBodyReaderIsGuarded` then names as an unguarded
  reader; and `beacon_handler`'s `except Exception` narrowed to
  `except ValueError`, after which the beacon socket's cover-reply test
  errors with exactly the `AttributeError: 'list' object has no attribute
  'values'` and `TypeError: argument of type 'int' is not iterable` that
  the exemption's reason says that clause absorbs. Twelve in all.
* **A trap worth naming, for the next person who mutates a file here.**
  One of those mutations — the profile check moved behind the scope check
  — moved two lines without changing the file's byte count, and restoring
  the file within the same second left its mtime and size both unchanged
  — so the bytecode cache stayed "fresh" and the suite went on running
  the *mutant* for a full 6324-test run, reporting two failures against
  source that was already correct. On
  macOS that cache is not `__pycache__` beside the file: Apple's Python
  sets `sys.pycache_prefix` to `~/Library/Caches/com.apple.python`, which
  is why looking next to the source found nothing. The mutant was
  identified by unmarshalling the cached code object and reading the order
  of its string constants. Clear that tree, or `touch` the source, before
  trusting a run that follows a same-size edit.

## What this round leaves open

* **`{"agent_ids": ["name", 2]}` is refused whole rather than per item.**
  A list with one bad item names no agents at all. The alternative —
  push to the names it can read and report the rest — is a partial action
  on the fleet, which is the thing this round was about; refusing the
  request is the narrower reading, and it is written down here because the
  other reading is equally defensible.
* **No measurement of how often a scope-less push was intentional.** The
  claim that an empty body meaning *all* was a hazard rather than a
  convenience rests on the reading that a fleet-wide reconfiguration
  deserves a word in the request, not on a count of operator requests.
  Counting it needs a deployment.
* **Closed, where an earlier version of this document left it open:** the
  structural guard for readers outside the twelve.
  `TestEveryOperatorBodyReaderIsGuarded` now holds every function in
  `server.py` that reads a request body to one of two things — the helper,
  or an `isinstance` on what it got — with the six readers named and one
  exemption, `beacon_handler`, whose reason is itself pinned by a route
  test rather than by a sentence. It is coarse by design and says so: it
  proves a check exists, not that the check is right, which is what the
  route tests are for. A fourteenth reader written with neither is red
  before it is reviewed, and that was the gap.
