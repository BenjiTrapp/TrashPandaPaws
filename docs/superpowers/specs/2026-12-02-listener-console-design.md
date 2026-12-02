# A listener console, and HTTPS as a transport

**Date:** 2026-12-02
**Branch:** `feat/listener-console`, off `feat/operator-shell-glass-look`
at `f524aaf` — **not** off `main`. It needs the icon sprite, the glass
tokens and `--raised` that round introduced, and that round is finished
but unmerged. The two land in order.
**Status:** designed
**Predecessors:** `2026-11-07-c2-listeners-design.md` (the three
transports, the dumb-pipe property, the supervisor),
`2026-11-15-gsocket-carrier-design.md` (the second supervisor this panel
already merges), `2026-12-01-operator-shell-glass-look-design.md` (the
surface language and the sprite this console is drawn in).

## Why now

Four things are true at `f524aaf` and were measured there.

| What | Measured | Where |
|---|---|---|
| A listener cannot be created from the interface | `Supervisor.specs` is built once, in the constructor, from `load_listeners(config)`. The only runtime verbs are `start` and `stop`, by name. The panel's own empty state says so: *"Add a c2.listeners or a c2.gsocket_carrier block to raccoon.yaml and restart the team server."* | `supervisor.py:66-79`, `server.py:1906-1909` |
| The payload form and the listeners share no value | The Beacon Generator asks for a DNS **domain** and resolver, an SMB **pipe name** and server, a QUIC **host:port**. The matching values are `settings.zone`, `settings.pipe_name` and `bind_host`/`bind_port` in `configs/raccoon.yaml`. `/api/server/listeners` returns neither `settings` nor `relay_url`, so two of the four values an operator must type are **not on screen anywhere**. Nothing checks that what was typed matches what is running; a mismatch shows up as a beacon that never checks in. | `server.py:7795-7808`, `supervisor.py:152-164` |
| There is no HTTPS listener | `_TRANSPORTS` has exactly three keys: `smb`, `quic`, `dns`. HTTPS is the team server's own beacon socket, fixed at launch by `--port`, `--ssl`, `--cert`, `--certkey`, and not movable at runtime. So the transport that carries almost every beacon is the one transport the panel cannot show, start, stop or count. | `registry.py:37-41`, `server.py:13496-13511`, `13645-13657` |
| The panel is prose, not a console | Two paragraphs of explanation, then one `div` per listener with its name, transport, socket, state, pid, detail and counters as sentences. No columns, no sorting, no health, nothing live: it is drawn once when opened and again only after a button is pressed. | `server.py:9812-9920` |

None of this is a defect in behaviour. It is a panel that reports, where
an operator needs a console that acts — and one transport missing from
the inventory entirely.

## Intent

An operator opens one view and sees every way a beacon can reach this
server: the three relaying transports, the new HTTPS listeners, and the
gsocket carriers, in one table with their state, their health and their
counters, updating while they watch. From the same view they create a
listener in two fields, start it, stop it, and generate a payload that is
already configured for it — so the question *"does what I typed match
what is running"* stops existing, because nobody types it.

And HTTPS stops being the exception: an HTTPS listener is a child process
like the other three, on any port, startable and stoppable, and
indistinguishable from the team server to anything that probes it.

## Goals

- **A fourth transport, `https`.** A listener process that terminates
  HTTP or HTTPS on any port, finds the beacon's payload the way the
  server does, relays it, and answers in the server's own envelope
  shape. Created, started and stopped like `smb`, `quic` and `dns`.
- **Indistinguishable from the team server.** Same cover answer, byte
  for byte, including the `Server` header and the HTTP version. A probe
  must not be able to tell a listener from the server it fronts.
- **A console, in the main area.** A dense table beside the terminal,
  reachable from the header's antenna button and from any header pill,
  with a toolbar: *New*, *Start*, *Stop*, *Restart*, *Payload…*.
- **Quick setup means two fields.** Transport and port. The name is
  proposed, the relay URL is computed, the certificate can be minted on
  request, everything else is folded away.
- **Created listeners come back serving.** The ones the console had
  running are started again when the server starts, and one that cannot
  bind says so where an operator will see it. Stored in `data_dir`, in
  the project's existing idiom, with `configs/raccoon.yaml` untouched.
- **Validated by the same code as the YAML.** A listener the interface
  refuses is one the next start would have refused, with the same
  sentence.
- **Health and the next check-in, live.** A health dot per listener, and
  the next due check-in where its data actually lives: on the agent
  cards and as one header pill.
- **The payload form offers the listeners.** *Payload…* on a row opens
  the Beacon Generator with that listener's transport selected and its
  values filled in.
- Labels stay English.

## Non-goals

- **No per-listener attribution.** The table will not say which agent
  arrived through which listener, or when that agent is next due. The
  server does not record a transport on an agent, and the relay hop
  carries only the payload by design. Decided with the operator on
  2026-12-02: the countdown goes where its data is, and how hard a
  listener is working is what its counters already say.
- **No change to the beacon.** `beacon.py` is not touched. An HTTPS
  listener is something the existing HTTPS transport can already talk
  to; if it needs a beacon change, the design is wrong.
- **No rewrite of the gsocket carrier.** Its rows join the same table
  and keep their own shape (`socket: null`, an implant identity where a
  listener shows a host and port).
- **The team server's own beacon socket stays a launch flag.** It
  appears in the table as what it is, with no Start or Stop. Rebinding a
  serving socket at runtime is not in this round.
- **No new dependency**, no CDN, no asset that is not in this
  repository. `software/c2/listeners/` stays standard library only.
- **No listener-side rate limiting.** The beacon socket has none
  (measured: `_fake_response` logs nothing, counts nothing, delays
  nothing), and a listener that throttled would behave differently from
  the server it imitates.

## Anti-goals

Things that would make this a failure even if every feature worked.

- **A listener that fingerprints the C2.** If `curl https://listener/`
  answers anything other than what the team server answers — a different
  `Server` header, a different status, a different body length — the
  round has made the deployment easier to find than it was. The ruling
  that a refusal must reuse the cover answer rather than a 403 is
  recorded in `docs/superpowers/plans/2026-11-06-security-audit-remediation.md:348`.
- **A key or a token in a listener.** The property the whole arrangement
  rests on is that a listener moves opaque ciphertext and holds no key
  (`listeners/__init__.py:10-13`). An HTTPS listener handles a full
  JSON envelope and is the most exposed process in the arrangement, so
  it is the one most able to break that property by accident.
- **A console that lies.** A column with no data behind it is worse than
  a missing column; the first draft of this design had two
  (`BEACONS`, `NEXT`) and they are cut for exactly that reason.
- **A create form that accepts what the next start refuses.** Two
  validators would drift, and the symptom would be a listener that
  worked until the server was restarted.
- **A write into `configs/raccoon.yaml`.** That file is half
  documentation; `yaml.safe_dump` would return it without a single
  comment.

## Constraints

Measured, not assumed. Each one shaped something below.

1. **`software/c2/listeners/` is standard library only**, and an AST
   test enforces it over every module in the package
   (`test_listeners.py:4031`, `test_no_listener_module_imports_the_beacon_or_the_server`).
   A new `https.py` may import from its own package — `relay.py` holds
   the fourteen payload field names already — and nothing else beyond
   the standard library.
2. **No stdlib-only component in this repository terminates TLS
   server-side.** `beacon.py` does TLS as a *client*; the only
   server-side stdlib TLS is in a test, and its certificate is minted
   with `cryptography`. `make_ssl_devcert` has zero hits in the tree.
   So an HTTPS listener loads a certificate **from disk** and cannot
   make one; whoever can (the team server, which already has
   `werkzeug` and `cryptography`) makes it and passes two paths.
3. **The cover answer is exact and pinned.**
   `{"status":"ok","version":"2.1.0"}` with a trailing newline, 34
   bytes, `200`, `Content-Type: application/json`, keys sorted, compact
   separators (`server.py:4424-4425`; pinned at
   `test_c2_hardening.py:641`, `1901`, `1973`). On the agent socket a
   `GET` of any path gets the same thing, by a `before_request` hook.
   A listener must reproduce all of it.
4. **Werkzeug's banner is part of that answer.** With `threaded=True`
   werkzeug serves `HTTP/1.1` and sends
   `Server: Werkzeug/<version> Python/<version>`
   (`werkzeug/serving.py:731-734`). The standard library's
   `BaseHTTPRequestHandler` would send `Server: BaseHTTP/0.6 Python/…`.
   A listener container has no werkzeug and cannot read the version, so
   the banner has to arrive from outside.
5. **The beacon's request is not addressable.** The path comes from the
   Malleable profile or from a random suffix out of fifteen, with a
   cache-buster query (`beacon.py:7727-7748`); the payload field name is
   `random.choice` of fourteen, mixed with four to ten decoy telemetry
   fields, keys sorted (`beacon.py:7788-7793`). A listener therefore
   accepts **POST on any path** and finds the payload the way
   `ServerCrypto.unwrap` does: the fourteen names in order, then any
   string value longer than 32 characters.
6. **Only `200` is read as an answer**, and the beacon scans the answer
   the same way (`beacon.py:8097-8100`, `7795-7808`). An answer in the
   wrong shape is indistinguishable, to the beacon, from a delivered
   empty one — so getting the shape wrong fails silently.
7. **Socket activation knows two transports.** `__main__.py:154` reads
   `kind = socket.SOCK_STREAM if transport == "smb" else socket.SOCK_DGRAM`.
   A fourth transport that is TCP is refused its inherited descriptor
   with *"is a stream socket, and a https listener needs datagram"*
   until that line becomes a table.
8. **`listener_token` injection is keyed on the string `"dns"`**
   (`registry.py:86-93`, and the startup guard at `server.py:13377`).
   An HTTPS listener needs no token, so nothing changes — but the shape
   is worth knowing before adding a transport.
9. **Every setting reaches a child as a string.** The supervisor builds
   `--setting key=value` from `spec.settings` (`supervisor.py:211-214`)
   and `__main__` splits on the first `=` without converting
   (`__main__.py:68-79`). `DnsListener(ttl="5")` is what already
   happens. An HTTPS listener's own settings must survive that.
10. **`Supervisor.status()` does network round trips under its lock.**
    `_entry` calls `child.ask_status(...)` with a 5 s timeout inside
    `with self._lock` (`supervisor.py:113-119`, `181`). A console
    polling every two seconds multiplies that, and a silent child would
    hold the lock against `start`/`stop`.
11. **`agent.js` walks the page by identity.** It mounts on
    `document.querySelector("#content .toolbar")` and compares
    `parentNode ===`. The console must not move or replace that element
    — the lesson of the glass round.
12. **The panel route reads nothing off the supervisor beyond four
    methods**, and a test says so
    (`test_listeners.py:3399`, `TestThePanelActsThroughTheSupervisorInterface`).
    Creating and removing listeners adds methods, so that test's list
    grows — deliberately, and with the reason written next to it.
13. **Adding a transport name is load-bearing in five other places**, by
    existing tests: `tools/listener_lab.py`'s `available_transports()`
    must equal `transport_names()` (`test_listeners.py:2314`); one
    compose service per transport (`:3736`); a `.socket` **and** a
    `.service` unit per transport (`:3897`); the umask check list
    (`test_c2_hardening.py:2455`); the transport named in
    `docs/LISTENERS.md` (`test_docs.py:791`). A listener in
    `configs/raccoon.yaml` must ship `enabled: false` (`:2124`).
14. **Nothing in this project ever starts a listener by itself.**
    `spec.enabled` is read in exactly one place — into the status row
    (`supervisor.py:156`) — and nowhere else. `_build_supervisor`
    constructs the supervisor and starts no process;
    `docs/LISTENERS.md:497` states the consequence: *"A fresh checkout
    opens no socket."* So `enabled: true` in the YAML binds nothing
    today either.
15. **There is usually no supervisor at all.** `_build_supervisor`
    returns `None` when `--config` is absent, and again when the config
    has no listener specs (`server.py:13341-13388`). On the commonest
    deployment the panel therefore answers
    `{"listeners": [], "managed": false}` with `_NOTHING_CONFIGURED`,
    pinned at `test_listeners.py:3380` together with a `409` on any
    action. Its lazy imports are deliberate: the DNS parser, the QUIC
    reassembler and the hand-written SMB2 parser are loaded **only by a
    deployment that asked to manage listeners**.
16. **`renderAgentView` owns `#content`.** It assigns
    `content.innerHTML` wholesale on every agent click
    (`server.py:6695-6735`) — that assignment is where `.agent-header`,
    `.toolbar`, `.terminal-wrap` and the input bar come from — and
    `pollHistory` rewrites `#terminal` every two seconds. `#content` is
    `<div class="empty">` until an agent is selected. The operator
    shell already met this and solved it by hiding `#content` and
    parking its own card in `.main`, with the reason written down
    (`server.py:10184-10187`).
17. **`relay()` verifies the chain.** It calls `urllib.request.urlopen`
    with the default context and no override (`relay.py:85-111`). Every
    shipped `relay_url` is `http://127.0.0.1:8443` precisely because
    `--ssl` is off by default (`docs/LISTENERS.md:302`). On an `--ssl`
    server with the adhoc self-signed certificate, an `https://` relay
    fails verification and an `http://` one fails outright — a
    pre-existing limitation of every YAML listener, not something this
    round introduces.
18. **The DNS-token rule is enforced in `main()`, not in the
    validator.** `load_listeners` knows nothing about the listener
    token; the refusal is a `parser.error` inside `_build_supervisor`
    (`server.py:13376-13385`), and the only other check runs in the
    **child** (`registry.py:86-93`).

## Approaches

### How much of HTTPS, decided with the operator

| | What | Trade |
|---|---|---|
| A | The table shows the team server's own socket as row zero, and nothing else changes. | Smallest honest step: the row is real, the toolbar can offer nothing for it, and HTTPS stays something you restart the server to move. |
| B | **Chosen.** A real `https` transport: a child process on any port, created and controlled like the others, plus row zero for the built-in socket. | Makes *ports and HTTPS configurable* literally true, and matches what Cobalt Strike and Mythic do. Costs a registry entry, TLS handling, the cover answer, a compose service, two systemd units, the lab, and their tests. |
| C | A, now; B as its own round. | Keeps this round small, at the price of shipping a console whose toolbar is grey for the transport that carries almost everything. |

The operator chose **B**, knowing the cost, on 2026-12-02. Row zero from
A is kept: the built-in socket exists either way and belongs in an
inventory that claims to show every way in.

### Where the console lives, decided with the operator

Three drawings were put side by side: the existing overlay dialog turned
into a table; a view of its own in the main area with a switcher beside
the terminal; and a right-hand side panel like the file browser. The
operator chose the **view of its own** — the shape Mythic's callbacks
table and Cobalt Strike's listeners window both use — for the column
room it gives. The overlay is retired: the header's antenna button
switches to the view instead of opening a dialog.

### What a created listener survives — my call

| | What | Why not |
|---|---|---|
| Write into `configs/raccoon.yaml` | Survives, one source of truth. | `yaml.safe_dump` returns that file with every comment gone, and half of it is prose explaining the two look-alike blocks. No comment-preserving writer is available and no new dependency may be added. |
| Runtime only | Nothing to write. | An operator who built their setup in the console loses it on restart, and nothing says so until it happens. |
| **`data_dir/listeners.json`** | Chosen. | The idiom already exists: `state.json` holds agents, history and scans; `replay-floors.json` is written `0o600` through `os.replace`. The YAML stays the deployment's hand-written half, the console's listeners are the operator's, and the two are merged and validated together. |

### What *survives* means, decided with the operator

The first draft said "survive a restart" without saying whether the
**socket** survives or only the **row**. Since nothing in this project
has ever started a listener by itself (constraint 14), that was a real
gap and not a wording one.

| | What | Trade |
|---|---|---|
| A | **Chosen.** The console's own listeners come back **serving**; YAML listeners behave exactly as they do today. | Needs a runtime meaning for `enabled`, a start pass after the supervisor exists, and a visible report for *enabled, but the port was taken at boot* — without which the result is a silent dead listener, the failure class this project fights hardest. |
| B | Only the row comes back, `configured, not started`. | No new machinery, one click after a restart — but the console must then say so in words, or a surviving row reads as a surviving socket. |
| C | Everything with `enabled: true` starts, YAML included. | Consistent, and finally what the word promises — but it opens a port on deployments that today rely on `enabled: true` binding nothing. A behaviour change outside this console; not bundled. |

The operator chose **A** on 2026-12-02.

## The HTTPS listener

New module `software/c2/listeners/https.py`, class `HttpsListener`,
registered as `_TRANSPORTS["https"]`.

### What it speaks

```
POST <any path>  →  find the payload  →  relay(payload, url=relay_url)
                 →  answer 200 with the payload in the server's envelope shape
anything else    →  the cover answer, byte for byte
```

- **Finding the payload.** `from .relay import _PAYLOAD_FIELDS` — an
  in-package import, so no fourth copy of the list and the existing
  three-way sync test keeps meaning what it says. The order is the
  server's: the fourteen names, then any string value longer than 32
  characters. A body that is not a JSON object, or carries nothing that
  looks like a payload, gets the cover answer; the listener cannot tell
  a wrong key from noise, because it has no key.
- **Answering.** `relay()` returns a payload string or `None`. On a
  string the listener answers `200` with
  `{<one of the fourteen, chosen at random>: <payload>}` plus three to
  seven decoy telemetry fields, keys sorted, compact separators — the
  shape of `ServerCrypto.wrap` (`server.py:227-232`). On `None` it
  answers the cover answer: the exchange failed, the beacon's own
  interval decides when to try again, and a distinguishable error would
  be a tell.
- **The decoy pool is a copy**, because its original lives in
  `server.py` and that import is forbidden. One more pair in the
  existing sync class holds the copy against the server's, with the same
  reasoning the payload-field copies carry.

### Looking like the server

| Property | Value | Why |
|---|---|---|
| HTTP version | `protocol_version = "HTTP/1.1"` | werkzeug with `threaded=True` serves 1.1; the stdlib default of 1.0 changes keep-alive and chunking behaviour visibly. |
| `Server` header | injected at spawn from the running server's own banner; an explicit `server_header` setting wins | A listener container has no werkzeug to ask, and a banner **stored** in `listeners.json` would go stale the first time werkzeug is upgraded — a listener advertising one version in front of a server advertising another is the anti-goal exactly. So `Supervisor` takes the banner the way it takes the listener token and adds `--setting server_header=…` for an https spec that does not carry one. An operator who sets it by hand keeps their value: wanting to look like nginx behind a redirector is legitimate. It is not a secret, so argv is the right channel. |
| Cover answer | `{"status":"ok","version":"2.1.0"}\n`, `200`, `application/json` | Byte-identical to `_fake_response()`. |
| `GET`, `OPTIONS`, `DELETE`, any path | the same cover answer | What the agent socket's `before_request` hook does. |
| Request ceiling | a stated maximum body, refused with the cover answer | The convention in this package: a class-level cap on anything a sender can grow. The team server's own is 128 MiB. |

### TLS

- `cert_file` and `key_file` are **accepted** settings, both or neither.
  Both → `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` with
  `load_cert_chain`, the same two calls the team server makes. Neither →
  plain HTTP, which is the right shape behind a redirector that
  terminates TLS itself (`docs/REDIRECTOR.md:108-120`). Exactly one →
  refused by the registry, with the missing name in the sentence.
- **The listener never mints a certificate.** The console offers
  *Generate a self-signed pair*, which the **server** performs with the
  machinery it already has, writes under `data_dir` at `0o600`, and
  stores as the two paths. A listener that could write key material
  would be a listener holding a secret.
- `SSLKEYLOGFILE` is honoured if set, as both the server and the beacon
  already do, so a lab capture can be read.

### Settings and validation

```python
"https": (HttpsListener, (), ("cert_file", "key_file", "server_header",
                              "max_body_bytes"))
```

No required settings: a plain-HTTP listener behind a redirector is a
legitimate deployment. Two rules the generic checker cannot express get
their own clause, keyed on the transport the way `build` already keys
`listener_token` on `"dns"`:

- `cert_file` without `key_file`, or the reverse → refused.
- `max_body_bytes` that is not a positive integer *in a string* →
  refused, with the value in the message.

Both refusals follow the registry's house style: a `ValueError` naming
the listener, the offending value, and the consequence.

### Socket activation

`__main__.py:154` becomes a table — `smb` and `https` are stream, `quic`
and `dns` are datagram — so a privileged port can be declared by a
`.socket` unit and handed over, which is how `raccoon-listener-https`
reaches 443 without a capability. The refusal text keeps its shape and
names the kind it wanted.

### What the existing tests then demand

Because thirteen existing fences key on `transport_names()`, this round
also adds: a `raccoon-listener-https` service in
`software/c2/docker-compose.yml` matching the posture of its three
siblings (off host network, published not bound, no capabilities,
non-root, `no-new-privileges`, profile-gated, no key in the
environment); `services/raccoon-listener-https.socket` and `.service`
with the privileged port on the socket unit and no secret on the command
line; `tools/listener_lab.py` learning an HTTPS beacon config and relay
shape so `available_transports()` still equals `transport_names()`; a
commented, `enabled: false` example in `configs/raccoon.yaml`; and the
transport in `docs/LISTENERS.md`.

## The console

### Where it sits

Not inside the agent view. The drawing the operator approved showed a
segmented control beside the terminal, and that is where it cannot live:
`renderAgentView` assigns `#content.innerHTML` wholesale on every agent
click (constraint 16), so a console mounted in there is wiped by
selecting an agent and does not exist at all before the first one is
selected — which is exactly when an operator needs to create a listener.

So the console follows the **operator shell's** precedent, the one other
full-area view this page has: its own element under `.main`, a sibling of
`#content`, shown by hiding `#content` and hidden by showing it again.

```
 .main
   #content              ← renderAgentView keeps owning this, untouched
     agent header
     .toolbar            ← agent.js still mounts here
     .terminal + input line
   #listener-view        ← new sibling; shown with #content hidden
     [ Terminal | Listeners ]   ← the switcher, in the console's own header
     toolbar: New… Start Stop Restart Payload…
     the table
     the detail line
```

The switcher the operator saw is kept, in the console's own header
rather than in `#content`: *Terminal* hides the console and brings
`#content` back exactly as it was, because nothing in `#content` was
ever disturbed. The header's antenna button and every header pill open
the console. `showListeners()` and its overlay are removed, and the two
fences that pin the old dialog's markup move to the view.

The console works with no agent selected and with no agents at all. That
is a requirement, not a side effect: a server with nothing checked in yet
is the normal state of a server on which someone is about to create their
first listener.

### The table

| Column | Source | Note |
|---|---|---|
| NAME | `entry.name` | the operator's word, the one `start`/`stop` use |
| TRANSPORT | `entry.transport` + its distinguishing setting | `dns c2.lab`, `smb msrpc_6e2f`, `https tls` or `https plain` — the values the payload form needs, which the API does not return today and will |
| BIND | `bind_host:bind_port`, or the implant identity for a carrier | a carrier binds nothing; its row keeps the shape it has |
| STATE | `entry.state` | `running`, `stopped`, `died`, `unmanaged` |
| HEALTH | derived, below | the dot, and the only new judgement in the row |
| UPTIME | from `detail` / `uptime_seconds` | |
| COUNTERS | `entry.counters`, keys rendered generically | per transport by design; the page must not know which keys a transport has |
| ORIGIN | new | `yaml` or `console`, so an operator can see which listeners a restart would keep without the console |

Row zero is the team server's own beacon socket: transport `https`,
`bind` from `--host`/`--port`, state `running`, health from the process
it is, counters blank, origin `launch flag`, and no Start or Stop. It is
marked as built in, in words, because a row that looks controllable and
is not is the worse lie.

Sorting is client-side on any column. The selected row's `detail` —
`"exited with code 1: address already in use"`, `"running, but its
control socket did not answer"`, the DNS tasking-only warning — is one
line under the table rather than crammed into a cell.

### Health

| Dot | When | Reading |
|---|---|---|
| green | `running` and the control socket answered | serving |
| yellow | `running`, control socket silent | the process is alive and cannot be asked; its counters are stale, not zero |
| orange | `died` | with the exit reason and its stderr tail in the detail line |
| grey | `stopped` or `unmanaged` | configured and not serving; nothing is wrong |

Quiet counters are never a fault: a listener with no beacons is the
normal state of a listener.

### The toolbar

*New…*, *Start*, *Stop*, *Restart*, *Payload…*. Start and Stop act on
the selected row through the existing route, unchanged. **Restart is two
calls from the page**, stop then start: the route's refusal *"the only
actions are start and stop"* exists so that what a panel button can do
is readable in one line, and a third verb would spend that.

## Quick setup

*New…* opens a form over the view:

```
Transport  ( https | smb | quic | dns )
Port       [ 8443 ]                        ← the only other required field
Name       [ https-8443 ]                  ← proposed, editable
▸ More
    Bind host          [ 0.0.0.0 ]
    Relay URL          [ computed, read-only unless unfolded ]
    TLS                ( none | certificate files | generate a self-signed pair )
    DNS zone / SMB pipe name                ← only for the transport that takes it
    Max body bytes
```

- **The relay URL is computed, not asked.** It is this server's beacon
  socket, which the page already knows from `/api/server/config`; DNS
  takes the socket root and the others the full `/api/v1/beacon` path,
  the asymmetry `docs/LISTENERS.md:488` records. The scheme follows
  `cfg.ssl`, the way `bgDefaultCallbackUrl` already picks one.
  **On an `--ssl` server the form says what it cannot fix:** `relay()`
  verifies the chain (constraint 17), so a self-signed server
  certificate makes every relay fail — the operator needs a real
  certificate on the beacon socket, or a relay URL pointing at something
  that terminates TLS properly. This is true of hand-written YAML
  listeners today and goes into `docs/LISTENERS.md` as a known limit
  beside the note that is already there; the console's job is to stop it
  being a surprise, not to fix `relay.py`, which is the one module whose
  stated property is that it decides nothing.
- **A DNS listener is refused without the listener token**, by the same
  sentence the next start would use. The rule lives in `main()` today
  (constraint 18), so it moves into a small shared refusal that
  `_build_supervisor` and the create route both call. Without that move
  the console would accept a DNS listener on a tokenless server, Create
  would succeed and Start would fail with a stderr tail — which is
  precisely the promise this section makes being broken.
- **The name is proposed** as `<transport>-<port>` and checked for
  collision as it is typed.
- **Validation is the YAML's validation.** The route builds a
  config-shaped dict — the YAML's listeners plus every stored one plus
  the new entry — and calls `load_listeners` on the whole list. So a
  duplicate name, a wildcard that collides with a specific bind, a
  relay URL on the port being bound, a required setting that is blank,
  and a setting the transport does not take are all refused by the code
  the next start would run, in its own words, and the console shows the
  sentence as it came.
- **Then it starts, if asked.** *Create* and *Create and start* are two
  buttons, because a listener on a privileged port may need a socket
  unit first and failing to start is not failing to create.

### The API

| Route | Verb | Answers |
|---|---|---|
| `/api/server/listeners` | `GET` | as today, plus `settings`, `relay_url`, `origin`, and row zero |
| `/api/server/listeners` | `POST` | the created row, or `400` with the validator's sentence |
| `/api/server/listeners/<name>` | `DELETE` | `409` while it is running, `404` when nothing owns the name |
| `/api/server/listeners/<name>/<action>` | `POST` | unchanged: `start`, `stop`, nothing else |
| `/api/server/listeners/certificate` | `POST` | mints a self-signed pair under `data_dir`, answers the two paths |

Operator socket only, like every route on this panel: the agent socket
serves the beacon endpoint and the DNS tasking route and nothing else,
which matters more here than anywhere because these routes start
processes and write files.

`Supervisor` grows `add(spec)` and `remove(name)` beside `start`, `stop`,
`status` and `stop_all` — same lock, same refusal style, `remove` refusing
while a child is alive, both refusing when `managed` is false. The fence
that holds the route to four supervisor methods grows to six, with the
reason recorded next to the list, and `tools/demo_env.py`'s stand-in
grows them too, or the console would answer 500 under the one environment
the figures are shot from — the defect this panel already had once, on
2026-12-01.

**There is usually no supervisor to grow.** Without `--config`, or with
a config whose listeners are all the shipped `enabled: false` examples,
`_build_supervisor` returns `None` (constraint 15) — so on the commonest
deployment *New…* would have had nothing to act on, which is the
opposite of the intent. The supervisor is therefore **created on
demand**: when a create request arrives and there is none, the route
builds an empty one and the server holds it from then on.

That keeps the lazy imports honest rather than spending them. Their
docstring says the parsers are loaded "only by a deployment that
actually asked to manage some" — and an operator pressing *New…* is a
deployment asking. Nothing is imported by a server nobody asks. What
changes is `_NOTHING_CONFIGURED`: it stops being the end of the story
and becomes the empty state of a console that can act, so its wording
and the fence at `test_listeners.py:3380` move together.

### Persistence

`data_dir/listeners.json`: a list of entries in exactly the shape
`c2.listeners` takes, written through a temporary file and `os.replace`
at `0o600`, the way `replay-floors.json` already is. Read at startup
**before** the supervisor is built, merged after the YAML's own
listeners, and validated with them in one `load_listeners` call, so a
console listener that collides with a YAML one is refused at startup
with the same sentence the console would have shown. A file that cannot
be read or does not parse is a logged warning and an empty list, never a
refusal to start: an operator locked out of their own server by a
corrupt convenience file is the worse failure.

## Coming back after a restart

A console listener the operator had running comes back running. That is
new machinery, because nothing here has ever started a listener by
itself (constraint 14), and it is three small pieces:

- **`enabled` gets a runtime meaning, for these listeners only.** The
  console writes `enabled: true` into `listeners.json` when it starts
  one and `false` when it stops one, so the file records what was
  serving rather than what was once asked for. A YAML listener's
  `enabled` keeps meaning exactly what it means today: the panel reports
  it and nothing acts on it.
- **A start pass, after the supervisor exists and before the server
  serves.** Each stored listener with `enabled: true` is started, in
  file order.
- **A report for the ones that did not come up**, because a port taken
  at boot is the likeliest failure and a silent dead listener is the
  failure class this project fights hardest. Each refusal goes to
  `_log_event("STARTUP", …)` and the server log with the supervisor's
  own sentence — which already carries the child's stderr tail — and
  the row shows `died` with that detail, so the console says it too. The
  server still starts: one unbindable listener must not keep an operator
  out of their own team server.

The YAML's listeners are untouched by all of this. An operator who wants
a configured listener to bind at boot starts it from the console once,
which stores a console entry — or writes a systemd socket unit, which is
what the privileged-port path already is.

## The header

One pill per listener, as the operator chose, left of the agent count:

```
RACCOON C2        ● https :8443   ● dns :53   ● smb :445   ⟲ 0:42   4 agents  [icons]
```

- The dot is the health dot, same four colours.
- The title attribute carries the counters, the uptime and the detail,
  so the word behind a colour is one hover away.
- Clicking a pill selects the console view with that row selected.
- `⟲ 0:42` is the next due check-in across all agents —
  `_last_seen_ts + interval`, which `_tunnel_expected` already computes
  for the tunnel panel (`server.py:1108-1122`) — counting down in the
  page, turning amber when an agent is overdue. The same figure goes on
  each agent card, where that agent's own number belongs.
- Beyond four pills the row collapses to one summary pill (`3/5 ●`) so
  the header cannot push the icon buttons off a narrow window.

## Live rendering

One poll, shared. `/api/server/listeners` every 2 s while the console is
visible, every 5 s when only the header's pills need it, and nothing at
all while `document.hidden`. The countdowns tick in the page between
polls rather than being fetched.

The route caches `status()` for **one second**, because `Supervisor.status()`
makes a 5 s-timeout control-socket round trip per child while holding
the supervisor's lock: without a cache, two operators and a second tab
would queue behind each other and against *Start*. The cache is in the
route, not the supervisor — the lock's behaviour is a separate question
and not this round's.

## What the tests pin

New file `software/tests/test_listener_console.py` for the console and
the create path; the HTTPS listener's own fences join
`software/tests/test_listeners.py`, beside its three siblings.

**The transport**
- A real child on a free port: a beacon-shaped POST on a random path
  with the payload under a random one of the fourteen names comes back
  decryptable, through the real `ServerCrypto`.
- The cover answer is byte-identical to `_fake_response()` — status,
  headers, body, length — for `GET /`, `POST /` with no JSON, `POST`
  with JSON that carries no payload, `OPTIONS`, `DELETE`, and a path
  1000 characters long.
- `Server:` is the configured banner verbatim, and absent when unset.
- `protocol_version` is `HTTP/1.1`.
- TLS: a certificate pair minted in the test serves; one half of the
  pair is refused by the registry, naming the missing one.
- The module holds no key: no `cryptography`, no `ServerCrypto`, no
  `AESGCM`, no `decode_key` — the fence its three siblings carry.
- The AST import fence covers ten modules now, not nine.
- The decoy pool matches the server's, in the class that already holds
  the payload fields.
- Socket activation hands it a **stream** descriptor, and a datagram one
  is refused with a sentence naming the kind.
- `--setting max_body_bytes=2048` arrives as a string and is honoured.

**The console**
- The table's columns are the ones the API answers; no column reads a
  field the API does not return. (The fence the cut `BEACONS` column
  earns.)
- Row zero is present, marked built-in, and carries no Start or Stop.
- `#content .toolbar` still exists and is still the first `.toolbar`
  under `#content`, so `agent.js` still mounts.
- **The console opens with no agent selected and with zero agents**, and
  `#content` is untouched by it: selecting an agent while the console is
  open, then switching back to *Terminal*, gives the agent view exactly
  as `renderAgentView` left it.
- Restart issues exactly two requests, `stop` then `start`.
- Every icon-only control has a name; no emoji returns to the page.
  (The glass round's fences, extended over the new markup.)

**Create, validate, persist**
- A create request that duplicates a YAML listener's name is refused
  with `load_listeners`'s own sentence, and the console shows it
  unchanged.
- A wildcard bind colliding with a specific one on the same port is
  refused — the registry rule a hand-written form would not think of.
- A created listener is in `listeners.json` at `0o600`, and a server
  restarted on that `data_dir` has it, with `origin: console`.
- **A console listener that was running is running again** after a
  restart on the same `data_dir`; one whose port is taken at boot leaves
  the server running, appears as `died` with the bind error in its
  detail, and is in the startup log. A YAML listener with
  `enabled: true` still binds nothing at boot — the behaviour this round
  deliberately does not change.
- A corrupt `listeners.json` is a warning and an empty list, and the
  server starts.
- **A create request on a server started without `--config` works**, and
  a server nobody asks has imported neither `registry` nor any
  transport module — the lazy-import property, pinned the way
  `test_child_can_be_imported_without_loading_a_listener` already pins
  its neighbour.
- **A DNS listener is refused by the create route on a tokenless
  server**, with the same sentence `main()` uses, and the one refusal
  text has one home.
- **The relay URL the form computes carries the scheme of the running
  server**, and an `--ssl` server's form states the verification limit.
- `DELETE` while running is `409`; after `stop` it is gone from both the
  table and the file.
- The certificate route writes `0o600` and answers paths, never key
  material.
- The panel still reads nothing off a supervisor beyond the six methods,
  and `demo_env`'s stand-in has all six.

**Documentation**
- `docs/LISTENERS.md` describes the fourth transport, its settings, its
  cover answer and the banner, and still names every
  `transport_names()` entry and every `ListenerSpec` field.
- `docs/C2_DEMO.md` shows the console and the header pills, with
  storyboard steps so both are re-shot by
  `tools/capture_figures.sh stills` rather than taken by hand.

## Open calls the builder makes

- The exact HTTP server class inside `https.py`
  (`ThreadingHTTPServer` with a `BaseHTTPRequestHandler`, or a
  hand-rolled accept loop like `quic.py`'s), the concurrency bound, and
  the per-connection timeout — following whichever of `smb.py` and
  `quic.py` fits, and keeping this package's habit of a stated cap on
  anything a sender can grow.
- Counter names for the transport. The panel renders whatever keys
  arrive, so these are the listener's own; `requests_seen`,
  `exchanges_completed` and `cover_answers_sent` are the obvious three.
- The table's exact column widths, the collapse threshold for the
  header pills, and which column sorts by default.
- Whether the console's segmented control also remembers its choice
  across a reload (`sessionStorage`), which costs nothing and is not
  required.
- The shape of the self-signed certificate (subject, validity): match
  what `generate_adhoc_ssl_context` produces unless there is a reason
  not to.

## What the builder check found

A fresh engineer read this document on 2026-12-02 and reported six
places where they would have had to guess. One was the operator's to
answer and is in **Approaches** above; the other five are settled here,
and each one changed the design rather than its wording.

| What they asked | Where it landed |
|---|---|
| Can the console create a listener on a server started without `--config`? There is no supervisor to call `add` on. | Constraint 15 and *The API*: the supervisor is created on demand, which keeps the lazy-import property literally true instead of spending it. `_NOTHING_CONFIGURED` and its fence move. |
| Where does the console render, given that `renderAgentView` rewrites `#content` on every agent click? | Constraint 16 and *Where it sits*, rewritten: the console is a sibling of `#content` under `.main`, following the operator shell. The drawing the operator approved would have been wiped by selecting an agent. |
| Does "survive a restart" mean the row or the socket? | The operator's call: the socket, for console listeners only. *Coming back after a restart* is the new section. |
| What relay URL should the form compute on an `--ssl` server, when `relay()` verifies the chain? | Constraint 17 and *Quick setup*: the scheme follows the server, and the form states the limit it cannot fix. `relay.py` is not touched. |
| May the form offer `dns`, when the token rule is enforced in `main()` and not in the validator? | Constraint 18 and *Quick setup*: the refusal moves into one shared place both callers use, so the create route refuses what the next start would refuse. |
| Is `server_header` stored or injected? A stored banner goes stale on a werkzeug upgrade. | *Looking like the server*: injected at spawn, an explicit setting wins. |
