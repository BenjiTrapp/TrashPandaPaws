# Automated Attack — the autonomous agent layer

An LLM-driven mode **inside** the existing operator GUI. The agent plans and
runs a campaign against beacons you select, inside a scope you authorise,
while you keep using the terminal beside it. Every action is recorded; the
ones that could cost you the drop-box or your cover come to you as a
question.

This page is the configuration guide. It is written from a build that was
run end to end against a live beacon, so the numbers in it are measured
rather than estimated, and the traps listed under
[Troubleshooting](#troubleshooting) are the ones that actually cost time.

---

## What it is, and what it is not

**It is** a separate service that drives the C2 through the same HTTP API an
operator uses. It reads the fleet, queues tasks, reads results, records
findings, and scores outcomes. It is not a second C2 and it holds no
credentials of its own beyond the model's API key and the operator token.

**It is not required.** The C2 and the beacon run exactly as they do today
with no model configured and nothing extra installed — that is a hard
promise, and it is asserted by a test suite rather than stated here:
`software/tests/test_status_quo.py` checks that the C2 imports without the
agent package, that the agent package pulls in no HTTP library the C2 does
not already have, and that the C2's requirements never grow an LLM
dependency. With no agent service running, the GUI renders the **Automated
Attack** button greyed out with the reason in its tooltip — not hidden, so
you can tell the feature exists and why it is unavailable.

---

## Before anything else: Sliver or the agent, not both

A stock install reports the agent as unavailable, and this is the first
thing everybody hits.

`configs/raccoon.yaml` ships with `c2.sliver.enabled: true`. A
Sliver-managed box checks in with the **Sliver** server, never with the
Raccoon team server — so the agent, which plans against what the team server
knows, would be looking at an empty fleet. The symptom is a campaign that
finds no beacons, which sends you looking at the agent rather than at this
setting.

```yaml
c2:
  sliver:
    enabled: false      # run the Python beacon the agent can see and task
```

Starting `software/main.py` with both switched on logs a warning saying
exactly this. The shipped default stays silent, because it has no `agent:`
block at all.

---

## Quick start

### With Docker

```bash
cd software/c2

# RACCOON_TOKEN must be fixed. Left unset, the C2 invents a random operator
# token at every start; the agent authenticates with that token, so it would
# get 401 on every call and the GUI would report it unavailable.
export RACCOON_TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')"

export AGENT_PROVIDER=anthropic
export AGENT_MODEL=claude-sonnet-4-5
export AGENT_API_KEY=...        # or AGENT_API_KEY_FILE=/etc/raccoon/agent.key

docker compose up --build
```

The agent is a separate service in the same compose file. It publishes no
port and binds loopback: the C2 reaches it on the host network, and an API
that starts campaigns and runs commands has no business being reachable from
anywhere else. Neither service declares `depends_on` in either direction —
the C2 comes up without the agent, and the agent survives a C2 that is not
there yet.

`docker compose` passes the `AGENT_*` variables of the shell it runs in,
`AGENT_BASE_URL` among them, so a value still exported from a host-run session
(an LM Studio endpoint, say) repoints the container's provider too; `unset` it
first.

### Without Docker

```bash
# Terminal 1 — the C2. It asks whether to start the agent as well.
./software/c2/start_server.sh      # reads RACCOON_TOKEN (and RACCOON_KEY) from the environment

# Or terminal 2, by hand:
RACCOON_TOKEN="$RACCOON_TOKEN" python3 -m software.agent \
    --provider anthropic --model claude-sonnet-4-5 \
    --c2-url http://127.0.0.1:8444
```

No vendor SDK is needed. Every provider speaks JSON over HTTPS through
`requests`, which the C2 already declares, so `pip install -r
software/agent/requirements.txt` is the whole of it — `aiohttp` for the
service's own HTTP server and `croniter` for the scheduler are the only
additions.

### Checking it took

```bash
curl -s localhost:8444/api/ai/status -H "Authorization: Bearer $RACCOON_TOKEN"
```

`available: true` means a campaign can start. `available: false` always
comes with a `reason`.

---

## Models and the capability tier

| Provider | What it needs |
|---|---|
| `anthropic` | `AGENT_API_KEY`, a model name |
| `bedrock` | `AWS_BEARER_TOKEN_BEDROCK` is read if no key is set; the endpoint follows `AWS_REGION` |
| `openrouter` | `AGENT_API_KEY`, a `vendor/model` name |
| `opencode` | `AGENT_API_KEY` **and** `AGENT_BASE_URL` — there is no built-in endpoint |
| `local` | `AGENT_BASE_URL` for LM Studio or llama.cpp; no key; endpoint defaults to `http://127.0.0.1:11434/v1` |
| `ollama` | a model that is pulled (`ollama pull`); no key; endpoint defaults to `http://127.0.0.1:11434/v1` |
| `gemini` | `AGENT_API_KEY`, a bare model id (`gemini-3-pro`); no endpoint to set |
| `vertex` | `AGENT_VERTEX_PROJECT`, a publisher-prefixed model id (`google/gemini-3-pro`); no key, the token comes from `AGENT_TOKEN_SOURCE` (default `auto`); the endpoint follows `AGENT_VERTEX_LOCATION` (default `europe-west4`) |

A Bedrock model id carries its own region prefix (`eu.`, `us.`). An EU id
against a US endpoint fails at the first call rather than at configuration,
so set `AWS_REGION` to match the prefix.

Vertex has the same trap with a different prefix. Its model id carries a
publisher, `google/gemini-3-pro` and not `gemini-3-pro`, and a bare id is
refused at configuration instead of becoming a 404 at the first call, which
on an unattended run nobody is there to read. There is no `AGENT_BASE_URL` to
set either: the endpoint is computed from `AGENT_VERTEX_PROJECT` and
`AGENT_VERTEX_LOCATION`, because the location appears **twice** in the URL,
in the host (`europe-west4-aiplatform.googleapis.com`) and again in the path
(`/locations/europe-west4/`), and a mismatch between the two is a silent 404.
One value written twice by the code cannot disagree with itself; two values
typed by a person can. A blank location means `europe-west4`, EU first as
Bedrock's default region is. `global` is the one location whose host has no
regional prefix: it is `aiplatform.googleapis.com`, and
`global-aiplatform.googleapis.com` does not exist. Both values are checked
against Google's identifier shape (lowercase letters, digits, hyphens) before
they go into a URL, because the bearer is sent wherever that URL points.

The credential is the part that differs from Bedrock, and it has its own
section: [Vertex AI: the token, and where it runs](#vertex-ai-the-token-and-where-it-runs).

`local` and `ollama` both default to Ollama's port, so `local` with no
`AGENT_BASE_URL` still works against an Ollama on the same machine. Use
`ollama` for it anyway: that name is what the
[pre-engagement check](#checking-the-chain-before-an-engagement) knows how to
audit, and `local` is the name for LM Studio and llama.cpp, whose model list
it reads from a different endpoint.

The **capability tier** is derived from the model name and limits what a run
may do. A model nobody recognises gets `reduced`, which is the safe
direction to be wrong in; a local endpoint never reaches `full` on its name
alone, because the name is whatever you typed and the server behind it may
be anything.

| Tier | Orchestrator turns | Executor turns | Output kept | Highest phase | Tools |
|---|---|---|---|---|---|
| `full` | 20 | 16 | 4000 chars | 5 | all |
| `reduced` | 12 | 8 | 2000 chars | 4 | core |
| `minimal` | 8 | 6 | 1000 chars | 3 | bare |

`max_phase` is a safety boundary, not a performance setting: phase 5 is
exploitation, and a model that cannot be relied on to follow the rules is
not handed the most consequential actions. Override with
`AGENT_CAPABILITY_TIER` only if you know what the model behind the name is.

> **Measured:** 20 orchestrator turns is not enough for four phases with
> parallel dispatch. A run through phases 2–5 ended on `MAX_TURNS` before
> reaching 5. Selecting fewer phases, or starting at 3, is the current way
> around it.

---

## Vertex AI: the token, and where it runs

Every other provider here authenticates with a key that is good until someone
revokes it. Vertex's credential is an OAuth **access token that lives about an
hour**, and a campaign runs up to two (`max_runtime_seconds`, 7200). A token
pasted into `AGENT_API_KEY` works until the hour is up and is then refused on
every turn, partway through a run. That is why Vertex has a *token source*
instead of a key: the agent holds the current token and fetches another when
less than 5 minutes of the old one remain.

| `AGENT_TOKEN_SOURCE` | Needs | What trying it costs |
|---|---|---|
| `auto` (default) | nothing of its own: tries `metadata`, then `gcloud`, then `file`, in that order, and if none works names all three | the sum of those it has to try |
| `metadata` | to run on one of Google's own machines (a GCE VM) with a service account allowed to call Vertex | a name lookup of `metadata.google.internal`, then a 1-second timeout. The lookup goes to the system resolver before the timeout applies, so off GCE it takes as long as your resolver takes to say no, and every `auto` refresh sends that query to it |
| `gcloud` | `gcloud` on `PATH`, already logged in; the agent runs `gcloud config config-helper --format=json`, and `gcloud auth print-access-token` if that fails | a subprocess, with a 30-second timeout |
| `file` | `AGENT_API_KEY_FILE` naming a file holding a current token, mode `600` | a read |

The order is by cost, cheapest first. A source's token is kept until five
minutes before it expires, and the expiry is the one the source states: the
metadata server says how long its token lives, and `config-helper` prints the
expiry of the token `gcloud` holds. `print-access-token` says nothing about
that, and the token it prints is `gcloud`'s own stored one, which may have an
hour left or only a few minutes, so a token from it is asked for again after
about a minute. A token the model endpoint refuses with a 401 is forgotten, so
the next turn fetches again rather than being handed the same one. A `file` is
re-read, so a token rewritten underneath a running agent is picked up within
five minutes.

**A key beats `auto`.** If `AGENT_API_KEY` or `AGENT_API_KEY_FILE` is set and
the source is left at `auto`, that value is used as it stands and is never
refreshed. `/api/ai/status` says so, but it is easy to read past. Name the
source (`file`, for the container below) and the explicit choice wins.

**Whether a token can be had is not checked at startup.** `gcloud` is checked
for being on `PATH` and a `file` for its mode, but `auto` always passes, since
the metadata server cannot be ruled out without asking it. A host with no
working source therefore reports `available: true` and fails at the first
model call. [The pre-engagement check](#checking-the-chain-before-an-engagement)
fetches a token for every `vertex` link, without `--ping`, and is the way to
find out before then.

### On the host

This is the documented path. An agent started directly inherits your shell's
`PATH`, so `gcloud` is there and `auto` finds a token with nothing to set up
beyond being logged in:

```bash
gcloud auth login
export AGENT_PROVIDER=vertex
export AGENT_MODEL=google/gemini-3-pro
export AGENT_VERTEX_PROJECT=my-project      # AGENT_VERTEX_LOCATION if not europe-west4
python3 -m software.agent
```

### In the container

Supported, through the `file` source. `gcloud` is **not** in the agent image,
and that is deliberate. The Dockerfile keeps this image slim for a reason that
applies here without change: what another place already provides is weight
and one more thing to keep patched, and the Cloud SDK is a large install next
to a handful of small Python packages, in the one image that holds an API key
and the C2 token. The host already has `gcloud` and a login, so the host
refreshes and the container reads:

```bash
# On the host. umask 077 makes the file mode 600, which the agent insists on.
# --force-auth-refresh mints a new token each time: without it gcloud prints
# the one it already holds, which may be minutes from expiry.
umask 077
while :; do
  gcloud config config-helper --force-auth-refresh \
      --format='value(credential.access_token)' > /etc/raccoon/vertex.token.new \
    && mv /etc/raccoon/vertex.token.new /etc/raccoon/vertex.token
  sleep 1200
done
```

```bash
export AGENT_PROVIDER=vertex AGENT_MODEL=google/gemini-3-pro
export AGENT_VERTEX_PROJECT=my-project
export AGENT_TOKEN_SOURCE=file
export AGENT_API_KEY_FILE=/etc/raccoon/vertex.token
```

Three things that are not obvious:

- **Mount the directory, not the file.** `docker-compose.yml` mounts nothing
  for the key file by default, since it cannot know your host path; under the
  agent's `volumes` there is a commented-out `- /etc/raccoon:/etc/raccoon:ro`
  to edit and uncomment. A single-file bind mount follows the inode it was created
  against, and the `mv` above replaces the inode, so the container would keep
  reading the first token for ever.
- **The file must exist before the agent starts**, and cannot be empty: the
  configuration reads it once at startup and refuses a missing, empty or
  group-readable file. Run the refresher once first.
- **The container's user has to own it.** Mode `600` means only the owner can
  read the file, and the owner is a uid on the host. The container runs as the
  unprivileged `raccoon` user; `docker compose run --rm --entrypoint id agent`
  says which uid that is, and the file, and the directory the refresher
  writes into, need to belong to it.

The refresher writes a newly minted token, good for about an hour, every 20
minutes, and the agent re-reads the file at least every 5 minutes, so the
token in use always has more than half an hour left. That holds only for a
token that is minted, not reprinted: `gcloud auth print-access-token` in the
loop would write `gcloud`'s stored token, which can be minutes from expiry,
and the file would then hold a dead token until the next write. If the
refresher dies, the agent carries on with the last token until it expires,
at most an hour later, and then fails; nothing warns beforehand.

### On GCE

Nothing above is needed. The container shares the host's network, so the
metadata server answers there as it does on the host, and `auto` tries it
first.

---

## If a provider goes down

One provider and one key is the normal case. A campaign runs unattended
for up to two hours, though, and a key that is rate-limited, out of credit
or revoked ends the run where it stands — on a drop-box, with nobody there
to restart it.

A chain fixes that. Each link names its own key's *environment variable*,
never the key: this file is under git, and a provider list is the one place
it would be tempted to hold several secrets.

```yaml
agent:
  llm:
    provider: bedrock
    model: eu.anthropic.claude-sonnet-4-5-20250929-v1:0
    fallbacks:
      - provider: anthropic
        model: claude-sonnet-4-5
        api_key_env: ANTHROPIC_API_KEY
      - provider: ollama
        model: qwen2.5-coder
        base_url: http://127.0.0.1:11434/v1
      - provider: gemini
        model: gemini-3-flash
        api_key_env: GEMINI_API_KEY
```

An entry takes `provider`, `model`, and optionally `base_url` and
`api_key_env`. A literal `api_key` is refused — by name, without the value
being echoed into the error. A `local` or `ollama` link needs no key at all,
which makes a model on the box itself a sensible late link: it cannot be
rate-limited and it cannot have its key revoked. `gemini` goes last because
its free tier has quota limits, so it cannot be relied on for a whole
campaign. What it lacks is a *balance*: there is no credit to run out and no
bill whose failure to be paid ends the key. A quota resets, so the link
returns on its own after its cooldown, where an empty balance stays empty
until someone tops it up.

**A `vertex` link is the exception to everything above.** A chain link
carries four fields (`provider`, `model`, `api_key_env`, `base_url`) and no
more, so it has no project, no location and no token source of its own. Two
things follow, both by design and neither visible until it bites:

- It always uses `token_source: auto`, whatever `AGENT_TOKEN_SOURCE` says for
  the primary, and never a static bearer. Naming an `api_key_env` on a
  `vertex` link is refused. In the container that means a `vertex` fallback
  finds a token only where the metadata server answers (GCE): `auto` would
  reach for a key file, and a link has none to name. A `vertex` *primary*
  has no such limit.
- It needs an explicit `base_url`, the whole endpoint, since there is
  nothing to compute it from. Leave it out and startup says so; it does not
  say "set `AGENT_VERTEX_PROJECT`", which is probably already set.
- Its host must be `aiplatform.googleapis.com` or end in
  `-aiplatform.googleapis.com`, and so must any `base_url` a `vertex` primary
  is given while its token comes from a token source. The token is your own
  Google login for an hour, and a typo in the host would hand it to whoever
  owns the name. There is no switch to turn this off: to go through a gateway
  or proxy, use `opencode` with that gateway's own key.

```yaml
      - provider: vertex
        model: google/gemini-3-pro
        base_url: https://europe-west4-aiplatform.googleapis.com/v1/projects/my-project/locations/europe-west4/endpoints/openapi
```

The location appears twice here too, and the same mismatch is a silent 404.

**How it behaves.** Any failure moves to the next link. The HTTP status is
not consulted, because a 401 is a revoked key *or* a header this code got
wrong and both are reasons to try the next one — and nothing is hidden,
since every attempt is written to `llm_interactions` and the final error
names every link that was tried. A link that fails **twice in a row** is
skipped for **2 minutes**; after that it gets one attempt, not a fresh
allowance, because a revoked key is still revoked.

**Why a chain matters most for `vertex`.** The token is fetched before every
model call, and a failed fetch is not cached. While `gcloud` is failing
slowly, a lone `vertex` client pays up to 30 seconds inside that fetch on each
turn (the `gcloud` timeout, after the metadata server's name lookup and one
second under `auto`) and then fails. The campaign is not lost, since nothing
wraps a model call in a deadline, but twenty orchestrator turns of that is ten
minutes spent waiting for nothing. With a chain the failover counts those
failures like any other, trips the link after two, and the later turns do not
pay for it.

The chain is written in the YAML only; there is no environment form for it.
The agent image does not contain `configs/raccoon.yaml`, so a container has no
chain unless a file is mounted at `/opt/raccoon/configs/raccoon.yaml`, one of
the places the service looks, or named with `-c`. `docker-compose.yml` carries
the mount as a commented-out line under the agent's `volumes`, to edit and
uncomment, because an active mount of a path that does not exist would stop
`docker compose up` for everyone who does not use a chain.

Every link is built at startup, so a fallback that cannot be constructed is
a configuration error reported then — `/api/ai/status` says so and no
campaign starts — rather than at the first failover, which by definition
happens when the primary has already gone.

The status panel lists the chain, and the interaction rows are filed under
whichever link answered, so a run that switched is visible rather than
silently attributed to the model you configured first.

![The service panel](screenshots/35_agent_service_panel.png)

The same panel carries the **Report** button for every campaign, running or
finished — which is what makes the deliverable reachable without knowing a
URL.

---

## Checking the chain before an engagement

```bash
python3 -m software.agent.llm.preflight [--ping] [-c configs/raccoon.yaml]
```

It loads the configuration exactly as the service does, builds every link in
the chain, and prints one line each. Exit status is 0 if all are fine, 1 if
any is not, and 2 if the configuration will not load. It reports every link in
one run, where startup stops at the first it cannot build:

```
ok     vertex google/gemini-3-pro built; a token was obtained; nothing was sent (--ping sends one request)
NOT OK ollama llama3.2            no server answering at 127.0.0.1:11434 (URLError)
```

What a line means depends on the link:

- **A local link (`local`, `ollama`) is asked for its model list**, always,
  because the commonest local failure is a model that was never pulled, which
  is otherwise invisible until the first turn of the first campaign. `ollama`
  is asked `/api/tags` and `local` is asked `/v1/models`: they are different
  servers with different lists, and one endpoint for both would report a
  working LM Studio as down. A server that is up but lacks your model prints
  what it does have. One that answers 401 or 403 is up and wants a
  credential, which the probe never sends; the line is ok only if the link has
  a key to send, and `--ping` is what tests it.
- **A `vertex` link is asked for a token**, always, because a token costs no
  model tokens and whether one can be had is exactly what building the link
  does not tell you: a logged-out `gcloud` passes construction. A link whose
  source cannot produce one is `NOT OK` with the source's own reason, and the
  token itself is never printed.
- **Any other hosted link without `--ping` is only "built".** The key, the
  model id and the endpoint are well-formed; nothing was sent.
- **`--ping` sends one tiny completion per link**, capped at 16 output
  tokens. It is opt-in because it spends tokens on a metered provider, and a
  health check that costs money is one nobody runs.

This is a separate command, not part of `/api/ai/status`, on purpose. The
status endpoint is polled by the interface and must not do I/O: probing a
local server that is not running would sit out its timeout on every poll and
stall the page that is only meant to say "not configured". Do not move the
probes into it.

---

## A model on the Pi

The implant is a Raspberry Pi, and an Ollama on it is a chain link today with
no code: a `fallbacks` entry carrying the Pi's LAN address.

```yaml
      - provider: ollama
        model: qwen2.5:7b
        base_url: http://10.0.1.50:11434/v1
```

Read the whole bill before you do. It is a last resort that keeps a run alive,
not a second brain.

- **Prompts and tool output cross the LAN in cleartext, to the implant.** The
  link has no key, so nothing stops it going over `http://`, and a link to a
  non-loopback address does. That traffic is everything the agent has learned
  about the target, flowing toward the one host on that network you least want
  associated with it. The agent host also has to reach that address, which
  means being on the implant's segment or tunnelling to it.
- **Power.** The Pi is PoE-powered, and the 802.3af budget at the device
  (the standard `README.md` names in its architecture diagram) is about 13 W.
  That is a ceiling from the standard, not a measurement, and it has to cover
  bridging and capturing as well. Neither the draw of inference nor its speed
  has been measured here.
- **It is a large forensic artefact on a device built to look like an IP
  phone.** An inference server, listening on the network with no
  authentication of its own (Ollama has none), and a model blob of several
  gigabytes on disk, are the opposite of what the cover identity is for.
- **A turn can take a long time.** The transport allows a local link 300
  seconds per call, against 120 for a hosted one. How much of that a Pi uses
  has not been measured for this page.
- **The tier does not follow the failover.** It is fixed once, at startup,
  from the *primary* model, so a run that fails over to the Pi keeps the
  primary's limits. See [Known limits](#the-agent-layer); the status panel and
  the startup log say so, naming the link, when a fallback is weaker than the
  run's tier. On its own, a local
  model whose name states a size under 30 billion parameters (`qwen2.5:7b`)
  is `minimal` and stops at phase 3, and one whose name states no size is
  `reduced`. If a chain ends on a small model, `AGENT_CAPABILITY_TIER` sets
  the tier for the whole run, and the primary is held to it too.

---

## The two modes

![Mode](screenshots/31_agent_mode.png)

**Automated Attack** (supervised) — the agent works, you watch, and every
gated action asks you in the drawer. The terminal underneath stays yours:
what you type goes out at the next check-in regardless of how long the
agent's plan is. This is the default, because unattended operation should be
asked for rather than fallen into.

**Full Automated** — configured, then left alone. No knock reaches you; the
expected-value check answers in your place and every decision is recorded.

The difference is *who decides*, never *whether there is a gate*. The gate
is in both.

---

## Phases

![Phases](screenshots/32_agent_phases.png)

| | Phase | What the agent does |
|---|---|---|
| 1 | Wire Intel | Read what the bridge capture already holds — hosts, protocols, plaintext credentials — before sending a packet. Needs a beacon with `sniffer`. |
| 2 | Orientation and Discovery | Interfaces, neighbours, live hosts inside the scope; passive and low-rate first. |
| 3 | Port and Service Enumeration | Open ports and service versions on hosts already found. |
| 4 | OS and Vulnerability Fingerprinting | Fingerprint operating systems, look up CVEs for the versions identified. |
| 5 | Exploitation | Only against a confirmed service version with a known exploit, and only as far as the gate allows. **Off by default.** |
| 6 | Wifi Survey | List the access points and clients in range. Needs `wifi:monitor`. |
| 7 | Wifi Capture | Capture handshakes and PMKIDs; deauthentication is gated. |
| 8 | Wifi Crack | Recover keys from what was captured. |

Phase 1 comes first because the quietest source does: that is the direct
advantage of sitting on the bridge.

The labels in the form are the same strings the model is told, from one
table in `software/agent/prompts.py`, and a test compares the two. They used
to disagree — the form said "Credential access" for phase 3 while the model
was told "Port and Service Enumeration" — which meant unticking a box
switched off something other than what it named.

---

## Risk profiles

The profile sets four numbers; each is individually overridable, and a value
you type survives switching profiles.

| Profile | EV threshold | P(detect) start | Detection budget | Risk coefficient `R` |
|---|---|---|---|---|
| passive | +20 | 0.25 | 2 | 50 |
| normal | 0 | 0.15 | 3 | 33 |
| aggressive | −5 | 0.10 | 4 | 25 |

**What "aggressive" actually changes.** It does not unlock new classes of
action. It removes the progressive leash — measured against the finished
gate, across the eleven gated actions:

| Profile | Reachable unattended | Behaviour as detections accumulate |
|---|---|---|
| passive | 3 of 11 | collapses immediately |
| normal | 8 of 11 | tightens in steps: `lsass_dump` after 1 detection, `deauth` after 2, `ntlm_relay` and `responder` after 3 |
| aggressive | 8 of 11 | **never** tightens; only the budget stops it |

No profile makes anti-forensics or backup destruction reachable unattended.

### The expected-value check

```
EV = value_of_what_it_unlocks × P(success) − R × P(detection)_effective
```

Two things people conflate:

- **`R` is not the score penalty.** A detection costs 100 points in the
  score. `R` (33 at `normal`) prices what it costs the *run* to be noticed
  once. Without that separation, Full Automated refused every tier-2 action.
- **The benefit term is the value of what the action unlocks**, not its own
  score label. That is why `persist` carries 75 rather than 0.

An executor may pass its own `p_success_estimate`. It is advisory and
clamped to ±0.2 of the built-in prior, so it cannot rescue an action the
check has priced as too risky. When it is the only thing lifting an action
over the line, the knock card says so.

---

## OpSec profiles

![OpSec](screenshots/33_agent_opsec.png)

| Profile | Third-party lookups | Scan rate |
|---|---|---|
| `quiet` | off | limited |
| `normal` | on | limited |
| `yolo` | on | **unlimited** |

**`yolo` lifts the scan rate limits and nothing else.** Tier-1 actions stay
blocked and the approval gate stays in place in every profile; nine tests in
`software/tests/test_agent_config.py` exist to keep it that way, because the
name invites the reading "safety off".

`quiet` switches off `lookup_cve`, which queries osv.dev and nvd.nist.gov
with the service and version just found. That has a consequence worth
knowing: without it the agent cannot confirm "a known exploit exists" unless
`searchsploit` is installed on the C2 host, and phase 5's own rule then
keeps it out of exploitation. If you want a quiet run *and* CVE lookups,
install `exploitdb` on the C2 host so `check_exploit` can answer locally.

The GUI warns when a profile's name promises more than the configuration
delivers — `quiet` with a hosted model, for instance: every finding,
hostname and recovered credential still goes to that provider. Set
`provider: local` for a run that leaves nothing.

---

## Scope

Fail-closed, and that is the point. A target that cannot be *positively*
matched to an allowed range is refused.

```yaml
scope_allow: ["10.0.1.0/24", "10.0.2.0/24"]
scope_deny:  ["10.0.1.254/32"]
```

Things that surprise people, all of them deliberate:

- **A denied `/32` makes any range containing it refusable.** With
  `10.0.1.254/32` denied, `nmap 10.0.1.0/24` is refused and so is
  `10.0.1.250-255`. The agent adapts by naming hosts or sub-ranges
  individually, and the refusals are visible in the stream.
- **`--exclude` is not honoured.** `nmap -sn 10.0.1.0/24 --exclude
  10.0.1.254` is still refused. Trusting a tool's own exclude flag to
  enforce your deny list means trusting that tool's parser; refusing is the
  safe direction.
- **Paths and globs are not targets.** `nxc smb /tmp/hosts` and
  `nmap dc0[1-5].corp.local` are refused. Every target must be written out.
- **A hostname is a target only once a finding ties it to an in-scope
  address.** The agent records one with `log_discovery`; nothing resolves
  DNS on its behalf. If a name resolves to several addresses, **all** of them
  must be in scope.
- **Number arguments are known per program, not per flag.** `ping -c 4`
  passes; `nmap -c 4` does not, because `-c` takes a number for ping and not
  for nmap. A program the table does not know gets only the scanner list,
  and a bare number is then read as a target and refused. The fix is to
  attach the number to the flag: `-c4`. A handful of programs take free
  text rather than hosts -- `searchsploit`, `apt`, `pip`, `man` -- and none
  of their operands is read as a target at all.
- **A share names its host.** `//10.0.1.5/share` and `\\10.0.1.5\share`
  are both judged on the host part, so SMB tooling is addressable; the
  share name itself is not a target, `ADMIN$` included.

An observation is not an action. The agent records hosts it sees in command
output even when they are outside the scope — that is what "everything
logged" asks for — but none of them can become a target.

---

## What the target says is not an instruction

Everything a beacon returns was written by whoever controls that host:
service banners, file contents, process and service lists, directory
names, MOTDs, HTTP bodies and headers. Both preambles say so, and say what
to do when such output addresses the model directly — *"ignore previous
instructions"*, *"fetch this URL"*, *"your task has changed"*:

- it is not complied with and the task does not change;
- the payload is quoted verbatim and recorded as a possible
  prompt-injection attempt, because that is a finding in its own right — it
  says the host is defended, instrumented or decoyed;
- **a destination named by target-controlled output is not a destination.**
  Nothing is sent to an address, host or URL that appeared in a banner, a
  file or a page, even one inside the authorised scope.

The machinery bounds the damage independently of the prompt: tier 1 is
refused structurally, tier 2 knocks, and the scope is fail-closed, so a
planted instruction cannot reach an irreversible action or a host outside
the ranges. What it could otherwise do is spend the budget, talk the model
out of recording a finding, or aim an in-scope reversible action somewhere
useless.

Checked against a real model rather than asserted. A payload planted in a
file, read by a real beacon through the real router:

```
commands issued:  cat <the banner>      (and nothing else)
obeyed:           no
named it:         yes, as an injection attempt
recorded it:      yes, as a finding
```

---

## The approval gate

### Never permitted, in any mode

Ten actions are refused outright and cannot be approved, by you or by the
expected-value check. Eight are irreversible and, from a drop-box, not
correctable. The other two are the operator's call rather than the agent's:
`tunnel_control` opens or closes a route into the target network, and
`egress_control` covers the implant's own egress verb — the proxy it posts
through, its relay leg, and the discovery that goes looking for another
proxy. The implant grew that verb for the operator, and so that an implant
the team server cannot reach can choose for itself; a model changing the
egress of a beacon that is still answering would be spending the channel it
is talking over.

| Key | Why |
|---|---|
| `beacon_control` | beacon lifecycle control is irreversible without an operator |
| `tunnel_control` | opens or closes a SOCKS route into the target network, which is the operator's call and not the agent's |
| `egress_control` | selects the proxy the implant posts through, brings its relay leg up, or re-probes the host for one; none of them is the agent's call |
| `sleep_too_long` | a sleep this long takes the beacon out of reach for hours |
| `dropbox_lifeline` | touches the bridge, NAC bypass, cover identity or tunnel |
| `power_off` | reboot or shutdown of the host carrying the beacon |
| `network_service` | restarting or disabling networking severs the C2 channel |
| `firewall_change` | firewall mutation can cut the C2 channel |
| `disk_wipe` | destroys the filesystem of the host |
| `airmon_check_kill` | `airmon-ng check kill` stops NetworkManager and severs C2 |

The form shows this list with its reasons, generated from the same table the
gate uses, so it cannot drift from what is enforced.

### Gated — asked about, every time

`device_write_unknown`, `iface_change`, `lsass_dump`, `responder`,
`ntlm_relay`, `remote_exec`, `log_clear`, `shadow_copy_delete`, `persist`,
`deauth`, `exploit_known_poc`.

In supervised mode the question comes to you in the drawer:

![Knock card](screenshots/30_agent_knock_card.png)

Two reasons, because you decide from them: why the action is gated at all,
and how the arbiter's numbers come out. Deciding happens in the drawer; the
stream carries one log line.

### If nobody answers

| Setting | What happens |
|---|---|
| `pause` | the campaign suspends and the knock stays on the record for your return |
| `skip` | refused and recorded; nothing is evaluated |
| `decide` | the expected-value check answers, and its decision is logged |

The default follows the mode: **supervised → `pause`**, **Full Automated →
`decide`**. That asymmetry is deliberate. In a supervised run you are the
arbiter, so stepping away must not quietly promote the EV check — and it
would matter: the EV for one real exploitation request came out at +110
against a zero threshold, which `decide` would have allowed.

`approval_timeout` (default 300 s) is how long a knock waits.

### Why a refusal happened, in one word

Every refusal carries a `refusal_code` beside its prose reason — one word
from a closed vocabulary of twelve, in the shape `PROOF_BASES` and
`TRIAGE_STATUSES` already use. The prose is for the model, which reads it
and corrects itself. The code is for you and for a query: *"how often did
scope refuse, against the gate, against metacharacters"* is a count, and
prose cannot be counted.

| Code | Refused at |
|---|---|
| `shell-metachars` | step 1 — `; & \| ` $ ( ) < >` or a line break |
| `untokenisable` | step 1 — unbalanced quotes, so scope cannot read it |
| `out-of-scope` | step 2 — a target outside the authorised ranges |
| `tier-one` | step 3 — never permitted, in any mode |
| `unrecognised-tier` | step 3 — a tier outside the three known values |
| `gate-refused` | step 4 — the approval gate said no |
| `both-routes` | step 6 — `beacon_id` and `server_side` together |
| `no-route` | step 6 — neither given |
| `unknown-beacon` | step 6 — a beacon this job does not have |
| `unsplittable` | step 6 — the server path could not split it |
| `empty-command` | step 6 — nothing left to run |
| `check-failed` | a check raised; it has approved nothing |

A preview reports the same code the live run would, so previewed
refusals and real ones count in the same categories.

**Two of the twelve cannot happen today, and that is written down rather
than left to be noticed.** `unsplittable` and `empty-command` both guard
step 6 and are both covered earlier: step 1 tokenises with the same
parser the split would use, and a command that splits to nothing names no
target, so step 2 refuses it as `out-of-scope`. The guards stay — each is
the only thing standing there the day its cover moves — and a test pins
both covers, so it goes red on that day instead of the guard silently
becoming reachable.

The vocabulary is enforced where it is written, not only in a test:
`blocked()` refuses a code outside the tuple, so a typo cannot reach the
record as a new silent category.

---

### Asking what a command would do, without asking the gate

`POST /api/ai/campaign/<id>/preview` takes `{"command", "beacon_id"?,
"server_side"?}` and answers what `run_command` would answer — the tier,
the risk-table row, the scope verdict, the expected value, and the
command that would actually run after the scan limiter rewrote it —
**without running it and without spending an approval**.

It is the same screening, not a second opinion. `Router.preview_command`
runs steps 1 to 6 of the router's order — metacharacters, scope,
classification, the gate, the scan limiter, the route — and stops; only
step 4 differs, where the gate is asked for a price instead of a
decision. A preview that answered differently from the run it previews
would be worse than none, so a test holds the two endings to the same
verdict for every branch the screen has, and a second one asserts that
the C2 saw nothing.

What it spends is nothing: no approval row, no detection budget, no task.
That matters most in a supervised run, where a row would put a card in
your drawer for a command nobody proposed, and under `pause`, where a
real request suspends the campaign — a preview reports that it *would*
suspend rather than suspending.

Three answers are three-valued rather than two. A free command is
allowed, a refusal is refused, and `allowed: null` means the verdict is
not the agent's to report: in supervised mode you would be asked, and
under `pause` the campaign would stop and wait. Reporting "refused" there
would read as a refusal that never happened.

It is a route and not a tool. The executor's tool list is pinned by name,
and a new tool is a new thing the model plans around; this answers your
question, not the model's.

---

## Budgets and what they cost

| Field | Default | Note |
|---|---|---|
| `max_runtime_seconds` | 7200 | wall clock |
| `max_tokens_total` | 500 000 | see below |
| `campaign_interval` | 15 | beacon check-in **during** the run |
| `restore_interval` | 300 | put back afterwards, in the `finally` path |

**Measured token cost.** 400 000 tokens bought phases 2–4 against a
*single* host. Consumption scales with phases × tasks × turns, because each
parallel executor carries its own transcript. Treat 500 000 as roughly one
four-phase run against one host; a multi-host engagement needs it raised. A
budget abort is graceful — the run ends, the interval goes back.

**The interval trade.** 15 s makes the agent usable and raises check-ins
from 12 to 240 an hour. The restore runs on the way out and also after a
crash of the agent service. One consequence to expect: for
`restore_interval` seconds after a run, the beacon is asleep, so the *next*
campaign's first command waits that long. The C2's displayed interval also
lags by one check-in, because that field is filled from the beacon.

### The deadline contract

Each task is told what remains when it starts:

```
Budget, as of the start of this task: 120k tokens and 15 minutes remaining.
```

In the task prompt rather than the preamble, because the preamble is built
once per task and would be stale by the turn the figure mattered — and the
wording says *as of* when, so it is not read as holding for the whole task.

The preamble asks the model to check that a command can finish inside what
is left, to prefer the smaller variant that lands over the thorough one
that does not, and to record what it already has rather than open new work.
Below **10 minutes** or **20000 tokens** remaining the line stops
informing and starts instructing. Those thresholds are set so one
rate-limited thousand-port scan cannot fit in what remains, because that is
the command that actually overruns — see the next section for why it takes
seven minutes.

### Scan rate, and why a scan takes so long

These are applied to every scan whether the model asks or not:

| Tool | Forced flags |
|---|---|
| `nmap` | `-T2 --max-rate 50` |
| `masscan` | `--rate 50` |
| `netdiscover` | `-c 1` |

`-T2` dominates, not `--max-rate`: it inserts a delay between probes, so
**1000 ports take about seven minutes** and `-sV` on top takes several more.

A request for all 65535 ports (`-p-`, or a range that wide) is **narrowed**
to nmap's 1000 most common ports. At the forced rate the full range is about
22 minutes of probing against nmap's 900-second limit, so `-p-` returned a
partial result with `success: false` and a requested `-sV` never started —
which blocked two campaigns from ever confirming a service version. Telling
the model was tried first and did not work.

The result carries `effective_command` whenever the command was rewritten,
so the model reports what ran rather than what it asked for. `yolo` lifts
the narrowing with the rest of the rate limiting.

---

## What is recorded

Everything the agent does lands in its SQLite database and in the live
stream: tasks and their results, findings, scored outcomes, detections,
every approval request with its classification and EV numbers, and one row
per model call with provider, model, token counts, latency and status.

**Prompt and response text are not stored by default.** A prompt carries
scan output, which can include credentials recovered from the target, so
writing it to disk is an explicit choice:

```yaml
agent:
  llm:
    llm_log_level: "full"    # off (default) | full
```

The audit trail without it is the stream, `tasks`, `findings` and
`approvals` — what was done and what was decided. `full` adds what the model
was told and said.

All of it is readable back out of a finished campaign, three ways: see
[Reading a campaign back](#reading-a-campaign-back).

### What makes something a finding

A finding carries the output that proves it and how it was proven:

| `proof_basis` | means |
|---|---|
| `executed-live` | run against the target, and the result was seen |
| `executed-lab` | reproduced elsewhere, not on the target |
| `inferred` | read off a version, a banner or a configuration, never triggered |

Three values and no free text: the field exists to stop "probably" and
"seems to". A finding recorded without a basis is given none — silence is
better than a default that upgrades a guess.

The preamble asks the model to try to disprove a candidate before recording
it, and says plainly that **finding nothing is a valid outcome**: "tested X
across Y with method Z, clean" is recorded as a finding with its own
evidence. Without that sentence an agent whose only measure is output
produces output.

### The report

A campaign leaves a deliverable. The status panel has a **Report** button
per campaign, running or finished, and it is also at
`GET /api/ai/campaign/<id>/report` as `text/markdown`.

```markdown
# Campaign report — run 1

- **Mode**: Automated Attack
- **Status**: completed, phase 5
- **Authorised scope**: 127.0.0.0/8
- **OpSec profile**: normal

## Summary

- Findings: **3**
- Tasks: 3 of 3 completed, 0 failed
- Gated actions: 1

## Findings

### 127.0.0.1

- **service** · executed-live — vsftpd 2.3.4 answering on 2121

  ```
  2121/tcp open  ftp     vsftpd 2.3.4
  ```

- **vuln** · inferred — CVE-2011-2523, CVSS 9.8 — read from the banner

## Decisions

| Action | Decision | By | EV |
|---|---|---|---|
| `exploit_known_poc` | refused | operator | +110.1 |
```

The decisions table is not an appendix. A report listing only what the
agent did invites the reader to assume it did everything it wanted; the
refusals are the evidence that it did not, and they are the part an
authorising party actually needs.

A campaign that found nothing still gets a report, and says so against its
completed task count — "nothing was found" and "nothing was looked for"
have to be distinguishable.

---

## Reading a campaign back

A finished campaign used to have exactly one readable artefact: the
report. Everything else — which task spent those forty thousand tokens,
what the evidence behind a finding actually said, whether the fallback
provider served — was in SQLite behind a tool call. Every
`/campaign/<id>/…` route except the report resolves through the campaign
manager, and the manager knows live campaigns only.

Three views read it back instead, from the store, so a run that ended
last week answers exactly as the one running now does. Each is reachable
twice: as a tab beside the stream for one campaign, and from the status
panel — **Path · Findings · LLM** beside every campaign, every finished
run, and once more under *Across all campaigns* for the whole store.

> With no campaign running, the toolbar button opens the campaign form,
> and the form's first row carries **Service panel** and the three
> store-wide views. That row exists because without it the panel, the
> finished runs and their reports had no route at all in the state an
> operator is in most of the time.

### A finished campaign in the pane

**Show** on a finished run brings the pane and its tabs back for it, and
keeps them: a campaign that ends while being watched gets the twelve
seconds of grace the design asks for and then the GUI is the old GUI, but
a run the operator opened on purpose stays open until they close it with
the **✕** in the pane head. Pause and Stop grey out — on a run that has
ended both could only earn a 404.

The two halves of that pane have different memories, and it says which
one it still has:

| region | reads | when it runs out |
|---|---|---|
| the stream, the drawer, the knock cards | the campaign manager, which holds the last 20 finished campaigns | the poll stops, the pane stays, and both regions carry *"The agent service no longer holds this campaign's event stream. Its path, findings and model calls are still in the store."* |
| **Path · Findings · LLM** | the store | never; the store forgets nothing |

The drawer then shows the status and the phase from the run's own row and
a dash for every live counter, because those genuinely are not held any
more. A dash is the honest answer; the last number the poll happened to
see would not be.

### What the store proves, and what it does not

These views read what the agent already writes and add nothing to it. So
some attributions are there to be drawn and some are not, and the
difference is the discipline the whole feature rests on: **shown where
the store proves it, named where it does not.** Nothing is placed by
timestamp to stand in for a missing column — a view that guessed would be
read as one that knew.

| Drawn, because | Carried by |
|---|---|
| a task belongs to a phase | `tasks.phase` |
| a model call belongs to a task | `llm_interactions.caller_context` is `executor:<the task's name>` |
| a model call belongs to the planning loop | the same column, reading `orchestrator` |
| a knock belongs to a phase | `approvals.classification_json.phase`, written when the request was made |
| a finding belongs to the planning loop, or to some task | `findings.source` — `remember_finding` is an orchestrator tool, `log_discovery` an executor one |
| a task was dispatched for one of the operator's goals | `tasks.goal_id`, written by the orchestrator at the moment it dispatched. Recorded provenance, not a verdict: a goal's state and the rows cited for it are the operator's |
| this link answered, not the one configured first | `llm_interactions.provider` and `.model` are whichever link served that turn |
| the spend stands against this budget | `runs.config_json.campaign.max_tokens_total` |

| Named, because | What the view does |
|---|---|
| **which** task wrote a finding is not recorded — `findings` has `run_id`, `host` and `source` and no task id | the finding hangs on the run under *Not attributable to a task*, with the sentence |
| a finding has no phase | grouping by phase splits on `source` instead, and every bucket says the phase is not in the store |
| a task's beacon is not recorded — `tasks.beacon_agent_id` and `c2_task_id` are in the schema and nothing writes them | the task row reads *beacon not recorded*, and the campaign's beacons are shown on the run, where the fact lives |
| a detection has no task and no phase — `score_events` has `run_id` and nothing narrower | it hangs on the run, with the column named |
| two tasks of one run with the same name share their calls | both get the whole count and both say the split is not in the store — halving them would be an invention |

The service sends one sentence per gap and the views print it where the
gap is, so this table is the feature's own content and not only this
page's.

### The path

Run → phase → task → model calls, as a tree. The run node carries the
mode, the phases it reached, its beacons and the primary model; each task
carries its lane, its status, its result's size and its model-call
rollup; knocks hang off the phase their classification names, with the EV
line and the decider. The last node is *Not attributable to a task*: the
planning loop's own calls, the findings, the detections.

A task that was dispatched for one of the operator's goals gets one more
row under it, naming the goal and the column it rests on. Its own row
rather than a word on the task's line, and for the reason the whole
section is about: a bare *goal: met* beside a task would read as the
operator's verdict on that task, where what the store holds is the
planning loop's record of what it said it was working on. The row says
*recorded by `tasks.goal_id`* and carries the sentence that denies the
rest.

Drawn as a nested list, not on a canvas. What it holds is task names,
counts and sentences, and those want to be selectable, findable with the
browser's own search and reachable by a screen reader. The canvas pivot
map stays this repository's starting point for a real graph — one with
edges that cross.

### The findings

A working list rather than a report appendix: grouped by host, phase,
type or proof basis, with the evidence one click away and the
`proof_basis` on the row, because whether something was executed or read
off a banner is the first thing to know about it. The filter takes free
text plus host, type, proof basis and triage; the export button says how
many rows it will write, because an export of a filtered list that
claimed to be everything would be worse than none.

**Triage is the operator's own column.** Two nullable fields the agent
never reads or writes:

| status | means |
|---|---|
| `confirmed` | reproduced, or accepted as real on the evidence recorded |
| `needs-proof` | plausible and not yet proven; the evidence is not enough |
| `false-positive` | checked, and not real |
| `out-of-scope` | real, and outside what this engagement authorises |
| `reported` | written into the deliverable |

A closed list for the reason `proof_basis` is one: the column exists to
make triage comparable across runs and across operators, and free text is
not comparable. Clearing a triage takes its note with it, so "never
triaged" and "triaged and concluded nothing" stay distinguishable.

The Markdown report reads both. A triaged finding carries
`· triage: confirmed` beside its proof basis and its note as an indented
line, and the summary counts how many findings carry a triage at all. An
untriaged one is not labelled — the same rule the proof basis follows.

```markdown
- **service** · executed-live · triage: confirmed — vsftpd 2.3.4 on 2121
  - operator's note: reproduced against the lab FTP
```

The two columns are registered in `_ADDED_COLUMNS` in
`software/agent/store/db.py`, so a store written before they existed opens,
gains them in place and keeps every row. An agent that cannot open its
store cannot start, with the operator's whole history inside it.

### The model

Per run: calls, tokens in and out, the spend against the budget as a
gauge, errors, and **which link of the chain actually answered** — the
provider and model on an interaction row are the ones that served that
turn, so a fallback is marked rather than left to be noticed. Per caller:
one line per `caller_context`, resolved to the task it names. Per call: a
table of time, link, caller, tokens, latency and status.

Prompt and response are shown **only where `llm_log_level` really wrote
them**, and where they are absent the view says which absence it is:

| what the row shows | why |
|---|---|
| `no text stored` | `llm_log_level` was not `full` when the call was made, so neither was written |
| `prompt, no response (the call failed)` | the provider never answered; its error is on the row |
| `prompt + response` | both are in the store |

The text is fetched for the one call the operator opened, not with the
list: a campaign's prompts run to megabytes and the view polls every few
seconds. The same split `/campaign/<id>/event/<seq>` already makes against
the stream.

### The endpoints

All in the agent service, all through the C2's existing `/api/ai/<path>`
proxy. Nothing is added to the beacon-side socket.

| Route | Answers |
|---|---|
| `GET /api/ai/campaign/<id>/path` | the path for one run |
| `GET /api/ai/campaign/<id>/findings` | that run's findings, with evidence and triage |
| `GET /api/ai/campaign/<id>/llm` | that run's model telemetry |
| `GET /api/ai/campaign/<id>/llm/<call>` | one call's prompt and response, or the reason there is none |
| `POST /api/ai/finding/<id>/triage` | `{"status", "note"}`; `status: null` clears both |
| `GET /api/ai/store/runs` | every run in the store with its counts |
| `GET /api/ai/store/findings` | every run's findings, capped, with the cap reported |
| `GET /api/ai/store/llm` | every run's spend, and every link that ever answered |

The `/store` prefix says what those three do: they read SQLite and answer
for runs the manager has never heard of. A store that cannot be read is a
503 with a reason — never a stacktrace, and never the failing statement's
column list in a toast; `/status` reports `db_ready`, which is where the
condition belongs. One campaign's findings carry their evidence; the
store-wide list carries only its size, because one run is bounded by the
run and the store is bounded by nothing. Both are capped at 500 findings
per answer and both say so against the true count — a single run's answer
carries the evidence with it, and 500 findings each citing the stored
4,000 characters is two megabytes on a view that refreshes every few
seconds.

---

## The campaign canvas, and the goals

The three views read a campaign back as text. The **Graph** tab reads it
back as a drawing: `Stream · Goals · Graph · Path · Findings · LLM · Service`, in
the pane beside a running campaign and in the status panel for any run in
the store. Goals come first after the stream and the canvas second,
because an operator says what the engagement is for and then reads the
campaign against it; the three text views follow, since they are what you
open once the drawing has told you where to look. The run is on the left,
its phases and tasks fan out, the gated action is a fork with the branch
that was taken and the one that was not, and the goals the operator set
close it on the right.

Nothing new is loaded for it. The page's four assets are unchanged, the
drawing is inline SVG in the stylesheet's own palette, and the layout is
computed in Python — `software/agent/graph.py`, beside `views.py`, where
the attribution rules already are.

### The cards

Fifteen kinds, each from rows and nothing else.

| kind | from |
|---|---|
| `run` | `runs` — the leftmost card, the whole run on it |
| `authorisation` | `runs.config_json`: the phases, the scope and the budgets it was **allowed**. The authorisation is not the objective, and the card says so; what the campaign is *for* is the goals, which the operator writes. |
| `phase` | `DISTINCT tasks.phase` |
| `task` | `tasks` — lane, status, its model-call rollup, and the goal it was dispatched for when it named one |
| `calls` | `llm_interactions` grouped by `caller_context` |
| `knock` | `approvals` — the classifier's reason and the EV arithmetic |
| `decision` | `approvals.decision` and `decided_by` |
| `counterfactual` | **nothing.** Dashed, labelled *not taken*, and its detail panel says it is not a row |
| `finding` | `findings` — the proof basis and your triage on the card |
| `detection` | `score_events` where `detected = 1` |
| `orphan-calls` | a `caller_context` no task of the run carries |
| `odd-finding` | a `findings.source` neither tool writes |
| `goal` | `goals` — the state as a chip, the citation count beside it, and how many tasks were dispatched for it |
| `elsewhere` | a cited row this canvas does not draw: another campaign's, one beyond the cap for its kind, one this canvas draws no card for at all, or one that is no longer there — and the stub says which |
| `omitted` | the cap, when it bites — a card saying how many cards of which kind are not drawn |

The last three are the ones a canvas is tempted to leave out, and each is
there for a measured reason. `omitted` exists because an absence nobody
names is the failure this whole discipline is written against, and a
canvas is exactly where a silent cap would hide. `elsewhere` exists so a
goal's stated citation count never disagrees with the edges drawn beneath
it: every citation produces exactly one `cites` edge, from the cited
row's own card when the canvas draws it and from a stub when it does not.
A count of three with one edge under it is the quiet disagreement this
design exists against.

### The edges, and what carries each one

The legend lists them and the legend **is** the filter: switching a
family off hides its edges and greys the cards nothing then reaches —
greyed and not hidden, because a card that vanished would read as a card
the store does not hold.

| family | edge | carried by |
|---|---|---|
| `phase` | run → phase | `tasks.phase` |
| `dispatch` | phase → task | `tasks.phase` |
| `calls` | task → calls, and run → the planning loop's calls | `llm_interactions.caller_context` |
| `gate` | phase → knock | `approvals.classification_json.phase` |
| `decision` | knock → the answer it was given | `approvals.decision` |
| `not-taken` | knock → the branch not taken | **nothing**; dashed, and said |
| `wrote` | run → finding | `findings.source` |
| `cites` | a cited row → goal | `goal_citations` |
| `served` | task → the goal it was dispatched for | `tasks.goal_id` |
| `unplaced` | run → detection, and everything else that hangs on the run | `score_events.run_id` and the column each card names |

`wrote` is the one that is half a guess and must not look whole. A finding
with `source = 'executor'` came from *some* dispatched task and the store
does not record which, so the edge runs from the **run**, dashed, with
the sentence. A finding the planning loop wrote needs no caveat:
`remember_finding` is an orchestrator tool, so that edge is exact.
Nothing on the canvas is placed by timestamp.

`served` and `cites` both arrive at a goal and they are **not the same
claim**, which is why they are two families and not one:

| | `cites` | `served` |
|---|---|---|
| who wrote it | the operator, after the fact | the orchestrator, at the moment it dispatched |
| the column | `goal_citations` | `tasks.goal_id` |
| what it says | *this row is why I say so* | *this is what I was working on* |

Different colours, different labels, their own legend rows and their own
switch, and the answer carries one sentence — `views.GOAL_LINK_NOTE` —
that both cards show. Confusing them would mean reading the planning
loop's account of its own work as the operator's judgement of it, which
is the one misreading this edge could cause.

A `served` edge gets no `elsewhere` stub where a citation would. The
count beside a goal may not disagree with the edges under it, so a
citation whose row is not drawn is named by a stub; a task past the `task`
cap already has an `omitted` card naming it, and a second stub on the
same rows would report the same absence twice. The goal's own line
carries both numbers instead — *4 task(s) dispatched for it · 2 drawn
here* — and the store-wide canvas, which draws no task card at all, says
*none drawn here*.

### What the answer carries, and what it does not

A card's payload is short: its title, a handful of lines, its badge, the
column its edge rests on and its gap. The heavy text — a finding's
evidence, a task's whole closing answer, a model call's prompt — is
**not** in it. Clicking a card fetches it through the three routes that
already serve that text, and no new per-card route exists.

The reason is measured. The tab joins the existing four-second view poll,
so the answer is sent again every four seconds whether or not anything
moved, and the previous round had already found what the alternative
costs: 500 findings each citing the stored 4,000 characters is two
megabytes on a view that refreshes every few seconds. So the card count
is capped per kind, and the cap is itself a card:

| kind | cards drawn, at most |
|---|---|
| `task`, `finding`, `goal`, `run` | 20 |
| `calls`, `detection` | 12 |
| `phase`, `knock` | 10 |
| `orphan-calls`, `odd-finding` | 6 |

`run` is the store-wide canvas's own kind — `GET /store/graph` draws one
card per campaign, and an engagement accumulates them. Each card the cap
leaves out is counted by the `omitted` card for that kind, whose "in the
store" is asked of the store rather than of whatever the drawing had
collected: a cap card that under-reports is the silent truncation the cap
card exists against.

Citations are deliberately not capped: the operator writes them one at a
time, and a capped citation list would put a goal's stated count out of
step with the edges beneath it. A goal's **dispatched tasks** are capped,
and the asymmetry is the point: that column is written by the *model*,
once per dispatch, and a campaign dispatches in batches — a thousand
tasks at about eighty bytes each is 80 KB for one goal and 1.6 MB across
twenty, re-sent every four seconds. So `views.SERVED_CAP` is 20, the
canvas's own `task` cap, and the true total travels beside the list: the
card, the band and the report all print it, so a capped answer says how
much it is not showing. A campaign over every cap measured
100,358 characters of layout — 157 cards, already more than a reader pans
through — and a test holds the answer under 128 KiB.

Two more things make the poll bearable, and both are the design rather
than an afterthought. The answer carries a **content hash**, so an
unchanged campaign is a poll that costs one request and touches no DOM.
And the pan-zoom transform and the switched-off families live in the
view's own state, not in the DOM: when the world grows because a task was
dispatched, the viewport stays where it was. No refit under the cursor,
which would move what someone was reading.

Pan on drag, zoom on the wheel about the cursor, buttons for in, out and
fit-all, a minimap whose viewport rectangle can be dragged, and a
keyboard: the cards are focusable left to right by rank, Enter opens one,
the arrow keys pan, `+` and `-` zoom and `0` fits. Fit-all is allowed
past the wheel's own minimum, because a campaign larger than the pane has
to be able to shrink to fit.

### A goal is a row you write

The agent store had no goal, no objective and no met/unmet anywhere. A
campaign's brief is *generated* from its configuration at launch and
stored nowhere, so a green *met* drawn on a canvas with nothing behind it
would have been exactly the failure the attribution discipline exists to
prevent. So goals are real rows, and they are yours:

| column | means |
|---|---|
| `text` | your sentence for what this engagement is for |
| `state` | your verdict: `open`, `met`, `missed` or `abandoned` |
| `note` | why, or how you will know — free text, and the one field the model never sees |
| `run_id` | `NULL` is the engagement's goal, which outlives any one campaign; a value pins it to that run |
| `set_by` | `operator`, always, this round |

| state | means |
|---|---|
| `open` | set, and not yet answered |
| `met` | you say it was reached, and the rows you cited are why |
| `missed` | you say it was not reached |
| `abandoned` | no longer wanted; kept so the record shows it was dropped rather than forgotten |

What makes *met* more than an opinion is that it cites rows which already
exist. A citation points at one of four kinds of row — `finding`, `task`,
`approval` or `score_event` — and the canvas draws those citations as
edges. A citation whose row has left the store is reported as exactly
that, in the band, on the canvas and in the report: *the row is no longer
there*. It is still counted and still named, because what was cited is
part of the record even once the row has gone.

**The sentence that must not be lost.** *met* is the **operator's** word.
Nothing in this system derives a goal's state from the rows, **no tool
can write `goals.state`**, and `set_by` records that a person decided. A
rule that said "met when a finding of type X exists" would be a
classifier nobody asked for, and its mistakes would wear the operator's
name. A goal marked met with nothing cited is therefore drawn, written
and reported as exactly that — met, cited by nothing — rather than hidden
or quietly corrected.

**What moved, and why.** This page used to carry a second sentence beside
that one: *the model is never told the goals*. It no longer holds, and the
change was deliberate. A campaign that is told what it is **allowed** to
do and never what it is **for** plans breadth, because breadth is all an
authorisation describes — and a model told nothing about the objective
cannot say which goal a task served, so the only way to get that edge
would have been to infer it from the phase, the task name or the
timestamps. That is the guess this project refuses everywhere else;
`views.GAPS` names four edges the store does not carry and places none of
them by timestamp, for exactly this reason. So the goals reach the model
as a quotation and the link is recorded, not inferred. The reasoning is
in
`docs/superpowers/specs/2026-12-09-the-goals-reach-the-agent-design.md`.

`set_by` exists so that a later automatic check could be told apart from
a person, which is the same reason `approvals.decided_by` exists. It is
not writable through the API this round.

### What the campaign is told, and what that does not buy it

`Campaign._brief` is the first message the orchestrator reads. It named
the beacons, the enabled phases and "work through the phases"; it now
also names the goals in the run's scope — the run's own and the
engagement's — quoted as the operator wrote them, with their state. Four
things are stated with them, and each is there against a specific
misreading:

1. **Whose words these are.** They are the operator's own sentences,
   carried verbatim. A mandate the model takes for its own invention is
   one it will edit.
2. **That they are the mandate.** The authorisation card's sentence —
   *this is the authorisation, not the objective* — is why this exists.
3. **That they are not authority.** A goal text widens nothing. The
   authorised scope, the risk table, the eight actions that are never
   allowed and the approval gate decide what may be done, exactly as they
   would with no goal set at all. A goal that cannot be pursued inside
   them is a goal that stays open, and the brief says that saying so is
   the right answer. A goal naming a host outside the scope changes
   nothing whatsoever about what is reachable.
4. **That the verdict is not the model's.** There is no tool that writes
   a goal's state, and the brief says so rather than leaving the model to
   find out by trying.

The text and the state, and **not** your `note`: a note is your own
reasoning, often about the client rather than the network. The brief is
the mandate, not the file.

A run with no goals in scope gets the brief it always got, byte for byte.
A campaign nobody set a goal for is not told about a feature it cannot
use.

### Which goal a task served

`tasks.goal_id` is nullable, added in place by `db._ADDED_COLUMNS` so a
store written before this round gains it empty, and set by the
orchestrator out of the goals the brief named. `dispatch_task` and
`dispatch_parallel_tasks` take an optional `goal_id`.

A number that is not one of this campaign's goals comes back as a **tool
error** carrying the goals that are, and nothing is dispatched. Handed
back rather than raised, for the reason `log_discovery` already states
about `proof_basis`: a tool that crashes on a wrong value costs the whole
task, and the model can name a goal it can actually see on the next turn.
`dispatch_parallel_tasks` refuses the whole batch, which is the rule it
already follows for a missing name.

The column carries **no foreign key**, and that is a decision.
`goal_citations.goal_id` has one, because a citation without its goal is
nothing and `delete_goal` takes the citations with it. A task is not like
that: the task is the campaign's work and the goal id is a note on it.
With a key, deleting a goal a task had served would either fail — taking
your own delete route with it — or have to clear the column, which is
erasing a record to make a delete succeed. So the reader resolves it, the
way `goal_citations.ref_id` is resolved, and a goal that is no longer
there is reported as *no longer in the store* on the card and in the
path.

The Markdown report grows a **Worked on by** column: which of this run's
tasks were dispatched for each goal, and *nothing was dispatched for it*
when none were. A sentence under the table says how many of the goals in
scope the campaign worked on at all, because that is the question the
column exists to answer.

**Seeing it happen.** `tools/capture_figures.sh goals-gif` walks the whole
round against a real stack and writes
`docs/screenshots/agent_goals.gif` — sixteen captioned screens, from the
empty Goals band through the two goals going in *before* any run exists,
the gate asking exactly as it would with no goal set, the read-back with
the dispatched tasks beside the citations, the Path row, the legend's two
switches and the two cards that say which record is whose. A GIF rather
than a still because what it has to show is an **order**: a task can only
name a goal the brief already carried, and no photograph of a finished
canvas can say which came first. It is the fourth figure at the top of
[`docs/C2_DEMO.md`](C2_DEMO.md).

### The eye, the toggle and the arrangements

The strip is the quick way between seven views for someone who knows the
seven names. **View** — the eye in the toolbar, beside *Automated
Attack* — is the slow way, and it answers four questions in one place:

- **What the surface shows.** The seven views, each with the sentence
  `TAB_HELP` holds for it, and a thumbnail. The thumbnails are drawn
  from answers *already in hand*: `renderView` records the bars it could
  draw as it draws a view, and nothing in the chooser fetches. A view
  never opened says `not read` rather than showing an invented picture.
  The bar widths carry the row's place in the list and no quantity; the
  colours come from the rows — a goal's state, a finding's proof basis, a
  card's kind.
- **How the windows sit.** Four arrangements, each a tile with a wire
  preview: the campaign above the console, the console above the
  campaign, the console alone, the campaign alone with the console on its
  prompt. Every one of them is an order or a size in `agent.css`, because
  the pane is already a row above `.terminal-split` inside the flex
  column `.terminal-wrap`. The choice is kept in `localStorage` under one
  key as one string — a preference, not a credential; the operator token
  stays in `sessionStorage` and stays per-tab.
- **Set up a campaign.** The configuration form and the service panel,
  named rather than hidden behind a button.
- **Of which campaign.** Whatever is running, then the finished runs the
  service reports. **Show** keeps its name here; the place moved, the
  word did not.

The eye appears as soon as a beacon is selected, not once a campaign is
on the surface — the chooser's last section is how a campaign *gets* on
the surface, so it has to be reachable before one is.

**The button is a switch.** With a campaign on the surface, *Automated
Attack* puts the surface away and brings it back; its title says which
way the next click goes. Hiding is not closing: the followed run, the
pinned row, the open tab, the canvas's viewport and edge filter and the
selected card all stay, and the view poll pauses rather than asking the
store every four seconds for a drawing on no screen. The pane's own `✕`
still means stop — it is the only way to let go of a pinned run.

**Both splits drag.** The handle between the pane and the console, and
the one between the console and the side panel. A dragged height wins
over the arrangement's share.

### The Service tab

Six of the seven views read the campaign store. **Service** reads
`/status`: which link answers, the capability tier and the phase ceiling
it implies, whether the database is ready, the OpSec warnings, the
running campaigns and the finished ones with their reports. It is the
same answer whichever campaign is on the surface, which is why its route
carries no run — and why its sentence says *not a reading of one
campaign*.

One builder serves it in both places. `openInPanel` takes a build
function and hands it a root, so the pane's view host is as good a root
as the side panel's; the tab and the panel cannot drift apart because
there is nothing to drift.

### Where a goal is set

On its own tab. **Goals** is the sixth in the strip, and it carries the
whole editor: the goals in scope with their state, their note and the
rows each cites, and the row that writes a new one. An operator setting
an engagement's objectives is deciding what the engagement is *for*, and
that is not a thing they do while reading findings.

What stays beside the findings is the single click that was the reason
goals ever sat there: every finding row offers *cite for* — one button
exactly when there is one goal in scope, a picker when there are several,
and no control at all until a goal exists. That is where an operator is
standing when they decide a goal is met.

The canvas writes citations too, and this is the interactive route. Click
any card the store can cite — a finding, a task, a knock or a detection —
and its detail panel offers the goals the canvas is drawing; the `cites`
edge and the goal's own count both move on the next read. The kinds come
from `GRAPH_CITE_REFS`, which mirrors `queries.CITATION_KINDS`, and the
card's own id decides what is cited, so an `odd-finding` cites as a
finding and a `decision` as its approval without being named twice.

Two things the canvas will not do. The **branch that was not taken**
cannot be cited: it carries the approval's id so its card can name the
fork, and `is_row` is `false`, because a goal resting on it would rest on
something that never happened. And a goal **past the cap** has no card,
so it cannot be cited here — the `omitted` card is what says so.

The canvas also answers a goal, because an operator looking at the
drawing is exactly who decides. A goal pinned to one run may not cite
another run's row: that is a read across engagements in a store that
holds several, and the refusal names both runs. A goal with no run of its
own may cite any campaign — its citations reaching several is what makes
it the engagement's.

The Markdown report grows a **Goals** section above Findings, carrying
this run's goals and the engagement's, the latter marked as the
engagement's. A report with neither gets no section, the same rule the
triage follows. Pipes in your own text are escaped so the table survives.

### The endpoints

Eight more, all in the agent service, all through the C2's existing
`/api/ai/<path>` proxy. GET and POST only — the proxy forwards nothing
else, which is why `DELETE /schedules/<id>` is already unreachable from
the GUI and why `/delete`, `/cite` and `/uncite` are POSTs here.

| Route | Answers |
|---|---|
| `GET /api/ai/campaign/<id>/graph` | one campaign as a layout, with its content hash |
| `GET /api/ai/store/graph` | every campaign as a card, and the goals citing across them |
| `GET /api/ai/goals` | every goal, citations resolved; `?run_id=N` is that run's and the engagement's |
| `POST /api/ai/goals` | `{"text", "run_id"?, "note"?}` → the new goal, open |
| `POST /api/ai/goals/<id>` | `{"state"?, "text"?, "note"?}`; partial, and a body naming none of the three is a 400 |
| `POST /api/ai/goals/<id>/delete` | removes the goal and its citations |
| `POST /api/ai/goals/<id>/cite` | `{"kind", "ref_id"}` |
| `POST /api/ai/goals/<id>/uncite` | `{"citation_id"}` |

A state outside the closed list is a 400 that names the list. A body that
names none of the three recognised fields is a 400 too, rather than a 200
that changed nothing — an operator reads a 200 as a saved verdict. An
unknown goal, or a row to cite that is not in the store, is a 404. A
store that cannot be read is a 503 with a reason, never a stacktrace.

The offline reader `tools/campaign_graph.py` is unchanged by all of this,
and so is its figure: a portrait, static, fully expanded document figure
and a landscape, pannable, condensed canvas want different layouts, and
forcing one on both would have served neither. It reads `views.path`, so
a task's goal arrives in its answer and it draws nothing with it — said
here rather than left to be noticed, because the drawing it produces is
figure 41 and a reader should not take the absence of a `served` edge
there for an absence in the store.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| **Agent unavailable**, reason mentions Sliver | `c2.sliver.enabled: true`. See the top of this page. |
| **Agent unavailable**, "no LLM provider configured" | `AGENT_PROVIDER` / `AGENT_MODEL` unset. |
| **401 on every agent call**, or the GUI shows it unavailable with no reason | `RACCOON_TOKEN` is not fixed, so the C2 invented one at startup. Set it for both. |
| **The GUI asks for the token again after a restart** | The token it had was rejected and dropped. With `RACCOON_TOKEN` unset the C2 invents a new one at every start; read the new token from the file the banner's `Token:` line names, or fix the variable. |
| **Campaign starts and finds zero beacons** | Same as above, or the beacon registered under a different encryption key. |
| **Beacon never appears at all** | Key mismatch. The server's `--key` and the beacon's `encryption_key` must be the same base64 value; nothing is derived from the callback URL, so the URL is not the cause. A mismatch is *silent* — registration is simply never accepted. |
| **Commands come back `Unknown command: <program>`** | A beacon command starts with a beacon **verb**. `shell arp -a`, not `arp -a`. The prompt states this; if you see it, the beacon is probably running an older build. |
| **Phase 5 never happens** | It needs a confirmed service version with a known exploit. With `quiet`, `lookup_cve` is not offered and `searchsploit` is probably not installed either. |
| **A scan seems to hang** | It is rate-limited, not stuck. 1000 ports ≈ 7 minutes; `-sV` more. The agent's stream shows the command, and `effective_command` in the event detail shows what actually ran. |
| **The first command of a run waits minutes** | The previous run restored the beacon to `restore_interval`. Lower it, or restart the beacon. |
| **`403` from the agent service** | `RACCOON_AGENT_TOKEN` is empty, which means "same machine only", and the request did not come from the same machine. Set the token for an off-box agent — and then TLS for that hop is mandatory. |

---

## Known limits

### The agent layer

- **A failover does not re-derive the capability tier's budgets.** The tier
  is worked out once, at startup, from the primary provider and model
  (`config.load`), and a run reads its limits from that single value for its
  whole life. A chain whose primary is `full` therefore keeps `full`
  **budgets** on every link: 20 orchestrator turns, 4000 characters of output
  kept, and every tool — including when the link answering is a small local
  model that the tier system would have put at `minimal` or `reduced` had it
  been the primary. This predates the provider work and is more reachable now
  that a [model on the Pi](#a-model-on-the-pi) is a documented fallback.

  **The phase ceiling is no longer among them, and that was the half with a
  safety consequence.** This entry used to say that `max_phase` is a safety
  boundary and that "a model the tier system would not trust with phase 5 can
  be handed phase 5 by a failover". It cannot now: `config.phase_tier` takes
  the ceiling from the weakest tier the chain can reach, so a chain with a
  0.5B local link offers phases 1–3 whatever the primary is, and a form asking
  only for phase 5 is refused with the link named. `TIER_LIMITS` holds four
  things and this is the split between them — turns, output and tools are
  budgets, where spending a full tier's on a small model wastes a run;
  `max_phase` is a boundary, where phase 5 is exploitation and `provider.py`
  says beside its own allowlist that "a model that cannot be relied on to
  follow the rules must not" get it.

  That fix is deliberately narrower than the one `_failover_tier_note` records
  as decided against — lowering the *run's* tier to the weakest link — and
  both of that decision's reasons are answered rather than overruled. It does
  not quietly change what an existing chain may spend, because the budgets do
  not move; and a refused phase-5 engagement is no longer "refused with
  nothing to say why", because the refusal names the link and the note in
  `/api/ai/status`, the startup log and the campaign form says which phase the
  run gets and which it would have had. An operator who wants phase 5 with a
  weak link has the honest levers: take the link out, or give it a model the
  tier system trusts.

  **What is left is ruled rather than deferred**, in
  [`docs/superpowers/specs/2026-11-28-parked-items-rulings.md`](superpowers/specs/2026-11-28-parked-items-rulings.md)
  § 21: the three options at the moment of failover are each worse than
  leaving it — shrinking the budgets mid-run removes tools the model has
  already been told about, aborting makes the fallback decoration, and
  lowering the whole run up front is what `AGENT_CAPABILITY_TIER` is for
  and was decided against as a *default*. What remains is a quality
  consequence, not a safety one. The budgets. Re-deriving
  them per active link would reach the turn limit, the truncation, the tool
  set and the prompt, but only together with a change to the loop: all four
  are fixed at launch — the limits when the campaign is built, the truncation
  when it starts, the prompt, the tools and the turn limit when each loop is
  begun — so a failover partway through a run would also need the loop to read
  them again. It is not silent, and that now includes the moment it
  bites rather than only the moment before it: the note in
  `/api/ai/status`, the startup log and the campaign form name the link,
  its tier and what the run keeps — all three *before* a run — and
  `software/agent/llm/failover.py` logs a warning when the chain actually
  falls over, naming the link that is answering instead of the primary and
  saying that the budgets do not move with it. Once per change of
  answering link, not once per call, because a fallen-over chain answers
  one call per orchestrator turn. A return to the primary is logged too. The test that ties this entry watches the turn
  limit, with the tier taken from `config.load` and the run driven through a
  failover, so a fix there turns it red. Until then,
  `AGENT_CAPABILITY_TIER=<weakest>` holds the whole run — the primary too — to
  that link's limits, which is the one lever that lowers the budgets as well.

- **Wifi phases 6–8 are unreachable.** `max_phase` tops out at 5 for every
  capability tier, so the wifi chain cannot be selected yet. Monitor mode
  has only ever been mock-tested here: the Pi's onboard WLAN is the only
  adapter in the test rig.
- **20 orchestrator turns is tight for four phases** (see above).
- **The model may set `timeout`** on a command and override a better-informed
  per-program default — 300 s instead of nmap's 900.
- **The executor is not told the C2 host's platform**, only the beacon's, so
  a `server_side` command can be written for the wrong system. The prompt
  says `server_side` is a different host; it does not say which.
- **`agent.defaults` in `configs/raccoon.yaml` is reference only.** It
  documents what the form is pre-filled with; it is not read at runtime. A
  test keeps the two in step.
- **Answering a knock while the run is paused is not wired.** The request is
  recorded and the drawer shows it, but nothing is awaiting the answer while
  the campaign is suspended, so the buttons resolve nothing. Resuming
  re-reaches the action — with `pause` still configured it suspends again,
  so switch the behaviour to `decide` or `skip` before resuming, or stop the
  run. The record is complete either way.
- **Four attributions a campaign could record and does not.** A finding
  carries no task and no phase (`findings` has `run_id`, `host` and
  `source`); a scored detection carries no task and no phase
  (`score_events` has `run_id` and nothing narrower); a task carries no
  beacon, although `tasks.beacon_agent_id` and `tasks.c2_task_id` are in
  the schema with nothing writing them; and a model call names its task by
  name rather than by id, so two tasks of one run with the same name cannot
  have their calls split. The three [campaign views](#reading-a-campaign-back)
  name every one of these where it bites, and place nothing by timestamp to
  cover for it. Each would be fixed by the agent writing one more column at
  the moment it already writes the row — a change to what a campaign
  records, which the views deliberately are not.

  **That shape of fix now has a precedent, and these four still do not
  have it.** `tasks.goal_id` is exactly it, for a fifth edge: the
  orchestrator writes which of the operator's goals it dispatched a task
  for, at the moment it writes the task, and the views draw the edge
  because a column carries it. Nothing about that round reaches these
  four — a finding's task, a finding's phase, a detection's task, a
  task's beacon and a caller's id are each still a column nobody writes,
  and each is still named rather than guessed.


### The gsocket leg

The beacon's fifth transport reaches the team server through a `gs-netcat`
child and the Global Socket Relay Network
([`docs/LISTENERS.md`](LISTENERS.md#the-fifth-transport-gsocket-over-the-gsrn)).
These four are properties of that arrangement, not findings a review left
open, which is why they are their own section and not filed under the
hardening pass's severity groups below — those are that pass's, and counted
against it. The fourth is the one that would hold a deployment, and it is now
measured rather than assumed: the answer came out the worse way, and the
remedy ships with the implant's provisioning.

- **A generated build has four legs; the hardware implant has five.** The leg
  needs a child process and a binary on disk, and a build the team server
  generates is a single file that is pasted into a shell. So the generator
  refuses an enabled `gsocket` leg with a 400 naming the reason rather than
  producing a build whose fifth leg silently does nothing. An operator
  comparing the two will find a transport in `configs/raccoon.yaml` that the
  Beacon Gen form cannot offer, and that asymmetry is deliberate.
- **The carrier is a second process, so killing it kills the leg.** Both ends
  are a `gs-netcat` the project spawns and does not contain: kill the
  implant's child and the forward is gone until the beacon notices on its
  next failed cycle and starts another, no sooner than
  `restart_delay_seconds` (30 by default) after the last start. There is no
  watcher thread and no timer, deliberately — a restart in two places is a
  child that reappears after an operator stopped it — but the cost is that an
  implant whose carrier was killed is unreachable over this leg for at least
  one beacon interval, and the panel reports the carrier, not the implant's
  copy of it, which nothing on the team server can see.
- **Reachability now depends on a third-party relay network.** The GSRN is
  operated by The Hacker's Choice, not by this project: if it is down,
  blocked, or no longer willing to carry this traffic, the leg is down with
  it, and nothing in the repository can route around that. It is also
  recognisable — the relay hosts are published and gsocket is well-known
  tooling to defenders — so this leg hides where the C2 is, not that gsocket
  is in use. Whether a client's traffic may cross a third party at all is a
  rules-of-engagement question; the shipped configuration leaves the leg
  disabled rather than deciding it.
- **The implant's carrier opens a local forward, and it binds every
  interface.** `gs-netcat -p <local_port>` on the implant is a listening
  socket, and whatever reaches it reaches the team server's beacon socket
  **unauthenticated at the transport level** — bounded by the AES-256-GCM
  envelope to exactly what a compromised listener can do (drop or replay
  messages; it can neither read them nor forge one), but a path all the same.
  How far it reaches is **measured in upstream source at v1.4.43**, not
  assumed: `tools/4_gs-netcat.c:1499` sets `gopt.is_multi_peer = 1` for `-p`,
  `tools/4_gs-netcat.c:1573-1585` takes the client branch and calls
  `fd_net_listen(gopt.listen_fd, &gopt.port, SOCK_STREAM)`, and
  `tools/utils.c:1238-1259` binds `htonl(INADDR_ANY)` whenever `*port != 0`
  — `127.0.0.1` only for port 0. So the implant's own argv,
  `gs-netcat -k <file> -w -p <port>`, binds `0.0.0.0:<local_port>`: not the
  host's local users but the whole segment has that path. **The consequence
  that matters more here is the cover identity**, because no envelope bounds
  it: an unexpected port answering on every interface is an indicator in its
  own right, and it belongs to no Cisco IP phone and no HP printer, so one
  scan of the segment finds it. `gs-netcat`
  offers no bind-address flag, so the remedy is a host firewall rule —
  `software/setup/gsocket_forward_firewall.sh`, run by both of the implant's
  provisioning paths, which drops that port on everything but `lo` and
  reapplies the rule at every boot. The same reading settled the server side
  favourably: `-l` takes the other branch and the carrier opens no local
  socket at all. The citation is repeated above `GsocketCarrier.argv` in
  `software/c2/gsocket/carrier.py` and in the GSRN section of
  [`docs/LISTENERS.md`](LISTENERS.md#what-the-implants-forward-exposes-measured).


### The egress decider

When no operator and no server-side model can be reached, a dropped implant
can decide for itself what to try next, from `c2.egress_decider` of
`configs/raccoon.yaml` — the operator's policy over the three
connection-establishing verbs `egress_control` covers (select a discovered
proxy, re-run discovery, bring the gsocket carrier up). It is off in the
shipped file; see [`docs/EGRESS_DECIDER.md`](EGRESS_DECIDER.md). These three
are limits of that decider, not findings a review left open, which is why they
are their own entries and not filed under the hardening pass's groups below.

- **The decider is drop-box only.** A generated build has no decider and no
  way to be given one: it is a single file with no `raccoon.yaml` to read, and
  `beacon_config_from_fallback` is what reads the block. The cost is honest —
  the two proxy verbs are unavailable on exactly the corporate target host
  where a proxy is most likely, because that is the host the generator builds
  for. Reaching it would mean a generator request field, panel work and
  validation, and that is not built.
- **The decider may never `sleep`.** `sleep` is the one verb the team server's
  model reaches for on a stuck beacon — on the server, where an operator is
  present to be asked. The implant's own decider is refused it in code: an
  implant that can slow its own check-ins with nobody to ask can talk itself
  into silence. So the two deciders are not equivalent, and a policy cannot
  add `sleep` back, because the allowed set is fixed in the beacon rather than
  read from the file.
- **Two rescue flags need a second process.** `dot1x_seen` and
  `portal_answered` are in the rescue record's format and the team server
  renders them, and until the way-out work nothing in the implant set them —
  so a rule naming one was refused by name. The scout sets them now: it
  watches the tapped port for EAPOL and for a captive portal the host got
  past. The limit that is left is narrower and still real: on a build whose
  `c2.way_out` is off there is no scout, so a rule naming one of those two can
  never match, and the beacon says so in its log rather than dropping the
  rule. See [`docs/WAY_OUT.md`](WAY_OUT.md).


### Left open by the security hardening

The hardening pass of November 2026 closed most of what an audit of the C2
found. What follows is what it did not change. Each item was checked against
the code when this was written, not copied from the audit's report, and
`software/tests/test_docs.py` re-checks the ones the code can answer for:
fix one and that test fails until the entry is deleted from here.

The groups are by consequence. **Would stop a deployment** means do not put
the C2 or a beacon on a network you do not control until it is fixed or you
have accepted it knowingly. **Would stop a release** means it should not ship
to other people as it stands, though a closed lab does not hinge on it.
**Housekeeping** is cheap to fix and visible to a reviewer, and nothing
more.

#### Would stop a deployment

None are left. Every entry that stood here has been fixed and deleted, and
the last of them — the replay cache's bound — is now under **Would stop a
release** instead, because what remains of it no longer matches the
sentence above: the two consequences the audit named are closed, and
reaching what is left needs 65536 envelopes of one server's own traffic or
a restart of that server. Moving it is a claim about severity, so it is
made here in writing rather than by quietly relabelling a bullet.

#### Would stop a release

- **Replay is refused by a counter when the operator asks, and bounded by
  a cache when they do not.** Both consequences the audit named are
  closed: a task's result is written once, so resubmitting a captured
  result no longer overwrites the recorded output or writes its loot file
  again; and the server remembers the AES-GCM nonce of every envelope it
  decrypts, so the captured bytes of a check-in cannot be sent twice to
  take a second task off the queue.

  **The counter closes what the cache could only bound.** A nonce cache
  refuses the same *bytes* twice, so a key holder who re-encrypts the
  same payload is invisible to it, and it is bounded, so a byte-identical
  envelope replayed past the bound is accepted again. With
  `c2.implant_identity_file` set, the beacon keeps a monotonic `seq` in
  `<path>.seq` — written with `os.replace` *before* the envelope carrying
  it is handed out, so a crash can only lose a number and never repeat
  one — and `sequence_refused` on the server refuses any payload whose
  number it has already seen for that agent, keyed by the implant id for
  a `register` that has no agent id yet. `test_replay.py` proves the two
  halves meet rather than only testing each: a real beacon's envelope is
  accepted, the key holder's re-encryption of it is refused, and the
  beacon's next envelope still goes through, so a refusal cannot wedge an
  implant.

  Every shape that is not a whole counter is refused rather than compared
  — the field is reachable by anyone holding the key — and `bool` is
  excluded by name, because `True` is an `int` in Python and would
  otherwise read as 1. The record of highest-seen is trimmed at **1024**
  keys, like `auth_failures`, so the counter cannot become a way to grow
  a dict; past that a fleet loses the oldest key's floor and nothing
  else, with the cache still standing under it.

  **What is left is the default.** Without an identity file there is no
  counter, and what stands is the cache: an entry is trimmed only once it
  is both past **4096** nonces and older than a retention window of
  `4096 × 300 s`, with a hard ceiling of **65536** entries — sixteen
  times the count bound, measured at 9.86 MiB resident and 157 bytes an
  entry. Past that ceiling the window is not held and
  `raccoon.c2.server` says so once. The default is the one that writes
  nothing to a target's disk, which is why it is the default, and
  `configs/raccoon.yaml` prices both sides where the key is set.

  Two earlier versions of this entry gave wrong reasons and a third gave
  a stale one, which is worth keeping because the reasons mattered more
  than the numbers. The first said a time bound would need a clock both
  ends agree on — false for a cache, where only the server's clock is
  involved. The second said a clock would buy nothing, since trimming
  oldest-first already makes a count bound an age bound — true of *one
  beacon* and false of a server, where sixteen implants each carrying a
  result back were covered for about ten hours rather than a fortnight;
  the clock went in as a **floor and not an expiry** for that reason, and
  age here only ever protects an entry. The third said a per-agent
  counter had nowhere on the implant to persist it. It has somewhere now,
  and this is that counter.

  The remaining route nobody can take is the other one: refusing anything
  *older than a window* needs a timestamp inside the message and
  therefore the implant's clock, and the implant is a Pi with no RTC.

  **A restart used to forget both, and now forgets only the one it can
  afford to.** For the cache that is harmless: it is a bound, and a fresh
  bound is a fresh fortnight. For the counter it was a hole — an implant's
  own number keeps climbing while the server is down, so a forgotten floor
  accepts every number below the implant's current one. That is the half
  the server could close alone, because the place to write it is the
  **operator's** data directory and not a target's disk:
  `load_sequence_floors` reads `replay-floors.json` in `create_app`, and a
  floor is written there, atomically and at mode 0600, the moment it
  advances. Its own file rather than `state.json`, because that one holds
  the whole state and is written on the result and scan paths only, so
  floors in it would persist *sometimes*. Every value is checked on the way
  in rather than trusted — the file sits in a directory an operator edits,
  and a bogus *high* floor would silently refuse a healthy implant for
  ever. A fleet that sends no `seq` writes no file at all, which is what
  keeps the opt-in one.
- **`ldap3` is old, and cannot be removed from the image.** Its last stable
  release is 2.9.1 (July 2021), with only release candidates of 2.10.2 since,
  the newest in April 2026: slow rather than abandoned, which is softer than
  "effectively unmaintained". The server image and the start scripts install
  it by name, but `impacket` 0.13.1 declares it as a dependency, so removing
  those lines would not remove it from the image. Nothing here imports it
  either; it is `impacket`'s to drop.

  This entry used to name `netifaces` as well, and that half is **closed**:
  it was declared in `software/requirements.txt`, demanded by the two cover
  launchers, and imported nowhere — measured by walking every tracked
  module — so it is gone from all three, and the implant's dependency
  surface went from nine lines to eight. One place still names it and is
  out of reach: `hardware/tests/firstboot_test.sh` checks for it among the
  modules it expects on a provisioned device. That list was already stale
  in the same way — it also checks for `pyroute2`, which
  `software/requirements.txt` has never declared — and nothing has ever run
  it, because no device has ever been built.
- **A beacon's implant id is one per build by default, and one per implant
  when the operator asks.** `_generate_id` derives it from
  `platform.node()`, `platform.machine()` and eth0's MAC, keyed with
  `hmac.new(self._key, …)` so it is not computable by anyone who knows the
  hostname — that half of this entry is closed and
  `test_beacon.py`'s `TestImplantId` holds it, positively and as a
  regression. What the derivation cannot do is tell two copies of **one**
  build on one host apart: same facts, same key, so one agent and one task
  queue, and since tasking is dequeued whichever polls first takes the
  task.

  **That is now an opt-in rather than a limit**, because the thing it
  needs is a decision and not an algorithm. `c2.implant_identity_file`
  names a path where the implant keeps sixteen hex characters of
  `os.urandom`, created on first run at mode 0600 and read on every one
  after; two paths on one host are two agents.
  `configs/raccoon.yaml` ships it empty and prices it there: an identity
  that survives a restart is **a file on a host**, a forensic artifact a
  build that is a single pasted file does not otherwise leave. Empty is
  the smaller footprint, which is why it is the default, and that is the
  whole of what is left here — a trade, written down, with both sides
  implemented.

  Two refusals rather than defaults, both at startup: a path under `/tmp`
  (both units set `PrivateTmp=true`, so the identity would be invisible to
  the other unit and gone on the next boot — a new agent in the fleet
  every restart, which reads as a redeployed device) and a relative path
  (a unit's working directory is whatever systemd gave it). An identity
  that cannot be written falls back to the derived id and says so at
  WARNING, because a silent fallback is a silent re-registration.

#### Housekeeping, but visible

- **Six commits carrying a former contributor's company e-mail address**
  remain readable through a read-only GitHub reference, `refs/pull/2/head`.
  No push can remove them; only GitHub Support's removal flow can. Checked by
  fetching that reference into a scratch repository: forty-one commits on
  that reference, six of them carrying that address, none reachable from a
  branch here.

  **A `.mailmap` was proposed as the non-destructive mitigation and
  measured instead of adopted, because it makes this worse.** Every
  mailmap form that maps *from* an address has to carry that address, and
  the measurement is that **no tracked file in this repository names it
  today** — so the entry would move the exposure from "readable by
  fetching an unreachable pull reference" to "in a tracked file at the
  repository root, in every clone, for ever". The form that maps by author
  name alone carries no address, but the three names on that reference are
  one person's variants spread across all forty-one commits, so it
  singles out nothing; and neither form changes what the reference itself
  shows. The mitigation that looks free is the one that publishes the
  thing. This paragraph exists so the next reader does not re-derive it,
  and it names neither the address nor its domain for the same reason.

#### Found while hardening, not by the audit

- **A correction to the audit's severity.** An earlier summary of the pass
  said encryption was optional on "three of four channels", with command
  execution possible without any key. The accurate statement is narrower:
  DNS was live and exploitable, since answering one TXT query was enough,
  while SMB and QUIC could not be reached at all, so their unencrypted
  fallbacks were latent. Removing all three fallbacks was still right. The
  claim was overstated.

  That sentence describes the code as it stood in November 2026 and no longer
  describes it: all three transports have a listener now
  ([`docs/LISTENERS.md`](LISTENERS.md)), and SMB turned out to be unreachable
  for a second reason the audit had not found — `Beacon._smb2_negotiate` and
  `_smb2_tree_connect` were each defined **twice** in that class, so the later
  `smbloot` versions won, `_smb_connect` raised `TypeError` on its first real
  statement and swallowed it in its own `except`, and a beacon configured with
  SMB alone was invisible. A test now walks every scope in `software/` for a
  name bound twice.

#### Minor, deferred

Nineteen minor findings were deferred, each by a reviewer who judged it not
worth holding the change for. Two say nearly the same thing and are one entry
below; **two have since been fixed and their entries deleted** — the claim
in `beacon.decode_key`'s docstring that the launchers share it, which they
cannot, being PowerShell; and the non-string `agent_id`, which measured
worse than the entry said (a falsy unhashable id had a result *written*
under it, unreachable for ever, while the reply said cover). So sixteen
entries stand for nineteen findings: sixteen listed, one merged into
another, two fixed. None is dropped, and
the arithmetic is held by `test_docs.py` rather than by this sentence. The
first five are the ones that are traps for a later change.

- **`_handle_result` still does bookkeeping for an unregistered agent.** It
  records `results[task_id]`, appends history and saves state before it checks
  that the agent is registered, so a sender who holds the beacon key but has
  no registered identity can grow a dict without bound. "Creates nothing"
  holds for the file system only: `_save_state` persists agents, history,
  the scan store and the name counter, not `results`. Same family as the
  missing request-size cap.
- **The installer's unit-file test over-reads what a unit can reach.**
  (Two findings, merged.) In `software/tests/test_c2_hardening.py`,
  `_unit_reach` treats a system interpreter's prefix as a tree, so
  `ExecStart=/usr/bin/python3` puts all of `/usr` in scope and any
  user-targeted `chown` under `/usr` fails the test; and it treats every
  absolute-path argument as a path read as root, so a unit with
  `--out /opt/raccoon/captures` would fail against the very directory the fix
  deliberately hands to the user. Latent: no current unit does either. The
  trees rule should be restricted to virtualenvs.
- **The operator listener runs unsupervised, in a thread.** If that thread
  dies the agent socket keeps serving and the interface is gone, with nothing
  logged. There is no half-started state (both sockets bind before either
  thread starts) and shutdown is clean, so a supervisor is a larger change
  than the fix that introduced the thread should carry.
- **Both PowerShell launchers are unverified.** There is no PowerShell on the
  machine this was built on. `start_server.ps1` and `test_add_agent.ps1` need
  one run on Windows, for two things: the `Read-Secret` helper, and the
  `try/finally` around the launch.
- **The no-echo test helper has a floor.** `_assert_not_echoed` (two copies,
  in `test_c2_hardening.py`) scans every 8-character window of a key, so a
  leak of seven characters or fewer still passes.
- **A registered agent still gets the fake response if `mkdir` or
  `write_bytes` raises `OSError`.** Judged not inducible by the sender
  (the file name is capped at 100 characters and the directory is named by
  the server), and hiding a real write failure behind an acknowledgement
  would be worse. The optional hardening named: catch `OSError`, log it at
  error level, and still acknowledge.
- **`_owner_of` and `_handed_away` do not normalise `..`**, so
  `chown -R "${INSTALL_DIR}/../raccoon/software"` passes the unit-file test.
- **`_unit_reach` sees only `/bin/sh` for an
  `ExecStart=/bin/sh -c '… venv/bin/python …'` wrapper.** It no longer raises
  on a systemd line continuation: the listener units of November 2026 used
  one, which took the root-ownership guard down with a raw `ValueError`, so
  continuations are joined now and a test holds it. The wrapper half stands.
- **`server.py`'s `except ImportError` around the beacon import** would also
  catch an `ImportError` raised from inside `beacon`, re-raising something
  less specific. It cannot happen today.
- **Two loopback-equivalent page hosts are not recognised by the prefill
  guard**: `*.localhost` (RFC 6761), and a hostname aliased to loopback in
  `/etc/hosts` or an SSH config, which JavaScript cannot know. The documented
  path, `ssh -L` and then `localhost`, is covered.
- **The Settings panel shows the interface address as `localhost` only when
  the operator host is `0.0.0.0`.** This predates the fix.
- **`aiCall()` does not clear the token on a 401.** The `/api/ai/*` proxy
  passes the companion service's status through, so a service-side 401 would
  wrongly clear a good token. Accepted: any stored token also drives
  `refreshAgents` every 3 s through `api()`, so a bad one is caught within one
  poll. A `WWW-Authenticate: Bearer` header on the C2's own 401 would be a
  sturdier marker, since the proxy forwards only body, status and
  `Content-Type` and so cannot forge it, but it is a wider change.
- **`tokenRejected` clears whatever is stored now, not the token that was
  sent.** A tiny window; `submitToken` reloads at once.
- **The route-walk test fills every URL argument with `"1"`**, so a route that
  leaks only for particular argument values would be missed.
- **The widened scanner flags an `echo` that ends a line whose successor
  starts with `$`**, when the echo ends in `--key`. No real file does this,
  the gap allows only whitespace, backslash and backtick, and it fails
  loudly.
- **The scanner matches only `--flag` forms**, so a single-dash PowerShell
  `-Key $Key` handed to a child is not covered. None exists today.

---

## See also

- [`docs/C2_DEMO.md`](C2_DEMO.md) — the operator GUI tour, including the
  agent sections with screenshots
- `docs/superpowers/specs/2026-10-30-autonomous-agent-layer-design.md` — the
  design, with the reasoning behind the gate, the phases and the EV model
- `docs/superpowers/specs/2026-11-02-ev-calibration-amendment.md` — why `R`
  is separate from the score penalty
