# Taking from ARES: what is worth adapting, and what the evidence refuses

**Date:** 2026-12-14
**Subject:** a candidate-by-candidate decision on which parts of
[ARES](https://github.com/Mafifrizi/ARES) belong in this repository's
autonomous agent layer (`software/agent/`), with the evidence each
verdict rests on
**Status:** two candidates (4.1, 3.1) are built, and one prerequisite
test the evaluation found for itself; the rest are sequenced at the end

---

## How to read this, and the one thing that decides most of it

ARES advertises a great deal that it does not run. `README.md:75` offers
*"Goal-directed attack planning: set `domain_admin` or `cloud_audit`, and
the decision engine synthesizes multi-stage execution paths"*, and
`README.md:78` offers *"66 active production modules"*. Its own
architecture document says the opposite on the same tree:
`docs/architecture.md:3` is headed *"Status: C-LIVE-v1 safety wiring;
descriptors inactive"*, and `docs/architecture.md:331-332` says
*"Production Strategy and Goal planning also fail closed while all
production descriptors remain ineligible."*

**Neither sentence is evidence.** Every claim about ARES below is read
out of the code, and every claim says whether the path is reachable from
a first-party entrypoint or is fail-closed, dead, or reachable only from
a test. Where ARES's documents and ARES's code disagree, the code
decides — and the disagreement is recorded, because it changes what a
reader of ARES would believe they were getting.

That distinction is not a technicality. It moves four of the five areas.
The headline mechanisms of areas 2 and 4 — goal planning with a failure
fallback graph, and the typed error taxonomy's action hints — are **not
implementations this repository could port**. They are declarations with
no consumer. Porting them means writing them, and the effort estimates
say so.

**Clone and commit.** Everything was read from a clone at
`369e7150b62352cdb809388ad32e9183775ae290`
(`fix(reporting): escape untrusted finding text in Markdown; block IMDS
in PDF render (#76)`, 2026-11-12), the tip of `origin/main`. The clone
lives in a temp directory outside this working tree and is not vendored
in. It was cloned twice, a day apart, at the same SHA; the citations below
were re-checked against the second clone.

**Licence.** ARES is MIT (`LICENSE:1`; `Copyright (c) 2026 Mafifrizi` at
`LICENSE:3`). This repository is GPL-2 (`LICENSE:1-2`). MIT into GPL-2 is
permitted — MIT adds no term GPL-2 contradicts — but it is not free:
`LICENSE:12-13` requires that *"The above copyright notice and this
permission notice shall be included in all copies or substantial portions
of the Software."* Any candidate below that proposes copying ARES code
carries that obligation, and it is restated at that candidate. Candidates
that take only a shape — a vocabulary, a field list, an ordering — carry
none, and that is said too. **As adopted, no ARES code is copied**, so no
attribution obligation has been incurred; the one place copying was
tempting is named under 1.1 and is not recommended.

### The three buckets

Findings stay visibly apart. Each area carries all three, and an empty
bucket says so rather than being omitted.

- **Confirmed** — read in the code, cited by path and symbol.
- **Approximated** — inferred, with the basis named.
- **Unverifiable** — could not be settled, with the reason.

A verdict never rests on an approximated finding without saying so.

### Relationship to the other document

[`2026-12-13-agent-layer-gaps-design.md`](2026-12-13-agent-layer-gaps-design.md)
is the implementation-facing version of the same conclusions, written
without naming ARES. **This document is the sourcing: it carries the
evidence, the reachability determinations and the licence position.**
Where the two differ on a recommendation, this one is the record of why.

---

## The hard promises, and one that no test actually holds

Five promises constrain every candidate. Four are asserted by tests. The
fifth is asserted by a comment, and finding that out is worth more than
most of what follows.

| # | Promise | What holds it |
|---|---------|---------------|
| 1 | **The four pinned agent dependencies.** `aiohttp==3.13.5`, `croniter==7.0.0`, `requests==2.32.5`, `pyyaml==6.0.3` — `software/agent/requirements.txt:24-27` | The **form**: `software/tests/test_requirements_pins.py:64`, `:74`. The **presence** of the four: `software/tests/test_agent_deployment.py:78`, `:82`. The **count**: `TestTheAgentsFileHasNotGrown` in `test_requirements_pins.py` — **written on 2026-12-14 as part of this work**; before that, nothing |
| 2 | **The eight of the implant.** `software/requirements.txt:31-38` | `software/tests/test_requirements_pins.py:122` `test_the_same_eight_distributions_and_no_more` |
| 3 | **The stdlib-only beacon.** `software/c2/beacon.py:7` | `software/tests/test_way_out_handoff.py:1488` — an **AST walk**, not a text search |
| 4 | **The C2 runs unchanged without the agent package.** | `software/tests/test_status_quo.py:98` (imports the server with `software.agent=None`), `:105` (a literal `"software.agent"` substring check over `server.py` only), `:127`, `:231`. A review of this document added the three the draft left out, and they are the strongest: `TestExistingSuiteUnaffected` (`:52`), `TestC2WithoutAgentPackage` (`:92`), `TestC2WithoutAgentService` (`:138`) and `TestBeaconCompatibilityBothWays` (`:172`) |
| 5 | **Root privileges on the C2 host.** | For the **C2**: `software/tests/test_shipped_image.py:471`, `:502` — solid. For the **agent**: `software/tests/test_agent_deployment.py:141` only, and it is **weaker than it reads** — see below |

### Promise 1's count was held by prose, and now is not

**Confirmed.** An earlier draft of this evaluation claimed a fifth pinned
agent dependency would turn `software/tests/test_agent_deployment.py:78`
red. **It would not.** That test is an `assertIn` loop:

```python
# software/tests/test_agent_deployment.py:78-80
def test_the_agent_declares_what_it_actually_imports(self):
    for package in ("aiohttp", "croniter", "requests", "pyyaml"):
        self.assertIn(package, self.reqs, package)
```

It asserts the four are **present**, not that they are the **only** four.
`test_requirements_pins.py:64` constrains the *form* of a declaration —
an exact `==` pin matches whatever the package is — and `:122` reads
`software/requirements.txt`, not the agent's file, where `cryptography`
is already in `EXPECTED` (`:119-120`). A fifth exact pin left the whole
suite green.

**That gap is now closed.** `TestTheAgentsFileHasNotGrown`
(`software/tests/test_requirements_pins.py`) asserts
`assertEqual(names, EXPECTED)` against the agent's four, in the shape the
implant's eight already used. It was proved able to fail: appending
`cryptography==50.0.2` turns it red naming `cryptography`. It was built
first, ahead of any candidate, because the promise it holds was worth
pinning whether or not a candidate ever lands.

### Promise 5 is the other one that is easy to misread

**Confirmed.** The C2 service *does* run as root, deliberately and
visibly: `software/c2/docker-compose.yml:21` is `user: "0:0"`, and the
comment at `:19-20` says why — *"Responder and a raw-socket `nmap -sS`
are what stop"* without it.
`software/tests/test_shipped_image.py:502` requires that line to exist
**and** `NET_RAW` **and** something beside it naming Responder. The
images nevertheless declare a non-root default (`USER raccoon` —
the C2's at `software/c2/Dockerfile:276`, the agent's at
`software/agent/Dockerfile:55`), so *"privilege stops being the default
nobody chose"* (`software/tests/test_shipped_image.py:457-462`). An
earlier draft cited only the agent's line while discussing the C2's
image; a review of this document caught it.

So the promise is not "nothing may be root". It is: **the C2's root is
already spent, named and justified; the agent's is not.** A candidate
needing root cannot live in the agent, and putting it in the C2 collides
with promise 4 instead. That fork decides candidate 1.1.

**And the agent's half is held more weakly than it reads — a second
missing test, found by the review of this document.**
`software/tests/test_agent_deployment.py:141`, the single assertion of
`test_the_image_does_not_run_as_root` (`:138`), is
`assertRegex(self.df, r"(?im)^\s*USER\s+(?!root)\S+")`. The negative
lookahead rejects the literal word `root` and **passes `USER 0` and
`USER 0:0`**, which are the same thing; it also passes when a later
`USER root` follows an earlier non-root one, since `assertRegex` needs
only one match. Nothing checks the agent's *compose* service at all:
`:138` reads the Dockerfile, and `software/tests/test_shipped_image.py:502`
slices out only the `raccoon-c2` block.

The C2's own test does it properly —
`software/tests/test_shipped_image.py:471-477` extracts every `USER`
value and asserts none is in `("root", "0", "0:0")`. **The agent wants
the same shape**, plus an assertion that its compose service does not
override the user. That is the second prerequisite this document has
found for its own switches, after the dependency count, and unlike that
one it is **not yet written**.

---

## The five areas, measured

```openui-lang
root = Stack([hdr, tbl, note])
hdr = Text("**What each area actually ships in ARES.** \"Reachable\" means a first-party entrypoint can get there at 369e715.")
tbl = Table(["Area", "ARES core, lines", "Reachable?", "Already solved here?"], [["1 ScopeFirewall", "1217", "No - debug-only path", "in-process only; no OS layer"], ["2 Goal planning", "3181", "No - plan() raises on line 1", "deliberately not built"], ["3 Tool contracts", "9251, 85% data", "No - OUTPUTS too; rest display only", "registry filter yes; MITRE no"], ["4 Error taxonomy", "553, stdlib-only", "No - hint is log-only", "two narrow taxonomies"], ["5 Evidence/reporting", "2397", "reports yes; checkpoints no", "report yes; dry-run now yes"]])
note = Callout("Areas 2 and 4 have no mechanism to port: their headline features are declarations whose only consumers are tests or docstrings.", "warning", "The finding that reorders everything")
```

### Area 1 — OS/transport-level scope enforcement (ScopeFirewall)

**Confirmed.** Two unrelated layers in one 1217-line file, and neither is
nftables, pf, seccomp, LD_PRELOAD or a network namespace.

*Layer A* is a CPython method-slot monkey-patch.
`ares/core/scope_firewall.py:461` `install_hooks()` reassigns
`socket.socket.connect`, `connect_ex`, `sendto`, `sendmsg`,
`asyncio.base_events.BaseEventLoop.create_connection`,
`urllib.request.getproxies`, `requests.utils.get_environ_proxies` and the
*private* `httpx._utils.get_environment_proxies` (`:467-489`). Enforcement
is task-local through a `ContextVar` (`:45`). The decision is pure
`ipaddress` arithmetic in `resolve_and_pin_address` (`:184`) and
`assert_allowed_address` (`:307`).

*Layer B* is `OSFirewallController` (`:604`), which shells out to
`netsh advfirewall` on Windows (`:747-792`, blocking the *complement* of
the in-scope CIDRs, matched by **executable path** not PID — conceded at
`:612-616`) and `iptables`/`ip6tables -I OUTPUT` with `-m owner` on Linux
(`:794-830`).

**Reachability: none in the default configuration.** Three callers, and
none of them runs. `AresEngine.run_module` at `ares/core/engine.py:686`
is the one the architecture describes, and whether anything reaches
*that* is settled below; `SandboxRunner` calls the guard twice more
(`ares/core/sandbox.py:487` with `strict_mode`, `:627` with
`uid_owner=parent_uid_firewall`) and writes two further calls into the
child scripts it generates (`:1106`, `:1178`). The sandbox route is
test-only: `SandboxRunner` is built solely by `AresContainer.production`
(`ares/core/di.py:216-227`), whose only callers are
`tests/integration/test_campaign.py:171` and
`tests/simulation/test_scenarios.py:608`. A review of this document
caught the earlier claim that `engine.py:686` was the *only* caller; the
verdict survives the correction, but the sandbox is where ARES's
`--uid-owner` variant actually lives (see the open items). All 62
first-party descriptors ship `future_gateway_eligible=False`, so
`_c_live_descriptor_gate` (`ares/api/server.py:875`, returning
`"descriptor_unavailable"` at `:881-882`) blocks them — but the gate has
a descriptor-less escape hatch at `ares/api/server.py:888-892`, whose own
comment names `credential.ssh_spray` as exactly this case. The
arithmetic, by AST rather than from `README.md:78`: **71** classes with a
string `MODULE_ID`, minus `BaseModule` (empty) → **70**; minus **4** with
`ENABLED = False` → **66 active**; against **62** descriptors of which 2
point at disabled modules → **60 covered**; leaving **six** past the gate:
`credential.ssh_spray`, `credential.ticket_converter`,
`linux.ccache_hunt`, `linux.keytab_abuse`, `linux.samba_secrets`,
`linux.sssd_harvest`.

Three defects bear on adoption, all confirmed:

1. **Root only, and macOS fails open.** `is_elevated` (`:634-645`) accepts
   `geteuid()==0` for `linux` *and* `darwin`, but rule construction
   covers only `win32` (`:747`) and `linux` (`:794`). On darwin as root
   `sub_rules` stays empty, the apply loop at `:834` runs zero times, the
   rollback at `:848` is skipped, `_verify_subrules([])` returns `True`
   at `:706`, and `:864` sets `VERIFIED_ACTIVE`. `get_status()`
   (`:667`) then reports `"os_level_active": True` with **zero rules in
   existence**, and neither `ARES_REQUIRE_OS_FIREWALL` raise site
   (`:865-868`, `:894-897`) is on that path. `CAP_NET_ADMIN` alone is
   rejected; there is no capability probe.
2. **No crash recovery.** `atexit.register(...cleanup_all)` at `:1002` is
   the only cleanup, with no signal handlers. `_active_rules` is a
   *class* attribute (`:629-630`), never persisted, and rule names are
   `secrets.token_hex(6)` (`:742`) — so a startup sweep for orphans is
   impossible by construction and none exists. `uninstall_hooks()`
   (`:497`) has zero production callers.
3. **One env var disarms the live path.** `engine.py:686` passes no
   `strict_mode`, so the guard defaults to `False` (`:1060`) and
   `ARES_SCOPE_FIREWALL_ENABLED=0` yields `yield None; return` at
   `:1083-1085`.

**Approximated.** Linux cleanup probably orphans rules on a real kernel.
Apply at `:802` carries `-m owner --uid-owner` and `-o lo`; delete at
`:803` drops both, while `_verify_subrules` at `:696` reconstructs the
full spec. Predicted: verify passes → `VERIFIED_ACTIVE` → delete fails →
`CLEANUP_PENDING` → `atexit` retry fails identically. *Basis:* the
apply/delete asymmetry at five rule pairs plus iptables' exact-match `-D`
semantics. Not executed — no Linux kernel here, and ARES's own tests mock
`subprocess.run`.

**Confirmed — and the floor is the answer, which an earlier draft left as
approximated.** Passing the descriptor gate is necessary and not
sufficient. `run_module` (`ares/core/engine.py:565`) takes a
`dispatch_context` (`:573`) and calls `consume_dispatch_context` at
`:576`. On the normal route, `ares/api/server.py:2830` goes through
`coordinator.execute_module` → `_prepared_admission`, which **returns
`None` for any module without a descriptor**:

```python
# ares/db/execution_lifecycle.py:3590-3595
            descriptor = get_descriptor(intent.module_id)
            if descriptor is None:
                # ... Modules lacking a registered descriptor cannot prove their capabilities,
                # opsec noise, credential policies, or parameter schema, and fail-closed.
                return None
```

So the two sets close on each other: descriptor-**bearing** modules are
stopped by `_c_live_descriptor_gate`, and descriptor-**less** modules are
stopped by the coordinator. The only branches minting a context are
`ares/api/server.py:2589-2600` and `:4132-4148`, both behind
`if not has_c_live_override and get_settings().ares_debug:` (`:2589`),
and `ares_debug` defaults to `False` (`ares/core/config.py:82`).

**In the default configuration, no module dispatches at all — so
`ScopeFirewall`, `run_module` and every module are unreachable.** The six
are a **debug-only** path through a seam `ares/core/execution_admission.py:567`
calls private and test-only. That is the honest ceiling *and* floor, and
it makes candidate 1.1 weaker still: the mechanism it would adapt has no
reachable exercise in ARES to learn from.

**Unverifiable.** Whether the netsh/iptables rules filter packets at all.
Needs an elevated Windows console or a root Linux kernel; the review ran
read-only on macOS. ARES's own `docs/security-model.md:170-171` marks
those rows `NOT VERIFIED`.

**Here.** `software/agent/scope.py` is 632 lines with no I/O, no DNS and
no OS call except `socket.inet_aton` (`:242`). `check` (`:525-541`) wraps
`_check` (`:543-579`) in `except Exception` and refuses (`:539-541`).
`allow` is parsed `strict=True`, `deny` `strict=False` (`:521-523`) —
*"a typo must not widen the authorisation"* (`:517`). The single
enforcement call is `software/agent/executor/router.py:565`, inside
`_screen` (`:529-621`), and `router.py:2-7` says why it is not in a tool:
*"they live here, outside anything the model can call, so that it cannot
skip one by not asking."* **There is no OS or transport-level
enforcement anywhere in `software/agent/`** — a grep for
`iptables|nftables|netns|seccomp|apparmor` returns one hit, a comment at
`router.py:154`.

### Area 2 — deterministic goal planning with a failure fallback graph

**Confirmed, and this is where ARES's README is furthest from its code.**

```python
# ares/goal/engine.py:383-385
        if not self._c_live_test_planning_enabled:
            raise PermissionError("C-LIVE Goal planning is non-dispatchable")
```

The flag is initialised `False` at `:344` and written in one place,
`_configure_c_live_test_planning` (`:346-353`), whose only repo-wide
caller is `tests/unit/test_cli_reporting_goal_planning.py:884`.

`StrategyEngine` — **a different class in a different file from
`AdaptiveAttackStrategy`**, and the two are easy to conflate —
is defined at `ares/strategy/engine.py:32` as that file's only class.
`StrategyEngine.run_autonomous_engagement` (AST span `282-735`) has an
**unconditional return** at `:327`, followed by **404 lines of dead
statements** (`:332-735`), the largest a 369-line loop at `:349-717`.
Even a revival is neutered twice: `_run_ai_planner` (`:757-768`) returns
`confidence_score: 0.0`, tripping the guard at `:405`, and
`_run_single_module` (`:770-776`) raises `PermissionError`.
`StrategyEngine` is never instantiated in `ares/` at all.

`AdaptiveAttackStrategy` is at `ares/goal/adaptive.py:156-289` and has no
such return. It is dead for a different reason: instantiated only from
`tests/integration/test_campaign.py:593` and
`tests/simulation/test_scenarios.py:369-403` — **zero production
instantiations**, i.e. test-only.

The route an operator would reach for, `POST /strategy/engage`
(`ares/api/server.py:3040`), never touches `StrategyEngine`. It calls
`_strategy_test_plan(body)` (`:3034-3037`), whose entire body is
`del body; return None`, then returns
`_c_live_unavailable_response("descriptor_unavailable")` at `:3063`.

**No flag turns any of it on.** A grep for
`environ|getenv|get_settings|settings\.` across `ares/goal/` and
`ares/strategy/` returns three docstring lines and zero executable env
reads. The gates are leading-underscore instance attributes written only
from `tests/`, and the descriptor catalog is a frozen `MappingProxyType`
(`ares/modules/descriptors.py:8792-8797`) with an integrity assert at
`:8787-8790`.

**What is real and reachable:** `CapabilityGraph`
(`ares/goal/engine.py:174-276`, 103 lines, three plain dicts at
`:198-204`, **no networkx**) via the CLI `ares goal capabilities`
(`ares/cli/typer_main.py:2777-2805`), which does call
`PluginLoader().load_all()`. And `AttackPlanner`
(`ares/goal/planner.py:173-508`) via `ares chain suggest` — except that
command builds `ModuleRegistry()` bare at `typer_main.py:803`, so
`candidates = list(self.registry.all())` (`planner.py:214`) is always
empty and the scorer never runs on anything.

**The failure fallback graph: real data, no control flow.**
`FALLBACK_GRAPH` (`ares/goal/adaptive.py:59-142`) is genuine — 12 keys,
22 `FallbackOption` entries with `module_id`, `reason`, `conditions`,
`priority`, `params_update` — with zero production callers. The class
docstring at `ares/goal/engine.py:322` promises *"Fall back to
alternative chains if primary chain fails"*; there is no failure
callback, no retry loop and no `except` → re-plan anywhere.
`GoalEngine.execute()` (`:573-715`) **breaks** on a non-terminal
disposition (`:700-705`). The one piece of code that would wire it lives
inside a docstring at `ares/core/errors.py:494-509`.

ARES's own `docs/engine_design.md` is candid where the README is not:
`:235` is headed *"Legacy GoalEngine/AttackPlanner design (production
inactive)"* and `:261` *"Legacy AdaptiveAttackStrategy (production
inactive)"*.

**Approximated.** Even inside the test seam, `GoalDefinition.fallback_chains`
is starved: `_select_chain` returns `dynamic_chain` at `:449-456`
whenever the capability backward-chain yields anything, before reaching
the `fallback_chains` loop at `:459-462`. *Basis:* statement order; not
executed.

**Confirmed, and it sharpens the point:** `ares/goal/engine.py:186`, the
`CapabilityGraph` worked example in `GoalEngine`'s own docstring, says
`ad.dcsync OUTPUTS ["ntlm_hashes", "domain_admin_creds"]`. The real
module declares `OUTPUTS = ["ntlm_hashes"]`
(`ares/modules/ad/dcsync.py:54`). ARES documents a backward-chain example
that could not resolve against its own registry.

**Confirmed, and it was filed as unverifiable until a review settled it.**
The 404-line dead block never ran in this release line, and the commit
that disabled it is readable: `5669724` *"Implement C-LIVE-v1 execution
lifecycle"* (2026-08-30) introduced the unconditional `return`, and its
parent `5669724^` holds the version before it. An earlier draft called
this unverifiable on the ground that the clone was `--depth 50`; the
clone is not shallow at all (`git rev-parse --is-shallow-repository`
answers `false`, 468 commits), so the boundary it invoked does not
exist. What the block *did* before that commit is therefore readable
too, and was simply not read.

**Here.** Goals are deliberately **a row the operator writes**. The
`goals` table (`software/agent/store/schema.sql`) carries `run_id`,
`text`, `state CHECK(...)`, `note`, `set_by DEFAULT 'operator'`, and
`software/agent/store/queries.py:232-233` is explicit: *"Nothing here
derives a state from the rows."* `Campaign._goal_section`
(`software/agent/orchestrator.py:507-571`) states the design: *"A goal is
not authority. It widens nothing"* (`:548-553`) and *"The verdict is not
yours either"* (`:554-557`). Planning is LLM-driven with no deterministic
planner; `software/agent/graph.py:2-7` says it decides where a campaign
is *drawn*, not what it does. A failed task returns an error string to
the orchestrator model (`orchestrator.py:791-795`) — **no retry, no
backoff, no alternative-tool fallback**; the only real fallback chain is
the provider chain (`software/agent/llm/failover.py:41-47`).

### Area 3 — tool contract metadata and artifact correlation

**Confirmed.** Plain annotated class attributes with mutable defaults on
the abstract base, `ares/modules/base.py:425-429` (abridged — `:426`
`REQUIRED_PARAMS` omitted, not being one of the four):

```python
OPSEC_LEVEL:        OpsecLevel  = OpsecLevel.LOW
REQUIRES:           list[str]   = []
OUTPUTS:            list[str]   = []
MITRE_TECHNIQUES:   list[str]   = []
```

All 70 shipped module classes declare all four (AST walk; a naive grep
over-counts `OPSEC_LEVEL` at 73 and under-counts `REQUIRES` because four
modules pack three attributes onto one line, e.g.
`ares/modules/ad/enum_spn.py:73`).

**They are advisory.** `validate_module_class`
(`ares/modules/base.py:818-831`) checks only `MODULE_ID`, `MODULE_NAME`,
`MODULE_CATEGORY`, `MODULE_DESCRIPTION` (`:813-815`).
`PluginLoader._is_valid_module_class`
(`ares/core/plugin/loader.py:455-465`) checks only the subclass and a
non-empty id. The one typed validator, `module_metadata()`
(`ares/modules/sdk.py:154-168`), is used by **no first-party module**.

**`OPSEC_LEVEL` changes no reachable behaviour.** `can_run_with_noise()`
(`base.py:659-673`) has zero callers;
`_require_high_noise_module_access` (`ares/api/server.py:2470`), which
raises 403, is called only from `tests/unit/test_api_endpoints.py`;
`ares/collab/manager.py:113-118` is dead because
`from ares.core.opsec.opsec import OpsecLevel` raises `ImportError` —
that module defines no such symbol — swallowed by `except Exception: pass`
at `:117-118`. The one gate with teeth,
`ares/db/execution_lifecycle.py:199-200`, reads the *descriptor's*
`opsec` and is unreachable for all 62.

**The capability vocabulary is free-form.** No enum, Literal or registry
for `REQUIRES`/`OUTPUTS` anywhere (`ares/core/capabilities.py` is the
sandbox's `CAPABILITIES`, a different attribute). Measured: 17 distinct
`REQUIRES`, 97 distinct `OUTPUTS`. `BaseModule.validate()` enforces a
hardcoded six-element whitelist (`base.py:333-337`) and silently drops
the rest — including `local_admin_creds`, the most common requirement at
nine modules. The one place `OUTPUTS` does real work is artifact
normalisation (`ares/core/engine.py:1414-1429`) — **and that is behind
the same dispatch wall as everything else**, since it sits in
`_finalize_committed_module_result` (`:1349`), whose only caller is
`ares/core/execution_admission.py:1079`, the admission path that fails
closed for descriptor-less modules. An earlier draft called `OUTPUTS`
reachable; a review of this document corrected it. Where
`ArtifactNormalizer._normalize_capability`
(`ares/normalize/artifacts.py:489-583`) is a 67-key literal dict whose
unmatched branch is `return 0` at `:583` — **no log, no error**.

**MITRE has three sources, and only the per-finding one has a reachable
reader.** An earlier draft said two, and the review of this document
corrected it — the correction matters because the third source is the
shape candidate 2.1 proposes.

1. `MITRE_TECHNIQUES` on the class, read on a **reachable** path by
   `BaseModule.metadata()` (`base.py:651-652`, `"mitre"` and
   `"mitre_list"`), which `ares/api/server.py:2291` and the CLI expose.
2. `_MODULE_TECHNIQUE_MAP` (`ares/technique/library.py:616-695`), read by
   `TechniqueMapper().for_module()` — which `BaseModule.report()`
   (`base.py:383-413`) uses, and `report()` has **no production caller**.
3. **`Finding.mitre_technique`** (`ares/core/campaign.py:41`), persisted
   at `ares/db/database.py:1728` and read by the reachable report
   generator at `ares/modules/reporting/report_gen.py:238`, `:483`,
   `:594` and `:647`. Modules set it as a literal at roughly 184 sites,
   and at least one derives it from `MITRE_TECHNIQUES`
   (`ares/modules/lateral/modules.py:496`).

So the display surface reads the class attribute, the dead `report()`
reads the map, and **the live report reads a per-finding literal**. Three
places, three answers.

**Approximated.** Measured drift between the two: 5 modules declare
techniques and are absent from the map; one map entry
(`"reporting.report_gen"`) has no module; and **20 of the 65 overlapping
modules disagree**, including `network.http_fingerprint` (class
`T1592.002` vs map `T1595.002`) and `windows.registry_enum` (class
`T1552.002,T1082` vs map `T1012`). The library holds 34 techniques while
the classes reference 84 distinct ids, 56 absent and silently filtered at
`library.py:707`. *Basis:* AST diff; not executed.

**Approximated.** Of the 97 declared `OUTPUTS`, 56 have a normaliser
handler and **41 do not**, including `lateral_session` (7 modules),
`command_output` (6), `owned_hosts` (5); 11 handler keys are dead.
*Basis:* static AST intersection against the handler dict, assuming it is
not mutated at runtime (it is a local literal rebuilt per call). Not
executed. If right, a one-character typo silently costs all downstream
artifacts for that module.

**Artifact correlation is unreachable, with a field-name bug.**
`ArtifactCorrelationEngine` (`ares/artifact_intel/correlation.py:82-376`)
runs seven rules. Its only first-party caller is
`AttackPlanner._score_artifact_match` (`ares/goal/planner.py:447`) behind
`if session and hasattr(session, "artifact_store")` (`:450`), and
`ares chain suggest` passes `session=None`. Even with a session, `:454`
reads `getattr(opp, "recommended_modules", [])` while
`CorrelationOpportunity` declares **`attack_modules`**
(`correlation.py:63`) — so the test is always `False` and the
`artifact_match` factor, weight 0.15 in `_SCORE_WEIGHTS`
(`planner.py:110`), is permanently zero. `ArtifactIntelEngine`
(`ares/artifact_intel/engine.py:72-318`) has zero callers and is not
exported. The store is in-memory only
(`ares/normalize/artifacts.py:379-380`) and `_hydrate_from_db`
(`ares/core/runtime_state.py:115-159`) never rehydrates it.

**Two metadata systems, with uncaught drift.** `ares/modules/descriptors.py`
is 9251 lines, of which `:914-8785` is one tuple literal of 62
`ModuleDescriptor(...)` calls — **7872 lines, ≈85%, hand-written data**,
≈127 lines per module — carrying `declared_outputs` and `legacy_requires`
but **no MITRE field at all**. The cross-check that would catch drift,
`bind_first_party_registry` (`:8928-8976`), asserts the right things at
`:8965-8967`, has no production caller, and is structurally unreachable
even in tests: a set-equality gate at `:8941-8944` trips first (62
descriptors against 60 active first-party modules). The only test that
runs it **asserts the failure**
(`tests/unit/test_module_descriptor_readiness.py:14373-14378`).

**Unverifiable.** All of Area 3 is static. `ares/modules/descriptors.py:22`
imports `pydantic`, which is not installed here, so the 62
`ModuleDescriptor` constructors could not be watched surviving their own
`__post_init__` — which calls `issubclass(..., BaseModel)` at `:476` —
nor the `OUTPUTS → ArtifactNormalizer` path followed end to end. The
integrity assert itself is **not** in this bucket: it is two `len()`
checks at `:8787-8790`, both against 62, and both are settleable by
counting, which a review did (see the open items). (ARES's `requires-python = ">=3.11,<3.13"` at
`pyproject.toml:11` against this machine's 3.9.6 is context, not the
obstacle: the file parses under 3.9.) Settleable by installing into a
throwaway environment; not settled because the boundary was to install
nothing.

**Here.** A tool is a `NamedTuple` with declaration-driven filtering,
`software/agent/tools/__init__.py:40-60`, carrying `spec`, `roles`,
`levels`, `build`, `requires_caps` (`:51`), `requires_online`,
`requires_c2`. `registry._select`
(`software/agent/tools/registry.py:51-58`) filters on those, and `:11`
states the property ARES lost: *"The filter reads those declarations and
knows no tool by name."* `software/tests/test_agent_tools.py:279`
`test_every_schema_property_is_an_argument_of_the_function` binds every
JSON-Schema property against `inspect.signature` in both directions — the
contract check ARES does not have. Risk is priced on **commands**:
`safety.RISK_TABLE` rows are `Classification` namedtuples carrying
`tier, action_key, action_class, points, p_success, p_detect, phase, reason`
(`software/agent/safety.py:33-36`). **There is no MITRE field anywhere in
this repository** — a grep across `software/agent/`, `configs/` and
`docs/AGENT.md` returns zero.

### Area 4 — the typed error taxonomy with action hints

**Confirmed. The taxonomy is excellent and the mechanism is inert.**

`ares/core/errors.py` is 553 lines and **stdlib-only** — its entire
import block is `from __future__ import annotations` and
`from typing import Any` (`:39-41`). It holds 30 exception classes, five
action constants as plain `str` class attributes (**not** an enum,
`:51-57`), and a 14-entry HTTP status map (`:524-539`). The hint is
class-static: `action` is a read-only property (`:72-75`) with no setter.

**No production code branches on it.**

```python
# ares/core/errors.py:493-510 — lines 494-509 are the docstring
def resolve_action(error: AresError) -> str:
    """
    ...
        action = resolve_action(e)
        if action == AresError.RETRY:
            task_queue.requeue(task)
        elif action == AresError.FALLBACK:
            next_mod = adaptive_strategy.next_alternative(module.MODULE_ID, target)
    """
    return error.action
```

Its callers are `tests/integration/test_campaign.py` only. The names
`adaptive_strategy` and `task_queue` appear nowhere in the repository
outside that docstring. `to_dict()` (`:77-85`), the purpose-built
structured serialiser, has zero production callers. There are exactly
two production reads of `.action` — a log field at
`ares/core/engine.py:767` and `AresError.__repr__` at `errors.py:93` —
and **neither branches**; `engine.py:769` `_action = exc.action` is a
dead store among five assignments with zero reads. The comment at
`:778-779` makes it deliberate: *"Automatic engine retries are
forbidden."* `HTTP_STATUS_MAP` is unreachable: `ares/api/server.py`
imports nothing from `ares.core.errors`, there is no
`@app.exception_handler(AresError)`, and the catch-all at `:1082-1110`
returns a flat 500. HTTP 423 never appears.

**The account-lockout rule: four things, and the typed one is dead.**

1. `AccountLocked` (`:247-261`, `default_action = ABORT`), whose
   docstring claims *"Engine IMMEDIATELY stops all attempts against this
   account across ALL targets"* — **never raised anywhere in `ares/`**.
2. `is_lockout_risk` (`:513-521`) — a type+attribute predicate, no
   counting, test-only callers.
3. `AdaptiveOpsecEngine._check_auth_failure_rule`
   (`ares/core/opsec/adaptive.py:228-242`) — the **only** per-account
   counter, `auth_fail_threshold: int = 3` (`:102`). `AdaptiveOpsecEngine`
   has **zero production instantiations**.
4. `LockoutCircuitBreaker`
   (`ares/sdk/resilience/circuit_breaker.py:83-128`) — the one live
   mechanism, and it is a **case-insensitive substring match** on
   `str(exc)` against seven indicators (`:90-97`) with
   `failure_threshold=1`, wired by `@module_contract`
   (`ares/sdk/contracts/declarative.py:67-99`).

**Confirmed scope limit:** `declarative.py:41` does
`cls.CIRCUIT_BREAKER = circuit_breaker`, evaluated once per class at
import, so there are **52 independent breakers** (measured: 52
`circuit_breaker=LockoutCircuitBreaker(` sites across 47 files; the other
18 `circuit_breaker=` uses pass a plain `CircuitBreaker`), each with its
own `locked_accounts` set. Tripping one does not stop another. Nothing is
persisted; `module_runs` (`ares/db/database.py:883-891`) has no lockout
column. And there is **no enforced per-account attempt cap**:
`max_per_user` is read at
`ares/modules/credential/pass_spray.py:539` and never compared against
anything.

**The honeypot rule does not exist.** `HoneypotDetected` (`:448-461`) is
never raised and never caught; nothing populates its `indicators`. The
`"honeypot_detected"` auto-disable at `ares/goal/adaptive.py:185-188` has
zero production callers and belongs to the test-only
`AdaptiveAttackStrategy`. `DetectionLevel.SCAN_DETECTED` has zero
emitters. The one honeypot-adjacent filter,
`ares/core/validator.py:126` (`not s.get("decoy")`), reads a key **no
producer anywhere writes** — a repo-wide grep for `decoy` returns only
`validator.py:126` and `:128` — and is registered under `"ad.attacks"`
(`:327`), a module id that does not exist.

**Approximated.** `ERROR_STRATEGY_MAP` (`ares/goal/adaptive.py:145-153`)
has seven snake_case keys matched by substring (`strategy_hints`,
`:251-257`) while real messages are prose
(`ares/modules/base.py:567` lists *"access denied"* with a space), so
five of seven look unmatchable. *Basis:* comparing keys against the
templates in `_classify_error` (`base.py:527-597`); not fuzzed. Both belong to the test-only
class, so neither has a production caller either way.

**Unverifiable.** Whether `ARES_DEBUG` is ever set in a real deployment —
the one setting that would let `LockoutCircuitBreaker` be reached at all
— is operator practice, outside the repository. Two things about it are
confirmable and stated so the unverifiable part is not overread: it
defaults to `False` (`ares/core/config.py:82`), and it does **not** admit
a descriptor-bearing module, because the descriptor gate runs before the
debug branch in both routes (`:2578-2579`, `:4118-4122`, the latter
commented *"Descriptor/role gate must run regardless of ares_debug.
(AUDIT run-1 H5)"*).

**Here.** Two taxonomies, both narrow, both reachable. *Control signals* —
`software/agent/control.py:23`, whose subclasses escape the loop while
everything else becomes a tool result; `control.py:12-14` records what
happened when they did not: *"Swallowed into a tool result, both became a
line the model read and worked around."* *Transport results* —
`software/agent/executor/__init__.py:114-127`, whose fall-through is
reduced to a class name because *"the message of an unexpected error may
quote a URL or a header, and the result goes into the model's context"*
(`:122-123`). Action hints exist as **refusal text that names what would
work**: `scope._HINT` (`software/agent/scope.py:190-191`),
`loop._invoke`'s `available` list, `log_score`'s `valid_actions`
(`software/agent/tools/scoring.py:53-59`), `_goal_refusal`'s
`goals_in_scope`. **No lockout, honeypot, canary, tarpit or deception
handling** — greps return zero; the nearest is
`gate.scan_for_detection` (`software/agent/gate.py:172-187`) over five
signals (`_SIGNALS`, `:145-169`) with a **written exclusion list** (`:138-143`) and
its cost stated (`:133-136`).

### Area 5 — evidence and reporting

**Confirmed.** Reporting is the most real part of ARES and is reachable:
`POST /reports/{campaign_id}` (`ares/api/server.py:3650`) with `fmt`
constrained to `^(html|pdf|markdown|json)$` (`:3653`), and
`ares report generate` (`ares/cli/typer_main.py:849`). Path traversal is
properly blocked (`:3549-3573`, `:3587-3592`), jinja2 autoescape is on
(`ares/modules/reporting/report_gen.py:1948`), and sensitive-evidence
redaction is substantive (`:79-107`, `:108-118`, `:381-424`).

**Dry-run is reachable and structurally honest, semantically not.**
`AresEngine.dry_run_plan` (`ares/core/engine.py:1074-1208`) is reached at
`ares/api/server.py:4096-4097`, which short-circuits **before** the
idempotency requirement at `:4106` and **before** the descriptor gate at
`:4119-4122`. That ordering is the flaw: it returns `ready_to_run: true`
for the 62 modules the live path rejects. Its no-contact promise is a
string in its own payload:

```python
# ares/core/engine.py:1180-1182
"warnings": [
    "Dry-run validates the plan only; no module code contacts a target."
],
```

True by construction — no module is instantiated — not by enforcement.
Validation is a *presence* check only (`:1140-1156` iterates
`model_fields` and never calls `model_cls(**merged)`), and
`"missing_dependencies": []` is hardcoded at `:1178`.

**Checkpoints and resume are dead.** `CheckpointManager.save()`,
`.load()`, `.list_checkpoints()`, `.purge_old()` and `build_checkpoint()`
have **zero production callers**. The CLI borrows only the AES primitives
through private attributes (`ares/cli/_store.py:148-150`), writes a
different format to a different directory, and falls back to a
**hardcoded key** when none is configured (`:129-131`) which, with the
fixed KDF salt at `ares/checkpoint/manager.py:133`, is decryptable by
anyone with the source; `load_checkpoint` then silently falls back to
plaintext JSON (`:203-205`). `ares campaign resume` rewrites a JSON
`status` field to `"active"` (`ares/cli/typer_main.py:463-472`).
Findings are not in the checkpoint — only `manifest.findings_count`
(`manager.py:368`). `ares/replay/__init__.py:11-17` imports
`AttackReplayEngine` and `ReplaySession`, **neither of which exists**,
under `except ImportError: pass`; ARES's own `mypy-baseline.txt:238-239`
records both.

**Confidence is declared, not derived.** A float with Pydantic bounds
(`ares/core/campaign.py:40`); modules declare it as a literal — 104
`confidence=` literals — and the validator overwrites it
(`ares/core/validator.py:105`, `ares/core/engine.py:827`). With no
validator registered it is hardcoded:

```python
# ares/core/validator.py:71-80
if not checks:
    finding.confidence = 0.6
    finding.validated = True
```

**False-positive filtering is real and thin.** The threshold is genuine —
`should_report` (`validator.py:42-45`), called at
`ares/core/engine.py:823-847` with `_categorize_rejection_reason`
(`:408-431`). But `build_default_validator` (`:324-420`) registers about
19 real module ids out of 71, one registration is the nonexistent
`"ad.attacks"`, and several checks **can never reject** —
`_check_network_finding_evidence` (`:206-219`) returns `True, 1.0` on
every branch including the no-evidence fall-through.

**Confirmed bug:** the FP counter in every report is always 0.
`report_gen.py:215` counts `false_positive` findings in a list that
`ares/api/server.py:285-294` already filtered them out of.

**There is no chain of custody.** `ares/core/signing.py` (452 lines)
Ed25519-signs module **`.py` files** (`:245-271`) and never touches a
finding. The real evidence hashing, `ares/sdk/taint/evidence.py:67-119`,
self-computes a SHA-256 and a "Merkle" chain hash — and about 30 modules
build chains **without ever passing `parent_hash`**, so every parent is
`""`; `chain_hash` is never read; `verify_integrity()` is never called in
production; and the stored form drops the binding fields, so the digests
cannot be recomputed. `raw_output` is not persisted at all
(`ares/db/database.py:1730`).

**Dependencies: two heavy, one undeclared.** `jinja2>=3.1` is a **hard
core dependency** (`pyproject.toml:46`) whose only import in the tree is
`report_gen.py:28`. `weasyprint>=62.0` is the optional `[pdf]` extra
(`pyproject.toml:98-100`), not a core dependency — a review of this
document corrected the framing — but it is installed in the shipped image
(`Dockerfile:38-44`), so "primary path" holds for that image and not for
a plain `pip install`. It needs native
GTK/Pango/Cairo — `Dockerfile:28-32` installs five such libraries. The
README's *"no GTK deps on Windows/Linux"* (`README.md:79`) is **false for
the primary path**: `_gen_pdf` (`:2039-2068`) tries WeasyPrint **first**
(`:2043`) and falls back to a browser — an **undeclared binary
dependency** probed at `:2337-2371`, absent from `python:3.11-slim`.
`requirements-lock.txt:4-6` says of itself that it is not a lock file.

**Approximated.** Whether Chromium's `--host-resolver-rules`
(`report_gen.py:2135-2138`, the #76 IMDS mitigation) applies to a bare IP
literal. *Basis:* `MappedHostResolver` rewrites the host string before
resolution. Not verified against Chromium source or by running it; if it
does not, the AWS/Azure half is ineffective.

**Unverifiable.** Whether WeasyPrint's default `url_fetcher` would reach
a remote resource. Confirmed only that **none is passed** (`:2045`).
Needs WeasyPrint plus GTK installed and a render performed; no report
artefact of any format could be generated here.

**Here.** `PROOF_BASES = ("executed-live", "executed-lab", "inferred")`
(`software/agent/store/queries.py:139`) with the reason beside it —
*"Three values and no free text: the column exists to stop 'probably' and
'seems to'"* (`:136-138`). `EVIDENCE_LIMIT = 4000` (`:144`) truncates
with a visible marker. `TRIAGE_STATUSES` (`:190-191`) is
**operator-only**: `software/agent/store/db.py:43-46` — *"written by
nobody but the operator… The agent never reads or writes these."* The
report is Markdown only and `software/agent/report.py:43-44` says why.
Pause and resume are real and tested (`orchestrator.py:326`, `:338`,
`restore_orphans` at `:981`); **checkpointing does not exist** — a grep
returns zero. **A dry-run preview now exists** — see 4.1.

---

## The candidates

Fifteen candidates, ordered by the priority the evidence supports, not by
the order the areas were given. Area 3 splits into four (2.1–2.4) because
the evidence for its parts differs sharply; 1.3 is only the splitter.

**How the order was derived.** Value over effort ranks the six adoptable
candidates 4.1 (9/4 = 2.25), 2.1 (8/4 = 2.0), 3.1 (6/5 = 1.2),
2.4 (8/9 = 0.89), 3.2 (6/7 = 0.86), 1.1 (7/14 = 0.5). That ranking is
then **topologically sorted by dependency**: 2.1 cannot precede 2.4,
because a technique on a finding carrying no task and no phase cannot be
placed in a run; and 3.1 earns most of its value only after 4.1.

---

### 1.1 — OS/transport-level scope enforcement

**Verdict: ADAPT, behind a switch that ships off.** Last of the six.

**Reason.** The one genuinely new idea in all five areas: a
non-cooperative backstop catching egress the cooperative layer never saw.
But ARES's Layer A monkey-patches Python socket slots, and **this
repository's agent does not open sockets to targets** — it posts to the
C2 (`software/agent/c2client.py`) and the C2 tasks a beacon; commands run
in `subprocess`. A socket-slot patch in the agent would constrain nothing
a target ever sees, which is precisely how ARES's own primary layer is
bypassable. Only real OS rules would bite, and those need root.

**Named conflict with the hard promises.** Four, and they fork by where
the feature would live: two on the agent side, two on the C2's. The
first draft of this evaluation named two; the third and fourth came
from the fifth review.
*Promise 5, the agent half:* `is_elevated`
(`ares/core/scope_firewall.py:634-645`) accepts only `geteuid()==0`. The
agent image declares `USER raccoon` (`software/agent/Dockerfile:55`) and
`software/tests/test_agent_deployment.py:141` requires a non-root `USER`
— but **that test is weaker than it reads**: its negative lookahead
passes `USER 0` and `USER 0:0`, and nothing checks the agent's compose
service. So the collision is with the **design** promise plus a regex
that can be stepped around, not with a test that would reliably go red.
Fixing the test (the shape at
`software/tests/test_shipped_image.py:471-477`) is a prerequisite.
*Promise 4, the other fork, and weaker than it looks:* putting it in the
C2 — which does run as root — means the agent's scope policy reaching
into the C2's network stack, and **no existing test forbids that**.
`software/tests/test_status_quo.py:105` is a literal substring check for
`"software.agent"`, so a C2-side module importing nothing from the agent
leaves it green; `:98`, `:127` and `TestTheC2SetDidNotGrow` stay green
because `ares/core/scope_firewall.py:19-34` needs no dependency. So the
collision is with the **design** promise, not a named test — a candidate
whose only guard is a design promise needs a new test written alongside.

*And a third, which a review of this document found missing: promise 5
again, on the C2 side, and more sharply than on the agent's.* The
shipped deployment runs the C2 with `user: "0:0"`, `network_mode: host`
and `NET_ADMIN` (`software/c2/docker-compose.yml:21-22`, `:63-65`).
Rules written there are not written into a container's own tables but
into **the host's**, which the agent, the listeners and everything else
on that machine share. That also makes the comment above the `user` line
(`:14-20`) — *"Delete this line and the team server, the GUI, the API and
every Impacket tool still work"* — false for a C2 carrying this feature,
and `software/tests/test_shipped_image.py:502` would not notice, because
it reads the image and not the compose file. The C2 image's own default
is non-root (`software/c2/Dockerfile:276`); the compose overrides it.
*A fourth, if the code travels verbatim:* `software/requirements.txt` is
the C2's **and** the implant's file, so adding `structlog` there hits
promise 2's eight names (`software/tests/test_requirements_pins.py:122`),
not promise 1. An earlier draft said only that "a port must swap the
logger" and did not name the promise that would go red.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1712` — the executor is not told the C2 host's platform —
which this makes worse, since a platform-dependent firewall on an unknown
platform fails open exactly where it must not.

**Effort: 14 days** for the C2-side variant. 3 days for the rule builder
and platform matrix, 2 for the sweep and crash path, 3 for the agent↔C2
policy hand-off, 6 for tests.

**Attribution.** `compute_out_of_scope_cidrs`
(`ares/core/scope_firewall.py:533-591`, 59 lines of pure `ipaddress`
complement arithmetic) is the one piece worth copying rather than
rewriting. If copied, ARES `LICENSE:1-13` must travel with it in the
file, naming `Copyright (c) 2026 Mafifrizi`. **Not recommended**, and one
reason is mechanical: `scope_firewall.py:36-37` imports
`ares.core.logger`, which is `import structlog`
(`ares/core/logger.py:31-32`) — so a verbatim copy carries a dependency,
and a port must swap the logger for stdlib `logging`.

**Recommendation: do not build now.** The trigger that would change it is
nameable: the agent gaining a path that opens its own sockets to a
target. Today it has none.

---

### 1.2 — Deterministic goal planning (GoalEngine)

**Verdict: REJECT.**

**Reason.** There is nothing to adopt, and the design here is deliberate
in the other direction. `GoalEngine.plan()` raises on its first statement
(`ares/goal/engine.py:384-385`); `StrategyEngine` is never instantiated;
`run_autonomous_engagement` returns unconditionally at
`ares/strategy/engine.py:327` with 404 dead lines behind it;
`POST /strategy/engage` always answers `descriptor_unavailable` on its
default path because `_strategy_test_plan` is `del body; return None`
(`ares/api/server.py:3034-3037`). Adopting means **writing** a planner.

More decisively, it argues against this repository's design:
`software/agent/orchestrator.py:548-557` — *"A goal is not authority. It
widens nothing"* and *"The verdict is not yours either"* — and
`software/agent/store/queries.py:232-233`. A planner that synthesises a
chain from a goal is a goal that *is* authority.

**Named conflict with the hard promises.** None — a design collision, not
a promise collision, and worth being precise about. A planner would be
pure Python; `CapabilityGraph` is three dicts with no networkx
(`ares/goal/engine.py:198-204`).

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1709` — *"20 orchestrator turns is tight for four phases"*
— is the strongest case *for* a planner: a deterministic chain spends no
model turns deciding. But `docs/AGENT.md:1644` is why it would not help:
a failover does not re-derive the budgets, so the turn limit is worked
out once at startup from the primary, and a run reads it from that one
value for its whole life (`docs/AGENT.md:1644-1647`). A planner would reduce demand for turns without
changing the limit, and the limit is what bites.

**Effort if reconsidered: 20 days.**

---

### 1.3 — Tool contract metadata

Splits into 2.1–2.4 below; they do not share a verdict.

---

### 2.1 — A MITRE technique field

**Verdict: ADOPT the field. REJECT the layering.** Third in the sequence (second by value over effort, but it waits on 2.4).

**Reason.** A confirmed gap: a grep for `mitre|att&ck|T1[0-9]{3}` across
`software/agent/`, `configs/` and `docs/AGENT.md` returns **zero**. A
report naming no technique cannot be read against a client's detection
coverage.

**What to avoid is the layering, not the field.** ARES has three
sources (Area 3): the class attribute on a display path, a second map on
a dead one, and a per-finding literal on the live report. The
approximated drift — 20 of 65 disagreeing, 56 of 84 ids absent from the
library — is what the first two produce.

**The third is the one with a reachable reader — and its writer is not
reachable either.** ARES's report reads `Finding.mitre_technique`
(`ares/core/campaign.py:41` → `ares/db/database.py:1728` →
`report_gen.py:238`), i.e. a technique recorded **with the finding**, and
that reader does run. A review of this document narrowed the claim: a
`Finding` is only written by module execution (`engine.py:1369`,
`ares/api/server.py:2623`, `:4151`) or rebuilt from a campaign JSON
already on disk (`ares/cli/typer_main.py:1192-1208`), and the ~184
modules that set `mitre_technique` do not run by default — the same
dispatch wall as Area 1. So the earlier *"the third is what works"*
overstated it: what works is the **shape**, read end to end by a live
report, not a populated field in a default run. 2.1 therefore adopts the
shape rather than ARES's evidence that the shape pays — while refusing
the class-attribute layer that rotted beside it.

**The shape that works here** puts the technique on the
`safety.RISK_TABLE` row, not the tool. The table already carries eight
fields (`software/agent/safety.py:33-36`) and is already matched against
a command; `run_command` is one tool reaching dozens of techniques, so a
technique on the *tool* would be meaningless — which is the structural
reason ARES's per-module field could not be reconciled.

**Named conflict with the hard promises.** None. A string field and a
column touch no dependency, no beacon import, no C2 code.

**Named conflict with the documented Known limits.** This makes
`docs/AGENT.md:1724` **worse before better**: a technique on a finding
without a task or a phase is a technique nobody can place in the run. It
must land after 2.4.

**Effort: 4 days.** What a new field actually breaks is narrower than an
earlier draft claimed, and the correction matters because the draft named
the wrong promise. Reading a field **by name** does not break when a
field is added; what breaks is the four *keyword* constructions of
`Classification` — `software/agent/safety.py:41`, `:341`,
`software/tests/test_agent_gate.py:31` and
`software/tests/test_agent_router.py:1448`, the last of which a review of
this document found missing from the count. And the beacon does **not** hold
a copy of `RISK_TABLE`: `software/tests/test_way_out_gate.py:72-81` holds
`WAY_OUT_TABLE` as `(points, p_success, p_detect)` tuples, and `:183-190`
asserts the way-out rows are *not* in `RISK_TABLE`. **So promise 3 is not
in play at all** — it concerns imports, and a string field cannot violate
it. The `findings` column is three edits per the migration contract under
2.4.

**Attribution.** None. No ARES code; ATT&CK ids are MITRE's published
vocabulary.

---

### 2.2 — OPSEC level as a declared attribute

**Verdict: REJECT.**

**Reason.** Already here in a stronger form, and ARES's changes no
reachable behaviour (see Area 3). Here it is priced rather than labelled:
`p_detect` per action (`software/agent/safety.py:33-36`), the gate's
`ev = points * p_success - risk_coefficient * p_detect`
(`software/agent/gate.py:462-492`), `p_detect` rising per detection
(`effective_p_detect`, `:228-235`), and `software/tests/test_agent_gate.py:158`
`TestTheLeashTightensInOrder` asserting the order in which actions fall
away. A number that changes what may run beats a label that changes a
warning string.

**Named conflict with the hard promises.** None; nothing is added.
ARES's `OpsecLevel` is a stdlib `Enum` (`ares/modules/base.py:141-146`),
so adopting it would not collide either — the rejection is on the
mechanism being inert.

**Named conflict with the documented Known limits.** One, and it argues
for keeping the priced version: `docs/AGENT.md:1724` records that a
scored detection carries no task and no phase, and
`software/agent/views.py:137-169` `GAPS` adds `knock-phase`. A per-tool
label closes neither, because both are about what the detection and knock
*rows* record. The fix for them is 2.4.

**Effort: 0 days.**

---

### 2.3 — A capability vocabulary (REQUIRES/OUTPUTS)

**Verdict: REJECT as specified. ADAPT the enum only if 1.2 is ever
revisited.**

**Reason.** ARES's vocabulary is free-form with a measured cost (Area 3):
a six-element whitelist that silently drops the rest, and an approximated
41 of 97 `OUTPUTS` strings with no handler and no diagnostic. ARES's own
`docs/MODULE_GUIDE.md:95-112` publishes a capability table documenting
`local_admin_cred` **singular** — the exact typo
`tests/unit/test_module_coverage.py:479-493` exists to guard against.
*(Cited as contrast, not as evidence: the code above is the evidence.)*

This repository's `requires_caps`
(`software/agent/tools/__init__.py:51`) is the same idea done right — a
closed tuple read by `registry._select`
(`software/agent/tools/registry.py:51-58`), with
`software/tests/test_agent_tools.py:357` — whose name says *"no shipped
tool requires a capability that does not exist yet"*, while its body
asserts the stronger and narrower `assertEqual(entry.requires_caps, (),
…)`: **no shipped tool declares any capability at all.** A review caught
the draft leaning on the name. `requires_caps` is a free
`Tuple[str, ...]` (`software/agent/tools/__init__.py:51`) with no closed
vocabulary behind it, so "the same idea done right" describes a
mechanism nothing currently uses. The gap is that it covers
**beacon capabilities**, not data dependencies between tasks — and a
data-dependency vocabulary is only worth having if something plans over
it, which is 1.2, rejected.

**Named conflict with the hard promises.** None. A closed enum is pure
Python in the agent's own package.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1715` — `agent.defaults` is reference-only — means a
vocabulary in the YAML would not be read at runtime, so it must live in
code. Held by `software/tests/test_agent_config.py:970`
`test_defaults_block_matches_what_the_form_falls_back_to`.

**Effort if revisited: 3 days.**

---

### 2.4 — Artifact correlation, and the attributions it needs

**Verdict: REJECT the ARES engine. ADOPT the problem statement.** Second
in the sequence, and a precondition for two others.

**Reason for rejecting the engine.** Unreachable three times over (Area
3): the only caller is behind a `hasattr` guard, the one reachable
command passes `session=None`, the result is discarded by a field-name
bug at `ares/goal/planner.py:454` reading `recommended_modules` against a
dataclass declaring `attack_modules`, and the store is in-memory and
never rehydrated.

**Reason for adopting the problem statement.** Correlation needs findings
that can be placed, and `docs/AGENT.md:1724` says exactly what is
missing. **Four attributions, five columns** —
`docs/AGENT.md:1742-1743` spells five out and
`software/agent/views.py:137-169` `GAPS` names them:
`finding-task`, `finding-phase`, `task-beacon`, `detection-task`,
`caller-name`. Two already exist in the schema and want writing. The fix
has a precedent: `docs/AGENT.md:1737-1738` — `tasks.goal_id`.

**Named conflict with the hard promises.** None, and the reason matters
because there is one place this could have touched the C2. Writing
`tasks.c2_task_id` needs the C2's task id, which could have meant an API
change. It does not: `software/agent/c2client.py:311-324` `queue_task`
already returns it. **But a review of this document found the column
does not fit the row as stated.** `queue_task` returns one id per
*command* (`software/agent/executor/beacon.py:84`), while a `tasks`
row is one orchestrator dispatch, which can run several commands. So
`tasks.c2_task_id` as a single column holds the first, the last, or
nothing defensible; the honest forms are a per-command row elsewhere
or the column on whatever record is one-per-command. This is the one
part of 2.4 whose shape is not settled, and it should be settled
before the nine days are committed.

**The migration contract.** `software/agent/store/schema.sql` is
`CREATE TABLE IF NOT EXISTS`, so an existing store never re-runs it. The
contract is `_ADDED_COLUMNS` (`software/agent/store/db.py:39`), applied
at `:61`, and tested by the precedent itself
(`software/tests/test_agent_goals.py:193`;
`software/tests/test_agent_views.py:236` — *"The list in db.py is the
contract"*). **Each column is three edits, not one.**

**Named conflict with the documented Known limits — five artefacts.**
Closing this deletes or rewrites: the `docs/AGENT.md:1724` bullet;
`software/tests/test_docs.py:5591`
`test_the_known_limits_record_the_four_unwritten_columns`; `:5571`
`test_the_agent_page_names_every_gap_the_views_report`, whose
`assertGreaterEqual(len(views_mod.GAPS), 5)` at `:5581` **cannot be
satisfied by editing documentation** once five of seven `GAPS` entries
go; `:5587`
`test_the_agent_page_does_not_promise_a_findings_phase`; and `views.GAPS`
with its seven call sites — `software/agent/views.py:180` and `software/agent/graph.py:1023` in production, five in tests (`test_agent_views.py:1042`, `test_docs.py:5581` and `:5867`, `test_agent_graph.py:292` and `:384`); a review of this document counted six. The governing policy is
`software/tests/test_docs.py:3799`, with the honest caveat that the
four-attributions limit is **not** registered in `_OPEN_AGENT_LIMITS`
(`:3788`), so those deletions follow the policy's reasoning rather than
its mechanism.

**One correction from the review.** An earlier draft said the
column-name loop at `:5577` *"also fails"*. It need not: it asserts the
column names appear in the *"Reading a campaign back"* prose, and a fix
can keep that prose while writing the columns. Only the `GAPS` count
assertion is unsatisfiable by documentation.

**Effort: 9 days.**

---

### 3.1 — The error taxonomy as a refusal vocabulary

**Verdict: ADAPT. Take the shape, not the code, not the mechanism.**
**Built on 2026-12-14.**

> `REFUSAL_CODES` and the required `code` argument to `blocked()`
> (`software/agent/executor/__init__.py`), twelve codes threaded through
> the eleven refusal sites in `software/agent/executor/router.py` —
> `_route_problem` now returns three of them rather than one reason —
> and `CommandPreview.refusal_code`, so a previewed refusal counts in the
> same category as a real one. Documented in `docs/AGENT.md` with a test
> binding the table to the tuple in both directions.
>
> **Two of the twelve cannot be produced**, and writing the reachability
> test is what found it: `unsplittable` and `empty-command` guard step 6
> and are covered earlier — step 1 tokenises with the same parser the
> split would use, and a command that splits to nothing names no target,
> so step 2 refuses it as `out-of-scope`. The guards stay and a test pins
> both covers, so the day a cover moves it goes red rather than the guard
> quietly becoming reachable.

**Reason.** `ares/core/errors.py` is the most portable artefact in ARES —
553 stdlib-only lines, ≈96% declarations and data. And the mechanism is
inert, so there is nothing to lift: `resolve_action`'s dispatcher is
inside its docstring, no production code branches on an action, and
`HTTP_STATUS_MAP` is unreachable (Area 4).

**What is worth taking** is not the exception classes — this layer
deliberately does not raise through the tool boundary, and
`software/agent/control.py:12-14` records what happened when it did. It
is **a closed vocabulary of refusal reasons, as data, on the refusal the
model already reads.** Today a refusal is prose, and nothing can count
them. A `refusal_code` beside `blocked_reason`, shaped like
`PROOF_BASES` (`software/agent/store/queries.py:139`) or
`TRIAGE_STATUSES` (`:190-191`) — both of which already prove the pattern
here — makes "how often did scope refuse, against the gate, against
metachars" a query rather than a grep.

**That payoff is not realised by what was built, and a review found it.**
`refusal_code` reaches only `CommandPreview` (`:304`, set at
`software/agent/executor/router.py:506`); nothing persists it. The tool
layer copies `blocked_reason` alone
(`software/agent/tools/recon.py:51-55`, `software/agent/tools/scripts.py:116-117`) and
the orchestrator emits only `blocked_reason`
(`software/agent/orchestrator.py:911-913`). So a *previewed* refusal can
be counted by category and a *live* one still cannot: the vocabulary
exists, the column does not. Persisting it is the second half of the
candidate and is unbuilt — which is why the hard-promise note below says
"if persisted".

**Named conflict with the hard promises.** None. A tuple of constants and
one column; if persisted it carries 2.4's three-edit contract.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1718` — answering a knock while paused is not wired, so
*"the buttons resolve nothing"* — is where a code would pay for itself.
The sharper claim an earlier draft made, that a paused knock is
indistinguishable in the record from an answered one, is **contradicted
by the same bullet**: `docs/AGENT.md:1723` says *"The record is complete
either way."* What a code adds there is a category to group by, not a
missing fact.

**Effort: 5 days.**

**Attribution.** None if only the idea travels. If the 30-class tree or
`HTTP_STATUS_MAP` is copied verbatim, ARES `LICENSE:1-13` travels with
it. **Not recommended:** the tree is shaped for an engine that raises,
which this layer deliberately is not.

---

### 3.2 — The account-lockout rule

**Verdict: ADAPT. There is no implementation to adopt.** Fifth in the sequence.

**Reason.** ARES has four lockout things and the typed one is dead (Area
4); the one that does run — and only with `ARES_DEBUG` set, for the six
descriptor-less modules, like everything else in Area 1 — is a
seven-string substring match with
`failure_threshold=1`, attached **per module class** so 52 breakers do
not know about each other, nothing persisted, and **no enforced
per-account attempt cap**.

**The gap here is real anyway.** Nothing in `software/agent/` tracks
authentication failures per account — a grep for `lockout` returns
**zero**; the nearest is `software/agent/safety.py:521`, which reads
*"an account that locked out"*, two words, so the one-word grep finds
nothing. An agent that can dispatch `remote_exec` — a TIER_KNOCK row at
`software/agent/safety.py:449-460` — across a fleet can lock out a domain
account estate-wide, and the gate prices the *action* while nothing
prices the *cumulative effect on one account*. That is a different axis
from `p_detect`, which rises per detection.

**The shape that works here:** a counter keyed on `(account, run)` in the
agent's own store, consulted in `Router._screen` **before** the gate.
`software/agent/executor/router.py:26-28` states the ordering rule a
new check would follow — *"Scope comes before classification … the
gate comes after it because the gate prices an action"* — rather than
reserving a slot for one, as an earlier draft had it; a review of this
document corrected the wording. A lockout counter belongs with scope:
it refuses on a fact, not on a price.

**Named conflict with the hard promises.** None directly. Reading a real
`lockoutThreshold`, as ARES does at
`ares/modules/credential/pass_spray.py:117-128`, needs LDAP, and the
agent reaches nothing directly — it would have to be a finding the
executor recorded first, the constraint `Router._resolve_host`
(`:300-323`) already works under. So the threshold is operator-configured
or finding-derived, never looked up.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1724`: a finding carries no task, so "which task locked
this account" is not answerable. 2.4 is a soft precondition.

**Effort: 7 days.** The counter is 2 days; deciding what counts as an
authentication failure from command output is the other 5, most of it in
tests enumerating what must **not** count — the shape of
`software/agent/gate.py:138-143`, whose cost is stated at `:133-136`.

---

### 3.3 — The honeypot rule

**Verdict: REJECT. There is nothing there.**

**Reason.** `HoneypotDetected` is never raised and never caught; nothing
populates its `indicators`; the `"honeypot_detected"` auto-disable has
zero production callers; `DetectionLevel.SCAN_DETECTED` has zero
emitters; and the one honeypot-adjacent filter reads a `decoy` key no
producer anywhere writes, registered under a module id that does not
exist (Area 4). **ARES has no honeypot detection.**

`gate.scan_for_detection` (`software/agent/gate.py:172-187`) is not
honeypot detection either and does not claim to be — but it is reachable,
and its **exclusion list is written down** (`:138-143`) with the cost of
a false positive stated. That is more than ARES has.

**Named conflict with the hard promises.** None — nothing to adopt. For
the hypothetical: a real detector would read command output inside the
router, where `scan_for_detection` already runs, so it would stay clear
of promises 3, 4 and 5 and need no fifth dependency.

**Named conflict with the documented Known limits.** Two bound it.
`docs/AGENT.md:1724` — a detection carries no task — means a hit could be
recorded but not attributed to what triggered it. `docs/AGENT.md:1718` —
a paused knock resolves nothing — is the failure mode a detector reaches
first, since the natural response to a suspected honeypot is to suspend
and ask.

**Effort: 0 days.**

---

### 4.1 — A dry-run plan

**Verdict: ADAPT. Highest priority.** **Built on 2026-12-14.**

> `Router.preview_command` and `_ScreenNotes`
> (`software/agent/executor/router.py`), `Gate.preview`, `_triage`,
> `_knock_route` and `GatePreview` (`software/agent/gate.py`), and
> `POST /api/ai/campaign/<id>/preview`
> (`software/agent/service.py`), documented in `docs/AGENT.md` under the
> approval gate.

**Reason.** The best value over effort, and the only candidate whose
mechanism is entirely this repository's own. There was **no preview at
all** — a grep for `dry.run|dry_run|preview|what-if` across
`software/agent/` returned zero beyond `_DETAIL_PREVIEW`, an
event-stream clip length (`orchestrator.py:117`).

**Adapted, not adopted.** ARES previews a *plan* by walking class
attributes. Here the unit is a *command*, and the two checks that decide
its fate — `safety.classify` (`software/agent/safety.py:1152`) and
`scope.check` (`software/agent/scope.py:525-541`) — already run inside
`Router._screen` (`software/agent/executor/router.py:518-607`), outside
the model's reach. So the preview is `_screen` with one branch changed:
where step 4 calls `gate.request`, it calls `gate.preview` — a price, not
a decision.

**ARES's flaw became the requirement.** Its dry-run short-circuits before
the descriptor gate and so reports `ready_to_run: true` for modules that
cannot run, and its no-contact promise is a string in its own payload.
Both are avoided here by running the *same* `_screen` the live path runs
— the only version that cannot drift — and that property is a test:
`TestThePreviewAgreesWithTheLiveRun` holds the two endings to the same
verdict **and the same reason** across eight cases, against both an
allowing and a refusing gate. **Eight cases are not every outcome**, and
an earlier draft said they were: the review listed six the cases do not
reach — an untokenisable command, a scope refusal with no target or an
unknown program, a knock whose route is impossible, an unrecognised
tier, a shlex failure or empty argv, and the "safety check failed"
path. The same overclaim sits in `preview_command`'s docstring. Widening
the case table is cheap and is listed under what stays open.

**Named conflict with the hard promises.** None. No new dependency, no C2
change, no beacon change.

**Named conflict with the documented Known limits.** Two it helps with,
none it breaks. `docs/AGENT.md:1712` — the executor is not told the C2
host's platform — becomes visible in a preview. `docs/AGENT.md:1710` —
the model may override a per-program `timeout` — becomes inspectable
before the command runs.

**Effort: 4 days**, as estimated for a human implementer — and the
estimate is *not* claimed as met: the commits run from `105ce40` to
`3d1bd36` on one day and nothing records engineer-days, so the figure
stays an estimate rather than a measurement.

**Attribution.** None. No ARES code; the mechanism is this repository's.

**Three things the estimate did not foresee**, recorded because the next
candidates inherit them:

1. What the screen learns travels on a `_ScreenNotes` the **caller**
   owns, because `dispatch_parallel_tasks` runs several executors against
   one `Router`. Correct by construction and **not** held by a test — in
   preview mode `_screen` never awaits, so the race is latent and no test
   distinguishes the designs. Written down rather than claimed, after a
   concurrency test that passed against the broken design too.
2. The first agreement test ran every case against a gate that allowed
   everything, so the one branch the preview got wrong was the one branch
   no case reached: a gate refusal came back without a reason.
3. `Gate.preview` first duplicated `request`'s tier branch behind a
   comment defending the duplication. The copies disagreed about an EV
   refusal's wording within a day. `_triage` and `_knock_route` now
   decide once for both. **The lesson for 2.4 and 2.1: a second copy of a
   decision drifts even when a comment says it will not.**

---

### 4.2 — Checkpoints and resume

**Verdict: REJECT. This repository is already ahead.**

**Reason.** ARES's checkpointing has zero production callers; the CLI
borrows only its AES primitives and falls back to a hardcoded key; resume
rewrites a JSON status field; findings are not in the checkpoint; and
`ares/replay/` imports two symbols that do not exist (Area 5). Here,
pause and resume relaunch a campaign (`orchestrator.py:338`) with a
tested crash path (`restore_orphans`, `:981`).

**Named conflict with the hard promises — real, and missed by the first
draft.** ARES's checkpoint is encrypted with `cryptography`
(`ares/checkpoint/manager.py:37-38`, `:144`). **The agent has no
`cryptography` dependency** — its four are at
`software/agent/requirements.txt:24-27` and
`software/agent/secret.py:20-22` is stdlib-only. An encrypted checkpoint
needs a **fifth pinned dependency**, colliding with **promise 1** — and
with the *design* promise in prose at
`software/agent/requirements.txt:1-23`, not with a named test, for the
reason set out above. Since 2026-12-14 the count **does** have a test
(`TestTheAgentsFileHasNotGrown`), so this collision is now held.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1718` is the real gap in this area and ARES has nothing
for it: it has no approval gate. `docs/AGENT.md:1644` is adjacent — a
resumed run gets a fresh budget (`orchestrator.py:575-582`) from a tier
fixed at startup, so restoring a conversation would restore a plan the
budgets no longer match.

**Effort: 9 days.** See the switches section.

---

### 4.3 — HTML / PDF / JSON exports

**Verdict: REJECT HTML and PDF. ADAPT JSON if an integration asks.**

**Reason.** A dependency reason (Area 5): `jinja2` is a hard core
dependency for one import; WeasyPrint needs a native GTK stack and is
tried **first**, making `README.md:79`'s *"no GTK deps on
Windows/Linux"* false for the primary path; and the browser fallback is
undeclared and absent from the shipped image. This repository made the
opposite call with its reason recorded
(`software/agent/report.py:43-44`), and ARES is the evidence it was
right: the two shadowed `_build_*` groups at `report_gen.py:227-296` and
the dead Markdown branch at `:1978-2035` — 128 lines confirmed
unreachable, which commit #76 edited.

**Named conflict with the hard promises.** Promise 1 on the *form*:
`software/tests/test_requirements_pins.py:74` forbids `>=` outright and
`:64` requires an exact pin; ARES declares `jinja2>=3.1` and
`weasyprint>=62.0`, so **both forms turn those two red as written**.
An earlier draft added that "pinned exactly they would pass" — **which
stopped being true the moment the count test landed**: any
`jinja2==…` line in the agent's file now fails
`TestTheAgentsFileHasNotGrown`. So the collision is with the dependency
itself, in any form, not merely with ARES's specifier style.
**And HTML need not collide at all:** stdlib `html.escape` renders it
without `jinja2`, so only PDF — GTK or a browser — is genuinely
blocked. Promise 2 via `:122` if misfiled into
`software/requirements.txt`. **And no existing test would notice the
growth**: `software/tests/test_agent_deployment.py:113` greps `RUN|COPY|ADD`
lines for seven tool names, none a browser or GTK library — a silence
that argues *for* the verdict.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1724` bites the *content*: a branded report would render
the same unattributed findings in more pages. Format is not the
constraint here; attribution is, which is 2.4.

**Effort: 8 days** for HTML/PDF, **1 day** for JSON (`json.dumps` is
stdlib, so the JSON half breaks no promise).

---

### 4.4 — Finding confidence

**Verdict: REJECT. The categorical vocabulary here is better evidenced.**

**Reason.** ARES's confidence is **declared, not derived**: 104 literals,
overwritten by a validator, and hardcoded to `0.6` with the note *"No
validators registered - manual review recommended"* when none is
registered (Area 5).

**Approximated:** that is roughly 50 of 71 modules, since
`build_default_validator` registers about 19 real ids and one nonexistent
one. *Basis:* counting `v.register` keys against `MODULE_ID` literals;
±1-2.

`PROOF_BASES` (`software/agent/store/queries.py:139`) refuses the trade
on purpose, and the reason is written beside it (`:136-138`).

**Named conflict with the hard promises.** None. A float column is pure
Python; ARES's field needs `pydantic`, which this repository does not
carry (a repo-wide grep returns zero). If persisted it carries 2.4's
contract.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1724`, decisively: a confidence multiplied into a risk
score — as ARES does at `ares/core/campaign.py:70-86` — invites
arithmetic across findings that carry no task and no phase. A categorical
basis does not invite that.

**Effort: 4 days.**

---

### 4.5 — False-positive filtering

**Verdict: REJECT automated filtering. The operator's triage is better.**

**Reason.** ARES's filter sits behind the same unreachable dispatch as
everything else in Area 1 — `engine.py:823-847` is inside `run_module`
(`:565`), which no default configuration reaches — so "reachable at the
threshold", as an earlier draft had it, was wrong, and a review caught
it. With `ARES_DEBUG` set it runs for the six descriptor-less modules.
Even then the layer under it does not support it: several registered
checks **can never reject**, and with the flat `0.6` default a filter at
`>= 0.4` rejects approximately nothing. Its report's FP counter is
**always 0** (Area 5). The same correction applies to the confidence
overwrite at `engine.py:827` and to `_check_s3_actually_public`: all
three are `ARES_DEBUG`-only, not live.

Here, `TRIAGE_STATUSES` is operator-only by design
(`software/agent/store/db.py:43-46`); an agent marking its own findings
false is an agent grading its own work. The prompt-side burden already
exists (`software/agent/prompts.py:388-422`).

**Named conflict with the hard promises.** None — but worth naming: ARES's
single re-verifying check, `_check_s3_actually_public`
(`ares/core/validator.py:143-161`), makes **live unauthenticated HTTPS
requests during validation** via `httpx` (`:147`, `:150`, `:153-154`).
Doing that here would mean the agent reaching a target directly, outside
`Router._screen` and therefore outside scope enforcement — so the only
ARES check with evidential teeth is the one this architecture forbids.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1724`: filtering decides a finding is false without being
able to say which task produced it.

**Effort: 0 days.**

---

### 4.6 — Evidence chain of custody

**Verdict: REJECT the ARES implementation. Note the gap.**

**Reason.** ARES has none: `signing.py` signs module `.py` files and
never touches a finding; `EvidenceRecord`'s "Merkle" `parent_hash` is
never passed by any of ~30 modules, `chain_hash` is never read,
`verify_integrity()` is never called, and the stored form drops the
binding fields so digests cannot be recomputed (Area 5).

Here, evidence is kept and bounded (`EVIDENCE_LIMIT = 4000`,
`software/agent/store/queries.py:144`) and
`software/tests/test_agent_evidence.py:40` holds the first half. It is
not hashed or signed, and **that boundary is nowhere stated**: a review
checked `docs/AGENT.md` for it and found nothing, so the gap is
undocumented as well as unclosed. Closing the candidate would therefore
also add the first sentence that says what evidence is and is not.

**Named conflict with the hard promises — it splits the candidate.** A
bare content hash needs nothing: ARES's own `EvidenceRecord` uses only
`hashlib` (`ares/sdk/taint/evidence.py:9`), stdlib. **A signature does
collide:** ARES signs with Ed25519 from `cryptography`
(`ares/core/signing.py:43-48`), and the agent carries no `cryptography`
pin. So **ARES's form** of the feature needs a fifth pinned dependency —
promise 1, held by `TestTheAgentsFileHasNotGrown`. The review of this
document narrowed that correctly: the collision belongs to the Ed25519
form, not to the candidate. Stdlib `hmac` gives tamper evidence against
a key with no new dependency, which is a weaker guarantee than a
signature (anyone holding the key can forge) and a real one against
accidental or after-the-fact edits. So the switch guards the
*signature*, and a keyed digest is available without it.

**Named conflict with the documented Known limits.**
`docs/AGENT.md:1724` bounds what a hash could attest to: a digest over a
finding that cannot be tied to its task proves the bytes have not
changed, not that they came from the action claimed. 2.4 is a
precondition.

**Effort: 3 days** for a bare hash with no dependency; more for anything
that survives a dispute, and that version is gated on an operator
accepting a fifth dependency.

---

## The four that can only arrive behind a switch

A promise collision is a reason to put a candidate behind a switch, not
to drop it. Four cannot arrive without breaking one; each ships **off**.
None is recommended — the point is that the lever is documented, so the
decision is the operator's.

| Switch | Candidate | Promise | What holds it | Default |
|---|---|---|---|---|
| `agent.scope_firewall.enabled` | 1.1 | 5 (agent non-root), 4 by design | `test_agent_deployment.py:141`, but its regex passes `USER 0`. Promise 4 *is* tested — `TestC2WithoutAgentPackage` (`test_status_quo.py:92`), `TestC2WithoutAgentService` (`:138`) and `TestBeaconCompatibilityBothWays` (`:172`); what has no test is the narrower thing this switch needs, that the C2 hosts no agent policy. **Both need writing** — see 1.1 | **off** |
| `agent.checkpoint.enabled` | 4.2 | 1 (dependency count) | `TestTheAgentsFileHasNotGrown` (`test_requirements_pins.py`), since 2026-12-14 | **off** |
| `agent.report.formats` | 4.3 | 1 (the dependency, in any form), 2 if misfiled | `TestTheAgentsFileHasNotGrown` on the count; `test_requirements_pins.py:74`, `:64` on the form; `:122` if misfiled. **PDF only — HTML needs no dependency** | **off** (Markdown only) |
| `agent.evidence.signing` | 4.6 | 1 (dependency count) | `TestTheAgentsFileHasNotGrown` | **off** |

**Two of the four are one decision.** 4.2 and 4.6 both need
`cryptography`. 4.3 needs a different stack; 1.1 needs a privilege.

**What changed on 2026-12-14.** An earlier draft said three of these
guarded a promise held only by prose, and that adopting any of them would
mean *writing* the missing test. That test now exists, so the switches
are guarded rather than merely argued — which was the one prerequisite
this document named for itself and has met.

**The rule these four share.** A switch off by default is only honest if
the off state is the tested one. Each needs a test asserting that with
the switch off the promise holds: that the shipped configuration leaves
it off (the shape of `software/tests/test_status_quo.py:231`), that the
agent image still declares a non-root `USER`
(`test_agent_deployment.py:141`), and that the agent's file still names
exactly four distributions (`TestTheAgentsFileHasNotGrown`).

---

## The sequence for the rest

```openui-lang
root = Stack([steps, note])
steps = Steps([{title: "Dry-run preview (4.1)", markdown: "4 days. DONE 2026-12-14. Depended on nothing; mechanism entirely this repository's own.", status: "done"}, {title: "Five attribution columns (2.4)", markdown: "9 days. Closes docs/AGENT.md:1724. Precondition for 2.1 and a soft one for 3.2 and 4.6. Five columns, but only three need the migration contract: tasks.beacon_agent_id and tasks.c2_task_id are already in schema.sql:27-28 and need no _ADDED_COLUMNS edit. ends by deleting or rewriting five artefacts, one of which no doc edit can satisfy.", status: "todo"}, {title: "MITRE technique on RISK_TABLE (2.1)", markdown: "4 days. Needs 2.4. The namedtuple is read from 23 test sites and is constructed by keyword in four places, which is what a new field breaks. Promise 3 is not in play: the beacon copies WAY_OUT_TABLE, not RISK_TABLE.", status: "todo"}, {title: "Refusal codes (3.1)", markdown: "5 days. DONE 2026-12-14. Twelve codes on the refusal the model already reads; two of them provably unreachable and pinned as such.", status: "done"}, {title: "Account-lockout counter (3.2)", markdown: "7 days. Soft dependency on 2.4 for \"which task locked this account\".", status: "todo"}], "column")
note = Callout("4.1 and 3.1 are built. 2.4 is next and is the precondition for the remaining two.", "info", "Where this stands")
```

### What comes first, and why

**4.1 is done.** It depended on nothing, touched no file 2.4 touches, had
no promise collision, and was the best value over effort.

**2.4 is next.** It closes a documented limit, the fix has a precedent in
the tree, and it is the precondition for 2.1 and a soft one for 3.2 and
4.6. Its *completion* is largely deletion — five artefacts, one of which
cannot be satisfied by editing documentation and must be rewritten: the
`assertGreaterEqual(len(views_mod.GAPS), 5)` at
`software/tests/test_docs.py:5581`, inside
`test_the_agent_page_names_every_gap_the_views_report` (`:5571`). A
review of this document corrected the anchor here, which had named the
triage-status test instead. Do it while that mechanism is fresh.

**3.1 is done.** Its only dependency, 4.1, was satisfied, and it touched
none of 2.4's files. Its second half — persisting the code so a live
refusal can be counted — is unbuilt and carries 2.4's migration
contract, so it waits on 2.4 too.

**2.4 is the only item with no precondition left.** 3.2's dependency on
it is soft rather than hard: the counter can be built without the
task attribution and would simply not be able to say *which* task locked
an account. An earlier draft called 2.4 "the only unblocked one", which
read as though 3.2 were blocked; it is not, it is merely poorer without
2.4. A review of this document named the contradiction.

### What builds on it

**2.1** after 2.4. **3.2** after 2.4, softly. **None of the four
switches** is scheduled; three turn on one decision — whether the agent
may carry a fifth pinned dependency — and that is the operator's.

### Which tests that implementation would need

| Candidate | Tests |
|---|---|
| **2.4** | One per column asserting the value is written **at the moment the row is** (`software/tests/test_agent_goals.py:193`). One per column asserting its tuple is in `db._ADDED_COLUMNS` (`software/tests/test_agent_views.py:236`). `software/tests/test_agent_graph.py:313` `test_nothing_is_placed_by_timestamp` stays green with the new edges. Five artefacts deleted or rewritten, per 2.4. |
| **2.1** | Every `RISK_TABLE` row either names a technique or says in its `reason` why it has none. Every id matches `T[0-9]{4}(\.[0-9]{3})?`. All four keyword constructions of `Classification` still build (`software/agent/safety.py:41`, `:341`, `software/tests/test_agent_gate.py:31`, `software/tests/test_agent_router.py:1448`) — **not** a beacon agreement test, since the beacon's table is `WAY_OUT_TABLE`. The report names the technique for a finding that has one and omits the field for one that does not (`software/tests/test_agent_report.py:110`). |
| **3.1** | Every refusal site produces exactly one code; every code is reachable from some site, both directions (`software/tests/test_agent_tools.py:279`). A hard-tier refusal's code survives into the approval row (`software/tests/test_agent_gate.py:1047`). A previewed refusal and a live refusal carry the same code — the property 4.1 already holds for the reason. |
| **3.2** | A counter that does not count what must not be counted — one assertion per excluded pattern, in the shape of `software/agent/gate.py:138-143`. The refusal happens **before** the gate (`software/tests/test_agent_router.py:285` `TestCheckOrder`). The counter is per-run and a second run does not inherit it. |
| **the four switches** | With the switch **off**, the promise holds: shipped configuration leaves it off, the image declares a non-root `USER`, and the agent's file names exactly four distributions. |

---

## The reviews, and what stays open

Five fresh subagents reviewed this evaluation against both repositories,
opening well over 400 cited locations between them. Findings are
incorporated. Seven changed conclusions in the first four rounds; the
fifth, run after the candidates had been built and against a freshly
re-cloned ARES at the same SHA, changed eight more. All fifteen are
listed, because each is a mistake the method was supposed to prevent.

**The fifth round's findings, and what they cost.** It read about 150
citations and found that the document had rotted in two ways at once:
against its own corrections, and against a repository that kept moving
after the citations were written.

- **Nineteen line anchors no longer pointed at what the sentence said.**
  Every Known-limits bullet in `docs/AGENT.md` had shifted —
  `:1602`→`:1644`, `:1667`→`:1709`, `:1668`→`:1710`, `:1670`→`:1712`,
  `:1676`→`:1718`, `:1682`→`:1724`, `:1640`→`:1715`,
  `:1695-1696`→`:1737-1738`, `:1700-1701`→`:1742-1743` — and the See-also
  line still sent readers to `:1565` for a section beginning at `:1640`.
  `test_docs.py` had moved by 33 lines, `TestCheckOrder` by 41, and the
  `gate.py` and `router.py` anchors "corrected after 4.1" had not in fact
  been corrected. All are re-anchored, and a script now checks that every
  cited path and range resolves in the tree it names: 111 in ARES, 133
  here, none missing.
- **`ScopeFirewall` has three callers, not one.** `sandbox.py:487` and
  `:627` call the guard too, and the child scripts it generates add two
  more (`:1106`, `:1178`). The verdict survives — `SandboxRunner` is
  built only by `AresContainer.production` (`ares/core/di.py:216-227`),
  whose callers are two test files — but Area 1's sentence was wrong, and
  the sandbox is where ARES's `--uid-owner` variant actually lives.
- **A fourth promise collision for 1.1, and the sharpest of them.** The
  shipped C2 runs `user: "0:0"` with `NET_ADMIN` on `network_mode: host`
  (`software/c2/docker-compose.yml:21-22`, `:63-65`), so a C2-side port
  writes into the *host's* tables. The document had named promises 5
  (agent half) and 4 and stopped there.
- **3.1's payoff is not realised by what was built.** `refusal_code`
  reaches `CommandPreview` and nothing else; the tool layer and the
  orchestrator forward `blocked_reason` alone. The vocabulary exists, the
  column does not.
- **Three reachability claims were too generous.** The false-positive
  threshold, the confidence overwrite and `_check_s3_actually_public` all
  sit inside `run_module`, behind the same wall as everything else in
  Area 1 — `ARES_DEBUG`-only, not live. 2.1's per-finding MITRE has a
  reachable *reader* and an unreachable *writer*.
- **2.3 leaned on a test's name rather than its body.**
  `test_agent_tools.py:357` asserts that no shipped tool declares any
  capability at all, which is a different and narrower fact.
- **Two self-contradictions.** The sequence step said 2.1 threatens
  promise 3 while the body and correction 7 said it does not; and the
  switches table said promise 4 "has no test at all" while
  `TestC2WithoutAgentPackage` (`software/tests/test_status_quo.py:92`) is
  exactly that test. Both are resolved in favour of the evidence.
- **Two open items were settleable and are now settled** — the descriptor
  assert (two `len()` checks, both 62, so it does not fire) and most of
  the preview-coverage gap. Both entries are rewritten rather than
  deleted, so the correction is visible.

1. **"Held by a test" was false for promise 1's count.**
   `test_agent_deployment.py:78` is an `assertIn` loop; a fifth pin left
   the suite green, which a reviewer confirmed by simulating it. The
   missing test was written before any candidate.
2. **"Held by a test" was then false again, for promise 5's agent half.**
   `test_agent_deployment.py:141`'s negative lookahead passes `USER 0`
   and `USER 0:0`, and nothing checks the agent's compose service. The
   same error, one promise over — which is why the promise table now says
   what each test *asserts* rather than that one exists.
3. **A collision was missed entirely:** the agent carries no
   `cryptography` pin, so 4.2 and 4.6 need a fifth dependency. That
   produced the switches section. A later review narrowed it further: the
   collision belongs to ARES's Ed25519/Fernet *form*, since stdlib `hmac`
   gives keyed tamper evidence without it.
4. **`AdaptiveAttackStrategy` and `StrategyEngine` were conflated.** The
   `:327` return belongs to `StrategyEngine`
   (`ares/strategy/engine.py:32`); `AdaptiveAttackStrategy`
   (`ares/goal/adaptive.py:156-289`) is dead for a different reason. A
   later reviewer confirmed the separation now reads correctly.
5. **ARES's MITRE handling has three sources, not two** — and the third,
   the per-finding `Finding.mitre_technique`, is the one the reachable
   report uses and the shape 2.1 proposes. The draft's "two sources"
   framing argued against the very thing it recommends.
6. **The `ARES_DEBUG` floor was settled and presented as approximated.**
   `_prepared_admission` fails closed for descriptor-less modules
   (`ares/db/execution_lifecycle.py:3590-3595`), so in the default
   configuration **nothing dispatches** and `ScopeFirewall` is
   unreachable outright.
7. **2.1 was said to threaten promise 3.** It does not: the beacon copies
   `WAY_OUT_TABLE`, not `RISK_TABLE`
   (`software/tests/test_way_out_gate.py:72-81`, `:183-190`), and promise
   3 concerns imports.

Smaller corrections, all applied: `ares/core/logger.py:31-32` imports
`structlog`, so 1.1's "both first-party imports are stdlib" was wrong;
the darwin trace's line numbers were off by one throughout; the
`software/agent/gate.py` and `router.py` numbers were stale from before
4.1 landed; the evidence-hashing boundary is **not** stated in
`docs/AGENT.md` at all — a draft cited a line for it and the line says
nothing of the kind, so the gap is undocumented as well as unclosed; and
`LockoutCircuitBreaker` trips on three channels, not one — a typed
`isinstance` branch, the substring match, and the structured result
fields `locked_accounts` / `lockout_detected`
(`ares/sdk/contracts/declarative.py:90-92`).

### What stays open

1. **The shape of `tasks.c2_task_id`.** `queue_task` returns one id per
   command and a `tasks` row is one dispatch that may run several, so the
   column as named does not fit the row (see 2.4). Settleable here, from
   this tree alone, and not settled: it needs a decision about which
   record is one-per-command, which is design rather than evidence.

2. **Whether an OS-level firewall's rules filter packets as intended.**
   Needs an elevated Windows console or a root Linux kernel; the review
   ran read-only on macOS. Bears only on 1.1.
3. **Whether ARES's teardown orphans rules in practice** — and a reviewer
   narrowed this usefully: on the live path the guard forwards
   `uid_owner=None` (`ares/core/scope_firewall.py:1059`, passed on at `:1121`), so `:796`
   builds `--pid-owner`, not `--uid-owner` as ARES's own
   `docs/security-model.md:170` states. If `--pid-owner` is unavailable
   on the kernel, the apply fails at `:838-843` and `apply_rules` returns
   `[]` — fail-open — rather than orphaning anything. Settling which
   happens needs a kernel.
4. ~~**Whether ARES's descriptor integrity assert fires as written.**~~
   **Settled, and the item was mis-described.** The assert
   (`ares/modules/descriptors.py:8787-8790`) is two `len()` checks, both
   against 62 — the list's length and the size of its `module_id` set —
   and both come out at 62, so it does not fire. It has no
   "Pydantic-dependent half". What needs the package is something
   earlier and separate: whether each of the 62 `ModuleDescriptor`
   constructors survives its own `__post_init__`, which calls
   `issubclass(..., BaseModel)` at `:476`. That remains unchecked, and
   it is a different question from the one this item asked.
5. **The six outcomes `_PREVIEW_CASES` does not reach** (listed under
   4.1) — **mostly closed since, and the remainder is smaller than the
   item claims.** `test_the_preview_reports_the_same_code_as_the_run`
   (`software/tests/test_agent_router.py:1468`) now compares the
   preview's code against the live one across `_REFUSAL_CASES` (`:142`),
   `untokenisable` included, and the shlex-failure and empty-argv cases
   are *proven unreachable* rather than untested
   (`TestTheStepSixGuardsAreCoveredEarlier`, `:1480`), so they are not
   gaps at all. What stays genuinely open is agreement on the *reason*
   for a scope refusal with no target, an impossible knock route, an
   unrecognised tier, and `check-failed`. The overclaim also sits in the
   test's own comment (`:1258-1260`, *"covers every branch"*), which is
   where a later reader would be misled.
6. **The two missing tests this document found for itself** — one of
   them narrower than an earlier draft said. The agent's non-root `USER`
   wants the shape at `software/tests/test_shipped_image.py:471-477`
   plus a compose assertion, and that half is confirmed unwritten
   (`test_agent_deployment.py:141` is unchanged and no `user:` assertion
   exists on the agent's compose service). The second half was stated
   wrongly: promise 4 **is** held, by `TestC2WithoutAgentPackage`
   (`software/tests/test_status_quo.py:92`), `TestC2WithoutAgentService`
   (`:138`) and `TestBeaconCompatibilityBothWays` (`:172`). What has no
   test is the narrower property the 1.1 switch would need — that the C2
   hosts no *agent policy* even when it imports nothing from the agent
   package. Both remain prerequisites for the switches; neither is
   written.

## See also

- [`2026-12-13-agent-layer-gaps-design.md`](2026-12-13-agent-layer-gaps-design.md)
  — the same conclusions without the sourcing, for implementation
- [`../plans/2026-12-14-dry-run-preview.md`](../plans/2026-12-14-dry-run-preview.md)
  — the plan 4.1 was built from
- [`docs/AGENT.md`](../../AGENT.md) — the agent layer's guide, and the
  Known limits at `:1640`
- [`2026-12-09-the-goals-reach-the-agent-design.md`](2026-12-09-the-goals-reach-the-agent-design.md)
  — `tasks.goal_id`, the precedent 2.4 follows
