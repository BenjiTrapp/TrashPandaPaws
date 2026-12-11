# Parked items, ruled — 2026-11-28

The registers this repository keeps for open work are four, and three of
them are prose rather than checkboxes:

- *Known limits* in [`docs/AGENT.md`](../../AGENT.md#known-limits);
- the *Known limitations, as built* sections of the design documents in
  this directory;
- the ledgers under `.superpowers/sdd/*/progress.md`, which are
  git-ignored and therefore the one register a clone cannot read;
- the branches that are finished and not landed.

This document closes the third and second of those. Every entry in a
spec's limitations list, and every item parked in a ledger, reaches one of
two outcomes here: **fixed**, with where; or **ruled**, with the reason and
what it costs if the ruling is wrong. Nothing is left as "deferred" without
one of the two.

**How the ledger items are named, and a correction to this sentence.** The
first version of this document said every item is "named below", and that
was not true of it: it covered the ledgers this sweep had read and claimed
all of them. There are **twelve** ledgers, not eight, and the four it had
not read held 40 more parked items. Sections 14 to 20 close that gap. The
rule from here on is explicit rather than implied: an item is named
individually where it touches code this work may change, and by group with
a count where a group of items shares one reason — a board that has never
been fabricated, a note about a ledger's own prose. The inventory in
section 14 is what makes the groups checkable, because a group ruling with
no count is a place for an item to hide.

| Ledger | Parked | Where it is closed |
|---|---|---|
| `2026-10-30-agent-layer` | 2 rulings + 19 minors | §1, §20 |
| `2026-10-31-raccoon-tap-fab-release` | 32 minors | §14 |
| `2026-11-06-security-audit-remediation` | 22 minors | §11, §13 |
| `2026-11-07-c2-listeners` | 1 minor | §15 |
| `2026-11-08-agent-llm-providers` | 11 minors | §2, §20 |
| `2026-11-10-deps` | none | §10 |
| `2026-11-12-dns-rescue-channel` | 4 minors | §16 |
| `2026-11-16-e2e-docker-lab` | 5 parked lines | §4 |
| `2026-11-20-operator-shell-login-shell` | 13 minors | §5, §20 |
| `2026-11-23-operator-shell-window-look` | 3 minors | §7, §17 |
| `2026-11-26-operator-shell-device-designation` | 9 minors | §18 |
| `2026-11-26-recorded-leftovers` | 6 minors | §19 |
| `2026-11-27-implant-way-out` | carried by its branch | §12 |

Plan checkboxes are deliberately not a register here. 884 of them are
unticked across `docs/superpowers/plans/`, while every plan's declared
deliverable exists; they record what a dispatch was told, not what is
open.

---

## 1. The agent layer's safety module (`2026-10-30-agent-layer`)

Two rulings were parked during that plan's Task 2, after six fix rounds.
Both are **reaffirmed** rather than reopened, and the reason is the same
one the ledger gives: each round tried to make a single mechanism both
complete and precise at a tier with no operator override, and that is not
achievable for "is this command about to destroy a disk".

1. **A quoted separator classifies as a wipe.** `grep "x|rm -rf /" log`
   reads as a wipe, because `_normalise` strips quotes before separators
   are spaced out. **Ruled: carried.** Fixing it means carrying quote
   state through normalisation, which is a larger change than this
   repository has a reason to make: the router screens metacharacters
   upstream, and the worst case is an approval request for a log grep. —
   If wrong, an operator sees a knock they should not have seen, which is
   the tier-2 contract everywhere else in that module.
2. **An unrecognised program pointing a write at storage earns a knock,
   not a refusal.** **Ruled: kept.** Five rounds enumerated read-only
   tools and the list was never complete (`sg_inq`, `dmsetup`,
   `mountpoint`, `e2label`, `bcache-super-show`, `fsfreeze` were all
   missing, each an unoverridable refusal of an ordinary recon command).
   Recognised destroyers stay tier 1. — If wrong, an operator approves a
   knock they should have refused.

## 2. The provider chain (`2026-11-08-agent-llm-providers`)

Four items are parked in that ledger with written rulings already. They
are **reaffirmed** and listed so that a reader of this document does not
have to find the ledger: an expiry that `config-helper` itself reports as
past; the reviewer's Concern 1, where the ledger records that the earlier
ruling was too narrow; the `gcloud` row's wording about a subprocess; and
one out-of-scope note from the re-review. None of them changes what the
chain does; each is a statement about a message or a document.

## 3. The capability tier a failover keeps (`docs/AGENT.md`)

**Ruled: stays open, and the reason is in the code.** The entry's own text
names the two possible fixes. The one that would close it entirely —
giving the whole run the weakest link's tier in `config.load` — was
decided against during the provider work, and the decision is written
above `_failover_tier_note` in `software/agent/config.py`: it would
quietly change what an existing chain may do, and a phase-5 engagement
would be refused with nothing to say why. The operator is told instead,
in `/api/ai/status`, the startup log and the campaign form.

Overturning that ruling is an operator's call, not this sweep's: it trades
a silently weaker run for a silently narrower one. The documented lever
stays `AGENT_CAPABILITY_TIER`.

## 4. The end-to-end lab (`2026-11-16-e2e-docker-lab`)

**Reaffirmed.** Minor 1 is carried: an unattributed rescue appends an
`event_log` entry, and `_log_event` trims to 1000 entries once the log
passes 5000, so a beacon retrying in a loop costs bounded memory and
nothing else.

## 5. The login shell, parked at a blocked dispatch (`2026-11-20-operator-shell-login-shell`)

The plan stopped mid-flight: Tasks 1 and 2 complete and reviewed clean,
Task 3 implemented and reviewed at `d98f948` with two Important findings
open, Tasks 4 to 6 never started. The reason was environmental and is
recorded: every Bedrock model this network may reach is refused for
`bedrock:InvokeModelWithResponseStream` by the IAM policy
`Deny-Bedrock-Outside-Network`, and the one non-Bedrock route was stopped
by the user.

**Ruled: the two open Important findings are stated as limits, and the
unstarted tasks are not silently dropped.**

- `history_detail` is not length-capped, exactly as `user` is not. Both
  are strings an endpoint reports about itself, and the trust boundary for
  them is already stated in `docs/TUNNEL.md`. The same fix belongs to
  both, which is why neither has it: a cap on one and not the other would
  read as a decision nobody made. — If wrong, a hostile endpoint can make
  one sidebar line long.
- The reconnect the refusal text promises is untested. It is reachable by
  hand and the promise is in prose rather than in a test. — If wrong, a
  reconnect regresses and the refusal keeps promising it.
- Tasks 4 to 6 are **not** work this sweep claims. They remain a plan
  whose dispatch the environment refused; restarting them needs a model
  route this network allows, which is the operator's to provide.

## 6. The operator-shell window (`2026-11-19-operator-shell-window-design.md`)

Eight limitations are listed in that document's *Known limitations, as
built*, each already weighed against a change the plan forbade, and six of
them fail safe. **Ruled: all eight stand as written, with two notes.**

- Items 1 and 2 (the resume checks a count, not an identity; a duplicated
  tab duplicates the claim) both end in a refusal the view states, so the
  cost is a surprising message and never a channel left open. Closing item
  1 needs a per-session field on the state body, which that plan forbade
  and which belongs to whoever next changes that endpoint's shape.
- Item 4 (the size is fixed for the life of the connection) is the one a
  reader is most likely to mistake for a defect. It is a wire-format
  limit: the pair rides the password line and there is no resize message.
  A resize route is its own design.
- Items 3, 5, 6, 7 and 8 are statements about what the interface shows and
  when, and each says so in the document. No change.

## 7. The window's look (`2026-11-23-operator-shell-window-look-design.md`)

That document separates what was **seen** from what was **not seen at
all**, which is the honest shape, and this sweep does not turn either into
a claim. **Ruled:**

- The four findings "only looking found" stay recorded, not fixed: the
  13 px `Device` label against the 11 px picker, `root` said twice, the
  footnote with no margin at short heights, and `_` sitting lower than
  `✕`. Each is one rule in a stylesheet and none of them is wrong on the
  screen the operator uses; they belong in one pass over the strip's
  typography rather than four commits. — If wrong, the strip stays
  slightly ragged.
- The first of those four — the strip reading `no device chosen` while the
  picker showed a device — was already **fixed**, by
  `2026-11-26-operator-shell-device-designation`, and that document says
  so in place rather than deleting the note.
- "Not seen at all" stays not seen: the open dropdown (headless Chrome
  draws a native `<select>` outside the page), the waiting number,
  `closing`, a parked card, the terminal's own text and cursor, any
  scrollbar, and Safari. This sweep added no screenshots, so nothing here
  may be upgraded.
- The `.fd-btn` undefined `--bg2`/`--bg3`, fenced by a test, stays for the
  file browser's own change.

## 8. The device designation (`2026-11-26-operator-shell-device-designation`)

**Reaffirmed, both residuals.** An open dropdown is still destroyed every
two seconds and falls back to the value it had before opening, so `Open`
still acts on a device the list showed; and the poll cannot tell an
operator's pick from the markup's own default, so after another tab
changes the designation this tab keeps restoring the old one. In both
cases the Goal holds — no host is mis-targeted — and the sharper fix
(suppressing the re-render while a menu is open, or restoring only when
the value differs from the previous render's `state.target`) is a change
that should be reviewed on its own.

## 9. The recorded leftovers (`2026-11-26-recorded-leftovers`)

That sweep closed three items and pushed four out, each with a measurement.
Of those four:

- **Fixed here: `shipped-image.yml` floated on `ubuntu-latest`** while the
  arm64 row beside it named a release. Pinned to `ubuntu-24.04`, like
  `ci.yml`'s two jobs. The specific failure of the `ce6a73e` scar cannot
  repeat in that job — it needs no particular Python — but the pattern is
  the scar.
- **Ruled: the double run per PR stays.** The sweep measured that the two
  runs are not redundant: neither workflow overrides `ref:` on checkout,
  so the `pull_request` run tests the merge result and the `push` run
  tests the branch tip. The honest options are a trade-off, not a fix —
  restrict `push` to `main` and lose branch-without-PR coverage, drop
  `pull_request` and lose merge-result coverage, or keep both and pay for
  two runs. **Kept both.** Merge-result coverage is the one thing that
  catches "green on the branch, broken after the merge", and this run paid
  for that lesson twice in one evening: a Linux-only test-fixture defect
  and a Linux-only `getaddrinfo` difference, both invisible here. — If
  wrong, the cost is CI minutes on a public repository, where they are
  free.
- **Ruled: name reuse (`3d43cf73`) is its own design.** It changes what a
  designation *is* and touches the register path. Not folded into a sweep.
- **Ruled: `/api/agents/<id>/task` reading `request.json` stays.** It is
  the same crash class the twelve-route helper closed, at one site, and
  converting it changes a second behaviour (an unparseable body becomes a
  400 where it is now a 500). It is named in the commit that closed the
  twelve and in two test docstrings. — If wrong, one authenticated route
  answers 500 to a malformed body.
- **Ruled: the 49 `tunnel: no key store` warnings in a module run stay
  recorded.** This repository holds test output to be pristine and the
  warnings are a fixture minting a fresh store per test, not a product
  defect. The fix belongs with whoever next touches that fixture. — If
  wrong, a module run stays noisy.

## 10. `netifaces`, and the one place that still names it

**Fixed, with a residual that is out of reach.** `netifaces` was declared
in `software/requirements.txt`, demanded by both cover launchers'
`REQUIRED_PKGS`, and imported nowhere -- re-measured by walking every
tracked module under `software/`. Removed from all three; the implant's
dependency surface went from nine lines to eight.

`hardware/tests/firstboot_test.sh` still checks for it among the modules
it expects on a provisioned device. **Ruled: left, and named.** That file
is under `hardware/`, which this work may not change, and its list was
already stale in the same way -- it also checks for `pyroute2`, which
`software/requirements.txt` has never declared. Nothing has ever run it,
because no device has ever been built. — If wrong, a first-boot test that
has never been run reports one more module as missing.

`ldap3` is the half a fix could not reach and the Known-limits entry is
cut down to it: the image installs it by name *and* would get it anyway
through `impacket`, so those lines are redundant rather than
load-bearing, and removing them would change nothing.

## 11. The hardening pass's findings, after the second pass

The first pass of this sweep closed eight of the fourteen "would stop a
deployment / would stop a release" findings and reported six as needing an
operator. A second pass took four of those six further, because each had a
smaller honest fix than the first reading credited:

| Finding | Outcome |
|---|---|
| The beacon cannot verify TLS at all | **fixed** — `verify_ssl` is read; cut down to *no pinning*, default off |
| No replay protection | **fixed** — results write-once, envelope nonce cache; cut down to *bounded by a window plus a ceiling*, and moved out of "would stop a deployment" |
| The server image runs as root | **fixed** — non-root default, compose asks for root in one line |
| `on*` handler-body injections | **fixed** — handlers attached in JS, five sites (the audit named four) |
| Nothing is pinned | **half fixed** — the image is pinned; cut down to the four requirements files |
| Two dependencies are old | **half fixed** — netifaces removed; cut down to `ldap3`, which is impacket's |

What stands after both passes, and why each needs the operator rather than
another pass:

- ~~**Pinning for a self-signed team-server certificate.**~~ **Closed.**
  `c2.fallback.https.pin_sha256` is read, a pin supersedes the chain, and
  the fingerprint is checked against the certificate the peer presented
  before any request body is written. Which fingerprint to pin is still
  the operator's, which is a value and not a mechanism. What a pin does
  *not* give, and nothing here offers, is a configurable certificate
  authority.
- **Replay refused by age rather than by traffic.** ~~The cache's count
  bound already evicts oldest-first, so it *is* an age bound measured in
  messages; a server-side clock would add nothing and could weaken it.~~
  **This ruling was wrong, and it was overturned by measuring it rather
  than by rereading it.** The arithmetic behind "an age bound measured in
  messages" is *one beacon's*: the cache is per server, every agent feeds
  it, and every result is an envelope too, so 4096 entries cover the
  fortnight divided by the fleet — sixteen implants each carrying a result
  back were covered for about ten hours. What the ruling got right is the
  *direction*: an expiry would indeed weaken it, by dropping a nonce a
  quiet server was still holding. A **floor** does not, and that
  distinction is the whole of the fix. The clock is in, as a retention
  floor of `4096 × 300 s` with a ceiling of sixteen times the count bound,
  and `test_replay.py` runs the old and new policies over one trace to
  show the new cache is a superset of the old at every step. What is still
  open, and still the operator's, is only what it always was: closing this
  outright needs a timestamp *inside the message*, and therefore the
  implant's clock, and the implant is a Pi with no RTC. That entry has now
  carried two wrong reasons and this is the third; the difference is that
  this one came with numbers.
- **A per-implant identity.** `_generate_id` hashes the hostname and
  architecture, so two implants on one host are one agent. Fixing it means
  deciding where an implant keeps an identity that survives a restart —
  and a build the generator produces is a single pasted file with nowhere
  to keep one. The same decision as the replay bound.
- **Exact pins in the four requirements files**, which is a statement
  about what the suite and the implant may run against.
- **`vnc_password`**, **the licence**, and **the six published commits**:
  a shipped default, a choice of licence, and GitHub Support's removal
  flow.

## 12. The way-out ledger (`2026-11-27-implant-way-out`)

That ledger is the eighth, it is the longest, and it is the one this
document did not cover when it was first written, because the work was
still running: another session carried that branch through **twenty-seven
hostile review rounds** while this sweep was going on, and it was merged
into main four times here as the rounds landed.

**Read, and it has no parked items.** Every finding in it is recorded as
fixed with its measurement, and the one thing it carries forward it
carries as a decision rather than as a deferral: `_way_out_least_points`
keeps an unreachable `max(1, ...)`, and the ledger says why — it is a
reader anything may call, and a suggestion has to be a number an operator
can write down.

**Ruled: nothing to add.** That ledger is the one register in this
repository that needed no sweep, and saying so is the honest entry rather
than leaving a reader to wonder whether it was looked at. Its own closing
measurements are the evidence: the full suite green on the branch, 3 of 3
on `tools/e2e_lab.py`, and a mutation check on each round's new rules.

## 13. The gsocket leg, the egress decider, and the deferred minors

These are not parked items: they are *Known limits* entries with their own
section in `docs/AGENT.md`, each written as a property of an arrangement
rather than as something left undone. They are untouched here, and the
**eighteen** deferred minors in that register keep the reviewer's
judgement that each was not worth holding a change for. (This said
"twelve", counted with a pattern that missed the six whose bold title
wraps to a second line. The register and `_OPEN_FINDINGS` both hold
eighteen, and `test_docs.py` compares the two counts, which is how the
mistake was in this document and not in them.)

## 14. The fab-and-release ledger (`2026-10-31-raccoon-tap-fab-release`)

Thirty-two deferred minors, the largest parked set in any ledger, and
**every one of them is out of bounds for this work.** Measured rather than
assumed — each item names a file, and the files are these:

| Named in the items | Tree |
|---|---|
| `gen_pcb.py`, `route_pcb.py`, `check_kicad.py`, `netlist.yaml`, `scratch_drc_check.py`, `scratch_route_check.py` | `hardware/` |
| `sexp_parser.py`, `analyze_schematic.py` | `vendor/kicad-happy/` |

`hardware/` may not change in this sweep, and the reason is the stronger
form of the ruling rather than a boundary someone drew: **nothing in it has
ever been built or measured.** Twenty-two of the thirty-two are statements
about a board — an impedance over a plate gap that was never computed, a
taper disclosure that is 24 % outside the USB3 window, a junction
temperature printed without "placeholder", a claim that only entries 1–3 of
112 were excerpted, a quotation that is not in the document it cites. Not
one of them can be *checked* without the board, and editing the prose
around an unmeasured number would make the register look answered while
the number stayed unmeasured. `vendor/` may not change either, and for the
plainer reason: it is somebody else's code.

Six are about the ledger's and README's own prose — process noise in a
project document, a brittle `~line 8743` reference, a selftest path under
`.superpowers/` that does not persist, absolute home-directory paths in
committed JSON.

**The last of those was the one item here with a consequence outside that
tree, and measuring it overturned what this section first said about it.**
It said the file was in `hardware/`, so it stays. It is not: every tracked
file under `hardware/` was read, and **none** names a home directory —
that half had already been fixed before this sweep looked. Seven
occurrences were in `docs/`, which is in bounds, and one of the seven was
in *this document*, in the sentence complaining about the others. All
seven are gone: `~/Downloads/...` for the artwork, a repository-relative
command instead of an absolute venv path, "the host's home directory"
instead of a name. `test_docs.py`'s
`test_no_tracked_file_names_a_developers_home_directory` holds every
tracked file outside `vendor/` against it, allowing `~/`, `/Users/<you>`
and `/Users/$USER` — a placeholder says the same thing without saying
whose machine it was.

**Ruled: all thirty-two stay, as out of bounds.** Cost if wrong: a board
nobody has fabricated carries documentation that overstates what was
measured, and the one privacy-shaped item — home-directory paths in
committed JSON — waits for whoever is allowed into that tree. Both are
visible here rather than only in a git-ignored ledger, which is the part
this document can actually change.

## 15. The listener ledger (`2026-11-07-c2-listeners`)

One parked item: "the surviving 'correction to the audit's severity'".
That is not an undone thing — it is an entry in *Known limits* under its
own heading, **Found while hardening, not by the audit**, where it records
that one finding's severity was read wrongly by the audit and says which
way. **Ruled: it belongs in that register and not in this one.** Cost if
wrong: nil; the two registers would say the same thing twice.

## 16. The DNS rescue channel (`2026-11-12-dns-rescue-channel`)

Four parked items, one of which turned out to be an ask rather than a
ruling.

- **Fixed: the latch's reason now sits at the assignment.** The item said
  the latch is set before the single UDP query, "deliberate — retrying is
  a rate — but it deserves a comment at the assignment rather than only
  this line." `software/c2/beacon.py` carries it now, with the cost named
  beside it: one dropped packet means no rescue until an upstream leg
  recovers and clears the latch.
- **Ruled: `_rescue_sent` is instance state, so a beacon in a restart loop
  sends one rescue per restart.** Bounded by the restart rate, and an
  implant crash-looping has larger problems than its rescue rate. Cost if
  wrong: a crash-looping implant is noisier than a healthy one, on a
  channel whose whole premise is scarcity.
- **Ruled: several beacons behind one resolver each send their own
  rescue.** Correct per beacon, and a fleet-wide outage is exactly when an
  operator wants to hear from all of them. Cost if wrong: N queries arrive
  together, which is the signature of the outage rather than of the
  implants.
- **Ruled: the diagnosis says "SMB: not tried; QUIC: not tried" whenever
  DNS answers.** Pre-existing ladder behaviour — the ladder
  short-circuits at the first leg that returns — and honest as written.
  Cost if wrong: an operator reading a rescue learns that DNS worked and
  nothing about whether SMB and QUIC would have. Changing it means trying
  legs whose only purpose was to be skipped, which is traffic, which is
  what the ladder exists to avoid.

## 17. The window's look, the ledger rather than the spec
(`2026-11-23-operator-shell-window-look`)

Section 7 ruled that spec's limitations list. Its ledger holds three more,
and one of them was live.

- **Fixed: the behavioural-test floor.** The item recorded "the floor is
  137 against a real 138, one test of slack, where its own comment argues
  against slack". Measured when it was read: floor 138, real count **155**
  — seventeen of slack, in a test written because a named safety test was
  once deleted while the total *rose* from 231 to 246. Raised to 153, two
  under the real count, which is the distance every earlier step in that
  comment kept, and held by a mutation: three tests disabled fails at 153
  and passes at 138.
- **Already answered: the unlinked screenshot.**
  `docs/screenshots/37_operator_shell_window.png` was counted by the
  README badge and linked from no document. It is linked from
  [`docs/TUNNEL.md`](../../TUNNEL.md) now.
- **Ruled: the spec's `server.py` line references.** The item asked that
  the next reader know they were taken at `500b9cf`. They are in a dated
  design document whose own note says line references rot; naming the
  commit in this document is the cheaper half of that ask and is done by
  this sentence. Cost if wrong: a reader follows a line number into
  unrelated code, in a document that already warns them.

## 18. The device designation (`2026-11-26-...-device-designation`), ledger

Section 8 ruled the parked ownership question. Its ledger holds nine
deferred minors, and reading them against the code showed most had been
answered by later work rather than left:

- **Fixed in this sweep: the kept `404`.** "The kept `404` for a dead
  designation is pinned by no test" was true. It is pinned now — the
  refusal names the dead designation, leaves it on disk, and repeats —
  with the mutation that holds it: a refusal that `os.unlink`s the file
  fails that test.
- **Fixed in this sweep: the designation file's hostile shapes.** The
  non-string guard on the file side (item 5) is covered by
  `test_a_designation_file_that_names_no_string_names_nothing` and
  `..._reaches_no_route_as_a_name`; `null` and unparseable bytes were not,
  and now are.
- **Already answered: the 82-column line** (`test_operator_shell.py:554`
  is 30 characters today) and **the spec's "pending approval" header**,
  which no longer appears in any document.
- **Ruled: the spec's drifted line references** (`:9423`, `:9547`,
  `:1849`, `:1850`, `:2160`). Same ruling as §17's third item, same cost.
- **Ruled: three observations about the mutation evidence itself** —
  mutation 3 was coarser than the brief intended, test 5 is killed by no
  mutation that only it kills, and one sentence about the picker is true
  of the no-designation state only. These are judgements on a finished
  review's rigour, not properties of the code. Cost if wrong: a future
  reader over-trusts that round's mutation table. It is written down here,
  which is the remedy available.
- **Ruled: the spec's "Both rows arise in ordinary use"** is a qualitative
  frequency claim with no measurement behind it. Cost if wrong: a design
  document implies a case is common when nobody counted. Measuring it
  needs a deployment.

## 19. The recorded leftovers (`2026-11-26-recorded-leftovers`), ledger

Section 9 ruled the parked items. Six deferred minors remained:

- **Fixed in this sweep: no test for a designation file holding `null` or
  invalid JSON** — "both correct by reading", and now read by a test, with
  the two mutations that hold it.
- **Ruled: the `flushed` and `ended` docstrings omit the 5 s join.** True
  of the recorder's prose. Cost if wrong: a reader believes the recorder
  is closed the moment `ended` returns, when a thread may still be joining
  for up to five seconds. Narrow, and the constant is named in the code
  beside the join.
- **Ruled: the 20 s deadline is longer than the event it waits on needs.**
  It matches the module's own `wait_for`, which is the consistency worth
  more than the tightness. Cost if wrong: a test that would fail takes
  20 s to say so.
- **Fixed: the falsy-equivalence test covers ten of the twelve routes.**
  It covered six, and this entry said `from-burp`, `avenum`, `rdp` and
  `beacon-gen` "could join it" and that a future session should prefer
  fixing it to re-ruling it. They have joined. Nothing made them unfit --
  each refuses an empty body before acting -- they were only untested. The
  two that stay out have reasons: `push`, where an empty body means the
  whole fleet, and `beacon-gist`, which asks `gh` before it reads the
  body; the shell's three are covered in their own module. Held by
  mutation: `_json_object` refusing a falsy body instead of reading it as
  empty fails all ten routes, forty subtests, the four new ones among
  them.

  **Amended 2026-12-10:** the reason given for `push` no longer holds,
  because the behaviour behind it was changed on purpose. An empty body
  there is refused rather than read as the whole fleet, and `push` stays
  out of *this* test for a different reason: the equivalence only exists
  with a profile saved, and this class saves none, so every shape would be
  equal at the profile check without reaching the scope one. The five
  shapes are tested against a saved profile in
  `TestTheFleetWidePushNamesItsScope`. See
  [`2026-12-10-operator-body-readers-rulings.md`](2026-12-10-operator-body-readers-rulings.md).
- **Ruled: `test_operator_shell.py` imports helpers from
  `test_c2_server`**, coupling two modules' import side effects. Cost if
  wrong: a change to one module's import-time behaviour breaks the other
  in a way whose cause is not where the failure is. Real, and the
  alternative — a third module for two helpers — has its own cost.
- **Ruled: the twelve-route equivalence probe was a throwaway in a temp
  directory**, so the bound it produced cannot be re-derived from the
  repository. Cost if wrong: that number is a claim nobody can re-check.
  Named here for that reason.

## 20. The deferred minors of the three big ledgers

Forty-three items across `2026-10-30-agent-layer` (19),
`2026-11-08-agent-llm-providers` (11) and
`2026-11-20-operator-shell-login-shell` (13). Sections 1, 2 and 5 ruled
each ledger's *parked* questions; these are its reviewers' deferred
minors, and they fall into three groups.

**Group A — thirteen notes on a ledger's or test's own prose and shape.**
Two blank lines before a banner, a line at 82 columns, an unused
`_FakeSource.kind`, a `ResourceWarning` that predates its task, a
mutation log without its diffs, a spec still citing `beacon.py:3249`, a
sentence that wraps on a narrow card. **Ruled: they stay.** Cost if wrong:
a reader meets prose that is slightly less precise than the code. Two of
the thirteen were checked against the code and are no longer true, which
is why they are not individually argued here.

**Group B — nine test-rigour observations, and the three that were read
against the code.** This group was ruled "the one a future session should
spend its time on first, because each one is a test that may already be
weaker than it reads". Read against the code, three of the nine were
about tests that cannot fail, and they did not all survive the reading:

- `test_search_survives_fts_syntax_in_query` "asserts only that no
  exception is raised" — **no longer true**: it saves a memory, runs five
  hostile queries and then asserts the exact hit list.
- `test_gemini_requires_a_key` asserted `assertNotIn(_KEY, ...)` "while
  passing `api_key=None`, so that assertion is vacuous" — **no longer
  true**: it asserts the refusal names what is missing.
- `test_never_raises_on_hostile_input` "has a tautological assertion that
  only tests half its inputs" — **true, and fixed.** `check` returns a
  refusal string or None by construction, so `assertIsInstance(result,
  (str, type(None)))` could not fail, and the one assertion that could
  ran for whichever of the twelve inputs happened to produce an unknown
  target. It now asserts a refusal is *non-empty* — an empty one is
  falsy and every caller reads a falsy answer as permission — and that
  the refusal branch ran at all. Both held by mutation: the unresolvable
  refusal replaced with `""` fails nine subtests on the first, and
  `extract_targets` returning no unknowns fails the second with "the half
  of this test that checks refusals never ran".

**Ruled: the remaining six stay.** A helper that pins both ends of a
range but leaves `\u007e` and `\u2010` untested, a timing assertion that
could flake on a loaded machine, reversals that add a contradicting
sentence rather than swap words, and three notes on mutation evidence.
Cost if wrong: a regression in exactly those places passes. None of the
six is a test that *cannot* fail, which is what moved the three above to
the front of the queue.

**Group C — four edges of the agent layer's safety allow-list, named
individually because they are the only ones with a security consequence.**

| Item | What it permits | Why it stays |
|---|---|---|
| `nft add rule` / `nft insert rule` are free while `delete`/`flush` are hard | adding a DROP rule cuts C2 as surely as flushing the table does | the asymmetry is in a frozen tier whose table is the agent layer's contract; narrowing it is a change to what the model may do at all, which is the operator's model of the tool |
| `man -P sh …` | `man` running a pager that executes | the same: `man` is on the allow-list as a reader, and the flag that turns it into an exec is one of a family (`less`, `git`, `vi` all have one) that a single patch would not close |
| `sudo -u alice nmap …` is returned unmodified by `enforce_scan_limits` | a scan without the limits the wrapper exists to impose | needs a per-wrapper value-flag table, which the ledger's own reviewer sized as more than a minor |
| `validate_script` ignores its language parameter | every Python script is rejected on shell punctuation | a refusal that is too strict, not too loose — it fails closed, which is why it is last here |

**Ruled: all four stay, and the first three are real.** Cost if wrong, and
it is worth stating without softening: an agent run that reaches the
safety layer with a crafted argument can add a firewall rule that cuts its
own C2, run a shell through a pager, or scan outside the limits the
wrapper imposes. What bounds it is that reaching that layer at all means
the model is already executing — the layer is a second fence, not the
first — and that `safety.py` is 1652 lines against the 890 its own ledger
already called past the threshold, so the honest fix is the split that
same ledger's nineteenth item asks for and not four more special cases in
a file that is already too large to reason about. That split is a plan,
not a minor, and naming it here is this document's whole purpose.

## 21. The failover tier, after the phase ceiling closed

Not a parked item when this document was written, and one by the time it
was read: the agent-layer entry *A failover does not re-derive the
capability tier* lost its safety half and kept its other one, so what
remains needed a ruling rather than a plan.

`TIER_LIMITS` holds four things. `max_phase` is a **boundary** -- phase 5
is exploitation and `provider.py` says beside its own allowlist that "a
model that cannot be relied on to follow the rules must not" get it -- and
it is the chain's now, taken from the weakest link `config.phase_tier` can
reach. `orchestrator_turns`, `truncate_chars` and `tool_set` are
**budgets**, and they are still the primary's whichever link answers.

**Ruled: the budgets stay as they are, and this is a decision rather than
a deferral.** Three things could be done at the moment of failover and
each is worse than leaving it:

| Option | What it costs |
|---|---|
| Shrink the budgets mid-run | the tool set is the problem: the model has already been *told* which tools exist, in a conversation it is still in, so removing one mid-flight produces a call to a tool that no longer answers — a failure mode invented by the fix |
| Abort the run on a weaker link | a fallback exists so a run survives an outage; aborting on the thing that was configured to save it makes the chain decoration |
| Lower the whole run to the weakest link up front | `AGENT_CAPABILITY_TIER` already does exactly this, per deployment, and `_failover_tier_note` records it being decided against as a *default* because it quietly changes what an existing chain may spend |

What is left is a **quality** consequence, not a safety one: a small model
gets 20 orchestrator turns and 4000 characters of context it will use
less well than a large one. The approval gate and the scope still stand
between it and every action, and the phase ceiling no longer trusts it
with exploitation.

Cost if this ruling is wrong: a run that falls over to a small local model
spends a large model's budget on it and produces a worse campaign, with
nobody misled about it — `failover.py` logs a warning the moment the chain
falls over, naming the link and saying the budgets do not move, and
`/api/ai/status`, the startup log and the campaign form say it before the
run. The entry stays in *Known limits* for that reason: it is a property
of an arrangement, in the sense §13 gives that phrase, and not something
left undone.

---

## What this document is not

It is not a claim that the repository has no open work. What remains open
after this sweep is in *Known limits* with its own reason, and the
findings that were fixed in this run have had their entries deleted from
that list and their predicates deleted from
`software/tests/test_docs.py` — which is what keeps the list from
describing a past state of the code.
