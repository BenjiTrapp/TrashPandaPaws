# A way out the implant finds for itself

When a dropped implant cannot reach its team server, the thing that normally
decides what to try next sits on the far side of exactly the connection it is
trying to establish. [`docs/EGRESS_DECIDER.md`](EGRESS_DECIDER.md) closed half
of that hole: the implant chooses one of the verbs it already has for
itself, from a policy you write — three of them, before this page's four.

This page is the other half. It widens what the implant can *see* — it is an
inline tap between a switch port and a host, so it can watch what gets out of
that host and works — and it replaces your ordering of the moves with an
inequality that moves with how long the implant has been dark and with what
the tap found. The quiet moves are allowed almost immediately. The loud ones
are not available until the arithmetic says so, and you cannot write a policy
line that inverts that.

**Read all of this before you switch it on.** The last rung takes the
downstream host's MAC and IP. On a port with sticky MAC, port security or a
NAC posture check, that ends this implant's connectivity **for good**, with
nobody's hand on the device. The human who asked for this chose that trade
explicitly — *a dark implant is useless; at least a rescue attempt tried
everything* — and the point of the ladder below is that the implant reaches
that move last and only once.

**Drop-box only.** A build the team server generates is a single file with no
`raccoon.yaml`, no venv and no scout, so it carries none of this and behaves
exactly as it does today.

---

## The ladder

Four rungs, in order of what each costs you if it is noticed. **Rung 1 has no
verb at all**: what it produces is the target a louder rung aims at.

![The four rungs in cost order, each with its success and detection
probability and the hour at which the expected-value gate opens
it](figures/way_out_ladder.svg)

The hours in that figure are not written there: `tools/make_way_out_figures.py`
evaluates the inequality against the shipped defaults and
`software/tests/test_way_out_figures.py` fails when the figure and the code
disagree. Change `risk_coefficient` and the picture changes with it.

### 1. Observe — no verb, no risk-table row

A second process, the **scout** (`software/scout/`, started by
`services/raccoon-scout.service`), runs its own narrow capture on the bridge
while the beacon is stuck. Five protocols, one BPF filter, and nothing else:

| What it watches | What it feeds |
|---|---|
| EAPOL frames on the port | sets `dot1x_seen` |
| HTTP redirects to a portal, and whether the host got **past** one | sets `portal_answered` |
| `CONNECT` requests, PAC fetches, WPAD lookups | the borrow rung |
| Plaintext proxy credentials | the borrow rung |
| The host's resolver, and whether its queries are answered | evidence only |
| TLS destinations whose handshake completed | evidence only |
| Visible SSIDs, and which are open | the radio rung |
| The host's MAC and IP | your eyes, and the model prompt |

**Every row the capture feeds is an IPv4 reading**, and the filter says so:
the parser returns on the first line of a frame with no IPv4 layer, so on a
host whose DNS, HTTP and TLS go over IPv6 the document is empty of resolvers,
proxies, credentials, TLS destinations and the host's address — and says so
as "none found", which is a true statement about what was read and not about
the host. The two rows that do not come from the capture are unaffected:
`dot1x_seen` is layer 2, and the SSID list comes from `iw dev <iface> scan`. The filter is scoped to
`ip` for that reason rather than admitting frames this reader then drops:
a bare `udp port 53` admits IPv6 as well, which is cost paid on a 13 W
device for evidence that cannot be collected. Rung 4 is IPv4-only in the
same way — `nac_bypass` takes an IPv4 identity — so a dual-stack port is a
limit of this feature and not of the capture alone.

It is quiet on a healthy implant: it captures nothing, scans nothing and
publishes nothing until the beacon says a stuck window is open. That matters
because this is a *second* promiscuous reader on a device whose whole power
budget is about 13 W and which is already bridging and capturing. While the
beacon *is* stuck it publishes on a clock — half the freshness window, 450
seconds with the shipped numbers — and scans the radio at most once per
publish, because a device shaped like an IP phone that scans for wireless
networks four times a minute for ever is its own detection signature.

**This evidence is written by anybody on the tapped segment.** It is not
what the host proves; it is what frames on a wire say, and a defender who
suspects a tap can write them. Two of the rungs act on it, so both are
narrowed:

- all of it is read only from frames whose sender is the **host behind the
  tap**, and which addresses those are is read off the bridge's own
  forwarding table (`bridge fdb show br <bridge> dev <downstream>`) — the
  kernel's record of what it has actually seen on the port the host is on,
  re-read on every publish because a bridge learns and ages entries while
  the implant is dark. Only when that cannot be read at all does the scout
  fall back to the first request it sees. **The `permanent` entries are
  not devices**: a port's own address is in that table, and a bridge
  takes the lowest of its two ports' addresses, so counting them made
  the implant's own traffic the host's evidence on a board whose
  downstream NIC has the lower MAC — which the reference board's does;
- and **rung 4 used to put the host's address on the bridge**, so the
  kernel refused to learn that address on the port and the scout could
  not find it there. It detects that state the only way a kernel can
  answer it — a bridge wearing an address neither of its ports owns —
  reads its own address from the switch-facing NIC instead, and adds the
  host's back. **That reading can no longer fire**: rung 4 leaves the
  bridge's own MAC in place, because putting the host's there took the
  authenticated host off the network entirely. It is kept for the state
  an operator or another tool can still produce, and what rung 4 does
  now is invisible to the scout — the rewrite is an `ebtables` rule and
  nothing in `/sys` reflects it. Without that, taking the identity left
  the scout blind
  for the rest of the deployment and rung 2 with nothing to borrow;
- a credential is borrowed only from a `CONNECT` to a proxy on this
  network that **answered `407`** on an earlier `CONNECT` of its own — the
  rung answers a refusal, so the refusal has to have happened;
- a captive portal is recorded only at a **private or link-local address**,
  or at a name, with a body capped at 4 kB, and only after the whole
  sequence — a redirect, a POST on one flow, and then an answer to that
  POST that is a `200`, a `204`, or the `302`/`303` a portal sends the
  host onward with. Not "a 2xx", which this said and the code never did:
  `201` and `202` are refused, and the two redirect codes were listed as
  accepted while the redirect arm returned before the test could see
  them, so the standard portal accept set nothing at all.

What is left is a residual risk and it is stated rather than implied, and
it is larger than an earlier version of this page admitted. Asking the
bridge narrows **which MAC counts** — a stranger's address is refused
however many frames it sends, so the implant can no longer be made to
anchor on the first thing that speaks. It does **not** narrow **who may
send that MAC**: the scout is handed frames captured on the bridge, and
nothing in a frame says which interface it arrived on, so anybody who
copies the host's source address off the wire still passes, from either
side of the tap. Answering that would need a capture on the downstream
interface, which this does not do. **One direction is answered**, and it
has to be: the capture asks libpcap for `inbound` frames only, so this
implant's own traffic on the bridge is not collected — which matters
because once rung 4 is active this implant's frames leave under the
host's MAC and nothing about a frame's *source* can tell the two apart. Without it,
taking the identity made the implant's own proxy password and the team
server's own name the host's evidence.

That direction is answered **unless this libpcap will not compile the
keyword**, and then it is not. The scout drops to the bare filter for
every later slice rather than collecting nothing at all — a refused
filter costs the *whole* capture, which is one warning a slice and an
empty document for the life of the deployment — and it says so in the
log. The drop-back fires only when libpcap is asked and refuses: a
capture that stopped for any other reason keeps `inbound`, because
`Interface 'br0' not found` is reachable on an ordinary boot (the scout
unit is ordered after the implant's, which is not the same as waiting
for the bridge the implant builds nine `ip` commands after its own
exec), and reading that as "libpcap refused the keyword" is how the
leak above used to happen silently. On Linux, where this runs, the
keyword compiles on every interface type — measured — so the bare
filter is the state you should never see. If you do see it in the log,
`Evidence.own_mac` is the only line left and it cannot hold once rung 4
is active. And a portal
**named rather than addressed** cannot be checked by an implant that
cannot resolve names, so a forger who names their canary `portal.example`
and plants all three frames on one flow gets one replayed POST — and sets
`portal_answered`, which moves the borrow rung's crossing earlier. Both
flags the tap sets reach the operator's panel, so a forged one is a false
bit in a record somebody reads. The design's risk table carries that row.

And the forger does not need all three: the first two are what the
**host** does when it logs in through a real portal, so planting only
the answer is enough — and planting a *refusal* on that same flow is the
other half, because it consumes the host's pending POST and the real
answer afterwards then matches nothing. The reader is deliberately not
gated on the sender, because a portal's answer comes from the portal;
what that buys is stated here rather than implied.

**The redirect is the lever, and it has one guard.** A redirect is what
puts a hostname in the set that lets a later POST on *any* flow count,
so whoever plants it chooses which of the host's POSTs is captured
verbatim and replayed — a form at `sso.corp.local` as readily as a
captive portal's. Measured before this was narrowed, with the bridge's
own table naming exactly one MAC: a stranger's single `302` nominated a
name, and the host's real login POST was then recorded with its
password in it. What the reader can ask is who the answer is **for**,
and it asks: a response carries the host's MAC as its destination, so a
neighbouring machine's own portal redirect nominates nothing. What it
cannot ask is who the answer is *from*, so a forger who writes the
host's address into the destination still chooses — and once rung 4 is
active the bridge wears that same MAC, which is why no reading of an
address can close this. **If the host logs in to anything through a
plaintext form while this feature is armed, assume the form is on the
implant's disk.**

Every container the scout keeps is bounded **in count and in bytes** —
256 published entries, 2048 waiting for an answer, 2048 characters per
published string and 4096 for a portal body, which is the one field
with a cap of its own because it is a form and not a name — because it
runs for as long as the outage does,
and the design's own worst case for an outage is a week. The byte bound
is not decoration: with the count bounded and the length not, **2068
crafted HTTP responses put 131.8 MB into two of those containers**,
from anyone on the segment, with no MAC spoofing and no access to the
implant — measured, and 0.0 MB after. A 4 GB device that is also
bridging and running the capture answers that with the OOM killer, and
what it takes is the scout, the sniffer or the beacon.

`dot1x_seen` and `portal_answered` used to be dead — in the rescue record's
format, rendered by the team server, and set by nothing. This is what makes
them live, so a policy rule may finally name one.

**What `dot1x_seen` can see, and when.** A Linux bridge consumes the 802.1X
PAE group address `01:80:c2:00:00:03` and does not pass it up to the `br0`
tap unless the bridge's `group_fwd_mask` has bit 3 set — measured: with the
mask at `0x0` the scout's own filter captures none of those frames, and with
it at `0x8` it captures all of them. The only things that set it are
`nac_bypass`, which ships disabled, and `software/setup/nac_bypass.sh`. So
on a default build this flag comes from **unicast** EAPOL — the
authenticator's frames to the host once the switch has learned its MAC,
which is most of what a re-authentication is — and not from the supplicant's
own group-addressed EAPOL-Start. On a port with 802.1X the flag therefore
appears at the next re-authentication rather than at the host's first frame,
and on a quiet authenticated port it may not appear during a short outage at
all. `dot1x_seen` unset is a statement about what was read, and the rung-4
crossing it moves (hour 7 to hour 9) is the *more* cautious direction when it
is set, not the other way round.

### 2. Borrow — what the host proves works

| Verb | What it changes |
|---|---|
| `egress rediscover` | looks for a proxy on this host again |
| `egress proxy <index\|url>` | makes a discovered proxy the active one |
| `egress gsocket` | brings the relay leg up now |
| `egress credential [index\|account]` | posts through the proxy the host uses, as an account the tap saw in the clear |
| `egress portal` | replays, **direct**, the captive-portal answer the host got past |

Reversible, and it leaves lines in logs a human *could* read: a proxy auth, an
account that locks out. The credentials live in a `0600` file of their own and
never in the document the beacon reads every cycle; the verb's answer names
the account and the proxy and never the password.

**`egress portal` builds its own session and never uses the live one.**
The host sent that form *direct*, on port 80, to a private address — that
is how the scout saw it at all — and through a proxy it is a different
request to a different peer, with an absolute-URI request line and
whatever `Proxy-Authorization` the session is carrying. This verb used to
reach for the session the beacon already held, so on any build whose
session carries proxies — `proxy.mode: auto` once discovery found one,
and every `proxy.ntlm` build from boot — the replay went to the proxy
with a third party's credentials on it, the 200 it reported came from the
proxy rather than the portal, and the verb's answer said "answered at
`<the portal>`, as the host answered it" on the trail. Measured against a
listener. The one field that *does* survive the fresh session is the
radio rung's source bind, which has to.

**And not from a previous outage.** The scout removes that file when a stuck
window closes, so the only way a stale one survives is a scout that died in
an earlier outage with its capture still on disk — and the beacon refuses a
borrow file written before the open window began, by the window's own stamp
rather than by a second age setting. A scout that dies *during* an outage
costs nothing here: its capture is this outage's, and the rung still works.
`egress credential` typed by hand is not second-guessed; with no window open
there is nothing to compare against, and the operator has already decided.

**The DNS arm is not built.** An earlier draft of the design had "DNS over
HTTPS through a resolver that answered" on this rung. Every implementable
version of it changes a leg's URL or its resolution path at runtime, which
this project forbids: what is baked into a build stays baked. The resolver
evidence is still collected, and nothing acts on it. A network that blocks
plain DNS to the host's resolver but allows DoH is not helped by this rung.

### 3. Its own radio — off the tapped port altogether

`egress radio [ssid]` associates with an **open** SSID the scout saw and
routes this implant's own traffic through it. Three bounds, all in code:

- **The onboard radio only.** A USB adapter is refused by name on the power
  budget: 802.3af gives the board about 13 W and it is already bridging and
  capturing, and Raspberry Pi's own note on that class of HAT says it is not
  quite enough for the hungriest USB peripherals.
- **A deadline per command**, because this runs on the beacon's own thread
  and a `dhclient` that never returned would cost the implant its loop.
  It is **not** a time box on the association: nothing *times out* of the
  network, so once this rung succeeds the implant stays on it until the
  device is restarted or the rung is rolled back. A rollback is the one
  thing that disassociates, and there are two of them — a step of this
  rung failing, and **rung 4 taking the host's identity**, which is on
  the tapped port and cannot share the path with a source bind to this
  one. The design said "a time-boxed association"; that was not built,
  and this is the limit instead.
- **A scoped route, never the default one.** The route goes into table `100`
  with a source rule for the address DHCP gave, so the host's own default
  route is untouched. DHCP runs with `-sf /bin/true` and the lease is parsed
  by the implant, because dhclient's own script installs a default route —
  the one thing this rung may never do. An implant that stranded itself off
  the path it still has is the worst outcome available here.
- **And the implant's own sockets are bound to that address**, which is what
  makes the rule mean anything: `ip rule from <address>` matches only
  packets whose source *is* that address, and a locally-generated connection
  has no source until something binds it. Without the bind the rung
  installed a route nothing could ever select and reported that it had
  changed how the implant gets out. Every HTTP session the beacon builds,
  the hop an NTLM relay makes to its upstream proxy, **the SMB and QUIC
  legs' own sockets**, and every DNS query the beacon composes itself
  leave by the leased address — and they keep doing so after a leg
  delivers, because a leg delivering while the bind holds is the moment
  this rung is *working*. A rollback is what unbinds. A leg that cannot
  bind the lease **fails as that leg** rather than leaving by the tapped
  port quietly, so a lost lease reads as "SMB unreachable" and not as a
  rung that stopped meaning anything.

  Three things are **not** bound, and they are named rather than implied: a
  forward to `127.0.0.1`, because its peer is on this host and no source
  rule can match it; `wpad` name lookups during proxy discovery, which go
  through the system resolver and it takes no source address; and the
  gsocket carrier, because `gs-netcat` is a **child process** and a
  parent cannot bind its sockets — so `egress gsocket` while the radio
  holds a lease starts a relay that dials out of the tapped port. The
  verb says so in its answer.

Repeating the rung is the ordinary case — no verb tests its own result — so
`ip addr replace` and `ip route replace` are used rather than `add`, the
source rule is deleted before it is added, and **the previous attempt's DHCP
client is released before a new one starts**: `dhclient` overwrites a pid
file rather than refusing to run beside a live client, so without that each
repeat left a daemon renewing on the guest SSID with nothing on the device
naming it. Nothing flushes the interface: a management address an operator
keeps on the onboard radio is not this rung's to delete. **Which addresses
are this rung's is asked of the kernel**, not of the lease file: it adds each
source rule at its own priority — `ip rule add from <address> table 100 pref
29999` — and asks for them back by both, so a rule this rung did not add is
not in the answer. Table 100 alone was not enough and the first form of this
got it wrong twice: nothing reserves 100, it is the number every Linux
policy-routing document uses for its example, so an operator's own rule in it
was read as this rung's and deleted; and iproute2 prints the table's *name*
when the host has given it one, so on such a host the rung found none of its
own rules and left an address configured with its lease already released.
The lease file was tried as the *only* answer to that question twice, and is
wrong both ways: it holds the newest block, so a repeat that landed on a
different address left the first one behind, and reading every block misses
the third attempt of a deployment because `dhclient` keeps two. It is still
read **beside** the kernel, for the address a rule no longer points at: a
rollback whose `ip rule del` succeeded and whose `ip addr del` did not leaves
one, and the kernel's rule table cannot see it. `dhclient -r` keeps the
address and its mask in the release block it appends, which is what makes
that reading possible.

**And a `del` takes more than it names, so the kernel is told not to.**
Deleting a *primary* address removes every secondary in its subnet on
that device — measured, with `promote_secondaries` at its default of 0 —
so an operator holding their own address on the radio's network lost it
to this rung's `ip addr del`, under a sentence that says the rung
deletes exactly what it added. The flag is raised to 1 for the one
command and put back after it, through `/proc` because `sysctl -w`
cannot address a device name with a dot in it. With it raised, the
secondary is promoted and survives; measured both ways.

A failure at any step rolls back every step it took, and says so — including
the client, whose effect is a process and not a table entry. **The interface
is left down only if this rung brought it up.** One that was already up is
one the rung found, and a radio that is down answers a scan with nothing: the
scout would publish no SSID, the gate would decline this rung before the verb
that raises the interface could run, and the rung would be gone for the rest
of the deployment — including after rung 4 has burned the port, which is
exactly when it is the only thing left.

**And the beacon rolls this rung back when it stops.** What makes the rung
useful is a socket bind held in memory, which does not outlive the process;
the association, the lease, the client, the address and the scoped route do.
`raccoon-beacon.service` restarts always, so a restart used to leave an
implant associated to a guest network with nothing bound to it.

**And when it starts, for the process that never got to stop.** A
`SIGKILL` after `TimeoutStopSec`, an OOM kill or a power cut on a drop box
reaches no teardown at all, and the next process holds no bind — so it saw
nothing to undo and the radio stayed up for the rest of the deployment,
which is the detection signature this section spends a paragraph on. So
the beacon asks the kernel at startup instead of asking itself: a source
rule at this rung's own priority in its own table is residue, and it is
rolled back before the first cycle. There is **no check that nothing is
bound to it**, and there cannot be — a bind lives in a process's memory
and the process is gone. That is why exactly one process on the device
may run a beacon with this feature on, and why the duplicate-beacon
guard had to move out of a private `/tmp`: with two, each one's sweep
tears down the other's live rung.

What the sweep does **not** do: it leaves the interface up, because
nothing records whether the dead process raised it and downing an
operator's radio is worse; it refuses to act at all when the marked
address is on one device and this host's radio is another, and says so;
and it deletes no route by guesswork. That last one is the install's
ruling one process later — a default in this table may be an operator's,
worded exactly as this rung words its own — so what the sweep *does* put
back is what the install **recorded**: the route its own `ip route
replace` displaced is written beside the lease now, because the ledger
used to live in this process's memory and this process is what dies. A
measured consequence of it not being written down: an operator's
`default via 10.77.0.1 dev wlan0 table 100` stayed replaced by the guest
gateway after a SIGKILL, with their own rule still selecting it and
their traffic leaving by the guest SSID. Anything left in that table
beyond the ledger is named in the log and on the trail rather than
deleted.

That record holds **two** facts, and needs both: what the rung put in
the table, and what it took out. Without the first, a later process
cannot tell its own route from an operator's — measured, and the way it
went wrong is worth knowing before you read a table after an outage: a
killed process leaves its own default in table 100 whenever anything
else keeps the radio's addresses alive, the next process's install read
that as an operator's route, and a sweep after *that* installed an open
guest network's gateway as a default inside the operator's own policy
table and wrote a clean line on the trail.

It is **not** kept for ever, and it is written **after** the command it
records — an open network can make that command fail by handing an
off-subnet router, and the record would otherwise outlive a
displacement that never happened. It names a route, in the shape this
rung writes one, on a device that still exists; anything else is dropped
rather than handed to `ip route replace`. A replay the kernel refuses — or one the sweep
refuses to make, because the table has moved on — is retried at the next
two starts and then given up on, because a record that cannot come true
otherwise adds a `rolled: false` line to the trail at every start for
the life of the deployment, and the trail is what you read to decide
whether the box is clean. Giving up drops the *displacement* and keeps
what the rung installed.

Every branch of the sweep that *acts* replays it, including the one that
finds no address left to remove: that branch deletes the marks, so a
sweep that returned before the replay took the last chance to use the
record with it. The three branches that **refuse** to act — the
kernel could not be asked whether the rung was left up, a mark this
sweep cannot place, marks on more than one device — leave the record
alone and still say what is in the table, because a trail line reading
`route_left: ""` about a table nobody looked in is the same lie by
omission. A table that could not be read at all is `null` there, not
`""`.

And one thing the record **does** survive, which an earlier version of
this paragraph had backwards: switching `c2.way_out.enabled` off. The
state directory is then not read or written at all, so the file stays
and an operator's displaced route stays displaced — and turning the
block back on, later or on the next deployment, finds that record
waiting. That is safe now and was not: **both** replays — the
teardown's and the startup sweep's — put a route back only over the
route **this rung installed**, or over an empty table, so a default
somebody else has put there since is named rather than overwritten. A
table the kernel will not read is treated the same way; a table it says
does not exist at all is empty, which is the first deployment of every
box. Roll the rung back before you turn the block off, or accept
that the route comes back whenever the block does.

A custom `state_dir` is also outside what `uninstall.sh` removes, which
only knows `/opt/raccoon/state`. If you moved it, remove it by hand —
`way_out_borrow.json` is the file that can hold a third party's captured
password.

**What counts as "a route this rung would displace" is the kernel's
key, not the spelling.** Two things live in that key and are easy to
miss by reading `ip route show`: a route at a different `metric` or a
different `tos` is a *different* route and is left alone — measured,
both coexist with this rung's own and `ip route replace` does not touch
them. And a **typed** route shares the key exactly, while
`ip route show` prints it with the type first — so a reader looking for
`default` at the start of the line misses every one of the eight. What
each does to this rung's install, measured with one of them in table
100:

| in table 100 | `ip route add default via … table 100` beside it |
|---|---|
| `local default dev lo` | `File exists` — and `replace` **destroys it** |
| `blackhole`, `unreachable`, `prohibit`, `throw` | `File exists` — and `replace` destroys it |
| `broadcast`, `anycast`, `multicast` | `Nexthop has invalid gateway` — the install **fails** |

The two that matter are the two you are most likely to have. `local
default dev lo table 100` is the canonical TPROXY recipe, in every
transparent-proxy guide there is; a fail-closed `blackhole default` —
*"if the VPN is down, drop it"* — is the other. Both were silently
destroyed while the record said nothing had been displaced. They are
recorded and put back now, and `ip route replace table 100 blackhole
default` is how — **table first**, because `ip` parses left to right and
a multipath spec runs to the end of the line, so an appended table is a
syntax error for the one route shape this rung takes the trouble to
join from `ip route show`'s continuation lines.

A route held through an `ip nexthop` object goes back **by its id**:
`ip route show` prints the id *and* the hop it resolved to, and
`ip route replace` refuses those two together — so the printed spec is
not a spec `ip` takes, while `ip route replace table 100 default nhid 7`
restores the route verbatim, a group included, where it brings every leg
back. Measured. An earlier version of this read the first half and
dropped the record, which threw away a route one command could restore
under a trail line saying nothing could be done. (`nac_bypass` still
refuses `nhid` outright, and that stays: its teardown bounces the
bridge, which takes the nexthop object with it, so there the id names
nothing by the time the replay runs. This rung bounces nothing of the
operator's.)

The three types that **block** the install rather than dying to it are
declined before the climb where that can be known, instead of being
discovered by making it. The kernel resolves this rung's gateway *inside
table 100* and refuses only when the longest-prefix match for it is a
`broadcast`, `anycast` or `multicast` route — measured against thirteen
seeded tables, which is a narrower rule than "a route of that type is in
there":

| in table 100 | `ip route replace default via 10.9.0.1 dev d0 table 100` |
|---|---|
| `broadcast`/`anycast`/`multicast default` | **refused** — it is the only match |
| the same, plus `10.9.0.0/24 dev d0` | accepted — the connected route wins the lookup |
| `broadcast default tos 0x04` | accepted — a tos route cannot match a tos-0 lookup |
| `broadcast default … metric 50` | **refused** — a metric does not change the prefix |
| `broadcast 10.9.0.0/24` | **refused** — it covers the gateway |
| `broadcast 10.9.0.255`, `multicast 224.0.0.0/4`, `anycast 10.9.0.7` | accepted — they need not cover it |
| `blackhole`, `local`, `unreachable` | accepted — these are valid hops that drop traffic later |

This rung cannot know the gateway before it has a lease, so it declines
only the case that is **guaranteed** for every gateway: a typed default
at tos 0 with nothing else in the table, which every address resolves
to. Any other route there means some gateway would work, and the only
honest answer is to try. One shape therefore still costs an attempt it
did not need — a `broadcast` prefix covering the lease's gateway — and
that is the right direction to be wrong in, because the alternative is
worse than a wasted cycle: rung 4's gate reads rung 3's *arithmetic*,
not whether rung 3 was ever tried, so a decline that is wrong walks the
implant to the **irreversible** rung having never once tried the
reversible one that would have worked.

Without the refusal, a guaranteed-blocked table means every climb for
the life of the deployment associates with the open SSID and completes a
whole DHCP exchange under a cover hostname before finding out, which is
the loudest thing this implant does. It costs one `ip route show` to
know instead.

The kernel's own cleanup is **per device and per last address**, which
is worth knowing before reading a table after a teardown: a device left
with no IPv4 address loses every route through it, in every table; a
device left with any other address keeps them, whatever subnet that
address is in and whether the gateway is still reachable through it.
Measured both ways.

Both teardowns write a line on the trail, with whether they finished —
the startup one especially, because nobody watched the process that left
it behind. The cost when there is nothing to sweep is one `ip rule show`.

### 4. Take an identity — once per deployment

![Rung 4's six rules by chain and direction, and the reconciler that
asks the kernel every ten seconds whether they are still
there](figures/way_out_rung4.svg)

> **This rung has not been run on real hardware.** Everything below was
> measured — on real kernels, with real `ebtables`, `arptables`,
> `iproute2` and a real `isc-dhcp-server`, on real bridges with real
> `veth` pairs in network namespaces — but **not on a switch**. Three
> things decide whether this rung works in the field and none of them
> exists in a container:
>
> - a port running **802.1X** with a real supplicant on the other side
>   of the bridge, and whatever **port security** or sticky-MAC policy
>   that switch carries;
> - **DHCP snooping** with `verify mac-address`, which this page names
>   as the residual that drops this rung's own lease (the exchange
>   leaves under the host's MAC while the BOOTP `chaddr` field carries
>   the bridge's own — measured, and the server records the second);
> - a **real boot** of the shipped image, where
>   `raccoon-macspoof.service` randomises both member MACs before this
>   component starts.
>
> One claim on this page is marked as *not measured* for the same
> reason: that `disable_ipv6=1` stops the neighbour and multicast
> frames an enslaved member port sends under its own MAC. That the
> frames exist was measured; that the flag silences them is the
> kernel's documented behaviour and could not be staged here, because
> an enslaved port in the container emitted no IPv6 at all with the
> flag either way.
>
> Sixty-one hostile review rounds have each found at least one defect
> in this rung, and every one was an assumption about an environment
> rather than a mistake in the code. **Rungs 1 to 3 are the way out**;
> they have had no defect of that class in any round.
>
> Turn this one on when you can watch the port.
>
> **What *is* watched, on every commit:** `tools/way_out_lab.py` builds a
> bridge with two member ports, a router namespace with a real
> `isc-dhcp-server` and a host namespace that opens real TCP
> connections, and drives this component through discovery, the rules,
> the lease, the reconciler and the teardown against real `ebtables`,
> `arptables` and `iproute2`. Seven scenarios, and **each one is a defect
> this rung has actually had**: the host keeping its network; a real
> second boot, bridge re-created and member MACs re-randomised; a
> shutdown of a sequence that discovered nothing, with an operator's own
> rules in the chains; the outbound half of the identity deleted under
> the running rung; the bridge deleted and re-added as the watchdog does
> it; a DHCP client renewing onto another address; and a teardown that
> leaves an operator's rules standing. It runs in a container
> because `configure_network` replaces the default route. Two of those
> scenarios were written from findings made an hour earlier, and both
> fail on the code as it was before them — measured.

`egress identity` asks this host's **own main process** to start
`software/nac_bypass.py`, which forwards EAPOL so the downstream device stays
authenticated, learns its MAC and its IPv4 address from one frame of its own
traffic, and then originates this implant's traffic under that MAC. (Not the
gateway: see below. And not under the host's address either — the implant
takes a lease of its own.) The beacon and
that component run in different processes, so the request is one file under
the state directory and `software/main.py` polls it.

- **Once per deployment.** A leg delivering does not re-arm it, and a restart
  of the beacon does not either: the request file on the disk is the latch,
  not a flag in memory. Re-arming means a new deployment — or deleting
  `way_out_identity.json` from the state directory by hand, which is the only
  way back and is written here because nothing else says it.
- **And it survives a restart of the implant.** `software/main.py` stops its
  components on shutdown, which takes the six rewrite rules out — so a
  reboot, a config change or a `systemctl restart` used to release the
  identity while the latch kept the rung spent: all of the cost and none of
  the benefit. The request file records that
  the bypass was actually started, and the next run of that process restores
  it. Going back to this implant's own MAC is also the *louder* of the two
  states on a port with sticky MAC: a second address on a port that has seen
  one is what a NAC violation is.
- **Already spent when you enabled the bypass yourself.** With
  `nac_bypass.enabled: true` the identity was taken at boot, and the rung is
  not offered again.
- **Not offered at all without a fresh scout document**, because that is where
  the pre-spent fact lives. The safe answer to an unknown is not to make the
  one irreversible move.
- **The route and the mask come from DHCP, and nothing else on the wire
  is believed.** Learning the host's MAC is one thing; deciding which
  MAC is the *router* is another, and **seven** review rounds each
  found a way to get it wrong — a positional ARP read, a derived `/0`,
  a SYN-ACK taken for the host's own SYN, no test that the frame had
  left the segment, "a public address means it left" (false wherever
  public IPv4 is routed on the access VLAN), "the last address that MAC
  claimed" (which proxy ARP forges), and finally a pair of proofs:
  "two or more distinct destinations through one MAC" and "owns an
  address that is none of them". Both of those fall to an ordinary file
  server with an IP alias — Linux picks the *primary* address for its
  ARP, and a host talking to two of a server's service addresses gives
  two destinations through one MAC. Measured end to end on a real
  bridge, the file server became the gateway and `ping` through it was
  **100% packet loss**.

  The reason is structural, and it is why there is no eighth attempt: a
  capture of ARP and TCP cannot determine the host's **netmask**, so
  "off-segment" is undecidable from it. The DHCP server states the
  router in option 3 and the mask in option 1 — a statement by the
  network about itself, and the only one a device on a wire can get. If
  DHCP fails, `configure_network` answers False and the sequence tears
  itself down rather than installing a route it cannot justify.

  The host's own address is read from **the source address of its own
  IP packets**, which cannot be anything else. It used to come from
  ARP's `tell`, called "its own address by definition": Linux's default
  `arp_announce = 0` is documented as "use any local address,
  configured on any interface", and measured, a host put `192.168.50.5`
  from a `dummy0` in a `tell` while its address on this segment was
  `10.20.3.57`.
- **The authenticated host keeps its network, and for thirty commits it
  did not.** This rung used to put the host's MAC on the bridge. A
  Linux bridge delivers frames addressed to its *own* MAC up the local
  stack and never forwards them, so every unicast frame for the host
  was swallowed by the implant — measured with only that one change and
  every rule table empty: **0%** packet loss with the implant's own MAC
  on the bridge, **100%** with the host's, 0% again when it was put
  back, and the kernel saying `br0: received packet on d0 with own
  address as source address`. EAPOL is a group address and still
  crossed, so the host stayed *authenticated* and became unreachable:
  on an IP phone with a daisy-chained PC, a help-desk ticket within
  minutes, which is the loudest outcome the one irreversible rung has.

  Four rules plus a pair per address do the job without it. Outbound,
  two `ebtables -t nat POSTROUTING … snat --to-source <host MAC>`
  rewrite this implant's own frames, and two `arptables … mangle
  --mangle-mac-s <host MAC>` do the same for ARP — so the router learns
  **every** address this device holds at the host's MAC. Inbound, one
  `ebtables -t nat PREROUTING … dnat` pair per address the bridge
  holds, asked of the kernel (`ip -4 addr show dev <bridge>`) rather
  than assumed: one rule for IPv4 and one for ARP, both needed, because
  with only the IPv4 one the router's ARP reply went to the host and
  the ping was 100% loss.

  **Per address, after three shapes that were each wrong differently.**
  `-s <gateway_mac> -d <victim_mac>` took every frame the router sent
  the host. `--ip-dst <own lease>` took exactly one address: measured,
  the operator's own management address on `br0` went from 0% packet
  loss to **100%** the moment this rung fired, and the operator's
  packets for it were delivered to the authenticated workstation's NIC.
  `! --ip-dst <the host's address>` covered every address this device
  holds and broke the **host** instead — a host that took a second
  address of its own lost it both ways. A host's addresses are never
  the bridge's, so asking the kernel is the reading that cannot be
  wrong in either direction.

  **And a later process sweeps what it cannot name.** `/run` is tmpfs
  and the restore re-runs the sequence at every boot, so the next
  process does not know which addresses the bridge held when those
  rules went in. Measured over two boots with a one-address pool: the
  delete-before-add removed neither of the first boot's pair, the
  teardown reported nothing, and when the segment's DHCP recycled that
  address to the authenticated host the host lost the network in both
  directions.

  **The key is the host's MAC and the rule's shape, and the first
  attempt keyed it on the bridge's own MAC — which this image changes
  at every boot.** `raccoon-macspoof.service`, which both setup
  scripts install *and* `systemctl enable`, runs `macchanger -m
  <OUI>:$(openssl rand -hex 3)` on both member ports before
  `network-pre.target`. Measured over two boots: boot 1's four `dnat`
  rules **and** its two source rewrites all survived boot 2's
  delete-before-add, stood first in their chains — where they are the
  ones that win — and the implant's own lease and the operator's
  management address were both at 100% packet loss while the record
  said `active`. Control: deleting just those four rules restored 0%.

  The host's MAC is in every one of the six rules (the two source
  rewrites rewrite *to* it, the two inbound rules match on it, the two
  ARP manglings mangle *to* it), it is the identity this rung exists to
  borrow, and no boot of this device changes it. The shape is what
  keeps the key from being a blanket: an operator's own `dnat` to this
  bridge for a listener on it names neither, and measured against the
  shape it survives a sweep that the previous key deleted it with. A
  process that never climbed reads the identity **off the rules
  themselves** — a source rewrite on this bridge or its switch-facing
  port names the MAC this device borrowed — which is what lets the
  teardown of a fresh object, the one `main.py` holds on every
  shutdown, delete a previous one's rules at all.

  Measured end to end across two boots with a changing lease: the
  implant 0% packet loss, the operator's management address 0%, the
  host 0%, and the host's own second address 0% once that lease had
  moved on.

  **And none of that holds by itself, so something has to hold it.**
  Everything this rung buys lives in kernel state that other things
  change, and nothing looked again: this device's own boot
  re-randomises the bridge's MAC; `dhclient`'s daemon renews, and `-1`
  does not prevent that — measured, the client is still running with
  `ppid 1` and renewing; an address the bridge takes **after** the
  install has no inbound pair at all; and `watchdog.restart_bridge`
  deletes and re-adds the bridge, which takes the lease, the address
  and the default route with it. Four measured faults, one missing
  component.

  So the sequence's own thread holds the rung: every ten seconds it
  asks the **kernel** — which MAC the bridge wears, which addresses it
  holds, which of this rung's rules are in the chains, whether the
  default route is there — and makes them agree. A changed bridge MAC
  is swept and the rules re-keyed. A renewal onto another address moves
  the bridge's address with it, because squatting an address the server
  has freed is how the authenticated host loses it when the segment
  hands it over — measured: the host could not use its new address at
  all while this implant answered its ICMP and ARP. An address that
  appeared gets its pair; one that went takes its pair with it. An
  address or route the bridge lost is put back from the lease the
  client still holds, in one `ip addr replace` and with **no second
  DHCP transaction** — nothing new on the wire, and nothing that could
  block the timer for the ninety seconds a `dhclient` run may take. A
  lease this rung never got is not acquired there either: that is the
  one attempt the ladder priced.

  Nothing is remembered that can be asked. A reconciler trusting its
  own bookkeeping would be the same defect one level up, and asking
  makes it idempotent — a process that restarts into a
  half-configured device converges instead of accumulating.

  **And it repairs both halves, which cost one round to learn.** The
  first form put back only the inbound rules, and re-installed the four
  rewrite rules at exactly one place: the re-key, and only when the
  bridge's MAC had changed. So anything that flushed `ebtables -t nat
  POSTROUTING` or `arptables OUTPUT` left this implant originating
  under the **bridge's own** MAC — a second source address on the
  authenticated port, which is what a port-security violation is, and
  it takes the host down with the implant. Measured: the table flushed,
  nothing put back for the life of the device, the bridge's MAC in a
  capture at the router, and `intact` reading **true** because one
  total count could not tell which chain the rules were in — two spare
  inbound rules paid for two missing source rewrites.
  `software/setup/nac_bypass.sh`, which ships on the same image,
  flushes that table in both of its own paths. The count is per chain
  now, and a chain missing any of its four is emptied of this rung's
  rules and given all four back.

  **Deleting needs attribution; reporting needs only suspicion.** A
  process that never climbed has no `victim_mac` — `main.py` holds such
  an object on every shutdown — so the identity is read off the rules
  themselves. Read from one chain and acted on, that was a blanket:
  measured on a shutdown of a sequence that had discovered no host and
  installed nothing, which is this component's own documented common
  case, it took an **operator's** MAC from an operator's own rule and
  deleted all three of their rules, with the residue list empty and the
  journal asserting the MAC was this device's. So the sweep answers only
  on the whole fingerprint — both source rewrites, on the port and on
  the bridge, **and** both ARP manglings — because this rung installs
  all four in one call and removes all four in one call, so any proper
  subset is somebody else's. The residue report asks the weaker
  question and names every candidate it finds in any chain, because
  naming a MAC that turns out not to be this rung's costs a sentence
  and missing one costs the promise.

  **A reading that failed is not an answer.** `ip -4 -o addr show dev
  br0` exits non-zero for a device that is not there, and the empty
  list that was read from it is also what a bridge holding nothing
  answers — so the reconciler read "the bridge exists and has no
  address" from a kernel that had no bridge, and **deleted the inbound
  rules on that reading**, with a sentence saying the address had gone.
  `watchdog.restart_bridge` passes through exactly that state between
  its `ip link del` and its `ip link add`. Unknown is unknown now: that
  pass repairs nothing and says so.

  **And the default route is adopted before it is replaced**, which the
  three other `ip route replace default` in this component already did.
  This one is a timer, so without it one route would have been
  destroyed every ten seconds with no record of any of them.

  `status` reports that reading rather than a memory: the address this
  implant holds, which addresses are covered, which are **not**, how
  many of this rung's rules are in the chains, any chain that could not
  be read, how often the bridge's MAC has moved under them, when the
  kernel was last asked, what the last pass had to change — and
  `intact`, the whole question in one word. Before this, a bridge the
  watchdog had deleted left `phase: active` with a router there was no
  route to, and nothing in the implant observed it.

  So this rung no longer shares the host's IPv4 address, and the three
  `iptables -t nat … SNAT` rules that did are gone with it. It takes a
  lease of its own. What a defender sees is one MAC answering for two
  addresses — `arpwatch` territory rather than a port-security
  violation.

  **One MAC, and that took one more step.** Everything the bridge sends
  is rewritten, but a frame the kernel emits on an enslaved *member
  port* carries that port's own MAC and never traverses the bridge's
  netfilter hooks, so no rule here can reach it — measured, eight
  frames under a member port's own address after the switch-facing port
  was flapped: MLD reports, a neighbour solicitation, a router
  solicitation. Each port keeps its own `fe80::` while enslaved. So
  IPv6 is turned off on both ports for the life of the bypass, and the
  previous value is put back by the teardown; a value the teardown
  cannot restore is named, because an operator who finds IPv6 dead on a
  port needs to know why.

  **And the DHCP exchange carries two different MACs**, which is a
  named residual rather than something this rung can fix. The Ethernet
  source is the host's — the rewrite rule puts it there — while the
  BOOTP `chaddr` field is the bridge's own, because `dhclient` fills it
  from the interface and the bridge no longer wears the host's address.
  Measured: the server's log and lease database record the bridge's
  MAC, which is the one the switch never sees on that port. Where
  `ip dhcp snooping verify mac-address` is on — it is the default
  wherever DHCP snooping is configured — that mismatch drops the
  exchange, so this rung gets no lease and tears itself down. That is
  the **safe** direction, and it is why the rewrite is not lifted for
  DHCP: sending the exchange under the bridge's own MAC would put a
  second MAC on an 802.1X port, and a port-security violation takes the
  authenticated host's network down with this implant's.
- **A sequence that misses its four-minute deadline is stopped, not left
  running.** It is a thread inside a bounded capture at that point, and a
  device slow enough to miss the deadline reaches the rewrite rules
  afterwards — which would take the identity while the one durable record
  of that irreversible move says it was not taken, with the one-shot spent
  and the restore disarmed. **And a refusal is read everywhere it can
  still be free**: at three points of the sequence, the last of them
  immediately before the bridge takes the host's address and one more
  before the bridge is given that host's address and route. So the
  deadline stops it, and tears down only what is in the tables *now*:
  a sequence that refused already put itself back, and the bridge is
  left alone rather than taken down and re-addressed under a host that
  is still using it.
- **A request that could not be written is reported as the failure it
  is.** A read-only `/opt` or a full disk means `software/main.py` will
  never see the request, so the verb answers with that and the trail
  records it — the rung is still spent for this beacon's life, because
  this process is then the only thing that knows it tried.
- **The teardown gives back the address as well as the MAC.** Taking the
  identity is two moves: six rules make this device send under the host's
  MAC, and then DHCP gives the bridge an address and a route of its own to
  use them with. A teardown that undid
  only the first left this implant answering ARP for an authenticated
  workstation's address under a second MAC, which is this page's own
  definition of a NAC violation; `ip link set <bridge> down` does not
  drop an IPv4 address. So the teardown deletes what it added by name,
  releases the lease it took, and does **not** flush the bridge — a
  flush takes an operator's own address with it, which is why neither
  client here runs `dhclient`'s own script. **Every step's answer is
  read, and most of them not from an exit status.** Three are read from
  the command's own: the lease, the `bridge-nf` setting, and each
  `disable_ipv6` the sequence turned off. The address and each default
  route are read back **from the kernel's own tables**, because an exit
  status is a statement about a command and what is in the table is a
  question for the table: `ip addr del` answers exit 2 with "Address
  not found" for an address that is already gone, and
  `watchdog.restart_bridge` deletes and re-adds the bridge, which takes
  every address with it — so the record said `failed` for ever about an
  address that was not there. Measured.

  The rule deletes — four by name and the inbound pairs by sweep —
  cannot be read either, because `ebtables`, `iptables` and `arptables`
  all answer a `-D` with exit 1 and the same sentence, "Bad rule (does
  a matching rule exist in that chain?)", whether the rule was absent
  or could not be removed; measured. An absent rule is the ordinary
  case on a repeat stop, so a refusal read as residue would report a
  failure every second time. The three chains are read instead and
  asked the question that matters: **does anything still in them name
  the host's MAC?** One marker for all three, because every one of the
  six rules names it — the two source rewrites rewrite *to* it, the two
  inbound rules match on it, and the two ARP manglings mangle *to* it.
  That chain used to be read for this process's own lease instead,
  which a later process does not know, so it was never read at all and
  two rules outlived every record of them. A step the kernel refuses
  leaves its own record set, so a later stop on the same object can try
  again; the log names what is still on the bridge; `status` reports
  the phase as `failed`; and rung 4's answer and the trail say the
  teardown *failed* rather than that it finished. This used to be one
  unconditional "original MAC restored, bridge transparent" over a
  bridge still wearing the host's MAC and its address — measured, and
  then measured again one round later with the exit status read for
  four of the seven and the answer still saying `torn-down`.

  The residues it cannot be precise about: the nine `OUTPUT … -j DROP`
  rules come off by spec, so a teardown that installed none of them
  removes the first rule matching each spec whoever added it (an
  in-memory ledger would be worse — a fresh process after a restart
  would then leave this implant's own egress dropped for good, and
  `iptables` cannot say who added a rule); a lease release that does
  not reach the server leaves the lease held until it expires; and
  "a later stop can try again" is true of the object and not of the
  system — a restart builds a new one and the ledger is gone, so what
  the log said is all that is left. **Nor does it flush a
  table.** It used to run `ebtables -t nat -F` and `iptables -t nat -F`,
  which take every NAT rule on the device — an operator's `MASQUERADE`
  for their own uplink, a `DNAT` for a listener — on a device where
  nothing reserves those tables, with no record of what was flushed and
  nothing here able to put one back, while the answer said the sequence
  had been restored. It names its own six rules and deletes those, which
  is the ruling the displaced-route ledger makes about the main table's
  default. **And it puts back the default route it displaced**:
  `configure_network`'s `ip route replace default` deletes the one that
  was there, silently, so the sequence records it first. The reading is
  **every table and both families, unfiltered by device** — a
  `dev`-filtered query does not print `dev`, which is a spec `ip route
  replace` refuses, and a policy table through the bridge matters as
  much as the main one. The status words `ip` prints and `replace` will
  not take — `linkdown` on a carrier-down bridge, and `expires NNNsec`
  on every route with a lifetime — are taken out, and an expiring route
  keeps the seconds it had left. **A route the teardown cannot put back
  is named in the log, with what the kernel answered**: one carried by
  an `ip nexthop` object is such a route, because the printed spec is
  not a spec `ip` takes.

  **This rung no longer bounces the bridge**, and that whole family of
  collateral went with the bounce: `ip link set <bridge> down` deletes
  every route whose device is the bridge and drops its global IPv6
  addresses, so a device managed over `br0` lost a static address or a
  static route at the first rung-4 attempt — including the attempts
  that were *refused*, and again at every boot. The bounce existed to
  change the bridge's MAC, and the bridge keeps its own MAC now.
  `watchdog.restart_bridge` still deletes and re-adds the bridge on a
  failed health check; that hazard is its own and is not this rung's to
  guard.
- **It can turn the port off.** Sticky MAC, port security or a NAC violation
  ends this implant's connectivity **for good**.

---

## Two processes, one directory

![The scout and the beacon as separate processes meeting over files in
one 0700 state directory, with the implant's main process polling the
rung-4 request](figures/way_out_stages.svg)

## The arithmetic you cannot invert

Every rung is priced with the expected-value check the team server's gate
uses:

```
points(hours dark) × P(success)  >  risk coefficient × P(detect)
```

`points` is the value of what the move unlocks, and that value is not
constant: a channel back in the first hour is worth a check-in, and a channel
back after a week is the difference between an operation and a dead device in
a rack. So it **grows with time dark**, from the beacon's own stuck-cycle
count and not from a clock an implant with no channel cannot trust: `20` to
start, `5` per whole hour, capped at `100`.

`P(detect)` **moves with the evidence**. `dot1x_seen` raises the identity
rung's by `0.15`, because a port that authenticates is a port somebody
configured and therefore watches. `portal_answered` lowers the borrow rung's
by `0.10`, because a network that redirects every browser sees credential
prompts answered all day.

With the shipped numbers — risk coefficient `33`, threshold `0` — that is:

| Rung | P(success) | P(detect) | Allowed from |
|---|---|---|---|
| borrow | 0.5 | 0.35 | **1 hour** dark — or **0 hours** with `portal_answered` |
| radio | 0.4 | 0.5 | **5 hours** dark |
| identity | 0.5 | 0.8 | **7 hours** dark — **9 hours** with `dot1x_seen` |

Those hours are not typed into this page twice: a test computes them from the
implant's own code and fails if the page and the code disagree.

Every number in that block is floored or bounded so that none of them can
make the gate meaningless: `points_per_hour` below 1 would close it for
ever — including for the three verbs that worked before this existed — and
`risk_coefficient: 1` or a very negative `ev_threshold` would open the
irreversible rung on the first cycle the decider may act. The two modifiers
are checked for **direction** as well as range: `dot1x_detect` may only
raise and `portal_detect` may only lower, because one legal sign put rung 4
two hours ahead of rung 3.

**And the order is enforced, not merely arranged.** A louder rung is
refused until every quieter rung has crossed on the table's own priors —
so neither a configured number nor a model's estimate can offer you rung 4
before rung 3's *crossing*. It is about the arithmetic and not about the
hardware: on a floor with no open SSID the radio rung declines every cycle
while rung 4 still crosses at hour 7, because a rung that has crossed and
has nothing to work on costs no attempt and blocks nothing. That rule is
here because the arithmetic alone did not keep the promise: see the clamp
below.

`points` is floored by the **cycle count** as well as by the clock: a cycle
is worth at most one step of the curve, whatever `beacon_interval_seconds`
says. Without that, a long interval made two stuck cycles read as two days
dark and handed the irreversible rung the first cycle the decider may act —
so the ladder needs elapsed time *and* repeated failure, and you cannot buy
a loud rescue with a number in a file.

**Switching this on costs the borrow rung its first hour.** With
`c2.way_out` off, the three verbs the decider has always had fire on the
first cycle the decider may act. With it on they are priced like everything
else, so the first attempt waits for the curve — one hour dark, **twelve
cycles** at the shipped 300-second interval. A portal the host got past buys
that hour back. It is the same shape as the decider's own one-cycle cost,
and it is the price of the ladder.

**Both paths go through it, and a refusal is not the end of the cycle.**
Your policy's choice and the model's recommendation are both proposals; the
arithmetic decides whether each may be taken, and when it refuses one the
**next** candidate of that cycle is tried — the model's answer first, then
your rules in your own order. So a policy whose first matching rule is loud
does not silence the quiet rules below it, and a model that keeps naming
`identity` falls back to your policy rather than taking the cycle with it. A
refused rung costs no budget, and every refusal is logged with its numbers.

**And neither does a move this host has nothing for.** A refusal the build
or the situation *guarantees* is declined before the attempt rather than
discovered by making it: no carrier in the build or one whose binary
latched the leg off, a borrow file with nothing borrowable in it, no open
SSID in range, a rung 4 already asked. Each would otherwise have cost an
attempt — three of them end a `budget: 3` window — and the carrier latch
behind the decider does not fire on a cycle the decider says it acted on.

A recommendation may also carry an **argument** — which SSID, which
account, which discovered proxy — and it is passed to the verb; one with
whitespace in it is dropped, because the task string is split on whitespace
and a model wrote that string. **The argument is part of what is checked**:
an SSID the scout saw closed, an account it never captured or a proxy that
is not on the discovered list is a refusal this beacon can read off the
files it is already holding, so it declines instead of spending an attempt
to find out.

A model may propose its own `P(success)`. It is clamped to ±0.2 of the
built-in prior, and it can move a crossing earlier within that latitude —
that is what it is for. What it cannot do is **reorder the ladder**: a rung
is refused until every quieter rung has crossed on the table's own priors,
whatever the model says about the one it named, so the clamp bounds the
probability and this bounds the order. Without that rule an estimate of
0.99 on `identity` moved rung 4 from hour 7 to hour 4 while rung 3 stayed
at hour 5 — the irreversible move offered before the implant had ever been
allowed to try its own radio. A decision that passed *only* because of the
override is marked as such in the trail, and a refusal names the quieter
rung that is still holding it back.

**With `model.enabled` off, an estimate in a document is dropped and the
recommendation is kept.** The reader checks your coefficient and threshold
against the ladder, and it widens that check by the clamp's own latitude
only when this build's model is on — so a configuration accepted with the
model off was accepted on the promise that no estimate could arrive. The
scout is a second process reading the same file at its own start time, and
restarting the beacon does not restart it, so the beacon decides what it
may honour from its own block rather than from the other unit's.

## The block you write

```yaml
c2:
  way_out:
    enabled: false
    # The beacon and the scout meet here; the table further down says
    # which seven files this puts on the disk. NOT under /tmp:
    # both implant units set PrivateTmp=true, so each process would get its
    # own and the handoff would silently never happen. The reader refuses a
    # /tmp path by name.
    state_dir: "/opt/raccoon/state"
    # A scout document older than this is ignored, so a dead scout degrades
    # to the five lines of evidence the decider already had.
    document_max_age_seconds: 900
    points_per_hour: 5
    points_max: 100
    risk_coefficient: 33
    ev_threshold: 0
    dot1x_detect: 0.15
    portal_detect: -0.10
    model:
      enabled: false
      endpoint: "http://127.0.0.1:11434"
      name: ""
      timeout_seconds: 120
```

It ships **off**, and it is validated whether it is on or not, so a typo
surfaces now rather than on the stuck cycle it would have fired. A rule in
`c2.egress_decider` that names `dot1x_seen` or `portal_answered` on a build
where this block is off is a rule that can never match: the beacon says so in
its log and keeps your numbering rather than dropping the rule.

## The model half, and why it ships off

With `model.enabled: true` the scout asks a model on **loopback only** one
question — here is the evidence, here are the moves, which one — validates the
answer against the verbs the implant actually has, and publishes it. The
beacon never calls the model and never waits for it: it reads a file, and
ignores a stale one. So a model too slow for this hardware degrades to your
policy rather than blocking the rescue.

**It ships off, and that is not timidity.** What inference costs on a Pi
powered over PoE — watts, seconds, thermal headroom — **is not measured
anywhere in this repository and cannot be: there is no device.** The first
operator to switch it on is the first measurement, and it should be a
deployment that can be power-cycled.

What *was* measured, in an arm64 container with `--cpus 4 --memory 4g`, is in
the design's *Measurements* section. In short: the scout's capture path costs
about **122 µs** of CPU per packet at a real tap's cardinality — ~94 µs of it
building a scapy object out of libpcap's bytes, before the parser runs at all,
and ~28 µs in the parser — the handoff about
**1 ms** per write-and-read round — an `fsync`, so that number is the bench's
storage as much as the code, and it moved between 0.7 and 1.3 ms across runs
— the arithmetic about **4 µs** per decision, and a real `qwen2.5:0.5b`
answered in **0.49–3.34 seconds**. The validator took **eleven of twelve**
answers in the run recorded there, and **nine of twelve** in an earlier one;
both numbers are kept, because the refusal is the point: it costs one log
line and a policy decision, not a rescue. The model also named `identity` —
the irreversible rung — on hour-old evidence, and the arithmetic refused it.
**Every second there is an optimistic bound, not a result** — a container is
not a Cortex-A72 under a 13 W budget — and watts and thermals are named as
not measurable rather than assumed away.

## What you learn, and when

Nothing while the implant is dark; that is unchanged and deliberate. Each
attempt is one line in the beacon's log, as the decider's already are, and
the beacon keeps a **trail**: one line per attempt with the evidence that
drove it, the rung, the verb and its argument, the gate's numbers, the
verb's own answer, and whether your policy or the model chose. It is written at the moment the
attempt is made and it outlives the stuck window, which is what makes a
burned implant a lesson instead of a mystery. (The scout kept it at first,
copying lines on its own clock — which lost every attempt made in a window's
last interval, and on a recovered implant that is the attempt that worked.)

```
cat /opt/raccoon/logs/beacon.log            # the attempts, and every refusal
cat /opt/raccoon/logs/raccoon.log           # rung 4's side, from main.py
cat /opt/raccoon/state/way_out_trail.jsonl
```

**`raccoon.log` on a shipped install**, and `beacon.log` only when the
standalone unit is the one running the beacon. `install.sh` enables
`raccoon-beacon.service` as well, and exactly one of the two processes
may run a beacon — but which one wins is not a toss-up:
`raccoon-beacon.service` waits 30 seconds before it starts and
`raccoon-implant.service` does not, so the implant unit takes the guard
every boot and its embedded beacon is the one making the attempts.
`main.py` attaches its handler to the *root* logger, so they land in
`raccoon.log` beside rung 4's poller, and `beacon.log` holds one line
saying the guard was held. Read both anyway: the order is a
consequence of two unit files, not a promise. (The skip itself was
broken until two reviews measured it. The guard is a pid file; it lived
in `/tmp`, and both units set `PrivateTmp=true`, so each saw its own
empty `/tmp`. Moving it to `/run` was not enough either: only the
standalone beacon ever *wrote* it, `main.py` merely read it, and
`raccoon-beacon.service` carries `ExecStartPre=/bin/sleep 30` while the
implant unit has no delay — so on every boot `main.py` asked first, was
told "no beacon", started one and left no trace. Two beacons ran, each
one's startup sweep tearing down the other's live radio rung and both
writing one window's `spent`. Now taking the guard **is** the check:
one `flock` on `/run/raccoon-beacon.pid` whose answer is read, never
stolen from a live holder, and released by the kernel when the holder
dies however it dies. Not `O_EXCL`, which is what this paragraph used to
claim and is the mechanism that *failed*: `O_EXCL` alone left `main.py`
reading a guard it never took, and `O_EXCL` plus "unlink it if the pid
is dead" is a race — measured with real processes against a stale file,
two winners in 74% of 400 rounds with two starters and 98% with three.
The file is left in place and empty when the holder exits, because the
lock arbitrates and the file does not: do not expect deleting it to free
anything.)

Every one of those names also has a **dotted** form,
`.way_out_borrow.json.AbCdEf` and its siblings: each writer goes to a
scratch file beside the target and renames it, and it cleans up after
itself on an error but not after a `SIGKILL` or a power cut, which is
how a drop box usually stops. So a killed publish leaves the whole file
— the borrow file included, password and all — under a name a `ls` does
not show and `way_out_*` does not match. `uninstall.sh` removes them,
`handoff.remove` and the beacon's own remover sweep them, and if you are
pulling a device by hand take `/opt/raccoon/state/.way_out_*` as well.

The trail holds no password: a line names the verb, its argument, the rung,
the gate's numbers, and **the verb's own answer** — `outcome`, which both
of this page's lists used to leave out while every attempt wrote one. That
answer is the place untrusted text can reach the trail, so the two verbs
that read a document a third party's traffic shaped print shapes and
counts rather than contents: `egress portal`'s refusal names the field
names it knows and counts the rest, and `egress credential`'s success
names the proxy and the kind and **not the account**. One
`Proxy-Authorization` header off the wire used to give a
40,185-character trail line with the account name in it, which nothing
removes. The one file that *does* hold one — a proxy
credential the scout took off the wire — is `way_out_borrow.json`, and **the
scout is the only thing that deletes it**: it does so when the window
closes, so in the ordinary case a captured password does not outlive the
outage it was captured for. A scout that is killed, OOM-killed or whose
unit gave up leaves that file on the disk until somebody reimages the
device, and the beacon's own guard against replaying it — a capture older
than the open window — is written precisely because that happens. If you
pull a device for any reason, that file is the one to look for.

**What this puts on the implant's disk**, under `state_dir`, 0600 in a 0700
directory — seven files, and not the "two" an earlier draft of this page
claimed or the "six" it said in the commit that added the seventh, because
the forensic footprint of a device built to look like an IP phone is the one
number that has to be right:

| File | Written by | What it is |
|---|---|---|
| `way_out_state.json` | the beacon | the open stuck window: how long, on what evidence, and how much of the budget it has spent; removed when a leg delivers |
| `way_out_scout.json` | the scout | the handoff: the tap's reading, and a recommendation if the model is on; removed when the window closes |
| `way_out_borrow.json` | the scout | the credentials and the portal request — the only one that can carry a secret, and removed when the window closes |
| `way_out_trail.jsonl` | the beacon | the trail, append-only, which outlives the window |
| `way_out_identity.json` | the beacon | rung 4's request, and what came of it |
| `way_out_radio.lease` | `dhclient` | rung 3's lease, which a later rollback reads for the prefix of an address the kernel has no rule for |
| `way_out_radio.route` | the beacon | what rung 3's own `ip route replace` put in table 100 and what it displaced there, so that a *later* process can tell its own route from an operator's and put theirs back: the in-memory record died with the process that took it. Removed when the route is restored, or when the rung's own route is confirmed out of the table with nothing left to put back. **Kept** when the kernel refuses the delete, when the table has moved on, or when it cannot be read — and after three starts that could not put the route back, the displacement is given up on while *what this rung installed* stays on record, because that is the half which stops a later attempt reading its own leftover route as an operator's |

**And what it leaves outside that directory**, which the list above does
not cover and a reader pulling a device needs:

- `/run/raccoon-nac.pid` and `/run/raccoon-nac.leases`, rung 4's own DHCP
  client files, and `/run/raccoon-radio.pid`, rung 3's. `/run` is tmpfs
  on the images this ships on, so none of them survives a boot — which
  is the point: `dhclient -r` signals whatever pid its file names, with
  no check of any kind, and a beacon that is SIGKILLed or loses power
  leaves that file behind. After the next boot the number belongs to
  something else. The default lease file would also have been mode 0644
  under `/var/lib/dhcp`, naming the address this implant took as the
  host, its gateway and its resolver.
- The bridge's `group_fwd_mask` (`0x0` to `0x8`) and one `ebtables`
  FORWARD ACCEPT rule for the EAPOL group address, both of which rung 4
  needs and **keeps**: the teardown re-applies the rule deliberately, so
  that a host whose 802.1X exchange is in flight is not cut off by the
  teardown. A build that never enabled `nac_bypass` has them after one
  rung-4 attempt, refused or not.

**`/etc/resolv.conf` is not on that list**, and it was: both of this
feature's DHCP clients run with `-sf /bin/true`, so `dhclient`'s own
script never runs — which is also what stops it answering a *release*
with `ip -4 addr flush`, the one command that would take an operator's
own management address off the bridge with nothing able to put it back.
**And neither client announces this device's name.** Debian's
`/etc/dhcp/dhclient.conf` carries `send host-name = gethostname();`, so
every exchange put the implant's hostname in DHCP option 12 — measured
against a real server with its own `/etc/hosts` emptied: `client provides
name: SEP001BD5A1B2C3`, the cover name out of `configs/raccoon.yaml`, in
the server's log and its lease database. On a guest WLAN that is an IP
phone's name on a wireless network under a MAC whose digits do not match
it; on the tapped network it is a second name for the host's own MAC.
Both clients run with `-cf /dev/null`, and the lease still carries the
address, the mask and the router — which is all either reader wants.
Each client has its own pid and lease file for the same family of
reason: they shared dhclient's defaults, and a release ends whatever the
pid file names, so rung 4's teardown used to end rung 3's client and
leave its own.

The directory's mode is enforced on every write, not only when it is
created, and a symlink in place of any of these is refused rather than
written through. **And the mode was never the guard it reads like**:
`chmod` is not `chown`, so a directory an unprivileged process created
first stays theirs — 0700 then hands *them* exclusive owner-rwx while
root keeps access by being root. Measured: after the beacon had
tightened the mode, uid 1000 could still replace `way_out_borrow.json`,
and the next check-in went out through a proxy of their choosing with a
`Proxy-Authorization` they wrote, followed by one arbitrary POST to any
host they named. So a directory this process does not own is **refused**,
not tightened, and every one of these seven files is read only where this
euid owns it and nobody else can write it — the test rung 4's request
has always had, now on all of them. On the shipped `state_dir`, under a
root-owned `/opt/raccoon`, no unprivileged process can win that race in
the first place; an operator who moves `state_dir` is the case this
closes. A *root* attacker on the implant host owns the device and
nothing here changes that.

**Where rung 2 may send what it borrowed** is checked on both sides of
the handoff, and used to be checked only on the scout's — the process
that does not send it. One rule, applied to a borrowed proxy's address
and to a captive portal's host alike: a private address, or a name. A
name is this design's documented residual risk — an implant that cannot
resolve one cannot check where it points, and refusing every name would
lose the rung in the enterprise case it exists for — and everything
else is refused:

- **loopback**, by number *and* by name (`localhost`,
  `localhost.localdomain`, `ip6-localhost`): that is this device's own
  space, and the one listener this design restricts to it is the
  model's. The numeric refusal landed a round before the name did.
- **every other spelling of an address**: `134744072`, `0x08080808` and
  `8.8` all reach `getaddrinfo` as public hosts, and each was read as
  "a name" until a review measured it.
- **a host carrying a character a host cannot carry.** This is a
  whitelist — `a-z`, `0-9`, `-`, `.`, `_`, and a port — because every
  round of blacklisting here missed one: an authority ends at `?` and
  `#` as well as at `/`, so a redirect to `http://8.8.8.8?x=/y` left
  `8.8.8.8?x=` for the guard to read, which is not a dotted quad, so
  "a name", so allowed — while the POST went to 8.8.8.8. Measured.
- **userinfo**, refused rather than parsed: `10.0.0.1@8.8.8.8` has a
  host of 8.8.8.8 and was read as 10.0.0.1. No portal redirect carries
  a userinfo and no proxy is named with one, so its presence is the
  answer.

The beacon reads a portal URL's host with `urlsplit`, which is the
reader urllib itself uses, so the string that is judged is the string
the request goes to.

## What a session actually looks like

[`docs/figures/way_out_session.txt`](figures/way_out_session.txt) is a
**recording**, not a derivation: one real climb and one real teardown on
a real kernel, with that run's own addresses and timings — the journal
from EAPOL forwarding to the lease, the `status` an operator reads once
the rung is up, and the teardown with what it could and could not undo.
`tools/capture_way_out.py` re-records it.

Two things about it are worth saying out loud. **Its values cannot be
pinned** — no two runs produce the same text — so what a test holds is
its *shape*: the keys `status` answers with are compared against the
live property, and a field added to `status` makes the recording stale
and that test red. And **one field reads differently there than on a
device**: `phase` stops at `spoofed`, because the capture drives the
three phases directly. `active` is set afterwards by the sequence
itself, once the bridge has an address and a route to use the rules
with — last on purpose, so that the one durable record of this move
cannot claim it worked over a bridge that cannot reach anything.

**What is not recorded**, and is not invented either: the trail and the
scout's document. Both come from the *other* process — the beacon
walking the ladder with a scout publishing beside it — and capturing
them truthfully needs that rig rather than this one. Their contents are
described above.

## Taking rung 4 to a switch

Everything this page says about rung 4 was measured on a real kernel and
**none of it on a switch**. Three things decide whether it works in the
field and no container can ask them. This is the protocol for the thirty
minutes that answer it, written out so the thirty minutes are not spent
improvising — and so that whoever runs it knows in advance what each
outcome means, including the ones that say stop.

**What you need.** A managed switch with 802.1X and whatever port
security or sticky-MAC policy the target environment runs; a laptop as
the supplicant, authenticating normally; the drop box inline between
them; and a second path to the drop box that does *not* go through that
port — a serial console or its management address on another segment —
because the whole point of the exercise is that the port may go away.

**Before you arm it.** With the implant running and rung 4 still off,
record four things, because every judgement below is a comparison
against them: the switch's MAC address table for that port; the
laptop's own connectivity (a ping to its default gateway, left
running); `nac_bypass`'s `status`, which should read `phase: idle`; and
whether the segment runs DHCP snooping, which is one `show ip dhcp
snooping` away and decides which of two outcomes you are expecting.

**Arming it.** Set `c2.way_out.enabled: true` and let the ladder reach
rung 4 on its own — eleven hours dark on the shipped values — or, for a
test, write the request file by hand the way the beacon would. Watch
the journal: the sequence forwards EAPOL, waits ten seconds, captures
one of the host's own SYNs for its MAC and address, installs six rules,
and asks DHCP for a lease of its own. It should reach `phase: active`
inside 130 seconds, and `main.py` gives up at 240.

**What to watch, and what each answer means:**

| What you see | What it means | What to do |
| --- | --- | --- |
| Port up, laptop's ping unbroken, a lease on the bridge, `status` `intact: true` | The rung works as measured. The switch sees one MAC for two addresses. | Leave it up for an hour and read `status` again: `drift` names anything the reconciler had to repair, and `rekeyed` counts MAC changes under the rules. |
| Port up, laptop fine, **no lease**, the sequence tears itself down | DHCP snooping dropped the exchange over the `chaddr` mismatch this page names as a residual. **This is the safe failure** and the one the design chose. | Confirm with the server's log, then record that this environment refuses the rung. Nothing to repair. |
| Port **err-disabled** or the laptop loses its network | A premise is wrong: the port saw something other than one MAC. | **Abort.** Clear the port, `systemctl stop raccoon-implant`, and capture `ebtables -t nat -L` and `arptables -S` before anything is cleaned up — that listing is the finding. |
| `status` `intact: false` with `uncovered` non-empty | An address on the bridge has no inbound rule and its traffic is going to the laptop's NIC. | Read `drift`: if the reconciler could not add a pair, the chain or its tool refused. Capture both and stop. |
| `arpwatch` or the switch logging a MAC move | Expected, and the price this rung is priced at. | Record it. It is not a failure, it is the detection probability the arithmetic charges 0.8 for. |

**The question the container could not ask.** This page marks one claim
as *not measured*: that turning `disable_ipv6` off on the two member
ports stops the neighbour-discovery and multicast frames an enslaved
port otherwise sends under its **own** MAC. An enslaved port in a
container emitted no IPv6 at all with the flag either way, so the
before-and-after could not be staged. A switch answers it in one line:
if the MAC address table for that port ever holds more than the host's
address while the rung is active, those frames are getting out and the
claim is false. Look there.

**Afterwards.** `systemctl stop raccoon-implant` runs the teardown:
six rules out, the lease released, the displaced default route back,
and `_teardown_left` empty. Check the chains are clear and that any
rule an administrator had of their own is still there — that is the
promise the sweep's fingerprint exists to keep, and it is worth
confirming once against a real configuration rather than only against
the lab's.

## See also

- [`docs/EGRESS_DECIDER.md`](EGRESS_DECIDER.md) — the policy this widens, and
  the three verbs it started with.
- [`docs/LISTENERS.md`](LISTENERS.md#the-fifth-transport-gsocket-over-the-gsrn)
  — the gsocket carrier the `gsocket` verb brings up.
- [The design](superpowers/specs/2026-11-27-implant-way-out-design.md) — the
  rungs, the arithmetic, the measurements, and the objection to a model on
  this device that the human overrode knowingly.
