#!/usr/bin/env python3
"""Drive rung 4 against a real kernel, and assert what was measured.

    python3 tools/way_out_lab.py                  every scenario
    python3 tools/way_out_lab.py flushed          one of them
    python3 tools/way_out_lab.py --list           what there is
    python3 tools/way_out_lab.py --in-place       no container (see below)

**This exists because every Critical this rung has produced was found by
hand.** Eleven consecutive review rounds each found one, always in the
code written in the round before, and every one of them was an
assumption about a *kernel* rather than a mistake a unit test could see:
rules keyed on an address the next process does not know; the host's MAC
on the bridge taking the authenticated host off the network; rules keyed
on a bridge MAC this project's own image re-randomises at every boot; a
teardown deleting an operator's rules; a reconciler that repaired half of
what it had installed. Each was measured in half an hour with `veth`
pairs, three namespaces and a real DHCP server -- and then nothing kept
measuring it.

So each scenario below *is* one of those findings, run against real
`ebtables`, `arptables`, `iproute2` and `isc-dhcp-server`:

  * `happy`     -- the host keeps its network, the implant gets one, the
                   operator's management address keeps answering, and the
                   switch sees one MAC for every address.
  * `reboot`    -- a second boot with both member MACs re-randomised, as
                   `raccoon-macspoof.service` does: no rule accumulates
                   and nothing loses its path.
  * `no-host`   -- a shutdown of a sequence that discovered nothing, with
                   an operator's own rules in the chains: they survive.
  * `flushed`   -- the outbound half of the identity deleted under the
                   running rung: the reconciler puts it back, and the
                   frames leave under the host's MAC again.
  * `bounced`   -- the bridge deleted and re-added, which is what
                   `watchdog.restart_bridge` does: nothing is deleted on
                   a reading of a kernel that has no bridge, and the
                   address and route come back.
  * `renewed`   -- the DHCP client renews onto another address: the
                   bridge follows it and stops squatting the one the
                   server has freed.
  * `silent`    -- the window in which this implant's own output is
                   dropped closes again, so it can reach its own router.
  * `ipv6`      -- IPv6 goes off on both member ports while the rung is
                   up and comes back afterwards.
  * `restored`  -- a default route this rung displaced is put back by
                   the teardown.
  * `teardown`  -- all six rules out, an operator's left alone, nothing
                   claimed that was not undone, and the host unharmed.

**In a container, and not on this machine.** `configure_network` runs
`ip route replace default`, which would take this host's own default
route -- on a CI runner that is the connection the job is reported over.
So the driver re-executes itself inside `docker run --privileged` and the
rung rewrites that container's network instead. `--in-place` skips that
and is what the container itself runs; running it by hand on a machine
you care about is the mistake this paragraph exists to prevent.

Exits 2 for "I could not run here" -- no Docker, no root, no kernel
support -- and 1 for "it failed", which is `tools/e2e_lab.py`'s
convention and the reason a red run can be read without opening it.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BR = "wobr0"
UP = "woup0"            # switch-facing member port
DN = "wodn0"            # host-facing member port
RT_NS = "wo-rt"
HO_NS = "wo-ho"
ROUTER = "10.77.0.1"
HOST_IP = "10.77.0.20"
HOST_MAC = "aa:bb:cc:dd:ee:ff"
OPERATOR_IP = "10.77.0.9"       # what configs/raccoon.yaml calls management_ip
OPERATOR_MAC = "06:01:02:03:04:05"
POOL = ("10.77.0.50", "10.77.0.60")

# **`tcpdump` is in this list because it was missing from it.** The
# sequence's discovery runs `tcpdump -Q in ... 'tcp[13] & 18 == 2'`, so
# without it every scenario failed with "could not discover downstream
# device MAC" -- a true sentence about the component, from a lab that
# could not have answered otherwise. Exit 2 says that now.
TOOLS = ("ip", "ebtables", "arptables", "dhcpd", "ping", "tcpdump")


class Fail(Exception):
    """A scenario's assertion. Carries its own evidence."""


def sh(cmd, check=False, ns=None):
    """One command, as text, with its output. Never raises on exit code."""
    if ns:
        cmd = "ip netns exec %s %s" % (ns, cmd)
    done = subprocess.run(cmd.split(), capture_output=True, text=True)
    if check and done.returncode != 0:
        raise Fail("%s exited %d: %s"
                   % (cmd, done.returncode, (done.stderr or "").strip()))
    return done


def out(cmd, ns=None):
    return (sh(cmd, ns=ns).stdout or "")


def loss(target, ns=None, source=None, count=3):
    """Packet loss to `target`, as an integer percentage.

    `ping -c` and not a crafted probe: this asks the kernel the same
    question an operator asks, and the loss figure is the one every one
    of these findings was reported with.
    """
    cmd = "ping -c %d -W 1 %s%s" % (count, "-I %s " % source if source
                                    else "", target)
    text = out(cmd, ns=ns)
    for token in text.split():
        if token.endswith("%"):
            try:
                return int(token[:-1])
            except ValueError:
                continue
    return 100


def rules_of_this_rung(mac=HOST_MAC):
    """`{chain: count}` of rules naming `mac`, by this rung's shapes."""
    counts = {}
    post = [line for line in out("ebtables -t nat -L POSTROUTING").splitlines()
            if "-j snat" in line and mac in line]
    pre = [line for line in out("ebtables -t nat -L PREROUTING").splitlines()
           if "-j dnat" in line and mac in line]
    arp = [line for line in out("arptables -S OUTPUT").splitlines()
           if "mangle" in line and mac in line]
    counts["POSTROUTING"] = len(post)
    counts["PREROUTING"] = len(pre)
    counts["OUTPUT"] = len(arp)
    return counts


def member_macs(first="02:00:00:00:00:a1", second="02:00:00:00:00:b1"):
    """What `raccoon-macspoof.service` does at every boot, deterministically.

    That unit runs `macchanger -m <OUI>:$(openssl rand -hex 3)` on both
    member ports before `network-pre.target`, so the bridge -- which
    follows the lowest member address -- wears a different MAC on every
    boot. The `reboot` scenario needs that change to be *known*, not
    random, so it sets the two addresses itself.
    """
    sh("ip link set %s down" % UP)
    sh("ip link set %s address %s" % (UP, first))
    sh("ip link set %s up" % UP)
    sh("ip link set %s down" % DN)
    sh("ip link set %s address %s" % (DN, second))
    sh("ip link set %s up" % DN)


def _dhcpd_count():
    """How many `dhcpd` processes are running, in any namespace.

    The namespaces share this PID namespace, so one listing answers for
    all of them -- which is the point: a server left in a namespace
    nobody can name any more still answers on the wire.
    """
    return len([line for line in out("ps -eo args").splitlines()
                if line.split(" ")[0].rsplit("/", 1)[-1] == "dhcpd"])


# ── the topology ──

def teardown_topology():
    # **The DHCP server first, because deleting a namespace does not end
    # its processes.** Measured: `ip netns del` only unlinks the name, so
    # every scenario left its `dhcpd` running, and from the sixth one on
    # several servers answered at once -- "the bridge got no address and
    # route", five times, in a run whose first five scenarios had
    # passed. A verdict that depends on how many scenarios ran before it
    # is the species this project keeps finding in its own tests, and in
    # CI it would have read as a defect in the component.
    sh("pkill -f dhcpd")
    for _ in range(10):
        if _dhcpd_count() == 0:
            break
        time.sleep(0.5)
    for ns in (RT_NS, HO_NS):
        sh("ip netns del %s" % ns)
    sh("ip link del %s" % BR)
    sh("ip link del %s" % UP)
    sh("ip link del %s" % DN)
    sh("ebtables -t nat -F POSTROUTING")
    sh("ebtables -t nat -F PREROUTING")
    sh("arptables -F OUTPUT")
    # **And the silence rules, which leaked between scenarios.** A
    # probe measured it: with `_go_live` neutered, six of the seven
    # scenarios failed with *"the router namespace does not answer from
    # wobr0, so this lab is not ready"* -- the previous scenario's
    # `OUTPUT -j DROP` rules were still on the device, and a product
    # defect came out looking like a broken lab. That is the inversion
    # of what the readiness check exists for. The chains belong to this
    # container, which the driver starts and discards.
    for command in ("iptables", "ip6tables", "arptables"):
        sh("%s -F OUTPUT" % command)


def build_topology():
    """A bridge with two members, a router namespace and a host namespace.

    The host's MAC is fixed, because every finding is stated in terms of
    it. The member addresses are fixed too and the bridge follows the
    lower one, which is how `scout.py` reasons about the same device.
    """
    teardown_topology()
    sh("ip link add %s type bridge" % BR, check=True)
    sh("ip link set %s up" % BR, check=True)

    sh("ip link add %s type veth peer name wo-r0" % UP, check=True)
    sh("ip link set %s master %s" % (UP, BR), check=True)
    sh("ip link add %s type veth peer name wo-h0" % DN, check=True)
    sh("ip link set %s master %s" % (DN, BR), check=True)
    member_macs()

    sh("ip netns add %s" % RT_NS, check=True)
    sh("ip link set wo-r0 netns %s" % RT_NS, check=True)
    sh("ip addr add %s/24 dev wo-r0" % ROUTER, ns=RT_NS, check=True)
    sh("ip link set wo-r0 up", ns=RT_NS, check=True)
    sh("ip link set lo up", ns=RT_NS)

    sh("ip netns add %s" % HO_NS, check=True)
    sh("ip link set wo-h0 netns %s" % HO_NS, check=True)
    sh("ip link set wo-h0 address %s" % HOST_MAC, ns=HO_NS, check=True)
    sh("ip addr add %s/24 dev wo-h0" % HOST_IP, ns=HO_NS, check=True)
    sh("ip link set wo-h0 up", ns=HO_NS, check=True)
    sh("ip link set lo up", ns=HO_NS)
    sh("ip route replace default via %s" % ROUTER, ns=HO_NS)

    # The operator's own management address, which `configs/raccoon.yaml`
    # tells an operator to reach this implant on. Round 60 measured it
    # going from 0% loss to 100% the moment this rung fired.
    sh("ip addr replace %s/24 dev %s" % (OPERATOR_IP, BR), check=True)
    sh("ip link set %s up" % BR)
    time.sleep(1)


def start_dhcp():
    os.makedirs("/run/wo", exist_ok=True)
    with open("/run/wo/dhcpd.conf", "w") as handle:
        handle.write(
            "default-lease-time 600;\nmax-lease-time 1200;\n"
            "authoritative;\n"
            "subnet 10.77.0.0 netmask 255.255.255.0 {\n"
            "  range %s %s;\n  option routers %s;\n"
            "  option subnet-mask 255.255.255.0;\n}\n"
            % (POOL[0], POOL[1], ROUTER))
    open("/run/wo/leases", "w").close()
    os.makedirs("/var/lib/dhcp", exist_ok=True)
    open("/var/lib/dhcp/dhcpd.leases", "w").close()
    # **And the pid file, which is per-invocation state.** Measured: the
    # second scenario's server refused with *"There's already a DHCP
    # server running."* while no `dhcpd` was running at all -- it reads
    # the pid file and asks the kernel whether that pid exists, and in a
    # container with this much process churn (tcpdump, ping, dhclient)
    # the number had been handed to something else. That is the same
    # species `_pid_file_names_a_client` guards in the component, here
    # in the instrument.
    for leftover in ("/run/wo/pid", "/run/wo/pid2"):
        try:
            os.unlink(leftover)
        except OSError:
            pass
    started = sh("dhcpd -4 -cf /run/wo/dhcpd.conf -lf /run/wo/leases "
                 "-pf /run/wo/pid wo-r0", ns=RT_NS)
    # **One server, and only one, waited for rather than sampled.**
    # `dhcpd` forks, so counting the instant after starting it reads
    # zero; and two answering the same segment is how five scenarios in
    # a row reported "the bridge got no address and route" after five
    # that passed. Both halves are a deadline, because both are a race.
    for _ in range(10):
        running = _dhcpd_count()
        if running == 1:
            break
        time.sleep(0.5)
    if running != 1:
        # **With what the server itself said**, because "it did not
        # start" is a symptom and the next question is always why.
        raise Fail("%d dhcpd process(es) are running, not one: either "
                   "the server did not start or a previous scenario left "
                   "one behind, and the client cannot tell two apart. "
                   "dhcpd answered %s: %s"
                   % (running, started.returncode,
                      " ".join((started.stderr or started.stdout or "")
                               .split())[:400]))
    # **Wait for the segment to answer before climbing.** A lab that is
    # not ready yet fails as "the bridge got no address and route",
    # which is a true sentence about the component and a false one about
    # the run -- the species this driver exists to stop producing.
    for _ in range(10):
        if loss(ROUTER, source=BR, count=1) == 0:
            return
        time.sleep(1)
    raise Fail("the router namespace does not answer from %s, so this "
               "lab is not ready and nothing below would be about the "
               "component" % BR)


def host_talks(seconds=25):
    """The host opening TCP, which is what discovery needs to see.

    `_discover_from_a_syn` takes the source MAC and source address of one
    of the host's own SYNs; a silent host is "host discovery failed", and
    this rung's documented common case.
    """
    script = ("for i in $(seq 1 %d); do timeout 1 bash -c "
              "'exec 3<>/dev/tcp/%s/443' 2>/dev/null; sleep 0.3; done"
              % (seconds * 3, ROUTER))
    return subprocess.Popen(
        ["ip", "netns", "exec", HO_NS, "bash", "-c", script],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ── the rung ──

def new_bypass():
    from software.nac_bypass import NACBypass

    return NACBypass({
        "network": {"upstream_iface": UP, "downstream_iface": DN,
                    "bridge_name": BR},
        "nac_bypass": {"enabled": True, "discovery_timeout": 12,
                       "nat_port_range": "61000-62000"},
    })


def climb():
    """Discover, apply, configure -- the real sequence, in order."""
    nac = new_bypass()
    nac._running = True
    talker = host_talks()
    # **The talker has to be talking when `tcpdump` attaches.** Measured:
    # without this the capture opened on a silent segment and the
    # sequence reported "could not discover downstream device MAC" --
    # which is a true answer about a lab that was not ready, and would
    # have read as a product fault.
    time.sleep(2)
    try:
        if not nac.discover_hosts():
            raise Fail("discovery found no host, so nothing below is "
                       "about this rung")
        if not nac.apply_rewrite_rules():
            raise Fail("the rewrite rules were refused")
        if not nac.configure_network():
            raise Fail("the bridge got no address and route")
    finally:
        talker.terminate()
    return nac


def leased(nac):
    return (nac._address_taken or "").split("/")[0]


# ── the scenarios, one per past Critical ──

def scenario_happy():
    nac = climb()
    lease = leased(nac)
    if not lease:
        raise Fail("this rung took no address of its own")
    # **The cache is flushed first.** The readiness check and the
    # operator's own address both taught the router an entry *before*
    # this rung fired, and a neighbour cache keeps what it learned until
    # it expires -- so reading it without flushing asks what the router
    # remembers rather than what the port shows it now. Measured: this
    # scenario passed on one machine and failed on a CI runner over
    # exactly that, which is the "a test whose verdict depends on the
    # machine" species this project keeps finding in its own tests.
    sh("ip neigh flush all", ns=RT_NS)
    checks = {
        "the host reaches the router": loss(ROUTER, ns=HO_NS),
        "the router reaches the host": loss(HOST_IP, ns=RT_NS),
        "the router reaches this rung's lease": loss(lease, ns=RT_NS),
        "the router reaches the operator's address":
            loss(OPERATOR_IP, ns=RT_NS),
    }
    bad = {what: pct for what, pct in checks.items() if pct != 0}
    if bad:
        raise Fail("packet loss where there must be none: %s" % bad)

    # **One MAC on the port.** The router's own neighbour table is the
    # switch's view of it, and the whole design is that it holds one
    # address for every address this segment sees from here.
    neigh = out("ip neigh", ns=RT_NS)
    macs = set()
    for line in neigh.splitlines():
        if HOST_IP in line or lease in line or OPERATOR_IP in line:
            parts = line.split()
            if "lladdr" in parts:
                macs.add(parts[parts.index("lladdr") + 1])
    if macs != {HOST_MAC}:
        raise Fail("with its cache flushed, the router re-learned %s for "
                   "this segment's addresses rather than one MAC: %s"
                   % (sorted(macs) or "nothing", neigh.strip()))
    if len([line for line in neigh.splitlines() if "lladdr" in line]) < 3:
        raise Fail("the router learned fewer than three of this "
                   "segment's addresses, so the one-MAC claim is about "
                   "almost nothing: %s" % neigh.strip())
    counts = rules_of_this_rung()
    if counts != {"POSTROUTING": 2, "PREROUTING": 4, "OUTPUT": 2}:
        raise Fail("the chains hold %r, not two source rewrites, two ARP "
                   "manglings and a pair per address" % counts)
    return "host 0%%, lease %s 0%%, operator %s 0%%, one MAC (%s)" % (
        lease, OPERATOR_IP, HOST_MAC)


def scenario_reboot():
    first = climb()
    first_lease = leased(first)
    before = rules_of_this_rung()

    # **A real second boot, and the first form was not one.** `/run` is
    # tmpfs so the next process knows nothing of this one, and
    # `raccoon-macspoof.service` changes both member MACs -- but a boot
    # also *re-creates the bridge*, which takes every address and route
    # on it. Climbing twice in one uptime left the first boot's lease on
    # the bridge, so the second climb installed a pair for an address no
    # server had leased to it: a state no boot produces, and it hid
    # whatever the inbound chain does across a real one.
    was = out("cat /sys/class/net/%s/address" % BR).strip()
    sh("ip link del %s" % BR, check=True)
    sh("ip link add %s type bridge" % BR, check=True)
    sh("ip link set %s master %s" % (UP, BR), check=True)
    sh("ip link set %s master %s" % (DN, BR), check=True)
    member_macs("02:00:00:00:00:c1", "02:00:00:00:00:d1")
    sh("ip link set %s up" % BR, check=True)
    sh("ip addr replace %s/24 dev %s" % (OPERATOR_IP, BR), check=True)
    time.sleep(1)
    now = out("cat /sys/class/net/%s/address" % BR).strip()
    if was == now:
        raise Fail("the bridge's MAC did not change, so this scenario "
                   "proves nothing")
    second = climb()
    counts = rules_of_this_rung()
    # **All three chains**, which is what the first form did not check:
    # two source rewrites, two ARP manglings, and a pair per address the
    # bridge holds -- the operator's and this boot's lease, so four.
    if counts != {"POSTROUTING": 2, "PREROUTING": 4, "OUTPUT": 2}:
        raise Fail("a boot's rules accumulated or went missing: %r after "
                   "%r (a stale rule stands first in the chain, where it "
                   "wins)" % (counts, before))
    lease = leased(second)
    bad = {what: pct for what, pct in {
        "the host": loss(HOST_IP, ns=RT_NS),
        "this rung's lease": loss(lease, ns=RT_NS),
        "the operator's address": loss(OPERATOR_IP, ns=RT_NS),
    }.items() if pct != 0}
    if bad:
        raise Fail("after a second boot, packet loss where there must be "
                   "none: %s (first boot leased %s, this one %s)"
                   % (bad, first_lease, lease))
    return "bridge re-created, MAC %s -> %s, six rules and one pair per " \
           "address, every address 0%%" % (was, now)


def scenario_no_host():
    """A teardown of a sequence that installed nothing.

    `main.py`'s `_stop_each` calls `stop()` regardless of what the
    sequence did, and "host discovery failed" is this component's own
    documented common case -- "often *why* the port went quiet".
    """
    sh("ebtables -t nat -A POSTROUTING -s 02:11:22:33:44:55 -o %s "
       "-j snat --to-source %s" % (BR, OPERATOR_MAC), check=True)
    sh("arptables -A OUTPUT -o %s --opcode 1 -j mangle --mangle-mac-s %s"
       % (BR, OPERATOR_MAC), check=True)
    sh("arptables -A OUTPUT -o %s --opcode 2 -j mangle --mangle-mac-s %s"
       % (BR, OPERATOR_MAC), check=True)
    theirs = rules_of_this_rung(OPERATOR_MAC)

    nac = new_bypass()          # never climbed: no victim_mac at all
    nac.stop()

    left = rules_of_this_rung(OPERATOR_MAC)
    if left != theirs:
        raise Fail("a teardown that installed nothing deleted somebody "
                   "else's rules: %r became %r" % (theirs, left))
    if nac._teardown_left:
        raise Fail("a teardown with nothing to undo claimed residue: %r"
                   % (nac._teardown_left,))
    return "the operator's %d rules survived a shutdown that installed " \
           "nothing" % sum(theirs.values())


def scenario_flushed():
    nac = climb()
    lease = leased(nac)
    sh("ebtables -t nat -F POSTROUTING", check=True)
    sh("arptables -F OUTPUT", check=True)
    gone = rules_of_this_rung()
    if gone["POSTROUTING"] or gone["OUTPUT"]:
        raise Fail("the flush did not take: %r" % gone)
    if nac.status["intact"] is not False and nac._reconciled_at:
        raise Fail("status read intact over a flushed outbound half")

    drift = nac.reconcile()
    back = rules_of_this_rung()
    if back["POSTROUTING"] != 2 or back["OUTPUT"] != 2:
        raise Fail("the reconciler did not put the identity's outbound "
                   "half back: %r, drift %r" % (back, drift))
    if not nac.status["intact"]:
        raise Fail("the rung is whole again and status says otherwise: %r"
                   % (nac.status,))
    if loss(ROUTER) != 0:
        raise Fail("this rung cannot reach its own router after the "
                   "repair")
    # And under the host's MAC, which is what the port must see.
    neigh = out("ip neigh", ns=RT_NS)
    for line in neigh.splitlines():
        if line.startswith(lease + " ") and "lladdr" in line:
            if HOST_MAC not in line:
                raise Fail("after the repair the router learned %s at the "
                           "wrong MAC: %s" % (lease, line.strip()))
    return "outbound half flushed and put back, drift named it, " \
           "intact true again"


def scenario_bounced():
    nac = climb()
    lease = leased(nac)
    before = rules_of_this_rung()

    # Exactly what `watchdog.restart_bridge` does.
    sh("ip link del %s" % BR, check=True)
    drift = nac.reconcile()
    if not any("does not exist" in sentence for sentence in drift):
        raise Fail("a kernel with no bridge did not say so: %r" % (drift,))
    during = rules_of_this_rung()
    if during != before:
        raise Fail("rules were deleted on a reading of a kernel that has "
                   "no bridge: %r became %r" % (before, during))

    sh("ip link add %s type bridge" % BR, check=True)
    sh("ip link set %s master %s" % (UP, BR), check=True)
    sh("ip link set %s master %s" % (DN, BR), check=True)
    sh("ip link set %s up" % BR, check=True)
    time.sleep(1)
    drift = nac.reconcile()
    if lease not in out("ip -4 -o addr show dev %s" % BR):
        raise Fail("the lease this rung holds was not put back on the "
                   "bridge: drift %r" % (drift,))
    if ROUTER not in out("ip route show default"):
        raise Fail("the default route was not put back: drift %r"
                   % (drift,))
    nac.reconcile()
    if not nac.status["intact"]:
        raise Fail("the bridge is back and whole and status says "
                   "otherwise: %r" % (nac.status,))
    return "bridge deleted: nothing touched, nothing claimed; re-added: " \
           "address and route back"


def scenario_renewed():
    """The client renews onto another address, and the bridge follows.

    **The gap this scenario was written from.** With the reconciler's
    renewal arm disabled -- which is verbatim one of this rung's
    measured Criticals -- all six other scenarios passed. The harm is
    not subtle: the implant squats an address the server has freed, and
    when the segment hands that address to the authenticated host, the
    host cannot use it at all while this implant answers its ICMP and
    ARP.

    The renewal is produced by a real `dhclient` against a server whose
    pool now holds one other address, writing into the same lease file
    the daemon renews into -- the same artefact, from the same client.
    """
    nac = climb()
    first = leased(nac)
    if not first:
        raise Fail("this rung took no address, so there is nothing to "
                   "renew")

    # The pool now offers exactly one other address.
    second = "10.77.0.61"
    with open("/run/wo/dhcpd.conf", "w") as handle:
        handle.write(
            "default-lease-time 600;\nmax-lease-time 1200;\n"
            "authoritative;\n"
            "subnet 10.77.0.0 netmask 255.255.255.0 {\n"
            "  range %s %s;\n  option routers %s;\n"
            "  option subnet-mask 255.255.255.0;\n}\n"
            % (second, second, ROUTER))
    sh("pkill -f dhcpd")
    time.sleep(1)
    open("/run/wo/leases", "w").close()
    sh("dhcpd -4 -cf /run/wo/dhcpd.conf -lf /run/wo/leases "
       "-pf /run/wo/pid2 wo-r0", ns=RT_NS)
    time.sleep(1)
    sh("dhclient -1 -cf /dev/null -sf /bin/true "
       "-pf /run/raccoon-nac.pid -lf /run/raccoon-nac.leases %s" % BR)

    held = out("ip -4 -o addr show dev %s" % BR)
    if second not in out("cat /run/raccoon-nac.leases"):
        raise Fail("the client did not renew onto %s, so this scenario "
                   "proves nothing" % second)

    drift = nac.reconcile()
    held = out("ip -4 -o addr show dev %s" % BR)
    if second not in held:
        raise Fail("the renewed address %s is not on %s, so nothing can "
                   "leave under this rung: drift %r" % (second, BR, drift))
    if first in held:
        raise Fail("%s is still on %s -- an address the server has freed "
                   "and may hand to the authenticated host, which this "
                   "implant would then answer for: drift %r"
                   % (first, BR, drift))
    counts = rules_of_this_rung()
    if counts["PREROUTING"] != 4:
        raise Fail("the inbound pairs do not follow the addresses this "
                   "bridge holds: %r" % counts)
    if loss(second, ns=RT_NS) != 0:
        raise Fail("the router cannot reach the renewed address")
    return "lease moved %s -> %s, the freed address is off the bridge, " \
           "pairs followed" % (first, second)


def scenario_silent():
    """The window where this implant's own output is dropped closes.

    `apply_rewrite_rules` drops everything this device sends on the two
    member ports and the bridge while the rules go in, so that no frame
    leaves half-rewritten, and `_go_live` takes those nine rules back
    out. A `_go_live` that does not run leaves the implant mute for
    good -- and a probe showed the lab reporting that as *"this lab is
    not ready"* on the **next** scenario rather than as a defect here.
    """
    nac = climb()
    left = []
    for command in ("iptables", "ip6tables", "arptables"):
        listing = out("%s -S OUTPUT" % command) or out("%s -L OUTPUT" % command)
        for device in (UP, DN, BR):
            for line in listing.splitlines():
                if device in line and "DROP" in line:
                    left.append("%s: %s" % (command, line.strip()))
    if left:
        raise Fail("the silence window never closed, so nothing this "
                   "implant sends can leave: %s" % "; ".join(left))
    if loss(ROUTER) != 0:
        raise Fail("this rung cannot reach its own router with the rules "
                   "in and the silence lifted")
    return "the nine OUTPUT drops are gone and the implant reaches its " \
           "router"


def scenario_ipv6():
    """IPv6 goes off on both member ports, and comes back.

    **What this does and does not claim.** That the flag is set while
    the rung is up and restored afterwards is what this measures, on a
    real kernel, through `/proc` -- which is where the unit tests only
    simulate it. That turning it off *stops* the neighbour-discovery and
    multicast frames an enslaved port sends under its own MAC is marked
    in `nac_bypass.py` as **not measured**, because an enslaved port in
    a container emits no IPv6 at all with the flag either way; a switch
    answers that one, and `docs/WAY_OUT.md` says where to look.

    A probe measured the gap this closes: with the flag never written,
    all seven scenarios passed.
    """
    def flag(device):
        return out("cat /proc/sys/net/ipv6/conf/%s/disable_ipv6" % device
                   ).strip()

    before = {device: flag(device) for device in (UP, DN)}
    if set(before.values()) != {"0"}:
        raise Fail("the member ports do not start with IPv6 on (%r), so "
                   "this scenario proves nothing" % before)

    nac = climb()
    during = {device: flag(device) for device in (UP, DN)}
    if set(during.values()) != {"1"}:
        raise Fail("IPv6 is still on a member port while the rung is up "
                   "(%r) -- that port can send neighbour and multicast "
                   "frames under its own MAC, which no rule of this "
                   "rung's can reach" % during)
    if flag(BR) != "0":
        raise Fail("IPv6 was turned off on the bridge as well, whose "
                   "frames are rewritten anyway")

    nac.stop()
    after = {device: flag(device) for device in (UP, DN)}
    if after != before:
        raise Fail("the teardown left IPv6 %r where it found %r"
                   % (after, before))
    if nac._teardown_left:
        raise Fail("the teardown could not undo something: %r"
                   % (nac._teardown_left,))
    return "IPv6 off on both ports while up (%s), back to %s after" % (
        ",".join(sorted(during)), before[UP])


def scenario_restored():
    """A default route this rung displaced is put back by the teardown.

    `configure_network` runs `ip route replace default`, which deletes
    whatever the main table held -- an operator's own, if they pinned
    one -- silently. The teardown replays what it recorded. A probe
    showed no scenario noticing when that replay is dropped, which
    leaves a device without the route it is managed over.
    """
    sh("ip route replace default via %s dev %s" % (ROUTER, BR), check=True)
    before = out("ip route show default").strip()
    if not before:
        raise Fail("the lab could not put a default route in place, so "
                   "this scenario proves nothing")
    nac = climb()
    nac.stop()
    after = out("ip route show default").strip()
    if not after:
        raise Fail("the teardown left this device with no default route "
                   "at all, which is this design's hardest anti-goal "
                   "(it had %r)" % before)
    if nac._teardown_left:
        raise Fail("the teardown could not undo something: %r"
                   % (nac._teardown_left,))
    return "the default route this rung displaced is back (%s)" % after


def scenario_teardown():
    sh("ebtables -t nat -A POSTROUTING -s 02:11:22:33:44:55 -o %s "
       "-j snat --to-source %s" % (BR, OPERATOR_MAC), check=True)
    nac = climb()
    mine = rules_of_this_rung()
    if sum(mine.values()) < 6:
        raise Fail("fewer than six rules went in: %r" % mine)
    nac.stop()
    left = rules_of_this_rung()
    if any(left.values()):
        raise Fail("the teardown left this rung's rules in the chains: "
                   "%r" % left)
    if not rules_of_this_rung(OPERATOR_MAC)["POSTROUTING"]:
        raise Fail("the teardown took an operator's own rule with it")
    if nac._teardown_left:
        raise Fail("the teardown could not undo something: %r"
                   % (nac._teardown_left,))
    if loss(ROUTER, ns=HO_NS) != 0:
        raise Fail("the host cannot reach its router after the teardown")
    if OPERATOR_IP not in out("ip -4 -o addr show dev %s" % BR):
        raise Fail("the teardown took the operator's management address")
    return "six rules out, the operator's left alone, nothing claimed, " \
           "host 0%"


SCENARIOS = {
    "happy": scenario_happy,
    "reboot": scenario_reboot,
    "no-host": scenario_no_host,
    "flushed": scenario_flushed,
    "ipv6": scenario_ipv6,
    "bounced": scenario_bounced,
    "renewed": scenario_renewed,
    "restored": scenario_restored,
    "silent": scenario_silent,
    "teardown": scenario_teardown,
}


# ── drivers ──

def run_in_place(names):
    if os.geteuid() != 0:
        print("  this needs root: it builds a bridge and writes ebtables "
              "rules")
        return 2
    missing = [tool for tool in TOOLS if not shutil.which(tool)]
    if missing:
        print("  missing: %s" % ", ".join(missing))
        return 2
    if sh("ebtables -t nat -L POSTROUTING").returncode != 0:
        print("  this kernel does not support the ebtables nat table")
        return 2

    failures = 0
    for name in names:
        print("  == %s ==" % name)
        try:
            build_topology()
            start_dhcp()
            said = SCENARIOS[name]()
            print("     PASS  %s" % said)
        except Fail as exc:
            failures += 1
            print("     FAIL  %s" % exc)
        except Exception as exc:                        # pragma: no cover
            failures += 1
            print("     FAIL  %s: %s" % (type(exc).__name__, exc))
        finally:
            teardown_topology()
    print()
    print("  %d of %d scenario(s) passed" % (len(names) - failures,
                                             len(names)))
    return 1 if failures else 0


_SETUP = r"""
set -u
apt-get update -qq 2>&1 | tail -0
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  iproute2 iptables ebtables arptables isc-dhcp-server isc-dhcp-client \
  iputils-ping procps libpcap0.8 tcpdump python3 python3-venv bash 2>&1 | tail -0
cp -a /src /work
cd /work
python3 -m venv /venv 2>&1 | tail -0
/venv/bin/pip install --quiet -r software/tests/requirements.txt 2>&1 | tail -0
exec /venv/bin/python tools/way_out_lab.py --in-place %s
"""


def run_in_docker(names, debug=False):
    if not shutil.which("docker"):
        print("  no docker here, and this may not run on the host: "
              "`configure_network` replaces the default route")
        return 2
    name = "wayout-lab-%d" % os.getpid()
    script = _SETUP % (" ".join(names) + (" --debug" if debug else ""))
    done = subprocess.run(
        ["docker", "run", "--rm", "-i", "--name", name, "--privileged",
         "-v", "%s:/src:ro" % REPO, "debian:bookworm-slim", "bash", "-s"],
        input=script, text=True)
    return done.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scenario", nargs="*", default=None,
                        help="one or more of: %s" % ", ".join(SCENARIOS))
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--in-place", action="store_true",
                        help="no container: only inside one")
    parser.add_argument("--debug", action="store_true",
                        help="the component's own log, at DEBUG")
    args = parser.parse_args()

    if args.list:
        for name, run in sorted(SCENARIOS.items()):
            print("  %-10s %s" % (name, (run.__doc__ or "").splitlines()[0]
                                  if run.__doc__ else ""))
        return 0

    names = args.scenario or sorted(SCENARIOS)
    unknown = [name for name in names if name not in SCENARIOS]
    if unknown:
        print("  no such scenario: %s" % ", ".join(unknown))
        return 2
    if args.in_place:
        sys.path.insert(0, os.getcwd())
        if args.debug:
            import logging
            logging.basicConfig(level=logging.DEBUG,
                                format="       %(levelname)s %(message)s")
        return run_in_place(names)
    return run_in_docker(names, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
