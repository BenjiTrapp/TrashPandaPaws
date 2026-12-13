#!/usr/bin/env python3
"""The scout: watch the tapped port while the beacon is stuck, and publish.

This is the dependency-heavy half of the way out, and it is a separate
process for a reason that is written into `beacon.py`: that file is served
to a target as source text and may import only the standard library, so
scapy, PyYAML and a model client cannot live there. The two halves meet
over files -- see `handoff.py`.

**Quiet on a healthy implant.** Nothing here captures, scans or publishes
until the beacon's state file says a stuck window is open. A second
promiscuous reader on a device whose whole budget is about 13 W, and which
is already bridging and capturing, is a cost; it is paid only while there
is something to pay it for. `wanted()` is the question the loop asks.

**Its own narrow capture, not the sniffer's pcaps.** Reading those would
make the evidence path depend on `sniffer.encrypt_captures`, an operator's
storage choice; and calling into `BridgeTap` would couple the C2 half to
the sniffer that `beacon.py` deliberately does not import. So it runs one
`scapy.sniff` with `evidence.BPF_FILTER` -- five protocols, each a row of
the design's evidence table.

**Two documents out, and the split is the point.** `way_out_scout.json` is
the handoff the beacon reads every stuck cycle: counts, names and flags,
no secret. `way_out_borrow.json` is 0600 and holds the credentials
themselves and the portal request to replay; only a borrow verb opens it.
A handoff carrying passwords would be a second place they can be found on
a device built to look like an IP phone.

**The trail is not the scout's.** It was, and a review moved it: the
beacon records its attempts into the one file it writes, that file is
removed when a leg delivers, and this process copied the new lines onto
an append-only trail on its own publishing clock -- which lost every
attempt made in a window's last interval and duplicated the rest on a
restart. `Beacon._way_out_record_attempt` appends the line itself now.
The section "the trail is not here" below has the whole reasoning.

**Nothing here raises.** It runs unattended on a device nobody can reach.
"""

import argparse
import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
from typing import List, Optional

from . import handoff
from .evidence import BPF_FILTER, Evidence

logger = logging.getLogger("raccoon.scout")

_SYSFS_NET = "/sys/class/net"
# How long a scan and the capture slice are given. Short, because this runs
# on a device that is bridging at the same time.
_SCAN_TIMEOUT = 20
_CAPTURE_SLICE = 15
# How often the radio may be scanned, at the most. A scan is a command and
# a burst of probe requests, and a device shaped like an IP phone that
# scans for wireless networks four times a minute for ever is its own
# detection signature. Raised to the publishing interval when `run` starts.
_SCAN_EVERY = 300
# The floor on how long after the beacon last wrote its window this
# process still believes it. Generous, because a stuck window is the case
# this exists for and the beacon rewrites the file every cycle: at the
# shipped 300 s interval that is twelve missed cycles. `_window_ceiling`
# raises it for a build whose interval is longer, because
# `beacon_interval_seconds` has a floor and no ceiling -- at 7200 s a
# fixed hour would read every live window as dead for most of every
# cycle, and the scout would throw its evidence and its captured
# credential away each time.
_WINDOW_STALE_AFTER = 3600
# How many of the beacon's own cycles a window may go unwritten for.
_WINDOW_STALE_CYCLES = 12
# And the longest cycle this process will believe a window's own numbers
# about. The beacon's interval has no upper bound, but a window whose
# numbers imply a cycle longer than a day does not describe a beacon this
# process can usefully serve -- the design's worst case for an outage is a
# week, which is seven of those -- and believing it would leave an
# IP-phone-shaped device capturing and scanning the radio for ever on the
# strength of one field in one file.
_MAX_CYCLE_SECONDS = 86400


def _parse_scan(output: str) -> List[dict]:
    """`iw scan`'s output as `[{"ssid", "open"}]`, in the order seen.

    Parsed from the tool's own text rather than through a library: the two
    facts needed are the name and whether the capability line says
    Privacy, and a dependency for that would be a package to install on a
    device nobody can reach.

    **Per `BSS ` block, and not line-pairwise.** `capability:` is a fixed
    BSS field and comes *before* `SSID:`, which is an information element
    printed after it. A reader that emitted on the capability line took
    each network's privacy bit from the block above it and dropped the last
    network entirely -- and it passed a hand-written fixture in the wrong
    order until a review read real output. So each block is collected and
    emitted when the next one starts.

    A block with no capability line is **not** guessed at: half a scan is
    an interface that went down mid-scan, and "probably open" would spend
    rung 3's attempt on a network that may not be joinable. A block with an
    empty SSID is a hidden network, which `iw connect` has nothing to be
    given. The same name on two bands is one candidate.
    """
    found = []
    seen = set()
    ssid = capability = None

    def emit():
        if ssid and capability is not None and ssid not in seen:
            seen.add(ssid)
            found.append({"ssid": ssid, "open": "Privacy" not in capability})

    for line in output.splitlines():
        stripped = line.strip()
        if line.startswith("BSS "):
            emit()
            ssid = capability = None
        elif stripped.startswith("capability:"):
            capability = stripped
        elif stripped.startswith("SSID:"):
            ssid = stripped[5:].strip()
    emit()
    return found


def _stamp(value) -> Optional[float]:
    """A usable number out of the beacon's window file, or None.

    A copy of `Beacon._way_out_stamp`, for the reason `handoff.py`'s
    vocabulary is copied: neither file may import the other, and a test
    holds the two against each other.

    A JSON number has no bound, so `float(10 ** 400)` raises
    `OverflowError` -- which `wanted()` and `_cycle_seconds` did not
    catch, on the two calls `run()` makes under a docstring that says
    "Nothing here raises". `NaN` is worse: every comparison against it
    is False, so a window stamped with one read as live for ever and the
    scout never dropped its evidence or its captured credential.
    """
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


def _block(config, *keys) -> dict:
    """A nested mapping out of the config, or an empty one.

    `(x or {}).get(...)` guards `None` and `[]` and **not a scalar**, and
    a review found three raises reachable from one config typo --
    `nac_bypass: enabled` instead of `nac_bypass: {enabled: true}`.
    `raccoon-scout.service` is `Restart=on-failure` with
    `StartLimitIntervalSec=0`, which that unit chose deliberately -- so
    the cost is not systemd giving up but a scout that restarts every
    60 s for the life of the deployment, collecting nothing in between
    and logging once a minute on a device whose own detection signature
    this package spends a paragraph on.
    """
    found = config
    for key in keys:
        if not isinstance(found, dict):
            return {}
        found = found.get(key)
    return found if isinstance(found, dict) else {}


class Scout(object):
    """One stuck window's evidence, and the document that carries it."""

    def __init__(self, config: dict, state_dir: str):
        self.config = config if isinstance(config, dict) else {}
        self.state_dir = state_dir
        network = _block(self.config, "network")
        self.bridge = network.get("bridge_name") or "br0"
        # The port the host is on, which is what makes "from the host" a
        # wire fact rather than a guess about a frame. `configs/raccoon.yaml`
        # names it, because the bridge is built from it.
        self.downstream = network.get("downstream_iface") or "eth1"
        # The switch-facing port, whose NIC keeps this implant's own
        # address even while the *bridge* is wearing the host's. See
        # `_own_mac`.
        self.upstream = network.get("upstream_iface") or "eth0"
        # When the radio was last scanned, and what it saw. The scan is a
        # command per publish otherwise, and a device shaped like an IP
        # phone scanning for wireless networks four times a minute for
        # ever is its own signature. One scan per publishing interval.
        self._scanned_at = 0.0
        # And when one was last *attempted*, which is the clock that
        # keeps the promise above: a failure must not stamp the list's
        # age, and must not buy an extra scan every cycle either.
        self._tried_at = 0.0
        self._ssids = []            # type: List[dict]
        # The last **non-empty** forwarding-table reading. A bridge ages
        # a learned entry out after `ageing_time` -- measured default
        # 300 s -- so a host on a lunch break reads as no host at all,
        # and the anchor that makes this package's evidence the *host's*
        # would fall back to "whoever speaks first". The same ruling
        # `_ssids` carries: a reading that learned nothing does not
        # erase one that learned something.
        self._host_macs_seen = []   # type: List[str]
        self._scan_interval = float(_SCAN_EVERY)
        self.evidence = self._fresh_evidence()
        # The `opened` stamp of the window this evidence belongs to, or
        # None before the first one is seen. `_window_turned` is where it
        # matters and why.
        self._window = None
        # Whether there is nothing of a window left to clean up. False
        # at construction and after every publish; True once `_forget`
        # has run. It replaced a condition on `_window`, which is
        # in-memory and None in two cases that both matter: a process
        # that *starts* holding the last outage's files (a reboot of a
        # healthy implant) and a window with no `opened` stamp at all (a
        # beacon older than that field). Keyed on "is there anything to
        # sweep" rather than on "did I watch it close", so all three ways
        # a window can end reach the same place exactly once.
        self._swept = False
        self._running = True
        # What `stop()` sets, and what `_sleep` waits on: a handler that
        # returns does not shorten `time.sleep`, so a `SIGTERM` during
        # the stuck arm's wait left this process asleep until systemd
        # turned it into a `SIGKILL` -- measured.
        self._stopping = threading.Event()
        # The capture's filter: narrowed to `inbound` so that this
        # implant's own frames are not collected as the host's, and
        # dropped back by `capture_slice` if libpcap refuses it.
        self._capture_filter = "inbound and (%s)" % BPF_FILTER

    # ── the question the loop asks ──

    def wanted(self) -> bool:
        """Whether there is a stuck window to collect evidence for.

        **And whether the beacon is still writing it.** The window file is
        removed when a leg delivers and at no other time -- not on a
        `kill`, a crash, an OOM kill or a `systemctl stop` -- so without
        the age check below a dead beacon left this process capturing and
        scanning the radio for ever, which is the detection signature
        `docs/WAY_OUT.md` spends a paragraph on. The beacon's own
        fresh-or-ignore rule protects it from a dead scout; this is the
        same rule in the other direction.

        A window with no `touched` stamp is a beacon older than that
        field, and is believed: reading it as dead would turn an upgrade
        into a scout that never starts.
        """
        state = handoff.read_state(self.state_dir)
        if state is None:
            return False
        touched = _stamp(state.get("touched"))
        if touched is None:
            return True
        return abs(time.time() - touched) <= self._window_ceiling(state)

    def _window_ceiling(self, state: dict) -> float:
        """How long a window may go unwritten before this process drops it.

        Twelve of the **beacon's own cycles**, floored at an hour.
        `beacon_interval_seconds` is the operator's and has no upper
        bound -- `_way_out_points` reasons carefully about exactly that
        control on the other side of the handoff, and this side used a
        fixed hour. At a two-hour interval every live window read as dead
        for most of every cycle, so the scout dropped its evidence and
        deleted its captured credential on each poll, and rungs 2 to 4
        had nothing left to act on.

        **Read from the window itself, not from the config file.** The
        beacon's interval is re-set at runtime by the `sleep` task verb
        and by `reconfig`'s `sleeptime`, so the yaml is only what it
        started with -- and the window carries the live number already:
        `hours_dark` is `stuck_cycles * interval / 3600`, so the two of
        them say what a cycle currently costs. The config is the fallback
        for a window that does not carry both.
        """
        return max(float(_WINDOW_STALE_AFTER),
                   _WINDOW_STALE_CYCLES * self._cycle_seconds(state))

    def _cycle_seconds(self, state: dict) -> float:
        """How long one of the beacon's cycles currently takes.

        **Both numbers through `_stamp`**, which is the reader that
        exists for exactly this file -- its own docstring named this
        method as one of the two that `OverflowError` reached. A JSON
        integer has no bound, so `stuck_cycles` read with a bare
        `isinstance(..., int)` passed `10 ** 400` straight into
        `float()`, which raises: out of `wanted()`, out of `run()`,
        under a docstring that says nothing here raises, and the scout's
        loop ends. The sweep that proved the other three fields of this
        file safe had left this one out -- a property is only as wide as
        the dimensions it sweeps.

        The config fallback is read the same way. `float()` raises
        `OverflowError` on a 400-digit yaml integer too, and that one was
        uncaught as well; `inf` is worse than a raise, because a ceiling
        of `inf` reads **every** window as live for ever and that is the
        detection signature `wanted` exists to bound.
        """
        cycles = _stamp(state.get("stuck_cycles"))
        hours = _stamp(state.get("hours_dark"))
        if (cycles is not None and cycles > 0
                and hours is not None and hours > 0):
            return min(float(_MAX_CYCLE_SECONDS), (hours * 3600.0) / cycles)
        raw = _block(self.config, "c2").get("beacon_interval_seconds")
        try:
            number = float(raw)
        except (TypeError, ValueError, OverflowError):
            return 0.0
        # Not `max(0.0, number)`, which **launders** `NaN` into 0.0 by
        # the order of its arguments: neither a reader nor a test can
        # then tell a refused `NaN` from one carried through.
        if (number != number or number in (float("inf"), float("-inf"))
                or number < 0):
            return 0.0
        return number

    def observe(self, packet) -> None:
        """One captured frame. Raises nothing, whatever it is."""
        self.evidence.observe(packet)

    def forget_the_window(self) -> None:
        """Drop this window's files. For a clean stop; raises nothing.

        `_forget` is the sweep the publishing loop already does when a
        window closes; this is the same call for the other way a window
        ends, which is this process being asked to stop in the middle of
        one.
        """
        try:
            self._forget()
        except Exception as exc:                    # pragma: no cover
            logger.warning("scout: the window's files could not be removed "
                           "on the way out: %s", exc)

    def stop(self) -> None:
        """Ask the loop to finish: the capture slice and the sleep both.

        An `Event` and not the flag alone, because a handler that
        returns does not shorten `time.sleep` -- PEP 475, measured: a
        `SIGTERM` during the stuck arm's 435-second wait left the
        process in that sleep until systemd's 90-second
        `TimeoutStopSec` turned it into a `SIGKILL`.
        """
        self._running = False
        self._stopping.set()

    # ── publishing ──

    def publish_once(self) -> Optional[dict]:
        """Publish one document, or None while the beacon is not stuck.

        Never raises. A directory that cannot be written costs one warning
        and the beacon degrades to its policy, which is the property that
        makes a dead scout harmless.
        """
        try:
            return self._publish_once()
        except Exception as exc:
            # The stance `Evidence.observe` already takes, for the same
            # reason one step further out: this process is the only thing
            # that could explain the rescue afterwards, and its unit stops
            # retrying after five failures.
            logger.warning("scout: nothing was published this round (%s); "
                           "the beacon decides on its policy alone", exc)
            return None

    def _publish_once(self) -> Optional[dict]:
        if not self.wanted():
            # `wanted` and not `read_state`: a window the beacon has
            # stopped writing is a window nobody will read a document
            # for, and publishing one would keep a dead deployment's last
            # evidence looking current.
            return None
        state = handoff.read_state(self.state_dir)
        if state is None:
            return None
        # **Which window this is**, before anything of the last one is
        # published into it. Noticing a window *close* is not enough: the
        # only place that did was the `else` arm of `run`, which sees a
        # window end only if it happens to look while there is none -- and
        # this process looks every `document_max_age_seconds / 2` while the
        # beacon's outages turn over on its own cycle. One leg delivering
        # and the next one failing inside that sleep made a new window the
        # scout never saw begin, and it then republished the previous
        # outage's captured credential into it with a *fresh* stamp -- past
        # the beacon's own `written < opened` guard, which is the whole
        # point of that guard. The stamp the beacon keeps for exactly this
        # is `opened`: one window, one stamp.
        self._window_turned(state.get("opened"))
        # The bridge may have learned a new device, or aged one out, since
        # the last publish.
        self.refresh_identity()
        # Computed once and handed to both: the scan costs a radio command,
        # and the model is asked about the same reading the beacon is given.
        tap = self._tap_fields()
        document = {
            "version": handoff.DOCUMENT_VERSION,
            "published": time.time(),
            # Copied through unchanged. The beacon matches a recommendation
            # against the evidence it was made for, so a scout that
            # rewrote this would make every recommendation look stale.
            "evidence": state.get("evidence"),
            "tap": tap,
            "identity_pre_spent": self._identity_spent(),
            "recommendation": self._recommendation(state, tap),
        }
        try:
            handoff.write_document(self.state_dir, document)
            handoff.write_borrow(self.state_dir,
                                 self.evidence.as_borrow_fields())
            # There is something on the disk again, so the next time this
            # loop finds no window it has work to do. See `run`.
            self._swept = False
        except (OSError, ValueError) as exc:
            logger.warning(
                "scout: nothing could be published to %s (%s), so the beacon "
                "will decide on its policy alone", self.state_dir, exc)
            return None
        return document

    def _window_turned(self, opened) -> None:
        """Start again if this is a different stuck window. Raises nothing.

        A window's evidence belongs to that window: "a failure from three
        outages ago would drive a decision today" is the reason the `else`
        arm of `run` drops it, and this is the same rule applied where it
        can actually be seen. Compared by the beacon's `opened` stamp,
        which is carried unchanged for the life of a window and is the
        only thing either side has that names one.

        A window with no stamp -- a beacon older than the field -- is
        treated as the same window, for the reason `wanted()` believes one
        with no `touched`: reading an upgrade as a new window every cycle
        would throw the evidence away every cycle.
        """
        # Through `_stamp`, which is the one reader for this file's
        # numbers: a bare `isinstance` let `NaN` through, and `NaN ==
        # NaN` is False -- so every publish read a new window, called
        # `_forget`, and published an empty document and an empty borrow
        # file for the life of the window. The same outcome as a blind
        # scout, by a third route. This was the third reader of `opened`
        # and the only one that was not `_stamp`.
        opened = _stamp(opened)
        if opened is None:
            return
        if self._window is not None and self._window == opened:
            return
        if self._window is not None:
            logger.info("scout: this is a new stuck window (opened %.0f, "
                        "the last one %.0f), so the evidence starts again",
                        opened, self._window)
            self._forget()
        self._window = opened

    def _forget(self) -> None:
        """Drop this window's evidence and the two files that carried it.

        One statement in three places: the next window starts from
        nothing. The borrow file is the one that holds a **secret** -- a
        third party's proxy password, off the wire -- and the document
        holds the host's MAC and IP, its proxies and resolvers, its TLS
        destinations and the SSIDs in range. Both **removed** rather than
        written empty, so there is nothing on the disk of a device built
        to look like an IP phone for the next reader, or the next
        investigator, to find. The beacon does the same with its own
        window file; between them the handoff leaves the trail, which is
        the one artefact this design means to outlive an outage,
        `dhclient`'s lease, and -- while a route of an operator's is
        still displaced -- the beacon's record of it, which is the one
        file here that has to outlive a window because the process that
        wrote it may not.

        Raises nothing: `handoff.remove` does not, and
        `_fresh_evidence` -- which is the first statement and does run a
        `bridge fdb show` and a sysfs read -- guards both itself. Said
        in full because the one-reader version of this sentence named
        only the removals, and the subprocess is the part a reader would
        doubt.
        """
        self.evidence = self._fresh_evidence()
        handoff.remove(handoff.borrow_path(self.state_dir))
        handoff.remove(handoff.document_path(self.state_dir))

    def _tap_fields(self) -> dict:
        fields = self.evidence.as_document_fields()
        fields["ssids"] = self._ssids_now()
        # **When that list was last actually seen.** It is the one field
        # here that can be older than the document: a scan that cannot
        # be made keeps the last one rather than erasing it, which is
        # right for a transient failure and leaves an arbitrarily old
        # list on a radio that has died. For a person reading the file,
        # and for the `ssids` line of the status -- nothing in the
        # beacon prices from it, and a comment here said it did.
        fields["ssids_at"] = self._scanned_at
        return fields

    def _ssids_now(self) -> List[dict]:
        """What the radio saw, scanned at most once per interval.

        A scan that **could not be made** does not erase what the last
        one saw: `_scan_ssids` answers None for that, and the reading it
        replaced read it as an empty floor.

        Two clocks, because they answer different questions: `_tried_at`
        keeps the page's promise to scan at most once per interval, and
        `_scanned_at` is when the list in hand was seen. One clock
        stamped a failed scan with the current time -- so `ssids_at`,
        the field added so an operator could tell a fresh list from a
        stale one, said "now" about a list from an hour ago, which is
        the only thing it exists not to say.
        """
        now = time.time()
        if self._tried_at and now - self._tried_at < self._scan_interval:
            return list(self._ssids)
        self._tried_at = now
        found = self._scan_ssids()
        if found is not None:
            self._ssids = found
            self._scanned_at = now
        return list(self._ssids)

    def _identity_spent(self) -> bool:
        """Whether rung 4 is already spent, which only this side can know.

        Two ways, and both are true statements about the same thing: the
        operator set `nac_bypass.enabled`, so the identity was taken at
        boot; or a request was made and taken in an earlier window.

        The reader it asks -- `handoff.read_document_at` -- carries the
        ownership test `trigger._ours` applies to this same file: a
        planted request with `taken` in it would otherwise have
        published `identity_pre_spent`, and the beacon's answer would
        have told an operator that a build whose `nac_bypass.enabled` is
        false had taken the identity at boot.
        """
        if _block(self.config, "nac_bypass").get("enabled"):
            return True
        request = handoff.read_document_at(
            handoff.identity_path(self.state_dir), handoff.STATE_VERSION)
        return bool(request and request.get("taken"))

    def _recommendation(self, state: dict, tap: dict) -> Optional[dict]:
        """The model's answer, or None. Off unless configured on.

        Stage 4 of this work, and it ships off: without a device nobody
        can say what inference costs on PoE, so the first operator to
        switch it on is the first measurement.
        """
        model = self._model_block()
        if not model.get("enabled"):
            return None
        from .model import ask
        return ask(model, state, tap)

    def _model_block(self) -> dict:
        """The model block as the **reader** gives it, defaults included.

        This read the raw yaml, so the two processes disagreed about one
        block: `model: {enabled: true, name: "qwen2.5:0.5b"}` is a legal
        configuration the beacon's reader completes with the default
        loopback endpoint, and this side saw no endpoint at all -- so the
        whole stage was dead and the only log line blamed an endpoint of
        `''`, which the operator never wrote. The scout may import the
        beacon; `model.py` already does, for `EGRESS_VERBS`.
        """
        from software.c2.beacon import read_way_out_policy

        return read_way_out_policy(_block(self.config, "c2", "way_out"))\
            .get("model") or {}

    # ── the trail is not here ──
    #
    # It was: the beacon recorded each attempt into the window's own file
    # and this copied new lines onto an append-only trail on the
    # publishing clock. That lost every attempt made in the last interval
    # of a window -- a leg delivering removes the window's file, and on a
    # recovered implant the lost line is the attempt that worked -- and
    # duplicated what it had already copied whenever this unit restarted.
    # `Beacon._way_out_record_attempt` writes the trail now, in the same
    # call that records the attempt.

    # ── the radio ──

    def _run(self, argv: List[str], timeout: int = _SCAN_TIMEOUT):
        """One command, as `(returncode, output)`. Never raises."""
        try:
            done = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            return 1, str(exc)
        return done.returncode, (done.stdout or "") + (done.stderr or "")

    def refresh_identity(self) -> None:
        """Re-read which MACs the bridge has on the downstream port.

        Per publish, because the bridge learns and ages entries while the
        implant is dark and a reading taken once at construction would go
        stale over a window the design's worst case puts at a week.

        **A read that fails keeps the last one**, which is the ruling
        `_scan_ssids` and `_host_macs` both carry already: `None` means
        "the bridge could not be asked", and writing it through erased
        the anchor that makes the tap's evidence the *host's* -- so one
        failed `bridge fdb show`, in the middle of a window, silently
        moved the whole document to "whoever speaks first" until the
        window closed.
        """
        found = self._host_macs()
        if found is None:
            return
        if not found and self._host_macs_seen:
            # **An empty reading does not erase a good one either.** The
            # ruling above is about a read that *failed*; this is about
            # one that succeeded and learned nothing, which the bridge
            # does for any host quieter than its ageing time. Writing
            # `frozenset()` through would make `Evidence` refuse every
            # frame -- safe, and it throws away the only anchor the
            # window has. The last non-empty reading is kept instead,
            # which is what `_scan_ssids` does with its own.
            logger.info(
                "scout: the bridge has aged out every learned entry, so "
                "the host side stays the %d address(es) last seen there",
                len(self._host_macs_seen))
            return
        self.evidence.host_macs = self.evidence.__class__(
            host_macs=found).host_macs
        # **And the latch is re-examined against the new anchor.**
        # `_note_identity` sets `host_mac`/`host_ip` once, from the
        # first client-side sender, and nothing looked at them again --
        # so on a host where the bridge could not be read at
        # construction, the first stranger to speak became the
        # published identity, and a *successful* later read narrowed
        # the anchor for new frames while leaving that stranger in the
        # document. Measured: `host_macs` read back as
        # `['aa:bb:cc:dd:ee:01']`, the stranger's frames refused from
        # then on, and the document still publishing
        # `host_mac=de:ad:be:ef:00:01 host_ip=10.0.0.99` -- an address
        # the bridge has never had on the host's port.
        #
        # `_host_macs`' own comment names this failure for the *lists*
        # ("a later `refresh_identity` narrowed the anchor for new
        # frames and left the forged ones pinned for the window") and
        # not for these two, which `Evidence` calls "the identity rung
        # 4 would take".
        #
        # Dropped rather than replaced: the next request from a sender
        # the bridge does have re-latches both, and guessing which of
        # several learned addresses is "the host" is exactly what
        # `_note_identity` exists not to do.
        latched = self.evidence.host_mac
        if latched is not None and latched not in self.evidence.host_macs:
            logger.info(
                "scout: %s is no longer on the host's port, so the "
                "published host identity is dropped and re-learned from "
                "the next request the bridge's own table covers", latched)
            self.evidence.host_mac = None
            self.evidence.host_ip = None

    def _fresh_evidence(self) -> Evidence:
        """An empty table, anchored to this port and this implant.

        One place, because both readings answer the same question -- is
        the bridge wearing an address `nac_bypass` put there -- and they
        have to agree: if they did not, the scout would either drop every
        frame from the host as its own or read its own traffic as the
        host's. `_taken_identity` is the one reader.
        """
        # The last non-empty reading when this one learned nothing, for
        # the reason `refresh_identity` gives: a window that opens while
        # the host is quiet would otherwise be anchored to nothing and
        # fall back to "whoever speaks first".
        found = self._host_macs()
        if not found and self._host_macs_seen:
            found = list(self._host_macs_seen)
        return Evidence(own_mac=self._own_mac(), host_macs=found)

    def _host_macs(self) -> Optional[List[str]]:
        """The MACs the bridge learned on the downstream port, or None.

        `None` and not `[]`: an empty list would mean "the host is nobody"
        and the scout would collect nothing at all, which is worse on a
        host whose bridge cannot be read than an anchor that can be lied
        to. `Evidence` says which it has.

        Group and broadcast addresses are skipped -- they are `self
        permanent` entries the bridge keeps for its own multicast
        handling, not a device behind the port. One check, not two: the
        broadcast address has the group bit set, so a second test for it
        by name would be a branch no input can reach.

        **And every `permanent` entry**, which is what "learned" means
        and what this method had not kept to: a bridge port's own unicast
        address is in its table as `permanent`, so on a device whose
        downstream NIC has the lower MAC -- the bridge then inherits it,
        and the reference board's Realtek adapter sorts below every
        Raspberry Pi OUI -- the bridge's *own* address was read as a
        device behind the port. `_own_mac` then saw a collision on a
        build where `nac_bypass` had never run, moved to the upstream
        NIC, and the implant's own traffic on `br0` became the host's
        evidence: its own C2 proxy password published as a captured
        credential, and its own address reported to the operator as the
        host's.

        **And the bridge's own address when it is wearing the host's**,
        which the kernel will not learn: it drops a frame whose source is
        the bridge's address with "received packet on <port> with own
        address as source address" and never adds it to this table. So
        after rung 4 the one MAC that *is* the host's is the one entry
        missing, and `_from_the_host` answered False for every frame from
        it. `_own_mac` names that case; this adds the address back.
        """
        code, output = self._run(["bridge", "fdb", "show", "br",
                                  self.bridge, "dev", self.downstream])
        if code != 0:
            # At warning, for the reason `_scan_ssids` is: `main()` logs
            # at INFO, so the only trace of the anchor this package's
            # forged-evidence argument rests on was invisible on the
            # device it mattered on -- and the fallback it announces is
            # "whoever speaks first".
            logger.warning(
                "scout: the bridge's forwarding table could not be read "
                "(%s), so the host side is whoever speaks first -- the "
                "narrowing this package documents is not in force",
                output.strip()[:200])
            return None
        found = []
        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            mac = parts[0].strip().lower()
            if len(mac.split(":")) != 6:
                continue
            try:
                if int(mac.split(":", 1)[0], 16) & 0x01:
                    continue            # a group address, broadcast included
            except ValueError:
                continue
            if "permanent" in parts:
                continue                # the port's own, not a device on it
            if mac not in found:
                found.append(mac)
        taken = self._taken_identity()
        if taken and taken not in found:
            found.append(taken)
        if not found:
            # **A bridge that has learned nobody is not a bridge that
            # could not be read.** `found or None` collapsed the two,
            # and because the warning above is gated on `code != 0`
            # nothing was logged either -- so a host quiet for longer
            # than the bridge's `ageing_time` (measured default **300
            # seconds**) silently moved the whole document to "whoever
            # speaks first", which is the fallback this package's
            # forged-evidence argument exists to avoid. A lunch break
            # reaches it; the design's worst case for an outage is a
            # week.
            #
            # Measured on a real kernel: after the host went quiet the
            # fdb held only permanent and group entries, `bridge fdb
            # show` exited **0**, and four frames from a stranger
            # bought `dot1x_seen`, the stranger's address as
            # `proxies[0]` and a borrowable corporate credential --
            # verbatim the attack the module's own comment says was
            # fixed. `_append` keeps the first N, so a later
            # `refresh_identity` narrowed the anchor for new frames and
            # left the forged ones pinned for the window.
            logger.warning(
                "scout: the bridge's forwarding table has no learned "
                "entry on %s, so this reading anchors nothing -- a host "
                "quieter than the bridge's ageing time looks like no "
                "host at all", self.downstream)
            return []
        self._host_macs_seen = list(found)
        return found

    def _taken_identity(self) -> Optional[str]:
        """The host's MAC if the bridge is wearing it, else None.

        **This can no longer fire, and that is recorded rather than
        removed.** It answers by finding an address on the bridge that
        is neither port's -- which was how rung 4 looked, because it
        wrote the host's MAC onto the bridge with `ip link set dev
        <bridge> address`. That command is gone: putting the host's MAC
        there made the kernel deliver every frame for the host up the
        local stack, and the authenticated host lost the network
        entirely (measured, 0% packet loss either side of it and 100%
        with it). The bridge keeps its own MAC now, which is always one
        of its ports', so this returns None for ever.

        It is kept because the state it names is still *possible* from
        the outside -- an operator, or another tool, writing the
        bridge's address -- and because its two readers degrade to the
        answer they had before rung 4 existed: `_host_macs` does not add
        a MAC back, and `_own_mac` reads the upstream NIC. What rung 4
        does now is invisible to the scout, which is the honest state:
        the implant's own frames leave under the host's MAC by an
        `ebtables` rewrite that nothing in `/sys` reflects.

        Asked of the two ports rather than of the fdb, because the fdb
        cannot answer: a bridge normally takes the lowest of its ports'
        addresses, so an address that is *neither* port's is one
        `nac_bypass` wrote -- which is what rung 4 is. The first form of
        this check looked for the bridge's address among the MACs the
        bridge had learned, and the kernel refuses to learn exactly that
        one, so it could never fire.

        Nothing else writes the bridge's address: `network.bridge_mac`
        has no reader anywhere in the tree. One state can say "taken"
        falsely all the same -- *any* explicit `ip link set dev <bridge>
        address` sets `addr_assign_type` and stops the kernel tracking
        the ports for the rest of the boot, so a port's address changing
        afterwards leaves the bridge wearing neither port's. (Rung 4 no
        longer makes that write; `raccoon-macspoof.service` changes both
        member MACs at every boot, before the bridge exists.) What that
        costs is bounded by the capture: with `inbound` filtering, a
        wrongly-added address is one nothing can arrive from, and no
        learned address is ever removed.
        """
        mine = self._iface_mac(self.bridge)
        if not mine:
            return None
        ports = {self._iface_mac(self.upstream),
                 self._iface_mac(self.downstream)}
        # **Both readable**, asked as that one question. This read
        # `None in ports or not ports`, and `ports` is a set literal of
        # two elements: it is never empty, so the second arm could not
        # be reached by anything. `all()` states the property the
        # branch is about rather than naming the one falsy answer
        # `_iface_mac` happens to give today -- it coerces a blank
        # `address` file to `None`, and this guard does not have to
        # know that to be right.
        if not all(ports):
            # Both ports have to be readable for "neither port's" to
            # mean anything. Unreadable answers "not taken", which keeps
            # the bridge's own address as this implant's -- the reading
            # this had before the question was asked at all, and the
            # conservative one: it costs the scout the host's frames
            # while rung 4 is active, where the other direction would
            # publish the implant's own traffic as the host's on every
            # build.
            return None
        return None if mine in ports else mine

    def _own_mac(self) -> Optional[str]:
        """This implant's own address, so it is not read as the host.

        The bridge's, and **the upstream NIC's when the bridge is wearing
        an address that is neither port's** -- which is one `nac_bypass`
        wrote, because that is what rung 4 is. `Evidence` drops every
        frame whose source equals this value as the implant's own.
        So on a build with `nac_bypass.enabled: true`, and on any build
        after rung 4 has fired, the two collided and the scout went blind
        for the rest of the deployment: no flags, no resolvers, no
        proxies, no credentials, and a document telling the operator the
        host has none of them. Rung 2 depends entirely on that reading.
        `ip link set dev <bridge> address` changes only the bridge, so
        the switch-facing NIC still carries the real one.

        **Asked of the ports and not of the forwarding table**: the first
        form of this check looked for the bridge's address among the MACs
        the bridge had *learned* on the downstream port, and the kernel
        refuses to learn that address at all -- it drops the frame with
        "received packet on <port> with own address as source address" --
        so the branch could never fire on real hardware. The test that
        proved it fed a table no kernel produces. A bridge normally takes
        the lowest of its two ports' addresses, so one that matches
        neither is one somebody wrote.

        Once rung 4 is active this implant's own frames carry the host's
        address too, so this value cannot separate them and an earlier
        version of this docstring called that an unclosable limit. It is
        closed, one layer down: `capture_slice` filters on `inbound`, so
        a locally-originated frame never reaches `Evidence` at all. This
        is the second line against a frame that filter *admits* -- a
        forger who copies the host's address off the wire, which the page
        states -- and against a libpcap that refused the keyword, which
        `capture_slice` notices and says out loud.

        Read from sysfs, and None when it cannot be: a scout that refused
        to collect because it could not find its own MAC would be worse
        than one that occasionally reads its own traffic.
        """
        taken = self._taken_identity()
        if taken:
            upstream = self._iface_mac(self.upstream)
            logger.info(
                "scout: the bridge is wearing %s, which is neither port's "
                "own address -- so nac_bypass has taken the host's "
                "identity. This implant's own address is read from %s (%s) "
                "instead, or every frame from the host would be dropped as "
                "this implant's own",
                taken, self.upstream, upstream or "unknown")
            return upstream
        return self._iface_mac(self.bridge)

    def _iface_mac(self, iface: str) -> Optional[str]:
        """One interface's address from sysfs, lowercased, or None."""
        try:
            with open(os.path.join(_SYSFS_NET, iface, "address")) as handle:
                return handle.read().strip().lower() or None
        except OSError:
            return None

    def _radio_iface(self) -> Optional[str]:
        """The first wireless interface, or None.

        The USB question belongs to the rung that *associates*, not to the
        scan: knowing which networks are in range costs nothing either way,
        and `Beacon._radio_iface` is where the 13 W budget refuses an
        adapter.
        """
        try:
            names = sorted(os.listdir(_SYSFS_NET))
        except OSError:
            return None
        for name in names:
            if os.path.exists(os.path.join(_SYSFS_NET, name, "wireless")):
                return name
        return None

    def _scan_ssids(self) -> Optional[List[dict]]:
        """What the radio can see, and which of it is open. Never raises.

        `None` means the radio could not be **asked**, which is not the
        answer "there is nothing": a missing `iw` -- which the unit's
        own `PATH` managed for as long as it had no `/usr/sbin` in it --
        an interface that is down, a timeout, or a driver that answered
        `-EBUSY` all came back as an empty floor. The beacon then said
        "the scout has seen no open SSID to associate with" and declined
        rung 3 every cycle, which is a statement about this process read
        as a statement about the air. `_host_macs` and the beacon's own
        `_radio_installed` each carry the same ruling.

        An empty **list** is still an answer: a scan that ran and found
        nothing.
        """
        iface = self._radio_iface()
        if iface is None:
            return []
        code, output = self._run(["iw", "dev", iface, "scan"])
        if code != 0:
            # At warning, not debug: `main()` logs at INFO, so the only
            # trace of a rung the implant can no longer reach was
            # invisible on the device it mattered on.
            logger.warning(
                "scout: the radio could not be scanned on %s (%s), so this "
                "document carries the last scan's SSIDs rather than an "
                "empty list -- 'none seen' would be a claim about the air "
                "and this is a fact about this process", iface,
                output.strip()[:200])
            return None
        return _parse_scan(output)

    # ── the capture ──

    def capture_slice(self, seconds: int = _CAPTURE_SLICE) -> None:
        """Sniff the bridge for a few seconds. Never raises.

        Its own narrow capture with `BPF_FILTER`, not the sniffer's pcaps
        and not a callback into `BridgeTap`: see the module docstring.

        **`inbound and ...`, which is what keeps this implant's own
        traffic out of the host's evidence.** `conf.L2listen` keeps
        locally-originated frames, and after rung 4 the bridge wears the
        host's address -- so the implant's own frames and the host's
        carry the *same* source MAC and no reading of an address can
        separate them. Two comments in this package said that limit
        could not be closed; it closes here, because libpcap can filter
        on the kernel's own `PACKET_OUTGOING`. Without it, taking the
        identity turned the scout from blind into a leak: measured, its
        own proxy password into `way_out_borrow.json` and the team
        server's SNI into `way_out_scout.json`, on a device built to be
        recovered.

        **libpcap does not ignore the keyword**, which an earlier draft
        of this comment claimed: it compiles it or it refuses the whole
        filter, and a refused filter costs the *entire* capture -- one
        warning a slice and an empty document for the life of the
        deployment, which is the same false negative this feature has
        already shipped twice. So a refusal drops this process back to
        the bare filter for every later slice, which is also the only
        arrangement in which `Evidence.own_mac` is really the second
        line. On Linux, where this runs, `inbound` compiles on every
        interface type -- measured.
        """
        from scapy.all import sniff
        wanted = self._capture_filter
        try:
            sniff(iface=self.bridge, filter=wanted, store=False,
                  prn=self.observe, timeout=seconds,
                  stop_filter=lambda _packet: not self._running)
        except Exception as exc:
            logger.warning("scout: the capture on %s stopped: %s",
                           self.bridge, exc)
            if wanted != BPF_FILTER and not self._filter_compiles(wanted):
                # **Only when the filter is the thing that failed**,
                # which this inferred from "`sniff` raised" -- a
                # statement about this process read as a statement about
                # libpcap. Measured: the keyword compiles on every
                # interface this will ever run on, and the thing that
                # actually raised in testing was `Interface 'br0' not
                # found`, which is reachable on an ordinary boot. The
                # scout unit is `After=raccoon-implant.service`, which
                # is ordering and not readiness, and `main.py` builds
                # the bridge with nine `ip` commands after its own exec
                # -- so a reboot *during* an outage has the scout
                # capturing before `br0` exists, and this dropped the
                # one direction the page promises in bold, silently and
                # for the life of the process. A `systemctl restart
                # raccoon-implant` does it too, because `bridge_tap`
                # deletes the bridge on the way down.
                #
                # The consequence is the leak this method's own
                # docstring describes: after rung 4 the bridge wears the
                # host's MAC, so `own_mac` cannot tell this implant's
                # frames from the host's, and the implant's own proxy
                # password and the team server's name become the host's
                # evidence.
                logger.warning(
                    "scout: this libpcap refused 'inbound', so the next "
                    "capture drops it from the filter -- every slice until "
                    "now collected nothing, and without it a frame this "
                    "implant sent on %s is kept, which only "
                    "Evidence.own_mac then drops, and it cannot once rung 4 "
                    "is active", self.bridge)
                self._capture_filter = BPF_FILTER

    def _filter_compiles(self, wanted: str) -> bool:
        """Whether libpcap takes this filter. True when it cannot be asked.

        The question the drop-back used to answer by inference.

        **Asked twice, with everything but the filter held constant.**
        One compile cannot tell "libpcap refuses this keyword" from
        "there is no such interface" -- and the second is the state that
        made the inference wrong in the first place, so a single answer
        would have replaced one wrong inference with another. A filter
        libpcap certainly knows is compiled against the same interface:
        if that fails too, the interface is the problem and `inbound`
        stays.
        
        Not `linktype=` instead, though it looks tidier: measured, this
        libpcap's support for `inbound` on `DLT_EN10MB` differs between
        the platform this runs on and the platform it is developed on,
        so that form would answer a question about the wrong host and
        make this method's verdict depend on where it executes.

        `True` for "could not be asked" -- a scapy without the helper --
        because the filter is not what failed then either, and keeping
        `inbound` is the side that does not leak.
        """
        try:
            from scapy.arch.common import compile_filter
        except ImportError:
            return True
        try:
            compile_filter(wanted, iface=self.bridge)
            return True
        except Exception as exc:
            try:
                compile_filter("ip", iface=self.bridge)
            except Exception:
                logger.warning(
                    "scout: libpcap could not be asked about the filter on "
                    "%s (%s), so 'inbound' is kept", self.bridge, exc)
                return True
            logger.warning(
                "scout: this libpcap will not compile %r on %s (%s)",
                wanted, self.bridge, exc)
            return False

    def run(self, interval: float) -> None:
        """Collect and publish for as long as the beacon is stuck.

        The loop sleeps while the implant is healthy, so the cost of this
        process on an implant that never loses its channel is one
        `read_state` per interval.
        """
        self._scan_interval = max(float(interval), float(_SCAN_EVERY))
        while self._running:
            if self.wanted():
                self.capture_slice()
                self.publish_once()
                # On a clock, and that is the cost control. Without this
                # the loop captured continuously and scanned the radio
                # every capture slice, for as long as the outage lasted --
                # on a device whose whole budget is about 13 W and which
                # is already bridging. The slice already spent part of the
                # interval, so only the rest is waited out.
                self._sleep(max(1.0, interval - _CAPTURE_SLICE))
            else:
                # A window that closed is a window whose evidence is spent:
                # the next one starts from nothing, or a failure from three
                # outages ago would drive a decision today. The captured
                # password goes with it -- it is the one file in this
                # handoff that carries a secret, the beacon removes its own
                # window when a leg delivers and then stops writing, so
                # nothing else here would ever have removed it.
                #
                # `_forget` and not a second copy of it, because this arm
                # is only *one* of the two ways a window ends: the other is
                # a window that turned over between two of these polls,
                # which this arm cannot see at all. `_window_turned` has
                # that story.
                #
                # **Once per window, and not once per poll.** This arm
                # runs every 30 s for the whole life of a healthy implant,
                # and `_forget` re-reads the bridge -- a `bridge fdb show`
                # **subprocess** -- and unlinks two files: on every poll
                # that was 2,880 process spawns a day on a 13 W device,
                # against this loop's own stated cost of one `read_state`
                # per interval.
                #
                # `_swept` and not `_window`, because "a transition this
                # process watched" is only one of three ways a window
                # ends. A reboot of a *healthy* implant leaves the last
                # outage's files and starts a scout that never sees a
                # window -- so a captured proxy password sat there until
                # somebody reimaged the device, which is the artefact
                # `docs/WAY_OUT.md` tells the operator to look for first.
                # And a window with no `opened` stamp never moves
                # `_window` at all, so on the condition this replaced
                # only the *first* such window was ever swept.
                if not self._swept:
                    self._forget()
                    self._window = None
                    self._swept = True
                self._sleep(min(interval, 30))

    def _sleep(self, seconds: float) -> None:
        """The one place this process waits, so a test can stand in for it.

        On the event rather than on the clock, so `stop()` ends it: the
        stuck arm waits 435 seconds at the shipped freshness window, and
        `systemctl stop` would otherwise sit through it.
        """
        self._stopping.wait(seconds)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="The Raccoon implant's way-out scout")
    parser.add_argument("-c", "--config", help="Path to raccoon.yaml")
    args = parser.parse_args(argv)

    import yaml
    from software.c2.beacon import read_way_out_policy

    paths = [args.config, "/opt/raccoon/configs/raccoon.yaml",
             os.path.join(os.path.dirname(__file__), "..", "..", "configs",
                          "raccoon.yaml")]
    config = None
    for path in paths:
        if path and os.path.exists(path):
            with open(path) as handle:
                config = yaml.safe_load(handle) or {}
            break
    if config is None:
        print("No config file found", file=sys.stderr)
        return 1

    policy = read_way_out_policy((config.get("c2") or {}).get("way_out"))
    if not policy["enabled"] or not policy["state_dir"]:
        # Not an error. The scout ships with the feature off, and a unit
        # that exited 1 would restart for ever on a drop box that simply
        # does not want it.
        print("c2.way_out is off: the scout has nothing to do",
              file=sys.stderr)
        return 0

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [scout] %(levelname)s %(message)s")
    scout = Scout(config, policy["state_dir"])
    # **`stop()` has a caller now.** It is what ends the capture slice --
    # `capture_slice` passes `stop_filter=lambda _: not self._running` --
    # and nothing in production set the flag, so `systemctl stop` killed
    # the process mid-slice and the method was a test seam wearing a
    # production name. `SIGTERM` is what systemd sends first.
    def asked_to_stop(_signum, _frame):
        logger.info("scout: asked to stop; ending the capture")
        scout.stop()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, asked_to_stop)
        except (ValueError, OSError):            # pragma: no cover
            # Not the main thread, which is where a test may reach this.
            pass
    # Half the freshness window, so a published document is never stale by
    # the time the beacon's next cycle reads it.
    scout.run(max(1.0, policy["document_max_age_seconds"] / 2.0))
    # **And the window's files go with a clean stop.** `_forget` is what
    # removes the document and the borrow file -- the one that holds a
    # third party's captured proxy password -- and nothing called it on
    # the way out, so a `systemctl stop` during an outage left that file
    # on the disk until somebody reimaged the device. The page tells a
    # reader pulling a device to look for exactly that file.
    scout.forget_the_window()
    return 0


if __name__ == "__main__":
    sys.exit(main())
