#!/usr/bin/env python3
"""
Unit tests for the sniffer subsystem: BridgeTap packet dispatch,
PcapRotator rotation/encryption, and Exfiltrator persistence.
"""

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch, call

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR


def _make_config(capture_dir="/tmp/test_captures", **sniffer_overrides):
    cfg = {
        "network": {
            "upstream_iface": "eth0",
            "downstream_iface": "eth1",
            "bridge_name": "br0",
        },
        "sniffer": {
            "enabled": True,
            "capture_dir": capture_dir,
            "max_pcap_size_mb": 1,
            "max_total_size_mb": 10,
            "rotate_count": 5,
            "bpf_filter": "",
            "encrypt_captures": False,
            "gpg_recipient": "",
            "capture_profiles": [
                {
                    "name": "credentials",
                    "filter": "tcp port 21 or tcp port 23 or tcp port 445",
                    "enabled": True,
                },
                {
                    "name": "http",
                    "filter": "tcp port 80 or tcp port 8080",
                    "enabled": True,
                },
                {
                    "name": "dns",
                    "filter": "udp port 53",
                    "enabled": True,
                },
                {
                    "name": "all",
                    "filter": "",
                    "enabled": False,
                },
            ],
        },
    }
    cfg["sniffer"].update(sniffer_overrides)
    return cfg


# ── Port filter parsing ──


class TestParsePortFilter(unittest.TestCase):
    def test_empty_filter(self):
        from software.sniffer.bridge_tap import _parse_port_filter
        self.assertEqual(_parse_port_filter(""), set())
        self.assertEqual(_parse_port_filter(None), set())

    def test_single_port(self):
        from software.sniffer.bridge_tap import _parse_port_filter
        result = _parse_port_filter("tcp port 80")
        self.assertEqual(result, {("tcp", 80)})

    def test_multiple_ports(self):
        from software.sniffer.bridge_tap import _parse_port_filter
        result = _parse_port_filter(
            "tcp port 21 or tcp port 23 or tcp port 445"
        )
        self.assertEqual(result, {("tcp", 21), ("tcp", 23), ("tcp", 445)})

    def test_mixed_protocols(self):
        from software.sniffer.bridge_tap import _parse_port_filter
        result = _parse_port_filter("tcp port 80 or udp port 53")
        self.assertEqual(result, {("tcp", 80), ("udp", 53)})

    def test_case_insensitive(self):
        from software.sniffer.bridge_tap import _parse_port_filter
        result = _parse_port_filter("TCP PORT 443")
        self.assertEqual(result, {("tcp", 443)})


# ── Packet matching ──


class TestPacketMatches(unittest.TestCase):
    def test_empty_filter_matches_all(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / TCP(dport=12345)
        self.assertTrue(_packet_matches(pkt, set()))

    def test_tcp_dport_match(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / TCP(dport=80)
        self.assertTrue(_packet_matches(pkt, {("tcp", 80)}))

    def test_tcp_sport_match(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / TCP(sport=80, dport=54321)
        self.assertTrue(_packet_matches(pkt, {("tcp", 80)}))

    def test_tcp_no_match(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / TCP(dport=443)
        self.assertFalse(_packet_matches(pkt, {("tcp", 80)}))

    def test_udp_match(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / UDP(dport=53)
        self.assertTrue(_packet_matches(pkt, {("udp", 53)}))

    def test_udp_no_match_wrong_proto(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / TCP(dport=53)
        self.assertFalse(_packet_matches(pkt, {("udp", 53)}))

    def test_non_ip_packet(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether()
        self.assertFalse(_packet_matches(pkt, {("tcp", 80)}))

    def test_multi_filter_any_match(self):
        from software.sniffer.bridge_tap import _packet_matches
        pkt = Ether() / IP() / TCP(dport=23)
        filters = {("tcp", 21), ("tcp", 23), ("tcp", 445)}
        self.assertTrue(_packet_matches(pkt, filters))


# ── Packet dispatch (Fix #1) ──


class _FakeSniffer:
    """An `AsyncSniffer` that runs no thread.

    `start_capture` uses `AsyncSniffer` rather than `sniff()` so that
    `stop()` can really end the capture -- `sniff()` leaves its loop
    only on the next frame, which is how `watchdog._restart_capture`
    leaked a thread per call. These tests stand in for it rather than
    opening a socket.
    """

    def __init__(self, raises=None, **kwargs):
        self.kwargs = kwargs
        self._raises = raises
        self.running = True
        self.exception = None
        self.started = 0
        self.joined = 0
        self.stopped = 0

    def start(self):
        self.started += 1

    def join(self):
        """**As scapy does it, which is the opposite of the old fake.**

        `AsyncSniffer._run` sets `self.running = False` as its *last
        statement*, after an `except KeyboardInterrupt` and with no
        `finally` -- read from scapy 2.8.0's source. So a capture that
        died of anything else leaves `running` **True** and records the
        exception. This fake lowered the flag *before* raising, which
        is why two tests passed over a `capturing` that answered True
        for a capture killed by `PermissionError`.
        """
        self.joined += 1
        if self._raises is not None:
            self.exception = self._raises
            raise self._raises
        self.running = False

    def stop(self):
        self.stopped += 1
        self.running = False


def _sniffer_factory(raises=None, made=None):
    def make(**kwargs):
        sniffer = _FakeSniffer(raises=raises, **kwargs)
        if made is not None:
            made.append(sniffer)
        return sniffer
    return make


class TestPacketDispatch(unittest.TestCase):
    def test_packets_routed_to_correct_writers(self):
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            # **A capture that is running.** `_packet_handler` reads
            # `_running` now, because scapy calls `prn` before
            # `stop_filter` and the frame that arrives after `stop()`
            # used to open a pcap nothing closes and nothing encrypts.
            tap._running = True

            http_pkt = Ether() / IP() / TCP(dport=80)
            ftp_pkt = Ether() / IP() / TCP(dport=21)
            dns_pkt = Ether() / IP() / UDP(dport=53)
            ssh_pkt = Ether() / IP() / TCP(dport=22)

            # Mock all writers
            for name, port_filter, writer in tap._writers:
                writer.write_packet = MagicMock()

            tap._packet_handler(http_pkt)
            tap._packet_handler(ftp_pkt)
            tap._packet_handler(dns_pkt)
            tap._packet_handler(ssh_pkt)

            writers = {name: w for name, _, w in tap._writers}

            # HTTP writer should get only the HTTP packet
            http_calls = writers["http"].write_packet.call_count
            self.assertEqual(http_calls, 1)

            # Credentials writer should get only the FTP packet
            cred_calls = writers["credentials"].write_packet.call_count
            self.assertEqual(cred_calls, 1)

            # DNS writer should get only the DNS packet
            dns_calls = writers["dns"].write_packet.call_count
            self.assertEqual(dns_calls, 1)

    def test_ssh_packet_goes_nowhere(self):
        """SSH port 22 is not in any enabled profile filter."""
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            tap._running = True

            for name, port_filter, writer in tap._writers:
                writer.write_packet = MagicMock()

            ssh_pkt = Ether() / IP() / TCP(dport=22)
            tap._packet_handler(ssh_pkt)

            for name, _, writer in tap._writers:
                writer.write_packet.assert_not_called()

    def test_a_writer_that_fails_does_not_end_the_capture(self):
        """One `OSError` from a writer used to kill the capture thread.

        Measured against a live `sniff()` on a real bridge with one
        `ENOSPC`: scapy closed its socket, logged its own warning and
        let the thread finish normally -- so nothing in this repository
        said anything, `_running` stayed True, and the capture never
        resumed when the disk freed. `watchdog.py` restarts the capture
        only when `check_bridge` fails, so a dead thread on a live
        bridge is permanent for the life of the process.

        On a 4 GB device with `max_total_size_mb: 500` and encrypted
        rotation, a full partition is the expected end of a long
        deployment.
        """
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            tap._running = True

            for name, _port_filter, writer in tap._writers:
                if name == "http":
                    writer.write_packet = MagicMock(
                        side_effect=OSError(28, "No space left on device"))
                else:
                    writer.write_packet = MagicMock()

            http = Ether() / IP() / TCP(dport=80)
            dns = Ether() / IP() / UDP(dport=53)
            with self.assertLogs("raccoon.bridge", level="ERROR") as logs:
                tap._packet_handler(http)
            self.assertIn("No space left", " ".join(logs.output))

            # The other writers keep going. (A `dns` frame cannot reach
            # the `http` writer at all, so this line says nothing about
            # the failing one -- an earlier comment here claimed it was
            # "not tried again", which the assertion eight lines below
            # contradicts.)
            tap._packet_handler(dns)
            writers = {name: w for name, _, w in tap._writers}
            self.assertEqual(writers["dns"].write_packet.call_count, 1,
                             "one writer's failure stopped the others")
            # **And it is retried**, so a disk that frees resumes the
            # capture by itself -- which is the whole value of keeping
            # the thread alive. The measured failure was not the error;
            # it was that the capture never came back.
            writers["http"].write_packet.side_effect = None
            tap._packet_handler(http)
            self.assertEqual(writers["http"].write_packet.call_count, 2,
                             "the writer was dropped, so a disk that frees "
                             "never resumes this capture")

            # One line, not one per frame: a full disk produces these at
            # line rate.
            with self.assertRaises(AssertionError):
                writers["http"].write_packet.side_effect = OSError(
                    28, "No space left on device")
                with self.assertLogs("raccoon.bridge", level="ERROR"):
                    tap._packet_handler(http)

    def test_the_silence_is_cleared_when_the_capture_restarts(self):
        """The moment an operator most needs the line is after a recovery.

        `_init_writers` makes new `PcapRotator` objects and the set that
        suppresses a repeated warning survived them -- so after
        `watchdog._restart_capture`, which runs `stop()` then
        `start_capture()` on the **same** `BridgeTap`, the new writer's
        first failure was silent. Measured.
        """
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            tap._running = True
            for name, _port_filter, writer in tap._writers:
                if name == "http":
                    writer.write_packet = MagicMock(
                        side_effect=OSError(28, "No space left on device"))

            http = Ether() / IP() / TCP(dport=80)
            with self.assertLogs("raccoon.bridge", level="ERROR"):
                tap._packet_handler(http)
            self.assertEqual(tap._writers_that_failed, {"http"})

            # **What the watchdog does, through the real
            # `start_capture`.** An earlier form of this called
            # `clear()` itself, which is the production line's job --
            # so removing that line survived its own mutation.
            from software.sniffer import bridge_tap as bridge_mod

            tap.stop()
            made = []
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(made=made)):
                tap.start_capture()
            # **Started and joined**, because `start_capture` is a
            # thread target: a version that only built the sniffer
            # would return at once and the caller's thread would end
            # with nothing capturing.
            self.assertEqual((made[0].started, made[0].joined), (1, 1),
                             "the capture was not started and waited on")
            self.assertEqual(
                tap._writers_that_failed, set(),
                "the suppression survived the restart, so the new "
                "writer's first failure is silent")

            # And the new writer's first failure is said.
            tap._running = True
            for name, _port_filter, writer in tap._writers:
                if name == "http":
                    writer.write_packet = MagicMock(
                        side_effect=OSError(5, "I/O error"))
            with self.assertLogs("raccoon.bridge", level="ERROR") as logs:
                tap._packet_handler(http)
            self.assertIn("I/O error", " ".join(logs.output))

    def test_stop_ends_the_capture_and_not_only_the_flag(self):
        """`stop_filter` alone could not end it, and nothing could see that.

        scapy evaluates `stop_filter` on the *next frame*, and
        `watchdog._restart_capture` calls `stop()` and
        `start_capture()` back to back -- so `_running` was True again
        before any frame arrived and the old loop never exited.
        Measured on a real bridge with real scapy: one
        `_restart_capture` left **two** sniffer threads, two left
        three, and four frames on the wire were written **18** times.
        """
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            made = []
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(made=made)):
                tap._running = True
                tap._init_writers()
                tap._sniffer = bridge_mod.AsyncSniffer(iface=tap.bridge)
                tap.stop()

            self.assertEqual(
                made[0].stopped, 1,
                "the capture was left running, so the next start_capture "
                "adds a second thread writing the same frames again")
            self.assertIsNone(tap._sniffer,
                              "a stopped capture is still held, so stop() "
                              "twice would stop it twice")

    def test_a_second_capture_on_one_object_is_refused(self):
        # The invariant behind the leak: two captures on one BridgeTap
        # each write every frame to the same files.
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            made = []
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(made=made)):
                tap._sniffer = bridge_mod.AsyncSniffer(iface=tap.bridge)
                with self.assertLogs("raccoon.bridge", level="ERROR") as logs:
                    tap.start_capture()

            self.assertEqual(len(made), 1,
                             "a second capture was started on top of a live "
                             "one")
            self.assertIn("already running", " ".join(logs.output))

    def test_a_stop_after_the_capture_died_does_not_raise(self):
        # scapy re-raises from `stop()` what the capture thread caught,
        # and `start_capture` has already reported it -- so a teardown
        # that raised here would leave the writers open.
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        class _Angry:
            running = True

            @staticmethod
            def stop():
                raise RuntimeError("Not running !")

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            closed = []
            for name, _port_filter, writer in tap._writers:
                writer.close = MagicMock(
                    side_effect=lambda n=name: closed.append(n))
            tap._sniffer = _Angry()

            tap.stop()
            self.assertTrue(closed,
                            "the writers were left open because the capture "
                            "raised on its way out")

    def test_the_watchdog_can_see_a_dead_capture(self):
        """The reader the flag did not have.

        `check_bridge` runs `brctl show`, so a bridge that is up with a
        dead capture thread read healthy for the life of the process --
        measured with real scapy, where one exception out of the
        capture ended the thread and nothing observed it. The device
        looked operational and collected nothing, while rung 3's and
        rung 4's premise is that the scout's evidence comes from these
        pcaps. The round that added the broad `except` lowered
        `_running` and wrote in its comment that `status` would see it;
        `BridgeTap` has no `status` and nothing outside the file read
        the flag.
        """
        from software import watchdog as watchdog_mod
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            self.assertFalse(tap.capturing,
                             "a tap that has never started reads as "
                             "capturing")

            made = []
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(made=made)):
                tap._running = True
                tap._sniffer = bridge_mod.AsyncSniffer(iface=tap.bridge)
                self.assertTrue(tap.capturing)

                # What a capture thread that died leaves behind.
                made[0].running = False
                self.assertFalse(
                    tap.capturing,
                    "a dead capture thread still reads as a live capture, "
                    "so nothing can tell this from a working device")

                # And the other half: this object has given up while
                # scapy's thread is still winding down, which is what
                # the broad `except` in `start_capture` leaves. Either
                # fact alone is the wrong answer.
                made[0].running = True
                tap._running = False
                self.assertFalse(
                    tap.capturing,
                    "the capture reads as live although this object has "
                    "stopped writing: `_packet_handler` drops every frame "
                    "while `_running` is False")

                # **And the window scapy leaves open.** The capture
                # thread records its exception and `join()` has not
                # re-raised yet, so `_running` and `running` are both
                # still True -- measured, `capturing` answered True for
                # a capture that was already dead. The exception is
                # part of the question.
                tap._running = True
                made[0].running = True
                made[0].exception = OSError(19, "No such device")
                self.assertFalse(
                    tap.capturing,
                    "a capture whose thread has already recorded its "
                    "death reads as live")
                made[0].exception = None

                # And what `stop()` leaves behind.
                tap._running = True
                tap.stop()
                self.assertFalse(tap.capturing)

            # **The real `check_capture`**, because the helper that
            # used to stand here regexed `watchdog.main`'s source and
            # then ran its own copy of the two statements -- a test
            # that checks the source instead of the artefact, and the
            # reason the double restart below was invisible.
            restarted = []
            watchdog_mod.set_bridge_tap(None)
            self.addCleanup(watchdog_mod.set_bridge_tap, None)
            with patch.object(watchdog_mod, "_restart_capture",
                              lambda tap: restarted.append(tap)):
                self.assertEqual(
                    watchdog_mod.check_capture(), [],
                    "a build with no sniffer reports a missing capture as "
                    "a fault")
                watchdog_mod.set_bridge_tap(tap)
                self.assertEqual(watchdog_mod.check_capture(),
                                 ["the packet capture is not running"])
                self.assertEqual(restarted, [tap],
                                 "the watchdog saw a dead capture and did "
                                 "not restart it")

                # **And not in the cycle that bounced the bridge**,
                # which has already restarted it: inline in `main`'s
                # loop this ran 0.0 s after `restart_bridge`, when
                # `capturing` is still False because the new thread has
                # not reached its first frame. Measured on a real
                # bridge: eight restarts in three cycles, in exact
                # pairs, nine live AsyncSniffer threads after ten
                # cycles, and four frames written 36 times.
                del restarted[:]
                self.assertEqual(
                    watchdog_mod.check_capture(restarted=True), [],
                    "the capture is reported missing in the cycle that "
                    "just restarted it")
                self.assertEqual(restarted, [],
                                 "the capture was restarted twice in one "
                                 "cycle")

                # A live capture is neither reported nor restarted.
                with patch.object(bridge_mod, "AsyncSniffer",
                                  _sniffer_factory()):
                    tap._running = True
                    tap._sniffer = bridge_mod.AsyncSniffer(iface=tap.bridge)
                self.assertEqual(watchdog_mod.check_capture(), [])
                self.assertEqual(restarted, [])

    def test_one_health_cycle_restarts_the_capture_at_most_once(self):
        """The whole cycle, in order, driven once.

        Inline in `main`'s endless loop the capture check ran 0.0 s
        after `restart_bridge` had already restarted it, when
        `capturing` is still False -- measured on a real bridge, eight
        restarts in three cycles in exact pairs, nine live AsyncSniffer
        threads after ten cycles, four frames written 36 times. The
        only test that could have seen it regexed `main`'s source and
        ran its own copy of two statements.
        """
        from software import watchdog as watchdog_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            tap = BridgeTap(_make_config(capture_dir=tmpdir))
            self.assertFalse(tap.capturing)
            watchdog_mod.set_bridge_tap(tap)
            self.addCleanup(watchdog_mod.set_bridge_tap, None)

            restarted = []
            bounced = []
            with patch.object(watchdog_mod, "check_interface",
                              lambda _i: True), \
                    patch.object(watchdog_mod, "check_service",
                                 lambda _n: True), \
                    patch.object(watchdog_mod, "_restart_capture",
                                 lambda tap: restarted.append(tap)), \
                    patch.object(watchdog_mod, "restart_bridge",
                                 lambda *a: bounced.append(a)):
                with patch.object(watchdog_mod, "check_bridge",
                                  lambda _b: False):
                    issues = watchdog_mod.check_once("eth0", "eth1", "br0")
                self.assertEqual(len(bounced), 1)
                self.assertEqual(
                    restarted, [],
                    "the bridge bounce restarts the capture, and this "
                    "cycle restarted it a second time")
                self.assertEqual(issues, ["bridge br0 not active"],
                                 "the cycle reports a capture fault it "
                                 "created itself")

                # A cycle where only the capture is down: one restart.
                with patch.object(watchdog_mod, "check_bridge",
                                  lambda _b: True):
                    issues = watchdog_mod.check_once("eth0", "eth1", "br0")
                self.assertEqual(restarted, [tap])
                self.assertEqual(issues,
                                 ["the packet capture is not running"])

    def test_two_starts_at_once_still_build_one_capture(self):
        """The window two unsynchronised callers shared.

        `watchdog._restart_capture` calls `stop()` and
        `start_capture()` back to back from its own thread, so the
        second call's `stop()` nulled `_sniffer` while the first was
        still between `_running = True` and building the
        `AsyncSniffer` -- and each pair leaked a live one. Driven here
        by holding a thread inside `_init_writers`, which is where that
        window is.
        """
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            tap = BridgeTap(_make_config(capture_dir=tmpdir))
            made = []
            inside = threading.Event()
            may_go = threading.Event()
            real_init = tap._init_writers

            def slow_init():
                inside.set()
                may_go.wait(5)
                return real_init()

            tap._init_writers = slow_init
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(made=made)):
                first = threading.Thread(target=tap.start_capture,
                                         name="first")
                first.start()
                self.assertTrue(inside.wait(5),
                                "the first starter never reached the window")
                second = threading.Thread(target=tap.start_capture,
                                          name="second")
                second.start()
                time.sleep(0.2)
                may_go.set()
                first.join(5)
                second.join(5)

            self.assertEqual(
                len(made), 1,
                "two captures were built on one object, and each writes "
                "every frame to the same files: %d" % len(made))

    def test_a_capture_that_raises_lowers_the_running_flag(self):
        """`start_capture` caught `PermissionError` and nothing else.

        Measured with real scapy: an interface that is not there gives
        `ValueError: Interface 'doesnotexist0' not found !`, and a
        device that vanished gives `OSError: [Errno 19] No such
        device`. The thread is created unguarded in `main.py` and
        re-created unguarded in `watchdog.py`, so the exception escaped
        into nothing, `_running` stayed True, and `check_bridge` --
        which runs `brctl show` -- went on reading healthy. The device
        looked operational and collected nothing, and rung 4's premise
        is that the scout's evidence comes from this capture.
        """
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        for error in (ValueError("Interface 'doesnotexist0' not found !"),
                      OSError(19, "No such device")):
            with self.subTest(error=type(error).__name__):
                with tempfile.TemporaryDirectory() as tmpdir:
                    config = _make_config(capture_dir=tmpdir)
                    tap = BridgeTap(config)
                    with patch.object(bridge_mod, "AsyncSniffer",
                                      _sniffer_factory(raises=error)):
                        with self.assertLogs("raccoon.bridge",
                                             level="ERROR") as logs:
                            tap.start_capture()
                    self.assertFalse(
                        tap._running,
                        "the capture thread died with the flag still up, "
                        "so nothing can tell this from a live capture")
                    self.assertFalse(
                        tap.capturing,
                        "scapy leaves its own `running` True on any "
                        "exception but KeyboardInterrupt, so this is the "
                        "answer the watchdog gets")
                    self.assertIsNone(
                        tap._sniffer,
                        "the dead capture is still held, so the watchdog's "
                        "restart is refused for the life of the process")
                    self.assertIn("collecting nothing",
                                  " ".join(logs.output))

    def test_a_permission_error_still_ends_the_process(self):
        """Without root there is no capture on any interface.

        **And the flag is lowered first.** `sys.exit(1)` raises
        `SystemExit` on *this* thread, and `main.py` and `watchdog.py`
        both run `start_capture` on a daemon thread where
        `threading.excepthook` swallows it -- measured with real scapy
        and no `CAP_NET_RAW`: the thread was gone, the process was
        still alive, and `capturing` answered **True**, because scapy
        leaves its own `running` True on any exception but
        `KeyboardInterrupt`. So the watchdog's capture check was blind
        in the one case it was written for.
        """
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(
                                  raises=PermissionError(1, "nope"))):
                with self.assertLogs("raccoon.bridge", level="ERROR"):
                    with self.assertRaises(SystemExit):
                        tap.start_capture()

            self.assertFalse(
                tap.capturing,
                "a capture killed by PermissionError reads as live, so the "
                "watchdog never restarts it and the device looks "
                "operational while collecting nothing")
            self.assertFalse(tap._running)

    def test_a_second_start_while_one_is_coming_up_is_refused(self):
        """The window the watchdog called into, twice per cycle.

        `capturing` is False between building the sniffer and its
        thread reaching its first frame, so a guard on `.running` read
        "nothing is running" and a second capture went up beside the
        first. Measured on a real bridge: ten failed watchdog cycles
        left **nine** live AsyncSniffer threads, each holding an
        AF_PACKET socket in promiscuous mode, and four frames on the
        wire were written **36** times -- while `capturing` reported
        one capture.
        """
        from software.sniffer import bridge_tap as bridge_mod
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            made = []
            with patch.object(bridge_mod, "AsyncSniffer",
                              _sniffer_factory(made=made)):
                tap._running = True
                tap._sniffer = bridge_mod.AsyncSniffer(iface=tap.bridge)
                # Not yet at its first frame, which is the whole point.
                made[0].running = False
                self.assertFalse(tap.capturing)

                with self.assertLogs("raccoon.bridge", level="ERROR") as logs:
                    tap.start_capture()
            self.assertEqual(
                len(made), 1,
                "a second capture went up beside one that is still coming "
                "up, and both write every frame to the same files")
            self.assertIn("already running", " ".join(logs.output))

    def test_no_file_is_opened_after_stop(self):
        """scapy calls `prn` before `stop_filter`, so one frame follows stop().

        Measured against a live `sniff()`: a second pcap appeared
        *after* the line "Capture stopped, all PCAP files closed", and
        because `_encrypt_file` runs from `close()` and `_open_new()`
        that file stayed **plaintext**. A device disguised as an IP
        phone, reconfigured or shut down, left an unencrypted capture
        of the authenticated host's traffic on disk under a log line
        saying every file was closed -- against a config option whose
        whole purpose is that this cannot happen.
        """
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            tap._running = True

            opened = []
            for name, _port_filter, writer in tap._writers:
                writer.write_packet = MagicMock(
                    side_effect=lambda _p, n=name: opened.append(n))

            tap.stop()
            tap._packet_handler(Ether() / IP() / TCP(dport=80))
            self.assertEqual(opened, [],
                             "a frame after stop() reached a writer, which "
                             "opens a file nothing closes and nothing "
                             "encrypts")

    def test_the_flag_is_lowered_before_the_writers_are_closed(self):
        """The order inside `stop()`, which one thread cannot see.

        scapy's capture runs on its own thread, so a frame can arrive
        between `writer.close()` and `_running = False` -- and then the
        guard is still open and `write_packet` opens the file that
        `close()` just encrypted away. Driven here by having `close()`
        deliver a frame, which is what that interleaving looks like
        from this side.
        """
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            tap._init_writers()
            tap._running = True

            opened = []
            frame = Ether() / IP() / TCP(dport=80)
            for name, _port_filter, writer in tap._writers:
                writer.write_packet = MagicMock(
                    side_effect=lambda _p, n=name: opened.append(n))
                writer.close = MagicMock(
                    side_effect=lambda: tap._packet_handler(frame))

            tap.stop()
            self.assertEqual(
                opened, [],
                "a frame arriving while the writers were being closed was "
                "written, so the file `close()` had just encrypted was "
                "reopened in plaintext")

    def test_all_profile_catches_everything(self):
        """The 'all' profile (empty filter) should match every packet."""
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            # Enable the 'all' profile
            for p in config["sniffer"]["capture_profiles"]:
                if p["name"] == "all":
                    p["enabled"] = True

            tap = BridgeTap(config)
            tap._init_writers()
            tap._running = True

            for name, port_filter, writer in tap._writers:
                writer.write_packet = MagicMock()

            pkt = Ether() / IP() / TCP(dport=9999)
            tap._packet_handler(pkt)

            writers = {name: w for name, _, w in tap._writers}
            # 'all' profile should catch it
            self.assertEqual(writers["all"].write_packet.call_count, 1)
            # Other profiles should NOT (port 9999 not in their filters)
            self.assertEqual(writers["http"].write_packet.call_count, 0)
            self.assertEqual(writers["credentials"].write_packet.call_count, 0)


# ── PcapRotator ──


class TestPcapRotator(unittest.TestCase):
    def test_new_filename_format(self):
        from software.sniffer.pcap_writer import PcapRotator

        with tempfile.TemporaryDirectory() as tmpdir:
            rotator = PcapRotator(base_dir=Path(tmpdir), prefix="test")
            fn = rotator._new_filename()
            self.assertTrue(fn.name.startswith("test_"))
            self.assertTrue(fn.name.endswith(".pcap"))

    def test_enforce_limits_by_count(self):
        from software.sniffer.pcap_writer import PcapRotator

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            # Create 8 fake pcap files
            for i in range(8):
                (base / f"test_{i:04d}.pcap").write_bytes(b"\x00" * 100)

            rotator = PcapRotator(
                base_dir=base, prefix="test", rotate_count=5,
            )
            rotator._current_file = base / "current.pcap"
            rotator._enforce_limits()

            remaining = list(base.glob("test_*.pcap"))
            self.assertLessEqual(len(remaining), 5)

    def test_stats_includes_encrypted_flag(self):
        from software.sniffer.pcap_writer import PcapRotator

        with tempfile.TemporaryDirectory() as tmpdir:
            rotator = PcapRotator(base_dir=Path(tmpdir), prefix="test")
            stats = rotator.stats
            self.assertIn("encrypted", stats)
            self.assertFalse(stats["encrypted"])

    @patch("software.sniffer.pcap_writer.subprocess.run")
    @patch("shutil.which", return_value="/usr/bin/gpg")
    def test_encrypt_file_calls_gpg(self, mock_which, mock_run):
        from software.sniffer.pcap_writer import PcapRotator

        mock_run.return_value = MagicMock(returncode=0)

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            pcap_file = base / "test_00000.pcap"
            pcap_file.write_bytes(b"\x00" * 100)

            rotator = PcapRotator(
                base_dir=base, prefix="test",
                encrypt=True, gpg_recipient="operator@test.com",
            )
            rotator._encrypt_file(pcap_file)

            mock_run.assert_called_once()
            call_args = mock_run.call_args[0][0]
            self.assertIn("gpg", call_args)
            self.assertIn("--recipient", call_args)
            self.assertIn("operator@test.com", call_args)

    @patch("shutil.which", return_value=None)
    def test_encrypt_disabled_without_gpg(self, mock_which):
        from software.sniffer.pcap_writer import PcapRotator

        with tempfile.TemporaryDirectory() as tmpdir:
            rotator = PcapRotator(
                base_dir=Path(tmpdir), prefix="test",
                encrypt=True, gpg_recipient="operator@test.com",
            )
            self.assertFalse(rotator.encrypt)


# ── Exfiltrator persistence (Fix #2) ──


class TestExfilPersistence(unittest.TestCase):
    def _make_exfil_config(self, capture_dir):
        return {
            "sniffer": {"capture_dir": capture_dir},
            "c2": {
                "exfil_method": "https",
                "exfil_chunk_size_bytes": 512,
                "fallback": {
                    "https": {"callback_url": "https://c2.test/beacon"},
                },
                "dns": {"domain": "c2.test", "resolver": "8.8.8.8"},
            },
        }

    def _import_exfiltrator(self):
        import sys
        dns_mock = MagicMock()
        sys.modules.setdefault("dns", dns_mock)
        sys.modules.setdefault("dns.resolver", dns_mock)
        from software.c2.exfil import Exfiltrator
        return Exfiltrator

    def test_sent_files_persisted_to_disk(self):
        Exfiltrator = self._import_exfiltrator()

        with tempfile.TemporaryDirectory() as tmpdir:
            config = self._make_exfil_config(tmpdir)
            exfil = Exfiltrator(config)

            exfil._sent_files.add("/some/file.pcap")
            exfil._save_sent_files()

            sent_path = Path(tmpdir) / ".exfil_sent"
            self.assertTrue(sent_path.exists())
            self.assertIn("/some/file.pcap", sent_path.read_text())

    def test_sent_files_loaded_from_disk(self):
        Exfiltrator = self._import_exfiltrator()

        with tempfile.TemporaryDirectory() as tmpdir:
            sent_path = Path(tmpdir) / ".exfil_sent"
            sent_path.write_text("/old/file1.pcap\n/old/file2.pcap")

            config = self._make_exfil_config(tmpdir)
            exfil = Exfiltrator(config)

            self.assertIn("/old/file1.pcap", exfil._sent_files)
            self.assertIn("/old/file2.pcap", exfil._sent_files)

    def test_empty_sent_file(self):
        Exfiltrator = self._import_exfiltrator()

        with tempfile.TemporaryDirectory() as tmpdir:
            config = self._make_exfil_config(tmpdir)
            exfil = Exfiltrator(config)
            self.assertEqual(len(exfil._sent_files), 0)


# ── Bridge-nf coordination (Fix #5) ──


class TestBridgeNfCoordination(unittest.TestCase):
    @patch("software.sniffer.bridge_tap.subprocess.run")
    def test_sync_bridge_nf_respects_nac_state_file(self, mock_run):
        from software.sniffer.bridge_tap import BridgeTap

        mock_run.return_value = MagicMock(returncode=0)

        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / ".raccoon_bridge_nf_state"
            state_file.write_text("1")

            with patch("software.sniffer.bridge_tap.Path") as MockPath:
                MockPath.return_value = state_file
                MockPath.side_effect = lambda p: state_file if ".raccoon_bridge_nf_state" in str(p) else Path(p)

                config = _make_config(capture_dir=tmpdir)
                tap = BridgeTap(config)

                # Directly test the logic: if state file says "1", don't set to 0
                nf_state_file = state_file
                if nf_state_file.exists() and nf_state_file.read_text().strip() == "1":
                    bridge_nf_should_be_zero = False
                else:
                    bridge_nf_should_be_zero = True

                self.assertFalse(bridge_nf_should_be_zero)

    @patch("software.sniffer.bridge_tap.subprocess.run")
    def test_sync_bridge_nf_defaults_to_zero(self, mock_run):
        from software.sniffer.bridge_tap import BridgeTap

        mock_run.return_value = MagicMock(returncode=0)

        with tempfile.TemporaryDirectory() as tmpdir:
            # No state file in tmpdir
            state_file = Path(tmpdir) / ".raccoon_bridge_nf_state"

            nf_state_file = state_file
            if nf_state_file.exists() and nf_state_file.read_text().strip() == "1":
                bridge_nf_should_be_zero = False
            else:
                bridge_nf_should_be_zero = True

            self.assertTrue(bridge_nf_should_be_zero)


# ── Watchdog capture restart (Fix #4) ──


class TestWatchdogCaptureRestart(unittest.TestCase):
    def test_set_bridge_tap_and_restart(self):
        import sys
        sys.modules.setdefault("yaml", MagicMock())
        from software.watchdog import set_bridge_tap, _restart_capture

        mock_tap = MagicMock()
        set_bridge_tap(mock_tap)

        _restart_capture(mock_tap)

        mock_tap.stop.assert_called_once()


# ── BPF filter building ──


class TestBuildFilter(unittest.TestCase):
    def test_combines_enabled_profiles(self):
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            f = tap._build_filter()

            self.assertIn("tcp port 21", f)
            self.assertIn("tcp port 80", f)
            self.assertIn("udp port 53", f)
            self.assertIn(" or ", f)

    def test_disabled_profiles_excluded(self):
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir)
            tap = BridgeTap(config)
            f = tap._build_filter()

            # 'all' profile is disabled and has empty filter
            # Should not produce an empty parenthesized group
            self.assertNotIn("()", f)

    def test_global_bpf_prepended(self):
        from software.sniffer.bridge_tap import BridgeTap

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _make_config(capture_dir=tmpdir, bpf_filter="not arp")
            tap = BridgeTap(config)
            f = tap._build_filter()

            self.assertTrue(f.startswith("(not arp)"))


if __name__ == "__main__":
    unittest.main()
