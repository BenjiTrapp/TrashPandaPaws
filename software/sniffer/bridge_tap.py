#!/usr/bin/env python3
"""
Transparent Ethernet bridge tap.
Bridges two interfaces at L2 and captures traffic via BPF filters.
"""

import re
import subprocess
import logging
import shlex
import sys
import threading
from pathlib import Path

from scapy.all import AsyncSniffer, Ether, IP, TCP, UDP
from software.sniffer.pcap_writer import PcapRotator

logger = logging.getLogger("raccoon.bridge")


def _parse_port_filter(bpf: str) -> set[tuple[str, int]]:
    """Parse a simple BPF port filter into a set of (proto, port) pairs.

    Handles filters like:
      'tcp port 21 or tcp port 23 or udp port 53'
      'tcp port 80 or tcp port 8080'
    Returns {('tcp', 21), ('tcp', 23), ('udp', 53)} etc.
    An empty filter means 'match all'.
    """
    if not bpf or not bpf.strip():
        return set()
    pairs = set()
    for m in re.finditer(r"(tcp|udp)\s+port\s+(\d+)", bpf, re.I):
        pairs.add((m.group(1).lower(), int(m.group(2))))
    return pairs


def _packet_matches(pkt, port_filter: set[tuple[str, int]]) -> bool:
    """Check if a packet matches a set of (proto, port) pairs."""
    if not port_filter:
        return True
    if not pkt.haslayer(IP):
        return False
    for proto, port in port_filter:
        if proto == "tcp" and pkt.haslayer(TCP):
            tcp = pkt[TCP]
            if tcp.sport == port or tcp.dport == port:
                return True
        elif proto == "udp" and pkt.haslayer(UDP):
            udp = pkt[UDP]
            if udp.sport == port or udp.dport == port:
                return True
    return False


class BridgeTap:
    def __init__(self, config: dict):
        self.upstream = config["network"]["upstream_iface"]
        self.downstream = config["network"]["downstream_iface"]
        self.bridge = config["network"]["bridge_name"]
        self.capture_dir = Path(config["sniffer"]["capture_dir"])
        self.profiles = config["sniffer"].get("capture_profiles", [])
        self.bpf_filter = config["sniffer"].get("bpf_filter", "")
        self.max_pcap_mb = config["sniffer"].get("max_pcap_size_mb", 50)
        self.max_total_mb = config["sniffer"].get("max_total_size_mb", 500)
        self.rotate_count = config["sniffer"].get("rotate_count", 10)
        self.encrypt_captures = config["sniffer"].get("encrypt_captures", False)
        self.gpg_recipient = config["sniffer"].get("gpg_recipient", "")
        self._running = False
        self._writers: list[tuple[str, set, PcapRotator]] = []
        # Writers whose first failure has been reported. A full disk
        # produces a frame's worth of errors a second, and the log is
        # the one place an operator can still see anything.
        self._writers_that_failed: set = set()
        # The live capture, so that `stop()` can really end it. See
        # `start_capture`.
        self._sniffer = None
        # **One capture at a time, enforced.** `stop()` and
        # `start_capture` both write `_running` and `_sniffer`, and the
        # watchdog calls them back to back from its own thread -- so
        # the second call's `stop()` nulled `_sniffer` while the first
        # was still between `_running = True` and building the
        # `AsyncSniffer`, and each pair leaked a live one. Measured on
        # a real bridge: ten failed watchdog cycles left **nine**
        # AsyncSniffer threads and four frames were written 36 times,
        # while `capturing` reported one capture.
        self._capture_lock = threading.Lock()

    def setup_bridge(self) -> bool:
        """Create the Linux bridge between upstream and downstream interfaces."""
        commands = [
            f"ip link set {self.upstream} promisc on",
            f"ip link set {self.downstream} promisc on",
            f"ip link add name {self.bridge} type bridge",
            f"ip link set {self.upstream} master {self.bridge}",
            f"ip link set {self.downstream} master {self.bridge}",
            f"ip link set {self.bridge} up",
            f"ip link set {self.upstream} up",
            f"ip link set {self.downstream} up",
            "sysctl -w net.bridge.bridge-nf-call-ip6tables=0",
            "sysctl -w net.ipv4.ip_forward=1",
        ]

        for cmd in commands:
            try:
                subprocess.run(
                    shlex.split(cmd),
                    check=True,
                    capture_output=True,
                    text=True,
                )
            except subprocess.CalledProcessError as e:
                if "File exists" in (e.stderr or ""):
                    continue
                logger.error("Bridge setup failed: %s → %s", cmd, e.stderr)
                return False

        self._sync_bridge_nf()
        logger.info("Bridge %s active: %s <-> %s", self.bridge, self.upstream, self.downstream)
        return True

    def _sync_bridge_nf(self):
        """Set bridge-nf-call-iptables based on whether NAC bypass needs it.

        NAC bypass Phase 3 raises bridge-nf-call-iptables=1 so that
        the host's forwarded traffic reaches this device's iptables
        chains. (It was raised for three `iptables -t nat SNAT` rules
        of its own, which no longer exist.)
        When NAC bypass is not active, keep it at 0 for transparent bridging.
        This is called from setup_bridge and can be called by the watchdog.
        """
        nf_state_file = Path("/tmp/.raccoon_bridge_nf_state")
        if nf_state_file.exists() and nf_state_file.read_text().strip() == "1":
            logger.debug("bridge-nf-call-iptables=1 (NAC bypass active)")
        else:
            subprocess.run(
                shlex.split("sysctl -w net.bridge.bridge-nf-call-iptables=0"),
                capture_output=True, text=True,
            )

    def teardown_bridge(self):
        """Remove the bridge and restore interfaces."""
        commands = [
            f"ip link set {self.upstream} nomaster",
            f"ip link set {self.downstream} nomaster",
            f"ip link del {self.bridge}",
            f"ip link set {self.upstream} promisc off",
            f"ip link set {self.downstream} promisc off",
        ]
        for cmd in commands:
            try:
                subprocess.run(shlex.split(cmd), capture_output=True, text=True)
            except subprocess.CalledProcessError:
                pass
        logger.info("Bridge %s torn down", self.bridge)

    def _build_filter(self) -> str:
        """Build combined BPF filter from enabled profiles."""
        filters = []
        if self.bpf_filter:
            filters.append(f"({self.bpf_filter})")

        for profile in self.profiles:
            if profile.get("enabled") and profile.get("filter"):
                filters.append(f"({profile['filter']})")

        if not filters:
            return ""
        return " or ".join(filters)

    def _init_writers(self):
        """Initialize PCAP rotator per enabled capture profile."""
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        self._writers = []

        for profile in self.profiles:
            if not profile.get("enabled"):
                continue
            name = profile["name"]
            port_filter = _parse_port_filter(profile.get("filter", ""))
            writer = PcapRotator(
                base_dir=self.capture_dir / name,
                prefix=name,
                max_file_mb=self.max_pcap_mb,
                max_total_mb=self.max_total_mb,
                rotate_count=self.rotate_count,
                encrypt=self.encrypt_captures,
                gpg_recipient=self.gpg_recipient,
            )
            self._writers.append((name, port_filter, writer))
            logger.info(
                "Capture profile '%s' active: %s",
                name,
                profile.get("filter", "all traffic"),
            )

    def _packet_handler(self, pkt):
        """Dispatch captured packet only to writers whose filter matches.

        **Never raises, and never writes after `stop()`.** Two things
        were measured against a live `sniff()` on a real bridge:

          * One `OSError` from a writer -- `ENOSPC`, which on a 4 GB
            device with `max_total_size_mb: 500` and encrypted rotation
            is the expected end of a long deployment -- ended the
            capture thread. scapy closes its socket, logs its own
            warning, and lets the thread finish normally, so nothing
            here said anything, `_running` stayed True, and the capture
            never resumed when the disk freed. `watchdog.py` restarts
            the capture only when `check_bridge` fails, so a dead
            thread on a live bridge is permanent for the life of the
            process. `Evidence.observe` has a whole paragraph on this
            hazard; this sibling reader had nothing.
          * scapy evaluates `prn` **before** `stop_filter`, so one more
            frame reaches here after `stop()` has closed the writers --
            and `write_packet` then opens a *new* file. Measured: a
            second pcap appeared after the line "Capture stopped, all
            PCAP files closed", and because `_encrypt_file` runs from
            `close()` and `_open_new()`, that file stayed **plaintext**
            for good. A device disguised as an IP phone, reconfigured
            or shut down, left an unencrypted capture of the
            authenticated host's traffic on disk under a log line
            saying every file was closed.

        One warning per writer per process, because a full disk
        produces a frame's worth of them a second and the log is the
        one place an operator can still see anything -- but the write
        is **still attempted** every frame, so a disk that frees
        resumes the capture by itself. That is the whole value of
        keeping the thread alive: the measured failure was not the
        error, it was that the capture never came back.
        """
        if not self._running:
            # The frame scapy delivers between `stop()` and
            # `stop_filter`. Dropping it costs one packet; writing it
            # costs a plaintext file nothing closes.
            return
        for name, port_filter, writer in self._writers:
            if _packet_matches(pkt, port_filter):
                try:
                    writer.write_packet(pkt)
                except Exception as exc:
                    if name not in self._writers_that_failed:
                        self._writers_that_failed.add(name)
                        logger.error(
                            "The %s capture could not be written (%s). "
                            "The capture thread stays up, the other "
                            "writers keep going, and this one is retried "
                            "on every frame so that a disk which frees "
                            "resumes it; this line is printed once",
                            name, exc)

    def start_capture(self):
        """Sniff on the bridge until `stop()`. Blocks; run it on a thread.

        **`AsyncSniffer` and not `sniff()`, because `stop()` has to
        really stop.** `sniff()` only leaves its loop when
        `stop_filter` answers True, and scapy evaluates that on the
        *next frame* -- while `watchdog._restart_capture` calls
        `stop()` and `start_capture()` back to back, so `_running` was
        True again before any frame arrived and the old loop never
        exited. Measured on a real bridge with real scapy: one
        `_restart_capture` left **two** sniffer threads, two left
        three, and four frames on the wire were written **18** times,
        because every leaked thread still held an AF_PACKET socket in
        promiscuous mode and still called this object's handler.
        `restart_bridge` runs on every failed 30-second health check.

        That corrupts the one thing rung 3 and rung 4 are decided on:
        the scout reads these pcaps, `max_total_size_mb` is consumed N
        times faster, and `PcapRotator` then deletes real evidence N
        times sooner. Nothing could observe it -- `stop()` logs "all
        PCAP files closed" and is believed.

        `AsyncSniffer.stop()` closes the socket instead: measured, it
        returns in 0.01 s with no further frame needed, leaves no
        thread behind, and the stopped capture handles nothing more.
        """
        with self._capture_lock:
            if self._sniffer is not None:
                # A second capture on one object is the leak, not a
                # recovery. Refused by name rather than ignored,
                # because the caller believes it restarted something.
                #
                # **`is not None` and not `.running`**: a sniffer that
                # has been built but has not reached its first frame
                # answers `running` True only once its thread gets
                # there, so the window the watchdog calls into read as
                # "nothing is running" and a second capture went up
                # beside the first. The field is cleared by `stop()`
                # and by the arms below, so holding it means exactly
                # "this object has a capture".
                logger.error(
                    "A capture on %s is already running, so this one is "
                    "not started: two would each write every frame to "
                    "the same files", self.bridge)
                return
            self._running = True
            self._init_writers()
            # **Cleared with the writers.** `_init_writers` makes new
            # `PcapRotator` objects, and the set that suppresses a
            # repeated warning survived them -- so after
            # `watchdog._restart_capture`, which is the moment an
            # operator most needs the line, the new writer's first
            # failure was silent. Measured.
            self._writers_that_failed.clear()

            combined_filter = self._build_filter()
            logger.info(
                "Starting capture on %s%s",
                self.bridge,
                f" filter='{combined_filter}'" if combined_filter
                else " (all traffic)",
            )

            # Built **inside the lock**, so that the window between
            # `_running = True` and this assignment cannot be entered
            # by a second starter. The `join()` below is outside it,
            # because it blocks for the life of the capture.
            self._sniffer = AsyncSniffer(
                iface=self.bridge,
                filter=combined_filter or None,
                prn=self._packet_handler,
                store=False,
                stop_filter=lambda _: not self._running,
            )
            sniffer = self._sniffer

        try:
            sniffer.start()
            # Blocking here keeps the contract `main.py` and
            # `watchdog.py` built their threads around, and `join()`
            # re-raises whatever the capture thread died of -- which
            # the arms below then report.
            sniffer.join()
        except PermissionError:
            # **The flag first, then the exit.** `sys.exit(1)` raises
            # `SystemExit` on *this* thread, and `main.py` and
            # `watchdog.py` both run this on a daemon thread, where
            # `threading.excepthook` swallows it -- measured, the
            # process was still alive with the capture dead. So the
            # process does not end here on those paths, and the one
            # thing that can be observed has to be set: without this,
            # `_running` stayed True and `capturing` answered **True**
            # for a capture killed by `PermissionError`, which is the
            # one case the watchdog's capture check exists for.
            self._running = False
            self._sniffer = None
            logger.error("Capture requires root privileges")
            sys.exit(1)
        except Exception as exc:
            # **Everything else, because the thread dies here.** This
            # caught `PermissionError` alone, and `sniff()` raises
            # plenty besides -- measured with real scapy, an interface
            # that is not there gives `ValueError: Interface
            # 'doesnotexist0' not found !` and a device that vanished
            # gives `OSError: [Errno 19] No such device`. The thread is
            # created unguarded in `main.py` and re-created unguarded in
            # `watchdog.py`, so the exception escaped into nothing,
            # `_running` stayed True, and `check_bridge` -- which runs
            # `brctl show` -- went on reading healthy. The device looked
            # operational and collected nothing, and rung 4's whole
            # premise is that the scout's evidence comes from this
            # capture.
            #
            # `_running` is lowered, and the sniffer let go of, so
            # that `capturing` answers False -- see there for why
            # scapy's own flag cannot be trusted. An earlier version of
            # this comment claimed a `status` on this class, which does
            # not exist, and nothing outside this file read the flag at
            # all; `watchdog.main` asks `capturing` now.
            self._running = False
            self._sniffer = None
            logger.error(
                "The capture on %s ended with %s, so this device is "
                "collecting nothing; the bridge itself may still be up, "
                "which is all check_bridge looks at", self.bridge, exc)

    @property
    def capturing(self) -> bool:
        """Whether a capture thread is alive and writing.

        **The reader the flag did not have.** `check_bridge` runs
        `brctl show`, so a live bridge with a dead capture thread reads
        healthy -- measured, and that is the whole harm the broad
        `except` around `sniff()` was written for: the device goes on
        looking operational and collects nothing, while rung 3's and
        rung 4's premise is that the scout's evidence comes from these
        pcaps.

        **And scapy's own flag is not enough.** `AsyncSniffer._run`
        sets `self.running = False` as its *last statement*, after an
        `except KeyboardInterrupt` and with no `finally` -- read from
        scapy 2.8.0's source -- so a capture that died of anything else
        leaves `running` **True**. Measured with real scapy and no
        `CAP_NET_RAW`: the thread was gone, `exception` held
        `PermissionError(1, 'Operation not permitted')`, and this
        property answered True. The exception is therefore part of the
        question, and so is this object's own intent: `_running` is
        False once either arm of `start_capture` has reported the
        death.
        """
        sniffer = self._sniffer
        return bool(self._running
                    and sniffer is not None
                    and sniffer.running
                    and getattr(sniffer, "exception", None) is None)

    def stop(self):
        """Stop capture and close writers.

        `_running` first, because `_packet_handler` reads it: scapy
        calls `prn` before `stop_filter`, so one frame arrives after
        this and would otherwise open a file nothing closes.

        Then the capture itself, which `stop_filter` alone could not
        end -- see `start_capture`. A sniffer that already died raises
        from `stop()` (scapy re-raises what the thread caught), and
        `start_capture` has already reported that, so it is swallowed
        here: a teardown that raises leaves the writers open.
        """
        with self._capture_lock:
            self._running = False
            sniffer, self._sniffer = self._sniffer, None
            if sniffer is not None and sniffer.running:
                try:
                    sniffer.stop()
                except Exception as exc:
                    logger.debug("the capture had already ended: %s", exc)
            for _, _, writer in self._writers:
                writer.close()
        logger.info("Capture stopped, all PCAP files closed")
