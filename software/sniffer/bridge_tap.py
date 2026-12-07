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
from pathlib import Path

from scapy.all import sniff, Ether, IP, TCP, UDP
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

        NAC bypass Phase 3 requires bridge-nf-call-iptables=1 for SNAT.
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
        """Start sniffing on the bridge interface."""
        self._running = True
        self._init_writers()
        # **Cleared with the writers.** `_init_writers` makes new
        # `PcapRotator` objects, and the set that suppresses a repeated
        # warning survived them -- so after `watchdog._restart_capture`,
        # which is the moment an operator most needs the line, the new
        # writer's first failure was silent. Measured.
        self._writers_that_failed.clear()

        combined_filter = self._build_filter()
        logger.info(
            "Starting capture on %s%s",
            self.bridge,
            f" filter='{combined_filter}'" if combined_filter else " (all traffic)",
        )

        try:
            sniff(
                iface=self.bridge,
                filter=combined_filter or None,
                prn=self._packet_handler,
                store=False,
                stop_filter=lambda _: not self._running,
            )
        except PermissionError:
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
            # `_running` is lowered so that the one thing which *can*
            # see this -- a later `stop()`, and `status` -- is not told
            # a capture is up.
            self._running = False
            logger.error(
                "The capture on %s ended with %s, so this device is "
                "collecting nothing; the bridge itself may still be up, "
                "which is all check_bridge looks at", self.bridge, exc)

    def stop(self):
        """Stop capture and close writers.

        `_running` first, because `_packet_handler` reads it: scapy
        calls `prn` before `stop_filter`, so one frame arrives after
        this and would otherwise open a file nothing closes.
        """
        self._running = False
        for _, _, writer in self._writers:
            writer.close()
        logger.info("Capture stopped, all PCAP files closed")
