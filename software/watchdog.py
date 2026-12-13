#!/usr/bin/env python3
"""
Watchdog — monitors bridge health and implant components.
Restarts the bridge if it goes down and alerts via C2 on failures.
"""

import logging
import os
import subprocess
import time
import sys
from pathlib import Path

import yaml

logger = logging.getLogger("raccoon.watchdog")

CHECK_INTERVAL = 30


def load_config() -> dict:
    for path in ["/opt/raccoon/configs/raccoon.yaml", "configs/raccoon.yaml"]:
        p = Path(path)
        if p.exists():
            with open(p) as f:
                return yaml.safe_load(f)
    return {}


def check_interface(name: str) -> bool:
    try:
        result = subprocess.run(
            ["ip", "link", "show", name],
            capture_output=True, text=True,
        )
        return "state UP" in result.stdout
    except Exception:
        return False


def check_bridge(name: str) -> bool:
    try:
        result = subprocess.run(
            ["brctl", "show", name],
            capture_output=True, text=True,
        )
        return name in result.stdout and result.returncode == 0
    except Exception:
        return False


_bridge_tap_ref = None


def set_bridge_tap(bridge_tap):
    """Register the BridgeTap instance so the watchdog can restart capture."""
    global _bridge_tap_ref
    _bridge_tap_ref = bridge_tap


def restart_bridge(upstream: str, downstream: str, bridge: str):
    logger.warning("Restarting bridge %s", bridge)
    cmds = [
        f"ip link del {bridge}",
        f"ip link add name {bridge} type bridge",
        f"ip link set {upstream} master {bridge}",
        f"ip link set {downstream} master {bridge}",
        f"ip link set {bridge} up",
        f"ip link set {upstream} up promisc on",
        f"ip link set {downstream} up promisc on",
    ]
    for cmd in cmds:
        subprocess.run(cmd.split(), capture_output=True)

    if _bridge_tap_ref is not None:
        _restart_capture(_bridge_tap_ref)


def _restart_capture(bridge_tap):
    """Restart the sniffer capture thread after bridge recovery."""
    import threading
    try:
        bridge_tap.stop()
        t = threading.Thread(
            target=bridge_tap.start_capture,
            daemon=True,
            name="sniffer",
        )
        t.start()
        logger.info("Sniffer capture restarted after bridge recovery")
    except Exception as e:
        logger.error("Failed to restart capture: %s", e)


def check_once(upstream: str, downstream: str, bridge: str) -> list:
    """One health cycle: what is wrong, and what was repaired.

    A function rather than the body of `main`'s `while True`, so that
    the order of the checks can be driven once. Nothing could reach it
    before: the only test that tried regexed `main`'s source and then
    ran its own copy of two of these statements, which is why the
    capture being restarted **twice per cycle** was invisible.
    """
    issues = []
    if not check_interface(upstream):
        issues.append(f"{upstream} is DOWN")
    if not check_interface(downstream):
        issues.append(f"{downstream} is DOWN")

    bridge_restarted = False
    if not check_bridge(bridge):
        issues.append(f"bridge {bridge} not active")
        restart_bridge(upstream, downstream, bridge)
        bridge_restarted = True

    if not check_service("raccoon-implant"):
        issues.append("raccoon-implant service not active")

    # `restarted=`, because `restart_bridge` has already restarted the
    # capture in that case -- see `check_capture`.
    issues.extend(check_capture(restarted=bridge_restarted))
    return issues


def check_capture(restarted: bool = False) -> list:
    """Whether the capture is alive, restarting it if it is not.

    **The capture, and not only the bridge.** `check_bridge` runs
    `brctl show`, so a bridge that is up with a dead capture thread
    read healthy for the life of the process -- measured with real
    scapy, where one exception out of the capture ended the thread and
    nothing observed it. The device looked operational and collected
    nothing, and the scout's evidence, which rungs 3 and 4 are decided
    on, comes from those pcaps.

    **`restarted` is why this is a function.** Inline in `main`'s loop
    it ran immediately after `restart_bridge` had already called
    `_restart_capture`, when `capturing` is still False because the new
    thread has not reached its first frame -- so every failed cycle
    restarted the capture **twice**, 0.0 s apart, and reported a
    capture fault the watchdog itself had created. Measured on a real
    bridge: eight `_restart_capture` calls in three cycles, in exact
    pairs, and ten cycles left nine live AsyncSniffer threads writing
    four frames 36 times. One restart per cycle, and the cycle that
    bounced the bridge has already had its one.

    A function rather than two statements in the loop, because the loop
    is an endless `while True` around `load_config()` and the only test
    that could reach those statements re-implemented them beside a
    regex of the source.
    """
    if restarted or _bridge_tap_ref is None:
        # Nothing to say: either the bridge bounce has just restarted
        # the capture, or this build has no sniffer -- `main.py`
        # registers a tap only when it is enabled, and a build without
        # one must not report a missing capture as a fault.
        return []
    if _bridge_tap_ref.capturing:
        return []
    _restart_capture(_bridge_tap_ref)
    return ["the packet capture is not running"]


def check_service(name: str) -> bool:
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "--quiet", name],
        )
        return result.returncode == 0
    except Exception:
        return False


def main():
    config = load_config()
    net = config.get("network", {})
    upstream = net.get("upstream_iface", "eth0")
    downstream = net.get("downstream_iface", "eth1")
    bridge = net.get("bridge_name", "br0")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [watchdog] %(levelname)s %(message)s",
    )

    from software.notifications import init_notifier, get_notifier
    init_notifier(config)

    logger.info("Watchdog started — monitoring %s (%s <-> %s)", bridge, upstream, downstream)

    failure_count = 0

    while True:
        issues = check_once(upstream, downstream, bridge)

        if issues:
            failure_count += 1
            logger.warning("Health check FAIL (%d): %s", failure_count, "; ".join(issues))
            notifier = get_notifier()
            if notifier:
                notifier.notify(
                    "health_fail",
                    f"Health Check FAIL ({failure_count})",
                    issues="; ".join(issues),
                    bridge=bridge,
                )
        else:
            if failure_count > 0:
                logger.info("Health check OK (recovered after %d failures)", failure_count)
                notifier = get_notifier()
                if notifier:
                    notifier.notify(
                        "health_ok",
                        "Health Check Recovered",
                        previous_failures=str(failure_count),
                        bridge=bridge,
                    )
                failure_count = 0

        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    # Owner-only, before anything this process writes. See the longer note
    # in software/c2/server.py; in the guard rather than in main() so that
    # calling main() from a test does not change the test process.
    os.umask(0o077)
    main()
