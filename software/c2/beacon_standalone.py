#!/usr/bin/env python3
"""
Standalone C2 beacon — runs independently of the main orchestrator.
Designed for persistence: started by systemd, crontab, or rc.local.

Strategy:
  1. Try to launch the Sliver implant binary (primary)
  2. If binary missing/fails, fall back to custom Python beacon
  3. Periodically retry Sliver if it was unavailable at startup
"""

import logging
import os
import signal
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

import yaml

CONFIG_PATHS = [
    "/opt/raccoon/configs/raccoon.yaml",
    os.path.join(os.path.dirname(__file__), "..", "..", "configs", "raccoon.yaml"),
]

LOG_DIR = Path("/opt/raccoon/logs")
# **In `/run`, not in `/tmp`.** `raccoon-beacon.service` and
# `raccoon-implant.service` both set `PrivateTmp=true`, which is the
# fact `c2.way_out.state_dir` refuses a `/tmp` path over in writing: a
# pid written in one unit's private `/tmp` is invisible in the other's.
# So this guard never fired between the two units that can each run a
# Beacon, `main.py` always started its embedded one beside the
# standalone, and with the way out on each process's startup sweep tore
# down the other's live radio rung -- and the two shared one window's
# `spent` count, so the budget an operator wrote was doubled. `/run` is
# shared between units and is where a pid file belongs.
PID_FILE = Path("/run/raccoon-beacon.pid")


def already_running() -> bool:
    """Whether another live process holds the guard. Raises nothing.

    **One rule: the file names a pid that is alive.** A first version of
    this also asked `/proc/<pid>/cmdline` whether that process looked
    like a beacon, so that a reused pid could not disable the beacon for
    a whole boot -- and that made the guard *stealable*: one wrong
    answer from the heuristic and the holder's file is unlinked and
    taken, which is the two-beacon defect this guard exists to stop.
    Measured: a process whose cmdline the check did not recognise took a
    guard a live beacon held. The failure directions are not
    symmetrical, so the check is gone.

    What that costs: a SIGKILLed holder whose pid is reused by anything
    at all before either unit restarts leaves this answering True, and
    that unit runs without a beacon until the file goes. `/run` is a
    tmpfs, so a reboot clears it; `remove_pid` clears it on every clean
    stop. Linux pids increment, so reuse inside the 10-60 s before a
    restart needs ~32k intervening spawns.
    """
    return _holder_is_alive()


def _holder_is_alive() -> bool:
    """Whether the guard file names a living process. Raises nothing."""
    try:
        pid = int(PID_FILE.read_text().strip())
    except (OSError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        # Alive, and not ours to signal. Still alive.
        return True
    return True


def write_pid() -> bool:
    """Take the guard. False when another live process holds it.

    **Taking it is the test**, and the answer has to be read.
    `write_text` overwrote whatever was there, so two starters could
    each believe they held it -- and `main.py` took no guard at all,
    which is why that mattered: it asked `already_running()`, was told
    no, started an embedded beacon and wrote nothing, so the
    standalone's own check thirty seconds later
    (`ExecStartPre=/bin/sleep 30`) also said no. Two beacons, on every
    shipped install that can use the way out, each one's startup sweep
    tearing down the other's live radio rung.

    A file whose pid is **dead** is a guard nobody holds, and it is
    replaced. A file whose pid is alive is never stolen.
    """
    for attempt in (1, 2):
        try:
            descriptor = os.open(str(PID_FILE),
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            if attempt == 2 or _holder_is_alive():
                return False
            # Stale: its writer is gone. `unlink` then `O_EXCL` again,
            # so the loser of a race between two starters fails the
            # second attempt rather than overwriting the winner.
            try:
                PID_FILE.unlink()
            except OSError:
                return False
            continue
        except OSError:
            return False
        try:
            with os.fdopen(descriptor, "w") as handle:
                handle.write(str(os.getpid()))
        except OSError:
            return False
        return True
    return False


def holds_the_guard() -> bool:
    """Whether this process is the one named in the guard file."""
    try:
        return int(PID_FILE.read_text().strip()) == os.getpid()
    except (OSError, ValueError):
        return False


def remove_pid():
    """Drop the guard, but only when it is this process's.

    `/run` outlives a unit restart where a private `/tmp` did not, so a
    file removed by a process that does not hold it would hand the
    guard to a third starter while the holder is still running.
    """
    if holds_the_guard():
        PID_FILE.unlink(missing_ok=True)


def load_config() -> dict:
    for p in CONFIG_PATHS:
        path = Path(p)
        if path.exists():
            with open(path) as f:
                return yaml.safe_load(f)
    return {}


def setup_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s [beacon] %(levelname)s %(message)s")

    fh = RotatingFileHandler(
        LOG_DIR / "beacon.log",
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
    )
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    root.addHandler(fh)


def main():
    setup_logging()
    logger = logging.getLogger("raccoon.beacon.standalone")
    # **Taking the guard *is* the check.** It was `already_running()` and
    # then an unconditional write, which is two decisions about one
    # question with a window between them -- and `raccoon-implant.service`
    # starts `software.main` with no delay while this unit waits 30
    # seconds, so the other process always asked first and never wrote.
    if not write_pid():
        logger.info("another beacon process holds %s — exiting", PID_FILE)
        sys.exit(0)

    config = load_config()
    if not config or not config.get("c2", {}).get("enabled"):
        logger.warning("C2 disabled or no config found — exiting")
        remove_pid()
        sys.exit(0)

    from software.c2.beacon import beacon_key_problem
    problem = beacon_key_problem(config)
    if problem:
        logger.error("Refusing to start: %s", problem)
        print("Refusing to start: " + problem, file=sys.stderr)
        remove_pid()
        sys.exit(1)

    running = True

    def shutdown(sig, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    c2_cfg = config["c2"]
    sliver_cfg = c2_cfg.get("sliver", {})
    fallback_cfg = c2_cfg.get("fallback", {})
    sliver_mgr = None
    python_beacon = None

    # ── Try Sliver first ──
    if sliver_cfg.get("enabled", False):
        from software.c2.sliver import SliverManager
        sliver_mgr = SliverManager(config)

        if sliver_mgr.is_implant_available or sliver_cfg.get("staging_url"):
            logger.info("Starting Sliver implant (primary C2)")
            sliver_mgr.start()
        else:
            logger.warning("Sliver binary not found at %s", sliver_cfg.get("implant_path"))
            sliver_mgr = None

    # ── Fall back to Python beacon if Sliver unavailable ──
    if sliver_mgr is None and fallback_cfg.get("enabled", False):
        logger.info("Starting Python beacon (fallback C2)")
        from software.c2.beacon import (Beacon,
                                        beacon_config_from_fallback)

        python_beacon = Beacon(beacon_config_from_fallback(c2_cfg))
        python_beacon.start()

    if sliver_mgr is None and python_beacon is None:
        logger.error("No C2 channel available — exiting")
        remove_pid()
        sys.exit(1)

    logger.info("Standalone beacon active (PID %d)", os.getpid())

    while running:
        time.sleep(1)

    # ── Shutdown ──
    if sliver_mgr:
        sliver_mgr.stop()
    if python_beacon:
        python_beacon.stop()

    remove_pid()
    logger.info("Standalone beacon stopped")


if __name__ == "__main__":
    main()
