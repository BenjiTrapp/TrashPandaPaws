#!/usr/bin/env python3
"""
Standalone C2 beacon — runs independently of the main orchestrator.
Designed for persistence: started by systemd, crontab, or rc.local.

Strategy:
  1. Try to launch the Sliver implant binary (primary)
  2. If binary missing/fails, fall back to custom Python beacon
  3. Periodically retry Sliver if it was unavailable at startup
"""

import fcntl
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
# The locked descriptor, for the life of the process: closing it drops
# the lock. `None` means this process does not hold the guard.
_HELD = None
# Why the guard could not be created, if that is what happened -- which
# is a different answer from "somebody else holds it".
_UNAVAILABLE = []                                       # type: list


def already_running() -> bool:
    """Whether a lock on the guard file is held. Raises nothing.

    **Not "another" process**, which is what this said: `flock` attaches
    to the open file description, so the holder's own second descriptor
    is refused too -- measured, this answers True in the process that
    holds it. Nothing in production asks, and an operator asking from a
    shell is asking about another process by construction; the sentence
    is corrected rather than the behaviour, because a reader who needs
    "is it mine" has `holds_the_guard`.

    **`guard_unavailable()` beside it**, because a process that cannot
    open the file at all learns nothing about who holds it: this answers
    False then, and the reason is there for an operator to read.

    **Nothing in production decides on this**, and that is the point:
    asking and then taking were two decisions about one question with a
    window between them, which is how two beacons ran. `write_pid` is
    the decision. This is kept for an operator debugging a device, and
    for the tests that hold the two sides of the guard against each
    other.
    """
    return not _guard_is_free()


def _guard_is_free() -> bool:
    """Whether the lock on the guard file can be taken right now."""
    try:
        descriptor = os.open(str(PID_FILE), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as exc:
        # **Not "nobody holds it".** That was the sentence here, and it
        # is an inference from this process's permissions to the world:
        # measured, a euid-1000 operator asking about a root-held guard
        # got `EACCES` and a flat "no beacon is running", which is the
        # one use this function is kept for. The caller is told the
        # difference, the same way `write_pid` tells it.
        _UNAVAILABLE.append(str(exc))
        return True
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)
    return True


def write_pid() -> bool:
    """Take the guard. False when another process holds it.

    **A kernel lock, not a file's existence.** Three shapes of this were
    wrong in a row: `write_text` overwrote whatever was there, so two
    starters each believed they held it; `O_EXCL` alone left `main.py`
    reading a guard it never took; and `O_EXCL` plus "unlink it if the
    pid is dead" is a race the comment claimed it was not -- measured
    with real processes against a stale file, **two winners in 74% of
    400 rounds with two starters and 98% with three**, because the
    loser unlinks the winner's fresh file and creates its own.
    `persist.sh` installs five independent starters for this unit, so
    that race has five ways to happen.

    `flock` has none of those failure modes: the kernel releases it when
    the holder dies, however it dies, so there is no stale state to
    interpret and no window between the test and the take. The
    descriptor is kept for the life of the process on purpose -- closing
    it would drop the lock.

    `fcntl` is a stdlib module and this file is **not** the one served to
    targets as source text; `beacon.py` is. Nothing here is subject to
    that rule.
    """
    global _HELD
    if _HELD is not None:
        return True
    # **This call's answer only.** The list kept every reason for ever
    # and only its last element was ever read, so one failed create
    # followed by a refusal from a live holder reported "could not be
    # written" -- and `main.py` starts a beacon beside the live one on
    # that answer. One call per process today, which is what kept it
    # latent.
    del _UNAVAILABLE[:]
    try:
        descriptor = os.open(str(PID_FILE), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as exc:
        # **Not "somebody holds it".** A read-only or full `/run` meant
        # both processes refused and the device ran no beacon at all,
        # under a log line naming a holder that does not exist. The
        # caller is told the difference by `guard_unavailable`.
        _UNAVAILABLE.append(str(exc))
        return False
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        return False
    try:
        os.ftruncate(descriptor, 0)
        os.write(descriptor, str(os.getpid()).encode())
    except OSError as exc:
        _UNAVAILABLE.append(str(exc))
        os.close(descriptor)
        return False
    _HELD = descriptor
    return True


def guard_unavailable() -> str:
    """Why the guard could not even be created, or "". Not "it is taken".

    The two answers `write_pid()` used to fold together: a guard another
    process holds, and a guard that cannot be written. The first means
    "do not start a beacon"; the second means "start one and say so",
    because a device with no beacon is a device with no way in, and that
    is the whole premise of this feature.
    """
    return _UNAVAILABLE[-1] if _UNAVAILABLE else ""


def holds_the_guard() -> bool:
    """Whether this process holds the lock."""
    return _HELD is not None


def remove_pid():
    """Drop the guard. The kernel would do it at exit anyway."""
    global _HELD
    if _HELD is None:
        return
    try:
        os.ftruncate(_HELD, 0)
        fcntl.flock(_HELD, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(_HELD)
    except OSError:
        pass
    _HELD = None
    # The file is left in place, empty: another starter's `flock` is
    # what arbitrates, not the file's existence, and unlinking a path a
    # second process may already hold a descriptor on is how the
    # previous shape of this leaked two winners.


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
        problem = guard_unavailable()
        if not problem:
            logger.info("another beacon process holds %s — exiting",
                        PID_FILE)
            sys.exit(0)
        # **The guard could not be written at all**, which is not the
        # same answer: a read-only or full `/run` used to make both
        # processes refuse, so the device ran no beacon -- on a feature
        # whose premise is that the beacon is the way in -- under a log
        # line naming a holder that does not exist.
        logger.warning(
            "the duplicate-beacon guard %s could not be taken (%s), so this "
            "beacon starts without one: if another is running, both are",
            PID_FILE, problem)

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
    # Owner-only, before anything this process writes. See the longer note
    # in software/c2/server.py; in the guard rather than in main() so that
    # calling main() from a test does not change the test process.
    os.umask(0o077)
    main()
