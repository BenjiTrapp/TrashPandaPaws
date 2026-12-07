#!/usr/bin/env python3
"""
Raccoon Implant — main orchestrator.
Starts bridge tap, sniffer, cover identity, and C2 beacon.
"""

import logging
import signal
import sys
import time
from pathlib import Path

import yaml


def setup_logging(config: dict):
    log_cfg = config.get("logging", {})
    log_dir = Path(log_cfg.get("log_dir", "/opt/raccoon/logs"))
    log_dir.mkdir(parents=True, exist_ok=True)

    from logging.handlers import RotatingFileHandler

    fmt = logging.Formatter("%(asctime)s [%(name)s] %(levelname)s %(message)s")

    file_handler = RotatingFileHandler(
        log_dir / "raccoon.log",
        maxBytes=log_cfg.get("max_size_mb", 5) * 1024 * 1024,
        backupCount=log_cfg.get("backup_count", 3),
    )
    file_handler.setLevel(getattr(logging, log_cfg.get("file_level", "DEBUG").upper()))
    file_handler.setFormatter(fmt)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(getattr(logging, log_cfg.get("console_level", "INFO").upper()))
    console_handler.setFormatter(fmt)

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    root.addHandler(file_handler)
    root.addHandler(console_handler)


def load_config(path: str = None) -> dict:
    candidates = [
        path,
        "/opt/raccoon/configs/raccoon.yaml",
        str(Path(__file__).parent.parent / "configs" / "raccoon.yaml"),
    ]
    for p in candidates:
        if p and Path(p).exists():
            with open(p) as f:
                config = yaml.safe_load(f)
            _require_beacon_key(config)
            return config
    print("No config file found", file=sys.stderr)
    sys.exit(1)


def _require_beacon_key(config) -> None:
    """Refuse to start when the Python beacon could run with no usable key.

    Done here, before the sniffer and the cover are brought up: a failure
    at the point the beacon is built would leave a half-started process,
    and skipping only the beacon would leave a drop-box that is alive and
    never calls back. Only a config that can build the beacon is asked for
    a key.
    """
    from software.c2.beacon import beacon_key_problem
    problem = beacon_key_problem(config)
    if problem:
        print("Refusing to start: " + problem, file=sys.stderr)
        sys.exit(1)


def _check_agent_beacon_conflict(config) -> None:
    """Warn when the agent layer and Sliver are both switched on.

    A Sliver-managed box talks to the Sliver server, not to this team
    server, so it never checks in here -- and the agent plans against what
    the team server knows. The box is therefore invisible to it, and the
    symptom is a campaign that finds no beacons, which sends the reader
    looking at the agent rather than at this setting.

    A warning and nothing else. The shipped configs/raccoon.yaml has Sliver
    enabled and no `agent:` block at all, so the status quo stays silent;
    only a deployment that asked for both hears about it.
    """
    if not isinstance(config, dict):
        return
    agent = config.get("agent")
    if not isinstance(agent, dict) or not agent.get("enabled"):
        return
    c2 = config.get("c2")
    sliver = c2.get("sliver") if isinstance(c2, dict) else None
    if not isinstance(sliver, dict) or not sliver.get("enabled"):
        return
    logging.getLogger("raccoon").warning(
        "both the agent layer and Sliver are enabled: a Sliver-managed "
        "drop-box checks in with the Sliver server, never with this team "
        "server, so the agent cannot see it or task it. Run the Python "
        "beacon on any box the agent is meant to drive, or switch "
        "c2.sliver.enabled off.")


def _stop_the_sequence(bypass) -> str:
    """Stop a running NAC bypass; say which of three things happened.

    **Three** callers in rung 4 -- a restore that finds a different host
    on the port, the deadline, and the shutdown hook, whose own
    docstring calls itself "the third caller of `_stop_the_sequence`"
    -- and all three want the same two things in the same order. Two,
    in this sentence, until a review counted them.

    **`_running` first and always**, because that is the half that stops
    the sequence: `_run_sequence` reads the flag twice, the second time
    after discovery, and the thread sits inside a `timeout`-bounded
    tcpdump for up to a minute there. Dropping the reference without
    clearing it left the sequence to reach the rewrite rules afterwards.

    **The teardown only when something is installed.** `stop()` takes
    the bridge down to put this implant's own address back, and a Linux
    bridge with its master down does not forward -- so on a sequence
    with nothing in the tables it would interrupt the downstream host's
    network for nothing, on the one path that is still working. Two
    fields were tried and both were the wrong question: `victim_mac` is
    set two steps early, at discovery, which is this file's own comment
    above; and `_rewrite_attempted` is a *historical* fact, true after
    the sequence has already torn itself down -- which is the state the
    deadline finds it in every time. `_installed` is the present tense,
    cleared by `stop()`.

    **Three answers and not two.** A boolean made "nothing was
    installed" and "the teardown raised with nine rules and the host's
    address still on the bridge" the same answer, and both callers print
    a sentence from it -- one of them into `trigger.taken`'s `why`, which
    is the one durable record of an irreversible move. `"nothing"`,
    `"torn-down"`, `"failed"`. All three callers print from it.

    And `"failed"` is not only a raise. `stop()`'s commands that undo
    the identity answer a bool rather than raising, so until it reported
    what it could not undo this answer was `torn-down` over a bridge
    still wearing the host's MAC and its address. `_teardown_left` is
    that report.

    Never raises: all three callers run on this process's own thread,
    and a teardown that cannot run must not cost the record of an
    irreversible move.
    """
    bypass._running = False
    if not getattr(bypass, "_installed", False):
        return "nothing"
    try:
        bypass.stop()
        # **And what the teardown says it left**, which is the half this
        # answer could not see: `"failed"` and its sentence were
        # reachable only when `stop()` *raised*, and the commands that
        # undo the identity do not raise -- they answer a bool that was
        # thrown away. Measured on a real kernel: the bridge kept the
        # victim's MAC and its address while this answered `torn-down`
        # and `trigger.taken`'s detail said so, which is the one durable
        # record of an irreversible move.
        if getattr(bypass, "_teardown_left", None):
            return "failed"
        return "torn-down"
    except Exception as exc:
        logging.getLogger("raccoon").error(
            "nac_bypass could not be stopped: %s", exc)
        return "failed"


def _stopped_clause(stopped: str, attempted: bool) -> str:
    """What to tell an operator about `_stop_the_sequence`'s answer.

    `attempted` is `_rewrite_attempted`: a sequence that refused *had*
    installed four DROP rules and has already put them back, so "had
    installed nothing to tear down" denied the record written beside it
    -- being asked for the address means `_go_silent` ran.
    """
    if stopped == "torn-down":
        return "has been torn down"
    if stopped == "failed":
        return ("was stopped, and its teardown failed -- what it had "
                "installed may still be on the bridge, and the log above "
                "says what the error was")
    if attempted:
        return "was stopped, and had already torn itself down"
    # "none of the rewrite rules", and not "nothing at all": EAPOL
    # forwarding and the bridge's `group_fwd_mask` go in before
    # `_installed` is true, `stop()` re-applies the first and leaves the
    # second, and `docs/WAY_OUT.md` lists both as residue after an
    # attempt, refused or not.
    return "was stopped, and had installed none of the rewrite rules"


def way_out_identity_poller(config):
    """A callable that starts the NAC bypass when the beacon asks, or None.

    Rung 4 of the way out is a **trigger**: the beacon decides, and this
    process -- which owns `NACBypass` as a component -- acts. The two are
    `raccoon-beacon.service` and `raccoon-implant.service`, so they meet
    over one file under `c2.way_out.state_dir`.

    None, and no polling at all, in the two cases where there is nothing
    to do: `c2.way_out` off, and `nac_bypass.enabled` already true. In the
    second case the identity was taken at boot and the rung is pre-spent,
    which the scout reports to the beacon so the rung is never offered.

    The callable answers the component it started, or None. It is called
    from the one-second loop below and **never raises**: a failure to start
    the bypass is recorded in the request file, where the scout and whoever
    recovers the device can read it, and the implant carries on. An
    exception here would cost the whole process over a file.
    """
    from software.c2.beacon import read_way_out_policy

    policy = read_way_out_policy((config.get("c2") or {}).get("way_out"))
    if not policy["enabled"] or not policy["state_dir"]:
        return None
    if (config.get("nac_bypass") or {}).get("enabled"):
        return None

    from software.scout.trigger import IdentityTrigger
    trigger = IdentityTrigger(policy["state_dir"])
    logger = logging.getLogger("raccoon")
    # What this process has done about the request, across the polls of
    # the one-second loop below. One attempt per run, whichever of the two
    # reasons brought it about, so a failure is not retried every second.
    attempt = {"started": False, "bypass": None, "at": 0.0,
               "restoring": False, "was": None}
    # How long the sequence is given to become active. It forwards EAPOL,
    # waits ten seconds for the host's own 802.1X exchange, and then
    # listens for the downstream host to speak -- a host that is asleep
    # never does, which is `nac_bypass`'s own documented failure mode and
    # is often *why* the port went quiet. Generous, and bounded, because
    # the answer is written into the one record of an irreversible move.
    #
    # **Larger than the sequence's own worst case, which it was not.**
    # The steps are fixed by `nac_bypass`'s own caps and do not grow
    # with `discovery_timeout`: 10 s for the 802.1X pause, up to 30 s
    # for the SYN capture, up to 60 s for the ARP capture, and up to
    # `_NAC_DHCP_TIMEOUT` = 90 s for `dhclient -1` -- **190 s**. This
    # was 180, so the poller recorded a failure while the sequence was
    # still running, which is the same species as writing a success
    # while it still was. Measured: a quiet host on a real bridge took
    # 90 s in discovery alone once the SYN capture went to ten frames.
    # `test_nac_bypass` computes the sum from those constants and fails
    # if this stops covering it.
    _SEQUENCE_DEADLINE = 240

    def poll():
        if attempt["bypass"] is not None:
            return _watch()
        if attempt["started"]:
            return None
        # **Two reasons to start it, and the second is a correction.** The
        # first is a request nobody has taken yet. The second is a request
        # that was taken and *did* start the bypass in an earlier run of
        # this process: `main.py` stops its components on shutdown, and
        # `NACBypass.stop()` flushes the ebtables rules and puts this
        # implant's own MAC back on the bridge -- so a reboot, a config
        # change or a `systemctl restart` released the identity while the
        # one-shot latch kept the rung spent. The implant had paid the
        # irreversible cost (the switch has already seen the MAC move,
        # and the port may already be latched) and kept none of the
        # benefit, with no way back short of deleting the request file.
        # Going back to this implant's own MAC is also the louder of the
        # two states on a port with sticky MAC or port security: a second
        # address on a port that has seen one is what a NAC violation
        # *is*. A restore re-applies a move the switch has already seen;
        # it does not decide one, which is why it needs no gate of its
        # own and why `started` has to be *true*.
        restoring = trigger.was_started()
        if not restoring and trigger.pending() is None:
            return None
        attempt["started"] = True
        attempt["restoring"] = restoring
        attempt["was"] = trigger.identity_taken() if restoring else None
        logger.warning(
            "The way out's rung 4 %s: starting nac_bypass, which forwards "
            "EAPOL and then originates this implant's traffic as the "
            "downstream host. Once per deployment."
            % ("was taken in an earlier run of this process and this "
               "process stopped it on shutdown, so it is being restored"
               if restoring
               else "was requested by this host's own beacon"))
        try:
            # Imported here and not at the top of this file: every other
            # component is imported inside the branch that uses it, and
            # `nac_bypass` pulls in scapy -- so a module-level import
            # would make a build that never touches this rung pay for it
            # at startup and fail to start at all without scapy. Inside
            # the `try`, so a missing dependency is recorded in the
            # request file like any other reason it could not start.
            from software.nac_bypass import NACBypass

            bypass = NACBypass(config)
            bypass.start()
        except Exception as exc:
            logger.error("nac_bypass could not be started: %s", exc)
            # And the record is left alone when this was a restore: it
            # says the identity *was* taken, which is a fact about the
            # switch and not about this process, and overwriting it with
            # a failure would lose the only durable statement of it.
            if not restoring:
                trigger.taken("nac_bypass could not be started: %s" % exc)
            return None
        attempt["bypass"] = bypass
        attempt["at"] = time.time()
        return None

    def _watch():
        """Has the sequence actually taken the identity yet?

        **`start()` only spawns a thread.** It returns at once, and the
        sequence behind it forwards EAPOL, sleeps ten seconds, and then
        *returns having taken nothing* if the downstream host does not
        speak -- `nac_bypass`'s own "host discovery failed, bridge remains
        transparent". Recording `started: true` when `start()` returned
        therefore wrote a failure down as a success, which spent the
        one-shot on nothing **and** armed the restore path: a later boot,
        with the host awake, would have re-run the whole sequence and
        taken the identity on a healthy implant with no outage and no
        arithmetic. So this waits for the fact instead of inferring it.

        The fact is `nac_bypass`'s own phase, read with `victim_mac`
        beside it: the phase becomes `active` where the rewrite rules go
        in, and `victim_mac` is the address they are built from.
        """
        bypass = attempt["bypass"]
        found = getattr(bypass, "victim_mac", "") or ""
        # **And the same host, on a restore.** The sequence re-discovers
        # the downstream host rather than restoring a remembered one, so
        # a laptop swapped between two boots would have been a *new*
        # irreversible move -- on a port already latched to the first
        # address, a second one is what a port-security violation is, and
        # the one-shot means there is nothing left to try. Checked as soon
        # as the MAC is known, which is two steps before the rules go in.
        if (attempt["was"] and found
                and found.strip().lower() != attempt["was"]):
            attempt["bypass"] = None
            # **What the stop actually did**, and not "has been stopped"
            # whatever happened: the deadline path two screens down
            # reads this answer into three clauses, and this one threw
            # it away -- so an operator read "nac_bypass has been
            # stopped" for a sequence that had nothing installed and for
            # one whose `stop()` raised alike. Same species, one of two
            # siblings.
            stopped = _stop_the_sequence(bypass)
            logger.error(
                "The way out's rung 4 was taken as %s, and the host on the "
                "port now is %s: that is a different identity and taking it "
                "would be a second irreversible move the arithmetic never "
                "priced. nac_bypass %s and the record is unchanged.",
                attempt["was"], found,
                _stopped_clause(stopped,
                                getattr(bypass, "_rewrite_attempted", False)))
            return None
        taken = (getattr(bypass, "_phase", "") == "active" and bool(found))
        if taken:
            attempt["bypass"] = None
            # Written on a restore as well as on the first take, because
            # it is the same statement about the same switch -- and one
            # branch fewer than a `restoring` test that nothing could
            # distinguish. The asymmetry that *is* load-bearing is on the
            # failure path below.
            trigger.taken(
                "nac_bypass took %s, the downstream host's identity"
                % (found or "?"), started=True, victim_mac=found)
            logger.warning(
                "The way out's rung 4 is active: this implant's traffic now "
                "leaves as %s.", getattr(bypass, "victim_mac", "?"))
            return bypass
        if time.time() - attempt["at"] < _SEQUENCE_DEADLINE:
            return None
        attempt["bypass"] = None
        # **What actually stopped, by the phase.** "The downstream host
        # never spoke" is one of two outcomes and was recorded for both:
        # a bridge that would not take the address gets there with
        # `victim_mac` already known, so that sentence was false on the
        # one path the read-back created -- in the field `trigger.py`
        # calls "read by whoever recovers the device".
        # Keyed on `victim_mac` and **not** on the phase: the refused
        # bridge calls `stop()`, which ends at `_phase = "idle"` -- the
        # same phase as "never got that far" -- so a phase test was dead
        # on the one path it was written for. The MAC is the fact a
        # teardown does not overwrite: it is set where the host is
        # discovered and nothing clears it.
        phase = getattr(bypass, "_phase", "?")
        if getattr(bypass, "_mac_moved", False):
            # **The MAC really moved, which is not the same failure.**
            # This arm read `_rewrite_attempted`, which is set *before*
            # the MAC read-back and so covers both "the bridge refused
            # the address" and "the bridge took it and then could not be
            # given an IPv4 address to use it with". Measured through
            # the real sequence on a real bridge with no DHCP server:
            # the record said "the bridge would not take its address, so
            # nothing was rewritten" while the journal two screens above
            # said `Bridge MAC spoofed to <host>` and five
            # ebtables/arptables rules had gone in and come back out.
            # Both halves false, in the one durable statement about an
            # irreversible move -- so whoever recovers the device is
            # told the port never saw a second MAC and does not look for
            # the latch, the port-security violation or the switch's
            # MAC-move event that really happened.
            why = ("the bridge did wear the host's MAC and could not be "
                   "given an address to use it with, so the switch has "
                   "seen a second MAC on this port and the rewrite rules "
                   "were put back")
        elif getattr(bypass, "_rewrite_attempted", False):
            why = ("the host was found and the bridge would not take its "
                   "address, so nothing was rewritten")
        elif getattr(bypass, "victim_mac", None):
            why = ("the host was found and the sequence did not reach the "
                   "rewrite rules, so the bridge was never asked for its "
                   "address")
        else:
            why = ("the downstream host never spoke, so the bridge is "
                   "still transparent")
        # **Stopped and not merely let go of.** This used to drop the
        # reference and record the failure, which left the sequence
        # running: it is a thread inside one of two `timeout`-bounded
        # tcpdumps at this point, and a device slow enough to miss the
        # deadline reaches the rewrite rules afterwards. The identity
        # would then be taken with the record saying it was not, the
        # one-shot spent, the restore path disarmed, and the component
        # never appended -- so nothing puts the address back at shutdown
        # either. `_run_sequence`'s own `_running` checks are what make
        # this effective, and they are why clearing the flag is the half
        # that matters.
        stopped = _stop_the_sequence(bypass)
        # Four states and four clauses, because two of them read the same
        # from a boolean: a sequence that refused *had* installed four
        # DROP rules and has already put them back, so "had installed
        # nothing to tear down" denied the record written beside it --
        # being asked for the address means `_go_silent` ran -- and a
        # teardown that *failed* is not the same as one with nothing to
        # do. See `_stopped_clause`.
        did = _stopped_clause(stopped,
                              getattr(bypass, "_rewrite_attempted", False))
        logger.error(
            "nac_bypass did not take the host's identity within %d s (phase "
            "%r): %s. The sequence %s, so it cannot take the identity after "
            "this line.", _SEQUENCE_DEADLINE, phase, why, did)
        if not attempt["restoring"]:
            # Recorded as the failure it is, so the rung is spent and the
            # restore path is **not** armed: re-running this at every boot
            # until a host happens to be awake is the per-cycle retry the
            # one-shot exists to prevent, and it would make the move
            # outside the ladder.
            trigger.taken("nac_bypass did not take the host's identity: %s"
                          % why)
        return None

    def shutdown():
        """Stop a sequence that started and has not become active yet.

        **The third caller of `_stop_the_sequence`, and the one the
        other two were written for.** `poll` holds the bypass in
        `attempt` until `_watch` sees `_phase == "active"`, which takes
        up to `_SEQUENCE_DEADLINE` -- and only then is it appended to
        `components`, which is the list `_stop_each` walks. So a
        shutdown inside that window saw none of it:

          * `_running` stayed true and nothing called `stop()`;
          * the sequence's thread is `daemon=True`, so it died with the
            process -- mid-sequence, possibly with `_go_silent`'s four
            DROP rules on the bridge and no record of them;
          * `trigger.taken(...)` was never written, so `pending()` is
            still true and `was_started()` still false.

        Measured across two processes: the second one starts the
        sequence **again**, with `attempt["was"]` None -- so the
        swapped-host guard `identity_taken()` exists to arm is
        disarmed, which `_watch`'s own comment calls "a second one is
        what a port-security violation is". And
        `raccoon-implant.service` is `Restart=always, RestartSec=10`,
        so a crash or a `systemctl restart` within `_SEQUENCE_DEADLINE`
        of rung 4
        firing re-runs the one irreversible move by itself, up to the
        unit's burst limit, with a reboot resetting the counter.

        Recorded as the failure it is, like the deadline's arm, so the
        rung stays spent: the alternative is re-running the move at
        every boot until a host happens to be awake, which is the
        per-cycle retry the one-shot exists to prevent.
        """
        bypass = attempt["bypass"]
        if bypass is None:
            return
        attempt["bypass"] = None
        stopped = _stop_the_sequence(bypass)
        did = _stopped_clause(stopped,
                              getattr(bypass, "_rewrite_attempted", False))
        waited = time.time() - attempt["at"]
        logger.error(
            "This process is shutting down %.0f s into the way out's rung 4, "
            "before it became active (phase %r). The sequence %s.",
            waited, getattr(bypass, "_phase", "?"), did)
        if not attempt["restoring"]:
            trigger.taken(
                "the implant shut down %.0f s into the sequence, before it "
                "took the host's identity: %s" % (waited, did))

    poll.shutdown = shutdown
    return poll


def _stop_each(components) -> None:
    """Stop every component, in reverse, whatever any of them does.

    A function rather than a loop inside `main()` so that it can be
    driven: this is what puts the bridge's MAC back, releases rung 4's
    identity and drops the duplicate-beacon guard, and a raise in any
    one of them used to skip every component after it -- including the
    guard, whose whole purpose is not to outlive the process.
    """
    said = logging.getLogger("raccoon")
    for name, component in reversed(components):
        said.info("Stopping %s...", name)
        try:
            component.stop()
        except Exception as exc:
            said.error("Stopping %s raised %s; the rest of the shutdown "
                       "continues", name, exc, exc_info=True)


class _BeaconGuard(object):
    """The pid file this process holds, dropped like any other component.

    A component rather than an `atexit` hook, because `main()` already
    stops its components in reverse on the way out and a guard that
    outlived the process would disable the beacon until the next reboot
    -- `/run` survives a unit restart where a private `/tmp` did not.
    """

    def stop(self):
        from software.c2 import beacon_standalone
        beacon_standalone.remove_pid()


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Raccoon Implant")
    parser.add_argument("-c", "--config", help="Path to raccoon.yaml")
    args = parser.parse_args()

    config = load_config(args.config)
    setup_logging(config)
    logger = logging.getLogger("raccoon")
    _check_agent_beacon_conflict(config)

    from software.notifications import init_notifier
    notifier = init_notifier(config)
    logger.info("Notifications: %s", "enabled" if notifier.enabled else "disabled")

    logger.info("=" * 60)
    logger.info("  Raccoon Implant starting")
    logger.info("=" * 60)

    components = []

    if config["sniffer"]["enabled"]:
        from software.sniffer.bridge_tap import BridgeTap
        from software.watchdog import set_bridge_tap
        bridge = BridgeTap(config)
        if not bridge.setup_bridge():
            logger.error("Bridge setup failed — aborting")
            sys.exit(1)
        set_bridge_tap(bridge)
        components.append(("bridge", bridge))

    if config.get("nac_bypass", {}).get("enabled"):
        from software.nac_bypass import NACBypass
        nac = NACBypass(config)
        nac.start()
        components.append(("nac_bypass", nac))
        logger.info("NAC bypass enabled — running in background")

    if config["cover"]["enabled"]:
        cover_mode = config.get("device_mode", "cisco_phone")
        if cover_mode == "hp_printer":
            from software.cover.hp_printer import HPPrinterCover
            cover = HPPrinterCover(config)
        else:
            from software.cover.cisco_phone import CiscoCover
            cover = CiscoCover(config)
        cover.start()
        cover_cfg = config["cover"].get(cover_mode, {})
        logger.info("Cover mode: %s (hostname: %s, model: %s)",
                     cover_mode,
                     cover_cfg.get("hostname", "auto"),
                     cover_cfg.get("model", "default"))
        components.append(("cover", cover))

    if config["c2"]["enabled"]:
        # **Take the guard, do not only read it.** This asked
        # `already_running()` and wrote nothing, so it never held
        # anything: `raccoon-beacon.service` carries
        # `ExecStartPre=/bin/sleep 30` and this unit has no delay, so on
        # every boot this process asked first, was told "no beacon",
        # started an embedded one and left no trace -- and thirty
        # seconds later the standalone asked the same question and got
        # the same answer. Two beacons on every shipped install that can
        # use the way out, each one's startup sweep tearing down the
        # other's live radio rung, both writing one window's `spent`.
        from software.c2 import beacon_standalone
        _guard_taken = beacon_standalone.write_pid()
        _guard_problem = beacon_standalone.guard_unavailable()
        if not _guard_taken and not _guard_problem:
            logger.info("Another beacon process holds %s — skipping "
                        "embedded C2", beacon_standalone.PID_FILE)
        else:
            if _guard_taken:
                components.append(("beacon guard", _BeaconGuard()))
            else:
                # The guard could not be **written**, which is not
                # "somebody holds it": refusing on that left the device
                # with no beacon at all.
                logger.warning(
                    "The duplicate-beacon guard %s could not be taken (%s), "
                    "so the embedded beacon starts without one",
                    beacon_standalone.PID_FILE, _guard_problem)
            c2_cfg = config["c2"]
            sliver_cfg = c2_cfg.get("sliver", {})
            fallback_cfg = c2_cfg.get("fallback", {})

            sliver_started = False
            if sliver_cfg.get("enabled"):
                from software.c2.sliver import SliverManager
                sliver = SliverManager(config)
                if sliver.is_implant_available or sliver_cfg.get("staging_url"):
                    sliver.start()
                    components.append(("sliver", sliver))
                    sliver_started = True
                    logger.info("Sliver implant manager started")
                else:
                    logger.warning("Sliver enabled but binary not found at %s — trying fallback",
                                   sliver_cfg.get("implant_path"))

            if not sliver_started and not fallback_cfg.get("enabled"):
                # **And then nothing runs a beacon here**, so the guard
                # this process is holding is a guard nobody needs: the
                # standalone unit would exit 0 under
                # `Restart=on-failure` and never be retried, and the
                # device would have no beacon at all. Dropped rather
                # than held, and said out loud, because that config
                # (`sliver.enabled` with no binary, `fallback.enabled`
                # false) is one an operator can write.
                logger.warning(
                    "No beacon will be started here (sliver unavailable and "
                    "c2.fallback.enabled is false), so the duplicate-beacon "
                    "guard is released for the standalone unit")
                beacon_standalone.remove_pid()
                components[:] = [entry for entry in components
                                 if entry[0] != "beacon guard"]
            if not sliver_started and fallback_cfg.get("enabled"):
                from software.c2.beacon import (Beacon,
                                                beacon_config_from_fallback)
                beacon = Beacon(beacon_config_from_fallback(c2_cfg))
                beacon.start()
                components.append(("beacon", beacon))
                logger.info("Python fallback beacon started")

        from software.c2.exfil import Exfiltrator
        exfil = Exfiltrator(config)
        exfil.start()
        components.append(("exfil", exfil))

    shutdown = False

    def handle_signal(sig, frame):
        nonlocal shutdown
        shutdown = True

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    if config["sniffer"]["enabled"]:
        import threading
        sniff_thread = threading.Thread(target=bridge.start_capture, daemon=True, name="sniffer")
        sniff_thread.start()

    # Rung 4 of the way out, if this build has it: the beacon decides in
    # its own process and this one owns the component, so they meet over a
    # file. None, and no polling at all, unless c2.way_out is on and the
    # bypass is not already configured -- see `way_out_identity_poller`.
    identity_poller = way_out_identity_poller(config)

    logger.info("All components started — operational")

    while not shutdown:
        time.sleep(1)
        if identity_poller is not None:
            started = identity_poller()
            if started is not None:
                components.append(("nac_bypass", started))
                identity_poller = None

    logger.info("Shutdown initiated")
    # **Before `_stop_each`, because this one is not in that list.** A
    # rung-4 sequence that has started and not yet become active is held
    # by the poller, not by `components` -- see `poll.shutdown`.
    if identity_poller is not None:
        identity_poller.shutdown()
    _stop_each(components)

    if config["sniffer"]["enabled"]:
        bridge.teardown_bridge()

    logger.info("Raccoon Implant offline")


if __name__ == "__main__":
    main()
