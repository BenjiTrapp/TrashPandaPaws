#!/usr/bin/env python3
"""Rung 4: take an identity -- which this repository already does.

`software/nac_bypass.py` forwards EAPOL so the downstream device stays
authenticated, learns its MAC, IP and the gateway's MAC from the bridge,
and then originates the implant's own traffic under that identity. It
ships `enabled: false` and is started as a component of `main.py`.

So rung 4 is **a trigger, not an implementation**. The predecessor design
ruled a NAC verb out because *"a cross-process trigger is a mechanism this
repository does not have"*; this project builds that mechanism for its own
reasons, which is what makes the rung affordable.

Three properties, and each is a test here:

  * **One-shot per deployment.** A move that can turn the port off does
    not get retried on a hunch, however the arithmetic looks next cycle.
    A delivering leg does **not** re-arm it.
  * **Pre-spent when the operator already enabled the bypass.** With
    `nac_bypass.enabled: true` the identity was taken at boot, and the
    scout reads that rather than letting the rung be offered twice.
  * **Not offered at all without a fresh scout document**, because the
    pre-spent fact lives in it. The safe default of an unknown is not to
    make the one irreversible move.

This is still the rung that can **turn the port off**: sticky MAC, port
security or a NAC violation ends this implant's connectivity for good,
with nobody's hand on the device. The human chose that trade explicitly:
dark is useless.
"""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2 import beacon as beacon_mod
from software.c2.beacon import read_way_out_policy
from software.scout import handoff
from software.scout.trigger import IdentityTrigger
from software.tests import test_egress_decider as _decider
from software.tests import way_out_scratch as _scratch


class IdentityCase(_decider.DeciderCase):
    def setUp(self):
        super().setUp()
        self.state = _scratch.scratch(self, "raccoon-identity-")

    def beacon(self, hours_dark=24.0, document=True, pre_spent=False,
               **extra):
        beacon = _scratch.assert_live(self, self.a_beacon(
            way_out=read_way_out_policy({"enabled": True,
                                         "state_dir": self.state}),
            **extra))
        beacon._stuck_cycles = int(hours_dark * 12)
        if document:
            handoff.write_document(self.state, {
                "version": handoff.DOCUMENT_VERSION,
                "published": time.time(),
                "evidence": beacon._egress_state(),
                "tap": {"flags": []},
                "identity_pre_spent": pre_spent,
                "recommendation": None})
        return beacon

    def request(self):
        return handoff.read_document_at(handoff.identity_path(self.state), 1)


class TestTheVerb(IdentityCase):
    def test_it_writes_one_request_and_says_what_it_asked_for(self):
        beacon = self.beacon()
        answer = beacon._exec_egress("identity")

        self.assertNotIn("[error]", answer)
        request = self.request()
        self.assertIsNotNone(request, "no request file was written")
        self.assertIn("requested", request)
        self.assertIn("nac_bypass", answer)
        self.assertIn("Not a test", answer)

    def test_the_request_file_is_private(self):
        self.beacon()._exec_egress("identity")
        self.assertEqual(
            os.stat(handoff.identity_path(self.state)).st_mode & 0o777,
            0o600)

    def test_a_second_attempt_is_refused_as_spent(self):
        beacon = self.beacon()
        self.assertNotIn("[error]", beacon._exec_egress("identity"))
        answer = beacon._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("once", answer)

    def test_a_restart_of_the_beacon_does_not_re_arm_it(self):
        # The latch lived only in memory, on a unit with `Restart=always`,
        # for the one move the page says in bold ends this implant's
        # connectivity **for good**. The window's budget was made durable
        # and this was not.
        first = self.beacon()
        self.assertNotIn("[error]", first._exec_egress("identity"))

        restarted = self.beacon()
        answer = restarted._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("once", answer)

    def test_a_second_ask_does_not_erase_what_came_of_the_first(self):
        # The second write was a fresh dict over the same path, so it
        # deleted the `taken` and `detail` keys `main.py` had written --
        # destroying the only durable record that the bypass had already
        # been started, which is what an operator reads on a recovered
        # device, and making the scout publish `identity_pre_spent: false`
        # for the rest of the deployment.
        from software.scout.trigger import IdentityTrigger

        self.beacon()._exec_egress("identity")
        IdentityTrigger(self.state).taken("nac_bypass was started")

        self.beacon()._exec_egress("identity")
        record = self.request()
        self.assertEqual(record["detail"], "nac_bypass was started")
        self.assertIn("taken", record)
        self.assertIsNone(IdentityTrigger(self.state).pending())

    def test_deleting_the_request_file_re_arms_it_without_a_restart(self):
        # The page says deleting `way_out_identity.json` is the way back,
        # and it was not: the refusal path used to set the in-memory flag
        # as well, so the file's existence was cached and an operator who
        # deleted it found the rung still refused until the beacon
        # restarted. The file is the authority.
        beacon = self.beacon()
        self.assertNotIn("[error]", beacon._exec_egress("identity"))
        self.assertIn("[error]", beacon._exec_egress("identity"))

        os.unlink(handoff.identity_path(self.state))

        self.assertNotIn("[error]", beacon._exec_egress("identity"),
                         "the rung is still refused by this process's "
                         "memory of a file that is gone")

    def test_a_request_that_could_not_be_written_is_still_spent(self):
        # The file is the latch across restarts, and the flag is the latch
        # when there is no file: a read-only /opt or a full disk must not
        # turn the one irreversible move into one this implant retries
        # every cycle for as long as the outage lasts. Failed for real
        # rather than patched -- a directory at the request's own name,
        # which `os.replace` cannot move a file onto -- because
        # `_way_out_write` raises nothing, so a silent failure and a
        # no-op are the same thing to every caller.
        os.mkdir(handoff.identity_path(self.state))
        beacon = self.beacon()

        # **And reported as the failure it is.** This answered with the
        # success sentence, so the attempt's log line and the trail --
        # the one artefact meant to outlive the window -- both said the
        # implant had asked its main process to take the host's identity,
        # about the one irreversible rung, while nothing had been asked.
        answer = beacon._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("could not be written", answer)
        self.assertIn("Nothing was asked", answer)
        self.assertIsNone(self.request(), "the write was supposed to fail")

        # Spent all the same, and the second refusal is the latch's and
        # not the file's.
        answer = beacon._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("once", answer)

    def test_a_delivering_leg_does_not_re_arm_it(self):
        beacon = self.beacon()
        beacon._exec_egress("identity")
        beacon._leg_recovered()
        self.assertIn("[error]", beacon._exec_egress("identity"))

    def test_an_operator_who_already_enabled_the_bypass_has_spent_it(self):
        beacon = self.beacon(pre_spent=True)
        answer = beacon._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("nac_bypass.enabled", answer)
        self.assertIsNone(self.request())

    def test_without_a_fresh_document_it_is_not_offered(self):
        beacon = self.beacon(document=False)
        answer = beacon._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("scout", answer)
        self.assertIsNone(self.request())

    def test_a_stale_document_is_no_document(self):
        beacon = self.beacon(document=False)
        handoff.write_document(self.state, {
            "version": handoff.DOCUMENT_VERSION,
            "published": time.time() - 100000,
            "evidence": beacon._egress_state(), "tap": {"flags": []},
            "identity_pre_spent": False, "recommendation": None})
        self.assertIn("[error]", beacon._exec_egress("identity"))

    def test_the_gate_still_decides_whether_it_may_be_taken(self):
        # The verb's own latch is about *how often*; the arithmetic is
        # about *when*. One does not stand in for the other.
        beacon = self.beacon(hours_dark=1)
        allowed, numbers = beacon._way_out_allows("identity")
        self.assertFalse(allowed)
        self.assertEqual(numbers["rung"], 4)


class TestTheTrigger(IdentityCase):
    """`main.py`'s side: the component that owns `NACBypass`."""

    def test_nothing_pending_answers_none(self):
        self.assertIsNone(IdentityTrigger(self.state).pending())

    def test_a_request_is_pending_until_it_is_taken(self):
        beacon = self.beacon()
        beacon._exec_egress("identity")
        trigger = IdentityTrigger(self.state)

        self.assertIsNotNone(trigger.pending())
        # Still pending on a second look: `main.py` could be restarted
        # between reading the request and acting on it, and a request that
        # cleared itself on being read would be a rung spent on nothing.
        self.assertIsNotNone(trigger.pending())

        trigger.taken("the bypass was started")
        self.assertIsNone(trigger.pending())
        self.assertIsNone(IdentityTrigger(self.state).pending())

    def test_what_happened_is_recorded_for_the_scout_to_read(self):
        self.beacon()._exec_egress("identity")
        trigger = IdentityTrigger(self.state)
        trigger.taken("the bypass was started")
        record = handoff.read_document_at(handoff.identity_path(self.state), 1)
        self.assertEqual(record["detail"], "the bypass was started")
        self.assertIn("taken", record)

    def test_rubbish_in_the_request_file_is_nothing_pending(self):
        for text in ("", "{not json", "[]", '{"version": 99}'):
            with self.subTest(text=text):
                Path(handoff.identity_path(self.state)).write_text(text)
                self.assertIsNone(IdentityTrigger(self.state).pending())

    def test_an_unwritable_directory_is_nothing_pending(self):
        trigger = IdentityTrigger(os.path.join(self.state, "nope", "deeper"))
        self.assertIsNone(trigger.pending())
        trigger.taken("nothing to record")


class TestTheLatchIsNotDemotedByALaterWrite(IdentityCase):
    """`started: true` is adopted upward only, like the window's `spent`.

    `taken()`'s `started` argument defaults False and was written
    unconditionally, so one ordinary `taken(detail)` turned
    `was_started()` True -> False and `identity_taken()` from the host's
    MAC -> None. `victim_mac` is kept for exactly that reason -- its own
    docstring says "it is the record of an irreversible move" -- and
    became unreachable, because `identity_taken()` gates on `started is
    True`.

    In the field: the implant has taken an authenticated workstation's
    MAC, `main.py` puts its own back on shutdown, and with the restore
    path disarmed the next boot sees a port latched to the victim's
    address now showing the implant's own -- with the one-shot meaning
    there is nothing left to try. That is the harm `was_started()`
    exists to prevent.

    Every caller today is guarded by `if not attempt["restoring"]` and
    the active path always passes `started=True`, so the exposure was
    nil. The defect was that nothing in `taken()` enforced it.
    """

    def test_a_later_write_cannot_demote_a_taken_identity(self):
        from software.scout.trigger import IdentityTrigger

        trigger = IdentityTrigger(self.state)
        self.beacon()._exec_egress("identity")
        trigger.taken("nac_bypass took aa:bb:cc:dd:ee:ff", started=True,
                      victim_mac="aa:bb:cc:dd:ee:ff")
        self.assertTrue(trigger.was_started())
        self.assertEqual(trigger.identity_taken(), "aa:bb:cc:dd:ee:ff")

        # An ordinary later write, of the shape three callers make.
        trigger.taken("the implant shut down 12 s into the sequence")

        self.assertTrue(
            trigger.was_started(),
            "one later `taken(detail)` disarmed the restore path for an "
            "implant that has already taken the host's identity")
        self.assertEqual(
            trigger.identity_taken(), "aa:bb:cc:dd:ee:ff",
            "the MAC is kept and became unreachable, because "
            "`identity_taken()` gates on `started`")
        self.assertIn("shut down", self.request()["detail"],
                      "the newer detail was not kept")

    def test_a_victim_mac_without_a_take_is_not_a_taken_identity(self):
        # `identity_taken()` gates on `started is True`, and nothing
        # drove that gate: the mutation that drops it survived 259
        # tests. The guard is unreachable through today's callers --
        # only the `started=True` one passes `victim_mac` -- and
        # `taken()`'s own comment warns that "a sixth caller costs the
        # one durable record", so the gate is the thing that would
        # catch it.
        from software.scout.trigger import IdentityTrigger
        from software.scout import handoff

        trigger = IdentityTrigger(self.state)
        self.beacon()._exec_egress("identity")
        record = self.request()
        record["taken"] = 1.0
        record["victim_mac"] = "aa:bb:cc:dd:ee:ff"
        record["started"] = False
        handoff.write_private_json(
            handoff.identity_path(self.state), record)

        self.assertFalse(trigger.was_started())
        self.assertIsNone(
            trigger.identity_taken(),
            "a MAC written beside `started: false` was read as a taken "
            "identity, so a restore would arm against a host nothing took")

    def test_a_first_write_that_took_nothing_still_says_so(self):
        # The other side: `started` false stays false until something
        # actually takes the identity, or the one-shot would arm the
        # restore path for a sequence that never ran.
        from software.scout.trigger import IdentityTrigger

        trigger = IdentityTrigger(self.state)
        self.beacon()._exec_egress("identity")
        trigger.taken("nac_bypass did not take the host's identity")

        self.assertFalse(trigger.was_started())
        self.assertIsNone(trigger.identity_taken())


class TestMainStartsTheBypassOnRequest(IdentityCase):
    """The poll in `software/main.py`, which owns the component.

    `NACBypass` is patched on **its own module** and not on `main`'s
    namespace, because `main.py` imports it inside the branch that uses
    it -- every component there is imported that way, and this one pulls
    in scapy, so a module-level import would make a build that never
    touches this rung fail to start without it. These tests used
    `create=True` on `main`, which is what let that import be hoisted to
    the top of the file without any of them noticing.
    """

    def config(self, enabled=True, nac=False):
        return {
            "network": {"upstream_iface": "eth0", "downstream_iface": "eth1",
                        "bridge_name": "br0"},
            "nac_bypass": {"enabled": nac},
            "c2": {"way_out": {"enabled": enabled, "state_dir": self.state}},
        }

    def main_log(self):
        """Every line `main.py` logged, and nothing printed at the suite.

        The idiom `test_egress_decider._Collected` sets out, for the one
        line here that is a statement to whoever recovers the device: the
        deadline's, which names the phase the sequence was in.
        """
        from software import main as main_mod       # noqa: F401 -- the
        # module under test; the logger itself is the named one it uses.
        import logging
        collected = _decider._Collected()
        logger = logging.getLogger("raccoon")
        propagate = logger.propagate
        logger.addHandler(collected)
        logger.propagate = False
        self.addCleanup(setattr, logger, "propagate", propagate)
        self.addCleanup(logger.removeHandler, collected)
        return collected

    def test_importing_main_does_not_import_the_bypass(self):
        # The cost this lazy import exists for, measured rather than
        # asserted about the source: `nac_bypass` pulls in scapy, every
        # other component in `main.py` is imported inside the branch that
        # uses it, and a module-level import would make a build that never
        # touches rung 4 pay for it at startup -- and fail to start at all
        # on an image without scapy. A fresh interpreter, because this one
        # has imported it already.
        import subprocess

        source = ("import sys; import software.main; "
                  "print('software.nac_bypass' in sys.modules)")
        done = subprocess.run(
            [sys.executable, "-c", source], capture_output=True, text=True,
            cwd=str(REPO_ROOT), timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        self.assertEqual(done.stdout.strip(), "False",
                         "importing software.main imported nac_bypass, and "
                         "with it scapy, on every build there is")

    def test_a_pending_request_starts_the_bypass_once(self):
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        started = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(started)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNotNone(poller)
            # The sequence runs on its own thread, so the first poll
            # starts it and hands back nothing: there is no identity yet.
            self.assertIsNone(poller())
            self.assertIsNone(self.request().get("taken"))

            self.last.become_active()
            component = poller()
            self.assertIsNotNone(component)
            self.assertIsNone(poller(), "the bypass was started twice")

        self.assertIn("start", started)
        record = self.request()
        self.assertIn("taken", record)
        self.assertTrue(record["started"])
        self.assertIn("aa:bb:cc:dd:ee:ff", record["detail"])

    def fake(self, log):
        """A stand-in shaped like the real `NACBypass` lifecycle.

        **`start()` only spawns a thread**, and the sequence behind it
        can return having taken nothing -- its own documented failure is
        "host discovery failed, bridge remains transparent", which
        happens whenever the downstream host is asleep, which is often
        *why* the port went quiet. So the fake starts in `discovery` and
        only `become_active` puts it where the real one puts itself when
        the rewrite rules go in.
        """
        case = self

        class FakeBypass(object):
            def __init__(self, config):
                self._phase = "idle"
                self._running = False
                self.victim_mac = None
                # The real class's two flags: `_rewrite_attempted` is
                # the historical fact the deadline's record is keyed on,
                # and `_installed` is the present tense the teardown is
                # keyed on. Both are modelled because a fake that lacked
                # them made every teardown unconditional in every test --
                # which is how a bridge bounce on a bridge with nothing
                # in its tables survived three rounds.
                self._rewrite_attempted = False
                self._installed = False
                # **And the third**, which the first two cannot stand
                # in for: whether the bridge really wore the host's
                # MAC. `_rewrite_attempted` is set *before* the MAC
                # read-back, so it covers both "the bridge refused the
                # address" and "it took it and could not be given an
                # IPv4 address" -- and the deadline's record said the
                # first about the second.
                self._rules_applied = False
                log.append(config)
                case.last = self

            def start(self):
                self._running = True
                self._phase = "discovery"
                log.append("start")

            def discover(self):
                """The real one learns the MAC here, before any rule."""
                self.victim_mac = "aa:bb:cc:dd:ee:ff"
                self._phase = "discovered"

            def refuse_the_address(self):
                """What the real sequence does when the bridge refuses.

                `apply_rewrite_rules` installs `_go_silent`'s four DROP
                rules -- which is where `_rewrite_attempted` is set --
                reads the bridge's MAC back, finds its own, and tears
                everything down. So the phase is `idle` and the fact that
                the rules were attempted survives.
                """
                self.discover()
                self._rewrite_attempted = True
                self._installed = True
                self.stop()

            def install_without_becoming_active(self):
                """Rules in, phase not yet `active`.

                The real `apply_rewrite_rules` sets both flags before it
                sets the phase, so this is a state the sequence passes
                through -- and it is the one where a teardown has
                something to undo. Modelled because the shutdown hook's
                two outcomes ("nothing installed" and "the rules came
                back out") read the same from a boolean otherwise.
                """
                self.discover()
                self._rewrite_attempted = True
                self._installed = True

            def spoof_the_mac(self):
                """The MAC moved; nothing has an address yet.

                **The phase the fake had no room for.** It set
                `_rewrite_attempted`, `_installed` and
                `_phase = "active"` in one step, so the two phases the
                real sequence has -- the switch has seen the MAC move,
                and the bridge can use the identity -- were collapsed
                into one and the window between them was untestable.
                `main.py` reads `"active"` as the take, and the real
                `configure_network` runs for up to 90 s after the MAC
                moves.
                """
                self.discover()
                if self._running:
                    self._rewrite_attempted = True
                    self._installed = True
                    self._rules_applied = True
                    self._phase = "spoofed"

            def become_active(self):
                self.discover()
                # As the real sequence does: a bypass that has been
                # stopped applies nothing. The fake used to go active
                # regardless, so "stop was called" was all the restore
                # test could assert -- a fact about this process where
                # the fact needed is about the kernel.
                if self._running:
                    self._rewrite_attempted = True
                    self._installed = True
                    self._rules_applied = True
                    self._phase = "active"

            def become_active_as(self, mac):
                """A different host on the port: a swapped laptop."""
                self.victim_mac = mac
                self._rewrite_attempted = True
                self._installed = True
                self._rules_applied = True
                self._phase = "active"

            def stop(self):
                log.append("stop")
                self._running = False
                self._installed = False
                self._phase = "idle"

        return FakeBypass

    def test_discovering_the_host_is_not_taking_its_identity(self):
        # `victim_mac` is set where the real sequence *discovers* the
        # host, two steps before the rewrite rules go in -- so the MAC
        # alone is not the fact. A sequence that learned the address and
        # then failed to apply the rules has taken nothing.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")

        with mock.patch.object(nac_mod, "NACBypass", self.fake([])):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.discover()
            self.assertIsNone(poller(),
                              "a discovered host was read as a taken one")
            self.assertIsNone(self.request().get("taken"))

            self.last.become_active()
            self.assertIsNotNone(poller())
        self.assertTrue(IdentityTrigger(self.state).was_started())

    def test_a_shutdown_inside_the_window_stops_the_sequence(self):
        # `poll` holds the bypass in its own closure until `_watch` sees
        # `_phase == "active"` -- up to `_SEQUENCE_DEADLINE` -- and only
        # then is it
        # appended to `components`, which is the list `_stop_each`
        # walks. So a shutdown inside that window saw none of it:
        # `_running` stayed true, nothing called `stop()`, the
        # sequence's thread is a daemon and died with the process
        # mid-sequence, and `trigger.taken(...)` was never written.
        #
        # Measured across two processes before the fix: the second one
        # started the sequence **again** with `attempt["was"]` None, so
        # the swapped-host guard `identity_taken()` exists to arm was
        # disarmed. And `raccoon-implant.service` is `Restart=always,
        # RestartSec=10`, so a crash or a `systemctl restart` within
        # the deadline of rung 4 firing re-ran the one irreversible move by
        # itself.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller(), "the sequence should still be in "
                                        "discovery")
            self.last.discover()
            self.assertIsNone(poller())
            self.assertTrue(self.last._running,
                            "this test needs a running sequence")

            poller.shutdown()

        self.assertFalse(self.last._running,
                         "the sequence was left running by a process that "
                         "is going away, inside one of two timeout-bounded "
                         "tcpdumps")
        # `stop()` itself is **not** called here, and that is
        # `_stop_the_sequence`'s own rule: it bounces the bridge to put
        # this implant's address back, and a bridge with its master down
        # does not forward -- so on a sequence with nothing in the
        # tables that would interrupt the host for nothing. Clearing
        # `_running` is the half that stops the sequence.
        self.assertEqual([entry for entry in log if entry == "stop"], [],
                         "the bridge was bounced over a sequence with "
                         "nothing installed: %r" % (log,))
        trigger = IdentityTrigger(self.state)
        self.assertIsNone(trigger.pending(),
                          "the request is still pending, so the next start "
                          "re-runs the one irreversible move")
        self.assertFalse(
            trigger.was_started(),
            "a sequence that never became active armed the restore path")
        self.assertIn("shut down", self.request().get("detail", ""),
                      "the record does not say what happened: %r"
                      % (self.request(),))

        # **And a second process does not start it again**, which is the
        # harm: `Restart=always, RestartSec=10` makes that automatic.
        second = []
        with mock.patch.object(nac_mod, "NACBypass", self.fake(second)):
            again = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(again())
        self.assertEqual(
            [entry for entry in second if entry == "start"], [],
            "a later start re-ran the one irreversible move, and with the "
            "swapped-host guard disarmed: %r" % (second,))

    def test_mains_shutdown_path_calls_the_hook_before_stopping_the_rest(
            self):
        # The hook is only worth having if `main()` calls it, and the
        # tests above call it directly -- so the mutation that deletes
        # the call site survived them. Read from the **AST**, because a
        # text scrape passes on a comment: this file has moved three
        # readers off text scrapes for exactly that, and
        # `test_way_out_handoff`'s guard-wiring test is the idiom.
        #
        # Ordered before `_stop_each`, because a rung-4 sequence that
        # has started and not become active is held by the poller and
        # not by `components` -- and once it *has* become active it is
        # in `components` and `_stop_each` owns it, so calling the hook
        # afterwards would be the wrong way round for the other case.
        #
        # Presence and order only: an AST cannot see that a call is
        # reachable, so `if False:` around it survives this. The
        # *behaviour* is pinned by the three tests above, which drive
        # the hook; this one exists because deleting the call site
        # survived all three.
        import ast

        tree = ast.parse((REPO_ROOT / "software/main.py").read_text())
        body = next(node for node in ast.walk(tree)
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "main")
        hook = stop = None
        for node in ast.walk(body):
            if not isinstance(node, ast.Call):
                continue
            where = node.func
            if (isinstance(where, ast.Attribute) and where.attr == "shutdown"
                    and isinstance(where.value, ast.Name)
                    and where.value.id == "identity_poller"):
                hook = node.lineno if hook is None else min(hook, node.lineno)
            if (isinstance(where, ast.Name) and where.id == "_stop_each"):
                stop = node.lineno if stop is None else min(stop, node.lineno)

        self.assertIsNotNone(
            hook,
            "main() never calls the poller's shutdown hook, so a rung-4 "
            "sequence inside the deadline is left running and its "
            "request stays pending for the next start")
        self.assertIsNotNone(stop, "main() does not stop its components")
        self.assertLess(
            hook, stop,
            "the hook runs after `_stop_each`, which is the wrong way "
            "round: a sequence that became active is in `components`")

    def test_a_shutdown_with_rules_installed_takes_them_back_out(self):
        # The other outcome of the same hook: the sequence had reached
        # `apply_rewrite_rules` -- `_go_silent`'s four DROP rules are on
        # the bridge -- and had not yet set `_phase = "active"`, so it
        # was still held by the poller and not by `components`. Here the
        # teardown does have something to undo, and the record has to
        # say so.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.install_without_becoming_active()
            self.assertIsNone(poller(), "rules in is not identity taken")

            poller.shutdown()

        self.assertIn("stop", log,
                      "four DROP rules were left on the bridge by a process "
                      "that is going away: %r" % (log,))
        self.assertFalse(self.last._installed)
        self.assertFalse(IdentityTrigger(self.state).was_started())
        self.assertIsNone(IdentityTrigger(self.state).pending())

    def test_a_shutdown_with_no_sequence_running_does_nothing(self):
        # The hook is called unconditionally on the way out, so it has
        # to be a no-op on the ordinary path -- and it must not write a
        # record about a rung that was never taken.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger

        with mock.patch.object(nac_mod, "NACBypass", self.fake([])):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())     # nothing requested it
            poller.shutdown()
            poller.shutdown()               # twice, for good measure

        self.assertFalse(IdentityTrigger(self.state).was_started())
        self.assertIsNone(self.request())

    def test_a_shutdown_after_it_went_active_leaves_the_record_alone(self):
        # Once `_watch` has returned the bypass it is in `components`,
        # and `_stop_each` owns it: the hook must not stop it twice or
        # overwrite the record that says the identity *was* taken.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.become_active()
            self.assertIsNotNone(poller(), "it should have been handed over")
            del log[:]

            poller.shutdown()

        self.assertEqual(log, [], "the hook stopped a component that "
                                 "`_stop_each` owns: %r" % (log,))
        self.assertTrue(IdentityTrigger(self.state).was_started())
        self.assertIn("took", self.request().get("detail", ""))

    def test_a_restore_that_finds_a_different_host_takes_nothing(self):
        # The restore runs the whole sequence again, and that sequence
        # *re-discovers* the downstream host -- it takes whatever speaks
        # on the port now. A laptop swapped between two boots would
        # therefore have been a new irreversible move, on a host nothing
        # priced, repeated at every boot, with the record of the one that
        # *was* priced overwritten. On a port already latched to the
        # first address, a second one is what a port-security violation
        # is, and the one-shot means there is nothing left to try.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            first = main_mod.way_out_identity_poller(self.config())
            first()
            self.last.become_active()
            self.assertIsNotNone(first())
            taken = self.request()

            restarted = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(restarted())
            self.last.become_active_as("de:ad:be:ef:00:01")
            self.assertIsNone(restarted(),
                              "a different host's identity was taken as a "
                              "restore")

        self.assertIn("stop", log, "the bypass was left running on the "
                                   "wrong identity")
        # And the stop *took*: the fake honours `_running` the way the
        # real sequence does now, so a refusal that only logged would
        # leave this phase active.
        self.assertNotEqual(self.last._phase, "active")
        self.assertFalse(self.last._running)
        self.assertEqual(self.request()["detail"], taken["detail"])
        self.assertEqual(self.request()["victim_mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(IdentityTrigger(self.state).identity_taken(),
                         "aa:bb:cc:dd:ee:ff")

    def test_a_refusal_says_what_the_teardown_actually_did(self):
        # The line an operator reads about a host nobody priced. It said
        # "nac_bypass has been stopped" whatever came back from the stop
        # -- a sequence with nothing in the tables, and one whose
        # `stop()` raised, read the same. The deadline path reads that
        # answer into its own clauses; this one threw it away, which is
        # the same species in one of two siblings. And the answer itself
        # was a boolean, so two of the three states it has to tell apart
        # were one.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        log = []

        def refuse_again(bypass, **state):
            for key, value in state.items():
                setattr(bypass, key, value)
            restarted = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(restarted())
            self.last.become_active_as("de:ad:be:ef:00:01")
            for key, value in state.items():
                setattr(self.last, key, value)
            with self.assertLogs("raccoon", level="ERROR") as logs:
                self.assertIsNone(restarted())
            return "\n".join(logs.output)

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            first = main_mod.way_out_identity_poller(self.config())
            first()
            self.last.become_active()
            self.assertIsNotNone(first())

            # Nothing installed: the restore's sequence reached the
            # different host before the rewrite rules, which is where
            # this refusal happens in the field.
            said = refuse_again(self.last, _installed=False,
                                _rewrite_attempted=False)
            self.assertIn("had installed none of the rewrite rules", said)
            self.assertNotIn("has been torn down", said,
                             "the line claims a teardown that did not run: "
                             "%r" % (said,))

            # Nothing installed *now* because the sequence already put
            # its own rules back: a different sentence, and the one the
            # deadline path was given three rounds ago.
            said = refuse_again(self.last, _installed=False,
                                _rewrite_attempted=True)
            self.assertIn("had already torn itself down", said)

            # Installed, and the teardown ran.
            said = refuse_again(self.last, _installed=True,
                                _rewrite_attempted=True)
            self.assertIn("has been torn down", said)

            # Installed, and the teardown refused: not the same answer,
            # and the one an operator has to act on.
            def raise_on_stop():
                raise OSError("ebtables is not here")

            self.last.stop = raise_on_stop
            said = refuse_again(self.last, _installed=True,
                                _rewrite_attempted=True, stop=raise_on_stop)
        self.assertIn("teardown failed", said)
        self.assertIn("may still be on the bridge", said)

    def test_a_restore_that_finds_a_different_host_mid_discovery_waits(self):
        # The same refusal one step earlier, which is where it happens in
        # the field: the mismatch is "checked as soon as the MAC is
        # known, which is two steps before the rules go in", and
        # `_discover_via_arp` then runs for up to a minute. So the
        # ordinary timing of this branch is a sequence that has installed
        # **nothing** -- and a teardown there takes the bridge down to
        # re-address it, which is the downstream host's network, on the
        # one path this implant still has, at every boot of a swapped
        # desk.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            first = main_mod.way_out_identity_poller(self.config())
            first()
            self.last.become_active()
            self.assertIsNotNone(first())
            taken = self.request()

            restarted = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(restarted())
            # Discovered, and no further: `victim_mac` is set and the
            # rewrite rules were never attempted.
            self.last.victim_mac = "de:ad:be:ef:00:01"
            self.last._phase = "discovered"
            del log[:]
            self.assertIsNone(restarted())

        self.assertNotIn("stop", log,
                         "the teardown ran on a bridge with nothing "
                         "installed on it")
        self.assertFalse(self.last._running,
                         "the sequence was left to reach the rewrite rules "
                         "on the wrong identity")
        self.assertEqual(self.request()["detail"], taken["detail"])
        self.assertEqual(IdentityTrigger(self.state).identity_taken(),
                         "aa:bb:cc:dd:ee:ff")

    def test_a_restore_of_the_same_host_is_allowed(self):
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            first = main_mod.way_out_identity_poller(self.config())
            first()
            self.last.become_active()
            first()

            restarted = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(restarted())
            self.last.become_active()
            self.assertIsNotNone(restarted())
        self.assertEqual(self.request()["victim_mac"], "aa:bb:cc:dd:ee:ff")

    def test_a_record_with_no_mac_at_all_does_not_block_a_restore(self):
        # A request written by a build older than the field. Refusing
        # every restore on it would lose the identity on the first
        # upgrade, which is the cost this whole path exists to avoid.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        IdentityTrigger(self.state).taken("it was started", started=True)
        self.assertIsNone(IdentityTrigger(self.state).identity_taken())

        with mock.patch.object(nac_mod, "NACBypass", self.fake([])):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.become_active_as("de:ad:be:ef:00:01")
            self.assertIsNotNone(poller())

    def test_a_spoofed_mac_alone_is_not_recorded_as_a_take(self):
        """The window between the MAC moving and the bridge being usable.

        `main.py` reads `_phase == "active"` as the take and then writes
        `trigger.taken(..., started=True)` -- the only durable record of
        the irreversible move, which also arms the restore to re-run the
        whole sequence at every boot. That phase used to be set one step
        *before* `configure_network`, whose DHCP arm runs for up to 90 s,
        so the 1 Hz poll landed inside that window every time. Measured
        in a two-process run with the real `NACBypass`: the record was on
        the disk saying `started: true` **3.9 seconds before**
        `_run_sequence` logged that the sequence was "being torn down
        rather than recorded as a take", and the record never changed.

        The fake had no room for this either -- it set
        `_rewrite_attempted`, `_installed` and `"active"` in one step,
        collapsing the two phases the defect lives between.
        """
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        self.beacon()._exec_egress("identity")
        started = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(started)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.spoof_the_mac()
            self.assertEqual(self.last._phase, "spoofed")

            # The poll that lands inside the window.
            self.assertIsNone(poller())
            record = self.request()
            self.assertFalse(
                record.get("started"),
                "the one durable record says the move worked while the "
                "bridge has no address and no route: %r" % (record,))

            # And once the sequence really finishes, it is a take.
            self.last.become_active()
            poller()

        record = self.request()
        self.assertTrue(record.get("started"),
                        "a completed sequence was not recorded as a take, "
                        "so this test would pass on a poller that records "
                        "nothing at all")

    def test_a_sequence_that_takes_nothing_is_recorded_as_a_failure(self):
        # The defect this two-step exists for: `start()` returning was
        # read as "the identity has been taken", so a host that never
        # spoke was written down as a success -- spending the one-shot on
        # nothing *and* arming the restore path, which at the next boot,
        # with the host awake, would have run the whole sequence again
        # and taken the identity on a healthy implant with no outage and
        # no arithmetic at all.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        from software.scout.trigger import IdentityTrigger
        self.beacon()._exec_egress("identity")
        started = []
        logged = self.main_log()

        with mock.patch.object(nac_mod, "NACBypass", self.fake(started)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.assertEqual(self.last._phase, "discovery",
                             "the sequence has to be mid-discovery when the "
                             "deadline passes for this to be that case")
            later = time.time() + 1e6
            with mock.patch.object(main_mod.time, "time", lambda: later):
                self.assertIsNone(poller())

        record = self.request()
        self.assertIn("taken", record)
        self.assertFalse(record["started"])
        self.assertIn("never spoke", record["detail"])
        # **And the sequence was stopped, not let go of.** It is a thread
        # inside a bounded tcpdump at this point, and a device slow enough
        # to miss the deadline reaches the rewrite rules afterwards -- so
        # abandoning it took the identity with the record saying it had
        # not been taken, the one-shot spent and the restore disarmed.
        #
        # Through `_running` and **not** through `stop()` on this path:
        # with no `victim_mac` the sequence never reached
        # `apply_rewrite_rules`, where everything it installs goes in, and
        # `stop()` takes the bridge down and up -- which would interrupt
        # the downstream host's network on a path whose own line calls the
        # bridge still transparent. `_run_sequence`'s `_running` checks
        # are what stop it, and they are the half that matters.
        self.assertFalse(self.last._running)
        self.assertNotIn("stop", started,
                         "the teardown ran on a bridge that had nothing "
                         "installed on it")
        self.assertEqual(self.last._phase, "discovery",
                         "something re-addressed the bridge")
        # And the line still names the phase the sequence was **in**, not
        # the one `stop()` leaves behind: the phase is read before the
        # teardown, because "phase 'idle'" would tell whoever recovers
        # this device nothing about where it got to.
        self.assertTrue(
            any("phase 'discovery'" in message
                for message in logged.warnings),
            "the deadline's line does not say where the sequence was: %r"
            % (logged.warnings,))
        self.assertFalse(IdentityTrigger(self.state).was_started(),
                         "a failure armed the restore path")

    def test_a_restart_of_this_process_restores_the_identity(self):
        # `main.py` stops its components on shutdown and `NACBypass.stop()`
        # puts this implant's own MAC back on the bridge, so a reboot, a
        # config change or a `systemctl restart` released an identity the
        # rung had already paid the irreversible price for -- and the
        # one-shot latch kept it from ever being taken again. The implant
        # kept none of the benefit and all of the cost, and going back to
        # its own MAC is the louder of the two states on a port with
        # sticky MAC: a second address on a port that has seen one is what
        # a NAC violation is.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        started = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(started)):
            first = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(first())
            self.last.become_active()
            component = first()
            self.assertIsNotNone(component)
            component.stop()                      # what shutdown does

            del started[:]
            restarted = main_mod.way_out_identity_poller(self.config())
            self.assertIsNotNone(restarted)
            self.assertIsNone(restarted())
            self.last.become_active()
            self.assertIsNotNone(restarted(),
                                 "the restarted process left the identity "
                                 "released and the rung spent")

        self.assertEqual([entry for entry in started
                          if entry == "start"], ["start"])
        # And once per run of this process, not once per second.
        self.assertIsNone(restarted())

    def test_a_request_that_never_started_is_not_retried_on_a_restart(self):
        # The other direction: a taken record whose detail is a failure is
        # not a fact about the switch, and retrying it on every boot is
        # the per-cycle retry the one-shot exists to prevent.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        with mock.patch.object(nac_mod, "NACBypass",
                               mock.Mock(side_effect=OSError("no ebtables"))):
            main_mod.way_out_identity_poller(self.config())()

        asked = []
        with mock.patch.object(nac_mod, "NACBypass",
                               lambda config: asked.append(1)):
            self.assertIsNone(main_mod.way_out_identity_poller(
                self.config())())
        self.assertEqual(asked, [])
        self.assertIn("no ebtables", self.request()["detail"])

    def test_a_bridge_that_refused_the_address_is_recorded_as_that(self):
        # The other outcome of the same deadline, and it was recorded
        # with the first one's sentence: a bridge that would not take the
        # address gets here with the host already discovered, so "the
        # downstream host never spoke" was false -- in the field
        # `trigger.py` calls "read by whoever recovers the device".
        #
        # **And the fake is stopped, because the real sequence is.**
        # `apply_rewrite_rules` calls `stop()` on the path that refuses,
        # and `stop()` ends at `_phase = "idle"` -- the same phase as
        # "never got that far". So the first fix tested the phase, the
        # phase was `idle` in the field, and the sentence was still
        # wrong; the test passed only because this fake stopped at
        # `discovered`, which that list happened not to name. The MAC is
        # the fact a teardown does not overwrite.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        logged = self.main_log()

        log = []
        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.refuse_the_address()  # discovered, the rules went
            del log[:]                      # in, the bridge kept its own
            later = time.time() + 1e6
            with mock.patch.object(main_mod.time, "time", lambda: later):
                self.assertIsNone(poller())

        # **And no second teardown.** The refused path tears itself down
        # -- `apply_rewrite_rules` calls `stop()` -- so the deadline
        # arrives at a sequence with nothing in the tables. A teardown
        # keyed on `_rewrite_attempted`, which is still true there, took
        # the bridge down, re-addressed it and brought it up: the
        # downstream host's forwarding, for three commands, for nothing.
        self.assertNotIn("stop", log,
                         "the deadline tore down a second time: %r" % (log,))
        # And the line says which of the three states this was: "had
        # installed nothing to tear down" denied the record written
        # beside it, because being asked for the address means
        # `_go_silent` ran.
        self.assertTrue(
            any("already torn itself down" in message
                for message in logged.warnings),
            "the line does not say the sequence had torn itself down: %r"
            % (logged.warnings,))
        self.assertEqual(self.last._phase, "idle",
                         "this case is only the one it is for while the "
                         "refused path ends where `stop()` leaves it")
        detail = self.request()["detail"]
        self.assertIn("refused before it wrote any rule", detail)
        self.assertNotIn("never spoke", detail)

    def test_a_mac_that_did_move_is_recorded_as_having_moved(self):
        """The third outcome of the same deadline, recorded as the first.

        Round 57's phase split created it: `apply_rewrite_rules` now
        *succeeds* and returns one phase earlier, so the MAC moves and
        five rules go in before `configure_network` has answered — and
        when that fails, the deadline's record said "the bridge would
        not take its address, so nothing was rewritten". Measured
        through the real sequence on a real bridge with no DHCP server:
        both halves false, while the journal two screens above said
        `Bridge MAC spoofed to <host>`.

        That sentence is the single durable statement about an
        irreversible move. Whoever recovers the device is told the port
        never saw a second MAC, so they do not look for the
        port-security latch, the violation or the switch's MAC-move
        event that really happened.
        """
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")

        with mock.patch.object(nac_mod, "NACBypass", self.fake([])):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.spoof_the_mac()
            self.assertEqual(self.last._phase, "spoofed")
            later = time.time() + 1e6
            with mock.patch.object(main_mod.time, "time", lambda: later):
                self.assertIsNone(poller())

        record = self.request()
        detail = record["detail"]
        self.assertFalse(record.get("started"),
                         "a sequence that never got an address was recorded "
                         "as a take")
        self.assertIn("the rewrite rules went in", detail)
        self.assertIn("under the host's MAC", detail)
        self.assertNotIn("nothing was rewritten", detail)
        self.assertNotIn("never spoke", detail)
        self.assertNotIn("did not reach the rewrite rules", detail)

    def test_a_host_found_with_the_sequence_unfinished_is_recorded_as_that(
            self):
        # The deadline landing *before* the rules were attempted at all:
        # the host spoke, the phase is `discovered`, and nothing has been
        # installed. Its own sentence, and not the refused bridge's: the
        # bridge was never asked for its address here, and a record that
        # said it refused would be a false statement about the switch in
        # the field `trigger.py` calls "read by whoever recovers the
        # device".
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        log = []

        with mock.patch.object(nac_mod, "NACBypass", self.fake(log)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
            self.last.discover()
            self.assertEqual(self.last._phase, "discovered")
            later = time.time() + 1e6
            with mock.patch.object(main_mod.time, "time", lambda: later):
                self.assertIsNone(poller())

        # And **no teardown**, because there is nothing to tear down:
        # `_go_silent`'s rules go in inside `apply_rewrite_rules`, which
        # this sequence never reached, and `stop()` takes the bridge down
        # to re-address it. Keying that on `victim_mac` -- set two steps
        # earlier, at discovery -- left the bounce happening through the
        # whole of `_discover_via_arp`, which is up to a minute of the
        # downstream host's network for nothing.
        self.assertNotIn("stop", log)
        self.assertFalse(self.last._running)
        detail = self.request()["detail"]
        self.assertIn("did not reach the rewrite rules", detail)
        self.assertNotIn("never spoke", detail)
        self.assertNotIn("refused before it wrote any rule", detail)

    def test_a_restore_that_fails_does_not_erase_what_was_recorded(self):
        # The record says the identity *was* taken, which is a fact about
        # the switch. A restore that cannot run -- scapy gone, ebtables
        # gone -- must not overwrite it with a failure, or the next run
        # would read "it never started" and the one durable statement
        # about an irreversible move would be lost.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        IdentityTrigger(self.state).taken("it was started", started=True)

        with mock.patch.object(nac_mod, "NACBypass",
                               mock.Mock(side_effect=OSError("no ebtables"))):
            self.assertIsNone(main_mod.way_out_identity_poller(
                self.config())())

        record = self.request()
        self.assertEqual(record["detail"], "it was started")
        self.assertTrue(record["started"])
        self.assertTrue(IdentityTrigger(self.state).was_started())

    def test_with_the_way_out_off_there_is_no_poller_at_all(self):
        from software import main as main_mod
        self.assertIsNone(main_mod.way_out_identity_poller(
            self.config(enabled=False)))

    def test_with_the_bypass_already_configured_there_is_no_poller(self):
        # It is running as a component of this process already, so the
        # identity is taken and the rung is pre-spent.
        from software import main as main_mod
        self.assertIsNone(main_mod.way_out_identity_poller(
            self.config(nac=True)))

    def test_no_request_starts_nothing(self):
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        with mock.patch.object(nac_mod, "NACBypass",
                               mock.Mock(side_effect=AssertionError)):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())

    def test_a_bypass_that_raises_is_recorded_and_does_not_escape(self):
        # This runs in `main.py`'s one-second loop, which has no guard: an
        # exception here would take the whole implant down.
        from software import main as main_mod
        from software import nac_bypass as nac_mod
        self.beacon()._exec_egress("identity")
        with mock.patch.object(nac_mod, "NACBypass",
                               mock.Mock(side_effect=OSError("no ebtables"))):
            poller = main_mod.way_out_identity_poller(self.config())
            self.assertIsNone(poller())
        record = handoff.read_document_at(handoff.identity_path(self.state), 1)
        self.assertIn("no ebtables", record["detail"])


if __name__ == "__main__":
    unittest.main()
