#!/usr/bin/env python3
"""The handoff: one file each way between the beacon and the scout.

`beacon.py` is served to a target as source text and may import only the
standard library, so the scout -- which captures with scapy and asks a
model -- cannot live in it and cannot be imported by it. The two halves
meet over two files under the configured state directory, and this module
is about those files and nothing else.

**Not `/tmp`.** Both units set `PrivateTmp=true`, so each process would
get its own private `/tmp` and the handoff would silently never happen.
The directory is configured, and `c2.way_out.state_dir` is where.

**The beacon's side is one file, and it is a cost.** The beacon holds no
task queue and writes nothing but persistence artefacts
(`beacon.py:10387-10408`); this adds one. It is one line of JSON, it says
nothing about the team server, and it is removed when a leg delivers.
Both claims are tested here.

**Fresh or ignored.** A document older than the scout's publishing
interval is ignored, so a dead scout degrades to today's five lines of
evidence rather than to a stale decision. A document from the *future* is
ignored too: a clock that jumped would otherwise make one eternally
fresh.

**The two dead flags stop being dead.** `dot1x_seen` and
`portal_answered` are in the rescue record's format and rendered by the
team server, and until this work nothing set them. The scout sets them
now, the beacon ORs them into the record, and a policy may name them.
"""

import base64
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2 import beacon as beacon_mod
from software.c2 import dns_rescue
from software.c2.beacon import Beacon, read_egress_policy, read_way_out_policy
from software.scout import handoff
from software.tests import way_out_scratch as _scratch
from software.tests import test_egress_decider as _decider

_KEY = b"\x24" * 32


class WayOutCase(unittest.TestCase):
    """A beacon whose state directory is this test's own."""

    def setUp(self):
        self.root = _scratch.scratch(self, "raccoon-way-out-")
        self.logged = _decider._Collected()
        logger = beacon_mod.logger
        propagate = logger.propagate
        logger.addHandler(self.logged)
        logger.propagate = False

        def restore():
            logger.removeHandler(self.logged)
            logger.propagate = propagate

        self.addCleanup(restore)

    def trail(self, state_dir=None) -> list:
        """The attempts, from where they are kept: the trail."""
        path = handoff.trail_path(state_dir or self.root)
        if not os.path.exists(path):
            return []
        return [json.loads(line)
                for line in Path(path).read_text().splitlines()]

    def beacon(self, way_out=None, policy=None, **extra) -> Beacon:
        block = {
            "beacon_interval_seconds": 300,
            "jitter_percent": 0,
            "encryption_key": base64.b64encode(_KEY).decode(),
            "proxy": {"mode": "auto"},
            "https": {"enabled": False},
            "dns": {"enabled": False},
            "smb": {"enabled": False},
            "quic": {"enabled": False},
            "gsocket": {"enabled": False},
            "egress_decider": read_egress_policy(policy),
            "way_out": read_way_out_policy(
                {"enabled": True, "state_dir": self.root}
                if way_out is None else way_out),
        }
        block.update(extra)
        beacon = Beacon({"c2": block})
        self.addCleanup(setattr, beacon, "_running", False)
        # The tripwire the rest of this suite's helpers carry, and the one
        # that was missing: several tests here assert that something reads
        # as `None` or as absent, which is exactly what a *disabled* way
        # out produces -- so a refused block would have left them passing
        # about nothing. Not applied when a test asked for a block of its
        # own: half of this file is about what the reader refuses.
        if way_out is None:
            _scratch.assert_live(self, beacon)
        # A host with a radio, for the reason `DeciderCase.a_beacon`
        # gives: `radio` is the verb these tests reach for when they need
        # a loud one, and `_egress_task` declines it on a host with no
        # wireless -- so without this they would be measuring this
        # machine's hardware.
        patcher = mock.patch.object(beacon, "_radio_iface",
                                    lambda: ("wlan0", ""))
        patcher.start()
        self.addCleanup(patcher.stop)
        return beacon

    def publish(self, state_dir=None, published=None, tap=None,
                evidence=None, recommendation=None, identity_pre_spent=False,
                version=None):
        """One scout document, as the scout writes it."""
        document = {
            "version": handoff.DOCUMENT_VERSION if version is None else version,
            "published": time.time() if published is None else published,
            "evidence": evidence if evidence is not None else {
                "legs": {name: "not_attempted"
                         for name in beacon_mod._RESCUE_TRANSPORTS},
                "flags": [],
            },
            # An open network in range by default, as a host with a
            # radio has: `radio` is the verb these suites reach for when
            # they need a loud one, and `_egress_task` declines it when
            # the scout has seen nothing open -- so without this they
            # would be measuring an empty SSID list.
            "tap": tap if tap is not None else {
                "flags": [], "ssids": [{"ssid": "GuestWifi", "open": True}]},
            "identity_pre_spent": identity_pre_spent,
            "recommendation": recommendation,
        }
        handoff.write_document(state_dir or self.root, document)
        return document


# ── the beacon's state file ──


class TestTheBeaconsStateFile(WayOutCase):
    def test_a_stuck_window_writes_one_line_of_json_the_scout_can_read(self):
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._record_leg("https", beacon_mod._RESCUE_CLASSES["timed_out"])
        beacon._way_out_publish_state()

        state = handoff.read_state(self.root)
        self.assertEqual(state["version"], handoff.STATE_VERSION)
        self.assertEqual(state["stuck_cycles"], 2)
        self.assertEqual(state["evidence"]["legs"]["https"], "timed_out")
        self.assertEqual(state["spent"], 0)
        # And a stamp of when this was written, which is the only thing
        # that tells the scout a beacon has stopped: the window's file is
        # removed when a leg *delivers* and never on a `kill`, a crash or
        # an OOM kill, so without it a dead beacon left the scout
        # capturing and scanning the radio for ever. `test_scout.py` holds
        # the reading side.
        self.assertLess(abs(time.time() - state["touched"]), 60)
        # And one stamp per window, carried across every cycle of it. It
        # is the only thing either side has that *names* a window: the
        # scout tells one outage from the next by it, and a beacon that
        # re-stamped `opened` every cycle would make every publish look
        # like a new window -- the scout would drop its evidence each
        # time, and every borrow rung would find nothing to act on.
        opened = state["opened"]
        self.assertLess(abs(time.time() - opened), 60)
        beacon._stuck_cycles = 3
        beacon._way_out_publish_state()
        again = handoff.read_state(self.root)
        self.assertEqual(again["opened"], opened,
                         "the window was re-stamped on the second cycle")
        self.assertGreaterEqual(again["touched"], state["touched"])
        # And not the attempts: the file is rewritten whole on every one
        # of them, `budget` has no upper bound, and nothing read the list.
        # The trail beside it is the record. See
        # `Beacon._way_out_record_attempt`.
        self.assertNotIn("attempts", state)

    def test_it_says_nothing_about_the_team_server(self):
        # The one new artefact on the implant's disk. A file naming the
        # callback URL, the DNS zone or the key would be a second place an
        # investigator finds the operator's infrastructure.
        beacon = self.beacon(
            https={"enabled": True,
                   "callback_url": "https://c2.example.com/api/v1/beacon"},
            dns={"enabled": True, "domain": "rescue.example.com",
                 "resolver": "8.8.8.8"})
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()

        text = Path(handoff.state_path(self.root)).read_text()
        for secret in ("c2.example.com", "rescue.example.com", "8.8.8.8",
                       base64.b64encode(_KEY).decode()):
            self.assertNotIn(secret, text)

    def test_the_beacon_writes_the_window_and_the_trail_and_no_more(self):
        # Three files are the beacon's in all: the window, the trail, and
        # rung 4's request -- and rung 4 needs a scout document, so a
        # window with no document leaves two. The count matters because
        # the page gives the operator a table of six and the footprint of
        # a device built to look like an IP phone is the one number that
        # has to be right.
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        beacon._way_out_record_attempt({"verb": "gsocket"})
        self.assertEqual(sorted(os.listdir(self.root)),
                         [handoff.STATE_NAME, handoff.TRAIL_NAME])

    def test_it_is_private(self):
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        mode = os.stat(handoff.state_path(self.root)).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_a_leg_delivering_removes_it(self):
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        self.assertIsNotNone(handoff.read_state(self.root))

        beacon._leg_recovered()
        self.assertIsNone(handoff.read_state(self.root))
        self.assertFalse(os.path.exists(handoff.state_path(self.root)))

    def test_an_attempt_is_recorded_into_it(self):
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        beacon._way_out_record_attempt({"verb": "gsocket", "rung": 2})
        beacon._way_out_record_attempt({"verb": "proxy", "rung": 2})

        attempts = self.trail()
        self.assertEqual([entry["verb"] for entry in attempts],
                         ["gsocket", "proxy"])
        for entry in attempts:
            self.assertIn("at", entry)
            self.assertIn("window", entry)

    def test_with_the_feature_off_nothing_is_written_at_all(self):
        beacon = self.beacon(way_out={"enabled": False,
                                      "state_dir": self.root})
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        beacon._way_out_record_attempt({"verb": "gsocket"})
        self.assertEqual(os.listdir(self.root), [])

    def test_a_state_directory_that_cannot_be_written_costs_nothing(self):
        # A read-only /opt, a full disk, a path that is a file. The beacon
        # is the access: a handoff that cost it its loop would be the worst
        # trade available on a dropped device.
        unwritable = os.path.join(self.root, "a-file")
        Path(unwritable).write_text("not a directory\n")
        for state_dir in (unwritable, os.path.join(unwritable, "under"),
                          "/proc/way-out-cannot-live-here"):
            with self.subTest(state_dir=state_dir):
                beacon = self.beacon(way_out={"enabled": True,
                                              "state_dir": state_dir})
                beacon._stuck_cycles = 2
                beacon._way_out_publish_state()
                beacon._way_out_record_attempt({"verb": "gsocket"})
                beacon._way_out_clear_state()
                self.assertIsNone(beacon._way_out_document())


class TestTheLoopItself(_decider.DeciderCase):
    """The seam: a stuck cycle through the real `_beacon_loop`.

    Every other test here reaches into the beacon and turns the crank by
    hand, which is how this whole feature shipped **inert** once: the two
    methods that write the state file and absorb the tap's flags were
    defined, tested, documented -- and called from nowhere. A review
    caught it, and this class is what makes that impossible to repeat.
    So: no direct calls below. The loop does it or it does not happen.
    """

    POLICY = {"enabled": True, "budget": 3,
              "rules": [{"when": {"https": ["not_attempted"]},
                         "try": "rediscover"}]}

    def setUp(self):
        super().setUp()
        self.state = _scratch.scratch(self, "raccoon-way-out-loop-")

    def beacon(self, policy=None):
        return self.a_beacon(
            policy=policy,
            way_out=read_way_out_policy({"enabled": True,
                                         "state_dir": self.state}))

    def test_a_stuck_cycle_writes_the_state_file_the_scout_reads(self):
        beacon = self.beacon()
        self.run_cycles(beacon, 2)

        state = handoff.read_state(self.state)
        self.assertIsNotNone(state, "no stuck window reached the scout: the "
                                    "loop never published one")
        self.assertEqual(state["stuck_cycles"], 2)
        self.assertEqual(state["evidence"], beacon._egress_state())

    def test_a_delivering_leg_removes_it_through_the_loop(self):
        beacon = self.beacon()
        self.run_cycles(beacon, 2)
        self.assertIsNotNone(handoff.read_state(self.state))

        # An upstream leg delivering is the one event that closes a window.
        beacon._leg_recovered()
        self.assertIsNone(handoff.read_state(self.state))

    def test_the_taps_flags_reach_the_record_through_the_loop(self):
        beacon = self.beacon()
        handoff.write_document(self.state, {
            "version": handoff.DOCUMENT_VERSION, "published": time.time(),
            "evidence": {}, "tap": {"flags": ["dot1x_seen"]},
            "identity_pre_spent": False, "recommendation": None})

        self.run_cycles(beacon, 2)
        self.assertTrue(beacon._rescue_flags & dns_rescue.FLAG_DOT1X_SEEN,
                        "the scout saw 802.1X on the port and the record "
                        "does not say so")
        self.assertIn("dot1x_seen",
                      handoff.read_state(self.state)["evidence"]["flags"])

    def trail(self) -> list:
        """The attempts, from where they are kept: the trail."""
        path = handoff.trail_path(self.state)
        if not os.path.exists(path):
            return []
        return [json.loads(line)
                for line in Path(path).read_text().splitlines()]

    def test_an_attempt_made_by_the_loop_reaches_the_trail(self):
        # Thirteen cycles and not two, and that is the arithmetic rather
        # than the harness: switching `c2.way_out` on puts the three verbs
        # the decider has always had behind the curve as well, and the
        # borrow rung crosses at one hour dark -- twelve cycles at the
        # shipped 300 s interval. `TestTheCostOfSwitchingItOn` below holds
        # that cost on purpose; here it is just the reason for the count.
        beacon = self.beacon(policy=self.POLICY)
        self.record_attempts(beacon, answer="Proxy discovery re-run: 0")
        beacon._stuck_cycles = 11
        self.run_cycles(beacon, 1)

        attempts = self.trail()
        self.assertEqual([entry["verb"] for entry in attempts],
                         ["rediscover"])
        self.assertEqual(attempts[0]["chose"], "policy")
        self.assertIn("gate", attempts[0])

    def test_with_the_feature_off_the_loop_writes_nothing(self):
        beacon = self.a_beacon(
            policy=self.POLICY,
            way_out=read_way_out_policy({"enabled": False,
                                         "state_dir": self.state}))
        self.record_attempts(beacon)
        self.run_cycles(beacon, 2)
        self.assertEqual(os.listdir(self.state), [])


class TestTheCostOfSwitchingItOn(_decider.DeciderCase):
    """Enabling the way out costs the borrow rung its first hour.

    With `c2.way_out` off, the three verbs the decider has always had fire
    on the first cycle the decider may act. With it on, they are priced
    like everything else, and the borrow rung's crossing is one hour dark
    -- twelve cycles at the shipped interval. That is a real cost to an
    operator who switches this on, it is the same shape as the decider's
    own documented one-cycle cost, and the tap can buy it back: a portal
    the host got past lowers the rung's detection probability enough to
    cross at hour zero.
    """

    POLICY = {"enabled": True, "budget": 3,
              "rules": [{"when": {"https": ["not_attempted"]},
                         "try": "rediscover"}]}

    def setUp(self):
        super().setUp()
        self.state = _scratch.scratch(self, "raccoon-way-out-cost-")

    def attempts(self, enabled, cycles, flags=()):
        """What the loop asked `egress` to do on the `cycles`th stuck one.

        `flags` arrive the way they really arrive -- through the scout's
        document -- and not by writing `_rescue_flags`, which
        `_start_cycle` clears at the top of every cycle. A test that set
        the field directly would be testing nothing the loop does.
        """
        beacon = self.a_beacon(
            policy=self.POLICY,
            way_out=read_way_out_policy({"enabled": enabled,
                                         "state_dir": self.state}))
        if flags:
            handoff.write_document(self.state, {
                "version": handoff.DOCUMENT_VERSION,
                "published": time.time(), "evidence": {},
                "tap": {"flags": list(flags)},
                "identity_pre_spent": False, "recommendation": None})
        asked = self.record_attempts(beacon)
        beacon._stuck_cycles = cycles - 1
        self.run_cycles(beacon, 1)
        return asked

    def test_with_it_off_the_old_verbs_fire_on_the_first_acting_cycle(self):
        self.assertEqual(self.attempts(False, 2), ["rediscover"])

    def test_with_it_on_they_wait_for_the_curve(self):
        self.assertEqual(self.attempts(True, 2), [])
        self.assertEqual(self.attempts(True, 12), ["rediscover"])

    def test_a_portal_the_host_got_past_buys_that_hour_back(self):
        self.assertEqual(self.attempts(True, 2, flags=["portal_answered"]),
                         ["rediscover"])


# ── the document the beacon reads ──


class TestTheDocumentTheBeaconReads(WayOutCase):
    def test_a_fresh_document_is_read(self):
        self.publish()
        self.assertIsNotNone(self.beacon()._way_out_document())

    def test_a_document_older_than_the_window_is_ignored(self):
        self.publish(published=time.time() - 901)
        self.assertIsNone(self.beacon()._way_out_document())

    def test_a_document_exactly_at_the_window_is_still_read(self):
        self.publish(published=time.time() - 899)
        self.assertIsNotNone(self.beacon()._way_out_document())

    def test_a_document_published_in_the_future_is_ignored(self):
        # A clock that jumped forward and back would otherwise make one
        # document eternally fresh -- and the freshness rule is the whole
        # reason a dead scout degrades to the policy instead of to a stale
        # decision.
        self.publish(published=time.time() + 3600)
        self.assertIsNone(self.beacon()._way_out_document())

    def test_a_truncated_document_reads_as_absent(self):
        self.publish()
        path = handoff.document_path(self.root)
        whole = Path(path).read_text()
        for cut in (0, 1, len(whole) // 2, len(whole) - 2):
            with self.subTest(cut=cut):
                Path(path).write_text(whole[:cut])
                self.assertIsNone(self.beacon()._way_out_document())

    def test_a_document_that_is_not_an_object_reads_as_absent(self):
        path = handoff.document_path(self.root)
        for text in ("[]", '"a string"', "null", "17", "\x00\x01"):
            with self.subTest(text=text):
                Path(path).write_text(text)
                self.assertIsNone(self.beacon()._way_out_document())

    def test_a_document_of_another_version_reads_as_absent(self):
        self.publish(version=handoff.DOCUMENT_VERSION + 1)
        self.assertIsNone(self.beacon()._way_out_document())

    def test_with_the_feature_off_the_document_is_not_read(self):
        self.publish()
        beacon = self.beacon(way_out={"enabled": False,
                                      "state_dir": self.root})
        self.assertIsNone(beacon._way_out_document())


class TestWhoDecides(WayOutCase):
    """A fresh recommendation for *this* evidence, or the policy."""

    POLICY = {"enabled": True, "budget": 3,
              "rules": [{"when": {"https": ["not_attempted"]},
                         "try": "rediscover"}]}

    def test_without_a_document_the_policy_decides_exactly_as_today(self):
        beacon = self.beacon(policy=self.POLICY)
        self.assertEqual(beacon._egress_decide(), "rediscover")

    def test_a_recommendation_for_this_evidence_is_taken(self):
        beacon = self.beacon(policy=self.POLICY)
        self.publish(evidence=beacon._egress_state(),
                     recommendation={"verb": "gsocket", "chose": "model"})
        self.assertEqual(beacon._egress_decide(), "gsocket")

    def test_a_recommendation_for_other_evidence_is_ignored(self):
        beacon = self.beacon(policy=self.POLICY)
        stale = beacon._egress_state()
        stale["legs"]["https"] = "timed_out"
        self.publish(evidence=stale,
                     recommendation={"verb": "gsocket", "chose": "model"})
        self.assertEqual(beacon._egress_decide(), "rediscover")
        self.assertTrue(
            any("evidence" in message for message in self.logged.warnings),
            "a recommendation set aside said nothing: %r"
            % (self.logged.warnings,))

    def test_a_stale_recommendation_is_ignored(self):
        beacon = self.beacon(policy=self.POLICY)
        self.publish(published=time.time() - 901,
                     evidence=beacon._egress_state(),
                     recommendation={"verb": "gsocket", "chose": "model"})
        self.assertEqual(beacon._egress_decide(), "rediscover")

    def test_a_recommendation_naming_no_verb_is_ignored(self):
        beacon = self.beacon(policy=self.POLICY)
        for bad in ({}, {"verb": ""}, {"verb": "sleep"}, {"verb": 17},
                    "not an object", []):
            with self.subTest(bad=bad):
                self.publish(evidence=beacon._egress_state(),
                             recommendation=bad)
                self.assertEqual(beacon._egress_decide(), "rediscover")

    def test_an_argument_that_is_not_a_string_sets_the_advice_aside(self):
        # The field is the other process's JSON and `_egress_task` calls
        # `.strip()` on it, outside the `try` that `_egress_act` wraps
        # `_exec_egress` in -- so a truthy non-string raised
        # `AttributeError` out of `_beacon_loop`, a bare thread target
        # with no guard of its own, and cost the implant its loop on the
        # one cycle this feature exists for. Checked beside `verb`, which
        # is where this document's fields are checked.
        #
        # **Set aside whole, for a verb that selects with its argument.**
        # Dropping only the argument threw away the one fact that let the
        # decline refuse for nothing, and turned a cycle that would have
        # cost no budget into an attempt on a target nothing named -- here
        # the first open SSID, because an object arrived instead of a
        # name. A malformed `verb` falls back to the policy and so does
        # this.
        for bad in (5, True, ["GuestWifi"], {"ssid": "GuestWifi"}, 1.5):
            with self.subTest(argument=bad):
                beacon = self.beacon(policy=self.POLICY)
                asked = []
                beacon._exec_egress = \
                    lambda task: asked.append(task) or "recorded"
                beacon._stuck_cycles = 24 * 12
                self.publish(evidence=beacon._egress_state(),
                             recommendation={"verb": "radio",
                                             "chose": "model",
                                             "argument": bad})

                self.assertTrue(beacon._egress_act())
                self.assertEqual(asked, ["rediscover"],
                                 "the loud rung ran on an argument nothing "
                                 "could read")
                self.assertTrue(
                    any("not a string" in message and "set aside" in message
                        for message in self.logged.warnings),
                    "nothing said the recommendation was set aside: %r"
                    % (self.logged.warnings,))

    def test_a_verb_that_ignores_its_argument_still_runs(self):
        # The other half of the same check, and why it is two halves:
        # `_exec_egress` does not pass an argument to `rediscover` at all,
        # so there is nothing for a malformed one to select wrongly and
        # setting the advice aside would throw away a usable decision.
        beacon = self.beacon(policy=self.POLICY)
        state = beacon._egress_state()
        self.publish(evidence=state,
                     recommendation={"verb": "rediscover", "chose": "model",
                                     "argument": 5})

        advice = beacon._way_out_recommendation(state)
        self.assertEqual(advice["verb"], "rediscover")
        self.assertIsNone(advice.get("argument"),
                          "the unreadable argument was kept")
        self.assertEqual(beacon._egress_task("rediscover",
                                             advice.get("argument") or ""),
                         "rediscover")
        # And it is still the *model's* decision that runs, which is the
        # thing a whole set-aside would have thrown away.
        beacon._exec_egress = lambda task: "recorded"
        beacon._stuck_cycles = 24 * 12
        beacon._way_out_publish_state()
        self.assertTrue(beacon._egress_act())
        self.assertEqual(self.trail()[-1]["chose"], "model")

    def test_a_loop_cycle_survives_an_argument_of_the_wrong_type(self):
        # The stake, measured where it falls: `_beacon_loop` is the thread
        # target and nothing above it catches anything, so this is about
        # the access and not about one attempt. Both verb classes, because
        # they take different branches now.
        for verb in ("radio", "rediscover"):
            with self.subTest(verb=verb):
                beacon = self.beacon(policy=self.POLICY)
                beacon._stuck_cycles = 24 * 12
                self.publish(evidence=beacon._egress_state(),
                             recommendation={"verb": verb, "chose": "model",
                                             "argument": 5})
                beacon._exec_egress = lambda task: "recorded"

                try:
                    beacon._egress_act()
                except Exception as exc:
                    self.fail("`_egress_act` raised %s: %s -- the beacon "
                              "thread would have ended here"
                              % (type(exc).__name__, exc))

    def test_an_estimate_is_dropped_when_this_builds_model_is_off(self):
        # The hole a review found in round seven's own fix.
        # `_way_out_keeps_a_ladder` refuses a configuration where a loud
        # rung is available at base points, and it widens its bar by the
        # clamp span **only when this build's model is on** -- so with the
        # model off it accepts coefficients and thresholds that an
        # estimate would open the radio rung with at ten minutes dark.
        # The two units read the same file at their own start times and
        # nothing makes them agree (`Restart=always` against
        # `Restart=on-failure`, and the page's management commands restart
        # neither), so an operator who turns the model off and restarts
        # the beacon leaves a live scout publishing estimates into a
        # beacon whose configuration was accepted on the promise that
        # none could arrive.
        #
        # The recommendation itself still stands -- a verb is advice the
        # arithmetic prices -- and only the number is dropped.
        beacon = self.beacon(policy=self.POLICY)
        self.assertFalse(
            (beacon._way_out.get("model") or {}).get("enabled"),
            "this case needs a build whose model is off")
        state = beacon._egress_state()
        self.publish(evidence=state,
                     recommendation={"verb": "radio", "chose": "model",
                                     "p_success": 0.99})

        advice = beacon._way_out_recommendation(state)
        self.assertEqual(advice["verb"], "radio")
        self.assertIsNone(advice.get("p_success"),
                          "the estimate was honoured on a build whose model "
                          "is off")
        self.assertTrue(
            any("estimate" in message and "model is off" in message
                for message in self.logged.warnings),
            "nothing said the estimate was dropped: %r"
            % (self.logged.warnings,))

    def test_an_estimate_no_float_can_hold_is_dropped(self):
        # A JSON integer has no bound, and `float(10**400)` raises
        # `OverflowError` -- which `_way_out_clamp` did not catch, on the
        # path outside the `try` that `_egress_act` wraps `_exec_egress`
        # in. `_beacon_loop` is a bare thread target, so the implant went
        # dark with `_running` still true and every component reporting
        # healthy: the same species as the argument that raised there two
        # rounds ago, through the sibling field of the same document.
        beacon = self.beacon(
            way_out={"enabled": True, "state_dir": self.root,
                     "model": {"enabled": True, "name": "qwen2.5:0.5b"}},
            policy=self.POLICY)
        beacon._stuck_cycles = 24 * 12
        beacon._exec_egress = lambda task: "recorded"
        for enormous in (10 ** 400, -10 ** 400):
            with self.subTest(p_success=enormous):
                self.publish(evidence=beacon._egress_state(),
                             recommendation={"verb": "radio",
                                             "chose": "model",
                                             "p_success": enormous})
                self.assertEqual(
                    beacon._way_out_clamp(0.4, enormous), 0.4,
                    "the estimate was not discarded in favour of the prior")
                try:
                    beacon._egress_act()
                except Exception as exc:
                    self.fail("`_egress_act` raised %s: %s -- the beacon "
                              "thread would have ended here"
                              % (type(exc).__name__, exc))

    def test_an_estimate_is_honoured_when_the_model_is_on(self):
        beacon = self.beacon(
            way_out={"enabled": True, "state_dir": self.root,
                     "model": {"enabled": True, "name": "qwen2.5:0.5b"}},
            policy=self.POLICY)
        self.assertTrue((beacon._way_out.get("model") or {}).get("enabled"),
                        "the block was refused, so this measures nothing")
        state = beacon._egress_state()
        self.publish(evidence=state,
                     recommendation={"verb": "radio", "chose": "model",
                                     "p_success": 0.99})

        self.assertEqual(
            beacon._way_out_recommendation(state).get("p_success"), 0.99)

    def test_the_document_the_scout_wrote_is_not_rewritten(self):
        # The estimate is dropped from this beacon's *copy*: the document
        # is the scout's file and the trail's record of what was proposed
        # has to keep saying what was proposed.
        beacon = self.beacon(policy=self.POLICY)
        state = beacon._egress_state()
        self.publish(evidence=state,
                     recommendation={"verb": "radio", "chose": "model",
                                     "p_success": 0.99})
        beacon._way_out_recommendation(state)

        document = handoff.read_document(self.root)
        self.assertEqual(document["recommendation"]["p_success"], 0.99)

    def test_a_recommendations_argument_reaches_the_verb(self):
        # The design's central justification for a model on the device is
        # that "once the moves take arguments -- which proxy, which
        # credential, which identity, which SSID -- the policy becomes a
        # table nobody maintains". A review found the argument collected,
        # carried and then dropped: every verb ran bare.
        #
        # The SSID is one the published tap carries as **open**, because
        # the decline reads the argument now: a recommendation naming an
        # SSID the scout saw closed is a refusal this beacon can read off
        # the document it is holding, and it declines rather than spending
        # an attempt. These two tests named one the tap did not carry and
        # passed only because nothing looked.
        beacon = self.beacon(policy=self.POLICY)
        asked = []
        beacon._exec_egress = lambda task: asked.append(task) or "recorded"
        beacon._stuck_cycles = 24 * 12
        self.publish(evidence=beacon._egress_state(),
                     tap={"flags": [],
                          "ssids": [{"ssid": "Visitors", "open": True}]},
                     recommendation={"verb": "radio", "chose": "model",
                                     "argument": "Visitors"})

        self.assertTrue(beacon._egress_act())
        self.assertEqual(asked, ["radio Visitors"])

    def test_an_argument_reaches_the_trail_as_well(self):
        beacon = self.beacon(policy=self.POLICY)
        beacon._exec_egress = lambda task: "recorded"
        beacon._stuck_cycles = 24 * 12
        beacon._way_out_publish_state()
        self.publish(evidence=beacon._egress_state(),
                     tap={"flags": [],
                          "ssids": [{"ssid": "Visitors", "open": True}]},
                     recommendation={"verb": "radio", "chose": "model",
                                     "argument": "Visitors"})
        beacon._egress_act()

        attempt = self.trail()[-1]
        self.assertEqual(attempt["argument"], "Visitors")
        self.assertEqual(attempt["task"], "radio Visitors")

    def test_an_argument_with_a_space_in_it_is_refused(self):
        # The task string is split on whitespace by `_exec_egress`, so an
        # argument carrying one would silently become a different verb's
        # argument -- and this one comes from a model.
        beacon = self.beacon(policy=self.POLICY)
        asked = []
        beacon._exec_egress = lambda task: asked.append(task) or "recorded"
        beacon._stuck_cycles = 24 * 12
        self.publish(evidence=beacon._egress_state(),
                     recommendation={"verb": "radio", "chose": "model",
                                     "argument": "Guest Wifi; rm -rf /"})

        self.assertTrue(beacon._egress_act())
        self.assertEqual(asked, ["radio"], "the argument was taken as given")

    def test_a_document_with_no_recommendation_leaves_the_policy_alone(self):
        beacon = self.beacon(policy=self.POLICY)
        self.publish(evidence=beacon._egress_state())
        self.assertEqual(beacon._egress_decide(), "rediscover")


# ── the two dead flags ──


class TestTheTwoDeadFlagsAreAliveNow(WayOutCase):
    def test_the_beacon_ors_the_taps_flags_into_the_rescue_record(self):
        beacon = self.beacon()
        self.publish(tap={"flags": ["dot1x_seen", "portal_answered"]})
        beacon._way_out_absorb_flags()
        self.assertTrue(beacon._rescue_flags
                        & dns_rescue.FLAG_DOT1X_SEEN)
        self.assertTrue(beacon._rescue_flags
                        & dns_rescue.FLAG_PORTAL_ANSWERED)

    def test_they_reach_the_evidence_a_rule_is_written_against(self):
        beacon = self.beacon()
        self.publish(tap={"flags": ["dot1x_seen"]})
        beacon._way_out_absorb_flags()
        self.assertIn("dot1x_seen", beacon._egress_state()["flags"])

    def test_a_flag_name_the_tap_does_not_have_is_not_absorbed(self):
        beacon = self.beacon()
        self.publish(tap={"flags": ["proxy_found", "nonesuch", 17]})
        beacon._way_out_absorb_flags()
        # `proxy_found` is a *leg's* finding, not the tap's: absorbing it
        # from a document would let the scout claim a proxy refused this
        # implant when no leg ever tried one.
        self.assertEqual(beacon._rescue_flags, 0)

    def test_nothing_is_absorbed_without_a_document(self):
        beacon = self.beacon()
        beacon._way_out_absorb_flags()
        self.assertEqual(beacon._rescue_flags, 0)

    def test_a_policy_naming_them_is_no_longer_refused(self):
        for flag in ("dot1x_seen", "portal_answered"):
            with self.subTest(flag=flag):
                policy = read_egress_policy(
                    {"enabled": True, "budget": 1,
                     "rules": [{"when": {"flags": [flag]},
                                "try": "gsocket"}]})
                self.assertTrue(policy["enabled"])
                self.assertEqual(policy["rules"][0]["when"]["flags"], [flag])

    def test_no_flag_name_is_dead_any_more(self):
        self.assertEqual(beacon_mod._EGRESS_DEAD_FLAGS, {})

    def test_the_four_flag_bits_still_match_dns_rescue(self):
        # The copy-comparison `test_dns_rescue.py` makes for the record's
        # format, for the policy's own mapping: all four names are live
        # now, so all four belong to one vocabulary and not two.
        self.assertEqual(
            beacon_mod._EGRESS_FLAG_BITS,
            {"proxy_found": dns_rescue.FLAG_PROXY_FOUND,
             "dot1x_seen": dns_rescue.FLAG_DOT1X_SEEN,
             "portal_answered": dns_rescue.FLAG_PORTAL_ANSWERED,
             "dns_answered": dns_rescue.FLAG_DNS_ANSWERED})

    def test_a_rule_naming_a_tap_flag_on_a_build_with_no_scout_is_named(self):
        # Not refused: a rule that can never *match* costs nothing,
        # because it never matches -- which is the difference from a rule
        # whose verb the build guarantees will refuse, and that one *is*
        # dropped. The reader cannot see `c2.way_out` anyway, so the
        # beacon that can see both says it out loud while the operator
        # still has a connection to read it over. The carrier is on here
        # so the rule survives for its own sake rather than being
        # dropped for its verb.
        beacon = self.beacon(
            gsocket={"enabled": True,
                     "secret_file": os.path.join(self.root, "secret"),
                     "binary_path": os.path.join(self.root, "gs-netcat")},
            way_out={"enabled": False, "state_dir": self.root},
            policy={"enabled": True, "budget": 1,
                    "rules": [{"when": {"flags": ["dot1x_seen"]},
                               "try": "gsocket"}]})
        self.assertTrue(
            any("dot1x_seen" in message for message in self.logged.warnings),
            "nothing was said about a rule that can never match: %r"
            % (self.logged.warnings,))
        # And the rule is still there, with its number, because a dropped
        # rule would renumber the ones below it.
        self.assertEqual([number for number, _ in beacon._egress_rules], [1])


# ── a document of the wrong shape ──


class TestATapOfTheWrongShapeDoesNotCostTheLoop(WayOutCase):
    """The scout's `tap` is a different process's JSON, so it is checked.

    Both owners of that field guard its shape, and the stake is not a
    wrong answer: `_beacon_loop` is a bare thread target with no guard of
    its own, and `_egress_task` -- which asks `_radio_seen_ssids` through
    `_egress_nothing_to_work_on` -- is reached from outside the `try`
    that `_egress_act` wraps `_exec_egress` in. A `TypeError` there would
    cost the implant its beacon loop, which is the access this whole
    design exists to recover.
    """

    SHAPES = {
        "a tap that is a list": [],
        "a tap that is a string": "ssids",
        "ssids that is a number": {"ssids": 5},
        "ssids that is a mapping": {"ssids": {"CorpGuest": True}},
        "an ssid entry that is a string": {"ssids": ["CorpGuest"]},
        "flags that is a number": {"flags": 7, "ssids": []},
    }

    def test_no_shape_raises_out_of_the_radio_rungs_reader(self):
        beacon = self.beacon()
        for label, tap in self.SHAPES.items():
            with self.subTest(shape=label):
                self.publish(tap=tap)
                document = beacon._way_out_document()
                self.assertEqual(beacon._radio_seen_ssids(document), [])
                self.assertEqual(beacon._radio_open_ssids(document), [])

    def test_no_shape_raises_out_of_the_path_outside_the_guard(self):
        # `_egress_task` and not `_exec_egress`: the first is called
        # before the `try`, so this is the one that would have taken the
        # loop down with it.
        beacon = self.beacon()
        for label, tap in self.SHAPES.items():
            with self.subTest(shape=label):
                self.publish(tap=tap)
                self.assertIsNone(beacon._egress_task("radio"),
                                  "the rung ran on a document it could not "
                                  "read")

    def test_no_shape_raises_out_of_the_other_owner_of_the_field(self):
        for label, tap in self.SHAPES.items():
            with self.subTest(shape=label):
                beacon = self.beacon()
                self.publish(tap=tap)
                beacon._way_out_absorb_flags()
                self.assertEqual(beacon._rescue_flags, 0)

    # The borrow file is the same argument, and a review found the one
    # unshaped read left on this path: `_borrowable_credentials` trusted
    # `credentials` to be a list where `_replayable_portal` beside it
    # checks its own field.
    BORROWS = (
        {"credentials": 17, "portal": None},
        {"credentials": "corp\\alice", "portal": None},
        {"credentials": {"user": "corp\\alice"}, "portal": None},
        {"credentials": [17, None, "x"], "portal": None},
        {"credentials": None, "portal": 17},
        {"credentials": [], "portal": "http://portal.lan/"},
    )

    def test_no_borrow_shape_raises_out_of_the_path_outside_the_guard(self):
        beacon = self.beacon()
        self.publish()
        for borrow in self.BORROWS:
            with self.subTest(borrow=borrow):
                handoff.write_borrow(self.root, borrow)
                for verb in ("credential", "portal"):
                    self.assertIsNone(beacon._egress_task(verb),
                                      "a rung ran on a borrow file it could "
                                      "not read")
                self.assertEqual(beacon._borrowable_credentials(borrow), [])
                self.assertIsNone(beacon._replayable_portal(borrow))


class TestATimestampNoFloatCanHold(WayOutCase):
    """Three fields of three files are compared against the clock.

    Each was checked by *type* and then converted by *value*, and a JSON
    number has no bound: `float(10 ** 400)` raises `OverflowError` on a
    path outside the `try` `_egress_act` wraps `_exec_egress` in, and
    `_beacon_loop` calls `_way_out_absorb_flags` bare under a comment
    saying neither can raise. `NaN` is worse than a raise -- every
    comparison against it is False, so a stale document is fresh for
    ever and a previous outage's captured password stays borrowable,
    which are the two rules this handoff's freshness checks exist to
    keep.
    """

    POISON = (10 ** 400, -10 ** 400, float("nan"), float("inf"),
              float("-inf"))

    def test_the_reader_refuses_every_one_of_them(self):
        beacon = self.beacon()
        for value in self.POISON:
            with self.subTest(value=repr(value)):
                self.assertIsNone(beacon._way_out_stamp(value))
        for value in (0, 1, 1.5, -1, time.time()):
            with self.subTest(value=value):
                self.assertEqual(beacon._way_out_stamp(value), float(value))
        for value in (True, False, None, "1", [], {}):
            with self.subTest(value=repr(value)):
                self.assertIsNone(beacon._way_out_stamp(value))

    def test_a_document_stamped_with_one_is_not_fresh(self):
        beacon = self.beacon(policy={"enabled": True, "budget": 3,
                                     "rules": [{"when": {"https":
                                                         ["not_attempted"]},
                                                "try": "rediscover"}]})
        beacon._stuck_cycles = 24 * 12
        for value in self.POISON:
            with self.subTest(value=repr(value)):
                self.publish(published=value)
                self.assertIsNone(beacon._way_out_document(),
                                  "a document stamped %r was read" % (value,))
                # And nothing raises on the two paths the loop calls bare.
                try:
                    beacon._way_out_absorb_flags()
                    beacon._egress_act()
                except Exception as exc:
                    self.fail("%r out of the loop's own calls: %s"
                              % (type(exc).__name__, exc))

    def test_a_borrow_file_stamped_with_one_is_not_borrowable(self):
        beacon = self.beacon()
        self.publish()
        for value in self.POISON:
            with self.subTest(value=repr(value)):
                handoff.write_borrow(self.root, {
                    "credentials": [{"kind": "proxy-basic",
                                     "user": "corp\\alice",
                                     "secret": "s3cret",
                                     "where": "10.0.0.1:3128"}],
                    "portal": None})
                borrow = handoff.read_borrow(self.root)
                borrow["written"] = value
                import json
                with open(handoff.borrow_path(self.root), "w") as handle:
                    json.dump(borrow, handle)
                beacon._way_out_write(beacon_mod._WAY_OUT_STATE_NAME, {
                    "version": beacon_mod._WAY_OUT_STATE_VERSION,
                    "opened": time.time(), "touched": time.time(),
                    "stuck_cycles": 288, "spent": 0, "budget": 3,
                    "evidence": beacon._egress_state()})
                try:
                    borrowed, refusal = beacon._egress_borrow("anything")
                except Exception as exc:
                    self.fail("%r out of `_egress_borrow`: %s"
                              % (type(exc).__name__, exc))
                # A stamp that is not a time is not evidence that the
                # capture is this window's, so the file is read -- and
                # the thing that must not happen is a *raise*, or a
                # comparison that silently says "fresh".
                self.assertNotIn("%.0f" % 0, refusal or "x",
                                 "the refusal was built from a stamp that "
                                 "is not a number")

    def test_the_scouts_copy_answers_the_same(self):
        from software.scout import scout as scout_mod

        for value in self.POISON + (0, 1, 1.5, -1, True, None, "1", [], {}):
            with self.subTest(value=repr(value)):
                self.assertEqual(scout_mod._stamp(value),
                                 self.beacon()._way_out_stamp(value))


class TestAFileSomebodyElseCanWriteIsNotRead(WayOutCase):
    """The handoff is only read where this process owns it.

    `trigger.IdentityTrigger` has refused a planted `way_out_identity.json`
    since round three, on the ground that *"write access to this
    directory would otherwise be write access to the one irreversible
    move"*. The other five files had only a `chmod` -- and `chmod` is not
    `chown`: a directory an unprivileged process created first stays
    theirs, and 0700 then hands **them** exclusive owner-rwx while root
    keeps access by being root. Measured by a review: after the beacon
    had tightened the mode, uid 1000 could still replace
    `way_out_borrow.json`, and the next check-in went out through a
    proxy of their choosing with a `Proxy-Authorization` they wrote,
    followed by one arbitrary POST to any host they named.

    On the shipped `state_dir` -- `/opt/raccoon/state`, under a
    root-owned `/opt/raccoon` -- no unprivileged process can win that
    race. The hole was reachable for an operator who moved `state_dir`,
    which the config reader refuses only for `/tmp` by name, and the
    claim it falsified was the one in `_ensure_dir`'s own docstring.
    """

    def foreign(self, path, mode=None):
        """`path` as a file this process does not own, without root.

        `os.chown` needs privilege this test does not have, so the
        ownership test is driven through `os.lstat` instead: the subject
        is the comparison, not the syscall. `mode` stands in for a
        group- or other-writable one, with the ownership left alone.
        """
        real = os.lstat
        found = real(path)
        other = os.stat_result((mode if mode is not None else found.st_mode,
                                0, 0, 1,
                                found.st_uid if mode is not None
                                else found.st_uid + 1,
                                0, 0, 0, 0, 0))
        return mock.patch("os.lstat",
                          lambda name: other if os.path.samefile(
                              name, path) else real(name))

    def test_a_group_writable_file_is_not_this_processs_own(self):
        # Ownership is not the whole of the test: a file this process
        # owns and a *group* can write is a file somebody else chooses
        # the contents of. `trigger._ours` has checked both since round
        # three; the two copies of it do now.
        from software.scout.trigger import IdentityTrigger

        beacon = self.beacon()
        handoff.write_document(self.root, {"version": handoff.DOCUMENT_VERSION})
        path = handoff.document_path(self.root)
        for extra in (stat.S_IWGRP, stat.S_IWOTH):
            with self.subTest(mode=oct(extra)):
                with self.foreign(path, mode=0o100600 | extra):
                    self.assertFalse(beacon._way_out_ours(path))
                    self.assertFalse(handoff.ours(path))
                    self.assertFalse(
                        IdentityTrigger(self.root)._ours(path))

    def test_a_group_writable_directory_is_not_this_processs_own(self):
        # The holder matters as much as the file: a 0600 file in a
        # directory somebody else can write is a file they can replace,
        # which is the whole of the attack this check exists for.
        from software.scout.trigger import IdentityTrigger

        beacon = self.beacon()
        handoff.write_document(self.root, {"version": handoff.DOCUMENT_VERSION})
        path = handoff.document_path(self.root)
        for extra in (stat.S_IWGRP, stat.S_IWOTH):
            with self.subTest(mode=oct(extra)):
                with self.foreign(self.root, mode=0o040700 | extra):
                    self.assertFalse(beacon._way_out_ours(path))
                    self.assertFalse(handoff.ours(path))
                    # The trigger asks about the file and the directory
                    # in two calls, which its caller makes; the other
                    # two readers fold both into one.
                    self.assertFalse(
                        IdentityTrigger(self.root)._ours(self.root))

    def test_the_beacon_does_not_read_a_file_it_does_not_own(self):
        beacon = self.beacon()
        handoff.write_borrow(self.root, {"version": handoff.BORROW_VERSION,
                                         "credentials": [], "portal": None})
        path = handoff.borrow_path(self.root)
        self.assertIsNotNone(beacon._way_out_read(
            handoff.BORROW_NAME, handoff.BORROW_VERSION))
        with self.foreign(path):
            self.assertIsNone(
                beacon._way_out_read(handoff.BORROW_NAME,
                                     handoff.BORROW_VERSION),
                "a file somebody else can write chose what this implant "
                "does next")

    def test_the_scouts_reader_refuses_the_same_file(self):
        handoff.write_document(self.root, {"version": handoff.DOCUMENT_VERSION})
        path = handoff.document_path(self.root)
        self.assertIsNotNone(
            handoff.read_document_at(path, handoff.DOCUMENT_VERSION))
        with self.foreign(path):
            self.assertIsNone(
                handoff.read_document_at(path, handoff.DOCUMENT_VERSION))

    def test_a_directory_somebody_else_owns_is_refused_not_chmodded(self):
        # The write side, where the mode was the whole of the guard: a
        # `chmod` on a directory somebody else owns leaves it theirs.
        import software.scout.handoff as handoff_mod

        with self.foreign(self.root):
            with self.assertRaises(ValueError) as caught:
                handoff_mod._ensure_dir(self.root)
        self.assertIn("belongs to uid", str(caught.exception))
        # And the beacon's own copy of that reading.
        beacon = self.beacon()
        with self.foreign(self.root):
            beacon._way_out_write(handoff.STATE_NAME,
                                  {"version": handoff.STATE_VERSION})
        self.assertIsNone(handoff.read_state(self.root),
                          "the beacon wrote into a directory somebody else "
                          "owns")

    def test_the_three_readings_are_one_rule(self):
        # One rule, three copies -- the beacon's, the handoff's and the
        # trigger's -- because the two processes cannot import each
        # other and `beacon.py` may import nothing from this repository.
        from software.scout.trigger import IdentityTrigger

        beacon = self.beacon()
        trigger = IdentityTrigger(self.root)
        handoff.write_document(self.root, {"version": handoff.DOCUMENT_VERSION})
        path = handoff.document_path(self.root)
        for owned in (True, False):
            with self.subTest(owned=owned):
                if owned:
                    answers = (beacon._way_out_ours(path),
                               handoff.ours(path),
                               trigger._ours(path))
                else:
                    with self.foreign(path):
                        answers = (beacon._way_out_ours(path),
                                   handoff.ours(path),
                                   trigger._ours(path))
                self.assertEqual(set(answers), {owned},
                                 "the three readings disagree: %r" % (answers,))
        # And a file that is **not there** is not a refusal: five of
        # six of these seven are absent for most of a deployment, and a
        # reader
        # that logged "somebody else can write this" about each of them
        # said something false 2,880 times a day at the shipped poll --
        # and buried the one line that would have meant it. The two
        # readers that log say so with `None`; the trigger answers False
        # and logs nothing, which is the same answer at its one caller
        # ("no request has been made").
        missing = os.path.join(self.root, "way_out_nothing.json")
        self.assertIsNone(beacon._way_out_ours(missing))
        self.assertIsNone(handoff.ours(missing))
        self.assertFalse(trigger._ours(missing))
        with mock.patch.object(beacon_mod.logger, "warning") as said:
            self.assertIsNone(beacon._way_out_read("way_out_nothing.json", 1))
        self.assertEqual(said.call_count, 0,
                         "an absent file was reported as a foreign one")


class TestTheLeaseReaderIsOneReading(WayOutCase):
    """`nac_bypass._lease_fields` is a copy of `beacon._radio_lease`.

    A copy because neither file may import the other: `beacon.py` is
    served as source to drop-box builds and imports nothing from the
    repository at module level -- its two repository imports are lazy
    ones inside drop-box capability probes, which is the exception that
    predates this feature -- and pulling the whole beacon into
    `nac_bypass` for fifteen lines is worse. So the two are held
    together here, the way this project holds its other copies -- the
    risk table against `safety.py`, the flag names against
    `dns_rescue.py`.
    """

    # A renewal the server answered with no option 1, one it answered
    # with no router, and a file whose last block is a torn write. The
    # three shapes that tell a reader of **one** lease from a reader of
    # the newest of each field: named, because the test below pins each
    # answer as well as the agreement between the two readers.
    MASKLESS_RENEWAL = (
        "lease {\n  fixed-address 10.0.0.9;\n"
        "  option subnet-mask 255.255.0.0;\n"
        "  option routers 10.0.0.1;\n}\n"
        "lease {\n  fixed-address 10.0.5.77;\n"
        "  option routers 10.0.5.1;\n}\n")
    ROUTERLESS_RENEWAL = (
        "lease {\n  fixed-address 10.0.0.9;\n"
        "  option subnet-mask 255.255.255.0;\n"
        "  option routers 10.0.0.1;\n}\n"
        "lease {\n  fixed-address 10.0.5.77;\n"
        "  option subnet-mask 255.255.255.0;\n}\n")
    TORN_RENEWAL = (
        "lease {\n  fixed-address 10.0.0.9;\n"
        "  option subnet-mask 255.255.255.0;\n"
        "  option routers 10.0.0.1;\n}\n"
        "lease {\n  interface \"wlan0\";\n")
    # And a block whose brace is on the next line, which is a `lease`
    # line too. dhclient does not write this shape; the reader tolerates
    # it because the file lives in the state directory this project
    # hardens against a local attacker who got there first, and the
    # conservative direction for *that* reader is to treat more lines as
    # block boundaries, not fewer -- a boundary it misses is how two
    # leases become one reading.
    BARE_BLOCK_RENEWAL = (
        "lease {\n  fixed-address 10.0.0.9;\n"
        "  option subnet-mask 255.255.0.0;\n"
        "  option routers 10.0.0.1;\n}\n"
        "lease\n{\n  fixed-address 10.0.5.77;\n"
        "  option routers 10.0.5.1;\n}\n")

    LEASES = (
        "lease {\n  interface \"br0\";\n  fixed-address 10.0.0.9;\n"
        "  option subnet-mask 255.255.255.0;\n"
        "  option routers 10.0.0.254;\n}\n",
        # A second lease appended, which is what dhclient does: the last
        # one wins.
        "lease {\n  fixed-address 10.0.0.9;\n  option routers 10.0.0.1;\n}\n"
        "lease {\n  fixed-address 10.0.0.77;\n"
        "  option subnet-mask 255.255.0.0;\n"
        "  option routers 10.0.0.254;\n}\n",
        # The shapes each reader refuses.
        "lease {\n  fixed-address not-an-address;\n"
        "  option routers 10.0.0.254;\n}\n",
        "lease {\n  fixed-address 10.0.0.9;\n}\n",
        "lease {\n  option routers 10.0.0.254;\n}\n",
        "",
        "{ not a lease at all",
        MASKLESS_RENEWAL,
        ROUTERLESS_RENEWAL,
        TORN_RENEWAL,
        BARE_BLOCK_RENEWAL,
    )

    # One shape per guard in the reader, because the agreement test
    # above cannot see a guard at all: both readers are the same copy,
    # so a guard dropped from both leaves them agreeing. Five of the
    # six survived their own mutation under this whole file.
    GUARDS = (
        ("a router that is not an address",
         "lease {\n  fixed-address 10.0.0.9;\n"
         "  option subnet-mask 255.255.255.0;\n"
         "  option routers not-a-gateway;\n}\n",
         ("10.0.0.9", 24, ""),
         "`ip route replace default via not-an-address` is refused by "
         "the kernel -- measured, \"any valid address is expected\" -- so "
         "the rung must read this as no gateway and not as one"),
        ("a mask of no bits at all",
         "lease {\n  fixed-address 10.0.0.9;\n"
         "  option subnet-mask 0.0.0.0;\n"
         "  option routers 10.0.0.1;\n}\n",
         ("10.0.0.9", 24, "10.0.0.1"),
         "the kernel **accepts** `ip addr replace 10.0.0.9/0` -- measured, "
         "exit 0, `inet 10.0.0.9/0 scope global` -- and then refuses the "
         "gateway with \"Nexthop has invalid gateway\", so a /0 is an "
         "address claimed with no way out behind it"),
        ("a mask with more than four parts",
         "lease {\n  fixed-address 10.0.0.9;\n"
         "  option subnet-mask 255.255.255.255.255;\n"
         "  option routers 10.0.0.1;\n}\n",
         ("10.0.0.9", 24, "10.0.0.1"),
         "40 bits reaches `ip addr replace 10.0.0.9/40`, which the kernel "
         "refuses -- measured, \"any valid prefix is expected\" -- leaving "
         "the bridge with no address at all"),
        ("a mask that is not numbers",
         "lease {\n  fixed-address 10.0.0.9;\n"
         "  option subnet-mask broken;\n"
         "  option routers 10.0.0.1;\n}\n",
         ("10.0.0.9", 24, "10.0.0.1"),
         "the unparseable line is skipped and the **rest of the block "
         "still read**: stopping there would drop the router that "
         "follows it, and a half-read lease is how an address arrives "
         "with no gateway"),
        ("several routers offered",
         "lease {\n  fixed-address 10.0.0.9;\n"
         "  option subnet-mask 255.255.255.0;\n"
         "  option routers 10.0.0.1, 10.0.0.2;\n}\n",
         ("10.0.0.9", 24, "10.0.0.1"),
         "option 1 is a *list* in preference order, and the first entry "
         "is the one the host itself would use"),
    )

    def test_each_guard_in_the_reader_answers_the_same_in_both(self):
        """The guards, pinned per answer and in both copies.

        The agreement test is blind to these: it compares the two
        readers against each other, and they are the same fifteen lines
        -- so a guard removed from both leaves them agreeing on the
        wrong answer. Each shape here is a thing a real DHCP server or
        a torn file produces, and each expected answer was measured
        against what the kernel does with the value the guard refuses.
        """
        from software import nac_bypass

        for label, text, expected, why in self.GUARDS:
            for reader in (beacon_mod._radio_lease,
                           nac_bypass._lease_fields):
                with self.subTest(reader=reader.__name__, shape=label):
                    path = os.path.join(self.root, "lease")
                    with open(path, "w") as handle:
                        handle.write(text)
                    self.assertEqual(reader(path), expected,
                                     "%s: %s" % (label, why))

    def test_both_readers_answer_the_same_for_every_shape(self):
        from software import nac_bypass

        for text in self.LEASES:
            with self.subTest(lease=text[:40]):
                path = os.path.join(self.root, "lease")
                with open(path, "w") as handle:
                    handle.write(text)
                self.assertEqual(nac_bypass._lease_fields(path),
                                 beacon_mod._radio_lease(path))

    def test_the_fields_come_from_one_lease_block(self):
        # dhclient **appends**, so a renewed file holds several blocks --
        # and the newest `fixed-address` paired with the newest
        # `option subnet-mask` found *anywhere* in the file is an address
        # with the mask of a network it was never on. One server that
        # offers no option 1 is enough: `ip addr replace 10.0.5.77/16` on
        # a /24 network claims 65534 addresses that are not there. The
        # same pairing hands the rung a **gateway** out of the previous
        # network, and a torn last block hands it an address this attempt
        # does not hold -- with the lease of the one it does already
        # released. The agreement test above cannot see any of it: both
        # readers are the same copy, so both are wrong together.
        from software import nac_bypass

        for text, expected, why in (
                (self.MASKLESS_RENEWAL, ("10.0.5.77", 24, "10.0.5.1"),
                 "the mask of the lease before it"),
                (self.ROUTERLESS_RENEWAL, ("10.0.5.77", 24, ""),
                 "the gateway of the lease before it"),
                (self.TORN_RENEWAL, ("", 24, ""),
                 "the address of the lease before it"),
                (self.BARE_BLOCK_RENEWAL, ("10.0.5.77", 24, "10.0.5.1"),
                 "the mask of the lease before it, because a `lease` line "
                 "with its brace on the next line was not read as a block")):
            for reader in (beacon_mod._radio_lease,
                           nac_bypass._lease_fields):
                with self.subTest(reader=reader.__name__, lease=text[:40]):
                    path = os.path.join(self.root, "lease")
                    with open(path, "w") as handle:
                        handle.write(text)
                    self.assertEqual(reader(path), expected,
                                     "this lease was read with %s" % why)

    def test_the_beacon_and_the_scout_agree_on_where_a_request_may_go(self):
        # The guard on where rung 2 sends a borrowed request lived in
        # the scout -- the process that does not send it -- over a file
        # in a directory this project's own threat model says a local
        # attacker may win. The beacon checked only that a URL began
        # with `http://`. Two readers, one rule, held together here the
        # way this project holds its other copies.
        from software.scout import evidence as evidence_mod

        for host in ("10.0.0.1", "10.0.0.1:3128", "192.168.1.1",
                     "169.254.1.1", "172.16.0.1", "172.31.255.1",
                     "172.32.0.1", "172.15.0.1", "8.8.8.8", "127.0.0.1",
                     "127.0.0.1:11434", "134744072", "0x08080808", "8.8",
                     "010.000.000.001", "8.8.8.8.8", "portal.example",
                     "portal.de", "portal.cafe", "cafe.feed", "0x",
                     "[2001:db8::1]", "wpad.corp.lan", "", "   ",
                     "portal.example:8080", "localhost", "localhost:11434",
                     "LocalHost", "localhost.localdomain", "ip6-localhost",
                     "loopback", "0.0.0.0", "0.0.0.0:8080",
                     "10.0.0.1@8.8.8.8", "10.0.0.1@evil.example",
                     "10.0.0.1:8080@evil.example", "8.8.8.8?x=", "8.8.8.8#",
                     "8.8.8.8 ", "10.0.0.1/x", "p\uff41ypal.lan",
                     "xn--80ak6aa92e",
                     # **Per-octet bases**, which this sweep had only
                     # whole-string: `inet_aton` reads each part in its
                     # own base, so `016` is octal 14 and `0x20` is 32,
                     # while `int("016")` is 16 -- so all three of these
                     # passed `16 <= int(parts[1]) <= 31` and named a
                     # **public** address. Measured on Linux through
                     # `getaddrinfo`.
                     "172.016.0.1", "172.00016.0.1", "172.0x20.0.1",
                     "172.16.0.01", "10.016.0.1", "192.168.016.1",
                     "172.0010.0.1", "0172.16.0.1", "172.16.0x0.1",
                     "10.256.0.1", "192.168.999.1", "169.254.300.1"):
            with self.subTest(host=host):
                self.assertEqual(
                    beacon_mod._way_out_on_this_network(host),
                    evidence_mod._is_local(host),
                    "the two sides of the handoff disagree about %r" % host)
        # And the half of the rule that matters most, stated once here so
        # a reader does not have to run both: every spelling of a public
        # address is refused, loopback is not a portal by name either,
        # userinfo is refused rather than parsed, and a string holding a
        # character a host cannot hold is refused -- an authority ends at
        # `?` and `#` as well as at `/`, so `8.8.8.8?x=` reached this as
        # "a name" until a review measured the POST landing on 8.8.8.8.
        for host in ("8.8.8.8", "134744072", "0x08080808", "8.8",
                     "127.0.0.1", "[2001:db8::1]", "localhost",
                     "localhost:11434", "localhost.localdomain",
                     "ip6-localhost", "0.0.0.0", "10.0.0.1@8.8.8.8",
                     "10.0.0.1:8080@evil.example", "8.8.8.8?x=",
                     "8.8.8.8#", "10.0.0.1/x", "p\uff41ypal.lan",
                     # The three the resolver sends off this network
                     # while the old reading called them private, and
                     # the ones that merely are not canonical: a real
                     # portal redirect and a real proxy are never
                     # spelled this way, so the spelling is the answer.
                     "172.016.0.1", "172.00016.0.1", "172.0x20.0.1",
                     "172.16.0.01", "10.016.0.1", "192.168.016.1",
                     "0172.16.0.1", "172.16.0x0.1", "172.256.0.1",
                     # And a part out of range inside a prefix the
                     # *text* test would have accepted: `10.256.0.1`
                     # passed on `startswith("10.")` alone, and it is
                     # not an address at all -- `inet_aton` refuses
                     # 256, so the resolver treats the whole thing as a
                     # name and a search domain decides where it goes.
                     "10.256.0.1", "192.168.999.1", "169.254.300.1"):
            with self.subTest(refused=host):
                self.assertFalse(beacon_mod._way_out_on_this_network(host))
        # A value that is not a string at all is refused rather than
        # raising: this reads a file a stranger may have written.
        for value in (None, 1, [], {}, True):
            with self.subTest(value=repr(value)):
                self.assertFalse(beacon_mod._way_out_on_this_network(value))

    def test_both_address_checks_answer_the_same(self):
        # The half of the reading that is not the file: `str.isdigit`
        # answers True for Unicode digits, so a fullwidth "１２７" would
        # otherwise reach `ip addr replace` as something nobody typed.
        from software import nac_bypass

        for value in ("10.0.0.1", "0.0.0.0", "255.255.255.255",
                      "256.1.1.1", "1.2.3", "1.2.3.4.5", "", "   ",
                      "a.b.c.d", "１２７.0.0.1", "01.1.1.1",
                      "1.1.1.1 ", "-1.1.1.1", "1.1.1.1/24"):
            with self.subTest(value=value):
                self.assertEqual(nac_bypass._is_ipv4(value),
                                 beacon_mod._is_ipv4(value))

    def test_a_missing_file_answers_the_same(self):
        from software import nac_bypass

        path = os.path.join(self.root, "nothing-here")
        self.assertEqual(nac_bypass._lease_fields(path),
                         beacon_mod._radio_lease(path))
        self.assertEqual(nac_bypass._lease_fields(path), ("", 24, ""))


# ── one vocabulary, two files ──


class TestTheCopiesAreHeldTogether(WayOutCase):
    def test_the_beacons_file_names_match_the_scouts(self):
        self.assertEqual(beacon_mod._WAY_OUT_STATE_NAME, handoff.STATE_NAME)
        self.assertEqual(beacon_mod._WAY_OUT_DOCUMENT_NAME,
                         handoff.DOCUMENT_NAME)
        self.assertEqual(beacon_mod._WAY_OUT_TRAIL_NAME, handoff.TRAIL_NAME)
        self.assertEqual(beacon_mod._WAY_OUT_BORROW_NAME, handoff.BORROW_NAME)
        self.assertEqual(beacon_mod._WAY_OUT_IDENTITY_NAME,
                         handoff.IDENTITY_NAME)

    def test_the_beacons_versions_match_the_scouts(self):
        self.assertEqual(beacon_mod._WAY_OUT_STATE_VERSION,
                         handoff.STATE_VERSION)
        self.assertEqual(beacon_mod._WAY_OUT_DOCUMENT_VERSION,
                         handoff.DOCUMENT_VERSION)

    def test_the_beacons_module_level_imports_are_still_stdlib_only(self):
        # Walked as syntax and not searched as text: "from software" appears
        # in this file's own comments about why there is no such import, and
        # a substring check would both find those and print ten thousand
        # lines of source when it failed.
        #
        # Module level is the line that matters: it is what a generated
        # single-file build executes the moment it starts. Two lazy imports
        # exist on drop-box-only paths and predate this work -- `yaml` in
        # `_configured_capture_dir` and `beacon_standalone`'s CONFIG_PATHS
        # in `_raccoon_config_paths` -- and they are named here rather than
        # excused silently. This project adds neither a module-level import
        # nor a lazy one, and in particular imports no part of the scout:
        # that is why the five names and two versions above are copies.
        import ast
        source = (REPO_ROOT / "software" / "c2" / "beacon.py").read_text()
        tree = ast.parse(source)

        def roots(nodes):
            found = set()
            for node in nodes:
                if isinstance(node, ast.Import):
                    found.update(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    found.add((node.module or "").split(".")[0])
            return found

        third_party = ("scapy", "requests", "flask", "cryptography",
                       "aiohttp", "croniter", "numpy")
        module_level = roots(tree.body)
        anywhere = roots(ast.walk(tree))
        for name in third_party + ("software", "yaml"):
            self.assertNotIn(name, module_level,
                             "beacon.py imports %r at module level" % name)
        for name in third_party:
            self.assertNotIn(name, anywhere, "beacon.py imports %r" % name)

        lazy = sorted(
            (node.module or "") for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.level == 0
            and (node.module or "").split(".")[0] == "software")
        self.assertEqual(lazy, ["software.c2.beacon_standalone"],
                         "beacon.py imports a new part of this package")
        self.assertNotIn("software.scout", source,
                         "beacon.py reaches into the scout; the handoff is "
                         "files and copies, on purpose")


# ── the policy reader ──


class TestTheWayOutBlock(WayOutCase):
    """Read once, refused with its reason, never raising. As the decider's is."""

    def read(self, block):
        return read_way_out_policy(block)

    def refused(self, block):
        policy = self.read(block)
        self.assertFalse(policy["enabled"])
        self.assertEqual(len(self.logged.warnings), 1,
                         "one refusal, one line: %r" % (self.logged.warnings,))
        return self.logged.warnings[0]

    def test_an_absent_block_is_off_and_says_nothing(self):
        policy = self.read(None)
        self.assertFalse(policy["enabled"])
        self.assertEqual(self.logged.warnings, [])

    def test_the_defaults_are_the_designs_numbers(self):
        policy = self.read({"enabled": True, "state_dir": "/opt/raccoon/state"})
        self.assertTrue(policy["enabled"])
        self.assertEqual(policy["document_max_age_seconds"], 900)
        self.assertEqual(policy["points_per_hour"], 5)
        self.assertEqual(policy["points_max"], 100)
        self.assertEqual(policy["risk_coefficient"], 33)
        self.assertEqual(policy["ev_threshold"], 0)
        self.assertEqual(policy["dot1x_detect"], 0.15)
        self.assertEqual(policy["portal_detect"], -0.10)
        self.assertEqual(policy["model"], {"enabled": False, "endpoint":
                                           "http://127.0.0.1:11434",
                                           "name": "",
                                           "timeout_seconds": 120})
        self.assertEqual(self.logged.warnings, [])

    def test_a_block_that_is_not_a_mapping_is_refused_by_value(self):
        self.assertIn("True", self.refused(True))

    def test_an_unknown_key_is_refused_by_name(self):
        self.assertIn("'stat_dir'",
                      self.refused({"enabled": True, "stat_dir": "/x"}))

    def test_a_quoted_boolean_is_refused_rather_than_read(self):
        # The gsocket leg's rule and the decider's: `bool("false")` is
        # True, and this setting is the whole difference between an implant
        # that acts on its own and one that does not.
        self.assertIn("'false'", self.refused({"enabled": "false"}))

    def test_an_enabled_block_with_no_state_dir_is_refused(self):
        message = self.refused({"enabled": True, "state_dir": ""})
        self.assertIn("state_dir", message)
        self.assertIn("PrivateTmp", message)

    def test_a_state_dir_under_tmp_is_refused_with_the_reason(self):
        # The trap this block exists to avoid: both units set
        # PrivateTmp=true, so each process gets its own /tmp and the
        # handoff would silently never happen.
        message = self.refused({"enabled": True, "state_dir": "/tmp/raccoon"})
        self.assertIn("/tmp", message)
        self.assertIn("PrivateTmp", message)

    def test_a_modifier_pointing_the_wrong_way_is_refused(self):
        # The ladder's one structural promise is printed in bold on the
        # operator's page -- "you cannot write a policy line that inverts
        # that" -- and one legal sign did. `dot1x_detect: -0.4` put the
        # irreversible rung two hours ahead of the reversible one, and the
        # page's own wording ("raises the identity rung's by 0.15")
        # invites an operator thinking in "less detectable" to write it.
        for key, value in (("dot1x_detect", -0.15), ("dot1x_detect", -0.4),
                           ("portal_detect", 0.1), ("portal_detect", 0.9)):
            with self.subTest(key=key, value=value):
                self.logged.records = []
                message = self.refused({"enabled": True,
                                        "state_dir": "/opt/raccoon/state",
                                        key: value})
                self.assertIn(key, message)
                self.assertIn("raises" if key == "dot1x_detect" else "lowers",
                              message)

    def test_a_number_that_would_make_the_gate_meaningless_is_refused(self):
        # Legal values at the old floors closed the gate for ever or
        # opened it completely on the first acting cycle -- including for
        # the three verbs that worked before this feature existed.
        # `_way_out_points`' own docstring says the operator must not be
        # able to buy a loud rescue with a number in a file.
        for key, value in (("points_per_hour", 0), ("points_max", 1),
                           ("points_max", 20), ("risk_coefficient", 1),
                           ("risk_coefficient", 9),
                           ("ev_threshold", -1000),
                           ("document_max_age_seconds", 1),
                           ("document_max_age_seconds", 29)):
            with self.subTest(key=key, value=value):
                self.logged.records = []
                message = self.refused({"enabled": True,
                                        "state_dir": "/opt/raccoon/state",
                                        key: value})
                self.assertIn(key, message)

    def test_the_smallest_accepted_numbers_still_leave_a_ladder(self):
        # The claim the floors were standing in for, and did not keep:
        # `risk_coefficient: 10` is the smallest the floor accepts and it
        # puts **all three** rungs at hour 0 -- rung 4 needs `20 * 0.5 -
        # c * 0.8 <= 0`, so 13, and rung 3 needs 17. `ev_threshold: -17`
        # does the same from the other end of the inequality, well inside
        # a bound whose own message described the outcome it allowed. And
        # the ordering rule is satisfied and irrelevant: rungs that all
        # cross at hour 0 cross in order.
        #
        # So the property is asserted as a property -- *no configuration
        # the reader accepts may have a loud rung available with no time
        # dark* -- rather than as a list of refused numbers.
        from software.c2 import beacon as module

        candidates = [{}]
        for value in (10, 13, 16, 17, 33, 100):
            candidates.append({"risk_coefficient": value})
        for value in (-100, -27, -17, -16, -1, 0, 5):
            candidates.append({"ev_threshold": value})
        for value in (1, 5, 100):
            candidates.append({"points_per_hour": value})
        for value in (21, 25, 100, 1000):
            candidates.append({"points_max": value})
        for value in (0.0, 0.15, 0.19):
            candidates.append({"dot1x_detect": value})
        for value in (-0.19, -0.10, 0.0):
            candidates.append({"portal_detect": value})

        accepted = 0
        for extra in candidates:
            with self.subTest(**extra):
                self.logged.records = []
                policy = beacon_mod.read_way_out_policy(dict(
                    {"enabled": True, "state_dir": "/opt/raccoon/state"},
                    **extra))
                if not policy["enabled"]:
                    continue            # refused, with a reason, and fine
                accepted += 1
                for rung in sorted(module._WAY_OUT_ROW_OF):
                    if rung <= module._WAY_OUT_UNGATED_RUNG:
                        continue
                    row = module._WAY_OUT_ROW_OF[rung]
                    points, success, detect = module._WAY_OUT_ROWS[row]
                    self.assertLessEqual(
                        points * success
                        - policy["risk_coefficient"] * detect,
                        policy["ev_threshold"],
                        "rung %d is available with no time dark at all "
                        "under %r" % (rung, extra))
        self.assertGreater(accepted, 8,
                           "almost everything was refused, so this test is "
                           "not about the accepted values")

    def test_the_refusal_says_which_number_would_buy_the_loud_rung(self):
        message = self.refused({"enabled": True,
                                "state_dir": "/opt/raccoon/state",
                                "risk_coefficient": 10})
        self.assertIn("no time dark", message)
        self.assertIn("risk_coefficient", message)
        # And what to write instead, computed from the table rather than
        # typed: 17 with these rows.
        self.assertIn("at least 17", message)

    def test_the_model_stage_raises_the_bar_it_is_checked_against(self):
        # `p_success` is the one term a model may move, by the clamp
        # span, and the check looked at the prior alone -- so with the
        # model on there were accepted coefficients (16 to 24) and
        # accepted thresholds (-8 to -5, one line inside the documented
        # meaning of that setting) under which a model's estimate opened
        # **rung 3** on the first cycle the decider may act. Rung 4 was
        # already safe by the ordering rule; "the loudest rung is safe"
        # was never the claim.
        from software.c2 import beacon as module

        model = {"enabled": True, "name": "m",
                 "endpoint": "http://127.0.0.1:11434"}
        for extra in ({"risk_coefficient": 16}, {"risk_coefficient": 24},
                      {"ev_threshold": -8}, {"ev_threshold": -5}):
            with self.subTest(**extra):
                self.logged.records = []
                off = beacon_mod.read_way_out_policy(dict(
                    {"enabled": True, "state_dir": "/opt/raccoon/state"},
                    **extra))
                on = beacon_mod.read_way_out_policy(dict(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "model": model}, **extra))
                self.assertTrue(off["enabled"],
                                "this value is refused with the model off "
                                "too, so it is not about the clamp")
                self.assertFalse(on["enabled"],
                                 "a model's estimate opens a loud rung "
                                 "with no time dark under %r" % (extra,))

        # And the property, over every accepted configuration with the
        # model on: a loud rung may not be available at the clamp's
        # ceiling either.
        for extra in ({}, {"risk_coefficient": 25},
                      {"risk_coefficient": 33}, {"ev_threshold": -4},
                      {"ev_threshold": 0}, {"points_per_hour": 100}):
            with self.subTest(model=True, **extra):
                policy = beacon_mod.read_way_out_policy(dict(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "model": model}, **extra))
                if not policy["enabled"]:
                    continue
                for rung in sorted(module._WAY_OUT_ROW_OF):
                    if rung <= module._WAY_OUT_UNGATED_RUNG:
                        continue
                    row = module._WAY_OUT_ROW_OF[rung]
                    points, prior, detect = module._WAY_OUT_ROWS[row]
                    reach = min(module._WAY_OUT_P_MAX,
                                prior + module._WAY_OUT_CLAMP_SPAN)
                    self.assertLessEqual(
                        points * reach
                        - policy["risk_coefficient"] * detect,
                        policy["ev_threshold"],
                        "rung %d is one model estimate from being "
                        "available with no time dark under %r"
                        % (rung, extra))

    def test_a_threshold_that_is_not_a_number_the_gate_can_compare_is_refused(
            self):
        # `yaml` resolves `.nan` and `.inf`, and this is the one
        # operator-written float that reaches the arithmetic. `NaN`
        # makes every comparison False, so the decider declines every
        # cycle for ever -- which is what the reachability rule exists
        # to refuse, and invisible to it, because its own test is a
        # comparison. `inf` reached `_way_out_least_points`, where
        # `int(math.floor(inf))` raises `OverflowError`: out of a reader
        # that three processes call under docstrings saying it never
        # raises, one of them `main.py`'s one-second poller. The three
        # siblings of this value -- `_clamp_interval`, `_way_out_clamp`,
        # `_way_out_stamp` -- each guard non-finite numbers; this one did
        # not.
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(threshold=repr(value)):
                self.logged.records = []
                message = self.refused(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "ev_threshold": value})
                self.assertIn("ev_threshold", message)
                self.assertIn("decline every cycle", message)

    def test_a_reading_that_raises_anything_at_all_still_reads_as_off(self):
        # The promise that is the whole reason this function exists: a
        # refusal must not cost the access it is protecting. It caught
        # `ValueError` only, and `ev_threshold: .inf` found an
        # `OverflowError` in a rule's own suggestion arithmetic.
        import software.c2.beacon as module

        for error in (OverflowError("a rule's own sum"),
                      RuntimeError("something nobody predicted"),
                      KeyError("a row that is not there")):
            with self.subTest(error=type(error).__name__):
                self.logged.records = []
                with mock.patch.object(module, "_way_out_policy",
                                       side_effect=error):
                    policy = beacon_mod.read_way_out_policy(
                        {"enabled": True, "state_dir": "/opt/raccoon/state"})
                self.assertFalse(policy["enabled"])
                self.assertIn(type(error).__name__, self.logged.warnings[-1])

    def test_a_configuration_no_rung_can_ever_cross_is_refused(self):
        # The mirror of the rule above, which was missing: that one asks
        # whether a loud rung starts available and nothing asked whether
        # anything can be reached at all. `points_max` caps the curve,
        # and its floor -- 21, the lowest this reader takes -- was
        # computed against the rows' own `points` (20) instead of against
        # the quietest rung's crossing, which is 23.1 with the shipped
        # coefficient and threshold. With `c2.way_out` on, every verb of
        # the decider is priced, so `points_max: 21` silently switched
        # the whole decider off for the life of the deployment --
        # including the verbs that worked before this feature existed.
        for extra in ({"points_max": 21}, {"points_max": 23},
                      {"risk_coefficient": 100000},
                      {"ev_threshold": 1000000}):
            with self.subTest(**extra):
                self.logged.records = []
                message = self.refused(dict(
                    {"enabled": True, "state_dir": "/opt/raccoon/state"},
                    **extra))
                self.assertIn("never let rung 2", message)
                self.assertIn("would decline every cycle", message)
        # And the number it suggests is one the reader takes, with the
        # quietest rung then crossing somewhere.
        self.assertEqual(beacon_mod._way_out_least_points(33.0, 0.0), 24)
        taken = beacon_mod.read_way_out_policy(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "points_max": 24})
        self.assertTrue(taken["enabled"],
                        "the reader refuses the number its own refusal told "
                        "the operator to write")
        quiet = beacon_mod._WAY_OUT_ROWS["way_out_borrow"]
        self.assertGreater(24 * quiet[1] - 33 * quiet[2],
                           taken["ev_threshold"])

    def test_a_configuration_that_collapses_the_ladder_is_refused(self):
        # The hour-0 check asks whether a loud rung *starts* available,
        # and the curve is what carries a rung from refused to allowed:
        # `points_per_hour` has a floor, for the mistake that closes the
        # gate for ever, and no ceiling at all. So a number an operator
        # writing "a channel back after a day is worth a great deal"
        # reaches easily put **rung 4 in the first hour dark**, six
        # hours before this feature's own page says it can be reached,
        # with no warning at read time. Measured by walking the gate
        # over the cycle count:
        #
        #   points_per_hour: 5 (shipped)  credential 1 h, radio 5 h, identity 7 h
        #   points_per_hour: 13           credential 1 h, radio 2 h, identity 3 h
        #   points_per_hour: 20           credential 1 h, radio 2 h, identity 2 h
        #   points_per_hour: 33           credential 1 h, radio 1 h, identity 1 h
        #
        # The reader refused every mistake that costs availability and
        # accepted the one that spends the port, which is the wrong way
        # round for the rung this page calls irreversible.
        for value in (20, 33, 100, 100000):
            with self.subTest(points_per_hour=value):
                self.logged.records = []
                message = self.refused(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "points_per_hour": value})
                self.assertIn("collapse the ladder", message)
                self.assertIn("points_per_hour", message,
                              "the refusal does not name the setting that "
                              "caused it: %r" % message)

        # And the ones that keep a ladder are accepted, with the
        # crossings strictly increasing -- which is what the page's own
        # table says and what this check is for.
        for value in (1, 5, 13):
            with self.subTest(points_per_hour=value):
                policy = beacon_mod.read_way_out_policy(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "points_per_hour": value})
                self.assertTrue(policy["enabled"],
                                "a ladder this reader should keep was "
                                "refused")
                hours = [
                    beacon_mod._way_out_hours_for(
                        policy, *beacon_mod._WAY_OUT_ROWS[
                            beacon_mod._WAY_OUT_ROW_OF[rung]][1:])
                    for rung in sorted(beacon_mod._WAY_OUT_ROW_OF)]
                self.assertEqual(hours, sorted(set(hours)),
                                 "the crossings are not strictly "
                                 "increasing: %r" % (hours,))

    def test_the_crossing_hour_is_the_first_hour_that_crosses(self):
        # The gate's comparison is strict (`>`), so a rung whose points
        # exactly equal what it needs has **not** crossed -- and a
        # crossing computed with `ceil` instead of `floor + 1` is one
        # hour early on every boundary where the two land together.
        # Pinned as the property rather than through a configuration
        # whose verdict happens to flip, because the arithmetic is what
        # the refusal above rests on.
        for extra in ({}, {"points_per_hour": 13},
                      {"risk_coefficient": 50},
                      {"risk_coefficient": 32, "points_per_hour": 4},
                      {"ev_threshold": -5}, {"points_max": 60}):
            policy = beacon_mod.read_way_out_policy(
                dict({"enabled": True, "state_dir": "/opt/raccoon/state"},
                     **extra))
            if not policy["enabled"]:
                continue            # refused for another reason; not this
            base = beacon_mod._WAY_OUT_ROWS[beacon_mod._WAY_OUT_ROW_OF[
                min(beacon_mod._WAY_OUT_ROW_OF)]][0]
            for rung in sorted(beacon_mod._WAY_OUT_ROW_OF):
                row = beacon_mod._WAY_OUT_ROW_OF[rung]
                _points, success, detect = beacon_mod._WAY_OUT_ROWS[row]
                hours = beacon_mod._way_out_hours_for(policy, success, detect)
                if hours == float("inf"):
                    continue
                need = (policy["risk_coefficient"] * detect
                        + policy["ev_threshold"])

                def crosses(at):
                    points = min(policy["points_max"],
                                 base + policy["points_per_hour"] * at)
                    return points * success > need

                with self.subTest(row=row, hours=hours, **extra):
                    self.assertTrue(crosses(hours),
                                    "the hour this answers does not cross")
                    if hours:
                        self.assertFalse(
                            crosses(hours - 1),
                            "the hour before it crosses too, so this is "
                            "not the first")

    def test_a_ladder_whose_loud_rungs_stay_shut_is_an_operators_choice(self):
        # The other side of the same rule, and the reason it checks the
        # *quietest* rung and not all three: a configuration under which
        # the radio and the identity are never reachable is one an
        # operator may mean, and refusing it would turn a cautious choice
        # into a feature switched on and silently off.
        policy = beacon_mod.read_way_out_policy(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "points_max": 42})
        self.assertTrue(policy["enabled"])
        loud = beacon_mod._WAY_OUT_ROWS["way_out_identity"]
        self.assertLessEqual(42 * loud[1] - 33 * loud[2],
                             policy["ev_threshold"],
                             "this test no longer exercises a configuration "
                             "where a loud rung is out of reach")

    def test_the_refusal_is_built_without_counting_to_it(self):
        # `_way_out_least_coefficient` counted up by one over a quantity
        # derived from `points_max` and `ev_threshold`, neither of which
        # has an upper bound: ten seconds at `points_max: 200000000` and
        # linear from there, on the startup path of three processes,
        # inside a reader whose stance is "log a reason and never cost a
        # process its loop".
        import time

        started = time.time()
        policy = beacon_mod.read_way_out_policy(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "points_max": 200000000, "ev_threshold": -200000000})
        spent = time.time() - started

        self.assertFalse(policy["enabled"])
        self.assertLess(spent, 1.0,
                        "the reader took %.1f s to build its refusal" % spent)
        self.assertEqual(beacon_mod._way_out_least_coefficient(0), 17)
        self.assertEqual(beacon_mod._way_out_least_coefficient(0, 0.2), 25)

    def test_the_suggestion_accounts_for_the_model_too(self):
        # Otherwise the message tells an operator with the model on to
        # write 17, which it then refuses: the suggestion has to be the
        # same arithmetic as the rule.
        message = self.refused({"enabled": True,
                                "state_dir": "/opt/raccoon/state",
                                "risk_coefficient": 16,
                                "model": {"enabled": True, "name": "m",
                                          "endpoint": "http://127.0.0.1:1"}})
        self.assertIn("at least 25", message)
        self.assertIn("this model's estimate", message)
        suggested = beacon_mod.read_way_out_policy(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "risk_coefficient": 25,
             "model": {"enabled": True, "name": "m",
                       "endpoint": "http://127.0.0.1:11434"}})
        self.assertTrue(suggested["enabled"])

    def test_the_number_the_refusal_suggests_is_one_the_reader_takes(self):
        # Otherwise the message sends an operator to write something that
        # is refused again -- and the quiet rung *is* allowed at hour 0
        # at that coefficient, which is fine: `portal_answered` bringing
        # the borrow rung to hour 0 is a crossing this design documents
        # and intends. Only the loud rungs are held back.
        policy = beacon_mod.read_way_out_policy(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "risk_coefficient": 17})
        self.assertTrue(policy["enabled"],
                        "the reader refuses the number its own refusal "
                        "told the operator to write")
        quiet = beacon_mod._WAY_OUT_ROWS["way_out_borrow"]
        self.assertGreater(quiet[0] * quiet[1] - 17 * quiet[2],
                           policy["ev_threshold"],
                           "this test no longer exercises a configuration "
                           "where the quiet rung starts available")

    def test_a_number_that_is_not_one_is_refused(self):
        for key, value in (("document_max_age_seconds", "900"),
                           ("document_max_age_seconds", 0),
                           ("document_max_age_seconds", True),
                           ("points_per_hour", -1),
                           ("points_max", 0),
                           ("risk_coefficient", 0),
                           ("ev_threshold", "nought"),
                           ("dot1x_detect", "a lot"),
                           ("portal_detect", 2.0)):
            with self.subTest(key=key, value=value):
                self.logged.records = []
                message = self.refused({"enabled": True,
                                        "state_dir": "/opt/raccoon/state",
                                        key: value})
                self.assertIn(key, message)
                self.assertIn(repr(value), message)

    def test_a_refusal_leaves_nothing_to_read_or_write(self):
        policy = self.read({"enabled": True, "state_dir": "/tmp/raccoon"})
        self.assertFalse(policy["enabled"])
        self.assertEqual(policy["state_dir"], "")

    def test_every_non_loopback_endpoint_is_refused(self):
        # The table is shared with `test_scout_model.py`, which holds the
        # scout's copy of the same check: two processes, two
        # implementations, one answer per form.
        from software.tests.test_scout_model import LOOPBACK_ENDPOINTS
        for endpoint, allowed in LOOPBACK_ENDPOINTS:
            if allowed:
                continue
            with self.subTest(endpoint=endpoint):
                self.logged.records = []
                message = self.refused(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "model": {"endpoint": endpoint}})
                self.assertIn("loopback", message)

    def test_every_loopback_endpoint_is_accepted(self):
        from software.tests.test_scout_model import LOOPBACK_ENDPOINTS
        for endpoint, allowed in LOOPBACK_ENDPOINTS:
            if not allowed:
                continue
            with self.subTest(endpoint=endpoint):
                self.logged.records = []
                policy = self.read(
                    {"enabled": True, "state_dir": "/opt/raccoon/state",
                     "model": {"endpoint": endpoint}})
                self.assertEqual(self.logged.warnings, [])
                self.assertEqual(policy["model"]["endpoint"], endpoint)

    def test_a_bad_model_block_is_refused_with_the_offending_value(self):
        for block, needle in (
                ({"model": "yes"}, "'yes'"),
                ({"model": {"enabled": "true"}}, "'true'"),
                ({"model": {"nonesuch": 1}}, "'nonesuch'"),
                ({"model": {"endpoint": "http://10.0.0.1:11434"}},
                 "loopback"),
                # A host that merely *mentions* loopback is not loopback.
                # A check by substring would dial whatever the file named,
                # which is the whole thing this setting exists to stop.
                ({"model": {"endpoint": "http://model.lan/?at=127.0.0.1"}},
                 "loopback"),
                ({"model": {"endpoint": "http://127.0.0.1.evil.lan"}},
                 "loopback"),
                ({"model": {"timeout_seconds": 0}}, "timeout_seconds"),
                # **And a deadline longer than the publishing interval
                # it runs on.** The scout asks on the thread that
                # publishes, every `document_max_age_seconds / 2`, so a
                # longer deadline stops the scout publishing at all --
                # the beacon's document goes stale, the freshness
                # window ignores it, and the ladder drops silently to
                # the five lines of evidence the decider already had.
                # The setting had a floor of 1 and no ceiling.
                # **An enabled model**, because the bound is only a
                # reason to refuse when something will actually ask: the
                # shipped block writes `timeout_seconds` explicitly
                # with `enabled: false`, and refusing that switched the
                # whole way out off.
                ({"model": {"enabled": True, "name": "m",
                            "timeout_seconds": 436}},
                 "leaves 435 seconds"),
                ({"document_max_age_seconds": 60,
                  "model": {"enabled": True, "name": "m",
                            "timeout_seconds": 16}},
                 "leaves 15 seconds")):
            with self.subTest(block=block):
                self.logged.records = []
                block = dict(block)
                block.update({"enabled": True,
                              "state_dir": "/opt/raccoon/state"})
                self.assertIn(needle, self.refused(block))

    def test_a_deadline_inside_the_publishing_cycle_is_kept(self):
        # The other side, so the ceiling cannot be "refuse everything".
        # The bound is half the window **less one capture slice**: at
        # exactly half, the cycle is `interval + ask` = the whole
        # window, so every document is stale the moment the beacon
        # reads it -- the ceiling sat on the value where the thing it
        # protects stops working.
        policy = self.read({"enabled": True,
                            "state_dir": "/opt/raccoon/state",
                            "model": {"timeout_seconds": 435}})
        self.assertEqual(policy["model"]["timeout_seconds"], 435)
        shipped = self.read({"enabled": True,
                             "state_dir": "/opt/raccoon/state"})
        self.assertLessEqual(
            shipped["model"]["timeout_seconds"],
            shipped["document_max_age_seconds"] // 2
            - beacon_mod._WAY_OUT_CAPTURE_SLICE,
            "the shipped default is outside the bound this validator "
            "enforces, so a default build would be refused")

    def test_a_default_that_does_not_fit_is_lowered_and_not_refused(self):
        # **The way out stayed on.** The ceiling was applied to the
        # *default* too, and `read_way_out_policy` turns a `ValueError`
        # into `_way_out_disabled()` -- so any
        # `document_max_age_seconds` between 30 and 239 plus any `model`
        # mapping at all, including the shipped spelling
        # `model: {enabled: false}`, switched off all four rungs, the
        # handoff and the trail. Measured. The operator never wrote the
        # number they were blamed for, and the one feature that exists
        # for an implant with no channel was the thing turned off.
        for extra in ({"document_max_age_seconds": 60},
                      {"document_max_age_seconds": 60, "model": {}},
                      {"document_max_age_seconds": 60,
                       "model": {"enabled": False}},
                      {"document_max_age_seconds": 60,
                       "model": {"name": "qwen2.5:0.5b"}},
                      {"document_max_age_seconds": 239}):
            with self.subTest(block=extra):
                block = {"enabled": True, "state_dir": "/opt/raccoon/state"}
                block.update(extra)
                policy = self.read(block)
                self.assertTrue(
                    policy["enabled"],
                    "the way out was switched off over a default nobody "
                    "wrote: %r" % (extra,))
                ceiling = max(
                    1, policy["document_max_age_seconds"] // 2
                    - beacon_mod._WAY_OUT_CAPTURE_SLICE)
                self.assertLessEqual(
                    policy["model"]["timeout_seconds"], ceiling,
                    "the default was kept above the bound")

    def test_an_explicit_deadline_that_does_not_fit_is_still_refused(self):
        # The distinction: a number the operator wrote is a mistake they
        # can see and fix, so it is refused by name -- **for an enabled
        # model**. A default they did not write is lowered, and a
        # disabled model refuses nothing at all.
        self.assertIn(
            "leaves", self.refused({"enabled": True,
                                    "state_dir": "/opt/raccoon/state",
                                    "document_max_age_seconds": 60,
                                    "model": {"enabled": True,
                                              "name": "qwen2.5:0.5b",
                                              "timeout_seconds": 400}}))

    def test_the_floor_bites_exactly_where_the_arithmetic_says(self):
        # `ceiling = age // 2 - slice`, so age 50 leaves exactly the
        # floor (accepted, by the deadline rule rather than the floor)
        # and age 48 leaves less (refused by the floor). One refusal per
        # test, because the warning recorder accumulates across calls.
        self.assertIn("leaves 10 second", self.refused(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "document_max_age_seconds": 50,
             "model": {"enabled": True, "name": "qwen2.5:0.5b",
                       "timeout_seconds": 120}}))

    def test_a_window_under_the_floor_names_the_measurement(self):
        self.assertIn("0.49-3.34", self.refused(
            {"enabled": True, "state_dir": "/opt/raccoon/state",
             "document_max_age_seconds": 48,
             "model": {"enabled": True, "name": "qwen2.5:0.5b",
                       "timeout_seconds": 120}}))

    def test_the_shipped_model_block_never_switches_the_way_out_off(self):
        # **The configuration every deployment has.**
        # `configs/raccoon.yaml` writes `timeout_seconds: 120`
        # *explicitly*, inside a `model:` mapping that ships
        # `enabled: false` -- and so does the copy-paste block on the
        # operator page. So every real deployment was on the *refuse*
        # path and not the clamp path the previous fix was measured
        # against, and `read_way_out_policy` turns that refusal into
        # `_way_out_disabled()`: measured, any
        # `document_max_age_seconds` under 270 switched off all four
        # rungs, the handoff, the trail and `main.py`'s rung-4 poller,
        # over one log line on a device nobody can reach.
        #
        # A deadline for a question nobody asks cannot be a reason to
        # refuse anything, so a **disabled** model clamps and never
        # raises.
        shipped = {"enabled": False, "endpoint": "http://127.0.0.1:11434",
                   "name": "", "timeout_seconds": 120}
        for age in (30, 31, 60, 120, 180, 239, 269, 270, 900, 3600):
            with self.subTest(document_max_age_seconds=age):
                policy = self.read({"enabled": True,
                                    "state_dir": "/opt/raccoon/state",
                                    "document_max_age_seconds": age,
                                    "model": dict(shipped)})
                self.assertTrue(
                    policy["enabled"],
                    "the shipped model block switched the way out off at "
                    "document_max_age_seconds = %d" % age)
                self.assertFalse(policy["model"]["enabled"])

    def test_the_shipped_file_itself_reads_at_every_legal_window(self):
        # Read off `configs/raccoon.yaml`, so the test cannot drift from
        # the file the way a hand-written copy of its block can. The
        # previous version of this check read the real file at the
        # shipped 900 only -- one dimension of a property with two.
        import yaml

        whole = yaml.safe_load(
            (REPO_ROOT / "configs" / "raccoon.yaml").read_text())
        block = dict(whole["c2"]["way_out"])
        self.assertIn("model", block,
                      "the shipped file no longer carries a model block, so "
                      "this test proves nothing")
        self.assertIn("timeout_seconds", block["model"],
                      "the shipped file no longer writes timeout_seconds "
                      "explicitly; if that was deliberate, this test is "
                      "what should change with it")
        self.assertFalse(
            block["model"]["enabled"],
            "the shipped file now enables the model; the sweep below is "
            "about a disabled one and has to change with it")
        # **Read without a refusal**, which is the property -- the file
        # ships `way_out.enabled: false`, so `policy["enabled"]` is
        # false for the right reason and cannot be the assertion. What
        # the previous round broke was the *refusal*: a shipped block
        # with an explicit `timeout_seconds` was rejected and turned
        # into `_way_out_disabled()`, which an operator who switches
        # `enabled: true` would then get as "off, with one log line".
        for age in (30, 60, 180, 269, 270, block["document_max_age_seconds"]):
            with self.subTest(document_max_age_seconds=age):
                shipped = dict(block)
                shipped["document_max_age_seconds"] = age
                self.logged.warnings[:] = []
                read_way_out_policy(dict(shipped))
                self.assertEqual(
                    self.logged.warnings, [],
                    "the shipped file is refused at "
                    "document_max_age_seconds = %d" % age)
                # And with the feature switched on, which is what an
                # operator does next.
                live = dict(shipped)
                live["enabled"] = True
                self.assertTrue(
                    self.read(live)["enabled"],
                    "the shipped file with the way out switched on is "
                    "refused at document_max_age_seconds = %d" % age)

    def test_an_enabled_model_with_no_room_to_answer_is_refused(self):
        # The clamp's other edge: at `document_max_age_seconds: 30` it
        # produced a **one second** deadline and said so at `INFO`, so
        # an enabled model timed out on every cycle while the
        # configuration reported itself working. Measured on a real
        # `qwen2.5:0.5b` in an arm64 container: 0.49-3.34 s per ask, so
        # the floor is three times the worst case.
        said = self.refused({"enabled": True,
                             "state_dir": "/opt/raccoon/state",
                             "document_max_age_seconds": 30,
                             "model": {"enabled": True,
                                       "name": "qwen2.5:0.5b"}})
        self.assertIn("0.49-3.34", said, said)
        self.assertIn("document_max_age_seconds", said, said)
        # And the window where it does fit is accepted.
        policy = self.read({"enabled": True,
                            "state_dir": "/opt/raccoon/state",
                            "document_max_age_seconds": 900,
                            "model": {"enabled": True,
                                      "name": "qwen2.5:0.5b"}})
        self.assertTrue(policy["enabled"])
        self.assertGreaterEqual(policy["model"]["timeout_seconds"],
                                beacon_mod._WAY_OUT_MODEL_FLOOR)
        # **The floor is pinned absolutely**, because the two
        # assertions above move with it: lowering it to 2 keeps them
        # both true and quietly re-admits a deadline a real model
        # cannot answer inside. 10 is three times the measured worst
        # case of 3.34 s.
        self.assertEqual(
            beacon_mod._WAY_OUT_MODEL_FLOOR, 10,
            "the model floor moved; the measurement behind it is "
            "0.49-3.34 s per ask on a real qwen2.5:0.5b, so a change "
            "needs a new measurement")


    def test_a_block_with_no_model_key_goes_through_the_same_bound(self):
        # `_way_out_model(None, ...)` is what a file with no `model:`
        # key produces, which is most files -- and it early-returned the
        # defaults **unchecked**, so that one construction kept a 120 s
        # deadline on a window that leaves 15. The bound enforced on one
        # path and not its sibling.
        policy = self.read({"enabled": True,
                            "state_dir": "/opt/raccoon/state",
                            "document_max_age_seconds": 60})
        self.assertEqual(policy["model"]["timeout_seconds"], 15)

    def test_the_capture_slice_is_the_scouts_own(self):
        # A declared copy, like `_RESCUE_CLASSES` and the gate rows:
        # `beacon.py` is served to a target as source text and may
        # import nothing from this repository, so the number is written
        # twice and held together here.
        from software.scout import scout as scout_mod

        self.assertEqual(beacon_mod._WAY_OUT_CAPTURE_SLICE,
                         scout_mod._CAPTURE_SLICE,
                         "the beacon's copy of the scout's capture slice "
                         "has drifted")
        self.assertEqual(beacon_mod._WAY_OUT_CAPTURE_SLICE, 15,
                         "the copy moved on both sides at once")

    def test_the_model_ships_off(self):
        policy = self.read({"enabled": True,
                            "state_dir": "/opt/raccoon/state",
                            "model": {"name": "qwen2.5:0.5b"}})
        self.assertFalse(policy["model"]["enabled"])


class TestTheConfigLoaderCarriesTheBlock(WayOutCase):
    def test_the_block_is_always_present_in_a_beacon_config(self):
        built = beacon_mod.beacon_config_from_fallback({"fallback": {}})
        self.assertIn("way_out", built["c2"])
        self.assertFalse(built["c2"]["way_out"]["enabled"])

    def test_a_generated_build_has_no_block_and_the_feature_is_off(self):
        # The distribution rule: a build the team server generates carries
        # no configs/raccoon.yaml, so there is nothing to read and every
        # behaviour this project adds is off.
        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(_KEY).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False}}})
        self.addCleanup(setattr, beacon, "_running", False)
        self.assertFalse(beacon._way_out_enabled)
        self.assertIsNone(beacon._way_out_document())

    def test_the_shipped_block_is_disabled_and_reads_without_a_warning(self):
        import yaml
        config = yaml.safe_load(
            (REPO_ROOT / "configs" / "raccoon.yaml").read_text())
        policy = read_way_out_policy(config["c2"]["way_out"])
        self.assertEqual(self.logged.warnings, [])
        self.assertFalse(policy["enabled"])
        self.assertFalse(policy["model"]["enabled"])


class TestAHostileStateDirectory(WayOutCase):
    """The handoff's directory is a place another process can reach.

    The implant runs as root and the handoff is under `/opt/raccoon`, but
    "0600 in a 0700 directory" has to be true of a directory somebody
    *else* made as well -- an operator who pointed `state_dir` at
    `/var/tmp/raccoon`, or a local process that got there first. A review
    found three ways through: a pre-existing directory kept its mode, the
    trail followed a symlink planted at its name, and nothing
    authenticated the identity request -- so write access to the directory
    was write access to the one irreversible move.
    """

    def test_a_pre_existing_directory_is_tightened(self):
        loose = os.path.join(self.root, "loose")
        os.makedirs(loose, mode=0o777)
        os.chmod(loose, 0o777)
        handoff.write_private_json(os.path.join(loose, "x.json"),
                                   {"version": 1})
        self.assertEqual(os.stat(loose).st_mode & 0o777, 0o700,
                         "a directory somebody else made kept its mode, and "
                         "the 0600 files in it are reachable")

    def test_a_directory_that_is_a_symlink_is_refused(self):
        elsewhere = os.path.join(self.root, "elsewhere")
        os.makedirs(elsewhere)
        link = os.path.join(self.root, "link")
        os.symlink(elsewhere, link)
        with self.assertRaises(ValueError) as refusal:
            handoff.write_private_json(os.path.join(link, "x.json"),
                                       {"version": 1})
        # And the reason names it. "not a directory" is what an operator
        # gets from a check that merely happens to refuse a symlink, and
        # it sends them looking for the wrong thing.
        self.assertIn("symbolic link", str(refusal.exception))
        self.assertEqual(os.listdir(elsewhere), [])

    def test_a_trail_that_is_a_symlink_is_not_followed(self):
        # Against the beacon's writer, which is the only one there is:
        # the scout's `append_trail` is gone, and this property had to go
        # with it rather than be dropped. A link planted at this name
        # would have the root beacon appending the trail wherever it
        # pointed.
        target = os.path.join(self.root, "someone-elses-file")
        Path(target).write_text("original\n")
        os.symlink(target, handoff.trail_path(self.root))
        beacon = self.beacon()
        beacon._way_out_record_attempt({"verb": "gsocket"})
        self.assertEqual(Path(target).read_text(), "original\n")

    def test_the_beacon_does_not_write_through_a_symlink_either(self):
        target = os.path.join(self.root, "someone-elses-file")
        Path(target).write_text("original\n")
        os.symlink(target, handoff.state_path(self.root))
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        self.assertEqual(Path(target).read_text(), "original\n")

    def test_the_beacon_tightens_a_pre_existing_directory_too(self):
        # The scout's writer was hardened and the beacon's was not, and
        # four of the seven files are the beacon's -- including rung 4's
        # request. The page tells the operator the mode is enforced "on
        # every write".
        loose = os.path.join(self.root, "loose")
        os.makedirs(loose, mode=0o777)
        os.chmod(loose, 0o777)
        beacon = self.beacon(way_out={"enabled": True, "state_dir": loose})
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        self.assertEqual(os.stat(loose).st_mode & 0o777, 0o700)
        self.assertIsNotNone(handoff.read_state(loose))

    def test_the_beacon_refuses_a_symlinked_directory(self):
        elsewhere = os.path.join(self.root, "elsewhere")
        os.makedirs(elsewhere)
        link = os.path.join(self.root, "link")
        os.symlink(elsewhere, link)
        beacon = self.beacon(way_out={"enabled": True, "state_dir": link})
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        self.assertEqual(os.listdir(elsewhere), [],
                         "the beacon wrote its state through a symlink")
        # And the reason names it. "not a directory" is what an operator
        # gets from a check that merely happens to refuse a symlink, and
        # it sends them looking for the wrong thing.
        self.assertTrue(
            any("symbolic link" in message
                for message in self.logged.warnings),
            "the refusal did not say why: %r" % (self.logged.warnings,))

    def test_a_window_that_survives_a_restart_keeps_what_it_has_spent(self):
        # The budget is "per stuck window", and the window is the file --
        # which outlives the process. `_egress_spent` started at 0 on
        # every `Restart=always`, so the bound refilled on each restart.
        beacon = self.beacon()
        beacon._stuck_cycles = 2
        beacon._way_out_publish_state()
        beacon._egress_spent = 2
        beacon._way_out_publish_state()
        self.assertEqual(handoff.read_state(self.root)["spent"], 2)

        restarted = self.beacon()
        restarted._stuck_cycles = 3
        restarted._way_out_publish_state()
        self.assertEqual(restarted._egress_spent, 2,
                         "a restart refilled the window's budget")

    def test_an_attempt_is_spent_on_the_disk_before_the_next_publish(self):
        # The sharper half of the same thing, and the gap the test above
        # left: `_way_out_publish_state` runs once per cycle and the
        # attempt is made after it, so a beacon killed between the attempt
        # and the next cycle left a file saying the attempt had never
        # happened -- and the restart adopted that. One restart per attempt
        # is an unbounded budget on a unit with `Restart=always`. So the
        # attempt's own record writes `spent` too.
        beacon = self.beacon(policy={
            "enabled": True, "budget": 3,
            "rules": [{"when": {"https": ["not_attempted"]},
                       "try": "rediscover"}]})
        beacon._exec_egress = lambda task: "recorded"
        beacon._stuck_cycles = 12
        beacon._way_out_publish_state()
        self.assertTrue(beacon._egress_act())
        self.assertEqual(handoff.read_state(self.root)["spent"], 1,
                         "the window's file does not know the attempt was "
                         "made until the next cycle publishes")

        restarted = self.beacon()
        restarted._stuck_cycles = 12
        restarted._way_out_publish_state()
        self.assertEqual(restarted._egress_spent, 1)

    def test_a_request_somebody_else_wrote_is_not_acted_on(self):
        # The one move that cannot be undone from the far side, so the
        # file that asks for it has to have been written by this implant.
        # Checked by **ownership and mode** and not by a shared secret:
        # the two processes are both root on the same device, there is no
        # key to distribute, and the attacker this answers is the
        # unprivileged one who got to the directory first. A root attacker
        # owns the device and no check here changes that.
        from software.scout.trigger import IdentityTrigger

        handoff.write_private_json(handoff.identity_path(self.root), {
            "version": handoff.STATE_VERSION, "requested": time.time(),
            "stuck_cycles": 99})
        os.chmod(handoff.identity_path(self.root), 0o666)
        self.assertIsNone(
            IdentityTrigger(self.root).pending(),
            "a group-writable request started the NAC bypass")

    def test_the_beacons_own_request_is_acted_on(self):
        from software.scout.trigger import IdentityTrigger

        beacon = self.beacon()
        self.publish()
        beacon._stuck_cycles = 24 * 12
        self.assertNotIn("[error]", beacon._exec_egress("identity"))
        self.assertIsNotNone(IdentityTrigger(self.root).pending())

    def test_a_request_in_a_loose_directory_is_not_acted_on(self):
        # The window the directory mode alone leaves: pre-create the
        # directory world-writable, drop the request in, and the first
        # handoff write tightens the directory with the forgery already
        # inside it.
        from software.scout.trigger import IdentityTrigger

        loose = os.path.join(self.root, "loose")
        os.makedirs(loose, mode=0o777)
        os.chmod(loose, 0o777)
        handoff.write_private_json(handoff.identity_path(loose), {
            "version": handoff.STATE_VERSION, "requested": time.time()})
        os.chmod(loose, 0o777)
        self.assertIsNone(IdentityTrigger(loose).pending())


# ── the scout's side of the files ──


class TestTheScoutsReaderAndWriter(WayOutCase):
    def test_a_document_is_written_whole_or_not_at_all(self):
        handoff.write_document(self.root, {"version": 1, "published": 1.0})
        self.assertEqual(sorted(os.listdir(self.root)),
                         [handoff.DOCUMENT_NAME])
        self.assertEqual(
            os.stat(handoff.document_path(self.root)).st_mode & 0o777, 0o600)

    def test_an_absent_or_unreadable_state_file_reads_as_none(self):
        self.assertIsNone(handoff.read_state(self.root))
        Path(handoff.state_path(self.root)).write_text("{not json")
        self.assertIsNone(handoff.read_state(self.root))

    def test_a_state_file_of_another_version_reads_as_none(self):
        # The two halves are upgraded by two different installs, so a
        # shape this reader does not know is treated as absent rather than
        # guessed at: a half-understood window is a decision made on a
        # misunderstanding.
        handoff.write_private_json(
            handoff.state_path(self.root),
            {"version": handoff.STATE_VERSION + 1, "stuck_cycles": 9})
        self.assertIsNone(handoff.read_state(self.root))
        handoff.write_private_json(
            handoff.state_path(self.root),
            {"version": handoff.STATE_VERSION, "stuck_cycles": 9})
        self.assertEqual(handoff.read_state(self.root)["stuck_cycles"], 9)

    def test_a_document_of_another_version_reads_as_none_for_the_scout_too(self):
        handoff.write_document(self.root,
                               {"version": handoff.DOCUMENT_VERSION + 1})
        self.assertIsNone(handoff.read_document(self.root))

    def test_the_trail_is_append_only_and_survives_the_state_file(self):
        # The beacon's writer, for the reason the symlink test above
        # gives: this module's own `append_trail` is gone, because the
        # scout lost a window's last attempts by copying them on its
        # publishing clock. Two attempts, two lines, in order, 0600.
        beacon = self.beacon()
        beacon._way_out_record_attempt({"verb": "gsocket"})
        beacon._way_out_record_attempt({"verb": "proxy"})
        lines = [json.loads(line) for line
                 in Path(handoff.trail_path(self.root)).read_text().splitlines()]
        self.assertEqual([entry["verb"] for entry in lines],
                         ["gsocket", "proxy"])
        self.assertEqual(
            os.stat(handoff.trail_path(self.root)).st_mode & 0o777, 0o600)

    def test_the_borrow_file_is_private(self):
        handoff.write_borrow(self.root, {"credentials": [], "portal": None})
        self.assertEqual(
            os.stat(handoff.borrow_path(self.root)).st_mode & 0o777, 0o600)


class TestNoFixtureMintsItsOwnStateDirectory(unittest.TestCase):
    """The source-level half of what `way_out_scratch` exists for.

    That module's `assert_live` catches a disabled feature at run time,
    which is the stronger guard: it fails loudly wherever a harness turns
    the way out off. This catches the one cause of it that is visible
    without running anything -- a fixture going back to a bare
    `tempfile.mkdtemp()`, which is accepted by the reader on macOS and
    refused on Linux, so the module is green here and red there.

    Read with `ast` rather than by scanning lines: this file is one of the
    five, and a line scan matched its own failure message.
    """

    MODULES = ("test_way_out_gate", "test_way_out_handoff",
               "test_way_out_identity", "test_way_out_rungs",
               "test_way_out_trail")

    def test_the_helper_answers_with_a_path_the_reader_accepts(self):
        # `tempfile.gettempdir` is patched rather than TMPDIR set: tempfile
        # caches its answer in `tempfile.tempdir` on the first call, so by
        # the time any test runs the environment no longer decides, and a
        # version of this test that set TMPDIR passed against the defect.
        with mock.patch("tempfile.gettempdir", return_value="/tmp"):
            path = _scratch.scratch(self, "raccoon-reader-floor-")
        self.assertFalse(path == "/tmp" or path.startswith("/tmp/"), path)
        policy = read_way_out_policy({"enabled": True, "state_dir": path})
        self.assertEqual(policy["state_dir"], path)

    def test_no_way_out_fixture_mints_its_state_directory_itself(self):
        import ast

        here = Path(__file__).resolve().parent
        for name in self.MODULES:
            tree = ast.parse((here / (name + ".py")).read_text())
            for node in ast.walk(tree):
                if not isinstance(node, ast.Assign):
                    continue
                call = node.value
                if not (isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "mkdtemp"):
                    continue
                kept = ast.dump(node)
                with self.subTest(module=name, line=node.lineno):
                    self.assertIn(
                        "sysfs", kept,
                        "%s:%d mints a directory with mkdtemp; a state_dir "
                        "has to come from way_out_scratch.scratch, or this "
                        "module is red on Linux and green here"
                        % (name, node.lineno))


class TestOnlyOneProcessRunsTheRung(unittest.TestCase):
    """Two units can each run a Beacon, and only one of them may.

    `install.sh` enables `raccoon-beacon.service` **and**
    `raccoon-implant.service`; the second starts `main.py`, which starts
    an embedded fallback beacon unless the standalone one is already
    running. That guard is a pid file, it lived in `/tmp`, and both units
    set `PrivateTmp=true` -- which is the fact `c2.way_out.state_dir`
    refuses a `/tmp` path over, in writing, in this same feature. So each
    process saw its own empty `/tmp`, the guard never fired between the
    two units it exists for, and two beacons ran on every shipped install
    that can use the way out at all.

    Harmless before this feature. With it: each process's startup sweep
    reads the kernel's mark, finds the *other* process's live radio rung
    -- an address, a rule, a lease, a client -- and tears it down, while
    the live one goes on binding every socket to an address that no
    longer exists. And both adopt and write one window's `spent` count,
    so the one bound on an implant acting with nobody watching is twice
    what the operator wrote.
    """

    def test_the_duplicate_guard_does_not_live_in_a_private_tmp(self):
        from software.c2 import beacon_standalone

        guard = str(beacon_standalone.PID_FILE)
        private = [unit for unit in ("services/raccoon-beacon.service",
                                     "services/raccoon-implant.service")
                   if "PrivateTmp=true" in (REPO_ROOT / unit).read_text()]
        self.assertEqual(len(private), 2,
                         "this test is about the two units that isolate "
                         "/tmp; one of them no longer does")
        for directory in ("/tmp/", "/var/tmp/"):
            self.assertFalse(
                guard.startswith(directory),
                "the duplicate-beacon guard is %r, and both units that can "
                "run a beacon isolate %s -- so the guard cannot see across "
                "them and two beacons run, each sweeping the other's live "
                "radio rung" % (guard, directory))

    def guard_at(self, path):
        """The guard file somewhere this test may write.

        The held descriptor is module state -- it has to be, because
        closing it drops the lock -- so it is reset here and released on
        the way out, or one test's lock would answer another's question.
        """
        from software.c2 import beacon_standalone

        patcher = mock.patch.object(beacon_standalone, "PID_FILE",
                                    pathlib.Path(path))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(beacon_standalone.remove_pid)
        beacon_standalone.remove_pid()
        del beacon_standalone._UNAVAILABLE[:]
        return beacon_standalone

    def take_it_elsewhere(self, guard):
        """Hold the guard in a child process until this test ends."""
        read, write = os.pipe()
        child = os.fork()
        if child == 0:                      # pragma: no cover - a child
            status = 1
            try:
                os.close(read)
                guard._HELD = None
                status = 0 if guard.write_pid() else 1
                os.write(write, b"1" if status == 0 else b"0")
                time.sleep(30)
            except BaseException:
                pass
            finally:
                os._exit(status)
        os.close(write)
        answer = os.read(read, 1)
        os.close(read)

        def reap():
            try:
                os.kill(child, 9)
                os.waitpid(child, 0)
            except OSError:
                pass

        self.addCleanup(reap)
        self.assertEqual(answer, b"1", "the child could not take the guard")
        return child

    def test_the_second_starter_in_the_shipped_order_is_refused(self):
        # Driven rather than scraped: the first version of this test
        # read `main.py`'s source for the string `already_running`, and
        # a `main.py` that asks the guard and ignores the answer passes
        # that -- which is exactly what it did. The shipped order is
        # `raccoon-implant.service` (no delay) and then
        # `raccoon-beacon.service` (`ExecStartPre=/bin/sleep 30`), so
        # the process that asked first was the one that wrote nothing.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))

        self.assertFalse(guard.already_running(),
                         "a fresh device reports a beacon already running")
        self.assertTrue(guard.write_pid(), "the first starter was refused")
        self.assertTrue(guard.already_running())
        # As a second process would see it. `flock` is per open file
        # description, so a second descriptor in *this* process
        # conflicts exactly as another process's would -- and the first
        # one is closed on the way out rather than leaked, or its lock
        # would outlive the test.
        held, guard._HELD = guard._HELD, None
        self.addCleanup(os.close, held)
        self.assertFalse(guard.write_pid(),
                         "a second beacon took a guard a live process "
                         "holds -- two beacons, each sweeping the other's "
                         "live radio rung")

    def test_two_starters_at_once_leave_exactly_one_winner(self):
        # The property the three previous shapes of this guard did not
        # have, and the one a single-process test cannot see.
        # `O_EXCL` plus "unlink it if the pid is dead" is a race: both
        # starters see the stale file, both find the holder dead, and
        # the loser unlinks the **winner's** fresh file and creates its
        # own. Measured with real processes: two winners in 74% of 400
        # rounds with two starters and 98% with three, and
        # `persist.sh` installs five independent starters for this unit.
        # A kernel lock has no such window -- and no stale state to
        # interpret, because the lock dies with the holder however it
        # dies.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        with open(guard.PID_FILE, "w") as handle:
            handle.write("999999")          # a SIGKILLed holder

        read, write = os.pipe()
        kids = []
        for _ in range(3):
            pid = os.fork()
            if pid == 0:                    # pragma: no cover - a child
                status = 0
                try:
                    os.close(read)
                    guard._HELD = None
                    took = guard.write_pid()
                    os.write(write, b"1" if took else b"0")
                    if took:
                        time.sleep(0.3)     # hold it, as a beacon would
                except BaseException:
                    status = 1
                finally:
                    os._exit(status)
            kids.append(pid)
        os.close(write)
        answers = b""
        while len(answers) < 3:
            chunk = os.read(read, 3)
            if not chunk:
                break
            answers += chunk
        os.close(read)
        for pid in kids:
            os.waitpid(pid, 0)

        self.assertEqual(answers.count(b"1"), 1,
                         "%d of three starters took the guard at once, so "
                         "that many beacons ran -- each one's startup sweep "
                         "tearing down the others' live radio rung"
                         % answers.count(b"1"))

    def test_a_guard_that_cannot_be_written_is_not_a_guard_somebody_holds(
            self):
        # Two answers that were folded into one `False`: a guard another
        # process holds, and a guard that cannot be created at all. On
        # the second, both processes refused -- so the device ran no
        # beacon, on a feature whose premise is that the beacon is the
        # way in -- and the only evidence was a log line naming a holder
        # that does not exist.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "nope", "beacon.pid"))

        self.assertFalse(guard.write_pid(),
                         "a guard in a directory that does not exist was "
                         "taken")
        self.assertIn("beacon.pid", guard.guard_unavailable())
        self.assertFalse(guard.already_running(),
                         "a guard that could not be written reads as held")

    def test_no_pid_file_contents_can_raise_out_of_the_guard(self):
        # `os.kill(pid, 0)` raises `OverflowError` for a pid above
        # `pid_t`, which is **not** an `OSError` -- and `main.py` calls
        # this with no guard of its own, while `raccoon-implant.service`
        # carries `StartLimitBurst=5`: five such starts in five minutes
        # and systemd gives up on the implant for good. The lock does
        # not interpret the file's contents at all now.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        for text in ("", "   ", "abc", "-1", "0", "1", "4294967296",
                     "99999999999999999999", "123\n456", "\x00"):
            with self.subTest(contents=text):
                with open(guard.PID_FILE, "w") as handle:
                    handle.write(text)
                guard._HELD = None
                self.assertIsInstance(guard.already_running(), bool)
                self.assertIsInstance(guard.write_pid(), bool)
                guard.remove_pid()

    def test_a_dead_holder_does_not_keep_the_guard(self):
        # `/run` survives a unit restart where a private `/tmp` did not,
        # so a SIGKILLed holder's file is still there when the unit
        # comes back: a guard that answered "held" on a dead pid would
        # leave the device with no beacon at all.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        with open(guard.PID_FILE, "w") as handle:
            handle.write("999999")

        self.assertFalse(guard.already_running())
        self.assertTrue(guard.write_pid(), "a dead holder kept the guard")
        with open(guard.PID_FILE, "r") as handle:
            self.assertEqual(handle.read().strip(), str(os.getpid()))

    def test_a_live_holder_is_never_stolen_from(self):
        # The direction this has to fail in, and the reason the guard is
        # a kernel lock rather than a pid in a file. Two earlier shapes
        # got it wrong in opposite directions: `O_EXCL` plus a
        # `/proc/<pid>/cmdline` identity check **stole** a live holder's
        # guard when the heuristic misread it, and `O_EXCL` plus
        # "unlink it if the pid is dead" let the loser of a race
        # overwrite the winner. A lock has neither window -- and the
        # reused-pid cost that identity check existed for is gone with
        # it, because there is no stale state to interpret.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        self.take_it_elsewhere(guard)

        self.assertTrue(guard.already_running(),
                        "a live holder's guard reads as free")
        self.assertFalse(guard.write_pid(),
                         "the guard was taken from a live process")

    def test_a_pid_in_the_file_is_not_the_guard(self):
        # What the move to a lock changes, stated once: the file's
        # contents are a note for a person, not the lock. A pid that was
        # reused by anything at all -- which under the previous shape
        # left a unit with no beacon until `/run` was cleared -- means
        # nothing here.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        with open(guard.PID_FILE, "w") as handle:
            handle.write("1")           # alive, and holding no lock

        self.assertFalse(guard.already_running())
        self.assertTrue(guard.write_pid(),
                        "a pid nobody locked kept the guard")

    def test_only_the_holder_drops_the_guard(self):
        # A process that does not hold the lock cannot release it: the
        # kernel settles that, and `remove_pid` deliberately leaves the
        # path alone rather than unlinking a file another process may
        # hold a descriptor on -- which is how the previous shape leaked
        # two winners.
        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        self.take_it_elsewhere(guard)

        guard.remove_pid()
        self.assertTrue(guard.already_running(),
                        "a process that does not hold the guard released it, "
                        "which hands it to a third starter while the holder "
                        "is still running")

    def test_the_guard_main_registers_drops_it_when_stopped(self):
        # Driven, because the source check above can only see that
        # something is registered. `/run` outlives a unit restart where
        # a private `/tmp` did not, so a guard nobody drops is a device
        # with no beacon until the next reboot.
        from software import main as main_mod

        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        self.assertTrue(guard.write_pid())

        self.assertTrue(guard.holds_the_guard())

        main_mod._BeaconGuard().stop()

        self.assertFalse(guard.holds_the_guard(),
                         "the guard outlived the process that took it")
        self.assertFalse(guard.already_running(),
                         "the lock was not released, so no beacon starts "
                         "until this process exits")

    def test_one_component_raising_does_not_keep_the_guard(self):
        # The shutdown loop had no `try`, so one component's `stop()`
        # raising skipped every component after it -- including this
        # one, whose whole purpose is not to outlive the process, and
        # the bridge's MAC and rung 4's identity with it.
        from software import main as main_mod

        root = _scratch.scratch(self, "raccoon-guard-")
        guard = self.guard_at(os.path.join(root, "beacon.pid"))
        self.assertTrue(guard.write_pid())

        class Angry(object):
            def stop(self):
                raise RuntimeError("no")

        stopped = []

        class Quiet(object):
            def stop(self):
                stopped.append(True)

        main_mod._stop_each([("beacon guard", main_mod._BeaconGuard()),
                             ("quiet", Quiet()),
                             ("angry", Angry())])

        self.assertEqual(stopped, [True],
                         "a component after the raising one was skipped")
        self.assertFalse(guard.holds_the_guard(),
                         "the guard outlived a shutdown in which another "
                         "component raised")

    def test_mainpy_takes_the_guard_rather_than_only_reading_it(self):
        # The half a driven test cannot reach without two processes:
        # that `main.py` is wired to the same two calls. `write_pid`
        # before the beacon, `remove_pid` on the way out.
        #
        # **Read from the parsed source.** This searched the file's
        # *text*, and comments are text: `_guard_taken = True  #
        # beacon_standalone.write_pid()` and `pass  #
        # components.append(("beacon guard", ...))` both passed it --
        # which is round 32's Critical restored, two beacons on every
        # shipped install, with a green suite. Measured by mutation.
        # The class two screens down carries the same lesson about the
        # same mistake; this is the third reader in this file to be
        # moved off a text scrape, and comments are not in an AST.
        import ast

        tree = ast.parse((REPO_ROOT / "software/main.py").read_text())
        calls = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            where = node.func
            if (isinstance(where, ast.Attribute)
                    and isinstance(where.value, ast.Name)
                    and where.value.id == "beacon_standalone"):
                calls.append(where.attr)
            elif isinstance(where, ast.Name):
                calls.append(where.id)
        self.assertIn("write_pid", calls,
                      "main.py does not take the guard, which is how two "
                      "beacons ran")
        self.assertIn("remove_pid", calls,
                      "main.py takes the guard and nothing drops it, so it "
                      "outlives the process and no beacon starts until "
                      "`/run` is cleared")
        self.assertIn("_BeaconGuard", calls,
                      "nothing constructs the component that drops it")
        # And the dropper is **registered**, not merely constructed: a
        # `_BeaconGuard()` nobody appends to `components` is never
        # stopped.
        registered = False
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "append"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "components"):
                registered = registered or "_BeaconGuard" in ast.dump(node)
        self.assertTrue(registered,
                        "the guard's dropper is built and never registered")
        # And the answer is **branched on**: a `main.py` that takes the
        # guard and starts a beacon regardless is the defect this is
        # about, so the value `write_pid()` returns has to reach an
        # `if`. Bound to a name first, so the test follows the name.
        taken = [node.targets[0].id for node in ast.walk(tree)
                 if isinstance(node, ast.Assign)
                 and isinstance(node.targets[0], ast.Name)
                 and "write_pid" in ast.dump(node.value)]
        self.assertTrue(taken,
                        "the answer from write_pid() is not kept, so "
                        "nothing can branch on it")
        branched = [node for node in ast.walk(tree)
                    if isinstance(node, ast.If)
                    and any(name in ast.dump(node.test) for name in taken)
                    # And the branch has to be the one the *beacon*
                    # lives in: an `if` that only guards the dropper
                    # leaves a `main.py` which takes the guard, ignores
                    # the answer, and starts a beacon beside the live
                    # one -- measured by mutation, with this assertion
                    # passing.
                    and "id='Beacon'" in ast.dump(node)]
        self.assertTrue(branched,
                        "main.py takes the guard and starts a beacon "
                        "without asking whether it got it")


class TestWhatIsInstalledCanBeRemoved(unittest.TestCase):
    """`install.sh` enables it, so `uninstall.sh` has to remove it.

    Nothing held those two scripts together, and they disagreed about
    the unit this feature added: `raccoon-scout.service` was copied and
    enabled by one and never named by the other. After "complete
    service and persistence removal" it stayed enabled and started at
    every boot -- still capturing on the tapped port and scanning the
    radio while `/opt/raccoon` survived, and a unit failing every 60 s
    for ever once it did not, under its own `SyslogIdentifier`.
    """

    def test_every_unit_install_enables_is_one_uninstall_removes(self):
        install = (REPO_ROOT / "services/install.sh").read_text()
        uninstall = (REPO_ROOT / "services/uninstall.sh").read_text()
        # **The loop's own list, not the file's text.** A comment in
        # that script naming the unit satisfied a whole-file search --
        # prose standing in for a command, which is the shape of mistake
        # this class of test exists to catch, found by mutating the loop
        # and watching the test pass.
        loop = re.search(r"for svc in ([^;]+); do", uninstall)
        self.assertTrue(loop, "uninstall.sh no longer removes units in a "
                              "loop; this test reads that loop")
        removed = set(loop.group(1).split())
        # The units it **enables**, not every one it names:
        # `raccoon-gsocket.service` is printed as a manual step on
        # purpose ("NOT installed here"), and a unit nobody enables does
        # not start at boot.
        enabled = set(re.findall(
            r"systemctl enable (?:--now )?(raccoon-[a-z0-9-]+)\.service",
            install))
        self.assertIn("raccoon-scout", enabled,
                      "this test is about the units install.sh sets up; "
                      "it no longer sets up the scout")
        for unit in sorted(enabled):
            with self.subTest(unit=unit):
                self.assertIn(unit, removed,
                              "install.sh enables %s and uninstall.sh's "
                              "removal loop does not name it, so it "
                              "survives a complete removal and keeps "
                              "starting at every boot" % unit)

    def test_every_pid_path_the_code_writes_is_one_uninstall_removes(self):
        uninstall = (REPO_ROOT / "services/uninstall.sh").read_text()
        from software.c2 import beacon_standalone, sliver

        # The `rm -f` lines, for the reason above -- **every** argument
        # on each, not the first: a reader that took one per line said a
        # path was missing that the script removes, which would have
        # sent whoever read the failure to the wrong file.
        removed = set()
        for line in re.findall(r"rm -f (.+)", uninstall):
            removed.update(line.split())
        paths = [str(beacon_standalone.PID_FILE), str(sliver.PID_FILE)]
        for path in paths:
            with self.subTest(path=path):
                self.assertIn(path, removed,
                              "%s outlives a complete removal" % path)
        # And the radio rung's own client pid file, **from the
        # constant**: this was the literal `/run/raccoon-radio.pid` held
        # against the *text* of `beacon.py`, which a comment mentioning
        # the path satisfies -- the species this file has moved four
        # other readers off.
        self.assertIn(beacon_mod._WAY_OUT_RADIO_PID, removed,
                      "the rung's own client pid file outlives a complete "
                      "removal")
        # **And the state directory**, which the pid paths distracted
        # from: `way_out_radio.route` is the one file in this feature
        # *designed* to outlive its process, so after a complete removal
        # it sat there waiting for the next install's first sweep to
        # replay a route from the last deployment -- and
        # `way_out_borrow.json` can hold a third party's captured
        # password.
        from software.scout import handoff

        patterns = [path for path in removed if "state" in path]
        self.assertTrue(patterns,
                        "nothing of the state directory is removed")
        import fnmatch

        # Every name from a constant, including the two the beacon owns:
        # they were spelled out here, so renaming either left this test
        # passing about a file that no longer exists -- measured by
        # mutation.
        for name in (handoff.BORROW_NAME, handoff.TRAIL_NAME,
                     handoff.STATE_NAME, handoff.DOCUMENT_NAME,
                     handoff.IDENTITY_NAME,
                     beacon_mod._WAY_OUT_RADIO_LEASE_NAME,
                     beacon_mod._WAY_OUT_RADIO_ROUTE_NAME):
            with self.subTest(name=name):
                self.assertTrue(
                    any(fnmatch.fnmatch("/opt/raccoon/state/%s" % name,
                                        pattern) for pattern in patterns),
                    "%s outlives a complete removal: %r" % (name, patterns))



class TestAUnitThatExitsOnPurposeDoesNotRestartForEver(unittest.TestCase):
    """A deliberate `exit 0` under `Restart=always` is a restart loop.

    `beacon_standalone` exits 0 when another process holds the
    duplicate-beacon guard -- and since the implant unit takes that
    guard before this unit's 30-second delay is over, that is what
    happens on every boot of a shipped install. With `Restart=always`
    systemd restarts it anyway: a python start plus a journal
    Started/Stopped pair roughly every 90 seconds for the life of the
    deployment, on a device whose design argues about its forensic
    footprint, and `beacon.log` filling with one sentence until the
    rotation drops everything else.

    `raccoon-scout.service` already carries this ruling and the reason
    with it; this is that ruling applied to the unit the guard change
    made exit on purpose.
    """

    EXITS_ZERO_ON_PURPOSE = {
        "services/raccoon-beacon.service": "software/c2/beacon_standalone.py",
        "services/raccoon-scout.service": "software/scout/scout.py",
    }

    def test_neither_unit_restarts_a_deliberate_exit(self):
        for unit, source in sorted(self.EXITS_ZERO_ON_PURPOSE.items()):
            with self.subTest(unit=unit):
                # **The directives, not the file's text.** These unit
                # files carry comments that quote the setting they
                # replaced, and a whole-file search reads those as the
                # setting -- which is prose standing in for a
                # declaration, the same mistake this suite has now
                # found in three readers.
                declared = [line.strip() for line
                            in (REPO_ROOT / unit).read_text().splitlines()
                            if line.strip().startswith("Restart=")]
                # The premise, from the **parsed** source: a comment
                # mentioning `sys.exit(0)` satisfies a text search,
                # which is the species this file has moved four other
                # readers off.
                import ast

                tree = ast.parse((REPO_ROOT / source).read_text())
                exits = [node for node in ast.walk(tree)
                         if (isinstance(node, ast.Call)
                             and isinstance(node.func, ast.Attribute)
                             and node.func.attr == "exit" and node.args
                             and isinstance(node.args[0], ast.Constant)
                             and node.args[0].value == 0)
                         or (isinstance(node, ast.Return)
                             and isinstance(node.value, ast.Constant)
                             and node.value.value == 0)]
                self.assertTrue(
                    exits,
                    "%s no longer exits 0 on purpose, so this test is "
                    "about the wrong unit" % source)
                self.assertEqual(declared, ["Restart=on-failure"],
                                 "%s runs a program that exits 0 on purpose "
                                 "and declares %r, which is a restart loop "
                                 "for the life of the deployment"
                                 % (unit, declared))


class TestEveryUnitCanFindTheToolsItsCodeRuns(unittest.TestCase):
    """A unit's `PATH` against the binaries the code it starts invokes.

    Nothing in this repository held those two together, and they
    disagreed: Debian puts `ip`, `iw`, `bridge`, `dhclient`, `ebtables`,
    `arptables` and `sysctl` in `/usr/sbin` and nowhere else -- measured
    on the base image this ships on -- while the three units that run
    this feature declared
    `PATH=/opt/raccoon/venv/bin:/usr/local/bin:/usr/bin:/bin`.

    Every one of those calls is a `FileNotFoundError`, and each reader
    folds it into an **empty answer**: the scout published no SSID for
    the life of the deployment, so the radio rung -- the one the design
    calls the only thing left after rung 4 burns the port -- declined
    every cycle with "the scout has seen no open SSID to associate
    with"; and `bridge fdb show` failing took the scout's "frames from
    the host behind the tap" anchor with it, which is the narrowing
    `docs/WAY_OUT.md` rests its forged-evidence argument on. The only
    trace was a `logger.debug` under a unit that logs at INFO.

    So the agreement is a test. The commands are collected from the
    source rather than listed here, because a list is the thing that
    goes stale.
    """

    UNITS = {
        "services/raccoon-scout.service": ("software/scout/scout.py",),
        "services/raccoon-beacon.service": ("software/c2/beacon.py",),
        # **The implant unit runs a Beacon too**, which this table left
        # out: it starts `main.py`, and `main.py` runs the embedded
        # fallback beacon -- the whole radio rung, `ip`, `iw`,
        # `dhclient`. The check passed only because both units happen to
        # declare the same PATH, which is the shape of a test that
        # cannot fail.
        "services/raccoon-implant.service": ("software/nac_bypass.py",
                                             "software/sniffer/bridge_tap.py",
                                             "software/c2/beacon.py"),
    }
    # Where the base image keeps each of them, measured with `command -v`
    # on `debian:bookworm-slim`: all eight are in `/usr/sbin`, and seven
    # of them are **only** there -- a PATH of `.../usr/bin:/bin` finds
    # none of those seven. `ip` is the exception, and this comment has
    # been wrong about it twice: measured, `/usr/bin/ip` is the
    # **binary** and `/usr/sbin/ip` is the symlink to it, so `ip` alone
    # would have been found on the PATH the units used to declare. It
    # stays in the list because it is reached as a `/usr/sbin` tool and
    # an image without that compat link is the ordinary case; it is
    # simply not what makes this check bite.
    # `tcpdump` is `/usr/bin/tcpdump` and is deliberately **not** in
    # this list: it would pass on either PATH and would make the check
    # look wider than it is.
    SBIN = ("ip", "iw", "bridge", "dhclient", "ebtables", "arptables",
            "iptables", "sysctl")

    def commands(self, source: str):
        """Every bare `argv[0]` this file hands to a subprocess.

        Read from the **parsed** source and not from its text, because a
        text scrape counts a tool named in a comment: the self-check
        below ("this unit runs none of them") would then be satisfied by
        prose, which is the shape of mistake this whole class is about.

        And only from a **call's arguments**, which is the one place an
        argv can be: a bare string constant anywhere counted a
        docstring's first word, so a paragraph opening with "ip" or
        "sysctl" -- and several of these do -- satisfied the check
        exactly as a comment did. The same mistake one layer in.
        """
        return self.argv_heads((REPO_ROOT / source).read_text())

    def argv_heads(self, text: str):
        """The `argv[0]`s in `text`, so this reader can be tested itself."""
        import ast

        tree = ast.parse(text)
        found = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for argument in list(node.args) + [
                    keyword.value for keyword in node.keywords]:
                first = argument
                if isinstance(argument, (ast.List, ast.Tuple)):
                    first = argument.elts[0] if argument.elts else None
                elif isinstance(argument, ast.JoinedStr):
                    first = argument.values[0] if argument.values else None
                elif isinstance(argument, ast.BinOp):
                    # `"ip %sroute replace %s" % (...)`, which
                    # `nac_bypass.stop()` uses and this reader could not
                    # see -- so the audit was narrower than the thing it
                    # audits. The left operand of the leftmost `%`/`+`.
                    while isinstance(argument, ast.BinOp):
                        argument = argument.left
                    first = argument
                if (isinstance(first, ast.Constant)
                        and isinstance(first.value, str)
                        and first.value.strip()):
                    name = first.value.split()[0]
                    if name in self.SBIN:
                        found.add(name)
        return found

    def test_the_reader_counts_a_command_and_not_a_mention_of_one(self):
        # The check it feeds says "this unit runs none of them" for a
        # unit with an empty set, so anything that puts a tool's name in
        # that set by accident makes the check pass by accident. A text
        # scrape counted a comment; the first parsed version counted a
        # bare string constant, which is what a docstring is -- and
        # several docstrings in these files open with "ip" or "sysctl".
        self.assertEqual(
            self.argv_heads('x = subprocess.run(["ip", "addr"])'), {"ip"})
        self.assertEqual(
            self.argv_heads('self._run(f"sysctl -w {name}={value}")'),
            {"sysctl"})
        self.assertEqual(
            self.argv_heads('_run_quiet("ebtables -t nat -F")'),
            {"ebtables"})
        self.assertEqual(
            self.argv_heads('_run("ip %sroute replace %s" % (v, spec))'),
            {"ip"})
        self.assertEqual(
            self.argv_heads('self._run("dhclient -r " + iface)'),
            {"dhclient"})
        for ignored in ('def f():\n    """ip route is read here."""\n',
                        '# bridge fdb show is run below\nx = 1\n',
                        'NOTE = "iw dev wlan0 scan"\n',
                        'x = ["not-a-tool", "ip"]\n'):
            with self.subTest(ignored=ignored):
                self.assertEqual(self.argv_heads(ignored), set(),
                                 "prose counted as a command: %r" % ignored)

    def test_each_unit_declares_a_path_that_finds_them(self):
        for unit, sources in self.UNITS.items():
            declared = [line for line
                        in (REPO_ROOT / unit).read_text().splitlines()
                        if line.startswith('Environment="PATH=')]
            self.assertEqual(len(declared), 1, unit)
            path = declared[0].split("=", 2)[2].rstrip('"').split(":")
            needed = set()
            for source in sources:
                needed |= self.commands(source)
            self.assertTrue(needed,
                            "%s runs none of the tools this test is about, "
                            "so it is no longer checking anything" % unit)
            with self.subTest(unit=unit, commands=sorted(needed)):
                self.assertIn(
                    "/usr/sbin", path,
                    "%s runs %s, which Debian keeps in /usr/sbin, and its "
                    "PATH is %r -- every one of those calls is a "
                    "FileNotFoundError that this code reads as an empty "
                    "answer" % (unit, ", ".join(sorted(needed)), path))


if __name__ == "__main__":
    unittest.main()
