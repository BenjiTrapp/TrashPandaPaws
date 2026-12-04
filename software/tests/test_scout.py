#!/usr/bin/env python3
"""The scout: the process that watches the tapped port and publishes.

It runs on the Pi from the same venv as `software/main.py`, under
`services/raccoon-scout.service`, and it is the dependency-heavy half of
this work: scapy to capture, PyYAML to read the config, and in its model
stage one HTTP call to loopback. `beacon.py` is served to a target as
source text and may import only the standard library, so none of that can
live there -- which is the whole reason this process exists.

Two properties shape every test below.

**Quiet on a healthy implant.** It publishes nothing, captures nothing and
scans nothing until the beacon's state file says a stuck window is open.
A second promiscuous reader on a 13 W device that is already bridging and
capturing is a cost, so it is paid only while there is something to pay
it for.

**Nothing it is asked to do may raise.** It runs unattended on a device
nobody can reach; a publish that threw on a full disk would end the one
process that could have explained the rescue afterwards.

The trail is not the scout's: the beacon records each attempt into the
one file it writes *and* appends the trail line in the same call, because
it is the only process that knows an attempt happened. This file used to
hold the scout's copy of it; the comment where those tests were says why
they moved, and `test_way_out_trail.py` holds them now.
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

from scapy.all import IP, TCP, Ether, Raw

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.scout import handoff
from software.scout.scout import Scout
from software.tests import way_out_scratch as _scratch


def _config(**overrides):
    config = {
        "network": {"upstream_iface": "eth0", "downstream_iface": "eth1",
                    "bridge_name": "br0"},
        "nac_bypass": {"enabled": False},
        "c2": {"way_out": {"enabled": True, "state_dir": ""}},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(config.get(key), dict):
            config[key].update(value)
        else:
            config[key] = value
    return config


class ScoutCase(unittest.TestCase):
    def setUp(self):
        self.root = _scratch.scratch(self, "raccoon-scout-")

    def scout(self, config=None, ssids=None, **overrides):
        config = config or _config(**overrides)
        config["c2"]["way_out"]["state_dir"] = self.root
        scout = Scout(config, self.root)
        self.addCleanup(scout.stop)
        if ssids is not None:
            patcher = mock.patch.object(scout, "_scan_ssids",
                                        lambda: list(ssids))
            patcher.start()
            self.addCleanup(patcher.stop)
        else:
            patcher = mock.patch.object(scout, "_scan_ssids", lambda: [])
            patcher.start()
            self.addCleanup(patcher.stop)
        return scout

    def stuck(self, stuck_cycles=2, opened=None):
        """Write the beacon's state file, as the beacon writes it.

        **As the beacon writes it now**, which is the point of this
        helper: it carried an `attempts` list the beacon dropped and no
        `touched`, `spent` or `budget`, so every test built on it was
        exercising `wanted()`'s upgrade-compatibility branch instead of
        the production one. `touched` is what tells this process the
        beacon is still writing.

        `opened` is carried from whatever is already there, which is what
        `Beacon._way_out_publish_state` does: one window, one stamp, so the
        scout can tell a second publish of the same window from a new one.
        """
        existing = handoff.read_state(self.root) or {}
        handoff.write_private_json(handoff.state_path(self.root), {
            "version": handoff.STATE_VERSION,
            "opened": opened or existing.get("opened") or time.time(),
            "touched": time.time(),
            "stuck_cycles": stuck_cycles,
            "hours_dark": stuck_cycles / 12.0,
            "evidence": {"legs": {"https": "timed_out"}, "flags": []},
            "spent": 0,
            "budget": 3,
        })

    def eapol(self):
        return (Ether(src="aa:bb:cc:dd:ee:ff", dst="01:80:c2:00:00:03",
                      type=0x888E) / Raw(b"\x01\x01\x00\x00"))


class TestItIsQuietUntilTheBeaconIsStuck(ScoutCase):
    def test_with_no_state_file_it_publishes_nothing(self):
        scout = self.scout()
        self.assertIsNone(scout.publish_once())
        self.assertEqual(os.listdir(self.root), [])

    def test_with_a_state_file_of_another_version_it_publishes_nothing(self):
        handoff.write_private_json(handoff.state_path(self.root),
                                   {"version": handoff.STATE_VERSION + 1})
        self.assertIsNone(self.scout().publish_once())
        self.assertIsNone(handoff.read_document(self.root))

    def test_it_captures_nothing_while_the_beacon_is_healthy(self):
        # The capture is the cost on a 13 W device that is already
        # bridging. `wanted` is what the loop asks before it sniffs.
        scout = self.scout()
        self.assertFalse(scout.wanted())
        self.stuck()
        self.assertTrue(scout.wanted())

    def test_it_scans_the_radio_only_while_the_beacon_is_stuck(self):
        scanned = []
        scout = self.scout()
        with mock.patch.object(scout, "_scan_ssids",
                               lambda: scanned.append(1) or []):
            self.assertIsNone(scout.publish_once())
            self.assertEqual(scanned, [])
            self.stuck()
            self.assertIsNotNone(scout.publish_once())
            self.assertEqual(len(scanned), 1)


class TestWhatItPublishes(ScoutCase):
    def test_the_document_carries_the_beacons_evidence_and_the_taps(self):
        scout = self.scout(ssids=[{"ssid": "GuestWifi", "open": True}])
        scout.observe(self.eapol())
        self.stuck()
        published = scout.publish_once()

        self.assertEqual(published["version"], handoff.DOCUMENT_VERSION)
        # The beacon's own evidence, copied through unchanged: the
        # recommendation is matched against it, so a scout that rewrote it
        # would make every recommendation look stale.
        self.assertEqual(published["evidence"],
                         {"legs": {"https": "timed_out"}, "flags": []})
        self.assertEqual(published["tap"]["flags"], ["dot1x_seen"])
        self.assertEqual(published["tap"]["ssids"],
                         [{"ssid": "GuestWifi", "open": True}])
        self.assertEqual(handoff.read_document(self.root), published)

    def test_the_document_is_timestamped_so_the_beacon_can_ignore_it(self):
        self.stuck()
        before = time.time()
        published = self.scout().publish_once()
        self.assertGreaterEqual(published["published"], before)
        self.assertLessEqual(published["published"], time.time())

    def test_it_says_whether_the_identity_rung_is_already_spent(self):
        self.stuck()
        self.assertFalse(self.scout().publish_once()["identity_pre_spent"])
        self.stuck()
        self.assertTrue(
            self.scout(nac_bypass={"enabled": True})
            .publish_once()["identity_pre_spent"])

    def test_an_identity_request_that_was_taken_also_counts_as_spent(self):
        self.stuck()
        handoff.write_private_json(handoff.identity_path(self.root), {
            "version": handoff.STATE_VERSION, "requested": time.time(),
            "taken": time.time(), "detail": "nac_bypass was started"})
        self.assertTrue(self.scout().publish_once()["identity_pre_spent"])

    def test_it_recommends_nothing_while_the_model_is_off(self):
        self.stuck()
        self.assertIsNone(self.scout().publish_once()["recommendation"])

    def test_a_validated_answer_becomes_the_documents_recommendation(self):
        # The one place stage 4 reaches the handoff. The beacon still
        # prices it: a recommendation is a proposal, and `_way_out_allows`
        # is what decides whether the rung may be taken.
        self.stuck()
        config = _config()
        config["c2"]["way_out"]["model"] = {
            "enabled": True, "endpoint": "http://127.0.0.1:11434",
            "name": "qwen2.5:0.5b", "timeout_seconds": 5}
        scout = self.scout(config=config, ssids=[])
        asked = {}

        def ask(model, state, tap):
            asked["model"] = model
            asked["tap"] = tap
            return {"verb": "gsocket", "chose": "model", "argument": "",
                    "p_success": 0.6, "why": "nothing answered"}

        with mock.patch("software.scout.model.ask", ask):
            published = scout.publish_once()

        self.assertEqual(published["recommendation"]["verb"], "gsocket")
        self.assertEqual(published["recommendation"]["chose"], "model")
        self.assertEqual(asked["model"]["name"], "qwen2.5:0.5b")
        # The same reading the beacon is handed, scan included, and not a
        # second one taken a moment later.
        self.assertEqual(asked["tap"], published["tap"])


class TestAKilledPublishLeavesNothingBehind(ScoutCase):
    def test_a_half_written_file_goes_with_the_one_it_was_becoming(self):
        # `write_private_json` writes to `.<name>.XXXXXX` beside the
        # target and renames, and it unlinks its own scratch on any
        # exception -- but **not** on a `SIGKILL` or a power cut between
        # the two, which is the ordinary way a drop box stops. So a
        # killed publish left a file holding the whole borrow file,
        # third party's proxy password and all, under a name nothing
        # here removed and a name the operator page's recovery list does
        # not give. A device built to look like an IP phone, with a
        # dotted file in its state directory for the next investigator.
        secret = {"credentials": [{"kind": "proxy-basic", "user": "alice",
                                   "secret": "s3cret"}]}
        handoff.write_borrow(self.root, secret)
        target = handoff.borrow_path(self.root)
        name = os.path.basename(target)

        # What a kill between `mkstemp` and `os.replace` leaves: the
        # writer's own prefix, its own mode, its own contents.
        for suffix in ("ab12cd", "zz9"):
            scratch = os.path.join(self.root, ".%s.%s" % (name, suffix))
            with open(scratch, "w") as handle:
                json.dump(secret, handle)
            os.chmod(scratch, 0o600)

        # And a file of somebody else's that merely sits in the same
        # directory, which this must not touch.
        theirs = os.path.join(self.root, "operator-notes.txt")
        with open(theirs, "w") as handle:
            handle.write("not ours\n")

        handoff.remove(target)

        left = sorted(entry for entry in os.listdir(self.root)
                      if entry.startswith("." + name))
        self.assertEqual(left, [],
                         "a half-written copy of the file that carries a "
                         "third party's password was left on the disk: %r"
                         % (left,))
        self.assertFalse(os.path.exists(target))
        self.assertTrue(os.path.exists(theirs),
                        "the sweep took a file that is not this writer's")

    def test_the_beacons_own_remover_sweeps_its_scratch_too(self):
        # `handoff.remove` was given the sweep and this sibling was not:
        # `Beacon._way_out_remove` is a bare `os.unlink`, so a killed
        # write left `.way_out_radio.route.XXXXXX` -- a record of what
        # the radio rung put in an operator's policy table -- on the
        # disk of a device built to look like an IP phone, under a name
        # nothing removed.
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy

        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "none"}, "https": {"enabled": False},
            "dns": {"enabled": False, "domain": "", "resolver": "1.1.1.1"},
            "way_out": read_way_out_policy({"enabled": True,
                                            "state_dir": self.root})}})
        beacon._way_out_write("way_out_radio.route",
                              {"version": 2, "installed": "x",
                               "displaced": ""})
        for suffix in ("ab12cd", "zz9"):
            with open(os.path.join(self.root,
                                   ".way_out_radio.route.%s" % suffix),
                      "w") as handle:
                handle.write('{"installed": "default via 10.0.0.1 dev wlan0"}')
        theirs = os.path.join(self.root, "notes.txt")
        with open(theirs, "w") as handle:
            handle.write("not ours\n")

        beacon._way_out_remove("way_out_radio.route")

        left = sorted(entry for entry in os.listdir(self.root)
                      if entry.startswith(".way_out_radio.route"))
        self.assertEqual(left, [],
                         "a half-written record of what this rung put in an "
                         "operator's table was left behind: %r" % (left,))
        self.assertTrue(os.path.exists(theirs),
                        "the sweep took a file that is not this writer's")

    def test_a_state_directory_that_cannot_be_listed_raises_nothing(self):
        # `handoff.remove`'s contract is that it raises nothing, and it
        # is reached from all three places a window can end -- including
        # one inside the publishing loop, which has no guard of its own
        # for this.
        missing = os.path.join(self.root, "gone", "way_out_borrow.json")
        handoff.remove(missing)     # no directory at all

        handoff.write_borrow(self.root, {"credentials": []})
        os.chmod(self.root, 0o500)
        self.addCleanup(os.chmod, self.root, 0o700)
        handoff.remove(handoff.borrow_path(self.root))


class TestTheCredentialsStayOutOfTheDocument(ScoutCase):
    AUTH = ("Proxy-Authorization: Basic Y29ycFxhbGljZTpzM2NyZXQ=")

    def connect(self, auth=True):
        """A CONNECT through the host's proxy, carrying a Basic credential."""
        head = "CONNECT a:443 HTTP/1.1\r\nHost: proxy.lan:3128\r\n"
        if auth:
            head += self.AUTH + "\r\n"
        return (Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
                / IP(src="10.0.0.50", dst="10.0.0.1")
                / TCP(sport=44444, dport=3128) / Raw((head + "\r\n").encode()))

    def refused(self):
        """The 407 that makes the credential on the next CONNECT real."""
        head = ("HTTP/1.1 407 Proxy Authentication Required\r\n"
                "Proxy-Authenticate: Basic realm=\"corp\"\r\n\r\n")
        return (Ether(src="11:22:33:44:55:66", dst="aa:bb:cc:dd:ee:ff")
                / IP(src="10.0.0.1", dst="10.0.0.50")
                / TCP(sport=3128, dport=44444) / Raw(head.encode()))

    def borrowable(self, scout):
        """The whole sequence a borrowable credential needs on the wire."""
        scout.observe(self.connect(auth=False))
        scout.observe(self.refused())
        scout.observe(self.connect())

    def test_they_go_to_a_file_of_their_own_and_not_to_the_handoff(self):
        scout = self.scout()
        self.borrowable(scout)
        self.stuck()
        published = scout.publish_once()

        self.assertNotIn("s3cret", json.dumps(published))
        self.assertEqual(published["tap"]["credentials"], 1)
        borrow = handoff.read_borrow(self.root)
        self.assertEqual(borrow["credentials"][0]["secret"], "s3cret")

    def test_that_file_is_private(self):
        scout = self.scout()
        self.borrowable(scout)
        self.stuck()
        scout.publish_once()
        self.assertEqual(
            os.stat(handoff.borrow_path(self.root)).st_mode & 0o777, 0o600)

    def test_it_is_removed_when_the_window_closes(self):
        # The one file in this handoff that carries a **secret** -- a third
        # party's proxy password, captured off the wire -- and it used to
        # outlive the outage it was captured for: the beacon removes its
        # own window when a leg delivers, the scout stops publishing
        # because there is no window, and so the last borrow file stayed
        # on the disk of a device built to look like an IP phone until
        # somebody reimaged it. The page's "the trail holds no password"
        # is true precisely because this file does, so this file does not
        # get to be the one that is left behind.
        scout = self.scout()
        self.borrowable(scout)
        self.stuck()
        scout.publish_once()
        self.assertTrue(os.path.exists(handoff.borrow_path(self.root)))

        handoff.remove(handoff.state_path(self.root))     # a leg delivered
        with mock.patch.object(scout, "_sleep",
                               lambda seconds: scout.stop()):
            scout.run(interval=300.0)

        self.assertFalse(os.path.exists(handoff.borrow_path(self.root)),
                         "a captured password is still on the disk after the "
                         "outage it was captured for ended")

    def test_the_document_goes_with_it_when_the_window_closes(self):
        # The one handoff file nothing ever removed. It names the host's
        # MAC and IP, the host's proxies and resolvers, its TLS
        # destinations and the SSIDs in range -- so it stayed on the disk
        # of a device built to look like an IP phone after the outage it
        # described had ended. The beacon removes its own window file; the
        # scout owns this one and the borrow file.
        scout = self.scout()
        self.borrowable(scout)
        self.stuck()
        scout.publish_once()
        self.assertTrue(os.path.exists(handoff.document_path(self.root)))

        handoff.remove(handoff.state_path(self.root))     # a leg delivered
        with mock.patch.object(scout, "_sleep",
                               lambda seconds: scout.stop()):
            scout.run(interval=300.0)

        self.assertFalse(os.path.exists(handoff.document_path(self.root)),
                         "the tap's whole reading of the host is still on "
                         "the disk after the outage ended")
        self.assertFalse(os.path.exists(handoff.borrow_path(self.root)))

    def test_the_next_window_starts_from_no_captured_secret(self):
        # The same property from the beacon's side: a borrow verb on the
        # next outage must not find the last outage's credential, because
        # the evidence behind it is spent -- the scout drops its
        # `Evidence` at the same moment and for the same reason.
        scout = self.scout()
        self.borrowable(scout)
        self.stuck()
        scout.publish_once()

        handoff.remove(handoff.state_path(self.root))
        with mock.patch.object(scout, "_sleep",
                               lambda seconds: scout.stop()):
            scout.run(interval=300.0)
        self.assertIsNone(handoff.read_borrow(self.root))

        scout._running = True
        self.stuck(opened=time.time())
        scout.publish_once()
        self.assertEqual(handoff.read_borrow(self.root)["credentials"], [])

    def test_a_window_that_turned_over_between_polls_starts_again(self):
        # The hole the test above left, and it is the common case rather
        # than the exotic one: this process publishes every
        # `document_max_age_seconds / 2` and the beacon's outages turn
        # over on its own cycle, so a leg delivering and the next one
        # failing inside one of those sleeps is a window the scout never
        # saw *end*. It then republished the previous outage's captured
        # credential into the new window with a fresh `written` stamp,
        # which is newer than the new window's `opened` -- so the beacon's
        # own guard against exactly this passed it.
        scout = self.scout()
        self.borrowable(scout)
        self.stuck(opened=time.time() - 1200)
        scout.publish_once()
        self.assertEqual(len(handoff.read_borrow(self.root)["credentials"]),
                         1)
        self.assertEqual(handoff.read_document(self.root)["tap"]["proxies"],
                         ["10.0.0.1:3128"])

        # No poll in between: the window is simply a different one now.
        self.stuck(opened=time.time())
        document = scout.publish_once()

        self.assertEqual(handoff.read_borrow(self.root)["credentials"], [],
                         "the previous outage's captured password was "
                         "republished into this window")
        self.assertIsNone(handoff.read_borrow(self.root)["portal"])
        self.assertEqual(document["tap"]["proxies"], [])
        self.assertEqual(document["tap"]["credentials"], 0)
        self.assertIsNone(document["tap"]["host_mac"])

    def test_the_same_window_published_twice_keeps_its_evidence(self):
        # The other half, and the reason this is keyed on `opened` rather
        # than on "the state file changed": the beacon rewrites that file
        # every cycle of an outage the design's worst case puts at a week,
        # and evidence that reset on every publish would leave every rung
        # with nothing to act on.
        scout = self.scout()
        self.borrowable(scout)
        self.stuck(opened=time.time() - 1200)
        scout.publish_once()

        self.stuck(stuck_cycles=6)
        document = scout.publish_once()

        self.assertEqual(document["tap"]["credentials"], 1)
        self.assertEqual(len(handoff.read_borrow(self.root)["credentials"]),
                         1)

    def test_a_window_with_no_opened_stamp_is_not_read_as_a_new_one(self):
        # A beacon older than the field. Reading an upgrade as a new
        # window on every poll would throw the evidence away on every
        # poll, which is the one thing worse than keeping it too long.
        scout = self.scout()
        self.borrowable(scout)
        handoff.write_private_json(handoff.state_path(self.root), {
            "version": handoff.STATE_VERSION, "touched": time.time(),
            "stuck_cycles": 2, "evidence": {}})
        scout.publish_once()
        document = scout.publish_once()
        self.assertEqual(document["tap"]["credentials"], 1)

    def test_a_stamp_that_disappears_mid_window_is_not_a_new_window(self):
        # The sharper half: the beacon was replaced by one that does not
        # write `opened` while a window was open -- a downgrade, or a
        # half-finished install. "No stamp" is not a *different* stamp,
        # and treating it as one would spend this window's evidence on
        # somebody else's packaging mistake.
        scout = self.scout()
        self.stuck(opened=time.time() - 600)
        scout.publish_once()
        self.borrowable(scout)

        handoff.write_private_json(handoff.state_path(self.root), {
            "version": handoff.STATE_VERSION, "touched": time.time(),
            "stuck_cycles": 4, "evidence": {}})
        document = scout.publish_once()

        self.assertEqual(document["tap"]["credentials"], 1)
        self.assertEqual(len(handoff.read_borrow(self.root)["credentials"]),
                         1)


# The trail used to be here, and it is not the scout's any more. It copied
# new attempts out of the beacon's window file on this process's own
# publishing clock, which lost every attempt made in the last interval of a
# window -- a leg delivering removes that file, and on a recovered implant
# the lost line is the attempt that worked -- and duplicated what it had
# already copied whenever this unit restarted. `test_way_out_trail.py` holds
# it where it lives now: `Beacon._way_out_record_attempt`.


class TestNothingItIsAskedToDoMayRaise(ScoutCase):
    def test_an_unwritable_state_directory_costs_one_warning(self):
        config = _config()
        config["c2"]["way_out"]["state_dir"] = "/proc/no-such-place"
        scout = Scout(config, "/proc/no-such-place")
        self.addCleanup(scout.stop)
        with mock.patch.object(scout, "_scan_ssids", lambda: []):
            self.assertIsNone(scout.publish_once())
            self.assertFalse(scout.wanted())

    def test_a_scan_that_fails_leaves_an_empty_list(self):
        scout = self.scout()
        self.stuck()
        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (1, "no such device")):
            self.assertEqual(scout.publish_once()["tap"]["ssids"], [])

    def test_a_failed_scan_is_not_read_even_when_it_printed_something(self):
        # `iw` can print part of a scan and still exit non-zero -- a radio
        # that went down mid-scan. Half a scan read as a whole one would
        # offer rung 3 an SSID that may not be there, which is an attempt
        # spent on nothing.
        half = "BSS 00:11:22:33:44:55(on wlan0)\n\tSSID: GuestWifi\n" \
               "\tcapability: ESS (0x0401)\ncommand failed: Network is down\n"
        scout = self.scout(ssids=None)
        self.stuck()
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run", lambda *a, **k: (240, half)), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            self.assertEqual(scout.publish_once()["tap"]["ssids"], [])

    def test_a_packet_that_cannot_be_read_is_ignored(self):
        scout = self.scout()
        for packet in (None, object(), b"", Ether()):
            scout.observe(packet)
        self.stuck()
        self.assertEqual(scout.publish_once()["tap"]["flags"], [])

    def test_a_config_that_is_not_what_it_should_be_costs_one_warning(self):
        # `raccoon-scout.service` is `Restart=on-failure` with
        # `StartLimitIntervalSec=0`, which that unit chose deliberately,
        # so a crash loop is not systemd giving up -- it is a scout that
        # restarts every 60 s for the life of the deployment, collecting
        # nothing in between and logging once a minute on a device whose
        # detection signature its own page spends a paragraph on. A
        # review found three raises reachable from a single config typo:
        # `(x or {}).get(...)` guards None and [] and not a scalar.
        for config in ({"nac_bypass": "enabled"},
                       {"network": "br0"},
                       {"c2": "way_out"},
                       {"nac_bypass": 17, "network": []}):
            with self.subTest(config=config):
                broken = _config()
                broken.update(config)
                broken.setdefault("c2", {})
                if isinstance(broken["c2"], dict):
                    broken["c2"]["way_out"] = {"enabled": True,
                                               "state_dir": self.root}
                scout = Scout(broken, self.root)
                self.addCleanup(scout.stop)
                with mock.patch.object(scout, "_scan_ssids", lambda: []):
                    self.stuck()
                    scout.publish_once()       # raises nothing

    def test_a_state_file_whose_fields_are_the_wrong_shape_is_survived(self):
        scout = self.scout()
        for evidence in ("legs", 17, {"legs": []}, {"legs": "https"},
                         {"flags": "dot1x_seen"}):
            with self.subTest(evidence=evidence):
                handoff.write_private_json(handoff.state_path(self.root), {
                    "version": handoff.STATE_VERSION, "opened": time.time(),
                    "stuck_cycles": 2, "hours_dark": 0.2,
                    "evidence": evidence, "attempts": "not a list"})
                scout.publish_once()           # raises nothing

    def test_anything_that_raises_in_a_publish_costs_only_that_round(self):
        # The outer guard, which the config and state guards inside it
        # should make unreachable -- and "should" is why it is here: this
        # process is the only thing that could explain the rescue
        # afterwards, and its unit stops retrying after five failures.
        scout = self.scout()
        self.stuck()
        with mock.patch.object(handoff, "write_document",
                               side_effect=RuntimeError("something new")):
            self.assertIsNone(scout.publish_once())
        # And the next round is unaffected.
        self.assertIsNotNone(scout.publish_once())

    def test_the_implants_own_traffic_is_not_read_as_the_hosts(self):
        # The scout sniffs `br0`, which carries the beacon's own queries
        # and its own TLS. Read from sysfs at construction, so the
        # document and the model's prompt cannot describe the implant to
        # itself.
        sysfs = tempfile.mkdtemp(prefix="raccoon-sysfs-")
        self.addCleanup(shutil.rmtree, sysfs, ignore_errors=True)
        os.makedirs(os.path.join(sysfs, "br0"))
        with open(os.path.join(sysfs, "br0", "address"), "w") as handle:
            handle.write("AA:BB:CC:DD:EE:FF\n")

        from software.scout import scout as scout_mod
        with mock.patch.object(scout_mod, "_SYSFS_NET", sysfs):
            scout = self.scout()
        self.assertEqual(scout.evidence.own_mac, "aa:bb:cc:dd:ee:ff")

        head = b"CONNECT a:443 HTTP/1.1\r\nHost: proxy.lan:3128\r\n\r\n"
        scout.observe(Ether(src="aa:bb:cc:dd:ee:ff",
                            dst="11:22:33:44:55:66")
                      / IP(src="10.0.0.50", dst="10.0.0.1")
                      / TCP(sport=44444, dport=3128) / Raw(head))
        self.stuck()
        self.assertIsNone(scout.publish_once()["tap"]["host_mac"])


class TestARungFourBridgeDoesNotBlindTheScout(ScoutCase):
    """`nac_bypass` writes the host's MAC onto the bridge. That is rung 4.

    And `Evidence` drops every frame whose source is this implant's own
    address -- read, until a review measured it, from the bridge. So the
    two collided and the scout went blind: no flags, no resolvers, no
    proxies, no credentials, and a document telling the operator the host
    has none of them. Two configurations reach it and neither is a
    corner: `nac_bypass.enabled: true` with the way out on, which the
    design names by itself, and any build after rung 4 has fired, which
    round 9 ruled must leave rung 3 working -- rung 2 silently could not.
    """

    FDB = "aa:bb:cc:dd:ee:ff dev eth1 master br0\n"
    HEAD = (b"CONNECT corp.example:443 HTTP/1.1\r\n"
            b"Host: proxy.lan:3128\r\n"
            b"Proxy-Authorization: Basic Y29ycFxhbGljZTpzM2NyZXQ=\r\n\r\n")

    def sysfs(self, bridge_mac, upstream_mac="de:ad:be:ef:00:01",
              downstream_mac="de:ad:be:ef:00:02"):
        """The three addresses a bridged device has.

        All three, because "the bridge is wearing an address that is
        neither port's" is the question `_taken_identity` asks -- the
        kernel will not learn the host's MAC on the port once the bridge
        wears it, so the forwarding table cannot answer.
        """
        root = tempfile.mkdtemp(prefix="raccoon-sysfs-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for iface, mac in (("br0", bridge_mac), ("eth0", upstream_mac),
                           ("eth1", downstream_mac)):
            os.makedirs(os.path.join(root, iface))
            with open(os.path.join(root, iface, "address"), "w") as handle:
                handle.write(mac + "\n")
        return root

    def built(self, bridge_mac, sysfs=None):
        """A scout whose sysfs and bridge table stay patched afterwards.

        Afterwards matters: `_forget` re-reads both facts, and it runs on
        the first poll of a healthy scout as well as at every window
        turn.
        """
        from software.scout import scout as scout_mod
        for patcher in (
                mock.patch.object(scout_mod, "_SYSFS_NET",
                                  sysfs or self.sysfs(bridge_mac)),
                mock.patch.object(scout_mod.Scout, "_run",
                                  lambda *a, **k: (0, self.FDB))):
            patcher.start()
            self.addCleanup(patcher.stop)
        return self.scout()

    def seen(self, scout):
        """One `CONNECT` from the host, as the tap would see it."""
        scout.observe(Ether(src="aa:bb:cc:dd:ee:ff",
                            dst="11:22:33:44:55:66")
                      / IP(src="10.0.0.9", dst="10.0.0.1")
                      / TCP(sport=44444, dport=3128) / Raw(self.HEAD))
        self.stuck()
        return scout.publish_once()

    def test_the_bridges_own_address_is_still_the_implants_own(self):
        scout = self.built("de:ad:be:ef:00:01")
        self.assertEqual(scout.evidence.own_mac, "de:ad:be:ef:00:01")
        document = self.seen(scout)
        self.assertEqual(document["tap"]["host_mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(document["tap"]["proxies"], ["10.0.0.1:3128"])

    def test_a_bridge_wearing_the_hosts_address_reads_the_upstream_nic(self):
        scout = self.built("aa:bb:cc:dd:ee:ff")
        self.assertEqual(
            scout.evidence.own_mac, "de:ad:be:ef:00:01",
            "the scout took the host's address for its own, so every frame "
            "from the host is dropped as this implant's")

        document = self.seen(scout)
        self.assertEqual(document["tap"]["host_mac"], "aa:bb:cc:dd:ee:ff",
                         "the host's own frames were read as this "
                         "implant's, so the tap is empty")
        self.assertEqual(document["tap"]["proxies"], ["10.0.0.1:3128"])

    def test_the_same_holds_after_a_window_turns(self):
        scout = self.built("aa:bb:cc:dd:ee:ff")
        scout._forget()
        self.assertEqual(scout.evidence.own_mac, "de:ad:be:ef:00:01")
        self.assertEqual(set(scout.evidence.host_macs),
                         {"aa:bb:cc:dd:ee:ff"})

    def test_an_unreadable_port_leaves_the_bridges_own_address(self):
        # "Neither port's" needs both ports, so an unreadable one answers
        # "not taken" -- which is the reading this had before the
        # question was asked at all, and the conservative one: it costs
        # the scout the host's frames while rung 4 is active, where the
        # other direction would publish the implant's own traffic as the
        # host's on **every** build, which is what a review measured.
        for missing in ("eth0", "eth1"):
            with self.subTest(missing=missing):
                root = self.sysfs("aa:bb:cc:dd:ee:ff")
                shutil.rmtree(os.path.join(root, missing))
                scout = self.built("aa:bb:cc:dd:ee:ff", sysfs=root)
                self.assertEqual(scout.evidence.own_mac,
                                 "aa:bb:cc:dd:ee:ff")

    def test_a_bridge_wearing_a_ports_own_address_is_not_a_taken_identity(
            self):
        # The regression this shape replaced: the first form asked
        # whether the bridge's address was among the MACs the bridge had
        # *learned* on the downstream port -- and a port's own address is
        # in that table as `permanent`, so on a device whose downstream
        # NIC has the lower MAC (the bridge then inherits it, and the
        # reference board's Realtek adapter sorts below every Pi OUI) the
        # branch fired with no `nac_bypass` anywhere. The scout then read
        # its own traffic as the host's: its own C2 proxy password
        # published as a captured credential.
        scout = self.built("de:ad:be:ef:00:02")      # the downstream NIC's
        self.assertEqual(scout.evidence.own_mac, "de:ad:be:ef:00:02")
        self.assertIsNone(scout._taken_identity())

    def test_the_hosts_own_mac_is_added_when_the_bridge_wears_it(self):
        # The kernel will not learn it: it drops the frame with
        # "received packet on <port> with own address as source address"
        # and never adds it to the table. So the one MAC that *is* the
        # host's is the one entry missing, and every frame from it was
        # refused as not-from-the-host.
        #
        # The table is what a real bridge answered in that state --
        # measured, and **without** the host's MAC in it. The rest of
        # this class uses a one-line table that carries it, which is
        # exactly why the add-back needs its own case: a fixture that
        # already contains the answer cannot show it being supplied.
        from software.scout import scout as scout_mod
        after = ("de:ad:be:ef:00:01 master br0\n"
                 "de:ad:be:ef:00:02 vlan 1 master br0 permanent\n")
        for patcher in (
                mock.patch.object(scout_mod, "_SYSFS_NET",
                                  self.sysfs("aa:bb:cc:dd:ee:ff")),
                mock.patch.object(scout_mod.Scout, "_run",
                                  lambda *a, **k: (0, after))):
            patcher.start()
            self.addCleanup(patcher.stop)
        scout = self.scout()

        self.assertIn("aa:bb:cc:dd:ee:ff", scout.evidence.host_macs)
        self.assertEqual(scout.evidence.own_mac, "de:ad:be:ef:00:01")
        document = self.seen(scout)
        self.assertEqual(document["tap"]["host_mac"], "aa:bb:cc:dd:ee:ff",
                         "the host's frames were still refused")


class TestWhichSideOfTheBridgeTheHostIsOn(ScoutCase):
    """The anchor for every piece of evidence a rung acts on.

    Three reviews running it was something an adversary could write.
    The bridge learns which port a MAC is on, and a peer on the segment
    cannot forge the port their frames arrive on -- so the scout asks the
    bridge.
    """

    FDB = """33:33:00:00:00:01 dev eth0 self permanent
aa:bb:cc:dd:ee:ff dev eth1 master br0
01:00:5e:00:00:01 dev eth1 self permanent
de:ad:be:ef:00:02 dev eth1 master br0
11:22:33:44:55:66 dev eth0 master br0
ff:ff:ff:ff:ff:ff dev eth1 self permanent
"""

    def test_a_window_stamped_with_no_number_does_not_raise(self):
        # `run()` calls `wanted()` under a docstring that says "Nothing
        # here raises", and a JSON number has no bound: `float(10**400)`
        # raises `OverflowError`, which this did not catch. `NaN` is
        # worse -- every comparison against it is False, so the window
        # read as live for ever and the scout never dropped its evidence
        # or its captured credential.
        import json

        scout = self.scout()
        # **All four fields of this file**, not three: `opened` was read
        # by `_window_turned` with a bare `isinstance`, and the sweep
        # that proved the other two had left it out; then `stuck_cycles`
        # was read by `_cycle_seconds` with a bare `isinstance(..., int)`
        # -- `float(10 ** 400)` raises, out of `wanted()`, out of
        # `run()`, and the loop ends -- and the sweep that proved the
        # other three had left *that* one out. A property is only as wide
        # as the dimensions it sweeps.
        for field in ("touched", "hours_dark", "opened", "stuck_cycles"):
            for value in (10 ** 400, -10 ** 400, float("nan"),
                          float("inf")):
                with self.subTest(field=field, value=repr(value)):
                    self.stuck()
                    state = handoff.read_state(self.root)
                    state[field] = value
                    with open(handoff.state_path(self.root), "w") as handle:
                        json.dump(state, handle)
                    try:
                        scout.wanted()
                    except Exception as exc:
                        self.fail("`wanted()` raised %s: %s -- out of "
                                  "`run()`, which says nothing here does"
                                  % (type(exc).__name__, exc))

    def test_a_window_stamped_nan_does_not_look_new_on_every_publish(self):
        # `NaN == NaN` is False, so `_window_turned` read a new window
        # every publish, called `_forget`, and published an empty
        # document and an empty borrow file for the life of the window --
        # the same outcome as a blind scout, by a third route.
        import json

        scout = self.scout()
        self.stuck()
        state = handoff.read_state(self.root)
        state["opened"] = float("nan")
        with open(handoff.state_path(self.root), "w") as handle:
            json.dump(state, handle)
        head = (b"CONNECT corp.example:443 HTTP/1.1\r\n"
                b"Host: proxy.lan:3128\r\n"
                b"Proxy-Authorization: Basic Y29ycFxhbGljZTpzM2NyZXQ=\r\n"
                b"\r\n")

        scout.observe(Ether(src="aa:bb:cc:dd:ee:ff",
                            dst="11:22:33:44:55:66")
                      / IP(src="10.0.0.9", dst="10.0.0.1")
                      / TCP(sport=44444, dport=3128) / Raw(head))
        first = scout.publish_once()
        second = scout.publish_once()

        self.assertEqual(first["tap"]["proxies"], ["10.0.0.1:3128"])
        self.assertEqual(second["tap"]["proxies"], ["10.0.0.1:3128"],
                         "the second publish threw the evidence away")

    def test_a_window_whose_touch_is_not_a_number_is_not_eternally_live(self):
        # The `NaN` half: `abs(now - touched) <= ceiling` is False for a
        # real stamp that is too old and False for `NaN` as well, so the
        # two cannot be told apart by the comparison. The stamp is
        # refused before it gets there, and a window with no usable
        # stamp is treated as live -- which is the existing reading for
        # a missing one, and the safe one: it is the *beacon* that ends a
        # window.
        import json

        scout = self.scout()
        self.stuck()
        state = handoff.read_state(self.root)
        state["touched"] = float("nan")
        with open(handoff.state_path(self.root), "w") as handle:
            json.dump(state, handle)
        self.assertTrue(scout.wanted())

    def test_the_capture_refuses_this_implants_own_frames(self):
        # The capture and not the address check, because after rung 4 the
        # two cannot be told apart by address: the bridge wears the
        # host's MAC, so the implant's own frames carry it too. Round
        # 20's fix made `_taken_identity` fire for the first time, which
        # turned the scout from blind into a *leak* -- measured against a
        # real bridge: its own proxy password into `way_out_borrow.json`
        # and the team server's SNI into `way_out_scout.json`, on a
        # device built to be recovered.
        #
        # `inbound` is the kernel's own `PACKET_OUTGOING`, which libpcap
        # can filter on. Asserted as the filter the capture asks for,
        # because the thing itself needs a bridge and two namespaces;
        # the suite has no kernel to ask.
        from software.scout import evidence as evidence_mod

        scout = self.scout()
        asked = {}

        def sniff(**kwargs):
            asked.update(kwargs)

        import sys
        module = type(sys)("scapy.all")
        module.sniff = sniff
        with mock.patch.dict(sys.modules, {"scapy.all": module}):
            scout.capture_slice(seconds=0)

        self.assertTrue(asked, "the capture never ran")
        self.assertTrue(
            asked["filter"].startswith("inbound and ("),
            "the capture keeps this implant's own frames: %r"
            % (asked["filter"],))
        self.assertIn(evidence_mod.BPF_FILTER, asked["filter"],
                      "the five protocols the evidence table needs are no "
                      "longer captured")
        self.assertEqual(asked["iface"], scout.bridge)

    def test_a_filter_this_libpcap_refuses_drops_back_to_the_bare_one(self):
        # libpcap does not *ignore* the keyword -- it compiles it or it
        # refuses the whole filter, and a refused filter costs the
        # **entire** capture: one warning a slice and an empty document
        # for the life of the deployment, which is the same false
        # negative this feature has already shipped twice. So a refusal
        # drops back, which is also the only arrangement in which
        # `Evidence.own_mac` is really the second line.
        import sys

        from software.scout import evidence as evidence_mod

        scout = self.scout()
        asked = []

        def sniff(**kwargs):
            asked.append(kwargs["filter"])
            if kwargs["filter"].startswith("inbound"):
                raise Exception("Cannot set filter: Failed to compile")

        module = type(sys)("scapy.all")
        module.sniff = sniff
        # **And libpcap agrees that the filter is what it refused.** The
        # drop-back used to fire on any exception at all, which is a
        # statement about libpcap inferred from a statement about this
        # process -- so the condition is asked rather than assumed, and
        # this test has to stand it up. `_filter_compiles` has its own
        # tests; here it is the premise.
        with mock.patch.object(scout, "_filter_compiles", lambda _f: False):
            with mock.patch.dict(sys.modules, {"scapy.all": module}):
                scout.capture_slice(seconds=0)
                scout.capture_slice(seconds=0)

        self.assertEqual(asked, ["inbound and (%s)" % evidence_mod.BPF_FILTER,
                                 evidence_mod.BPF_FILTER],
                         "the second slice asked for the same filter the "
                         "first one was refused, so it collected nothing "
                         "again")

    def test_the_drop_back_is_said_once_and_not_every_slice(self):
        # Said once, because the sentence is "the next capture drops
        # `inbound`" -- and on a bare filter there is nothing left to
        # drop, so repeating it would send a reader after a filter that
        # is not the problem on a channel the page calls the one an
        # operator has.
        import logging
        import sys

        scout = self.scout()

        def sniff(**_kwargs):
            raise Exception("Cannot set filter: Failed to compile")

        module = type(sys)("scapy.all")
        module.sniff = sniff
        collected = []

        class Collect(logging.Handler):
            def emit(self, record):
                collected.append(record.getMessage())

        from software.scout import scout as scout_mod
        handler = Collect()
        scout_mod.logger.addHandler(handler)
        self.addCleanup(scout_mod.logger.removeHandler, handler)
        with mock.patch.object(scout, "_filter_compiles", lambda _f: False):
            with mock.patch.dict(sys.modules, {"scapy.all": module}):
                for _ in range(3):
                    scout.capture_slice(seconds=0)

        dropped = [line for line in collected if "drops it from" in line]
        self.assertEqual(len(dropped), 1, collected)

    def test_a_capture_that_fails_for_any_other_reason_keeps_inbound(self):
        # The drop-back read "sniff raised" as "libpcap refused the
        # keyword" -- a statement about the world taken from a statement
        # about this process. The keyword compiles on every interface
        # this will ever run on; what actually raises is `Interface
        # 'br0' not found`, and that is reachable on an ordinary boot:
        # `raccoon-scout.service` is `After=raccoon-implant.service`,
        # which is ordering and not readiness, and `main.py` builds the
        # bridge after its own exec -- so a reboot **during an outage**
        # has the scout capturing before `br0` exists. A `systemctl
        # restart raccoon-implant` does it too, because `bridge_tap`
        # deletes the bridge on the way down.
        #
        # The cost was the leak this method's own docstring describes:
        # after rung 4 the bridge wears the host's MAC, so `own_mac`
        # cannot tell this implant's frames from the host's, and the
        # implant's own proxy password and the team server's name become
        # the host's evidence -- silently, for the life of the process,
        # with the page promising the opposite in bold.
        import logging
        import sys

        from software.scout import evidence as evidence_mod
        from software.scout import scout as scout_mod

        collected = []

        class Collect(logging.Handler):
            def emit(self, record):
                collected.append(record.getMessage())

        for stops_it in ("Interface 'br0' not found !",
                         "the interface went away",
                         "[Errno 1] Operation not permitted"):
            with self.subTest(stops_it=stops_it):
                scout = self.scout()
                asked = []

                def sniff(**kwargs):
                    asked.append(kwargs["filter"])
                    raise Exception(stops_it)

                module = type(sys)("scapy.all")
                module.sniff = sniff
                del collected[:]
                handler = Collect()
                scout_mod.logger.addHandler(handler)
                self.addCleanup(scout_mod.logger.removeHandler, handler)
                with mock.patch.dict(sys.modules, {"scapy.all": module}):
                    for _ in range(3):
                        scout.capture_slice(seconds=0)

                self.assertEqual(
                    asked,
                    ["inbound and (%s)" % evidence_mod.BPF_FILTER] * 3,
                    "a capture that stopped for a reason that is not the "
                    "filter cost this implant the one direction the page "
                    "promises: %r" % (asked,))
                self.assertEqual(
                    [line for line in collected if "drops it from" in line],
                    [], collected)

    def test_the_filter_check_asks_libpcap_and_not_the_interface(self):
        # One compile cannot tell "this libpcap refuses the keyword"
        # from "there is no such interface", and the second is the state
        # that made the inference wrong in the first place -- so a
        # single answer would have replaced one wrong inference with
        # another. A filter libpcap certainly knows is compiled against
        # the same interface: if that fails too, the interface is the
        # problem and `inbound` stays.
        import sys

        scout = self.scout()
        tried = []

        def refuse_everything(expression, **_kwargs):
            tried.append(expression)
            raise Exception("Interface 'br0' not found !")

        def refuse_the_keyword(expression, **_kwargs):
            tried.append(expression)
            if expression.startswith("inbound"):
                raise Exception("inbound/outbound not supported")

        module = type(sys)("scapy.arch.common")
        for answer, expected, label in (
                (refuse_everything, True, "the interface is the problem"),
                (refuse_the_keyword, False, "the filter is the problem")):
            with self.subTest(label=label):
                del tried[:]
                module.compile_filter = answer
                with mock.patch.dict(sys.modules,
                                     {"scapy.arch.common": module}):
                    self.assertIs(
                        scout._filter_compiles("inbound and ip"), expected,
                        "%s, and this answered otherwise" % label)
                self.assertEqual(tried[0], "inbound and ip")
                self.assertEqual(len(tried), 2,
                                 "the question was asked once, which cannot "
                                 "tell the two apart: %r" % (tried,))

        # And a scapy with no helper at all keeps `inbound`, because the
        # filter is not what failed then either.
        bare = type(sys)("scapy.arch.common")
        with mock.patch.dict(sys.modules, {"scapy.arch.common": bare}):
            self.assertTrue(scout._filter_compiles("inbound and ip"))

    def test_a_ports_own_permanent_entry_is_not_a_device_on_it(self):
        # Measured against a real bridge: `bridge fdb show br br0 dev
        # <port>` lists the port's **own** unicast address as
        # `permanent`, twice -- once per VLAN and once without. A bridge
        # also takes the lowest of its ports' addresses, so on a device
        # whose downstream NIC is the lower one the bridge's own address
        # was read as a device behind the port. That turned on nothing
        # but which NIC had the lower MAC, and the reference board's
        # Realtek adapter sorts below every Raspberry Pi OUI.
        real = ("aa:bb:cc:dd:ee:ff master br0\n"
                "02:00:00:00:00:01 vlan 1 master br0 permanent\n"
                "02:00:00:00:00:01 master br0 permanent\n"
                "33:33:00:00:00:01 self permanent\n")
        scout = self.scout()
        with mock.patch.object(scout, "_run", lambda *a, **k: (0, real)):
            with mock.patch.object(scout, "_taken_identity",
                                   lambda: None):
                self.assertEqual(scout._host_macs(), ["aa:bb:cc:dd:ee:ff"])

    def test_it_reads_the_downstream_ports_own_addresses(self):
        scout = self.scout()
        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            self.assertEqual(scout._host_macs(),
                             ["aa:bb:cc:dd:ee:ff", "de:ad:be:ef:00:02"])

    def test_it_asks_about_the_configured_downstream_interface(self):
        # Both the shipped names and an operator's, because asking about
        # the *configured* port is the whole claim: a hard-coded `eth1`
        # satisfied a test that only ever used the default, and on a build
        # whose host is on another port it would anchor the evidence to a
        # port the host is not on -- which reads as "the bridge knows
        # nobody", so every frame on the segment becomes the host's again.
        for bridge, downstream in (("br0", "eth1"), ("raccoon0", "enp2s0")):
            with self.subTest(downstream=downstream):
                scout = self.scout(network={"bridge_name": bridge,
                                            "downstream_iface": downstream})
                asked = []
                with mock.patch.object(
                        scout, "_run",
                        lambda argv, **k: asked.append(argv) or (0, self.FDB)):
                    scout._host_macs()
                self.assertEqual(asked, [["bridge", "fdb", "show", "br",
                                          bridge, "dev", downstream]])

    def test_a_reading_that_fails_is_no_reading_rather_than_an_empty_one(self):
        # None and not `[]`: an empty list would mean "the host is nobody"
        # and the scout would collect nothing at all, which is worse than
        # a scout that can be lied to on a host whose bridge it cannot
        # read. `Evidence` says which.
        #
        # **Only a non-zero exit is a failed reading.** This test used to
        # feed `(0, "")` and `(0, "rubbish")` here too and assert `None`
        # for all three -- a test whose own name calls a *successful*
        # read a failure, and which therefore **pinned the defect**:
        # `found or None` collapsed "the bridge has learned nobody" into
        # "the bridge could not be asked", with no log line either,
        # because the warning sits inside `if code != 0`. See the
        # sibling below.
        scout = self.scout()
        for answer in ((1, "Cannot find device"),
                       (2, "RTNETLINK answers: No such device")):
            with self.subTest(answer=answer):
                with mock.patch.object(scout, "_run",
                                       lambda *a, **k: answer):
                    with self.assertLogs("raccoon.scout", level="WARNING"):
                        self.assertIsNone(scout._host_macs())

    def test_a_bridge_that_learned_nobody_is_not_a_bridge_it_could_not_read(self):
        # **Measured on a real kernel.** A bridge ages a learned entry
        # out after `ageing_time`, whose default is **300 seconds**, so
        # a host on a lunch break leaves the table holding only
        # permanent and group entries -- and `bridge fdb show` exits
        # **0**. Collapsed into `None`, that silently moved the whole
        # document to "whoever speaks first", and four frames from a
        # stranger then bought `dot1x_seen`, the stranger's address as
        # `proxies[0]` and a borrowable corporate credential: verbatim
        # the attack this package's own comment says was fixed. The
        # design's worst case for an outage is a week.
        scout = self.scout()
        aged_out = ("33:33:00:00:00:01 dev eth1 master br0 permanent\n"
                    "01:00:5e:00:00:01 dev eth1 self permanent\n"
                    "ff:ff:ff:ff:ff:ff dev eth1 self permanent\n")
        for answer in ((0, ""), (0, aged_out), (0, "rubbish\n")):
            with self.subTest(answer=answer):
                with mock.patch.object(scout, "_run",
                                       lambda *a, **k: answer):
                    with self.assertLogs("raccoon.scout",
                                         level="WARNING") as logs:
                        self.assertEqual(scout._host_macs(), [])
                    self.assertIn("no learned entry",
                                  " ".join(logs.output))

    def test_an_empty_reading_does_not_erase_a_good_one(self):
        # The other half: `refresh_identity` keeps the last *non-empty*
        # reading, because writing `frozenset()` through would make
        # `Evidence` refuse every frame -- safe, and it throws away the
        # only anchor the window has.
        scout = self.scout()
        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            scout.refresh_identity()
        anchored = scout.evidence.host_macs
        self.assertTrue(anchored)
        with mock.patch.object(scout, "_run", lambda *a, **k: (0, "")):
            with self.assertLogs("raccoon.scout", level="WARNING"):
                scout.refresh_identity()
        self.assertEqual(scout.evidence.host_macs, anchored,
                         "an aged-out table erased the anchor")

    def test_a_window_opening_while_the_host_is_quiet_is_still_anchored(self):
        # `_fresh_evidence` builds the table a new window collects into,
        # and a window that opens during a lunch break would otherwise
        # be anchored to nothing at all.
        scout = self.scout()
        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            scout.refresh_identity()
        with mock.patch.object(scout, "_run", lambda *a, **k: (0, "")):
            with self.assertLogs("raccoon.scout", level="WARNING"):
                fresh = scout._fresh_evidence()
        self.assertTrue(fresh.host_macs,
                        "a window opened with no host anchor, so the tap "
                        "reads whoever speaks first")

    def test_the_evidence_is_given_the_reading(self):
        scout = self.scout()
        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            scout.refresh_identity()
        self.assertEqual(scout.evidence.host_macs,
                         frozenset(["aa:bb:cc:dd:ee:ff",
                                    "de:ad:be:ef:00:02"]))

    def test_a_refresh_that_cannot_read_the_bridge_keeps_the_last_one(self):
        # The ruling `_scan_ssids` and `_host_macs` both carry, on the
        # one reader that wrote a `None` straight through: the anchor
        # that makes the tap's evidence *the host's* was erased by a
        # single failed `bridge fdb show` in the middle of a window, and
        # the whole document silently moved to "whoever speaks first"
        # until the window closed. Nothing said so, because the failure
        # is logged where the reading is -- once -- and the erasure
        # happens here.
        scout = self.scout()
        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            scout.refresh_identity()
        anchored = scout.evidence.host_macs
        self.assertTrue(anchored)

        for answer in ((1, "Cannot find device"), (0, ""), (0, "rubbish\n")):
            with self.subTest(answer=answer):
                with mock.patch.object(scout, "_run",
                                       lambda *a, **k: answer):
                    scout.refresh_identity()
                self.assertEqual(scout.evidence.host_macs, anchored,
                                 "a failed read erased the host anchor")

    def test_a_narrowed_anchor_drops_a_latched_stranger(self):
        """`host_mac`/`host_ip` were set once and never looked at again.

        `_note_identity` latches the first client-side sender, which is
        the only honest reading available on a host whose bridge could
        not be read. A *successful* later `refresh_identity` then
        narrowed the anchor for new frames and left that sender in the
        document: measured, `host_macs` read back as
        `['aa:bb:cc:dd:ee:ff']`, the stranger's frames refused from then
        on, and the document still publishing `host_mac` and `host_ip`
        of an address the bridge has never had on the host's port.

        `Evidence`'s own comment calls those two "the identity rung 4
        would take", and `_host_macs`' comment names this failure for
        the lists and not for them.
        """
        scout = self.scout()
        scout.evidence.host_macs = None
        scout.evidence.host_mac = "de:ad:be:ef:00:99"
        scout.evidence.host_ip = "10.0.0.99"

        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            with self.assertLogs("raccoon.scout", level="INFO") as logs:
                scout.refresh_identity()

        self.assertNotIn("de:ad:be:ef:00:99", scout.evidence.host_macs)
        self.assertIsNone(scout.evidence.host_mac,
                          "a stranger stayed the published host identity "
                          "after the bridge said otherwise")
        self.assertIsNone(scout.evidence.host_ip)
        self.assertIn("no longer on the host's port",
                      " ".join(logs.output))

    def test_an_anchor_that_still_covers_the_latch_keeps_it(self):
        # The other half, so the drop is about the reading and not about
        # refreshing at all: a host the bridge does have stays.
        scout = self.scout()
        scout.evidence.host_macs = None
        scout.evidence.host_mac = "aa:bb:cc:dd:ee:ff"
        scout.evidence.host_ip = "10.0.0.9"

        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (0, self.FDB)):
            scout.refresh_identity()

        self.assertEqual(scout.evidence.host_mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(scout.evidence.host_ip, "10.0.0.9")

    def test_a_failed_read_does_not_drop_the_latch_either(self):
        # The drop hangs off a *successful* narrowing. A failed
        # `bridge fdb show` returns before it, which is the ruling the
        # test above this class's middle already holds for the lists.
        scout = self.scout()
        scout.evidence.host_macs = None
        scout.evidence.host_mac = "de:ad:be:ef:00:99"
        scout.evidence.host_ip = "10.0.0.99"

        with mock.patch.object(scout, "_run",
                               lambda *a, **k: (1, "Cannot find device")):
            scout.refresh_identity()

        self.assertEqual(scout.evidence.host_mac, "de:ad:be:ef:00:99",
                         "a read that failed erased the only anchor the "
                         "window had")

    def test_the_reading_is_refreshed_per_publish(self):
        # The bridge learns and ages entries while the implant is dark, so
        # a reading taken once at construction would go stale over a
        # window the design says can last a week.
        scout = self.scout()
        self.stuck()
        seen = []
        with mock.patch.object(
                scout, "_run",
                lambda *a, **k: seen.append(1) or (0, self.FDB)):
            scout.publish_once()
            scout.publish_once()
        self.assertEqual(len(seen), 2)


class TestADeadBeaconDoesNotLeaveItRunning(ScoutCase):
    """The freshness rule, in the direction nobody had checked.

    The beacon ignores a stale document, so a dead scout is harmless. The
    scout had nothing of the kind: the window file is removed only when a
    leg delivers, never on a `kill`, a crash, an OOM kill or a
    `systemctl stop` -- so a dead beacon left the scout capturing and
    scanning the radio for ever, which is the detection signature the page
    spends a paragraph on.
    """

    def test_a_window_nobody_has_touched_for_hours_is_not_wanted(self):
        scout = self.scout()
        self.stuck()
        self.assertTrue(scout.wanted())

        # Self-consistent, as the beacon writes it: 30 days of 300 s
        # cycles. `hours_dark` over `stuck_cycles` is what tells this
        # process how long a cycle takes, so a fixture that disagrees
        # with itself would be testing arithmetic nothing produces.
        handoff.write_private_json(handoff.state_path(self.root), {
            "version": handoff.STATE_VERSION,
            "opened": time.time() - 30 * 86400,
            "touched": time.time() - 30 * 86400,
            "stuck_cycles": 30 * 24 * 12, "hours_dark": 720.0,
            "evidence": {}})
        self.assertFalse(scout.wanted(),
                         "the scout is still capturing 30 days after the "
                         "beacon stopped writing")
        self.assertIsNone(scout.publish_once())

    def test_a_window_the_beacon_is_still_writing_is_wanted(self):
        scout = self.scout()
        handoff.write_private_json(handoff.state_path(self.root), {
            "version": handoff.STATE_VERSION,
            "opened": time.time() - 30 * 86400,
            "touched": time.time() - 60,
            "stuck_cycles": 8640, "hours_dark": 720.0,
            "evidence": {}})
        self.assertTrue(scout.wanted(),
                        "a week-long outage is the case this exists for")

    def test_a_window_with_no_stamp_at_all_is_wanted(self):
        # A beacon older than this field. Reading it as dead would turn an
        # upgrade into a scout that never starts.
        scout = self.scout()
        handoff.write_private_json(handoff.state_path(self.root), {
            "version": handoff.STATE_VERSION, "opened": time.time() - 1000,
            "stuck_cycles": 2, "evidence": {}})
        self.assertTrue(scout.wanted())

    def test_the_ceiling_follows_the_beacons_live_interval(self):
        # `beacon_interval_seconds` is the operator's, has no upper bound,
        # and is re-set at runtime by the `sleep` task verb -- so the yaml
        # is only what the beacon *started* with. A fixed hour made every
        # live window on a long-interval build read as dead for most of
        # every cycle, and this process answers that by dropping its
        # evidence and deleting its captured credential. The window
        # carries the live number: `hours_dark` over `stuck_cycles` is
        # what a cycle currently costs.
        scout = self.scout()
        window = {"version": handoff.STATE_VERSION,
                  "opened": time.time() - 90000,
                  "touched": time.time() - 7300,
                  "stuck_cycles": 12, "hours_dark": 24.0, "evidence": {}}
        handoff.write_private_json(handoff.state_path(self.root), window)

        self.assertEqual(scout._window_ceiling(window), 12 * 7200)
        self.assertTrue(scout.wanted(),
                        "one missed cycle read as a dead beacon")

        # And the hour is a floor, not a multiplier to be shrunk: a short
        # interval does not buy a short ceiling, because the window file
        # is the only thing that says an outage is still on.
        brisk = dict(window, stuck_cycles=720, hours_dark=1.0)
        self.assertEqual(scout._window_ceiling(brisk), 3600)

    def test_a_window_that_does_not_say_falls_back_to_the_config(self):
        scout = self.scout(config=_config(c2={
            "beacon_interval_seconds": 7200,
            "way_out": {"enabled": True, "state_dir": self.root}}))
        self.assertEqual(
            scout._window_ceiling({"version": handoff.STATE_VERSION}),
            12 * 7200)

    def test_a_missing_or_rubbish_interval_is_the_floor(self):
        for value in (None, "soon", 0, True, -300):
            with self.subTest(interval=value):
                scout = self.scout(config=_config(c2={
                    "beacon_interval_seconds": value,
                    "way_out": {"enabled": True, "state_dir": self.root}}))
                self.assertEqual(scout._window_ceiling({}), 3600)

    def test_a_cycle_the_window_claims_is_longer_than_a_day_is_capped(self):
        # The window file is trusted, but not without bound: a file whose
        # numbers imply a cycle of weeks would keep this process
        # capturing and scanning the radio for ever, which is the
        # detection signature `wanted` exists to bound.
        scout = self.scout()
        absurd = {"version": handoff.STATE_VERSION, "stuck_cycles": 2,
                  "hours_dark": 720.0}
        self.assertEqual(scout._window_ceiling(absurd), 12 * 86400)

    def test_a_window_whose_own_numbers_are_rubbish_falls_back(self):
        scout = self.scout(config=_config(c2={
            "beacon_interval_seconds": 600,
            "way_out": {"enabled": True, "state_dir": self.root}}))
        for window in ({"stuck_cycles": 0, "hours_dark": 4.0},
                       {"stuck_cycles": 12, "hours_dark": 0},
                       {"stuck_cycles": True, "hours_dark": 4.0},
                       {"stuck_cycles": 12, "hours_dark": "four"},
                       {"stuck_cycles": -12, "hours_dark": 4.0},
                       # And the two a JSON number can be that a Python
                       # float cannot: `float(10 ** 400)` **raises**, and
                       # this is called from `wanted()`, which is called
                       # from `run()`, under a docstring that says nothing
                       # here raises. `stuck_cycles` went in with a bare
                       # `isinstance(..., int)` while the field beside it
                       # went through `_stamp`.
                       {"stuck_cycles": 10 ** 400, "hours_dark": 4.0},
                       {"stuck_cycles": 12, "hours_dark": 10 ** 400},
                       {"stuck_cycles": float("nan"), "hours_dark": 4.0},
                       {"stuck_cycles": float("inf"), "hours_dark": 4.0}):
            with self.subTest(window=window):
                self.assertEqual(scout._window_ceiling(window), 12 * 600)

    def test_a_poisoned_interval_is_not_a_ceiling_of_for_ever(self):
        # The config side of the same reading, which had the same two
        # holes. `float()` raises `OverflowError` on a 400-digit yaml
        # integer; and `inf` is worse than a raise, because
        # `max(3600, 12 * inf)` is a ceiling no window is ever older
        # than -- so a dead beacon's window reads as live for ever, and
        # this process captures and scans the radio for the life of the
        # device. That signature is the whole reason `wanted` asks.
        for value in (10 ** 400, -10 ** 400, float("nan"), float("inf"),
                      float("-inf"), -300):
            with self.subTest(interval=repr(value)):
                scout = self.scout(config=_config(c2={
                    "beacon_interval_seconds": value,
                    "way_out": {"enabled": True, "state_dir": self.root}}))
                # Asserted on the cycle itself as well as on the ceiling:
                # `max()` absorbs `NaN` by argument order, so the ceiling
                # alone cannot tell a refused `NaN` from one carried
                # through.
                self.assertEqual(scout._cycle_seconds({}), 0.0)
                self.assertEqual(scout._window_ceiling({}), 3600)
                # And through `wanted()`, on a window that carries no
                # numbers of its own -- so the config is what the ceiling
                # is made of, which is the path `run()` walks.
                handoff.write_private_json(
                    handoff.state_path(self.root),
                    {"version": handoff.STATE_VERSION,
                     "opened": time.time() - 30 * 86400,
                     "touched": time.time() - 30 * 86400, "evidence": {}})
                self.assertFalse(
                    scout.wanted(),
                    "a month-old window read as live, so the capture and "
                    "the radio scan never stop")


class TestWhatItCostsWhileTheImplantIsDark(ScoutCase):
    """It publishes on a clock, and scans far less often than it publishes.

    A review found the interval unimplemented: `run` slept only on the
    healthy branch, so a stuck implant captured continuously and ran
    `iw scan` every ~15 seconds for as long as the outage lasted. On a
    13 W device whose power budget this design spends four paragraphs
    worrying about -- and on a box shaped like an IP phone, where four
    wireless scans a minute for ever is its own signature.
    """

    def bare_scout(self):
        """A `Scout` whose own `_scan_ssids` is intact.

        `self.scout()` patches that method out, which is right for every
        other test here and wrong for the three below.
        """
        config = _config(c2={"way_out": {"enabled": True,
                                         "state_dir": self.root}})
        scout = Scout(config, self.root)
        self.addCleanup(scout.stop)
        return scout

    def test_a_scan_that_could_not_be_made_is_not_an_empty_floor(self):
        # `None` is not `[]`: a missing `iw` -- which the unit's own PATH
        # managed for as long as it had no `/usr/sbin` in it -- an
        # interface that is down, a timeout, or a driver answering
        # `-EBUSY` all came back as "there is nothing in the air". The
        # beacon then said "the scout has seen no open SSID to associate
        # with" and declined rung 3 every cycle, which is a statement
        # about this process read as a statement about the world. The
        # scout's own `_host_macs` and the beacon's `_radio_installed`
        # each carry this ruling already.
        scout = self.bare_scout()
        seen = [{"ssid": "GuestWifi", "open": True}]
        scan = ("BSS 00:11:22:33:44:55\n"
                "\tcapability: ESS\n"
                "\tSSID: GuestWifi\n")
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda argv, timeout=None: (0, scan)):
            self.assertEqual(scout._scan_ssids(), seen)
            self.assertEqual(scout._ssids_now(), seen)
        # And now the radio cannot be asked at all. The rate limiter's
        # clock is reset, not the list's: they are two clocks now,
        # because one of them stamped a failed scan with the current
        # time -- so `ssids_at`, the field added so an operator could
        # tell a fresh list from a stale one, said "now" about a list
        # from an hour ago.
        scout._tried_at = 0.0
        seen_at = scout._scanned_at
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda argv, timeout=None: (1, "no iw")):
            self.assertIsNone(scout._scan_ssids(),
                              "a scan that could not be made answered "
                              "'there is nothing in the air'")
            self.assertEqual(scout._ssids_now(), seen,
                             "the last scan's SSIDs were erased by a scan "
                             "that never ran")
            self.assertEqual(scout._scanned_at, seen_at,
                             "a scan that never ran restamped the age of "
                             "the list it could not refresh")
            self.assertEqual(scout._tap_fields()["ssids_at"], seen_at)
        # An empty answer from a scan that *did* run is still an answer.
        scout._tried_at = 0.0
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda argv, timeout=None: (0, "")):
            self.assertEqual(scout._scan_ssids(), [])
            self.assertEqual(scout._ssids_now(), [])
            self.assertGreater(scout._scanned_at, seen_at,
                               "a scan that did run did not restamp the "
                               "list's age")
        # And the promise the page makes -- one scan per publishing
        # interval -- is kept by the *other* clock, so a radio that
        # cannot be asked does not buy an extra scan every cycle.
        asked = []
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda argv, timeout=None: (
                                      asked.append(argv), (1, "no iw"))[1]):
            scout._tried_at = 0.0
            scout._ssids_now()
            scout._ssids_now()
            scout._ssids_now()
        self.assertEqual(len([argv for argv in asked if "scan" in argv]), 1,
                         "a failing scan was retried on every publish: %r"
                         % (asked,))

    def test_a_failed_scan_is_said_above_the_units_log_level(self):
        # `main()` configures INFO, so a `logger.debug` was no trace at
        # all on the device where it mattered.
        scout = self.bare_scout()
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda argv, timeout=None: (1, "no iw")):
            with self.assertLogs("raccoon.scout", level="WARNING") as logs:
                scout._scan_ssids()
        self.assertIn("could not be scanned", "\n".join(logs.output))

    def test_a_forwarding_table_that_cannot_be_read_is_said_too(self):
        # The sibling failure, and the one that matters more: the fdb is
        # what makes "from the host behind the tap" a wire fact, and the
        # fallback it announces is "whoever speaks first" -- the
        # narrowing this package's forged-evidence argument rests on.
        # It was a `logger.debug` under a unit that logs at INFO.
        scout = self.bare_scout()
        with mock.patch.object(scout, "_run",
                               lambda argv, timeout=None: (1, "no bridge")):
            with self.assertLogs("raccoon.scout", level="WARNING") as logs:
                self.assertIsNone(scout._host_macs())
        said = "\n".join(logs.output)
        self.assertIn("forwarding table", said)
        self.assertIn("whoever speaks first", said)

    def test_the_document_says_when_the_ssids_were_seen(self):
        # The one field here that can be older than the document: a scan
        # that cannot be made keeps the last one rather than erasing it,
        # which is right for a transient failure and leaves an
        # arbitrarily old list on a radio that has died. The beacon
        # prices the radio rung from this field.
        scout = self.scout(ssids=[{"ssid": "GuestWifi", "open": True}])
        self.stuck()
        published = scout.publish_once()
        self.assertEqual(published["tap"]["ssids"],
                         [{"ssid": "GuestWifi", "open": True}])
        self.assertGreater(published["tap"]["ssids_at"], 0)
        self.assertLessEqual(published["tap"]["ssids_at"], time.time())

    def test_the_unit_can_ask_it_to_stop(self):
        # `stop()` is what ends a capture slice --
        # `stop_filter=lambda _: not self._running` -- and nothing in
        # production set the flag: `systemctl stop` killed the process
        # mid-slice, and the method was a test seam wearing a production
        # name. `SIGTERM` is what systemd sends first.
        import signal as signal_mod
        from software.scout import scout as scout_mod

        path = os.path.join(self.root, "raccoon.yaml")
        with open(path, "w") as handle:
            handle.write("c2:\n  way_out:\n    enabled: true\n"
                         "    state_dir: %s\n" % self.root)
        installed = {}
        started = []
        with mock.patch.object(signal_mod, "signal",
                               lambda sig, handler:
                               installed.setdefault(sig, handler)), \
                mock.patch.object(scout_mod.Scout, "run",
                                  lambda self, interval: started.append(self)):
            self.assertEqual(scout_mod.main(["-c", path]), 0)

        self.assertTrue(started, "the scout never started")
        self.assertIn(signal_mod.SIGTERM, installed,
                      "nothing in production can ask the scout to stop: %r"
                      % (sorted(installed),))
        self.assertTrue(started[0]._running)
        installed[signal_mod.SIGTERM](signal_mod.SIGTERM, None)
        self.assertFalse(started[0]._running,
                         "the handler does not stop the scout")
        # **And the wait ends with it.** A handler that returns does not
        # shorten `time.sleep` (PEP 475, measured), and the stuck arm
        # waits 435 s at the shipped freshness window -- so a
        # `systemctl stop` sat in that sleep until systemd turned it
        # into a SIGKILL.
        self.assertTrue(started[0]._stopping.is_set())
        waited = []
        with mock.patch.object(started[0]._stopping, "wait",
                               lambda seconds: waited.append(seconds)):
            started[0]._sleep(450.0)
        self.assertEqual(waited, [450.0],
                         "the wait is on the clock rather than on the stop")

    def test_a_clean_stop_takes_the_windows_files_with_it(self):
        # `_forget` removes the document and the borrow file -- the one
        # that holds a third party's captured proxy password -- and
        # nothing called it on the way out, so a `systemctl stop` during
        # an outage left that file on the disk until somebody reimaged
        # the device. `docs/WAY_OUT.md` tells a reader pulling a device
        # to look for exactly that file.
        import signal as signal_mod
        from software.scout import scout as scout_mod

        path = os.path.join(self.root, "raccoon.yaml")
        with open(path, "w") as handle:
            handle.write("c2:\n  way_out:\n    enabled: true\n"
                         "    state_dir: %s\n" % self.root)
        handoff.write_borrow(self.root, {"version": handoff.BORROW_VERSION,
                                         "credentials": [], "portal": None})
        handoff.write_document(self.root,
                               {"version": handoff.DOCUMENT_VERSION})
        self.assertTrue(os.path.exists(handoff.borrow_path(self.root)))
        with mock.patch.object(signal_mod, "signal", lambda sig, handler: None), \
                mock.patch.object(scout_mod.Scout, "run",
                                  lambda self, interval: None):
            self.assertEqual(scout_mod.main(["-c", path]), 0)

        self.assertFalse(os.path.exists(handoff.borrow_path(self.root)),
                         "the captured credential outlived a clean stop")
        self.assertFalse(os.path.exists(handoff.document_path(self.root)))

    def test_it_sleeps_between_publishes_while_the_beacon_is_stuck(self):
        scout = self.scout()
        self.stuck()
        slept = []
        captured = []
        with mock.patch.object(scout, "capture_slice",
                               lambda *a, **k: captured.append(1)), \
                mock.patch.object(scout, "_sleep",
                                  lambda seconds: slept.append(seconds)
                                  or scout.stop()):
            scout.run(interval=450.0)
        self.assertEqual(len(captured), 1)
        self.assertTrue(slept, "it published and went straight round again")
        # The *duration*, not merely that it sleeps: `self._sleep(1.0)`
        # passes an "is it positive" assertion and is a 15-in-16 capture
        # duty cycle on the 13 W device this cost control exists for.
        self.assertAlmostEqual(slept[0], 450.0 - 15, delta=1.0)

    def test_the_model_block_is_the_one_the_beacons_reader_gives(self):
        # Two processes disagreed about one block: `model: {enabled: true,
        # name: ...}` with no `endpoint` is a legal configuration the
        # beacon's reader completes with the default loopback endpoint,
        # and this side read the raw yaml -- so the whole stage was dead
        # and the only log line blamed an endpoint of `''`, which the
        # operator never wrote.
        scout = self.scout(config=_config(c2={
            "way_out": {"enabled": True, "state_dir": self.root,
                        "model": {"enabled": True, "name": "qwen2.5:0.5b"}}}))
        block = scout._model_block()

        self.assertTrue(block["enabled"])
        self.assertEqual(block["name"], "qwen2.5:0.5b")
        self.assertEqual(block["endpoint"], "http://127.0.0.1:11434")
        self.assertIn("timeout_seconds", block)

    def test_a_healthy_implant_costs_one_sweep_and_then_nothing(self):
        # The claim in `run`'s own docstring, and it was wrong by a
        # subprocess per poll: the healthy arm called `_forget` every
        # time, which re-reads the bridge with a `bridge fdb show` child
        # and unlinks two files -- 2,880 spawns a day on a 13 W device,
        # on the one process whose design rationale is that a periodic
        # command is its own detection signature.
        #
        # One sweep, though, and not zero: a process that starts holding
        # the last outage's files has no transition to forget on. See
        # `test_a_restarted_scout_sweeps_the_last_outages_files`.
        scout = self.scout()
        ran = []
        polls = []
        with mock.patch.object(scout, "_run",
                               lambda argv, **k: ran.append(argv) or (0, "")), \
                mock.patch.object(scout, "_sleep",
                                  lambda seconds: polls.append(seconds)
                                  or (len(polls) >= 4 and scout.stop())):
            scout.run(interval=300.0)

        self.assertEqual(len(polls), 4)
        self.assertEqual(len(ran), 1,
                         "a healthy implant forked once per poll: %r"
                         % (ran,))

    def test_a_second_window_is_swept_as_well_as_the_first(self):
        # The branch that matters in production, and the one the
        # condition this replaced did not cover: a long-lived scout
        # watching its *second* window close. Every test of "the window
        # closed, so the files go" ran on a scout whose first sweep had
        # not happened yet, so the first-poll sweep covered them all.
        scout = self.scout()
        polls = []

        def two_polls(seconds):
            polls.append(seconds)
            if len(polls) >= 2:
                scout.stop()

        for number in (1, 2):
            with self.subTest(window=number):
                scout._running = True
                del polls[:]
                self.stuck(opened=time.time() + number)
                scout.publish_once()
                self.assertTrue(
                    os.path.exists(handoff.borrow_path(self.root)))

                handoff.remove(handoff.state_path(self.root))
                with mock.patch.object(scout, "_sleep", two_polls):
                    scout.run(interval=300.0)

                self.assertFalse(
                    os.path.exists(handoff.borrow_path(self.root)),
                    "window %d's files survived its close" % number)
                self.assertFalse(
                    os.path.exists(handoff.document_path(self.root)))

    def test_an_unstamped_window_is_swept_every_time_as_well(self):
        # A beacon older than the `opened` field, which `handoff.py`'s own
        # version rationale says is the case to plan for: `_window_turned`
        # returns early on it, so `_window` never moves and the condition
        # this replaced swept only the *first* such window, ever.
        scout = self.scout()
        polls = []

        def two_polls(seconds):
            polls.append(seconds)
            if len(polls) >= 2:
                scout.stop()

        for number in (1, 2):
            with self.subTest(window=number):
                scout._running = True
                del polls[:]
                handoff.write_private_json(handoff.state_path(self.root), {
                    "version": handoff.STATE_VERSION,
                    "touched": time.time(), "stuck_cycles": 2,
                    "evidence": {}})
                scout.publish_once()
                self.assertTrue(
                    os.path.exists(handoff.borrow_path(self.root)))

                handoff.remove(handoff.state_path(self.root))
                with mock.patch.object(scout, "_sleep", two_polls):
                    scout.run(interval=300.0)

                self.assertFalse(
                    os.path.exists(handoff.borrow_path(self.root)),
                    "unstamped window %d's files survived" % number)

    def test_a_restarted_scout_sweeps_the_last_outages_files(self):
        # The ordinary trigger is a **reboot of a healthy implant**: both
        # units come back, the beacon starts with no outage, no window is
        # ever opened -- and the previous outage's borrow file, with a
        # third party's cleartext proxy password in it, sat 0600 on a
        # device built to look like an IP phone until somebody reimaged
        # it. The document went with it: the host's MAC, IP, proxies,
        # resolvers and the SSIDs in range. `_window` is in-memory, so
        # the transition this used to wait for never came.
        first = self.scout()
        self.stuck()
        first.publish_once()
        self.assertTrue(os.path.exists(handoff.borrow_path(self.root)))
        handoff.remove(handoff.state_path(self.root))     # a leg delivered

        restarted = self.scout()
        polls = []
        with mock.patch.object(restarted, "_sleep",
                               lambda seconds: polls.append(seconds)
                               or (len(polls) >= 3 and restarted.stop())):
            restarted.run(interval=300.0)

        self.assertFalse(os.path.exists(handoff.borrow_path(self.root)),
                         "a captured password survived the restart")
        self.assertFalse(os.path.exists(handoff.document_path(self.root)))

    def test_a_window_that_ends_is_forgotten_once_and_not_per_poll(self):
        scout = self.scout()
        self.stuck()
        scout.publish_once()
        self.assertTrue(os.path.exists(handoff.borrow_path(self.root)))
        handoff.remove(handoff.state_path(self.root))

        ran = []
        polls = []
        with mock.patch.object(scout, "_run",
                               lambda argv, **k: ran.append(argv) or (0, "")), \
                mock.patch.object(scout, "_sleep",
                                  lambda seconds: polls.append(seconds)
                                  or (len(polls) >= 3 and scout.stop())):
            scout.run(interval=300.0)

        self.assertEqual(len(polls), 3)
        self.assertEqual(len(ran), 1,
                         "the bridge was re-read on every poll of a closed "
                         "window: %r" % (ran,))
        self.assertFalse(os.path.exists(handoff.borrow_path(self.root)))

    def test_the_scan_interval_is_the_publishing_interval_at_least(self):
        # `max` and not `min`: a short publishing interval must not buy a
        # short scan interval, because the scan is the part that is
        # visible on somebody's wireless controller.
        scout = self.scout()
        scout.run.__func__  # it is a method, not a stand-in
        for interval, expected in ((450.0, 450.0), (10.0, 300.0),
                                   (1200.0, 1200.0)):
            with self.subTest(interval=interval):
                scout._running = False
                scout.run(interval=interval)
                self.assertEqual(scout._scan_interval, expected)

    def test_the_radio_is_scanned_once_per_interval_and_not_per_publish(self):
        scout = self.scout(ssids=None)
        self.stuck()
        scanned = []

        def run(argv, **_kwargs):
            # Only `iw` is the radio scan; the bridge's forwarding table
            # is read every publish on purpose and is not a scan.
            if argv and argv[0] == "iw":
                scanned.append(argv)
            return 0, ""

        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run", run), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            for _ in range(5):
                scout.publish_once()
        self.assertEqual(len(scanned), 1,
                         "the radio was scanned once per publish: %d scans "
                         "for five publishes" % len(scanned))

    def test_a_cached_scan_is_still_published(self):
        scout = self.scout(ssids=[{"ssid": "GuestWifi", "open": True}])
        self.stuck()
        first = scout.publish_once()["tap"]["ssids"]
        second = scout.publish_once()["tap"]["ssids"]
        self.assertEqual(first, second)
        self.assertEqual(first, [{"ssid": "GuestWifi", "open": True}])


class TestTheRadioScan(ScoutCase):
    # Verbatim `iw dev wlan0 scan`, and the order is the whole point:
    # `capability:` is a fixed BSS field and comes **before** `SSID:`,
    # which is an information element. A fixture with SSID first -- which
    # is what this file shipped at first -- certifies a parser that reads
    # each network's capability off the *next* network's block and drops
    # the last SSID entirely. A review caught it; this is real output.
    OUTPUT = """BSS 00:11:22:33:44:55(on wlan0)
\tTSF: 1 usec (0d, 00:00:01)
\tfreq: 2412
\tbeacon interval: 100 TUs
\tcapability: ESS ShortSlotTime (0x0401)
\tsignal: -42.00 dBm
\tlast seen: 120 ms ago
\tSSID: GuestWifi
\tSupported rates: 1.0* 2.0* 5.5* 11.0*
BSS 66:77:88:99:aa:bb(on wlan0)
\tfreq: 2437
\tcapability: ESS Privacy ShortSlotTime (0x0411)
\tsignal: -55.00 dBm
\tSSID: CorpSecure
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
BSS cc:dd:ee:ff:00:11(on wlan0)
\tfreq: 5180
\tcapability: ESS (0x0401)
\tBSS Load:
\t\t * station count: 3
\t\t * channel utilisation: 12/255
\tsignal: -71.00 dBm
\tSSID: Visitors
BSS 22:33:44:55:66:77(on wlan0)
\tfreq: 5200
\tsignal: -88.00 dBm
\tSSID: CutShort
"""

    def test_it_reads_which_networks_are_open(self):
        scout = self.scout(ssids=None)
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda *a, **k: (0, self.OUTPUT)), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            self.assertEqual(
                scout._scan_ssids(),
                [{"ssid": "GuestWifi", "open": True},
                 {"ssid": "CorpSecure", "open": False},
                 {"ssid": "Visitors", "open": True}])

    def test_a_hidden_network_is_not_offered_as_an_ssid(self):
        # `SSID: ` with nothing after it is a hidden network. There is
        # nothing for `iw connect` to be given, so it is not a candidate.
        hidden = ("BSS 00:11:22:33:44:55(on wlan0)\n"
                  "\tcapability: ESS (0x0401)\n\tSSID: \n")
        scout = self.scout(ssids=None)
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda *a, **k: (0, hidden)), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            self.assertEqual(scout._scan_ssids(), [])

    def test_a_block_with_no_capability_line_is_not_guessed_at(self):
        # Truncated output -- the scan was cut short. "Probably open" is
        # not a thing this may answer: rung 3 would spend an attempt on it.
        partial = ("BSS 00:11:22:33:44:55(on wlan0)\n"
                   "\tSSID: GuestWifi\n")
        scout = self.scout(ssids=None)
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda *a, **k: (0, partial)), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            self.assertEqual(scout._scan_ssids(), [])

    def test_the_same_network_on_two_bands_is_offered_once(self):
        twice = ("BSS 00:11:22:33:44:55(on wlan0)\n"
                 "\tcapability: ESS (0x0401)\n\tSSID: GuestWifi\n"
                 "BSS 00:11:22:33:44:66(on wlan0)\n"
                 "\tcapability: ESS (0x0401)\n\tSSID: GuestWifi\n")
        scout = self.scout(ssids=None)
        with mock.patch.object(scout, "_radio_iface", lambda: "wlan0"), \
                mock.patch.object(scout, "_run",
                                  lambda *a, **k: (0, twice)), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            self.assertEqual(scout._scan_ssids(),
                             [{"ssid": "GuestWifi", "open": True}])

    def test_with_no_radio_it_scans_nothing(self):
        scout = self.scout(ssids=None)
        ran = []
        with mock.patch.object(scout, "_radio_iface", lambda: None), \
                mock.patch.object(scout, "_run",
                                  lambda *a, **k: ran.append(a) or (0, "")), \
                mock.patch.object(scout, "_scan_ssids",
                                  Scout._scan_ssids.__get__(scout)):
            self.assertEqual(scout._scan_ssids(), [])
            self.assertEqual(ran, [])


class TestItBringsNothingNewToInstall(unittest.TestCase):
    def test_its_requirements_name_only_what_the_implant_already_has(self):
        scout = (REPO_ROOT / "software" / "scout" / "requirements.txt")
        implant = (REPO_ROOT / "software" / "requirements.txt").read_text()
        for line in scout.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            self.assertIn(line, implant,
                          "%r is not already in software/requirements.txt, so "
                          "the scout would need an install the drop box has "
                          "not had" % line)

    def test_the_implants_own_requirements_have_not_grown(self):
        # The project's hard promise. The scout's file exists so that this
        # one does not have to change.
        implant = (REPO_ROOT / "software" / "requirements.txt").read_text()
        names = [line.split("#", 1)[0].strip().split(">")[0].split("=")[0]
                 for line in implant.splitlines()
                 if line.split("#", 1)[0].strip()]
        self.assertEqual(sorted(names),
                         ["colorama", "cryptography", "dnspython", "netifaces",
                          "numpy", "pyaudio", "pyyaml", "requests", "scapy"])


if __name__ == "__main__":
    unittest.main()
