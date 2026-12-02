#!/usr/bin/env python3
"""Tests for the listener console: the store, the boot pass, the routes, the view.

The console lets an operator create a listener that was in no
configuration file when the server started. Three things have to be true
for that to be worth having, and they are what this file holds:

* **What the console accepts, the next start accepts.** Two validators
  would drift, and the symptom would be a listener that worked until the
  server was restarted. So the create route and the boot path run the
  same `load_listeners` call over the same combined list.
* **A listener the console had running comes back running.** Nothing in
  this project has ever started a listener by itself, so this is new
  machinery and every failure mode of it is a silent dead socket unless
  somebody says otherwise.
* **The convenience file can never keep an operator out.** A
  `listeners.json` that cannot be read, or that a hand edit broke, is a
  warning and an empty list.
"""

import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from software.c2 import server as server_mod
from software.c2.listeners.registry import ListenerSpec


def _free_port() -> int:
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        probe.close()


def _entry(name, transport="https", port=None, enabled=False, **settings):
    """One `c2.listeners` entry, in the shape the store holds."""
    row = {
        "name": name,
        "transport": transport,
        "enabled": enabled,
        "bind_host": "127.0.0.1",
        "bind_port": port or _free_port(),
        "relay_url": "http://127.0.0.1:8443/api/v1/beacon",
    }
    if settings:
        row["settings"] = settings
    return row


def _yaml_config(*entries):
    return {"c2": {"listeners": list(entries)}}


class TestTheListenerStore(unittest.TestCase):
    """`data_dir/listeners.json`: the operator's half of the inventory.

    `configs/raccoon.yaml` is the deployment's half and is never written
    to by this software: it is a commented file, half documentation, and
    `yaml.safe_dump` would hand it back without a single comment. The
    operator's half goes where this server already keeps what it learns --
    beside `state.json` and `replay-floors.json`, owner-readable only,
    written through `os.replace`.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)

    def test_what_is_saved_comes_back(self):
        entries = [_entry("https-9001", port=9001),
                   _entry("smb-9002", transport="smb", port=9002)]
        server_mod.save_stored_listeners(self.dir, entries)

        self.assertEqual(server_mod.load_stored_listeners(self.dir), entries)

    def test_nothing_saved_is_an_empty_list(self):
        self.assertEqual(server_mod.load_stored_listeners(self.dir), [])

    def test_the_file_is_owner_only(self):
        server_mod.save_stored_listeners(self.dir, [_entry("https-9003")])

        path = self.dir / server_mod.LISTENER_STORE_FILE
        self.assertTrue(path.is_file())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600,
                         "a listener's bind address and relay URL describe "
                         "the deployment; this file is not for every user "
                         "on the host")

    def test_a_corrupt_file_is_a_warning_and_an_empty_list(self):
        (self.dir / server_mod.LISTENER_STORE_FILE).write_text("{ not json")

        with self.assertLogs("raccoon.c2", level="WARNING") as caught:
            self.assertEqual(server_mod.load_stored_listeners(self.dir), [])

        self.assertIn(server_mod.LISTENER_STORE_FILE,
                      " ".join(caught.output))

    def test_a_file_that_is_not_a_list_is_a_warning_and_an_empty_list(self):
        (self.dir / server_mod.LISTENER_STORE_FILE).write_text('{"a": 1}')

        with self.assertLogs("raccoon.c2", level="WARNING"):
            self.assertEqual(server_mod.load_stored_listeners(self.dir), [])

    def test_a_replaced_file_leaves_no_temporary_behind(self):
        server_mod.save_stored_listeners(self.dir, [_entry("https-9004")])
        server_mod.save_stored_listeners(self.dir, [_entry("https-9005")])

        left = sorted(p.name for p in self.dir.iterdir())
        self.assertEqual(left, [server_mod.LISTENER_STORE_FILE])


class TestTheTwoHalvesAreValidatedTogether(unittest.TestCase):
    """One `load_listeners` call over the YAML's entries and the store's.

    Every cross-entry rule the registry has -- a duplicate name, a
    wildcard bind colliding with a specific one, a relay URL on the port
    being bound -- only means anything if it is applied across both
    sources. A console that validated its own listeners alone would
    cheerfully create the second of two listeners on one port.
    """

    def test_the_yaml_and_the_store_arrive_as_one_set(self):
        specs = server_mod.specs_from(
            _yaml_config(_entry("from-yaml", port=9101)),
            [_entry("from-console", port=9102)])

        self.assertEqual(sorted(spec.name for spec in specs),
                         ["from-console", "from-yaml"])

    def test_origin_says_which_half_each_came_from(self):
        server_mod.specs_from(_yaml_config(_entry("from-yaml", port=9103)),
                              [_entry("from-console", port=9104)])

        self.assertEqual(server_mod.listener_origin.get("from-yaml"), "yaml")
        self.assertEqual(server_mod.listener_origin.get("from-console"),
                         "console")

    def test_a_stored_entry_duplicating_a_yaml_name_is_dropped(self):
        with self.assertLogs("raccoon.c2", level="WARNING") as caught:
            specs = server_mod.specs_from(
                _yaml_config(_entry("clash", port=9105)),
                [_entry("clash", port=9106)])

        self.assertEqual([spec.name for spec in specs], ["clash"])
        self.assertEqual(specs[0].bind_port, 9105, "the YAML's lost")
        self.assertIn("clash", " ".join(caught.output))

    def test_a_stored_entry_colliding_on_a_port_is_dropped(self):
        # The registry's own rule, and the one a hand-written form would
        # not think of: a wildcard bind collides with a specific one.
        yaml_entry = _entry("wild", port=9107)
        yaml_entry["bind_host"] = "0.0.0.0"
        with self.assertLogs("raccoon.c2", level="WARNING") as caught:
            specs = server_mod.specs_from(
                _yaml_config(yaml_entry),
                [_entry("specific", port=9107)])

        self.assertEqual([spec.name for spec in specs], ["wild"])
        self.assertIn("specific", " ".join(caught.output))

    def test_a_stored_entry_with_an_unknown_setting_does_not_stop_the_server(self):
        # A file written by an older version, or edited by hand. The
        # server starts; the entry does not.
        with self.assertLogs("raccoon.c2", level="WARNING") as caught:
            specs = server_mod.specs_from(
                _yaml_config(_entry("good", port=9108)),
                [_entry("bad", port=9109, pipe_name="not-for-https")])

        self.assertEqual([spec.name for spec in specs], ["good"])
        self.assertIn("pipe_name", " ".join(caught.output))

    def test_a_broken_yaml_entry_is_still_fatal(self):
        # The deployment's own half is not forgiven: a listener that was
        # silently not configured shows up as a beacon that never checks
        # in, which is the hardest failure here to attribute.
        with self.assertRaises(ValueError):
            server_mod.specs_from(
                _yaml_config(_entry("nameless", port=9110) | {"name": ""}),
                [])

    def test_no_config_and_no_store_is_no_specs(self):
        self.assertEqual(server_mod.specs_from(None, []), [])


class TestTheDnsTokenRuleHasOneHome(unittest.TestCase):
    """The refusal that used to live only in `main()`.

    `load_listeners` knows nothing about the listener token: the rule that
    a DNS listener needs one was a `parser.error` inside
    `_build_supervisor`. So the console could have created a DNS listener
    on a tokenless server, Create would have succeeded, and Start would
    have failed with a stderr tail -- which breaks the promise that what
    the console accepts, the next start accepts.
    """

    def _specs(self, transport):
        return [ListenerSpec(name="probe", transport=transport, enabled=True,
                             bind_host="127.0.0.1", bind_port=9201,
                             relay_url="http://127.0.0.1:8443/api/v1/beacon",
                             settings={"zone": "c2.test"}
                             if transport == "dns" else {})]

    def test_a_dns_listener_without_a_token_is_refused(self):
        refusal = server_mod.refuse_dns_without_token(self._specs("dns"), None)

        self.assertIsNotNone(refusal)
        self.assertIn("RACCOON_LISTENER_TOKEN", refusal)

    def test_a_dns_listener_with_a_token_is_fine(self):
        self.assertIsNone(
            server_mod.refuse_dns_without_token(self._specs("dns"), "t"))

    def test_another_transport_needs_no_token(self):
        self.assertIsNone(
            server_mod.refuse_dns_without_token(self._specs("https"), None))


class TestTheBannerAnHttpsListenerIsGiven(unittest.TestCase):
    """`server_banner()` against what the running server actually sends.

    The whole value of passing a banner to an https listener is that the
    listener answers under the same one as the server it fronts. A banner
    computed from a stale idea of werkzeug's format would be worse than
    none: it would be a difference a probe can see, written down in two
    places and checked in neither.
    """

    def test_it_is_the_banner_the_team_server_actually_sends(self):
        import http.client
        import logging

        from software.tests.test_listeners import _TaskingServer, _key_pair

        quiet = logging.getLogger("werkzeug")
        previous = quiet.level
        quiet.setLevel(logging.ERROR)
        self.addCleanup(quiet.setLevel, previous)
        raw, _b64 = _key_pair()
        env = _TaskingServer(raw, None)
        env.start()
        self.addCleanup(env.stop)

        conn = http.client.HTTPConnection("127.0.0.1", env.agent_port,
                                          timeout=5)
        try:
            conn.request("GET", "/nothing/here")
            sent = conn.getresponse().getheaders()
        finally:
            conn.close()
        headers = dict(sent)

        self.assertEqual(headers.get("Server"), server_mod.server_banner(),
                         "the banner handed to a listener is not the one "
                         "this server answers under")

    def test_the_supervisor_is_given_it(self):
        # And it reaches the child as a setting, which `test_listeners.py`
        # proves on a real process. Here: the wiring exists at all.
        import argparse

        parser = argparse.ArgumentParser()
        args = argparse.Namespace(config=None, no_manage_listeners=False)
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(directory), True)
        server_mod.save_stored_listeners(directory,
                                         [_entry("banner-probe")])

        supervisor = server_mod._build_supervisor(args, parser, directory)

        self.assertIsNotNone(supervisor, "the store alone built no "
                                         "supervisor, so a console "
                                         "listener would have nothing to "
                                         "be started by")
        self.addCleanup(supervisor.stop_all)
        self.assertEqual(supervisor.server_header, server_mod.server_banner())


class TestTheSupervisorIsBuiltFromBothHalves(unittest.TestCase):
    """A server started without `--config` still has an inventory.

    `_build_supervisor` returned `None` the moment `--config` was absent,
    which is the commonest deployment -- so the console would have had
    nothing to add a listener to, on exactly the servers most likely to
    want one. It reads the store too now, and the lazy imports stay
    honest: nothing is imported by a server with neither half.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        import argparse
        self.parser = argparse.ArgumentParser()
        self.args = argparse.Namespace(config=None, no_manage_listeners=False)

    def test_neither_half_builds_nothing(self):
        self.assertIsNone(server_mod._build_supervisor(
            self.args, self.parser, self.dir))

    def test_the_store_alone_builds_one(self):
        server_mod.save_stored_listeners(self.dir, [_entry("store-only")])

        supervisor = server_mod._build_supervisor(self.args, self.parser,
                                                  self.dir)

        self.assertIsNotNone(supervisor)
        self.addCleanup(supervisor.stop_all)
        self.assertEqual([row["name"] for row in supervisor.status()],
                         ["store-only"])
        self.assertEqual(server_mod.listener_origin["store-only"], "console")

    def test_a_dns_listener_in_the_store_without_a_token_is_fatal(self):
        # Same refusal as a configured one, from the one shared sentence.
        server_mod.save_stored_listeners(
            self.dir, [_entry("dns-store", transport="dns", port=9301,
                              zone="c2.test")])
        token = os.environ.pop("RACCOON_LISTENER_TOKEN", None)
        if token is not None:
            self.addCleanup(os.environ.__setitem__,
                            "RACCOON_LISTENER_TOKEN", token)

        # argparse writes its refusal to stderr on the way out. Captured,
        # because a test suite's output is read by people and a refusal
        # that was asked for is not news.
        import contextlib
        import io

        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            with self.assertRaises(SystemExit):
                server_mod._build_supervisor(self.args, self.parser, self.dir)

        self.assertIn("RACCOON_LISTENER_TOKEN", said.getvalue())


class TestComingBackAfterARestart(unittest.TestCase):
    """The boot pass, and the one thing it must never do: fail silently.

    Nothing in this project starts a listener by itself. `spec.enabled` is
    read in one place -- into the status row -- and `docs/LISTENERS.md`
    says what follows: a fresh checkout opens no socket. So a console
    listener coming back serving is new behaviour, and the likeliest way
    for it to go wrong is a port that is taken at boot. A server that
    started anyway and said nothing would leave an operator looking at a
    listener that is not there.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        server_mod.listener_boot_failures.clear()

    def _supervisor(self, *entries):
        from software.c2.listeners.supervisor import Supervisor

        specs = server_mod.specs_from(None, list(entries))
        supervisor = Supervisor(specs, listener_token="token-for-tests")
        self.addCleanup(supervisor.stop_all)
        return supervisor

    def test_a_stored_listener_marked_enabled_is_started(self):
        entry = _entry("boot-https", port=_free_port(), enabled=True)
        supervisor = self._supervisor(entry)

        refusals = server_mod.start_stored_listeners(supervisor, [entry])

        self.assertEqual(refusals, [])
        rows = {row["name"]: row for row in supervisor.status()}
        self.assertEqual(rows["boot-https"]["state"], "running")

    def test_a_stored_listener_not_marked_enabled_is_left_alone(self):
        entry = _entry("boot-off", port=_free_port(), enabled=False)
        supervisor = self._supervisor(entry)

        self.assertEqual(server_mod.start_stored_listeners(supervisor,
                                                           [entry]), [])

        rows = {row["name"]: row for row in supervisor.status()}
        self.assertEqual(rows["boot-off"]["state"], "stopped")

    def test_a_yaml_listener_marked_enabled_is_not_started(self):
        # Today's behaviour, deliberately kept: `enabled: true` in the
        # YAML binds nothing at boot, and changing that would open a port
        # on deployments that rely on it.
        entry = _entry("yaml-on", port=_free_port(), enabled=True)
        specs = server_mod.specs_from(_yaml_config(entry), [])
        from software.c2.listeners.supervisor import Supervisor
        supervisor = Supervisor(specs, listener_token="token-for-tests")
        self.addCleanup(supervisor.stop_all)

        # The boot pass is given the *store*, which is empty here.
        self.assertEqual(server_mod.start_stored_listeners(supervisor, []), [])

        rows = {row["name"]: row for row in supervisor.status()}
        self.assertEqual(rows["yaml-on"]["state"], "stopped")

    def test_a_port_taken_at_boot_is_reported_and_not_fatal(self):
        held = socket.socket()
        self.addCleanup(held.close)
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        taken = held.getsockname()[1]
        entry = _entry("boot-clash", port=taken, enabled=True)
        supervisor = self._supervisor(entry)

        refusals = server_mod.start_stored_listeners(supervisor, [entry])

        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("boot-clash", refusals[0])
        # And it is remembered, so the console can say it where the
        # operator is looking.
        self.assertIn("boot-clash", server_mod.listener_boot_failures)
        self.assertIn("boot-clash",
                      server_mod.listener_boot_failures["boot-clash"])

    def test_one_refusal_does_not_stop_the_next_listener(self):
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        bad = _entry("boot-bad", port=held.getsockname()[1], enabled=True)
        good = _entry("boot-good", port=_free_port(), enabled=True)
        supervisor = self._supervisor(bad, good)

        refusals = server_mod.start_stored_listeners(supervisor, [bad, good])

        self.assertEqual(len(refusals), 1, refusals)
        rows = {row["name"]: row for row in supervisor.status()}
        self.assertEqual(rows["boot-good"]["state"], "running")

    def test_the_refusal_reaches_the_event_log(self):
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        entry = _entry("boot-logged", port=held.getsockname()[1],
                       enabled=True)
        supervisor = self._supervisor(entry)
        before = len(server_mod.event_log)

        server_mod.start_stored_listeners(supervisor, [entry])

        added = server_mod.event_log[before:]
        self.assertTrue(added, "nothing was written to the event log")
        said = " ".join(item["msg"] for item in added)
        self.assertIn("boot-logged", said)


if __name__ == "__main__":
    unittest.main()
