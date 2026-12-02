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
import re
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


class TestTheDemoEnvironmentIsNotADifferentServer(unittest.TestCase):
    """The environment every first look and every figure comes from.

    `tools/demo_env.py` builds its own `Supervisor` rather than going
    through `_build_supervisor`, and it was built without a
    `server_header`. So every HTTPS listener in the demo environment
    answered with no `Server` header while the team server beside it
    answered `Werkzeug/3.1.8 Python/3.9.6` -- the one difference this
    transport exists not to have, in the one place somebody is most
    likely to look for it. Measured live on 2026-12-02 with `curl -X
    TRACE` against both sockets, after the review.
    """

    def test_it_hands_its_listeners_the_servers_own_banner(self):
        source = (Path(__file__).resolve().parents[2]
                  / "tools" / "demo_env.py").read_text()
        built = source[source.index("self.supervisor = Supervisor("):]
        built = built[:built.index("\n\n")]

        self.assertIn("server_header=", built,
                      "the demo environment's listeners answer under a "
                      "different banner from the server they front")

    def test_every_place_that_builds_one_passes_it(self):
        # Three call sites now: the startup path, the create route's
        # on-demand one, and the demo environment. A fourth that forgot
        # would be invisible until somebody ran curl against it.
        import re

        for where in (Path(__file__).resolve().parents[1] / "c2" / "server.py",
                      Path(__file__).resolve().parents[2] / "tools"
                      / "demo_env.py"):
            source = where.read_text()
            # A word boundary, or `CarrierSupervisor(` matches inside its
            # own name: the first version of this reported the carrier
            # supervisor, which takes no banner and should not.
            for found in re.finditer(r"(?<![A-Za-z])Supervisor\(", source):
                call = source[found.start():found.start() + 400]
                with self.subTest(file=where.name, at=found.start()):
                    self.assertIn("server_header", call,
                                  "a Supervisor is built without the "
                                  "banner its https children answer under")


class TestNothingIsLeftHoldingAPort(unittest.TestCase):
    """The listeners are children too, and now they start by themselves.

    `main()`'s teardown stopped the tunnel supervisor and the carrier
    supervisor and not the listener one. That was survivable while
    nothing started a listener on its own -- an orphan was something an
    operator had done by hand in that session. The boot pass makes it the
    routine cycle: boot, listeners bind, Ctrl-C, restart, and every port
    is held by an orphan serving under the *previous* control token while
    the console reports `stopped` with a bind error. A console that says
    `stopped` about a socket answering beacons is the lie this round was
    built to stop telling. Found by a reviewer on 2026-12-02.
    """

    def test_the_teardown_stops_the_listener_supervisor_too(self):
        source = (Path(__file__).resolve().parents[1]
                  / "c2" / "server.py").read_text()
        tail = source[source.index("servers[0].serve_forever()"):]
        teardown = tail[:tail.index("\ndef ")]

        # A count, and then the three names. Not `"%s.stop_all()" % which`
        # per supervisor, which is what this asserted first and what
        # `carrier_supervisor.stop_all()` satisfies for `supervisor` by
        # substring -- so the fence went on passing while the tunnel arm
        # was rewritten to read the app through a differently named local
        # and could have stopped calling anything at all.
        self.assertEqual(teardown.count(".stop_all()"), 3,
                         "the teardown makes %d stop_all calls; this "
                         "server spawns three kinds of child -- the "
                         "listeners, the tunnel server and the gsocket "
                         "carriers" % teardown.count(".stop_all()"))
        # Word-ish boundaries, because "supervisor" is a substring of
        # both of the other two names and a bare `assertIn` for it can
        # never fail. That is the second way this fence was accidentally
        # tautological in one day.
        for which in ("tunnel_supervisor", "carrier_supervisor",
                      "supervisor"):
            with self.subTest(supervisor=which):
                self.assertRegex(
                    teardown, r"(?<![A-Za-z_])%s(?![A-Za-z_])" % which,
                    "%s is not even mentioned where the team server "
                    "stops" % which)

    def test_it_reads_the_supervisor_the_routes_may_have_built(self):
        # `api_listener_create` builds one on demand when a server was
        # started with neither half, so the teardown has to read the
        # current value rather than the one `main` had at startup.
        source = (Path(__file__).resolve().parents[1]
                  / "c2" / "server.py").read_text()
        tail = source[source.index("servers[0].serve_forever()"):]
        teardown = tail[:tail.index("\ndef ")]

        self.assertIn("raccoon_supervisor", teardown,
                      "the teardown stops the supervisor main() built and "
                      "not the one a create may have added to")
        # And the route publishes it there, or the name in the teardown
        # would read correctly and find nothing.
        create = source[source.index("def api_listener_create("):]
        self.assertIn("app.raccoon_supervisor = supervisor",
                      create[:create.index("@app.route")],
                      "the create route builds a supervisor the teardown "
                      "cannot see")


class TestSigtermTakesTheListenersWithIt(unittest.TestCase):
    """How a service is actually stopped, and what that left behind.

    The teardown added earlier in this round lives in the `finally` after
    `serve_forever()`. That runs on Ctrl-C and **not** on SIGTERM: with
    no handler the interpreter dies where it stands, and every listener
    child survives -- holding its port and still answering beacons under
    the old control token.

    SIGTERM is not an edge case. It is what `systemctl stop`,
    `docker stop` and `pkill` send, and
    `services/raccoon-listener-https.service` carries `Restart=always`,
    so the cycle was: stop, children survive, restart, the boot pass
    fails on every port with *address already in use*, and the console
    reports `stopped` for sockets that are serving.

    Measured on 2026-12-02 after the merge: a server sent SIGTERM left its
    listener (pid 55085, ppid 55081) running. The property is held here by
    the thing that bites -- whether the port is still answering -- and not
    by counting processes: a `ps` without `-A` sees only the current
    session, and a detached server's children are elsewhere, which is how
    the first version of this test read zero and looked satisfied.
    """

    def setUp(self):
        self.root = str(Path(__file__).resolve().parents[2])
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)

    @staticmethod
    def _answers(port, timeout=1.5):
        """True if something is still serving HTTP on that port."""
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request("GET", "/")
            return conn.getresponse().status == 200
        except Exception:
            return False
        finally:
            conn.close()

    def test_a_terminated_server_leaves_no_listener_holding_a_port(self):
        import base64
        import signal
        import subprocess
        import time

        port = _free_port()
        server_mod.save_stored_listeners(self.dir, [
            _entry("sigterm-probe", port=port, enabled=True)])
        environment = dict(os.environ)
        environment["PYTHONPATH"] = self.root
        environment["PYTHONUNBUFFERED"] = "1"
        process = subprocess.Popen(
            [sys.executable, "-m", "software.c2.server",
             "--key", base64.b64encode(os.urandom(32)).decode(),
             "--token", "token-for-this-test",
             "--host", "127.0.0.1", "--port", str(_free_port()),
             "--operator-port", str(_free_port()),
             "--data-dir", str(self.dir)],
            cwd=self.root, env=environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)

        def teardown():
            if process.poll() is None:
                process.kill()
                process.wait(timeout=20)
            # Whatever is left on that port, in case this test is the
            # thing that failed.
            subprocess.run(["pkill", "-f", "--bind-port %d" % port],
                           capture_output=True)
        self.addCleanup(teardown)

        deadline = time.time() + 45
        while time.time() < deadline and not self._answers(port):
            if process.poll() is not None:
                self.fail("the server exited before its listener came up: %s"
                          % (process.stderr.read() or "")[-600:])
            time.sleep(0.3)
        self.assertTrue(self._answers(port),
                        "the boot pass never brought the stored listener "
                        "up, so this test would prove nothing")

        process.send_signal(signal.SIGTERM)
        process.wait(timeout=30)

        deadline = time.time() + 20
        while time.time() < deadline and self._answers(port):
            time.sleep(0.3)
        self.assertFalse(
            self._answers(port),
            "port %d is still being served after the team server was "
            "terminated: the listener outlived it, holding the port the "
            "next start needs and answering beacons under the old control "
            "token" % port)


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


class _ConsoleEnv:
    """A team server on two sockets, a data directory you can read, and
    optionally a supervisor that is already holding something."""

    def __init__(self, data_dir, *, yaml_entries=(), supervisor=None):
        self.data_dir = data_dir
        self.yaml_entries = list(yaml_entries)
        self.supervisor = supervisor
        self.env = None

    def start(self):
        import logging

        from software.tests.test_listeners import _TaskingServer, _key_pair

        self._quiet = logging.getLogger("werkzeug")
        self._previous = self._quiet.level
        self._quiet.setLevel(logging.ERROR)
        raw, _b64 = _key_pair()
        self.env = _TaskingServer(raw, "listener-token-for-tests",
                                  supervisor=self.supervisor,
                                  data_dir=self.data_dir)
        self.env.start()
        return self

    def stop(self):
        if self.env is not None:
            self.env.stop()
        self._quiet.setLevel(self._previous)

    # ── talking to it ──

    def call(self, path, *, method="GET", body=None, port=None,
             token="operator-token-for-tests"):
        import urllib.error
        import urllib.request

        url = "http://127.0.0.1:%d%s" % (port or self.env.operator_port, path)
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method)
        if token is not None:
            request.add_header("Authorization", "Bearer %s" % token)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw or b"{}")
            except ValueError:
                return exc.code, {"raw": raw.decode("utf-8", "replace")}

    def rows(self):
        status, body = self.call("/api/server/listeners")
        assert status == 200, (status, body)
        return {row["name"]: row for row in body["listeners"]}


class TestCreatingAListenerFromTheConsole(unittest.TestCase):
    """`POST /api/server/listeners`, and the refusals that matter.

    The promise this route makes is that what it accepts, the next start
    accepts -- so every refusal here is the registry's own sentence,
    unchanged, rather than a second opinion written in the route.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        server_mod.listener_boot_failures.clear()
        from software.c2.listeners.supervisor import Supervisor
        spec = ListenerSpec(name="from-yaml", transport="quic", enabled=False,
                            bind_host="127.0.0.1", bind_port=_free_port(),
                            relay_url="http://127.0.0.1:1/api/v1/beacon")
        self.yaml_entry = {
            "name": spec.name, "transport": spec.transport, "enabled": False,
            "bind_host": spec.bind_host, "bind_port": spec.bind_port,
            "relay_url": spec.relay_url,
        }
        self.supervisor = Supervisor([spec],
                                     listener_token="listener-token-for-tests",
                                     server_header=server_mod.server_banner())
        self.addCleanup(self.supervisor.stop_all)
        server_mod.specs_from(_yaml_config(self.yaml_entry), [])
        self.c2 = _ConsoleEnv(self.dir, supervisor=self.supervisor).start()
        self.addCleanup(self.c2.stop)

    def _create(self, **overrides):
        body = {"name": "made-https", "transport": "https",
                "bind_host": "127.0.0.1", "bind_port": _free_port()}
        body.update(overrides)
        return self.c2.call("/api/server/listeners", method="POST", body=body)

    def test_a_created_listener_appears_and_is_stored(self):
        status, body = self._create()

        self.assertEqual(status, 201, body)
        self.assertEqual(body["listener"]["name"], "made-https")
        self.assertEqual(body["listener"]["origin"], "console")
        self.assertIn("made-https", self.c2.rows())
        stored = server_mod.load_stored_listeners(self.dir)
        self.assertEqual([entry["name"] for entry in stored], ["made-https"])

    def test_the_relay_url_is_computed_when_it_is_not_given(self):
        _status, body = self._create()

        relay = body["listener"]["relay_url"]
        self.assertIn("/api/v1/beacon", relay)
        self.assertIn(str(self.c2.env.agent_port), relay)

    def test_a_dns_listener_gets_the_socket_root_not_the_beacon_path(self):
        # The asymmetry docs/LISTENERS.md records: the DNS listener reads
        # tasking from a route it appends itself.
        _status, body = self._create(name="made-dns", transport="dns",
                                     settings={"zone": "c2.test"})

        self.assertNotIn("/api/v1/beacon", body["listener"]["relay_url"])

    def test_create_and_start_starts_it(self):
        status, body = self._create(start=True)

        self.assertEqual(status, 201, body)
        self.assertEqual(body["listener"]["state"], "running")
        self.assertTrue(server_mod.load_stored_listeners(self.dir)[0]["enabled"],
                        "a listener that was started is not recorded as one "
                        "that should come back")

    def test_the_validators_sentence_comes_back_unchanged(self):
        status, body = self._create(name="from-yaml")

        self.assertEqual(status, 400, body)
        self.assertIn("from-yaml", body["error"])
        self.assertIn("called", body["error"],
                      "the message is not the registry's own")
        self.assertEqual(server_mod.load_stored_listeners(self.dir), [],
                         "a refused listener was stored anyway")

    def test_a_wildcard_colliding_with_a_specific_bind_is_refused(self):
        taken = self.yaml_entry["bind_port"]
        status, body = self._create(bind_host="0.0.0.0", bind_port=taken)

        self.assertEqual(status, 400, body)
        self.assertIn(str(taken), body["error"])

    def test_create_and_start_on_a_taken_port_keeps_the_entry(self):
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)

        status, body = self._create(bind_port=held.getsockname()[1],
                                    start=True)

        # Created, not started, and both facts are in the answer: a
        # listener on a privileged port may need its socket unit first,
        # and failing to start is not failing to create.
        self.assertEqual(status, 201, body)
        self.assertIn("made-https", self.c2.rows())
        self.assertNotEqual(body["listener"]["state"], "running")
        self.assertTrue(body.get("start_refused"),
                        "nothing in the answer says the start failed")
        self.assertIn("made-https", body["start_refused"])

    def test_a_dns_listener_is_refused_without_the_token(self):
        # The server under test has a listener token, so this asks the
        # shared refusal directly for the tokenless case; the route's own
        # path is the same sentence.
        from software.c2.listeners.registry import ListenerSpec as Spec

        specs = [Spec(name="x", transport="dns", enabled=True,
                      bind_host="127.0.0.1", bind_port=1,
                      relay_url="http://127.0.0.1:8443",
                      settings={"zone": "c2.test"})]
        self.assertIn("RACCOON_LISTENER_TOKEN",
                      server_mod.refuse_dns_without_token(specs, None))

    def test_the_reserved_name_is_refused(self):
        status, body = self._create(name=server_mod.BEACON_SOCKET_ROW)

        self.assertEqual(status, 400, body)
        self.assertIn(server_mod.BEACON_SOCKET_ROW, body["error"])

    def test_a_body_that_is_not_an_object_is_a_400(self):
        status, body = self.c2.call("/api/server/listeners", method="POST",
                                    body=["not", "an", "object"])

        self.assertEqual(status, 400, body)
        self.assertIn("error", body)

    def test_a_missing_field_is_a_400_naming_it(self):
        status, body = self.c2.call("/api/server/listeners", method="POST",
                                    body={"transport": "https"})

        self.assertEqual(status, 400, body)
        self.assertIn("name", body["error"])


class TestRemovingAListener(unittest.TestCase):

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        from software.c2.listeners.supervisor import Supervisor
        self.yaml_entry = _entry("kept-by-yaml", transport="quic")
        specs = server_mod.specs_from(_yaml_config(self.yaml_entry), [])
        self.supervisor = Supervisor(specs,
                                     listener_token="listener-token-for-tests")
        self.addCleanup(self.supervisor.stop_all)
        self.c2 = _ConsoleEnv(self.dir, supervisor=self.supervisor).start()
        self.addCleanup(self.c2.stop)

    def _make(self, **overrides):
        body = {"name": "removable", "transport": "https",
                "bind_host": "127.0.0.1", "bind_port": _free_port()}
        body.update(overrides)
        status, answer = self.c2.call("/api/server/listeners", method="POST",
                                      body=body)
        assert status == 201, (status, answer)
        return answer["listener"]

    def test_delete_takes_it_from_the_table_and_the_file(self):
        self._make()

        status, body = self.c2.call("/api/server/listeners/removable",
                                    method="DELETE")

        self.assertEqual(status, 200, body)
        self.assertNotIn("removable", self.c2.rows())
        self.assertEqual(server_mod.load_stored_listeners(self.dir), [])

    def test_delete_while_running_is_refused(self):
        self._make(start=True)

        status, body = self.c2.call("/api/server/listeners/removable",
                                    method="DELETE")

        self.assertEqual(status, 409, body)
        self.assertIn("stop", body["error"])
        self.assertIn("removable", self.c2.rows())

    def test_a_yaml_listener_cannot_be_removed_from_the_console(self):
        # It would come straight back on the next start, and the console
        # would have lied about what it did.
        status, body = self.c2.call("/api/server/listeners/kept-by-yaml",
                                    method="DELETE")

        self.assertEqual(status, 409, body)
        self.assertIn("raccoon.yaml", body["error"])
        self.assertIn("kept-by-yaml", self.c2.rows())

    def test_starting_one_later_records_that_it_should_come_back(self):
        """The headline goal, broken in the ordinary path.

        `enabled` was written only by a create that carried `start:
        true`, and `api_listener_action` touched the store not at all. So
        an operator who pressed Create and then Start -- which the
        two-button form makes the natural flow, and which the plan's own
        reasoning for two buttons assumes, because a privileged port may
        need its socket unit first -- lost the listener on the next
        restart with nothing saying so. Found by a reviewer on
        2026-12-02.
        """
        self._make()
        self.addCleanup(lambda: self.c2.call(
            "/api/server/listeners/removable/stop", method="POST"))

        status, body = self.c2.call("/api/server/listeners/removable/start",
                                    method="POST")

        self.assertEqual(status, 200, body)
        stored = server_mod.load_stored_listeners(self.dir)
        self.assertTrue(stored[0]["enabled"],
                        "a listener started from the console is not "
                        "recorded as one that should come back")

    def test_stopping_one_records_that_it_should_not(self):
        # The worse half of the same defect: `enabled` stayed true after a
        # Stop, so a port an operator deliberately closed was re-opened at
        # the next boot. An unexpected listening socket on a C2 front
        # door.
        self._make(start=True)

        status, body = self.c2.call("/api/server/listeners/removable/stop",
                                    method="POST")

        self.assertEqual(status, 200, body)
        stored = server_mod.load_stored_listeners(self.dir)
        self.assertFalse(stored[0]["enabled"],
                         "a listener an operator stopped would bind again "
                         "at the next boot")

    def test_a_yaml_listener_started_from_the_console_stays_out_of_the_store(self):
        # The store is the console's own half. Starting a configured
        # listener must not quietly make a copy of it there, or removing
        # it from the file would stop working.
        status, _body = self.c2.call(
            "/api/server/listeners/kept-by-yaml/start", method="POST")
        self.addCleanup(lambda: self.c2.call(
            "/api/server/listeners/kept-by-yaml/stop", method="POST"))

        self.assertEqual(status, 200)
        self.assertEqual(server_mod.load_stored_listeners(self.dir), [])

    def test_delete_of_an_unknown_name_is_404(self):
        status, body = self.c2.call("/api/server/listeners/never-made",
                                    method="DELETE")

        self.assertEqual(status, 404, body)
        self.assertIn("never-made", body["error"])


class TestWhatTheRowsSay(unittest.TestCase):

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        from software.c2.listeners.supervisor import Supervisor
        self.yaml_entry = _entry("rows-dns", transport="dns",
                                 zone="c2.example.com")
        specs = server_mod.specs_from(_yaml_config(self.yaml_entry), [])
        self.supervisor = Supervisor(specs,
                                     listener_token="listener-token-for-tests")
        self.addCleanup(self.supervisor.stop_all)
        self.c2 = _ConsoleEnv(self.dir, supervisor=self.supervisor).start()
        self.addCleanup(self.c2.stop)

    def test_a_row_carries_the_settings_the_payload_form_needs(self):
        # The gap this whole round started from: the DNS zone and the SMB
        # pipe name are what the Beacon Generator asks an operator to
        # type, and they were in no answer this server gave.
        row = self.c2.rows()["rows-dns"]

        self.assertEqual(row["settings"]["zone"], "c2.example.com")
        self.assertIn("/api/v1/dns", row["relay_url"] + "/api/v1/dns")
        self.assertEqual(row["origin"], "yaml")

    def test_row_zero_is_the_servers_own_socket(self):
        rows = self.c2.rows()

        self.assertIn(server_mod.BEACON_SOCKET_ROW, rows)
        row = rows[server_mod.BEACON_SOCKET_ROW]
        self.assertEqual(row["transport"], "https")
        self.assertEqual(row["state"], "running")
        self.assertEqual(row["bind_port"], self.c2.env.agent_port)
        self.assertTrue(row["builtin"])
        self.assertFalse(row["can_control"],
                         "a row that cannot be started or stopped must not "
                         "look like one that can")
        self.assertEqual(row["origin"], "launch flag")

    def test_row_zero_is_first(self):
        _status, body = self.c2.call("/api/server/listeners")

        self.assertEqual(body["listeners"][0]["name"],
                         server_mod.BEACON_SOCKET_ROW)

    def test_a_boot_failure_is_in_the_row(self):
        server_mod.listener_boot_failures["rows-dns"] = "a port was taken"
        self.addCleanup(server_mod.listener_boot_failures.clear)

        row = self.c2.rows()["rows-dns"]

        self.assertIn("a port was taken", row["detail"])


class TestACreateOnAServerWithoutAConfig(unittest.TestCase):
    """The commonest deployment: no `--config`, so no supervisor at all.

    `_build_supervisor` answered `None` there, and `create_app` was handed
    that, so the console's New would have had nothing to act on. The route
    builds one on demand -- which keeps the lazy-import promise literally
    true, because an operator pressing New is a deployment asking to
    manage listeners.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.c2 = _ConsoleEnv(self.dir, supervisor=None).start()
        self.addCleanup(self.c2.stop)

    def test_the_empty_state_points_at_the_console_not_the_yaml(self):
        """The sentence the spec quotes as evidence of the problem.

        *"Add a c2.listeners block to raccoon.yaml and restart the team
        server"* was the panel's whole answer, and it is what this round
        exists to replace. An operator opening the console on a bare
        server -- the case this class was written to make work -- was
        still being told to edit a file and restart. Found by a reviewer
        on 2026-12-02: the fence for this moved and the wording did not.
        """
        _status, body = self.c2.call("/api/server/listeners")

        names = [row["name"] for row in body["listeners"]]
        self.assertEqual(names, [server_mod.BEACON_SOCKET_ROW],
                         "a server with no listeners should show only its "
                         "own socket")
        detail = body["detail"]
        self.assertNotIn("restart the team server", detail,
                         "the empty state still tells the operator to "
                         "restart, which is what New listener is for")
        self.assertIn("New listener", detail,
                      "the empty state does not say what to do instead")
        # The file is still named -- a deployment's own listeners belong
        # there -- but as the other half, not as the only way.
        self.assertIn("raccoon.yaml", detail)

    def test_a_create_builds_the_supervisor_and_works(self):
        status, body = self.c2.call(
            "/api/server/listeners", method="POST",
            body={"name": "first-ever", "transport": "https",
                  "bind_host": "127.0.0.1", "bind_port": _free_port()})

        self.assertEqual(status, 201, body)
        self.assertIn("first-ever", self.c2.rows())
        self.assertEqual(server_mod.load_stored_listeners(self.dir)[0]["name"],
                         "first-ever")

    def test_starting_it_afterwards_works_too(self):
        self.c2.call("/api/server/listeners", method="POST",
                     body={"name": "second-ever", "transport": "https",
                           "bind_host": "127.0.0.1",
                           "bind_port": _free_port()})

        status, body = self.c2.call(
            "/api/server/listeners/second-ever/start", method="POST")

        self.assertEqual(status, 200, body)
        self.assertEqual(self.c2.rows()["second-ever"]["state"], "running")
        self.addCleanup(lambda: self.c2.call(
            "/api/server/listeners/second-ever/stop", method="POST"))


class TestTheCertificateRoute(unittest.TestCase):

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.c2 = _ConsoleEnv(self.dir, supervisor=None).start()
        self.addCleanup(self.c2.stop)

    def test_it_answers_two_paths_and_no_key_material(self):
        status, body = self.c2.call("/api/server/listeners/certificate",
                                    method="POST")

        self.assertEqual(status, 200, body)
        cert, key = Path(body["cert_file"]), Path(body["key_file"])
        self.assertTrue(cert.is_file() and key.is_file())
        said = json.dumps(body)
        self.assertNotIn("BEGIN", said,
                         "key material came back in the answer")
        self.assertNotIn("PRIVATE", said)

    def test_a_second_pair_does_not_overwrite_the_first(self):
        """One fixed pair of names silently broke pinned beacons.

        The page mints *before* it POSTs the create, so a create refused
        for a duplicate name or a port collision had already replaced the
        pair every other HTTPS listener points at. The beacon supports
        certificate pinning, so a beacon built against a listener's
        pinned self-signed certificate stops checking in -- silently --
        after an unrelated, refused New listener. Found by a reviewer on
        2026-12-02.
        """
        _s1, first = self.c2.call("/api/server/listeners/certificate",
                                  method="POST")
        before = Path(first["cert_file"]).read_bytes()

        _s2, second = self.c2.call("/api/server/listeners/certificate",
                                   method="POST")

        self.assertNotEqual(first["cert_file"], second["cert_file"],
                            "the second mint took the first one's name")
        self.assertEqual(Path(first["cert_file"]).read_bytes(), before,
                         "a listener already serving this pair had its "
                         "certificate replaced under it")
        self.assertTrue(Path(second["cert_file"]).is_file())

    def test_both_files_are_owner_only(self):
        _status, body = self.c2.call("/api/server/listeners/certificate",
                                     method="POST")

        for which in ("cert_file", "key_file"):
            with self.subTest(file=which):
                mode = os.stat(body[which]).st_mode & 0o777
                self.assertEqual(mode, 0o600)

    def test_the_pair_serves_tls(self):
        from software.c2.listeners.https import HttpsListener

        _status, body = self.c2.call("/api/server/listeners/certificate",
                                     method="POST")
        listener = HttpsListener("127.0.0.1", 0,
                                 relay_url="http://127.0.0.1:1/api/v1/beacon",
                                 cert_file=body["cert_file"],
                                 key_file=body["key_file"])
        self.addCleanup(listener.shutdown)
        listener.start()
        self.assertTrue(listener.address[1])


class TestTheNewRoutesAreOperatorSocketOnly(unittest.TestCase):
    """The property a new route erodes first.

    The agent socket serves the beacon endpoint and the DNS tasking route
    and nothing else; everything else there gets the cover answer. That
    matters more for these three than for most, because they start
    processes and write files.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.c2 = _ConsoleEnv(self.dir, supervisor=None).start()
        self.addCleanup(self.c2.stop)

    def test_the_agent_socket_answers_cover_to_all_of_them(self):
        cases = [("/api/server/listeners", "GET"),
                 ("/api/server/listeners", "POST"),
                 ("/api/server/listeners/x", "DELETE"),
                 ("/api/server/listeners/certificate", "POST")]
        for path, method in cases:
            with self.subTest(path=path, method=method):
                status, body = self.c2.call(path, method=method,
                                            port=self.c2.env.agent_port,
                                            body={} if method == "POST"
                                            else None)
                self.assertEqual(status, 200)
                self.assertEqual(body, {"status": "ok", "version": "2.1.0"},
                                 "the agent socket answered something other "
                                 "than the cover answer")

    def test_without_a_token_they_refuse(self):
        for path, method in [("/api/server/listeners", "POST"),
                             ("/api/server/listeners/x", "DELETE"),
                             ("/api/server/listeners/certificate", "POST")]:
            with self.subTest(path=path, method=method):
                status, _body = self.c2.call(path, method=method, token=None,
                                             body={} if method == "POST"
                                             else None)
                self.assertIn(status, (401, 403, 429))


# ── The view ──
#
# The page is read as the server serves it, and its pure functions are run
# in node where one is available: a claim about what a row draws is worth
# more when the row is drawn.

_PAGE = None


def _page():
    global _PAGE
    if _PAGE is None:
        from software.tests.test_listeners import _served_page
        _PAGE = _served_page()
    return _PAGE


def _script():
    page = _page()
    at = page.index("\n<script>\n") + len("\n<script>\n")
    return page[at:page.index("</script>", at)]


def _function(name, source=None):
    """One function out of the page, by name, with its body."""
    text = source if source is not None else _script()
    found = re.search(r"\n(?:async )?function %s\(.*?\n\}\n" % name,
                      text, re.S)
    if found is None:
        raise AssertionError("the page has no function %s" % name)
    return found.group(0)


def _parent_stack_of(page, element_id):
    """The open-tag stack above the element with that id, outermost first.

    A real parse and not a regex: "is this element inside that one" is a
    question about structure, and the structure is the whole claim here.
    """
    from html.parser import HTMLParser

    class _Finder(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.stack = []
            self.found = None

        def handle_starttag(self, tag, attrs):
            attributes = dict(attrs)
            if attributes.get("id") == element_id and self.found is None:
                self.found = list(self.stack)
            if tag not in ("br", "img", "input", "meta", "link", "hr",
                           "use", "path", "circle", "rect", "line",
                           "polyline", "polygon", "ellipse", "stop"):
                self.stack.append((tag, attributes.get("id"),
                                   attributes.get("class")))

        def handle_endtag(self, tag):
            for index in range(len(self.stack) - 1, -1, -1):
                if self.stack[index][0] == tag:
                    del self.stack[index:]
                    break

    finder = _Finder()
    finder.feed(page)
    return finder.found


class TestWhereTheConsoleLives(unittest.TestCase):
    """A sibling of `#content`, not a child of it.

    `renderAgentView` assigns `#content.innerHTML` wholesale on every
    agent click -- that assignment is where the agent header, the action
    toolbar, the terminal and the input bar come from -- and `#content` is
    an empty div until an agent is selected. So a console drawn inside it
    would be wiped by selecting an agent and would not exist at all before
    the first one is selected, which is exactly when an operator needs to
    create a listener.

    The operator shell met this first and solved it the same way: its own
    element under `.main`, shown by hiding `#content`.
    """

    def test_the_console_is_under_main_and_outside_content(self):
        stack = _parent_stack_of(_page(), "listener-view")

        self.assertIsNotNone(stack, "the page has no #listener-view")
        classes = [item[2] or "" for item in stack]
        ids = [item[1] for item in stack]
        self.assertTrue(any("main" in name.split() for name in classes),
                        "#listener-view is not inside .main: %s" % classes)
        self.assertNotIn("content", ids,
                         "#listener-view is inside #content, which "
                         "renderAgentView rewrites on every agent click")

    def test_the_console_touches_content_only_through_display(self):
        """Review Focus 4, as far as it can be held without a DOM.

        The property: selecting an agent while the console is open, then
        switching back to Terminal, gives the agent view exactly as
        `renderAgentView` left it. There is no DOM runner in this
        repository -- `test_tunnel_gui.py` says so where it stops at
        source order for the same reason -- and `renderAgentView` needs
        one. So this holds the thing the property rests on instead:
        nothing in the console writes into `#content` at all beyond its
        `display`, which is what makes `renderAgentView` the only writer
        and its last write the one that survives.
        """
        console = _script()[_script().index(
            "// \u2500\u2500 The listener console \u2500\u2500"):]
        console = console[:console.index(
            "// \u2500\u2500 The operator shell \u2500\u2500")]

        for writer in ("innerHTML", "remove()", "appendChild", "replaceWith"):
            with self.subTest(writer=writer):
                for line in console.splitlines():
                    stripped = line.strip()
                    if stripped.startswith(("//", "*", "/*")):
                        # The comments explain the very thing being
                        # forbidden, which is the fourth time on these two
                        # branches that a check for a construct fired on
                        # the prose explaining it.
                        continue
                    if "content" not in line:
                        continue
                    self.assertNotIn(
                        writer, line,
                        "the console reaches into #content with %s, so the "
                        "agent view cannot come back as renderAgentView "
                        "left it: %s" % (writer, line.strip()))
        show = _function("showListenerConsole")
        hide = _function("hideListenerConsole")
        self.assertIn("content.style.display", show)
        self.assertIn("content.style.display", hide)

    def test_the_console_needs_no_selected_agent(self):
        body = _function("showListenerConsole") + _function("drawListenerRows")

        self.assertNotIn("selectedAgent", body,
                         "the console reads the selected agent, so it would "
                         "be unusable on the server where an operator most "
                         "needs it: one with nothing checked in yet")

    def test_the_header_button_opens_the_console(self):
        page = _page()

        self.assertIn("showListenerConsole()", page)
        self.assertNotIn("showListeners()", page,
                         "the header still opens the old overlay")

    def test_the_old_overlay_is_gone(self):
        script = _script()

        for name in ("function showListeners(", "function drawListeners("):
            with self.subTest(name=name):
                self.assertNotIn(name, script)


# Everything `listenerRowHtml` calls, so a row can be drawn in node.
_ROW_FUNCTIONS = ["listenerHealth", "listenerWhere", "listenerDetailOf",
                  "listenerUptime", "listenerRowHtml"]


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestWhatARowDraws(unittest.TestCase):
    """The row builders, run.

    These are the functions an operator reads the table through, so the
    claims about them are made by running them rather than by reading
    them.
    """

    def _run(self, names, call):
        import subprocess

        pieces = "".join(_function(name) for name in names)
        script = (
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;')"
            ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;')"
            ".replace(/'/g,'&#39;');\n"
            "const ico = (n, c) => '<svg class=\"ico' + (c ? ' '+c : '')"
            " + '\" aria-hidden=\"true\"><use href=\"#i-' + n"
            " + '\"></use></svg>';\n"
            "const timeSince = () => 'just now';\n"
            + pieces
            + "process.stdout.write(JSON.stringify(%s));\n" % call)
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        if done.returncode != 0:
            raise AssertionError(done.stderr)
        return json.loads(done.stdout)

    def _row(self, **overrides):
        row = {"name": "https-443", "transport": "https",
               "bind_host": "0.0.0.0", "bind_port": 443, "state": "running",
               "pid": 4242, "detail": "up for 12s",
               "counters": {"requests_seen": 7, "exchanges_completed": 3},
               "can_control": True, "builtin": False, "origin": "console",
               "relay_url": "http://127.0.0.1:8443/api/v1/beacon",
               "settings": {}}
        row.update(overrides)
        return row

    def test_a_controllable_row_draws_its_controls(self):
        html = self._run(_ROW_FUNCTIONS,
                         "listenerRowHtml(%s, null)" % json.dumps(self._row()))

        self.assertIn("https-443", html)
        self.assertIn("data-listener-row", html)

    def test_row_zero_draws_no_control(self):
        builtin = self._row(name="this-server", builtin=True,
                            can_control=False, origin="launch flag")
        html = self._run(_ROW_FUNCTIONS,
                         "listenerRowHtml(%s, null)" % json.dumps(builtin))

        self.assertNotIn("<button", html,
                         "the built-in row offers a control that cannot "
                         "work, which is worse than offering none")
        self.assertIn("built in", html.lower())

    def test_the_transport_cell_carries_the_value_a_payload_needs(self):
        dns = self._row(name="dns-53", transport="dns",
                        settings={"zone": "c2.example.com"})
        html = self._run(_ROW_FUNCTIONS,
                         "listenerRowHtml(%s, null)" % json.dumps(dns))

        self.assertIn("c2.example.com", html,
                      "the zone is what the Beacon Generator asks for and "
                      "the reason this round started")

    def test_the_four_health_states(self):
        cases = {
            "running-answering": self._row(state="running",
                                           detail="up for 9s"),
            "running-silent": self._row(
                state="running",
                detail="running, but its control socket did not answer"),
            "died": self._row(state="died", detail="exit code 1"),
            "stopped": self._row(state="stopped",
                                 detail="configured, not started"),
            "unmanaged": self._row(state="unmanaged", can_control=False),
        }
        got = self._run(_ROW_FUNCTIONS, "[%s]" % ", ".join(
            "listenerHealth(%s)" % json.dumps(row)
            for row in cases.values()))

        tones = [item["tone"] for item in got]
        self.assertEqual(tones, ["up", "quiet", "down", "idle", "idle"],
                         dict(zip(cases, tones)))
        for item in got:
            with self.subTest(tone=item["tone"]):
                self.assertTrue(item["label"],
                                "a colour with no word beside it is a "
                                "colour an operator has to learn")

    def test_a_hostile_name_stays_text(self):
        # A listener's name comes from a configuration file and its detail
        # from a child process. Same rule as the file browser: there is no
        # context in which either is markup.
        row = self._row(name="<img src=x onerror=alert(1)>",
                        detail="</td><script>alert(2)</script>")
        html = self._run(_ROW_FUNCTIONS,
                         "listenerRowHtml(%s, null)" % json.dumps(row))

        self.assertNotIn("<img", html)
        self.assertNotIn("<script", html)
        self.assertIn("&lt;img", html)


class TestTheTableReadsWhatTheApiAnswers(unittest.TestCase):
    """No column backed by a field that is not in the answer.

    The first draft of this console had two: `BEACONS` and `NEXT`, for
    which the server records nothing. A column with no data behind it is
    worse than a missing one, so this reads the fields the page asks for
    and the fields a live answer carries, and compares them.
    """

    def test_every_field_the_row_builder_reads_is_in_the_answer(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(directory), True)
        from software.c2.listeners.supervisor import Supervisor
        entry = _entry("reads-dns", transport="dns", zone="c2.test")
        specs = server_mod.specs_from(_yaml_config(entry), [])
        supervisor = Supervisor(specs, listener_token="t")
        self.addCleanup(supervisor.stop_all)
        c2 = _ConsoleEnv(directory, supervisor=supervisor).start()
        self.addCleanup(c2.stop)
        answered = set()
        for row in c2.call("/api/server/listeners")[1]["listeners"]:
            answered |= set(row)

        body = "".join(_function(name) for name in _ROW_FUNCTIONS)
        read = set(re.findall(r"\brow\.([a-zA-Z_]+)", body))

        self.assertTrue(read, "the row builder reads no field at all")
        self.assertEqual(read - answered, set(),
                         "the table draws %s, which no answer carries"
                         % sorted(read - answered))


class TestTheConsolesControls(unittest.TestCase):

    def test_restart_is_a_stop_then_a_start(self):
        body = _function("listenerRestart")

        # By the calls and not by the words: `listenerRestart` has
        # "start" inside its own name, which is how the first version of
        # this test passed on the wrong thing.
        stop_at = body.index('listenerAction("stop")')
        start_at = body.index('listenerAction("start")')
        self.assertLess(stop_at, start_at,
                        "restart starts before it stops")
        self.assertNotIn("restart\"", body,
                         "the page asks the route for a verb it does not "
                         "have: the route takes start and stop, and the "
                         "comment there says why a third would cost more "
                         "than it is worth")

    def test_the_sort_headers_do_something(self):
        # Found by reading the page back: the header cells had
        # `cursor:pointer` and `data-lc-sort`, `drawListenerRows` sorted
        # by `listenerSort`, and nothing ever set it. A column that
        # invites a click and does nothing is worse than one that does
        # not invite it.
        script = _script()
        draw = _function("drawListenerRows")
        bind = _function("listenerBindSortHeaders")

        self.assertIn("data-lc-sort", bind)
        self.assertIn("listenerSortBy(", bind)
        self.assertIn("listenerSort", draw)
        self.assertIn("listenerBindSortHeaders()",
                      _function("showListenerConsole"))
        # Bound once, or every poll would stack a handler per tick.
        self.assertIn("sortBound", bind)

    def test_the_new_form_asks_for_two_things_outside_the_fold(self):
        body = _function("showListenerNew")

        fold = body.index("<details")
        self.assertIn("lc-new-port", body[:fold],
                      "the port is behind the fold, so quick setup is not "
                      "quick")
        self.assertIn("lc-new-transport", body[:fold])
        for folded in ("lc-new-host", "lc-new-relay", "lc-new-cap"):
            with self.subTest(field=folded):
                self.assertGreater(body.index(folded), fold,
                                   "%s is outside the fold" % folded)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_form_proposes_a_name(self):
        # Run, not read. The first version asserted that the words
        # "transport" and "port" appeared in a function whose signature is
        # `(transport, port)`, so `return "";` passed it -- and nothing
        # anywhere held the shape the spec names. Found by a reviewer on
        # 2026-12-02.
        import subprocess

        script = (_function("listenerProposedName")
                  + "process.stdout.write(JSON.stringify(["
                    "listenerProposedName('https', 8444),"
                    "listenerProposedName('dns', '53'),"
                    "listenerProposedName('smb', ''),"
                    "listenerProposedName('', 443),"
                    "listenerProposedName('ht tps', '4 43')]));\n")
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)

        self.assertEqual(json.loads(done.stdout),
                         ["https-8444", "dns-53", "smb", "-443", "https-443"])

    def test_the_form_says_what_it_cannot_fix_on_an_ssl_server(self):
        # The form is the two functions together: one draws it, the other
        # fills it in whenever a field changes.
        body = (_function("showListenerNew")
                + _function("listenerNewChanged"))

        self.assertIn("cfg.ssl", body)
        self.assertIn("verif", body.lower(),
                      "the form does not mention that the relay verifies "
                      "the chain, so an --ssl deployment gets a listener "
                      "whose every relay fails")

    def test_create_and_create_and_start_are_two_buttons(self):
        body = _function("showListenerNew")

        self.assertIn("listenerCreate(false)", body)
        self.assertIn("listenerCreate(true)", body)


class TestTheHeaderSaysWhatIsUp(unittest.TestCase):
    """One pill per listener, and the next check-in.

    The pills are the only part of this console an operator sees without
    opening it, so they carry the health dot and the detail behind a
    hover. The countdown is not a listener's: check-ins belong to agents,
    and the server records no transport on an agent -- so it goes where
    its data is, which is the fleet.
    """

    def _pills(self, rows):
        """`listenerDrawPills` run against a stub of the one node it writes."""
        import subprocess

        script = (
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;')"
            ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;')"
            ".replace(/'/g,'&#39;');\n"
            "const box = {innerHTML: '', querySelectorAll: () => []};\n"
            "const document = {getElementById: id =>"
            " id === 'listener-pills' ? box : null};\n"
            + _function("listenerHealth")
            + _function("listenerPillTitle")
            + _function("listenerDrawPills")
            + "const PILL_LIMIT = 4;\n"
            + "listenerDrawPills(%s);\n"
              "process.stdout.write(box.innerHTML);\n" % json.dumps(rows))
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        if done.returncode != 0:
            raise AssertionError(done.stderr)
        return done.stdout

    def _pill_row(self, name, **overrides):
        row = {"name": name, "transport": "https", "bind_host": "0.0.0.0",
               "bind_port": 443, "state": "running", "detail": "up for 3s",
               "counters": {"requests_seen": 4}, "can_control": True,
               "builtin": False, "origin": "console", "identity": "",
               "uptime": 3}
        row.update(overrides)
        return row

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_one_pill_per_listener_with_a_health_dot(self):
        # Run, not read: four string searches in the source would not
        # notice a pill row that renders nothing at all.
        html = self._pills([self._pill_row("a"),
                            self._pill_row("b", state="died",
                                           detail="exit code 1")])

        self.assertEqual(html.count("lc-pill"), 2)
        self.assertIn("lc-dot up", html)
        self.assertIn("lc-dot down", html)
        self.assertIn("data-listener-pill=\"a\"", html)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_builtin_row_gets_no_pill_when_it_is_drawn(self):
        html = self._pills([self._pill_row("this-server", builtin=True),
                            self._pill_row("real")])

        self.assertEqual(html.count("lc-pill"), 1)
        self.assertNotIn("this-server", html)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_past_the_limit_the_pills_become_one(self):
        html = self._pills([self._pill_row("a"), self._pill_row("b"),
                            self._pill_row("c"), self._pill_row("d"),
                            self._pill_row("e", state="stopped",
                                           detail="configured, not started")])

        self.assertEqual(html.count("lc-pill"), 1,
                         "five listeners drew five pills, which pushes the "
                         "header's buttons off a narrow window")
        self.assertIn("4/5 listeners", html)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_nothing_configured_draws_nothing(self):
        self.assertEqual(self._pills([self._pill_row("x", builtin=True)]), "")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_hostile_listener_name_stays_text_in_a_pill(self):
        html = self._pills([self._pill_row(
            '<img src=x onerror=alert(1)>', detail='"><script>x</script>')])

        self.assertNotIn("<img", html)
        self.assertNotIn("<script", html)

    def test_the_pill_uses_the_tables_own_health(self):
        body = _function("listenerDrawPills")

        self.assertIn("listenerHealth", body,
                      "the pill invents its own colours instead of using "
                      "the four the table uses")

    def test_a_pill_carries_its_counters_and_reason(self):
        body = _function("listenerPillTitle")

        for field in ("counters", "detail"):
            with self.subTest(field=field):
                self.assertIn(field, body)

    def test_clicking_a_pill_opens_the_console_at_that_row(self):
        body = _function("listenerDrawPills")

        self.assertIn("showListenerConsole(", body)

    def test_the_builtin_row_gets_no_pill(self):
        # It is always up as long as the page is loaded at all, so a pill
        # for it would be a light that can never go out.
        body = _function("listenerDrawPills")

        self.assertIn("builtin", body)

    def test_the_limit_is_declared_where_it_can_be_read(self):
        self.assertIn("PILL_LIMIT",
                      _script().split("function listenerDrawPills")[0],
                      "the limit is not declared where it can be read")

    def test_the_countdown_is_the_next_due_check_in(self):
        body = _function("nextCheckIn")

        self.assertIn("last_seen", body)
        self.assertIn("interval", body)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_countdown_runs(self):
        import subprocess

        script = (_function("nextCheckIn")
                  + "const now = Date.parse('2026-12-02T12:00:00Z');\n"
                    "const out = nextCheckIn([\n"
                    "  {last_seen: '2026-12-02T11:59:30Z', interval: 60},\n"
                    "  {last_seen: '2026-12-02T11:58:00Z', interval: 300}\n"
                    "], now);\n"
                    "const none = nextCheckIn([], now);\n"
                    "const late = nextCheckIn("
                    "[{last_seen: '2026-12-02T11:00:00Z', interval: 60}], now);\n"
                    "process.stdout.write(JSON.stringify("
                    "{out: out, none: none, late: late}));\n")
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)

        # The soonest of the two: one is due in 30 s, the other in 300.
        self.assertEqual(got["out"]["seconds"], 30)
        self.assertFalse(got["out"]["overdue"])
        self.assertIsNone(got["none"])
        # Overdue is said, not shown as a negative number.
        self.assertTrue(got["late"]["overdue"])
        self.assertEqual(got["late"]["seconds"], 0)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_one_overdue_agent_does_not_hide_the_next_check_in(self):
        """The figure found this one.

        Taking the minimum over every agent meant a single dead agent held
        the header at "overdue" for as long as it stayed dead -- which is
        most of the time an agent is dead. Four agents about to check in
        and one that never would read as "overdue", so the one number an
        operator reads to decide whether to wait said nothing.
        """
        import subprocess

        script = (_function("nextCheckIn")
                  + "const now = Date.parse('2026-12-02T12:00:00Z');\n"
                    "const out = nextCheckIn([\n"
                    "  {last_seen: '2026-12-02T10:00:00Z', interval: 60},\n"
                    "  {last_seen: '2026-12-02T11:59:45Z', interval: 60}\n"
                    "], now);\n"
                    "process.stdout.write(JSON.stringify(out));\n")
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)

        self.assertEqual(got["seconds"], 45,
                         "the dead agent took the countdown")
        self.assertFalse(got["overdue"])
        self.assertEqual(got["late"], 1,
                         "the overdue agent is not counted, so the header "
                         "cannot say it at all")

    def test_an_agent_card_carries_its_own_countdown(self):
        card = _function("refreshAgents")
        label = _function("agentDueLabel")

        self.assertIn("agentDueLabel(", card,
                      "the fleet list does not say when each agent is due, "
                      "which is where that number belongs")
        self.assertIn("nextCheckIn(", label)


class TestOnePollServesBoth(unittest.TestCase):
    """One timer, two readers, and a cache in front of the supervisor.

    `Supervisor.status()` asks each child's control socket with a five
    second timeout while holding the supervisor's lock, so a console
    polling every two seconds and a header polling beside it would queue
    against each other and against Start.
    """

    def test_there_is_one_timer_and_it_knows_both_rates(self):
        body = _function("startListenerPoll")

        self.assertIn("clearInterval", body,
                      "a second open would leave a timer behind")
        # Which rate goes with which state, and not two bare numbers: the
        # first version passed with them swapped. "Open" became either
        # console on 2026-12-02, when the tunnel became the second one
        # riding this timer -- both of them poll a supervisor whose
        # `status()` takes a lock, so the one timer serves three readers
        # now and the rate is still decided by whether anything is open.
        flat = re.sub(r"\s+", " ", body)
        self.assertRegex(
            flat,
            r"listenerConsoleOpen\(\) \|\| tunnelConsoleOpen\(\)",
            "the rate is decided by one console while two ride this timer")
        self.assertRegex(
            flat, r"open \? 2000 : 5000",
            "an open console does not poll faster than the header alone")

    def test_the_poll_stops_while_the_tab_is_hidden(self):
        script = _script()

        self.assertIn("visibilitychange", script)
        self.assertIn("document.hidden", script)

    def test_the_route_caches_status_for_a_second(self):
        source = (Path(__file__).resolve().parents[1]
                  / "c2" / "server.py").read_text()
        found = source.index("def api_listeners(")
        route = source[found:source.index("def api_listener", found + 20)]
        helper = source[source.index("def _listener_rows("):]

        self.assertIn("_listener_rows()", route,
                      "the route asks every supervisor directly, so two "
                      "readers a moment apart ask every child twice")
        self.assertIn("_LISTENER_CACHE_SECONDS", helper[:1200])

    def test_two_requests_in_a_second_ask_the_supervisor_once(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(directory), True)

        class _Counting:
            managed = True

            def __init__(self):
                self.asked = 0

            def status(self):
                self.asked += 1
                return [{"name": "counted", "transport": "quic",
                         "state": "stopped", "pid": None,
                         "bind_host": "127.0.0.1", "bind_port": 9999,
                         "detail": "", "counters": {}, "can_control": True}]

            def start(self, name):
                return {}

            def stop(self, name):
                return {}

            def stop_all(self):
                pass

            def add(self, spec):
                return {}

            def remove(self, name):
                pass

        counting = _Counting()
        c2 = _ConsoleEnv(directory, supervisor=counting).start()
        self.addCleanup(c2.stop)

        c2.call("/api/server/listeners")
        c2.call("/api/server/listeners")

        self.assertEqual(counting.asked, 1,
                         "two reads a moment apart asked every child twice")


class TestAPayloadThatMatchesTheListener(unittest.TestCase):
    """The gap this whole round started from.

    The Beacon Generator asks an operator to type a DNS domain, an SMB
    pipe name, a QUIC socket, an HTTPS callback URL. The matching values
    live in `configs/raccoon.yaml` as `settings.zone`, `settings.pipe_name`
    and `bind_host`/`bind_port`. Nothing checked that the two agreed, and
    two of the four were on no screen at all -- so a mismatch showed up as
    a beacon that never checked in.
    """

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def _prefill(self, row):
        import subprocess

        # The page's own `location`, because a wildcard bind falls back to
        # the host the operator is already talking to.
        script = ("const location = {hostname: 'c2.example.com', "
                  "protocol: 'http:'};\n"
                  + _function("beaconGenPrefillFrom")
                  + "process.stdout.write(JSON.stringify("
                    "beaconGenPrefillFrom(%s)));\n" % json.dumps(row))
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def _row(self, **overrides):
        row = {"name": "x", "transport": "https", "bind_host": "0.0.0.0",
               "bind_port": 8444, "settings": {}, "state": "running",
               "detail": "", "counters": {}, "can_control": True,
               "builtin": False, "origin": "console", "relay_url": "",
               "identity": "", "uptime": 1}
        row.update(overrides)
        return row

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_an_https_row_fills_the_callback_url(self):
        got = self._prefill(self._row(bind_port=443))

        self.assertEqual(got["transport"], "https")
        self.assertIn("/api/v1/beacon", got["callback_url"])
        self.assertIn("443", got["callback_url"])

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_wildcard_bind_does_not_become_a_callback_host(self):
        # `0.0.0.0` is where the listener binds, never an address a target
        # can reach. A payload built with it never registers and nothing
        # says why -- the same reasoning `bgDefaultCallbackUrl` already
        # carries for the server's own socket.
        got = self._prefill(self._row(bind_host="0.0.0.0"))

        self.assertNotIn("0.0.0.0", got["callback_url"])

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_dns_row_fills_the_domain_and_the_resolver(self):
        got = self._prefill(self._row(transport="dns", bind_host="10.0.0.9",
                                      bind_port=53,
                                      settings={"zone": "c2.example.com"}))

        self.assertEqual(got["dns_domain"], "c2.example.com")
        self.assertEqual(got["dns_resolver"], "10.0.0.9")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_an_smb_row_fills_the_pipe_and_the_server(self):
        got = self._prefill(self._row(transport="smb", bind_host="10.0.0.9",
                                      bind_port=445,
                                      settings={"pipe_name": "msrpc_6e2f"}))

        self.assertEqual(got["smb_pipe"], "msrpc_6e2f")
        self.assertEqual(got["smb_server"], "10.0.0.9")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_quic_row_fills_host_and_port(self):
        got = self._prefill(self._row(transport="quic", bind_host="10.0.0.9",
                                      bind_port=4433))

        self.assertEqual(got["quic_server"], "10.0.0.9:4433")

    def test_the_generator_takes_a_prefill_and_is_otherwise_untouched(self):
        body = _function("showBeaconGen")

        self.assertRegex(body, r"function showBeaconGen\(prefill",
                         "the generator takes no prefill")
        # The markup it builds must not depend on the prefill: a generator
        # opened from the header has to be exactly the generator it was.
        # From after the signature -- which names the parameter -- to the
        # moment the form is on the page.
        markup_start = body.index("{", body.index("showBeaconGen("))
        markup_end = body.index("document.body.appendChild(overlay)")
        # The identifier, not the word: the form already carries a note
        # saying "Not prefilled", and a substring check read that as a
        # finding.
        self.assertNotRegex(body[markup_start:markup_end], r"\bprefill\b",
                            "the prefill reaches the markup, so the form "
                            "is no longer the same form when opened from "
                            "the header")
        self.assertIn("beaconGenApply(prefill)", body[markup_end:])

    def test_the_console_asks_for_it_from_the_selected_row(self):
        body = _function("listenerPayload")

        self.assertIn("beaconGenPrefillFrom(row)", body)
        self.assertIn("showBeaconGen(", body)


if __name__ == "__main__":
    unittest.main()
