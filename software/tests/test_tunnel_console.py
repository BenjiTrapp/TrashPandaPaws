#!/usr/bin/env python3
"""Tests for the tunnel console: the store, the boot pass, the routes, the view.

The Tunnel panel reported and could not act. Its unconfigured state said
*"Add a c2.tunnel_server block to raccoon.yaml and restart the team
server"* -- three times on one screen, a fourth time in a disabled
button's tooltip -- and that is the sentence the Listeners panel was
rewritten to stop saying on 2026-12-02. This file holds the same three
promises for the tunnel, and one more that is this object's own:

* **What the console accepts, the next start accepts.** One validator,
  `tunnel_server_config`, for the YAML block and for the console's.
* **A tunnel server the console had running comes back running**, and
  cannot outlive the team server that started it.
* **The convenience file can never keep an operator out.** A
  `tunnel-server.json` that cannot be read is a warning and no block.
* **The console does not open a root shell.** The shell port range is a
  root shell on the implant host; its absence is the switch, and
  `docs/TUNNEL.md` promises it is reported rather than fixed behind the
  operator's back. The console says what is missing and where it goes.
"""

import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from software.c2 import server as server_mod
# The real endpoint and the real tunnel server, for the one fence that
# has to hold across both processes: what `endpoints()` emits and what
# the page draws from it. See `TestTheCrownOutlivesTheConnection`.
from software.c2.beacon import TunnelEndpoint
from software.c2.tunnel.server import TunnelServer
from software.tests.test_tunnel_endpoint import (
    _PORT_RANGE, TunnelEndpointTestCase as _EndpointCase)


def _free_port() -> int:
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        probe.close()


def _block(**overrides):
    """A `c2.tunnel_server` block the validator accepts."""
    first = _free_port()
    out = {
        "enabled": True,
        "bind_host": "127.0.0.1",
        "bind_port": _free_port(),
        "socks_port_first": first,
        "socks_port_last": first + 9,
        "keepalive_seconds": 30,
    }
    out.update(overrides)
    return out


def _config(block):
    return {"c2": {"tunnel_server": block}} if block is not None else {}


class TestTheTunnelStore(unittest.TestCase):
    """`data_dir/tunnel-server.json`: the operator's half.

    `configs/raccoon.yaml` is the deployment's half and is never written
    to by this software -- it is a commented file, half documentation, and
    the tunnel block in it carries a warning about a root shell. The
    operator's half goes where this server already keeps what it learns,
    beside `state.json`, `replay-floors.json` and `listeners.json`,
    owner-readable only.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)

    def test_what_is_saved_comes_back(self):
        block = _block()
        server_mod.save_stored_tunnel(self.dir, block)

        self.assertEqual(server_mod.load_stored_tunnel(self.dir), block)

    def test_nothing_saved_is_an_empty_block(self):
        self.assertEqual(server_mod.load_stored_tunnel(self.dir), {})

    def test_the_file_is_owner_only(self):
        server_mod.save_stored_tunnel(self.dir, _block())

        path = self.dir / server_mod.TUNNEL_STORE_FILE
        self.assertTrue(path.is_file())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600,
                         "the bind address and the port range describe the "
                         "deployment; this file is not for every user on "
                         "the host")

    def test_a_corrupt_file_is_a_warning_and_no_block(self):
        (self.dir / server_mod.TUNNEL_STORE_FILE).write_text("{ not json")

        with self.assertLogs("raccoon.c2", level="WARNING") as caught:
            self.assertEqual(server_mod.load_stored_tunnel(self.dir), {})

        self.assertIn(server_mod.TUNNEL_STORE_FILE, " ".join(caught.output))

    def test_a_file_that_is_not_an_object_is_a_warning(self):
        (self.dir / server_mod.TUNNEL_STORE_FILE).write_text("[1, 2, 3]")

        with self.assertLogs("raccoon.c2", level="WARNING"):
            self.assertEqual(server_mod.load_stored_tunnel(self.dir), {})

    def test_a_replaced_file_leaves_no_temporary_behind(self):
        server_mod.save_stored_tunnel(self.dir, _block())
        server_mod.save_stored_tunnel(self.dir, _block())

        self.assertEqual(sorted(p.name for p in self.dir.iterdir()),
                         [server_mod.TUNNEL_STORE_FILE])


class TestWhichBlockIsLive(unittest.TestCase):
    """One validator, two sources, and a stated precedence.

    There is exactly one tunnel server per deployment -- one
    implant-facing port, one port table, one key store -- so unlike the
    listeners these two halves cannot both be live. The deployment's own
    file wins, and the console says so rather than quietly losing.
    """

    def test_the_yaml_block_wins_when_both_exist(self):
        mine, theirs = _block(bind_port=18001), _block(bind_port=18002)

        live = server_mod.tunnel_block_from(_config(theirs), mine)

        self.assertEqual(live["bind_port"], 18002)
        self.assertEqual(server_mod.tunnel_origin.get("origin"), "yaml")

    def test_the_store_is_used_when_the_yaml_has_none(self):
        mine = _block(bind_port=18003)

        live = server_mod.tunnel_block_from({}, mine)

        self.assertEqual(live["bind_port"], 18003)
        self.assertEqual(server_mod.tunnel_origin.get("origin"), "console")

    def test_a_disabled_yaml_block_does_not_count_as_configured(self):
        # `tunnel_server_config` answers None for a falsey `enabled`, and
        # the shipped file ships `enabled: false`. So the commonest
        # deployment mentions a tunnel and has none, and the store has to
        # be free to supply one there: the difference between "the file
        # mentions it" and "the file configures it".
        off = _block(enabled=False, bind_port=18004)
        mine = _block(bind_port=18005)

        live = server_mod.tunnel_block_from(_config(off), mine)

        self.assertEqual(live["bind_port"], 18005)
        self.assertEqual(server_mod.tunnel_origin.get("origin"), "console")

    def test_neither_half_is_no_block(self):
        self.assertIsNone(server_mod.tunnel_block_from({}, {}))
        self.assertEqual(server_mod.tunnel_origin.get("origin"), "")

    def test_a_stored_block_the_validator_refuses_is_dropped_with_a_warning(self):
        with self.assertLogs("raccoon.c2", level="WARNING") as caught:
            live = server_mod.tunnel_block_from({}, _block(bind_port=99999))

        self.assertIsNone(live)
        self.assertIn("bind_port", " ".join(caught.output))

    def test_a_broken_yaml_block_is_still_fatal(self):
        # The deployment's own half is not forgiven: a tunnel server that
        # was silently not configured shows up as an endpoint that never
        # appears, and four unrelated faults produce that same symptom.
        with self.assertRaises(ValueError):
            server_mod.tunnel_block_from(_config(_block(bind_port=0)), {})

    def test_a_stored_block_may_not_carry_a_shell_range(self):
        # The console cannot write one, so a hand-edited store that
        # carries one is refused by name rather than opening a root shell
        # on the implant host because a file in the data directory said
        # so.
        for key, value in (("shell_port_first", 19100),
                           ("shell_port_last", 19149),
                           ("shell_transcript_dir", "/tmp/t")):
            with self.subTest(key=key):
                with self.assertLogs("raccoon.c2", level="WARNING") as caught:
                    live = server_mod.tunnel_block_from(
                        {}, _block(**{key: value}))
                self.assertIsNone(live)
                said = " ".join(caught.output)
                self.assertIn(key, said)
                self.assertIn("root shell", said)

    def test_a_yaml_block_may_carry_one(self):
        # It is the deployment's own file, and somebody wrote those two
        # lines on purpose. That is the whole switch.
        live = server_mod.tunnel_block_from(
            _config(_block(shell_port_first=19100, shell_port_last=19149)),
            {})

        self.assertEqual(live["shell_port_first"], 19100)


class TestTheTunnelComesBackServing(unittest.TestCase):
    """The boot pass, and the failure it must not hide.

    Nothing in this project started a tunnel server by itself before this
    round. So this is new behaviour, and the likeliest way for it to go
    wrong is a port taken at boot -- which must leave the team server
    running and say so where an operator will look.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        server_mod.tunnel_boot_failure.clear()

    def _supervisor(self, block):
        from software.c2.tunnel.supervisor import TunnelSupervisor

        made = TunnelSupervisor(block, self.dir)
        self.addCleanup(made.stop_all)
        return made

    def test_a_stored_server_marked_enabled_is_started(self):
        block = _block(bind_port=0)
        supervisor = self._supervisor(block)

        refusal = server_mod.start_stored_tunnel(supervisor,
                                                 dict(block, enabled=True))

        self.assertIsNone(refusal)
        self.assertEqual(supervisor.status()["state"], "running")

    def test_one_not_marked_enabled_is_left_alone(self):
        block = _block(bind_port=0)
        supervisor = self._supervisor(block)

        self.assertIsNone(server_mod.start_stored_tunnel(
            supervisor, dict(block, enabled=False)))

        self.assertEqual(supervisor.status()["state"], "stopped")

    def test_no_store_starts_nothing(self):
        supervisor = self._supervisor(_block(bind_port=0))

        self.assertIsNone(server_mod.start_stored_tunnel(supervisor, {}))

        self.assertEqual(supervisor.status()["state"], "stopped")

    def test_a_port_taken_at_boot_is_reported_and_not_fatal(self):
        held = socket.socket()
        self.addCleanup(held.close)
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        block = _block(bind_port=held.getsockname()[1])
        supervisor = self._supervisor(block)

        refusal = server_mod.start_stored_tunnel(supervisor,
                                                 dict(block, enabled=True))

        self.assertIsNotNone(refusal)
        self.assertIn("tunnel server", refusal)
        self.assertEqual(server_mod.tunnel_boot_failure.get("detail"),
                         refusal)

    def test_the_refusal_reaches_the_event_log(self):
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        block = _block(bind_port=held.getsockname()[1])
        supervisor = self._supervisor(block)
        before = len(server_mod.event_log)

        server_mod.start_stored_tunnel(supervisor, dict(block, enabled=True))

        added = server_mod.event_log[before:]
        self.assertTrue(added, "nothing was written to the event log")
        self.assertIn("tunnel", " ".join(item["msg"] for item in added).lower())


class TestTheSupervisorIsBuiltFromBothHalves(unittest.TestCase):
    """A server started without `--config` can still have a tunnel.

    `_build_tunnel_supervisor` returned `None` the moment `--config` was
    absent -- the commonest deployment -- so the console would have had
    nothing to act on there. It reads the store too now, and the lazy
    import stays honest: a server with neither half still loads no tunnel
    module.
    """

    def setUp(self):
        import argparse

        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.dir), True)
        self.parser = argparse.ArgumentParser()
        self.args = argparse.Namespace(config=None,
                                       no_manage_listeners=False,
                                       data_dir=str(self.dir))

    def test_neither_half_builds_nothing(self):
        self.assertIsNone(server_mod._build_tunnel_supervisor(
            self.args, self.parser, self.dir))

    def test_the_store_alone_builds_one(self):
        # A real port, not 0: this block goes through the validator, which
        # refuses port 0 by name. Nothing binds it -- the supervisor is
        # built and left stopped -- so a free port cannot race here.
        server_mod.save_stored_tunnel(self.dir, _block())

        supervisor = server_mod._build_tunnel_supervisor(
            self.args, self.parser, self.dir)

        self.assertIsNotNone(supervisor)
        self.addCleanup(supervisor.stop_all)
        self.assertEqual(supervisor.status()["state"], "stopped")
        self.assertEqual(server_mod.tunnel_origin.get("origin"), "console")


class TestNothingIsLeftHoldingTheImplantFacingPort(unittest.TestCase):
    """The teardown has to see a console-created supervisor.

    `main()`'s `finally` stops the local `tunnel_supervisor`. A console
    that builds one on a server started without `--config` would build
    something that local never held, and the child would outlive the team
    server holding the implant-facing port and every build's PSK in
    memory -- which is the defect commit 866988a fixed for the listeners,
    in the one place it was not fixed.
    """

    def test_the_teardown_reads_it_off_the_app(self):
        source = (Path(__file__).resolve().parents[1]
                  / "c2" / "server.py").read_text()
        tail = source[source.index("servers[0].serve_forever()"):]
        teardown = tail[:tail.index("\ndef ")]

        self.assertIn("raccoon_tunnel_supervisor", teardown,
                      "the teardown stops the tunnel supervisor main() "
                      "built and not the one a create may have added")

    def test_the_app_carries_it(self):
        source = (Path(__file__).resolve().parents[1]
                  / "c2" / "server.py").read_text()

        self.assertIn("app.raccoon_tunnel_supervisor = tunnel_supervisor",
                      source,
                      "nothing publishes the tunnel supervisor on the app")


class _RouteCase(unittest.TestCase):
    """A test client over a fresh data directory, and the globals reset.

    `tunnel_origin` and `yaml_tunnel_block` are module level, the way
    `listener_origin` and `yaml_listener_entries` are: one deployment has
    one tunnel server, and which half configured it is a property of the
    deployment rather than of a request. Reset around every test so that
    the order these run in cannot decide what they see.
    """

    TOKEN = "operator-token-for-tests"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = Path(self._tmp.name)
        for store in (server_mod.agents, server_mod.task_queues,
                      server_mod.history, server_mod.results):
            self.addCleanup(store.clear)
            store.clear()
        self.addCleanup(server_mod.tunnel_boot_failure.clear)
        self.addCleanup(server_mod.yaml_tunnel_block.clear)
        server_mod.tunnel_boot_failure.clear()
        server_mod.yaml_tunnel_block.clear()
        server_mod.tunnel_origin["origin"] = ""

    def client(self, supervisor=None):
        from software.c2.server import ServerCrypto, create_app

        self.app = create_app(ServerCrypto(b"k" * 32), self.TOKEN,
                              self.data_dir, tunnel_supervisor=supervisor)
        self.addCleanup(self._stop_whatever_was_built)
        return self.app.test_client()

    def _stop_whatever_was_built(self):
        made = getattr(self.app, "raccoon_tunnel_supervisor", None)
        if made is not None:
            made.stop_all()

    def auth(self):
        return {"Authorization": "Bearer %s" % self.TOKEN}

    def yaml_configures_one(self, block=None):
        """What a deployment with a `c2.tunnel_server` block looks like.

        Through `tunnel_block_from`, which is the call `main()` makes:
        the route reads what that left behind rather than being told
        separately, so a test cannot set up a world the boot cannot.
        """
        block = block or _block(bind_port=18010)
        return server_mod.tunnel_block_from(_config(block), {})

    def stored_block(self):
        return server_mod.load_stored_tunnel(self.data_dir)


class TestCreatingOne(_RouteCase):
    """`POST /api/server/tunnel`: a tunnel server without an editor.

    The panel's four instructions to edit `raccoon.yaml` and restart are
    what this replaces. The validator is the same one the next start
    runs, so what this accepts the next start accepts, and every refusal
    an operator reads is that validator's own sentence.
    """

    def test_a_created_server_appears_and_is_stored(self):
        client = self.client()
        block = _block()

        made = client.post("/api/server/tunnel", json=block,
                           headers=self.auth())

        self.assertEqual(made.status_code, 201, made.get_data(as_text=True))
        self.assertEqual(self.stored_block()["bind_port"], block["bind_port"])
        # Created and not started: nothing binds until Start, the way a
        # created listener binds nothing.
        self.assertFalse(self.stored_block().get("enabled"))
        seen = client.get("/api/server/tunnel", headers=self.auth()).get_json()
        self.assertEqual(seen["server"]["state"], "stopped")
        self.assertEqual(seen["server"]["bind_port"], block["bind_port"])
        self.assertEqual(seen["origin"], "console")

    def test_the_second_create_is_refused_because_there_is_one(self):
        client = self.client()
        client.post("/api/server/tunnel", json=_block(), headers=self.auth())

        again = client.post("/api/server/tunnel", json=_block(),
                            headers=self.auth())

        self.assertEqual(again.status_code, 409)
        self.assertIn("one tunnel server", again.get_json()["error"])

    def test_create_and_start_starts_it(self):
        client = self.client()

        made = client.post("/api/server/tunnel",
                           json=dict(_block(), start=True),
                           headers=self.auth())

        self.assertEqual(made.status_code, 201, made.get_data(as_text=True))
        self.assertNotIn("start_refused", made.get_json())
        self.assertEqual(made.get_json()["server"]["state"], "running")
        # And it is remembered as serving, which is what brings it back.
        self.assertTrue(self.stored_block()["enabled"])

    def test_create_and_start_on_a_taken_port_keeps_the_block(self):
        # Focus 1. Created, not started, and both facts come back: an
        # operator who has to free a port should not also have to
        # describe the server again.
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        client = self.client()
        block = dict(_block(bind_port=held.getsockname()[1]), start=True)

        made = client.post("/api/server/tunnel", json=block,
                           headers=self.auth())

        self.assertEqual(made.status_code, 201, made.get_data(as_text=True))
        self.assertIn("start_refused", made.get_json())
        self.assertEqual(self.stored_block()["bind_port"], block["bind_port"])
        self.assertFalse(self.stored_block().get("enabled"),
                         "a server that never started must not be "
                         "remembered as serving")

    def test_the_validators_sentence_comes_back_unchanged(self):
        from software.c2.tunnel.supervisor import tunnel_server_config

        bad = _block(bind_port=99999)
        try:
            tunnel_server_config(_config(bad))
        except ValueError as exc:
            expected = str(exc)
        else:                                 # pragma: no cover - guard
            self.fail("the validator accepted port 99999")

        refused = self.client().post("/api/server/tunnel", json=bad,
                                     headers=self.auth())

        self.assertEqual(refused.status_code, 400)
        self.assertEqual(refused.get_json()["error"], expected)

    def test_a_reversed_socks_range_is_refused(self):
        refused = self.client().post(
            "/api/server/tunnel",
            json=_block(socks_port_first=19099, socks_port_last=19050),
            headers=self.auth())

        self.assertEqual(refused.status_code, 400)
        self.assertIn("socks_port_first", refused.get_json()["error"])
        self.assertEqual(self.stored_block(), {})

    def test_a_shell_range_in_the_request_is_refused_by_name(self):
        for key, value in (("shell_port_first", 19100),
                           ("shell_port_last", 19149),
                           ("shell_transcript_dir", "/tmp/t")):
            with self.subTest(key=key):
                refused = self.client().post(
                    "/api/server/tunnel", json=_block(**{key: value}),
                    headers=self.auth())

                self.assertEqual(refused.status_code, 400)
                said = refused.get_json()["error"]
                self.assertIn(key, said)
                self.assertIn("root shell", said)
                self.assertIn("raccoon.yaml", said)
                self.assertEqual(self.stored_block(), {})

    def test_creating_one_while_the_yaml_configures_one_is_refused(self):
        self.yaml_configures_one()
        client = self.client()

        refused = client.post("/api/server/tunnel", json=_block(),
                              headers=self.auth())

        self.assertEqual(refused.status_code, 409)
        said = refused.get_json()["error"]
        self.assertIn("raccoon.yaml", said)
        self.assertEqual(self.stored_block(), {},
                         "a refused create wrote the store anyway")

    def test_a_body_that_is_not_an_object_is_refused(self):
        refused = self.client().post("/api/server/tunnel", json=[1, 2],
                                     headers=self.auth())

        self.assertEqual(refused.status_code, 400)

    def test_an_unauthenticated_create_creates_nothing(self):
        refused = self.client().post("/api/server/tunnel", json=_block())

        self.assertEqual(refused.status_code, 401)
        self.assertEqual(self.stored_block(), {})


class TestRemovingOne(_RouteCase):
    """`DELETE /api/server/tunnel`: only what the console created."""

    def test_delete_after_stop_takes_it_from_the_file(self):
        client = self.client()
        client.post("/api/server/tunnel", json=_block(), headers=self.auth())

        gone = client.delete("/api/server/tunnel", headers=self.auth())

        self.assertEqual(gone.status_code, 200, gone.get_data(as_text=True))
        self.assertEqual(self.stored_block(), {})
        seen = client.get("/api/server/tunnel", headers=self.auth()).get_json()
        self.assertEqual(seen["server"]["state"], "unconfigured")
        self.assertEqual(seen["origin"], "")

    def test_delete_while_running_is_refused(self):
        client = self.client()
        client.post("/api/server/tunnel", json=dict(_block(), start=True),
                    headers=self.auth())

        refused = client.delete("/api/server/tunnel", headers=self.auth())

        self.assertEqual(refused.status_code, 409)
        self.assertIn("running", refused.get_json()["error"])
        self.assertNotEqual(self.stored_block(), {})

    def test_a_yaml_block_cannot_be_deleted_from_the_console(self):
        # It would come straight back on the next start, and a control
        # that appeared to remove it would have lied about what it did.
        block = self.yaml_configures_one()
        from software.c2.tunnel.supervisor import TunnelSupervisor

        supervisor = TunnelSupervisor(block, self.data_dir)
        self.addCleanup(supervisor.stop_all)
        client = self.client(supervisor)

        refused = client.delete("/api/server/tunnel", headers=self.auth())

        self.assertEqual(refused.status_code, 409)
        said = refused.get_json()["error"]
        self.assertIn("raccoon.yaml", said)

    def test_deleting_what_was_never_created_is_404(self):
        refused = self.client().delete("/api/server/tunnel",
                                       headers=self.auth())

        self.assertEqual(refused.status_code, 404)


class TestWhatTheAnswerCarries(_RouteCase):
    """The three fields the console's server strip is drawn from."""

    def _fake(self, **kw):
        from software.tests.test_tunnel_gui import _FakeTunnelSupervisor

        return _FakeTunnelSupervisor(**kw)

    def test_the_answer_carries_origin_and_the_boot_failure(self):
        server_mod.tunnel_boot_failure["detail"] = "port 8446 was taken"
        self.yaml_configures_one()

        body = self.client(self._fake()).get(
            "/api/server/tunnel", headers=self.auth()).get_json()

        self.assertEqual(body["origin"], "yaml")
        self.assertEqual(body["boot_failure"], "port 8446 was taken")
        self.assertFalse(body["stored"])

    def test_stopping_with_nothing_connected_says_that_instead(self):
        """"0 were connected" is not a sentence about dropping every one.

        The wording was written when stopping was rare -- the panel could
        only report, so a stop came from somebody who had gone looking
        for the button. It is a routine console action now, and the
        commonest case by far is a server with no endpoint yet: "that
        dropped every endpoint at once: 0 were connected" reads as a
        panel that cannot count.
        """
        client = self.client(self._fake(state="running"))

        body = client.post("/api/server/tunnel/stop",
                           headers=self.auth()).get_json()

        self.assertEqual(body["dropped"], 0)
        said = body["detail"]
        self.assertIn("no endpoint", said.lower())
        self.assertNotIn("every endpoint", said)
        self.assertNotIn("0", said)

    def test_stopping_with_endpoints_still_counts_them(self):
        from software.tests.test_tunnel_gui import _endpoint

        client = self.client(self._fake(endpoints=[_endpoint("a"),
                                                   _endpoint("b")]))

        body = client.post("/api/server/tunnel/stop",
                           headers=self.auth()).get_json()

        self.assertEqual(body["dropped"], 2)
        self.assertIn("2 were connected", body["detail"])

    def test_stored_says_whether_remove_can_work(self):
        client = self.client()
        client.post("/api/server/tunnel", json=_block(), headers=self.auth())

        body = client.get("/api/server/tunnel",
                          headers=self.auth()).get_json()

        self.assertTrue(body["stored"])

    def test_two_reads_in_a_second_ask_the_child_once(self):
        # `TunnelSupervisor.status()` asks the child's control socket with
        # a timeout while holding its lock, and this panel is about to be
        # polled every two seconds by every open tab.
        fake = self._fake()
        client = self.client(fake)

        client.get("/api/server/tunnel", headers=self.auth())
        client.get("/api/server/tunnel", headers=self.auth())

        self.assertEqual(fake.calls.count("status"), 1)

    def test_a_start_is_seen_at_once_despite_the_cache(self):
        # A cache that outlived a state change this operator caused would
        # make the console report the opposite of what just happened.
        fake = self._fake(state="stopped")
        client = self.client(fake)
        client.get("/api/server/tunnel", headers=self.auth())

        client.post("/api/server/tunnel/start", headers=self.auth())
        body = client.get("/api/server/tunnel",
                          headers=self.auth()).get_json()

        self.assertEqual(body["server"]["state"], "running")

    def test_the_empty_state_points_at_the_console_not_the_yaml(self):
        body = self.client().get("/api/server/tunnel",
                                 headers=self.auth()).get_json()

        said = body["detail"]
        self.assertIn("New tunnel server", said)
        self.assertLess(said.index("New tunnel server"),
                        said.index("raccoon.yaml"),
                        "the empty state still points at the file before "
                        "the control that can do something")
        self.assertNotIn("restart the team server", said,
                         "the sentence that sent an operator to an editor "
                         "is still here")
        self.assertIn("raccoon.yaml", said,
                      "the deployment's own half is still named")
        self.assertIn("root shell", said,
                      "nothing says why the shell range is not here")

    def test_no_route_carries_the_psk_or_the_control_token(self):
        """The two secrets that are not the operator's to see.

        The SOCKS and shell passwords *are* in the answer and belong
        there -- they are what the operator pastes into a proxy client,
        and the card exists to show them. The PSK and the control token
        are a different kind of thing: one authenticates implants to the
        tunnel, the other authenticates this server to its own child,
        and neither is ever typed by a person. The existing fence holds
        this for the two old routes; these are the new ones.
        """
        from software.tests.test_tunnel_gui import _endpoint

        # Two clients, because the three answers that matter cannot come
        # from one world: a create needs a server with no supervisor and
        # a GET of an endpoint row needs one with a supervisor that has
        # endpoints. Checked by status code, because a 409 and a 404 are
        # bodies with no secret in them for the dullest of reasons --
        # which is how the first version of this passed.
        fake = self._fake(endpoints=[_endpoint()])
        fake.control_token = "control-token-not-for-the-panel"
        looking = self.client(fake)
        read = looking.get("/api/server/tunnel", headers=self.auth())
        self.assertEqual(read.status_code, 200)

        making = self.client()
        made = making.post("/api/server/tunnel", json=_block(),
                           headers=self.auth())
        self.assertEqual(made.status_code, 201, made.get_data(as_text=True))
        gone = making.delete("/api/server/tunnel", headers=self.auth())
        self.assertEqual(gone.status_code, 200, gone.get_data(as_text=True))

        for what, reply in (("GET", read), ("POST", made),
                            ("DELETE", gone)):
            with self.subTest(route=what):
                body = reply.get_data(as_text=True)
                self.assertNotIn(fake.control_token, body)
                self.assertNotIn("psk", body.lower())
        # And the SOCKS credential the card exists to show IS in the
        # read, so this test cannot pass by the answer being empty.
        self.assertIn(_endpoint()["password"],
                      read.get_data(as_text=True))


# The page helpers the listener console's fences already built. Imported
# rather than copied: `_page()` serves the operator page from a real
# server and caches it, and a second copy of that would double the
# slowest part of both files.
def _page():
    from software.tests.test_listener_console import _page as served

    return served()


def _script():
    from software.tests.test_listener_console import _script as script

    return script()


def _function(name, source=None):
    from software.tests.test_listener_console import _function as one

    return one(name, source)


def _parent_stack_of(page, element_id):
    from software.tests.test_listener_console import _parent_stack_of as find

    return find(page, element_id)


def _console_source():
    """The tunnel console's own stretch of the script, by its banner."""
    script = _script()
    start = script.index("// \u2500\u2500 The tunnel console \u2500\u2500")
    rest = script[start + 10:]
    end = rest.find("\n// \u2500\u2500 ")
    return rest if end < 0 else rest[:end]


def _console_whole():
    """Every line of the tunnel console, its own sub-banners included.

    `_console_source()` stops at the first banner it finds, which is the
    server strip's -- so it is the right slice for "the console's opening
    stretch" and the wrong one for "anywhere in the console": it misses
    `tunnelCard`, `drawTunnelRows` and `tunnelDrawPill` entirely. This
    one ends where the next TOP-LEVEL section begins, which is the slice
    `test_tunnel_gui` reads the whole panel with.
    """
    script = _script()
    start = script.index("// \u2500\u2500 The tunnel console \u2500\u2500")
    end = script.index("// \u2500\u2500 The header's pills", start)
    return script[start:end]


def _style():
    """The page's own stylesheet, with its comments taken out.

    A reader of rules has no business in the comments, and `:root`'s run
    to four paragraphs -- one of which names `var(--bg2)` and would be
    read as a declaration that reads it.
    """
    page = _page()
    sheet = page[page.index("<style>") + len("<style>"):page.index("</style>")]
    return re.sub(r"/\*.*?\*/", "", sheet, flags=re.S)


def _flat_rules(sheet):
    """`(selector, body)` for every rule that has no block nested in it.

    Enough for "which selectors read this variable", and an at-rule's
    own children come out as themselves rather than as part of the
    at-rule's selector: neither half of the pattern can cross a brace.
    """
    return [(selector.strip(), body) for selector, body
            in re.findall(r"([^{}]*)\{([^{}]*)\}", sheet)]


def _code(text):
    """`text` with its comment lines gone, so a fence reads what runs.

    Comments in this page name the defect the code prevents, which means
    they name the very thing a "the code must not do X" fence forbids:
    `tunnelIsDropBox` explains at length why it does not read
    `row.linked`, and a reader of the whole function would find
    `row.linked` in it and fail.

    Whole lines only. A `//` inside a JavaScript string is a URL or a
    path, and this page builds both.
    """
    kept = [line for line in text.splitlines()
            if not line.lstrip().startswith(("//", "/*", "*"))]
    return "\n".join(kept)


class TestWhereTheTunnelConsoleLives(unittest.TestCase):
    """A sibling of `#content`, for the reason `#listener-view` is one.

    `renderAgentView` assigns `#content.innerHTML` wholesale on every
    agent click, and `#content` is an empty div until an agent is
    selected. A console drawn in there would be wiped by selecting an
    agent and absent before the first one -- and the tunnel panel is read
    exactly then, because an endpoint without a fleet agent above it is a
    supported deployment and has no agent to click.
    """

    def test_the_console_is_under_main_and_outside_content(self):
        stack = _parent_stack_of(_page(), "tunnel-view")

        self.assertIsNotNone(stack, "the page has no #tunnel-view")
        classes = [item[2] or "" for item in stack]
        ids = [item[1] for item in stack]
        self.assertTrue(any("main" in name.split() for name in classes),
                        "#tunnel-view is not inside .main: %s" % classes)
        self.assertNotIn("content", ids,
                         "#tunnel-view is inside #content, which "
                         "renderAgentView rewrites on every agent click")

    def test_the_agent_layers_mount_point_is_untouched(self):
        # `static/agent.js` appends its button to `#content .toolbar` and
        # inserts its stream after it, by `parentNode ===` identity. The
        # console's own bar is `.lc-tools` and lives outside `#content`,
        # so neither of those two facts may change here.
        page = _page()
        view = page[page.index('<div id="tunnel-view"'):]
        view = view[:view.index("</header>") if "</header>" in view[:200]
                    else view.index('<div class="toast-container"')]

        self.assertNotIn('class="toolbar"', view,
                         "the tunnel console calls its bar .toolbar, which "
                         "is the element static/agent.js mounts into")

    def test_the_console_needs_no_selected_agent(self):
        body = (_function("showTunnelConsole") + _function("drawTunnelRows")
                + _function("drawTunnelServer"))

        self.assertNotIn("selectedAgent", body,
                         "the console reads the selected agent, so it "
                         "would be unusable where it is needed most: an "
                         "endpoint with no fleet agent above it")

    def test_the_console_touches_content_only_through_display(self):
        """Review Focus 5, as far as it can be held without a DOM.

        The property: selecting an agent while the console is open, then
        switching back to Terminal, gives the agent view exactly as
        `renderAgentView` left it. There is no DOM runner here, so this
        holds what the property rests on -- nothing in the console writes
        into `#content` beyond its `display`, which makes
        `renderAgentView` the only writer and its last write the one that
        survives.
        """
        console = _console_source()

        for writer in ("innerHTML", "remove()", "appendChild",
                       "replaceWith"):
            with self.subTest(writer=writer):
                for line in console.splitlines():
                    stripped = line.strip()
                    if stripped.startswith(("//", "*", "/*")):
                        continue
                    if "content" not in line:
                        continue
                    self.assertNotIn(
                        writer, line,
                        "the console reaches into #content with %s, so the "
                        "agent view cannot come back as renderAgentView "
                        "left it: %s" % (writer, stripped))
        self.assertIn("content.style.display", _function("showTunnelConsole"))
        self.assertIn("content.style.display", _function("hideTunnelConsole"))

    def test_the_header_button_opens_the_console(self):
        page = _page()

        self.assertIn("showTunnelConsole()", page)
        self.assertNotIn("showTunnel()", page,
                         "the header still opens the old overlay")

    def test_the_old_overlay_is_gone(self):
        script = _script()

        for name in ("function showTunnel(", "function drawTunnel("):
            with self.subTest(name=name):
                self.assertNotIn(name, script)

    def test_the_switcher_offers_the_terminal_back(self):
        page = _page()
        view = page[page.index('<div id="tunnel-view"'):]
        view = view[:view.index('<div class="lc-table-wrap">')]

        self.assertIn("hideTunnelConsole()", view)
        self.assertIn(">Terminal<", view)


class TestTheServerStrip(unittest.TestCase):
    """One object with one state, over the table of its endpoints.

    The tunnel is singular -- one implant-facing port, one port table,
    one key store -- so it is not a row. A table row for it would be
    mostly empty and would invite a second one.
    """

    def test_the_strip_uses_the_tables_own_health(self):
        """Decision 4: `listenerHealth`, not a second copy of it.

        The tunnel supervisor and the listener supervisor were both built
        on `listeners/child.py` and report the same four states with the
        same "did not answer" detail. A second mapping would be a second
        thing to keep in step, and the one that drifted would be this one.
        """
        strip = _function("drawTunnelServer")

        self.assertIn("listenerHealth(", strip)
        for word in ('"died"', '"unmanaged"'):
            with self.subTest(word=word):
                self.assertNotIn(word, strip,
                                 "the strip maps the supervisor states "
                                 "itself instead of asking "
                                 "listenerHealth")

    def test_the_strip_says_what_is_missing_without_offering_it(self):
        """Review Focus 3: the shipped default has no shell range.

        Three claims in one, because they fail together. The strip says
        the range is missing, says where it goes, and offers no control
        that could set it -- an input that cannot work is worse than no
        input, and this one would open a root shell on the implant host
        if it did work.
        """
        strip = _function("drawTunnelServer")

        self.assertIn("shell_port_first", strip,
                      "nothing reads whether a shell range is configured")
        self.assertIn("root shell", strip,
                      "the strip does not say what the missing range is")
        self.assertIn("raccoon.yaml", strip,
                      "the strip does not say where the range goes")
        for control in ("<input", "<select", "contenteditable"):
            with self.subTest(control=control):
                self.assertNotIn(control, strip,
                                 "the server strip offers a field; the "
                                 "shell range is the one thing on this "
                                 "screen that is not the console's to "
                                 "write")

    def test_the_strip_offers_the_way_out_of_a_refused_store(self):
        # Review Focus 2's other half: a file that cannot run is a file
        # an operator has to be able to get rid of, and the reason has to
        # be where they are looking.
        strip = _function("drawTunnelServer")
        at = strip.index("unconfigured")
        empty = strip[at:strip.index("return;", at)]

        self.assertIn("store_refusal", empty,
                      "the strip says 'No tunnel server yet' over a block "
                      "it refused, and the reason is in the log")
        self.assertIn("Remove", empty,
                      "nothing says which control gets out of it")

    def test_the_missing_range_tells_a_console_server_the_whole_truth(self):
        # "Write the range into raccoon.yaml" is incomplete for a server
        # this console created: the block needs the rest of its settings
        # and `enabled: true`, and the file then owns the object.
        strip = _function("drawTunnelServer")
        at = strip.index("no shell port range")
        band = strip[at:at + 1600]

        self.assertIn('origin === "console"', band)
        self.assertIn("enabled: true", band)
        self.assertIn("Remove", band,
                      "nothing says that Remove stops applying")

    def test_the_strip_does_not_claim_recording_when_there_is_no_range(self):
        # Recording needs both a transcript directory and a shell range,
        # the way the tunnel process decides it: a directory with no range
        # records nothing, because there is nothing to record.
        strip = _function("drawTunnelServer")
        assigned = [line for line in strip.splitlines()
                    if "recording =" in line]
        ranged = [line for line in strip.splitlines() if "hasRange =" in line]

        self.assertTrue(assigned,
                        "nothing decides whether this deployment records")
        self.assertIn("shell_transcripts", assigned[0])
        self.assertIn("hasRange", assigned[0],
                      "recording is decided on the transcript directory "
                      "alone, which records nothing: %s" % assigned[0])
        self.assertTrue(ranged, "nothing decides whether a range is set")
        self.assertIn("shell_port_first", ranged[0])
        self.assertIn("shell_port_last", ranged[0],
                      "hasRange is one end of the range, and the "
                      "validator refuses one end alone: %s" % ranged[0])

    def test_stopping_the_server_still_says_how_many_it_drops(self):
        # Review Focus 4. The number is counted before the process is
        # signalled, because afterwards there is nothing left to count,
        # and it is said in the confirmation rather than after the fact.
        body = _function("tunnelAction")

        self.assertIn("confirm(", body)
        at = body.index("confirm(")
        question = body[at:at + 600]
        self.assertIn("every endpoint", question)
        self.assertIn("count", question,
                      "the confirmation warns in general instead of "
                      "saying how many are connected now")

    def test_every_field_the_console_reads_is_in_the_answer(self):
        """No field read off a row or the server block that is not sent.

        The defect this catches is silent: `row.user` reads `undefined`,
        the card draws a sentence about an unreported user, and nothing
        fails. It is how the shell block came to claim root for every
        endpoint.

        `tunnelIsDropBox` is in the sweep for the same reason, one field
        later: it reads `row.features` and answers false for a row that
        does not carry it, so a fixture missing that key would leave
        every crown test here exercising the uncrowned branch and
        reporting nothing.
        """
        from software.tests.test_tunnel_gui import _FakeTunnelSupervisor
        from software.c2.server import ServerCrypto, create_app
        from software.tests.test_tunnel_gui import _endpoint

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app(ServerCrypto(b"k" * 32), "t", Path(tmp.name),
                         tunnel_supervisor=_FakeTunnelSupervisor(
                             endpoints=[_endpoint()]))
        body = app.test_client().get(
            "/api/server/tunnel",
            headers={"Authorization": "Bearer t"}).get_json()
        row_keys = set(body["endpoints"][0])
        server_keys = set(body["server"]) | {"state", "detail"}

        drawn = (_function("tunnelRowHtml") + _function("tunnelCard")
                 + _function("tunnelShellBlock")
                 + _function("tunnelEndpointHealth")
                 + _function("tunnelIsDropBox"))
        for field in sorted(set(re.findall(r"\brow\.([a-z_]+)", drawn))):
            with self.subTest(field="row." + field):
                self.assertIn(field, row_keys)
        strip = _function("drawTunnelServer")
        for field in sorted(set(re.findall(r"\bsrv\.([a-z_]+)", strip))):
            with self.subTest(field="server." + field):
                self.assertIn(field, server_keys)
        # And the fake answered for the real one, so hold it to that. A
        # key renamed in `TunnelSupervisor.status()` would otherwise
        # leave every test in this file green while the strip drew
        # `undefined` -- which is how `sessions` came to be missing from
        # the fixture. `TestTheRowFixtureMatchesTheRealThing` in
        # test_tunnel_gui does this for the endpoint rows; the server
        # block had no equivalent.
        from software.c2.tunnel.supervisor import TunnelSupervisor

        real = TunnelSupervisor(
            {"bind_host": "127.0.0.1", "bind_port": 8446,
             "socks_port_first": 19050, "socks_port_last": 19099,
             "keepalive_seconds": 30},
            Path(tmp.name), managed=False).status()
        for field in sorted(set(re.findall(r"\bsrv\.([a-z_]+)", strip))):
            with self.subTest(real_field="server." + field):
                self.assertIn(field, set(real),
                              "the strip reads a field the real "
                              "TunnelSupervisor.status() does not report")


class TestTheDropBoxIsMarked(unittest.TestCase):
    """The crown on the drop-box's row, and the one fact it rests on.

    `services/raccoon-tunnel.service` runs the endpoint process on the
    operator's own hardware implant with no beacon above it, and this
    console could not tell that row from any other: it reads `unlinked`,
    which is equally what a laptop whose beacon has not checked in yet
    reads. So the server is not asked to guess -- the endpoint announces
    `"standalone"` in its HELLO's `features`, and this is where the
    announcement is drawn.

    Two places wear it, the row and the selected endpoint's card. The
    header pill does not: that pill is about the tunnel **server**, there
    is one per deployment, and it is never a drop-box.
    """

    def test_the_crown_rests_on_what_the_endpoint_said(self):
        body = _code(_function("tunnelIsDropBox"))

        read = sorted(set(re.findall(r"\brow\.([a-z_]+)", body)))
        self.assertEqual(read, ["features"],
                         "the predicate reads more of the row than the "
                         "one field the endpoint announced in: %s" % read)
        self.assertIn("Array.isArray", body,
                      "nothing checks the shape of `features`, so a row "
                      "without it takes the whole row's markup down")
        # One predicate. The announced word is spelled once in the whole
        # console -- every line of it, not just the stretch above the
        # server strip's banner -- so a second place deciding this
        # cannot drift from the first.
        self.assertEqual(_code(_console_whole()).count('"standalone"'), 1,
                         "the announced word is spelled in more than one "
                         "place in the tunnel console, so there is more "
                         "than one answer to 'is this the drop-box'")
        # And both places that draw it ask the predicate rather than
        # deciding for themselves.
        for name in ("tunnelRowHtml", "tunnelCard"):
            with self.subTest(where=name):
                self.assertIn("tunnelIsDropBox(row)", _code(_function(name)),
                              "%s decides for itself whether to crown "
                              "the row" % name)

    def test_nothing_infers_a_drop_box_from_the_kernel_or_the_link(self):
        """The guesses the server deliberately refused to make.

        `row.linked` is false for a drop-box and false for an endpoint
        whose beacon has not checked in yet, so a crown read off the link
        is put on the wrong row and taken off again at the next
        check-in. The kernel is no better: a drop-box is a role, and a
        laptop started from that unit is playing it.
        """
        body = _code(_function("tunnelIsDropBox")).lower()

        for guess in ("-rpi", "raspberry", "aarch64", "linked", "hostname",
                      "row.os", "peer"):
            with self.subTest(guess=guess):
                self.assertNotIn(guess, body,
                                 "the crown is inferred from %r rather "
                                 "than read off what the endpoint said"
                                 % guess)

    def test_the_gold_is_declared_once_and_is_not_the_warning_colour(self):
        sheet = _style()
        root = re.search(r":root\{(.*?)\}", sheet, re.S)
        self.assertIsNotNone(root, "the page has no :root block")
        root = root.group(1)

        self.assertEqual(len(re.findall(r"--gold\s*:", root)), 1,
                         "the gold is declared twice, or not in :root -- "
                         "the palette is where a hue is decided")
        values = {}
        for name in ("--gold", "--gold-dim", "--yellow"):
            found = re.search(re.escape(name) + r":(#[0-9a-f]{6})", root)
            self.assertIsNotNone(found, "%s is not defined" % name)
            values[name] = found.group(1)
        self.assertNotEqual(values["--gold"], values["--yellow"],
                            "the crown is drawn in the colour this page "
                            "spends on warnings, so a crowned row and a "
                            "missing shell port range say the same thing")
        self.assertNotEqual(values["--gold-dim"], values["--yellow"])
        # One job, the way --olive was given one: every rule that reads
        # the gold is a crown rule. A third accent that spread would be a
        # third colour for an operator to learn.
        readers = [selector for selector, body in _flat_rules(sheet)
                   if "var(--gold" in body]
        self.assertTrue(readers, "nothing reads the gold")
        for selector in readers:
            with self.subTest(selector=selector):
                self.assertRegex(selector, r"tc-crown|tc-royal",
                                 "the gold has left the crown")
        # And the crown's own rule names the variable rather than the
        # literal, so the palette stays the place the hue is decided.
        crown = [body for selector, body in _flat_rules(sheet)
                 if selector == ".tc-crown"]
        self.assertEqual(len(crown), 1, "there is no .tc-crown rule")
        self.assertIn("var(--gold)", crown[0])
        self.assertNotIn("#", crown[0],
                         "the crown carries its own hex: %s" % crown[0])

    def test_the_two_golds_never_share_a_surface(self):
        """The claim `:root`'s comment rests on, and the one it got wrong.

        That comment used to call --gold "a third accent in a palette
        that has two". The palette has two *variables*; the page already
        spends #ffd700 -- pure gold, five degrees of hue from #d4af37 --
        as a literal in seven places, so gold here already meant
        highlight, selection, task and low severity before the crown
        existed. --gold is the fourth accent, not the third.

        The test above is structurally blind to those seven: it inspects
        `var(--gold…)` readers, and a literal reads no variable. This one
        is about the literals, and what it can honestly hold is the
        reason the overlap is acceptable: **the two golds are never on
        one surface.** Every #ffd700 in this page belongs to the server
        log drawer, the process list, the namespace tags, the Nmap
        severity badges or the pivot map; none of them is drawn by the
        tunnel console, so no row, no card and no table shows both.

        What it does NOT claim, twice over. First, that the two never
        appear on screen together: the log drawer opens *over* the
        console and the toasts land in its corner, which is two panels
        and not one surface, and a test that pretended otherwise would be
        a test about the window manager. Second, that it covers all seven
        #ffd700 surfaces. It reads **stylesheet rules**, so it holds the
        five that are rules; `EDR_SEV_COLORS.low` and the pivot map's
        Selected node are inline JavaScript values and are outside its
        reach. Those two belong to the Nmap badge list and the pivot map,
        neither of which this console draws, but that is an argument and
        not a measurement -- said here rather than claimed in `:root`.
        """
        sheet = _style()
        bright = [selector for selector, body in _flat_rules(sheet)
                  if re.search(r"#ffd700|255\s*,\s*215\s*,\s*0", body, re.I)]
        self.assertTrue(bright,
                        "no rule spends #ffd700 any more, so this test is "
                        "about a collision that no longer exists -- "
                        "delete it and simplify :root's comment")
        self.assertIn(".proc-tag.beacon", [s.strip() for s in bright])
        self.assertIn(".ns-tag.highlight", [s.strip() for s in bright])

        # Every class list the console puts on one element. A compound
        # selector is read as the set it needs, so `.proc-tag.beacon`
        # asks for both names on one element rather than for the word
        # "beacon" anywhere in the console -- which the comments say
        # often, and which is not a surface.
        drawn = _console_whole()
        emitted = [set(re.findall(r"[\w-]+", value))
                   for value in re.findall(r'class="([^"]*)"', drawn)]
        # The names the row builder pushes at runtime instead of writing
        # into an attribute. Folded into every element's set, which
        # over-counts in the direction that fails rather than passes.
        runtime = set(re.findall(
            r'class(?:es|List)?\.(?:push|add|toggle)\("([\w-]+)"', drawn))
        emitted = [one | runtime for one in emitted] + [runtime]

        for selector in bright:
            wants = set(re.findall(r"\.([a-zA-Z][\w-]*)", selector))
            if not wants:
                continue
            with self.subTest(wears_the_bright_gold=selector.strip()):
                self.assertFalse(
                    [one for one in emitted if wants <= one],
                    "the tunnel console draws %s, which is painted "
                    "#ffd700 -- so the drop-box's --gold and the page's "
                    "highlight gold are now on one surface, five degrees "
                    "of hue apart, and the crown's colour has stopped "
                    "meaning one thing" % selector.strip())

    def test_the_crown_is_an_icon_with_a_name(self):
        """Colour is never the only carrier on this page.

        `listenerHealth` states the rule it follows -- "a colour an
        operator has to learn is a colour that says nothing at 3am" --
        so the crown is a drawing with a name beside the identity, and
        the gold is what it happens to be drawn in.

        The drawing is the sprite's `#i-crown`, which the RelayKing
        button already referenced: one copy per drawing is what an inline
        sprite is for. Held here anyway, because a crown that resolves to
        no symbol draws nothing at all and says nothing about it -- which
        is the one failure mode a sprite has and an emoji did not.
        """
        page = _page()
        self.assertIn('<symbol id="i-crown"', page, "the sprite has no crown")
        symbol = page[page.index('<symbol id="i-crown"'):]
        symbol = symbol[:symbol.index("</symbol>")]

        self.assertIn('viewBox="0 0 24 24"', symbol,
                      "the crown is not drawn on its neighbours' grid")
        self.assertIn("stroke-width", symbol)
        self.assertIn("<path", symbol)
        for outside in ("<image", "href", "url(", 'fill="#'):
            with self.subTest(outside=outside):
                self.assertNotIn(outside, symbol,
                                 "the crown reaches outside the sprite, "
                                 "or paints a colour of its own instead "
                                 "of taking currentColor")
        crown = _code(_function("tunnelCrown"))
        self.assertIn('ico("crown")', crown,
                      "the crown is not drawn through the helper that "
                      "reports a name the sprite lacks")
        self.assertIn("title=", crown, "the crown has no name")
        self.assertIn("drop-box", crown,
                      "the name is not this project's own word for it")
        self.assertIn("no beacon above it", crown,
                      "the hover says the word again rather than what it "
                      "means")
        # And it claims only what the announcement carries. The endpoint
        # says "I am the standalone endpoint, with no beacon above me";
        # it does not say which unit started it, and the demo rig's
        # endpoint -- built in process by a Python harness and crowned in
        # docs/screenshots/27_tunnel_console.png -- makes that clause
        # false in the very row that ships with the documentation.
        for over in ("its own unit", "started from"):
            with self.subTest(claim=over):
                self.assertNotIn(over, crown,
                                 "the hover says the endpoint was %r, "
                                 "which is not in the announcement: the "
                                 "endpoint reports that it has no beacon "
                                 "above it and nothing about how it was "
                                 "launched" % over)
        # Nor does the hover spell the announced word. Not a style rule:
        # the crown's markup goes into the row, and
        # `test_only_a_list_is_an_announcement_and_it_is_read_for_the_word`
        # holds that the row never prints what came out of `features` by
        # asserting the word is absent from the drawn markup. A hover
        # carrying it puts it there, and that fence then fails --
        # *loudly*, with "the announcement is printed into the row
        # instead of read", rather than going quiet. Measured on
        # 2026-12-03 by substituting the wider sentence and running the
        # page suites: that one test fails and its two neighbours do not.
        # `test_a_hostile_feature_string_is_never_drawn` asserts `<img`,
        # `onerror` and the escaped form, never the announced word;
        # `test_the_crown_rests_on_what_the_endpoint_said` counts the
        # double-quoted `"standalone"` the predicate spells, which a
        # single-quoted JS literal in the hover is not. This assertion
        # exists so the cost lands here, on the sentence, instead of on
        # a true fence somebody weakens to let the sentence through.
        self.assertNotIn("standalone", crown,
                         "the hover spells the announced word, so it is "
                         "printed into every crowned row -- which breaks "
                         "the fence that holds nothing from `features` "
                         "is drawn")
        self.assertNotIn("hardware", crown,
                         "the crown claims hardware, which is not what "
                         "the endpoint reported: it said it has no beacon "
                         "above it, and a laptop started from that unit "
                         "is playing the drop-box's role")

    def test_the_header_pill_wears_no_crown(self):
        """A crowned server would be a lie about the server.

        There is one tunnel server per deployment -- one implant-facing
        port, one port table, one key store -- and the pill and the strip
        are both about that object. Neither is ever a drop-box.
        """
        for name in ("tunnelDrawPill", "drawTunnelServer"):
            body = _code(_function(name))
            for word in ("crown", "tc-royal", "tunnelIsDropBox",
                         "drop-box", "standalone"):
                with self.subTest(where=name, word=word):
                    self.assertNotIn(word, body,
                                     "%s says %r about the tunnel server, "
                                     "which is one object per deployment "
                                     "and never a drop-box" % (name, word))

    def test_the_crown_moves_no_row_and_hides_none(self):
        """Every endpoint keeps its row, and the sort stays the operator's.

        The listener console pins its row zero first whatever the sort,
        because that row is the built-in listener and is not one of the
        others. This is not that: a drop-box is an endpoint like the
        rest, and a row that jumped the sort is a row an operator cannot
        find twice.
        """
        for name in ("drawTunnelRows", "tunnelSortValue"):
            body = _code(_function(name))
            for word in ("tunnelIsDropBox", "standalone", "features",
                         "tc-royal"):
                with self.subTest(where=name, word=word):
                    self.assertNotIn(word, body,
                                     "%s knows about the drop-box, so the "
                                     "crown filters, reorders or pins a "
                                     "row" % name)

    def test_the_field_the_crown_rests_on_is_one_a_real_row_carries(self):
        """A rename in the tunnel server must not leave the crown dark.

        Nothing else in this file sees a row from a real `TunnelServer`,
        and the endpoint-row fixture is hand-written. `features` renamed
        there would take the crown off every drop-box with no test
        saying so: the predicate would read `undefined`, answer false,
        and the row would merely look ordinary.

        Built the way `TestTheRowFixtureMatchesTheRealThing` in
        test_tunnel_gui builds one -- a port table with one identity
        already in it, which `endpoints()` reports as disconnected
        without anything having to connect. The port is recorded, never
        bound.
        """
        from software.c2.beacon import TUNNEL_FEATURE_STANDALONE
        from software.c2.tunnel.keys import KeyStore
        from software.c2.tunnel.server import TunnelServer

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        port = _free_port()
        (root / "ports.json").write_text(
            json.dumps({"version": 1, "ports": {"a1b2c3d4e5f6": port}}),
            encoding="utf-8")
        server = TunnelServer(KeyStore(root / "keys.json"), "127.0.0.1", 0,
                              (port, port), str(root / "ports.json"))

        rows = server.endpoints()
        self.assertEqual([row["identity"] for row in rows], ["a1b2c3d4e5f6"])
        self.assertIn("features", rows[0],
                      "the crown rests on a field a real endpoint row "
                      "does not carry")
        # And the word the page looks for is the endpoint's own, not a
        # second spelling of it.
        self.assertIn('"%s"' % TUNNEL_FEATURE_STANDALONE,
                      _code(_function("tunnelIsDropBox")),
                      "the page looks for a word no endpoint announces")


_ROW_FUNCTIONS = ["tunnelBytes", "tunnelRefusals", "tunnelEndpointHealth",
                  "tunnelIsDropBox", "tunnelCrown", "tunnelRowHtml"]


def _run_rows(call, names=None):
    """Evaluate `call` against the page's own row-builder functions.

    Module level rather than a method, because the end-to-end fence below
    needs the same harness from a different base class -- it drives a real
    tunnel server as well as the page.
    """
    import subprocess

    pieces = "".join(_function(name) for name in names or _ROW_FUNCTIONS)
    script = (
        "const esc = s => String(s === undefined || s === null ? '' : s)"
        ".replace(/&/g,'&amp;').replace(/</g,'&lt;')"
        ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;')"
        ".replace(/'/g,'&#39;');\n"
        "const ico = (n, c) => '<svg class=\"ico' + (c ? ' '+c : '')"
        " + '\" aria-hidden=\"true\"><use href=\"#i-' + n"
        " + '\"></use></svg>';\n"
        + pieces
        + "process.stdout.write(JSON.stringify(%s));\n" % call)
    done = subprocess.run(["node", "-e", script], capture_output=True,
                          text=True, timeout=30)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestWhatAnEndpointRowDraws(unittest.TestCase):
    """The row builder, run rather than read."""

    def _run(self, call, names=None):
        return _run_rows(call, names)

    def _row(self, **over):
        from software.tests.test_tunnel_gui import _endpoint

        row = _endpoint()
        row.update({"agent": "probe-1", "linked": True, "interval": 300,
                    "pending": False, "pending_action": None,
                    "expected": None, "expected_seconds": None,
                    "refusal": "", "detail": "", "user": "root"})
        # `features` is not overridden here: `_endpoint()` carries the
        # ordinary endpoint's own `["shell"]`, which is the uncrowned
        # case, and the crowned one and the absent key are each a test
        # of their own below.
        row.update(over)
        return row

    def test_a_connected_row_draws_its_identity_and_ports(self):
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row()))

        self.assertIn("a1b2c3d4e5f6", html)
        self.assertIn("data-tunnel-row", html)
        self.assertIn("19050", html, "the SOCKS port is not in the row")
        self.assertIn("40300", html, "the shell port is not in the row")
        self.assertIn("probe-1", html, "the fleet agent is not in the row")

    def test_a_disconnected_row_keeps_its_row(self):
        # An identity that has been seen is a thing an operator looks for
        # after it goes away: dropping the row would answer "where did it
        # go" with silence.
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(state="disconnected",
                                                shell=None,
                                                shell_password=None)))

        self.assertIn("a1b2c3d4e5f6", html)
        self.assertIn("disconnected", html)

    def test_an_unlinked_row_says_why_it_cannot_be_tasked(self):
        detail = ("no fleet agent reported this host, so this endpoint "
                  "cannot be started or stopped from here")
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(agent=None, linked=False,
                                                detail=detail)))

        self.assertIn("unlinked", html)

    def test_a_pending_row_shows_the_expected_time(self):
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(pending=True,
                                                pending_action="stop",
                                                expected="14:05:10")))

        self.assertIn("14:05:10", html)
        self.assertIn("pending", html)

    def test_a_hostile_hostname_stays_text(self):
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(
                             hostname="<img src=x onerror=alert(1)>")))

        self.assertNotIn("<img", html)
        self.assertIn("&lt;img", html)

    def test_the_selected_row_is_marked(self):
        row = self._row()
        plain = self._run("tunnelRowHtml(%s, null)" % json.dumps(row))
        chosen = self._run('tunnelRowHtml(%s, "a1b2c3d4e5f6")'
                           % json.dumps(row))

        self.assertNotIn('class="on"', plain)
        self.assertIn("on", chosen)

    # ── The crown on the drop-box's row ──
    #
    # The endpoint that runs on the operator's own hardware implant, with
    # no beacon above it, announces `"standalone"` in its HELLO's
    # `features`. These run the row builder against the shapes that list
    # arrives in.

    def test_a_drop_box_row_is_crowned(self):
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(
                             features=["shell", "standalone"])))

        self.assertIn("tc-royal", html, "the drop-box's row is not marked")
        self.assertIn("#i-crown", html, "the row wears no crown")
        self.assertIn("drop-box", html,
                      "the crown has no name, so the gold is the only "
                      "thing saying what this row is")
        self.assertIn("a1b2c3d4e5f6", html)
        self.assertLess(html.index("#i-crown"), html.index("<strong>"),
                        "the crown is not beside the identity it is about")

    def test_an_ordinary_endpoint_row_is_not(self):
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(features=["shell"])))

        self.assertIn("a1b2c3d4e5f6", html, "the row did not draw at all")
        self.assertNotIn("tc-royal", html)
        self.assertNotIn("#i-crown", html)
        self.assertNotIn("drop-box", html)
        # Review Focus 1's third clause: "no empty space where a crown
        # would be". An uncrowned row must not carry the crown's span at
        # all -- `<span class="tc-crown"></span>` drawn unconditionally
        # would satisfy every assertion above and leave a hole in the
        # identity column of every ordinary row.
        self.assertNotIn("tc-crown", html)

    def test_an_endpoint_from_an_older_image_is_not_crowned(self):
        # Focus 1, in the two shapes "it announced nothing" arrives in.
        #
        # `[]` is what an older image really produces, and the comment
        # here used to present the missing key as that shape instead:
        # `TunnelServer.endpoints()` always writes `features`, and a
        # build that announced nothing gets an empty list, never an
        # absent key. The missing key is what a hand-rolled client -- or
        # a row cached by some other page -- could hand this builder.
        # `Array.isArray` makes the two identical, and `_features` is
        # fenced directly, so the difference never mattered; the comment
        # claiming otherwise did.
        empty = self._row(features=[])
        absent = self._row()
        del absent["features"]

        for what, row in (("[] -- the route's own shape", empty),
                          ("no key at all", absent)):
            html = self._run("tunnelRowHtml(%s, null)" % json.dumps(row))
            with self.subTest(announced=what):
                self.assertIn("a1b2c3d4e5f6", html,
                              "the row did not draw at all")
                self.assertNotIn("tc-royal", html)
                self.assertNotIn("#i-crown", html)
                self.assertNotIn("tc-crown", html,
                                 "an older image's row carries the "
                                 "crown's span with nothing in it, which "
                                 "is the empty space Review Focus 1 "
                                 "forbids")

    def test_only_a_list_is_an_announcement_and_it_is_read_for_the_word(self):
        # Focus 2, both halves, which is why this is one test: `features`
        # is an announcement only when it is a list, and a list is then
        # read for the word it carries and nothing else about its shape.
        #
        # An object is not a list of announcements, so it announced
        # nothing -- which is how the tunnel server's own `_features`
        # reads a value of the wrong shape.
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(
                             features={"standalone": True})))

        self.assertIn("a1b2c3d4e5f6", html, "the row did not draw at all")
        self.assertNotIn("tc-royal", html)
        self.assertNotIn("tc-crown", html)
        self.assertNotIn("standalone", html)
        # A list with a non-string in it is still a list that carries the
        # word, and the word is what the endpoint said, so it IS crowned.
        # `_features` drops the 7 before the row leaves the tunnel
        # server, so this shape cannot really arrive; what matters is
        # that the junk neither crowns the row on its own nor stops the
        # one announcement being read, and that the list itself is never
        # drawn. The shape that must be refused is the object above --
        # not an imperfect list.
        mixed = self._run("tunnelRowHtml(%s, null)"
                          % json.dumps(self._row(
                              features=["standalone", 7])))

        self.assertIn("tc-royal", mixed)
        self.assertNotIn("standalone", mixed,
                         "the announcement is printed into the row "
                         "instead of read")

    def test_a_crowned_row_still_shows_its_fleet_agent(self):
        # Focus 3. The crown and the link are two separate facts. A
        # drop-box usually has no fleet agent above it, but an operator
        # may well run a beacon on the same box -- and then the row is
        # both, because the crown was never read off the link.
        html = self._run("tunnelRowHtml(%s, null)"
                         % json.dumps(self._row(
                             features=["shell", "standalone"],
                             agent="probe-1", linked=True, interval=300)))

        self.assertIn("tc-royal", html)
        self.assertIn("probe-1", html,
                      "a crowned row lost the fleet agent it is linked to")
        self.assertNotIn("unlinked", html)

    def test_a_hostile_feature_string_is_never_drawn(self):
        # Focus 5. `features` crosses the tunnel from the far end, so
        # every string in it is one the endpoint chose. The claim is
        # stronger than "it is escaped": nothing out of that list is
        # drawn at all -- the crown's words are the page's own literals
        # -- so the hostile string reaches the markup in no form, escaped
        # or otherwise. And the one real announcement beside it is still
        # read.
        hostile = "<img src=x onerror=alert(1)>"
        crowned = self._run("tunnelRowHtml(%s, null)"
                            % json.dumps(self._row(
                                features=["standalone", hostile])))
        alone = self._run("tunnelRowHtml(%s, null)"
                          % json.dumps(self._row(features=[hostile])))

        self.assertIn("tc-royal", crowned)
        self.assertNotIn("tc-royal", alone)
        self.assertNotIn("tc-crown", alone)
        for where, html in (("crowned", crowned), ("not crowned", alone)):
            with self.subTest(row=where):
                self.assertIn("a1b2c3d4e5f6", html,
                              "the row did not draw at all")
                self.assertNotIn("<img", html)
                self.assertNotIn("onerror", html)
                # Not drawn, as opposed to drawn and escaped -- which is
                # what `test_a_hostile_hostname_stays_text` holds for a
                # field the row DOES print. Nothing from `features` is
                # printed, so neither form is here.
                self.assertNotIn("&lt;img", html,
                                 "the hostile string is escaped into the "
                                 "row; nothing from `features` should "
                                 "reach the markup at all")

    def test_the_rows_crown_has_a_name_a_screen_reader_reaches(self):
        """"Colour is never the only carrier" has to hold for a reader
        who cannot see the gold at all.

        The row's crown is a `<span>` whose only child is an
        `aria-hidden` `<svg>`, so it contributes no text: without a label
        it has no accessible name and the gold is the only thing left.
        `title` is a tooltip -- some assistive technology falls back to
        it, and none is required to. The page fences this for its
        icon-only *buttons* (`test_an_icon_only_button_still_has_a_name`
        in test_operator_look); a span is not a button and nothing held
        this one.

        `aria-label` alone was not enough, and this test asserted only
        that the attribute was there. A bare `<span>` carries no role, so
        it maps to `generic` -- and ARIA does not support naming
        `generic`, which means the label is dropped and the crown is
        colour-only again for exactly the reader it was written for. The
        name is reachable only with a role that takes one, so the span is
        `role="img"`: it IS one drawing with one name, which is what that
        role says.
        """
        html = self._run("tunnelCrown(false)")

        label = re.search(r'aria-label="([^"]*)"', html)
        title = re.search(r'title="([^"]*)"', html)
        self.assertIsNotNone(label,
                             "the row's crown has no accessible name: %s"
                             % html)
        self.assertIsNotNone(title, "the row's crown has no hover: %s" % html)
        self.assertEqual(label.group(1), title.group(1),
                         "the name a screen reader reads and the name a "
                         "pointer user hovers are two different "
                         "sentences")
        self.assertIn("drop-box", label.group(1))
        self.assertIn('role="img"', html,
                      "the row's crown labels an element with no role, "
                      "which maps to `generic` -- a role ARIA does not "
                      "let you name, so the label is dropped and the "
                      "gold is the only carrier left: %s" % html)
        self.assertIn('aria-hidden="true"', html,
                      "the drawing is not hidden from the reader the "
                      "label is for, so the crown is announced twice")
        # And the card's crown is NOT given one, on purpose: `aria-label`
        # replaces an element's contents as its accessible name, and the
        # card's contents are already the word.
        worded = self._run("tunnelCrown(true)")

        self.assertNotIn("aria-label", worded,
                         "the card's crown carries a label that replaces "
                         "the word it prints")
        # Nor a role. `role="img"` on an element with no accessible name
        # is an image a reader is told about and cannot be told anything
        # about; the card's crown is decoration beside the word it
        # decorates, and a bare span is what says that.
        self.assertNotIn("role=", worded,
                         "the card's crown is given a role but no name, "
                         "so a reader is told there is an image here and "
                         "nothing about it")
        self.assertIn("drop-box</span>", worded,
                      "the card's crown does not print the word")

    def test_the_selected_drop_boxs_card_wears_it_too(self):
        # The second of the two places, run rather than read. The card
        # has room for the word as text, which a table cell does not, so
        # it says it there as well as in the hover.
        names = ["tunnelBytes", "tunnelRefusals", "tunnelKv", "tunnelCmd",
                 "tunnelShellBlock", "tunnelIsDropBox", "tunnelCrown",
                 "tunnelCard"]
        crowned = self._run("tunnelCard(%s)" % json.dumps(
            self._row(features=["shell", "standalone"])), names)
        plain = self._run("tunnelCard(%s)" % json.dumps(
            self._row(features=["shell"])), names)

        self.assertIn("#i-crown", crowned)
        self.assertIn("drop-box", crowned,
                      "the card has room for the word and withholds it")
        self.assertLess(crowned.index("#i-crown"),
                        crowned.index("a1b2c3d4e5f6"),
                        "the crown is not at the head of the card")
        self.assertIn("a1b2c3d4e5f6", plain, "the card did not draw at all")
        self.assertNotIn("#i-crown", plain)
        self.assertNotIn("drop-box", plain)


class TestTheCrownOutlivesTheConnection(_EndpointCase):
    """Review Focus 4, on the row the tunnel server really emits.

    This test lives here, in the console's file, and not beside the
    endpoint's own fences in `test_tunnel_endpoint.py`, because the claim
    it holds is the console's: *the crown belongs to the identity, not to
    the connection.* That claim spans two processes -- what
    `TunnelServer.endpoints()` puts in the row and what `tunnelRowHtml`
    does with it -- and it is only true if BOTH halves hold. A fence in
    either file alone can be green while the feature is broken, which is
    exactly what happened: the row-builder fence handed the page
    `features=["shell","standalone"]` beside `state="disconnected"`, a
    combination `endpoints()` was structurally incapable of producing,
    because it read `features` off the live channel and the channel is
    gone the moment the endpoint drops. Green fence, absent behaviour.

    So this one drives a real endpoint into a real server, drops it, and
    feeds the row the server actually emitted to the page's own row
    builder. The endpoint harness comes from `test_tunnel_endpoint`, the
    row builder from this file.

    **The node skip is per method, not on the class, and that is not
    tidiness.** Two of these four tests never invoke node: they are about
    what `TunnelServer.endpoints()` emits and where that answer is kept,
    which is Python on both sides. With the skip on the class, a runner
    without node skipped all four -- and on that runner the regression
    this whole wave exists to stop was held only by `test_docs`'s source
    grep for `self._announced`, which is exactly the proxy-fence shape the
    wave was fixing. The two halves have different prerequisites, so they
    carry different gates.
    """

    def _drawable(self, real):
        """`real` as the panel receives it: the route's row, then the page's.

        Everything `TunnelServer.endpoints()` emits comes from `real` and
        overwrites the fixture, so nothing this test asserts about
        `features` can come from a fixture that merely agrees with it. The
        fixture supplies only the keys `endpoints()` does not: the SOCKS
        and shell port statistics, which the supervisor merges in from the
        two listeners, and the ones `_tunnel_row` fills from the fleet
        table.
        """
        from software.tests.test_tunnel_gui import _endpoint

        row = _endpoint()
        row.update({"interval": 300, "pending": False, "pending_action": None,
                    "expected": None, "expected_seconds": None,
                    "refusal": "", "detail": ""})
        row.update(server_mod._tunnel_row(real))
        return row

    def server_drops_it(self, server, identity="build-alpha"):
        """Wait until `identity` has no channel, and return its row."""
        self.wait_for(
            lambda: self.row(server, identity)["state"] == "disconnected",
            what="the endpoint's channel leaving the server")
        return self.row(server, identity)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_drop_box_that_dropped_off_is_still_crowned(self):
        server = self.start_server()
        endpoint = self.start_endpoint(
            self.config_for(server.port),
            factory=lambda config: TunnelEndpoint(config, standalone=True))
        live = self.wait_connected(server)
        self.assertIn("standalone", live["features"],
                      "the server's row does not carry the announcement "
                      "even while the endpoint is connected")

        endpoint.stop()
        gone = self.server_drops_it(server)

        self.assertEqual(gone["state"], "disconnected")
        self.assertIn("standalone", gone["features"],
                      "the row forgot what the endpoint announced as soon "
                      "as it went away, so the crown is a property of the "
                      "connection instead of the identity")
        # And the measurements of the host are still blanked. The two
        # rules are not in conflict and `endpoints()`'s docstring says
        # why: a hostname is something this side measured about a host
        # that is not here, an announcement is a property of the
        # identity.
        for field, blank in (("hostname", None), ("os", None),
                             ("endpoint_crypto", None), ("history", "")):
            with self.subTest(field=field):
                self.assertEqual(gone[field], blank,
                                 "a disconnected row claims to know %s, "
                                 "which is a measurement of a host that "
                                 "is not answering" % field)

        html = _run_rows("tunnelRowHtml(%s, null)"
                         % json.dumps(self._drawable(gone)))

        self.assertIn("tc-royal", html)
        self.assertIn("#i-crown", html)
        self.assertIn("disconnected", html)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_an_ordinary_endpoint_that_dropped_off_is_not_crowned(self):
        # The other half, and the reason the memory is per identity: a
        # server that remembered "standalone" for every identity once one
        # had said it would crown the whole table.
        server = self.start_server()
        endpoint = self.start_endpoint(self.config_for(server.port))
        self.wait_connected(server)

        endpoint.stop()
        gone = self.server_drops_it(server)

        self.assertEqual(gone["features"], ["shell"],
                         "the plain endpoint's announcement was not kept "
                         "as it was given")
        html = _run_rows("tunnelRowHtml(%s, null)"
                         % json.dumps(self._drawable(gone)))

        self.assertNotIn("tc-royal", html)
        self.assertNotIn("tc-crown", html)

    def test_the_last_announcement_wins_so_a_re_imaged_device_loses_it(self):
        # No node: this one is about what `endpoints()` emits and nothing
        # about how the row is drawn, so it holds on a runner that cannot
        # run the page at all.
        #
        # The other half of "self-correcting", within one server run: the
        # memory is the latest announcement and not the union of them.
        # An identity re-imaged without `raccoon-tunnel.service` dials in
        # saying only `shell`, and the crown has to come off -- a memory
        # that accumulated, or one that refused to be overwritten, would
        # keep crowning a device that has stopped being the drop-box,
        # which is the same defect as persisting it and only shorter.
        server = self.start_server()
        crowned = self.start_endpoint(
            self.config_for(server.port),
            factory=lambda config: TunnelEndpoint(config, standalone=True))
        self.wait_connected(server)
        crowned.stop()
        self.assertIn("standalone", self.server_drops_it(server)["features"])

        plain = self.start_endpoint(self.config_for(server.port))
        self.wait_connected(server)
        self.assertEqual(self.row(server, "build-alpha")["features"],
                         ["shell"],
                         "the live channel's own list is wrong, so this "
                         "test is not about the memory at all")

        # Dropped again, so the row is read off the memory rather than
        # off the channel. Asserting while it was connected proved
        # nothing: `endpoints()` reads the live channel then, and a
        # memory that refused to be overwritten would have passed --
        # which is how this test was written the first time.
        plain.stop()

        self.assertEqual(self.server_drops_it(server)["features"], ["shell"],
                         "the identity kept an announcement it has "
                         "stopped making")

    def test_the_memory_is_in_process_and_never_written_to_the_port_table(self):
        """The ruling behind the memory, held where it can be undone.

        No node: this is the server's own answer and where it is kept, so
        it holds on a runner that cannot run the page at all.

        Persisting the announcement would have this server keep a claim
        the endpoint made: a drop-box re-imaged without
        `raccoon-tunnel.service` would wear the crown for ever, because
        nothing would ever contradict a line on disk. In memory it is
        self-correcting -- after a team-server restart there is no crown
        until the endpoint dials in and says so again.
        """
        server = self.start_server()
        endpoint = self.start_endpoint(
            self.config_for(server.port),
            factory=lambda config: TunnelEndpoint(config, standalone=True))
        self.wait_connected(server)
        endpoint.stop()

        with open(self.state_path, encoding="utf-8") as handle:
            document = json.load(handle)

        self.assertNotIn("standalone", json.dumps(document),
                         "the announcement is in %s, so a re-imaged "
                         "drop-box would stay crowned for ever"
                         % self.state_path)
        # A second server on the same table is the restart, and it starts
        # with no crown for an identity that has not dialled in.
        restarted = TunnelServer(self.store, "127.0.0.1", 0, _PORT_RANGE,
                                 self.state_path)
        self.addCleanup(restarted.stop)
        rows = {row["identity"]: row for row in restarted.endpoints()}

        self.assertIn("build-alpha", rows,
                      "the identity lost its SOCKS port across the "
                      "restart, which is what the port table is for")
        self.assertEqual(rows["build-alpha"]["features"], [])


class TestTheNewTunnelServerForm(unittest.TestCase):
    """What the form asks for, and the one thing it will not ask for.

    The shell port range is a root shell on the implant host. Its
    absence is the switch, `configs/raccoon.yaml` carries the warning,
    and `docs/TUNNEL.md` promises in so many words that a missing range
    is reported as the reason rather than fixed behind the operator's
    back. So this form has no field for it and says where it goes -- an
    input that cannot work is worse than none, and this one would open
    that port if it did.
    """

    def test_the_form_asks_for_a_port_and_nothing_else_outside_the_fold(self):
        form = _function("showTunnelNew")
        outside = form[:form.index("<details>")]

        self.assertIn('id="tc-new-port"', outside,
                      "the bind port is not the field asked first")
        inputs = re.findall(r'<(?:input|select) id="(tc-new-[a-z-]+)"',
                            outside)
        self.assertEqual(inputs, ["tc-new-port"],
                         "the quick path asks for more than the one thing "
                         "a tunnel server cannot be guessed without: %s"
                         % inputs)

    def test_the_socks_range_is_proposed_and_editable(self):
        form = _function("showTunnelNew")

        for field in ("tc-new-socks-first", "tc-new-socks-last"):
            with self.subTest(field=field):
                self.assertIn('id="%s"' % field, form)
                self.assertNotIn('id="%s" readonly' % field, form)
        self.assertIn("19050", form, "no SOCKS range is proposed")
        self.assertIn("19099", form)

    def test_the_form_says_the_shell_range_is_a_file_act(self):
        form = _function("showTunnelNew")

        self.assertIn("root shell", form,
                      "the form does not say what the shell range is")
        self.assertIn("raccoon.yaml", form,
                      "the form does not say where the shell range goes")
        for key in ("shell_port_first", "shell_port_last"):
            with self.subTest(key=key):
                self.assertIn(key, form,
                              "the form does not name the setting an "
                              "operator has to search raccoon.yaml for")

    def test_the_form_offers_no_shell_range_field(self):
        form = _function("showTunnelNew")
        fields = re.findall(r'<(?:input|select) id="([a-z0-9-]+)"', form)

        for field in fields:
            with self.subTest(field=field):
                self.assertNotIn("shell", field,
                                 "the form offers a shell field; the shell "
                                 "port range is the one setting on this "
                                 "screen that is not the console's to "
                                 "write")
        sent = _function("tunnelCreate")
        for key in ("shell_port_first", "shell_port_last",
                    "shell_transcript_dir"):
            with self.subTest(key=key):
                self.assertNotIn(key, sent,
                                 "the create request carries %s" % key)

    def test_create_and_create_and_start_are_two_buttons(self):
        form = _function("showTunnelNew")

        self.assertIn("tunnelCreate(true)", form)
        self.assertIn("tunnelCreate(false)", form)
        self.assertLess(form.index("tunnelCreate(true)"),
                        form.index("tunnelCreate(false)"),
                        "Create and start is not the primary action")

    def test_a_refusal_is_shown_verbatim_in_the_form(self):
        body = _function("tunnelCreate")

        self.assertIn('id="tc-new-refusal"', _function("showTunnelNew"))
        self.assertIn("lc-refusal", body)
        self.assertIn("esc(body.error", body,
                      "the refusal is not the validator's own sentence")
        self.assertNotIn("Invalid", body,
                         "a second opinion is written here; two validators "
                         "drift")

    def test_a_start_that_failed_is_said_and_the_form_still_closes(self):
        # Created, not started. An operator who has to free a port should
        # not also have to describe the server again, and the toast is
        # where the route's `start_refused` reaches them.
        body = _function("tunnelCreate")

        self.assertIn("start_refused", body)
        at = body.index("start_refused")
        self.assertIn("toast(", body[at:at + 300])

    def test_the_button_that_opens_it_is_in_the_consoles_own_bar(self):
        page = _page()
        view = page[page.index('<div id="tunnel-view"'):]
        view = view[:view.index('<div class="lc-table-wrap">')]

        self.assertIn("showTunnelNew()", view)
        self.assertIn("New tunnel server", view)
        self.assertIn("lc-primary", view,
                      "the one control that makes something is not the "
                      "primary one")

    def test_a_refused_new_button_does_not_look_like_the_thing_to_press(self):
        # The first disabled primary in this page: the listeners' New is
        # always available, this one is not. `opacity:0.4` alone left the
        # red reading as "do this first" beside an enabled Stop.
        page = _page()
        style = page[page.index("<style>"):page.index("</style>")]

        self.assertIn(".lc-tools button.lc-primary:disabled", style,
                      "a New button that cannot be pressed keeps the "
                      "accent that says to press it")
        rule = style[style.index(".lc-tools button.lc-primary:disabled"):]
        rule = rule[:rule.index("}")]
        self.assertIn("var(--text2)", rule)
        self.assertNotIn("--red", rule)

    def test_the_button_is_refused_when_there_already_is_one(self):
        # One tunnel server per deployment, so New is not a second one.
        tools = _function("tunnelRenderTools")

        self.assertIn('indexOf("New")', tools)
        at = tools.index('indexOf("New")')
        self.assertIn("exists", tools[at:at + 160],
                      "New is offered while a tunnel server already "
                      "exists, and the route would refuse it")


class TestTheHeaderPillAndTheOnePoll(unittest.TestCase):
    """Whether the tunnel is up, without opening anything.

    The listener pills answer "is anything listening" at a glance. The
    tunnel is the other half of that question -- an endpoint reaches this
    server through the tunnel server's port, and when that process is
    down every tunnel is down with it.
    """

    def test_one_pill_says_the_tunnel_state_and_the_endpoint_count(self):
        pill = _function("tunnelDrawPill")

        self.assertIn("tunnel-pill", _page(),
                      "the header has no slot for the tunnel pill")
        self.assertIn("lc-pill", pill, "the pill is not the header's own")
        self.assertIn("lc-dot", pill, "the pill carries no health light")
        self.assertIn("bind_port", pill,
                      "the pill does not say which port is up")
        self.assertIn("endpoint", pill,
                      "the pill does not say how many endpoints there are")

    def test_the_pill_uses_the_tables_own_health(self):
        # Decision 4 again, in the second place that maps those states.
        pill = _function("tunnelDrawPill")

        self.assertIn("listenerHealth(", pill)
        for word in ('"died"', '"unmanaged"'):
            with self.subTest(word=word):
                self.assertNotIn(word, pill)

    def test_the_pill_carries_the_reason_in_a_title(self):
        pill = _function("tunnelDrawPill")

        self.assertIn("title=", pill)
        self.assertIn("detail", pill,
                      "the hover says the state again instead of the "
                      "reason for it")

    def test_clicking_the_pill_opens_the_console(self):
        pill = _function("tunnelDrawPill")

        self.assertIn("showTunnelConsole", pill)

    def test_there_is_no_pill_when_nothing_is_configured(self):
        pill = _function("tunnelDrawPill")
        at = pill.index('innerHTML = ""')

        self.assertLess(at, pill.index("lc-pill"),
                        "the empty case is handled after the pill is "
                        "built, so a deployment with no tunnel server "
                        "gets a light for one")
        self.assertIn("unconfigured", pill[:at])

    def test_the_two_consoles_share_one_timer(self):
        poll = _function("startListenerPoll")

        self.assertIn("refreshListeners", poll)
        self.assertIn("refreshTunnel", poll)
        self.assertEqual(_script().count("setInterval(refreshTunnel"), 0,
                         "the tunnel has a timer of its own, so every "
                         "child's control socket is asked twice as often "
                         "-- and status() makes that call under the "
                         "supervisor's lock")

    def test_the_poll_rate_follows_whichever_console_is_open(self):
        poll = _function("startListenerPoll")

        self.assertIn("listenerConsoleOpen()", poll)
        self.assertIn("tunnelConsoleOpen()", poll)

    def test_the_poll_stops_while_the_tab_is_hidden(self):
        poll = _function("startListenerPoll")

        self.assertIn("document.hidden", poll)
        self.assertIn("refreshTunnel", _script()[
            _script().index('addEventListener("visibilitychange"'):][:400],
            "coming back to the tab refreshes the listeners and leaves "
            "the tunnel showing what it showed when the tab was hidden")

    def test_the_tunnel_pill_sits_left_of_the_listener_pills(self):
        page = _page()

        self.assertLess(page.index('id="tunnel-pill"'),
                        page.index('id="listener-pills"'))


class TestWhatAStartAndStopRemember(_RouteCase):
    """Decision 2, in the place it was missing.

    The boot pass starts what the store says was serving, so the store
    has to be told by every control that changes it -- not only by a
    create that carried `start: true`. That left two holes, and they are
    the two a reviewer found in the listener console on 2026-12-02 and
    `_remember_whether_it_should_come_back` closed there: a server the
    operator started from the console did not come back, and one they
    deliberately stopped came back anyway, re-opening a port they had
    closed on purpose.
    """

    def test_a_start_is_remembered(self):
        client = self.client()
        client.post("/api/server/tunnel", json=_block(), headers=self.auth())
        self.assertFalse(self.stored_block()["enabled"])

        client.post("/api/server/tunnel/start", headers=self.auth())

        self.assertTrue(self.stored_block()["enabled"],
                        "a server started from the console does not come "
                        "back after a restart")

    def test_a_stop_is_remembered(self):
        client = self.client()
        client.post("/api/server/tunnel", json=dict(_block(), start=True),
                    headers=self.auth())
        self.assertTrue(self.stored_block()["enabled"])

        client.post("/api/server/tunnel/stop", headers=self.auth())

        self.assertFalse(self.stored_block()["enabled"],
                         "a port the operator deliberately closed is "
                         "re-opened by the next restart")

    def test_the_yaml_half_gains_no_copy_in_the_store(self):
        # Or taking the block out of raccoon.yaml would stop working.
        block = self.yaml_configures_one()
        from software.c2.tunnel.supervisor import TunnelSupervisor

        supervisor = TunnelSupervisor(block, self.data_dir)
        self.addCleanup(supervisor.stop_all)
        client = self.client(supervisor)

        client.post("/api/server/tunnel/start", headers=self.auth())
        client.post("/api/server/tunnel/stop", headers=self.auth())

        self.assertEqual(self.stored_block(), {})


class TestTheYamlHalfIsNotTheConsolesToTouch(_RouteCase):
    """A stale store beside a live YAML block, which is a real deployment.

    An operator who created a tunnel server in the console and later
    wrote a `c2.tunnel_server` block with `enabled: true` has both. The
    file wins -- that is the stated precedence -- and everything that
    acts on the store has to notice.
    """

    def setUp(self):
        super().setUp()
        self.yaml = self.yaml_configures_one(_block(bind_port=18020))
        save = server_mod.save_stored_tunnel
        save(self.data_dir, dict(_block(bind_port=18021), enabled=True))

    def _client(self):
        from software.c2.tunnel.supervisor import TunnelSupervisor

        supervisor = TunnelSupervisor(self.yaml, self.data_dir)
        self.addCleanup(supervisor.stop_all)
        return self.client(supervisor), supervisor

    def test_the_boot_pass_does_not_start_it(self):
        # A YAML block binds nothing at boot, which is what it has always
        # done and what `docs/TUNNEL.md` states. The store beside it says
        # `enabled: true` and must not speak for the file's server.
        _client, supervisor = self._client()

        refusal = server_mod.start_stored_tunnel(
            supervisor, server_mod.load_stored_tunnel(self.data_dir))

        self.assertIsNone(refusal)
        self.assertEqual(supervisor.status()["state"], "stopped",
                         "the deployment's own tunnel server was started "
                         "at boot by a leftover file in the data "
                         "directory")

    def test_remove_is_refused_and_names_the_file(self):
        client, _supervisor = self._client()

        refused = client.delete("/api/server/tunnel", headers=self.auth())

        self.assertEqual(refused.status_code, 409,
                         refused.get_data(as_text=True))
        self.assertIn("raccoon.yaml", refused.get_json()["error"])

    def test_the_answer_does_not_offer_remove(self):
        client, _supervisor = self._client()

        body = client.get("/api/server/tunnel",
                          headers=self.auth()).get_json()

        self.assertEqual(body["origin"], "yaml")
        self.assertFalse(body["stored"],
                         "the console offers Remove for a server the file "
                         "owns, and Remove would appear to work")


class TestACorruptStoreDoesNotTrapTheOperator(_RouteCase):
    """Review Focus 2, past the part about booting.

    A store the validator refuses leaves a deployment with no tunnel
    server -- correctly. What must not happen is what happened: Create
    refused because a file existed, Remove refused because the answer
    said no file existed, and the reason in the log only.
    """

    def setUp(self):
        import argparse

        super().setUp()
        self.addCleanup(server_mod.tunnel_store_refusal.clear)
        server_mod.save_stored_tunnel(self.data_dir,
                                      _block(bind_port=99999))
        # Through the boot path, because that is where the store is
        # validated: `create_app` is handed a supervisor, it does not
        # build one. A test that skipped this would be asking the route
        # about a world no deployment is in.
        args = argparse.Namespace(config=None, no_manage_listeners=False,
                                  data_dir=str(self.data_dir))
        with self.assertLogs("raccoon.c2", level="WARNING"):
            self.assertIsNone(server_mod._build_tunnel_supervisor(
                args, argparse.ArgumentParser(), self.data_dir))

    def test_the_answer_says_a_file_is_there_and_why_it_is_not_running(self):
        body = self.client().get("/api/server/tunnel",
                                 headers=self.auth()).get_json()

        self.assertEqual(body["server"]["state"], "unconfigured")
        self.assertTrue(body["stored"],
                        "the console cannot offer Remove, because the "
                        "answer says there is nothing to remove")
        self.assertIn("bind_port", body["store_refusal"],
                      "the reason is in the log and nowhere an operator "
                      "looks")

    def test_remove_clears_it(self):
        client = self.client()

        gone = client.delete("/api/server/tunnel", headers=self.auth())

        self.assertEqual(gone.status_code, 200, gone.get_data(as_text=True))
        self.assertEqual(self.stored_block(), {})

    def test_the_reason_is_not_logged_once_per_poll(self):
        # A handler rather than `assertLogs`, which fails when nothing is
        # logged -- and nothing logged is the right answer here.
        # `assertNoLogs` is 3.10 and this project is 3.9.
        import logging

        seen = []
        handler = logging.Handler(level=logging.WARNING)
        handler.emit = seen.append
        log = logging.getLogger("raccoon.c2")
        log.addHandler(handler)
        self.addCleanup(log.removeHandler, handler)
        client = self.client()

        for _ in range(5):
            client.get("/api/server/tunnel", headers=self.auth())

        refusals = [record for record in seen
                    if server_mod.TUNNEL_STORE_FILE
                    in str(record.getMessage())]
        self.assertEqual(
            refusals, [],
            "a console left open writes this warning every poll: %d in "
            "five reads" % len(refusals))


class TestWhatConnectedMeans(_RouteCase):
    """A disconnected endpoint is not one the stop is about to drop.

    The child reports a row for every identity it has ever issued a port
    to, connected or not -- that is why a disconnected identity keeps its
    row. Counting them all under the words "connected now" overstates
    what a stop costs, in the confirmation, in the strip and in the
    event log.
    """

    def test_the_dropped_count_is_the_connected_ones(self):
        from software.tests.test_tunnel_gui import _FakeTunnelSupervisor
        from software.tests.test_tunnel_gui import _endpoint

        fake = _FakeTunnelSupervisor(endpoints=[
            _endpoint("here"),
            _endpoint("gone", port=19051, state="disconnected"),
            _endpoint("away", port=19052, state="disconnected")])
        client = self.client(fake)

        body = client.post("/api/server/tunnel/stop",
                           headers=self.auth()).get_json()

        self.assertEqual(body["dropped"], 1,
                         "two endpoints that were already gone are "
                         "counted as dropped")
        self.assertIn("1 was connected", body["detail"])

    def test_the_page_counts_the_same_way(self):
        for name in ("tunnelAction", "drawTunnelServer"):
            with self.subTest(function=name):
                body = _function(name)
                self.assertIn('state === "connected"', body,
                              "%s says 'connected now' about every row the "
                              "child reports" % name)


class TestTheBootFailureGoesAway(_RouteCase):
    """A reason that outlives the thing it is about is a false alarm.

    The strip drew "serving" and, under it, "did not come up" -- because
    `tunnel_boot_failure` was cleared only by a boot pass, and there is
    one of those per process.
    """

    def test_a_successful_start_clears_it(self):
        from software.tests.test_tunnel_gui import _FakeTunnelSupervisor

        server_mod.tunnel_boot_failure["detail"] = "port 8446 was taken"
        client = self.client(_FakeTunnelSupervisor(state="stopped"))

        body = client.post("/api/server/tunnel/start",
                           headers=self.auth()).get_json()

        self.assertEqual(body["server"]["state"], "running")
        self.assertEqual(
            client.get("/api/server/tunnel",
                       headers=self.auth()).get_json()["boot_failure"], "")

    def test_a_remove_clears_it(self):
        client = self.client()
        client.post("/api/server/tunnel", json=_block(), headers=self.auth())
        server_mod.tunnel_boot_failure["detail"] = "port 8446 was taken"

        client.delete("/api/server/tunnel", headers=self.auth())

        self.assertEqual(
            client.get("/api/server/tunnel",
                       headers=self.auth()).get_json()["boot_failure"], "")


class TestTheConsoleIsBuiltForThisDeployment(_RouteCase):
    """`--no-manage-listeners` means this server manages no children.

    A create that spawned one anyway would be the console doing what the
    launch flag says it cannot, and the next restart would report the
    same object as `not managed`.
    """

    def test_a_create_on_an_unmanaged_server_spawns_nothing(self):
        from software.c2.server import ServerCrypto, create_app

        app = create_app(ServerCrypto(b"k" * 32), self.TOKEN, self.data_dir,
                         manage_children=False)
        client = app.test_client()
        self.app = app

        made = client.post("/api/server/tunnel",
                           json=dict(_block(), start=True),
                           headers=self.auth())

        self.assertEqual(made.status_code, 201, made.get_data(as_text=True))
        body = made.get_json()
        self.assertEqual(body["server"]["state"], "unmanaged")
        self.assertFalse(body["managed"])
        self.assertIsNone(body["server"]["pid"],
                          "a server told not to manage children spawned "
                          "one from the console")


class TestTheCacheCannotOutliveWhatItIsAbout(_RouteCase):
    """A read in flight must not put the old state back.

    `_tunnel_status` asks the child while holding nothing, so a GET that
    started before a Start can finish after it and write the state from
    before into the cache. The console then reports the opposite of what
    the operator just did, for up to a second. Found by a reviewer on
    2026-12-02.
    """

    def test_a_read_that_started_before_a_start_does_not_win(self):
        from software.tests.test_tunnel_gui import _FakeTunnelSupervisor

        gate = threading.Event()
        released = threading.Event()

        class _Slow(_FakeTunnelSupervisor):
            def status(self):
                if not gate.is_set():
                    gate.set()
                    released.wait(5.0)
                return super().status()

        fake = _Slow(state="stopped")
        client = self.client(fake)
        slow = threading.Thread(
            target=lambda: client.get("/api/server/tunnel",
                                      headers=self.auth()))
        slow.start()
        self.assertTrue(gate.wait(5.0), "the slow read never started")

        client.post("/api/server/tunnel/start", headers=self.auth())
        released.set()
        slow.join(5.0)

        body = client.get("/api/server/tunnel",
                          headers=self.auth()).get_json()
        self.assertEqual(body["server"]["state"], "running",
                         "a read that started before the start wrote the "
                         "state from before it back into the cache")

    def test_two_creates_at_once_leave_one_supervisor(self):
        # Both can pass `tunnel_supervisor is None`, and the second
        # overwrites the first on the app -- whose child then escapes the
        # teardown holding the implant-facing port.
        client = self.client()
        answers = []

        def create():
            answers.append(client.post(
                "/api/server/tunnel", json=dict(_block(), start=True),
                headers=self.auth()).status_code)

        both = [threading.Thread(target=create) for _ in range(2)]
        for thread in both:
            thread.start()
        for thread in both:
            thread.join(20.0)

        self.assertEqual(sorted(answers), [201, 409],
                         "two creates both succeeded: %s" % answers)


if __name__ == "__main__":
    unittest.main()
