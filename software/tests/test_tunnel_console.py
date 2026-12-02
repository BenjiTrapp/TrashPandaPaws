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
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from software.c2 import server as server_mod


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


if __name__ == "__main__":
    unittest.main()
