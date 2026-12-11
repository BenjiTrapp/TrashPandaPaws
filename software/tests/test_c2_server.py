#!/usr/bin/env python3
"""
Integration tests: spins up the C2 server in-process and connects
a real beacon agent against it. Validates the full encrypted protocol:
registration, beacon check-in, task dispatch, result collection,
re-registration, operator API, and evasive URL handling.
"""

import base64
import contextlib
import json
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from software.c2.server import (
    ServerCrypto,
    create_app,
    agents,
    task_queues,
    history,
    results,
    _PAYLOAD_FIELDS,
)
from software.c2.beacon import Beacon
from tools.demo_env import key_b64, random_key


def _pick_port() -> int:
    """A free port for this process, honouring RACCOON_TEST_PORT.

    It used to be 19999, written in three places. The Flask thread these
    tests start is a daemon and never gives the port back, so a second
    process that re-runs this module while the first is still alive cannot
    bind it -- and the failure surfaces as "Beacon did not register in
    time", which points at the beacon rather than at the port. That is
    exactly what happened once test_status_quo began re-running these suites
    in a subprocess: the two were green apart and red together.
    """
    override = os.environ.get("RACCOON_TEST_PORT")
    if override:
        return int(override)
    import contextlib
    import socket
    with contextlib.closing(socket.socket()) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


PORT = _pick_port()
# One key for the whole module, minted once and handed to both ends: a key
# mismatch is silent -- the beacon's registration is never accepted and the
# fleet simply stays empty -- so the server and every beacon config take it
# from here rather than each making their own.
KEY = random_key()
DNS_DOMAIN = ""
TEST_TOKEN = "test-operator-token"


def _beacon_config(port: int = None, interval: int = 1) -> dict:
    port = PORT if port is None else port
    return {
        "c2": {
            "beacon_interval_seconds": interval,
            "jitter_percent": 0,
            "encryption_key": key_b64(KEY),
            "proxy": {"mode": "none"},
            "https": {
                "enabled": True,
                "callback_url": f"http://127.0.0.1:{port}/api/v1/beacon",
                "verify_ssl": False,
            },
            "dns": {
                "enabled": False,
                "domain": DNS_DOMAIN,
                "resolver": "8.8.8.8",
            },
        }
    }


@contextlib.contextmanager
def logged_tracebacks():
    """Every log record carrying a traceback while the block runs.

    On the root logger, because Flask reports an unhandled exception on
    the app's own logger, not on `raccoon.c2.server`, and both propagate
    there. Python 3.9 has no `assertNoLogs`.
    """
    seen = []
    handler = logging.Handler(logging.DEBUG)
    handler.emit = lambda record: (seen.append(record)
                                   if record.exc_info else None)
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield seen
    finally:
        root.removeHandler(handler)


# Valid JSON that is not an object: each survives `get_json(silent=True)`,
# and each is truthy, so `or {}` let it through to `.get`.
NOT_AN_OBJECT = ([1], "x", 7)


def _reset_server_state():
    import software.c2.server as srv
    agents.clear()
    task_queues.clear()
    history.clear()
    results.clear()
    srv._name_counter = 0


class ServerTestBase(unittest.TestCase):
    """Starts a Flask test client for each test class."""

    port = PORT

    @classmethod
    def setUpClass(cls):
        _reset_server_state()
        cls.crypto = ServerCrypto(KEY)
        cls.data_dir = Path(tempfile.mkdtemp())
        cls.app = create_app(cls.crypto, TEST_TOKEN, cls.data_dir)
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

        cls.flask_thread = threading.Thread(
            target=cls.app.run,
            kwargs={"host": "127.0.0.1", "port": cls.port, "use_reloader": False},
            daemon=True,
        )
        cls.flask_thread.start()
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def _operator_get(self, path: str) -> dict:
        r = self.client.get(path, headers={"Authorization": f"Bearer {TEST_TOKEN}"})
        return r.get_json()

    def _operator_post(self, path: str, data: dict) -> dict:
        r = self.client.post(
            path,
            data=json.dumps(data),
            content_type="application/json",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"},
        )
        return r.get_json()

    def _beacon_post(self, path: str, payload: dict) -> dict:
        wrapped = self.crypto.wrap(payload)
        r = self.client.post(
            path,
            data=json.dumps(wrapped),
            content_type="application/json",
        )
        body = r.get_json()
        unwrapped = self.crypto.unwrap(body)
        return unwrapped if unwrapped is not None else body


# ── Crypto unit tests ──


class TestServerCrypto(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        crypto = ServerCrypto(os.urandom(32))
        data = {"action": "register", "id": "abc123"}
        self.assertEqual(crypto.decrypt(crypto.encrypt(data)), data)

    def test_wrap_unwrap_roundtrip(self):
        crypto = ServerCrypto(os.urandom(32))
        data = {"success": True, "agent_id": "raccoon-test"}
        self.assertEqual(crypto.unwrap(crypto.wrap(data)), data)

    def test_unwrap_fails_on_wrong_key(self):
        c1 = ServerCrypto(os.urandom(32))
        c2 = ServerCrypto(os.urandom(32))
        self.assertIsNone(c2.unwrap(c1.wrap({"secret": True})))

    def test_nonce_uniqueness(self):
        crypto = ServerCrypto(os.urandom(32))
        self.assertNotEqual(crypto.encrypt({"x": 1}), crypto.encrypt({"x": 1}))

    def test_wrapped_has_decoy_fields(self):
        crypto = ServerCrypto(os.urandom(32))
        self.assertGreaterEqual(len(crypto.wrap({"d": 1})), 4)

    def test_payload_field_from_known_list(self):
        crypto = ServerCrypto(os.urandom(32))
        wrapped = crypto.wrap({"d": 1})
        found = [k for k in wrapped if k in _PAYLOAD_FIELDS]
        self.assertEqual(len(found), 1)


# ── Registration ──


class TestRegistration(ServerTestBase):
    def test_register_new_agent(self):
        _reset_server_state()
        resp = self._beacon_post("/api/v1/register", {
            "action": "register", "id": "impl-001",
            "hostname": "testbox", "os": "Linux", "arch": "aarch64",
            "user": "root", "pid": 1234, "interval": 10, "uptime": 42,
        })
        self.assertTrue(resp["success"])
        self.assertIn("raccoon-", resp["agent_id"])
        self.assertEqual(len(agents), 1)

    def test_unique_names(self):
        _reset_server_state()
        ids = set()
        for i in range(5):
            resp = self._beacon_post("/r", {
                "action": "register", "id": f"impl-{i}",
                "hostname": f"h{i}", "os": "L", "arch": "x", "user": "u", "pid": i, "interval": 60,
            })
            ids.add(resp["agent_id"])
        self.assertEqual(len(ids), 5)

    def test_re_register_keeps_agent_id(self):
        _reset_server_state()
        payload = {
            "action": "register", "id": "re-reg",
            "hostname": "box1", "os": "L", "arch": "arm64",
            "user": "admin", "pid": 999, "interval": 30,
        }
        aid1 = self._beacon_post("/r", payload)["agent_id"]
        payload["hostname"] = "box1-updated"
        aid2 = self._beacon_post("/r", payload)["agent_id"]
        self.assertEqual(aid1, aid2)
        self.assertEqual(agents[aid1]["hostname"], "box1-updated")
        self.assertEqual(len(agents), 1)

    def test_register_via_evasive_url(self):
        _reset_server_state()
        resp = self._beacon_post("/totally/random/path?_t=123&sid=456", {
            "action": "register", "id": "evasive",
            "hostname": "s", "os": "W", "arch": "A", "user": "u", "pid": 4, "interval": 5,
        })
        self.assertTrue(resp["success"])


# ── Beacon check-in ──


class TestBeaconCheckin(ServerTestBase):
    def _register(self, implant_id="ci-test"):
        self._beacon_post("/r", {
            "action": "register", "id": implant_id,
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        return list(agents.keys())[0]

    def test_no_tasks_returns_empty(self):
        _reset_server_state()
        aid = self._register()
        resp = self._beacon_post("/b", {
            "action": "beacon", "agent_id": aid, "id": "ci-test", "interval": 5, "uptime": 100,
        })
        self.assertEqual(resp, {})

    def test_dispatches_queued_task(self):
        _reset_server_state()
        aid = self._register()
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "shell", "args": "whoami"})
        resp = self._beacon_post("/b", {
            "action": "beacon", "agent_id": aid, "id": "ci-test", "interval": 5,
        })
        self.assertEqual(resp["cmd"], "shell")
        self.assertEqual(resp["args"], "whoami")

    def test_updates_last_seen(self):
        _reset_server_state()
        aid = self._register()
        ts1 = agents[aid]["_last_seen_ts"]
        time.sleep(0.05)
        self._beacon_post("/b", {
            "action": "beacon", "agent_id": aid, "id": "ci-test", "interval": 5,
        })
        self.assertGreater(agents[aid]["_last_seen_ts"], ts1)

    def test_lookup_by_implant_id(self):
        _reset_server_state()
        aid = self._register("fallback-id")
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "pwd"})
        resp = self._beacon_post("/b", {
            "action": "beacon", "id": "fallback-id", "interval": 5,
        })
        self.assertEqual(resp["cmd"], "pwd")


# ── Task results ──


class TestTaskResults(ServerTestBase):
    def _register(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "res-test",
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        return list(agents.keys())[0]

    def test_result_stored(self):
        aid = self._register()
        resp = self._beacon_post("/result", {
            "action": "result", "task_id": "t-42",
            "agent_id": aid, "status": "ok", "output": "root\n",
        })
        self.assertTrue(resp.get("ack"))
        self.assertEqual(results["t-42"]["output"], "root\n")

    def test_result_updates_history(self):
        aid = self._register()
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "shell", "args": "id"})
        tid = history[aid][0]["task_id"]
        self._beacon_post("/result", {
            "action": "result", "task_id": tid,
            "agent_id": aid, "status": "ok", "output": "uid=0(root)",
        })
        self.assertEqual(history[aid][0]["status"], "ok")
        self.assertEqual(history[aid][0]["output"], "uid=0(root)")

    def test_fifo_order(self):
        aid = self._register()
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "pwd"})
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "ls", "args": "/tmp"})
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "shell", "args": "uname"})

        r1 = self._beacon_post("/b", {"action": "beacon", "agent_id": aid, "interval": 5})
        r2 = self._beacon_post("/b", {"action": "beacon", "agent_id": aid, "interval": 5})
        r3 = self._beacon_post("/b", {"action": "beacon", "agent_id": aid, "interval": 5})
        self.assertEqual([r1["cmd"], r2["cmd"], r3["cmd"]], ["pwd", "ls", "shell"])


# ── Operator API ──


class TestOperatorAPI(ServerTestBase):
    def test_list_agents(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "api-1",
            "hostname": "apibox", "os": "Linux", "arch": "arm64",
            "user": "op", "pid": 7777, "interval": 10,
        })
        lst = self._operator_get("/api/agents")
        self.assertEqual(len(lst), 1)
        self.assertEqual(lst[0]["hostname"], "apibox")

    def test_agent_detail(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "det-1",
            "hostname": "detailbox", "os": "W", "arch": "AMD64",
            "user": "admin", "pid": 8888, "interval": 30,
        })
        aid = list(agents.keys())[0]
        d = self._operator_get(f"/api/agents/{aid}")
        self.assertEqual(d["hostname"], "detailbox")

    def test_unauthorized_rejected(self):
        self.assertEqual(self.client.get("/api/agents").status_code, 401)
        r = self.client.get("/api/agents", headers={"Authorization": "Bearer wrong"})
        self.assertEqual(r.status_code, 401)

    def test_create_task(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "tsk-1",
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        aid = list(agents.keys())[0]
        task = self._operator_post(f"/api/agents/{aid}/task", {
            "cmd": "shell", "args": "cat /etc/passwd", "timeout": 60,
        })
        self.assertIn("id", task)
        self.assertEqual(task["cmd"], "shell")
        self.assertEqual(task["status"], "pending")

    def test_task_history(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "hst-1",
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        aid = list(agents.keys())[0]
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "pwd"})
        self._operator_post(f"/api/agents/{aid}/task", {"cmd": "ls"})
        hist = self._operator_get(f"/api/agents/{aid}/history")
        self.assertEqual(len(hist), 2)

    def test_nonexistent_agent_404(self):
        h = {"Authorization": f"Bearer {TEST_TOKEN}"}
        self.assertEqual(self.client.get("/api/agents/nope", headers=h).status_code, 404)
        r = self.client.post("/api/agents/nope/task",
                             data=json.dumps({"cmd": "pwd"}),
                             content_type="application/json", headers=h)
        self.assertEqual(r.status_code, 404)


# ── Protocol edge cases ──


class TestProtocolEdgeCases(ServerTestBase):
    def test_invalid_json_fake_response(self):
        r = self.client.post("/beacon", data="not json", content_type="text/plain")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

    def test_wrong_key_fake_response(self):
        bad = ServerCrypto(os.urandom(32))
        wrapped = bad.wrap({"action": "register", "id": "x"})
        r = self.client.post("/beacon", data=json.dumps(wrapped), content_type="application/json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

    def test_unknown_action_fake_response(self):
        resp = self._beacon_post("/beacon", {"action": "exploit"})
        self.assertEqual(resp["status"], "ok")

    def test_empty_post_fake_response(self):
        r = self.client.post("/any/path", data="{}", content_type="application/json")
        self.assertEqual(r.status_code, 200)

    def test_a_body_that_is_not_an_object_is_the_cover_reply(self):
        # The other socket's half of the error class that closed the
        # operator interface's twelve readers, pinned here because
        # `TestEveryOperatorBodyReaderIsGuarded` in `test_c2_hardening.py`
        # exempts `beacon_handler` from the guard it applies to the rest,
        # and an exemption has to rest on something that is measured.
        #
        # Nothing about this socket changes, and that is the point: the
        # handler's own `except Exception` is what makes it safe --
        # `crypto.unwrap` meets `[1]` with `.values()` and `7` with `in`
        # -- and both land in the cover reply an unauthenticated scanner
        # gets. The falsy five never reach `unwrap` at all.
        for data in ("[1]", '"x"', "7", "[]", "0", '""', "false", "null"):
            with self.subTest(data=data):
                r = self.client.post("/beacon", data=data,
                                     content_type="application/json")
                self.assertEqual(r.status_code, 200, data)
                self.assertEqual(r.get_json()["status"], "ok", data)

    def test_deep_evasive_url(self):
        _reset_server_state()
        resp = self._beacon_post("/api/v2/telemetry/events/submit?_t=123&sid=999", {
            "action": "register", "id": "deep-path",
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        self.assertTrue(resp["success"])


# ── Agent status ──


class TestAgentStatus(ServerTestBase):
    def test_online_status(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "stat-1",
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        lst = self._operator_get("/api/agents")
        self.assertEqual(lst[0]["status"], "online")

    def test_offline_status(self):
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "stat-off",
            "hostname": "h", "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 1,
        })
        aid = list(agents.keys())[0]
        agents[aid]["_last_seen_ts"] = time.time() - 100
        lst = self._operator_get("/api/agents")
        self.assertEqual(lst[0]["status"], "offline")


# ── Cross-compatibility: server crypto ↔ beacon crypto ──


class TestCrossCompatibility(unittest.TestCase):
    def test_server_encrypts_beacon_decrypts(self):
        key = os.urandom(32)
        key_b64 = base64.b64encode(key).decode()

        server = ServerCrypto(key)
        beacon = Beacon({
            "c2": {
                "beacon_interval_seconds": 60, "jitter_percent": 0,
                "encryption_key": key_b64,
                "https": {"enabled": False, "callback_url": "", "verify_ssl": False},
                "dns": {"enabled": False, "domain": "", "resolver": "8.8.8.8"},
            }
        })

        data = {"cmd": "shell", "args": "id", "id": "task-1"}
        wrapped = server.wrap(data)
        unwrapped = beacon._unwrap_response(wrapped)
        self.assertEqual(unwrapped, data)

    def test_beacon_encrypts_server_decrypts(self):
        key = os.urandom(32)
        key_b64 = base64.b64encode(key).decode()

        server = ServerCrypto(key)
        beacon = Beacon({
            "c2": {
                "beacon_interval_seconds": 60, "jitter_percent": 0,
                "encryption_key": key_b64,
                "https": {"enabled": False, "callback_url": "", "verify_ssl": False},
                "dns": {"enabled": False, "domain": "", "resolver": "8.8.8.8"},
            }
        })

        data = {"action": "register", "id": "test-implant", "hostname": "box"}
        wrapped = beacon._wrap_payload(data)
        unwrapped = server.unwrap(wrapped)
        self.assertEqual(unwrapped, data)


# ── Live beacon integration ──


class TestLiveBeaconIntegration(ServerTestBase):
    def test_beacon_registers_and_checks_in(self):
        _reset_server_state()
        beacon = Beacon(_beacon_config(port=self.port, interval=1))
        beacon.start()
        try:
            time.sleep(3)
            self.assertGreaterEqual(len(agents), 1)
            aid = list(agents.keys())[0]
            self.assertIn("raccoon-", aid)
            self.assertTrue(agents[aid]["hostname"])
        finally:
            beacon.stop()

    def _wait_for_agent(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if agents:
                return list(agents.keys())[0]
            time.sleep(0.2)
        self.fail("Beacon did not register in time")

    def _wait_for_result(self, agent_id, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            hist = self._operator_get(f"/api/agents/{agent_id}/history")
            completed = [h for h in hist if h["status"] not in ("pending", None)]
            if completed:
                return completed
            time.sleep(0.3)
        return []

    def test_beacon_executes_task(self):
        _reset_server_state()
        beacon = Beacon(_beacon_config(port=self.port, interval=1))
        beacon.start()
        try:
            aid = self._wait_for_agent()
            self._operator_post(f"/api/agents/{aid}/task", {"cmd": "pwd"})
            ok = self._wait_for_result(aid)
            self.assertGreaterEqual(len(ok), 1)
            self.assertTrue(ok[0]["output"])
        finally:
            beacon.stop()

    def test_beacon_shell_command(self):
        _reset_server_state()
        beacon = Beacon(_beacon_config(port=self.port, interval=1))
        beacon.start()
        try:
            aid = self._wait_for_agent()
            self._operator_post(f"/api/agents/{aid}/task", {
                "cmd": "shell", "args": "echo raccoon_e2e_test",
            })
            completed = self._wait_for_result(aid)
            found = [h for h in completed if h.get("output") and "raccoon_e2e_test" in h["output"]]
            self.assertGreaterEqual(len(found), 1)
        finally:
            beacon.stop()

    def test_beacon_sleep_command(self):
        _reset_server_state()
        beacon = Beacon(_beacon_config(port=self.port, interval=1))
        beacon.start()
        try:
            aid = self._wait_for_agent()
            self._operator_post(f"/api/agents/{aid}/task", {"cmd": "sleep", "args": "30 50"})
            deadline = time.time() + 10
            while time.time() < deadline:
                if beacon.interval == 30:
                    break
                time.sleep(0.3)
            self.assertEqual(beacon.interval, 30)
            self.assertAlmostEqual(beacon.jitter, 0.5, places=1)
        finally:
            beacon.stop()

    def test_beacon_kill_command(self):
        _reset_server_state()
        beacon = Beacon(_beacon_config(port=self.port, interval=1))
        beacon.start()
        try:
            aid = self._wait_for_agent()
            self._operator_post(f"/api/agents/{aid}/task", {"cmd": "kill"})
            deadline = time.time() + 10
            while time.time() < deadline:
                if not beacon._running:
                    break
                time.sleep(0.3)
            self.assertFalse(beacon._running)
        finally:
            beacon.stop()


# ── Beacon generator: the gsocket leg it cannot deliver ──


class TestBeaconGenGsocketLeg(unittest.TestCase):
    """`/api/server/beacon-gen` and the fifth leg it has no binary for.

    The gsocket leg reaches the team server through a `gs-netcat` child
    process, so it needs that binary on disk beside the beacon. A
    generated build is a single file of obfuscated source and carries no
    binary at all, which makes an enabled gsocket leg undeliverable here
    no matter what the config says. Refused at generation rather than
    shipped dead: a channel that looks configured and delivers nothing is
    this repository's most-repeated failure, and the operator's next move
    after a silent one is a bug report about the leg rather than about the
    build they asked for.

    Not a `ServerTestBase` subclass: this route is driven entirely
    through the test client, and that base also starts a live listener on
    the module's single port -- which the second class to want it cannot
    bind, so each one that inherits it prints a port-in-use error nobody
    is meant to read. Nothing here needs a socket.
    """

    @classmethod
    def setUpClass(cls):
        cls.data_dir = Path(tempfile.mkdtemp())
        cls.app = create_app(ServerCrypto(KEY), TEST_TOKEN, cls.data_dir)
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def post_gen(self, protocols):
        return self.client.post(
            "/api/server/beacon-gen",
            json={"c2_url": "http://127.0.0.1:1/api/v1/beacon",
                  "layers": 1, "protocols": protocols},
            headers={"Authorization": "Bearer %s" % TEST_TOKEN},
        )

    def test_beacon_gen_refuses_an_enabled_gsocket_leg(self):
        # A generated build is a single file with no binary beside it, so
        # the leg could never work. Refused at generation, naming the
        # reason, rather than emitting a build with a dead fifth leg.
        response = self.post_gen({
            "https": {"enabled": True,
                      "callback_url": "http://127.0.0.1:1/api/v1/beacon"},
            "gsocket": {"enabled": True},
        })
        self.assertEqual(response.status_code, 400)
        error = response.get_json()["error"]
        # The message has to say what to do instead, not merely that it
        # refused: the leg is a hardware-implant feature because the
        # image is what carries `gs-netcat`.
        self.assertIn("gs-netcat", error)
        self.assertIn("hardware implant", error)
        # And no build came back alongside the refusal.
        self.assertNotIn("oneliner_unix", response.get_json())

    def test_beacon_gen_ignores_a_disabled_gsocket_leg(self):
        # `enabled: false` is what every config in this repository
        # carries, including the ones an operator pastes into the
        # generator. It is not an error, and a request carrying one still
        # gets the build it asked for.
        response = self.post_gen({
            "https": {"enabled": True,
                      "callback_url": "http://127.0.0.1:1/api/v1/beacon"},
            "gsocket": {"enabled": False},
        })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["oneliner_unix"])


class TestHowNineRoutesReadABodyThatIsNotAnObject(unittest.TestCase):
    """Nine of the twelve `get_json(silent=True) or {}` routes, given a body
    that parses but is not an object.

    `request.get_json(silent=True) or {}` only catches JSON that does not
    parse. `[1]`, `"x"` and `7` parse, are truthy, and reached `.get`,
    which raised `AttributeError`: a 500 and a traceback in the log for a
    request that is merely malformed; those are refused with 400. A falsy
    one -- `[]`, `0`, `""`, `false` -- never crashed and still reads as an
    empty body. The shell's three routes are covered
    in `test_operator_shell.py`; `TestTheTwelveBodyReadersUseTheHelper` in
    `test_c2_hardening.py` proves all twelve sites are converted. Not every
    operator route: `/api/agents/<id>/task` reads `request.json`, a
    different reader and not one of the twelve, and it has its own class
    below -- `TestHowTheTaskRouteReadsABodyThatIsNotAnObject`.

    `TESTING` stays off, as in production: with it on Flask re-raises,
    and the 500 and its logged traceback would never be observed.
    """

    ROUTES = ("/api/server/exec",
              "/api/server/avenum",
              "/api/server/rdp",
              "/api/server/beacon-gen",
              "/api/server/beacon-gist",
              "/api/server/c2-profile/from-burp",
              "/api/server/c2-profile/lint",
              "/api/server/c2-profile/save",
              "/api/server/c2-profile/push")

    @classmethod
    def setUpClass(cls):
        cls.data_dir = Path(tempfile.mkdtemp())
        cls.app = create_app(ServerCrypto(KEY), TEST_TOKEN, cls.data_dir)
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def setUp(self):
        _reset_server_state()
        agents["raccoon-1"] = {"id": "impl-1", "agent_id": "raccoon-1"}
        # `beacon-gist` asks `gh` whether it is logged in before it reads
        # the body. Answered here, so the body is what gets tested.
        authed = mock.patch("software.c2.server.subprocess.run",
                            return_value=mock.Mock(returncode=0))
        authed.start()
        self.addCleanup(authed.stop)

    def test_each_route_answers_400_and_logs_no_traceback(self):
        import software.c2.server as srv
        with mock.patch.object(srv, "_active_c2_profile", {"mode": "x"}):
            for route in self.ROUTES:
                for body in NOT_AN_OBJECT:
                    with self.subTest(route=route, body=body), \
                            logged_tracebacks() as tracebacks:
                        answer = self.client.post(
                            route, json=body,
                            headers={"Authorization": "Bearer %s"
                                     % TEST_TOKEN})
                        self.assertEqual(answer.status_code, 400)
                        self.assertIn("error", answer.get_json())
                        self.assertEqual(tracebacks, [])
        # Refused before acting, and the empty queue is what proves it:
        # had a coerced body reached the route, `push` would have queued a
        # `reconfig` on every agent. It no longer reads a missing scope as
        # the fleet either -- `TestTheFleetWidePushNamesItsScope` holds
        # that half, and this one holds that `[1]` never gets that far.
        self.assertEqual(task_queues, {})

    def test_a_falsy_non_object_still_means_an_empty_body(self):
        # Only a truthy non-object ever crashed: `or {}` already read `[]`,
        # `0`, `""` and `false` as an empty body, and they keep that
        # meaning. Each answers exactly what an absent body answers. `push`
        # is left out on purpose: a body naming no scope is refused there
        # now, and this class holds no active profile, so every shape would
        # be equal at the *profile* check without ever reaching the scope
        # one. `TestTheFleetWidePushNamesItsScope` patches a profile in and
        # tests the same five shapes where the claim is.
        #
        # Ten routes, not six. A ledger recorded that this covered 6 of the
        # 12 and that `from-burp`, `avenum`, `rdp` and `beacon-gen` "could
        # join it" -- they refuse an empty body before acting, so there is
        # nothing about them that made them unfit, only untested. The six
        # that remain outside are `push` (a body naming no scope is
        # refused, above), `beacon-gist` (it asks `gh` before reading the
        # body), and the three the shell's own module covers.
        routes = ("/api/server/exec", "/api/server/c2-profile/lint",
                  "/api/server/c2-profile/save", "/api/opshell/open",
                  "/api/opshell/close", "/api/opshell/keys",
                  "/api/server/c2-profile/from-burp", "/api/server/avenum",
                  "/api/server/rdp", "/api/server/beacon-gen")
        headers = {"Authorization": "Bearer %s" % TEST_TOKEN}
        for route in routes:
            absent = self.client.post(route, headers=headers)
            for data in ("[]", "0", '""', "false"):
                with self.subTest(route=route, data=data), \
                        logged_tracebacks() as tracebacks:
                    answer = self.client.post(
                        route, data=data, content_type="application/json",
                        headers=headers)
                    self.assertEqual(answer.status_code, absent.status_code)
                    self.assertEqual(answer.get_json(), absent.get_json())
                    self.assertEqual(tracebacks, [])

    def test_a_missing_or_unparseable_body_still_means_an_empty_one(self):
        # Only a *parsed* non-object is refused. No body, or one that does
        # not parse, still reaches the route as `{}`, exactly as before:
        # the linter's own answer for an empty source.
        for data in (None, "{not json"):
            with self.subTest(data=data):
                answer = self.client.post(
                    "/api/server/c2-profile/lint", data=data,
                    content_type="application/json",
                    headers={"Authorization": "Bearer %s" % TEST_TOKEN})
                self.assertEqual(answer.status_code, 200)
                self.assertEqual(answer.get_json(),
                                 {"errors": [], "warnings": [], "info": []})


class TestHowTheTaskRouteReadsABodyThatIsNotAnObject(unittest.TestCase):
    """`/api/agents/<id>/task`, the one operator route reading
    `request.json`.

    Not one of the twelve, and deliberately still not: `request.json`
    *raises* on JSON that does not parse, where `get_json(silent=True)`
    answers None. That difference is worth keeping -- a malformed body
    gets the framework's 400 rather than being read as an empty object and
    queueing a task with an empty `cmd` -- so the access is guarded where
    it is instead of the reader being swapped for the helper.

    What it shared with the twelve is the line after it: `data.get("lane",
    "operator")` on whatever parsed. Here *every* non-object answered 500,
    falsy ones included, because there is no `or {}` reading them as
    empty: `[]`, `0`, `""`, `false` and `null` crashed exactly as `[1]`
    did. All eight are refused with 400.

    `TESTING` stays off, as in production: with it on Flask re-raises, and
    the 500 and its logged traceback would never be observed.
    """

    # Every JSON value that is not an object. `NOT_AN_OBJECT` holds the
    # three truthy ones, which are all that mattered to a reader with
    # `or {}` behind it; this reader has none, so the falsy five belong
    # here too, as the wire text each arrives as.
    BODIES = ("[1]", '"x"', "7", "[]", "0", '""', "false", "null")

    @classmethod
    def setUpClass(cls):
        cls.data_dir = Path(tempfile.mkdtemp())
        cls.app = create_app(ServerCrypto(KEY), TEST_TOKEN, cls.data_dir)
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def setUp(self):
        _reset_server_state()
        agents["raccoon-1"] = {"id": "impl-1", "agent_id": "raccoon-1"}

    def post(self, **kwargs):
        return self.client.post(
            "/api/agents/raccoon-1/task",
            headers={"Authorization": "Bearer %s" % TEST_TOKEN}, **kwargs)

    def test_every_body_that_is_not_an_object_is_400_and_queues_nothing(self):
        for data in self.BODIES:
            with self.subTest(data=data), \
                    logged_tracebacks() as tracebacks:
                answer = self.post(data=data,
                                   content_type="application/json")
                self.assertEqual(answer.status_code, 400, data)
                self.assertIn("error", answer.get_json(), data)
                self.assertEqual(tracebacks, [], data)
                # Nothing queued and nothing written to the history: the
                # refusal is before both, so a task with an empty `cmd`
                # does not reach an implant's next check-in.
                self.assertEqual(task_queues, {}, data)
                self.assertEqual(history, {}, data)

    def test_json_that_does_not_parse_still_gets_the_frameworks_answer(self):
        # The reader stays `request.json`, and this is what that buys: a
        # body that does not parse, an absent body, and one with no JSON
        # content type are each refused by the framework before the route
        # runs -- 400, 400, 415 -- with no JSON error object of ours. Swap
        # the reader for `get_json(silent=True) or {}` and the first two
        # become `{}`, which answers 200 and queues a task nobody asked
        # for; that is what this test fails on.
        for label, kwargs, expected in (
                ("broken json", dict(data="{not json",
                                     content_type="application/json"), 400),
                ("no body", dict(content_type="application/json"), 400),
                ("no content type", dict(), 415)):
            with self.subTest(body=label), logged_tracebacks() as tracebacks:
                answer = self.post(**kwargs)
                self.assertEqual(answer.status_code, expected, label)
                self.assertIsNone(answer.get_json(silent=True), label)
                self.assertEqual(tracebacks, [], label)
                self.assertEqual(task_queues, {}, label)

    def test_an_object_body_still_queues_the_task(self):
        # The guard refuses non-objects and nothing else: the route's own
        # work, including the lane it defaults to, is untouched.
        answer = self.post(json={"cmd": "whoami"})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.get_json()["cmd"], "whoami")
        self.assertEqual(answer.get_json()["lane"], "operator")
        self.assertEqual([t["cmd"] for t in task_queues["raccoon-1"]],
                         ["whoami"])

    def test_a_lane_that_is_not_a_lane_is_still_the_lane_refusal(self):
        # The guard sits before the lane check and must not swallow it:
        # an object body with a bad lane still gets the answer it always
        # got, which names the lanes.
        answer = self.post(json={"cmd": "whoami", "lane": "nowhere"})
        self.assertEqual(answer.status_code, 400)
        self.assertIn("lane must be one of", answer.get_json()["error"])
        self.assertEqual(task_queues, {})


class TestTheFleetWidePushNamesItsScope(unittest.TestCase):
    """`/api/server/c2-profile/push`, the one of the twelve whose effect
    reaches every agent.

    `agent_ids = body.get("agent_ids", [])` followed by `if not agent_ids:
    agent_ids = list(agents.keys())` read *nothing* as *everything*: an
    absent body, `{}`, and the falsy bodies `_json_object` hands on as
    `{}` -- `[]`, `0`, `""`, `false` -- each queued a `reconfig` on every
    implant in the fleet. That is not a crash and no 500 ever named it,
    which is why it needed a decision rather than a fix: the request that
    reaches every host must say so. `all: true` is that word; a list of
    names is the other way in; anything else is refused with 400.

    A list of names also has to be a list of *strings*: `{"agent_ids":
    [{"a": 1}]}` met `aid not in agents` with an unhashable item and
    answered 500.

    The three falsy-body shapes are tested here rather than in
    `TestHowNineRoutesReadABodyThatIsNotAnObject`'s equivalence test
    because the claim only exists with a profile saved -- without one,
    every shape is equal at the profile check and the scope check never
    runs.
    """

    FLEET = ("raccoon-1", "raccoon-2", "raccoon-3")

    @classmethod
    def setUpClass(cls):
        cls.data_dir = Path(tempfile.mkdtemp())
        cls.app = create_app(ServerCrypto(KEY), TEST_TOKEN, cls.data_dir)
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.data_dir, ignore_errors=True)

    def setUp(self):
        import software.c2.server as srv
        _reset_server_state()
        for index, name in enumerate(self.FLEET):
            agents[name] = {"id": "impl-%d" % index, "agent_id": name}
        saved = mock.patch.object(srv, "_active_c2_profile", {"mode": "x"})
        saved.start()
        self.addCleanup(saved.stop)

    def push(self, **kwargs):
        return self.client.post(
            "/api/server/c2-profile/push",
            headers={"Authorization": "Bearer %s" % TEST_TOKEN}, **kwargs)

    def pushed_to(self):
        return sorted(name for name, queue in task_queues.items() if queue)

    def test_a_body_that_names_no_scope_reaches_no_agent(self):
        # The five shapes that used to mean the whole fleet, plus the
        # object that says nothing. Each is refused, and the refusal says
        # what to send instead -- a 400 an operator can act on, where the
        # old answer was a silent 200 and three reconfigured implants.
        for label, kwargs in (
                ("absent", dict()),
                ("{}", dict(json={})),
                ("[]", dict(data="[]", content_type="application/json")),
                ("0", dict(data="0", content_type="application/json")),
                ('""', dict(data='""', content_type="application/json")),
                ("false", dict(data="false",
                               content_type="application/json"))):
            with self.subTest(body=label), logged_tracebacks() as tracebacks:
                answer = self.push(**kwargs)
                self.assertEqual(answer.status_code, 400, label)
                error = answer.get_json()["error"]
                self.assertIn("agent_ids", error, label)
                self.assertIn("all", error, label)
                self.assertEqual(tracebacks, [], label)
                self.assertEqual(self.pushed_to(), [], label)
                self.assertEqual(history, {}, label)

    def test_an_empty_or_misshapen_agent_ids_reaches_no_agent(self):
        # `[]` is the shape the old code turned into the fleet by way of
        # `if not agent_ids`. A bare string iterated into characters and
        # answered 200 with a count of 0, which reads like a push that
        # found nobody rather than a request nobody could read. A list
        # holding a dict answered 500.
        for scope in ([], "raccoon-1", {"raccoon-1": True}, 7,
                      [{"a": 1}], ["raccoon-1", 2], ["raccoon-1", ""]):
            with self.subTest(agent_ids=scope), \
                    logged_tracebacks() as tracebacks:
                answer = self.push(json={"agent_ids": scope})
                self.assertEqual(answer.status_code, 400, repr(scope))
                self.assertEqual(tracebacks, [], repr(scope))
                self.assertEqual(self.pushed_to(), [], repr(scope))

    def test_all_true_pushes_to_every_agent(self):
        # The fleet-wide push is kept, not removed: the interface's "Push
        # to All" is a real operator action. It now says so in the request.
        answer = self.push(json={"all": True})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(sorted(answer.get_json()["pushed"]),
                         sorted(self.FLEET))
        self.assertEqual(answer.get_json()["count"], len(self.FLEET))
        self.assertEqual(self.pushed_to(), sorted(self.FLEET))
        for name in self.FLEET:
            self.assertEqual([t["cmd"] for t in task_queues[name]],
                             ["reconfig"])

    def test_only_true_is_the_fleet_and_a_truthy_value_is_not(self):
        # A fleet-wide reconfiguration should not arrive by coercion: a
        # string, a 1, or the string "false" each name nothing and are
        # refused. `all: false` is the same as no `all` at all.
        for value in ("yes", "true", "false", 1, [1], {}, "all"):
            with self.subTest(all=value), logged_tracebacks() as tracebacks:
                answer = self.push(json={"all": value})
                self.assertEqual(answer.status_code, 400, repr(value))
                self.assertEqual(tracebacks, [], repr(value))
                self.assertEqual(self.pushed_to(), [], repr(value))

    def test_agent_ids_pushes_only_to_the_agents_it_names(self):
        answer = self.push(json={"agent_ids": ["raccoon-2"]})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.get_json()["pushed"], ["raccoon-2"])
        self.assertEqual(self.pushed_to(), ["raccoon-2"])

    def test_a_name_the_fleet_does_not_hold_is_still_skipped(self):
        # Unchanged, and worth pinning while the route's reading of its
        # body changes around it: a name that is a string but not in the
        # fleet is skipped, not refused. Only a scope the server cannot
        # read as names is a 400.
        answer = self.push(json={"agent_ids": ["raccoon-2", "no-such"]})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.get_json()["pushed"], ["raccoon-2"])
        self.assertEqual(self.pushed_to(), ["raccoon-2"])

    def test_naming_both_scopes_is_refused_rather_than_one_winning(self):
        # `api_server_exec`'s rule for `argv` and `cmd`, for the same
        # reason: a request that names both has two readings, and guessing
        # which one the operator meant is guessing about the whole fleet.
        with logged_tracebacks() as tracebacks:
            answer = self.push(json={"all": True,
                                     "agent_ids": ["raccoon-2"]})
        self.assertEqual(answer.status_code, 400)
        self.assertIn("not both", answer.get_json()["error"])
        self.assertEqual(tracebacks, [])
        self.assertEqual(self.pushed_to(), [])

    def test_a_bogus_all_beside_named_agents_takes_the_narrower_reading(self):
        # Only `all: true` is the fleet, so `all: "yes"` with a usable
        # `agent_ids` is not "both scopes" -- it is one scope and one
        # value that names nothing. The named agents are pushed to and the
        # stray value is ignored, which is the narrow reading of an
        # ambiguous request: this route's hazard is a push reaching every
        # host when one was meant, never the other way round, and an
        # operator who meant the fleet reads the count.
        for value in ("yes", 1, "all", [1]):
            with self.subTest(all=value):
                _reset_server_state()
                for index, name in enumerate(self.FLEET):
                    agents[name] = {"id": "impl-%d" % index, "agent_id": name}
                answer = self.push(json={"all": value,
                                         "agent_ids": ["raccoon-2"]})
                self.assertEqual(answer.status_code, 200, repr(value))
                self.assertEqual(answer.get_json()["pushed"], ["raccoon-2"],
                                 repr(value))
                self.assertEqual(self.pushed_to(), ["raccoon-2"], repr(value))

    def test_an_all_true_push_to_an_empty_fleet_is_not_a_refusal(self):
        # The scope was named and read; there is simply nobody to push to.
        # The old answer for that case was a 200 with a count of 0, and a
        # request that says `all` deserves the same.
        agents.clear()
        answer = self.push(json={"all": True})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.get_json(), {"ok": True, "pushed": [],
                                             "count": 0})

    def test_no_profile_saved_still_answers_that_first(self):
        # Order kept: the profile check was and stays the first refusal,
        # so an operator who has saved nothing reads the same sentence for
        # every body shape, exactly as before this change.
        import software.c2.server as srv
        with mock.patch.object(srv, "_active_c2_profile", None):
            for kwargs in (dict(), dict(json={}), dict(json={"all": True}),
                           dict(json={"agent_ids": ["raccoon-2"]})):
                with self.subTest(body=kwargs):
                    answer = self.push(**kwargs)
                    self.assertEqual(answer.status_code, 400)
                    self.assertIn("No active profile",
                                  answer.get_json()["error"])
        self.assertEqual(self.pushed_to(), [])

    def test_every_push_in_the_interface_names_its_scope(self):
        # The page is the only client, and two of its three push buttons
        # sent `JSON.stringify({})` to mean the fleet. A body that no
        # longer means the fleet would have made both silently refuse, so
        # the call sites are read here rather than left to a screenshot.
        source = (Path(__file__).resolve().parents[1]
                  / "c2" / "server.py").read_text()
        windows = source.split('api("/api/server/c2-profile/push"')[1:]
        self.assertGreaterEqual(len(windows), 3, "the interface's push "
                                "calls were not found, so this test "
                                "would pass against a page without them")
        for index, window in enumerate(windows):
            call = window[:300]
            with self.subTest(call=index):
                self.assertNotIn("JSON.stringify({})", call,
                                 "a push call sends a body naming no "
                                 "scope, which the route now refuses")
                self.assertTrue("agent_ids" in call or "all:true" in call
                                or "all: true" in call,
                                "a push call names neither agent_ids nor "
                                "all: true: %r" % call)


if __name__ == "__main__":
    unittest.main()
