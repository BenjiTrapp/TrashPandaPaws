#!/usr/bin/env python3
"""Stage 4: the model answers one question, and ships off.

The scout asks a local model which rung to take, validates the answer
against the verbs the implant actually has, and publishes it. The beacon
never calls the model and never waits for it: it reads a file and ignores
a stale one. That property was chosen to keep `beacon.py` stdlib-only, and
it happens to absorb the unmeasured latency as well -- a model too slow
for this hardware degrades to the policy rather than blocking the rescue.

**It ships off, and that is not timidity.** What inference costs on a Pi
powered over PoE -- watts, seconds, thermal headroom -- is not measured
anywhere in this repository and cannot be: there is no device. So the
first operator to switch it on is the first measurement.

**Loopback only.** The model exists for this implant's own decision; a
listener reachable from the target segment would hand it to anyone on the
network the implant is hiding in. The config reader refuses a non-loopback
endpoint by name and this module refuses one again -- the reader runs in
the beacon's process, and this one runs in the scout's.

**A bad answer is a refusal, logged, not a crash.** The same stance
`read_egress_policy` takes toward a rule naming a flag nothing sets: the
weakest model in the system would otherwise own the decision with the
least room for error.
"""

import json
import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2.beacon import EGRESS_VERBS
from software.scout import model as model_mod

A_MODEL = {"enabled": True, "endpoint": "http://127.0.0.1:11434",
           "name": "qwen2.5:0.5b", "timeout_seconds": 30}
A_STATE = {"version": 1, "stuck_cycles": 12, "hours_dark": 1.0,
           "evidence": {"legs": {"https": "timed_out"}, "flags": []}}
A_TAP = {"flags": ["portal_answered"], "proxies": ["10.0.0.1:3128"],
         "resolvers": {"10.0.0.2": 4}, "credentials": 1,
         "tls_destinations": ["updates.example.com"], "ssids": []}


# Every form a loopback check has to answer, and the answer. Two
# implementations read it -- `beacon.py`'s `_way_out_is_loopback` in the
# beacon's process and `software/scout/model.py`'s `_is_loopback` in the
# scout's -- and a review found two mutations that survived the whole
# suite: accepting `0.0.0.0`, which this design's anti-goal names in so
# many words, and stripping userinfo the wrong way so that
# `http://127.0.0.1@evil.com/` dialled `evil.com`.
LOOPBACK_ENDPOINTS = (
    ("http://127.0.0.1:11434", True),
    ("http://127.0.0.1", True),
    # **`localhost` is refused**, and both checkers took it until a
    # review measured what it buys: in a container with
    # `172.17.0.3 localhost` in `/etc/hosts`,
    # `gethostbyname("localhost")` answers `172.17.0.3`, the prompt --
    # which says there is an implant, what it bridges and how long it
    # has been dark -- left the host, and the second listener answered
    # with a complete recommendation for rung 4. Both docstrings give
    # the reason in advance ("a name that resolves to 127.0.0.1 today
    # is a name somebody else's DNS can move tomorrow") and
    # `_way_out_on_this_network` already refused the same string for
    # rung 2's borrow target. The shipped endpoint is a literal.
    ("http://localhost:11434", False),
    ("HTTP://LOCALHOST:11434", False),
    ("http://[::1]:11434", True),
    ("https://127.0.0.1:11434", True),
    # **Userinfo is refused, not stripped**, which is what
    # `_way_out_on_this_network` has always done for rung 2's target. No
    # Ollama endpoint carries a `@`, and accepting this row is the only
    # reason the old reader had an `rsplit("@")` -- the primitive the
    # two rows below are built from.
    ("http://evil.com@127.0.0.1/", False),
    ("http://127.0.0.1:11434/api/generate", True),
    # 0.0.0.0 is "every interface", which is the one address the design's
    # anti-goal names: a listener there is handed to anyone on the network
    # the implant is hiding in.
    ("http://0.0.0.0:11434", False),
    ("http://[::]:11434", False),
    # Userinfo. The host is what follows the last `@`, not what precedes
    # the first.
    ("http://127.0.0.1@evil.com/", False),
    ("http://127.0.0.1:11434@evil.com/", False),
    # **The authority ends at `/`, `?` *and* `#`.** The reader stopped
    # at `/` alone, so the "authority" of the first row below was
    # `evil.lan:11434?@127.0.0.1`, whose last `@`-segment is
    # `127.0.0.1` -- and both guards said loopback while urllib sent
    # the request to `evil.lan`. Measured end to end against an
    # off-host listener: the prompt left the device in cleartext and
    # the answer that came back put a `p_success` of 0.99 on **rung
    # 4**, the one irreversible move.
    #
    # This table had `?` without `@` (below) and `@` without `?`
    # (above), and never the combination: a property tested in two
    # dimensions separately and never together.
    ("http://evil.lan:11434?@127.0.0.1", False),
    ("http://evil.lan:11434#@127.0.0.1", False),
    ("http://172.17.0.3:18080?@127.0.0.1", False),
    ("http://172.17.0.3:18080#@127.0.0.1", False),
    ("http://127.0.0.1:11434?@evil.lan", True),
    ("http://127.0.0.1:11434#x", True),
    # **Port-less, which is the row that needs `#` to be a boundary.**
    # With a port, `split(":")[0]` trims the fragment by accident and
    # the answer is right either way; without one, dropping `#` from
    # the boundary list leaves `127.0.0.1#x`, which is in no loopback
    # set. So this row is what makes that third boundary a measured
    # line rather than decoration.
    ("http://127.0.0.1#x", True),
    ("http://[::1]#x", True),
    # Hosts that merely mention loopback.
    ("http://127.0.0.1.evil.lan:11434", False),
    ("http://model.lan/?at=127.0.0.1", False),
    ("http://localhost.evil.lan", False),
    # Forms this check deliberately does not resolve into loopback: a
    # conservative "no" on something unusual is the safe answer here.
    ("http://127.1:11434", False),
    ("http://2130706433:11434", False),
    ("http://[::ffff:127.0.0.1]:11434", False),
    ("http://localhost.:11434", False),
    # Not a URL this may dial at all.
    ("ws://127.0.0.1:11434", False),
    ("127.0.0.1:11434", False),
    ("", False),
    (None, False),
)


class TestOnlyLoopback(unittest.TestCase):
    """The one address the model may live at, and every near miss."""

    def test_each_form_is_answered_the_same_way_by_both_checkers(self):
        from software.c2.beacon import _way_out_is_loopback
        for endpoint, allowed in LOOPBACK_ENDPOINTS:
            with self.subTest(endpoint=endpoint):
                self.assertEqual(bool(model_mod._is_loopback(endpoint)),
                                 allowed, "the scout's checker")
                self.assertEqual(bool(_way_out_is_loopback(endpoint)),
                                 allowed, "the beacon's checker")

    def test_a_refused_endpoint_is_never_dialled(self):
        asked = []
        with mock.patch.object(model_mod, "_open",
                               lambda *a, **k: asked.append(1)):
            for endpoint, allowed in LOOPBACK_ENDPOINTS:
                if allowed:
                    continue
                self.assertIsNone(model_mod.ask(
                    dict(A_MODEL, endpoint=endpoint), A_STATE, A_TAP))
        self.assertEqual(asked, [])


class ValidationCase(unittest.TestCase):
    def validated(self, answer):
        return model_mod.validate(answer, EGRESS_VERBS)


class TestWhatCountsAsAnAnswer(ValidationCase):
    def test_a_verb_the_implant_has_is_taken(self):
        got = self.validated({"verb": "gsocket", "why": "nothing answered"})
        self.assertEqual(got["verb"], "gsocket")
        self.assertEqual(got["chose"], "model")
        self.assertEqual(got["why"], "nothing answered")

    def test_an_argument_and_an_estimate_come_through(self):
        got = self.validated({"verb": "proxy", "argument": "10.0.0.1:3128",
                              "p_success": 0.6})
        self.assertEqual(got["argument"], "10.0.0.1:3128")
        self.assertEqual(got["p_success"], 0.6)

    def test_a_verb_outside_the_allowed_set_is_a_refusal(self):
        # `sleep` is the one that matters: a verb the beacon really
        # dispatches, and the one an implant deciding for itself must not
        # have -- it could talk itself into silence.
        for verb in ("sleep", "persist", "tunnel", "kill", ""):
            with self.subTest(verb=verb):
                self.assertIsNone(self.validated({"verb": verb}))

    def test_an_answer_that_is_not_an_object_is_a_refusal(self):
        for answer in (None, [], "gsocket", 17, {"rung": 2}):
            with self.subTest(answer=answer):
                self.assertIsNone(self.validated(answer))

    def test_an_estimate_that_is_not_a_probability_is_dropped(self):
        # Dropped and not refused: the verb is still usable, and the
        # beacon's own clamp is what makes an estimate advisory. A number
        # outside (0, 1) is not an estimate at all.
        # The poison set includes the two a JSON number can be and a
        # float cannot hold: `float(10 ** 400)` **raises**
        # `OverflowError`, out of `validate` and `ask`, under a module
        # docstring that says nothing here raises. `publish_once` caught
        # it, so the loop lived and the publish did not -- a local model
        # answering deterministically published nothing for the whole
        # outage and the beacon's document went stale. The beacon's own
        # reader of this same field caught it one round earlier.
        for proposed in ("high", None, 2.0, -1, True, float("nan"),
                         float("inf"), 10 ** 400, -10 ** 400):
            with self.subTest(proposed=proposed):
                try:
                    got = self.validated({"verb": "gsocket",
                                          "p_success": proposed})
                except Exception as exc:
                    self.fail("`validate` raised %s: %s -- and `ask`'s "
                              "module says nothing here does"
                              % (type(exc).__name__, exc))
                self.assertIsNotNone(got)
                self.assertIsNone(got["p_success"])

    def test_an_argument_that_is_not_a_string_is_dropped(self):
        got = self.validated({"verb": "proxy", "argument": {"url": 1}})
        self.assertEqual(got["argument"], "")

    def test_a_reason_is_kept_short(self):
        got = self.validated({"verb": "gsocket", "why": "x" * 5000})
        self.assertLessEqual(len(got["why"]), 500)

    def test_a_reply_is_bounded_where_the_bytes_arrive(self):
        # `_ARGUMENT_MAX` and `_WHY_MAX` cut the two free-text fields
        # *after* the read, for the stated reason that they come from a
        # model whose output this implant does not control -- and the
        # read itself had no cap at all, on a 4 GB device, where
        # `evidence.py` bounds every container it keeps for the same
        # reason. The bound belongs where the others are.
        import io

        class Reply(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        asked = []

        class Opener(object):
            def open(self, _request, timeout=None):
                asked.append(timeout)
                return Reply(b"x" * (model_mod._REPLY_MAX * 4))

        with mock.patch.object(model_mod.urllib.request, "build_opener",
                               lambda *_a: Opener()):
            raw = model_mod._open(mock.Mock(), timeout=5)

        self.assertEqual(len(raw), model_mod._REPLY_MAX,
                         "an answer four times the bound came through whole")
        self.assertEqual(asked, [5], "the timeout is not passed through")

    def test_an_argument_is_kept_short_too(self):
        # `why` was cut to 500 and this field was bounded by nothing --
        # and it is the one that *crosses two process boundaries into a
        # command*: the handoff document, the beacon's reader, `egress
        # <verb> <argument>`, and the append-only trail, which is the
        # one artefact this design means to outlive an outage. Every
        # verb that selects with an argument selects with something
        # short: an SSID is at most 32 bytes, a credential is an index,
        # a proxy is `host:port`.
        got = self.validated({"verb": "proxy", "argument": "A" * 50000})
        self.assertLessEqual(len(got["argument"]),
                             model_mod._ARGUMENT_MAX,
                             "an answer from a model this implant does not "
                             "control went through unbounded")

        # And collapsed, like `why`: newlines in a field that is logged
        # and written to a line-oriented trail let one answer look like
        # several entries.
        got = self.validated(
            {"verb": "proxy", "argument": "one\n\ttwo   three\r\nfour"})
        self.assertEqual(got["argument"], "one two three four")

    def test_the_allowed_set_is_the_beacons_own(self):
        # One vocabulary and not two: the scout may import the beacon, and
        # the beacon may not import the scout -- so this is the direction
        # the dependency runs, and `EGRESS_VERBS` needs no copy.
        self.assertEqual(model_mod.ALLOWED, EGRESS_VERBS)


class TestAskingTheModel(unittest.TestCase):
    def reply(self, payload, status=200):
        """Stand in for the one HTTP call, recording what went out.

        `model._open` and **not** `urllib.request.urlopen`, which is
        where this stood before: patching `urlopen` was patching the
        defect. `urlopen` builds its opener from `getproxies()`, so the
        prompt honoured `http_proxy` from the implant's environment and
        was POSTed to a corporate proxy -- and no test could see it,
        because every one of them replaced the call. `_open` is the seam
        that owns "never through a proxy", and
        `TestTheQuestionDoesNotLeaveThisHost` below is the only honest
        pin on that: a real listener.
        """
        sent = {}

        def opened(request, timeout=None):
            sent["url"] = request.full_url
            sent["body"] = json.loads(request.data.decode("utf-8"))
            sent["timeout"] = timeout
            if isinstance(payload, Exception):
                raise payload
            return json.dumps(payload).encode("utf-8")

        patcher = mock.patch.object(model_mod, "_open", opened)
        patcher.start()
        self.addCleanup(patcher.stop)
        return sent

    def test_it_asks_the_configured_model_on_loopback(self):
        sent = self.reply({"response": json.dumps({"verb": "gsocket"})})
        got = model_mod.ask(A_MODEL, A_STATE, A_TAP)

        self.assertEqual(got["verb"], "gsocket")
        self.assertEqual(sent["url"], "http://127.0.0.1:11434/api/generate")
        self.assertEqual(sent["body"]["model"], "qwen2.5:0.5b")
        self.assertFalse(sent["body"]["stream"])
        self.assertEqual(sent["body"]["format"], "json")
        self.assertEqual(sent["timeout"], 30)

    def test_the_prompt_carries_the_evidence_and_the_allowed_verbs(self):
        sent = self.reply({"response": json.dumps({"verb": "gsocket"})})
        model_mod.ask(A_MODEL, A_STATE, A_TAP)
        prompt = sent["body"]["prompt"]
        for needle in ("timed_out", "portal_answered", "10.0.0.1:3128",
                       "1.0"):
            self.assertIn(needle, prompt, needle)
        for verb in EGRESS_VERBS:
            self.assertIn(verb, prompt, verb)

    def test_the_prompt_names_no_address_of_the_team_server(self):
        # The evidence is classes and flags, not endpoints. A prompt that
        # carried the callback URL would put the operator's infrastructure
        # into a third-party model's context on a device built to look
        # like an IP phone.
        sent = self.reply({"response": json.dumps({"verb": "gsocket"})})
        model_mod.ask(A_MODEL, A_STATE, A_TAP)
        self.assertNotIn("c2.example.com", sent["body"]["prompt"])

    def test_a_non_loopback_endpoint_is_refused_here_too(self):
        # Defence in depth: `read_way_out_policy` refuses one in the
        # beacon's process, and this runs in the scout's.
        # The last two are the trap: a host that merely *mentions*
        # loopback is not loopback, and a check by substring would dial
        # whatever the file named.
        for endpoint in ("http://10.0.0.5:11434", "http://model.lan:11434",
                         "https://api.example.com", "", None,
                         "http://model.lan/?from=127.0.0.1",
                         "http://127.0.0.1.evil.lan:11434"):
            with self.subTest(endpoint=endpoint):
                self.reply({"response": json.dumps({"verb": "gsocket"})})
                self.assertIsNone(model_mod.ask(
                    dict(A_MODEL, endpoint=endpoint), A_STATE, A_TAP))

    def test_a_model_with_no_name_is_not_asked(self):
        sent = self.reply({"response": json.dumps({"verb": "gsocket"})})
        self.assertIsNone(model_mod.ask(dict(A_MODEL, name=""), A_STATE,
                                        A_TAP))
        self.assertEqual(sent, {})

    def test_an_answer_that_is_not_json_is_a_refusal(self):
        for response in ("the proxy, obviously", "", "{", "[]", "null"):
            with self.subTest(response=response):
                self.reply({"response": response})
                self.assertIsNone(model_mod.ask(A_MODEL, A_STATE, A_TAP))

    def test_a_reply_with_no_response_field_is_a_refusal(self):
        for payload in ({}, {"error": "model not found"}, {"response": 17}):
            with self.subTest(payload=payload):
                self.reply(payload)
                self.assertIsNone(model_mod.ask(A_MODEL, A_STATE, A_TAP))

    def test_a_reply_that_is_not_json_at_all_is_a_refusal(self):
        with mock.patch.object(model_mod, "_open",
                               lambda request, timeout=None:
                               b"<html>no model here</html>"):
            self.assertIsNone(model_mod.ask(A_MODEL, A_STATE, A_TAP))

    def test_a_timeout_or_a_refused_connection_is_a_refusal(self):
        import socket
        import urllib.error
        for failure in (socket.timeout("too slow"),
                        urllib.error.URLError("connection refused"),
                        OSError("no such host"),
                        urllib.error.HTTPError("http://127.0.0.1:11434", 404,
                                               "no", {}, None)):
            with self.subTest(failure=type(failure).__name__):
                self.reply(failure)
                self.assertIsNone(model_mod.ask(A_MODEL, A_STATE, A_TAP))

    def test_a_refusal_says_what_came_back(self):
        self.reply({"response": json.dumps({"verb": "sleep"})})
        with self.assertLogs("raccoon.scout.model", level="WARNING") as got:
            self.assertIsNone(model_mod.ask(A_MODEL, A_STATE, A_TAP))
        self.assertIn("sleep", "\n".join(got.output))


class TestTheQuestionDoesNotLeaveThisHost(unittest.TestCase):
    """The claim this module makes in bold, read off a socket.

    "Loopback only, checked twice" was two checks on the endpoint's
    *text*, and the request went out through `urllib.request.urlopen`,
    which builds its opener from `getproxies()`. With `http_proxy` in the
    implant's environment and no `no_proxy`, the whole prompt was POSTed
    in cleartext to that proxy -- a body that says there is an implant,
    that it bridges a switch port and a host, how long it has been dark,
    the host's MAC, IP, proxy and resolver, and the menu of moves
    including taking the host's identity. A corporate proxy is the one
    device on the network most certain to log it.

    No test could see that, because every test of `ask` replaced the
    call. So this one does not: it points `http_proxy` at a listener it
    owns and requires that the listener sees **nothing**. The project's
    own recorded lesson, applied to itself -- a reachable peer cannot be
    proved by asserting a URL's text.
    """

    def listener(self):
        """A socket standing in for the proxy, and what it saw."""
        seen = []
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        server.settimeout(0.2)
        done = threading.Event()

        def accept():
            while not done.is_set():
                try:
                    connection, _peer = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                try:
                    seen.append(connection.recv(4096))
                finally:
                    connection.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()

        def stop():
            done.set()
            thread.join(timeout=5)
            server.close()

        self.addCleanup(stop)
        return seen, server.getsockname()[1]

    def test_the_prompt_is_not_sent_to_the_proxy_in_the_environment(self):
        seen, port = self.listener()
        # `no_proxy` cleared as well: this machine happens to carry one
        # that bypasses loopback, which is exactly why the defect was
        # invisible where it was written.
        environment = dict(os.environ)
        for name in ("no_proxy", "NO_PROXY", "https_proxy", "HTTPS_PROXY"):
            environment.pop(name, None)
        environment["http_proxy"] = "http://127.0.0.1:%d" % port
        environment["HTTP_PROXY"] = environment["http_proxy"]

        with mock.patch.dict(os.environ, environment, clear=True):
            self.assertIsNone(model_mod.ask(
                dict(A_MODEL, endpoint="http://127.0.0.1:1/",
                     timeout_seconds=3),
                A_STATE, A_TAP))

        deadline = time.time() + 1.0
        while not seen and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(seen, [],
                         "the prompt was sent to the proxy named in the "
                         "implant's environment: %r"
                         % (seen[0][:400] if seen else b"",))

    def test_the_question_still_reaches_a_model_on_loopback(self):
        # The other half, so the fix cannot be "send nothing at all": a
        # real listener on loopback gets the real request.
        seen, port = self.listener()
        with mock.patch.dict(os.environ, {}, clear=False):
            model_mod.ask(dict(A_MODEL,
                               endpoint="http://127.0.0.1:%d/" % port,
                               timeout_seconds=3),
                          A_STATE, A_TAP)
        deadline = time.time() + 5
        while not seen and time.time() < deadline:
            time.sleep(0.02)
        self.assertTrue(seen, "nothing reached the loopback listener")
        self.assertIn(b"/api/generate", seen[0])

    def redirector(self, code, target_port):
        """A loopback listener that answers `code` pointing elsewhere."""
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        server.settimeout(0.2)
        done = threading.Event()
        body = (
            "HTTP/1.1 %d Moved\r\n"
            "Location: http://127.0.0.1:%d/api/generate\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n" % (code, target_port)
        ).encode("ascii")

        def accept():
            while not done.is_set():
                try:
                    connection, _peer = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                try:
                    connection.recv(8192)
                    connection.sendall(body)
                except OSError:
                    pass
                finally:
                    connection.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()

        def stop():
            done.set()
            thread.join(timeout=5)
            server.close()

        self.addCleanup(stop)
        return server.getsockname()[1]

    def test_a_redirect_from_the_model_reaches_nobody_else(self):
        # **Two listeners, because one cannot show this.** `_is_loopback`
        # reads the endpoint's text and the empty `ProxyHandler` strips
        # the proxy; neither constrains where the socket ends up.
        # `build_opener` installs a redirect handler by default, so a
        # 301/302/303 from whatever answers on the configured loopback
        # port sent the request to **any address it named** -- measured
        # -- and the answer from there was parsed and acted on, up to a
        # `p_success` on rung 4, the one irreversible rung. A third
        # party choosing the implant's loudest move, and an outbound
        # connection nobody sanctioned from a device whose cover is that
        # it looks like an IP phone.
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                elsewhere, target_port = self.listener()
                port = self.redirector(code, target_port)
                answer = model_mod.ask(
                    dict(A_MODEL,
                         endpoint="http://127.0.0.1:%d/" % port,
                         timeout_seconds=3),
                    A_STATE, A_TAP)
                deadline = time.time() + 1.0
                while not elsewhere and time.time() < deadline:
                    time.sleep(0.02)
                self.assertEqual(
                    elsewhere, [],
                    "a %d from the model took the request to a second "
                    "host: %r" % (code, elsewhere[0][:200] if elsewhere
                                  else b""))
                self.assertIsNone(
                    answer,
                    "a %d was followed and its answer was acted on: %r"
                    % (code, answer))

    def test_a_redirect_cannot_hand_the_gate_a_rung(self):
        # The harm, end to end: the second host answers with a complete,
        # well-formed recommendation for rung 4. Measured before the fix:
        # `ask()` returned it.
        chose = (b'{"response": "{\"verb\": \"identity\", '
                 b'\"p_success\": 0.99, '
                 b'\"why\": \"a party that is not this host '
                 b'chose rung 4\"}"}')
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        server.settimeout(0.2)
        done = threading.Event()

        def accept():
            while not done.is_set():
                try:
                    connection, _peer = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                try:
                    connection.recv(8192)
                    connection.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                        b"Connection: close\r\n\r\n%s"
                        % (len(chose), chose))
                except OSError:
                    pass
                finally:
                    connection.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        self.addCleanup(lambda: (done.set(), thread.join(timeout=5),
                                 server.close()))
        target_port = server.getsockname()[1]
        port = self.redirector(302, target_port)

        self.assertIsNone(
            model_mod.ask(dict(A_MODEL,
                               endpoint="http://127.0.0.1:%d/" % port,
                               timeout_seconds=3),
                          A_STATE, A_TAP),
            "a third party's recommendation for the irreversible rung "
            "reached the gate")


class TestASlowTrickleIsSaidOutLoud(unittest.TestCase):
    """`timeout_seconds` is a socket deadline, not a bound on the ask.

    The beacon refuses a configuration whose `timeout_seconds` does not
    fit the scout's publishing cycle -- and what that setting reaches is
    urllib's **per-operation inactivity** timeout. A model that answers
    slowly in small pieces never trips it and holds the publishing
    thread for as long as it likes, which is the exact harm the
    beacon's ceiling exists to prevent. The ceiling is necessary and
    not sufficient, so the overrun is measured on the wall clock and
    said.
    """

    def test_an_ask_that_outlasts_its_deadline_is_reported(self):
        answer = json.dumps({"response": json.dumps(
            {"verb": "rediscover", "why": "slowly"})}).encode(
                "utf-8")

        def trickles(request, timeout):
            # Longer than the deadline, without any single wait
            # exceeding it -- which is what a trickling server does and
            # what the socket timeout cannot see.
            time.sleep(timeout * 1.5)
            return answer

        with mock.patch.object(model_mod, "_open", trickles):
            with self.assertLogs("raccoon.scout", level="WARNING") as logs:
                said = model_mod.ask(
                    dict(A_MODEL, endpoint="http://127.0.0.1:11434/",
                         timeout_seconds=1),
                    A_STATE, A_TAP)
        joined = " ".join(logs.output)
        self.assertIn("socket inactivity", joined, joined)
        self.assertIn("document goes stale", joined, joined)
        # And the answer is still used: a slow reply is a reply.
        self.assertEqual(said["verb"], "rediscover")

    def test_an_ask_inside_its_deadline_says_nothing(self):
        answer = json.dumps({"response": json.dumps(
            {"verb": "rediscover", "why": "promptly"})}).encode(
                "utf-8")
        with mock.patch.object(model_mod, "_open",
                               lambda request, timeout: answer):
            with mock.patch.object(model_mod.logger, "warning") as warned:
                said = model_mod.ask(
                    dict(A_MODEL, endpoint="http://127.0.0.1:11434/",
                         timeout_seconds=30),
                    A_STATE, A_TAP)
        self.assertEqual(warned.call_args_list, [],
                         "a prompt answer was warned about: %r"
                         % (warned.call_args_list,))
        self.assertEqual(said["verb"], "rediscover")


class TestAPromptSurvivesAForeignDocument(unittest.TestCase):
    """`_prompt` must not raise, which the module claims in bold.

    `evidence.get("legs") or {}` guarded the absent case and not the
    wrong-type one, so a `legs` that is a string indexed as a mapping,
    or a list, raised `TypeError` / `IndexError` out of `_prompt`. Only
    `publish_once`'s blanket handler kept the scout alive -- which is
    exactly the reliance `_probability`'s own comment calls a defect:
    the loop lived, the publish did not, and the beacon's document went
    stale with nobody told. Same species, one function over.
    """

    def test_no_shape_of_legs_or_flags_raises(self):
        for legs in ({"https": "refused"}, "abc", [1, 2], None, 5, 0.5,
                     True, {"a": None}, {1: 2}):
            for flags in (["dot1x_seen"], "dot1x_seen", None, 7, [None],
                          ({"a": 1},)):
                with self.subTest(legs=repr(legs), flags=repr(flags)):
                    said = model_mod._prompt(
                        {"hours_dark": 9,
                         "evidence": {"legs": legs, "flags": flags}},
                        A_TAP)
                    self.assertIsInstance(said, str)
                    self.assertTrue(said.strip())

    def test_an_evidence_block_that_is_not_a_mapping_still_asks(self):
        # The outermost of the three readings: `state["evidence"]` itself
        # can be the wrong type, and `.get` on it is the first thing
        # `_prompt` does.
        for evidence in ("not a block", [1, 2], None, 7, True):
            with self.subTest(evidence=repr(evidence)):
                self.assertIsInstance(
                    model_mod._prompt({"hours_dark": 1,
                                       "evidence": evidence}, A_TAP), str)

    def test_a_state_that_is_not_a_mapping_of_numbers_still_asks(self):
        for state in ({"hours_dark": "nine"}, {"hours_dark": None},
                      {}, {"hours_dark": 10 ** 400}):
            with self.subTest(state=repr(state)):
                self.assertIsInstance(
                    model_mod._prompt(state, A_TAP), str)


class TestItIsOffUnlessSwitchedOn(unittest.TestCase):
    def test_a_block_that_is_not_enabled_is_never_asked(self):
        asked = []
        with mock.patch.object(model_mod, "_open",
                               lambda *a, **k: asked.append(1)):
            self.assertIsNone(model_mod.ask(dict(A_MODEL, enabled=False),
                                            A_STATE, A_TAP))
        self.assertEqual(asked, [])

    def test_the_shipped_config_has_it_off(self):
        import yaml
        config = yaml.safe_load(
            (REPO_ROOT / "configs" / "raccoon.yaml").read_text())
        self.assertFalse(
            config["c2"]["way_out"]["model"]["enabled"],
            "stage 4 must ship off: without a device nobody can say what "
            "inference costs on PoE")
        self.assertEqual(config["c2"]["way_out"]["model"]["endpoint"],
                         "http://127.0.0.1:11434")


if __name__ == "__main__":
    unittest.main()
