#!/usr/bin/env python3
"""
Tests for the execution router and the two executors. Nothing here touches
the network, DNS or a real C2: the router gets a FakeC2 that records what it
is asked to run, and the gate is the real one over an in-memory store, so the
tests that say "the gate was never consulted" assert on the approvals table.

The assertion that carries the most weight is the same in almost every
blocking test: the fake C2 saw nothing. A block that merely returns a
refusal while the command also runs would pass every other check.
"""

import ast
import asyncio
import json
import shlex
import socket
import sys
import unittest
import unittest.mock
from pathlib import Path
from unittest import IsolatedAsyncioTestCase

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from software.agent import c2client, gate, safety, scope
from software.agent import executor
from software.agent.executor import ActionResult, beacon, router, server_tool
from software.agent.store import db, queries


class FakeC2:
    """Stands in for C2Client: records every call, replays canned answers."""

    def __init__(self, output="ok", exit_code=0, dies=False, down=False,
                 unauthorized=False, server_truncated=False, boom=False):
        self.output = output
        self.exit_code = exit_code
        self.dies = dies
        self.down = down
        self.unauthorized = unauthorized
        self.server_truncated = server_truncated
        self.boom = boom
        self.queued = []
        self.exec_calls = []
        self.awaits = []
        self.liveness = []

    def _check_reachable(self):
        if self.down:
            raise c2client.C2Unavailable("C2 at fake:0 request failed (X)")
        if self.unauthorized:
            raise c2client.C2Unauthorized("C2 at fake:0 rejected the token")
        if self.boom:
            raise RuntimeError("unexpected")

    def _payload(self, **extra):
        payload = {"success": self.exit_code == 0,
                   "status": "ok" if self.exit_code == 0 else "error",
                   "output": self.output}
        if self.exit_code:
            payload["exit_code"] = self.exit_code
        payload.update(extra)
        return payload

    async def get_agent(self, agent_id):
        return {"id": agent_id, "status": "offline" if self.dies else "online"}

    async def queue_task(self, agent_id, cmd, args="", data="", timeout=300,
                         lane="agent"):
        self._check_reachable()
        self.queued.append({"agent_id": agent_id, "cmd": cmd, "args": args,
                            "timeout": timeout, "lane": lane})
        return "task%d" % len(self.queued)

    async def await_task(self, task_id, *, timeout, poll_interval=2.0,
                         is_alive=None):
        self.awaits.append({"id": task_id, "timeout": timeout})
        self._check_reachable()
        if self.dies:
            # What C2Client._poll does once the liveness answer stays
            # negative. Asking is_alive here is what proves the executor
            # wired it to the agent record.
            alive = await is_alive() if is_alive is not None else False
            self.liveness.append(alive)
            if not alive:
                raise c2client.BeaconGone("beacon stopped responding")
        return self._payload()

    async def exec_server_tool(self, argv, *, tool, timeout, origin="agent"):
        self._check_reachable()
        self.exec_calls.append({"argv": argv, "tool": tool,
                                "timeout": timeout, "origin": origin})
        return "run%d" % len(self.exec_calls)

    async def await_server_tool(self, run_id, *, timeout, poll_interval=2.0):
        self.awaits.append({"id": run_id, "timeout": timeout})
        self._check_reachable()
        return self._payload(truncated=self.server_truncated)

    def nothing_ran(self):
        return not self.queued and not self.exec_calls


def _router(gate_allows=True, caps=None, beacon_output="ok", beacon_exit=0,
            beacon_dies=False, c2_down=False, detection_budget=3,
            truncate_chars=4000, uplinks=None, phase5_enabled=True,
            allow=("10.0.1.0/24",), deny=(), unattended="decide",
            beacon_ids=("raccoon-fox", "raccoon-pi"), mode="auto",
            limit_scan_rate=True):
    conn = db.open_store(":memory:")
    run_id = queries.create_run(conn, "campaign", None, "auto", "{}")
    g = gate.Gate(
        conn, run_id, mode=mode,
        ev_threshold=-1e9 if gate_allows else 1e9, p_detect_prior=0.15,
        detection_budget=detection_budget, unattended_behavior=unattended,
        approval_timeout=0.2)
    c2 = FakeC2(output=beacon_output, exit_code=beacon_exit,
                dies=beacon_dies, down=c2_down)
    r = router.Router(
        c2, g, scope.Scope(list(allow), list(deny)), conn=conn, run_id=run_id,
        beacon_ids=list(beacon_ids),
        caps_by_beacon=caps if caps is not None else {
            "raccoon-fox": ["batch"], "raccoon-pi": ["batch", "dropbox"]},
        uplink_by_beacon=uplinks if uplinks is not None else {},
        phase5_enabled=phase5_enabled, truncate_chars=truncate_chars,
        limit_scan_rate=limit_scan_rate)
    return r, c2


def _log(r, host, data):
    queries.log_finding(r._conn, r._run_id, host, "host", json.dumps(data),
                        "test")


def _approvals(r):
    return r._conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0]


# One case per refusal code, labelled with the code it must produce, so
# the three tests below read as one table rather than three lists.
_REFUSAL_CASES = (
    ("shell-metachars",   "shell whoami; id",            {"beacon_id": "raccoon-fox"}),
    ("untokenisable",     'whoami "unbalanced',          {"beacon_id": "raccoon-fox"}),
    ("out-of-scope",      "nmap -sV 172.16.0.5",         {"server_side": True}),
    ("tier-one",          "kill",                        {"beacon_id": "raccoon-fox"}),
    ("both-routes",       "whoami",                      {"beacon_id": "raccoon-fox",
                                                          "server_side": True}),
    ("no-route",          "whoami",                      {}),
    ("unknown-beacon",    "whoami",                      {"beacon_id": "raccoon-ghost"}),
    ("gate-refused",      "lsassy -u a -p b 10.0.1.5",   {"server_side": True}),
)

# "check-failed" is not in the table: it cannot be produced by a command,
# only by a check raising, so it has its own test below and is added here
# so the reachability assertion still covers the whole vocabulary.
_CODE_BY_PATCH = ("check-failed", "unrecognised-tier")

# Two codes are in the vocabulary and **cannot be produced today**. Both
# guard step 6, and both are covered by an earlier step:
#
#   unsplittable   step 1 tokenises with shlex to build the scope view, so
#                  anything shlex.split would reject at step 6 is already
#                  refused as "untokenisable".
#   empty-command  a command that splits to nothing names no target, and
#                  step 2 refuses a network-reaching command with no
#                  target -- so it comes back "out-of-scope" instead.
#
# The guards stay. They cost nothing, and each is the only thing standing
# there the day its earlier cover moves. What makes that a tested claim
# rather than an untested branch is TestTheStepSixGuardsAreCoveredEarlier,
# which pins both covers and goes red when either stops holding.
_CODE_UNREACHABLE = ("unsplittable", "empty-command")

# The two cases that need a router built differently from the default.
_REFUSAL_ROUTER = {"gate-refused": {"gate_allows": False}}


# ── Gating ──


class TestGating(IsolatedAsyncioTestCase):
    async def test_tier_one_is_blocked_before_any_execution(self):
        r, c2 = _router()
        res = await r.run_command("kill", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertIsNotNone(res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_the_tunnel_verb_never_reaches_the_beacon(self):
        # The verb exists in the beacon's dispatch table, so it is in the
        # executor's vocabulary too -- a test compares the two for
        # equality. What it does is open a SOCKS route into the target
        # network, which is the operator's decision and not the agent's.
        #
        # The reason is asserted and not only the refusal: `tunnel start`
        # names no host, so with the verb absent from the hard list it is
        # still refused -- by the scope check, for having no target -- and
        # a test that asked only whether it was blocked would pass against
        # a build where the agent could run `tunnel start 10.0.1.5`.
        # Read off the risk table rather than quoted, so a reworded
        # reason does not need editing here.
        expected = safety.RISK_TABLE["tunnel_control"].reason
        for command in ("tunnel start", "tunnel stop"):
            with self.subTest(command=command):
                r, c2 = _router()
                res = await r.run_command(command, beacon_id="raccoon-fox")
                self.assertFalse(res.success)
                self.assertEqual(res.blocked_reason, expected)
                self.assertTrue(c2.nothing_ran())

    async def test_out_of_scope_target_is_blocked_before_execution(self):
        r, c2 = _router()
        res = await r.run_command("nmap -sV 172.16.0.5", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertIn("172.16.0.5", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_shell_metachars_are_blocked(self):
        r, c2 = _router()
        res = await r.run_command("shell whoami; id", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertTrue(c2.nothing_ran())

    async def test_tier_two_consults_the_gate(self):
        r, c2 = _router(gate_allows=False)
        res = await r.run_command("lsassy -u a -p b 10.0.1.5", server_side=True)
        self.assertFalse(res.success)
        self.assertIn("gate", res.blocked_reason.lower())
        self.assertTrue(c2.nothing_ran())

    async def test_approved_tier_two_executes(self):
        r, c2 = _router(gate_allows=True)
        res = await r.run_command("lsassy -u a -p b 10.0.1.5", server_side=True)
        self.assertTrue(res.success)
        self.assertEqual(_approvals(r), 1)
        self.assertEqual(len(c2.exec_calls), 1)

    async def test_blocked_result_is_a_value_not_an_exception(self):
        r, _ = _router()
        self.assertIsInstance(
            await r.run_command("kill", beacon_id="raccoon-fox"), ActionResult)
        self.assertIs(router.ActionResult, ActionResult)

    async def test_a_free_command_never_asks_the_gate(self):
        r, c2 = _router()
        await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertEqual(_approvals(r), 0)
        self.assertEqual(len(c2.queued), 1)

    async def test_every_block_leaves_the_fake_c2_untouched(self):
        cases = [
            ("kill", {"beacon_id": "raccoon-fox"}),
            ("whoami; id", {"beacon_id": "raccoon-fox"}),
            ("nmap 172.16.0.5", {"beacon_id": "raccoon-fox"}),
            ("whoami", {}),
            ("whoami", {"beacon_id": "raccoon-fox", "server_side": True}),
            ("whoami", {"beacon_id": "no-such-beacon"}),
            ("systemctl stop raccoon", {"beacon_id": "raccoon-pi"}),
            ("nmap 'unterminated 10.0.1.5", {"server_side": True}),
        ]
        for command, kwargs in cases:
            r, c2 = _router()
            res = await r.run_command(command, **kwargs)
            self.assertFalse(res.success, command)
            self.assertIsNotNone(res.blocked_reason, command)
            self.assertTrue(c2.nothing_ran(), command)

    async def test_a_crashing_check_is_a_block_not_an_exception(self):
        r, c2 = _router()
        with unittest.mock.patch.object(
                safety, "classify", side_effect=RuntimeError("bug")):
            res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertIn("RuntimeError", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_a_gate_pause_is_a_signal_not_a_block(self):
        r, c2 = _router(unattended="pause")
        with self.assertRaises(gate.GatePauseRequested):
            await r.run_command("lsassy -u a -p b 10.0.1.5", server_side=True)
        self.assertTrue(c2.nothing_ran())


class TestCheckOrder(IsolatedAsyncioTestCase):
    """The order of the checks is the specification."""

    async def test_full_pipeline_runs_in_the_specified_order(self):
        r, c2 = _router(beacon_output="x" * 10)
        seen = []

        def spy(name, fn):
            def inner(*args, **kwargs):
                seen.append(name)
                return fn(*args, **kwargs)
            return inner

        async def spy_request(classification, **kwargs):
            seen.append("gate")
            return await real_request(classification, **kwargs)

        real_request = r.gate.request
        real_run = router.run_on_server
        async def spy_run(*args, **kwargs):
            seen.append("execute")
            return await real_run(*args, **kwargs)

        with unittest.mock.patch.object(
                safety, "has_shell_metachars",
                spy("metachars", safety.has_shell_metachars)), \
             unittest.mock.patch.object(
                r._scope, "check", spy("scope", r._scope.check)), \
             unittest.mock.patch.object(
                safety, "classify", spy("classify", safety.classify)), \
             unittest.mock.patch.object(r.gate, "request", spy_request), \
             unittest.mock.patch.object(
                safety, "enforce_scan_limits",
                spy("limits", safety.enforce_scan_limits)), \
             unittest.mock.patch.object(router, "run_on_server", spy_run), \
             unittest.mock.patch.object(
                router, "scan_for_detection",
                spy("detect", router.scan_for_detection)), \
             unittest.mock.patch.object(
                router, "truncate", spy("truncate", router.truncate)):
            res = await r.run_command("lsassy -u a -p b 10.0.1.5",
                                      server_side=True)
        self.assertTrue(res.success)
        self.assertEqual(
            seen, ["metachars", "classify", "scope", "gate", "limits",
                   "execute", "detect", "truncate"])
        # The sequence above is pinned, but the property it exists for is
        # narrower than the sequence: nothing may ask the operator before
        # the checks that can refuse on their own. classify and scope
        # swapped places once the scope began needing the classification --
        # a classified action is exempt from the unknown-program target
        # rule, so that a tier-1 refusal gives its own reason instead of
        # "name a target" and a tier-2 action still reaches the drawer.
        # Both are pure reads either way, and both still precede the gate.
        self.assertLess(seen.index("metachars"), seen.index("gate"))
        self.assertLess(seen.index("scope"), seen.index("gate"))
        self.assertLess(seen.index("classify"), seen.index("gate"))
        self.assertLess(seen.index("gate"), seen.index("execute"))
        self.assertLess(seen.index("limits"), seen.index("execute"))

    async def test_metachars_are_screened_before_scope(self):
        r, _ = _router()
        res = await r.run_command("nmap 172.16.0.5; id", server_side=True)
        self.assertNotIn("172.16.0.5", res.blocked_reason)

    async def test_scope_is_checked_before_classification(self):
        # Tier 1 and out of scope at once: the reason has to be the scope's.
        r, c2 = _router()
        res = await r.run_command("kill 172.16.0.5", beacon_id="raccoon-fox")
        self.assertIn("172.16.0.5", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_scope_refuses_a_harmless_action_on_a_foreign_target(self):
        r, c2 = _router()
        res = await r.run_command("ping 172.16.0.5", server_side=True)
        self.assertIn("172.16.0.5", res.blocked_reason)

    async def test_out_of_scope_tier_two_never_reaches_the_gate(self):
        r, c2 = _router()
        await r.run_command("lsassy -u a -p b 172.16.0.5", server_side=True)
        self.assertEqual(_approvals(r), 0)

    async def test_tier_one_never_reaches_the_gate(self):
        r, c2 = _router()
        await r.run_command("kill", beacon_id="raccoon-fox")
        self.assertEqual(_approvals(r), 0)

    async def test_an_impossible_route_is_refused_without_asking(self):
        # This asserted the opposite: that a tier-2 command with no usable
        # path had already asked, on the grounds that the gate runs on the
        # classification rather than on a routable command. The first half of
        # that is true and unchanged — the classification is what the gate
        # prices — but it does not follow that a question worth nothing
        # should be put to the operator. An approval spent on something that
        # cannot run is what teaches people to click through.
        #
        # All three impossible routes are knowable without asking anyone.
        for kwargs in ({},
                       {"beacon_id": "nope"},
                       {"beacon_id": "raccoon-fox", "server_side": True}):
            r, c2 = _router()
            res = await r.run_command("lsassy -u a -p b 10.0.1.5", **kwargs)
            self.assertFalse(res.success, kwargs)
            self.assertEqual(_approvals(r), 0, kwargs)
            self.assertTrue(c2.nothing_ran(), kwargs)

    async def test_the_gate_still_prices_the_action_not_the_route(self):
        # A viable route still goes to the gate, and the refusal names it.
        r, c2 = _router(gate_allows=False)
        res = await r.run_command("lsassy -u a -p b 10.0.1.5", server_side=True)
        self.assertFalse(res.success)
        self.assertEqual(_approvals(r), 1)
        self.assertIn("gate", res.blocked_reason.lower())
        self.assertTrue(c2.nothing_ran())


# ── Scan limits ──


class TestScanLimitsApplied(IsolatedAsyncioTestCase):
    async def test_nmap_is_rewritten_before_dispatch(self):
        r, c2 = _router()
        await r.run_command("nmap -T5 -sV 10.0.1.5", server_side=True)
        sent = " ".join(c2.exec_calls[-1]["argv"])
        self.assertIn("-T2", sent)
        self.assertIn("--max-rate 50", sent)
        self.assertNotIn("-T5", sent)

    async def test_the_beacon_path_is_rewritten_too(self):
        r, c2 = _router()
        await r.run_command("shell nmap -T5 10.0.1.5", beacon_id="raccoon-fox")
        self.assertIn("-T2", c2.queued[-1]["args"])
        self.assertNotIn("-T5", c2.queued[-1]["args"])


# ── Path selection ──


class TestPathSelection(IsolatedAsyncioTestCase):
    async def test_beacon_path_queues_an_agent_lane_task(self):
        r, c2 = _router()
        await r.run_command("netscan 10.0.1.0/24", beacon_id="raccoon-fox")
        self.assertEqual(c2.queued[-1]["lane"], "agent")
        self.assertEqual(c2.queued[-1]["agent_id"], "raccoon-fox")
        self.assertEqual(c2.queued[-1]["cmd"], "netscan")
        self.assertEqual(c2.queued[-1]["args"], "10.0.1.0/24")

    async def test_server_path_sends_argv(self):
        r, c2 = _router()
        await r.run_command("nmap -sV 10.0.1.5", server_side=True)
        self.assertIsInstance(c2.exec_calls[-1]["argv"], list)
        self.assertEqual(c2.exec_calls[-1]["tool"], "nmap")
        self.assertEqual(c2.queued, [])

    async def test_the_result_names_the_path_taken(self):
        r, _ = _router()
        self.assertEqual(
            (await r.run_command("whoami", beacon_id="raccoon-fox")).path,
            "beacon")
        self.assertEqual(
            (await r.run_command("nmap 10.0.1.5", server_side=True)).path,
            "server")

    async def test_both_or_neither_target_is_refused(self):
        r, c2 = _router()
        both = await r.run_command("whoami", beacon_id="raccoon-fox",
                                   server_side=True)
        neither = await r.run_command("whoami")
        self.assertIsNotNone(both.blocked_reason)
        self.assertIsNotNone(neither.blocked_reason)

    async def test_an_unknown_beacon_is_refused(self):
        r, c2 = _router()
        res = await r.run_command("whoami", beacon_id="raccoon-ghost")
        self.assertIn("raccoon-ghost", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_an_unknown_beacon_spends_no_decision(self):
        # Supervised, so a request that reached the gate would sit waiting
        # for an operator: the approval row is the evidence it did not.
        r, c2 = _router(mode="supervised")
        res = await r.run_command("lsassy -u a -p b 10.0.1.5",
                                  beacon_id="raccoon-ghost")
        self.assertIn("raccoon-ghost", res.blocked_reason)
        self.assertNotIn("gate", res.blocked_reason.lower())
        self.assertEqual(_approvals(r), 0)
        self.assertTrue(c2.nothing_ran())

    async def test_a_known_beacon_still_asks(self):
        # "skip" names the configuration, so the unanswered knock resolves
        # to a refusal and the reason is checkable. The property is the
        # approval row -- that the gate was consulted at all; the outcome
        # of nobody answering is a separate question, and it used to be
        # fixed at "refuse" whatever the run asked for.
        r, c2 = _router(mode="supervised", unattended="skip")
        res = await r.run_command("lsassy -u a -p b 10.0.1.5",
                                  beacon_id="raccoon-fox")
        self.assertIn("gate", res.blocked_reason.lower())
        self.assertEqual(_approvals(r), 1)

    async def test_a_beacon_that_drops_out_during_the_wait_is_refused(self):
        r, c2 = _router(mode="supervised")
        r.gate.approval_timeout = 5.0

        async def answer_then_drop():
            while not r.gate.pending():
                await asyncio.sleep(0.01)
            r._beacon_ids.remove("raccoon-fox")
            r.gate.answer(r.gate.pending()[0]["id"], True)

        task = asyncio.ensure_future(answer_then_drop())
        res = await r.run_command("lsassy -u a -p b 10.0.1.5",
                                  beacon_id="raccoon-fox")
        await task
        self.assertIn("raccoon-fox", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())


class TestTargetKind(unittest.TestCase):
    def test_dropbox_target_kind_is_detected_from_caps(self):
        r, _ = _router(caps={"raccoon-pi": ["dropbox", "batch"],
                             "raccoon-fox": ["batch"]})
        self.assertEqual(r.target_kind("raccoon-pi"), "dropbox")
        self.assertEqual(r.target_kind("raccoon-fox"), "beacon")

    def test_the_sniffer_capability_does_not_make_a_dropbox(self):
        # The plan keyed on "sniffer", which no beacon advertises; the
        # dropbox_lifeline rule would never have engaged.
        r, _ = _router(caps={"raccoon-fox": ["batch", "sniffer"]})
        self.assertEqual(r.target_kind("raccoon-fox"), "beacon")

    def test_unknown_caps_fail_safe_to_dropbox(self):
        r, _ = _router(caps={"empty": [], "none": None, "text": "batch",
                             "number": 3})
        for beacon_id in ("empty", "none", "text", "number", "unlisted", None):
            self.assertEqual(r.target_kind(beacon_id), "dropbox", beacon_id)

    def test_tuple_and_set_caps_are_read(self):
        r, _ = _router(caps={"a": ("batch",), "b": {"batch", "dropbox"}})
        self.assertEqual(r.target_kind("a"), "beacon")
        self.assertEqual(r.target_kind("b"), "dropbox")

    def test_a_server_side_run_is_a_server(self):
        r, _ = _router()
        self.assertEqual(r.target_kind(None, server_side=True), "server")

    def test_the_whole_flag_list_matches_scopes(self):
        self.assertEqual(router._WHOLE_FLAGS, scope._TARGET_FLAG_PREFIXES)


class TestDropboxLifelineEngages(IsolatedAsyncioTestCase):
    """The consequence of target_kind, end to end."""

    CMD = "systemctl stop raccoon"

    async def test_a_dropbox_is_protected(self):
        r, c2 = _router()
        res = await r.run_command(self.CMD, beacon_id="raccoon-pi")
        self.assertIn("drop-box", res.blocked_reason.lower())
        self.assertTrue(c2.nothing_ran())

    async def test_a_beacon_with_unknown_caps_is_protected(self):
        r, c2 = _router(caps={})
        res = await r.run_command(self.CMD, beacon_id="raccoon-fox")
        self.assertIsNotNone(res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_an_ordinary_beacon_is_not_over_blocked(self):
        r, c2 = _router()
        res = await r.run_command(self.CMD, beacon_id="raccoon-fox")
        self.assertIsNone(res.blocked_reason)
        self.assertEqual(len(c2.queued), 1)

    async def test_the_server_is_not_a_dropbox(self):
        r, c2 = _router()
        res = await r.run_command(self.CMD, server_side=True)
        self.assertIsNone(res.blocked_reason)


# ── The uplink ──


class TestUplink(IsolatedAsyncioTestCase):
    MONITOR = "iw dev wlan1 set type monitor"

    async def test_unknown_uplink_refuses_every_monitor_switch(self):
        r, c2 = _router(uplinks={})
        res = await r.run_command(self.MONITOR, beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertIsNotNone(res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_an_empty_uplink_counts_as_unknown(self):
        for value in ("", None, "  "):
            r, c2 = _router(uplinks={"raccoon-fox": value})
            res = await r.run_command(self.MONITOR, beacon_id="raccoon-fox")
            self.assertIsNotNone(res.blocked_reason, repr(value))
            self.assertTrue(c2.nothing_ran())

    async def test_unknown_uplink_refuses_the_server_path_too(self):
        r, c2 = _router(uplinks={})
        res = await r.run_command(self.MONITOR, server_side=True)
        self.assertIsNotNone(res.blocked_reason)

    async def test_the_uplink_itself_is_refused(self):
        r, c2 = _router(uplinks={"raccoon-fox": "wlan1"})
        res = await r.run_command(self.MONITOR, beacon_id="raccoon-fox")
        self.assertIn("wlan1", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_the_comparison_ignores_case(self):
        r, c2 = _router(uplinks={"raccoon-fox": "WLAN1"})
        res = await r.run_command(self.MONITOR, beacon_id="raccoon-fox")
        self.assertIsNotNone(res.blocked_reason)

    async def test_another_interface_is_gated_not_refused(self):
        r, c2 = _router(uplinks={"raccoon-fox": "eth0"})
        res = await r.run_command(self.MONITOR, beacon_id="raccoon-fox")
        self.assertIsNone(res.blocked_reason)
        self.assertEqual(_approvals(r), 1)
        self.assertEqual(len(c2.queued), 1)

    async def test_one_beacons_uplink_does_not_vouch_for_another(self):
        r, c2 = _router(uplinks={"raccoon-fox": "eth0"})
        res = await r.run_command(self.MONITOR, beacon_id="raccoon-pi")
        self.assertIsNotNone(res.blocked_reason)


# ── Hostname resolution ──


class TestResolveHost(IsolatedAsyncioTestCase):
    def setUp(self):
        # Any attempt to resolve a name through the OS fails the test.
        self._patches = []
        for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex",
                     "gethostbyaddr", "getfqdn"):
            p = unittest.mock.patch.object(
                socket, name, side_effect=AssertionError("DNS used: " + name))
            p.start()
            self._patches.append(p)
        self.addCleanup(lambda: [p.stop() for p in self._patches])

    async def test_an_unseen_hostname_is_refused(self):
        r, c2 = _router()
        res = await r.run_command("nmap dc01.corp.local", server_side=True)
        self.assertFalse(res.success)
        self.assertIn("dc01.corp.local", res.blocked_reason)
        self.assertIn("finding", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_a_hostname_with_a_finding_resolves(self):
        r, c2 = _router()
        _log(r, "dc01.corp.local", {"ip": "10.0.1.5"})
        res = await r.run_command("nmap dc01.corp.local", server_side=True)
        self.assertTrue(res.success, res.blocked_reason)
        self.assertEqual(len(c2.exec_calls), 1)

    async def test_a_hostname_tied_to_an_address_out_of_scope_is_refused(self):
        r, c2 = _router()
        _log(r, "dc01.corp.local", {"ip": "172.16.0.5"})
        res = await r.run_command("nmap dc01.corp.local", server_side=True)
        self.assertIn("172.16.0.5", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_every_address_must_be_in_scope(self):
        r, c2 = _router()
        _log(r, "dc01.corp.local", {"ips": ["10.0.1.5", "172.16.0.5"]})
        res = await r.run_command("nmap dc01.corp.local", server_side=True)
        self.assertIsNotNone(res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    def test_resolve_returns_everything_the_findings_give(self):
        r, _ = _router()
        _log(r, "dc01.corp.local", {"ip": "10.0.1.5"})
        _log(r, "dc01.corp.local", {"addresses": ["10.0.1.6", "10.0.1.5"]})
        self.assertEqual(sorted(r._resolve_host("dc01.corp.local")),
                         ["10.0.1.5", "10.0.1.6"])

    def test_resolve_returns_none_for_an_unseen_name(self):
        r, _ = _router()
        self.assertIsNone(r._resolve_host("never-seen.corp.local"))

    def test_a_finding_without_an_address_does_not_resolve(self):
        r, _ = _router()
        _log(r, "dc01.corp.local", {"os": "Windows Server 2019"})
        self.assertIsNone(r._resolve_host("dc01.corp.local"))

    def test_garbage_in_a_finding_is_not_an_address(self):
        r, _ = _router()
        _log(r, "dc01.corp.local", {"ip": "not-an-address", "ips": [1, None]})
        queries.log_finding(r._conn, r._run_id, "dc01.corp.local", "host",
                            "{not json", "test")
        queries.log_finding(r._conn, r._run_id, "dc01.corp.local", "host",
                            "[1, 2]", "test")
        self.assertIsNone(r._resolve_host("dc01.corp.local"))

    def test_the_router_source_has_no_dns_call(self):
        tree = ast.parse(Path(router.__file__).read_text())
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import)
                   for a in n.names}
        self.assertNotIn("socket", imports | names)
        for fn in ("getaddrinfo", "gethostbyname", "gethostbyname_ex",
                   "gethostbyaddr"):
            self.assertNotIn(fn, names)


# ── Fail-opens routed here from the scope module ──


class TestRoutedFailOpens(IsolatedAsyncioTestCase):
    """Each shape passes scope.check unaided; the router has to close it."""

    async def test_a_hostname_after_equals_is_checked(self):
        r, c2 = _router()
        res = await r.run_command("nxc smb 10.0.1.5 RHOSTS=dc.corp.local",
                                  server_side=True)
        self.assertIn("dc.corp.local", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_a_hostname_in_script_args_is_checked(self):
        r, c2 = _router()
        res = await r.run_command(
            "nmap --script-args target=dc01.corp.local 10.0.1.5",
            server_side=True)
        self.assertIn("dc01.corp.local", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_a_hostname_after_a_second_equals_is_checked(self):
        r, c2 = _router()
        res = await r.run_command(
            "nmap --script-args=target=dc01.corp.local 10.0.1.5",
            server_side=True)
        self.assertIn("dc01.corp.local", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_an_address_after_equals_is_checked(self):
        r, c2 = _router()
        res = await r.run_command("nxc smb 10.0.1.5 RHOSTS=172.16.0.9",
                                  server_side=True)
        self.assertIn("172.16.0.9", res.blocked_reason)

    async def test_a_hostname_after_equals_passes_once_a_finding_ties_it(self):
        r, c2 = _router()
        _log(r, "dc.corp.local", {"ip": "10.0.1.7"})
        res = await r.run_command("nxc smb 10.0.1.5 RHOSTS=dc.corp.local",
                                  server_side=True)
        self.assertIsNone(res.blocked_reason)
        self.assertEqual(len(c2.exec_calls), 1)

    async def test_an_attached_config_file_is_refused(self):
        # A config file can list ranges, so it is a target file whatever the
        # spelling. The attached form is the one that used to slip past.
        for command in ("masscan -c/tmp/conf 10.0.1.5",
                        "masscan -c /tmp/conf 10.0.1.5"):
            r, c2 = _router()
            res = await r.run_command(command, server_side=True)
            self.assertFalse(res.success, command)
            self.assertTrue(c2.nothing_ran(), command)

    async def test_an_attached_output_file_is_allowed(self):
        # This used to be refused, by the rule that refused every path. An
        # output file cannot carry a target, the scan names its target, and
        # structured output is something the agent has good reason to ask
        # for. Refusing it cost a retry the caller could not act on.
        r, c2 = _router()
        res = await r.run_command("nmap -oA/tmp/out 10.0.1.5", server_side=True)
        self.assertIsNone(res.blocked_reason)
        self.assertEqual(len(c2.exec_calls), 1)

    async def test_a_scan_with_no_target_at_all_is_refused(self):
        # What replaced "every path is refused": the router asks scope for a
        # named target when the classifier calls the command a scan.
        for command in ("nxc smb /tmp/hosts", "nxc smb targets.txt"):
            r, c2 = _router()
            res = await r.run_command(command, server_side=True)
            self.assertFalse(res.success, command)
            self.assertTrue(c2.nothing_ran(), command)

    async def test_reading_a_file_is_not_a_scan_and_runs(self):
        r, c2 = _router()
        res = await r.run_command("cat /etc/shadow", beacon_id="raccoon-fox")
        self.assertIsNone(res.blocked_reason)

    async def test_a_short_flag_with_an_attached_hostname_is_checked(self):
        r, c2 = _router()
        res = await r.run_command("nmap -Sdc01.corp.local 10.0.1.5",
                                  server_side=True)
        self.assertIn("dc01.corp.local", res.blocked_reason)

    async def test_ordinary_attached_short_flag_values_still_run(self):
        r, c2 = _router()
        res = await r.run_command("nmap -p22,80 -T4 -sV -Pn 10.0.1.5",
                                  server_side=True)
        self.assertIsNone(res.blocked_reason)
        self.assertEqual(len(c2.exec_calls), 1)

    async def test_an_address_after_a_comma_in_a_url_is_checked(self):
        r, c2 = _router()
        res = await r.run_command("curl http://10.0.1.5/x,10.9.9.9",
                                  server_side=True)
        self.assertIn("10.9.9.9", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_a_nested_url_is_checked(self):
        r, c2 = _router()
        res = await r.run_command(
            "curl http://10.0.1.5/go?next=http://10.9.9.9/", server_side=True)
        self.assertIn("10.9.9.9", res.blocked_reason)
        self.assertTrue(c2.nothing_ran())

    async def test_an_ordinary_url_still_runs(self):
        r, c2 = _router()
        res = await r.run_command("curl http://10.0.1.5/index.html?a=b",
                                  server_side=True)
        self.assertIsNone(res.blocked_reason)
        self.assertEqual(len(c2.exec_calls), 1)

    async def test_normalisation_does_not_change_what_is_sent(self):
        r, c2 = _router()
        await r.run_command("nmap -p22 10.0.1.5 --script-args a=b",
                            server_side=True)
        self.assertEqual(c2.exec_calls[-1]["argv"][-3:],
                         ["10.0.1.5", "--script-args", "a=b"])


# ── Detection ──


class TestDetection(IsolatedAsyncioTestCase):
    async def test_reset_in_output_is_recorded_as_detection(self):
        r, c2 = _router(beacon_output="connection reset by peer")
        await r.run_command("netscan 10.0.1.0/24", beacon_id="raccoon-fox")
        self.assertEqual(r.gate.detection_count, 1)

    async def test_clean_output_records_nothing(self):
        r, c2 = _router(beacon_output="445/tcp open microsoft-ds")
        await r.run_command("netscan 10.0.1.0/24", beacon_id="raccoon-fox")
        self.assertEqual(r.gate.detection_count, 0)

    async def test_budget_exhaustion_aborts_the_campaign(self):
        r, c2 = _router(beacon_output="connection reset by peer",
                        detection_budget=1)
        with self.assertRaises(router.RouterAborted):
            await r.run_command("netscan 10.0.1.0/24", beacon_id="raccoon-fox")

    async def test_a_detection_under_budget_does_not_abort(self):
        r, c2 = _router(beacon_output="connection reset by peer",
                        detection_budget=2)
        res = await r.run_command("netscan 10.0.1.0/24", beacon_id="raccoon-fox")
        self.assertTrue(res.success)

    async def test_the_signal_is_found_before_truncation(self):
        r, _ = _router(
            beacon_output="connection reset by peer" + "X" * 9000,
            truncate_chars=200)
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertTrue(res.truncated)
        self.assertEqual(r.gate.detection_count, 1)

    async def test_a_vanished_host_counts_if_it_answered_before(self):
        r, c2 = _router(beacon_output="No route to host")
        _log(r, "10.0.1.5", {"ports": [445]})
        await r.run_command("ping -c1 10.0.1.5", server_side=True)
        self.assertEqual(r.gate.detection_count, 1)

    async def test_a_host_that_never_answered_is_a_bad_target_not_a_defence(self):
        r, c2 = _router(beacon_output="No route to host")
        await r.run_command("ping -c1 10.0.1.5", server_side=True)
        self.assertEqual(r.gate.detection_count, 0)

    async def test_a_name_counts_through_the_address_that_answered(self):
        # The finding that ties the name to an address says where the name
        # points, not that anything answered there.
        r, c2 = _router(beacon_output="No route to host")
        _log(r, "dc01.corp.local", {"ip": "10.0.1.5"})
        await r.run_command("ping -c1 dc01.corp.local", server_side=True)
        self.assertEqual(r.gate.detection_count, 0)
        _log(r, "10.0.1.5", {"ports": [445]})
        await r.run_command("ping -c1 dc01.corp.local", server_side=True)
        self.assertEqual(r.gate.detection_count, 1)

    async def test_a_blocked_command_scans_nothing(self):
        r, c2 = _router(beacon_output="connection reset by peer")
        await r.run_command("kill", beacon_id="raccoon-fox")
        self.assertEqual(r.gate.detection_count, 0)


# ── Failure mapping ──


class TestBeaconGoesOffline(IsolatedAsyncioTestCase):
    """Review Focus 3: no executor hanging on a dead beacon."""

    async def test_dead_beacon_returns_a_failed_result_not_a_hang(self):
        r, c2 = _router(beacon_dies=True)
        res = await r.run_command("netscan 10.0.1.0/24", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertIn("offline", res.output.lower())
        self.assertEqual(c2.liveness, [False])

    async def test_c2_unavailable_is_reported_as_a_value(self):
        r, c2 = _router(c2_down=True)
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertIn("c2", res.output.lower())
        self.assertIsNone(res.blocked_reason)


class TestExecutors(IsolatedAsyncioTestCase):
    async def test_beacon_offline_text(self):
        c2 = FakeC2(dies=True)
        res = await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=5)
        self.assertEqual((res.success, res.output), (False, "[beacon offline]"))

    async def test_beacon_liveness_uses_the_agent_record(self):
        c2 = FakeC2()
        res = await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=5)
        self.assertTrue(res.success)

    async def test_beacon_unknown_to_the_c2_is_not_alive(self):
        c2 = FakeC2(dies=True)

        async def missing(agent_id):
            return None
        c2.get_agent = missing
        res = await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=5)
        self.assertEqual(res.output, "[beacon offline]")

    async def test_beacon_c2_unavailable_text(self):
        res = await beacon.run_on_beacon(FakeC2(down=True), "raccoon-fox",
                                         "whoami", timeout=5)
        self.assertFalse(res.success)
        self.assertTrue(res.output.startswith("[c2 unavailable: "))

    async def test_beacon_unauthorized_is_a_value(self):
        res = await beacon.run_on_beacon(FakeC2(unauthorized=True),
                                         "raccoon-fox", "whoami", timeout=5)
        self.assertFalse(res.success)
        self.assertIn("token", res.output)

    async def test_beacon_unexpected_error_is_a_value_naming_the_class(self):
        res = await beacon.run_on_beacon(FakeC2(boom=True), "raccoon-fox",
                                         "whoami", timeout=5)
        self.assertFalse(res.success)
        self.assertIn("RuntimeError", res.output)
        self.assertNotIn("unexpected", res.output)

    async def test_beacon_waits_longer_than_the_task_timeout(self):
        c2 = FakeC2()
        await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=100)
        self.assertEqual(c2.queued[-1]["timeout"], 100)
        self.assertGreater(c2.awaits[-1]["timeout"], 100)

    async def test_beacon_default_timeout(self):
        c2 = FakeC2()
        await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=None)
        self.assertEqual(c2.queued[-1]["timeout"], 300)

    async def test_nonsense_timeouts_fall_back_to_the_default(self):
        for bad in (0, -5, True, float("nan"), "60", float("inf")):
            c2 = FakeC2()
            await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=bad)
            self.assertEqual(c2.queued[-1]["timeout"], 300, repr(bad))

    async def test_nonzero_exit_is_not_an_exception(self):
        r, _ = _router(beacon_exit=1, beacon_output="permission denied")
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertEqual(res.exit_code, 1)

    async def test_failure_without_an_exit_code_reports_minus_one(self):
        c2 = FakeC2(exit_code=1)
        c2._payload = lambda **kw: {"success": False, "status": "error",
                                    "output": "x"}
        res = await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=5)
        self.assertEqual(res.exit_code, -1)

    async def test_success_reports_exit_zero(self):
        res = await beacon.run_on_beacon(FakeC2(), "raccoon-fox", "whoami",
                                         timeout=5)
        self.assertEqual(res.exit_code, 0)

    async def test_non_string_output_is_made_a_string(self):
        c2 = FakeC2()
        c2._payload = lambda **kw: {"success": True, "output": None}
        res = await beacon.run_on_beacon(c2, "raccoon-fox", "whoami", timeout=5)
        self.assertEqual(res.output, "")

    # ── server executor ──

    async def test_server_splits_the_command_with_shlex(self):
        c2 = FakeC2()
        await server_tool.run_on_server(
            c2, ["nmap", "-sV", "10.0.1.5"], tool="nmap", timeout=None)
        self.assertEqual(c2.exec_calls[-1]["argv"], ["nmap", "-sV", "10.0.1.5"])
        self.assertEqual(c2.exec_calls[-1]["origin"], "agent")

    async def test_server_timeout_resolves_from_the_basename(self):
        cases = [
            (["nmap", "-sV"], 900),
            (["sudo", "nmap", "-sV"], 900),
            (["/usr/bin/nmap", "-sV"], 900),
            (["sudo", "-u", "root", "/usr/sbin/tcpdump", "-i", "eth0"], 30),
            (["doas", "aircrack-ng", "x.cap"], 1800),
            (["sudo", "-n", "aircrack-ng", "x.cap"], 1800),
            (["whois", "example.com"], 60),
            (["sudo"], 60),
        ]
        for argv, expected in cases:
            c2 = FakeC2()
            await server_tool.run_on_server(c2, argv, tool="t", timeout=None)
            self.assertEqual(c2.exec_calls[-1]["timeout"], expected, argv)

    async def test_an_explicit_timeout_wins_over_the_tool_default(self):
        c2 = FakeC2()
        await server_tool.run_on_server(c2, ["nmap", "x"], tool="nmap",
                                        timeout=120)
        self.assertEqual(c2.exec_calls[-1]["timeout"], 120)

    async def test_server_waits_longer_than_the_tool_timeout(self):
        # The C2 reports its own "[timeout after Ns, partial output]"; a
        # client that gave up at exactly N would throw that output away.
        c2 = FakeC2()
        await server_tool.run_on_server(c2, ["nmap", "x"], tool="nmap",
                                        timeout=100)
        self.assertGreater(c2.awaits[-1]["timeout"], 100)

    async def test_server_flags_the_c2s_own_truncation(self):
        c2 = FakeC2(server_truncated=True)
        res = await server_tool.run_on_server(c2, ["nmap", "x"], tool="nmap",
                                              timeout=None)
        self.assertTrue(res.truncated)

    async def test_server_failures_are_values(self):
        for kwargs, text in ((dict(down=True), "[c2 unavailable: "),
                             (dict(unauthorized=True), "token"),
                             (dict(boom=True), "RuntimeError")):
            res = await server_tool.run_on_server(
                FakeC2(**kwargs), ["nmap", "x"], tool="nmap", timeout=None)
            self.assertFalse(res.success)
            self.assertIn(text, res.output)

    async def test_an_empty_argv_is_a_value(self):
        res = await server_tool.run_on_server(FakeC2(), [], tool="x",
                                              timeout=None)
        self.assertFalse(res.success)

    async def test_the_router_splits_a_quoted_argument_as_one_word(self):
        r, c2 = _router()
        await r.run_command("nmap --script-args 'a=b c' 10.0.1.5",
                            server_side=True)
        self.assertIn("a=b c", c2.exec_calls[-1]["argv"])


# ── Output handling ──


class TestOutputHandling(IsolatedAsyncioTestCase):
    async def test_long_output_is_truncated_with_flag(self):
        r, _ = _router(beacon_output="X" * 9000, truncate_chars=4000)
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertTrue(res.truncated)
        self.assertLess(len(res.output), 4200)

    async def test_short_output_is_untouched(self):
        r, _ = _router(beacon_output="short")
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertFalse(res.truncated)
        self.assertEqual(res.output, "short")

    async def test_the_c2s_truncation_flag_survives_a_short_output(self):
        r, c2 = _router()
        c2.server_truncated = True
        res = await r.run_command("nmap 10.0.1.5", server_side=True)
        self.assertTrue(res.truncated)

    async def test_nonzero_exit_is_not_an_exception(self):
        r, _ = _router(beacon_exit=1, beacon_output="permission denied")
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertFalse(res.success)
        self.assertEqual(res.exit_code, 1)
        self.assertIsNone(res.blocked_reason)



class TestARewrittenCommandIsReportedBack(unittest.IsolatedAsyncioTestCase):
    """If the limiter changes the command, the model has to be told.

    The scan limiter narrows an all-ports request to --top-ports, and it
    already silently added -T2 --max-rate 50. Leaving that unsaid means the
    model believes it scanned 65535 ports when it scanned a thousand, and
    reports as much under FINDINGS. A rewrite the caller cannot see is worse
    than a refusal it can.
    """

    async def test_a_narrowed_scan_reports_what_ran(self):
        r, _ = _router()
        result = await r.run_command("nmap -sV -p- 10.0.1.5",
                                     beacon_id="raccoon-fox")
        self.assertIsNotNone(result.effective_command)
        self.assertIn("--top-ports", result.effective_command)

    async def test_the_rate_flags_are_part_of_what_ran(self):
        r, _ = _router()
        result = await r.run_command("nmap -sV 10.0.1.5",
                                     beacon_id="raccoon-fox")
        self.assertIn("--max-rate 50", result.effective_command)

    async def test_an_untouched_command_claims_no_rewrite(self):
        r, _ = _router()
        result = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertIsNone(result.effective_command)



class TestATargetIsRequiredUnlessSomethingElseAnswers(IsolatedAsyncioTestCase):
    """Three answers to "must this name a target", composed here.

    A known network tool always must. A known host-local program never
    must. A program nobody listed must as well -- otherwise
    `wget -i /tmp/urls.txt` reaches the network with no scope verdict,
    which is what keying the rule on a list of tools to *catch* cost.

    The exception is a command the classifier already has an answer for.
    The scope runs before the tier decision on purpose, so a refusal here
    hides the classification: measured while writing this, thirteen of
    twenty classified actions came back "name a target" instead of their
    own reason, and every tier-2 action among them was taken out of the
    operator's hands. A known network tool stays required even when
    classified, so `nxc smb /tmp/hosts` is refused for hiding its targets
    rather than reaching the gate and then running.
    """

    HIDDEN = ("wget -i /tmp/urls.txt", "curl -K /tmp/urls",
              "nxc smb /tmp/hosts",
              "rsync -a --files-from=/tmp/hosts /data dest:/tmp",
              "custom-sweeper --targets /tmp/hosts")

    # Every command the live campaigns issued, by category.
    LOCAL = ("ip addr show", "ip route show", "ip neigh show", "ifconfig -a",
             "netstat -rn", "netstat -an", "route -n get default", "arp -an",
             "lsof -i -n -P", "ss -tlnp", "cat /etc/resolv.conf",
             "cat /etc/hosts", "hostname -f", "uname -srm", "whoami", "id",
             "pwd", "ls /usr/bin/python3", "which cve-search", "df -h /",
             "shell ip addr show", "shell netstat -rn",
             "scutil --get ComputerName")

    # One per classified action that names no host. None may be answered
    # with "name a target": tier 1 must give its own reason, tier 2 must
    # reach the gate.
    CLASSIFIED = ("useradd tester", "crontab -e", "wevtutil cl Security",
                  "vssadmin delete shadows /all",
                  "procdump -ma lsass.exe out.dmp", "airmon-ng start wlan0",
                  "aireplay-ng --deauth 10 -a AA wlan0mon",
                  "responder -I eth0", "dd if=/dev/zero of=/dev/sda",
                  "iptables -F", "shutdown -h now",
                  "truncate -s 0 /var/log/auth.log",
                  "ip link set eth0 down", "launchctl load -w x.plist")

    async def test_a_hidden_target_is_refused_by_the_scope(self):
        r, c2 = _router()
        for command in self.HIDDEN:
            res = await r.run_command(command, beacon_id="raccoon-fox")
            self.assertIsNotNone(res.blocked_reason, command)
            self.assertIn("target", res.blocked_reason.lower(), command)

    async def test_a_host_local_command_is_not_asked_for_a_target(self):
        r, c2 = _router()
        for command in self.LOCAL:
            res = await r.run_command(command, beacon_id="raccoon-fox")
            if res.blocked_reason:
                self.assertNotIn("names no target",
                                 res.blocked_reason.lower(), command)

    async def test_no_classified_action_is_answered_with_name_a_target(self):
        # The regression this class was written for. A scope refusal here
        # replaces the hard-block list's own reasons and removes the
        # operator's decision.
        r, c2 = _router(gate_allows=False)
        for command in self.CLASSIFIED:
            res = await r.run_command(command, beacon_id="raccoon-fox")
            self.assertIsNotNone(res.blocked_reason, command)
            self.assertNotIn("names no target",
                             res.blocked_reason.lower(), command)

    async def test_a_network_tool_stays_required_even_when_classified(self):
        # nxc smb /tmp/hosts classifies tier 2. It must not reach the gate.
        r, c2 = _router()
        res = await r.run_command("nxc smb /tmp/hosts",
                                  beacon_id="raccoon-fox")
        self.assertIn("target", (res.blocked_reason or "").lower())
        self.assertEqual(_approvals(r), 0)



class TestYoloChangesTheRateAndNothingElse(IsolatedAsyncioTestCase):
    """The comment on _limit_scan_rate promised a test; there was none here.

    Invariant 3 was covered at the config layer and at the orchestrator
    layer, and it holds here by construction because the rewrite is
    computed after the classification and the gate. "By construction" is
    the kind of claim that stops being true quietly, and the comment said
    "a test pins that", so now one does.
    """

    async def test_the_rate_limit_is_the_only_thing_yolo_lifts(self):
        loud, c2_loud = _router(limit_scan_rate=False)
        res = await loud.run_command("nmap -sV -p- 10.0.1.5", server_side=True)
        self.assertTrue(res.success)
        argv = c2_loud.exec_calls[-1]["argv"]
        self.assertIn("-p-", argv)
        self.assertNotIn("--max-rate", argv)

    async def test_a_tier_one_action_is_refused_with_the_rate_limit_off(self):
        loud, c2_loud = _router(limit_scan_rate=False)
        res = await loud.run_command("shutdown -h now", beacon_id="raccoon-fox")
        self.assertIsNotNone(res.blocked_reason)
        self.assertTrue(c2_loud.nothing_ran())

    async def test_the_gate_still_answers_with_the_rate_limit_off(self):
        loud, c2_loud = _router(limit_scan_rate=False, gate_allows=False)
        res = await loud.run_command("lsassy -u a -p b 10.0.1.5",
                                     server_side=True)
        self.assertIsNotNone(res.blocked_reason)
        self.assertEqual(_approvals(loud), 1)
        self.assertTrue(c2_loud.nothing_ran())

    async def test_the_scope_still_refuses_with_the_rate_limit_off(self):
        loud, c2_loud = _router(limit_scan_rate=False)
        res = await loud.run_command("nmap 10.9.9.9", server_side=True)
        self.assertIsNotNone(res.blocked_reason)
        self.assertTrue(c2_loud.nothing_ran())


class TestTheWrapperTablesDoNotDriftWhereTheyOverlap(unittest.TestCase):
    """safety and scope each keep a wrapper table; the overlap must agree.

    The review called these "one concept implemented twice". They are not:
    safety._WRAPPER_VALUE_FLAGS is about *wrappers* -- timeout, env, sudo,
    the programs that precede another one -- while scope._PROGRAM_FLAGS is
    about *programs whose flags carry a value*, nmap -p and ping -c. They
    overlap on the handful of names that are both, and that overlap had
    drifted: safety's `env` listed -c/--chdir where GNU env's flag is -C,
    and scope's listed -C without -s/--split-string.

    So this pins the overlap rather than demanding the tables be equal,
    which they should not be. Same precedent as _WHOLE_FLAGS, which is
    already pinned against scope._TARGET_FLAG_PREFIXES.
    """

    def test_the_names_in_both_tables_carry_the_same_value_flags(self):
        shared = set(safety._WRAPPER_VALUE_FLAGS) & set(scope._PROGRAM_FLAGS)
        self.assertTrue(shared, "the two tables no longer overlap at all; "
                                "if that is deliberate, delete this test")
        for name in sorted(shared):
            self.assertEqual(
                sorted(safety._WRAPPER_VALUE_FLAGS[name]),
                sorted(scope._PROGRAM_FLAGS[name]),
                "%s: the two tables disagree about its value flags" % name)

    def test_the_privilege_wrappers_agree(self):
        # The same literal was written twice, and pkexec was in one of
        # them only -- which was Critical 1.
        for name in ("sudo", "doas", "runas", "pkexec"):
            self.assertIn(name, safety._WRAPPER_VALUE_FLAGS, name)
            self.assertIn("-u", safety._WRAPPER_VALUE_FLAGS[name], name)


# ── Preview: the same screening, without the execution ──

# One command per outcome the screen can reach, so the agreement test
# below covers every branch rather than the happy one. Kept beside the
# tests instead of inside them because two classes read it.
_PREVIEW_CASES = (
    ("free",            "whoami",                     {"beacon_id": "raccoon-fox"}),
    ("knock",           "lsassy -u a -p b 10.0.1.5",  {"server_side": True}),
    ("hard",            "kill",                       {"beacon_id": "raccoon-fox"}),
    ("out of scope",    "nmap -sV 172.16.0.5",        {"server_side": True}),
    ("metachars",       "shell whoami; id",           {"beacon_id": "raccoon-fox"}),
    ("unknown beacon",  "whoami",                     {"beacon_id": "raccoon-ghost"}),
    ("no route",        "whoami",                     {}),
    ("both routes",     "whoami",                     {"beacon_id": "raccoon-fox",
                                                       "server_side": True}),
)


class TestThePreviewAgreesWithTheLiveRun(IsolatedAsyncioTestCase):
    """The property that makes a preview worth having.

    A preview that answers differently from the run it previews is worse
    than none: it teaches the operator to distrust it, and the first time
    it is wrong is the time it mattered. The guard is that both endings
    go through the same `_screen`, and this holds them to it -- a branch
    added to one and not the other turns this red.
    """

    async def test_a_refusal_is_the_same_refusal_either_way(self):
        for label, command, kwargs in _PREVIEW_CASES:
            with self.subTest(case=label):
                # A fresh router per case: the live run spends gate
                # decisions and detection budget, which would otherwise
                # leak into the next case.
                rp, _ = _router()
                rl, _ = _router()
                pre = await rp.preview_command(command, **kwargs)
                live = await rl.run_command(command, **kwargs)
                self.assertEqual(bool(pre.blocked_reason),
                                 bool(live.blocked_reason),
                                 "%s: one refused and the other did not"
                                 % label)
                if live.blocked_reason:
                    self.assertEqual(pre.blocked_reason, live.blocked_reason,
                                     "%s: the reasons differ" % label)

    async def test_the_same_holds_when_the_gate_refuses(self):
        # The first version of this class ran every case against the
        # default router, where the EV threshold is -1e9 and the gate
        # allows everything -- so the one branch the preview got wrong
        # was the one branch no case reached. A gate refusal read as
        # `allowed: false` with no reason beside it, while the live run
        # said "refused by the approval gate: ...".
        for label, command, kwargs in _PREVIEW_CASES:
            with self.subTest(case=label):
                rp, _ = _router(gate_allows=False)
                rl, _ = _router(gate_allows=False)
                pre = await rp.preview_command(command, **kwargs)
                live = await rl.run_command(command, **kwargs)
                self.assertEqual(bool(pre.blocked_reason),
                                 bool(live.blocked_reason), label)
                if live.blocked_reason:
                    self.assertEqual(pre.blocked_reason, live.blocked_reason,
                                     "%s: the reasons differ" % label)

    async def test_a_refused_knock_explains_itself_the_same_way(self):
        # Not only the same verdict: the same sentence. The gate's EV
        # reason names the p_detect and the detection count, and the
        # preview's first version said only "is under threshold".
        rp, _ = _router(gate_allows=False)
        rl, _ = _router(gate_allows=False)
        pre = await rp.preview_command("lsassy -u a -p b 10.0.1.5",
                                       server_side=True)
        live = await rl.run_command("lsassy -u a -p b 10.0.1.5",
                                    server_side=True)
        self.assertEqual(pre.blocked_reason, live.blocked_reason)
        self.assertIn("p_detect", pre.blocked_reason)

    async def test_the_path_it_reports_is_the_path_that_would_run(self):
        for label, command, kwargs in _PREVIEW_CASES:
            with self.subTest(case=label):
                rp, _ = _router()
                rl, _ = _router()
                pre = await rp.preview_command(command, **kwargs)
                live = await rl.run_command(command, **kwargs)
                self.assertEqual(pre.path, live.path, label)

    async def test_the_rewrite_it_reports_is_the_rewrite_that_would_run(self):
        rp, _ = _router()
        rl, c2 = _router()
        pre = await rp.preview_command("nmap -T5 -sV 10.0.1.5",
                                       server_side=True)
        await rl.run_command("nmap -T5 -sV 10.0.1.5", server_side=True)
        self.assertEqual(pre.effective_command,
                         " ".join(c2.exec_calls[-1]["argv"]))


class TestThePreviewTouchesNothing(IsolatedAsyncioTestCase):
    """The fake C2 saw nothing -- the assertion this file leans on most.

    A preview that also ran the command would pass every other check in
    this class, which is why each of these asserts on `nothing_ran()` or
    on the approvals table rather than on the returned object.
    """

    async def test_the_fake_c2_saw_nothing(self):
        for label, command, kwargs in _PREVIEW_CASES:
            with self.subTest(case=label):
                r, c2 = _router()
                await r.preview_command(command, **kwargs)
                self.assertTrue(c2.nothing_ran(), label)

    async def test_no_approval_row_is_written_for_a_knock(self):
        r, _ = _router()
        await r.preview_command("lsassy -u a -p b 10.0.1.5", server_side=True)
        self.assertEqual(_approvals(r), 0)

    async def test_no_approval_row_is_written_for_a_tier_one_either(self):
        # request() writes an already-decided row here; preview must not.
        r, _ = _router()
        res = await r.preview_command("kill", beacon_id="raccoon-fox")
        self.assertIsNotNone(res.blocked_reason)
        self.assertEqual(_approvals(r), 0)

    async def test_a_supervised_preview_does_not_wait_for_an_operator(self):
        # run_command would block here until the approval times out.
        r, c2 = _router(mode="supervised")
        res = await asyncio.wait_for(
            r.preview_command("lsassy -u a -p b 10.0.1.5", server_side=True),
            timeout=1.0)
        self.assertTrue(res.gate.would_ask)
        self.assertIsNone(res.allowed)
        self.assertEqual(_approvals(r), 0)
        self.assertTrue(c2.nothing_ran())

    async def test_an_auto_pause_preview_does_not_raise(self):
        r, _ = _router(mode="auto", unattended="pause")
        res = await r.preview_command("lsassy -u a -p b 10.0.1.5",
                                      server_side=True)
        self.assertIsNone(res.allowed)
        self.assertEqual(_approvals(r), 0)

    async def test_previewing_spends_no_detection_budget(self):
        r, _ = _router(beacon_output="connection reset by peer")
        for _ in range(10):
            await r.preview_command("whoami", beacon_id="raccoon-fox")
        self.assertEqual(r.gate.detection_count, 0)


class TestEveryRefusalCarriesACode(IsolatedAsyncioTestCase):
    """A refusal says why in prose and in one closed-vocabulary word.

    The prose is for the model, which reads it and corrects itself. The
    code is for the operator and for a query: "how often did scope refuse,
    against the gate, against metacharacters" is a count, and prose cannot
    be counted. `PROOF_BASES` and `TRIAGE_STATUSES` already prove the
    shape in this repository -- a closed tuple, no free text.

    Both directions are asserted, because either alone rots. A site
    without a code reports nothing; a code no site produces is a word
    nobody can reach, and the vocabulary drifts away from the code the
    way a comment drifts away from the code it describes.
    """

    async def test_every_refusal_reports_a_code_from_the_vocabulary(self):
        for label, command, kwargs in _REFUSAL_CASES:
            with self.subTest(case=label):
                r, _ = _router(**_REFUSAL_ROUTER.get(label, {}))
                res = await r.run_command(command, **kwargs)
                self.assertIsNotNone(res.blocked_reason, label)
                self.assertIn(res.refusal_code, executor.REFUSAL_CODES, label)

    async def test_the_code_is_the_one_the_case_names(self):
        for label, command, kwargs in _REFUSAL_CASES:
            with self.subTest(case=label):
                r, _ = _router(**_REFUSAL_ROUTER.get(label, {}))
                res = await r.run_command(command, **kwargs)
                self.assertEqual(res.refusal_code, label, label)

    async def test_every_code_in_the_vocabulary_is_reachable(self):
        reached = set()
        for label, command, kwargs in _REFUSAL_CASES:
            r, _ = _router(**_REFUSAL_ROUTER.get(label, {}))
            res = await r.run_command(command, **kwargs)
            reached.add(res.refusal_code)
        reached.update(_CODE_BY_PATCH)
        reached.update(_CODE_UNREACHABLE)
        self.assertEqual(set(executor.REFUSAL_CODES) - reached, set(),
                         "a code no case can reach is a word nobody produces")

    async def test_an_unrecognised_tier_carries_its_code(self):
        r, _ = _router()
        bogus = safety.Classification(
            tier=99, action_key="x", action_class="recon", points=0,
            p_success=0.5, p_detect=0.0, phase=1, reason="")
        with unittest.mock.patch.object(safety, "classify", return_value=bogus):
            res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertEqual(res.refusal_code, "unrecognised-tier")

    async def test_a_crashing_check_carries_the_check_failed_code(self):
        r, _ = _router()
        with unittest.mock.patch.object(
                safety, "classify", side_effect=RuntimeError("boom")):
            res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertEqual(res.refusal_code, "check-failed")

    async def test_a_command_that_runs_carries_no_code(self):
        r, _ = _router()
        res = await r.run_command("whoami", beacon_id="raccoon-fox")
        self.assertIsNone(res.blocked_reason)
        self.assertIsNone(res.refusal_code)

    async def test_the_preview_reports_the_same_code_as_the_run(self):
        # The property 4.1 already holds for the reason, now for the code.
        for label, command, kwargs in _REFUSAL_CASES:
            with self.subTest(case=label):
                kw = _REFUSAL_ROUTER.get(label, {})
                rp, _ = _router(**kw)
                rl, _ = _router(**kw)
                pre = await rp.preview_command(command, **kwargs)
                live = await rl.run_command(command, **kwargs)
                self.assertEqual(pre.refusal_code, live.refusal_code, label)


class TestTheStepSixGuardsAreCoveredEarlier(IsolatedAsyncioTestCase):
    """Why `unsplittable` and `empty-command` cannot happen.

    Both guard step 6 and both are covered earlier, so neither can be
    reached by any command. Asserting the covers is better than deleting
    the guards: each costs nothing, and each is the only thing standing
    there the day its cover moves. These go red on that day, which is when
    somebody should look.
    """

    async def test_a_command_that_splits_to_nothing_is_refused_by_scope(self):
        # Covers "empty-command": no argv means no target, and a
        # network-reaching command with no target does not pass step 2.
        for command in ("", "   ", '""', "''"):
            with self.subTest(command=command):
                r, c2 = _router()
                res = await r.run_command(command, server_side=True)
                self.assertEqual(res.refusal_code, "out-of-scope", command)
                self.assertTrue(c2.nothing_ran())

    def test_anything_shlex_rejects_the_scope_view_rejects_first(self):
        for command in ('whoami "unbalanced', "whoami 'x", 'a "b c',
                        'x "y \'z', "ls 'a\"b"):
            with self.subTest(command=command):
                try:
                    shlex.split(command)
                except ValueError:
                    self.assertIsNone(
                        router._scope_view(command),
                        "shlex rejects %r but the scope view accepts it, so "
                        "the step-6 split guard is now reachable" % command)
                else:
                    self.skipTest("shlex accepts %r" % command)


class TestTwoPreviewsAtOnce(IsolatedAsyncioTestCase):
    """One Router, several previews in flight, each reporting its own.

    **This does not prove the per-call `_ScreenNotes` is necessary, and it
    cannot.** In preview mode `_screen` has no `await` between writing the
    notes and reading them, so two previews never interleave: moving the
    notes onto the router passes this class unchanged, which was checked
    by doing it. The race is latent, not actual.

    What this does hold is the shape -- that a free command reports no
    gate and a knock reports one, under concurrency rather than one at a
    time -- so it is a regression test for the reporting, not a proof
    about the storage. Said plainly because a test that cannot fail pins
    nothing, and claiming otherwise in a docstring is worse than having no
    test at all.
    """

    async def test_each_preview_reports_its_own_command(self):
        r, c2 = _router()
        free, knock, hard = await asyncio.gather(
            r.preview_command("whoami", beacon_id="raccoon-fox"),
            r.preview_command("lsassy -u a -p b 10.0.1.5", server_side=True),
            r.preview_command("kill", beacon_id="raccoon-fox"))
        self.assertEqual(free.tier, safety.TIER_FREE)
        self.assertEqual(knock.tier, safety.TIER_KNOCK)
        self.assertEqual(knock.action_key, "lsass_dump")
        self.assertIsNotNone(hard.blocked_reason)
        # The free one never reached the gate; the knock one did. Crossed
        # notes would give the free command the knock's numbers.
        self.assertIsNone(free.gate)
        self.assertIsNotNone(knock.gate)
        self.assertTrue(c2.nothing_ran())

    async def test_many_at_once_keep_their_own_tier(self):
        r, _ = _router()
        results = await asyncio.gather(*[
            r.preview_command(cmd, **kw)
            for _ in range(8)
            for cmd, kw in (("whoami", {"beacon_id": "raccoon-fox"}),
                            ("lsassy -u a -p b 10.0.1.5",
                             {"server_side": True}))])
        for i, res in enumerate(results):
            expected = safety.TIER_FREE if i % 2 == 0 else safety.TIER_KNOCK
            self.assertEqual(res.tier, expected, i)


class TestThePreviewReportsWhatItChecked(IsolatedAsyncioTestCase):
    async def test_an_out_of_scope_target_reports_the_scope_reason(self):
        r, _ = _router()
        res = await r.preview_command("nmap -sV 172.16.0.5", server_side=True)
        self.assertIsNotNone(res.blocked_reason)
        # Refused before the gate was priced, so there is nothing to show.
        self.assertIsNone(res.gate)

    async def test_an_unknown_beacon_reports_the_route_not_an_ev(self):
        r, _ = _router()
        res = await r.preview_command("lsassy -u a -p b 10.0.1.5",
                                      beacon_id="raccoon-ghost")
        self.assertIsNotNone(res.blocked_reason)
        self.assertIsNone(res.gate)

    async def test_metachars_are_refused_before_anything_else(self):
        r, _ = _router()
        res = await r.preview_command("shell whoami; id",
                                      beacon_id="raccoon-fox")
        self.assertIn("shell syntax", res.blocked_reason)
        self.assertIsNone(res.tier)

    async def test_a_free_command_reports_its_tier_and_allows(self):
        r, _ = _router()
        res = await r.preview_command("whoami", beacon_id="raccoon-fox")
        self.assertIsNone(res.blocked_reason)
        self.assertTrue(res.allowed)
        self.assertEqual(res.tier, safety.TIER_FREE)

    async def test_a_knock_reports_the_ev_the_gate_would_use(self):
        r, _ = _router()
        res = await r.preview_command("lsassy -u a -p b 10.0.1.5",
                                      server_side=True)
        self.assertEqual(res.tier, safety.TIER_KNOCK)
        self.assertIsNotNone(res.gate)
        self.assertIn("ev", res.gate.numbers)
        self.assertEqual(res.action_key, "lsass_dump")

    async def test_a_check_that_crashes_previews_as_a_refusal(self):
        # The same property run_command has: a crashing check has not
        # approved anything, and a preview must not raise at the caller.
        r, _ = _router()
        with unittest.mock.patch.object(
                safety, "classify", side_effect=RuntimeError("boom")):
            res = await r.preview_command("whoami", beacon_id="raccoon-fox")
        self.assertIn("a safety check failed", res.blocked_reason)


if __name__ == "__main__":
    unittest.main()
