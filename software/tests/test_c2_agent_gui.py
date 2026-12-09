#!/usr/bin/env python3
"""
Operator GUI for the agent layer: static assets and the degradation contract.

There is no JS test infrastructure in this repo, so only what Python can see
is checked here: that the files are served, that the index references them,
and that agent.js keeps the property the whole design rests on -- a missing or
broken agent layer costs the operator one button and nothing else. Behaviour
in the browser is checked by hand against a running C2.
"""

import os
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from software.agent import config, prompts
from software.c2.server import ServerCrypto, create_app, agents
from software.tests.test_c2_server import (
    KEY,
    TEST_TOKEN,
    ServerTestBase as _Harness,
    _reset_server_state,
)

_C2_DIR = Path(__file__).resolve().parent.parent / "c2"
AGENT_JS = _C2_DIR / "static" / "agent.js"
AGENT_CSS = _C2_DIR / "static" / "agent.css"
SERVER_PY = _C2_DIR / "server.py"

_AUTH = {"Authorization": f"Bearer {TEST_TOKEN}"}


class ServerTestBase(_Harness):
    """The shared harness without the live Flask thread on a fixed port."""

    @classmethod
    def setUpClass(cls):
        _reset_server_state()
        cls.crypto = ServerCrypto(KEY)
        cls.data_dir = Path(tempfile.mkdtemp())
        cls.app = create_app(cls.crypto, TEST_TOKEN, cls.data_dir)
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    def setUp(self):
        _reset_server_state()
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("AGENT_URL", None)
        os.environ.pop("RACCOON_AGENT_TOKEN", None)


# The page, and one function out of it by name. The same two helpers
# `test_listener_console` uses, kept local because this file predates
# them and imports nothing from there.
_AGENT_PAGE = None


def _page():
    global _AGENT_PAGE
    if _AGENT_PAGE is None:
        from software.c2 import server as server_mod

        _AGENT_PAGE = server_mod._OPERATOR_HTML
    return _AGENT_PAGE


def _script():
    page = _page()
    at = page.index("\n<script>\n") + len("\n<script>\n")
    return page[at:page.index("</script>", at)]


def _function(name):
    found = re.search(r"\n(?:async )?function %s\(.*?\n\}\n" % name,
                      _script(), re.S)
    if found is None:
        raise AssertionError("the page has no function %s" % name)
    return found.group(0)


class TestTheProfileChipIsAControl(unittest.TestCase):
    """The chip says whether a profile is on; both states open the dialog.

    The chip with a profile already did. The one *without* carried
    neither a cursor nor a handler, so the state in which an operator
    most wants the dialog -- there is no profile and they are about to
    push one -- was the state where clicking did nothing. Reported from a
    live server on 2026-12-03.
    """

    def test_both_states_open_the_beacon_config(self):
        chip = _function("agentProfileTag")

        self.assertEqual(chip.count('onclick="showBeaconConfig()"'), 2,
                         "one of the two chip states is not a control")
        self.assertEqual(chip.count("cursor:pointer"), 2,
                         "a chip that opens a dialog does not say so")

    def test_the_chip_draws_no_value_from_the_profile(self):
        # `c2_profile` reaches the agent record from the beacon's own
        # payload, so every field in it is written by the far end. The
        # chip reads `active` as a boolean and prints nothing out of it;
        # that is what keeps it out of reach of an injected string.
        chip = _function("agentProfileTag")

        self.assertIn(".active", chip)
        self.assertNotIn("esc(info.c2_profile", chip,
                         "the chip prints a value from the profile; it "
                         "needs none, and the profile comes from the "
                         "implant")
        for printed in ("c2_profile.name", "c2_profile.config",
                        "c2_profile.source"):
            with self.subTest(field=printed):
                self.assertNotIn(printed, chip)

    def test_the_header_draws_the_chip_through_the_one_builder(self):
        view = _function("renderAgentView")

        self.assertIn("agentProfileTag(info)", view)
        self.assertNotIn("No C2 Profile", view,
                         "the header spells the chip itself as well, so "
                         "the two can disagree")
        # The id is the builder's, spelled once in the page: the header
        # asks for the chip and the poll replaces it, and neither of them
        # needs to know what it is called.
        self.assertEqual(_script().count('id="c2-profile-tag"'), 2,
                         "the chip's id is spelled somewhere other than "
                         "its two branches in agentProfileTag")
        self.assertEqual(_function("agentProfileTag")
                         .count('id="c2-profile-tag"'), 2)
        self.assertNotIn("c2-profile-tag", view,
                         "the header knows the chip's id, so the chip "
                         "cannot be renamed in one place")


class TestTheChipFollowsThePush(ServerTestBase):
    """A pushed profile shows up without re-selecting the agent.

    `renderAgentView` writes `#content.innerHTML` once, when the agent is
    selected, and the only recurring work for a selected agent is
    `pollHistory`, which reads the task history. So `info.c2_profile` was
    read once: the push queued a `reconfig` task, the beacon applied it
    and reported the profile back at its next check-in, the server stored
    it -- and the chip went on saying *No C2 Profile* until the operator
    deselected the agent and selected it again. Reported from a live
    server on 2026-12-03.

    The refresh rides `refreshAgents`, which already runs every three
    seconds and already receives each agent's whole record, `c2_profile`
    included. No second request.
    """

    def test_the_agent_poll_updates_the_chip(self):
        body = _function("refreshAgents")

        # One drawer in the poll since 2026-12-04, which draws the whole
        # strip and calls the chip's drawer itself. The chain is asserted
        # rather than the old direct call: a poll that reached past
        # `agentDrawHeader` to the chip would be two callers for one
        # strip.
        self.assertIn("agentDrawHeader(", body,
                      "nothing updates the chip, so a pushed profile "
                      "shows only after the agent is re-selected")
        self.assertIn("agentDrawProfileTag(",
                      _function("agentDrawHeader"),
                      "the strip's drawer does not draw the chip, so the "
                      "chip is left to whoever remembers it")
        self.assertIn("selectedAgent", body,
                      "the poll redraws a chip without checking which "
                      "agent is on screen")
        self.assertNotIn("c2-profile-tag", body,
                         "the poll knows the chip's id instead of asking "
                         "the one function that owns it")
        # And that function goes through the same builder the header
        # does, so the two states can never disagree.
        drawer = _function("agentDrawProfileTag")
        self.assertIn("agentProfileTag(info)", drawer)
        self.assertIn("c2-profile-tag", drawer)
        # Written only when it changed: a three-second poll that assigned
        # identical markup would drop any text selection in the header.
        self.assertIn("outerHTML !== drawn", drawer)

    def test_the_poll_does_not_redraw_the_agent_view(self):
        """The fix that would have cost more than the defect.

        Calling `renderAgentView` from a three-second poll would refresh
        the chip and take the terminal's scroll position, any open side
        panel and whatever was typed in it with it -- and
        `static/agent.js` mounts into `#content .toolbar` by `parentNode
        ===` identity, so it would lose its mount twice a minute.
        """
        for name in ("refreshAgents", "pollHistory"):
            with self.subTest(function=name):
                self.assertNotIn("renderAgentView", _function(name))

    def test_the_record_the_poll_already_has_carries_the_profile(self):
        """The claim the no-second-request design rests on, run.

        The chip's state comes out of the `/api/agents` record the
        three-second poll already holds, so that route has to carry
        `c2_profile` -- a route that stopped sending it would leave the
        chip frozen with no request to notice the gap.

        This used to assert `"**info" in` the route's source, which is a
        proxy and not the claim: `jsonify([{**info, "c2_profile": None}])`
        would have kept it green. So it registers an agent, lets it report
        a profile the way a beacon does, and reads the listed record.
        """
        _reset_server_state()
        self._beacon_post("/r", {
            "action": "register", "id": "chip-test", "hostname": "h",
            "os": "L", "arch": "x", "user": "u", "pid": 1, "interval": 5,
        })
        aid = next(iter(agents))
        self._beacon_post("/b", {
            "action": "beacon", "agent_id": aid, "id": "chip-test",
            "interval": 5,
            "c2_profile": {"active": True, "name": "amazon-cdn"},
        })

        listed = self._operator_get("/api/agents")
        record = next(one for one in listed if one["id"] == "chip-test")

        self.assertIn("c2_profile", record,
                      "/api/agents does not carry the profile, so the "
                      "chip the poll draws from this record has nothing "
                      "to read and no second request to notice it")
        # `active` and not merely the key: `agentProfileTag` chooses the
        # chip's state on `info.c2_profile.active`, so a record whose
        # profile is `None` or missing that field is the same frozen
        # chip. `{**info, "c2_profile": None}` is the shape this
        # catches and the source grep it replaced did not.
        self.assertIsInstance(record["c2_profile"], dict,
                              "the listed record's profile is not the "
                              "object the chip reads a field off: %r"
                              % (record["c2_profile"],))
        self.assertIs(record["c2_profile"].get("active"), True,
                      "the listed record carries the profile without the "
                      "field the chip's state is chosen on")


def _run_in_node(names, call, extra=""):
    """Run page functions under node, with the page's own helpers stubbed.

    The same harness `test_tunnel_console` uses for its row builders. The
    page is one big string and these builders are pure -- given a record
    they return markup -- so running them is the only way to make a claim
    about what an operator sees rather than about what the source says.
    """
    import json as _json
    import subprocess

    pieces = "".join(_function(name) for name in names)
    script = (
        "const esc = s => String(s === undefined || s === null ? '' : s)"
        ".replace(/&/g,'&amp;').replace(/</g,'&lt;')"
        ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;')"
        ".replace(/'/g,'&#39;');\n"
        "const ico = (n, c) => '<svg class=\"ico\"></svg>';\n"
        + extra + pieces
        + "process.stdout.write(JSON.stringify(%s));\n" % call)
    done = subprocess.run(["node", "-e", script], capture_output=True,
                          text=True, timeout=30)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return _json.loads(done.stdout)


def _record(**over):
    """An agent record as `/api/agents` answers it."""
    row = {"agent_id": "raccoon-bandit", "id": "implant-1",
           "hostname": "WS-1", "os": "Darwin 25.5.0", "arch": "arm64",
           "user": "derbenji", "pid": 4242, "uptime": 93,
           "interval": 10, "status": "online", "last_seen": "now",
           "local_ips": [], "proxy_mode": "none", "caps": [],
           "c2_profile": {"active": False}}
    row.update(over)
    return row


class TestTheHeaderFactsAreAddressable(unittest.TestCase):
    """Every fact that can change owns an element, so a poll can write it.

    `renderAgentView` assigns `#content.innerHTML` once, when the agent is
    selected, and the only recurring work for a selected agent reads the
    task history. So the whole strip was frozen at selection: `up 0s`
    stayed `up 0s`, a beacon that restarted kept its dead PID, a proxy
    coming up was invisible, and a `stuck` report that arrived after
    selection -- the page's only account of why a beacon cannot get out --
    could not appear at all.

    The profile chip was given a drawer on 2026-12-03 for the same reason;
    this is the rest of the strip, through the same poll.
    """

    def test_the_header_draws_every_changing_fact_through_one_builder(self):
        view = _function("renderAgentView")

        self.assertIn("agentHeaderFacts(info)", view)
        for spelled in ("info.arch", "info.pid", "formatUptime",
                        "info.proxy_active", "info.last_channel",
                        "info.stuck"):
            with self.subTest(fact=spelled):
                self.assertNotIn(spelled, view,
                                 "the header spells %s itself as well, so "
                                 "it and the drawer can disagree" % spelled)

    def test_each_fact_has_an_id_spelled_only_in_the_builder(self):
        # "The builder" is `agentHeaderFacts` plus the one element that
        # has a builder of its own: the uptime, which the one-second tick
        # also draws. Two callers, one spelling.
        builder = _function("agentHeaderFacts") + _function("agentUptimeTag")
        view = _function("renderAgentView")
        script = _script()

        for element in ("agent-arch", "agent-os", "agent-detail",
                        "agent-uptime", "agent-proxy", "agent-dns",
                        "agent-stuck"):
            with self.subTest(element=element):
                spelled = 'id="%s"' % element
                self.assertIn(spelled, builder)
                self.assertNotIn(element, view,
                                 "the header knows an id, so the element "
                                 "cannot be renamed in one place")
                # Only in the builder -- which is the claim. A
                # conditional fact spells its id in both branches, the
                # present one and the hidden one, so the count is the
                # builder's own and not one.
                self.assertEqual(script.count(spelled),
                                 builder.count(spelled),
                                 "%s is spelled outside the builder"
                                 % element)

    def test_the_poll_updates_the_header_and_does_not_redraw_the_view(self):
        poll = _function("refreshAgents")

        self.assertIn("agentDrawHeader(", poll)
        self.assertIn("selectedAgent", poll)
        for name in ("refreshAgents", "pollHistory"):
            with self.subTest(function=name):
                self.assertNotIn("renderAgentView", _function(name),
                                 "a three-second poll that redraws the "
                                 "agent view takes the terminal's scroll "
                                 "position, any open side panel and "
                                 "agent.js's mount point with it")

    def test_the_drawer_writes_only_what_changed(self):
        # A poll that changed nothing must touch no element: an operator
        # copies `user@hostname` and the PID out of that line, and a
        # rewrite drops the selection.
        drawer = _function("agentDrawHeader")

        self.assertIn("outerHTML", drawer)
        self.assertRegex(drawer, r"!==|!=",
                         "the drawer writes unconditionally")

    def test_every_value_in_the_strip_is_escaped(self):
        builder = _function("agentHeaderFacts")

        for field in ("arch", "os", "user", "hostname", "pid"):
            with self.subTest(field=field):
                self.assertIn("esc(info.%s" % field, builder,
                              "info.%s reaches the page unescaped; every "
                              "one of these comes from a beacon's own "
                              "payload" % field)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestWhatTheHeaderDraws(unittest.TestCase):
    """The builder, run rather than read."""

    NAMES = ["formatUptime", "agentUptimeTag", "agentHeaderFacts"]

    def _facts(self, **over):
        import json as _json

        return _run_in_node(
            self.NAMES, "agentHeaderFacts(%s)" % _json.dumps(_record(**over)))

    def test_a_full_record_draws_every_fact(self):
        facts = self._facts(proxy_active="socks5://127.0.0.1:1080",
                            last_channel="dns",
                            stuck={"summary": "no resolver answered",
                                   "dns_answered": False})

        joined = "".join(facts.values())
        self.assertIn("arm64", joined)
        self.assertIn("Darwin 25.5.0", joined)
        self.assertIn("derbenji@WS-1", joined)
        self.assertIn("4242", joined)
        self.assertIn("1m", joined, "93 seconds is not drawn as an uptime")
        self.assertIn("socks5://127.0.0.1:1080", joined)
        self.assertIn("VIA DNS", joined)
        self.assertIn("no resolver answered", joined)

    def test_a_fresh_registration_hides_the_facts_it_has_none_of(self):
        # Review Focus 4. The elements exist and are hidden, so the drawer
        # never has to find a position to insert one into -- and nothing
        # visible is left behind, no stray separator.
        facts = self._facts()

        for name in ("proxy", "dns", "stuck"):
            with self.subTest(fact=name):
                self.assertIn("hidden", facts[name],
                              "%s is drawn without its fact" % name)
                self.assertIn('id="agent-%s"' % name, facts[name],
                              "%s is omitted rather than hidden, so the "
                              "drawer has nothing to write into" % name)

    def test_a_stuck_record_draws_its_summary(self):
        facts = self._facts(stuck={"summary": "udp blocked at the gateway",
                                   "dns_answered": False})

        self.assertIn("udp blocked at the gateway", facts["stuck"])
        self.assertNotIn("hidden", facts["stuck"])
        self.assertIn("resolver did not answer", facts["stuck"],
                      "a rescue that never got an answer does not say so")

    def test_a_cleared_stuck_record_draws_nothing(self):
        facts = self._facts(stuck=None)

        self.assertIn("hidden", facts["stuck"])
        self.assertNotIn("Stuck", facts["stuck"])

    def test_a_hostile_hostname_stays_text(self):
        facts = self._facts(hostname="<img src=x onerror=alert(1)>",
                            user="<script>")

        joined = "".join(facts.values())
        self.assertNotIn("<img", joined)
        self.assertNotIn("<script>", joined)
        self.assertIn("&lt;img", joined)


class TestTheUptimeAdvances(unittest.TestCase):
    """`uptime` is what the beacon said, not what the clock says.

    The record carries the value the beacon reported at its last
    check-in, and it does not advance between them. So a poll-only
    refresh would show a number that jumps by the check-in interval and
    sits still in between -- for the shipped 300-second interval, five
    minutes of a frozen `up 2m` followed by a leap to `up 7m`. It is
    drawn as the reported value plus the seconds since this browser
    received the record, which needs no comparison between the browser's
    clock and the server's; the header's check-in countdown already works
    this way.
    """

    def test_the_uptime_is_drawn_from_the_record_plus_elapsed_time(self):
        tick = _function("agentTickUptime")

        self.assertIn("agentUptimeBase", tick)
        self.assertIn("base.reported", tick,
                      "the tick does not start from what the beacon "
                      "reported, so it is the browser's clock talking")
        # And it draws through the element's own builder rather than
        # spelling it a second time.
        self.assertIn("agentUptimeTag(", tick)
        self.assertIn("formatUptime", _function("agentUptimeTag"))

    def test_the_base_is_reset_when_a_record_arrives(self):
        drawer = _function("agentDrawHeader")

        self.assertIn("agentUptimeBase", drawer,
                      "a new record does not reset the base, so the tick "
                      "keeps counting from a value the beacon has since "
                      "corrected")

    def test_a_deselect_stops_the_tick(self):
        # Review Focus 5. `selectAgent` clears `selectedAgent` and wipes
        # `#content`, so the element is gone -- the tick must not keep a
        # base for an agent nobody is looking at.
        select = _function("selectAgent")

        self.assertIn("agentUptimeBase", select,
                      "deselecting an agent leaves the uptime base "
                      "behind, so the tick writes for an agent that is "
                      "not on screen")

    def test_the_tick_does_not_climb_for_an_offline_agent(self):
        # Review Focus 2. The poll keeps delivering the last record for an
        # agent that has stopped checking in; its uptime is then a number
        # this page cannot vouch for, so it stops where the beacon left
        # it rather than climbing as though nothing were wrong.
        drawer = _function("agentDrawHeader")
        tick = _function("agentTickUptime")

        self.assertIn("status", drawer + tick,
                      "nothing reads the record's status, so an offline "
                      "agent's uptime keeps climbing")
        self.assertIn("online", drawer + tick)

    def test_the_tick_writes_only_the_uptime_element(self):
        tick = _function("agentTickUptime")

        self.assertIn("agent-uptime", tick)
        for other in ("agent-detail", "agent-proxy", "agent-stuck",
                      "c2-profile-tag", "content"):
            with self.subTest(element=other):
                self.assertNotIn(other, tick,
                                 "the tick touches %s once a second" % other)

    def test_there_is_one_tick_interval(self):
        # The page already runs a one-second interval for the header's
        # check-in countdown. A second one would be two timers for the
        # same tick rate.
        script = _script()

        self.assertEqual(script.count("setInterval(agentTickUptime"), 0,
                         "the uptime has a timer of its own")
        self.assertIn("agentTickUptime(",
                      _function("listenerDrawCountdown"),
                      "nothing calls the tick, so the uptime still only "
                      "moves when the fleet poll lands")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestWhatTheTickDraws(unittest.TestCase):
    """The tick, run against a base rather than read."""

    def _drawn(self, reported, elapsed, status="online"):
        """What `#agent-uptime` says, `elapsed` seconds after the record."""
        stub = (
            "let agentUptimeBase = {agent: 'a', reported: %d,"
            " at: Date.now() - %d, online: %s};\n"
            "let written = null;\n"
            "const document = {getElementById: function(id){"
            "  return id === 'agent-uptime'"
            "    ? {get outerHTML(){ return written || ''; },"
            "       set outerHTML(v){ written = v; }}"
            "    : null; }};\n"
        ) % (reported, int(elapsed * 1000),
             "true" if status == "online" else "false")
        return _run_in_node(
            ["formatUptime", "agentUptimeTag", "agentTickUptime"],
            "(agentTickUptime(), written)", extra=stub)

    def test_an_online_agent_accrues_the_elapsed_seconds(self):
        self.assertIn("up 2m", self._drawn(93, 30),
                      "93 reported plus 30 elapsed is 123 seconds, which "
                      "formatUptime draws as 2m")

    def test_an_offline_agent_stops_where_the_beacon_left_it(self):
        drawn = self._drawn(93, 600, status="offline")

        self.assertIn("up 1m", drawn,
                      "an agent that stopped checking in accrued ten "
                      "minutes of uptime this page cannot vouch for")


class TestStaticAssets(ServerTestBase):
    def test_agent_js_is_served(self):
        self.assertEqual(self.client.get("/static/agent.js").status_code, 200)

    def test_agent_css_is_served(self):
        self.assertEqual(self.client.get("/static/agent.css").status_code, 200)

    def test_index_references_both_assets(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("/static/agent.js", html)
        self.assertIn("/static/agent.css", html)

    def test_script_is_deferred_and_after_the_inline_script(self):
        """defer runs it after parsing, so after the inline globals exist."""
        html = self.client.get("/").get_data(as_text=True)
        tag = '<script src="/static/agent.js" defer></script>'
        self.assertEqual(html.count(tag), 1)
        self.assertGreater(html.index(tag), html.index("const TOKEN_KEY"))
        self.assertLess(html.index(tag), html.index("</body>"))

    def test_stylesheet_is_linked_in_the_head(self):
        html = self.client.get("/").get_data(as_text=True)
        link = '<link rel="stylesheet" href="/static/agent.css">'
        self.assertEqual(html.count(link), 1)
        self.assertLess(html.index(link), html.index("</head>"))


class TestGuiDegradation(ServerTestBase):
    """Spec 19.2: without the agent service the GUI stays usable."""

    def test_index_still_renders_without_agent_service(self):
        html = self.client.get("/").get_data(as_text=True)
        # The page renders -- and without the token, which it used to carry
        # on this unauthenticated route (finding C1).
        self.assertNotIn(TEST_TOKEN, html)
        self.assertIn("Raccoon C2", html)

    def test_status_endpoint_answers_503_without_a_service(self):
        """The case the button has to render as disabled."""
        r = self.client.get("/api/ai/status", headers=_AUTH)
        self.assertEqual(r.status_code, 503)
        self.assertIn("error", r.get_json())

    def test_button_is_not_hardcoded_in_the_html_literal(self):
        """The button comes from agent.js: a missing file costs only it."""
        html = self.client.get("/").get_data(as_text=True)
        self.assertNotIn("Automated Attack", html)
        self.assertNotIn("Automated Attack", SERVER_PY.read_text())

    def test_server_py_only_names_the_two_assets(self):
        """No markup, handler or function for the agent in the 5,000-line literal."""
        source = SERVER_PY.read_text()
        self.assertEqual(source.count("/static/agent.js"), 1)
        self.assertEqual(source.count("/static/agent.css"), 1)
        for name in ("agentInit", "ai-pane", "ai-drawer", "ai-btn"):
            self.assertNotIn(name, source)

    def test_agent_js_inserts_the_button_itself(self):
        self.assertIn("Automated Attack", AGENT_JS.read_text())

    def test_every_ai_fetch_is_guarded(self):
        """A 503 must not tear down an existing setInterval loop."""
        js = AGENT_JS.read_text()
        calls = list(re.finditer(r"(?:fetch|api)\(\s*[`'\"]/api/ai", js))
        self.assertTrue(calls, "no /api/ai call found; the guard check is vacuous")
        for m in calls:
            self.assertIn("try", js[max(0, m.start() - 400):m.start()],
                          "unguarded call at offset %d" % m.start())

    def test_ai_calls_go_through_one_choke_point(self):
        """One place to guard is one place to get right."""
        js = AGENT_JS.read_text()
        self.assertEqual(len(re.findall(r"(?:fetch|api)\(\s*[`'\"]/api/ai", js)), 1)

    def test_status_is_not_polled_continuously(self):
        js = AGENT_JS.read_text()
        self.assertNotRegex(js, r"setInterval\([^)]*api/ai/status")
        self.assertNotRegex(js, r"(?:setInterval|setTimeout)\([^;]*agentLoadStatus")

    def test_no_interval_timers_for_the_campaign_polls(self):
        """Polls are rescheduled one at a time so a failure can back them off."""
        self.assertNotIn("setInterval(", AGENT_JS.read_text())

    def test_agent_js_does_not_touch_the_operator_token_in_a_url(self):
        js = AGENT_JS.read_text()
        self.assertNotRegex(js, r"[?&]token=")


def _js_table(js, name):
    """A `const NAME = { key: {field: value, ...}, ... };` literal as a dict.

    Only for the flat tables the form keeps in step with config.py, so a
    number changed there and not here is a failing test, not a form that
    shows one thing and submits another.
    """
    m = re.search(r"const %s\s*=\s*\{(.*?)\n\};" % name, js, re.S)
    assert m, "no table named %s in agent.js" % name
    table = {}
    for key, body in re.findall(r"(\w+):\s*\{([^}]*)\}", m.group(1)):
        row = {}
        for field, raw in re.findall(r"(\w+):\s*(-?[\w.]+)", body):
            row[field] = (raw == "true") if raw in ("true", "false") else float(raw)
        table[key] = row
    return table


def _js_list(js, name):
    m = re.search(r"const %s\s*=\s*\[(.*?)\];" % name, js, re.S)
    assert m, "no list named %s in agent.js" % name
    return re.findall(r"\"([^\"]*)\"", m.group(1))


class TestFullAutoForm(unittest.TestCase):
    """What Python can see of the configuration form; the rest is by hand."""

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()

    def test_form_has_every_section_in_order(self):
        # Eight from spec 17.2 in its order, OpSec after them because it
        # arrived later and must not be missable, and Mode first because it
        # decides what the rest of the form means: 17.1 (supervised) and
        # 17.2 (Full Automated) are both started here.
        self.assertEqual(_js_list(self.js, "FORM_SECTIONS"),
                         ["Mode", "Target beacons", "Scope", "Phases",
                          "Risk profile", "Approvals", "Budget", "Model",
                          "Schedule", "OpSec"])

    def test_the_form_is_in_english(self):
        for german in ("Ziel-Beacons", "Phasen", "Risikoprofil", "Anklopfen",
                       "Zeitplan", "Modell", "Entfesseln"):
            self.assertNotIn(german, self.js)

    def test_the_submit_button_is_unleash(self):
        self.assertRegex(self.js, r"(?:\\u26A1|\u26A1) ?Unleash")

    # ── Phases ──

    def test_phase_five_default_is_off_and_one_to_four_are_on(self):
        on = _js_table_flags(self.js, "DEFAULT_PHASES_ON")
        self.assertEqual({p for p, v in on.items() if v}, {1, 2, 3, 4})
        self.assertIs(on[5], False)

    def test_all_eight_phases_are_offered(self):
        self.assertEqual(set(_js_table_flags(self.js, "DEFAULT_PHASES_ON")),
                         set(range(1, 9)))

    def test_wifi_phases_are_gated_on_the_monitor_capability(self):
        self.assertIn("wifi:monitor", self.js)
        self.assertRegex(self.js, r"WIFI_PHASES\s*=\s*\[6,\s*7,\s*8\]")
        self.assertRegex(self.js, r"no monitor-capable adapter")

    def test_phase_five_is_locked_unless_the_tier_is_full(self):
        self.assertRegex(self.js, r"tier\s*!==\s*\"full\"")

    def test_a_locked_phase_says_why_in_a_title(self):
        # The model and the tier are named, not just a greyed box.
        self.assertRegex(self.js, r"capability tier")
        self.assertRegex(self.js, r"setAttribute\(\"title\"|\btitle:")

    # ── Scope ──

    def test_empty_scope_is_refused_client_side(self):
        self.assertRegex(self.js.lower(), r"scope[^\n]*(is empty|required)")

    def test_cidr_shape_is_checked_and_the_server_is_named_the_authority(self):
        self.assertIn("CIDR_V4", self.js)
        self.assertRegex(self.js.lower(), r"convenience[^\n]*server|server[^\n]*authority")

    # ── Risk profile: four numbers ──

    def test_the_three_risk_presets_match_the_config(self):
        table = _js_table(self.js, "RISK_PRESETS")
        self.assertEqual(set(table), set(config.RISK_PROFILES))
        for name, fields in config.RISK_PROFILES.items():
            self.assertEqual(table[name], {k: float(v) for k, v in fields.items()},
                             "%s drifted from config.RISK_PROFILES" % name)

    def test_the_profile_drives_four_numbers_including_the_risk_coefficient(self):
        fields = _js_list(self.js, "RISK_FIELDS")
        self.assertEqual(set(fields), set(config.RISK_PROFILES["normal"]))
        self.assertIn("risk_coefficient", fields)
        self.assertEqual(len(fields), 4)

    def test_a_touched_field_is_not_overwritten_by_a_profile(self):
        # One flag per field: the first field's edit must not pin the others.
        self.assertRegex(self.js, r"F\.dirty\[\s*\w+\s*\]\s*=\s*true")
        self.assertRegex(self.js, r"if\s*\(\s*!\s*F\.dirty\[")

    # ── Approvals ──

    def test_three_unattended_behaviours_are_offered(self):
        for b in ("decide", "skip", "pause"):
            self.assertIn('"%s"' % b, self.js)

    def test_the_form_starts_the_campaign_in_the_chosen_mode(self):
        # This test used to require mode: "auto" and carried the reasoning
        # that led there -- "otherwise the service treats the run as
        # supervised and the unattended behaviour would have no effect".
        # That had the cause backwards. The unattended choice belongs to
        # Full Automated (17.2); supervised (17.1) is a different mode whose
        # whole point is that knocks reach the operator. Hardcoding auto
        # meant the knock card could not be reached from the GUI at all, so
        # the test was pinning the defect.
        self.assertRegex(self.js, r"mode:\s*F\.mode")
        self.assertNotRegex(self.js, r"mode:\s*\"auto\"\s*,")

    # ── Budget ──

    def test_budget_defaults_match_the_spec(self):
        self.assertIn("7200", self.js)
        self.assertIn("500000", self.js)
        self.assertRegex(self.js, r"campaign_interval[^\n]*15")

    # ── OpSec ──

    def test_opsec_profiles_are_the_configured_ones(self):
        table = _js_table(self.js, "OPSEC_EFFECTS")
        self.assertEqual(set(table), set(config.OPSEC_PROFILES))
        for name, fields in config.OPSEC_PROFILES.items():
            self.assertEqual(table[name], fields,
                             "%s drifted from config.OPSEC_PROFILES" % name)

    def test_opsec_warning_is_read_from_status_for_the_chosen_profile(self):
        self.assertIn("opsec_warnings", self.js)
        self.assertRegex(self.js, r"opsec_warnings\[\s*\w+(?:\.\w+)*\s*\]")

    def test_yolo_is_explained_as_lifting_the_scan_rate_limit_only(self):
        text = self.js.lower()
        self.assertIn("tier-1", text)
        self.assertIn("approval gate", text)
        self.assertRegex(text, r"scan rate")
        self.assertRegex(text, r"nothing else")

    def test_opsec_profile_is_submitted(self):
        self.assertRegex(self.js, r"opsec_profile\s*:")

    # ── Hard blocks ──

    def test_hard_block_list_comes_from_status(self):
        self.assertIn("tier1_actions", self.js)

    def test_the_fallback_is_short_and_says_it_is_unconfirmed(self):
        fallback = _js_list(self.js, "HARD_BLOCK_FALLBACK")
        self.assertEqual(fallback, ["kill", "unpersist", "reconfig"])
        self.assertIn("could not be confirmed", self.js)

    def test_the_list_is_described_as_not_configurable_and_irreversible(self):
        text = self.js.lower()
        self.assertIn("not configurable", text)
        self.assertIn("irreversible", text)

    # ── Presets ──

    def test_presets_live_in_local_storage(self):
        self.assertIn("localStorage", self.js)
        for fn in ("agentSavePreset", "agentLoadPreset", "agentCollectForm",
                   "agentOpenFullAutoForm"):
            self.assertIn("function " + fn, self.js)

    def test_no_credential_reaches_local_storage(self):
        # Nothing on a line that touches localStorage may name the operator
        # token, the Authorization header or a key.
        for line in self.js.splitlines():
            if "localStorage" in line:
                for word in ("TOKEN", "Authorization", "Bearer", "api_key",
                             "agent_token", "H,", "headers"):
                    self.assertNotIn(word, line)

    def test_a_preset_is_a_whitelist_not_the_whole_form(self):
        fields = _js_list(self.js, "PRESET_FIELDS")
        for secret in ("token", "api_key", "key", "authorization", "headers"):
            self.assertNotIn(secret, [f.lower() for f in fields])
        # Not the beacon selection: a fleet changes between engagements.
        self.assertNotIn("beacons", fields)
        self.assertIn("scope_allow", fields)
        self.assertIn("opsec_profile", fields)

    # ── Submit ──

    def test_the_confirmation_names_beacons_and_scope(self):
        m = re.search(r"function unleashSummary.*?\n\}", self.js, re.S)
        self.assertTrue(m, "no unleashSummary()")
        body = m.group(0)
        self.assertIn("beacon", body)
        self.assertIn("scope", body.lower())
        self.assertRegex(self.js, r"confirm\(\s*unleashSummary")

    def test_a_bad_cron_is_shown_not_swallowed(self):
        self.assertIn("schedules", self.js)
        self.assertRegex(self.js, r"aiCall\(\s*\"schedules\"")
        self.assertRegex(self.js, r"reasonOf\(")

    def test_the_form_only_reaches_the_service_through_aicall(self):
        self.assertRegex(self.js, r"aiCall\(\s*\"campaign\"")
        self.assertRegex(self.js, r"aiCall\(\s*\"beacons\"")

    def test_form_state_survives_the_panel_being_replaced(self):
        # The stream's detail view opens in the same side panel, which would
        # take the form with it; the state is kept apart from the DOM.
        self.assertRegex(self.js, r"const F\s*=\s*\{")


def _js_table_flags(js, name):
    m = re.search(r"const %s\s*=\s*\{(.*?)\};" % name, js, re.S)
    assert m, "no table named %s in agent.js" % name
    return {int(k): v == "true" for k, v in re.findall(r"(\d):\s*(true|false)", m.group(1))}


class TestACaveatOnAnAvailableServiceIsShown(unittest.TestCase):
    """available:true with a reason is a caveat (a static key that will not
    refresh), not a failure. Discarding it is how an operator learns at the
    token's hour what the service knew at startup."""

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()

    def test_status_load_keeps_the_reason_of_an_available_service(self):
        load = self.js[self.js.index("async function agentLoadStatus"):]
        load = load[:load.index("\n}\n")]
        self.assertNotRegex(load, r'A\.avail = "ok";\s*A\.reason = "";')
        self.assertRegex(load, r'A\.avail = "ok";\s*A\.reason = typeof d\.reason')

    def test_it_is_shown_where_the_button_lands_and_in_the_status_panel(self):
        # The button lands on the form when the service is available, so a
        # caveat only the status panel showed would reach nobody starting a run.
        form = self.js[self.js.index("function renderForm"):]
        form = form[:form.index("\nfunction tagEditor")]
        # The caveat moved with the builder: one function now serves
        # the tab and the panel, and this is where it lives.
        panel = self.js[self.js.index("function drawService"):]
        panel = panel[:panel.index("\n}\n")]
        for where in (form, panel):
            self.assertRegex(where, r"if\(A\.reason\)")
            self.assertIn("ai-warns", where)

    def test_it_is_rendered_as_an_advisory_not_as_an_error(self):
        # The class the OpSec warnings use, and a warning toast; never the
        # "Unavailable:" block or an error toast, which mean it is down.
        advisory = self.js[self.js.index("if(A.reason){"):]
        advisory = advisory[:advisory.index("}\n")]
        self.assertNotIn("Unavailable", advisory)
        self.assertRegex(self.js, r'A\.avail === "ok" && A\.reason\) notify\("warning"')

    def test_the_button_title_carries_it(self):
        self.assertRegex(self.js, r'\(A\.reason \? "\. Note: " \+ A\.reason : ""\)')


class TestFormStyles(unittest.TestCase):
    def test_form_classes_are_styled(self):
        css = AGENT_CSS.read_text()
        for cls in (".ai-form", ".ai-sec", ".ai-tag", ".ai-tag.bad", ".ai-phase",
                    ".ai-unleash"):
            self.assertIn(cls, css)

    def test_the_form_does_not_redefine_the_palette(self):
        css = AGENT_CSS.read_text()
        self.assertNotRegex(css, r"--(?:red|green|yellow|orange)\s*:")


class TestAccentColours(unittest.TestCase):
    def test_no_second_variable_duplicates_orange(self):
        css = AGENT_CSS.read_text()
        self.assertNotRegex(css, r"--[\w-]+\s*:\s*#ff6600", "duplicates --orange")
        self.assertRegex(css, r"--ai\s*:\s*var\(--orange\)")

    def test_operator_accent_is_new(self):
        self.assertRegex(AGENT_CSS.read_text(), r"--op\s*:\s*#33ccff")

    def test_palette_is_inherited_not_redefined(self):
        css = AGENT_CSS.read_text()
        for inherited in ("--bg", "--red", "--text", "--text2", "--border",
                          "--mono", "--sans", "--surface"):
            self.assertNotRegex(css, re.escape(inherited) + r"\s*:",
                                "%s is redefined" % inherited)



class TestDrawerAndDetailUseTheNewFields(unittest.TestCase):
    """The two gaps the GUI could not fill, now that the data exists.

    The drawer had rows with nothing behind them, and the detail panel said
    outright that the arguments and raw output were not exposed. Both were
    data gaps in the orchestrator and the service, not in the GUI.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()

    def test_the_detail_panel_fetches_the_full_event(self):
        self.assertRegex(self.js, r"campaign/\"\s*\+\s*A\.rid\s*\+\s*\"/event/")
        self.assertIn("function fillEventDetail", self.js)

    def test_the_panel_no_longer_claims_the_data_is_unavailable(self):
        self.assertNotIn("not exposed by the agent service", self.js)

    def test_the_panel_names_arguments_and_raw_output(self):
        self.assertIn("Arguments the model chose", self.js)
        self.assertIn("Raw output", self.js)

    def test_an_aged_out_event_is_distinguished_from_an_unreachable_one(self):
        # One is the stream's bounded buffer, the other is a broken service,
        # and they call for different reactions.
        self.assertRegex(self.js, r"no longer held")
        self.assertRegex(self.js, r"could not be fetched")

    def test_the_drawer_shows_detections_against_their_limit(self):
        self.assertRegex(self.js, r"budgets\s*&&\s*c\.budgets\.detections")
        self.assertRegex(self.js, r"det\.used.*det\.limit")

    def test_the_drawer_shows_tasks_findings_and_the_scope(self):
        for label in ('"Tasks"', '"Findings"', '"Scope"', '"Excluded"',
                      '"Risk"', '"OpSec"'):
            self.assertIn(label, self.js)

    def test_yolo_is_marked_hot_in_the_drawer(self):
        self.assertRegex(self.js, r'c\.opsec_profile\s*===\s*"yolo"')


class TestThePhaseLabelsMatchThePhases(unittest.TestCase):
    """The checkbox the operator ticks must name what the model is told.

    Found while reading both sides against the design (spec section 12).
    The GUI had invented its own phase names -- "Credential access" for 3,
    "Lateral movement" for 4 -- and nothing compared them to anything. The
    prompt tells the model that phase 3 is Port and Service Enumeration and
    phase 4 is OS and Vulnerability Fingerprinting, which is what the spec
    specifies.

    So the phase list, which is the operator's main control over what the
    agent may do, was describing activities this agent has no phases for.
    An operator unticking 3 to keep the agent away from credentials was in
    fact switching off port scanning.
    """

    def _js_phase_names(self):
        js = AGENT_JS.read_text()
        block = re.search(r"const PHASE_NAMES = \{(.*?)\}", js, re.S)
        self.assertIsNotNone(block, "PHASE_NAMES not found in agent.js")
        return {int(n): label
                for n, label in re.findall(r'(\d+)\s*:\s*"([^"]+)"',
                                           block.group(1))}

    def test_every_phase_the_gui_offers_has_a_name(self):
        self.assertEqual(sorted(self._js_phase_names()), list(range(1, 9)))

    def test_the_gui_labels_are_the_names_the_prompt_uses(self):
        self.assertEqual(self._js_phase_names(), dict(prompts.PHASE_NAMES))

    def test_the_prompt_titles_are_built_from_the_same_table(self):
        # Otherwise the table could be corrected and the prose left behind.
        text = prompts._phase_section({"b": ["sniffer", "wifi:monitor"]},
                                      set(range(1, 9)))
        for number, name in prompts.PHASE_NAMES.items():
            self.assertIn("Phase %d - %s" % (number, name), text)


class TestTheFormOffersBothAgentModes(unittest.TestCase):
    """Design 17.1 is supervised; 17.2 is Full Automated. Both are startable.

    The form sent a hardcoded mode: "auto" with a comment explaining that
    otherwise "the unattended behaviour chosen above would never apply".
    The reasoning had the cause the wrong way round: that setting belongs to
    the Full Automated form (17.2, "knocking without an operator"), and
    supervised mode is a different mode with its own screen (17.1), whose
    mockup is the pinned knock card with [Allow][No] in the drawer.

    So "Automated Attack" started Full Automated, and the operator knock
    card -- implemented, polled for, and the whole point of watching a run
    -- could not be reached from the GUI at all. Every knock in testing had
    to be produced by posting to the API by hand.
    """

    def _js(self):
        return AGENT_JS.read_text()

    def test_the_mode_is_not_hardcoded(self):
        self.assertNotRegex(self._js(), r'mode:\s*"auto"\s*,')

    def test_both_modes_are_offered(self):
        js = self._js()
        self.assertIn("Automated Attack", js)
        self.assertIn("Full Automated", js)

    def test_the_mode_values_are_the_ones_the_service_accepts(self):
        js = self._js()
        block = re.search(r"const AGENT_MODES = \{(.*?)\n\};", js, re.S)
        self.assertIsNotNone(block, "AGENT_MODES not found in agent.js")
        offered = set(re.findall(r'(\w+):\s*\{', block.group(1)))
        self.assertEqual(offered, set(config._MODES))

    def test_the_payload_carries_the_chosen_mode(self):
        self.assertRegex(self._js(), r"mode:\s*F\.mode")

    def test_supervised_is_the_default_so_unattended_is_asked_for(self):
        self.assertRegex(self._js(), r'F\.mode\s*=\s*"supervised"')

    def test_the_unattended_default_follows_the_mode(self):
        # The choice is shown in both modes -- "what happens if nobody
        # answers" matters in a supervised run too, for the operator who
        # steps away -- but its default differs, the same rule config.py
        # applies. Hiding it would recreate the original fault: a setting
        # that silently does not apply.
        js = self._js()
        self.assertRegex(js, r'UNATTENDED_DEFAULT\s*=\s*\{')
        block = re.search(r"const UNATTENDED_DEFAULT = \{(.*?)\};", js, re.S)
        self.assertIsNotNone(block)
        pairs = dict(re.findall(r'(\w+):\s*"(\w+)"', block.group(1)))
        self.assertEqual(pairs, {"supervised": "pause", "auto": "decide"})


class TestTheReportIsReachableFromTheGui(unittest.TestCase):
    """A deliverable nobody can find is not a deliverable.

    The report is served at /campaign/<id>/report, and until this the
    only way to it was knowing the URL. An operator finishing a campaign
    should be one click from the thing they hand over.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()

    def test_the_panel_offers_a_report_for_each_campaign(self):
        self.assertIn("/report", self.js)
        self.assertRegex(self.js, r'text:\s*"Report"')

    def test_it_goes_through_the_one_choke_point(self):
        # Two earlier versions of this test were wrong in opposite ways.
        # The first demanded the token in the URL so window.open would
        # work -- the worse design, since a token in a URL lands in the
        # browser's history and in every access log it passes. The second
        # looked for "headers" inside downloadReport, which is where the
        # header *was* before it went through aiCall. The property is
        # neither: the report uses the single function that builds an
        # /api/ai URL and attaches the operator header, which
        # test_ai_calls_go_through_one_choke_point already guards.
        self.assertRegex(self.js, r"function downloadReport")
        body = re.search(r"async function downloadReport[\s\S]{0,900}",
                         self.js).group(0)
        self.assertIn("aiCall(", body)
        self.assertNotIn("fetch(", body)

    def test_the_token_is_never_put_in_the_report_url(self):
        body = re.search(r"function downloadReport[\s\S]{0,900}", self.js)
        self.assertIsNotNone(body)
        self.assertNotIn("token=", body.group(0))

    def test_a_failure_says_so_instead_of_silently_doing_nothing(self):
        # A button that does nothing on a 404 or a dead service teaches
        # the operator not to trust it.
        self.assertRegex(self.js,
                         r"downloadReport[\s\S]{0,900}notify")


class TestTheFallbackChainIsVisible(unittest.TestCase):
    """A chain nobody can see is a chain nobody trusts.

    The status panel showed one model. With a chain configured, the
    operator had no way to know a second provider existed or which one
    was serving -- and the moment that matters is the moment a campaign
    is running on the fallback.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()

    def test_the_panel_lists_the_chain(self):
        self.assertRegex(self.js, r"s\.fallbacks")

    def test_it_says_what_the_chain_is_for(self):
        # A bare list of provider names reads as a configuration dump.
        self.assertRegex(self.js, r"fallback|if the first")

    def test_a_single_provider_is_not_dressed_up_as_a_chain(self):
        self.assertRegex(self.js, r"fallbacks[\s\S]{0,200}length")


# ── The campaign canvas: the half that decides content ──
#
# The renderer is split so that the half deciding *content* can be run
# without a browser, because that is where every label and every edge
# lives. These run that half under node against a layout the real
# `software/agent/graph.py` produced, so a shape change on either side
# fails here rather than in the browser.
#
# The agent.js helpers come from `test_agent_views`, which already
# extracts named functions and consts out of that file; this module's own
# `_run_in_node` reads the page's inline script instead, and two copies of
# one harness is one copy too many.


def _layout(**over):
    """A layout from the real producer: every kind and every family in it."""
    from software.agent import graph
    from software.agent.store import queries
    from software.tests.test_agent_graph import _conn, _full_campaign

    conn = _conn()
    try:
        rows = _full_campaign(conn)
        # So that every node is reached by some edge with nothing switched
        # off: the engagement goal's only citation points into the other
        # campaign, and a goal nothing on this canvas reaches was never
        # stranded by the filter.
        queries.add_citation(conn, rows["engagement"], "finding",
                             rows["findings"][1])
        for key, value in over.items():
            rows[key] = value
        return graph.campaign(conn, rows["run_id"]), rows
    finally:
        conn.close()


class TestTheGraphDrawList(unittest.TestCase):
    """The draw list, the strand walk and the pan-zoom arithmetic."""

    NAMES = ["graphReached", "graphStranded", "graphDrawList",
             "graphScreenToWorld", "graphWorldToScreen", "graphZoomAt",
             "graphFitAll"]
    CONSTS = ["GRAPH_ZOOM", "GRAPH_ROOTS"]

    @classmethod
    def setUpClass(cls):
        cls.layout, cls.rows = _layout()

    def run_js(self, call):
        from software.tests.test_agent_views import _run_in_node
        return _run_in_node(self.NAMES, self.CONSTS, call)

    def draw(self, state="{}", layout=None):
        return self.run_js("graphDrawList(%s, %s)"
                           % (json.dumps(layout or self.layout), state))

    def test_every_node_and_edge_of_a_layout_reaches_the_draw_list(self):
        drawn = self.draw()
        self.assertEqual(len(drawn["nodes"]), len(self.layout["nodes"]))
        self.assertEqual(len(drawn["edges"]), len(self.layout["edges"]))
        self.assertEqual([label["text"] for label in drawn["labels"]],
                         [edge["label"] for edge in self.layout["edges"]])
        self.assertEqual([node["title"] for node in drawn["nodes"]],
                         [node["title"] for node in self.layout["nodes"]])
        for node in drawn["nodes"]:
            self.assertIn("k-" + node["kind"], node["cls"])
            self.assertFalse(node["dim"],
                             "nothing is dim with no family switched off")

    def test_every_edge_carries_its_family_and_its_style_as_a_class(self):
        for edge in self.draw()["edges"]:
            self.assertIn("f-" + edge["family"], edge["cls"])
            self.assertRegex(edge["cls"], r"s-(solid|dashed|dotted)")
            self.assertRegex(edge["d"], r"^M[-\d.]+ [-\d.]+ C")

    def test_switching_a_family_off_strands_exactly_the_right_nodes(self):
        """Only what the switched-off family was the last way to reach.

        `cites` used to be the only edge arriving at a goal, so hiding it
        stranded every goal and every stub. A goal a task was dispatched
        for is now also reached by a `served` edge, and it stays lit --
        which is the point of the two being two families. They are
        different claims, and hiding the operator's citations must not
        hide what the orchestrator's own record still says.
        """
        stranded = set(self.run_js('graphStranded(%s, {"cites": true})'
                                   % json.dumps(self.layout)))
        served = {edge["to"] for edge in self.layout["edges"]
                  if edge["family"] == "served"}
        self.assertTrue(served, "the fixture draws no served edge, so this "
                                "asserts nothing about the two families")
        expected = {node["id"] for node in self.layout["nodes"]
                    if node["kind"] in ("goal", "elsewhere")} - served
        self.assertEqual(stranded, expected)
        drawn = self.draw('{off: {"cites": true}}')
        self.assertEqual({n["id"] for n in drawn["nodes"] if n["dim"]},
                         expected)
        self.assertEqual([e for e in drawn["edges"]
                          if e["family"] == "cites"], [])

    def test_switching_both_goal_families_off_strands_every_goal(self):
        stranded = set(self.run_js(
            'graphStranded(%s, {"cites": true, "served": true})'
            % json.dumps(self.layout)))
        self.assertEqual(
            stranded,
            {node["id"] for node in self.layout["nodes"]
             if node["kind"] in ("goal", "elsewhere")})

    def test_switching_everything_off_leaves_the_run_and_the_authorisation(self):
        off = {family["id"]: True for family in self.layout["families"]}
        stranded = set(self.run_js("graphStranded(%s, %s)"
                                   % (json.dumps(self.layout),
                                      json.dumps(off))))
        standing = {node["id"] for node in self.layout["nodes"]
                    if node["id"] not in stranded}
        self.assertEqual(
            {node["kind"] for node in self.layout["nodes"]
             if node["id"] in standing},
            {"run", "authorisation"})

    def test_a_node_no_edge_ever_reached_is_not_called_stranded(self):
        # A goal met with nothing cited has no edge at all. Dimming it on
        # first paint would mark a verdict nobody has supported as though
        # the operator had hidden it.
        layout = {"world": {"width": 400, "height": 200},
                  "families": [], "edges": [],
                  "nodes": [{"id": "run-1", "kind": "run", "x": 0, "y": 0,
                             "w": 10, "h": 10, "title": "r", "lines": [],
                             "badge": "run", "accent": "none", "gap": None,
                             "detail": {}},
                            {"id": "goal-1", "kind": "goal", "x": 50, "y": 0,
                             "w": 10, "h": 10, "title": "g", "lines": [],
                             "badge": "goal", "accent": "ok", "gap": None,
                             "detail": {}}]}
        self.assertEqual(self.run_js("graphStranded(%s, {})"
                                     % json.dumps(layout)), [])
        self.assertEqual([n["dim"] for n in self.draw("{}", layout)["nodes"]],
                         [False, False])

    def test_screen_to_world_and_back_round_trip(self):
        got = self.run_js(
            "[[{s:1,x:0,y:0}, 10, 20], [{s:0.4,x:-120,y:35}, 311, 7],"
            " [{s:2.2,x:640,y:-480}, 0, 0]].map(function(c){"
            " const w = graphScreenToWorld(c[0], c[1], c[2]);"
            " const back = graphWorldToScreen(c[0], w.x, w.y);"
            " return [Math.abs(back.x - c[1]), Math.abs(back.y - c[2])]; })")
        for dx, dy in got:
            self.assertLess(dx, 1e-9)
            self.assertLess(dy, 1e-9)

    def test_the_zoom_is_clamped_at_both_ends(self):
        got = self.run_js(
            "(function(){ let inward = {s:1,x:0,y:0}, outward = {s:1,x:0,y:0};"
            " for(let i = 0; i < 10; i++){"
            "   inward = graphZoomAt(inward, 400, 300, 1.5);"
            "   outward = graphZoomAt(outward, 400, 300, 1/1.5); }"
            " return [inward.s, outward.s, GRAPH_ZOOM.min, GRAPH_ZOOM.max];"
            "})()")
        self.assertEqual(got[0], got[3])
        self.assertEqual(got[1], got[2])

    def test_zooming_keeps_the_point_under_the_cursor(self):
        got = self.run_js(
            "[1.12, 1/1.12, 1.9].map(function(k){"
            " const cam = {s:0.8, x:-140, y:55};"
            " const before = graphScreenToWorld(cam, 310, 190);"
            " const after = graphScreenToWorld("
            "   graphZoomAt(cam, 310, 190, k), 310, 190);"
            " return [Math.abs(after.x - before.x),"
            "         Math.abs(after.y - before.y)]; })")
        for dx, dy in got:
            self.assertLess(dx, 1e-9)
            self.assertLess(dy, 1e-9)

    def test_fit_all_puts_a_world_inside_a_viewport(self):
        got = self.run_js(
            "[[{width: 3000, height: 400}, 900, 500],"
            " [{width: 400, height: 4000}, 900, 500],"
            " [{width: 1250, height: 4700}, 820, 430]].map(function(c){"
            " const cam = graphFitAll(c[0], c[1], c[2]);"
            " const tl = graphWorldToScreen(cam, 0, 0);"
            " const br = graphWorldToScreen(cam, c[0].width, c[0].height);"
            " return [cam.s, tl.x, tl.y, br.x, br.y, c[1], c[2]]; })")
        for scale, left, top, right, bottom, vw, vh in got:
            self.assertGreater(scale, 0)
            self.assertLessEqual(scale, 2.2)
            self.assertGreaterEqual(round(left, 6), 0)
            self.assertGreaterEqual(round(top, 6), 0)
            self.assertLessEqual(round(right, 6), vw)
            self.assertLessEqual(round(bottom, 6), vh)

    def test_fit_all_survives_a_world_with_one_node(self):
        # Review Focus 1: the empty campaign's two-card world. No division
        # by zero, and a scale the wheel could also have reached.
        from software.agent import graph
        from software.agent.store import queries
        from software.tests.test_agent_graph import _conn, _run

        conn = _conn()
        self.addCleanup(conn.close)
        empty = graph.campaign(conn, _run(conn))
        got = self.run_js(
            "[graphFitAll(%s, 900, 500), graphFitAll({width:0,height:0},"
            " 900, 500), graphFitAll(null, 900, 500)]"
            % json.dumps(empty["world"]))
        for cam in got:
            for value in (cam["s"], cam["x"], cam["y"]):
                self.assertTrue(isinstance(value, (int, float)))
                self.assertEqual(value, value)      # not NaN
        self.assertGreaterEqual(got[0]["s"], 0.35)
        self.assertLessEqual(got[0]["s"], 2.2)

    def test_zooming_out_after_fit_all_does_not_zoom_in(self):
        # Found by the final review. Fit-all is deliberately allowed past
        # the wheel's own minimum, because a campaign larger than the pane
        # has to be able to shrink to fit. `graphZoomAt` clamped both
        # ends, so from a fitted large campaign both zoom controls and
        # both wheel directions landed on GRAPH_ZOOM.min -- and "zoom out"
        # made the drawing 3.8 times bigger.
        got = self.run_js(
            "(function(){ const world = {width: 1250, height: 4700};"
            " const fit = graphFitAll(world, 820, 430);"
            " const out = graphZoomAt(fit, 410, 215, 1 / 1.25);"
            " const back = graphZoomAt(out, 410, 215, 1.25);"
            " const far = Array.from({length: 30}).reduce(function(c){"
            "   return graphZoomAt(c, 410, 215, 1.25); }, fit);"
            " return [fit.s, out.s, back.s, far.s]; })()")
        fit, out, back, far = got
        self.assertLess(fit, 0.35, "the fixture no longer fits below the "
                                   "wheel's minimum, so this proves nothing")
        self.assertLessEqual(out, fit,
                             "zooming out from a fitted large campaign "
                             "made it bigger")
        self.assertGreater(back, out, "zooming in from a fitted large "
                                      "campaign does nothing")
        self.assertEqual(far, 2.2, "zooming in no longer reaches the ceiling")

    def test_the_zoom_bounds_are_the_ones_the_module_names(self):
        from software.tests.test_agent_views import _const
        self.assertIn("min: 0.35", _const("GRAPH_ZOOM"))
        self.assertIn("max: 2.2", _const("GRAPH_ZOOM"))

    def test_the_pure_half_touches_no_browser(self):
        from software.tests.test_agent_views import _function
        for name in self.NAMES:
            body = _function(name)
            for forbidden in ("document", "window", "innerHTML",
                              "getElementById"):
                self.assertNotIn(forbidden, body,
                                 "%s reaches for the browser, so it cannot "
                                 "be checked without one" % name)


# ── The fifth tab ──


def _graph_block():
    """The canvas's own stretch of agent.js, between two headings."""
    js = AGENT_JS.read_text()
    start = js.index("// \u2500\u2500 The campaign canvas:")
    end = js.index("// \u2500\u2500 The path \u2500\u2500", start)
    return js[start:end]


class TestTheGraphTab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()
        cls.css = AGENT_CSS.read_text()
        cls.layout, cls.rows = _layout()

    def run_js(self, names, consts, call):
        from software.tests.test_agent_views import _run_in_node
        return _run_in_node(names, consts, call)

    def test_the_strip_has_seven_tabs_and_stream_is_still_default(self):
        from software.tests.test_agent_views import _js_list
        # Goals first after Stream, then the canvas: an operator says what
        # the engagement is for, then reads the campaign against it. The
        # three text views follow, because they are what you open when the
        # drawing has already told you where to look. Service is last: it
        # is the only one that is not a reading of a campaign.
        self.assertEqual(_js_list("TABS"),
                         ["stream", "goals", "graph", "path", "findings",
                          "llm", "service"])

    def test_the_fifth_tab_has_a_label_and_a_sentence(self):
        from software.tests.test_agent_views import _const
        self.assertIn('graph: "Graph"', _const("TAB_LABELS"))
        self.assertRegex(_const("TAB_HELP"), r"graph:\s*\"[^\"]{20,}\"")

    def test_the_canvas_height_follows_the_panel_and_never_shrinks(self):
        # 340px fixed is a letterbox: the panel the canvas lives in can be
        # over 1400px wide, and the world it draws is wider than tall.
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        # Anchored: `.ai-g-split>.ai-g-wrap` contains the same text, and
        # the claim here is about the base rule the panel still uses.
        m = re.search(r"^\.ai-g-wrap\{([^}]*)\}", rules, re.S | re.M)
        self.assertTrue(m, "no .ai-g-wrap rule in the sheet")
        body = m.group(1)
        self.assertNotRegex(body, r"height:\s*340px\s*[;}]",
                            "the height is still pinned to one number")
        self.assertRegex(body, r"\d+vh",
                         "the height does not grow with the viewport")
        self.assertIn("340px", body,
                      "340px should stay the floor, so a short screen is "
                      "no worse off than before")

    def test_the_stacked_canvas_leaves_room_for_the_detail_below_it(self):
        # In the panel the detail stacks under the canvas, so the canvas
        # cannot also take the height it takes in the pane: the opened
        # card then lands past the fold. Found by reading figure 42,
        # whose own storyboard note claims it shows what a click answers.
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        base = re.search(r"^\.ai-g-wrap\{([^}]*)\}", rules,
                         re.S | re.M).group(1)
        stacked = re.search(r"\.ai-g-split\.stacked>\.ai-g-wrap\{([^}]*)\}",
                            rules, re.S)
        self.assertTrue(stacked, "no stacked override for the canvas")

        def share(text):
            found = re.search(r"(\d+)vh", text)
            self.assertTrue(found, "no viewport share in %r" % text)
            return int(found.group(1))

        self.assertLess(share(stacked.group(1)), share(base),
                        "the panel's canvas is as tall as the pane's, so "
                        "the card opened beside it falls below the fold")

    def test_the_legend_is_drawn_above_the_canvas(self):
        # The legend is the filter, and with the canvas taking the height
        # of the region the legend ended up past the bottom of the pane's
        # scroller -- a half-cut row of checkboxes an operator cannot
        # reach. Above the canvas it is always in view. Caught by looking
        # at a screenshot of the real pane, which is the only instrument
        # for this.
        from software.tests.test_agent_views import _function
        draw = _function("drawGraph")
        self.assertLess(draw.index("graphLegend("), draw.index("split)"),
                        "the legend is still drawn after the canvas, so "
                        "the region's height pushes it out of view")

    def test_the_campaign_pane_is_the_dominant_region(self):
        # The pane is the row above .terminal-split inside the flex column
        # .terminal-wrap, so its height is the whole argument about which
        # region is the big one. 190px made it a strip under the toolbar.
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        m = re.search(r"\.ai-pane\{([^}]*)\}", rules, re.S)
        self.assertTrue(m, "no .ai-pane rule in the sheet")
        body = m.group(1)
        self.assertIn("var(--ai-pane-h", body,
                      "the grip writes --ai-pane-h in pixels and has to "
                      "keep winning over the default")
        self.assertNotIn("190px", body,
                         "the old strip height is still the default")
        self.assertRegex(body, r"var\(--ai-pane-h,\s*\d+%\)",
                         "the default should be a share of the region, so "
                         "the campaign gets the larger part of it")

    def test_the_detail_docks_beside_the_canvas_in_the_pane_only(self):
        # Region 1 is wide and the world is wider than tall, so a detail
        # panel under the canvas spends the width that is there and takes
        # the height that is short. In the status panel there is no width
        # to spend, so it stacks the way it always did.
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(
            ["graphLayoutClass"], [],
            "[graphLayoutClass({panel: false}), graphLayoutClass({panel: true})]")
        self.assertEqual(out, ["ai-g-split", "ai-g-split stacked"])

    def test_the_canvas_and_its_detail_share_one_container(self):
        from software.tests.test_agent_views import _function
        draw = _function("drawGraph")
        self.assertIn("graphLayoutClass(", draw,
                      "drawGraph does not ask which arrangement it is in")
        self.assertNotIn("body.appendChild(detail)", draw,
                         "the detail still hangs off the view body, so it "
                         "cannot sit beside the canvas")

    def test_both_arrangements_have_a_rule(self):
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        self.assertIn(".ai-g-split{", rules)
        self.assertIn(".ai-g-split.stacked", rules)

    def test_the_canvas_cite_kinds_are_the_four_the_store_takes(self):
        # Mirrors queries.CITATION_KINDS, pinned the way TRIAGE_STATUSES
        # is: a fifth kind added in Python and not here would offer a
        # citation the service refuses, and a kind dropped here would
        # make a whole card quietly uncitable.
        from software.agent.store import queries
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node([], ["GRAPH_CITE_REFS"],
                           "Object.keys(GRAPH_CITE_REFS)"
                           ".map(function(k){ return GRAPH_CITE_REFS[k]; })")
        self.assertEqual(sorted(out), sorted(queries.CITATION_KINDS))

    def test_a_citable_card_names_the_kind_and_the_row_it_cites(self):
        from software.tests.test_agent_views import _run_in_node
        nodes = [{"kind": "finding", "detail": {"finding_id": 7}},
                 {"kind": "task", "detail": {"task_id": 3}},
                 {"kind": "knock", "detail": {"approval_id": 2}},
                 {"kind": "detection", "detail": {"score_event_id": 9}}]
        out = _run_in_node(
            ["graphCitableRef"], ["GRAPH_CITE_REFS"],
            "%s.map(graphCitableRef)" % json.dumps(nodes))
        self.assertEqual(out, [{"kind": "finding", "ref_id": 7},
                               {"kind": "task", "ref_id": 3},
                               {"kind": "approval", "ref_id": 2},
                               {"kind": "score_event", "ref_id": 9}])

    def test_the_branch_that_was_not_taken_cannot_be_cited(self):
        # The counterfactual carries the approval's id so the detail can
        # name the fork, but it is not a row. A goal resting on it would
        # rest on something that never happened -- the one thing this
        # whole layout may not let an operator do.
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(
            ["graphCitableRef"], ["GRAPH_CITE_REFS"],
            "graphCitableRef({kind: \"counterfactual\","
            " detail: {approval_id: 2, is_row: false}})")
        self.assertIsNone(out)

    def test_a_card_that_is_not_a_row_of_those_four_offers_nothing(self):
        from software.tests.test_agent_views import _run_in_node
        nodes = [{"kind": "run", "detail": {"run_id": 1}},
                 {"kind": "phase", "detail": {"phase": 2}},
                 {"kind": "goal", "detail": {"goal_id": 1}},
                 {"kind": "omitted", "detail": {}}]
        out = _run_in_node(
            ["graphCitableRef"], ["GRAPH_CITE_REFS"],
            "%s.map(graphCitableRef)" % json.dumps(nodes))
        self.assertEqual(out, [None, None, None, None])

    def test_the_detail_panel_offers_the_cite_control(self):
        from software.tests.test_agent_views import _function
        self.assertIn("graphCiteControl(", _function("graphDetailFill"),
                      "a card the store can cite offers no way to cite "
                      "it, so the canvas is still read-only")

    def test_the_cite_control_offers_the_goals_the_canvas_draws(self):
        # The goals are already on the canvas as cards, so citing needs
        # no second request. The honest limit of that: a goal beyond the
        # cap has no card and cannot be cited here, and the `omitted`
        # card is what says so.
        from software.tests.test_agent_views import _function
        control = _function("graphCiteControl")
        self.assertIn('"goal"', control,
                      "the control does not read the goal cards, so it "
                      "must be fetching a list it does not need")

    def test_a_card_the_store_cannot_cite_still_returns_something_appendable(self):
        # `box.appendChild(null)` throws, and the cards that reach this
        # branch are exactly the ones no other test renders: the run, a
        # phase, the omitted card. Returning null here would break the
        # detail panel for them and for nothing else -- the quietest
        # possible shape for a defect.
        out = _run_with_dom(
            ["graphCiteControl", "graphCitableRef", "goalShort", "h",
             "addKids"],
            ["GRAPH_CITE_REFS", "GOAL_SHORT"],
            "tree(graphCiteControl({data: {nodes: []}, graph: {busy: {}}},"
            " {id: \"run-1\", kind: \"run\", detail: {run_id: 1}}))")
        self.assertIsNotNone(out,
                             "a non-citable card yields null, which the "
                             "detail panel then appends")

    def test_the_canvas_citation_carries_the_kind_of_the_card(self):
        # A task cited as a finding would point goal_citations.ref_id into
        # the wrong table, where the reader resolves it to somebody
        # else's row or to nothing at all. The findings band can hardcode
        # the kind because every row there is a finding; the canvas
        # cannot, because four kinds of card are citable.
        from software.tests.test_agent_views import _function
        writer = _function("graphCite")
        self.assertIn("graphCitableRef(", writer)
        self.assertNotIn('kind: "finding"', writer)

    def test_both_the_pane_and_the_panel_carry_the_fifth_tab(self):
        from software.tests.test_agent_views import _function
        # The pane's strip is the whole of TABS, so the fifth rides along.
        self.assertIn("kinds || TABS", _function("tabStrip"))
        # The panel's strip and the per-run buttons name their kinds.
        for name in ("viewBar", "viewButtons"):
            self.assertIn('"graph"', _function(name),
                          "%s does not offer the canvas, so a finished "
                          "campaign cannot be drawn" % name)

    def test_the_view_state_keeps_the_viewport_and_the_filter(self):
        from software.tests.test_agent_views import _function
        state = _function("newGraphState")
        for field in ("cam", "off", "sel", "hash"):
            self.assertIn(field + ":", state)
        self.assertIn("newGraphState()", _function("newView"))

    def test_the_state_control_offers_exactly_what_the_store_takes(self):
        from software.agent.store import queries
        from software.tests.test_agent_views import _js_list
        self.assertEqual(_js_list("GOAL_STATES"), list(queries.GOAL_STATES))

    def test_every_state_has_a_sentence_saying_what_it_means(self):
        from software.agent.store import queries
        from software.tests.test_agent_views import _const
        helps = re.findall(r'"([a-z-]+)":', _const("GOAL_HELP"))
        self.assertEqual(sorted(helps), sorted(queries.GOAL_STATES))

    def test_the_canvas_can_change_a_goals_state(self):
        # Setting a goal is not done here -- that is the Findings band --
        # but answering one while looking at the canvas is what an
        # operator wants, so the detail panel of a goal node offers the
        # closed list and posts it.
        from software.tests.test_agent_views import _function
        detail = _function("graphGoalControls")
        self.assertIn("GOAL_STATES", detail)
        self.assertIn("setGoalState(", detail)
        self.assertIn("goalWrite(", _function("setGoalState"))

    def test_the_goal_card_no_longer_claims_the_model_is_not_told(self):
        """The canvas's own copy of the sentence this round moved.

        The claim was in two places on this page -- the Goals band and
        this panel -- and a round that moved one and left the other would
        have the canvas contradicting the campaign's own brief.
        """
        from software.tests.test_agent_views import _function
        detail = _function("graphGoalControls")
        self.assertNotIn("never told", detail)
        self.assertIn("no tool can write it", detail)

    def test_the_goal_card_counts_the_tasks_apart_from_the_citations(self):
        from software.tests.test_agent_views import _function
        detail = _function("graphGoalControls")
        self.assertIn("served_count", detail)
        self.assertIn("citation_count", detail)
        # From the answer, not written here: views.GOAL_LINK_NOTE is the
        # one place that sentence exists.
        self.assertIn("servedNote(", detail)
        self.assertIn("served_note", _function("servedNote"))

    def test_a_task_card_says_the_goal_was_recorded_at_dispatch(self):
        """Recorded provenance, drawn as that and never as a verdict.

        The panel's own words have to name the moment and deny the
        judgement; the goal's state rides along because it is part of the
        goal's row, and the sentence from the answer is what says whose
        word that state is.
        """
        from software.agent import views

        shown = _run_with_dom(
            ["graphServedNote", "servedNote", "h", "addKids"], [],
            "(function(){ const v = {data: {served_note: %s}};"
            " return texts(tree(graphServedNote(v, {goal_id: 3,"
            " present: true, state: \"open\", scope: \"run\","
            " text: \"Prove the public FTP service\","
            " basis: \"tasks.goal_id\"}))); })()"
            % json.dumps(views.GOAL_LINK_NOTE))
        said = " ".join(shown)
        self.assertIn("recorded at dispatch", said)
        self.assertIn("for goal #3", said)
        self.assertIn("Prove the public FTP service", said)
        self.assertIn("tasks.goal_id", said)
        self.assertIn(views.GOAL_LINK_NOTE, said)
        # The card's own words -- everything before the sentence from the
        # answer -- never call this a citation. The sentence itself does
        # use the word, to say that the citations are the operator's.
        head = said.split(views.GOAL_LINK_NOTE)[0]
        self.assertNotIn("cite", head)
        self.assertNotIn("met", head.replace("Prove", ""))

    def test_a_task_card_whose_goal_is_gone_says_so(self):
        shown = " ".join(_run_with_dom(
            ["graphServedNote", "servedNote", "h", "addKids"], [],
            "texts(tree(graphServedNote({data: {}}, {goal_id: 3,"
            " present: false,"
            " absent_reason: \"the goal this task names is no longer in "
            "the store\"})))"))
        self.assertIn("recorded at dispatch", shown)
        self.assertIn("no longer in the store", shown)

    def test_the_detail_panel_draws_the_served_note_before_the_cite_control(self):
        """Order matters here, and it is the only thing that separates them.

        The next control the panel offers is *citing this card for a
        goal*, which is the other claim entirely. The record comes first
        so the two are read in the order they were made.
        """
        from software.tests.test_agent_views import _function
        fill = _function("graphDetailFill")
        self.assertIn("graphServedNote(", fill)
        self.assertLess(fill.index("graphServedNote("),
                        fill.index("graphCiteControl("))

    def test_an_elsewhere_stub_opens_the_run_it_names(self):
        from software.tests.test_agent_views import _function
        self.assertIn("graphOpenRun(", _function("graphDetailFill"))
        opener = _function("graphOpenRun")
        self.assertIn("openViewPanel(", opener)
        self.assertIn("loadView(", opener)

    def test_server_py_names_nothing_of_the_canvas(self):
        # The existing fence, widened to this round: server.py may not
        # carry the agent layer's markup, handlers or function names.
        source = SERVER_PY.read_text()
        for name in ("drawGraph", "graphDrawList", "graphFitAll", "svgEl",
                     "ai-g-", "ai-mini", "ai-leg", "ai-goal"):
            self.assertNotIn(name, source)

    def test_no_svg_text_goes_through_inner_html(self):
        # Comments stripped: the block's own heading explains why innerHTML
        # is barred here, and the fence is about the code.
        code = re.sub(r"//.*$", "", _graph_block(), flags=re.M)
        self.assertFalse("innerHTML" in code,
                         "the canvas writes markup; node titles carry "
                         "hostnames and finding data from the target "
                         "network")
        from software.tests.test_agent_views import _function
        builder = _function("svgEl")
        self.assertIn("createElementNS", builder)
        self.assertIn("textContent", builder)

    def test_the_legend_lists_one_toggle_per_family_with_its_basis(self):
        from software.tests.test_agent_views import _function
        legend = _function("graphLegend")
        self.assertIn("families", legend)
        self.assertIn(".label", legend)
        self.assertIn(".basis", legend)
        self.assertIn("checkbox", legend)
        self.assertIn("v.graph.off", legend)

    def test_an_unchanged_hash_does_not_redraw(self):
        got = self.run_js(
            ["graphShouldDraw"], [],
            '[graphShouldDraw({hash: "abc"}, {hash: "abc"}, true),'
            ' graphShouldDraw({hash: "abc"}, {hash: "def"}, true),'
            ' graphShouldDraw({hash: "abc"}, {hash: "abc"}, false),'
            ' graphShouldDraw({hash: ""}, null, true)]')
        self.assertEqual(got, [False, True, True, False])
        from software.tests.test_agent_views import _function
        self.assertIn("graphShouldDraw(", _function("renderView"))

    def test_the_transform_and_the_filter_survive_a_redraw(self):
        grown = dict(self.layout)
        grown["world"] = {"width": 9000, "height": 9000}
        got = self.run_js(
            ["graphFitAll", "graphCamFor"], ["GRAPH_ZOOM"],
            '[graphCamFor({cam: {s: 1.4, x: -220, y: 60}, off: {"cites": true}},'
            ' %s, 820, 430), graphCamFor({cam: null, off: {}}, %s, 820, 430)]'
            % (json.dumps(grown), json.dumps(grown)))
        self.assertEqual(got[0], {"s": 1.4, "x": -220, "y": 60},
                         "a world that grew refitted under the operator's "
                         "cursor")
        self.assertNotEqual(got[1]["s"], 1.4)

    def test_a_campaign_with_no_tasks_renders_without_throwing(self):
        # Review Focus 1, as far as node reaches: the draw list, the
        # camera and the focus order over a campaign that died at launch.
        from software.agent import graph
        from software.tests.test_agent_graph import _conn, _run
        conn = _conn()
        self.addCleanup(conn.close)
        empty = graph.campaign(conn, _run(conn))
        got = self.run_js(
            ["graphReached", "graphStranded", "graphDrawList", "graphFitAll",
             "graphCamFor", "graphTabOrder", "graphScreenToWorld"],
            ["GRAPH_ZOOM", "GRAPH_ROOTS"],
            '(function(){ const l = %s;'
            ' return {list: graphDrawList(l, {off: {}, sel: null}),'
            '         cam: graphCamFor({cam: null}, l, 820, 430),'
            '         order: graphTabOrder(l)}; })()'
            % json.dumps(empty))
        self.assertEqual(len(got["list"]["nodes"]), 2)
        self.assertEqual(got["list"]["edges"], [])
        self.assertEqual(got["list"]["labels"], [])
        self.assertGreater(got["cam"]["s"], 0)
        self.assertEqual(len(got["order"]), 2)

    def test_the_keyboard_reaches_every_node_in_rank_order(self):
        order = self.run_js(["graphTabOrder"], [],
                            "graphTabOrder(%s)" % json.dumps(self.layout))
        at = {n["id"]: n for n in self.layout["nodes"]}
        self.assertEqual(sorted(order), sorted(at))
        places = [(at[nid]["x"], at[nid]["y"]) for nid in order]
        self.assertEqual(places, sorted(places),
                         "the focus order does not run left to right and "
                         "then down, so tabbing through the canvas jumps")
        from software.tests.test_agent_views import _function
        self.assertIn("graphTabOrder(", _function("graphPaint"))
        self.assertIn("tabindex", _function("graphCard"))
        self.assertIn("Enter", _function("graphCard"))

    def test_the_canvas_keeps_following_the_run_once_it_is_clicked(self):
        # The canvas's own <svg> takes focus so the arrow keys can pan it.
        # The poll's guard against redrawing under a typing operator has
        # to be about fields, or clicking the canvas would stop the one
        # tab that is supposed to follow the campaign.
        from software.tests.test_agent_views import _function
        poll = _function("pollView")
        self.assertIn("host.contains(document.activeElement)", poll)
        for field in ("INPUT", "TEXTAREA", "SELECT"):
            self.assertIn(field, poll)
        self.assertIn('tabindex: "0"', _function("drawGraph"))

    def test_the_heavy_text_is_fetched_and_not_polled(self):
        from software.tests.test_agent_views import _function
        self.assertIn("aiCall(", _function("graphFetch"))
        for route in ("/findings", "/llm", "/path"):
            self.assertTrue(route in _function("graphDetailRoute"),
                            "the detail panel does not reach %s, so some "
                            "card's own text has nowhere to come from"
                            % route)
        # And the poll's own answer carries none of it: the layout's nodes
        # name a table and an id for the capped kinds and nothing more.
        from software.agent import graph
        for node in self.layout["nodes"]:
            if node["kind"] in graph._FETCHED_KINDS:
                self.assertNotIn("facts", node["detail"])

    def test_a_card_stripped_of_its_facts_has_a_route_to_fill_it(self):
        # Found by the final review: `detection`, `elsewhere` and `phase`
        # were marked as fetched -- so `_Canvas.node` dropped their facts
        # from the poll -- while no branch of the fetch matched them. Two
        # had an empty detail panel for good and the phase card printed
        # "the path answer carries no row for this card" after spending a
        # request. The pairing is what this holds, over every card of a
        # real layout, in both directions.
        routes = self.run_js(
            ["graphDetailRoute"], [],
            "%s.nodes.map(function(n){"
            " return [n.kind, n.detail.fetched === true,"
            "         graphDetailRoute(4, n.detail)]; })"
            % json.dumps(self.layout))
        self.assertTrue(routes)
        for kind, fetched, route in routes:
            with self.subTest(kind=kind):
                self.assertEqual(
                    fetched, route is not None,
                    "%s is %s and its route is %r" % (
                        kind, "stripped of its facts" if fetched
                        else "carrying its facts", route))
        self.assertTrue([r for r in routes if r[1]],
                        "no card in this layout is fetched at all, so this "
                        "fence guards nothing")

    def test_a_fetched_card_finds_its_own_row_in_the_answer(self):
        # The other half: a route that answers, and a reader that finds
        # the row in it. Run against the real `views.findings` answer.
        from software.agent import views
        from software.tests.test_agent_graph import _conn, _full_campaign
        conn = _conn()
        self.addCleanup(conn.close)
        rows = _full_campaign(conn)
        answer = views.findings(conn, run_id=rows["run_id"])
        card = [n for n in self.layout["nodes"]
                if n["kind"] == "finding"][0]
        found = _run_with_dom(
            ["graphFindingText", "evidenceBox", "h", "addKids"], [],
            "(function(){ const slot = new El('div');"
            " graphFindingText(slot, %s, %d);"
            " return texts(tree(slot)); })()"
            % (json.dumps(answer),
               answer["findings"][0]["id"]))
        self.assertTrue(found)
        self.assertFalse(any("no longer in the store" in t for t in found),
                         "the reader did not find the row the route "
                         "serves: %r" % found)
        self.assertTrue(card["detail"]["finding_id"])

    def test_the_canvas_reaches_the_service_only_through_the_choke_point(self):
        block = _graph_block()
        self.assertNotIn("fetch(", block)
        self.assertIn("aiCall(", block)

    def test_the_canvas_brings_no_library(self):
        block = _graph_block()
        for forbidden in ("<script", "d3.", "cytoscape", "vis.", "mermaid",
                          "require("):
            self.assertNotIn(forbidden, block)

    def test_every_class_the_canvas_wears_has_a_rule(self):
        worn = set()
        for literal in re.findall(r'class: "([^"]+)"', _graph_block()):
            for token in literal.replace("+", " ").split():
                if token.startswith(("ai-g-", "ai-goal", "ai-mini",
                                     "ai-leg")):
                    worn.add(token)
        self.assertGreater(len(worn), 8,
                           "only %d canvas classes found, so this reader "
                           "has stopped finding them" % len(worn))
        styled = set(re.findall(r"\.([a-z][a-z0-9-]*)",
                                re.sub(r"/\*.*?\*/", "", self.css,
                                       flags=re.S)))
        self.assertEqual(sorted(worn - styled), [],
                         "the canvas wears classes no rule draws")

    def test_the_kinds_and_the_accents_the_layout_sends_are_all_drawn(self):
        from software.agent import graph
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        for kind in graph.NODE_KINDS:
            self.assertIn(".k-%s" % kind, rules,
                          "the canvas draws a %s node and the sheet has no "
                          "rule for it" % kind)
        for accent in sorted({n["accent"] for n in self.layout["nodes"]}):
            self.assertIn(".a-%s" % accent, rules)
        for family in graph.FAMILIES:
            self.assertIn(".f-%s" % family["id"], rules)


# ── The Goals band, built and walked ──
#
# A goal is operator work, so it belongs beside the findings rather than
# inside the canvas's chrome. These run the band's own builders under node
# against a DOM stub thin enough to read: `h()` writes through
# `textContent` and nothing else, and walking the tree it produces is the
# only way to claim that a goal whose text is markup arrives as text.

_DOM_STUB = r"""
const made = [];
class El {
  constructor(tag){
    this.tagName = String(tag || 'div').toUpperCase();
    this.className = ''; this.children = []; this.attrs = {};
    this.style = {setProperty: function(){}};
    this._text = ''; this.events = [];
    this.value = ''; this.checked = false; this.disabled = false;
    this.clientWidth = 800; this.clientHeight = 360;
    const self = this;
    const worn = new Set();
    this.classList = {
      add: function(c){ worn.add(c); },
      remove: function(c){ worn.delete(c); },
      contains: function(c){ return worn.has(c); },
      toggle: function(c, on){ if(on) worn.add(c); else worn.delete(c); },
    };
  }
  set textContent(v){ this._text = String(v); this.children = []; }
  get textContent(){ return this._text; }
  setAttribute(k, v){ this.attrs[k] = String(v); }
  getAttribute(k){ return this.attrs[k] == null ? null : this.attrs[k]; }
  appendChild(c){ this.children.push(c); c.parentElement = this; return c; }
  addEventListener(name, fn){ this.events.push(name); this['on' + name] = fn; }
  removeEventListener(){}
  getBoundingClientRect(){ return {left: 0, top: 0, width: 800, height: 360}; }
  querySelector(){ return null; }
  querySelectorAll(){ return []; }
  focus(){}
  contains(){ return false; }
}
const document = {
  createElement: function(t){ const e = new El(t); made.push(e); return e; },
  createElementNS: function(ns, t){ const e = new El(t); made.push(e); return e; },
  createTextNode: function(s){
    return {nodeType: 3, tagName: '#text', textContent: String(s),
            children: []};
  },
  getElementById: function(){ return null; },
  querySelector: function(){ return null; },
  querySelectorAll: function(){ return []; },
  activeElement: null,
  addEventListener: function(){}, removeEventListener: function(){},
};
const window = {innerHeight: 900, addEventListener: function(){}};
const guard = function(fn){ return fn; };
const report = function(){};
const notify = function(){};
const sent = [];
const aiCall = async function(path, opts){
  sent.push({path: path, body: (opts || {}).body || null,
             method: (opts || {}).method || 'GET'});
  return {ok: true, status: 200, data: {goals: [], counts: {}}};
};
const reasonOf = function(){ return 'no'; };
function tree(el){
  if(el == null || el === false) return null;
  if(el.nodeType === 3) return {tag: '#text', text: el.textContent};
  return {tag: el.tagName, cls: el.className, attrs: el.attrs,
          text: el._text, kids: (el.children || []).map(tree)};
}
function texts(node, out){
  out = out || [];
  if(!node) return out;
  if(node.text) out.push(node.text);
  (node.kids || []).forEach(function(k){ texts(k, out); });
  return out;
}
function tags(node, out){
  out = out || [];
  if(!node) return out;
  if(node.tag) out.push(node.tag);
  (node.kids || []).forEach(function(k){ tags(k, out); });
  return out;
}
"""


def _run_with_dom(names, consts, call, extra=""):
    """Run agent.js builders under node against the stub above."""
    import subprocess

    from software.tests.test_agent_views import _const, _function

    script = (_DOM_STUB + extra
              + "".join(_const(c) for c in consts)
              + "".join(_function(n) for n in names)
              + "process.stdout.write(JSON.stringify(%s));\n" % call)
    done = subprocess.run(["node", "-e", script], capture_output=True,
                          text=True, timeout=30)
    if done.returncode != 0:
        raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout)


_NASTY = "<img src=x onerror=1>|`\nsecond line"


def _goal(**over):
    row = {"id": 7, "run_id": 4, "text": "Prove the public FTP service",
           "state": "open", "note": None, "set_by": "operator",
           "created_at": "2026-12-07T09:00:00+00:00", "decided_at": None,
           "scope": "run", "citations": [], "served_by": [],
           "served_capped": False}
    row.update(over)
    # The service always sends the true total; a fixture that named a
    # list and left the count at zero would be a shape the band never
    # sees, and the band reads the count.
    if "served_count" not in over:
        row["served_count"] = len(row["served_by"])
    return row


def _goals_answer(*goals):
    from software.agent import views
    from software.agent.store import queries
    counts = {state: 0 for state in queries.GOAL_STATES}
    for goal in goals:
        counts[goal["state"]] = counts.get(goal["state"], 0) + 1
    return {"run_id": 4, "goals": list(goals), "counts": counts,
            "states": list(queries.GOAL_STATES),
            "citation_kinds": list(queries.CITATION_KINDS),
            # From the module, not typed out: the band shows this
            # sentence beside a dispatched task, and a copy here could
            # pass while the page showed something else.
            "served_basis": views.GOAL_LINK_BASIS,
            "served_note": views.GOAL_LINK_NOTE,
            "served_cap": views.SERVED_CAP, "gaps": []}


def _goals_block():
    """The Goals band's own stretch of agent.js, between two headings."""
    js = AGENT_JS.read_text()
    start = js.index("// \u2500\u2500 Goals, where their evidence is")
    end = js.index("// \u2500\u2500 The findings \u2500\u2500", start)
    return js[start:end]


class TestTheGoalsBand(unittest.TestCase):
    BAND = ["goalsBand", "goalRow", "goalServed", "goalAddRow",
            "goalCiteControl", "goalScopeLabel", "goalStateChip",
            "goalsSummary", "goalShort", "pick", "h", "addKids"]
    CONSTS = ["GOAL_STATES", "GOAL_HELP", "GOAL_SHORT"]

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()

    def band(self, answer, extra=""):
        return _run_with_dom(
            self.BAND, self.CONSTS,
            "tree(goalsBand({rid: 4, goals: %s, goalText: %s, goalNote: \"\","
            " goalBusy: false, goalScope: \"run\", citing: {}}, new El(\"div\")))"
            % (json.dumps(answer), json.dumps(extra)))

    def test_the_findings_tab_no_longer_carries_the_whole_band(self):
        from software.tests.test_agent_views import _function
        draw = _function("drawFindings")
        self.assertNotIn("goalsBand(", draw,
                         "the list and the writing of a goal moved to the "
                         "Goals tab; what stays here is the per-row cite "
                         "control, because a goal is answered while its "
                         "evidence is being read")

    def test_the_findings_tab_still_reads_the_goals_for_its_cite_control(self):
        from software.tests.test_agent_views import _function
        self.assertIn("loadGoals(", _function("drawFindings"),
                      "without the goals the per-row cite control has "
                      "nothing to offer, and citing silently disappears")

    def test_the_finding_row_still_offers_the_one_click_cite(self):
        from software.tests.test_agent_views import _function
        self.assertIn("goalCiteControl(", _function("findingRow"))

    def test_the_goals_tab_prefers_a_freshly_read_answer_over_the_poll(self):
        # Answering a goal re-reads it through loadGoals, which writes
        # v.goals. The tab's own poll carries v.data. Drawing v.data
        # unconditionally would throw the answer away and show the state
        # the goal had a moment ago.
        from software.tests.test_agent_views import _run_in_node
        old = {"goals": [{"id": 1, "state": "open"}]}
        new = {"goals": [{"id": 1, "state": "met"}]}
        out = _run_in_node(
            ["goalsAnswerFor"], [],
            "[goalsAnswerFor({kind: \"goals\", data: %s, goals: %s}),"
            " goalsAnswerFor({kind: \"goals\", data: %s, goals: null})]"
            % (json.dumps(old), json.dumps(new), json.dumps(old)))
        self.assertEqual(out[0]["goals"][0]["state"], "met")
        self.assertEqual(out[1]["goals"][0]["state"], "open")

    def test_the_band_draws_a_goal_with_its_state_and_its_citations(self):
        answer = _goals_answer(_goal(
            state="met", decided_at="2026-12-07T10:00:00+00:00",
            citations=[{"id": 1, "kind": "finding", "ref_id": 3,
                        "run_id": 4, "label": "service \u00b7 10.0.1.5",
                        "present": True},
                       {"id": 2, "kind": "task", "ref_id": 9, "run_id": 9,
                        "label": None, "present": False}]))
        shown = " ".join(_run_with_dom(
            self.BAND, self.CONSTS,
            "texts(tree(goalsBand({rid: 4, goals: %s, goalText: \"\","
            " goalNote: \"\", goalBusy: false, goalScope: \"run\", citing: {}},"
            " new El(\"div\"))))" % json.dumps(answer)))
        self.assertIn("Prove the public FTP service", shown)
        self.assertIn("met", shown)
        self.assertIn("service \u00b7 10.0.1.5", shown)
        self.assertIn("no longer", shown.lower(),
                      "a citation whose row is gone is not said to be gone")

    def test_a_state_the_service_refuses_is_not_offered(self):
        from software.agent.store import queries
        offered = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalsBand({rid: 4, goals: %s,"
            " goalText: \"\", goalNote: \"\", goalBusy: false,"
            " goalScope: \"run\", citing: {}}, new El(\"div\")));"
            " const out = []; (function walk(n){ if(!n) return;"
            "   if(n.tag === 'OPTION' && n.attrs && n.attrs.value)"
            "     out.push(n.attrs.value);"
            "   (n.kids||[]).forEach(walk); })(t); return out; })()"
            % json.dumps(_goals_answer(_goal())))
        for state in queries.GOAL_STATES:
            self.assertIn(state, offered)
        for refused in ("partially", "done", "unmet"):
            self.assertNotIn(refused, offered)

    def test_a_typed_goal_survives_a_poll(self):
        # The same guarantee v.notes has: the typed text is in the view's
        # state, and the band reads it back from there when it is rebuilt.
        from software.tests.test_agent_views import _function
        adder = _function("goalAddRow")
        self.assertIn("v.goalText", adder)
        self.assertIn("v.goalNote", adder)
        # And the input handler does not redraw, so a poll arriving
        # mid-sentence cannot move the caret either.
        self.assertNotIn("renderView(", adder)
        self.assertIn("goalText:", _function("newView"))
        shown = self.band(_goals_answer(), extra="half a sentence")
        self.assertIn("half a sentence", json.dumps(shown),
                      "the band does not put the typed text back in its "
                      "field, so a poll loses it")

    def test_goal_text_from_the_target_network_never_reaches_inner_html(self):
        # Review Focus 3. A goal's text is the operator's, but a citation
        # label carries a hostname and a finding type, and both ride the
        # same path to the screen.
        answer = _goals_answer(_goal(text=_NASTY, citations=[
            {"id": 1, "kind": "finding", "ref_id": 3, "run_id": 4,
             "label": _NASTY, "present": True}],
            served_by=[{"id": 5, "run_id": 4, "name": _NASTY,
                        "status": "completed", "phase": 1}]))
        walked = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalsBand({rid: 4, goals: %s,"
            " goalText: \"\", goalNote: \"\", goalBusy: false,"
            " goalScope: \"run\", citing: {}}, new El(\"div\")));"
            " return {texts: texts(t), tags: tags(t)}; })()"
            % json.dumps(answer))
        self.assertTrue(any(_NASTY in t for t in walked["texts"]),
                        "the goal's own text never reaches the screen")
        self.assertNotIn("IMG", walked["tags"],
                         "an element was built out of the goal's text")
        code = re.sub(r"//.*$", "", _goals_block(), flags=re.M)
        self.assertFalse("innerHTML" in code)

    def test_the_band_lists_the_tasks_dispatched_for_a_goal_apart(self):
        """The orchestrator's record, in its own row and not among the cites.

        A citation carries a remove button because the operator drew it.
        A task here named the goal in `tasks.goal_id` when it was
        dispatched, so there is nothing to remove -- and a reader must be
        able to tell the two rows apart without reading them.
        """
        from software.agent import views

        answer = _goals_answer(_goal(
            citations=[{"id": 1, "kind": "finding", "ref_id": 3, "run_id": 4,
                        "label": "service \u00b7 10.0.1.5", "present": True}],
            served_by=[{"id": 11, "run_id": 4, "name": "banner grab",
                        "status": "completed", "phase": 1}]))
        walked = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalsBand({rid: 4, goals: %s,"
            " goalText: \"\", goalNote: \"\", goalBusy: false,"
            " goalScope: \"run\", citing: {}}, new El(\"div\")));"
            " const out = []; (function walk(n){ if(!n) return;"
            "   if(n.cls) out.push({cls: n.cls, texts: texts(n)});"
            "   (n.kids||[]).forEach(walk); })(t); return out; })()"
            % json.dumps(answer))
        served = [b for b in walked if b["cls"] == "ai-goal-served"]
        cites = [b for b in walked if b["cls"] == "ai-goal-cites"]
        self.assertEqual(len(served), 1, "the band draws no served row")
        self.assertEqual(len(cites), 1)
        said = " ".join(served[0]["texts"])
        self.assertIn("banner grab", said)
        self.assertIn("#11", said)
        self.assertIn(views.GOAL_LINK_BASIS, said)
        # The two never share a box, so the citation's remove button
        # cannot appear beside a task that was dispatched.
        self.assertNotIn("service \u00b7 10.0.1.5", said)
        self.assertNotIn("banner grab", " ".join(cites[0]["texts"]))

    def test_a_goal_no_task_was_dispatched_for_says_so(self):
        walked = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalsBand({rid: 4, goals: %s,"
            " goalText: \"\", goalNote: \"\", goalBusy: false,"
            " goalScope: \"run\", citing: {}}, new El(\"div\")));"
            " const out = []; (function walk(n){ if(!n) return;"
            "   if(n.cls === 'ai-goal-served') out.push(texts(n));"
            "   (n.kids||[]).forEach(walk); })(t); return out; })()"
            % json.dumps(_goals_answer(_goal())))
        self.assertEqual(len(walked), 1)
        self.assertIn("no task names this goal", " ".join(walked[0]))

    def test_the_store_wide_band_says_which_campaign_served_a_goal(self):
        """An engagement goal's tasks reach across campaigns.

        Read with no run in hand -- `Across all campaigns` -- a chip that
        did not say which run would read as this campaign's row, which is
        the same shape the report's citation cell guards.
        """
        answer = _goals_answer(_goal(
            run_id=None, scope="engagement",
            served_by=[{"id": 11, "run_id": 4, "name": "mine",
                        "status": "completed", "phase": 1},
                       {"id": 12, "run_id": 9, "name": "theirs",
                        "status": "completed", "phase": 1}]))
        def band(rid):
            return " ".join(_run_with_dom(
                self.BAND, self.CONSTS,
                "(function(){ const t = tree(goalsBand({rid: %s, goals: %s,"
                " goalText: \"\", goalNote: \"\", goalBusy: false,"
                " goalScope: \"run\", citing: {}}, new El(\"div\")));"
                " const out = []; (function walk(n){ if(!n) return;"
                "   if(n.cls === 'ai-goal-served') out.push(texts(n));"
                "   (n.kids||[]).forEach(walk); })(t); return out[0]; })()"
                % (rid, json.dumps(answer))))
        across = band("null")
        self.assertIn("run 4", across)
        self.assertIn("run 9", across)
        # One run's own band answers for one run, so it says no run at
        # all: every task in it belongs to the campaign being read.
        self.assertNotIn("run 4", band("4"))

    def test_a_capped_served_list_says_how_much_it_is_not_showing(self):
        """The row that reports the work may not under-report it.

        The answer caps the list at `views.SERVED_CAP` and carries the
        true total; a band that printed only the list would say a
        campaign dispatched twenty tasks for a goal it dispatched two
        hundred for.
        """
        from software.agent import views

        shown = [{"id": 100 + i, "run_id": 4, "name": "task %d" % i,
                  "status": "completed", "phase": 1}
                 for i in range(views.SERVED_CAP)]
        answer = _goals_answer(_goal(served_by=shown, served_count=200,
                                     served_capped=True))
        said = " ".join(_run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalsBand({rid: 4, goals: %s,"
            " goalText: \"\", goalNote: \"\", goalBusy: false,"
            " goalScope: \"run\", citing: {}}, new El(\"div\")));"
            " const out = []; (function walk(n){ if(!n) return;"
            "   if(n.cls === 'ai-goal-served') out.push(texts(n));"
            "   (n.kids||[]).forEach(walk); })(t); return out[0]; })()"
            % json.dumps(answer)))
        self.assertIn("and %d more, of 200 in all" % (200 - views.SERVED_CAP),
                      said)

    def test_the_band_no_longer_claims_the_model_is_not_told(self):
        """The one sentence this round moved, where the page said it.

        The brief now quotes the goals in scope, so a band still reading
        "the model is never told them" would be the page disagreeing with
        the campaign. What stays is the property that holds: nothing
        derives a state, and no tool can write one.

        Read off the rendered text and not the source, because the source
        wraps the sentence across two string literals and a grep would
        pass on a page that said anything at all.
        """
        self.assertNotIn("never told", _goals_block(),
                         "the Goals band still tells the operator the model "
                         "is not told the goals")
        said = " ".join(_run_with_dom(
            self.BAND, self.CONSTS,
            "texts(tree(goalsBand({rid: 4, goals: %s, goalText: \"\","
            " goalNote: \"\", goalBusy: false, goalScope: \"run\","
            " citing: {}}, new El(\"div\"))))" % json.dumps(_goals_answer())))
        self.assertIn("no tool can write one", said)
        self.assertIn("nothing derives one from the rows", said)
        self.assertNotIn("never told", said)

    def test_citing_the_row_being_read_is_one_click(self):
        from software.tests.test_agent_views import _function
        row = _function("findingRow")
        self.assertIn("goalCiteControl(", row)
        # With one goal in scope the control is a button, so citing the
        # row being read is a single click and not a menu.
        one = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalCiteControl({rid: 4, goals: %s,"
            " citing: {}}, new El(\"div\"), {id: 3, run_id: 4}));"
            " return {tags: tags(t), texts: texts(t)}; })()"
            % json.dumps(_goals_answer(_goal())))
        self.assertIn("BUTTON", one["tags"])
        self.assertNotIn("SELECT", one["tags"])
        self.assertTrue(any("ite" in t for t in one["texts"]),
                        "the control does not say what it does: %r"
                        % one["texts"])

    def test_with_several_goals_the_control_names_each_one(self):
        many = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalCiteControl({rid: 4, goals: %s,"
            " citing: {}}, new El(\"div\"), {id: 3, run_id: 4}));"
            " return {tags: tags(t), texts: texts(t)}; })()"
            % json.dumps(_goals_answer(
                _goal(), _goal(id=8, text="Reach the domain controller"))))
        self.assertIn("SELECT", many["tags"])
        self.assertTrue(any("domain controller" in t
                            for t in many["texts"]))

    def test_the_cite_control_offers_only_goals_that_may_cite_this_row(self):
        # Found by the final review: in the store-wide findings panel the
        # control listed every goal in the store, including goals pinned
        # to other campaigns, whose only possible answer is the service's
        # 400 for a read across engagements.
        answer = _goals_answer(
            _goal(id=7, run_id=4, scope="run", text="this run's"),
            _goal(id=8, run_id=9, scope="run", text="another run's"),
            _goal(id=9, run_id=None, scope="engagement",
                  text="the engagement's"))
        shown = _run_with_dom(
            self.BAND, self.CONSTS,
            "(function(){ const t = tree(goalCiteControl({rid: null,"
            " goals: %s, citing: {}}, new El(\"div\"), {id: 3, run_id: 4}));"
            " return texts(t); })()" % json.dumps(answer))
        joined = " ".join(shown)
        self.assertIn("this run's", joined)
        self.assertIn("the engagement's", joined)
        self.assertNotIn("another run's", joined,
                         "the control offers a goal pinned to run 9 for a "
                         "finding of run 4")

    def test_a_refresh_rereads_the_goals(self):
        # Found by the final review: the band was read once per view and
        # never again, so a goal answered on the canvas left it stale and
        # the Refresh button in the panel's own bar did not help.
        got = _run_with_dom(
            ["viewBar", "viewTitle", "tabStrip", "h", "addKids"],
            ["TAB_LABELS", "TAB_HELP", "TABS"],
            "(function(){ const v = {rid: 4, kind: 'findings', panel: true,"
            " goals: {goals: []}, loading: false};"
            " const bar = viewBar(v, new El('div'));"
            " let hit = null;"
            " (function walk(e){ if(!e || !e.children) return;"
            "   if(e.tagName === 'BUTTON' && e._text === 'Refresh') hit = e;"
            "   e.children.forEach(walk); })(bar);"
            " if(!hit) return {found: false};"
            " hit.onclick();"
            " return {found: true, goals: v.goals}; })()",
            extra="const markTabs = function(){};\n"
                  "const loadView = async function(){ return {ok: true}; };\n")
        self.assertTrue(got["found"], "the panel's bar has no Refresh button")
        self.assertIsNone(got["goals"],
                          "Refresh does not drop the goals, so the band "
                          "stays as it was")

    def test_the_control_is_absent_until_a_goal_exists(self):
        # A cite button with nothing to cite to would be a control that
        # can only report that there is nothing to do.
        none = _run_with_dom(
            self.BAND, self.CONSTS,
            "String(goalCiteControl({rid: 4, goals: %s, citing: {}},"
            " new El(\"div\"), {id: 3, run_id: 4}))"
            % json.dumps(_goals_answer()))
        self.assertEqual(none, "null")

    def test_the_band_and_the_canvas_write_through_one_function(self):
        from software.tests.test_agent_views import _function
        writer = _function("goalWrite")
        self.assertIn("aiCall(", writer)
        self.assertIn('"goals/"', writer)
        for caller in ("goalSet", "setGoalState"):
            self.assertIn("goalWrite(", _function(caller), caller)

    def test_the_goals_are_fetched_from_their_own_route(self):
        from software.tests.test_agent_views import _function
        loader = _function("loadGoals")
        self.assertIn("aiCall(", loader)
        self.assertIn('"goals', loader)
        self.assertIn("run_id=", loader)

    def test_every_class_the_band_wears_has_a_rule(self):
        worn = set()
        for literal in re.findall(r'class: "([^"]+)"', _goals_block()):
            for token in literal.replace("+", " ").split():
                if token.startswith("ai-goal"):
                    worn.add(token)
        self.assertGreater(len(worn), 5,
                           "only %d band classes found" % len(worn))
        styled = set(re.findall(r"\.([a-z][a-z0-9-]*)",
                                re.sub(r"/\*.*?\*/", "",
                                       AGENT_CSS.read_text(), flags=re.S)))
        self.assertEqual(sorted(worn - styled), [])


class TestTheServiceIsAViewToo(unittest.TestCase):
    """The service panel was a link in the chooser, not a view in it.

    Its content is as much a view of the agent as the other six -- the
    state, which link answers, the capability tier, the OpSec warnings,
    the running and the finished campaigns. It sat in the shared side
    panel only because it was never a tab.
    """

    def test_the_strip_carries_a_seventh_tab(self):
        from software.tests.test_agent_views import _js_list
        self.assertIn("service", _js_list("TABS"))

    def test_it_has_a_label_and_a_sentence_that_says_what_it_is_not(self):
        from software.tests.test_agent_views import _const
        self.assertIn('service: "Service"', _const("TAB_LABELS"))
        help_text = _const("TAB_HELP")
        self.assertRegex(help_text, r"service:\s*\"[^\"]{20,}\"")
        # It reads /status, not the store: it has no run and no cap, and
        # it says the same thing whichever campaign is on the surface. A
        # sentence that promised a run's view would be a lie.
        at = help_text.index("service:")
        self.assertRegex(help_text[at:at + 160], r"service|chain|now",
                         "the sentence does not say this is the service "
                         "rather than a reading of one campaign")

    def test_one_builder_serves_the_tab_and_the_panel(self):
        from software.tests.test_agent_views import _function
        self.assertIn("drawService", _function("drawService"),
                      "the panel still has its own inline builder, so the "
                      "tab and the panel can drift apart")
        self.assertIn("drawService(", _function("renderView"))

    def test_the_tab_reads_the_status_route(self):
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(["viewRoute"], [],
                           "[viewRoute({rid: 4, kind: \"service\"}),"
                           " viewRoute({rid: null, kind: \"service\"})]")
        self.assertEqual(out, ["status", "status"],
                         "the service is the same answer whichever "
                         "campaign is on the surface")


class TestTheWindowsCanBeArranged(unittest.TestCase):
    """The eye's third section, and the handles that follow it.

    Four arrangements, all of them an order and a number in the sheet,
    because the pane is already a row above `.terminal-split` in the flex
    column `.terminal-wrap`. Side by side is not here: it needs the AI
    surface inside that row, which is markup in server.py and raises the
    question of where the beacon panel then goes.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()
        cls.css = AGENT_CSS.read_text()

    def test_the_canvas_grows_into_the_region_instead_of_its_minimum(self):
        # `.ai-view` scrolls. Inside an auto-overflow box a child's
        # `flex:1` has no definite free space to divide, so the canvas
        # resolved against its own min-height and everything below it
        # sat as leftover -- a 200px drawing under a 370px empty band.
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        at = rules.index(".ai-view{")
        view = rules[at:rules.index("}", at)]
        self.assertIn("flex-direction:column", view,
                      "the view is not a column, so nothing inside it "
                      "can be given a share of its height")
        # And the inline style that shows it has to agree: "block" would
        # override the column and put the canvas back on its minimum.
        from software.tests.test_agent_views import _function
        shown = _function("renderPaneHead")
        at = shown.index("view.style.display")
        stmt = shown[at:shown.index(";", at)]
        self.assertIn('"flex"', stmt)
        self.assertNotIn('"block"', stmt,
                         "the inline style overrides the column, so the "
                         "canvas is back on its own minimum")

    def test_what_the_store_does_not_carry_does_not_reserve_the_room(self):
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        self.assertIn(".ai-v-body>.ai-v-group{flex:none}", rules,
                      "the gap footer can still take a share of the "
                      "height the drawing needs")

    def test_the_chooser_offers_the_campaign_configuration(self):
        # The form is the one door the eye was missing: it answered what
        # is shown, how the windows sit and which campaign, and left the
        # thing that *makes* a campaign on a button somewhere else.
        from software.tests.test_agent_views import _function
        card = _function("viewChooserCard")
        self.assertIn("agentOpenFullAutoForm(", card,
                      "no way to reach the configuration from the eye")
        self.assertIn("agentOpenPanel(", card,
                      "no way to reach the service panel either, so the "
                      "OpSec warnings and the finished runs stay hidden "
                      "behind a button that now toggles instead")

    def test_the_configuration_row_says_what_it_opens(self):
        from software.tests.test_agent_views import _function
        card = _function("viewChooserCard")
        for said in ("Automated Attack", "Service panel"):
            with self.subTest(said=said):
                self.assertIn(said, card)

    def test_the_four_arrangements_are_named_once(self):
        from software.tests.test_agent_views import _js_list
        self.assertEqual(_js_list("LAYOUTS"),
                         ["ai-over-console", "console-over-ai",
                          "console-only", "ai-only"])

    def test_each_arrangement_has_a_class_and_a_rule(self):
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(["layoutClass"], ["LAYOUTS"],
                           "LAYOUTS.map(layoutClass)")
        self.assertEqual(out, ["lay-ai-over-console", "lay-console-over-ai",
                               "lay-console-only", "lay-ai-only"])
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        for cls in out:
            with self.subTest(cls=cls):
                self.assertIn("." + cls, rules,
                              "%s is offered and styles nothing" % cls)

    def test_an_unknown_or_missing_choice_falls_back_to_the_shipped_one(self):
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(["layoutOrDefault"], ["LAYOUTS"],
                           "[layoutOrDefault(null), layoutOrDefault(\"\"),"
                           " layoutOrDefault(\"sideways\"),"
                           " layoutOrDefault(\"ai-only\")]")
        self.assertEqual(out, ["ai-over-console", "ai-over-console",
                               "ai-over-console", "ai-only"])

    def test_the_choice_is_remembered_and_carries_nothing_else(self):
        from software.tests.test_agent_views import _function
        setter = _function("setLayout")
        self.assertIn("localStorage", setter,
                      "the arrangement is forgotten on reload")
        # One key, one string. The token lives in sessionStorage and is
        # per-tab on purpose; nothing about it belongs here.
        self.assertNotIn("JSON.stringify", setter)
        self.assertNotIn("raccoon_token", setter)

    def test_the_grip_no_longer_clamps_below_its_own_default(self):
        # dragGrip clamped to window.innerHeight * 0.6 while the default
        # became 66% of the region, so the handle could only ever make
        # the pane smaller than it already was.
        from software.tests.test_agent_views import _function
        self.assertNotIn("innerHeight * 0.6", _function("dragGrip"),
                         "the handle still cannot drag the pane past the "
                         "height it starts at")

    def test_both_handles_are_visible_before_they_are_touched(self):
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        at = rules.index(".ai-grip::after")
        resting = rules[at:rules.index("}", at)]
        self.assertRegex(resting, r"width:\s*(100%|\d{3,})",
                         "the handle is a 48px hint in the middle of a "
                         "1400px edge, which is why it is never found")


class TestTheViewChooser(unittest.TestCase):
    """The eye: which view, and of which run, with a sentence each.

    The thumbnails are drawn from answers already in hand -- `renderView`
    records the bars it could draw as it draws the view -- because six
    fetches on opening a chooser is the mistake the findings cap was
    measured for. A view never opened says so instead of showing an
    invented picture.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()
        cls.css = AGENT_CSS.read_text()

    def test_the_eye_does_not_wait_for_a_campaign_to_be_followed(self):
        # The chooser's second half is "of which campaign", so the one
        # moment it is most needed is when nothing is on the surface yet.
        # mountAll returns early when A.rid is null, so anything mounted
        # after that guard is unreachable until the operator has already
        # done the thing the chooser replaces.
        from software.tests.test_agent_views import _function
        body = _function("mountAll")
        guard = body.index("A.rid == null")
        self.assertLess(body.index("mountEye()"), guard,
                        "the eye is mounted after the no-run guard, so it "
                        "appears only once Show has already been pressed")

    def test_without_a_campaign_the_view_rows_say_so_instead_of_pretending(self):
        from software.tests.test_agent_views import _function
        card = _function("viewChooserCard")
        self.assertIn("A.rid == null", card,
                      "the chooser offers six views with nothing to show "
                      "them from, and clicking one does nothing")

    def test_every_view_offers_a_row_with_its_own_sentence(self):
        from software.tests.test_agent_views import _run_in_node
        rows = _run_in_node(
            ["viewChooserRows"], ["TABS", "TAB_LABELS", "TAB_HELP"],
            "viewChooserRows({}, \"graph\")")
        self.assertEqual([r["kind"] for r in rows],
                         ["stream", "goals", "graph", "path", "findings",
                          "llm",
                          "service"])
        for row in rows:
            with self.subTest(kind=row["kind"]):
                self.assertTrue(row["label"])
                self.assertGreater(len(row["help"]), 20,
                                   "no sentence for %s" % row["kind"])
        self.assertEqual([r["kind"] for r in rows if r["current"]], ["graph"])

    def test_a_view_never_opened_says_so_rather_than_showing_a_picture(self):
        from software.tests.test_agent_views import _run_in_node
        rows = _run_in_node(
            ["viewChooserRows"], ["TABS", "TAB_LABELS", "TAB_HELP"],
            "viewChooserRows({}, \"stream\")")
        for row in rows:
            with self.subTest(kind=row["kind"]):
                self.assertIsNone(row["bars"])

    def test_a_view_in_hand_draws_its_own_bars(self):
        from software.tests.test_agent_views import _run_in_node
        held = {"goals": [{"w": 60, "cls": "s-met"},
                          {"w": 30, "cls": "s-open"}]}
        rows = _run_in_node(
            ["viewChooserRows"], ["TABS", "TAB_LABELS", "TAB_HELP"],
            "viewChooserRows(%s, \"graph\")" % json.dumps(held))
        goals = [r for r in rows if r["kind"] == "goals"][0]
        self.assertEqual(len(goals["bars"]), 2)
        self.assertEqual(goals["bars"][0]["cls"], "s-met")

    def test_the_bars_come_from_the_answer_and_are_capped(self):
        from software.tests.test_agent_views import _run_in_node
        answer = {"goals": [{"state": "met"}, {"state": "open"},
                            {"state": "missed"}]}
        bars = _run_in_node(["thumbBars"], ["THUMB_CAP"],
                            "thumbBars(\"goals\", %s)" % json.dumps(answer))
        self.assertEqual([b["cls"] for b in bars],
                         ["s-met", "s-open", "s-missed"])
        many = {"goals": [{"state": "open"}] * 40}
        capped = _run_in_node(["thumbBars"], ["THUMB_CAP"],
                              "thumbBars(\"goals\", %s)" % json.dumps(many))
        self.assertLessEqual(len(capped), 12,
                             "a thumbnail with forty bars is a smear")

    def test_an_answer_with_nothing_in_it_draws_nothing(self):
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(["thumbBars"], ["THUMB_CAP"],
                           "[thumbBars(\"goals\", {goals: []}),"
                           " thumbBars(\"goals\", null),"
                           " thumbBars(\"stream\", {})]")
        self.assertEqual(out, [None, None, None])

    def test_drawing_a_view_records_what_the_chooser_can_show(self):
        from software.tests.test_agent_views import _function
        self.assertIn("thumbBars(", _function("renderView"),
                      "nothing records the bars, so every row in the "
                      "chooser would be blank forever")

    def test_the_eye_uses_the_icon_the_page_already_has(self):
        # By reference into the page's own sprite, not by drawing a second
        # eye and not through ico(), which returns markup and would want
        # innerHTML -- and nothing in this file goes near innerHTML.
        self.assertIn('"#i-eye"', self.js)
        self.assertNotIn("eye.innerHTML", self.js)

    def test_the_chooser_keeps_the_word_show_for_a_run(self):
        from software.tests.test_agent_views import _function
        self.assertIn("Show", _function("viewChooserRuns"),
                      "two documentation tests pin the word, and the "
                      "operator's habit is worth more than a rename")

    def test_every_floating_surface_in_this_sheet_blurs_what_is_behind(self):
        # The wallpaper shows through anything that does not, which is how
        # the chooser first shipped: a raccoon behind six lines of text.
        #
        # A hand list, and worth saying why: there is no cheap property in
        # the sheet that separates a floating surface from an inline one --
        # `.ai-presets select` reads a surface tone too and must not blur.
        # So a fifth surface added later is absent from this list rather
        # than red, which is the weakness the 2026-12-05 rulings named as
        # "23 panes by hand". It is named here so the next reader sees it.
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        for pane in (".ai-pane{", ".ai-drawer{", ".ai-pick{"):
            with self.subTest(pane=pane):
                at = rules.index(pane)
                body = rules[at:rules.index("}", at)]
                self.assertRegex(body, r"background:var\(--",
                                 "%s reads no surface tone" % pane)
                self.assertIn("backdrop-filter", body,
                              "%s does not blur, so the wallpaper reads "
                              "through its text" % pane)

    def test_the_chooser_has_its_rules(self):
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        for cls in (".ai-eye", ".ai-pick", ".ai-pick-row", ".ai-pick-th"):
            with self.subTest(cls=cls):
                self.assertIn(cls, rules)


class TestThePaneToggles(unittest.TestCase):
    """Hiding the campaign surface is not letting go of the campaign.

    The pane's own `x` calls `stopWatching`: it gives up the run, and with
    it the viewport, the edge filter, the selected card and -- for a
    pinned run -- the only thing holding a finished campaign in the pane.
    A toggle built on that would lose the operator's work on every second
    click, so hiding is its own state and the `x` keeps meaning stop.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = AGENT_JS.read_text()
        cls.css = AGENT_CSS.read_text()

    def test_the_pane_carries_a_hidden_class_when_it_is_hidden(self):
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(["paneClass"], [],
                           "[paneClass(false), paneClass(true)]")
        self.assertEqual(out, ["ai-pane", "ai-pane ai-pane-hidden"])

    def test_the_hidden_class_has_a_rule(self):
        rules = re.sub(r"/\*.*?\*/", "", self.css, flags=re.S)
        self.assertIn(".ai-pane-hidden", rules)

    def test_the_toggle_neither_tears_down_nor_stops_watching(self):
        from software.tests.test_agent_views import _function
        toggle = _function("agentTogglePane")
        for forbidden in ("teardown(", "stopWatching("):
            self.assertNotIn(forbidden, toggle,
                             "the toggle calls %s, so hiding the surface "
                             "would give up the run and everything the "
                             "operator had set on it" % forbidden)

    def test_the_toggle_flips_the_flag_and_nothing_else_about_the_run(self):
        from software.tests.test_agent_views import _function
        toggle = _function("agentTogglePane")
        self.assertIn("paneHidden", toggle)
        for untouched in ("A.rid =", "A.pinned =", "A.graph", "A.paneView ="):
            self.assertNotIn(untouched, toggle,
                             "the toggle writes %s, which is state the "
                             "operator built and did not ask to lose"
                             % untouched)

    def test_the_button_toggles_when_there_is_a_campaign_to_show(self):
        from software.tests.test_agent_views import _function
        self.assertIn("agentTogglePane(", _function("agentOnButton"),
                      "the button still only opens things, so the surface "
                      "cannot be put away again")

    def test_the_view_poll_does_not_run_for_a_surface_nobody_sees(self):
        from software.tests.test_agent_views import _function
        self.assertIn("paneHidden", _function("pollView"),
                      "a hidden pane keeps asking the store every four "
                      "seconds for a drawing on no screen")

    def test_the_button_says_which_way_it_will_go(self):
        from software.tests.test_agent_views import _function
        render = _function("renderButton")
        self.assertIn("paneHidden", render,
                      "the button looks the same whether the next click "
                      "shows or hides, which is the one thing a toggle "
                      "has to say")


class TestTheGoalsTab(unittest.TestCase):
    """A sixth tab, where a goal is defined.

    The band used to sit above the findings list, and the shipped design
    said why: a goal is answered while its evidence is being read. That
    reason bought the per-row cite control, which stays. What moves is
    the list and the writing of a goal, because an operator setting up
    an engagement's objectives is not reading findings at that moment --
    they are deciding what the engagement is for.
    """

    def test_the_sixth_tab_has_a_label_and_a_sentence(self):
        from software.tests.test_agent_views import _const
        self.assertIn('goals: "Goals"', _const("TAB_LABELS"))
        self.assertRegex(_const("TAB_HELP"), r"goals:\s*\"[^\"]{20,}\"")

    def test_the_tab_reads_the_goals_route_for_a_run_and_for_the_store(self):
        from software.tests.test_agent_views import _run_in_node
        out = _run_in_node(
            ["viewRoute"], [],
            "[viewRoute({rid: 4, kind: \"goals\"}),"
            " viewRoute({rid: null, kind: \"goals\"})]")
        self.assertEqual(out, ["goals?run_id=4", "goals"])

    def test_render_view_dispatches_the_sixth_kind(self):
        from software.tests.test_agent_views import _function
        render = _function("renderView")
        self.assertIn('"goals"', render,
                      "renderView does not name the goals kind, so the "
                      "tab would fall through to the LLM view")

    def test_both_the_pane_and_the_panel_carry_the_sixth_tab(self):
        from software.tests.test_agent_views import _function
        for name in ("viewBar", "viewButtons"):
            self.assertIn('"goals"', _function(name),
                          "%s does not offer the goals tab, so a finished "
                          "run has no route to it" % name)


if __name__ == "__main__":
    unittest.main()
