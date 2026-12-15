#!/usr/bin/env python3
"""The documentation's factual tables, checked against the code.

docs/AGENT.md states numbers: capability tiers, risk profile values, the
forced scan flags, the eight actions that are never permitted, the eleven
that are gated. Those are the parts a reader will rely on and the parts
that go stale silently -- a renamed action or a changed default leaves prose
that is confidently wrong, which is worse than prose that is vague.

So this does for the documentation what test_c2_agent_gui does for the GUI's
JavaScript tables: compares them to the source of truth, and fails when they
drift. It asserts that every key and every number is *present*, not that the
surrounding sentences are unchanged -- the prose is free, the facts are not.

Expect a correct rewording to fail some of these: the operator-shell tests pin
which way each claim points, and a review measured that nine of ten
reversals fail a test and so do six correct rewordings. Every failure names
the property it holds; if the new prose still holds it, move the pin.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from software.agent import config, orchestrator, prompts
from software.agent.llm import failover, mock
from software.agent.store import db, queries  # noqa: E402
from software.agent import safety  # noqa: E402
from software.agent.executor import server_tool  # noqa: E402
from software.agent.llm import provider  # noqa: E402
from software.c2 import server as c2_server  # noqa: E402

AGENT_DOC = REPO / "docs" / "AGENT.md"
DEMO_DOC = REPO / "docs" / "C2_DEMO.md"
REDIRECTOR_DOC = REPO / "docs" / "REDIRECTOR.md"
README = REPO / "README.md"


def _rows_under(text, heading):
    """Markdown table rows in the section introduced by `heading`."""
    body = text.split(heading, 1)
    if len(body) < 2:
        raise AssertionError("no section %r" % heading)
    out = []
    for line in body[1].splitlines():
        # Any heading ends the section, not only a level-two one: a "###"
        # below it would otherwise pull the next table's rows in.
        if line.startswith("#") and out:
            break
        if line.startswith("|") and not set(line) <= set("|- :"):
            out.append(line)
    return out


class _DocCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = AGENT_DOC.read_text()

    def present(self, needle, what):
        """assertIn without printing the haystack, and across line wraps.

        Prose wraps, so a phrase that reads as one sentence is two lines in
        the file. Comparing against a whitespace-normalised copy keeps the
        test about the sentence rather than about the column it broke at.
        """
        # Case-insensitive as well: the same sentence is capitalised at the
        # start of a line and lowercase mid-sentence, and the test is about
        # the claim, not about where it happened to land.
        flat = " ".join(self.doc.split()).lower()
        self.assertTrue(" ".join(needle.split()).lower() in flat,
                        "%s: %r is not in AGENT.md" % (what, needle))

    def states_number(self, text, what):
        """Like present(), but a number must stand on its own.

        `present("2 minutes")` passed against "22 minutes of probing"
        further down the page -- an accidental substring match, so the
        cooldown figure was never actually checked. Numbers get word
        boundaries.
        """
        flat = " ".join(self.doc.split())
        self.assertRegex(flat, r"(?<![\d.])" + re.escape(text),
                         "%s: %r is not stated in AGENT.md" % (what, text))

    def absent(self, needle, what):
        self.assertTrue(needle not in self.doc, "%s: %r should not be in "
                        "AGENT.md" % (what, needle))


class TestTheCapabilityTiersAreStatedCorrectly(_DocCase):
    def test_every_tier_is_named(self):
        for tier in provider.TIER_LIMITS:
            self.present("`%s`" % tier, "capability tier")

    def test_each_tiers_turn_limits_appear_in_its_row(self):
        for tier, limits in provider.TIER_LIMITS.items():
            row = self._row_for(tier)
            for field in ("orchestrator_turns", "executor_turns",
                          "truncate_chars", "max_phase"):
                self.assertIn(str(limits[field]), row,
                              "%s: %s" % (tier, field))

    def _row_for(self, tier):
        for line in self.doc.splitlines():
            if line.startswith("|") and ("`%s`" % tier) in line:
                return line
        self.fail("no table row for tier %r" % tier)


class TestThePhasesAreStatedCorrectly(_DocCase):
    def test_every_phase_name_appears(self):
        for number, name in prompts.PHASE_NAMES.items():
            self.present(name, "phase %d" % number)

    def test_the_phase_table_uses_no_invented_name(self):
        # The GUI once called phase 3 "Credential access" and phase 4
        # "Lateral movement". Neither is a phase of this agent. The prose
        # may mention them -- the page explains that mistake on purpose --
        # but the table must not, which is why this reads the table.
        table = "\n".join(_rows_under(self.doc, "## Phases"))
        for ghost in ("Credential access", "Lateral movement"):
            self.assertNotIn(ghost, table, ghost)


class TestTheRiskProfilesAreStatedCorrectly(_DocCase):
    def test_every_profile_and_every_number_appears(self):
        rows = _rows_under(self.doc, "## Risk profiles")
        for name, values in config.RISK_PROFILES.items():
            row = next((r for r in rows
                        if r.split("|")[1].strip().strip("`") == name), None)
            self.assertIsNotNone(row, "no row for risk profile %r" % name)
            for field, value in values.items():
                # Written for a reader: 20.0 appears as "+20", -5.0 as a
                # minus sign, 0.25 as "0.25". Compare on the number.
                shown = ("%g" % value)
                candidates = {shown, "+" + shown, shown.replace("-", "\u2212")}
                self.assertTrue(any(c in row for c in candidates),
                                "%s/%s: %s not in its row" % (name, field, shown))


class TestTheOpsecProfilesAreStatedCorrectly(_DocCase):
    def test_every_profile_is_named(self):
        for name in config.OPSEC_PROFILES:
            self.present("`%s`" % name, "opsec profile")

    def test_the_yolo_promise_is_written_down(self):
        # The one sentence in this file that is load-bearing: the name
        # invites "safety off", and nine tests exist to refuse that reading.
        self.present("lifts the scan rate limits and nothing else",
                     "what yolo does")
        self.present("tier-1 actions stay blocked", "what yolo does not")


class TestTheGateListsMatchTheRiskTable(_DocCase):
    def _keys(self, tier):
        return {k for k, row in safety.RISK_TABLE.items() if row.tier == tier}

    def test_every_never_permitted_action_is_listed(self):
        for key in self._keys(safety.TIER_HARD):
            self.present("`%s`" % key, "tier-1 action")

    def test_every_gated_action_is_listed(self):
        for key in self._keys(safety.TIER_KNOCK):
            self.present("`%s`" % key, "gated action")

    def test_the_tier_one_table_has_exactly_the_tier_one_rows(self):
        # Counting the table, not parsing the prose: the sentence may be
        # rewritten, the table may not gain or lose a row silently.
        rows = _rows_under(self.doc, "### Never permitted, in any mode")
        # rows[0] is the header; the separator line is already filtered out.
        keys = {r.split("|")[1].strip().strip("`") for r in rows[1:]}
        self.assertEqual(keys, self._keys(safety.TIER_HARD))

    def test_a_tier_one_action_is_never_described_as_approvable(self):
        # The distinction the whole page rests on.
        self.present("cannot be approved", "the tier-1 promise")


class TestTheScanLimitsAreStatedCorrectly(_DocCase):
    def test_the_forced_flags_are_read_back_from_the_limiter(self):
        for program in ("nmap", "masscan", "netdiscover"):
            tokens = safety.enforce_scan_limits(
                "%s 192.0.2.1" % program).split()
            self.present(" ".join(tokens[1:-1]), "forced flags for " + program)

    def test_the_port_cap_and_the_nmap_timeout_are_the_real_numbers(self):
        self.present(str(safety.SCAN_TOP_PORTS), "the port cap")
        self.present(str(server_tool._TOOL_TIMEOUTS["nmap"]), "nmap's timeout")


class TestTheProvidersAreStatedCorrectly(_DocCase):
    def test_every_provider_the_code_accepts_is_documented(self):
        for name in provider._PROVIDERS:
            self.present("`%s`" % name, "provider")

    def test_the_shipped_config_lists_them_too(self):
        text = (REPO / "configs" / "raccoon.yaml").read_text()
        for name in provider._PROVIDERS:
            self.assertIn(name, text, name)


class TestTheUnattendedDefaultsAreStatedCorrectly(_DocCase):
    def test_every_behaviour_is_described(self):
        for name in config._UNATTENDED:
            self.present("`%s`" % name, "unattended behaviour")

    def test_the_asymmetric_default_is_explained(self):
        # Two defaults for one field is surprising, so the page has to say
        # which is which rather than leave a reader to find out.
        self.present("supervised \u2192 `pause`", "the supervised default")
        self.present("Full Automated \u2192\n`decide`",
                     "the Full Automated default")


class TestTheBudgetDefaultsAreStatedCorrectly(_DocCase):
    def test_the_numbers_match_the_form(self):
        form = config.CampaignConfig.from_form(
            {"beacons": ["b"], "scope_allow": ["10.0.0.0/24"],
             "mode": "auto"}, tier="full")
        for value in (form.max_runtime_seconds, form.max_tokens_total,
                      form.campaign_interval, form.restore_interval):
            number = int(value)
            # 500000 is written 500 000 for a reader.
            spaced = "{:,}".format(number).replace(",", " ")
            self.assertTrue(str(number) in self.doc or spaced in self.doc,
                            number)

    def test_the_approval_timeout_default_is_stated(self):
        self.present(str(int(config.AgentConfig().approval_timeout)),
                     "the approval timeout default")


class TestTheRefusalCodesAreDocumented(unittest.TestCase):
    """The page lists the vocabulary, and the vocabulary is the code's.

    A table of codes that has drifted from REFUSAL_CODES is worse than no
    table: an operator reads it as the set they can filter on. So this
    asserts the page names every code the code defines, and names no
    other.
    """

    @classmethod
    def setUpClass(cls):
        cls.doc = AGENT_DOC.read_text()

    def test_the_page_names_every_code(self):
        from software.agent import executor

        for code in executor.REFUSAL_CODES:
            with self.subTest(code=code):
                self.assertIn("`%s`" % code, self.doc)

    def test_the_page_names_no_code_the_vocabulary_does_not_have(self):
        from software.agent import executor

        body = self.doc.split("### Why a refusal happened", 1)[1]
        body = body.split("\n### ", 1)[0]
        named = set(re.findall(r"`([a-z]+(?:-[a-z]+)+)`", body))
        self.assertEqual(named - set(executor.REFUSAL_CODES), set())

    def test_the_page_says_the_two_that_cannot_happen(self):
        flat = " ".join(self.doc.split())
        self.assertIn("cannot happen today", flat)


class TestThePreviewIsDocumented(unittest.TestCase):
    """The preview's whole point is what it does *not* spend.

    An operator who believes a preview costs an approval will not use it
    in a supervised run, which is exactly the run it helps most. So the
    page has to say both halves: the route, and that asking costs nothing.
    """

    @classmethod
    def setUpClass(cls):
        cls.doc = AGENT_DOC.read_text()

    def test_the_route_is_named(self):
        self.assertIn("`POST /api/ai/campaign/<id>/preview`", self.doc)

    def test_the_page_says_it_spends_no_approval(self):
        flat = " ".join(self.doc.split()).lower()
        self.assertIn("without spending an approval", flat)

    def test_the_page_says_it_does_not_run_the_command(self):
        flat = " ".join(self.doc.split()).lower()
        self.assertIn("without running it", flat)

    def test_the_page_explains_the_third_value(self):
        # allowed: null is the one shape an operator will misread, so the
        # page has to name it rather than leave it to the JSON.
        self.assertIn("`allowed: null`", self.doc)

    def test_the_route_is_a_verb_the_proxy_forwards(self):
        # The C2 proxy forwards GET and POST only.
        self.assertNotIn("DELETE /api/ai/campaign/<id>/preview", self.doc)
        self.assertNotIn("PUT /api/ai/campaign/<id>/preview", self.doc)

    def test_the_service_really_serves_what_the_page_promises(self):
        # The page is not evidence on its own: the route has to exist.
        source = (Path(__file__).resolve().parent.parent
                  / "agent" / "service.py").read_text()
        self.assertIn('/preview"', source)
        self.assertIn("service.preview_command", source)


class TestTheFiguresExist(unittest.TestCase):
    """A broken image is a broken promise in a document about evidence."""

    def _links(self, text):
        return re.findall(r"!\[[^\]]*\]\(([^)]+)\)", text)

    def test_every_figure_in_the_agent_page_resolves(self):
        for link in self._links(AGENT_DOC.read_text()):
            self.assertTrue((AGENT_DOC.parent / link).exists(), link)

    def test_every_figure_in_the_demo_page_resolves(self):
        for link in self._links(DEMO_DOC.read_text()):
            self.assertTrue((DEMO_DOC.parent / link).exists(), link)

    def test_every_figure_in_the_readme_resolves(self):
        # The front page, where a broken image is seen first. It uses HTML
        # <img> tags as well as markdown links.
        import re as _re
        text = README.read_text()
        links = self._links(text) + _re.findall(r'<img src="([^"]+)"', text)
        for link in links:
            if link.startswith(("http://", "https://")):
                continue
            self.assertTrue((README.parent / link).exists(), link)

    def test_the_agent_page_shows_at_least_the_knock_card(self):
        # The one figure the design's own mockup is about.
        links = self._links(AGENT_DOC.read_text())
        self.assertTrue(any("knock" in link for link in links), links)


class TestTheDocumentationIsReachable(unittest.TestCase):
    def test_the_readme_points_at_the_agent_page(self):
        self.assertTrue("docs/AGENT.md" in README.read_text(),
                        "README.md does not link docs/AGENT.md")

    def test_the_demo_page_points_at_the_agent_page(self):
        self.assertTrue("AGENT.md" in DEMO_DOC.read_text(),
                        "C2_DEMO.md does not link AGENT.md")

    def test_the_agent_page_points_back_at_the_demo(self):
        self.assertTrue("C2_DEMO.md" in AGENT_DOC.read_text(),
                        "AGENT.md does not link C2_DEMO.md")


class TestTheStatusQuoPromiseIsStated(_DocCase):
    def test_the_page_says_the_c2_runs_without_a_model(self):
        # The promise an evaluator checks first, and the one the whole
        # separate-service architecture exists to keep.
        self.present("run exactly as they do today", "the status-quo promise")
        self.present("test_status_quo.py", "where to verify it")



class TestTheProofBasesAreStatedCorrectly(_DocCase):
    """Three values and no free text -- so all three have to be documented,
    and the documentation must not invent a fourth."""

    def test_every_basis_the_code_accepts_is_documented(self):
        for basis in queries.PROOF_BASES:
            self.present(basis, "proof basis")

    def _table(self):
        """The proof-basis table's rows, by its header."""
        after = self.doc.split("| `proof_basis` | means |", 1)
        self.assertEqual(len(after), 2, "the proof-basis table is gone")
        rows = []
        # lstrip: the text after the header starts with the newline that
        # ended it, so the first splitlines() element is empty and the
        # loop used to break before reading a single row.
        for line in after[1].lstrip("\n").splitlines():
            if not line.startswith("|"):
                break
            rows.append(line)
        return [r for r in rows if "---" not in r]

    def test_the_table_lists_exactly_the_three(self):
        # Scoped to the table, not the page: "inferred" also appears in the
        # report example further down, so a table row renamed to `guessed`
        # was invisible to a page-wide search for each known value.
        listed = []
        for row in self._table():
            found = re.findall(r"`([a-z-]+)`", row)
            listed.extend(found)
        self.assertEqual(sorted(listed), sorted(queries.PROOF_BASES),
                         "the table lists %s; the code accepts %s"
                         % (sorted(listed), sorted(queries.PROOF_BASES)))


class TestTheFallbackFieldsAreStatedCorrectly(_DocCase):
    """A config example that names a field the parser refuses is worse than
    no example: it is followed, and then the agent will not start."""

    def test_every_field_an_entry_takes_is_documented(self):
        for field in config._FALLBACK_FIELDS:
            self.present(field, "fallback field")

    def test_the_example_uses_no_field_the_parser_refuses(self):
        block = self.doc.split("fallbacks:", 1)[1].split("```", 1)[0]
        for key in re.findall(r"^\s*[-\s]*([a-z_]+):", block, re.M):
            self.assertIn(key, config._FALLBACK_FIELDS,
                          "the example sets %r, which an entry does not take"
                          % key)

    def test_the_literal_key_refusal_is_written_down(self):
        # The one thing someone will try, and the reason it is refused.
        self.present("api_key", "the refused literal")
        self.present("under git", "why a literal key is refused")

    def test_the_trip_and_cooldown_are_the_real_numbers(self):
        self.states_number("%d minutes"
                           % round(failover.DEFAULT_COOLDOWN / 60), "cooldown")
        self.present("twice in a row", "the trip threshold in words")
        self.assertEqual(failover.DEFAULT_TRIP_AFTER, 2,
                         "AGENT.md says 'twice in a row'; the code no longer "
                         "agrees")


class TestTheDeadlineThresholdsAreStatedCorrectly(_DocCase):
    def test_the_numbers_match_the_prompt(self):
        self.states_number(
            "%d minutes" % round(prompts._NEARLY_SPENT_SECONDS / 60),
            "the nearly-spent runtime")
        self.states_number("%d tokens" % prompts._NEARLY_SPENT_TOKENS,
                           "the nearly-spent token figure")


class TestTheReadmeSaysWhatRungFourIs(unittest.TestCase):
    """The first page an evaluator reads may not oversell this rung.

    The feature row listed four rungs as one thing. Rung 4 takes an
    authenticated host's identity on an 802.1X port, is one-shot, and
    has never been run on a switch -- so the row that invites somebody
    to turn the feature on has to say which part of it is which.
    """

    def test_the_feature_row_names_what_is_untested(self):
        row = [line for line in README.read_text().splitlines()
               if "A way out it finds itself" in line]
        self.assertEqual(len(row), 1, "the way out's feature row is gone")
        said = row[0].lower()
        for phrase in ("rungs 1 to 3 are the way out",
                       "has not been run on a switch"):
            self.assertIn(
                phrase, said,
                "the README's one line about this feature does not say "
                "%r, so somebody turns rung 4 on without reading its "
                "page: %r" % (phrase, row[0]))


class TestTheReadmeCountsTheDemoSections(unittest.TestCase):
    """The README advertised "22 sections" while the tour had 23.

    A number written once and never derived goes stale on the next
    addition, and this one is the first thing an evaluator reads.
    """

    def test_the_count_matches_the_tour(self):
        root = Path(__file__).resolve().parents[2]
        demo = (root / "docs" / "C2_DEMO.md").read_text()
        readme = (root / "README.md").read_text()
        sections = len(re.findall(r"^## \d+\. ", demo, re.M))
        found = re.search(r"\u2014 (\d+) sections covering", readme)
        self.assertIsNotNone(found, "the README no longer states a count")
        self.assertEqual(int(found.group(1)), sections)

    def test_the_badge_counts_the_figures(self):
        # Three numbers in the README now derive from the repository:
        # the section count, and the stills and GIFs in the badge. Each
        # one written by hand is one that goes stale on the next addition.
        root = Path(__file__).resolve().parents[2]
        shots = root / "docs" / "screenshots"
        readme = (root / "README.md").read_text()
        found = re.search(r"C2%20Demo-(\d+)%20stills%20%2B%20(\d+)%20GIFs",
                          readme)
        self.assertIsNotNone(found, "the README no longer counts the figures")
        self.assertEqual(int(found.group(1)),
                         len(list(shots.glob("*.png"))), "stills")
        self.assertEqual(int(found.group(2)),
                         len(list(shots.glob("*.gif"))), "GIFs")

    def test_the_tour_numbers_its_sections_consecutively(self):
        # A gap or a repeat means the table of contents and the headings
        # have drifted apart.
        root = Path(__file__).resolve().parents[2]
        demo = (root / "docs" / "C2_DEMO.md").read_text()
        numbers = [int(n) for n in re.findall(r"^## (\d+)\. ", demo, re.M)]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))


class TestTheDocsSayHowToSignIn(unittest.TestCase):
    """The page no longer carries the operator token; it asks for it.

    A reader who opens the GUI meets a prompt, so the two pages that tell
    them how to open it say what to enter and where it is kept -- and
    neither may suggest the rejected alternative, a token in the URL.
    """

    def test_both_pages_say_where_the_token_is_kept(self):
        for doc in (README, DEMO_DOC):
            text = doc.read_text()
            self.assertIn("sessionStorage", text, doc.name)
            self.assertIn("`Token:`", text, doc.name)

    def test_no_page_puts_the_token_in_a_url(self):
        for doc in (README, DEMO_DOC, AGENT_DOC):
            text = doc.read_text()
            for needle in ("?t=", "&t=", "token="):
                self.assertNotIn(needle, text, "%s in %s" % (needle, doc.name))


# ── Known limits: the findings the hardening pass left open ──
#
# Each entry is a phrase the section must carry, in the group it belongs to,
# and -- where the code can say -- a function that is True for as long as the
# finding is still open. When someone fixes one, its predicate turns False and
# the test fails until the entry is deleted from the section and from here: the
# section cannot go on calling a fixed thing open. When someone deletes an
# entry from the section, the phrase goes missing. When someone adds a bullet
# without adding it here, the count is off.
#
# The predicates are deliberately narrow. The first draft of the rate-limiting
# one matched "X-RateLimit" header values in a C2 profile example and reported
# a limiter that does not exist, so the ones that can be behavioural are:
# they send the request and look at what comes back.

_C2 = REPO / "software" / "c2"
_BEACON_KEY = bytes(range(32))
_BEACON_TOKEN = "known-limits-probe-token"


def _read(*parts):
    return REPO.joinpath(*parts).read_text()


def _config():
    return yaml.safe_load(_read("configs", "raccoon.yaml"))


class _ProbeServer:
    """A throwaway C2 on the Flask test client, with the globals put back."""

    def __enter__(self):
        self.data_dir = Path(tempfile.mkdtemp())
        self.crypto = c2_server.ServerCrypto(_BEACON_KEY)
        self.app = c2_server.create_app(self.crypto, _BEACON_TOKEN,
                                        self.data_dir)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.auth = {"Authorization": "Bearer " + _BEACON_TOKEN}
        self._clear()
        return self

    def __exit__(self, *exc):
        self._clear()

    def _clear(self):
        for store in (c2_server.agents, c2_server.task_queues,
                      c2_server.history, c2_server.results):
            store.clear()
        c2_server._name_counter = 0

    def post(self, payload):
        reply = self.client.post("/b", data=json.dumps(
            self.crypto.wrap(payload)), content_type="application/json")
        return self.crypto.unwrap(reply.get_json())

    def wrap_once(self, payload):
        """One envelope's bytes, so the same ones can be sent twice."""
        return json.dumps(self.crypto.wrap(payload))

    def send(self, body):
        return self.client.post("/b", data=body,
                                content_type="application/json")


def _the_replay_cache_is_bounded_by_count():
    """What is left of that finding once both consequences are closed.

    `test_replay.py` drives the two that were named: a result is written
    once, and a decrypted envelope's nonce is refused a second time. Open
    while the cache is bounded at all -- which still leaves a
    byte-identical envelope replayable, and still cannot change without a
    clock the implant does not have or a counter it has nowhere to keep.

    Behavioural, and at the shipped numbers: a quiet server's fortnight is
    *aged* rather than waited for -- the timestamp is the cache's own
    value, so moving it back is the same arithmetic the trim does -- and
    then the first envelope's bytes are accepted a second time.

    The earlier version of this probe drove `SEEN_ENVELOPES_MAX + 1`
    envelopes and checked the oldest was gone. That is no longer the
    residual: inside the retention window those entries are kept on
    purpose, and the probe passing again would have meant the finding had
    reopened rather than that it was still open.
    """
    def nonce_of(body):
        """The envelope's own nonce, past the decoy fields.

        `wrap` adds three to seven decoys and some of them base64-decode
        perfectly well, so "the first long string" picks one of those.
        The real field is named in the server's own `_PAYLOAD_FIELDS`.
        """
        import base64 as b64

        envelope = json.loads(body)
        for field in c2_server._PAYLOAD_FIELDS:
            if field in envelope:
                return b64.b64decode(envelope[field])[:12]
        raise AssertionError("no payload field in %r" % body[:60])

    with _ProbeServer() as srv:
        first = srv.wrap_once({"action": "register", "id": "probe",
                               "hostname": "h", "user": "u"})
        srv.send(first)
        if nonce_of(first) not in srv.crypto.seen_envelopes:
            return False
        # Past the count bound, through the real decrypt path rather than
        # through the route: it is the cache's policy under test here, and
        # 4097 requests is a second this file does not need to spend.
        for n in range(c2_server.SEEN_ENVELOPES_MAX + 1):
            srv.crypto.decrypt(srv.crypto.encrypt({"n": n}))
        # And past the window, by moving every entry back instead of
        # waiting a fortnight for it.
        for nonce in srv.crypto.seen_envelopes:
            srv.crypto.seen_envelopes[nonce] -= (
                c2_server.SEEN_ENVELOPES_MIN_SECONDS + 1)
        srv.crypto.decrypt(srv.crypto.encrypt({"n": "one more"}))
        if nonce_of(first) in srv.crypto.seen_envelopes:
            return False
        # Forgotten is only half of it: the captured bytes have to be
        # *accepted*, which is the thing the finding is about.
        return srv.crypto.unwrap(srv.send(first).get_json()) is not None


def _ldap3_is_still_declared_by_impacket():
    """Only the half of that finding that a fix could not reach.

    `netifaces` was the removable half and is gone from the three places
    under `software/` that named it; `test_requirements_floors.py` holds it
    gone and re-measures that nothing imports it. `ldap3` stays, because
    `impacket` declares it: the image installs it by name *and* would get
    it anyway, so the lines are redundant rather than load-bearing and
    removing them changes nothing. Open while that is true.
    """
    return ("ldap3" in _read("software", "c2", "Dockerfile")
            and "netifaces" not in _read("software", "requirements.txt"))



class _StubLink(provider.LlmClient):
    """A chain link that fails, or keeps calling a tool, under a given name."""

    def __init__(self, provider_name, model, fails):
        self.provider = provider_name
        self.model = model
        self._fails = fails

    async def complete(self, system, messages, tools, max_tokens, temperature):
        if self._fails:
            raise provider.ProviderError("down")
        return mock.calls(("set_phase", {"phase": 1}))


class _StubC2:
    """Just enough of the C2 for a campaign to start, run and wind up."""

    async def get_agent(self, agent_id):
        return {"id": agent_id, "status": "online", "caps": []}

    async def set_beacon_interval(self, agent_id, seconds, jitter):
        return None


def _a_failover_keeps_the_primarys_tier():
    # Behavioural, at the point of use: a campaign is run over a chain whose
    # primary is down and which has already failed over to a `local` link
    # (never above `reduced`), and the model never stops calling tools. The
    # report says how many orchestrator turns it was allowed, which is the
    # limit the run actually held. Open while that is the primary's figure
    # and the answering link's own tier would have allowed fewer.
    #
    # The tier the run is given comes from config.load, from a YAML naming
    # the same chain, and not from an AgentConfig built by hand: a fix that
    # derives the tier at load from the weakest link would otherwise leave
    # this green and the entry stale. So both places a fix could land, the
    # load and the run, are watched.
    async def turns_allowed():
        chain = failover.FailoverClient([
            _StubLink("anthropic", "claude-sonnet-4-5", fails=True),
            _StubLink("local", "small-local-model", fails=False)])
        # Failed over before the campaign is built, so a fix that reads the
        # answering link when the campaign starts sees the small one too.
        await chain.complete("", [], [], 16, 0.0)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "raccoon.yaml")
            with open(path, "w") as handle:
                yaml.safe_dump({"agent": {"llm": {
                    "provider": "anthropic", "model": "claude-sonnet-4-5",
                    "fallbacks": [{"provider": "local",
                                   "model": "small-local-model",
                                   "base_url": "http://127.0.0.1:1/v1"}],
                }}}, handle)
            agent_cfg = config.load(argv=[], yaml_path=path,
                                    env={"AGENT_API_KEY": "sk-fake-tier"})
        campaign_cfg = config.CampaignConfig.from_form(
            {"beacons": ["b1"], "scope_allow": ["10.0.1.0/24"],
             "mode": "auto"}, tier=agent_cfg.capability_tier)
        conn = db.open_store(":memory:")
        try:
            campaign = orchestrator.Campaign(
                agent_cfg, campaign_cfg, conn, _StubC2(), chain)
            await campaign.start()
            report = await campaign.wait()
        finally:
            conn.close()
        found = re.search(r"MAX_TURNS reached after (\d+) turns", report)
        answering = provider.capability_tier(chain.model, chain.provider)
        return (int(found.group(1)) if found else None,
                provider.TIER_LIMITS["full"]["orchestrator_turns"],
                provider.TIER_LIMITS[answering]["orchestrator_turns"])

    allowed, primarys, answerings = asyncio.run(turns_allowed())
    return allowed == primarys and answerings < primarys


# group -> [(phrase the entry must contain, True-while-open or None)].
# None means nothing in the working tree can show it: the six commits are on
# a GitHub reference, and the deferred minors are properties of tests, of
# prose and of a GUI that this file cannot run. Those are checked for being
# present, in the right group and counted, and no more than that.
def _the_sleep_floor_overrides_a_short_interval():
    # Two halves, and the second is what makes it a defect rather than a
    # policy: the beacon floors its sleep at 10 s, and still reports the
    # configured interval to the server, which sizes its freshness windows
    # from that number.
    # Behavioural rather than a search for a literal. The old version
    # looked for `time.sleep(max(10, delay))`, which would have reported
    # the finding closed the moment that number was given a name -- and
    # the name was the smallest part of the fix. What matters is whether a
    # beacon can report an interval it will not honour.
    import base64
    import os

    from software.c2.beacon import Beacon

    beacon = Beacon({"c2": {
        "beacon_interval_seconds": 2,
        "jitter_percent": 0,
        "encryption_key": base64.b64encode(os.urandom(32)).decode(),
        "proxy": {"mode": "none"},
        "https": {"enabled": False},
        "dns": {"enabled": False, "domain": "", "resolver": "1.1.1.1"},
    }})
    slept = []
    with patch("software.c2.beacon.time.sleep", slept.append):
        beacon._jittered_sleep()
    reported = beacon._system_info()["interval"]
    return bool(slept) and abs(slept[0] - reported) > 0.01


def _a_beacons_implant_id_is_one_per_host():
    """Only the half of that finding a fix did not reach.

    The computable half is closed: `_generate_id` keys the digest with the
    build's own AES key, so the id is no longer derivable from a hostname
    and an architecture. `test_beacon.py`'s `TestImplantId` holds that --
    both that the id *is* the HMAC and that it is *not* the bare hash --
    and it is held there rather than here on purpose: this predicate
    tracks what is still open, so reverting the key has to fail loudly in
    the test that owns the fix, not quietly turn this one off.

    What is left is two copies of *one* build on one host. The derivation
    reads host facts and nothing per implant, which is exactly why they
    collide, so that is what this looks for: the host facts present, and
    no per-implant input -- no randomness, no identity file, no state
    directory -- anywhere in the body.
    """
    text = _read("software", "c2", "beacon.py")
    start = text.find("def _generate_id")
    if start < 0:
        return False
    end = text.find("\n    def ", start + 10)
    body = text[start:end if end > start else start + 2000]
    host_derived = ("platform.node()" in body
                    and "platform.machine()" in body)
    per_implant = any(token in body for token in
                      ("uuid", "urandom", "state_dir", "token_hex"))
    return host_derived and not per_implant


_OPEN_FINDINGS = {
    # Empty, and the heading stays: the section's own text says so, and an
    # empty group is a statement a reader can check rather than an absence
    # they have to notice.
    "Would stop a deployment": [],
    "Would stop a release": [
        ("Replay is refused by a counter when the operator asks",
         _the_replay_cache_is_bounded_by_count),
        ("`ldap3` is old", _ldap3_is_still_declared_by_impacket),
        ("implant id is one per build",
         _a_beacons_implant_id_is_one_per_host),
    ],
    "Housekeeping, but visible": [
        ("Six commits", None),
    ],
    "Found while hardening, not by the audit": [
        ("A correction to the audit's severity", None),
    ],
    "Minor, deferred": [
        ("`_handle_result` still does bookkeeping", None),
        ("unit-file test", None),
        ("operator listener runs unsupervised", None),
        ("PowerShell launchers are unverified", None),
        ("no-echo test helper", None),
        ("`OSError`", None),
        ("do not normalise `..`", None),
        ("line continuation", None),
        ("`except ImportError`", None),
        ("loopback-equivalent", None),
        ("Settings panel", None),
        ("`aiCall()`", None),
        ("`tokenRejected`", None),
        ("route-walk test", None),
        ("scanner flags an `echo`", None),
        ("single-dash", None),
    ],
}

# Nineteen findings were deferred; two say nearly the same thing and are one
# entry, so eighteen entries stand for nineteen. The section says both.
_DEFERRED_FINDINGS = 19
_DEFERRED_MERGED = 1
# Deferred findings that have since been *fixed*, so their entry is gone from
# the register while the nineteen stay accounted for. One: the claim in
# `beacon.decode_key`'s docstring that the launchers share it, which they
# cannot, being PowerShell -- `test_c2_hardening.py` holds the corrected
# sentence against the callers it names and against the launchers staying out
# of the key's rule. And the non-string `agent_id`, which measured worse than
# its entry said: a truthy unhashable raised and was swallowed, while a falsy
# one had a result *written* under it, unreachable for ever, with the reply
# saying cover. `test_replay.py` holds one rule for all six shapes.
_DEFERRED_FIXED = 2


class TestTheListenerConsoleIsDocumented(unittest.TestCase):
    """What an operator can do now that they could not, written down.

    Three of these are promises a reader acts on: that a created listener
    survives a restart *serving*, that a YAML listener still does not,
    and that an `--ssl` server has a limit the console cannot fix. A
    guide that left any of them out would send somebody to find it the
    hard way -- a port that did not come back, or a listener whose every
    relay fails.
    """

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        cls.guide = (root / "docs" / "LISTENERS.md").read_text()
        cls.demo = (root / "docs" / "C2_DEMO.md").read_text()

    def test_the_guide_names_the_store_and_its_mode(self):
        self.assertIn("listeners.json", self.guide)
        self.assertIn("raccoon.yaml", self.guide)
        self.assertRegex(self.guide, r"owner",
                         "the guide does not say who can read the store")

    def test_the_guide_says_a_console_listener_comes_back_serving(self):
        lowered = self.guide.lower()
        self.assertIn("come back serving", lowered)

    def test_the_guide_says_a_yaml_listener_still_does_not(self):
        # The behaviour this round deliberately did not change, and the
        # one a reader is most likely to assume changed with it.
        self.assertRegex(
            self.guide,
            r"`enabled: true` in\s+`?configs/raccoon\.yaml`? still binds "
            r"nothing",
            "the guide does not say that a configured listener still "
            "binds nothing at boot")

    def test_the_guide_states_the_relay_verification_limit(self):
        """The fence that was green on prose older than the branch.

        Its first version asserted `r"verif"` and `"self-signed"` against
        the whole guide. Both already matched at the base commit --
        `verified before every exec`, `verify_ssl`, and the new sentence
        about minting a pair -- so the fence would have passed with the
        documentation requirement deleted, and the requirement was in
        fact unmet: the limit lived only in the create form's JavaScript,
        where somebody writing YAML by hand never sees it. Found by a
        reviewer on 2026-12-02.

        Anchored to the paragraph now, by a phrase only that paragraph
        can satisfy.
        """
        # The emphasis markers are allowed for: the sentence reads
        # "**verifies the certificate chain** of whatever it relays to".
        self.assertRegex(
            self.guide,
            r"verifies the certificate chain\*{0,2}\s+of whatever it\s+relays",
            "the guide does not say that a listener verifies the chain "
            "when it relays")
        # The paragraph: from the claim to the blank line after it. The
        # first version cut at 200 characters in, which landed mid-
        # sentence and left the test asserting about half a paragraph.
        paragraph = self.guide[self.guide.index("One limit of `relay_url`"):]
        paragraph = paragraph[:paragraph.index("\n\n")]
        # Whitespace collapsed: this file wraps at 72 columns, so every
        # phrase worth asserting about is split by a newline somewhere.
        paragraph = re.sub(r"\s+", " ", paragraph)
        for claim in ("--ssl", "self-signed", "never checks in"):
            with self.subTest(claim=claim):
                self.assertIn(claim, paragraph,
                              "the paragraph does not say %r, so a reader "
                              "cannot tell when this bites them" % claim)

    def test_the_guide_is_honest_about_what_the_body_cap_bounds(self):
        # It bounds concurrent relays, not sockets or threads. The guide
        # said "32 concurrent connections", which is a guarantee the code
        # does not make: measured at 200 open connections, 202 threads and
        # a 201st request served.
        self.assertIn("concurrent **relays**", self.guide)
        self.assertNotIn("times 32 concurrent connections", self.guide)

    def test_the_guide_describes_the_four_health_states(self):
        for word in ("green", "yellow", "orange", "grey"):
            with self.subTest(colour=word):
                self.assertIn(word, self.guide.lower(),
                              "the guide does not say what %s means" % word)

    def test_the_demo_shows_the_crowned_row(self):
        # Claims only the new paragraph carries: the Endpoint row says
        # "crown" and "gold", and the Fleet row already said a drop-box
        # has no beacon above it, so those words alone would stay green
        # with the paragraph deleted.
        flat = " ".join(self.demo.split()).lower()
        start = flat.index("## 20. the tunnel console")
        section = flat[start:flat.index(" ## 21.", start)]
        for claim, what in (
                ("announces `standalone`", "what the endpoint reports"),
                ("however it was launched",
                 "that the role is crowned wherever it runs, which is the "
                 "clause that replaced 'a laptop started from that unit' "
                 "-- the announcement says nothing about which unit "
                 "started the process"),
                ("builds in process",
                 "that the figure's own endpoint is not started from a "
                 "unit at all, which is what made the old sentence false "
                 "about the very row in the figure"),
                ("a deployment and not a board",
                 "what the crown does and does not claim"),
                ("shows no crown until the image is updated",
                 "the one limitation")):
            with self.subTest(claim=claim):
                self.assertIn(claim, section,
                              "%s: %r is not in section 20" % (what, claim))
        # And the clause the crown cannot support is gone. This fence used
        # to assert "a laptop started from that unit", which is what made
        # the loose sentence look deliberate: it pinned the half the
        # endpoint never announced. The hover in the console was widened
        # on 2026-12-03 for the same reason and this page followed it.
        for over in ("started from its own unit", "started from that unit"):
            with self.subTest(gone=over):
                self.assertNotIn(over, section,
                                 "section 20 says the drop-box was %r. "
                                 "Nothing announces that: the endpoint "
                                 "reports it has no beacon above it and "
                                 "nothing about how it was launched, and "
                                 "the figure's own endpoint is built in "
                                 "process by tools/demo_env.py" % over)
        # The unit is still named, as where a drop-box normally comes
        # from. Dropping it would satisfy the two checks above and lose
        # the thing an operator actually needs -- which systemd unit to
        # install on the hardware.
        self.assertIn("services/raccoon-tunnel.service", section,
                      "section 20 no longer names the unit a drop-box is "
                      "normally started from; the crown does not rest on "
                      "it, but a reader setting one up still needs it")
        # Section 20 says hardware too ("hardware implant"), so the same
        # scan runs over it as over the tunnel page.
        self.assertIsNone(_claims_hardware_detection(section),
                          "section 20 claims the console detects hardware: "
                          "%r" % (_claims_hardware_detection(section),))
        # The figure is only a crowned one because the demo's endpoint
        # announces itself; if that stops, the sentence under the figure
        # describes a picture that is no longer there.
        demo_env = (Path(__file__).resolve().parents[2]
                    / "tools" / "demo_env.py").read_text()
        self.assertIn("standalone=True", demo_env)

    def test_the_demo_shows_the_tunnel_console(self):
        self.assertIn("screenshots/27_tunnel_console.png", self.demo)
        self.assertIn("screenshots/28_tunnel_new.png", self.demo)
        lowered = self.demo.lower()
        for claim in ("one tunnel server per deployment",
                      "root shell on the implant host",
                      "next check-in"):
            with self.subTest(claim=claim):
                self.assertIn(claim, lowered)

    def test_the_demo_shows_the_console_and_names_its_columns(self):
        self.assertIn("screenshots/25_listener_console.png", self.demo)
        self.assertIn("screenshots/26_listener_new.png", self.demo)
        for column in ("Transport", "Health", "Origin", "Counters"):
            with self.subTest(column=column):
                self.assertIn(column, self.demo)

    def test_the_demo_says_why_two_columns_are_missing(self):
        # A column with no data behind it is worse than a missing one,
        # and the two that were cut are the two a reader of Cobalt
        # Strike's or Mythic's tables would look for.
        lowered = self.demo.lower()
        self.assertIn("no transport on an agent", lowered)


class TestTheListenersGuide(_DocCase):
    """What `docs/LISTENERS.md` has to say, and what the README may not.

    The drift this project actually suffered was a renamed flag left
    standing in a document, so the config keys are read out of the
    registry rather than written here as literals: a key that is renamed
    in code and not in the guide fails this.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.guide = _read("docs", "LISTENERS.md")
        cls.readme = _read("README.md")

    def test_the_guide_exists_and_the_readme_links_it(self):
        self.assertIn("docs/LISTENERS.md", self.readme,
                      "the README does not link the guide")
        self.assertGreater(len(self.guide), 2000,
                           "the guide is a stub")

    def test_the_guide_names_the_real_transports(self):
        from software.c2.listeners.registry import transport_names

        for transport in transport_names():
            self.assertIn(transport, self.guide,
                          "the guide does not mention %s" % transport)

    def test_the_guide_names_the_real_config_keys(self):
        # Read from the code, not written here. A field renamed in
        # `ListenerSpec` and not in the guide is exactly the drift this
        # test exists for.
        import dataclasses

        from software.c2.listeners.registry import ListenerSpec

        for field in dataclasses.fields(ListenerSpec):
            self.assertIn(field.name, self.guide,
                          "the guide never mentions %s, which is a field of "
                          "every configured listener" % field.name)

    def test_the_guide_names_the_environment_variables(self):
        for variable in ("RACCOON_LISTENER_TOKEN", "LISTEN_FDS"):
            self.assertIn(variable, self.guide,
                          "the guide does not mention %s" % variable)

    def test_the_guide_states_the_dns_limit(self):
        flat = " ".join(self.guide.split()).lower()
        for phrase in ("tasking only", "never report"):
            self.assertTrue(phrase in flat,
                            "the guide does not say %r about DNS" % phrase)

    def test_the_guide_states_that_no_listener_holds_the_key(self):
        flat = " ".join(self.guide.split()).lower()
        self.assertTrue("never" in flat)
        self.assertTrue("encryption key" in flat)

    # ── what this work made false ──

    def test_the_readme_no_longer_says_only_https_has_a_counterpart(self):
        flat = " ".join(self.readme.split()).lower()
        self.assertTrue("only https has a server counterpart" not in flat,
                        "the README still says what this work made false")

    def test_the_dns_side_channel_statement_survives(self):
        # DNS is still a dependent channel after this work: nothing
        # registers over it and no result comes back. The claim must not
        # be quietly upgraded to four independent channels again.
        flat = " ".join(self.readme.split()).lower()
        self.assertTrue("side channel" in flat,
                        "the README no longer calls DNS a side channel")
        self.assertTrue("4 independent channels" not in flat)
        self.assertTrue("four independent channels" not in flat)

    def test_the_readme_says_the_counterparts_now_exist(self):
        flat = " ".join(self.readme.split()).lower()
        self.assertTrue("listener" in flat,
                        "the README never mentions the listeners")


# The gsocket leg: where its documentation lives, by heading. Written once
# here because four tests below cut a section out by it, and a renamed
# heading should fail in one place with a readable message rather than in
# four with an index error.
GSOCKET_GUIDE_HEADING = "## The fifth transport: gsocket over the GSRN"
GSOCKET_LIMITS_HEADING = "### The gsocket leg"
# The egress decider: its own page, and its own Known-limits section. Written
# here for the same reason the gsocket headings are -- the tests below cut a
# section out by heading, and a rename should fail in one readable place.
EGRESS_GUIDE = REPO / "docs" / "EGRESS_DECIDER.md"
EGRESS_LIMITS_HEADING = "### The egress decider"
HARDENING_HEADING = "### Left open by the security hardening"
BUILD_IMAGE = REPO / "software" / "setup" / "build_image.sh"
GSOCKET_UNIT = REPO / "services" / "raccoon-gsocket.service"


def _directive_lines(text):
    """A unit file's directives, with its prose dropped.

    These files argue at length about what they do *not* do -- no secret
    on the command line, no capability -- so a check for a directive that
    read the whole file would pass on the comment explaining why the
    directive is absent. `test_listeners.py` learned this the same way.
    """
    return "\n".join(line for line in text.splitlines()
                     if line.strip() and not line.lstrip().startswith("#"))


class TestTheGsocketLegIsDocumentedAndShipsDisabled(unittest.TestCase):
    """The fifth leg's costs, its limits, its unit and the blocks it ships.

    This is the only transport in the project whose traffic crosses
    infrastructure nobody here operates, which makes it the only one where
    reading the flags is not enough to decide whether to switch it on. So
    the guide has to state what it costs *before* it states a key, and the
    *Known limits* entry about the implant's forward has to carry the
    measured bind address with the upstream citation that settles it --
    `0.0.0.0`, not loopback -- rather than either a guess or the
    "unverified" it honestly said while nobody had read the source.

    The two shipped blocks are held to both halves of their contract:
    disabled, and valid. Valid is not cosmetic -- a `c2.gsocket_carrier`
    the validators refuse is a fatal startup error for the team server --
    and the two key shapes that are refused are easy to ship by accident,
    because `None` means "absent" for the path-ish keys and is invalid for
    the five that have defaults.
    """

    @classmethod
    def setUpClass(cls):
        cls.guide = _read("docs", "LISTENERS.md")
        cls.limits = AGENT_DOC.read_text()
        cls.readme = README.read_text()
        cls.yaml_text = _read("configs", "raccoon.yaml")
        cls.config = _config()

    # ── the sections ──

    def _guide_section(self):
        self.assertIn(GSOCKET_GUIDE_HEADING, self.guide,
                      "docs/LISTENERS.md has no GSRN section; it is the one "
                      "place an operator is told what this leg costs")
        body = self.guide.split(GSOCKET_GUIDE_HEADING, 1)[1]
        return body.split("\n## ", 1)[0]

    def _limits_section(self):
        self.assertIn("\n" + GSOCKET_LIMITS_HEADING, self.limits,
                      "docs/AGENT.md has no %r section under Known limits"
                      % GSOCKET_LIMITS_HEADING)
        return self.limits.split(
            GSOCKET_LIMITS_HEADING, 1)[1].split("\n### ", 1)[0]

    def present(self, flat, phrase, what, where):
        self.assertIn(" ".join(phrase.split()).lower(), flat,
                      "%s: %r is not in %s" % (what, phrase, where))

    # ── the cost, before the flags ──

    def test_the_gsrn_section_states_the_third_party_cost(self):
        section = self._guide_section()
        flat = " ".join(section.split()).lower()

        # Where the section first names a setting. Everything about what
        # this leg costs has to stand above it: an operator who has read
        # as far as a key has already started deciding.
        keys = [flat.index(key) for key in
                ("c2.fallback.gsocket", "c2.gsocket_carrier", "enabled:",
                 "secret_file", "local_port")
                if key in flat]
        self.assertTrue(keys, "the GSRN section names no setting at all, so "
                              "it is not the section that configures this leg")
        first_key = min(keys)

        for phrase, what in (
                ("the client's traffic crosses a third party",
                 "the first cost, in those words"),
                ("negotiates it with srp",
                 "what makes the relay see ciphertext only"),
                ("the relay sees ciphertext only",
                 "the confidentiality answer"),
                ("rules of engagement",
                 "where the question that is left actually belongs"),
                ("where our c2 is, not that gsocket is in use",
                 "the second cost, in those words"),
                ("the handshake to known gsrn hosts is recognisable",
                 "why the second cost is a cost"),
                ("it does not buy looking like nothing",
                 "the sentence that stops a reader over-reading this leg")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "the GSRN section")
                at = flat.index(" ".join(phrase.split()).lower())
                self.assertLess(
                    at, first_key,
                    "%r comes after the section's first setting: the cost of "
                    "this leg has to be read before its flags" % phrase)

    def test_the_gsrn_section_says_one_secret_per_implant_and_how_to_mint_one(
            self):
        flat = " ".join(self._guide_section().split()).lower()
        for phrase, what in (
                ("one secret per implant", "the rule"),
                ("never fleet-wide", "and its other half"),
                ("a recovered implant image", "whose damage the rule bounds"),
                ("aes-256-gcm envelope", "what bounds the damage either way"),
                ("gs-netcat -g", "how an operator mints one"),
                # Who puts each copy where. The guide used to answer this
                # with "the build generator writes the implant's copy",
                # which nothing does -- and the generator is the one
                # component that refuses this leg outright, which the same
                # page says fifty lines further down. An operator who
                # follows a mechanism that does not exist finds out on the
                # engagement.
                ("nothing in this repository writes the implant's copy",
                 "who writes the implant's secret file: nobody"),
                ("register_implant", "how the server's half is registered"),
                ("no cli", "that there is no tool for that yet"),
                ("trailing newline",
                 "the byte that makes the two ends disagree")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "the GSRN section")
        # A chosen password is the one thing nobody should be invited to
        # do here: the secret is the whole address on the relay network.
        self.assertNotIn("choose a password", flat)
        for false in ("the build generator writes",
                      "generator writes the implant"):
            self.assertNotIn(false, flat,
                             "the guide credits the build generator with "
                             "writing the implant's secret file again")

    def test_no_gsocket_code_credits_the_generator_with_the_secret_file(self):
        # The same false premise, in the four operator-visible places
        # under `software/c2/` that the guide's own guard could not see:
        # a reason string the implant *logs*, the `why=` a config author
        # reads when their block is refused, the docstring that justifies
        # the enabled/disabled strictness rule, and the comment over the
        # store's path. Nothing writes either copy of a gsocket secret,
        # and the build generator is the one component that *refuses*
        # this leg -- so an operator told to wait for it waits for a
        # mechanism that does not exist, and finds out on the engagement.
        #
        # Scoped to this leg's own modules, because `tunnel/` says the
        # same words truthfully about build PSKs, which the generator
        # really does write.
        banned = ("the build generator writes", "generator writes the implant",
                  "generator writes that file", "comes from the build "
                  "generator")
        for parts, required in (
                (("software", "c2", "beacon.py"), None),
                (("software", "c2", "gsocket", "config.py"),
                 "created by hand on the implant"),
                (("software", "c2", "gsocket", "secrets.py"),
                 "created by hand on the implant"),
                (("software", "c2", "gsocket", "carrier.py"), None),
                (("software", "c2", "gsocket", "supervisor.py"), None)):
            where = "/".join(parts)
            text = _read(*parts)
            flat = " ".join(text.split()).lower()
            for false in banned:
                with self.subTest(file=where, phrase=false):
                    self.assertNotIn(
                        false, flat,
                        "%s credits the build generator with writing a "
                        "gsocket secret file; nothing writes it, and that "
                        "component refuses this leg outright" % where)
            if required is not None:
                with self.subTest(file=where, says=required):
                    self.assertIn(
                        required, flat,
                        "%s no longer says who creates the implant's secret "
                        "file; the answer an operator needs is 'by hand, "
                        "0600', and the GSRN section of docs/LISTENERS.md"
                        % where)
            if required is not None:
                with self.subTest(file=where, says="where to read"):
                    self.assertIn(
                        "docs/listeners.md", flat,
                        "%s says nothing creates the file but does not point "
                        "at the page that says how to" % where)

        # The reason the implant logs has to answer the same question,
        # because a host nobody can read is where it lands.
        beacon_text = _read("software", "c2", "beacon.py")
        self.assertIn("Nothing in this repository writes that file", beacon_text,
                      "the beacon's empty-secret_file reason no longer says "
                      "who writes it, which is the question it raises")

    def test_the_hand_placement_recipe_cannot_make_an_empty_credential(self):
        # Both halves of this feature's only credential path are hand
        # recipes, and this one could produce a 0-byte 0600 file in
        # silence: the block was fenced ```sh while `read -rsp` is a bash
        # builtin, so under dash -- /bin/sh on Debian and Parrot -- it
        # fails with "Illegal option -s", $GS_SECRET stays unset and the
        # next line writes nothing. An empty secret file makes
        # `gs-netcat -k` read nothing, which is the hardest failure in
        # this feature to tell from a hostile network.
        section = self._guide_section()
        fences = re.findall(r"```(\w*)\n(.*?)```", section, re.S)
        recipes = [(lang, body) for lang, body in fences
                   if "read -rsp" in body]
        self.assertEqual(len(recipes), 1,
                         "the guide no longer has exactly one hand-placement "
                         "recipe for the implant's secret")
        lang, body = recipes[0]
        self.assertEqual(lang, "bash",
                         "the recipe is fenced %r but uses `read -rsp`, a "
                         "bash builtin that dash refuses -- and the next "
                         "line then writes an empty secret file" % lang)
        self.assertIn("[ -s ", body,
                      "the recipe does not check that the file it wrote is "
                      "non-empty, which is where an empty credential is "
                      "cheapest to catch")
        self.assertIn("chmod 600", body,
                      "the recipe relies on `umask` alone, which does not "
                      "retighten a file that already exists with a looser "
                      "mode")

        # And the installer's half: a printed line that creates an *empty*
        # env file is the one thing the unit's own comment says it chose
        # the strict `EnvironmentFile=` form to avoid.
        installer = _read("services", "install.sh")
        self.assertNotIn(
            "install -m 600 /dev/null /etc/raccoon/gsocket.env", installer,
            "services/install.sh prints a line that creates an empty env "
            "file, which starts `gs-netcat -k ''` and restarts for ever")
        self.assertIn("RACCOON_GSOCKET_SECRET_FILE=", installer,
                      "the installer no longer shows how to write the env "
                      "file the carrier unit reads")
        self.assertIn("install -d -m 755 /etc/raccoon", installer,
                      "the installer writes into /etc/raccoon without "
                      "creating it; `install` does not create parents")

    def test_the_gsrn_section_warns_about_the_warm_up_cycle(self):
        # The leg is lazy with a warm latch, so the first cycle after an
        # outage reports it as failed -- the carrier is started *after*
        # the chain has been tried. Without this paragraph an operator
        # reads the server's own words for it as a fault.
        #
        # Those words are read out of the server rather than written here:
        # the point of quoting them in the guide is that an operator can
        # match what they see, and a reworded message with an unchanged
        # guide is the drift this file exists to catch.
        said = "gsocket: %s" % c2_server._RESCUE_LEG_WORDS["carrier_failed"]
        flat = " ".join(self._guide_section().split()).lower()
        for phrase, what in (
                ("the first cycle after an outage",
                 "when the warning appears"),
                (said, "what the panel says, verbatim"),
                ("not a fault", "what it is not")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "the GSRN section")

    def test_the_guide_states_the_measured_bind_with_its_citation(self):
        # This was the one claim in the feature nobody had measured, and
        # the guide used to say so. It is measured now -- read out of
        # upstream source at v1.4.43, because running `gs-netcat` to find
        # out means dialling a third-party relay from the operator's own
        # machine -- and the answer is the worse one: the implant's
        # forward binds every interface.
        #
        # Pinned as the *measured claim* rather than as "unverified",
        # which is what these three assertions used to hold. A guess is
        # what this cannot be allowed to decay back into, so the citation
        # is part of what is pinned: a sentence that says `0.0.0.0` with
        # no source is the same guess wearing a confident face.
        flat = " ".join(self._guide_section().split()).lower()
        for phrase, what in (
                ("binds every interface", "the measured answer"),
                ("v1.4.43", "the version it was measured at"),
                ("tools/utils.c:1238-1259",
                 "the function that chooses the bind address"),
                ("tools/4_gs-netcat.c:1499",
                 "where -p sets is_multi_peer"),
                ("htonl(inaddr_any)", "what it binds"),
                ("no bind-address flag",
                 "why a firewall rule and not a flag"),
                ("gsocket_forward_firewall.sh",
                 "the remedy that ships with the implant"),
                ("indicator",
                 "the cover-identity consequence, which is the worse one"),
                ("unauthenticated at the transport level",
                 "what reaching the forward does not need")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "the GSRN section")

        # The old status, and the claim nobody had measured. Either one
        # back in this section means the measurement was lost.
        for stale in ("is unverified", "loopback only",
                      "binds only 127.0.0.1"):
            self.assertNotIn(
                stale, flat,
                "the guide says %r about the implant's forward again; it "
                "is measured, and the citation is in this section" % stale)

    def test_the_implants_provisioning_carries_the_firewall_rule(self):
        # The docs promise a host firewall rule, because gs-netcat has no
        # bind-address flag and the forward binds every interface. A
        # promise in prose with nothing in the image is worse than no
        # promise: an operator reads the limit as closed.
        script = REPO / "software" / "setup" / "gsocket_forward_firewall.sh"
        self.assertTrue(script.is_file(),
                        "software/setup/gsocket_forward_firewall.sh is gone, "
                        "and three documents say the implant applies it")
        text = script.read_text()
        self.assertIn("-j DROP", text,
                      "the firewall script drops nothing")
        self.assertIn("-i lo -j ACCEPT", text,
                      "the firewall script does not keep the beacon's own "
                      "path to its forward open, so it would close the leg "
                      "it is protecting")

        # Both provisioning paths, because an implant is either imaged or
        # hand-built and the rule has to hold on both.
        for where, provisioning in (
                ("software/setup/bootstrap.sh",
                 _read("software", "setup", "bootstrap.sh")),
                ("build_image.sh's first-boot script",
                 BUILD_IMAGE.read_text().split(
                     "first-boot.sh\" <<'FBEOF'", 1)[1]
                 .split("\nFBEOF", 1)[0])):
            with self.subTest(provisioning=where):
                self.assertIn(
                    "gsocket_forward_firewall.sh", provisioning,
                    "%s never applies the gsocket forward rule, so an "
                    "implant provisioned that way answers on that port "
                    "from the whole segment" % where)

    # ── the beacon watchdog, run rather than read ──

    # `flock` exits 0 when nobody holds the guard, 1 when somebody
    # does, and 73 when it cannot open the lock file at all; bash
    # answers 127 when `flock` is not installed. An earlier form of
    # this table had a bool, so the last two -- a read-only or full
    # `/run`, a missing `flock` -- were never driven, and the script
    # read them as "a beacon is alive" and never restarted anything.
    WATCHDOG_STATES = (
        # (ActiveState, flock exit, should it restart, why)
        ("inactive", 0, True,
         "no beacon is running anywhere, which is the only thing layer 5 "
         "is for"),
        ("failed", 0, True,
         "the unit failed and nothing holds the guard"),
        ("inactive", 1, False,
         "the shipped steady state: this unit exited 0 on purpose and "
         "another holds the guard, so a beacon is alive"),
        ("inactive", 73, True,
         "the guard could not be opened, so whether a beacon runs is "
         "unknown -- and a device with no beacon is a device with no way "
         "in, which is the ruling `write_pid` makes about the same file"),
        ("inactive", None, True,
         "`flock` is not installed, which bash answers with 127 -- driven "
         "with the stub directory as the whole PATH, because with "
         "`/usr/bin` on it the real binary ran and created the guard"),
        ("active", 1, False, "it is running"),
        ("active", 0, False, "it is running and has not taken the "
                             "guard yet"),
        ("activating", 0, False,
         "it is inside its 30-second ExecStartPre, and restarting resets "
         "the delay"),
        ("deactivating", 0, False, "it is stopping"),
        ("reloading", 1, False, "it is reloading"),
    )

    def _watchdog_guard(self, kind):
        """What the check does when the guard path is not a regular file.

        Measured on util-linux 2.38.1: `flock -n` on a **FIFO** blocks
        for ever -- under this unit's `TimeoutStartUSec=infinity` the
        check hung at exit 124 and never reached the restart -- and on
        a **directory** it exits 0, "free". So the question is not
        asked on such a path.

        **The restart still happens.** An earlier form of this required
        the opposite, and that was wrong by measurement:
        `beacon_standalone.main()` and `software/main.py` both
        *continue* without a guard ("so this beacon starts without
        one"), so a restart does produce a running beacon -- and
        exiting 0 here silenced layer 5 for good on a device whose
        premise is that the beacon is the way in. The test pinned the
        defect, so this docstring repeated it too.
        """
        import subprocess
        import tempfile

        persist = _read("software", "setup", "persist.sh")
        body = persist.split(
            "cat > /usr/local/sbin/raccoon-beacon-check <<'CHKEOF'\n",
            1)[1].split("\nCHKEOF\n", 1)[0]

        with tempfile.TemporaryDirectory() as root:
            guard = os.path.join(root, "guard")
            if kind == "dir":
                os.mkdir(guard)
            elif kind == "fifo":
                os.mkfifo(guard)
            elif kind == "file":
                with open(guard, "w"):
                    pass
            check = os.path.join(root, "check")
            with open(check, "w") as handle:
                handle.write(body.replace(
                    "GUARD=/run/raccoon-beacon.pid", "GUARD=%s" % guard))
            os.chmod(check, 0o755)
            log = os.path.join(root, "calls")
            bin_dir = os.path.join(root, "bin")
            os.mkdir(bin_dir)
            with open(os.path.join(bin_dir, "systemctl"), "w") as handle:
                handle.write(
                    "#!/bin/bash\n"
                    "echo \"$@\" >> %s\n"
                    "case \"$1\" in show) echo inactive ;; esac\n"
                    "exit 0\n" % log)
            # **A `flock` that leaves a trace instead of hanging.** The
            # shape this branch guards against is a `flock` that blocks
            # for ever -- measured under real systemd 252, a FIFO at
            # the guard's path hung the check at exit 124 under
            # `TimeoutStartUSec=infinity` and it never reached the
            # restart. A stub that really slept made this test a
            # function of the machine's load: it timed out at 10 s on a
            # host at load 25 and reported four phantom errors. So the
            # stub records that it was **asked**, and the assertion is
            # that it is not asked about a guard that is not a regular
            # file -- the same decision, with no clock in it.
            asked = os.path.join(root, "flock-asked")
            with open(os.path.join(bin_dir, "flock"), "w") as handle:
                handle.write("#!/bin/bash\necho \"$@\" >> %s\nexit 0\n"
                             % asked)
            os.chmod(os.path.join(bin_dir, "flock"), 0o755)
            os.chmod(os.path.join(bin_dir, "systemctl"), 0o755)
            done = subprocess.run(
                [check], capture_output=True, text=True, timeout=120,
                env={"PATH": bin_dir + ":/usr/bin:/bin"})
            self.assertEqual(done.returncode, 0, done.stderr)
            calls = ""
            try:
                with open(log) as handle:
                    calls = handle.read()
            except OSError:
                pass
            return calls, os.path.exists(asked)

    def test_every_shape_of_guard_still_reaches_the_restart(self):
        for kind, flock_asked, why in (
                ("missing", True, "an ordinary first boot"),
                ("file", True, "the shipped shape"),
                ("dir", False, "a directory, where `flock` answers 'free' "
                               "and `write_pid` fails with EISDIR"),
                ("fifo", False, "a FIFO, where `flock -n` blocks for "
                                "ever")):
            with self.subTest(kind=kind):
                calls, was_asked = self._watchdog_guard(kind)
                self.assertIn(
                    "restart ", calls,
                    "no beacon is running and layer 5 did nothing about "
                    "it (%s) -- both starters run without a guard when "
                    "they cannot take one, so a restart does produce a "
                    "beacon" % why)
                self.assertIs(
                    was_asked, flock_asked,
                    "`flock` %s asked about %s, and on a FIFO that call "
                    "never returns"
                    % ("was not" if flock_asked else "was", why))

    def _watchdog(self, state, flock_exit):
        """Run the installed check with `systemctl` and `flock` stubbed.

        Returns the list of `systemctl` verbs it invoked.
        """
        import subprocess
        import tempfile

        persist = _read("software", "setup", "persist.sh")
        body = persist.split(
            "cat > /usr/local/sbin/raccoon-beacon-check <<'CHKEOF'\n",
            1)[1].split("\nCHKEOF\n", 1)[0]

        with tempfile.TemporaryDirectory() as root:
            # **A real regular file at the guard's path.** These rows
            # are about `flock`'s answer, and the script only asks
            # `flock` when the guard *is* a regular file -- so with
            # `/run/raccoon-beacon.pid` absent on the test machine
            # every row took the non-file branch instead, and widening
            # that branch to every existing path survived its own
            # mutation.
            guard = os.path.join(root, "guard")
            with open(guard, "w"):
                pass
            check = os.path.join(root, "raccoon-beacon-check")
            with open(check, "w") as handle:
                handle.write(body.replace("GUARD=/run/raccoon-beacon.pid",
                                          "GUARD=%s" % guard))
            os.chmod(check, 0o755)
            log = os.path.join(root, "calls")
            bin_dir = os.path.join(root, "bin")
            os.mkdir(bin_dir)
            with open(os.path.join(bin_dir, "systemctl"), "w") as handle:
                handle.write(
                    "#!/bin/bash\n"
                    "echo \"$@\" >> %s\n"
                    "case \"$1\" in show) echo %s ;; esac\n"
                    "exit 0\n" % (log, state))
            if flock_exit is not None:
                # `flock -n <file> -c true` exits 1 while a holder is
                # alive, 0 when nobody holds it, and 73 when it cannot
                # open the file -- measured on real util-linux. `None`
                # here means the binary is absent, which is bash's 127.
                with open(os.path.join(bin_dir, "flock"), "w") as handle:
                    handle.write("#!/bin/bash\nexit %d\n" % flock_exit)
                os.chmod(os.path.join(bin_dir, "flock"), 0o755)
            os.chmod(os.path.join(bin_dir, "systemctl"), 0o755)

            # **`bin_dir` alone when the row says `flock` is absent.**
            # With `/usr/bin` on the path the real `/usr/bin/flock` ran
            # instead -- measured on a real install: `stderr` was empty
            # where a missing binary prints "command not found", the
            # guard file `/run/raccoon-beacon.pid` was **created** by
            # it, and with a beacon holding that guard the row's own
            # assertion failed. So the one row the table was added for
            # was a function of the machine's `/run`, not of the script.
            path = bin_dir if flock_exit is None \
                else bin_dir + ":/usr/bin:/bin"
            done = subprocess.run(
                [check], capture_output=True, text=True,
                env={"PATH": path})
            self.assertEqual(done.returncode, 0,
                             "the check failed: %r" % done.stderr)
            try:
                with open(log) as handle:
                    return [line.strip() for line in handle if line.strip()]
            except OSError:
                return []

    def test_the_beacon_watchdog_restarts_only_when_no_beacon_is_alive(self):
        """Run, not read. Two earlier shapes of this asked the wrong thing.

        `services/raccoon-beacon.service` argues for `Restart=on-failure`
        over `always` because this process exits 0 on purpose when
        another beacon holds the duplicate guard -- on a shipped install
        that is **every boot**, since `raccoon-implant.service` takes it
        first. Two watchdogs in a row were wrong about that:

          * `is-active --quiet || restart` cannot tell a deliberate exit
            from a dead process, so it restarted the beacon 288 times a
            day -- measured on real systemd as PID 1, with `NRestarts`
            staying 0 while the timer produced a
            Starting/Started/Deactivated triple per cycle.
          * `show -p Result` answers `success` for a unit that exited 0
            on purpose, for one that has never run, for one still inside
            `ExecStartPre`, **and for one that does not exist** -- all
            measured on systemd 252. So in the deployed configuration it
            was permanently true and the watchdog never restarted
            anything at all, which is worse.

        What layer 5 is for is "no beacon is running anywhere", and the
        duplicate guard answers exactly that: `flock -n
        /run/raccoon-beacon.pid` exits 1 while a holder lives and 0 when
        nobody holds it, measured. Confirmed end to end on real systemd
        in all four states -- guard held: three checks and the `Started`
        count unchanged; guard free with the unit `inactive`/`success`:
        one check and `Started` 2 to 3 with `ActiveState=active`;
        `activating`: exit 0 and nothing done.

        **And this test runs the installed script**, with `systemctl`
        and `flock` stubbed on `PATH`, because the previous form checked
        substrings of a generated `ExecStart` -- under which a watchdog
        that *stopped* the beacon every five minutes was a one-word edit
        the suite stayed green for.
        """
        for state, flock_exit, should_restart, why in self.WATCHDOG_STATES:
            with self.subTest(state=state, flock_exit=flock_exit):
                calls = self._watchdog(state, flock_exit)
                restarts = [line for line in calls
                            if line.startswith("restart ")]
                if should_restart:
                    self.assertEqual(
                        restarts, ["restart raccoon-beacon.service"],
                        "the watchdog did nothing and %s: %r"
                        % (why, calls))
                else:
                    self.assertEqual(
                        restarts, [],
                        "the watchdog restarted the beacon and %s: %r"
                        % (why, calls))
                self.assertEqual(
                    [line for line in calls
                     if line.startswith(("stop ", "kill ", "disable ",
                                         "mask "))], [],
                    "the watchdog does something other than restart: %r"
                    % (calls,))

    def test_the_watchdog_timer_fires_on_the_interval_it_claims(self):
        # The heading and the operator summary both say "every 5
        # minutes", and nothing held the numbers: every mutation of
        # them survived the suite.
        persist = _read("software", "setup", "persist.sh")
        timer = persist.split(
            "cat > /etc/systemd/system/raccoon-beacon-check.timer", 1)[1]
        timer = timer.split("\nEOF\n", 1)[0]
        # **Whole lines.** `assertIn("OnBootSec=120", ...)` is satisfied
        # by `OnBootSec=1200`, so a twenty-minute delay after boot
        # survived its own mutation -- the substring trap this file has
        # been caught by before.
        settings = [line.strip() for line in timer.splitlines()
                    if line.strip()]
        self.assertIn("OnUnitActiveSec=300", settings,
                      "the timer no longer fires every 5 minutes, which "
                      "is what this script and its summary promise: %r"
                      % (settings,))
        self.assertIn("OnBootSec=120", settings,
                      "the first check after boot moved: %r" % (settings,))
        self.assertEqual(
            [line for line in settings if line.startswith("Persistent")],
            [], "`Persistent=` has effect only with `OnCalendar=`, and "
                "this timer is monotonic -- measured, "
                "`NextElapseUSecRealtime` is empty while "
                "`NextElapseUSecMonotonic` is set, so the line reads as a "
                "guarantee it does not give")
        self.assertIn("every 5 min", persist,
                      "the operator summary and the timer have drifted")

    def test_the_watchdog_asks_the_guard_and_not_the_units_result(self):
        # The one thing the behaviour test above cannot see, because a
        # stub answers whatever it is asked: that the question put to
        # systemd is the unit's *state* and not its last result.
        persist = _read("software", "setup", "persist.sh")
        body = persist.split(
            "cat > /usr/local/sbin/raccoon-beacon-check <<'CHKEOF'\n",
            1)[1].split("\nCHKEOF\n", 1)[0]
        self.assertIn("flock -n", body,
                      "the check no longer asks the duplicate guard, "
                      "which is the only thing that knows whether a "
                      "beacon is running under some other unit")
        self.assertNotIn("-p Result", body,
                         "`Result` is `success` for a unit that exited 0 "
                         "on purpose, never ran, is still starting, or "
                         "does not exist -- measured on systemd 252")

    def test_both_provisioning_paths_install_the_scout(self):
        # **The same argument, for the unit the way out needs.**
        #
        # `services/install.sh` installs and enables `raccoon-scout`
        # unconditionally and says why: "an operator who switches the
        # block on later has a policy with no scout behind it and no
        # line saying so." `build_image.sh` omitted it entirely, so a
        # device flashed from the image ran the ladder with **no
        # evidence at all** -- `_way_out_document()` always `None`, so
        # rung 2's `credential` and `portal` and rung 3 declined for
        # ever, while **rung 4 stayed reachable at hour 7**, because
        # `_way_out_out_of_order` gates on rung 3's prior and not on
        # whether rung 3 was ever tried. The page's opening promise is
        # that the implant reaches that move last; on the image path it
        # was the only loud move it could reach.
        #
        # The units `build_image.sh` leaves out deliberately are
        # asserted as deliberate elsewhere in this file; this one was
        # declared nowhere.
        for where, provisioning in (
                ("services/install.sh",
                 _read("services", "install.sh")),
                ("build_image.sh's first-boot script",
                 BUILD_IMAGE.read_text().split(
                     "first-boot.sh\" <<'FBEOF'", 1)[1]
                 .split("\nFBEOF", 1)[0])):
            with self.subTest(provisioning=where):
                # **The two lines separately.** Asking only for
                # `"raccoon-scout.service"` is satisfied by the
                # `enable` line on its own, so dropping the `cp`
                # survived -- an assertion too loose to tell the two
                # halves apart.
                placed = [line for line in provisioning.splitlines()
                          if "raccoon-scout.service" in line
                          and ("cp " in line or "install " in line)]
                self.assertTrue(
                    placed,
                    "%s never copies the way-out scout's unit into place, "
                    "so an implant provisioned that way has a ladder with "
                    "no evidence under it and rung 4 as its only reachable "
                    "loud move" % where)
                self.assertIn(
                    "enable raccoon-scout.service", provisioning,
                    "%s installs the scout's unit and never enables it"
                    % where)

    # ── Known limits ──

    def test_known_limits_records_the_four_gsocket_limits(self):
        section = self._limits_section()
        bullets = re.findall(r"^- \*\*", section, re.M)
        self.assertEqual(len(bullets), 4,
                         "%r holds %d entries; this leg has four limits"
                         % (GSOCKET_LIMITS_HEADING, len(bullets)))
        flat = " ".join(section.split()).lower()
        for phrase, what in (
                ("a generated build has four legs",
                 "the generator cannot carry this one"),
                ("the carrier is a second process",
                 "what killing it costs"),
                ("third-party relay network",
                 "what reachability now depends on"),
                ("the implant's carrier opens a local forward",
                 "what the implant exposes locally"),
                ("unauthenticated at the transport level",
                 "what reaching that forward does not need"),
                ("aes-256-gcm envelope",
                 "the bound on what reaching it buys"),
                ("it binds every interface",
                 "the measured scope of that forward"),
                ("v1.4.43",
                 "the version the bind was measured at"),
                ("tools/utils.c:1238-1259",
                 "the source that settles it"),
                ("indicator",
                 "the cover-identity consequence, which no envelope bounds"),
                ("gsocket_forward_firewall.sh",
                 "the remedy, which ships with the provisioning")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, GSOCKET_LIMITS_HEADING)

        # What this entry used to say. It was honest while nobody had
        # measured the bind; now it would be a guess undoing a
        # measurement, in either direction.
        for stale in ("binds only 127.0.0.1", "loopback only",
                      "is unverified", "not known"):
            self.assertNotIn(
                stale, flat,
                "the entry says %r about a forward that has been measured "
                "in upstream source" % stale)

        # Its own section, above the hardening pass's groups and outside
        # them. Those five groups are counted bullet for bullet against
        # _OPEN_FINDINGS, and these four are not findings that pass left
        # open -- they are properties of a transport written after it.
        self.assertLess(self.limits.index(GSOCKET_LIMITS_HEADING),
                        self.limits.index(HARDENING_HEADING),
                        "the gsocket section sits inside the hardening "
                        "pass's section, whose bullets are counted")
        hardening = self.limits.split(HARDENING_HEADING, 1)[1]
        self.assertNotIn("gs-netcat", hardening,
                         "a gsocket limit has been filed under the hardening "
                         "pass's severity groups, which are that pass's")

    # ── the shipped blocks ──

    def test_the_shipped_gsocket_blocks_are_disabled(self):
        from software.c2.gsocket.config import load_carriers

        leg = self.config["c2"]["fallback"]["gsocket"]
        self.assertIs(leg["enabled"], False,
                      "the shipped gsocket leg is enabled; a fresh checkout "
                      "must dial no relay network")
        self.assertEqual(
            load_carriers(self.config), [],
            "the shipped config configures a gsocket carrier, so a team "
            "server started from it would join the relay network under "
            "somebody's secret because a file mentioned it")
        self.assertIn("gsocket_carrier", self.config["c2"],
                      "the carrier block is absent from the shipped file, so "
                      "nothing tells an operator the server side exists")
        self.assertFalse(self.config["c2"]["gsocket_carrier"],
                         "the carrier block ships with an entry in it")
        # No secret, and no path to one: this file is in git and is pasted
        # into tickets.
        self.assertFalse(leg.get("secret_file"),
                         "the shipped leg names a secret file")
        self.assertEqual([key for key in leg if "secret" in key],
                         ["secret_file"],
                         "the shipped leg carries a secret-bearing key other "
                         "than the path to a 0600 file")

    def test_the_shipped_config_validates(self):
        from software.c2.gsocket.config import (LEG_DEFAULTS, load_carriers,
                                                validate_leg)

        # Both halves of what the server does at startup, on the real
        # file. `load_carriers` is a `parser.error` away from a refused
        # start, and `validate_leg` is what the implant reads.
        self.assertEqual(load_carriers(self.config), [])
        leg = validate_leg(self.config["c2"]["fallback"]["gsocket"])
        self.assertFalse(leg["enabled"])

        # The five defaulted keys are shipped written out, and they agree
        # with the defaults. A bare `scheme:` or `local_port:` is `None`,
        # which these five refuse -- unlike `secret_file`, where `None`
        # means "absent" and is correct in a file that predates every
        # build.
        for key, value in LEG_DEFAULTS.items():
            with self.subTest(key=key):
                self.assertIn(
                    key, self.config["c2"]["fallback"]["gsocket"],
                    "the shipped leg leaves %s out; written out, it is one "
                    "fewer thing to read the source for" % key)
                self.assertEqual(
                    leg[key], value,
                    "the shipped %s is not the documented default" % key)

    # ── provisioning and the unit ──

    def test_the_binary_is_pinned_at_build_time_and_never_fetched_on_target(
            self):
        build = BUILD_IMAGE.read_text()
        version = re.search(r'^GSNETCAT_VERSION="([^"]+)"', build, re.M)
        digest = re.search(r'^GSNETCAT_SHA256="([0-9a-f]{64})"', build, re.M)
        self.assertIsNotNone(version, "build_image.sh pins no gs-netcat "
                                      "version")
        self.assertIsNotNone(digest, "build_image.sh records no gs-netcat "
                                     "sha256, so the download is checked "
                                     "against nothing")
        url = [line for line in build.splitlines()
               if line.startswith("GSNETCAT_URL=")]
        self.assertTrue(url, "build_image.sh has no gs-netcat URL")
        self.assertIn("${GSNETCAT_VERSION}", url[0],
                      "the URL does not fetch the pinned version, so the pin "
                      "and the download can drift apart")
        self.assertLess(build.index("GSNETCAT_VERSION="),
                        build.index("# \u2500\u2500 Defaults \u2500\u2500"),
                        "the pin is not up with PARROT_VERSION, where the "
                        "other pinned download lives")

        # The shipped configuration expects the binary the image installs.
        # Two digests that disagree are a leg that refuses to start with a
        # reason that reads as a replaced binary.
        self.assertEqual(
            self.config["c2"]["fallback"]["gsocket"]["sha256"],
            digest.group(1),
            "configs/raccoon.yaml expects a different gs-netcat than "
            "build_image.sh installs")

        # Nothing about the binary may happen on the target. The
        # first-boot script is the part of this file that runs there.
        first_boot = build.split("first-boot.sh\" <<'FBEOF'", 1)[1] \
                          .split("\nFBEOF", 1)[0]
        for needle in ("gs-netcat", "hackerschoice", "GSNETCAT"):
            self.assertNotIn(needle, first_boot,
                             "the first-boot script, which runs on the "
                             "implant, touches the gs-netcat download")

    def test_the_carrier_unit_needs_no_socket_and_carries_no_secret(self):
        self.assertTrue(GSOCKET_UNIT.is_file(),
                        "services/raccoon-gsocket.service is missing")
        unit = GSOCKET_UNIT.read_text()
        directives = _directive_lines(unit)

        self.assertFalse(
            (REPO / "services" / "raccoon-gsocket.socket").exists(),
            "the carrier unit has a .socket sibling; it binds nothing and "
            "needs no privileged port, so there is no descriptor to inherit")
        self.assertNotIn(".socket", directives,
                         "the carrier unit refers to a socket unit")

        user = [line.split("=", 1)[1].strip()
                for line in directives.splitlines()
                if line.startswith("User=")]
        self.assertTrue(user, "the carrier unit names no user, so it is root")
        self.assertNotIn(user[0], ("root", "0"),
                         "the carrier unit runs as root; it binds nothing "
                         "and holds no key")

        self.assertIn("EnvironmentFile=/etc/raccoon/gsocket.env", directives,
                      "the carrier unit does not read its secret file's path "
                      "from /etc/raccoon/gsocket.env")
        self.assertIn("-k ${RACCOON_GSOCKET_SECRET_FILE}", directives,
                      "the carrier unit does not point gs-netcat -k at the "
                      "path from that file")
        self.assertNotIn(" -s ", directives,
                         "the carrier unit passes a secret on a command "
                         "line, which /proc/<pid>/cmdline publishes")
        # The implant installer places implant units only. This one is the
        # team server's side, and it reaches a host two other ways -- the
        # repository checkout, and build_image.sh's rsync of services/ into
        # the image -- so dropping it into /etc/systemd/system on a
        # drop-box buys nothing and risks the one thing nobody wants: a
        # unit with `WantedBy=multi-user.target` and `Restart=always` that
        # makes an *implant* run the server side of this leg. The
        # installer tells a team server what to do instead, which is the
        # useful half.
        installer = _read("services", "install.sh")
        self.assertIn("raccoon-gsocket", installer,
                      "services/install.sh says nothing about the carrier "
                      "unit, so nothing tells a team server it exists")
        for banned in ('cp "${SCRIPT_DIR}/raccoon-gsocket.service"',
                       "systemctl enable raccoon-gsocket"):
            self.assertNotIn(
                banned, installer,
                "services/install.sh runs %r: the implant installer places "
                "the server side of this leg, which the listener and tunnel "
                "units are deliberately not given either" % banned)

    def test_the_blocking_check_is_the_implants_own_argv(self):
        from software.c2.gsocket.carrier import implant_argv

        # The value of that check is entirely that somebody runs the
        # process the implant runs. `-w` went missing from all three
        # copies of the line once: it makes that end a client that
        # *waits* for its peer, so a line without it measures a different
        # process -- and the project then trusts the answer.
        flags = [word for word in implant_argv("/opt/gs-netcat", "/f", 1)
                 if word.startswith("-")]
        self.assertEqual(
            flags, ["-k", "-w", "-p"],
            "the implant's argv is no longer -k/-w/-p, so the command the "
            "documentation tells somebody to measure is the wrong process. "
            "Update the three places that show it and this list")
        shown = "gs-netcat -k <file> -w -p <port>"
        for where, text in (("docs/LISTENERS.md", self.guide),
                            ("docs/AGENT.md", self.limits),
                            ("the plan's manual-verification list",
                             _read("docs", "superpowers", "plans",
                                   "2026-11-19-gsocket-carrier.md"))):
            with self.subTest(document=where):
                self.assertIn(shown, text,
                              "%s does not show the blocking check as %r"
                              % (where, shown))

    def test_the_comment_the_docs_point_at_agrees_with_them(self):
        # Both *Known limits* and the guide send a reader to the comment
        # above `GsocketCarrier.argv`. It used to record the bind address
        # as an open question, and before that as loopback-only; it now
        # has to carry the measured answer and the source that settles
        # it, because a reader who follows a pointer and finds an older
        # story trusts the wrong one.
        text = _read("software", "c2", "gsocket", "carrier.py")
        comment = text.split("# \u2500\u2500 the command lines \u2500\u2500",
                             1)[1].split("def argv", 1)[0]
        flat = " ".join(" ".join(line.lstrip().lstrip("#").strip()
                                 for line in comment.splitlines()).split())
        lowered = flat.lower()
        for needle, what in (
                ("measured", "that the question is settled"),
                ("v1.4.43", "the version it was settled at"),
                ("tools/utils.c:1238-1259", "the source that settles it"),
                ("inaddr_any", "what the forward binds")):
            with self.subTest(needle=needle):
                self.assertIn(needle, lowered,
                              "the comment no longer records %s" % what)
        for claim in ("loopback-only", "loopback only", "not verified",
                      "unverified"):
            self.assertNotIn(claim, lowered,
                             "the comment calls the forward %s, which the "
                             "source it cites contradicts" % claim)
        self.assertIn("gs-netcat -k <file> -w -p <port>", flat,
                      "the comment no longer shows the implant's own argv, "
                      "which is the shape the measurement is about")
        self.assertIn("ss -ltnp", flat,
                      "the comment no longer names the check that confirms "
                      "it on a real implant")

    # ── the front page ──

    def test_the_readme_counts_five_channels_and_says_who_gets_the_fifth(self):
        badge = [line for line in self.readme.splitlines()
                 if "badge/transport" in line]
        self.assertTrue(badge, "the README has no transport badge")
        self.assertIn("gsocket", badge[0],
                      "the transport badge does not name gsocket")

        rows = [line for line in self.readme.splitlines()
                if line.startswith("| **C2 Transport**")]
        self.assertEqual(len(rows), 1, "no single C2 Transport row")
        flat = " ".join(rows[0].split()).lower()
        self.assertIn("5 channels", flat,
                      "the C2 Transport row does not say five channels")
        self.assertIn("gsocket", flat)
        self.assertIn("hardware implant", flat,
                      "the row does not say the fifth leg is the hardware "
                      "implant's only")


class TestTheEgressDeciderIsDocumentedAndShipsDisabled(unittest.TestCase):
    """The decider's page, its shipped block, and its Known-limits section.

    The decider takes connection-establishing actions on a dropped device
    with nobody watching, so the page has to state what it may *never* do
    before it states a rule -- the same discipline the gsocket guide keeps
    about a leg nobody here can see. The four refusals and the one-cycle
    cost are held here; the shipped block is held against the implant's own
    reader -- the full assertion that it reads cleanly is in
    `test_egress_policy.py`'s `TestTheShippedPolicy`, so this one only
    pins that the block exists, ships disabled, and is accepted with no
    warning logged.
    """

    @classmethod
    def setUpClass(cls):
        cls.guide = _read("docs", "EGRESS_DECIDER.md")
        cls.readme = README.read_text()
        cls.limits = AGENT_DOC.read_text()
        cls.config = _config()

    def _limits_section(self):
        self.assertIn("\n" + EGRESS_LIMITS_HEADING, self.limits,
                      "docs/AGENT.md has no %r section under Known limits"
                      % EGRESS_LIMITS_HEADING)
        return self.limits.split(
            EGRESS_LIMITS_HEADING, 1)[1].split("\n### ", 1)[0]

    def present(self, flat, phrase, what, where):
        self.assertIn(" ".join(phrase.split()).lower(), flat,
                      "%s: %r is not in %s" % (what, phrase, where))

    # ── the page exists and is reachable ──

    def test_the_guide_exists_and_the_readme_links_it(self):
        self.assertTrue(EGRESS_GUIDE.is_file(),
                        "docs/EGRESS_DECIDER.md is missing")
        self.assertGreater(len(self.guide), 2000,
                           "the guide is a stub")
        self.assertIn("docs/EGRESS_DECIDER.md", self.readme,
                      "the README does not link the guide")

    # ── what it may never do, before a single rule ──

    def test_the_guide_states_what_the_decider_may_never_do(self):
        flat = " ".join(self.guide.split()).lower()

        # Where the guide first shows a rule. The four refusals have to
        # stand above it: a reader who has reached a `try:` has already
        # started composing a policy, and the gate they cannot widen is
        # the thing they must read first.
        rule_marks = [flat.index(mark) for mark in ("try:", "rules:")
                      if mark in flat]
        self.assertTrue(rule_marks,
                        "the guide shows no rule at all, so it is not the "
                        "page that configures the decider")
        first_rule = min(rule_marks)

        for phrase, what in (
                ("sleep", "the pointed refusal: the decider may never sleep"),
                ("the only verb the server-side model has for a stuck beacon",
                 "why sleep is the one that matters -- the two deciders are "
                 "not equivalent"),
                ("disabling or deprioritising a leg",
                 "the second refusal: it may not weaken the chain"),
                ("persistence",
                 "the third refusal names persistence"),
                ("watchdog",
                 "the third refusal names the watchdog"),
                ("tunnel",
                 "the third refusal names the tunnel"),
                ("in code",
                 "that the gate is in code"),
                ("cannot add to it",
                 "that configuration selects from the set and cannot widen "
                 "it")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "docs/EGRESS_DECIDER.md")
                at = flat.index(" ".join(phrase.split()).lower())
                self.assertLess(
                    at, first_rule,
                    "%r comes after the guide's first rule: what the decider "
                    "may never do has to be read before a policy is written"
                    % phrase)

    # ── a rule this build can never run ──

    def test_the_page_says_such_a_rule_is_dropped_when_the_policy_is_read(
            self):
        flat = " ".join(self.guide.split()).lower()
        for phrase, what in (
                ("can never run is dropped the same way",
                 "that a rule naming a verb this build cannot run is "
                 "dropped when the policy is read"),
                ("`gsocket` on one whose `c2.fallback.gsocket` is off",
                 "the setting that drops a gsocket rule"),
                ("spent all three attempts of every stuck window",
                 "what carrying such a rule cost before it was dropped"),
                ("suppressed the carrier latch",
                 "the second half of the cost")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "docs/EGRESS_DECIDER.md")

    def test_the_shipped_policy_names_a_verb_the_shipped_build_has_not(self):
        # The paragraph above is about *this* build and not a
        # hypothetical one: the third shipped rule names `gsocket` and the
        # shipped carrier is off. If a later change switches the carrier
        # on or drops that rule, this fails and the page is corrected
        # with it instead of going quietly stale.
        verbs = [rule.get("try") for rule
                 in self.config["c2"]["egress_decider"]["rules"]]
        self.assertIn("gsocket", verbs,
                      "the shipped policy no longer names `gsocket`: %r"
                      % (verbs,))
        self.assertFalse(
            self.config["c2"]["fallback"]["gsocket"].get("enabled"),
            "the shipped build now carries a carrier, so the page's "
            "sentence about the shipped pair is no longer true")

    # ── the one-cycle cost ──

    def test_the_guide_states_the_one_cycle_cost(self):
        flat = " ".join(self.guide.split()).lower()
        for phrase, what in (
                ("may not act on the first stuck cycle",
                 "the cause of the cost"),
                ("one cycle later",
                 "the cost itself: the carrier may come up a cycle later"),
                ("a policy whose first rule",
                 "that a policy can undo it"),
                ("gsocket",
                 "the rule that restores the old timing"),
                ("restores",
                 "that such a policy restores today's timing")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, "docs/EGRESS_DECIDER.md")

    # ── the shipped block ──

    def test_the_shipped_block_is_disabled_and_reads(self):
        from software.c2 import beacon as beacon_mod

        block = self.config["c2"]["egress_decider"]

        # Accepted by the implant's own reader, and with nothing logged:
        # a shipped block the beacon warns about is a shipped block that
        # would be refused on the one host nobody can debug remotely.
        handler = _CountingWarnings()
        logger = beacon_mod.logger
        propagate = logger.propagate
        logger.addHandler(handler)
        logger.propagate = False
        try:
            policy = beacon_mod.read_egress_policy(block)
        finally:
            logger.removeHandler(handler)
            logger.propagate = propagate

        self.assertEqual(handler.messages, [],
                         "the implant's reader warned about the shipped "
                         "block: %r" % handler.messages)
        self.assertFalse(policy["enabled"],
                         "the shipped decider is enabled; a fresh checkout "
                         "must decide nothing")
        self.assertTrue(policy["rules"],
                        "the shipped block ships no rules, so enabling it "
                        "would be refused")

    # ── Known limits: the three the decider adds ──

    def test_known_limits_records_the_three_gsocket_decider_limits(self):
        section = self._limits_section()
        flat = " ".join(section.split()).lower()
        for phrase, what in (
                # 1. drop-box only.
                ("drop-box only",
                 "the first limit: a generated build has no decider"),
                ("a generated build has no decider",
                 "what drop-box-only means for the build the server makes"),
                ("where a proxy is most likely",
                 "the cost of it: the proxy verbs are gone on exactly the "
                 "corporate host a proxy is likeliest on"),
                # 2. sleep.
                ("sleep",
                 "the second limit names sleep"),
                ("the two deciders are not equivalent",
                 "that the implant decider and the server decider differ"),
                # 3. the two flags that used to be dead.
                ("dot1x_seen",
                 "the third limit names the first of the two flags"),
                ("portal_answered",
                 "the third limit names the second"),
                ("the scout",
                 "what sets them now: they were dead until this work, and "
                 "the limit is no longer that nothing sets them"),
                ("docs/way_out.md",
                 "where the reader goes for the half that does")):
            with self.subTest(phrase=phrase):
                self.present(flat, phrase, what, EGRESS_LIMITS_HEADING)

        # Its own section, not filed under the hardening pass's groups,
        # whose bullets are counted against that pass -- the same rule the
        # gsocket section is held to.
        self.assertIn(EGRESS_LIMITS_HEADING, self.limits)
        self.assertLess(self.limits.index(EGRESS_LIMITS_HEADING),
                        self.limits.index(HARDENING_HEADING),
                        "the egress-decider section sits inside the "
                        "hardening pass's section, whose bullets are counted")


class _CountingWarnings(logging.Handler):
    """Every message the beacon's logger emitted, so a count can be zero.

    `assertNoLogs` arrived in 3.10 and this repository is on 3.9, and the
    claim here is that the shipped block logs *nothing* -- a count of
    zero, which `assertLogs` cannot make. The same handler shape
    `test_egress_policy.py` uses, kept local because this is its only
    caller here.
    """

    def __init__(self):
        logging.Handler.__init__(self, level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    @property
    def messages(self):
        return [record.getMessage() for record in self.records]


_HARDWARE = (r"(?:raspberry(?: pi)?|\bpi\b|\barm\d*\b|architecture|board"
             r"|hardware|device)")
_NEGATED = r"(?<!not )(?<!never )(?<!cannot )(?<!nor )(?<!no )"
_DETECTS_HARDWARE = re.compile(
    # "detects a Raspberry Pi", "knows it is a board", "reads the device"
    _NEGATED + r"\b(?:detect|recogni[sz]|identif|infer|read|know|sees?)\w*"
    r"\s+(?:(?:it|that it)\s+(?:is|'s)\s+)?(?:a |an |the |what )?"
    + _HARDWARE
    # "a Raspberry Pi is detected", "the board was recognised"
    + r"|\b" + _HARDWARE + r"\w*\s+(?:is |are |was |gets |being )?"
    r"(?:detected|recogni[sz]ed|identified|inferred|known)\b"
    # "board-aware", "auto-detects"
    r"|-aware\b|\bauto-?detect")


def _claims_hardware_detection(text):
    """The first phrase in `text` that says the console detects hardware.

    The console detects none: the HELLO carries no board model,
    architecture or MAC, and nothing in software/ reads the device tree.
    Verb-first, passive and compound forms are all matched; a negated
    verb ("detects no hardware", "does not detect") is not a claim.

    **If this flagged a sentence you believe is correct, read this.** The
    negation guard is a fixed-width look-behind on the word *immediately*
    before the verb -- `not`, `never`, `cannot`, `nor`, `no` -- so a
    negation anywhere further back is not seen. "It **never** claims to
    detect a board" and "we make **no** attempt to read the
    architecture" both read as claims here, because the word before
    `detect` is "to" and the word before `read` is "to". That is the
    stricter direction and it stays: a false positive costs a rewritten
    sentence, a false negative ships a promise the code does not keep.
    Put the negation *immediately* before the verb -- "does not detect a
    board", "cannot read the architecture" -- and it passes. One word
    further away is one word too far: "no code reads the architecture"
    is flagged, because the word before `reads` is "code".
    """
    found = _DETECTS_HARDWARE.search(text)
    return found.group(0) if found else None


TUNNEL_DOC = REPO / "docs" / "TUNNEL.md"
DESIGN_DOC = (REPO / "docs" / "superpowers" / "specs"
              / "2026-11-19-operator-shell-window-design.md")


class TestTheTunnelPageDocumentsTheShellSession(unittest.TestCase):
    """The shell session, which is recorded nowhere an operator reads.

    The whole feature -- a terminal served over the tunnel, its two
    server-side switches, the attach client, what a transcript holds, and
    what the session leaves on the host -- was built across ten tasks and
    documented in none of them. This is the page a reader has, so these
    assert the facts they cannot get anywhere else. Claims, not sentences:
    the prose is free, the facts are not.
    """

    @classmethod
    def setUpClass(cls):
        cls.doc = " ".join(TUNNEL_DOC.read_text().split()).lower()

    def present(self, needle, what):
        self.assertTrue(" ".join(needle.split()).lower() in self.doc,
                        "%s: %r is not in docs/TUNNEL.md" % (what, needle))

    def absent(self, needle, what):
        self.assertFalse(" ".join(needle.split()).lower() in self.doc,
                         "%s: %r should no longer be in docs/TUNNEL.md"
                         % (what, needle))

    # The drop-box's crown, which the console draws and this page has to
    # explain. Asserted inside *The shape of the console* and not across
    # the whole page: "no beacon above it" and "drop-box" already turn up
    # in half a dozen other places, so a page-wide match would stay green
    # with the crown's paragraph deleted.
    def console_section(self):
        start = self.doc.index("### the shape of the console")
        # `doc` is one flattened line: the section ends at the next
        # second-level heading.
        end = self.doc.index(" ## ", start)
        return self.doc[start:end]

    def test_the_guide_says_what_the_crown_means(self):
        section = self.console_section()
        # Claims only the new paragraphs carry: "drop-box" and `HELLO`
        # were in this section before the crown, so asserting them would
        # stay green with the paragraphs deleted.
        for claim, what in (
                ("crown", "that the console draws one"),
                ("no beacon above it", "the one thing the endpoint reports"),
                ("`standalone` in `features`", "the word it reports, "
                 "and where"),
                ("has not checked in yet", "the host a crown read off the "
                 "link would wrongly land on"),
                ("does not depend on the link", "that a linked endpoint "
                 "can be crowned too"),
                ("however it was launched",
                 "that the crown follows the announcement and not the "
                 "launch mechanism -- this page opened by defining the "
                 "crowned endpoint as the one 'started from "
                 "services/raccoon-tunnel.service', which is the shape "
                 "the console's hover and C2_DEMO.md section 20 were "
                 "corrected out of on 2026-12-03")):
            with self.subTest(claim=claim):
                self.assertIn(claim, section,
                              "%s: %r is not in The shape of the console"
                              % (what, claim))
        # The unit stays, as provenance. Losing it would take with it the
        # one thing a reader setting a drop-box up needs to know.
        self.assertIn("services/raccoon-tunnel.service", section,
                      "the section no longer names the unit a drop-box is "
                      "normally started from; the crown does not rest on "
                      "it, but an operator installing one needs it")
        # And the define-by-launch-mechanism shape is gone from the whole
        # section, not only from its opening sentence: the paragraph
        # below used to say "a laptop started from that unit is crowned
        # too", which is true as an example and wrong as a reason.
        self.assertNotIn("started from that unit", section,
                         "the section still explains the crown by which "
                         "unit started the process, which is not what "
                         "the endpoint announces")
        # The figure under *Attaching to it* shows the crown, so its alt
        # text says so; the explanation is a long way above it.
        embed = next(line for line in TUNNEL_DOC.read_text().splitlines()
                     if "screenshots/27_tunnel_console.png" in line)
        self.assertIn("crowned", embed,
                      "the figure's alt text does not say it shows a crown")
        # The claims are true of the code, not only of the sentence: the
        # endpoint the unit starts announces the word, and the console
        # reads that word and the link not at all.
        standalone = (REPO / "software" / "c2"
                      / "tunnel_standalone.py").read_text()
        self.assertIn("standalone=True", standalone,
                      "the unit the guide names no longer starts the "
                      "endpoint as standalone")
        console = (REPO / "software" / "c2" / "server.py").read_text()
        predicate = console[console.index("function tunnelIsDropBox"):]
        predicate = predicate[:predicate.index("\n}\n")]
        self.assertIn('indexOf("standalone")', predicate)
        self.assertNotIn(".linked", re.sub(r"//[^\n]*", "", predicate),
                         "the crown reads the link, which is the inference "
                         "the guide says it does not make")

    def test_the_guide_says_where_the_crown_is_remembered(self):
        """The ruling the Critical finding settled, written down.

        The crown survives the endpoint going away, and the team server's
        memory of the announcement is per run and never persisted. Both
        halves have to be on the page: the first is what stops an
        operator thinking the drop-box changed when it merely dropped
        off, the second is what stops them thinking a crown that
        disappeared across a restart means the device was re-imaged.
        """
        section = self.console_section()
        for claim, what in (
                ("keeps its crown", "that a disconnected drop-box is "
                 "still crowned"),
                ("in memory only", "where the announcement is kept"),
                ("never written to", "that it is not persisted"),
                ("wear the crown for ever", "the defect persisting it "
                 "would cause"),
                ("team-server restart", "when the crown goes away "
                 "legitimately")):
            with self.subTest(claim=claim):
                self.assertIn(claim, section,
                              "%s: %r is not in The shape of the console"
                              % (what, claim))
        # True of the code, not only of the sentence: the memory exists,
        # and the document the port table is written from does not carry
        # it. `_write_state` names every key that reaches the file.
        tunnel = (REPO / "software" / "c2" / "tunnel" / "server.py").read_text()
        self.assertIn("self._announced", tunnel,
                      "the guide describes a memory the server does not "
                      "keep, so a disconnected drop-box is uncrowned")
        writer = tunnel[tunnel.index("def _write_state("):]
        writer = writer[:writer.index("\n    def ")]
        self.assertNotIn("_announced", writer,
                         "the announcement reaches the port table, so a "
                         "re-imaged drop-box would stay crowned for ever "
                         "-- which is what the guide promises it will not")

    def test_the_guide_does_not_claim_hardware_detection(self):
        # The console detects no hardware: the HELLO carries no board
        # model, no architecture and no MAC, and nothing reads
        # /proc/device-tree/model. What it knows is what the endpoint said
        # about its own deployment. A sentence that says it recognises a
        # Raspberry Pi is a promise the code does not make.
        section = self.console_section()
        self.assertIsNone(_claims_hardware_detection(section),
                          "the section claims the console detects "
                          "hardware: %r" % (_claims_hardware_detection(
                              section),))
        # The negative is said where the operator wonders: it is an
        # endpoint's own word, not a detection.
        self.assertIn("no board model", section,
                      "the section does not say what the HELLO lacks")
        # And it is true of the code the sentence is about.
        for path in sorted((REPO / "software").rglob("*.py")):
            if "tests" in path.parts:
                continue
            self.assertNotIn("device-tree", path.read_text(),
                             "%s reads the device tree, so the guide's "
                             "'detects no board' is no longer true"
                             % path.relative_to(REPO))

    def test_the_guide_says_an_older_image_shows_no_crown(self):
        section = self.console_section()
        for claim, what in (
                ("built before", "which images"),
                ("announces no `features`", "why it is uncrowned"),
                ("shows no crown", "what the operator sees"),
                ("until the image is updated", "what ends it"),
                ("a `features` that is not a list at all",
                 "that a value of the wrong shape is no announcement"),
                ("an item that is not a string is skipped",
                 "that a stray item in a list is noise, not a veto"),
                ("has not reached this team server",
                 "the commonest diagnosis, which has to come FIRST: an "
                 "operator sent to check the image for an endpoint that "
                 "has simply not dialled in yet re-images a working "
                 "drop-box"),
                ("an image to check", "the diagnosis, which is not "
                 "only the old-image one")):
            with self.subTest(claim=claim):
                self.assertIn(claim, section,
                              "%s: %r is not in The shape of the console"
                              % (what, claim))
        # Order, not only presence. The old paragraph offered the image
        # as the one explanation; the endpoint being absent from this run
        # is both commoner and cheaper to check, so it is named first.
        self.assertLess(section.index("has not reached this team server"),
                        section.index("an image to check"),
                        "the guide offers the image as the diagnosis "
                        "before it offers the endpoint not having dialled "
                        "in, which is the commoner cause")
        # Both halves of that are the code's: the tunnel server reads a
        # value that is not a list as an empty announcement and skips a
        # non-string item inside one -- so a list that carries the word
        # beside a stray IS read, and crowned -- and the console's own
        # guard refuses a non-array.
        from software.c2.tunnel.server import _features
        self.assertEqual(_features("standalone"), ())
        self.assertEqual(_features({"standalone": True}), ())
        self.assertEqual(_features(["standalone", 3, None]),
                         ("standalone",))
        console = (REPO / "software" / "c2" / "server.py").read_text()
        self.assertIn("Array.isArray(row.features)", console)

    def test_the_guide_describes_the_console_and_the_store(self):
        # The panel became a console on 2026-12-02. A guide that still
        # said "add a block and restart" would send a reader to an editor
        # for something the interface now does.
        self.present("new tunnel server", "the control that makes one")
        self.present("tunnel-server.json", "where the console keeps it")
        self.present("one tunnel server per deployment",
                     "why there is no table of them")
        self.absent("add a c2.tunnel_server block to raccoon.yaml and "
                    "restart the team server",
                    "the sentence the console replaced")

    def test_the_guide_says_a_console_server_comes_back_serving(self):
        self.present("comes back serving",
                     "what a restart does with a console-created server")
        # And that Start and Stop are what keep that answer true. Without
        # them the store recorded only what the create did, so a server
        # started from the console did not come back and one stopped on
        # purpose came back anyway.
        self.present("start* and *stop* in the console each write that "
                     "answer back",
                     "what keeps the restart's answer true")
        self.present("a store left over from before that block was "
                     "written is ignored",
                     "what happens to a stale store under a live block")

    def test_the_guide_still_promises_not_to_write_the_shell_range(self):
        # The promise this round was built around, word for word. The
        # console creates a tunnel server and configures its own sockets;
        # the shell port range is a root shell on the implant host and
        # stays a file act.
        self.present("it will not edit `configs/raccoon.yaml`: a missing "
                     "shell port range is reported as the reason, not "
                     "fixed behind your back",
                     "the promise about the shell port range")
        self.present("origin", "which half configured the live one")

    def test_the_guide_shows_the_console_rather_than_the_old_overlay(self):
        raw = TUNNEL_DOC.read_text()
        self.assertIn("screenshots/27_tunnel_console.png", raw)
        self.assertNotIn("36_tunnel_panel.png", raw,
                         "the guide embeds a figure of the overlay this "
                         "console replaced")

    def test_the_tunnel_page_documents_the_shell_switch_and_the_attach_command(
            self):
        # Two server-side switches and nothing on the implant. The shell
        # port range opens the port at all; absent, there is none. The
        # transcript directory is the second switch, off by default.
        self.present("shell session", "what the feature is called")
        self.present("nothing listens on the", "no port is opened on the "
                     "implant itself")
        self.present("shell_port_first", "the first half of the shell "
                     "port range switch")
        self.present("shell_port_last", "the second half of it")
        self.present("shell_transcript_dir", "the transcript directory "
                     "switch, the second of the two")
        # The forward is first, then the recommended attach client, then
        # the socat fallback with its Ctrl-] escape.
        self.present("ssh -L", "the forward the port is reached over")
        self.present("python3 tools/raccoon_shell.py 127.0.0.1",
                     "the recommended attach client")
        self.present("socat -,raw,echo=0,escape=0x1d TCP:127.0.0.1:",
                     "the documented socat fallback")
        self.present("Ctrl-]", "what the socat escape byte is")

    def test_the_tunnel_page_says_the_session_is_root_and_how_to_resize(self):
        # The port grants a shell as the user the endpoint runs as, which
        # under the shipped unit is root. And the geometry is fixed at
        # attach; the remedy for a resize is one stty line.
        self.present("root", "the user the session runs as under the "
                     "shipped unit")
        self.present("set once", "that the geometry is fixed at attach")
        self.present("stty rows", "the resize remedy the attach client "
                     "prints")
        self.present("SIGWINCH", "when the client prints that line")

    def test_the_tunnel_page_says_what_a_transcript_holds(self):
        # The output direction byte for byte, which already contains what
        # the operator typed because the terminal echoes it -- so a
        # credential typed inside a session is in it, unavoidably.
        self.present("output direction", "what a transcript records")
        self.present("the terminal echoes it", "why it also holds input")
        self.present("credentials typed inside a session are in it",
                     "the consequence, in those words")
        self.present("0600 files in a 0700 directory", "the file modes")
        self.present("a .typescript with no .json beside it",
                     "the shape of an interrupted session's files")

    def test_the_tunnel_page_states_the_platform_facts_about_setsid(self):
        # setsid -c is what makes job control work, and util-linux >= 2.21
        # is what it needs. Where it is absent the session still runs but
        # has no controlling terminal.
        self.present("setsid -c", "what the shell is spawned through")
        self.present("util-linux", "what setsid -c needs")
        self.present("2.21", "the version of it")
        self.present("no controlling terminal", "what a host without "
                     "setsid gives the session")
        self.present("job control", "what is off without it")

    def test_the_tunnel_page_says_it_needs_a_feature_advertising_build(self):
        # A build older than this branch is refused with a reason, not
        # asked for a shell and dropped.
        self.present("advertise", "that the endpoint advertises the feature")
        self.present("refused", "what happens to a build that does not")

    def test_the_tunnel_page_lists_the_detection_indicators(self):
        # What the session leaves on the host, in the voice this project
        # already uses for such notes.
        # Not the word `bash`: a zsh login shell is the shell child there,
        # and a pin on the word held the false "a bash child" in place.
        self.present("child of the `python3 -`", "the process the shell "
                     "is a child of")
        self.present("the login shell, `bash` or `zsh`, else `bash` or "
                     "`/bin/sh`", "which shells the child can be")
        self.present("python3 -", "the process it is a child of")
        self.present("pseudo-terminal", "the pty on the host")
        self.present("second connection", "the extra connection on the "
                     "same outbound port")

    def test_the_curl_section_no_longer_claims_the_form_cannot_ask_for_a_tunnel(
            self):
        # Task 10 made that false: the Beacon Gen form now has a tunnel
        # section, posts the block on both delivery paths, and renders the
        # returned identity. The section keeps `drops` and the stagers,
        # which are still curl-only, and loses its tunnel half.
        self.absent("the Beacon Gen form cannot do yet",
                    "the claim Task 10 made false")
        self.absent("posts no `tunnel` block",
                    "the stale half of the old sentence")
        self.present("drops", "what the section still covers")
        self.present("stager_nix", "the other thing it still covers")
        self.present("stager_win", "and the other")

    def test_the_readme_capability_table_names_the_shell_session(self):
        rows = _rows_under(README.read_text(), "| Area | Capability |")
        flat = " ".join(" ".join(rows).split()).lower()
        self.assertIn("shell", flat,
                      "the README capability table does not name the shell "
                      "session")
        self.assertIn("tunnel.md", flat,
                      "the capability row does not point at docs/TUNNEL.md")


class TestTheOperatorShellIsDocumentedAsAWindow(unittest.TestCase):
    """The panel became a window, and three pages still described a modal.

    It died on every page load; now the card survives a reload, `_` parks
    it with the shell still running, and only `✕` ends it. Each of those
    changed a promise a reader relies on -- and one of them, "leaving the
    session queues the shutdown", was left standing as a page promising
    behaviour the code no longer has. These are the claims the prose may
    not soften back: what a closed tab costs, that a reattach is a new
    shell, and what a parked session holds while it waits.
    """

    def test_the_tunnel_page_states_what_a_closed_tab_now_costs(self):
        """The bound changed, and a page that still says "immediately"
        would be the lying documentation this branch keeps finding."""
        text = (REPO / "docs" / "TUNNEL.md").read_text()
        self.assertRegex(text, r"(?i)minimis|parked|window")
        self.assertRegex(text, r"240|four minutes")
        self.assertNotRegex(
            text, r"(?i)closing the (view|panel)[^.]*queues the shutdown",
            "the page still promises that closing the view queues the "
            "shutdown; only the cross does that now")
        # The three above are the task brief's, and measured against the
        # page as this task found it, two of them could not fail and the
        # third was red for the wrong reason:
        #   * "window" was already there, in the geometry paragraph;
        #   * `240|four minutes` failed only because the page's "four
        #     minutes" is wrapped across a line, so what answered that
        #     regex is prose reflowing and not the bound;
        #   * the forbidden sentence read "queues the channel's shutdown",
        #     which the pattern does not match, so it was green over the
        #     very page it was written to forbid.
        # The claims the six tasks actually changed are below, on a
        # whitespace-flattened copy for the reason the second one above
        # demonstrates: a phrase that reads as one sentence is two lines
        # in the file.
        flat = " ".join(text.split())
        self.assertNotRegex(
            flat, r"(?i)clicking outside it",
            "the card is a flex sibling of the content column and not a "
            "modal, so there is no outside to click")
        self.assertNotRegex(
            flat, r"(?i)closing the browser tab all post the same close",
            "a closed tab posts nothing now -- the pagehide handler is "
            "gone -- so the page may not go on charging it nothing")
        self.assertRegex(
            flat, r"240\s*(?:s\b|seconds)",
            "the page does not state, in seconds, the lapse a closed tab "
            "now costs")
        # This half the page already had right, and it is pinned so that a
        # rewrite around it cannot drop it: the lapse is noticed by a
        # check-in, so the margin is only ever paid with one on top.
        self.assertRegex(
            flat, r"(?i)plus one (?:check-in|interval)",
            "the bound is the lapse plus one check-in, and the check-in is "
            "the half an operator waits through")

    def test_the_demo_page_no_longer_promises_that_leaving_ends_it(self):
        """`docs/C2_DEMO.md:89` carried "Leaving the session queues the
        shutdown", which six tasks made false: leaving parks it, and only
        the cross ends it."""
        text = (REPO / "docs" / "C2_DEMO.md").read_text()
        self.assertNotRegex(text, r"(?i)leaving the session queues")
        self.assertRegex(text, r"(?i)minimis|parked")
        # The two above are the brief's, and the second is a floor rather
        # than a pin: "parked" also appears in the reload sentence, so
        # deleting the minimise sentence outright left it green -- measured,
        # not assumed. So the pair that actually changed is named, and in
        # the section that describes the header rather than anywhere on a
        # 1,200-line page.
        header = text.split("### Header Bar", 1)
        self.assertEqual(len(header), 2, "the tour has no Header Bar "
                         "section any more")
        flat = " ".join(header[1].split("\n###", 1)[0].split()).lower()
        for pattern, what in (
                (r"minimis", "that `_` parks the card and the shell keeps "
                             "running"),
                # Tied to the glyph, not to the words: "ends the session"
                # alone is answered by the sentence about a reload no
                # longer ending it, which measured green with the cross's
                # own clause deleted.
                (r"\u2715[^.]{0,80}end", "that `\u2715` is what ends it")):
            self.assertRegex(flat, pattern, "the tour's Header Bar section "
                             "does not say %s" % what)

    def test_the_tunnel_page_says_a_reload_gives_a_new_shell(self):
        """The connection *is* the shell, so a reattach is a fresh `bash`.

        Measured for the design: the pid went 75 -> 78, the working
        directory was back at `/`, and a variable that had been set was
        gone. A page that said a reload "restores your session" would be
        worse than one that said nothing at all, because the operator
        would type into a prompt believing their work was behind it.

        Scoped to the paragraphs that make the claim: "process" and
        "variable" each appear elsewhere on this page, so a
        document-wide search for them proves nothing about this sentence.
        """
        text = TUNNEL_DOC.read_text()
        said = [" ".join(p.split()) for p in text.split("\n\n")
                if re.search(r"(?i)a new shell", " ".join(p.split()))]
        self.assertTrue(said, "the page does not say anywhere that what a "
                        "reload attaches is a new shell")
        flat = " ".join(said).lower()
        for lost, what in (("director", "that the working directory resets"),
                           ("variable", "that the variables are gone"),
                           ("process", "that the processes went with it")):
            self.assertIn(lost, flat, "the page says the shell is a new one "
                          "and not %s" % what)
        # One reload measured `/`, which is where the spawn puts a session
        # and not where every login shell stays; the sentence says which.
        self.assertIn("back where the spawn puts it", flat,
                      "the reload's working directory reads as a rule and "
                      "not as where the spawn puts it")

    def test_the_tunnel_page_prices_a_parked_session(self):
        """Parking is the answer the page recommends, so it costs something.

        A parked session is not a paused one: the stream stays up, which
        means a worker thread on the team server, the connection to the
        shell port, a pty on the device and one of that port's four
        session slots (`beacon.py:_SHELL_MAX_SESSIONS`,
        `tunnel/shell.py:DEFAULT_MAX_SESSIONS`, both 4), for as long as it
        is parked.

        Scoped to the paragraph that makes the claim, and not to every
        paragraph containing "parked": the first version took the latter,
        which swept in the reload paragraph ("open or parked") and got
        `connection` and `pseudo-terminal` from there for free. Measured by
        the review: with that scope, cutting the cost list down to the
        thread and the four slots left this green, so two of the four costs
        were held by nothing.
        """
        text = TUNNEL_DOC.read_text()
        held = [" ".join(p.split()) for p in text.split("\n\n")
                if re.search(r"(?i)parked session is not a free one",
                             " ".join(p.split()))]
        self.assertEqual(len(held), 1, "the page has no one paragraph that "
                         "prices a parked session")
        flat = held[0].lower()
        for cost, what in (("thread", "the worker thread the stream holds"),
                           ("connection", "the connection to the shell port"),
                           ("pseudo-terminal", "the pty on the device"),
                           ("four", "one of the port's four session slots")):
            self.assertIn(cost, flat, "a parked session is not a free one, "
                          "and the page does not name %s" % what)

    def test_the_readme_row_says_the_card_can_be_parked(self):
        """The front page's one clause about the window.

        Read off the row rather than the page: "minimise" and "reload"
        both appear elsewhere in the README, so a row rewritten without
        them would pass a document-wide search. Emphasis is stripped
        first -- `a **new** shell` is the same claim as `a **new shell**`,
        and a test that can be defeated by moving a pair of asterisks is
        a test about formatting.
        """
        row = next((line for line in README.read_text().splitlines()
                    if line.startswith("| Operator Shell |")), None)
        self.assertIsNotNone(row, "the GUI feature table has no Operator "
                             "Shell row")
        flat = re.sub(r"[*`]", "", row).lower()
        for claim, what in (("minimis", "that `_` parks it and the shell "
                                        "keeps running"),
                            ("reload", "that a reload brings the card back"),
                            ("new shell", "that what it attaches is a new "
                                          "shell")):
            self.assertIn(claim, flat,
                          "the capability row does not say %s" % what)

    def _window_prose(self):
        """The three passages that describe the window, and nothing else.

        Scoped, because the patterns in the test below are unambiguous
        only here: "come back" is a true statement about the generator's
        response further up `docs/TUNNEL.md`, and "it is restored" is a
        true statement about the card in the tour's own paragraph. A
        page-wide `assertNotRegex` for either would be a test about the
        rest of the page.
        """
        section = TUNNEL_DOC.read_text().split(
            "\n## Opening one from the interface", 1)
        self.assertEqual(len(section), 2, "docs/TUNNEL.md no longer has the "
                         "section that describes the window")
        found = [("docs/TUNNEL.md", section[1].split("\n## ", 1)[0])]
        for doc, lead in ((DEMO_DOC, "The **Operator Shell** panel"),
                          (README, "| Operator Shell |")):
            lines = [line for line in doc.read_text().splitlines()
                     if line.startswith(lead)]
            self.assertEqual(len(lines), 1, "%s has no single passage "
                             "starting %r" % (doc.name, lead))
            found.append((doc.name, lines[0]))
        return [(name, " ".join(text.split())) for name, text in found]

    def test_no_page_reverses_the_claims_these_tests_pin(self):
        """Softening is caught above; a reversal was not.

        Measured by the review against four of the nine assertions in this
        class: "`_` cannot minimise it: the card is hidden and the shell is
        torn down", "your directory, your variables and your running
        processes all come back", "are restored for you", and "the shell is
        killed ... attaches the same shell, never a new shell" each left
        the file green. Every assertion above asks whether a subject is
        mentioned, and none of them asks what is said about it -- so a page
        that stated the opposite of the measurement would pass. These ask
        the other question, on all three passages.

        The pairs are subject-then-verb inside one sentence rather than two
        separate searches, because "the card survives a page load" and
        "until it is restored" are both true and both sit next to these.
        """
        for name, flat in self._window_prose():
            for lie, what in (
                    (r"(?i)(director|variable|process)\w*[^.;]{0,70}"
                     r"(come back|restored|survive)",
                     "that the shell's own directory, variables or "
                     "processes survive a reload -- the pid went 75 to 78"),
                    (r"(?i)the same shell",
                     "that a reattach gets the same shell"),
                    (r"(?i)never a new shell",
                     "that a reattach is never a new shell"),
                    (r"(?i)cannot minimis",
                     "that the card cannot be parked"),
                    (r"(?i)minimis\w*[^.;]{0,70}"
                     r"(torn down|tears? down|killed|ends the session)",
                     "that `_` ends the session, which is what `\u2715` is "
                     "for")):
                self.assertNotRegex(flat, lie, "%s claims %s" % (name, what))
            # And the positive half of the same claim, so the passage has to
            # say what `_` does and not merely avoid saying the opposite.
            self.assertRegex(flat, r"(?i)keeps running|still running",
                             "%s does not say the shell keeps running while "
                             "the card is parked" % name)

    def test_the_design_records_the_eight_things_this_cannot_do(self):
        """The eight known limitations, which nothing else holds.

        A design is not usually tested here. These eight are the only
        written record of what the feature deliberately cannot do -- each
        one ruled during execution, against a change the plan forbade --
        and the three operator claims above are now pinned while these
        were held by nothing, so they could rot or be dropped silently.
        Subjects, not sentences: the reasoning is free to be rewritten,
        the eight subjects are not. The seventh arrived with the login
        shell: what the view says about history is what the endpoint said
        about itself. The eighth is the one window in which the page can
        print the old answer over a session that runs on the new one.
        """
        section = DESIGN_DOC.read_text().split(
            "\n## Known limitations, as built\n", 1)
        self.assertEqual(len(section), 2, "the design no longer records what "
                         "this feature cannot do")
        body = section[1].split("\n## ", 1)[0].split("\n---", 1)[0]
        entries = re.findall(r"^\d+\. \*\*", body, re.M)
        self.assertEqual(len(entries), 8, "the section has %d entries; eight "
                         "limitations were ruled" % len(entries))
        flat = " ".join(body.split()).lower()
        for subject, what in (
                ("count, not an identity",
                 "that the resume checks how many sessions the claim has, "
                 "not whether this id is one of them"),
                ("duplicated tab", "that Duplicate Tab clones the id and "
                                   "both tabs resume it"),
                ("content column is hidden",
                 "that an agent clicked while the card is open renders "
                 "into a hidden node"),
                ("fixed for the life of the connection",
                 "that nothing resizes a terminal after it is attached"),
                ("while parked is read after a restore",
                 "that a refusal is read on the restore and not in the "
                 "parked entry -- the subject changed with the merge "
                 "blocker: the sentence used to be written only into a "
                 "terminal the next poll tick disposed, and now rides on "
                 "`opshellLast` into the card"),
                ("not a free one", "what a parked session holds"),
                ("what the endpoint reported about itself",
                 "that the history guard is the endpoint's own claim, which "
                 "the team server cannot verify"),
                ("up to one poll old",
                 "that the page attaches with state up to one poll old, so "
                 "a reconnect inside that window runs a session on the new "
                 "answer under the old word")):
            self.assertIn(subject, flat,
                          "the section does not record %s" % what)


class TestTheShellAccountIsTrueOfTheLoginShellWork(unittest.TestCase):
    """What six tasks changed about the shell, said where a reader looks.

    The session now runs the user's own login shell where there is one, so
    five statements that were true of a session that was always bash became
    false, and one thing the user asked for -- colour -- was written down
    nowhere. Each test here takes the paragraph that makes a claim and reads
    that paragraph, flattened, and not the page: the pages wrap, and a
    pattern run over a whole document has twice been green over the very
    sentence it was written to forbid, because it was answered by a
    different paragraph.
    """

    @staticmethod
    def flat(text):
        return " ".join(text.split())

    def blocks(self, text):
        return [self.flat(b) for b in text.split("\n\n") if b.strip()]

    def one_block(self, text, pattern, what):
        found = [b for b in self.blocks(text) if re.search(pattern, b)]
        self.assertEqual(len(found), 1, "%d paragraphs say %s, wanted one "
                         "(pattern %r)" % (len(found), what, pattern))
        return found[0]

    def tunnel_section(self, heading, end="\n#"):
        parts = TUNNEL_DOC.read_text().split("\n" + heading + "\n", 1)
        self.assertEqual(len(parts), 2, "docs/TUNNEL.md has no %r" % heading)
        return parts[1].split(end, 1)[0]

    def design_section(self, heading):
        parts = DESIGN_DOC.read_text().split("\n" + heading + "\n", 1)
        self.assertEqual(len(parts), 2, "the design has no %r" % heading)
        return parts[1].split("\n## ", 1)[0]

    def test_the_tunnel_page_says_which_shell_runs_and_what_history_costs(self):
        text = " ".join(TUNNEL_DOC.read_text().split())
        self.assertRegex(text, r"(?i)login shell")
        self.assertRegex(text, r"(?i)not guaranteed off")
        self.assertNotRegex(
            text, r"(?i)history is (always )?off (on|in) every session",
            "the page still promises history is off for every shell")

    def test_the_tunnel_page_says_why_the_passwd_entry_and_not_shell(self):
        section = self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### ")
        said = self.one_block(section, r"(?i)passwd",
                              "which shell is chosen and from where")
        for pattern, what in (
                (r"(?i)login shell", "that it is the login shell"),
                (r"passwd entry[^.]*and not from `\$SHELL`",
                 "that the passwd entry is what is read and `$SHELL` is "
                 "not -- in that order, since both words appear in the "
                 "reversal too"),
                (r"(?i)service manager", "why `$SHELL` is nobody's choice "
                                         "under the shipped unit"),
                (r"(?i)\broot\b", "that a shipped implant runs as root, "
                                  "so nothing changes there"),
                (r"(?i)own machine", "that the operator's own machine is "
                                     "the case this helps"),
                (r"(?i)bash and zsh|zsh or bash|bash or zsh",
                 "which two shells are driven"),
                (r"(?i)/bin/sh", "the floor when there is no bash")):
            self.assertRegex(said, pattern, "the paragraph does not say "
                             + what)

    def test_no_paragraph_still_says_the_shell_is_always_bash(self):
        """The statements the pin on the word `bash` held in place.

        The introduction said "the host's own shell, `bash` where there is
        one", and the detection list said a live session shows "a `bash`
        child". Both are false for a zsh login shell, and the second is
        what an operator reads to judge their own exposure. So the page may
        not say, of the session's shell, that it is bash, anywhere an
        unconditional claim would be made: the two paragraphs are read, and
        so is the one about a shipped root implant.
        """
        text = TUNNEL_DOC.read_text()
        intro = self.one_block(text, r"(?i)can also serve an \*\*interactive "
                                     r"terminal\*\*", "what the feature is")
        self.assertNotRegex(intro, r"(?i)host's own shell, `bash`",
                            "the introduction says the shell is bash")
        self.assertRegex(intro, r"(?i)login shell, else `bash`")
        listed = self.one_block(
            self.tunnel_section("### What it leaves on the host", "\n---"),
            r"(?i)child of the `python3 -`", "what the shell child is")
        self.assertNotRegex(listed, r"(?i)a \*\*`bash` child",
                            "the indicator list says the child is bash")
        section = self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### ")
        root = self.one_block(section, r"(?i)passwd", "the shipped root case")
        self.assertNotRegex(root, r"(?i)nothing changes there",
                            "a root implant's prompt is red now, so "
                            "nothing does not change; the same shell runs")
        self.assertRegex(root, r"(?i)same shell runs there")
        completion = self.one_block(text, r"(?i)flag completion needs one "
                                          r"extra step", "completion")
        self.assertNotRegex(completion, r"(?i)a session here is `bash -i`",
                            "the completion paragraph says every session "
                            "is bash")

    def test_the_session_is_given_root_but_may_not_stay_there(self):
        """Statement 3: "The session starts in `/`" is a spawn argument.

        A login shell's own startup files run after the spawn and may
        change directory -- measured, with a zsh whose startup file
        left the session in the home directory. The page may still say
        what the spawn is given; it may not say where the session is.
        """
        text = TUNNEL_DOC.read_text()
        paragraph = self.one_block(text, r"(?i)install directory",
                                   "where the session starts")
        self.assertNotRegex(
            paragraph, r"(?i)session starts in\s*`?/`?(?![\w.])",
            "the page still says, as a rule, that the session starts in /")
        self.assertRegex(paragraph, r"(?i)\bgiven\s+`/`",
                         "the paragraph does not say that `/` is what the "
                         "spawn is given")
        self.assertRegex(paragraph,
                         r"(?i)startup files[^.]*\b(change|move)[^.]*director"
                         r"|startup files[^.]*\bcd\b",
                         "the paragraph does not say a login shell's own "
                         "startup files may change the directory")
        self.assertRegex(paragraph, r"(?i)measured",
                         "the paragraph does not say that this was measured")
        self.assertRegex(paragraph, r"started from `/`[^.]*found in the "
                                    r"home directory",
                         "the paragraph does not say what the measurement "
                         "found: a shell started from / was in the home "
                         "directory")
        self.assertNotRegex(paragraph, r"(?i)left the session in `/`",
                            "the paragraph says the session stayed in /")
        self.assertNotRegex(
            self.flat(text), r"(?i)session starts in\s*`?/`?(?![\w.])",
            "another paragraph still says the session starts in /")

    def test_the_artifact_list_separates_history_off_from_not_guaranteed(self):
        """Statement 4: the list now makes the distinction the page makes."""
        section = self.tunnel_section("### What it leaves on the host",
                                      "\n---")
        items = [self.flat(i.split("\n\n", 1)[0])
                 for i in re.split(r"\n(?=- )", section)
                 if i.startswith("- ")]
        said = [i for i in items if re.search(r"(?i)history", i)]
        self.assertEqual(len(said), 1, "the artifact list has %d items about "
                         "history, wanted one" % len(said))
        item = said[0]
        for pattern, what in (
                (r"(?i)not guaranteed off",
                 "that history is only *not guaranteed* off in some sessions"),
                (r"(?i)generated rcfile|rcfile",
                 "that where bash took the rcfile there is no file"),
                (r"(?i)HISTFILE=/dev/null",
                 "what the weaker guard is"),
                (r"(?i)can undo|may undo|free to",
                 "that the user's own files can undo the weaker guard"),
                (r"(?i)first line",
                 "that the view says which of the two applies")):
            self.assertRegex(item, pattern, "the history item does not say "
                             + what)
        # A direction, not two words: the sentence about bash taking the
        # rcfile may not say anything about being not guaranteed.
        took = [x for x in re.split(r"(?<=[.;])\s", item)
                if re.search(r"(?i)bash took", x)]
        self.assertEqual(len(took), 1, "the item has %d sentences about "
                         "bash taking the rcfile" % len(took))
        self.assertRegex(took[0], r"(?i)^Where bash took the generated "
                                  r"rcfile history is off, and none is "
                                  r"written")
        self.assertNotRegex(took[0], r"(?i)guaranteed|even where",
                            "history is said to be only not guaranteed off "
                            "where bash took the rcfile")
        self.assertRegex(item, r"(?i)`/bin/sh`|bin/sh",
                         "the item leaves out the /bin/sh fallback, which "
                         "takes the weaker guard too")
        self.assertNotRegex(
            self.flat(section),
            r"(?i)`HISTFILE` is unset for the session\s*(?:\u2014|--?)\s*"
            r"though",
            "the old, unconditional sentence about HISTFILE is still there")

    def test_a_pipe_failure_or_a_changed_guard_refuses_the_session(self):
        section = self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### ")
        said = self.one_block(section, r"(?i)\brefused\b",
                              "that a session history cannot be held off for "
                              "is refused")
        for pattern, what in (
                (r"(?i)pipe", "the pipe that carries the rcfile"),
                (r"(?i)now that session is refused, with a reason that names "
                 r"history",
                 "that a pipe failure refuses the session and says why"),
                (r"(?i)declined the same way",
                 "that a changed guard is refused too"),
                (r"(?i)record", "that falling back would record what is "
                                "typed"),
                (r"(?i)chsh|login shell (?:has )?changed|changed since",
                 "that a guard that changed since connecting is refused"),
                (r"(?i)reconnect", "what to do about a changed guard")):
            self.assertRegex(said, pattern, "the paragraph does not say "
                             + what)

    def test_the_history_mechanisms_are_named_with_their_reasons(self):
        section = self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### ")
        said = self.one_block(section, r"(?i)not guaranteed off",
                              "what the two history guards are")
        for pattern, what in (
                (r"(?i)only bash takes `?--rcfile|zsh takes no `?--rcfile",
                 "why a non-bash shell gets the weaker one"),
                (r"/dev/fd", "that a host without /dev/fd gets it too"),
                (r"(?i)bash login shell gets that file too, which is the "
                 r"stronger guard and not the weaker",
                 "that a bash login shell gets the stronger one, and not "
                 "the reverse -- `[^.]*stronger` also matched the reversal"),
                (r"(?i)after that|run after", "that the user's files run "
                                              "after the weaker guard"),
                (r"history is off in this session",
                 "the first line's wording for the stronger guard"),
                (r"history is not guaranteed off in this session",
                 "the first line's wording for the weaker guard"),
                (r"(?i)the team server cannot verify it",
                 "that the word is the endpoint's own claim, as the user "
                 "is")):
            self.assertRegex(said, pattern, "the paragraph does not say "
                             + what)
        self.assertNotRegex(said, r"(?i)team server (?:checks|verifies)",
                            "the paragraph says the team server checks it")

    def test_the_page_says_what_the_first_line_shows_in_each_of_three_cases(
            self):
        """The report reaching the page is not uniform.

        Each case is read off its own bullet, so that a sentence about one
        cannot be answered by a word in another.
        """
        section = TUNNEL_DOC.read_text().split(
            "\n## Opening one from the interface", 1)[1].split("\n## ", 1)[0]
        block = self.one_block(section, r"(?i)\bno row\b",
                               "the three cases the first line can be in")
        cases = [c for c in re.split(r"\s-\s(?=\*\*)", block)[1:]]
        self.assertEqual(len(cases), 3, "the paragraph has %d cases, wanted "
                         "three: %r" % (len(cases), cases))
        old, none, unknown = cases
        # Each bullet is pinned by the sentence that says what the line
        # reads, and by what it may not say: `off` is the one reading that
        # misleads, and a bullet that said the reverse kept every word
        # these checks used to look for.
        self.assertRegex(old, r"(?i)built before")
        self.assertRegex(old, r"(?i)reads as `not guaranteed off` with "
                              r"\*\*no reason\*\*",
                         "an endpoint too old to send the field must read as "
                         "the weaker word with no reason beside it")
        for what, bullet in (("old", old), ("unknown", unknown)):
            self.assertNotRegex(
                bullet, r"(?i)(?:reads|treated|shown|taken|counted) as "
                        r"`?off\b|never as `?not guaranteed|history is off",
                "the %s case is described as reading `off`" % what)
        self.assertRegex(none, r"(?i)\bno row\b")
        self.assertRegex(none, r"(?i)relay[^.]*too old|too old[^.]*relay")
        self.assertRegex(none, r"(?i)says nothing about history\W+neither "
                               r"word")
        self.assertNotRegex(none, r"(?i)reads? (?:as )?`?(?:history is )?"
                                  r"(?:not guaranteed )?off|history is "
                                  r"(?:not guaranteed )?off",
                            "the nothing case must not be described as "
                            "either word")
        self.assertRegex(unknown, r"(?i)recognis")
        self.assertRegex(unknown, r"(?i)reads as `not guaranteed off` as "
                                  r"well")
        self.assertRegex(unknown, r"(?i)\bkeeps\b[^.]*reason")

    def test_the_page_documents_the_colour_the_user_asked_for(self):
        """Statement 5: colour was the request, and was written down nowhere."""
        section = self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### ")
        said = self.one_block(section, r"(?i)colou?r defaults",
                              "that bash gets colour defaults")
        self.assertNotRegex(self.flat(section), r"(?i)only where it has none "
                                                r"of its own",
                            "the prompt is set regardless; only the two "
                            "variables yield to the environment")
        for pattern, what in (
                (r"(?i)\bbash\b", "that it is bash that gets them"),
                (r"~/\.bashrc|\$HOME/\.bashrc", "that the user's own file "
                                                "is what is read after"),
                (r"(?i)\bwins?\b|\bwin\b|take precedence|override",
                 "that the user's own settings win"),
                (r"(?i)before\W{0,3}the user's own `~/\.bashrc`",
                 "that the defaults come before the user's own file"),
                (r"the prompt goes after the distribution's "
                 r"`/etc/bash\.bashrc`",
                 "that the prompt follows the system file, which sets one "
                 "of its own"),
                (r"each only if the environment has none",
                 "that the two variables yield to the environment"),
                (r"(?i)only the user's own `~/\.bashrc` overrides it",
                 "that the prompt is set regardless and only the user's own "
                 "file overrides it"),
                (r"(?i)highlighting", "as-you-type highlighting"),
                (r"(?i)install[^.]*themselves|themselves[^.]*install",
                 "that highlighting is something the user installs")):
            self.assertRegex(said, pattern, "the paragraph does not say "
                             + what)

    def test_the_readme_row_names_the_login_shell(self):
        row = next((line for line in README.read_text().splitlines()
                    if line.startswith("| Operator Shell |")), None)
        self.assertIsNotNone(row, "the GUI feature table has no Operator "
                             "Shell row")
        self.assertRegex(re.sub(r"[*`]", "", row),
                         r"(?i)login shell where that is bash or zsh",
                         "the row does not say whose shell the session runs, "
                         "and which two it drives")

    def test_the_demo_tour_says_what_the_first_line_claims_about_history(self):
        line = next((l for l in DEMO_DOC.read_text().splitlines()
                     if l.startswith("The **Operator Shell** panel")), None)
        self.assertIsNotNone(line, "the tour has no Operator Shell paragraph")
        flat = self.flat(line)
        for pattern, what in (
                (r"(?i)login shell", "whose shell it is"),
                (r"(?i)not guaranteed off", "the weaker claim"),
                (r"(?i)reason beside it, where it gave one",
                 "that an old endpoint's weaker word has no reason"),
                (r"(?i)nothing about history when the team server has no "
                 r"row", "that the line is silent only when there is no row "
                          "to read")):
            self.assertRegex(flat, pattern, "the tour's paragraph does not "
                             "say " + what)
        self.assertNotRegex(flat, r"(?i)endpoint reported nothing",
                            "the tour says the line is silent for an "
                            "endpoint that reported nothing, which is the "
                            "other case: it reads as the weaker word")

    def test_the_design_does_not_say_nothing_runs_for_a_login_shell(self):
        """Statement 1: a bash login shell does get the generated file."""
        section = self.design_section(
            "## Colour defaults, for a bash session only")
        flat = self.flat(section)
        self.assertNotRegex(flat, r"(?i)nothing here runs when the session "
                                  r"is a login shell")
        said = self.one_block(section, r"(?i)login shell",
                              "what a login shell gets")
        self.assertRegex(said, r"(?i)bash login shell gets it too")
        self.assertRegex(said, r"(?i)stronger history guard and not the "
                               r"weaker")
        self.assertRegex(said, r"(?i)only a login shell that is not bash"
                               r"[^.]*never sees the file")
        self.assertRegex(said, r"(?i)no `/dev/fd` runs plain `-i` and sees "
                               r"none of it")
        self.assertRegex(flat, r"/etc/bash\.bashrc",
                         "the section does not say where the prompt sits "
                         "relative to the system file")

    def test_the_design_says_part_two_was_built(self):
        head = DESIGN_DOC.read_text().split("\n## ", 1)[0]
        self.assertNotRegex(self.flat(head),
                            r"(?i)was \*\*not\*\* built|still a proposal",
                            "the status still says part two was not built")
        self.assertRegex(self.flat(head), r"(?i)part two[^.]*\bbuilt\b")

    def test_the_designs_first_line_is_not_a_constant_any_more(self):
        text = self.flat(DESIGN_DOC.read_text())
        self.assertNotRegex(
            text, r"the host, that history is off, the pair",
            "part one still says the first line always claims history off")
        self.assertRegex(text, r"off, or only not guaranteed off, or "
                               r"nothing at all",
                         "part one leaves out the third state, in which the "
                         "line says nothing about history")

    def test_the_design_records_what_was_built_for_history(self):
        section = self.design_section(
            "## The consequence that has to be said out loud")
        flat = self.flat(section)
        self.assertNotRegex(
            flat, r"(?i)reports which history mechanism it used[^.]*"
                  r"as a field on the shell session",
            "the section still describes a per-session report")
        self.assertRegex(flat, r"(?i)host capability")
        self.assertRegex(flat, r"(?i)\bHELLO\b")
        self.assertRegex(flat, r"(?i)no message the page reads before its "
                               r"first line",
                         "the section does not say why the mechanism cannot "
                         "be reported per session")
        self.assertNotRegex(flat, r"(?i)there is no way to do that",
                            "the session stream does run upward; it carries "
                            "raw bytes only")
        self.assertRegex(flat, r"(?i)no longer matches is \*\*refused\*\*",
                         "the section does not say a changed guard is "
                         "refused")
        self.assertRegex(flat, r"(?i)pipe[^.]*\.\s+It is now a "
                               r"\*\*refusal\*\* that names history",
                         "the section does not say the pipe failure is a "
                         "refusal")
        self.assertRegex(flat, r"(?i)worst trade on this branch",
                         "the section lost its conclusion")

    def test_the_eighth_limitation_says_which_answer_the_session_runs_on(
            self):
        """The direction is the point: the machine compares against its
        *new* report and runs the session, and the page prints the *old*
        word. Reversed, it would read as a window that fails safe."""
        body = self.design_section("## Known limitations, as built") \
            .split("\n---", 1)[0]
        entries = re.split(r"\n(?=\d+\. \*\*)", body)
        eighth = [self.flat(e) for e in entries if e.startswith("8. **")]
        self.assertEqual(len(eighth), 1, "no eighth entry")
        for pattern, what in (
                (r"(?i)up to one poll old", "how old the page's state is"),
                (r"(?i)reconnects? with a new answer inside that window",
                 "what has to happen inside the window"),
                (r"(?i)compares? (?:it )?against its \*?new\*? report and "
                 r"runs the session",
                 "that the machine runs the session on the new answer"),
                (r"(?i)page prints the \*?old\*? word",
                 "that the page shows the old one"),
                (r"(?i)\brare\b", "how likely it is")):
            self.assertRegex(eighth[0], pattern, "the eighth entry does not "
                             "say " + what)
        self.assertNotRegex(eighth[0], r"(?i)\b(?:is|are) (?:refused|declined)"
                            r"|fails safe",
                            "the eighth entry says the window is refused")
        intro = self.flat(body.split("\n1. **", 1)[0])
        self.assertRegex(intro, r"^Eight,", "the section's count is not eight")

    def test_on_macos_with_zsh_history_is_recorded_and_the_page_says_so(self):
        """Measured on the machine this was built for: `/etc/zshrc` sets
        `HISTFILE` unconditionally, after the environment, so a zsh session
        there writes every command to the history file. The paragraph may
        not describe that as a possibility, nor as the user's own doing."""
        section = self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### ")
        said = self.flat(self.one_block(section, r"(?i)not guaranteed off",
                                        "what the two history guards are"))
        self.assertNotRegex(said, r"(?i)does not mean on|theirs to know",
                            "the paragraph still says the weak guard is not "
                            "the same as history being on")
        macos = [x for x in re.split(r"(?<=[.;:])\s", said)
                 if re.search(r"/etc/zshrc", x)]
        self.assertTrue(macos, "the paragraph does not name /etc/zshrc")
        joined = " ".join(macos)
        self.assertRegex(said, r"(?i)On macOS with zsh it \*{0,2}is\*{0,2}:",
                         "the paragraph does not say that on macOS with zsh "
                         "history is on")
        self.assertRegex(joined, r"`/etc/zshrc` sets `HISTFILE` itself")
        self.assertRegex(joined, r"(?i)every command[^.]*\bis written\b",
                         "the paragraph does not say every command is "
                         "written")
        self.assertNotRegex(joined, r"(?i)\b(?:may|might|could|maybe|possibly"
                                    r"|perhaps)\b|\bnot written\b",
                            "the macOS sentence hedges what was measured")
        self.assertRegex(said, r"(?i)measured", "the paragraph does not say "
                         "this was measured")
        self.assertRegex(said, r"may well be recorded",
                         "the paragraph does not give the first line's words")

    def test_the_designs_consequence_says_history_is_on_with_macos_zsh(self):
        """The design is the document the plan argues from, so it may not
        be the one place left saying the user's files only *may* turn
        history back on. On macOS with zsh the system's file does, every
        time."""
        section = self.flat(self.design_section(
            "## The consequence that has to be said out loud"))
        self.assertNotRegex(section, r"(?i)own rc may switch history",
                            "the design still says the operator's rc may "
                            "switch history back on")
        sentence = [x for x in re.split(r"(?<=[.])\s", section)
                    if "/etc/zshrc" in x]
        self.assertTrue(sentence, "the consequence does not name /etc/zshrc")
        self.assertRegex(sentence[0], r"(?i)on macOS with zsh history is "
                                      r"switched back on, every time")
        self.assertNotRegex(sentence[0], r"(?i)\b(?:may|might|could)\b",
                            "the macOS sentence hedges what was measured")

    def test_a_changed_answer_is_reported_again_only_by_a_new_tunnel(self):
        """The guard is remembered in `_hello`, which runs only when the
        command channel reconnects. Advice to close the view and open
        another shell would send the reader round a loop with no shell, so
        both documents say Stop then Start in the tunnel panel, and say
        that reopening does not do it."""
        tunnel = self.flat(self.tunnel_section(
            "### Which shell a session runs, and what it costs for history",
            "\n### "))
        design = self.flat(self.design_section(
            "## The consequence that has to be said out loud"))
        for name, text in (("docs/TUNNEL.md", tunnel), ("the design", design)):
            self.assertRegex(text, r"(?i)\bStop\b[^.]*\bStart\b[^.]*"
                                   r"tunnel panel|tunnel panel[^.]*\bStop\b"
                                   r"[^.]*\bStart\b",
                             "%s does not say to Stop and Start the endpoint "
                             "in the tunnel panel" % name)
            self.assertRegex(text, r"(?i)check-in",
                             "%s does not say each takes a check-in" % name)
            self.assertRegex(text, r"(?i)opening another shell (?:does not "
                                   r"do it|sends nothing new)",
                             "%s does not say reopening changes nothing"
                             % name)
            self.assertRegex(text, r"(?i)stopping it ends every session and "
                                   r"proxy on that endpoint, not just the "
                                   r"declined one",
                             "%s gives the Stop advice without saying it "
                             "ends every session and proxy on the endpoint"
                             % name)

    def test_the_seventh_limitation_says_whose_claim_the_guard_is(self):
        body = self.design_section("## Known limitations, as built") \
            .split("\n---", 1)[0]
        entries = re.split(r"\n(?=\d+\. \*\*)", body)
        seventh = [self.flat(e) for e in entries if e.startswith("7. **")]
        self.assertEqual(len(seventh), 1, "no seventh entry")
        self.assertNotRegex(seventh[0], r"(?i)team server "
                            r"(?:checks|verifies|validates) it",
                            "the entry says the team server checks the guard")
        for pattern, what in (
                (r"(?i)team server cannot verify it, exactly as it cannot "
                 r"verify `user`", "that the team server cannot verify it"),
                (r"(?i)\buser\b", "that `user` is the same boundary"),
                (r"(?i)modified endpoint[^.]*\boff\b",
                 "what a modified endpoint could claim"),
                (r"TUNNEL\.md", "where the same boundary is already stated")):
            self.assertRegex(seventh[0], pattern, "the seventh entry does "
                             "not say " + what)

    def test_the_design_answers_what_it_left_to_the_builder(self):
        from software.c2 import beacon
        # The second heading of that name is part two's; the first belongs
        # to part one and is not under test.
        parts = DESIGN_DOC.read_text().split("\n## Left to the builder\n")
        self.assertEqual(len(parts), 3, "the design no longer has both "
                         "'Left to the builder' sections")
        flat = self.flat(parts[2].split("\n## ", 1)[0])
        self.assertIn("history_detail", flat)
        self.assertRegex(flat, r"`history`\s*/\s*`history_detail`")
        default = re.search(r'LSCOLORS:-([A-Za-z]+)', beacon._SHELL_RCFILE)
        self.assertIsNotNone(default, "the generated file has no LSCOLORS "
                             "default to compare to")
        self.assertIn(default.group(1), flat,
                      "the design does not record the LSCOLORS string the "
                      "code uses")
        self.assertRegex(flat, r"(?i)zsh[^.]*no[^.]*(rc|startup)[^.]*variant"
                               r"|no .?no rc.? variant")

    def test_the_comment_above_the_generated_file_does_not_say_every_bash(
            self):
        """Statement 2, in the one place outside the documents.

        A bash on a host with no `/dev/fd` runs plain `-i` and never sees
        the file. Read off the comment itself, and then off the function
        that decides, so the comment cannot be right by agreeing with a
        sentence nobody checks.
        """
        lines = (REPO / "software" / "c2" / "beacon.py").read_text() \
            .splitlines()
        end = next(i for i, l in enumerate(lines)
                   if l.startswith("_SHELL_RCFILE = ("))
        start = end
        while lines[start - 1].startswith("#"):
            start -= 1
        comment = "\n".join(l[1:] for l in lines[start:end])
        paragraph = self.one_block(comment, r"(?i)handed to",
                                   "which shells the file is handed to")
        self.assertNotRegex(paragraph, r"(?i)every bash")
        self.assertRegex(paragraph, r"/dev/fd")
        # The direction, and not two words: a comment that said a bash with
        # no /dev/fd is handed the file "all the same" mentions the path
        # and bans nothing above.
        self.assertRegex(paragraph, r"no `/dev/fd`[^.;]*plain[^.;]*`-i`"
                                    r"[^.;]*never sees the file",
                         "the comment does not say that a bash on a host "
                         "with no /dev/fd runs plain -i and never sees "
                         "the file")
        from software.c2 import beacon
        with patch("software.c2.beacon.os.path.isdir", return_value=True):
            self.assertEqual(beacon._guard_of("/bin/bash")[0], "off")
            self.assertEqual(beacon._guard_of("/opt/homebrew/bin/bash")[0],
                             "off", "a bash login shell is handed the file")
            self.assertEqual(beacon._guard_of("/bin/zsh")[0], "weak")
        with patch("software.c2.beacon.os.path.isdir", return_value=False):
            self.assertEqual(beacon._guard_of("/bin/bash")[0], "weak",
                             "a bash with no /dev/fd is not handed the file")


class TestTheGuiTourKeepsUpWithTheHeader(unittest.TestCase):
    """The tour lists the header buttons; the page defines them.

    A document that enumerates buttons drifts the moment one is added,
    and one just was. So the list is checked against the page rather than
    read for plausibility.
    """

    @classmethod
    def setUpClass(cls):
        cls.tour = _read("docs", "C2_DEMO.md")
        cls.page = _read("software", "c2", "server.py")

    def test_every_header_button_is_named_in_the_tour(self):
        import re

        header = self.page[self.page.index('<button class="topbar-ico-btn"'):]
        header = header[:header.index("</header>")]
        titles = re.findall(r'title="([^"]+)"', header)
        self.assertGreaterEqual(len(titles), 4,
                                "the header was not parsed: %r" % titles)

        # Scoped to the section that describes the header, not the whole
        # tour. Searching the document for "listeners" passed while the
        # Header Bar paragraph did not mention the button, because the
        # word appears three times elsewhere -- "unusual listeners" in the
        # connection analyser, and an SMB listener in a diagram. The sixth
        # time on this branch that a check was looser than the property it
        # named.
        section = self.tour.split("### Header Bar", 1)
        self.assertEqual(len(section), 2,
                         "the tour has no Header Bar section any more")
        body = section[1].split("\n###", 1)[0]
        flat = " ".join(body.split()).lower()
        for title in titles:
            self.assertTrue(title.lower() in flat,
                            "the tour's Header Bar section never mentions "
                            "the %r button" % title)

    def test_no_heading_has_its_paragraph_glued_to_it(self):
        """A heading and its text need the blank line between them.

        Found by a reviewer, not by a test: an edit on this branch removed
        the newline after `### Agent Sidebar (left)` and the whole
        paragraph became part of the H3 -- 302 characters of prose
        rendered as a heading. Nothing noticed, because every docs test
        here searches for substrings and the substrings were all still
        there; only the rendering was wrong.

        Two signals, because one alone misfires. Length catches it on its
        own (the next longest heading in these three files is 89
        characters, and that one is a shell comment), and the sentence
        rule catches a short run-on that length would let through.
        `#` lines inside a fenced block are shell comments, not headings,
        so the fences are tracked rather than assumed away -- without that
        the rule flagged four code comments and no real defect.
        """
        for doc in (DEMO_DOC, REPO / "docs" / "TUNNEL.md", REPO / "README.md"):
            fenced = False
            for n, line in enumerate(doc.read_text().splitlines(), 1):
                if line.lstrip().startswith("```"):
                    fenced = not fenced
                    continue
                if fenced or not line.startswith("#"):
                    continue
                where = "%s:%d: %r" % (doc.name, n, line[:80])
                self.assertLessEqual(
                    len(line), 120,
                    "a heading this long is a paragraph with a lost "
                    "newline -- " + where)
                # A title does not end in a full stop and carry on. The
                # lookbehind spares "## 1. Operator Dashboard", which is a
                # numbered heading and not a sentence.
                self.assertNotRegex(
                    line.lstrip("#"), r"(?<![0-9])[.!?]\s+\S",
                    "a heading does not contain a sentence break -- " + where)

    def test_the_tour_links_the_listener_guide(self):
        self.assertIn("LISTENERS.md", self.tour,
                      "the tour describes a Listeners panel and does not "
                      "say where to read about it")


class TestTheRedirectorGuideKnowsAboutListeners(unittest.TestCase):
    def test_it_points_at_the_listener_guide(self):
        # Same shape, different transport: a front host that carries
        # traffic and holds no key. A reader who found one should find the
        # other.
        text = _read("docs", "REDIRECTOR.md")
        self.assertIn("LISTENERS.md", text,
                      "the redirector guide does not mention the listeners, "
                      "which are the same arrangement for the other three "
                      "transports")


class TestKnownLimitsDropsWhatThisWorkFixed(_DocCase):
    def test_the_line_continuation_half_is_gone(self):
        # `_unit_reach` joins systemd continuations now, with a test. The
        # other half of that deferred finding -- that it sees only
        # `/bin/sh` for a `sh -c` wrapper -- is still true and still
        # recorded.
        flat = " ".join(self.doc.split())
        self.assertTrue(
            "raises a raw `ValueError` on a systemd line continuation"
            not in flat,
            "Known limits still records the continuation fault, which is "
            "fixed")
        self.assertTrue("/bin/sh" in flat,
                        "the half that is still open was dropped too")

    def test_the_severity_correction_records_that_the_gap_is_closed(self):
        # The entry says SMB and QUIC "could not be reached at all", which
        # was true and is the reason their unencrypted fallbacks were
        # latent rather than exploitable. It is a statement about the
        # past; now that listeners exist it has to say so, or a reader
        # takes it for a current description.
        flat = " ".join(self.doc.split()).lower()
        self.assertTrue("could not be reached at all" in flat)
        self.assertTrue("listener" in flat,
                        "nothing in Known limits mentions that the "
                        "counterparts now exist")


class TestTheKnownLimitsRecordTheOpenFindings(_DocCase):
    def _groups(self):
        body = self.doc.split("\n## Known limits\n", 1)[1].split("\n## ", 1)[0]
        parts = re.split(r"^#### (.+)$", body, flags=re.M)
        return {parts[i].strip(): parts[i + 1] for i in range(1, len(parts), 2)}

    def test_the_section_holds_exactly_the_findings_that_are_still_open(self):
        groups = self._groups()
        self.assertEqual(sorted(groups), sorted(_OPEN_FINDINGS),
                         "the severity groups in Known limits changed")
        for group, entries in _OPEN_FINDINGS.items():
            flat = " ".join(groups[group].split()).lower()
            bullets = re.findall(r"^- \*\*", groups[group], re.M)
            self.assertEqual(len(bullets), len(entries),
                             "%s: the section has %d entries, the record %d"
                             % (group, len(bullets), len(entries)))
            for phrase, still_open in entries:
                with self.subTest(group=group, entry=phrase):
                    self.assertIn(" ".join(phrase.split()).lower(), flat,
                                  "%r is not under %r" % (phrase, group))
                    if still_open is not None:
                        self.assertTrue(
                            still_open(),
                            "%r is no longer true of the code: it has been "
                            "fixed. Delete it from Known limits and from "
                            "_OPEN_FINDINGS." % phrase)
        deferred = " ".join(groups["Minor, deferred"].split()).lower()
        self.assertIn("nineteen", deferred)
        self.assertEqual(
            len(_OPEN_FINDINGS["Minor, deferred"]) + _DEFERRED_MERGED
            + _DEFERRED_FIXED,
            _DEFERRED_FINDINGS,
            "the nineteen deferred findings are no longer accounted for: "
            "%d entries + %d merged + %d fixed"
            % (len(_OPEN_FINDINGS["Minor, deferred"]), _DEFERRED_MERGED,
               _DEFERRED_FIXED))


# The entries under "The agent layer" that the code can answer for. They are
# kept apart from _OPEN_FINDINGS, whose groups are the hardening pass's and
# are counted against it; these are counted, with those, against the README's
# sentence about how many entries have a test.
#
# READ THIS WHEN ONE OF THEM FAILS. The assertion states a limitation as
# true. It fails when the limitation stops being true, which means the fix
# has landed: delete the entry from Known limits, delete its predicate here,
# and delete this record. Do not "fix" the test by changing what it asserts.
#
# One exception, and the tier entry is it. Its predicate watches the
# orchestrator-turn limit only, with the tier taken from config.load and the
# run driven through a failover, so a fix at either place turns it red. The
# two fixes close different amounts, and the entry says which:
#   * the run's tier made the weakest link's in config.load closes both
#     halves, phases included -- delete the entry as usual;
#   * the tier re-read per active link closes the turn limit only. The phase
#     ceiling, fixed when the form becomes a CampaignConfig, stays open, so
#     if nothing caps or aborts a run at failover, cut the entry down to the
#     phase ceiling instead, and say there that no test ties it.
# The failover note in config.available() is not a fix and leaves this green.
_OPEN_AGENT_LIMITS = [
    ("A failover does not re-derive the capability tier",
     _a_failover_keeps_the_primarys_tier),
]


class TestTheAgentLayerLimitsAreStillOpen(_DocCase):
    def _section(self):
        return self.doc.split("\n### The agent layer\n", 1)[1].split(
            "\n### ", 1)[0]

    def test_each_tied_entry_is_listed_and_still_true_of_the_code(self):
        flat = " ".join(self._section().split()).lower()
        for phrase, still_open in _OPEN_AGENT_LIMITS:
            with self.subTest(entry=phrase):
                self.assertIn(" ".join(phrase.split()).lower(), flat,
                              "%r is not under 'The agent layer'" % phrase)
                self.assertTrue(
                    still_open(),
                    "%r is no longer true of the code: it has been fixed. "
                    "Delete it from Known limits and from "
                    "_OPEN_AGENT_LIMITS." % phrase)


_NUMBER_WORDS = ("zero one two three four five six seven eight nine ten eleven "
                 "twelve thirteen fourteen fifteen sixteen seventeen eighteen "
                 "nineteen twenty").split()


class TestTheReadmeCountsTheTiedLimits(unittest.TestCase):
    """The README promises a test for every limit the code can answer for.

    It says how many, in words. The number was written once and drifted by
    one when an entry was added, so it is derived here: whoever ties another
    limit is sent to the sentence by this test failing.
    """

    def test_no_tracked_file_names_a_developers_home_directory(self):
        """A home directory in a tracked file is a name nobody chose to publish.

        A ledger recorded this against `hardware/`, which this work could
        not touch -- and measuring it there found **none**: that half had
        already been fixed. Seven were in `docs/`, which is in bounds, and
        one of the seven was in the rulings document that complained about
        the others.

        A placeholder is allowed and a real name is not, which is the only
        distinction that matters: `~/`, `/Users/<you>` and `/Users/$USER`
        say the same thing without saying whose machine it was. `vendor/`
        is excluded because it is somebody else's code and out of bounds.
        """
        import re as _re
        import subprocess as _sp

        listed = _sp.run(["git", "-C", str(REPO), "ls-files"],
                         capture_output=True, text=True)
        self.assertEqual(listed.returncode, 0, "git ls-files failed")
        names = [n for n in listed.stdout.split("\n") if n]
        self.assertTrue(names, "read no tracked files, so this said nothing")

        allowed = ("<you>", "$USER", "${USER}", "<user>", "<name>")
        found = []
        for name in names:
            if name.startswith("vendor/"):
                continue
            path = REPO / name
            if not path.is_file():
                continue
            try:
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            for hit in _re.findall(r"/Users/[A-Za-z0-9._${}<>-]+", text):
                tail = hit[len("/Users/"):]
                if not any(tail.startswith(ok) for ok in allowed):
                    found.append("%s: %s" % (name, hit))
        self.assertEqual(
            found, [],
            "tracked files name a real home directory; use ~/ or a "
            "placeholder:\n  " + "\n  ".join(sorted(set(found))[:10]))

    # The GNU GPL version 2 text, fetched from
    # https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt on 2026-11-30:
    # 17984 bytes, 338 lines. The hash is the point -- a licence whose text
    # has been edited is not that licence, and a scanner matching it by
    # text would stop recognising it. Nothing in this repository may
    # reword it; the project's own grant and scope live in the README.
    _GPL2_SHA256 = ("edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56"
                    "debc3d8739b233f6")

    def test_the_licence_file_is_the_verbatim_gpl2_text(self):
        import hashlib

        path = REPO / "LICENSE"
        self.assertTrue(path.exists(), "there is no LICENSE file")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(
            digest, self._GPL2_SHA256,
            "LICENSE is not the verbatim GPL-2.0 text (%d bytes); a reworded "
            "licence is not that licence, and the project's own grant "
            "belongs in the README instead" % path.stat().st_size)

    def test_the_readme_names_the_licence_it_is_under(self):
        """Once a LICENSE exists, the README has to say which one.

        A file nobody is pointed at is a file nobody reads, and the
        version matters here: the grant is **version 2 or any later
        version**, which is what keeps it compatible with `scapy`, the one
        copyleft dependency the implant actually imports and which is
        `GPL-2.0-only`.
        """
        legal = README.read_text().split("## Legal", 1)
        self.assertEqual(len(legal), 2, "README has no Legal section")
        said = " ".join(legal[1].split())
        # The **grant sentence**, not the words anywhere in the section.
        # Asked the loose way first, this passed with the grant changed to
        # version 3, because the paragraph explaining *why* version 2 still
        # contained the words -- a check answered by its own explanation,
        # which is the same trap `_directive_lines` carries a scar for.
        self.assertIn(
            "under the terms of the **GNU General Public License** as "
            "published by the Free Software Foundation; either **version "
            "2** of the License, or (at your option) **any later version**",
            said,
            "the README's Legal section does not carry the GPL's own grant "
            "sentence for version 2 or later: %s" % said[:200])

    def test_the_readme_says_no_licence_is_granted_while_none_is(self):
        """While there is no LICENSE file, the README has to say so.

        The *Known limits* entry records the absence for a reader of that
        register. The README is where someone who found this repository
        looks, and "nothing says what you may do with the code" is a
        different thing from "a licence was chosen and it is permissive":
        a reader cannot tell those apart from silence.

        Written as a conditional on purpose -- the moment a LICENSE lands,
        this test demands the sentence **go**, so it cannot outlive the
        thing it describes.
        """
        legal = README.read_text().split("## Legal", 1)
        self.assertEqual(len(legal), 2, "README has no Legal section")
        said = " ".join(legal[1].split()).lower()
        # The helper this used to call lived in `_OPEN_FINDINGS`'s block and
        # went with the entry. The question it asked is asked directly: a
        # LICENSE either exists or it does not.
        if not (REPO / "LICENSE").exists():
            for phrase in ("no licence", "all rights", "not grant"):
                if phrase in said:
                    break
            else:
                self.fail(
                    "there is no LICENSE file and the README's Legal "
                    "section does not say that no licence is granted, so "
                    "its silence reads as a permissive one")
        else:
            self.assertNotIn(
                "no licence is granted", said,
                "a LICENSE file exists and the README still says none is "
                "granted")

    def test_the_sentence_states_how_many_entries_are_tied(self):
        tied = (sum(1 for entries in _OPEN_FINDINGS.values()
                    for _, still_open in entries if still_open is not None)
                + len(_OPEN_AGENT_LIMITS))
        found = re.search(r"for the (\w+) of those the code can answer for",
                          README.read_text())
        self.assertIsNotNone(found, "README.md no longer states the count")
        self.assertEqual(found.group(1), _NUMBER_WORDS[tied],
                         "README.md says %r; %d entries have a test tied to "
                         "the code" % (found.group(1), tied))


class _ParserReached(Exception):
    def __init__(self, parser):
        Exception.__init__(self)
        self.parser = parser


# Why this calls main() at all, and why the create_app patch must stay:
# main() builds its parser inline, and extracting a _build_parser() would be a
# production change. So the test runs main() and stops it at parse_args, which
# is the first thing it does. That is only safe while it stays the first
# thing. create_app is patched to raise so that if someone puts work ahead of
# the parse -- reads a key, binds a socket -- this fails loudly instead of
# starting a server from inside the test suite. Do not "simplify" the patch
# away: it is the guard that makes calling main() acceptable.
def _server_parser():
    """The argument parser main() builds, without main() going any further.

    main() builds its parser and parses in one function, and it is the first
    thing the function does. Stopping at parse_args hands back the real
    parser -- every option and default exactly as the server would see them --
    before a key is read, a directory made or a socket opened. create_app is
    patched to fail as well, so that if main() is ever reordered to do
    something before it parses, the test fails instead of serving.
    """
    def stop(self, *args, **kwargs):
        raise _ParserReached(self)

    went_on = AssertionError("main() went past its argument parser")
    with patch.object(argparse.ArgumentParser, "parse_args", stop), \
            patch.object(c2_server, "create_app", side_effect=went_on):
        try:
            c2_server.main()
        except _ParserReached as reached:
            return reached.parser
    raise AssertionError("main() returned without parsing its arguments")


def _fenced(text, *languages):
    """The bodies of the fenced code blocks tagged with one of `languages`."""
    return [body for lang, body in re.findall(r"^```(\w*)\n(.*?)^```", text,
                                              re.M | re.S)
            if lang in languages]


class TestTheRedirectorPageMatchesTheServer(unittest.TestCase):
    """docs/REDIRECTOR.md hands a reader configuration to paste. Its flags and
    ports were once read off the parser by hand; these read them again."""

    @classmethod
    def setUpClass(cls):
        cls.text = REDIRECTOR_DOC.read_text()
        cls.options = _server_parser()._option_string_actions

    def default(self, flag):
        if flag not in self.options:
            self.fail("the server's parser has no %s, which the page's "
                      "proxy targets are checked against" % flag)
        return self.options[flag].default

    def test_the_page_exists_and_the_readme_links_it(self):
        self.assertTrue(REDIRECTOR_DOC.is_file(), "docs/REDIRECTOR.md is gone")
        # A markdown link, not the bare path: the path also appears in prose.
        self.assertTrue(
            re.search(r"\]\((?:\./)?docs/REDIRECTOR\.md(?:#[^)]*)?\)",
                      README.read_text()),
            "README.md does not link docs/REDIRECTOR.md")

    def _proxy_targets(self):
        """(directive, target) for each proxy_pass in an nginx block and each
        reverse_proxy in a Caddy block. Anchored to the start of a line, so
        prose that mentions `proxy_pass` is not a target."""
        found = []
        for body in _fenced(self.text, "nginx"):
            found += [("proxy_pass", t) for t in re.findall(
                r"^\s*proxy_pass\s+(\S+?);?\s*$", body, re.M)]
        for body in _fenced(self.text, "caddyfile", "caddy"):
            found += [("reverse_proxy", t) for t in re.findall(
                r"^\s*reverse_proxy\s+(\S+)", body, re.M)]
        return found

    def test_every_proxy_target_is_the_agent_port_and_none_is_the_operators(self):
        agent = self.default("--port")
        operator = self.default("--operator-port")
        self.assertNotEqual(agent, operator,
                            "the two sockets share a default port, so the "
                            "page cannot tell a proxy target from the GUI")
        targets = self._proxy_targets()
        for directive in ("proxy_pass", "reverse_proxy"):
            self.assertTrue(any(d == directive for d, _ in targets),
                            "no %s target found in the page" % directive)
        for directive, target in targets:
            port = re.search(r":(\d+)$", target)
            self.assertIsNotNone(port, "%s %s names no port" %
                                 (directive, target))
            self.assertNotEqual(int(port.group(1)), operator,
                                "%s %s points at the operator interface"
                                % (directive, target))
            self.assertEqual(int(port.group(1)), agent,
                             "%s %s is not the agent socket's default port"
                             % (directive, target))

    def _flag_table(self):
        """(flag, default) for each row of the 'two sockets' table."""
        rows = _rows_under(self.text, "## The two sockets")
        found = []
        for row in rows[1:]:
            cells = re.match(r"\|\s*`(--[a-z][a-z0-9-]*)`\s*\|\s*`([^`]*)`\s*\|",
                             row)
            self.assertIsNotNone(cells, "a flag-table row names no flag or "
                                 "no default in backticks: %s" % row)
            found.append((cells.group(1), cells.group(2)))
        return found

    def test_every_default_in_the_flag_table_is_the_parsers(self):
        table = self._flag_table()
        self.assertEqual(
            sorted(flag for flag, _ in table),
            ["--host", "--operator-host", "--operator-port", "--port"],
            "the flag table no longer covers the four socket flags")
        for flag, shown in table:
            self.assertEqual(shown, str(self.default(flag)),
                             "the table gives %s a default of %s; the "
                             "parser's is %s"
                             % (flag, shown, self.default(flag)))

    def test_every_default_the_prose_states_is_the_parsers(self):
        # "`--port`, default `8443`": the sentence form of the same fact.
        flat = re.sub(r"\n\s*>?\s*", " ", self.text)
        stated = re.findall(r"`(--[a-z][a-z0-9-]*)`, default `([^`]+)`", flat)
        self.assertTrue(stated, "the page no longer states a default in prose")
        for flag, shown in stated:
            self.assertEqual(shown, str(self.default(flag)),
                             "the prose gives %s a default of %s; the "
                             "parser's is %s"
                             % (flag, shown, self.default(flag)))

    def test_the_ssh_forward_names_the_operator_interface(self):
        # The startup banner builds this line from the operator port and host
        # (server.py: "ssh -L {operator_port}:{operator_host}:{operator_port}
        # <user>@<this-host>"). The banner is printed deep inside main(),
        # past the point this file stops it, so the line is rebuilt here from
        # the parser's defaults rather than read from the banner.
        port = self.default("--operator-port")
        host = self.default("--operator-host")
        # Any other option on the command (ssh -N -L ...) is the page's own
        # business; the forward's three fields are the claim.
        forwards = re.findall(r"^ssh\b[^\n]*?-L (\S+) <user>@<this-host>",
                              self.text, re.M)
        self.assertTrue(forwards, "the page no longer shows an ssh forward")
        for forward in forwards:
            self.assertEqual(forward, "%s:%s:%s" % (port, host, port),
                             "the ssh forward is not the banner's form for "
                             "the operator interface's defaults")
        opened = re.findall(r"://localhost:(\d+)", self.text)
        self.assertTrue(opened, "the page no longer says where to open the GUI")
        for shown in opened:
            self.assertEqual(shown, str(port), "the page opens localhost:%s; "
                             "the operator interface is on %s" % (shown, port))

    def _server_flags(self):
        """The flags the page applies to this server, and nothing else.

        Three places, each one where the subject is unambiguously the server:

        - the flag table's first column;
        - a command line that runs the server (it names software/c2/server.py
          or software.c2.server), with its backslash continuations, up to a
          pipe, `;`, `&&` or comment. Another program's command is not one,
          even in the same code block;
        - an inline code span in prose that is bare flags -- it starts with
          `--` -- or that runs the server. A span led by another command
          (`curl --insecure`, `ssh -L ...`) belongs to that command.

        Everything else is left alone: other programs' flags, the nginx and
        Caddy blocks, a "--" in a sentence.
        """
        flag = r"(?<![^\s])(--[a-z][a-z0-9-]*)"
        runs_server = re.compile(r"software[/.]c2[/.]server")
        flags = {f for f, _ in self._flag_table()}

        fenced = [b for _, b in re.findall(r"^```(\w*)\n(.*?)^```", self.text,
                                           re.M | re.S)]
        for body in fenced:
            for command in re.sub(r"\\\n", " ", body).splitlines():
                ran = runs_server.search(command)
                if ran:
                    rest = re.split(r"[|;]|&&|\s#", command[ran.end():])[0]
                    flags.update(re.findall(flag, rest))

        prose = re.sub(r"^```\w*\n.*?^```", "", self.text, flags=re.M | re.S)
        for span in re.findall(r"`([^`]+)`", prose):
            if span.lstrip().startswith("--") or runs_server.search(span):
                flags.update(re.findall(r"(?<![^\s])(--[a-z][a-z0-9-]*)", span))
        return flags

    def test_every_flag_the_page_applies_to_the_server_is_an_option_of_it(self):
        flags = self._server_flags()
        self.assertTrue(flags, "no server flag found in the page")
        for flag in sorted(flags):
            self.assertTrue(flag in self.options,
                            "the page names %s for the server; the server's "
                            "parser has no such option" % flag)


WAY_OUT_GUIDE = REPO / "docs" / "WAY_OUT.md"


class TestTheWayOutIsDocumentedAndShipsOff(unittest.TestCase):
    """The page an operator reads before they switch the way out on.

    The decider's page is held to "say what it may never do before it says
    a rule". This one is held to something sharper, because rung 4 can end
    an engagement: the ladder, the numbers behind it, what was **not**
    measured, and that the model half ships off -- all above the first
    thing an operator could copy.
    """

    @classmethod
    def setUpClass(cls):
        cls.guide = _read("docs", "WAY_OUT.md")
        cls.flat = " ".join(cls.guide.split()).lower()
        cls.readme = README.read_text()
        cls.decider = _read("docs", "EGRESS_DECIDER.md")
        cls.config = _config()

    def present(self, phrase, what, where="docs/WAY_OUT.md"):
        self.assertIn(" ".join(phrase.split()).lower(), self.flat,
                      "%s: %r is not in %s" % (what, phrase, where))

    def sentence(self, anchor):
        """The one sentence that contains `anchor`, flattened and lowered.

        `present` above is a substring check against the whole page, and
        that is not a pin on a *claim*: the phrases a claim is pinned by
        occur elsewhere too, so inverting the sentence that makes the
        claim left the pin satisfied. A review inverted six of this
        page's bold claims one at a time and nothing went red. The page
        already had one anchored pin -- the crossing-hours table, parsed
        row by row after a substring pin let every hour on it be wrong --
        and this is that lesson applied to the prose.
        """
        needle = " ".join(anchor.split()).lower()
        self.assertIn(needle, self.flat,
                      "the page no longer says %r, so the claim pinned to "
                      "it cannot be checked" % anchor)
        start = self.flat.index(needle)
        self.assertEqual(self.flat.count(needle), 1,
                         "%r appears %d times, so it does not anchor one "
                         "sentence" % (anchor, self.flat.count(needle)))
        left = self.flat.rfind(". ", 0, start)
        left = 0 if left < 0 else left + 2
        right = self.flat.find(". ", start + len(needle))
        right = len(self.flat) if right < 0 else right + 1
        return self.flat[left:right]

    def claim(self, anchor, says, what):
        """`says` must be in the **same sentence** as `anchor`."""
        self.assertIn(" ".join(says.split()).lower(),
                      self.sentence(anchor),
                      "%s: the page's sentence about %r does not say %r"
                      % (what, anchor, says))

    def denies(self, anchor, says, what):
        """`says` must **not** be in the same sentence as `anchor`."""
        self.assertNotIn(" ".join(says.split()).lower(),
                         self.sentence(anchor),
                         "%s: the page's sentence about %r says %r"
                         % (what, anchor, says))

    # ── it exists and is reachable ──

    def test_the_guide_exists_and_is_linked_from_both_its_neighbours(self):
        self.assertTrue(WAY_OUT_GUIDE.is_file(), "docs/WAY_OUT.md is missing")
        self.assertGreater(len(self.guide), 2000, "the guide is a stub")
        self.assertIn("docs/WAY_OUT.md", self.readme,
                      "the README does not link the guide")
        self.assertIn("WAY_OUT.md", self.decider,
                      "docs/EGRESS_DECIDER.md does not link the guide, and it "
                      "is the page a reader of the decider arrives from")

    # ── the ladder, in cost order, before anything to copy ──

    def test_the_four_rungs_are_named_in_cost_order(self):
        # The *headings*, parsed, and not the words anywhere on the page:
        # "borrow" and "radio" appear in the prose too, so a first-index
        # check would be satisfied by a page whose sections were in any
        # order at all. The order is the design's backbone.
        import re
        headings = re.findall(r"^### (\d)\. ([A-Za-z][^\n—-]*)",
                              self.guide, re.M)
        self.assertEqual([number for number, _ in headings],
                         ["1", "2", "3", "4"],
                         "the ladder's four sections are not 1 to 4: %r"
                         % (headings,))
        named = [name.strip().lower() for _, name in headings]
        self.assertEqual(named[0], "observe")
        self.assertEqual(named[1], "borrow")
        self.assertIn("radio", named[2])
        self.assertIn("identity", named[3])

    def test_the_ladder_is_above_the_first_thing_to_copy(self):
        marks = [self.flat.index(mark) for mark in ("enabled: true", "```")
                 if mark in self.flat]
        self.assertTrue(marks, "the guide shows nothing to copy at all")
        self.assertLess(self.flat.index("identity"), min(marks),
                        "an operator reaches a block to paste before they "
                        "have read what the loudest rung does")

    def test_it_says_what_the_loudest_rung_can_cost(self):
        for phrase, what in (
                ("port security", "that rung 4 can trip port security"),
                ("for good", "that the port can be turned off for good"),
                ("once per deployment", "that rung 4 is one-shot"),
                ("nac_bypass.enabled", "that an operator who enabled the "
                                       "bypass has already spent it")):
            with self.subTest(phrase=phrase):
                self.present(phrase, what)

    # ── the numbers are the code's, not the page's ──

    def test_the_crossing_hours_match_the_beacons_own_arithmetic(self):
        # Computed here and not typed here: a page with its own numbers is
        # a page that goes stale the first time the table moves.
        import base64

        from software.c2.beacon import Beacon, read_way_out_policy

        def crosses(verb, flags=()):
            for hours in range(0, 200):
                beacon = Beacon({"c2": {
                    "beacon_interval_seconds": 300, "jitter_percent": 0,
                    "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
                    "proxy": {"mode": "auto"}, "https": {"enabled": False},
                    "dns": {"enabled": False}, "smb": {"enabled": False},
                    "quic": {"enabled": False},
                    "way_out": read_way_out_policy(
                        {"enabled": True, "state_dir": "/opt/raccoon/state"}),
                }})
                beacon._running = False
                beacon._stuck_cycles = hours * 12
                from software.c2 import beacon as beacon_mod
                for name in flags:
                    beacon._rescue_flags |= beacon_mod._EGRESS_FLAG_BITS[name]
                if beacon._way_out_allows(verb)[0]:
                    return hours
            return None

        # Parsed out of the ladder's own table row, and not searched for
        # anywhere on the page: `"1 hour" in "11 hours"` is True, so a
        # substring pin let **every** hour on that table be wrong while
        # the page told the reader a test was holding them. A review
        # rewrote the table to 11/15/17/19 and nothing went red.
        import re

        rows = {}
        for line in self.guide.splitlines():
            found = re.match(
                r"\|\s*(borrow|radio|identity)\s*\|[^|]*\|[^|]*\|(.*)\|",
                line.strip())
            if found:
                rows[found.group(1)] = found.group(2)
        self.assertEqual(sorted(rows), ["borrow", "identity", "radio"],
                         "the ladder's table has no row per rung: %r" % rows)

        def stated(row, nth=0):
            numbers = re.findall(r"\*\*(\d+) hours?\*\*", rows[row])
            self.assertGreater(len(numbers), nth,
                               "the %r row states no %dth hour: %r"
                               % (row, nth + 1, rows[row]))
            return int(numbers[nth])

        self.assertEqual(stated("borrow"), crosses("proxy"))
        self.assertEqual(stated("radio"), crosses("radio"))
        self.assertEqual(stated("identity"), crosses("identity"))
        self.assertEqual(stated("identity", 1),
                         crosses("identity", ("dot1x_seen",)))
        self.assertEqual(stated("borrow", 1),
                         crosses("proxy", ("portal_answered",)))

    def test_the_shipped_numbers_are_on_the_page_with_their_meaning(self):
        # Each number with the words that say what it is, not as a bare
        # digit: "7" is on this page as an hour, so a digit search would
        # pass for a curve step of 7 as happily as for 5.
        block = self.config["c2"]["way_out"]
        for key, template in (
                ("points_per_hour", "`%d` per whole hour"),
                ("points_max", "capped at `%d`"),
                ("risk_coefficient", "risk coefficient `%d`"),
                ("dot1x_detect", "raises the identity rung's by `%.2f`"),
                ("portal_detect", "lowers the borrow rung's by `%.2f`")):
            with self.subTest(key=key):
                # The modifiers are written on the page as a magnitude --
                # "lowers ... by 0.10" -- so the sign lives in the verb
                # rather than in the number.
                value = block[key]
                self.present(template % abs(value),
                             "the shipped %s, with its meaning" % key)

    # ── what was not measured, and that stage 4 ships off ──

    def test_it_says_the_model_half_ships_off_and_why(self):
        for phrase, what in (
                ("ships off", "that the model half is off"),
                ("there is no device", "why: nobody can measure it"),
                ("first measurement", "that the first operator to switch it "
                                      "on is the first measurement"),
                ("loopback", "that the model is reached on loopback only")):
            with self.subTest(phrase=phrase):
                self.present(phrase, what)

    def test_it_names_what_was_not_measured(self):
        for phrase, what in (
                ("watts", "that watts were not measured"),
                ("thermal", "that thermals were not measured"),
                ("optimistic", "that every measured second is a bound")):
            with self.subTest(phrase=phrase):
                self.present(phrase, what)

    def test_it_says_which_build_this_ships_in(self):
        self.present("drop-box only", "that a generated build has none")

    def test_it_counts_the_files_this_puts_on_the_implants_disk(self):
        # The design and this page both said "two" and `beacon.py` said
        # "the one new artefact", which understates the forensic
        # footprint of a device built to look like an IP phone -- the
        # one number an operator deciding whether to enable this needs
        # to be right. It then said "six" in the commit that added the
        # seventh, with a hand-written list of six names here that could
        # not notice.
        #
        # **Read from the code, not from a literal.** Every
        # `way_out_*`/`_WAY_OUT_*_NAME` constant the two modules carry,
        # which is the set of names they can write.
        import re as _re

        from software.scout import handoff
        from software.c2 import beacon as beacon_mod

        names = set()
        for module in (handoff, beacon_mod):
            for value in vars(module).values():
                if (isinstance(value, str)
                        and _re.match(r"^way_out_[a-z_]+\.[a-z]+$", value)):
                    names.add(value)
        # `dhclient` writes the lease, and `_WAY_OUT_RADIO_LEASE_NAME`
        # already names it in the constants above -- so nothing is added
        # by hand here. A hand-added name would mask the removal of the
        # constant, which is the shape of mistake this reader replaced.
        self.assertIn("way_out_radio.lease", names,
                      "the lease's name is not a constant any more, so "
                      "this reader cannot see it")
        self.assertGreaterEqual(len(names), 7,
                                "the readers found fewer names than this "
                                "feature is known to write: %r" % names)
        for name in sorted(names):
            with self.subTest(name=name):
                self.assertIn(name, self.guide,
                              "the page does not name %r, which this "
                              "feature writes to the implant's disk" % name)
        # And the count in the prose is that number, spelled out.
        spelled_counts = {2: "two", 3: "three", 4: "four", 5: "five",
                          6: "six", 7: "seven", 8: "eight", 9: "nine"}
        spelled = spelled_counts[len(names)]
        self.assertIn("%s files" % spelled, self.guide,
                      "the page's own count is not %d" % len(names))

        # **And `handoff.py`'s own docstring**, which is the module that
        # owns the names and the one place this count was wrong. It said
        # "Five files" and listed five, while `ours` said "six of these
        # seven", `_ensure_dir` said "all six", the shipped config said
        # SEVEN and the page said seven and explained why the number has
        # to be right. Nothing read it, so it drifted through three
        # commits that added names.
        here = handoff.__doc__ or ""
        for name in sorted(names):
            with self.subTest(handoff_docstring=name):
                self.assertIn(
                    name, here,
                    "`handoff.py`'s own file table does not list %r, which "
                    "this feature writes" % name)
        # **Every count in it, and not just one.** The first form of
        # this read the whole docstring for "seven files", and the
        # paragraph explaining the drift quoted the other places that
        # carry the number -- so the scrape passed on the quotation
        # while the heading said five. Measured: that mutation survived.
        # So no *wrong* spelling may appear at all, which is the
        # assertion a drifting count actually fails. The summary line
        # said "two files" for the life of the module.
        said = here.lower().replace("*", "")
        self.assertIn("%s files" % spelled, said,
                      "`handoff.py`'s own count is not %d" % len(names))
        for wrong, word in sorted(spelled_counts.items()):
            if wrong == len(names):
                continue
            with self.subTest(handoff_count=word):
                self.assertNotIn(
                    "%s files" % word, said,
                    "`handoff.py` still says %r files somewhere, and it "
                    "writes %d" % (word, len(names)))

    def test_the_writer_column_of_that_table_is_the_process_that_writes(self):
        # The trail's row said "the scout" for as long as the scout wrote
        # it, and went on saying so after a review moved the writer to the
        # beacon. Nothing was red. So the column is held against what the
        # beacon actually produces: run the three paths that write, and
        # the files that appear are the beacon's -- the rest of the table
        # may not claim it, and the two the scout owns may not be missing
        # from its side either.
        import base64

        from software import nac_bypass
        from software.c2 import beacon as beacon_mod
        from software.c2.beacon import Beacon, read_way_out_policy
        from software.scout import handoff
        from software.tests import way_out_scratch as _scratch

        rows = {}
        for line in self.guide.splitlines():
            found = re.match(r"\|\s*`(way_out_[a-z_.]+)`\s*\|([^|]*)\|",
                             line.strip())
            if found:
                rows[found.group(1)] = found.group(2).strip().lower()
        self.assertEqual(len(rows), 7,
                         "the table has %d file rows, not seven: %r"
                         % (len(rows), sorted(rows)))

        state = _scratch.scratch(self, "raccoon-doc-")
        beacon = Beacon({"c2": {
            "beacon_interval_seconds": 300, "jitter_percent": 0,
            "encryption_key": base64.b64encode(b"\x24" * 32).decode(),
            "proxy": {"mode": "auto"}, "https": {"enabled": False},
            "dns": {"enabled": False}, "smb": {"enabled": False},
            "quic": {"enabled": False},
            "way_out": read_way_out_policy({"enabled": True,
                                            "state_dir": state}),
        }})
        beacon._running = False
        beacon._stuck_cycles = 24 * 12
        handoff.write_document(state, {
            "version": handoff.DOCUMENT_VERSION, "published": time.time(),
            "evidence": {}, "tap": {"flags": []},
            "identity_pre_spent": False, "recommendation": None})
        beacon._way_out_publish_state()
        beacon._way_out_record_attempt({"verb": "rediscover"})
        self.assertNotIn("[error]", beacon._exec_egress("identity"))

        written = {name for name in os.listdir(state)
                   if name.startswith("way_out")}
        # The document the beacon was given to read is not something it
        # wrote, so it is not evidence either way about that row.
        written.discard(handoff.DOCUMENT_NAME)
        self.assertEqual(written, {handoff.STATE_NAME, handoff.TRAIL_NAME,
                                   handoff.IDENTITY_NAME},
                         "the beacon wrote %r, which is not the set this "
                         "test reasons from" % sorted(written))

        # A file the beacon writes on a path this test does not run --
        # the radio rung's route ledger needs a kernel -- is checked at
        # the **call**, not by its name: both modules define every name,
        # because the beacon reads the scout's files, so a name proves
        # nothing about who writes it.
        # **The calls, from the parsed source.** This searched the
        # file's *text* for `_way_out_write(<CONSTANT>`, and a comment
        # quoting that call satisfies it -- proved by mutation: with the
        # only real call commented out, the test stayed green because
        # the text had moved into the comment. And `constants.get(name,
        # "?")` made a removed constant flip the assertion to its
        # opposite instead of failing. This is the sixth reader in this
        # suite moved off a text scrape.
        import ast

        tree = ast.parse((REPO / "software" / "c2" / "beacon.py").read_text())
        constants = {value: key for key, value in vars(beacon_mod).items()
                     if isinstance(value, str) and key.startswith("_WAY_OUT")}
        written_by_name = set()
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "_way_out_write"
                    and node.args
                    and isinstance(node.args[0], ast.Name)):
                written_by_name.add(node.args[0].id)
        for name, writer in sorted(rows.items()):
            with self.subTest(name=name):
                constant = constants.get(name)
                self.assertTrue(
                    constant or name in written
                    or "scout" in writer or "dhclient" in writer,
                    "the page's table names %r and no constant in beacon.py "
                    "holds that name, so this test cannot tell who writes "
                    "it" % name)
                if name in written or constant in written_by_name:
                    self.assertIn("beacon", writer,
                                  "the beacon writes %s and the table says "
                                  "%r" % (name, writer))
                else:
                    self.assertNotIn("beacon", writer,
                                     "the table says the beacon writes %s, "
                                     "and neither running the beacon's three "
                                     "writing paths nor its source produced "
                                     "it" % name)
        self.assertIn("scout", rows[handoff.DOCUMENT_NAME])
        self.assertIn("scout", rows[handoff.BORROW_NAME])
        self.assertIn("dhclient", rows["way_out_radio.lease"])
        # And the pid file is **not** in that table, because it is not in
        # that directory: `dhclient -r` signals whatever pid its file
        # names, and the state directory survives a reboot. The page says
        # so among the things this leaves outside the directory, and the
        # constant is held against what the page says -- a path in a
        # comment is a path nobody checks.
        self.assertNotIn("way_out_radio.pid", rows)
        self.assertEqual(beacon_mod._WAY_OUT_RADIO_PID,
                         "/run/raccoon-radio.pid")
        self.assertIn("/run/raccoon-radio.pid", self.guide)
        self.assertEqual(nac_bypass._NAC_DHCP_PID, "/run/raccoon-nac.pid")
        self.assertIn("/run/raccoon-nac.pid", self.guide)
        self.assertEqual(nac_bypass._NAC_DHCP_LEASE,
                         "/run/raccoon-nac.leases")
        self.assertIn("/run/raccoon-nac.leases", self.guide)

    def test_the_measurement_summary_matches_the_design_it_summarises(self):
        # Every number in the summary is a rounding of one in the design's
        # `## Measurements`, and the page had three that were not: a
        # handoff of 1.3 ms (the measurement is 1.0, with 1.3 the top of
        # its spread), an arithmetic of 5 µs (4.2), and "eleven of twelve"
        # with no mention that an earlier run measured nine -- which is
        # the one this design says out loud is still a measurement. Held
        # as a pair per claim, so moving the design's figure turns this
        # red rather than leaving the page quietly stale.
        design = " ".join(_read(
            "docs", "superpowers", "specs",
            "2026-11-27-implant-way-out-design.md").split()).lower()
        for on_the_page, in_the_design in (
                # The page said "about **24 µs**" while the design said
                # 24.2, and both were the *parser* alone -- which the
                # design read as the scout's cost per packet. `sniff`
                # pays the dissection before calling `observe`, so the
                # capture path is ~122 µs and the published share of a
                # core was understated more than fourfold. This pin is
                # what made the page change with the design.
                ("about **122 µs** of cpu per packet",
                 "~122 µs cpu per packet"),
                ("~94 µs of it", "~94 µs"),
                ("the handoff about **1 ms**", "1000 µs per write-and-read"),
                ("between 0.7 and 1.3 ms", "between 697 and 1286 µs"),
                ("about **4 µs** per decision", "4.2 µs per decision"),
                ("**0.49–3.34 seconds**", "0.49 s to 3.34 s"),
                ("**eleven of twelve**", "accepted eleven of twelve"),
                ("**nine of twelve**", "nine of twelve"),
                # **What shipped and the design did not foresee.** Rung
                # 4's three phases became four: a reconciler, because
                # everything the rung buys lives in kernel state other
                # things on the same device change. A design that still
                # described three would send the next reader looking for
                # a component that is not there -- and this branch's
                # rule is that a claim a measurement overtakes is
                # corrected in the branch, not quietly dropped.
                ("asks the **kernel**", "a trigger turned out to need "
                                         "a keeper"),
                ("seven scenarios", "runs seven scenarios against a real "
                                    "kernel")):
            with self.subTest(claim=on_the_page):
                self.present(on_the_page, "a measurement the design took")
                self.assertIn(" ".join(in_the_design.split()).lower(), design,
                              "the page summarises %r, and the design no "
                              "longer measures it: %r"
                              % (on_the_page, in_the_design))

    def test_the_capture_paths_three_figures_add_up(self):
        """The whole and its two halves, which nothing compared.

        The page quotes a capture path and the two costs inside it, and
        each is pinned against the design's own figure -- so the two
        documents move together. Neither pin notices if the three stop
        describing one measurement: the bench reports a sum and its
        parts, and an edit to one number alone leaves prose that
        contradicts itself in the same sentence.

        Machine-independent on purpose: it asserts the relationship,
        not the values, so it says nothing about how fast the host
        running the suite is.
        """
        import re as _re

        sentence = self.guide.split("the scout's capture path costs", 1)
        self.assertEqual(len(sentence), 2,
                         "the capture-path sentence moved")
        numbers = [float(found) for found in
                   _re.findall(r"(\d+(?:\.\d+)?) µs", sentence[1][:400])]
        self.assertGreaterEqual(
            len(numbers), 3,
            "the sentence no longer quotes a whole and two halves: %r"
            % (numbers,))
        whole, dissect, parse = numbers[0], numbers[1], numbers[2]
        self.assertAlmostEqual(
            dissect + parse, whole, delta=max(1.0, whole * 0.02),
            msg="the page says the capture path is %g µs and its two "
                "halves are %g and %g, which do not add up to it"
                % (whole, dissect, parse))
        self.assertGreater(
            dissect, parse,
            "the page has the parser costing more than the dissection in "
            "front of it, which is the reading the split was made to end")

    def test_the_sender_anchor_on_the_page_is_the_one_the_scout_uses(self):
        # The page said the host's MAC was "learned from the first request
        # it sees" for a release after a review replaced that with the
        # bridge's own forwarding table, and the residual-risk paragraph
        # went on describing the weaker version -- which understates the
        # defence to the one reader who is deciding whether to switch this
        # on. The sentence names a command, so the command is checked.
        from software.scout.scout import Scout

        self.present("bridge fdb show", "the command the anchor comes from")
        self.present("re-read on every publish",
                     "that a bridge learns and ages while the implant is "
                     "dark")
        self.present("fall back to the first request it sees",
                     "what happens when the bridge cannot be read")

        scout = Scout.__new__(Scout)
        scout.bridge = "br0"
        scout.downstream = "eth1"
        asked = []
        scout._run = lambda argv, **kwargs: (asked.append(argv) or
                                             (1, "no such device"))
        self.assertIsNone(scout._host_macs(),
                          "an unreadable bridge must be `None`, which is the "
                          "fallback the page describes")
        self.assertEqual(asked, [["bridge", "fdb", "show", "br", "br0",
                                  "dev", "eth1"]])

    def test_it_says_the_borrowed_half_does_not_outlive_its_outage(self):
        # Two claims about the one file that carries a secret, and both
        # are behaviour a reader cannot check for themselves: the scout
        # removes it when the window closes, and the beacon refuses one
        # written before the open window began.
        for phrase, what in (
                ("removed when the window closes",
                 "that a captured password does not stay on the disk"),
                ("not from a previous outage",
                 "that a stale capture is not replayed"),
                ("typed by hand is not second-guessed",
                 "that an operator's own verb is not refused")):
            with self.subTest(phrase=phrase):
                self.present(phrase, what)

    def test_each_claim_is_pinned_to_its_own_sentence(self):
        # Six of this page's bold claims survived being inverted one at a
        # time, because `present` is a substring check against the whole
        # page and the phrases they were pinned by occur elsewhere. Three
        # of the six were claims the code did not keep, which is how they
        # came to be inverted in the first place. Each is now pinned to
        # the sentence that makes it.
        self.claim("clamped to ±0.2", "can move a crossing earlier",
                   "that a model's estimate is allowed to move a crossing")
        self.claim("what it cannot do is", "reorder the ladder",
                   "that a model's estimate cannot reorder the rungs")
        self.claim("a louder rung is refused until",
                   "every quieter rung has crossed",
                   "the mechanism that enforces the order")
        self.claim("on a floor with no open ssid",
                   "rung 4 still crosses at hour 7",
                   "that a quieter rung with nothing to work on does not "
                   "hold the ladder shut")
        self.claim("`raccoon.log` on a shipped install",
                   "only when the standalone unit is the one running",
                   "which log the attempts are in")
        self.claim("but which one wins is not a toss-up",
                   "the implant unit takes the guard every boot",
                   "which of the two processes runs the beacon")
        self.claim("**every step's answer is read",
                   "most of them not from an exit status",
                   "that every teardown step's answer is read")
        # **The number, and the reason the other steps are not in it.**
        # The first form was "every step's answer is read -- all seven
        # of them", which read as if the rule deletes were among the
        # seven; they are not, and their exit status cannot say whether
        # a rule was absent or could not be removed (measured: the same
        # exit 1 and the same sentence for both). So the count and the
        # substitute reading are pinned apart from the headline.
        self.claim("three are read from\n  the command's own",
                   "each `disable_ipv6` the sequence turned off",
                   "which seven teardown steps answer with an exit status")
        self.claim("four by name and the inbound\n  pairs by sweep",
                   "whether the\n  rule was absent or could not be removed",
                   "why the rule deletes' exit status is not read")
        self.claim("the three chains are read instead",
                   "does anything still in them name the host's MAC?",
                   "what is read in place of the rule deletes' status")
        self.claim("that chain used to be read for this process's own "
                   "lease instead",
                   "so it was never read at all and\n  two rules outlived "
                   "every record of them",
                   "that the chain reading catches a rule the ledger is "
                   "missing")
        self.claim("a step the kernel refuses leaves its own record set",
                   "the teardown *failed* rather than that it finished",
                   "that a refused teardown step is not reported as done")
        # **Anchored without the number**, and the number checked
        # separately. The first form anchored on "two residues it cannot
        # be precise about" -- so correcting the count to the real one
        # failed the suite, which is the pins-the-defect shape this file
        # has been bitten by. Measured.
        self.claim("the residues it cannot be precise about",
                   "removes the first rule matching each spec",
                   "what the teardown cannot be precise about")
        self.claim("so a killed publish leaves the whole file",
                   "a name a `ls` does not show",
                   "the scratch files a killed write leaves")
        self.claim("now taking the guard **is** the check",
                   "never stolen from a live holder",
                   "how one beacon at a time is enforced")
        self.claim("and neither does a move this host has nothing for",
                   "declined before the attempt",
                   "that a guaranteed refusal is declined and not made")
        self.claim("the argument is part of what is checked",
                   "declines instead of spending an attempt",
                   "that a decision's argument is checked before the budget "
                   "is spent")
        self.claim("an estimate in a document is dropped and the "
                   "recommendation is kept",
                   "only when this build's model is on",
                   "which build decides whether an estimate may be honoured")
        self.claim("is stopped, not left running",
                   "reaches the rewrite rules afterwards",
                   "why the deadline tears the sequence down")
        # **The gateway proof.** Seven review rounds each found a way
        # to get this one decision wrong, so the page has to say that
        # the wire states it rather than that the rung works it out.
        # **The deadline, read from the code and not from a word.**
        # Round 57 moved it from 180 s to 240 and the page went on
        # saying "three-minute"; a prose-only pin would have let the
        # next change do the same.
        import re as _re

        found = _re.search(
            r"_SEQUENCE_DEADLINE = (\d+)",
            _read("software", "main.py"))
        self.assertIsNotNone(found, "`_SEQUENCE_DEADLINE` is gone")
        minutes = int(found.group(1)) // 60
        words = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}
        self.claim("is stopped, not left running",
                   "misses its %s-minute deadline" % words[minutes],
                   "the deadline the page states is the one the poller "
                   "uses (%s s)" % found.group(1))
        # **The drop rules, counted from the code.** The page said
        # "four" for a round after the bridge was added to the list --
        # and the bridge is the device every routed packet leaves by,
        # so that number was the difference between a window that is
        # silent and one that is not.
        from software.tests.test_nac_bypass import _make_nac

        words = {4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight",
                 9: "nine", 10: "ten", 11: "eleven", 12: "twelve"}
        count = len(_make_nac()._silence_rules())
        self.claim("the residues it cannot be precise about",
                   "the %s `output … -j drop`" % words[count],
                   "the page counts the drop rules the sequence installs "
                   "(%d)" % count)
        # **The route, the mask, and why there is no eighth attempt.**
        # Seven review rounds each defeated the test for "which MAC
        # forwards", and the reason is that the capture cannot
        # determine the netmask -- so the page has to say that the
        # network states these and the rung does not work them out.
        self.claim("the route and the mask come from dhcp",
                   "nothing else on the wire\n  is believed",
                   "that the router is not read from the capture")
        self.claim("the reason is structural",
                   "cannot determine the host's **netmask**",
                   "why there is no eighth discriminator")
        self.claim("the dhcp server states the\n  router in option 3",
                   "the only one a device on a wire can get",
                   "where the route and the mask come from")
        self.claim("the host's own address is read from **the source "
                   "address of its own\n  ip packets**",
                   "cannot be anything else",
                   "where the host's own address comes from")
        # **And that the host keeps its network**, which is the one
        # thing an operator on an IP phone with a daisy-chained PC
        # notices within minutes.
        self.claim("the authenticated host keeps its network",
                   "for thirty commits it\n  did not",
                   "that the rung no longer takes the host off the air")
        self.claim("a linux bridge delivers frames addressed to its *own* "
                   "mac up the local\n  stack",
                   "never forwards them",
                   "why putting the host's MAC on the bridge cut it off")
        self.claim("one\n  `ebtables -t nat prerouting … dnat` pair per "
                   "address the bridge\n  holds",
                   "asked of the kernel",
                   "how the inbound half is separated without stealing "
                   "the host's frames")
        self.claim("a host's addresses are never\n  the bridge's",
                   "asking the kernel is the reading that cannot be\n  "
                   "wrong in either direction",
                   "why the inbound rules are asked of the kernel")
        self.claim("`--ip-dst <own lease>` took exactly one address",
                   "went from 0% packet\n  loss to **100%** the moment "
                   "this rung fired",
                   "what keying the inbound rules on one address cost")
        self.claim("**one mac, and that took one more step.**",
                   "no rule here can reach it",
                   "why the member ports' IPv6 is turned off")
        self.claim("so\n  ipv6 is turned off on both ports for the life of "
                   "the bypass",
                   "a value the teardown\n  cannot restore is named",
                   "what the teardown does with that setting")
        self.claim("**and the dhcp exchange carries two different macs**",
                   "a named residual rather than something this rung can "
                   "fix",
                   "that the DHCP exchange's two MACs are a residual")
        self.claim("that mismatch drops the\n  exchange",
                   "tears itself down",
                   "what DHCP snooping does to this rung")
        self.claim("it is why the rewrite is not lifted for\n  dhcp",
                   "a port-security violation takes the\n  authenticated "
                   "host's network down",
                   "why the safe direction is to keep the rewrite")
        # **And that this rung is not field-tested**, which is the one
        # claim an operator has to read before the switch does.
        self.claim("**this rung has not been run on real hardware.**",
                   "but **not on a switch**",
                   "what was and was not measured about rung 4")
        self.claim("three\n> things decide whether this rung works in the "
                   "field",
                   "a **real boot** of the shipped image",
                   "which parts of the environment are untested")
        self.claim("**rungs 1 to 3 are the way out**",
                   "no defect of that class in any round",
                   "what carries the way out while rung 4 waits")
        self.claim("turn this one on when you can watch the port",
                   "turn this one on",
                   "what to do with rung 4 until it has been watched")
        # **The protocol for the one measurement nobody here can make.**
        # Pinned because a page that says "untested on a switch" and
        # does not say how to test it leaves the reader where it found
        # them -- and because each row of that table is a decision an
        # operator makes with the port in front of them.
        self.claim("**its values cannot be\n  pinned**",
                   "the keys `status` answers with are compared against "
                   "the\n  live property",
                   "what is pinned about the recorded session")
        self.claim("**one field reads differently there than on a\n  "
                   "device**",
                   "`phase` stops at `spoofed`",
                   "which field of the recording reads differently")
        self.claim("**what is not recorded**, and is not invented either",
                   "the trail and the\n  scout's document",
                   "what the recording leaves out")
        self.claim("both come from the *other* process",
                   "needs that rig rather than this one",
                   "why those two are not recorded here")
        self.claim("**what you need.**",
                   "a second path to the drop box that does *not* go "
                   "through that\nport",
                   "what the hardware test needs before it starts")
        self.claim("**before you arm it.**",
                   "every judgement below is a comparison\nagainst them",
                   "what to record before rung 4 is armed")
        self.claim("**the question the container could not ask.**",
                   "sends under its **own** mac",
                   "which claim is still unmeasured")
        self.claim("a switch answers it in one line",
                   "more than the host's\naddress while the rung is "
                   "active",
                   "how a switch answers that claim")
        self.claim("**afterwards.**",
                   "the displaced default route back",
                   "what the teardown is checked for after the test")
        self.claim("check the chains are clear",
                   "any\n  rule an administrator had of their own is "
                   "still there",
                   "that an administrator's own rules survive the test")
        self.claim("**what *is* watched, on every commit:**",
                   "drives this component through discovery",
                   "what the real-kernel lab covers")
        self.claim("seven scenarios, and **each one is a defect",
                   "an operator's rules standing",
                   "which defects the lab's scenarios stand for")
        self.claim("the key is the host's mac and the rule's shape",
                   "`macchanger -m <oui>:$(openssl rand -hex 3)` on both "
                   "member ports",
                   "why the sweep is not keyed on the bridge's own MAC")
        # The bold sentence that states *why* the reconciler exists is
        # its own sentence, so it is pinned as one: a review inverted
        # six of this page's bold claims one at a time and nothing went
        # red, which is what `sentence` was written for.
        self.sentence("**And none of that holds by itself, so something "
                      "has to hold it.**")
        self.claim("a process that never climbed reads the identity "
                   "**off the rules\n  themselves**",
                   "the one `main.py` holds on every\n  shutdown",
                   "how a fresh process finds rules it never installed")
        self.claim("everything this rung buys lives in kernel state that "
                   "other things\n  change",
                   "nothing looked again",
                   "why this rung needs a reconciler at all")
        self.claim("so the sequence's own thread holds the rung",
                   "asks the **kernel**",
                   "what the reconciler does and how often")
        self.claim("and with **no second\n  dhcp transaction**",
                   "nothing that could\n  block the timer",
                   "what the reconciler will not do")
        self.claim("a lease this rung never got is not acquired there "
                   "either",
                   "the one attempt the ladder priced",
                   "that the reconciler takes no second lease")
        self.claim("a reconciler trusting its\n  own bookkeeping would be "
                   "the same defect one level up",
                   "converges instead of accumulating",
                   "why the reconciler keeps no bookkeeping")
        self.claim("**and it repairs both halves, which cost one round "
                   "to learn.**",
                   "put back only the inbound rules",
                   "that the reconciler repairs the outbound half too")
        self.claim("a second source address on the\n  authenticated port",
                   "takes the host down with the implant",
                   "what a missing source rewrite costs")
        self.claim("**deleting needs attribution; reporting needs only "
                   "suspicion.**",
                   "read off the rules\n  themselves",
                   "how a process that never climbed finds the identity")
        self.claim("so the sweep answers only\n  on the whole fingerprint",
                   "any proper\n  subset is somebody else's",
                   "what the sweep requires before it deletes")
        self.claim("**a reading that failed is not an answer.**",
                   "deleted the inbound\n  rules on that reading",
                   "what an unreadable address list used to mean")
        self.claim("**and the default route is adopted before it is "
                   "replaced**",
                   "which the\n  three other `ip route replace default`",
                   "that the reconciler adopts what it displaces")
        self.claim("this one is a timer",
                   "one route would have been\n  destroyed every ten "
                   "seconds",
                   "why a timer has to adopt what it displaces")
        self.claim("`status` reports that reading rather than a memory",
                   "`intact`, the whole question in one word",
                   "what an operator can read about a live rung")
        self.claim("the shape is what\n  keeps the key from being a "
                   "blanket",
                   "it survives a sweep that the previous key deleted it "
                   "with",
                   "how a previous boot's rules are told from an "
                   "operator's")
        self.claim("**and a later process sweeps what it cannot name.**",
                   "the next\n  process does not know which addresses the "
                   "bridge held",
                   "why a sweep is needed at all")
        self.claim("so this rung no longer shares the host's ipv4 address",
                   "the three\n  `iptables -t nat … snat` rules that did "
                   "are gone with it",
                   "that the two no longer share one address")
        self.claim("tears down only",
                   "a sequence that refused already put itself back",
                   "that the deadline undoes only what is installed now")
        self.claim("a refusal is read everywhere it can still be free",
                   "before the bridge takes the host's address",
                   "where the sequence reads a refusal")
        self.claim("one marker for all three, because every one of the\n  "
                   "six rules names it",
                   "the two source rewrites rewrite *to* it",
                   "why one marker finds every rule this rung installs")
        self.claim("the address and each default\n  route are read back "
                   "**from the kernel's own tables**",
                   "an exit\n  status is a statement about a command",
                   "why the address is not decided by an exit status")
        self.claim("the teardown gives back the address as well as the mac",
                   "taking the identity is two moves",
                   "that the teardown undoes both halves")
        self.claim("one direction is answered", "libpcap for `inbound`",
                   "how this implant's own traffic is kept out of the "
                   "host's evidence")
        self.claim("unless this libpcap will not compile the keyword",
                   "and then it is not",
                   "that the one-direction claim has a condition")
        self.claim("the scout drops to the bare filter",
                   "costs the *whole* capture",
                   "why a refused filter is not simply left in place")
        self.claim("the drop-back fires only when libpcap is asked and "
                   "refuses",
                   "reachable on an ordinary boot",
                   "why a capture that stops for another reason keeps it")
        self.claim("now taking the guard **is** the check",
                   "one `flock` on `/run/raccoon-beacon.pid`",
                   "which mechanism arbitrates between two beacons")
        self.claim("not `O_EXCL`, which is what this paragraph used to "
                   "claim",
                   "two winners in 74% of 400 rounds",
                   "why the guard is not an `O_EXCL` create")
        self.claim("`egress portal` builds its own session and never uses "
                   "the live one",
                   "the host sent that form *direct*",
                   "that the portal replay does not go through a proxy")
        self.claim("this verb used to reach for the session the beacon "
                   "already held",
                   "a third party's credentials on it",
                   "what a replay through a proxy cost")
        self.claim("the `permanent` entries are not devices",
                   "a port's own address is in that table",
                   "why a port's own entries are not read as the host's")
        self.claim("it detects that state the only way a kernel can "
                   "answer it",
                   "an address neither of its ports owns",
                   "how the scout detects a taken identity")
        self.claim("the previous attempt's dhcp client is released before "
                   "a new one starts",
                   "overwrites a pid file",
                   "why a repeat of rung 3 does not orphan a client")
        self.claim("the interface is left down only if this rung brought "
                   "it up",
                   "answers a scan with nothing",
                   "why a rollback does not down an interface it found up")
        self.claim("and the beacon rolls this rung back when it stops",
                   "does not outlive the process",
                   "why stopping the beacon rolls the radio rung back")
        self.claim("and it puts back the default route it displaced",
                   "deletes the one that\n  was there, silently",
                   "that the teardown restores the route it displaced")
        # **And that this rung no longer bounces the bridge**, which is
        # the whole family of collateral the bounce needed guarding
        # against -- an operator reading what a pulled device may be
        # missing needs that distinction.
        self.claim("**this rung no longer bounces the bridge**",
                   "a device managed over `br0` lost a static address or "
                   "a\n  static route at the first rung-4 attempt",
                   "what the bridge bounce used to cost")
        self.claim("the bounce existed to\n  change the bridge's mac",
                   "the bridge keeps its own mac now",
                   "why the bounce is gone")
        self.claim("a route the teardown cannot put back is named in the "
                   "log",
                   "the printed\n  spec is not a spec `ip` takes",
                   "which route the teardown cannot restore, and why")
        self.claim("every table and both families, unfiltered by device",
                   "a policy table through the bridge matters",
                   "how wide the route reading is")
        self.claim("every row the capture feeds is an ipv4 reading",
                   "a true statement about what was read",
                   "that the tap's evidence is IPv4 only")
        self.claim("what `dot1x_seen` can see, and when",
                   "group_fwd_mask",
                   "which EAPOL frames reach the scout on a default build")
        self.claim("which addresses are this rung's is asked of the kernel",
                   "pref 29999",
                   "how a radio rollback knows which addresses to remove")
        self.claim("table 100 alone was not enough",
                   "nothing reserves 100",
                   "why the table number alone does not prove ownership")
        self.claim("`/etc/resolv.conf` is not on that list",
                   "-sf /bin/true",
                   "why the DHCP client's script never runs")
        self.claim("and neither client announces this device's name",
                   "option 12",
                   "that neither DHCP client sends the device's hostname")
        self.claim("and the mode was never the guard it reads like",
                   "chmod` is not `chown",
                   "why a directory this process does not own is refused")
        self.claim("where rung 2 may send what it borrowed",
                   "both sides of the handoff",
                   "that the borrow targets are checked where they are sent")
        self.claim("a host carrying a character a host cannot carry",
                   "this is a whitelist",
                   "how a borrow target's host is read")
        self.claim("and when it starts, for the process that never got to "
                   "stop",
                   "reaches no teardown at all",
                   "that a killed process's radio residue is swept")
        self.claim("so the beacon asks the kernel at startup",
                   "rolled back before the first cycle",
                   "when the startup sweep acts")
        self.claim("there is **no check that nothing is bound to it**",
                   "a bind lives in a process's memory",
                   "why the sweep cannot check for a bind")
        self.claim("that is why exactly one process on the device",
                   "guard had to move out of a private `/tmp`",
                   "why only one beacon may run with this on")
        self.claim("what the sweep does **not** do",
                   "deletes no route by guesswork",
                   "what the startup sweep leaves alone")
        self.claim("a replay the kernel refuses",
                   "given up on",
                   "how long the displaced-route record lives")
        self.claim("giving up drops the *displacement*",
                   "keeps what the rung installed",
                   "what giving up on a replay leaves behind")
        self.claim("every branch of the sweep that *acts* replays it",
                   "took the last chance to use the record",
                   "which branches of the sweep replay the record")
        self.claim("that record holds **two** facts",
                   "what the rung put in the table, and what it took out",
                   "what the displaced-route record holds")
        self.claim("without the first, a later process",
                   "tell its own route from an operator's",
                   "why that record has two fields")
        self.claim("the three branches that **refuse** to act",
                   "still say what is in the table",
                   "what a refusing sweep reports")
        self.claim("and one thing the record **does** survive",
                   "switching `c2.way_out.enabled` off",
                   "what the displaced-route record survives")
        self.claim("that is safe now and was not",
                   "over the route **this rung installed**",
                   "what the replay will and will not overwrite")
        self.claim("a table the kernel will not read",
                   "does not exist at all is empty",
                   "how an unreadable and an absent table differ")
        self.claim("a custom `state_dir` is also outside",
                   "only knows `/opt/raccoon/state`",
                   "what uninstall.sh does not reach")
        self.claim("if you moved it, remove it by hand",
                   "can hold a third party's captured",
                   "why a moved state directory matters")
        self.claim("what counts as \"a route this rung would displace\"",
                   "the kernel's key, not the spelling",
                   "what the rung treats as a route it may displace")
        self.claim("and a **typed** route shares the key exactly",
                   "misses every one of the eight",
                   "why a typed default needs naming")
        self.claim("canonical TPROXY recipe",
                   "fail-closed `blackhole default`",
                   "which typed defaults an operator is likeliest to hold")
        self.claim("a route held through an `ip nexthop` object",
                   "restores the route verbatim",
                   "how a nexthop-object route is put back")
        self.claim("the three types that **block** the install",
                   "declined before the climb where that can be known",
                   "what a blocked table costs the radio rung")
        self.claim("this rung cannot know the gateway before it has a lease",
                   "declines only the case that is **guaranteed**",
                   "why the refusal is narrower than the route type")
        self.claim("the kernel's own cleanup is **per device and per last "
                   "address**",
                   "loses every route through it",
                   "when the kernel removes a device's routes itself")
        self.claim("and a `del` takes more than it names",
                   "promote_secondaries",
                   "why the rollback raises a kernel flag for one command")
        self.claim("nor does it flush a table",
                   "nothing reserves those tables",
                   "that the rung-4 teardown flushes no NAT table")
        self.claim("it names its own six rules",
                   "deletes those",
                   "what the rung-4 teardown removes instead")
        self.claim("they shared dhclient's defaults",
                   "a release ends whatever the pid file names",
                   "why each client has its own pid file")
        self.claim("and what it leaves outside that directory",
                   "a reader pulling a device needs",
                   "that the page lists the residue outside the state "
                   "directory")
        self.denies("so the teardown deletes what it added by name",
                    "flush the bridge, which",
                    "that the teardown does not flush")
        self.claim("a request that could not be written is reported as the "
                   "failure it is",
                   "will never see the request",
                   "what an unwritable rung-4 request answers with")
        self.claim("does **not** narrow", "who may send that mac",
                   "the limit of the sender anchor")
        self.claim("every http session the beacon builds",
                   "leave by the leased address",
                   "what the radio rung binds")
        self.claim("they keep doing so after a leg delivers",
                   "the moment this rung is *working*",
                   "that a delivering leg does not unbind the radio")
        self.claim("once per deployment.", "does not re-arm it",
                   "that rung 4 is one-shot")
        self.denies("once per deployment.", "twice",
                   "that rung 4 is one-shot")
        self.claim("it can turn the port off", "for good",
                   "that rung 4 is irreversible")
        self.denies("it can turn the port off", "reversible",
                    "that rung 4 is irreversible")
        self.claim("the trail holds no password", "names the verb",
                   "what the trail holds instead of a secret")
        # **And the keys, read from the writer.** The sentence above was
        # a substring match on prose that enumerated four things while
        # `_egress_act` wrote eleven -- `outcome` among them, which is
        # the one an attacker's text can reach. Nothing compared the two.
        self.claim("and **the verb's own answer**", "`outcome`",
                   "that the trail carries the verb's answer")
        self.claim("| The host's MAC and IP |",
                   "your eyes, and the model prompt",
                   "what reads the published host identity")
        self.claim("And the forger does not need all three",
                   "planting only\nthe answer is enough",
                   "the cheapest shape of a forged portal answer")
        self.claim("planting a *refusal* on that same flow",
                   "the real\nanswer afterwards then matches nothing",
                   "that a forged refusal denies the evidence")
        self.claim("bounded **in count and in bytes**",
                   "4096 for a portal body",
                   "that the scout's containers are bounded in bytes too")
        self.claim("**The redirect is the lever, and it has one guard.**",
                   "which of the host's POSTs is captured",
                   "what a planted redirect decides")
        self.claim("What the reader can ask is who the answer is **for**",
                   "nominates nothing",
                   "which end of a forged portal answer is checked")
        self.claim("a forger who writes the\nhost's address into the "
                   "destination still chooses",
                   "no reading of an address can close this",
                   "why the forged-redirect residual cannot be closed")
        self.claim("**If the host logs in to anything through a\nplaintext "
                   "form while this feature is armed",
                   "assume the form is on the\nimplant's disk",
                   "the residual a plaintext login leaves")

    def test_the_pages_byte_bounds_are_the_ones_the_scout_applies(self):
        """Read from the module, not from the prose.

        The page said "2048 characters per published string" and a
        `claim()` pinned that wording, while the portal **body** is
        capped at 4096 -- it is published, it is written to
        `way_out_borrow.json`, and `egress portal` replays it. Twice the
        figure the page gave.
        """
        from software.scout import evidence as evidence_mod

        self.assertEqual(evidence_mod.MAX_FIELD, 2048)
        self.assertEqual(evidence_mod.MAX_PORTAL_BODY, 4096)
        for number in (evidence_mod.MAX_ENTRIES, evidence_mod.MAX_PENDING,
                       evidence_mod.MAX_FIELD,
                       evidence_mod.MAX_PORTAL_BODY):
            with self.subTest(bound=number):
                self.assertIn(
                    str(number), self.guide,
                    "the scout bounds a container at %d and this page "
                    "never names it" % number)
        self.claim("The byte bound\nis not decoration",
                   "131.8 MB into two of those containers",
                   "what a count-only bound left reachable")

    def test_nothing_in_the_ladder_reads_the_published_host_identity(self):
        """The table said "the identity rung" and rung 4 never reads it.

        `_egress_identity` stages `version`, `requested` and
        `stuck_cycles` and nothing else, and `nac_bypass` rediscovers
        the host by `tcpdump` on the bridge -- it has to, because it
        runs in a different process and the scout's document may be
        hours old. So those two fields go to the operator's eyes and
        into the model's prompt, which is a different promise from the
        one the row made and a different risk: they are the only place
        the host's own addresses are published.
        """
        import re as _re

        for module in ("software/c2/beacon.py", "software/scout/model.py"):
            with self.subTest(module=module):
                text = (REPO / module).read_text()
                # The field names, not the words: `host_mac` as a key or
                # an attribute is what reading it would look like.
                self.assertEqual(
                    _re.findall(r"\bhost_(?:mac|ip)\b", text), [],
                    "%s reads the published host identity, so the page's "
                    "row about who uses it is wrong again" % module)
        self.claim("print shapes and\ncounts rather than contents",
                   "**not the account**",
                   "what the two document-reading verbs put on the trail")

    def test_the_trails_keys_are_the_ones_the_page_enumerates(self):
        """Read from `_egress_act`'s source, not from the prose.

        The page said "a line names the verb, its argument, the rung and
        the gate's numbers" -- four things, against the eleven keys the
        writer puts in. The missing one that mattered is `outcome`: it
        is the verb's own answer, and the only place in a trail line
        that untrusted text can reach.
        """
        import ast
        import inspect
        import textwrap

        from software.c2 import beacon as beacon_mod

        tree = ast.parse(textwrap.dedent(
            inspect.getsource(beacon_mod.Beacon._egress_act)))
        keys = {node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant)
                and isinstance(node.value, str)}
        written = {name for name in
                   ("verb", "argument", "rule", "gate", "evidence",
                    "outcome", "chose", "why", "spent", "budget", "task")
                   if name in keys}
        self.assertIn("outcome", written,
                      "`_egress_act` no longer writes the verb's answer, "
                      "so this page's sentence about it is stale")
        for name in sorted(written):
            with self.subTest(key=name):
                self.assertIn(
                    name, self.guide,
                    "a trail line carries %r and this page never names it"
                    % name)
        self.claim("and it survives a restart of the implant",
                   "used to release the identity",
                   "that rung 4's effect outlives a restart")
        self.claim("the next run of that process", "restores it",
                   "what restores it")
        # The rest of the page's load-bearing claims, each anchored the
        # same way. The list is long on purpose: 18 of 22 inversions of
        # this page passed before, and it is the only thing an operator
        # reads before switching on a move that can end an engagement.
        for anchor, says, what in (
                ("drop-box only", "single file",
                 "which builds carry this at all"),
                ("this evidence is written by anybody",
                 "not what the host proves",
                 "that the tap's evidence is adversary-writable"),
                ("a credential is borrowed only from a `connect`",
                 "answered `407`",
                 "the precondition on a borrowable credential"),
                ("a captive portal is recorded only at a",
                 "private or link-local",
                 "where a portal may be recorded"),
                ("and not from a previous outage",
                 "removes that file when a stuck window closes",
                 "that a stale capture is not replayed"),
                ("the dns arm is not built", "an earlier draft",
                 "that the DNS arm is absent"),
                ("every implementable version", "stays baked",
                 "why the DNS arm is absent"),
                ("all of it is read only from frames whose sender is the",
                 "host behind the",
                 "whose frames the evidence is read from"),
                ("the onboard radio only", "usb adapter is refused",
                 "which radio the rung may use"),
                ("a scoped route, never the default one", "table `100`",
                 "where the radio's route goes"),
                ("already spent when you enabled the bypass yourself",
                 "not offered again",
                 "that an operator who enabled the bypass has spent it"),
                ("not offered at all without a fresh scout document",
                 "pre-spent fact lives",
                 "that rung 4 needs a fresh document"),
                ("the two modifiers", "direction",
                 "that the modifiers are direction-checked"),
                ("`points` is floored by the", "cycle count",
                 "that a long interval cannot buy a loud rung"),
                ("switching this on costs the borrow rung its first hour",
                 "with `c2.way_out` off",
                 "what enabling the ladder costs the old verbs"),
                ("a refusal is not the end of the cycle",
                 "**next** candidate",
                 "that a refused rung does not silence the ones below"),
                ("every one of these seven files is read only where",
                 "this euid owns it and nobody else can write it",
                 "who may write the files the implant acts on"),
                ("the directory's mode is enforced",
                 "every write, not only when it is created",
                 "that the directory is re-tightened"),
                ("it publishes on a clock", "scans the radio at most once",
                 "what the scout costs while the implant is dark"),
                ("the beacon never calls the model", "reads a file",
                 "that the beacon does not wait for the model"),
                ("the credentials live in a", "never in the document",
                 "where a captured secret is kept"),
                ("the scout is the only thing that deletes it",
                 "when the window closes",
                 "who removes the captured password"),
                ("a scout that is killed", "until somebody reimages",
                 "what happens to it when the scout dies"),
                ("three things are **not** bound", "gsocket carrier",
                 "that the carrier does not take the radio's bind"),
                ("not** a time box on the association",
                 "rolled back",
                 "what ends the radio association"),
                ("there are two of them", "rung 4 taking the host's identity",
                 "the second thing that disassociates"),
                ("every http session the beacon builds",
                 "smb and quic legs' own sockets",
                 "that the raw-socket legs take the bind too"),
                ("a leg that cannot bind the lease", "fails as that leg",
                 "what a lost lease looks like")):
            with self.subTest(anchor=anchor):
                self.claim(anchor, says, what)

    def test_it_states_what_enabling_it_costs_the_old_verbs(self):
        for phrase, what in (
                ("costs the borrow rung its first hour",
                 "that switching it on delays the three verbs the decider "
                 "already had"),
                ("twelve cycles",
                 "what that hour is in cycles at the shipped interval")):
            with self.subTest(phrase=phrase):
                self.present(phrase, what)

    def test_it_does_not_claim_the_association_is_time_boxed(self):
        # The design said "a time-boxed association" and this page
        # quietly redefined it as "every command has a deadline".
        # Nothing ever disassociates, so the claim is withdrawn and the
        # limit is stated instead.
        # Said *about* the design's withdrawn claim is fine; said as this
        # page's own claim is not. So: it may not appear in the bounds
        # list, which is where the reader forms the belief.
        bounds = self.guide.split("### 3. Its own radio", 1)[1] \
            .split("### 4.", 1)[0]
        self.assertNotIn("**Time-boxed.**", bounds)
        self.assertIn("not** a time box on the association", bounds)
        self.present("until the device is restarted",
                     "that the association is not ended by anything here")

    def test_it_says_the_taps_evidence_is_adversary_writable(self):
        # The design treated "what the host proves works" as ground
        # truth throughout. It is unauthenticated frames, and an
        # operator deciding whether to enable this has to be told.
        for phrase, what in (
                ("anybody on the tapped segment",
                 "who can write the evidence"),
                ("407", "the precondition on a borrowable credential"),
                ("named rather than addressed",
                 "the residual risk that is left")):
            with self.subTest(phrase=phrase):
                self.present(phrase, what)

    # ── the shipped block ──

    def test_the_shipped_block_is_off_and_reads_without_a_warning(self):
        from software.c2 import beacon as beacon_mod

        handler = _CountingWarnings()
        logger = beacon_mod.logger
        propagate = logger.propagate
        logger.addHandler(handler)
        logger.propagate = False
        try:
            policy = beacon_mod.read_way_out_policy(
                self.config["c2"]["way_out"])
        finally:
            logger.removeHandler(handler)
            logger.propagate = propagate

        self.assertEqual(handler.messages, [],
                         "the implant's reader warned about the shipped "
                         "block: %r" % handler.messages)
        self.assertFalse(policy["enabled"],
                         "the shipped way out is enabled; a fresh checkout "
                         "watches nothing and decides nothing")
        self.assertFalse(policy["model"]["enabled"],
                         "stage 4 must ship off")

    def test_the_state_directory_is_not_under_tmp(self):
        # The trap the block exists to avoid: both implant units set
        # PrivateTmp=true, so each process would get its own /tmp and the
        # handoff would silently never happen.
        state_dir = self.config["c2"]["way_out"]["state_dir"]
        self.assertFalse(state_dir.startswith("/tmp"), state_dir)


class TestTheDeadFlagsAreNoLongerDocumentedAsDead(unittest.TestCase):
    """The claim the code changed, corrected where readers find it.

    `dot1x_seen` and `portal_answered` were refused by name because nothing
    in the implant set them. The scout sets them now, so a page that still
    says "nothing sets them" is confidently wrong -- which this file's own
    docstring calls worse than prose that is vague.
    """

    @classmethod
    def setUpClass(cls):
        cls.decider = " ".join(_read("docs", "EGRESS_DECIDER.md").split())
        cls.limits = " ".join(AGENT_DOC.read_text().split())

    def test_the_decider_page_no_longer_calls_them_dead(self):
        for phrase in ("two flag names are refused",
                       "are dead flags",
                       "nothing in the beacon ever sets them"):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase.lower(), self.decider.lower(),
                                 "docs/EGRESS_DECIDER.md still says %r"
                                 % phrase)

    def test_the_decider_page_does_not_still_say_three_verbs(self):
        # `EGRESS_VERBS` has seven, and `read_egress_policy` accepts every
        # one of them on every build. A page that says three sends an
        # operator looking for the four it refuses, and they are not
        # refused -- two of them are *dropped with a reason* on a build
        # with no scout, which is a different thing to be told.
        from software.c2 import beacon as beacon_mod
        flat = self.decider.lower()
        self.assertNotIn("exactly three verbs", flat)
        self.assertNotIn("the three verbs", flat)
        for verb in beacon_mod.EGRESS_VERBS:
            with self.subTest(verb=verb):
                self.assertIn("`%s`" % verb, self.decider,
                              "docs/EGRESS_DECIDER.md does not name the %r "
                              "verb a policy may write" % verb)

    def test_the_decider_page_says_what_sets_them_now(self):
        flat = self.decider.lower()
        for phrase in ("dot1x_seen", "portal_answered", "scout",
                       "way_out.md"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, flat,
                              "docs/EGRESS_DECIDER.md does not mention %r"
                              % phrase)

    def test_known_limits_does_not_still_say_nothing_sets_them(self):
        self.assertNotIn("nothing sets them", self.limits.lower())

    def test_the_implants_reader_agrees_with_both_pages(self):
        from software.c2 import beacon as beacon_mod
        self.assertEqual(beacon_mod._EGRESS_DEAD_FLAGS, {})
        for flag in ("dot1x_seen", "portal_answered"):
            self.assertIn(flag, beacon_mod._EGRESS_FLAG_BITS, flag)


class TestTheCampaignViewsAreDocumentedAsTheyBehave(unittest.TestCase):
    """The three views, against the code that answers for them.

    The facts here are the ones a reader will act on: the triage
    vocabulary they will type, the routes they will curl, and -- the one
    worth most -- which attributions these views refuse to invent. A page
    that listed a fourth triage status, or promised a finding's phase,
    would be confidently wrong about the thing the whole feature is
    careful about.
    """

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        cls.agent_doc = (root / "docs" / "AGENT.md").read_text()
        cls.demo = (root / "docs" / "C2_DEMO.md").read_text()
        cls.readme = (root / "README.md").read_text()

    def test_the_agent_page_lists_the_triage_statuses_the_store_takes(self):
        from software.agent.store import queries as q

        section = self.agent_doc.split("## Reading a campaign back", 1)
        self.assertEqual(len(section), 2,
                         "docs/AGENT.md has no section on reading a "
                         "campaign back")
        # Bounded to its own section. Unbounded it read every table to the
        # end of the page, so a later section's vocabulary -- the canvas's
        # node kinds, the goal states -- arrived here as triage statuses
        # the store refuses.
        body = section[1].split("\n## ", 1)[0]
        for status in q.TRIAGE_STATUSES:
            with self.subTest(status=status):
                self.assertIn("`%s`" % status, body)
        # And none that the service would refuse with a 400.
        offered = set(re.findall(r"^\| `([a-z-]+)` \|", body, re.M))
        self.assertEqual(offered - set(q.TRIAGE_STATUSES), set(),
                         "the page offers a triage status the store "
                         "refuses")

    def test_the_agent_page_lists_the_routes_the_service_serves(self):
        from software.agent import service as service_mod

        body = self.agent_doc.split("## Reading a campaign back", 1)[1]
        for route in ("campaign/<id>/path", "campaign/<id>/findings",
                      "campaign/<id>/llm", "finding/<id>/triage",
                      "store/runs", "store/findings", "store/llm"):
            with self.subTest(route=route):
                self.assertIn(route, body)
        # The module's own docstring carries the same list, and the two
        # drift apart silently.
        for route in ("/campaign/<id>/path", "/store/runs",
                      "/finding/<id>/triage"):
            self.assertIn(route, service_mod.__doc__)

    def test_the_agent_page_names_every_gap_the_views_report(self):
        from software.agent import views as views_mod

        body = self.agent_doc.split("## Reading a campaign back", 1)[1]
        # Each gap's own column, by name, so a reader can check the claim
        # against the schema rather than taking the prose on trust.
        for column in ("findings", "score_events", "tasks.beacon_agent_id",
                       "tasks.c2_task_id", "caller_context"):
            with self.subTest(column=column):
                self.assertIn(column, body)
        self.assertGreaterEqual(len(views_mod.GAPS), 5,
                                "the views report fewer gaps than this "
                                "section describes")
        # The promise itself, in the page's own words.
        self.assertIn("named where it does not", body)

    def test_the_agent_page_does_not_promise_a_findings_phase(self):
        body = self.agent_doc.split("## Reading a campaign back", 1)[1]
        self.assertIn("a finding has no phase", body.lower())

    def test_the_known_limits_record_the_four_unwritten_columns(self):
        limits = self.agent_doc.split("## Known limits", 1)[1]
        self.assertIn("beacon_agent_id", limits)
        self.assertIn("score_events", limits)

    def test_the_tour_shows_all_three_views(self):
        for shot in ("38_agent_path.png", "39_agent_findings.png",
                     "40_agent_llm.png"):
            with self.subTest(shot=shot):
                self.assertIn("screenshots/" + shot, self.demo)
                self.assertTrue(
                    (Path(__file__).resolve().parents[2] / "docs"
                     / "screenshots" / shot).is_file(),
                    "the tour embeds a figure that is not in the "
                    "repository")

    def test_the_tour_says_the_figures_come_from_a_run(self):
        section = self.demo.split("## 26. Automated Attack — reading a "
                                  "campaign back", 1)
        self.assertEqual(len(section), 2, "the tour has no section 26")
        body = section[1].split("\n## ", 1)[0]
        for claim in ("tools/capture_figures.sh", "agent_views.json",
                      "scripted_model.py", "SQLite"):
            with self.subTest(claim=claim):
                self.assertIn(claim, body)
        # The storyboard the sentence names has to exist and name the
        # three files the section embeds.
        board = (Path(__file__).resolve().parents[2] / "tools"
                 / "storyboards" / "agent_views.json").read_text()
        for shot in ("38_agent_path", "39_agent_findings", "40_agent_llm"):
            self.assertIn(shot, board)

    def test_the_tour_says_which_llm_log_level_the_figure_shows(self):
        # The figure shows the default, where no prompt text was written.
        # A reader who took it for the only state would conclude the
        # feature cannot show a prompt at all.
        body = self.demo.split("## 26. Automated Attack — reading a "
                               "campaign back", 1)[1].split("\n## ", 1)[0]
        self.assertIn("llm_log_level", body)
        self.assertIn("shipped default", body)

    def test_the_readme_mentions_the_views_without_overclaiming(self):
        self.assertIn("Read it back", self.readme)
        row = [line for line in self.readme.splitlines()
               if line.startswith("| **Read it back**")][0]
        self.assertIn("running or finished", row)
        self.assertIn("named rather than guessed", row)

    def test_the_pages_say_a_finished_run_can_be_put_back_in_the_pane(self):
        # The tab surface has to serve a finished campaign, not only a
        # live one, and the two halves of that pane have different
        # memories -- so the pages that describe it have to say which one
        # runs out.
        body = self.agent_doc.split("## Reading a campaign back", 1)[1]
        self.assertIn("A finished campaign in the pane", body)
        for claim in ("Show", "campaign manager", "the store forgets nothing"):
            with self.subTest(claim=claim):
                self.assertIn(claim, body)
        demo = self.demo.split("## 26. Automated Attack — reading a "
                               "campaign back", 1)[1].split("\n## ", 1)[0]
        self.assertIn("**Show**", demo)
        # And the number of finished campaigns the manager keeps is the
        # code's, not a guess in the prose.
        from software.agent import orchestrator as orch

        self.assertEqual(orch.KEEP_FINISHED, 20)
        self.assertIn("last twenty finished", demo)
        self.assertIn("last 20 finished", body)

    def test_the_tour_embeds_the_graph_and_says_where_it_comes_from(self):
        root = Path(__file__).resolve().parents[2]
        shot = "41_agent_campaign_graph.png"
        self.assertIn("screenshots/" + shot, self.demo)
        self.assertTrue((root / "docs" / "screenshots" / shot).is_file(),
                        "the tour embeds a graph that is not in the "
                        "repository")
        body = self.demo.split("### The same campaign as a graph", 1)
        self.assertEqual(len(body), 2, "the tour has no graph section")
        body = body[1].split("\n## ", 1)[0]
        # A figure of a campaign is worth nothing unless the thing that
        # drew it can be pointed at.
        self.assertIn("tools/campaign_graph.py", body)
        self.assertTrue(
            (root / "tools" / "campaign_graph.py").is_file(),
            "the tour names a generator that is not in the repository")
        # And the four claims the picture is read for.
        for claim in ("Phase 3 is absent", "not a row in the database",
                      "tasks.phase", "costs it"):
            with self.subTest(claim=claim):
                self.assertIn(claim, body)

    def test_the_tour_embeds_the_third_gif_and_its_board_exists(self):
        root = Path(__file__).resolve().parents[2]
        self.assertIn("screenshots/agent_views.gif", self.demo)
        self.assertTrue(
            (root / "docs" / "screenshots" / "agent_views.gif").is_file())
        self.assertIn("views-gif", self.demo)
        board = root / "tools" / "storyboards" / "agent_views_gif.json"
        self.assertTrue(board.is_file())
        steps = json.loads(board.read_text())
        shot = [s for s in steps if s.get("shoot", True)]
        self.assertGreaterEqual(len(shot), 12,
                                "the GIF board has only %d frames, so it no "
                                "longer walks the three views" % len(shot))
        # Every photographed frame carries a caption: a GIF of this length
        # with silent frames is a GIF nobody can follow.
        self.assertEqual([s for s in shot if not s.get("caption")], [])

    def test_the_intro_counts_the_gifs_the_page_actually_embeds(self):
        """The heading's own number, against the embeds under it.

        This was `assertIn("three figures", demo)`, and when a fourth GIF
        arrived it kept passing -- on a sentence 1,700 lines further down
        that counts the three *stills* of the views section. A pin that
        can be satisfied by an unrelated sentence is not holding the
        thing it names, so the count is derived instead.
        """
        root = Path(__file__).resolve().parents[2]
        embedded = re.findall(r"screenshots/([\w-]+\.gif)", self.demo)
        unique = sorted(set(embedded))
        self.assertTrue(unique, "the tour embeds no GIF at all")
        for name in unique:
            with self.subTest(gif=name):
                self.assertTrue(
                    (root / "docs" / "screenshots" / name).is_file(),
                    "the tour embeds a GIF that is not in the repository")
        words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five",
                 6: "six"}
        heading = [line for line in self.demo.splitlines()
                   if line.startswith("## The whole thing, in ")]
        self.assertEqual(len(heading), 1, "the tour has no intro heading")
        self.assertIn("in %s figures" % words[len(unique)], heading[0],
                      "the page embeds %d GIFs (%s) and the intro reads %r"
                      % (len(unique), ", ".join(unique), heading[0].strip()))
        # And every GIF in the directory is embedded, so one that was shot
        # and never referenced does not sit there unread.
        on_disk = sorted(
            p.name for p in (root / "docs" / "screenshots").glob("*.gif"))
        self.assertEqual(unique, on_disk,
                         "a GIF in docs/screenshots is not embedded by the "
                         "tour, or the tour embeds one that is not there")

    def test_the_goals_gif_is_embedded_and_its_board_walks_the_round(self):
        """The fourth GIF: the order the round turns on.

        A still of the finished canvas cannot say which came first, and
        the order is the whole point -- the goals exist before the run, so
        the brief can quote them and a task can name one. So the board is
        held on the two things that make it that walk: it writes its goals
        before it starts the campaign, and every frame it shoots carries a
        caption.
        """
        root = Path(__file__).resolve().parents[2]
        self.assertIn("screenshots/agent_goals.gif", self.demo)
        self.assertTrue(
            (root / "docs" / "screenshots" / "agent_goals.gif").is_file())
        self.assertIn("goals-gif", self.demo)
        self.assertIn("goals-gif",
                      (root / "tools" / "capture_figures.sh").read_text(),
                      "capture_figures.sh has no target for the goals GIF")
        board = root / "tools" / "storyboards" / "agent_goals_gif.json"
        self.assertTrue(board.is_file(),
                        "the fourth GIF has no storyboard, so nobody can "
                        "shoot it again")
        steps = json.loads(board.read_text())
        shot = [s for s in steps if s.get("shoot", True)]
        self.assertGreaterEqual(len(shot), 12)
        self.assertEqual([s for s in shot if not s.get("caption")], [])
        wrote = [i for i, s in enumerate(steps)
                 if "Add a goal" in (s.get("js") or "")]
        started = [i for i, s in enumerate(steps)
                   if "/Unleash/.test" in (s.get("js") or "")]
        self.assertEqual(len(wrote), 2)
        self.assertEqual(len(started), 1)
        self.assertLess(max(wrote), started[0],
                        "the board writes a goal after the campaign has "
                        "started, so no task of it could have named one")


class TestTheCampaignGraphDrawsWhatTheRowsSay(unittest.TestCase):
    """The figure generator, run against a store it has never seen.

    A drawing of a campaign that nobody can reproduce is a claim about a
    campaign. So this builds a store with one run in it and checks that
    what comes out is that run: every task, every knock, the decision and
    the branch that was not taken, the gap sentences from
    `views.GAPS` rather than a second copy of them -- and no secret.
    """

    @classmethod
    def setUpClass(cls):
        from tools import campaign_graph

        cls.mod = campaign_graph

    def _store(self):
        conn = db.open_store(":memory:")
        cfg = json.dumps({
            "beacons": ["raccoon-bandit"], "restore_interval": 300,
            "campaign": {"mode": "supervised", "phases": [1, 2, 3, 4, 5],
                         "max_tokens_total": 500000,
                         "scope_allow": ["10.0.1.0/24"],
                         "opsec_profile": "normal"},
            "agent": {"provider": "local", "model": "scripted",
                      "capability_tier": "full"}})
        run_id = queries.create_run(conn, "campaign", None, "supervised", cfg)
        queries.set_run_phase(conn, run_id, 5)
        for name, phase in (("host and neighbours", 2),
                            ("proposed exploitation", 5)):
            task = queries.create_task(conn, run_id, name, "do it", "agent",
                                       phase)
            queries.update_task(conn, task, "completed", "it said this")
            for _ in range(2):
                queries.log_llm_interaction(
                    conn, run_id=run_id, provider="local", model="scripted",
                    caller_context="executor:" + name, input_tokens=100,
                    output_tokens=10, latency_ms=5, status="success")
        queries.log_llm_interaction(
            conn, run_id=run_id, provider="local", model="scripted",
            caller_context="orchestrator", input_tokens=100, output_tokens=10,
            latency_ms=5, status="success")
        queries.log_finding(conn, run_id, "10.0.1.5", "service", "a service",
                            "executor", evidence="2121/tcp open",
                            proof_basis="executed-live")
        queries.log_finding(conn, run_id, "10.0.1.5", "note", "a note",
                            "orchestrator", proof_basis="inferred")
        approval = queries.create_approval(
            conn, run_id, "exploit_known_poc",
            json.dumps({"tier": 2, "action_key": "exploit_known_poc",
                        "action_class": "exploitation", "points": 200,
                        "p_success": 0.6, "p_detect": 0.3, "phase": 5,
                        "reason": "exploitation against a confirmed version"}),
            json.dumps({"ev": 110.1, "threshold": 0.0, "points": 200,
                        "risk_coefficient": 33.0, "p_success_effective": 0.6,
                        "p_detect_effective": 0.3,
                        "p_detect_substituted": False,
                        "override_decisive": False, "detections": 0}))
        queries.decide_approval(conn, approval, "refused", "operator")
        return conn, run_id

    def test_every_row_of_the_run_is_a_node(self):
        conn, run_id = self._store()
        page = self.mod.render(conn, run_id)
        keys = set(re.findall(r'data-k="([^"]+)"', page))
        # run, two phases, two tasks, their calls, the knock, its decision,
        # the branch not taken, the outcome, the planning loop, two findings.
        for key in ("run", "p2", "p5", "t1", "t2", "l1", "l2", "k1", "d1",
                    "n1", "out", "orch", "f1", "f2"):
            with self.subTest(key=key):
                self.assertIn(key, keys)

    def test_the_decision_and_the_branch_not_taken_are_both_drawn(self):
        conn, run_id = self._store()
        page = self.mod.render(conn, run_id)
        self.assertIn("refused", page)
        self.assertIn("by operator", page)
        # The counterfactual is labelled as one, and marked as not a row.
        self.assertIn("approved \u2014 not taken", page)
        self.assertIn("not in the database", page)

    def test_the_arithmetic_is_split_into_what_it_is_worth_and_what_it_costs(self):
        conn, run_id = self._store()
        page = self.mod.render(conn, run_id)
        self.assertIn("worth it:", page)
        self.assertIn("costs it:", page)
        self.assertIn("+110.1", page)
        self.assertIn("exploitation against a confirmed version", page)

    def test_the_gap_sentences_are_the_views_own(self):
        from software.agent import views as views_mod

        conn, run_id = self._store()
        page = self.mod.render(conn, run_id)
        # Not a second copy: the figure prints what the interface prints.
        for gap in ("task-beacon", "finding-task"):
            with self.subTest(gap=gap):
                head = views_mod.GAPS[gap].replace("`", "")[:60]
                self.assertIn(head, page)

    def test_a_phase_no_task_carries_is_not_invented(self):
        conn, run_id = self._store()
        page = self.mod.render(conn, run_id)
        keys = set(re.findall(r'data-k="(p\d+)"', page))
        self.assertEqual(keys, {"p2", "p5"},
                         "the graph drew a phase no task carries")

    def test_an_unknown_run_is_refused_rather_than_drawn_empty(self):
        conn, _ = self._store()
        with self.assertRaises(SystemExit):
            self.mod.render(conn, 999)

    def test_the_page_loads_nothing_from_anywhere_and_hides_no_secret(self):
        conn, run_id = self._store()
        page = self.mod.render(conn, run_id)
        self.assertEqual(re.findall(r'(?:src|href)\s*=\s*"https?://', page), [])
        self.assertNotIn("@import", page)
        self.assertNotIn("<script src", page)
        # The store this builds has no key in it; what matters is that the
        # generator passes a named handful through rather than the column.
        self.assertNotIn("config_json", page.split("<script>")[0])

    def test_a_run_with_no_knock_still_draws(self):
        conn = db.open_store(":memory:")
        run_id = queries.create_run(conn, "campaign", None, "auto",
                                    json.dumps({"campaign": {}, "agent": {}}))
        page = self.mod.render(conn, run_id)
        self.assertIn('data-k="run"', page)
        self.assertEqual(re.findall(r'data-k="k\d+"', page), [])


class TestTheCampaignGraphDrawsWhatTheRowsSayHelpers(unittest.TestCase):
    """The two pieces of the generator that are easy to get subtly wrong."""

    @classmethod
    def setUpClass(cls):
        from tools import campaign_graph

        cls.mod = campaign_graph

    def test_wrapping_elides_rather_than_dropping_the_rest(self):
        lines = self.mod._wrap("one two three four five six seven", 10, 2)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[-1].endswith("\u2026"),
                        "a clipped line does not say it was clipped: %r"
                        % lines)

    def test_wrapping_a_short_string_leaves_it_alone(self):
        self.assertEqual(self.mod._wrap("one two", 20, 2), ["one two"])

    def test_the_arithmetic_says_when_nothing_was_weighed(self):
        hard = self.mod._ev_block({"refused_outright": True,
                                   "no_ev_reason": "irreversible"})
        self.assertIn("Nothing was weighed", " ".join(hard))
        skipped = self.mod._ev_block({"skipped": True,
                                      "no_ev_reason": "no operator"})
        self.assertIn("Skipped", " ".join(skipped))
        none = self.mod._ev_block({"ev": {}})
        self.assertIn("No expected value", " ".join(none))

    def test_a_substituted_prior_and_a_decisive_override_are_said(self):
        block = " ".join(self.mod._ev_block({"ev": {
            "ev": 1.0, "threshold": 0.0, "points": 10,
            "p_success_effective": 0.5, "risk_coefficient": 10.0,
            "p_detect_effective": 0.4, "p_detect_substituted": True,
            "override_decisive": True, "detections": 2}}))
        self.assertIn("configured prior", block)
        self.assertIn("own P(success) estimate", block)
        self.assertIn("2 detection(s)", block)


class TestTheCampaignGraphDrawsWhatTheRowsSayFromAFile(unittest.TestCase):
    """The command line, end to end, against a store on disk."""

    def test_it_writes_a_page_for_a_run_it_is_pointed_at(self):
        from tools import campaign_graph

        path = Path(tempfile.mkdtemp()) / "agent.db"
        conn = db.open_store(str(path))
        run_id = queries.create_run(conn, "campaign", None, "auto",
                                    json.dumps({"campaign": {}, "agent": {}}))
        conn.commit()
        out = path.parent / "graph.html"
        self.assertEqual(campaign_graph.main(
            ["--db", str(path), "--run", str(run_id), "--out", str(out)]), 0)
        self.assertTrue(out.is_file())
        self.assertIn("<svg", out.read_text())

    def test_a_store_that_is_not_there_is_a_clean_refusal(self):
        from tools import campaign_graph

        with self.assertRaises(SystemExit):
            campaign_graph.main(["--db", "/nope/agent.db", "--out", "/tmp/x.html"])


class TestTheCanvasAndGoalsAreDocumentedAsTheyBehave(unittest.TestCase):
    """The canvas and the goals, against the code that answers for them.

    Two kinds of fact are pinned here. The first is a vocabulary a reader
    will type or curl: the goal states, the citation kinds, the eight new
    routes, every node kind and every edge family. A page that offered a
    fifth state the service refuses would send an operator to a 400.

    The second is the one sentence that must not be lost: *met* is the
    operator's word. Nothing derives a goal's state from the rows and the
    model is never told the goals, and a page that left that out would
    let the next reader build the classifier nobody asked for.
    """

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        cls.root = root
        cls.agent_doc = (root / "docs" / "AGENT.md").read_text()
        cls.demo = (root / "docs" / "C2_DEMO.md").read_text()
        cls.readme = (root / "README.md").read_text()

    def _section(self):
        parts = self.agent_doc.split("## The campaign canvas, and the goals", 1)
        self.assertEqual(len(parts), 2,
                         "docs/AGENT.md has no section on the canvas and "
                         "the goals")
        return parts[1].split("\n## ", 1)[0]

    def test_the_page_lists_the_goal_states_the_store_takes(self):
        from software.agent.store import queries as q

        section = self._section()
        for state in q.GOAL_STATES:
            with self.subTest(state=state):
                self.assertIn("`%s`" % state, section)
        for refused in ("partially", "unmet", "pending", "done"):
            self.assertNotIn("`%s`" % refused, section,
                             "the page offers a state the service refuses")

    def test_the_page_lists_the_citation_kinds_the_store_takes(self):
        from software.agent.store import queries as q

        section = self._section()
        for kind in q.CITATION_KINDS:
            with self.subTest(kind=kind):
                self.assertIn("`%s`" % kind, section)
        self.assertNotIn("`memory`", section)

    def test_the_page_lists_the_eight_new_routes(self):
        section = self._section()
        for route in ("GET /api/ai/campaign/<id>/graph",
                      "GET /api/ai/store/graph",
                      "GET /api/ai/goals",
                      "POST /api/ai/goals",
                      "POST /api/ai/goals/<id>",
                      "POST /api/ai/goals/<id>/delete",
                      "POST /api/ai/goals/<id>/cite",
                      "POST /api/ai/goals/<id>/uncite"):
            with self.subTest(route=route):
                self.assertIn("`%s`" % route, section)

    def test_the_page_names_no_verb_the_proxy_cannot_forward(self):
        # The C2 forwards GET and POST only, which is why
        # `DELETE /schedules/<id>` is already unreachable from the GUI.
        section = self._section()
        for verb in ("DELETE /api/ai", "PUT /api/ai", "PATCH /api/ai"):
            self.assertNotIn(verb, section)

    def test_the_documented_tab_strip_is_the_one_the_page_builds(self):
        # Spelled out in prose, so it drifts the moment a tab is added --
        # which is exactly what happened when the Goals tab arrived and
        # the page kept naming five. Read from TABS rather than from a
        # list here, so the next tab cannot slip past either.
        from software.tests.test_agent_views import _js_list
        labels = {"stream": "Stream", "path": "Path",
                  "findings": "Findings", "llm": "LLM", "graph": "Graph",
                  "goals": "Goals", "service": "Service"}
        strip = " \u00b7 ".join(labels[kind] for kind in _js_list("TABS"))
        self.assertIn("`%s`" % strip, self.agent_doc,
                      "docs/AGENT.md does not name the strip the page "
                      "actually builds")

    def test_the_page_lists_every_node_kind_and_every_family(self):
        from software.agent import graph

        section = self._section()
        for kind in graph.NODE_KINDS:
            with self.subTest(kind=kind):
                self.assertIn("`%s`" % kind, section,
                              "a node kind the canvas draws is undocumented")
        for family in graph.FAMILIES:
            with self.subTest(family=family["id"]):
                self.assertIn("`%s`" % family["id"], section)
                self.assertIn(family["basis"].split(" \u2014 ")[0], section,
                              "the family's basis is not on the page")

    def test_the_page_states_the_caps_the_module_holds(self):
        from software.agent import graph

        # Parsed out of the cap table's own rows, not looked for anywhere
        # in the section: "20", "12" and "10" each occur in the prose as
        # well, so three of the four numbers could have been documented
        # wrongly and still passed.
        section = self._section()
        table = re.search(r"\| kind \| cards drawn, at most \|\n\|-+\|-+\|\n"
                          r"((?:\|.*\|\n)+)", section)
        self.assertIsNotNone(table, "the page has no cap table")
        documented = {}
        for row in table.group(1).strip().splitlines():
            kinds, cap = row.strip("| ").split("|")[:2]
            for kind in re.findall(r"`([a-z-]+)`", kinds):
                documented[kind] = int(cap.strip())
        self.assertEqual(documented, dict(graph.CAPS),
                         "the cap table and graph.CAPS disagree")

    def test_the_page_says_that_met_is_the_operators_word(self):
        section = self._section().lower()
        self.assertIn("operator", section)
        self.assertRegex(section, r"nothing[^.]{0,60}derive")
        # This pin read "never told" until 2026-12-09. That claim moved --
        # the brief now quotes the goals -- so it points at the property
        # that still holds and is the one that was ever load-bearing: no
        # tool can write a goal's state.
        self.assertIn("no tool", section)
        self.assertRegex(section, r"met with nothing cited|cited by nothing")

    def test_the_page_says_the_brief_names_the_goals_and_grants_nothing(self):
        """What replaced "the model is never told the goals".

        The claim is retired rather than deleted: the page still quotes
        it, as what no longer holds, with the reason beside it. So this
        pin is on the replacement -- the brief names them, and naming
        them buys the campaign nothing -- and on the retirement being
        *said*, because a page that dropped the words silently would
        leave the next reader unable to tell a change of mind from an
        omission.
        """
        section = self._section()
        lowered = section.lower()
        self.assertIn("names the goals", lowered,
                      "the page does not say that the brief names the goals")
        for claim in ("campaign._brief", "not authority", "widens nothing",
                      "tasks.goal_id"):
            with self.subTest(claim=claim):
                self.assertIn(claim, lowered, claim)
        if "never told" in lowered:
            window = lowered.split("never told", 1)[1][:400]
            self.assertRegex(
                window, r"no longer holds|does not hold",
                "the page repeats a claim it has dropped without saying "
                "that it has dropped it")

    def test_the_page_says_the_citation_count_agrees_with_the_edges(self):
        section = self._section()
        self.assertIn("elsewhere", section)
        self.assertRegex(section.lower(),
                         r"count[^.]{0,80}edge|edge[^.]{0,80}count")

    def test_figure_42_is_referenced_and_present(self):
        shot = "42_agent_graph.png"
        self.assertIn("screenshots/" + shot, self.demo)
        self.assertTrue(
            (self.root / "docs" / "screenshots" / shot).is_file(),
            "the tour embeds a canvas figure that is not in the repository")
        board = self.root / "tools" / "storyboards" / "agent_graph.json"
        self.assertTrue(board.is_file(),
                        "figure 42 has no storyboard, so nobody can shoot "
                        "it again")
        steps = json.loads(board.read_text())
        self.assertTrue([s for s in steps if s.get("shoot", True)])
        script = (self.root / "tools" / "capture_figures.sh").read_text()
        self.assertIn("canvas", script,
                      "capture_figures.sh has no target for the canvas")
        self.assertIn("agent_graph.json", script)
        # On its own ports: the script kills by pattern on its own ports,
        # and a shared one once shot down a parallel session.
        for port in ("18910", "18911", "18912"):
            self.assertIn(port, script)

    def test_the_canvas_board_writes_its_goals_before_the_campaign(self):
        """The order the figure depends on, held where it can be read.

        A task can only name a goal the brief carried, and the brief is
        built when the campaign starts -- so a board that wrote its goals
        after the run would photograph a canvas with no `served` edge on
        it, and the failure would look like a feature that does not work.
        """
        board = json.loads(
            (self.root / "tools" / "storyboards" / "agent_graph.json")
            .read_text())
        wrote = [i for i, step in enumerate(board)
                 if "Add a goal" in (step.get("js") or "")]
        # The step that presses the button, not the earlier one whose note
        # explains why `confirm()` is stubbed for it.
        started = [i for i, step in enumerate(board)
                   if "/Unleash/.test" in (step.get("js") or "")]
        self.assertEqual(len(wrote), 2,
                         "the board does not write two goals through the band")
        self.assertEqual(len(started), 1)
        self.assertLess(max(wrote), started[0],
                        "the board writes a goal after the campaign has "
                        "started, so no task can have named it")

    def test_the_scripted_dispatch_names_a_goal_only_where_one_is_set(self):
        """`goal_id` is a per-target value, and `null` is the other targets'.

        One script serves five capture targets and only the canvas one
        writes goals. The campaign refuses a goal that is not in its
        scope, so a hardcoded number would turn the other four targets'
        two dispatches into tool errors and their runs would do nothing.
        """
        from tools.placeholders import fill

        raw = (self.root / "tools" / "storyboards"
               / "agent_run_script.json").read_text()
        self.assertIn('"goal_id": {{GOAL_FTP}}', raw,
                      "the script hardcodes a goal number, which only one "
                      "capture target can satisfy")
        script = (self.root / "tools" / "capture_figures.sh").read_text()
        self.assertIn("--set \"GOAL_FTP=$GOAL_FTP\"", script)
        self.assertIn('GOAL_FTP="${GOAL_FTP:-null}"', script,
                      "a target that sets no goal does not send null")
        self.assertIn('GOAL_FTP="${GOAL_FTP:-1}"', script,
                      "the canvas target does not name the first goal")
        # Both fillings parse, and say what they should.
        named = json.loads(fill(raw, {"BEACON_ID": "b", "GOAL_FTP": "1"}))
        plain = json.loads(fill(raw, {"BEACON_ID": "b", "GOAL_FTP": "null"}))
        def goals(doc):
            return [call["arguments"].get("goal_id")
                    for entry in doc["orchestrator"]
                    for call in entry.get("calls", ())
                    if call["name"] == "dispatch_task"]
        self.assertEqual(goals(named), [None, 1, 1],
                         "the canvas run does not dispatch two tasks for "
                         "the goal the board writes first")
        self.assertEqual(goals(plain), [None, None, None])

    def test_the_tour_has_a_walk_through_step_for_the_canvas(self):
        body = self.demo.split("### The campaign as a canvas", 1)
        self.assertEqual(len(body), 2, "the tour has no canvas section")
        body = body[1].split("\n## ", 1)[0]
        for claim in ("Graph", "legend", "minimap", "goal"):
            with self.subTest(claim=claim):
                self.assertIn(claim, body)

    def test_the_readme_badge_count_matches_the_screenshots(self):
        shots = self.root / "docs" / "screenshots"
        found = re.search(r"C2%20Demo-(\d+)%20stills%20%2B%20(\d+)%20GIFs",
                          self.readme)
        self.assertIsNotNone(found, "the README no longer counts the figures")
        self.assertEqual(int(found.group(1)),
                         len(list(shots.glob("*.png"))), "stills")
        self.assertEqual(int(found.group(2)),
                         len(list(shots.glob("*.gif"))), "GIFs")

    def test_campaign_graph_and_figure_41_are_still_documented_unchanged(self):
        # The offline tool is not touched by this round: a portrait,
        # static, fully-expanded document figure and a landscape,
        # pannable, condensed canvas want different layouts, and forcing
        # one on both would have served neither.
        self.assertIn("screenshots/41_agent_campaign_graph.png", self.demo)
        self.assertTrue(
            (self.root / "docs" / "screenshots"
             / "41_agent_campaign_graph.png").is_file())
        body = self.demo.split("### The same campaign as a graph", 1)
        self.assertEqual(len(body), 2)
        body = body[1].split("\n## ", 1)[0]
        self.assertIn("tools/campaign_graph.py", body)
        for claim in ("Phase 3 is absent", "not a row in the database",
                      "tasks.phase", "costs it"):
            with self.subTest(claim=claim):
                self.assertIn(claim, body)

    def test_the_readme_names_the_canvas_and_the_goals(self):
        # A row each, not the words somewhere on a 1,700-line page: the
        # README's feature table is what a reader scans, and `"goal" in
        # readme` was already true six times over before this round.
        rows = [line for line in self.readme.splitlines()
                if line.startswith("| **")]
        canvas = [r for r in rows if r.startswith("| **The canvas**")]
        goals = [r for r in rows if r.startswith("| **Goals you set**")]
        self.assertEqual(len(canvas), 1, "the README has no canvas row")
        self.assertEqual(len(goals), 1, "the README has no goals row")
        for claim in ("legend", "cap", "SVG"):
            self.assertIn(claim, canvas[0], claim)
        # "never told" until 2026-12-09, when the brief began naming the
        # goals. The row now carries the property that still holds.
        for claim in ("met", "no tool", "cited"):
            self.assertIn(claim, goals[0], claim)


if __name__ == "__main__":
    unittest.main()
