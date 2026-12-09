#!/usr/bin/env python3
"""The campaign as a layout: typed nodes, typed edges, and nothing invented.

What these hold, and why each is here rather than left to a reading of the
source:

  * **Every node comes from rows, and every edge names the column it rests
    on.** The layout is the same attribution discipline `views.py` already
    follows, in a shape a canvas can draw. A test walks every drawn edge
    and asserts it carries a basis.

  * **Nothing is placed by timestamp.** The whole edge set is compared
    against itself with every `created_at` in the store shifted. A view
    that guessed would be read as one that knew.

  * **`wrote` runs from the run, not from a task.** Which task wrote a
    finding is not recorded, so the edge starts where the record actually
    is and carries `views.GAPS["finding-task"]` verbatim.

  * **The cap is a node.** A canvas that silently stopped at the cap would
    be the quietest possible version of the absence this design is written
    against, so a kind over its cap gets a card naming the kind, how many
    are drawn and how many are in the store.

  * **A goal's citation count equals the edges beneath it.** Every
    citation produces exactly one `cites` edge -- from the cited row's own
    node when this canvas draws it, and from an `elsewhere` stub when it
    does not. A count of three with one edge drawn is the quiet
    disagreement the design exists against.

  * **A campaign that died at launch still draws.** The run and the
    authorisation, a world with non-zero width and height, and nothing
    that divides by zero.
"""

import json
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent.parent))

from software.agent import graph, views
from software.agent.store import db, queries
from software.tests import test_agent_service as _svc
from software.tests.test_agent_views import (
    _classification, _config_record, _ev, _llm)

# Long enough that a node carrying it would be obvious, and distinctive
# enough that a grep for it cannot pass by accident.
_HEAVY = "ZZ-heavy-text-" + ("x" * 600)


def _conn():
    return db.open_store(":memory:")


def _run(conn, **campaign):
    return queries.create_run(conn, "campaign", None, "supervised",
                              _config_record(**campaign))


def _full_campaign(conn, findings_over_cap=12):
    """One run that reaches every node kind and every edge family.

    Built from the rows the agent actually writes: tasks in three phases,
    model calls from the planning loop and from two executors, one call
    whose `caller_context` no task carries, a finding whose `source` is
    neither tool's value, a decided knock, a detection, and goals with
    citations -- one of them into a second campaign.

    One task carries a `goals.id` in `tasks.goal_id`, which is what the
    orchestrator writes when it dispatches for a goal the brief named:
    without it the `served` family would be named by the module and drawn
    by nothing.
    """
    run_id = _run(conn, phases=[1, 2, 3])
    queries.set_run_phase(conn, run_id, 3)
    other = _run(conn)

    pinned = queries.create_goal(conn, "Prove the public FTP service",
                                 run_id=run_id, note="because of 2121")
    engagement = queries.create_goal(conn, "Reach the domain controller")

    tasks = {}
    for name, phase, status, result, goal in (
            ("sweep the subnet", 1, "completed", "nine hosts answered.",
             None),
            ("banner grab", 1, "completed", "two services named.", pinned),
            ("version to vulnerability", 2, "completed", "CVE-2011-2523.",
             engagement),
            ("proposed exploitation", 3, "failed", _HEAVY, None)):
        tasks[name] = queries.create_task(conn, run_id, name, "do it",
                                          "agent", phase, goal_id=goal)
        queries.update_task(conn, tasks[name], status, result)

    for _ in range(3):
        _llm(conn, run_id, "orchestrator", prompt_text=_HEAVY)
    for _ in range(2):
        _llm(conn, run_id, "executor:sweep the subnet")
    _llm(conn, run_id, "executor:version to vulnerability")
    # A caller_context no task of this run carries: views.path calls these
    # the unmatched callers, and they get a node rather than a silence.
    _llm(conn, run_id, "executor:probe the resolver")

    findings = [
        queries.log_finding(conn, run_id, "10.0.1.5", "service",
                            "vsftpd 2.3.4 on 2121", "executor",
                            evidence=_HEAVY, proof_basis="executed-live"),
        queries.log_finding(conn, run_id, "10.0.1.5", "vuln",
                            "CVE-2011-2523, CVSS 9.8", "orchestrator",
                            evidence=None, proof_basis="inferred"),
        # `source` is neither tool's value, so neither bucket takes it.
        queries.log_finding(conn, run_id, "10.0.1.9", "note",
                            "imported from a previous engagement", "import",
                            evidence=None, proof_basis=None),
    ]
    for index in range(findings_over_cap + graph.CAPS["finding"] - 2):
        findings.append(queries.log_finding(
            conn, run_id, "10.0.1.%d" % (20 + index % 200), "host",
            "answered a ping", "executor", evidence=None,
            proof_basis="executed-live"))

    knock = queries.create_approval(conn, run_id, "exploit_known_poc",
                                    _classification(phase=3), _ev())
    queries.decide_approval(conn, knock, "approved", "operator")
    detection = queries.log_score(conn, run_id, "portscan", -20, "high", True)
    queries.log_score(conn, run_id, "recon", 5, "low", False)

    other_finding = queries.log_finding(conn, other, "10.9.9.9", "service",
                                        "a row in another campaign",
                                        "executor", evidence=None,
                                        proof_basis="executed-live")

    # The goals were created at the top, because `tasks.goal_id` is set
    # when a task is written and the orchestrator can only name a goal
    # the brief already carried. The verdict and the citations come after
    # the rows they rest on, which is the order an operator works in.
    queries.update_goal(conn, pinned, state="met")
    queries.add_citation(conn, pinned, "finding", findings[0])
    queries.add_citation(conn, pinned, "approval", knock)
    queries.add_citation(conn, pinned, "task", tasks["banner grab"])
    queries.add_citation(conn, pinned, "score_event", detection)

    # Into the other campaign: the citation that becomes an elsewhere stub.
    queries.add_citation(conn, engagement, "finding", other_finding)

    return {"run_id": run_id, "other_run": other, "tasks": tasks,
            "findings": findings, "knock": knock, "detection": detection,
            "pinned": pinned, "engagement": engagement,
            "other_finding": other_finding}


def _campaign_at_every_cap(conn):
    """A run that reaches every cap, for the answer-size ceiling.

    Over the cap in each kind, so the layout is as large as it can ever
    be and the ceiling is measured against the worst case rather than
    against a typical campaign.
    """
    rid = _run(conn, phases=list(range(1, graph.CAPS["phase"] + 1)))
    other = _run(conn)
    for index in range(graph.CAPS["task"] + 5):
        task = queries.create_task(
            conn, rid, "task %d" % index, "do it", "agent",
            1 + (index % graph.CAPS["phase"]))
        queries.update_task(conn, task, "completed", _HEAVY)
    for index in range(graph.CAPS["phase"] + 4):
        queries.create_task(conn, rid, "late %d" % index, "do it", "agent",
                            100 + index)
    _llm(conn, rid, "orchestrator")
    for index in range(graph.CAPS["calls"] + 3):
        _llm(conn, rid, "executor:task %d" % index)
    for index in range(graph.CAPS["orphan-calls"] + 3):
        _llm(conn, rid, "executor:no such task %d" % index)
    findings = []
    for index in range(graph.CAPS["finding"] + 10):
        findings.append(queries.log_finding(
            conn, rid, "10.0.%d.%d" % (index // 250, index % 250),
            "service-type-%d" % index,
            "a finding sentence of a realistic length, number %d" % index,
            "executor", evidence=_HEAVY, proof_basis="executed-live"))
    for index in range(graph.CAPS["odd-finding"] + 3):
        queries.log_finding(conn, rid, "10.9.9.%d" % index, "note",
                            "imported from a previous engagement %d" % index,
                            "import")
    for index in range(graph.CAPS["knock"] + 3):
        knock = queries.create_approval(
            conn, rid, "exploit_known_poc_%d" % index,
            _classification(phase=1 + (index % graph.CAPS["phase"])), _ev())
        queries.decide_approval(conn, knock, "approved", "operator")
    for index in range(graph.CAPS["detection"] + 3):
        queries.log_score(conn, rid, "portscan %d" % index, -20, "high", True)
    far = queries.log_finding(conn, other, "10.8.8.8", "service",
                              "a row in another campaign", "executor")
    for index in range(graph.CAPS["goal"] + 3):
        goal = queries.create_goal(
            conn, "A goal sentence the operator wrote, number %d" % index,
            run_id=rid if index % 2 else None,
            note="a note of a realistic length")
        queries.update_goal(conn, goal, state="met")
        queries.add_citation(conn, goal, "finding",
                             findings[index % len(findings)])
        if index % 2 == 0:
            queries.add_citation(conn, goal, "finding", far)
    return rid


class _LayoutCase(unittest.TestCase):
    """One full campaign, laid out once."""

    def setUp(self):
        self.conn = _conn()
        self.addCleanup(self.conn.close)
        self.rows = _full_campaign(self.conn)
        self.rid = self.rows["run_id"]
        self.g = graph.campaign(self.conn, self.rid)

    def nodes(self, kind, layout=None):
        return [n for n in (layout or self.g)["nodes"] if n["kind"] == kind]

    def node(self, kind, layout=None):
        found = self.nodes(kind, layout)
        self.assertEqual(len(found), 1,
                         "expected one %s node, found %d" % (kind, len(found)))
        return found[0]

    def edges(self, family, layout=None):
        return [e for e in (layout or self.g)["edges"]
                if e["family"] == family]

    def by_id(self, layout=None):
        return {n["id"]: n for n in (layout or self.g)["nodes"]}


class TestTheLayoutDrawsOnlyWhatTheStoreHolds(_LayoutCase):
    def test_every_node_kind_the_module_names_is_reachable_from_rows(self):
        self.assertEqual({n["kind"] for n in self.g["nodes"]},
                         set(graph.NODE_KINDS),
                         "a kind the module names is drawn by nothing, or a "
                         "kind is drawn that the module does not name")

    def test_every_family_the_module_names_appears_on_an_edge(self):
        drawn = {e["family"] for e in self.g["edges"]}
        self.assertEqual(drawn, {f["id"] for f in graph.FAMILIES})

    def test_every_edge_names_the_column_it_rests_on(self):
        for edge in self.g["edges"]:
            with self.subTest(edge=edge["family"]):
                self.assertTrue(edge["basis"],
                                "an edge with no basis is an edge nobody can "
                                "check")
                self.assertTrue(edge["label"])

    def test_every_edge_joins_two_drawn_nodes(self):
        drawn = set(self.by_id())
        for edge in self.g["edges"]:
            self.assertIn(edge["from"], drawn)
            self.assertIn(edge["to"], drawn)

    def test_ranks_go_left_to_right(self):
        nodes = self.by_id()
        for edge in self.g["edges"]:
            with self.subTest(family=edge["family"]):
                self.assertLess(nodes[edge["from"]]["x"],
                                nodes[edge["to"]]["x"],
                                "%s runs backwards" % edge["family"])

    def test_the_fork_puts_both_branches_at_one_rank(self):
        # The branch that was taken and the one that was not are the same
        # kind of thing to a reader, so they sit side by side.
        self.assertEqual(graph.RANKS["counterfactual"],
                         graph.RANKS["decision"])
        self.assertEqual(self.node("counterfactual")["x"],
                         self.node("decision")["x"])

    def test_the_counterfactual_is_drawn_and_marked_as_not_a_row(self):
        node = self.node("counterfactual")
        self.assertIn("not taken", node["title"].lower())
        self.assertFalse(node["detail"]["is_row"])
        self.assertEqual([e["basis"] for e in self.edges("not-taken")],
                         [graph.NOT_A_ROW])

    def test_wrote_runs_from_the_run_and_carries_the_gap(self):
        wrote = self.edges("wrote")
        self.assertTrue(wrote)
        for edge in wrote:
            self.assertEqual(edge["from"], "run-%d" % self.rid)
            self.assertEqual(edge["basis"], "findings.source")
        self.assertIn("finding-task", {e["gap"] for e in wrote})
        self.assertIn(views.GAPS["finding-task"],
                      [g["text"] for g in self.g["gaps"]])

    def test_only_a_task_source_finding_carries_the_missing_task(self):
        # The planning loop's own findings need no caveat: `remember_finding`
        # is an orchestrator tool, so an edge from the run is exact. A
        # finding with source "executor" came from some dispatched task and
        # the store cannot say which.
        by_id = self.by_id()
        for edge in self.edges("wrote"):
            origin = by_id[edge["to"]]["detail"]["origin"]
            with self.subTest(origin=origin):
                self.assertEqual(edge["gap"],
                                 "finding-task" if origin == "task" else None)

    def test_a_finding_is_never_drawn_under_a_task(self):
        task_ids = {"task-%d" % tid for tid in self.rows["tasks"].values()}
        for edge in self.g["edges"]:
            if edge["to"].startswith("finding-"):
                self.assertNotIn(edge["from"], task_ids)

    def test_nothing_is_placed_by_timestamp(self):
        before = json.dumps(self.g["edges"], sort_keys=True)
        for table, column in (("runs", "started_at"), ("tasks", "created_at"),
                              ("findings", "timestamp"),
                              ("approvals", "requested_at"),
                              ("score_events", "timestamp"),
                              ("llm_interactions", "created_at"),
                              ("goals", "created_at"),
                              ("goal_citations", "created_at")):
            self.conn.execute("UPDATE %s SET %s = '1999-01-01T00:00:00.000000+00:00'"
                              % (table, column))
        self.conn.commit()
        again = graph.campaign(self.conn, self.rid)
        self.assertEqual(json.dumps(again["edges"], sort_keys=True), before)

    def test_an_orphan_caller_and_an_odd_source_finding_each_get_a_node(self):
        orphan = self.node("orphan-calls")
        self.assertIn("probe the resolver", orphan["title"])
        odd = self.node("odd-finding")
        self.assertIn("import", json.dumps(odd))
        for node in (orphan, odd):
            self.assertEqual(
                [e["from"] for e in self.g["edges"]
                 if e["to"] == node["id"]], ["run-%d" % self.rid])

    def test_the_planning_loops_calls_hang_off_the_run(self):
        calls = [n for n in self.nodes("calls")
                 if n["title"] == views.ORCHESTRATOR_CALLER]
        self.assertEqual(len(calls), 1)
        self.assertEqual([e["from"] for e in self.edges("calls")
                          if e["to"] == calls[0]["id"]],
                         ["run-%d" % self.rid])

    def test_a_tasks_calls_hang_off_that_task(self):
        tid = self.rows["tasks"]["sweep the subnet"]
        reached = [e["to"] for e in self.edges("calls")
                   if e["from"] == "task-%d" % tid]
        self.assertEqual(len(reached), 1)
        self.assertIn("sweep the subnet",
                      self.by_id()[reached[0]]["title"])

    def test_the_authorisation_says_it_stands_in_for_an_intent(self):
        node = self.node("authorisation")
        self.assertTrue(node["detail"]["is_row"])
        self.assertIn("runs.config_json", json.dumps(node["detail"]))
        self.assertIn("allowed", " ".join(node["lines"] + [node["title"]]).lower())

    def test_no_node_carries_heavy_text(self):
        body = json.dumps(self.g["nodes"])
        self.assertNotIn(_HEAVY, body,
                         "a node carries a finding's evidence, a task's "
                         "whole result or a model call's prompt; those have "
                         "their own routes")
        for node in self.g["nodes"]:
            for value in _strings(node):
                self.assertLessEqual(
                    len(value), graph.NODE_TEXT_LIMIT,
                    "a node carries a string of %d characters" % len(value))

    def test_the_answer_names_its_families_with_their_bases(self):
        self.assertEqual(self.g["families"], list(graph.FAMILIES))
        for family in self.g["families"]:
            self.assertEqual(set(family), {"id", "label", "basis"})

    def test_the_gap_order_is_the_services_own_list(self):
        # Found by the final review: the footer is filtered through
        # `_GAP_ORDER`, so a gap a card or an edge collects but that list
        # does not name is dropped without a word -- in the module whose
        # whole discipline is that an unnamed absence is the failure. The
        # interface side of the same fence is what made Task 2 add the
        # `citation-row` chip.
        self.assertEqual(set(graph._GAP_ORDER), set(views.GAPS),
                         "the canvas filters its gap footer through a list "
                         "that has drifted from views.GAPS")

    def test_a_caller_with_no_name_is_still_named(self):
        # An empty `caller_context` is what a row written before the
        # column was always set looks like. A card with a badge, a line
        # and no name at all is not a reading of that row.
        conn = _conn()
        self.addCleanup(conn.close)
        rid = _run(conn)
        _llm(conn, rid, "")
        layout = graph.campaign(conn, rid)
        card = [n for n in layout["nodes"]
                if n["kind"] == "orphan-calls"][0]
        self.assertTrue(card["title"].strip(),
                        "a caller with no name is drawn with no name")

    def test_every_string_fits_the_card_it_is_drawn_on(self):
        # Found by the final review, by reading figure 42: SVG text
        # neither wraps nor clips, and the character ceilings were two to
        # three times a card's pixel budget -- so a finding's line ran out
        # of its card, across the gutter and into the goals' own column.
        # The font sizes are read out of the stylesheet, so the module and
        # the sheet are held together rather than each against a copy.
        sheet = (pathlib.Path(__file__).resolve().parents[1] / "c2"
                 / "static" / "agent.css").read_text()
        sizes = {}
        for cls in ("ai-g-title", "ai-g-line", "ai-g-badge"):
            found = re.search(r"\.%s\{[^}]*font-size:([\d.]+)px" % cls, sheet)
            self.assertIsNotNone(found, "the sheet does not size .%s" % cls)
            sizes[cls] = float(found.group(1))
        conn = _conn()
        self.addCleanup(conn.close)
        layouts = [self.g, graph.campaign(conn, _campaign_at_every_cap(conn)),
                   graph.store(conn)]
        over = []
        for layout in layouts:
            for node in layout["nodes"]:
                room = node["w"] - graph.CARD_PAD
                title = (len(node["title"]) * sizes["ai-g-title"]
                         * graph.ADVANCE
                         + len(node["badge"]) * sizes["ai-g-badge"]
                         * graph.BADGE_ADVANCE + graph.BADGE_GAP)
                if title > room + 0.5:
                    over.append((node["kind"], "title", node["title"]))
                for line in node["lines"]:
                    if len(line) * sizes["ai-g-line"] * graph.ADVANCE \
                            > room + 0.5:
                        over.append((node["kind"], "line", line))
        self.assertEqual(over, [], "%d string(s) do not fit their card"
                                   % len(over))


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            for found in _strings(item):
                yield found
    elif isinstance(value, (list, tuple)):
        for item in value:
            for found in _strings(item):
                yield found


class TestTheCapReportsItself(_LayoutCase):
    def test_the_omitted_card_counts_the_rows_its_basis_names(self):
        # Found by the final review: the card for `task` reported the
        # tasks of the *drawn phases* as "in the store", so a run with
        # more phases than the phase cap under-reported by every task of
        # every undrawn phase -- a cap card that under-counts is the
        # silent truncation the cap card exists to prevent, wearing the
        # cap card's own badge.
        conn = _conn()
        self.addCleanup(conn.close)
        rid = _run(conn, phases=list(range(1, graph.CAPS["phase"] + 15)))
        for index in range(graph.CAPS["task"] + 19):
            queries.create_task(conn, rid, "task %d" % index, "do it",
                                "agent", 1 + index)
        layout = graph.campaign(conn, rid)
        cards = {n["detail"]["omitted_kind"]: n
                 for n in layout["nodes"] if n["kind"] == "omitted"}
        self.assertIn("task", cards)
        stored = conn.execute(
            "SELECT COUNT(*) FROM tasks WHERE run_id = ?", (rid,)
        ).fetchone()[0]
        self.assertEqual(cards["task"]["detail"]["stored"], stored)
        self.assertIn(str(stored), cards["task"]["lines"][0])
        drawn = len([n for n in layout["nodes"] if n["kind"] == "task"])
        self.assertEqual(cards["task"]["detail"]["drawn"], drawn)
        self.assertIn(str(stored - drawn), cards["task"]["title"])

    def test_every_omitted_card_counts_what_its_edge_names(self):
        conn = _conn()
        self.addCleanup(conn.close)
        rid = _campaign_at_every_cap(conn)
        layout = graph.campaign(conn, rid)
        edges = {e["to"]: e for e in layout["edges"]}
        drawn = {}
        for node in layout["nodes"]:
            drawn[node["kind"]] = drawn.get(node["kind"], 0) + 1
        cards = [n for n in layout["nodes"] if n["kind"] == "omitted"]
        self.assertGreaterEqual(len(cards), 8, "the fixture reaches "
                                "only %d caps" % len(cards))
        for card in cards:
            kind = card["detail"]["omitted_kind"]
            with self.subTest(kind=kind):
                counted = graph.count_of_kind(conn, rid, kind)
                self.assertEqual(card["detail"]["stored"], counted,
                                 "the card for %s prints %s and the "
                                 "expression its edge names counts %s"
                                 % (kind, card["detail"]["stored"],
                                    counted))
                self.assertEqual(card["detail"]["drawn"], drawn[kind])
                self.assertEqual(edges[card["id"]]["basis"],
                                 graph._COUNT_BASIS[kind])

    def test_a_run_over_the_cap_gets_an_omitted_node_with_both_counts(self):
        drawn = self.nodes("finding")
        self.assertEqual(len(drawn), graph.CAPS["finding"])
        # The findings the `finding` kind stands for: an odd-source row is
        # drawn as its own kind and counted under that one.
        stored = self.conn.execute(
            "SELECT COUNT(*) FROM findings WHERE run_id = ? "
            "AND source IN ('orchestrator', 'executor')",
            (self.rid,)).fetchone()[0]
        self.assertLess(stored, queries.count_findings(self.conn,
                                                       run_id=self.rid))
        om = self.node("omitted")
        self.assertIn(str(stored), om["lines"][0])
        self.assertIn(str(graph.CAPS["finding"]), om["lines"][0])
        self.assertIn("finding", om["title"])
        self.assertIn(str(stored - graph.CAPS["finding"]), om["title"])

    def test_the_omitted_node_hangs_off_the_run_and_names_its_count(self):
        om = self.node("omitted")
        edges = [e for e in self.g["edges"] if e["to"] == om["id"]]
        self.assertEqual([e["from"] for e in edges], ["run-%d" % self.rid])
        self.assertEqual(edges[0]["family"], "unplaced")
        self.assertIn("findings", edges[0]["basis"])

    def test_a_run_under_the_cap_gets_no_omitted_node(self):
        conn = _conn()
        self.addCleanup(conn.close)
        rows = _full_campaign(conn, findings_over_cap=-10)
        layout = graph.campaign(conn, rows["run_id"])
        self.assertEqual(self.nodes("omitted", layout), [])


class TestGoalsOnACampaignCanvas(_LayoutCase):
    def test_both_a_run_goal_and_an_engagement_goal_are_drawn(self):
        scopes = {n["detail"]["scope"] for n in self.nodes("goal")}
        self.assertEqual(scopes, {"run", "engagement"})

    def test_a_citation_into_another_run_becomes_an_elsewhere_stub(self):
        node = self.node("elsewhere")
        self.assertIn("run %d" % self.rows["other_run"], node["title"])
        self.assertEqual(node["detail"]["run_id"], self.rows["other_run"])

    def test_the_citation_count_equals_the_edges_plus_the_stubs(self):
        # Review Focus 4. Every citation produces exactly one cites edge:
        # from the cited row's node when this canvas draws it, from an
        # elsewhere stub when it does not.
        for goal in self.nodes("goal"):
            reaching = [e for e in self.edges("cites")
                        if e["to"] == goal["id"]]
            self.assertEqual(goal["detail"]["citation_count"], len(reaching),
                             "goal %s states %d citations and %d edges reach "
                             "it" % (goal["id"],
                                     goal["detail"]["citation_count"],
                                     len(reaching)))

    def test_a_cited_row_this_canvas_draws_is_the_edges_own_source(self):
        goal = [n for n in self.nodes("goal")
                if n["detail"]["goal_id"] == self.rows["pinned"]][0]
        sources = {e["from"] for e in self.edges("cites")
                   if e["to"] == goal["id"]}
        self.assertIn("finding-%d" % self.rows["findings"][0], sources)
        self.assertIn("decision-%d" % self.rows["knock"], sources)
        self.assertIn("task-%d" % self.rows["tasks"]["banner grab"], sources)
        self.assertIn("detection-%d" % self.rows["detection"], sources)

    def test_a_goal_met_with_nothing_cited_is_drawn_as_exactly_that(self):
        # Review Focus 4. The count is stated rather than hidden, and no
        # edge is invented to make the verdict look supported.
        conn = _conn()
        self.addCleanup(conn.close)
        rid = _run(conn)
        gid = queries.create_goal(conn, "Prove it", run_id=rid)
        queries.update_goal(conn, gid, state="met")
        layout = graph.campaign(conn, rid)
        goal = self.node("goal", layout)
        self.assertEqual(goal["detail"]["state"], "met")
        self.assertEqual(goal["detail"]["citation_count"], 0)
        self.assertEqual(self.edges("cites", layout), [])
        self.assertIn("0", " ".join(goal["lines"]))

    def test_a_citation_whose_row_is_gone_still_gets_an_edge(self):
        self.conn.execute("DELETE FROM findings WHERE id = ?",
                          (self.rows["findings"][0],))
        self.conn.commit()
        layout = graph.campaign(self.conn, self.rid)
        goal = [n for n in self.nodes("goal", layout)
                if n["detail"]["goal_id"] == self.rows["pinned"]][0]
        reaching = [e for e in self.edges("cites", layout)
                    if e["to"] == goal["id"]]
        self.assertEqual(goal["detail"]["citation_count"], len(reaching))
        gone = [n for n in self.nodes("elsewhere", layout)
                if n["detail"]["run_id"] is None]
        self.assertEqual(len(gone), 1)
        self.assertIn("no longer", gone[0]["title"].lower())
        self.assertIn("citation-row", [g["id"] for g in layout["gaps"]])

    def test_a_cited_row_beyond_the_cap_becomes_a_stub_rather_than_vanishing(self):
        beyond = self.rows["findings"][-1]
        self.assertNotIn("finding-%d" % beyond, self.by_id())
        gid = queries.create_goal(self.conn, "cite the undrawn",
                                  run_id=self.rid)
        queries.add_citation(self.conn, gid, "finding", beyond)
        layout = graph.campaign(self.conn, self.rid)
        goal = [n for n in self.nodes("goal", layout)
                if n["detail"]["goal_id"] == gid][0]
        reaching = [e for e in self.edges("cites", layout)
                    if e["to"] == goal["id"]]
        self.assertEqual(len(reaching), 1)
        stub = self.by_id(layout)[reaching[0]["from"]]
        self.assertEqual(stub["kind"], "elsewhere")
        self.assertIn("not drawn", stub["title"].lower())
        self.assertIn("cap", stub["detail"]["note"].lower())

    def test_a_cited_row_of_a_kind_this_canvas_never_draws_says_which(self):
        # Found by the final review: the stub's note claimed a cap had
        # bitten for every cited row the canvas does not draw. A
        # `score_event` with `detected = 0` is never drawn at all -- the
        # detection kind is the detected ones -- so the operator was told
        # a cap bit when no cap bit, on the one card family whose whole
        # job is to keep a count honest.
        quiet = queries.log_score(self.conn, self.rid, "recon", 5, "low",
                                  False)
        gid = queries.create_goal(self.conn, "cite the undetected",
                                  run_id=self.rid)
        queries.add_citation(self.conn, gid, "score_event", quiet)
        layout = graph.campaign(self.conn, self.rid)
        goal = [n for n in self.nodes("goal", layout)
                if n["detail"]["goal_id"] == gid][0]
        reaching = [e for e in self.edges("cites", layout)
                    if e["to"] == goal["id"]]
        self.assertEqual(len(reaching), 1)
        stub = self.by_id(layout)[reaching[0]["from"]]
        self.assertEqual(stub["kind"], "elsewhere")
        note = stub["detail"]["note"].lower()
        self.assertNotIn("cap", note,
                         "the stub claims a cap bit, and none did")
        self.assertIn("no card", note)
        self.assertLess(graph.CAPS["detection"],
                        graph.CAPS["detection"] + 1)


class TestWhatTheCanvasSaysATaskWasDispatchedFor(_LayoutCase):
    """The `served` family: recorded provenance, kept off the citations.

    What each of these holds is a way the two could have been merged.
    They share a destination -- a goal's card -- and nothing else: not
    the family, not the label, not the source, and not the sentence.
    """

    def _goal(self, goal_id, layout=None):
        found = [n for n in self.nodes("goal", layout)
                 if n["detail"]["goal_id"] == goal_id]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_a_task_dispatched_for_a_goal_gets_its_own_edge(self):
        task = "task-%d" % self.rows["tasks"]["banner grab"]
        goal = self._goal(self.rows["pinned"])
        served = [e for e in self.edges("served")
                  if e["from"] == task and e["to"] == goal["id"]]
        self.assertEqual(len(served), 1)
        self.assertEqual(served[0]["basis"], views.GOAL_LINK_BASIS)
        self.assertEqual(served[0]["label"], "dispatched for")

    def test_the_two_families_are_never_one(self):
        for edge in self.edges("served"):
            self.assertNotEqual(edge["family"], "cites")
            self.assertNotEqual(edge["basis"], "goal_citations")
        for edge in self.edges("cites"):
            self.assertNotEqual(edge["basis"], views.GOAL_LINK_BASIS)
        # The legend lists both, with the column each rests on, so the
        # one switch cannot hide the other's claim.
        by_id = {f["id"]: f for f in self.g["families"]}
        self.assertEqual(by_id["served"]["basis"], views.GOAL_LINK_BASIS)
        self.assertEqual(by_id["cites"]["basis"], "goal_citations")
        self.assertNotEqual(by_id["served"]["label"], by_id["cites"]["label"])

    def test_the_answer_carries_the_sentence_that_keeps_them_apart(self):
        self.assertEqual(self.g["served_note"], views.GOAL_LINK_NOTE)
        self.assertEqual(self.g["served_basis"], views.GOAL_LINK_BASIS)

    def test_a_cites_edge_and_a_served_edge_can_reach_one_goal_at_once(self):
        """The same task, cited *and* dispatched for, is two edges.

        The fixture cites `banner grab` for the pinned goal and also
        dispatched it for that goal. One edge would be the merge this
        design refuses; two edges with one family would be worse.
        """
        task = "task-%d" % self.rows["tasks"]["banner grab"]
        goal = self._goal(self.rows["pinned"])["id"]
        families = sorted(e["family"] for e in self.g["edges"]
                          if e["from"] == task and e["to"] == goal)
        self.assertEqual(families, ["cites", "served"])

    def test_the_task_card_says_the_goal_it_was_dispatched_for(self):
        node = self.by_id()["task-%d" % self.rows["tasks"]["banner grab"]]
        said = " ".join(node["lines"]).lower()
        self.assertIn("dispatched for goal %d" % self.rows["pinned"], said)
        detail = node["detail"]
        self.assertEqual(detail["served_goal_id"], self.rows["pinned"])
        self.assertEqual(detail["served_goal"]["state"], "met")
        self.assertEqual(detail["served_goal"]["scope"], "run")
        # Not under `goal_id`: a goal card answers its own state from
        # that field, and the citable-reference reader picks a card's
        # kind out of the id fields it carries.
        self.assertNotIn("goal_id", detail)

    def test_a_task_that_named_no_goal_says_nothing_about_one(self):
        node = self.by_id()["task-%d" % self.rows["tasks"]["sweep the subnet"]]
        self.assertIsNone(node["detail"]["served_goal_id"])
        self.assertIsNone(node["detail"]["served_goal"])
        self.assertNotIn("goal", " ".join(node["lines"]).lower(),
                         "a task with no goal carries a line about one")

    def test_the_goal_card_counts_the_tasks_and_the_edges_agree(self):
        for goal in self.nodes("goal"):
            reaching = [e for e in self.edges("served")
                        if e["to"] == goal["id"]]
            self.assertEqual(goal["detail"]["served_drawn"], len(reaching),
                             "goal %s says %d served edges are drawn and %d "
                             "reach it" % (goal["id"],
                                           goal["detail"]["served_drawn"],
                                           len(reaching)))
            self.assertGreaterEqual(goal["detail"]["served_count"],
                                    goal["detail"]["served_drawn"])

    def test_a_task_past_the_cap_is_counted_and_said_rather_than_stubbed(self):
        """Both numbers on the card, and no second stub family.

        A citation whose row is not drawn gets an `elsewhere` stub,
        because the count beside a goal may not disagree with the edges.
        A task past the `task` cap already has an `omitted` card naming
        the absence, so a stub here would report it twice -- the card
        carries both numbers instead.
        """
        conn = _conn()
        self.addCleanup(conn.close)
        rid = _run(conn, phases=[1])
        gid = queries.create_goal(conn, "Prove it", run_id=rid)
        for index in range(graph.CAPS["task"] + 3):
            task = queries.create_task(conn, rid, "task %d" % index, "d",
                                       "agent", 1, goal_id=gid)
            queries.update_task(conn, task, "completed", "done")
        layout = graph.campaign(conn, rid)
        goal = self.node("goal", layout)
        drawn = [e for e in self.edges("served", layout)
                 if e["to"] == goal["id"]]
        self.assertEqual(goal["detail"]["served_count"],
                         graph.CAPS["task"] + 3)
        self.assertEqual(goal["detail"]["served_drawn"], len(drawn))
        said = " ".join(goal["lines"])
        self.assertIn("%d task(s) dispatched for it" % (graph.CAPS["task"] + 3),
                      said)
        self.assertIn("%d drawn here" % len(drawn), said)
        # The card carries only the tasks it draws a card for -- those
        # are the ones an operator can click -- and the number beside
        # them is the true total.
        self.assertEqual(len(goal["detail"]["served_by"]), len(drawn))
        # The absence is already named by the cap card, so no stub was
        # invented for it.
        self.assertIn("task", [n["detail"]["omitted_kind"]
                               for n in self.nodes("omitted", layout)])
        self.assertEqual(
            [n for n in self.nodes("elsewhere", layout)], [],
            "a served edge grew an elsewhere stub")

    def test_a_goal_nothing_was_dispatched_for_says_nothing_about_tasks(self):
        conn = _conn()
        self.addCleanup(conn.close)
        rid = _run(conn, phases=[1])
        queries.create_goal(conn, "Reach the DC", run_id=rid)
        queries.create_task(conn, rid, "a sweep", "d", "agent", 1)
        layout = graph.campaign(conn, rid)
        goal = self.node("goal", layout)
        self.assertEqual(goal["detail"]["served_count"], 0)
        self.assertEqual(self.edges("served", layout), [])
        self.assertNotIn("dispatched for it", " ".join(goal["lines"]))

    def test_a_goal_whose_row_is_gone_is_named_on_the_task_card(self):
        self.conn.execute("DELETE FROM goal_citations WHERE goal_id = ?",
                          (self.rows["pinned"],))
        self.conn.execute("DELETE FROM goals WHERE id = ?",
                          (self.rows["pinned"],))
        self.conn.commit()
        layout = graph.campaign(self.conn, self.rid)
        node = self.by_id(layout)["task-%d"
                                  % self.rows["tasks"]["banner grab"]]
        self.assertEqual(node["detail"]["served_goal_id"],
                         self.rows["pinned"])
        self.assertFalse(node["detail"]["served_goal"]["present"])
        self.assertIn("no longer in the store",
                      " ".join(node["lines"]).lower())
        # And no edge from that task, because there is no goal card for
        # it to reach. The other goal's own served edge is untouched.
        self.assertEqual([e for e in self.edges("served", layout)
                          if e["from"] == node["id"]], [])
        self.assertEqual(
            [e["from"] for e in self.edges("served", layout)],
            ["task-%d" % self.rows["tasks"]["version to vulnerability"]])

    def test_the_store_wide_canvas_says_no_task_card_is_drawn(self):
        """It draws campaigns, not tasks, and the goal's line says so.

        Leaving the second number off would let an operator read the
        absence of edges as an absence of work.
        """
        layout = graph.store(self.conn)
        self.assertEqual(self.nodes("task", layout), [])
        self.assertEqual([e for e in layout["edges"]
                          if e["family"] == "served"], [])
        pinned = [n for n in self.nodes("goal", layout)
                  if n["detail"]["goal_id"] == self.rows["pinned"]][0]
        self.assertEqual(pinned["detail"]["served_count"], 1)
        self.assertEqual(pinned["detail"]["served_drawn"], 0)
        self.assertIn("none drawn here", " ".join(pinned["lines"]))


class TestTheStoreWideLayout(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.addCleanup(self.conn.close)

    def test_the_store_layout_is_capped_and_says_so(self):
        # Found by the final review: `store()` applied neither the cap nor
        # the card that reports it, so sixty campaigns and two hundred
        # goals answered 331,562 characters -- 2.5 times the ceiling this
        # round states for one campaign -- with nothing saying anything
        # had been left out.
        for index in range(graph.CAPS["run"] + 6):
            rid = _run(self.conn)
            goal = queries.create_goal(self.conn, "goal %d" % index,
                                       run_id=rid)
            queries.update_goal(self.conn, goal, state="met")
        for index in range(graph.CAPS["goal"] + 9):
            queries.create_goal(self.conn, "the engagement's %d" % index)
        layout = graph.store(self.conn)
        drawn = {}
        for node in layout["nodes"]:
            drawn[node["kind"]] = drawn.get(node["kind"], 0) + 1
        self.assertEqual(drawn["run"], graph.CAPS["run"])
        self.assertEqual(drawn["goal"], graph.CAPS["goal"])
        omitted = {n["detail"]["omitted_kind"]: n["detail"]
                   for n in layout["nodes"] if n["kind"] == "omitted"}
        self.assertEqual(set(omitted), {"run", "goal"})
        self.assertEqual(omitted["run"]["stored"], graph.CAPS["run"] + 6)
        self.assertEqual(omitted["goal"]["stored"],
                         graph.CAPS["run"] + 6 + graph.CAPS["goal"] + 9)
        self.assertLess(len(json.dumps(layout)), 131072,
                        "the store-wide layout is %d characters"
                        % len(json.dumps(layout)))

    def test_an_empty_store_is_a_world_with_room_in_it(self):
        layout = graph.store(self.conn)
        self.assertEqual(layout["nodes"], [])
        self.assertGreater(layout["world"]["width"], 0)
        self.assertGreater(layout["world"]["height"], 0)

    def test_every_run_gets_a_card_and_every_goal_its_citations(self):
        rows = _full_campaign(self.conn)
        layout = graph.store(self.conn)
        kinds = {}
        for node in layout["nodes"]:
            kinds.setdefault(node["kind"], []).append(node)
        self.assertEqual(len(kinds["run"]), 2)
        self.assertEqual(len(kinds["goal"]), 2)
        for goal in kinds["goal"]:
            reaching = [e for e in layout["edges"]
                        if e["family"] == "cites" and e["to"] == goal["id"]]
            self.assertEqual(goal["detail"]["citation_count"], len(reaching))
        # Each stub hangs off the campaign that holds the row it names.
        for stub in kinds["elsewhere"]:
            if stub["detail"]["run_id"] is not None:
                self.assertIn("run-%d" % stub["detail"]["run_id"],
                              [e["from"] for e in layout["edges"]
                               if e["to"] == stub["id"]])
        self.assertEqual(rows["run_id"] in
                         [n["detail"]["run_id"] for n in kinds["run"]], True)


class TestTheEdgeCases(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.addCleanup(self.conn.close)
        self.empty_run = _run(self.conn)

    def test_a_run_with_no_tasks_still_has_a_run_and_an_authorisation(self):
        # Review Focus 1: a campaign that died at launch.
        g = graph.campaign(self.conn, self.empty_run)
        self.assertEqual({n["kind"] for n in g["nodes"]},
                         {"run", "authorisation"})
        self.assertEqual(g["edges"], [])
        self.assertGreater(g["world"]["width"], 0)
        self.assertGreater(g["world"]["height"], 0)
        self.assertEqual(g["gaps"], [])

    def test_an_unknown_run_is_none(self):
        self.assertIsNone(graph.campaign(self.conn, 9999))

    def test_the_hash_changes_when_a_task_arrives_and_not_otherwise(self):
        first = graph.campaign(self.conn, self.empty_run)["hash"]
        self.assertEqual(graph.campaign(self.conn, self.empty_run)["hash"],
                         first)
        queries.create_task(self.conn, self.empty_run, "a task", "do it",
                            "agent", 1)
        self.assertNotEqual(graph.campaign(self.conn, self.empty_run)["hash"],
                            first)

    def test_the_hash_covers_the_nodes_and_the_edges_and_nothing_else(self):
        g = graph.campaign(self.conn, self.empty_run)
        self.assertEqual(graph.content_hash(g["nodes"], g["edges"]),
                         g["hash"])

    def test_the_gaps_are_only_the_ones_the_drawn_nodes_hit(self):
        rid = _run(self.conn)
        task = queries.create_task(self.conn, rid, "a task", "do it",
                                   "agent", 1)
        queries.update_task(self.conn, task, "completed", "done.")
        ids = [g["id"] for g in graph.campaign(self.conn, rid)["gaps"]]
        self.assertIn("task-beacon", ids)
        self.assertNotIn("detection-task", ids)
        self.assertNotIn("finding-task", ids)
        self.assertNotIn("citation-row", ids)

    def test_a_knock_with_no_phase_hangs_off_the_run_and_says_so(self):
        rid = _run(self.conn)
        knock = queries.create_approval(self.conn, rid, "scan_tcp_connect",
                                        json.dumps({"tier": 1}), _ev())
        layout = graph.campaign(self.conn, rid)
        node = [n for n in layout["nodes"] if n["kind"] == "knock"][0]
        self.assertEqual(node["gap"], "knock-phase")
        self.assertEqual([e["from"] for e in layout["edges"]
                          if e["to"] == node["id"]], ["run-%d" % rid])
        self.assertEqual(node["detail"]["approval_id"], knock)

    def test_an_undecided_knock_forks_into_nothing(self):
        rid = _run(self.conn)
        queries.create_approval(self.conn, rid, "exploit_known_poc",
                                _classification(phase=2), _ev())
        layout = graph.campaign(self.conn, rid)
        kinds = {n["kind"] for n in layout["nodes"]}
        self.assertIn("knock", kinds)
        self.assertNotIn("decision", kinds)
        self.assertNotIn("counterfactual", kinds)

    def test_a_shared_caller_name_is_drawn_once_and_carries_the_gap(self):
        rid = _run(self.conn)
        for _ in range(2):
            queries.create_task(self.conn, rid, "same name", "do it",
                                "agent", 1)
        _llm(self.conn, rid, "executor:same name")
        layout = graph.campaign(self.conn, rid)
        calls = [n for n in layout["nodes"] if n["kind"] == "calls"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["gap"], "caller-name")
        reaching = [e["from"] for e in layout["edges"]
                    if e["to"] == calls[0]["id"]]
        self.assertEqual(len(reaching), 2,
                         "two tasks share the name, so both reach the node")


# ── The two routes ──
#
# Store-backed like the other view routes: a campaign that ended months
# ago draws exactly as the one running now does, which is the whole
# reason these exist. Every other `/campaign/<id>` route resolves through
# the manager, and the manager knows live campaigns only.

# How large one layout may be, measured rather than chosen: the tab joins
# the existing four-second `view` poll, so the answer is sent again every
# four seconds whether or not its hash moved. A run over every cap
# measured 100,358 characters on 2026-12-07 -- 157 cards, which is already
# more than a reader pans through -- so 128 KiB is the worst case with
# room, and a cap raised past it fails this test rather than the operator's
# connection. For scale, the previous round named 2 MB as the most a view
# polled every few seconds may send.
_ANSWER_CEILING = 131072


class _GraphCase(_svc._ServiceCase):
    async def get_application(self):
        self.rig = _svc._rig()
        self.conn = self.rig.conn
        self.rows = _full_campaign(self.conn)
        self.rid = self.rows["run_id"]
        return self.rig.app


class TestTheGraphRoutes(_GraphCase):
    async def test_a_finished_run_answers(self):
        # No campaign was ever started here, so the manager is empty and
        # these rows are only in SQLite. That is the finished-run case.
        self.assertEqual(self.rig.manager.active(), [])
        resp = await self.get("/campaign/%d/graph" % self.rid)
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertEqual(body["run_id"], self.rid)
        self.assertEqual({n["kind"] for n in body["nodes"]},
                         set(graph.NODE_KINDS))
        self.assertEqual(body["hash"],
                         graph.content_hash(body["nodes"], body["edges"]))

    async def test_an_unknown_run_is_a_404(self):
        resp = await self.get("/campaign/9999/graph")
        self.assertEqual(resp.status, 404)

    async def test_the_store_graph_answers_for_every_campaign(self):
        body = await (await self.get("/store/graph")).json()
        self.assertEqual(body["scope"], "store")
        self.assertEqual(len([n for n in body["nodes"]
                              if n["kind"] == "run"]), 2)

    async def test_no_answer_carries_a_secret(self):
        for path in ("/campaign/%d/graph" % self.rid, "/store/graph",
                     "/campaign/9999/graph"):
            resp = await self.get(path)
            text = await resp.text()
            self.assertTrue(text, path)
            for secret in _svc._SECRETS:
                self.assertNotIn(secret, text, "%s leaked a secret" % path)

    async def test_a_store_that_cannot_be_read_is_a_503_with_a_reason(self):
        self.conn.execute("DROP TABLE tasks")
        self.conn.commit()
        for path in ("/campaign/%d/graph" % self.rid, "/store/graph"):
            resp = await self.get(path)
            self.assertEqual(resp.status, 503, path)
            text = await resp.text()
            self.assertNotIn("Traceback", text)
            self.assertNotIn("SELECT", text)
            self.assertIn("/status", (await resp.json())["error"])

    async def test_the_answer_stays_under_a_stated_ceiling(self):
        biggest = _campaign_at_every_cap(self.conn)
        resp = await self.get("/campaign/%d/graph" % biggest)
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        drawn = {}
        for node in body["nodes"]:
            drawn[node["kind"]] = drawn.get(node["kind"], 0) + 1
        for kind, cap in graph.CAPS.items():
            if kind == "run":
                # The store-wide layout's own kind; one campaign draws
                # exactly one run card. Its cap is held by
                # TestTheStoreWideLayout.
                continue
            with self.subTest(kind=kind):
                self.assertEqual(drawn.get(kind), cap,
                                 "the fixture does not reach the cap for %s, "
                                 "so the ceiling is measured against a "
                                 "smaller answer than the worst case" % kind)
        size = len(await resp.text())
        self.assertLess(size, _ANSWER_CEILING,
                        "one layout is %d characters, over the ceiling this "
                        "test names" % size)
        # Not vacuous in the other direction either: a ceiling an order of
        # magnitude above the worst case would pass whatever happened.
        self.assertGreater(size, _ANSWER_CEILING // 4)

    async def test_a_node_whose_row_a_route_serves_carries_no_copy_of_it(self):
        body = await (await self.get("/campaign/%d/graph" % self.rid)).json()
        for node in body["nodes"]:
            with self.subTest(kind=node["kind"]):
                detail = node["detail"]
                if node["kind"] in graph._FETCHED_KINDS:
                    self.assertNotIn("facts", detail,
                                     "a capped kind carries a copy of its "
                                     "row on every poll")
                    self.assertTrue(detail["fetched"])
                    self.assertTrue(detail["table"])
                else:
                    self.assertFalse(detail["fetched"])


class TestTheStoreGraphRouteWithNothingInIt(_svc._ServiceCase):
    async def get_application(self):
        self.rig = _svc._rig()
        return self.rig.app

    async def test_the_store_graph_answers_with_no_runs_at_all(self):
        resp = await self.get("/store/graph")
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertEqual(body["nodes"], [])
        self.assertGreater(body["world"]["width"], 0)
        self.assertGreater(body["world"]["height"], 0)


if __name__ == "__main__":
    unittest.main()
