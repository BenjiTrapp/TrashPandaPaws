#!/usr/bin/env python3
"""Goals: rows the operator writes, and citations that point at rows.

What these hold, and why each is here rather than left to a reading of the
source:

  * **A goal is the operator's sentence, and its state is their verdict.**
    `set_by` is `operator` on every row this round writes, and nothing
    derives a state from the rows. A green *met* with nothing behind it is
    the failure the whole design exists against, so the tests assert that
    *met* with no citation is stored and reported as exactly that.

  * **A citation points at a row that exists, and says so when it does
    not.** `goal_citations.ref_id` carries no foreign key -- it points
    into one of four tables depending on `kind`, which SQLite cannot
    express -- so the reader resolves it and reports a citation whose row
    is gone, or whose run is gone, as absent rather than crashing or
    quietly dropping it.

  * **Both closed lists are closed in the database**, not only in the
    service: `state` and `kind` are CHECK constraints, so a value the
    service would refuse cannot arrive through another writer either.

  * **The two tables arrive in a store written before them.** `schema.sql`
    runs on every open with `CREATE TABLE IF NOT EXISTS`, and an agent
    that cannot open its store cannot start, with the operator's whole
    history inside it.
"""

import json
import pathlib
import shutil
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent.parent))

from software.agent import service, views
from software.agent.store import db, queries
from software.tests import test_agent_service as _svc
from software.tests.test_agent_views import _config_record


def _conn():
    return db.open_store(":memory:")


def _run(conn, **campaign):
    return queries.create_run(conn, "campaign", None, "supervised",
                              _config_record(**campaign))


def _cited_rows(conn, run_id):
    """One row of each citable kind, as the four readers have to find them."""
    finding = queries.log_finding(conn, run_id, "10.0.1.5", "service",
                                  "vsftpd 2.3.4 on 2121", "executor",
                                  evidence="2121/tcp open ftp",
                                  proof_basis="executed-live")
    task = queries.create_task(conn, run_id, "version to vulnerability",
                               "look it up", "agent", 4)
    approval = queries.create_approval(conn, run_id, "exploit_known_poc",
                                       json.dumps({"tier": 2}),
                                       json.dumps({"ev": 110.1}))
    score = queries.log_score(conn, run_id, "portscan", -20, "high", True)
    return {"finding": finding, "task": task, "approval": approval,
            "score_event": score}


# ── The two tables in a store that predates them ──


class TestTheGoalTablesArriveInAnOlderStore(unittest.TestCase):
    """A store written before this round gains both tables on the next open.

    The same property `test_agent_views.TestTheTriageColumnsAreAddOnly`
    holds for the triage columns, in the same shape: the operator's whole
    history is in that file, and an agent that cannot open it cannot
    start.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = str(pathlib.Path(self.dir) / "agent.db")

    def _tables(self, conn):
        return {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}

    def _indexes(self, conn):
        return {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'")}

    def test_a_store_written_before_this_round_gains_both_tables(self):
        conn = db.open_store(self.path)
        run_id = _run(conn)
        # An older file: the two tables this round adds are simply absent.
        conn.execute("DROP TABLE goal_citations")
        conn.execute("DROP TABLE goals")
        conn.commit()
        self.assertNotIn("goals", self._tables(conn))
        conn.close()

        again = db.open_store(self.path)
        self.addCleanup(again.close)
        self.assertIn("goals", self._tables(again))
        self.assertIn("goal_citations", self._tables(again))
        self.assertIn("idx_goals_run_id", self._indexes(again))
        self.assertIn("idx_goal_citations_goal_id", self._indexes(again))
        # And the run that was already in the file is still in it.
        self.assertIsNotNone(queries.get_run(again, run_id))

    def test_opening_twice_is_a_no_op(self):
        conn = db.open_store(self.path)
        gid = queries.create_goal(conn, "Prove the public services")
        conn.close()

        again = db.open_store(self.path)
        self.addCleanup(again.close)
        row = queries.get_goal(again, gid)
        self.assertIsNotNone(row)
        self.assertEqual(row["text"], "Prove the public services")


# ── Goals ──


class TestGoalsAreRowsTheOperatorWrites(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.addCleanup(self.conn.close)

    def test_a_new_goal_is_open_and_set_by_the_operator(self):
        gid = queries.create_goal(self.conn, "Prove the public services")
        row = queries.get_goal(self.conn, gid)
        self.assertEqual(row["state"], "open")
        self.assertEqual(row["set_by"], "operator")
        self.assertIsNone(row["run_id"])
        self.assertIsNone(row["decided_at"])
        self.assertEqual(row["citations"], [])

    def test_the_state_list_is_closed(self):
        gid = queries.create_goal(self.conn, "x")
        # The writer refuses it with a reason, the way `set_finding_triage`
        # does -- a bad request that reached the store would surface as a
        # 503 "the store could not be read", which is the wrong answer to
        # the wrong value.
        with self.assertRaises(ValueError) as caught:
            queries.update_goal(self.conn, gid, state="partially")
        for state in queries.GOAL_STATES:
            self.assertIn(state, str(caught.exception))
        self.assertEqual(queries.get_goal(self.conn, gid)["state"], "open")

    def test_the_column_itself_refuses_a_state_outside_the_list(self):
        # And the schema, so another writer cannot put one in either.
        gid = queries.create_goal(self.conn, "x")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE goals SET state = ? WHERE id = ?",
                              ("partially", gid))
        self.conn.rollback()
        self.assertEqual(queries.get_goal(self.conn, gid)["state"], "open")

    def test_a_goal_longer_than_a_sentence_is_clipped_where_it_is_written(self):
        # A goal is a sentence; the store is not where an essay belongs,
        # and the report puts this text in a table cell.
        gid = queries.create_goal(self.conn, "g" * 9000, note="n" * 9000)
        row = queries.get_goal(self.conn, gid)
        self.assertEqual(len(row["text"]), queries.GOAL_TEXT_LIMIT)
        self.assertEqual(len(row["note"]), queries.GOAL_NOTE_LIMIT)
        queries.update_goal(self.conn, gid, text="t" * 9000,
                            note="m" * 9000)
        row = queries.get_goal(self.conn, gid)
        self.assertEqual(len(row["text"]), queries.GOAL_TEXT_LIMIT)
        self.assertEqual(len(row["note"]), queries.GOAL_NOTE_LIMIT)

    def test_the_state_list_is_the_one_the_schema_takes(self):
        gid = queries.create_goal(self.conn, "x")
        for state in queries.GOAL_STATES:
            self.assertTrue(queries.update_goal(self.conn, gid, state=state),
                            "the schema refuses %r, which GOAL_STATES "
                            "offers" % state)

    def test_deciding_a_goal_stamps_it_and_reopening_clears_the_stamp(self):
        gid = queries.create_goal(self.conn, "Reach the domain controller")
        queries.update_goal(self.conn, gid, state="met")
        decided = queries.get_goal(self.conn, gid)
        self.assertEqual(decided["state"], "met")
        self.assertIsNotNone(decided["decided_at"])

        queries.update_goal(self.conn, gid, state="open")
        reopened = queries.get_goal(self.conn, gid)
        self.assertEqual(reopened["state"], "open")
        self.assertIsNone(reopened["decided_at"],
                          "a reopened goal keeps the moment it was decided, "
                          "which is a decision it no longer carries")

    def test_changing_only_the_text_leaves_the_decision_alone(self):
        gid = queries.create_goal(self.conn, "first wording")
        queries.update_goal(self.conn, gid, state="missed")
        stamped = queries.get_goal(self.conn, gid)["decided_at"]
        queries.update_goal(self.conn, gid, text="second wording")
        row = queries.get_goal(self.conn, gid)
        self.assertEqual(row["text"], "second wording")
        self.assertEqual(row["state"], "missed")
        self.assertEqual(row["decided_at"], stamped)

    def test_update_goal_reports_false_for_a_goal_that_is_not_there(self):
        self.assertFalse(queries.update_goal(self.conn, 9999, state="met"))

    def test_update_goal_with_nothing_to_change_reports_the_goal_exists(self):
        gid = queries.create_goal(self.conn, "x")
        self.assertTrue(queries.update_goal(self.conn, gid))
        self.assertFalse(queries.update_goal(self.conn, 9999))

    def test_a_note_is_stored_and_can_be_cleared(self):
        gid = queries.create_goal(self.conn, "x", note="because of the FTP")
        self.assertEqual(queries.get_goal(self.conn, gid)["note"],
                         "because of the FTP")
        queries.update_goal(self.conn, gid, note="")
        self.assertEqual(queries.get_goal(self.conn, gid)["note"], "")

    def test_a_run_goal_and_an_engagement_goal_are_listed_apart(self):
        run_id = _run(self.conn)
        other = _run(self.conn)
        mine = queries.create_goal(self.conn, "this run's", run_id=run_id)
        theirs = queries.create_goal(self.conn, "the other run's",
                                     run_id=other)
        engagement = queries.create_goal(self.conn, "the engagement's")

        def ids(**kw):
            return [g["id"] for g in queries.list_goals(self.conn, **kw)]

        self.assertEqual(ids(run_id=run_id), [mine])
        self.assertEqual(sorted(ids(run_id=run_id, include_engagement=True)),
                         sorted([mine, engagement]))
        self.assertEqual(sorted(ids()), sorted([mine, theirs, engagement]))

    def test_delete_goal_reports_false_for_a_goal_that_is_not_there(self):
        self.assertFalse(queries.delete_goal(self.conn, 9999))

    def test_a_goal_pinned_to_an_unknown_run_is_refused(self):
        # The column carries a foreign key, and a goal pinned to a run
        # that is not there could never be drawn on any canvas.
        with self.assertRaises(sqlite3.IntegrityError):
            queries.create_goal(self.conn, "x", run_id=9999)


# ── Citations ──


class TestCitationsPointAtRowsThatExist(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.addCleanup(self.conn.close)
        self.run_id = _run(self.conn)
        self.rows = _cited_rows(self.conn, self.run_id)
        self.gid = queries.create_goal(self.conn, "Prove the FTP service")

    def test_all_four_kinds_resolve_to_their_row(self):
        for kind in queries.CITATION_KINDS:
            queries.add_citation(self.conn, self.gid, kind, self.rows[kind])
        found = {c["kind"]: c for c in
                 queries.get_goal(self.conn, self.gid)["citations"]}
        self.assertEqual(set(found), set(queries.CITATION_KINDS))
        for kind, citation in found.items():
            with self.subTest(kind=kind):
                self.assertTrue(citation["present"])
                self.assertEqual(citation["run_id"], self.run_id)
                self.assertTrue(citation["label"])
                self.assertLessEqual(len(citation["label"]),
                                     queries.CITATION_LABEL_LIMIT)

    def test_each_label_names_the_row_it_points_at(self):
        for kind in queries.CITATION_KINDS:
            queries.add_citation(self.conn, self.gid, kind, self.rows[kind])
        labels = {c["kind"]: c["label"] for c in
                  queries.get_goal(self.conn, self.gid)["citations"]}
        self.assertEqual(labels["finding"], "service \u00b7 10.0.1.5")
        self.assertEqual(labels["task"],
                         "#%d version to vulnerability" % self.rows["task"])
        self.assertEqual(labels["approval"], "exploit_known_poc")
        self.assertEqual(labels["score_event"], "portscan (-20)")

    def test_the_kind_list_is_closed(self):
        with self.assertRaises(sqlite3.IntegrityError):
            queries.add_citation(self.conn, self.gid, "memory", 1)
        self.assertEqual(queries.get_goal(self.conn, self.gid)["citations"],
                         [])

    def test_a_citation_of_a_goal_that_is_not_there_is_refused(self):
        with self.assertRaises(sqlite3.IntegrityError):
            queries.add_citation(self.conn, 9999, "finding",
                                 self.rows["finding"])

    def test_citation_row_is_none_for_a_row_that_is_not_in_the_store(self):
        self.assertIsNone(queries.citation_row(self.conn, "finding", 9999))

    def test_a_citation_whose_row_is_gone_is_reported_as_absent(self):
        queries.add_citation(self.conn, self.gid, "finding",
                             self.rows["finding"])
        self.conn.execute("DELETE FROM findings WHERE id = ?",
                          (self.rows["finding"],))
        self.conn.commit()
        c = queries.get_goal(self.conn, self.gid)["citations"][0]
        self.assertFalse(c["present"])
        self.assertIsNone(c["label"])
        self.assertIsNone(c["run_id"])
        self.assertEqual(c["kind"], "finding")   # still says what it was
        self.assertEqual(c["ref_id"], self.rows["finding"])

    def test_a_citation_whose_run_is_gone_is_reported_as_absent(self):
        # Review Focus 2. The cited finding is still there; the run under
        # it is not, which is a state the foreign keys do not reach
        # because the citation itself carries none.
        queries.add_citation(self.conn, self.gid, "finding",
                             self.rows["finding"])
        self.conn.execute("PRAGMA foreign_keys=OFF")
        self.conn.execute("DELETE FROM runs WHERE id = ?", (self.run_id,))
        self.conn.commit()
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.assertIsNotNone(queries.get_finding(self.conn,
                                                 self.rows["finding"]))
        c = queries.get_goal(self.conn, self.gid)["citations"][0]
        self.assertFalse(c["present"],
                         "a row whose run is gone cannot be placed on any "
                         "canvas and must not be counted as present")
        self.assertIsNone(c["label"])

    def test_deleting_a_goal_takes_its_citations_with_it(self):
        queries.add_citation(self.conn, self.gid, "finding",
                             self.rows["finding"])
        self.assertTrue(queries.delete_goal(self.conn, self.gid))
        self.assertIsNone(queries.get_goal(self.conn, self.gid))
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM goal_citations WHERE goal_id = ?",
            (self.gid,)).fetchone()[0], 0)

    def test_remove_citation_refuses_a_citation_of_another_goal(self):
        cid = queries.add_citation(self.conn, self.gid, "finding",
                                   self.rows["finding"])
        other = queries.create_goal(self.conn, "someone else's goal")
        self.assertFalse(queries.remove_citation(self.conn, other, cid))
        self.assertEqual(
            [c["id"] for c in
             queries.get_goal(self.conn, self.gid)["citations"]], [cid])
        self.assertTrue(queries.remove_citation(self.conn, self.gid, cid))
        self.assertEqual(queries.get_goal(self.conn, self.gid)["citations"],
                         [])

    def test_a_goal_met_with_nothing_cited_is_stored_as_exactly_that(self):
        queries.update_goal(self.conn, self.gid, state="met")
        row = queries.get_goal(self.conn, self.gid)
        self.assertEqual(row["state"], "met")
        self.assertEqual(row["citations"], [])

    def test_list_goals_resolves_citations_too(self):
        queries.add_citation(self.conn, self.gid, "task", self.rows["task"])
        listed = queries.list_goals(self.conn)
        self.assertEqual(len(listed), 1)
        self.assertEqual([c["kind"] for c in listed[0]["citations"]], ["task"])


# ── The read model ──


class TestTheGoalsReadModel(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.addCleanup(self.conn.close)
        self.run_id = _run(self.conn)
        self.rows = _cited_rows(self.conn, self.run_id)

    def test_scope_says_run_or_engagement(self):
        queries.create_goal(self.conn, "this run's", run_id=self.run_id)
        queries.create_goal(self.conn, "the engagement's")
        answer = views.goals(self.conn, run_id=self.run_id,
                             include_engagement=True)
        self.assertEqual([g["scope"] for g in answer["goals"]],
                         ["run", "engagement"])

    def test_counts_cover_every_state_including_the_empty_ones(self):
        gid = queries.create_goal(self.conn, "x", run_id=self.run_id)
        queries.update_goal(self.conn, gid, state="met")
        answer = views.goals(self.conn)
        self.assertEqual(set(answer["counts"]), set(queries.GOAL_STATES))
        self.assertEqual(answer["counts"]["met"], 1)
        self.assertEqual(answer["counts"]["open"], 0)

    def test_the_answer_carries_both_closed_lists(self):
        answer = views.goals(self.conn)
        self.assertEqual(answer["states"], list(queries.GOAL_STATES))
        self.assertEqual(answer["citation_kinds"],
                         list(queries.CITATION_KINDS))

    def test_a_citation_whose_row_is_gone_is_reported_as_a_gap(self):
        gid = queries.create_goal(self.conn, "x")
        queries.add_citation(self.conn, gid, "finding", self.rows["finding"])
        self.assertEqual(views.goals(self.conn)["gaps"], [],
                         "a goal whose citations all resolve reports no gap")
        self.conn.execute("DELETE FROM findings WHERE id = ?",
                          (self.rows["finding"],))
        self.conn.commit()
        self.assertEqual([g["id"] for g in views.goals(self.conn)["gaps"]],
                         ["citation-row"])

    def test_an_empty_store_answers_with_no_goals_and_every_count(self):
        answer = views.goals(self.conn)
        self.assertEqual(answer["goals"], [])
        self.assertEqual(sum(answer["counts"].values()), 0)


# ── The six routes ──


class _GoalCase(_svc._ServiceCase):
    """The loopback service over a store with two campaigns' rows in it."""

    async def get_application(self):
        self.rig = _svc._rig()
        self.conn = self.rig.conn
        self.run_id = _run(self.conn)
        self.other_run = _run(self.conn)
        self.rows = _cited_rows(self.conn, self.run_id)
        self.other_rows = _cited_rows(self.conn, self.other_run)
        return self.rig.app

    async def new_goal(self, **body):
        form = {"text": "Prove the public services"}
        form.update(body)
        resp = await self.post("/goals", form)
        self.assertEqual(resp.status, 200, await resp.text())
        return (await resp.json())["id"]


class TestTheGoalRoutes(_GoalCase):
    async def test_posting_a_goal_returns_it_open(self):
        resp = await self.post("/goals", {"text": "Prove the services"})
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertEqual(body["state"], "open")
        self.assertEqual(body["set_by"], "operator")
        self.assertEqual(body["citations"], [])

    async def test_a_goal_with_no_text_is_refused(self):
        for body in ({}, {"text": ""}, {"text": "   "}, {"text": 7}):
            with self.subTest(body=body):
                resp = await self.post("/goals", body)
                self.assertEqual(resp.status, 400)
                self.assertIn("text", (await resp.json())["error"])

    async def test_a_goal_pinned_to_an_unknown_run_is_a_404(self):
        resp = await self.post("/goals", {"text": "x", "run_id": 9999})
        self.assertEqual(resp.status, 404)

    async def test_a_run_id_that_is_not_a_whole_number_is_refused(self):
        # `isinstance(True, int)` is True in Python, so a boolean used to
        # pass this guard, bind as 1 and silently pin an engagement goal
        # -- the kind that outlives a campaign -- to run 1, reported as
        # scope "run". `cite_goal` and `uncite_goal` already carried the
        # bool guard; this one was the odd one out.
        for value in (True, False, 1.5, "1", [1]):
            with self.subTest(run_id=value):
                resp = await self.post("/goals", {"text": "t",
                                                  "run_id": value})
                self.assertEqual(resp.status, 400, await resp.text())
                self.assertIn("run_id", (await resp.json())["error"])
        self.assertEqual(queries.list_goals(self.conn), [])

    async def test_a_citation_reference_that_is_a_boolean_is_refused(self):
        gid = await self.new_goal()
        for field, path in (("ref_id", "/goals/%d/cite" % gid),
                            ("citation_id", "/goals/%d/uncite" % gid)):
            body = {"kind": "finding", field: True}
            with self.subTest(field=field):
                resp = await self.post(path, body)
                self.assertEqual(resp.status, 400, await resp.text())

    async def test_the_list_answers_for_one_run_and_for_the_store(self):
        mine = await self.new_goal(text="this run's", run_id=self.run_id)
        theirs = await self.new_goal(text="the other run's",
                                     run_id=self.other_run)
        engagement = await self.new_goal(text="the engagement's")

        whole = await (await self.get("/goals")).json()
        self.assertEqual(sorted(g["id"] for g in whole["goals"]),
                         sorted([mine, theirs, engagement]))
        one = await (await self.get("/goals?run_id=%d" % self.run_id)).json()
        self.assertEqual(sorted(g["id"] for g in one["goals"]),
                         sorted([mine, engagement]))
        self.assertEqual({g["id"]: g["scope"] for g in one["goals"]},
                         {mine: "run", engagement: "engagement"})

    async def test_a_run_id_that_is_not_a_number_is_refused(self):
        resp = await self.get("/goals?run_id=all")
        self.assertEqual(resp.status, 400)
        self.assertIn("run_id", (await resp.json())["error"])

    async def test_a_state_outside_the_closed_list_is_refused_and_the_list_named(self):
        gid = await self.new_goal()
        resp = await self.post("/goals/%d" % gid, {"state": "partially"})
        self.assertEqual(resp.status, 400)
        body = await resp.json()
        for state in queries.GOAL_STATES:
            self.assertIn(state, body["error"])
        self.assertEqual(queries.get_goal(self.conn, gid)["state"], "open")

    async def test_a_body_with_no_recognised_field_is_refused(self):
        # Review Focus 5. A 200 that changed nothing is the failure this
        # guards: the operator reads it as a saved verdict.
        gid = await self.new_goal()
        resp = await self.post("/goals/%d" % gid, {"stat": "met"})
        self.assertEqual(resp.status, 400)
        for field in service.GOAL_FIELDS:
            self.assertIn(field, (await resp.json())["error"])
        self.assertEqual(queries.get_goal(self.conn, gid)["state"], "open")

    async def test_an_empty_body_is_refused_too(self):
        gid = await self.new_goal()
        resp = await self.post("/goals/%d" % gid, {})
        self.assertEqual(resp.status, 400)

    async def test_a_partial_change_touches_only_what_it_names(self):
        gid = await self.new_goal(note="because of the FTP")
        resp = await self.post("/goals/%d" % gid, {"state": "met"})
        self.assertEqual(resp.status, 200)
        body = await resp.json()
        self.assertEqual(body["state"], "met")
        self.assertEqual(body["note"], "because of the FTP")
        self.assertIsNotNone(body["decided_at"])

    async def test_an_unknown_goal_is_a_404(self):
        for path, payload in (("/goals/9999", {"state": "met"}),
                              ("/goals/9999/delete", None),
                              ("/goals/9999/cite",
                               {"kind": "finding",
                                "ref_id": self.rows["finding"]}),
                              ("/goals/9999/uncite", {"citation_id": 1})):
            with self.subTest(path=path):
                resp = await self.post(path, payload)
                self.assertEqual(resp.status, 404, await resp.text())

    async def test_delete_removes_the_goal_and_says_so(self):
        gid = await self.new_goal()
        resp = await self.post("/goals/%d/delete" % gid)
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(), {"id": gid, "deleted": True})
        self.assertIsNone(queries.get_goal(self.conn, gid))

    async def test_citing_a_row_that_is_not_in_the_store_is_a_404(self):
        gid = await self.new_goal()
        resp = await self.post("/goals/%d/cite" % gid,
                               {"kind": "finding", "ref_id": 9999})
        self.assertEqual(resp.status, 404)
        self.assertIn("finding", (await resp.json())["error"])

    async def test_a_citation_kind_outside_the_closed_list_is_refused(self):
        gid = await self.new_goal()
        resp = await self.post("/goals/%d/cite" % gid,
                               {"kind": "memory", "ref_id": 1})
        self.assertEqual(resp.status, 400)
        for kind in queries.CITATION_KINDS:
            self.assertIn(kind, (await resp.json())["error"])

    async def test_citing_all_four_kinds_resolves_each(self):
        gid = await self.new_goal(run_id=self.run_id)
        for kind in queries.CITATION_KINDS:
            resp = await self.post("/goals/%d/cite" % gid,
                                   {"kind": kind, "ref_id": self.rows[kind]})
            self.assertEqual(resp.status, 200, await resp.text())
        body = await resp.json()
        self.assertEqual(len(body["citations"]), len(queries.CITATION_KINDS))
        for citation in body["citations"]:
            self.assertTrue(citation["present"])

    async def test_citing_across_runs_is_refused_for_a_pinned_goal(self):
        pinned = await self.new_goal(run_id=self.run_id)
        resp = await self.post("/goals/%d/cite" % pinned,
                               {"kind": "finding",
                                "ref_id": self.other_rows["finding"]})
        self.assertEqual(resp.status, 400)
        error = (await resp.json())["error"]
        self.assertIn(str(self.run_id), error)
        self.assertIn(str(self.other_run), error)

        # A goal that belongs to the engagement may cite any run: its
        # citations are what make it a cross-campaign goal at all.
        free = await self.new_goal()
        resp = await self.post("/goals/%d/cite" % free,
                               {"kind": "finding",
                                "ref_id": self.other_rows["finding"]})
        self.assertEqual(resp.status, 200, await resp.text())

    async def test_uncite_removes_only_that_citation(self):
        gid = await self.new_goal()
        first = (await (await self.post(
            "/goals/%d/cite" % gid,
            {"kind": "finding", "ref_id": self.rows["finding"]})).json()
        )["citations"][0]["id"]
        body = await (await self.post(
            "/goals/%d/cite" % gid,
            {"kind": "task", "ref_id": self.rows["task"]})).json()
        self.assertEqual(len(body["citations"]), 2)

        resp = await self.post("/goals/%d/uncite" % gid,
                               {"citation_id": first})
        self.assertEqual(resp.status, 200)
        self.assertEqual([c["kind"] for c in (await resp.json())["citations"]],
                         ["task"])

    async def test_unciting_a_citation_of_another_goal_is_a_404(self):
        mine = await self.new_goal()
        theirs = await self.new_goal(text="someone else's")
        cid = (await (await self.post(
            "/goals/%d/cite" % mine,
            {"kind": "finding", "ref_id": self.rows["finding"]})).json()
        )["citations"][0]["id"]
        resp = await self.post("/goals/%d/uncite" % theirs,
                               {"citation_id": cid})
        self.assertEqual(resp.status, 404)
        self.assertEqual(
            len(queries.get_goal(self.conn, mine)["citations"]), 1)

    async def test_a_body_that_is_not_an_object_is_refused(self):
        for path in ("/goals", "/goals/1", "/goals/1/cite",
                     "/goals/1/uncite"):
            with self.subTest(path=path):
                resp = await self.client.post(
                    path, data=b"[]", headers=dict(_svc._H, **{
                        "Content-Type": "application/json"}))
                self.assertEqual(resp.status, 400)

    async def test_no_answer_carries_a_secret(self):
        gid = await self.new_goal(run_id=self.run_id)
        await self.post("/goals/%d/cite" % gid,
                        {"kind": "finding", "ref_id": self.rows["finding"]})
        responses = [await self.get("/goals"),
                     await self.get("/goals?run_id=%d" % self.run_id),
                     await self.post("/goals", {"text": "another"}),
                     await self.post("/goals/%d" % gid, {"state": "met"}),
                     await self.post("/goals/%d/cite" % gid,
                                     {"kind": "task",
                                      "ref_id": self.rows["task"]}),
                     await self.post("/goals/%d/uncite" % gid,
                                     {"citation_id": 1}),
                     await self.post("/goals/%d/delete" % gid)]
        for resp in responses:
            text = await resp.text()
            self.assertTrue(text)
            for secret in _svc._SECRETS:
                self.assertNotIn(secret, text, "a goal route leaked a secret")

    async def test_a_store_that_cannot_be_read_is_a_503_with_a_reason(self):
        self.conn.execute("DROP TABLE goals")
        self.conn.commit()
        resp = await self.get("/goals")
        self.assertEqual(resp.status, 503)
        text = await resp.text()
        self.assertNotIn("Traceback", text)
        self.assertNotIn("SELECT", text)
        self.assertIn("/status", (await resp.json())["error"])


if __name__ == "__main__":
    unittest.main()
