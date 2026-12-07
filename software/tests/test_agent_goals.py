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

from software.agent.store import db, queries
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
        with self.assertRaises(sqlite3.IntegrityError):
            queries.update_goal(self.conn, gid, state="partially")
        self.assertEqual(queries.get_goal(self.conn, gid)["state"], "open")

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


if __name__ == "__main__":
    unittest.main()
