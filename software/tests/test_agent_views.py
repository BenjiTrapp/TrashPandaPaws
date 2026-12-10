#!/usr/bin/env python3
"""The three campaign views: the store queries, the read models, the endpoints.

What these hold, and why each one is here rather than left to a reading of
the source:

  * **An attribution is shown where the store proves it.** A task belongs
    to a phase because `tasks.phase` says so; a model call belongs to a
    task because `llm_interactions.caller_context` is
    `"executor:<that task's name>"`; a knock belongs to a phase because
    its stored classification carries one. Each of those is asserted
    against rows written the way the agent writes them.

  * **An attribution the store cannot carry is NAMED, not invented.**
    `findings` has no task and no phase column, `score_events` has only
    `run_id`, and `tasks.beacon_agent_id` is in the schema with nothing
    writing it. The views must place none of those by timestamp, and must
    return a sentence naming the missing column instead. Both halves are
    asserted: the gap is in the answer, and nothing is placed.

  * **The triage columns are add-only.** A store written before they
    existed has to open, gain them in place and keep every row --
    otherwise an agent cannot start, with the operator's whole history
    inside the file it cannot open. The same property
    `test_agent_evidence.py` holds for `evidence` and `proof_basis`, in
    the same shape.

  * **A finished run answers.** That is the whole reason these endpoints
    exist: every other `/campaign/<id>` route resolves through the
    manager, which knows live campaigns only.

  * **No answer carries a secret.** Checked by putting distinctive values
    in the configuration and grepping every response body.

  * **Prompt and response text are shown only where the row has them**,
    and the reason is different for a call that was never logged and one
    that failed before answering.
"""

import json
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent.parent))

from aiohttp.test_utils import AioHTTPTestCase

from software.agent import config, orchestrator, service, views
from software.agent.store import db, queries
from software.tests import test_agent_service as _svc

AGENT_JS = (pathlib.Path(__file__).resolve().parents[1]
            / "c2" / "static" / "agent.js").read_text()
AGENT_CSS = (pathlib.Path(__file__).resolve().parents[1]
             / "c2" / "static" / "agent.css").read_text()


# ── A campaign's rows, written the way the agent writes them ──


def _config_record(**campaign):
    """What `orchestrator._config_record` puts in `runs.config_json`."""
    settings = {"mode": "supervised", "phases": [1, 2, 3, 4, 5],
                "max_tokens_total": 500000, "risk_profile": "normal",
                "opsec_profile": "normal"}
    settings.update(campaign)
    return json.dumps({
        "beacons": ["raccoon-bandit"], "restore_interval": 300,
        "campaign": settings,
        "agent": {"provider": "local", "model": "scripted",
                  "capability_tier": "full"}})


def _classification(phase=5, **over):
    row = {"tier": 2, "action_key": "exploit_known_poc",
           "action_class": "exploitation", "points": 200, "p_success": 0.6,
           "p_detect": 0.3, "phase": phase,
           "reason": "exploitation against a confirmed service version"}
    row.update(over)
    return json.dumps(row)


def _ev(**over):
    row = {"ev": 110.1, "ev_prior": 110.1, "threshold": 0.0,
           "risk_coefficient": 33.0, "points": 200,
           "p_success_effective": 0.6, "p_detect_effective": 0.3,
           "p_detect_substituted": False, "detections": 0,
           "override_decisive": False}
    row.update(over)
    return json.dumps(row)


def _llm(conn, run_id, caller, **over):
    fields = {"provider": "local", "model": "scripted",
              "caller_context": caller, "input_tokens": 1800,
              "output_tokens": 220, "latency_ms": 7, "status": "success"}
    fields.update(over)
    return queries.log_llm_interaction(conn, run_id=run_id, **fields)


def _campaign(conn, **campaign):
    """One run with the shape a scripted-model campaign actually produces.

    Measured against a real run on 2026-12-07: three agent tasks in phases
    2, 4 and 5; one finding from the orchestrator's `remember_finding` and
    two from an executor's `log_discovery`; one tier-2 knock; eighteen
    model calls split between the planning loop and the three executors.

    One task names a goal in `tasks.goal_id`, which is what a run with
    goals in scope produces: the orchestrator writes it when it
    dispatches. The other two name none, which is the ordinary case.
    """
    run_id = queries.create_run(conn, "campaign", None, "supervised",
                                _config_record(**campaign))
    queries.set_run_phase(conn, run_id, 5)
    goal = queries.create_goal(conn, "Prove the public FTP service",
                               run_id=run_id)
    tasks = []
    for name, phase, status, result, for_goal in (
            ("host and neighbours", 2, "completed", "Darwin on arm64.", None),
            ("version to vulnerability", 4, "completed", "CVE-2011-2523.",
             goal),
            ("proposed exploitation", 5, "running", None, None)):
        task_id = queries.create_task(conn, run_id, name, "do it", "agent",
                                      phase, goal_id=for_goal)
        queries.update_task(conn, task_id, status, result)
        tasks.append(task_id)
    findings = [
        queries.log_finding(
            conn, run_id, "127.0.0.1", "host",
            "Darwin on arm64, unprivileged", "executor",
            evidence="uid=501(derbenji) gid=20(staff)",
            proof_basis="executed-live"),
        queries.log_finding(
            conn, run_id, "127.0.0.1", "service", "vsftpd 2.3.4 on 2121",
            "orchestrator", evidence="2121/tcp open  ftp  vsftpd 2.3.4",
            proof_basis="executed-live"),
        queries.log_finding(
            conn, run_id, "10.0.1.5", "vuln", "CVE-2011-2523, CVSS 9.8",
            "executor", evidence=None, proof_basis="inferred"),
    ]
    approval = queries.create_approval(conn, run_id, "exploit_known_poc",
                                       _classification(), _ev())
    for _ in range(7):
        _llm(conn, run_id, "orchestrator")
    for task_name, count in (("host and neighbours", 6),
                             ("version to vulnerability", 4),
                             ("proposed exploitation", 1)):
        for _ in range(count):
            _llm(conn, run_id, "executor:" + task_name)
    return {"run_id": run_id, "tasks": tasks, "findings": findings,
            "approval": approval, "goal": goal}


def _conn():
    return db.open_store(":memory:")


# ── The migration ──


_OLD_SCHEMA = """
    CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT,
        trigger_type TEXT, trigger_data TEXT, mode TEXT,
        status TEXT DEFAULT 'running', phase INTEGER DEFAULT 1,
        config_json TEXT, started_at TEXT, completed_at TEXT);
    CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER NOT NULL, host TEXT NOT NULL,
        finding_type TEXT NOT NULL, data TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT '', evidence TEXT,
        proof_basis TEXT, timestamp TEXT NOT NULL);
    INSERT INTO runs (trigger_type, mode, config_json, started_at)
        VALUES ('old', 'auto', '{}', '2026-01-01T00:00:00Z');
    INSERT INTO findings (run_id, host, finding_type, data, source,
        evidence, proof_basis, timestamp) VALUES
        (1, '10.0.1.5', 'service', 'an older finding', 'executor',
         'the output that proved it', 'executed-live',
         '2026-01-01T00:00:00Z');
"""


class TestTheTriageColumnsAreAddOnly(unittest.TestCase):
    """A store written before the triage existed still opens.

    `schema.sql` is `CREATE TABLE IF NOT EXISTS`, so a store created
    before a column existed keeps its old table and every insert fails on
    the new name -- and an agent that cannot open its store cannot start,
    with the operator's whole history inside it. The same property
    `test_agent_evidence` holds for evidence and proof_basis, which is
    why this reads the same.
    """

    def _old_store(self):
        path = pathlib.Path(tempfile.mkdtemp()) / "old.db"
        old = sqlite3.connect(str(path))
        old.executescript(_OLD_SCHEMA)
        old.commit()
        old.close()
        return path

    def test_a_fresh_store_has_both_columns(self):
        columns = {r[1] for r in _conn().execute("PRAGMA table_info(findings)")}
        self.assertIn("triage_status", columns)
        self.assertIn("triage_note", columns)

    def test_an_old_store_gains_them_in_place(self):
        conn = db.open_store(str(self._old_store()))
        columns = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        self.assertIn("triage_status", columns)
        self.assertIn("triage_note", columns)

    def test_the_rows_that_were_already_there_survive(self):
        conn = db.open_store(str(self._old_store()))
        row = list(conn.execute("SELECT * FROM findings"))[0]
        self.assertEqual(row["data"], "an older finding")
        self.assertEqual(row["evidence"], "the output that proved it")
        # Never triaged, which is not the same as triaged and concluded
        # nothing -- so it has to come back as NULL, not as a default.
        self.assertIsNone(row["triage_status"])
        self.assertIsNone(row["triage_note"])

    def test_opening_twice_is_not_an_error(self):
        path = pathlib.Path(tempfile.mkdtemp()) / "fresh.db"
        db.open_store(str(path)).close()
        conn = db.open_store(str(path))
        columns = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        self.assertIn("triage_status", columns)

    def test_the_migration_table_names_them(self):
        # The list in db.py is the contract; schema.sql alone would leave
        # an existing store behind.
        pairs = [(table, column) for table, column, _kind in db._ADDED_COLUMNS]
        self.assertIn(("findings", "triage_status"), pairs)
        self.assertIn(("findings", "triage_note"), pairs)

    def test_nothing_in_the_migration_table_drops_or_retypes(self):
        for _table, _column, kind in db._ADDED_COLUMNS:
            # SQLite can only add; a NOT NULL without a default would be
            # refused on a table that already has rows.
            self.assertNotIn("NOT NULL", kind.upper())


# ── The triage write ──


class TestTheOperatorsTriage(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.rows = _campaign(self.conn)
        self.finding = self.rows["findings"][0]

    def test_a_status_and_a_note_are_stored(self):
        self.assertTrue(queries.set_finding_triage(
            self.conn, self.finding, "confirmed", "reproduced in the lab"))
        row = queries.get_finding(self.conn, self.finding)
        self.assertEqual(row["triage_status"], "confirmed")
        self.assertEqual(row["triage_note"], "reproduced in the lab")

    def test_clearing_takes_the_note_with_it(self):
        queries.set_finding_triage(self.conn, self.finding, "confirmed",
                                   "reproduced in the lab")
        queries.set_finding_triage(self.conn, self.finding, None, "ignored")
        row = queries.get_finding(self.conn, self.finding)
        self.assertIsNone(row["triage_status"])
        self.assertIsNone(row["triage_note"],
                          "a cleared triage left its note behind, so the "
                          "finding reads as judged by a verdict that is gone")

    def test_a_status_outside_the_list_is_refused(self):
        with self.assertRaises(ValueError):
            queries.set_finding_triage(self.conn, self.finding, "probably", "")

    def test_an_unknown_finding_is_reported_not_invented(self):
        self.assertFalse(queries.set_finding_triage(
            self.conn, 9999, "confirmed", ""))

    def test_a_long_note_is_capped(self):
        queries.set_finding_triage(self.conn, self.finding, "confirmed",
                                   "x" * 5000)
        row = queries.get_finding(self.conn, self.finding)
        self.assertEqual(len(row["triage_note"]), queries.TRIAGE_NOTE_LIMIT)

    def test_the_vocabulary_is_closed_and_small(self):
        # Closed for the reason PROOF_BASES is: the column exists to make
        # triage comparable, and free text is not comparable.
        self.assertEqual(len(set(queries.TRIAGE_STATUSES)),
                         len(queries.TRIAGE_STATUSES))
        self.assertIn("false-positive", queries.TRIAGE_STATUSES)
        self.assertIn("confirmed", queries.TRIAGE_STATUSES)


# ── The row readers ──


class TestTheRowReaders(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.rows = _campaign(self.conn)
        self.rid = self.rows["run_id"]

    def test_tasks_come_back_with_lane_phase_status_and_result(self):
        tasks = queries.get_tasks(self.conn, self.rid)
        self.assertEqual([t["phase"] for t in tasks], [2, 4, 5])
        self.assertEqual([t["lane"] for t in tasks], ["agent"] * 3)
        self.assertEqual(tasks[0]["status"], "completed")
        self.assertEqual(tasks[2]["status"], "running")
        self.assertIsNone(tasks[2]["result"])

    def test_the_beacon_columns_are_read_and_are_empty(self):
        # Both exist in the schema and nothing in software/ writes them.
        # Read anyway, so the view can say "not recorded" from the row
        # rather than from an assumption about the agent.
        for task in queries.get_tasks(self.conn, self.rid):
            self.assertIsNone(task["beacon_agent_id"])
            self.assertIsNone(task["c2_task_id"])

    def test_findings_of_one_run_and_of_the_whole_store(self):
        other = _campaign(self.conn)
        mine = queries.get_findings(self.conn, run_id=self.rid)
        self.assertEqual(len(mine), 3)
        self.assertEqual({f["run_id"] for f in mine}, {self.rid})
        every = queries.get_findings(self.conn)
        self.assertEqual(len(every), 6)
        self.assertEqual(queries.count_findings(self.conn), 6)
        self.assertEqual(
            queries.count_findings(self.conn, run_id=other["run_id"]), 3)

    def test_a_limit_is_applied_and_the_count_still_tells_the_truth(self):
        rows = queries.get_findings(self.conn, limit=2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(queries.count_findings(self.conn), 3)

    def test_detections_can_be_asked_for_on_their_own(self):
        queries.log_score(self.conn, self.rid, "service_discovered", 10,
                          "low", False)
        queries.log_score(self.conn, self.rid, "detection:nmap", -100,
                          "high", True)
        every = queries.get_score_events(self.conn, self.rid)
        detected = queries.get_score_events(self.conn, self.rid,
                                            detected_only=True)
        self.assertEqual(len(every), 2)
        self.assertEqual(len(detected), 1)
        self.assertIs(detected[0]["detected"], True)

    def test_the_interaction_list_carries_flags_and_not_the_text(self):
        rows = queries.get_llm_interactions(self.conn, self.rid)
        self.assertEqual(len(rows), 18)
        for row in rows:
            self.assertNotIn("prompt_text", row,
                             "the polled list carries the prompt text; a "
                             "campaign's prompts run to megabytes")
            self.assertNotIn("response_text", row)
            self.assertIn("has_prompt", row)
            self.assertIn("has_response", row)

    def test_a_logged_prompt_shows_up_as_a_flag(self):
        _llm(self.conn, self.rid, "orchestrator",
             prompt_text="what the model was told",
             response_text="what it answered")
        last = queries.get_llm_interactions(self.conn, self.rid)[-1]
        self.assertTrue(last["has_prompt"])
        self.assertTrue(last["has_response"])

    def test_one_calls_text_is_fetched_on_its_own_and_is_run_scoped(self):
        call = _llm(self.conn, self.rid, "orchestrator",
                    prompt_text="the prompt", response_text="the answer")
        row = queries.get_llm_text(self.conn, call, run_id=self.rid)
        self.assertEqual(row["prompt_text"], "the prompt")
        # The id alone would let a request for one run read another run's
        # row, which is a read across engagements in a store that holds
        # several.
        self.assertIsNone(queries.get_llm_text(self.conn, call,
                                               run_id=self.rid + 500))

    def test_the_run_index_is_newest_first(self):
        second = _campaign(self.conn)
        ids = [r["id"] for r in queries.list_runs(self.conn)]
        self.assertEqual(ids[0], second["run_id"])


# ── The path ──


class TestThePath(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.rows = _campaign(self.conn)
        self.rid = self.rows["run_id"]
        self.path = views.path(self.conn, self.rid)

    def test_an_unknown_run_is_none_rather_than_an_empty_shape(self):
        # An empty path would be filed as evidence that a campaign did
        # nothing, for a campaign that never ran.
        self.assertIsNone(views.path(self.conn, 9999))

    def test_the_phases_are_the_ones_the_tasks_name(self):
        self.assertEqual([p["phase"] for p in self.path["phases"]], [2, 4, 5])
        for phase in self.path["phases"]:
            self.assertEqual(phase["basis"], "tasks.phase")

    def test_each_task_sits_in_its_own_phase(self):
        by_phase = {p["phase"]: [t["name"] for t in p["tasks"]]
                    for p in self.path["phases"]}
        self.assertEqual(by_phase[2], ["host and neighbours"])
        self.assertEqual(by_phase[4], ["version to vulnerability"])
        self.assertEqual(by_phase[5], ["proposed exploitation"])

    def test_a_tasks_model_calls_come_from_its_caller_context(self):
        calls = {t["name"]: t["llm"]["calls"]
                 for p in self.path["phases"] for t in p["tasks"]}
        self.assertEqual(calls, {"host and neighbours": 6,
                                 "version to vulnerability": 4,
                                 "proposed exploitation": 1})

    def test_the_attribution_names_the_column_it_rests_on(self):
        task = self.path["phases"][0]["tasks"][0]
        self.assertIn("caller_context", task["llm_basis"])
        self.assertIn("executor:host and neighbours", task["llm_basis"])

    def test_the_planning_loops_calls_are_on_the_run(self):
        unplaced = self.path["unplaced"]
        self.assertEqual(unplaced["orchestrator_llm"]["calls"], 7)
        self.assertIn("orchestrator", unplaced["orchestrator_llm_basis"])

    def test_a_tasks_beacon_is_reported_missing_and_not_guessed(self):
        for phase in self.path["phases"]:
            for task in phase["tasks"]:
                self.assertIsNone(task["beacon"])
                self.assertEqual(task["beacon_gap"], "task-beacon")
        self.assertIn("task-beacon", [g["id"] for g in self.path["gaps"]])
        sentence = [g["text"] for g in self.path["gaps"]
                    if g["id"] == "task-beacon"][0]
        self.assertIn("beacon_agent_id", sentence)

    def test_a_knock_hangs_on_the_phase_its_classification_carries(self):
        knocks = {p["phase"]: p["knocks"] for p in self.path["phases"]}
        self.assertEqual(len(knocks[5]), 1)
        knock = knocks[5][0]
        self.assertEqual(knock["action"], "exploit_known_poc")
        self.assertEqual(knock["phase_basis"],
                         "approvals.classification_json.phase")
        self.assertEqual(knock["ev"]["ev"], 110.1)
        self.assertEqual(self.path["unplaced"]["knocks"], [])

    def test_a_knock_without_a_phase_goes_to_the_run_with_the_reason(self):
        # Tier-1 and free actions are classified with phase 0.
        queries.create_approval(self.conn, self.rid, "beacon_control",
                                _classification(phase=0, tier=1),
                                json.dumps({"refused_outright": True,
                                            "reason": "irreversible"}))
        path = views.path(self.conn, self.rid)
        orphans = path["unplaced"]["knocks"]
        self.assertEqual([k["action"] for k in orphans], ["beacon_control"])
        self.assertIsNone(orphans[0]["phase_basis"])
        self.assertTrue(orphans[0]["refused_outright"])
        self.assertIn("knock-phase", [g["id"] for g in path["gaps"]])

    def test_a_finding_is_never_placed_under_a_task(self):
        drawn = json.dumps(self.path["phases"])
        self.assertNotIn("\"findings\"", drawn,
                         "a phase or a task carries findings, so something "
                         "placed them without a column saying so")

    def test_the_planning_loops_findings_are_told_from_a_tasks(self):
        unplaced = self.path["unplaced"]
        self.assertEqual([f["finding_type"]
                          for f in unplaced["planning_findings"]], ["service"])
        self.assertEqual(sorted(f["finding_type"]
                                for f in unplaced["task_findings"]),
                         ["host", "vuln"])
        self.assertEqual(unplaced["unknown_source_findings"], [])

    def test_a_source_neither_tool_writes_is_its_own_bucket(self):
        queries.log_finding(self.conn, self.rid, "10.0.1.9", "note",
                            "added by hand during triage", "operator")
        path = views.path(self.conn, self.rid)
        odd = path["unplaced"]["unknown_source_findings"]
        self.assertEqual([f["source"] for f in odd], ["operator"])
        self.assertEqual(odd[0]["origin"], "unknown")

    def test_a_detection_is_on_the_run_with_its_column_named(self):
        queries.log_score(self.conn, self.rid, "detection:nmap", -100,
                          "high", True)
        path = views.path(self.conn, self.rid)
        detections = path["unplaced"]["detections"]
        self.assertEqual([d["action"] for d in detections],
                         ["detection:nmap"])
        self.assertEqual(detections[0]["gap"], "detection-task")
        sentence = [g["text"] for g in path["gaps"]
                    if g["id"] == "detection-task"][0]
        self.assertIn("score_events", sentence)

    def test_two_tasks_with_one_name_share_their_calls_and_say_so(self):
        again = queries.create_task(self.conn, self.rid,
                                    "host and neighbours", "again", "agent", 3)
        queries.update_task(self.conn, again, "completed", "the second one")
        path = views.path(self.conn, self.rid)
        shared = [t for p in path["phases"] for t in p["tasks"]
                  if t["name"] == "host and neighbours"]
        self.assertEqual(len(shared), 2)
        for task in shared:
            # Both get the same calls, and both say the split is not in
            # the store. Halving them would be an invention.
            self.assertEqual(task["llm"]["calls"], 6)
            self.assertEqual(task["llm_gap"], "caller-name")
            self.assertTrue(task["llm_shared_with"])

    def test_a_caller_no_task_matches_is_reported_rather_than_dropped(self):
        _llm(self.conn, self.rid, "executor:a task that is not in the store")
        path = views.path(self.conn, self.rid)
        odd = path["unplaced"]["unmatched_callers"]
        self.assertEqual(len(odd), 1)
        self.assertIn("no task of this run", odd[0]["note"])

    def test_the_run_node_carries_the_beacons_and_the_primary_model(self):
        run = self.path["run"]
        self.assertEqual(run["beacons"], ["raccoon-bandit"])
        self.assertEqual(run["primary"],
                         {"provider": "local", "model": "scripted"})
        self.assertEqual(run["token_limit"], 500000)

    def test_a_long_result_is_excerpted_with_its_true_length(self):
        task = self.rows["tasks"][0]
        queries.update_task(self.conn, task, "completed", "y" * 5000)
        path = views.path(self.conn, self.rid)
        result = path["phases"][0]["tasks"][0]["result"]
        self.assertEqual(result["chars"], 5000)
        self.assertTrue(result["clipped"])
        self.assertEqual(len(result["text"]), views.RESULT_EXCERPT)

    def test_the_totals_match_the_rows(self):
        self.assertEqual(self.path["totals"],
                         {"tasks": 3, "findings": 3, "knocks": 1,
                          "detections": 0, "llm_calls": 18})

    def test_a_run_that_recorded_nothing_still_answers(self):
        bare = queries.create_run(self.conn, "campaign", None, "auto",
                                  _config_record())
        path = views.path(self.conn, bare)
        self.assertEqual(path["phases"], [])
        self.assertEqual(path["totals"]["tasks"], 0)
        self.assertEqual(path["unplaced"]["orchestrator_llm"]["calls"], 0)


# ── The findings ──


class TestTheFindings(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.rows = _campaign(self.conn)
        self.rid = self.rows["run_id"]

    def test_a_findings_phase_is_null_and_the_gap_is_in_the_answer(self):
        answer = views.findings(self.conn, run_id=self.rid)
        for row in answer["findings"]:
            self.assertIsNone(row["phase"])
            self.assertIsNone(row["phase_basis"])
            self.assertEqual(row["phase_gap"], "finding-phase")
        ids = [g["id"] for g in answer["gaps"]]
        self.assertIn("finding-phase", ids)
        self.assertIn("finding-task", ids)

    def test_a_task_written_finding_names_the_missing_task_column(self):
        answer = views.findings(self.conn, run_id=self.rid)
        by_type = {f["finding_type"]: f for f in answer["findings"]}
        self.assertEqual(by_type["host"]["origin"], "task")
        self.assertEqual(by_type["host"]["task_gap"], "finding-task")
        # The planning loop's belongs to no task at all, so there is no
        # missing link to name for it.
        self.assertEqual(by_type["service"]["origin"], "planning")
        self.assertIsNone(by_type["service"]["task_gap"])

    def test_one_runs_findings_carry_their_evidence(self):
        answer = views.findings(self.conn, run_id=self.rid)
        self.assertTrue(answer["evidence_included"])
        host = [f for f in answer["findings"]
                if f["finding_type"] == "host"][0]
        self.assertIn("uid=501", host["evidence"])
        self.assertEqual(host["evidence_chars"], len(host["evidence"]))

    def test_the_whole_stores_findings_carry_the_size_and_not_the_text(self):
        answer = views.findings(self.conn)
        self.assertFalse(answer["evidence_included"])
        for row in answer["findings"]:
            self.assertNotIn("evidence", row)
            self.assertIn("evidence_chars", row)

    def test_a_finding_with_no_evidence_says_zero_rather_than_nothing(self):
        answer = views.findings(self.conn, run_id=self.rid)
        vuln = [f for f in answer["findings"]
                if f["finding_type"] == "vuln"][0]
        self.assertEqual(vuln["evidence_chars"], 0)
        self.assertIsNone(vuln["evidence"])

    def test_the_cap_is_reported_and_the_count_is_the_truth(self):
        for index in range(12):
            queries.log_finding(self.conn, self.rid, "10.0.2.%d" % index,
                                "service", "one more", "executor")
        answer = views.findings(self.conn, run_id=self.rid, limit=5)
        self.assertEqual(answer["shown"], 5)
        self.assertEqual(answer["count"], 15)
        self.assertTrue(answer["capped"])

    def test_one_runs_answer_is_capped_too_because_it_carries_evidence(self):
        # 500 findings each citing the stored 4000 characters is 2 MB, and
        # this is polled every few seconds.
        answer = views.findings(self.conn, run_id=self.rid)
        self.assertEqual(answer["cap"], views.FINDINGS_CAP)
        self.assertFalse(answer["capped"], "three findings were capped")

    def test_the_cross_run_answer_lists_the_campaigns(self):
        second = _campaign(self.conn)
        answer = views.findings(self.conn)
        self.assertEqual({r["run_id"] for r in answer["runs"]},
                         {self.rid, second["run_id"]})

    def test_the_triage_vocabulary_travels_with_the_answer(self):
        answer = views.findings(self.conn, run_id=self.rid)
        self.assertEqual(answer["triage_statuses"],
                         list(queries.TRIAGE_STATUSES))
        self.assertEqual(answer["triage_note_limit"],
                         queries.TRIAGE_NOTE_LIMIT)

    def test_a_triaged_finding_carries_both_columns(self):
        queries.set_finding_triage(self.conn, self.rows["findings"][0],
                                   "false-positive", "the banner lied")
        answer = views.findings(self.conn, run_id=self.rid)
        row = [f for f in answer["findings"]
               if f["id"] == self.rows["findings"][0]][0]
        self.assertEqual(row["triage_status"], "false-positive")
        self.assertEqual(row["triage_note"], "the banner lied")


# ── The model ──


class TestTheModelTelemetry(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.rows = _campaign(self.conn)
        self.rid = self.rows["run_id"]
        self.llm = views.llm(self.conn, self.rid)

    def test_an_unknown_run_is_none(self):
        self.assertIsNone(views.llm(self.conn, 9999))

    def test_the_totals_are_the_sum_of_the_rows(self):
        self.assertEqual(self.llm["totals"]["calls"], 18)
        self.assertEqual(self.llm["totals"]["total_tokens"], 18 * 2020)

    def test_the_budget_comes_from_the_runs_own_configuration(self):
        budget = self.llm["budget"]
        self.assertEqual(budget["limit"], 500000)
        self.assertEqual(budget["used"], 18 * 2020)
        self.assertAlmostEqual(budget["share"], 18 * 2020 / 500000, places=4)
        self.assertIn("max_tokens_total", budget["source"])

    def test_a_run_with_no_recorded_budget_gets_no_share(self):
        # A gauge drawn from a missing limit is a gauge that lies.
        bare = queries.create_run(
            self.conn, "campaign", None, "auto",
            json.dumps({"campaign": {}, "agent": {}}))
        _llm(self.conn, bare, "orchestrator")
        budget = views.llm(self.conn, bare)["budget"]
        self.assertIsNone(budget["limit"])
        self.assertIsNone(budget["share"])

    def test_the_link_that_answered_is_the_one_on_the_row(self):
        _llm(self.conn, self.rid, "orchestrator", provider="anthropic",
             model="claude-sonnet-4-5")
        links = views.llm(self.conn, self.rid)["links"]
        primary = [l for l in links if l["is_primary"]]
        fallback = [l for l in links if not l["is_primary"]]
        self.assertEqual([l["model"] for l in primary], ["scripted"])
        self.assertEqual([l["model"] for l in fallback],
                         ["claude-sonnet-4-5"])
        self.assertEqual(fallback[0]["calls"], 1)

    def test_an_error_is_counted_per_link(self):
        _llm(self.conn, self.rid, "orchestrator", status="error",
             error_message="rate limited", input_tokens=0, output_tokens=0)
        links = views.llm(self.conn, self.rid)["links"]
        self.assertEqual(sum(l["errors"] for l in links), 1)

    def test_each_caller_resolves_to_the_task_it_names(self):
        callers = {c["caller_context"]: c for c in self.llm["callers"]}
        orchestrator = callers["orchestrator"]
        self.assertEqual(orchestrator["kind"], "orchestrator")
        self.assertEqual(orchestrator["task_ids"], [])
        executor = callers["executor:version to vulnerability"]
        self.assertEqual(executor["task_phases"], [4])
        self.assertEqual(executor["llm"]["calls"], 4)
        self.assertNotIn("note", executor)

    def test_a_shared_task_name_is_named_as_unsplittable(self):
        again = queries.create_task(self.conn, self.rid,
                                    "host and neighbours", "again", "agent", 3)
        queries.update_task(self.conn, again, "completed", "x")
        callers = {c["caller_context"]: c
                   for c in views.llm(self.conn, self.rid)["callers"]}
        entry = callers["executor:host and neighbours"]
        self.assertEqual(len(entry["task_ids"]), 2)
        self.assertIn("cannot be split", entry["note"])

    def test_the_calls_carry_flags_rather_than_the_text(self):
        for call in self.llm["calls"]:
            self.assertIn("has_prompt", call)
            self.assertNotIn("prompt_text", call)

    def test_a_call_with_no_logged_text_says_which_setting_decided(self):
        call = self.llm["calls"][0]["id"]
        answer = views.llm_text(self.conn, self.rid, call)
        self.assertEqual(answer["text"]["state"], views.TEXT_NOT_LOGGED)
        self.assertIn("llm_log_level", answer["text"]["reason"])
        self.assertIsNone(answer["prompt_text"])

    def test_a_call_logged_in_full_hands_over_both(self):
        call = _llm(self.conn, self.rid, "orchestrator",
                    prompt_text="what the model was told",
                    response_text="what it answered")
        answer = views.llm_text(self.conn, self.rid, call)
        self.assertEqual(answer["text"]["state"], views.TEXT_PRESENT)
        self.assertIsNone(answer["text"]["reason"],
                          "a call whose text is present carries a reason "
                          "for its absence")
        self.assertEqual(answer["prompt_text"], "what the model was told")
        self.assertEqual(answer["response_text"], "what it answered")

    def test_a_failed_call_is_told_apart_from_one_that_was_never_logged(self):
        call = _llm(self.conn, self.rid, "orchestrator", status="error",
                    error_message="the provider refused",
                    prompt_text="what the model was told")
        answer = views.llm_text(self.conn, self.rid, call)
        self.assertEqual(answer["text"]["state"], views.TEXT_NO_RESPONSE)
        self.assertIn("no response", answer["text"]["reason"])
        self.assertEqual(answer["error_message"], "the provider refused")

    def test_an_unknown_call_is_none(self):
        self.assertIsNone(views.llm_text(self.conn, self.rid, 9999))


# ── Across the store ──


class TestTheWholeStore(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()
        self.first = _campaign(self.conn)
        self.second = _campaign(self.conn)
        queries.set_run_status(self.conn, self.first["run_id"], "completed")

    def test_the_index_counts_every_table_per_run(self):
        index = views.store_runs(self.conn)
        self.assertEqual(index["count"], 2)
        row = [r for r in index["runs"]
               if r["run_id"] == self.first["run_id"]][0]
        self.assertEqual(row["counts"], {"tasks": 3, "findings": 3,
                                         "knocks": 1, "llm_calls": 18,
                                         "detections": 0,
                                         "triaged_findings": 0})
        self.assertEqual(row["task_phases"], [2, 4, 5])
        self.assertEqual(row["tokens_used"], 18 * 2020)

    def test_the_index_counts_the_triaged_findings(self):
        queries.set_finding_triage(self.conn, self.first["findings"][0],
                                   "reported", None)
        row = [r for r in views.store_runs(self.conn)["runs"]
               if r["run_id"] == self.first["run_id"]][0]
        self.assertEqual(row["counts"]["triaged_findings"], 1)

    def test_a_finished_run_is_in_the_index(self):
        # The manager has long let go of it; this reads SQLite.
        row = [r for r in views.store_runs(self.conn)["runs"]
               if r["run_id"] == self.first["run_id"]][0]
        self.assertEqual(row["status"], "completed")

    def test_the_store_wide_links_do_not_claim_a_primary(self):
        # Each run has its own primary, so the question has no answer
        # across all of them and is left out rather than answered wrongly.
        answer = views.store_llm(self.conn)
        for link in answer["links"]:
            self.assertNotIn("is_primary", link)
        for run in answer["runs"]:
            self.assertEqual(run["primary"]["model"], "scripted")

    def test_a_link_that_only_ever_served_as_a_fallback_is_visible(self):
        _llm(self.conn, self.second["run_id"], "orchestrator",
             provider="openrouter", model="a-fallback")
        models = {l["model"] for l in views.store_llm(self.conn)["links"]}
        self.assertIn("a-fallback", models)

    def test_an_empty_store_answers_rather_than_raising(self):
        empty = _conn()
        self.assertEqual(views.store_runs(empty)["runs"], [])
        self.assertEqual(views.findings(empty)["findings"], [])
        self.assertEqual(views.store_llm(empty)["runs"], [])


# ── The endpoints ──


class _ViewCase(_svc._ServiceCase):
    """The loopback service over a store with one campaign's rows in it."""

    async def get_application(self):
        self.rig = _svc._rig()
        self.rows = _campaign(self.rig.conn)
        self.rid = self.rows["run_id"]
        return self.rig.app


class TestTheViewEndpoints(_ViewCase):
    async def test_the_path_answers_for_a_run_the_manager_never_held(self):
        # No campaign was ever started here, so the manager is empty and
        # these rows are only in SQLite. That is the finished-run case.
        self.assertEqual(self.rig.manager.active(), [])
        body = await (await self.get("/campaign/%d/path" % self.rid)).json()
        self.assertEqual(body["run"]["run_id"], self.rid)
        self.assertEqual([p["phase"] for p in body["phases"]], [2, 4, 5])

    async def test_the_findings_answer_carries_triage_and_the_gaps(self):
        body = await (await self.get("/campaign/%d/findings" % self.rid)).json()
        self.assertEqual(body["count"], 3)
        self.assertIn("finding-phase", [g["id"] for g in body["gaps"]])
        self.assertEqual(body["triage_statuses"],
                         list(queries.TRIAGE_STATUSES))

    async def test_the_llm_answer_carries_the_budget_and_the_links(self):
        body = await (await self.get("/campaign/%d/llm" % self.rid)).json()
        self.assertEqual(body["budget"]["limit"], 500000)
        self.assertEqual([l["model"] for l in body["links"]], ["scripted"])
        self.assertEqual(len(body["calls"]), 18)

    async def test_one_calls_text_has_its_own_route(self):
        call = (await (await self.get(
            "/campaign/%d/llm" % self.rid)).json())["calls"][0]["id"]
        body = await (await self.get(
            "/campaign/%d/llm/%d" % (self.rid, call))).json()
        self.assertEqual(body["text"]["state"], views.TEXT_NOT_LOGGED)

    async def test_an_unknown_run_is_a_404_on_all_three(self):
        for route in ("path", "findings", "llm"):
            resp = await self.get("/campaign/9999/%s" % route)
            self.assertEqual(resp.status, 404, route)
            self.assertIn("error", await resp.json())

    async def test_a_call_from_another_run_is_a_404(self):
        other = _campaign(self.rig.conn)
        call = (await (await self.get(
            "/campaign/%d/llm" % other["run_id"])).json())["calls"][0]["id"]
        resp = await self.get("/campaign/%d/llm/%d" % (self.rid, call))
        self.assertEqual(resp.status, 404)

    async def test_the_store_routes_span_every_campaign(self):
        _campaign(self.rig.conn)
        index = await (await self.get("/store/runs")).json()
        self.assertEqual(index["count"], 2)
        findings = await (await self.get("/store/findings")).json()
        self.assertEqual(findings["count"], 6)
        self.assertFalse(findings["evidence_included"])
        llm = await (await self.get("/store/llm")).json()
        self.assertEqual(llm["count"], 2)

    async def test_the_triage_is_set_and_cleared_through_the_service(self):
        finding = self.rows["findings"][0]
        resp = await self.post("/finding/%d/triage" % finding,
                               {"status": "confirmed", "note": "reproduced"})
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(),
                         {"id": finding, "triage_status": "confirmed",
                          "triage_note": "reproduced"})
        resp = await self.post("/finding/%d/triage" % finding,
                               {"status": None})
        self.assertEqual((await resp.json())["triage_status"], None)

    async def test_a_status_outside_the_list_is_a_400_naming_the_list(self):
        resp = await self.post("/finding/%d/triage" % self.rows["findings"][0],
                               {"status": "probably"})
        self.assertEqual(resp.status, 400)
        message = (await resp.json())["error"]
        for status in queries.TRIAGE_STATUSES:
            self.assertIn(status, message)

    async def test_a_triage_for_an_unknown_finding_is_a_404(self):
        resp = await self.post("/finding/9999/triage", {"status": "confirmed"})
        self.assertEqual(resp.status, 404)

    async def test_a_body_that_is_not_an_object_is_a_400(self):
        resp = await self.post("/finding/%d/triage" % self.rows["findings"][0],
                               ["confirmed"])
        self.assertEqual(resp.status, 400)

    async def test_the_note_the_answer_returns_is_the_one_that_is_stored(self):
        # The service caps it; a row that showed what was sent would show
        # a note the store does not hold.
        finding = self.rows["findings"][0]
        resp = await self.post("/finding/%d/triage" % finding,
                               {"status": "confirmed", "note": "y" * 5000})
        self.assertEqual(len((await resp.json())["triage_note"]),
                         queries.TRIAGE_NOTE_LIMIT)

    async def test_no_view_answer_carries_a_secret(self):
        routes = ["/campaign/%d/path" % self.rid,
                  "/campaign/%d/findings" % self.rid,
                  "/campaign/%d/llm" % self.rid,
                  "/store/runs", "/store/findings", "/store/llm"]
        for route in routes:
            text = await (await self.get(route)).text()
            for secret in _svc._SECRETS:
                self.assertNotIn(secret, text, route)

    async def test_every_view_route_answers_to_the_token(self):
        for route in ("/campaign/1/path", "/campaign/1/findings",
                      "/campaign/1/llm", "/campaign/1/llm/1", "/store/runs",
                      "/store/findings", "/store/llm"):
            resp = await self.client.get(route)
            self.assertEqual(resp.status, 401, route)
        resp = await self.client.post("/finding/1/triage",
                                      json={"status": None})
        self.assertEqual(resp.status, 401)


class TestAStoreThatCannotBeRead(_ViewCase):
    """A broken store is a reason, not a stacktrace.

    /status already reports `db_ready`; these have to survive long enough
    for the operator to read it, and must not put the failing statement's
    column list in a toast.
    """

    async def test_a_dropped_table_is_a_503_naming_no_sql(self):
        self.rig.conn.execute("DROP TABLE tasks")
        self.rig.conn.commit()
        resp = await self.get("/campaign/%d/path" % self.rid)
        self.assertEqual(resp.status, 503)
        text = await resp.text()
        self.assertNotIn("Traceback", text)
        self.assertNotIn("SELECT", text)
        self.assertIn("/status", (await resp.json())["error"])


# ── The GUI: its tables, and its pure functions run in node ──


def _function(name):
    found = re.search(r"\n(?:async )?function %s\(.*?\n\}\n" % name,
                      AGENT_JS, re.S)
    if found is None:
        raise AssertionError("agent.js has no function %s" % name)
    return found.group(0)


def _const(name):
    """The whole `const NAME = ...;` declaration, brackets balanced.

    Scanned rather than matched with one regex: the first version stopped
    at the first `;`, and `TRIAGE_HELP` has one inside a sentence ("not
    yet proven; the evidence is not enough"), so it read half a literal
    and reported the const as missing.
    """
    at = AGENT_JS.find("\nconst %s = " % name)
    if at < 0:
        raise AssertionError("agent.js has no const %s" % name)
    depth, index = 0, at + 1
    while index < len(AGENT_JS):
        char = AGENT_JS[index]
        if char in "[{(":
            depth += 1
        elif char in "]})":
            depth -= 1
        elif char == ";" and depth == 0:
            return AGENT_JS[at:index + 1]
        index += 1
    raise AssertionError("const %s is never terminated" % name)


def _js_list(name):
    return re.findall(r'"([^"]*)"', _const(name))


def _run_in_node(names, consts, call):
    """Run agent.js's own view logic under node.

    The same harness `test_c2_agent_gui._run_in_node` uses, for the same
    reason: these functions decide what an operator sees -- which findings
    the filter keeps, which bucket a group lands in, what the CSV escapes
    -- and running them is the only way to make a claim about that rather
    than about what the source says.
    """
    script = ("".join(_const(c) for c in consts)
              + "".join(_function(n) for n in names)
              + "process.stdout.write(JSON.stringify(%s));\n" % call)
    done = subprocess.run(["node", "-e", script], capture_output=True,
                          text=True, timeout=30)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


class TestTheFormsTablesMatchPython(unittest.TestCase):
    """The triage vocabulary the dropdown offers is the one the service takes.

    Not a convenience copy: a status added in Python and not here would
    produce a dropdown whose every choice the service refuses with a 400,
    and the operator would read that as the feature being broken.
    """

    def test_the_triage_statuses_are_the_stores(self):
        self.assertEqual(_js_list("TRIAGE_STATUSES"),
                         list(queries.TRIAGE_STATUSES))

    def test_every_status_has_a_sentence_saying_what_it_means(self):
        helps = re.findall(r'"([a-z-]+)":', _const("TRIAGE_HELP"))
        self.assertEqual(sorted(helps), sorted(queries.TRIAGE_STATUSES))

    def test_the_tabs_begin_with_the_stream(self):
        # Stream is what the pane did before this round and stays the
        # default: the views are additions, not a replacement. The exact
        # list belongs to whichever round last added a tab; what this
        # holds is that the three this round introduced are still there
        # and that none of them took the first place.
        tabs = _js_list("TABS")
        self.assertEqual(tabs[0], "stream")
        for kind in ("path", "findings", "llm"):
            self.assertIn(kind, tabs)

    def test_the_export_carries_every_field_a_row_shows(self):
        columns = _js_list("CSV_COLUMNS")
        for field in ("host", "finding_type", "proof_basis", "triage_status",
                      "triage_note", "data", "evidence", "origin"):
            self.assertIn(field, columns)

    def test_every_gap_the_service_names_has_a_chip(self):
        chips = set(re.findall(r'"([a-z-]+)":', _const("GAP_CHIPS")))
        self.assertEqual(chips, set(views.GAPS),
                         "a gap the service sends has no short label in the "
                         "interface, or the interface labels one that does "
                         "not exist")


class TestTheViewsAreReachableTwice(unittest.TestCase):
    """A tab beside the stream, and the panel for any run in the store."""

    def test_the_pane_head_carries_the_tab_strip(self):
        self.assertIn("tabStrip(", _function("mountPane"))
        self.assertIn('h("div", {class: "ai-view"})', _function("mountPane"))

    def test_the_stream_keeps_its_own_container(self):
        # The stream appends lines and the views replace theirs wholesale;
        # one shared container would redraw the stream on every tab click.
        self.assertIn('.ai-pane-body', _function("agentRenderStream"))
        self.assertNotIn('.ai-pane-body', _function("renderView"))

    def test_the_agent_all_toggle_belongs_to_the_stream_only(self):
        head = _function("renderPaneHead")
        self.assertIn(".ai-toggle", head)
        self.assertIn('A.tab === "stream"', head)

    def test_the_panel_offers_the_three_views_per_run_and_for_the_store(self):
        # The panel's body is `drawService` since the service became a
        # view as well: one builder, two roots, so the tab and the
        # panel cannot drift apart.
        panel = _function("drawService")
        self.assertEqual(panel.count("viewButtons("), 3,
                         "the panel no longer offers the views for a "
                         "running campaign, a finished one and the store")
        self.assertIn("viewButtons(null)", panel)

    def test_the_store_wide_buttons_are_absent_when_the_service_is_down(self):
        # With no service this panel is the one thing the greyed-out
        # button shows. Three buttons that could only report the same
        # outage would make a missing service cost more than the one
        # button the design promises.
        # The panel's body is `drawService` since the service became a
        # view as well: one builder, two roots, so the tab and the
        # panel cannot drift apart.
        panel = _function("drawService")
        at = panel.index("viewButtons(null)")
        self.assertIn('A.avail === "ok"', panel[:at][-600:])

    def test_a_views_buttons_say_which_run_they_belong_to(self):
        buttons = _function("viewButtons")
        self.assertIn('"data-run"', buttons)
        self.assertIn('"data-view"', buttons)

    def test_the_form_has_a_way_to_the_panel_and_to_the_store(self):
        # The layer has one button, and with the service up and no
        # campaign running it opens the form -- so without this the panel,
        # the finished runs and their reports have no route at all. Found
        # by photographing a finished campaign and having the capture time
        # out looking for the panel.
        form = _function("renderForm")
        self.assertIn('"data-panel": "service"', form)
        self.assertIn("agentOpenPanel()", form)
        self.assertIn("viewButtons(null)", form)

    def test_every_view_request_goes_through_the_one_choke_point(self):
        # test_c2_agent_gui pins that agent.js builds exactly one /api/ai
        # URL; this pins that the new routes use it.
        for name in ("loadView", "setTriage", "openCall"):
            self.assertIn("aiCall(", _function(name), name)
            self.assertNotIn("fetch(", _function(name), name)

    def test_the_view_poll_is_a_no_op_while_the_stream_is_showing(self):
        poll = _function("pollView")
        self.assertIn('A.tab === "stream"', poll)
        self.assertIn("ok: true", poll)

    def test_the_poll_does_not_redraw_under_a_typing_operator(self):
        # The poll rebuilds the view's DOM, which takes the caret with it.
        # A triage note is typed a word at a time.
        self.assertIn("host.contains(document.activeElement)",
                      _function("pollView"))

    def test_a_typed_note_lives_in_the_views_state_not_in_the_input(self):
        # The same rule the campaign form states for itself: the view is
        # redrawn by its own poll and by every filter change.
        self.assertIn("v.notes[row.id]", _function("triageControls"))
        self.assertIn("v.notes", _function("triageNoteOf"))
        # And it is read when the status is chosen, not captured when the
        # control was built.
        self.assertIn("triageNoteOf(v, row)", _function("triageControls"))

    def test_the_search_box_keeps_the_caret_where_it_was(self):
        self.assertIn("selectionStart", _function("findingControls"))
        self.assertIn("setSelectionRange", _function("findingControls"))


class TestAFinishedCampaignGetsThePaneAndItsTabs(unittest.TestCase):
    """The tab surface has to serve a finished campaign, not only a live one.

    Without this the three tabs existed for a running run and vanished
    twelve seconds after it ended: the grace period removes the pane, and
    the only way back to a finished campaign was the side panel. So the
    status panel's **Finished** rows carry a **Show**, and a run opened
    that way is *pinned*: it keeps its pane.

    The two halves behave differently and have to say so. The stream and
    the drawer read the campaign manager, which holds the last
    `KEEP_FINISHED` campaigns and then forgets them; the three tabs read
    the store, which forgets nothing. So a 404 on the live half stops that
    poll and prints a sentence, and does **not** tear down a view the
    operator just opened.
    """

    def test_a_finished_run_can_be_shown_in_the_pane(self):
        # The panel's body is `drawService` since the service became a
        # view as well: one builder, two roots, so the tab and the
        # panel cannot drift apart.
        panel = _function("drawService")
        self.assertIn("startWatching(c.run_id, true, c)", panel,
                      "the Finished rows no longer open a run in the pane, "
                      "so the tabs exist for a running campaign only")

    def test_showing_a_finished_run_pins_it(self):
        start = _function("startWatching")
        self.assertIn("A.pinned = !!pinned", start)
        self.assertIn("A.pinnedRow = row", start)

    def test_a_pinned_run_keeps_its_pane_instead_of_the_grace_period(self):
        done = _function("finish")
        at = done.index("A.graceTimer")
        self.assertIn("if(A.pinned)", done[:at],
                      "a pinned run is still torn down after the grace "
                      "period, so its tabs close under the operator")
        self.assertIn('schedule("view", 0)', done)

    def test_the_view_poll_outlives_the_campaign_only_when_pinned(self):
        tick = _function("tick")
        self.assertIn('A.ended && !(A.pinned && name === "view")', tick)

    def test_a_404_on_the_live_half_does_not_close_a_pinned_view(self):
        settle = _function("settle")
        at = settle.index("A.graceTimer")
        head = settle[:at]
        self.assertIn('A.pinned && name !== "view"', head)
        self.assertIn("A.liveGone = true", head)
        # The pinned branch's own body, up to the return that ends it: it
        # stops that one poll and leaves the others alone. The teardown
        # below it belongs to the unpinned case.
        branch = head.split('A.pinned && name !== "view"')[1]
        branch = branch[:branch.index("return;")]
        self.assertIn("delete A.timers[name]", branch)
        self.assertNotIn("stopTimers()", branch,
                         "a 404 on a pinned run's stream stops the view "
                         "poll too, so its tabs go quiet")
        self.assertNotIn("A.ended = true", branch)

    def test_the_stream_says_which_half_is_gone(self):
        stream = _function("agentRenderStream")
        self.assertIn("A.liveGone", stream)
        self.assertIn("still in the store", stream)
        # Three emptinesses, told apart.
        self.assertIn("Waiting for the first event", stream)
        self.assertIn("Open an agent", stream)

    def test_the_head_and_the_drawer_fall_back_to_the_stored_row(self):
        for name in ("renderPaneHead", "agentRenderDrawer"):
            with self.subTest(name=name):
                body = _function(name)
                self.assertIn("A.pinnedRow", body)
                self.assertIn("A.pinnedRow.status", body)

    def test_pause_and_stop_are_dead_on_a_run_that_has_ended(self):
        head = _function("renderPaneHead")
        self.assertIn("pause.disabled = A.ended", head)
        self.assertIn("stop.disabled = A.ended", head)

    def test_a_pinned_pane_has_a_way_out_and_only_then(self):
        head = _function("renderPaneHead")
        self.assertIn('close.style.display = A.ended ? "" : "none"', head)
        self.assertIn("teardown()", _function("onClosePane"))

    def test_a_campaign_starting_elsewhere_does_not_steal_a_pinned_pane(self):
        self.assertIn("(!A.ended || A.pinned)", _function("attachFromStatus"))

    def test_teardown_forgets_the_pin(self):
        body = _function("teardown")
        self.assertIn("A.pinned = false", body)
        self.assertIn("A.liveGone = false", body)


class TestTheNewClassesAreDrawn(unittest.TestCase):
    """A class the script reaches for that no rule draws falls out of the
    page's language -- and a rule nothing wears is dead weight."""

    FAMILIES = ("ai-tab", "ai-tabs", "ai-view", "ai-v-", "ai-tree", "ai-node",
                "ai-gap", "ai-f-", "ai-ev-", "ai-n", "ai-form-nav",
                "ai-g-", "ai-goal", "ai-mini", "ai-leg")

    def _mine(self, text):
        found = set()
        for name in re.findall(r"\.([a-z][a-z0-9-]*)",
                               re.sub(r"/\*.*?\*/", "", text, flags=re.S)):
            if any(name == f or name.startswith(f) for f in self.FAMILIES):
                found.add(name)
        return found

    def test_every_class_the_views_wear_has_a_rule(self):
        styled = self._mine(AGENT_CSS)
        worn = set()
        for name in re.findall(r'class: "([^"]+)"', AGENT_JS):
            for token in name.replace("+", " ").split():
                if any(token == f or token.startswith(f)
                       for f in self.FAMILIES):
                    worn.add(token)
        self.assertGreater(len(worn), 15,
                           "only %d classes were found, so this reader has "
                           "stopped finding them" % len(worn))
        self.assertEqual(sorted(worn - styled), [],
                         "the views wear classes no rule draws")

    def test_the_sheet_loads_nothing_from_anywhere_else(self):
        self.assertEqual(
            re.findall(r'(?:src|href|url\()\s*["\']?(https?://[^"\')\s]+)',
                       AGENT_CSS), [])
        self.assertNotIn("@import", AGENT_CSS)

    def test_the_views_bring_no_library_and_no_canvas(self):
        # The pivot map is this repository's precedent for drawing a
        # graph without one; the path is a tree of text, which a nested
        # list draws better than a canvas can.
        for forbidden in ("<script src", "requirejs", "d3.", "cytoscape",
                          "vis.", "mermaid"):
            self.assertNotIn(forbidden, AGENT_JS)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestTheFindingsFilterRuns(unittest.TestCase):
    ROW = {"id": 1, "run_id": 4, "host": "127.0.0.1", "finding_type": "vuln",
           "data": "CVE-2011-2523 in vsftpd 2.3.4", "source": "executor",
           "evidence": "2121/tcp open  ftp", "proof_basis": "inferred",
           "triage_status": None, "triage_note": None, "origin": "task"}

    def _match(self, row, filt):
        return _run_in_node(["findingMatches"], [],
                            "findingMatches(%s, %s)"
                            % (json.dumps(row), json.dumps(filt)))

    def test_an_empty_filter_keeps_everything(self):
        self.assertTrue(self._match(self.ROW, {}))

    def test_each_facet_narrows_on_an_exact_value(self):
        self.assertTrue(self._match(self.ROW, {"host": "127.0.0.1"}))
        self.assertFalse(self._match(self.ROW, {"host": "10.0.1.5"}))
        self.assertTrue(self._match(self.ROW, {"proof": "inferred"}))
        self.assertFalse(self._match(self.ROW, {"proof": "executed-live"}))

    def test_not_triaged_is_a_choice_of_its_own(self):
        self.assertTrue(self._match(self.ROW, {"triage": "(none)"}))
        triaged = dict(self.ROW, triage_status="confirmed")
        self.assertFalse(self._match(triaged, {"triage": "(none)"}))
        self.assertTrue(self._match(triaged, {"triage": "confirmed"}))

    def test_the_text_search_wants_every_word_not_the_phrase(self):
        # An operator types "2121 ftp" meaning both.
        self.assertTrue(self._match(self.ROW, {"text": "2121 ftp"}))
        self.assertTrue(self._match(self.ROW, {"text": "CVE-2011"}))
        self.assertFalse(self._match(self.ROW, {"text": "2121 telnet"}))

    def test_the_text_search_reads_the_evidence_and_the_note(self):
        self.assertTrue(self._match(self.ROW, {"text": "tcp"}))
        noted = dict(self.ROW, triage_note="asked the client about this")
        self.assertTrue(self._match(noted, {"text": "client"}))

    def test_a_missing_field_does_not_throw(self):
        self.assertTrue(self._match({"id": 2}, {}))
        self.assertFalse(self._match({"id": 2}, {"text": "anything"}))


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestTheGroupingRuns(unittest.TestCase):
    ROWS = [
        {"id": 1, "run_id": 4, "host": "10.0.1.5", "finding_type": "service",
         "proof_basis": "executed-live", "origin": "task", "phase": None,
         "source": "executor"},
        {"id": 2, "run_id": 4, "host": "127.0.0.1", "finding_type": "vuln",
         "proof_basis": None, "origin": "planning", "phase": None,
         "source": "orchestrator"},
        {"id": 3, "run_id": 5, "host": "10.0.1.5", "finding_type": "service",
         "proof_basis": "inferred", "origin": "unknown", "phase": None,
         "source": "operator"},
    ]

    def _group(self, by, rows=None):
        return _run_in_node(["groupFindings", "findingGroupKey"], [],
                            "groupFindings(%s, %s)"
                            % (json.dumps(self.ROWS if rows is None else rows),
                               json.dumps(by)))

    def test_by_host_counts_each_host_once(self):
        groups = self._group("host")
        self.assertEqual([(g["label"], len(g["rows"])) for g in groups],
                         [("10.0.1.5", 2), ("127.0.0.1", 1)])

    def test_by_type_and_by_run_use_the_recorded_columns(self):
        self.assertEqual([g["label"] for g in self._group("type")],
                         ["service", "vuln"])
        self.assertEqual(sorted(g["label"] for g in self._group("run")),
                         ["run 4", "run 5"])

    def test_by_phase_groups_by_what_the_store_does_record(self):
        # A finding has no phase column. So this splits on `source`, which
        # the store does carry: the planning loop wrote it, or a task did.
        groups = {g["label"]: g for g in self._group("phase")}
        labels = list(groups)
        self.assertTrue(any("planning loop" in l for l in labels), labels)
        self.assertTrue(any("written by a task" in l for l in labels), labels)
        for group in groups.values():
            self.assertTrue(group["note"],
                            "a phase bucket that exists because nothing is "
                            "recorded says nothing about why")

    def test_a_bucket_that_exists_from_a_missing_column_sorts_last(self):
        # Those are honest answers and should not head the list as if they
        # were the main story.
        groups = self._group("proof")
        self.assertEqual(groups[-1]["label"], "no proof basis recorded")
        self.assertTrue(groups[-1]["note"])

    def test_a_host_named_like_an_object_property_is_its_own_group(self):
        # The key is text from the run. A plain object answers
        # `constructor` out of Object.prototype, which is the same read
        # `fbIconFor` in the page was hardened against.
        rows = [dict(self.ROWS[0], host=name, id=index)
                for index, name in enumerate(
                    ["constructor", "__proto__", "toString", "hasOwnProperty"])]
        groups = self._group("host", rows)
        self.assertEqual(sorted(g["label"] for g in groups),
                         ["__proto__", "constructor", "hasOwnProperty",
                          "toString"])
        for group in groups:
            self.assertEqual(len(group["rows"]), 1)

    def test_no_rows_is_no_groups(self):
        self.assertEqual(self._group("host", []), [])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestTheExportRuns(unittest.TestCase):
    def _csv(self, rows):
        return _run_in_node(["findingsCsv", "csvCell"], ["CSV_COLUMNS"],
                            "findingsCsv(%s)" % json.dumps(rows))

    def test_the_header_is_the_column_list(self):
        text = self._csv([])
        self.assertEqual(text.splitlines()[0], ",".join(_js_list("CSV_COLUMNS")))

    def test_a_newline_in_the_evidence_cannot_end_a_row(self):
        text = self._csv([{"id": 1, "evidence": "line one\nline two",
                           "data": "x"}])
        self.assertIn('"line one\nline two"', text)
        # Header, one record over two physical lines, trailing newline.
        self.assertEqual(text.count("\r\n"), 2)

    def test_a_quote_is_doubled(self):
        text = self._csv([{"id": 1, "data": 'he said "open"'}])
        self.assertIn('"he said ""open"""', text)

    def test_a_leading_equals_cannot_become_a_formula(self):
        # The data is text that came from the target, and a spreadsheet
        # reads =, + and - as a formula.
        for payload in ("=1+1", "+1", "-1", "@SUM(A1)"):
            text = self._csv([{"id": 1, "data": payload}])
            self.assertIn('"\'' + payload + '"', text,
                          "%r reached a cell unprefixed" % payload)

    def test_a_missing_value_is_an_empty_cell_not_the_word_null(self):
        text = self._csv([{"id": 1, "data": None, "triage_status": None}])
        self.assertNotIn("null", text)
        self.assertNotIn("undefined", text)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestThePathTreeRuns(unittest.TestCase):
    """The shape an operator reads, built from an answer the service gives."""

    @classmethod
    def setUpClass(cls):
        conn = _conn()
        rows = _campaign(conn)
        queries.log_score(conn, rows["run_id"], "detection:nmap", -100,
                          "high", True)
        cls.answer = views.path(conn, rows["run_id"])

    def _rows(self):
        return _run_in_node(
            ["pathRows", "runLine", "taskLine", "knockLine", "fmtRollup",
             "findingLabel", "goalServedLabel", "goalServedMeta",
             "evidenceMeta", "fmtTokens", "fmtDuration", "fmtNum"],
            [], "pathRows(%s)" % json.dumps(self.answer))

    def test_the_tree_descends_run_phase_task_calls(self):
        rows = self._rows()
        kinds = [(r["kind"], r["depth"]) for r in rows]
        self.assertEqual(kinds[0], ("run", 0))
        self.assertIn(("phase", 1), kinds)
        self.assertIn(("task", 2), kinds)
        self.assertIn(("llm", 3), kinds)

    def test_every_phase_and_task_of_the_answer_is_drawn(self):
        rows = self._rows()
        self.assertEqual(len([r for r in rows if r["kind"] == "phase"]), 3)
        self.assertEqual(len([r for r in rows if r["kind"] == "task"]), 3)

    def test_a_tasks_row_says_which_column_placed_its_calls(self):
        rows = self._rows()
        calls = [r for r in rows if r["kind"] == "llm" and r["depth"] == 3]
        self.assertTrue(calls)
        self.assertIn("caller_context", " ".join(calls[0]["meta"]))

    def test_the_beacon_gap_is_a_marker_on_the_task_row(self):
        tasks = [r for r in self._rows() if r["kind"] == "task"]
        for task in tasks:
            self.assertEqual(task["gap"], "task-beacon")

    def test_findings_and_detections_hang_off_the_unplaced_node(self):
        rows = self._rows()
        unplaced = [i for i, r in enumerate(rows)
                    if r["kind"] == "unplaced"][0]
        after = rows[unplaced:]
        self.assertTrue([r for r in after if r["kind"] == "finding"])
        self.assertTrue([r for r in after if r["kind"] == "detection"])
        # And none before it: a finding placed under a task would be an
        # attribution the store cannot carry.
        self.assertEqual([r for r in rows[:unplaced]
                          if r["kind"] in ("finding", "detection")], [])

    def test_a_task_written_finding_and_a_planning_one_read_differently(self):
        findings = [r for r in self._rows() if r["kind"] == "finding"]
        notes = [" ".join(r["meta"]) for r in findings]
        self.assertTrue(any("planning loop" in n for n in notes), notes)
        self.assertTrue(any("written by a task" in n for n in notes), notes)
        self.assertTrue(any("evidence" in n for n in notes), notes)

    def test_the_goal_a_task_served_is_its_own_row_under_the_task(self):
        rows = self._rows()
        goals = [(i, r) for i, r in enumerate(rows) if r["kind"] == "goal"]
        self.assertEqual(len(goals), 1,
                         "one task of the fixture names a goal, and the "
                         "path draws one row for it")
        index, row = goals[0]
        self.assertEqual(row["depth"], 3)
        self.assertEqual(rows[index - 1]["kind"], "task",
                         "the goal row is not under the task that named it")
        self.assertIn("version to vulnerability", rows[index - 1]["label"])

    def test_the_goal_row_says_it_was_recorded_and_by_which_column(self):
        """Recorded provenance, kept apart from a citation of the operator's.

        The path draws no citations at all, so what has to be visible
        here is the attribution itself: the column, the party and the
        sentence that denies this is a verdict. A row that said only
        "goal: met" beside a task would read as the operator's answer.
        """
        row = [r for r in self._rows() if r["kind"] == "goal"][0]
        meta = " ".join(row["meta"])
        self.assertIn("recorded by tasks.goal_id", meta)
        self.assertIn(views.GOAL_LINK_NOTE, meta,
                      "the path does not carry the sentence that keeps this "
                      "from reading as the operator's verdict")
        self.assertIn("dispatched for goal", row["label"])
        self.assertIn("Prove the public FTP service", row["label"])

    def test_a_goal_whose_row_is_gone_is_said_on_the_path(self):
        answer = json.loads(json.dumps(self.answer))
        for bucket in answer["phases"]:
            for task in bucket["tasks"]:
                if task["goal"]:
                    task["goal"].update(
                        {"present": False, "text": None, "state": None,
                         "scope": None,
                         "absent_reason": views.GOAL_GONE})
        rows = _run_in_node(
            ["pathRows", "runLine", "taskLine", "knockLine", "fmtRollup",
             "findingLabel", "goalServedLabel", "goalServedMeta",
             "evidenceMeta", "fmtTokens", "fmtDuration", "fmtNum"],
            [], "pathRows(%s)" % json.dumps(answer))
        row = [r for r in rows if r["kind"] == "goal"][0]
        self.assertIn("no longer in the store", row["label"])
        self.assertIn("recorded by tasks.goal_id", " ".join(row["meta"]))

    def test_an_empty_answer_draws_nothing_rather_than_throwing(self):
        self.assertEqual(
            _run_in_node(["pathRows", "runLine", "taskLine", "knockLine",
                          "fmtRollup", "findingLabel", "goalServedLabel",
                          "goalServedMeta", "evidenceMeta",
                          "fmtTokens", "fmtDuration", "fmtNum"],
                         [], "pathRows(null)"), [])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestTheModelLabelsRun(unittest.TestCase):
    def _call(self, names, consts, expression):
        return _run_in_node(names, consts, expression)

    def test_a_row_says_which_text_it_has_and_which_it_has_not(self):
        cases = [
            ({"has_prompt": True, "has_response": True, "status": "success"},
             "prompt + response"),
            ({"has_prompt": True, "has_response": False, "status": "error"},
             "prompt, no response (the call failed)"),
            ({"has_prompt": True, "has_response": False, "status": "success"},
             "prompt only"),
            ({"has_prompt": False, "has_response": False, "status": "success"},
             "no text stored"),
        ]
        got = self._call(["callTextLabel"], [],
                         "[%s].map(callTextLabel)"
                         % ", ".join(json.dumps(row) for row, _ in cases))
        self.assertEqual(got, [want for _row, want in cases])

    def test_a_budget_with_no_limit_is_said_rather_than_drawn(self):
        got = self._call(["budgetLabel", "fmtTokens"], [],
                         "[budgetLabel({used: 8080, limit: null}),"
                         " budgetLabel({used: 8080, limit: 0}),"
                         " budgetLabel({used: 8080, limit: 500000,"
                         " share: 0.0162})]")
        self.assertIn("no token budget is recorded", got[0])
        self.assertIn("no share can be drawn", got[1])
        self.assertIn("2% of the budget", got[2])

    def test_a_fallback_link_is_marked_as_not_the_primary(self):
        got = self._call(["linkLine", "fmtTokens"], [],
                         "[linkLine({provider: 'local', model: 'scripted',"
                         " calls: 18, total_tokens: 36360, errors: 0,"
                         " is_primary: true}, true),"
                         " linkLine({provider: 'openrouter', model: 'x',"
                         " calls: 2, total_tokens: 500, errors: 1,"
                         " is_primary: false}, true)]")
        self.assertIn("the primary this run started with", got[0])
        self.assertIn("a link further down the chain answered", got[1])
        self.assertIn("1 error(s)", got[1])

    def test_a_rollup_with_no_calls_says_so(self):
        got = self._call(["fmtRollup", "fmtTokens", "fmtDuration"], [],
                         "[fmtRollup({calls: 0}), fmtRollup(null),"
                         " fmtRollup({calls: 1, total_tokens: 2020,"
                         " latency_ms: 7, errors: 0, links:"
                         " [{provider: 'local', model: 'scripted'}]})]")
        self.assertEqual(got[0], "no model calls recorded")
        self.assertEqual(got[1], "no model calls recorded")
        # Milliseconds below a second: a local model answers in single
        # digits, and "0s of model time" reads as a missing number.
        self.assertIn("7 ms of model time", got[2])
        self.assertIn("via local/scripted", got[2])


if __name__ == "__main__":
    unittest.main()
