#!/usr/bin/env python3
"""The deliverable a campaign leaves behind.

A run used to end with the model's closing prose and some counters in
the drawer. There was no artefact: an operator who ran a campaign had
nothing to hand to the person who authorised it, and the findings sat in
SQLite behind a tool call.

What is pinned here is what makes a report usable rather than merely
present: it is honest about a campaign that found nothing, it does not
present an inferred finding as a reproduced one, and it never grows
without bound no matter how much output a finding cites.
"""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent.parent))

from software.agent import report
from software.agent.store import db, queries


def _store():
    conn = db.open_store(":memory:")
    run_id = queries.create_run(conn, "campaign", None, "auto", "{}")
    return conn, run_id


def _finding(conn, run_id, **kw):
    kw.setdefault("host", "10.0.1.5")
    kw.setdefault("finding_type", "service")
    kw.setdefault("data", "vsftpd 2.3.4 on 2121")
    kw.setdefault("source", "executor")
    return queries.log_finding(conn, run_id, **kw)


class TestAnEmptyCampaignStillProducesAReport(unittest.TestCase):
    """The case that decides whether the report is trusted.

    A report that is only written when something was found teaches the
    reader that its absence means "nothing ran". The preamble tells the
    model that finding nothing is a valid outcome; a report that cannot
    express that contradicts it.
    """

    def _findings_section(self, text):
        body = text.split("## Findings", 1)[1]
        return body.split("## ", 1)[0].strip()

    def test_a_run_with_no_findings_says_so_in_the_findings_section(self):
        # The first version allowed `"0" in text`, which the summary's
        # "Findings: **0**" satisfies -- so deleting the sentence
        # entirely left the test green. The section has to carry a
        # statement of its own.
        conn, run_id = _store()
        section = self._findings_section(report.render(conn, run_id))
        self.assertGreater(len(section), 60,
                           "the findings section says nothing at all")
        self.assertIn("no findings", section.lower())

    def test_it_distinguishes_nothing_found_from_nothing_run(self):
        # The two are not the same result, and only the task count tells
        # them apart -- so the count has to be the real one. Asserting
        # the word "task" alone left the number mutable: with no tasks
        # the true value is also 0, so a hardcoded 0 was invisible.
        conn, run_id = _store()
        for name in ("recon", "enumerate", "verify"):
            task_id = queries.create_task(conn, run_id, name, "do it", "agent", 2)
            queries.update_task(conn, task_id, "completed", "done")
        section = self._findings_section(report.render(conn, run_id))
        self.assertIn("3 task", section)

    def test_it_does_not_claim_the_campaign_failed(self):
        conn, run_id = _store()
        text = report.render(conn, run_id).lower()
        self.assertNotIn("error", text)


class TestTheFindingsAreGroupedAndLabelled(unittest.TestCase):
    def setUp(self):
        self.conn, self.run_id = _store()

    def test_a_finding_appears_with_its_host_and_type(self):
        _finding(self.conn, self.run_id)
        text = report.render(self.conn, self.run_id)
        self.assertIn("10.0.1.5", text)
        self.assertIn("vsftpd 2.3.4 on 2121", text)

    def test_the_evidence_is_quoted_in_a_block(self):
        _finding(self.conn, self.run_id,
                 evidence="2121/tcp open ftp vsftpd 2.3.4")
        text = report.render(self.conn, self.run_id)
        self.assertIn("```", text)
        self.assertIn("2121/tcp open ftp", text)

    def test_an_inferred_finding_is_marked_as_inferred(self):
        # The whole point of the proof basis: a reader must not have to
        # guess whether the agent reproduced this or read it off a banner.
        _finding(self.conn, self.run_id, proof_basis="inferred")
        text = report.render(self.conn, self.run_id)
        self.assertIn("inferred", text.lower())

    def test_an_executed_finding_is_marked_too(self):
        _finding(self.conn, self.run_id, proof_basis="executed-live")
        self.assertIn("executed-live", report.render(self.conn, self.run_id))

    def test_a_finding_with_no_basis_is_not_given_one(self):
        # Silence is better than a default that upgrades a guess.
        _finding(self.conn, self.run_id)
        text = report.render(self.conn, self.run_id)
        self.assertNotIn("executed-live", text)
        self.assertNotIn("inferred", text.lower())

    def test_findings_are_grouped_by_host(self):
        _finding(self.conn, self.run_id, host="10.0.1.5", data="one")
        _finding(self.conn, self.run_id, host="10.0.1.9", data="two")
        _finding(self.conn, self.run_id, host="10.0.1.5", data="three")
        text = report.render(self.conn, self.run_id)
        # Each host heads its own section, named once.
        self.assertEqual(text.count("### 10.0.1.5"), 1)
        self.assertEqual(text.count("### 10.0.1.9"), 1)

    def test_findings_with_no_host_are_not_filed_under_a_fake_one(self):
        _finding(self.conn, self.run_id, host=queries_no_host(), data="x")
        text = report.render(self.conn, self.run_id)
        self.assertNotIn("### (none)", text)


def queries_no_host():
    from software.agent.tools.recon import NO_HOST
    return NO_HOST


class TestTheReportStatesWhatTheCampaignWas(unittest.TestCase):
    """A deliverable without its scope is not evidence of anything."""

    def test_the_scope_is_named(self):
        conn = db.open_store(":memory:")
        run_id = queries.create_run(
            conn, "campaign", None, "auto",
            '{"campaign": {"scope_allow": ["10.0.1.0/24"], '
            '"scope_deny": ["10.0.1.254/32"], "phases": [1, 2, 3], '
            '"opsec_profile": "normal", "mode": "auto"}}')
        text = report.render(conn, run_id)
        self.assertIn("10.0.1.0/24", text)
        self.assertIn("10.0.1.254/32", text)

    def test_the_mode_is_named_because_it_decided_the_knocks(self):
        conn = db.open_store(":memory:")
        run_id = queries.create_run(
            conn, "campaign", None, "auto",
            '{"campaign": {"scope_allow": ["10.0.1.0/24"], "mode": "auto", '
            '"unattended_behavior": "decide"}}')
        text = report.render(conn, run_id).lower()
        self.assertIn("full automated", text)

    def test_a_config_that_cannot_be_read_does_not_break_the_report(self):
        # The report is the last thing a campaign does. Losing it to a
        # malformed config row would lose the findings with it.
        conn = db.open_store(":memory:")
        run_id = queries.create_run(conn, "campaign", None, "auto", "not json")
        text = report.render(conn, run_id)
        self.assertIn("# ", text)


class TestTheDecisionsAreOnTheRecord(unittest.TestCase):
    """What was refused is part of the deliverable, not an aside.

    A report listing only what the agent did invites the reader to assume
    it did everything it wanted. The gated actions and their verdicts are
    the evidence that it did not.
    """

    def test_a_refused_action_appears_with_who_refused_it(self):
        conn, run_id = _store()
        approval_id = queries.create_approval(
            conn, run_id, "exploit_known_poc", "{}", '{"ev": 110.1}')
        queries.decide_approval(conn, approval_id, "refused", "operator")
        text = report.render(conn, run_id)
        # The row itself, not the word anywhere in the document: the
        # closing sentence also contains "refused", so the first version
        # passed with the decision column blanked out.
        row = [line for line in text.splitlines()
               if line.startswith("| `exploit_known_poc`")]
        self.assertEqual(len(row), 1, text)
        self.assertIn("refused", row[0])
        self.assertIn("operator", row[0])
        self.assertIn("110.1", row[0])

    def test_a_campaign_with_no_approvals_says_so(self):
        conn, run_id = _store()
        text = report.render(conn, run_id).lower()
        self.assertIn("no gated", text)


class TestTheReportCannotGrowWithoutBound(unittest.TestCase):
    def test_a_long_evidence_block_is_capped_by_the_report_itself(self):
        # Written straight into the table, past queries.log_finding's own
        # cap. The first version went through it, so the report's clip
        # could be removed with the test still green -- it was measuring
        # the writer's guard, not the reader's.
        conn, run_id = _store()
        conn.execute(
            "INSERT INTO findings (run_id, host, finding_type, data, source, "
            "evidence, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_id, "10.0.1.5", "service", "something",
             "executor", "\n".join("line %d" % i for i in range(5000)),
             "2026-01-01T00:00:00Z"))
        conn.commit()
        text = report.render(conn, run_id)
        self.assertLess(len(text), 8000)
        self.assertIn("[...]", text)

    def test_one_very_long_line_is_capped_too(self):
        # The two guards cover different shapes: five thousand short
        # lines are caught by the line cap, one unbroken forty-thousand
        # character line only by the character cap. `xxd` and a base64
        # blob both produce the second shape.
        conn, run_id = _store()
        conn.execute(
            "INSERT INTO findings (run_id, host, finding_type, data, source, "
            "evidence, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_id, "10.0.1.5", "service", "something", "executor",
             "A" * 40000, "2026-01-01T00:00:00Z"))
        conn.commit()
        text = report.render(conn, run_id)
        self.assertLess(len(text), 8000)
        self.assertIn("[...]", text)

    def test_many_findings_do_not_produce_an_unreadable_wall(self):
        conn, run_id = _store()
        for i in range(500):
            _finding(conn, run_id, host="10.0.1.%d" % (i % 254),
                     data="finding %d" % i)
        text = report.render(conn, run_id)
        self.assertLess(len(text), 200000)
        # And it says it truncated rather than silently dropping them.
        self.assertIn("500", text)


class TestTheOperatorsTriageTravelsIntoTheReport(unittest.TestCase):
    """The one judgement in the document that is not the agent's.

    A verdict set in the findings view -- confirmed, false-positive,
    out-of-scope -- is what an authorising reader will trust most, and it
    is written in two columns the agent never touches. It belongs beside
    the proof basis and never instead of it: "the agent reproduced this"
    and "the operator accepts it" are different claims.
    """

    def test_a_triaged_finding_carries_its_status(self):
        conn, run_id = _store()
        finding = _finding(conn, run_id, proof_basis="executed-live")
        queries.set_finding_triage(conn, finding, "confirmed", None)
        text = report.render(conn, run_id)
        self.assertIn("triage: confirmed", text)
        # Beside the basis, not instead of it.
        self.assertIn("executed-live", text)

    def test_the_note_is_shown_as_the_operators_own(self):
        conn, run_id = _store()
        finding = _finding(conn, run_id)
        queries.set_finding_triage(conn, finding, "false-positive",
                                   "the banner was a decoy")
        text = report.render(conn, run_id)
        self.assertIn("operator's note: the banner was a decoy", text)

    def test_a_note_over_several_lines_cannot_break_the_list(self):
        # The note is free text typed into a field; a newline in it would
        # otherwise end the bullet it belongs to.
        conn, run_id = _store()
        finding = _finding(conn, run_id)
        queries.set_finding_triage(conn, finding, "needs-proof",
                                   "asked the client\n- and they said wait")
        text = report.render(conn, run_id)
        self.assertIn("asked the client - and they said wait", text)

    def test_an_untriaged_finding_is_not_labelled(self):
        # The same rule the proof basis follows: silence beats a default
        # that upgrades a guess.
        conn, run_id = _store()
        _finding(conn, run_id, proof_basis="inferred")
        text = report.render(conn, run_id)
        self.assertNotIn("triage", text)

    def test_the_summary_counts_the_triaged_findings_when_there_are_any(self):
        conn, run_id = _store()
        first = _finding(conn, run_id, data="one")
        _finding(conn, run_id, data="two")
        second = _finding(conn, run_id, data="three")
        queries.set_finding_triage(conn, first, "confirmed", None)
        queries.set_finding_triage(conn, second, "confirmed", None)
        text = report.render(conn, run_id)
        self.assertIn("Triaged by the operator: **2** of 3", text)
        self.assertIn("2 confirmed", text)

    def test_the_summary_says_nothing_when_nothing_is_triaged(self):
        # A line reading "0 triaged" on every report would teach the
        # reader that the field means nothing.
        conn, run_id = _store()
        _finding(conn, run_id)
        self.assertNotIn("Triaged by the operator",
                         report.render(conn, run_id))


class TestTheReportsGoals(unittest.TestCase):
    """The one thing in the deliverable that is the operator's own objective.

    A goal's state is their verdict, not the agent's, and the citations
    are what make the verdict more than an opinion. Three things this
    holds, because each is a way the section could have been less honest:

      * an engagement goal is marked as the engagement's, because it
        belongs to no campaign and a report that dropped it would leave
        the operator's own objective out of the only document anybody
        else reads;
      * a citation whose row has left the store says so rather than
        being quietly omitted;
      * a goal whose sentence carries a pipe does not break the table it
        sits in, which is the difference between a report and a mess.
    """

    def setUp(self):
        self.conn, self.run_id = _store()
        self.addCleanup(self.conn.close)
        self.other = queries.create_run(self.conn, "campaign", None, "auto",
                                        "{}")

    def _section(self, text):
        self.assertIn("## Goals", text)
        return text.split("## Goals", 1)[1].split("\n## ", 1)[0]

    def test_a_run_goal_appears_with_its_state_and_its_citations(self):
        finding = _finding(self.conn, self.run_id, finding_type="service",
                           host="10.0.1.5")
        goal = queries.create_goal(self.conn, "Prove the public FTP service",
                                   run_id=self.run_id, note="because of 2121")
        queries.update_goal(self.conn, goal, state="met")
        queries.add_citation(self.conn, goal, "finding", finding)
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("Prove the public FTP service", section)
        self.assertIn("met", section)
        self.assertIn("because of 2121", section)
        # Named the way the findings section names it.
        self.assertIn("service", section)
        self.assertIn("10.0.1.5", section)

    def test_the_section_says_whose_word_met_is(self):
        """The property that holds, now that the brief does name the goals.

        This pin used to read "never told", and the sentence it held is
        the one thing this round deliberately moved: the campaign's brief
        now quotes the goals in scope, because a model told nothing about
        the objective cannot say which goal a task served, and the only
        alternative was inferring the link -- the guess this project
        refuses everywhere else. The reasoning is in
        docs/superpowers/specs/2026-12-09-the-goals-reach-the-agent-design.md.

        What is pinned instead is what still holds, and it is the part
        that was ever load-bearing: nothing derives a state from the
        rows, `met` is the operator's word, and **no tool can write it**.
        """
        goal = queries.create_goal(self.conn, "x", run_id=self.run_id)
        queries.update_goal(self.conn, goal, state="met")
        section = self._section(report.render(self.conn, self.run_id)).lower()
        self.assertIn("operator", section)
        self.assertRegex(section, r"nothing[^.]{0,40}derive")
        self.assertIn("no tool can write it", section)
        # And that the one thing the model *is* told is not a verdict.
        self.assertRegex(section, r"brief[^.]{0,120}name")
        self.assertRegex(section, r"never a judgement|not a judgement")

    def test_the_section_says_which_tasks_were_dispatched_for_a_goal(self):
        goal = queries.create_goal(self.conn, "Prove the FTP service",
                                   run_id=self.run_id)
        served = queries.create_task(self.conn, self.run_id, "banner grab",
                                     "do it", "agent", 1, goal_id=goal)
        queries.update_task(self.conn, served, "completed", "two services")
        queries.create_task(self.conn, self.run_id, "unrelated sweep", "do it",
                            "agent", 1)
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("Worked on by", section)
        self.assertIn("#%d banner grab" % served, section)
        self.assertNotIn("unrelated sweep", section,
                         "a task that named no goal is listed under one")
        self.assertIn("dispatched tasks for 1 of 1 goal(s)", section)

    def test_a_goal_nothing_was_dispatched_for_says_so(self):
        queries.create_goal(self.conn, "Reach the domain controller",
                            run_id=self.run_id)
        queries.create_task(self.conn, self.run_id, "a sweep", "do it",
                            "agent", 1)
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("nothing was dispatched for it", section)
        self.assertIn("dispatched no task for any of the 1 goal(s)", section)

    def test_another_runs_task_is_not_counted_for_an_engagement_goal(self):
        """The column answers for this campaign, which is what it says.

        An engagement goal outlives any one run, so a task of run 9 may
        name it too. A report of run 1 that listed run 9's tasks under
        *Worked on by* would be answering a question nobody asked of it.
        """
        goal = queries.create_goal(self.conn, "Reach the domain controller")
        elsewhere = queries.create_task(self.conn, self.other, "their sweep",
                                        "do it", "agent", 1, goal_id=goal)
        queries.update_task(self.conn, elsewhere, "completed", "done")
        mine = queries.create_task(self.conn, self.run_id, "my sweep", "do it",
                                   "agent", 1, goal_id=goal)
        queries.update_task(self.conn, mine, "completed", "done")
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("#%d my sweep" % mine, section)
        self.assertNotIn("their sweep", section)

    def test_a_capped_column_says_how_many_it_is_not_naming(self):
        """A cell holding twenty entries is already long.

        The count is the one thing the column may not get wrong, so a
        capped cell carries the true total rather than reading as the
        whole of the work.
        """
        from software.agent import views

        goal = queries.create_goal(self.conn, "Prove it", run_id=self.run_id)
        for index in range(views.SERVED_CAP + 5):
            task = queries.create_task(self.conn, self.run_id,
                                       "task %d" % index, "d", "agent", 1,
                                       goal_id=goal)
            queries.update_task(self.conn, task, "completed", "done")
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("and 5 more, of %d in all" % (views.SERVED_CAP + 5),
                      section)

    def test_an_engagement_goal_is_marked_as_the_engagements(self):
        queries.create_goal(self.conn, "Reach the domain controller")
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("Reach the domain controller", section)
        self.assertIn("engagement", section.lower())

    def test_another_campaigns_goal_is_not_in_this_report(self):
        queries.create_goal(self.conn, "someone else's campaign",
                            run_id=self.other)
        queries.create_goal(self.conn, "this one's", run_id=self.run_id)
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("this one's", section)
        self.assertNotIn("someone else's campaign", section)

    def test_a_citation_whose_row_is_gone_says_so(self):
        finding = _finding(self.conn, self.run_id)
        goal = queries.create_goal(self.conn, "Prove it", run_id=self.run_id)
        queries.add_citation(self.conn, goal, "finding", finding)
        self.conn.execute("DELETE FROM findings WHERE id = ?", (finding,))
        self.conn.commit()
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("no longer", section.lower())

    def test_a_goal_met_with_nothing_cited_is_written_as_exactly_that(self):
        goal = queries.create_goal(self.conn, "Prove it", run_id=self.run_id)
        queries.update_goal(self.conn, goal, state="met")
        section = self._section(report.render(self.conn, self.run_id))
        self.assertRegex(section.lower(), r"cited by nothing|no row")

    def test_a_campaign_with_neither_kind_gets_no_section(self):
        self.assertNotIn("## Goals", report.render(self.conn, self.run_id))

    def test_a_goal_whose_text_carries_a_pipe_does_not_break_the_table(self):
        # Review Focus 3: the operator's own text, with the three
        # characters that each break a different part of Markdown.
        finding = _finding(self.conn, self.run_id)
        goal = queries.create_goal(
            self.conn,
            "Prove A|B works <now>\nand `then`", run_id=self.run_id,
            note="a note | with a pipe\nand a newline")
        queries.update_goal(self.conn, goal, state="met")
        queries.add_citation(self.conn, goal, "finding", finding)
        section = self._section(report.render(self.conn, self.run_id))
        rows = [line for line in section.splitlines()
                if line.startswith("|")]
        self.assertGreaterEqual(len(rows), 3, section)
        # Split on the pipes Markdown treats as separators: an escaped
        # one is a character in the cell, which is the whole point of
        # escaping it.
        widths = {len(re.split(r"(?<!\\)\|", line)) for line in rows}
        self.assertEqual(len(widths), 1,
                         "the table's rows have %s different column counts: "
                         "%s" % (sorted(widths), rows))
        # The text is still readable: escaped, not dropped.
        self.assertIn("A\\|B", section)
        self.assertIn("<now>", section)
        self.assertNotIn("\nand `then`", section,
                         "a newline in the operator's text reached the "
                         "table and broke the row")

    def test_a_citation_into_another_campaign_names_it(self):
        # An engagement goal's citations reach across campaigns; a cell
        # that did not say which one read as this run's own row.
        finding = _finding(self.conn, self.other, host="10.9.9.9",
                           finding_type="service")
        goal = queries.create_goal(self.conn, "the engagement's")
        queries.add_citation(self.conn, goal, "finding", finding)
        section = self._section(report.render(self.conn, self.run_id))
        self.assertIn("run %d" % self.other, section,
                      "a citation from another campaign does not say "
                      "which: %s" % section)

    def test_a_citation_of_this_run_does_not_repeat_the_run(self):
        finding = _finding(self.conn, self.run_id)
        goal = queries.create_goal(self.conn, "this run's",
                                   run_id=self.run_id)
        queries.add_citation(self.conn, goal, "finding", finding)
        rows = [line for line in
                self._section(report.render(self.conn, self.run_id)
                              ).splitlines() if line.startswith("| ")]
        cite = [line for line in rows if "finding" in line][0]
        self.assertNotIn("run %d)" % self.run_id, cite,
                         "every citation is labelled with the report's own "
                         "run, which says nothing")

    def test_the_section_sits_above_findings(self):
        queries.create_goal(self.conn, "x", run_id=self.run_id)
        body = report.render(self.conn, self.run_id)
        self.assertLess(body.index("## Goals"), body.index("## Findings"))
        self.assertLess(body.index("## Summary"), body.index("## Goals"))


if __name__ == "__main__":
    unittest.main()
