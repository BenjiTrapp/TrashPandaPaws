#!/usr/bin/env python3
"""The bench: what a container can measure, and what it cannot.

There is no device. The human has none -- *"ich habe kein gerät zur Hand
dafür war der Docker Container gedacht"* -- so a container is the bench,
and stage 1 of this design splits into three honest parts:

  * **Measurable, and fully:** the scout's capture and parse cost per
    packet, the document handoff, the beacon's fresh-or-ignore rule, the
    arithmetic, and whether a small model answers in a form the validator
    accepts.
  * **Measurable only as a proxy:** latency. An arm64 container with
    `--cpus` and `--memory` limits approximates the Pi's four cores and
    4 GB, but not an A72's clock -- so every second it reports is
    **optimistic by a factor nobody here can pin down**, and the number is
    a bound rather than a result.
  * **Not measurable at all:** watts and thermals. A container cannot fix
    the absence of a board, and the risk is carried in the design's risk
    table instead of being quietly assumed away.

These tests are about the bench's honesty rather than about any number it
produces: that latency is reported as a bound, that watts and thermals are
named as unmeasurable with the reason, and that a bad model result is
reported as a measurement rather than swallowed.
"""

import json
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import way_out_bench as bench


class TestWhatItWillNotPretendToKnow(unittest.TestCase):
    def test_watts_and_thermals_are_named_as_not_measurable(self):
        self.assertEqual(sorted(bench.NOT_MEASURABLE), ["thermals", "watts"])
        for name, reason in bench.NOT_MEASURABLE.items():
            with self.subTest(name=name):
                self.assertIn("no device", reason.lower())

    def test_they_are_in_the_report(self):
        report = bench.report(packets=20, rounds=20)
        self.assertEqual(report["not_measurable"], bench.NOT_MEASURABLE)

    def test_every_timing_is_marked_as_an_optimistic_bound(self):
        report = bench.report(packets=20, rounds=20)
        for key in ("parse", "handoff", "arithmetic"):
            with self.subTest(key=key):
                self.assertIn("caveat", report[key])
                self.assertIn("optimistic", report[key]["caveat"].lower())

    def test_the_report_is_json(self):
        json.dumps(bench.report(packets=20, rounds=20))


class TestWhatItMeasures(unittest.TestCase):
    def test_it_scratches_outside_tmp_even_where_tmp_is_the_default(self):
        # Forced, because the answer is platform-dependent and the rule is
        # not: macOS puts the default temp directory under /var/folders,
        # Linux puts it at /tmp, and the way-out reader refuses the second.
        # A test that only asked the host would pass on a Mac and measure
        # a disabled feature in the container.
        with mock.patch.object(bench.tempfile, "gettempdir",
                               lambda: "/tmp"):
            root = bench._scratch()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.assertFalse(root == "/tmp" or root.startswith("/tmp/"), root)

    def test_it_scratches_somewhere_the_way_out_reader_accepts(self):
        # The measurement's own first finding: `read_way_out_policy`
        # refuses a state directory under /tmp, and /tmp is the default
        # temp directory on Linux -- so the first container run measured a
        # *disabled* feature and reported the ungated path's numbers. A
        # bench that measures something other than the feature is worse
        # than no bench.
        from software.c2.beacon import read_way_out_policy
        root = bench._scratch()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        policy = read_way_out_policy({"enabled": True, "state_dir": root})
        self.assertTrue(policy["enabled"],
                        "the bench scratches in %r, which the way-out "
                        "reader refuses" % root)

    def test_the_parse_cost_is_per_packet_over_a_replayed_capture(self):
        got = bench.measure_parse(packets=80)
        self.assertEqual(got["packets"], 80)
        self.assertGreater(got["cpu_us_per_packet"], 0)
        # The evidence has to have been read, or the number is the cost of
        # doing nothing.
        self.assertEqual(got["flags"], ["dot1x_seen", "portal_answered"])

    def test_the_replay_exercises_every_parser_including_tls(self):
        # A review found the replay had no TLS frame in it at all, while
        # the design's reading column said "the frames are the five rows
        # of the evidence table". `_sni` is the one parser that walks
        # attacker-supplied length fields, and it was never measured.
        got = bench.measure_parse(packets=400)
        self.assertGreater(got["tls_destinations"], 0,
                           "no TLS handshake was parsed, so the one parser "
                           "that walks length fields was not measured")
        self.assertGreater(got["resolvers"], 0)
        self.assertGreater(got["credentials"], 0)

    def test_the_replay_is_distinct_and_not_seven_frames_in_a_loop(self):
        # The same finding's other half: with the same frames repeating,
        # every dedup list stays length 1 and every pending collection
        # stays size 1, so the number was the looping cost with none of
        # the reading cost that grows. On real traffic the lists fill.
        got = bench.measure_parse(packets=400)
        self.assertGreater(got["tls_destinations"], 1)
        self.assertGreater(got["resolvers"], 1)
        # And the bounds hold, which is what stops the growth the design's
        # risk table claimed the container had measured.
        self.assertIn("pending", got)
        for name, size in got["pending"].items():
            with self.subTest(name=name):
                self.assertLessEqual(size, bench.MAX_PENDING)

    def test_the_handoff_is_a_write_and_a_read(self):
        got = bench.measure_handoff(rounds=10)
        self.assertEqual(got["rounds"], 10)
        self.assertGreater(got["us_per_round"], 0)
        self.assertTrue(got["read_back"])

    def test_a_handoff_that_cannot_be_read_back_is_reported_as_such(self):
        # The field has to be able to say no, or it is decoration: a bench
        # that always reported success would hide the one failure this
        # measurement exists to catch.
        with mock.patch.object(bench.handoff, "read_document",
                               lambda _root: None):
            self.assertFalse(bench.measure_handoff(rounds=3)["read_back"])

    def test_the_fresh_or_ignore_rule_is_checked_rather_than_timed(self):
        got = bench.measure_freshness()
        self.assertTrue(got["a_fresh_document_is_read"])
        self.assertTrue(got["a_stale_document_is_ignored"])
        self.assertTrue(got["a_document_from_the_future_is_ignored"])

    def test_a_broken_freshness_rule_is_reported_as_broken(self):
        # The same requirement as the handoff's: the bench has to be able
        # to report that the rule does **not** hold. A beacon that read
        # every document would be the defect this measurement is for.
        from software.c2.beacon import Beacon
        with mock.patch.object(Beacon, "_way_out_document",
                               lambda self: {"version": 1}):
            got = bench.measure_freshness()
        self.assertFalse(got["a_stale_document_is_ignored"])
        self.assertFalse(got["a_document_from_the_future_is_ignored"])

    def test_the_arithmetic_is_measured_and_its_crossings_reported(self):
        got = bench.measure_arithmetic(rounds=10)
        self.assertGreater(got["us_per_decision"], 0)
        # The ladder, as hours dark, read out of the beacon's own numbers
        # rather than typed here a second time.
        self.assertEqual(sorted(got["crossings"]),
                         ["way_out_borrow", "way_out_identity",
                          "way_out_radio"])
        self.assertLess(got["crossings"]["way_out_borrow"],
                        got["crossings"]["way_out_radio"])
        self.assertLess(got["crossings"]["way_out_radio"],
                        got["crossings"]["way_out_identity"])


class TestTheModelArm(unittest.TestCase):
    def test_with_no_model_named_it_says_it_was_not_run(self):
        got = bench.measure_model(name="")
        self.assertFalse(got["asked"])
        self.assertIn("no model", got["note"].lower())

    def test_a_bad_result_is_a_measurement_and_not_an_error(self):
        # The whole point of the arm: "the model answered something the
        # validator refused" is a finding, and it goes in the report.
        with mock.patch("software.scout.model.ask", lambda *a, **k: None):
            got = bench.measure_model(name="qwen2.5:0.5b")
        self.assertTrue(got["asked"])
        self.assertFalse(got["validated"])
        self.assertGreaterEqual(got["seconds"], 0)
        self.assertIn("optimistic", got["caveat"].lower())

    def test_it_can_be_asked_more_than_once_so_a_ratio_is_reportable(self):
        # The design's model numbers are a ratio -- "the validator
        # accepted nine of twelve" -- and the command written beside them
        # asked once, so a reader following the instructions got one
        # number and no ratio.
        answers = [{"verb": "gsocket", "chose": "model", "argument": "",
                    "p_success": None, "why": ""}, None,
                   {"verb": "portal", "chose": "model", "argument": "",
                    "p_success": None, "why": ""}, None]
        with mock.patch("software.scout.model.ask",
                        side_effect=list(answers)):
            got = bench.measure_model(name="qwen2.5:0.5b", asks=4)
        self.assertEqual(got["asks"], 4)
        self.assertEqual(got["accepted"], 2)
        self.assertEqual(got["verbs"], ["gsocket", "portal"])
        self.assertIn("2 of 4", got["note"])

    def test_an_accepted_answer_reports_what_the_validator_took(self):
        answer = {"verb": "gsocket", "chose": "model", "argument": "",
                  "p_success": 0.6, "why": "nothing answered"}
        with mock.patch("software.scout.model.ask", lambda *a, **k: answer):
            got = bench.measure_model(name="qwen2.5:0.5b")
        self.assertTrue(got["validated"])
        self.assertEqual(got["verb"], "gsocket")
        self.assertEqual(got["p_success"], 0.6)

    def test_a_model_that_cannot_be_reached_is_reported_not_raised(self):
        with mock.patch("software.scout.model.ask",
                        side_effect=OSError("connection refused")):
            got = bench.measure_model(name="qwen2.5:0.5b")
        self.assertTrue(got["asked"])
        self.assertFalse(got["validated"])
        self.assertIn("connection refused", got["note"])


class TestTheCommandLine(unittest.TestCase):
    def test_json_prints_the_report_and_exits_zero(self):
        from io import StringIO
        out = StringIO()
        with mock.patch("sys.stdout", out):
            self.assertEqual(bench.main(["--json", "--packets", "20",
                                         "--rounds", "20"]), 0)
        printed = json.loads(out.getvalue())
        self.assertIn("not_measurable", printed)

    def test_the_default_output_names_what_it_cannot_measure(self):
        from io import StringIO
        out = StringIO()
        with mock.patch("sys.stdout", out):
            bench.main(["--packets", "20", "--rounds", "20"])
        text = out.getvalue()
        self.assertIn("watts", text)
        self.assertIn("thermals", text)
        self.assertIn("optimistic", text.lower())

    def test_the_default_report_prints_the_whole_capture_path(self):
        """The dict gained two keys and this line did not.

        `measure_parse` was split into the parser's own cost and the
        dissection in front of it precisely because the first was being
        read as the whole -- its own docstring says so. The default,
        human-readable report went on printing only the parser's half,
        labelled "us CPU per packet": ~24 µs where `docs/WAY_OUT.md`
        quotes ~122 µs, with neither of the two halves it also quotes
        appearing anywhere in the output. Measured in the bench's own
        arm64 container at `--cpus 4 --memory 4g`.

        Read from the measurement rather than against a literal, so
        this says nothing about how fast the machine running it is.
        """
        from io import StringIO

        got = None
        real = bench._print

        def capture(answer):
            nonlocal got
            got = answer
            real(answer)

        out = StringIO()
        with mock.patch("sys.stdout", out), \
                mock.patch.object(bench, "_print", capture):
            bench.main(["--packets", "60", "--rounds", "20"])
        text = out.getvalue()

        self.assertIsNotNone(got)
        for key, what in (
                ("cpu_us_per_packet_capture_path", "the whole capture path"),
                ("cpu_us_per_packet_dissect", "libpcap's dissection"),
                ("cpu_us_per_packet", "the parser's own half")):
            with self.subTest(key=key):
                self.assertIn(
                    "%.2f" % got["parse"][key], text,
                    "the report does not print %s, which is the number "
                    "the page quotes" % what)
        # **And beside the right words.** Three numbers in one block
        # that merely all appear is a check two of them can be swapped
        # under: the dissection is the larger half -- ~94 µs against
        # ~28 µs, measured -- and reading them the other way round is
        # exactly the misunderstanding the split was made to end.
        self.assertIn(
            "of which %.2f us in libpcap's dissection and %.2f us in the "
            "parser" % (got["parse"]["cpu_us_per_packet_dissect"],
                        got["parse"]["cpu_us_per_packet"]),
            text, "the two halves are printed under each other's labels")


class TestTheParseIsMeasuredAsTheScoutPaysIt(unittest.TestCase):
    """Both halves of the capture path, because the scout pays both.

    This reported `Evidence.observe` alone -- accurately, and labelled
    as such -- and the design read it as the scout's cost per packet
    ("about 2.4% of one core at 1000 packets/s"). The scout's loop is
    `sniff(prn=observe)`, and `sniff` builds a scapy object out of
    libpcap's bytes **before** calling `observe`. Measured over the
    same 4000 frames: ~94 µs for that construction against ~28 µs for
    `observe`, so the published share of a core was understated more
    than fourfold.
    """

    def test_both_halves_are_reported(self):
        answer = bench.measure_parse(200)
        for key in ("cpu_us_per_packet", "cpu_us_per_packet_dissect",
                    "cpu_us_per_packet_capture_path"):
            self.assertIn(key, answer, answer)
            self.assertGreater(answer[key], 0.0, key)
        self.assertAlmostEqual(
            answer["cpu_us_per_packet_capture_path"],
            answer["cpu_us_per_packet"] + answer["cpu_us_per_packet_dissect"],
            places=1,
            msg="the total is not the sum of the halves: %r" % (answer,))

    def test_the_dissection_half_is_not_the_smaller_one(self):
        # The whole reason the reading was wrong: the half that was
        # reported is the smaller of the two. If that ever stops being
        # true the design's sentence has to be re-derived, and this is
        # what would say so.
        answer = bench.measure_parse(400)
        self.assertGreater(
            answer["cpu_us_per_packet_dissect"],
            answer["cpu_us_per_packet"],
            "the dissection is no longer the dominant half, so the "
            "design's reading of these numbers needs re-deriving: %r"
            % (answer,))

    def test_the_readings_still_prove_the_parser_ran(self):
        # The split must not cost what the figure is for: the frames
        # have to be read, not merely counted.
        answer = bench.measure_parse(400)
        self.assertEqual(sorted(answer["flags"]),
                         ["dot1x_seen", "portal_answered"])
        self.assertGreater(answer["resolvers"], 1)
        self.assertGreater(answer["tls_destinations"], 1)


class TestOneRaiseDoesNotHideTheRatio(unittest.TestCase):
    """`note` was latched, and the ratio is the measurement.

    It was assigned inside the loop's `except` and never cleared, and
    the report printed `note or <the ratio>` -- so one transient
    failure out of twelve printed that failure and dropped the
    acceptance ratio, which is what this function exists to measure and
    what the design publishes.
    """

    def test_a_raise_on_one_ask_keeps_the_ratio(self):
        from software.scout import model as model_mod

        calls = {"n": 0}

        def flaky(block, state, tap):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("a transient failure")
            return {"verb": "rediscover", "argument": "", "why": "x",
                    "p_success": None}

        with mock.patch.object(model_mod, "ask", flaky):
            out = bench.measure_model("qwen", "http://127.0.0.1:11434", 5,
                                      asks=3)
        self.assertEqual(out["accepted"], 2)
        self.assertIn("accepted 2 of 3", out["note"], out["note"])
        self.assertIn("ask 2 raised", out["note"], out["note"])

    def test_no_raise_says_only_the_ratio(self):
        from software.scout import model as model_mod

        with mock.patch.object(
                model_mod, "ask",
                lambda *a, **k: {"verb": "rediscover", "argument": "",
                                 "why": "x", "p_success": None}):
            out = bench.measure_model("qwen", "http://127.0.0.1:11434", 5,
                                      asks=3)
        self.assertEqual(out["note"], "the validator accepted 3 of 3")


class TestTheBenchsScratchIsTheSuitesTwin(unittest.TestCase):
    """Two copies of one rule, held to the same answer.

    `software/tests/way_out_scratch.py` and the bench's `_scratch` exist
    for the same measured finding: a state directory under `/tmp` makes
    `read_way_out_policy` refuse the block by name, so a harness that
    used a bare `mkdtemp` measured the feature **disabled** and reported
    the ungated numbers as results. It happened twice -- once to this
    suite (77 CI failures and the rest passing for the wrong reason) and
    once to the bench.

    They are copies because `tools/` is not importable from a test, and
    they already differ in their override, their prefix and the
    exception they raise. The scratch helper's docstring called them
    "the same function", which was false; this is the property that
    actually has to hold of both, so the two cannot drift apart on the
    thing they were written for.
    """

    def test_both_scratch_directories_are_accepted_by_the_reader(self):
        from software.c2.beacon import read_way_out_policy
        from software.tests import way_out_scratch

        made = []

        class Probe(unittest.TestCase):
            def runTest(self):
                pass

        probe = Probe()
        made.append(("the suite's", way_out_scratch.scratch(
            probe, "raccoon-twin-")))
        made.append(("the bench's", bench._scratch()))
        self.addCleanup(probe.doCleanups)
        for whose, where in made:
            with self.subTest(whose=whose):
                self.assertFalse(
                    where.startswith("/tmp/"),
                    "%s scratch is under /tmp, which the reader refuses "
                    "by name: %r" % (whose, where))
                policy = read_way_out_policy({"enabled": True,
                                              "state_dir": where})
                self.assertTrue(
                    policy["enabled"],
                    "%s scratch (%r) is refused, so a harness using it "
                    "measures a disabled feature" % (whose, where))
                self.assertEqual(policy["state_dir"], where)


if __name__ == "__main__":
    unittest.main()
