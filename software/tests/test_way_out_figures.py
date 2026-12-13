"""The way out's figures, held against the code they describe.

**Because a number drawn into a picture goes stale silently.** This
page's prose is pinned sentence by sentence in `test_docs.py`, for the
reason that file states: "a review inverted six of this page's bold
claims one at a time and nothing went red". A figure is worse than a
sentence in that respect -- nobody re-reads an SVG -- and the ladder's
figure states five numbers that have each been changed during this
feature's review: `points_per_hour`, `points_max`, `risk_coefficient`,
`ev_threshold`, and the three rows' own probabilities.

So the figures are generated, and this module regenerates them and
compares. It also checks that the page still embeds each one: a figure
nothing shows is a file that rots.
"""

import os
import re
import subprocess
import sys
import unittest
import xml.dom.minidom
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "WAY_OUT.md"
FIGURES = ROOT / "docs" / "figures"
TOOL = ROOT / "tools" / "make_way_out_figures.py"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestTheFiguresMatchTheCode(unittest.TestCase):

    def test_the_tool_says_they_are_current(self):
        done = subprocess.run(
            [sys.executable, str(TOOL), "--check"],
            cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(
            done.returncode, 0,
            "a figure on disk no longer matches the code it is derived "
            "from -- run `python3 tools/make_way_out_figures.py`:\n%s%s"
            % (done.stdout, done.stderr))

    def test_every_figure_is_shown_on_the_page(self):
        said = PAGE.read_text()
        for figure in sorted(FIGURES.glob("way_out_*.svg")):
            self.assertIn(
                "figures/%s" % figure.name, said,
                "%s is in the repository and nothing shows it, so "
                "nobody will notice when it goes wrong" % figure.name)

    def test_every_figure_shown_on_the_page_exists(self):
        for name in re.findall(r"\(figures/([A-Za-z0-9_.-]+)\)",
                               PAGE.read_text()):
            self.assertTrue((FIGURES / name).exists(),
                            "the page shows figures/%s and it is not "
                            "in the repository" % name)

    def test_each_figure_is_well_formed_and_carries_a_description(self):
        for figure in sorted(FIGURES.glob("*.svg")):
            text = figure.read_text()
            xml.dom.minidom.parseString(text)   # raises if it is not
            self.assertIn("<title", text,
                          "%s has no title, so a reader who cannot see "
                          "it is told nothing" % figure.name)
            self.assertIn("<desc", text, figure.name)
            self.assertIn("prefers-color-scheme", text,
                          "%s has one palette, so it is unreadable in "
                          "one of the two themes" % figure.name)


class TestTheLaddersFigureStatesTheArithmetic(unittest.TestCase):
    """The hours are the design's backbone, so they are checked as hours.

    `--check` would catch a changed constant by comparing whole files,
    and a whole-file comparison cannot say *what* went wrong. These
    recompute the gate and read the answer out of the figure.
    """

    def _ladder(self):
        return (FIGURES / "way_out_ladder.svg").read_text()

    def test_each_rungs_hour_is_the_gate_evaluated(self):
        from software.c2 import beacon

        defaults = beacon._WAY_OUT_DEFAULTS
        per_hour = float(defaults["points_per_hour"])
        cap = float(defaults["points_max"])
        coefficient = float(defaults["risk_coefficient"])
        threshold = float(defaults["ev_threshold"])

        said = [int(hour) for hour in
                re.findall(r"opens after (\d+) h", self._ladder())]
        want = []
        for rung in sorted(beacon._WAY_OUT_ROW_OF):
            _points, success, detect = beacon._WAY_OUT_ROWS[
                beacon._WAY_OUT_ROW_OF[rung]]
            for hour in range(0, 241):
                if (min(cap, hour * per_hour) * success
                        - coefficient * detect > threshold):
                    want.append(hour)
                    break
        self.assertEqual(
            said, want,
            "the figure's hours are not what the inequality answers "
            "against the shipped defaults")

    def test_the_hours_rise_with_the_detection_probability(self):
        # **The ordering is the design**, not a list: a louder rung may
        # never open before a quieter one, and the figure is where a
        # reader checks that at a glance.
        from software.c2 import beacon

        hours = [int(hour) for hour in
                 re.findall(r"opens after (\d+) h", self._ladder())]
        detects = [beacon._WAY_OUT_ROWS[beacon._WAY_OUT_ROW_OF[rung]][2]
                   for rung in sorted(beacon._WAY_OUT_ROW_OF)]
        self.assertEqual(hours, sorted(hours),
                         "a louder rung opens before a quieter one")
        self.assertEqual(detects, sorted(detects),
                         "the rows are no longer in order of how loud "
                         "they are, so the figure's claim is false")

    def test_the_figure_names_the_one_shot_rung(self):
        said = self._ladder()
        self.assertIn("one-shot", said)
        self.assertIn("not reversible", said,
                      "the figure does not say which rung cannot be "
                      "taken back")

    def test_the_gate_itself_is_written_out(self):
        from software.c2 import beacon

        said = self._ladder()
        self.assertIn("p(detect)", said)
        self.assertIn(str(int(beacon._WAY_OUT_DEFAULTS[
            "risk_coefficient"])), said,
            "the figure states the inequality without its coefficient")


class TestTheOtherTwoFiguresStayTrue(unittest.TestCase):

    def test_the_stage_figure_names_the_freshness_window(self):
        from software.c2 import beacon

        said = (FIGURES / "way_out_stages.svg").read_text()
        self.assertIn(
            "%d s" % beacon._WAY_OUT_DEFAULTS["document_max_age_seconds"],
            said,
            "the figure's freshness window is not the shipped one")
        self.assertIn("off by default", said,
                      "the figure does not say the model ships off")

    def test_the_rung_four_figure_names_the_reconcile_interval(self):
        from software import nac_bypass

        said = (FIGURES / "way_out_rung4.svg").read_text()
        self.assertIn("every %d s" % nac_bypass._NAC_RECONCILE_EVERY, said,
                      "the figure's reconcile interval is not the code's")
        self.assertIn("OWN MAC", said,
                      "the figure no longer says the bridge keeps its "
                      "own MAC, which is the correction the whole "
                      "rebuild was for")


if __name__ == "__main__":
    unittest.main()
