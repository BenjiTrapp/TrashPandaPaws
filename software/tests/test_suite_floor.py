#!/usr/bin/env python3
"""Each of this feature's test modules says how many tests it holds.

**Because a test that disappears leaves no trace.** `ci.yml` runs
`unittest discover` and reads its exit status, which is the right verdict
and says nothing at all about *how much* was asked. In this repository
that gap cost two review rounds: a rebuild deleted about a hundred tests
from one module along with the code they covered, seventeen of them
turned out to have subjects the code still had, and the suite stayed
green through all of it. Nobody noticed until a mutation run went
looking.

**Per module, and not one total**, for a measured reason: the suite
collects 5,397 tests on this project's development machine and about
6,600 on the CI runner, because some modules skip at import there and
not here. A single floor set low enough for the smaller environment
would sit 1,200 tests below the larger one — and the deletion this
exists to catch was a hundred. A floor that cannot see the event it was
written for is worse than none, because it reads as a guard.

The numbers below are the modules this feature owns, each set a little
under its measured count so that a handful of tests moving between
classes is not a red run on its own. They are **not** a coverage
measure. They are numbers that have to be lowered on purpose, in a
commit, with a reason — which is exactly what was missing when a hundred
tests went out in a refactor.

**Counted by the loader, not scraped from output.** `tools/mutation_check
.py` records what scraping costs: its own `Ran N tests` reader "read a
summary-shaped line a test printed", so every verdict it gave was a
guess. This asks `unittest`'s loader for the collected tests and counts
them, which no printed line can imitate.
"""

import collections
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "software" / "tests"

# Measured counts at the commit that added this file, minus a little:
#
#     test_docs 157   test_nac_bypass 158   test_way_out_rungs 212
#     test_way_out_handoff 145   test_scout 89   test_scout_evidence 72
#     test_way_out_gate 76   test_way_out_identity 45  test_scout_model 33
#     test_egress_policy 44   test_way_out_bench 28   test_egress_decider 27
#     test_way_out_trail 26   test_egress_verbs 22   test_way_out_lab 12
#     test_way_out_figures 10   test_way_out_harness 6
MODULE_FLOORS = {
    "test_docs": 150,
    "test_egress_decider": 25,
    "test_egress_policy": 42,
    "test_egress_verbs": 20,
    "test_nac_bypass": 150,
    "test_scout": 85,
    "test_scout_evidence": 68,
    "test_scout_model": 31,
    "test_way_out_bench": 26,
    "test_way_out_figures": 9,
    "test_way_out_gate": 72,
    "test_way_out_handoff": 140,
    "test_way_out_harness": 5,
    "test_way_out_identity": 42,
    "test_way_out_lab": 11,
    "test_way_out_rungs": 205,
    "test_way_out_trail": 24,
}


def _counts():
    """`{module: how many tests the loader collected}`."""
    found = collections.Counter()
    broken = []
    stack = [unittest.defaultTestLoader.discover(
        start_dir=str(TESTS), top_level_dir=str(ROOT))]
    while stack:
        item = stack.pop()
        if isinstance(item, unittest.TestSuite):
            stack.extend(item)
            continue
        parts = item.id().split(".")
        module = parts[2] if len(parts) > 2 else parts[0]
        found[module] += 1
        if item.__class__.__name__ == "_FailedTest":
            broken.append(item.id())
    return found, broken


class TestNoModuleOfThisFeatureShrinksQuietly(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.counts, cls.broken = _counts()

    def test_every_module_holds_at_least_its_floor(self):
        for module, floor in sorted(MODULE_FLOORS.items()):
            with self.subTest(module):
                self.assertGreaterEqual(
                    self.counts.get(module, 0), floor,
                    "%s collects %d tests and its floor is %d. If tests "
                    "were removed on purpose, lower the floor in the "
                    "same commit and say why; if they were not, "
                    "something was deleted and the suite's exit status "
                    "cannot tell you that"
                    % (module, self.counts.get(module, 0), floor))

    def test_the_loader_reports_no_broken_module(self):
        """An import error is one 'test' that fails, and reads as one.

        `unittest` turns a module it cannot import into a single
        `_FailedTest`, so a whole module going missing costs one failure
        while the count drops by however many tests it held. Named here
        because a floor alone would call that "shrinking" and send the
        reader to the wrong question.
        """
        self.assertEqual(
            sorted(self.broken), [],
            "the loader could not import %d module(s): %s"
            % (len(self.broken), ", ".join(sorted(self.broken))))

    def test_every_floor_names_a_module_that_exists(self):
        # A floor for a module that was renamed or removed guards
        # nothing and reads as if it did.
        for module in sorted(MODULE_FLOORS):
            with self.subTest(module):
                self.assertTrue(
                    (TESTS / ("%s.py" % module)).exists(),
                    "%s has a floor and no file: the floor was left "
                    "behind by a rename" % module)

    def test_no_module_of_this_feature_is_missing_a_floor(self):
        """A new module without a floor is a module nobody is counting.

        The set is this feature's own files, by name: anything matching
        the way out, the scout, the egress decider or this rung. A file
        added to that set without a line in `MODULE_FLOORS` would be
        outside the guard from the day it was written.
        """
        mine = sorted(
            path.stem for path in TESTS.glob("test_*.py")
            if any(mark in path.stem for mark in
                   ("way_out", "scout", "egress", "nac_bypass")))
        self.assertEqual(
            sorted(set(mine) - set(MODULE_FLOORS)), [],
            "these modules belong to this feature and have no floor: %s"
            % ", ".join(sorted(set(mine) - set(MODULE_FLOORS))))

    def test_a_floor_is_not_left_far_behind_its_module(self):
        """A floor nobody raises stops guarding anything.

        The deletion this exists to catch was a hundred tests out of one
        module, so a floor more than that far below its module would
        have let the same commit through.
        """
        for module, floor in sorted(MODULE_FLOORS.items()):
            with self.subTest(module):
                slack = self.counts.get(module, 0) - floor
                self.assertLess(
                    slack, 100,
                    "%s has grown %d tests past its floor of %d, which "
                    "is as large as the deletion this guard was written "
                    "for. Raise it to about %d"
                    % (module, slack, floor,
                       self.counts.get(module, 0) - 10))


if __name__ == "__main__":
    unittest.main()
