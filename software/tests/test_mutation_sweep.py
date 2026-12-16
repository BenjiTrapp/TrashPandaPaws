#!/usr/bin/env python3
"""`tools/mutation_sweep.py`, driven rather than read.

**Why the tool exists, and why it is tested.** Every mutation spec in
this feature's review was written from a hypothesis — "I think this
guard is untested" — and that selection is exactly what a reviewer from
fresh context removes. With that reviewer unavailable (five attempts,
each refused by the model provider), the substitute is a sweep the
*parser* chooses: every guard, comparison and constant answer in a
region. A tool that chooses the work has to be right about what it
chooses, so this drives it against a fixture whose every branch is
known.
"""

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "mutation_sweep.py"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# **Every line of it distinct.** The tool only emits a pattern that
# occurs once in the file -- `mutation_check` requires that -- so a
# fixture with two identical `return False` lines would make the tool
# correctly skip both and this test wrongly call it incomplete.
_FIXTURE = '''"""A file whose branches are known."""


def decide(value, other):
    if not value:
        return False
    if value == other:
        return True
    if value > 3:
        if other:
            return False  # the nested one, with its own indentation
    return True


if __name__ == "__main__":
    decide(1, 2)
'''


class TestWhatTheSweepChooses(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tools import mutation_sweep

        cls.sweep = mutation_sweep
        handle = tempfile.NamedTemporaryFile("w", suffix=".py",
                                             delete=False)
        handle.write(_FIXTURE)
        handle.close()
        cls.path = handle.name
        cls.spec = mutation_sweep.mutations(cls.path, 1, 100, 50)

    @classmethod
    def tearDownClass(cls):
        Path(cls.path).unlink()

    def _names(self):
        return [entry["name"].split(" ", 1)[1] for entry in self.spec]

    def test_it_finds_every_kind_it_claims_to(self):
        kinds = set(self._names())
        for kind in ("a negated guard is inverted",
                     "a comparison is flipped",
                     "a success answer becomes a refusal",
                     "a refusal becomes a success answer"):
            self.assertIn(kind, kinds,
                          "the sweep claims to produce %r and did not: "
                          "%r" % (kind, kinds))

    def test_it_skips_the_module_guard(self):
        """Measured: flipping it hangs the run and yields no verdict.

        `if __name__ == "__main__":` inverted makes the module run its
        `main()` on import, so `mutation_check` reports neither caught
        nor survived. It is a mutation of the file's structure, not of
        its behaviour.
        """
        self.assertFalse(
            [entry for entry in self.spec if "__name__" in entry["find"]],
            "the sweep mutates the module guard, which hangs the run "
            "instead of answering")

    def test_every_pattern_it_emits_occurs_exactly_once(self):
        # `mutation_check` requires it, and a spec that fails there
        # wastes a whole run.
        text = Path(self.path).read_text()
        for entry in self.spec:
            with self.subTest(entry["name"]):
                self.assertEqual(
                    text.count(entry["find"]), 1,
                    "%r is not unique in the file" % entry["find"])
                self.assertNotEqual(entry["find"], entry["replace"])

    def test_every_replacement_still_parses(self):
        """A mutant that cannot be parsed is a run thrown away.

        `mutation_check` has a structural check of its own, but a sweep
        that produced unparseable text would spend a test run per
        mutation finding that out.
        """
        text = Path(self.path).read_text()
        for entry in self.spec:
            with self.subTest(entry["name"]):
                ast.parse(text.replace(entry["find"], entry["replace"], 1))

    def test_it_stays_inside_the_region_it_is_given(self):
        narrow = self.sweep.mutations(self.path, 5, 6, 50)
        self.assertTrue(narrow, "a region with a guard in it produced "
                                "nothing")
        for entry in narrow:
            line = int(entry["name"].split(" ")[0].lstrip("L"))
            self.assertTrue(5 <= line <= 6,
                            "%s is outside the region asked for"
                            % entry["name"])

    def test_the_limit_is_honoured(self):
        self.assertEqual(len(self.sweep.mutations(self.path, 1, 100, 2)), 2)

    def test_it_runs_from_the_command_line_and_prints_a_spec(self):
        done = subprocess.run(
            [sys.executable, str(TOOL), self.path, "1", "100", "50"],
            capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(done.returncode, 0, done.stderr)
        spec = json.loads(done.stdout)
        self.assertEqual(len(spec), len(self.spec))
        self.assertIn("mutations between lines", done.stderr,
                      "the count goes to stdout, where it would corrupt "
                      "the spec")


if __name__ == "__main__":
    unittest.main()
