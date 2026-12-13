"""`tools/mutation_check.py` -- the instrument, held to its own rules.

**Why this file exists.** Six independent audits of that tool each found
it unsound, and five of the six found the *same* defect in a different
place: a verdict read from text or from an exit status that a test can
produce for reasons of its own. Every round the hole was moved rather
than closed -- the status, then `stderr + stdout` with a last-match
scrape, then stderr alone, then a shutdown hook on stderr.

The reviewer who found the sixth named the structural cause: the file
had no test. An instrument whose verdicts are the evidence for "every
new test demonstrably kills a mutation" is load-bearing for this
branch's whole claim, and it was the only load-bearing module here with
nothing holding it.

So this file holds the tool to the four rules it states about itself:

  * a verdict comes from a test's verdict, never from an exit status
    (`tools/mutation_check.py`'s own bold line);
  * `caught`, `SURVIVED` and `NO VERDICT` each mean one thing, and a run
    that executed no assertion may print none of them;
  * the exit status answers "did the instrument reach a verdict for
    every entry", and nothing else;
  * the target comes back byte-identical, and the recovery copy for a
    run the process did not survive is not destroyed by the next one.

Each test drives the real tool as a subprocess against a throwaway
package, because what is under test is the *answer a reviewer reads* and
not an internal.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
INSTRUMENT = REPO_ROOT / "tools" / "mutation_check.py"


class InstrumentCase(unittest.TestCase):
    """A throwaway package, and the tool run against it for real."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = pathlib.Path(scratch.name)
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "__init__.py").write_text("")
        shutil.copy(INSTRUMENT, self.root / "mutation_check.py")

    def module(self, name, text):
        (self.root / "pkg" / (name + ".py")).write_text(text)

    def target(self, text, name="sut.py"):
        path = self.root / "pkg" / name
        path.write_text(text)
        return path

    def spec(self, entries):
        path = self.root / "spec.json"
        path.write_text(json.dumps(
            [{"name": name, "find": find, "replace": replace}
             for name, find, replace in entries]))
        return path

    def measure(self, target, selection, entries, timeout=None,
                limit=300):
        """Run the tool and return `(exit status, what it printed)`."""
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        if timeout is not None:
            environment["MUTATION_CHECK_TIMEOUT"] = str(timeout)
        else:
            environment.pop("MUTATION_CHECK_TIMEOUT", None)
        done = subprocess.run(
            [sys.executable, "-B", str(self.root / "mutation_check.py"),
             str(pathlib.Path(target).relative_to(self.root)),
             selection, str(self.spec(entries).relative_to(self.root))],
            cwd=str(self.root), capture_output=True, text=True, timeout=limit,
            env=environment)
        return done.returncode, done.stdout + done.stderr

    def sidecars(self):
        return sorted(str(path.name) for path
                      in self.root.rglob("*.mutation-backup"))

    def said_about(self, name, output):
        """The one verdict line for the mutation called `name`.

        **Not a search of the whole output**, which is how the first
        draft of this file failed: `assertNotIn("caught", output)`
        matched the summary's `0 caught, 1 survived` and reported the
        tool had said `caught` when it had said `SURVIVED`. That is "an
        assertion that is a substring of its own negation" -- the
        species this branch's review keeps finding -- committed in the
        test written to catch it.
        """
        lines = [line for line in output.splitlines()
                 if line.strip().startswith(name)]
        self.assertEqual(len(lines), 1,
                         "expected exactly one verdict line for %r in:\n%s"
                         % (name, output))
        return lines[0]


class TestAVerdictNeverComesFromAnExitStatus(InstrumentCase):
    """The rule the file states in bold, which it broke for six rounds."""

    def test_a_passing_run_that_exits_non_zero_is_not_caught(self):
        # The sixth audit's finding, reproduced: every assertion passes,
        # `unittest` prints `OK`, and the interpreter exits **120**
        # failing to flush a stream at shutdown. Read from the status
        # alone that is `caught` -- the strongest claim the tool makes
        # -- about a run in which nothing failed.
        target = self.target(
            "def answer():\n"
            "    return 1\n")
        # **A byte left in the buffer, and the close only under the
        # mutant.** The first version of this test closed fd 1
        # unconditionally and wrote nothing first -- so the buffer was
        # empty, CPython exited **0**, and the test passed against a
        # status-reading instrument as happily as against a fixed one.
        # Measured: `close` alone gives rc 0, `write` then `close` gives
        # rc 120, and `flush` then `close` gives rc 0 again. It was the
        # one test in this suite whose failure is the evidence for six
        # rounds of work, and it could not fail.
        #
        # Conditional on the mutated value, so the baseline stays green
        # and only the mutant's run exits 120.
        self.module("test_it", (
            "import os\n"
            "import sys\n"
            "import unittest\n"
            "\n"
            "from pkg.sut import answer\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_answer_is_a_number(self):\n"
            "        # True either way, so the mutation changes no\n"
            "        # verdict: the honest answer is SURVIVED.\n"
            "        self.assertIsInstance(answer(), int)\n"
            "        if answer() != 1:\n"
            "            # Buffered and never flushed, then the\n"
            "            # descriptor goes: CPython exits 120 at\n"
            "            # shutdown while unittest has said OK.\n"
            "            sys.stdout.write('x')\n"
            "            os.close(sys.stdout.fileno())\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the answer changes", "    return 1", "    return 2")])
        verdict = self.said_about("the answer changes", said)
        self.assertNotIn("caught", verdict,
                         "a run in which every test passed was reported as "
                         "caught:\n%s" % said)
        self.assertIn("SURVIVED", verdict,
                      "the honest answer is SURVIVED:\n%s" % said)
        self.assertEqual(status, 0, said)

    def test_a_real_failure_is_still_caught(self):
        # The other direction, so the test above cannot be satisfied by
        # a tool that never says `caught`.
        target = self.target(
            "def answer():\n"
            "    return 1\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "from pkg.sut import answer\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_answer_is_one(self):\n"
            "        self.assertEqual(answer(), 1)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the answer changes", "    return 1", "    return 2")])
        verdict = self.said_about("the answer changes", said)
        self.assertIn("caught", verdict, said)
        self.assertNotIn("SURVIVED", verdict, said)
        self.assertEqual(status, 0, said)


class TestARunThatExecutedNothingSaysSo(InstrumentCase):
    """`NO VERDICT` and the refusals, each for its own reason."""

    def test_a_selection_whose_tests_all_skip_measures_nothing(self):
        target = self.target("def width():\n    return 7\n")
        self.module("test_skipped", (
            "import unittest\n"
            "\n"
            "\n"
            "@unittest.skipIf(True, 'not here')\n"
            "class TestSkipped(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_skipped",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("skipped", said.lower(), said)
        self.assertIn("nothing measured", said, said)
        self.assertEqual(status, 1, said)

    def test_a_forged_summary_on_stdout_does_not_make_a_baseline_green(self):
        # Audit five: `stderr + stdout` with a last-match scrape read a
        # summary-shaped line a test printed to **stdout** in preference
        # to `unittest`'s own.
        self._forged("sys.stdout")

    def test_a_forged_summary_on_stderr_does_not_make_a_baseline_green(self):
        # Audit six: moving the scrape to stderr alone moved the same
        # hole to a shutdown hook writing there. Both are gone only
        # because nothing is scraped any more, so both directions are
        # held.
        self._forged("sys.stderr")

    def _forged(self, stream):
        target = self.target("def width():\n    return 7\n")
        self.module("test_forged", (
            "import sys\n"
            "import unittest\n"
            "\n"
            "\n"
            "def setUpModule():\n"
            "    %s.write('Ran 99 tests in 0.001s\\n\\nOK\\n')\n"
            "    %s.flush()\n"
            "\n"
            "\n"
            "@unittest.skipIf(True, 'not here')\n"
            "class TestSkipped(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        self.assertTrue(True)\n" % (stream, stream)))
        status, said = self.measure(
            target, "pkg.test_forged",
            [("the width changes", "    return 7", "    return 8")])
        self.assertNotIn("99 tests", said,
                         "the tool believed a summary a test printed:\n%s"
                         % said)
        self.assertIn("nothing measured", said, said)
        self.assertEqual(status, 1, said)

    def test_a_mutation_the_selection_cannot_import_reaches_no_verdict(self):
        # **The unbuildable arm, reached on a mutation.** Naming a
        # module that does not exist exercises it only on the baseline,
        # where every refusal looks alike -- so reading `unbuildable` as
        # `failed` survived that test. And a mutation that makes the
        # *target* raise at import is caught earlier, by the import
        # probe, which answers `NO VERDICT` for its own reason.
        #
        # So: the target still imports cleanly (the probe passes) and
        # the mutation removes the **name the test module imports at top
        # level**, which leaves `loadTestsFromNames` unable to build the
        # selection. Read as `failed`, that prints `caught` for a run in
        # which no assertion executed.
        target = self.target("def width():\n    return 7\n")
        self.module("test_top_level", (
            "import unittest\n"
            "\n"
            "from pkg.sut import width\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_top_level",
            [("the name the test imports is gone", "def width():",
              "def breadth():")])
        verdict = self.said_about("the name the test imports is gone", said)
        self.assertIn("NO VERDICT", verdict, said)
        self.assertNotIn("caught", verdict, said)
        self.assertIn("could not be built", verdict, said)
        self.assertEqual(status, 1, said)

    def test_a_selection_naming_nothing_is_refused(self):
        target = self.target("def width():\n    return 7\n")
        status, said = self.measure(
            target, "pkg.test_that_does_not_exist",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("nothing measured", said, said)
        # **The reason, not only the refusal.** With `loader.errors`
        # ignored, `loadTestsFromNames` builds a synthetic `_FailedTest`
        # that runs and errors, so the baseline is "not green" with one
        # test and the refusal still appears -- the distinction the
        # rewrite singles out by name was satisfied by the broken path.
        self.assertIn("could not be built", said, said)
        self.assertNotIn("no test ran", said, said)
        self.assertEqual(status, 1, said)

    def test_a_mutation_that_is_not_python_reaches_no_verdict(self):
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("a syntax error", "    return 7", "    return return")])
        verdict = self.said_about("a syntax error", said)
        self.assertIn("NO VERDICT", verdict, said)
        self.assertNotIn("caught", verdict, said)
        # The *compile* check, named: with `_compiles` fed the original
        # text the broken file is written and the **import probe**
        # answers `NO VERDICT` instead -- the same word from a different
        # guard, so the word alone does not pin this one.
        self.assertIn("not Python", verdict, said)
        self.assertEqual(status, 1, said)

    def test_a_mutation_that_changes_nothing_is_refused(self):
        # It applies cleanly, compiles, and the tests pass -- so it read
        # `SURVIVED`, which a reviewer reads as "no test covers this
        # line" about a line that was never changed.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("a no-op", "    return 7", "    return 7")])
        verdict = self.said_about("a no-op", said)
        self.assertIn("NO-OP", verdict, said)
        self.assertNotIn("SURVIVED", verdict, said)
        self.assertEqual(status, 1, said)

    def test_a_child_that_dies_without_answering_reaches_no_verdict(self):
        # **The rewrite's core, and it had no test.** The whole design
        # is "the child reports its own verdict; a child that dies
        # before writing it leaves no document, which is `unusable`" --
        # and `return "unusable", "the run reached no verdict"` could be
        # changed to `"passed"` without any test noticing. Measured
        # ways in: `os._exit()` in a test, `sys.exit()` in
        # `setUpModule`.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import os\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"
            "        # Straight out, so nothing writes the document.\n"
            "        os._exit(0)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("reached no verdict", said, said)
        self.assertNotIn("caught", said.replace("0 caught", ""), said)
        self.assertEqual(status, 1, said)

    def test_a_setup_that_raises_is_not_a_caught_mutation(self):
        # `setUpModule` raising reports `{"tests": 0, "errors": 1,
        # "successful": false}` -- measured -- so without the
        # zero-tests guard it falls through to `failed` and prints
        # `caught` over a run in which **no assertion executed**. That
        # is the exact class this tool exists to refuse, and
        # `if ran == 0:` could be changed to `if ran < 0:` invisibly.
        target = self.target("def width():\n    return 7\n")
        self.module("test_setup_boom", (
            "import unittest\n"
            "\n"
            "\n"
            "def setUpModule():\n"
            "    raise RuntimeError('the fixture is broken')\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_setup_boom",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("no test ran", said, said)
        self.assertIn("nothing measured", said, said)
        self.assertEqual(status, 1, said)

    def test_the_verdict_path_is_not_in_the_childs_environment(self):
        # **Named for what it holds, which is less than it used to
        # claim.** It was `test_a_test_cannot_forge_the_verdict`, and
        # the tool's own comment says the opposite in bold: "This is
        # not a boundary. Under `-c` these globals are `__main__`'s, so
        # a hostile test in the selection can still reach
        # `destination`." On Linux `/proc/self/environ` also still
        # carries the initial block after `os.environ.pop`. What this
        # pins is the one door that *is* shut -- `os.environ` -- which
        # is what stops a test reaching the document by accident.
        # A test whose name asserts a property its subject disclaims is
        # the species of eight rounds, one level down.
        target = self.target("def width():\n    return 7\n")
        self.module("test_forger", (
            "import json\n"
            "import os\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        where = os.environ.get('MUTATION_CHECK_VERDICT')\n"
            "        if where:\n"
            "            with open(where, 'w') as handle:\n"
            "                json.dump({'outcome': 'ran', 'tests': 9,\n"
            "                           'failures': 0, 'errors': 0,\n"
            "                           'skipped': 0,\n"
            "                           'successful': True}, handle)\n"
            "            os._exit(0)\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_forger",
            [("the width changes", "    return 7", "    return 8")])
        self.assertNotIn("9 tests", said,
                         "a test wrote the verdict document and the tool "
                         "believed it:\n%s" % said)
        # With the path taken out of the environment the forger's branch
        # never runs, so its real assertion stands and the mutation is
        # genuinely caught. That is the right answer, and it is the
        # opposite of what the forgery produced.
        verdict = self.said_about("the width changes", said)
        self.assertIn("caught", verdict, said)
        self.assertEqual(status, 0, said)

    def test_a_pattern_that_matches_twice_is_refused(self):
        target = self.target("def width():\n    return 7\n\n\n"
                             "def height():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_both(self):\n"
            "        from pkg.sut import height, width\n"
            "        self.assertEqual((width(), height()), (7, 7))\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("ambiguous", "    return 7", "    return 8")])
        self.assertIn("NOT UNIQUE", said, said)
        self.assertEqual(status, 1, said)


class TestTheChildBehavesLikeUnittestItself(InstrumentCase):
    """`_RUNNER` runs the selection; it must not run it differently.

    The verdict path no longer scrapes anything, which closed six
    rounds of the same defect -- but it replaced `python -m unittest`
    with `python -c <_RUNNER>`, and the two are not the same program. A
    review measured two divergences that both land on the dangerous
    side, turning a passing selection into a `failed` one and therefore
    into a false `caught`:

      * `sys.path[0]` is the absolute cwd under `-m` and `""` under
        `-c`, resolved at each import -- so a test that `chdir`s breaks
        a later lazy import here and not there;
      * `unittest.main` sets `warnings="default"` and a bare
        `TextTestRunner` leaves the interpreter's filters -- so a test
        asserting a recorded `DeprecationWarning` passes there and
        fails here.
    """

    def test_a_test_that_chdirs_does_not_break_a_later_import(self):
        target = self.target("def width():\n    return 7\n")
        # **A top-level module, not a submodule.** `pkg` is already
        # imported by the time a test runs and its `__path__` is
        # absolute, so `pkg.anything` resolves whatever the cwd is --
        # which is why the first version of this test passed with
        # `sys.path[0]` left as `-c` sets it. A module found through
        # `sys.path` itself is the one that shows the difference.
        (self.root / "sidekick.py").write_text("VALUE = 7\n")
        self.module("test_chdir", (
            "import os\n"
            "import tempfile\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"
            "        here = os.getcwd()\n"
            "        try:\n"
            "            os.chdir(tempfile.gettempdir())\n"
            "            import sidekick\n"
            "            self.assertEqual(sidekick.VALUE, 7)\n"
            "        finally:\n"
            "            os.chdir(here)\n"))
        status, said = self.measure(
            target, "pkg.test_chdir",
            [("the width changes", "    return 7", "    return 8")])
        # The mutation is genuinely caught by the first assertion; what
        # must not happen is the baseline failing on the import.
        self.assertIn("baseline green", said, said)
        self.assertEqual(status, 0, said)

    def test_a_recorded_warning_behaves_as_it_does_under_unittest(self):
        target = self.target("def width():\n    return 7\n")
        self.module("test_warned", (
            "import warnings\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"
            "        # **No `simplefilter` of its own**, which is what\n"
            "        # makes this depend on the runner: `unittest.main`\n"
            "        # sets warnings='default', so a DeprecationWarning\n"
            "        # is recorded; with the interpreter's filters it is\n"
            "        # ignored and this assertion fails -- and a failing\n"
            "        # test reads as `caught`. The first version called\n"
            "        # `simplefilter('always')` and so passed either\n"
            "        # way.\n"
            "        with warnings.catch_warnings(record=True) as seen:\n"
            "            warnings.warn('x', DeprecationWarning)\n"
            "        self.assertEqual(len(seen), 1)\n"))
        status, said = self.measure(
            target, "pkg.test_warned",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("baseline green", said, said)
        self.assertEqual(status, 0, said)

    def test_the_same_selection_gives_the_same_count_as_unittest(self):
        # The plainest version of the property: whatever `_RUNNER`
        # collects, `python -m unittest` collects too.
        target = self.target("def width():\n    return 7\n")
        self.module("test_three", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"
            "\n"
            "    def test_b(self):\n"
            "        self.assertTrue(True)\n"
            "\n"
            "    def test_c(self):\n"
            "        self.assertTrue(True)\n"))
        status, said = self.measure(
            target, "pkg.test_three",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("baseline green (3 tests)", said, said)
        done = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "pkg.test_three"],
            cwd=str(self.root), capture_output=True, text=True, timeout=120)
        self.assertIn("Ran 3 tests", done.stderr, done.stderr)
        self.assertEqual(status, 0, said)


class TestTheRulesTheDocstringStates(InstrumentCase):
    """The file's own documented rules, each with a test.

    Found by running the instrument on itself: twelve of twenty-eight
    self-mutations survived, and five of the survivors were rules this
    file argues for at length -- including its **first** ("a pattern
    that is not in the file is refused"), the round-43 fix (the
    per-mutation import probe, whose absence produced a false `caught`)
    and `MUTATION_CHECK_TIMEOUT`, which the previous round added
    *because* "untestable, not merely untested" was the objection, and
    then did not test.
    """

    def test_a_pattern_that_is_not_in_the_file_is_refused(self):
        # The docstring's first rule. `NOT UNIQUE` and `NO-OP` each had
        # a test; `NOT FOUND` had none, and `found != 1` → `found > 1`
        # printed `SURVIVED` at exit 0 for a `find` string with a typo
        # in it -- which reads as "no test covers this line" about a
        # line nobody changed.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("a find string with a typo", "    retrun 7", "    return 8")])
        self.assertIn("NOT FOUND", said, said)
        self.assertNotIn("SURVIVED", said, said)
        self.assertEqual(status, 1, said)

    def test_a_mutation_that_breaks_the_import_reaches_no_verdict(self):
        # **Round 43's defect, and the probe that fixed it.** A mutation
        # that compiles and then raises at import leaves `_compiles`
        # satisfied and no assertion executed -- and the per-mutation
        # probe is the only thing that sees it. Disabling the probe
        # printed `caught`.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("valid Python that raises at import", "def width():",
              "NOT_A_NAME\n\n\ndef width():")])
        verdict = self.said_about("valid Python that raises at import", said)
        self.assertIn("NO VERDICT", verdict, said)
        self.assertIn("will not import", verdict, said)
        self.assertNotIn("caught", verdict, said)
        self.assertEqual(status, 1, said)

    def test_a_hanging_mutation_is_not_a_caught_one(self):
        # "A hang is not an assertion. It may well *be* the mutation's
        # effect -- an infinite loop is a defect a test should catch --
        # but this tool cannot tell that from a slow machine." No test
        # held it, and `return "unusable"` → `return "failed"` printed
        # `caught` for a run that never finished.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("an endless loop", "    return 7",
              "    import time\n    time.sleep(30)\n    return 7")],
            timeout=3, limit=120)
        verdict = self.said_about("an endless loop", said)
        self.assertIn("NO VERDICT", verdict, said)
        self.assertIn("no verdict in 3s", verdict, said)
        self.assertNotIn("caught", verdict, said)
        self.assertEqual(status, 1, said)

    def test_the_timeout_comes_from_the_environment(self):
        # `MUTATION_CHECK_TIMEOUT` was added to make the hang rule
        # reachable through the only entry point, and nothing read it
        # back: `timeout=timeout` → `600`, `if timeout < 1` → `< -1`,
        # and the `except ValueError` all survived.
        target = self.target("def width():\n    return 7\n")
        self.module("test_slow", (
            "import time\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        time.sleep(4)\n"
            "        self.assertEqual(width(), 7)\n"))
        spec = [("the width changes", "    return 7", "    return 8")]
        # Below the test's own cost, so even the baseline cannot finish.
        status, said = self.measure(target, "pkg.test_slow", spec,
                                    timeout=1, limit=120)
        self.assertIn("no verdict in 1s", said, said)
        self.assertEqual(status, 1, said)
        # And a value it cannot use is refused rather than ignored.
        for bad in ("nonsense", "0", "-5"):
            with self.subTest(timeout=bad):
                status, said = self.measure(target, "pkg.test_slow", spec,
                                            timeout=bad, limit=120)
                self.assertEqual(status, 2, said)
                self.assertIn("MUTATION_CHECK_TIMEOUT", said, said)

    def test_a_target_it_cannot_name_as_a_module_is_refused(self):
        # "Refused, not noted." The first form printed ", import not
        # probed" and carried on -- and with the probe uncalibrated the
        # per-mutation probe is skipped, so round 43's false `caught`
        # came straight back for any target this cannot name. A
        # reviewer invoking the tool from anywhere but the root got the
        # weaker instrument silently.
        # A `.py` file whose path cannot be a dotted module name, which
        # is what `_importable` builds from it: a hyphen is not an
        # identifier, so `import pkg.not-a-module` is a syntax error and
        # the probe cannot be calibrated.
        odd = self.target("def width():\n    return 7\n",
                          name="not-a-module.py")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_it(self):\n"
            "        self.assertTrue(True)\n"))
        status, said = self.measure(
            odd, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("COULD NOT BE CALIBRATED", said, said)
        self.assertIn("nothing is measured", said, said)
        self.assertNotIn("SURVIVED", said, said)
        self.assertEqual(status, 1, said)

    def test_a_target_whose_import_outlasts_the_deadline_says_so(self):
        # `_importable` answered `None` for a timeout, and both callers
        # printed "the target is not importable" / "the mutated module
        # will not import" -- false for an import that was merely slow,
        # and it sent a reviewer looking for a broken module.
        target = self.target(
            "import time\n"
            "time.sleep(6)\n"
            "\n"
            "\n"
            "def width():\n"
            "    return 7\n")
        # **The selection must not import the target**, or the baseline
        # verdict -- which runs before the probe -- is what times out
        # and the probe is never reached. The probe is a *bare* import,
        # so it is the only thing the sleep delays.
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_something_else(self):\n"
            "        self.assertTrue(True)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")],
            timeout=2, limit=120)
        self.assertIn("DID NOT FINISH", said, said)
        self.assertNotIn("not importable", said, said)
        self.assertIn("MUTATION_CHECK_TIMEOUT", said, said)
        self.assertEqual(status, 1, said)

    def test_a_target_outside_the_working_directory_is_refused(self):
        # **The `None` arm, which no test reached.** `_importable`
        # builds a dotted module name with `relative_to(cwd)`, and for a
        # target outside the working directory that raises `ValueError`
        # -- the arm whose own prose says "skipping the check is how
        # round 43's false `caught` came back for every target this
        # cannot name as a module, which is every target when the tool
        # is run from anywhere but the repository root." Every other
        # test keeps the target under `cwd`, so `return True` there
        # survived.
        outside = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(outside), True)
        target = outside / "sut.py"
        target.write_text("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_it(self):\n"
            "        self.assertTrue(True)\n"))
        done = subprocess.run(
            [sys.executable, "-B", str(self.root / "mutation_check.py"),
             str(target), "pkg.test_it",
             str(self.spec([("the width changes", "    return 7",
                             "    return 8")]).relative_to(self.root))],
            cwd=str(self.root), capture_output=True, text=True, timeout=300,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        said = done.stdout + done.stderr
        self.assertIn("COULD NOT BE CALIBRATED", said, said)
        self.assertIn("not importable as a module from", said, said)
        self.assertNotIn("SURVIVED", said, said)
        self.assertEqual(done.returncode, 1, said)
        self.assertEqual(target.read_text(),
                         "def width():\n    return 7\n")

    def test_a_target_whose_import_is_not_idempotent_is_refused(self):
        # "Asked **twice**, because one sample is not a calibration: a
        # target whose import is not idempotent -- it writes a file,
        # binds a socket, starts a thread -- answers True then False."
        # Nothing drove it, so skipping the second ask survived.
        target = self.target(
            "import os\n"
            "\n"
            "_MARK = os.path.join(os.path.dirname(__file__), 'imported')\n"
            "if os.path.exists(_MARK):\n"
            "    raise RuntimeError('a second import is not the first')\n"
            "open(_MARK, 'a').close()\n"
            "\n"
            "\n"
            "def width():\n"
            "    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_it(self):\n"
            "        self.assertTrue(True)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("NOT REPEATABLE", said, said)
        self.assertNotIn("SURVIVED", said, said)
        self.assertEqual(status, 1, said)

    def test_a_second_ask_that_times_out_names_the_deadline(self):
        # The third caller of `_importable`. `"slow"` was folded into
        # `is not True` at the repeatability probe while the other two
        # sites each had their own sentence -- so a target whose import
        # sits near the deadline was reported as **not idempotent**,
        # sending a reviewer after a socket bind in a module that was
        # merely slow.
        target = self.target(
            "import os\n"
            "import time\n"
            "\n"
            "_MARK = os.path.join(os.path.dirname(__file__), 'asked')\n"
            "if os.path.exists(_MARK):\n"
            "    time.sleep(8)\n"
            "open(_MARK, 'a').close()\n"
            "\n"
            "\n"
            "def width():\n"
            "    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_it(self):\n"
            "        self.assertTrue(True)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")],
            timeout=3, limit=180)
        self.assertIn("SECOND ASK", said, said)
        self.assertIn("MUTATION_CHECK_TIMEOUT", said, said)
        self.assertNotIn("NOT REPEATABLE", said, said)
        self.assertEqual(status, 1, said)

    def test_a_mutation_whose_import_hangs_names_the_deadline(self):
        # The per-mutation `"slow"` sentence. The existing hang test
        # puts the sleep inside a function body, so the *import* is fast
        # and the hang lands in `_verdict` instead.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_it(self):\n"
            "        self.assertTrue(True)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the import sleeps", "def width():",
              "import time\ntime.sleep(8)\n\n\ndef width():")],
            timeout=3, limit=180)
        verdict = self.said_about("the import sleeps", said)
        self.assertIn("NO VERDICT", verdict, said)
        self.assertIn("did not finish in 3s", verdict, said)
        self.assertNotIn("caught", verdict, said)
        self.assertEqual(status, 1, said)

    def test_a_target_with_a_null_byte_reaches_no_verdict(self):
        # `_compiles`' `except ValueError` arm, whose comment says the
        # uncaught exception "used to propagate out of `run()` and lose
        # the whole run". `compile()` raises `ValueError`, not
        # `SyntaxError`, for a source string containing a null byte.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("a null byte", "    return 7", "    return 7\x00")])
        verdict = self.said_about("a null byte", said)
        self.assertIn("NO VERDICT", verdict, said)
        self.assertNotIn("caught", verdict, said)
        self.assertEqual(status, 1, said)
        self.assertEqual(target.read_text(),
                         "def width():\n    return 7\n",
                         "a null-byte mutation left the target changed")

    def test_a_signal_restores_the_target_and_removes_the_sidecar(self):
        # "The original … is written back on the way out -- **including
        # on SIGTERM and SIGINT**, which is how a harness gets killed in
        # practice." No test sent a signal, so dropping the handlers
        # survived -- and the cost of that is a reviewer's tree.
        target = self.target("def width():\n    return 7\n")
        self.module("test_slow", (
            "import time\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        time.sleep(20)\n"
            "        self.assertEqual(width(), 7)\n"))
        child = subprocess.Popen(
            [sys.executable, "-B", str(self.root / "mutation_check.py"),
             "pkg/sut.py", "pkg.test_slow",
             str(self.spec([("the width changes", "    return 7",
                             "    return 8")]).relative_to(self.root))],
            cwd=str(self.root), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        self.addCleanup(child.kill)
        # Long enough to be inside the baseline run, which sleeps 20 s.
        deadline = time.time() + 10
        while time.time() < deadline and not self.sidecars():
            time.sleep(0.05)
        self.assertTrue(self.sidecars(),
                        "the run never reached the point where a signal "
                        "could interrupt it")
        child.send_signal(signal.SIGTERM)
        said = child.communicate(timeout=60)[0]
        self.assertIn("restored after signal", said, said)
        self.assertEqual(target.read_text(),
                         "def width():\n    return 7\n",
                         "a signal left the target mutated")
        self.assertEqual(self.sidecars(), [],
                         "a signal left the sidecar behind: %r"
                         % self.sidecars())

    def test_the_closing_baseline_check_is_made(self):
        # The docstring's first bullet: "the baseline is checked again
        # at the end, because a mutation can leave state behind." A
        # selection that poisons itself on its second run must void the
        # results rather than report them.
        target = self.target("def width():\n    return 7\n")
        self.module("test_poisons", (
            "import os\n"
            "import unittest\n"
            "\n"
            "MARK = os.path.join(os.path.dirname(__file__), 'ran.once')\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"
            "        # Every run after the first one fails, so the\n"
            "        # closing baseline check is the only thing that\n"
            "        # can notice.\n"
            "        existed = os.path.exists(MARK)\n"
            "        open(MARK, 'a').close()\n"
            "        self.assertFalse(existed, 'state was left behind')\n"))
        status, said = self.measure(
            target, "pkg.test_poisons",
            [("the width changes", "    return 7", "    return 8")])
        self.assertIn("BASELINE BROKE DURING THE RUN", said, said)
        self.assertIn("void", said, said)
        self.assertEqual(status, 1, said)

    def test_the_targets_bytecode_cache_is_cleared(self):
        # Thirty-five lines of docstring and a `caught=0 SURVIVED=10`
        # measurement behind it, and `for level in ("", "1", "2")` →
        # `()` survived. A stale `.pyc` means the child imports the
        # text that was there a moment ago, so every mutation reads as
        # `SURVIVED`.
        target = self.target("def width():\n    return 7\n")
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        # **The caches are planted, not produced.** Letting Python
        # write them makes this test's verdict depend on the platform:
        # macOS's system interpreter redirects the cache for a file
        # outside a writable tree to
        # `~/Library/Caches/com.apple.python/...`, so a
        # `pkg/__pycache__` glob finds nothing here and would have
        # found something on Linux -- measured. Planting the three
        # names `importlib.util.cache_from_source` chooses asks the
        # tool directly whether it removes them, everywhere.
        # From the **resolved** path, which is the one the child's
        # `sys.path[0] = os.getcwd()` produces: macOS resolves the
        # working directory, so a cache planted under the unresolved
        # `/var/...` spelling is a name the interpreter would never
        # write and asserting on it measured the test rather than the
        # tool. The tool covers all three spellings; this plants the
        # reachable one.
        planted = []
        for level in ("", "1", "2"):
            where = pathlib.Path(importlib.util.cache_from_source(
                str(target.resolve()), optimization=level))
            where.parent.mkdir(parents=True, exist_ok=True)
            where.write_bytes(b"not really bytecode")
            planted.append(where)
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")])
        verdict = self.said_about("the width changes", said)
        self.assertIn("caught", verdict, said)
        self.assertEqual(status, 0, said)
        left = [str(where) for where in planted if where.exists()]
        self.assertEqual(
            left, [],
            "a stale bytecode cache was left in place, so a child could "
            "import the text that was there a moment ago: %r" % (left,))


class TestTheTargetAndItsRecoveryCopySurvive(InstrumentCase):
    """What a reviewer's tree looks like afterwards."""

    def test_the_target_comes_back_byte_identical(self):
        source = "def width():\r\n    return 7\r\n"
        target = self.target(source)
        target.write_bytes(source.encode("utf-8"))
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 7", "    return 8")])
        self.assertEqual(status, 0, said)
        self.assertEqual(target.read_bytes(), source.encode("utf-8"),
                         "CRLF came back translated")
        self.assertEqual(self.sidecars(), [],
                         "a sidecar was left behind: %r" % self.sidecars())

    def test_a_target_that_is_not_utf_8_leaves_no_sidecar(self):
        target = self.root / "pkg" / "blob.bin"
        target.write_bytes(b"hello\xff\xfeworld")
        status, said = self.measure(
            target, "pkg.test_nothing",
            [("flip a byte", "hello", "HELLO")])
        self.assertIn("NOT UTF-8", said, said)
        self.assertEqual(status, 1, said)
        self.assertEqual(self.sidecars(), [],
                         "the sidecar was written before the decode that "
                         "refused the target: %r" % self.sidecars())
        self.assertEqual(target.read_bytes(), b"hello\xff\xfeworld")

    def test_a_second_run_does_not_destroy_the_first_runs_recovery_copy(self):
        # The sixth audit's second Major, reproduced with a real
        # `kill -9`: a re-run read the **mutated** target as `original`,
        # overwrote the sidecar with it, refused to measure because the
        # baseline was not green, and then restored the mutated bytes
        # and unlinked the sidecar. The true original was gone from both
        # places -- and re-running is the first thing a human does after
        # a killed run.
        target = self.target("def width():\n    return 8\n")   # mutated
        sidecar = target.with_suffix(target.suffix + ".mutation-backup")
        sidecar.write_bytes(b"def width():\n    return 7\n")   # the truth
        self.module("test_it", (
            "import unittest\n"
            "\n"
            "\n"
            "class TestIt(unittest.TestCase):\n"
            "    def test_the_width(self):\n"
            "        from pkg.sut import width\n"
            "        self.assertEqual(width(), 7)\n"))
        status, said = self.measure(
            target, "pkg.test_it",
            [("the width changes", "    return 8", "    return 9")])
        self.assertEqual(status, 1, said)
        self.assertIn("SIDECAR IS ALREADY THERE", said, said)
        self.assertEqual(sidecar.read_bytes(),
                         b"def width():\n    return 7\n",
                         "the re-run overwrote the recovery copy with the "
                         "mutated target, so the original is unrecoverable")
        self.assertIn("cp ", said,
                      "the refusal does not tell the reviewer how to "
                      "recover:\n%s" % said)


class TestANonPythonTargetSaysWhatWasNotChecked(InstrumentCase):
    """A unit file or an installer is measurable, with a named gap."""

    def test_the_note_rides_on_every_verdict(self):
        # Not on the baseline line alone, where it could be read without
        # the `caught` it qualifies: a non-`.py` target gets neither the
        # compile check nor the import probe, so a mutation that makes a
        # unit file structurally invalid is indistinguishable from one a
        # test caught.
        target = self.root / "pkg" / "thing.service"
        target.write_text("[Service]\nTimeoutStopSec=600\n")
        self.module("test_unit", (
            "import pathlib\n"
            "import unittest\n"
            "\n"
            "\n"
            "class TestUnit(unittest.TestCase):\n"
            "    def test_it_says_600(self):\n"
            "        text = pathlib.Path('pkg/thing.service').read_text()\n"
            "        self.assertIn('TimeoutStopSec=600', text)\n"))
        status, said = self.measure(
            target, "pkg.test_unit",
            [("the number moves", "TimeoutStopSec=600",
              "TimeoutStopSec=400")])
        self.assertEqual(status, 0, said)
        verdict = self.said_about("the number moves", said)
        self.assertIn("caught", verdict, said)
        self.assertIn("not a Python file", verdict,
                      "the verdict line does not carry the note, so it can "
                      "be read without it:\n%s" % said)


if __name__ == "__main__":
    unittest.main()
