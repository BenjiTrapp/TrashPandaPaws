#!/usr/bin/env python3
"""Apply one-line mutations to a file and report which tests notice.

A substitute for review, not an equal of it. The rules it enforces are
the ones this project learned the hard way:

  * The baseline is checked **before** and **after**. A run that leaves
    the file mutated poisons every measurement that follows it, and
    comparing the file against an `orig` that was already mutated reports
    "unchanged" while being wrong. That happened: a run killed by a
    timeout left a `+ 1` in a length field, and the eleven "caught"
    mutations that followed were all measuring a listener that could not
    answer at all.
  * The original is held in memory and written back on the way out --
    including on SIGTERM and SIGINT, which is how a harness gets killed
    in practice -- and a copy goes to a sidecar beside the target first.
    The sidecar is for a **human** recovering from a run this process
    did not survive at all, such as a SIGKILL: `restore()` writes the
    in-memory copy and never reads it back. This used to say "restored
    from it", which the code does not do.
  * A pattern that does not match is reported, not skipped quietly. It
    usually means the file already differs from what the author thought.
  * **The child never reads stale bytecode**, and a pattern that matches
    more than once is refused rather than applied to the first match.
    Both of these made this tool report the *opposite* of the truth; the
    two sections below are what they cost.
  * **`SURVIVED` is "no test in this selection changed verdict", and
    not "no test covers this line".** An *equivalent* mutant -- one
    that changes the text and not the behaviour, `>` for `>=` on a
    boundary no test sits on -- is executed on every run and still
    survives. Measured. The distinction matters because a reviewer who
    reads the stronger claim writes a second test for a line that
    already has one, or reads a survivor as proof that behaviour is
    untested when it is the mutation that is inert.
  * **A verdict comes from a test's verdict, not from an exit status.**
    `unittest` exits non-zero for a module that would not import and for
    a selection that matched nothing, and either of those read as
    "caught" -- the strongest claim this tool makes, from a run that
    executed no assertion at all.

    python3 tools/mutation_check.py software/c2/listeners/smb.py \\
        software.tests.test_listeners.TestTheSmbListener mutations.json

**The exit status answers "did the instrument reach a verdict for every
entry", and nothing else.** `2 caught, 2 survived` is 0; one missing
pattern or one `NO VERDICT` is 1. So `mutation_check.py ... && echo ok`
prints `ok` over a file where every mutation survived -- the status is a
check on the *spec*, not on the code. Read the lines.

## Why the child runs with `-B` and an empty `__pycache__`

CPython decides a `.pyc` is still good from the source's
`(int(st_mtime), st_size)`. A mutation of the same length as what it
replaces -- which is nearly every useful one: flip an operator, flip a
comparison, swap two equal-width constants -- leaves the size identical,
and a rewrite inside the same wall-clock second leaves the integer mtime
identical too. The child then imports the **previous** bytecode and the
mutation is never executed, so the tests pass and the tool prints
`SURVIVED`: "no test covers this line", about a line every test covers.

Measured, on a two-line module with a one-line test that certainly
catches the mutation, twelve cold runs of this tool as the review
invokes it:

    caught=0  SURVIVED=10  baseline void=1  other=1   (truth: caught=12)

and the same twelve with the two lines below in place: `caught=12`. The
window is "the source was last written in the same second as the
mutation", which is the common case whenever the test selection is fast
-- and the faster the selection, the more mutations a review runs
through it.

It also defeated this tool's own guard rail. One of those twelve printed
`caught` and then `BASELINE BROKE DURING THE RUN -- results are void`:
the closing baseline check importing *mutated* bytecode after the file
had already been restored. The docstring above presents that check as
the fix for exactly this class of poisoning, and the cache walked around
it.

`-B` stops the child writing; `PYTHONDONTWRITEBYTECODE` goes in the
environment so a grandchild cannot write one either; and the target's own
`__pycache__` entry is removed after every write, because neither flag
stops the child *reading* a file some earlier process left behind.
"""

import importlib.util
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile

# What `unittest` prints when it ran: `Ran 0 tests` is a selection that
# **Nothing here is scraped from the child's output any more.** Six
# audits of this file found the same defect in five different places,
# and every one of them was a reading of text or of an exit status that
# a test can produce for reasons of its own:
#
#   * the status alone read `caught` for a syntax error, for a selection
#     that matched nothing, and -- measured in the sixth audit -- for a
#     mutation under which `unittest` printed `Ran 1 test` and **`OK`**
#     while the interpreter exited 120 failing to flush stdout at
#     shutdown;
#   * the `Ran N tests` scrape read a summary-shaped line a test printed
#     to **stdout**, which defeated the all-skipped guard; moving the
#     read to stderr moved the same hole to a shutdown hook writing
#     there.
#
# So the child now **reports its own verdict** through
# `unittest.TextTestRunner(...).run(...)`, as a JSON document written to
# a path this process chose and takes out of the child's environment
# before any test code runs -- see `_RUNNER`, which also says plainly
# what this is *not*: a hostile test in the selection can still write
# that document, because under `-c` the runner's globals are the test
# process's own. This is a guard against a test reaching it by
# accident, not a boundary against one aiming for it. There is no
# summary to forge, no status to misread, and a child that dies before
# writing it leaves no document -- which is `unusable`, the honest
# answer. `_RUNNER` below is that child.
_RUNNER = r'''
import json, os, sys, unittest

# **Taken out of the environment**, so a test cannot read the path from
# there. It is not opened yet: holding the handle open for the whole run
# made the descriptor itself findable (measured on macOS, `F_GETPATH`
# over fds 3-63 found it), and a test that closes every descriptor then
# turned a green selection into `unusable` because `close()` raised
# `EBADF`. The justification for the early open was that "a later
# `chdir` cannot change where it lands" -- and the path is absolute, so
# a `chdir` never could.
#
# **This is not a boundary.** Under `-c` these globals are `__main__`'s,
# so a hostile test in the selection can still reach `destination`, and
# no in-process verdict can prevent that: the runner's frame is on the
# test's own stack. The environment and the live descriptor were the two
# doors worth shutting; the rest is a reviewer choosing their own
# selection.
destination = os.environ.pop("MUTATION_CHECK_VERDICT")
# **`sys.path` as `python -m` leaves it.** Under `-c` entry 0 is `""`,
# resolved at each import, so a test that `chdir`s broke a later
# top-level import here and not under `-m` -- and a broken import reads
# as a failing test, which reads as `caught`. Inserted rather than
# assigned: with `PYTHONSAFEPATH=1` there is no `""` to replace and the
# assignment overwrote the stdlib zip instead.
if sys.path and sys.path[0] == "":
    sys.path[0] = os.getcwd()
else:
    sys.path.insert(0, os.getcwd())
loader = unittest.TestLoader()
suite = loader.loadTestsFromNames(sys.argv[1:])
# `loader.errors` is how a selection that could not be *built* is told
# from a test that failed: `loadTestsFromNames` turns a loader failure
# into a synthetic `_FailedTest` that runs and errors like an assertion,
# which is the confusion the old `_FailedTest` string match existed for.
if loader.errors:
    with open(destination, "w") as answer:
        json.dump({"outcome": "unbuildable",
                   "detail": loader.errors[0][-400:]}, answer)
    raise SystemExit(0)
# **`warnings="default"`, which is what `unittest.main` sets.** Left as
# `None` the filters stay at the interpreter's, so a test asserting a
# recorded `DeprecationWarning` passed under `-m` and failed here --
# and a failing test reads as `caught`. Measured.
result = unittest.TextTestRunner(verbosity=0, stream=sys.stderr,
                                 warnings="default").run(suite)
with open(destination, "w") as answer:
    json.dump({"outcome": "ran",
               "tests": result.testsRun,
               "failures": len(result.failures),
               "errors": len(result.errors),
               "skipped": len(result.skipped),
               "successful": bool(result.wasSuccessful())}, answer)
'''


def _compiles(target: pathlib.Path, text: str) -> bool:
    """Whether the mutated text is still Python. True for a non-`.py`.

    **A mutation that breaks the file's syntax exercises nothing**, and
    this tool reported it as `caught` -- the strongest claim it makes --
    whenever the selection imported the target *lazily*, which every
    way-out test does for `software/main.py` (`from software import main`
    inside the test body). The import then raised inside each test, each
    test failed, the exit status was non-zero, and no assertion about
    any behaviour had run. Measured, before and after:

        lazily-imported target, syntax break    caught     -> NO VERDICT
        module-level import, same break         NO VERDICT (unchanged)

    Asked by compiling rather than by reading the child's output,
    because that is deterministic and does not depend on how the
    selection happens to import the file.
    """
    if target.suffix != ".py":
        return True
    try:
        compile(text, str(target), "exec")
        return True
    except SyntaxError:
        return False
    except ValueError:
        # `compile` raises this for a null byte in the source, which is
        # not a syntax error and used to propagate out of `run()` and
        # lose the whole run. Not Python either way.
        return False


def _importable(target: pathlib.Path, timeout: int):
    """Whether a child can import the target. None if it never could.

    The other half of the same hole, and the half `_compiles` cannot
    see: `this is not python` is a *valid expression statement*, so it
    compiles and then raises `NameError` when the module is imported.
    Every test that imports the target lazily then fails, the exit
    status is non-zero, and the tool said `caught` about a line no
    assertion exercised.

    Calibrated on the **baseline**, twice, and the run is *refused*
    when it cannot be calibrated rather than carrying on without it:
    skipping the check is how round 43's false `caught` came back for
    every target this cannot name as a module, which is every target
    when the tool is run from anywhere but the repository root.
    """
    try:
        name = target.resolve().with_suffix("").relative_to(
            pathlib.Path.cwd().resolve())
    except (ValueError, OSError):
        return None
    module = ".".join(name.parts)
    try:
        done = subprocess.run(
            [sys.executable, "-B", "-c", "import %s" % module],
            capture_output=True, text=True, timeout=timeout,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    except subprocess.TimeoutExpired:
        # **Its own answer.** This returned `None`, which both callers
        # print as "the target is not importable" / "the mutated module
        # will not import" -- false for an import that was merely slow,
        # and it sent a reviewer to look for a broken module.
        return "slow"
    return done.returncode == 0


def run(target: pathlib.Path, tests: str, mutations, timeout=600):
    sidecar = target.with_suffix(target.suffix + ".mutation-backup")
    if sidecar.exists():
        # **Refused, because the next thing a human does after a killed
        # run is run it again.** The sidecar is the recovery copy for a
        # run this process did not survive -- and a re-run used to read
        # the *mutated* target as `original`, overwrite the sidecar with
        # it, refuse to measure because the baseline was not green, and
        # then `restore()` the mutated bytes and `unlink` the sidecar.
        # The true original was gone from both places. Measured with a
        # real `kill -9` mid-run.
        print("  A SIDECAR IS ALREADY THERE: %s\n"
              "  A previous run did not finish. It holds the original; %s\n"
              "  may be mutated. Recover first:\n"
              "      cp %s %s && rm %s\n"
              "  -- nothing measured."
              % (sidecar, target, sidecar, target, sidecar), flush=True)
        return 1
    # **Bytes, not text.** `read_text`/`write_text` translate newlines,
    # so a CRLF target came back LF from a fully successful run and the
    # sidecar held the translated copy too -- which leaves `git status`
    # dirty after a clean run.
    original = target.read_bytes()
    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError:
        # Decoded **before** the sidecar is written, because the two used
        # to sit in that order above the `try/finally` that removes it:
        # a target with a byte that is not UTF-8 raised here and left the
        # sidecar on the disk, which matters now that a non-`.py` target
        # is measurable again and a non-`.py` target is the one that can
        # be binary.
        print("  THE TARGET IS NOT UTF-8 TEXT -- nothing measured",
              flush=True)
        return 1
    sidecar.write_bytes(original)

    def write(data):
        target.write_bytes(data if isinstance(data, bytes)
                           else data.encode("utf-8"))
        # Before any child runs, so nothing can read the bytecode of the
        # text that was there a moment ago.
        #
        # **Every optimisation variant**, because
        # `cache_from_source`'s default comes from *this* process's
        # `sys.flags.optimize` and the child inherits only the
        # environment -- so under `python3 -O tools/mutation_check.py`
        # the parent unlinked `opt-1` while the child read the plain
        # one. Measured: 2 of 8 caught under `-O`, 8 of 8 without it.
        # **Both spellings of the path.** `cache_from_source` works on
        # the string it is given, and a relative target gives a relative
        # cache name -- while the child imports through an absolute
        # `sys.path` entry, so the cache Python actually writes is the
        # one derived from the absolute path. On most systems the two
        # names are the same file; on macOS they are not, because the
        # system interpreter redirects the cache for a file outside a
        # writable tree to `~/Library/Caches/com.apple.python/...` and
        # only the absolute form resolves there. Measured: a planted
        # cache at the redirected name survived a run that unlinked only
        # the relative one.
        # Three spellings and not two: `resolve()` follows symlinks, so
        # on macOS it turns `/var/...` into `/private/var/...` while the
        # child's `sys.path` entry is the unresolved `/var/...` form and
        # the cache is written under *that*. `abspath` is the one that
        # matches what the interpreter does.
        for spelling in {str(target), os.path.abspath(str(target)),
                         str(target.resolve())}:
            for level in ("", "1", "2"):
                try:
                    pathlib.Path(importlib.util.cache_from_source(
                        spelling, optimization=level)).unlink()
                except (OSError, ValueError):
                    pass

    def restore(*_args):
        write(original)
        sidecar.unlink(missing_ok=True)


    def bail(signum, _frame):
        restore()
        print("  restored after signal %d" % signum, flush=True)
        sys.exit(1)

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, bail)

    try:
        write(original)
        verdict, why = _verdict(tests, timeout)
        if verdict != "passed":
            print("  BASELINE IS NOT GREEN (%s) -- nothing measured" % why,
                  flush=True)
            return 1
        # Whether a bare `import` of this target works at all, asked
        # once on the unmutated file so the probe below cannot misread
        # a target that was never importable that way.
        # A file that is not Python has no module name to probe, and
        # the two checks the probe exists for -- a syntax break and an
        # import-time raise -- cannot happen to it either. Refusing the
        # run for that made every non-`.py` target unmeasurable, which
        # took away the one way to tell whether a *documentation* claim
        # is pinned by behaviour or only by a text scrape: this branch
        # mutates `docs/WAY_OUT.md`, the unit files and the installers
        # against `test_docs` for exactly that, and "prose satisfying a
        # text-scraping test" is a live species here.
        loads = True if target.suffix != ".py" else _importable(target,
                                                                timeout)
        if loads == "slow":
            print("  THE IMPORT PROBE DID NOT FINISH IN %ds -- importing "
                  "this target is slower than the deadline, so the probe "
                  "cannot tell a broken mutation from a slow one. Raise "
                  "MUTATION_CHECK_TIMEOUT." % timeout, flush=True)
            return 1
        if loads is not True:
            # **Refused, not noted.** The first form of this printed
            # ", import not probed" and carried on -- and with `loads`
            # falsy the per-mutation probe below is skipped, so round
            # 43's false `caught` came straight back for any target
            # this cannot name as a module. Measured: the same tool, the
            # same target, the same import-breaking mutation, run from
            # the repository root and from a scratch directory with an
            # absolute path, answered `NO VERDICT` and `caught`. A
            # reviewer invoking it from anywhere but the root got the
            # strongest claim this tool makes over a run where no
            # assertion executed, at exit 0.
            print("  THE IMPORT PROBE COULD NOT BE CALIBRATED (%s) -- a "
                  "mutation that breaks this file's import would read as "
                  "`caught`, so nothing is measured. Run from the "
                  "repository root."
                  % ("the target is not importable as a module from %s"
                     % pathlib.Path.cwd() if loads is None
                     else "it does not import even unmutated"), flush=True)
            return 1
        # Asked **twice**, because one sample is not a calibration: a
        # target whose import is not idempotent -- it writes a file,
        # binds a socket, starts a thread -- answers True then False,
        # and every mutation after it reads `NO VERDICT`, which is what
        # this function's own docstring said could never happen.
        if target.suffix == ".py":
            again = _importable(target, timeout)
            if again == "slow":
                # **The third caller.** `"slow"` was folded into
                # `is not True` here while the other two call sites each
                # got their own sentence -- so a target whose import
                # sits near the deadline answered True then `"slow"` and
                # this told the reviewer the import was *not
                # idempotent*, sending them to look for a socket bind or
                # a thread in a module that was merely slow. That is the
                # defect the third answer was added to remove, left in
                # one of its three sites: the species this review names
                # most often, in the fix for it.
                print("  THE IMPORT PROBE DID NOT FINISH IN %ds ON THE "
                      "SECOND ASK -- importing this target is slower than "
                      "the deadline, so the probe cannot tell a broken "
                      "mutation from a slow one. Raise "
                      "MUTATION_CHECK_TIMEOUT." % timeout, flush=True)
                return 1
            if again is not True:
                print("  THE IMPORT PROBE IS NOT REPEATABLE -- importing "
                      "this file twice does not answer the same way, so "
                      "the probe cannot tell a broken mutation from a side "
                      "effect", flush=True)
                return 1
        print("  baseline green (%s%s)"
              % (why, "" if target.suffix == ".py"
                 else ", not a Python file: import not probed"), flush=True)

        caught = survived = missing = unusable = 0
        for name, find, replace in mutations:
            if find == replace:
                # **A mutation that changes nothing is a mistake, not a
                # measurement.** It applies cleanly, compiles, and the
                # tests pass -- so it printed `SURVIVED`, which reads as
                # "no test covers this line" about a line that was never
                # changed. The same argument the non-unique refusal
                # above makes: it usually means the entry is not the one
                # its author thought they wrote.
                print("  %-44s PATTERN IS A NO-OP (find equals replace)"
                      % name, flush=True)
                missing += 1
                continue
            found = text.count(find)
            if found != 1:
                print("  %-44s PATTERN %s" % (
                    name, "NOT FOUND" if not found
                    else "NOT UNIQUE (%d matches, so it would have been "
                         "applied to the first)" % found), flush=True)
                missing += 1
                continue
            mutated = text.replace(find, replace, 1)
            if not _compiles(target, mutated):
                print("  %-44s NO VERDICT (the mutation is not Python, so "
                      "nothing ran)" % name, flush=True)
                unusable += 1
                continue
            if target.suffix != ".py":
                # **Said per mutation, not once on the baseline line.**
                # A non-`.py` target gets neither `_compiles` nor the
                # import probe, so a mutation that makes a unit file or
                # an installer structurally invalid is indistinguishable
                # from one a test caught: the scrape fails to parse it,
                # the status is non-zero, and this prints `caught` -- the
                # strongest claim it makes -- over a run that exercised
                # no behaviour. The note rides with each verdict so it
                # cannot be read without it.
                note = " (no structural check: not a Python file)"
            else:
                note = ""
            write(mutated)
            try:
                probe = (True if target.suffix != ".py"
                         else _importable(target, timeout))
                if probe is not True:
                    print("  %-44s NO VERDICT (%s, so no assertion ran)"
                          % (name,
                             "importing the mutated module did not finish "
                             "in %ds" % timeout if probe == "slow"
                             else "the mutated module will not import"),
                          flush=True)
                    unusable += 1
                    continue
                verdict, why = _verdict(tests, timeout)
            finally:
                write(original)
            if verdict == "failed":
                shown, caught = "caught", caught + 1
            elif verdict == "passed":
                shown, survived = "SURVIVED", survived + 1
            else:
                # Neither: the run never reached a verdict about this
                # mutation, so neither word may be printed. A module
                # that would not import after the patch is the usual
                # reason, and it used to print `caught`.
                shown, unusable = "NO VERDICT", unusable + 1
            print("  %-44s %s (%s)%s" % (name, shown, why, note),
                  flush=True)

        verdict, why = _verdict(tests, timeout)
        if verdict != "passed":
            print("  BASELINE BROKE DURING THE RUN (%s) -- results are void"
                  % why, flush=True)
            return 1
        print("  baseline still green", flush=True)
        print("  %d caught, %d survived, %d patterns missing, %d with no "
              "verdict" % (caught, survived, missing, unusable), flush=True)
        return 1 if unusable or missing else 0
    finally:
        restore()


def _verdict(tests: str, timeout: int):
    """`("passed"|"failed"|"unusable", why)` for one run of the selection.

    Three answers and not two, because a non-zero exit status is given
    for an assertion that failed, a module that would not import, a
    selection that matched nothing, a run killed by the timeout **and a
    run in which every test passed and the interpreter then failed to
    flush a stream at shutdown** -- and only the first is a test's
    verdict.

    **The child reports its own verdict.** Every audit of this file
    found the same defect in a different place: a reading of output or
    of a status that a test can produce for reasons of its own. The
    sixth found the headline one still in place -- a mutation under
    which `unittest` printed `OK` and the process exited 120 was
    reported as `caught`, the strongest claim this tool makes. So there
    is no scrape and no status read left here: `_RUNNER` runs the
    selection in-process and writes `result.testsRun`, the failure and
    error counts, the skip count and `wasSuccessful()` to a path chosen
    here. A child that dies before writing it leaves no document, which
    is `unusable` -- the honest answer rather than the strongest one.
    """
    selections = tests.split()
    with tempfile.TemporaryDirectory() as scratch:
        destination = os.path.join(scratch, "verdict.json")
        try:
            subprocess.run(
                [sys.executable, "-B", "-c", _RUNNER] + selections,
                capture_output=True, text=True, timeout=timeout,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                         MUTATION_CHECK_VERDICT=destination))
        except subprocess.TimeoutExpired:
            # A hang is not an assertion. It may well *be* the
            # mutation's effect -- an infinite loop is a defect a test
            # should catch -- but this tool cannot tell that from a slow
            # machine, and "caught" is a claim about a test.
            return "unusable", "no verdict in %ds" % timeout
        try:
            with open(destination) as handle:
                answer = json.load(handle)
        except (OSError, ValueError):
            return "unusable", "the run reached no verdict"
    if answer.get("outcome") == "unbuildable":
        return "unusable", "the selection could not be built"
    if answer.get("outcome") != "ran":
        return "unusable", "the run reached no verdict"
    ran = answer.get("tests") or 0
    if ran == 0:
        # **No test ran**, which covers both a selection that matched
        # nothing and one whose `setUpModule` raised -- measured, the
        # latter reports `{"tests": 0, "errors": 1, "successful":
        # false}`, so without this guard it falls through to `failed`
        # and prints `caught` over a run in which no assertion
        # executed. The reason says both, because the old text named
        # only the first and was therefore false for the second.
        return "unusable", ("no test ran (the selection matched nothing, "
                            "or its setup failed)")
    if answer.get("skipped", 0) >= ran:
        # A skip is not a verdict either, which is the same argument
        # this file makes about an exit status: a selection whose tests
        # all skip reported `baseline green` and then `SURVIVED` for
        # every mutation, at exit 0.
        return "unusable", "all %d tests skipped" % ran
    if answer.get("successful"):
        return "passed", "%d tests" % ran
    return "failed", "%d tests" % ran


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 3:
        print(__doc__)
        return 2
    target, tests, spec = argv
    mutations = json.loads(pathlib.Path(spec).read_text())
    # **Reachable from here.** `run`'s `timeout` had no caller, so the
    # "a hang is not an assertion" rule could not be exercised through
    # the only entry point -- untestable, not merely untested.
    # `MUTATION_CHECK_TIMEOUT` is for a reviewer whose selection is
    # slower than the default on their machine.
    try:
        timeout = int(os.environ.get("MUTATION_CHECK_TIMEOUT", "600"))
    except ValueError:
        print("MUTATION_CHECK_TIMEOUT is not a whole number of seconds")
        return 2
    if timeout < 1:
        print("MUTATION_CHECK_TIMEOUT must be at least 1 second")
        return 2
    return run(pathlib.Path(target), tests,
               [(m["name"], m["find"], m["replace"]) for m in mutations],
               timeout=timeout)


if __name__ == "__main__":
    sys.exit(main())
