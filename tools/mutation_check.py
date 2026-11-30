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
  * The original is written to a sidecar before anything is touched, and
    restored from it on the way out -- including on SIGTERM and SIGINT,
    which is how a harness gets killed in practice.
  * A pattern that does not match is reported, not skipped quietly. It
    usually means the file already differs from what the author thought.
  * **The child never reads stale bytecode**, and a pattern that matches
    more than once is refused rather than applied to the first match.
    Both of these made this tool report the *opposite* of the truth; the
    two sections below are what they cost.
  * **A verdict comes from a test's verdict, not from an exit status.**
    `unittest` exits non-zero for a module that would not import and for
    a selection that matched nothing, and either of those read as
    "caught" -- the strongest claim this tool makes, from a run that
    executed no assertion at all.

    python3 tools/mutation_check.py software/c2/listeners/smb.py \\
        software.tests.test_listeners.TestTheSmbListener mutations.json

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
import re
import signal
import subprocess
import sys

# What `unittest` prints when it ran: `Ran 0 tests` is a selection that
# matched nothing, which is not a test's verdict about anything.
_RAN = re.compile(r"^Ran (\d+) tests?", re.MULTILINE)
# And what it prints instead when a module would not load. `unittest`
# turns an import failure into a synthetic failing test called
# `_FailedTest`, so the exit status is the same one a real assertion
# failure gives.
#
# **This marker only**, and not the exception names. `SyntaxError`,
# `ImportError` and `ModuleNotFoundError` all appear in the traceback of
# a mutation a test genuinely *caught* -- a broken lazy import inside a
# function is the ordinary case -- so matching those would turn a real
# detection into "no verdict", which is this fix making the same mistake
# in the other direction. `_FailedTest` is unittest's own name for "the
# loader could not build this test", and nothing else produces it: it
# appears nowhere in a full green run of this suite (5133 tests,
# measured).
_DID_NOT_LOAD = ("_FailedTest",)


def run(target: pathlib.Path, tests: str, mutations, timeout=600):
    sidecar = target.with_suffix(target.suffix + ".mutation-backup")
    original = target.read_text()
    sidecar.write_text(original)
    cache = pathlib.Path(importlib.util.cache_from_source(str(target)))

    def write(text):
        target.write_text(text)
        # Before any child runs, so nothing can read the bytecode of the
        # text that was there a moment ago.
        try:
            cache.unlink()
        except OSError:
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
        print("  baseline green (%s)" % why, flush=True)

        caught = survived = missing = unusable = 0
        for name, find, replace in mutations:
            found = original.count(find)
            if found != 1:
                print("  %-44s PATTERN %s" % (
                    name, "NOT FOUND" if not found
                    else "NOT UNIQUE (%d matches, so it would have been "
                         "applied to the first)" % found), flush=True)
                missing += 1
                continue
            write(original.replace(find, replace, 1))
            try:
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
            print("  %-44s %s (%s)" % (name, shown, why), flush=True)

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

    Three answers and not two, because `unittest`'s exit status gives
    the same non-zero for an assertion that failed, a module that would
    not import, a selection that matched nothing and a run killed by the
    timeout -- and only the first is a test's verdict. The tool used to
    read the status alone, so a mutation that broke the file *before any
    test ran* was reported as the strongest result this tool can give.
    Measured: against a selection containing only `assertTrue(True)`, a
    mutation that introduces a syntax error printed `caught`.

    `tests` may name several selections separated by whitespace, which
    `unittest` takes as separate arguments. Passing them as one string
    made it look for a test case with a space in its name, the baseline
    check refused to measure anything, and that is the only reason the
    mistake was cheap.
    """
    selections = tests.split()
    try:
        done = subprocess.run(
            [sys.executable, "-B", "-m", "unittest"] + selections,
            capture_output=True, text=True, timeout=timeout,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    except subprocess.TimeoutExpired:
        # A hang is not an assertion. It may well *be* the mutation's
        # effect -- an infinite loop is a defect a test should catch --
        # but this tool cannot tell that from a slow machine, and
        # "caught" is a claim about a test.
        return "unusable", "no verdict in %ds" % timeout
    output = done.stderr + done.stdout
    ran = _RAN.search(output)
    if any(mark in output for mark in _DID_NOT_LOAD):
        return "unusable", "the module did not load"
    if ran is None:
        return "unusable", "no summary line"
    if ran.group(1) == "0":
        return "unusable", "the selection matched no tests"
    if done.returncode == 0:
        return "passed", "%s tests" % ran.group(1)
    return "failed", "%s tests" % ran.group(1)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 3:
        print(__doc__)
        return 2
    target, tests, spec = argv
    mutations = json.loads(pathlib.Path(spec).read_text())
    return run(pathlib.Path(target), tests,
               [(m["name"], m["find"], m["replace"]) for m in mutations])


if __name__ == "__main__":
    sys.exit(main())
