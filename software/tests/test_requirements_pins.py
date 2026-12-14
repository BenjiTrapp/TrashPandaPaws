#!/usr/bin/env python3
"""Which requirements files are pinned, and which float on purpose.

*Known limits* carried "the four requirements files are not pinned" as one
item. **There are five**, which is the first thing the entry got wrong --
`software/scout/requirements.txt` was never in its list -- and they are
not one kind of file, which is the second:

* `software/requirements.txt` is **the implant's**. It is installed on a
  device that is physically planted and then left alone, where "what is it
  running" has to be answerable from the repository rather than from the
  day the SD card was written.
* `software/agent/requirements.txt` is **the agent's**, and it is also
  pulled into the suite's own requirements by `-r`, so it is what CI
  installs on Python 3.9.
* `software/scout/requirements.txt` is **the scout's**, which runs on the
  same device. Its two lines are deliberately *copies* of the implant
  file's, so that file stands alone, and
  `test_requirements_floors.py` fails if the copies drift -- so a pin
  there has to move in lockstep with the implant's.
* `tools/requirements.txt` and `software/tests/requirements.txt` are
  **development** files. They float on purpose: a floating development
  dependency is how an upstream break is found here, early, instead of on
  a device.

So the three that ship are pinned exactly, the two that do not are left
alone, and this file holds the split in both directions -- a pin that
appears in a development file is as much a drift as a floor that comes
back in a shipped one.

**The versions are measured, not chosen.** The agent's are the versions
the suite is green against in this repository's own venv on Python 3.9,
which is the interpreter CI runs; the implant's are what pip resolves on
Python 3.11.2 on aarch64, read out of a native container built from
`tools/implant_probe.Dockerfile`. Pinning to the newest on PyPI would have
been a guess about an interpreter and an architecture this machine is not.
"""

import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

SHIPPED = ("software/requirements.txt", "software/agent/requirements.txt",
           "software/scout/requirements.txt")
FLOATING = ("tools/requirements.txt", "software/tests/requirements.txt")


def _requirement_lines(name):
    """The requirement lines, without comments, blanks or `-r` includes."""
    out = []
    for line in (REPO_ROOT / name).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        out.append(line)
    return out


class TestTheShippedFilesArePinnedExactly(unittest.TestCase):
    def test_every_requirement_names_one_version(self):
        for name in SHIPPED:
            for line in _requirement_lines(name):
                with self.subTest(file=name, line=line):
                    self.assertRegex(
                        line, r"^[A-Za-z0-9._-]+==[0-9][^,;]*$",
                        "%s: %r is not an exact pin, so what the device "
                        "runs is whatever the day it was installed gave it"
                        % (name, line))

    def test_no_floor_or_range_survives_in_them(self):
        for name in SHIPPED:
            text = "\n".join(_requirement_lines(name))
            for operator in (">=", "<=", "~=", ">", "<"):
                with self.subTest(file=name, operator=operator):
                    self.assertNotIn(
                        operator, text,
                        "%s still carries %r" % (name, operator))

    def test_both_shipped_files_are_non_empty(self):
        # A file this read as empty would pass every assertion above.
        for name in SHIPPED:
            self.assertTrue(_requirement_lines(name),
                            "%s read as empty, so the checks above said "
                            "nothing" % name)


class TestTheDevelopmentFilesStillFloat(unittest.TestCase):
    """The other direction, which is the half a pinning sweep forgets.

    These two exist to meet new upstream releases. A pin here would hide
    the break that a floating dependency surfaces, and it would surface it
    later, on a device.
    """

    def test_no_exact_pin_has_crept_in(self):
        for name in FLOATING:
            for line in _requirement_lines(name):
                with self.subTest(file=name, line=line):
                    self.assertNotIn(
                        "==", line,
                        "%s pins %r; development files float so an "
                        "upstream break is found here and not on a device"
                        % (name, line))


class TestTheImplantsFileHasNotGrown(unittest.TestCase):
    """Pinning must not be a way to add a dependency.

    `software/requirements.txt` is the implant's whole Python surface and
    the count is held elsewhere too; this says it in the file that changed
    it, because a sweep that rewrites every line of a file is exactly when
    a line gets added.
    """

    EXPECTED = {"scapy", "pyaudio", "numpy", "pyyaml", "requests",
                "colorama", "dnspython", "cryptography"}

    def test_the_same_eight_distributions_and_no_more(self):
        names = {re.split(r"[=<>~!]", line)[0].strip().lower()
                 for line in _requirement_lines("software/requirements.txt")}
        self.assertEqual(names, self.EXPECTED)


class TestTheAgentsFileHasNotGrown(unittest.TestCase):
    """The agent's count, which until now nothing held.

    The sibling above does this for the implant. For the agent it was
    missing, and the gap is not where it looks: `test_agent_deployment.py`
    reads this file in four tests and **none of them counts it**. The
    nearest, `test_the_agent_declares_what_it_actually_imports`, is an
    `assertIn` loop over the four names -- it proves they are *present*,
    not that they are the *only* four -- and `test_requirements_pins.py`'s
    own rules above constrain the *form* of a line, not how many lines
    there are. So a fifth exact pin satisfied every test in the
    repository, and the promise that the agent carries four dependencies
    rested on the prose at the top of the file it is about.

    That promise is worth a test of its own because the agent is the one
    component with a standing reason to grow: it is where a vendor SDK, a
    template engine or a crypto library would be reached for first, and
    each of those arrives as one line that nothing would have noticed.
    Adding a dependency stays allowed -- it just has to be done here, in
    sight, rather than in passing.
    """

    EXPECTED = {"aiohttp", "croniter", "requests", "pyyaml"}

    def test_the_same_four_distributions_and_no_more(self):
        names = {re.split(r"[=<>~!]", line)[0].strip().lower()
                 for line in _requirement_lines(
                     "software/agent/requirements.txt")}
        self.assertEqual(names, self.EXPECTED)


if __name__ == "__main__":
    unittest.main()
