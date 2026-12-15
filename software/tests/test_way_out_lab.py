"""`tools/way_out_lab.py`, judged without root and without Docker.

**The driver that keeps rung 4 honest has to be kept honest itself.**
Its scenarios run on a real kernel in CI; nothing there can check the
things that make it *trustworthy* rather than merely green:

  * that it refuses to run where it would damage the machine, because
    `configure_network` replaces the default route and on a CI runner
    that is the connection the job is reported over;
  * that "I could not run" and "it failed" stay different exit codes,
    which is `tools/e2e_lab.py`'s convention and the reason a red run
    can be read without opening it;
  * that the tools a scenario needs are named, because the first run of
    this lab reported "could not discover downstream device MAC" six
    times over a missing `tcpdump` -- a true sentence about the
    component from a lab that could not have answered otherwise;
  * that every scenario is reachable, named on the page and run by CI, a
    scenario nobody runs being worse than none.
"""

import ast
import io
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
DRIVER = REPO / "tools" / "way_out_lab.py"
WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"
PAGE = REPO / "docs" / "WAY_OUT.md"


class TestTheDriverRefusesWhereItWouldDoHarm(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.source = DRIVER.read_text()
        cls.tree = ast.parse(cls.source)

    def test_it_runs_in_a_container_unless_told_otherwise(self):
        """Driven, not read: the source said this when it was false.

        A check that `run_in_docker` is *mentioned* in `main` passes
        over a `main` that never reaches it -- the "assertion too loose
        to tell two halves apart" species, measured by a mutation that
        made every default run touch this machine's own network.
        """
        from tools import way_out_lab

        for argv, want in ((["way_out_lab.py"], "docker"),
                           (["way_out_lab.py", "happy"], "docker"),
                           (["way_out_lab.py", "--in-place"], "place"),
                           (["way_out_lab.py", "happy", "--in-place"],
                            "place")):
            with self.subTest(" ".join(argv)):
                took = []
                with patch.object(way_out_lab, "run_in_docker",
                                  lambda *a, **k: took.append("docker")
                                  or 0), \
                        patch.object(way_out_lab, "run_in_place",
                                     lambda *a, **k: took.append("place")
                                     or 0), \
                        patch.object(sys, "argv", argv):
                    self.assertEqual(way_out_lab.main(), 0)
                self.assertEqual(
                    took, [want],
                    "%r took the %s path: the scenarios replace the "
                    "default route, and on a CI runner that is the "
                    "connection the job is reported over"
                    % (" ".join(argv), took or "no"))

    def _quiet(self):
        """Swallow the driver's own print, which is for an operator.

        **Because the suite's last line is read as its verdict.** These
        two tests call `run_in_place`, which prints why it refuses --
        and that landed in the discovery run's output, so `tail -1` on a
        green suite showed "this needs root: it builds a bridge and
        writes ebtables rules" where the verdict belongs. The same
        species `tools/mutation_check.py` records about "a
        summary-shaped line a test printed".
        """
        buffer = io.StringIO()
        patcher = patch.object(sys, "stdout", buffer)
        patcher.start()
        self.addCleanup(patcher.stop)
        return buffer

    def test_running_in_place_needs_root_and_says_so(self):
        # Exit 2 is "I could not run" and 1 is "it failed". A refusal
        # that answered 1 would read as a defect in the component.
        from tools import way_out_lab

        said = self._quiet()

        # With every tool present, so the euid check is the only thing
        # that can refuse: otherwise this passes over a driver that
        # dropped it.
        with patch.object(os, "geteuid", lambda: 1000), \
                patch.object(way_out_lab.shutil, "which",
                             lambda tool: "/usr/sbin/" + tool), \
                patch.object(way_out_lab, "build_topology",
                             lambda: self.fail("a non-root run built a "
                                               "bridge")):
            self.assertEqual(
                way_out_lab.run_in_place(["happy"]), 2,
                "a refusal to run shares its exit code with a failure, "
                "so a red run cannot be read without opening it")
        self.assertIn("this needs root", said.getvalue(),
                      "the refusal does not say why, so whoever reads a "
                      "2 has to open the driver")

    def test_a_missing_tool_is_a_refusal_and_not_a_failure(self):
        from tools import way_out_lab

        said = self._quiet()

        with patch.object(os, "geteuid", lambda: 0), \
                patch.object(way_out_lab.shutil, "which", lambda _t: None):
            self.assertEqual(way_out_lab.run_in_place(["happy"]), 2)

    def test_the_tools_a_scenario_needs_are_named(self):
        from tools import way_out_lab

        for tool in ("ip", "ebtables", "arptables", "dhcpd", "ping",
                     "tcpdump"):
            self.assertIn(
                tool, way_out_lab.TOOLS,
                "%s is not checked for, so a lab without it reports a "
                "defect in the component instead of in itself" % tool)

    def test_a_missing_kernel_table_is_not_a_failure(self):
        body = self.source[self.source.index("def run_in_place"):]
        self.assertIn("ebtables nat table", body,
                      "a kernel with no ebtables nat table would read as "
                      "a product fault")


class TestEveryScenarioIsOneOfTheFindings(unittest.TestCase):
    """A scenario that is not a past Critical is a scenario nobody needs.

    Each of these ran by hand once, found something, and was never run
    again. The list is the point of the driver.
    """

    @classmethod
    def setUpClass(cls):
        from tools import way_out_lab

        cls.lab = way_out_lab
        cls.source = DRIVER.read_text()

    def test_the_six_scenarios_are_all_present(self):
        self.assertEqual(
            sorted(self.lab.SCENARIOS),
            ["bounced", "flushed", "happy", "ipv6", "no-host",
             "reboot", "renewed", "restored", "silent", "teardown"],
            "a scenario was added or removed without this test being "
            "told which finding it stands for")

    def test_each_one_is_described_at_the_top_of_the_file(self):
        opened = self.source.index('"""')
        head = self.source[opened:self.source.index('"""', opened + 3)]
        for name in self.lab.SCENARIOS:
            self.assertIn(
                "`%s`" % name, head,
                "%s is not described where a reader looks first, so "
                "nobody can tell what a red one means" % name)

    def test_every_scenario_asserts_something(self):
        # A scenario that cannot fail is a scenario that proves nothing.
        for name, run in sorted(self.lab.SCENARIOS.items()):
            body = self.source[self.source.index("def %s("
                                                 % run.__name__):]
            body = body[:body.index("\ndef ")]
            self.assertIn("raise Fail", body,
                          "scenario %s has no assertion" % name)

    def test_the_findings_are_named_in_the_scenarios(self):
        """The evidence each one carries, in its own words.

        Not a style check: a scenario whose failure message does not say
        *what* the kernel did sends somebody to read the driver instead
        of the device.
        """
        flat = " ".join(self.source.split())
        for phrase in (
                "packet loss where there must be none",
                "deleted somebody else's rules",
                "did not put the identity's outbound half back",
                "a reading of a kernel that has no bridge",
                "a boot's rules accumulated",
                "took an operator's own rule with it",
                "an address the server has freed",
                "the silence window never closed",
                "no default route at all",
                "still on a member port while the rung is up"):
            # The source's own line breaks split these across string
            # literals, so the comparison is against the flattened text:
            # what matters is that the sentence exists, not how it is
            # wrapped.
            self.assertIn(phrase, flat.replace('" "', ""),
                          "no scenario says %r, so one of the findings "
                          "this driver exists for is not asserted"
                          % phrase)


class TestTheLabIsRunAndIsFindable(unittest.TestCase):

    def test_ci_runs_every_scenario(self):
        said = WORKFLOW.read_text()
        self.assertIn(
            "python3 tools/way_out_lab.py", said,
            "the lab is in the repository and CI does not run it, which "
            "is how the last eleven rounds' findings were lost between "
            "rounds")
        job = said[said.index("  way_out:"):]
        self.assertIn("timeout-minutes", job.split("steps:")[0],
                      "the job has no timeout, so a wedged lab holds a "
                      "runner for six hours")
        self.assertNotIn(
            "tools/way_out_lab.py --in-place", said,
            "CI runs the scenarios without a container, and they "
            "replace the runner's default route")

    def test_the_page_tells_an_operator_it_exists(self):
        said = PAGE.read_text()
        self.assertIn("tools/way_out_lab.py", said,
                      "nothing on this rung's own page says how to run "
                      "it against a real kernel")


class TestTheDriverDoesNotTouchTheRealStateDirectory(unittest.TestCase):
    """It runs as root. What it writes has to be its own.

    The scenarios write a DHCP config, a lease file and a pid file; a
    driver that put those under the implant's own state directory would
    make a lab run look like a deployment.
    """

    def test_everything_it_writes_is_under_run_wo(self):
        source = DRIVER.read_text()
        for match in re.findall(r'open\("([^"]+)"', source):
            self.assertTrue(
                match.startswith("/run/wo/")
                or match.startswith("/var/lib/dhcp/"),
                "the driver writes %s, which is not its own" % match)
        for match in re.findall(r'makedirs\("([^"]+)"', source):
            self.assertTrue(
                match.startswith("/run/wo")
                or match.startswith("/var/lib/dhcp"),
                "the driver creates %s, which is not its own" % match)


if __name__ == "__main__":
    unittest.main()
