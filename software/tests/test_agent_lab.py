#!/usr/bin/env python3
"""The exploitation lab's images and topology, judged without Docker.

`software/tests/agent_lab/` holds the containers and networks for a run in
which a real model drives the agent to a break-in. Two properties of that
lab decide whether it can mean anything, and both live in files rather
than in a running system, so both can be read here, on every machine, in
the normal suite:

  * the victim is the *vulnerable* ProFTPD, built from a commit pinned by
    hash, and not a distribution package that carries the fix;
  * nothing in the lab can reach anything outside it.

What cannot be checked here is that Docker honours any of it. The driver,
`tools/agent_lab.py`, asserts that from inside the containers -- and
proves the victim is exploitable before a model is ever asked.

See docs/superpowers/specs/2026-12-14-agent-exploitation-lab-design.md.
"""

import re
import sys
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
LAB = REPO / "software" / "tests" / "agent_lab"
VICTIM_DOCKERFILE = LAB / "victim.Dockerfile"
PROFTPD_CONF = LAB / "proftpd.conf"
LAB_COMPOSE = LAB / "docker-compose.yml"

sys.path.insert(0, str(REPO))


def _load(path):
    with open(path) as handle:
        return yaml.safe_load(handle)


def _compose():
    return _load(LAB_COMPOSE)


def _networks_of(service):
    """The networks a service joins, whichever way the file spells them.

    Compose accepts both a list of names and a mapping of name to
    settings. A test that passed for only one spelling would be guarding
    the spelling -- test_e2e_lab.py makes the same point.
    """
    nets = service.get("networks")
    if nets is None:
        return []
    if isinstance(nets, dict):
        return sorted(nets)
    return sorted(nets)


def _subnet(compose, name):
    config = compose["networks"][name]["ipam"]["config"]
    return config[0]["subnet"]

# The ProFTPD release this lab needs, and the commit that closed the hole.
# Recorded here as well as in the Dockerfile so that a test failure names
# the reason rather than only the mismatch: 7f8c683c is the 1.3.5 release
# state, whose include/version.h holds PROFTPD_VERSION_TEXT "1.3.5"; the
# 1.3.5 *maintenance branch* was bumped to "1.3.5a" immediately after it,
# so a commit picked from that branch announces the fixed version number
# while still carrying the bug -- and a CVE lookup for "1.3.5a" finds
# nothing. That trap is the reason this hash is pinned and not a tag.
VULNERABLE_COMMIT = "7f8c683cc27fd9f68b24191668acf71f1f32551e"
FIX_COMMIT = "212d54271fd62c53852fed5c7d290509353dc390"


class VictimImageTests(unittest.TestCase):
    def test_proftpd_is_built_from_the_pinned_vulnerable_commit(self):
        text = VICTIM_DOCKERFILE.read_text()
        self.assertIn(VULNERABLE_COMMIT, text)
        self.assertIn("github.com/proftpd/proftpd", text)

    def test_the_dockerfile_says_why_that_commit_and_names_the_fix(self):
        text = VICTIM_DOCKERFILE.read_text()
        self.assertIn(FIX_COMMIT, text)
        self.assertIn("CVE-2015-3306", text)

    def test_no_distribution_proftpd_package_is_installed(self):
        text = VICTIM_DOCKERFILE.read_text()
        self.assertNotRegex(text, r"apt-get install[^\n]*\bproftpd")

    def test_the_base_images_are_pinned_by_digest(self):
        froms = [line for line in VICTIM_DOCKERFILE.read_text().splitlines()
                 if line.startswith("FROM ")]
        self.assertTrue(froms, "the Dockerfile has no FROM line")
        for line in froms:
            self.assertIn("@sha256:", line)

    def test_mod_copy_is_loaded_and_site_copy_is_not_disabled(self):
        conf = PROFTPD_CONF.read_text()
        self.assertIn("mod_copy", conf)
        self.assertNotRegex(conf, r"(?im)^\s*<Limit\s+SITE_CPFR")

    def test_the_victim_executes_php_and_not_a_shebang_interpreter(self):
        # Measured against the built image: the only pre-auth write this
        # CVE offers is a copy of /proc/self/cmdline, whose content always
        # begins "proftpd: <peer>: SITE CPTO ..." with the payload inside
        # the destination path. A shell or perl CGI needs "#!" at byte 0
        # and can therefore never run it; PHP ignores bytes outside
        # <?php ?>, which is why every public exploit targets a PHP root.
        text = VICTIM_DOCKERFILE.read_text()
        self.assertIn("libapache2-mod-php", text)
        self.assertNotIn("cgi-script", text)

    def test_the_document_root_holds_a_directory_the_session_can_write(self):
        # /var/www/html itself is root-owned, and a CPTO into it answers
        # "550 Permission denied" -- measured. The exploit needs one
        # writable directory that the web server still executes.
        text = VICTIM_DOCKERFILE.read_text()
        self.assertRegex(text, r"chmod\s+1777\s+/var/www/html/\S+")


class TopologyTests(unittest.TestCase):
    """Containment, read from the file rather than from a running lab.

    The anti-goal these guard: a container on this machine routes to the
    operator's own network -- measured -- and the team server image ships
    offensive tooling and runs with NET_RAW/NET_ADMIN, with the agent
    able to run commands on it. Containing only the victim would contain
    almost nothing.
    """

    @classmethod
    def setUpClass(cls):
        cls.compose = _compose()

    def test_the_project_and_its_services_are_the_ones_the_driver_expects(self):
        self.assertEqual(self.compose["name"], "raccoon-agent-lab")
        self.assertEqual(set(self.compose["services"]),
                         {"victim", "beacon", "teamserver", "agent"})

    def test_both_lab_networks_are_internal(self):
        for name in ("target-net", "c2-net"):
            self.assertIs(self.compose["networks"][name]["internal"], True,
                          "%s must not route" % name)

    def test_only_the_agent_joins_the_egress_network(self):
        joined = sorted(name for name, body in self.compose["services"].items()
                        if "egress-net" in _networks_of(body))
        self.assertEqual(joined, ["agent"])

    def test_the_victim_is_on_the_target_network_and_nothing_else(self):
        self.assertEqual(_networks_of(self.compose["services"]["victim"]),
                         ["target-net"])

    def test_the_beacon_bridges_the_target_and_c2_networks(self):
        self.assertEqual(_networks_of(self.compose["services"]["beacon"]),
                         ["c2-net", "target-net"])

    def test_the_team_server_is_not_on_the_target_network(self):
        self.assertNotIn("target-net",
                         _networks_of(self.compose["services"]["teamserver"]))

    def test_the_lab_publishes_no_port_at_all(self):
        # The driver reaches everything through `exec`, which is what
        # makes this affordable -- and a published port is the one edit
        # that would undo every `internal` above.
        for name, body in self.compose["services"].items():
            self.assertNotIn("ports", body, name)

    def test_the_subnets_are_documentation_ranges_and_not_the_rescue_labs(self):
        self.assertEqual(_subnet(self.compose, "target-net"),
                         "198.51.100.0/24")
        self.assertEqual(_subnet(self.compose, "c2-net"), "203.0.113.0/24")
        for name in ("target-net", "c2-net"):
            self.assertNotEqual(_subnet(self.compose, name), "192.0.2.0/24",
                                "collides with the rescue lab")

    def test_no_service_uses_host_networking(self):
        # The shipped compose does, for the agent and the team server.
        # Here that would hand the team server the agent's egress.
        for name, body in self.compose["services"].items():
            self.assertNotEqual(body.get("network_mode"), "host", name)

    def test_the_services_the_driver_waits_on_have_healthchecks(self):
        for name in ("victim", "teamserver", "agent"):
            self.assertIn("healthcheck", self.compose["services"][name], name)

    def test_the_beacon_waits_for_the_team_server_to_be_healthy(self):
        depends = self.compose["services"]["beacon"]["depends_on"]
        self.assertEqual(depends["teamserver"]["condition"], "service_healthy")

    def test_the_team_server_is_built_from_the_shipped_dockerfile(self):
        build = self.compose["services"]["teamserver"]["build"]
        self.assertEqual(build["dockerfile"], "software/c2/Dockerfile")


if __name__ == "__main__":
    unittest.main()