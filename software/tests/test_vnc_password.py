#!/usr/bin/env python3
"""The VNC password has no default, for the reason `encryption_key` has none.

`configs/raccoon.yaml` says, in its own agent section, "Secrets never go in
this file, because this file is in git" -- and then shipped
`vnc_password: "raccoon"` four hundred lines further down. *Known limits*
recorded it as "a default someone will copy rather than an open door",
which is true and is not a reason to ship it: a default nobody has to
choose is a default everybody keeps.

`software/c2/beacon.py`'s `decode_key` already settles the shape this
repository uses for a secret it cannot invent -- no default, no
derivation, and a refusal that names the field and how to make a value:

    "%s is required: there is no default key and none is derived.
     Generate one with: %s"

So VNC follows it. Two places had to change, and the second is the one a
reader would miss: emptying the YAML alone changes nothing, because
`remote_access.sh` carried `VNC_PASSWORD="${VNC_PASSWORD:-raccoon}"` in
its own defaults block and would have put the literal back.

**What this deliberately does not do.** VNC ships disabled, and a disabled
feature with no password is not a problem to solve -- so the refusal fires
where it matters and nowhere else: `install_vnc` with `vnc_enabled: true`
and no password refuses, and the shipped configuration still installs
end to end without one.
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

SCRIPT = REPO_ROOT / "software" / "setup" / "remote_access.sh"
SHIPPED = REPO_ROOT / "configs" / "raccoon.yaml"


def _code_lines(path):
    """The script's commands, with comments stripped.

    A check that reads a comment is answered by the comment -- the scar
    `_directive_lines` in test_docs.py carries and the one
    `test_launcher_netexec.py` re-learned. These assertions are about what
    the script *runs*, so the prose explaining why there is no default
    must not be able to satisfy or to break them.
    """
    out = []
    for line in path.read_text().splitlines():
        if line.lstrip().startswith("#"):
            continue
        out.append(line.split("#", 1)[0])
    return "\n".join(out)


class TestTheShippedConfigCarriesNoVncPassword(unittest.TestCase):
    def test_the_yaml_ships_an_empty_value(self):
        text = SHIPPED.read_text()
        found = re.search(r"^\s*vnc_password:\s*(.*)$", text, re.M)
        self.assertIsNotNone(found, "the key is gone; it should be present "
                                    "and empty, so an operator sees it")
        self.assertIn(found.group(1).strip(), ('""', "''"),
                      "configs/raccoon.yaml ships a VNC password, in a file "
                      "that says secrets never go in it")

    def test_no_literal_raccoon_remains_as_a_password_anywhere(self):
        # The shell default is the half that emptying the YAML does not
        # reach: `VNC_PASSWORD="${VNC_PASSWORD:-raccoon}"` would have put
        # it straight back.
        # The offending lines, not the whole script, in the message: a
        # failure that prints six hundred lines is a failure nobody reads.
        code = _code_lines(SCRIPT)
        guilty = [line.strip() for line in code.splitlines()
                  if "VNC_PASSWORD" in line and "raccoon" in line]
        self.assertEqual(
            guilty, [],
            "remote_access.sh still defaults the VNC password: %s"
            % "; ".join(guilty))


class TestEnablingVncWithoutAPasswordIsRefused(unittest.TestCase):
    """The refusal, run rather than read.

    `install_vnc` is sourced out of the script and called with the two
    variables it reads, so this tests the function the device runs and not
    a copy of it. `apt-get` and `x11vnc` are never reached: the refusal is
    before them, which is the point -- a device that installed a VNC
    server and then could not set a password would be worse than one that
    refused.
    """

    def run_install_vnc(self, enabled, password):
        script = r"""
        set -u
        NC= ; GREEN= ; YELLOW= ; RED= ; CYAN=
        log()  { echo "[+] $*"; }
        warn() { echo "[!] $*"; }
        err()  { echo "[-] $*"; }
        info() { echo "[*] $*"; }
        VNC_ENABLED=%s
        VNC_PASSWORD=%s
        VNC_PASSWD_FILE=/dev/null
        VNC_RESOLUTION=640x480
        # Anything the refusal must come before.
        apt-get() { echo "APT WAS CALLED"; }
        x11vnc()  { echo "X11VNC WAS CALLED"; }
        command() { return 1; }
        dpkg()    { return 1; }
        mkdir()   { echo "MKDIR WAS CALLED"; }
        systemctl() { :; }
        eval "$(sed -n '/^install_vnc()/,/^}/p' %s)"
        install_vnc
        echo "EXIT=$?"
        """ % (enabled, password, str(SCRIPT))
        return subprocess.run(["bash", "-c", script], capture_output=True,
                              text=True)

    def test_enabled_with_an_empty_password_refuses_before_installing(self):
        done = self.run_install_vnc("1", '""')
        said = done.stdout + done.stderr
        self.assertNotIn("APT WAS CALLED", said,
                         "it started installing before checking")
        self.assertNotIn("X11VNC WAS CALLED", said)
        self.assertIn("vnc_password", said,
                      "the refusal does not name the field to set")
        self.assertRegex(said, r"(?i)requir|no default|set ",
                         "the refusal does not say what to do")

    def test_disabled_with_no_password_is_still_just_skipped(self):
        # The shipped configuration. A refusal here would make the default
        # install fail, which is the opposite of the point.
        done = self.run_install_vnc("0", '""')
        said = done.stdout + done.stderr
        self.assertIn("skipping", said.lower())
        self.assertNotIn("APT WAS CALLED", said)

    def test_enabled_with_a_password_gets_past_the_check(self):
        done = self.run_install_vnc("1", '"a-real-secret"')
        said = done.stdout + done.stderr
        self.assertIn("Installing VNC server", said,
                      "a configured password was refused anyway: %r" % said)


class TestTheRefusalFollowsDecodeKeysShape(unittest.TestCase):
    def test_it_says_there_is_no_default_and_how_to_make_one(self):
        code = _code_lines(SCRIPT)
        self.assertIn("vnc_password", code)
        # The same two things `decode_key` says: that none is derived, and
        # a command that makes one. Asserted with a short message, because
        # the haystack here is the whole script.
        import re as _re

        self.assertTrue(
            _re.search(r"(?i)no default", code),
            "the refusal in remote_access.sh does not say that no VNC "
            "password is derived, which is what decode_key says")
        self.assertTrue(
            _re.search(r"openssl|urandom|pwgen|head -c", code),
            "the refusal in remote_access.sh does not show how to "
            "generate a password")


if __name__ == "__main__":
    unittest.main()
