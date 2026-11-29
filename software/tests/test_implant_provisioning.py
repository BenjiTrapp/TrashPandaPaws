#!/usr/bin/env python3
"""The implant's provisioning can install what it declares.

Both paths do the same two things for Python: a venv with
`--system-site-packages`, then `pip install -r software/requirements.txt`
into it. `software/setup/bootstrap.sh` provisions a host that is already
running; the first-boot script `software/setup/build_image.sh` writes does
it on the device's first boot. Neither installs a C compiler or Python's
headers, and both install `portaudio19-dev` -- a package of headers, which
is only useful to something that compiles.

Measured in a native aarch64 Debian container carrying exactly
`bootstrap.sh`'s apt list, on 2026-11-29:

    building 'pyaudio._portaudio' extension
    error: [Errno 2] No such file or directory: 'aarch64-linux-gnu-gcc'
    ERROR: Failed building wheel for pyaudio

`pyaudio` 0.2.14 publishes **no** Linux aarch64 wheel -- only an sdist --
so on the architecture the implant ships on, the install has to compile,
and the provisioning gave it nothing to compile with. The headers were
there and the compiler was not.

This is about a C compiler and nothing else. No Rust toolchain reaches the
implant: `aardwolf` is the package that would need one, NetExec is the only
thing that wants `aardwolf`, and neither provisioning path installs
NetExec -- which `test_launcher_netexec.py` holds in place.
"""

import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

BOOTSTRAP = REPO_ROOT / "software" / "setup" / "bootstrap.sh"
BUILD_IMAGE = REPO_ROOT / "software" / "setup" / "build_image.sh"
REQUIREMENTS = REPO_ROOT / "software" / "requirements.txt"

# What a source build of a Python extension needs on Debian: something to
# compile with, and Python's own headers. `build-essential` brings both but
# brings a great deal else with it, and this device is impersonating an IP
# phone -- so the narrow pair is what is asked for, which is also what
# `software/c2/Dockerfile` installs for the same reason.
COMPILER = ("gcc", "build-essential")
HEADERS = ("python3-dev", "build-essential")


def _apt_packages(text):
    """The package names an `apt-get install` in this script asks for.

    Continuations are joined **before** the lines are matched. The first
    version of this joined them after, and `[^\n]*` had already eaten the
    trailing backslash -- so every list came back empty, two assertions
    passed vacuously and the "both paths ask for the same packages" test
    compared two empty sets. A parser that reads nothing agrees with
    everything.
    """
    joined = text.replace("\\\n", " ")
    found = set()
    for line in joined.splitlines():
        if "apt-get install" not in line:
            continue
        tail = line.split("apt-get install", 1)[1]
        for word in tail.split():
            if word.startswith("-") or word.startswith("$") or "/" in word:
                continue
            found.add(word)
    return found


def _pip_installs_requirements(text):
    return bool(re.search(r"pip[^\n]*install[^\n]*requirements\.txt", text))


class TestBothPathsCanCompileWhatTheyInstall(unittest.TestCase):
    PATHS = (("bootstrap.sh", BOOTSTRAP), ("build_image.sh", BUILD_IMAGE))

    def test_both_paths_install_the_requirements(self):
        # The premise. If a path stops doing this, the rest of this class
        # is about nothing and should be deleted rather than left green.
        for name, path in self.PATHS:
            with self.subTest(path=name):
                self.assertTrue(_pip_installs_requirements(path.read_text()),
                                "%s no longer installs requirements.txt"
                                % name)

    def test_a_requirement_really_has_no_aarch64_wheel(self):
        # The reason this class exists, stated from the file rather than
        # from memory: pyaudio is in the implant's requirements and
        # publishes no Linux aarch64 wheel, so the install compiles.
        names = [line.split("#", 1)[0].strip().split(">")[0].split("=")[0]
                 for line in REQUIREMENTS.read_text().splitlines()
                 if line.split("#", 1)[0].strip()]
        self.assertIn("pyaudio", names,
                      "pyaudio left the requirements; if nothing there "
                      "compiles any more, this class can go")

    def test_both_paths_install_a_c_compiler(self):
        for name, path in self.PATHS:
            packages = _apt_packages(path.read_text())
            with self.subTest(path=name):
                self.assertTrue(
                    packages & set(COMPILER),
                    "%s pip-installs requirements.txt, one of which has no "
                    "aarch64 wheel, and installs none of %s -- so the "
                    "install compiles with nothing" % (name, list(COMPILER)))

    def test_both_paths_install_pythons_headers(self):
        for name, path in self.PATHS:
            packages = _apt_packages(path.read_text())
            with self.subTest(path=name):
                self.assertTrue(
                    packages & set(HEADERS),
                    "%s has no %s, so Python.h is absent and a source "
                    "build fails after the compiler is found"
                    % (name, list(HEADERS)))

    def test_the_headers_it_already_had_are_still_there(self):
        # portaudio19-dev and libpcap-dev were already installed, which is
        # what made the missing compiler a half-finished intention rather
        # than a decision. They must not be dropped in the fix.
        for name, path in self.PATHS:
            packages = _apt_packages(path.read_text())
            with self.subTest(path=name):
                for header in ("portaudio19-dev", "libpcap-dev"):
                    self.assertIn(header, packages)

    def test_no_rust_toolchain_reaches_the_implant(self):
        # The constraint this fix must not cross. `aardwolf` is the one
        # package that would need Rust, NetExec is the only thing that
        # wants it, and neither path installs NetExec.
        for name, path in self.PATHS:
            text = path.read_text()
            with self.subTest(path=name):
                for forbidden in ("rustup", "cargo", "rustc",
                                  "sh.rustup.rs"):
                    self.assertNotIn(forbidden, text)

    def test_the_two_paths_ask_for_the_same_packages(self):
        # They provision the same device and have drifted before; a package
        # in one and not the other is a device that behaves differently
        # depending on which script touched it.
        boot = _apt_packages(BOOTSTRAP.read_text())
        image = _apt_packages(BUILD_IMAGE.read_text())
        # Not vacuously: two empty sets are equal, and that is exactly how
        # the first version of this test passed.
        self.assertGreater(len(boot), 10, sorted(boot))
        self.assertGreater(len(image), 10, sorted(image))
        self.assertEqual(
            sorted(boot - image), [],
            "bootstrap.sh installs packages the first-boot script does not")
        self.assertEqual(
            sorted(image - boot), [],
            "the first-boot script installs packages bootstrap.sh does not")


if __name__ == "__main__":
    unittest.main()
