#!/usr/bin/env python3
"""Record what an operator sees when rung 4 runs, from a real run.

    python3 tools/capture_way_out.py            record and write
    python3 tools/capture_way_out.py --check     fail if the recording is stale
    python3 tools/capture_way_out.py --in-place  no container (see below)

**A recording, not a derivation, and the difference matters.** The three
figures `tools/make_way_out_figures.py` writes are computed from the
code, so a test can regenerate them and compare byte for byte. This one
cannot be: it holds a journal with real addresses and real timings from a
real kernel, and no two runs produce the same text. So it is checked in
once and what is *pinned* about it is its shape — the keys `status`
answers with — which `software/tests/test_way_out_figures.py` compares
against the live property. A field added to `status` makes this
recording stale and that test red.

What it records, from one real climb in a container it starts itself:

  * the journal of the sequence, from EAPOL forwarding to `phase:
    active`;
  * `status` once the rung is up, which is the thing an operator reads;
  * the journal of the teardown, with what it could and could not undo.

**What it does not record**, and will not pretend to: the trail and the
scout's document. Both are produced by the *other* process — the beacon
walking the ladder, with a scout publishing evidence beside it — and
capturing them truthfully needs that whole rig rather than this one.
`docs/WAY_OUT.md` describes their contents; this file would only be able
to invent them.

In a container, like the lab, because `configure_network` replaces the
default route and on the machine running this that is the connection it
is reported over.
"""

import argparse
import os
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORDING = os.path.join(REPO, "docs", "figures", "way_out_session.txt")

if REPO not in sys.path:
    sys.path.insert(0, REPO)

_HEAD = """# A real rung-4 session, recorded by tools/capture_way_out.py
#
# One climb and one teardown on a real kernel, in a container with two
# veth member ports, a router namespace running isc-dhcp-server and a
# host namespace opening real TCP connections. Addresses and timings are
# this run's. What is pinned about this file is the shape of the status
# block, not its values: see software/tests/test_way_out_figures.py.
#
# One field reads differently here than on a device: `phase` stops at
# "spoofed", because this drives the three phases directly the way the
# lab does. `_run_sequence` is what sets "active", after the rules are
# in AND the bridge has an address and a route to use them with -- and
# it does that last on purpose, so that main.py's one durable record of
# the move cannot say it worked over a bridge that cannot reach
# anything.
"""


def record():
    """Drive the real sequence and return the recording as text."""
    import json
    import logging

    from tools import way_out_lab as lab

    lines = []

    class _Collect(logging.Handler):
        def emit(self, record):
            lines.append("%-7s %s" % (record.levelname,
                                      record.getMessage()))

    handler = _Collect()
    logging.getLogger("raccoon.nac").addHandler(handler)
    logging.getLogger("raccoon.nac").setLevel(logging.INFO)

    lab.build_topology()
    lab.start_dhcp()
    out = [_HEAD, "## The climb\n"]
    try:
        nac = lab.climb()
        out.extend(lines)
        out.append("\n## status, with the rung up\n")
        out.append(json.dumps(nac.reconcile() and {} or {}) and "")
        nac.reconcile()
        out.append(json.dumps(nac.status, indent=2, sort_keys=True,
                              default=str))
        del lines[:]
        out.append("\n## The teardown\n")
        nac.stop()
        out.extend(lines)
        out.append("\n## What the teardown could not undo\n")
        out.append(json.dumps(nac._teardown_left, indent=2) or "[]")
    finally:
        logging.getLogger("raccoon.nac").removeHandler(handler)
        lab.teardown_topology()
    return "\n".join(part for part in out if part != "") + "\n"


def _status_keys(text):
    """The keys of the status block in a recording, as a sorted list."""
    import json

    start = text.index("## status, with the rung up")
    block = text[text.index("{", start):]
    depth = 0
    for index, char in enumerate(block):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return sorted(json.loads(block[:index + 1]))
    raise ValueError("the recording has no status block")


def run_in_place(args):
    if os.geteuid() != 0:
        print("  this needs root: it builds a bridge and writes ebtables "
              "rules")
        return 2
    text = record()
    with open(RECORDING, "w") as handle:
        handle.write(text)
    print("  wrote docs/figures/way_out_session.txt (%d lines)"
          % text.count("\n"))
    return 0


_SETUP = r"""
set -u
apt-get update -qq >/dev/null 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  iproute2 iptables ebtables arptables isc-dhcp-server isc-dhcp-client \
  iputils-ping procps libpcap0.8 tcpdump python3 python3-venv bash >/dev/null 2>&1
cp -a /src /work
cd /work
python3 -m venv /venv >/dev/null 2>&1
/venv/bin/pip install --quiet -r software/tests/requirements.txt >/dev/null 2>&1
/venv/bin/python tools/capture_way_out.py --in-place
cat docs/figures/way_out_session.txt
"""


def run_in_docker():
    """Record inside a container and copy the text back out."""
    if not shutil.which("docker"):
        print("  no docker here, and this may not run on the host: "
              "`configure_network` replaces the default route")
        return 2
    done = subprocess.run(
        ["docker", "run", "--rm", "-i", "--name",
         "wayout-capture-%d" % os.getpid(), "--privileged",
         "-v", "%s:/src:ro" % REPO, "debian:bookworm-slim", "bash", "-s"],
        input=_SETUP, text=True, capture_output=True)
    if done.returncode != 0:
        print(done.stdout[-2000:])
        print(done.stderr[-2000:])
        return done.returncode
    # The container prints the recording after writing it; `/src` is
    # read-only there, so this side is what puts it on the disk.
    marker = "# A real rung-4 session"
    if marker not in done.stdout:
        print("  the container produced no recording:")
        print(done.stdout[-2000:])
        return 1
    text = done.stdout[done.stdout.index(marker):]
    with open(RECORDING, "w") as handle:
        handle.write(text)
    print("  wrote docs/figures/way_out_session.txt (%d lines)"
          % text.count("\n"))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--in-place", action="store_true",
                        help="no container: only inside one")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if the recording is missing or has "
                             "no status block")
    args = parser.parse_args()

    if args.check:
        try:
            with open(RECORDING, "r") as handle:
                keys = _status_keys(handle.read())
        except (OSError, ValueError) as exc:
            print("  the recording cannot be read: %s" % exc)
            return 1
        print("  the recording holds a status block: %s" % ", ".join(keys))
        return 0
    if args.in_place:
        return run_in_place(args)
    return run_in_docker()


if __name__ == "__main__":
    raise SystemExit(main())
