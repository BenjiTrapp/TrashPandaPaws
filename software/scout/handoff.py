#!/usr/bin/env python3
"""The seven files the beacon and the scout meet over, from the scout's side.

`software/c2/beacon.py` is served to a target as source text and may
import only the standard library, so it cannot import this module and this
module cannot import it. The names and versions below are therefore
**copied** into `beacon.py` -- the arrangement the rescue record already
has (`beacon.py:1686-1692`) -- and `test_way_out_handoff.py` compares the
two and fails when they drift.

**Why files and not a socket.** `raccoon-beacon.service` runs
`beacon_standalone` and `raccoon-implant.service` runs `main.py`, so
`_stuck_cycles` and the scout's evidence are in-memory state of different
processes. A socket between them would be a listener on a device built to
look like an IP phone; a file is one line of JSON that says nothing about
the team server.

**Not under /tmp.** Both units set `PrivateTmp=true`, so each process
would get its own private `/tmp` and the handoff would silently never
happen. `c2.way_out.state_dir` names a real directory, and the beacon's
reader refuses a `/tmp` path by name with that reason.

Seven files, and which side owns each. This heading said five and the
summary line above it said two, through three commits that added a
name -- while `ours`, `_ensure_dir`, the shipped config and the operator
page all carried the right number and the page explains why the number
has to be right. The module that owns the names was the one place it
was wrong, because nothing read it; a test now does, from the names
these constants define.

    way_out_state.json      the beacon writes, the scout reads.  The stuck
                            window: how long, on what evidence, and how
                            much of its budget it has spent.
    way_out_scout.json      the scout writes, the beacon reads.  The
                            evidence from the tap, the rungs the scout
                            believes are available, and -- in the model
                            stage -- one recommendation.  Removed when
                            the window closes: it names the host's MAC,
                            its IP, its proxies and its resolvers.
    way_out_trail.jsonl     the beacon writes, nobody here reads.  One
                            line per attempt, kept after the state file is
                            gone, which is what makes a burned implant a
                            lesson.  It was this module's to write, and a
                            review moved it: see `trail_path` below.
    way_out_borrow.json     the scout writes, a borrow verb reads.  The
                            credentials themselves and the portal request
                            to replay: the half that can carry a secret,
                            which is why it is not in the document -- and
                            why the scout removes it when the window
                            closes rather than leaving a captured
                            password on the disk.
    way_out_identity.json   the beacon writes, main.py reads.  Rung 4's
                            cross-process trigger.
    way_out_radio.lease     the beacon writes, nobody here reads.  The
                            radio rung's own DHCP lease, kept out of
                            `/var/lib/dhcp` so the rollback can release
                            exactly this one.
    way_out_radio.route     the beacon writes, nobody here reads.  What
                            the radio rung installed in policy table 100
                            and what it displaced there -- the one file
                            of these that has to outlive a window,
                            because the process that wrote it may not.

Every write is atomic and 0600: a scratch file named `.<name>.XXXXXX` in
the same directory, fsynced, moved over the target -- the shape `tunnel/shell.py` and
`tunnel/keys.py` already write their own small documents with, for the
same two reasons. Whoever reads one never sees half of one, and the file
is private from the instant it exists.
"""

import json
import logging
import os
import stat
import tempfile
import time
from typing import Optional

logger = logging.getLogger("raccoon.scout.handoff")

STATE_NAME = "way_out_state.json"
DOCUMENT_NAME = "way_out_scout.json"
TRAIL_NAME = "way_out_trail.jsonl"
BORROW_NAME = "way_out_borrow.json"
IDENTITY_NAME = "way_out_identity.json"

# Bumped when a reader would misread the older shape. A reader that finds
# another version treats the file as absent rather than guessing, because
# the two halves are upgraded by two different installs and a half-read
# document is a decision made on a misunderstanding.
STATE_VERSION = 1
DOCUMENT_VERSION = 1
BORROW_VERSION = 1

_PRIVATE_FILE = 0o600
_PRIVATE_DIR = 0o700


def state_path(state_dir: str) -> str:
    return os.path.join(state_dir, STATE_NAME)


def document_path(state_dir: str) -> str:
    return os.path.join(state_dir, DOCUMENT_NAME)


def trail_path(state_dir: str) -> str:
    """Where the trail is, which is all this module still owns of it.

    The writer was here -- `append_trail` -- and it is gone. The scout
    copied new lines out of the window's file on its publishing clock,
    which lost every attempt made in a window's last interval (a leg
    delivering removes that file, and on a recovered implant the lost
    line is the attempt that *worked*) and duplicated what it had already
    copied when its unit restarted. The beacon is the only process that
    knows an attempt happened, so it appends the line itself, in the same
    call that records the attempt: `Beacon._way_out_append_trail`.

    The name and the path stay here, because they are what the two sides
    have to agree on, and the tests hold the beacon's copy against them.
    """
    return os.path.join(state_dir, TRAIL_NAME)


def borrow_path(state_dir: str) -> str:
    return os.path.join(state_dir, BORROW_NAME)


def identity_path(state_dir: str) -> str:
    return os.path.join(state_dir, IDENTITY_NAME)


# ── reading ──


def read_state(state_dir: str) -> Optional[dict]:
    """The beacon's stuck-window file, or None.

    None for every reason there is not to have one: no file, no directory,
    no permission, half a file, a version this reader does not know. The
    scout publishes nothing while the answer is None, which is what keeps
    it quiet on a healthy implant.
    """
    return read_document_at(state_path(state_dir), STATE_VERSION)


def read_document(state_dir: str) -> Optional[dict]:
    """The scout's own document.

    Nothing in production calls this: the scout writes the document and
    the beacon reads it through its own copy of the reader, which is the
    whole point of the copies. It exists for this package's tests and for
    `tools/way_out_bench.py`, and that is said out loud because "a
    documented thing nothing calls" is exactly the shape of the worst
    defect this branch shipped.
    """
    return read_document_at(document_path(state_dir), DOCUMENT_VERSION)


def ours(path: str) -> Optional[bool]:
    """Whether `path` and its directory are this process's own to trust.

    The same test `trigger._ours` applies to rung 4's request file, and
    for the same reason one file over: `_ensure_dir` only runs when
    something *writes*, and a stuck cycle can read the borrow file
    without writing anything. Owned by this euid, and not writable by
    group or other -- on the file and on the directory holding it.

    **`None` for a file that is not there**, which is not a refusal:
    six of these seven files are absent for most of a deployment, and a
    reader that logged "somebody else can write this" about each of them
    said something false 2,880 times a day at the shipped poll -- and
    buried the one line that would have meant it.
    """
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return False
    try:
        holder = os.lstat(os.path.dirname(path) or ".")
    except OSError:
        return False
    mine = os.geteuid()
    for entry in (found, holder):
        if entry.st_uid != mine or entry.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
    return not stat.S_ISLNK(found.st_mode)


def read_document_at(path: str, version: int) -> Optional[dict]:
    verdict = ours(path)
    if verdict is False:
        logger.warning(
            "%s is not owned by this process (uid %d), or its directory is "
            "writable by somebody else, so it is not read: a file somebody "
            "else can write chooses what this implant does next",
            path, os.geteuid())
    if not verdict:
        return None
    try:
        with open(path, "rb") as handle:
            loaded = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(loaded, dict) or loaded.get("version") != version:
        return None
    return loaded


def read_borrow(state_dir: str) -> Optional[dict]:
    """The private half: the credentials and the portal request.

    Versioned like the other two, and for the sharpest form of the same
    reason: this is the file that selects a *credential*, and the two
    halves are upgraded by two different installs.

    The beacon reads this file through `Beacon._egress_borrow`, which
    carries its own copy of the reader; this one is for this package's
    tests, and the version it checks is the one that matters.
    """
    return read_document_at(borrow_path(state_dir), BORROW_VERSION)


# ── writing ──


def write_document(state_dir: str, document: dict) -> None:
    write_private_json(document_path(state_dir), document)


def write_borrow(state_dir: str, fields: dict) -> None:
    """The private half, stamped with when it was written.

    The stamp is what lets `Beacon._egress_borrow` tell a credential
    captured in *this* outage from one left behind by a previous one. The
    scout removes this file when a window closes, so the only way a stale
    one survives is a scout that died -- and then there is no fresh
    document either, and nothing else to notice with.
    """
    write_private_json(borrow_path(state_dir),
                       dict(fields, version=BORROW_VERSION,
                            written=time.time()))


def write_private_json(path: str, document: dict) -> None:
    """One small JSON file 0600: all of it, or none of it."""
    directory, name = os.path.split(path)
    _ensure_dir(directory)
    data = (json.dumps(document, sort_keys=True) + "\n").encode("utf-8")
    # Written to a scratch file and renamed, so a reader never sees half a
    # document -- and `mkstemp` creates it 0600 and refuses an existing
    # name, so a link planted at the *target* is replaced by the rename
    # rather than written through.
    descriptor, scratch = tempfile.mkstemp(prefix="." + name + ".",
                                           dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(scratch, _PRIVATE_FILE)
        os.replace(scratch, path)
    except Exception:
        try:
            os.unlink(scratch)
        except OSError:
            pass
        raise


def remove(path: str) -> None:
    """Delete a handoff file if it is there. Raises nothing.

    One production caller, `Scout._forget`, reached from all three places
    a window can end: one this process watched close, one that turned
    over between two of its polls, and one it never saw at all -- a
    process that *starts* holding the last outage's files, which is what
    a reboot of a healthy implant looks like. It removes the borrow file, which is the only one
    here that carries a secret, and the document, which names the host's
    MAC, IP, proxies and resolvers; nothing else would ever have removed
    either. The beacon removes its own window with
    `Beacon._way_out_clear_state`.

    **And any half-written copy of the same file.**
    `write_private_json` writes to `.<name>.XXXXXX` beside the target
    and renames, and it unlinks its own scratch on any exception -- but
    not on a `SIGKILL` or a power cut between the two, which is the
    ordinary way a drop box stops. So a killed publish left a file
    holding the whole document, or the whole borrow file with a third
    party's proxy password in it, under a name nothing here removed and
    under a name the operator page's recovery list does not give. This
    is the one reader that knows the prefix, because it is the writer's
    own.
    """
    try:
        os.unlink(path)
    except OSError:
        pass
    directory, name = os.path.split(path)
    scratch = "." + name + "."
    try:
        leftovers = os.listdir(directory or ".")
    except OSError:
        return
    for found in leftovers:
        if found.startswith(scratch):
            try:
                os.unlink(os.path.join(directory, found))
            except OSError:
                pass


def _ensure_dir(directory: str) -> None:
    """The handoff's directory, 0700 and not a symlink. Raises if it cannot.

    **Refused when somebody else owns it**, which is the fix for the
    hole the mode could not close: `chmod` changes the mode and not the
    owner, so a directory a local process created first stayed theirs --
    0700 then handed *them* exclusive owner-rwx while root kept access
    by being root. Measured: an unprivileged user who made
    `/var/tmp/raccoon` first could still replace every file in it after
    this tightened the mode, and a planted `way_out_borrow.json` then
    bought the beacon's next check-in a proxy of their choosing and one
    arbitrary POST. `trigger._ours` already applies this test to the one
    file rung 4 acts on; this applies it to the directory, which is all
    six of them.

    The mode is still tightened, for the operator who pointed
    `state_dir` somewhere group-readable of their own.

    `lstat` and not `isdir`, because a symlink to a directory answers
    `isdir` with True: a link planted at this name would have the root
    scout writing the handoff wherever the link pointed.
    """
    if not directory:
        raise ValueError("a handoff file needs a directory to live in")
    try:
        found = os.lstat(directory)
    except OSError:
        os.makedirs(directory, mode=_PRIVATE_DIR, exist_ok=True)
        # `makedirs`'s mode applies to the leaf alone and is masked by the
        # umask, so the mode is set explicitly: a parent left at the
        # process umask would be a listable directory holding 0600 files.
        os.chmod(directory, _PRIVATE_DIR)
        return
    if stat.S_ISLNK(found.st_mode):
        raise ValueError(
            "the handoff directory %s is a symbolic link, and following it "
            "would write this implant's state wherever somebody else chose"
            % directory)
    if not stat.S_ISDIR(found.st_mode):
        raise ValueError("the handoff directory %s is not a directory"
                         % directory)
    if found.st_uid != os.geteuid():
        raise ValueError(
            "the handoff directory %s belongs to uid %d and this process is "
            "uid %d: tightening its mode would not take it back, so a "
            "stranger could still replace the files in it -- and one of them "
            "chooses a proxy to post through and a URL to post to"
            % (directory, found.st_uid, os.geteuid()))
    if stat.S_IMODE(found.st_mode) != _PRIVATE_DIR:
        os.chmod(directory, _PRIVATE_DIR)


def is_private(path: str) -> bool:
    """Whether a handoff file is 0600. For this package's tests."""
    try:
        return stat.S_IMODE(os.stat(path).st_mode) == _PRIVATE_FILE
    except OSError:
        return False
