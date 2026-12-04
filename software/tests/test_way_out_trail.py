#!/usr/bin/env python3
"""The trail, written by the one process that knows an attempt happened.

It was the scout's: the beacon recorded each attempt into the window's own
file, and the scout copied new lines onto an append-only trail on its own
clock. A review measured what that cost -- **every attempt in the last
publishing interval of a window was lost for ever**, because a leg
delivering removes the window's file before the next publish, and the lost
line is the last one, which on a recovered implant is the attempt that
worked. A scout restart mid-window duplicated the lines it had already
copied.

So the beacon appends the trail line itself, in the same call that records
the attempt. It is the only process that knows an attempt was made, it is
already writing in that directory, and the file is append-only -- which
makes a restart of either side harmless.

What the scout still does with the trail: nothing. It reads the window for
its own evidence and publishes; the trail is not its business any more.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2 import beacon as _beacon
from software.c2.beacon import read_way_out_policy
from software.scout import handoff
from software.scout.scout import Scout
from software.tests import test_egress_decider as _decider
from software.tests import way_out_scratch as _scratch


class TrailCase(_decider.DeciderCase):
    POLICY = {"enabled": True, "budget": 4,
              "rules": [{"when": {"https": ["not_attempted"]},
                         "try": "gsocket"}]}

    def setUp(self):
        super().setUp()
        self.state = _scratch.scratch(self, "raccoon-trail-")

    def beacon(self, hours_dark=24.0, policy=None):
        # The carrier on, because this class's policy names `gsocket`
        # and a `gsocket` rule on a build with no carrier is dropped when
        # the policy is read -- the refusal is one the build guarantees,
        # and it would have cost an attempt of the budget every cycle.
        beacon = _scratch.assert_live(self, self.a_beacon(
            policy=policy if policy is not None else self.POLICY,
            gsocket=True,
            way_out=read_way_out_policy({"enabled": True,
                                         "state_dir": self.state})))
        beacon._stuck_cycles = int(hours_dark * 12)
        beacon._exec_egress = lambda task: "recorded"
        return beacon

    def trail(self):
        path = handoff.trail_path(self.state)
        if not os.path.exists(path):
            return []
        # **Blank lines are not entries.** The torn-line guard starts an
        # entry on a fresh line when the previous append did not finish,
        # which can leave one empty line; parsing it raised
        # `JSONDecodeError` here, so nine callers got an *error* instead
        # of a failure and the message named this helper rather than the
        # property under test. A reader of the real trail skips them for
        # the same reason.
        return [json.loads(line)
                for line in Path(path).read_text().splitlines()
                if line.strip()]


class TestTheBeaconKeepsIt(TrailCase):
    def test_an_attempt_is_on_the_trail_the_moment_it_is_made(self):
        beacon = self.beacon()
        beacon._way_out_publish_state()
        self.assertTrue(beacon._egress_act())
        self.assertEqual([line["verb"] for line in self.trail()], ["gsocket"])

    def test_a_leg_delivering_does_not_take_the_last_line_with_it(self):
        # The loss the scout's copy could not avoid: the window's file is
        # removed when a leg delivers, and on a recovered implant the
        # line that was about to be copied is the attempt that worked.
        beacon = self.beacon()
        beacon._way_out_publish_state()
        beacon._egress_act()
        beacon._leg_recovered()

        self.assertIsNone(handoff.read_state(self.state))
        self.assertEqual([line["verb"] for line in self.trail()], ["gsocket"])

    def test_every_attempt_of_a_window_is_there_once(self):
        beacon = self.beacon(policy={
            "enabled": True, "budget": 4,
            "rules": [{"when": {"https": ["not_attempted"]},
                       "try": "gsocket"},
                      {"when": {"https": ["not_attempted"]},
                       "try": "rediscover"}]})
        beacon._way_out_publish_state()
        for _ in range(3):
            beacon._egress_act()
        self.assertEqual([line["verb"] for line in self.trail()],
                         ["gsocket", "gsocket", "gsocket"])

    def test_a_restart_of_the_beacon_appends_rather_than_repeats(self):
        first = self.beacon()
        first._way_out_publish_state()
        first._egress_act()

        restarted = self.beacon()
        restarted._way_out_publish_state()
        restarted._egress_act()
        self.assertEqual([line["verb"] for line in self.trail()],
                         ["gsocket", "gsocket"])

    def test_each_line_says_what_drove_it(self):
        beacon = self.beacon()
        # **The verb's own answer, whole.** The trail is what an operator
        # reads after a burned implant, so a line that summarised,
        # re-worded or cut the answer short would be a second account of
        # what happened -- and the rungs' answers are written to be the
        # record: rung 4's says, in its last sentence, whether the radio
        # rung was rolled back before the one irreversible move was made.
        # Hence a long one here, which a truncation would take the end
        # off.
        spoken = ("Asked main.py to take the host's identity: one request, "
                  "once per deployment. The radio rung could not be rolled "
                  "back: the source bind was dropped, so this rung's "
                  "traffic will use the tapped port, but an address, an "
                  "association and a DHCP client may be left on the radio.")
        beacon._exec_egress = lambda task: spoken
        beacon._way_out_publish_state()
        beacon._egress_act()
        line = self.trail()[0]
        for key in ("at", "verb", "argument", "task", "chose", "rule",
                    "why", "gate", "spent", "budget", "evidence", "outcome"):
            self.assertIn(key, line, key)
        self.assertEqual(line["chose"], "policy")
        self.assertEqual(line["gate"]["row"], "way_out_borrow")
        self.assertEqual(line["outcome"], spoken)

    def test_the_trail_is_private(self):
        beacon = self.beacon()
        beacon._way_out_publish_state()
        beacon._egress_act()
        self.assertEqual(
            os.stat(handoff.trail_path(self.state)).st_mode & 0o777, 0o600)

    def test_it_holds_no_secret(self):
        beacon = self.beacon()
        handoff.write_borrow(self.state, {"credentials": [
            {"kind": "proxy-basic", "user": "corp\\alice",
             "secret": "s3cret", "where": "10.0.0.1:3128"}]})
        beacon._exec_egress = lambda task: beacon.__class__._exec_egress(
            beacon, task)
        beacon._way_out_publish_state()
        beacon._egress_act()
        text = Path(handoff.trail_path(self.state)).read_text()
        self.assertNotIn("s3cret", text)

    def test_a_trail_that_cannot_be_written_costs_the_attempt_nothing(self):
        beacon = self.beacon(policy=self.POLICY)
        beacon._way_out_publish_state()
        # A path that is a file, so every write below it fails.
        broken = os.path.join(self.state, handoff.TRAIL_NAME)
        os.makedirs(broken)
        self.assertTrue(beacon._egress_act())
        self.assertEqual(beacon._egress_spent, 1)

    def test_with_the_feature_off_there_is_no_trail(self):
        beacon = self.a_beacon(
            policy=self.POLICY,
            way_out=read_way_out_policy({"enabled": False,
                                         "state_dir": self.state}))
        beacon._exec_egress = lambda task: "recorded"
        beacon._stuck_cycles = 2
        beacon._egress_act()
        self.assertEqual(os.listdir(self.state), [])


class TestTheTrailIsOnlyThisEuidsToWrite(TrailCase):
    """The ownership test its five siblings have and it did not.

    `O_NOFOLLOW` refuses a *symlink* at this name and nothing else, so a
    plain file a local user owns was appended to by the root beacon --
    and the trail is the one artefact this design means to outlive an
    outage and the thing an operator reads after a burned deployment. A
    trail somebody else can write is not evidence of anything.
    """

    def test_a_trail_file_somebody_else_may_write_is_not_appended_to(self):
        beacon = self.beacon()
        path = handoff.trail_path(self.state)
        # What a local user who won the state directory leaves: a real
        # file, not a symlink, so `O_NOFOLLOW` has nothing to refuse.
        with open(path, "w") as handle:
            handle.write('{"planted": true}\n')
        os.chmod(path, 0o666)

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            beacon._way_out_append_trail({"event": "test"})

        self.assertIn("not this euid's to write", "\n".join(logs.output))
        self.assertEqual(
            Path(path).read_text(), '{"planted": true}\n',
            "the root beacon appended to a file others can write")

    def test_an_ordinary_trail_is_appended_to(self):
        # The other side, so the guard above cannot be the thing that
        # makes every test in this file vacuous.
        beacon = self.beacon()
        beacon._way_out_append_trail({"event": "one"})
        beacon._way_out_append_trail({"event": "two"})

        self.assertEqual([entry["event"] for entry in self.trail()],
                         ["one", "two"])
        mode = os.stat(handoff.trail_path(self.state)).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_a_state_directory_others_may_write_is_refused_too(self):
        # `handoff.ours` looks at the file **and** the directory, because
        # a stranger who can write the directory can replace the file
        # whatever its own mode says. This writer was given one of the
        # two.
        beacon = self.beacon()
        beacon._way_out_append_trail({"event": "first"})
        self.assertEqual(len(self.trail()), 1)
        os.chmod(self.state, 0o777)
        self.addCleanup(os.chmod, self.state, 0o700)

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            beacon._way_out_append_trail({"event": "second"})

        self.assertIn("or the directory holding", "\n".join(logs.output))
        self.assertEqual([entry["event"] for entry in self.trail()],
                         ["first"],
                         "a line was appended to a trail in a directory "
                         "anybody can write")

    def test_the_first_line_of_a_devices_life_creates_the_directory(self):
        """`start()` sweeps the radio rung before anything writes a document.

        **So the trail's first line can be a device's first write.**
        This method had no directory of its own to make -- its sibling
        `_way_out_write` made one and this one relied on it -- so on a
        first boot the open hit `ENOENT`, the outer handler turned it
        into "could not be appended to", and the line was lost. The line
        is the sweep's: whether an earlier run of this process left the
        radio rung up, which is the one record a fresh process cannot
        reconstruct. So the one start where the trail matters most was
        the one start it could never be written on. Reproduced three
        times.
        """
        beacon = self.beacon()
        shutil.rmtree(self.state, ignore_errors=True)
        self.assertFalse(os.path.isdir(self.state))

        beacon._way_out_append_trail({"event": "sweep", "verb": "radio"})

        self.assertEqual([entry["event"] for entry in self.trail()],
                         ["sweep"],
                         "the first line of a device's life was lost")
        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o700)

    def test_a_directory_anybody_can_write_is_refused_and_not_repaired(self):
        """The trail does not tighten a loose mode, and that is deliberate.

        Its sibling `_way_out_write` does, and may: it replaces its
        whole file every time, so a loose mode on a directory it owns is
        a thing it can fix. An append-only file cannot be fixed that
        way -- a stranger who could write the directory may already have
        swapped it, and tightening the mode would erase the evidence
        that the condition existed rather than undo it. The shared
        helper takes `repair_mode=False` from here for exactly that.
        """
        beacon = self.beacon()
        os.chmod(self.state, 0o777)
        self.addCleanup(os.chmod, self.state, 0o700)

        with self.assertLogs("raccoon.c2", level="WARNING"):
            beacon._way_out_append_trail({"event": "first"})

        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o777,
                         "the trail quietly repaired a mode whose looseness "
                         "is the reason it refuses")
        self.assertEqual(self.trail(), [])

    def test_a_plain_file_at_the_state_directorys_name_is_named(self):
        """The guard exists for the sentence in the log, not the failure.

        A file where the directory should be fails the write either
        way -- `ENOTDIR` out of `os.open` -- so dropping the check
        changes no outcome. It changes what the operator reads: either
        "%s is not a directory", or an errno from inside a path they did
        not know was being built. Both writers share the reading, so
        both say it.
        """
        beacon = self.beacon()
        shutil.rmtree(self.state, ignore_errors=True)
        with open(self.state, "w") as handle:
            handle.write("not a directory\n")
        self.addCleanup(os.unlink, self.state)

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            beacon._way_out_append_trail({"event": "sweep"})
        self.assertIn("is not a directory", "\n".join(logs.output))

        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            beacon._way_out_write("way_out_state.json", {"spent": 0})
        self.assertIn("is not a directory", "\n".join(logs.output))

    def test_a_rename_that_fails_is_the_only_evidence_and_is_said(self):
        """The staged bytes are durable and the file is still not there.

        `os.replace` inside one directory is the step that should not
        fail, which is why rung 4 leaves only this after its
        irreversible teardown. If it does fail, this log line is the
        **only** record: the document writer has nothing else to do
        about it, and a scout that never sees the window cannot tell
        that from a beacon which never wrote one.
        """
        beacon = self.beacon()
        with mock.patch.object(_beacon.os, "replace",
                               side_effect=OSError(5, "I/O error")):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._way_out_write("way_out_state.json", {"spent": 0})

        self.assertIn("could not be moved into place",
                      "\n".join(logs.output))
        self.assertFalse(
            os.path.exists(os.path.join(self.state, "way_out_state.json")))
        self.assertEqual(
            [name for name in os.listdir(self.state)
             if name.startswith(".way_out_state.json.")], [],
            "the staged file was left behind under a name nothing removes")

    def test_a_write_that_stops_short_is_said_once(self):
        # `os.write`'s answer was discarded, so a short write -- ENOSPC
        # on a drop box whose disk has filled, which is a device that
        # has been dark for days -- left a line with no newline and the
        # next append continued on it: one line that is two half-entries
        # and parses as neither.
        beacon = self.beacon()
        real = os.write
        calls = []

        def short(descriptor, data):
            calls.append(len(data))
            # Half the first time, then nothing: the shape that used to
            # leave a partial line and say nothing about it.
            if len(calls) == 1:
                return real(descriptor, data[:len(data) // 2])
            return 0

        with mock.patch.object(os, "write", short):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._way_out_append_trail({"event": "truncated"})

        self.assertIn("the last line is incomplete", "\n".join(logs.output))
        self.assertGreater(len(calls), 1,
                           "the writer did not try to finish the line")
        self.assertNotIn("\n", Path(handoff.trail_path(self.state)).read_text(),
                         "this test needs the line to have been cut short")


class TestTheScoutNoLongerCopiesIt(TrailCase):
    def test_a_publish_adds_no_trail_line(self):
        beacon = self.beacon()
        beacon._way_out_publish_state()
        beacon._egress_act()
        before = self.trail()

        scout = Scout({"network": {"bridge_name": "br0"},
                       "c2": {"way_out": {"enabled": True,
                                          "state_dir": self.state}}},
                      self.state)
        self.addCleanup(scout.stop)
        scout._scan_ssids = lambda: []
        self.assertIsNotNone(scout.publish_once())
        self.assertEqual(self.trail(), before)

    def test_a_scout_restart_cannot_duplicate_anything(self):
        beacon = self.beacon()
        beacon._way_out_publish_state()
        beacon._egress_act()
        for _ in range(3):
            scout = Scout({"network": {"bridge_name": "br0"},
                           "c2": {"way_out": {"enabled": True,
                                              "state_dir": self.state}}},
                          self.state)
            self.addCleanup(scout.stop)
            scout._scan_ssids = lambda: []
            scout.publish_once()
        self.assertEqual(len(self.trail()), 1)


class TestATornLineDoesNotSwallowTheNextEntry(TrailCase):
    """What a full disk does to the one record meant to outlive it.

    `ENOSPC` on a drop box that has been dark for days is the case the
    short-write loop was written for, and it was written for the wrong
    failure: `os.write` does not return 0 when the disk fills, it writes
    what fits and **raises**. So the `if not step:` branch never ran,
    the partial bytes were committed, and the only thing said was the
    outer handler's "could not be appended to" -- false, because the
    bytes had been. The next append then continued on the fragment, and
    the entry that got swallowed was the *new* one: on the last append
    of a burned deployment that is `event: rollback`, which the unit
    file calls the one artefact this design means to outlive an outage.

    Measured on a real tmpfs by a review; reproduced here without one,
    because a torn tail is a property of the file and not of the kernel
    that made it.
    """

    def torn(self, fragment=b'{"event": "attempt", "i": 406, "pad": "xxx'):
        """A trail whose last line has no newline, as `ENOSPC` leaves it."""
        path = handoff.trail_path(self.state)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(b'{"event": "first", "i": 1}\n' + fragment)
        os.chmod(path, 0o600)
        return path

    def test_the_new_entry_is_still_a_whole_line_of_its_own(self):
        path = self.torn()
        beacon = self.beacon()
        with self.assertLogs("raccoon.c2", level="WARNING") as logs:
            beacon._way_out_append_trail({"event": "rollback",
                                   "outcome": "every step undone"})
        self.assertTrue(
            any("ends mid-line" in message for message in logs.output),
            "nothing said the trail was torn: %r" % (logs.output,))

        lines = Path(path).read_bytes().split(b"\n")
        whole = [line for line in lines if line.strip()]
        parsed = []
        broken = []
        for line in whole:
            try:
                parsed.append(json.loads(line.decode("utf-8")))
            except ValueError:
                broken.append(line)
        self.assertEqual(
            len(broken), 1,
            "the torn fragment should stay as exactly one unparseable "
            "line: %r" % (broken,))
        self.assertIn(
            {"event": "rollback", "outcome": "every step undone"}, parsed,
            "the new entry was swallowed by the torn line: %r" % (whole,))

    def test_an_untorn_trail_gains_no_blank_line(self):
        # The guard must not cost a line on the ordinary path, or every
        # reader's line count would drift.
        beacon = self.beacon()
        beacon._way_out_append_trail({"event": "one"})
        beacon._way_out_append_trail({"event": "two"})
        raw = Path(handoff.trail_path(self.state)).read_bytes()
        self.assertNotIn(b"\n\n", raw,
                         "a blank line was inserted into an intact trail")
        self.assertEqual(len(self.trail()), 2)

    def test_the_tail_is_read_at_the_size_it_has_now(self):
        # `owner` is `fstat`-ed for the ownership check, and the offset
        # `owner.st_size - 1` is stale by the time the tail is read:
        # measured on a real kernel, with another appender finishing the
        # line in between, the pread returned a byte from the **middle**
        # of a file that was whole -- so the guard warned about a torn
        # line that was not there and inserted a blank one. `O_APPEND`
        # ignores the offset for writes, so asking the kernel for the
        # size now costs nothing.
        #
        # Driven by growing the file between the `fstat` and the pread,
        # which is what the race does.
        # The file is **torn** when this append starts and another
        # process finishes the line in between -- which is the shape
        # that makes a stale offset wrong: at `owner.st_size - 1` the
        # byte is inside the fragment, so the guard fires over a file
        # that is whole by the time it looks.
        path = self.torn()
        beacon = self.beacon()
        real_fstat = os.fstat
        grown = {"done": False}

        def fstat_then_finish_the_line(descriptor):
            answer = real_fstat(descriptor)
            if not grown["done"]:
                grown["done"] = True
                with open(path, "ab") as handle:
                    handle.write(b'"}\n{"event": "somebody else"}\n')
            return answer

        with mock.patch("os.fstat", fstat_then_finish_the_line):
            with mock.patch.object(_beacon.logger, "warning") as warned:
                beacon._way_out_append_trail({"event": "mine"})

        self.assertEqual(
            [str(call) for call in warned.call_args_list
             if "ends mid-line" in str(call)], [],
            "the guard read a stale offset and called a whole file torn")
        raw = Path(path).read_bytes()
        self.assertNotIn(b"\n\n", raw,
                         "a blank line was invented: %r" % (raw,))
        self.assertIn({"event": "mine"}, self.trail())

    def test_a_fresh_trail_is_not_accused_of_being_torn(self):
        # The size guard: on a brand-new file there is no last byte to
        # read, and without the guard the read fails and this warns
        # about a torn line on **every** first append -- a guard that
        # cries wolf is one people learn to ignore, and `if True:` in
        # its place survived the no-blank-line test because the
        # fallback inserts nothing.
        beacon = self.beacon()
        path = handoff.trail_path(self.state)
        self.assertFalse(os.path.exists(path))
        with mock.patch.object(_beacon.logger, "warning") as warned:
            beacon._way_out_append_trail({"event": "first"})
        self.assertEqual(
            warned.call_args_list, [],
            "a first append warned about something: %r"
            % (warned.call_args_list,))
        self.assertEqual(self.trail(), [{"event": "first"}])

    def test_a_tail_that_cannot_be_read_is_said_out_loud(self):
        # This branch held a bare `except OSError: pass`, and the
        # descriptor was `O_WRONLY` -- so `os.pread` failed with
        # `EBADF` on every platform, the torn-line guard never ran at
        # all, and nothing recorded that it had not. A silent `except`
        # around the check a guard depends on is how the guard became
        # decoration, so the silence is what is held here.
        beacon = self.beacon()
        beacon._way_out_append_trail({"event": "first"})

        def refuses(*_args, **_kwargs):
            raise OSError(9, "Bad file descriptor")

        with mock.patch("os.pread", refuses):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._way_out_append_trail({"event": "second"})
        said = " ".join(logs.output)
        self.assertIn("could not be read back", said, said)
        # And the entry is still written: an unreadable tail is a
        # reason to say so, not a reason to drop the record.
        self.assertIn({"event": "second"}, self.trail())
        # **And it is on a line of its own**, which is the property this
        # class is named for and which the test did not check. The
        # fallback used to assume the tail *was* a newline, so an
        # unreadable tail meant the entry continued a fragment if there
        # was one -- choosing exactly the harm the code's own comment
        # three lines up calls the worse of the two. `b""` costs at
        # worst a blank line.
        raw = Path(handoff.trail_path(self.state)).read_bytes()
        lines = [line for line in raw.split(b"\n") if line.strip()]
        self.assertIn(b'{"event": "second"}', lines,
                      "the entry is not a whole line of its own: %r"
                      % (lines,))

    def test_an_unreadable_tail_over_a_torn_line_still_isolates_it(self):
        # The two guards together, which is the reachable case: the
        # storage that tore the last line is the storage whose `pread`
        # now fails. The entry must still land on its own line.
        path = self.torn()
        beacon = self.beacon()

        def refuses(*_args, **_kwargs):
            raise OSError(5, "Input/output error")

        with mock.patch("os.pread", refuses):
            with self.assertLogs("raccoon.c2", level="WARNING"):
                beacon._way_out_append_trail({"event": "rollback"})

        lines = [line for line in Path(path).read_bytes().split(b"\n")
                 if line.strip()]
        parsed = []
        broken = []
        for line in lines:
            try:
                parsed.append(json.loads(line.decode("utf-8")))
            except ValueError:
                broken.append(line)
        self.assertEqual(len(broken), 1,
                         "the fragment did not stay one line: %r" % (broken,))
        self.assertIn({"event": "rollback"}, parsed,
                      "the entry was swallowed by the fragment: %r"
                      % (lines,))

    def test_a_write_that_fails_part_way_says_how_much_it_wrote(self):
        # The log line is the only thing an operator has to explain the
        # fragment, and it used to deny the write entirely.
        beacon = self.beacon()
        beacon._way_out_append_trail({"event": "first"})
        real = os.write

        state = {"left": 8}

        def fills_up(descriptor, data):
            # **POSIX-shaped.** `write()` returns the count when it
            # wrote *some* of the buffer and only fails when it could
            # write nothing -- so a full disk is a short return followed
            # by `ENOSPC` on the next call, which is exactly why the
            # `if not step:` branch never saw it. A fake that raised
            # mid-call would have measured a sequence the kernel does
            # not produce.
            if state["left"]:
                wrote = real(descriptor, data[:state["left"]])
                state["left"] -= wrote
                return wrote
            raise OSError(28, "No space left on device")

        with mock.patch("os.write", fills_up):
            with self.assertLogs("raccoon.c2", level="WARNING") as logs:
                beacon._way_out_append_trail({"event": "rollback"})
        said = " ".join(logs.output)
        self.assertIn("before the write failed", said, said)
        self.assertIn("8 of", said,
                      "the line does not say how many bytes landed: %s"
                      % said)
        self.assertNotIn("could not be appended to", said,
                         "the handler still denies a write that happened: "
                         "%s" % said)


if __name__ == "__main__":
    unittest.main()
