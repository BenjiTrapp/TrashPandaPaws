#!/usr/bin/env python3
"""A message the server has already seen does not get to happen twice.

Two consequences were named in the finding, and they need different
answers:

* **Resubmitting a captured result** overwrote the recorded output for
  that task and wrote its loot file again. A key holder can re-encrypt
  the same payload, so a nonce cache cannot see that one -- what stops it
  is that a task's result is written once.
* **Replaying a captured check-in** took the queued task off the queue,
  so the real beacon never saw it. That needs no key at all: the captured
  bytes are enough. What stops it is the envelope's own nonce, which is
  twelve random bytes per message and already unique -- a repeat is
  either a replay or an AES-GCM nonce reuse, and both deserve the same
  refusal.

Neither half changes the wire or asks a beacon for anything. Neither needs
the *implant's* clock either, which is the one that does not exist: the Pi
has no RTC, so a freshness window inside the message is not a thing this
project can lean on, and a per-agent counter would need somewhere on the
implant to persist it -- which a build that is a single pasted file does
not have.

The **server's** clock is a different matter, and it is used: the nonce
cache keeps an entry until it is both past a count and older than a
retention window, with a ceiling on the memory that can cost. That came
later than the rest of this file and it overturned a ruling -- see
`TestTheCacheHoldsAWindowAndNotJustACount`, which is also where the claim
that a clock could only weaken this is answered.

What remains after all of it, and is recorded rather than hidden: the
cache is bounded, so a byte-identical check-in replayed past that bound is
accepted again.
"""

import base64
import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2 import server as server_mod

KEY = b"k" * 32
TOKEN = "test-operator-token"
COVER = {"status": "ok", "version": "2.1.0"}


class ReplayCase(unittest.TestCase):
    def setUp(self):
        for store in (server_mod.agents, server_mod.task_queues,
                      server_mod.history, server_mod.results,
                      server_mod.dispatches):
            store.clear()
            self.addCleanup(store.clear)
        server_mod._name_counter = 0
        self.data_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.data_dir, ignore_errors=True)
        self.crypto = server_mod.ServerCrypto(KEY)
        self.addCleanup(self.crypto.seen_envelopes.clear)
        app = server_mod.create_app(self.crypto, TOKEN, self.data_dir)
        app.config["TESTING"] = True
        self.client = app.test_client()
        self.auth = {"Authorization": "Bearer " + TOKEN}

    def wrapped(self, payload):
        """One envelope, so a test can send the very same bytes twice."""
        return json.dumps(self.crypto.wrap(payload))

    def send(self, body):
        return self.client.post("/api/v1/beacon", data=body,
                                content_type="application/json")

    def post(self, payload):
        return self.send(self.wrapped(payload))

    def register(self, implant_id="implant-1"):
        reply = self.post({"action": "register", "id": implant_id,
                           "hostname": "h", "user": "u"})
        return self.crypto.unwrap(reply.get_json())["agent_id"]

    def queue(self, agent_id, args="id"):
        return self.client.post("/api/agents/%s/task" % agent_id,
                                json={"cmd": "shell", "args": args},
                                headers=self.auth).get_json()["id"]


class TestAResultIsWrittenOnce(ReplayCase):
    def test_a_resubmitted_result_does_not_overwrite_the_first(self):
        agent_id = self.register()
        captured = {"action": "result", "agent_id": agent_id,
                    "task_id": "t1", "status": "ok", "output": "first"}
        self.post(captured)
        self.assertEqual(server_mod.results["t1"]["output"], "first")
        # Re-encrypted, which is what a key holder can do and what a nonce
        # cache cannot see.
        self.post(captured)
        self.assertEqual(server_mod.results["t1"]["output"], "first")

    def test_a_second_result_cannot_change_the_status_either(self):
        agent_id = self.register()
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": "t1", "status": "ok", "output": "uid=0"})
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": "t1", "status": "error", "output": ""})
        self.assertEqual(server_mod.results["t1"]["status"], "ok")
        self.assertEqual(server_mod.results["t1"]["output"], "uid=0")

    def test_the_second_submission_writes_no_second_loot_file(self):
        agent_id = self.register()
        payload = {"action": "result", "agent_id": agent_id,
                   "task_id": "t1", "status": "ok", "output": "",
                   "data": {"data": base64.b64encode(b"spoils").decode(),
                            "filename": "creds.txt", "loot": True}}
        self.post(payload)
        loot = self.data_dir / "loot" / agent_id
        self.assertEqual(len(list(loot.iterdir())), 1)
        self.post(payload)
        self.assertEqual(len(list(loot.iterdir())), 1,
                         "the resubmission wrote the loot file again")

    def test_the_refusal_is_indistinguishable_from_an_acceptance(self):
        # This route's whole contract: a prober must not be able to tell
        # what happened. Both answers are the ack, and neither is the
        # unkeyed cover response.
        agent_id = self.register()
        payload = {"action": "result", "agent_id": agent_id,
                   "task_id": "t1", "status": "ok", "output": "x"}
        first = self.post(payload)
        second = self.post(payload)
        for reply in (first, second):
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(self.crypto.unwrap(reply.get_json()),
                             {"ack": True})
            self.assertNotEqual(reply.get_json(), COVER)

    def test_history_is_not_rewritten_by_the_second_submission(self):
        agent_id = self.register()
        task_id = self.queue(agent_id)
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": task_id, "status": "ok", "output": "real"})
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": task_id, "status": "ok", "output": "forged"})
        entries = [e for e in server_mod.history[agent_id]
                   if e.get("task_id") == task_id]
        self.assertEqual([e["output"] for e in entries], ["real"])

    def test_a_different_task_is_still_accepted(self):
        agent_id = self.register()
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": "t1", "status": "ok", "output": "one"})
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": "t2", "status": "ok", "output": "two"})
        self.assertEqual(server_mod.results["t2"]["output"], "two")


class TestACapturedEnvelopeIsRefused(ReplayCase):
    def test_the_same_bytes_twice_do_not_dequeue_two_tasks(self):
        # The consequence that needs no key. Two tasks are queued and one
        # check-in is captured and sent twice; before the fix the second
        # copy took the second task, which the real beacon then never saw.
        agent_id = self.register()
        first_task = self.queue(agent_id, args="one")
        second_task = self.queue(agent_id, args="two")
        body = self.wrapped({"action": "beacon", "agent_id": agent_id,
                             "id": "implant-1"})
        answer = self.crypto.unwrap(self.send(body).get_json())
        self.assertEqual(answer["id"], first_task)
        replay = self.send(body)
        self.assertEqual(replay.get_json(), COVER,
                         "the replayed envelope was processed")
        self.assertEqual([t["id"] for t in server_mod.task_queues[agent_id]],
                         [second_task],
                         "the replay took a task off the queue")

    def test_a_replayed_registration_is_refused(self):
        body = self.wrapped({"action": "register", "id": "implant-1",
                             "hostname": "h", "user": "u"})
        first = self.crypto.unwrap(self.send(body).get_json())
        self.assertIn("agent_id", first)
        self.assertEqual(self.send(body).get_json(), COVER)

    def test_a_fresh_envelope_of_the_same_payload_is_accepted(self):
        # The cache is about the bytes, not about the content: a beacon
        # that checks in twice with the same fields is the normal case.
        agent_id = self.register()
        for _ in range(3):
            reply = self.post({"action": "beacon", "agent_id": agent_id,
                               "id": "implant-1"})
            self.assertNotEqual(reply.get_json(), COVER)

    def test_the_record_does_not_grow_without_bound(self):
        # The ceiling, not the count: past `SEEN_ENVELOPES_MAX` this now
        # keeps entries that are still inside the retention window, which
        # is the point of the window, so the bound that always holds is
        # `SEEN_ENVELOPES_HARD_MAX`. Driving to *that* through Flask would
        # be 65 537 requests; `TestTheCacheHoldsAWindowAndNotJustACount`
        # reaches it with the ceiling patched down instead.
        agent_id = self.register()
        for _ in range(server_mod.SEEN_ENVELOPES_MAX + 50):
            self.post({"action": "beacon", "agent_id": agent_id,
                       "id": "implant-1"})
        self.assertLessEqual(len(self.crypto.seen_envelopes),
                             server_mod.SEEN_ENVELOPES_HARD_MAX)

    def test_the_bound_is_what_the_known_limits_entry_says(self):
        # The residual this leaves, stated in one place and read here: a
        # byte-identical envelope replayed past the ceiling, or past the
        # count once it is outside the window, is accepted again.
        limits = (REPO_ROOT / "docs" / "AGENT.md").read_text()
        self.assertIn(str(server_mod.SEEN_ENVELOPES_MAX), limits,
                      "Known limits does not state the cache's size, so the "
                      "residual cannot be read off it")

    def test_an_envelope_the_server_sent_is_not_in_the_cache(self):
        # Only what was decrypted is remembered. Caching what the server
        # *encrypts* would refuse its own next reply with a repeated
        # nonce, and the two directions do not share a cache.
        before = len(self.crypto.seen_envelopes)
        self.crypto.wrap({"ack": True})
        self.crypto.wrap({"ack": True})
        self.assertEqual(len(self.crypto.seen_envelopes), before)


class TestTheCacheHoldsAWindowAndNotJustACount(unittest.TestCase):
    """The residual's own shape: how long a nonce is remembered.

    The count bound's defence, written into this file and into Known
    limits, was that trimming oldest-first makes a count bound *an age
    bound measured in traffic* -- 4096 envelopes at the shipped
    300-second interval being "roughly a fortnight". That arithmetic is
    one beacon's. The cache is per server, every agent feeds the same
    one, and every result is an envelope too, so the time the cache
    actually covers is that fortnight divided by the fleet and by how
    busy it is. A sixteen-implant engagement where each check-in carries
    a result back is remembering about ten hours, not a fortnight.

    So the clock goes in -- but as a **floor and never as an expiry**,
    which is the distinction the earlier reasoning missed. An entry is
    trimmed when it is both older than the window *and* past the count,
    or when the hard ceiling is reached. Age only ever protects an entry
    here; it never evicts one. That makes the new policy a superset of
    the old at every moment, which this file proves rather than asserts,
    and it is why the quiet single-beacon server behaves exactly as it
    did.
    """

    STEP = 0.001

    def setUp(self):
        self.crypto = server_mod.ServerCrypto(KEY)
        self.addCleanup(self.crypto.seen_envelopes.clear)

    def feed(self, count, crypto=None):
        """`count` distinct envelopes through the real decrypt path.

        Returns the first envelope's bytes *and* its nonce. Both, because
        the first version of this returned only the envelope and two
        tests then asked `assertNotIn(body[:12], seen_envelopes)` -- which
        is twelve characters of base64 against a dict keyed by twelve raw
        bytes, so it could never match and one of the two passed
        vacuously. The caller gets the key it needs rather than slicing
        the wrong thing.
        """
        crypto = crypto or self.crypto
        first = None
        for n in range(count):
            body = crypto.encrypt({"n": n})
            if first is None:
                first = body
            crypto.decrypt(body)
        return first, base64.b64decode(first)[:12]

    def age_everything(self, seconds):
        """Push every entry that far into the past.

        The timestamp is the dict's *value*, so a test moves the clock by
        rewriting it -- no patching of `time`, and nothing here depends on
        how long the test itself took.
        """
        for nonce in self.crypto.seen_envelopes:
            self.crypto.seen_envelopes[nonce] -= seconds

    # ── the gap, as behaviour ──

    def test_a_nonce_younger_than_the_window_outlives_the_count(self):
        # The fix, in one assertion. 4096 envelopes arrive in a burst --
        # which is what a fleet does -- and the first one's bytes are
        # still refused afterwards. Before this, the burst pushed it out
        # and the replay was accepted.
        first, _nonce = self.feed(server_mod.SEEN_ENVELOPES_MAX + 50)
        with self.assertRaises(ValueError):
            self.crypto.decrypt(first)

    def test_a_quiet_server_still_trims_to_the_count(self):
        # The other side of the same policy, and the reason this is not
        # just "a bigger cache": once an entry is older than the window
        # it is trimmed at the old bound, so the single-beacon server's
        # memory is what it always was.
        _first, nonce = self.feed(server_mod.SEEN_ENVELOPES_MAX + 50)
        self.age_everything(server_mod.SEEN_ENVELOPES_MIN_SECONDS + 1)
        self.feed(1)
        self.assertLessEqual(len(self.crypto.seen_envelopes),
                             server_mod.SEEN_ENVELOPES_MAX)
        self.assertNotIn(nonce, self.crypto.seen_envelopes)

    def test_the_hard_ceiling_wins_when_the_window_cannot_be_held(self):
        # A fleet larger than the ceiling was sized for. The window is
        # not honoured -- it cannot be -- so the memory bound holds and
        # the server says so once, rather than growing quietly.
        with mock.patch.object(server_mod, "SEEN_ENVELOPES_MAX", 10), \
                mock.patch.object(server_mod, "SEEN_ENVELOPES_HARD_MAX", 40):
            with self.assertLogs("raccoon.c2.server", "WARNING") as logs:
                self.feed(200)
        self.assertLessEqual(len(self.crypto.seen_envelopes), 40)
        said = [line for line in logs.output if "replay" in line.lower()]
        self.assertEqual(len(said), 1,
                         "the ceiling overriding the window should be said "
                         "once per server, not per envelope: %r" % logs.output)

    def test_nothing_is_evicted_by_age_alone(self):
        # The asymmetry spelled out: age is a floor, not an expiry. A
        # cache under the count bound keeps everything however old it is,
        # because evicting there is exactly the weakening the earlier
        # version of this entry warned about.
        first, nonce = self.feed(20)
        self.age_everything(server_mod.SEEN_ENVELOPES_MIN_SECONDS * 100)
        self.feed(1)
        self.assertIn(nonce, self.crypto.seen_envelopes)
        with self.assertRaises(ValueError):
            self.crypto.decrypt(first)

    # ── the property, against the policy it replaces ──

    def test_the_new_policy_never_forgets_sooner_than_the_old_one(self):
        """A superset at every step, which is the whole claim.

        The objection to putting a clock in this cache was that it could
        only make the guarantee weaker. That is true of an expiry and
        false of a floor, and the difference is checkable: run both
        policies over one trace and the clock's cache has to contain
        everything the count's cache does, always.
        """
        old, new = {}, self.crypto.seen_envelopes
        base = time.monotonic()
        total = 300
        with mock.patch.object(server_mod, "SEEN_ENVELOPES_MAX", 25), \
                mock.patch.object(server_mod, "SEEN_ENVELOPES_HARD_MAX", 90), \
                mock.patch.object(server_mod, "SEEN_ENVELOPES_MIN_SECONDS",
                                  total * self.STEP / 2):
            for n in range(total):
                nonce = bytes([n // 256, n % 256]) + b"\x00" * 10
                # The old policy, written out rather than remembered.
                old[nonce] = None
                while len(old) > 25:
                    old.pop(next(iter(old)))
                # The new one, through the code under test, with this
                # step's clock reading.
                new[nonce] = base - (total - n) * self.STEP
                self.crypto._trim_seen()
                missing = set(old) - set(new)
                self.assertFalse(
                    missing,
                    "step %d: the clock-bounded cache forgot %d nonce(s) the "
                    "count-bounded one still held, so this is a weakening"
                    % (n, len(missing)))

    # ── the numbers, derived rather than picked ──

    def test_the_window_is_the_fortnight_the_entry_claimed(self):
        # Not a chosen duration: it is the figure the count bound was
        # believed to deliver, now actually delivered whatever the fleet
        # size. Held against the shipped interval, so the two cannot
        # drift apart in silence.
        shipped = yaml.safe_load(
            (REPO_ROOT / "configs" / "raccoon.yaml").read_text())
        interval = shipped["c2"]["beacon_interval_seconds"]
        self.assertEqual(interval, 300, "the shipped interval moved, so the "
                                        "window's derivation has to move too")
        self.assertEqual(server_mod.SEEN_ENVELOPES_MIN_SECONDS,
                         server_mod.SEEN_ENVELOPES_MAX * interval)
        self.assertGreater(server_mod.SEEN_ENVELOPES_MIN_SECONDS,
                           13 * 86400, "that is not a fortnight")

    def test_the_ceiling_is_sixteen_times_the_count_bound(self):
        # Below the count bound, the ceiling would be the only bound that
        # ever fired and the window would be decoration. The exact
        # multiple is held because both the comment in `server.py` and
        # Known limits say what it buys in those terms -- "never worse
        # than sixteen times the old bound", and "the whole fortnight for
        # sixteen beacons" -- and a changed ceiling has to take those
        # sentences with it.
        self.assertEqual(server_mod.SEEN_ENVELOPES_HARD_MAX,
                         16 * server_mod.SEEN_ENVELOPES_MAX)

    def test_the_known_limits_entry_states_both_bounds(self):
        limits = (REPO_ROOT / "docs" / "AGENT.md").read_text()
        for number in (str(server_mod.SEEN_ENVELOPES_HARD_MAX),):
            self.assertIn(number, limits,
                          "Known limits does not state %s, so the residual "
                          "cannot be read off it" % number)


class TestTheOldBehaviourIsGone(ReplayCase):
    def test_the_known_limits_entry_no_longer_claims_there_is_no_cache(self):
        limits = (REPO_ROOT / "docs" / "AGENT.md").read_text()
        self.assertNotIn("no seen-message cache", limits)
        self.assertNotIn("A captured message is enough; the key is not "
                         "needed.", limits)


if __name__ == "__main__":
    unittest.main()
