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
import os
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
                      server_mod.dispatches, server_mod.agent_sequences):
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


class TestASequenceThatDoesNotIncreaseIsRefused(ReplayCase):
    """The counter, which is what closes the hole the cache only bounds.

    The nonce cache refuses the *same bytes* twice and is bounded, so a
    byte-identical envelope replayed past the bound is accepted again --
    and a key holder can re-encrypt the same payload, which the cache
    cannot see at all. A monotonic counter inside the envelope answers
    both: it is the payload that is refused, not the bytes, and it needs
    no cache to remember.

    It needed somewhere on the implant to persist, which is why this
    entry carried "nowhere to keep it" as its reason for years.
    `c2.implant_identity_file` named a place, and this is the counter that
    place was missing.

    **Opt-in, on the same key and for the same reason.** A payload with no
    `seq` is read exactly as before, so a build that keeps no identity is
    untouched -- and so is every other test in this suite, which is how
    this could be added at all.
    """

    def payload(self, agent_id, seq=None, **extra):
        body = {"action": "beacon", "agent_id": agent_id, "id": "implant-1"}
        body.update(extra)
        if seq is not None:
            body["seq"] = seq
        return body

    def test_the_same_sequence_twice_is_refused(self):
        # Re-encrypted each time, so the nonce cache cannot be what
        # catches this: different bytes, same payload.
        agent_id = self.register()
        first = self.queue(agent_id, args="one")
        self.queue(agent_id, args="two")
        answer = self.crypto.unwrap(
            self.post(self.payload(agent_id, seq=5)).get_json())
        self.assertEqual(answer["id"], first)
        again = self.post(self.payload(agent_id, seq=5))
        self.assertEqual(again.get_json(), COVER,
                         "a repeated sequence was processed")
        self.assertEqual(len(server_mod.task_queues[agent_id]), 1,
                         "the repeat took a task off the queue")

    def test_a_lower_sequence_is_refused(self):
        agent_id = self.register()
        self.post(self.payload(agent_id, seq=9))
        self.assertEqual(self.post(self.payload(agent_id, seq=4)).get_json(),
                         COVER)

    def test_an_increasing_sequence_is_accepted_every_time(self):
        agent_id = self.register()
        for seq in (1, 2, 3, 17, 18):
            with self.subTest(seq=seq):
                self.assertNotEqual(
                    self.post(self.payload(agent_id, seq=seq)).get_json(),
                    COVER)

    def test_a_payload_without_a_sequence_is_read_exactly_as_before(self):
        # The default, and the reason this change is additive: no `seq`
        # means the counter never speaks, whatever it has seen.
        agent_id = self.register()
        self.post(self.payload(agent_id, seq=50))
        for _ in range(3):
            self.assertNotEqual(
                self.post(self.payload(agent_id)).get_json(), COVER,
                "a payload with no sequence was refused by the counter")

    def test_two_agents_do_not_share_a_counter(self):
        first = self.register("implant-1")
        second = self.register("implant-2")
        self.post(self.payload(first, seq=100))
        self.assertNotEqual(
            self.post(self.payload(second, seq=1)).get_json(), COVER,
            "one agent's sequence blocked another's")

    def test_a_replayed_registration_is_refused_by_its_implant_id(self):
        # A register has no agent id yet, so the counter keys on the
        # implant id -- otherwise the one action that creates state would
        # be the one action the counter could not protect.
        body = {"action": "register", "id": "implant-9", "hostname": "h",
                "user": "u", "seq": 3}
        first = self.crypto.unwrap(self.post(body).get_json())
        self.assertIn("agent_id", first)
        before = len(server_mod.agents)
        self.assertEqual(self.post(dict(body)).get_json(), COVER)
        self.assertEqual(len(server_mod.agents), before,
                         "the replayed registration created a second agent")

    def test_a_sequence_that_is_not_a_whole_number_is_refused(self):
        # The field is hand-reachable by anyone holding the key, so every
        # shape that is not a counter is refused rather than compared.
        # `True` is an int in Python and would otherwise read as 1.
        # The key is set directly rather than through `payload()`, which
        # drops a `None` -- and a dropped key is "no sequence", which is
        # accepted on purpose. Written the other way first, the `None`
        # case passed by never testing anything.
        agent_id = self.register()
        for bad in ("5", 5.5, True, False, None, [], {}, -1, 0, 2 ** 70):
            with self.subTest(bad=repr(bad)):
                body = self.payload(agent_id)
                body["seq"] = bad
                self.assertEqual(self.post(body).get_json(), COVER, repr(bad))

    def test_a_sequence_with_no_identity_to_key_it_by_is_refused(self):
        # An empty agent id with a counter beside it would otherwise share
        # one floor across every such payload, which is worse than none.
        for key in ("", "   ", 5, None):
            with self.subTest(key=repr(key)):
                self.assertEqual(
                    self.post({"action": "beacon", "agent_id": key,
                               "seq": 7}).get_json(), COVER, repr(key))

    def test_the_highest_seen_record_does_not_grow_without_bound(self):
        for n in range(server_mod.AGENT_SEQUENCES_MAX + 25):
            self.post({"action": "register", "id": "implant-%d" % n,
                       "hostname": "h", "user": "u", "seq": 1})
        self.assertLessEqual(len(server_mod.agent_sequences),
                             server_mod.AGENT_SEQUENCES_MAX)

    def test_the_refusal_is_the_cover_response_and_says_nothing(self):
        # Answered exactly as noise is, which is what keeps this from
        # telling a prober that a counter exists.
        agent_id = self.register()
        self.post(self.payload(agent_id, seq=2))
        refused = self.post(self.payload(agent_id, seq=2))
        noise = self.client.post("/api/v1/beacon", data="{}",
                                 content_type="application/json")
        self.assertEqual(refused.get_json(), noise.get_json())
        self.assertEqual(refused.status_code, noise.status_code)


class TestTheCounterSurvivesAServerRestart(unittest.TestCase):
    """The floors are written down, so a restart does not reopen the window.

    The entry said "the cache and the counter are both per running
    server: a restart forgets them, as it forgets `results`". For the
    cache that is unavoidable and harmless -- it is a bound, and a fresh
    bound is a fresh fortnight. For the **counter** it is neither: an
    implant's own number keeps climbing across the server's restart, so a
    forgotten floor is a window in which every number below the implant's
    current one is accepted again. That is the one piece of this the
    server could fix on its own, because the place to write it is the
    operator's data directory and not a target's disk.

    Its own file rather than `state.json`, and the reason is a promise
    this could not otherwise keep: `_save_state` writes the whole state
    and is called on the result and scan paths only, so floors in it
    would persist *sometimes*. A small file of its own is written whenever
    a floor advances.
    """

    def setUp(self):
        self.data_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.data_dir, ignore_errors=True)
        for store in (server_mod.agents, server_mod.task_queues,
                      server_mod.history, server_mod.results,
                      server_mod.dispatches, server_mod.agent_sequences):
            store.clear()
            self.addCleanup(store.clear)
        self.addCleanup(setattr, server_mod, "_sequence_floor_file", None)

    def app(self):
        crypto = server_mod.ServerCrypto(KEY)
        app = server_mod.create_app(crypto, TOKEN, self.data_dir)
        app.config["TESTING"] = True
        return crypto, app.test_client()

    def send(self, client, crypto, payload):
        return client.post("/api/v1/beacon",
                           data=json.dumps(crypto.wrap(payload)),
                           content_type="application/json")

    def register(self, client, crypto, implant="implant-1", seq=None):
        body = {"action": "register", "id": implant, "hostname": "h",
                "user": "u"}
        if seq is not None:
            body["seq"] = seq
        return crypto.unwrap(self.send(client, crypto, body).get_json())

    def test_a_used_number_is_still_refused_after_a_restart(self):
        # The claim, end to end: two apps over one data directory.
        crypto, client = self.app()
        agent_id = self.register(client, crypto)["agent_id"]
        payload = {"action": "beacon", "agent_id": agent_id, "seq": 11}
        self.assertNotEqual(self.send(client, crypto, payload).get_json(),
                            COVER)

        # The restart: module state cleared, a second app over the same
        # directory, which is what a restarted process is.
        server_mod.agent_sequences.clear()
        crypto2, client2 = self.app()
        self.assertEqual(self.send(client2, crypto2, payload).get_json(),
                         COVER,
                         "a number used before the restart was accepted "
                         "after it")

    def test_a_higher_number_still_goes_through_after_a_restart(self):
        # A floor that survives must not wedge the implant whose number
        # kept climbing while the server was down.
        crypto, client = self.app()
        agent_id = self.register(client, crypto)["agent_id"]
        self.send(client, crypto, {"action": "beacon",
                                   "agent_id": agent_id, "seq": 11})
        server_mod.agent_sequences.clear()
        crypto2, client2 = self.app()
        self.assertNotEqual(
            self.send(client2, crypto2, {"action": "beacon",
                                         "agent_id": agent_id,
                                         "seq": 12}).get_json(), COVER)

    def test_the_file_is_written_when_a_floor_advances(self):
        crypto, client = self.app()
        agent_id = self.register(client, crypto)["agent_id"]
        self.send(client, crypto, {"action": "beacon",
                                   "agent_id": agent_id, "seq": 4})
        path = self.data_dir / server_mod.SEQUENCE_FLOOR_FILE
        self.assertTrue(path.exists(), "no floor file was written")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_text()).get(agent_id), 4)

    def test_no_file_is_written_when_nothing_uses_a_counter(self):
        # The default. A fleet that sends no `seq` must leave no file,
        # or the opt-in would not be one.
        crypto, client = self.app()
        agent_id = self.register(client, crypto)["agent_id"]
        for _ in range(3):
            self.send(client, crypto, {"action": "beacon",
                                       "agent_id": agent_id})
        self.assertFalse((self.data_dir / server_mod.SEQUENCE_FLOOR_FILE
                          ).exists())

    def test_a_damaged_file_loads_as_empty_and_says_so(self):
        (self.data_dir / server_mod.SEQUENCE_FLOOR_FILE).write_text("{oops")
        with self.assertLogs("raccoon.c2.server", "WARNING") as logs:
            crypto, client = self.app()
        self.assertEqual(server_mod.agent_sequences, {})
        self.assertTrue(any("floor" in line.lower() for line in logs.output),
                        logs.output)
        # And it still works from there.
        agent_id = self.register(client, crypto)["agent_id"]
        self.assertNotEqual(
            self.send(client, crypto, {"action": "beacon",
                                       "agent_id": agent_id,
                                       "seq": 1}).get_json(), COVER)

    def test_shapes_that_are_not_floors_are_dropped_not_trusted(self):
        # The file is on the operator's disk and hand-editable like every
        # other file there. A string, a float or a negative number is not
        # a floor and must not become one.
        path = self.data_dir / server_mod.SEQUENCE_FLOOR_FILE
        path.write_text(json.dumps({"good": 7, "str": "9", "float": 1.5,
                                    "neg": -3, "bool": True, "none": None,
                                    "list": [1]}))
        with self.assertLogs("raccoon.c2.server", "WARNING"):
            self.app()
        self.assertEqual(server_mod.agent_sequences, {"good": 7})

    def test_a_file_that_is_not_an_object_loads_as_empty(self):
        for content in ("[1, 2]", '"x"', "7", "null"):
            with self.subTest(content=content):
                server_mod.agent_sequences.clear()
                (self.data_dir / server_mod.SEQUENCE_FLOOR_FILE
                 ).write_text(content)
                with self.assertLogs("raccoon.c2.server", "WARNING"):
                    self.app()
                self.assertEqual(server_mod.agent_sequences, {})

    def test_the_file_is_bounded_like_the_record_it_holds(self):
        crypto, client = self.app()
        for n in range(server_mod.AGENT_SEQUENCES_MAX + 10):
            self.register(client, crypto, implant="implant-%d" % n, seq=1)
        held = json.loads(
            (self.data_dir / server_mod.SEQUENCE_FLOOR_FILE).read_text())
        self.assertLessEqual(len(held), server_mod.AGENT_SEQUENCES_MAX)


class TestTheTwoHalvesMeet(ReplayCase):
    """A real beacon's envelopes against a real server's counter.

    The two halves were built and tested apart -- `_next_sequence` in
    `test_beacon.py`, `sequence_refused` above -- and apart they prove
    nothing about each other. This is the claim: a key holder who
    **re-encrypts** a captured payload, which is exactly what the nonce
    cache cannot see, is refused.
    """

    def beacon(self):
        from software.c2.beacon import Beacon
        from software.tests import way_out_scratch

        scratch = way_out_scratch.scratch(self, "raccoon-seq-e2e-")
        return Beacon({"c2": {
            "beacon_interval_seconds": 10, "jitter_percent": 0,
            "encryption_key": base64.b64encode(KEY).decode(),
            "proxy": {"mode": "none"},
            "https": {"enabled": False},
            "dns": {"enabled": False},
            "implant_identity_file": str(Path(scratch) / "identity"),
        }})

    def test_a_re_encrypted_payload_from_a_real_beacon_is_refused(self):
        beacon = self.beacon()
        agent_id = self.register()
        self.queue(agent_id, args="one")
        self.queue(agent_id, args="two")
        payload = {"action": "beacon", "agent_id": agent_id,
                   "id": "implant-1"}

        # The beacon's own envelope, counter and all.
        first = self.send(json.dumps({"d": beacon._encrypt(payload)}))
        self.assertNotEqual(first.get_json(), COVER,
                            "the beacon's own envelope was refused")

        # The capture, re-encrypted by the key holder -- new bytes, so the
        # nonce cache has nothing to say, and the same counter value,
        # which is what this refuses.
        # The counter the server just recorded is the one the capture
        # would carry, read from the server rather than guessed.
        captured = dict(payload, seq=server_mod.agent_sequences[agent_id])
        replay = self.send(json.dumps({"d": self.crypto.encrypt(captured)}))
        self.assertEqual(replay.get_json(), COVER,
                         "a re-encrypted payload with a used counter was "
                         "processed")
        self.assertEqual(len(server_mod.task_queues[agent_id]), 1,
                         "the replay took a task off the queue")

    def test_the_beacons_next_envelope_is_still_accepted_after_that(self):
        # A refusal must not wedge the implant: its next number is higher
        # and goes through.
        beacon = self.beacon()
        agent_id = self.register()
        payload = {"action": "beacon", "agent_id": agent_id,
                   "id": "implant-1"}
        self.send(json.dumps({"d": beacon._encrypt(payload)}))
        used = server_mod.agent_sequences[agent_id]
        self.send(json.dumps({"d": self.crypto.encrypt(dict(payload,
                                                            seq=used))}))
        self.assertNotEqual(
            self.send(json.dumps({"d": beacon._encrypt(payload)})).get_json(),
            COVER, "the implant was wedged by refusing a replay")


class TestAnAgentIdThatIsNotAStringNamesNothing(ReplayCase):
    """A deferred minor, and the half of it the entry did not name.

    It recorded: "An unhashable `agent_id` raises on `agent_id in
    history`, and the catch-all returns the fake response. It is not an
    oracle, being independent of registration, but it is an uncaught type
    error on a path any holder of the key reaches."

    True, and measured before the fix there were **four** behaviours
    across ten shapes of `agent_id` on the `result` action:

        ''                -> envelope, result written, agent_id ''
        '   '             -> envelope, result written, agent_id '   '
        []  {}            -> COVER,    result WRITTEN, agent_id []
        ['x']  {'a': 1}   -> COVER,    nothing written
        5  True  None 1.5 -> envelope, result written, agent_id 5

    The raise is the third row. The row the entry did not mention is the
    second: a result **stored under an unhashable id**, which nothing can
    ever look up, while the reply said cover -- so the operator sees no
    result and the server holds one.

    One rule now, applied once: a non-string `agent_id` names nothing, so
    the result is not written and the answer is the cover response. That
    is `_named`'s rule from the operator side of this same file -- "either
    one names nothing rather than crashing" -- and it makes all six
    non-string shapes identical.

    The two string rows are left exactly as they are. That a result is
    recorded for an agent that never registered is a different deferred
    minor with its own entry, and this fix may not quietly settle it.
    """

    NOT_A_STRING = ([], {}, ["x"], {"a": 1}, 5, True, None, 1.5)

    def result(self, agent_id, task_id="t1"):
        from software.tests.test_c2_server import logged_tracebacks

        with logged_tracebacks() as tracebacks:
            answer = self.post({"action": "result", "agent_id": agent_id,
                                "task_id": task_id, "status": "ok",
                                "output": "o"})
        return answer, tracebacks

    def test_no_shape_writes_a_result_under_a_non_string_id(self):
        for bad in self.NOT_A_STRING:
            with self.subTest(bad=repr(bad)):
                server_mod.results.clear()
                answer, tracebacks = self.result(bad)
                self.assertEqual(server_mod.results, {},
                                 "a result was stored under %r" % (bad,))
                self.assertEqual(answer.get_json(), COVER, repr(bad))
                self.assertEqual(tracebacks, [], repr(bad))

    def test_every_non_string_shape_is_answered_the_same_way(self):
        # The point of one rule: no shape may be distinguishable from
        # another, or the differences are an oracle in themselves.
        seen = set()
        for bad in self.NOT_A_STRING:
            server_mod.results.clear()
            answer, _ = self.result(bad)
            seen.add((json.dumps(answer.get_json(), sort_keys=True),
                      answer.status_code, bool(server_mod.results)))
        self.assertEqual(len(seen), 1,
                         "non-string agent ids are answered in %d different "
                         "ways: %r" % (len(seen), seen))

    def test_a_string_id_is_untouched_by_this(self):
        # Both string rows, pinned so this change cannot move them: the
        # unregistered-agent bookkeeping is a different entry.
        for ident in ("", "   ", "never-registered"):
            with self.subTest(ident=repr(ident)):
                server_mod.results.clear()
                answer, tracebacks = self.result(ident)
                self.assertNotEqual(answer.get_json(), COVER, repr(ident))
                self.assertEqual(
                    server_mod.results["t1"]["agent_id"], ident)
                self.assertEqual(tracebacks, [])

    def test_a_registered_agent_still_gets_its_result_recorded(self):
        agent_id = self.register()
        self.post({"action": "result", "agent_id": agent_id,
                   "task_id": "t5", "status": "ok", "output": "done"})
        self.assertEqual(server_mod.results["t5"]["output"], "done")


class TestTheOldBehaviourIsGone(ReplayCase):
    def test_the_known_limits_entry_no_longer_claims_there_is_no_cache(self):
        limits = (REPO_ROOT / "docs" / "AGENT.md").read_text()
        self.assertNotIn("no seen-message cache", limits)
        self.assertNotIn("A captured message is enough; the key is not "
                         "needed.", limits)


if __name__ == "__main__":
    unittest.main()
