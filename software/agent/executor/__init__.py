#!/usr/bin/env python3
"""Execution of agent commands: the router and the two executors it picks from.

An executor runs a command that has already been admitted and reports what
happened. It never decides whether the command may run (that is the router,
with safety, scope and the gate behind it) and it never raises: a dead beacon,
an unreachable C2 and a bug in the call are all results the model can read and
act on, not an exception that ends its turn.

This module holds what the router and both executors share, so that neither
executor has to import the other or the router.
"""

import math
from typing import NamedTuple, Optional

from software.agent import c2client

# ── Result ──


class ActionResult(NamedTuple):
    success: bool
    output: str = ""
    # -1 means no exit status was reported, which is not the same as a
    # failing one: the C2 reports "ok" or "error" and passes a code on only
    # when the beacon sent one.
    exit_code: int = -1
    truncated: bool = False
    # "beacon", "server", or "" when nothing ran.
    path: str = ""
    # Set when the router refused the command. The model reads this and
    # corrects itself; it is never an exception.
    blocked_reason: Optional[str] = None
    # Set when the limiter rewrote the command, and then it is what actually
    # ran. A rewrite the caller cannot see is worse than a refusal it can:
    # without this the model believes it scanned 65535 ports when the
    # limiter narrowed it to a thousand, and says so under FINDINGS.
    effective_command: Optional[str] = None
    # One word from REFUSAL_CODES when blocked_reason is set, None
    # otherwise. The reason is for the model; this is for the operator and
    # for a query -- "how often did scope refuse" is a count, and prose
    # cannot be counted.
    refusal_code: Optional[str] = None


# ── Why a refusal happened, in one word ──

# A closed vocabulary, in the shape queries.PROOF_BASES and
# queries.TRIAGE_STATUSES already use here: a short tuple and no free
# text. The column exists to make refusals comparable, which is exactly
# what a free-text field would stop.
#
# Refusals only. A beacon that is offline and a C2 that cannot be reached
# are *failures*, not refusals -- nothing decided against them, and they
# arrive as `output` rather than `blocked_reason` (see from_exception).
# Giving those a refusal code would make "how often did we refuse" count
# outages.
#
# Both directions are held by TestEveryRefusalCarriesACode in
# test_agent_router.py: every site produces one of these, and every one of
# these is produced by some site. A code nobody reaches is a word that
# drifts.
REFUSAL_CODES = (
    "shell-metachars",     # step 1: ; & | ` $ ( ) < > or a line break
    "untokenisable",       # step 1: unbalanced quotes, so scope cannot read it
    "out-of-scope",        # step 2: a target outside the authorised ranges
    "tier-one",            # step 3: never permitted, in any mode
    "unrecognised-tier",   # step 3: a tier outside the three known values
    "gate-refused",        # step 4: the approval gate said no
    "both-routes",         # step 6: beacon_id and server_side together
    "no-route",            # step 6: neither given
    "unknown-beacon",      # step 6: a beacon this job does not have
    "unsplittable",        # step 6: shlex could not split it for the server
    "empty-command",       # step 6: nothing left to run
    "check-failed",        # a check raised; it has approved nothing
)


def blocked(reason: str, code: str) -> ActionResult:
    """A refusal: the reason the model reads, and the code it is counted by.

    `code` is required rather than defaulted, so a new refusal site has to
    choose a word instead of inheriting a wrong one. It is asserted
    against REFUSAL_CODES here rather than only in a test, because a typo
    would otherwise reach the store as a new, silent category.
    """
    if code not in REFUSAL_CODES:
        raise ValueError("refusal code %r is not in REFUSAL_CODES" % (code,))
    return ActionResult(False, "", -1, False, "", reason, None, code)


def failed(output: str, path: str) -> ActionResult:
    return ActionResult(False, output, -1, False, path)


def from_payload(payload, path: str) -> ActionResult:
    """Read a finished task or tool run as the C2 reports it."""
    if not isinstance(payload, dict):
        return failed("[c2 unavailable: answered with something unusable]", path)
    success = payload.get("success") is True
    output = payload.get("output")
    if output is None:
        output = ""
    elif not isinstance(output, str):
        output = str(output)
    code = payload.get("exit_code")
    if isinstance(code, bool) or not isinstance(code, int):
        code = 0 if success else -1
    return ActionResult(success, output, code,
                        payload.get("truncated") is True, path)


def from_exception(exc: Exception, path: str) -> ActionResult:
    """Every way a C2 call can fail, as a result."""
    if isinstance(exc, c2client.BeaconGone):
        return failed("[beacon offline]", path)
    if isinstance(exc, c2client.C2Unavailable):
        return failed("[c2 unavailable: %s]" % exc, path)
    if isinstance(exc, c2client.C2Unauthorized):
        return failed("[c2 rejected the operator token]", path)
    # Only the class: the message of an unexpected error may quote a URL or a
    # header, and the result goes into the model's context.
    return failed("[executor error: %s]" % type(exc).__name__, path)


# ── Timeouts ──


def positive_seconds(value, default: float) -> float:
    """`value` if it is a usable duration, else `default`.

    The model supplies the timeout. A bool is an int in Python, nan compares
    false with everything, and inf would hold an executor slot forever; the
    C2 rejects the rest. Falling back is kinder than refusing: the command
    was admitted, only its stopwatch was nonsense.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if not math.isfinite(value) or value <= 0:
        return default
    return value
