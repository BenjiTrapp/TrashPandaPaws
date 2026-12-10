#!/usr/bin/env python3
"""Read models for the campaign views: the path, the findings, the model, the goals.

A campaign records carefully. Until these views existed, the only thing an
operator could read back out of a finished one was the Markdown report:
every other `/campaign/<id>/…` route resolves through the manager, which
knows live campaigns only. Four attributions sat unread in columns that
already carried them, and four more were simply not in the schema.

So this module has one job, and it is not SQL: given the rows
`store/queries.py` hands over, decide **where each thing belongs and on
what evidence**, and say so. The rules, in full:

  * a task belongs to a phase, because `tasks.phase` says so;
  * a model call belongs to a task when `llm_interactions.caller_context`
    is `"executor:<that task's name>"`, and to the run when it is
    `"orchestrator"`;
  * a knock belongs to a phase when its stored classification carries
    one — the risk table's phase for that action class, written at the
    moment the request was made;
  * a finding belongs to the planning loop when `findings.source` is
    `"orchestrator"`, because `remember_finding` is an orchestrator tool,
    and to *some* dispatched task when it is `"executor"`;
  * **which** task wrote a finding is not recorded. Neither is a
    finding's phase, a detection's task, or the beacon a task ran
    against. Those four are named, with the column that would carry
    them, and nothing is placed by timestamp to cover for them. A
    timestamp window is not a record of causation, and a view that
    guessed would be read as one that knew.

Every answer therefore carries a `gaps` list: the sentences above, each
tied to the place in the view where the gap is. They are content, not
documentation.

Nothing here writes. The only column the operator's side owns is the
triage, and that goes through `queries.set_finding_triage`; the goals are
rows the operator writes too, and they go through `queries.create_goal`
and its neighbours. A goal's state is read back here and derived nowhere.

One edge is new in kind and needs saying once: `tasks.goal_id` is the
**orchestrator's** record of which goal it dispatched a task for, written
at the moment it dispatched. A citation is the **operator's**, written
after the fact. Both end up beside a goal, and a reader who confused them
would be reading the planning loop's account of its own work as the
operator's judgement of it -- so the two never share a family, a label or
a sentence. `GOAL_LINK_NOTE` below is that sentence, spelled once for the
path, the canvas and anything after them.
"""

import json
from typing import Any, Dict, List, Optional

from software.agent.store import queries

# A task's result is the executor loop's whole closing answer, which runs
# to pages. The path shows its size and its opening; the full text is in
# the store and in the report.
RESULT_EXCERPT = 400

# How many findings one answer carries, for a single run and for the whole
# store alike. A run with more than this is unusual -- the report caps its
# own list at 200 -- and the number matters because a single run's answer
# carries the evidence with it: 500 findings each citing the stored 4000
# characters is 2 MB, which is the most a view polled every few seconds
# may send. The count is always stated, so a capped answer says how much
# it is not showing.
FINDINGS_CAP = 500

# How many of a goal's dispatched tasks one answer carries.
#
# Citations are deliberately uncapped: the operator writes them one at a
# time, and a capped list would put a goal's stated count out of step
# with the edges drawn beneath it. `tasks.goal_id` is not like that -- the
# *model* writes it, once per dispatch, and a campaign dispatches in
# batches, so this is the one of the two lists a run can make long.
# Measured in the shape `FINDINGS_CAP` was measured in: a thousand tasks
# at about eighty bytes each is 80 KB for one goal and 1.6 MB across
# twenty, re-sent every four seconds.
#
# Twenty, which is the canvas's own `task` cap, because a goal with more
# dispatched tasks than the canvas draws cards for could not have all its
# edges drawn in any case. The true total travels beside the list and
# every reader prints it, so a capped answer says how much it is not
# showing.
SERVED_CAP = 20

# `caller_context` for the planning loop, and the prefix for a dispatched
# task's. Both are written by orchestrator.py; spelled once here so a
# change there fails one comparison rather than drifting silently.
ORCHESTRATOR_CALLER = "orchestrator"
EXECUTOR_PREFIX = "executor:"

# `findings.source`, as the two tools that write findings set it.
SOURCE_ORCHESTRATOR = "orchestrator"
SOURCE_EXECUTOR = "executor"

# Which goal a task was dispatched for: the column, and what it is not.
#
# The orchestrator writes it when it dispatches, out of the goals the
# campaign's brief named, so it is a record of a statement that was
# actually made by the party that made it -- the one kind of edge this
# module draws. It is not a verdict, and the distinction is the whole
# reason this constant exists rather than a sentence in two renderers: a
# goal's state and the rows cited for it are the operator's, written in
# the goals view, and nothing derives either from this column.
GOAL_LINK_BASIS = "tasks.goal_id"
GOAL_LINK_NOTE = (
    "Recorded when the orchestrator dispatched this task, out of the goals "
    "the campaign's brief named. It is the planning loop's own account of "
    "what it was working on \u2014 not a verdict. A goal's state is the "
    "operator's word and the rows cited for it are the operator's "
    "citations, and neither is derived from this.")

# A goal whose row has left the store, named from a task that served it.
# The same absence `citation-row` describes, reachable for the same
# reason: the column carries no foreign key, so an operator may delete a
# goal a task was dispatched for.
GOAL_GONE = "the goal this task names is no longer in the store"

# Why a call has no prompt or response text. Three different absences, and
# an operator who cannot tell them apart will read the first as the second.
TEXT_PRESENT = "present"
TEXT_NOT_LOGGED = "not-logged"
TEXT_NO_RESPONSE = "no-response"

_TEXT_REASONS = {
    TEXT_NOT_LOGGED:
        "llm_log_level was not \"full\" when this call was made, so neither "
        "the prompt nor the response was written to the store",
    TEXT_NO_RESPONSE:
        "the call failed, so there was no response to write; the provider's "
        "error is on the row",
}

# The gap sentences. Each names the column that would carry the edge, so
# the next round has a measured reason rather than a complaint.
GAPS = {
    "finding-task":
        "Which task wrote a finding is not recorded: `findings` carries "
        "`run_id`, `host` and `source`, and no task id. A finding with "
        "source \"executor\" came from some dispatched task; the store "
        "cannot say which, and nothing here places it by timestamp.",
    "finding-phase":
        "A finding carries no phase. `findings` has no phase column, and "
        "the run's own phase is the one it had reached, not the one the "
        "finding was written in.",
    "task-beacon":
        "Which beacon a task ran against is not recorded: "
        "`tasks.beacon_agent_id` and `tasks.c2_task_id` exist in the "
        "schema and nothing writes them. The campaign's beacons are on "
        "the run, from its stored configuration.",
    "detection-task":
        "A detection carries no task and no phase: `score_events` has "
        "`run_id` and nothing narrower.",
    "caller-name":
        "A model call names its task by name, not by id. Two tasks of one "
        "run with the same name share their calls, and the store cannot "
        "split them.",
    "knock-phase":
        "A knock whose stored classification carries no phase is on the "
        "run: tier-1 and free actions are classified without one.",
    "citation-row":
        "A citation whose row is no longer in the store cannot be "
        "resolved: `goal_citations` keeps `kind` and `ref_id` and carries "
        "no foreign key -- `ref_id` points into one of four tables "
        "depending on `kind`, which SQLite cannot express -- so what was "
        "cited can still be named, and the row itself can no longer be "
        "read.",
}


def _loads(text) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def _gaps(*names) -> List[Dict[str, str]]:
    return [{"id": name, "text": GAPS[name]} for name in names]


def _excerpt(text, limit) -> Dict[str, Any]:
    """The head of a long value, with its true length beside it."""
    if text is None:
        return {"text": None, "chars": 0, "clipped": False}
    body = str(text)
    return {"text": body[:limit], "chars": len(body),
            "clipped": len(body) > limit}


# ── The run's own facts ──


def _run_facts(row) -> Dict[str, Any]:
    """What `runs` and its stored configuration say, by name.

    A named handful rather than the column passed through: `config_json`
    is built to hold no secret (orchestrator.py says so where it is
    built), and listing the fields keeps it that way when something is
    added there later.
    """
    stored = _loads(row["config_json"]) or {}
    campaign = stored.get("campaign") or {}
    agent = stored.get("agent") or {}
    beacons = stored.get("beacons")
    return {
        "run_id": row["id"],
        "status": row["status"],
        "mode": campaign.get("mode") or row["mode"],
        "phase": row["phase"],
        "trigger_type": row["trigger_type"],
        "started_at": row["started_at"],
        "completed_at": row["completed_at"],
        "beacons": list(beacons) if isinstance(beacons, list) else [],
        "phases": campaign.get("phases") or [],
        "risk_profile": campaign.get("risk_profile"),
        "opsec_profile": campaign.get("opsec_profile"),
        "token_limit": campaign.get("max_tokens_total"),
        # The primary the run was started with. Compared against the
        # provider and model on each interaction row, this is what tells
        # the operator a fallback served -- the one fact a token count
        # filed under another model cannot say on its own.
        "primary": {"provider": agent.get("provider"),
                    "model": agent.get("model")},
        "capability_tier": agent.get("capability_tier"),
    }


# ── Model calls, and whose they are ──


def _caller_task_ids(tasks) -> Dict[str, List[int]]:
    """Task ids per `caller_context`, which is keyed on the task's name."""
    by_name = {}  # type: Dict[str, List[int]]
    for task in tasks:
        by_name.setdefault(EXECUTOR_PREFIX + task["name"], []).append(task["id"])
    return by_name


def _blank_rollup() -> Dict[str, Any]:
    return {"calls": 0, "input_tokens": 0, "output_tokens": 0,
            "total_tokens": 0, "latency_ms": 0, "errors": 0, "links": []}


def _add_call(rollup, row) -> None:
    rollup["calls"] += 1
    for field in ("input_tokens", "output_tokens", "total_tokens",
                  "latency_ms"):
        rollup[field] += row[field] or 0
    if row["status"] == "error":
        rollup["errors"] += 1
    link = {"provider": row["provider"], "model": row["model"]}
    if link not in rollup["links"]:
        rollup["links"].append(link)


def _rollup(rows) -> Dict[str, Any]:
    out = _blank_rollup()
    for row in rows:
        _add_call(out, row)
    return out


def _link_table(rows, primary) -> List[Dict[str, Any]]:
    """One line per provider/model that actually answered.

    `llm_interactions.provider` and `.model` are whichever link of the
    chain served that turn, which is the only place the answering link is
    written down. Compared against the primary the run started with, so a
    fallback is marked rather than left to be noticed.
    """
    order = []  # type: List[str]
    found = {}  # type: Dict[str, Dict[str, Any]]
    for row in rows:
        key = "%s/%s" % (row["provider"], row["model"])
        if key not in found:
            order.append(key)
            found[key] = {
                "provider": row["provider"], "model": row["model"],
                "calls": 0, "total_tokens": 0, "errors": 0,
                "is_primary": (row["provider"] == primary.get("provider")
                               and row["model"] == primary.get("model")),
            }
        entry = found[key]
        entry["calls"] += 1
        entry["total_tokens"] += row["total_tokens"] or 0
        if row["status"] == "error":
            entry["errors"] += 1
    return [found[key] for key in order]


def _text_state(row) -> Dict[str, Optional[str]]:
    """Whether this call's prompt and response are in the store, and why not.

    Read off the row rather than off the configuration: `llm_log_level`
    can be changed between runs and between restarts, so what matters is
    what was written at the time, which is exactly what the two columns
    say.
    """
    has_prompt = bool(row.get("prompt_text"))
    has_response = bool(row.get("response_text"))
    if has_prompt and has_response:
        state = TEXT_PRESENT
    elif has_prompt and row.get("status") == "error":
        # The prompt was logged and the provider never answered, so there
        # is no response and never was one.
        state = TEXT_NO_RESPONSE
    elif has_prompt or has_response:
        state = TEXT_PRESENT
    else:
        state = TEXT_NOT_LOGGED
    return {"state": state, "reason": _TEXT_REASONS.get(state)}


def _call_row(row) -> Dict[str, Any]:
    out = {key: row[key] for key in (
        "id", "run_id", "provider", "model", "caller_context", "input_tokens",
        "output_tokens", "total_tokens", "latency_ms", "status",
        "error_message", "created_at")}
    # Flags, not the text. Without them the list cannot mark which rows
    # have something to open, and an operator learns that llm_log_level
    # was off by clicking five rows and reading the same sentence in each.
    out["has_prompt"] = bool(row.get("has_prompt"))
    out["has_response"] = bool(row.get("has_response"))
    out["caller_kind"] = (ORCHESTRATOR_CALLER
                          if row["caller_context"] == ORCHESTRATOR_CALLER
                          else "executor"
                          if str(row["caller_context"] or "").startswith(
                              EXECUTOR_PREFIX)
                          else "unknown")
    return out


# ── The path ──


def path(conn, run_id) -> Optional[Dict[str, Any]]:
    """Run → phase → task → model calls, with everything else where it fits.

    None when there is no such run, so the caller answers 404 rather than
    an empty shape that would read as a campaign which did nothing.
    """
    run_row = conn.execute(
        "SELECT id, trigger_type, mode, status, phase, config_json, "
        "started_at, completed_at FROM runs WHERE id = ?",
        (run_id,)).fetchone()
    if run_row is None:
        return None

    tasks = queries.get_tasks(conn, run_id)
    calls = queries.get_llm_interactions(conn, run_id)
    findings = queries.get_findings(conn, run_id)
    approvals = queries.get_approvals(conn, run_id)
    detections = queries.get_score_events(conn, run_id, detected_only=True)

    by_caller = {}  # type: Dict[str, List[Dict[str, Any]]]
    for row in calls:
        by_caller.setdefault(row["caller_context"] or "", []).append(row)
    task_ids_by_caller = _caller_task_ids(tasks)
    # One query for every goal the run's tasks name, rather than one per
    # task: a run at the task cap would otherwise pay twenty.
    goals_named = queries.goal_labels(
        conn, [task["goal_id"] for task in tasks])

    phases = {}  # type: Dict[Any, Dict[str, Any]]
    order = []  # type: List[Any]

    def bucket(phase):
        if phase not in phases:
            order.append(phase)
            phases[phase] = {"phase": phase, "basis": "tasks.phase",
                             "tasks": [], "knocks": []}
        return phases[phase]

    for task in tasks:
        caller = EXECUTOR_PREFIX + task["name"]
        shared = task_ids_by_caller.get(caller) or []
        node = {
            "id": task["id"], "name": task["name"], "lane": task["lane"],
            "phase": task["phase"], "status": task["status"],
            "description": task["description"],
            "created_at": task["created_at"],
            "completed_at": task["completed_at"],
            "result": _excerpt(task["result"], RESULT_EXCERPT),
            # In the schema, written by nobody. Said on the row where an
            # operator would look for it, not left as a missing field.
            "beacon": task["beacon_agent_id"],
            "beacon_gap": None if task["beacon_agent_id"] else "task-beacon",
            # Which goal the orchestrator said this was for, resolved.
            # None when it named none, which is the ordinary case.
            "goal": _task_goal(task, goals_named),
            "llm": _rollup(by_caller.get(caller) or []),
            "llm_basis": "llm_interactions.caller_context = %r" % caller,
            "llm_shared_with": [i for i in shared if i != task["id"]],
        }
        if node["llm_shared_with"]:
            node["llm_gap"] = "caller-name"
        bucket(task["phase"])["tasks"].append(node)

    orphan_knocks = []
    for row in approvals:
        knock = _knock(row)
        phase = knock["phase"]
        if isinstance(phase, int) and phase > 0:
            bucket(phase)["knocks"].append(knock)
        else:
            orphan_knocks.append(knock)

    # Findings split by the one thing the store does record about where
    # they came from. Nothing is placed under a task.
    planning, by_task, unknown_source = [], [], []
    for row in findings:
        item = _finding(row, with_evidence=True)
        if row["source"] == SOURCE_ORCHESTRATOR:
            planning.append(item)
        elif row["source"] == SOURCE_EXECUTOR:
            by_task.append(item)
        else:
            unknown_source.append(item)

    unattributed_callers = sorted(
        c for c in by_caller
        if c != ORCHESTRATOR_CALLER and c not in task_ids_by_caller)

    return {
        "run": _run_facts(run_row),
        "phases": [phases[p] for p in sorted(
            order, key=lambda p: (p is None, p))],
        "unplaced": {
            "orchestrator_llm": _rollup(by_caller.get(ORCHESTRATOR_CALLER)
                                        or []),
            "orchestrator_llm_basis":
                "llm_interactions.caller_context = %r" % ORCHESTRATOR_CALLER,
            "planning_findings": planning,
            "task_findings": by_task,
            "unknown_source_findings": unknown_source,
            "detections": [_detection(row) for row in detections],
            "knocks": orphan_knocks,
            "unmatched_callers": [
                {"caller_context": c,
                 "llm": _rollup(by_caller[c]),
                 "note": "no task of this run carries the name this "
                         "caller_context names"}
                for c in unattributed_callers],
        },
        "totals": {
            "tasks": len(tasks), "findings": len(findings),
            "knocks": len(approvals), "detections": len(detections),
            "llm_calls": len(calls),
        },
        # What a task's `goal` is, said once for the whole answer. The
        # row carries the id, the text and the state; this carries the
        # one sentence that keeps it from being read as the operator's
        # verdict.
        "served_basis": GOAL_LINK_BASIS,
        "served_note": GOAL_LINK_NOTE,
        "gaps": _gaps("finding-task", "task-beacon", "detection-task",
                      "caller-name", "knock-phase"),
    }


def _task_goal(task, goals_named) -> Optional[Dict[str, Any]]:
    """The goal a task was dispatched for, resolved, or None if it named none.

    `present` is False when the row is no longer in the store, and the id
    stays on the answer: what the orchestrator said is part of the record
    even once the goal has gone, which is the rule a citation whose row
    has left already follows.

    `GOAL_LINK_NOTE` is not on this row. It is one sentence about a
    column, identical for every task of every campaign, and an answer
    polled every few seconds carries it once at the top instead -- the
    same trade the gap sentences make.
    """
    goal_id = task["goal_id"]
    if goal_id is None:
        return None
    found = goals_named.get(goal_id)
    out = {"goal_id": goal_id, "basis": GOAL_LINK_BASIS,
           "present": found is not None,
           "text": None, "state": None, "scope": None, "run_id": None}
    if found is None:
        out["absent_reason"] = GOAL_GONE
        return out
    out["text"] = found["text"]
    out["state"] = found["state"]
    out["run_id"] = found["run_id"]
    out["scope"] = "run" if found["run_id"] is not None else "engagement"
    return out


def _knock(row) -> Dict[str, Any]:
    classification = _loads(row["classification_json"]) or {}
    ev = _loads(row["ev_json"]) or {}
    phase = classification.get("phase")
    return {
        "id": row["id"], "action": row["action"],
        "action_class": classification.get("action_class"),
        "tier": classification.get("tier"),
        "reason": classification.get("reason"),
        "phase": phase if isinstance(phase, int) else None,
        "phase_basis": ("approvals.classification_json.phase"
                        if isinstance(phase, int) and phase > 0 else None),
        "decision": row["decision"], "decided_by": row["decided_by"],
        "requested_at": row["requested_at"], "decided_at": row["decided_at"],
        # A named handful of the arithmetic, which is what the knock card
        # already shows: the whole blob also carries the refusal and skip
        # shapes, which have no numbers at all.
        "ev": {key: ev.get(key) for key in (
            "ev", "threshold", "points", "risk_coefficient",
            "p_success_effective", "p_detect_effective",
            "p_detect_substituted", "override_decisive", "detections")},
        "refused_outright": bool(ev.get("refused_outright")),
        "skipped": bool(ev.get("skipped")),
        "no_ev_reason": ev.get("reason"),
    }


def _detection(row) -> Dict[str, Any]:
    return {"id": row["id"], "action": row["action"], "points": row["points"],
            "risk_level": row["risk_level"], "timestamp": row["timestamp"],
            "gap": "detection-task"}


# ── Findings ──


def _finding(row, with_evidence) -> Dict[str, Any]:
    out = {key: row[key] for key in (
        "id", "run_id", "host", "finding_type", "data", "source",
        "proof_basis", "triage_status", "triage_note", "timestamp")}
    out["evidence_chars"] = len(row["evidence"] or "")
    # The planning loop wrote it, or a dispatched task did, or the source
    # is something neither tool writes. The third is why this is not a
    # boolean.
    out["origin"] = ("planning" if row["source"] == SOURCE_ORCHESTRATOR
                     else "task" if row["source"] == SOURCE_EXECUTOR
                     else "unknown")
    out["phase"] = None
    out["phase_basis"] = None
    out["phase_gap"] = "finding-phase"
    out["task_gap"] = "finding-task" if out["origin"] == "task" else None
    if with_evidence:
        out["evidence"] = row["evidence"]
    return out


def findings(conn, run_id=None, limit=None) -> Dict[str, Any]:
    """The findings of one run, or of every run in the store.

    Evidence travels with a single run's findings and not with the
    cross-run list: one run's are bounded by the run, and the store's are
    bounded by nothing. The cross-run rows carry `evidence_chars`, so a
    row that has evidence says so and names where to read it.
    """
    cap = FINDINGS_CAP if limit is None else limit
    rows = queries.get_findings(conn, run_id=run_id, limit=cap)
    total = queries.count_findings(conn, run_id=run_id)
    single = run_id is not None
    out = {
        "run_id": run_id,
        "count": total,
        "shown": len(rows),
        "capped": len(rows) < total,
        "cap": cap,
        "evidence_included": single,
        "findings": [_finding(row, with_evidence=single) for row in rows],
        "triage_statuses": list(queries.TRIAGE_STATUSES),
        "triage_note_limit": queries.TRIAGE_NOTE_LIMIT,
        "gaps": _gaps("finding-phase", "finding-task"),
    }
    if not single:
        # Which campaign each finding belongs to, so the cross-run list can
        # be read as campaigns rather than as a heap of hosts.
        out["runs"] = [
            {"run_id": r["id"], "status": r["status"], "mode": r["mode"],
             "started_at": r["started_at"], "completed_at": r["completed_at"]}
            for r in queries.list_runs(conn)]
    return out


# ── Goals the operator set ──


def goals(conn, run_id=None, include_engagement=False) -> Dict[str, Any]:
    """The goals in scope, with their citations resolved and a rollup.

    `scope` is the one thing this adds to what `queries.list_goals`
    already hands over: a goal pinned to a run and the engagement's goal
    are both drawn on one canvas and both carried by one report, and a
    reader has to be able to tell which is which.

    `served_by` is the other direction and the other party. A citation is
    the operator's reading, written after the fact; `served_by` is the
    tasks whose `tasks.goal_id` names this goal, which the orchestrator
    wrote when it dispatched them. Both hang off one goal and they are
    not the same claim, so they travel under different names with
    `GOAL_LINK_NOTE` saying which is which. The scope is the answer's own:
    asked about one run, these are that run's tasks; asked about the
    store, every run's, each carrying its `run_id`.

    The list is capped at `SERVED_CAP` and `served_count` is the true
    total, so a goal a run dispatched two hundred tasks for says two
    hundred and sends twenty. The citations are not capped, for the
    opposite reason: the operator writes those one at a time, and a
    capped citation list would put a goal's stated count out of step with
    the edges drawn beneath it.

    The rollup counts every state, including the ones at zero. A counts
    object that listed only the states in use would make "no goal was
    missed" and "nothing has been answered" look the same.
    """
    rows = queries.list_goals(conn, run_id=run_id,
                              include_engagement=include_engagement)
    served = queries.tasks_by_goal(conn, run_id=run_id)
    counts = {state: 0 for state in queries.GOAL_STATES}
    unresolved = False
    for row in rows:
        row["scope"] = "run" if row["run_id"] is not None else "engagement"
        mine = served.get(row["id"]) or []
        row["served_by"] = mine[:SERVED_CAP]
        row["served_count"] = len(mine)
        row["served_capped"] = len(mine) > len(row["served_by"])
        counts[row["state"]] = counts.get(row["state"], 0) + 1
        if any(not c["present"] for c in row["citations"]):
            unresolved = True
    return {
        "run_id": run_id,
        "goals": rows,
        "counts": counts,
        # The closed lists, so the interface offers exactly what the store
        # takes rather than a copy that drifted.
        "states": list(queries.GOAL_STATES),
        "citation_kinds": list(queries.CITATION_KINDS),
        # What `served_by` is, beside it. The one place a reader could
        # take the planning loop's own account of its work for the
        # operator's judgement of it.
        "served_basis": GOAL_LINK_BASIS,
        "served_note": GOAL_LINK_NOTE,
        "served_cap": SERVED_CAP,
        # Only when the answer actually holds one: a sentence about
        # citations that cannot be resolved, on a page where every
        # citation resolved, is a caveat about nothing.
        "gaps": _gaps("citation-row") if unresolved else [],
    }


# ── Model telemetry ──


def llm(conn, run_id) -> Optional[Dict[str, Any]]:
    """What this run spent, on which link, and for whom.

    None for an unknown run, as `path` does.
    """
    run_row = conn.execute(
        "SELECT id, trigger_type, mode, status, phase, config_json, "
        "started_at, completed_at FROM runs WHERE id = ?",
        (run_id,)).fetchone()
    if run_row is None:
        return None
    facts = _run_facts(run_row)
    rows = queries.get_llm_interactions(conn, run_id)
    tasks = queries.get_tasks(conn, run_id)
    task_ids_by_caller = _caller_task_ids(tasks)
    names_by_id = {t["id"]: t["name"] for t in tasks}
    phases_by_id = {t["id"]: t["phase"] for t in tasks}

    by_caller = {}  # type: Dict[str, List[Dict[str, Any]]]
    order = []  # type: List[str]
    for row in rows:
        caller = row["caller_context"] or ""
        if caller not in by_caller:
            order.append(caller)
            by_caller[caller] = []
        by_caller[caller].append(row)

    callers = []
    for caller in order:
        ids = task_ids_by_caller.get(caller) or []
        entry = {
            "caller_context": caller,
            "kind": (ORCHESTRATOR_CALLER if caller == ORCHESTRATOR_CALLER
                     else "executor" if caller.startswith(EXECUTOR_PREFIX)
                     else "unknown"),
            "task_ids": ids,
            "task_names": sorted({names_by_id[i] for i in ids}),
            "task_phases": sorted({phases_by_id[i] for i in ids}),
            "llm": _rollup(by_caller[caller]),
        }
        if entry["kind"] == "executor" and not ids:
            entry["note"] = ("no task of this run carries the name this "
                             "caller_context names")
        elif len(ids) > 1:
            entry["note"] = ("%d tasks of this run share this name, so these "
                             "calls cannot be split between them" % len(ids))
        callers.append(entry)

    totals = _rollup(rows)
    limit = facts["token_limit"]
    return {
        "run": facts,
        "totals": totals,
        "budget": {
            "used": totals["total_tokens"], "limit": limit,
            # The share, computed here rather than in the browser: a gauge
            # drawn from a limit of 0 or None is a gauge that lies.
            "share": (round(totals["total_tokens"] / limit, 4)
                      if isinstance(limit, (int, float)) and limit > 0
                      else None),
            "source": "runs.config_json.campaign.max_tokens_total",
        },
        "links": _link_table(rows, facts["primary"]),
        "callers": callers,
        "calls": [_call_row(row) for row in rows],
        "text_reasons": dict(_TEXT_REASONS),
        "gaps": _gaps("caller-name"),
    }


def llm_text(conn, run_id, call_id) -> Optional[Dict[str, Any]]:
    """One call's prompt and response, or the reason the store has neither."""
    row = queries.get_llm_text(conn, call_id, run_id=run_id)
    if row is None:
        return None
    state = _text_state(row)
    return {"id": row["id"], "run_id": row["run_id"],
            "status": row["status"], "error_message": row["error_message"],
            "prompt_text": row["prompt_text"],
            "response_text": row["response_text"],
            "text": state}


# ── Across the whole store ──


def store_runs(conn) -> Dict[str, Any]:
    """Every run with its counts: the cross-run panel's index.

    One pass of aggregates per table rather than a query per run: a store
    with a year of campaigns would otherwise cost five round trips each.
    """
    runs = [_run_facts(row) for row in queries.list_runs(conn)]
    counts = {
        "tasks": _count_by_run(conn, "tasks"),
        "findings": _count_by_run(conn, "findings"),
        "knocks": _count_by_run(conn, "approvals"),
        "llm_calls": _count_by_run(conn, "llm_interactions"),
    }
    detections = dict(conn.execute(
        "SELECT run_id, COUNT(*) FROM score_events WHERE detected = 1 "
        "GROUP BY run_id"))
    tokens = dict(conn.execute(
        "SELECT run_id, COALESCE(SUM(total_tokens), 0) FROM llm_interactions "
        "GROUP BY run_id"))
    triaged = dict(conn.execute(
        "SELECT run_id, COUNT(*) FROM findings "
        "WHERE triage_status IS NOT NULL GROUP BY run_id"))
    phases = {}
    for run_id, phase in conn.execute(
            "SELECT DISTINCT run_id, phase FROM tasks ORDER BY run_id, phase"):
        phases.setdefault(run_id, []).append(phase)
    for run in runs:
        rid = run["run_id"]
        run["counts"] = {key: table.get(rid, 0)
                         for key, table in counts.items()}
        run["counts"]["detections"] = detections.get(rid, 0)
        run["counts"]["triaged_findings"] = triaged.get(rid, 0)
        run["tokens_used"] = tokens.get(rid, 0)
        run["task_phases"] = phases.get(rid, [])
    return {"runs": runs, "count": len(runs),
            "gaps": _gaps("finding-task", "task-beacon", "detection-task")}


def _count_by_run(conn, table) -> Dict[Any, int]:
    return dict(conn.execute(
        "SELECT run_id, COUNT(*) FROM %s GROUP BY run_id" % table))


def store_llm(conn) -> Dict[str, Any]:
    """Token accounting for the whole store, per run and per chain link."""
    rows = [dict(r) for r in conn.execute(
        "SELECT run_id, provider, model, input_tokens, output_tokens, "
        "total_tokens, latency_ms, status FROM llm_interactions ORDER BY id")]
    runs = []
    for row in queries.list_runs(conn):
        facts = _run_facts(row)
        mine = [r for r in rows if r["run_id"] == facts["run_id"]]
        limit = facts["token_limit"]
        used = sum(r["total_tokens"] or 0 for r in mine)
        runs.append({
            "run_id": facts["run_id"], "status": facts["status"],
            "mode": facts["mode"], "started_at": facts["started_at"],
            "completed_at": facts["completed_at"],
            "primary": facts["primary"],
            "totals": _rollup(mine),
            "budget": {"used": used, "limit": limit,
                       "share": (round(used / limit, 4)
                                 if isinstance(limit, (int, float))
                                 and limit > 0 else None)},
            "links": _link_table(mine, facts["primary"]),
        })
    return {"runs": runs, "count": len(runs),
            # Across every run, so a link that only ever served as a
            # fallback is visible at all. `is_primary` means nothing here
            # -- each run has its own -- so it is dropped rather than
            # answered wrongly.
            "links": [{key: value for key, value in link.items()
                       if key != "is_primary"}
                      for link in _link_table(rows, {})],
            "totals": _rollup(rows),
            "gaps": _gaps("caller-name")}
