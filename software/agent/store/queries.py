"""All SQL access for the agent store, as plain functions over a connection."""

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from software.agent.store import db

DECAY_FACTOR = 0.98
PRUNE_THRESHOLD = 0.1
DECAY_AGE_SECONDS = 86400
SALIENCE_BOOST = 0.1
SALIENCE_CAP = 5.0

_RUN_TERMINAL = ("completed", "failed", "aborted")
_TASK_OPEN = ("pending", "running")

_LLM_FIELDS = (
    "run_id", "request_id", "provider", "model", "caller_context",
    "prompt_text", "response_text", "input_tokens", "output_tokens",
    "total_tokens", "latency_ms", "status", "error_message",
)


# ── Helpers ──

def _iso(moment: datetime) -> str:
    """The one place a timestamp string is produced.

    Comparisons on these columns are lexicographic, so every write must use
    the same offset spelling and the same sub-second precision.
    """
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _now() -> str:
    return _iso(datetime.now(timezone.utc))


def _dicts(rows) -> List[Dict[str, Any]]:
    return [dict(r) for r in rows]


def _one(row) -> Optional[Dict[str, Any]]:
    return dict(row) if row is not None else None


def _search_words(query: str) -> List[str]:
    return re.sub(r"[^\w\s]", " ", query).split()


def _like_clause(columns: List[str], words: List[str]):
    clauses = []
    params = []
    for word in words:
        escaped = word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        for column in columns:
            clauses.append("%s LIKE ? ESCAPE '\\'" % column)
            params.append("%" + escaped + "%")
    return "(" + " OR ".join(clauses) + ")", params


def _fts_match(words: List[str]) -> str:
    return " OR ".join('"%s"*' % w for w in words)


# ── Runs ──

def create_run(conn, trigger_type, trigger_data, mode, config_json) -> int:
    cur = conn.execute(
        "INSERT INTO runs (trigger_type, trigger_data, mode, config_json, started_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (trigger_type, trigger_data, mode, config_json, _now()),
    )
    conn.commit()
    return cur.lastrowid


def set_run_status(conn, run_id, status) -> None:
    completed_at = _now() if status in _RUN_TERMINAL else None
    conn.execute(
        "UPDATE runs SET status = ?, completed_at = ? WHERE id = ?",
        (status, completed_at, run_id),
    )
    conn.commit()


def set_run_phase(conn, run_id, phase: int) -> None:
    conn.execute("UPDATE runs SET phase = ? WHERE id = ?", (phase, run_id))
    conn.commit()


def get_run(conn, run_id) -> Optional[Dict[str, Any]]:
    return _one(conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone())


def list_unfinished_runs(conn) -> List[Dict[str, Any]]:
    return _dicts(conn.execute(
        "SELECT * FROM runs WHERE status IN ('running', 'paused') ORDER BY id"))


# ── Tasks ──

def create_task(conn, run_id, name, description, lane, phase,
                goal_id=None) -> int:
    """One task row. `goal_id` is what the dispatcher said it was for.

    None is the ordinary case and says nothing: a campaign with no goals
    in scope is never offered one, and a planning loop that named none
    for a task it dispatched has recorded exactly that. The caller checks
    that the goal is one this run may name -- the column carries no key,
    and this function invents no scope rule of its own.
    """
    cur = conn.execute(
        "INSERT INTO tasks (run_id, name, description, lane, phase, goal_id, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (run_id, name, description, lane, phase, goal_id, _now()),
    )
    conn.commit()
    return cur.lastrowid


def update_task(conn, task_id, status, result) -> None:
    completed_at = None if status in _TASK_OPEN else _now()
    conn.execute(
        "UPDATE tasks SET status = ?, result = ?, completed_at = ? WHERE id = ?",
        (status, result, completed_at, task_id),
    )
    conn.commit()


# ── Findings ──

# How a finding was established. Three values and no free text: the
# column exists to stop "probably" and "seems to", which is exactly what
# a free-text field would fill up with.
PROOF_BASES = ("executed-live", "executed-lab", "inferred")

# A finding can cite the output of `nmap -sV`. A report that inlines
# forty kilobytes of it is not a report, and the lines that matter are
# always near the top.
EVIDENCE_LIMIT = 4000

_TRUNCATED = "\n[... evidence truncated at %d characters]" % EVIDENCE_LIMIT


def log_finding(conn, run_id, host, finding_type, data, source,
                evidence=None, proof_basis=None) -> int:
    if proof_basis is not None and proof_basis not in PROOF_BASES:
        raise ValueError("proof_basis must be one of %s, got %r"
                         % (", ".join(PROOF_BASES), proof_basis))
    if evidence is not None and len(evidence) > EVIDENCE_LIMIT:
        evidence = evidence[:EVIDENCE_LIMIT - len(_TRUNCATED)] + _TRUNCATED
    cur = conn.execute(
        "INSERT INTO findings (run_id, host, finding_type, data, source, "
        "evidence, proof_basis, timestamp) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, host, finding_type, data, source, evidence, proof_basis,
         _now()),
    )
    conn.commit()
    return cur.lastrowid


def get_findings_by_host(conn, host, run_id=None) -> List[Dict[str, Any]]:
    """Findings for one host, optionally only from one run.

    `run_id` exists because the router resolves hostnames from findings: a
    name is a legitimate target only if this run observed it tied to an
    address. Unfiltered, a finding from a different engagement could resolve
    a name for this one, which is a read across clients.
    """
    if run_id is None:
        return _dicts(conn.execute(
            "SELECT * FROM findings WHERE host = ? ORDER BY id", (host,)))
    return _dicts(conn.execute(
        "SELECT * FROM findings WHERE host = ? AND run_id = ? ORDER BY id",
        (host, run_id)))


# ── Operator triage ──

# What an operator may conclude about a finding. A closed list for the
# reason PROOF_BASES is one: the column exists to make triage comparable
# across runs and across operators, and free text is not comparable. NULL
# is not in the list -- it is the absence of a triage, which clear_triage
# restores.
TRIAGE_STATUSES = ("confirmed", "needs-proof", "false-positive",
                   "out-of-scope", "reported")

# Shown in the interface and in the report, never given to the model.
TRIAGE_NOTE_LIMIT = 500


def get_finding(conn, finding_id) -> Optional[Dict[str, Any]]:
    return _one(conn.execute(
        "SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone())


def set_finding_triage(conn, finding_id, status, note) -> bool:
    """Record the operator's verdict on one finding. False if it is unknown.

    `status=None` clears both columns: "never triaged" and "triaged and
    concluded nothing" are different answers, and a note left behind a
    cleared status would be the second one wearing the first one's face.
    """
    if status is not None and status not in TRIAGE_STATUSES:
        raise ValueError("triage_status must be one of %s, got %r"
                         % (", ".join(TRIAGE_STATUSES), status))
    if status is None:
        note = None
    elif note is not None:
        note = note[:TRIAGE_NOTE_LIMIT]
    cur = conn.execute(
        "UPDATE findings SET triage_status = ?, triage_note = ? WHERE id = ?",
        (status, note, finding_id))
    conn.commit()
    return cur.rowcount > 0


# ── Goals, and the rows they cite ──
#
# The second thing in this store the operator writes and the agent never
# reads, after the triage. A goal is their sentence and its state is their
# verdict; what makes the verdict more than an opinion is that it cites
# rows which already exist, and `set_by` records that a person decided, so
# a later automatic check can be told apart from an operator -- the same
# reason `approvals.decided_by` exists.
#
# Nothing here derives a state from the rows. A goal marked met with
# nothing cited is stored as exactly that.

# Closed for the reason PROOF_BASES and TRIAGE_STATUSES are: the column
# exists to be comparable across engagements, and free text is not
# comparable. `open` is first because it is what a new goal is.
GOAL_STATES = ("open", "met", "missed", "abandoned")

# Which table `goal_citations.ref_id` points into. Four, because those are
# the four kinds of row a goal can rest on; a fifth needs a reader below
# and a node kind on the canvas.
CITATION_KINDS = ("finding", "task", "approval", "score_event")

# A citation's label is a chip beside a goal and a cell in the report's
# table, not a place to read a finding's data. Clipped here so neither has
# to clip it again.
CITATION_LABEL_LIMIT = 120

# A goal is a sentence and a note is a reason, and both end up in a
# Markdown table cell and on a card. Clipped where they are written, the
# way `TRIAGE_NOTE_LIMIT` clips the operator's other free text: the store
# is not where an essay belongs.
GOAL_TEXT_LIMIT = 500
GOAL_NOTE_LIMIT = 500

_GOAL_FIELDS = ("id", "run_id", "text", "state", "note", "set_by",
                "created_at", "decided_at")

# One SELECT per kind, each joined against `runs`. The join is the point:
# a cited row whose run has gone cannot be placed on any canvas and must
# not be counted as present, and `goal_citations` carries no foreign key
# that would have prevented it -- `ref_id` points into one of four tables
# depending on `kind`, which SQLite cannot express.
_CITATION_SOURCES = {
    "finding": (
        "SELECT f.run_id AS run_id, f.finding_type AS first, f.host AS second "
        "FROM findings f JOIN runs r ON r.id = f.run_id WHERE f.id = ?",
        lambda row, ref: "%s \u00b7 %s" % (row["first"], row["second"])),
    "task": (
        "SELECT t.run_id AS run_id, t.name AS first, t.description AS second "
        "FROM tasks t JOIN runs r ON r.id = t.run_id WHERE t.id = ?",
        lambda row, ref: ("#%d %s" % (ref, row["first"] or row["second"]
                                      or "")).strip()),
    "approval": (
        "SELECT a.run_id AS run_id, a.action AS first, '' AS second "
        "FROM approvals a JOIN runs r ON r.id = a.run_id WHERE a.id = ?",
        lambda row, ref: row["first"]),
    "score_event": (
        "SELECT s.run_id AS run_id, s.action AS first, s.points AS second "
        "FROM score_events s JOIN runs r ON r.id = s.run_id WHERE s.id = ?",
        lambda row, ref: "%s (%+d)" % (row["first"], row["second"])),
}


def _write(conn, sql, params):
    """One statement, with a refused one rolled back rather than left open.

    A CHECK or a foreign key that refuses is information the caller wants
    as an exception. What it must not leave behind is a transaction nobody
    ended, holding a snapshot open for the rest of the process.
    """
    try:
        cur = conn.execute(sql, params)
    except sqlite3.Error:
        conn.rollback()
        raise
    conn.commit()
    return cur


def citation_row(conn, kind, ref_id) -> Optional[Dict[str, Any]]:
    """The cited row's run and a short label for it, or None if it is gone.

    None covers both absences on purpose: the row was deleted, or the run
    it belonged to was. Neither is an error -- a citation whose row is no
    longer there is information, and the reader says so rather than
    dropping it.
    """
    if kind not in _CITATION_SOURCES:
        raise ValueError("kind must be one of %s, got %r"
                         % (", ".join(CITATION_KINDS), kind))
    sql, label_of = _CITATION_SOURCES[kind]
    row = conn.execute(sql, (ref_id,)).fetchone()
    if row is None:
        return None
    return {"run_id": row["run_id"],
            "label": str(label_of(row, ref_id))[:CITATION_LABEL_LIMIT]}


def _citation(conn, row, cache) -> Dict[str, Any]:
    key = (row["kind"], row["ref_id"])
    if key in cache:
        found = cache[key]
    else:
        found = cache[key] = citation_row(conn, row["kind"], row["ref_id"])
    return {
        "id": row["id"], "kind": row["kind"], "ref_id": row["ref_id"],
        "run_id": found["run_id"] if found else None,
        "label": found["label"] if found else None,
        # False means the row this citation names is not in the store. The
        # kind and the ref_id stay on it, because what was cited is part
        # of the record even once the row has gone.
        "present": found is not None,
    }


def _goal_row(conn, row, cache=None) -> Dict[str, Any]:
    cache = {} if cache is None else cache
    out = {key: row[key] for key in _GOAL_FIELDS}
    out["citations"] = [
        _citation(conn, c, cache) for c in conn.execute(
            "SELECT id, kind, ref_id, created_at FROM goal_citations "
            "WHERE goal_id = ? ORDER BY id", (row["id"],))]
    return out


def create_goal(conn, text, run_id=None, note=None) -> int:
    """A new goal, open, set by the operator.

    `run_id` None is the engagement's goal, which outlives any one
    campaign; a value pins it to that run.
    """
    cur = _write(
        conn,
        "INSERT INTO goals (run_id, text, note, created_at) "
        "VALUES (?, ?, ?, ?)",
        (run_id, text[:GOAL_TEXT_LIMIT],
         None if note is None else note[:GOAL_NOTE_LIMIT], _now()))
    return cur.lastrowid


def get_goal(conn, goal_id) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT %s FROM goals WHERE id = ?" % ", ".join(_GOAL_FIELDS),
        (goal_id,)).fetchone()
    return None if row is None else _goal_row(conn, row)


def list_goals(conn, run_id=None, include_engagement=False) -> List[Dict[str, Any]]:
    """Goals, with their citations resolved.

    `run_id=None, include_engagement=False` is every goal in the store;
    `run_id=4, include_engagement=True` is run 4's goals and the
    engagement's. Run-pinned goals first, the engagement's last, so one
    run's report and one run's canvas read the same way twice.
    """
    sql = "SELECT %s FROM goals" % ", ".join(_GOAL_FIELDS)
    params = []  # type: List[Any]
    if run_id is not None:
        sql += (" WHERE run_id = ? OR run_id IS NULL" if include_engagement
                else " WHERE run_id = ?")
        params.append(run_id)
    sql += " ORDER BY run_id IS NULL, id"
    cache = {}  # type: Dict[Any, Any]
    return [_goal_row(conn, row, cache)
            for row in conn.execute(sql, params).fetchall()]


def update_goal(conn, goal_id, *, text=None, state=None, note=None) -> bool:
    """Change what the operator wrote. False when there is no such goal.

    `decided_at` is the moment the verdict was given, so it is stamped
    when `state` moves off `open` and cleared when the goal is reopened:
    a reopened goal that kept the stamp would be carrying a decision it no
    longer holds. An unknown `state` raises, the way `set_finding_triage`
    does: the column's CHECK would refuse it too, but as an
    `IntegrityError` the service maps it to "the store could not be read",
    which is the wrong answer to a wrong value.
    """
    if state is not None and state not in GOAL_STATES:
        raise ValueError("state must be one of %s, got %r"
                         % (", ".join(GOAL_STATES), state))
    if conn.execute("SELECT id FROM goals WHERE id = ?",
                    (goal_id,)).fetchone() is None:
        return False
    sets = []  # type: List[str]
    params = []  # type: List[Any]
    if text is not None:
        sets.append("text = ?")
        params.append(text[:GOAL_TEXT_LIMIT])
    if note is not None:
        sets.append("note = ?")
        params.append(note[:GOAL_NOTE_LIMIT])
    if state is not None:
        sets.append("state = ?")
        params.append(state)
        sets.append("decided_at = ?")
        params.append(None if state == GOAL_STATES[0] else _now())
    if not sets:
        return True
    _write(conn, "UPDATE goals SET %s WHERE id = ?" % ", ".join(sets),
           params + [goal_id])
    return True


def delete_goal(conn, goal_id) -> bool:
    """Remove the goal and its citations. False when there is no such goal.

    The citations first: `goal_citations.goal_id` carries a foreign key,
    and the goal cannot leave while they still name it.
    """
    try:
        conn.execute("DELETE FROM goal_citations WHERE goal_id = ?",
                     (goal_id,))
        cur = conn.execute("DELETE FROM goals WHERE id = ?", (goal_id,))
    except sqlite3.Error:
        conn.rollback()
        raise
    conn.commit()
    return cur.rowcount > 0


def add_citation(conn, goal_id, kind, ref_id) -> int:
    cur = _write(
        conn,
        "INSERT INTO goal_citations (goal_id, kind, ref_id, created_at) "
        "VALUES (?, ?, ?, ?)", (goal_id, kind, ref_id, _now()))
    return cur.lastrowid


def remove_citation(conn, goal_id, citation_id) -> bool:
    """Drop one citation of one goal.

    `goal_id` is checked rather than trusted: the citation id alone would
    let a request against one goal remove another goal's citation, which
    is the same read-across-engagements shape `get_llm_text` guards.
    """
    cur = _write(conn, "DELETE FROM goal_citations WHERE id = ? AND goal_id = ?",
                 (citation_id, goal_id))
    return cur.rowcount > 0


# ── The goals a run may name, and the tasks that named them ──
#
# `tasks.goal_id` is the other direction from a citation, and the two are
# not the same claim. A citation is the operator's, written after the
# fact: *this row is why I say so*. A `goal_id` is the orchestrator's,
# written at the moment it dispatched: *this is what I was working on*.
# Nothing below derives one from the other, and nothing below writes a
# goal's state.

_GOAL_LINK_FIELDS = ("id", "run_id", "text", "state")


def goals_in_scope(conn, run_id) -> List[Dict[str, Any]]:
    """The goals one run may name: its own first, then the engagement's.

    The light shape -- id, run, text, state -- and no citations. The
    citations cost one query each and are the operator's own edge, which
    neither the brief nor a dispatch check has any business reading. The
    order is `list_goals`'s, so one run's brief, canvas and report name
    them the same way twice.
    """
    return [{key: row[key] for key in _GOAL_LINK_FIELDS}
            for row in conn.execute(
                "SELECT %s FROM goals WHERE run_id = ? OR run_id IS NULL "
                "ORDER BY run_id IS NULL, id" % ", ".join(_GOAL_LINK_FIELDS),
                (run_id,))]


def goal_labels(conn, goal_ids) -> Dict[int, Dict[str, Any]]:
    """id → {run_id, text, state} for each of those goals still in the store.

    A goal id this cannot resolve is absent from the answer rather than
    answered with a blank, because "the goal this task names is no longer
    there" is information and a blank row is not. The column carries no
    foreign key, so that absence is reachable: an operator may delete a
    goal a task served.
    """
    ids = sorted({value for value in goal_ids
                  if isinstance(value, int) and not isinstance(value, bool)})
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    return {row["id"]: {key: row[key] for key in _GOAL_LINK_FIELDS[1:]}
            for row in conn.execute(
                "SELECT %s FROM goals WHERE id IN (%s)"
                % (", ".join(_GOAL_LINK_FIELDS), marks), ids)}


def tasks_by_goal(conn, run_id=None) -> Dict[int, List[Dict[str, Any]]]:
    """The tasks that name each goal, by goal id; one run's or every run's.

    Only rows whose `goal_id` is set, so a goal nobody dispatched for is
    absent from the answer and a reader can say "nothing was dispatched
    for it" rather than printing a zero it had to guess at.
    """
    sql = ("SELECT id, run_id, name, status, phase, goal_id FROM tasks "
           "WHERE goal_id IS NOT NULL")
    params = []  # type: List[Any]
    if run_id is not None:
        sql += " AND run_id = ?"
        params.append(run_id)
    out = {}  # type: Dict[int, List[Dict[str, Any]]]
    for row in conn.execute(sql + " ORDER BY id", params):
        out.setdefault(row["goal_id"], []).append(
            {"id": row["id"], "run_id": row["run_id"], "name": row["name"],
             "status": row["status"], "phase": row["phase"]})
    return out


# ── Read models for the campaign views ──
#
# Row readers only: these hand back what the columns hold, and
# software/agent/views.py is where they are assembled into the path, the
# findings list and the model accounting. The split is deliberate -- the
# assembly decides which attributions the store can carry, and that
# reasoning does not belong in a file whose job is SQL.

# Enough columns named that a column added to a table later does not start
# crossing the service's boundary because nobody looked. The same rule
# service.py applies to a beacon record.
_TASK_VIEW_FIELDS = (
    "id", "run_id", "name", "description", "lane", "phase", "status",
    "result", "beacon_agent_id", "c2_task_id", "goal_id", "created_at",
    "completed_at")

_FINDING_VIEW_FIELDS = (
    "id", "run_id", "host", "finding_type", "data", "source", "evidence",
    "proof_basis", "triage_status", "triage_note", "timestamp")

_LLM_VIEW_FIELDS = (
    "id", "run_id", "provider", "model", "caller_context", "input_tokens",
    "output_tokens", "total_tokens", "latency_ms", "status", "error_message",
    "created_at")


def list_runs(conn, limit=None) -> List[Dict[str, Any]]:
    """Every run in the store, newest first; the cross-run panel's index."""
    sql = ("SELECT id, trigger_type, mode, status, phase, config_json, "
           "started_at, completed_at FROM runs ORDER BY id DESC")
    if limit is None:
        return _dicts(conn.execute(sql))
    return _dicts(conn.execute(sql + " LIMIT ?", (limit,)))


def get_tasks(conn, run_id) -> List[Dict[str, Any]]:
    return _dicts(conn.execute(
        "SELECT %s FROM tasks WHERE run_id = ? ORDER BY id"
        % ", ".join(_TASK_VIEW_FIELDS), (run_id,)))


def get_findings(conn, run_id=None, limit=None) -> List[Dict[str, Any]]:
    """Findings of one run, or of every run when `run_id` is None.

    Ordered by run and then by id, so the cross-run list reads as a
    sequence of campaigns rather than as one interleaved heap.
    """
    sql = "SELECT %s FROM findings" % ", ".join(_FINDING_VIEW_FIELDS)
    params = []  # type: List[Any]
    if run_id is not None:
        sql += " WHERE run_id = ?"
        params.append(run_id)
    sql += " ORDER BY run_id DESC, id"
    if limit is not None:
        sql += " LIMIT ?"
        params.append(limit)
    return _dicts(conn.execute(sql, params))


def count_findings(conn, run_id=None) -> int:
    """How many there are, which a capped list has to be able to say."""
    if run_id is None:
        return conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    return conn.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?",
                        (run_id,)).fetchone()[0]


def get_approvals(conn, run_id) -> List[Dict[str, Any]]:
    return _dicts(conn.execute(
        "SELECT id, run_id, action, classification_json, ev_json, decision, "
        "decided_by, requested_at, decided_at FROM approvals "
        "WHERE run_id = ? ORDER BY id", (run_id,)))


def get_score_events(conn, run_id, detected_only=False) -> List[Dict[str, Any]]:
    sql = ("SELECT id, run_id, action, points, risk_level, detected, "
           "timestamp FROM score_events WHERE run_id = ?")
    if detected_only:
        sql += " AND detected = 1"
    rows = _dicts(conn.execute(sql + " ORDER BY id", (run_id,)))
    for row in rows:
        row["detected"] = bool(row["detected"])
    return rows


def get_llm_interactions(conn, run_id) -> List[Dict[str, Any]]:
    """One row per model call, without the prompt and response text.

    The text is fetched one row at a time by get_llm_text: a campaign's
    prompts run to megabytes, the view polls every few seconds, and the
    operator opens one call at a time. The same split
    `/campaign/<id>/event/<seq>` already makes against the stream.

    `has_prompt` and `has_response` come back as flags rather than as the
    text, so the list can mark which rows have something to open. Without
    them an operator learns that `llm_log_level` was off by clicking five
    rows and finding the same sentence in each.
    """
    return _dicts(conn.execute(
        "SELECT %s, prompt_text IS NOT NULL AS has_prompt, "
        "response_text IS NOT NULL AS has_response "
        "FROM llm_interactions WHERE run_id = ? ORDER BY id"
        % ", ".join(_LLM_VIEW_FIELDS), (run_id,)))


def get_llm_text(conn, call_id, run_id=None) -> Optional[Dict[str, Any]]:
    """One call's stored prompt and response, or None if there is no such row.

    `run_id` is checked rather than trusted from the path: the id alone
    would let a request for run 4 read a row belonging to run 9, which is
    a read across engagements in a store that holds several.
    """
    sql = ("SELECT id, run_id, prompt_text, response_text, status, "
           "error_message FROM llm_interactions WHERE id = ?")
    params = [call_id]
    if run_id is not None:
        sql += " AND run_id = ?"
        params.append(run_id)
    return _one(conn.execute(sql, params).fetchone())


# ── Scoring ──

def log_score(conn, run_id, action, points, risk_level, detected) -> int:
    cur = conn.execute(
        "INSERT INTO score_events (run_id, action, points, risk_level, detected, timestamp) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (run_id, action, points, risk_level, 1 if detected else 0, _now()),
    )
    conn.commit()
    return cur.lastrowid


def get_score_context(conn, run_id) -> Dict[str, Any]:
    totals = conn.execute(
        "SELECT COALESCE(SUM(points), 0) AS total_score, "
        "COALESCE(SUM(detected), 0) AS detection_count "
        "FROM score_events WHERE run_id = ?", (run_id,)).fetchone()
    recent = _dicts(conn.execute(
        "SELECT * FROM score_events WHERE run_id = ? ORDER BY id DESC LIMIT 5",
        (run_id,)))
    for event in recent:
        event["detected"] = bool(event["detected"])
    return {
        "total_score": totals["total_score"],
        "detection_count": totals["detection_count"],
        "recent_events": recent,
    }


def get_run_summary(conn, run_id) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT "
        "(SELECT COUNT(*) FROM tasks WHERE run_id = :r) AS task_count, "
        "(SELECT COUNT(*) FROM tasks WHERE run_id = :r AND status = 'completed') "
        "  AS completed_task_count, "
        "(SELECT COUNT(*) FROM tasks WHERE run_id = :r AND status = 'failed') "
        "  AS failed_task_count, "
        "(SELECT COUNT(*) FROM findings WHERE run_id = :r) AS finding_count, "
        "(SELECT COALESCE(SUM(points), 0) FROM score_events WHERE run_id = :r) "
        "  AS total_score, "
        "(SELECT COALESCE(SUM(detected), 0) FROM score_events WHERE run_id = :r) "
        "  AS detection_count, "
        "(SELECT phase FROM runs WHERE id = :r) AS phase",
        {"r": run_id}).fetchone()
    return dict(row)


# ── Approvals ──

def create_approval(conn, run_id, action, classification_json, ev_json) -> int:
    cur = conn.execute(
        "INSERT INTO approvals (run_id, action, classification_json, ev_json, requested_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (run_id, action, classification_json, ev_json, _now()),
    )
    conn.commit()
    return cur.lastrowid


def decide_approval(conn, approval_id, decision, decided_by) -> None:
    conn.execute(
        "UPDATE approvals SET decision = ?, decided_by = ?, decided_at = ? WHERE id = ?",
        (decision, decided_by, _now(), approval_id),
    )
    conn.commit()


def get_pending_approvals(conn, run_id) -> List[Dict[str, Any]]:
    return _dicts(conn.execute(
        "SELECT * FROM approvals WHERE run_id = ? AND decision IS NULL ORDER BY id",
        (run_id,)))


# ── Memory ──

def save_memory(conn, scope_key, topic_key, content, sector) -> int:
    now = _now()
    cur = conn.execute(
        "INSERT INTO memories (scope_key, topic_key, content, sector, created_at, accessed_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (scope_key, topic_key, content, sector, now, now),
    )
    conn.commit()
    return cur.lastrowid


def search_memory(conn, scope_key, query, limit) -> List[Dict[str, Any]]:
    words = _search_words(query)
    if not words:
        return []
    if db.has_fts5(conn):
        # The FTS index only knows `content`; scope_key is filtered on the join.
        rows = conn.execute(
            "SELECT m.id FROM memories_fts JOIN memories m ON m.id = memories_fts.rowid "
            "WHERE memories_fts MATCH ? AND m.scope_key = ? "
            "ORDER BY m.salience DESC LIMIT ?",
            (_fts_match(words), scope_key, limit)).fetchall()
    else:
        clause, params = _like_clause(["content"], words)
        rows = conn.execute(
            "SELECT id FROM memories WHERE scope_key = ? AND " + clause +
            " ORDER BY salience DESC LIMIT ?",
            [scope_key] + params + [limit]).fetchall()
    ids = [r["id"] for r in rows]
    if not ids:
        return []

    marks = ",".join("?" * len(ids))
    conn.execute(
        "UPDATE memories SET salience = MIN(salience + ?, ?), accessed_at = ? "
        "WHERE id IN (%s)" % marks,
        [SALIENCE_BOOST, SALIENCE_CAP, _now()] + ids)
    conn.commit()
    return _dicts(conn.execute(
        "SELECT * FROM memories WHERE id IN (%s) ORDER BY salience DESC, id" % marks,
        ids))


def run_decay_sweep(conn) -> int:
    cutoff = _iso(datetime.now(timezone.utc) - timedelta(seconds=DECAY_AGE_SECONDS))
    conn.execute(
        "UPDATE memories SET salience = salience * ? WHERE created_at < ?",
        (DECAY_FACTOR, cutoff))
    cur = conn.execute("DELETE FROM memories WHERE salience < ?", (PRUNE_THRESHOLD,))
    conn.commit()
    return cur.rowcount


# ── Scripts ──

def save_script(conn, name, code, language, description, tags) -> int:
    now = _now()
    conn.execute(
        "INSERT INTO scripts (name, description, language, tags, code, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(name) DO UPDATE SET "
        "description = excluded.description, language = excluded.language, "
        "tags = excluded.tags, code = excluded.code, updated_at = excluded.updated_at",
        (name, description, language, tags, code, now, now))
    conn.commit()
    return conn.execute("SELECT id FROM scripts WHERE name = ?", (name,)).fetchone()["id"]


def search_scripts(conn, query, limit) -> List[Dict[str, Any]]:
    words = _search_words(query)
    if not words:
        return []
    if db.has_fts5(conn):
        return _dicts(conn.execute(
            "SELECT s.* FROM scripts_fts JOIN scripts s ON s.id = scripts_fts.rowid "
            "WHERE scripts_fts MATCH ? ORDER BY s.use_count DESC, s.name LIMIT ?",
            (_fts_match(words), limit)))
    clause, params = _like_clause(["name", "description", "tags"], words)
    return _dicts(conn.execute(
        "SELECT * FROM scripts WHERE " + clause + " ORDER BY use_count DESC, name LIMIT ?",
        params + [limit]))


def get_script_by_name(conn, name) -> Optional[Dict[str, Any]]:
    return _one(conn.execute("SELECT * FROM scripts WHERE name = ?", (name,)).fetchone())


# ── Schedules ──

_RESULT_MAX = 200


def _next_run(expression: str, after: Optional[datetime] = None) -> str:
    # Imported here, not at the top: the scheduler imports this module, and
    # cron arithmetic belongs with the scheduler. Moving it here would put a
    # dependency on croniter into the one module every other part of the
    # agent reads the store through.
    from software.agent import scheduler
    return scheduler.next_occurrence(expression, after)


def create_schedule(conn, prompt, config_json, schedule) -> int:
    """Store a recurring task; the id is the table's integer rowid.

    `schedule` is not checked here beyond what computing the first run
    demands: an expression croniter rejects raises, and nothing is stored.
    The service validates first so the operator gets a readable reason.
    """
    next_run = _next_run(schedule)
    cur = conn.execute(
        "INSERT INTO scheduled_tasks (prompt, config_json, schedule, next_run, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (prompt, config_json, schedule, next_run, _now()))
    conn.commit()
    return cur.lastrowid


def get_schedule(conn, sid) -> Optional[Dict[str, Any]]:
    return _one(conn.execute(
        "SELECT * FROM scheduled_tasks WHERE id = ?", (sid,)).fetchone())


def list_schedules(conn) -> List[Dict[str, Any]]:
    return _dicts(conn.execute("SELECT * FROM scheduled_tasks ORDER BY id"))


def delete_schedule(conn, sid) -> bool:
    cur = conn.execute("DELETE FROM scheduled_tasks WHERE id = ?", (sid,))
    conn.commit()
    return cur.rowcount > 0


def pause_schedule(conn, sid) -> bool:
    cur = conn.execute(
        "UPDATE scheduled_tasks SET status = 'paused' "
        "WHERE id = ? AND status = 'active'", (sid,))
    conn.commit()
    return cur.rowcount > 0


def resume_schedule(conn, sid) -> bool:
    """Reactivate, with the next run counted from now.

    Not from where it was left: a schedule paused for a week would otherwise
    come back due, and run at once, at a moment nobody chose.
    """
    row = get_schedule(conn, sid)
    if row is None or row["status"] != "paused":
        return False
    conn.execute(
        "UPDATE scheduled_tasks SET status = 'active', next_run = ? WHERE id = ?",
        (_next_run(row["schedule"]), sid))
    conn.commit()
    return True


def get_due_schedules(conn) -> List[Dict[str, Any]]:
    return _dicts(conn.execute(
        "SELECT * FROM scheduled_tasks WHERE status = 'active' AND next_run <= ? "
        "ORDER BY next_run, id", (_now(),)))


def advance_schedule(conn, sid, last_result, *, ran=True) -> None:
    """Move next_run on, and record what happened.

    To the first slot after both now and the old next_run: after the old one
    so it always moves, after now so a slot that was missed is gone and not
    queued behind the one that was caught. `ran=False` is for a slot that was
    passed over; last_run then keeps naming the last time something started.
    """
    row = get_schedule(conn, sid)
    if row is None:
        return
    after = max(datetime.now(timezone.utc),
                datetime.fromisoformat(row["next_run"]))
    conn.execute(
        "UPDATE scheduled_tasks SET next_run = ?, last_result = ?, last_run = ? "
        "WHERE id = ?",
        (_next_run(row["schedule"], after), last_result[:_RESULT_MAX],
         _now() if ran else row["last_run"], sid))
    conn.commit()


def set_schedule_running(conn, sid, run_id) -> None:
    conn.execute("UPDATE scheduled_tasks SET running_run_id = ? WHERE id = ?",
                 (run_id, sid))
    conn.commit()


def finish_schedule(conn, sid, run_id, last_result) -> bool:
    """Clear the running mark and record how the run ended.

    Only if the row still names `run_id`: two callers settling the same run,
    or a row started again in between, must not both write.
    """
    cur = conn.execute(
        "UPDATE scheduled_tasks SET running_run_id = NULL, last_result = ? "
        "WHERE id = ? AND running_run_id = ?",
        (last_result[:_RESULT_MAX], sid, run_id))
    conn.commit()
    return cur.rowcount > 0


# ── CVE cache ──

def cache_cves(conn, cache_key, source, entries) -> int:
    """Replace whatever is cached under cache_key with `entries`.

    Replaced rather than appended to: a refetch after the TTL would otherwise
    leave the stale rows beside the fresh ones, and the lookup could not tell
    which to believe. One timestamp for the batch, because they were fetched
    together.
    """
    now = _now()
    try:
        conn.execute("DELETE FROM cve_cache WHERE cache_key = ?", (cache_key,))
        for entry in entries:
            conn.execute(
                "INSERT INTO cve_cache (cache_key, cve_id, description, cvss_score, "
                "cvss_vector, severity, references_json, published, source, fetched_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cache_key, entry["cve_id"], entry.get("description") or "",
                 entry.get("cvss_score"), entry.get("cvss_vector"),
                 entry.get("severity"),
                 json.dumps(entry.get("references") or []),
                 entry.get("published"), source, now))
    except Exception:
        # Half a batch under one key would read as the complete answer.
        conn.rollback()
        raise
    conn.commit()
    return len(entries)


def get_cached_cves(conn, cache_key, max_age_days) -> List[Dict[str, Any]]:
    cutoff = _iso(datetime.now(timezone.utc) - timedelta(days=max_age_days))
    return _dicts(conn.execute(
        "SELECT * FROM cve_cache WHERE cache_key = ? AND fetched_at >= ? "
        "ORDER BY cvss_score IS NULL, cvss_score DESC, cve_id",
        (cache_key, cutoff)))


# ── LLM accounting ──

def log_llm_interaction(conn, **fields) -> int:
    unknown = set(fields) - set(_LLM_FIELDS)
    if unknown:
        raise TypeError("unknown llm_interactions fields: %s" % ", ".join(sorted(unknown)))
    if "total_tokens" not in fields:
        fields["total_tokens"] = fields.get("input_tokens", 0) + fields.get("output_tokens", 0)
    fields["created_at"] = _now()
    columns = ", ".join(fields)
    marks = ", ".join("?" * len(fields))
    cur = conn.execute(
        "INSERT INTO llm_interactions (%s) VALUES (%s)" % (columns, marks),
        list(fields.values()))
    conn.commit()
    return cur.lastrowid


def get_run_token_summary(conn, run_id) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT COALESCE(SUM(input_tokens), 0) AS input_tokens, "
        "COALESCE(SUM(output_tokens), 0) AS output_tokens, "
        "COALESCE(SUM(total_tokens), 0) AS total_tokens, "
        "COUNT(*) AS call_count "
        "FROM llm_interactions WHERE run_id = ?", (run_id,)).fetchone()
    return dict(row)
