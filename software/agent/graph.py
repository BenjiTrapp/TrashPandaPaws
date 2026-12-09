#!/usr/bin/env python3
"""The campaign as a layout: typed cards, typed edges, and nothing invented.

`views.py` decides where a thing belongs and on what evidence. This module
decides where it is **drawn**, and it is deliberately a second file rather
than a function in the first: a layout is geometry, and the attribution
rules should not have to be read around it.

Two rules are not obvious from the code and are therefore here:

  * **`wrote` runs from the run, never from a task.** Which task wrote a
    finding is not recorded -- `findings` carries `run_id`, `host` and
    `source`, and no task id. A finding with source "executor" came from
    *some* dispatched task, and an edge drawn to a guess would be read as
    a record. So the edge starts at the run and carries
    `views.GAPS["finding-task"]`; a finding the planning loop wrote needs
    no caveat, because `remember_finding` is an orchestrator tool and the
    edge is then exact.

  * **A node's payload is short.** The heavy text -- a finding's
    evidence, a task's whole result, a model call's prompt -- is not in
    it. The previous round measured what the alternative costs: 500
    findings each carrying the stored 4,000 characters is two megabytes
    on a view that refreshes every few seconds, which is why
    `views.FINDINGS_CAP` exists and why a call's text has its own route.
    A canvas polls the same way and would have made the same mistake
    twice, so a node carries ids and counts and the interface fetches the
    text when the node is opened.

Two more things the design turns on:

  * **The cap is a node.** A canvas that silently stopped at the cap
    would be the quietest possible version of the absence this whole
    discipline is written against, so a kind over its cap gets a card
    naming the kind, how many are drawn and how many are in the store.

  * **A goal's citation count equals the edges beneath it.** Every
    citation produces exactly one `cites` edge: from the cited row's own
    node when this canvas draws it, and from an `elsewhere` stub when it
    does not -- another campaign's row, a row beyond the cap, or a row
    that is no longer there. A count of three with one edge drawn is the
    quiet disagreement this design exists against.

  * **`served` is not `cites`, and the drawing says so.** A citation is
    the operator's, written after the fact: *this row is why I say so*. A
    `served` edge rests on `tasks.goal_id`, which the orchestrator wrote
    the moment it dispatched: *this is what I was working on*. Both arrive
    at a goal and they are not the same claim, so they take different
    families, different labels, different colours and
    `views.GOAL_LINK_NOTE` on both cards they touch.

    A `served` edge gets no `elsewhere` stub where a citation would. The
    count beside a goal may not disagree with the edges under it, so a
    citation whose row is not drawn is named by a stub; a task past the
    `task` cap already has an `omitted` card naming the absence, and a
    second stub keyed on the same rows would report it twice. The goal's
    own line carries both numbers instead -- how many tasks named it, and
    how many of those are drawn here.

The scope is read from `runs.config_json` here rather than lifted into
`views._run_facts`, which is the trade `tools/campaign_graph.py` already
noted for the same value.
"""

import hashlib
import json
import math
from typing import Any, Dict, List, Optional

from software.agent import views
from software.agent.store import queries

# Every kind of card this module draws. A set equality in
# `test_agent_graph` holds this against what a full campaign actually
# produces, so a kind named here and drawn by nothing fails the suite.
NODE_KINDS = (
    "run", "authorisation", "phase", "task", "calls", "knock", "decision",
    "counterfactual", "finding", "detection", "orphan-calls", "odd-finding",
    "goal", "elsewhere", "omitted")

# What the legend lists and what the filter switches. `basis` is the
# column the family rests on; an individual edge may name a narrower one.
FAMILIES = (
    {"id": "phase", "label": "Phase", "basis": "tasks.phase"},
    {"id": "dispatch", "label": "Dispatch", "basis": "tasks.phase"},
    {"id": "calls", "label": "Calls",
     "basis": "llm_interactions.caller_context"},
    {"id": "gate", "label": "Gate",
     "basis": "approvals.classification_json.phase"},
    {"id": "decision", "label": "Decision", "basis": "approvals.decision"},
    {"id": "not-taken", "label": "Not taken",
     "basis": "nothing \u2014 the branch not taken is not a row"},
    {"id": "wrote", "label": "Wrote", "basis": "findings.source"},
    {"id": "cites", "label": "Cites", "basis": "goal_citations"},
    # The orchestrator's own record of what a task was for, which is the
    # other direction and the other party from a citation. Its own family
    # so the legend can switch one without the other, and so a reader
    # cannot take one for the other.
    {"id": "served", "label": "Served", "basis": views.GOAL_LINK_BASIS},
    {"id": "unplaced", "label": "Unplaced", "basis": "score_events.run_id"},
)

# The basis a `not-taken` edge carries, spelled once so the edge and the
# legend cannot drift apart.
NOT_A_ROW = FAMILIES[5]["basis"]

# Left to right. The run and what it was authorised to do start the
# drawing; the goals the operator set close it, because a goal is read
# after the campaign rather than through it.
#
# `counterfactual` shares the decision's rank: the branch that was taken
# and the one that was not are the same kind of thing to a reader, and a
# fork whose arms sat at different depths would read as a sequence.
# `detection`, `odd-finding`, `omitted` and `elsewhere` share rank 4
# because each hangs off the run or beside the goals and has no narrower
# place the store can put it.
RANKS = {
    "run": 0, "authorisation": 0,
    "phase": 1,
    "task": 2,
    "calls": 3, "knock": 3, "orphan-calls": 3,
    "decision": 4, "counterfactual": 4, "finding": 4, "detection": 4,
    "odd-finding": 4, "omitted": 4, "elsewhere": 4,
    "goal": 5,
}

# How many cards of each kind are drawn. Only the kinds the *agent* writes
# in quantity: a campaign can record thousands of findings, and a canvas
# that drew all of them would be unreadable long before it was slow.
#
# `decision` and `counterfactual` are not here -- each is drawn for a
# knock that is drawn, so the knock's cap bounds them. Citations are not
# capped either, and that is the design rather than an omission: the
# operator writes them one at a time, and a capped citation list would put
# a goal's stated count out of step with the edges beneath it, which is
# the one thing this layout may not do.
CAPS = {
    "phase": 10,
    "task": 20,
    "calls": 12,
    "knock": 10,
    "finding": 20,
    "detection": 12,
    "orphan-calls": 6,
    "odd-finding": 6,
    "goal": 20,
    # The store-wide layout's own kind. An engagement accumulates runs,
    # and `store()` shipped without a cap: sixty campaigns and two
    # hundred goals answered 331,562 characters -- 2.5 times the ceiling
    # this round states for one campaign -- with nothing saying anything
    # had been left out.
    "run": 20,
}

# What each kind's card counts, as SQL a reader can run. Used by the
# omitted card's own total, so the number it prints and the expression it
# names beside it are the same question asked once.
_COUNT_SQL = {
    "phase": ("SELECT COUNT(*) FROM "
              "(SELECT DISTINCT phase FROM tasks WHERE run_id = ?)", 1),
    "task": ("SELECT COUNT(*) FROM tasks WHERE run_id = ?", 1),
    "knock": ("SELECT COUNT(*) FROM approvals WHERE run_id = ?", 1),
    "finding": ("SELECT COUNT(*) FROM findings WHERE run_id = ? "
                "AND source IN ('orchestrator', 'executor')", 1),
    "odd-finding": ("SELECT COUNT(*) FROM findings WHERE run_id = ? "
                    "AND source NOT IN ('orchestrator', 'executor')", 1),
    "detection": ("SELECT COUNT(*) FROM score_events WHERE run_id = ? "
                  "AND detected = 1", 1),
    "calls": ("SELECT COUNT(*) FROM (SELECT DISTINCT caller_context "
              "FROM llm_interactions WHERE run_id = ? "
              "AND (caller_context = 'orchestrator' OR caller_context IN "
              "(SELECT 'executor:' || name FROM tasks WHERE run_id = ?)))",
              2),
    "orphan-calls": ("SELECT COUNT(*) FROM (SELECT DISTINCT caller_context "
                     "FROM llm_interactions WHERE run_id = ? "
                     "AND caller_context <> 'orchestrator' "
                     "AND caller_context NOT IN "
                     "(SELECT 'executor:' || name FROM tasks WHERE run_id = ?)"
                     ")", 2),
    "goal": ("SELECT COUNT(*) FROM goals WHERE run_id = ? OR run_id IS NULL",
             1),
}

_STORE_COUNT_SQL = {
    "run": "SELECT COUNT(*) FROM runs",
    "goal": "SELECT COUNT(*) FROM goals",
}


def count_of_kind(conn, run_id, kind) -> int:
    """How many rows of one kind the store holds, asked of the store.

    The omitted card's "in the store" comes from here and from nowhere
    else. It used to be counted from whatever the layout had collected,
    and that is how the card for `task` came to report the tasks of the
    *drawn* phases: 25 against a real 39, with `count(tasks.id)` named
    beside the number so a reader could check it. A cap card that
    under-reports is the silent truncation the cap card exists against.
    """
    if run_id is None:
        return conn.execute(_STORE_COUNT_SQL[kind]).fetchone()[0]
    sql, marks = _COUNT_SQL[kind]
    return conn.execute(sql, [run_id] * marks).fetchone()[0]

# What the omitted card counts, as the expression that produces exactly
# the number it prints -- not the family it belongs to. The two `calls`
# kinds share a column and differ by which half of it they take, and
# `finding` and `odd-finding` share a table and differ by `source`, so a
# basis naming only the table would name a bigger number than the card.
_COUNT_BASIS = {
    "phase": "count(DISTINCT tasks.phase)",
    "task": "count(tasks.id)",
    "calls": "count(DISTINCT llm_interactions.caller_context) the loop or a "
             "task carries",
    "knock": "count(approvals.id)",
    "finding": "count(findings.id) whose source is one of the two tools",
    "detection": "count(score_events.id) where detected = 1",
    "orphan-calls": "count(DISTINCT llm_interactions.caller_context) no task "
                    "carries",
    "odd-finding": "count(findings.id) whose source is neither tool's",
    "goal": "count(goals.id)",
    "run": "count(runs.id)",
}

_PLURALS = {
    "phase": "phases", "task": "tasks", "calls": "call groups",
    "knock": "knocks", "finding": "findings", "detection": "detections",
    "orphan-calls": "unmatched callers",
    "odd-finding": "odd-source findings", "goal": "goals",
    "run": "campaigns",
}

# Which card a citation of each kind would point at, so a stub can say
# whether that card is missing because a cap bit or because this canvas
# draws no card for that row at all.
_CITED_KIND = {"finding": "finding", "task": "task", "approval": "knock",
               "score_event": "detection"}

# The kinds whose detail panel is filled from a route that already serves
# the row: `/campaign/<id>/findings` for a finding and
# `/campaign/<id>/llm` for a caller's calls. The poll carries their
# identity -- the table, the id, the gap -- and not a copy of the row,
# because these are exactly the kinds a cap multiplies. Measured on a run
# at every cap: a facts table on all of them is 131 KB of layout, and the
# answer is re-sent every four seconds whether or not its hash moved.
#
# Three kinds were in this tuple and had no route to be filled from: a
# `detection` carries a `score_event_id` nothing reads, an `elsewhere`
# stub carries a citation id, and a `phase` matched the path reader and
# then printed "the path answer carries no row for this card". Their
# facts ride along instead, which they can afford: a phase card has two
# numbers on it and the other two are bounded by small caps.
_FETCHED_KINDS = ("task", "calls", "orphan-calls", "finding",
                  "odd-finding")

# No string in a node exceeds this. The ceiling is what makes "a node's
# payload is short" checkable rather than an intention. It bounds the
# *payload*; what bounds the drawing is the card's own width, below.
NODE_TEXT_LIMIT = 160

# A card's text is drawn in SVG, which neither wraps nor clips, so the
# clip has to come from the card's own width. A monospace advance is
# about 0.6 of the font size; the sheet draws a title at 9.5px, a line at
# 8.5px and the badge at 7px, and a test reads those three numbers out of
# the stylesheet and holds every emitted string against them.
#
# This replaces a pair of character ceilings that were two to three times
# a card's pixel budget. Seven of 42 strings in this module's own fixture
# ran out of their card, and figure 42 showed a finding's line crossing
# the gutter into the goals' own column -- found by reading the figure,
# which is not the same act as reading a diff.
# The title and the lines are monospace, where the declared stack's
# advance is exactly 0.6 em. The badge is not: it is uppercase sans with
# 0.06 em of letter-spacing, which runs about 0.75 em a character -- read
# off figure 42, where 0.6 put "AUTHORISATION" on top of the title it
# sits beside.
ADVANCE = 0.6
BADGE_ADVANCE = 0.75
TITLE_PX = 9.5
LINE_PX = 8.5
BADGE_PX = 7.0
CARD_PAD = 12          # 7 on the left, 5 on the right
BADGE_GAP = 9          # between the title and the badge

# How wide a card may grow to fit what it says. Past this the text is
# clipped instead, because a 900-pixel card is not a card.
CARD_MAX_W = 260

# Geometry. The exact numbers are the builder's; what is fixed is that
# ranks run left to right in `RANKS` order, that nodes stack in row order
# within a rank, and that the world is the bounding box plus a margin.
_MARGIN = 20
_GUTTER = 48
_HEAD = 20
_LINE_H = 13
_PAD = 9
_ROW_GAP = 14

_CARD_W = {
    "run": 170, "authorisation": 170, "phase": 86, "task": 160,
    "calls": 180, "knock": 190, "orphan-calls": 180, "decision": 130,
    "counterfactual": 150, "finding": 180, "detection": 150,
    "odd-finding": 170, "omitted": 165, "goal": 175, "elsewhere": 150,
}

# A dashed edge is one that is not a plain record of a column: `wrote` is
# half a guess, `not-taken` is not a row at all, and `unplaced` is a thing
# sitting on the run because nothing narrower was written down.
_FAMILY_STYLE = {"wrote": "dashed", "not-taken": "dashed",
                 "unplaced": "dotted"}

# The order gaps are reported in, so two reads of one campaign list them
# the same way.
_GAP_ORDER = ("finding-task", "finding-phase", "task-beacon",
              "detection-task", "caller-name", "knock-phase",
              "citation-row")


def _clip(value, limit) -> str:
    text = " ".join(str("" if value is None else value).split())
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def _title_room(badge) -> int:
    """How many characters of title the widest card can draw beside a badge."""
    room = (CARD_MAX_W - CARD_PAD - BADGE_GAP
            - len(str(badge)) * BADGE_PX * BADGE_ADVANCE)
    return max(6, int(room / (TITLE_PX * ADVANCE)))


def _line_room() -> int:
    return max(6, int((CARD_MAX_W - CARD_PAD) / (LINE_PX * ADVANCE)))


def _needed_width(title, lines, badge) -> float:
    title_px = (len(title) * TITLE_PX * ADVANCE
                + len(str(badge)) * BADGE_PX * BADGE_ADVANCE
                + CARD_PAD + BADGE_GAP)
    longest = max([len(line) for line in lines] or [0])
    return max(title_px, longest * LINE_PX * ADVANCE + CARD_PAD)


def _tokens(count) -> str:
    value = int(count or 0)
    if value >= 10000:
        return "%dk" % round(value / 1000.0)
    if value >= 1000:
        return "%.1fk" % (value / 1000.0)
    return str(value)


def content_hash(nodes, edges) -> str:
    """A digest over the nodes and the edges, and over nothing else.

    The poll compares it and redraws only when it moved: a campaign
    between dispatches is most polls, and a redraw that changed nothing
    would still have thrown away the operator's selection.
    """
    body = json.dumps([nodes, edges], sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(body).hexdigest()[:16]


class _Canvas(object):
    """Nodes, edges and the gaps they hit, before anything is placed."""

    def __init__(self):
        self.nodes = []  # type: List[Dict[str, Any]]
        self.edges = []  # type: List[Dict[str, Any]]
        self.drawn = set()
        # Which kinds' caps actually bit, so a stub can tell "beyond the
        # cap" from "this canvas draws no card for that row".
        self.capped = set()
        self._gaps = set()

    def node(self, node_id, kind, title, lines, badge, detail,
             accent="none", gap=None):
        if gap:
            self._gaps.add(gap)
        self.drawn.add(node_id)
        detail = dict(detail)
        detail.setdefault("is_row", True)
        detail["kind"] = kind
        detail["gap"] = gap
        if kind in _FETCHED_KINDS:
            # One rule rather than five call sites remembering it: a node
            # whose row an existing route serves carries its identity, not
            # a copy of the row.
            detail.pop("facts", None)
        detail["fetched"] = kind in _FETCHED_KINDS
        shown = _clip(title, _title_room(badge))
        drawn_lines = [_clip(line, _line_room()) for line in lines if line]
        self.nodes.append({
            "id": node_id, "kind": kind, "rank": RANKS[kind],
            "title": shown,
            "lines": drawn_lines,
            "badge": badge, "accent": accent, "gap": gap,
            # The card is as wide as what it says, within the kind's own
            # minimum and `CARD_MAX_W`: SVG text neither wraps nor clips,
            # so a card narrower than its title draws that title over its
            # neighbour.
            "w": int(math.ceil(max(_CARD_W[kind],
                                   _needed_width(shown, drawn_lines, badge)))),
            "detail": detail,
        })
        return node_id

    def edge(self, src, dst, family, basis, label=None, gap=None):
        if gap:
            self._gaps.add(gap)
        self.edges.append({
            "from": src, "to": dst, "family": family,
            "label": label or basis, "basis": basis,
            "style": _FAMILY_STYLE.get(family, "solid"), "gap": gap,
        })

    def gaps(self):
        return views._gaps(*[name for name in _GAP_ORDER
                             if name in self._gaps])

    def finish(self, scope, run_id) -> Dict[str, Any]:
        """Place every node, then answer the shape the endpoint serves."""
        by_rank = {}  # type: Dict[int, List[Dict[str, Any]]]
        for node in self.nodes:
            node["h"] = _HEAD + _LINE_H * len(node["lines"]) + _PAD
            by_rank.setdefault(node["rank"], []).append(node)
        x = _MARGIN
        right, bottom = _MARGIN, _MARGIN
        for rank in sorted(by_rank):
            column = by_rank[rank]
            y = _MARGIN
            for node in column:
                node["x"] = x
                node["y"] = y
                y += node["h"] + _ROW_GAP
            widest = max(node["w"] for node in column)
            right = x + widest
            bottom = max(bottom, y - _ROW_GAP)
            x += widest + _GUTTER
        for node in self.nodes:
            node.pop("rank")
        return {
            "scope": scope, "run_id": run_id,
            "world": {"width": right + _MARGIN, "height": bottom + _MARGIN},
            "nodes": self.nodes, "edges": self.edges,
            "families": [dict(family) for family in FAMILIES],
            # The one sentence that keeps the `served` family from being
            # read as a citation, carried once at the top rather than on
            # every card it touches -- the same trade `gaps` makes, and
            # the reason NODE_TEXT_LIMIT can stay at 160.
            "served_basis": views.GOAL_LINK_BASIS,
            "served_note": views.GOAL_LINK_NOTE,
            "gaps": self.gaps(),
            "hash": content_hash(self.nodes, self.edges),
        }


def _capped(rows, kind):
    """The rows that are drawn, and how many there are in all."""
    cap = CAPS.get(kind)
    if cap is None or len(rows) <= cap:
        return rows, len(rows)
    return rows[:cap], len(rows)


def _omitted(canvas, kind, run_node, drawn, total):
    if total <= drawn:
        return
    canvas.capped.add(kind)
    plural = _PLURALS.get(kind, kind + "s")
    canvas.node(
        "omitted-%s" % kind, "omitted",
        "%d %s are not drawn" % (total - drawn, plural),
        ["%d in the store \u00b7 %d drawn" % (total, drawn),
         "the cap for this kind is %d" % CAPS[kind]],
        "omitted",
        {"is_row": False, "omitted_kind": kind, "drawn": drawn,
         "stored": total,
         "note": "A canvas that stopped at the cap without saying so "
                 "would be the quietest possible absence."},
        accent="warn")
    canvas.edge(run_node, "omitted-%s" % kind, "unplaced",
                _COUNT_BASIS[kind], label="the cap")


def _scope_allow(conn, run_id) -> List[str]:
    """The authorised scope, out of the stored configuration.

    Read here rather than lifted into `views._run_facts`, which is the
    trade `tools/campaign_graph.py` already noted for this same value: one
    drawing wants it and the read model does not.
    """
    row = conn.execute("SELECT config_json FROM runs WHERE id = ?",
                       (run_id,)).fetchone()
    if row is None:
        return []
    try:
        campaign = (json.loads(row[0]) or {}).get("campaign") or {}
    except (TypeError, ValueError):
        return []
    allow = campaign.get("scope_allow")
    return list(allow) if isinstance(allow, list) else []


# ── The cards ──


def _run_node(canvas, facts) -> str:
    node_id = "run-%d" % facts["run_id"]
    beacons = facts["beacons"]
    canvas.node(
        node_id, "run",
        "run %d \u00b7 %s" % (facts["run_id"], facts["status"]),
        ["%s \u00b7 phase %s" % (facts["mode"], facts["phase"]),
         "%d beacon(s) \u00b7 started by %s"
         % (len(beacons), facts["trigger_type"])],
        "run",
        {"table": "runs", "run_id": facts["run_id"],
         "facts": [["status", facts["status"]], ["mode", facts["mode"]],
                   ["phase", facts["phase"]],
                   ["trigger", facts["trigger_type"]],
                   ["started", facts["started_at"]],
                   ["finished", facts["completed_at"] or "\u2014"],
                   ["beacons", _clip(", ".join(beacons) or "none recorded",
                                     NODE_TEXT_LIMIT)]]},
        accent=_run_accent(facts["status"]))
    return node_id


def _run_accent(status) -> str:
    if status in ("completed",):
        return "ok"
    if status in ("failed", "aborted"):
        return "bad"
    return "warn"


def _authorisation_node(canvas, facts, scope) -> str:
    node_id = "auth-%d" % facts["run_id"]
    phases = ", ".join(str(p) for p in facts["phases"]) or "none recorded"
    canvas.node(
        node_id, "authorisation", "What it was allowed to do",
        ["phases %s" % phases,
         "scope %s" % (", ".join(scope) or "none recorded"),
         "%s tokens \u00b7 %s" % (_tokens(facts["token_limit"]) if
                                  facts["token_limit"] else "no budget",
                                  facts["risk_profile"] or "no profile")],
        "authorisation",
        {"table": "runs.config_json", "run_id": facts["run_id"],
         "facts": [["phases", phases],
                   ["scope", _clip(", ".join(scope) or "none recorded",
                                   NODE_TEXT_LIMIT)],
                   ["risk profile", facts["risk_profile"] or "\u2014"],
                   ["opsec profile", facts["opsec_profile"] or "\u2014"],
                   ["token limit", facts["token_limit"] or "\u2014"]],
         "note": "This is the authorisation, not the objective: the store "
                 "holds no intent for a campaign."})
    return node_id


def _task_accent(status) -> str:
    if status == "completed":
        return "ok"
    if status == "failed":
        return "bad"
    return "warn"


def _finding_accent(basis) -> str:
    if not basis:
        return "none"
    return "ok" if str(basis).startswith("executed") else "warn"


_GOAL_ACCENT = {"met": "ok", "missed": "bad", "abandoned": "none",
                "open": "warn"}


# ── One run ──


def campaign(conn, run_id) -> Optional[Dict[str, Any]]:
    """One campaign as a layout, or None when there is no such run.

    None rather than an empty world, so the caller answers 404 instead of
    a drawing that would read as a campaign which did nothing.
    """
    path = views.path(conn, run_id)
    if path is None:
        return None
    spend = views.llm(conn, run_id)
    wanted = views.goals(conn, run_id=run_id, include_engagement=True)

    canvas = _Canvas()
    facts = path["run"]
    run_node = _run_node(canvas, facts)
    _authorisation_node(canvas, facts, _scope_allow(conn, run_id))

    task_nodes = _draw_phases_and_tasks(canvas, path, run_node, conn,
                                        run_id)
    _draw_calls(canvas, spend, run_node, task_nodes, conn, run_id)
    _draw_knocks(canvas, path, run_node, conn, run_id)
    _draw_findings(canvas, path, run_node, conn, run_id)
    _draw_run_leaves(canvas, path, run_node, conn, run_id)
    _draw_goals(canvas, wanted, run_node, run_id, conn,
                task_nodes=task_nodes)
    return canvas.finish("run", run_id)


def _draw_phases_and_tasks(canvas, path, run_node, conn, run_id) -> Dict[int, str]:
    """run → phase → task, which `tasks.phase` carries end to end."""
    phases, _ = _capped(path["phases"], "phase")
    drawn_tasks, _ = _capped(
        [task for bucket in phases for task in bucket["tasks"]], "task")
    keep = {task["id"] for task in drawn_tasks}

    nodes = {}  # type: Dict[int, str]
    for bucket in phases:
        phase = bucket["phase"]
        phase_id = "phase-%s" % phase
        mine = [t for t in bucket["tasks"] if t["id"] in keep]
        canvas.node(
            phase_id, "phase",
            "phase %s" % ("not recorded" if phase is None else phase),
            ["%d task(s)" % len(bucket["tasks"]),
             "%d knock(s)" % len(bucket["knocks"])
             if bucket["knocks"] else None],
            "phase",
            {"table": "tasks.phase", "phase": phase,
             "facts": [["tasks", len(bucket["tasks"])],
                       ["knocks", len(bucket["knocks"])]]})
        canvas.edge(run_node, phase_id, "phase", bucket["basis"])
        for task in mine:
            nodes[task["id"]] = _task_node(canvas, task)
            canvas.edge(phase_id, nodes[task["id"]], "dispatch",
                        "tasks.phase")
    # Both totals asked of the store, not of what was collected above: the
    # tasks were collected from the *capped* phases, so a run with more
    # phases than the phase cap reported every task of every undrawn
    # phase as drawn.
    _omitted(canvas, "phase", run_node, len(phases),
             count_of_kind(conn, run_id, "phase"))
    _omitted(canvas, "task", run_node, len(drawn_tasks),
             count_of_kind(conn, run_id, "task"))
    return nodes


def _task_node(canvas, task) -> str:
    node_id = "task-%d" % task["id"]
    goal = task["goal"]
    canvas.node(
        node_id, "task", task["name"],
        ["%s \u00b7 %s" % (task["lane"], task["status"]),
         "%d model call(s) \u00b7 %s tokens"
         % (task["llm"]["calls"], _tokens(task["llm"]["total_tokens"])),
         "result: %d characters" % task["result"]["chars"]
         if task["result"]["chars"] else None,
         # Which goal the orchestrator said this was for. On the card
         # rather than only in its facts: `task` is a fetched kind, so
         # the facts never leave the service with the node, and a line is
         # what a reader of the drawing actually sees.
         _task_goal_line(goal)],
        "task",
        {"table": "tasks", "task_id": task["id"], "phase": task["phase"],
         # The id and the size, not the text: a task's result is the
         # executor loop's whole closing answer and has its own route.
         "result_chars": task["result"]["chars"],
         # Named `served_goal_*` and not `goal_id`: a detail panel picks
         # a card's citable reference out of the id fields it carries,
         # and a goal card answers its own state from `goal_id`. A task
         # that borrowed that name would be two cards at once.
         "served_goal_id": goal["goal_id"] if goal else None,
         "served_goal": _short_goal(goal),
         "facts": [["lane", task["lane"]], ["status", task["status"]],
                   ["phase", task["phase"]],
                   ["beacon", task["beacon"] or "not recorded"],
                   ["model calls", task["llm"]["calls"]],
                   ["tokens", task["llm"]["total_tokens"]]]},
        accent=_task_accent(task["status"]), gap=task["beacon_gap"])
    return node_id


def _short_goal(goal) -> Optional[Dict[str, Any]]:
    """A task card's copy of the goal it names, within the node's ceiling.

    The operator's sentence runs to `queries.GOAL_TEXT_LIMIT`, which is
    three times what a node's payload may carry. Clipped here, because
    the goal's own card carries the sentence in full and this is a
    reference to it.
    """
    if goal is None:
        return None
    out = dict(goal)
    out["text"] = _clip(goal["text"], NODE_TEXT_LIMIT) if goal["text"] else None
    return out


def _task_goal_line(goal) -> Optional[str]:
    """The task card's one line about the goal it was dispatched for.

    None when it named none, which is the ordinary case and needs no
    line: a card reading "no goal" on every task of every campaign that
    has no goals set would teach a reader that the field means nothing.
    """
    if goal is None:
        return None
    if not goal["present"]:
        return "for goal %d \u2014 no longer in the store" % goal["goal_id"]
    return "dispatched for goal %d: %s" % (goal["goal_id"], goal["text"])


def _draw_calls(canvas, spend, run_node, task_nodes, conn,
                run_id) -> None:
    """A caller_context is a card; whose it is, is what the kind says.

    The planning loop's calls hang off the run. A task's hang off that
    task -- off *every* task of that name when two share one, because
    `caller_context` is keyed on the name and the store cannot split
    them. A caller no task carries gets its own kind rather than being
    dropped.
    """
    callers = (spend or {}).get("callers") or []
    owned = [c for c in callers
             if c["kind"] == views.ORCHESTRATOR_CALLER or c["task_ids"]]
    orphans = [c for c in callers
               if c["kind"] != views.ORCHESTRATOR_CALLER
               and not c["task_ids"]]
    drawn, _ = _capped(owned, "calls")
    for index, caller in enumerate(drawn):
        node_id = "calls-%d" % index
        shared = len(caller["task_ids"]) > 1
        _calls_card(canvas, node_id, "calls", caller, [],
                    gap="caller-name" if shared else None)
        if caller["kind"] == views.ORCHESTRATOR_CALLER:
            canvas.edge(run_node, node_id, "calls",
                        "llm_interactions.caller_context = 'orchestrator'")
        for task_id in caller["task_ids"]:
            if task_id in task_nodes:
                canvas.edge(task_nodes[task_id], node_id, "calls",
                            "llm_interactions.caller_context",
                            gap="caller-name" if shared else None)
    _omitted(canvas, "calls", run_node, len(drawn),
             count_of_kind(conn, run_id, "calls"))

    drawn_orphans, _ = _capped(orphans, "orphan-calls")
    for index, caller in enumerate(drawn_orphans):
        node_id = "orphan-calls-%d" % index
        _calls_card(canvas, node_id, "orphan-calls", caller,
                    ["no task of this run carries this name"])
        canvas.edge(run_node, node_id, "unplaced",
                    "llm_interactions.caller_context")
    _omitted(canvas, "orphan-calls", run_node, len(drawn_orphans),
             count_of_kind(conn, run_id, "orphan-calls"))


def _calls_card(canvas, node_id, kind, caller, extra, gap=None):
    rollup = caller["llm"]
    links = ", ".join("%s/%s" % (link["provider"], link["model"])
                      for link in rollup["links"])
    canvas.node(
        node_id, kind,
        # A row written before the column was always set carries "". A
        # card with a badge, a line and no name at all is not a reading
        # of that row.
        caller["caller_context"] or "no caller recorded",
        ["%d call(s) \u00b7 %s tokens"
         % (rollup["calls"], _tokens(rollup["total_tokens"])),
         links or None,
         "%d error(s)" % rollup["errors"] if rollup["errors"] else None]
        + list(extra),
        "calls" if kind == "calls" else "unmatched",
        {"table": "llm_interactions",
         # The caller, not the call ids: the interface asks
         # /campaign/<id>/llm for the rows and one call's text has its
         # own route.
         "caller_context": caller["caller_context"],
         "task_ids": list(caller["task_ids"]),
         "facts": [["calls", rollup["calls"]],
                   ["tokens", rollup["total_tokens"]],
                   ["errors", rollup["errors"]],
                   ["answered by", _clip(links or "\u2014",
                                         NODE_TEXT_LIMIT)]],
         "note": caller.get("note")},
        accent="bad" if rollup["errors"] else "none", gap=gap)


def _draw_knocks(canvas, path, run_node, conn, run_id) -> None:
    """A knock, the branch taken and the branch that was not."""
    placed = []  # type: List[Dict[str, Any]]
    for bucket in path["phases"]:
        for knock in bucket["knocks"]:
            placed.append((bucket["phase"], knock))
    for knock in path["unplaced"]["knocks"]:
        placed.append((None, knock))
    drawn, _ = _capped(placed, "knock")
    for phase, knock in drawn:
        node_id = "knock-%d" % knock["id"]
        ev = knock["ev"]
        canvas.node(
            node_id, "knock", knock["action"],
            ["tier %s \u00b7 %s" % (knock["tier"], knock["action_class"]),
             "EV %s against %s" % (ev["ev"], ev["threshold"])
             if ev["ev"] is not None else knock["no_ev_reason"],
             knock["reason"]],
            "knock",
            {"table": "approvals", "approval_id": knock["id"],
             "phase": phase,
             "facts": [["action class", knock["action_class"]],
                       ["tier", knock["tier"]],
                       ["EV", ev["ev"]], ["threshold", ev["threshold"]],
                       ["p(success)", ev["p_success_effective"]],
                       ["p(detect)", ev["p_detect_effective"]],
                       ["requested", knock["requested_at"]]],
             "reason": _clip(knock["reason"], NODE_TEXT_LIMIT)},
            accent="warn",
            gap=None if knock["phase_basis"] else "knock-phase")
        if knock["phase_basis"]:
            canvas.edge("phase-%s" % phase, node_id, "gate",
                        knock["phase_basis"])
        else:
            canvas.edge(run_node, node_id, "unplaced", "approvals.run_id",
                        gap="knock-phase")
        if knock["decision"]:
            _decision_nodes(canvas, node_id, knock)
    _omitted(canvas, "knock", run_node, len(drawn),
             count_of_kind(conn, run_id, "knock"))


_OTHER_BRANCH = {"approved": "refused", "refused": "approved"}


def _decision_nodes(canvas, knock_node, knock) -> None:
    decision = knock["decision"]
    node_id = "decision-%d" % knock["id"]
    canvas.node(
        node_id, "decision", decision,
        ["by %s" % (knock["decided_by"] or "not recorded")],
        "decision",
        {"table": "approvals", "approval_id": knock["id"],
         "facts": [["decision", decision],
                   ["decided by", knock["decided_by"] or "\u2014"],
                   ["decided at", knock["decided_at"] or "\u2014"]]},
        accent="ok" if decision == "approved" else "bad")
    canvas.edge(knock_node, node_id, "decision", "approvals.decision")

    other = _OTHER_BRANCH.get(decision, "the other answer")
    ghost = "counterfactual-%d" % knock["id"]
    canvas.node(
        ghost, "counterfactual", "%s \u2014 not taken" % other,
        ["the branch this campaign did not take"],
        "not a row",
        {"is_row": False, "table": "\u2014", "approval_id": knock["id"],
         "note": "This is not a row. It is drawn so the gate reads as a "
                 "fork; nothing in the store records a branch that was "
                 "not taken."},
        accent="none")
    canvas.edge(knock_node, ghost, "not-taken", NOT_A_ROW,
                label="not a row")


def _draw_findings(canvas, path, run_node, conn, run_id) -> None:
    """run → finding, on `findings.source`, and never under a task."""
    unplaced = path["unplaced"]
    rows = sorted(unplaced["planning_findings"] + unplaced["task_findings"],
                  key=lambda row: row["id"])
    drawn, _ = _capped(rows, "finding")
    for row in drawn:
        node_id = "finding-%d" % row["id"]
        canvas.node(
            node_id, "finding",
            "%s \u00b7 %s" % (row["finding_type"], row["host"]),
            [row["data"],
             "%s \u00b7 %s" % (row["proof_basis"] or "no proof basis",
                               row["triage_status"] or "not triaged")],
            "finding",
            {"table": "findings", "finding_id": row["id"],
             "origin": row["origin"],
             # The size, not the evidence: /campaign/<id>/findings serves
             # the text and this answer is polled.
             "evidence_chars": row["evidence_chars"],
             "facts": [["type", row["finding_type"]], ["host", row["host"]],
                       ["proof basis", row["proof_basis"] or "none recorded"],
                       ["triage", row["triage_status"] or "not triaged"],
                       ["source", row["source"]],
                       ["evidence", "%d characters" % row["evidence_chars"]]]},
            accent=_finding_accent(row["proof_basis"]),
            gap="finding-phase")
        canvas.edge(run_node, node_id, "wrote", "findings.source",
                    gap=row["task_gap"])
    _omitted(canvas, "finding", run_node, len(drawn),
             count_of_kind(conn, run_id, "finding"))


def _draw_run_leaves(canvas, path, run_node, conn,
                     run_id) -> None:
    """Detections and odd-source findings: on the run, with their sentence."""
    unplaced = path["unplaced"]
    detections, _ = _capped(unplaced["detections"], "detection")
    for row in detections:
        node_id = "detection-%d" % row["id"]
        canvas.node(
            node_id, "detection", "detected \u00b7 %s" % row["action"],
            ["%+d points \u00b7 %s" % (row["points"], row["risk_level"])],
            "detection",
            {"table": "score_events", "score_event_id": row["id"],
             "facts": [["action", row["action"]], ["points", row["points"]],
                       ["risk", row["risk_level"]]]},
            accent="bad", gap="detection-task")
        canvas.edge(run_node, node_id, "unplaced", "score_events.run_id",
                    gap="detection-task")
    _omitted(canvas, "detection", run_node, len(detections),
             count_of_kind(conn, run_id, "detection"))

    odd, _ = _capped(unplaced["unknown_source_findings"],
                     "odd-finding")
    for row in odd:
        node_id = "odd-finding-%d" % row["id"]
        canvas.node(
            node_id, "odd-finding",
            "%s \u00b7 %s" % (row["finding_type"], row["host"]),
            [row["data"], "source \u201c%s\u201d" % row["source"],
             "neither tool writes this source"],
            "odd source",
            {"table": "findings.source", "finding_id": row["id"],
             "origin": row["origin"],
             "evidence_chars": row["evidence_chars"],
             "facts": [["type", row["finding_type"]], ["host", row["host"]],
                       ["source", row["source"]]],
             "note": "findings.source is neither tool's value, so neither "
                     "bucket takes it. Drawn rather than dropped."},
            accent="warn", gap="finding-phase")
        canvas.edge(run_node, node_id, "unplaced", "findings.source")
    _omitted(canvas, "odd-finding", run_node, len(odd),
             count_of_kind(conn, run_id, "odd-finding"))


# ── Goals, and what their citations reach ──


def _goal_node(canvas, goal, drawn_served) -> str:
    node_id = "goal-%d" % goal["id"]
    count = len(goal["citations"])
    total = goal["served_count"]
    canvas.node(
        node_id, "goal", goal["text"],
        ["%s \u00b7 cited by %d row(s)" % (goal["state"], count),
         "the engagement's goal" if goal["scope"] == "engagement"
         else "this campaign's goal",
         _served_line(total, drawn_served),
         goal["note"] or None],
        "goal \u00b7 %s" % goal["state"],
        {"table": "goals", "goal_id": goal["id"], "state": goal["state"],
         "scope": goal["scope"], "citation_count": count,
         "run_id": goal["run_id"],
         # The tasks that named it, kept apart from the citations by name
         # as well as by family: these are the orchestrator's record and
         # the citations are the operator's. The sentence that says so is
         # on the answer, not on every card -- see `_Canvas.finish`.
         #
         # Only the ones this canvas draws a card for: those are the
         # cards an operator can click, and the number beside them is the
         # true total, so the card is short without being short of the
         # truth.
         "served_count": total,
         "served_drawn": len(drawn_served),
         "served_by": [_short_task(task) for task in drawn_served],
         "facts": [["state", goal["state"]], ["set by", goal["set_by"]],
                   ["scope", goal["scope"]], ["citations", count],
                   ["tasks dispatched for it", total],
                   ["created", goal["created_at"]],
                   ["decided", goal["decided_at"] or "\u2014"]],
         "note": _clip(goal["note"], NODE_TEXT_LIMIT) if goal["note"]
                 else None},
        accent=_GOAL_ACCENT.get(goal["state"], "none"))
    return node_id


def _short_task(task) -> Dict[str, Any]:
    """One task on a goal's card: its id, its name clipped, its status.

    `tasks.name` has no ceiling in the schema, and a node's payload does.
    """
    out = dict(task)
    out["name"] = _clip(task["name"], NODE_TEXT_LIMIT)
    return out


def _served_line(total, drawn_served) -> Optional[str]:
    """How many tasks named this goal, and how many of those are drawn.

    Both numbers, because a `served` edge gets no `elsewhere` stub: a
    task past the `task` cap is already named by the `omitted` card, and
    a goal that said "4 tasks" over two edges would be the quiet
    disagreement this layout may not produce. The store-wide canvas draws
    no task card at all, so there the second number is none, said rather
    than left to be inferred from an absence of edges.
    """
    if not total:
        return None
    if len(drawn_served) == total:
        return "%d task(s) dispatched for it" % total
    return ("%d task(s) dispatched for it \u00b7 %s drawn here"
            % (total,
               "none" if not drawn_served else len(drawn_served)))


_STUB_REASONS = {
    "other-run": "a row in run %s",
    "gone": "a row no longer there",
    "undrawn": "a %s not drawn here",
    "no-card": "a %s with no card here",
}


def _stub_node(canvas, citation, reason) -> str:
    node_id = "elsewhere-%d" % citation["id"]
    if reason == "other-run":
        title = _STUB_REASONS[reason] % citation["run_id"]
        note = ("The row this citation names belongs to another campaign. "
                "Opening it switches to that campaign's canvas.")
    elif reason == "gone":
        title = _STUB_REASONS[reason]
        note = views.GAPS["citation-row"].replace("`", "")
    elif reason == "undrawn":
        title = _STUB_REASONS[reason] % citation["kind"]
        note = ("The row this citation names is in this campaign and "
                "beyond the cap for its kind, so it is named here rather "
                "than left out of the count.")
    else:
        # Not a cap: this canvas draws no card for that row at all. The
        # note used to claim a cap had bitten in both cases, which is an
        # invented attribution on the one card family whose whole job is
        # to keep a count honest.
        title = _STUB_REASONS["no-card"] % citation["kind"]
        note = ("This canvas draws no card for that row, so it is named "
                "here rather than left out of the count. A score event "
                "nobody detected, and a task of a phase this drawing "
                "leaves out, are the two ways that happens.")
    canvas.node(
        node_id, "elsewhere", title,
        [citation["label"] or "%s #%d" % (citation["kind"],
                                          citation["ref_id"])],
        "elsewhere",
        {"table": "goal_citations", "citation_id": citation["id"],
         "run_id": citation["run_id"], "ref_kind": citation["kind"],
         "ref_id": citation["ref_id"], "present": citation["present"],
         "facts": [["cited", citation["kind"]],
                   ["row", citation["ref_id"]],
                   ["campaign", citation["run_id"] if citation["run_id"]
                    else "no longer there"]],
         "note": note},
        accent="none",
        gap=None if citation["present"] else "citation-row")
    return node_id


def _cited_node_id(citation) -> str:
    """Which card on this canvas stands for the row a citation names."""
    kind = citation["kind"]
    if kind == "finding":
        return "finding-%d" % citation["ref_id"]
    if kind == "task":
        return "task-%d" % citation["ref_id"]
    if kind == "score_event":
        return "detection-%d" % citation["ref_id"]
    # An approval is drawn twice: the knock and the answer it was given.
    # A citation means the answer, and falls back to the knock when the
    # request is still open.
    return "decision-%d" % citation["ref_id"]


def _draw_goals(canvas, wanted, run_node, run_id, conn, task_nodes=None) -> None:
    """Every goal in scope, and exactly one `cites` edge per citation.

    The edge's source is the cited row's own card when this canvas draws
    it, and an `elsewhere` stub when it does not. That is what keeps a
    goal's stated citation count equal to the edges beneath it -- the one
    disagreement this layout may not produce.

    A `served` edge is drawn from each task card this canvas holds whose
    `tasks.goal_id` names the goal, and from nowhere else. It is a
    different family and a different claim from a citation: see the note
    at the top of this module.
    """
    drawn, _ = _capped(wanted["goals"], "goal")
    nodes = task_nodes or {}
    for goal in drawn:
        here = [task for task in (goal.get("served_by") or [])
                if task["id"] in nodes]
        goal_node = _goal_node(canvas, goal, here)
        for citation in goal["citations"]:
            source = _cite_source(canvas, citation, run_id)
            canvas.edge(source, goal_node, "cites", "goal_citations",
                        label=citation["kind"],
                        gap=None if citation["present"] else "citation-row")
        for task in here:
            canvas.edge(nodes[task["id"]], goal_node, "served",
                        views.GOAL_LINK_BASIS, label="dispatched for")
    _omitted(canvas, "goal", run_node, len(drawn),
             count_of_kind(conn, run_id, "goal"))


def _cite_source(canvas, citation, run_id) -> str:
    if not citation["present"]:
        return _stub_node(canvas, citation, "gone")
    if citation["run_id"] != run_id:
        return _stub_node(canvas, citation, "other-run")
    node_id = _cited_node_id(citation)
    if node_id in canvas.drawn:
        return node_id
    if citation["kind"] == "approval":
        # The request is still open, so there is no answer to point at.
        knock = "knock-%d" % citation["ref_id"]
        if knock in canvas.drawn:
            return knock
    # Which of the two absences it is, rather than one note for both: a
    # cap that bit, or a kind this canvas draws no card for.
    drawn_as = _CITED_KIND[citation["kind"]]
    return _stub_node(canvas, citation,
                      "undrawn" if drawn_as in canvas.capped else "no-card")


# ── The whole store ──


def store(conn) -> Dict[str, Any]:
    """Every campaign as a card, and the goals that cite across them.

    One run's canvas answers "what did this campaign do"; this one answers
    "which campaigns does this goal rest on", which is the question an
    engagement goal exists to raise. Every citation is a stub naming the
    row and hanging off the campaign that holds it, so the count beside a
    goal matches the edges here too.
    """
    canvas = _Canvas()
    runs, run_total = _capped(views.store_runs(conn)["runs"], "run")
    run_nodes = {}
    first = None
    for facts in runs:
        counts = facts["counts"]
        node_id = "run-%d" % facts["run_id"]
        run_nodes[facts["run_id"]] = canvas.node(
            node_id, "run",
            "run %d \u00b7 %s" % (facts["run_id"], facts["status"]),
            ["%s \u00b7 %d task(s) \u00b7 %d finding(s)"
             % (facts["mode"], counts["tasks"], counts["findings"]),
             "%d knock(s) \u00b7 %d detection(s)"
             % (counts["knocks"], counts["detections"])],
            "run",
            {"table": "runs", "run_id": facts["run_id"],
             "facts": [["status", facts["status"]], ["mode", facts["mode"]],
                       ["started", facts["started_at"]],
                       ["tasks", counts["tasks"]],
                       ["findings", counts["findings"]],
                       ["detections", counts["detections"]]]},
            accent=_run_accent(facts["status"]))
        if first is None:
            first = node_id
    # The cap, reported here too. `store()` shipped without one, and an
    # engagement accumulates runs: sixty campaigns and two hundred goals
    # answered 331,562 characters with nothing saying anything had been
    # left out.
    if first is not None:
        _omitted(canvas, "run", first, len(runs),
                 count_of_kind(conn, None, "run"))

    wanted = views.goals(conn)
    goals, _ = _capped(wanted["goals"], "goal")
    for goal in goals:
        # No task card is drawn here, so no `served` edge is either, and
        # the goal's own line says as much rather than leaving an
        # operator to read the absence of edges as an absence of work.
        goal_node = _goal_node(canvas, goal, [])
        for citation in goal["citations"]:
            stub = _stub_node(
                canvas, citation,
                "other-run" if citation["present"] else "gone")
            canvas.edge(stub, goal_node, "cites", "goal_citations",
                        label=citation["kind"],
                        gap=None if citation["present"] else "citation-row")
            if citation["run_id"] in run_nodes:
                canvas.edge(run_nodes[citation["run_id"]], stub, "unplaced",
                            "goal_citations.ref_id", label="holds the row")
    if first is not None:
        _omitted(canvas, "goal", first, len(goals),
                 count_of_kind(conn, None, "goal"))
    return canvas.finish("store", None)
