#!/usr/bin/env python3
"""The deliverable a campaign leaves behind.

A run used to end with the model's closing prose and some counters in
the drawer. There was no artefact: an operator who ran a campaign had
nothing to hand to the person who authorised it, and the findings sat in
SQLite behind a tool call.

Three decisions worth stating, because each is a way this could have
been less useful:

  * **An empty campaign still gets a report.** A report written only
    when something was found teaches the reader that its absence means
    "nothing ran". The preamble tells the model that finding nothing is a
    valid outcome; a report that cannot express that would contradict it.

  * **What was refused is in it.** A report listing only what the agent
    did invites the reader to assume it did everything it wanted. The
    gated actions and their verdicts are the evidence that it did not,
    and they are the part an authorising party actually needs.

  * **An inferred finding is labelled inferred.** The proof basis is
    carried through rather than flattened, so nobody has to guess whether
    the agent reproduced something or read it off a banner. A finding
    with no basis recorded gets none invented for it.

  * **The operator's triage travels with it.** A verdict set in the
    findings view — confirmed, false-positive, out-of-scope and the rest,
    with a note — is the one judgement in the document that is not the
    agent's, and it is the one an authorising reader will trust most. It
    is shown beside the proof basis and never instead of it. An untriaged
    finding is not labelled, for the same reason an unproven one is not.

Markdown rather than HTML or PDF: it goes into tickets, chat and git,
and the operator GUI can render it without a dependency.
"""

import json
from typing import Any, Dict, List

from software.agent.store import queries
from software.agent.tools.recon import NO_HOST

# A report is read by a person and pasted into tickets. queries.log_finding
# already caps evidence on the way in; this is the second guard, because the
# store is also written by older code paths and by hand during triage.
EVIDENCE_LINES = 20
EVIDENCE_CHARS = 1200

# Beyond this the document stops being read. The count is always stated, so
# a truncated report says how much it is not showing.
MAX_FINDINGS = 200

_MODE_NAMES = {"auto": "Full Automated", "supervised": "Automated Attack"}


def _campaign(conn, run_id) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT trigger_type, mode, status, phase, config_json, started_at, "
        "completed_at FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        return {}
    out = dict(row)
    try:
        # A malformed config must not cost the report: this is the last
        # thing a campaign does, and losing it loses the findings with it.
        out["config"] = (json.loads(out["config_json"]) or {}).get(
            "campaign", {})
    except (TypeError, ValueError):
        out["config"] = {}
    return out


def _clip_evidence(text: str) -> str:
    lines = text.splitlines()
    clipped = False
    if len(lines) > EVIDENCE_LINES:
        lines = lines[:EVIDENCE_LINES]
        clipped = True
    out = "\n".join(lines)
    if len(out) > EVIDENCE_CHARS:
        out = out[:EVIDENCE_CHARS]
        clipped = True
    return out + ("\n[...]" if clipped else "")


def _findings(conn, run_id) -> List[Dict[str, Any]]:
    return [dict(r) for r in conn.execute(
        "SELECT host, finding_type, data, evidence, proof_basis, source, "
        "triage_status, triage_note, timestamp "
        "FROM findings WHERE run_id = ? ORDER BY host, id",
        (run_id,))]


def _approvals(conn, run_id) -> List[Dict[str, Any]]:
    return [dict(r) for r in conn.execute(
        "SELECT action, decision, decided_by, ev_json, requested_at "
        "FROM approvals WHERE run_id = ? ORDER BY id", (run_id,))]


def _ev_of(row) -> str:
    try:
        value = (json.loads(row.get("ev_json") or "{}") or {}).get("ev")
    except (TypeError, ValueError):
        return ""
    return "" if value is None else "%+.1f" % float(value)


def _goals(conn, run_id) -> List[Dict[str, Any]]:
    """This run's goals and the engagement's, the latter marked as such.

    An engagement goal belongs to no campaign, and a report that dropped
    it would leave the operator's own objective out of the only document
    anybody else reads. `scope` on each row is what tells the two apart.
    """
    rows = queries.list_goals(conn, run_id=run_id, include_engagement=True)
    for row in rows:
        row["scope"] = "run" if row["run_id"] is not None else "engagement"
    return rows


def _cell(value) -> str:
    """One Markdown table cell out of text the operator wrote.

    A pipe closes the cell and a newline closes the row, so both are
    neutralised: the pipe escaped, the whitespace collapsed. Angle
    brackets and backticks are left as they are -- they are what the
    operator typed, and this is a document rather than markup.
    """
    flat = " ".join(str("" if value is None else value).split())
    return flat.replace("\\", "\\\\").replace("|", "\\|") or "—"


def _citation_cell(citations, run_id) -> str:
    if not citations:
        return "cited by nothing"
    parts = []
    for item in citations:
        if not item["present"]:
            # Named rather than dropped: what was cited is part of the
            # record even once the row has left the store.
            parts.append("%s %s — the row is no longer there"
                         % (item["kind"], item["ref_id"]))
        elif item["run_id"] == run_id:
            parts.append("%s: %s" % (item["kind"], _cell(item["label"])))
        else:
            # Which campaign, because an engagement goal's citations reach
            # across them and a cell that did not say would read as this
            # run's own row.
            parts.append("%s: %s (run %s)"
                         % (item["kind"], _cell(item["label"]),
                            item["run_id"]))
    return "; ".join(parts)


def _triage_counts(triaged) -> List[tuple]:
    """How many findings carry each triage status, commonest first.

    Ordered by count and then by name so two reports of the same campaign
    read the same way; the statuses themselves are a closed list in
    `queries.TRIAGE_STATUSES`, so an unexpected one here came from a hand
    edit of the store and is still counted rather than dropped.
    """
    tally = {}  # type: Dict[str, int]
    for item in triaged:
        status = str(item["triage_status"])
        tally[status] = tally.get(status, 0) + 1
    return sorted(tally.items(), key=lambda pair: (-pair[1], pair[0]))


def render(conn, run_id) -> str:
    """The campaign's report, as Markdown."""
    run = _campaign(conn, run_id)
    cfg = run.get("config") or {}
    findings = _findings(conn, run_id)
    approvals = _approvals(conn, run_id)
    goals = _goals(conn, run_id)
    summary = queries.get_run_summary(conn, run_id)

    out = []
    w = out.append
    w("# Campaign report — run %s" % run_id)
    w("")
    mode = _MODE_NAMES.get(str(cfg.get("mode") or run.get("mode") or ""),
                           str(run.get("mode") or "unknown"))
    w("- **Mode**: %s" % mode)
    if cfg.get("unattended_behavior"):
        w("- **Unattended behaviour**: %s" % cfg["unattended_behavior"])
    w("- **Status**: %s, phase %s" % (run.get("status") or "unknown",
                                      run.get("phase")))
    w("- **Started**: %s" % (run.get("started_at") or "—"))
    if run.get("completed_at"):
        w("- **Finished**: %s" % run["completed_at"])
    allow = cfg.get("scope_allow") or []
    deny = cfg.get("scope_deny") or []
    w("- **Authorised scope**: %s" % (", ".join(allow) or "—"))
    if deny:
        w("- **Excluded**: %s" % ", ".join(deny))
    if cfg.get("phases"):
        w("- **Phases**: %s" % ", ".join(str(p) for p in cfg["phases"]))
    if cfg.get("opsec_profile"):
        w("- **OpSec profile**: %s" % cfg["opsec_profile"])
    w("")

    w("## Summary")
    w("")
    w("- Findings: **%d**" % len(findings))
    triaged = [f for f in findings if f.get("triage_status")]
    if triaged:
        # Only when there is one. A line reading "0 triaged" on every
        # report would teach the reader that the field means nothing.
        w("- Triaged by the operator: **%d** of %d (%s)"
          % (len(triaged), len(findings),
             ", ".join("%d %s" % (count, status) for status, count
                       in _triage_counts(triaged))))
    w("- Tasks: %s of %s completed, %s failed"
      % (summary.get("completed_task_count", 0),
         summary.get("task_count", 0),
         summary.get("failed_task_count", 0)))
    w("- Gated actions: %d" % len(approvals))
    w("")

    if goals:
        w("## Goals")
        w("")
        w("| Goal | State | Scope | Cites |")
        w("|---|---|---|---|")
        for goal in goals:
            w("| %s | %s | %s | %s |"
              % (_cell(goal["text"]), goal["state"],
                 "the engagement's" if goal["scope"] == "engagement"
                 else "run %s" % goal["run_id"],
                 _citation_cell(goal["citations"], run_id)))
        w("")
        for goal in goals:
            if goal["note"]:
                w("- **%s** — %s" % (_cell(goal["text"]),
                                     " ".join(str(goal["note"]).split())))
        if any(goal["note"] for goal in goals):
            w("")
        # The one sentence that must not be lost from this section.
        w("A goal is the operator's own sentence and its state is their "
          "verdict. Nothing in this system derives a goal's state from the "
          "rows, and the model is never told the goals: `set_by` records "
          "that a person decided, so a later automatic check would be "
          "distinguishable from this.")
        w("")

    w("## Findings")
    w("")
    if not findings:
        # Stated positively. "Nothing was found" and "nothing was looked
        # for" have to be distinguishable, and the task counts above are
        # what distinguishes them.
        w("No findings were recorded. With %s task(s) completed, that is a "
          "result rather than an absence of work: nothing in the "
          "authorised scope met the bar for a finding."
          % summary.get("completed_task_count", 0))
        w("")
    else:
        shown = findings[:MAX_FINDINGS]
        if len(findings) > len(shown):
            w("Showing %d of %d; the rest are in the campaign store."
              % (len(shown), len(findings)))
            w("")
        current = None
        for item in shown:
            host = item["host"]
            heading = ("Not tied to one host" if host == NO_HOST else host)
            if heading != current:
                w("### %s" % heading)
                w("")
                current = heading
            label = "**%s**" % (item["finding_type"] or "finding")
            if item.get("proof_basis"):
                label += " · %s" % item["proof_basis"]
            # The operator's own verdict, beside the agent's proof basis
            # and distinguishable from it. An untriaged finding gets no
            # label at all: the same rule the proof basis follows, where
            # silence beats a default that upgrades a guess.
            if item.get("triage_status"):
                label += " · triage: %s" % item["triage_status"]
            w("- %s — %s" % (label, item["data"]))
            if item.get("triage_note"):
                w("  - operator's note: %s"
                  % " ".join(str(item["triage_note"]).split()))
            if item.get("evidence"):
                w("")
                w("  ```")
                for line in _clip_evidence(item["evidence"]).splitlines():
                    w("  " + line)
                w("  ```")
            w("")

    w("## Decisions")
    w("")
    if not approvals:
        w("No gated actions were proposed: everything this campaign did was "
          "freely permitted under its profile.")
        w("")
    else:
        w("| Action | Decision | By | EV |")
        w("|---|---|---|---|")
        for row in approvals:
            w("| `%s` | %s | %s | %s |"
              % (row["action"], row.get("decision") or "undecided",
                 row.get("decided_by") or "—", _ev_of(row) or "—"))
        w("")
        w("An action that was refused was not carried out. Tier-1 actions "
          "are refused structurally and cannot appear as approved.")
        w("")

    return "\n".join(out)
