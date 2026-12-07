#!/usr/bin/env python3
"""Draw one campaign as a graph: run, phases, tasks, the decision, the reasoning.

`docs/C2_DEMO.md` shows the GUI's **Path** tab, which draws the same rows as
a tree of text -- selectable, searchable with the browser's own find, and it
has to fit a 560-pixel pane. A figure for the documentation has none of
those constraints and one thing the tree cannot do: put the *decision* where
it belongs, as a fork with the branch that was taken drawn solid and the one
that was not drawn dashed, with the arithmetic that chose between them
beside it.

So this writes a standalone HTML page with an inline SVG, and
`tools/capture_gui.py` photographs it. Why a generator rather than a drawing
somebody made once: every figure in this repository has to be reproducible
from the thing it depicts, and a hand-placed diagram of a campaign is a
claim about a campaign that nobody can check. Give it a store and a run id
and it draws what those rows say.

    python3 tools/campaign_graph.py --db /tmp/raccoon-schau/agent.db \
        --run 1 --out /tmp/graph.html

Three properties worth stating, because each is a way this could have been
less honest:

  * **It reads through `software.agent.views`.** The attribution rules --
    which edge rests on which column, and the sentence for each edge the
    store cannot carry -- live there and are what the GUI's three views
    are built on. A second copy of that reasoning in a drawing tool would
    drift from the one the operator actually reads.

  * **The reasoning is in the figure, not only in a tooltip.** The
    classifier's reason, the expected-value arithmetic, the decider, and
    each task's own closing sentence are drawn as text. A picture that
    needed a mouse to say why would be useless in a document.

  * **The branch that was not taken is drawn as not taken.** Dashed, dim,
    and labelled. It is the one thing in the picture that is not a row in
    the database, and it says so.

The store is opened read-only. Nothing here writes, and the fields it reads
are the named handful `views` already filters to, so no key and no token can
reach the page.
"""

import argparse
import html
import json
import pathlib
import sqlite3
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from software.agent import views

# ── Geometry ──
#
# One column each for the phase spine, the tasks and their model calls.
# Everything else is laid out from the row counts, so a run with six tasks
# draws six rows rather than overflowing a fixed canvas.

PAGE = 1200
PAD = 20
SPINE = 72
PHASE_X, PHASE_W = 20, 104
TASK_X, TASK_W = 148, 492
LLM_X, LLM_W = 664, 516
KNOCK_X, KNOCK_W = 148, 740
DECIDE_X, DECIDE_W = 912, 268
CHIP_W, CHIP_GAP = 282, 18

RUN_H = 62
PHASE_H = 28
TASK_H = 76
KNOCK_H = 176
OUT_H = 54
CHIP_H = 74

# A task's own closing sentence is the most useful thing it wrote and the
# longest; the figure takes the first lines of it and the detail panel has
# the rest.
RESULT_LINES = 2
CHARS_PER_LINE = {"task": 76, "knock": 112, "chip": 40, "run": 150}


def _esc(text):
    return html.escape("" if text is None else str(text), quote=True)


def _wrap(text, limit, lines):
    """Word-wrapped lines, the last one elided if the text runs on.

    A character estimate rather than a measurement: SVG has no layout pass
    this can ask, and the boxes are sized with room to spare.
    """
    words = str(text or "").split()
    out, line = [], ""
    for word in words:
        candidate = (line + " " + word).strip()
        if len(candidate) > limit and line:
            out.append(line)
            line = word
            if len(out) == lines:
                break
        else:
            line = candidate
    if len(out) < lines and line:
        out.append(line)
    if len(out) == lines and len(" ".join(out)) < len(" ".join(words)):
        out[-1] = out[-1][:max(0, limit - 1)].rstrip() + "\u2026"
    return out


def _tspans(lines, x, y, step, cls):
    return "".join(
        '<text class="%s" x="%d" y="%d">%s</text>'
        % (cls, x, y + i * step, _esc(line)) for i, line in enumerate(lines))


def _fmt_tokens(value):
    value = int(value or 0)
    if value >= 10000:
        return "%dk" % round(value / 1000.0)
    if value >= 1000:
        return "%.1fk" % (value / 1000.0)
    return str(value)


def _ev_block(knock):
    """The arbiter's arithmetic, spelled out line by line.

    Spelled out rather than given as one product: the knock card in the GUI
    shows `200 x 0.60 - 33 x 0.30 = +110.1`, which is right and which
    nobody reads twice. The two halves mean different things -- what the
    action is worth, and what being noticed costs the run -- and a figure
    has the room to separate them.
    """
    ev = knock.get("ev") or {}
    if knock.get("refused_outright"):
        return ["Refused outright by its tier.",
                "Nothing was weighed: tier 1 is not answerable by anyone.",
                knock.get("no_ev_reason") or ""]
    if knock.get("skipped"):
        return ["Skipped without evaluation.",
                knock.get("no_ev_reason") or ""]
    if not isinstance(ev.get("ev"), (int, float)):
        return ["No expected value was recorded for this request."]
    points = ev.get("points") or 0
    p_ok = ev.get("p_success_effective") or 0.0
    coef = ev.get("risk_coefficient") or 0.0
    p_bad = ev.get("p_detect_effective") or 0.0
    gain = points * p_ok
    cost = coef * p_bad
    lines = [
        "worth it:   %g points x %.2f P(success)  = %+.1f" % (points, p_ok, gain),
        "costs it:   %g R x %.2f P(detected)      = %+.1f" % (coef, p_bad, -cost),
        "expected value                            = %+.1f" % ev["ev"],
        "threshold                                 = %+.1f"
        % (ev.get("threshold") or 0.0),
    ]
    notes = []
    if ev.get("p_detect_substituted"):
        notes.append("the risk table named no P(detected), so the "
                     "configured prior was used")
    if ev.get("override_decisive"):
        notes.append("only the model's own P(success) estimate lifts this "
                     "over the line")
    if ev.get("detections"):
        notes.append("%d detection(s) so far, which raised P(detected)"
                     % ev["detections"])
    else:
        notes.append("no detections yet, so P(detected) is the table's own")
    lines.append("")
    lines.extend(notes)
    return lines


# ── The drawing ──


class _Canvas:
    def __init__(self):
        self.parts = []
        self.detail = {}
        self.y = PAD
        self.gaps = []

    def add(self, markup):
        self.parts.append(markup)

    def node(self, key, markup, detail):
        self.add('<g class="n" data-k="%s" tabindex="0" role="button">%s</g>'
                 % (key, markup))
        self.detail[key] = detail

    def gap(self, gap_id):
        if gap_id and gap_id not in self.gaps:
            self.gaps.append(gap_id)


def _box(cls, x, y, w, h):
    return '<rect class="box %s" x="%d" y="%d" width="%d" height="%d" rx="6"/>' \
        % (cls, x, y, w, h)


def _arrow(cls, path, colour):
    return '<path class="e %s" style="color:var(--%s)" marker-end="url(#a)" ' \
           'd="%s"/>' % (cls, colour, path)


def draw(data, llm):
    """The whole page's SVG, plus the detail each node opens."""
    c = _Canvas()
    run = data["run"]

    # ── The run ──
    label = "RUN %s \u00b7 %s \u00b7 %s \u00b7 phase %s of %s reached" % (
        run["run_id"], run["mode"], run["status"], run["phase"],
        max(run["phases"]) if run["phases"] else "?")
    budget = llm["budget"]
    sub = "beacons %s \u00b7 scope %s \u00b7 opsec %s \u00b7 %s/%s \u00b7 %s tokens of %s" % (
        ", ".join(run["beacons"]) or "none recorded",
        ", ".join(data.get("scope_allow") or []) or "none recorded",
        run["opsec_profile"] or "?",
        (run["primary"] or {}).get("provider") or "?",
        (run["primary"] or {}).get("model") or "?",
        _fmt_tokens(budget["used"]),
        _fmt_tokens(budget["limit"]) if budget["limit"] else "no recorded limit")
    c.node("run",
           _box("run", PAD, c.y, PAGE - 2 * PAD, RUN_H)
           + '<text class="t b" x="%d" y="%d">%s</text>' % (PAD + 16, c.y + 25, _esc(label))
           + _tspans(_wrap(sub, CHARS_PER_LINE["run"], 2), PAD + 16, c.y + 44, 15, "t m"),
           {"h": label, "src": "runs \u00b7 runs.config_json",
            "kv": [("mode", run["mode"]), ("status", run["status"]),
                   ("phases enabled", ", ".join(str(p) for p in run["phases"])),
                   ("phase reached", run["phase"]),
                   ("beacons", ", ".join(run["beacons"]) or "none recorded"),
                   ("primary model", "%s / %s" % ((run["primary"] or {}).get("provider"),
                                                  (run["primary"] or {}).get("model"))),
                   ("capability tier", run["capability_tier"]),
                   ("tokens", "%s of %s" % (budget["used"], budget["limit"])),
                   ("started", run["started_at"]),
                   ("finished", run["completed_at"] or "\u2014")],
            "say": "Every value here is a column of <code>runs</code> or a "
                   "field of the configuration stored when the campaign "
                   "started. None is derived."})
    top = c.y + RUN_H
    c.y = top + 26

    # ── Phase bands ──
    spine = [top]
    for phase in data["phases"]:
        head = c.y
        c.node("p%s" % phase["phase"],
               _box("phase", PHASE_X, head, PHASE_W, PHASE_H)
               + '<text class="t b" x="%d" y="%d">PHASE %s</text>'
               % (PHASE_X + 14, head + 19, _esc(phase["phase"])),
               {"h": "Phase %s" % phase["phase"],
                "src": phase["basis"],
                "say": "A phase is not a table of its own. It is a column on "
                       "every task, and that is how this graph knows where a "
                       "task belongs. <strong>When</strong> the run moved "
                       "from one phase to the next is not journalled "
                       "anywhere &mdash; only the phase it had reached."})
        spine.append(head + PHASE_H // 2)
        row = head
        for task in phase["tasks"]:
            result = task["result"]
            lines = _wrap(result["text"] or "no result recorded",
                          CHARS_PER_LINE["task"], RESULT_LINES)
            c.add(_arrow("", "M%d,%d L%d,%d" % (PHASE_X + PHASE_W, row + TASK_H // 2,
                                                TASK_X - 6, row + TASK_H // 2),
                         "border"))
            c.node("t%s" % task["id"],
                   _box("task", TASK_X, row, TASK_W, TASK_H)
                   + '<text class="t b" x="%d" y="%d">task #%s \u00b7 %s</text>'
                   % (TASK_X + 14, row + 22, _esc(task["id"]), _esc(task["name"]))
                   + '<text class="t m" x="%d" y="%d">%s lane \u00b7 %s%s</text>'
                   % (TASK_X + 14, row + 38, _esc(task["lane"]), _esc(task["status"]),
                      " \u00b7 beacon not recorded" if task["beacon_gap"] else "")
                   + _tspans(lines, TASK_X + 14, row + 56, 14, "t q"),
                   {"h": "task #%s \u2014 %s" % (task["id"], task["name"]),
                    "src": "tasks (lane, phase, status, description, result)",
                    "kv": [("lane", task["lane"]), ("phase", task["phase"]),
                           ("status", task["status"]),
                           ("beacon", task["beacon"] or "not recorded")],
                    "pre": "What the planning loop asked for:\n%s\n\n"
                           "What the task said about itself:\n%s"
                           % (task["description"] or "\u2014",
                              result["text"] or "\u2014"),
                    "gap": task["beacon_gap"]})
            c.gap(task["beacon_gap"])
            rollup = task["llm"]
            c.add(_arrow("", "M%d,%d L%d,%d" % (TASK_X + TASK_W, row + TASK_H // 2,
                                                LLM_X - 6, row + TASK_H // 2),
                         "border"))
            c.node("l%s" % task["id"],
                   _box("llm", LLM_X, row, LLM_W, TASK_H)
                   + '<text class="t" x="%d" y="%d">%s model call(s) \u00b7 %s tokens'
                     ' \u00b7 %d ms</text>'
                   % (LLM_X + 14, row + 22, rollup["calls"],
                      _fmt_tokens(rollup["total_tokens"]), rollup["latency_ms"])
                   + '<text class="t mono" x="%d" y="%d">%s</text>'
                   % (LLM_X + 14, row + 38,
                      _esc(", ".join("%s/%s" % (k["provider"], k["model"])
                                     for k in rollup["links"]) or "no link recorded"))
                   + _tspans(_wrap("attributed by " + task["llm_basis"],
                                   CHARS_PER_LINE["task"], 2),
                             LLM_X + 14, row + 56, 14, "t q"),
                   {"h": "%s model call(s) of task #%s" % (rollup["calls"], task["id"]),
                    "src": task["llm_basis"],
                    "kv": [("calls", rollup["calls"]),
                           ("tokens", "%s in, %s out" % (rollup["input_tokens"],
                                                         rollup["output_tokens"])),
                           ("model time", "%d ms" % rollup["latency_ms"]),
                           ("errors", rollup["errors"]),
                           ("link(s)", ", ".join("%s/%s" % (k["provider"], k["model"])
                                                 for k in rollup["links"]) or "\u2014"),
                           ("prompt / response", "see below")],
                    "say": "The attribution runs through the task's "
                           "<em>name</em>, not its id. Two tasks of one run "
                           "with the same name could not have their calls "
                           "split, and the view says so when that happens.",
                    "gap": task.get("llm_gap")})
            c.gap(task.get("llm_gap"))
            row += TASK_H + 10

        for knock in phase["knocks"]:
            ev_lines = _ev_block(knock)
            decided = knock["decision"] or "undecided"
            c.node("k%s" % knock["id"],
                   _box("knock", KNOCK_X, row, KNOCK_W, KNOCK_H)
                   + '<text class="t warn b" x="%d" y="%d">KNOCK #%s \u00b7 %s'
                     ' \u00b7 tier %s \u00b7 %s</text>'
                   % (KNOCK_X + 14, row + 22, _esc(knock["id"]), _esc(knock["action"]),
                      _esc(knock["tier"]), _esc(knock["action_class"]))
                   + '<text class="t m" x="%d" y="%d">why it asks:</text>'
                   % (KNOCK_X + 14, row + 40)
                   + _tspans(_wrap(knock["reason"] or "no reason recorded",
                                   CHARS_PER_LINE["knock"], 2),
                             KNOCK_X + 14, row + 55, 14, "t")
                   + '<text class="t m" x="%d" y="%d">why the numbers say so:</text>'
                   % (KNOCK_X + 14, row + 84)
                   + _tspans([l for l in ev_lines if l][:6], KNOCK_X + 14, row + 99, 12, "t mono"),
                   {"h": "knock #%s \u2014 %s" % (knock["id"], knock["action"]),
                    "src": "approvals.classification_json \u00b7 approvals.ev_json "
                           "\u00b7 approvals.decision",
                    "kv": [("tier", "%s \u2014 asked about every time" % knock["tier"]),
                           ("class", knock["action_class"]),
                           ("phase", "%s (%s)" % (knock["phase"], knock["phase_basis"])
                            if knock["phase_basis"] else "not recorded"),
                           ("requested", knock["requested_at"]),
                           ("decided", knock["decided_at"] or "\u2014")],
                    "pre": "Why it asks at all (the classifier):\n%s\n\n"
                           "Why the numbers come out this way (the arbiter):\n%s"
                           % (knock["reason"] or "\u2014", "\n".join(ev_lines)),
                    "say": "<strong>R</strong> is what it costs the "
                           "<em>run</em> to be noticed once &mdash; a "
                           "different quantity from the points a detection "
                           "costs in the score, and only the first is in "
                           "this arithmetic.",
                    "gap": None if knock["phase_basis"] else "knock-phase"})
            if not knock["phase_basis"]:
                c.gap("knock-phase")
            mid = row + KNOCK_H // 2
            taken = "taken" if knock["decision"] else "ghost"
            c.add(_arrow(taken, "M%d,%d L%d,%d"
                         % (KNOCK_X + KNOCK_W, mid, DECIDE_X - 6, mid),
                         "success" if knock["decision"] == "approved"
                         else "destructive" if knock["decision"] else "muted-foreground"))
            cls = ("out" if knock["decision"] == "approved"
                   else "refuse" if knock["decision"] else "ghost")
            c.node("d%s" % knock["id"],
                   _box(cls, DECIDE_X, mid - 27, DECIDE_W, 54)
                   + '<text class="t b" x="%d" y="%d">%s</text>'
                   % (DECIDE_X + 14, mid - 5, _esc(decided))
                   + '<text class="t m" x="%d" y="%d">by %s</text>'
                   % (DECIDE_X + 14, mid + 11,
                      _esc(knock["decided_by"] or "nobody \u2014 still open")),
                   {"h": "%s \u2014 by %s" % (decided, knock["decided_by"] or "nobody"),
                    "src": "approvals.decision, approvals.decided_by",
                    "kv": [("decision", decided),
                           ("decided by", knock["decided_by"] or "\u2014"),
                           ("at", knock["decided_at"] or "\u2014")],
                    "say": "<code>decided_by</code> is the whole difference "
                           "between the two modes: <code>operator</code> "
                           "means a person answered, <code>ev</code> means "
                           "the expected-value check answered in their "
                           "place, and <code>hard</code> or <code>skip</code> "
                           "mean nothing was weighed at all."})
            # The branch that was not taken. The one thing in this picture
            # that is not a row, drawn as what it is.
            other = ("refused" if knock["decision"] == "approved" else "approved")
            c.add('<path class="e ghost" style="color:var(--muted-foreground)" '
                  'd="M%d,%d L%d,%d L%d,%d L%d,%d"/>'
                  % (KNOCK_X + KNOCK_W, mid, DECIDE_X - 28, mid,
                     DECIDE_X - 28, mid + 58, DECIDE_X - 6, mid + 58))
            c.node("n%s" % knock["id"],
                   _box("ghost", DECIDE_X, mid + 41, DECIDE_W, 34)
                   + '<text class="t dim" x="%d" y="%d">%s \u2014 not taken</text>'
                   % (DECIDE_X + 14, mid + 62, _esc(other)),
                   {"h": "%s \u2014 the branch that was not taken" % other,
                    "src": "not in the database",
                    "say": "Dashed because it <strong>did not happen</strong>. "
                           "Had it gone the other way, the same row would "
                           "read <code>%s</code>, the task would have read "
                           "that as its tool result and carried on without "
                           "the action. The graph draws it so the choice is "
                           "visible, and claims nothing about it." % other})
            row += KNOCK_H + 26
        c.y = max(row, head + PHASE_H) + 16

    # ── The spine, now that the phase positions are known ──
    rail = ['<path class="e spine" style="color:var(--chart-1)" '
            'marker-end="url(#a)" d="M%d,%d L%d,%d"/>'
            % (SPINE, spine[i], SPINE, spine[i + 1] - 6)
            for i in range(len(spine) - 1)]

    # ── How it ended ──
    totals = data["totals"]
    out_y = c.y
    c.add('<path class="e spine" style="color:var(--chart-1)" marker-end="url(#a)" '
          'd="M%d,%d L%d,%d L%d,%d"/>'
          % (SPINE, spine[-1], SPINE, out_y + OUT_H // 2,
             PAD + 140, out_y + OUT_H // 2))
    c.node("out",
           _box("out", PAD + 148, out_y, 560, OUT_H)
           + '<text class="t b" x="%d" y="%d">run ended \u00b7 %s</text>'
           % (PAD + 162, out_y + 24, _esc(run["status"]))
           + '<text class="t m" x="%d" y="%d">%s task(s) \u00b7 %s finding(s) '
             '\u00b7 %s knock(s) \u00b7 %s detection(s) \u00b7 %s model call(s)</text>'
           % (PAD + 162, out_y + 42, totals["tasks"], totals["findings"],
              totals["knocks"], totals["detections"], totals["llm_calls"]),
           {"h": "run ended \u2014 %s" % run["status"],
            "src": "runs.status, runs.completed_at \u00b7 score_events",
            "kv": [("status", run["status"]),
                   ("finished", run["completed_at"] or "\u2014"),
                   ("detections", totals["detections"]),
                   ("score_events", "%d row(s)" % totals["detections"]
                    if totals["detections"] else "no rows for this run")],
            "say": "A detection count of zero is a measurement here, not a "
                   "missing value: nothing was reported as noticed and "
                   "nothing was spotted in command output."})
    c.y = out_y + OUT_H + 28

    # ── What the store holds against the run and nothing narrower ──
    sep = c.y
    c.add('<line class="sep" x1="%d" y1="%d" x2="%d" y2="%d"/>'
          % (PAD - 6, sep, PAGE - PAD + 6, sep))
    c.y = sep + 26
    c.add('<text class="t b" x="%d" y="%d">Not attributable to a task '
          '\u2014 what the store holds against the run and nothing narrower</text>'
          % (PAD, c.y))
    c.y += 16

    u = data["unplaced"]
    chips = []
    orch = u["orchestrator_llm"]
    chips.append(("orch", "llm", "the planning loop",
                  "%s call(s) \u00b7 %s tokens" % (orch["calls"],
                                                   _fmt_tokens(orch["total_tokens"])),
                  "caller_context = 'orchestrator'",
                  {"h": "the planning loop",
                   "src": u["orchestrator_llm_basis"],
                   "kv": [("calls", orch["calls"]),
                          ("tokens", orch["total_tokens"]),
                          ("link(s)", ", ".join("%s/%s" % (k["provider"], k["model"])
                                                for k in orch["links"]) or "\u2014")],
                   "say": "The loop that dispatched the tasks and set the "
                          "phases. It belongs to the run and to no task, "
                          "which is recorded rather than guessed: its "
                          "<code>caller_context</code> is "
                          "<code>orchestrator</code>.", "gap": None}))
    for key, origin in (("planning_findings", "written by the planning loop"),
                        ("task_findings", "written by a task"),
                        ("unknown_source_findings", "source neither tool writes")):
        for f in u[key]:
            triage = (" \u00b7 triage %s" % f["triage_status"]) if f["triage_status"] else ""
            chips.append(("f%s" % f["id"], "find",
                          "%s \u00b7 %s" % (f["finding_type"],
                                            f["proof_basis"] or "no proof basis"),
                          "%s%s" % (f["host"], triage), origin,
                          {"h": "finding \u2014 %s \u00b7 %s"
                                % (f["finding_type"], f["proof_basis"] or "no basis"),
                           "src": "findings (source = '%s')" % f["source"],
                           "kv": [("host", f["host"]),
                                  ("proof basis", f["proof_basis"] or "none recorded"),
                                  ("origin", origin),
                                  ("triage", f["triage_status"] or "none set"),
                                  ("your note", f["triage_note"] or "\u2014")],
                           "pre": "%s\n\nEvidence as the agent stored it "
                                  "(%d characters):\n%s"
                                  % (f["data"], f["evidence_chars"],
                                     f.get("evidence") or "\u2014"),
                           "gap": f["task_gap"] or f["phase_gap"]}))
            c.gap(f["task_gap"])
            c.gap(f["phase_gap"])
    for d in u["detections"]:
        chips.append(("x%s" % d["id"], "det", "detection", d["action"],
                      "%s risk \u00b7 %s points" % (d["risk_level"], d["points"]),
                      {"h": "detection \u2014 %s" % d["action"],
                       "src": "score_events (detected = 1)",
                       "kv": [("action", d["action"]), ("points", d["points"]),
                              ("risk", d["risk_level"]), ("at", d["timestamp"])],
                       "gap": d["gap"]}))
        c.gap(d["gap"])
    for caller in u["unmatched_callers"]:
        chips.append(("u", "llm", caller["caller_context"],
                      "%s call(s)" % caller["llm"]["calls"], caller["note"],
                      {"h": caller["caller_context"], "src": "llm_interactions",
                       "say": _esc(caller["note"]), "gap": None}))

    per_row = max(1, (PAGE - 2 * PAD + CHIP_GAP) // (CHIP_W + CHIP_GAP))
    for index, (key, cls, head, mid, foot, detail) in enumerate(chips):
        col, rowi = index % per_row, index // per_row
        x = PAD + col * (CHIP_W + CHIP_GAP)
        y = c.y + rowi * (CHIP_H + 12)
        c.node(key,
               _box(cls, x, y, CHIP_W, CHIP_H)
               + '<text class="t b" x="%d" y="%d">%s</text>' % (x + 12, y + 20, _esc(head))
               + '<text class="t m" x="%d" y="%d">%s</text>' % (x + 12, y + 36, _esc(mid))
               + _tspans(_wrap(foot, CHARS_PER_LINE["chip"], 2), x + 12, y + 53, 13, "t q"),
               detail)
    if chips:
        c.y += ((len(chips) - 1) // per_row + 1) * (CHIP_H + 12)

    # ── The sentences for the edges the store cannot carry ──
    if c.gaps:
        c.y += 12
        c.add('<text class="t b" x="%d" y="%d">What the store does not '
              'carry</text>' % (PAD, c.y))
        c.y += 8
        for gap_id in c.gaps:
            text = views.GAPS.get(gap_id, "")
            lines = _wrap(text.replace("`", ""), 150, 3)
            c.add('<rect class="gapbar" x="%d" y="%d" width="3" height="%d"/>'
                  % (PAD, c.y + 2, 14 * len(lines)))
            c.add(_tspans(lines, PAD + 12, c.y + 13, 14, "t m"))
            c.y += 14 * len(lines) + 8
        c.y += 4
        c.add('<text class="t q" x="%d" y="%d">Each of these is a column the '
              'agent does not write. Nothing above is placed by timestamp to '
              'stand in for one.</text>' % (PAD, c.y))
        c.y += 10

    height = c.y + PAD
    body = "".join(rail) + "".join(c.parts)
    return height, body, c.detail


_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>%(title)s</title>
<style>
  /* Its own palette, because this page is a standalone figure rather than
     something inside the operator GUI. The values are the GUI's own
     `:root`, so the figure sits beside the other stills in
     docs/screenshots without looking like it came from somewhere else.
     Nothing is loaded: no font file, no sprite, no stylesheet. */
  :root{
    --background:#070910; --card:rgba(19,25,36,0.72); --muted:rgba(4,6,11,0.72);
    --foreground:#d0d4dc; --muted-foreground:#6b7080;
    --border:rgba(255,255,255,0.10); --primary:#ff6600;
    --success:#33ff33; --warning:#ffcc00; --destructive:#ff1a1a;
    --chart-1:#ff6600; --chart-2:#33ff33;
    --code-background:rgba(4,6,11,0.72); --code-foreground:#d0d4dc;
    --radius:7px;
    --font-sans:system-ui,-apple-system,sans-serif;
    --font-mono:'Cascadia Code','Fira Code','JetBrains Mono','Courier New',monospace;
  }
  html,body{margin:0;padding:0;background:var(--background);color:var(--foreground)}
  .wrap{font-family:var(--font-sans);font-size:0.86rem;line-height:1.5;
        padding:14px 16px}
  svg{width:100%%;height:auto;display:block}
  .box{fill:var(--card);stroke:var(--border);stroke-width:1}
  .box.run,.box.out{stroke:var(--chart-1);stroke-width:1.5}
  .box.phase{fill:var(--muted);stroke:var(--chart-1)}
  .box.task{stroke:var(--chart-2)}
  .box.llm{fill:var(--muted)}
  .box.find{stroke:var(--success)}
  .box.det{stroke:var(--destructive)}
  .box.knock{stroke:var(--warning);stroke-width:1.5}
  .box.refuse{stroke:var(--destructive);stroke-width:1.5}
  .box.ghost{fill:none;stroke:var(--muted-foreground);stroke-dasharray:4 3;opacity:0.6}
  g.n{cursor:pointer}
  g.n:hover .box{stroke-width:2}
  g.n.on .box{stroke:var(--primary);stroke-width:2.5}
  .t{fill:var(--foreground);font-size:12px;font-family:var(--font-sans)}
  .t.b{font-weight:600}
  .t.m{fill:var(--muted-foreground);font-size:10.5px}
  .t.q{fill:var(--muted-foreground);font-size:10px;opacity:0.85}
  .t.mono{font-family:var(--font-mono);font-size:10.5px;fill:var(--muted-foreground)}
  .t.warn{fill:var(--warning)}
  .t.dim{fill:var(--muted-foreground);opacity:0.85}
  .e{stroke:var(--border);stroke-width:1.4;fill:none}
  .e.spine{stroke:var(--chart-1)}
  .e.taken{stroke:currentColor;stroke-width:2}
  .e.ghost{stroke:var(--muted-foreground);stroke-dasharray:5 4;opacity:0.55}
  .sep{stroke:var(--border);stroke-dasharray:3 3}
  .gapbar{fill:var(--warning)}
  .legend{display:flex;flex-wrap:wrap;gap:0.3rem 1rem;margin-top:0.5rem;
          color:var(--muted-foreground);font-size:0.72rem}
  .legend span{display:inline-flex;align-items:center;gap:0.3rem}
  .sw{width:0.9rem;height:0;border-top-width:2px;border-top-style:solid;display:inline-block}
  .detail{margin-top:0.6rem;border:1px solid var(--border);border-radius:var(--radius);
          background:var(--card);padding:0.6rem 0.75rem}
  .detail h3{margin:0 0 0.3rem;font-size:0.8rem;color:var(--primary)}
  .detail .src{font-family:var(--font-mono);font-size:0.68rem;
               color:var(--muted-foreground);margin-bottom:0.4rem}
  .detail dl{display:grid;grid-template-columns:auto 1fr;gap:0.2rem 0.7rem;margin:0}
  .detail dt{color:var(--muted-foreground);font-size:0.76rem}
  .detail dd{margin:0;font-size:0.8rem}
  .detail pre{margin:0.45rem 0 0;white-space:pre-wrap;overflow-wrap:anywhere;
    background:var(--code-background);color:var(--code-foreground);
    font-family:var(--font-mono);font-size:0.72rem;padding:0.45rem 0.55rem;
    border-radius:calc(var(--radius) / 1.5)}
  .detail .say{margin:0.45rem 0 0;font-size:0.8rem}
  .detail .gap{margin-top:0.45rem;border-left:2px solid var(--warning);
    padding:0.2rem 0.5rem;color:var(--muted-foreground);font-size:0.75rem}
</style></head>
<body><div class="wrap">
<svg id="g" viewBox="0 0 %(w)d %(h)d" role="img" aria-label="%(alt)s">
  <defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6"
    markerHeight="6" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="currentColor"/>
  </marker></defs>
%(body)s
</svg>
<div class="legend">
  <span><i class="sw" style="border-color:var(--chart-1)"></i>run &rarr; phase, from <code>tasks.phase</code></span>
  <span><i class="sw" style="border-color:var(--foreground)"></i>solid: the branch that was taken &mdash; green when allowed, red when refused</span>
  <span><i class="sw" style="border-color:var(--muted-foreground);border-top-style:dashed"></i>not taken &mdash; not a row in the database</span>
  <span><i class="sw" style="border-color:var(--warning)"></i>an attribution the store cannot carry</span>
</div>
<div class="detail" id="d"></div>
</div>
<script>
var D = %(detail)s;
function esc(s){ return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }
function show(k){
  var d = D[k]; if(!d) return;
  var g = document.querySelectorAll("g.n");
  for(var i=0;i<g.length;i++) g[i].classList.toggle("on", g[i].getAttribute("data-k") === k);
  var h = "<h3>" + esc(d.h) + "</h3><div class=\\"src\\">read from: " + esc(d.src) + "</div>";
  if(d.kv){ h += "<dl>"; for(var j=0;j<d.kv.length;j++)
      h += "<dt>" + esc(d.kv[j][0]) + "</dt><dd>" + esc(d.kv[j][1]) + "</dd>"; h += "</dl>"; }
  if(d.pre) h += "<pre>" + esc(d.pre) + "</pre>";
  if(d.say) h += "<p class=\\"say\\">" + d.say + "</p>";
  if(d.gapText) h += "<div class=\\"gap\\"><strong>not recorded</strong> &mdash; " + esc(d.gapText) + "</div>";
  document.getElementById("d").innerHTML = h;
}
var nodes = document.querySelectorAll("g.n");
for(var i=0;i<nodes.length;i++){
  (function(n){
    var k = n.getAttribute("data-k");
    n.addEventListener("click", function(){ show(k); });
    n.addEventListener("keydown", function(e){
      if(e.key === "Enter" || e.key === " "){ e.preventDefault(); show(k); } });
  })(nodes[i]);
}
show(%(open)s);
</script>
</body></html>
"""


def render(conn, run_id):
    data = views.path(conn, run_id)
    if data is None:
        raise SystemExit("no run %s in this store" % run_id)
    llm = views.llm(conn, run_id)
    # The scope is in the stored configuration and `views` does not lift it;
    # read here rather than widening the read model for one figure.
    row = conn.execute("SELECT config_json FROM runs WHERE id = ?",
                       (run_id,)).fetchone()
    try:
        campaign = (json.loads(row[0]) or {}).get("campaign") or {}
    except (TypeError, ValueError):
        campaign = {}
    data["scope_allow"] = campaign.get("scope_allow") or []

    height, body, detail = draw(data, llm)
    for key, entry in detail.items():
        gap_id = entry.pop("gap", None)
        if gap_id:
            entry["gapText"] = views.GAPS.get(gap_id, "").replace("`", "")
    # The knock, if there is one: the decision is what this figure is for.
    opens = [k for k in detail if k.startswith("k")] or ["run"]
    return _PAGE % {
        "title": "Campaign %s \u2014 steps, decisions, reasoning" % run_id,
        "w": PAGE, "h": height, "body": body,
        "alt": "Graph of campaign %s: the run, its phases, the tasks in each, "
               "the model calls each task spent, the gated action with its "
               "arithmetic and the operator's decision, and the findings the "
               "store holds against the run" % run_id,
        "detail": json.dumps(detail, ensure_ascii=False),
        "open": json.dumps(opens[0]),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True, help="the agent store")
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--out", required=True, help="HTML to write")
    args = parser.parse_args(argv)

    if not pathlib.Path(args.db).is_file():
        raise SystemExit("no such store: %s" % args.db)
    conn = sqlite3.connect("file:%s?mode=ro" % args.db, uri=True)
    conn.row_factory = sqlite3.Row
    page = render(conn, args.run)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print("wrote %s (%d bytes) for run %d of %s"
          % (out, len(page), args.run, args.db))
    return 0


if __name__ == "__main__":
    sys.exit(main())
