#!/usr/bin/env bash
# Build the documentation figures from a running stack, reproducibly.
#
# Everything here is real except which commands the model asks for: a real
# C2, a real beacon checked in from this host, the real agent service, the
# real safety tiers and expected-value gate. Only the model is scripted,
# over the `local` provider's ordinary HTTP path.
#
#   tools/capture_figures.sh            both figures
#   tools/capture_figures.sh tour       just the C2 tour
#   tools/capture_figures.sh agent      just the agent campaign
#   tools/capture_figures.sh stills     the same screens as PNG stills
#   tools/capture_figures.sh views      the three campaign-view stills
#   tools/capture_figures.sh views-gif  the same walk as a GIF
#   tools/capture_figures.sh graph      one campaign as a graph, from its rows
#   tools/capture_figures.sh canvas     the Graph tab, with two goals on it
#   tools/capture_figures.sh goals-gif  the goals reaching the campaign, as a GIF
#
# Why a script rather than a note: the order matters and two of the
# mistakes cost a capture run each.
#
#   * The beacon must be FRESH for every agent capture. A campaign restores
#     the beacon's interval when it ends -- to 300 seconds as shipped -- so
#     a second run against the same beacon waits five minutes per command
#     and looks like a hang. The demo config below shortens both the
#     campaign and the restore interval, and the beacon is restarted anyway.
#
#   * Sliver has to be off. With c2.sliver.enabled true the agent reports
#     itself unavailable, correctly: a Sliver-managed box never checks in to
#     the Raccoon server, so the agent would face an empty fleet.

set -euo pipefail

cd "$(dirname "$0")/.."

WHICH="${1:-both}"

# The canvas target takes its own work directory and its own ports.
# `cleanup` below kills by pattern *on the ports it was given*, so two
# targets sharing a port means one capture shutting down the other's
# stack -- which is exactly what happened once to a parallel session. The
# shipped ports stay what every other target has always used.
#
# GOAL_FTP is the number the scripted model names as `goal_id` when it
# dispatches, and it is a per-target value for one reason: the campaign
# refuses a goal that is not in its scope, so a target that sets no goal
# has to send `null` or its two dispatches come back as tool errors and
# the run does nothing. Only the canvas target writes goals, and it
# writes them before the campaign starts; `start_stack` empties the store
# first, so the first goal the board writes is id 1.
if [ "$WHICH" = "canvas" ] || [ "$WHICH" = "goals-gif" ]; then
  WORK="${CAPTURE_WORK:-/tmp/raccoon-figures-canvas}"
  C2_PORT="${C2_PORT:-18910}"
  AGENT_PORT="${AGENT_PORT:-18911}"
  MODEL_PORT="${MODEL_PORT:-18912}"
  GOAL_FTP="${GOAL_FTP:-1}"
else
  WORK="${CAPTURE_WORK:-/tmp/raccoon-figures}"
  C2_PORT="${C2_PORT:-18500}"
  AGENT_PORT="${AGENT_PORT:-18099}"
  MODEL_PORT="${MODEL_PORT:-18601}"
  GOAL_FTP="${GOAL_FTP:-null}"
fi
TOKEN="${C2_TOKEN:-demo-operator-token}"
WIDTH="${GIF_WIDTH:-1000}"
COLOURS="${GIF_COLOURS:-64}"

mkdir -p "$WORK"

# Substring matches, not -x: -x needs the pattern to be the whole command
# line, and every launch below carries further arguments, so -x never matched
# and a stale stack kept the ports -- a capture then measures a foreign
# process. Nor do the patterns start at "python3": a framework Python on
# macOS lists itself as .../Python.app/.../Python, so "python3 tools/..."
# is not in its command line either.
cleanup() {
  pkill -f "tools/demo_env.py --operator-port $C2_PORT " 2>/dev/null || true
  pkill -f "tools/scripted_model.py --port $MODEL_PORT " 2>/dev/null || true
  pkill -f "software.agent .*--bind-port $AGENT_PORT " 2>/dev/null || true
  # The tunnel server child, by the SOCKS range `demo_env --with-tunnel`
  # gives it and nothing else does. `demo_env` stops it on SIGTERM, so
  # this is for the run that was killed with -9: an orphan holding 19050
  # pushes the next capture's endpoint to 19051, which is a figure that
  # disagrees with every number in docs/TUNNEL.md. Matched on the range
  # rather than on `--bind-host`, which every tunnel server on this
  # machine carries -- including a real one belonging to somebody's
  # engagement.
  pkill -f "software.c2.tunnel .*--socks-port-first 19050 " 2>/dev/null || true
}
trap cleanup EXIT
cleanup
sleep 1

# The shipped config with Sliver off and both beacon intervals shortened.
# Written rather than committed: it differs from the shipped one only in
# ways that suit a figure, and a second config in the repo would be a
# second thing to keep true.
python3 - "$WORK/raccoon-demo.yaml" <<'PY'
import pathlib, re, sys
src = pathlib.Path("configs/raccoon.yaml").read_text()
lines = src.splitlines(keepends=True)
sliver = next(i for i, l in enumerate(lines) if l.strip() == "sliver:")
enabled = next(i for i in range(sliver, len(lines))
               if lines[i].strip() == "enabled: true")
lines[enabled] = lines[enabled].replace("true", "false")
out = "".join(lines)
for key, value in (("campaign_interval", 3), ("restore_interval", 3)):
    out, n = re.subn(r"(\n\s*%s:\s*)\d+" % key, r"\g<1>%d" % value, out, count=1)
    assert n == 1, key

# No fallback chain, and this is the one place that has to say why.
#
# This block used to inject `local / qwen2.5-coder` as a last link, so the
# service panel would have a chain to show. Measured on 2026-12-01, that
# cost the agent capture its two most important frames:
#
#   agent.log, line 2 of every run
#   "fallback 1 (local / qwen2.5-coder) is 'reduced' on its own, so this
#    run's highest phase is 4 and not 5"
#
# `config.phase_tier` takes the phase ceiling from the WEAKEST link the
# chain can reach, because phase 5 is exploitation and that is a boundary
# rather than a budget (software/agent/config.py:182). A `local` provider
# never reaches "full" on its model name alone, by design
# (llm/provider.py:443) -- so any chain this script can configure without
# an API key holds the run to phase 4, `set_phase(5)` is refused, the
# scripted exploitation is never proposed, and `agent_run.json` times out
# at the frame of the knock card: "timed out waiting for .ai-knock".
# Reproduced on this branch and on main at 2e228b1, five minutes each.
#
# `phase_tier`'s own docstring names the two honest levers -- "take the
# link out of the chain, or give it a model the tier system trusts". The
# second needs a key this capture does not have and must not invent, so
# the link comes out. The storyboard's service-panel frame says what the
# panel then shows instead, and nothing claims a chain that is not there.
pathlib.Path(sys.argv[1]).write_text(out)
print("  config: sliver off, intervals 3s, no fallback chain -> %s"
      % sys.argv[1])
PY

wait_for_http() {   # url, what
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null "$1"; then return 0; fi
    sleep 0.5
  done
  echo "timed out waiting for $2" >&2
  exit 1
}

start_stack() {
  rm -f "$WORK/agent.db"
  nohup python3 tools/scripted_model.py --port "$MODEL_PORT" \
      --script tools/storyboards/agent_run_script.json \
      --set BEACON_ID=raccoon-bandit \
      --set "GOAL_FTP=$GOAL_FTP" > "$WORK/model.log" 2>&1 &
  sleep 1
  RACCOON_TOKEN="$TOKEN" nohup python3 -m software.agent \
      -c "$WORK/raccoon-demo.yaml" \
      --provider local --model scripted \
      --base-url "http://127.0.0.1:$MODEL_PORT/v1" \
      --c2-url "http://127.0.0.1:$C2_PORT" \
      --bind-port "$AGENT_PORT" --db-path "$WORK/agent.db" \
      --capability-tier full --approval-timeout 900 \
      > "$WORK/agent.log" 2>&1 &
  sleep 1
  # `--with-tunnel` since 2026-12-02 as well, for the tunnel console's
  # two: it runs a real tunnel server child with a real endpoint dialled
  # in, and the console reads that server's own answer.
  # `--with-listeners` since 2026-12-02, for the listener console's two
  # frames. Without it this environment hands the panel a stand-in with no
  # supervisor behind it, so the console's table holds one row -- the team
  # server's own socket -- and its detail line reads "this deployment does
  # not manage listener or carrier processes". A figure of an empty
  # inventory says nothing about an inventory. It also gives the fleet
  # three more beacons, one per transport, which is what the dashboard and
  # the header's pills are for.
  AGENT_URL="http://127.0.0.1:$AGENT_PORT" nohup python3 tools/demo_env.py \
      --operator-port "$C2_PORT" --token "$TOKEN" --with-listeners \
      --with-tunnel \
      > "$WORK/c2.log" 2>&1 &

  wait_for_http "http://127.0.0.1:$C2_PORT/api/agents" "the C2"
  for _ in $(seq 1 60); do
    BEACON=$(grep -m1 '^beacon ' "$WORK/c2.log" | awk '{print $2}' || true)
    [ -n "${BEACON:-}" ] && break
    sleep 0.5
  done
  [ -n "${BEACON:-}" ] || { echo "the beacon never registered" >&2; exit 1; }
  echo "  stack: c2 :$C2_PORT  agent :$AGENT_PORT  beacon $BEACON"
}

build() {           # name, storyboard
  local name="$1" board="$2"
  rm -rf "$WORK/$name"
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard "$board" --out-dir "$WORK/$name" \
      --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" \
      --width 1440 --height 900 --scale 2
  python3 tools/make_gif.py --manifest "$WORK/$name/frames.txt" \
      --out "docs/screenshots/$name.gif" --width "$WIDTH" --colours "$COLOURS"
}

if [ "$WHICH" = "both" ] || [ "$WHICH" = "tour" ]; then
  echo "== C2 tour =="
  start_stack
  build c2_tour tools/storyboards/c2_tour.json
  cleanup
  sleep 1
fi

if [ "$WHICH" = "stills" ]; then
  # The same storyboard without the caption bar, written under the names
  # docs/C2_DEMO.md already references. Most of the stills it had were
  # window grabs -- Chrome's tab strip, the address bar reading
  # localhost:8443 -- which is what tools/capture_gui.py exists to avoid,
  # and none of them had the Automated Attack button because they predate
  # it. One storyboard rather than two, so the two cannot drift.
  echo "== stills =="
  start_stack
  rm -rf "$WORK/stills"
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard tools/storyboards/c2_tour.json \
      --out-dir "$WORK/stills" --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" \
      --no-captions --width 1440 --height 900 --scale 2
  echo "  wrote $(ls "$WORK/stills"/*.png | wc -l | tr -d ' ') stills to $WORK/stills"
  echo "  review them, then copy the ones you want into docs/screenshots/"
fi

if [ "$WHICH" = "both" ] || [ "$WHICH" = "agent" ]; then
  echo "== agent campaign =="
  # A fresh stack even when the tour just ran: the tour leaves panels open
  # and, more to the point, a finished campaign would have put this beacon
  # back to its restore interval.
  start_stack
  build agent_run tools/storyboards/agent_run.json
fi

if [ "$WHICH" = "views" ]; then
  # The three campaign views, as stills under the names docs/C2_DEMO.md
  # references. A separate target rather than more frames on agent_run:
  # that board ends at the knock, and two of these three frames are taken
  # *after* the run has finished and the manager has let go of it, which
  # is the property the views exist for and the one a GIF cannot show.
  #
  # Read from this run's own SQLite, through the service. Nothing here is
  # seeded: the tasks, the findings with their evidence and proof basis,
  # the knock with its EV arithmetic and the eighteen model calls are what
  # the campaign actually wrote.
  echo "== agent views =="
  start_stack
  rm -rf "$WORK/agent_views"
  # RUN_ID is 1 because start_stack deletes the store first, so the
  # campaign the board starts is the first run in it. Passed in rather
  # than assumed inside the board, which has no way to read it back.
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard tools/storyboards/agent_views.json \
      --out-dir "$WORK/agent_views" \
      --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" --set "RUN_ID=1" \
      --no-captions --width 1440 --height 900 --scale 2
  for shot in 38_agent_path 39_agent_findings 40_agent_llm; do
    cp "$WORK/agent_views/$shot.png" "docs/screenshots/$shot.png"
    echo "  wrote docs/screenshots/$shot.png"
  done
fi

if [ "$WHICH" = "views-gif" ]; then
  # The three views in motion, captioned, as a third GIF beside the tour and
  # the campaign. A separate board from `views` because the two want
  # different things: the stills are three screens with no caption bar, and
  # the GIF is a walk that ends twice -- once at the gate, and again in a
  # campaign the manager has already let go of.
  echo "== agent views, as a GIF =="
  start_stack
  rm -rf "$WORK/agent_views_gif"
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard tools/storyboards/agent_views_gif.json \
      --out-dir "$WORK/agent_views_gif" \
      --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" --set "RUN_ID=1" \
      --width 1440 --height 900 --scale 2
  python3 tools/make_gif.py --manifest "$WORK/agent_views_gif/frames.txt" \
      --out docs/screenshots/agent_views.gif \
      --width "$WIDTH" --colours "$COLOURS"
fi

if [ "$WHICH" = "graph" ]; then
  # One campaign as a graph, drawn from its own rows by
  # tools/campaign_graph.py and photographed. Not a frame of the GUI: the
  # Path tab draws the same rows as a tree of text, and what a figure can
  # add is the decision as a fork, with the branch that was taken solid and
  # the one that was not dashed.
  #
  # The run has to exist first, so this walks the same campaign the views
  # board walks and then reads the store the agent wrote.
  echo "== campaign graph =="
  start_stack
  rm -rf "$WORK/graph"
  mkdir -p "$WORK/graph"
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard tools/storyboards/agent_views.json \
      --out-dir "$WORK/graph/frames" \
      --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" --set "RUN_ID=1" \
      --no-captions --width 1440 --height 900 --scale 2
  python3 tools/campaign_graph.py --db "$WORK/agent.db" --run 1 \
      --out "$WORK/graph/graph.html"
  python3 tools/capture_gui.py --url "file://$WORK/graph/graph.html" \
      --out docs/screenshots/41_agent_campaign_graph.png \
      --width 1240 --height 1180 --scale 2 --sleep 1 --clip ".wrap" --pad 0
  echo "  wrote docs/screenshots/41_agent_campaign_graph.png"
fi

if [ "$WHICH" = "canvas" ]; then
  # The Graph tab, photographed with two goals on it: one met with a
  # citation and one open with none. A separate target from `views`
  # because this board does not stop at the three tabs -- it finishes the
  # run, writes the goals through the band an operator writes them in,
  # cites the finding it is reading, answers one goal, and only then opens
  # the canvas. Nothing is seeded: every card in the figure is a row that
  # campaign wrote, and both goals are rows this board wrote through the
  # service.
  #
  # Its own ports (18910/18911/18912) and its own work directory, set
  # above. The script shuts a stack down by pattern on the ports it was
  # given, so a shared port is a capture that can end somebody else's.
  echo "== the campaign canvas =="
  start_stack
  rm -rf "$WORK/agent_graph"
  # RUN_ID is 1 because start_stack deletes the store first, so the
  # campaign this board starts is the first run in it.
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard tools/storyboards/agent_graph.json \
      --out-dir "$WORK/agent_graph" \
      --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" --set "RUN_ID=1" \
      --no-captions --width 1440 --height 900 --scale 2
  cp "$WORK/agent_graph/42_agent_graph.png" \
     docs/screenshots/42_agent_graph.png
  echo "  wrote docs/screenshots/42_agent_graph.png"
fi

if [ "$WHICH" = "goals-gif" ]; then
  # The round the goals reach the campaign, in motion. A GIF rather than
  # stills because what it has to show is an *order*: the goals are
  # written before the run exists, so the brief can quote them and a task
  # can name one -- and a still of the finished canvas cannot say which
  # came first.
  #
  # Its own board rather than frames on `canvas`: that one is a single
  # photograph with no caption bar, and this walk has fifteen screens and
  # needs the captions to carry the one distinction the round is about.
  # It shares the canvas target's ports and work directory, because it
  # runs the same campaign with the same two goals written first.
  echo "== the goals reaching the campaign, as a GIF =="
  start_stack
  rm -rf "$WORK/agent_goals_gif"
  python3 tools/capture_sequence.py \
      --url "http://127.0.0.1:$C2_PORT/" \
      --storyboard tools/storyboards/agent_goals_gif.json \
      --out-dir "$WORK/agent_goals_gif" \
      --set "BEACON_ID=$BEACON" --set "TOKEN=$TOKEN" --set "RUN_ID=1" \
      --width 1440 --height 900 --scale 2
  python3 tools/make_gif.py --manifest "$WORK/agent_goals_gif/frames.txt" \
      --out docs/screenshots/agent_goals.gif \
      --width "$WIDTH" --colours "$COLOURS"
fi
