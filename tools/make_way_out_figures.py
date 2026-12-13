#!/usr/bin/env python3
"""Build `docs/figures/way_out_*.svg` from the code they describe.

    python3 tools/make_way_out_figures.py            write the figures
    python3 tools/make_way_out_figures.py --check    fail if they are stale

**Derived rather than drawn, for the reason every number in this
repository's documentation is derived.** The ladder's figure states when
each rung opens, and that is `points * p_success - coefficient * p_detect
> threshold` evaluated against the shipped defaults -- five numbers that
have each been changed during this feature's review. A figure with those
hours drawn into it by hand goes stale at the next change and says
nothing about it; this one is regenerated and `test_way_out_figures.py`
fails when the file on disk and the code disagree.

The three figures answer the three questions the prose is longest about:

  * `way_out_ladder.svg` -- what the rungs cost and when each becomes
    worth its price. The arithmetic is the design's backbone and it is
    hard to follow in sentences.
  * `way_out_stages.svg` -- which process does what, and that they meet
    over files in one directory rather than over a socket.
  * `way_out_rung4.svg` -- rung 4's six rules, which direction each one
    rewrites, and what holds them true against a kernel other things
    change.

Light and dark: each figure carries a `prefers-color-scheme` block, which
applies because a figure embedded in Markdown is its own document. No
font is named beyond the generic families, so it renders the same on a
machine that has none of this project's.
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "docs", "figures")

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# The style every figure shares. `currentColor` is not used: GitHub's
# Markdown renderer embeds a figure as an image, so it inherits nothing
# from the page and has to state its own colours.
_STYLE = """
  <style>
    .bg   { fill: #ffffff; }
    .box  { fill: #f6f8fa; stroke: #d0d7de; }
    .box2 { fill: #ffffff; stroke: #d0d7de; }
    .hot  { fill: #fff8c5; stroke: #d4a72c; }
    .t    { fill: #1f2328; font-family: system-ui, sans-serif; }
    .m    { fill: #656d76; font-family: system-ui, sans-serif; }
    .c    { fill: #1f2328; font-family: ui-monospace, monospace; }
    .line { stroke: #8c959f; fill: none; }
    .bar  { fill: #0969da; }
    .bar2 { fill: #bf3989; }
    @media (prefers-color-scheme: dark) {
      .bg   { fill: #0d1117; }
      .box  { fill: #161b22; stroke: #30363d; }
      .box2 { fill: #0d1117; stroke: #30363d; }
      .hot  { fill: #272115; stroke: #9e6a03; }
      .t    { fill: #e6edf3; }
      .m    { fill: #8b949e; }
      .c    { fill: #e6edf3; }
      .line { stroke: #6e7681; }
      .bar  { fill: #4493f8; }
      .bar2 { fill: #db61a2; }
    }
  </style>
"""


def _head(width, height, title, desc):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
        'width="%d" height="%d" role="img" aria-labelledby="t d">\n'
        '  <title id="t">%s</title>\n  <desc id="d">%s</desc>\n%s'
        '  <rect class="bg" width="%d" height="%d" rx="6"/>\n'
        % (width, height, width, height, title, desc, _STYLE, width, height))


def _text(x, y, s, cls="t", size=13, weight="normal", anchor="start"):
    return ('  <text class="%s" x="%g" y="%g" font-size="%g" '
            'font-weight="%s" text-anchor="%s">%s</text>\n'
            % (cls, x, y, size, weight, anchor, s))


def _box(x, y, w, h, cls="box", r=5):
    return ('  <rect class="%s" x="%g" y="%g" width="%g" height="%g" '
            'rx="%g"/>\n' % (cls, x, y, w, h, r))


def _rungs():
    """`[(rung, verbs, points, success, detect, opens_at_hour)]`.

    Read from `beacon.py`, which is the file the implant actually
    decides with -- not from the design spec and not from this page.
    """
    from software.c2 import beacon

    rows = beacon._WAY_OUT_ROWS
    row_of = beacon._WAY_OUT_ROW_OF
    rung_of = beacon._WAY_OUT_RUNG_OF
    defaults = beacon._WAY_OUT_DEFAULTS
    per_hour = float(defaults["points_per_hour"])
    cap = float(defaults["points_max"])
    coefficient = float(defaults["risk_coefficient"])
    threshold = float(defaults["ev_threshold"])

    verbs = {}
    for verb, rung in sorted(rung_of.items()):
        verbs.setdefault(rung, []).append(verb)

    out = []
    for rung in sorted(verbs):
        row = row_of.get(rung)
        if row is None:
            # Rung 1 is evidence only: three rows, four rungs.
            out.append((rung, verbs[rung], None, None, None, 0))
            continue
        points, success, detect = rows[row]
        hour = None
        for h in range(0, 241):
            if min(cap, h * per_hour) * success - coefficient * detect \
                    > threshold:
                hour = h
                break
        out.append((rung, verbs[rung], points, success, detect, hour))
    return out, coefficient, threshold, per_hour, cap


def ladder():
    """What each rung costs, and the hour it becomes worth its price."""
    rungs, coefficient, threshold, per_hour, cap = _rungs()
    width, row_h, top = 900, 78, 92
    height = top + row_h * len(rungs) + 76
    svg = _head(width, height, "The way out's ladder",
                "Four rungs in cost order with the expected-value gate "
                "that opens each one.")
    svg += _text(24, 34, "The ladder, in cost order", size=17,
                 weight="600")
    svg += _text(24, 56,
                 "ev = points &#215; p(success) &#8722; %g &#215; p(detect)"
                 "&#160;&#160;&#183;&#160;&#160;a rung opens when ev &gt; %g"
                 "&#160;&#160;&#183;&#160;&#160;points = min(%g, hours "
                 "&#215; %g)" % (coefficient, threshold, cap, per_hour),
                 cls="m", size=12)

    for i, (rung, verbs, points, success, detect, hour) in enumerate(rungs):
        y = top + i * row_h
        svg += _box(24, y, width - 48, row_h - 12,
                    "hot" if rung == 4 else "box")
        svg += _text(44, y + 27, "Rung %d" % rung, size=14, weight="600")
        svg += _text(44, y + 47, ", ".join(verbs), cls="c", size=12)
        if points is None:
            svg += _text(300, y + 27, "no row: evidence only, never gated",
                         cls="m", size=12)
            svg += _text(300, y + 47,
                         "reversible, and tried on every cycle",
                         cls="m", size=12)
            continue
        svg += _text(300, y + 27,
                     "p(success) %.2f&#160;&#160;&#183;&#160;&#160;"
                     "p(detect) %.2f" % (success, detect), size=12)
        # The bars make the two probabilities comparable at a glance,
        # which is the whole point of the ordering.
        svg += ('  <rect class="bar" x="%g" y="%g" width="%g" height="7" '
                'rx="3"/>\n' % (300, y + 36, 180 * success))
        svg += ('  <rect class="bar2" x="%g" y="%g" width="%g" height="7" '
                'rx="3"/>\n' % (300, y + 48, 180 * detect))
        svg += _text(540, y + 27,
                     "opens after %d h dark" % hour, size=13, weight="600")
        svg += _text(540, y + 47,
                     "%d points by then" % min(cap, hour * per_hour),
                     cls="m", size=12)
        if rung == 4:
            svg += _text(730, y + 27, "one-shot", size=12, weight="600")
            svg += _text(730, y + 47, "not reversible", cls="m", size=12)

    svg += _text(24, height - 44,
                 "A louder rung never opens before a quieter one: the "
                 "hours rise with p(detect), and that is the ordering, "
                 "not a list.", cls="m", size=12)
    svg += _text(24, height - 24,
                 "Evidence from the tap moves p(detect): 802.1X seen "
                 "raises it, a portal the host answered lowers it.",
                 cls="m", size=12)
    return svg + "</svg>\n"


def stages():
    """Who does what, and that the two processes meet over files."""
    from software.c2 import beacon

    age = beacon._WAY_OUT_DEFAULTS["document_max_age_seconds"]
    width, height = 900, 430
    svg = _head(width, height, "The way out's four stages",
                "Two processes meeting over files in one state "
                "directory.")
    svg += _text(24, 34, "Four stages, two processes, one directory",
                 size=17, weight="600")

    svg += _box(24, 56, 410, 150)
    svg += _text(44, 80, "The scout &#8212; its own process", size=14,
                 weight="600")
    svg += _text(44, 104, "taps the bridge, reads what the HOST proves",
                 cls="m", size=12)
    svg += _text(44, 126, "dot1x_seen &#183; portal_answered &#183; "
                 "proxy &#183; SSIDs", cls="c", size=12)
    svg += _text(44, 150, "publishes a document, refreshed every cycle",
                 cls="m", size=12)
    svg += _text(44, 172, "older than %d s &#8594; ignored, never trusted"
                 % age, cls="m", size=12)
    svg += _text(44, 194, "stage 4: a local model, off by default",
                 cls="m", size=12)

    svg += _box(466, 56, 410, 150)
    svg += _text(486, 80, "The beacon &#8212; the implant's own process",
                 size=14, weight="600")
    svg += _text(486, 104, "walks the ladder when the channel is gone",
                 cls="m", size=12)
    svg += _text(486, 126, "prices each rung, writes the trail",
                 cls="m", size=12)
    svg += _text(486, 150, "rung 4 writes a request and waits",
                 cls="m", size=12)
    svg += _text(486, 172, "stdlib only, served to a target as source",
                 cls="m", size=12)
    svg += _text(486, 194, "no repository import, Python 3.9",
                 cls="m", size=12)

    svg += _box(24, 232, 852, 86, "box2")
    svg += _text(44, 258, "The state directory &#8212; 0700, every file "
                 "0600", size=14, weight="600")
    svg += _text(44, 282,
                 "scout document &#183; borrow file &#183; stuck window "
                 "&#183; rung-4 request &#183; trail &#183; displaced "
                 "route &#183; dhclient lease", cls="c", size=12)
    svg += _text(44, 304,
                 "no socket between them: one writes, the other reads, "
                 "and a missing file is a decision", cls="m", size=12)

    # The arrows: scout -> directory -> beacon -> main.
    svg += '  <path class="line" d="M229 206 L229 232"/>\n'
    svg += '  <path class="line" d="M671 206 L671 232"/>\n'
    svg += _box(24, 344, 852, 62, "hot")
    svg += _text(44, 370, "The implant's main process", size=14,
                 weight="600")
    svg += _text(44, 392,
                 "polls the rung-4 request and starts nac_bypass &#8212; "
                 "a different process from the one that decided",
                 cls="m", size=12)
    svg += '  <path class="line" d="M450 318 L450 344"/>\n'
    return svg + "</svg>\n"


def rung4():
    """The six rules, which way each rewrites, and what holds them."""
    from software import nac_bypass

    every = nac_bypass._NAC_RECONCILE_EVERY
    width, height = 900, 420
    svg = _head(width, height, "Rung 4's six rules and its reconciler",
                "What the rung installs and what keeps it true.")
    svg += _text(24, 34, "Rung 4: six rules, and what holds them true",
                 size=17, weight="600")
    svg += _text(24, 56,
                 "The bridge keeps its OWN MAC. Nothing is written to "
                 "the host, and nothing shares its address.", cls="m",
                 size=12)

    rows = [
        ("outbound &#215;2", "ebtables -t nat POSTROUTING",
         "-s &lt;bridge MAC&gt; -o {port, bridge} &#8594; snat to the "
         "host's MAC"),
        ("ARP &#215;2", "arptables OUTPUT",
         "--opcode {request, reply} &#8594; mangle the sender to the "
         "host's MAC"),
        ("inbound &#215;2 per address", "ebtables -t nat PREROUTING",
         "-d &lt;host MAC&gt; --ip-dst &lt;an address this bridge holds"
         "&gt; &#8594; dnat back"),
    ]
    for i, (what, chain, how) in enumerate(rows):
        y = 80 + i * 66
        svg += _box(24, y, 852, 56)
        svg += _text(44, y + 23, what, size=13, weight="600")
        svg += _text(44, y + 43, chain, cls="c", size=12)
        svg += _text(330, y + 33, how, cls="m", size=12)

    svg += _box(24, 288, 852, 108, "hot")
    svg += _text(44, 314,
                 "The reconciler &#8212; every %d s, in the sequence's "
                 "own thread" % every, size=14, weight="600")
    svg += _text(44, 338,
                 "asks the KERNEL: which MAC the bridge wears, which "
                 "addresses it holds, which of these rules are in the "
                 "chains,", cls="m", size=12)
    svg += _text(44, 358,
                 "whether the default route is there &#8212; and makes "
                 "them agree. Nothing is remembered that can be asked.",
                 cls="m", size=12)
    svg += _text(44, 380,
                 "Because the boot re-randomises the bridge's MAC, "
                 "dhclient renews, addresses appear, and the watchdog "
                 "deletes the bridge.", cls="m", size=12)
    return svg + "</svg>\n"


FIGURES = {
    "way_out_ladder.svg": ladder,
    "way_out_stages.svg": stages,
    "way_out_rung4.svg": rung4,
}


def build():
    return {name: make() for name, make in sorted(FIGURES.items())}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if a figure on disk is stale")
    args = parser.parse_args()

    if not args.check:
        os.makedirs(OUT, exist_ok=True)
    stale = []
    for name, text in sorted(build().items()):
        path = os.path.join(OUT, name)
        if args.check:
            try:
                with open(path, "r") as handle:
                    if handle.read() == text:
                        continue
            except OSError:
                pass
            stale.append(name)
            continue
        with open(path, "w") as handle:
            handle.write(text)
        print("  wrote docs/figures/%s" % name)
    if stale:
        print("  stale, run tools/make_way_out_figures.py: %s"
              % ", ".join(stale))
        return 1
    if args.check:
        print("  the figures match the code")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
