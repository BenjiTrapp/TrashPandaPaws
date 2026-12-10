#!/usr/bin/env python3
"""What the operator interface is drawn with, read out of the page.

The 2026-12-01 re-skin (`docs/superpowers/specs/
2026-12-01-operator-shell-glass-look-design.md`) changed only how the page
looks. Three promises came with it, and each one is cheap to break by
accident on a later branch:

* the raccoon wallpaper is **visible** -- it was loaded and then covered by
  94 %-opaque panes for months, which is the defect this round began from,
  so "the file is still linked" is not the property; "the panes are
  translucent and blurred over it" is;
* every icon is **drawn in this repository** -- an emoji is painted by the
  host's emoji font in whatever colour that font chose, so the page's own
  red and its 11 px type had no say over about 150 glyphs;
* the sixteen agent actions are **four group menus**, each entry with a
  subtitle and a working shortcut, and the bar they sit in is still the
  element `static/agent.js` reaches into.

Everything here reads `server.py` or runs a function out of it in node.

Three readers elsewhere pinned the old spelling and have moved to the
property each was really after, each saying so in its own words:

* `test_listeners`, `test_the_header_has_the_button_between_generator_and_loot`
  -- was the entity `&#128225;`, now the antenna symbol and the sprite
  that carries it;
* `test_operator_shell`,
  `test_the_file_browsers_button_still_has_one_rule_and_a_background`
  -- was the literal `var(--bg2)`, now one rule and a background that
  `:root` defines;
* `test_tunnel_gui._rule` -- anchored each rule on the previous one's
  `}`, so a rule that acquired a comment above it stopped being found.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from software.c2 import server as server_mod

PAGE = server_mod._OPERATOR_HTML
STYLE = PAGE[PAGE.index("<style>") + len("<style>"):PAGE.index("</style>")]
# The page's own inline script, and the slice has to name it precisely.
# `PAGE.index("<script>")` finds the vendored terminal's tag in the head --
# `<script src="/static/xterm.js" defer>` -- whose own close tag follows
# immediately, so the first version of this line produced an EMPTY string
# and every reader of it passed by finding nothing. Anchored on the bare
# tag on its own line, and ending at the LAST close tag, because
# `agent.js` is pulled in by one more after it.
MARKUP = PAGE[PAGE.index("<body>"):PAGE.index("\n<script>\n")]
_SCRIPT_AT = PAGE.index("\n<script>\n") + len("\n<script>\n")
SCRIPT = PAGE[_SCRIPT_AT:PAGE.index("</script>", _SCRIPT_AT)]
assert len(SCRIPT) > 100000, "the script slice is %d bytes" % len(SCRIPT)
assert "<script" not in SCRIPT, "the slice ran past its own close tag"
STATIC = REPO / "software" / "c2" / "static"
AGENT_JS = (STATIC / "agent.js").read_text()
AGENT_CSS = (STATIC / "agent.css").read_text()


def _no_comments(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _blocks(css):
    """`(selector, body)` for every rule, descending into at-rules.

    A real parse, for the reason `test_operator_shell._css_blocks` gives:
    one regex that stops at the first `}` reads a rule nested in an
    `@media` as part of the at-rule's selector, so a declaration a test
    forbids goes green by being nested. And a regex that anchors each rule
    on the previous one's `}` cannot match consecutive rules at all --
    `re.finditer` does not overlap, so it finds every other rule. That
    one cost this file its first run.
    """
    out, i = [], 0
    while True:
        at = css.find("{", i)
        if at < 0:
            return out
        selector, depth, j = css[i:at].strip(), 0, at
        while j < len(css):
            if css[j] == "{":
                depth += 1
            elif css[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = css[at + 1:j]
        if selector.startswith("@") and "{" in body:
            out.extend(_blocks(body))
        else:
            out.append((selector, body))
        i = j + 1


def _rule(css, selector):
    """The body of every rule whose selector list names exactly this."""
    return [body for sel, body in _blocks(_no_comments(css))
            if selector in [part.strip() for part in sel.split(",")]]


def _root():
    found = re.search(r":root\{(.*?)\}", _no_comments(STYLE), re.S)
    assert found, "the page has no :root block"
    return found.group(1)


class TestTheWallpaperIsVisibleThroughThePanes(unittest.TestCase):
    """The background the whole look is over, and the proof it shows."""

    def test_the_wallpaper_is_still_the_background_and_still_shipped(self):
        # Two rules name `body`: `html,body` sets the type and the fallback
        # colour, and `body` on its own carries the picture. One of them
        # has to.
        bodies = [re.sub(r"\s+", "", b) for b in _rule(STYLE, "body")]
        self.assertTrue(bodies, "the page has no `body` rule at all")
        self.assertEqual(
            [b for b in bodies
             if "background-image:url('/static/wallpaper.jpg')" in b
             and "background-size:cover" in b and "center" in b],
            [b for b in bodies if "background-image" in b],
            "the wallpaper is no longer the body's background: %s" % bodies)
        self.assertTrue(any("background-image" in b for b in bodies),
                        "the body sets no background image")
        self.assertTrue((STATIC / "wallpaper.jpg").is_file(),
                        "the stylesheet links a wallpaper that is not here")

    def test_every_asset_the_page_loads_is_one_that_ships_with_it(self):
        """No CDN, no web font, no asset from anywhere but this repository.

        The look was rebuilt with 63 drawn icons, which is exactly the
        kind of change that reaches for an icon font or a sprite from a
        CDN. Nothing does -- but a reader cannot tell that from the
        absence of a line, so this enumerates what the page loads.

        Written as "every tag that loads" rather than "no remote host
        appears": the page legitimately NAMES remote hosts in its
        malleable-profile library -- the profiles mimic Slack, the jQuery
        CDN, Google and Outlook, which is the whole point of them -- and
        it carries two click-through documentation links. Those are data
        and navigation, not assets.
        """
        loads = re.findall(
            r'<(?:script|link|img)\b[^>]*?(?:src|href)="([^"]+)"', PAGE)
        # And what the script fetches without a tag. The pivot map's
        # team-server node draws the project's logo with `drawImage`, so
        # its source is an assignment and no element in the markup -- a
        # reader that only walked the tags would have let a CDN in there.
        loads += re.findall(r'\.src = "([^"]+)"', SCRIPT)
        self.assertTrue(loads, "nothing was parsed: the reader is broken")
        for url in loads:
            with self.subTest(url=url):
                self.assertTrue(
                    url.startswith("/"),
                    "the page loads %r from off the box" % url)
        # Each of them is served by this application, from a file that is
        # in the repository.
        served = {"/logo.gif": REPO / "static" / "logo.gif"}
        for url in loads:
            path = served.get(url) or (STATIC / url.split("/static/", 1)[-1]
                                       if url.startswith("/static/") else None)
            with self.subTest(url=url):
                self.assertIsNotNone(path, "%r is served by nothing" % url)
                self.assertTrue(path.is_file(), "%s is not in the tree" % path)
        # And the two scripts and two stylesheets it does load are the
        # vendored terminal and this project's own agent layer, nothing new.
        self.assertEqual(
            sorted(u for u in loads if u.endswith((".js", ".css"))),
            ["/static/agent.css", "/static/agent.js", "/static/xterm.css",
             "/static/xterm.js"])
        # Not vacuous for the assignment half either: the logo is fetched
        # that way and nowhere else.
        self.assertIn("/logo.gif", re.findall(r'\.src = "([^"]+)"', SCRIPT),
                      "the map no longer draws the logo, or it no longer "
                      "takes it from /logo.gif")
        for sheet in (AGENT_CSS, AGENT_JS):
            self.assertEqual(
                re.findall(r'(?:src|href|url\()\s*["\']?(https?://[^"\')\s]+)',
                           sheet), [])

    def test_nothing_else_is_fetched_by_the_stylesheet(self):
        # No CDN, no second image, no web font: the one `url()` in the
        # sheet is the wallpaper that ships beside it.
        urls = re.findall(r"url\((['\"]?)([^)'\"]+)\1\)", STYLE)
        self.assertEqual([u for _q, u in urls], ["/static/wallpaper.jpg"])
        for sheet in (STYLE, AGENT_CSS):
            self.assertNotIn("@import", sheet)
            self.assertNotIn("//fonts.", sheet)

    def test_the_panes_let_it_through(self):
        # The three surface tones, and the one number that decides whether
        # any of this is glass at all. Before this round --surface was
        # rgba(10,14,22,0.94): the wallpaper was behind it and invisible.
        root = _root()
        for name in ("--surface", "--surface2", "--sunken", "--raised",
                     "--glass", "--glass-strong", "--hair"):
            self.assertIn(name + ":", root, "%s is not defined" % name)
        # --raised is the one that may be nearly opaque, and :root says
        # why: a menu inside a blurred bar has no backdrop to blur.
        for name, ceiling in (("--surface", 0.75), ("--surface2", 0.85),
                              ("--sunken", 0.85), ("--raised", 0.98)):
            found = re.search(
                re.escape(name) + r":rgba\(\d+,\s*\d+,\s*\d+,\s*([\d.]+)\)",
                root)
            self.assertIsNotNone(found, "%s is not an rgba()" % name)
            self.assertLess(float(found.group(1)), ceiling,
                            "%s is opaque enough to hide the wallpaper, "
                            "which is what this round undid" % name)

    def test_the_blur_is_declared_once_and_the_panes_share_it(self):
        root = _root()
        self.assertIn("backdrop root", STYLE,
                      ":root no longer says why --raised is nearly opaque")
        self.assertRegex(root, r"--glass:[^;]*blur\(")
        self.assertRegex(root, r"--glass-strong:[^;]*blur\(")
        # Every pane that frames or carries content: each reads one of the
        # surface tones AND blurs what is behind it. A pane that only did
        # one of the two is the half-done case this names.
        panes = ("header", ".sidebar", ".agent-header", ".terminal",
                 ".side-panel-header", ".side-panel-body", ".toolbar",
                 ".toolbar > button", ".act-menu", ".nxc-menu", ".loot-panel",
                 ".c2pe-panel", ".burp-panel", ".c2pe-lib-panel", ".pcard",
                 ".settings-panel", ".notif-panel", ".srvlog-drawer",
                 ".tg-box", ".pivot-tooltip", ".opshell-card",
                 ".ac-dropdown", ".input-bar input")
        for selector in panes:
            with self.subTest(pane=selector):
                bodies = _rule(STYLE, selector)
                self.assertEqual(len(bodies), 1,
                                 "%s has %d rules" % (selector, len(bodies)))
                flat = re.sub(r"\s+", "", bodies[0])
                self.assertRegex(
                    flat, r"background:var\(--(?:surface2?|sunken|raised)\)",
                    "%s does not take a surface tone" % selector)
                self.assertIn("backdrop-filter:var(--glass", flat,
                              "%s is translucent without being glass"
                              % selector)

    def test_the_agent_layers_sheet_blurs_with_the_prefix_too(self):
        # agent.css is loaded after the page's own <style> and inherits
        # its :root, so it is the same material -- and the same Safari
        # 14.1 floor applies, where an unprefixed `backdrop-filter` does
        # nothing at all. `test_operator_shell` fences the inline sheet;
        # nothing fenced this one.
        blurred = 0
        for selector, body in _blocks(_no_comments(AGENT_CSS)):
            if "backdrop-filter:" not in body:
                continue
            blurred += 1
            self.assertIn("-webkit-backdrop-filter", body, selector)
            self.assertIn("var(--glass", body,
                          "%s blurs by its own number instead of the "
                          "page's one declaration" % selector)
        # Named, not counted. A floor of four was green with the
        # drawer's blur taken away, because five rules carried one --
        # found by mutation on 2026-12-01, which is the whole reason this
        # list exists.
        for selector in (".ai-pane", ".ai-drawer", ".ai-knock", ".ai-lost",
                         ".ai-sec"):
            with self.subTest(pane=selector):
                bodies = _rule(AGENT_CSS, selector)
                self.assertEqual(len(bodies), 1,
                                 "%s has %d rules" % (selector, len(bodies)))
                self.assertIn("backdrop-filter:var(--glass)",
                              re.sub(r"\s+", "", bodies[0]),
                              "%s is not glass" % selector)
        self.assertGreaterEqual(blurred, 5,
                                "only %d rules in agent.css are glass"
                                % blurred)
        # And it still does not redefine the palette it borrows.
        for inherited in ("--surface", "--sunken", "--glass", "--hair"):
            self.assertNotRegex(AGENT_CSS, re.escape(inherited) + r"\s*:",
                                "%s is redefined in agent.css" % inherited)

    def test_a_bare_button_in_a_row_has_no_rule_and_no_wearer(self):
        """Retired with its last wearer, on 2026-12-02.

        `.loot-item button:not([class])` was written on 2026-12-01 for
        three buttons that rendered the browser's default white box in a
        black dialog -- the Listeners panel's Stop/Start and the tunnel
        server block's. Both became consoles with their own `.lc-tools`
        bar, and the comment on the rule said what to do when that
        happened: a rule with no wearer goes with it.

        What is pinned now is the absence of both halves, so that a new
        bare button in a row is a visible gap rather than something a
        stale rule half-covers.
        """
        self.assertEqual(_rule(STYLE, ".loot-item button:not([class])"), [],
                         "the rule is back; so is a bare button in a row, "
                         "or the rule has no wearer again")
        self.assertEqual(_rule(STYLE, ".loot-item button"), [],
                         "a descendant selector (0,1,1) reaches every "
                         "button in the row, including the loot vault's "
                         "own .loot-dl (0,1,0)")
        self.assertTrue(_rule(STYLE, ".loot-dl"), ".loot-dl lost its rule")
        for found in re.finditer(r'class="loot-item"', PAGE):
            window = PAGE[found.start():found.start() + 900]
            bare = re.search(r"<button(?![^>]*class=)", window)
            with self.subTest(at=found.start()):
                self.assertIsNone(
                    bare, "a button with no class of its own is back in a "
                    ".loot-item row and nothing reaches it: %s"
                    % window[bare.start():bare.start() + 80] if bare else "")

    def test_the_headers_menus_open_over_the_working_area(self):
        """The header's dropdowns need a stacking level, not a bigger number.

        `header` carries `backdrop-filter`, and a `backdrop-filter` that
        is not `none` **creates a stacking context**. So the notification
        panel and the settings panel, which are `position:absolute` with
        `z-index:200` *inside* the header, cannot compete with anything
        outside it: their 200 is spent against each other. Against the
        page they are "the header", which was `position:static` with
        `z-index:auto` -- the same level as any positioned descendant of
        `.main`, with the tie broken by document order, and `.main` comes
        second. Measured in the browser on 2026-12-03 with
        `document.elementFromPoint` over an open settings panel: its top
        six pixels hit the panel and its middle hit `div.terminal`.

        So the header is given a level of its own, and the value is
        bounded on both sides by rules in this same sheet rather than
        chosen:

        * **above `.toolbar`**, which is the highest z-index inside
          `.main` that reaches this stacking context. `.act-menu` (120)
          and `.nxc-menu` (130) are higher numbers and do *not* reach it:
          they sit inside `.toolbar`, whose own `z-index:30` on a
          positioned element traps them. Measured the same day by walking
          every positioned element under `.main` and asking which of its
          ancestors create a context: the untrapped set was 1, 10 and 30.
        * **below `.toast-container`**, so a toast still lands on top of
          an open menu. Both occupy the top right corner, and a toast is
          how a failure reaches an operator who is looking at something
          else.

        **What this does not hold:** there is no browser here, so this
        reads the stylesheet. That the panel is actually on top at 1440px
        is what the measurement above showed and what re-measuring would
        show again.
        """
        head = _rule(STYLE, "header")
        self.assertEqual(len(head), 1, "header has no rule of its own")
        flat = re.sub(r"\s+", "", head[0])

        self.assertIn("backdrop-filter:var(--glass)", flat,
                      "the header no longer has the backdrop-filter this "
                      "rule exists because of; re-read the docstring "
                      "before keeping the z-index")
        self.assertIn("position:relative", flat,
                      "a z-index on a static element does nothing")
        found = re.search(r"z-index:(\d+)", flat)
        self.assertIsNotNone(found, "the header has no stacking level, so "
                                    "its menus paint under .main")
        header_z = int(found.group(1))

        def level(selector):
            bodies = _rule(STYLE, selector)
            self.assertEqual(len(bodies), 1, selector)
            at = re.search(r"z-index:\s*(\d+)", bodies[0])
            self.assertIsNotNone(at, "%s has no z-index" % selector)
            return int(at.group(1))

        self.assertGreater(header_z, level(".toolbar"),
                           "the agent toolbar still paints over the "
                           "header's menus")
        self.assertLess(header_z, level(".toast-container"),
                        "an open header menu now hides the toasts, which "
                        "share that corner")
        for above in ("#token-gate", ".srvlog-drawer", ".loot-overlay"):
            with self.subTest(must_cover_the_header=above):
                self.assertGreater(level(above), header_z)

    def test_the_headers_menus_are_the_only_thing_that_level_is_for(self):
        # The two panels keep their own numbers, which decide only which
        # of them wins against the other -- they are never open together,
        # and a future third menu in the header inherits the same level
        # for free.
        for selector in (".notif-panel", ".settings-panel"):
            with self.subTest(panel=selector):
                body = _rule(STYLE, selector)
                self.assertEqual(len(body), 1, selector)
                flat = re.sub(r"\s+", "", body[0])
                self.assertIn("position:absolute", flat)
                self.assertIn("z-index:200", flat)
        # And both are inside the header, which is what makes the
        # header's own level the thing that carries them.
        head = PAGE[PAGE.index("<header>"):PAGE.index("</header>")]
        for element in ('id="notif-panel"', 'id="settings-panel"'):
            with self.subTest(element=element):
                self.assertIn(element, head)
        # The claim this test is named for, which its body did not make:
        # level 50 serves ONLY the header. One rule in the whole sheet
        # carries it, and that rule is `header` -- a second element at
        # the same level would be a tie broken by document order, which
        # is the defect the docstring above measured with
        # `elementFromPoint` and is exactly what nobody would notice
        # until a panel painted half under something.
        at_fifty = sorted(
            selector.strip() for selector, body in _blocks(_no_comments(STYLE))
            if re.search(r"z-index:\s*50\s*(?:;|$)", body))

        self.assertEqual(at_fifty, ["header"],
                         "level 50 is not the header's alone any more: %s"
                         % at_fifty)

    def test_the_overlay_scrims_blur_the_page_behind_the_dialog(self):
        for selector in (".loot-overlay", ".c2pe-overlay", ".burp-overlay",
                         ".c2pe-lib-overlay", "#token-gate"):
            with self.subTest(scrim=selector):
                bodies = _rule(STYLE, selector)
                self.assertEqual(len(bodies), 1, selector)
                flat = re.sub(r"\s+", "", bodies[0])
                self.assertIn("backdrop-filter:var(--glass-strong)", flat)

    def test_the_scrim_under_the_panes_pays_for_their_translucency(self):
        # The darkening the 94 %-opaque panes used to do for themselves now
        # happens once, under all of them. Both stops are at least 0.5,
        # which is what the terminal's own glass was measured against.
        after = _rule(STYLE, "body::after")
        self.assertEqual(len(after), 1)
        stops = [float(x) for x in re.findall(
            r"rgba\(\d+,\d+,\d+,([\d.]+)\)", re.sub(r"\s+", "", after[0]))]
        self.assertEqual(len(stops), 2, "the scrim is no longer a gradient")
        for stop in stops:
            self.assertGreaterEqual(stop, 0.5, stops)

    def test_the_second_accent_is_the_berets_olive_and_has_one_job(self):
        root = _root()
        for name in ("--olive", "--olive-dim", "--olive-deep", "--olive-glow"):
            self.assertIn(name + ":", root, "%s is not defined" % name)
        # Its hue is the beret's, measured over static/logo.gif and
        # static/wallpaper.jpg: the dominant beret tone is #4a5a40, i.e.
        # hue 98. A "second accent" that drifted to teal or lime would
        # still pass a test that only asked for the name.
        for name in ("--olive", "--olive-dim", "--olive-deep"):
            value = re.search(re.escape(name) + r":#([0-9a-f]{6})", root)
            self.assertIsNotNone(value, name)
            red, green, blue = (int(value.group(1)[i:i + 2], 16)
                                for i in (0, 2, 4))
            self.assertGreater(green, red, "%s is not green-dominant" % name)
            self.assertGreater(green, blue, "%s is not green-dominant" % name)
            top, bottom = max(red, green, blue), min(red, green, blue)
            hue = 60 * (2 + (blue - red) / float(top - bottom))
            self.assertTrue(80 <= hue <= 115,
                            "%s is at hue %.0f, not the beret's ~98"
                            % (name, hue))
        # Red is still the lead: it is what the header, the prompt and
        # every panel title are, and the olive belongs to the action
        # groups and the menus they open.
        self.assertGreater(STYLE.count("var(--red"), STYLE.count("var(--olive"))
        for selector in (".act-menu", ".act-menu-head", ".act-item",
                         ".act-key"):
            self.assertTrue(_rule(STYLE, selector), selector)
        for selector in (".act-menu", ".act-menu-head"):
            self.assertIn("var(--olive", "".join(_rule(STYLE, selector)),
                          "%s does not wear the second accent" % selector)

    def test_no_pane_still_paints_the_flat_black_it_used_to(self):
        # Nine rules carried `background:rgba(0,0,0,0.3..0.6)` -- paint,
        # not glass. Shadows and scrims may still be black; a background
        # may not.
        for selector, body in _blocks(_no_comments(STYLE)):
            flat = re.sub(r"\s+", "", body)
            self.assertIsNone(
                re.search(r"background(?:-color)?:rgba\(0,0,0,", flat),
                "%s still paints flat black where the wallpaper should be"
                % selector.strip())

    def test_nor_does_an_inline_style_the_script_writes(self):
        # Page-wide, because the stylesheet is not where the last three
        # were: the beacon config panel styled its interval field and its
        # two selects in a `style=` attribute, which no CSS reader sees.
        offenders = [line.strip()[:90] for line in PAGE.splitlines()
                     if re.search(r"background:rgba\(0,\s*0,\s*0,", line)]
        self.assertEqual(offenders, [],
                         "an inline style still paints flat black: %s"
                         % offenders)


class TestTheIconsAreDrawnInThisRepository(unittest.TestCase):
    """One inline sprite, referenced everywhere, and no emoji left."""

    # The glyphs that stay type on purpose, with the reason each one does.
    TYPE_ON_PURPOSE = {
        "\u276f": "the shell prompt, in the input bar and .t-cmd::before",
        "\u2715": "the operator shell card's own control, a typed pair "
                  "with `_`; .opshell-ctl-min carries the measurement "
                  "that aligns the two",
        "\u2500": "box drawing, in the command reference",
        "\u2501": "box drawing, in the command reference",
        "\u2192": "an arrow in prose and in a symlink's `name -> target`",
        "\u2014": "an em dash in prose",
    }

    @classmethod
    def setUpClass(cls):
        cls.symbols = re.findall(r'<symbol id="i-([a-z0-9-]+)"', PAGE)

    def test_the_sprite_is_inline_and_fetches_nothing(self):
        self.assertGreaterEqual(len(self.symbols), 50,
                                "the sprite has shrunk to %d symbols"
                                % len(self.symbols))
        self.assertEqual(len(set(self.symbols)), len(self.symbols),
                         "a symbol id is defined twice")
        sprite = PAGE[PAGE.index('<svg id="icon-sprite"'):]
        sprite = sprite[:sprite.index("</svg>")]
        # The one URL allowed in it is the SVG namespace, which names a
        # namespace and fetches nothing; anything else would be an asset.
        body = sprite.replace('xmlns="http://www.w3.org/2000/svg"', "")
        for forbidden in ("<image", "xlink:href", "http://", "https://",
                          "url(", "@font-face"):
            self.assertNotIn(forbidden, body,
                             "the sprite reaches outside itself: %s"
                             % forbidden)
        # Hidden by size, not by display:none, and sized from font-size so
        # a caller changes an icon's size the way it changed an emoji's.
        self.assertIn("#icon-sprite{position:absolute;width:0;height:0",
                      re.sub(r"\s+", "", STYLE))
        ico = re.sub(r"\s+", "", _rule(STYLE, ".ico")[0])
        self.assertIn("width:1em", ico)
        self.assertIn("height:1em", ico)
        self.assertIn("stroke:currentColor", ico)

    def test_every_class_this_reskin_added_is_worn(self):
        """No rule written for a caller that never came.

        Bounded to the families this round introduced -- `.ico*` and
        `.act-*` -- because the sheet is full of classes composed at
        runtime (`'log-cat ' + cat`, `'sev-' + severity`, `pill('root')`)
        that a reader of literals cannot see. Within that bound the
        question is answerable, and the answer found `.ico-lg`: written
        "for sites that want them bigger", used by none.
        """
        nocom = _no_comments(STYLE)
        mine = set()
        for selector, _body in _blocks(nocom):
            for part in selector.split(","):
                mine |= {c for c in re.findall(r"\.([a-zA-Z][\w-]*)", part)
                         if c == "ico" or c.startswith(("ico-", "act-"))}
        self.assertGreaterEqual(len(mine), 6,
                                "only %s found; the reader has stopped "
                                "finding this round's classes" % sorted(mine))
        built = SCRIPT + MARKUP + AGENT_JS + AGENT_CSS
        unworn = sorted(c for c in mine
                        if not re.search(r'["\' ]%s["\' ]' % re.escape(c), built))
        self.assertEqual(unworn, [],
                         "classes with a rule and no wearer: %s" % unworn)

    def _referenced(self):
        # Comments stripped: two of them spell the reference shape as
        # `<use href="#i-name">`, which is documentation and not a
        # reference to a symbol called `name`.
        code = re.sub(r"<!--.*?-->", "", PAGE, flags=re.S)
        code = re.sub(r"^\s*//.*$", "", code, flags=re.M)
        names = set(re.findall(r'href="#i-([a-z0-9-]+)"', code))
        names |= set(re.findall(r"""\bico\(\s*["']([a-z0-9-]+)["']""", code))
        # The three maps that hold a sprite name rather than a glyph.
        fb = re.search(r"const FB_ICONS = \{(.*?)\};", PAGE, re.S)
        self.assertIsNotNone(fb, "FB_ICONS is gone")
        names |= set(re.findall(r':\s*"([a-z0-9-]+)"', fb.group(1)))
        names |= set(re.findall(r'\{name:"[^"]*",icon:"([a-z0-9-]+)"', PAGE))
        names |= set(re.findall(r'icon: "([a-z0-9-]+)"', PAGE))
        return names

    def test_every_reference_resolves_and_every_symbol_is_used(self):
        # Both directions. A `<use>` of a name nobody defined draws
        # nothing and says nothing about it, which is the failure mode a
        # sprite has and an emoji did not; a symbol nobody uses is 100
        # bytes of the page that cannot be seen to be wrong.
        referenced = self._referenced()
        self.assertEqual(sorted(referenced - set(self.symbols)), [],
                         "drawn from a symbol the sprite does not carry")
        self.assertEqual(sorted(set(self.symbols) - referenced), [],
                         "the sprite carries a symbol nothing draws")

    def test_the_icon_helper_reports_a_name_the_sprite_lacks(self):
        body = re.search(r"\nfunction ico\(.*?\n\}\n", PAGE, re.S)
        self.assertIsNotNone(body, "the page has no ico()")
        self.assertIn('document.getElementById("i-" + name)', body.group(0))
        self.assertIn("console.error", body.group(0))

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_icon_helper_runs(self):
        body = re.search(r"\nfunction ico\(.*?\n\}\n", PAGE, re.S).group(0)
        script = (
            "const have = new Set(['i-gem']);\n"
            "const said = [];\n"
            "const console = {error: m => said.push(m)};\n"
            "const document = {getElementById: id => have.has(id) ? {} : null};\n"
            "const _icoSaid = {};\nconst ICO_FALLBACK = 'warn';\n"
            "have.add('i-warn');\n" + body +
            "const out = [ico('gem'), ico('gem', 'act-caret'),"
            " ico('nope'), ico('nope')];\n"
            "console2 = 0;\n"
            "process.stdout.write(JSON.stringify({out, said}));\n")
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)
        self.assertEqual(got["out"][0],
                         '<svg class="ico" aria-hidden="true">'
                         '<use href="#i-gem"></use></svg>')
        self.assertIn('class="ico act-caret"', got["out"][1])
        # An unknown name is not drawn. It used to go into the href as it
        # came, which is how a beacon's file type could reach an
        # attribute; the warning triangle goes there instead.
        self.assertEqual(got["out"][2], got["out"][3])
        self.assertIn('href="#i-warn"', got["out"][2])
        self.assertNotIn("nope", got["out"][2])
        # Reported once per name, not once per call: these are drawn in
        # loops over a file listing.
        self.assertEqual(len(got["said"]), 1, got["said"])
        self.assertIn("i-nope", got["said"][0])

    def test_an_icon_only_button_still_has_a_name(self):
        """Replacing a glyph with `aria-hidden` SVG takes the name away.

        An emoji inside a button was its text content, so the button had
        an accessible name -- a poor one ("\u2715"), but a name, and a
        tooltip was never needed because the glyph read as a word. The
        sprite's `<svg aria-hidden="true">` contributes nothing, so 24
        buttons in this page went from a bad name to NO name on
        2026-12-01: every dialog's close, the file browser's up, reload,
        loot, download and view, the server log's refresh, the map's
        tooltip close, the settings and the drawer close.

        Each carries a `title` now, which names it for a screen reader
        and gives a pointer user the word the icon replaced. Counted, so
        the fence cannot be satisfied by deleting the buttons.
        """
        icon_only = re.compile(
            r"""<button([^>]*)>\s*(?:'\s*\+\s*)?(?:\$\{)?"""
            r"""ico\((?:'|")[a-z0-9-]+(?:'|")\)(?:\})?"""
            r"""(?:\s*\+\s*')?\s*</button>""")
        svg_only = re.compile(
            r'<button([^>]*)>\s*<svg class="ico"[^>]*>\s*'
            r'<use href="#i-[a-z0-9-]+"></use>\s*</svg>\s*</button>')
        found = ([m.group(1) for m in icon_only.finditer(PAGE)]
                 + [m.group(1) for m in svg_only.finditer(PAGE)])
        self.assertGreaterEqual(len(found), 30,
                                "only %d icon-only buttons were found, so "
                                "this reader has stopped finding them"
                                % len(found))
        nameless = [a.strip() for a in found
                    if "title=" not in a and "aria-label" not in a]
        self.assertEqual(nameless, [],
                         "%d icon-only buttons have no accessible name: %s"
                         % (len(nameless), nameless[:4]))

    def test_an_icon_name_never_comes_from_a_beacon_unchecked(self):
        """`fbIconFor`, and why a plain property read was not enough.

        Two call sites take the name from `FB_ICONS` keyed by the file
        type the beacon reported. A property read on an object literal
        walks `Object.prototype`, so `"type": "constructor"` answered
        with the Object constructor and
        `function Object() { [native code] }` was interpolated into an
        `href`. No quote can come out of `Object.prototype`, so nothing
        escaped the attribute -- but "there is no context in which a file
        name is code" is the rule this page is held to, and an attribute
        built out of a beacon's string is that shape.

        Two layers, because either alone leaves the other site open: the
        lookup is an own-property read, and `ico()` refuses a name that
        is not a sprite id and draws the warning triangle instead.
        """
        helper = re.search(r"\nfunction fbIconFor\(.*?\n\}\n", PAGE, re.S)
        self.assertIsNotNone(helper, "fbIconFor is gone")
        self.assertIn("Object.prototype.hasOwnProperty.call", helper.group(0))
        self.assertNotIn("FB_ICONS[f.type]", PAGE,
                         "a call site reads FB_ICONS directly again")
        self.assertEqual(PAGE.count("fbIconFor(f.type)"), 2,
                         "the two sites that draw a file's icon no longer "
                         "go through the checked lookup")
        body = re.search(r"\nfunction ico\(.*?\n\}\n", PAGE, re.S).group(0)
        self.assertIn("/^[a-z0-9-]+$/.test(name)", body,
                      "ico() does not check the shape of the name")
        self.assertIn("ICO_FALLBACK", body,
                      "ico() still draws an unknown name into the href")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_hostile_file_type_cannot_reach_the_markup(self):
        # The page's own two functions, run against the names that broke
        # the plain read.
        pieces = [re.search(r"\nconst FB_ICONS = \{.*?\n\};\n", PAGE, re.S),
                  re.search(r"\nfunction fbIconFor\(.*?\n\}\n", PAGE, re.S),
                  re.search(r"\nfunction ico\(.*?\n\}\n", PAGE, re.S)]
        for piece in pieces:
            self.assertIsNotNone(piece)
        hostile = ["constructor", "__proto__", "toString", "hasOwnProperty",
                   "valueOf", 'a"b', "", "../../x", "warn' onload='x"]
        script = (
            "const have = new Set(%s);\n"
            "const console = {error(){}};\n"
            "const document = {getElementById: id => have.has(id) ? {} : null};\n"
            "const _icoSaid = {};\n"
            % json.dumps(["i-" + n for n in self.symbols])
            + "".join(m.group(0) for m in pieces)
            + "const out = %s.map(t => ico(fbIconFor(t)));\n"
              "process.stdout.write(JSON.stringify(out));\n"
            % json.dumps(hostile))
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        for name, markup in zip(hostile, json.loads(done.stdout)):
            with self.subTest(type=name):
                self.assertRegex(
                    markup,
                    r'^<svg class="ico" aria-hidden="true">'
                    r'<use href="#i-[a-z0-9-]+"></use></svg>$',
                    "a beacon's file type reached the markup: %r" % markup)

    def test_no_markup_carries_an_unevaluated_template(self):
        """`${...}` in static markup is text, not a value.

        `_OPERATOR_HTML` is a raw Python string. A `${ico('plus')}` inside
        a JavaScript template literal is a call; the same thing in the
        page's own `<body>` is five characters of punctuation and a
        function name, served to the browser as they stand. The console's
        New listener button read `${ico('plus')} New listener` for exactly
        as long as it took to look at the figure it was in -- found on
        2026-12-02 by reading the still rather than the source.
        """
        self.assertNotIn("${", MARKUP,
                         "static markup carries a template expression, "
                         "which the browser shows as text")

    def test_no_emoji_is_left_in_the_page(self):
        emoji = re.compile(
            r"&#(?:1[0-9]{4}|9[0-9]{3}|8[0-9]{3});"
            r"|\\u\{[0-9A-Fa-f]{4,5}\}"
            r"|[\U0001F000-\U0001FAFF\u2190-\u2BFF\uFE0F]")
        offenders = {}
        for number, line in enumerate(PAGE.splitlines(), 1):
            for hit in emoji.findall(line):
                if hit in self.TYPE_ON_PURPOSE:
                    continue
                if hit.startswith("&#"):
                    char = chr(int(hit[2:-1]))
                    if char in self.TYPE_ON_PURPOSE:
                        continue
                offenders.setdefault(hit, []).append(number)
        self.assertEqual(offenders, {},
                         "glyphs the host's emoji font would paint, at "
                         "lines %s -- every icon is drawn in the sprite, "
                         "and the few that stay type are listed in "
                         "TYPE_ON_PURPOSE with the reason"
                         % {k: v[:4] for k, v in offenders.items()})

    def test_the_glyphs_that_stay_type_are_still_there_and_still_explained(self):
        # The exception list is only honest while each entry is in use:
        # an allow-list that outlives its glyph permits the next emoji in
        # that spot.
        self.assertIn("content:'\u276f '", STYLE)
        self.assertIn("&#10095;", PAGE)
        self.assertIn(".opshell-ctl-min", STYLE)
        self.assertIn("&#10005;", PAGE)


class TestTheAgentActionsAreFourGroups(unittest.TestCase):
    """Sixteen actions, four menus, and the bar another file reaches into."""

    # Every function the flat sixteen-button bar called, as it called it.
    WAS = [
        "openFileBrowser()", "triggerUpload()", "promptDownload()",
        "quickCmd('shell','whoami','whoami')", "quickCmd('shell','id','id')",
        "quickCmd('shell','uname -a','sysinfo')", "showProcs()",
        "runAvEnum()", "showNetstat()", "showBeaconConfig()",
        "showPivotMap()", "showImpacketMenu(", "showRdpDialog()",
        "showLootViewer()", "showAgentLog()", "showHelp()",
    ]

    @classmethod
    def setUpClass(cls):
        found = re.search(r"const ACT_GROUPS = \[(.*?)\n\];", PAGE, re.S)
        assert found, "the page has no ACT_GROUPS"
        cls.source = found.group(0)
        cls.keys = re.findall(r'\{key: "([a-z]+)", label: "([A-Za-z /]+)"',
                              cls.source)
        cls.items = re.findall(
            r'\{icon: "([a-z0-9-]+)", label: "([^"]+)", key: "([a-z])",\n'
            r'\s*sub: "([^"]+)",\n\s*act: "([^"]+)"\}', cls.source)

    def test_the_bar_is_still_the_element_the_agent_layer_reaches_into(self):
        # static/agent.js appends its button to `#content .toolbar` and
        # inserts its stream after it, by `parentNode ===` identity. A
        # re-skin that renamed or re-parented this box would take that
        # file's two mount points with it and nothing in this page would
        # fail.
        self.assertIn('<div class="toolbar">${actGroupBar()}</div>', PAGE)
        wrap = PAGE[PAGE.index('<div class="terminal-wrap">'):]
        wrap = wrap[:wrap.index('<div class="terminal-split">')]
        self.assertIn('<div class="toolbar">', wrap,
                      "the action bar is no longer the first child of "
                      ".terminal-wrap")
        self.assertIn('document.querySelector("#content .toolbar")', AGENT_JS)

    def test_there_are_four_groups_holding_sixteen_entries(self):
        self.assertEqual([k for k, _l in self.keys],
                         ["files", "recon", "lateral", "beacon"])
        self.assertEqual(len(self.items), 16,
                         "%d entries parsed out of ACT_GROUPS" % len(self.items))

    def test_every_entry_says_what_it_does_and_which_key_reaches_it(self):
        seen = {}
        for icon, label, key, sub, act in self.items:
            with self.subTest(label=label):
                self.assertIn('<symbol id="i-%s"' % icon, PAGE,
                              "%s draws a symbol the sprite lacks" % label)
                self.assertGreater(len(sub), 20,
                                   "%r is not a sentence" % sub)
                self.assertNotIn(label.lower(), sub.lower(),
                                 "%r only repeats the label" % sub)
                self.assertNotIn(key, seen,
                                 "Alt+%s is %s and also %s"
                                 % (key.upper(), seen.get(key), label))
                seen[key] = label
                self.assertTrue(act.startswith("actClose()")
                                or "actClose(" in act,
                                "%s does not close the menu it was "
                                "picked from" % label)

    def test_the_sixteen_actions_are_the_ones_the_flat_bar_had(self):
        acts = " | ".join(act for *_rest, act in self.items)
        for call in self.WAS:
            with self.subTest(call=call):
                self.assertIn(call, acts,
                              "%s is no longer reachable from the bar" % call)

    def test_impacket_is_handed_the_toolbars_own_button(self):
        # showImpacketMenu positions its menu inside btn.parentElement and
        # writes that element's `position`. Handed an entry of the group
        # menu it would overwrite that menu's absolute placement -- and
        # the group menu is gone by then anyway, so there would be nothing
        # to hang it on.
        act = [a for *_r, a in self.items if "showImpacketMenu" in a]
        self.assertEqual(len(act), 1, act)
        self.assertIn("showImpacketMenu(actClose('lateral'))", act[0])
        anchor = re.search(r"\nfunction actAnchor\(.*?\n\}\n", PAGE, re.S)
        self.assertIsNotNone(anchor, "actAnchor is gone")
        self.assertIn('.toolbar [data-act-group="', anchor.group(0))

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_bar_and_a_menu_are_built(self):
        env = r"""
const made = [];
class El {
  constructor(tag){
    this.tagName = (tag||'div').toUpperCase();
    this.id = ''; this.className = ''; this.children = []; this.style = {};
    this._html = ''; this.offsetLeft = 120; this.clientWidth = 900;
    this.offsetWidth = 300;
    this._cls = new Set();
    this.classList = {
      add: c => this._cls.add(c), remove: c => this._cls.delete(c),
      contains: c => this._cls.has(c),
    };
  }
  set innerHTML(v){ this._html = String(v); }
  get innerHTML(){ return this._html; }
  appendChild(c){ this.children.push(c); c.parentElement = this; return c; }
  remove(){}
  querySelectorAll(sel){
    const want = sel.replace('.', '');
    return (this._html.match(new RegExp('class="' + want + '"', 'g')) || [])
      .map(() => new El('button'));
  }
}
const bar = new El('div');
const anchor = new El('button');
anchor.parentElement = bar;
// The two lookups actClose() makes have to answer, or the menu is never
// taken down and the button keeps its `open` class -- in which case the
// next showActionGroup() toggles shut instead of opening, and only every
// other group is ever built. That is what the first version of this
// harness did, and it reported as "12 != 16".
let liveMenu = null;
const document = {
  createElement: tag => {
    const e = new El(tag);
    made.push(e);
    return e;
  },
  getElementById: id => {
    if(id.indexOf('i-') === 0) return new El('symbol');
    if(id === 'act-menu') return liveMenu;
    return null;
  },
  querySelector: sel => (sel.indexOf('data-act-group') >= 0 ? anchor
                         : (sel.indexOf('toolbar') >= 0 ? bar : null)),
  querySelectorAll: sel => (sel === '.act-group.open'
                            && anchor.classList.contains('open')
                            ? [anchor] : []),
  addEventListener: () => {},
  removeEventListener: () => {},
};
const _icoSaid = {};
"""
        pieces = [re.search(r"\nfunction %s\(.*?\n\}\n" % name, PAGE, re.S)
                  for name in ("ico", "actGroupBar", "actAnchor", "actClose",
                               "showActionGroup")]
        for name, piece in zip(("ico", "actGroupBar", "actAnchor", "actClose",
                                "showActionGroup"), pieces):
            self.assertIsNotNone(piece, "%s is gone from the page" % name)
        script = (env + "let _actCloser = null;\n" + self.source + "\n"
                  + "".join(p.group(0) for p in pieces) + r"""
const groups = ACT_GROUPS.map(g => g.key);
const bars = actGroupBar();
const menus = {};
for(const key of groups){
  showActionGroup(key, anchor);
  liveMenu = made[made.length - 1];
  menus[key] = liveMenu.innerHTML;
  actClose();
  if(anchor.classList.contains('open'))
    throw new Error('actClose left ' + key + ' open');
  liveMenu = null;
}
process.stdout.write(JSON.stringify({bars, menus, groups}));
""")
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr[-1500:])
        got = json.loads(done.stdout)
        # Four group buttons, each with its own key, icon and a chevron.
        for key in got["groups"]:
            self.assertIn('data-act-group="%s"' % key, got["bars"])
        self.assertEqual(got["bars"].count("act-caret"), 4)
        self.assertEqual(got["bars"].count('class="act-group"'), 4)
        # And every entry, drawn: label, subtitle, shortcut, icon.
        total = 0
        for key, html in got["menus"].items():
            with self.subTest(group=key):
                self.assertIn("act-menu-head", html)
                count = html.count('class="act-item"')
                self.assertGreater(count, 0, key)
                self.assertEqual(html.count('class="act-sub"'), count)
                self.assertEqual(html.count('class="act-key"'), count)
                self.assertEqual(html.count("Alt+"), count)
                self.assertEqual(html.count('<use href="#i-'), count + 1)
                total += count
        self.assertEqual(total, 16)


class TestTheKeyboardFlowsAreUnchanged(unittest.TestCase):
    """The shortcuts are additive. Typing a command is untouched."""

    def test_the_command_line_still_branches_on_exactly_its_own_keys(self):
        body = re.search(r"\nfunction handleInputKey\(.*?\n\}\n", PAGE,
                         re.S).group(0)
        self.assertEqual(sorted(set(re.findall(r'e\.key==="(\w+)"', body))),
                         ["ArrowDown", "ArrowUp", "Enter", "Escape", "Tab"])
        for forbidden in ("altKey", "ctrlKey", "metaKey"):
            self.assertNotIn(forbidden, body,
                             "the command line now looks at %s" % forbidden)

    def test_the_token_prompt_still_submits_on_enter(self):
        self.assertIn("onkeydown=\"if(event.key==='Enter') submitToken()\"",
                      PAGE)

    def test_the_only_global_key_listener_is_the_alt_chord(self):
        listeners = re.findall(
            r'document\.addEventListener\("keydown", (.*?)\n\}\);', PAGE, re.S)
        self.assertEqual(len(listeners), 1,
                         "%d document keydown listeners" % len(listeners))
        body = listeners[0]
        first = [line.strip() for line in body.splitlines() if line.strip()][1]
        self.assertEqual(
            first, "if(!e.altKey || e.ctrlKey || e.metaKey) return;",
            "the global listener looks at a key before ruling out "
            "everything but a bare Alt chord")
        self.assertIn("if(!selectedAgent) return;", body,
                      "a shortcut fires with no agent selected")
        self.assertIn("e.preventDefault()", body,
                      "Alt+F would put a `\u0192` on the command line")
        # Both spellings: with Alt held, macOS reports e.key as the
        # character the chord types and the others report the letter.
        self.assertIn("e.code", body)
        self.assertIn("e.key", body)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_bare_letter_and_a_modified_chord_are_told_apart(self):
        listener = re.search(
            r'document\.addEventListener\("keydown", (function\(e\)\{.*?\n\})\);',
            PAGE, re.S)
        self.assertIsNotNone(listener, "the Alt listener is gone")
        groups = re.search(r"const ACT_GROUPS = \[(.*?)\n\];", PAGE, re.S)
        script = (groups.group(0) + "\n"
                  + "let selectedAgent = 'raccoon-1';\n"
                  + "const ran = [];\n"
                  + "function actRun(g, k){ ran.push(g + ':' + k); }\n"
                  + "function actClose(){}\n"
                  + "const handler = " + listener.group(1) + ";\n" + r"""
function press(o){
  const stopped = [];
  handler(Object.assign({preventDefault(){ stopped.push(1); }}, o));
  return stopped.length;
}
const out = {
  altLetter: [press({altKey: true, key: 'p', code: 'KeyP'}), ran.slice()],
};
ran.length = 0;
out.altMacGlyph = [press({altKey: true, key: '\u0192', code: 'KeyF'}), ran.slice()];
ran.length = 0;
out.bare = [press({altKey: false, key: 'p', code: 'KeyP'}), ran.slice()];
ran.length = 0;
out.withCtrl = [press({altKey: true, ctrlKey: true, key: 'p', code: 'KeyP'}), ran.slice()];
ran.length = 0;
out.withMeta = [press({altKey: true, metaKey: true, key: 'p', code: 'KeyP'}), ran.slice()];
ran.length = 0;
out.unbound = [press({altKey: true, key: 'q', code: 'KeyQ'}), ran.slice()];
ran.length = 0;
selectedAgent = null;
out.noAgent = [press({altKey: true, key: 'p', code: 'KeyP'}), ran.slice()];
process.stdout.write(JSON.stringify(out));
""")
        done = subprocess.run(["node", "-e", script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr[-1500:])
        got = json.loads(done.stdout)
        self.assertEqual(got["altLetter"], [1, ["recon:p"]])
        # macOS: Alt+F arrives as the character the chord would type.
        self.assertEqual(got["altMacGlyph"], [1, ["files:f"]])
        for case in ("bare", "withCtrl", "withMeta", "unbound", "noAgent"):
            with self.subTest(case=case):
                self.assertEqual(got[case], [0, []],
                                 "%s was taken for a shortcut" % case)


class TestNoHandlerInThePageIsOrphaned(unittest.TestCase):
    """Every inline handler names something that exists.

    The re-skin rewrote about 150 markup sites. A handler left pointing at
    a function that was renamed or dropped fails silently -- the button is
    there, it is styled, and clicking it writes to a console nobody has
    open. Nothing else in the suite walks the handlers.
    """

    # Globals a handler may legitimately reach that this project does not
    # declare: the DOM, and what the page's own scope hands it.
    BUILT_IN = {
        "Object", "Array", "String", "Number", "Boolean", "Math", "JSON",
        "Date", "Set", "Map", "RegExp", "parseInt", "parseFloat", "isNaN",
        "alert", "confirm", "prompt", "setTimeout", "setInterval",
        "clearTimeout", "clearInterval", "encodeURIComponent",
        "decodeURIComponent", "fetch", "require", "event", "if", "for",
        "while", "return", "function", "catch", "switch", "typeof",
        # CSS inside a style assignment, e.g.
        # onmouseover="this.style.color='var(--red)'".
        "var",
    }

    @staticmethod
    def _declared(*sources):
        names = set()
        for text in sources:
            names |= set(re.findall(
                r"\n(?:async )?function ([A-Za-z_$][\w$]*)\(", text))
            names |= set(re.findall(
                r"\n(?:const|let|var) ([A-Za-z_$][\w$]*) = (?:async )?"
                r"(?:function|\()", text))
        return names

    def test_every_inline_handler_resolves(self):
        declared = self._declared(PAGE, AGENT_JS) | self.BUILT_IN
        missing = {}
        for attribute, code in re.findall(r'\bon([a-z]+)="([^"]*)"', PAGE):
            for name in re.findall(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(",
                                   code):
                if name in declared:
                    continue
                missing.setdefault(name, set()).add("on" + attribute)
        self.assertEqual(missing, {},
                         "inline handlers call something nothing defines: %s"
                         % {k: sorted(v) for k, v in missing.items()})

    def test_the_handlers_the_page_builds_resolve_too(self):
        # The markup the script composes carries handlers as string
        # literals, so the attribute scan above cannot see them: this
        # looks for the same shape inside the JavaScript.
        declared = self._declared(PAGE, AGENT_JS) | self.BUILT_IN
        missing = {}
        # Two shapes. The markup-like one, `onclick="fn()"` inside a
        # string the script composes; and ACT_GROUPS' `act:` field, which
        # is where the sixteen agent actions keep theirs -- a handler the
        # first version of this reader could not see, so a typo in one of
        # the sixteen was invisible here. Checked by putting one in.
        handlers = re.findall(r"\bon[a-z]+=\\?[\"']([^\"'\\]{3,200}?)\\?[\"']",
                              SCRIPT)
        handlers += re.findall(r'act: "([^"]+)"', SCRIPT)
        self.assertGreaterEqual(
            len(re.findall(r'act: "([^"]+)"', SCRIPT)), 16,
            "fewer than sixteen act: handlers were found")
        for code in handlers:
            for name in re.findall(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(",
                                   code):
                if name in declared:
                    continue
                missing.setdefault(name, 0)
                missing[name] += 1
        self.assertEqual(missing, {},
                         "composed handlers call something nothing defines: "
                         "%s" % missing)
        # Not vacuous: this test was green for a day on an empty SCRIPT.
        self.assertGreater(len(handlers), 40,
                           "only %d composed handlers were found, so little "
                           "was checked" % len(handlers))

    def test_the_scan_is_not_vacuous(self):
        # It has to find the handlers before it can clear them.
        found = re.findall(r'\bon([a-z]+)="([^"]*)"', PAGE)
        self.assertGreater(len(found), 40, len(found))
        self.assertIn("showBeaconGen", " ".join(c for _a, c in found))
        self.assertIn("ico", self._declared(PAGE))


class TestTheStoryboardsStillFindWhatTheyReachFor(unittest.TestCase):
    """The capture is reproducible only while the page answers the boards.

    `tools/capture_figures.sh` drives the GUI from
    `tools/storyboards/*.json`: each step runs JavaScript against the page
    and waits for a selector. A renamed class or a dropped function turns
    into a 30-second timeout hours later, with the failure reported as the
    step after the one that broke.
    """

    BOARDS = ("c2_tour.json", "agent_run.json", "agent_views.json",
              "agent_views_gif.json", "agent_graph.json",
              "agent_goals_gif.json")
    # Classes and ids the capture creates or the agent layer owns.
    NOT_THE_PAGES = {"capture-caption", "ai-btn", "ai-form", "ai-tags",
                     "ai-phase", "ai-drawer", "ai-knock", "ai-detail",
                     "toast"}

    @classmethod
    def setUpClass(cls):
        cls.boards = {name: json.loads(
            (REPO / "tools" / "storyboards" / name).read_text())
            for name in cls.BOARDS}

    def _selector_lists(self, step):
        """Every selector list a step depends on finding something with.

        A `wait` is either a bare selector list or a JavaScript
        expression; in the second case the selectors are the strings it
        hands to `querySelector`/`querySelectorAll`, and so are a `js`
        step's. Reading `[.#]name` out of the whole expression instead
        picks up `h4.scrollIntoView` as a class, which is what the first
        version did.
        """
        out = []
        wait = step.get("wait")
        if wait and not re.search(r"[(){}=!]", wait):
            out.append(wait)
        for expression in (wait, step.get("js")):
            if not expression:
                continue
            out.extend(re.findall(
                r"""querySelectorAll?\(\s*['"]([^'"]+)['"]""", expression))
            out.extend(re.findall(
                r"""\.closest\(\s*['"]([^'"]+)['"]""", expression))
        return out

    def test_every_selector_a_step_waits_for_exists_in_the_page(self):
        haystack = PAGE + AGENT_JS + AGENT_CSS
        checked = 0
        for name, board in self.boards.items():
            for index, step in enumerate(board, 1):
                for selectors in self._selector_lists(step):
                    # A list is satisfied by one branch: step 3 of the
                    # tour waits for `.agent-item, .agent-card, #agents`
                    # and the page has only ever had the middle one.
                    branches = [b.strip() for b in selectors.split(",")]
                    tokens = [t for branch in branches
                              for t in re.findall(r"[.#]([a-zA-Z][\w-]*)",
                                                  branch)]
                    if not tokens:
                        continue
                    checked += 1
                    present = [t for t in tokens
                               if t in haystack or t in self.NOT_THE_PAGES]
                    with self.subTest(board=name, step=index, sel=selectors):
                        self.assertTrue(
                            present,
                            "step %d of %s waits for %r and the page has "
                            "none of %s" % (index, name, selectors, tokens))
        self.assertGreater(checked, 25,
                           "only %d selector lists were read: the reader "
                           "has stopped finding them" % checked)

    def test_every_function_a_step_calls_exists_in_the_page(self):
        declared = TestNoHandlerInThePageIsOrphaned._declared(PAGE, AGENT_JS)
        declared |= TestNoHandlerInThePageIsOrphaned.BUILT_IN
        declared |= {"KeyboardEvent", "Element", "sessionStorage", "location",
                     "window", "document", "setTimeout", "e", "i", "b", "d",
                     "h4", "row", "st", "t",
                     # `Event`, beside `KeyboardEvent`: the views board
                     # sets a triage by writing a select's value and
                     # firing its change listener, which is a plain
                     # Event. A board that reached for a keyboard event
                     # to do it would be lying about what it does.
                     "Event", "card", "sel",
                     # `MouseEvent`, for the same reason: a card on the
                     # canvas answers a real click, so the two boards
                     # that open one dispatch a mouse event rather than
                     # calling a handler by name.
                     "MouseEvent"}
        missing = {}
        for name, board in self.boards.items():
            for index, step in enumerate(board, 1):
                for call in re.findall(
                        r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(",
                        step.get("js") or ""):
                    if call in declared:
                        continue
                    missing.setdefault(call, []).append("%s:%d" % (name, index))
        self.assertEqual(missing, {},
                         "a storyboard calls something the page does not "
                         "define: %s" % missing)

    def test_the_capture_starts_the_listeners_its_frames_need(self):
        """Two frames show an inventory, so there has to be one.

        Without `--with-listeners` this environment hands the panel a
        stand-in with no supervisor behind it: the console's table holds
        one row, the server's own socket, and its detail line reads "this
        deployment does not manage listener or carrier processes". Found
        on 2026-12-02 by looking at the still rather than at the exit
        code.
        """
        script = (REPO / "tools" / "capture_figures.sh").read_text()
        launch = re.search(r"python3 tools/demo_env\.py.*?2>&1 &", script,
                           re.S)
        self.assertIsNotNone(launch, "the capture no longer starts the "
                                     "demo environment")
        self.assertIn("--with-listeners", launch.group(0))

    def test_the_capture_configures_no_chain_that_lowers_the_phase_ceiling(self):
        """The trap that cost `agent_run.gif` two frames.

        `tools/capture_figures.sh` used to inject a fallback link into the
        demo config -- `local / qwen2.5-coder` -- so the service panel
        would have a chain to show. `config.phase_tier` takes a run's
        phase ceiling from the **weakest** link the chain can reach,
        because phase 5 is exploitation and that is a boundary rather
        than a budget; and `llm/provider.capability_tier` never lets a
        `local` provider reach "full" on a model name alone. So the run
        was held to phase 4, the scripted exploitation was never
        proposed, no approval was ever created, and the capture died at
        the knock frame with "timed out waiting for .ai-knock" -- on this
        branch and on main alike.

        The link is gone. This is the fence: whatever chain the capture
        configures, the storyboard asks for a phase-5 frame, so the chain
        must not hold the run below it.
        """
        from software.agent import config as agent_config
        from software.agent.llm import provider as llm_provider

        # The config the capture actually writes, produced by running the
        # script's own block and read back with the agent's own loader --
        # not by pattern-matching the shell source. The first version did
        # that, and a mutation that put the fallback back through a
        # different spelling walked straight past it; found on
        # 2026-12-01 by putting it back.
        script = (REPO / "tools" / "capture_figures.sh").read_text()
        block = re.search(
            r"python3 - \"\$WORK/raccoon-demo\.yaml\" <<'PY'\n(.*?)\nPY\n",
            script, re.S)
        self.assertIsNotNone(block, "the capture no longer writes a config")
        with tempfile.TemporaryDirectory() as tmp:
            written = Path(tmp) / "raccoon-demo.yaml"
            done = subprocess.run(
                [sys.executable, "-", str(written)],
                input=block.group(1), capture_output=True, text=True,
                cwd=str(REPO), timeout=60)
            self.assertEqual(done.returncode, 0,
                             "the capture's config block failed:\n%s"
                             % done.stderr[-800:])
            self.assertTrue(written.is_file(), "no config was written")
            # The same flags the capture starts the agent with, read
            # out of the script so this cannot drift from it: the tier
            # is a command-line override there, not a YAML key, and a
            # fence that loaded the YAML alone measured phase 4 for a
            # config whose run is allowed phase 5.
            launch = re.search(r"python3 -m software\.agent\b(.*?)> \"",
                               script, re.S)
            self.assertIsNotNone(launch, "the capture no longer starts the agent")
            flags = launch.group(1)
            argv = []
            for flag in ("provider", "model", "capability-tier"):
                found = re.search(r"--%s\s+(\S+)" % flag, flags)
                self.assertIsNotNone(
                    found, "the capture passes no --%s" % flag)
                argv += ["--%s" % flag, found.group(1).strip('"')]
            cfg = agent_config.load(argv=argv, yaml_path=str(written),
                                    env={"AGENT_API_KEY": "sk-not-used"})
        ceiling = llm_provider.TIER_LIMITS[agent_config.phase_tier(cfg)]
        self.assertEqual(
            ceiling["max_phase"], 5,
            "the config the capture writes holds a campaign to phase %d; "
            "%s is what lowered it, and agent_run.json asks for a phase-5 "
            "frame" % (ceiling["max_phase"],
                       agent_config.phase_tier_source(cfg) or "its own tier"))
        for number, link in enumerate(cfg.fallbacks or (), 1):
            with self.subTest(link="%s / %s" % (link.provider, link.model)):
                tier = llm_provider.capability_tier(link.model, link.provider)
                self.assertEqual(
                    llm_provider.TIER_LIMITS[tier]["max_phase"], 5,
                    "fallback %d is %s / %s, tier %r, which holds the run "
                    "to phase %d" % (number, link.provider, link.model, tier,
                                     llm_provider.TIER_LIMITS[tier]["max_phase"]))
        # Not vacuous in the other direction either: the ceiling the
        # capture needs is the one the storyboard asks for.
        board = json.dumps(self.boards["agent_run.json"])
        self.assertIn("ai-knock", board,
                      "the agent storyboard no longer waits for the knock "
                      "card, so this fence guards nothing")
        self.assertIn("Phase 5", board)
        self.assertEqual(
            llm_provider.TIER_LIMITS["full"]["max_phase"], 5,
            "phase 5 is no longer the top phase; this fence names it")
        self.assertTrue(hasattr(agent_config, "phase_tier"),
                        "config.phase_tier is gone, so the ceiling comes "
                        "from somewhere this fence does not read")
        self.assertTrue(hasattr(agent_config, "phase_tier_source"),
                        "phase_tier_source is gone, so a refusal can no "
                        "longer name the link that caused it")

    def test_the_service_panel_frame_does_not_claim_a_chain(self):
        # The caption and the note moved with the link. A frame that still
        # promised "the fallback chain behind it" would be a caption the
        # capture cannot keep.
        panel = [s for s in self.boards["agent_run.json"]
                 if "service panel" in (s.get("caption") or "")]
        self.assertEqual(len(panel), 1, panel)
        caption = panel[0]["caption"]
        self.assertNotIn("chain", caption.lower(),
                         "the caption claims a chain the capture does not "
                         "configure: %r" % caption)
        self.assertIn("phase ceiling", caption.lower())
        self.assertIn("capture_figures.sh", panel[0]["note"],
                      "the note does not say where the reason is written")

    def test_the_tour_still_shoots_the_figures_the_documentation_names(self):
        shot = [step["name"] for step in self.boards["c2_tour.json"]
                if step.get("shoot", True) and step.get("name")]
        # 26 since 2026-12-02: the listener console and its create form,
        # then the tunnel console and its create form. The number is
        # written down rather than derived because the README's badge
        # counts the figures in `docs/screenshots` and `test_docs` holds
        # those two against each other -- so a frame added here and not
        # shot, or shot and not committed, has to fail somewhere, and
        # this is the somewhere.
        self.assertEqual(len(shot), 26,
                         "%d named frames, and the documentation's figure "
                         "count is built from this list" % len(shot))
        self.assertEqual(len(set(shot)), len(shot), "a frame name repeats")
        for expected in ("25_listener_console", "26_listener_new",
                         "27_tunnel_console", "28_tunnel_new"):
            with self.subTest(frame=expected):
                self.assertIn(expected, shot)
        # The frame that shows what this round is about: no other step in
        # the tour opens a group menu.
        terminal = [step for step in self.boards["c2_tour.json"]
                    if step.get("name") == "04_terminal"]
        self.assertEqual(len(terminal), 1)
        self.assertIn("showActionGroup", terminal[0]["js"])
        self.assertEqual(terminal[0]["wait"], "#act-menu")


class TestEveryDialogSpeaksTheSameLanguage(unittest.TestCase):
    """The surface language, read off the page instead of off a list.

    `test_the_blur_is_declared_once_and_the_panes_share_it` names 23
    panes by hand. That held the day it was written and cannot hold a
    dialog added after it: a new overlay is simply absent from the list,
    so the promise goes quiet rather than red -- and "side panels and
    every overlay share the glass vocabulary" is a promise about *all* of
    them. These read their subject out of the page.

    Both found something on 2026-12-05, which is why they are shaped as a
    scan and not as a longer list:

    * `.tc-note` -- two notes in the tunnel console wore a class no rule
      draws, so they rendered at the panel's own size and colour while
      the listener console's identical note, `.lc-note`, is 10 px and
      yellow. One of the two says why no tunnel server is running and
      the other that stopping it drops every endpoint at once: the two
      lines in that console an operator most needs to notice, in the one
      console where they were quietest. The tunnel console already
      borrows `.lc-new`, `.lc-actions`, `.lc-primary` and `.lc-two` from
      its sibling, so the note borrows `.lc-note` too -- one rule for one
      thing, rather than a second that can drift from it.
    * `.bgen-proto-note` -- the beacon generator's protocol line carried
      an unstyled class and an inline `style=` holding its size, colour
      and margin. The class is the page's; the attribute is not, and no
      re-skin can reach a declaration the stylesheet never sees.
    """

    # A class in this page is lowercase with dashes. A token ending in a
    # dash is the static half of a concatenation -- `class="sev-" + level`
    # -- and not a class anything wears.
    _NAME = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

    @classmethod
    def _worn(cls):
        """Every class the page writes into markup, with a line to find it.

        Each attribute is truncated at the first quote, `$` or `+`: past
        one of those the attribute is JavaScript and not markup, so
        `class="lc-dot ' + worst + '"` wears `lc-dot` and the variable
        beside it is not a class. Without that the scan reports `worst`,
        `cls` and a bare `'` and nobody reads it twice.
        """
        worn = {}
        found = list(re.finditer(r'class="([^"<>]*)"', PAGE))
        found += list(re.finditer(r'className\s*=\s*"([^"]*)"', PAGE))
        for attribute in found:
            static = re.split(r"['\"$+]", attribute.group(1))[0]
            for token in static.split():
                if cls._NAME.match(token):
                    worn.setdefault(
                        token, PAGE[:attribute.start()].count("\n") + 1)
        return worn

    @staticmethod
    def _styled():
        return set(re.findall(r"\.([a-z][a-z0-9-]*)",
                              _no_comments(STYLE) + _no_comments(AGENT_CSS)))

    @staticmethod
    def _handles():
        """Classes a script reaches for, which need no rule of their own.

        `.tc-new` is the honest case: `showTunnelNew` puts it on a panel
        that `loot-panel lc-new` already draws, purely so
        `querySelector(".tc-new")` can find that panel again. A handle is
        not a lapse in the language, and demanding a rule for one would
        invite an empty rule written to silence a test.
        """
        reach = r'(?:querySelector(?:All)?|closest)\("\.([a-z][a-z0-9-]*)'
        handles = set(re.findall(reach, SCRIPT))
        handles |= set(re.findall(reach, AGENT_JS))
        handles |= set(re.findall(
            r'getElementsByClassName\("([a-z][a-z0-9-]*)"', SCRIPT))
        return handles

    def test_every_class_the_page_wears_is_one_the_sheets_draw(self):
        worn, styled, handles = self._worn(), self._styled(), self._handles()
        orphans = {name: line for name, line in worn.items()
                   if name not in styled and name not in handles}
        self.assertEqual(
            orphans, {},
            "a class is worn that no rule draws and no script reaches, so "
            "whatever wears it falls out of the page's language: %s"
            % ", ".join(".%s (line %d)" % (name, line)
                        for name, line in sorted(orphans.items())))

    def test_the_class_scan_reads_the_whole_page(self):
        """Non-vacuity, in both directions.

        A scan that found nothing, or that counted JavaScript as markup,
        would pass the test above for the wrong reason.
        """
        worn = self._worn()
        self.assertGreater(len(worn), 250,
                           "the scan found only %d classes, so it is no "
                           "longer reading the page" % len(worn))
        # One pane from each family the objective names, so a slice that
        # stopped early fails here rather than passing quietly. The
        # tunnel console is named by `tc-facts`, the strip beside the
        # note that moved to `lc-note` on 2026-12-05.
        for pane in ("pcard", "loot-panel", "c2pe-panel", "burp-panel",
                     "lc-note", "nxc-note", "side-panel", "act-menu",
                     "agent-header", "bgen-proto-note", "tc-facts"):
            with self.subTest(pane=pane):
                self.assertIn(pane, worn)
        # And the concatenation junk stays out: each of these appears in
        # a `class="..."` attribute beside a `+`, and none is a class.
        for junk in ("sev-", "t-", "worst", "cls"):
            with self.subTest(junk=junk):
                self.assertNotIn(junk, worn)

    def test_nothing_floats_above_the_page_without_being_glass(self):
        # What floats and is not a pane, each with the reason it is here.
        not_a_pane = {
            "body::after": "the scrim itself -- one gradient under every "
                           "pane, which is what pays for their translucency",
            ".toast-container": "a positioning frame that paints nothing "
                                "and takes no pointer; `.toast` inside it "
                                "is the glass",
        }
        floating = [(selector, body)
                    for selector, body in _blocks(_no_comments(STYLE))
                    if "position:fixed" in re.sub(r"\s+", "", body)]
        self.assertGreaterEqual(
            len(floating), 6,
            "only %d rules float, so this is no longer finding the "
            "overlays" % len(floating))
        for selector, body in floating:
            if selector in not_a_pane:
                continue
            with self.subTest(overlay=selector):
                # The lookbehind matters: `-webkit-backdrop-filter:
                # var(--glass-strong)` contains the unprefixed spelling
                # as a substring, so a plain `assertIn` passed a rule
                # that had lost its unprefixed declaration -- found by
                # taking the blur off `.loot-overlay` on 2026-12-05 and
                # watching this stay green. The prefixed form beside it
                # is `test_operator_shell`'s, page-wide.
                self.assertRegex(
                    re.sub(r"\s+", "", body),
                    r"(?<!-)backdrop-filter:var\(--glass",
                    "%s floats over the page without blurring it, so an "
                    "overlay was added outside the glass language"
                    % selector)
        for named in not_a_pane:
            self.assertIn(named, [selector for selector, _ in floating],
                          "%s no longer floats, so its exemption here is "
                          "stale" % named)

    def test_the_tick_boxes_and_sliders_are_drawn_and_not_the_browsers(self):
        """Read off `02_beacon_generator.png` on 2026-12-05.

        The dialog is darkened glass, and in the middle of it sat four
        white boxes and a light grey slider track: Chrome's own controls,
        painted by the browser in the browser's colours, which is the
        same defect `test_a_bare_button_in_a_row_has_no_rule_and_no_wearer`
        retired for three buttons a month earlier. It was not three
        controls but **thirty-two** -- 27 tick boxes and 5 radios across
        the beacon generator, the Responder, RelayKing and RDP dialogs,
        the Burp import, the listener and tunnel create forms and the
        settings panel -- and the whole page said about them only
        `accent-color`, which tints a box once it is ticked and leaves an
        unticked one as light as the browser drew it.

        One rule for all of them rather than a rule per dialog: a tick box
        is a tick box, and the reason this went unseen for a month is that
        nothing owned them centrally.
        """
        style = _no_comments(STYLE)
        # The union of every rule whose selector is exactly this control.
        # The count is not the property: `input[type="radio"]` has a
        # second rule of its own for its round shape, and demanding one
        # rule would be a test about how the sheet is arranged rather
        # than about what the control looks like.
        for control in ('input[type="checkbox"]', 'input[type="radio"]'):
            with self.subTest(control=control):
                worn = [body for selector, body in _blocks(style)
                        if control in [part.strip()
                                       for part in selector.split(",")]]
                self.assertTrue(worn, "%s is drawn by nothing" % control)
                flat = re.sub(r"\s+", "", "".join(worn))
                self.assertIn("-webkit-appearance:none", flat,
                              "%s is still the browser's control on the "
                              "Safari 14.1 floor" % control)
                self.assertRegex(flat, r"(?<!-)appearance:none")
                self.assertRegex(
                    flat, r"background:var\(--(?:surface2?|sunken)\)",
                    "%s does not take a surface tone, so it is a hole in "
                    "the glass" % control)
                self.assertIn("var(--hair)", flat,
                              "%s has no edge, so it is invisible until "
                              "ticked" % control)
        # Ticked, it is the lead colour. Red, because a tick box is not
        # one of the four action groups -- the olive has that one job.
        ticked = [body for selector, body in _blocks(style)
                  if selector.replace(" ", "").startswith(
                      'input[type="checkbox"]:checked')]
        self.assertTrue(ticked, "a ticked box is drawn by nothing")
        self.assertIn("var(--red", re.sub(r"\s+", "", ticked[0]))
        # The slider, whose track was the lightest thing in the dialog.
        track = [body for selector, body in _blocks(style)
                 if "::-webkit-slider-runnable-track" in selector]
        self.assertTrue(track, "the range track is still the browser's")
        self.assertRegex(re.sub(r"\s+", "", track[0]),
                         r"background:(?:var\(--|linear-gradient)")
        thumb = [body for selector, body in _blocks(style)
                 if "::-webkit-slider-thumb" in selector]
        self.assertTrue(thumb, "the range thumb is still the browser's")
        self.assertIn("var(--red", re.sub(r"\s+", "", thumb[0]))

    def test_no_third_accent_slipped_in_beside_the_red_and_the_olive(self):
        # `--cyan` reached the page exactly once, as the accent-color of
        # the beacon generator's HTTPS tick box, with `#00b4d8` as its own
        # fallback -- a colour `:root` never defined, on the one control
        # an operator ticks first. Red leads and the olive is the second
        # accent; a third that appears on one checkbox is not a decision,
        # it is a leftover.
        self.assertNotIn("--cyan", PAGE,
                         "a third accent is back in the page")
        # Page-wide, not just the stylesheet: the beacon config panel had
        # `accent-color:var(--red)` in a `style=` attribute on its jitter
        # slider, where no stylesheet reader would ever meet it. Comments
        # stripped first -- the block that explains why `accent-color` is
        # not enough names it four times, and a scan over the raw source
        # fires on the prose stating the rule.
        source = _no_comments(PAGE)
        self.assertNotIn("accent-color", source,
                         "accent-color only tints a ticked box and leaves "
                         "an unticked one the browser's; the controls are "
                         "drawn now")

    def test_the_custom_command_field_is_not_squeezed_to_nothing(self):
        """Read off `16_nxc.png`, and measured in Chrome.

        The NetExec and Impacket menus each end in a row holding a field
        for a command of your own and a Run button. `.nxc-menu button`
        sets `width:100%`, which is right for the menu's entries -- they
        are full-width rows -- and in this one row the button is a flex
        item, so 100 % becomes its flex base size. `.nxc-custom button`
        then said `flex-shrink:0`, so it refused to give any of that back.

        Measured in Chrome with exactly these rules: a 268 px row, a
        **14 px** field and a 244 px button. The field was 14 pixels
        wide in both dialogs the objective names, and the figure has
        shown it as a small dark square beside the word Run since the
        menu was built. With `width:auto` on the button: a 196 px field
        and a 44 px button.

        The fence is on the declaration because the suite has no layout
        engine; the measurement is in this docstring and in the figure.
        """
        rules = [body for selector, body in _blocks(_no_comments(STYLE))
                 if selector.strip() == ".nxc-custom button"]
        self.assertTrue(rules, "the Run button has no rule of its own")
        flat = re.sub(r"\s+", "", "".join(rules))
        self.assertIn("width:auto", flat,
                      "the Run button still takes `width:100%` from "
                      "`.nxc-menu button` as its flex base, which leaves "
                      "the field beside it 14px wide")
        # And the rule it has to beat is still there, so this is not
        # guarding against a cascade that has gone away.
        menu = [body for selector, body in _blocks(_no_comments(STYLE))
                if selector.strip() == ".nxc-menu button"]
        self.assertTrue(menu)
        self.assertIn("width:100%", re.sub(r"\s+", "", menu[0]),
                      "`.nxc-menu button` no longer claims the full row, "
                      "so this guard is stale and should be retired")

    def test_drawing_the_controls_took_no_focus_ring_away(self):
        """`appearance:none` must not come with `outline:none`.

        The page has three rules that delete a focus ring already, and
        they are a known debt with a plan of their own. Adding a fourth
        while re-drawing thirty-two controls would make the keyboard
        route to a tick box invisible, which is a regression hidden
        inside a re-skin.
        """
        style = _no_comments(STYLE)
        for selector, body in _blocks(style):
            if not re.search(r'input\[type="(?:checkbox|radio|range)"\]',
                             selector):
                continue
            with self.subTest(rule=selector.strip()[:60]):
                self.assertNotIn("outline:none",
                                 re.sub(r"\s+", "", body),
                                 "this control's focus ring is deleted")


class TestTheCanvasBringsNothingWithIt(unittest.TestCase):
    """The fifth tab draws a graph, and the page's asset list is unchanged.

    `test_nothing_is_fetched_from_off_the_box` above asserts the four-asset
    list as an equality, which is the fence; this says the same thing from
    the canvas's side, because a graph is exactly the feature a library
    gets pulled in for. Inline SVG and the sheet's own palette instead.
    """

    def test_the_canvas_adds_no_asset_and_no_font(self):
        self.assertIn("svgEl", AGENT_JS, "the canvas is gone, so this "
                                         "fence guards nothing")
        for forbidden in ("<script src", "@font-face", "requirejs", "d3.",
                          "cytoscape", "vis-network", "mermaid",
                          "elkjs", "dagre"):
            self.assertNotIn(forbidden, AGENT_JS)
            self.assertNotIn(forbidden, AGENT_CSS)

    def test_the_canvas_is_svg_rather_than_a_second_canvas_element(self):
        # The pivot map is this page's canvas element and stays the only
        # one: these cards are several lines of text that have to be
        # clickable, selectable and reachable by a screen reader.
        self.assertIn("createElementNS", AGENT_JS)
        self.assertNotIn("getContext(", AGENT_JS)

    def test_the_canvas_takes_its_colours_from_the_sheets_own_palette(self):
        rules = _no_comments(AGENT_CSS)
        at = rules.index(".ai-g-wrap")
        canvas = rules[at:]
        # Every colour past that point is a variable or an rgba of one of
        # the palette's own values; no new named accent is introduced.
        for name in re.findall(r"--([a-z][a-z0-9-]*)", canvas):
            self.assertIn("--%s:" % name, STYLE + AGENT_CSS,
                          "the canvas reads --%s, which nothing declares"
                          % name)


class TestAToastCanBeClickedAway(unittest.TestCase):
    """Six agents checking in is six toasts, and they stack.

    They time out after five seconds, which is right for one and wrong
    for six: the stack covers the top right corner, which is where the
    header's own menus and the notification bell are. So each carries a
    dismiss of its own.
    """

    def test_a_toast_carries_a_dismiss(self):
        self.assertIn("t-x", SCRIPT,
                      "no dismiss control on a toast, so a stack of them "
                      "can only be waited out")

    def test_the_dismiss_is_appended_as_an_element(self):
        # `title` and `msg` reach the toast through innerHTML -- every
        # caller escapes them -- and a control written into that same
        # template would be markup a message could reason about. Appended
        # with a listener, it cannot be forged by anything a message says.
        at = SCRIPT.index("function toast(")
        body = SCRIPT[at:SCRIPT.index("\n}", at)]
        self.assertIn("createElement", body)
        self.assertIn("addEventListener", body)
        # The template is the innerHTML assignment itself, up to its
        # semicolon. The control must not be in there.
        tpl_at = body.index("el.innerHTML")
        template = body[tpl_at:body.index(";", tpl_at)]
        self.assertNotIn("t-x", template,
                         "the dismiss is part of the innerHTML template")

    def test_dismissing_cancels_the_timer_that_would_fade_it_again(self):
        at = SCRIPT.index("function toast(")
        body = SCRIPT[at:SCRIPT.index("\n}", at)]
        self.assertIn("clearTimeout", body,
                      "a dismissed toast is still on the auto-fade's "
                      "timer, which then removes an element that is gone")

    def test_the_dismiss_has_a_rule_and_stays_inside_the_toast(self):
        rules = _no_comments(STYLE)
        self.assertIn(".toast .t-x", rules)
        at = rules.index(".toast .t-x")
        self.assertRegex(rules[at:at + 400], r"cursor:\s*pointer")


if __name__ == "__main__":
    unittest.main()
