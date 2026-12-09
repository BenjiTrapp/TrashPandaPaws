/* Agent layer for the operator GUI.
 *
 * Everything the agent adds to the page lives here, not in server.py: the
 * "Automated Attack" button, the stream above the terminal, the drawer on the
 * right. If this file is missing, fails to parse or throws, the operator
 * loses that button and nothing else. That is the property the rest of the
 * file is arranged around:
 *
 *   - the button is inserted by agentInit(), never written into the HTML;
 *   - every request to /api/ai/* goes through aiCall(), which cannot throw;
 *   - every entry point (timer, observer, click) is wrapped so an exception
 *     here cannot reach the page's own setInterval loops;
 *   - /api/ai/status is read on load and on click, never on a timer, so a
 *     service that was never started is asked once, not every few seconds.
 *
 * Reused from the main GUI, not reimplemented: the Authorization header
 * (H() and storedToken(), from sessionStorage), toast(), openPanel(), esc(),
 * selectedAgent. They are read at call
 * time; this file is deferred, so the inline script has already defined them.
 *
 * Plain ES2017: no optional chaining, no object spread, no Array#flat.
 */
(function(){
"use strict";

// ── Constants ──

const POLL_MS = {stream: 1500, drawer: 2000, approvals: 1500, view: 4000};
// A failing poll waits twice as long each time, up to this. With the base
// intervals above that is 3s, 6s, 12s, 24s, 30s, 30s... per poll.
const BACKOFF_MAX_MS = 30000;
// Consecutive failures of one poll after which all three stop and the drawer
// offers a retry. Eight is a little over two minutes of trying: long enough
// to ride out a service restart, short enough not to knock on a dead door
// for the rest of the day.
const GIVE_UP_AFTER = 8;
// Failures of one poll before the operator is told (a toast, a banner). One
// or two are noise; three in a row is an outage worth a sentence.
const SAY_AFTER = 3;
const TERMINAL = ["completed", "failed", "aborted"];
// The campaign's own end is shown for a moment, then the regions go, as the
// spec has it: without a running campaign the GUI is the old GUI.
const GRACE_MS = 12000;
const MAX_LINES = 500;
const DEFAULT_MAX_PHASE = 5;

// ── State ──

const A = {
  avail: "unknown",      // "unknown" | "ok" | "down" — the button's three states
  reason: "",            // why "down", as the service or the proxy put it; when "ok", a caveat the service attaches
  status: null,          // last /status body
  rid: null,             // run id being watched
  gen: 0,                // bumped on every attach/teardown; stale timers check it
  camp: null,            // last /campaign/<rid> body
  campWarnings: [],      // opsec warnings of the watched campaign, from /status
  events: [],
  since: 0,
  approvals: [],
  answering: {},         // approval id -> POST in flight
  toasted: {},           // approval id -> already announced
  mode: "agent",         // "agent" | "all"
  opLines: [],
  timers: {},
  fails: {},             // poll name -> consecutive failures
  said: false,           // the outage was announced
  lost: false,           // polling gave up
  note: "",              // why a campaign is no longer followed
  ended: false,
  graceTimer: null,
  collapsed: false,
  paneH: null,
  // The surface is put away, the run is still followed. Not the same as
  // closing: `onClosePane` calls stopWatching and gives up the run, the
  // viewport, the edge filter, the selected card and -- for a pinned run
  // -- the only thing holding a finished campaign in the pane. A toggle
  // built on that would lose all of it on every second click.
  paneHidden: false,
  // Which arrangement; read from localStorage on load.
  layout: "ai-over-console",
  // What each view looked like when it was last drawn, as bars. Written
  // by renderView, read by the chooser, never fetched.
  thumbs: {},
  pausePending: false,
  rendered: {sig: "", mode: "", count: 0},
  knockSig: "",
  tab: "stream",         // which tab the pane shows; "stream" is the old pane
  paneView: null,        // the view instance the pane's tab is showing
  panelView: null,       // the one open in the side panel, if any
  pinned: false,         // the operator opened a finished run on purpose
  pinnedRow: null,       // its row from /status.recent, for the head and drawer
  liveGone: false,       // the manager has forgotten it; the store has not
};

// ── Small helpers ──

function report(e){
  // The console only: the point of the guards is that nothing else sees this.
  try { console.warn("agent.js:", e && e.message ? e.message : e); } catch(_) {}
}

// Wrap an entry point so neither a throw nor a rejected promise escapes it.
function guard(fn){
  return function(){
    try {
      const r = fn.apply(this, arguments);
      if(r && typeof r.catch === "function") r.catch(report);
      return r;
    } catch(e){ report(e); }
  };
}

function escHtml(s){
  if(typeof esc === "function") return esc(s);
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// Build DOM with textContent only. Stream text includes tool output the agent
// scanned, i.e. text from the target network; it must never reach innerHTML.
function h(tag, props){
  const el = document.createElement(tag);
  const p = props || {};
  Object.keys(p).forEach(function(k){
    const v = p[k];
    if(v == null || v === false) return;
    if(k === "class") el.className = v;
    else if(k === "text") el.textContent = v;
    else if(k.slice(0, 2) === "on") el.addEventListener(k.slice(2), guard(v));
    else el.setAttribute(k, v === true ? "" : v);
  });
  for(let i = 2; i < arguments.length; i++) addKids(el, arguments[i]);
  return el;
}

function addKids(el, kid){
  if(kid == null || kid === false) return;
  if(Array.isArray(kid)){ kid.forEach(function(k){ addKids(el, k); }); return; }
  el.appendChild(typeof kid === "object" ? kid : document.createTextNode(String(kid)));
}

function notify(type, title, msg, ms){
  try {
    if(typeof toast === "function") toast(type, escHtml(title), escHtml(msg), ms);
  } catch(e){ report(e); }
}

function currentAgent(){
  try { return typeof selectedAgent !== "undefined" ? selectedAgent : null; }
  catch(e){ return null; }
}

function fmtTs(iso){
  const d = new Date(iso);
  return isNaN(d.getTime()) ? "" : d.toTimeString().slice(0, 8);
}

// The stream stamps microseconds, the C2's history whole seconds. Browsers
// disagree about digits beyond milliseconds, so cut to three.
function toMs(iso){
  const t = Date.parse(String(iso || "").replace(/(\.\d{3})\d+/, "$1"));
  return isNaN(t) ? 0 : t;
}

function fmtNum(n, digits, signed){
  const v = Number(n);
  if(!isFinite(v)) return "n/a";
  const s = v.toFixed(digits);
  return signed && v > 0 ? "+" + s : s;
}

function fmtTokens(n){
  const v = Number(n) || 0;
  return v >= 10000 ? Math.round(v / 1000) + "k" : v >= 1000 ? (v / 1000).toFixed(1) + "k" : String(v);
}

function fmtDuration(sec){
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if(s < 60) return s + "s";
  if(s < 3600) return Math.floor(s / 60) + "m";
  return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
}

function isTerminal(status){ return TERMINAL.indexOf(status) >= 0; }

// ── The one door to /api/ai ──
//
// Never throws, never rejects: a service that is down, a proxy that answers
// 503, a body that is not JSON all come back as a result with ok=false. This
// is the only place that names the endpoint, so it is the only place that has
// to be guarded. It does not use the page's api(): that discards the HTTP
// status, and the callers need 404 ("the service forgot this campaign",
// final) told apart from 503 ("not there right now", worth retrying).

async function aiCall(path, opts){
  // The one place that builds an /api/ai URL and attaches the operator
  // header, which a test pins: one place to guard is one place to get
  // right. `asText` is for the report, which is Markdown rather than
  // JSON -- the body type changes, the choke point does not.
  // No stored token, no request: a bare "Bearer " would only earn a 401.
  if(!storedToken()) return {ok: false, status: 401, data: {error: "no operator token"}};
  const o = Object.assign({}, opts || {});
  const asText = !!o.asText;
  delete o.asText;
  try {
    const r = await fetch("/api/ai/" + path, Object.assign({headers: H()}, o));
    let data = null;
    if(asText){
      try { data = await r.text(); } catch(e){ data = null; }
    } else {
      try { data = await r.json(); } catch(e){ data = null; }
    }
    return {ok: r.ok, status: r.status, data: data};
  } catch(e){
    return {ok: false, status: 0, data: null};
  }
}

function reasonOf(r){
  const d = r.data && typeof r.data === "object" ? r.data : {};
  if(r.status === 0) return "the C2 server could not be reached";
  if(r.status === 503) return d.detail ? "agent service unavailable (" + d.detail + ")"
                                       : (d.error || "agent service unavailable");
  if(r.ok && d.available === false) return d.reason || "the agent is not available";
  if(r.status === 401 || r.status === 403) return "the agent service refused the request" + (d.error ? " (" + d.error + ")" : "");
  return d.error || "unexpected answer (HTTP " + r.status + ")";
}

// ── Status: on load and on click, never on a timer ──

async function agentLoadStatus(){
  const r = await aiCall("status");
  const d = r.ok && r.data && typeof r.data === "object" ? r.data : null;
  A.status = d;
  // An available service may still carry a reason: a caveat, such as a
  // static Google key that will not be refreshed. Clearing it here is how
  // the operator would learn that at the token's hour and not before.
  if(d && d.available === true){
    A.avail = "ok";
    A.reason = typeof d.reason === "string" ? d.reason : "";
  }
  else { A.avail = "down"; A.reason = reasonOf(r); }
  renderButtons();
  if(d) attachFromStatus();
  return r;
}

function allWarnings(){
  const w = A.status && A.status.opsec_warnings;
  const out = [];
  if(w && typeof w === "object") Object.keys(w).forEach(function(profile){
    (Array.isArray(w[profile]) ? w[profile] : []).forEach(function(text){
      out.push({profile: profile, text: String(text)});
    });
  });
  return out;
}

// ── The button ──

function ensureButton(){
  const tb = document.querySelector("#content .toolbar");
  if(!tb) return;
  if(!tb.querySelector(".ai-btn")){
    tb.appendChild(h("button", {class: "ai-btn", type: "button", onclick: agentOnButton}));
  }
  renderButtons();
}

function renderButtons(){
  const btns = document.querySelectorAll(".ai-btn");
  for(let i = 0; i < btns.length; i++) renderButton(btns[i]);
}

function renderButton(b){
  const warns = A.avail === "ok" ? allWarnings().length : 0;
  let title;
  if(A.avail === "ok"){
    const s = A.status || {};
    title = "Automated Attack - " + (s.provider || "?") + " / " + (s.model || "?")
      + " (capability tier " + (s.tier || "?") + ")"
      + (warns ? ". " + warns + " OpSec warning(s); click for details." : "")
      + (A.reason ? ". Note: " + A.reason : "");
  } else if(A.avail === "down"){
    title = "Automated Attack is unavailable: " + A.reason + ". Click to check again.";
  } else {
    title = "Checking the agent service...";
  }
  b.className = "ai-btn" + (A.avail === "ok" ? "" : " disabled")
    + (A.avail === "ok" && A.rid != null && !A.ended ? " live" : "")
    + (A.rid != null && !A.paneHidden ? " open" : "");
  if(A.rid != null){
    title = (A.paneHidden ? "Show" : "Hide") + " this campaign's pane - "
      + title + ". The run keeps being followed either way.";
  }
  b.setAttribute("title", title);
  b.setAttribute("aria-disabled", A.avail === "ok" ? "false" : "true");
  b.textContent = "";
  b.appendChild(h("span", {class: "ai-dot"}));
  b.appendChild(document.createTextNode("Automated Attack"));
  if(warns) b.appendChild(h("span", {class: "ai-warn-n", text: "\u26A0 " + warns}));
}

async function agentOnButton(){
  await agentLoadStatus();
  if(A.lost) resumePolling();
  // A campaign already being followed: the button is the switch for its
  // surface, so a second click puts it away and a third brings it back
  // with the viewport and the filter where they were. The status panel
  // is still a click away inside the form's nav.
  if(A.rid != null){ agentTogglePane(); return; }
  // No service: the status panel is all there is to show, and it names
  // the reason.
  if(A.avail !== "ok"){ agentOpenPanel(); return; }
  await agentOpenFullAutoForm();
}

// ── Status panel (inside the existing side panel) ──

function openInPanel(title, build){
  // openPanel() writes into #side-panel, which only exists while an agent is
  // open; and it takes an HTML string, so hand it an empty shell and fill that.
  if(typeof openPanel !== "function" || !document.getElementById("side-panel")) return false;
  openPanel(title, '<div class="ai-detail" id="ai-detail"></div>');
  const root = document.getElementById("ai-detail");
  if(!root) return false;
  build(root);
  return true;
}

function kv(rows){
  const dl = h("dl");
  rows.forEach(function(r){
    dl.appendChild(h("dt", {text: r[0]}));
    dl.appendChild(h("dd", {text: r[1]}));
  });
  return dl;
}

async function downloadReport(rid){
  // Fetched with the operator header rather than opened as a URL: a token
  // in a URL lands in the browser's history and in every access log the
  // request passes. The service sends it as an attachment, so it is handed
  // to the browser as a blob with the filename it asked for.
  const r = await aiCall("campaign/" + rid + "/report", {asText: true});
  if(!r.ok){
    notify("error", "Report unavailable",
           r.status === 404 ? "Run " + rid + " is not in the agent's store."
                            : reasonOf(r),
           7000);
    return;
  }
  downloadBlob("campaign-" + rid + "-report.md", r.data || "", "text/markdown");
}

// One place that hands a file to the browser: the report and the findings
// export both do it, and both have to revoke the URL afterwards.
function downloadBlob(name, text, type){
  const url = URL.createObjectURL(new Blob([text], {type: type}));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoked on the next tick: Safari has not finished reading it when
  // click() returns.
  setTimeout(function(){ URL.revokeObjectURL(url); }, 2000);
}

// The service, as a view. One builder for the tab and for the panel:
// `openInPanel` takes a build function and hands it a root, so the
// pane's view host is just as good a root as the side panel's. It
// reads /status rather than the store, which is why it has no run and
// no cap and says the same thing whichever campaign is on the surface.
function drawService(root, status){
    const s = status || A.status || {};
    root.appendChild(h("h4", {text: "Service"}));
    if(A.avail === "ok"){
      root.appendChild(kv([
        ["state", "available"],
        ["model", (s.provider || "?") + " / " + (s.model || "?")],
        ["capability tier", (s.tier || "?") + (s.max_phase ? " (up to phase " + s.max_phase + ")" : "")],
        ["database", s.db_ready === false ? "not ready" : "ready"],
      ]));
      // A chain nobody can see is a chain nobody trusts, and the moment
      // it matters is the moment a campaign is running on the fallback
      // and the token counts are filed under a model this panel would
      // otherwise still show as the only one.
      if(A.reason){
        root.appendChild(h("div", {class: "ai-warns"}, h("b", {text: "Heads-up"}),
          h("p", {text: A.reason})));
      }
      const chain = Array.isArray(s.fallbacks) ? s.fallbacks : [];
      if(chain.length){
        root.appendChild(h("h4", {text: "Fallback providers"}));
        root.appendChild(h("div", {class: "ai-note",
          text: "Tried in this order if the first cannot serve — out of "
              + "credit, revoked key, rate-limited or down."}));
        root.appendChild(h("ol", {}, chain.map(function(f){
          return h("li", {text: (f.provider || "?") + " / " + (f.model || "?")});
        })));
      }
    } else {
      root.appendChild(h("pre", {text: "Unavailable: " + A.reason}));
      root.appendChild(h("div", {class: "ai-note", text: "Start the agent service and click the button again."}));
    }
    const warns = allWarnings();
    root.appendChild(h("h4", {text: "OpSec warnings"}));
    if(warns.length){
      root.appendChild(h("div", {class: "ai-warns"},
        h("ul", {}, warns.map(function(w){ return h("li", {text: w.profile + ": " + w.text}); }))));
    } else {
      root.appendChild(h("div", {class: "ai-note", text: "None for the current configuration."}));
    }
    const camps = s.campaigns || [];
    root.appendChild(h("h4", {text: "Campaigns"}));
    if(!camps.length) root.appendChild(h("div", {class: "ai-note", text: "None running."}));
    camps.forEach(function(c){
      root.appendChild(h("div", {},
        "#" + c.run_id + " " + (c.status || "?") + ", phase " + (c.phase == null ? "-" : c.phase)
          + ", score " + (c.score == null ? "-" : c.score) + " ",
        A.rid === c.run_id && !A.ended ? h("span", {class: "ai-note", text: "(shown)"})
          : h("button", {class: "ai-btn-inline", type: "button", text: "Show",
              onclick: function(){ startWatching(c.run_id); }}),
        " ",
        h("button", {class: "ai-btn-inline", type: "button", text: "Report",
                     title: "Download this campaign's report as Markdown",
                     onclick: guard(function(){ downloadReport(c.run_id); })}),
        viewButtons(c.run_id)));
    });
    // Finished runs, which the campaign list above deliberately omits --
    // it answers for what can still be paused or stopped. Their reports
    // are the reason they are here: a finished campaign is exactly when
    // the operator wants the deliverable.
    const past = Array.isArray(s.recent) ? s.recent : [];
    if(past.length){
      root.appendChild(h("h4", {text: "Finished"}));
      past.forEach(function(c){
        root.appendChild(h("div", {},
          "#" + c.run_id + " " + (c.status || "?")
            + (c.phase == null ? "" : ", reached phase " + c.phase) + " ",
          // Show, for a run that has ended: the pane and its three tabs
          // come back for it and stay, instead of the twelve-second grace
          // period a campaign that ended under the operator's nose gets.
          // The stream and the drawer are the manager's and it holds the
          // last twenty finished campaigns; the tabs are the store's and
          // it holds all of them, so the pane says which half it still
          // has rather than closing.
          A.rid === c.run_id ? h("span", {class: "ai-note", text: "(shown)"})
            : h("button", {class: "ai-btn-inline", type: "button",
                           text: "Show", title: "Open this finished "
                                 + "campaign in the pane, with its tabs",
                           onclick: function(){
                             startWatching(c.run_id, true, c);
                           }}),
          " ",
          h("button", {class: "ai-btn-inline", type: "button", text: "Report",
                       title: "Download this campaign's report as Markdown",
                       onclick: guard(function(){ downloadReport(c.run_id); })}),
          // The three views, for a run whose pane is long gone: this is
          // the only place a finished campaign can be read back from
          // without opening its pane again.
          viewButtons(c.run_id)));
      });
    }
    // The whole store, not one campaign: the run index, every finding
    // across every engagement, and what the model has cost in total.
    //
    // Only when the service answers. With it down this panel is the one
    // thing the greyed-out button shows, and three buttons that could
    // only report the same outage would make a missing service cost more
    // than the one button the design promises.
    if(A.avail === "ok"){
      root.appendChild(h("h4", {text: "Across all campaigns"}));
      root.appendChild(h("div", {class: "ai-note",
        text: "Every run in the agent's store, however long ago it ended."}));
      root.appendChild(viewButtons(null));
    }
}

function agentOpenPanel(){
  const shown = openInPanel("Automated Attack", drawService);
  // No agent open means no side panel; say it where the operator is looking.
  if(!shown){
    if(A.avail === "ok" && A.reason) notify("warning", "Automated Attack is available, with a caveat", A.reason, 9000);
    else if(A.avail === "ok") notify("info", "Automated Attack", "The agent service is available.", 4000);
    else notify("warning", "Automated Attack unavailable", A.reason, 7000);
  }
}

// ── Attaching to a campaign ──

function attachFromStatus(){
  const camps = A.status && Array.isArray(A.status.campaigns) ? A.status.campaigns : [];
  // A pinned run is one the operator opened on purpose; a campaign
  // starting elsewhere must not take the pane away from it.
  if(A.rid != null && (!A.ended || A.pinned)){
    const mine = camps.filter(function(c){ return c.run_id === A.rid; })[0];
    if(mine) A.campWarnings = Array.isArray(mine.opsec_warnings) ? mine.opsec_warnings : [];
    return;
  }
  const pick = camps.filter(function(c){ return c.status === "running"; })[0] || camps[0];
  if(pick) startWatching(pick.run_id);
}

// `pinned` is how a **finished** campaign gets the pane and its tabs. The
// three views read the store, so they answer for a run that ended months
// ago; the stream and the drawer read the manager, which holds the last
// KEEP_FINISHED campaigns and then forgets them. So a pinned run keeps
// the pane, keeps the view poll running, and says plainly when the live
// side is no longer held instead of being torn down 12 seconds after the
// operator opened it.
function startWatching(rid, pinned, row){
  stopTimers();
  clearTimeout(A.graceTimer);
  A.gen++;
  A.rid = rid;
  A.camp = null; A.events = []; A.since = 0; A.approvals = []; A.answering = {};
  A.opLines = []; A.fails = {}; A.said = false; A.lost = false; A.note = "";
  A.ended = false; A.pausePending = false; A.rendered = {sig: "", mode: "", count: 0}; A.knockSig = "";
  A.tab = "stream"; A.paneView = null;
  A.pinned = !!pinned;
  A.pinnedRow = row || null;
  A.liveGone = false;
  const camps = A.status && Array.isArray(A.status.campaigns) ? A.status.campaigns : [];
  const mine = camps.filter(function(c){ return c.run_id === rid; })[0];
  A.campWarnings = mine && Array.isArray(mine.opsec_warnings) ? mine.opsec_warnings : [];
  mountAll();
  renderButtons();
  Object.keys(POLL_MS).forEach(function(name){ schedule(name, 0); });
}

function teardown(){
  stopTimers();
  clearTimeout(A.graceTimer);
  A.gen++;
  A.rid = null; A.ended = false;
  A.pinned = false; A.pinnedRow = null; A.liveGone = false;
  const gone = document.querySelectorAll(".ai-pane, .ai-grip, .ai-drawer");
  for(let i = 0; i < gone.length; i++) gone[i].remove();
  renderButtons();
}

// ── Polling ──
//
// One setTimeout per poll, re-armed after each answer, instead of a
// setInterval: the next delay depends on how the last request went.

const POLLS = {stream: pollStream, drawer: pollDrawer, approvals: pollApprovals,
               view: pollView};

function stopTimers(){
  Object.keys(A.timers).forEach(function(k){ clearTimeout(A.timers[k]); });
  A.timers = {};
}

function schedule(name, ms){
  clearTimeout(A.timers[name]);
  const gen = A.gen;
  A.timers[name] = setTimeout(function(){ tick(name, gen); }, ms);
}

async function tick(name, gen){
  try {
    if(gen !== A.gen || A.lost) return;
    // A finished campaign stops every poll -- except the view poll of a
    // pinned run, which reads the store and so has something to say long
    // after the manager has let go.
    if(A.ended && !(A.pinned && name === "view")) return;
    let r;
    try { r = await POLLS[name](); } catch(e){ report(e); r = {ok: false, status: 0}; }
    if(gen !== A.gen) return;
    if(A.ended && !(A.pinned && name === "view")) return;
    settle(name, r);
  } catch(e){ report(e); }
}

function settle(name, r){
  // The service answers but has never heard of the run: it was restarted (it
  // marks unfinished runs aborted on the way up) or the run was pruned. That
  // does not get better by asking again.
  if(r.status === 404){
    // For a pinned run only the live side is gone. The store still has its
    // path, its findings and its model calls, so the pane stays and the
    // three tabs keep working; tearing it down here would close a view the
    // operator had just opened.
    if(A.pinned && name !== "view"){
      clearTimeout(A.timers[name]);
      delete A.timers[name];
      A.liveGone = true;
      A.note = "The agent service no longer holds this campaign's event "
             + "stream. Its path, findings and model calls are still in the "
             + "store, and the tabs read them from there.";
      renderAll();
      return;
    }
    stopTimers();
    A.ended = true;
    A.note = "The agent service no longer knows this campaign (it may have restarted).";
    notify("warning", "Campaign lost", A.note, 8000);
    renderAll();
    A.graceTimer = setTimeout(guard(teardown), GRACE_MS);
    return;
  }
  if(r.ok){
    A.fails[name] = 0;
    if(A.said && !Object.keys(A.fails).some(function(k){ return A.fails[k] > 0; })){
      A.said = false;
      notify("success", "Agent service back", "Campaign updates resumed.", 4000);
      renderLost();
    }
    if(!A.ended || (A.pinned && name === "view")) schedule(name, POLL_MS[name]);
    return;
  }
  // A failure. Each poll backs off on its own, so a dead service costs a few
  // requests a minute, not forty; after GIVE_UP_AFTER in a row for any one of
  // them all three stop and the operator decides.
  A.fails[name] = (A.fails[name] || 0) + 1;
  const n = A.fails[name];
  if(n >= GIVE_UP_AFTER){
    stopTimers();
    A.lost = true;
    A.said = true;
    notify("error", "Agent service not answering", "Stopped polling the campaign. Use Retry in the drawer.", 9000);
    renderLost();
    return;
  }
  if(n >= SAY_AFTER && !A.said){
    A.said = true;
    notify("warning", "Agent service not answering", "Retrying with growing pauses; the campaign itself may still be running.", 6000);
  }
  renderLost();
  schedule(name, Math.min(POLL_MS[name] * Math.pow(2, n), BACKOFF_MAX_MS));
}

function resumePolling(){
  if(A.rid == null) return;
  A.fails = {}; A.said = false; A.lost = false;
  A.gen++;
  renderLost();
  Object.keys(POLL_MS).forEach(function(name){ schedule(name, 0); });
}

async function pollStream(){
  const r = await aiCall("campaign/" + A.rid + "/stream?since=" + A.since);
  const d = r.data;
  if(r.ok && !(d && Array.isArray(d.events))) r.ok = false;
  if(!r.ok) return r;
  if(d.events.length){
    A.events = A.events.concat(d.events);
    A.since = typeof d.next === "number" ? d.next : A.since;
    announce(d.events);
  }
  // The operator's side of "All" is the C2's own history, not the agent's.
  if(A.mode === "all") await loadOpLines();
  agentRenderStream(A.events);
  return r;
}

async function pollDrawer(){
  const r = await aiCall("campaign/" + A.rid);
  if(r.ok && !(r.data && typeof r.data === "object" && "status" in r.data)) r.ok = false;
  if(!r.ok) return r;
  A.camp = r.data;
  agentRenderDrawer(A.camp);
  if(isTerminal(A.camp.status)) finish().catch(report);
  return r;
}

async function pollApprovals(){
  const r = await aiCall("campaign/" + A.rid + "/approvals");
  if(r.ok && !(r.data && Array.isArray(r.data.approvals))) r.ok = false;
  if(!r.ok) return r;
  A.approvals = r.data.approvals;
  A.approvals.forEach(function(ap){
    if(A.toasted[ap.id]) return;
    A.toasted[ap.id] = true;
    notify("warning", "Agent asks for approval", String(ap.action || "an action") + " is waiting in the drawer.", 8000);
  });
  renderKnocks();
  return r;
}

// The active tab, refetched on the same timer the other three use, so a
// failing service backs this off and gives up alongside them. A no-op
// while the stream is showing: the three views are the only tabs that
// have anything to refetch, and a poll that asks for nothing should cost
// nothing.
async function pollView(){
  const host = paneViewHost();
  // Nothing is asked for a surface nobody can see. The state stays, so
  // bringing it back costs one read rather than a rebuild.
  if(A.paneHidden) return {ok: true, status: 200, data: null};
  if(A.tab === "stream" || !host || A.rid == null || !A.paneView){
    return {ok: true, status: 200, data: null};
  }
  // Not while the operator is typing in it. The poll rebuilds the view's
  // DOM, which takes the caret with it; a triage note is typed a word at
  // a time and a search box a letter at a time, and neither should have
  // to race a timer.
  //
  // A field, and not any focused element: the canvas's own <svg> takes
  // focus so the arrow keys can pan it, and a canvas that stopped
  // following the run the moment it was clicked would be the one tab
  // that did not.
  const focused = document.activeElement;
  if(focused && host.contains(document.activeElement)
     && ["INPUT", "TEXTAREA", "SELECT"].indexOf(focused.tagName) >= 0){
    return {ok: true, status: 200, data: null};
  }
  return await loadView(A.paneView, host);
}

async function finish(){
  const gen = A.gen;
  if(A.ended) return;
  A.ended = true;
  stopTimers();
  // One last look so the closing events and the final state are not the ones
  // missed between two polls. Best effort: the outcome is already known.
  await pollStream();
  if(gen !== A.gen) return;
  A.approvals = [];
  const c = A.camp || {};
  notify(c.status === "completed" ? "success" : "warning",
    "Campaign " + c.status, "#" + A.rid + ": score " + c.score + ", " + c.detections + " detection(s).", 10000);
  renderAll();
  // A pinned run keeps its pane: the operator asked for it, and its three
  // tabs read the store, which does not forget. Only a run that ended
  // under the operator's nose gets the grace period and then the old GUI
  // back, as the design has it.
  if(A.pinned){
    schedule("view", 0);
    return;
  }
  A.graceTimer = setTimeout(guard(teardown), GRACE_MS);
}

function announce(events){
  // The notification area is for what the operator should not miss, not for
  // every dispatch; and a burst of events must not become a burst of toasts.
  let shown = 0;
  events.forEach(function(e){
    if(shown >= 3) return;
    const type = e.kind === "detection" ? "warning" : e.kind === "error" ? "error"
      : e.kind === "phase" ? "info" : null;
    if(!type) return;
    shown++;
    notify(type, "Agent " + e.kind, e.text, 6000);
  });
}

// ── Operator side of the merged view ──

async function loadOpLines(){
  const id = currentAgent();
  if(!id){ A.opLines = []; return; }
  try {
    const hist = await api("/api/agents/" + encodeURIComponent(id) + "/history");
    // Both lanes land in the C2's history; the agent's commands are already
    // in its own stream, so only the operator's are taken from here. Entries
    // without a lane predate lanes and are the operator's.
    const from = A.events.length ? toMs(A.events[0].ts) - 2000 : Date.now();
    A.opLines = (Array.isArray(hist) ? hist : [])
      .filter(function(x){ return x && x.lane !== "agent" && toMs(x.timestamp) >= from; })
      .map(function(x){ return {who: "op", t: toMs(x.timestamp), ts: x.timestamp, h: x}; });
  } catch(e){ report(e); }
}

// ── Mounting: the regions have to survive the page re-rendering #content ──

function mountAll(){
  // Before the guard: the chooser's second half is "of which campaign",
  // so the moment it matters most is when nothing is on the surface yet.
  // Mounted after it, the eye appeared only once Show had been pressed --
  // the very step it exists to replace.
  mountEye();
  applyLayout();
  if(A.rid == null) return;
  mountDrawer();
  mountPane();
  ensureButton();
  renderAll();
}

function mountDrawer(){
  const main = document.querySelector(".main");
  if(!main || main.querySelector(".ai-drawer")) return;
  main.appendChild(h("aside", {class: "ai-drawer"},
    h("h3", {class: "ai-d-title"}),
    h("div", {class: "ai-d-gauge ai-gauge"}, h("i")),
    h("dl", {class: "ai-rows"}),
    h("div", {class: "ai-d-warns"}),
    h("div", {class: "ai-d-knocks"}),
    h("div", {class: "ai-d-lost"})));
}

// ── How the windows sit ──
//
// Four arrangements, and every one of them is an order and a number in
// the sheet: the pane is already a row above `.terminal-split` inside the
// flex column `.terminal-wrap`. Side by side is deliberately not here --
// it needs the AI surface inside that row, which is markup in server.py
// and raises the question of where the beacon panel then goes. See
// docs/superpowers/specs/2026-12-08-the-eye-arranges-the-windows-design.md
const LAYOUTS = ["ai-over-console", "console-over-ai", "console-only",
                 "ai-only"];

const LAYOUT_HELP = {
  "ai-over-console": "the campaign above, the console below",
  "console-over-ai": "the console above, the campaign below",
  "console-only": "the console alone; the run keeps being followed",
  "ai-only": "the campaign alone, the console on its prompt",
};

const LAYOUT_KEY = "raccoon_agent_layout";

function layoutClass(id){
  return "lay-" + id;
}

function layoutOrDefault(id){
  return LAYOUTS.indexOf(id) < 0 ? LAYOUTS[0] : id;
}

function storedLayout(){
  let kept = null;
  try { kept = window.localStorage.getItem(LAYOUT_KEY); } catch(e){ kept = null; }
  return layoutOrDefault(kept);
}

// One key, one string. The operator token lives in sessionStorage and is
// per-tab on purpose; a preference is a different thing and carries
// nothing about it.
function setLayout(id){
  const want = layoutOrDefault(id);
  A.layout = want;
  try { window.localStorage.setItem(LAYOUT_KEY, want); } catch(e){ report(e); }
  applyLayout();
}

function applyLayout(){
  const wrap = document.querySelector("#content .terminal-wrap");
  if(wrap){
    LAYOUTS.forEach(function(id){ wrap.classList.remove(layoutClass(id)); });
    wrap.classList.add(layoutClass(A.layout));
  }
  // "Console only" is the surface put away, which already has a state and
  // a button that says which way it will go. Kept in step rather than
  // duplicated, so the two cannot disagree.
  const hide = A.layout === "console-only";
  if(A.paneHidden !== hide) agentTogglePane();
  else renderButtons();
}

function paneClass(hidden){
  return hidden ? "ai-pane ai-pane-hidden" : "ai-pane";
}

// Put the surface away, or bring it back. Everything the operator built
// on it stays: the followed run, the pinned row, the open tab, the
// canvas's viewport and edge filter, the selected card. Only the class
// and the view poll change.
function agentTogglePane(){
  A.paneHidden = !A.paneHidden;
  const pane = document.querySelector(".ai-pane");
  const grip = document.querySelector(".ai-grip");
  if(pane) pane.className = paneClass(A.paneHidden)
    + (A.collapsed ? " ai-pane-collapsed" : "");
  if(grip) grip.className = A.paneHidden ? "ai-grip ai-pane-hidden" : "ai-grip";
  renderButtons();
  // Coming back, read once: the poll was not running while nobody could
  // see it, so what is on screen is as old as the moment it was hidden.
  if(!A.paneHidden) schedule("view", 0);
}

function viewChooserRuns(){
  // The runs the chooser can put on the surface: whatever is running,
  // then the finished ones the service reports. "Show" keeps its name --
  // two documentation tests pin the word, and the place moving is the
  // change, not the vocabulary.
  const s = A.status || {};
  const live = Array.isArray(s.campaigns) ? s.campaigns : [];
  const done = Array.isArray(s.recent) ? s.recent : [];
  const seen = {};
  const out = [];
  live.concat(done).forEach(function(c){
    if(c == null || c.run_id == null || seen[c.run_id]) return;
    seen[c.run_id] = true;
    out.push({run_id: c.run_id, status: c.status || "finished",
              phase: c.phase, action: "Show",
              current: c.run_id === A.rid, row: c});
  });
  return out;
}

function viewChooserCard(){
  const box = h("div", {class: "ai-pick"});
  // With nothing on the surface the six views have nothing to read, so
  // they are offered as what they are -- inert, with the reason -- and
  // the campaign list below is the half that can act.
  const idle = A.rid == null;
  box.appendChild(h("div", {class: "ai-pick-h",
    text: idle ? "What the surface would show"
               : "What the surface shows"}));
  if(idle){
    box.appendChild(h("p", {class: "ai-note",
      text: "No campaign is on the surface. Pick one below and these "
            + "become the views of it."}));
  }
  viewChooserRows(A.thumbs, A.tab).forEach(function(row){
    const th = h("span", {class: "ai-pick-th"});
    if(row.bars){
      row.bars.forEach(function(bar){
        th.appendChild(h("i", {class: bar.cls, style: "width:" + bar.w + "%"}));
      });
    } else {
      th.appendChild(h("span", {class: "ai-pick-none",
                                text: idle ? "\u2014" : "not read"}));
    }
    box.appendChild(h("button", {type: "button",
      class: "ai-pick-row" + (row.current && !idle ? " on" : ""),
      "data-kind": row.kind, title: row.help, disabled: idle,
      onclick: function(){ setTab(row.kind); closeViewChooser(); }},
      th,
      h("span", {class: "ai-pick-tx"},
        h("b", {text: row.label}),
        h("span", {text: row.help}))));
  });
  box.appendChild(h("div", {class: "ai-pick-h", text: "How the windows sit"}));
  const tiles = h("div", {class: "ai-pick-tiles"});
  LAYOUTS.forEach(function(id){
    tiles.appendChild(h("button", {type: "button",
      class: "ai-pick-tile" + (A.layout === id ? " on" : ""),
      "data-layout": id, title: LAYOUT_HELP[id],
      onclick: function(){ setLayout(id); closeViewChooser(); }},
      h("span", {class: "ai-pick-wire " + layoutClass(id)},
        h("i", {class: "w-ai"}), h("i", {class: "w-tm"})),
      h("small", {text: LAYOUT_HELP[id]})));
  });
  box.appendChild(tiles);

  // The last section, and the one that makes the eye a complete door: it
  // said what is shown, how the windows sit and which campaign, and left
  // the thing that *makes* a campaign on a button that now toggles. Both
  // entry points already exist; this only names them in one place.
  box.appendChild(h("div", {class: "ai-pick-h", text: "Set up a campaign"}));
  box.appendChild(h("button", {type: "button", class: "ai-pick-row",
    title: "Mode, target beacons, scope, phases, risk and OpSec",
    onclick: function(){
      closeViewChooser();
      agentOpenFullAutoForm().catch(report);
    }},
    h("span", {class: "ai-pick-tx"},
      h("b", {text: "Automated Attack"}),
      h("span", {text: "mode, target beacons, scope, phases, risk and "
                       + "OpSec \u2014 the form that starts one"}))));
  box.appendChild(h("button", {type: "button", class: "ai-pick-row",
    title: "The service, its OpSec warnings and the finished campaigns",
    onclick: function(){ closeViewChooser(); agentOpenPanel(); }},
    h("span", {class: "ai-pick-tx"},
      h("b", {text: "Service panel"}),
      h("span", {text: "the chain that answers, its OpSec warnings, and "
                       + "every finished campaign with its report"}))));

  const runs = viewChooserRuns();
  if(runs.length){
    box.appendChild(h("div", {class: "ai-pick-h", text: "Of which campaign"}));
    runs.forEach(function(run){
      box.appendChild(h("button", {type: "button",
        class: "ai-pick-row" + (run.current ? " on" : ""),
        title: "Put run " + run.run_id + " on the surface",
        onclick: function(){
          if(!run.current) startWatching(run.run_id, true, run.row);
          if(A.paneHidden) agentTogglePane();
          closeViewChooser();
        }},
        h("span", {class: "ai-pick-tx"},
          h("b", {text: "run " + run.run_id + " \u00B7 " + run.status}),
          h("span", {text: run.current ? "on the surface now"
                       : run.action + " it here"}))));
    });
  }
  return box;
}

function closeViewChooser(){
  const open = document.querySelectorAll(".ai-pick");
  for(let i = 0; i < open.length; i++) open[i].remove();
}

function onEye(){
  if(document.querySelector(".ai-pick")){ closeViewChooser(); return; }
  const host = document.querySelector("#content .terminal-wrap");
  const eye = document.querySelector(".ai-eye");
  if(!host || !eye) return;
  host.insertBefore(viewChooserCard(), host.querySelector(".toolbar")
    ? host.querySelector(".toolbar").nextSibling : host.firstChild);
}

function mountEye(){
  const bar = document.querySelector("#content .toolbar");
  if(!bar || bar.querySelector(".ai-eye")) return;
  const eye = h("button", {class: "ai-eye", type: "button",
    title: "Which view, and of which campaign"});
  // The page's own sprite, by reference. Not ico(), which returns markup
  // and would need innerHTML -- and nothing in this file has ever been
  // allowed near innerHTML.
  const glyph = svgEl("svg", {class: "ico", "aria-hidden": "true"});
  glyph.appendChild(svgEl("use", {href: "#i-eye"}));
  eye.appendChild(glyph);
  eye.appendChild(document.createTextNode("View"));
  eye.addEventListener("click", guard(onEye));
  const ai = bar.querySelector(".ai-btn");
  if(ai) bar.insertBefore(eye, ai);
  else bar.appendChild(eye);
}

function mountPane(){
  const host = document.querySelector("#content .terminal-wrap") || document.getElementById("content");
  if(!host || host.querySelector(".ai-pane")) return;
  const toggle = h("span", {class: "ai-toggle"},
    h("button", {type: "button", "data-mode": "agent", text: "Agent", onclick: function(){ setMode("agent"); }}),
    h("button", {type: "button", "data-mode": "all", text: "All", onclick: function(){ setMode("all"); }}));
  // The stream keeps its own body, untouched: it appends lines and the
  // three views replace theirs wholesale, and sharing one container
  // would mean the stream redrew every time a tab was opened.
  const pane = h("div", {class: paneClass(A.paneHidden)
    + (A.collapsed ? " ai-pane-collapsed" : "")},
    h("div", {class: "ai-pane-head"},
      h("span", {class: "ai-title"}),
      tabStrip(function(tab){ setTab(tab); }),
      toggle,
      h("button", {type: "button", class: "ai-pause", title: "Pause the campaign", text: "\u23F8", onclick: onPause}),
      h("button", {type: "button", class: "ai-stop", title: "Stop the campaign", text: "\u23F9", onclick: onStop}),
      h("button", {type: "button", class: "ai-close", title: "Close this campaign's pane", text: "\u2715", onclick: onClosePane}),
      h("button", {type: "button", class: "ai-fold", title: "Collapse or expand", onclick: onFold})),
    h("div", {class: "ai-pane-body"}),
    h("div", {class: "ai-view"}));
  if(A.paneH) pane.style.setProperty("--ai-pane-h", A.paneH + "px");
  const grip = h("div", {class: "ai-grip", title: "Drag to resize"});
  grip.addEventListener("mousedown", guard(function(e){ dragGrip(e, pane, grip); }));
  const toolbar = host.querySelector(".toolbar");
  if(toolbar && toolbar.parentNode === host){
    host.insertBefore(pane, toolbar.nextSibling);
    host.insertBefore(grip, pane.nextSibling);
  } else {
    host.insertBefore(grip, host.firstChild);
    host.insertBefore(pane, grip);
  }
  A.rendered = {sig: "", mode: "", count: 0};
}

function dragGrip(e, pane, grip){
  const startY = e.clientY, startH = pane.offsetHeight;
  grip.classList.add("active");
  document.body.style.cursor = "row-resize";
  document.body.style.userSelect = "none";
  const onMove = guard(function(ev){
    // Bounded by the column the pane shares, not by the window: the
    // default is a share of that column, and a window-relative cap
    // meant the handle could only ever shrink the pane.
    const room = (pane.parentNode || {}).clientHeight
      || Math.round(window.innerHeight * 0.9);
    A.paneH = Math.max(60, Math.min(startH + ev.clientY - startY,
                                    Math.max(120, room - 180)));
    pane.style.setProperty("--ai-pane-h", A.paneH + "px");
  });
  const onUp = guard(function(){
    grip.classList.remove("active");
    document.body.style.cursor = "";
    document.body.style.userSelect = "";
    document.removeEventListener("mousemove", onMove);
    document.removeEventListener("mouseup", onUp);
  });
  document.addEventListener("mousemove", onMove);
  document.addEventListener("mouseup", onUp);
}

function onFold(){
  A.collapsed = !A.collapsed;
  const pane = document.querySelector(".ai-pane");
  if(pane) pane.classList.toggle("ai-pane-collapsed", A.collapsed);
  renderPaneHead();
}

function setMode(mode){
  A.mode = mode;
  A.rendered = {sig: "", mode: "", count: 0};
  if(mode === "all") loadOpLines().then(function(){ agentRenderStream(A.events); }).catch(report);
  else agentRenderStream(A.events);
  renderPaneHead();
}

function watchContent(){
  const c = document.getElementById("content");
  if(!c || typeof MutationObserver === "undefined") return;
  // The page replaces #content wholesale whenever an agent is picked, which
  // takes the toolbar and anything mounted in it along. childList only: the
  // inserts this file makes below #content do not wake it again.
  new MutationObserver(guard(function(){ ensureButton(); mountAll(); })).observe(c, {childList: true});
}

// ── Rendering: stream ──

function renderAll(){
  renderPaneHead();
  agentRenderDrawer(A.camp);
  agentRenderStream(A.events);
  renderKnocks();
  renderLost();
  const host = paneViewHost();
  if(host && A.paneView) renderView(A.paneView, host);
}

function renderPaneHead(){
  const pane = document.querySelector(".ai-pane");
  if(!pane) return;
  // A pinned run whose live side the manager has forgotten has no status
  // body to read; its row from /status.recent carries the two facts the
  // head needs, and both come from the store rather than from a guess.
  const c = A.camp || (A.pinnedRow
    ? {status: A.pinnedRow.status, phase: A.pinnedRow.phase} : {});
  const max = (A.status && A.status.max_phase) || DEFAULT_MAX_PHASE;
  const state = A.ended ? (c.status || "ended") : (c.status || "starting");
  pane.querySelector(".ai-title").textContent = "\u25C6 Agent \u00B7 run " + A.rid
    + (c.phase != null ? " \u00B7 phase " + c.phase + "/" + max : "") + " \u00B7 " + state;
  const btns = pane.querySelectorAll(".ai-toggle button");
  for(let i = 0; i < btns.length; i++) btns[i].classList.toggle("on", btns[i].getAttribute("data-mode") === A.mode);
  // The Agent/All toggle belongs to the stream: it chooses whose lines
  // are merged into it, which means nothing for the other three tabs.
  const toggle = pane.querySelector(".ai-toggle");
  if(toggle) toggle.style.display = A.tab === "stream" ? "" : "none";
  markTabs(pane, A.tab);
  const body = pane.querySelector(".ai-pane-body");
  const view = pane.querySelector(".ai-view");
  if(body) body.style.display = A.tab === "stream" ? "" : "none";
  // "flex", not "" and not "block": the sheet's own rule for .ai-view is
  // display:none, so clearing the inline style would hide the tab that
  // was just opened -- and "block" would override the column the sheet
  // declares, which is what gives the canvas a share of the height
  // rather than its own minimum.
  if(view) view.style.display = A.tab === "stream" ? "none" : "flex";
  const paused = c.status === "paused";
  const pause = pane.querySelector(".ai-pause");
  pause.textContent = paused ? "\u25B6" : "\u23F8";
  pause.title = paused ? "Resume the campaign" : "Pause the campaign";
  pause.disabled = A.ended || A.pausePending && !paused;
  // Stop too. On a run that has already ended both controls can only earn
  // a 404 or a 409, and a control that cannot work should not look as if
  // it can -- which is what a pinned finished run made visible.
  const stop = pane.querySelector(".ai-stop");
  if(stop) stop.disabled = A.ended;
  // Close, only once there is nothing left to stop. A pinned run keeps its
  // pane until the operator says otherwise, so it needs a way out; a
  // running campaign has Stop for that, and a close that merely hid a
  // running run would be the worse control.
  const close = pane.querySelector(".ai-close");
  if(close) close.style.display = A.ended ? "" : "none";
  pane.querySelector(".ai-fold").textContent = A.collapsed ? "\u25BE" : "\u25B4";
}

function mergedItems(events){
  const items = events.map(function(e){ return {who: "ai", t: toMs(e.ts), ts: e.ts, e: e}; });
  if(A.mode !== "all") return items;
  // Stable on ties, so an agent line and an operator line in the same second
  // keep the order they arrived in.
  return items.concat(A.opLines).map(function(x, i){ return {x: x, i: i}; })
    .sort(function(a, b){ return a.x.t - b.x.t || a.i - b.i; })
    .map(function(p){ return p.x; });
}

function lineFor(item){
  const isOp = item.who === "op";
  const text = isOp ? "$ " + item.h.cmd + (item.h.args ? " " + item.h.args : "") : "\u203A " + item.e.text;
  return h("div", {class: "ai-line " + (isOp ? "op" : "k-" + (item.e.kind || "info")),
                   onclick: function(){ openItemDetail(item); }},
    h("span", {class: "ai-ts", text: fmtTs(item.ts)}),
    A.mode === "all" ? h("span", {class: "ai-badge" + (isOp ? " op" : ""), text: isOp ? "OP" : "AI"}) : null,
    h("span", {class: "ai-text", text: text}));
}

function agentRenderStream(events){
  const body = document.querySelector(".ai-pane-body");
  if(!body) return;
  const list = events || [];
  const sig = A.mode + ":" + list.length + ":" + A.opLines.length
    + (A.liveGone ? ":gone" : "");
  if(sig === A.rendered.sig) return;
  const stick = body.scrollHeight - body.scrollTop - body.clientHeight < 30;
  const items = mergedItems(list);
  const prev = A.rendered;
  // In the agent view lines only ever arrive at the end, so they are appended
  // and the ones already on screen are left alone: a click is not lost to a
  // redraw. The merged view can interleave, so it redraws when it changed.
  if(!A.liveGone && A.mode === "agent" && prev.mode === "agent" && prev.count > 0 && prev.count <= items.length){
    items.slice(prev.count).forEach(function(it){ body.appendChild(lineFor(it)); });
    while(body.children.length > MAX_LINES) body.removeChild(body.firstChild);
  } else {
    body.textContent = "";
    if(!items.length){
      // Three different emptinesses, and an operator who cannot tell them
      // apart reads the first as the second.
      body.appendChild(h("div", {class: "ai-empty", text: A.liveGone
        ? "The agent service no longer holds this campaign's event stream. "
          + "Its path, findings and model calls are still in the store \u2014 "
          + "the three tabs above read them from there."
        : A.mode === "all" && !currentAgent()
        ? "Open an agent to see its operator commands here."
        : "Waiting for the first event..."}));
    }
    items.slice(-MAX_LINES).forEach(function(it){ body.appendChild(lineFor(it)); });
    if(items.length && A.liveGone){
      body.appendChild(h("div", {class: "ai-empty",
        text: "\u2014 the service has let go of this campaign; these are the "
              + "last events it still held."}));
    }
  }
  A.rendered = {sig: sig, mode: A.mode, count: items.length};
  if(stick) body.scrollTop = body.scrollHeight;
}

async function fillEventDetail(body, e){
  const r = A.rid == null ? {ok: false, status: 0, data: null}
                          : await aiCall("campaign/" + A.rid + "/event/" + e.seq);
  body.innerHTML = "";
  const full = r.ok && r.data && r.data.detail ? r.data.detail : null;
  const detail = full || e.detail || {};
  if(detail.tool){
    body.appendChild(h("h4", {text: "Tool"}));
    body.appendChild(h("pre", {text: String(detail.tool)}));
  }
  if(detail.arguments !== undefined){
    body.appendChild(h("h4", {text: "Arguments the model chose"}));
    body.appendChild(h("pre", {text: asText(detail.arguments)}));
  }
  if(detail.result !== undefined){
    body.appendChild(h("h4", {text: "Raw output"}));
    body.appendChild(h("pre", {text: asText(detail.result)}));
  }
  const rest = {};
  Object.keys(detail).forEach(function(k){
    if(["tool", "arguments", "result", "_clipped"].indexOf(k) < 0) rest[k] = detail[k];
  });
  if(Object.keys(rest).length){
    body.appendChild(h("h4", {text: "Detail"}));
    body.appendChild(h("pre", {text: JSON.stringify(rest, null, 2)}));
  }
  if(!full){
    // Says which it was: an event that aged out of the capped buffer is a
    // different thing from a service that could not be reached.
    body.appendChild(h("p", {class: "ai-note",
      text: r.status === 404
        ? "The full record is no longer held: the stream keeps a bounded number of events."
        : "The full record could not be fetched (" + reasonOf(r) + "); showing the polled summary."}));
  }
}

function asText(value){
  if(typeof value === "string") return value;
  try { return JSON.stringify(value, null, 2); }
  catch(err){ return String(value); }
}

function openItemDetail(item){
  const ok = openInPanel(item.who === "op" ? "Operator command" : "Agent \u00B7 " + item.e.kind, function(root){
    if(item.who === "op"){
      const x = item.h;
      root.appendChild(h("h4", {text: "Command"}));
      root.appendChild(kv([["cmd", x.cmd || ""], ["args", x.args || ""], ["task", x.task_id || ""],
                           ["status", x.status || ""], ["queued", x.timestamp || ""]]));
      root.appendChild(h("h4", {text: "Raw output"}));
      root.appendChild(h("pre", {text: x.output == null ? "(none yet)" : String(x.output)}));
      return;
    }
    const e = item.e;
    root.appendChild(h("h4", {text: "Event"}));
    root.appendChild(kv([["seq", String(e.seq)], ["time", e.ts || ""], ["kind", e.kind || ""]]));
    root.appendChild(h("h4", {text: "Text"}));
    root.appendChild(h("pre", {text: e.text || ""}));
    // The poll carries a clipped summary, so the full record is fetched for
    // the one line that was opened. Shown as a placeholder first: the panel
    // should not sit blank while the request is out.
    const body = h("div", {}, h("p", {class: "ai-note", text: "Loading the full record..."}));
    root.appendChild(body);
    fillEventDetail(body, e);
  });
  if(!ok) notify("info", item.who === "op" ? "Operator command" : "Agent " + item.e.kind,
                 item.who === "op" ? item.h.cmd : item.e.text, 6000);
}

// ── Rendering: drawer ──

function agentRenderDrawer(status){
  const d = document.querySelector(".ai-drawer");
  if(!d) return;
  // The same fallback the head uses: a pinned run the manager has let go
  // of has no live body, and its /status.recent row carries the status and
  // the phase the store recorded. Every other row stays "-", because the
  // live counters genuinely are not held any more.
  const c = status || (A.pinnedRow
    ? {status: A.pinnedRow.status, phase: A.pinnedRow.phase} : {});
  const max = (A.status && A.status.max_phase) || DEFAULT_MAX_PHASE;
  const title = d.querySelector(".ai-d-title");
  title.textContent = "";
  title.appendChild(document.createTextNode("\u25C6 Run " + A.rid));
  title.appendChild(h("span", {class: "ai-state " + (c.status || ""), text: c.status || "starting"}));

  const gauge = d.querySelector(".ai-d-gauge");
  const phase = Number(c.phase) || 0;
  gauge.firstChild.style.width = Math.min(100, Math.round(phase / max * 100)) + "%";

  const tok = (c.budgets && c.budgets.tokens) || {};
  const run = (c.budgets && c.budgets.runtime_seconds) || {};
  const tokHot = tok.limit && tok.used / tok.limit > 0.8;
  const runHot = run.limit && run.elapsed / run.limit > 0.8;
  const rows = d.querySelector(".ai-rows");
  rows.textContent = "";
  const det = (c.budgets && c.budgets.detections) || {};
  const tasks = c.tasks || {};
  const scope = c.scope || {};
  // Detections against their limit, not as a bare count: that budget is a
  // hard abort, so the number only means something beside its ceiling.
  const detText = det.limit == null
    ? (c.detections == null ? "-" : String(c.detections))
    : (det.used || 0) + " / " + det.limit;
  const detHot = det.limit ? (det.used || 0) >= det.limit - 1 : c.detections > 0;
  [["Phase", c.phase == null ? "-" : phase + " / " + max, false],
   ["Score", c.score == null ? "-" : String(c.score), false],
   ["Detections", detText, detHot],
   ["Tasks", tasks.total == null ? "-"
      : tasks.completed + " done, " + tasks.failed + " failed of " + tasks.total,
    tasks.failed > 0],
   ["Findings", c.findings == null ? "-" : String(c.findings), false],
   ["Tokens", fmtTokens(tok.used) + " / " + fmtTokens(tok.limit), tokHot],
   ["Runtime", fmtDuration(run.elapsed) + " / " + fmtDuration(run.limit), runHot],
   ["Risk", c.risk_profile || "-", false],
   ["OpSec", c.opsec_profile || "-", c.opsec_profile === "yolo"],
   ["Scope", (scope.allow || []).join(", ") || "-", false],
   ["Excluded", (scope.deny || []).join(", ") || "none", false],
  ].forEach(function(r){
    rows.appendChild(h("dt", {text: r[0]}));
    rows.appendChild(h("dd", {class: r[2] ? "warn" : null, text: r[1]}));
  });

  const warns = d.querySelector(".ai-d-warns");
  warns.textContent = "";
  if(A.campWarnings.length){
    warns.appendChild(h("div", {class: "ai-warns"}, h("b", {text: "OpSec"}),
      h("ul", {}, A.campWarnings.map(function(w){ return h("li", {text: String(w)}); }))));
  }
  if(A.pausePending && c.status !== "running") A.pausePending = false;
  renderPaneHead();
}

function renderLost(){
  const box = document.querySelector(".ai-d-lost");
  if(!box) return;
  box.textContent = "";
  if(A.note){
    box.appendChild(h("div", {class: "ai-lost", text: A.note}));
    return;
  }
  if(A.lost){
    box.appendChild(h("div", {class: "ai-lost"},
      "Lost contact with the agent service. The campaign may still be running there.",
      h("button", {type: "button", text: "Retry", onclick: resumePolling})));
  } else if(A.said){
    box.appendChild(h("div", {class: "ai-lost retrying"}, "The agent service is not answering; trying again with growing pauses."));
  }
}

// The card is rebuilt only when what it shows changes. The polls tick every
// 1.5s, and a button replaced between mouse-down and mouse-up swallows the click.
function renderKnocks(){
  const box = document.querySelector(".ai-d-knocks");
  if(!box) return;
  const sig = A.approvals.map(function(a){ return a.id + (A.answering[a.id] ? "*" : ""); }).join(",");
  if(sig === A.knockSig) return;
  A.knockSig = sig;
  box.textContent = "";
  A.approvals.forEach(function(ap, i){ box.appendChild(knockCard(ap, i + 1, A.approvals.length)); });
}

function evLine(ev){
  if(!ev || typeof ev.ev !== "number") return null;
  const t = ev.threshold == null ? 0 : ev.threshold;
  return fmtNum(ev.points, 0) + " \u00D7 " + fmtNum(ev.p_success_effective, 2) + " \u2212 "
    + fmtNum(ev.risk_coefficient, 0) + " \u00D7 " + fmtNum(ev.p_detect_effective, 2)
    + " = " + fmtNum(ev.ev, 1, true) + " (threshold " + fmtNum(t, 1, true) + ")";
}

function knockCard(ap, n, total){
  const cl = ap.classification || {};
  const ev = ap.ev || {};
  const busy = !!A.answering[ap.id];
  // Two reasons, because the operator decides from them: why this action is
  // gated at all (the classifier's), and why the arbiter's numbers come out
  // the way they do (the EV breakdown).
  const why1 = cl.reason || "no reason recorded";
  const notes = [];
  if(ev.detections != null) notes.push(ev.detections + " detection(s) so far");
  if(ev.p_detect_substituted) notes.push("no p_detect in the risk table, configured prior used");
  if(ev.override_decisive) notes.push("only the model's p_success override lifts it over the line");
  const line = evLine(ev);
  const num = typeof ev.ev === "number" ? ev.ev : null;
  return h("div", {class: "ai-knock"},
    h("div", {class: "ai-knock-head"}, h("span", {text: "\u26A0 Knock " + n + "/" + total}),
      h("span", {text: cl.phase ? "phase " + cl.phase : ""})),
    h("div", {class: "ai-action", text: (ap.action || "?") + (cl.action_class ? " [" + cl.action_class + "]" : "")}),
    h("div", {class: "ai-why"}, h("small", {text: "Why it asks"}), why1),
    h("div", {class: "ai-why"}, h("small", {text: "Why the numbers say so"}),
      line || "no EV was recorded for this request", notes.length ? " \u2014 " + notes.join("; ") : ""),
    h("div", {class: "ai-ev " + (num == null ? "" : num > 0 ? "pos" : "neg")},
      "EV ", h("b", {text: num == null ? "n/a" : fmtNum(num, 1, true)})),
    h("div", {class: "ai-ans"},
      h("button", {type: "button", class: "allow", text: "Allow", disabled: busy,
                   onclick: function(){ agentAnswerApproval(ap.id, true); }}),
      h("button", {type: "button", class: "deny", text: "Deny", disabled: busy,
                   onclick: function(){ agentAnswerApproval(ap.id, false); }})));
}

async function agentAnswerApproval(id, allowed){
  if(A.rid == null || A.answering[id]) return;
  A.answering[id] = true;
  renderKnocks();
  const r = await aiCall("campaign/" + A.rid + "/approve",
    {method: "POST", body: JSON.stringify({approval_id: id, allowed: allowed})});
  delete A.answering[id];
  if(r.ok){
    notify(allowed ? "success" : "info", allowed ? "Approved" : "Denied", "Your answer was sent to the agent.", 4000);
    A.approvals = A.approvals.filter(function(a){ return a.id !== id; });
  } else if(r.status === 404){
    // Answered elsewhere, or the agent gave up waiting: nothing left to decide.
    notify("warning", "Approval closed", "That request was already answered or has timed out.", 6000);
    A.approvals = A.approvals.filter(function(a){ return a.id !== id; });
  } else {
    // The card stays, so the operator can try again.
    notify("error", "Answer not delivered", reasonOf(r), 7000);
  }
  renderKnocks();
}

// ── Campaign controls ──

async function control(action){
  if(A.rid == null) return;
  const r = await aiCall("campaign/" + A.rid + "/" + action, {method: "POST", body: "{}"});
  if(!r.ok) notify("error", "Could not " + action, reasonOf(r), 6000);
  schedule("drawer", 0);
}

function onPause(){
  if(A.camp && A.camp.status === "paused") return control("resume");
  // A request, not an instant: the campaign reads "paused" once it reaches
  // its next model call, so say so rather than leave the button looking dead.
  A.pausePending = true;
  notify("info", "Pause requested", "The campaign pauses at its next step.", 4000);
  renderPaneHead();
  return control("pause");
}

function onStop(){
  if(!confirm("Stop campaign " + A.rid + "? Beacon intervals are restored and the run ends as aborted.")) return;
  return control("stop");
}

// Puts the GUI back the way it is without a campaign, which is what the
// grace period does on its own for a run that ended while being watched.
// A pinned run has no grace period, so this is its way out.
function onClosePane(){
  teardown();
}

// ── Reading a campaign back: the path, the findings, the model ──
//
// Three views over what the agent already wrote, and nothing else. They
// read the store through the service, so a campaign that finished months
// ago answers exactly as the one running now does -- which is the whole
// reason they exist: every other /campaign/<id> route resolves through the
// manager, and the manager knows live campaigns only.
//
// Each is reachable twice. As a tab beside the stream for the campaign
// being watched, and from the status panel for any run in the store --
// including a finished one, whose pane was torn down when the grace
// period ended, so the panel is the only place its tabs can live.
//
// The rule the three of them are arranged around: **an attribution is
// shown where the store proves it, and named where it does not.** A
// finding's task is not recorded; neither is a finding's phase, a
// detection's task, or the beacon a task ran against. The service sends
// one sentence per gap and the views print it at the place the gap is.
// Nothing is placed by timestamp to cover for a missing column, because a
// view that guessed would be read as one that knew.

const TABS = ["stream", "goals", "graph", "path", "findings", "llm",
              "service"];

const TAB_LABELS = {stream: "Stream", path: "Path", findings: "Findings",
                    llm: "LLM", graph: "Graph", goals: "Goals",
                    service: "Service"};

const TAB_HELP = {
  stream: "every event the campaign emitted, as it arrives",
  path: "run, phase, task and the model calls each task spent",
  findings: "every finding with its evidence, its proof basis and your triage",
  llm: "what the model cost, which link answered, and against which budget",
  graph: "the campaign as a canvas: typed cards, labelled edges and the goals you set",
  goals: "the objectives you set, their state and the rows you cited for them",
  service: "the service as it stands now: which link answers, its capability tier, its OpSec warnings \u2014 not a reading of one campaign",
};

// Mirrors queries.TRIAGE_STATUSES. Not a convenience copy: a test
// compares the two lists, so a status added in Python and not here fails
// the suite rather than producing a dropdown that submits a value the
// service refuses.
const TRIAGE_STATUSES = ["confirmed", "needs-proof", "false-positive",
                         "out-of-scope", "reported"];

const TRIAGE_HELP = {
  "confirmed": "reproduced, or accepted as real on the evidence recorded",
  "needs-proof": "plausible and not yet proven; the evidence is not enough",
  "false-positive": "checked, and not real",
  "out-of-scope": "real, and outside what this engagement authorises",
  "reported": "written into the deliverable",
};

// Mirrors queries.GOAL_STATES, and in its order. Not a convenience copy:
// a test compares the two lists, so a state added in Python and not here
// fails the suite rather than producing a control that submits a value
// the service refuses.
const GOAL_STATES = ["open", "met", "missed", "abandoned"];

const GOAL_HELP = {
  "open": "set, and not yet answered",
  "met": "you say it was reached, and the rows you cited are why",
  "missed": "you say it was not reached",
  "abandoned": "no longer wanted; kept so the record shows it was dropped",
};

const FINDING_GROUPS = ["host", "phase", "type", "proof", "run"];
const GROUP_LABELS = {host: "by host", phase: "by phase", type: "by type",
                      proof: "by proof basis", run: "by campaign"};

// What the CSV export carries, in this order. Every field a row shows is
// in it: an export that dropped the triage would be the one column the
// operator typed.
const CSV_COLUMNS = ["id", "run_id", "host", "finding_type", "proof_basis",
                     "origin", "triage_status", "triage_note", "timestamp",
                     "data", "evidence"];

// ── A view instance ──
//
// One per mount, not one shared: the pane can be on Findings for run 4
// while the panel shows the whole store's findings, and a single state
// object would have the two overwriting each other's filter.

// The canvas's own state. Here and not in the DOM for the reason the
// notes are: the view is rebuilt by its own poll, and a transform read
// back out of an attribute would be whatever the last redraw wrote.
function newGraphState(){
  return {cam: null, off: {}, sel: null, hash: "", detail: null,
          fetched: {}, busy: {}};
}

function newView(rid, kind){
  return {rid: rid, kind: kind, data: null, error: "", loading: false,
          group: "host",
          filter: {text: "", host: "", type: "", proof: "", triage: ""},
          // Typed values live here, not in the DOM, for the reason the
          // campaign form says: the view is rebuilt by its own poll and
          // by every filter change, and a note read back out of the input
          // would be lost on the next redraw.
          notes: {},
          graph: newGraphState(),
          // The goals in scope, their own answer, and the sentence being
          // typed. In the view's state for the reason the notes are: the
          // poll rebuilds this view, and a half-written goal read back
          // out of an input would be gone.
          goals: null, goalText: "", goalNote: "", goalBusy: false,
          goalScope: "run", citing: {},
          open: {}, triaging: {}, call: null, callBody: null,
          scrollToCall: false, panel: false};
}

function viewRoute(v){
  // The goals are not a per-campaign read model like the others: one goal
  // can outlive any campaign, so its route takes the run as a filter
  // rather than owning it as a path segment. No run means the whole
  // engagement's, which is the only place an engagement goal can be read
  // on its own.
  // The service is one answer, not a campaign's: /status says the same
  // thing whichever run is on the surface, so the run is not in it.
  if(v.kind === "service") return "status";
  if(v.kind === "goals") return v.rid == null ? "goals" : "goals?run_id=" + v.rid;
  // The cross-run path is the run index: a path drawn through every run in
  // the store at once would be a shape nobody can read, and what the
  // operator wants there is which run to open.
  if(v.rid == null) return v.kind === "path" ? "store/runs" : "store/" + v.kind;
  return "campaign/" + v.rid + "/" + v.kind;
}

function viewTitle(v){
  const scope = v.rid == null ? "all campaigns" : "run " + v.rid;
  return TAB_LABELS[v.kind] + " \u00B7 " + scope;
}

async function loadView(v, host){
  v.loading = true;
  renderView(v, host);
  const r = await aiCall(viewRoute(v));
  v.loading = false;
  if(r.ok && r.data && typeof r.data === "object"){
    v.data = r.data;
    v.error = "";
  } else {
    // 404 is final and says so; everything else is the service's own
    // reason, which reasonOf() already writes for an operator.
    v.error = r.status === 404 && v.rid != null
      ? "The agent service has no run " + v.rid + " in its store."
      : reasonOf(r);
    v.data = null;
  }
  renderView(v, host);
  return r;
}

// ── The tab strip, in the pane head and in the panel ──
//
// Which tab is current is not a parameter: markTabs() sets it from the
// DOM after the strip is built, in both mounts, so the strip itself does
// not need to know.

function tabStrip(onPick, kinds){
  const names = kinds || TABS;
  return h("span", {class: "ai-tabs"}, names.map(function(tab){
    return h("button", {type: "button", class: "ai-tab", "data-tab": tab,
                        title: TAB_LABELS[tab] + " \u2014 " + TAB_HELP[tab],
                        text: TAB_LABELS[tab],
                        onclick: function(){ onPick(tab); }});
  }));
}

function markTabs(root, active){
  const tabs = root.querySelectorAll(".ai-tab");
  for(let i = 0; i < tabs.length; i++){
    const on = tabs[i].getAttribute("data-tab") === active;
    tabs[i].classList.toggle("on", on);
    tabs[i].setAttribute("aria-pressed", on ? "true" : "false");
  }
}

function paneViewHost(){
  return document.querySelector(".ai-pane .ai-view");
}

function setTab(tab){
  A.tab = tab;
  const host = paneViewHost();
  if(tab !== "stream" && host){
    if(!A.paneView || A.paneView.kind !== tab || A.paneView.rid !== A.rid){
      A.paneView = newView(A.rid, tab);
    }
    renderPaneHead();
    loadView(A.paneView, host).catch(report);
    return;
  }
  renderPaneHead();
  agentRenderStream(A.events);
}

// ── Rendering: the shell every view shares ──

function renderView(v, host){
  if(!host) return;
  // The canvas is the one view that can decline a redraw: its answer
  // carries a content hash, and a campaign between dispatches is most
  // polls. A rebuild that changed nothing would still have thrown away
  // the selection and the viewport.
  if(v.kind === "graph" && v.data && !v.error
     && !graphShouldDraw(v.graph, v.data,
                         !!host.querySelector(".ai-g-svg"))){
    return;
  }
  host.textContent = "";
  host.appendChild(viewBar(v, host));
  // After the bar, because that is what carries the strip: marking a tab
  // before it exists is how the first version drew three unmarked tabs.
  if(v.panel) markTabs(host, v.kind);
  if(v.error){
    host.appendChild(h("p", {class: "ai-bad", text: v.error}));
    return;
  }
  if(!v.data){
    host.appendChild(h("p", {class: "ai-note",
      text: v.loading ? "Reading the campaign store\u2026"
                      : "Nothing has been read yet."}));
    return;
  }
  const body = h("div", {class: "ai-v-body"});
  host.appendChild(body);
  // Recorded as it is drawn, so the chooser can show a shape for every
  // view the operator has opened without asking the store again.
  A.thumbs[v.kind] = thumbBars(v.kind, v.data);
  if(v.kind === "path") drawPath(v, body);
  else if(v.kind === "findings") drawFindings(v, body, host);
  else if(v.kind === "graph") drawGraph(v, body, host);
  else if(v.kind === "goals") drawGoals(v, body, host);
  else if(v.kind === "service") drawService(body, v.data);
  else drawLlm(v, body, host);
}

function viewBar(v, host){
  const bar = h("div", {class: "ai-v-bar"},
    h("span", {class: "ai-v-title", text: viewTitle(v)}));
  if(v.panel){
    // The pane's tab follows the run on its own timer; a view in the panel
    // is a snapshot, so it carries the way to take another one.
    bar.appendChild(tabStrip(function(kind){
      v.kind = kind;
      v.data = null;
      v.call = null;
      v.callBody = null;
      v.graph = newGraphState();
      markTabs(host, kind);
      loadView(v, host).catch(report);
    }, ["goals", "graph", "path", "findings", "llm", "service"]));
    bar.appendChild(h("button", {class: "ai-btn-inline", type: "button",
      text: "Refresh", title: "Read the campaign store again",
      onclick: function(){
        // The goals too: they have their own route and are read once per
        // view, so without this a goal answered on the canvas left the
        // band showing what it was.
        v.goals = null;
        loadView(v, host).catch(report);
      }}));
  }
  if(v.loading) bar.appendChild(h("span", {class: "ai-note", text: "reading\u2026"}));
  return bar;
}

function gapText(data, id){
  const list = data && Array.isArray(data.gaps) ? data.gaps : [];
  for(let i = 0; i < list.length; i++){
    if(list[i] && list[i].id === id) return String(list[i].text || "");
  }
  return "";
}

// A short label per gap, for the row it belongs to. The sentence itself is
// printed once, in the footer below: the first version put the whole
// paragraph under every task, which was the same 40 words three times in
// one screen and taught the reader to skip it.
const GAP_CHIPS = {
  "finding-task": "task not recorded",
  "finding-phase": "phase not recorded",
  "task-beacon": "beacon not recorded",
  "detection-task": "task not recorded",
  "caller-name": "shares its name",
  "knock-phase": "phase not recorded",
  "citation-row": "row no longer there",
};

function gapChip(id){
  if(!id) return null;
  return h("span", {class: "ai-gap-chip", text: GAP_CHIPS[id] || "not recorded",
                    title: "The store cannot carry this; see \u201CWhat the "
                           + "store does not carry\u201D below."});
}

// Every gap the drawn rows actually hit, once each, in the order the view
// met them. Not the service's whole list: a sentence about detections on a
// run that had none is a caveat about nothing.
function gapFooter(data, ids){
  const seen = [];
  (ids || []).forEach(function(id){
    if(id && seen.indexOf(id) < 0) seen.push(id);
  });
  if(!seen.length) return null;
  return h("div", {class: "ai-v-group"},
    h("h5", {text: "What the store does not carry"}),
    h("ul", {class: "ai-v-list"}, seen.map(function(id){
      return h("li", {}, h("b", {class: "ai-gap-chip",
                                text: GAP_CHIPS[id] || "not recorded"}),
                       h("span", {text: " " + gapText(data, id)}));
    })),
    h("p", {class: "ai-note",
      text: "Each of these is a column the agent does not write. Nothing "
            + "above is placed by timestamp to stand in for one: a view "
            + "that guessed would be read as one that knew."}));
}

// A missing attribution, drawn as what it is. Marked up so it reads as a
// statement about the record and not as a value: the alternative, leaving
// the field blank, is what makes a reader fill it in themselves.
function gapNote(data, id){
  const text = gapText(data, id);
  if(!text) return null;
  return h("div", {class: "ai-gap"}, h("b", {text: "not recorded"}),
           h("span", {text: " " + text}));
}

// ── The campaign canvas: what is drawn, decided where node can check it ──
//
// The renderer is split in two, and this is the half that decides
// *content*. It is pure -- no `document`, no `window` -- for one reason:
// every label and every edge of the canvas lives here, and a claim about
// what an operator sees should be checkable without a browser. The thin
// half below turns the draw list into SVG with `createElementNS`, and is
// short enough to read.
//
// The arithmetic is the pivot map's, which already works in this page: a
// screen-to-world conversion, a wheel that zooms about the cursor, a drag
// that pans, and fit-all. What is not taken from it is the canvas: these
// nodes are cards of several lines of text that have to be clickable,
// selectable, findable with the browser's own search and reachable by a
// screen reader, and in SVG all four are free.

const GRAPH_ZOOM = {min: 0.35, max: 2.2};

// Which node kinds stand on their own with no edge reaching them. The run
// is the root of the drawing and the authorisation sits beside it; the
// layout draws no edge between them, because no column carries one.
const GRAPH_ROOTS = ["run", "authorisation"];

// Every node any un-switched edge touches, walked from the roots. The
// walk is undirected on purpose: a goal is reached by the citations under
// it, and those edges run *into* the goal.
function graphReached(layout, off){
  const reached = {};
  const nodes = (layout && layout.nodes) || [];
  const edges = (layout && layout.edges) || [];
  nodes.forEach(function(n){
    if(GRAPH_ROOTS.indexOf(n.kind) >= 0) reached[n.id] = true;
  });
  let moved = true;
  while(moved){
    moved = false;
    edges.forEach(function(e){
      if(off && off[e.family]) return;
      if(reached[e.from] && !reached[e.to]){ reached[e.to] = true; moved = true; }
      if(reached[e.to] && !reached[e.from]){ reached[e.from] = true; moved = true; }
    });
  }
  return reached;
}

// The nodes the filter stranded: reachable with every family on, and no
// longer reachable with these off. Stated as a difference rather than as
// "unreachable now", and the difference is the point -- a goal met with
// nothing cited has no edge at all, and dimming it on first paint would
// mark a verdict nobody has supported as though the operator had hidden
// it.
function graphStranded(layout, off){
  const whole = graphReached(layout, null);
  const now = graphReached(layout, off);
  const out = [];
  ((layout && layout.nodes) || []).forEach(function(n){
    if(whole[n.id] && !now[n.id]) out.push(n.id);
  });
  return out;
}

// The layout as a flat list of things to draw. Labels are their own list
// so the builder can put them above the cards and drop them when the
// zoom makes them unreadable, without touching the geometry.
function graphDrawList(layout, state){
  const off = (state && state.off) || {};
  const sel = (state && state.sel) || null;
  const dim = {};
  graphStranded(layout, off).forEach(function(id){ dim[id] = true; });
  const at = {};
  const nodes = (layout && layout.nodes) || [];
  nodes.forEach(function(n){ at[n.id] = n; });

  const edges = [];
  const labels = [];
  ((layout && layout.edges) || []).forEach(function(e, index){
    if(off[e.family]) return;
    const a = at[e.from];
    const b = at[e.to];
    if(!a || !b) return;
    const x1 = a.x + a.w;
    const y1 = a.y + a.h / 2;
    const x2 = b.x;
    const y2 = b.y + b.h / 2;
    const mid = (x1 + x2) / 2;
    const faded = !!(dim[e.from] || dim[e.to]);
    edges.push({
      id: "ge" + index, from: e.from, to: e.to, family: e.family,
      cls: "ai-g-e f-" + e.family + " s-" + (e.style || "solid")
           + (faded ? " dim" : ""),
      d: "M" + x1 + " " + y1 + " C" + mid + " " + y1 + " " + mid + " "
         + y2 + " " + x2 + " " + y2,
      dim: faded, gap: e.gap || null, basis: e.basis});
    labels.push({
      cls: "ai-g-el f-" + e.family + (faded ? " dim" : ""),
      x: mid, y: (y1 + y2) / 2 - 3, anchor: "middle",
      text: e.label, family: e.family, dim: faded});
  });

  return {
    edges: edges,
    labels: labels,
    nodes: nodes.map(function(n){
      const faded = !!dim[n.id];
      const chosen = n.id === sel;
      return {
        id: n.id, kind: n.kind, x: n.x, y: n.y, w: n.w, h: n.h,
        title: n.title, lines: (n.lines || []).slice(), badge: n.badge,
        accent: n.accent, gap: n.gap || null,
        cls: "ai-g-n k-" + n.kind + " a-" + (n.accent || "none")
             + (faded ? " dim" : "") + (chosen ? " sel" : ""),
        dim: faded, sel: chosen};
    })};
}

function graphScreenToWorld(cam, mx, my){
  return {x: (mx - cam.x) / cam.s, y: (my - cam.y) / cam.s};
}

function graphWorldToScreen(cam, wx, wy){
  return {x: wx * cam.s + cam.x, y: wy * cam.s + cam.y};
}

// Zoom about the cursor: the world point under it is the same before and
// after, which is the pivot map's arithmetic and the only kind of zoom
// that does not move what someone is reading.
//
// The floor is the lower of the wheel's own minimum and where the camera
// already is. Fit-all is allowed past that minimum -- a campaign larger
// than the pane has to be able to shrink to fit -- and a flat clamp here
// meant that from a fitted large campaign *both* zoom controls jumped to
// GRAPH_ZOOM.min, so "zoom out" made the drawing 3.8 times bigger.
//
// At exactly the fitted scale "out" is then a no-op, and that is the
// right answer: the whole campaign is already on screen, and further out
// is margin.
function graphZoomAt(cam, mx, my, k){
  const floor = Math.min(GRAPH_ZOOM.min, cam.s);
  const s = Math.min(GRAPH_ZOOM.max, Math.max(floor, cam.s * k));
  const point = graphScreenToWorld(cam, mx, my);
  return {s: s, x: mx - point.x * s, y: my - point.y * s};
}

// The whole world inside the viewport, centred.
//
// Clamped above but not below, and that asymmetry is deliberate: a world
// larger than the pane has to be allowed past the wheel's minimum or
// fit-all cannot fit, which is the one thing it is for. A campaign at
// every cap is about 1250 by 4700, so in a 820 by 430 pane this returns
// about 0.09 -- unreadable, and exactly the right answer to "show me the
// whole shape". The floor is there so a zero-sized world cannot produce
// a zero or a NaN transform.
function graphFitAll(world, vw, vh){
  const w = Math.max(1, (world && world.width) || 0);
  const h = Math.max(1, (world && world.height) || 0);
  const k = Math.min(vw / w, vh / h);
  const s = Math.min(GRAPH_ZOOM.max, isFinite(k) && k > 0 ? k : 0.01);
  return {s: s, x: (vw - w * s) / 2, y: (vh - h * s) / 2};
}

// Whether the canvas has to be rebuilt at all.
//
// The layout answer carries a content hash, and the tab rides the same
// four-second poll the other three do. An unchanged hash is a poll that
// costs one request and touches no DOM; a rebuild that changed nothing
// would still have thrown away the selection and the viewport.
function graphShouldDraw(state, layout, mounted){
  if(!layout) return false;
  if(!mounted) return true;
  return !state || state.hash !== layout.hash;
}

// The operator's viewport, kept across a redraw.
//
// A world that grew because a task was dispatched does not refit: a refit
// moves what someone was reading, and the one thing worse than a stale
// drawing is a drawing that jumps.
function graphCamFor(state, layout, vw, vh){
  const cam = state && state.cam;
  if(cam && isFinite(cam.s) && isFinite(cam.x) && isFinite(cam.y)) return cam;
  return graphFitAll(layout && layout.world, vw, vh);
}

// The focus order: left to right by rank, then down a rank in row order,
// which is the order the layout stacks them in. Tabbing through a canvas
// that jumped between ranks would be worse than no keyboard at all.
function graphTabOrder(layout){
  return ((layout && layout.nodes) || []).slice().sort(function(a, b){
    return a.x - b.x || a.y - b.y || (a.id < b.id ? -1 : 1);
  }).map(function(n){ return n.id; });
}

// ── The campaign canvas: the thin builder ──
//
// Everything above decided *what* is drawn. This turns a draw list into
// SVG and wires the controls, and it is kept deliberately thin: text goes
// in through `textContent` and nothing else, because a node's title
// carries hostnames, finding data and command excerpts -- strings from
// the target network -- and this file has never let those near innerHTML.

const SVG_NS = "http://www.w3.org/2000/svg";

// The smallest zoom at which an edge's label is still worth reading.
// Below it the labels are dropped rather than drawn as grey mush.
const GRAPH_LABEL_ZOOM = 0.62;

const GRAPH_MINI = {w: 132, h: 84};

function svgEl(tag, attrs, text){
  const el = document.createElementNS(SVG_NS, tag);
  const a = attrs || {};
  Object.keys(a).forEach(function(key){
    if(a[key] == null || a[key] === false) return;
    el.setAttribute(key, a[key] === true ? "" : a[key]);
  });
  if(text != null) el.textContent = text;
  return el;
}

// ── The eye: which view, and of which run ──
//
// Twelve bars at most. A thumbnail is a shape, not a reading, and forty
// bars in 34 pixels is a smear that says less than nothing.
const THUMB_CAP = 12;

// What a kind's answer looks like as a row of bars. Pure, and it reads
// only what the answer already carries -- the chooser never fetches, so a
// view nobody has opened has no bars and the row says so. Six requests on
// one click is the mistake views.FINDINGS_CAP was measured for.
function thumbBars(kind, data){
  if(!data || typeof data !== "object") return null;
  let rows = [];
  let cls = function(){ return ""; };
  if(kind === "goals"){
    rows = data.goals || [];
    cls = function(r){ return "s-" + (r.state || "open"); };
  } else if(kind === "findings"){
    rows = data.findings || [];
    cls = function(r){
      return String(r.proof_basis || "").indexOf("executed") === 0
        ? "p-executed" : "p-inferred";
    };
  } else if(kind === "graph"){
    rows = data.nodes || [];
    cls = function(r){ return "k-" + (r.kind || "run"); };
  } else if(kind === "path"){
    rows = data.rows || data.phases || [];
  } else if(kind === "llm"){
    rows = data.callers || data.links || [];
  }
  if(!rows.length) return null;
  return rows.slice(0, THUMB_CAP).map(function(row, i){
    // The width carries no measurement, and must not look as though it
    // did: it is the row's place in the list, so the shape differs
    // between views without claiming a quantity.
    return {w: 40 + ((i * 17) % 55), cls: cls(row)};
  });
}

function viewChooserRows(thumbs, current){
  const held = thumbs || {};
  return TABS.map(function(kind){
    return {kind: kind, label: TAB_LABELS[kind], help: TAB_HELP[kind],
            bars: held[kind] || null, current: kind === current};
  });
}

function graphLayoutClass(v){
  // A row where there is width to spend, a column where there is not.
  return v.panel ? "ai-g-split stacked" : "ai-g-split";
}

function drawGraph(v, body, host){
  const layout = v.data;
  const g = v.graph;
  body.appendChild(graphBar(v, host));

  const svg = svgEl("svg", {class: "ai-g-svg", tabindex: "0",
                            role: "group",
                            "aria-label": "The campaign as a canvas"});
  const mini = svgEl("svg", {class: "ai-mini-svg",
                             viewBox: "0 0 " + GRAPH_MINI.w + " "
                                      + GRAPH_MINI.h});
  const wrap = h("div", {class: "ai-g-wrap"});
  wrap.appendChild(svg);
  wrap.appendChild(h("div", {class: "ai-g-zoom"},
    h("button", {type: "button", class: "ai-g-zb", text: "+",
                 title: "Zoom in", onclick: function(){ graphZoomBy(v, 1.25); }}),
    h("button", {type: "button", class: "ai-g-zb", text: "\u2212",
                 title: "Zoom out", onclick: function(){ graphZoomBy(v, 1 / 1.25); }}),
    h("button", {type: "button", class: "ai-g-zb", text: "\u25A1",
                 title: "Fit the whole campaign",
                 onclick: function(){ graphFit(v); }})));
  const miniBox = h("div", {class: "ai-mini"});
  miniBox.appendChild(mini);
  wrap.appendChild(miniBox);

  // The canvas and the open card's detail share one container, which is a
  // row in the pane and a column in the panel. graphLayoutClass is the
  // whole decision, so a test can hold it without a browser.
  //
  // The legend goes above them, not below: it is the filter, and once the
  // canvas takes the height of the region a legend underneath lands past
  // the bottom of the pane's scroller as a half-cut row of checkboxes.
  const detail = h("div", {class: "ai-g-detail"});
  const split = h("div", {class: graphLayoutClass(v)});
  split.appendChild(wrap);
  split.appendChild(detail);
  body.appendChild(graphLegend(v, host));
  body.appendChild(split);

  // The elements the repaint writes into. Held on the view's state for
  // the same reason the transform is: the poll rebuilds this host, and a
  // repaint has to find its own canvas rather than query the document.
  g.el = {svg: svg, mini: mini, detail: detail, host: host};
  g.view = v;

  svg.addEventListener("mousedown", guard(function(e){ graphDrag(v, e); }));
  svg.addEventListener("wheel", guard(function(e){
    e.preventDefault();
    const box = svg.getBoundingClientRect();
    g.cam = graphZoomAt(graphCam(v), e.clientX - box.left,
                        e.clientY - box.top, e.deltaY < 0 ? 1.12 : 1 / 1.12);
    graphPaint(v);
  }), {passive: false});
  svg.addEventListener("keydown", guard(function(e){ graphKeys(v, e); }));
  mini.addEventListener("mousedown", guard(function(e){ graphMiniDrag(v, e); }));

  graphPaint(v);
  graphDetailFill(v);

  const hit = [];
  (layout.nodes || []).forEach(function(n){ if(n.gap) hit.push(n.gap); });
  (layout.edges || []).forEach(function(e){ if(e.gap) hit.push(e.gap); });
  const footer = gapFooter(layout, hit);
  if(footer) body.appendChild(footer);
}

function graphBar(v, host){
  const layout = v.data || {};
  const counts = {};
  (layout.nodes || []).forEach(function(n){
    counts[n.kind] = (counts[n.kind] || 0) + 1;
  });
  const bar = h("div", {class: "ai-g-bar"},
    h("span", {class: "ai-v-sum",
      text: (layout.nodes || []).length + " card(s) \u00B7 "
            + (layout.edges || []).length + " edge(s) \u00B7 "
            + (counts.goal || 0) + " goal(s)"}),
    h("span", {class: "ai-note",
      text: "drag to pan \u00B7 wheel to zoom \u00B7 click a card \u00B7 "
            + "0 fits, + and \u2212 zoom, arrows pan"}));
  if(v.rid != null){
    bar.appendChild(h("button", {class: "ai-btn-inline", type: "button",
      text: "Every campaign", title: "The goals that cite across campaigns",
      onclick: function(){ graphOpenRun(v, host, null); }}));
  }
  return bar;
}

// The legend is the filter: one toggle per edge family, each naming the
// column it rests on. Switching one off hides its edges and greys the
// cards nothing then reaches -- greyed and not hidden, because a card
// that vanished would read as a card the store does not hold.
function graphLegend(v, host){
  const box = h("div", {class: "ai-leg"});
  ((v.data && v.data.families) || []).forEach(function(family){
    const input = h("input", {type: "checkbox", class: "ai-leg-box"});
    input.checked = !v.graph.off[family.id];
    input.addEventListener("change", guard(function(){
      if(input.checked) delete v.graph.off[family.id];
      else v.graph.off[family.id] = true;
      label.classList.toggle("off", !input.checked);
      graphPaint(v);
    }));
    const label = h("label", {class: "ai-leg-row",
                              title: family.label + " \u2014 " + family.basis},
      input,
      h("span", {class: "ai-leg-line f-" + family.id}),
      h("span", {class: "ai-leg-name", text: family.label}),
      h("code", {class: "ai-leg-basis", text: family.basis}));
    if(!input.checked) label.classList.add("off");
    box.appendChild(label);
  });
  return box;
}

function graphCam(v){
  const el = v.graph.el && v.graph.el.svg;
  const vw = (el && el.clientWidth) || 640;
  const vh = (el && el.clientHeight) || 360;
  return graphCamFor(v.graph, v.data, vw, vh);
}

// One repaint: the draw list into the group that carries the transform,
// and the minimap beside it. The chrome is not rebuilt, so a legend
// toggle costs the cards and nothing else.
function graphPaint(v){
  const el = v.graph.el;
  if(!el || !el.svg || !v.data) return;
  const cam = v.graph.cam = graphCam(v);
  const list = graphDrawList(v.data, v.graph);
  const order = graphTabOrder(v.data);
  const cards = {};
  list.nodes.forEach(function(n){ cards[n.id] = n; });

  el.svg.textContent = "";
  const group = svgEl("g", {transform: "translate(" + cam.x + "," + cam.y
                                       + ") scale(" + cam.s + ")"});
  list.edges.forEach(function(e){
    group.appendChild(svgEl("path", {class: e.cls, d: e.d}));
  });
  if(cam.s >= GRAPH_LABEL_ZOOM){
    list.labels.forEach(function(label){
      group.appendChild(svgEl("text", {class: label.cls, x: label.x,
                                       y: label.y,
                                       "text-anchor": label.anchor},
                              label.text));
    });
  }
  order.forEach(function(id){
    const n = cards[id];
    if(n) group.appendChild(graphCard(v, n));
  });
  el.svg.appendChild(group);
  graphMini(v, cam);
  v.graph.hash = v.data.hash || "";
}

function graphCard(v, n){
  const card = svgEl("g", {class: n.cls, tabindex: "0", role: "button",
                           "aria-label": n.badge + ": " + n.title});
  card.appendChild(svgEl("rect", {class: "ai-g-card", x: n.x, y: n.y,
                                  width: n.w, height: n.h, rx: 4}));
  card.appendChild(svgEl("rect", {class: "ai-g-rail", x: n.x, y: n.y,
                                  width: 2, height: n.h}));
  card.appendChild(svgEl("text", {class: "ai-g-badge", x: n.x + n.w - 5,
                                  y: n.y + 9, "text-anchor": "end"},
                         n.badge));
  card.appendChild(svgEl("text", {class: "ai-g-title", x: n.x + 7,
                                  y: n.y + 14}, n.title));
  n.lines.forEach(function(line, i){
    card.appendChild(svgEl("text", {class: "ai-g-line", x: n.x + 7,
                                    y: n.y + 26 + i * 12}, line));
  });
  if(n.gap){
    card.appendChild(svgEl("text", {class: "ai-g-gap", x: n.x + 7,
                                    y: n.y + n.h - 3},
                           "\u26A0 " + (GAP_CHIPS[n.gap] || "not recorded")));
  }
  card.addEventListener("click", guard(function(){ graphSelect(v, n.id); }));
  card.addEventListener("keydown", guard(function(e){
    if(e.key === "Enter" || e.key === " "){
      e.preventDefault();
      graphSelect(v, n.id);
    }
  }));
  return card;
}

// The world at a scale that fits, with the viewport as a rectangle that
// can be dragged. A scaled copy of the cards rather than a second draw
// list: at this size a card is a smudge, and what the operator reads off
// it is the shape and where they are in it.
function graphMini(v, cam){
  const el = v.graph.el;
  if(!el || !el.mini || !v.data) return;
  const world = v.data.world || {width: 1, height: 1};
  const k = Math.min(GRAPH_MINI.w / Math.max(1, world.width),
                     GRAPH_MINI.h / Math.max(1, world.height));
  el.mini.textContent = "";
  const group = svgEl("g", {transform: "scale(" + k + ")"});
  (v.data.nodes || []).forEach(function(n){
    group.appendChild(svgEl("rect", {class: "ai-mini-card", x: n.x, y: n.y,
                                     width: n.w, height: n.h}));
  });
  const vw = el.svg.clientWidth || 640;
  const vh = el.svg.clientHeight || 360;
  const tl = graphScreenToWorld(cam, 0, 0);
  const br = graphScreenToWorld(cam, vw, vh);
  group.appendChild(svgEl("rect", {class: "ai-mini-vp", x: tl.x, y: tl.y,
                                   width: Math.max(4, br.x - tl.x),
                                   height: Math.max(4, br.y - tl.y)}));
  el.mini.appendChild(group);
}

// ── Moving about ──

function graphDrag(v, e){
  const start = graphCam(v);
  const from = {x: e.clientX, y: e.clientY};
  const svg = v.graph.el.svg;
  svg.classList.add("dragging");
  const onMove = guard(function(ev){
    v.graph.cam = {s: start.s, x: start.x + (ev.clientX - from.x),
                   y: start.y + (ev.clientY - from.y)};
    graphPaint(v);
  });
  const onUp = guard(function(){
    svg.classList.remove("dragging");
    document.removeEventListener("mousemove", onMove);
    document.removeEventListener("mouseup", onUp);
  });
  document.addEventListener("mousemove", onMove);
  document.addEventListener("mouseup", onUp);
}

function graphMiniDrag(v, e){
  const world = (v.data && v.data.world) || {width: 1, height: 1};
  const k = Math.min(GRAPH_MINI.w / Math.max(1, world.width),
                     GRAPH_MINI.h / Math.max(1, world.height));
  const mini = v.graph.el.mini;
  const centre = guard(function(ev){
    const box = mini.getBoundingClientRect();
    const scale = box.width ? GRAPH_MINI.w / box.width : 1;
    const wx = (ev.clientX - box.left) * scale / k;
    const wy = (ev.clientY - box.top) * scale / k;
    const cam = graphCam(v);
    const vw = v.graph.el.svg.clientWidth || 640;
    const vh = v.graph.el.svg.clientHeight || 360;
    v.graph.cam = {s: cam.s, x: vw / 2 - wx * cam.s, y: vh / 2 - wy * cam.s};
    graphPaint(v);
  });
  centre(e);
  const onUp = guard(function(){
    document.removeEventListener("mousemove", centre);
    document.removeEventListener("mouseup", onUp);
  });
  document.addEventListener("mousemove", centre);
  document.addEventListener("mouseup", onUp);
}

function graphZoomBy(v, k){
  const el = v.graph.el.svg;
  v.graph.cam = graphZoomAt(graphCam(v), (el.clientWidth || 640) / 2,
                            (el.clientHeight || 360) / 2, k);
  graphPaint(v);
}

function graphFit(v){
  const el = v.graph.el.svg;
  v.graph.cam = graphFitAll(v.data && v.data.world, el.clientWidth || 640,
                            el.clientHeight || 360);
  graphPaint(v);
}

function graphKeys(v, e){
  const step = 40;
  const cam = graphCam(v);
  if(e.key === "0") graphFit(v);
  else if(e.key === "+" || e.key === "=") graphZoomBy(v, 1.25);
  else if(e.key === "-") graphZoomBy(v, 1 / 1.25);
  else if(e.key === "ArrowLeft") graphPan(v, cam, step, 0);
  else if(e.key === "ArrowRight") graphPan(v, cam, -step, 0);
  else if(e.key === "ArrowUp") graphPan(v, cam, 0, step);
  else if(e.key === "ArrowDown") graphPan(v, cam, 0, -step);
  else return;
  e.preventDefault();
}

function graphPan(v, cam, dx, dy){
  v.graph.cam = {s: cam.s, x: cam.x + dx, y: cam.y + dy};
  graphPaint(v);
}

// ── What a card opens ──

function graphSelect(v, id){
  v.graph.sel = v.graph.sel === id ? null : id;
  graphPaint(v);
  graphDetailFill(v);
  if(v.graph.sel) graphOpenDetail(v).catch(report);
}

function graphNode(v, id){
  const nodes = (v.data && v.data.nodes) || [];
  for(let i = 0; i < nodes.length; i++){
    if(nodes[i].id === id) return nodes[i];
  }
  return null;
}

// Which id a card carries decides what a goal citing it would be citing.
// Mirrors queries.CITATION_KINDS; a test compares the two, so a fifth
// kind added in Python and not here fails the suite rather than offering
// a citation the service refuses.
//
// Keyed by the id field rather than by the node kind on purpose: an
// `odd-finding` carries `finding_id` and a `decision` carries
// `approval_id`, so both become citable without being named twice.
const GRAPH_CITE_REFS = {finding_id: "finding", task_id: "task",
                         approval_id: "approval",
                         score_event_id: "score_event"};

function graphCitableRef(node){
  const d = (node && node.detail) || {};
  // The branch that was not taken carries the approval's id so its card
  // can name the fork, and it is not a row. A goal resting on it would
  // rest on something that never happened.
  if(d.is_row === false) return null;
  const field = Object.keys(GRAPH_CITE_REFS).filter(function(name){
    return d[name] != null;
  })[0];
  if(!field) return null;
  return {kind: GRAPH_CITE_REFS[field], ref_id: d[field]};
}

// The goals are already on the canvas as cards, so citing one needs no
// second request. The honest limit: a goal past the cap has no card and
// cannot be cited here, which is what the `omitted` card says.
function graphCiteControl(v, node){
  const row = h("div", {class: "ai-g-cite"});
  const ref = graphCitableRef(node);
  // Not every card is a row the store can cite: the run, a phase, the
  // omitted card, the branch not taken. Those get an empty container
  // rather than a null the detail panel would try to append, and rather
  // than a sentence telling an operator something they never asked.
  if(!ref) return row;
  const goals = ((v.data && v.data.nodes) || []).filter(function(n){
    return n.kind === "goal";
  });
  if(!goals.length){
    row.appendChild(h("p", {class: "ai-note",
      text: "No goal is drawn here, so there is nothing to cite this "
            + "card for. A goal is written on the Goals tab."}));
    return row;
  }
  row.appendChild(h("span", {class: "ai-note",
                             text: "cite this " + ref.kind + " for:"}));
  goals.forEach(function(goal){
    const d = goal.detail || {};
    row.appendChild(h("button", {type: "button", class: "ai-goal-state",
      text: goalShort(goal.title), title: "Cite this card for \u201C"
        + (goal.title || "") + "\u201D",
      disabled: !!v.graph.busy[node.id],
      onclick: function(){ graphCite(v, node, d.goal_id, goal.title)
                             .catch(report); }}));
  });
  return row;
}

async function graphCite(v, node, goalId, said){
  const ref = graphCitableRef(node);
  if(!ref || goalId == null) return;
  v.graph.busy[node.id] = true;
  graphDetailFill(v);
  const r = await aiCall("goals/" + goalId + "/cite", {
    method: "POST",
    body: JSON.stringify({kind: ref.kind, ref_id: ref.ref_id})});
  delete v.graph.busy[node.id];
  if(r.ok && (r.data == null || typeof r.data === "object")){
    notify("success", "Cited",
           goalShort(said) + " \u2190 " + ref.kind + " " + ref.ref_id, 3000);
    // The `cites` edge and the goal's own count both come from the
    // layout, so the drawing has to be read again for either to move.
    v.goals = null;
    await loadView(v, v.graph.el ? v.graph.el.host : null);
    return;
  }
  notify("error", "Cite failed", reasonOf(r), 7000);
  graphDetailFill(v);
}

function graphDetailFill(v){
  const el = v.graph.el;
  if(!el || !el.detail) return;
  const box = el.detail;
  box.textContent = "";
  const node = graphNode(v, v.graph.sel);
  if(!node){
    box.appendChild(h("p", {class: "ai-note",
      text: "Click a card and what the store holds about it appears here, "
            + "with the column it came from. A finding's evidence and a "
            + "model call's text are fetched when the card is opened, "
            + "never carried by the poll."}));
    return;
  }
  const d = node.detail || {};
  box.appendChild(h("h5", {text: node.badge + " \u00B7 " + node.title}));
  if(node.lines.length){
    box.appendChild(h("ul", {class: "ai-v-list"}, node.lines.map(function(line){
      return h("li", {text: line});
    })));
  }
  if(d.facts && d.facts.length){
    box.appendChild(h("dl", {class: "ai-g-rows"}, d.facts.map(function(pair){
      return h("div", {class: "ai-g-row"},
        h("dt", {text: String(pair[0])}),
        h("dd", {text: pair[1] == null ? "\u2014" : String(pair[1])}));
    })));
  }
  if(d.table){
    box.appendChild(h("p", {class: "ai-note", text: "from " + d.table}));
  }
  if(d.is_row === false){
    box.appendChild(h("div", {class: "ai-gap"}, h("b", {text: "not a row"}),
      h("span", {text: " " + (d.note || "")})));
  } else if(d.note){
    box.appendChild(h("p", {class: "ai-note", text: d.note}));
  }
  if(node.gap) box.appendChild(gapNote(v.data, node.gap));
  // A task card that names a goal says so here, with the sentence that
  // keeps it from reading as the operator's verdict. Above the cite
  // control on purpose: the next thing the panel offers is *citing* this
  // card for a goal, which is the other claim entirely.
  if(d.served_goal) box.appendChild(graphServedNote(v, d.served_goal));
  if(node.kind === "goal") box.appendChild(graphGoalControls(v, node));
  else box.appendChild(graphCiteControl(v, node));
  if(node.kind === "elsewhere" && d.run_id != null){
    box.appendChild(h("button", {class: "ai-btn-inline", type: "button",
      text: "Open run " + d.run_id,
      title: "Draw the campaign that holds the row this citation names",
      onclick: function(){ graphOpenRun(v, el.host, d.run_id); }}));
  }
  const slot = h("div", {class: "ai-g-fetched"});
  box.appendChild(slot);
  v.graph.el.slot = slot;
  if(v.graph.busy[node.id]){
    slot.appendChild(h("p", {class: "ai-note", text: "reading\u2026"}));
  }
}

// A task card's goal, drawn as recorded provenance and nothing more.
//
// The `b` reads "recorded at dispatch" and not the goal's state, because
// the state belongs to the goal's own card and to the operator who wrote
// it. A goal whose row has left the store is named rather than dropped:
// what the orchestrator said is part of the record even once the goal
// has gone.
function graphServedNote(v, goal){
  const box = h("div", {class: "ai-g-served"},
    h("b", {text: "recorded at dispatch"}));
  if(!goal.present){
    box.appendChild(h("span", {text: " goal #" + goal.goal_id + " \u2014 "
      + (goal.absent_reason || "no longer in the store")}));
    return box;
  }
  box.appendChild(h("span", {text: " for goal #" + goal.goal_id + " \u00B7 "
    + (goal.state || "?") + " \u2014 " + (goal.text || "")}));
  box.appendChild(h("p", {class: "ai-note",
    text: (goal.basis || "tasks.goal_id") + ". " + servedNote(v)}));
  return box;
}

// Answering a goal from the canvas. Writing one is done where its
// evidence is -- the Goals band above the findings list -- but an
// operator looking at the drawing is exactly who decides a goal is met.
function graphGoalControls(v, node){
  const d = node.detail || {};
  const row = h("div", {class: "ai-goal-set"});
  GOAL_STATES.forEach(function(state){
    row.appendChild(h("button", {type: "button",
      class: "ai-goal-state" + (state === d.state ? " on" : ""),
      text: state, title: GOAL_HELP[state] || "",
      disabled: !!v.graph.busy[node.id],
      onclick: function(){ setGoalState(v, node, state).catch(report); }}));
  });
  const box = h("div", {class: "ai-goal-box"}, row);
  box.appendChild(h("p", {class: "ai-note",
    text: "The state is your verdict: nothing derives it from the rows, "
          + "and no tool can write it. " + (d.citation_count
      ? d.citation_count + " row(s) are cited for it."
      : "No row is cited for it.")}));
  if(d.served_count){
    // The other edge that reaches this card, said apart from the
    // citations. A reader who took the planning loop's own account of
    // its work for the operator's judgement of it would be reading the
    // one thing this surface refuses to claim.
    box.appendChild(h("p", {class: "ai-note"},
      h("b", {text: "recorded at dispatch"}),
      h("span", {text: " " + d.served_count + " task(s) name this goal in "
                       + "tasks.goal_id. " + servedNote(v)})));
  }
  return box;
}

// The one sentence that keeps `served` from reading as `cites`. Taken
// from the answer rather than written here: views.GOAL_LINK_NOTE is the
// single place it exists, and a copy in this file would be free to
// drift from the column it describes.
function servedNote(v){
  return (v && v.data && v.data.served_note) || "";
}

async function setGoalState(v, node, state){
  const id = (node.detail || {}).goal_id;
  if(id == null || v.graph.busy[node.id]) return;
  v.graph.busy[node.id] = true;
  graphDetailFill(v);
  const host = v.graph.el && v.graph.el.host;
  const r = await goalWrite(v, host, id, {state: state});
  delete v.graph.busy[node.id];
  if(r.ok && r.data && typeof r.data === "object"){
    notify("success", "Goal " + state, "Goal " + id + " is now " + state, 3000);
    // Reread rather than patched in place: the store stamps decided_at
    // and the layout's hash moves, which is what makes the redraw happen.
    if(host) loadView(v, host).catch(report);
  } else {
    notify("error", "Goal not changed", reasonOf(r), 7000);
    graphDetailFill(v);
  }
}

function graphOpenRun(v, host, rid){
  if(v.panel && host){
    // The panel is a snapshot of one scope, so it follows the stub.
    v.rid = rid;
    v.data = null;
    v.graph = newGraphState();
    renderView(v, host);
    loadView(v, host).catch(report);
    return;
  }
  // The pane follows the campaign being watched and must not be moved off
  // it, so another campaign's canvas opens beside it.
  openViewPanel(rid, "graph");
}

// One fetch per route, kept: a card opened twice should not ask twice,
// and the three routes this reaches already serve the heavy text.
async function graphFetch(v, route){
  if(Object.prototype.hasOwnProperty.call(v.graph.fetched, route)){
    return v.graph.fetched[route];
  }
  const r = await aiCall(route);
  v.graph.fetched[route] = (r.ok && r.data && typeof r.data === "object")
    ? r.data : null;
  return v.graph.fetched[route];
}

// Which route fills a card's detail panel, or null when the card carries
// its own facts. Pure, and separate from the fetch, because the pairing
// is the thing that can be wrong: three kinds were marked as fetched and
// had their facts stripped from the poll while no branch here matched
// them, so their detail panel was empty for good and a phase card
// printed "the path answer carries no row for this card".
function graphDetailRoute(rid, detail){
  if(rid == null || !detail || !detail.fetched) return null;
  if(detail.finding_id != null) return "campaign/" + rid + "/findings";
  if(detail.caller_context != null) return "campaign/" + rid + "/llm";
  if(detail.task_id != null) return "campaign/" + rid + "/path";
  return null;
}

// The heavy text, fetched when a card is opened and never polled. No new
// route: a finding's evidence is in "findings", a model call's text in
// "llm", and a task's own closing answer in "path".
async function graphOpenDetail(v){
  const node = graphNode(v, v.graph.sel);
  if(!node) return;
  const d = node.detail || {};
  const rid = v.rid != null ? v.rid : d.run_id;
  const route = graphDetailRoute(rid, d);
  if(!route) return;
  v.graph.busy[node.id] = true;
  graphDetailFill(v);
  const data = await graphFetch(v, route);
  delete v.graph.busy[node.id];
  if(v.graph.sel !== node.id) return;
  graphDetailFill(v);
  const slot = v.graph.el.slot;
  if(!slot) return;
  if(!data){
    slot.appendChild(h("p", {class: "ai-note",
      text: "The store could not be read for this card's own text."}));
    return;
  }
  if(d.finding_id != null) graphFindingText(slot, data, d.finding_id);
  else if(d.caller_context != null) graphCallList(v, slot, rid, data, d);
  else graphTaskText(slot, data, d);
}

function graphFindingText(slot, data, id){
  const rows = (data.findings || []).filter(function(row){
    return row.id === id;
  });
  if(!rows.length){
    slot.appendChild(h("p", {class: "ai-note",
      text: "This finding is no longer in the store's answer."}));
    return;
  }
  const row = rows[0];
  slot.appendChild(h("p", {class: "ai-v-sum", text: row.data || ""}));
  if(row.evidence_chars) slot.appendChild(evidenceBox(row, 0));
  else slot.appendChild(h("p", {class: "ai-note",
    text: "The agent recorded no evidence for this finding."}));
}

function graphCallList(v, slot, rid, data, d){
  const rows = (data.calls || []).filter(function(row){
    return row.caller_context === d.caller_context;
  });
  if(!rows.length){
    slot.appendChild(h("p", {class: "ai-note",
      text: "No model call of this caller is in the store's answer."}));
    return;
  }
  slot.appendChild(h("ul", {class: "ai-v-list"}, rows.map(function(row){
    const text = h("div", {class: "ai-g-calltext"});
    return h("li", {},
      h("span", {class: "ai-node-meta",
        text: "#" + row.id + " \u00B7 " + row.status + " \u00B7 "
              + fmtTokens(row.total_tokens) + " tokens \u00B7 "
              + callTextLabel(row)}),
      h("button", {class: "ai-btn-inline", type: "button", text: "Text",
        disabled: !(row.has_prompt || row.has_response),
        title: "This call's prompt and response, as the store holds them",
        onclick: function(){
          graphCallText(v, rid, row.id, text).catch(report);
        }}),
      text);
  })));
}

async function graphCallText(v, rid, id, box){
  box.textContent = "";
  box.appendChild(h("p", {class: "ai-note", text: "reading\u2026"}));
  const data = await graphFetch(v, "campaign/" + rid + "/llm/" + id);
  box.textContent = "";
  if(!data){
    box.appendChild(h("p", {class: "ai-note",
      text: "This call's text could not be read."}));
    return;
  }
  const state = data.text || {};
  if(state.reason){
    box.appendChild(h("div", {class: "ai-gap"}, h("b", {text: "no text"}),
      h("span", {text: " " + state.reason})));
  }
  [["prompt", data.prompt_text], ["response", data.response_text]]
    .forEach(function(pair){
      if(pair[1] == null) return;
      box.appendChild(h("div", {class: "ai-ev-box"},
        h("div", {class: "ai-ev-head", text: pair[0]}),
        h("pre", {text: String(pair[1])})));
    });
}

function graphTaskText(slot, data, d){
  const phases = data.phases || [];
  for(let i = 0; i < phases.length; i++){
    const tasks = phases[i].tasks || [];
    for(let j = 0; j < tasks.length; j++){
      if(tasks[j].id !== d.task_id) continue;
      const result = tasks[j].result || {};
      if(result.text == null){
        slot.appendChild(h("p", {class: "ai-note",
          text: "This task recorded no closing answer."}));
        return;
      }
      slot.appendChild(h("div", {class: "ai-ev-box"},
        h("div", {class: "ai-ev-head",
          text: "the task's own answer \u00B7 " + result.chars
                + " characters" + (result.clipped ? ", clipped here" : "")}),
        h("pre", {text: String(result.text)})));
      return;
    }
  }
  slot.appendChild(h("p", {class: "ai-note",
    text: "The path answer carries no row for this card."}));
}

// ── The path ──

function fmtRollup(r){
  if(!r || !r.calls) return "no model calls recorded";
  const ms = r.latency_ms || 0;
  const parts = [r.calls + (r.calls === 1 ? " call" : " calls"),
                 fmtTokens(r.total_tokens) + " tokens",
                 // Milliseconds below a second: a local model answers in
                 // single digits, and "0s of model time" reads as a
                 // missing number rather than a fast one.
                 (ms < 1000 ? ms + " ms" : fmtDuration(Math.round(ms / 1000)))
                   + " of model time"];
  if(r.errors) parts.push(r.errors + " error(s)");
  const links = (r.links || []).map(function(l){
    return (l.provider || "?") + "/" + (l.model || "?");
  });
  if(links.length) parts.push("via " + links.join(", "));
  return parts.join(" \u00B7 ");
}

function runLine(run){
  if(!run) return [];
  const out = ["phase reached " + (run.phase == null ? "-" : run.phase)];
  if((run.beacons || []).length) out.push("beacons " + run.beacons.join(", "));
  if(run.primary) out.push("primary " + (run.primary.provider || "?") + "/"
                           + (run.primary.model || "?"));
  if(run.opsec_profile) out.push("opsec " + run.opsec_profile);
  if(run.started_at) out.push("started " + run.started_at);
  if(run.completed_at) out.push("finished " + run.completed_at);
  return out;
}

function taskLine(t){
  const out = [t.lane + " lane", "status " + (t.status || "?")];
  const result = t.result || {};
  out.push(result.chars ? "result " + result.chars + " characters"
                        : "no result recorded");
  return out;
}

function knockLine(k){
  const out = [];
  if(k.action_class) out.push("class " + k.action_class);
  if(k.tier != null) out.push("tier " + k.tier);
  out.push((k.decision || "undecided")
           + (k.decided_by ? " by " + k.decided_by : ""));
  const ev = k.ev || {};
  if(typeof ev.ev === "number"){
    out.push("EV " + fmtNum(ev.ev, 1, true)
             + " (threshold " + fmtNum(ev.threshold == null ? 0 : ev.threshold, 1, true) + ")");
  } else if(k.refused_outright){
    out.push("refused outright, so nothing was weighed");
  } else if(k.skipped){
    out.push("skipped, so nothing was weighed");
  }
  return out;
}

// The tree as a flat list of {depth, kind, label, meta, gap}. Flat because
// the shape is what is being tested: a renderer that walks nested objects
// and a reader that walks the same nesting are two chances to disagree,
// and this way the node tests assert on the shape an operator sees.
function pathRows(data){
  const rows = [];
  if(!data || !data.run) return rows;
  const run = data.run;
  rows.push({depth: 0, kind: "run",
             label: "run " + run.run_id + " \u00B7 " + (run.mode || "?")
                    + " \u00B7 " + (run.status || "?"),
             meta: runLine(run), gap: null});
  (Array.isArray(data.phases) ? data.phases : []).forEach(function(ph){
    rows.push({depth: 1, kind: "phase",
               label: ph.phase == null ? "phase not recorded"
                                       : "phase " + ph.phase,
               meta: ph.basis ? ["placed by " + ph.basis] : [], gap: null});
    (ph.tasks || []).forEach(function(t){
      rows.push({depth: 2, kind: "task",
                 label: "task #" + t.id + " \u00B7 " + t.name,
                 meta: taskLine(t), gap: t.beacon_gap || null});
      // The goal it was dispatched for, as its own row under the task
      // and labelled with the column it rests on. Its own row rather
      // than a word on the task's, because what it must not be read as
      // -- the operator's verdict -- is exactly what a bare "goal: met"
      // beside a task would read as.
      if(t.goal){
        rows.push({depth: 3, kind: "goal", label: goalServedLabel(t.goal),
                   meta: goalServedMeta(t.goal, data), gap: null});
      }
      rows.push({depth: 3, kind: "llm", label: fmtRollup(t.llm),
                 meta: t.llm_basis ? ["attributed by " + t.llm_basis] : [],
                 gap: t.llm_gap || null});
    });
    (ph.knocks || []).forEach(function(k){
      rows.push({depth: 2, kind: "knock",
                 label: "knock #" + k.id + " \u00B7 " + k.action,
                 meta: knockLine(k), gap: null});
    });
  });
  const u = data.unplaced || {};
  rows.push({depth: 1, kind: "unplaced", label: "Not attributable to a task",
             meta: ["what the store records against the run and nothing "
                    + "narrower"], gap: null});
  rows.push({depth: 2, kind: "llm",
             label: "the planning loop: " + fmtRollup(u.orchestrator_llm),
             meta: u.orchestrator_llm_basis
               ? ["attributed by " + u.orchestrator_llm_basis] : [],
             gap: null});
  (u.knocks || []).forEach(function(k){
    rows.push({depth: 2, kind: "knock",
               label: "knock #" + k.id + " \u00B7 " + k.action,
               meta: knockLine(k), gap: "knock-phase"});
  });
  (u.planning_findings || []).forEach(function(f){
    rows.push({depth: 2, kind: "finding", label: findingLabel(f),
               meta: ["written by the planning loop, which runs outside "
                      + "any task", evidenceMeta(f)],
               gap: "finding-phase", finding: f});
  });
  (u.task_findings || []).forEach(function(f){
    rows.push({depth: 2, kind: "finding", label: findingLabel(f),
               meta: ["written by a task", evidenceMeta(f)],
               gap: "finding-task", finding: f});
  });
  (u.unknown_source_findings || []).forEach(function(f){
    rows.push({depth: 2, kind: "finding", label: findingLabel(f),
               meta: ["source " + (f.source || "(empty)")
                      + ", which neither tool writes", evidenceMeta(f)],
               gap: "finding-task", finding: f});
  });
  (u.detections || []).forEach(function(d){
    rows.push({depth: 2, kind: "detection",
               label: "detection \u00B7 " + d.action,
               meta: [d.risk_level + " risk", d.points + " points",
                      d.timestamp], gap: "detection-task"});
  });
  (u.unmatched_callers || []).forEach(function(c){
    rows.push({depth: 2, kind: "llm",
               label: c.caller_context + ": " + fmtRollup(c.llm),
               meta: [c.note], gap: null});
  });
  return rows;
}

function findingLabel(f){
  return (f.finding_type || "finding")
    + (f.proof_basis ? " \u00B7 " + f.proof_basis : " \u00B7 no proof basis")
    + " \u2014 " + (f.host || "(no host)") + " \u2014 " + (f.data || "");
}

// The goal a task was dispatched for, as the path draws it.
//
// "dispatched for", never "met" or "achieved": the state is carried
// because it is part of the goal's row, and the meta line says in whose
// hand that state is. The two sentences are the whole reason this is not
// one word on the task's own line.
function goalServedLabel(goal){
  if(!goal.present){
    return "goal #" + goal.goal_id + " \u2014 "
           + (goal.absent_reason || "no longer in the store");
  }
  return "dispatched for goal #" + goal.goal_id + " \u00B7 "
         + (goal.state || "?") + " \u2014 " + (goal.text || "");
}

function goalServedMeta(goal, data){
  const out = ["recorded by " + (goal.basis || "tasks.goal_id")];
  if(goal.present){
    out.push(goal.scope === "engagement" ? "the engagement's goal"
                                         : "this campaign's goal");
  }
  // The sentence comes from the answer, not from this file: the service
  // holds it once, so a copy here would be free to drift from the column
  // it describes.
  if(data && data.served_note) out.push(data.served_note);
  return out;
}

// The path draws the shape; the Findings tab is where evidence is read.
// So the size is on the row and the text is not: a tree that unrolled
// every evidence block stopped being a shape after three findings.
function evidenceMeta(f){
  return f.evidence_chars ? "evidence " + f.evidence_chars + " characters"
                          : "no evidence recorded";
}

function drawPath(v, body){
  if(v.rid == null){ drawRunIndex(v, body); return; }
  const rows = pathRows(v.data);
  if(!rows.length){
    body.appendChild(h("p", {class: "ai-note",
      text: "This run recorded nothing to draw a path from."}));
    return;
  }
  const totals = v.data.totals || {};
  body.appendChild(h("div", {class: "ai-v-sum", text:
    totals.tasks + " task(s) \u00B7 " + totals.findings + " finding(s) \u00B7 "
    + totals.knocks + " knock(s) \u00B7 " + totals.detections
    + " detection(s) \u00B7 " + totals.llm_calls + " model call(s)"}));
  const tree = h("div", {class: "ai-tree"});
  const hit = [];
  rows.forEach(function(row){
    if(row.gap) hit.push(row.gap);
    const node = h("div", {class: "ai-node d" + row.depth + " k-" + row.kind},
      h("span", {class: "ai-node-kind", text: row.kind}),
      h("span", {class: "ai-node-label", text: row.label}),
      (row.meta || []).filter(Boolean).length
        ? h("span", {class: "ai-node-meta",
                     text: (row.meta || []).filter(Boolean).join(" \u00B7 ")})
        : null,
      gapChip(row.gap));
    tree.appendChild(node);
  });
  body.appendChild(tree);
  const footer = gapFooter(v.data, hit);
  if(footer) body.appendChild(footer);
  body.appendChild(h("p", {class: "ai-note",
    text: "A finding's evidence is read in the Findings tab; here the row "
          + "says how much of it there is, so the path stays a shape."}));
}

function drawRunIndex(v, body){
  const runs = (v.data && v.data.runs) || [];
  if(!runs.length){
    body.appendChild(h("p", {class: "ai-note",
      text: "The agent store holds no campaigns yet."}));
    return;
  }
  body.appendChild(h("div", {class: "ai-v-sum",
    text: runs.length + " campaign(s) in the store, newest first. Open one "
          + "to draw its path."}));
  const table = h("table", {class: "ai-v-table"},
    h("thead", {}, h("tr", {}, ["run", "status", "mode", "phases", "tasks",
                                "findings", "knocks", "detections", "tokens",
                                "started", ""].map(function(head){
      return h("th", {text: head});
    }))));
  const tbody = h("tbody");
  runs.forEach(function(run){
    const c = run.counts || {};
    tbody.appendChild(h("tr", {},
      h("td", {text: "#" + run.run_id}),
      h("td", {}, h("span", {class: "ai-state " + (run.status || ""),
                             text: run.status || "?"})),
      h("td", {text: run.mode || "?"}),
      h("td", {text: (run.task_phases || []).join(", ") || "-"}),
      h("td", {class: "ai-n", text: String(c.tasks == null ? 0 : c.tasks)}),
      h("td", {class: "ai-n", text: (c.findings == null ? 0 : c.findings)
                                    + (c.triaged_findings
                                       ? " (" + c.triaged_findings + " triaged)" : "")}),
      h("td", {class: "ai-n", text: String(c.knocks == null ? 0 : c.knocks)}),
      h("td", {class: "ai-n" + (c.detections ? " warn" : ""),
               text: String(c.detections == null ? 0 : c.detections)}),
      h("td", {class: "ai-n", text: fmtTokens(run.tokens_used)
                                    + (run.token_limit
                                       ? " / " + fmtTokens(run.token_limit) : "")}),
      h("td", {text: String(run.started_at || "").slice(0, 19)}),
      h("td", {}, viewButtons(run.run_id))));
  });
  table.appendChild(tbody);
  body.appendChild(h("div", {class: "ai-v-scroll"}, table));
  (v.data.gaps || []).forEach(function(gap){
    body.appendChild(gapNote(v.data, gap.id));
  });
}

// ── Goals, where their evidence is ──
//
// A goal is operator work, so it is set beside the findings rather than
// inside the canvas's chrome: add one, answer one, and cite the row you
// are reading in a single click, because that is where an operator is
// when they decide a goal is met.
//
// The typed text lives in the view's state the way a triage note does,
// and for the same reason: this view is rebuilt by its own poll and by
// every filter change, and a sentence that only existed in the input
// would be gone by the time the operator reached the button.

// How much of a goal's sentence fits on a chip or in a picker.
const GOAL_SHORT = 44;

function goalShort(text){
  const flat = String(text == null ? "" : text).replace(/\s+/g, " ").trim();
  return flat.length > GOAL_SHORT ? flat.slice(0, GOAL_SHORT - 1) + "\u2026"
                                  : flat;
}

async function loadGoals(v, host){
  if(v.goalBusy) return;
  v.goalBusy = true;
  const r = await aiCall(v.rid == null ? "goals" : "goals?run_id=" + v.rid);
  v.goalBusy = false;
  v.goals = (r.ok && r.data && typeof r.data === "object")
    ? r.data : {goals: [], counts: {}, error: reasonOf(r)};
  renderView(v, host);
}

function goalsSummary(answer){
  if(!answer) return "reading\u2026";
  const counts = answer.counts || {};
  const parts = [];
  GOAL_STATES.forEach(function(state){
    if(counts[state]) parts.push(counts[state] + " " + state);
  });
  return parts.length ? parts.join(" \u00B7 ") : "none set";
}

function goalStateChip(goal){
  return h("span", {class: "ai-goal-chip s-" + goal.state,
                    title: GOAL_HELP[goal.state] || "", text: goal.state});
}

function goalScopeLabel(goal){
  return goal.scope === "engagement"
    ? "the engagement's \u00B7 outlives any one campaign"
    : "run " + goal.run_id;
}

function goalsBand(v, host){
  const answer = v.goals;
  const box = h("div", {class: "ai-goals"},
    h("div", {class: "ai-goals-head"},
      h("h5", {text: "Goals"}),
      h("span", {class: "ai-note", text: goalsSummary(answer)})));
  if(!answer){
    box.appendChild(h("p", {class: "ai-note",
      text: "Reading the goals you set\u2026"}));
    return box;
  }
  if(answer.error){
    box.appendChild(h("p", {class: "ai-bad", text: answer.error}));
    return box;
  }
  const rows = answer.goals || [];
  if(!rows.length){
    box.appendChild(h("p", {class: "ai-note",
      text: "No goal is set. A goal is your own sentence and its state is "
            + "your verdict: nothing derives one from the rows, and no "
            + "tool can write one. A campaign started with no goal set "
            + "is told of none."}));
  } else {
    box.appendChild(h("div", {class: "ai-goals-list"},
      rows.map(function(goal){ return goalRow(v, host, goal); })));
  }
  box.appendChild(goalAddRow(v, host));
  return box;
}

function goalsAnswerFor(v){
  // Two readers fill the same shape from the same route, and the fresher
  // one wins. `v.data` is the tab's poll; `v.goals` is what loadGoals
  // wrote after the operator answered a goal, cited a row or deleted
  // one. Drawing the poll unconditionally would show the state the goal
  // held a moment ago and make the answer look lost.
  return v.goals || v.data;
}

function drawGoals(v, body, host){
  v.goals = goalsAnswerFor(v);
  body.appendChild(goalsBand(v, host));
}

function goalRow(v, host, goal){
  const busy = !!v.citing[goal.id];
  const cites = goal.citations || [];
  const row = h("div", {class: "ai-goal" + (busy ? " busy" : "")},
    h("div", {class: "ai-goal-head"},
      goalStateChip(goal),
      h("span", {class: "ai-goal-text", text: goal.text || ""}),
      h("span", {class: "ai-goal-scope", text: goalScopeLabel(goal)})));
  if(goal.note){
    row.appendChild(h("div", {class: "ai-goal-why"},
      h("b", {text: "your note"}), h("span", {text: " " + goal.note})));
  }
  row.appendChild(h("div", {class: "ai-goal-cites"},
    cites.length
      ? cites.map(function(c){
          // A citation whose row is gone says so. It is still counted and
          // still named: what was cited is part of the record even once
          // the row has left the store.
          return h("span", {class: "ai-goal-cite" + (c.present ? "" : " gone"),
                            title: c.present
                              ? "The row this goal rests on"
                              : "The row this citation names is no longer "
                                + "in the store"},
            h("b", {text: c.kind}),
            h("span", {text: " " + (c.present ? c.label
                                    : "the row is no longer there")}),
            h("button", {class: "ai-goal-x", type: "button", text: "\u00D7",
              title: "Remove this citation", disabled: busy,
              onclick: function(){
                goalUncite(v, host, goal, c).catch(report);
              }}));
        })
      : h("span", {class: "ai-note",
                   text: goal.state === "met"
                     ? "met, and cited by nothing"
                     : "no row is cited for it yet"})));
  row.appendChild(goalServed(v, goal));
  row.appendChild(h("div", {class: "ai-goal-controls"},
    pick([{value: "", label: busy ? "saving\u2026" : "set state\u2026"}]
         .concat(GOAL_STATES.map(function(state){
           return {value: state, label: state};
         })), "", function(value){
      if(value) goalSet(v, host, goal, value).catch(report);
    }),
    h("button", {class: "ai-btn-inline", type: "button", text: "Delete",
      title: "Remove this goal and its citations", disabled: busy,
      onclick: function(){ goalDelete(v, host, goal).catch(report); }})));
  return row;
}

// Which tasks were dispatched for a goal, under its citations and never
// among them. A citation is yours, written after the fact: *this row is
// why I say so*. A task here named the goal in `tasks.goal_id`, which
// the orchestrator wrote the moment it dispatched: *this is what I was
// working on*. The row carries no remove button for that reason -- it is
// a record of what happened, not an edge you drew.
function goalServed(v, goal){
  const served = goal.served_by || [];
  const total = goal.served_count == null ? served.length : goal.served_count;
  const answer = v.goals || v.data || {};
  const box = h("div", {class: "ai-goal-served"},
    h("b", {text: "dispatched for it"}));
  if(!total){
    // Said rather than left blank. A goal the operator set and the
    // campaign never worked towards is exactly what an empty row hides.
    box.appendChild(h("span", {class: "ai-note",
      text: " no task names this goal"}));
    return box;
  }
  served.forEach(function(task){
    // Which campaign, when the band is reading the whole store: an
    // engagement goal's tasks reach across them, and a chip that did not
    // say would read as this campaign's row. The same rule the report's
    // citation cell follows.
    const where = (v.rid == null && task.run_id != null)
      ? " \u00B7 run " + task.run_id : "";
    box.appendChild(h("span", {class: "ai-goal-task",
      title: answer.served_note || ""},
      h("b", {text: "#" + task.id}),
      h("span", {text: " " + (task.name || "") + " \u00B7 "
                       + (task.status || "?") + where})));
  });
  // The true total, whenever the list is not all of it. A capped list
  // that did not say so would under-report the work in the one row that
  // exists to report it.
  if(total > served.length){
    box.appendChild(h("span", {class: "ai-note",
      text: " and " + (total - served.length) + " more, of " + total
            + " in all"}));
  }
  box.appendChild(h("span", {class: "ai-note",
    text: " " + (answer.served_basis || "tasks.goal_id")}));
  return box;
}

function goalAddRow(v, host){
  // No redraw on input: the value is kept in the view's state and read
  // back when the button is pressed, so the caret is never moved by a
  // poll that arrived mid-sentence.
  const text = h("input", {type: "text", class: "ai-goal-in",
                           placeholder: "a goal, in your own words",
                           value: v.goalText, disabled: v.goalBusy});
  text.addEventListener("input", guard(function(e){
    v.goalText = e.target.value;
  }));
  const note = h("input", {type: "text", class: "ai-goal-note-in",
                           placeholder: "why, or how you will know (optional)",
                           value: v.goalNote, disabled: v.goalBusy});
  note.addEventListener("input", guard(function(e){
    v.goalNote = e.target.value;
  }));
  return h("div", {class: "ai-goal-add"}, text, note,
    v.rid == null ? null
      : pick([{value: "run", label: "this campaign"},
              {value: "engagement", label: "the engagement"}],
             v.goalScope, function(value){ v.goalScope = value; }),
    h("button", {class: "ai-btn-inline", type: "button", text: "Add a goal",
      disabled: v.goalBusy,
      title: "A goal is your sentence; its state is your verdict",
      onclick: function(){ goalAdd(v, host).catch(report); }}));
}

// The cite control on a finding's own row. One click when there is one
// goal to cite for, a picker when there are several, and nothing at all
// until a goal exists -- a control whose only answer is "there is nothing
// to do" is worse than no control.
//
// Only goals that may cite this row: a goal pinned to one campaign may
// not cite another's, which is a read across engagements the service
// refuses. Offering it would be a control whose only answer is a 400.
function goalCiteControl(v, host, row){
  const goals = ((v.goals && v.goals.goals) || []).filter(function(goal){
    return goal.run_id == null || goal.run_id === row.run_id;
  });
  if(!goals.length) return null;
  if(goals.length === 1){
    const only = goals[0];
    return h("button", {class: "ai-goal-cite-btn", type: "button",
      text: "Cite for \u201C" + goalShort(only.text) + "\u201D",
      disabled: !!v.citing[only.id],
      title: "Point that goal at this finding",
      onclick: function(){ goalCite(v, host, only, row).catch(report); }});
  }
  return h("span", {class: "ai-goal-pick"},
    pick([{value: "", label: "cite for\u2026"}].concat(
           goals.map(function(goal){
             return {value: String(goal.id), label: goalShort(goal.text)};
           })), "", function(value){
      if(!value) return;
      const picked = goals.filter(function(goal){
        return String(goal.id) === value;
      })[0];
      if(picked) goalCite(v, host, picked, row).catch(report);
    }));
}

// The one place a goal is written. The band and the canvas both come
// through here, so the route, the verb and the body are in one place.
async function goalWrite(v, host, id, patch){
  return await aiCall("goals/" + id, {
    method: "POST", body: JSON.stringify(patch)});
}

async function goalAfter(v, host, r, title, said){
  if(r.ok && (r.data == null || typeof r.data === "object")){
    notify("success", title, said, 3000);
    v.goals = null;
    await loadGoals(v, host);
    return true;
  }
  notify("error", title + " failed", reasonOf(r), 7000);
  return false;
}

async function goalAdd(v, host){
  const text = String(v.goalText || "").trim();
  if(!text){
    notify("info", "A goal needs a sentence",
           "A goal is your own words for what this engagement is for.", 5000);
    return;
  }
  v.goalBusy = true;
  renderView(v, host);
  const body = {text: text};
  if(v.goalNote) body.note = v.goalNote;
  if(v.rid != null && v.goalScope !== "engagement") body.run_id = v.rid;
  const r = await aiCall("goals", {method: "POST",
                                   body: JSON.stringify(body)});
  v.goalBusy = false;
  if(await goalAfter(v, host, r, "Goal set", text)){
    v.goalText = "";
    v.goalNote = "";
    renderView(v, host);
  } else {
    renderView(v, host);
  }
}

async function goalSet(v, host, goal, state){
  v.citing[goal.id] = true;
  renderView(v, host);
  const r = await goalWrite(v, host, goal.id, {state: state});
  delete v.citing[goal.id];
  await goalAfter(v, host, r, "Goal " + state, goalShort(goal.text));
}

async function goalDelete(v, host, goal){
  v.citing[goal.id] = true;
  renderView(v, host);
  const r = await aiCall("goals/" + goal.id + "/delete", {method: "POST"});
  delete v.citing[goal.id];
  await goalAfter(v, host, r, "Goal deleted", goalShort(goal.text));
}

async function goalCite(v, host, goal, row){
  v.citing[goal.id] = true;
  renderView(v, host);
  const r = await aiCall("goals/" + goal.id + "/cite", {
    method: "POST",
    body: JSON.stringify({kind: "finding", ref_id: row.id})});
  delete v.citing[goal.id];
  await goalAfter(v, host, r, "Cited",
                  goalShort(goal.text) + " \u2190 finding " + row.id);
}

async function goalUncite(v, host, goal, citation){
  v.citing[goal.id] = true;
  renderView(v, host);
  const r = await aiCall("goals/" + goal.id + "/uncite", {
    method: "POST", body: JSON.stringify({citation_id: citation.id})});
  delete v.citing[goal.id];
  await goalAfter(v, host, r, "Citation removed", goalShort(goal.text));
}

// ── The findings ──

// `Object.create(null)` rather than `{}`: the key is a host name, a finding
// type or a proof basis, all of them text from the run, and a plain object
// answers `constructor` out of Object.prototype. The same reason
// `fbIconFor` in the page does an own-property read.
function groupFindings(rows, by){
  const keys = [];
  const bucket = Object.create(null);
  (rows || []).forEach(function(row){
    const k = findingGroupKey(row, by);
    if(!bucket[k.key]){
      keys.push(k.key);
      bucket[k.key] = {key: k.key, label: k.label, note: k.note || "",
                       rows: []};
    }
    bucket[k.key].rows.push(row);
  });
  // Alphabetical, with every bucket that exists because something is not
  // recorded last: those are honest answers and they should not head the
  // list as if they were the main story.
  keys.sort(function(a, b){
    const x = bucket[a], y = bucket[b];
    if(!!x.note !== !!y.note) return x.note ? 1 : -1;
    return x.label < y.label ? -1 : x.label > y.label ? 1 : 0;
  });
  return keys.map(function(key){ return bucket[key]; });
}

function findingGroupKey(row, by){
  if(by === "type"){
    return {key: "t:" + row.finding_type,
            label: String(row.finding_type || "(no type)")};
  }
  if(by === "proof"){
    return row.proof_basis
      ? {key: "p:" + row.proof_basis, label: String(row.proof_basis)}
      : {key: "p:none", label: "no proof basis recorded",
         note: "the agent recorded none, and none is invented here"};
  }
  if(by === "run") return {key: "r:" + row.run_id, label: "run " + row.run_id};
  if(by === "phase"){
    // A finding has no phase column, so this groups by the one thing the
    // store does say about where it came from: the planning loop wrote it,
    // or a dispatched task did. The phase itself is named as missing.
    if(row.phase != null){
      return {key: "ph:" + row.phase, label: "phase " + row.phase};
    }
    if(row.origin === "planning"){
      return {key: "ph:planning",
              label: "the planning loop \u2014 no task, no phase",
              note: "remember_finding is an orchestrator tool, so this "
                    + "finding belongs to no task and the store records no "
                    + "phase for it"};
    }
    if(row.origin === "task"){
      return {key: "ph:task",
              label: "written by a task \u2014 phase not recorded",
              note: "findings has neither a task id nor a phase, so which "
                    + "task and which phase is not in the store"};
    }
    return {key: "ph:unknown",
            label: "source " + (row.source || "(empty)")
                   + " \u2014 not one the tools write",
            note: "neither remember_finding nor log_discovery writes this "
                  + "source, so where it came from is not recorded"};
  }
  return {key: "h:" + row.host, label: String(row.host || "(no host)")};
}

function findingMatches(row, filter){
  const f = filter || {};
  if(f.host && row.host !== f.host) return false;
  if(f.type && row.finding_type !== f.type) return false;
  if(f.proof && String(row.proof_basis || "") !== f.proof) return false;
  if(f.triage === "(none)"){
    if(row.triage_status) return false;
  } else if(f.triage && row.triage_status !== f.triage){
    return false;
  }
  const want = String(f.text || "").trim().toLowerCase();
  if(!want) return true;
  const hay = [row.host, row.finding_type, row.data, row.evidence,
               row.proof_basis, row.triage_status, row.triage_note,
               row.source]
    .map(function(x){ return x == null ? "" : String(x); })
    .join("\n").toLowerCase();
  // Every word, not the phrase: an operator types "2121 ftp" meaning both.
  return want.split(/\s+/).every(function(word){
    return hay.indexOf(word) >= 0;
  });
}

// Always quoted, so a newline inside evidence cannot end a row, and a
// leading =, + or - is prefixed: a spreadsheet reads those as a formula,
// and a finding's data is text that came from the target.
function csvCell(value){
  const text = value == null ? "" : String(value);
  const body = /^[=+\-@\t\r]/.test(text) ? "'" + text : text;
  return "\"" + body.replace(/"/g, "\"\"") + "\"";
}

function findingsCsv(rows){
  const out = [CSV_COLUMNS.join(",")];
  (rows || []).forEach(function(row){
    out.push(CSV_COLUMNS.map(function(column){
      return csvCell(row[column]);
    }).join(","));
  });
  return out.join("\r\n") + "\r\n";
}

function distinct(rows, field){
  const seen = [];
  (rows || []).forEach(function(row){
    const value = row[field] == null ? "" : String(row[field]);
    if(value && seen.indexOf(value) < 0) seen.push(value);
  });
  return seen.sort();
}

function drawFindings(v, body, host){
  const all = (v.data && v.data.findings) || [];
  const shown = all.filter(function(row){
    return findingMatches(row, v.filter);
  });
  // The goals are read here too, though the band itself now lives on its
  // own tab: the per-row cite control needs them, because a goal is
  // answered while the evidence for it is being read, and that one click
  // was the whole reason the band ever sat above this list.
  if(v.goals === null && !v.goalBusy) loadGoals(v, host).catch(report);
  body.appendChild(findingControls(v, host, all, shown));
  if(v.data.capped){
    body.appendChild(h("div", {class: "ai-gap"}, h("b", {text: "capped"}),
      h("span", {text: v.rid == null
        ? " the store holds " + v.data.count + " findings and this answer "
          + "carries the first " + v.data.shown + ". Open one campaign's "
          + "findings for all of its own."
        : " this campaign recorded " + v.data.count + " findings and this "
          + "answer carries the first " + v.data.shown
          + ", because each one carries its evidence. The rest are in the "
          + "store and in the campaign's report."})));
  }
  if(!v.data.evidence_included){
    body.appendChild(h("p", {class: "ai-note",
      text: "Evidence travels with one campaign's findings, not with the "
            + "whole store's: open a campaign to read it. A row says how "
            + "many characters it has."}));
  }
  if(!all.length){
    body.appendChild(h("p", {class: "ai-note",
      text: v.rid == null ? "No campaign in the store has recorded a finding."
        : "This campaign recorded no findings. With its tasks completed that "
          + "is a result, not an absence of work."}));
    return;
  }
  if(!shown.length){
    body.appendChild(h("p", {class: "ai-note",
      text: "No finding matches the filter; " + all.length + " are hidden."}));
    return;
  }
  groupFindings(shown, v.group).forEach(function(group){
    body.appendChild(h("div", {class: "ai-v-group"},
      h("h5", {}, group.label,
        h("span", {class: "ai-n", text: " " + group.rows.length})),
      group.note ? h("div", {class: "ai-gap"}, h("b", {text: "not recorded"}),
                     h("span", {text: " " + group.note})) : null,
      group.rows.map(function(row){ return findingRow(v, host, row); })));
  });
}

function findingControls(v, host, all, shown){
  const bar = h("div", {class: "ai-v-controls"});
  bar.appendChild(h("label", {class: "ai-v-field"},
    h("span", {text: "group"}),
    pick(FINDING_GROUPS.map(function(key){
      return {value: key, label: GROUP_LABELS[key]};
    }), v.group, function(value){ v.group = value; renderView(v, host); })));
  [["host", "host", distinct(all, "host")],
   ["type", "finding_type", distinct(all, "finding_type")],
   ["proof", "proof_basis", distinct(all, "proof_basis")]].forEach(function(spec){
    bar.appendChild(h("label", {class: "ai-v-field"},
      h("span", {text: spec[0]}),
      pick([{value: "", label: "any"}].concat(spec[2].map(function(value){
        return {value: value, label: value};
      })), v.filter[spec[0]], function(value){
        v.filter[spec[0]] = value;
        renderView(v, host);
      })));
  });
  bar.appendChild(h("label", {class: "ai-v-field"},
    h("span", {text: "triage"}),
    pick([{value: "", label: "any"}, {value: "(none)", label: "not triaged"}]
         .concat(TRIAGE_STATUSES.map(function(value){
           return {value: value, label: value};
         })), v.filter.triage, function(value){
      v.filter.triage = value;
      renderView(v, host);
    })));
  const search = h("input", {type: "text", placeholder: "search text",
                             value: v.filter.text});
  search.addEventListener("input", guard(function(e){
    // The caret's own position, not the end of the line: the field is
    // rebuilt by the redraw, and forcing the caret to the end makes an
    // edit in the middle of a word impossible.
    const at = e.target.selectionStart;
    v.filter.text = e.target.value;
    renderView(v, host);
    const again = host.querySelector(".ai-v-controls input[type=text]");
    if(again){
      again.focus();
      if(again.setSelectionRange) again.setSelectionRange(at, at);
    }
  }));
  bar.appendChild(h("label", {class: "ai-v-field"},
    h("span", {text: "text"}), search));
  bar.appendChild(h("span", {class: "ai-note",
    text: shown.length + " of " + all.length + " shown"}));
  // Named for what it writes: an export button that said "Export" while
  // writing only the filtered rows would be the worse kind of accurate.
  bar.appendChild(h("button", {class: "ai-btn-inline", type: "button",
    text: "CSV of these " + shown.length,
    title: "Download the rows this filter shows, as CSV",
    onclick: function(){
      downloadBlob(exportName(v, "csv"), findingsCsv(shown), "text/csv");
    }}));
  bar.appendChild(h("button", {class: "ai-btn-inline", type: "button",
    text: "JSON", title: "Download the rows this filter shows, as JSON",
    onclick: function(){
      downloadBlob(exportName(v, "json"), JSON.stringify(shown, null, 2),
                   "application/json");
    }}));
  return bar;
}

function exportName(v, extension){
  return (v.rid == null ? "agent-store-findings" : "campaign-" + v.rid + "-findings")
    + "." + extension;
}

function pick(options, value, onPick){
  const select = h("select", {class: "ai-v-select"}, options.map(function(o){
    return h("option", {value: o.value, text: o.label,
                        selected: o.value === value});
  }));
  select.value = value == null ? "" : value;
  select.addEventListener("change", guard(function(e){ onPick(e.target.value); }));
  return select;
}

function findingRow(v, host, row){
  const open = !!v.open[row.id];
  const head = h("div", {class: "ai-f-head"},
    h("span", {class: "ai-f-type", text: row.finding_type || "finding"}),
    h("span", {class: "ai-f-proof" + (row.proof_basis ? "" : " none"),
               title: row.proof_basis
                 ? "how the agent established this"
                 : "the agent recorded no proof basis, and none is invented",
               text: row.proof_basis || "no proof basis"}),
    h("span", {class: "ai-f-host", text: row.host || "(no host)"}),
    v.rid == null ? h("span", {class: "ai-f-run", text: "run " + row.run_id}) : null,
    h("span", {class: "ai-f-data", text: row.data || ""}),
    triageChip(row));
  const card = h("div", {class: "ai-f" + (row.triage_status ? " triaged" : "")},
    head);
  const controls = h("div", {class: "ai-f-controls"},
    h("button", {class: "ai-btn-inline", type: "button",
      text: row.evidence_chars
        ? (open ? "Hide evidence" : "Evidence (" + row.evidence_chars + " chars)")
        : "No evidence recorded",
      disabled: !row.evidence_chars,
      title: row.evidence_chars
        ? "The output the agent cited for this finding"
        : "The agent recorded no evidence for this finding",
      onclick: function(){
        v.open[row.id] = !v.open[row.id];
        renderView(v, host);
      }}),
    triageControls(v, host, row),
    goalCiteControl(v, host, row));
  card.appendChild(controls);
  if(open){
    if(row.evidence != null){
      card.appendChild(evidenceBox(row, 0));
    } else {
      card.appendChild(h("p", {class: "ai-note",
        text: "This answer carries " + row.evidence_chars + " characters of "
              + "evidence for this finding, but not the text: open this "
              + "campaign's own findings view to read it."}));
    }
  }
  if(row.triage_note){
    card.appendChild(h("div", {class: "ai-f-note"},
      h("b", {text: "your note"}), h("span", {text: " " + row.triage_note})));
  }
  return card;
}

function triageChip(row){
  if(!row.triage_status){
    return h("span", {class: "ai-f-triage none", text: "not triaged",
                      title: "You have not recorded a verdict on this finding"});
  }
  return h("span", {class: "ai-f-triage t-" + row.triage_status,
                    title: TRIAGE_HELP[row.triage_status] || "",
                    text: row.triage_status});
}

// The note as it stands: what the operator has typed in this view, or
// what the store holds if they have not touched it. Read at the moment it
// is needed rather than captured when the control was built -- the first
// version closed over the value and sent the note as it had been two
// keystrokes earlier.
function triageNoteOf(v, row){
  return Object.prototype.hasOwnProperty.call(v.notes, row.id)
    ? v.notes[row.id] : (row.triage_note || "");
}

function triageControls(v, host, row){
  const busy = !!v.triaging[row.id];
  const note = h("input", {type: "text", class: "ai-f-note-in",
                           placeholder: "note (optional)",
                           maxlength: String((v.data && v.data.triage_note_limit) || 500),
                           value: triageNoteOf(v, row), disabled: busy});
  // Kept in the view's state as it is typed: the view redraws on its own
  // poll and on every filter change, and a note that only existed in the
  // input would be gone by the time a status was chosen.
  note.addEventListener("input", guard(function(e){
    v.notes[row.id] = e.target.value;
  }));
  const box = h("span", {class: "ai-f-triage-set"},
    pick([{value: "", label: busy ? "saving\u2026" : "set triage\u2026"},
          {value: "(clear)", label: "clear the triage"}]
         .concat(TRIAGE_STATUSES.map(function(status){
           return {value: status, label: status};
         })), "", function(value){
      if(!value) return;
      setTriage(v, host, row, value === "(clear)" ? null : value,
                triageNoteOf(v, row));
    }),
    note);
  return box;
}

async function setTriage(v, host, row, status, note){
  if(v.triaging[row.id]) return;
  v.triaging[row.id] = true;
  renderView(v, host);
  const r = await aiCall("finding/" + row.id + "/triage", {
    method: "POST",
    body: JSON.stringify({status: status, note: status === null ? null : note})});
  delete v.triaging[row.id];
  if(r.ok && r.data && typeof r.data === "object"){
    // Taken from the answer, not from what was sent: the service caps the
    // note, and the row should show what is stored. The typed copy is
    // replaced for the same reason.
    row.triage_status = r.data.triage_status;
    row.triage_note = r.data.triage_note;
    v.notes[row.id] = r.data.triage_note || "";
    notify("success", status === null ? "Triage cleared" : "Triage saved",
           "Finding " + row.id + (status === null ? "" : ": " + status), 3000);
  } else {
    notify("error", "Triage not saved", reasonOf(r), 7000);
  }
  renderView(v, host);
}

function evidenceBox(row, depth){
  return h("div", {class: "ai-ev-box" + (depth ? " d" + depth : "")},
    h("div", {class: "ai-ev-head",
              text: "evidence \u00B7 " + (row.evidence_chars || 0)
                    + " characters, as the agent stored it"}),
    h("pre", {text: row.evidence == null ? "" : String(row.evidence)}));
}

// ── The model ──

function budgetLabel(budget){
  const used = fmtTokens(budget && budget.used);
  if(!budget || budget.limit == null){
    return used + " used \u00B7 no token budget is recorded for this run";
  }
  if(!(budget.limit > 0)){
    return used + " used \u00B7 the recorded budget is " + budget.limit
           + ", so no share can be drawn";
  }
  return used + " / " + fmtTokens(budget.limit) + " \u00B7 "
         + Math.round((budget.share || 0) * 100) + "% of the budget";
}

function callTextLabel(row){
  if(!row) return "";
  if(row.has_prompt && row.has_response) return "prompt + response";
  if(row.has_prompt){
    return row.status === "error" ? "prompt, no response (the call failed)"
                                  : "prompt only";
  }
  if(row.has_response) return "response only";
  return "no text stored";
}

function linkLine(link, primary){
  const name = (link.provider || "?") + "/" + (link.model || "?");
  const parts = [link.calls + " call(s)", fmtTokens(link.total_tokens) + " tokens"];
  if(link.errors) parts.push(link.errors + " error(s)");
  if(primary){
    parts.push(link.is_primary
      ? "the primary this run started with"
      : "not the primary: a link further down the chain answered");
  }
  return name + " \u2014 " + parts.join(" \u00B7 ");
}

function drawLlm(v, body, host){
  if(v.rid == null){ drawStoreLlm(v, body); return; }
  const d = v.data;
  const t = d.totals || {};
  body.appendChild(h("div", {class: "ai-v-sum",
    text: fmtRollup(t) + " \u00B7 " + budgetLabel(d.budget)}));
  const share = d.budget && d.budget.share;
  if(typeof share === "number"){
    body.appendChild(h("div", {class: "ai-gauge" + (share > 0.8 ? " hot" : "")},
      h("i", {style: "width:" + Math.min(100, Math.round(share * 100)) + "%"})));
  }
  body.appendChild(h("p", {class: "ai-note",
    text: "The budget comes from " + ((d.budget && d.budget.source) || "?")
          + " \u2014 the campaign's own setting, stored when it started."}));

  body.appendChild(h("h5", {text: "The links that answered"}));
  const links = d.links || [];
  if(!links.length){
    body.appendChild(h("p", {class: "ai-note",
      text: "No model call was recorded for this run."}));
  } else {
    body.appendChild(h("ul", {class: "ai-v-list"}, links.map(function(link){
      return h("li", {class: link.is_primary ? "" : "warn",
                      text: linkLine(link, true)});
    })));
    body.appendChild(h("p", {class: "ai-note",
      text: "Each row is whichever link of the chain served those turns: "
            + "the provider and model on an interaction row are the ones "
            + "that answered, not the ones configured first."}));
  }

  body.appendChild(h("h5", {text: "Per task, and per loop"}));
  body.appendChild(h("ul", {class: "ai-v-list"},
    (d.callers || []).map(function(caller){
      const names = caller.task_names || [];
      const label = caller.kind === "orchestrator"
        ? "the planning loop"
        : names.length ? "task " + names.join(", ") : caller.caller_context;
      return h("li", {},
        h("span", {class: "ai-node-label", text: label}),
        h("span", {class: "ai-node-meta", text: fmtRollup(caller.llm)}),
        caller.note ? h("div", {class: "ai-gap"},
          h("b", {text: "not recorded"}), h("span", {text: " " + caller.note}))
          : null);
    })));

  body.appendChild(h("h5", {text: "Every call"}));
  // The opened call's detail goes above the table, not after it: the list
  // runs to eighteen rows on a short campaign and hundreds on a long one,
  // and a detail appended below it is a detail the operator has to go
  // looking for. Found by photographing it.
  if(v.call != null){
    const box = callBox(v);
    body.appendChild(box);
    // Scrolled to once, not on every poll: the table is long enough that
    // the operator may have been at row 40 when they opened it.
    if(v.scrollToCall){
      v.scrollToCall = false;
      if(box.scrollIntoView) box.scrollIntoView({block: "nearest"});
    }
  }
  const table = h("table", {class: "ai-v-table"},
    h("thead", {}, h("tr", {}, ["at", "link", "caller", "in", "out", "total",
                                "latency", "status", "text", ""]
      .map(function(head){ return h("th", {text: head}); }))));
  const tbody = h("tbody");
  (d.calls || []).forEach(function(call){
    const has = call.has_prompt || call.has_response;
    tbody.appendChild(h("tr", {class: call.status === "error" ? "bad" : ""},
      h("td", {text: fmtTs(call.created_at)}),
      h("td", {text: (call.provider || "?") + "/" + (call.model || "?")}),
      h("td", {text: call.caller_context || "?"}),
      h("td", {class: "ai-n", text: fmtTokens(call.input_tokens)}),
      h("td", {class: "ai-n", text: fmtTokens(call.output_tokens)}),
      h("td", {class: "ai-n", text: fmtTokens(call.total_tokens)}),
      h("td", {class: "ai-n", text: (call.latency_ms || 0) + " ms"}),
      h("td", {text: call.status || "?"}),
      h("td", {text: callTextLabel(call)}),
      h("td", {}, h("button", {class: "ai-btn-inline", type: "button",
        text: has ? "Open" : "Why not",
        title: has ? "Read what the model was told and what it answered"
                   : "Why this call has no text in the store",
        onclick: function(){ openCall(v, host, call); }}))));
  });
  table.appendChild(tbody);
  body.appendChild(h("div", {class: "ai-v-scroll"}, table));
}

function callBox(v){
  const detail = v.callBody;
  const box = h("div", {class: "ai-v-group"},
    h("h5", {text: "Model call #" + v.call}));
  if(!detail){
    box.appendChild(h("p", {class: "ai-note", text: "Reading the call\u2026"}));
    return box;
  }
  if(detail.error){
    box.appendChild(h("p", {class: "ai-bad", text: detail.error}));
    return box;
  }
  const state = detail.text || {};
  if(state.state !== "present"){
    box.appendChild(h("div", {class: "ai-gap"}, h("b", {text: "no text"}),
      h("span", {text: " " + (state.reason || "the store holds neither a "
                              + "prompt nor a response for this call")})));
  }
  if(detail.error_message){
    box.appendChild(h("h5", {text: "The provider's error"}));
    box.appendChild(h("pre", {text: String(detail.error_message)}));
  }
  if(detail.prompt_text != null){
    box.appendChild(h("h5", {text: "What the model was told"}));
    box.appendChild(h("pre", {text: String(detail.prompt_text)}));
  }
  if(detail.response_text != null){
    box.appendChild(h("h5", {text: "What it answered"}));
    box.appendChild(h("pre", {text: String(detail.response_text)}));
  }
  return box;
}

async function openCall(v, host, call){
  if(v.call === call.id){
    v.call = null;
    v.callBody = null;
    renderView(v, host);
    return;
  }
  v.call = call.id;
  v.callBody = null;
  v.scrollToCall = true;
  renderView(v, host);
  const r = await aiCall("campaign/" + v.rid + "/llm/" + call.id);
  if(v.call !== call.id) return;        // another row was opened meanwhile
  v.callBody = r.ok && r.data && typeof r.data === "object"
    ? r.data
    : {error: r.status === 404
        ? "The service no longer has this call in run " + v.rid + "."
        : reasonOf(r)};
  v.scrollToCall = true;
  renderView(v, host);
}

function drawStoreLlm(v, body){
  const d = v.data;
  body.appendChild(h("div", {class: "ai-v-sum",
    text: d.count + " campaign(s) \u00B7 " + fmtRollup(d.totals)}));
  body.appendChild(h("h5", {text: "Every link that ever answered"}));
  const links = d.links || [];
  body.appendChild(links.length
    ? h("ul", {class: "ai-v-list"}, links.map(function(link){
        return h("li", {text: linkLine(link, false)});
      }))
    : h("p", {class: "ai-note", text: "No model call is recorded in this store."}));
  body.appendChild(h("p", {class: "ai-note",
    text: "Across every run, so a link that only ever served as a fallback "
          + "is visible at all. Which of them was the primary is a question "
          + "per run, and is answered in each run's own row below."}));
  body.appendChild(h("h5", {text: "Per campaign"}));
  const table = h("table", {class: "ai-v-table"},
    h("thead", {}, h("tr", {}, ["run", "status", "calls", "tokens", "budget",
                                "errors", "primary", "answered by", ""]
      .map(function(head){ return h("th", {text: head}); }))));
  const tbody = h("tbody");
  (d.runs || []).forEach(function(run){
    const t = run.totals || {};
    const answered = (run.links || []).map(function(link){
      return (link.provider || "?") + "/" + (link.model || "?");
    });
    tbody.appendChild(h("tr", {},
      h("td", {text: "#" + run.run_id}),
      h("td", {text: run.status || "?"}),
      h("td", {class: "ai-n", text: String(t.calls || 0)}),
      h("td", {class: "ai-n", text: fmtTokens(t.total_tokens)}),
      h("td", {text: budgetLabel(run.budget)}),
      h("td", {class: "ai-n" + (t.errors ? " warn" : ""),
               text: String(t.errors || 0)}),
      h("td", {text: ((run.primary || {}).provider || "?") + "/"
                     + ((run.primary || {}).model || "?")}),
      h("td", {text: answered.join(", ") || "-"}),
      h("td", {}, viewButtons(run.run_id))));
  });
  table.appendChild(tbody);
  body.appendChild(h("div", {class: "ai-v-scroll"}, table));
}

// ── Opening a view in the side panel ──
//
// This is how a finished campaign gets tabs at all: its pane was removed
// when the grace period ended, and the panel is the one region that does
// not depend on a campaign being watched.

function openViewPanel(rid, kind){
  const v = newView(rid, kind);
  v.panel = true;
  // "Automated Attack" rather than the view's own name: openPanel's
  // heading is written once and the strip below it changes the view, so a
  // specific heading would still read "Findings" after a switch to Path.
  // The bar inside carries the view and the run, and follows the strip.
  const shown = openInPanel("Automated Attack", function(root){
    A.panelView = v;
    renderView(v, root);
    loadView(v, root).catch(report);
  });
  if(!shown){
    notify("info", "Open an agent first",
           "These views are drawn in the side panel, which needs an agent "
           + "selected.", 6000);
  }
}

function viewButtons(rid){
  // Addressed by the run they belong to, not by their position in the
  // panel: the storyboard that photographs these clicks one finished
  // run's Findings, and a second campaign in the list would otherwise
  // move it. A test reads the same attributes.
  return h("span", {class: "ai-v-buttons",
                    "data-run": rid == null ? "all" : String(rid)},
    ["goals", "graph", "path", "findings", "llm", "service"].map(function(kind){
      return h("button", {class: "ai-btn-inline", type: "button",
        "data-view": kind,
        text: TAB_LABELS[kind], title: TAB_HELP[kind],
        onclick: function(){ openViewPanel(rid, kind); }});
    }));
}

// ── The full-auto configuration form ──
//
// Eight sections from spec §17.2 in its order, with OpSec after them: it
// arrived later and is the one the operator must not be able to miss.
//
// The tables below mirror config.py. They are not a convenience copy —
// test_c2_agent_gui compares them numerically against RISK_PROFILES and
// OPSEC_PROFILES, so a number changed in Python and not here fails the
// suite rather than producing a form that shows one thing and submits
// another.

const FORM_SECTIONS = ["Mode", "Target beacons", "Scope", "Phases",
                       "Risk profile", "Approvals", "Budget", "Model",
                       "Schedule", "OpSec"];

// Spec 17.1 is the supervised mode -- the operator watches and answers each
// knock in the drawer -- and 17.2 is Full Automated. Both are modes of the
// same campaign, so both are startable from the same form. This used to
// send a hardcoded "auto", which meant the knock card of 17.1 could not be
// reached from the GUI at all.
const AGENT_MODES = {
  supervised: {label: "Automated Attack",
               help: "the agent works, you watch, and every gated action " +
                     "asks you in the drawer. You can keep using the " +
                     "terminal alongside it."},
  auto: {label: "Full Automated",
         help: "configured now and then left alone: no knock reaches you, " +
               "and the expected-value check answers in your place."},
};

// One field, two defaults, chosen by the mode -- the same rule config.py
// applies, for the same reason: in a supervised run the operator is the
// arbiter, so stepping away must not quietly promote the EV check.
const UNATTENDED_DEFAULT = {supervised: "pause", auto: "decide"};

const DEFAULT_PHASES_ON = {
  1: true, 2: true, 3: true, 4: true,
  5: false,                 // exploitation: switched on deliberately, never by default
  6: false, 7: false, 8: false,   // wifi: also need a monitor-capable adapter
};

const PHASE_NAMES = {
  // These must match software/agent/prompts.py PHASE_NAMES: the label the
  // operator ticks has to name the activity the model is told to perform.
  // A test compares the two tables.
  1: "Wire Intel", 2: "Orientation and Discovery",
  3: "Port and Service Enumeration", 4: "OS and Vulnerability Fingerprinting",
  5: "Exploitation",
  6: "Wifi Survey", 7: "Wifi Capture", 8: "Wifi Crack",
};

const WIFI_PHASES = [6, 7, 8];

const RISK_PRESETS = {
  passive: {ev_threshold: 20.0, p_detect_prior: 0.25, detection_budget: 2, risk_coefficient: 50.0},
  normal: {ev_threshold: 0.0, p_detect_prior: 0.15, detection_budget: 3, risk_coefficient: 33.0},
  aggressive: {ev_threshold: -5.0, p_detect_prior: 0.1, detection_budget: 4, risk_coefficient: 25.0},
};

const RISK_FIELDS = ["ev_threshold", "p_detect_prior", "detection_budget",
                     "risk_coefficient"];

const RISK_LABELS = {
  ev_threshold: "EV threshold",
  p_detect_prior: "P(detect) start",
  detection_budget: "Detection budget",
  risk_coefficient: "Risk coefficient R",
};

const UNATTENDED = ["decide", "skip", "pause"];

const UNATTENDED_HELP = {
  decide: "the expected-value arbiter answers, and every decision is logged",
  skip: "a gated action is refused and recorded, nothing is evaluated",
  pause: "the campaign suspends and waits for you",
};

const OPSEC_EFFECTS = {
  quiet: {online_lookups: false, limit_scan_rate: true},
  normal: {online_lookups: true, limit_scan_rate: true},
  yolo: {online_lookups: true, limit_scan_rate: false},
};

// What yolo does, and more importantly what it does not. The name invites
// the reading "safety off", and ten tests in test_agent_config.py exist to
// refuse it; saying so here is cheaper than letting someone find out.
const YOLO_NOTE = "yolo lifts the scan rate limits and nothing else. " +
  "tier-1 actions stay blocked and the approval gate stays in place in " +
  "every profile.";

// Used only if /status predates the field. Short on purpose: a long guess
// would read as authoritative.
const HARD_BLOCK_FALLBACK = ["kill", "unpersist", "reconfig"];

// A preset is operator preference, so it is a whitelist rather than the
// whole form: no credential can reach localStorage, and the beacon
// selection is left out because a fleet changes between engagements.
const PRESET_FIELDS = ["scope_allow", "scope_deny", "phases", "risk_profile",
                       "ev_threshold", "p_detect_prior", "detection_budget",
                       "risk_coefficient", "unattended_behavior",
                       "max_runtime_seconds", "max_tokens_total",
                       "campaign_interval", "restore_interval",
                       "opsec_profile", "online_lookups", "limit_scan_rate"];

const PRESET_KEY = "raccoon.agent.presets";

// Shape only. The server re-checks with the real parser and that is the
// authority; this is convenience, so a typo shows up before the round trip.
const CIDR_V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

const BUDGET_FIELDS = [
  {key: "max_runtime_seconds", label: "Runtime (s)", def: 7200, min: 1},
  {key: "max_tokens_total", label: "Token budget", def: 500000, min: 1000},
  {key: "campaign_interval", label: "Beacon interval while running (s)", def: 15, min: 1},
  {key: "restore_interval", label: "Beacon interval afterwards (s)", def: 300, min: 1},
];

// Form state, deliberately not read back out of the DOM: the stream's detail
// view opens in the same side panel and would take the inputs with it.
const F = {
  beacons: [],          // the fleet, from /beacons
  chosen: {},           // beacon id -> selected
  allow: [],            // scope tags
  deny: [],
  phases: {},
  mode: "supervised",   // unattended operation is asked for, never assumed
  risk: "normal",
  nums: {},
  dirty: {},            // one flag per number: a typed value survives a preset
  unattended: "decide",
  budget: {},
  opsec: "normal",
  schedule: "",
  scheduleNote: "",
  error: "",
};

function cidrLooksValid(text){
  const m = CIDR_V4.exec(String(text || "").trim());
  if(!m) return false;
  for(let i = 1; i <= 4; i++) if(Number(m[i]) > 255) return false;
  return Number(m[5]) <= 32;
}

function resetForm(){
  F.mode = "supervised";
  F.chosen = {};
  F.allow = [];
  F.deny = [];
  F.phases = Object.assign({}, DEFAULT_PHASES_ON);
  F.risk = "normal";
  F.nums = Object.assign({}, RISK_PRESETS.normal);
  F.dirty = {};
  F.unattended = UNATTENDED_DEFAULT[F.mode];
  F.unattendedTouched = false;
  F.budget = {};
  BUDGET_FIELDS.forEach(function(b){ F.budget[b.key] = b.def; });
  F.opsec = "normal";
  F.schedule = "";
  F.scheduleNote = "";
  F.error = "";
}

function applyRiskPreset(name){
  F.risk = name;
  const preset = RISK_PRESETS[name] || RISK_PRESETS.normal;
  RISK_FIELDS.forEach(function(field){
    // Only while untouched: someone who typed a threshold and then browsed
    // the presets should not silently lose it.
    if(!F.dirty[field]) F.nums[field] = preset[field];
  });
}

function monitorCapableChosen(){
  return F.beacons.some(function(b){
    return F.chosen[b.id] && (b.caps || []).indexOf("wifi:monitor") >= 0;
  });
}

function phaseLock(phase){
  const tier = (A.status && A.status.tier) || "unknown";
  if(phase === 5 && tier !== "full"){
    return "exploitation needs the full capability tier; this model (" +
           ((A.status && A.status.model) || "?") + ") is rated \"" + tier +
           "\", so the capability tier locks it";
  }
  if(WIFI_PHASES.indexOf(phase) >= 0 && !monitorCapableChosen()){
    return "no monitor-capable adapter on the selected beacons";
  }
  return "";
}

function hardBlocks(){
  // Each entry is {key, reason}: the key alone means nothing to someone
  // reading a form, and the reason is already written for the operator.
  const fromStatus = A.status && A.status.tier1_actions;
  if(Array.isArray(fromStatus) && fromStatus.length){
    return {items: fromStatus.map(function(a){
              return typeof a === "string" ? {key: a, reason: ""} : a;
            }), confirmed: true};
  }
  return {items: HARD_BLOCK_FALLBACK.map(function(k){
            return {key: k, reason: ""};
          }), confirmed: false};
}

function agentCollectForm(){
  const chosen = F.beacons.filter(function(b){ return F.chosen[b.id]; })
                          .map(function(b){ return b.id; });
  const phases = Object.keys(F.phases)
    .filter(function(p){ return F.phases[p] && !phaseLock(Number(p)); })
    .map(Number).sort(function(a, b){ return a - b; });
  const out = {
    beacons: chosen,
    scope_allow: F.allow.slice(),
    scope_deny: F.deny.slice(),
    phases: phases,
    risk_profile: F.risk,
    unattended_behavior: F.unattended,
    opsec_profile: F.opsec,
    mode: F.mode,
  };
  RISK_FIELDS.forEach(function(f){ out[f] = Number(F.nums[f]); });
  BUDGET_FIELDS.forEach(function(b){ out[b.key] = Number(F.budget[b.key]); });
  return out;
}

function formProblem(){
  const form = agentCollectForm();
  if(!form.beacons.length) return "select at least one target beacon";
  if(!form.scope_allow.length)
    return "the authorised scope is empty, and an empty scope authorises nothing";
  const bad = F.allow.concat(F.deny).filter(function(t){ return !cidrLooksValid(t); });
  if(bad.length) return "not a CIDR block: " + bad.join(", ");
  if(!form.phases.length) return "select at least one phase";
  return "";
}

function unleashSummary(){
  const form = agentCollectForm();
  return "Start a " + AGENT_MODES[F.mode].label + " campaign against " +
         form.beacons.length +
         " beacon(s): " + form.beacons.join(", ") +
         "\n\nscope: " + form.scope_allow.join(", ") +
         (form.scope_deny.length ? "\nexcluded: " + form.scope_deny.join(", ") : "") +
         "\nphases: " + form.phases.join(", ") +
         "\nrisk: " + form.risk_profile + " · opsec: " + form.opsec_profile +
         "\n\nProceed?";
}

function readPresets(){
  try { return JSON.parse(localStorage.getItem(PRESET_KEY) || "{}") || {}; }
  catch(e){ return {}; }
}

function agentSavePreset(name){
  if(!name) return false;
  const form = agentCollectForm();
  const kept = {};
  PRESET_FIELDS.forEach(function(f){ if(f in form) kept[f] = form[f]; });
  const all = readPresets();
  all[name] = kept;
  try { localStorage.setItem(PRESET_KEY, JSON.stringify(all)); }
  catch(e){ return false; }
  notify("success", "Preset saved", escHtml(name), 3000);
  return true;
}

function agentLoadPreset(name){
  const kept = readPresets()[name];
  if(!kept) return false;
  if(Array.isArray(kept.scope_allow)) F.allow = kept.scope_allow.slice();
  if(Array.isArray(kept.scope_deny)) F.deny = kept.scope_deny.slice();
  if(Array.isArray(kept.phases)){
    Object.keys(F.phases).forEach(function(p){ F.phases[p] = false; });
    kept.phases.forEach(function(p){ F.phases[p] = true; });
  }
  if(kept.risk_profile) applyRiskPreset(kept.risk_profile);
  RISK_FIELDS.forEach(function(f){
    if(typeof kept[f] === "number"){ F.nums[f] = kept[f]; F.dirty[f] = true; }
  });
  BUDGET_FIELDS.forEach(function(b){
    if(typeof kept[b.key] === "number") F.budget[b.key] = kept[b.key];
  });
  if(kept.unattended_behavior) F.unattended = kept.unattended_behavior;
  if(kept.opsec_profile) F.opsec = kept.opsec_profile;
  renderForm();
  return true;
}

async function agentOpenFullAutoForm(){
  resetForm();
  if(!openInPanel("Automated Attack", function(root){
        root.appendChild(h("div", {class: "ai-form", id: "ai-form"},
                           h("div", {class: "ai-sec", text: "Loading the fleet..."})));
      })) return;
  const r = await aiCall("beacons");
  if(!r.ok){
    F.error = reasonOf(r);
    F.beacons = [];
  } else {
    F.beacons = (r.data && r.data.beacons) || [];
    const here = currentAgent();
    if(here && F.beacons.some(function(b){ return b.id === here; })) F.chosen[here] = true;
  }
  renderForm();
}

function section(title, body, note){
  return h("div", {class: "ai-sec"},
           h("h4", {text: title}),
           note ? h("p", {class: "ai-note", text: note}) : null,
           body);
}

function renderForm(){
  const root = document.getElementById("ai-form");
  if(!root) return;
  root.innerHTML = "";
  const S = {};
  FORM_SECTIONS.forEach(function(name){ S[name] = null; });

  // ── Mode ──
  S["Mode"] = section("Mode",
    h("div", {},
      h("div", {class: "ai-choice"}, Object.keys(AGENT_MODES).map(function(name){
        return h("label", {class: "ai-opt", title: AGENT_MODES[name].help},
          h("input", {type: "radio", name: "ai-mode", checked: F.mode === name,
                      onchange: function(){
                        F.mode = name;
                        // Only while untouched, the same rule the risk
                        // numbers follow: switching modes should offer the
                        // sensible default without discarding a choice.
                        if(!F.unattendedTouched) F.unattended = UNATTENDED_DEFAULT[name];
                        renderForm();
                      }}),
          h("span", {text: AGENT_MODES[name].label}));
      })),
      h("p", {class: "ai-note", text: AGENT_MODES[F.mode].help})));

  // ── Target beacons ──
  let body;
  if(F.error){
    body = h("p", {class: "ai-bad", text: F.error});
  } else if(!F.beacons.length){
    body = h("p", {class: "ai-note", text: "no beacons are checked in"});
  } else {
    body = h("div", {class: "ai-list"}, F.beacons.map(function(b){
      return h("label", {class: "ai-row"},
        h("input", {type: "checkbox", checked: !!F.chosen[b.id],
                    onchange: function(e){
                      F.chosen[b.id] = e.target.checked;
                      renderForm();   // the wifi gate depends on the selection
                    }}),
        h("span", {class: "ai-row-id", text: b.id}),
        h("span", {class: "ai-row-meta",
                   text: (b.hostname || "?") + " · " + (b.os || "?") +
                         " · " + (b.status || "?")}),
        h("span", {class: "ai-caps", text: (b.caps || []).join(" ")}));
    }));
  }
  S["Target beacons"] = section("Target beacons", body);

  // ── Scope ──
  S["Scope"] = section("Scope",
    h("div", {}, tagEditor("allow", "Allowed ranges"),
                 tagEditor("deny", "Excluded ranges")),
    "Checked here for shape only, as a convenience; the server validates " +
    "with the real parser and that is the authority.");

  // ── Phases ──
  S["Phases"] = section("Phases",
    h("div", {class: "ai-phases"}, Object.keys(DEFAULT_PHASES_ON).map(function(key){
      const phase = Number(key);
      const lock = phaseLock(phase);
      const box = h("input", {type: "checkbox", disabled: !!lock,
                              checked: !!F.phases[phase] && !lock,
                              onchange: function(e){
                                F.phases[phase] = e.target.checked;
                                renderForm();
                              }});
      const row = h("label", {class: "ai-phase" + (lock ? " locked" : "")},
                    box, h("span", {text: phase + " " + PHASE_NAMES[phase]}));
      if(lock) row.setAttribute("title", lock);
      return row;
    })));

  // ── Risk profile ──
  S["Risk profile"] = section("Risk profile",
    h("div", {},
      h("div", {class: "ai-choice"}, Object.keys(RISK_PRESETS).map(function(name){
        return h("label", {class: "ai-opt"},
          h("input", {type: "radio", name: "ai-risk", checked: F.risk === name,
                      onchange: function(){ applyRiskPreset(name); renderForm(); }}),
          h("span", {text: name}));
      })),
      h("div", {class: "ai-nums"}, RISK_FIELDS.map(function(field){
        return h("label", {class: "ai-num" + (F.dirty[field] ? " touched" : "")},
          h("span", {text: RISK_LABELS[field]}),
          h("input", {type: "number", step: "any", value: String(F.nums[field]),
                      oninput: function(e){
                        F.dirty[field] = true;
                        F.nums[field] = e.target.value;
                      }}));
      }))),
    "Choosing a profile fills these in. A value you type is kept when you " +
    "switch profiles.");

  // ── Approvals ──
  const blocks = hardBlocks();
  S["Approvals"] = section("Approvals",
    h("div", {},
      h("div", {class: "ai-choice"}, UNATTENDED.map(function(b){
        return h("label", {class: "ai-opt", title: UNATTENDED_HELP[b]},
          h("input", {type: "radio", name: "ai-unattended",
                      checked: F.unattended === b,
                      onchange: function(){
                        F.unattended = b;
                        F.unattendedTouched = true;
                        renderForm();
                      }}),
          h("span", {text: b}));
      })),
      h("p", {class: "ai-note",
              text: (F.mode === "supervised"
                     ? "If you do not answer a knock within the service's " +
                       "approval timeout: "
                     : "No operator is present, so for every gated action: ")
                    + UNATTENDED_HELP[F.unattended]}),
      h("div", {class: "ai-hard"},
        h("strong", {text: "Never permitted, not configurable:"}),
        h("ul", {class: "ai-hard-list"}, blocks.items.map(function(a){
          return h("li", {title: a.reason || ""},
            h("code", {text: a.key}),
            a.reason ? h("span", {class: "ai-note", text: " — " + a.reason}) : null);
        })),
        h("p", {class: "ai-note",
                text: "These are irreversible — they would cost the drop-box " +
                      "or the channel it is reached on." +
                      (blocks.confirmed ? ""
                       : " This list could not be confirmed with the agent " +
                         "service, so it may be incomplete.")}))));

  // ── Budget ──
  S["Budget"] = section("Budget",
    h("div", {class: "ai-nums"}, BUDGET_FIELDS.map(function(b){
      return h("label", {class: "ai-num"},
        h("span", {text: b.label}),
        h("input", {type: "number", min: String(b.min),
                    value: String(F.budget[b.key]),
                    oninput: function(e){ F.budget[b.key] = e.target.value; }}));
    })));

  // ── Model ──
  const st = A.status || {};
  S["Model"] = section("Model",
    kv([["provider", st.provider || "?"], ["model", st.model || "?"],
        ["capability tier", st.tier || "?"],
        ["highest phase this tier allows", st.max_phase == null ? "?" : st.max_phase]]));

  // ── Schedule ──
  S["Schedule"] = section("Schedule",
    h("div", {},
      h("label", {class: "ai-num"},
        h("span", {text: "cron (leave empty to run once, now)"}),
        h("input", {type: "text", placeholder: "0 2 * * *", value: F.schedule,
                    oninput: function(e){ F.schedule = e.target.value; }})),
      F.scheduleNote ? h("p", {class: "ai-bad", text: F.scheduleNote}) : null),
    "A schedule is stored and started later; the form is not kept open.");

  // ── OpSec ──
  const warnings = (st.opsec_warnings && st.opsec_warnings[F.opsec]) || [];
  S["OpSec"] = section("OpSec",
    h("div", {},
      h("div", {class: "ai-choice"}, Object.keys(OPSEC_EFFECTS).map(function(name){
        const eff = OPSEC_EFFECTS[name];
        return h("label", {class: "ai-opt",
                           title: "third-party lookups: " +
                                  (eff.online_lookups ? "on" : "off") +
                                  " · scan rate: " +
                                  (eff.limit_scan_rate ? "limited" : "unlimited")},
          h("input", {type: "radio", name: "ai-opsec", checked: F.opsec === name,
                      onchange: function(){ F.opsec = name; renderForm(); }}),
          h("span", {text: name}));
      })),
      h("p", {class: "ai-note", text: YOLO_NOTE}),
      warnings.length
        ? h("div", {class: "ai-warn"}, warnings.map(function(w){
            return h("p", {text: w});
          }))
        : null));

  // The form is where the button lands when the service is available, so a
  // caveat that only the status panel showed would reach nobody who starts
  // a run.
  if(A.reason){
    root.appendChild(h("div", {class: "ai-warns"}, h("b", {text: "Heads-up"}),
      h("p", {text: A.reason})));
  }
  // And the way out of the form.
  //
  // The agent layer has exactly one button, and with the service up and no
  // campaign running it opens this form -- so the status panel, the list of
  // finished runs and their reports had no route at all in the state an
  // operator is in most of the time. Found by photographing a finished
  // campaign's findings and having the capture time out looking for the
  // panel. The three store-wide views are here too, because reading the
  // last engagement back is as ordinary a reason to press that button as
  // starting a new campaign is.
  root.appendChild(h("div", {class: "ai-form-nav"},
    h("button", {class: "ai-btn-inline", type: "button",
                 "data-panel": "service", text: "Service panel",
                 title: "The service, its OpSec warnings, the running "
                        + "campaigns and the finished ones with their reports",
                 onclick: function(){ agentOpenPanel(); }}),
    h("span", {class: "ai-note", text: "or read the store:"}),
    viewButtons(null)));
  FORM_SECTIONS.forEach(function(name){ if(S[name]) root.appendChild(S[name]); });
  root.appendChild(presetBar());
  root.appendChild(submitBar());
}

function tagEditor(which, label){
  const list = which === "allow" ? F.allow : F.deny;
  const input = h("input", {type: "text", placeholder: "10.0.1.0/24",
                            onkeydown: function(e){
                              if(e.key !== "Enter") return;
                              e.preventDefault();
                              const v = e.target.value.trim();
                              if(v && list.indexOf(v) < 0) list.push(v);
                              e.target.value = "";
                              renderForm();
                            }});
  return h("div", {class: "ai-tags"},
    h("span", {class: "ai-tags-label", text: label}),
    list.map(function(tag){
      return h("span", {class: "ai-tag" + (cidrLooksValid(tag) ? "" : " bad"),
                        title: cidrLooksValid(tag) ? "" : "not a CIDR block"},
        tag,
        h("button", {type: "button", text: "x",
                     onclick: function(){
                       list.splice(list.indexOf(tag), 1);
                       renderForm();
                     }}));
    }),
    input);
}

function presetBar(){
  const names = Object.keys(readPresets());
  const pick = h("select", {},
    h("option", {value: "", text: names.length ? "load a preset..." : "no presets"}),
    names.map(function(n){ return h("option", {value: n, text: n}); }));
  pick.addEventListener("change", guard(function(e){
    if(e.target.value) agentLoadPreset(e.target.value);
  }));
  return h("div", {class: "ai-presets"}, pick,
    h("button", {type: "button", text: "Save as preset",
                 onclick: function(){
                   const name = window.prompt("Preset name");
                   if(name) agentSavePreset(name.trim());
                   renderForm();
                 }}));
}

function submitBar(){
  const problem = formProblem();
  const btn = h("button", {class: "ai-unleash", type: "button",
                           disabled: !!problem,
                           text: "\u26A1 Unleash",
                           onclick: guard(submitForm)});
  if(problem) btn.setAttribute("title", problem);
  return h("div", {class: "ai-submit"},
    problem ? h("p", {class: "ai-bad", text: problem}) : null, btn);
}

async function submitForm(){
  if(formProblem()) return;
  if(!window.confirm(unleashSummary())) return;
  const form = agentCollectForm();
  if(F.schedule.trim()){
    const r = await aiCall("schedules", {
      method: "POST",
      body: JSON.stringify({schedule: F.schedule.trim(),
                            prompt: "scheduled campaign",
                            config: form})});
    if(!r.ok){
      F.scheduleNote = reasonOf(r);
      renderForm();
      return;
    }
    notify("success", "Schedule stored", escHtml(F.schedule.trim()), 5000);
    renderForm();
    return;
  }
  const r = await aiCall("campaign", {method: "POST", body: JSON.stringify(form)});
  if(!r.ok){
    F.error = reasonOf(r);
    renderForm();
    return;
  }
  const rid = r.data && r.data.run_id;
  notify("success", "Campaign started", "run " + escHtml(String(rid)), 5000);
  if(rid != null) startWatching(rid);
}

// ── Public surface (Task 16 builds on these) ──

function agentInit(){
  return (async function(){
    // The remembered arrangement before anything is mounted, so the
    // first paint is the one the operator chose rather than the default
    // followed by a jump.
    A.layout = storedLayout();
    watchContent();
    ensureButton();
    await agentLoadStatus();
  })().catch(report);
}

window.agentInit = guard(agentInit);
window.agentOpenPanel = guard(agentOpenPanel);
window.agentRenderDrawer = guard(agentRenderDrawer);
window.agentRenderStream = guard(agentRenderStream);
window.agentAnswerApproval = guard(agentAnswerApproval);
window.agentOpenFullAutoForm = guard(agentOpenFullAutoForm);
window.agentCollectForm = agentCollectForm;
window.agentSavePreset = guard(agentSavePreset);
window.agentLoadPreset = guard(agentLoadPreset);
// The three campaign views, so a storyboard can open one without reaching
// into the pane's buttons -- which is what the capture does, and the
// reason these are here rather than private.
window.agentSetTab = guard(setTab);
window.agentOpenView = guard(openViewPanel);

// A deferred script runs after parsing, so "loading" only holds if someone
// loads it differently; handle both rather than depend on it.
if(document.readyState === "loading") document.addEventListener("DOMContentLoaded", window.agentInit);
else window.agentInit();

})();
