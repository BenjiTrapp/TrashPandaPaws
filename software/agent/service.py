#!/usr/bin/env python3
"""The agent as a process: the campaign manager behind HTTP.

The C2 proxies `/api/ai/<path>` here with the prefix stripped, so the routes
sit at the root:

    GET  /status                         can a campaign start, and why not
    GET  /beacons                        the fleet and what each can do
    POST /campaign                       start one; {"run_id"}
    GET  /campaign/<id>                  Campaign.status()
    GET  /campaign/<id>/stream?since=N   {"events": [...], "next": N}
    GET  /campaign/<id>/event/<seq>      one event, detail unclipped
    GET  /campaign/<id>/approvals        requests waiting for the operator
    POST /campaign/<id>/approve          {"approval_id", "allowed"}
    POST /campaign/<id>/pause | resume | stop

    GET  /campaign/<id>/path             run -> phase -> task -> model calls
    GET  /campaign/<id>/findings         that run's findings, with triage
    GET  /campaign/<id>/llm              that run's model telemetry
    GET  /campaign/<id>/llm/<call_id>    one call's prompt and response
    GET  /campaign/<id>/graph            the campaign as a layout
    POST /finding/<id>/triage            {"status", "note"}; status null clears

    GET  /goals?run_id=N                 goals, citations resolved
    POST /goals                          {"text", "run_id"?, "note"?}
    POST /goals/<id>                     {"state"?, "text"?, "note"?}; partial
    POST /goals/<id>/delete              the goal and its citations
    POST /goals/<id>/cite                {"kind", "ref_id"}
    POST /goals/<id>/uncite              {"citation_id"}

    GET  /store/runs                     every run in the store, with counts
    GET  /store/findings                 every run's findings, capped
    GET  /store/llm                      every run's spend, and the links
    GET  /store/graph                    every run, and the goals citing across

    GET  /schedules                      every schedule, with its last result
    POST /schedules                      {"schedule", "prompt", "campaign"}
    DELETE /schedules/<id>
    POST /schedules/<id>/pause | resume

The view routes and the `/store` routes read SQLite, not the
manager, so a **finished** run answers exactly as a running one does --
which is the whole reason they exist. Every other `/campaign/<id>` route
resolves through `manager.get()` and therefore knows live campaigns only.
`/store` says in its name that it answers for runs the manager has never
heard of.

    GET  /schedules                      every schedule, with its last result
    POST /schedules                      {"schedule", "prompt", "campaign"}
    DELETE /schedules/<id>
    POST /schedules/<id>/pause | resume

Errors are `{"error": ...}` with a status that says what kind: 400 for a form
that cannot be used, 401/403 for the token, 404 for an unknown run, approval
or schedule, 409 for a state change that does not apply or a beacon that
another campaign holds, 503 for a service or a C2 that is not ready. A 503
from POST /campaign also carries `reason`, which is what /status reports.

No response carries a secret. /status names the provider and the model, never
the key, and /beacons passes on a fixed list of fields rather than whatever
the C2 happens to attach to a beacon record.

Usage:
    app = service.make_app(cfg, conn, c2, manager)
    web.run_app(app, host=cfg.bind_host, port=cfg.bind_port)
"""

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import sqlite3
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from aiohttp import web

from software.agent import c2client, config, graph, safety, scheduler, views
from software.agent import report as agent_report
from software.agent.llm import failover, provider
from software.agent.orchestrator import Campaign, restore_orphans
from software.agent.store import queries

logger = logging.getLogger(__name__)

# ── Constants ──

TOKEN_HEADER = "X-Agent-Token"

# What the campaign form reads from a beacon record. Listed, not filtered
# down from the record: the C2 keeps more on a beacon than the form shows,
# and a field added there later should not start crossing this service's
# boundary because nobody looked.
_BEACON_FIELDS = ("id", "hostname", "os", "arch", "user", "status",
                  "interval", "uplink_iface")

# How long a schedule's description may be. It is shown in a list and in a
# notification; it is not given to the model.
_PROMPT_MAX = 500

# What `POST /goals/<id>` recognises. Named so the 400 for a body carrying
# none of them can say which three it was looking for -- a body with a
# misspelt field would otherwise get a 200 that changed nothing, which an
# operator reads as a saved verdict. `set_by` is deliberately absent: the
# operator is the only writer this round.
GOAL_FIELDS = ("state", "text", "note")


# ── Responses ──


def _json(data, status=200) -> web.Response:
    return web.json_response(data, status=status)


def _error(status, message, **extra) -> web.Response:
    return _json(dict(extra, error=message), status)


def _loads(text) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


# ── Token ──


def _peer_is_loopback(request) -> bool:
    """Whether the TCP peer is this machine.

    Read from the transport, which holds what the kernel reported for the
    connection. Not `request.host` (the Host header), not X-Forwarded-For,
    Forwarded or X-Real-IP: the client writes every one of those. Not
    `request.remote` either: it is the same peername today, but it can be
    overridden by `clone(remote=...)`, and the transport cannot.
    """
    transport = request.transport
    peer = transport.get_extra_info("peername") if transport is not None else None
    # A Unix socket reports a path or None; neither is an address to trust.
    if not isinstance(peer, tuple) or not peer:
        return False
    try:
        address = ipaddress.ip_address(peer[0])
    except (TypeError, ValueError):
        return False
    # A dual-stack socket reports a local IPv4 client as ::ffff:127.0.0.1,
    # which Python does not call loopback.
    mapped = getattr(address, "ipv4_mapped", None)
    return (address if mapped is None else mapped).is_loopback


def _same_token(presented, expected) -> bool:
    # Digests of both, not the strings: compare_digest leaks the length when
    # the lengths differ, and a digest is always the same length. The
    # encoding errors are the client's to cause (a header can hold surrogate
    # escapes) and mean "does not match", not a 500.
    try:
        given = presented.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(hashlib.sha256(given).digest(),
                               hashlib.sha256(expected.encode("utf-8")).digest())


def _is_browser_request(request) -> bool:
    """Whether a browser sent this, which no legitimate caller here is.

    The only clients are the C2's proxy, which uses urllib, and an operator
    with curl. A browser attaches `Origin` to every cross-origin request and
    to any POST, and a page cannot suppress it — so its presence is the
    signal, and absence is what the real callers produce.

    This matters because the service listens on loopback and the operator
    browses the web on the same machine. Without it, a page they visit can
    POST to the campaign endpoint and start a run: no token is needed in
    loopback mode, and a no-cors form POST needs no preflight.
    """
    return bool(request.headers.get("Origin"))


def _host_is_local(request, cfg) -> bool:
    """Whether the Host header names this service rather than someone's domain.

    The defence against DNS rebinding: the attacker points their own name at
    127.0.0.1, so the connection really is from loopback and the peer check
    passes, but the Host header still carries their name. Only checked when
    no token is configured — with a token the token is the authority, and a
    deployment reaching the agent across a container network legitimately
    uses a Host this could not predict.
    """
    host = (request.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
    return host.lower() in _LOCAL_HOSTS or host == str(cfg.bind_host)


_LOCAL_HOSTS = frozenset(("127.0.0.1", "::1", "localhost",
                          "localhost.localdomain", ""))

# What a page can POST without a CORS preflight. Requiring JSON closes the
# form-shaped submissions; it costs a correct caller one header.
_SIMPLE_CONTENT_TYPES = ("text/plain", "application/x-www-form-urlencoded",
                         "multipart/form-data")


@web.middleware
async def require_agent_token(request, handler):
    """Every route, the unknown ones included, answers to the token.

    With no token configured the service is reachable from this machine only.
    That default is for a developer running it by hand; a deployment where
    the C2 reaches the agent across a container network has to set
    RACCOON_AGENT_TOKEN on both sides.
    """
    cfg = request.app[_SERVICE].cfg
    # Before the token, because these refuse a shape no real caller has and
    # the reason should not depend on whether a token happens to be set.
    if _is_browser_request(request):
        return _error(403, "requests from a browser are not accepted; this "
                           "service is reached by the C2 proxy")
    if request.method not in ("GET", "HEAD"):
        kind = (request.headers.get("Content-Type") or "").split(";")[0].strip()
        if kind.lower() in _SIMPLE_CONTENT_TYPES:
            return _error(415, "send application/json")
    token = cfg.agent_token
    if token:
        if not _same_token(request.headers.get(TOKEN_HEADER, ""), token):
            return _error(401, "missing or wrong %s" % TOKEN_HEADER)
    elif not _peer_is_loopback(request):
        return _error(403, "no agent token is configured, so only this "
                           "machine may connect; set RACCOON_AGENT_TOKEN")
    elif not _host_is_local(request, cfg):
        return _error(403, "the Host header does not name this service; set "
                           "RACCOON_AGENT_TOKEN to allow another name")
    return await handler(request)


# ── Handlers ──


class _Service:
    def __init__(self, cfg, conn, c2, manager, client_factory):
        self.cfg = cfg
        self.conn = conn
        self.c2 = c2
        self.manager = manager
        self.client_factory = client_factory

    # ── Status ──

    async def status(self, request):
        ok, reason = self.cfg.available()
        tier = self.cfg.capability_tier
        return _json({
            "available": ok, "reason": reason,
            "provider": self.cfg.provider, "model": self.cfg.model,
            # With the highest phase the tier allows, so the form can say
            # why phase 5 is locked instead of only greying it out.
            #
            # `tier` is the budgets' tier -- turns, output, tools -- and
            # `max_phase` is the **chain's**, from `config.phase_tier`,
            # because that is what a campaign is held to. They differ when
            # a fallback is weaker than the primary, and reporting the
            # primary's ceiling here would have the form offer a phase the
            # next request refuses. `reason` carries the note that names
            # the link.
            "tier": tier,
            "max_phase": provider.TIER_LIMITS.get(
                config.phase_tier(self.cfg), {}).get("max_phase"),
            # The chain after the primary, in the order it is tried. A
            # chain nobody can see is a chain nobody trusts: the moment it
            # matters is the moment a campaign is running on the fallback
            # and the token counts are filed under a model the form does
            # not show. Names and models only -- /status is reachable by
            # anything holding the operator token.
            "fallbacks": [{"provider": link.provider, "model": link.model}
                          for link in (self.cfg.fallbacks or ())],
            # Finished runs too, which _campaigns deliberately omits: it
            # answers for what the manager can still pause or stop. The
            # report hangs off this list, so without them the deliverable
            # was unreachable for exactly the runs that have one -- found
            # by trying to photograph the button.
            "recent": self._recent_runs(),
            "db_ready": self._db_ready(),
            "opsec_warnings": self._opsec_by_profile(),
            # The never-permitted actions, generated rather than typed. A
            # static copy in the form would drift from the classifier, and
            # then the form would be telling the operator something false
            # about what the agent can do — the same reason the model's
            # preamble is generated from this table too.
            #
            # With the reason, not just the key: "beacon_control" means
            # nothing to someone reading a form, and the reason is already
            # written for the operator.
            "tier1_actions": [
                {"key": key, "reason": row.reason}
                for key, row in sorted(safety.RISK_TABLE.items())
                if row.tier == safety.TIER_HARD],
            "campaigns": self._campaigns()})

    async def report(self, request):
        """The campaign's deliverable, as Markdown.

        Text rather than a JSON envelope: an operator saves it, pastes it
        into a ticket, or commits it beside the engagement notes, and a
        JSON string makes all three worse.
        """
        run_id = int(request.match_info["run_id"])
        if not self._run_exists(run_id):
            # Not an empty report: that would be filed as evidence that a
            # campaign found nothing, for a campaign that never ran.
            return _json({"error": "no such run"}, status=404)
        body = agent_report.render(self.conn, run_id)
        return web.Response(
            text=body, content_type="text/markdown", charset="utf-8",
            headers={"Content-Disposition":
                     'attachment; filename="campaign-%d-report.md"' % run_id})

    def _run_exists(self, run_id) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM runs WHERE id = ?", (run_id,)).fetchone() is not None

    # Enough to reach the last engagement's reports, few enough that the
    # panel stays a panel.
    RECENT_RUNS = 10

    def _recent_runs(self):
        """The most recently finished runs, newest first."""
        running = {entry["run_id"] for entry in self.manager.active()}
        out = []
        try:
            rows = self.conn.execute(
                "SELECT id, status, phase, started_at, completed_at FROM runs "
                "WHERE completed_at IS NOT NULL "
                "ORDER BY id DESC LIMIT ?",
                (self.RECENT_RUNS * 2,)).fetchall()
        except sqlite3.Error:
            # /status is what an operator reads when something is wrong,
            # including a store that cannot be read. db_ready already
            # reports that; this must not raise before it gets the chance.
            return []
        for row in rows:
            if row["id"] in running:
                # It would render twice in the panel, with two report
                # buttons: a run can be finished in the store and still
                # held by the manager for a moment.
                continue
            out.append({"run_id": row["id"], "status": row["status"],
                        "phase": row["phase"],
                        "started_at": row["started_at"],
                        "completed_at": row["completed_at"]})
            if len(out) >= self.RECENT_RUNS:
                break
        return out

    def _db_ready(self) -> bool:
        try:
            self.conn.execute("SELECT 1 FROM runs LIMIT 1").fetchone()
        except sqlite3.Error:
            return False
        return True

    def _opsec_by_profile(self) -> Dict[str, List[str]]:
        """What each profile would not deliver with this configuration.

        For all of them, because the form needs it before a profile is
        chosen: "quiet" beside a hosted model is a promise it cannot keep,
        and the operator should read that while picking it, not after.
        """
        return {name: config.opsec_warnings(
                    self.cfg, SimpleNamespace(opsec_profile=name))
                for name in config.OPSEC_PROFILES}

    def _campaigns(self) -> List[Dict[str, Any]]:
        """Every unfinished campaign, each with its own status.

        "status" is the campaign's own state, so a paused run is told apart
        from a running one. The set of ids the scheduler's overlap lock reads
        counts both as taken, which is right for a lock and no use here.
        """
        out = []
        for entry in self.manager.active():
            campaign = self.manager.get(entry["run_id"])
            if campaign is not None:
                entry["opsec_profile"] = campaign.config.opsec_profile
                entry["opsec_warnings"] = config.opsec_warnings(
                    self.cfg, campaign.config)
            out.append(entry)
        return out

    async def beacons(self, request):
        try:
            agents = await self.c2.list_agents()
        except (c2client.C2Unavailable, c2client.C2Unauthorized) as exc:
            # The client's messages are built to carry no token or URL.
            return _error(503, str(exc))
        return _json({"beacons": [_beacon(a) for a in agents
                                  if isinstance(a, dict)]})

    # ── Campaigns ──

    async def start_campaign(self, request):
        # In this order: an unusable service is reported as that, whatever
        # else is wrong with the request. And no run row exists until all
        # three checks have passed.
        ok, reason = self.cfg.available()
        if not ok:
            return _error(503, "the agent is not available", reason=reason)
        try:
            form = await request.json()
        except ValueError:
            return _error(400, "the request body is not valid JSON")
        try:
            campaign_cfg = config.CampaignConfig.from_form(
                form, tier=config.phase_tier(self.cfg),
                tier_source=config.phase_tier_source(self.cfg))
        except config.ConfigError as exc:
            return _error(400, str(exc))
        # After the form, so a bad one is still a 400, and before anything is
        # created. Nothing from here to manager.add() suspends (start() has no
        # suspension point either), so no other request can start a campaign
        # in the gap.
        held = scheduler.beacons_in_use(self.manager)
        for beacon in campaign_cfg.beacons:
            if beacon in held:
                # 409, not 400: the form is fine, the state is not. Paused
                # campaigns hold their beacons too; they will be resumed.
                return _error(409, "beacon %s is already in use by campaign %d"
                                   % (beacon, held[beacon]),
                              run_id=held[beacon])
        try:
            client = self.client_factory(self.cfg)
        except provider.ProviderError as exc:
            # available() builds the same client, so this is a configuration
            # that changed in between, but it must not become a stacktrace.
            return _error(503, "the agent is not available", reason=str(exc))
        campaign = Campaign(self.cfg, campaign_cfg, self.conn, self.c2, client)
        run_id = await campaign.start()
        # After start(), so a start that fails leaves nothing in the manager
        # that would never finish and never be pruned. start() has no
        # suspension point, so the job cannot end before it is registered.
        self.manager.add(campaign)
        return _json({"run_id": run_id})

    def _find(self, request) -> Optional[Campaign]:
        return self.manager.get(int(request.match_info["run_id"]))

    async def campaign_status(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        return _json(campaign.status())

    async def stream(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        raw = request.query.get("since", "0")
        try:
            since = int(raw)
        except ValueError:
            return _error(400, "since must be a whole number")
        events = campaign.stream(since)
        # seq counts from 1 and `since` is the last one seen, so the next
        # request asks from the last event returned, or from where it was.
        return _json({"events": events,
                      "next": events[-1]["seq"] if events else max(since, 0)})

    async def event(self, request):
        """One stream event with its detail unclipped.

        Separate from the stream because the stream is polled every 1.5
        seconds: the arguments the model chose and a command's raw output
        belong to the line the operator actually opened, not to every poll.
        """
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        try:
            seq = int(request.match_info["seq"])
        except (KeyError, ValueError):
            return _error(400, "seq must be a whole number")
        entry = campaign.event(seq)
        if entry is None:
            # Either never existed or aged out of the capped buffer; the
            # operator should be told which, since one is their mistake.
            return _error(404, "no such event, or it is no longer held",
                          stream_length=campaign.status().get("stream_length"))
        return _json(entry)

    async def approvals(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        rows = campaign.gate.pending() if campaign.gate is not None else []
        return _json({"approvals": [_approval(row) for row in rows]})

    async def approve(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        try:
            answer = await request.json()
        except ValueError:
            return _error(400, "the request body is not valid JSON")
        if not isinstance(answer, dict):
            return _error(400, "the answer must be a JSON object")
        approval_id = answer.get("approval_id")
        allowed = answer.get("allowed")
        # bool is an int to Python, and "false" is a truthy string: an
        # approval is only ever given by an unmistakable true.
        if isinstance(approval_id, bool) or not isinstance(approval_id, int):
            return _error(400, "approval_id must be a whole number")
        if not isinstance(allowed, bool):
            return _error(400, "allowed must be true or false")
        if campaign.gate is None or not campaign.gate.answer(approval_id, allowed):
            return _error(404, "no such open approval request")
        return _json({"approval_id": approval_id, "allowed": allowed})

    async def preview_command(self, request):
        """What a command would do, without it doing it.

        Deliberately not a tool the model can call. The executor's tool
        surface is pinned by name in `test_agent_tools.py`, and a new tool
        is a new thing the model plans around; this answers the operator's
        question, which is what a campaign would do to a host before they
        authorise it.

        It spends nothing -- no approval row, no detection budget, no
        task, no C2 call -- and the router holds that property rather than
        this handler; see `Router.preview_command`.
        """
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        router = getattr(campaign, "_router", None)
        if router is None:
            # Built in start(), so a campaign that has only been created
            # has no scope, no tier and no beacons to screen against.
            # Answering 404 would say the campaign does not exist.
            return _error(409, "this campaign has not started, so there is "
                               "nothing to screen a command against")
        try:
            body = await request.json()
        except ValueError:
            return _error(400, "the request body is not valid JSON")
        if not isinstance(body, dict):
            return _error(400, "the request must be a JSON object")
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return _error(400, "command must be a non-empty string")
        beacon_id = body.get("beacon_id")
        if beacon_id is not None and not isinstance(beacon_id, str):
            return _error(400, "beacon_id must be a string or absent")
        server_side = body.get("server_side", False)
        if not isinstance(server_side, bool):
            return _error(400, "server_side must be true or false")

        preview = await router.preview_command(
            command, beacon_id=beacon_id, server_side=server_side)
        out = preview._asdict()
        out["gate"] = preview.gate._asdict() if preview.gate else None
        out["command"] = command
        return _json(out)

    async def pause(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        if campaign.state != "running":
            return _error(409, "only a running campaign can be paused "
                               "(this one is %s)" % campaign.state)
        # A request, not a state change: the campaign reads "paused" once its
        # orchestrator reaches the next model call.
        campaign.pause()
        return _json({"run_id": campaign.run_id, "status": campaign.state})

    async def resume(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        try:
            await campaign.resume()
        except RuntimeError as exc:
            return _error(409, str(exc))
        return _json({"run_id": campaign.run_id, "status": campaign.state})

    async def stop(self, request):
        campaign = self._find(request)
        if campaign is None:
            return _error(404, "no such campaign")
        # Not awaited: ending a run restores the beacons' intervals through
        # the C2, which can take as long as a timeout, and the operator's
        # click should not wait on it. The row reads "aborted" when it is done.
        campaign.stop()
        return _json({"run_id": campaign.run_id, "status": campaign.state})

    # ── Reading a campaign back ──
    #
    # Store-backed, unlike every other /campaign/<id> route: these answer
    # for a run that ended months ago just as they answer for the one
    # running now. A campaign the operator cannot read back after it
    # finishes is a campaign whose record is only as good as the one
    # Markdown file somebody remembered to download.

    async def campaign_path(self, request):
        run_id = int(request.match_info["run_id"])
        try:
            answer = views.path(self.conn, run_id)
        except sqlite3.Error as exc:
            return self._store_error(exc)
        if answer is None:
            return _error(404, "no such run")
        return _json(answer)

    async def campaign_findings(self, request):
        run_id = int(request.match_info["run_id"])
        if not self._run_exists(run_id):
            # Not an empty list: that reads as a campaign that found
            # nothing, for a campaign that never ran.
            return _error(404, "no such run")
        try:
            return _json(views.findings(self.conn, run_id=run_id))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def campaign_llm(self, request):
        run_id = int(request.match_info["run_id"])
        try:
            answer = views.llm(self.conn, run_id)
        except sqlite3.Error as exc:
            return self._store_error(exc)
        if answer is None:
            return _error(404, "no such run")
        return _json(answer)

    async def campaign_llm_text(self, request):
        """One model call's prompt and response, fetched on its own.

        Separate from the list for the reason `/event/<seq>` is separate
        from the stream: a campaign's prompts run to megabytes, the view
        polls every few seconds, and the operator opens one call at a
        time.
        """
        run_id = int(request.match_info["run_id"])
        call_id = int(request.match_info["call_id"])
        try:
            answer = views.llm_text(self.conn, run_id, call_id)
        except sqlite3.Error as exc:
            return self._store_error(exc)
        if answer is None:
            return _error(404, "no such model call in this run")
        return _json(answer)

    async def campaign_graph(self, request):
        """One campaign as a layout: typed cards, and edges that name a column.

        Store-backed like the other view routes, and capped per node kind
        with the cap drawn as a node of its own -- the answer joins the
        four-second view poll, so it carries a content hash and no heavy
        text. A finding's evidence and a model call's prompt stay behind
        the routes that already serve them.
        """
        run_id = int(request.match_info["run_id"])
        try:
            answer = graph.campaign(self.conn, run_id)
        except sqlite3.Error as exc:
            return self._store_error(exc)
        if answer is None:
            return _error(404, "no such run")
        return _json(answer)

    async def store_graph(self, request):
        """Every campaign as a card, and the goals that cite across them."""
        try:
            return _json(graph.store(self.conn))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def triage_finding(self, request):
        """Set or clear the operator's verdict on one finding.

        The only write any of these views makes, and it touches two
        columns the agent never reads. `status: null` clears both, so
        "never triaged" stays distinguishable from "triaged and concluded
        nothing".
        """
        finding_id = int(request.match_info["finding_id"])
        try:
            body = await request.json()
        except ValueError:
            return _error(400, "the request body is not valid JSON")
        if not isinstance(body, dict):
            return _error(400, "the request body must be a JSON object")
        status = body.get("status")
        if status is not None and not isinstance(status, str):
            return _error(400, "status must be a string or null")
        if isinstance(status, str) and status not in queries.TRIAGE_STATUSES:
            return _error(400, "status must be null or one of %s"
                               % ", ".join(queries.TRIAGE_STATUSES))
        note = body.get("note")
        if note is not None and not isinstance(note, str):
            return _error(400, "note must be a string or null")
        try:
            if not queries.set_finding_triage(self.conn, finding_id,
                                              status, note):
                return _error(404, "no such finding")
            row = queries.get_finding(self.conn, finding_id)
        except sqlite3.Error as exc:
            return self._store_error(exc)
        return _json({"id": finding_id,
                      "triage_status": row["triage_status"],
                      "triage_note": row["triage_note"]})

    # ── Goals the operator set ──
    #
    # The second thing in this service the operator writes and the agent
    # never reads, after the triage. A goal is their sentence and its
    # state is their verdict; nothing here derives a state from the rows,
    # and `set_by` is not writable through the API this round -- the
    # column exists so a later automatic check can be told apart from a
    # person, which is why `approvals.decided_by` exists.
    #
    # GET and POST only, and `/delete`, `/cite` and `/uncite` are POSTs
    # rather than DELETE for a measured reason: the C2 forwards
    # `/api/ai/<path>` with GET and POST alone, so a DELETE route here
    # would be unreachable from the only interface that calls it --
    # `DELETE /schedules/<id>` above already is.

    async def list_goals(self, request):
        """Every goal, or one run's goals and the engagement's.

        `run_id` absent is the whole store. With a run named, the
        engagement's goals come too: an engagement goal belongs to no
        campaign, and a band that dropped it would leave the operator's
        own objective out of the view where they are working. `scope` on
        each goal says which it is.
        """
        raw = request.query.get("run_id")
        run_id = None
        if raw is not None:
            try:
                run_id = int(raw)
            except (TypeError, ValueError):
                return _error(400, "run_id must be a whole number")
        try:
            return _json(views.goals(self.conn, run_id=run_id,
                                     include_engagement=run_id is not None))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def create_goal(self, request):
        body = await self._object(request)
        if isinstance(body, web.Response):
            return body
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            return _error(400, "text is required: a goal is a sentence the "
                               "operator writes")
        run_id = body.get("run_id")
        # `isinstance(True, int)` is True, so a boolean would otherwise
        # bind as 1 and silently pin an engagement goal -- the kind that
        # outlives a campaign -- to run 1, reported as scope "run". The
        # same guard `cite_goal` and `uncite_goal` already carry.
        if run_id is not None and (not isinstance(run_id, int)
                                   or isinstance(run_id, bool)):
            return _error(400, "run_id must be a whole number or null, "
                               "where null is the engagement's goal")
        note = body.get("note")
        if note is not None and not isinstance(note, str):
            return _error(400, "note must be a string or null")
        try:
            if run_id is not None and not self._run_exists(run_id):
                return _error(404, "no such run")
            goal_id = queries.create_goal(self.conn, text.strip(),
                                          run_id=run_id, note=note)
            return _json(self._goal(goal_id))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def update_goal(self, request):
        """Change the text, the state or the note. Partial, and named.

        A body carrying none of the three is refused rather than answered
        with the unchanged goal: a 200 that changed nothing reads as a
        saved verdict, which is the one failure a goal must not have.
        """
        goal_id = int(request.match_info["goal_id"])
        body = await self._object(request)
        if isinstance(body, web.Response):
            return body
        named = [field for field in GOAL_FIELDS if field in body]
        if not named:
            return _error(400, "the body names none of %s"
                               % ", ".join(GOAL_FIELDS))
        state = body.get("state")
        if "state" in body and state not in queries.GOAL_STATES:
            return _error(400, "state must be one of %s"
                               % ", ".join(queries.GOAL_STATES))
        text = body.get("text")
        if "text" in body and (not isinstance(text, str) or not text.strip()):
            return _error(400, "text must be a sentence, not empty")
        note = body.get("note")
        if "note" in body and note is not None and not isinstance(note, str):
            return _error(400, "note must be a string or null")
        try:
            # `note: null` clears it. The store keeps "" rather than NULL
            # for a cleared note because a goal's note carries no meaning
            # of its own -- unlike a triage, where "never triaged" and
            # "triaged and concluded nothing" are different answers.
            if not queries.update_goal(
                    self.conn, goal_id,
                    text=text.strip() if isinstance(text, str) else None,
                    state=state if "state" in body else None,
                    note=("" if note is None else note) if "note" in body
                    else None):
                return _error(404, "no such goal")
            return _json(self._goal(goal_id))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def delete_goal(self, request):
        goal_id = int(request.match_info["goal_id"])
        try:
            if not queries.delete_goal(self.conn, goal_id):
                return _error(404, "no such goal")
        except sqlite3.Error as exc:
            return self._store_error(exc)
        return _json({"id": goal_id, "deleted": True})

    async def cite_goal(self, request):
        """Point a goal at a row that already exists.

        Refused when the row is not in the store, and refused when the
        goal is pinned to one run and the row belongs to another: that is
        a read across engagements in a store that holds several. A goal
        with no run is the engagement's, and its citations reaching
        several campaigns is what makes it one.
        """
        goal_id = int(request.match_info["goal_id"])
        body = await self._object(request)
        if isinstance(body, web.Response):
            return body
        kind = body.get("kind")
        if kind not in queries.CITATION_KINDS:
            return _error(400, "kind must be one of %s"
                               % ", ".join(queries.CITATION_KINDS))
        ref_id = body.get("ref_id")
        if not isinstance(ref_id, int) or isinstance(ref_id, bool):
            return _error(400, "ref_id must be the id of a %s row" % kind)
        try:
            goal = queries.get_goal(self.conn, goal_id)
            if goal is None:
                return _error(404, "no such goal")
            cited = queries.citation_row(self.conn, kind, ref_id)
            if cited is None:
                return _error(404, "no such %s in the store" % kind)
            if goal["run_id"] is not None and cited["run_id"] != goal["run_id"]:
                return _error(
                    400, "this goal is pinned to run %s and that %s belongs "
                         "to run %s; a goal with no run of its own may cite "
                         "any campaign"
                         % (goal["run_id"], kind, cited["run_id"]))
            queries.add_citation(self.conn, goal_id, kind, ref_id)
            return _json(self._goal(goal_id))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def uncite_goal(self, request):
        goal_id = int(request.match_info["goal_id"])
        body = await self._object(request)
        if isinstance(body, web.Response):
            return body
        citation_id = body.get("citation_id")
        if not isinstance(citation_id, int) or isinstance(citation_id, bool):
            return _error(400, "citation_id must be the id of a citation")
        try:
            if queries.get_goal(self.conn, goal_id) is None:
                return _error(404, "no such goal")
            if not queries.remove_citation(self.conn, goal_id, citation_id):
                return _error(404, "this goal has no such citation")
            return _json(self._goal(goal_id))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    def _goal(self, goal_id) -> Dict[str, Any]:
        """One goal with its citations resolved, as every writer answers.

        Read back out of the store rather than built from what was sent:
        the store stamps `decided_at` and resolves the citations, and an
        answer assembled from the request would be the shape the client
        already had.
        """
        row = queries.get_goal(self.conn, goal_id)
        row["scope"] = "run" if row["run_id"] is not None else "engagement"
        return row

    async def _object(self, request):
        """The request body as a JSON object, or the 400 that says it is not."""
        try:
            body = await request.json()
        except ValueError:
            return _error(400, "the request body is not valid JSON")
        if not isinstance(body, dict):
            return _error(400, "the request body must be a JSON object")
        return body

    async def store_runs(self, request):
        try:
            return _json(views.store_runs(self.conn))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def store_findings(self, request):
        try:
            return _json(views.findings(self.conn))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    async def store_llm(self, request):
        try:
            return _json(views.store_llm(self.conn))
        except sqlite3.Error as exc:
            return self._store_error(exc)

    def _store_error(self, exc) -> web.Response:
        """A store that cannot be read, as a reason rather than a stacktrace.

        The class only, never the message: sqlite3 puts the statement in
        it, and a view's statement names columns an operator does not
        need to see in a toast. /status already reports `db_ready`, which
        is where the condition belongs.
        """
        logger.warning("a campaign view could not read the store (%s)",
                       type(exc).__name__)
        logger.debug("campaign view store failure", exc_info=True)
        return _error(503, "the campaign store could not be read (%s); "
                           "/status reports whether it is ready"
                           % type(exc).__name__)

    # ── Schedules ──

    async def list_schedules(self, request):
        return _json({"schedules": [_schedule(row)
                                    for row in queries.list_schedules(self.conn)]})

    async def create_schedule(self, request):
        try:
            body = await request.json()
        except ValueError:
            return _error(400, "the request body is not valid JSON")
        if not isinstance(body, dict):
            return _error(400, "the request body must be a JSON object")
        # Everything is checked now. The alternative is finding out at the
        # first slot, at whatever hour that is, that nothing will ever fire.
        expression = body.get("schedule")
        problem = scheduler.validate_cron(expression)
        if problem is not None:
            return _error(400, problem)
        prompt = body.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            return _error(400, "prompt must be a non-empty description of the "
                               "schedule")
        if len(prompt) > _PROMPT_MAX:
            return _error(400, "prompt is longer than %d characters"
                               % _PROMPT_MAX)
        try:
            campaign_cfg = config.CampaignConfig.from_form(
                body.get("campaign"), tier=config.phase_tier(self.cfg),
                tier_source=config.phase_tier_source(self.cfg))
        except config.ConfigError as exc:
            return _error(400, str(exc))
        sid = queries.create_schedule(
            self.conn, prompt.strip(),
            json.dumps(scheduler.campaign_form(campaign_cfg)),
            " ".join(expression.split()))
        return _json({"id": sid,
                      "next_run": queries.get_schedule(self.conn, sid)["next_run"]})

    def _find_schedule(self, request) -> Optional[Dict[str, Any]]:
        return queries.get_schedule(self.conn, int(request.match_info["sid"]))

    async def delete_schedule(self, request):
        row = self._find_schedule(request)
        if row is None:
            return _error(404, "no such schedule")
        # The row only: a campaign it started is not stopped. That run is the
        # operator's to stop, and is listed with the others.
        queries.delete_schedule(self.conn, row["id"])
        return _json({"id": row["id"]})

    async def pause_schedule(self, request):
        row = self._find_schedule(request)
        if row is None:
            return _error(404, "no such schedule")
        if not queries.pause_schedule(self.conn, row["id"]):
            return _error(409, "only an active schedule can be paused "
                               "(this one is %s)" % row["status"])
        return _json({"id": row["id"], "status": "paused"})

    async def resume_schedule(self, request):
        row = self._find_schedule(request)
        if row is None:
            return _error(404, "no such schedule")
        if not queries.resume_schedule(self.conn, row["id"]):
            return _error(409, "only a paused schedule can be resumed "
                               "(this one is %s)" % row["status"])
        return _json({"id": row["id"], "status": "active",
                      "next_run": queries.get_schedule(
                          self.conn, row["id"])["next_run"]})


def _beacon(agent) -> Dict[str, Any]:
    out = {key: agent.get(key) for key in _BEACON_FIELDS}
    # The C2 record carries two identifiers and only one of them works:
    # `agent_id` ("raccoon-bandit") is what /api/agents/<id>/task addresses,
    # while `id` is the raw beacon hash. Exposing the hash meant the form
    # offered a beacon that no campaign could then reach — "beacon ... is not
    # known to the C2" on the first dispatch. Every test faked a C2 with one
    # consistent id, so nothing caught it until it ran.
    out["id"] = agent.get("agent_id") or agent.get("id")
    out["beacon_id"] = agent.get("id")
    reported = agent.get("caps")
    out["caps"] = list(reported) if isinstance(reported, list) else []
    return out


def _approval(row) -> Dict[str, Any]:
    return {"id": row["id"], "action": row["action"],
            "requested_at": row["requested_at"],
            "classification": _loads(row["classification_json"]),
            "ev": _loads(row["ev_json"])}


def _schedule(row) -> Dict[str, Any]:
    # A named handful, as with beacons. `campaign` is the stored form, which
    # holds the campaign's settings and, by how it is built, nothing else.
    out = {key: row[key] for key in (
        "id", "prompt", "schedule", "status", "next_run", "last_run",
        "last_result", "running_run_id", "created_at")}
    out["campaign"] = _loads(row["config_json"])
    return out


# ── Startup and shutdown ──


async def on_startup(cfg, conn, c2, manager) -> None:
    """Put right what a crash left: runs marked running, intervals still low.

    Catches everything. The service has to come up when the C2 is down, and
    that is a case restore_orphans already survives; this also covers the one
    it does not expect. A service that will not start because it could not
    tidy up leaves the operator with no status page to read the reason from.
    `cfg` is unused here; the hook takes the service's four arguments.
    """
    try:
        handled = await restore_orphans(conn, c2)
    except Exception as exc:
        # The class only, as everywhere in this package that a message from
        # the layer below might name a URL or a header.
        logger.warning("orphan recovery failed (%s); the service starts "
                       "anyway, beacon polling intervals may need resetting "
                       "by hand", type(exc).__name__)
        logger.debug("orphan recovery failure", exc_info=True)
        return
    if handled:
        logger.info("recovered %d unfinished run(s) from a previous process: "
                    "%s", len(handled), ", ".join(str(i) for i in handled))


async def _stop_running(manager) -> None:
    """End the campaigns that are running when the service shuts down.

    A running one is stopped, which puts the beacons' intervals back; left
    alone it would be cancelled with the loop and never get to. A paused one
    is not touched: pause is the exit that stays resumable, and it holds no
    task. On the next start restore_orphans tidies whatever this missed.
    """
    running = [c for c in (manager.get(e["run_id"]) for e in manager.active())
               if c is not None and c.state == "running"]
    for campaign in running:
        campaign.stop()
    # The result is not wanted, only that each has ended; a failure in one
    # must not keep the others from being waited for.
    await asyncio.gather(*(c.wait() for c in running), return_exceptions=True)


# ── Application ──

_SERVICE = web.AppKey("service", _Service)


def make_app(cfg, conn, c2, manager, *,
             client_factory=failover.create_chain) -> web.Application:
    """The service for one agent configuration.

    `client_factory` builds the model client for each campaign. It is a
    parameter so a test can hand over a scripted one; the default is the
    real thing, which is what available() has already checked.
    """
    service = _Service(cfg, conn, c2, manager, client_factory)
    app = web.Application(middlewares=[require_agent_token])
    app[_SERVICE] = service
    app.add_routes([
        web.get("/status", service.status),
        web.get("/beacons", service.beacons),
        web.post("/campaign", service.start_campaign),
        web.get(r"/campaign/{run_id:\d+}", service.campaign_status),
        web.get(r"/campaign/{run_id:\d+}/stream", service.stream),
        web.get(r"/campaign/{run_id:\d+}/event/{seq:\d+}", service.event),
        web.get(r"/campaign/{run_id:\d+}/report", service.report),
        web.get(r"/campaign/{run_id:\d+}/approvals", service.approvals),
        web.post(r"/campaign/{run_id:\d+}/approve", service.approve),
        web.post(r"/campaign/{run_id:\d+}/pause", service.pause),
        web.post(r"/campaign/{run_id:\d+}/preview", service.preview_command),
        web.post(r"/campaign/{run_id:\d+}/resume", service.resume),
        web.post(r"/campaign/{run_id:\d+}/stop", service.stop),
        web.get(r"/campaign/{run_id:\d+}/path", service.campaign_path),
        web.get(r"/campaign/{run_id:\d+}/findings", service.campaign_findings),
        web.get(r"/campaign/{run_id:\d+}/llm", service.campaign_llm),
        web.get(r"/campaign/{run_id:\d+}/llm/{call_id:\d+}",
                service.campaign_llm_text),
        web.get(r"/campaign/{run_id:\d+}/graph", service.campaign_graph),
        web.post(r"/finding/{finding_id:\d+}/triage", service.triage_finding),
        web.get("/goals", service.list_goals),
        web.post("/goals", service.create_goal),
        web.post(r"/goals/{goal_id:\d+}", service.update_goal),
        web.post(r"/goals/{goal_id:\d+}/delete", service.delete_goal),
        web.post(r"/goals/{goal_id:\d+}/cite", service.cite_goal),
        web.post(r"/goals/{goal_id:\d+}/uncite", service.uncite_goal),
        web.get("/store/runs", service.store_runs),
        web.get("/store/findings", service.store_findings),
        web.get("/store/llm", service.store_llm),
        web.get("/store/graph", service.store_graph),
        web.get("/schedules", service.list_schedules),
        web.post("/schedules", service.create_schedule),
        web.delete(r"/schedules/{sid:\d+}", service.delete_schedule),
        web.post(r"/schedules/{sid:\d+}/pause", service.pause_schedule),
        web.post(r"/schedules/{sid:\d+}/resume", service.resume_schedule),
    ])

    # A list and not an attribute of the app: setting a key on an application
    # that has started is deprecated, and startup is exactly when this is set.
    polling = []  # type: List[asyncio.Task]

    async def _startup(_app):
        # In this order: the poll must not see a run that restore_orphans is
        # about to mark failed, nor start one it would then take for a crash.
        await on_startup(cfg, conn, c2, manager)
        polling.append(scheduler.start_loop(
            conn, manager, cfg, c2=c2, client_factory=client_factory))

    async def _cleanup(_app):
        # Before the campaigns are stopped: a poll running during the
        # shutdown could start one the stop below would not know about.
        for task in polling:
            task.cancel()
        await asyncio.gather(*polling, return_exceptions=True)
        polling.clear()
        await _stop_running(manager)

    app.on_startup.append(_startup)
    app.on_cleanup.append(_cleanup)
    return app
