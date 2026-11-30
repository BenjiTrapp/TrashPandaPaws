#!/usr/bin/env python3
"""A chain of providers, walked until one of them answers.

Before this, llm/loop.py logged a ProviderError and re-raised it, so one
rate-limited or revoked key ended the campaign. On a drop-box with a
single engagement window that is the difference between a result and
nothing, and the operator is not there to restart it.

Two behaviours, and they pull against each other:

  * **Move on when a link cannot serve.** Any ProviderError from an
    attempt counts, not a chosen subset of them. The transport reports
    HTTP status only inside a message, so classifying would mean parsing
    it back out, and the classification would be a guess either way: a
    401 is a revoked key *or* a header this code got wrong, and both are
    reasons to try the next link. Nothing is hidden by this, because
    every attempt is already written to `llm_interactions`, and when the
    chain runs out the error names every link that was tried.

  * **Do not keep paying for a link that is down.** A campaign is
    twenty-odd turns; retrying a dead head of the chain on each one costs
    twenty round trips and twenty timeouts, which is most of the delay
    the chain exists to remove. So a link that fails `trip_after` times
    in a row is skipped until `cooldown` has passed.

The chain reports the identity of whichever link answered, because
loop.py files every interaction row and token count under
`client.provider` and `client.model`.
"""

import logging
import time
from typing import Callable, List, NamedTuple, Optional

logger = logging.getLogger(__name__)


from software.agent.llm import provider as _provider
from software.agent.llm.provider import Completion, LlmClient, ProviderError

# Two, not one: a single transient failure is normal and tripping on it
# would take a healthy provider out of the chain for the cooldown.
DEFAULT_TRIP_AFTER = 2

# Long enough that a rate-limit window passes, short enough that a
# campaign still returns to the operator's preferred provider.
DEFAULT_COOLDOWN = 120.0


class _Link:
    __slots__ = ("client", "failures", "tripped_at")

    def __init__(self, client):
        self.client = client
        self.failures = 0
        self.tripped_at = None  # type: Optional[float]


class FailoverClient(LlmClient):
    """Walks `clients` in order on every turn."""

    def __init__(self, clients: List[LlmClient], *,
                 trip_after: int = DEFAULT_TRIP_AFTER,
                 cooldown: float = DEFAULT_COOLDOWN,
                 now: Optional[Callable[[], float]] = None):
        if not clients:
            # At construction, not at the first call: an empty chain
            # discovered mid-campaign is a campaign that cannot run.
            raise ValueError("a failover chain needs at least one client")
        self._links = [_Link(c) for c in clients]
        self._trip_after = max(1, int(trip_after))
        self._cooldown = float(cooldown)
        self._now = now or time.monotonic
        self._active = self._links[0]
        # Which link last *answered*, as opposed to `_active`, which is
        # whichever one is being tried. The difference is the point: a
        # link that is attempted and fails is not news, and a change in
        # who answers is.
        self._answered_by = None
        # A chain that claimed tools and then fell through to a link
        # without them would describe tools the model cannot call.
        self.supports_tools = all(
            getattr(c, "supports_tools", True) for c in clients)

    # ── Identity of whichever link is serving ──

    @property
    def provider(self) -> str:
        return self._active.client.provider

    @property
    def model(self) -> str:
        return self._active.client.model

    def health(self):
        """Per-link state, for the status endpoint."""
        now = self._now()
        out = []
        for link in self._links:
            tripped = self._is_tripped(link, now)
            out.append({
                "provider": link.client.provider,
                "model": link.client.model,
                "failures": link.failures,
                "tripped": tripped,
                "retry_in": (round(self._cooldown - (now - link.tripped_at), 1)
                             if tripped else 0.0),
            })
        return out

    # ── The walk ──

    def _is_tripped(self, link, now) -> bool:
        if link.tripped_at is None:
            return False
        if now - link.tripped_at >= self._cooldown:
            # The cooldown has passed: let it be tried again, and let a
            # single failure trip it straight back rather than giving it
            # a fresh allowance of trip_after.
            link.tripped_at = None
            link.failures = self._trip_after - 1
            return False
        return True

    def _say_who_answered(self, link) -> None:
        """Which link answered, once per *change* of link.

        Said here because every other place that names a weak link says
        it **before** the run: the note in `/api/ai/status`, the startup
        log and the campaign form. At the moment the chain actually falls
        over -- the moment the limitation in *Known limits* bites, since
        the run keeps the primary's turns, output and tools whichever link
        answers -- this module said nothing, and had no logger to say it
        with.

        Once per change, not once per call: a chain that has fallen over
        answers one call per orchestrator turn, and a line per turn is a
        line nobody reads. A return to the primary is a change too; a run
        that only hears the first one reads as though it never recovered.
        """
        previous = self._answered_by
        if previous is link:
            return
        self._answered_by = link
        primary = self._links[0]
        if previous is None and link is primary:
            # The ordinary case, and the only quiet one: the chain
            # answered on the link it was configured to prefer.
            logger.debug("the chain is answering on %s / %s",
                         link.client.provider, link.client.model)
            return
        # Everything else is a change worth a line, including the *first*
        # answer when it is not the primary's -- a primary that fails on
        # the opening call has fallen over, and the first version of this
        # logged that at debug because it had nobody to compare against.
        # The primary is what it compares against now.
        if link is not primary:
            logger.warning(
                "the chain fell over: %s / %s is answering, not the "
                "primary %s / %s. This run keeps its own tier's turns, "
                "output and tool set whichever link answers -- see Known "
                "limits -- while the highest phase is the chain's and was "
                "fixed when the campaign was built.",
                link.client.provider, link.client.model,
                primary.client.provider, primary.client.model)
        else:
            logger.warning(
                "the chain is back on its primary: %s / %s is answering "
                "again, after %s / %s.",
                link.client.provider, link.client.model,
                previous.client.provider, previous.client.model)

    async def complete(self, system, messages, tools, max_tokens, temperature):
        now = self._now()
        problems = []
        skipped = []
        for link in self._links:
            if self._is_tripped(link, now):
                skipped.append(link.client.provider)
                continue
            self._active = link
            try:
                answer = await link.client.complete(
                    system, messages, tools, max_tokens, temperature)
            except ProviderError as exc:
                link.failures += 1
                if link.failures >= self._trip_after:
                    link.tripped_at = now
                problems.append("%s: %s" % (link.client.provider, exc))
                continue
            link.failures = 0
            link.tripped_at = None
            self._say_who_answered(link)
            return answer

        detail = "; ".join(problems) if problems else "none were tried"
        if skipped:
            detail += " (cooling down: %s)" % ", ".join(skipped)
        raise ProviderError("every provider in the chain failed -- " + detail)


def chain(clients, **kwargs) -> LlmClient:
    """The chain, or the bare client when there is only one.

    A single-link FailoverClient behaves identically, but wrapping is not
    free to read in a traceback or a repr, and most deployments configure
    one provider.
    """
    clients = list(clients)
    if len(clients) == 1:
        return clients[0]
    return FailoverClient(clients, **kwargs)


class _LinkConfig(NamedTuple):
    """The four attributes create_client reads, and nothing else.

    A shim rather than an AgentConfig: config.py imports this package's
    provider module, so importing config here would close a cycle.
    """
    provider: str
    model: str
    api_key: Optional[str]
    base_url: Optional[str]


def link_client(link, number: int) -> LlmClient:
    """The client for one fallback link, or ProviderError.

    `number` (1-based) is only the link's place, for the message. One place
    builds a fallback, so the startup chain and the pre-engagement check
    cannot disagree about what a link needs.
    """
    if link.provider == "vertex" and not link.base_url:
        # A link carries provider, model, key and base_url and nothing else,
        # so it cannot read the primary's vertex_project. Letting
        # create_client run would say "set AGENT_VERTEX_PROJECT", which is
        # often already set, and send the operator to the wrong fix.
        raise ProviderError(
            "fallback %d (%s / %s) cannot be used: a vertex fallback link "
            "needs an explicit base_url, "
            "https://LOCATION-aiplatform.googleapis.com/%s/projects/PROJECT/"
            "locations/LOCATION/endpoints/openapi (for location global the "
            "host is aiplatform.googleapis.com, with no prefix; "
            "global-aiplatform.googleapis.com does not exist); it does not "
            "inherit vertex_project or vertex_location from the primary"
            % (number, link.provider, link.model,
               _provider.VERTEX_API_VERSION))
    try:
        return _provider.create_client(_LinkConfig(
            provider=link.provider, model=link.model,
            api_key=link.api_key, base_url=link.base_url))
    except ProviderError as exc:
        raise ProviderError(
            "fallback %d (%s / %s) cannot be used: %s"
            % (number, link.provider, link.model, exc)) from None


def create_chain(cfg, **kwargs) -> LlmClient:
    """The primary provider followed by cfg.fallbacks, in order.

    Every link is built here, at startup, so a fallback that cannot be
    constructed -- a missing key, an unknown provider, no model -- is a
    configuration error reported now rather than at the first failover,
    which by definition happens when the primary has already gone.
    """
    # Called through the module, not an imported name: a test that patches
    # provider.create_client -- the one guarding that a leaked key never
    # reaches an availability reason -- would otherwise not reach this.
    clients = [_provider.create_client(cfg)]
    for number, link in enumerate(getattr(cfg, "fallbacks", ()) or (), 1):
        clients.append(link_client(link, number))
    return chain(clients, **kwargs)
