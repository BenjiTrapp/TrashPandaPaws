"""Starting, stopping and reporting on listeners that are separate processes.

The team server runs this. It spawns a listener as a child process, kills
it on request, and reads its state over the child's loopback control
socket. Task 9's panel calls `start`, `stop` and `status` and nothing
else.

Three properties this is built around, each learned from a failure
somewhere in this project:

  * **Every refusal carries a reason.** A listener that silently fails to
    start, or a `stop` that returns while the process keeps running, shows
    up later as a beacon that does not check in -- and four unrelated
    faults produce exactly that symptom, so an operator chasing it has no
    way to tell them apart. So `start` and `stop` raise `SupervisorError`
    with the pid or the name in the message, and never return quietly
    having done nothing.

  * **`managed=False` is a first-class state, not an error.** The compose
    file deliberately does not mount the Docker socket, so a team server
    in a container cannot start a sibling. In that mode `status` still
    reports every configured listener and says why it cannot act, and the
    panel disables its buttons with that reason showing. A control that
    silently does nothing is the anti-goal.

  * **No secret on a command line.** The listener token and the control
    token go to the child through its environment. The encryption key goes
    nowhere near it in any form.

The control token is generated here, per supervisor, and exists only in
memory and in the children's environment. It is deliberately *not* the
operator token: a listener is the most exposed process in the
arrangement, and one that held the operator token could task the whole
fleet the moment it could reach the operator socket.
"""

import os
import secrets
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional

from .child import SupervisedChild, discard, launch, read_control_port
from .errors import SupervisorError
from .registry import ListenerSpec

# How long to wait for a child to print its control port before giving up
# and reporting what it put on stderr instead.
_START_TIMEOUT = 20.0

# SIGTERM, then this long, then SIGKILL. The child's own shutdown closes
# its socket and joins its serving thread, which is quick; a child that
# needs longer than this is wedged, and leaving it running would hold the
# port against the next start.
#
# Kept here rather than read from `child.py` so that a test can patch the
# escalation in the module it is testing; `_Child.term_grace` resolves it
# when it is asked.
_TERM_GRACE = 5.0


class Supervisor:
    """Own the listener processes this deployment is responsible for."""

    def __init__(self, specs: List[ListenerSpec], *, managed: bool = True,
                 listener_token: Optional[str] = None,
                 server_header: Optional[str] = None,
                 python: Optional[str] = None,
                 cwd: Optional[str] = None):
        self.specs = {spec.name: spec for spec in specs}
        self.managed = managed
        self.listener_token = listener_token
        # What an https listener should answer under: the banner of the
        # team server it fronts. Not a secret -- it is on the wire in
        # every answer -- so it travels as a setting on the command line,
        # unlike the two tokens above. It is held here rather than written
        # into each spec because it is a property of this deployment and
        # not of any one listener, and because a banner stored in a
        # configuration file would go stale the first time werkzeug is
        # upgraded, leaving a listener advertising one version in front of
        # a server advertising another. That is the one difference a probe
        # can see.
        self.server_header = server_header
        self.python = python or sys.executable
        # The repository root, so `-m software.c2.listeners` resolves for a
        # child started from anywhere.
        self.cwd = cwd or str(Path(__file__).resolve().parents[3])
        self.control_token = secrets.token_urlsafe(32)
        self._children = {}        # type: Dict[str, _Child]
        self._lock = threading.Lock()

    # ── the three the panel calls ──

    def start(self, name: str) -> dict:
        spec = self._spec(name)
        self._require_managed("start")
        with self._lock:
            child = self._children.get(name)
            if child is not None and child.alive():
                raise SupervisorError(
                    "listener %r is already running as pid %d; stop it first"
                    % (name, child.pid))
            if child is not None:
                # It died and nobody reaped it yet. Do that now, or the
                # next status would report the corpse.
                child.reap()
            started = _Child.spawn(spec, self)
            self._children[name] = started
        return self._entry(spec, started)

    def stop(self, name: str) -> dict:
        spec = self._spec(name)
        self._require_managed("stop")
        with self._lock:
            child = self._children.get(name)
            if child is None or not child.alive():
                raise SupervisorError(
                    "listener %r is not running, so there is nothing to stop"
                    % name)
            child.terminate()
            self._children.pop(name, None)
        return self._entry(spec, None)

    def status(self) -> List[dict]:
        out = []
        with self._lock:
            for name in sorted(self.specs):
                out.append(self._entry(self.specs[name],
                                       self._children.get(name)))
        return out

    def add(self, spec: ListenerSpec) -> dict:
        """Take charge of a listener nobody configured at startup.

        The console's whole premise. Refuses a name already taken, for the
        reason the registry refuses a duplicate: `start` and `stop` act by
        name and the panel shows it, so two listeners with one name means
        one of them can be neither controlled nor reported.

        The spec is expected to be validated already -- by `load_listeners`
        over the whole set, which is the only thing that can check a name
        or a port against every other listener. This takes it as given and
        only guards what it alone knows: what it is already holding.
        """
        self._require_managed("add")
        with self._lock:
            if spec.name in self.specs:
                raise SupervisorError(
                    "a listener called %r is already configured, so adding "
                    "another would leave one of them beyond control: start "
                    "and stop act by name" % spec.name)
            self.specs[spec.name] = spec
        return self._entry(spec, None)

    def remove(self, name: str) -> None:
        """Stop being responsible for a listener. It must not be running.

        Refused while a child is alive rather than stopping it first: a
        remove that silently killed a serving listener would take a
        deployment's traffic away on a click meant to tidy up a list.
        """
        spec = self._spec(name)
        self._require_managed("remove")
        with self._lock:
            child = self._children.get(name)
            if child is not None and child.alive():
                raise SupervisorError(
                    "listener %r is running as pid %d; stop it before "
                    "removing it" % (name, child.pid))
            if child is not None:
                child.reap()
                self._children.pop(name, None)
            self.specs.pop(spec.name, None)

    def stop_all(self) -> None:
        """Tear everything down. Used on shutdown and by every test."""
        with self._lock:
            for name in list(self._children):
                child = self._children.pop(name)
                try:
                    child.terminate()
                except Exception:
                    pass

    # ── internals ──

    def _spec(self, name: str) -> ListenerSpec:
        spec = self.specs.get(name)
        if spec is None:
            raise SupervisorError(
                "no listener called %r is configured; have %s"
                % (name, ", ".join(sorted(self.specs)) or "none"))
        return spec

    def _require_managed(self, action: str) -> None:
        if not self.managed:
            raise SupervisorError(
                "this deployment does not manage listener processes, so it "
                "cannot %s one. The team server is running without the "
                "privilege to start a sibling process -- in Docker that is "
                "deliberate, because mounting the Docker socket would give "
                "the container control of its host. Start and stop the "
                "listeners the same way the team server itself is started."
                % action)

    def _entry(self, spec: ListenerSpec, child) -> dict:
        entry = {
            "name": spec.name,
            "transport": spec.transport,
            "enabled": spec.enabled,
            "bind_host": spec.bind_host,
            "bind_port": spec.bind_port,
            # What a payload built for this listener has to agree with: a
            # DNS zone, an SMB pipe name, a QUIC socket. The console shows
            # them and the Beacon Generator fills itself in from them, and
            # before 2026-12-02 neither could: the panel's route reached
            # into `self.specs` for it, which is the one thing the route
            # is held not to do (`TestThePanelActsThroughTheSupervisor
            # Interface`). A row is what a supervisor says about a
            # listener, so it says this too.
            "settings": dict(spec.settings or {}),
            "relay_url": spec.relay_url,
            "can_control": self.managed,
            "pid": None,
            "state": "stopped",
            "detail": "",
            "counters": {},
            "uptime": None,
        }
        if not self.managed:
            entry["state"] = "unmanaged"
            entry["detail"] = (
                "this deployment does not manage listener processes; start "
                "and stop them the way the team server is started")
            return entry
        if child is None:
            entry["detail"] = "configured, not started"
            return entry
        if not child.alive():
            entry["state"] = "died"
            entry["detail"] = child.death_detail()
            return entry

        entry["state"] = "running"
        entry["pid"] = child.pid
        reported = child.ask_status(self.control_token)
        if reported is None:
            # The process is alive but its control socket did not answer.
            # Worth saying out loud rather than showing empty counters as
            # though the listener were idle.
            entry["detail"] = ("running, but its control socket did not "
                               "answer")
        else:
            entry["counters"] = reported.get("counters", {})
            # A number as well as a sentence. The console has a column for
            # it, and a column that parsed "up for 12s" back out of the
            # detail would break the first time the detail changed.
            entry["uptime"] = reported.get("uptime_seconds")
            entry["detail"] = "up for %ss" % reported.get("uptime_seconds", "?")
            entry["address"] = reported.get("address")
        return entry


class _Child(SupervisedChild):
    """One listener process. Its command line, and nothing else.

    Spawning, the control-port read, the SIGTERM/SIGKILL escalation and
    the status question all live in `child.py`, which `tunnel/supervisor.py`
    shares: two copies of that had already drifted, and in both cases the
    better version was the one fewer people read.
    """

    @classmethod
    def spawn(cls, spec: ListenerSpec, supervisor: "Supervisor") -> "_Child":
        command = [supervisor.python, "-m", "software.c2.listeners",
                   "--transport", spec.transport,
                   "--name", spec.name,
                   "--bind-host", spec.bind_host,
                   "--bind-port", str(spec.bind_port),
                   "--relay-url", spec.relay_url,
                   "--control-port", "0"]
        settings = dict(spec.settings)
        if (spec.transport == "https" and supervisor.server_header
                and not settings.get("server_header")):
            # The banner this deployment answers under, for the one
            # transport that has to be mistaken for the team server. An
            # operator who set it themselves keeps their value: looking
            # like the nginx in front is a legitimate thing to want.
            settings["server_header"] = supervisor.server_header
        for key, value in sorted(settings.items()):
            command += ["--setting", "%s=%s" % (key, value)]

        environment = dict(os.environ)
        # Secrets by environment, never argv: a command line is readable
        # by every user on the host.
        environment["RACCOON_CONTROL_TOKEN"] = supervisor.control_token
        if supervisor.listener_token:
            environment["RACCOON_LISTENER_TOKEN"] = supervisor.listener_token
        else:
            environment.pop("RACCOON_LISTENER_TOKEN", None)
        environment["PYTHONPATH"] = supervisor.cwd
        environment["PYTHONUNBUFFERED"] = "1"

        process, stderr_path = launch(
            command, supervisor.cwd, environment,
            "raccoon-listener-%s-" % spec.name)
        try:
            port = cls._read_control_port(process, stderr_path, spec)
        except SupervisorError:
            discard(stderr_path)
            raise
        return cls(process, port, stderr_path, owned=True)

    @staticmethod
    def _read_control_port(process, stderr_path, spec):
        """Read the one line the child prints, or raise with its stderr."""
        return read_control_port(process, stderr_path,
                                 "listener %r" % spec.name, _START_TIMEOUT)

    def term_grace(self):
        # Resolved here, from this module, so that patching
        # `_TERM_GRACE` in it reaches the escalation.
        return _TERM_GRACE
