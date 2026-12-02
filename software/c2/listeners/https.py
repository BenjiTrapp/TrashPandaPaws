"""An HTTPS listener: the transport the team server used to terminate itself.

Three things made this the last transport to get a listener, and they are
the three things this file is shaped by.

**It has to be mistaken for the team server.** The other three speak
protocols nothing else on the host speaks; this one speaks the protocol
the server itself answers, from a socket the internet can reach. The
server's rule for anything that is not a recognisable check-in is a cover
answer -- `{"status":"ok","version":"2.1.0"}` with a 200, whatever the
path, whatever the method, whatever the token (see `_fake_response` and
the socket policy in `server.py`, and `docs/REDIRECTOR.md`). A listener
that answered a 404, a 403, a different body or a different banner would
be a way to tell a listener from the server it fronts, which is a way to
find the deployment. So every refusal in here goes through `_cover`, and
there is one place the bytes come from.

**It cannot read anything it carries.** Like its three siblings it holds
no key and never decrypts: it finds the payload the way
`ServerCrypto.unwrap` finds it -- the fourteen field names in order, then
any string value longer than 32 characters -- hands that string to the
shared relay, and puts whatever comes back into an envelope shaped like
the server's. Shaped, and not forwarded verbatim: the relay's answer is a
payload string, and the server's answers always carry three to seven
decoy telemetry fields around theirs. An answer without them is a second
way to tell the two apart, which is why `_DECOY_FIELDS` is here at all.

**It terminates TLS with the standard library.** Nothing else in this
package does TLS at all, and nothing in this repository terminates it
server-side outside the team server, which has werkzeug and cryptography.
A listener has neither and must not grow them, so it loads a certificate
and a key **from disk** and never mints one: the team server does that,
writes the pair under its data directory, and passes two paths. With no
pair configured it serves plain HTTP, which is the right shape behind a
redirector that terminates TLS itself.

Stdlib only.
"""

import http.server
import json
import logging
import random
import socketserver
import ssl
import threading
from typing import Optional

from .relay import relay, _MIN_PAYLOAD_LEN, _PAYLOAD_FIELDS

logger = logging.getLogger("raccoon.listeners.https")

# What the team server answers to anything that is not a check-in, byte
# for byte: `jsonify({"status": "ok", "version": "2.1.0"})` through
# Flask's provider, which sorts the keys, uses compact separators and
# appends a newline. Copied rather than imported for the reason the whole
# package is separate, and held against the running server by
# `test_the_cover_answer_is_the_team_servers_byte_for_byte` -- a literal
# that drifts from what the server says is the one defect this file must
# not have.
_COVER_BODY = b'{"status":"ok","version":"2.1.0"}\n'
_COVER_TYPE = "application/json"

# The other half of the server's envelope. `server.py`'s `_decoy_fields`
# holds the originals; these are the same eight names with generators of
# the same shape, because an answer whose decoys differ from the server's
# is as much of a tell as one with none. Held in step by
# `test_the_decoy_pool_matches_the_servers`.
_DECOY_FIELDS = {
    "cpu_pct": lambda: round(random.uniform(2, 90), 1),
    "mem_mb": lambda: random.randint(64, 8192),
    "disk_pct": lambda: round(random.uniform(10, 95), 1),
    "request_count": lambda: random.randint(100, 99999),
    "session_count": lambda: random.randint(1, 5000),
    "latency_ms": lambda: random.randint(1, 500),
    "cache_hit_pct": lambda: round(random.uniform(50, 99.9), 1),
    "thread_count": lambda: random.randint(4, 128),
}


def _decoys() -> dict:
    """Three to seven of them, the way the server picks its own."""
    names = random.sample(list(_DECOY_FIELDS), random.randint(3, 7))
    return {name: _DECOY_FIELDS[name]() for name in names}


def _positive_int(value, what: str, default: int) -> int:
    """A setting that arrives as a string, as a number.

    Every setting reaches a listener process through `--setting key=value`
    and is therefore a `str` even when it is a count; the registry
    validates that string form, and this converts it. An empty value means
    "not configured" and takes the default, so a unit file may pass the
    flag with nothing after it without changing behaviour.
    """
    if value is None or value == "":
        return default
    try:
        number = int(str(value))
    except (TypeError, ValueError):
        raise ValueError("%s must be a positive integer, got %r"
                         % (what, value))
    if number < 1:
        raise ValueError("%s must be a positive integer, got %r"
                         % (what, value))
    return number


class HttpsListener:
    """Serve the beacon's HTTP(S) check-in on a TCP port and relay it."""

    # One request's ceiling. A result may carry loot -- a downloaded file,
    # base64 inside the encrypted payload -- so a small cap would break
    # real work; the team server's own limit is 128 MiB. 16 MiB is the
    # number `smb.py` arrived at for the same traffic (roughly 11 MB of
    # file after base64), and it is here rather than 128 so that the worst
    # case this process can be made to hold is bounded by something an
    # operator can read: `max_body_bytes` times `max_connections`. A
    # deployment that needs more says so in its settings.
    max_body_bytes = 16 * 1024 * 1024
    # Concurrent *relays*, which is what this actually bounds: it is
    # acquired in the request handler, after the connection exists and
    # before the body is read, so it caps what this process can be made
    # to hold rather than how many sockets it accepts. It was called
    # `max_connections` until a reviewer measured 200 open connections
    # against it on 2026-12-02 and found 202 threads and a 201st request
    # served. The thread count is deliberately left alone: werkzeug's
    # server does not bound it either, and a listener that refused under
    # load where the team server does not would be distinguishable from
    # it -- which is the one thing this transport may not be.
    max_in_flight = 32

    def __init__(self, bind_host: str, bind_port: int, *, relay_url: str,
                 cert_file: str = "", key_file: str = "",
                 server_header: str = "", max_body_bytes="", sock=None):
        self.relay_url = relay_url
        self.cert_file = cert_file or ""
        self.key_file = key_file or ""
        # The banner this answers under. Empty means no `Server` header at
        # all, which is deliberate: a default would name the
        # implementation, and `BaseHTTP/0.6 Python/3.12` in front of a
        # werkzeug server is exactly the tell this file exists to avoid.
        # The team server passes its own banner in; see `Supervisor`.
        self.server_header = server_header or ""
        self.body_limit = _positive_int(max_body_bytes, "max_body_bytes",
                                        self.max_body_bytes)
        if bool(self.cert_file) != bool(self.key_file):
            # The registry refuses this long before here, with a better
            # sentence. This is the same refusal for the path that does not
            # go through a config file: a hand-started process, and a
            # future caller that builds a spec itself.
            raise ValueError(
                "an HTTPS listener needs both cert_file and key_file or "
                "neither; got cert_file=%r and key_file=%r"
                % (self.cert_file, self.key_file))

        self._requests = 0
        self._exchanges = 0
        self._covers = 0
        self._lock = threading.Lock()
        self._in_flight = threading.BoundedSemaphore(self.max_in_flight)

        # A pre-bound socket, for socket activation: systemd or dockerd
        # holds port 443 and hands the descriptor over, so this process
        # never needs the privilege to bind it.
        if sock is not None:
            self._server = _ThreadedHttpServer((bind_host, bind_port),
                                               _BeaconHandler,
                                               bind_and_activate=False)
            self._server.socket.close()
            self._server.socket = sock
            self._server.server_address = sock.getsockname()
        else:
            self._server = _ThreadedHttpServer((bind_host, bind_port),
                                               _BeaconHandler)
        self._server.listener = self
        self.address = self._server.server_address
        if self.cert_file:
            # The listening socket is wrapped, so every accepted
            # connection arrives already negotiated. A failed handshake
            # raises `ssl.SSLError`, which is an `OSError`, and
            # `_handle_request_noblock` already treats that as a request
            # that did not happen -- so a scanner speaking plain HTTP to a
            # TLS port cannot stop the service.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.cert_file, self.key_file)
            self._server.socket = context.wrap_socket(self._server.socket,
                                                      server_side=True)
        self._thread = None            # type: Optional[threading.Thread]
        self._serving = threading.Event()

    # ── lifecycle ──

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("this listener is already serving")
        self._thread = threading.Thread(target=self.serve_forever,
                                        daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        self._serving.set()
        try:
            self._server.serve_forever(poll_interval=0.1)
        finally:
            self._serving.clear()

    def shutdown(self) -> None:
        """Stop serving and release the port. Safe before `start`.

        `BaseServer.shutdown` waits on an event only `serve_forever` sets,
        so calling it on a listener that was built and never started
        blocks for ever -- the guard `smb.py` paid four hundred seconds to
        learn about.
        """
        if self._serving.is_set():
            self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    # ── observable state ──

    def counters(self) -> dict:
        with self._lock:
            return {"requests_seen": self._requests,
                    "exchanges_completed": self._exchanges,
                    "cover_answers_sent": self._covers}

    def _count_request(self) -> None:
        with self._lock:
            self._requests += 1

    def _count_exchange(self) -> None:
        with self._lock:
            self._exchanges += 1

    def _count_cover(self) -> None:
        with self._lock:
            self._covers += 1

    # ── the exchange ──

    def answer_for(self, raw: bytes) -> Optional[bytes]:
        """The body to answer a POST with, or None for the cover answer.

        Opaque in both directions. A failure is None and never an
        exception: the caller is inside a request handler, and one bad
        exchange must not close the service or produce an answer the team
        server would never have produced.
        """
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(body, dict):
            return None
        payload = _payload_in(body)
        if payload is None:
            return None
        answer = relay(payload, url=self.relay_url)
        if answer is None:
            return None
        envelope = {random.choice(_PAYLOAD_FIELDS): answer}
        envelope.update(_decoys())
        return json.dumps(dict(sorted(envelope.items())),
                          separators=(",", ":")).encode()


def _payload_in(body: dict) -> Optional[str]:
    """The ciphertext in a beacon's envelope, found the server's way.

    `ServerCrypto.unwrap` walks the fourteen known field names and then
    falls back to any string value longer than 32 characters. The order is
    copied exactly, because the fallback exists for a client that picked a
    field this list does not know and a listener that searched differently
    would carry a payload the server would then fail to find -- or carry a
    decoy and have the server answer cover to a real beacon.

    The one thing this cannot do is what the server does between those
    steps: try to decrypt each candidate and move on if it fails. There is
    no key here. So the first plausible string wins, and a body built to
    put a long non-payload string in front of the real one costs the
    exchange -- the server then answers cover, the beacon's own interval
    decides when to try again, and nothing here has to know why.
    """
    for field in _PAYLOAD_FIELDS:
        value = body.get(field)
        if isinstance(value, str) and len(value) > _MIN_PAYLOAD_LEN:
            return value
    for value in body.values():
        if isinstance(value, str) and len(value) > _MIN_PAYLOAD_LEN:
            return value
    return None


class _ThreadedHttpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    listener = None                    # type: Optional[HttpsListener]

    def handle_error(self, request, client_address):
        """A failed exchange, said in one line and not as a traceback.

        `log_message` below is overridden because the supervisor keeps
        this process's stderr and reads its tail when the child dies, so
        a request log would push every real reason off the end of it.
        `socketserver.BaseServer.handle_error` bypasses that and prints a
        whole traceback to stderr: measured at roughly 3000 lines from 200
        clients resetting mid-request, which is the same harm by another
        route. Found by a reviewer on 2026-12-02.
        """
        logger.debug("exchange with %r failed", client_address,
                     exc_info=True)


class _BeaconHandler(http.server.BaseHTTPRequestHandler):
    """One request. Every path through it ends in a 200.

    `protocol_version` is 1.1 and not the standard library's 1.0 default:
    the team server is werkzeug with `threaded=True`, which serves 1.1,
    and the version on the status line is the cheapest possible way to
    tell two servers apart.
    """

    protocol_version = "HTTP/1.1"
    timeout = 30

    # ── what the beacon asks for ──

    def do_POST(self):            # noqa: N802 - the stdlib's naming
        listener = self.server.listener
        listener._count_request()
        if not listener._in_flight.acquire(blocking=False):
            # Over the connection ceiling. Answered as cover rather than
            # refused, because a refusal under load would be a way to
            # measure the listener.
            self._cover()
            return
        try:
            body = self._read_body(listener.body_limit)
            answer = None if body is None else listener.answer_for(body)
            if answer is None:
                self._cover()
                return
            listener._count_exchange()
            self._write(answer)
        finally:
            listener._in_flight.release()

    # ── everything else ──

    def do_GET(self):             # noqa: N802
        self.server.listener._count_request()
        self._cover()

    def __getattr__(self, name):
        """Any method nobody defined is answered like a GET.

        `handle_one_request` looks the verb up as `do_<VERB>` and calls
        `send_error(501)` when there is none -- `501 Unsupported method
        ('TRACE')`, 498 bytes of HTML and the standard library's own
        banner, where the team server answers the cover answer to
        everything it does not recognise. `curl -X TRACE` was therefore a
        one-request fingerprint naming the implementation and the Python
        version. Found by a reviewer on 2026-12-02; the first version of
        this file listed the verbs it had thought of, which is the wrong
        shape for "everything else looks the same".
        """
        if name.startswith("do_"):
            return self.do_GET
        raise AttributeError(name)

    def do_HEAD(self):            # noqa: N802
        # Headers and no body. `protocol_version` is 1.1, so connections
        # are kept alive and a body sent after a HEAD would be read as the
        # start of the next response -- the client would mis-frame
        # everything after it. werkzeug strips the body for HEAD itself,
        # so the team server already behaves this way and this is what
        # matching it means.
        self.server.listener._count_request()
        self.server.listener._count_cover()
        self._write(_COVER_BODY, body_out=False)

    do_PUT = do_GET
    do_DELETE = do_GET
    do_PATCH = do_GET
    do_OPTIONS = do_GET

    # ── the two ways out ──

    def _read_body(self, limit: int) -> Optional[bytes]:
        """The request body, or None when there is nothing to read.

        A body with no `Content-Length` is None: the beacon's client is
        urllib, which always sends one, and a chunked body would have this
        process reading an unbounded stream from an unauthenticated
        sender.
        """
        raw = self.headers.get("Content-Length")
        try:
            length = int(raw)
        except (TypeError, ValueError):
            return None
        if length < 1 or length > limit:
            return None
        try:
            return self.rfile.read(length)
        except OSError:
            return None

    def version_string(self) -> str:
        """The banner, for the paths this file does not write itself.

        `send_error` is still reachable for a request line the standard
        library refuses before a verb exists -- an over-long one answers
        414 -- and it builds its own headers. Without this that answer
        carried `BaseHTTP/0.6 Python/3.x` while every other answer carried
        werkzeug's.
        """
        return self.server.listener.server_header or ""

    def send_header(self, keyword, value):
        # An unconfigured banner means no `Server` header at all, not an
        # empty one: a default would name the implementation, and
        # `send_error` has no way to leave the header out.
        if keyword == "Server" and not value:
            return
        return http.server.BaseHTTPRequestHandler.send_header(
            self, keyword, value)

    def _cover(self) -> None:
        self.server.listener._count_cover()
        self._write(_COVER_BODY)

    def _write(self, body: bytes, *, body_out: bool = True) -> None:
        """Status line, headers and body, in the team server's shape.

        Built header by header rather than through `send_response`, which
        would always emit a `Server` header and would emit the standard
        library's own banner when none is configured.

        `body_out=False` writes the headers and stops, which is what a
        HEAD must answer: the length is still declared, because that is
        the point of a HEAD.
        """
        # One answer per connection, and the connection closes -- which is
        # what werkzeug's server does and says, so it is what being
        # mistaken for it means. Two tells came from not doing it: the
        # `Connection: close` header the server sends and this did not,
        # and a second request on the same socket that the server refuses
        # and this served. It also ends a whole class of desync: three
        # paths here answer without reading the request body, and on a
        # kept-alive connection those bytes were read as the next request
        # line -- the answer to the following request was the body,
        # quoted back as `501 Unsupported method`.
        self.close_connection = True
        try:
            self.send_response_only(200)
            self.send_header("Server", self.version_string())
            self.send_header("Date", self.date_time_string())
            self.send_header("Content-Type", _COVER_TYPE)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body_out:
                self.wfile.write(body)
        except OSError:
            # The client went away mid-answer. Nothing to say and nowhere
            # to say it: the next request is unaffected.
            pass

    def log_message(self, fmt, *args):
        # The standard library writes a line to stderr per request. A
        # listener's stderr is a file the supervisor keeps and reads the
        # tail of when the child dies, and a request log would push every
        # reason off the end of it.
        logger.debug("%s - %s", self.address_string(), fmt % args)
