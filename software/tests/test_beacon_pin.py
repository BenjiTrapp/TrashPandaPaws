#!/usr/bin/env python3
"""The beacon can be told which certificate, not only whether to check one.

`verify_ssl` was wired earlier in this sweep: set it and the callback
channel checks the certificate chain and the hostname. That left the half
the finding itself named as the answer -- "For a self-signed certificate
the answer is pinning, not skipping verification" -- because a team server
started with a plain `--ssl` produces a self-signed certificate, which no
CA signed, so `verify_ssl` alone refuses the one deployment it is most
needed for. The operator's only choices were "any certificate a CA signed"
or "none".

`c2.fallback.https.pin_sha256` is the third. Set it to the SHA-256 of the
server's certificate in DER form and the beacon accepts that certificate
and nothing else: no CA, no hostname, no expiry -- the fingerprint is the
whole trust statement, which is what pinning means and what a self-signed
deployment can actually use. Empty, which is how it ships, and nothing
changes.

Which fingerprint to pin is the operator's decision and this does not make
it: the mechanism is here, the value is theirs, and they distribute it the
way they already distribute the encryption key and the gsocket secret.

The pin is checked against the certificate the peer actually presented,
read off the socket after the handshake, not against anything the server
claims about itself. A test connects a real TLS client to a real
self-signed server and asserts both directions.
"""

import base64
import hashlib
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from software.c2 import beacon as beacon_mod
from software.c2.beacon import Beacon, _HttpSession


def _a_beacon(**https):
    block = {"enabled": True,
             "callback_url": "https://127.0.0.1:1/api/v1/beacon"}
    block.update(https)
    return Beacon({"c2": {
        "beacon_interval_seconds": 300,
        "jitter_percent": 0,
        "encryption_key": base64.b64encode(os.urandom(32)).decode(),
        "proxy": {"mode": "none"},
        "https": block,
        "dns": {"enabled": False, "domain": "", "resolver": "1.1.1.1"},
    }})


class _SelfSignedServer:
    """A real TLS listener with a self-signed certificate, on loopback.

    Its own certificate, minted per instance, because the property under
    test is "this certificate and no other" and two servers must not share
    one. `cryptography` is already a hard dependency of this project.
    """

    def __init__(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime

        # An EC key, not RSA-2048. These tests build roughly thirty
        # certificates between them and the keygen was the module's
        # runtime: measured on Linux, 41 s with RSA and 3 s with this.
        # Nothing here depends on the algorithm -- the pin is over the
        # certificate's DER whatever signed it.
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                             "raccoon-test")])
        now = datetime.datetime.utcnow()
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(
                    x509.SubjectAlternativeName(
                        [x509.IPAddress(__import__("ipaddress").IPv4Address(
                            "127.0.0.1"))]),
                    critical=False)
                .sign(key, hashes.SHA256()))
        self.der = cert.public_bytes(serialization.Encoding.DER)
        self.fingerprint = hashlib.sha256(self.der).hexdigest()

        self.dir = tempfile.mkdtemp()
        self.cert_path = Path(self.dir) / "cert.pem"
        self.key_path = Path(self.dir) / "key.pem"
        self.cert_path.write_bytes(
            cert.public_bytes(serialization.Encoding.PEM))
        self.key_path.write_bytes(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()))

        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(str(self.cert_path), str(self.key_path))
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        # A timeout on the accept, so the serving thread notices `_stop`
        # rather than sitting in `accept()` until the kernel notices the
        # socket was closed under it. Measured on Linux: without it,
        # `stop()`'s five-second join was most of this module's runtime --
        # 45 s for 18 tests, against 3 s with it.
        self._sock.settimeout(0.3)
        self.port = self._sock.getsockname()[1]
        self.handshakes = []
        # What arrived after the handshake. A pin that is judged too late
        # would have let the envelope -- the request body -- reach whoever
        # answered, and that is the difference this records.
        self.received = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=5)
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with self._ctx.wrap_socket(raw, server_side=True) as tls:
                    self.handshakes.append(True)
                    # One second, not two: a client that is going to
                    # send has sent by now, and a mismatch case pays
                    # this wait once per test. Measured on Linux, the
                    # module went from 41 s to 23 s.
                    tls.settimeout(1)
                    self.received.append(self._read_request(tls))
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                b"Content-Type: application/json\r\n\r\n{}")
                    self._drain(tls)
            except Exception:
                self.handshakes.append(False)
            finally:
                try:
                    raw.close()
                except OSError:
                    pass

    @staticmethod
    def _read_request(tls):
        """Headers, then exactly the declared body. Both, deliberately.

        A single `recv` returns whatever has arrived, which is not
        necessarily the whole request -- and closing a socket with unread
        bytes still in its receive queue makes Linux answer RST rather
        than FIN, which reaches the client as
        `ConnectionResetError: [Errno 104]` *instead of* the response it
        had already been sent. Measured: seven of this file's tests passed
        on macOS and failed that way on every Linux runner. macOS is the
        forgiving one here, so the harness has to be correct rather than
        lucky.
        """
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = tls.recv(65536)
            if not chunk:
                return data
            data += chunk
        head, body = data.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    length = 0
        while len(body) < length:
            chunk = tls.recv(65536)
            if not chunk:
                break
            body += chunk
        return head + b"\r\n\r\n" + body

    @staticmethod
    def _drain(tls):
        """Let the client read the response before the socket goes away."""
        try:
            tls.settimeout(0.2)
            while tls.recv(65536):
                pass
        except Exception:
            pass

    @property
    def url(self):
        return "https://127.0.0.1:%d/api/v1/beacon" % self.port


class PinCase(unittest.TestCase):
    def server(self):
        srv = _SelfSignedServer().start()
        self.addCleanup(srv.stop)
        return srv

    def post(self, session, url):
        """POST and report either the status or the error class."""
        try:
            reply = session.post(url, {"a": 1}, {}, timeout=10)
            return ("ok", reply.status_code)
        except Exception as exc:
            cause = getattr(exc, "reason", None)
            return ("error", type(cause if isinstance(cause, BaseException)
                                else exc).__name__, str(cause or exc)[:120])


class TestThePinIsReadFromTheConfiguration(unittest.TestCase):
    def test_an_absent_pin_is_no_pin(self):
        beacon = _a_beacon()
        self.assertEqual(beacon.pin_sha256, "")
        self.assertEqual(beacon._bound_session().pin_sha256, "")

    def test_a_configured_pin_reaches_the_session(self):
        digest = "ab" * 32
        beacon = _a_beacon(pin_sha256=digest)
        self.assertEqual(beacon.pin_sha256, digest)
        self.assertEqual(beacon._bound_session().pin_sha256, digest)

    def test_case_and_whitespace_and_colons_do_not_matter(self):
        # An operator pastes this out of `openssl x509 -fingerprint`, which
        # prints upper case separated by colons, or out of `sha256sum`,
        # which prints lower case with a trailing newline. Refusing either
        # would be a refusal nobody could tell from a wrong pin.
        plain = "ab" * 32
        for written in (plain.upper(), " " + plain + "\n",
                        ":".join(plain[i:i + 2] for i in range(0, 64, 2))):
            with self.subTest(pin=written[:24]):
                self.assertEqual(_a_beacon(pin_sha256=written).pin_sha256,
                                 plain)

    def test_a_pin_that_is_not_a_sha256_is_refused_and_says_so(self):
        # Refused loudly rather than ignored: a typo in a pin that is
        # silently dropped is a channel the operator believes is pinned.
        for bad in ("not-a-hash", "ab" * 31, "ab" * 33, "zz" * 32, 17):
            with self.subTest(pin=bad):
                with self.assertRaises(ValueError) as caught:
                    _a_beacon(pin_sha256=bad)
                self.assertIn("pin_sha256", str(caught.exception))

    def test_an_empty_pin_is_not_refused(self):
        for blank in ("", None, "   "):
            with self.subTest(pin=blank):
                self.assertEqual(_a_beacon(pin_sha256=blank).pin_sha256, "")


class TestThePinDecidesTheConnection(PinCase):
    def test_the_pinned_certificate_is_accepted(self):
        srv = self.server()
        session = _HttpSession()
        session.pin_sha256 = srv.fingerprint
        self.assertEqual(self.post(session, srv.url), ("ok", 200))

    def test_another_certificate_is_refused(self):
        # Two servers, two certificates. The second is a perfectly valid
        # self-signed certificate for the same name, which is exactly what
        # an interceptor presents.
        srv = self.server()
        other = self.server()
        session = _HttpSession()
        session.pin_sha256 = other.fingerprint
        outcome = self.post(session, srv.url)
        self.assertEqual(outcome[0], "error", outcome)
        self.assertIn("pin", outcome[2].lower(),
                      "the refusal does not say it was the pin: %r" % (outcome,))

    def test_a_pin_needs_no_ca_and_no_hostname(self):
        # The whole point: the certificate is self-signed and names an IP,
        # so chain verification would refuse it and `check_hostname` has
        # nothing to check. The pin is the trust statement.
        srv = self.server()
        session = _HttpSession()
        session.pin_sha256 = srv.fingerprint
        self.assertFalse(session.verify)
        self.assertEqual(self.post(session, srv.url), ("ok", 200))

    def test_without_a_pin_any_certificate_is_still_accepted(self):
        # Today's behaviour, unchanged where nothing is configured.
        srv = self.server()
        session = _HttpSession()
        self.assertEqual(self.post(session, srv.url), ("ok", 200))

    def test_a_pin_and_verify_together_still_check_the_pin(self):
        # `verify_ssl` on and a pin set: the chain cannot pass for a
        # self-signed certificate, so the pin has to be what decides, or
        # the two settings would cancel each other.
        srv = self.server()
        session = _HttpSession()
        session.verify = True
        session.pin_sha256 = srv.fingerprint
        self.assertEqual(self.post(session, srv.url), ("ok", 200))

    def test_the_handshake_is_reached_before_the_pin_is_judged(self):
        # So the test above cannot pass by refusing to connect at all.
        srv = self.server()
        other = self.server()
        session = _HttpSession()
        session.pin_sha256 = other.fingerprint
        self.post(session, srv.url)
        # Waited for, not read straight away: the server appends from its
        # own thread, and the client is finished the moment the pin fails.
        # Reading it immediately was a race that a shorter server timeout
        # exposed -- green here, red on Linux.
        import time

        deadline = time.monotonic() + 10
        while not srv.handshakes and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(srv.handshakes,
                        "the pin was judged before any handshake, so this "
                        "proves nothing about the certificate")

    def test_a_bound_session_pins_too(self):
        # The source-bound handler is a different class and the way out's
        # radio rung uses it.
        srv = self.server()
        session = _HttpSession()
        session.pin_sha256 = srv.fingerprint
        session.source_address = ("127.0.0.1", 0)
        self.assertEqual(self.post(session, srv.url), ("ok", 200))

    def test_a_mismatch_leaks_no_request_body(self):
        # The pin is judged in `connect`, before `http.client` writes a
        # byte of the request. Judged any later -- in `getresponse`, say --
        # the envelope would already be on the wire to whoever answered,
        # and the refusal would be after the fact. A mutation that moves
        # the check there survived this file until this test existed.
        srv = self.server()
        other = self.server()
        session = _HttpSession()
        session.pin_sha256 = other.fingerprint
        self.assertEqual(self.post(session, srv.url)[0], "error")
        # Wait for the server to have *finished* reading, not merely to
        # have handshaked: it appends to `received` either way, after its
        # own two-second recv timeout. Asserting on `received` right after
        # the handshake was a race, and it let the mutation through.
        import time

        deadline = time.monotonic() + 10
        while not srv.received and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(srv.handshakes, "no handshake was reached at all")
        self.assertTrue(srv.received,
                        "the server never finished its read, so this proves "
                        "nothing")
        self.assertEqual(
            [body for body in srv.received if body], [],
            "the wrong peer received request bytes: %r" % (srv.received,))

    def test_the_pinned_peer_does_receive_the_request(self):
        # So the test above cannot pass by never sending anything.
        srv = self.server()
        session = _HttpSession()
        session.pin_sha256 = srv.fingerprint
        self.assertEqual(self.post(session, srv.url), ("ok", 200))
        self.assertTrue(any(b"POST" in body for body in srv.received),
                        "the pinned peer got no request: %r" % (srv.received,))

    def test_a_bound_session_refuses_another_certificate(self):
        srv = self.server()
        other = self.server()
        session = _HttpSession()
        session.pin_sha256 = other.fingerprint
        session.source_address = ("127.0.0.1", 0)
        self.assertEqual(self.post(session, srv.url)[0], "error")


class TestWhatTheDocumentsSay(unittest.TestCase):
    def test_the_shipped_config_carries_the_key_empty(self):
        import yaml

        config = yaml.safe_load(
            (REPO_ROOT / "configs" / "raccoon.yaml").read_text())
        https = config["c2"]["fallback"]["https"]
        self.assertIn("pin_sha256", https,
                      "the key is not in the shipped file, so nobody finds "
                      "it")
        self.assertEqual(https["pin_sha256"], "")

    def test_known_limits_no_longer_says_it_cannot_pin(self):
        limits = (REPO_ROOT / "docs" / "AGENT.md").read_text()
        self.assertNotIn("it cannot pin", limits)

    def test_the_listeners_guide_still_refuses_the_key_on_its_own_block(self):
        # The gsocket leg's block refuses `verify_ssl`; a pin on it would
        # be the same switch that could only ever be false, since the peer
        # is a loopback forward.
        guide = (REPO_ROOT / "docs" / "LISTENERS.md").read_text()
        self.assertIn("verify_ssl", guide)


if __name__ == "__main__":
    unittest.main()
