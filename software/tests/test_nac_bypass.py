#!/usr/bin/env python3
"""
Unit tests for the 802.1X NAC bypass module.

Tests verify the correct sequence and content of system commands
issued during each phase, without requiring root or real interfaces.
All subprocess calls are mocked.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, call, mock_open, patch

from software.nac_bypass import NACBypass, _run, _run_quiet


def _make_config(**overrides):
    cfg = {
        "network": {
            "upstream_iface": "eth0",
            "downstream_iface": "eth1",
            "bridge_name": "br0",
        },
        "nac_bypass": {
            "enabled": True,
            "discovery_timeout": 30,
            "nat_port_range": "61000-62000",
        },
    }
    cfg["nac_bypass"].update(overrides)
    return cfg


# The host's own traffic, proving a next hop the way the wire can:
# **the same MAC carried it to two different destinations**, which a
# peer never does. Several fixtures answered the SYN capture with ARP
# text, so no next hop was named and the gateway came from a guess that
# no longer exists -- see `_discover_via_arp`'s second pass.
# The host is `aa:bb:cc:dd:ee:ff` at `10.0.0.9` and the implant is
# `11:22:33:44:55:66`, as the tests using this expect. The gateway's
# MAC is a unicast address of its own: `11:22:33:44:55:66` has the
# group bit set in its first octet, so `_is_group_mac` refuses it as
# either end of a SYN -- which is correct, and is why the shape that
# fed this text to the SYN capture named no host at all.
_PROVING_SYN = (
    "aa:bb:cc:dd:ee:ff > 02:00:00:00:00:01, ethertype IPv4 (0x0800), "
    "length 74: 10.0.0.9.53190 > 1.1.1.1.443: Flags [S], length 0\n"
    "aa:bb:cc:dd:ee:ff > 02:00:00:00:00:01, ethertype IPv4 (0x0800), "
    "length 74: 10.0.0.9.53191 > 8.8.8.8.443: Flags [S], length 0\n"
)
# Both machines state their own address in a request's `tell`, which is
# the only ARP field that can only be the sender's own.
_PROVING_ARP = (
    "02:00:00:00:00:01 > ff:ff:ff:ff:ff:ff, ARP, "
    "Request who-has 10.0.0.9 tell 10.0.0.1\n"
    "aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ARP, "
    "Request who-has 10.0.0.1 tell 10.0.0.9\n"
)


def _discovery_shell(syn="", arp="", upstream_mac="00:11:22:33:44:55"):
    """A `_run` for `discover_hosts`, answering all three of its reads.

    **`ip link show` included.** `discover_hosts` re-reads
    `implant_mac` from the upstream NIC before it captures anything,
    and two tests mocked `_run` without answering that call -- so
    `implant_mac` came out None, the implant's own address became the
    observed next hop, and the ARP arm then accepted no other gateway.
    One of the two was about exactly that arm, which makes it a fixture
    testing the opposite of its subject.
    """
    def run(command, *_args, **_kwargs):
        if "ip link show" in command:
            return _completed(
                stdout="2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
                       "    link/ether %s brd ff:ff:ff:ff:ff:ff\n"
                       % upstream_mac)
        if "tcp[13]" in command:
            return _completed(stdout=syn)
        return _completed(stdout=arp)
    return run


def _kernel_files():
    """`builtins.open` standing in for procfs, answering as procfs does.

    **`read_data="0\\n"` and not a bare `mock_open()`.** The bare form
    makes every read answer `""` while every write succeeds, which is a
    device whose `keep_addr_on_down` cannot be *read* and can be
    *written* -- and that is precisely the state
    `apply_rewrite_rules` now records in `_keep_addr_blind` and the
    teardown names as residue it cannot put back. So thirty-three tests
    with no interest in that setting were driving the one input class
    the ledger was taught to notice.

    `0` is what a real `/proc/sys/net/ipv6/conf/<dev>/keep_addr_on_down`
    holds on a device nobody has touched, which is what these tests
    mean by "a kernel".
    """
    return mock_open(read_data="0\n")


def _make_nac(config=None, running=True, **overrides):
    nac = NACBypass(config or _make_config(**overrides))
    # A sequence `start()` has run, which is the only way
    # `apply_rewrite_rules` and `configure_network` are reached in
    # production -- and both now read this flag, because a rung-4
    # refusal that landed while they were running was undone by the
    # sequence carrying on. `running=False` is for the cases that are
    # *about* a sequence nobody started.
    nac._running = running
    return nac


def _completed(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess(
        args=[], returncode=rc, stdout=stdout, stderr=stderr
    )


class TestInit(unittest.TestCase):
    def test_default_nat_port_range(self):
        cfg = _make_config()
        del cfg["nac_bypass"]["nat_port_range"]
        nac = NACBypass(cfg)
        self.assertEqual(nac.nat_port_range, "61000-62000")

    def test_custom_nat_port_range(self):
        nac = _make_nac(nat_port_range="50000-51000")
        self.assertEqual(nac.nat_port_range, "50000-51000")

    def test_initial_phase(self):
        nac = _make_nac()
        self.assertEqual(nac._phase, "idle")

    def test_interfaces_from_config(self):
        nac = _make_nac()
        self.assertEqual(nac.upstream, "eth0")
        self.assertEqual(nac.downstream, "eth1")
        self.assertEqual(nac.bridge, "br0")


class TestPhase1EapolForwarding(unittest.TestCase):
    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_eapol_writes_group_fwd_mask(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.enable_eapol_forwarding()

        handle = open
        handle.assert_called_once_with(
            "/sys/class/net/br0/bridge/group_fwd_mask", "w"
        )
        handle().write.assert_called_once_with("8")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", side_effect=FileNotFoundError)
    def test_eapol_fallback_to_ip_link(self, mock_open_fn, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.enable_eapol_forwarding()

        mock_rq.assert_any_call("ip link set br0 type bridge group_fwd_mask 8")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_eapol_ebtables_accept_rule(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.enable_eapol_forwarding()

        mock_rq.assert_any_call(
            "ebtables -t filter -D FORWARD -d 01:80:c2:00:00:03 -j DROP"
        )
        mock_run.assert_any_call(
            "ebtables -t filter -A FORWARD -d 01:80:c2:00:00:03 -j ACCEPT",
            check=False,
        )

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_eapol_sets_phase(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.enable_eapol_forwarding()
        self.assertEqual(nac._phase, "eapol")


class TestWhatStatusAndTheLogSayAfterATake(unittest.TestCase):
    """Two places an operator reads, and both were wrong about a take."""

    def test_a_sequence_that_found_no_host_says_so_in_its_phase(self):
        # `status` reported `discovery` for the life of the process
        # after `discover_hosts()` returned False -- measured -- so an
        # operator saw a sequence still looking for a host it had given
        # up on minutes earlier. That is this file's own documented
        # common case and often *why* the port went quiet.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        with patch.object(nac_mod, "_run",
                          _discovery_shell(syn="", arp="")):
            self.assertFalse(nac.discover_hosts())

        self.assertEqual(nac.status["phase"], "no-host",
                         "status says the sequence is still discovering")

    def test_the_rewrite_line_does_not_claim_traffic_can_leave_yet(self):
        """It said "NAC bypass active" one phase too early.

        Measured: logged at the end of `apply_rewrite_rules` for a
        sequence that was then torn down, because `configure_network`
        could not give the bridge an address. The rules are in and the
        MAC has moved at that point; what is not yet true is that
        anything can leave.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        nac.victim_ip = "10.20.3.57"
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run",
                             lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "0"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            with self.assertLogs("raccoon.nac", level="INFO") as logs:
                self.assertTrue(nac.apply_rewrite_rules())

        said = " ".join(logs.output)
        self.assertNotIn("NAC bypass active", said,
                         "the log claims the bypass is active while "
                         "`_phase` is %r and nothing has an address"
                         % (nac._phase,))
        self.assertIn("is decided next", said)
        self.assertEqual(nac._phase, "spoofed")

    def test_status_names_the_address_the_snat_rules_use(self):
        """`victim_ip` alone cannot tell which address traffic leaves as.

        `configure_network` may refuse the static pair -- a derivation
        wider than one segment, a gateway at the host's own address --
        and take a DHCP lease instead, removing the three SNAT rules
        with it. `victim_ip` still holds what ARP offered, so an
        operator reading `status` saw an address this implant is not
        using.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        nac.gateway_ip = "192.168.1.1"      # refused: /0
        self.assertIsNone(nac.status["snat_ip"])

        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "0"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices", lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()
            self.assertEqual(nac.status["snat_ip"], "10.20.3.57",
                             "status does not say which address the SNAT "
                             "rules name")
            with patch.object(nac_mod, "_lease_fields",
                              lambda _p: ("10.99.4.8", 24, "10.99.4.1")):
                with self.assertLogs("raccoon.nac", level="ERROR"):
                    nac.configure_network()

        self.assertIsNone(
            nac.status["snat_ip"],
            "status still names an address the SNAT rules no longer use")
        self.assertEqual(nac.status["victim_ip"], "10.20.3.57",
                         "the two fields are the same one, so this test "
                         "says nothing")

    def test_a_notifier_that_raises_is_not_a_failed_sequence(self):
        """The journal's last line said the bypass failed after it worked.

        The notifier import and call sat inside `_run_sequence`'s
        blanket `except`, **after** the identity was taken and `_phase`
        set to `"active"`. Measured: a trimmed venv with no `requests`
        gave "NAC bypass failed: No module named 'requests'" as the last
        line, while `main.py:_watch` wrote
        `trigger.taken(..., started=True)` -- the record and the log
        contradicting each other on the one irreversible move, and the
        log is what an operator reads first.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        nac.gateway_ip = "10.20.3.1"

        def explode():
            raise ModuleNotFoundError("No module named 'requests'")

        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "time", _FastClock()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "0"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices", lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"), \
                patch.object(type(nac), "enable_eapol_forwarding",
                             lambda _s: True), \
                patch.object(type(nac), "discover_hosts", lambda _s: True), \
                patch.dict("sys.modules",
                           {"software.notifications": _Exploding(explode)}):
            nac._running = True
            with self.assertLogs("raccoon.nac") as logs:
                nac._run_sequence()

        said = " ".join(logs.output)
        self.assertNotIn("NAC bypass failed", said,
                         "the journal says the sequence failed about one "
                         "that took the host's identity")
        self.assertIn("the notification could not be sent", said)
        self.assertEqual(nac._phase, "active")


class _FastClock:
    """`time` with no sleeping, for the sequence's two pauses."""

    @staticmethod
    def sleep(_seconds):
        return None

    @staticmethod
    def time():
        return 1.0


class _Exploding:
    """A module whose `get_notifier` raises."""

    def __init__(self, boom):
        self._boom = boom

    def get_notifier(self):
        self._boom()


class TestTheSequenceFitsInsideTheDeadlineThatWatchesIt(unittest.TestCase):
    """The one irreversible rung's wall clock, computed and not asserted.

    Nothing held any of the three numbers that bound it: mutations
    removing the SYN capture's 30 s cap, the ARP capture's 60 s cap and
    changing the ARP frame count all survived the whole suite, because
    the fixture uses `discovery_timeout: 30` where `min(30, 30)` and
    `min(30, 60)` are both 30 -- so neither cap is exercised. The
    shipped `configs/raccoon.yaml` uses 120.

    And the sum was wrong: 10 + 30 + 60 + 90 is **190 s** against a
    `_SEQUENCE_DEADLINE` of 180, so the poller recorded a failure while
    the sequence was still running. Measured on a real bridge: a quiet
    host's `discover_hosts()` took 90.0 s once the SYN capture went to
    ten frames, where `-c 1` had returned in about 1.5 s.
    """

    def test_the_two_capture_caps_are_the_ones_the_deadline_assumes(self):
        import re as _re

        from software import nac_bypass as nac_mod

        source = pathlib.Path(nac_mod.__file__).read_text()
        caps = _re.findall(r"min\(self\.discovery_timeout, (\d+)\)",
                           source)
        self.assertEqual(
            caps, ["30", "60"],
            "the capture caps moved, and `_SEQUENCE_DEADLINE`'s "
            "arithmetic is written against 30 and 60: %r" % (caps,))

    def test_the_deadline_covers_the_worst_case_the_constants_allow(self):
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        # The steps, each bounded by a constant rather than by the
        # operator's `discovery_timeout`: that is what makes the sum
        # finite at all.
        #
        # **Read, not written.** `pause` was the literal `10` here
        # while the code said `time.sleep(10)` -- so changing the sleep
        # to 60 made the real forward path 240 s, equal to the
        # deadline, with this test still asserting 190. The mutation
        # survived. The two capture caps come from the source in the
        # sibling test above; this one comes from the module.
        import re as _re

        pause = nac_mod._NAC_AUTH_PAUSE
        source = pathlib.Path(nac_mod.__file__).read_text()
        self.assertIn("time.sleep(_NAC_AUTH_PAUSE)", source,
                      "the 802.1X pause is no longer the constant this "
                      "sum reads")
        caps = [int(value) for value in _re.findall(
            r"min\(self\.discovery_timeout, (\d+)\)", source)]
        self.assertEqual(len(caps), 2, "%r" % (caps,))
        worst = pause + sum(caps) + nac_mod._NAC_DHCP_TIMEOUT
        self.assertEqual(worst, 190,
                         "the sequence's worst case changed; the comment "
                         "on `_SEQUENCE_DEADLINE` says 190")

        poller = main_mod.way_out_identity_poller
        deadline = poller.__globals__.get("_SEQUENCE_DEADLINE")
        if deadline is None:
            import re as _re
            found = _re.search(r"_SEQUENCE_DEADLINE = (\d+)",
                               pathlib.Path(main_mod.__file__).read_text())
            self.assertIsNotNone(found, "`_SEQUENCE_DEADLINE` is gone")
            deadline = int(found.group(1))
        self.assertGreater(
            deadline, worst,
            "the poller gives up after %ds on a sequence that may "
            "legitimately take %ds, so it records a failure while the "
            "sequence is still running" % (deadline, worst))

        # **And the comment that justifies `_NAC_DHCP_TIMEOUT` states
        # the same number.** It said 180 for a round after the deadline
        # became 240, which is the arithmetic an operator reads to
        # decide whether a wedged `dhclient` is killed in time.
        self.assertIn(
            "rung 4's own %d s watch" % deadline,
            pathlib.Path(nac_mod.__file__).read_text(),
            "the DHCP timeout's comment names a deadline that is no "
            "longer the deadline")


class TestTheWireHasToProveTheGateway(unittest.TestCase):
    """Rung 4 reports a gateway only when the capture proves one.

    **Seven review rounds found a Critical in this one decision**, each
    time the same shape: a discriminator right for the topologies
    measured and wrong for the next one found. Positional ARP parsing;
    a derived `/0`; a SYN-ACK read as the host's own SYN; no test that
    the SYN had left the segment; "public address means it left", false
    on a campus that routes public IPv4; and then "the last address
    this MAC claimed", which a router doing proxy ARP makes the
    *proxied* address -- measured on a real bridge with
    `net.ipv4.conf.r0.proxy_arp=1`, the router was refused as a peer
    and the implant's only default route went to a colleague's
    workstation at 100% packet loss, with the one-shot spent.

    So there is no guess left. Two proofs, either sufficient:

      1. the same MAC carried the host's traffic to **two or more
         distinct destinations** -- a router is the next hop for
         everything off-segment, a peer only for itself;
      2. it **owns** an address that is none of those destinations,
         read from a request's `tell`, which is the one ARP field that
         can only be the sender's own.

    Anything else is unproven: no gateway is reported, the DHCP arm
    asks the server, and if that fails too `configure_network` answers
    False and the sequence tears itself down.
    """

    HOST = "02:00:00:00:00:57"
    ROUTER = "02:00:00:00:00:01"
    PEER = "02:00:00:00:00:99"

    def _syn(self, pairs):
        return "".join(
            "%s > %s, ethertype IPv4 (0x0800), length 74: "
            "129.13.5.57.%d > %s.443: Flags [S], length 0\n"
            % (self.HOST, mac, 50000 + i, ip)
            for i, (mac, ip) in enumerate(pairs))

    def _discover(self, syn, arp=""):
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        with patch.object(nac_mod, "_run",
                          _discovery_shell(syn=syn, arp=arp)):
            with self.assertLogs("raccoon.nac", level="INFO") as logs:
                self.assertTrue(nac.discover_hosts())
        return nac, " ".join(logs.output)

    def test_a_proxy_arping_router_is_still_the_gateway(self):
        """The Critical: its reply names the address it is proxying.

        Measured on a real bridge with four namespaces and real Linux
        proxy ARP: the router sent `Request who-has <host> tell
        129.13.5.1` **and** `Reply 129.13.5.99 is-at <router>`. Keeping
        one address per MAC, and the last one at that, threw the first
        away -- so the address the router claimed equalled the SYN's
        destination and the router was logged as "a peer on this
        segment and not a next hop".
        """
        nac, said = self._discover(
            self._syn([(self.ROUTER, "129.13.5.99")]),
            "%s > %s, ARP, Request who-has 129.13.5.57 tell 129.13.5.1\n"
            "%s > %s, ARP, Reply 129.13.5.99 is-at %s\n"
            % (self.ROUTER, self.HOST, self.ROUTER, self.HOST, self.ROUTER))

        self.assertEqual(nac.gateway_mac, self.ROUTER)
        self.assertEqual(nac.gateway_ip, "129.13.5.1",
                         "the address the router stated in its own request "
                         "was not used, so its proxy reply decided instead")
        self.assertIn("owns 129.13.5.1", said)

    def test_a_peer_the_host_merely_talked_to_is_no_gateway(self):
        # The peer's only ARP names the address the SYN went to, which
        # is its own: nothing on the wire says it forwards.
        for port, what in (("445", "a file share"), ("139", "NetBIOS"),
                           ("3128", "a local proxy")):
            with self.subTest(port=port):
                nac, said = self._discover(
                    "%s > %s, ethertype IPv4 (0x0800), length 74: "
                    "129.13.5.57.53190 > 129.13.5.99.%s: Flags [S], "
                    "length 0\n" % (self.HOST, self.PEER, port),
                    "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has "
                    "129.13.5.57 tell 129.13.5.99\n" % self.PEER)
                self.assertIsNone(
                    nac.gateway_mac,
                    "%s was reported as the gateway" % what)
                self.assertIsNone(nac.gateway_ip)
                self.assertIn("did not prove", said)

    def test_two_destinations_through_one_mac_prove_it_forwards(self):
        nac, said = self._discover(
            self._syn([(self.ROUTER, "1.1.1.1"), (self.ROUTER, "8.8.8.8")]))

        self.assertEqual(nac.gateway_mac, self.ROUTER)
        self.assertIn("two different destinations".replace("two", "2"), said)
        self.assertIsNone(
            nac.gateway_ip,
            "the MAC proved it forwards and stated no address of its own, "
            "so the route has to come from DHCP rather than from a guess")

    def test_the_same_destination_twice_proves_nothing(self):
        # Two SYNs, one destination: a peer the host opened two
        # connections to looks exactly like this.
        nac, said = self._discover(
            self._syn([(self.PEER, "129.13.5.99"),
                       (self.PEER, "129.13.5.99")]))

        self.assertIsNone(nac.gateway_mac,
                          "two connections to one address were counted as "
                          "two destinations")
        self.assertIn("did not prove", said)

    def test_an_owned_address_among_the_destinations_proves_nothing(self):
        # The candidate owns exactly the address the SYN was sent to:
        # that is a peer stating its own address, which is the shape
        # the proof has to exclude.
        nac, said = self._discover(
            self._syn([(self.PEER, "129.13.5.99")]),
            "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has 129.13.5.57 "
            "tell 129.13.5.99\n" % self.PEER)

        self.assertIsNone(nac.gateway_mac)
        self.assertIn("did not prove", said)

    def test_a_candidate_that_states_nothing_is_not_a_gateway(self):
        """Unknown is a refusal, not a gateway.

        The host may have had the router's MAC cached, so that MAC
        never ARPs inside the window. Then nothing on the wire says
        whether it forwards, and the rung asks DHCP instead of
        installing a route it cannot justify.
        """
        nac, said = self._discover(
            self._syn([(self.ROUTER, "1.1.1.1")]),
            "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has 129.13.5.1 "
            "tell 129.13.5.57\n" % self.HOST)

        self.assertIsNone(nac.gateway_mac)
        self.assertIn("stated no address of its own", said)
        self.assertIn("DHCP is asked instead", said)

    def test_nobody_elses_arp_can_supply_a_gateway(self):
        """The guess this replaces, and what it cost.

        It was "whichever sender ARPed last that is not the host".
        Measured, it put `default via <a colleague's workstation>` in
        the one table this implant has, 100% packet loss, with the
        switch having seen the authenticated host's MAC move and the
        restore armed to repeat it at every boot.
        """
        nac, said = self._discover(
            self._syn([(self.PEER, "129.13.5.99")]),
            "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has 129.13.5.57 "
            "tell 129.13.5.99\n"
            "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has 129.13.5.57 "
            "tell 129.13.5.7\n"
            "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has 129.13.5.57 "
            "tell 129.13.5.1\n" % (self.PEER, "02:00:00:00:00:07",
                                    self.ROUTER))

        self.assertIsNone(
            nac.gateway_mac,
            "a machine the host never addressed became the gateway")
        self.assertNotIn("129.13.5.7", said.split("did not prove")[0])

    def test_the_log_never_calls_a_refusal_a_confirmation(self):
        """The clause that fired over a MAC the same run had refused.

        Round 57 added "confirmed by the address that MAC claims for
        itself" so an operator could tell an observation from a guess
        before the irreversible move. It tested `gw_mac == next_hop`
        while the fallback return was unfiltered, so when the guess
        happened to equal the refused candidate both lines appeared in
        one run: refused as a peer, then reported as confirmed.
        """
        nac, said = self._discover(
            self._syn([(self.PEER, "129.13.5.88")]),
            "%s > ff:ff:ff:ff:ff:ff, ARP, Request who-has 129.13.5.57 "
            "tell 129.13.5.88\n" % self.PEER)

        self.assertIsNone(nac.gateway_mac)
        self.assertNotIn("confirmed", said)
        self.assertNotIn("which is a guess", said)


class TestWhoseAddressTheHostsIs(unittest.TestCase):
    """`victim_ip` is held to the same standard as the gateway.

    It used to be whichever address the host's last ARP frame carried,
    reply or request alike. A workstation running a VM bridge or a
    container runtime proxy-ARPs too, and one of its replies then names
    an address belonging to something behind it -- taken as
    `victim_ip`, this implant claims a third machine's address under
    the host's MAC and the SNAT rules rewrite every packet to it.
    """

    def _arp(self, text, victim="02:00:00:00:00:57"):
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = victim
        nac.implant_mac = "00:11:22:33:44:55"
        with patch.object(nac_mod, "_run",
                          lambda *a, **k: _completed(stdout=text)):
            return nac._discover_via_arp()

    def test_a_request_states_the_hosts_own_address(self):
        _gw_mac, _gw_ip, victim_ip = self._arp(
            "02:00:00:00:00:57 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.1 tell 10.0.0.42\n")
        self.assertEqual(victim_ip, "10.0.0.42")

    def test_a_single_reply_counts_as_the_hosts_own_address(self):
        # A machine answering for exactly one address in a whole window
        # is answering for itself, and a host that only ever replies is
        # an ordinary shape on a quiet segment.
        _gw_mac, _gw_ip, victim_ip = self._arp(
            "02:00:00:00:00:57 > aa:bb:cc:dd:ee:ff, ARP, "
            "Reply 10.0.0.42 is-at 02:00:00:00:00:57\n")
        self.assertEqual(victim_ip, "10.0.0.42")

    def test_a_request_outranks_a_reply(self):
        _gw_mac, _gw_ip, victim_ip = self._arp(
            "02:00:00:00:00:57 > aa:bb:cc:dd:ee:ff, ARP, "
            "Reply 10.0.0.200 is-at 02:00:00:00:00:57\n"
            "02:00:00:00:00:57 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.1 tell 10.0.0.42\n")
        self.assertEqual(
            victim_ip, "10.0.0.42",
            "an address the host merely answered for outranked the one it "
            "stated as its own")

    def test_a_host_that_answers_for_several_addresses_states_none(self):
        _gw_mac, _gw_ip, victim_ip = self._arp(
            "02:00:00:00:00:57 > aa:bb:cc:dd:ee:ff, ARP, "
            "Reply 10.0.0.42 is-at 02:00:00:00:00:57\n"
            "02:00:00:00:00:57 > aa:bb:cc:dd:ee:ff, ARP, "
            "Reply 10.0.0.77 is-at 02:00:00:00:00:57\n")
        self.assertIsNone(
            victim_ip,
            "the host is proxy-ARPing for something behind it, and one of "
            "those addresses was taken as its own")


class TestIsGroupMac(unittest.TestCase):
    """`_is_group_mac` answers for its own sake, like its sibling above.

    Its one caller reads MACs out of a regex that guarantees hex, so the
    `ValueError` arm is unreachable from there and survived its own
    mutation. The function is module-level and documented, so the
    contract is tested here rather than left to the caller's input
    class.
    """

    def test_the_two_multicast_families_and_broadcast_are_group(self):
        from software.nac_bypass import _is_group_mac
        # IPv6 multicast, IPv4 multicast, the bridge group address, and
        # broadcast -- the four a tap really sees.
        for mac in ("33:33:00:00:00:16", "01:00:5e:00:00:fb",
                    "01:80:c2:00:00:00", "ff:ff:ff:ff:ff:ff"):
            self.assertTrue(_is_group_mac(mac), mac)

    def test_an_ordinary_unicast_address_is_not(self):
        from software.nac_bypass import _is_group_mac
        for mac in ("02:00:00:00:00:01", "aa:bb:cc:dd:ee:ff",
                    "00:11:22:33:44:55", "de:ad:be:ef:00:01"):
            self.assertFalse(_is_group_mac(mac), mac)

    def test_the_bit_is_the_low_bit_of_the_first_octet(self):
        from software.nac_bypass import _is_group_mac
        # Not the last octet, and not bit 1 -- which is the *local*
        # administration bit and set on every `02:...` address a
        # container or a VM makes.
        self.assertFalse(_is_group_mac("02:00:00:00:00:01"))
        self.assertTrue(_is_group_mac("01:00:00:00:00:00"))
        self.assertFalse(_is_group_mac("00:00:00:00:00:01"))

    def test_anything_that_is_not_hex_is_not_a_group_address(self):
        from software.nac_bypass import _is_group_mac
        # False and not True: this answers "is it certainly a group
        # address", and a string nobody can read is not certainly
        # anything. Refusing it as a next hop is the caller's job
        # through its own guards.
        for value in ("", "zz:11:22:33:44:55", "not-a-mac", ":",
                      "None"):
            self.assertFalse(_is_group_mac(value), repr(value))


class TestCoveringPrefix(unittest.TestCase):
    """`_covering_prefix` answers for its own sake, not only through its caller.

    Every answer of 24 or wider is indistinguishable at the call site,
    because `configure_network` clamps to /24 -- so a mutation that
    answered 32 for a gateway at the host's own address survived the
    suite. The function is documented to answer None there, and that is
    the answer tested here.
    """

    def test_a_gateway_outside_the_slash_24_needs_a_wider_prefix(self):
        from software.nac_bypass import _covering_prefix
        # Measured on a real kernel: /24 is refused for this pair, /22
        # is accepted.
        self.assertEqual(_covering_prefix("10.20.3.57", "10.20.0.1"), 22)

    def test_neighbours_share_a_long_prefix(self):
        from software.nac_bypass import _covering_prefix
        self.assertEqual(_covering_prefix("10.0.0.42", "10.0.0.1"), 26)
        self.assertEqual(_covering_prefix("192.168.1.5", "192.168.1.1"), 29)

    def test_a_distant_gateway_needs_a_short_prefix(self):
        from software.nac_bypass import _covering_prefix
        self.assertEqual(_covering_prefix("10.1.0.5", "10.9.0.1"), 12)

    def test_a_gateway_at_the_hosts_own_address_is_not_a_segment(self):
        from software.nac_bypass import _covering_prefix
        # Not 32: there is no segment here to reason about, and the
        # caller must fall back rather than claim a /32 that routes
        # nothing.
        self.assertIsNone(_covering_prefix("10.0.0.1", "10.0.0.1"))

    def test_anything_that_is_not_a_dotted_quad_is_refused(self):
        from software.nac_bypass import _covering_prefix
        for first, second in (("", "10.0.0.1"), ("10.0.0.1", ""),
                              ("not-an-ip", "10.0.0.1"),
                              ("10.0.0.1", "10.0.0"),
                              ("10.0.0.1", "300.0.0.1")):
            self.assertIsNone(_covering_prefix(first, second),
                              "%r / %r" % (first, second))


class TestPhase2Discovery(unittest.TestCase):
    @patch("software.nac_bypass._run")
    def test_discovery_captures_only_the_hosts_own_syn(self, mock_run):
        """Two halves, and this test used to require the first to be wrong.

        **`tcp[13] & 18 == 2` and not `tcp[13] & 2 != 0`.** The second
        matches a SYN-**ACK** as well, and with `-c 1` taking whichever
        frame arrives first that is every *response* to every
        connection the host makes -- on which the two MACs are the
        other way round, so the bridge took the **default gateway's**
        identity. Measured against a crafted pcap with real libpcap:
        the old filter matched 2 of 2 frames, this one 1 of 2, and the
        one it keeps is the SYN. This test asserted the old form.

        **And `-Q in`**, which is the only thing that can say the frame
        came *from* the host: `_discover_from_a_syn` runs before
        `victim_mac` is known, so the frame cannot be checked against
        it. Measured on a real bridge with the two sides in network
        namespaces: 1 frame for the host's own SYN, 0 for one addressed
        to it. The filter primitive `inbound` is not the same thing and
        did not match the host's own frame at all, also measured, so
        this is the flag and not the keyword.
        """
        mock_run.return_value = _completed(
            stderr="11:22:33:44:55:66 > aa:bb:cc:dd:ee:ff, IPv4"
        )
        nac = _make_nac()
        nac.implant_mac = "aa:bb:cc:dd:ee:ff"
        nac._discover_downstream_mac()

        cmd = mock_run.call_args[0][0]
        self.assertIn("tcp[13] & 18 == 2", cmd,
                      "the filter matches a SYN-ACK, whose two MACs are "
                      "the host's and its gateway's the other way round")
        self.assertNotIn("tcp[13] & 2 != 0", cmd)
        self.assertIn("-Q in", cmd,
                      "the capture takes both directions, and a SYN "
                      "towards the host reads as the host's own")
        self.assertIn("-i %s" % nac.downstream, cmd)

    @patch("software.nac_bypass._run")
    def test_discovery_skips_broadcast_mac(self, mock_run):
        mock_run.return_value = _completed(
            stderr="ff:ff:ff:ff:ff:ff > aa:bb:cc:dd:ee:ff"
        )
        nac = _make_nac()
        nac.implant_mac = "aa:bb:cc:dd:ee:ff"
        result = nac._discover_downstream_mac()
        self.assertIsNone(result)

    @patch("software.nac_bypass._run")
    def test_discovery_skips_own_mac(self, mock_run):
        """This implant's own frame yields no host, and its fixture lied.

        The expectation was `11:22:33:44:55:66` -- the **destination**
        of a frame this implant sent, which is whatever it was talking
        to and not a host behind the tap. And that address has the
        **group bit set**: `_is_group_mac("11:22:33:44:55:66")` is
        True, measured, so the test required a victim MAC no NIC can
        have and `ip link set dev br0 address` refuses with "Cannot
        assign requested address".

        With `-Q in` this implant's own frames are outbound on the
        downstream port and never captured at all, so the case is gone
        at the source; the reader still refuses the address if one
        reaches it another way.
        """
        mock_run.return_value = _completed(
            stderr="aa:bb:cc:dd:ee:ff > 11:22:33:44:55:66"
        )
        nac = _make_nac()
        nac.implant_mac = "aa:bb:cc:dd:ee:ff"
        self.assertIsNone(nac._discover_downstream_mac(),
                          "a frame this implant sent named a host, taken "
                          "from whatever it was talking to")

    @patch("software.nac_bypass._run")
    def test_a_line_whose_only_mac_is_a_group_address_names_no_host(
            self, mock_run):
        # The fallback had no group check -- it was on the next hop
        # alone. Measured before: a line whose only MAC was
        # `33:33:00:00:00:16` came back as `victim_mac`, and the
        # sequence spends `_go_silent`, the `bridge-nf` change, every
        # device's `keep_addr_on_down` and a bridge bounce -- cutting
        # the authenticated host's forwarding -- before the kernel
        # refuses the address.
        for mac in ("33:33:00:00:00:16", "01:00:5e:00:00:fb",
                    "01:80:c2:00:00:03"):
            with self.subTest(mac=mac):
                mock_run.return_value = _completed(
                    stderr="listening on eth1\n%s something\n" % mac)
                nac = _make_nac()
                nac.implant_mac = "aa:bb:cc:dd:ee:ff"
                self.assertIsNone(nac._discover_downstream_mac(),
                                  "a group address named the host")

    @patch("software.nac_bypass._run")
    def test_a_group_source_names_no_host(self, mock_run):
        # And in a two-MAC line, where the pair-wise read runs: the
        # guard was on the destination only.
        mock_run.return_value = _completed(
            stderr="33:33:00:00:00:16 > 02:aa:bb:cc:dd:01, IPv4")
        nac = _make_nac()
        nac.implant_mac = "aa:bb:cc:dd:ee:ff"
        victim, next_hop, _dest = nac._discover_from_a_syn()
        self.assertIsNone(victim, "a group sender named the host")
        self.assertIsNone(next_hop)

    @patch("software.nac_bypass._run")
    def test_discovery_returns_victim_mac(self, mock_run):
        mock_run.return_value = _completed(
            stderr="de:ad:be:ef:ca:fe > aa:bb:cc:dd:ee:ff, IPv4"
        )
        nac = _make_nac()
        nac.implant_mac = "aa:bb:cc:dd:ee:ff"
        result = nac._discover_downstream_mac()
        self.assertEqual(result, "de:ad:be:ef:ca:fe")

    @patch("software.nac_bypass._run")
    def test_arp_discovery_parses_victim_ip_from_request(self, mock_run):
        # Victim sends ARP request — victim MAC as src, broadcast as dst
        arp_output = (
            "11:22:33:44:55:66 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.1 tell 10.0.0.42\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        _, _, victim_ip = nac._discover_via_arp()
        self.assertEqual(victim_ip, "10.0.0.42")

    @patch("software.nac_bypass._run")
    def test_arp_discovery_parses_gateway_from_different_src(self, mock_run):
        # Gateway sends ARP request from its own MAC (not to victim MAC).
        #
        # **`10.0.0.1` and not `10.0.0.42`.** This asserted the target
        # of the gateway's own request -- which is the *victim's*
        # address -- as the gateway's, because the reader took
        # `ips_in_line[0]` whatever the line meant. `who-has <target>
        # tell <sender>` ends with the sender, so the gateway's address
        # is the last one. The old expectation pinned the defect, and
        # the fix fails the suite until it changes with it.
        arp_output = (
            "aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.42 tell 10.0.0.1\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        # **The candidate comes from the SYN capture now**, because a
        # gateway is reported only when the wire proved one: this MAC
        # carried the host's traffic to `1.1.1.1` and its own request
        # states `10.0.0.1`, which is none of those destinations.
        gw_mac, gw_ip, _ = nac._discover_via_arp(
            "aa:bb:cc:dd:ee:ff", ["1.1.1.1"])
        self.assertEqual(gw_mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(gw_ip, "10.0.0.1")

    @patch("software.nac_bypass._run")
    def test_arp_discovery_combined(self, mock_run):
        # Two separate ARP exchanges — victim request + gateway request
        arp_output = (
            "11:22:33:44:55:66 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.1 tell 10.0.0.42\n"
            "aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.42 tell 10.0.0.1\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        gw_mac, _gw_ip, victim_ip = nac._discover_via_arp(
            "aa:bb:cc:dd:ee:ff", ["1.1.1.1"])
        self.assertEqual(victim_ip, "10.0.0.42")
        self.assertEqual(gw_mac, "aa:bb:cc:dd:ee:ff")

        # And without the SYN's candidate, the same text names no
        # gateway at all: an ARP sender the host never addressed is not
        # evidence of anything.
        self.assertEqual(nac._discover_via_arp()[:2], (None, None))

    @patch("software.nac_bypass._run")
    def test_a_reply_to_the_victim_does_not_rewrite_its_address(self, mock_run):
        """A gateway's reply names the gateway, whoever it is addressed to.

        **This test used to require the bug.** Its docstring called it a
        "known limitation", its comment opened with `# Bug:`, and its
        assertion was `victim_ip == "10.0.0.1"` -- the *gateway's*
        address -- because the victim's MAC appears as the reply's
        **destination** and the reader took `ips_in_line[-1]` whatever
        the line meant. So the fix could not land without this test
        changing with it, which is the shape this suite has been bitten
        by before.

        Rung 4 is the one-shot irreversible move: with the gateway's
        address as `victim_ip` the sequence claims the **router's** IPv4
        address under the host's MAC on an 802.1X port, which is a
        duplicate-address conflict with the default gateway and the
        loudest event this device can produce.
        """
        arp_output = (
            "11:22:33:44:55:66 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.1 tell 10.0.0.42\n"
            "aa:bb:cc:dd:ee:ff > 11:22:33:44:55:66, ARP, "
            "Reply 10.0.0.1 is-at aa:bb:cc:dd:ee:ff\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        _gw_mac, _gw_ip, victim_ip = nac._discover_via_arp(
            "aa:bb:cc:dd:ee:ff", ["10.0.0.1"])
        self.assertEqual(victim_ip, "10.0.0.42",
                         "a reply addressed to the host rewrote the host's "
                         "own address")

        # And the gateway here is **not** reported: its only ARP frame
        # is a reply for the address the SYN was sent to, which is what
        # a peer answering for itself looks like. Proving it forwards
        # needs a second destination or an address of its own -- see
        # `TestTheWireHasToProveTheGateway`.
        self.assertIsNone(nac._discover_via_arp(
            "aa:bb:cc:dd:ee:ff", ["10.0.0.1"])[0])

    @patch("software.nac_bypass._run")
    def test_a_duplicate_address_probe_claims_nothing(self, mock_run):
        """RFC 5227: a probe sends `tell 0.0.0.0`, which is not a claim.

        `_is_ipv4("0.0.0.0")` is True, so this was accepted as the
        host's address -- and the kernel takes both
        `ip addr replace 0.0.0.0/24 dev br0` and
        `SNAT --to-source 0.0.0.0:61000-62000`, measured. Every Windows
        and Linux host sends these on link-up.
        """
        arp_output = (
            "11:22:33:44:55:66 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.42 tell 0.0.0.0\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        _gw_mac, _gw_ip, victim_ip = nac._discover_via_arp()
        self.assertIsNone(victim_ip,
                          "a duplicate-address probe was read as an address")

    @patch("software.nac_bypass._run")
    def test_the_real_tcpdump_text_from_a_bridge_is_read_correctly(
            self, mock_run):
        """All four shapes a real segment produces, in one reading.

        Measured against `tcpdump -e -nn arp` on a real bridge: a
        broadcast request from the host, a reply from the gateway
        addressed to the host, a duplicate-address probe, and a request
        from the gateway. Before the fix this answered
        `victim_ip='0.0.0.0' gateway_ip='10.20.3.57'` -- the host's own
        address as the gateway's, and a probe as the host's.
        """
        arp_output = (
            "de:ad:be:ef:00:01 > ff:ff:ff:ff:ff:ff, ethertype ARP "
            "(0x0806), length 42: Request who-has 10.20.0.1 tell "
            "10.20.3.57, length 28\n"
            "aa:bb:cc:dd:ee:ff > de:ad:be:ef:00:01, ethertype ARP "
            "(0x0806), length 42: Reply 10.20.0.1 is-at "
            "aa:bb:cc:dd:ee:ff, length 28\n"
            "de:ad:be:ef:00:01 > ff:ff:ff:ff:ff:ff, ethertype ARP "
            "(0x0806), length 42: Request who-has 10.20.3.57 tell "
            "0.0.0.0, length 28\n"
            "aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ethertype ARP "
            "(0x0806), length 42: Request who-has 10.20.3.57 tell "
            "10.20.0.1, length 28\n"
        )
        mock_run.return_value = _completed(stdout=arp_output)
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"

        gw_mac, gw_ip, victim_ip = nac._discover_via_arp(
            "aa:bb:cc:dd:ee:ff", ["1.1.1.1"])
        self.assertEqual(victim_ip, "10.20.3.57")
        self.assertEqual(gw_ip, "10.20.0.1",
                         "the gateway's own request states its address; its "
                         "reply states what it answers for")
        self.assertEqual(gw_mac, "aa:bb:cc:dd:ee:ff")

    @patch("software.nac_bypass._run")
    def test_a_gateway_outside_the_hosts_slash_24_still_gets_a_route(
            self, mock_run):
        """The static arm hardcoded `/24`, and a corporate segment is not.

        Measured on a real kernel: with `10.20.3.57/24` on the bridge,
        `ip route replace default via 10.20.0.1 dev br0` answers
        "Error: Nexthop has invalid gateway." and leaves **no default
        route**; with `/22` the same command is accepted.

        **What this test checks is the prefix, and only that.** Its
        first docstring went on to describe the whole consequence --
        `_phase` becoming `active`, `trigger.taken(..., started=True)`,
        the device with no way out -- while asserting the address and
        `_route_taken` under a `_run_quiet` that accepts every command,
        a fixture the refused-route case cannot be reached from. A
        review read the two together and measured that the consequence
        was still live. The classes below hold it:
        `test_a_route_the_kernel_refuses_is_not_recorded_as_installed`
        for the record, and
        `TestTheSequenceReadsWhetherTheBridgeGotAnAddress` for the
        phase and the trigger.

        The DHCP arm reads the real mask out of the lease and carries a
        long comment about exactly this; its sibling assumed.
        """
        from software import nac_bypass as nac_mod

        ran = []
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        nac.gateway_ip = "10.20.0.1"
        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None: ran.append(c) or True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()):
            nac.configure_network()

        self.assertIn("ip addr replace 10.20.3.57/22 dev br0", ran,
                      "the address was claimed with a prefix that cannot "
                      "reach the gateway: %r" % (ran,))
        self.assertEqual(nac._route_taken, "10.20.0.1")

    @patch("software.nac_bypass._run")
    def test_a_gateway_off_the_segment_is_not_a_netmask_to_invent(
            self, mock_run):
        """A derivation wider than any segment means the gateway is wrong.

        `_covering_prefix` was clamped at the top and not at the bottom.
        For a host at `10.20.3.57` and an address ARP offered as the
        gateway at `192.168.1.1` -- both ordinary RFC 1918, different
        blocks -- it answers **0**, and the arm addressed the bridge
        `10.20.3.57/0`. Measured on a real kernel: that is **accepted**,
        creates no connected route at all, and the rung's next command
        answers "Error: Nexthop has invalid gateway." A /6 does not even
        refuse; it claims `8.0.0.0/6` on-link, 67 million addresses
        including the whole of 10/8, on an 802.1X port under an
        authenticated host's MAC.

        So the pair is dropped and the DHCP arm runs, which has a real
        mask and a real router to read rather than either derived.
        """
        from software import nac_bypass as nac_mod

        # `/15` is the **narrowest** the floor refuses, so the boundary
        # is pinned and not only the far end: a floor at /8 would accept
        # the four narrowest rows here and reach the kernel with a
        # derived netmask claiming between 131 thousand and a million
        # addresses on-link.
        for gateway, covering in (("192.168.1.1", 0), ("172.16.0.1", 0),
                                  ("1.2.3.4", 4), ("8.8.8.8", 6),
                                  ("11.0.0.1", 7), ("10.63.0.1", 10),
                                  ("10.31.0.1", 12), ("10.21.0.1", 15)):
            with self.subTest(gateway=gateway):
                ran = []
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                nac.victim_ip = "10.20.3.57"
                nac.gateway_ip = gateway
                self.assertEqual(
                    nac_mod._covering_prefix(nac.victim_ip, gateway),
                    covering, "this pair no longer derives /%d" % covering)
                with patch.object(nac_mod, "_run_quiet",
                                  lambda c, timeout=None:
                                  ran.append(c) or True), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()), \
                        patch.object(nac_mod, "_lease_fields",
                                     lambda _p: ("10.20.3.57", 22,
                                                 "10.20.0.1")):
                    with self.assertLogs("raccoon.nac", level="ERROR"):
                        self.assertTrue(nac.configure_network())

                self.assertEqual(
                    [command for command in ran
                     if "addr replace" in command],
                    ["ip addr replace 10.20.3.57/22 dev br0"],
                    "a derived /%d reached the kernel: %r"
                    % (covering, ran))
                self.assertTrue(
                    [command for command in ran if "dhclient" in command],
                    "the static pair was dropped and DHCP was not asked: "
                    "%r" % (ran,))

    @patch("software.nac_bypass._run")
    def test_the_gateway_is_the_next_hop_the_host_itself_used(self, mock_run):
        """Not whichever machine ARPed last, which is a colleague's desktop.

        `tcpdump -e` prints `src > dst`, and for a SYN the host sends
        off its own segment the destination is the MAC its default route
        resolves to. Measured on a real interface: `6a:f2:3d:eb:6d:99 >
        46:c3:8d:90:99:66 ... 172.17.0.3.53190 > 1.1.1.1.443: Flags
        [S]`, with `ip neigh` answering `172.17.0.1 ... lladdr
        46:c3:8d:90:99:66` and `default via 172.17.0.1`. That second
        MAC was captured and thrown away.

        Four real-shaped ARP lines from a switched access VLAN, where
        every workstation's requests are broadcast and reach the tap:
        the arm answered `10.20.2.199`, a desktop. In the ordinary
        same-subnet case `ip route replace default via <desktop>`
        **succeeds**, so `_route_taken` is set, the phase is `active`,
        the trigger records a take, and every packet sent under the
        authenticated host's identity goes to a desktop's MAC and dies
        -- the one-shot spent on a default route pointing at a printer.
        """
        syn = ("04:00:51.076586 02:aa:bb:cc:dd:01 > 02:00:00:00:00:01, "
               "ethertype IPv4 (0x0800), length 74: 10.20.3.57.53190 > "
               "1.1.1.1.443: Flags [S], seq 478056846, length 0\n")
        arp = (
            "02:00:00:00:00:01 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.20.3.57 tell 10.20.0.1\n"
            "02:aa:bb:cc:dd:01 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.20.0.1 tell 10.20.3.57\n"
            "02:00:00:00:00:77 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.20.1.5 tell 10.20.1.44\n"
            "02:00:00:00:00:88 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.20.0.9 tell 10.20.2.199\n")

        mock_run.side_effect = _discovery_shell(syn=syn, arp=arp)
        nac = _make_nac()
        self.assertTrue(nac.discover_hosts())

        self.assertEqual(nac.implant_mac, "00:11:22:33:44:55",
                         "the upstream MAC was not read, so the implant's "
                         "own address would stand in for the next hop")
        self.assertEqual(nac.victim_ip, "10.20.3.57")
        self.assertEqual(nac.gateway_mac, "02:00:00:00:00:01",
                         "the gateway is not the MAC the host addressed "
                         "its own SYN to")
        self.assertEqual(nac.gateway_ip, "10.20.0.1",
                         "the gateway's address came from a sender that is "
                         "not the next hop")

    @patch("software.nac_bypass._run")
    def test_a_frame_towards_the_host_is_kept_out_by_the_capture(
            self, mock_run):
        """The reader cannot tell direction, so the capture must.

        **This test used to require the swap.** Its name promised "no
        next hop", its comment said the destination "must not become
        the gateway", and its assertion was `next_hop ==
        <the host's MAC>` under an excuse: "which of them is the host
        is the capture's business, not this reader's". The capture was
        not doing it either -- the filter took both directions -- so
        the sentence described a division of labour that existed on
        neither side, and for every inbound frame the bridge took the
        **gateway's** MAC and IPv4 address. It even pre-set
        `victim_mac` to the router's address, so the fact needed to
        refuse was in the object and unread.

        It is the capture's business now, and the capture does it:
        `-Q in` on the downstream port, measured on a real bridge with
        both sides in network namespaces -- 1 frame for the host's own
        SYN, 0 for one addressed to it. So the test is about the
        command, which is where the answer lives.
        """
        mock_run.return_value = _completed(stdout="")
        nac = _make_nac()
        nac._discover_from_a_syn()

        command = mock_run.call_args[0][0]
        self.assertIn("-Q in", command,
                      "nothing excludes a frame going towards the host, "
                      "and the reader cannot: it runs before victim_mac "
                      "is known")
        self.assertIn("tcp[13] & 18 == 2", command,
                      "a SYN-ACK is a response, and its two MACs are the "
                      "host's and its gateway's the other way round")

    @patch("software.nac_bypass._run")
    def test_a_group_address_is_not_a_next_hop(self, mock_run):
        """A next hop is never multicast, and the guard refused only three.

        Measured through the real reader before the guard:
        `02:aa:bb:cc:dd:01 > 33:33:00:00:00:16` and
        `> 01:00:5e:00:00:fb` both came back as the host's next hop.

        **Reachable without forging anything.** libpcap computes
        `tcp[13]` from a fixed offset, so on a trunk port an 802.1Q tag
        shifts every header four bytes and the filter can match frames
        that are not TCP at all -- a multicast listener report, a
        neighbour solicitation -- whose destination is exactly this.
        Observed in a container on a tagged interface.

        Then the ARP arm accepts no other source as the gateway, no ARP
        frame has a multicast sender, so the static pair is silently
        dropped and `configure_network` falls to DHCP: a **second**
        address under the host's MAC on an 802.1X port, rather than
        sharing the one it already has.
        """
        for destination in ("33:33:00:00:00:16", "01:00:5e:00:00:fb",
                            "01:80:c2:00:00:00"):
            with self.subTest(destination=destination):
                syn = ("02:aa:bb:cc:dd:01 > %s, ethertype IPv4 (0x0800), "
                       "length 74: 10.20.3.57.53190 > 1.1.1.1.443: "
                       "Flags [S], length 0\n" % destination)
                nac = _make_nac()
                nac.implant_mac = "00:11:22:33:44:55"
                mock_run.return_value = _completed(stdout=syn)

                victim, next_hop, _dest = nac._discover_from_a_syn()
                self.assertEqual(victim, "02:aa:bb:cc:dd:01")
                self.assertIsNone(next_hop,
                                  "a group address became the host's next "
                                  "hop")

    @patch("software.nac_bypass._run")
    def test_the_reader_names_a_candidate_and_decides_nothing(self, mock_run):
        """Which MAC the host addressed, and the destination it was for.

        **The direction test used to be here and was unsound.** It
        called every public address off-segment, so on a LAN routing
        public IPv4 a SYN to a peer on the host's own subnet named that
        peer as the gateway -- measured end to end, `default via <a
        colleague's workstation>`. Telling a router from a peer needs
        the candidate's *own* claimed address, which is in the ARP
        capture and not in this one, so the decision belongs there:
        `TestARouterIsToldFromAPeer` holds it.

        What this reader owes its caller is the pair, and the
        destination the candidate was addressed for.
        """
        syn = ("02:00:00:00:00:57 > 02:00:00:00:00:58, ethertype IPv4 "
               "(0x0800), length 74: 10.20.3.57.53190 > 10.20.3.58.445: "
               "Flags [S], length 0\n")
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        mock_run.return_value = _completed(stdout=syn)

        victim, next_hop, dests = nac._discover_from_a_syn()
        self.assertEqual(victim, "02:00:00:00:00:57")
        self.assertEqual(next_hop, "02:00:00:00:00:58")
        self.assertEqual(dests, ["10.20.3.58"],
                         "the destinations the candidate was addressed for "
                         "are not passed on, so nothing downstream can tell "
                         "a router from a peer")

    @patch("software.nac_bypass._run")
    def test_ten_frames_are_captured_and_the_first_candidate_wins(
            self, mock_run):
        """One frame is not enough, and a later frame must not overwrite.

        A reader that gave up after the first SYN would fall back to the
        ARP guess whenever the host happened to open a local connection
        first, which on a workstation is most of the time. And the
        *first* candidate is the one the host's own default route
        produced for its first off-segment destination; a later frame
        overwriting it was a behaviour no fixture could tell apart,
        because every one of them carried a single candidate.
        """
        syn = (
            "02:00:00:00:00:57 > 02:00:00:00:00:01, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.53190 > 1.1.1.1.443: "
            "Flags [S], length 0\n"
            "02:00:00:00:00:57 > 02:00:00:00:00:58, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.53191 > 8.8.8.8.443: "
            "Flags [S], length 0\n")
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        mock_run.return_value = _completed(stdout=syn)

        victim, next_hop, dests = nac._discover_from_a_syn()
        self.assertEqual(victim, "02:00:00:00:00:57")
        self.assertEqual(next_hop, "02:00:00:00:00:01",
                         "a later frame overwrote the first candidate")
        # **Every destination, not just the first.** One of the two
        # proofs is that the same MAC carried the host's traffic to two
        # or more distinct addresses, and a reader that kept only the
        # first could never show it.
        self.assertEqual(dests, ["1.1.1.1"])

        command = mock_run.call_args[0][0]
        self.assertIn("-c 10", command,
                      "one frame is not enough to find a SYN the host sent "
                      "off its own segment")

    @patch("software.nac_bypass._run")
    def test_only_the_hosts_own_frames_may_name_a_next_hop(self, mock_run):
        # Ten frames means other senders are in the capture too -- the
        # `-Q in` filter admits anything arriving on the downstream
        # port, including a second device behind the host's switch. Only
        # the MAC the first frame named may name a next hop.
        # The host's own first frame carries no addresses the reader can
        # use -- a truncated line -- so the only candidate on offer is
        # the *other* device's, and it must still be refused.
        syn = (
            "02:00:00:00:00:57 > 02:00:00:00:00:58, ethertype IPv4 "
            "(0x0800), length 74: truncated\n"
            "02:00:00:00:00:99 > 02:00:00:00:00:aa, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.99.53191 > 1.1.1.1.443: "
            "Flags [S], length 0\n")
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        mock_run.return_value = _completed(stdout=syn)

        victim, next_hop, _dest = nac._discover_from_a_syn()
        self.assertEqual(victim, "02:00:00:00:00:57")
        self.assertIsNone(next_hop,
                          "another device's gateway was read as the "
                          "host's")

    @patch("software.nac_bypass._run")
    def test_a_tagged_syn_is_read_the_same_way(self, mock_run):
        """A trunk port's tagged SYN reaches this reader, and was claimed not to.

        **And the IPv6 case this test used to assert is unreachable.**
        Its comment said "Both shapes occur on the port this rung taps,
        and neither had a test" -- measured on a veth with twelve
        frames against the shipped filter, six matched and all six were
        IPv4 SYNs, three of them tagged. The compiled program tests
        `0x800` and has no check for `0x86dd`, so an IPv6 SYN is never
        delivered and a test that fed one by hand asserted about an
        input the capture cannot produce.

        The tagged line is read correctly because `tcpdump -e` puts the
        two MACs first whatever follows them, and the addresses still
        appear as `<src>.<port> > <dst>.<port>` after the inner
        ethertype -- which the off-segment test needs.
        """
        syn = ("07:41:45.461690 02:aa:bb:cc:dd:01 > 02:00:00:00:00:01, "
               "ethertype 802.1Q (0x8100), length 94: vlan 10, p 0, "
               "ethertype IPv4 (0x0800), 10.20.3.57.53190 > "
               "1.1.1.1.443: Flags [S], length 0\n")
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        mock_run.return_value = _completed(stdout=syn)

        victim, next_hop, _dest = nac._discover_from_a_syn()
        self.assertEqual(victim, "02:aa:bb:cc:dd:01")
        self.assertEqual(next_hop, "02:00:00:00:00:01",
                         "a tagged SYN's addresses were not found, so the "
                         "off-segment test could not pass on a trunk port")

    @patch("software.nac_bypass._run")
    def test_this_implants_own_mac_is_not_a_next_hop(self, mock_run):
        # The bridge carries this implant's traffic too, and a frame
        # addressed to it is not the host demonstrating its default
        # route. Taking it would point the rung's default route at the
        # implant itself.
        for destination, why in (
                ("00:11:22:33:44:55", "the implant's own MAC"),
                ("ff:ff:ff:ff:ff:ff", "the broadcast address"),
                ("02:aa:bb:cc:dd:01", "the sender itself")):
            with self.subTest(destination=destination):
                syn = ("02:aa:bb:cc:dd:01 > %s, ethertype IPv4 (0x0800), "
                       "length 74: 10.20.3.57.53190 > 1.1.1.1.443: "
                       "Flags [S], length 0\n" % destination)
                nac = _make_nac()
                nac.implant_mac = "00:11:22:33:44:55"
                mock_run.return_value = _completed(stdout=syn)

                victim, next_hop, _dest = nac._discover_from_a_syn()
                self.assertEqual(victim, "02:aa:bb:cc:dd:01")
                self.assertIsNone(next_hop,
                                  "%s was read as the host's next hop" % why)

    @patch("software.nac_bypass._run")
    def test_with_no_candidate_at_all_no_gateway_is_reported(self, mock_run):
        """The fallback is gone, and discovery still succeeds without it.

        It was "whichever sender ARPed last that was not the host", and
        the log called it a guess -- which an operator could read, but
        not before the route went in. Measured, it put `default via <a
        colleague's workstation>` in the one routing table this implant
        has: 100% packet loss, the one-shot spent, the switch having
        seen the authenticated host's MAC move.

        `discover_hosts` still answers True on the host's MAC alone,
        because the L2 part of the rung works without a gateway and the
        DHCP arm supplies the route.
        """
        # A SYN the host sent **to this implant**, which is a real
        # shape on a device that listens for anything: the source is
        # the host and the destination is refused, so there is a victim
        # and no candidate. A one-MAC line stood here and there is no
        # such line -- `tcpdump -e` prints `src > dst` for every frame.
        syn = ("02:aa:bb:cc:dd:01 > 00:11:22:33:44:55, ethertype IPv4 "
               "(0x0800), length 74: 10.20.3.57.53190 > 10.20.3.90.443: "
               "Flags [S], length 0\n")
        arp = ("02:00:00:00:00:88 > ff:ff:ff:ff:ff:ff, ARP, "
               "Request who-has 10.20.0.9 tell 10.20.2.199\n")

        mock_run.side_effect = _discovery_shell(syn=syn, arp=arp)
        nac = _make_nac()
        with self.assertLogs("raccoon.nac", level="INFO") as logs:
            self.assertTrue(nac.discover_hosts())
        self.assertEqual(nac.implant_mac, "00:11:22:33:44:55",
                         "the upstream MAC was not read, so this test is "
                         "not about the gateway arm")

        self.assertEqual(nac.victim_mac, "02:aa:bb:cc:dd:01")
        self.assertIsNone(nac.gateway_ip,
                          "a machine the host never addressed supplied the "
                          "gateway")
        self.assertIsNone(nac.gateway_mac)
        said = " ".join(logs.output)
        self.assertNotIn("which is a guess", said)
        self.assertIn("Gateway MAC not found", said)
        # And nothing is *refused* either: there was no candidate to
        # refuse. The early return exists for this line -- without it
        # the journal reads "the wire did not prove None is a next
        # hop", which sends an operator looking for a machine.
        self.assertNotIn("did not prove", said)

    @patch("software.nac_bypass._run")
    def test_the_dhcp_arms_two_failures_are_reported_as_failures(
            self, mock_run):
        """Both already logged "nothing can leave under it" and answered None.

        `_run_sequence` discarded that, so the irreversible rung
        finished with `_phase` still `"active"` and `main.py` wrote
        `started: true` -- a bridge wearing the host's MAC with no
        address at all, on record as a take.

        `dhclient -1` exits non-zero having obtained nothing, and a
        lease can name an address with no router or a router with no
        address; `_lease_fields` refuses each field on its own, so both
        shapes arrive here.
        """
        from software import nac_bypass as nac_mod

        for lease, why in (
                (None, "dhclient obtained no lease"),
                (("", 24, "10.0.0.1"), "the lease named no address"),
                (("10.0.0.9", 24, ""), "the lease named no gateway")):
            with self.subTest(lease=lease):
                ran = []
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                # No static pair at all, so the DHCP arm is the one
                # that runs.
                nac.victim_ip = None
                nac.gateway_ip = None
                with patch.object(
                        nac_mod, "_run_quiet",
                        lambda c, timeout=None:
                        ran.append(c) or lease is not None
                        or "dhclient" not in c), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()), \
                        patch.object(nac_mod, "_lease_fields",
                                     lambda _p: lease or ("", 24, "")):
                    with self.assertLogs("raccoon.nac", level="ERROR"):
                        configured = nac.configure_network()

                self.assertFalse(
                    configured,
                    "%s and the sequence was told the bridge was "
                    "configured" % why)
                self.assertEqual(
                    [command for command in ran
                     if "addr replace" in command or "route replace" in command],
                    [], "something was written to the kernel although "
                        "there was no usable pair: %r" % (ran,))

    @patch("software.nac_bypass._run")
    def test_a_gateway_at_the_hosts_own_address_is_not_a_route(
            self, mock_run):
        """A default route to the bridge itself, which the kernel accepts.

        `_covering_prefix` answers None for an equal pair and its
        docstring says "a gateway at the host's own address is not a
        segment this can reason about" -- and the caller then used
        `/24` and installed `ip route replace default via <that same
        address>`. Measured on a real kernel: exit 0, `default via
        10.0.0.1 dev br0` with `10.0.0.1/24` on br0, and `ip route get
        8.8.8.8` answering `dev br0 src 10.0.0.1`.

        So `_route_taken` was set, `configure_network` answered True,
        the one-shot irreversible rung was recorded as a take, and not
        one packet could leave. The same shape as the too-wide
        derivation, at a different input: a second MAC claiming the
        host's address, which is a forged frame or a duplicate-address
        conflict.
        """
        from software import nac_bypass as nac_mod

        ran = []
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.1"
        nac.gateway_ip = "10.0.0.1"
        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None: ran.append(c) or True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_lease_fields",
                             lambda _p: ("10.0.0.42", 24, "10.0.0.254")):
            with self.assertLogs("raccoon.nac", level="ERROR") as logs:
                self.assertTrue(nac.configure_network())

        self.assertEqual(
            [command for command in ran if "route replace" in command],
            ["ip route replace default via 10.0.0.254 dev br0"],
            "a default route to the bridge's own address reached the "
            "kernel: %r" % (ran,))
        self.assertIn("the host's own address", " ".join(logs.output))
        self.assertIn("a default route to this bridge itself",
                      " ".join(logs.output),
                      "the refusal names the cause and not what it would "
                      "have produced, which is the half an operator "
                      "reading a journal acts on")
        self.assertTrue([command for command in ran if "dhclient" in command],
                        "DHCP was not asked: %r" % (ran,))

    @patch("software.nac_bypass._run")
    def test_a_refused_static_pair_takes_its_snat_rules_with_it(
            self, mock_run):
        """The rules name an address the bridge is then not given.

        `apply_rewrite_rules` installs three `iptables SNAT --to
        <victim_ip>` rules one phase before `configure_network` decides
        whether that pair is believable -- and both refusals added in
        the last two rounds mean the bridge takes a DHCP lease instead.
        Left in place the rules rewrite every packet's source to an
        address that is not there. Measured on a real kernel with a
        real bridge and a veth peer: **0% packet loss without the rule,
        100% with it.**

        So the rung answered True, `_phase` stayed `active`,
        `trigger.taken(..., started=True)` wrote the irreversible move
        down as a success, the one-shot was spent -- and every packet
        the implant sent was dropped. Which is the outcome both
        refusals were added to prevent.
        """
        from software import nac_bypass as nac_mod

        for label, gateway in (("a derivation wider than a segment",
                                "192.168.1.1"),
                               ("a gateway at the host's own address",
                                "10.20.3.57")):
            with self.subTest(refusal=label):
                ran = []
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                nac.implant_mac = "00:11:22:33:44:55"
                nac.victim_ip = "10.20.3.57"
                nac.gateway_ip = gateway
                with patch.object(
                        nac_mod, "_run_quiet",
                        lambda c, timeout=None: ran.append(c) or True), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()), \
                        patch.object(nac_mod, "_keep_addr_read",
                                     lambda _d: "0"), \
                        patch.object(nac_mod, "_keep_addr_write",
                                     lambda _d, _v: True), \
                        patch.object(nac_mod, "_bridge_devices",
                                     lambda _b: ["br0"]), \
                        patch.object(type(nac), "_bridge_mac",
                                     lambda _s: "aa:bb:cc:dd:ee:ff"), \
                        patch.object(nac_mod, "_lease_fields",
                                     lambda _p: ("10.99.4.8", 24,
                                                 "10.99.4.1")):
                    self.assertTrue(nac.apply_rewrite_rules())
                    self.assertEqual(nac._snat_ip, "10.20.3.57",
                                     "the install did not record which "
                                     "address its SNAT rules name")
                    ran.clear()
                    with self.assertLogs("raccoon.nac", level="ERROR"):
                        self.assertTrue(nac.configure_network())

                removed = [command for command in ran
                           if "SNAT" in command and " -D " in command]
                self.assertEqual(
                    len(removed), 3,
                    "the SNAT rules to 10.20.3.57 are still in, and the "
                    "bridge now holds 10.99.4.8: %r" % (ran,))
                self.assertIsNone(nac._snat_ip)
                self.assertEqual(
                    [spec for _c, spec in nac._own_nat_rules()
                     if "SNAT" in spec], [],
                    "the teardown ledger still claims rules this "
                    "sequence removed")

        # **And a pair it believes keeps them**, which is the other half
        # of the branch: dropping the `not address` term deletes the
        # SNAT rules on the ordinary path too, and then the implant's
        # traffic leaves under its own address instead of the host's --
        # the whole point of the rung.
        ran = []
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_ip = "10.20.3.57"
        nac.gateway_ip = "10.20.3.1"
        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None: ran.append(c) or True), \
                patch.object(nac_mod, "_run",
                             lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "0"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())
            ran.clear()
            self.assertTrue(nac.configure_network())

        self.assertEqual(
            [command for command in ran
             if "SNAT" in command and " -D " in command], [],
            "the SNAT rules were removed although the bridge did take "
            "10.20.3.57: %r" % (ran,))
        self.assertEqual(nac._snat_ip, "10.20.3.57")
        self.assertEqual(
            len([spec for _c, spec in nac._own_nat_rules()
                 if "SNAT" in spec]), 3,
            "the teardown would leave three rules behind")

    @patch("software.nac_bypass._run")
    def test_a_gateway_at_the_far_edge_of_one_segment_is_believed(
            self, mock_run):
        # The other side of the boundary, so that the refusal above is
        # about the width and not about deriving at all. /16 is the
        # widest single broadcast domain there is, and it is the widest
        # this accepts -- so the pair either side of the line is
        # checked, not just the far end.
        from software import nac_bypass as nac_mod

        for gateway, bits in (("10.20.255.1", 16), ("10.20.0.1", 22)):
            with self.subTest(gateway=gateway):
                ran = []
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                nac.victim_ip = "10.20.3.57"
                nac.gateway_ip = gateway
                with patch.object(nac_mod, "_run_quiet",
                                  lambda c, timeout=None:
                                  ran.append(c) or True), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()):
                    self.assertTrue(nac.configure_network())
                self.assertIn(
                    "ip addr replace 10.20.3.57/%d dev br0" % bits, ran,
                    "a /%d was refused as too wide for one segment: %r"
                    % (bits, ran))
                self.assertEqual(
                    [command for command in ran if "dhclient" in command],
                    [], "DHCP was asked although the static pair was "
                        "believed: %r" % (ran,))

    @patch("software.nac_bypass._run")
    def test_a_gateway_inside_the_slash_24_keeps_it(self, mock_run):
        # The ordinary case, unchanged: a narrower claim than the
        # segment really is would be safe but needless, and every other
        # test here drives /24.
        from software import nac_bypass as nac_mod

        ran = []
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.42"
        nac.gateway_ip = "10.0.0.1"
        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None: ran.append(c) or True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()):
            nac.configure_network()
        self.assertIn("ip addr replace 10.0.0.42/24 dev br0", ran, ran)

    @patch("software.nac_bypass._run")
    def test_a_route_the_kernel_refuses_is_not_recorded_as_installed(
            self, mock_run):
        # The answer was discarded, so `_route_taken` was set over a
        # refusal -- the teardown would then try to delete a route
        # nothing installed, and the install reported a take with no
        # way out.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.42"
        nac.gateway_ip = "10.0.0.1"
        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None:
                          not c.startswith("ip route replace")), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()):
            with self.assertLogs("raccoon.nac", level="ERROR") as logs:
                configured = nac.configure_network()

        self.assertFalse(
            configured,
            "a sequence whose default route the kernel refused was "
            "reported as having configured the bridge, and `_run_sequence` "
            "reads exactly that answer to decide whether this was a take")
        self.assertIsNone(nac._route_taken,
                          "a refused route was recorded as installed")
        self.assertEqual(nac._address_taken, "10.0.0.42/24",
                         "the address is on the bridge and must still be "
                         "remembered for the teardown")
        self.assertIn("no way out", " ".join(logs.output))

    @patch("software.nac_bypass._run")
    def test_a_line_with_no_mac_is_not_read_as_a_frame(self, mock_run):
        # `tcpdump` prefixes its own two header lines and can print a
        # truncation note; none carries a MAC. Reading an address out of
        # one would attribute it to `macs_in_line[0]` -- an IndexError
        # before the guard, and whatever came first after it.
        arp_output = (
            "tcpdump: verbose output suppressed, use -v for full decode\n"
            "listening on br0, link-type EN10MB (Ethernet), "
            "snapshot length 262144 bytes\n"
            "10.0.0.42 > 10.0.0.1: something with no mac at all\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        gw_mac, gw_ip, victim_ip = nac._discover_via_arp()
        self.assertIsNone(gw_mac)
        self.assertIsNone(gw_ip)
        self.assertIsNone(victim_ip)

    @patch("software.nac_bypass._run")
    def test_the_implants_own_frames_are_not_the_gateway(self, mock_run):
        # The one exclusion the old reader had, kept.
        arp_output = (
            "00:00:00:00:00:01 > ff:ff:ff:ff:ff:ff, ARP, "
            "Request who-has 10.0.0.1 tell 10.0.0.77\n"
        )
        mock_run.return_value = _completed(stderr=arp_output)
        nac = _make_nac()
        nac.victim_mac = "11:22:33:44:55:66"
        nac.implant_mac = "00:00:00:00:00:01"

        gw_mac, gw_ip, victim_ip = nac._discover_via_arp()
        self.assertIsNone(gw_mac)
        self.assertIsNone(gw_ip)
        self.assertIsNone(victim_ip)


class TestSilentPhase(unittest.TestCase):
    @patch("software.nac_bypass._run_quiet")
    def test_go_silent_drops_what_this_implant_originates(self, mock_rq):
        """**The bridge is the device, and it was not in the list.**

        A member port holds no address and no route, so nothing the
        implant originates leaves by one -- the routing table picks the
        bridge. Measured on a real kernel in exactly the window between
        `_go_silent` and `_go_live`, with the bridge wearing the
        authenticated host's MAC: 0% packet loss, all four counters at
        `pcnt=0`, and the capture on the switch-facing port holding an
        ARP request and an MLD report sent **under the host's MAC**.
        """
        nac = _make_nac()
        nac._go_silent()

        asked = [c.args[0] for c in mock_rq.call_args_list]
        for command in ("arptables", "iptables"):
            self.assertIn(
                "%s -A OUTPUT -o br0 -j DROP" % command, asked,
                "%s does not drop what leaves by the bridge, which is "
                "every packet this implant routes" % command)
            for port in ("eth0", "eth1"):
                self.assertIn("%s -A OUTPUT -o %s -j DROP"
                              % (command, port), asked,
                              "a raw socket bound to a member port is not "
                              "covered by the bridge's rule")
        # Half the measured leak was IPv6, and **all three** devices
        # need it: the member ports keep their own `fe80::` link-local
        # address while enslaved -- measured, both of them -- so the
        # kernel emits MLD and neighbour solicitations there too.
        for device in ("br0", "eth0", "eth1"):
            self.assertIn("ip6tables -A OUTPUT -o %s -j DROP" % device,
                          asked,
                          "IPv6 can still leave by %s, which holds a "
                          "link-local address while enslaved" % device)

    @patch("software.nac_bypass._run_quiet")
    def test_go_live_removes_exactly_what_go_silent_added(self, mock_rq):
        # Derived from one list, so the two cannot drift: a rule added
        # and not deleted leaves this implant's own egress dropped, and
        # a rule deleted and not added takes an operator's.
        nac = _make_nac()
        nac._go_silent()
        added = [c.args[0] for c in mock_rq.call_args_list]
        mock_rq.reset_mock()
        nac._go_live()
        removed = [c.args[0] for c in mock_rq.call_args_list]

        self.assertEqual(
            [line.replace(" -A ", " -D ") for line in added], removed,
            "the install and the teardown no longer name the same rules")
        self.assertEqual(len(added), 9, "%r" % (added,))


class _TheBridgeAgrees(unittest.TestCase):
    """The kernel took the address, so these tests measure the rules.

    `apply_rewrite_rules` reads the bridge's own address back and tears
    everything down when it disagrees -- the fix for an identity taken
    while the record said it was not. These classes are about the rules
    themselves, so without this they would all be measuring a teardown.
    `TestThePhaseIsWhatTheKernelAgreesTo` is where the disagreement is
    the subject.
    """

    def setUp(self):
        patcher = patch.object(NACBypass, "_bridge_mac",
                               lambda self: self.victim_mac)
        patcher.start()
        self.addCleanup(patcher.stop)


class TestPhase3RewriteRules(_TheBridgeAgrees):
    def _setup_nac(self):
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.victim_ip = "10.0.0.42"
        nac.gateway_mac = "aa:bb:cc:dd:ee:ff"
        nac.gateway_ip = "10.0.0.1"
        nac.implant_mac = "00:11:22:33:44:55"
        return nac

    @patch("software.nac_bypass._run_quiet")
    def test_silent_before_rules_live_after(self, mock_rq):
        """Verify go_silent is called first and go_live is called last."""
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        calls = [str(c) for c in mock_rq.call_args_list]
        silence = nac._silence_rules()

        # The silence rules come first and the live ones last, counted
        # from `_silence_rules` rather than from the number four: the
        # list grew when the bridge was added to it, and a hardcoded
        # `calls[-4]` then pointed into the middle of the teardown.
        self.assertIn(silence[0][1], calls[0])
        self.assertIn("-A ", calls[0])
        self.assertIn(silence[0][1], calls[-len(silence)])
        self.assertIn("-D ", calls[-len(silence)])

    @patch("software.nac_bypass._run_quiet")
    def test_the_install_flushes_no_table_either(self, mock_rq):
        # `ebtables -t nat -F` sat here too, before the three rules this
        # adds -- so an operator's own NAT rule, or an earlier module's,
        # went at the *start* of the sequence, with nothing recording it
        # and nothing undoing it. What the flush was actually for is
        # that a repeat must not leave two copies, and these tools have
        # no `replace`: so it deletes its own and then adds them.
        # **One climb, and the whole ledger.** An earlier form of this
        # ran `apply_rewrite_rules()` twice **on the same object** and
        # explained in a comment that the first run's delete list is
        # shorter "because `_snat_ip` is None until the install records
        # it" -- reshaping the fixture around the gap instead of
        # requiring the behaviour. On the device every climb is a new
        # `NACBypass` in a new process (`Restart=always`, and the rung-4
        # restore re-runs the sequence at every boot), so the state that
        # comment described is the only one the field never reaches.
        # Measured on real `iptables` with one process per climb before
        # the fix: **3, 6, 9, 12** SNAT rules.
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        calls = [str(c) for c in mock_rq.call_args_list]
        self.assertEqual([line for line in calls if " -F" in line], [],
                         "the install flushed a table: %r"
                         % ([line for line in calls if " -F" in line],))
        ledger = nac._own_nat_rules()
        self.assertTrue(ledger)
        self.assertEqual(
            len([spec for _c, spec in ledger if "SNAT" in spec]), 3,
            "the three L3 rules are not in the delete-before-add list, so "
            "a second climb leaves two copies of each: %r" % (ledger,))
        for command, spec in ledger:
            removed = "%s -D %s" % (command, spec)
            added = "%s -A %s" % (command, spec)
            where_removed = [index for index, line in enumerate(calls)
                             if removed in line]
            where_added = [index for index, line in enumerate(calls)
                           if added in line]
            self.assertTrue(where_removed,
                            "a repeat would leave two copies of %r" % spec)
            self.assertTrue(where_added, "%r is not installed" % spec)
            self.assertLess(where_removed[0], where_added[0],
                            "the delete came after the add for %r" % spec)

    @patch("software.nac_bypass._run_quiet")
    def test_bridge_nf_call_iptables_enabled(self, mock_rq):
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call("sysctl -w net.bridge.bridge-nf-call-iptables=1")

    @patch("software.nac_bypass._run_quiet")
    def test_bridge_nf_before_iptables_rules(self, mock_rq):
        """bridge-nf-call-iptables=1 must come before any iptables SNAT rule."""
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        cmds = [c[0][0] for c in mock_rq.call_args_list]
        sysctl_idx = cmds.index("sysctl -w net.bridge.bridge-nf-call-iptables=1")
        first_iptables = next(
            i for i, c in enumerate(cmds) if "iptables -t nat" in c
        )
        self.assertLess(sysctl_idx, first_iptables)

    @patch("software.nac_bypass._run_quiet")
    def test_ebtables_snat_on_upstream_and_bridge(self, mock_rq):
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call(
            "ebtables -t nat -A POSTROUTING -s 00:11:22:33:44:55 "
            "-o eth0 -j snat --to-source de:ad:be:ef:00:01"
        )
        mock_rq.assert_any_call(
            "ebtables -t nat -A POSTROUTING -s 00:11:22:33:44:55 "
            "-o br0 -j snat --to-source de:ad:be:ef:00:01"
        )

    @patch("software.nac_bypass._run_quiet")
    def test_ebtables_dnat_for_incoming(self, mock_rq):
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call(
            "ebtables -t nat -A PREROUTING -i eth0 "
            "-s aa:bb:cc:dd:ee:ff -d de:ad:be:ef:00:01 "
            "-j dnat --to-destination 00:11:22:33:44:55"
        )

    @patch("software.nac_bypass._run_quiet")
    def test_iptables_snat_with_port_range(self, mock_rq):
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call(
            "iptables -t nat -A POSTROUTING -o br0 "
            "-p tcp -j SNAT --to 10.0.0.42:61000-62000"
        )
        mock_rq.assert_any_call(
            "iptables -t nat -A POSTROUTING -o br0 "
            "-p udp -j SNAT --to 10.0.0.42:61000-62000"
        )
        mock_rq.assert_any_call(
            "iptables -t nat -A POSTROUTING -o br0 "
            "-p icmp -j SNAT --to 10.0.0.42"
        )

    @patch("software.nac_bypass._run_quiet")
    def test_custom_port_range(self, mock_rq):
        nac = _make_nac(nat_port_range="50000-51000")
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.victim_ip = "10.0.0.42"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call(
            "iptables -t nat -A POSTROUTING -o br0 "
            "-p tcp -j SNAT --to 10.0.0.42:50000-51000"
        )

    @patch("software.nac_bypass._run_quiet")
    def test_arptables_mangle_rules(self, mock_rq):
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call(
            "arptables -A OUTPUT -o br0 "
            "--opcode request -j mangle --mangle-mac-s de:ad:be:ef:00:01"
        )
        mock_rq.assert_any_call(
            "arptables -A OUTPUT -o br0 "
            "--opcode reply -j mangle --mangle-mac-s de:ad:be:ef:00:01"
        )

    @patch("software.nac_bypass._run_quiet")
    def test_no_rules_without_victim_mac(self, mock_rq):
        nac = _make_nac()
        nac.victim_mac = None
        nac.apply_rewrite_rules()
        mock_rq.assert_not_called()

    @patch("software.nac_bypass._run_quiet")
    def test_no_dnat_without_gateway_mac(self, mock_rq):
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.gateway_mac = None
        nac.apply_rewrite_rules()

        dnat_calls = [
            c for c in mock_rq.call_args_list
            if "PREROUTING" in str(c)
        ]
        self.assertEqual(len(dnat_calls), 0)

    @patch("software.nac_bypass._run_quiet")
    def test_no_iptables_without_victim_ip(self, mock_rq):
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_ip = None
        nac.apply_rewrite_rules()

        iptables_snat = [
            c for c in mock_rq.call_args_list
            if "iptables -t nat -A POSTROUTING" in str(c)
        ]
        self.assertEqual(len(iptables_snat), 0)


class TestPhase3RuleOrder(_TheBridgeAgrees):
    """Verify the exact order: silent → sysctl → MAC spoof → ebtables → iptables → arptables → live."""

    @patch("software.nac_bypass._run_quiet")
    def test_full_rule_order(self, mock_rq):
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.victim_ip = "10.0.0.42"
        nac.gateway_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.apply_rewrite_rules()

        cmds = [c[0][0] for c in mock_rq.call_args_list]

        # Find indices of key operations
        def idx_of(substr):
            return next(i for i, c in enumerate(cmds) if substr in c)

        silent_start = idx_of("arptables -A OUTPUT -o eth0 -j DROP")
        sysctl = idx_of("bridge-nf-call-iptables=1")
        mac_spoof = idx_of("ip link set dev br0 address")
        ebtables_nat = idx_of("ebtables -t nat -A POSTROUTING")
        iptables_snat = idx_of("iptables -t nat -A POSTROUTING")
        # `--mangle-mac-s`, because the silence rules are on the bridge
        # too now and `arptables -A OUTPUT -o br0` matched the first of
        # those instead.
        arptables_mangle = idx_of("arptables -A OUTPUT -o br0 "
                                  "--opcode request -j mangle")
        live_start = idx_of("arptables -D OUTPUT -o eth0 -j DROP")

        self.assertLess(silent_start, sysctl)
        self.assertLess(sysctl, mac_spoof)
        self.assertLess(mac_spoof, ebtables_nat)
        self.assertLess(ebtables_nat, iptables_snat)
        self.assertLess(iptables_snat, arptables_mangle)
        self.assertLess(arptables_mangle, live_start)


class TestTeardown(_TheBridgeAgrees):
    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_restores_bridge_nf(self, mock_rq, mock_run):
        # **To what it was**, and not to 0: the teardown chose 0 whatever
        # the host had, so an operator who had bridge netfilter on had it
        # turned off by a rung-4 attempt, including a refused one. Same
        # ruling as `keep_addr_on_down`: a teardown puts a setting back,
        # it does not pick one.
        mock_run.side_effect = lambda command, *a, **k: _completed(
            stdout="1\n" if command.startswith("sysctl -n") else "")
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())
        nac.stop()

        mock_rq.assert_any_call("sysctl -w net.bridge.bridge-nf-call-iptables=1")
        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertEqual(
            [c for c in ran if c.endswith("bridge-nf-call-iptables=0")], [],
            "the teardown turned the operator's own setting off: %r" % (ran,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_sequence_nobody_started_does_not_touch_bridge_nf(self, mock_rq,
                                                                mock_run):
        # The other half of the same rule: `stop()` is reached on paths
        # where nothing was raised -- a refusal, a restore that finds a
        # different host -- and it must not write a value it never read.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertEqual(
            [c for c in ran if "bridge-nf-call-iptables" in c], [],
            "a setting this sequence never raised was written: %r" % (ran,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_removes_its_own_nat_rules_and_flushes_no_table(
            self, mock_rq, mock_run):
        # `ebtables -t nat -F` and `iptables -t nat -F` took every NAT
        # rule on the device -- an operator's MASQUERADE for their own
        # uplink, a DNAT for a listener, an earlier module's rewrite --
        # on a device where nothing reserves those tables, with no
        # record of what was flushed and nothing here able to put one
        # back, while the answer said the sequence had been restored.
        # This is the ruling `_displaced_routes` makes about the main
        # table's default, one table family over.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_ip = "10.0.0.50"
        # What the install recorded, which is what the ledger names:
        # see `_snat_rules`.
        nac._snat_ip = nac.victim_ip
        nac.gateway_mac = "aa:bb:cc:dd:ee:ff"
        ledger = nac._own_nat_rules()
        nac.stop()

        said = [str(call) for call in mock_rq.call_args_list]
        self.assertEqual([line for line in said if " -F" in line], [],
                         "the teardown flushed a table: %r"
                         % ([line for line in said if " -F" in line],))
        # And every rule it installs is named, so the teardown is as
        # wide as the install and no wider.
        #
        # **Taken before the teardown**, because `stop()` clears
        # `_snat_ip` at the end -- the three L3 rules are gone by then,
        # and a ledger that went on naming them would claim to undo
        # what nothing installed.
        for command, spec in ledger:
            mock_rq.assert_any_call("%s -D %s" % (command, spec))
        self.assertEqual(len(ledger), 6,
                         "the ledger no longer covers the install: %r"
                         % (ledger,))
        self.assertIsNone(nac._snat_ip,
                          "the teardown removed the SNAT rules and still "
                          "remembers their address")
        self.assertEqual(
            [spec for _c, spec in nac._own_nat_rules() if "SNAT" in spec],
            [], "the ledger still names rules this teardown removed")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_the_nat_ledger_names_nothing_the_install_did_not_add(
            self, mock_rq, mock_run):
        # Conditioned exactly as the install is: no victim IP, no SNAT
        # rules; no gateway MAC, no PREROUTING rewrite. A `-D` for an
        # absent rule is harmless, but a teardown that claims to have
        # undone a rule nobody added is the thing this feature is not
        # allowed to do.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        self.assertEqual(len(nac._own_nat_rules()), 2)
        self.assertEqual(
            [spec for _command, spec in nac._own_nat_rules()
             if "SNAT" in spec or "PREROUTING" in spec], [])
        nac.gateway_mac = "aa:bb:cc:dd:ee:ff"
        self.assertEqual(len(nac._own_nat_rules()), 3)
        # **`_snat_ip` and not `victim_ip`.** The ledger names what the
        # install *recorded*, which is the stricter reading: these three
        # rules are added one phase before `configure_network` decides
        # whether the bridge really takes that address, and it can now
        # refuse. See `_snat_rules`.
        nac.victim_ip = nac._snat_ip = "10.0.0.50"
        self.assertEqual(len(nac._own_nat_rules()), 6)

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_the_nat_ledger_names_the_snats_without_an_implant_mac(
            self, mock_rq, mock_run):
        """The iptables SNATs name no MAC, so they outlive one going missing.

        **The third dimension this ledger was never swept in.** Its
        sibling above sweeps `gateway_mac` and `victim_ip` and holds
        `implant_mac` set; one blanket `if not self.implant_mac or not
        self.victim_mac: return []` stood at the top, and
        `apply_rewrite_rules` gates the three `iptables -t nat -A
        POSTROUTING ... -j SNAT --to <victim-ip>` rules on `victim_ip`
        **alone** -- they mention no MAC at all.

        `_get_iface_mac` answers None for an upstream NIC that is not
        there under its configured name, and `discover_hosts` does not
        check. Measured on a real kernel with `implant_mac` None: the
        two ebtables SNATs are refused (`Problem with specified source
        mac 'None'`, exit 2) and the three iptables SNATs are
        **accepted**, exit 0. The ledger answered `[]`, so the teardown
        deleted none of them: three rules rewriting every packet leaving
        the bridge to an authenticated workstation's address, while
        `_teardown_left` was empty and the answer was `torn-down`.
        """
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = None
        nac.gateway_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = nac._snat_ip = "10.0.0.50"

        ledger = nac._own_nat_rules()
        self.assertEqual(
            len(ledger), 3,
            "the three SNATs the install adds without a MAC are not in "
            "the ledger: %r" % (ledger,))
        self.assertTrue(all("SNAT" in spec for _command, spec in ledger),
                        "%r" % (ledger,))
        self.assertTrue(
            all("None" not in spec for _command, spec in ledger),
            "a rule naming the literal None is a rule nothing installed: "
            "%r" % (ledger,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_ledger_with_no_victim_mac_still_names_the_snats(
            self, mock_rq, mock_run):
        # The other half of the same dimension: `victim_ip` without
        # `victim_mac` cannot happen through `discover_hosts`, but the
        # ledger must not depend on it to name rules that do not use it.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = None
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_ip = nac._snat_ip = "10.0.0.50"
        ledger = nac._own_nat_rules()
        self.assertEqual(len(ledger), 3, "%r" % (ledger,))
        self.assertTrue(all("SNAT" in spec for _command, spec in ledger),
                        "%r" % (ledger,))

    def _chain_reader(self, texts):
        """A `_run` that answers each chain listing from `texts`."""
        def read(cmd, check=True, timeout=None):
            for fragment, body in texts.items():
                if fragment in cmd:
                    return _completed(stdout=body)
            return _completed(stdout="")
        return read

    def test_a_nat_rule_left_naming_the_host_is_reported(self):
        """The rule deletes' exit status cannot answer, so the tables do.

        Measured on a real kernel: `ebtables`, `iptables` and
        `arptables` all answer a `-D` with exit 1 and the same sentence
        -- "Bad rule (does a matching rule exist in that chain?)" --
        whether the rule was absent or could not be removed. An absent
        rule is the ordinary case on a repeat stop, so a refusal read as
        residue would report a failure every second time. The chains are
        read instead.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        # The reprinted forms, as the tools really emit them: `arptables`
        # turns `--opcode request` into `--opcode 1`, `ebtables` turns
        # `--to-source` into `--to-src ... --snat-target ACCEPT`. Only
        # the host's own MAC and address survive verbatim.
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-P POSTROUTING ACCEPT\n"
                    "-A POSTROUTING -o br0 -p tcp -j SNAT "
                    "--to-source 10.20.3.57:61000-62000\n"})):
            left = nac._identity_rules_left()

        self.assertEqual(len(left), 1, "%r" % (left,))
        self.assertIn("iptables nat POSTROUTING", left[0])
        self.assertIn("10.20.3.57", left[0])

    def test_an_ebtables_rule_left_naming_the_hosts_mac_is_reported(self):
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        with patch.object(nac_mod, "_run", self._chain_reader({
                "ebtables -t nat -L POSTROUTING":
                    "Bridge chain: POSTROUTING, entries: 1, policy: ACCEPT\n"
                    "-s de:ad:be:ef:00:01 -o eth0 -j snat "
                    "--to-src aa:bb:cc:dd:ee:ff --snat-target ACCEPT\n"})):
            left = nac._identity_rules_left()

        self.assertEqual(len(left), 1, "%r" % (left,))
        self.assertIn("ebtables nat POSTROUTING", left[0])

    def test_an_arptables_mangle_left_behind_is_reported(self):
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(nac_mod, "_run", self._chain_reader({
                "arptables -S OUTPUT":
                    "-P OUTPUT ACCEPT\n"
                    "-A OUTPUT -j mangle -o br0 --opcode 1 "
                    "--mangle-mac-s aa:bb:cc:dd:ee:ff\n"})):
            left = nac._identity_rules_left()

        self.assertEqual(len(left), 1, "%r" % (left,))
        self.assertIn("arptables OUTPUT", left[0])

    def test_a_previous_runs_snats_are_named_with_no_address_to_match(self):
        """The hole was exactly where `victim_ip` is most often absent.

        `victim_ip` is None whenever the ARP window carried no address,
        which a quiet segment produces routinely -- and the reader
        `continue`d past the `iptables` chain entirely, so the three
        SNAT rules a *previous* process installed were invisible.
        Measured over two processes on a real kernel: the first learned
        `10.20.3.57` and installed them, was killed, and the second
        restored with no address. The rules survived the climb **and**
        the teardown; `_identity_rules_left` named the arptables residue
        and not one word about them, `status` said `snat_ip: None`, and
        the log said the bridge was transparent.

        `docs/WAY_OUT.md` makes the opposite claim in so many words --
        "that answer also catches a rule this implant installed and its
        own teardown ledger did not know about, which is how three
        `iptables` SNATs were once left rewriting every packet to an
        authenticated workstation's address while the record said the
        device was clean".

        With no address to match, the question is the rule's **shape**.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = None
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-P POSTROUTING ACCEPT\n"
                    "-A POSTROUTING -o br0 -p tcp -j SNAT "
                    "--to-source 10.20.3.57:61000-62000\n"
                    "-A POSTROUTING -o br0 -p icmp -j SNAT "
                    "--to-source 10.20.3.57\n"})):
            left = nac._identity_rules_left()

        self.assertEqual(len(left), 2, "%r" % (left,))
        for sentence in left:
            self.assertIn("iptables nat POSTROUTING", sentence)
            self.assertIn("10.20.3.57", sentence,
                          "the rule's own text is not in the sentence, so "
                          "an operator cannot see which address is being "
                          "rewritten to")

    def test_a_different_address_than_this_process_took_is_still_residue(
            self):
        """The arm was blind in the case the field produces most often.

        The shape arm used to run only when `victim_ip` was absent, so
        a residue rule naming a *different* address was read by neither
        arm. Measured on a real kernel with the rules really in the
        table: `victim_ip=None` gave four sentences, `victim_ip` equal
        to the residue gave one, and `victim_ip` set to another address
        gave **none** -- the same rule, invisible in the one dimension
        nobody drove.

        A host whose DHCP lease moved between two runs produces exactly
        that: `Restart=always` plus the rung-4 restore give process 2 a
        different address, `_drop_own_nat_rules` deletes the rules for
        the new one, and process 1's three survive the climb and the
        teardown while `_teardown_left` is empty, `status` says `failed`
        of nothing, and the operator line says the bypass "has been
        torn down" over a kernel still rewriting every packet leaving
        the bridge to an authenticated workstation's address.
        """
        from software import nac_bypass as nac_mod

        chain = ("-P POSTROUTING ACCEPT\n"
                 "-A POSTROUTING -o br0 -p tcp -j SNAT "
                 "--to-source 10.20.3.57:61000-62000\n"
                 "-A POSTROUTING -o br0 -p icmp -j SNAT "
                 "--to-source 10.20.3.57\n")
        # Two sentences where the rules are named one by one, because
        # nothing here can say whose address they hold; one where the
        # address this process took matches, because three identical
        # lines say no more than one.
        for label, victim_ip, expected in (
                ("absent", None, 2),
                ("a different address", "10.20.3.58", 2),
                ("the residue's own address", "10.20.3.57", 1)):
            with self.subTest(victim_ip=label):
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                nac.victim_ip = victim_ip
                with patch.object(nac_mod, "_run", self._chain_reader({
                        "iptables -t nat -S POSTROUTING": chain})):
                    left = nac._identity_rules_left()
                self.assertEqual(
                    len(left), expected,
                    "with victim_ip %s the rule is %s: %r"
                    % (label, "invisible" if not left else "seen", left))
                for sentence in left:
                    self.assertIn("10.20.3.57", sentence,
                                  "the sentence does not say which address "
                                  "is being rewritten to")

    def test_an_operators_snat_range_is_not_this_rungs_rule(self):
        """This rung writes a single address, never a range.

        The shape was everything up to `--to-source`, so an operator's
        `-o br0 -p tcp -j SNAT --to-source 10.9.9.9-10.9.9.20` matched
        -- measured against real `iptables` output. And
        `main.py:_stop_the_sequence` turns any non-empty residue list
        into `"failed"`, so on a device with their own SNAT range on
        the bridge every rung-4 teardown reported failure for ever and
        named their rule as this implant's.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = None
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-P POSTROUTING ACCEPT\n"
                    "-A POSTROUTING -o br0 -p tcp -j SNAT "
                    "--to-source 10.9.9.9-10.9.9.20\n"
                    "-A POSTROUTING -o br0 -p udp -j SNAT "
                    "--to-source 10.9.9.9-10.9.9.20:1024-65535\n"})):
            self.assertEqual(nac._identity_rules_left(), [])

        # And a single address with a port range, which is exactly what
        # this rung writes, is still residue.
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-P POSTROUTING ACCEPT\n"
                    "-A POSTROUTING -o br0 -p tcp -j SNAT "
                    "--to-source 10.20.3.57:61000-62000\n"})):
            self.assertEqual(len(nac._identity_rules_left()), 1)

    def test_two_teardowns_at_once_report_one_set_of_residue(self):
        """`_run_sequence`'s own `stop()` and the poller's can overlap.

        `_run_sequence` calls `stop()` when `configure_network` fails,
        that `stop()` runs `dhclient -r` under a 90 s timeout, and the
        rung-4 poller's deadline then calls `stop()` from its own
        thread. Measured on a real kernel with a slow release: the
        second entry reset `_teardown_left`, both appended to it, and
        the operator was told **two** things were left where one was.
        """
        import threading
        import time

        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        nac._installed = True
        nac._mac_taken = "11:22:33:44:55:66"
        nac._lease_taken = True      # what makes `dhclient -r` run

        inside = threading.Event()
        may_go = threading.Event()

        released = []

        def slow(command, *_args, **_kwargs):
            # The release goes through `_run_quiet`, which is where its
            # 90-second `timeout` lives.
            if "dhclient" in command and " -r " in command:
                released.append(command)
                inside.set()
                may_go.wait(5)
            return True

        with patch.object(nac_mod, "_run_quiet", slow), \
                patch.object(nac_mod, "_run",
                             lambda *a, **k: _completed(stdout="")), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "0"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "11:22:33:44:55:66"):
            first = threading.Thread(target=nac.stop, name="sequence")
            first.start()
            self.assertTrue(inside.wait(5),
                            "the first teardown never reached the release")
            second = threading.Thread(target=nac.stop, name="poller")
            second.start()
            time.sleep(0.2)
            may_go.set()
            first.join(5)
            second.join(5)

        # **One release for one lease.** Without the lock both
        # teardowns entered while `_lease_taken` was still True, so
        # `dhclient -r` ran twice against one `-pf` file -- and the
        # second signals whatever pid that file names, which on a
        # tmpfs `/run` after a boot belongs to something else.
        self.assertEqual(
            len(released), 1,
            "the lease was released twice for one lease: %r" % (released,))
        self.assertEqual(
            nac._teardown_left, [],
            "the second teardown found something to undo after the first "
            "had finished, or the two shared one ledger: %r"
            % (nac._teardown_left,))

    def test_the_bridge_is_compared_as_a_device_and_not_as_text(self):
        # `("-o %s" % self.bridge) in line` is a substring test, and
        # measured on a real kernel it reported an operator's rule on
        # `br01` as this rung's residue -- which answers `failed` on a
        # clean teardown, leaves `_installed` True, and makes every
        # later `stop()` bounce the bridge again. `_route_through` five
        # screens away already had the right reader: "`dev br0` and
        # `dev br01` are two devices. Measured."
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = None
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-P POSTROUTING ACCEPT\n"
                    "-A POSTROUTING -o br01 -p tcp -j SNAT "
                    "--to-source 192.0.2.9\n"
                    "-A POSTROUTING -o xbr0 -p udp -j SNAT "
                    "--to-source 192.0.2.9\n"})):
            self.assertEqual(nac._identity_rules_left(), [])

    def test_someone_elses_masquerade_is_not_named_without_an_address(self):
        # The shape is `-j SNAT` **out of this bridge**, not everything
        # in the chain: an operator's MASQUERADE for their own uplink,
        # or a SNAT out of another interface, is not this rung's
        # residue. Claiming it would be the same mistake the ledger
        # exists to avoid, read backwards.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = None
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-P POSTROUTING ACCEPT\n"
                    "-A POSTROUTING -o wlan0 -j MASQUERADE\n"
                    "-A POSTROUTING -o wlan0 -j SNAT --to-source 10.9.9.9\n"
                    "-A POSTROUTING -o br0 -j ACCEPT\n"})):
            self.assertEqual(nac._identity_rules_left(), [])

    def test_empty_chains_leave_nothing_behind(self):
        # The ordinary teardown. A false residue here would make
        # `_stop_the_sequence` answer `failed` for every clean stop.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        with patch.object(nac_mod, "_run", self._chain_reader({
                "ebtables":
                    "Bridge chain: POSTROUTING, entries: 0, policy: ACCEPT\n",
                "iptables": "-P POSTROUTING ACCEPT\n",
                "arptables": "-P OUTPUT ACCEPT\n"})):
            self.assertEqual(nac._identity_rules_left(), [])

    def test_a_chain_naming_someone_else_is_not_this_implants_residue(self):
        # An operator's own MASQUERADE, and a rule for a different host.
        # Flushing these is what the ledger exists to avoid; claiming
        # them as residue would be the same mistake read backwards.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables": "-P POSTROUTING ACCEPT\n"
                            "-A POSTROUTING -o wlan0 -j MASQUERADE\n"
                            "-A POSTROUTING -o br0 -j SNAT "
                            "--to-source 10.20.9.9\n",
                "arptables": "-P OUTPUT ACCEPT\n"
                             "-A OUTPUT -j mangle -o br0 --opcode 1 "
                             "--mangle-mac-s 11:22:33:44:55:66\n"})):
            self.assertEqual(nac._identity_rules_left(), [])

    def test_no_mac_means_the_mac_chains_are_not_read(self):
        """Two kinds of chain, and only one of them has a shape to read.

        Nothing was written under an identity this object does not
        have, and searching for the string "None" would match a chain
        that merely mentions it -- so a MAC chain with no MAC is not
        read at all.

        **The `iptables` chain is**, by shape: `victim_ip` is None
        whenever the ARP window carried no address, and a previous
        process's three SNATs are then the one residue nothing else can
        see. An earlier form of this test required *every* chain to be
        skipped, which is what made that hole invisible.
        """
        from software import nac_bypass as nac_mod

        asked = []
        nac = _make_nac()
        nac.victim_mac = None
        nac.victim_ip = None

        def read(cmd, check=True, timeout=None):
            asked.append(cmd)
            return _completed(stdout="None")

        with patch.object(nac_mod, "_run", read):
            self.assertEqual(nac._identity_rules_left(), [])
        self.assertEqual(
            [cmd for cmd in asked if "iptables" not in cmd], [],
            "a MAC chain was read with no MAC to look for: %r" % (asked,))
        self.assertTrue(
            [cmd for cmd in asked if "iptables -t nat -S" in cmd],
            "the one chain that can be read by shape was skipped, which "
            "is where a previous process's SNATs hide: %r" % (asked,))

    def test_a_tool_that_is_not_installed_claims_nothing(self):
        # `apply_rewrite_rules` runs the same binary, so a rule it could
        # not add is not residue. `_run` raises `FileNotFoundError` for
        # a missing one -- the raise `_run_quiet`'s own docstring is
        # about -- and this must not become a teardown failure.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"

        def missing(cmd, check=True, timeout=None):
            raise FileNotFoundError(2, "No such file or directory",
                                    cmd.split()[0])

        with patch.object(nac_mod, "_run", missing):
            self.assertEqual(nac._identity_rules_left(), [])

    def test_the_hosts_mac_is_matched_whatever_case_the_tool_prints(self):
        # `_discover_downstream_mac` lower-cases what it returns, but a
        # MAC set from configuration or read back from `ip link` need
        # not be, and `arptables` prints what it was given.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "AA:BB:CC:DD:EE:FF"
        with patch.object(nac_mod, "_run", self._chain_reader({
                "arptables": "-A OUTPUT -j mangle -o br0 --opcode 1 "
                             "--mangle-mac-s aa:bb:cc:dd:ee:ff\n"})):
            left = nac._identity_rules_left()
        self.assertEqual(len(left), 1, "%r" % (left,))

    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_carries_a_rule_left_behind_into_what_it_reports(
            self, mock_rq):
        """`_teardown_left` is what `main.py` turns into `failed`.

        A rule the delete could not remove has to reach that list, or
        the one irreversible rung reports `torn-down` over a device
        still rewriting traffic as the host.
        """
        from software import nac_bypass as nac_mod

        mock_rq.return_value = True
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        nac._original_mac = "00:11:22:33:44:55"
        with patch.object(nac_mod, "_run", self._chain_reader({
                "iptables -t nat -S POSTROUTING":
                    "-A POSTROUTING -o br0 -p tcp -j SNAT "
                    "--to-source 10.20.3.57:61000-62000\n"})):
            nac.stop()

        self.assertTrue(
            any("iptables nat POSTROUTING" in left
                for left in nac._teardown_left),
            "a rule still rewriting as the host was not reported: %r"
            % (nac._teardown_left,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_removes_arptables_mangle_specifically(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()

        mock_rq.assert_any_call(
            "arptables -D OUTPUT -o br0 "
            "--opcode request -j mangle --mangle-mac-s de:ad:be:ef:00:01"
        )
        mock_rq.assert_any_call(
            "arptables -D OUTPUT -o br0 "
            "--opcode reply -j mangle --mangle-mac-s de:ad:be:ef:00:01"
        )

        arptables_flush = [
            c for c in mock_rq.call_args_list
            if c[0][0] == "arptables -F"
        ]
        self.assertEqual(len(arptables_flush), 0)

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_nothing_is_installed_until_the_rewrite_rules_are_attempted(
            self, mock_rq, mock_run):
        # The fact rung 4's two teardown callers key on, pinned where the
        # real class is: `victim_mac` cannot answer "is there anything in
        # the tables", because it is set at the top of discovery and
        # `_discover_via_arp` then runs for up to a minute. Keying a
        # teardown on it bounced the bridge through that whole window.
        mock_run.return_value = _completed()
        nac = _make_nac()
        self.assertFalse(nac._rewrite_attempted, "a fresh sequence")

        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        self.assertFalse(nac._rewrite_attempted,
                         "knowing the host's address is not installing "
                         "anything")

        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()
        self.assertTrue(nac._rewrite_attempted)

        # And it survives the teardown, because it is a historical fact:
        # the refused path calls `stop()` itself, and a caller afterwards
        # still has to tell "the bridge refused" from "we never asked".
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()
        self.assertTrue(nac._rewrite_attempted)

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_the_bridge_gets_its_own_address_back_and_not_the_nics(
            self, mock_rq, mock_run):
        # A Linux bridge takes the **lowest** of its enslaved ports'
        # addresses, so the bridge's own address is the downstream NIC's
        # whenever that one is lower -- and `implant_mac` is the
        # *upstream* NIC's, read at the top of discovery. The teardown
        # wrote `implant_mac`, so on such a device it put an address on
        # the bridge that the bridge had never had, and on the rung-4
        # refusal path -- which never changes the MAC at all -- that made
        # the teardown the thing that put a second address on an 802.1X
        # port.
        #
        # The two are *different* here on purpose: every other case in
        # this file sets them equal, which is why a mutation that read
        # `implant_mac` instead of the bridge survived them all.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.implant_mac = "ee:91:1b:08:46:9a"      # the upstream NIC
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        bridge = {"mac": "ae:22:55:f6:65:1b"}      # the downstream NIC's
        mock_rq.side_effect = lambda command, *a, **k: (
            bridge.__setitem__("mac", command.rsplit(" ", 1)[1])
            if command.startswith("ip link set dev br0 address ") else None)

        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: bridge["mac"]):
            self.assertTrue(nac.apply_rewrite_rules())
            self.assertEqual(nac._mac_taken, "ae:22:55:f6:65:1b",
                             "the sequence remembered something other than "
                             "the address the bridge had")
            nac.stop()

        self.assertEqual(bridge["mac"], "ae:22:55:f6:65:1b",
                         "the bridge did not get its own address back")
        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertIn("ip link set dev br0 address ae:22:55:f6:65:1b", ran)
        self.assertEqual(
            [c for c in ran if "address ee:91:1b:08:46:9a" in c], [],
            "the teardown put the upstream NIC's address on the bridge: %r"
            % (ran,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_does_not_touch_a_mac_it_never_changed(self, mock_rq,
                                                        mock_run):
        # It used to. `stop()` wrote `implant_mac` -- the *upstream
        # NIC's* address -- whenever that field was set, and
        # `discover_hosts` sets it at its first line, before the capture
        # that may find nothing. A Linux bridge takes the lowest of its
        # ports' addresses, so on a device whose downstream NIC is the
        # lower one that teardown invented an address the bridge had
        # never had -- and did it on the rung-4 refusal path, which never
        # changes the MAC at all. The teardown was then the thing that
        # put a second address on an 802.1X port.
        #
        # A bridge with its master down does not forward either, so this
        # was the downstream host's network for three commands as well.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"      # discovery got this far
        nac.victim_mac = None                       # and no further
        nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertEqual([c for c in ran if "link set" in c], [],
                         "the teardown re-addressed a bridge it had not "
                         "changed: %r" % (ran,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_gives_back_the_hosts_address_and_route(self, mock_rq,
                                                         mock_run):
        # The *other half* of taking the identity, and `stop()` undid
        # only the first: `configure_network` puts the host's own IP and
        # default route on the bridge, and `ip link set <bridge> down`
        # does not drop an IPv4 address -- so after the teardown whose
        # own line says "bridge transparent" the implant still answered
        # ARP for an authenticated workstation's address under a second
        # MAC and sourced its traffic from it, which is what this
        # project's own page calls a NAC violation.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.9"
        nac.gateway_ip = "10.0.0.254"
        # What `apply_rewrite_rules` records when it changes the bridge's
        # address: the address the *bridge* had, read out of sysfs. Not
        # `implant_mac`, which is the upstream NIC's and need not be the
        # bridge's at all.
        nac._mac_taken = "00:11:22:33:44:55"
        nac.configure_network()
        nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertIn("ip addr replace 10.0.0.9/24 dev br0", ran,
                      "the address was never taken, so this measures "
                      "nothing")
        self.assertIn("ip route del default via 10.0.0.254 dev br0", ran)
        self.assertIn("ip addr del 10.0.0.9/24 dev br0", ran)
        # The route before the address, and both while the bridge still
        # wears the host's MAC: it is given back three commands later.
        self.assertLess(ran.index("ip addr del 10.0.0.9/24 dev br0"),
                        ran.index("ip link set dev br0 address "
                                  "00:11:22:33:44:55"))
        # And **nothing** flushes, on either side: a flush takes an
        # operator's management address with it and the teardown cannot
        # invert one.
        self.assertEqual([c for c in ran if "addr flush" in c], [],
                         "the bridge was flushed: %r" % (ran,))

    # **A transcript of what `ip` really prints**, which is the whole of
    # this fixture: taken from iproute2 6.1 on a real bridge whose port
    # has no carrier -- the state the bridge is in for most of this
    # sequence -- with a policy table, a multipath route, a nexthop
    # object, an RA-derived IPv6 default and an `unreachable` default on
    # it. Two earlier forms of this test were hand-written and each one
    # hid a whole family of unreplayable spec: the first left out `dev`
    # because a `dev`-filtered query does not print it, the second left
    # out `linkdown` and `expires NNNsec`, which the kernel refuses the
    # whole spec for.
    ROUTES_V4 = (
        "default via 172.31.5.1 dev br0 table 100 linkdown \n"
        "10.4.0.0/16 via 172.31.5.1 dev br0 table 100 linkdown \n"
        "default via 172.31.5.1 dev br0 metric 100 linkdown \n"
        "10.55.0.0/16 \n"
        "\tnexthop via 172.31.5.1 dev br0 weight 1 linkdown \n"
        "\tnexthop via 10.200.0.2 dev dummy0 weight 1 \n"
        "10.66.0.0/16 nhid 5 via 172.31.5.1 dev br0 linkdown \n"
        "10.88.0.0/16 via 172.31.5.254 dev br0 linkdown \n"
        "unreachable default \n"
        "10.99.0.0/16 via 10.100.0.1 dev br0.100 linkdown \n"
        "10.222.0.0/16 via 10.200.0.1 dev br0.100.200 linkdown \n"
        "10.12.0.0/16 via 10.11.0.1 dev br01 \n"
        "default via 10.11.0.1 dev br01 table 200 \n"
        "10.200.0.0/24 dev dummy0 proto kernel scope link src 10.200.0.1 \n"
        "10.201.0.0/16 via 10.200.0.2 dev dummy0 \n"
        "172.31.5.0/24 dev br0 proto kernel scope link src 172.31.5.9 "
        "linkdown \n"
        "172.31.6.0/24 dev br0 scope link linkdown \n"
        "local 172.31.5.9 dev br0 table local proto kernel scope host "
        "src 172.31.5.9 \n"
        "broadcast 172.31.5.255 dev br0 table local proto kernel scope link "
        "src 172.31.5.9 linkdown \n")
    # What `ip -o link show` prints for the devices above: a VLAN child
    # of the bridge announces its parent as `br0.100@br0`, which is the
    # kernel's own statement of parentage -- and `br01` is a bridge of
    # its own, which `" dev br0" in spec` would have read as the
    # bridge's. Measured: the child's routes are destroyed by the bounce
    # and `br01`'s are not.
    LINKS = (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state "
        "UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback\n"
        "3: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue "
        "state UP mode DEFAULT group default qlen 1000\\    link/ether\n"
        "4: br01: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue "
        "state UP mode DEFAULT group default qlen 1000\\    link/ether\n"
        "5: dummy0: <BROADCAST,NOARP,UP,LOWER_UP> mtu 1500 qdisc noqueue "
        "state UNKNOWN mode DEFAULT group default qlen 1000\\    link/ether\n"
        "6: br0.100@br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc "
        "noqueue state UP mode DEFAULT group default qlen 1000\\"
        "    link/ether\n"
        # A VLAN of a VLAN: its parent is the child, not the bridge, and
        # the whole stack goes down with the bridge -- measured, the
        # grandchild's routes are gone after the bounce.
        "7: br0.100.200@br0.100: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 "
        "qdisc noqueue state UP mode DEFAULT group default qlen 1000\\"
        "    link/ether\n")
    ROUTES_V6 = (
        "fd00:44::/64 via fd00:5::1 dev br0 table 100 metric 1024 linkdown "
        "pref medium\n"
        "fd00:5::/64 dev br0 proto kernel metric 256 linkdown pref medium\n"
        "fd00:99::/64 via fd00:5::1 dev br0 metric 1024 linkdown "
        "expires 598sec pref medium\n"
        "fd00:51::/64 via fd00:100::1 dev br0.100 metric 1024 linkdown "
        "pref medium\n"
        # Read in the last second of its lifetime: `expires 0` installs a
        # route with **no** lifetime at all, measured, so this one comes
        # back with the second it had.
        "fd00:52::/64 via fd00:5::1 dev br0 metric 1024 linkdown "
        "expires 0sec pref medium\n"
        "default via fd00:5::1 dev br0 proto ra metric 1024 linkdown "
        "expires 1798sec hoplimit 64 pref medium\n"
        "fe80::/64 dev br0 proto kernel metric 256 linkdown pref medium\n"
        "local ::1 dev lo table local proto kernel metric 0 pref medium\n"
        "multicast ff00::/8 dev br0 table local proto kernel metric 256 "
        "linkdown pref medium\n")
    # And what the reader must keep out of it, in reading order. Every
    # one of these was replayed against the kernel it was read from --
    # `0 of 9 refused`, with the two tables, the multipath legs, the
    # IPv6 lifetimes and the metric all intact.
    ROUTES_KEPT = [
        ("", "default via 172.31.5.1 dev br0 table 100"),
        ("", "10.4.0.0/16 via 172.31.5.1 dev br0 table 100"),
        ("", "default via 172.31.5.1 dev br0 metric 100"),
        ("", "10.55.0.0/16 nexthop via 172.31.5.1 dev br0 weight 1 "
             "nexthop via 10.200.0.2 dev dummy0 weight 1"),
        ("", "10.88.0.0/16 via 172.31.5.254 dev br0"),
        ("", "unreachable default"),
        ("", "10.99.0.0/16 via 10.100.0.1 dev br0.100"),
        ("", "10.222.0.0/16 via 10.200.0.1 dev br0.100.200"),
        ("", "172.31.6.0/24 dev br0 scope link"),
        ("-6", "fd00:44::/64 via fd00:5::1 dev br0 table 100 metric 1024 "
               "pref medium"),
        ("-6", "fd00:99::/64 via fd00:5::1 dev br0 metric 1024 expires 598 "
               "pref medium"),
        ("-6", "fd00:51::/64 via fd00:100::1 dev br0.100 metric 1024 "
               "pref medium"),
        ("-6", "fd00:52::/64 via fd00:5::1 dev br0 metric 1024 expires 1 "
               "pref medium"),
        ("-6", "default via fd00:5::1 dev br0 proto ra metric 1024 "
               "expires 1798 hoplimit 64 pref medium"),
    ]

    def _route_answers(self, command, *_args, **_kwargs):
        if command == "ip -4 route show table all":
            return _completed(stdout=self.ROUTES_V4)
        if command == "ip -6 route show table all":
            return _completed(stdout=self.ROUTES_V6)
        if command == "ip -o link show":
            return _completed(stdout=self.LINKS)
        return _completed()

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_every_route_through_the_bridge_is_kept_and_put_back(
            self, mock_rq, mock_run):
        # `ip link set <bridge> down` deletes **every** route whose
        # device is the bridge, in **every** table and of either family
        # -- not only the default one `ip route replace` takes. So a
        # static route, a policy table and every global IPv6 address
        # through the bridge were destroyed by a rung-4 attempt,
        # including on the refusal path, and again at every boot because
        # the restore re-runs the sequence. A device managed over `br0`
        # is what `configs/raccoon.yaml` describes.
        mock_run.side_effect = self._route_answers
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.9"
        nac.gateway_ip = "10.0.0.254"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())

        # The connected routes are **not** kept: the kernel re-adds them
        # when the address comes back, and replaying one would be a
        # second writer of something nothing deleted. Nor is the route
        # through `dummy0`, nor `br01`'s -- a bridge of its own whose
        # name starts with the bridge's, measured as surviving the
        # bounce -- and nor is a **policy table's** default route
        # through it: `ip route replace default` takes the main table's,
        # and only that one. The VLAN child's **is** kept: `br0.100`
        # goes down with its parent and its routes go with it.
        self.assertEqual(nac._route_displaced, self.ROUTES_KEPT)

        nac.configure_network()
        nac.stop()

        replayed = [call[0][0] for call in mock_run.call_args_list
                    if "route replace" in call[0][0]]
        for flag, route in self.ROUTES_KEPT:
            command = ("ip %sroute replace %s"
                       % (flag + " " if flag else "", route))
            with self.subTest(route=route):
                self.assertIn(command, replayed)
        # And the replay goes through the reader that **sees the exit
        # status**, not `_run_quiet`, which swallows it: two families of
        # unreplayable spec went out under a log line saying the bridge
        # was transparent again.
        quiet = [call[0][0] for call in mock_rq.call_args_list]
        self.assertEqual(
            [c for c in quiet
             if any(route in c for _flag, route in self.ROUTES_KEPT)], [],
            "a displaced route was replayed through the call that cannot "
            "fail: %r" % (quiet,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_route_the_kernel_refuses_is_said_out_loud(self, mock_rq,
                                                         mock_run):
        # The promise this function makes is that a route it cannot put
        # back is not one it claims to have kept -- and the printer it
        # reads is nobody here's. `linkdown` and `expires NNNsec` were
        # both refused for the whole of two review rounds while the
        # teardown logged that the bridge was transparent again. So the
        # kernel's own answer is read, and a refusal is a warning naming
        # the route and what `ip` said.
        def answers(command, *_args, **_kwargs):
            if command == "ip -4 route show table all":
                return _completed(
                    stdout="default via 172.31.5.1 dev br0 metric 100 \n")
            if "route replace" in command:
                return _completed(
                    stderr="Error: either \"to\" is duplicate, or "
                           "\"nonsense\" is a garbage.\n", rc=255)
            return _completed()

        mock_run.side_effect = answers
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())

        with self.assertLogs("raccoon.nac", level="WARNING") as logs:
            nac.stop()
        said = "\n".join(logs.output)
        self.assertIn("could not put the route", said)
        self.assertIn("default via 172.31.5.1 dev br0 metric 100", said)
        self.assertIn("is a garbage", said,
                      "the kernel's own answer is what an operator needs: %r"
                      % (said,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_multipath_route_is_assembled_rather_than_given_up_on(
            self, mock_rq, mock_run):
        # `ip route show` prints a multipath route as a head line and one
        # tab-indented `nexthop ...` line per leg, and neither half on
        # its own is a spec `ip route replace` takes -- the head answers
        # "No such device". Joined, they are: measured. An earlier form
        # of this declined the route and logged that it could not be put
        # back, which was true of that form and not of the kernel.
        def answers(command, *_args, **_kwargs):
            if command == "ip -4 route show table all":
                return _completed(
                    stdout="default proto static \n"
                           "\tnexthop via 10.0.0.1 dev br0 weight 1 \n"
                           "\tnexthop via 10.0.0.2 dev br0 weight 1 \n")
            return _completed()

        mock_run.side_effect = answers
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())

        self.assertEqual(
            nac._route_displaced,
            [("", "default proto static nexthop via 10.0.0.1 dev br0 "
                  "weight 1 nexthop via 10.0.0.2 dev br0 weight 1")],
            "a multipath route was dropped, or its legs were kept as "
            "routes of their own: %r" % (nac._route_displaced,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_route_through_a_nexthop_object_is_said_out_loud(
            self, mock_rq, mock_run):
        # `nhid 5 via 10.0.0.1 dev br0` is how `ip` prints a route
        # through an `ip nexthop` object, and `ip route replace` answers
        # "Nexthop specification and nexthop id are mutually exclusive"
        # to it. The object does not survive the bounce either --
        # measured -- so there is nothing a restored route could point
        # at, and this is a route the teardown genuinely cannot put
        # back. It says so.
        def answers(command, *_args, **_kwargs):
            if command == "ip -4 route show table all":
                return _completed(
                    stdout="10.66.0.0/16 nhid 5 via 10.0.0.1 dev br0 \n")
            return _completed()

        mock_run.side_effect = answers
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            with self.assertLogs("raccoon.nac",
                                 level="WARNING") as logs:
                self.assertTrue(nac.apply_rewrite_rules())

        self.assertEqual(nac._route_displaced, [])
        said = "\n".join(logs.output)
        self.assertIn("cannot put back", said)
        self.assertIn("nexthop", said)

    @patch("software.nac_bypass._keep_addr_write")
    @patch("software.nac_bypass._keep_addr_read")
    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_the_bridges_ipv6_addresses_survive_the_bounce(
            self, mock_rq, mock_run, mock_read, mock_write):
        # `keep_addr_on_down` defaults to 0, so one `ip link set <bridge>
        # down` drops every global IPv6 address on it -- measured on a
        # real kernel. Raised for the length of the sequence and put back
        # to **what it was**, not to the default: an operator who had
        # already turned it on is not asking a teardown to turn it off.
        #
        # **And on the bridge's children as well**, which is the same
        # kernel fact one device over and was the half this missed: a
        # VLAN interface on the bridge goes down with its parent, so one
        # rung-4 attempt -- including a refused one -- destroyed
        # `br0.100`'s global address and its connected route with nothing
        # able to put either back. Measured both ways: with the setting
        # raised on the child, the address and the route survive. The
        # route ledger beside this line was taught the parent/child
        # distinction a round earlier and this line was not: three cells
        # of {bridge, child} x {IPv4, IPv6} were swept and the fourth was
        # the broken one.
        ran = []

        def quiet(command, *_args, **_kwargs):
            ran.append(command)
            return True

        def answers(command, *_args, **_kwargs):
            ran.append(command)
            if command == "ip -o link show":
                return _completed(stdout=self.LINKS)
            return _completed()

        mock_rq.side_effect = quiet
        mock_run.side_effect = answers
        mock_read.side_effect = lambda device: {"br0": "2",
                                                "br0.100": "0"}.get(device)
        mock_write.side_effect = lambda device, value: ran.append(
            "keep_addr_on_down %s=%s" % (device, value)) or True
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())
        for device in ("br0", "br0.100"):
            raised = "keep_addr_on_down %s=1" % device
            with self.subTest(device=device):
                self.assertIn(raised, ran)
                self.assertLess(ran.index(raised),
                                ran.index("ip link set br0 down"),
                                "the addresses were already gone: %r"
                                % (ran,))

        nac.stop()

        # Each back to its own prior value, which is not the same number
        # for the two of them.
        self.assertIn("keep_addr_on_down br0=2", ran,
                      "the teardown left its own setting behind: %r" % (ran,))
        self.assertIn("keep_addr_on_down br0.100=0", ran,
                      "the child was left with the teardown's own setting: "
                      "%r" % (ran,))

    @patch("software.nac_bypass._keep_addr_write")
    @patch("software.nac_bypass._keep_addr_read")
    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_restore_that_could_not_be_written_is_said_out_loud(
            self, mock_rq, mock_run, mock_read, mock_write):
        # The sibling of the raise side, which reads the same answer: a
        # restore that fails leaves the operator's `keep_addr_on_down`
        # at this teardown's own 1, on the bridge and every child,
        # permanently and silently.
        mock_run.side_effect = lambda command, *a, **k: _completed(
            stdout=self.LINKS if command == "ip -o link show" else "")
        mock_read.side_effect = lambda device: "0"
        mock_write.side_effect = lambda device, value: value == "1"
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())

        with self.assertLogs("raccoon.nac", level="WARNING") as logs:
            nac.stop()
        said = "\n".join(logs.output)
        self.assertIn("could not be put back", said)
        self.assertIn("keep_addr_on_down", said)

    def test_a_command_that_cannot_run_is_not_a_raise(self):
        # `_run_quiet`'s docstring says "Never raises." and it caught
        # `TimeoutExpired` only -- so a missing binary came out of it as
        # `FileNotFoundError`. It is called thirty times through the
        # teardown, and `_go_live()` is the last of them: a raise in
        # between leaves this implant's own output dropped on both
        # interfaces for good. The project's own first-boot check does
        # not look for `arptables`, which this sequence requires.
        from software import nac_bypass

        def missing(*_args, **_kwargs):
            raise FileNotFoundError(2, "No such file or directory",
                                    "ebtables")

        with patch.object(nac_bypass, "_run", missing):
            self.assertFalse(nac_bypass._run_quiet("ebtables -t nat -F"))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_teardown_whose_eapol_rules_fail_still_lets_this_implant_out(
            self, mock_rq, mock_run):
        # `enable_eapol_forwarding` calls `_run` directly, which raises
        # when the binary is missing, and `_go_live()` is **after** it:
        # that is the line that takes `_go_silent`'s four OUTPUT DROPs
        # back off, so a raise there leaves this implant unable to send
        # anything on either interface, for good, by the teardown that
        # was meant to put it back.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"
        nac._installed = True
        with patch.object(type(nac), "enable_eapol_forwarding",
                          lambda _self: (_ for _ in ()).throw(
                              OSError("ebtables is not here"))):
            nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        for undone in ("iptables -D OUTPUT -o eth0 -j DROP",
                       "iptables -D OUTPUT -o eth1 -j DROP",
                       "arptables -D OUTPUT -o eth0 -j DROP",
                       "arptables -D OUTPUT -o eth1 -j DROP"):
            with self.subTest(command=undone):
                self.assertIn(undone, ran,
                              "this implant's own output is still dropped "
                              "after the teardown: %r" % (ran,))
        self.assertFalse(nac._installed)

    def test_a_setting_that_could_not_be_raised_is_said_out_loud(self):
        # If the write did not land, the bounce **will** drop that
        # device's global IPv6 addresses and nothing in this teardown can
        # put them back: the connected route is deliberately not in the
        # route ledger, on the ground that the kernel re-adds it when the
        # address comes back. An operator who finds an address missing
        # needs this line to know why, so the write's answer is read.
        from software import nac_bypass

        with patch.object(nac_bypass, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_bypass, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_bypass, "_keep_addr_read",
                             lambda device: "0"), \
                patch.object(nac_bypass, "_keep_addr_write",
                             lambda device, value: False), \
                patch("builtins.open", _kernel_files()):
            nac = _make_nac()
            nac.victim_mac = "aa:bb:cc:dd:ee:ff"
            with patch.object(type(nac), "_bridge_mac",
                              lambda _self: "aa:bb:cc:dd:ee:ff"):
                with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                    self.assertTrue(nac.apply_rewrite_rules())

        said = "\n".join(logs.output)
        self.assertIn("keep_addr_on_down", said)
        self.assertIn("cannot put them back", said)

    def test_a_devices_setting_is_a_path_and_not_a_sysctl_name(self):
        # A device name can carry a dot, and `sysctl` translates every
        # dot in a name to a `/`: `sysctl -w
        # net.ipv6.conf.br0.100.keep_addr_on_down=1` looks for
        # `/proc/sys/net/ipv6/conf/br0/100/keep_addr_on_down` and answers
        # "cannot stat" with exit 1 -- measured. A VLAN interface on the
        # bridge is exactly the device this setting exists for, so the
        # dotted form silently did nothing on the one case it was added
        # for.
        from software import nac_bypass

        self.assertEqual(nac_bypass._keep_addr_path("br0.100"),
                         "/proc/sys/net/ipv6/conf/br0.100/keep_addr_on_down")
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        path = os.path.join(root, "keep_addr_on_down")
        with patch.object(nac_bypass, "_keep_addr_path",
                          lambda device: path):
            # A file that is not there is a **device that is gone**, and
            # not "a setting that could not be read": `stop()` treats
            # the two differently, so the reader has to.
            self.assertEqual(nac_bypass._keep_addr_read("br0.100"),
                             nac_bypass._GONE,
                             "a missing file is a device that is gone")
            self.assertTrue(nac_bypass._keep_addr_write("br0.100", "1"))
            self.assertEqual(nac_bypass._keep_addr_read("br0.100"), "1")
        # And a path nothing can write answers False rather than raising:
        # this runs on a thread `stop()` can only ask to finish.
        with patch.object(nac_bypass, "_keep_addr_path",
                          lambda device: os.path.join(root, "no", "such")):
            self.assertFalse(nac_bypass._keep_addr_write("br0.100", "1"))
            self.assertEqual(nac_bypass._keep_addr_read("br0.100"),
                             nac_bypass._GONE)

    def test_a_setting_that_exists_and_cannot_be_read_is_not_gone(self):
        # **The distinction `stop()` depends on.** One `None` for every
        # `OSError` meant a device that is *present* but momentarily
        # unreadable -- `EACCES` under `ProtectKernelTunables`, `EINTR`,
        # an I/O error -- was dropped from the teardown's ledger exactly
        # like a device that had been removed. It may still be carrying
        # this rung's `keep_addr_on_down=1`, so the teardown then
        # answered "torn down" over a setting it had written and left:
        # the same lie the ledger exists to prevent, narrowed to a
        # smaller input class rather than removed.
        from software import nac_bypass

        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        path = os.path.join(root, "keep_addr_on_down")
        with open(path, "w") as handle:
            handle.write("1\n")

        real = open

        def refuses(name, *args, **kwargs):
            if name == path:
                raise PermissionError(13, "Permission denied")
            return real(name, *args, **kwargs)

        with patch.object(nac_bypass, "_keep_addr_path",
                          lambda device: path), \
                patch("builtins.open", refuses):
            self.assertIsNone(
                nac_bypass._keep_addr_read("br0.100"),
                "a device that is there but unreadable is not gone")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_the_dhcp_arm_configures_what_the_lease_names(self, mock_rq,
                                                          mock_run):
        # With `-sf /bin/true` the client installs nothing -- that script
        # is what used to do it, and it is also what answers a *release*
        # with `ip -4 addr flush dev <iface>`, every address on the
        # bridge. So the lease is read and the address and route are
        # installed by hand, exactly as the radio rung does it; and
        # `stop()` can then delete precisely what went on.
        import tempfile

        mock_run.return_value = _completed()
        lease = os.path.join(tempfile.mkdtemp(), "nac.leases")
        with open(lease, "w") as handle:
            handle.write("lease {\n  interface \"br0\";\n"
                         "  fixed-address 10.0.0.77;\n"
                         "  option subnet-mask 255.255.255.0;\n"
                         "  option routers 10.0.0.254;\n}\n")
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"      # the MAC, and no
        nac.victim_ip = None                      # addresses: the DHCP arm
        nac.gateway_ip = None

        with patch("software.nac_bypass._NAC_DHCP_LEASE", lease):
            nac.configure_network()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertIn("ip addr replace 10.0.0.77/24 dev br0", ran,
                      "the lease was not read: %r" % (ran,))
        self.assertIn("ip route replace default via 10.0.0.254 dev br0", ran)
        self.assertEqual(nac._address_taken, "10.0.0.77/24")
        self.assertEqual(nac._route_taken, "10.0.0.254")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_a_client_that_obtained_nothing_configures_nothing(
            self, mock_rq, mock_run):
        # The lease file outlives a unit restart -- `/run` is cleared by a
        # reboot, and `raccoon-implant.service` restarts always with the
        # rung-4 restore re-running this sequence at every start -- and
        # `dhclient -r` leaves its record in place, address and router
        # included. So a *failed* acquire read the previous run's lease
        # and installed an address the server believes is free, on an
        # 802.1X port, under the host's MAC; then pointed the device's
        # only default route at a gateway it had just spent sixty seconds
        # failing to reach.
        import tempfile

        mock_run.return_value = _completed()
        lease = os.path.join(tempfile.mkdtemp(), "stale.leases")
        with open(lease, "w") as handle:
            handle.write("lease {\n  fixed-address 10.90.0.100;\n"
                         "  option subnet-mask 255.255.252.0;\n"
                         "  option routers 10.90.0.1;\n}\n")
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = nac.gateway_ip = None
        # What `dhclient -1` answers when it obtains nothing: exit 2,
        # which `_run_quiet` reports as False.
        mock_rq.return_value = False

        with patch("software.nac_bypass._NAC_DHCP_LEASE", lease):
            nac.configure_network()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertTrue([c for c in ran if c.startswith("dhclient -1")],
                        "the acquire never ran: %r" % (ran,))
        self.assertEqual([c for c in ran if "addr replace" in c
                          or "route replace" in c], [],
                         "a previous run's lease was installed: %r" % (ran,))
        self.assertIsNone(nac._address_taken)
        self.assertIsNone(nac._route_taken)
        self.assertFalse(nac._lease_taken,
                         "the teardown will release a lease this run never "
                         "took")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_a_dhcp_arm_whose_lease_says_nothing_configures_nothing(
            self, mock_rq, mock_run):
        # And it says so: the identity is taken and nothing can leave
        # under it, which is a state an operator has to be able to read
        # out of the log rather than infer from silence.
        import tempfile

        mock_run.return_value = _completed()
        lease = os.path.join(tempfile.mkdtemp(), "empty.leases")
        with open(lease, "w") as handle:
            handle.write("lease {\n}\n")
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = nac.gateway_ip = None

        with patch("software.nac_bypass._NAC_DHCP_LEASE", lease):
            nac.configure_network()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertEqual([c for c in ran if "addr replace" in c
                          or "route replace" in c], [], ran)
        self.assertIsNone(nac._address_taken)
        self.assertIsNone(nac._route_taken)

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_puts_back_the_default_route_it_displaced(self, mock_rq,
                                                           mock_run):
        # `ip route replace default` deletes whatever default route the
        # main table held -- this implant's own way off the box -- and the
        # teardown deleted only the route it had added, so the device was
        # left with none at all: "the predecessor design's hardest
        # anti-goal", reached by the teardown. `add` instead is not the
        # answer either: it fails with "File exists", and then nothing
        # leaves under the identity the rung just took.
        route = "default via 192.168.77.1 dev br0 proto dhcp metric 100"
        # Two different answers, because the two reads see two different
        # tables: the bridge's own default route is gone by the time
        # `configure_network` looks -- `ip link set <bridge> down` took
        # it -- and what is left is the route through another interface.
        # Both have to be kept, so the second read extends the first
        # rather than replacing it.
        other = "default via 172.17.0.1 dev eth0"
        answers = [route + "\n", other + "\n"]
        # **One ordered record of both callers.** The replay reads the
        # kernel's exit status, so it goes through `_run`, while the
        # bridge bounce around it goes through `_run_quiet` -- and the
        # order of the two is this test's property. Two `call_args_list`s
        # cannot be compared for order at all.
        ran = []

        def ran_quiet(command, *_args, **_kwargs):
            ran.append(command)
            return True

        def ran_run(command, *_args, **_kwargs):
            ran.append(command)
            # Keyed on the command, because `stop()` also runs
            # `enable_eapol_forwarding` through `_run`, and the read asks
            # for every route in every table of each family. Only the
            # IPv4 one answers here, so the test says which route it is
            # about.
            if command == "ip -4 route show table all":
                return _completed(stdout=answers.pop(0) if answers else "")
            return _completed()

        mock_rq.side_effect = ran_quiet
        mock_run.side_effect = ran_run
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.9"
        nac.gateway_ip = "10.0.0.254"
        # Through the real `apply_rewrite_rules`, because **that** is
        # where the route has to be read: `ip link set <bridge> down`
        # deletes every route through the bridge, so reading it in
        # `configure_network` three commands later caught an unrelated
        # route through another interface and left the device with no way
        # off the box.
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            self.assertTrue(nac.apply_rewrite_rules())
        self.assertEqual(nac._route_displaced, [("", route)],
                         "the route that was there was not read before the "
                         "bridge went down")
        nac.configure_network()
        self.assertEqual(nac._route_displaced, [("", route), ("", other)],
                         "the second read replaced the first instead of "
                         "adding to it")
        # Only the teardown's commands for the ordering below: the take
        # ran `ip link set br0 up` of its own, so an `index()` over the
        # whole list found *that* one and the ordering assertion was
        # vacuous -- a review mutated the restore back to before the
        # bounce and this test stayed green.
        before_stop = len(ran)
        nac.stop()

        teardown = ran[before_stop:]
        self.assertLess(teardown.index("ip link set br0 up"),
                        teardown.index("ip route replace " + route),
                        "the route was restored before the teardown's own "
                        "bridge bounce, which deletes every route through "
                        "the bridge: %r" % (teardown,))
        self.assertIn("ip route del default via 10.0.0.254 dev br0", ran)
        self.assertIn("ip route replace " + other, ran)
        self.assertIn("ip route replace " + route, ran,
                      "the displaced default route was not put back: %r"
                      % (ran,))
        self.assertLess(ran.index("ip route del default via 10.0.0.254 "
                                  "dev br0"),
                        ran.index("ip route replace " + route),
                        "the old route was restored before the new one was "
                        "deleted, so the delete took the restored one")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_ends_the_lease_it_took_as_the_host(self, mock_rq,
                                                     mock_run):
        # The DHCP arm, which discovery reaches when it learned the MAC
        # and not the addresses. `-nw` detaches, so this is a daemon
        # holding a lease taken under the host's MAC: nothing stopped it,
        # so it renewed for the life of the device, and its default
        # script had installed a default route and rewritten
        # /etc/resolv.conf.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac._mac_taken = "00:11:22:33:44:55"
        nac.configure_network()
        self.assertTrue(nac._lease_taken, "this is the static arm, not the "
                                          "DHCP one")
        nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        taken = ("dhclient -1 -cf /dev/null -sf /bin/true "
                "-pf /run/raccoon-nac.pid "
                 "-lf /run/raccoon-nac.leases br0")
        released = ("dhclient -r -cf /dev/null -sf /bin/true "
                "-pf /run/raccoon-nac.pid "
                    "-lf /run/raccoon-nac.leases br0")
        self.assertIn(taken, ran)
        # Released through **this** client's own pid file, or the release
        # ends whichever client wrote dhclient's default one -- the radio
        # rung's, when that rung has run since.
        self.assertIn(released, ran)
        self.assertLess(ran.index(released),
                        ran.index("ip link set dev br0 address "
                                  "00:11:22:33:44:55"),
                        "the lease was released after the bridge gave the "
                        "host's address back, so it came from the wrong one")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_a_teardown_with_no_address_taken_removes_none(self, mock_rq,
                                                           mock_run):
        # The other direction, so the teardown cannot become "delete
        # something always": a sequence that never reached
        # `configure_network` has no address to give back, and a guessed
        # `ip addr del` would remove one this implant never added.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        nac.victim_ip = "10.0.0.9"          # discovered, never configured
        nac.gateway_ip = "10.0.0.254"
        nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        self.assertEqual([c for c in ran if "addr del" in c or "route del" in c
                          or "dhclient" in c], [],
                         "the teardown removed what it never added: %r"
                         % (ran,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_the_eapol_rule_is_not_appended_twice(self, mock_rq, mock_run):
        # The delete beside the append names a *different* rule -- it
        # removes a `-j DROP` and this appends a `-j ACCEPT` -- so
        # nothing ever took the ACCEPT out again. This method runs at the
        # first line of the sequence and at the end of every `stop()`,
        # and the way out's rung 4 re-runs the sequence at every boot of
        # a device whose identity it took: the rule set grew for ever, on
        # the bridge's own forwarding path, and `ebtables -L` on a
        # recovered device counted the implant's reboots.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.enable_eapol_forwarding()
        nac.enable_eapol_forwarding()

        quiet = [call[0][0] for call in mock_rq.call_args_list]
        appended = [call[0][0] for call in mock_run.call_args_list]
        rule = "ebtables -t filter -%s FORWARD -d 01:80:c2:00:00:03 -j ACCEPT"
        self.assertEqual(len([c for c in appended if c == rule % "A"]), 2,
                         "this case needs two runs of the phase")
        self.assertEqual(len([c for c in quiet if c == rule % "D"]), 2,
                         "the appended ACCEPT is never deleted, so each run "
                         "leaves one more behind: %r" % (quiet,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_lets_this_implants_own_traffic_out_again(self, mock_rq,
                                                           mock_run):
        # `_go_silent`'s four OUTPUT DROPs are in the **filter** tables
        # and `stop()` flushes `-t nat`, a different table -- so every
        # caller of `stop()` that was not `apply_rewrite_rules`' own
        # refusal left them behind: an implant whose own output was
        # dropped on both interfaces, for good, by the teardown that was
        # meant to put it back. The way out's rung-4 teardown is such a
        # caller, which is how this was found.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        nac._go_silent()
        nac.stop()

        ran = [call[0][0] for call in mock_rq.call_args_list]
        for table, iface in (("arptables", "eth0"), ("arptables", "eth1"),
                             ("iptables", "eth0"), ("iptables", "eth1")):
            rule = "%s -%%s OUTPUT -o %s -j DROP" % (table, iface)
            with self.subTest(drop="%s %s" % (table, iface)):
                self.assertIn(rule % "A", ran)
                self.assertIn(rule % "D", ran)
        # And last of all, which is round eleven's ruling: output stays
        # dropped while the bridge is still wearing the host's address,
        # and the restore of this implant's own MAC is above.
        self.assertTrue(
            all(" -D OUTPUT " in command and command.endswith("-j DROP")
                for command in ran[-4:]),
            "the drops did not come off last: %r" % (ran[-4:],))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_a_setting_written_blind_is_named_and_not_put_back(
            self, mock_rq, mock_run):
        """`_keep_addr_read` answers three things and the ledger stored two.

        Its own docstring says why: "every other `OSError` -- `EACCES`
        under `ProtectKernelTunables`, `EINTR`, an I/O error -- is a
        device that does exist and **whose setting this rung may still
        be holding at 1**. The caller cannot tell those apart from one
        `None`, and `stop()` has to." `_GONE` was added for exactly
        that, and only the *second* read used it: at apply time both
        causes became `None`, and `stop()` opens with `if was is None:
        continue`, so a present-but-unreadable device was dropped with
        no write-back and nothing in `_teardown_left`.

        The discriminator is the **write**: if it landed, this rung's
        `1` is on that device whatever the read could see. The original
        value is not knowable, so it is named as residue rather than
        guessed at 0 -- the kernel's default is 0 and an operator who
        had set 1 is not asking a teardown to level it.
        """
        from software import nac_bypass as nac_mod

        mock_run.return_value = _completed()
        mock_rq.return_value = True
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"

        # A device that is there -- so not `_GONE` -- and whose setting
        # cannot be read, while the write lands.
        with patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0", "br0.100"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _self: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()
            self.assertEqual(nac._keep_addr_blind, {"br0", "br0.100"})
            nac.stop()

        named = "; ".join(nac._teardown_left)
        for device in ("br0", "br0.100"):
            with self.subTest(device=device):
                self.assertIn(device, named,
                              "a keep_addr_on_down this rung wrote and "
                              "cannot put back is not in what the teardown "
                              "reports: %r" % (nac._teardown_left,))
        self.assertEqual(nac._phase, "failed",
                         "`status` reads this phase, and it said the "
                         "teardown finished")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_a_write_that_did_not_land_leaves_nothing_to_name(
            self, mock_rq, mock_run):
        # The realistic shape of an unreadable sysctl: the same file
        # backs both, so a read that fails is usually a write that
        # fails -- and then this rung's `1` is *not* on the device and
        # there is nothing for the teardown to be unable to put back.
        # The warning about the bounce dropping that device's addresses
        # is the right answer there, and it already existed.
        from software import nac_bypass as nac_mod

        mock_run.return_value = _completed()
        mock_rq.return_value = True
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"

        with patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: False), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _self: "aa:bb:cc:dd:ee:ff"):
            with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                nac.apply_rewrite_rules()
            self.assertEqual(nac._keep_addr_blind, set(),
                             "a setting nothing wrote was recorded as this "
                             "rung's")
            nac.stop()

        self.assertEqual(nac._teardown_left, [])
        self.assertIn("could not be set", " ".join(logs.output))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_a_blind_setting_is_still_named_by_a_second_stop(
            self, mock_rq, mock_run):
        # The setting is on the device and its original value stays
        # unknowable, so a later stop has to go on naming it -- which is
        # what `_teardown_left`'s own line promises ("the fields naming
        # them are kept, so a later stop can try again"). And the set
        # must not grow across climbs, or `status` would report the same
        # device several times.
        from software import nac_bypass as nac_mod

        mock_run.return_value = _completed()
        mock_rq.return_value = True
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"

        with patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _self: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()
            nac.stop()
            first = list(nac._teardown_left)
            nac.apply_rewrite_rules()
            nac.stop()

        self.assertEqual(nac._keep_addr_blind, {"br0"},
                         "the blind set grew or was cleared across two "
                         "climbs: %r" % (nac._keep_addr_blind,))
        self.assertEqual(nac._teardown_left, first,
                         "a second stop reports a different set of "
                         "residues for the same device")
        self.assertEqual(nac._phase, "failed")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    def test_a_device_that_vanished_is_still_not_residue(
            self, mock_rq, mock_run):
        # The other side of the same distinction, which `_GONE` exists
        # for: a VLAN child an operator or `systemd-networkd` removed
        # between the apply and the stop carries nothing of this rung's,
        # and claiming it made every later stop answer "failed" about a
        # device nobody can see.
        from software import nac_bypass as nac_mod

        mock_run.return_value = _completed()
        mock_rq.return_value = True
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"

        readings = iter([None, nac_mod._GONE])
        with patch.object(nac_mod, "_keep_addr_read",
                          lambda _d: next(readings, nac_mod._GONE)), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_bridge_devices",
                             lambda _b: ["br0"]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _self: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()
            self.assertEqual(nac._keep_addr_blind, {"br0"})
            nac.stop()

        self.assertEqual(nac._teardown_left, [],
                         "a device that is gone was reported as carrying "
                         "this rung's setting")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_clears_the_present_tense_flag(self, mock_rq, mock_run):
        # The teardown's gate, and why it is not `_rewrite_attempted`:
        # that one is the historical fact the rung-4 record is keyed on
        # and stays true after the sequence has torn itself down, so a
        # teardown keyed on it ran a second time on empty tables -- which
        # takes the bridge down and back up under a host that is using
        # it.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "00:11:22:33:44:55"
        with patch.object(type(nac), "_bridge_mac",
                          lambda _self: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()
        self.assertTrue(nac._installed)

        nac.stop()
        self.assertFalse(nac._installed, "a second teardown would run")
        self.assertTrue(nac._rewrite_attempted,
                        "the historical fact was cleared with it")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_clears_running_before_anything_else(self, mock_rq,
                                                      mock_run):
        # What makes `stop()` effective against a sequence mid-flight,
        # and what the way out's deadline relies on when it clears the
        # flag without calling the teardown: `_run_sequence` reads
        # `_running` twice and the second read is after discovery.
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac._running = True
        seen = []
        mock_rq.side_effect = lambda *a, **k: seen.append(nac._running)
        nac.stop()

        self.assertFalse(nac._running)
        self.assertTrue(seen and not any(seen),
                        "`_running` was still true while the teardown ran: "
                        "%r" % (seen,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_restores_original_mac(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        # The address the bridge had when the sequence changed it, which
        # is what `apply_rewrite_rules` records and the only thing that
        # can put it back.
        nac._mac_taken = "00:11:22:33:44:55"
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()

        mock_rq.assert_any_call("ip link set dev br0 address 00:11:22:33:44:55")

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_re_enables_eapol(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()

        eapol_accept = [
            c for c in mock_run.call_args_list
            if "ebtables -t filter -A FORWARD -d 01:80:c2:00:00:03 -j ACCEPT" in str(c)
        ]
        self.assertGreater(len(eapol_accept), 0)

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_sets_phase_idle(self, mock_rq, mock_run):
        mock_run.return_value = _completed()
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()
        self.assertEqual(nac._phase, "idle")


class TestConfigureNetwork(unittest.TestCase):
    @patch("software.nac_bypass._run_quiet")
    def test_static_ip_when_both_known(self, mock_rq):
        nac = _make_nac()
        nac.victim_ip = "10.0.0.42"
        nac.gateway_ip = "10.0.0.1"
        nac.configure_network()

        # `replace` and not `add`, and no flush before it: the flush
        # deleted every address on the bridge, including the one an
        # operator manages this implant on, and nothing could put it
        # back -- the same reason this project refused a flush one rung
        # lower down. `replace` also makes the second run of the
        # sequence idempotent, which the restore does at every boot.
        mock_rq.assert_any_call("ip addr replace 10.0.0.42/24 dev br0")
        mock_rq.assert_any_call(
            "ip route replace default via 10.0.0.1 dev br0")
        self.assertEqual(
            [call[0][0] for call in mock_rq.call_args_list
             if "addr flush" in call[0][0]], [],
            "the bridge was flushed, which takes an operator's own "
            "address with it")

    @patch("software.nac_bypass._run_quiet")
    def test_dhcp_fallback(self, mock_rq):
        nac = _make_nac()
        nac.victim_ip = None
        nac.gateway_ip = None
        nac.configure_network()

        # Its own pid and lease files: both of this project's DHCP
        # clients used dhclient's defaults, so they shared
        # `/var/run/dhclient.pid` -- and `dhclient -r` ends whatever that
        # names, which made this sequence's teardown kill the radio
        # rung's client and leave this one renewing the host's lease.
        # With a deadline, because `-1` waits in the foreground where
        # `-nw` forked: this runs on a thread `stop()` can only ask to
        # finish, and a `subprocess.run` with no timeout cannot be
        # interrupted at all.
        mock_rq.assert_any_call(
            "dhclient -1 -cf /dev/null -sf /bin/true "
                "-pf /run/raccoon-nac.pid "
            "-lf /run/raccoon-nac.leases br0", timeout=90)


class TestATeardownDoesNotClaimWhatItCouldNotUndo(unittest.TestCase):
    """Every restoring step answers, and the answer reaches the verdict.

    `_run_quiet` returns a bool and `stop()` threw it away at every step
    that undoes the *identity*, zeroed its own `_*_taken` field, and
    fell through to one unconditional "original MAC restored, bridge
    transparent".

    Measured on a real kernel, with the bridge wearing the victim's MAC
    `aa:bb:cc:dd:ee:ff` and its address `10.7.0.50/24` and the kernel
    refusing the restore (`RTNETLINK answers: Cannot assign requested
    address`): the bridge kept **both**, the log claimed otherwise,
    `main._stop_the_sequence` answered `"torn-down"`, the operator
    clause said "has been torn down", and because every field was
    cleared a second `stop()` could put nothing back. That is the one
    irreversible rung leaving the device wearing an authenticated
    workstation's MAC and its IP on an 802.1X port -- a second address
    on a port that has seen one, which this file calls a NAC violation
    -- with three records saying it did not.

    `_route_displaced` carried the ruling first ("a route the teardown
    cannot put back must not be one it claims to have kept") and carried
    it only as far as the *log*: it read the exit status, warned, then
    cleared the whole list and let the answer stay `torn-down`. So the
    ruling had been applied to one of seven steps' logs and to no
    step's answer.
    """

    def refusing(self):
        """A bypass in the state a taken identity leaves."""
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.254"
        nac.implant_mac = "00:11:22:33:44:55"
        nac._phase = "active"
        nac._installed = True
        nac._rewrite_attempted = True
        nac._mac_taken = "00:11:22:33:44:55"
        nac._address_taken = "10.0.0.254/24"
        nac._route_taken = "10.0.0.1"
        nac._lease_taken = True
        # The setting `stop()` also puts back, so the sweep below can
        # isolate its own failure.
        nac._bridge_nf_was = "0"
        return nac

    def test_each_restoring_step_the_kernel_refuses_is_kept_and_said(self):
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        for refuse, field, says in (
                ("ip link set dev", "_mac_taken", "and not the"),
                ("ip addr del", "_address_taken", "still on"),
                ("ip route del", "_route_taken", "still in the main table"),
                ("dhclient -r", "_lease_taken", "is not released"),
                # **The sibling with no record of any kind.** Its bool
                # was discarded, its field zeroed, and not even a
                # warning logged -- on a device where `sysctl` may not
                # be installed, which `_run_quiet`'s own docstring
                # names. An operator who had `bridge-nf-call-iptables`
                # on kept this rung's value for ever.
                ("sysctl -w net.bridge", "_bridge_nf_was",
                 "is still this rung's value")):
            with self.subTest(refused=refuse):
                nac = self.refusing()

                def quiet(command, timeout=None, _refuse=refuse):
                    return not command.startswith(_refuse)

                # sysfs answers the restored address except on the row
                # that refuses the write, so each row fails alone.
                mac = ("aa:bb:cc:dd:ee:ff" if refuse == "ip link set dev"
                       else "00:11:22:33:44:55")

                def reads(command, check=True, timeout=None,
                          _refuse=refuse):
                    # **Coherent with the refusal.** The route row says
                    # the kernel refused `ip route del`, so the table
                    # must still hold the route -- a stand-in that
                    # answered "the table is empty" to a refused delete
                    # modelled two contradictory kernels at once, and
                    # the teardown is right to call that not-residue.
                    if command.startswith("ip -4 route show") \
                            and _refuse == "ip route del":
                        return _completed(
                            stdout="default via %s dev br0\n"
                                   % nac._route_taken)
                    return _completed()

                with patch.object(nac_mod, "_run_quiet", quiet), \
                        patch.object(nac_mod, "_run", reads), \
                        patch.object(nac_mod, "_keep_addr_read",
                                     lambda _d: None), \
                        patch.object(type(nac), "_bridge_mac",
                                     lambda _s, _m=mac: _m):
                    with self.assertLogs("raccoon.nac", level="ERROR") as logs:
                        stopped = main_mod._stop_the_sequence(nac)

                said = "\n".join(logs.output)
                self.assertIn(says, said,
                              "the teardown does not say what it left: %r"
                              % said)
                if refuse == "ip route del":
                    # **And which route.** The live branch's sentence
                    # named only the device while the loop's named the
                    # gateway too, so an operator reading
                    # `_teardown_left` from the path that runs could
                    # not tell which route was left behind -- and
                    # `trigger.taken`'s `detail`, the one durable
                    # record of an irreversible move, inherits that.
                    self.assertIn(
                        nac._route_taken, said,
                        "the sentence does not name the gateway whose "
                        "route is still in the table: %r" % said)
                self.assertTrue(
                    getattr(nac, field),
                    "%s was cleared by a command the kernel refused, so a "
                    "later stop cannot try again" % field)
                self.assertEqual(
                    stopped, "failed",
                    "the one durable record of an irreversible move says "
                    "the teardown finished")
                self.assertIn(
                    "may still be on the bridge",
                    main_mod._stopped_clause(stopped, True))
                self.assertTrue(nac._installed,
                                "a bypass with the host's identity still on "
                                "the bridge reports nothing installed")
                self.assertEqual(nac._phase, "failed",
                                 "`status` reports a failed teardown as idle")

    def test_the_success_line_is_not_logged_when_it_failed(self):
        # The one pin on "the teardown does not also claim it finished"
        # used `assertLogs(level="ERROR")` against a `logger.info` line,
        # so it captured nothing and the mutation that logs the success
        # sentence on the failure path survived 141 tests.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        with patch.object(nac_mod, "_run_quiet",
                          lambda command, timeout=None:
                          not command.startswith("ip addr del")), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="INFO") as logs:
                main_mod._stop_the_sequence(nac)

        said = "\n".join(logs.output)
        self.assertIn("is NOT transparent", said)
        self.assertNotIn("bridge transparent", said,
                         "the teardown logged its success sentence beside "
                         "the failure: %r" % said)

    def test_a_displaced_route_that_will_not_replay_is_not_a_clean_stop(self):
        # On a drop box the displaced route is the host's own default,
        # so a refused replay with `_route_taken` already deleted leaves
        # the device with no way off the box at all -- under "has been
        # torn down" in the one durable record of an irreversible move.
        # The mutation that cleared the ledger regardless survived 141
        # tests.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._route_displaced = [("", "default via 10.0.0.1 dev br0"),
                                ("-6", "default via fd00::1 dev br0")]

        def refused(command, check=False, timeout=None):
            if command.startswith("ip -6 route replace"):
                # `rc`, which is what `_completed` takes: the first
                # form passed `returncode=` and raised a `TypeError`
                # inside the loop, so this exercised the
                # `except Exception` arm and the mutation on the
                # exit-status arm survived it.
                return _completed(rc=2, stderr="Nexthop has invalid gateway.")
            return _completed()

        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", refused), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                stopped = main_mod._stop_the_sequence(nac)

        self.assertEqual(stopped, "failed",
                         "a route this teardown could not put back was "
                         "reported as a clean stop")
        said = "\n".join(logs.output)
        self.assertIn("is not back", said)
        self.assertIn("Nexthop has invalid gateway", said,
                      "this test needs the kernel's own refusal, not a "
                      "raise inside the loop: %r" % said)
        self.assertEqual(nac._route_displaced,
                         [("-6", "default via fd00::1 dev br0")],
                         "the leg that could not replay was forgotten, so a "
                         "later stop cannot try it: %r"
                         % (nac._route_displaced,))

    def test_a_keep_addr_setting_that_will_not_go_back_is_not_a_clean_stop(
            self):
        # The third read-and-warned sibling: its answer *was* read and
        # warned about, and still did not reach the verdict. Nothing in
        # the suite drove it, so the mutation that removes the ledger
        # entry survived.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._keep_addr_was = {"br0": "1"}
        # `_keep_addr_read` answers `"1"` and not `None`: a `None`
        # reading now means "the device is gone", which is the branch
        # that is *not* residue -- so a fixture answering `None`
        # neutered the ledger in the one test that proves it exists.
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "1"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: False), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                stopped = main_mod._stop_the_sequence(nac)

        self.assertEqual(stopped, "failed",
                         "a setting this teardown left behind was reported "
                         "as a clean stop")
        self.assertIn("keep_addr_on_down", "\n".join(logs.output))
        self.assertIn("is still this rung's setting",
                      "; ".join(nac._teardown_left))

    def test_a_second_stop_after_a_failure_is_not_a_clean_one(self):
        # The ledger the first stop keeps is what the *second* one needs,
        # and three records were thrown away regardless of whether the
        # step worked. Measured across two stops: the first was honest
        # (`failed`, every device named) and the second answered
        # `torn-down`, `phase: idle` and "has been torn down" over a
        # bridge still carrying this rung's settings, with nothing left
        # that could restore them.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._keep_addr_was = {"br0": "1", "br0.100": "0"}

        def never(device, value):
            return False

        # Readable, for the reason the sibling above gives: `None` is
        # now "the device is gone".
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "1"), \
                patch.object(nac_mod, "_keep_addr_write", never), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="WARNING"):
                first = main_mod._stop_the_sequence(nac)
            self.assertEqual(first, "failed")
            self.assertEqual(nac._keep_addr_was, {"br0": "1", "br0.100": "0"},
                             "the record of what to put back was thrown "
                             "away by the stop that could not put it back")

            # The second stop, which only happens because the first
            # left `_installed` true.
            with self.assertLogs("raccoon.nac", level="WARNING"):
                second = main_mod._stop_the_sequence(nac)

        self.assertEqual(second, "failed",
                         "the second stop called the device clean while "
                         "every setting was still this rung's")
        self.assertEqual(nac._phase, "failed")

    def test_the_second_stops_bounce_keeps_the_routes_it_deletes(self):
        # `ip link set <bridge> down` removes every route whose device
        # is the bridge -- measured, and `up` brings back only the
        # connected one. So a second `stop()` bounced the link with
        # `_route_displaced` already emptied by the first one's
        # successful replay, deleted the host's own default again,
        # replayed nothing, and answered `torn-down`. This is the third
        # destructive command in the file and was the only one without
        # the read-then-merge its two siblings have.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        kernel = [("", "default via 10.0.0.1 dev br0")]
        replayed = []

        def displaced(_bridge):
            return list(kernel)

        def run(command, check=True, timeout=None):
            if command.startswith("ip route replace"):
                replayed.append(command)
            return _completed()

        def quiet(command, timeout=None):
            if command == "ip link set br0 down":
                del kernel[:]           # what the bounce does
            return not command.startswith("ip link set dev")

        nac = self.refusing()
        with patch.object(nac_mod, "_run_quiet", quiet), \
                patch.object(nac_mod, "_run", run), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_displaced_routes", displaced), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            with self.assertLogs("raccoon.nac", level="ERROR"):
                main_mod._stop_the_sequence(nac)

        self.assertIn("ip route replace default via 10.0.0.1 dev br0",
                      replayed,
                      "the bounce deleted the host's own default route and "
                      "nothing put it back: %r" % (replayed,))

    def test_a_second_start_keeps_a_leg_the_last_stop_could_not_replay(self):
        # The one record of an operator's -- or the host's -- lost
        # default route, dropped by the next attempt, so the next
        # teardown would not even name it.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._route_displaced = [("", "default via 10.0.0.1 dev br0")]
        with patch.object(
                    nac_mod, "_displaced_routes",
                    lambda _b: [("", "default via 10.9.0.1 dev br0")]
                ), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            # The bridge takes the host's address, so the rewrite
            # succeeds and does **not** fall through to `stop()` -- what
            # is under test is the merge at the top, not a teardown.
            nac.apply_rewrite_rules()

        self.assertIn(("", "default via 10.0.0.1 dev br0"),
                      nac._route_displaced,
                      "a leg the last stop could not replay was dropped by "
                      "the next attempt: %r" % (nac._route_displaced,))

    def test_a_second_climb_does_not_adopt_this_rungs_own_setting(self):
        # `apply_rewrite_rules` *assigned* `_keep_addr_was` twenty-one
        # lines below the merge the same function does for the route
        # ledger -- so a second climb re-read `keep_addr_on_down`, found
        # the **1 the first climb wrote**, and recorded it as "what the
        # operator had". The next stop then wrote 1 back, `left` was
        # empty, `_teardown_left` was empty and the log said "bridge
        # transparent" over a static IPv6 address on a VLAN child that
        # now survives a link bounce it must not, for good. Measured on
        # a real bridge across two climbs and two stops, and that is
        # worse than the bug it replaced, which merely forgot.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._keep_addr_was = {"br0": "0", "br0.100": "0"}
        with patch.object(nac_mod, "_bridge_devices",
                          lambda _b: ["br0", "br0.100"]), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: "1"), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()

        self.assertEqual(
            nac._keep_addr_was, {"br0": "0", "br0.100": "0"},
            "a second climb recorded this rung's own setting as the "
            "operator's: %r" % (nac._keep_addr_was,))

    def test_an_unreadable_setting_is_still_residue_the_teardown_names(self):
        # The same distinction, through `stop()`: a device whose sysctl
        # cannot be read must stay in `_teardown_left`, because this
        # rung's `1` may still be on it.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._keep_addr_was = {"br0.100": "0"}
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: False), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="WARNING"):
                stopped = main_mod._stop_the_sequence(nac)

        self.assertEqual(
            stopped, "failed",
            "a setting that could not be read back was reported as a clean "
            "stop: %r" % (nac._teardown_left,))
        self.assertTrue(
            any("keep_addr_on_down" in left for left in nac._teardown_left),
            "the unreadable setting is not named in what the teardown "
            "left: %r" % (nac._teardown_left,))

    def test_a_device_that_vanished_mid_climb_records_no_value(self):
        # `_bridge_devices` lists what exists, so this is the race
        # between that listing and the read a line later. Without the
        # guard the sentinel `_GONE` is recorded as if it were the
        # operator's setting, and the restore then writes the string
        # `"gone"` to a sysctl -- which fails, and lands in
        # `_teardown_left` as a device "still this rung's setting and
        # not the 'gone' it had". A ledger entry that reads as nonsense
        # is a ledger an operator stops trusting.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._keep_addr_was = None
        with patch.object(nac_mod, "_bridge_devices",
                          lambda _b: ["br0", "br0.100"]), \
                patch.object(nac_mod, "_keep_addr_read",
                             lambda _d: nac_mod._GONE), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: True), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            nac.apply_rewrite_rules()

        self.assertEqual(
            nac._keep_addr_was, {"br0": None, "br0.100": None},
            "the sentinel for a device that is gone was recorded as a "
            "value the restore would write: %r" % (nac._keep_addr_was,))

    def test_a_device_that_is_gone_is_not_residue(self):
        # `_keep_addr_write` answers False for a path that does not
        # exist, so the ledger kept a removed VLAN child for ever:
        # `_teardown_left` claimed a setting on a device nobody can see,
        # `_phase` stayed `"failed"` and `_installed` stayed true, and
        # every stop from then on answered "failed". Reachable whenever
        # an operator or `systemd-networkd` removes a child of the
        # bridge between two stops.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._keep_addr_was = {"br0.100": "0"}
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read",
                             lambda _d: nac_mod._GONE), \
                patch.object(nac_mod, "_keep_addr_write",
                             lambda _d, _v: False), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            stopped = main_mod._stop_the_sequence(nac)

        self.assertEqual(
            stopped, "torn-down",
            "a setting on a device that is gone was reported as residue "
            "this teardown left: %r" % (nac._teardown_left,))
        self.assertEqual(nac._phase, "idle")
        self.assertIsNone(nac._keep_addr_was)

    def test_the_bounce_does_not_adopt_this_rungs_own_route(self):
        # `_displaced_routes` has no "is this mine" filter, and the `ip
        # route del` of this rung's own default runs earlier in the same
        # method -- so a refusal left it in the table for the merge to
        # adopt. Measured on a real kernel: the ledger then held the
        # host's default *and* `default via <the victim's gateway> dev
        # br0`, the bounce removed the rung's route for free, and the
        # replay put it back **over the host's own**, because `ip route
        # replace` makes the last leg win and the host's is read first.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._route_displaced = []
        theirs = ("", "default via 172.17.0.1 dev eth0")
        ours = ("", "default via 10.0.0.1 dev br0")
        replayed = []

        def run(command, check=True, timeout=None):
            if command.startswith("ip route replace"):
                replayed.append(command)
            if command.startswith("ip -4 route show"):
                # The `del` is refused below, so the table still holds
                # this rung's default: a fixture that says the delete
                # failed *and* that the route is gone models two
                # kernels at once.
                return _completed(stdout="default via 10.0.0.1 dev br0\n")
            return _completed()

        with patch.object(nac_mod, "_run_quiet",
                          lambda command, timeout=None:
                          not command.startswith("ip route del")), \
                patch.object(nac_mod, "_run", run), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_displaced_routes",
                             lambda _b: [theirs, ours]), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="ERROR"):
                main_mod._stop_the_sequence(nac)

        self.assertIn("ip route replace default via 172.17.0.1 dev eth0",
                      replayed,
                      "the host's own default was not put back: %r"
                      % (replayed,))
        self.assertEqual(
            [command for command in replayed if "dev br0" in command], [],
            "the teardown re-installed this rung's own default route over "
            "the host's: %r" % (replayed,))

    def test_every_merge_refuses_this_rungs_own_route_not_just_stops(self):
        # The filter was delivered to `stop()` alone, and
        # `_displaced_routes` is merged into the ledger at **three**
        # places: `apply_rewrite_rules`, `configure_network` and
        # `stop()`. A review reproduced the harm on a real bridge in a
        # privileged container through `apply_rewrite_rules`, which sits
        # four lines from the `setdefault` fix made in the same commit:
        # two climbs with different gateways, the second climb adopting
        # the first's route as the operator's, and the replay putting it
        # back over the host's own default.
        #
        # So the question each merge has to answer identically is asked
        # of each merge.
        from software import nac_bypass as nac_mod

        theirs = ("", "default via 172.17.0.1 dev eth0")
        first = ("", "default via 10.77.0.1 dev br0")
        second = ("", "default via 10.77.0.5 dev br0")

        for site in ("apply_rewrite_rules", "configure_network", "stop"):
            with self.subTest(site=site):
                nac = self.refusing()
                nac._route_displaced = []
                # Two climbs, different gateways, and the first one's
                # `del` refused -- so its route is still in the table
                # for this merge to find.
                nac._routes_taken = ["10.77.0.1", "10.77.0.5"]
                nac._route_taken = "10.77.0.5"
                with patch.object(nac_mod, "_displaced_routes",
                                  lambda _b: [theirs, first, second]):
                    nac._adopt_displaced(site)
                self.assertEqual(
                    nac._route_displaced, [theirs],
                    "%s adopted a route of this rung's own, which the "
                    "teardown would replay over the host's default: %r"
                    % (site, nac._route_displaced))

    def test_both_sibling_merges_really_call_the_one_reader(self):
        # The test above asks the *reader* the right question; it does
        # not prove the two sibling sites go through it. Reverting
        # either one to its old unfiltered loop survived that test --
        # which is the same species one layer up: a property tested as
        # wide as the helper and not as wide as its callers. So these
        # drive `apply_rewrite_rules` and `configure_network`
        # themselves, through a `_displaced_routes` that offers this
        # rung's own route.
        from software import nac_bypass as nac_mod

        theirs = ("", "default via 172.17.0.1 dev eth0")
        ours = ("", "default via 10.77.0.1 dev br0")

        with self.subTest(site="apply_rewrite_rules"):
            nac = self.refusing()
            nac._route_displaced = []
            nac._routes_taken = ["10.77.0.1"]
            nac._route_taken = "10.77.0.1"
            with patch.object(nac_mod, "_bridge_devices", lambda _b: ["br0"]), \
                    patch.object(nac_mod, "_keep_addr_read",
                                 lambda _d: "0"), \
                    patch.object(nac_mod, "_keep_addr_write",
                                 lambda _d, _v: True), \
                    patch.object(nac_mod, "_displaced_routes",
                                 lambda _b: [theirs, ours]), \
                    patch.object(nac_mod, "_run_quiet",
                                 lambda *a, **k: True), \
                    patch.object(nac_mod, "_run",
                                 lambda *a, **k: _completed()), \
                    patch.object(type(nac), "_bridge_mac",
                                 lambda _s: "aa:bb:cc:dd:ee:ff"):
                nac.apply_rewrite_rules()
            self.assertEqual(
                nac._route_displaced, [theirs],
                "apply_rewrite_rules adopted this rung's own route: %r"
                % (nac._route_displaced,))

        with self.subTest(site="configure_network"):
            # **Two climbs**, because that is where the harm is.
            # `configure_network` merges *before* it records its own
            # gateway, and that is deliberate: on a first climb nothing
            # of this object installed the route, so a route through the
            # bridge is genuinely the operator's and has to be in the
            # ledger. On a second climb the first climb's gateway is in
            # the history, and its leftover route must not be adopted.
            nac = _make_nac()
            nac.victim_mac = "aa:bb:cc:dd:ee:ff"
            nac.victim_ip = "10.77.0.9"
            nac.gateway_ip = "10.77.0.1"
            nac._route_displaced = []
            with patch.object(nac_mod, "_displaced_routes",
                              lambda _b: [theirs]), \
                    patch.object(nac_mod, "_run_quiet",
                                 lambda *a, **k: True), \
                    patch.object(nac_mod, "_run",
                                 lambda *a, **k: _completed()):
                nac.configure_network()
                self.assertEqual(
                    nac._route_displaced, [theirs],
                    "the host's own default was not recorded on the first "
                    "climb: %r" % (nac._route_displaced,))
                self.assertIn("10.77.0.1", nac._routes_taken,
                              "the gateway this climb routed through is not "
                              "in the history the filter reads")
            # The second climb, with this rung's own route from the
            # first one still in the table because its `del` was
            # refused.
            with patch.object(nac_mod, "_displaced_routes",
                              lambda _b: [theirs, ours]), \
                    patch.object(nac_mod, "_run_quiet",
                                 lambda *a, **k: True), \
                    patch.object(nac_mod, "_run",
                                 lambda *a, **k: _completed()):
                nac.configure_network()
            self.assertEqual(
                nac._route_displaced, [theirs],
                "configure_network adopted the previous climb's own route, "
                "which the teardown would replay over the host's default: "
                "%r" % (nac._route_displaced,))

    def test_the_filter_knows_an_older_climbs_gateway_too(self):
        # `_route_taken` holds only the newest gateway, and the route a
        # *refused* `del` leaves behind is the older one -- so a filter
        # built from `_route_taken` alone adopts exactly the route that
        # survived. This is the dimension `_routes_taken` exists for.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._route_displaced = []
        older = ("", "default via 10.77.0.1 dev br0")
        nac._routes_taken = ["10.77.0.1", "10.77.0.5"]
        nac._route_taken = "10.77.0.5"
        with patch.object(nac_mod, "_displaced_routes", lambda _b: [older]):
            nac._adopt_displaced("measuring")
        self.assertEqual(
            nac._route_displaced, [],
            "the older climb's route was adopted as the operator's: %r"
            % (nac._route_displaced,))

    def stopped_with_table(self, after_del, routes_taken, newest):
        """Run `stop()` against a kernel whose table reads `after_del`.

        **The table, not an exit status.** `ip route del` answers
        non-zero both for "I refused" and for "there was nothing
        there", and `configure_network` installs with `ip route
        replace`, which *removes* the older default -- so for any
        gateway but the newest the second case is the normal one.
        Measured on a real bridge: the del of a superseded default
        answers "RTNETLINK answers: No such process". A fixture whose
        `del` *succeeds* for a route the table does not hold, which is
        what the first version of these tests used, models the opposite
        of the kernel.
        """
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._routes_taken = list(routes_taken)
        nac._route_taken = newest
        nac._address_taken = None
        nac._lease_taken = False
        deleted = []

        def run_quiet(command, timeout=None):
            if command.startswith("ip route del"):
                deleted.append(command)
                # What the kernel says for a route that is not there.
                return False
            return True

        def run(command, check=True, timeout=None):
            # **The unfiltered read, and `check` defaulting to True.**
            # The first version of this fixture matched
            # `"ip route show default"` and defaulted `check=False` --
            # two ways of modelling the opposite of production. The real
            # reader asks `ip -4 route show default` and
            # `ip -6 route show default` because a `dev`-filtered read
            # prints no `dev` token and cannot see a multipath route at
            # all (measured), and the real `_run` **raises** when
            # `check` is true, which is what made the "unknown is not
            # absent" branch dead code.
            if command in ("ip -4 route show default",
                           "ip -6 route show default"):
                return _completed(
                    stdout=after_del if command.startswith("ip -4") else "")
            return _completed()

        with patch.object(nac_mod, "_run_quiet", run_quiet), \
                patch.object(nac_mod, "_run", run), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            try:
                nac.stop()
            except AssertionError:
                raise
        return nac, deleted

    def test_every_remembered_gateway_is_deleted_not_just_the_newest(self):
        # `stop()` deleted only `_route_taken` while `_adopt_displaced`
        # filters on the whole of `_routes_taken` -- so an older entry
        # was excluded from the ledger for ever *and* never deleted from
        # the kernel, with nothing naming it in `_teardown_left`. One
        # field fixed and its sibling list not: this review's commonest
        # species.
        #
        # Unreachable in production today (one `configure_network` per
        # object), which is recorded at the loop. The property is held
        # anyway, because the filter that reads the list is general.
        nac, deleted = self.stopped_with_table(
            "", ["10.77.0.1", "10.77.0.5"], "10.77.0.5")

        for gateway in ("10.77.0.1", "10.77.0.5"):
            self.assertIn(
                "ip route del default via %s dev br0" % gateway, deleted,
                "the route through %s was never deleted: %r"
                % (gateway, deleted))
        # **Empty table, so nothing is remembered** -- including the
        # newest, whose branch now asks the same question. The first
        # version of this assertion expected `["10.77.0.5"]`, because
        # the live branch still recorded residue from the `del`'s exit
        # status and so kept a gateway whose route was gone.
        self.assertEqual(
            nac._routes_taken, [],
            "a gateway the table no longer holds is still remembered: %r"
            % (nac._routes_taken,))
        self.assertEqual(
            [left for left in nac._teardown_left
             if "default route" in left], [],
            "a route the table does not hold was reported as left: %r"
            % (nac._teardown_left,))

    def test_a_superseded_route_is_not_reported_as_residue(self):
        # **The harm the first version of this loop caused.**
        # `configure_network` installs with `ip route replace`, which
        # removes the older default, so the older gateway's `del` is
        # *guaranteed* to answer non-zero -- and recording residue from
        # that status logged "this implant is NOT transparent" about a
        # route that was not there, left `_phase` at `"failed"` and
        # `_installed` true, and kept the gateway so every later stop
        # repeated it. The teardown could never converge: the exact harm
        # `_adopt_displaced` exists to prevent, manufactured by the
        # guard added to prevent it.
        nac, _deleted = self.stopped_with_table(
            "", ["10.77.0.1", "10.77.0.5"], "10.77.0.5")
        self.assertEqual(
            [left for left in nac._teardown_left if "10.77.0.1" in left], [],
            "a route the table does not hold was reported as left behind: "
            "%r" % (nac._teardown_left,))
        self.assertNotIn("10.77.0.1", nac._routes_taken)

    def test_an_older_gateway_still_in_the_table_is_named(self):
        # The other half: a route that really is still there must reach
        # `_teardown_left`, or it is residue nobody can see. The newest
        # one had this; its siblings did not.
        nac, _deleted = self.stopped_with_table(
            "default via 10.77.0.1 dev br0\n",
            ["10.77.0.1", "10.77.0.5"], "10.77.0.5")
        self.assertTrue(
            any("10.77.0.1" in left for left in nac._teardown_left),
            "a route still in the table is not named in what the teardown "
            "left: %r" % (nac._teardown_left,))
        self.assertIn("10.77.0.1", nac._routes_taken,
                      "a route that is still in the table was forgotten")

    def test_a_table_that_cannot_be_read_is_recorded_as_left(self):
        # Unknown is not absent. A reading that failed must not report
        # "the route is gone": this ledger's whole claim is that it
        # never says more than it knows.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._routes_taken = ["10.77.0.1", "10.77.0.5"]
        nac._route_taken = "10.77.0.5"
        nac._address_taken = None
        nac._lease_taken = False

        def refuses_the_read(command, check=True, timeout=None):
            # **It honours `check`, which is what the real `_run`
            # does**: raise when `check` is true, answer non-zero when
            # it is false. So this stand-in proves both halves at once
            # -- the reader must pass `check=False` (or the raise
            # escapes `stop()` and skips every remaining step) *and*
            # must treat the non-zero answer as "unknown", not
            # "absent". A stand-in that always raised could not show
            # the second, and one that always answered `rc=2` could not
            # show the first.
            if command.startswith("ip -4 route show"):
                if check:
                    raise subprocess.CalledProcessError(1, command)
                return _completed(rc=1)
            return _completed()

        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None:
                          not c.startswith("ip route del")), \
                patch.object(nac_mod, "_run", refuses_the_read), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="WARNING"):
                nac.stop()

        self.assertTrue(
            any("10.77.0.1" in left for left in nac._teardown_left),
            "an unreadable table was treated as an empty one: %r"
            % (nac._teardown_left,))

    def test_a_multipath_default_through_the_bridge_counts(self):
        # Read through `_route_entries`, so a multipath default is one
        # spec rather than a head line and some orphaned legs -- and
        # `_route_through` compares the device as a device, because
        # `dev br0` and `dev br01` are two devices.
        nac = self.refusing()
        for table, expected in (
                ("default via 10.77.0.1 dev br0\n", True),
                # A multipath default with the bridge leg **first**...
                ("default\n\tnexthop via 10.77.0.1 dev br0 weight 1\n"
                 "\tnexthop via 10.9.9.1 dev dummy0 weight 1\n", True),
                # ...and **second**, which is the ordering the first
                # version of the matcher read as absent: it sliced the
                # spec at the first ` dev ` and so only ever saw leg
                # one. Measured on a real kernel, where a dev-filtered
                # read cannot see a multipath route at all and the
                # unfiltered one prints both legs.
                ("default\n\tnexthop via 10.9.9.1 dev dummy0 weight 1\n"
                 "\tnexthop via 10.77.0.1 dev br0 weight 1\n", True),
                ("default via 10.77.0.1 dev br01\n", False),
                ("default via 10.77.0.9 dev br0\n", False),
                # **A prefix of the gateway is not the gateway.**
                # `"via 10.77.0.1" in "via 10.77.0.10"` is true, so an
                # operator's own default through a neighbouring address
                # made this rung's route read as still present and the
                # teardown recorded residue that was not there.
                ("default via 10.77.0.10 dev br0\n", False),
                ("default via 10.77.0.100 dev br0\n", False),
                # Attributes after `dev` must not matter.
                ("default via 10.77.0.1 dev br0 metric 100 linkdown\n",
                 True),
                ("default via 10.77.0.1 dev br0 proto static src "
                 "10.77.0.9\n", True),
                ("", False)):
            with self.subTest(table=table.strip() or "(empty)"):
                from software import nac_bypass as nac_mod
                with patch.object(
                        nac_mod, "_run",
                        lambda c, check=True, timeout=None: _completed(
                            stdout=table if c.startswith("ip -4") else "")):
                    self.assertEqual(
                        nac._routes_a_default_through("10.77.0.1"), expected,
                        "%r read as %s" % (table, not expected))

    def test_the_readback_asks_the_kernel_unfiltered(self):
        # The command itself, because a `dev`-filtered read prints no
        # `dev` token -- measured, `ip route show default dev br0`
        # prints `default via 10.77.0.10` -- so the device test failed
        # on every line it can produce and the function could only ever
        # answer `False`. And `check=False`, because `_run` defaults to
        # raising and a missing bridge then propagated out of `stop()`
        # past every remaining step.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        asked = []

        def record(command, check=True, timeout=None):
            asked.append((command, check))
            return _completed(stdout="default via 10.77.0.1 dev br0\n"
                              if command.startswith("ip -4") else "")

        with patch.object(nac_mod, "_run", record):
            self.assertTrue(nac._routes_a_default_through("10.77.0.1"))

        self.assertEqual([command for command, _check in asked],
                         ["ip -4 route show default",
                          "ip -6 route show default"],
                         "the readback is device-filtered again: %r"
                         % (asked,))
        for command, check in asked:
            self.assertFalse(check,
                             "%r was run with check=True, which raises and "
                             "skips the rest of the teardown" % command)

    def test_a_refused_newest_gateway_is_complained_about_once(self):
        # The loop skips `_route_taken` because the block above it has
        # already tried and recorded it. Without that skip a refused
        # delete is named **twice** -- and an operator reading
        # `_teardown_left` would believe two routes were left where
        # there is one, which is the ledger over-claiming rather than
        # under-claiming but is still a ledger that is wrong.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._routes_taken = ["10.77.0.5"]
        nac._route_taken = "10.77.0.5"
        nac._address_taken = None
        nac._lease_taken = False

        with patch.object(nac_mod, "_run_quiet",
                          lambda c, timeout=None:
                          not c.startswith("ip route del")), \
                patch.object(nac_mod, "_run",
                             lambda c, check=True, timeout=None: _completed(
                                 stdout="default via 10.77.0.5 dev br0\n"
                                 if c.startswith("ip -4 route show") else "")), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="ERROR"):
                nac.stop()

        about = [left for left in nac._teardown_left
                 if "default route this rung added" in left]
        self.assertEqual(
            len(about), 1,
            "one refused route produced %d entries: %r"
            % (len(about), nac._teardown_left))

    def test_a_gateway_whose_route_really_went_away_is_forgotten(self):
        # The other half of the rule: `_routes_taken` must not grow for
        # ever, or a gateway an operator later uses legitimately would
        # be filtered out of the ledger as "ours". A successful
        # `ip route del` is the proof the route is gone, and that is
        # when the gateway is dropped.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        nac._routes_taken = ["10.77.0.1"]
        nac._route_taken = "10.77.0.1"
        nac._address_taken = None
        nac._lease_taken = False
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run",
                             lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            nac.stop()
        self.assertEqual(
            nac._routes_taken, [],
            "a gateway whose route was really deleted is still being "
            "filtered out of the ledger: %r" % (nac._routes_taken,))

    def test_a_teardown_that_works_still_says_so(self):
        # The other side, so the readings above cannot be what makes
        # every teardown in this file report a failure.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            stopped = main_mod._stop_the_sequence(nac)

        self.assertEqual(stopped, "torn-down")
        self.assertFalse(nac._installed)
        self.assertEqual(nac._phase, "idle")
        self.assertEqual(
            [nac._mac_taken, nac._address_taken, nac._route_taken,
             nac._lease_taken, nac._bridge_nf_was],
            [None, None, None, False, None])

    def test_sysfs_and_not_the_exit_status_settles_the_mac(self):
        # The first form was `wrote and (...)`, which made the exit
        # status an independent veto -- so a refused write over a bridge
        # that already carried the right address answered `failed`,
        # `_installed` stayed true, and the operator clause sent
        # somebody to recover a device that was clean. Measured on a
        # real bridge. Both corners, because one of them is the lie in
        # the other direction.
        from software import main as main_mod
        from software import nac_bypass as nac_mod

        for wrote, shown, expected in (
                (False, "00:11:22:33:44:55", "torn-down"),
                (True, "aa:bb:cc:dd:ee:ff", "failed"),
                (False, None, "failed"),
                (True, None, "torn-down")):
            with self.subTest(wrote=wrote, sysfs=shown):
                nac = self.refusing()
                with patch.object(
                            nac_mod, "_run_quiet",
                            lambda command, timeout=None, _w=wrote:
                            _w or not command.startswith("ip link set dev")
                        ), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()), \
                        patch.object(nac_mod, "_keep_addr_read",
                                     lambda _d: None), \
                        patch.object(type(nac), "_bridge_mac",
                                     lambda _s, _m=shown: _m):
                    stopped = main_mod._stop_the_sequence(nac)

                self.assertEqual(
                    stopped, expected,
                    "the bridge shows %r and the write %s, so the answer "
                    "should be %r" % (shown, "worked" if wrote
                                      else "was refused", expected))

    def test_the_residue_sentence_names_both_addresses(self):
        # It read "still wearing X ... instead of X" and called this
        # implant's **own** restored address "the downstream host's".
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        with patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "aa:bb:cc:dd:ee:ff"):
            with self.assertLogs("raccoon.nac", level="ERROR"):
                nac.stop()

        said = nac._teardown_left[0]
        self.assertIn("aa:bb:cc:dd:ee:ff", said)
        self.assertIn("00:11:22:33:44:55", said)
        self.assertNotIn("downstream host's address", said,
                         "it calls this implant's own address the host's: %r"
                         % said)

    def test_the_lease_release_is_bounded_like_the_acquire(self):
        # `_run_quiet`'s own docstring: `timeout` is for "the one
        # command here that waits on the network ... a `subprocess.run`
        # with no deadline cannot be interrupted at all, so a wedged
        # client would leave the identity half-taken for ever." The
        # acquire passed it and the release did not.
        from software import nac_bypass as nac_mod

        nac = self.refusing()
        seen = []

        def quiet(command, timeout=None):
            seen.append((command, timeout))
            return True

        with patch.object(nac_mod, "_run_quiet", quiet), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_keep_addr_read", lambda _d: None), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            nac.stop()

        release = [timeout for command, timeout in seen
                   if command.startswith("dhclient -r")]
        self.assertEqual(release, [nac_mod._NAC_DHCP_TIMEOUT],
                         "the release has no deadline, so a wedged client "
                         "blocks the teardown for ever: %r" % (seen,))



class TestTheSequenceReadsWhetherTheBridgeGotAnAddress(unittest.TestCase):
    """`configure_network`'s answer decides whether this was a take.

    It answered `None` on all four of its paths -- three of them saying
    in their own log line "the identity is taken and nothing can leave
    under it" -- and `_run_sequence` discarded it. So the irreversible
    rung finished whatever happened: `_phase` stayed `"active"`, and
    `main.py` reads exactly that phase as `taken = _phase == "active"
    and bool(found)` and then writes `trigger.taken(..., started=True)`
    -- the only durable statement that the move was made, which arms the
    restore to re-run the sequence at every boot and which
    `was_started()` reads for the life of the deployment.

    Measured in a two-process run on a real kernel: the record said
    `"started": true` and `"detail": "nac_bypass took ... the downstream
    host's identity"` over a bridge carrying `inet 10.20.3.57/0` and no
    default route of the rung's at all.

    So a sequence that cannot give the bridge a usable address tears
    itself down, which puts this implant's own MAC back and leaves
    `_phase` at `"idle"` -- and `main.py` then records the attempt as
    the failure it is.
    """

    def driven(self, nac, ran, configured):
        """The real sequence, with `configure_network` standing in."""
        bridge = {"mac": "00:11:22:33:44:55"}

        def run_quiet(command, *_args, **_kwargs):
            ran.append(command)
            if command.startswith("ip link set dev %s address " % nac.bridge):
                bridge["mac"] = command.rsplit(" ", 1)[1]
            return _completed()

        def run(command, *_args, **_kwargs):
            ran.append(command)
            if "tcp[13]" in command:
                return _completed(stdout=_PROVING_SYN)
            if "tcpdump" in command:
                return _completed(stdout=_PROVING_ARP)
            return _completed()

        return (patch("software.nac_bypass._run_quiet", run_quiet),
                patch("software.nac_bypass._run", run),
                patch("software.nac_bypass.time.sleep", lambda _s: None),
                patch.object(type(nac), "_bridge_mac",
                             lambda _self: bridge["mac"]),
                patch.object(type(nac), "configure_network",
                             lambda _self: configured))

    def _sequence(self, configured):
        nac = _make_nac()
        ran = []
        for patcher in self.driven(nac, ran, configured):
            patcher.start()
            self.addCleanup(patcher.stop)
        nac._running = True
        nac._run_sequence()
        return nac, ran

    def test_a_bridge_with_no_usable_address_is_not_an_active_phase(self):
        with self.assertLogs("raccoon.nac", level="ERROR") as logs:
            nac, ran = self._sequence(False)

        self.assertNotEqual(
            nac._phase, "active",
            "the phase main.py reads as `started: true` says the move "
            "worked over a bridge with no address to use the identity "
            "with")
        self.assertIn("torn down rather than recorded as a take",
                      " ".join(logs.output))
        self.assertIn(
            "ip link set dev br0 address 00:11:22:33:44:55", ran,
            "the teardown did not put this implant's own MAC back, so "
            "the host's MAC is on a port with no traffic to justify it: "
            "%r" % (ran,))

    def test_a_bridge_that_got_one_is(self):
        # The other half, so that the assertion above is about the
        # answer and not about the fixture.
        nac, _ran = self._sequence(True)
        self.assertEqual(nac._phase, "active")

    def test_main_reads_that_phase_and_writes_no_take(self):
        """The reader, so this is not a claim about one attribute.

        `main.py:346` is `taken = _phase == "active" and bool(found)`,
        and `trigger.taken(..., started=True)` is what the whole restore
        path and `was_started()` are built on.
        """
        nac_failed, _ran = self._sequence(False)
        nac_took, _ran = self._sequence(True)
        for nac, expected in ((nac_failed, False), (nac_took, True)):
            with self.subTest(phase=nac._phase):
                self.assertEqual(
                    getattr(nac, "_phase", "") == "active"
                    and bool("aa:bb:cc:dd:ee:ff"),
                    expected)


class TestStopCanActuallyStopIt(unittest.TestCase):
    """`stop()` sets a flag, and the sequence has to read it.

    It did not. `start()` spawns a thread; `_run_sequence` forwards
    EAPOL, sleeps, and then discovers the downstream host with a tcpdump
    that runs for up to a minute **after** the MAC is known -- and then
    applied the rewrite rules whatever had happened in between. So a
    caller that stopped the bypass during discovery had the rules
    applied afterwards anyway, on the identity it had just refused.

    The way out's rung 4 restore is that caller: it refuses a host the
    arithmetic never priced, says what the teardown did, and calls
    `stop()`. Driven with the real sequence here rather than a fake
    whose `stop()` appends to a list, because "stop was called" is a fact
    about this process and "the MAC did not move" is a fact about the
    kernel.
    """

    @staticmethod
    def ok(value):
        return bool(value)

    def driven(self, nac, ran, stop_during_capture=False, stop_on=None):
        """Replace only the shell, and record every command.

        `stop_on` is a command fragment: the caller refuses the identity
        the moment the sequence runs it. That is how a refusal landing
        *inside* `apply_rewrite_rules` is reproduced -- the window
        between `_run_sequence`'s second check and the bridge taking the
        host's address, which nothing read the flag in.
        """
        # The bridge's own address, and what the kernel answers about it:
        # it is the lowest of the enslaved ports' addresses until this
        # sequence writes one, and the victim's afterwards. Modelled
        # rather than fixed, because `apply_rewrite_rules` reads it
        # *before* the change to know what to put back -- a stand-in
        # that answered `victim_mac` from the start made that read
        # return the host's address and the teardown "restore" it.
        bridge = {"mac": "00:11:22:33:44:55"}

        def run_quiet(command, *_args, **_kwargs):
            ran.append(command)
            if command.startswith("ip link set dev %s address " % nac.bridge):
                bridge["mac"] = command.rsplit(" ", 1)[1]
            if stop_on and stop_on in command:
                nac._running = False
            return _completed()

        def run(command, *_args, **_kwargs):
            ran.append(command)
            if stop_during_capture and "tcpdump" in command:
                # What the caller does while the capture is running: the
                # MAC is about to be known and the identity refused.
                nac._running = False
            # Enough for `_discover_via_arp` to learn a victim and a
            # gateway from one capture.
            if "tcp[13]" in command:
                return _completed(stdout=_PROVING_SYN)
            if "tcpdump" in command:
                return _completed(stdout=_PROVING_ARP)
            return _completed()

        # And the kernel's answer about the bridge's own address, which
        # `apply_rewrite_rules` reads back rather than assuming. A
        # tautology inside this class on purpose: these tests are about
        # `_running`, so the read-back must not be the thing that stops
        # the sequence. It makes the `"active"` assertion below a
        # statement about the flag and not about the kernel --
        # `TestThePhaseIsWhatTheKernelAgreesTo` is where the kernel is
        # the subject.
        return (patch("software.nac_bypass._run_quiet", run_quiet),
                patch("software.nac_bypass._run", run),
                patch("software.nac_bypass.time.sleep", lambda _s: None),
                patch.object(type(nac), "_bridge_mac",
                             lambda _self: bridge["mac"]))

    def test_a_stop_during_discovery_leaves_the_mac_where_it_was(self):
        # The sharp case, and the one the way out's rung 4 restore
        # creates: the sequence is *inside* its capture when the caller
        # refuses the identity, so discovery completes and learns a MAC
        # either way. What may not happen is the rules going in.
        nac = _make_nac()
        ran = []
        patchers = self.driven(nac, ran, stop_during_capture=True)
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = True
        nac._run_sequence()

        self.assertTrue([command for command in ran if "tcpdump" in command],
                        "discovery never ran, so this test is not about the "
                        "check after it")
        self.assertEqual(nac.victim_mac, "aa:bb:cc:dd:ee:ff",
                         "the MAC was not learned, so there was nothing to "
                         "refuse")
        moved = [command for command in ran
                 if "link set dev br0 address" in command]
        self.assertEqual(moved, [],
                         "the bridge's MAC was changed after the caller "
                         "stopped the bypass: %r" % (ran,))
        self.assertEqual([command for command in ran if "snat" in command],
                         [])
        self.assertNotEqual(nac._phase, "active")

    def test_a_stop_before_discovery_does_not_even_capture(self):
        # The cheaper check, and a separate one: a bypass stopped while
        # it was still waiting out the host's 802.1X exchange should not
        # spend a minute of tcpdump on a port it has been told to leave
        # alone.
        nac = _make_nac()
        ran = []
        patchers = self.driven(nac, ran)
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = False
        nac._run_sequence()

        self.assertEqual([command for command in ran if "tcpdump" in command],
                         [], "discovery ran after the bypass was stopped")
        self.assertIsNone(nac.victim_mac)

    def test_stop_clears_the_flag_the_sequence_reads(self):
        # The link the two halves hang on, and it had no test: the
        # restore's refusal calls `stop()`, `stop()` clears `_running`,
        # and the sequence reads it. Deleting one line of `stop()`
        # reinstated the whole defect with the suite green.
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        with patch("software.nac_bypass._run_quiet", lambda *a, **k:
                   _completed()), \
                patch("software.nac_bypass._run", lambda *a, **k:
                      _completed()):
            nac._running = True
            nac.stop()
        self.assertFalse(nac._running,
                         "stop() left the sequence believing it may "
                         "continue")

    def test_a_stop_inside_the_rewrite_rules_takes_no_identity(self):
        # The window the two checks in `_run_sequence` do not cover, and
        # the one a 1 Hz poller lands in: `victim_mac` is set immediately
        # before a capture that can end inside a single poll period -- a
        # busy segment, or a capture that fails fast, after which
        # `discover_hosts` still returns True -- so the caller's first
        # sight of the MAC can fall *inside* `apply_rewrite_rules`.
        # Nothing there read the flag, so the refusal was undone by the
        # sequence carrying on: the bridge took the unpriced host's
        # address, nine rules went in, and `dhclient` asked for a lease
        # as that host.
        nac = _make_nac()
        ran = []
        patchers = self.driven(nac, ran, stop_on="bridge-nf-call-iptables=1")
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = True
        nac._run_sequence()

        self.assertTrue([c for c in ran if "bridge-nf-call-iptables=1" in c],
                        "the sequence never reached the rewrite rules, so "
                        "this test is not about the window it is for")
        self.assertEqual(nac.victim_mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual([c for c in ran if "link set dev br0 address aa:" in c],
                         [], "the bridge took the refused host's address: %r"
                             % (ran,))
        self.assertEqual([c for c in ran if "snat" in c or "dnat" in c], [],
                         "rewrite rules went in after the refusal")
        self.assertEqual([c for c in ran if "dhclient" in c], [],
                         "a lease was requested under the refused identity")
        self.assertNotEqual(nac._phase, "active")
        # And the four OUTPUT DROPs it had already installed are gone,
        # because `stop()` ends with `_go_live` now: an implant whose own
        # output stays dropped on both interfaces is an implant with no
        # way out at all.
        for table, iface in (("arptables", "eth0"), ("iptables", "eth1")):
            rule = "%s -%%s OUTPUT -o %s -j DROP" % (table, iface)
            self.assertIn(rule % "A", ran)
            self.assertIn(rule % "D", ran)

    def test_a_stop_before_the_address_asks_for_no_address(self):
        # The other half of the same window: the rules are in, and
        # `configure_network` is the other half of taking the identity --
        # it puts the host's own address and default route on the bridge
        # when discovery learned them, and asks DHCP for one as that host
        # when it did not. A refusal between the two still did that.
        #
        # All three commands asserted, because the first form of this
        # test asserted only `dhclient` -- and discovery here learns a
        # victim IP *and* a gateway, which is the static branch, so the
        # assertion was about a command this arrangement never reaches.
        # A mutation that removed the check survived it.
        nac = _make_nac()
        ran = []
        # The *last* command `apply_rewrite_rules` runs, so the refusal
        # lands between it and `configure_network` and not inside
        # `_go_silent` -- whose own first command is also an
        # `arptables -A OUTPUT`.
        patchers = self.driven(nac, ran, stop_on="--opcode reply -j mangle")
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = True
        nac._run_sequence()

        self.assertTrue(self.ok(nac.victim_ip) and self.ok(nac.gateway_ip),
                        "this arrangement is the static branch, and it "
                        "needs both addresses for that to be true")
        for fragment in ("ip addr replace", "ip route replace default",
                         "dhclient"):
            with self.subTest(command=fragment):
                self.assertEqual(
                    [c for c in ran if fragment in c], [],
                    "`%s` ran as the refused host: %r" % (fragment, ran))

    def test_a_teardown_after_a_successful_take_leaves_nothing_of_it(self):
        # The whole sequence, driven to success, and then the teardown --
        # the path that was *not* broken, which is this branch's own
        # repeated lesson. What has to be gone afterwards is everything
        # that says "this implant is that host": the bridge's MAC, the
        # rewrite rules, the four OUTPUT drops, and the host's own
        # address and default route, which nothing used to remove.
        nac = _make_nac()
        ran = []
        patchers = self.driven(nac, ran)
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        # The implant's own address, which `_get_iface_mac` reads out of
        # `ip link show` -- the stand-in shell answers nothing, and
        # `stop()` skips the restore without it, so the assertion about
        # the MAC would have been vacuous.
        with patch.object(type(nac), "_get_iface_mac",
                          lambda _self, _iface: "00:11:22:33:44:55"):
            nac._running = True
            nac._run_sequence()
        self.assertEqual(nac._phase, "active", "the take did not succeed, "
                                               "so this is the wrong test")
        self.assertTrue(nac.victim_ip and nac.gateway_ip,
                        "discovery learned no addresses, so this is the "
                        "DHCP arm and not this test's")
        # Read off the object rather than written as constants: what the
        # teardown has to remove is what the sequence actually put on,
        # and `_discover_via_arp`'s answer for a given capture is its
        # business and not this test's.
        address = "%s/24" % nac.victim_ip
        self.assertIn("ip addr replace %s dev br0" % address, ran)
        taken = len(ran)

        nac.stop()
        after = ran[taken:]

        self.assertIn("ip link set dev br0 address 00:11:22:33:44:55", after,
                      "the bridge kept the host's MAC")
        self.assertIn("ip route del default via %s dev br0" % nac.gateway_ip,
                      after,
                      "the host's default route was left on the bridge")
        self.assertIn("ip addr del %s dev br0" % address, after,
                      "the host's own address was left on the bridge, so "
                      "this implant still answers ARP for it")
        for table, iface in (("arptables", "eth0"), ("iptables", "eth1")):
            self.assertIn("%s -D OUTPUT -o %s -j DROP" % (table, iface),
                          after)

    def test_a_sequence_nobody_stopped_still_applies_its_rules(self):
        # The other half, so the guard cannot be "do nothing ever".
        nac = _make_nac()
        ran = []
        patchers = self.driven(nac, ran)
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = True
        nac._run_sequence()

        self.assertTrue([command for command in ran
                         if "link set dev br0 address" in command],
                        "the sequence took nothing at all: %r" % (ran,))
        self.assertEqual(nac._phase, "active")


class TestThePhaseIsWhatTheKernelAgreesTo(unittest.TestCase):
    """"active" is a claim about the bridge, so the bridge is asked.

    Every command in `apply_rewrite_rules` goes through `_run_quiet`,
    which discards its exit status -- a missing `ip`, a kernel that
    refuses the address, an interface that would not come up, all of them
    looked like success -- and `_phase` was set to "active" before the
    first of them. The way out's rung 4 reads that phase as its one
    durable statement that the switch has seen the MAC move, so it would
    have recorded an irreversible move that never happened and armed a
    restore that re-runs the sequence at every boot with no outage and no
    arithmetic.
    """

    def ran(self, nac, mac):
        recorded = []

        def run_quiet(command, *_args, **_kwargs):
            recorded.append(command)
            return _completed()

        def run(command, *_args, **_kwargs):
            recorded.append(command)
            return _completed()

        patchers = (patch("software.nac_bypass._run_quiet", run_quiet),
                    patch("software.nac_bypass._run", run),
                    patch.object(type(nac), "_bridge_mac", lambda _self: mac))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        return recorded

    def test_only_a_bridge_that_really_wore_the_mac_records_it(self):
        """The fact a teardown cannot take back, and nothing else.

        `main.py`'s deadline writes the one durable statement about the
        irreversible move from this flag. It used to read
        `_rewrite_attempted`, which `apply_rewrite_rules` sets *before*
        the MAC read-back -- so the record said "the bridge would not
        take its address, so nothing was rewritten" about a sequence
        where the MAC did move and five rules were applied, and about
        one where it did not, alike. `_phase` cannot tell them apart
        either: both end at `"idle"` through `stop()`.
        """
        for label, read_back, moved in (
                ("the bridge took it", "aa:bb:cc:dd:ee:ff", True),
                ("the bridge kept its own", "11:22:33:44:55:66", False)):
            with self.subTest(label):
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                nac.implant_mac = "11:22:33:44:55:66"
                self.assertFalse(nac._mac_moved)
                self.ran(nac, read_back)

                nac.apply_rewrite_rules()

                self.assertIs(
                    nac._mac_moved, moved,
                    "`_rewrite_attempted` is True in both of these, which "
                    "is why the deadline's record needs this one")
                self.assertTrue(
                    nac._rewrite_attempted,
                    "this test says nothing unless the flag it replaces is "
                    "set in both cases")

        # And a teardown does not take it back: the switch has seen the
        # MAC whatever this process does next.
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        self.ran(nac, "aa:bb:cc:dd:ee:ff")
        nac.apply_rewrite_rules()
        nac.stop()
        self.assertTrue(nac._mac_moved,
                        "the teardown erased the one fact it cannot undo")
        self.assertEqual(nac._phase, "idle")

    def test_a_bridge_that_took_the_mac_is_spoofed_and_not_yet_active(self):
        """Two statements, two phases, and they were one.

        `"spoofed"` says the switch has seen the MAC move -- the
        irreversible fact. `"active"` says the bridge also has an
        address and a route to use the identity with, and `main.py`
        reads *that* as the take: it writes
        `trigger.taken(..., started=True)`, the one durable record, and
        arms the restore to re-run the sequence at every boot.

        This line used to set `"active"` one phase before
        `configure_network`, whose DHCP arm runs for up to 90 s --
        measured in a two-process run, the record was on the disk
        saying `started: true` **3.9 s before** `_run_sequence` logged
        that the sequence was being torn down rather than recorded as a
        take.
        """
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        self.ran(nac, "aa:bb:cc:dd:ee:ff")

        nac.apply_rewrite_rules()

        self.assertEqual(nac._phase, "spoofed")
        self.assertNotEqual(
            nac._phase, "active",
            "main.py reads this phase as the take, and nothing has been "
            "given an address yet")

    def test_a_bridge_that_did_not_is_not(self):
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        recorded = self.ran(nac, "11:22:33:44:55:66")

        self.assertFalse(nac.apply_rewrite_rules())

        self.assertNotEqual(nac._phase, "active",
                            "the phase says the host's identity was taken "
                            "and the bridge still has this implant's own "
                            "address")
        # **And nothing was applied.** The read-back was added to keep
        # the phase honest and the rules went in anyway -- all nine of
        # them, including an ebtables SNAT on the switch-facing port that
        # matches *because* the rename failed. So the identity was taken
        # while the one durable record of that irreversible move said it
        # had not been.
        # The rules, by their appends: the teardown deletes rules with
        # the same names, and the MAC *attempt* is how the disagreement
        # was found in the first place.
        took = [command for command in recorded
                if " -A " in command
                and ("snat" in command or "SNAT" in command
                     or "mangle-mac-s" in command or "dnat" in command)]
        self.assertEqual(took, [],
                         "the host's identity was taken anyway: %r" % (took,))
        # And the bridge is put back to this implant's own address.
        self.assertIn("ip link set dev br0 address 11:22:33:44:55:66",
                      recorded)
        # And the four OUTPUT DROPs this sequence installed before the
        # read-back are removed. `stop()` flushes `-t nat`; these are in
        # the filter tables, so without `_go_live` they were left behind
        # -- and the way out's restore re-runs this at every boot, so
        # four more were appended each time and nothing removed them.
        for table, iface in (("arptables", "eth0"), ("arptables", "eth1"),
                             ("iptables", "eth0"), ("iptables", "eth1")):
            with self.subTest(drop="%s %s" % (table, iface)):
                rule = "%s -%%s OUTPUT -o %s -j DROP" % (table, iface)
                self.assertIn(rule % "A", recorded)
                self.assertIn(rule % "D", recorded)

        # **And they come off last of all.** `_go_silent` exists to keep
        # traffic off the wire while the rewrite is being configured, and
        # `stop()` is what puts this implant's own address back at the end
        # of it -- so removing the DROPs before the teardown would let
        # traffic leave under the host's address on a path whose own
        # record says the take failed.
        def first(fragment):
            for position, command in enumerate(recorded):
                if fragment in command:
                    return position
            self.fail("%r was never run: %r" % (fragment, recorded))

        self.assertLess(
            first("ip link set dev br0 address 11:22:33:44:55:66"),
            first("arptables -D OUTPUT -o eth0 -j DROP"),
            "the DROPs came off before the teardown put this implant's own "
            "address back, so traffic could leave under the host's: %r"
            % (recorded,))
        self.assertEqual(
            [command for command in recorded[-4:]
             if " -D OUTPUT " in command and command.endswith("-j DROP")],
            recorded[-4:],
            "the last thing this path does is not letting traffic out "
            "again: %r" % (recorded[-4:],))

    def test_a_refused_bridge_stops_the_sequence(self):
        # `configure_network` runs DHCP on the bridge under the host's
        # identity, which is the other half of taking it -- so the
        # sequence has to stop, not merely skip the rules.
        nac = _make_nac()
        recorded = []

        def run_quiet(command, *_args, **_kwargs):
            recorded.append(command)
            return _completed()

        def run(command, *_args, **_kwargs):
            recorded.append(command)
            if "tcp[13]" in command:
                return _completed(stdout=_PROVING_SYN)
            if "tcpdump" in command:
                return _completed(stdout=_PROVING_ARP)
            return _completed()

        for patcher in (patch("software.nac_bypass._run_quiet", run_quiet),
                        patch("software.nac_bypass._run", run),
                        patch("software.nac_bypass.time.sleep",
                              lambda _s: None),
                        patch.object(type(nac), "_bridge_mac",
                                     lambda _self: "11:22:33:44:55:66")):
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = True
        nac._run_sequence()

        # `configure_network` takes the static arm when the capture gave
        # both addresses, so the tell is an address and a default route on
        # the bridge under an identity the bridge refused.
        went_on = [command for command in recorded
                   if "dhclient" in command
                   or "ip addr replace" in command
                   or "route replace default" in command]
        self.assertEqual(went_on, [],
                         "the sequence configured the network under an "
                         "identity the bridge refused: %r" % (went_on,))
        self.assertNotEqual(nac._phase, "active")

    def test_a_successful_take_configures_the_network(self):
        # The path that was *not* broken, and the one nothing drove: the
        # whole sequence, to success. `apply_rewrite_rules` fell off its
        # end returning None, which `_run_sequence`'s new gate read as a
        # failure -- so every successful take stopped before
        # `configure_network`, and `bridge_tap.setup_bridge` gives `br0`
        # no address either. The identity taken, the one-shot spent, the
        # record saying it worked, and no address and no default route.
        nac = _make_nac()
        recorded = []

        def run_quiet(command, *_args, **_kwargs):
            recorded.append(command)
            return _completed()

        def run(command, *_args, **_kwargs):
            recorded.append(command)
            if "tcp[13]" in command:
                return _completed(stdout=_PROVING_SYN)
            if "tcpdump" in command:
                return _completed(stdout=_PROVING_ARP)
            return _completed()

        for patcher in (patch("software.nac_bypass._run_quiet", run_quiet),
                        patch("software.nac_bypass._run", run),
                        patch("software.nac_bypass.time.sleep",
                              lambda _s: None),
                        patch.object(type(nac), "_bridge_mac",
                                     lambda self: self.victim_mac)):
            patcher.start()
            self.addCleanup(patcher.stop)

        nac._running = True
        nac._run_sequence()

        self.assertEqual(nac._phase, "active")
        addressed = [command for command in recorded
                     if "ip addr replace" in command or "dhclient" in command]
        self.assertTrue(addressed,
                        "the identity was taken and the bridge was never "
                        "given an address: configure_network did not run")
        self.assertTrue([command for command in recorded
                         if "route replace default" in command
                         or "dhclient" in command])

    def test_apply_rewrite_rules_says_it_did(self):
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        self.ran(nac, "aa:bb:cc:dd:ee:ff")

        self.assertIs(nac.apply_rewrite_rules(), True,
                      "the docstring says it returns whether it did")

    def test_no_victim_mac_is_not_a_success(self):
        # `_run_sequence` stops on a False, and "we never learned a MAC"
        # has to be one of them: otherwise the sequence carries on to
        # `configure_network`.
        nac = _make_nac()
        self.assertFalse(nac.apply_rewrite_rules())

    def test_a_bridge_that_cannot_be_read_is_not_either(self):
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "11:22:33:44:55:66"
        self.ran(nac, None)

        nac.apply_rewrite_rules()

        self.assertNotEqual(nac._phase, "active")

    def test_it_reads_a_real_address_lower_cased(self):
        nac = _make_nac()
        with patch("software.nac_bypass.open",
                   mock_open(read_data="AA:BB:CC:DD:EE:FF\n"),
                   create=True):
            self.assertEqual(nac._bridge_mac(), "aa:bb:cc:dd:ee:ff")

    def test_a_bridge_with_no_sysfs_entry_reads_as_none(self):
        nac = _make_nac(config=_make_config())
        nac.bridge = "no-such-bridge-here"
        self.assertIsNone(nac._bridge_mac())


class TestStatus(unittest.TestCase):
    def test_status_returns_all_fields(self):
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.1"
        nac.gateway_mac = "11:22:33:44:55:66"
        nac.gateway_ip = "10.0.0.254"
        nac._phase = "active"

        s = nac.status
        self.assertEqual(s["phase"], "active")
        self.assertEqual(s["victim_mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(s["victim_ip"], "10.0.0.1")
        self.assertEqual(s["gateway_mac"], "11:22:33:44:55:66")
        self.assertEqual(s["gateway_ip"], "10.0.0.254")


if __name__ == "__main__":
    unittest.main()
