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


# **The bridge's own MAC, which every sequence now reads.**
# `apply_rewrite_rules` keys its two `ebtables snat` rules on it --
# they named the *upstream* NIC's address while the bridge wore the
# victim's, so neither could ever match a frame this implant
# originated -- and refuses to install anything when it cannot be
# read. On this host there is no `/sys/class/net/br0/address`.
_BRIDGE_OWN_MAC = "00:11:22:33:44:55"


def _bridge_answers(mac=_BRIDGE_OWN_MAC):
    return patch.object(NACBypass, "_bridge_mac", lambda _self: mac)


def _kernel_files():
    """`builtins.open` standing in for procfs, answering as procfs does.

    **`read_data="0\\n"` and not a bare `mock_open()`.** The bare form
    makes every read answer `""` while every write succeeds, which is a
    device whose `keep_addr_on_down` cannot be *read* and can be
    *written* -- and that is precisely the state
    `apply_rewrite_rules` once recorded in a blind-set of its own and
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
                patch.object(nac_mod, "_bridge_devices", lambda _b: ["br0"]), \
                patch.object(type(nac), "enable_eapol_forwarding",
                             lambda _s: True), \
                patch.object(type(nac), "discover_hosts", lambda _s: True), \
                _bridge_answers(), \
                patch.object(nac_mod, "_lease_fields",
                             lambda _p: ("10.20.9.10", 24, "10.20.0.1")), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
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
            caps, ["30"],
            "the capture caps moved, and `_SEQUENCE_DEADLINE`'s "
            "arithmetic is written against one cap of 30: the 60-second "
            "ARP capture went with the gateway arm it fed: %r" % (caps,))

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
        self.assertEqual(len(caps), 1, "%r" % (caps,))
        worst = pause + sum(caps) + nac_mod._NAC_DHCP_TIMEOUT
        self.assertEqual(worst, 130,
                         "the sequence's worst case changed; the comment "
                         "on `_SEQUENCE_DEADLINE` says 130")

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












class TestWhoseAddressTheHostsIs(unittest.TestCase):
    """`victim_ip` is the source address of the host's own IP packets.

    **It used to come from ARP's `tell`, called "its own address by
    definition".** Linux's default `arp_announce = 0` is documented as
    "use any local address, configured on any interface", so a `tell`
    routinely carries an address from a different NIC and a different
    subnet -- measured on a real host namespace, `192.168.50.5` from a
    `dummy0` while the host's address on this segment was
    `10.20.3.57`. The source address of a packet the host *sent here*
    cannot be anything else.
    """

    def _read(self, syn):
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        with patch.object(nac_mod, "_run", _discovery_shell(syn=syn)):
            self.assertTrue(nac.discover_hosts())
        return nac

    def test_a_group_source_names_no_host(self):
        # Measured: a line with `33:33:00:00:00:16` as the sender came
        # back with that address as the host, and the bridge would then
        # be told to rewrite from a multicast address.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        with patch.object(nac_mod, "_run", _discovery_shell(
                syn="33:33:00:00:00:16 > 02:00:00:00:00:01, ethertype "
                    "IPv4 (0x0800), length 74: 10.20.3.57.50001 > "
                    "1.1.1.1.443: Flags [S], length 0\n")):
            self.assertFalse(nac.discover_hosts())
        self.assertIsNone(nac.victim_mac)

    def test_the_source_address_of_the_hosts_own_syn(self):
        nac = self._read(
            "1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.50001 > 1.1.1.1.443: "
            "Flags [S], length 0\n")
        self.assertEqual(nac.victim_mac, "1a:85:b2:3a:6f:b7")
        self.assertEqual(nac.victim_ip, "10.20.3.57")

    def test_the_destination_address_is_not_the_hosts(self):
        # `addresses[0][1]` is where the old reader took the next hop's
        # destination from, and it is one index away from this one.
        nac = self._read(
            "1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.50001 > 1.1.1.1.443: "
            "Flags [S], length 0\n")
        self.assertNotEqual(nac.victim_ip, "1.1.1.1")

    def test_a_frame_whose_addresses_cannot_be_read_is_skipped(self):
        # A MAC with nothing to go with it is half an answer, and the
        # next frame may carry both.
        nac = self._read(
            "1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype IPv4 "
            "(0x0800), length 74: truncated\n"
            "1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.50002 > 8.8.8.8.443: "
            "Flags [S], length 0\n")
        self.assertEqual(nac.victim_ip, "10.20.3.57")

    def test_a_duplicate_address_probe_names_no_host(self):
        # RFC 5227: a probe sends from `0.0.0.0`, which claims nothing.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.implant_mac = "00:11:22:33:44:55"
        with patch.object(nac_mod, "_run", _discovery_shell(
                syn="1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype "
                    "IPv4 (0x0800), length 74: 0.0.0.0.50001 > "
                    "1.1.1.1.443: Flags [S], length 0\n")):
            self.assertFalse(nac.discover_hosts())
        self.assertIsNone(nac.victim_ip)
        self.assertIsNone(nac.victim_mac,
                          "a probe named the host, and nothing it says "
                          "about an address is usable")

    def test_no_gateway_is_ever_reported(self):
        """Seven rounds, seven defeated discriminators, and now none.

        The capture cannot determine the host's netmask, so
        "off-segment" is undecidable from it -- the last pair of proofs
        fell to an ordinary file server with an IP alias, measured end
        to end at 100% packet loss. `configure_network` asks DHCP.
        """
        nac = self._read(
            "1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.50001 > 1.1.1.1.443: "
            "Flags [S], length 0\n"
            "1a:85:b2:3a:6f:b7 > 42:4e:54:9f:d8:e4, ethertype IPv4 "
            "(0x0800), length 74: 10.20.3.57.50002 > 8.8.8.8.443: "
            "Flags [S], length 0\n")
        self.assertNotIn("gateway_mac", nac.status)
        self.assertNotIn("gateway_ip", nac.status)
        self.assertFalse(hasattr(nac, "gateway_mac"),
                         "the field is back, and with it the arm that "
                         "filled it from a guess")
        self.assertIsNone(nac.status["router"],
                          "a router was named before DHCP was asked")



class TestTheSixRulesAndWhatTheyRewrite(unittest.TestCase):
    """Phase 3 and phase 4, which replaced the MAC change.

    Putting the host's MAC on the bridge took the authenticated host
    off the network: a Linux bridge delivers frames addressed to its
    own MAC up the local stack and never forwards them. Measured on a
    real kernel with *only* that change and every rule table empty --
    **0%** packet loss with the implant's own MAC on the bridge,
    **100%** with the host's, 0% again when it was put back, and the
    kernel printing `br0: received packet on d0 with own address as
    source address`. EAPOL is a group address and still crossed, so the
    host stayed authenticated and became unreachable.

    Six rules do the work instead, and the whole set was measured end
    to end on a real bridge with a real DHCP server: implant 0% loss,
    host 0% loss, the router's neighbour table holding one MAC for two
    addresses, and every counter non-zero.
    """

    def _applied(self, victim_ip="10.20.3.57"):
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "02:00:00:00:00:99"
        nac.victim_ip = victim_ip
        ran = []
        patchers = (
            patch.object(nac_mod, "_run_quiet",
                         lambda command, *a, **k: ran.append(command) or True),
            patch.object(nac_mod, "_run", lambda *a, **k: _completed()),
            _bridge_answers(),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.assertTrue(nac.apply_rewrite_rules())
        return nac, ran

    def test_the_bridge_keeps_its_own_mac(self):
        _nac, ran = self._applied()
        self.assertFalse(
            [c for c in ran if "link set dev br0 address" in c],
            "the bridge's MAC was changed, which makes the kernel "
            "swallow every frame addressed to the authenticated host: "
            "measured at 100%% packet loss")

    def test_outbound_is_rewritten_from_the_bridges_own_mac(self):
        """The snat rules named the *upstream* NIC's address.

        A bridge takes the lowest of its ports' addresses, so
        `implant_mac` is only sometimes the bridge's -- and while the
        bridge wore the victim's MAC it never was, so neither rule
        could match a frame this implant originated. Measured: the
        second one's counter read 0.
        """
        _nac, ran = self._applied()
        for device in ("eth0", "br0"):
            self.assertIn(
                "ebtables -t nat -A POSTROUTING -s %s -o %s -j snat "
                "--to-source aa:bb:cc:dd:ee:ff" % (_BRIDGE_OWN_MAC, device),
                ran,
                "nothing rewrites what leaves by %s, so this implant's "
                "own frames go out under its own MAC and the port sees "
                "two" % device)
        self.assertFalse(
            [c for c in ran if "snat --to-source" in c
             and "-s 02:00:00:00:00:99" in c],
            "the rules key on the upstream NIC's address, which is not "
            "the address the bridge sends from")

    def test_arp_is_rewritten_in_both_directions(self):
        # Without the reply arm the router never learns this implant's
        # address at the host's MAC, and the switch then sees two.
        _nac, ran = self._applied()
        for opcode in ("request", "reply"):
            self.assertIn(
                "arptables -A OUTPUT -o br0 --opcode %s -j mangle "
                "--mangle-mac-s aa:bb:cc:dd:ee:ff" % opcode, ran)

    def test_a_bridge_whose_own_mac_cannot_be_read_installs_nothing(self):
        """The one thing in phase 3 that can fail, and it is read.

        Every command here goes through `_run_quiet`, which discards
        its exit status, so the bridge's own address is the only fact
        the rules depend on that this method can check.
        """
        from software import nac_bypass as nac_mod

        for label, answer in (("unreadable", None),
                              ("already the host's", "aa:bb:cc:dd:ee:ff")):
            with self.subTest(label):
                nac = _make_nac()
                nac.victim_mac = "aa:bb:cc:dd:ee:ff"
                nac.implant_mac = "02:00:00:00:00:99"
                ran = []
                with patch.object(nac_mod, "_run_quiet",
                                  lambda c, *a, **k: ran.append(c) or True), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()), \
                        patch.object(NACBypass, "_bridge_mac",
                                     lambda _s: answer):
                    with self.assertLogs("raccoon.nac", level="ERROR"):
                        self.assertFalse(nac.apply_rewrite_rules())
                self.assertFalse(
                    [c for c in ran if "snat --to-source" in c
                     and " -A " in c],
                    "a rewrite rule went in with nothing to rewrite from")
                self.assertFalse(nac._rules_applied)

    def test_the_rules_applied_fact_is_recorded(self):
        # `main.py`'s deadline writes the one durable statement about
        # this rung from it: the switch has seen this implant's frames
        # under the host's MAC.
        nac, _ran = self._applied()
        self.assertTrue(nac._rules_applied)
        nac.stop()
        self.assertTrue(nac._rules_applied,
                        "the teardown erased the one fact it cannot undo")

    def _configured(self, leased="10.20.9.10", prefix=16,
                    router="10.20.0.1", victim_ip="10.20.3.57"):
        from software import nac_bypass as nac_mod

        nac, ran = self._applied(victim_ip=victim_ip)
        del ran[:]
        with patch.object(nac_mod, "_lease_fields",
                          lambda _p: (leased, prefix, router)), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            answer = nac.configure_network()
        return nac, ran, answer

    def test_a_stale_pid_file_is_not_released_against(self):
        """`dhclient -r -pf <file>` ends whatever that file names.

        The private `-pf` exists so this rung's release cannot end the
        radio rung's client, which the shared default did -- and a file
        left behind by a client the kernel killed, plus pid reuse,
        re-opens it against any process at all. Measured on a real
        kernel: a `-pf` naming an unrelated `sleep` was killed and the
        release exited 0.
        """
        from software import nac_bypass as nac_mod

        nac, ran = self._applied()
        nac._lease_taken = True
        del ran[:]
        with patch.object(nac_mod, "_pid_file_names_a_client",
                          lambda _p: False), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                nac.stop()
        self.assertFalse(
            [c for c in ran if "dhclient -r" in c],
            "a release was asked for against a pid file that names "
            "something else: %r" % (ran,))
        self.assertIn("does not name a running dhclient",
                      " ".join(logs.output))
        self.assertTrue(
            [s for s in nac._teardown_left if "no longer names a dhclient"
             in s],
            "a lease left allocated was not named: %r"
            % (nac._teardown_left,))

    def test_a_pid_file_is_read_against_the_process_that_holds_it(self):
        from software import nac_bypass as nac_mod
        import os

        path = os.path.join(self.id().rsplit(".", 1)[0], "")  # unused
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("%d\n" % os.getpid())
            mine = handle.name
        self.addCleanup(os.unlink, mine)
        # This process is not a dhclient, so its own pid is refused --
        # which is the whole point: the check is about *what* holds the
        # pid, not about whether something does.
        self.assertFalse(nac_mod._pid_file_names_a_client(mine))
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("nonsense")
            bad = handle.name
        self.addCleanup(os.unlink, bad)
        self.assertFalse(nac_mod._pid_file_names_a_client(bad))
        self.assertFalse(nac_mod._pid_file_names_a_client(
            mine + "-does-not-exist"))

    def test_a_chain_the_sweep_could_not_read_reaches_the_answer(self):
        """`main.py` turns a non-empty residue list into `"failed"`.

        `status["blind"]` has no production reader at all, so a chain
        the sweep could not look in was a teardown that answered clean
        over rules it had not been able to look for.
        """
        from software import nac_bypass as nac_mod

        nac, _ran = self._applied()
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed(
                stderr="Another app is currently holding the xtables "
                       "lock", rc=4)), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            with self.assertLogs("raccoon.nac", level="WARNING"):
                nac.stop()
        self.assertEqual(
            len([s for s in nac._teardown_left
                 if "could not look for its own rules" in s]), 3,
            "a chain the sweep could not read is not in the teardown's "
            "answer: %r" % (nac._teardown_left,))

    def test_the_teardown_flushes_no_table(self):
        """Restored: the mutation survived, and the harm is unrecoverable.

        `ebtables -t nat -F` takes every NAT rule on the device -- an
        operator's `MASQUERADE` for their own uplink, a `DNAT` for a
        listener, and the inbound pairs this sequence is about to
        install -- and **the only record of a flushed rule is the
        rule**. That is the ruling this file makes about the main
        table's default and about table 100, applied here.
        """
        from software import nac_bypass as nac_mod

        nac, ran = self._applied()
        del ran[:]
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            nac.stop()
        self.assertFalse(
            [c for c in ran if c.endswith(" -F") or " -F " in c],
            "the teardown flushes a table, which takes rules nothing "
            "here can put back: %r" % (ran,))

    def test_status_reports_the_router_and_the_address_it_took(self):
        # Restored: both mutations survived, because the only assertion
        # about these fields was `assertIsNone` at a point where they
        # must be None -- too loose to tell "reports it" from "never
        # reports it".
        nac, _ran, answer = self._configured()
        self.assertTrue(answer)
        state = nac.status
        self.assertEqual(state["router"], "10.20.0.1",
                         "status does not name the gateway this rung "
                         "points the device at: %r" % (state,))
        self.assertEqual(state["victim_ip"], "10.20.3.57",
                         "status does not name the host whose identity "
                         "this rung took: %r" % (state,))
        self.assertEqual(state["address"], "10.20.9.10/16",
                         "status does not name the address this implant "
                         "actually holds: %r" % (state,))

    def test_a_repeat_does_not_overwrite_the_original_ipv6_setting(self):
        """`setdefault`, because the second climb reads this rung's own 1.

        Restored: the mutation survived. The restore runs the sequence
        again at every boot, and a second pass that recorded `1` as
        "what this was before" would put IPv6 back **off** on a port
        the operator had it on.
        """
        from software import nac_bypass as nac_mod

        kernel = {"eth0": "0", "eth1": "0"}
        with patch.object(nac_mod, "_ipv6_read", lambda d: kernel.get(d)), \
                patch.object(nac_mod, "_ipv6_write",
                             lambda d, v: kernel.__setitem__(d, v) or True):
            nac, _ran = self._applied()
            self.assertEqual(nac._ipv6_was, {"eth0": "0", "eth1": "0"})
            # The second climb, with this rung's own `1` in the kernel.
            self.assertTrue(nac.apply_rewrite_rules())
            self.assertEqual(
                nac._ipv6_was, {"eth0": "0", "eth1": "0"},
                "a repeat recorded this rung's own setting as the "
                "original, so the teardown leaves IPv6 off")

    def test_a_port_whose_ipv6_could_not_be_turned_off_is_not_claimed(self):
        # Restored: the mutation survived. A device this rung failed to
        # change is not one it may claim to put back -- the teardown
        # would otherwise write `0` onto a port an operator had at `1`.
        from software import nac_bypass as nac_mod

        kernel = {"eth0": "1", "eth1": "0"}

        def write(device, value):
            if device == "eth0":
                return False
            kernel[device] = value
            return True

        with patch.object(nac_mod, "_ipv6_read", lambda d: kernel.get(d)), \
                patch.object(nac_mod, "_ipv6_write", write), \
                self.assertLogs("raccoon.nac", level="WARNING") as logs:
            nac, _ran = self._applied()
        self.assertEqual(
            nac._ipv6_was, {"eth1": "0"},
            "a port this rung could not change is recorded as its own: "
            "%r" % (nac._ipv6_was,))
        self.assertIn("IPv6 could not be turned off", " ".join(logs.output))

    def test_an_address_the_kernel_prints_twice_gets_one_pair(self):
        # Restored: the mutation survived. Two identical rules and one
        # `-D` leaves one behind -- the same footprint
        # `enable_eapol_forwarding` was fixed for.
        from software import nac_bypass as nac_mod

        nac, _ran = self._applied()
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed(
                stdout="2: br0    inet 10.20.9.10/16 scope global br0\n"
                       "2: br0    inet 10.20.9.10/16 scope global br0\n")):
            self.assertEqual(nac._bridge_addresses(), ["10.20.9.10"])
            self.assertEqual(len(nac._inbound_rules()), 2,
                             "an address printed twice got two pairs")

    def test_a_route_the_kernel_refuses_is_not_a_take(self):
        """The only guard on the failure path of the only one-shot rung.

        **Restored**: a mass deletion of ~100 tests took it, and round
        61 measured the mutation surviving. `configure_network`'s
        answer is what `_run_sequence` reads -- with `if not routed:`
        gone it returns True, `_phase` becomes `"active"`, `main.py`
        writes `started: true`, the one-shot is spent, and the bridge
        has six rules under the host's MAC and no default route. A
        gateway outside the bridge's prefix produces exactly that
        refusal, measured.
        """
        from software import nac_bypass as nac_mod

        nac, ran = self._applied()
        del ran[:]

        def refuses_the_route(command, *a, **k):
            ran.append(command)
            return "route replace default" not in command

        with patch.object(nac_mod, "_run_quiet", refuses_the_route), \
                patch.object(nac_mod, "_lease_fields",
                             lambda _p: ("10.20.9.10", 16, "10.20.0.1")), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()):
            with self.assertLogs("raccoon.nac", level="ERROR") as logs:
                answer = nac.configure_network()

        self.assertFalse(
            answer,
            "a default route the kernel refused was reported as a take, "
            "so the one-shot is spent on a rung nothing can leave by")
        self.assertIn("no way out", " ".join(logs.output))
        self.assertIsNone(nac._route_taken,
                          "a route the kernel refused was recorded as "
                          "this rung's, so the teardown claims to undo it")

    def test_the_address_is_remembered_even_when_the_route_is_refused(self):
        """`stop()` has to take the lease off the bridge either way.

        It is on the bridge the moment `ip addr replace` ran, and a
        teardown that does not know its own address leaves this
        implant's lease on an 802.1X port with the log saying the
        bridge forwards untouched. Round 61 found this untested
        because the teardown test set `_address_taken` by hand -- "the
        test does the production line's work itself".
        """
        from software import nac_bypass as nac_mod

        for label, routed in (("the route went in", True),
                              ("the route was refused", False)):
            with self.subTest(label):
                nac, ran = self._applied()
                del ran[:]
                with patch.object(
                        nac_mod, "_run_quiet",
                        lambda c, *a, **k: ran.append(c) or (
                            routed or "route replace default" not in c)), \
                        patch.object(nac_mod, "_lease_fields",
                                     lambda _p: ("10.20.9.10", 16,
                                                 "10.20.0.1")), \
                        patch.object(nac_mod, "_displaced_routes",
                                     lambda _b: []), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()):
                    nac.configure_network()
                self.assertEqual(
                    nac._address_taken, "10.20.9.10/16",
                    "the address this rung put on the bridge is not "
                    "remembered, so `stop()` leaves it there")

    def test_a_lease_that_was_obtained_is_released_even_if_it_is_refused(
            self):
        """`_lease_taken` is set by the *acquire*, not by the accept.

        A lease the server has handed out is the server's record
        whatever this sequence then decides about it, and `stop()`'s
        `dhclient -r` is the only thing that gives it back. Recorded
        after the duplicate check instead, a refused lease stayed
        allocated for its whole lifetime -- under the host's MAC, in
        the server's database, where a defender reading it sees two
        leases for one port.
        """
        nac, _ran, answer = self._configured(leased="10.20.3.57")
        self.assertFalse(answer, "the duplicate lease was accepted")
        self.assertTrue(
            nac._lease_taken,
            "a lease this sequence obtained and then refused is not "
            "recorded, so nothing releases it")

    def test_a_second_climb_records_its_gateway_once(self):
        """The restore runs this again at every boot.

        `stop()` walks `_routes_taken` and deletes one default route per
        entry, then reads the table to decide whether what is left is
        residue -- so a duplicate makes the ledger able to claim two
        routes where one existed. Found by a mutation sweep generated
        from the file's own syntax tree: flipping `not in` to `in`
        survived 204 tests, at this site and at the reconciler's.
        """
        nac, _ran, answer = self._configured()
        self.assertTrue(answer)
        self.assertEqual(nac._routes_taken, ["10.20.0.1"])

        from software import nac_bypass as nac_mod

        with patch.object(nac_mod, "_lease_fields",
                          lambda _p: ("10.20.9.10", 16, "10.20.0.1")), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(nac_mod, "_run_quiet", lambda *a, **k: True), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()):
            self.assertTrue(nac.configure_network())
        self.assertEqual(
            nac._routes_taken.count("10.20.0.1"), 1,
            "a second climb recorded the same gateway again, so the "
            "teardown deletes it twice and may call it residue: %r"
            % (nac._routes_taken,))

    def test_a_lease_with_no_router_is_not_configured(self):
        # Restored: the mutation survived. Without the guard the
        # sequence runs `ip route replace default via  dev br0` -- no
        # gateway at all -- and reports a take.
        from software import nac_bypass as nac_mod

        for label, lease in (("no router", ("10.20.9.10", 16, "")),
                             ("no address", ("", 16, "10.20.0.1"))):
            with self.subTest(label):
                with self.assertLogs("raccoon.nac", level="ERROR") as logs:
                    nac, ran, answer = self._configured(
                        leased=lease[0], prefix=lease[1], router=lease[2])
                self.assertFalse(answer)
                self.assertIn("neither", " ".join(logs.output))
                self.assertFalse(
                    [c for c in ran if "addr replace" in c
                     or "route replace" in c],
                    "a lease this sequence could not use was configured "
                    "anyway: %r" % (ran,))

    def test_the_lease_pair_is_a_host_match_and_not_a_subnet(self):
        """One `.split("/")[0]` stands between a pair and the segment.

        Measured on a real kernel with the prefix left on: `--ip-dst
        10.77.0.0/16` matched nine of the authenticated host's own
        frames, and with `ip_forward=0` the host was gone in both
        directions. The sibling test could not tell the two apart --
        `"10.20.9.10" in "--ip-dst 10.20.9.10/16"` is True.
        """
        _nac, ran, answer = self._configured()
        self.assertTrue(answer)
        pairs = [c for c in ran if "PREROUTING" in c]
        self.assertEqual(len(pairs), 2, "%r" % (ran,))
        for command in pairs:
            self.assertNotIn(
                "10.20.9.10/16", command,
                "the lease's pair carries its prefix, which makes it a "
                "subnet match that takes the host's own traffic: %r"
                % (command,))

    def test_inbound_is_one_pair_per_address_the_bridge_holds(self):
        """Three shapes were wrong before this one, each differently.

          * `-s <gateway_mac> -d <victim_mac>` took **every** frame the
            router sent the host -- the host lost its network.
          * `--ip-dst <own lease>` took exactly one address: measured,
            the operator's documented management address on `br0` went
            from 0% packet loss to **100%** the moment this rung fired,
            and the operator's packets for it were delivered to the
            authenticated workstation's NIC.
          * `! --ip-dst <victim_ip>` covered every address this device
            holds and broke the **host** instead: measured, a host that
            took a second address of its own lost it both ways.

        So the question is put to the kernel, one pair per answer. A
        host's addresses are never the bridge's.
        """
        from software import nac_bypass as nac_mod

        nac, ran = self._applied()
        self.assertFalse(
            [c for c in ran if "PREROUTING" in c],
            "a bridge with no address of its own got an inbound rule, "
            "which can then only be for the host's: %r" % (ran,))

        del ran[:]
        # **Real `ip -4 -o addr show` text**, which puts the prefix on
        # the address and a `brd` of its own on the line: without the
        # `/` anchor the reader took `10.20.9.255` from `brd` as a
        # third address of the bridge's and installed a pair for it.
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed(
                stdout="2: br0    inet 10.20.9.10/16 brd 10.20.9.255 "
                       "scope global br0\\       valid_lft forever\n"
                       "2: br0    inet 10.20.3.200/16 brd 10.20.3.255 "
                       "scope global secondary br0\n")):
            for rule in nac._inbound_rules():
                nac_mod._run_quiet("%s -A %s" % rule)

        for address in ("10.20.9.10", "10.20.3.200"):
            for match in ("-p IPv4 --ip-dst", "-p ARP --arp-ip-dst"):
                self.assertIn(
                    "ebtables -t nat -A PREROUTING -i eth0 -d "
                    "aa:bb:cc:dd:ee:ff %s %s -j dnat --to-destination %s"
                    % (match, address, _BRIDGE_OWN_MAC), ran,
                    "nothing hands %s %s back to the bridge, so the "
                    "router's answer goes to the host instead"
                    % (match, address))
        self.assertEqual(len([c for c in ran if "PREROUTING" in c]), 4,
                         "%r" % (ran,))
        self.assertFalse(
            [c for c in ran if "10.20.3.57" in c],
            "an inbound rule names the host's own address, which is how "
            "two of the three earlier shapes broke one side or the other")

    def test_ipv6_goes_off_on_the_member_ports_and_comes_back(self):
        """The one leak no rule of this rung's can reach.

        Everything the *bridge* sends carries the bridge's own MAC and
        is rewritten. A frame the kernel emits on an enslaved member
        port carries **that port's** MAC and never traverses the
        bridge's netfilter hooks -- measured on a real bridge after the
        sequence went active and the switch-facing port was flapped,
        eight frames under the port's own address: MLD reports, a
        neighbour solicitation and a router solicitation. On a port
        with port security a second source address *is* the violation,
        and the page promises one MAC.
        """
        from software import nac_bypass as nac_mod

        kernel = {"eth0": "0", "eth1": "0", "br0": "0"}
        with patch.object(nac_mod, "_ipv6_read", lambda d: kernel.get(d)), \
                patch.object(nac_mod, "_ipv6_write",
                             lambda d, v: kernel.__setitem__(d, v) or True):
            nac, _ran = self._applied()
            self.assertEqual(
                (kernel["eth0"], kernel["eth1"]), ("1", "1"),
                "a member port can still send a neighbour or multicast "
                "frame under its own MAC")
            self.assertEqual(kernel["br0"], "0",
                             "the bridge's own IPv6 was turned off, and "
                             "its frames are rewritten anyway")

            nac.stop()
            self.assertEqual(
                (kernel["eth0"], kernel["eth1"]), ("0", "0"),
                "the teardown left IPv6 off on a port it turned off")
            self.assertEqual(nac._teardown_left, [])

    def test_an_ipv6_setting_that_will_not_go_back_is_named(self):
        # An operator who finds IPv6 dead on a port needs to know why,
        # and `main.py` turns a non-empty residue list into `failed`.
        from software import nac_bypass as nac_mod

        kernel = {"eth0": "0", "eth1": "0"}

        def write(device, value):
            if value == "0":
                return False          # the kernel refuses the restore
            kernel[device] = value
            return True

        with patch.object(nac_mod, "_ipv6_read", lambda d: kernel.get(d)), \
                patch.object(nac_mod, "_ipv6_write", write):
            nac, _ran = self._applied()
            nac.stop()

        self.assertEqual(
            len([left for left in nac._teardown_left
                 if "IPv6 is still off" in left]), 2,
            "a port left without IPv6 was not named: %r"
            % (nac._teardown_left,))

    def test_a_refused_write_over_a_value_already_right_is_not_residue(
            self):
        """sysfs settles it, not the exit status.

        The same ruling `stop()`'s MAC read-back once needed: a refused
        write over a device that already holds the right value answered
        `failed` and sent somebody to recover a clean device.
        """
        from software import nac_bypass as nac_mod

        kernel = {"eth0": "0", "eth1": "0"}
        allow = {"on": True}

        def write(device, value):
            if value == "0" and not allow["on"]:
                return False
            kernel[device] = value
            return True

        with patch.object(nac_mod, "_ipv6_read", lambda d: kernel.get(d)), \
                patch.object(nac_mod, "_ipv6_write", write):
            nac, _ran = self._applied()
            # The kernel has gone back to 0 by itself -- a device
            # re-created under the same name, say -- and refuses the
            # write that would set what is already there.
            kernel["eth0"] = kernel["eth1"] = "0"
            allow["on"] = False
            nac.stop()

        self.assertEqual(
            nac._teardown_left, [],
            "a refused write over a value that is already right was "
            "reported as residue: %r" % (nac._teardown_left,))

    def test_the_address_residue_is_the_tables_answer_not_an_exit_status(
            self):
        """The ruling the route delete beside it already follows.

        `ip addr del` answers exit 2 with `Error: ipv4: Address not
        found.` for an address that is already gone -- measured -- and
        `watchdog.restart_bridge` deletes and re-adds the bridge, which
        takes every address with it. So the one durable record said
        `failed` for ever about an address that was not there,
        `_installed` went back to True, and every later `stop()`
        repeated it.
        """
        from software import nac_bypass as nac_mod

        for label, still_there, expected in (
                ("the address is gone", [], 0),
                ("the address is still there", ["10.20.9.10"], 1)):
            with self.subTest(label):
                nac, _ran = self._applied()
                nac._address_taken = "10.20.9.10/16"
                asked = []
                with patch.object(nac_mod, "_run_quiet",
                                  lambda c, *a, **k: asked.append(c)
                                  or False), \
                        patch.object(type(nac), "_bridge_addresses",
                                     lambda _s: still_there), \
                        patch.object(nac_mod, "_run",
                                     lambda *a, **k: _completed()), \
                        patch.object(nac_mod, "_displaced_routes",
                                     lambda _b: []):
                    nac.stop()
                self.assertIn(
                    "ip addr del 10.20.9.10/16 dev br0", asked,
                    "the address was never asked to come off, so the "
                    "table's answer is about nothing: %r" % (asked,))
                named = [left for left in nac._teardown_left
                         if "10.20.9.10" in left]
                self.assertEqual(
                    len(named), expected,
                    "the delete's exit status decided instead of the "
                    "table: %r" % (nac._teardown_left,))
                if not expected:
                    self.assertIsNone(nac._address_taken)
                else:
                    self.assertIn("leased as the host", named[0],
                                  "the sentence calls this implant's own "
                                  "lease the host's address")

    def test_a_port_without_the_knob_is_left_alone(self):
        # A device whose `disable_ipv6` cannot be read has no IPv6 to
        # leak, and nothing for the teardown to put back.
        from software import nac_bypass as nac_mod

        wrote = []
        with patch.object(nac_mod, "_ipv6_read", lambda _d: None), \
                patch.object(nac_mod, "_ipv6_write",
                             lambda d, v: wrote.append((d, v)) or True):
            nac, _ran = self._applied()
            nac.stop()
        self.assertEqual(wrote, [],
                         "a device with no `disable_ipv6` was written to")
        self.assertEqual(nac._teardown_left, [])

    def test_the_lease_gets_its_own_pair_when_dhcp_names_it(self):
        # `apply_rewrite_rules` installs for the addresses the bridge
        # already has; the lease does not exist then.
        nac, ran, answer = self._configured()
        self.assertTrue(answer)
        self.assertEqual(
            len([c for c in ran if "PREROUTING" in c and "10.20.9.10" in c]),
            2, "the lease has no inbound pair, so nothing the router "
               "sends back to it reaches this device: %r" % (ran,))

    def test_the_install_and_the_reconciler_add_from_one_list(self):
        """Four rules, one text, two callers.

        `apply_rewrite_rules` held these as literals beside the list,
        so there were two copies of every rule's words -- and the
        sweep's shape key is derived from the fields they name, which
        makes a rule the sweep cannot recognise a rule nothing
        deletes.
        """
        nac, ran = self._applied()
        adds = ["%s -A %s" % pair for pair in
                (nac._outbound_rules() + nac._arp_mangle_rules())]
        self.assertEqual(len(adds), 4,
                         "the add-list no longer covers the four rules "
                         "that are not per-address: %r" % (adds,))
        for what, count in (("POSTROUTING", 2), ("arptables", 2)):
            self.assertEqual(
                len([spec for spec in adds if what in spec]), count,
                "%s is not in the list the install adds from, so the "
                "reconciler cannot re-key it: %r" % (what, adds))
        # Every one names the host's MAC, which is the marker the sweep
        # and `_identity_rules_left` both key on -- and the only marker
        # that no boot of this device changes.
        for spec in adds:
            self.assertIn("aa:bb:cc:dd:ee:ff", spec, "%r" % (spec,))
        # And the install really ran exactly these.
        for spec in adds:
            self.assertIn(spec, ran,
                          "the install's own command is not the one this "
                          "list names, so the two have drifted: %r"
                          % (ran,))

    def test_the_sweep_survives_this_devices_own_boot(self):
        """The key may not be the bridge's MAC, which this image changes.

        `raccoon-macspoof.service` -- installed **and** `systemctl
        enable`d by both setup scripts -- runs `macchanger -m
        <OUI>:$(openssl rand -hex 3)` on both member ports before
        `network-pre.target`, so the bridge's MAC is different at every
        boot. Keyed on it, the sweep could recognise neither a previous
        boot's inbound pair nor its two `snat` rules: measured over two
        boots, boot 1's rules survived, stood **first** in their chains
        and won, and the implant's own lease and the operator's
        management address were both at 100% packet loss while `status`
        said `active`. Control: deleting just boot 1's four `dnat`
        rules restored 0%.

        So the key is the **host's** MAC, which every one of the six
        rules names and which no boot of this device changes, plus the
        rule's shape -- an operator's own `dnat` to this bridge for a
        listener names neither.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        patcher = _bridge_answers()
        patcher.start()
        self.addCleanup(patcher.stop)
        nac._rewrite_from = nac._bridge_mac()
        old_boot = "0a:0b:0c:0d:0e:0f"       # the MAC of a previous boot
        self.assertNotEqual(old_boot, _BRIDGE_OWN_MAC)

        chains = {
            "POSTROUTING":
                "Bridge chain: POSTROUTING, entries: 3, policy: ACCEPT\n"
                "-s %s -o eth0 -j snat --to-src aa:bb:cc:dd:ee:ff "
                "--snat-target ACCEPT\n"
                "-s %s -o br0 -j snat --to-src aa:bb:cc:dd:ee:ff "
                "--snat-target ACCEPT\n"
                "-s de:ad:be:ef:00:01 -o eth0 -j snat "
                "--to-src 02:00:00:00:00:99 --snat-target ACCEPT\n"
                % (old_boot, old_boot),
            "PREROUTING":
                "Bridge chain: PREROUTING, entries: 4, policy: ACCEPT\n"
                "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 --ip-dst 10.77.0.120 "
                "-j dnat --to-dst %s --dnat-target ACCEPT\n"
                "-p ARP -d aa:bb:cc:dd:ee:ff -i eth0 "
                "--arp-ip-dst 10.77.0.120 -j dnat --to-dst %s "
                "--dnat-target ACCEPT\n"
                "-p IPv4 -i eth0 --ip-proto tcp --ip-dport 8443 -j dnat "
                "--to-dst %s --dnat-target ACCEPT\n"
                "-i eth0 -j dnat --to-dst de:ad:be:ef:00:01 "
                "--dnat-target ACCEPT\n"
                % (old_boot, old_boot, _BRIDGE_OWN_MAC),
            "OUTPUT":
                "-A OUTPUT -j mangle -o br0 --opcode 1 "
                "--mangle-mac-s aa:bb:cc:dd:ee:ff\n"
                "-A OUTPUT -j mangle -o br0 --opcode 2 "
                "--mangle-mac-s aa:bb:cc:dd:ee:ff\n"
                "-A OUTPUT -j mangle -o br0 "
                "--mangle-mac-s 02:00:00:00:00:99\n",
        }

        def read(command, *a, **k):
            for chain, text in chains.items():
                if command.endswith(chain):
                    return _completed(stdout=text)
            return _completed()

        ran = []
        with patch.object(nac_mod, "_run", read), \
                patch.object(nac_mod, "_run_quiet",
                             lambda c, *a, **k: ran.append(c) or True):
            removed = nac._sweep_own_rules()

        self.assertEqual(
            len(ran), 6,
            "the six rules of a boot whose bridge MAC is gone were not "
            "all swept, or something else was: %r" % (ran,))
        self.assertEqual(len(removed), 6)
        # The previous boot's rules go, every one of them, including the
        # two that name only the old bridge MAC and the host's.
        self.assertEqual(
            len([c for c in ran if old_boot in c]), 4,
            "a previous boot's rules were left in the chains, which is "
            "where they stand first and win: %r" % (ran,))
        self.assertEqual(
            len([c for c in ran if "--opcode" in c]), 2,
            "the two arptables manglings were not swept: %r" % (ran,))
        # And nobody else's.
        self.assertFalse(
            [c for c in ran if "de:ad:be:ef:00:01" in c
             or "02:00:00:00:00:99" in c],
            "a rule that is not this rung's was deleted: %r" % (ran,))
        self.assertFalse(
            [c for c in ran if "8443" in c],
            "an operator's own port-forward to this bridge was deleted: "
            "the previous key did exactly that, measured")
        # The printed form becomes a spec its own tool takes back.
        for command in ran:
            self.assertNotIn("--dnat-target", command)
            self.assertNotIn("--snat-target", command)
            self.assertNotIn("--to-dst", command)
            self.assertNotIn("--to-src ", command)
        for command in [c for c in ran if "arptables" in c]:
            self.assertTrue(command.startswith("arptables -D OUTPUT -j"),
                            "`arptables -S`'s own `-A OUTPUT` prefix was "
                            "not taken off: %r" % (command,))

    def test_a_chain_that_cannot_be_read_is_not_a_chain_without_rules(self):
        """Unknown is not absent, the ruling this file already makes.

        `xtables`/`nft` lock contention against this device's own
        sniffer, or a chain this kernel will not show, answered "no
        rules of mine here" -- silently, into an accumulation nothing
        could then find.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        ran = []
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed(
                stderr="Another app is currently holding the xtables "
                       "lock", rc=4)), \
                patch.object(nac_mod, "_run_quiet",
                             lambda c, *a, **k: ran.append(c) or True):
            with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                nac._sweep_own_rules()
        self.assertEqual(ran, [])
        self.assertEqual(
            len(nac._sweep_blind), 3,
            "a chain that refused to be read was recorded as clear: %r"
            % (nac._sweep_blind,))
        self.assertIn("xtables", " ".join(logs.output))

    def test_a_tool_that_is_not_installed_claims_nothing(self):
        # A rule `apply_rewrite_rules` could not add is not residue, so
        # a missing binary is a different answer from a refused read.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"

        def missing(command, *a, **k):
            raise FileNotFoundError(2, "No such file or directory")

        with patch.object(nac_mod, "_run", missing):
            nac._sweep_own_rules()
        self.assertEqual(nac._sweep_blind, [])

    def _fingerprint(self, mac="aa:bb:cc:dd:ee:ff", post=2, arp=2):
        """The chains as the kernel prints them, with `post`+`arp` rules."""
        chains = {
            "POSTROUTING": "".join(
                "-s 0a:0b:0c:0d:0e:0f -o %s -j snat --to-src %s "
                "--snat-target ACCEPT\n" % (device, mac)
                for device in ("eth0", "br0")[:post]),
            "PREROUTING": "",
            "OUTPUT": "".join(
                "-A OUTPUT -j mangle -o br0 --opcode %d "
                "--mangle-mac-s %s\n" % (opcode, mac)
                for opcode in (1, 2)[:arp]),
        }

        def read(command, *a, **k):
            for name, text in chains.items():
                if command.endswith(name):
                    return _completed(stdout=text)
            return _completed()

        return read

    def test_a_process_that_never_climbed_deletes_on_the_whole_fingerprint(
            self):
        """`main.py` holds a fresh object on every shutdown.

        Measured before this: such an object could neither sweep nor
        report, because both were keyed on `victim_mac` and only
        `discover_hosts` sets it -- so two `dnat` rules under an
        authenticated workstation's MAC stayed live in the kernel while
        `_stop_the_sequence` answered `torn-down`. The rules state the
        identity themselves.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        self.assertIsNone(nac.victim_mac)
        ran = []
        with patch.object(nac_mod, "_run", self._fingerprint()), \
                patch.object(nac_mod, "_run_quiet",
                             lambda c, *a, **k: ran.append(c) or True):
            self.assertEqual(nac._rewritten_identity(), "aa:bb:cc:dd:ee:ff")
            nac._sweep_own_rules()
        self.assertEqual(
            len([c for c in ran if "aa:bb:cc:dd:ee:ff" in c]), 4,
            "a fresh object could not delete the rules a previous one "
            "left, so nothing deletes them: %r" % (ran,))

    def test_the_lease_pair_is_not_installed_twice(self):
        """One writer, because two call sites both added without asking.

        `apply_rewrite_rules` installs one pair per address the bridge
        **already holds**, and the bridge can already hold the leased
        one: a non-graceful restart, or a `stop()` whose `ip addr del`
        was refused and kept as residue. Measured, one sequence run
        then produced two identical pairs -- and the inflated count let
        `intact` read true over a rung whose outbound half was gone.
        """
        from software import nac_bypass as nac_mod

        nac, ran = self._applied()
        del ran[:]
        printed = ("Bridge chain: PREROUTING, entries: 2, policy: ACCEPT\n"
                   "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 "
                   "--ip-dst 10.20.9.10 -j dnat --to-dst %s "
                   "--dnat-target ACCEPT\n"
                   "-p ARP -d aa:bb:cc:dd:ee:ff -i eth0 "
                   "--arp-ip-dst 10.20.9.10 -j dnat --to-dst %s "
                   "--dnat-target ACCEPT\n"
                   % (_BRIDGE_OWN_MAC, _BRIDGE_OWN_MAC))

        def read(command, *a, **k):
            if command.endswith("-L PREROUTING"):
                return _completed(stdout=printed)
            return _completed()

        with patch.object(nac_mod, "_run", read), \
                patch.object(nac_mod, "_lease_fields",
                             lambda _p: ("10.20.9.10", 16, "10.20.0.1")), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            self.assertTrue(nac.configure_network())
        self.assertFalse(
            [c for c in ran if "PREROUTING" in c and " -A " in c],
            "the pair for the leased address was installed over one "
            "that was already in the chain: %r" % (ran,))

    def test_the_sweep_needs_the_source_match_as_well(self):
        """One shape test, and there were two that differed.

        The identity reader accepted a `POSTROUTING snat` with no `-s`
        where the sweep required one, so such a rule was acceptable as
        *the identity* and then not sweepable. The `-s` term is what
        keeps a bare `-o <device> -j snat --to-src <mac>` -- which is
        not a shape this rung ever writes -- out of the delete.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        patcher = _bridge_answers()
        patcher.start()
        self.addCleanup(patcher.stop)
        nac._rewrite_from = nac._bridge_mac()
        printed = ("Bridge chain: POSTROUTING, entries: 2, policy: ACCEPT\n"
                   "-o eth0 -j snat --to-src aa:bb:cc:dd:ee:ff "
                   "--snat-target ACCEPT\n")
        ran = []
        with patch.object(nac_mod, "_run",
                          lambda c, *a, **k: _completed(
                              stdout=printed if c.endswith("POSTROUTING")
                              else "")), \
                patch.object(nac_mod, "_run_quiet",
                             lambda c, *a, **k: ran.append(c) or True):
            nac._sweep_own_rules()
        self.assertEqual(
            ran, [],
            "a `snat` rule with no source match -- a shape this rung "
            "never writes -- was deleted: %r" % (ran,))

    def test_a_partial_fingerprint_is_not_this_rungs_to_delete(self):
        """C1, measured: it deleted an operator's own three rules.

        The first form took the first `POSTROUTING snat` on this bridge
        and called its `--to-src` the identity. Measured on a real
        kernel, on a shutdown of a sequence that installed **nothing**
        -- `nac_bypass`'s documented common case, reached through
        `main.py`'s `_stop_each` regardless: it derived an operator's
        MAC from an operator's own rule and deleted all three of their
        rules, `snat 1 -> 0` and `mangle 2 -> 0`, with `_teardown_left`
        empty and the journal asserting the MAC was this device's.

        This rung installs all four rewrite rules in one call and
        removes all four in one call, so any proper subset is somebody
        else's.
        """
        from software import nac_bypass as nac_mod

        for label, post, arp in (("one source rewrite only", 1, 0),
                                 ("two ARP manglings only", 0, 2),
                                 ("one of each", 1, 1),
                                 ("no ARP mangling", 2, 0)):
            with self.subTest(label):
                nac = _make_nac()
                ran = []
                with patch.object(nac_mod, "_run",
                                  self._fingerprint("06:01:02:03:04:05",
                                                    post=post, arp=arp)), \
                        patch.object(nac_mod, "_run_quiet",
                                     lambda c, *a, **k: ran.append(c)
                                     or True):
                    self.assertIsNone(
                        nac._rewritten_identity(),
                        "a rule this rung never installed was claimed as "
                        "its identity")
                    nac._sweep_own_rules()
                self.assertEqual(
                    ran, [],
                    "somebody else's rule was deleted by a teardown that "
                    "installed nothing: %r" % (ran,))

    def test_a_partial_fingerprint_is_still_reported_as_residue(self):
        """Deleting needs attribution; reporting needs only suspicion.

        With this rung's outbound half flushed -- which
        `software/setup/nac_bypass.sh` does in both of its own paths --
        the fingerprint is gone, and a derivation that answered None
        left four live rules under the host's MAC with the record
        saying `torn-down`. Measured.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        self.assertIsNone(nac.victim_mac)
        # The inbound pair is the arm that carries this: it names the
        # switch-facing port, a MAC and an address this bridge holds,
        # together, which is the one rule nobody writes by accident.
        printed = ("Bridge chain: PREROUTING, entries: 2, policy: ACCEPT\n"
                   "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 "
                   "--ip-dst 10.20.9.10 -j dnat --to-dst %s "
                   "--dnat-target ACCEPT\n"
                   "-p ARP -d aa:bb:cc:dd:ee:ff -i eth0 "
                   "--arp-ip-dst 10.20.9.10 -j dnat --to-dst %s "
                   "--dnat-target ACCEPT\n"
                   % (_BRIDGE_OWN_MAC, _BRIDGE_OWN_MAC))
        arp = ("-A OUTPUT -j mangle -o br0 --opcode 1 "
               "--mangle-mac-s aa:bb:cc:dd:ee:ff\n"
               "-A OUTPUT -j mangle -o br0 --opcode 2 "
               "--mangle-mac-s aa:bb:cc:dd:ee:ff\n")

        def read(command, *a, **k):
            if command.endswith("-L PREROUTING"):
                return _completed(stdout=printed)
            if command.endswith("-S OUTPUT"):
                return _completed(stdout=arp)
            return _completed()

        with patch.object(nac_mod, "_run", read):
            left = nac._identity_rules_left()
        self.assertTrue(
            [s for s in left if "aa:bb:cc:dd:ee:ff" in s],
            "four rules under an authenticated host's MAC are in the "
            "chains and the teardown names none of them: %r" % (left,))

    def test_an_operators_own_rules_are_not_this_rungs_residue(self):
        """What a real lab run found on its first pass.

        An operator with a source rewrite and two ARP manglings of
        their own on this bridge made a teardown that had installed
        **nothing** answer with two residue sentences -- and `main.py`
        turns a non-empty list into `"failed"`, so somebody is sent to
        recover a device nothing touched.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        self.assertIsNone(nac.victim_mac)
        with patch.object(nac_mod, "_run",
                          self._fingerprint("06:01:02:03:04:05",
                                            post=1, arp=2)):
            self.assertEqual(
                nac._identity_rules_left(), [],
                "an operator's own rules were reported as this rung's "
                "residue")


    def test_a_chain_naming_no_identity_is_swept_of_nothing(self):
        # And the derivation cannot invent one: a chain with no snat
        # rule of this shape leaves the sweep with no key, and a sweep
        # for the string "None" would delete by accident.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        ran = []
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed(
                stdout="Bridge chain: POSTROUTING, entries: 1, policy: "
                       "ACCEPT\n-i eth0 -j ACCEPT\n")), \
                patch.object(nac_mod, "_run_quiet",
                             lambda c, *a, **k: ran.append(c) or True):
            self.assertEqual(nac._rule_sweeps(), [])
            nac._sweep_own_rules()
        self.assertEqual(ran, [])

    def test_the_delete_before_add_reads_all_three_chains(self):
        # `_drop_own_nat_rules` is what runs before the install, and a
        # rule it does not find is a rule that survives the climb --
        # standing first in its chain, where it is the one that wins.
        from software import nac_bypass as nac_mod

        nac, _ran = self._applied()
        asked = []
        with patch.object(nac_mod, "_run",
                          lambda command, **k: asked.append(command)
                          or _completed(stdout="")):
            nac._drop_own_nat_rules()
        for chain in ("ebtables -t nat -L POSTROUTING",
                      "ebtables -t nat -L PREROUTING",
                      "arptables -S OUTPUT"):
            self.assertIn(chain, asked,
                          "the delete-before-add does not read %s, so a "
                          "previous climb's rules survive this one: %r"
                          % (chain, asked))



    def test_a_lease_equal_to_the_hosts_address_is_refused(self):
        # A relay that reads the Ethernet source sees the host's MAC,
        # because the snat rules put it there, and may answer with the
        # host's own address. Taking it makes the two a duplicate pair.
        with self.assertLogs("raccoon.nac", level="ERROR") as logs:
            nac, ran, answer = self._configured(leased="10.20.3.57")
        self.assertFalse(answer)
        self.assertIn("the address the host already holds",
                      " ".join(logs.output))
        self.assertFalse([c for c in ran if "addr replace" in c],
                         "the duplicate address was configured anyway")


    def test_an_object_that_installed_nothing_adds_nothing(self):
        """The guard is `_rewrite_from`, which only the install sets.

        It was `implant_mac`, which `discover_hosts` sets two phases
        earlier -- so a fresh object, which `main.py` reaches on every
        shutdown of an enabled build whose discovery failed, built
        specs with `-s None` and asked the kernel for them. Measured on
        an earlier shape of the same mistake: `ebtables v1.8.9
        (nf_tables): Problem with specified source mac 'None'`, exit 2.
        """
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.implant_mac = "02:00:00:00:00:99"
        self.assertIsNone(nac._rewrite_from)
        self.assertEqual(
            nac._outbound_rules(), [],
            "a source rewrite was built before the bridge's own MAC was "
            "read, so it would name an address nothing ever used")
        self.assertEqual(nac._inbound_rules(["10.0.0.1"]), [])
        # **The two `arptables` rules are the exception**, and
        # deliberately: they rewrite *to* the host's MAC and name
        # nothing of the bridge's, so they are the same four words on
        # any boot of this device.
        self.assertEqual(len(nac._arp_mangle_rules()), 2)


    def test_the_teardown_removes_all_six_and_names_what_is_left(self):
        """Six rules in three chains, deleted as the kernel prints them.

        Every one names the host's MAC, so one marker finds any that
        survive -- in all three chains. The `PREROUTING` chain used to
        be read for this process's own lease instead, which a later
        process does not know, so the chain was never read at all and
        two rules outlived every record of them.
        """
        from software import nac_bypass as nac_mod

        nac, ran = self._applied()
        del ran[:]
        asked = []
        chains = {
            "POSTROUTING":
                "-s %s -o eth0 -j snat --to-src aa:bb:cc:dd:ee:ff "
                "--snat-target ACCEPT\n"
                "-s %s -o br0 -j snat --to-src aa:bb:cc:dd:ee:ff "
                "--snat-target ACCEPT\n" % (_BRIDGE_OWN_MAC,
                                             _BRIDGE_OWN_MAC),
            "PREROUTING":
                "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 --ip-dst 10.20.9.10 "
                "-j dnat --to-dst %s --dnat-target ACCEPT\n"
                "-p ARP -d aa:bb:cc:dd:ee:ff -i eth0 "
                "--arp-ip-dst 10.20.9.10 -j dnat --to-dst %s "
                "--dnat-target ACCEPT\n" % (_BRIDGE_OWN_MAC,
                                             _BRIDGE_OWN_MAC),
            "OUTPUT":
                "-A OUTPUT -j mangle -o br0 --opcode 1 "
                "--mangle-mac-s aa:bb:cc:dd:ee:ff\n"
                "-A OUTPUT -j mangle -o br0 --opcode 2 "
                "--mangle-mac-s aa:bb:cc:dd:ee:ff\n",
        }
        # Asked once and then empty, which is what the kernel answers
        # after the deletes: a teardown that read a stale listing would
        # report residue it had just removed.
        served = set()

        def chain(command, check=True, timeout=None):
            asked.append(command)
            for name, text in chains.items():
                if command.endswith(name) and name not in served:
                    served.add(name)
                    return _completed(stdout=text)
            return _completed(stdout="")

        with patch.object(nac_mod, "_run", chain), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            nac.stop()

        deletes = [c for c in ran if " -D " in c
                   and ("-t nat" in c or "mangle" in c)]
        self.assertEqual(len(deletes), 6,
                         "the teardown does not remove all six rules: %r"
                         % (deletes,))
        self.assertEqual(
            len([c for c in deletes if "--ip-dst" in c
                 or "--arp-ip-dst" in c]), 2,
            "the inbound pair was not removed, so it can outlive this "
            "process: %r" % (deletes,))
        self.assertEqual(len(deletes), len(set(deletes)),
                         "a rule is deleted twice, which takes an "
                         "operator's identical rule with it: %r"
                         % (deletes,))
        self.assertEqual(nac._teardown_left, [])
        for chain_read in ("ebtables -t nat -L POSTROUTING",
                           "ebtables -t nat -L PREROUTING",
                           "arptables -S OUTPUT"):
            self.assertIn(chain_read, asked,
                          "%s was not read, so a rule left there is "
                          "invisible" % chain_read)

        # And a rule that did not come off is named.
        nac2, _ran2 = self._applied()
        with patch.object(nac_mod, "_run", lambda command, **k: _completed(
                stdout=("-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 "
                        "--ip-dst ! 10.20.3.57 -j dnat\n")
                if "PREROUTING" in command else "")), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            nac2.stop()
        self.assertTrue(
            any("ebtables nat PREROUTING" in left
                for left in nac2._teardown_left),
            "an inbound rule that survived the delete was not reported: "
            "%r" % (nac2._teardown_left,))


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
        victim, _ip = nac._discover_from_a_syn()
        self.assertIsNone(victim, "a group sender named the host")

    @patch("software.nac_bypass._run")
    def test_discovery_returns_victim_mac(self, mock_run):
        # **With addresses**, because one frame now names the MAC and
        # the IPv4 address the host sends from -- a line whose
        # addresses cannot be read names nothing.
        mock_run.return_value = _completed(
            stderr="de:ad:be:ef:ca:fe > aa:bb:cc:dd:ee:ff, ethertype IPv4 "
                   "(0x0800), length 74: 10.0.0.42.5001 > 1.1.1.1.443: "
                   "Flags [S], length 0"
        )
        nac = _make_nac()
        nac.implant_mac = "aa:bb:cc:dd:ee:ff"
        result = nac._discover_downstream_mac()
        self.assertEqual(result, "de:ad:be:ef:ca:fe")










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

                victim, _ip = nac._discover_from_a_syn()
                self.assertEqual(victim, "02:aa:bb:cc:dd:01")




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

        victim, _ip = nac._discover_from_a_syn()
        self.assertEqual(victim, "02:aa:bb:cc:dd:01")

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

                victim, _ip = nac._discover_from_a_syn()
                self.assertEqual(victim, "02:aa:bb:cc:dd:01")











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




class TestPhase3RewriteRules(unittest.TestCase):

    def _setup_nac(self):
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.victim_ip = "10.0.0.42"
        nac.implant_mac = "00:11:22:33:44:55"
        # **The bridge's own MAC**, which the two `ebtables snat` rules
        # are keyed on now: they named `implant_mac` while the bridge
        # wore the victim's address, so neither could match a frame
        # this implant originated. `apply_rewrite_rules` refuses to
        # install anything when it cannot read this.
        patcher = _bridge_answers()
        patcher.start()
        self.addCleanup(patcher.stop)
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
    def test_bridge_nf_call_iptables_enabled(self, mock_rq):
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        mock_rq.assert_any_call("sysctl -w net.bridge.bridge-nf-call-iptables=1")

    @patch("software.nac_bypass._run_quiet")
    def test_bridge_nf_before_iptables_rules(self, mock_rq):
        """bridge-nf-call-iptables=1 comes before any NAT rule.

        **The `iptables -t nat` rules it was written for are gone**:
        three `SNAT --to <victim-ip>` rules shared the host's address
        with the implant, and the implant has its own lease now. The
        setting still has to precede the `ebtables -t nat` rules, which
        are what the bridge's netfilter hook carries.
        """
        nac = self._setup_nac()
        nac.apply_rewrite_rules()

        cmds = [c[0][0] for c in mock_rq.call_args_list]
        sysctl_idx = cmds.index("sysctl -w net.bridge.bridge-nf-call-iptables=1")
        first_nat = next(
            i for i, c in enumerate(cmds) if "ebtables -t nat -A" in c
        )
        self.assertLess(sysctl_idx, first_nat)
        self.assertFalse([c for c in cmds if "iptables -t nat" in c
                          and not c.startswith("ebtables")],
                         "an `iptables -t nat` rule is back, and with it "
                         "the shared address that took the host off the "
                         "air: %r" % (cmds,))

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






class TestTeardown(unittest.TestCase):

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
        # The bridge's **own** MAC, which is what the rules rewrite
        # from: `apply_rewrite_rules` refuses a bridge already wearing
        # the host's address, because then there is nothing to rewrite.
        with _bridge_answers():
            with self.assertLogs("raccoon.nac",
                                 level="WARNING") as logs:
                self.assertTrue(nac.apply_rewrite_rules())

        self.assertEqual(nac._route_displaced, [])
        said = "\n".join(logs.output)
        self.assertIn("cannot put back", said)
        self.assertIn("nexthop", said)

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
        nac._rewrite_from = "11:22:33:44:55:66"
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

        with patch.object(nac_mod, "_pid_file_names_a_client",
                          lambda _p: True), \
                patch.object(nac_mod, "_run_quiet", slow), \
                patch.object(nac_mod, "_run",
                             lambda *a, **k: _completed(stdout="")), \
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





    def _chain_reader(self, texts):
        """A `_run` that answers each chain listing from `texts`."""
        def read(cmd, check=True, timeout=None):
            for fragment, body in texts.items():
                if fragment in cmd:
                    return _completed(stdout=body)
            return _completed(stdout="")
        return read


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
        # **An `ebtables` chain, because the `iptables -t nat` rules
        # are gone**: they rewrote this implant's source address to the
        # host's, and the implant has its own lease now. What is left
        # to find is a rule that still sends frames out under the
        # host's MAC.
        with patch.object(nac_mod, "_run", self._chain_reader({
                "ebtables -t nat -L POSTROUTING":
                    "-s 00:11:22:33:44:55 -o eth0 -j snat "
                    "--to-source aa:bb:cc:dd:ee:ff\n"})):
            nac.stop()

        self.assertTrue(
            any("ebtables nat POSTROUTING" in left
                for left in nac._teardown_left),
            "a rule still rewriting as the host was not reported: %r"
            % (nac._teardown_left,))

    @patch("software.nac_bypass._run")
    @patch("software.nac_bypass._run_quiet")
    @patch("builtins.open", _kernel_files())
    def test_stop_removes_arptables_mangle_specifically(self, mock_rq, mock_run):
        """The two manglings come out, and the chain is not flushed.

        As the kernel prints them: `arptables -S` writes a whole `-A
        OUTPUT ...` command with the opcode as a number, and that is
        the form `-D` takes back -- measured. `arptables -F` would take
        an operator's own rules with it, and the only record of a
        flushed rule is the rule.
        """
        mock_run.return_value = _completed(
            stdout="-A OUTPUT -j mangle -o br0 --opcode 1 "
                   "--mangle-mac-s de:ad:be:ef:00:01\n"
                   "-A OUTPUT -j mangle -o br0 --opcode 2 "
                   "--mangle-mac-s de:ad:be:ef:00:01\n"
                   "-A OUTPUT -j mangle -o br0 "
                   "--mangle-mac-s 02:00:00:00:00:99\n")
        nac = _make_nac()
        nac.victim_mac = "de:ad:be:ef:00:01"
        nac.implant_mac = "00:11:22:33:44:55"
        nac.stop()

        mock_rq.assert_any_call(
            "arptables -D OUTPUT -j mangle -o br0 "
            "--opcode 1 --mangle-mac-s de:ad:be:ef:00:01"
        )
        mock_rq.assert_any_call(
            "arptables -D OUTPUT -j mangle -o br0 "
            "--opcode 2 --mangle-mac-s de:ad:be:ef:00:01"
        )
        self.assertFalse(
            [c for c in mock_rq.call_args_list
             if "02:00:00:00:00:99" in c[0][0]],
            "an operator's own mangling was deleted")

        arptables_flush = [
            c for c in mock_rq.call_args_list
            if c[0][0] == "arptables -F"
        ]
        self.assertEqual(len(arptables_flush), 0)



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

        with patch.object(nac_mod, "_pid_file_names_a_client",
                          lambda _p: True), \
                patch.object(nac_mod, "_run_quiet", quiet), \
                patch.object(nac_mod, "_run", lambda *a, **k: _completed()), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            nac.stop()

        release = [timeout for command, timeout in seen
                   if command.startswith("dhclient -r")]
        self.assertEqual(release, [nac_mod._NAC_DHCP_TIMEOUT],
                         "the release has no deadline, so a wedged client "
                         "blocks the teardown for ever: %r" % (seen,))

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
                patch.object(nac_mod, "_displaced_routes", lambda _b: []), \
                patch.object(type(nac), "_bridge_mac",
                             lambda _s: "00:11:22:33:44:55"):
            with self.assertLogs("raccoon.nac", level="WARNING"):
                nac.stop()

        self.assertTrue(
            any("10.77.0.1" in left for left in nac._teardown_left),
            "an unreadable table was treated as an empty one: %r"
            % (nac._teardown_left,))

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
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            try:
                nac.stop()
            except AssertionError:
                raise
        return nac, deleted

    def refusing(self):
        """A bypass in the state a taken identity leaves."""
        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.0.0.254"
        nac.implant_mac = "00:11:22:33:44:55"
        nac._phase = "active"
        nac._installed = True
        nac._rewrite_attempted = True
        nac._rewrite_from = "00:11:22:33:44:55"
        nac._address_taken = "10.0.0.254/24"
        nac._route_taken = "10.0.0.1"
        nac._lease_taken = True
        # The setting `stop()` also puts back, so the sweep below can
        # isolate its own failure.
        nac._bridge_nf_was = "0"
        return nac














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
        
        def run_quiet(command, *_args, **_kwargs):
            ran.append(command)
            return _completed()

        def run(command, *_args, **_kwargs):
            ran.append(command)
            if "tcp[13]" in command:
                return _completed(stdout=_PROVING_SYN)
            return _completed()

        return (patch("software.nac_bypass._run_quiet", run_quiet),
                patch("software.nac_bypass._run", run),
                patch("software.nac_bypass.time.sleep", lambda _s: None),
                _bridge_answers(),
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
        self.assertFalse(
            [command for command in ran
             if "link set dev br0 address" in command],
            "the teardown changed the bridge's MAC, which it never took: "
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
        
        def run_quiet(command, *_args, **_kwargs):
            ran.append(command)
            if stop_on and stop_on in command:
                nac._running = False
            return _completed()

        def run(command, *_args, **_kwargs):
            ran.append(command)
            if stop_during_capture and "tcpdump" in command:
                # What the caller does while the capture is running: the
                # MAC is about to be known and the identity refused.
                nac._running = False
            # Enough for the reader to learn the host's MAC and its
            # own address from one frame.
            if "tcp[13]" in command:
                return _completed(stdout=_PROVING_SYN)
            return _completed()

        # And the bridge's own MAC and a DHCP lease, because these
        # tests are about `_running`: neither may be the thing that
        # stops the sequence. The lease is a plain one -- an address of
        # this implant's own, a mask and a router, which is what a
        # server states in options 1 and 3.
        return (patch("software.nac_bypass._run_quiet", run_quiet),
                patch("software.nac_bypass._run", run),
                patch("software.nac_bypass._lease_fields",
                      lambda _p: ("10.0.0.90", 24, "10.0.0.1")),
                _bridge_answers(),
                patch("software.nac_bypass.time.sleep", lambda _s: None),
                _bridge_answers())

    @staticmethod
    def ok(value):
        return bool(value)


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

        # **The rules, not the MAC.** The bridge keeps its own address
        # now; what the sequence takes is the right to send under the
        # host's, and the `ebtables snat` rules are that.
        self.assertTrue([command for command in ran
                         if "ebtables -t nat -A POSTROUTING" in command
                         and "snat --to-source" in command],
                        "the sequence took nothing at all: %r" % (ran,))
        self.assertFalse([command for command in ran
                          if "link set dev br0 address" in command],
                         "the bridge's MAC was changed, which takes the "
                         "authenticated host off the network: %r" % (ran,))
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

    def test_it_reads_a_real_address_lower_cased(self):
        nac = _make_nac()
        with patch("software.nac_bypass.open",
                   mock_open(read_data="AA:BB:CC:DD:EE:FF\n"),
                   create=True):
            self.assertEqual(nac._bridge_mac(), "aa:bb:cc:dd:ee:ff")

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
                    _bridge_answers())
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        return recorded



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






class TestWhatADeleteSpecAndALeaseMustSurvive(unittest.TestCase):
    """Five behaviours whose mutations survived 197 tests.

    None of them is exotic: a printed rule with counters, a truncated
    line, the netmask a lease carries, an address a lease must not
    carry, and a loop told to stop without its event.
    """

    def test_a_printed_rule_with_counters_still_becomes_a_spec(self):
        # `ebtables -L --Lc` appends `, pcnt = N -- bcnt = N`, and a
        # version that prints counters by default would hand that to
        # `-D`, which refuses the whole rule.
        from software.nac_bypass import NACBypass

        spec = NACBypass._delete_spec(
            "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 --ip-dst 10.0.0.1 "
            "-j dnat --to-dst 00:11:22:33:44:55 --dnat-target ACCEPT, "
            "pcnt = 9 -- bcnt = 756")
        self.assertEqual(
            spec,
            "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 --ip-dst 10.0.0.1 "
            "-j dnat --to-destination 00:11:22:33:44:55",
            "a counter suffix reached the delete spec, so the rule "
            "would not come out")

    def test_a_line_with_nothing_after_its_chain_is_no_spec(self):
        from software.nac_bypass import NACBypass

        self.assertEqual(NACBypass._delete_spec("-A OUTPUT"), "")

    def test_a_truncated_line_is_not_handed_to_the_tool(self):
        # An empty spec would make `arptables -D OUTPUT` with no rule at
        # all, which deletes by rule *number* on some versions.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        ran = []
        # A real printed line whose spec comes out empty: `arptables -S`
        # has been seen to print a bare chain line, and the shape test
        # above it matches on tokens that line does not carry -- so this
        # drives `_delete_spec` itself rather than patching it.
        printed = ("-A OUTPUT -j mangle -o br0 --opcode 1 "
                   "--mangle-mac-s aa:bb:cc:dd:ee:ff\n")
        with patch.object(nac_mod, "_run", lambda c, *a, **k: _completed(
                stdout=printed if c.endswith("-S OUTPUT") else "")), \
                patch.object(type(nac), "_delete_spec",
                             staticmethod(lambda _line: "")), \
                patch.object(nac_mod, "_run_quiet",
                             lambda c, *a, **k: ran.append(c) or True):
            nac._sweep_own_rules()
        self.assertEqual(ran, [],
                         "a delete with no rule was run: %r" % (ran,))

    def test_the_lease_carries_its_own_netmask(self):
        """A /16 segment read as /24 is an address with the wrong prefix.

        `configure_network` writes `ip addr replace <addr>/<prefix>`, so
        a prefix this function invents puts a wrong on-link route on an
        802.1X port -- and the inbound pair is then for an address the
        bridge holds under a mask nobody on the segment uses.
        """
        from software import nac_bypass as nac_mod

        with tempfile.NamedTemporaryFile("w", suffix=".leases",
                                         delete=False) as handle:
            handle.write(
                "lease {\n  fixed-address 10.20.9.10;\n"
                "  option subnet-mask 255.255.0.0;\n"
                "  option routers 10.20.0.1;\n}\n")
            path = handle.name
        self.addCleanup(os.unlink, path)
        self.assertEqual(nac_mod._lease_fields(path),
                         ("10.20.9.10", 16, "10.20.0.1"))

    def test_a_lease_naming_nonsense_names_no_address(self):
        # Checked against ASCII digits rather than `str.isdigit`, which
        # answers True for Unicode digits -- so a fullwidth address
        # would otherwise reach `ip addr replace`.
        from software import nac_bypass as nac_mod

        for bad in ("not-an-address", "999.1.1.1", "\uff11\uff12\uff17.0.0.1"):
            with self.subTest(bad):
                with tempfile.NamedTemporaryFile("w", suffix=".leases",
                                                 delete=False) as handle:
                    handle.write("lease {\n  fixed-address %s;\n"
                                 "  option routers 10.20.0.1;\n}\n" % bad)
                    path = handle.name
                self.addCleanup(os.unlink, path)
                address, _prefix, router = nac_mod._lease_fields(path)
                self.assertEqual(
                    address, "",
                    "%r was taken as an address, and the caller treats "
                    "a non-empty answer as a lease" % bad)
                self.assertEqual(router, "10.20.0.1",
                                 "each field is refused on its own")

    def test_a_loop_stopped_without_its_event_still_stops(self):
        """`stop()` sets both; a caller that sets one is the open case.

        The flag is the thing every other loop in this file reads, and
        a reconciler that kept writing rules after it went down would be
        doing so against a teardown.
        """
        nac = _make_nac()
        passes = []

        def one_pass():
            passes.append(1)
            nac._running = False        # and nothing touches `_stopped`
            if len(passes) > 4:
                # **A bound, so the test ends either way.** Without it a
                # loop that ignores the flag spins for ever and the run
                # reports no verdict instead of a failure -- which is a
                # test that cannot fail, told apart from one that cannot
                # pass only by a stopwatch.
                nac._stopped.set()
            return []

        with patch.object(type(nac), "reconcile", lambda _s: one_pass()), \
                patch.object(nac, "_stopped", _ImmediateEvent()):
            nac._hold_the_rung()
        self.assertEqual(
            len(passes), 1,
            "the loop went on after `_running` went down: %d pass(es)"
            % len(passes))


class TestThreeGuardsTheMassDeletionTook(unittest.TestCase):
    """Restored after round 63 measured all three mutations surviving.

    Each one was deleted with ~100 others in the rebuild and each one's
    subject is still in the code.
    """

    def test_a_bridge_with_no_sysfs_entry_reads_as_none(self):
        """The branch two refusals are built on.

        `apply_rewrite_rules` refuses to install anything when the
        bridge's own MAC reads None, and `reconcile` refuses to repair
        anything -- so a read that answered a MAC for a device that is
        not there would make both of them act on nothing.
        """
        nac = _make_nac()
        with patch("builtins.open", side_effect=FileNotFoundError(2, "no")):
            self.assertIsNone(nac._bridge_mac())
        with patch("builtins.open", mock_open(read_data="  \n")):
            self.assertIsNone(nac._bridge_mac(),
                              "an empty sysfs file read as a MAC")
        with patch("builtins.open", mock_open(read_data="AA:BB:CC:DD:EE:FF\n")):
            self.assertEqual(nac._bridge_mac(), "aa:bb:cc:dd:ee:ff")

    def test_a_teardown_keeps_the_leg_it_could_not_replay(self):
        """Only the legs that replayed are forgotten.

        A teardown that cleared the whole list lost the only record of
        a route this device displaced, so a second `stop()` -- which
        `main.py` reaches on every shutdown -- had nothing to try.
        """
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac._installed = True
        nac._route_displaced = [("", "default via 10.0.0.9 dev br0"),
                                ("", "default via 10.0.0.8 dev br0")]

        def refuses_the_second(command, *a, **k):
            if "10.0.0.8" in command:
                return _completed(stderr="RTNETLINK answers: No such "
                                         "process", rc=2)
            return _completed()

        with patch.object(nac_mod, "_run", refuses_the_second), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            nac.stop()
        self.assertEqual(
            nac._route_displaced, [("", "default via 10.0.0.8 dev br0")],
            "the route this teardown could not put back was forgotten, "
            "so a second stop has nothing to try: %r"
            % (nac._route_displaced,))
        self.assertTrue(
            [s for s in nac._teardown_left if "10.0.0.8" in s],
            "%r" % (nac._teardown_left,))

    def test_a_failed_teardown_does_not_read_like_a_clean_one(self):
        # `_phase` is the one durable word about this rung, and after a
        # teardown that could not finish it read exactly like a clean
        # one and like an object that never started.
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac._installed = True
        with patch.object(nac_mod, "_run", lambda *a, **k: _completed(
                stdout="-A OUTPUT -j mangle -o br0 --opcode 1 "
                       "--mangle-mac-s aa:bb:cc:dd:ee:ff\n")), \
                patch.object(nac_mod, "_displaced_routes", lambda _b: []):
            nac.stop()
        self.assertTrue(nac._teardown_left)
        self.assertEqual(
            nac._phase, "failed",
            "a teardown that left rules on the device reports the same "
            "phase as one that finished")


class TestTheReconciler(unittest.TestCase):
    """What holds this rung true against a kernel other things change.

    Four separate measured Criticals were one missing component:

      * this device's own boot re-randomises the bridge's MAC
        (`raccoon-macspoof.service`, installed **and** enabled by both
        setup scripts), which the delete path was keyed on;
      * `dhclient`'s daemon renews -- `-1` does not prevent it,
        measured `pid` alive and renewing -- and a renewal onto another
        address left this implant squatting one the server had freed;
      * an address the bridge takes after the install had no inbound
        pair, so it read 100% packet loss and its frames went to the
        authenticated host's NIC, silently;
      * `watchdog.restart_bridge` deletes and re-adds the bridge, which
        takes the lease, the address and the default route, while
        `status` kept reporting the rung as working.
    """

    def _active(self, addresses=("10.20.9.10",), bridge_mac=_BRIDGE_OWN_MAC,
                pairs=("10.20.9.10",), default_via="10.20.0.1",
                lease=("10.20.9.10", 16, "10.20.0.1"), post=2, arp=2,
                readable=True):
        """An active rung, and a kernel that answers as a kernel does."""
        from software import nac_bypass as nac_mod

        nac = _make_nac()
        nac.victim_mac = "aa:bb:cc:dd:ee:ff"
        nac.victim_ip = "10.20.3.57"
        nac._rewrite_from = _BRIDGE_OWN_MAC
        nac._rules_applied = True
        nac._phase = "active"
        nac._lease_taken = True
        nac._address_taken = "10.20.9.10/16"
        nac._route_taken = "10.20.0.1"
        nac._routes_taken = ["10.20.0.1"]
        state = {"addresses": list(addresses), "pairs": list(pairs),
                 "default": default_via}
        self_bridge = nac.bridge
        ran = []

        def read(command, check=True, timeout=None):
            if command.startswith("ip -4 -o addr show"):
                if not readable:
                    # What `ip` answers for a device that is not there.
                    return _completed(
                        stderr="Device \"%s\" does not exist." % self_bridge,
                        rc=1)
                return _completed(stdout="".join(
                    "2: br0    inet %s/16 brd 10.20.255.255 scope global "
                    "br0\n" % address for address in state["addresses"]))
            if command.endswith("route show default"):
                if command.startswith("ip -6") or not state["default"]:
                    return _completed(stdout="")
                return _completed(
                    stdout="default via %s dev br0 \n" % state["default"])
            if command.endswith("-L POSTROUTING"):
                return _completed(stdout=(
                    "Bridge chain: POSTROUTING, entries: %d, policy: "
                    "ACCEPT\n" % post) + "".join(
                    "-s %s -o %s -j snat --to-src aa:bb:cc:dd:ee:ff "
                    "--snat-target ACCEPT\n" % (bridge_mac, device)
                    for device in ("eth0", "br0")[:post]))
            if command.endswith("-L PREROUTING"):
                return _completed(stdout=(
                    "Bridge chain: PREROUTING, entries: %d, policy: ACCEPT\n"
                    % (2 * len(state["pairs"]))) + "".join(
                    "-p IPv4 -d aa:bb:cc:dd:ee:ff -i eth0 --ip-dst %s "
                    "-j dnat --to-dst %s --dnat-target ACCEPT\n"
                    "-p ARP -d aa:bb:cc:dd:ee:ff -i eth0 --arp-ip-dst %s "
                    "-j dnat --to-dst %s --dnat-target ACCEPT\n"
                    % (address, bridge_mac, address, bridge_mac)
                    for address in state["pairs"]))
            if command.endswith("-S OUTPUT"):
                return _completed(stdout="".join(
                    "-A OUTPUT -j mangle -o br0 --opcode %d "
                    "--mangle-mac-s aa:bb:cc:dd:ee:ff\n" % opcode
                    for opcode in (1, 2)[:arp]))
            return _completed()

        patchers = (
            patch.object(nac_mod, "_run", read),
            patch.object(nac_mod, "_run_quiet",
                         lambda c, *a, **k: ran.append(c) or True),
            patch.object(nac_mod, "_lease_fields", lambda _p: lease),
            _bridge_answers(bridge_mac),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        return nac, ran, state

    def test_intact_reads_nothing_live(self):
        """A snapshot, because the docstring calls it one.

        It shelled out two `ip route show default` commands at every
        `status` read, so the verdict could flip without `checked`
        moving -- the field documented as the kernel's answer from the
        last pass was a mixture of that pass and now.
        """
        from software import nac_bypass as nac_mod

        nac, _ran, state = self._active()
        nac.reconcile()
        self.assertTrue(nac.status["intact"])
        checked = nac.status["checked"]
        asked = []
        state["default"] = ""          # the route goes, behind its back
        with patch.object(nac_mod, "_run",
                          lambda c, *a, **k: asked.append(c)
                          or _completed()):
            self.assertTrue(
                nac.status["intact"],
                "the verdict changed without a pass, so it is not the "
                "reading it says it is")
        self.assertEqual(asked, [],
                         "`status` ran a command: %r" % (asked,))
        self.assertEqual(nac.status["checked"], checked)
        # And the next pass does see it.
        self.assertTrue([s for s in nac.reconcile() if "default route" in s])

    def test_a_device_that_already_agrees_is_left_alone(self):
        nac, ran, _state = self._active()
        self.assertEqual(nac.reconcile(), [],
                         "the reconciler changed something on a device "
                         "that was already right: %r" % (ran,))
        self.assertEqual(ran, [])
        state = nac.status
        self.assertTrue(state["intact"],
                        "a healthy rung does not read as intact: %r"
                        % (state,))
        self.assertEqual(state["covered"], ["10.20.9.10"])
        self.assertEqual(state["uncovered"], [])
        self.assertEqual(state["rules"], 6)
        self.assertTrue(state["route"],
                        "a healthy rung does not report its own default "
                        "route as present: %r" % (state,))

    def test_the_four_rewrite_rules_are_put_back_when_a_chain_is_flushed(
            self):
        """C2, measured: the half that was never repaired.

        Only the re-key re-installed these, and only when the bridge's
        MAC had changed -- so anything that flushed `POSTROUTING` or
        `arptables OUTPUT` left this implant originating under the
        **bridge's own** MAC: a second source address on an 802.1X
        port, which is what a port-security violation is, and it takes
        the authenticated host down with this implant. Measured on a
        real kernel: `POSTROUTING` flushed, `drift: []`, nothing put
        back, and a capture at the router showing the bridge's MAC as
        the source. `software/setup/nac_bypass.sh` flushes that table
        in both of its own paths and ships on the same image.
        """
        for label, post, arp, chain in (
                ("the source rewrites are gone", 0, 2,
                 "ebtables nat POSTROUTING"),
                ("one source rewrite is gone", 1, 2,
                 "ebtables nat POSTROUTING"),
                ("the ARP manglings are gone", 2, 0, "arptables OUTPUT"),
                ("one ARP mangling is gone", 2, 1, "arptables OUTPUT")):
            with self.subTest(label):
                nac, ran, _state = self._active(post=post, arp=arp)
                with self.assertLogs("raccoon.nac", level="WARNING") as logs:
                    did = nac.reconcile()
                adds = [c for c in ran if " -A " in c]
                self.assertEqual(
                    len([c for c in adds if "snat" in c]), 2,
                    "the two source rewrites were not put back, so this "
                    "implant leaves under the bridge's own MAC: %r"
                    % (ran,))
                self.assertEqual(
                    len([c for c in adds if "--opcode" in c]), 2,
                    "the two ARP manglings were not put back: %r" % (ran,))
                self.assertTrue(
                    [s for s in did if "four rewrite rules" in s],
                    "the one field an operator reads says nothing "
                    "changed: %r" % (did,))
                self.assertIn(chain, " ".join(logs.output))
                # And what was there of that group came out first, so a
                # chain holding one of a pair does not hold three.
                self.assertEqual(
                    len([c for c in ran if " -D " in c]),
                    (post if post < 2 else 0) + (arp if arp < 2 else 0),
                    "a partial group was added to instead of replaced, "
                    "so a chain holding one of a pair now holds three: "
                    "%r" % (ran,))

    def test_intact_counts_per_chain_and_not_in_total(self):
        """Two spare `dnat` rules must not pay for two missing `snat`.

        Measured: `rules: 8` against a formula wanting 6, `intact:
        true`, with the outbound half of the identity flushed.
        """
        # Two spare inbound rules and two missing source rewrites: the
        # total matches what six rules would give, and the chains do
        # not.
        nac, _ran, _state = self._active(
            post=0, arp=2, pairs=["10.20.9.10", "10.20.4.4"])
        # Stop the repair from running, so the verdict is read on the
        # state as found: this is about `_intact`, not about step 1.
        with patch.object(type(nac), "_outbound_rules", lambda _s: []), \
                patch.object(type(nac), "_arp_mangle_rules", lambda _s: []):
            nac.reconcile()
        state = nac.status
        self.assertFalse(
            state["intact"],
            "a rung whose source rewrites are gone reads as intact "
            "because two spare inbound rules paid for them: %r" % (state,))
        self.assertEqual(state["chains"]["ebtables nat POSTROUTING"], 0)

    def test_a_bridge_that_is_not_there_repairs_nothing(self):
        """`watchdog.restart_bridge` passes through exactly this state.

        Between its `ip link del` and `ip link add` there is no device
        to read -- and an empty address list then read as "the bridge
        holds nothing", on which step 4 **deleted** the inbound rules,
        with a sentence saying the address had gone. Measured.
        """
        nac, ran, _state = self._active(bridge_mac=None, addresses=[],
                                        pairs=["10.20.9.10"])
        with self.assertLogs("raccoon.nac", level="WARNING") as logs:
            did = nac.reconcile()
        self.assertEqual(
            ran, [],
            "a kernel with no bridge was repaired anyway: %r" % (ran,))
        self.assertTrue([s for s in did if "does not exist" in s],
                        "%r" % (did,))
        self.assertIn("repaired nothing", " ".join(logs.output))
        self.assertFalse(nac.status["intact"])

    def test_a_pass_that_could_not_read_everything_says_so_in_status(self):
        """The lie C2 was about, inside the fix for H6.

        Both early returns moved `checked` and left `_chains_seen`,
        `_covered` and `_route_present` as the *previous* pass had found
        them -- so a bridge that had just been deleted read `intact:
        true` with a timestamp saying it had been checked this second.
        Measured against the real object with `_bridge_mac` answering
        None before this: `intact=True chains={POSTROUTING: 2,
        PREROUTING: 2, OUTPUT: 2}`.
        """
        for label, how in (
                ("the bridge is gone",
                 dict(bridge_mac=None, addresses=[],
                      pairs=["10.20.9.10"])),
                ("its addresses cannot be read",
                 dict(readable=False, pairs=["10.20.9.10"]))):
            with self.subTest(label):
                nac, _ran, state = self._active(**how)
                # A healthy pass first, so there is a reading to go
                # stale: without one this test passes on an object that
                # never had anything to report.
                with patch.object(type(nac), "_bridge_mac",
                                  lambda _s: _BRIDGE_OWN_MAC), \
                        patch.object(type(nac), "_bridge_addresses",
                                     lambda _s: ["10.20.9.10"]):
                    nac.reconcile()
                self.assertTrue(nac.status["intact"],
                                "the healthy pass did not read as whole, "
                                "so this test proves nothing")
                was = nac.status["checked"]

                # **The chains change between the passes**, so that
                # "this pass's counts" and "the last pass's counts" are
                # different numbers: with the same listing either way,
                # a pass that reported a memory would be
                # indistinguishable from one that read.
                state["pairs"] = []
                nac.reconcile()
                said = nac.status
                self.assertFalse(
                    said["intact"],
                    "a pass that could not read the device reports the "
                    "last pass's verdict as this one's: %r" % (said,))
                self.assertEqual(said["covered"], [],
                                 "an address is reported as covered by a "
                                 "pass that could not look: %r" % (said,))
                self.assertNotEqual(
                    said["checked"], was,
                    "the pass did not record that it looked at all")
                # **And what it reports is this pass's.** The chains
                # *were* read, so their counts are true; the route was
                # not, so it may not be carried over from the pass
                # before.
                self.assertEqual(
                    said["chains"],
                    {"ebtables nat POSTROUTING": 2,
                     "ebtables nat PREROUTING": 0,
                     "arptables OUTPUT": 2},
                    "the chain counts are the last pass's and not this "
                    "one's: %r" % (said,))
                self.assertFalse(
                    said["route"],
                    "a pass that could not read the device reports the "
                    "last pass's route as present: %r" % (said,))

    def test_addresses_that_cannot_be_read_are_not_an_empty_bridge(self):
        # The same ruling one step in: the device is there and its
        # addresses are not readable, so no pair may be deleted on that
        # reading.
        nac, ran, _state = self._active(readable=False,
                                        pairs=["10.20.9.10"])
        did = nac.reconcile()
        self.assertFalse(
            [c for c in ran if " -D " in c],
            "an inbound rule was deleted on an unreadable address list: "
            "%r" % (ran,))
        self.assertTrue([s for s in did if "could not be read" in s],
                        "%r" % (did,))

    def test_the_address_is_re_read_after_it_is_put_back(self):
        # Otherwise step 4 deletes the pair of the address step 3 just
        # restored: `ip link del br0` does not touch `ebtables`, so the
        # pair is still in the chain while the address is not.
        nac, ran, state = self._active(addresses=[], pairs=["10.20.9.10"])

        def puts_it_back(command, *a, **k):
            ran.append(command)
            if command.startswith("ip addr replace"):
                state["addresses"] = ["10.20.9.10"]
            return True

        from software import nac_bypass as nac_mod
        with patch.object(nac_mod, "_run_quiet", puts_it_back):
            did = nac.reconcile()
        self.assertFalse(
            [c for c in ran if " -D " in c],
            "the pair of the address this pass restored was deleted by "
            "the same pass: %r" % (ran,))
        self.assertEqual(nac.status["covered"], ["10.20.9.10"])
        self.assertTrue([s for s in did if "has been put back" in s],
                        "%r" % (did,))

    def test_the_default_route_is_adopted_before_it_is_replaced(self):
        """`replace` deletes whatever default the table holds, silently.

        The three other sites in this file adopt first for that reason;
        this one is a **timer**, so it would have destroyed one route
        every ten seconds with no record of any of them.
        """
        from software import nac_bypass as nac_mod

        adopted = []
        nac, _ran, _state = self._active(default_via="")
        with patch.object(type(nac), "_adopt_displaced",
                          lambda _s, why: adopted.append(why)):
            nac.reconcile()
        self.assertEqual(
            adopted, ["reconcile"],
            "the reconciler replaced the default route without "
            "recording what it displaced")

    def test_the_re_key_adds_from_the_same_list_as_the_install(self):
        # The list is the single source of the rule text; a second call
        # site with the same expression is a second copy to drift.
        nac, ran, _state = self._active(bridge_mac="0a:0b:0c:0d:0e:0f")
        nac.reconcile()
        adds = [c for c in ran if " -A " in c]
        for command, spec in (nac._outbound_rules()
                              + nac._arp_mangle_rules()):
            self.assertIn("%s -A %s" % (command, spec), adds,
                          "the re-key does not add what the list names, "
                          "so the two have drifted: %r" % (adds,))

    def test_before_the_rules_are_in_there_is_nothing_to_reconcile(self):
        nac, ran, _state = self._active()
        nac._rules_applied = False
        self.assertEqual(nac.reconcile(), [])
        self.assertEqual(ran, [])
        self.assertIsNone(nac.status["intact"],
                          "a rung nothing has read yet answers a verdict")

    def test_a_torn_down_rung_is_not_reconciled_back_up(self):
        """The reconciler and `stop()` are exact opposites.

        A tick that re-added the six rules behind a teardown's back
        would leave the device rewriting under the host's identity with
        every record saying it had been torn down.
        """
        nac, ran, state = self._active(addresses=["10.20.9.10", "10.20.9.11"])
        nac._running = False
        self.assertEqual(nac.reconcile(), [])
        self.assertEqual(ran, [], "a stopped rung installed rules: %r"
                                  % (ran,))

    def test_the_bridges_new_mac_is_swept_and_the_rules_re_keyed(self):
        """This device's own boot does exactly this, every boot.

        Measured over two boots: the old rules survived, stood first in
        their chains and won -- the implant's own lease and the
        operator's management address both at 100% packet loss while
        `status` said `active`.
        """
        nac, ran, _state = self._active(bridge_mac="0a:0b:0c:0d:0e:0f")
        with self.assertLogs("raccoon.nac", level="WARNING") as logs:
            did = nac.reconcile()
        self.assertEqual(nac._rewrite_from, "0a:0b:0c:0d:0e:0f",
                         "the rules still rewrite from a MAC no device "
                         "wears")
        self.assertEqual(nac._rekeyed, 1)
        self.assertTrue([s for s in did if "re-keyed" in s], "%r" % (did,))
        # Every stale rule deleted, by its own printed form...
        self.assertEqual(
            len([c for c in ran if " -D " in c]), 6,
            "the rules of the boot whose bridge MAC is gone were not all "
            "swept: %r" % (ran,))
        # ...and the four that are not per-address added back.
        adds = [c for c in ran if " -A " in c]
        self.assertEqual(
            len([c for c in adds if "0a:0b:0c:0d:0e:0f" in c]), 2,
            "the source rewrite was not re-keyed to the bridge's own "
            "MAC: %r" % (adds,))
        self.assertEqual(len([c for c in adds if "--opcode" in c]), 2)
        self.assertIn("re-keyed", " ".join(logs.output))

    def test_a_bridge_wearing_the_hosts_own_mac_is_named_not_re_keyed(self):
        """The state `apply_rewrite_rules` refuses, reached from outside.

        Re-keying to it would install `-s <host> --to-source <host>`,
        and the kernel delivers every frame for the host locally -- the
        measured 100% packet loss that took the authenticated host off
        the network.
        """
        nac, ran, _state = self._active(bridge_mac="aa:bb:cc:dd:ee:ff")
        did = nac.reconcile()
        self.assertTrue([s for s in did if "host's own MAC" in s],
                        "%r" % (did,))
        self.assertFalse([c for c in ran if " -A " in c],
                         "a rule was re-keyed to the host's own MAC: %r"
                         % (ran,))
        self.assertEqual(nac._rekeyed, 0)

    def test_a_renewal_onto_another_address_moves_the_bridge_with_it(self):
        """C2, measured: `-1` leaves a daemon and it renews.

        The old address is then leased to nobody and this implant
        squats it -- and when the segment hands it to the authenticated
        host, the host cannot use it at all while this implant answers
        its ICMP and ARP (counters 21 and 9 on the stale pair).
        """
        nac, ran, _state = self._active(
            lease=("10.20.9.77", 16, "10.20.0.1"))
        with self.assertLogs("raccoon.nac", level="WARNING") as logs:
            did = nac.reconcile()
        self.assertEqual(nac._address_taken, "10.20.9.77/16")
        self.assertIn("ip addr del 10.20.9.10/16 dev br0", ran,
                      "the freed address is still squatted: %r" % (ran,))
        self.assertIn("ip addr replace 10.20.9.77/16 dev br0", ran)
        self.assertTrue([s for s in did if "renewed from" in s],
                        "%r" % (did,))
        self.assertIn("squatting", " ".join(logs.output))

    def test_a_renewed_router_is_recorded_once(self):
        """`stop()` walks `_routes_taken` and deletes one default per entry.

        A duplicate makes the teardown ask the kernel twice for a route
        that is already gone, and then read the table to decide whether
        it is residue -- so the ledger can claim two routes where one
        existed. Found by a mutation sweep generated from the file's own
        syntax tree rather than from a hypothesis: flipping `not in` to
        `in` survived 203 tests.
        """
        nac, _ran, _state = self._active(
            lease=("10.20.9.77", 16, "10.20.7.1"))
        nac.reconcile()
        self.assertEqual(nac._route_taken, "10.20.7.1")
        self.assertEqual(
            nac._routes_taken, ["10.20.0.1", "10.20.7.1"],
            "the renewed router is not in the ledger exactly once: %r"
            % (nac._routes_taken,))

        # A second pass naming the same router again must not add it.
        nac.reconcile()
        self.assertEqual(
            nac._routes_taken.count("10.20.7.1"), 1,
            "a router this rung already recorded was recorded again, so "
            "the teardown deletes it twice and may call it residue: %r"
            % (nac._routes_taken,))

    def test_a_renewal_onto_the_hosts_own_address_is_refused(self):
        # The same refusal `configure_network` makes: a relay that read
        # the Ethernet source saw the host's MAC, because the snat rules
        # put it there, and offered the host's own address.
        nac, ran, _state = self._active(
            lease=("10.20.3.57", 16, "10.20.0.1"))
        did = nac.reconcile()
        self.assertEqual(nac._address_taken, "10.20.9.10/16")
        self.assertFalse([c for c in ran if "10.20.3.57" in c],
                         "the host's own address was taken: %r" % (ran,))
        self.assertTrue([s for s in did if "the address the host holds" in s],
                        "%r" % (did,))

    def test_an_address_the_bridge_lost_is_put_back(self):
        """What `watchdog.restart_bridge` does, measured.

        Deleting and re-adding the bridge takes every address and every
        route on it. The lease is still valid -- the client's daemon
        holds it -- so this is one `ip addr replace` and no second DHCP
        transaction.
        """
        nac, ran, _state = self._active(addresses=[], pairs=[])
        with self.assertLogs("raccoon.nac", level="WARNING") as logs:
            did = nac.reconcile()
        self.assertIn("ip addr replace 10.20.9.10/16 dev br0", ran,
                      "the lease this rung holds was not put back on the "
                      "bridge, so nothing can leave: %r" % (ran,))
        self.assertTrue([s for s in did if "was not on br0" in s],
                        "%r" % (did,))
        self.assertIn("takes every address with it",
                      " ".join(logs.output))

    def test_a_default_route_the_bridge_lost_is_put_back(self):
        nac, ran, _state = self._active(default_via="")
        did = nac.reconcile()
        self.assertIn("ip route replace default via 10.20.0.1 dev br0", ran,
                      "the only route off this segment was not put back: "
                      "%r" % (ran,))
        self.assertTrue([s for s in did if "default route" in s],
                        "%r" % (did,))

    def test_an_address_taken_after_the_install_gets_its_pair(self):
        """H3, measured, and the ordinary case rather than a corner.

        At a cold boot the bridge has no address when the pairs go in,
        and `management_ip: "dhcp"` races them. Measured with an
        operator's second management address added afterwards: 100%
        packet loss, and the frames delivered to the authenticated
        host's NIC.
        """
        nac, ran, _state = self._active(
            addresses=["10.20.9.10", "10.20.3.200"])
        did = nac.reconcile()
        pairs = [c for c in ran if "PREROUTING" in c and " -A " in c]
        self.assertEqual(
            len(pairs), 2,
            "the address the bridge took after the install has no "
            "inbound pair: %r" % (ran,))
        for command in pairs:
            self.assertIn("10.20.3.200", command)
        self.assertTrue([s for s in did if "10.20.3.200" in s], "%r" % (did,))
        self.assertEqual(nac.status["covered"],
                         ["10.20.3.200", "10.20.9.10"])
        self.assertEqual(nac.status["uncovered"], [])

    def test_a_pair_for_an_address_the_bridge_no_longer_holds_comes_out(
            self):
        # Otherwise this device answers for an address it does not have,
        # which is the same harm one step later: the segment hands that
        # address to somebody and this implant replies for them.
        nac, ran, _state = self._active(
            addresses=["10.20.9.10"],
            pairs=["10.20.9.10", "10.20.4.4"])
        did = nac.reconcile()
        deletes = [c for c in ran if " -D " in c]
        self.assertEqual(len(deletes), 2, "%r" % (ran,))
        for command in deletes:
            self.assertIn("10.20.4.4", command)
        self.assertTrue([s for s in did if "not on br0 any more" in s],
                        "%r" % (did,))

    def test_a_pair_that_cannot_be_added_is_reported_and_not_claimed(self):
        from software import nac_bypass as nac_mod

        nac, ran, _state = self._active(
            addresses=["10.20.9.10", "10.20.3.200"])
        with patch.object(nac_mod, "_run_quiet",
                          lambda c, *a, **k: ran.append(c) or
                          "10.20.3.200" not in c):
            did = nac.reconcile()
        self.assertTrue([s for s in did if "could not be added" in s],
                        "%r" % (did,))
        self.assertEqual(nac.status["uncovered"], ["10.20.3.200"])
        self.assertFalse(nac.status["intact"],
                         "a rung with an address nothing answers for "
                         "reads as intact")

    def test_a_chain_that_could_not_be_read_is_not_an_intact_rung(self):
        from software import nac_bypass as nac_mod

        nac, _ran, _state = self._active()
        real = nac_mod._run

        def refuses_a_chain(command, *a, **k):
            if command.endswith("-S OUTPUT"):
                return _completed(stderr="lock", rc=4)
            return real(command, *a, **k)

        with patch.object(nac_mod, "_run", refuses_a_chain):
            with self.assertLogs("raccoon.nac", level="WARNING"):
                nac.reconcile()
        state = nac.status
        self.assertFalse(
            state["intact"],
            "a rung whose chain could not be read reads as intact, which "
            "is the silence this file rules against everywhere else")
        self.assertEqual(
            state["blind"], ["arptables OUTPUT"],
            "the chain that could not be read is not named, so nobody "
            "can tell which one to look at: %r" % (state,))

    def test_the_loop_reconciles_until_it_is_stopped(self):
        """`stop()` ends the wait in the same instant.

        A sleep would leave a torn-down object reconciling for the rest
        of its length, against the teardown.
        """
        nac, _ran, _state = self._active()
        passes = []

        def one_pass():
            passes.append(1)
            if len(passes) == 3:
                nac._running = False
                nac._stopped.set()
            return []

        with patch.object(type(nac), "reconcile", lambda _s: one_pass()), \
                patch.object(nac, "_stopped", _ImmediateEvent()):
            nac._hold_the_rung()
        self.assertEqual(len(passes), 3)

    def test_a_pass_that_raises_does_not_end_the_loop(self):
        # One unreadable chain is not a reason to stop holding the rung,
        # and the journal must not read "NAC bypass failed" about a
        # sequence that took the identity.
        nac, _ran, _state = self._active()
        passes = []

        def one_pass():
            passes.append(1)
            if len(passes) == 2:
                nac._running = False
                nac._stopped.set()
            raise OSError("the chain could not be read")

        with patch.object(type(nac), "reconcile", lambda _s: one_pass()), \
                patch.object(nac, "_stopped", _ImmediateEvent()):
            with self.assertLogs("raccoon.nac", level="ERROR") as logs:
                nac._hold_the_rung()
        self.assertEqual(len(passes), 2,
                         "a reconcile that raised ended the loop, so "
                         "nothing holds the rung any more")
        self.assertIn("the next pass tries again", " ".join(logs.output))

    def test_the_sequence_holds_the_rung_only_when_it_took_it(self):
        # A sequence that refused leaves nothing to hold, and a loop
        # there would keep a failed object alive for the life of the
        # process.
        nac, _ran, _state = self._active()
        nac._phase = "idle"
        held = []
        with patch.object(type(nac), "_run_sequence", lambda _s: None), \
                patch.object(type(nac), "_hold_the_rung",
                             lambda _s: held.append(1)):
            nac._sequence_then_hold()
        self.assertEqual(held, [])
        nac._phase = "active"
        with patch.object(type(nac), "_run_sequence", lambda _s: None), \
                patch.object(type(nac), "_hold_the_rung",
                             lambda _s: held.append(1)):
            nac._sequence_then_hold()
        self.assertEqual(held, [1])


class _ImmediateEvent(object):
    """An `Event` whose `wait` does not, so the loop can be driven."""

    def __init__(self):
        self._set = False

    def set(self):
        self._set = True

    def clear(self):
        self._set = False

    def wait(self, _timeout=None):
        return self._set


if __name__ == "__main__":
    unittest.main()
