#!/bin/bash
# Raccoon Implant — Complete service and persistence removal
set -e

if [ "$EUID" -ne 0 ]; then
    echo "[!] Must run as root (sudo)"
    exit 1
fi

echo "[*] Removing Raccoon Implant services and persistence"

# systemd services
# `raccoon-scout` is this feature's own unit and was missing from this
# list: after "complete removal" it stayed enabled and started at every
# boot -- still capturing on the tap and scanning the radio while
# /opt/raccoon survived, and a unit failing every 60 s for ever once it
# did not.
for svc in raccoon-implant raccoon-beacon raccoon-scout raccoon-watchdog raccoon-gsocket raccoon-macspoof raccoon-beacon-check; do
    systemctl stop "${svc}.service" 2>/dev/null || true
    systemctl disable "${svc}.service" 2>/dev/null || true
    rm -f "/etc/systemd/system/${svc}.service"
done

# systemd timer
systemctl stop raccoon-beacon-check.timer 2>/dev/null || true
systemctl disable raccoon-beacon-check.timer 2>/dev/null || true
rm -f /etc/systemd/system/raccoon-beacon-check.timer

systemctl daemon-reload

# crontab
(crontab -l 2>/dev/null | grep -v "beacon_standalone") | crontab - 2>/dev/null || true

# rc.local
if [ -f /etc/rc.local ]; then
    sed -i '/beacon_standalone/d' /etc/rc.local
fi

# udev rules
rm -f /etc/udev/rules.d/99-raccoon-beacon.rules
rm -f /etc/udev/rules.d/99-raccoon-promisc.rules
udevadm control --reload-rules 2>/dev/null || true

# PID file. The second path is where it used to live, which an upgraded
# box may still carry: a private /tmp made that guard invisible between
# the two units that can each run a beacon.
rm -f /run/raccoon-beacon.pid
rm -f /run/raccoon-sliver.pid
rm -f /run/raccoon-radio.pid
# **And rung 4's, which this list left behind.** `nac_bypass.py`'s
# `_NAC_DHCP_PID` and `_NAC_DHCP_LEASE`, named in the same sentence of
# `docs/WAY_OUT.md` as the radio's and removed by neither line above.
# The page states the harm itself: `dhclient -r` signals whatever pid
# its file names, with no check of any kind -- so after a "complete
# removal" and before a reboot that file names a dead pid, and a
# re-install without a reboot can have rung 4's release signal whatever
# owns that number now. tmpfs covers the reboot case; the sibling file
# being removed is what made this an audit as wide as its list rather
# than a decision.
rm -f /run/raccoon-nac.pid
rm -f /run/raccoon-nac.leases
rm -f /tmp/.raccoon_beacon.pid
rm -f /tmp/.raccoon_sliver.pid

# The way out's state directory. `way_out_radio.route` is the one file
# here *designed* to outlive its process -- it is how a later beacon puts
# an operator's displaced route back -- so after a "complete removal" it
# would otherwise sit in the state directory waiting for the next
# install's first sweep to replay a route from the last deployment.
# `way_out_borrow.json` is the one that can hold a third party's
# captured password.
rm -f /opt/raccoon/state/way_out_*.json /opt/raccoon/state/way_out_*.jsonl
rm -f /opt/raccoon/state/way_out_radio.lease /opt/raccoon/state/way_out_radio.route
# And the half-written copies, which neither pattern above matches: every
# writer here goes to `.<name>.XXXXXX` beside the target and renames, and
# unlinks its own scratch on an error but not on the SIGKILL that is the
# ordinary way a drop box stops. A killed publish therefore leaves the
# *whole* borrow file -- a third party's captured proxy password -- under
# a name starting with a dot, which `way_out_*` does not match and a
# `ls` does not show.
rm -f /opt/raccoon/state/.way_out_*

echo "[+] All services and persistence removed"
