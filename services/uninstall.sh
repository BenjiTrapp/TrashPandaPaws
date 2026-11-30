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
rm -f /tmp/.raccoon_beacon.pid
rm -f /tmp/.raccoon_sliver.pid

echo "[+] All services and persistence removed"
