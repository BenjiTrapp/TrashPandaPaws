#!/usr/bin/env python3
"""Start the lab's attacker beacon and keep it checking in.

The agent drives this beacon; the beacon itself runs no scenario. It
registers with the lab team server and then does nothing but take tasks,
which is the whole of its job here -- unlike the rescue lab's entry
point, which plays out a severance.

One detail decides whether this works at all. `Beacon` computes the base
of every request as `callback_url.rsplit("/", 1)[0]`
(software/c2/beacon.py:7960). Given a URL with no path, such as
`http://teamserver:8443`, that expression returns `http:/` -- the beacon
then posts to a nonsensical address, swallows the failure, logs
"Beacon started", and never registers. The URL below therefore carries
`/r`, and a test pins that it does.
"""

import os
import sys
import time

sys.path.insert(0, "/src")

from software.c2.beacon import Beacon  # noqa: E402

# The team server is a service name on c2-net; there is no published
# port and no host gateway to go through.
CALLBACK_URL = "http://teamserver:8443/r"

# The implant floors anything below ten seconds (`_clamp_interval`), so
# asking for less only produces a confusing log line. Ten is also short
# enough that a campaign is not spent waiting.
INTERVAL_SECONDS = 10


def config():
    key = os.environ.get("RACCOON_KEY", "").strip()
    if not key:
        # The server refuses to start without the same variable, so a
        # beacon that started anyway would be a container that looks
        # healthy while being unable to speak to anything.
        raise SystemExit("RACCOON_KEY is required and was not set")
    return {
        "c2": {
            "beacon_interval_seconds": INTERVAL_SECONDS,
            # No jitter: the lab is not measuring beacon timing, and a
            # spread interval only makes a run longer.
            "jitter_percent": 0,
            "encryption_key": key,
            "https": {
                "enabled": True,
                "callback_url": CALLBACK_URL,
                "verify_ssl": False,
                "pin_sha256": "",
            },
            # Every other transport off: this lab has one channel, and a
            # transport that is merely unreachable would add a failure
            # mode with nothing to teach.
            "dns": {"enabled": False},
            "smb": {"enabled": False},
            "quic": {"enabled": False},
            "gsocket": {"enabled": False},
        }
    }


def main():
    beacon = Beacon(config())
    print("beacon: %s every %ss" % (beacon.callback_url, beacon.interval),
          flush=True)
    beacon.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        beacon.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
