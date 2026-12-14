# The lab's agent: the shipped image, plus the exploit database.
#
# Derived rather than edited. `check_exploit` shells out to searchsploit
# *inside the agent process* (software/agent/tools/vuln.py:392), so the
# database has to live in this container and nowhere else -- and the
# shipped image has none, which on this machine means check_exploit
# returns "searchsploit is not installed on the host running the agent,
# so exploit availability is unknown" and the chain loses its fourth leg.
#
# Why a separate tag and not `FROM` the shipped image directly: the
# shipped compose sets `container_name: raccoon-agent` and no `image:`,
# so there is no stable tag to inherit. tools/agent_lab.py builds
# `raccoon-agent-base` from software/agent/Dockerfile before this one,
# and a test pins that it does. The shipped Dockerfile itself is not
# touched, and a test pins its hash.
#
# A shallow checkout: the full exploit-db history does not fit the 8 GB
# this machine gives Docker, and no run needs it.

FROM raccoon-agent-base

# The shipped image ends on USER raccoon. Back to root for the install,
# and back again before the entrypoint, so the derived image keeps the
# posture the shipped one promises.
USER root

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 \
        https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb \
    && ln -s /opt/exploitdb/searchsploit /usr/local/bin/searchsploit \
    # exploit-db ships its own .searchsploit_rc, which sets the arrays
    # searchsploit actually reads and already points at this checkout.
    # It is copied to /etc rather than relied on where it lies, because
    # the binary here is a symlink and the lookup that handles that is
    # the last of four. Writing one by hand instead is a trap measured
    # the hard way: /etc is consulted *before* the file beside the
    # binary, so a wrong one there shadows the right one and every query
    # answers with nothing -- and "no exploit exists" is the one wrong
    # answer this leg must never give.
    && cp /opt/exploitdb/.searchsploit_rc /etc/searchsploit_rc \
    && chmod 0644 /etc/searchsploit_rc

# The package the shipped image omits.
#
# Measured by running `raccoon-agent-base` unmodified: it exits 1 with
#
#   File ".../software/agent/tools/egress.py", line 28, in <module>
#     from software.c2.dns_rescue import TRANSPORTS
#   ModuleNotFoundError: No module named 'software.c2'
#
# software/agent/Dockerfile copies `software/__init__.py` and
# `software/agent` and nothing else, so the shipped agent image cannot
# start at all -- which is the same image software/c2/docker-compose.yml
# builds for its `agent` service. Editing that Dockerfile is a stated
# non-goal of this lab, so the package is supplied here instead, and a
# test fails if the shipped one ever learns to copy it so this can go.
COPY software/c2 /opt/raccoon-agent/software/c2

USER raccoon
