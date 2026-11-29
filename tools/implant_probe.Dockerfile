# Runs the implant's provisioning path on a native aarch64 Debian host and
# reports what it ends up with -- in particular whether `nxc` resolves.
#
# Not shipped and not built by CI. It exists so that "NetExec on an implant
# provisioned by bootstrap.sh and build_image.sh" is a measurement rather
# than an argument. Build and run it on an arm64 machine:
#
#   docker build --platform linux/arm64 -f tools/implant_probe.Dockerfile \
#     -t tpp-implant-probe .
#   docker run --rm --platform linux/arm64 tpp-implant-probe
#
# Deliberately **no Rust toolchain and no compiler beyond what Debian's
# python3-dev pulls**, because that is the device: a Pi that must not carry
# a toolchain (docs/AGENT.md and software/c2/Dockerfile both say why), and
# whose whole dependency surface is software/requirements.txt.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
# The subset of bootstrap.sh's apt list that a container can install and
# that the Python environment needs. The rest -- bridge-utils, macchanger,
# x11vnc, the netfilter tools -- is network plumbing that does not bear on
# whether a Python package can be installed, and pulling it in would make
# this image minutes slower for nothing.
# Taken from bootstrap.sh's own list, minus the network plumbing a
# container cannot use (bridge-utils, macchanger, x11vnc, xvfb, autossh,
# ethtool, net-tools, the four netfilter tools, tcpdump, dnsutils): none of
# those bears on whether a Python package can be installed, and pulling
# them in would cost minutes for nothing. `ca-certificates` is added so
# pip can reach the index at all.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 ca-certificates \
        python3-pip python3-venv python3-dev gcc python3-scapy libpcap-dev portaudio19-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/raccoon
COPY software/requirements.txt software/requirements.txt
COPY tools/implant_probe.sh tools/implant_probe.sh
RUN chmod +x tools/implant_probe.sh

ENTRYPOINT ["bash", "tools/implant_probe.sh"]
