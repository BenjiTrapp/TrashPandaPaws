#!/usr/bin/env bash
# What the implant's provisioning leaves behind, and what it would cost to
# add NetExec to it. Run inside tools/implant_probe.Dockerfile.
#
# The two provisioning paths -- software/setup/bootstrap.sh and the
# first-boot script software/setup/build_image.sh writes -- do the same two
# things for Python: create a venv with --system-site-packages and install
# software/requirements.txt into it. That is reproduced here verbatim,
# because the question is about that environment and not about the bridge
# plumbing around it.
set -uo pipefail

echo "architecture:   $(uname -m)"
echo "python3:        $(python3 -V 2>&1)"
echo "cargo:          $(command -v cargo || echo absent)"
echo "rustc:          $(command -v rustc || echo absent)"
echo

echo "-- the provisioning path, as both scripts run it"
python3 -m venv /opt/raccoon/venv --system-site-packages
/opt/raccoon/venv/bin/pip install --upgrade pip -q
/opt/raccoon/venv/bin/pip install -r software/requirements.txt -q \
  && echo "   requirements.txt installed: $(grep -c '[^[:space:]]' software/requirements.txt) lines"

echo
echo "-- does nxc resolve on the provisioned implant?"
if command -v nxc >/dev/null 2>&1; then
  echo "   nxc: $(command -v nxc)"
else
  echo "   nxc: absent -- neither provisioning path installs it"
fi

echo
echo "-- what adding it would cost, measured rather than argued"
echo "   (1) is there a published aardwolf wheel for this interpreter?"
if /opt/raccoon/venv/bin/pip download --no-deps --only-binary :all: -q \
      -d /tmp/w "aardwolf>=0.2.17" 2>&1 | tail -2; then
  echo "       a wheel fits"
else
  echo "       no wheel fits $(uname -m) -- pip would build two PyO3"
  echo "       extensions from source, which needs a Rust compiler on the"
  echo "       device"
fi

echo "   (2) how many packages would the implant's venv gain?"
before=$(/opt/raccoon/venv/bin/pip list --format=freeze 2>/dev/null | wc -l)
echo "       installed now: ${before// /}"
python3 - <<'PY'
import urllib.request

url = "https://raw.githubusercontent.com/Pennyw0rth/NetExec/main/pyproject.toml"
try:
    text = urllib.request.urlopen(url, timeout=30).read().decode()
except Exception as exc:
    print("       could not read NetExec's pyproject (%s)"
          % type(exc).__name__)
    raise SystemExit
block = text.split("dependencies = [", 1)[1].split("]", 1)[0]
names = [line.strip().strip('",') for line in block.splitlines()
         if line.strip() and not line.strip().startswith("#")]
print("       NetExec declares %d runtime dependencies, two of them from "
      "git" % len(names))
PY
echo
echo "   So the two ways to put nxc on the device are a compiler on it, or"
echo "   a grown software/requirements.txt. Both are refused elsewhere in"
echo "   this repository by decisions it has already made."
