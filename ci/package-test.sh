#!/usr/bin/env bash
# Build the .deb the way release.yml does and install it on a FRESH Debian 12
# systemd container, asserting that the path the README documents actually works.
#
# WHY THIS EXISTS: v0.1.0 shipped a unit with DynamicUser=yes beside a root:root
# 0640 config and no maintainer scripts. The service never started on a fresh
# install. Every release asset was byte-perfect and every checksum verified —
# a checksum is an integrity check, not a correctness check. Nothing in the
# source tree would have shown it either: the fix was already merged to main and
# simply predated by the tag. The only thing that catches this class of bug is
# installing the artifact on a clean machine.
#
# USAGE:
#   ./ci/package-test.sh              # build the .deb from the working tree, then test it
#   ./ci/package-test.sh path/to.deb  # test an already-built (or downloaded) .deb
#
# Requires Docker. Asserts throughout; exits non-zero on the first failure.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; docker rm -f knock-pkgtest >/dev/null 2>&1 || true' EXIT

if [[ $# -ge 1 ]]; then
  DEB="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
  echo "== using supplied package =="
else
  echo "== building the .deb in a clean container (as release.yml does) =="
  mkdir -p "$WORK/out"
  docker run --rm -v "$REPO":/src:ro -v "$WORK/out":/out rust:1-bookworm bash -euo pipefail -c '
    mkdir -p /build
    tar -C /src --exclude=./target --exclude=./.git -cf - . | tar -C /build -xf -
    cd /build
    cargo install cargo-deb --locked --quiet
    cargo build --release --locked --features capture-afpacket
    cargo deb --no-build --no-strip --output /out/
  '
  DEB="$(ls "$WORK"/out/*.deb)"
fi
echo "   package: $(basename "$DEB")"
echo "   sha256:  $(shasum -a 256 "$DEB" | cut -d' ' -f1)"

echo "== building a fresh Debian 12 host image =="
cat > "$WORK/Dockerfile" <<'EOF'
FROM debian:12
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
# The Debian docker image ships /usr/sbin/policy-rc.d returning 101 so no service
# starts or stops during `docker build`. A real Debian server has no such file,
# and leaving it in makes deb-systemd-invoke a silent no-op — which would turn
# "remove stops the service" into an assertion that can never fail.
RUN rm -f /usr/sbin/policy-rc.d
CMD ["/sbin/init"]
EOF
docker build -q -f "$WORK/Dockerfile" -t knock-pkgtest-debian12 "$WORK" >/dev/null

docker rm -f knock-pkgtest >/dev/null 2>&1 || true
docker run -d --name knock-pkgtest --privileged --cgroupns=host \
  --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  knock-pkgtest-debian12 >/dev/null
for _ in $(seq 1 30); do
  st=$(docker exec knock-pkgtest systemctl is-system-running 2>/dev/null || true)
  case "$st" in running|degraded) break;; esac
  sleep 2
done
[[ "$st" == running || "$st" == degraded ]] || { echo "systemd never came up ($st)" >&2; exit 1; }

docker cp "$DEB" knock-pkgtest:/tmp/pkg.deb
docker exec knock-pkgtest bash -euo pipefail -c '
fail() { echo "ASSERTION FAILED: $*" >&2; exit 1; }
ok()   { echo "  ok: $*"; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq /tmp/pkg.deb >/dev/null

echo "== post-install =="
getent passwd knockd2 >/dev/null || fail "system user knockd2 was not created"
ok "user knockd2 exists"

owner=$(stat -c "%U:%G %a" /etc/knock-daemon/knockd.toml)
[ "$owner" = "root:knockd2 640" ] || fail "config is $owner, expected root:knockd2 640"
ok "config is root:knockd2 0640"

# The v0.1.0 bug in one line. (runuser, not sudo: a minimal Debian has no sudo.)
runuser -u knockd2 -- cat /etc/knock-daemon/knockd.toml >/dev/null 2>&1 \
  || fail "the knockd2 user CANNOT read its own config — this is the v0.1.0 bug"
ok "the knockd2 user can read its own config"

systemctl is-enabled knockd2 >/dev/null 2>&1 \
  && fail "package enabled the unit; it must not (enable=false, start=false)"
ok "installed but not enabled — a bare install cannot fail-loop"

echo "== the command the README tells a stranger to run =="
systemctl enable --now knockd2 2>&1 | sed "s/^/  /"
sleep 3
active=$(systemctl is-active knockd2 || true)
[ "$active" = "active" ] || { journalctl -u knockd2 --no-pager -n 40; fail "service is $active, expected active"; }
ok "service is active"

u=$(systemctl show knockd2 -p User --value)
[ "$u" = "knockd2" ] || fail "service User= is \"$u\", expected knockd2"
ok "runs as user knockd2"

caps=$(systemctl show knockd2 -p AmbientCapabilities --value)
[ "$caps" = "cap_net_admin cap_net_raw" ] || [ "$caps" = "cap_net_raw cap_net_admin" ] \
  || fail "AmbientCapabilities is \"$caps\", expected exactly cap_net_raw + cap_net_admin"
ok "ambient caps are exactly CAP_NET_RAW + CAP_NET_ADMIN"

pid=$(systemctl show knockd2 -p MainPID --value)
[ "$pid" != "0" ] || fail "no main PID"
# /proc ownership, not ps: a minimal Debian has no procps.
p=$(stat -c %U /proc/"$pid")
[ "$p" = "knockd2" ] || fail "the live process runs as $p, not knockd2"
ok "the live process really runs as knockd2"

journalctl -u knockd2 --no-pager | grep -q "Permission denied" \
  && { journalctl -u knockd2 --no-pager -n 40; fail "\"Permission denied\" in the journal — the v0.1.0 failure mode"; }
ok "no Permission denied in the journal"

echo "== both licences (the other v0.1.0 defect: the .deb shipped Apache only) =="
[ -f /usr/share/doc/knock-daemon/LICENSE-MIT ]    || fail "LICENSE-MIT missing"
[ -f /usr/share/doc/knock-daemon/LICENSE-APACHE ] || fail "LICENSE-APACHE missing"
ok "LICENSE-MIT and LICENSE-APACHE both shipped"

echo "== removal and purge =="
apt-get remove -y -qq knock-daemon >/dev/null
[ "$(systemctl is-active knockd2 2>/dev/null || true)" != "active" ] || fail "service still active after remove"
ok "remove stops the service"

apt-get purge -y -qq knock-daemon >/dev/null
getent passwd knockd2 >/dev/null && fail "purge left the knockd2 user behind"
ok "purge removes the knockd2 user"

echo
echo "ALL ASSERTIONS PASSED"
'
