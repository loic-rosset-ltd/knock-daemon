#!/usr/bin/env bash
# The .rpm half of the release-artifact test. See ci/package-test.sh for the .deb
# half and for why this exists at all — v0.1.0 shipped the SAME broken unit in
# both packages (the two units were byte-identical), so testing one proves
# nothing about the other. The release publishes both; both must pass.
#
# USAGE:
#   ./ci/package-test-rpm.sh              # build the .rpm from the working tree, then test it
#   ./ci/package-test-rpm.sh path/to.rpm  # test an already-built (or downloaded) .rpm
#
# Requires Docker. Asserts throughout; exits non-zero on the first failure.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; docker rm -f knock-pkgtest-rpm >/dev/null 2>&1 || true' EXIT

if [[ $# -ge 1 ]]; then
  RPM="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
  echo "== using supplied package =="
else
  echo "== building the .rpm in a clean container (as release.yml does) =="
  mkdir -p "$WORK/out"
  docker run --rm -v "$REPO":/src:ro -v "$WORK/out":/out rust:1-bookworm bash -euo pipefail -c '
    mkdir -p /build
    tar -C /src --exclude=./target --exclude=./.git -cf - . | tar -C /build -xf -
    cd /build
    cargo install cargo-generate-rpm --locked --quiet
    cargo build --release --locked --features capture-afpacket
    ver=$(grep -m1 "^version" Cargo.toml | sed -E "s/^version *= *\"([^\"]+)\".*/\1/")
    cargo generate-rpm --output "/out/knock-daemon-${ver}-x86_64.rpm"
  '
  RPM="$(ls "$WORK"/out/*.rpm)"
fi
echo "   package: $(basename "$RPM")"
echo "   sha256:  $(shasum -a 256 "$RPM" | cut -d' ' -f1)"

echo "== building a fresh AlmaLinux 9 host image =="
printf 'FROM almalinux:9\nRUN dnf -y install systemd && dnf clean all\nCMD ["/sbin/init"]\n' > "$WORK/Dockerfile"
docker build -q -f "$WORK/Dockerfile" -t knock-pkgtest-alma9 "$WORK" >/dev/null

docker rm -f knock-pkgtest-rpm >/dev/null 2>&1 || true
docker run -d --name knock-pkgtest-rpm --privileged --cgroupns=host \
  --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  knock-pkgtest-alma9 >/dev/null
for _ in $(seq 1 30); do
  st=$(docker exec knock-pkgtest-rpm systemctl is-system-running 2>/dev/null || true)
  case "$st" in running|degraded) break;; esac
  sleep 2
done
[[ "$st" == running || "$st" == degraded ]] || { echo "systemd never came up ($st)" >&2; exit 1; }

docker cp "$RPM" knock-pkgtest-rpm:/tmp/pkg.rpm
docker exec knock-pkgtest-rpm bash -euo pipefail -c '
fail() { echo "ASSERTION FAILED: $*" >&2; exit 1; }
ok()   { echo "  ok: $*"; }
dnf -y install /tmp/pkg.rpm >/dev/null 2>&1

echo "== post-install =="
getent passwd knockd2 >/dev/null || fail "system user knockd2 was not created"
ok "user knockd2 exists"
owner=$(stat -c "%U:%G %a" /etc/knock-daemon/knockd.toml)
[ "$owner" = "root:knockd2 640" ] || fail "config is $owner, expected root:knockd2 640"
ok "config is root:knockd2 0640"
runuser -u knockd2 -- cat /etc/knock-daemon/knockd.toml >/dev/null 2>&1 \
  || fail "the knockd2 user CANNOT read its own config — this is the v0.1.0 bug"
ok "the knockd2 user can read its own config"
grep -q "^DynamicUser" /usr/lib/systemd/system/knockd2.service \
  && fail "the shipped unit still carries a DynamicUser directive"
ok "shipped unit has no DynamicUser directive"

echo "== the command the README tells a stranger to run =="
systemctl enable --now knockd2 2>&1 | sed "s/^/  /"
sleep 3
a=$(systemctl is-active knockd2 || true)
[ "$a" = "active" ] || { journalctl -u knockd2 --no-pager -n 40; fail "service is $a, expected active"; }
ok "service is active"
[ "$(systemctl show knockd2 -p User --value)" = "knockd2" ] || fail "service User= is not knockd2"
ok "runs as user knockd2"
caps=$(systemctl show knockd2 -p AmbientCapabilities --value)
[ "$caps" = "cap_net_admin cap_net_raw" ] || [ "$caps" = "cap_net_raw cap_net_admin" ] \
  || fail "AmbientCapabilities is \"$caps\", expected exactly cap_net_raw + cap_net_admin"
ok "ambient caps are exactly CAP_NET_RAW + CAP_NET_ADMIN"
pid=$(systemctl show knockd2 -p MainPID --value)
[ "$pid" != "0" ] || fail "no main PID"
[ "$(stat -c %U /proc/"$pid")" = "knockd2" ] || fail "the live process does not run as knockd2"
ok "the live process really runs as knockd2"
journalctl -u knockd2 --no-pager | grep -q "Permission denied" \
  && { journalctl -u knockd2 --no-pager -n 40; fail "\"Permission denied\" in the journal"; }
ok "no Permission denied in the journal"
[ -f /usr/share/doc/knock-daemon/LICENSE-MIT ] && [ -f /usr/share/doc/knock-daemon/LICENSE-APACHE ] \
  || fail "a licence file is missing from the .rpm"
ok "LICENSE-MIT and LICENSE-APACHE both shipped"

echo "== removal =="
dnf -y remove knock-daemon >/dev/null 2>&1
[ "$(systemctl is-active knockd2 2>/dev/null || true)" != "active" ] || fail "service still active after remove"
ok "remove stops the service"
# NOTE: unlike the .deb postrm, the rpm scriptlets deliberately leave the knockd2
# user in place on erase — rpm has no purge, and deleting a uid that may own files
# is worse than leaving a locked nologin account behind.

echo
echo "ALL ASSERTIONS PASSED"
'
