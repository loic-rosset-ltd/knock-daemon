# Packaging knock-daemon

## Prebuilt packages (recommended)

Every [GitHub release](https://github.com/loic-rosset-ltd/knock-daemon/releases)
ships `.deb` and `.rpm` packages plus `.tar.gz` archives for `x86_64`/`aarch64`
(glibc and static musl). The `.deb`/`.rpm` install the binary at
`/usr/bin/knockd2`, the systemd unit at `/usr/lib/systemd/system/knockd2.service`,
and an example config at `/etc/knock-daemon/knockd.toml` — but leave the service
**disabled**, so nothing fail-loops before you've written a real config:

```sh
sudo dpkg -i knock-daemon_<version>_amd64.deb      # Debian/Ubuntu
sudo rpm  -i knock-daemon-<version>-*.rpm          # Fedora/RHEL

sudoedit /etc/knock-daemon/knockd.toml
sudo systemctl enable --now knockd2
```

These packages are cut by [`.github/workflows/release.yml`](../.github/workflows/release.yml)
on a `vX.Y.Z` tag; the packaging metadata lives in `Cargo.toml`
(`[package.metadata.deb]` and `[package.metadata.generate-rpm]`). The sections
below cover building and installing by hand.

## systemd (Linux)

[`systemd/knockd2.service`](systemd/knockd2.service) runs the daemon under
**capability-based privilege** rather than root. A port-knocking daemon needs
exactly two capabilities:

| Capability       | Why                                                              |
| ---------------- | --------------------------------------------------------------- |
| `CAP_NET_RAW`    | Open the packet-capture socket (AF_PACKET, or libpcap).         |
| `CAP_NET_ADMIN`  | Modify the firewall (nftables backend, or a privileged command).|

The unit grants those via `AmbientCapabilities` to a dedicated `knockd2` system
user (created by the package's `postinst`; static rather than transient because
the config holds your door sequences and is mode 0640 `root:knockd2`),
sets `NoNewPrivileges=yes`, and clamps everything else with a hardening block
(`ProtectSystem=strict`, syscall filter, `RestrictAddressFamilies`, …). The
ambient grant is inherited by the `nft`/`iptables` child the command backend may
exec, so those still work without the daemon being root.

### Install

Build a release binary (pick a capture backend) and drop the files in place:

```sh
# Pure-Rust capture, no libpcap dependency:
cargo build --release --features capture-afpacket
# …or libpcap-backed:
# cargo build --release --features capture-pcap

sudo install -Dm755 target/release/knockd2            /usr/bin/knockd2
sudo install -Dm644 packaging/systemd/knockd2.service /etc/systemd/system/knockd2.service
sudo install -Dm600 knockd.toml                       /etc/knock-daemon/knockd.toml

sudo systemctl daemon-reload
sudo systemctl enable --now knockd2
```

For the `nftables` backend, create the allow-set the config references (with a
`timeout` flag so kernel-side expiry works) and a rule that uses it, e.g.:

```nft
table inet filter {
    set knock_clients { type ipv4_addr; flags timeout; }
    chain input {
        type filter hook input priority 0;
        ip saddr @knock_clients tcp dport 22 accept
    }
}
```

### Verify the dropped privileges

```sh
systemctl show knockd2 -p User -p AmbientCapabilities
grep Cap /proc/"$(systemctl show -p MainPID --value knockd2)"/status
```

You should see only `cap_net_admin` and `cap_net_raw` in the effective set.

### Notes for the `command` backend

The hardening defaults assume the nftables backend or a local `nft`/`iptables`
command. If your `open_command`/`close_command` does something broader (reaches
the network, writes outside `/etc`, etc.) you may need to relax
`RestrictAddressFamilies`, `ProtectSystem`, or `MemoryDenyWriteExecute`. Prefer
the `nftables` backend where you can — it needs none of those loosened.

## Testing a release artifact before it ships

`v0.1.0` shipped packages whose service could not start on a fresh install: the
unit used `DynamicUser=yes` while the config installed as `root:root 0640`, and
the `.deb` carried no maintainer scripts at all. Every published asset was
byte-perfect and every checksum verified — **a checksum is an integrity check,
not a correctness check** — and the fix was already merged to `main`, it simply
predated the tag. Nothing short of installing the artifact on a clean machine
catches this.

So, before tagging a release (Docker required):

```sh
./ci/package-test.sh       # builds the .deb, installs it on a fresh Debian 12
./ci/package-test-rpm.sh   # builds the .rpm, installs it on a fresh AlmaLinux 9
```

Each asserts that the service reaches `active` as user `knockd2` with exactly
`CAP_NET_RAW`+`CAP_NET_ADMIN`, that the daemon can read its own config, that
both licences ship, and that removal stops the service. Pass a path to test an
already-built or downloaded package instead of building one:

```sh
./ci/package-test.sh ~/Downloads/knock-daemon_0.1.1-1_amd64.deb
```

Both packages carry the same unit, so passing one proves nothing about the
other — run both.
