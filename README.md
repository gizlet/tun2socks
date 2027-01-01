# tun2socks for Gizlet OS

Transparent TUN proxy service for Gizlet OS handhelds (R36S and other ARM64 devices). It embeds [xjasonlyu/tun2socks/v2](https://github.com/xjasonlyu/tun2socks) and Linux policy routing to forward handheld traffic over `tun-proxy0` to an upstream **SOCKS5**, **HTTP**, or **HTTPS** proxy server — covering the Store, OTA updates, AI gateways, Flutter apps, emulators, and native games without per-app proxy support.

Store page: [gizlet.io/github.com/gizlet/tun2socks](https://gizlet.io/github.com/gizlet/tun2socks).

| | |
| --- | --- |
| Gizlet ID | `io.gizlet.tun2socks`, kind `service` (manifest schema 2) |
| Capabilities | `CAP_NET_ADMIN` (ambient capability under exclusive non-root service UID) |
| Package | `io.gizlet.tun2socks-<version>-aarch64-unknown-linux-gnu-lite.gzl` |
| Engine | `github.com/xjasonlyu/tun2socks/v2` `v2.6.0` (pinned in [upstream.env](upstream.env)) + Go stdlib TLS HTTP CONNECT proxy |
| Platforms | Gizlet OS (`aarch64-unknown-linux-gnu`) only |

## Installing

On the handheld, connect to Wi-Fi, open the Store, switch to **Services**, and install **tun2socks**. Or over SSH:

```sh
curl -fLo /tmp/tun2socks.gzl 'https://gizlet.io/assets/github.com/gizlet/tun2socks?target=aarch64-unknown-linux-gnu&tier=lite'
gizlet install /tmp/tun2socks.gzl
```

After installation, the service stays idle (no TUN device, no routes changed) until you configure a proxy server and enable it.

## Routing design

Every Gizlet service runs under its own exclusive non-root UID (`20000..=59999`), and Gizlet OS kernels run Linux 7.1+ with `CONFIG_TUN`, `CONFIG_IP_MULTIPLE_TABLES`, and `CONFIG_IPV6_MULTIPLE_TABLES`. `tun2socks-service` uses native kernel `fib_rules` with zero `fwmark`/`iptables`/`nftables` dependency:

- **`pref 10000` (`uidrange <uid>-<uid> lookup main`) + `pref 10001` (`uidrange <uid>-<uid> unreachable`)**: exempts `tun2socks-service` itself from `tun-proxy0` and makes that exemption terminal when `main` has no matching route (such as during a Wi-Fi disconnect or IPv4-only fallback), so upstream proxy connections, connection probes, and direct upstream proxy hostname lookups (querying physical nameservers from `/run/systemd/resolve/resolv.conf` instead of `systemd-resolved`'s stub) can never loop into `tun-proxy0`.
- **`pref 10050`**: keeps multicast, broadcast, and DHCPv4 renewals (`udp 68 -> 67`) on `main`.
- **`pref 10100` (only in `bypass_lan`, default)**: keeps private and link-local ranges (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10`, `fc00::/7`, `fe80::/10`) on `main` so SSH, Wi-Fi Access, USB sharing, AirPlay, Tailscale, and LAN play remain direct. `198.18.0.0/15` is intentionally not excluded so upstream Clash/Mihomo Fake-IP works cleanly.
- **`pref 10200` (into routing table `198` -> `tun-proxy0`, `198.51.100.1/30`, MTU `1400`)**:
  - **SOCKS5**: `ipproto tcp` + `ipproto udp` (full TCP + UDP forwarding for games and accelerators; ICMP / IPv6 NDP stay direct on `main`).
  - **HTTP / HTTPS**: **`ipproto tcp` only** — UDP traffic (DNS, NTP, STUN, DHCP, direct UDP games) never enters `tun-proxy0` and falls straight through to `main` with zero drops or userspace overhead.
- **Fail-open**: on clean `SIGTERM`, rules in `10000..=10200` are removed before closing `tun-proxy0`. Even on `SIGKILL`, the kernel closes `/dev/net/tun`, destroys `tun-proxy0`, empties table `198`, and falls through to `main` automatically; stale rules are swept idempotently on next startup.

## Settings & CLI

Open **Services → tun2socks → Open settings** on the handheld to configure:

- **Enable proxy** (toggle, preserves saved settings when turned off)
- **Proxy type**: `SOCKS5` / `HTTP` / `HTTPS`
- **Server address** and **Port**
- **Route scope**: **Bypass LAN** (default) or **All networks**
- **Username** / **Password** (optional; stored in `$GIZLET_STATE_DIR/config.json` mode `0600`, never shown in status or process argv)
- **Test connection** (verifies handshake and tunnel via the daemon's own UID even while active)

From SSH:

```sh
alias tun2socks=/var/lib/gizlet/device/packages/services/io.gizlet.tun2socks/bin/tun2socks
tun2socks set --scheme socks5 --host 192.168.1.100 --port 7891 --route-mode bypass_lan
tun2socks enable
tun2socks test
tun2socks status
tun2socks disable
```

## Building & testing

```sh
./scripts/dev.sh package     # dist/io.gizlet.tun2socks-<version>-aarch64-unknown-linux-gnu-lite.gzl
./scripts/dev.sh test        # gofmt, go vet (host + linux/arm64), Go + Rust unit tests, verify .gzl
sudo ./scripts/smoke-test.sh dist/*.gzl   # ARM64 Linux systemd smoke test with non-root UID + CAP_NET_ADMIN
```

## License

This repository is licensed under the [MIT License](LICENSE). See [NOTICE.md](NOTICE.md) and the packaged `licenses/` directory for all third-party licenses.
