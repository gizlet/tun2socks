#!/bin/sh
# scripts/smoke-test.sh FILE.gzl
#
# Runs the packaged tun2socks service on ARM64 Linux as Gizlet OS runs it:
# unpacked under services/<id>, executed under an exclusive non-root UID with
# ambient CAP_NET_ADMIN via systemd (inside an isolated Linux network namespace
# so the host runner's network is never disturbed), with GIZLET_STATE_DIR and
# RuntimeDirectory under /run/gizlet-services. Verifies:
#   - Idle startup when unconfigured (no TUN device, no ip rules)
#   - Packaged rayui settings UI renders cleanly in Xvfb (when SMOKE_RAYLIB_LIB is set)
#   - SOCKS5 + bypass_lan: tun-proxy0 UP, uidrange loop prevention, LAN bypass,
#     TCP+UDP into table 198, ICMP bypass, live proxy probe while active
#   - HTTP + all: LAN bypass removed, TCP into table 198, UDP completely skips TUN
#   - HTTPS + bypass_lan: TCP into table 198, UDP completely skips TUN
#   - Password argv refusal, set-stdin acceptance, redaction, and 0600 config.json
#   - Clean SIGTERM shutdown restoring exact pre-test network snapshot
#   - Restart restoring active state from GIZLET_STATE_DIR
set -eu

[ $# -eq 1 ] || { echo "usage: $0 FILE.gzl" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "smoke-test.sh needs root" >&2; exit 2; }
[ "$(uname -s)/$(uname -m)" = Linux/aarch64 ] || { echo "smoke-test.sh needs ARM64 Linux" >&2; exit 2; }
package=$(readlink -f "$1")

id=io.gizlet.tun2socks
unit=gizlet-service-$id.service
svc_uid=20499
svc_user=gizlet-smoke-t2s
ns=gizlet-smoke-$$
[ ! -e "/run/systemd/system/$unit" ] || { echo "$unit already exists; is tun2socks installed here?" >&2; exit 2; }

mkdir -p /opt
work=$(mktemp -d /opt/gizlet-smoke.XXXXXX)
chmod 0755 "$work"
install=$work/services/$id
state=$work/service-data/$id
runtime=/run/gizlet-services/$id
socket=$runtime/tun2socks.sock
mock_pid=

fail() {
	echo "FAIL: $*" >&2
	journalctl --no-pager -u "$unit" -n 80 >&2 || true
	ip -n "$ns" -4 rule >&2 || true
	ip -n "$ns" -4 route show table 198 >&2 || true
	exit 1
}
step() { echo "== $*"; }

cleanup() {
	[ -n "$mock_pid" ] && kill "$mock_pid" 2>/dev/null || true
	systemctl stop "$unit" 2>/dev/null || true
	rm -f "/run/systemd/system/$unit"
	systemctl daemon-reload
	ip netns del "$ns" 2>/dev/null || true
	userdel "$svc_user" 2>/dev/null || true
	groupdel "$svc_user" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

network_snapshot() {
	ip -n "$ns" -o link | sed 's/^[0-9]*: //; s/ state .*//' | sort
	ip -n "$ns" -4 rule
	ip -n "$ns" -6 rule 2>/dev/null || true
	ip -n "$ns" route show table all | grep -v '^\(local\|broadcast\|multicast\) ' | grep -v ' proto kernel ' || true
	sha256sum /etc/resolv.conf
	readlink -f /etc/resolv.conf
}

leftover_processes() {
	for exe in /proc/[0-9]*/exe; do
		target=$(readlink "$exe" 2>/dev/null) || continue
		case $target in "$install"/*) echo "${exe%/exe}: $target" ;; esac
	done
}

step "create isolated netns and service user ($svc_user, uid $svc_uid)"
ip netns add "$ns"
ip -n "$ns" link set lo up
ip -n "$ns" link add eth0 type dummy
ip -n "$ns" addr add 10.200.0.2/24 dev eth0
ip -n "$ns" link set eth0 up
ip -n "$ns" route add default via 10.200.0.1 dev eth0

if ! id "$svc_user" >/dev/null 2>&1; then
	groupadd -g "$svc_uid" "$svc_user"
	useradd --no-create-home --uid "$svc_uid" --gid "$svc_uid" --shell /usr/sbin/nologin "$svc_user"
fi

step "install $package"
mkdir -p "$install" "$state" "$work/lib" "$work/shots"
chmod 0755 "$work/services" "$work/service-data" "$work/lib"
unzip -q "$package" -d "$install"
(cd "$install" && sha256sum --quiet -c CHECKSUMS)
[ "$(jq -r '.schema, .kind, .entry, .settings, (.capabilities | join(","))' "$install/manifest.json" | tr '\n' ' ')" = "2 service bin/tun2socks-service bin/tun2socks-settings CAP_NET_ADMIN " ] || fail "manifest.json"
"$install/bin/tun2socks-service" --version
chown -R "$svc_uid:$svc_uid" "$state" "$work/shots"
chmod 0700 "$state"
chmod 0755 "$work/shots"

# Start a minimal local SOCKS5 proxy inside the isolated netns for deterministic probe testing.
cat >"$work/mock_socks5.py" <<'PY'
import socket, sys, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(16)
port = srv.getsockname()[1]
with open(sys.argv[1], "w") as f:
    f.write(str(port))

def handle(c):
    try:
        hdr = c.recv(2)
        if len(hdr) < 2 or hdr[0] != 5:
            return
        c.recv(hdr[1])
        c.sendall(b"\x05\x00")
        req = c.recv(4)
        if len(req) < 4 or req[0] != 5:
            return
        atyp = req[3]
        if atyp == 1:
            c.recv(6)
        elif atyp == 3:
            n = c.recv(1)[0]
            c.recv(n + 2)
        elif atyp == 4:
            c.recv(18)
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
    finally:
        c.close()

while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY
ip netns exec "$ns" python3 "$work/mock_socks5.py" "$work/socks5.port" &
mock_pid=$!
i=0
until [ -s "$work/socks5.port" ]; do
	i=$((i + 1))
	[ $i -le 30 ] || fail "mock socks5 did not start"
	sleep 0.1
done
socks5_port=$(cat "$work/socks5.port")
echo "mock SOCKS5 listening in netns $ns on 127.0.0.1:$socks5_port"

before=$work/network-before
network_snapshot >"$before"

step "start (non-root UID $svc_uid + ambient CAP_NET_ADMIN)"
cat >"/run/systemd/system/$unit" <<UNIT
[Unit]
Description=Gizlet service $id (smoke test)
After=network.target

[Service]
Type=exec
User=$svc_user
Group=$svc_user
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NetworkNamespacePath=/run/netns/$ns
ExecStart=$install/bin/tun2socks-service
WorkingDirectory=$install
Environment=GIZLET_SERVICE_ID=$id GIZLET_SERVICE_DIR=$install GIZLET_STATE_DIR=$state GIZLET_RUNTIME_DIR=$runtime HOME=$state TUN2SOCKS_PROBE_TARGET=127.0.0.1:$socks5_port
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
KillMode=control-group
RuntimeDirectory=gizlet-services/$id
RuntimeDirectoryMode=0700
PrivateTmp=yes
StandardInput=null
UNIT
systemctl daemon-reload
systemctl start "$unit" || fail "systemctl start failed"

wait_for_socket() {
	i=0
	until [ -S "$socket" ]; do
		i=$((i + 1))
		[ $i -le 60 ] || fail "no socket at $socket"
		sleep 0.5
	done
}
wait_for_socket

step "verify idle state leaves network untouched"
"$install/bin/tun2socks" status --json | jq -e ".state == \"idle\" and .uid == $svc_uid" >/dev/null || fail "initial state is not idle under uid $svc_uid"
ip -n "$ns" link show dev tun-proxy0 2>/dev/null && fail "tun-proxy0 should not exist while idle"
network_snapshot >"$work/network-idle"
diff -u "$before" "$work/network-idle" || fail "idle service altered network state"

step "settings helper and packaged rayui entry"
settings() {
	setpriv --reuid="$svc_uid" --regid="$svc_uid" --clear-groups \
		env GIZLET_SERVICE_ID="$id" GIZLET_SERVICE_DIR="$install" GIZLET_STATE_DIR="$state" GIZLET_RUNTIME_DIR="$runtime" GIZLET_LANG=en \
		"$install/bin/tun2socks-service" settings "$@"
}
entry=$(jq -r .settings "$install/manifest.json")
if [ -n "${SMOKE_RAYLIB_LIB:-}" ]; then
	cp -a "$SMOKE_RAYLIB_LIB"/libraylib.so* "$work/lib/"
	chmod -R a+rX "$work/lib"
	timeout 40 setpriv --reuid="$svc_uid" --regid="$svc_uid" --clear-groups \
		env HOME="$state" LD_LIBRARY_PATH="$work/lib" LD_BIND_NOW=1 \
		GIZLET_SERVICE_DIR="$install" GIZLET_STATE_DIR="$state" GIZLET_RUNTIME_DIR="$runtime" GIZLET_LANG=zh-CN \
		RAYUI_SCRIPT="wait:30,shot:$work/shots/settings.png,quit" \
		xvfb-run -a -s '-screen 0 640x480x24' "$install/$entry"
	[ -s "$work/shots/settings.png" ] || fail "the packaged settings entry did not draw a frame"
else
	readelf -d "$install/$entry" | grep -Fq 'Shared library: [libraylib.so.600]' || fail "settings Runtime raylib ABI"
	echo "settings ELF checked; set SMOKE_RAYLIB_LIB to exercise its display"
fi

settings show | jq -e '.rows | any(.id == "enabled" and .value == false) and any(.id == "scheme") and any(.id == "route_mode")' >/dev/null || fail "unexpected idle settings page"
settings set enabled true 2>/dev/null && fail "enabling without server should fail"

step "SOCKS5 + bypass_lan routing & live probe"
settings set scheme socks5
settings set host 127.0.0.1
settings set port "$socks5_port"
settings set route_mode bypass_lan
settings set enabled true
"$install/bin/tun2socks" status --json | jq -e '.state == "active" and .tun_device == "tun-proxy0"' >/dev/null || fail "service did not become active"
ip -n "$ns" -4 addr show dev tun-proxy0 | grep -Fq '198.51.100.1/30' || fail "tun-proxy0 missing 198.51.100.1/30"
ip -n "$ns" -4 rule | grep -Eq "10000:.*uidrange $svc_uid-$svc_uid.*lookup main" || fail "missing self uidrange rule"
ip -n "$ns" -4 rule | grep -Eq "10001:.*uidrange $svc_uid-$svc_uid.*unreachable" || fail "missing terminal self uidrange unreachable rule"
ip -n "$ns" -4 rule | grep -Eq '10100:.*192\.168\.0\.0/16.*lookup main' || fail "missing LAN bypass rule"
ip -n "$ns" -4 rule | grep -Eq '10200:.*ipproto tcp.*lookup 198' || fail "missing SOCKS5 TCP rule"
ip -n "$ns" -4 rule | grep -Eq '10200:.*ipproto udp.*lookup 198' || fail "missing SOCKS5 UDP rule"
ip -n "$ns" -4 route get 1.1.1.1 ipproto tcp | grep -Fq 'dev tun-proxy0' || fail "SOCKS5 public TCP did not route to tun-proxy0"
ip -n "$ns" -4 route get 1.1.1.1 ipproto udp | grep -Fq 'dev tun-proxy0' || fail "SOCKS5 public UDP did not route to tun-proxy0"
ip -n "$ns" -4 route get 192.168.1.1 ipproto tcp | grep -Fq 'dev tun-proxy0' && fail "bypass_lan routed LAN TCP into tun-proxy0"
ip -n "$ns" -4 route get 1.1.1.1 ipproto icmp | grep -Fq 'dev tun-proxy0' && fail "ICMP should not route into tun-proxy0"
ip netns exec "$ns" setpriv --reuid="$svc_uid" --regid="$svc_uid" --clear-groups ip -4 route get 1.1.1.1 ipproto tcp | grep -Fq 'dev tun-proxy0' && fail "service UID was not exempted from tun-proxy0"
# Verify terminal UID exemption when physical default route disappears (e.g. Wi-Fi disconnect):
# service UID must get ENETUNREACH rather than falling through into tun-proxy0.
ip -n "$ns" route del default via 10.200.0.1 dev eth0
if route_out=$(ip netns exec "$ns" setpriv --reuid="$svc_uid" --regid="$svc_uid" --clear-groups ip -4 route get 1.1.1.1 ipproto tcp 2>&1); then
	fail "service UID unexpectedly resolved a route when main default was removed: $route_out"
fi
case $route_out in *tun-proxy0*) fail "service UID fell through to tun-proxy0 when main default was removed: $route_out" ;; esac
ip -n "$ns" route add default via 10.200.0.1 dev eth0
settings press test

step "HTTP + all routing (UDP skips TUN completely)"
settings set scheme http
settings set route_mode all
ip -n "$ns" -4 rule | grep -Eq '^10100:' && fail "all mode should not install LAN bypass rules"
ip -n "$ns" -4 rule | grep -Eq '10200:.*ipproto tcp.*lookup 198' || fail "missing HTTP TCP rule"
ip -n "$ns" -4 rule | grep -Eq '10200:.*ipproto udp.*lookup 198' && fail "HTTP mode must NOT route UDP into table 198"
ip -n "$ns" -4 route get 1.1.1.1 ipproto tcp | grep -Fq 'dev tun-proxy0' || fail "HTTP public TCP did not route to tun-proxy0"
ip -n "$ns" -4 route get 192.168.1.1 ipproto tcp | grep -Fq 'dev tun-proxy0' || fail "HTTP all-networks LAN TCP did not route to tun-proxy0"
ip -n "$ns" -4 route get 1.1.1.1 ipproto udp | grep -Fq 'dev tun-proxy0' && fail "HTTP mode must skip TUN for UDP"

step "HTTPS + bypass_lan routing & credential redaction"
settings set scheme https
settings set route_mode bypass_lan
settings set username alice
settings set password leaked-via-argv 2>/dev/null && fail "password via argv should be rejected"
printf '%s' 'smoke-secret-pass' | settings set-stdin password
ip -n "$ns" -4 rule | grep -Eq '10200:.*ipproto udp.*lookup 198' && fail "HTTPS mode must NOT route UDP into table 198"
ip -n "$ns" -4 route get 1.1.1.1 ipproto udp | grep -Fq 'dev tun-proxy0' && fail "HTTPS mode must skip TUN for UDP"
"$install/bin/tun2socks" status --json | grep -Fq 'smoke-secret-pass' && fail "status leaked password"
settings show | grep -Fq 'smoke-secret-pass' && fail "settings show leaked password"
[ "$(stat -c '%a' "$state/config.json")" = "600" ] || fail "config.json mode is not 0600"

step "stop restores exact network snapshot"
start_ts=$(date +%s)
systemctl stop "$unit"
elapsed=$(($(date +%s) - start_ts))
echo "stopped in ${elapsed}s"
[ "$elapsed" -lt 10 ] || fail "stopping took ${elapsed}s"
[ "$(systemctl show -p Result --value "$unit")" = success ] || fail "unit Result is $(systemctl show -p Result --value "$unit")"
if journalctl --no-pager -u "$unit" | grep -E 'timed out|SIGKILL|panic:'; then fail "unclean stop"; fi
[ ! -e "$runtime" ] || fail "$runtime is left behind"
[ -z "$(leftover_processes)" ] || fail "processes left: $(leftover_processes)"
network_snapshot >"$work/network-after"
diff -u "$before" "$work/network-after" || fail "network state changed after stop"

step "restart restores active proxy from state"
systemctl start "$unit" || fail "restart failed"
wait_for_socket
"$install/bin/tun2socks" status --json | jq -e '.state == "active" and .config.scheme == "https" and .config.has_password == true' >/dev/null || fail "restart did not restore saved active config"

step "uninstall cleanup"
systemctl stop "$unit"
rm -f "/run/systemd/system/$unit"
systemctl daemon-reload
rm -rf "$install" "$state"
[ ! -e "$runtime" ] || fail "$runtime is left behind"
[ -z "$(leftover_processes)" ] || fail "processes left after uninstall"
network_snapshot >"$work/network-after"
diff -u "$before" "$work/network-after" || fail "network state changed after uninstall"
echo "smoke test passed"
