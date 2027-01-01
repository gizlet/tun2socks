package main

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	tunDeviceName = "tun-proxy0"
	tunMTU        = 1400
	// RFC 5737 TEST-NET-2 (global scope, never leaves the local TUN device) and
	// RFC 4193 ULA. Deliberately disjoint from RFC1918, CGNAT/Tailscale
	// (100.64.0.0/10), tun-usb0 (10.199.0.0/30), and Clash/Mihomo Fake-IP
	// (198.18.0.0/15).
	tunAddrV4 = "198.51.100.1/30"
	tunAddrV6 = "fd98:51:100::1/126"

	routeTableID      = 198
	rulePrefMin       = 10000
	rulePrefSelf      = 10000
	rulePrefSelfBlock = 10001
	rulePrefSys       = 10050
	rulePrefLAN       = 10100
	rulePrefProxy     = 10200
	rulePrefMax       = 10200
)

// bypassLANV4 holds private and link-local IPv4 ranges excluded from the proxy
// in bypass_lan mode. 198.18.0.0/15 (Fake-IP) is intentionally NOT listed so
// upstream Clash/Mihomo/Sing-box proxies resolve Fake-IP traffic via TUN.
var bypassLANV4 = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
}

var bypassLANV6 = []string{
	"fc00::/7",
	"fe80::/10",
}

// ipRuleSpec describes one `ip [-6] rule add ...` invocation.
type ipRuleSpec struct {
	Pref int
	Args []string
}

func (r ipRuleSpec) AddArgs() []string {
	out := make([]string, 0, len(r.Args)+4)
	out = append(out, "rule", "add", "pref", strconv.Itoa(r.Pref))
	out = append(out, r.Args...)
	return out
}

// planRules builds the exact IPv4 and IPv6 policy-routing rules for uid, scheme
// and routeMode. Pure function so it is unit-tested on every host OS.
//
// Design highlights:
//   - pref 10000: uidrange <uid>-<uid> lookup main (loop prevention without fwmark)
//   - pref 10001: uidrange <uid>-<uid> unreachable (terminal guard when main has
//     no matching route — e.g. Wi-Fi disconnect or IPv4-only network dialing
//     IPv6 — so the service's own connections never fall through into tun-proxy0)
//   - pref 10050: multicast/broadcast (+ DHCPv4 renewal in SOCKS5 mode) -> main
//   - pref 10100: [bypass_lan only] private/link-local CIDRs -> main
//   - pref 10200: positive protocol selection into table 198 (tun-proxy0):
//   - socks5: ipproto tcp + ipproto udp
//   - http / https: ipproto tcp ONLY (UDP skips TUN and falls through to main)
//   - ICMP / ICMPv6 (ping & IPv6 NDP) never enter TUN in any mode.
func planRules(uid int, scheme, routeMode string) (v4 []ipRuleSpec, v6 []ipRuleSpec) {
	uidRange := fmt.Sprintf("%d-%d", uid, uid)
	tableStr := strconv.Itoa(routeTableID)

	// IPv4
	v4 = append(v4,
		ipRuleSpec{Pref: rulePrefSelf, Args: []string{"uidrange", uidRange, "lookup", "main"}},
		ipRuleSpec{Pref: rulePrefSelfBlock, Args: []string{"uidrange", uidRange, "unreachable"}},
		ipRuleSpec{Pref: rulePrefSys, Args: []string{"to", "224.0.0.0/4", "lookup", "main"}},
		ipRuleSpec{Pref: rulePrefSys, Args: []string{"to", "255.255.255.255/32", "lookup", "main"}},
	)
	if scheme == SchemeSocks5 {
		// Keep unicast DHCPv4 lease renewals on main even in "all" route mode.
		v4 = append(v4, ipRuleSpec{
			Pref: rulePrefSys,
			Args: []string{"ipproto", "udp", "sport", "68", "dport", "67", "lookup", "main"},
		})
	}
	if routeMode == RouteBypassLAN {
		for _, cidr := range bypassLANV4 {
			v4 = append(v4, ipRuleSpec{Pref: rulePrefLAN, Args: []string{"to", cidr, "lookup", "main"}})
		}
	}
	v4 = append(v4, ipRuleSpec{Pref: rulePrefProxy, Args: []string{"ipproto", "tcp", "lookup", tableStr}})
	if scheme == SchemeSocks5 {
		v4 = append(v4, ipRuleSpec{Pref: rulePrefProxy, Args: []string{"ipproto", "udp", "lookup", tableStr}})
	}

	// IPv6
	v6 = append(v6,
		ipRuleSpec{Pref: rulePrefSelf, Args: []string{"uidrange", uidRange, "lookup", "main"}},
		ipRuleSpec{Pref: rulePrefSelfBlock, Args: []string{"uidrange", uidRange, "unreachable"}},
		ipRuleSpec{Pref: rulePrefSys, Args: []string{"to", "ff00::/8", "lookup", "main"}},
	)
	if routeMode == RouteBypassLAN {
		for _, cidr := range bypassLANV6 {
			v6 = append(v6, ipRuleSpec{Pref: rulePrefLAN, Args: []string{"to", cidr, "lookup", "main"}})
		}
	}
	v6 = append(v6, ipRuleSpec{Pref: rulePrefProxy, Args: []string{"ipproto", "tcp", "lookup", tableStr}})
	if scheme == SchemeSocks5 {
		v6 = append(v6, ipRuleSpec{Pref: rulePrefProxy, Args: []string{"ipproto", "udp", "lookup", tableStr}})
	}

	return v4, v6
}

// parseRulePrefs extracts every rule priority in [minPref, maxPref] from the
// output of `ip [-6] rule show`, returning one entry per matching line so that
// duplicate priorities are each deleted cleanly.
func parseRulePrefs(output string, minPref, maxPref int) []int {
	var prefs []int
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		head, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		p, err := strconv.Atoi(strings.TrimSpace(head))
		if err != nil {
			continue
		}
		if p >= minPref && p <= maxPref {
			prefs = append(prefs, p)
		}
	}
	return prefs
}
