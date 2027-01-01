package main

import (
	"slices"
	"strings"
	"testing"
)

func formatRules(rules []ipRuleSpec) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = strings.Join(r.AddArgs(), " ")
	}
	return out
}

func TestPlanRulesProtocolAndRouteModes(t *testing.T) {
	const uid = 20421

	t.Run("socks5_bypass_lan", func(t *testing.T) {
		v4, v6 := planRules(uid, SchemeSocks5, RouteBypassLAN)
		s4, s6 := formatRules(v4), formatRules(v6)

		for _, want := range []string{
			"rule add pref 10000 uidrange 20421-20421 lookup main",
			"rule add pref 10001 uidrange 20421-20421 unreachable",
			"rule add pref 10050 to 224.0.0.0/4 lookup main",
			"rule add pref 10050 to 255.255.255.255/32 lookup main",
			"rule add pref 10050 ipproto udp sport 68 dport 67 lookup main",
			"rule add pref 10100 to 10.0.0.0/8 lookup main",
			"rule add pref 10100 to 172.16.0.0/12 lookup main",
			"rule add pref 10100 to 192.168.0.0/16 lookup main",
			"rule add pref 10100 to 169.254.0.0/16 lookup main",
			"rule add pref 10100 to 100.64.0.0/10 lookup main",
			"rule add pref 10200 ipproto tcp lookup 198",
			"rule add pref 10200 ipproto udp lookup 198",
		} {
			if !slices.Contains(s4, want) {
				t.Errorf("IPv4 rules missing %q\ngot: %v", want, s4)
			}
		}
		// Clash/Mihomo Fake-IP range must NOT be bypassed in bypass_lan mode.
		for _, r := range s4 {
			if strings.Contains(r, "198.18.") {
				t.Errorf("Fake-IP range should not be bypassed: %q", r)
			}
		}
		for _, want := range []string{
			"rule add pref 10000 uidrange 20421-20421 lookup main",
			"rule add pref 10001 uidrange 20421-20421 unreachable",
			"rule add pref 10050 to ff00::/8 lookup main",
			"rule add pref 10100 to fc00::/7 lookup main",
			"rule add pref 10100 to fe80::/10 lookup main",
			"rule add pref 10200 ipproto tcp lookup 198",
			"rule add pref 10200 ipproto udp lookup 198",
		} {
			if !slices.Contains(s6, want) {
				t.Errorf("IPv6 rules missing %q\ngot: %v", want, s6)
			}
		}
	})

	t.Run("http_and_https_skip_udp_completely", func(t *testing.T) {
		for _, scheme := range []string{SchemeHTTP, SchemeHTTPS} {
			for _, mode := range []string{RouteBypassLAN, RouteAll} {
				v4, v6 := planRules(uid, scheme, mode)
				s4, s6 := formatRules(v4), formatRules(v6)
				if !slices.Contains(s4, "rule add pref 10200 ipproto tcp lookup 198") {
					t.Errorf("%s/%s missing IPv4 tcp proxy rule", scheme, mode)
				}
				if !slices.Contains(s6, "rule add pref 10200 ipproto tcp lookup 198") {
					t.Errorf("%s/%s missing IPv6 tcp proxy rule", scheme, mode)
				}
				for _, r := range append(append([]string{}, s4...), s6...) {
					if strings.Contains(r, "ipproto udp") && strings.Contains(r, "lookup 198") {
						t.Errorf("%s/%s must never send UDP to table 198: %q", scheme, mode, r)
					}
					if mode == RouteAll && strings.Contains(r, "pref 10100") {
						t.Errorf("%s/%s should not install LAN bypass rules: %q", scheme, mode, r)
					}
				}
			}
		}
	})

	t.Run("socks5_all_has_no_lan_bypass_but_keeps_uid_and_dhcp", func(t *testing.T) {
		v4, v6 := planRules(uid, SchemeSocks5, RouteAll)
		s4, s6 := formatRules(v4), formatRules(v6)
		for _, r := range append(append([]string{}, s4...), s6...) {
			if strings.Contains(r, "pref 10100") {
				t.Errorf("all mode should not install pref 10100 LAN bypass: %q", r)
			}
		}
		if !slices.Contains(s4, "rule add pref 10000 uidrange 20421-20421 lookup main") ||
			!slices.Contains(s4, "rule add pref 10001 uidrange 20421-20421 unreachable") {
			t.Fatal("missing self UID loop-prevention rules")
		}
		if !slices.Contains(s4, "rule add pref 10050 ipproto udp sport 68 dport 67 lookup main") {
			t.Fatal("missing DHCPv4 renewal safeguard")
		}
		if !slices.Contains(s4, "rule add pref 10200 ipproto tcp lookup 198") || !slices.Contains(s4, "rule add pref 10200 ipproto udp lookup 198") {
			t.Fatal("SOCKS5 all mode must route both TCP and UDP into table 198")
		}
	})
}

func TestParseRulePrefs(t *testing.T) {
	sample := `0:	from all lookup local
5210:	from all fwmark 0x80000/0xff0000 lookup main
10000:	from all uidrange 20005-20005 lookup main
10001:	from all uidrange 20005-20005 unreachable
10050:	from all to 224.0.0.0/4 lookup main
10050:	from all to 255.255.255.255 lookup main
10100:	from all to 10.0.0.0/8 lookup main
10100:	from all to 192.168.0.0/16 lookup main
10200:	from all ipproto tcp lookup 198
10200:	from all ipproto udp lookup 198
32766:	from all lookup main
32767:	from all lookup default
`
	got := parseRulePrefs(sample, rulePrefMin, rulePrefMax)
	want := []int{10000, 10001, 10050, 10050, 10100, 10100, 10200, 10200}
	if !slices.Equal(got, want) {
		t.Fatalf("parseRulePrefs = %v, want %v", got, want)
	}
}
