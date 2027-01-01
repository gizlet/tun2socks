package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/proto"
)

const (
	upstreamDNSTTL         = 30 * time.Second
	upstreamDNSDialTimeout = 3 * time.Second
)

// defaultResolvConfPaths lists resolv.conf files in preference order.
// /run/systemd/resolve/resolv.conf holds the real upstream physical DNS servers
// learned from DHCP/Wi-Fi, bypassing systemd-resolved's 127.0.0.53 stub whose
// own outbound queries run under systemd-resolve's UID (not tun2socks's UID)
// and would otherwise be captured by SOCKS5 policy routing.
var defaultResolvConfPaths = []string{
	"/run/systemd/resolve/resolv.conf",
	"/etc/resolv.conf",
}

var defaultHostsPath = "/etc/hosts"

// fallbackBootstrapDNS is used only if no non-loopback nameserver exists in
// resolv.conf (for example an isolated stub-only configuration).
var fallbackBootstrapDNS = []string{
	"223.5.5.5",
	"119.29.29.29",
	"1.1.1.1",
	"8.8.8.8",
}

// upstreamResolver resolves the upstream proxy's own hostname directly from
// the tun2socks-service process (UID = U_tun2socks), so every DNS packet hits
// `pref 10000 uidrange U-U lookup main` (or terminal `pref 10001 unreachable`)
// and bypasses both systemd-resolved and tun-proxy0.
type upstreamResolver struct {
	resolvPaths []string
	hostsPath   string
	fallbackDNS []string
	dialServer  func(ctx context.Context, network, serverAddr string) (net.Conn, error)

	mu    sync.Mutex
	cache map[string]cachedHostIPs
}

type cachedHostIPs struct {
	ips     []string
	expires time.Time
}

func newUpstreamResolver() *upstreamResolver {
	return &upstreamResolver{
		resolvPaths: defaultResolvConfPaths,
		hostsPath:   defaultHostsPath,
		fallbackDNS: fallbackBootstrapDNS,
		cache:       map[string]cachedHostIPs{},
	}
}

var defaultUpstreamResolver = newUpstreamResolver()

// ResolveHosts returns all IPv4 and IPv6 candidate literals for host (IPv4
// candidates first, then IPv6, preserving dual-stack / IPv6-only fallback)
// without routing through systemd-resolved's loopback stub.
func (r *upstreamResolver) ResolveHosts(ctx context.Context, host string) ([]string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []string{addr.String()}, nil
	}
	if strings.EqualFold(host, "localhost") {
		return []string{"127.0.0.1", "::1"}, nil
	}
	if ips := lookupHostsFile(r.hostsPath, host); len(ips) > 0 {
		return ips, nil
	}

	now := time.Now()
	r.mu.Lock()
	entry, hasCached := r.cache[host]
	r.mu.Unlock()
	if hasCached && now.Before(entry.expires) {
		return append([]string(nil), entry.ips...), nil
	}

	servers := r.directNameservers()
	var lastErr error
	for _, ns := range servers {
		ips, err := r.lookupViaServer(ctx, host, ns)
		if err == nil && len(ips) > 0 {
			r.mu.Lock()
			r.cache[host] = cachedHostIPs{ips: ips, expires: time.Now().Add(upstreamDNSTTL)}
			r.mu.Unlock()
			return append([]string(nil), ips...), nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}

	// If a transient DNS failure occurs while previously resolved IPs exist,
	// keep using them rather than breaking active connections.
	if hasCached && len(entry.ips) > 0 {
		return append([]string(nil), entry.ips...), nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream DNS servers available")
	}
	return nil, fmt.Errorf("resolve proxy host %q directly: %w", host, lastErr)
}

func (r *upstreamResolver) lookupViaServer(ctx context.Context, host, ns string) ([]string, error) {
	nsAddr := net.JoinHostPort(ns, "53")
	qCtx, cancel := context.WithTimeout(ctx, upstreamDNSDialTimeout)
	defer cancel()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if r.dialServer != nil {
				return r.dialServer(ctx, network, nsAddr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, nsAddr)
		},
	}
	addrs, err := resolver.LookupNetIP(qCtx, "ip", host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []string
	seen := map[string]bool{}
	for _, a := range addrs {
		s := a.Unmap().String()
		if seen[s] {
			continue
		}
		seen[s] = true
		if a.Unmap().Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	out := append(v4, v6...)
	if len(out) == 0 {
		return nil, fmt.Errorf("no IP records for %q", host)
	}
	return out, nil
}

func (r *upstreamResolver) directNameservers() []string {
	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	for _, path := range r.resolvPaths {
		for _, ip := range parseNonLoopbackNameservers(path) {
			add(ip)
		}
		if len(out) > 0 {
			return out
		}
	}
	for _, ip := range r.fallbackDNS {
		add(ip)
	}
	return out
}

func parseNonLoopbackNameservers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var servers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || addr.IsLoopback() || addr.IsUnspecified() || addr.Zone() != "" {
			continue
		}
		servers = append(servers, addr.String())
	}
	return servers
}

func lookupHostsFile(path, host string) []string {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var v4, v6 []string
	seen := map[string]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || addr.Zone() != "" {
			continue
		}
		for _, alias := range fields[1:] {
			if strings.EqualFold(alias, host) {
				s := addr.Unmap().String()
				if !seen[s] {
					seen[s] = true
					if addr.Unmap().Is4() {
						v4 = append(v4, s)
					} else {
						v6 = append(v6, s)
					}
				}
				break
			}
		}
	}
	return append(v4, v6...)
}

// resolvingSocks5Proxy wraps tun2socks's Socks5 proxy so that hostname-based
// SOCKS5 servers are resolved through upstreamResolver and dialed across all
// returned IPv4/IPv6 candidates (preserving IPv6-only network fallback).
type resolvingSocks5Proxy struct {
	host     string
	port     int
	user     string
	pass     string
	resolver *upstreamResolver
}

var _ proxy.Proxy = (*resolvingSocks5Proxy)(nil)

func newResolvingSocks5Proxy(host string, port int, user, pass string, resolver *upstreamResolver) *resolvingSocks5Proxy {
	if resolver == nil {
		resolver = defaultUpstreamResolver
	}
	return &resolvingSocks5Proxy{
		host:     host,
		port:     port,
		user:     user,
		pass:     pass,
		resolver: resolver,
	}
}

func (p *resolvingSocks5Proxy) Addr() string {
	return net.JoinHostPort(p.host, strconv.Itoa(p.port))
}

func (p *resolvingSocks5Proxy) Proto() proto.Proto {
	return proto.Socks5
}

func (p *resolvingSocks5Proxy) DialContext(ctx context.Context, metadata *M.Metadata) (net.Conn, error) {
	ips, err := p.resolver.ResolveHosts(ctx, p.host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		delegate, err := proxy.NewSocks5(net.JoinHostPort(ip, strconv.Itoa(p.port)), p.user, p.pass)
		if err != nil {
			lastErr = err
			continue
		}
		conn, err := delegate.DialContext(ctx, metadata)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (p *resolvingSocks5Proxy) DialUDP(metadata *M.Metadata) (net.PacketConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDNSDialTimeout)
	defer cancel()
	ips, err := p.resolver.ResolveHosts(ctx, p.host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		delegate, err := proxy.NewSocks5(net.JoinHostPort(ip, strconv.Itoa(p.port)), p.user, p.pass)
		if err != nil {
			lastErr = err
			continue
		}
		pc, err := delegate.DialUDP(metadata)
		if err == nil {
			return pc, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
