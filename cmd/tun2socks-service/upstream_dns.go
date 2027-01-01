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
// `pref 10000 uidrange U-U lookup main` and bypasses both systemd-resolved and
// tun-proxy0. This completely eliminates circular DNS dependencies when the
// upstream SOCKS5/HTTP/HTTPS proxy is configured by hostname.
type upstreamResolver struct {
	resolvPaths []string
	hostsPath   string
	fallbackDNS []string
	dialServer  func(ctx context.Context, network, serverAddr string) (net.Conn, error)

	mu    sync.Mutex
	cache map[string]cachedHostIP
}

type cachedHostIP struct {
	ip      string
	expires time.Time
}

func newUpstreamResolver() *upstreamResolver {
	return &upstreamResolver{
		resolvPaths: defaultResolvConfPaths,
		hostsPath:   defaultHostsPath,
		fallbackDNS: fallbackBootstrapDNS,
		cache:       map[string]cachedHostIP{},
	}
}

var defaultUpstreamResolver = newUpstreamResolver()

// ResolveHost returns an IP literal for host without routing through
// systemd-resolved's loopback stub. If host is already an IP literal, it is
// returned immediately with zero I/O.
func (r *upstreamResolver) ResolveHost(ctx context.Context, host string) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), nil
	}
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1", nil
	}
	if ip := lookupHostsFile(r.hostsPath, host); ip != "" {
		return ip, nil
	}

	now := time.Now()
	r.mu.Lock()
	entry, hasCached := r.cache[host]
	r.mu.Unlock()
	if hasCached && now.Before(entry.expires) {
		return entry.ip, nil
	}

	servers := r.directNameservers()
	var lastErr error
	for _, ns := range servers {
		ip, err := r.lookupViaServer(ctx, host, ns)
		if err == nil {
			r.mu.Lock()
			r.cache[host] = cachedHostIP{ip: ip, expires: time.Now().Add(upstreamDNSTTL)}
			r.mu.Unlock()
			return ip, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}

	// If a transient DNS failure occurs while a previously resolved IP exists,
	// keep using it rather than breaking active connections.
	if hasCached {
		return entry.ip, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream DNS servers available")
	}
	return "", fmt.Errorf("resolve proxy host %q directly: %w", host, lastErr)
}

func (r *upstreamResolver) lookupViaServer(ctx context.Context, host, ns string) (string, error) {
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
		return "", err
	}
	// Prefer IPv4 when both A and AAAA exist for broadest LAN/router compatibility.
	for _, a := range addrs {
		if a.Is4() {
			return a.String(), nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0].String(), nil
	}
	return "", fmt.Errorf("no IP records for %q", host)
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
		// Prefer the first resolv.conf file that yields physical nameservers
		// (e.g. /run/systemd/resolve/resolv.conf) before falling back.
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

func lookupHostsFile(path, host string) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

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
				return addr.String()
			}
		}
	}
	return ""
}

// resolvingSocks5Proxy wraps tun2socks's Socks5 proxy so that hostname-based
// SOCKS5 servers are resolved through upstreamResolver (running directly under
// the service's exempted UID) before delegating to proxy.NewSocks5 with an IP
// literal address.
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

func (p *resolvingSocks5Proxy) resolvedDelegate(ctx context.Context) (*proxy.Socks5, error) {
	ip, err := p.resolver.ResolveHost(ctx, p.host)
	if err != nil {
		return nil, err
	}
	return proxy.NewSocks5(net.JoinHostPort(ip, strconv.Itoa(p.port)), p.user, p.pass)
}

func (p *resolvingSocks5Proxy) DialContext(ctx context.Context, metadata *M.Metadata) (net.Conn, error) {
	delegate, err := p.resolvedDelegate(ctx)
	if err != nil {
		return nil, err
	}
	return delegate.DialContext(ctx, metadata)
}

func (p *resolvingSocks5Proxy) DialUDP(metadata *M.Metadata) (net.PacketConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDNSDialTimeout)
	defer cancel()
	delegate, err := p.resolvedDelegate(ctx)
	if err != nil {
		return nil, err
	}
	return delegate.DialUDP(metadata)
}
