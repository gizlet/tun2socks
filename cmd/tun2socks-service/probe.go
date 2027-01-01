package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
)

const (
	defaultProbeTarget = "1.1.1.1:443"
	probeTimeout       = 8 * time.Second
)

// ProbeResult records the outcome of a live upstream proxy check.
type ProbeResult struct {
	OK          bool   `json:"ok"`
	Scheme      string `json:"scheme"`
	Address     string `json:"address"`
	HandshakeMS int64  `json:"handshake_ms"`
	TunnelOK    bool   `json:"tunnel_ok"`
	TunnelMS    int64  `json:"tunnel_ms,omitempty"`
	Error       string `json:"error,omitempty"`
	TestedAt    string `json:"tested_at"`
}

func probeTarget() string {
	if v := strings.TrimSpace(os.Getenv("TUN2SOCKS_PROBE_TARGET")); v != "" {
		return v
	}
	return defaultProbeTarget
}

// probeProxy verifies that the configured proxy is reachable, passes TLS and
// authentication checks, and can open a tunnel to target. Because this runs in
// the daemon process under the service's own UID (pref 10000 lookup main), it
// never deadlocks even while tun-proxy0 is active.
func probeProxy(ctx context.Context, cfg Config, target string, tlsCfg *tls.Config) ProbeResult {
	res := ProbeResult{
		Scheme:   cfg.Scheme,
		Address:  cfg.Address(),
		TestedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if !cfg.Configured() {
		res.Error = "server address and port are not configured"
		return res
	}
	if target == "" {
		target = probeTarget()
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	switch cfg.Scheme {
	case SchemeSocks5:
		probeSocks5(probeCtx, cfg, target, &res)
	case SchemeHTTP, SchemeHTTPS:
		probeHTTPConnect(probeCtx, cfg, target, tlsCfg, &res)
	default:
		res.Error = fmt.Sprintf("unsupported scheme %q", cfg.Scheme)
	}
	return res
}

func probeSocks5(ctx context.Context, cfg Config, target string, res *ProbeResult) {
	start := time.Now()
	ips, err := defaultUpstreamResolver.ResolveHosts(ctx, cfg.Host)
	if err != nil {
		res.Error = err.Error()
		return
	}
	var d net.Dialer
	var conn net.Conn
	for _, ip := range ips {
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(cfg.Port)))
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		res.Error = fmt.Sprintf("cannot reach %s: %v", cfg.Address(), err)
		return
	}
	defer conn.Close()
	res.HandshakeMS = max(time.Since(start).Milliseconds(), 1)

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var user *socks5.User
	if cfg.Username != "" || cfg.Password != "" {
		user = &socks5.User{Username: cfg.Username, Password: cfg.Password}
	}
	dst, err := encodeSocks5Target(target)
	if err != nil {
		res.Error = err.Error()
		return
	}
	tunStart := time.Now()
	if _, err := socks5.ClientHandshake(conn, dst, socks5.CmdConnect, user); err != nil {
		res.Error = fmt.Sprintf("SOCKS5 handshake failed: %v", err)
		return
	}
	res.TunnelOK = true
	res.TunnelMS = max(time.Since(tunStart).Milliseconds(), 1)
	res.OK = true
}

func probeHTTPConnect(ctx context.Context, cfg Config, target string, tlsCfg *tls.Config, res *ProbeResult) {
	start := time.Now()
	p, err := newConnectProxy(cfg.Scheme, cfg.Host, cfg.Port, cfg.Username, cfg.Password, tlsCfg)
	if err != nil {
		res.Error = err.Error()
		return
	}
	var d net.Dialer
	p.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err == nil {
			res.HandshakeMS = max(time.Since(start).Milliseconds(), 1)
		}
		return c, err
	}
	conn, err := p.dialTarget(ctx, target)
	if err != nil {
		res.Error = err.Error()
		return
	}
	_ = conn.Close()
	res.TunnelOK = true
	res.TunnelMS = max(time.Since(start).Milliseconds(), 1)
	res.OK = true
}

func encodeSocks5Target(target string) (socks5.Addr, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid probe target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid probe target port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf := make([]byte, 0, 1+4+2)
			buf = append(buf, socks5.AtypIPv4)
			buf = append(buf, ip4...)
			buf = append(buf, byte(port>>8), byte(port))
			return buf, nil
		}
		buf := make([]byte, 0, 1+16+2)
		buf = append(buf, socks5.AtypIPv6)
		buf = append(buf, ip.To16()...)
		buf = append(buf, byte(port>>8), byte(port))
		return buf, nil
	}
	if len(host) > 255 {
		return nil, errors.New("probe target host too long")
	}
	buf := make([]byte, 0, 1+1+len(host)+2)
	buf = append(buf, socks5.AtypDomainName, byte(len(host)))
	buf = append(buf, host...)
	buf = append(buf, byte(port>>8), byte(port))
	return buf, nil
}
