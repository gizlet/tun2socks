package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/dialer"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/proto"
)

const connectHandshakeFallbackTimeout = 10 * time.Second

// connectProxy implements tun2socks's proxy.Proxy over plain HTTP CONNECT
// (scheme "http") and TLS-wrapped HTTP CONNECT (scheme "https").
type connectProxy struct {
	scheme   string
	host     string
	port     int
	addr     string
	user     string
	pass     string
	useTLS   bool
	tlsCfg   *tls.Config
	resolver *upstreamResolver
	dialFn   func(ctx context.Context, network, address string) (net.Conn, error)
}

var _ proxy.Proxy = (*connectProxy)(nil)

func newConnectProxy(scheme, host string, port int, user, pass string, tlsCfg *tls.Config) (*connectProxy, error) {
	if scheme != SchemeHTTP && scheme != SchemeHTTPS {
		return nil, fmt.Errorf("unsupported connect proxy scheme %q", scheme)
	}
	if host == "" || port < 1 || port > 65535 {
		return nil, errors.New("connect proxy requires valid host and port")
	}
	return &connectProxy{
		scheme:   scheme,
		host:     host,
		port:     port,
		addr:     net.JoinHostPort(host, strconv.Itoa(port)),
		user:     user,
		pass:     pass,
		useTLS:   scheme == SchemeHTTPS,
		tlsCfg:   tlsCfg,
		resolver: defaultUpstreamResolver,
		dialFn:   dialer.DialContext,
	}, nil
}

func (p *connectProxy) Addr() string       { return p.addr }
func (p *connectProxy) Proto() proto.Proto { return proto.HTTP }

func (p *connectProxy) DialUDP(*M.Metadata) (net.PacketConn, error) {
	return nil, fmt.Errorf("UDP is not supported over %s proxy", strings.ToUpper(p.scheme))
}

func (p *connectProxy) DialContext(ctx context.Context, metadata *M.Metadata) (net.Conn, error) {
	return p.dialTarget(ctx, metadata.DestinationAddress())
}

func (p *connectProxy) dialTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	dialFn := p.dialFn
	if dialFn == nil {
		dialFn = dialer.DialContext
	}
	dialAddrs := []string{p.addr}
	if p.resolver != nil {
		ips, err := p.resolver.ResolveHosts(ctx, p.host)
		if err != nil {
			return nil, err
		}
		dialAddrs = make([]string, len(ips))
		for i, ip := range ips {
			dialAddrs[i] = net.JoinHostPort(ip, strconv.Itoa(p.port))
		}
	}
	var rawConn net.Conn
	var err error
	for _, addr := range dialAddrs {
		rawConn, err = dialFn(ctx, "tcp", addr)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("connect to %s proxy %s: %w", strings.ToUpper(p.scheme), p.addr, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	conn := rawConn
	if p.useTLS {
		var cfg *tls.Config
		if p.tlsCfg != nil {
			cfg = p.tlsCfg.Clone()
		} else {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = p.host
		}
		tlsConn := tls.Client(rawConn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("TLS handshake with %s: %w", p.addr, err)
		}
		conn = tlsConn
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(connectHandshakeFallbackTimeout)
	}
	_ = conn.SetDeadline(deadline)

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: http.Header{
			"Proxy-Connection": []string{"Keep-Alive"},
		},
	}
	if p.user != "" || p.pass != "" {
		token := base64.StdEncoding.EncodeToString([]byte(p.user + ":" + p.pass))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}

	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		switch resp.StatusCode {
		case http.StatusProxyAuthRequired:
			return nil, errors.New("proxy authentication required (407)")
		case http.StatusMethodNotAllowed:
			return nil, errors.New("CONNECT method not allowed by proxy (405)")
		default:
			return nil, fmt.Errorf("proxy CONNECT failed: %s", resp.Status)
		}
	}

	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

// bufferedConn drains any bytes that bufio.Reader prefetched beyond the
// CONNECT response header (for example an immediate SSH server banner)
// before reading directly from the underlying net.Conn.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	if c.br != nil {
		if c.br.Buffered() > 0 {
			return c.br.Read(b)
		}
		c.br = nil
	}
	return c.Conn.Read(b)
}
