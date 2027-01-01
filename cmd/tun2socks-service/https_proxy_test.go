package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

func generateTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

// startConnectTestServer starts a mock HTTP or HTTPS CONNECT proxy that checks
// optional Basic auth, records the CONNECT target, optionally injects an
// immediate server banner right behind the 200 header, and echoes bytes.
func startConnectTestServer(t *testing.T, useTLS bool, wantUser, wantPass, banner string) (addr string, pool *x509.CertPool, gotTarget chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		cert, p := generateTestCert(t)
		pool = p
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	}
	t.Cleanup(func() { _ = ln.Close() })

	gotTarget = make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				if wantUser != "" || wantPass != "" {
					wantHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
					if req.Header.Get("Proxy-Authorization") != wantHdr {
						_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
						return
					}
				}
				select {
				case gotTarget <- req.Host:
				default:
				}
				// Send 200 response and optional immediate banner in one write so
				// bufio.Reader prefetches the banner bytes into its buffer.
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"+banner)
				_, _ = io.Copy(conn, br)
			}(c)
		}
	}()
	return ln.Addr().String(), pool, gotTarget
}

func TestConnectProxyHTTPSAndHTTP(t *testing.T) {
	for _, tc := range []struct {
		name   string
		scheme string
		user   string
		pass   string
		banner string
	}{
		{name: "https_with_auth_and_banner", scheme: SchemeHTTPS, user: "alice", pass: "pw123", banner: "SSH-2.0-TestBanner\n"},
		{name: "https_user_only_auth", scheme: SchemeHTTPS, user: "token-only", pass: "", banner: ""},
		{name: "http_plain", scheme: SchemeHTTP, user: "", pass: "", banner: "HELLO\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, pool, gotTarget := startConnectTestServer(t, tc.scheme == SchemeHTTPS, tc.user, tc.pass, tc.banner)
			host, portStr, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(portStr)

			var tlsCfg *tls.Config
			if tc.scheme == SchemeHTTPS {
				tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
			p, err := newConnectProxy(tc.scheme, host, port, tc.user, tc.pass, tlsCfg)
			if err != nil {
				t.Fatalf("newConnectProxy: %v", err)
			}

			meta := &M.Metadata{DstIP: netip.MustParseAddr("93.184.216.34"), DstPort: 443}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := p.DialContext(ctx, meta)
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()

			if tgt := <-gotTarget; tgt != "93.184.216.34:443" {
				t.Fatalf("CONNECT target = %q, want 93.184.216.34:443", tgt)
			}

			if tc.banner != "" {
				buf := make([]byte, len(tc.banner))
				if _, err := io.ReadFull(conn, buf); err != nil {
					t.Fatalf("read banner: %v", err)
				}
				if string(buf) != tc.banner {
					t.Fatalf("banner = %q, want %q", buf, tc.banner)
				}
			}

			if _, err := io.WriteString(conn, "ping-payload"); err != nil {
				t.Fatalf("write: %v", err)
			}
			echo := make([]byte, len("ping-payload"))
			if _, err := io.ReadFull(conn, echo); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if string(echo) != "ping-payload" {
				t.Fatalf("echo = %q, want ping-payload", echo)
			}

			// IPv6 destination must be bracketed cleanly.
			meta6 := &M.Metadata{DstIP: netip.MustParseAddr("2606:4700::1"), DstPort: 443}
			c6, err := p.DialContext(ctx, meta6)
			if err != nil {
				t.Fatalf("DialContext IPv6: %v", err)
			}
			_ = c6.Close()
			if tgt := <-gotTarget; tgt != "[2606:4700::1]:443" {
				t.Fatalf("IPv6 CONNECT target = %q", tgt)
			}

			// DialUDP must fail cleanly.
			if _, err := p.DialUDP(meta); err == nil {
				t.Fatal("DialUDP should return unsupported error")
			}
		})
	}
}

func TestConnectProxyRejectsBadAuthAndUntrustedCert(t *testing.T) {
	addr, pool, _ := startConnectTestServer(t, true, "alice", "right", "")
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	meta := &M.Metadata{DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 443}

	// Wrong password -> 407.
	pBadAuth, _ := newConnectProxy(SchemeHTTPS, host, port, "alice", "wrong", &tls.Config{RootCAs: pool})
	_, err := pBadAuth.DialContext(context.Background(), meta)
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("bad auth error = %v, want 407", err)
	}

	// Empty cert pool -> TLS verification failure.
	pBadTLS, _ := newConnectProxy(SchemeHTTPS, host, port, "alice", "right", &tls.Config{RootCAs: x509.NewCertPool()})
	_, err = pBadTLS.DialContext(context.Background(), meta)
	if err == nil || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("untrusted cert error = %v, want TLS handshake error", err)
	}
}
