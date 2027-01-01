package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func TestParseNonLoopbackNameserversSkipsStub(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub.conf")
	upstream := filepath.Join(dir, "upstream.conf")

	if err := os.WriteFile(stub, []byte("# systemd stub\nnameserver 127.0.0.53\nnameserver ::1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("nameserver 192.168.1.1\nnameserver 223.5.5.5\nnameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := parseNonLoopbackNameservers(stub); len(got) != 0 {
		t.Fatalf("stub should yield zero non-loopback servers, got %v", got)
	}
	if got := parseNonLoopbackNameservers(upstream); !slices.Equal(got, []string{"192.168.1.1", "223.5.5.5"}) {
		t.Fatalf("upstream servers = %v", got)
	}

	r := &upstreamResolver{
		resolvPaths: []string{stub, upstream},
		fallbackDNS: []string{"1.1.1.1"},
		cache:       map[string]cachedHostIPs{},
	}
	if got := r.directNameservers(); !slices.Equal(got, []string{"192.168.1.1", "223.5.5.5"}) {
		t.Fatalf("directNameservers = %v", got)
	}

	rFallback := &upstreamResolver{
		resolvPaths: []string{stub},
		fallbackDNS: []string{"223.5.5.5", "1.1.1.1"},
		cache:       map[string]cachedHostIPs{},
	}
	if got := rFallback.directNameservers(); !slices.Equal(got, []string{"223.5.5.5", "1.1.1.1"}) {
		t.Fatalf("fallback directNameservers = %v", got)
	}
}

func TestUpstreamResolverIPLiteralAndDualStackHostsFile(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("2001:db8::99 proxy.lan\n192.168.1.99 proxy.lan # comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &upstreamResolver{
		hostsPath: hosts,
		dialServer: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("should not dial DNS for IP literals or /etc/hosts entries")
			return nil, nil
		},
		cache: map[string]cachedHostIPs{},
	}
	if ips, err := r.ResolveHosts(context.Background(), "192.168.1.100"); err != nil || !slices.Equal(ips, []string{"192.168.1.100"}) {
		t.Fatalf("IP literal got (%v, %v)", ips, err)
	}
	if ips, err := r.ResolveHosts(context.Background(), "localhost"); err != nil || !slices.Equal(ips, []string{"127.0.0.1", "::1"}) {
		t.Fatalf("localhost got (%v, %v)", ips, err)
	}
	if ips, err := r.ResolveHosts(context.Background(), "PROXY.LAN"); err != nil || !slices.Equal(ips, []string{"192.168.1.99", "2001:db8::99"}) {
		t.Fatalf("/etc/hosts dual-stack got (%v, %v)", ips, err)
	}
}

func TestUpstreamResolverPreservesDualStackAAndAAAA(t *testing.T) {
	// Local UDP DNS responder returning BOTH A (198.51.100.42) and AAAA (2001:db8::42).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 12 {
				return
			}
			off := 12
			for off < n {
				l := int(buf[off])
				off++
				if l == 0 {
					break
				}
				off += l
			}
			if off+4 > n {
				continue
			}
			qtype := uint16(buf[off])<<8 | uint16(buf[off+1])
			qEnd := off + 4

			resp := make([]byte, 0, qEnd+32)
			resp = append(resp, buf[:qEnd]...)
			resp[2] = 0x81
			resp[3] = 0x80
			resp[6], resp[7] = 0, 0
			resp[8], resp[9] = 0, 0
			resp[10], resp[11] = 0, 0
			switch qtype {
			case 1: // TYPE A
				resp[7] = 1
				resp = append(resp,
					0xc0, 0x0c,
					0x00, 0x01, 0x00, 0x01,
					0x00, 0x00, 0x00, 0x3c,
					0x00, 0x04,
					198, 51, 100, 42,
				)
			case 28: // TYPE AAAA
				resp[7] = 1
				resp = append(resp,
					0xc0, 0x0c,
					0x00, 0x1c, 0x00, 0x01,
					0x00, 0x00, 0x00, 0x3c,
					0x00, 0x10,
					0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
				)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	var mu sync.Mutex
	var dialedServer string
	r := &upstreamResolver{
		resolvPaths: nil,
		fallbackDNS: []string{"198.51.100.53"},
		dialServer: func(ctx context.Context, network, serverAddr string) (net.Conn, error) {
			mu.Lock()
			dialedServer = serverAddr
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, "udp", pc.LocalAddr().String())
		},
		cache: map[string]cachedHostIPs{},
	}
	ips, err := r.ResolveHosts(context.Background(), "dualstack.example.test")
	if err != nil {
		t.Fatalf("ResolveHosts: %v", err)
	}
	if !slices.Equal(ips, []string{"198.51.100.42", "2001:db8::42"}) {
		t.Fatalf("ips = %v, want [198.51.100.42 2001:db8::42]", ips)
	}
	mu.Lock()
	gotServer := dialedServer
	mu.Unlock()
	if gotServer != "198.51.100.53:53" {
		t.Fatalf("dialedServer = %q, want 198.51.100.53:53", gotServer)
	}
}
