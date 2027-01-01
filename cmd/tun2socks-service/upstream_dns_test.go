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
		cache:       map[string]cachedHostIP{},
	}
	if got := r.directNameservers(); !slices.Equal(got, []string{"192.168.1.1", "223.5.5.5"}) {
		t.Fatalf("directNameservers = %v", got)
	}

	rFallback := &upstreamResolver{
		resolvPaths: []string{stub},
		fallbackDNS: []string{"223.5.5.5", "1.1.1.1"},
		cache:       map[string]cachedHostIP{},
	}
	if got := rFallback.directNameservers(); !slices.Equal(got, []string{"223.5.5.5", "1.1.1.1"}) {
		t.Fatalf("fallback directNameservers = %v", got)
	}
}

func TestUpstreamResolverIPLiteralAndHostsFile(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("192.168.1.99 proxy.lan # comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &upstreamResolver{
		hostsPath: hosts,
		dialServer: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("should not dial DNS for IP literals or /etc/hosts entries")
			return nil, nil
		},
		cache: map[string]cachedHostIP{},
	}
	if ip, err := r.ResolveHost(context.Background(), "192.168.1.100"); err != nil || ip != "192.168.1.100" {
		t.Fatalf("IP literal got (%q, %v)", ip, err)
	}
	if ip, err := r.ResolveHost(context.Background(), "localhost"); err != nil || ip != "127.0.0.1" {
		t.Fatalf("localhost got (%q, %v)", ip, err)
	}
	if ip, err := r.ResolveHost(context.Background(), "PROXY.LAN"); err != nil || ip != "192.168.1.99" {
		t.Fatalf("/etc/hosts got (%q, %v)", ip, err)
	}
}

func TestUpstreamResolverQueriesDirectDNSServer(t *testing.T) {
	// Minimal local UDP DNS responder answering A=198.51.100.42 for any query.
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
			// Walk past QNAME labels to find the exact end of the question section,
			// stripping any trailing EDNS0 OPT additional record.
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

			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[:qEnd]...)
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x80 // RA=1, NOERROR
			resp[6], resp[7] = 0, 0
			resp[8], resp[9] = 0, 0
			resp[10], resp[11] = 0, 0
			if qtype == 1 { // TYPE A
				resp[7] = 1 // ANCOUNT=1
				resp = append(resp,
					0xc0, 0x0c, // name pointer to question
					0x00, 0x01, // TYPE A
					0x00, 0x01, // CLASS IN
					0x00, 0x00, 0x00, 0x3c, // TTL 60
					0x00, 0x04, // RDLENGTH 4
					198, 51, 100, 42,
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
		cache: map[string]cachedHostIP{},
	}
	ip, err := r.ResolveHost(context.Background(), "proxy.example.test")
	if err != nil {
		t.Fatalf("ResolveHost: %v", err)
	}
	if ip != "198.51.100.42" {
		t.Fatalf("ip = %q, want 198.51.100.42", ip)
	}
	mu.Lock()
	gotServer := dialedServer
	mu.Unlock()
	if gotServer != "198.51.100.53:53" {
		t.Fatalf("dialedServer = %q, want 198.51.100.53:53", gotServer)
	}
}
