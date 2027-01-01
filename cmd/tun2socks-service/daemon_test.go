package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

type fakeBackend struct {
	mu           sync.Mutex
	startCalls   []Config
	cleanupCalls int
	activeCount  int
	failStart    error
}

func (b *fakeBackend) Cleanup() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cleanupCalls++
	return nil
}

func (b *fakeBackend) Start(cfg Config) (io.Closer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.startCalls = append(b.startCalls, cfg)
	if b.failStart != nil {
		return nil, b.failStart
	}
	b.activeCount++
	return &fakeSession{backend: b}, nil
}

type fakeSession struct {
	backend *fakeBackend
	once    sync.Once
}

func (s *fakeSession) Close() error {
	s.once.Do(func() {
		s.backend.mu.Lock()
		s.backend.activeCount--
		s.backend.mu.Unlock()
	})
	return nil
}

// startMockSocks5 starts a minimal RFC 1928 + RFC 1929 SOCKS5 server that
// accepts CONNECT and responds with REP=0 (succeeded).
func startMockSocks5(t *testing.T, wantUser, wantPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if wantUser != "" || wantPass != "" {
					_, _ = conn.Write([]byte{5, 2})
					auth := make([]byte, 2)
					if _, err := io.ReadFull(conn, auth); err != nil || auth[0] != 1 {
						return
					}
					u := make([]byte, auth[1])
					if _, err := io.ReadFull(conn, u); err != nil {
						return
					}
					plen := make([]byte, 1)
					if _, err := io.ReadFull(conn, plen); err != nil {
						return
					}
					p := make([]byte, plen[0])
					if _, err := io.ReadFull(conn, p); err != nil {
						return
					}
					if string(u) != wantUser || string(p) != wantPass {
						_, _ = conn.Write([]byte{1, 1})
						return
					}
					_, _ = conn.Write([]byte{1, 0})
				} else {
					_, _ = conn.Write([]byte{5, 0})
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 {
					return
				}
				switch req[3] {
				case 1:
					_, _ = io.ReadFull(conn, make([]byte, 4+2))
				case 3:
					l := make([]byte, 1)
					_, _ = io.ReadFull(conn, l)
					_, _ = io.ReadFull(conn, make([]byte, int(l[0])+2))
				case 4:
					_, _ = io.ReadFull(conn, make([]byte, 16+2))
				}
				_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestDaemonLifecycleHotReloadAndProbe(t *testing.T) {
	// macOS sockaddr_un is limited to 104 bytes; use a short temp path.
	base, err := os.MkdirTemp("/tmp", "t2s-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	stateDir := filepath.Join(base, "state")
	runDir := filepath.Join(base, "run")
	sock := filepath.Join(runDir, socketName)

	backend := &fakeBackend{}
	d := newDaemon(stateDir, runDir, sock, backend)
	if err := d.Start(); err != nil {
		t.Fatalf("daemon start: %v", err)
	}
	t.Cleanup(func() { _ = d.Stop() })

	if backend.cleanupCalls < 1 {
		t.Fatal("daemon should clean stale routes on startup")
	}

	api := newLocalAPI(sock)
	st, err := api.status()
	if err != nil {
		t.Fatalf("initial status: %v", err)
	}
	if st.State != stateIdle || st.Config.Enabled || st.Config.Scheme != SchemeSocks5 || st.Config.RouteMode != RouteBypassLAN {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// Enabling before configuring host/port must fail cleanly.
	on := true
	if _, err := api.patchConfig(ConfigPatch{Enabled: &on}); err == nil {
		t.Fatal("enabling without server should fail")
	}

	// Configure a live local SOCKS5 server with auth and enable.
	s5Addr := startMockSocks5(t, "user1", "pass1")
	s5Host, s5PortStr, _ := net.SplitHostPort(s5Addr)
	s5Port, _ := strconv.Atoi(s5PortStr)
	u, pw, scheme := "user1", "pass1", SchemeSocks5

	st, err = api.patchConfig(ConfigPatch{
		Scheme:   &scheme,
		Host:     &s5Host,
		Port:     &s5Port,
		Username: &u,
		Password: &pw,
		Enabled:  &on,
	})
	if err != nil {
		t.Fatalf("enable socks5: %v", err)
	}
	if st.State != stateActive || st.TunDevice != tunDeviceName || !st.Config.HasPassword {
		t.Fatalf("unexpected active status: %+v", st)
	}
	if backend.activeCount != 1 {
		t.Fatalf("activeCount = %d, want 1", backend.activeCount)
	}

	// Probe SOCKS5 via daemon endpoint.
	res, err := api.testProxy()
	if err != nil || !res.OK || !res.TunnelOK {
		t.Fatalf("SOCKS5 probe failed: res=%+v err=%v", res, err)
	}

	// Hot-reload to HTTPS + all networks and verify probe against local TLS proxy.
	httpsAddr, pool, _ := startConnectTestServer(t, true, "u2", "p2", "")
	hHost, hPortStr, _ := net.SplitHostPort(httpsAddr)
	hPort, _ := strconv.Atoi(hPortStr)
	d.probeTLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	httpsScheme, allMode, u2, p2 := SchemeHTTPS, RouteAll, "u2", "p2"
	st, err = api.patchConfig(ConfigPatch{
		Scheme:    &httpsScheme,
		Host:      &hHost,
		Port:      &hPort,
		Username:  &u2,
		Password:  &p2,
		RouteMode: &allMode,
	})
	if err != nil {
		t.Fatalf("hot-reload to https: %v", err)
	}
	if st.State != stateActive || st.Config.Scheme != SchemeHTTPS || st.Config.RouteMode != RouteAll {
		t.Fatalf("unexpected https status: %+v", st)
	}
	if backend.activeCount != 1 {
		t.Fatalf("old session leaked on hot-reload: activeCount=%d", backend.activeCount)
	}
	res, err = api.testProxy()
	if err != nil || !res.OK || !res.TunnelOK {
		t.Fatalf("HTTPS probe failed: res=%+v err=%v", res, err)
	}

	// Backend activation failure puts daemon in stateError without crashing.
	backend.mu.Lock()
	backend.failStart = errors.New("simulated CAP_NET_ADMIN error")
	backend.mu.Unlock()
	bypassMode := RouteBypassLAN
	if _, err := api.patchConfig(ConfigPatch{RouteMode: &bypassMode}); err == nil {
		t.Fatal("expected error when backend fails to start")
	}
	st, err = api.status()
	if err != nil || st.State != stateError || st.LastError == "" {
		t.Fatalf("expected error state after backend failure: st=%+v err=%v", st, err)
	}

	// Disabling clears active session & error while keeping saved server settings.
	backend.mu.Lock()
	backend.failStart = nil
	backend.mu.Unlock()
	off := false
	st, err = api.patchConfig(ConfigPatch{Enabled: &off})
	if err != nil || st.State != stateIdle || st.Config.Host != hHost || st.Config.Port != hPort {
		t.Fatalf("disable failed: st=%+v err=%v", st, err)
	}

	// Stop cleans up cleanly.
	if err := d.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if backend.activeCount != 0 {
		t.Fatalf("session not closed on stop: activeCount=%d", backend.activeCount)
	}
}

func TestDaemonDiscardsStaleProbeWhenCredentialsChange(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "t2s-race-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	stateDir := filepath.Join(base, "state")
	runDir := filepath.Join(base, "run")
	sock := filepath.Join(runDir, socketName)

	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})

	d := newDaemon(stateDir, runDir, sock, &fakeBackend{})
	d.probeFn = func(ctx context.Context, cfg Config, _ string, _ *tls.Config) ProbeResult {
		close(probeStarted)
		<-releaseProbe
		return ProbeResult{OK: true, Scheme: cfg.Scheme, Address: cfg.Address(), HandshakeMS: 5, TunnelOK: true, TunnelMS: 10}
	}
	if err := d.Start(); err != nil {
		t.Fatalf("daemon start: %v", err)
	}
	t.Cleanup(func() { _ = d.Stop() })

	api := newLocalAPI(sock)
	host, port, u1, p1 := "127.0.0.1", 7891, "alice", "old-pass"
	if _, err := api.patchConfig(ConfigPatch{Host: &host, Port: &port, Username: &u1, Password: &p1}); err != nil {
		t.Fatal(err)
	}

	probeDone := make(chan error, 1)
	go func() {
		_, err := api.testProxy()
		probeDone <- err
	}()
	<-probeStarted

	// Change password while the probe is still in flight.
	p2 := "new-untested-pass"
	if _, err := api.patchConfig(ConfigPatch{Password: &p2}); err != nil {
		t.Fatal(err)
	}
	close(releaseProbe)
	if err := <-probeDone; err != nil {
		t.Fatalf("probe request failed: %v", err)
	}

	st, err := api.status()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastProbe != nil {
		t.Fatalf("stale probe result survived credential change: %+v", st.LastProbe)
	}
}
