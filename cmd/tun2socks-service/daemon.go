package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	stateIdle   = "idle"
	stateActive = "active"
	stateError  = "error"
)

// Backend manages the live TUN device, gVisor netstack, and Linux policy rules.
// Abstracted behind an interface so daemon tests run cleanly on any host OS.
type Backend interface {
	Start(cfg Config) (io.Closer, error)
	Cleanup() error
}

// StatusResponse is returned by GET /api/v1/status over the local Unix socket.
type StatusResponse struct {
	State            string       `json:"state"`
	TunDevice        string       `json:"tun_device,omitempty"`
	Config           PublicConfig `json:"config"`
	LastError        string       `json:"last_error,omitempty"`
	LastProbe        *ProbeResult `json:"last_probe,omitempty"`
	PackageVersion   string       `json:"package_version"`
	Tun2SocksVersion string       `json:"tun2socks_version"`
	UID              int          `json:"uid"`
}

type Daemon struct {
	stateDir    string
	runtimeDir  string
	socketPath  string
	backend     Backend
	probeTLS    *tls.Config
	probeTarget string

	mu        sync.Mutex
	cfg       Config
	configGen uint64
	session   io.Closer
	lastError string
	lastProbe *ProbeResult
	probeFn   func(ctx context.Context, cfg Config, target string, tlsCfg *tls.Config) ProbeResult

	srv      *http.Server
	listener net.Listener
}

func newDaemon(stateDir, runtimeDir, socketPath string, backend Backend) *Daemon {
	return &Daemon{
		stateDir:   stateDir,
		runtimeDir: runtimeDir,
		socketPath: socketPath,
		backend:    backend,
		cfg:        DefaultConfig(),
	}
}

func (d *Daemon) Start() error {
	if err := os.MkdirAll(d.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := os.MkdirAll(d.runtimeDir, 0o700); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}

	// Sweep any stale policy rules left behind by a prior SIGKILL or crash.
	if err := d.backend.Cleanup(); err != nil {
		log.Printf("tun2socks: startup route cleanup warning: %v", err)
	}

	cfg, err := loadConfig(d.stateDir)
	d.mu.Lock()
	d.cfg = cfg
	if err != nil {
		log.Printf("tun2socks: config load warning: %v", err)
		d.lastError = err.Error()
	}
	d.mu.Unlock()

	// Remove any stale socket left from an unclean exit before binding.
	_ = os.Remove(d.socketPath)
	rawLn, err := net.Listen("unix", d.socketPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", d.socketPath, err)
	}
	if err := os.Chmod(d.socketPath, 0o600); err != nil {
		_ = rawLn.Close()
		_ = os.Remove(d.socketPath)
		return fmt.Errorf("chmod %s: %w", d.socketPath, err)
	}
	d.listener = wrapUnixListener(rawLn, os.Getuid())

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", d.handleStatus)
	mux.HandleFunc("PATCH /api/v1/config", d.handlePatchConfig)
	mux.HandleFunc("POST /api/v1/test", d.handleTest)

	d.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Bring up the tunnel if already configured and enabled; keep the daemon
	// alive in error/idle state if activation fails so the user can fix it
	// from Settings instead of entering a systemd restart loop.
	d.mu.Lock()
	d.reconcileLocked()
	d.mu.Unlock()

	go func() {
		if err := d.srv.Serve(d.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("tun2socks: socket server stopped: %v", err)
		}
	}()
	return nil
}

func (d *Daemon) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errs []error
	if d.srv != nil {
		if err := d.srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}
	d.mu.Lock()
	if d.session != nil {
		if err := d.session.Close(); err != nil {
			errs = append(errs, err)
		}
		d.session = nil
	}
	d.mu.Unlock()

	if err := d.backend.Cleanup(); err != nil {
		errs = append(errs, err)
	}
	if d.socketPath != "" {
		_ = os.Remove(d.socketPath)
	}
	return errors.Join(errs...)
}

func (d *Daemon) reconcileLocked() {
	if d.session != nil {
		if err := d.session.Close(); err != nil {
			log.Printf("tun2socks: stop session warning: %v", err)
		}
		d.session = nil
	}
	if !d.cfg.Enabled || !d.cfg.Configured() {
		d.lastError = ""
		return
	}
	sess, err := d.backend.Start(d.cfg)
	if err != nil {
		log.Printf("tun2socks: start proxy session (%s %s, mode=%s) failed: %v", d.cfg.Scheme, d.cfg.Address(), d.cfg.RouteMode, err)
		d.lastError = err.Error()
		return
	}
	d.session = sess
	d.lastError = ""
	log.Printf("tun2socks: active on %s -> %s://%s (route_mode=%s)", tunDeviceName, d.cfg.Scheme, d.cfg.Address(), d.cfg.RouteMode)
}

func (d *Daemon) statusLocked() StatusResponse {
	state := stateIdle
	tunDev := ""
	if d.session != nil {
		state = stateActive
		tunDev = tunDeviceName
	} else if d.lastError != "" {
		state = stateError
	}
	var probeCopy *ProbeResult
	if d.lastProbe != nil {
		cp := *d.lastProbe
		probeCopy = &cp
	}
	return StatusResponse{
		State:            state,
		TunDevice:        tunDev,
		Config:           d.cfg.Redacted(),
		LastError:        d.lastError,
		LastProbe:        probeCopy,
		PackageVersion:   packageVersion,
		Tun2SocksVersion: tun2socksVersion,
		UID:              os.Getuid(),
	}
}

func (d *Daemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	d.mu.Lock()
	st := d.statusLocked()
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}

func (d *Daemon) handlePatchConfig(w http.ResponseWriter, r *http.Request) {
	var patch ConfigPatch
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid request: %v", err))
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	next, err := d.cfg.ApplyPatch(patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := saveConfig(d.stateDir, next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if next.Scheme != d.cfg.Scheme || next.Host != d.cfg.Host || next.Port != d.cfg.Port || next.Username != d.cfg.Username || next.Password != d.cfg.Password {
		d.lastProbe = nil
	}
	d.configGen++
	d.cfg = next
	d.reconcileLocked()

	st := d.statusLocked()
	if next.Enabled && st.State == stateError {
		writeJSON(w, http.StatusServiceUnavailable, st)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (d *Daemon) handleTest(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	cfg := d.cfg
	gen := d.configGen
	tlsCfg := d.probeTLS
	target := d.probeTarget
	probeFn := d.probeFn
	d.mu.Unlock()

	if !cfg.Configured() {
		writeError(w, http.StatusBadRequest, "server address and port are not configured")
		return
	}
	if probeFn == nil {
		probeFn = probeProxy
	}
	res := probeFn(r.Context(), cfg, target, tlsCfg)

	d.mu.Lock()
	// Discard stale probe results if any configuration field (including
	// username or password) changed while the probe was in flight.
	if d.configGen == gen {
		cp := res
		d.lastProbe = &cp
	}
	d.mu.Unlock()

	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(data, '\n'))
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func runDaemon(getenv lookupFunc) error {
	stateDir, err := serviceDir(getenv, "GIZLET_STATE_DIR", "STATE_DIRECTORY")
	if err != nil {
		return err
	}
	runtimeDir, err := serviceDir(getenv, "GIZLET_RUNTIME_DIR", "RUNTIME_DIRECTORY")
	if err != nil {
		return err
	}
	sock, err := socketPath(runtimeDir)
	if err != nil {
		return err
	}

	d := newDaemon(stateDir, runtimeDir, sock, newBackend())
	if err := d.Start(); err != nil {
		return err
	}
	log.Printf("tun2socks: service ready (version=%s, tun2socks=%s, uid=%d, socket=%s)", packageVersion, tun2socksVersion, os.Getuid(), sock)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	sig := <-sigCh
	signal.Stop(sigCh)
	log.Printf("tun2socks: received %s; shutting down", sig)
	if err := d.Stop(); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Printf("tun2socks: shutdown complete")
	return nil
}

// clientStateDir resolves the state directory for offline settings/CLI edits
// when the daemon is not running.
func clientStateDir(getenv lookupFunc) string {
	for _, name := range []string{"GIZLET_STATE_DIR", "STATE_DIRECTORY"} {
		v := getenv(name)
		if v == "" {
			continue
		}
		if name != "GIZLET_STATE_DIR" {
			v, _, _ = strings.Cut(v, ":")
		}
		if filepath.IsAbs(v) {
			return filepath.Clean(v)
		}
	}
	return ""
}
