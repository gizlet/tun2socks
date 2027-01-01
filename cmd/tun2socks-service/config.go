package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	SchemeSocks5 = "socks5"
	SchemeHTTP   = "http"
	SchemeHTTPS  = "https"

	RouteBypassLAN = "bypass_lan"
	RouteAll       = "all"

	configFileName = "config.json"
)

// Config is persisted in $GIZLET_STATE_DIR/config.json with mode 0600.
type Config struct {
	Enabled   bool   `json:"enabled"`
	Scheme    string `json:"scheme"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	RouteMode string `json:"route_mode"`
}

// PublicConfig is the redacted view of Config exposed over the local socket
// and CLI status output. It never includes the plaintext password.
type PublicConfig struct {
	Enabled     bool   `json:"enabled"`
	Scheme      string `json:"scheme"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"`
	RouteMode   string `json:"route_mode"`
}

// ConfigPatch applies a partial update to Config.
type ConfigPatch struct {
	Enabled   *bool   `json:"enabled,omitempty"`
	Scheme    *string `json:"scheme,omitempty"`
	Host      *string `json:"host,omitempty"`
	Port      *int    `json:"port,omitempty"`
	Username  *string `json:"username,omitempty"`
	Password  *string `json:"password,omitempty"`
	ClearAuth bool    `json:"clear_auth,omitempty"`
	RouteMode *string `json:"route_mode,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		Enabled:   false,
		Scheme:    SchemeSocks5,
		RouteMode: RouteBypassLAN,
	}
}

func (c Config) Redacted() PublicConfig {
	return PublicConfig{
		Enabled:     c.Enabled,
		Scheme:      c.Scheme,
		Host:        c.Host,
		Port:        c.Port,
		Username:    c.Username,
		HasPassword: c.Password != "",
		RouteMode:   c.RouteMode,
	}
}

func (c Config) Configured() bool {
	return c.Host != "" && c.Port >= 1 && c.Port <= 65535
}

func (c Config) Address() string {
	if !c.Configured() {
		return ""
	}
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func (c *Config) Normalize() {
	c.Scheme = strings.ToLower(strings.TrimSpace(c.Scheme))
	if c.Scheme == "" {
		c.Scheme = SchemeSocks5
	}
	c.RouteMode = strings.ToLower(strings.TrimSpace(c.RouteMode))
	if c.RouteMode == "" {
		c.RouteMode = RouteBypassLAN
	}
	c.Host = normalizeHost(c.Host)
	c.Username = strings.TrimSpace(c.Username)
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		inner := h[1 : len(h)-1]
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			return addr.String()
		}
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.String()
	}
	return h
}

func (c Config) Validate() error {
	switch c.Scheme {
	case SchemeSocks5, SchemeHTTP, SchemeHTTPS:
	default:
		return fmt.Errorf("invalid proxy scheme %q: want socks5, http or https", c.Scheme)
	}
	switch c.RouteMode {
	case RouteBypassLAN, RouteAll:
	default:
		return fmt.Errorf("invalid route_mode %q: want bypass_lan or all", c.RouteMode)
	}
	if c.Host != "" {
		if err := validateHost(c.Host); err != nil {
			return err
		}
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("invalid port %d: must be between 1 and 65535", c.Port)
	}
	if len(c.Username) > 255 || len(c.Password) > 255 {
		return errors.New("username and password must be at most 255 bytes")
	}
	if strings.ContainsAny(c.Username, "\r\n\x00") || strings.ContainsAny(c.Password, "\r\n\x00") {
		return errors.New("username and password cannot contain control characters")
	}
	if c.Enabled && !c.Configured() {
		return errors.New("server address and port are required before enabling proxy")
	}
	return nil
}

func validateHost(host string) error {
	if len(host) > 253 {
		return errors.New("server address is too long")
	}
	if strings.ContainsAny(host, " \t\r\n/?#@:\\") {
		// IPv6 addresses contain ':' and are validated via netip.ParseAddr below.
		if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
			return nil
		}
		return fmt.Errorf("invalid server address %q", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("invalid server address %q: zone identifiers are not supported", host)
		}
		return nil
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.HasPrefix(trimmed, ".") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("invalid server address %q", host)
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid server address %q", host)
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				return fmt.Errorf("invalid server address %q", host)
			}
		}
	}
	return nil
}

func (c Config) ApplyPatch(p ConfigPatch) (Config, error) {
	next := c
	if p.Scheme != nil {
		next.Scheme = *p.Scheme
	}
	if p.Host != nil {
		next.Host = *p.Host
	}
	if p.Port != nil {
		next.Port = *p.Port
	}
	if p.ClearAuth {
		next.Username = ""
		next.Password = ""
	}
	if p.Username != nil {
		next.Username = *p.Username
	}
	if p.Password != nil {
		next.Password = *p.Password
	}
	if p.RouteMode != nil {
		next.RouteMode = *p.RouteMode
	}
	if p.Enabled != nil {
		next.Enabled = *p.Enabled
	}
	next.Normalize()
	if err := next.Validate(); err != nil {
		return c, err
	}
	return next, nil
}

func configPath(stateDir string) string {
	return filepath.Join(stateDir, configFileName)
}

// loadConfig loads config.json from stateDir. A missing file returns DefaultConfig and nil error.
func loadConfig(stateDir string) (Config, error) {
	path := configPath(stateDir)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return DefaultConfig(), fmt.Errorf("read config: %w", err)
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DefaultConfig(), fmt.Errorf("parse config: %w", err)
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		// If a saved file had enabled=true with incomplete host/port, keep values
		// but refuse to auto-enable rather than losing user input.
		if cfg.Enabled && !cfg.Configured() {
			cfg.Enabled = false
			if cfg.Validate() == nil {
				return cfg, err
			}
		}
		return DefaultConfig(), err
	}
	return cfg, nil
}

// saveConfig atomically persists cfg to $stateDir/config.json with mode 0600.
func saveConfig(stateDir string, cfg Config) error {
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(stateDir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	// If invoked as root (e.g. CLI over SSH while the service is stopped),
	// preserve the state directory's service UID/GID ownership.
	if os.Geteuid() == 0 {
		if info, statErr := os.Stat(stateDir); statErr == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				_ = tmp.Chown(int(st.Uid), int(st.Gid))
			}
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, configPath(stateDir)); err != nil {
		return fmt.Errorf("commit config: %w", err)
	}
	cleanup = false
	return nil
}
