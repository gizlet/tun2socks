package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigNormalizeAndValidate(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if cfg.Configured() {
		t.Fatal("default config should not be configured")
	}

	// Valid configurations across schemes, IPv4, bracketed IPv6, and domains.
	valid := []Config{
		{Enabled: true, Scheme: "SOCKS5", Host: " 192.168.1.100 ", Port: 7891, RouteMode: "BYPASS_LAN"},
		{Enabled: true, Scheme: "http", Host: "[fd00::1]", Port: 7890, RouteMode: "all"},
		{Enabled: true, Scheme: "https", Host: "proxy.example.com", Port: 8443, Username: "alice", Password: "secret", RouteMode: "bypass_lan"},
		{Enabled: false, Scheme: "socks5", Host: "", Port: 0, RouteMode: "bypass_lan"},
	}
	for i, c := range valid {
		c.Normalize()
		if err := c.Validate(); err != nil {
			t.Errorf("valid[%d] rejected: %v", i, err)
		}
	}

	c6 := Config{Enabled: true, Scheme: "https", Host: "[2001:db8::1]", Port: 443, RouteMode: "all"}
	c6.Normalize()
	if c6.Host != "2001:db8::1" || c6.Address() != "[2001:db8::1]:443" {
		t.Fatalf("IPv6 normalize got host=%q addr=%q", c6.Host, c6.Address())
	}

	// Invalid configurations must be rejected cleanly.
	invalid := map[string]Config{
		"enabled without server": {Enabled: true, Scheme: "socks5", RouteMode: "bypass_lan"},
		"enabled without port":   {Enabled: true, Scheme: "socks5", Host: "192.168.1.1", RouteMode: "bypass_lan"},
		"bad scheme":             {Scheme: "ftp", RouteMode: "bypass_lan"},
		"bad route_mode":         {Scheme: "socks5", RouteMode: "china_only"},
		"host with scheme":       {Scheme: "http", Host: "http://1.2.3.4", Port: 8080, RouteMode: "bypass_lan"},
		"host with port":         {Scheme: "http", Host: "1.2.3.4:8080", Port: 8080, RouteMode: "bypass_lan"},
		"host with space":        {Scheme: "http", Host: "my proxy", Port: 8080, RouteMode: "bypass_lan"},
		"ipv6 with zone":         {Scheme: "http", Host: "fe80::1%wlan0", Port: 8080, RouteMode: "bypass_lan"},
		"port too large":         {Scheme: "socks5", Host: "1.2.3.4", Port: 70000, RouteMode: "bypass_lan"},
		"port negative":          {Scheme: "socks5", Host: "1.2.3.4", Port: -1, RouteMode: "bypass_lan"},
		"password newline":       {Scheme: "http", Host: "1.2.3.4", Port: 8080, Password: "a\nb", RouteMode: "bypass_lan"},
	}
	for name, c := range invalid {
		c.Normalize()
		if err := c.Validate(); err == nil {
			t.Errorf("%s unexpectedly accepted: %+v", name, c)
		}
	}
}

func TestConfigSaveLoadPermissionsAndRedaction(t *testing.T) {
	dir := t.TempDir()

	// Missing file returns default without error.
	got, err := loadConfig(dir)
	if err != nil {
		t.Fatalf("loadConfig missing: %v", err)
	}
	if got != DefaultConfig() {
		t.Fatalf("missing config = %+v, want default", got)
	}

	want := Config{
		Enabled:   true,
		Scheme:    SchemeHTTPS,
		Host:      "proxy.example.com",
		Port:      8443,
		Username:  "alice",
		Password:  "s3cr3t-password",
		RouteMode: RouteAll,
	}
	if err := saveConfig(dir, want); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}

	info, err := os.Stat(configPath(dir))
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config permissions = %04o, want 0600", perm)
	}

	loaded, err := loadConfig(dir)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if loaded != want {
		t.Fatalf("loaded = %+v, want %+v", loaded, want)
	}

	// Redacted JSON must never contain the plaintext password.
	pub := loaded.Redacted()
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "s3cr3t-password") {
		t.Fatalf("redacted config leaked password: %s", raw)
	}
	if !pub.HasPassword {
		t.Fatal("HasPassword should be true")
	}

	// Corrupt JSON falls back cleanly with an error instead of panicking.
	if err := os.WriteFile(filepath.Join(dir, configFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(dir); err == nil {
		t.Fatal("corrupt config should return an error")
	}
}
