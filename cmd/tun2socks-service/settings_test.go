package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSettingsShowSetPressAndOfflineEdit(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "t2s-s-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	stateDir := filepath.Join(base, "state")
	runDir := filepath.Join(base, "run")
	sock := filepath.Join(runDir, socketName)
	api := newLocalAPI(sock)

	// 1. Daemon stopped: settings show returns Start button + offline editable rows.
	out, err := runSettings(api, stateDir, "zh-CN", []string{"show"}, nil)
	if err != nil {
		t.Fatalf("stopped show: %v", err)
	}
	if !strings.Contains(out, `"id":"start"`) || !strings.Contains(out, "tun2socks 未运行") {
		t.Fatalf("unexpected stopped page: %s", out)
	}
	// Editing host & port while stopped persists to config.json.
	if _, err := runSettings(api, stateDir, "zh-CN", []string{"set", "host", "192.168.1.50"}, nil); err != nil {
		t.Fatalf("offline set host: %v", err)
	}
	if _, err := runSettings(api, stateDir, "zh-CN", []string{"set", "port", "7891"}, nil); err != nil {
		t.Fatalf("offline set port: %v", err)
	}
	if _, err := runSettings(api, stateDir, "zh-CN", []string{"set", "port", "99999"}, nil); err == nil {
		t.Fatal("invalid port should be rejected")
	}

	// 2. Start daemon: saved host/port loads automatically.
	backend := &fakeBackend{}
	d := newDaemon(stateDir, runDir, sock, backend)
	if err := d.Start(); err != nil {
		t.Fatalf("daemon start: %v", err)
	}
	t.Cleanup(func() { _ = d.Stop() })

	// Replace with live mock SOCKS5 so test button succeeds.
	s5Addr := startMockSocks5(t, "", "")
	host, portStr, _ := net.SplitHostPort(s5Addr)
	if _, err := runSettings(api, stateDir, "en", []string{"set-stdin", "host"}, strings.NewReader(host)); err != nil {
		t.Fatal(err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set-stdin", "port"}, strings.NewReader(portStr)); err != nil {
		t.Fatal(err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set-stdin", "enabled"}, strings.NewReader("true")); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set", "scheme", "https"}, nil); err != nil {
		t.Fatalf("set scheme https: %v", err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set", "route_mode", "all"}, nil); err != nil {
		t.Fatalf("set route_mode all: %v", err)
	}

	out, err = runSettings(api, stateDir, "zh-CN", []string{"show"}, nil)
	if err != nil {
		t.Fatalf("active show: %v", err)
	}
	var pg page
	if err := json.Unmarshal([]byte(out), &pg); err != nil {
		t.Fatalf("unmarshal page: %v", err)
	}
	if !strings.Contains(out, "仅转发 TCP") || !strings.Contains(out, "全部网段模式") {
		t.Fatalf("expected HTTP/HTTPS TCP-only and all-networks notices in: %s", out)
	}

	// Switch back to SOCKS5 + bypass_lan and test connection button.
	if _, err := runSettings(api, stateDir, "en", []string{"set", "scheme", "socks5"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set", "route_mode", "bypass_lan"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"press", "test"}, nil); err != nil {
		t.Fatalf("press test: %v", err)
	}

	// Password passed on argv must be rejected; set-stdin works and never leaks.
	if _, err := runSettings(api, stateDir, "en", []string{"set", "password", "argv-leak"}, nil); err == nil {
		t.Fatal("settings set password via argv should be rejected")
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set-stdin", "username"}, strings.NewReader("bob")); err != nil {
		t.Fatal(err)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"set-stdin", "password"}, strings.NewReader("super-secret-val")); err != nil {
		t.Fatal(err)
	}
	out, err = runSettings(api, stateDir, "en", []string{"show"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "super-secret-val") {
		t.Fatalf("settings show leaked password: %s", out)
	}
	if !strings.Contains(out, `"id":"clear_auth"`) {
		t.Fatalf("missing clear_auth button: %s", out)
	}
	if _, err := runSettings(api, stateDir, "en", []string{"press", "clear_auth"}, nil); err != nil {
		t.Fatal(err)
	}

	// 3. Exercise CLI subcommands against live daemon (including --password-stdin).
	var stdout, stderr bytes.Buffer
	portInt, _ := strconv.Atoi(portStr)
	if err := runCLI(api, stateDir, []string{"set", "--scheme", "socks5", "--host", host, "--port", strconv.Itoa(portInt), "--route-mode", "bypass_lan", "--username", "cliuser", "--password-stdin"}, strings.NewReader("cli-secret\n"), &stdout, &stderr); err != nil {
		t.Fatalf("cli set: %v (%s)", err, stderr.String())
	}
	stdout.Reset()
	if err := runCLI(api, stateDir, []string{"status", "--json"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("cli status: %v", err)
	}
	if !strings.Contains(stdout.String(), `"state": "active"`) || !strings.Contains(stdout.String(), `"has_password": true`) || strings.Contains(stdout.String(), "cli-secret") {
		t.Fatalf("unexpected cli status: %s", stdout.String())
	}
	stdout.Reset()
	if err := runCLI(api, stateDir, []string{"set", "--clear-auth"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("cli clear-auth: %v", err)
	}
	stdout.Reset()
	if err := runCLI(api, stateDir, []string{"test"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("cli test: %v", err)
	}
	if !strings.Contains(stdout.String(), "ok: SOCKS5") {
		t.Fatalf("unexpected cli test: %s", stdout.String())
	}
	stdout.Reset()
	if err := runCLI(api, stateDir, []string{"disable"}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("cli disable: %v", err)
	}
}
