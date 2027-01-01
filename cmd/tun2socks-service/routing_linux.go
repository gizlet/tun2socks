//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const ipCmdTimeout = 5 * time.Second

type linuxRouter struct {
	runIP func(args ...string) (string, error)
}

func newRouter() *linuxRouter {
	return &linuxRouter{runIP: execIP}
}

func execIP(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ipCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("ip %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.String(), nil
}

// ConfigureTUN assigns local addresses and MTU to tun-proxy0, brings it up,
// and installs the default routes in table 198.
func (r *linuxRouter) ConfigureTUN() error {
	if _, err := r.runIP("-4", "addr", "replace", tunAddrV4, "dev", tunDeviceName); err != nil {
		return err
	}
	if _, err := r.runIP("link", "set", "dev", tunDeviceName, "mtu", strconv.Itoa(tunMTU), "up"); err != nil {
		return err
	}
	if _, err := r.runIP("-4", "route", "replace", "default", "dev", tunDeviceName, "table", strconv.Itoa(routeTableID)); err != nil {
		return err
	}
	// IPv6 is best-effort on kernels where ipv6.disable=1 is set.
	if _, err := r.runIP("-6", "addr", "replace", tunAddrV6, "dev", tunDeviceName, "nodad"); err != nil {
		if !isIPv6Unavailable(err) {
			log.Printf("tun2socks: ipv6 addr setup warning: %v", err)
		}
		return nil
	}
	if _, err := r.runIP("-6", "route", "replace", "default", "dev", tunDeviceName, "table", strconv.Itoa(routeTableID)); err != nil {
		if !isIPv6Unavailable(err) {
			log.Printf("tun2socks: ipv6 route setup warning: %v", err)
		}
	}
	return nil
}

// Apply installs the IPv4 and IPv6 policy-routing rules for uid, scheme and routeMode.
// If any IPv4 rule fails, all installed rules are rolled back cleanly.
func (r *linuxRouter) Apply(uid int, scheme, routeMode string) error {
	if err := r.CleanupRules(); err != nil {
		return err
	}
	v4, v6 := planRules(uid, scheme, routeMode)
	for _, rule := range v4 {
		args := append([]string{"-4"}, rule.AddArgs()...)
		if _, err := r.runIP(args...); err != nil {
			_ = r.CleanupRules()
			return err
		}
	}
	for _, rule := range v6 {
		args := append([]string{"-6"}, rule.AddArgs()...)
		if _, err := r.runIP(args...); err != nil {
			if isIPv6Unavailable(err) {
				break
			}
			_ = r.CleanupRules()
			return err
		}
	}
	return nil
}

// CleanupRules idempotently removes every IPv4 and IPv6 ip rule in pref 10000..=10200.
func (r *linuxRouter) CleanupRules() error {
	var errs []error
	for _, family := range []string{"-4", "-6"} {
		out, err := r.runIP(family, "rule", "show")
		if err != nil {
			if family == "-6" && isIPv6Unavailable(err) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		prefs := parseRulePrefs(out, rulePrefMin, rulePrefMax)
		for _, p := range prefs {
			if _, err := r.runIP(family, "rule", "del", "pref", strconv.Itoa(p)); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Cleanup removes all tun2socks policy rules and flushes routing table 198.
func (r *linuxRouter) Cleanup() error {
	err := r.CleanupRules()
	_, _ = r.runIP("-4", "route", "flush", "table", strconv.Itoa(routeTableID))
	_, _ = r.runIP("-6", "route", "flush", "table", strconv.Itoa(routeTableID))
	return err
}

func isIPv6Unavailable(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "address family not supported") ||
		strings.Contains(s, "operation not supported") ||
		strings.Contains(s, "ipv6 is disabled")
}
