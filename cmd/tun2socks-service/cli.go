package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const cliBudget = 16 * time.Second

func runCLI(api *localAPI, stateDir string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printCLIUsage(stdout)
		return nil
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintf(stdout, "%s %s (tun2socks %s)\n", serviceID, packageVersion, tun2socksVersion)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), cliBudget)
	defer cancel()
	api = api.within(ctx)

	switch args[0] {
	case "status":
		fs := flag.NewFlagSet("status", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := api.status()
		if err != nil {
			if errors.Is(err, errStopped) {
				fmt.Fprintf(stderr, "tun2socks is not running. Start it with: gizlet service start %s\n", serviceID)
			}
			return err
		}
		if *asJSON {
			data, err := json.MarshalIndent(st, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, string(data))
			return nil
		}
		fmt.Fprintf(stdout, "state:      %s\n", st.State)
		if st.TunDevice != "" {
			fmt.Fprintf(stdout, "device:     %s\n", st.TunDevice)
		}
		fmt.Fprintf(stdout, "enabled:    %v\n", st.Config.Enabled)
		fmt.Fprintf(stdout, "scheme:     %s\n", st.Config.Scheme)
		if st.Config.Host != "" && st.Config.Port > 0 {
			fmt.Fprintf(stdout, "server:     %s:%d\n", st.Config.Host, st.Config.Port)
		} else {
			fmt.Fprintf(stdout, "server:     (not configured)\n")
		}
		fmt.Fprintf(stdout, "route_mode: %s\n", st.Config.RouteMode)
		if st.Config.Username != "" || st.Config.HasPassword {
			fmt.Fprintf(stdout, "auth:       user=%q password=%v\n", st.Config.Username, st.Config.HasPassword)
		}
		if st.LastError != "" {
			fmt.Fprintf(stdout, "last_error: %s\n", st.LastError)
		}
		return nil

	case "set":
		fs := flag.NewFlagSet("set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		scheme := fs.String("scheme", "", "proxy scheme: socks5, http, https")
		host := fs.String("host", "", "proxy server host or IP")
		port := fs.Int("port", -1, "proxy server port (1-65535)")
		routeMode := fs.String("route-mode", "", "route mode: bypass_lan or all")
		username := fs.String("username", "", "proxy username")
		passwordStdin := fs.Bool("password-stdin", false, "read proxy password from stdin (avoids process argv exposure)")
		passwordFile := fs.String("password-file", "", "read proxy password from file")
		clearAuth := fs.Bool("clear-auth", false, "clear saved username and password")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		visited := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
		if len(visited) == 0 {
			return errors.New("no flags specified; run 'tun2socks help' for usage")
		}
		if *passwordStdin && visited["password-file"] {
			return errors.New("cannot combine --password-stdin and --password-file")
		}
		var patch ConfigPatch
		if visited["scheme"] {
			patch.Scheme = scheme
		}
		if visited["host"] {
			patch.Host = host
		}
		if visited["port"] {
			patch.Port = port
		}
		if visited["route-mode"] {
			patch.RouteMode = routeMode
		}
		if visited["username"] {
			patch.Username = username
		}
		if *passwordStdin {
			if stdin == nil {
				return errors.New("stdin is not available")
			}
			raw, err := io.ReadAll(io.LimitReader(stdin, 4096))
			if err != nil {
				return fmt.Errorf("read password from stdin: %w", err)
			}
			pw := trimSingleTrailingNewline(string(raw))
			patch.Password = &pw
		}
		if visited["password-file"] {
			raw, err := os.ReadFile(*passwordFile)
			if err != nil {
				return fmt.Errorf("read password file: %w", err)
			}
			pw := trimSingleTrailingNewline(string(raw))
			patch.Password = &pw
		}
		if *clearAuth {
			patch.ClearAuth = true
		}
		return applyCLIPatch(api, stateDir, patch, stdout, stderr)

	case "enable":
		on := true
		return applyCLIPatch(api, stateDir, ConfigPatch{Enabled: &on}, stdout, stderr)

	case "disable":
		off := false
		return applyCLIPatch(api, stateDir, ConfigPatch{Enabled: &off}, stdout, stderr)

	case "test":
		res, err := api.testProxy()
		if err != nil {
			if errors.Is(err, errStopped) {
				fmt.Fprintf(stderr, "tun2socks is not running. Start it with: gizlet service start %s\n", serviceID)
			}
			return err
		}
		if res.OK {
			fmt.Fprintf(stdout, "ok: %s %s (handshake %d ms, tunnel %d ms)\n",
				strings.ToUpper(res.Scheme), res.Address, res.HandshakeMS, res.TunnelMS)
			return nil
		}
		return fmt.Errorf("test failed (%s %s): %s", strings.ToUpper(res.Scheme), res.Address, res.Error)

	default:
		return fmt.Errorf("unknown command %q; run 'tun2socks help' for usage", args[0])
	}
}

func applyCLIPatch(api *localAPI, stateDir string, patch ConfigPatch, stdout, stderr io.Writer) error {
	st, err := api.patchConfig(patch)
	if errors.Is(err, errStopped) && stateDir != "" {
		cfg, loadErr := loadConfig(stateDir)
		if loadErr != nil {
			cfg = DefaultConfig()
		}
		next, patchErr := cfg.ApplyPatch(patch)
		if patchErr != nil {
			return patchErr
		}
		if err := saveConfig(stateDir, next); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "saved (service is stopped; changes will apply on next start)")
		return nil
	}
	if err != nil {
		if errors.Is(err, errStopped) {
			fmt.Fprintf(stderr, "tun2socks is not running. Start it with: gizlet service start %s\n", serviceID)
		}
		return err
	}
	fmt.Fprintf(stdout, "state: %s (%s, route_mode=%s)\n", st.State, st.Config.Scheme, st.Config.RouteMode)
	return nil
}

func printCLIUsage(w io.Writer) {
	fmt.Fprintln(w, `usage: tun2socks <command> [flags]

commands:
  status [--json]                     Show current service state and redacted config
  set [flags]                         Update proxy settings (hot-reloads if active)
      --scheme socks5|http|https
      --host HOST
      --port PORT
      --route-mode bypass_lan|all
      --username USER
      --password-stdin                Read proxy password from stdin
      --password-file PATH            Read proxy password from file
      --clear-auth
  enable                              Enable transparent TUN proxy
  disable                             Disable transparent TUN proxy (keeps settings)
  test                                Test upstream proxy reachability and tunnel
  version                             Show package and tun2socks versions`)
}

func trimSingleTrailingNewline(s string) string {
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	return s
}
