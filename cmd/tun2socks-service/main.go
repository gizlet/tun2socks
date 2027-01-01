// Command tun2socks-service is the entry of the tun2socks service on Gizlet OS.
//
// Run with no arguments, as the service's unit does, it runs the persistent
// daemon: loads $GIZLET_STATE_DIR/config.json, serves a peer-authenticated Unix
// control socket at $GIZLET_RUNTIME_DIR/tun2socks.sock, and when enabled opens
// tun-proxy0 with Linux policy routing (uidrange loop prevention and ipproto
// protocol selection so HTTP/HTTPS skips UDP cleanly).
//
// Run as "tun2socks-service cli ARGS", as bin/tun2socks does, it runs the CLI
// against that socket.
//
// Run as "tun2socks-service settings show|set ID VALUE|press ID", as
// bin/tun2socks-settings does, it serves the launcher's settings page.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Set by scripts/build.sh.
var (
	packageVersion   = "dev"
	tun2socksVersion = "unknown"
)

const (
	serviceID = "io.gizlet.tun2socks"
	// Gizlet OS creates each service's runtime folder here, as systemd's RuntimeDirectory=.
	runtimeRoot = "/run/gizlet-services"
	socketName  = "tun2socks.sock"
	// sockaddr_un holds 108 bytes on Linux, including the terminating NUL.
	maxSocketPath = 107
)

type lookupFunc func(string) string

func main() {
	args := os.Args[1:]

	switch {
	case len(args) == 0:
		if err := runDaemon(os.Getenv); err != nil {
			fail(err)
		}
	case args[0] == "cli":
		sock, err := clientSocket(os.Getenv)
		if err != nil {
			fail(err)
		}
		if err := runCLI(newLocalAPI(sock), clientStateDir(os.Getenv), args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case args[0] == "settings":
		sock, err := clientSocket(os.Getenv)
		if err != nil {
			fail(err)
		}
		out, err := runSettings(newLocalAPI(sock), clientStateDir(os.Getenv), os.Getenv("GIZLET_LANG"), args[1:], os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if out != "" {
			fmt.Println(out)
		}
	case len(args) == 1 && (args[0] == "--version" || args[0] == "version"):
		fmt.Printf("%s %s (tun2socks %s)\n", serviceID, packageVersion, tun2socksVersion)
	default:
		fmt.Fprintf(os.Stderr, "usage: %s [cli ARGS... | settings show|set ID VALUE|set-stdin ID|press ID | --version]\n", filepath.Base(os.Args[0]))
		os.Exit(2)
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "tun2socks-service: %v\n", err)
	os.Exit(1)
}

func clientSocket(getenv lookupFunc) (string, error) {
	runtime := getenv("GIZLET_RUNTIME_DIR")
	if runtime == "" {
		runtime = filepath.Join(runtimeRoot, serviceID)
	} else if !filepath.IsAbs(runtime) {
		return "", fmt.Errorf("GIZLET_RUNTIME_DIR=%q is not an absolute path", runtime)
	}
	return socketPath(runtime)
}

func serviceDir(getenv lookupFunc, names ...string) (string, error) {
	for _, name := range names {
		value := getenv(name)
		if value == "" {
			continue
		}
		if name != names[0] {
			value, _, _ = strings.Cut(value, ":")
		}
		if !filepath.IsAbs(value) {
			return "", fmt.Errorf("%s=%q is not an absolute path", name, value)
		}
		return filepath.Clean(value), nil
	}
	return "", fmt.Errorf("%s is not set: run tun2socks as a Gizlet service (gizlet service start %s)", names[0], serviceID)
}

func socketPath(runtime string) (string, error) {
	socket := filepath.Join(runtime, socketName)
	if len(socket) > maxSocketPath {
		return "", errors.New("the socket path " + socket + " is too long for a Unix socket")
	}
	return socket, nil
}
