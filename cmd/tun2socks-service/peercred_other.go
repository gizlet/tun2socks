//go:build !linux

package main

import "net"

func wrapUnixListener(ln net.Listener, _ int) net.Listener {
	return ln
}
