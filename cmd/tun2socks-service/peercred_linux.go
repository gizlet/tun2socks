//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// peerAuthListener wraps a Unix domain socket listener and rejects connections
// whose peer UID is neither allowUID (the service's own UID) nor root (0).
type peerAuthListener struct {
	net.Listener
	allowUID uint32
}

func wrapUnixListener(ln net.Listener, allowUID int) net.Listener {
	return &peerAuthListener{Listener: ln, allowUID: uint32(allowUID)}
}

func (l *peerAuthListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := l.checkPeer(conn); err != nil {
			_ = conn.Close()
			if !errors.Is(err, io.EOF) {
				log.Printf("tun2socks: rejected socket client: %v", err)
			}
			continue
		}
		return conn, nil
	}
}

func (l *peerAuthListener) checkPeer(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		if errors.Is(sockErr, syscall.ENOTCONN) {
			return io.EOF
		}
		return sockErr
	}
	if cred.Uid != l.allowUID && cred.Uid != 0 {
		return fmt.Errorf("unauthorized uid %d (want %d or 0)", cred.Uid, l.allowUID)
	}
	return nil
}
