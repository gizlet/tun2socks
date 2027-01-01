//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type linuxBackend struct {
	router *linuxRouter
}

func newBackend() Backend {
	return &linuxBackend{router: newRouter()}
}

func (b *linuxBackend) Cleanup() error {
	return b.router.Cleanup()
}

func (b *linuxBackend) Start(cfg Config) (io.Closer, error) {
	if err := b.router.Cleanup(); err != nil {
		return nil, fmt.Errorf("cleanup stale routes: %w", err)
	}

	var p proxy.Proxy
	var err error
	switch cfg.Scheme {
	case SchemeSocks5:
		p = newResolvingSocks5Proxy(cfg.Host, cfg.Port, cfg.Username, cfg.Password, defaultUpstreamResolver)
	case SchemeHTTP, SchemeHTTPS:
		p, err = newConnectProxy(cfg.Scheme, cfg.Host, cfg.Port, cfg.Username, cfg.Password, nil)
	default:
		return nil, fmt.Errorf("unsupported scheme %q", cfg.Scheme)
	}
	if err != nil {
		return nil, err
	}

	dev, err := tun.Open(tunDeviceName, tunMTU)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDeviceName, err)
	}

	tunHandler := tunnel.New(p, statistic.DefaultManager)
	tunHandler.ProcessAsync()

	s, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tunHandler,
	})
	if err != nil {
		dev.Close()
		tunHandler.Close()
		return nil, fmt.Errorf("create netstack: %w", err)
	}

	sess := &linuxSession{
		router:     b.router,
		dev:        dev,
		stack:      s,
		tunHandler: tunHandler,
	}

	if err := b.router.ConfigureTUN(); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("configure %s: %w", tunDeviceName, err)
	}
	if err := b.router.Apply(os.Getuid(), cfg.Scheme, cfg.RouteMode); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("apply policy routes: %w", err)
	}
	return sess, nil
}

type linuxSession struct {
	once       sync.Once
	router     *linuxRouter
	dev        device.Device
	stack      *stack.Stack
	tunHandler *tunnel.Tunnel
}

func (s *linuxSession) Close() error {
	var cleanErr error
	s.once.Do(func() {
		// 1. Remove policy rules first so no new packets are routed into tun-proxy0.
		cleanErr = s.router.Cleanup()
		// 2. Close /dev/net/tun so the reader stops and kernel removes tun-proxy0.
		if s.dev != nil {
			s.dev.Close()
		}
		// 3. Stop and drain gVisor stack before closing the tunnel dispatch loop
		//    so no in-flight HandleTCP/HandleUDP can block on the unbuffered queue.
		if s.stack != nil {
			s.stack.Close()
			s.stack.Wait()
		}
		if s.tunHandler != nil {
			s.tunHandler.Close()
		}
	})
	return cleanErr
}
