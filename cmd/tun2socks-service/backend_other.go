//go:build !linux

package main

import (
	"errors"
	"io"
)

type stubBackend struct{}

func newBackend() Backend { return &stubBackend{} }

func (stubBackend) Cleanup() error { return nil }

func (stubBackend) Start(Config) (io.Closer, error) {
	return nil, errors.New("TUN proxy backend is only supported on Linux")
}
