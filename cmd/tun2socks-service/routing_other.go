//go:build !linux

package main

import "errors"

type stubRouter struct{}

func newRouter() *stubRouter { return &stubRouter{} }

func (r *stubRouter) ConfigureTUN() error {
	return errors.New("TUN routing is only supported on Linux")
}

func (r *stubRouter) Apply(int, string, string) error {
	return errors.New("TUN routing is only supported on Linux")
}

func (r *stubRouter) Cleanup() error { return nil }
