#!/bin/sh
# scripts/test.sh [FILE.gzl...]
#
# Checks formatting, vets and unit-tests this repository with the pinned Go,
# unit-tests the settings program with the pinned Rust, then verifies each
# built package: its manifest (including CAP_NET_ADMIN) and CHECKSUMS, static
# ARM64 Go executable and the settings program linked against Runtime raylib,
# the pinned tun2socks module, and a license file for every component.
set -eu
. "$(dirname "$0")/toolchain.sh"

(
	cd "$root"
	unformatted=$(gofmt -l cmd tools)
	[ -z "$unformatted" ] || die "not gofmt-formatted: $unformatted"
	go vet ./...
	GOOS=linux GOARCH=arm64 go vet ./...
	go test ./...
	(cd settings && cargo test --quiet --locked)
	for script in scripts/*.sh scripts/zig-cc packaging/tun2socks; do
		sh -n "$script"
	done
)
if [ $# -gt 0 ]; then
	"$gzl" verify -toml "$root/gizlet.toml" -upstream "$root/upstream.env" "$@"
fi
