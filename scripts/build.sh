#!/bin/sh
# scripts/build.sh [--clean-cache] [OUT]
#
# Builds the tun2socks service package for Gizlet OS (aarch64-unknown-linux-gnu,
# lite) into OUT (dist by default). Needs only sh, curl, git, tar with xz,
# unsquashfs, cmake and libclang: it fetches the Go, Rust and zig toolchains
# pinned in upstream.env, verifies them, and builds trimmed binaries with
# remapped paths, so every run produces the same .gzl byte for byte.
# --clean-cache builds with empty Go and Cargo build caches.
# GIZLET_CACHE chooses the download cache (.cache by default).
set -eu

clean_cache=false
if [ "${1:-}" = "--clean-cache" ]; then
	clean_cache=true
	shift
fi
out=${1:-dist}
case $out in /*) ;; *) out=$PWD/$out ;; esac
. "$(dirname "$0")/toolchain.sh"
mkdir -p "$out"

stage=$(mktemp -d)
work=$(mktemp -d)
cargo_target=$cache/cargo-target
if $clean_cache; then
	GOCACHE=$(mktemp -d)
	export GOCACHE
	cargo_target=$work/cargo-target
fi
trap 'rm -rf "$stage" "$work"; if $clean_cache; then chmod -R u+w "$GOCACHE"; rm -rf "$GOCACHE"; fi' EXIT

cd "$root"
mkdir -p "$stage/bin"

# Static ARM64 service entry (daemon + embedded tun2socks/v2 + CLI + settings helper).
version=$("$gzl" field gizlet.toml version)
GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
	-ldflags "-s -w -X main.packageVersion=$version -X main.tun2socksVersion=$TUN2SOCKS_VERSION" \
	-o "$stage/bin/tun2socks-service" ./cmd/tun2socks-service
cp packaging/tun2socks "$stage/bin/tun2socks"

# Full-screen settings program: Rust + rayui, linked by zig against glibc 2.36
# and Gizlet Runtime 1's libraylib.so.600.
(
	cd settings
	export GIZLET_RAYLIB_LIB="$cache/raylib-$RAYLIB_SHA256"
	mkdir -p "$GIZLET_RAYLIB_LIB"
	if [ ! -f "$GIZLET_RAYLIB_LIB/libraylib.so" ]; then
		curl -fsSL --retry 3 -o "$work/runtime.sqfs" "$RUNTIME_URL"
		[ "$(sha256 "$work/runtime.sqfs")" = "$RUNTIME_SHA256" ] || die "Runtime checksum mismatch"
		unsquashfs -cat "$work/runtime.sqfs" lib/libraylib.so.600 >"$work/libraylib.so"
		[ "$(sha256 "$work/libraylib.so")" = "$RAYLIB_SHA256" ] || die "raylib checksum mismatch"
		cp "$work/libraylib.so" "$GIZLET_RAYLIB_LIB/libraylib.so"
	fi
	[ "$(sha256 "$GIZLET_RAYLIB_LIB/libraylib.so")" = "$RAYLIB_SHA256" ] || die "cached raylib checksum mismatch"
	inc=$zigroot/lib/libc/include
	export CC_aarch64_unknown_linux_gnu="$root/scripts/zig-cc"
	export BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu="-isystem \"$inc/aarch64-linux-gnu\" -isystem \"$inc/generic-glibc\" -isystem \"$inc/any-linux-any\""
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$root/scripts/zig-cc" \
		CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s\037%s' "--remap-path-prefix=$root=/src" "--remap-path-prefix=$CARGO_HOME=/cargo" "--remap-path-prefix=$rustroot=/rust") \
		cargo build --quiet --release --locked --features gizlet-os --target "$rust_target" --target-dir "$cargo_target"
	cargo metadata --quiet --locked --features gizlet-os --format-version 1 --filter-platform "$rust_target" >"$work/cargo-metadata.json"
)
cp "$cargo_target/$rust_target/release/tun2socks-settings" "$stage/bin/tun2socks-settings"

# Collect licenses for this repository, Go, every linked Go module, and the
# settings program's crates, Rust std, zig compiler-rt/libunwind, and fonts.
"$gzl" licenses -out "$stage/licenses" -goroot "$goroot" -modcache "$GOMODCACHE" \
	-module "github.com/gizlet/tun2socks=$root" \
	-native-program tun2socks-settings -cargo-metadata "$work/cargo-metadata.json" \
	-rust-version "$RUST_VERSION" -rust-docs "$rustroot/share/doc/rust" \
	-zig "$zigroot" -zig-version "$ZIG_VERSION" \
	"$stage/bin/tun2socks-service"

"$gzl" pack -toml gizlet.toml -stage "$stage" -out "$out"
