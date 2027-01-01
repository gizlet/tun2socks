# Notice

This package provides the transparent TUN proxy service `io.gizlet.tun2socks` for Gizlet OS, built from <https://github.com/gizlet/tun2socks>.

| File | What it is | License |
| --- | --- | --- |
| `bin/tun2socks-service`, `bin/tun2socks` | The service daemon, Linux policy-routing controller, HTTP/HTTPS CONNECT proxy, CLI, settings helper, and CLI wrapper from `gizlet/tun2socks`, built static for ARM64 with Go 1.27.4 | MIT, Copyright (c) 2026 gizlet: `github.com/gizlet/tun2socks/LICENSE` |
| `bin/tun2socks-service` | Embedded [xjasonlyu/tun2socks/v2](https://github.com/xjasonlyu/tun2socks) `v2.6.0` and its Go module dependencies (including gVisor netstack) at the versions in `go.sum` | MIT, Apache-2.0 and their own licenses, under `modules/<module>/<version>/` |
| `bin/tun2socks-service` | The Go standard library and runtime, Go 1.27.4 | BSD-3-Clause, with Google's patent grant: `go/` |
| `bin/tun2socks-settings` | Gizlet's settings program, built with Rust 1.100.0 and linked by zig 0.17.1 against glibc 2.36 and Gizlet Runtime 1's raylib. The Runtime supplies those libraries and Gizlet Sans with their licenses. | MIT, Copyright (c) 2026 gizlet: `github.com/gizlet/tun2socks/LICENSE` |
| `bin/tun2socks-settings` | The Rust standard library; linked crates (`serde_json`, `libc`, etc.) at the versions in `settings/Cargo.lock`; zig's compiler-rt and LLVM's libunwind | MIT, Apache-2.0 and their own licenses, under `rust/`, `crates/<crate>/<version>/` and `zig/` |
| `bin/tun2socks-settings` | [rayui v0.11.2](https://github.com/gizlet/rayui/releases/tag/v0.11.2), including embedded Inter, Space Grotesk and Droid Sans Fallback fonts | MIT in `crates/rayui/`, OFL-1.1 and Apache-2.0 in `fonts/` |
| `bin/tun2socks-settings` | [gizlet-device-input v2.3.0](https://github.com/gizlet/device-input/releases/tag/v2.3.0) | MIT in `crates/gizlet-device-input/` |
| `bin/tun2socks-settings` | The `raylib-sys` bindings (`6.0.0`) and raylib headers | Zlib in `crates/raylib-sys/` |

`README.md` beside this file lists every component recorded in the Go binary's build information and the settings program's Cargo metadata and toolchain, plus the fonts, with the license terms found in their files. Each component's complete license and notice files are in the folder it names; they, not the summary, are authoritative.

The sources are public: `gizlet/tun2socks` at this release tag, each Go module from <https://proxy.golang.org> (verified against Go's checksum database), Go from <https://go.dev/dl/>, each crate from <https://crates.io> (verified against `settings/Cargo.lock`), Rust from <https://static.rust-lang.org> and zig from <https://ziglang.org/download/>. Building `gizlet/tun2socks` at this package's release tag with `scripts/build.sh` reproduces the package byte for byte.
