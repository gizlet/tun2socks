# tun2socks for Gizlet OS

Transparent TUN proxy service (SOCKS5, HTTP and HTTPS) packaged as a Gizlet service, with its own full-screen `rayui` settings program opened from Services → tun2socks → Open settings. Setup, routing rules, settings rows, paths and key files are in [README.md](README.md).

## Commands

Run these from the repository root on Linux or macOS. `./scripts/dev.sh test` must pass before each commit. Also run `./scripts/dev.sh package` after changing the build, packaging, `upstream.env`, `store/` or `gizlet.toml`, then `./scripts/dev.sh test` again to verify the package.

| Command | Does |
| --- | --- |
| `./scripts/dev.sh run` | Fails with what to do instead: a service has no screen and runs only under systemd |
| `./scripts/dev.sh build` | Builds the `.gzl` package with the pinned toolchains, like `package` |
| `./scripts/dev.sh test` | Checks formatting, vets (host + linux/arm64), runs Go and Rust unit tests, then verifies `dist/*.gzl` |
| `./scripts/dev.sh package` | Writes the `.gzl` package declared in `gizlet.toml` to `dist/` |
| `sudo ./scripts/smoke-test.sh dist/*.gzl` | Runs the package under systemd (non-root UID + ambient `CAP_NET_ADMIN`) on ARM64 Linux, as CI does |

## Gizlet rules

- `gizlet.toml` describes the service for the Store and devices, as the [format specification](https://github.com/gizlet/gizlet/blob/main/docs/gizlet-toml.md) defines. Keep `id`, target, tier, `capabilities = ["CAP_NET_ADMIN"]`, and the `$GIZLET_STATE_DIR/config.json` layout compatible across updates.
- Keep `version` in `gizlet.toml` free of suffixes. Each push to `main` publishes `<version>-dev.<run number>` to the Store's dev channel. Tag `v<version>` on a commit in `main` for a stable release, then raise `version` for the next cycle.
- The package is reproducible: keep toolchains and upstream versions pinned in `upstream.env`, Go builds static (`CGO_ENABLED=0`) and `-trimpath`, crates locked in `settings/Cargo.lock`, and every linked module's, crate's and font's license collected. Update `NOTICE.md` when shipped components change.
- Policy routing must remain kernel-native (`ip rule` with `uidrange` and `ipproto`, table `198`, priority range `10000..=10200`) with zero `fwmark`/`iptables`/`nftables` dependency, fail-open on crash, idempotent cleanup on startup/shutdown, and never write outside `GIZLET_STATE_DIR` and `GIZLET_RUNTIME_DIR`.
- Never log, pass in process argv, or return plaintext proxy passwords over status APIs or CLI output; keep `config.json` and `tun2socks.sock` mode `0600`.
- Keep every settings UI label in English and Simplified Chinese (`GIZLET_LANG`), pre-seed all Chinese glyphs in `settings/src/app.rs` (`SEED_ZH`), and keep each helper command within its 16-second budget.
- Keep `README.md`, `store/about.*.md`, `NOTICE.md`, and this file current when commands, settings, structure or rules change.
