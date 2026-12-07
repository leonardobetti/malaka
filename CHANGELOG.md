# Changelog

All notable changes to Malaka are recorded in this file.

The format follows Keep a Changelog 1.1.0 and Semantic Versioning 2.0.0.

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- `scripts/install.sh` opens an interactive five-option menu over `/dev/tty` for both `curl | sh` and `bash -c` invocations. The default option installs `malaka-cli` and `malaka-desktop`, options 2 and 3 install only the CLI or only the GUI, option 4 removes installed binaries offline without touching `.mlk` files, and option 5 exits with no disk changes.
- `scripts/install.sh` fetches `SHA256SUMS.txt` before prompting for `[Y/n]` confirmation, displays the expected SHA-256 preview and target path, stages binaries atomically with `mv -f`, and accepts `--yes`, `--cli-only`, `--gui-only`, and `--uninstall` flags for unattended runs.
- `scripts/test-install.sh` runs ten pseudo-terminal and checksum verification cases in CI on Linux and macOS.

### Changed

- `malaka-desktop` sets the native operating system file and folder picker confirm button label to `"Select"` in Encrypt mode and `"Select .mlk"` in Decrypt mode.
- `README.md` documents the `v0.1.0` stable release and the interactive `curl | sh` and `bash -c` installation commands.

### Fixed

- `malaka-cli` end-to-end tests tolerate `ErrorKind::BrokenPipe` when the binary rejects a missing or oversized path before reading `--passphrase-stdin`.
- `Cargo.lock` updates `serde_json` to `1.0.157` to resolve `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`.

## [0.1.0-beta.2] - 2026-12-04

### Added

- `malaka-core`, `malaka-cli`, and `malaka-desktop` support `.mlk` format version 2 containers with streaming POSIX `tar` folder encryption and `Deflate` auto-compression.
- `malaka-desktop` follows the operating system light and dark theme and bundles native application icons.
- Release builds publish `aarch64` archives and populate Homebrew formula SHA-256 digests.

## [0.1.0-beta.1] - 2026-12-03

### Added

- Initial public beta of `malaka-core`, `malaka-cli`, and `malaka-desktop`.
- Offline `.mlk` format version 1 encryption uses `Argon2id` with 64 MiB memory, 3 iterations, and 4 lanes, paired with chunked `XChaCha20-Poly1305` in 64 KiB chunks.
- Cross-platform GitHub Actions CI enforces `cargo deny` and `cargo audit` zero-network checks and builds Linux `.AppImage`, macOS `.app`, Windows `.zip`, `SHA256SUMS.txt`, and Homebrew packaging.

[Unreleased]: https://github.com/leonardobetti/malaka/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/leonardobetti/malaka/compare/v0.1.0-beta.2...v0.1.0
[0.1.0-beta.2]: https://github.com/leonardobetti/malaka/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/leonardobetti/malaka/releases/tag/v0.1.0-beta.1
