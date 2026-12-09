# Changelog

All notable changes to Malaka are recorded in this file.

The format follows Keep a Changelog 1.1.0 and Semantic Versioning 2.0.0.

## [Unreleased]

## [0.2.0] - 2026-12-09

### Added

- **Android APK (`mobile/` + `crates/malaka-ffi`):** Native offline Android application built with Expo (React Native + TypeScript) and a local Kotlin Expo Module calling `malaka-core` through UniFFI (`uniffi 0.29`).
- **Single-File Mobile Scope & SAF/MediaStore Integration:** Android supports single-file `.mlk` v1/v2 encryption, decryption, zero-copy 56-byte header inspection (with Key Type badges), "Open with Malaka" (`ACTION_VIEW` / `ACTION_SEND`) intents, `Downloads/Malaka/` output via `MediaStore.Downloads`, Share/Export (`FileProvider`), optional SAF "Save to folder...", and automatic staging cache cleanup. Desktop-created `.mlk` v2 folder archives surface a clear message directing users to Desktop/CLI.
- **Android Offline & Security Hardening:** Release builds strip `android.permission.INTERNET` and `SYSTEM_ALERT_WINDOW` (enforced via `aapt2` in `scripts/build-android-apk.sh`), scope legacy storage permissions to API 28, enable `FLAG_SECURE`, disable keyboard autofill/learning on passphrase fields, and ship 16 KB ELF page-aligned `.so` binaries (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
- **Lean R8 & Per-ABI APK Packaging:** Release builds enable R8 minification, resource shrinking, and per-ABI splits (`Malaka-v0.2.0-android-arm64-v8a.apk` ~20 MB and `Malaka-v0.2.0-android-universal.apk` ~60 MB), plus `expo-system-ui` for automatic Dark/Light system theming.
- **`malaka-core` Mobile Output API:** Added non-breaking `encrypt_file_to_dir`, `encrypt_path_to_dir`, `decrypt_file_to_dir`, `PayloadPolicy::{Any, SingleFileOnly}`, `DecryptOptions`, and `MalakaError::DirectoryPayloadNotSupported` while keeping `#![forbid(unsafe_code)]`.
- **Release & CI Pipelines:** Added `build-android` job to `.github/workflows/release.yml` publishing Android APKs alongside `SHA256SUMS.txt`, and `mobile-check` (TypeScript + Jest) to `.github/workflows/ci.yml`.
- **Build Scripts:** Added `scripts/build-android-ffi.sh` and `scripts/build-android-apk.sh` for reproducible local and CI Android builds.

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

[Unreleased]: https://github.com/leonardobetti/malaka/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/leonardobetti/malaka/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/leonardobetti/malaka/compare/v0.1.0-beta.2...v0.1.0
[0.1.0-beta.2]: https://github.com/leonardobetti/malaka/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/leonardobetti/malaka/releases/tag/v0.1.0-beta.1
