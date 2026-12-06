# Changelog

All notable changes to Malaka are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Colorful interactive shell installer (`scripts/install.sh`) featuring a Truecolor/16-color gradient `MALAKA` banner, pre-install `SHA256SUMS.txt` `Installation Plan` summary (release tag, upgrade detection, target triple, expected SHA-256 preview, and `PATH` check), `/dev/tty` `[Y/n]` confirmation supporting both `curl ... | sh` and `bash -c "$(curl -sLo- ...)"`, `--yes` (`-y`) unattended mode, atomic binary replacement, and automated PTY tests (`scripts/test-install.sh`) (#2).

### Changed

- Shortened native OS file and folder picker confirm button labels (`PathPromptOptions::prompt`) in `malaka-desktop` to `"Select"` in Encrypt mode and `"Select .mlk"` in Decrypt mode (#1).
- Updated `README.md` installer documentation for interactive `curl | sh`, `bash -c`, `--with-desktop`, and `--yes` workflows (#2).

### Fixed

- Handled early `ErrorKind::BrokenPipe` in `malaka-cli` end-to-end `stdin` test helper when invalid input paths are rejected before `--passphrase-stdin` is read (#1).

## [0.1.0-beta.2] - 2026-12-04

### Added

- `.mlk` v2 container support with streaming POSIX `tar` folder encryption and smart `Deflate` auto-compression across `malaka-core`, `malaka-cli`, and `malaka-desktop`.
- OS-driven light and dark theme switching and application icons in `malaka-desktop`.
- Prebuilt `aarch64` release artifacts and populated Homebrew formula SHA-256 checksums.

## [0.1.0-beta.1] - 2026-12-03

### Added

- Initial public beta of `malaka-core`, `malaka-cli` (CLI + `ratatui` TUI), and `malaka-desktop` (`gpui-ce`), implementing offline `.mlk` v1 single-file encryption with `Argon2id` (`64 MiB`, `t=3`, `p=4`) and chunked `XChaCha20-Poly1305` (`64 KiB` chunks).
- Cross-platform GitHub Actions CI, supply-chain `cargo deny` / `cargo audit` zero-network gate, release automation (`SHA256SUMS.txt`), Linux `.AppImage`, macOS `.app`, Windows `.zip`, and Homebrew formula.

[Unreleased]: https://github.com/leonardobetti/malaka/compare/v0.1.0-beta.2...HEAD
[0.1.0-beta.2]: https://github.com/leonardobetti/malaka/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/leonardobetti/malaka/releases/tag/v0.1.0-beta.1
