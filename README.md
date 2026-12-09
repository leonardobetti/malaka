# Malaka

Malaka encrypts, decrypts, and inspects individual files into portable `.mlk` containers completely offline. It runs with zero accounts, zero cloud sync, zero background daemons, and zero network dependencies.

## Release status

Malaka is at version `v0.2.0` for Linux, macOS, Windows, and Android. Keep verified plaintext backups of irreplaceable data before deleting originals.

## Demo

The terminal capture below shows `malaka-cli` locking a file, inspecting its header, decrypting the `.mlk` file, and opening the interactive terminal interface.

![Malaka CLI and TUI demo](docs/demo.gif)

## Single-file design

Existing tools solve different storage problems than Malaka.

- ZuluCrypt manages full container images and block volumes that depend on system mount points.
- Cryptomator creates multi-file encrypted vault trees built around synced cloud folders.
- Malaka turns one input file into one `.mlk` file. You can back up, archive, or transfer that single file directly, then decrypt it back to its original filename and extension.

The `Inspect` view and `Decrypt` mode read the unencrypted 56-byte header before prompting for a secret, so you see whether a `.mlk` file uses a `Passphrase`, `PIN`, or `FIDO` authentication mode. Release 1 supports `Passphrase` mode and enforces a 1 GiB maximum plaintext file size.

## Post-quantum security

Malaka relies on symmetric cryptography rather than asymmetric public-key encryption. Because `.mlk` version 1 has no RSA or elliptic-curve key exchange, Shor's algorithm does not apply to `.mlk` ciphertext or key derivation.

- Cipher suite is `XChaCha20-Poly1305` with 256-bit keys and 192-bit nonces. Under Grover's quantum search bound, a 256-bit symmetric key maintains an estimated 128-bit security margin.
- Key derivation uses `Argon2id` with 64 MiB memory, 3 iterations, and 4 parallel lanes per file salt.
- Header integrity binds all 56 header bytes as Additional Authenticated Data on every encrypted chunk.
- Metadata privacy encrypts the original filename and extension inside chunk 0 instead of writing them to the unencrypted header or outer `.mlk` filename.
- Chunk framing includes a 63-bit chunk index and a final-chunk bit in each chunk nonce to reject truncation and reordering.
- Memory hygiene wraps passphrases, keys, and decrypted plaintext buffers in `zeroize::Zeroizing`.
- Memory safety sets `#![forbid(unsafe_code)]` on both `malaka-core` and `malaka-cli`.
- Supply-chain policy in `deny.toml` rejects network crates such as `reqwest`, `hyper`, and `ureq` in CI.

Read the wire layout in [SPEC.md](SPEC.md) and the threat model in [SECURITY.md](SECURITY.md).

## Installation options

### Installer script

Run the interactive installer on Linux or macOS (`1` CLI and GUI default, `2` CLI only, `3` GUI only, `4` Uninstall, `5` Exit) with `/dev/tty` `[Y/n]` confirmation and SHA-256 checksum verification:

```sh
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh
```

Or run via `bash -c`:

```sh
bash -c "$(curl -sLo- https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh)"
```

For unattended / CI environments (defaults to CLI + Desktop GUI when `--yes` is passed), or to pre-select `--cli-only`, `--gui-only`, `--uninstall`, or a pinned `--version`:

```sh
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --yes
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --cli-only --yes
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --uninstall --yes
```

By default, binaries install to `$MALAKA_INSTALL_DIR` or `~/.local/bin` (and `~/Applications/Malaka.app` on macOS).

### Homebrew

Install `malaka-cli` from the repository formula or the Homebrew tap:

```sh
brew install --formula https://raw.githubusercontent.com/leonardobetti/malaka/main/packaging/homebrew/malaka-cli.rb
```

To install from source at `main`:

```sh
brew install --HEAD https://raw.githubusercontent.com/leonardobetti/malaka/main/packaging/homebrew/malaka-cli.rb
```

### Linux AppImage and desktop bundles

Pre-built desktop archives are attached to each GitHub Release alongside `SHA256SUMS.txt`:

- Linux x86_64 AppImage is `Malaka-v0.2.0-x86_64.AppImage`.
- macOS Apple Silicon and Intel bundles are `Malaka-v0.2.0-aarch64-apple-darwin.app.tar.gz` and `Malaka-v0.2.0-x86_64-apple-darwin.app.tar.gz`.
- Windows x86_64 bundle is `malaka-desktop-v0.2.0-x86_64-pc-windows-msvc.zip`.

Verify the checksum and run the Linux AppImage directly:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
chmod +x Malaka-v0.2.0-x86_64.AppImage
./Malaka-v0.2.0-x86_64.AppImage
```

### Android APK

Pre-built offline Android APKs are attached to each GitHub Release alongside `SHA256SUMS.txt`:

- `Malaka-v0.2.0-android-arm64-v8a.apk` (~20 MB, recommended for modern Android phones).
- `Malaka-v0.2.0-android-universal.apk` (universal `arm64-v8a`, `armeabi-v7a`, and `x86_64` build for older devices and emulators).

Malaka for Android uses the same Rust `malaka-core` engine via UniFFI (`malaka-ffi`), supports single-file `.mlk` v1/v2 encryption, decryption, header inspection, and "Open with Malaka" intents, saves outputs to `Downloads/Malaka/` (with Share / Export and optional SAF folder save), enforces `FLAG_SECURE` against screenshots, and strips `android.permission.INTERNET` and `SYSTEM_ALERT_WINDOW` from release builds.

Build the Android APKs locally from source (requires JDK 17, Android SDK/NDK 27, `cargo-ndk`, and Node):

```sh
./scripts/build-android-apk.sh
```

### Build from source with mise

Malaka pins its Rust toolchain and tooling in `mise.toml`:

```sh
mise install
mise exec -- cargo build --release --workspace
```

Run the CLI or desktop application directly from Cargo:

```sh
mise exec -- cargo run -p malaka-cli
mise exec -- cargo run -p malaka-desktop
```

## Usage

Encrypt a file, inspect the `.mlk` header, and decrypt it from the command line:

```sh
malaka-cli lock notes.txt
malaka-cli inspect notes.mlk
malaka-cli unlock notes.mlk
```

Launch the interactive terminal interface with zero arguments, or start the GPUI desktop window:

```sh
malaka-cli
malaka-desktop
```

## Semantic versioning

Malaka follows Semantic Versioning 2.0.0 (`MAJOR.MINOR.PATCH`, with pre-release identifiers such as `-beta.1`).

- `0.1.0` marks the first non-beta release. CLI flags, UI details, and packaging scripts may still change before `1.0.0`.
- Binary format versions increment independently in byte 4 of the `.mlk` header. Format version 1 and version 2 files stay readable across `0.x` and `1.x` updates.

## Open source license

Malaka is open source software licensed under `AGPL-3.0-only`. See [LICENSE](LICENSE) for full terms.

## Workspace layout

- `crates/malaka-core` contains format parsing, key derivation, and streaming AEAD encryption.
- `crates/malaka-cli` provides the CLI commands and `ratatui` terminal interface.
- `crates/malaka-desktop` implements the native `gpui-ce` desktop window.
- `crates/malaka-ffi` exposes `malaka-core` to mobile platforms through UniFFI bindings.
- `mobile/` contains the Expo (React Native) Android application and local Kotlin native module.

Further technical notes live in [concept.md](concept.md) and [KANBAN.md](KANBAN.md).
