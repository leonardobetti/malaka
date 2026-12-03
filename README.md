# Malaka

**Offline, single-file encryption (`AGPL-3.0-only`) with zero network code, zero virtual drives, and zero external runtime binaries.**

Malaka encrypts and decrypts individual files up to `1 GiB` into self-contained `.mlk` containers using `Argon2id` + chunked `XChaCha20-Poly1305`. It ships as a native desktop application (`malaka-desktop`, built with GPUI) and a terminal interface (`malaka-cli`, featuring both an interactive `ratatui` TUI and scriptable subcommands).

---

## Why Malaka

| Tool | Tradeoff | Malaka's Approach |
| --- | --- | --- |
| **ZuluCrypt** | Dated, jargon-heavy volume/container dialogs | Single-window workflow: pick a file, enter a passphrase, lock or unlock |
| **Cryptomator** | Virtual drives, FUSE/WinFsp/WebDAV mounts, vault ceremony | No mounts or background daemons; locks `alice.png` directly to `alice.mlk` |

Key UX and safety guarantees:

- **Hidden original filename & extension:** `alice.png` locks to `alice.mlk`; the original basename (`alice.png`) is encrypted inside Chunk 0 and restored on unlock.
- **Original file stays untouched:** Locking and unlocking write to an exclusive sibling temp file (`0600` on Unix) and never modify or delete the source file.
- **No silent overwrites:** Collisions auto-suffix deterministically (`alice (1).mlk`, `alice (1).png`).
- **Pre-unlock Key Type inspection:** `inspect` and the desktop/TUI unlock views parse the unencrypted 56-byte `.mlk` header immediately to display the key mode (`Passphrase`, or Release 2-reserved `FIDO2 USB` / `PIN`) before prompting for credentials.

---

## Installation

### Shell Installer (Linux & macOS)

Install `malaka-cli` into `~/.local/bin` (or `$MALAKA_INSTALL_DIR`):

```sh
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh
```

Include `malaka-desktop` (`.AppImage` on Linux `x86_64`, `Malaka.app` on macOS) or customize version/prefix:

```sh
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --with-desktop
curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --version v0.1.0 --prefix /usr/local/bin
```

### Homebrew (`malaka-cli`)

```sh
brew install leonardobetti/tap/malaka-cli
```

The formula source lives at [packaging/homebrew/malaka-cli.rb](packaging/homebrew/malaka-cli.rb).

### Linux `.AppImage` (`malaka-desktop`)

Download `Malaka-<tag>-x86_64.AppImage` from [GitHub Releases](https://github.com/leonardobetti/malaka/releases), verify against `SHA256SUMS.txt`, and run:

```sh
chmod +x Malaka-*-x86_64.AppImage
./Malaka-*-x86_64.AppImage
```

To build the `.AppImage` locally (requires `appimagetool` or network access to fetch it):

```sh
./scripts/build-appimage.sh
```

Desktop integration files are in [packaging/linux/malaka-desktop.desktop](packaging/linux/malaka-desktop.desktop) and [packaging/linux/malaka-desktop.svg](packaging/linux/malaka-desktop.svg).

### From Source (`mise` + `cargo`)

On Linux, install the GPUI system libraries first when building `malaka-desktop`:

```sh
sudo apt-get install -y pkg-config libxkbcommon-dev libxkbcommon-x11-dev \
  libfontconfig1-dev libfreetype-dev libxcb1-dev libxcb-xkb-dev libwayland-dev
```

Build the workspace or install the CLI with [mise](https://mise.jdx.dev/):

```sh
mise exec -- cargo build --release --workspace
mise exec -- cargo install --path crates/malaka-cli
```

---

## Usage

### Desktop GUI (`malaka-desktop`)

Launch `malaka-desktop` and drop a file onto the window (or click **Select File**):

- Selecting a regular file switches to **Encrypt**, previews the output filename, and displays a live 4-segment `zxcvbn` passphrase strength meter.
- Selecting an `.mlk` file switches to **Decrypt** and displays the detected **Key Type** badge (`Passphrase`, `PIN`, or `FIDO2 USB`).
- Progress can be cancelled mid-flight (cleaning up the temp file), and completion requires dismissing the **OK** modal confirming the original file was left untouched.

### CLI & Interactive TUI (`malaka-cli`)

Run with no arguments (or `malaka-cli tui`) for the interactive `ratatui` TUI:

```sh
malaka-cli
```

Or use scriptable subcommands directly:

```sh
# Encrypt a file (prompts passphrase twice with echo disabled)
malaka-cli lock alice.png

# Inspect .mlk v1 header metadata without a passphrase (supports --json)
malaka-cli inspect alice.mlk
malaka-cli inspect --json alice.mlk

# Decrypt back to the original filename (leaves alice.mlk untouched)
malaka-cli unlock alice.mlk
```

For automated scripts and tests, `lock` and `unlock` also accept `--passphrase-stdin` (documenting the standard shell-pipeline exposure tradeoff).

### Demo Recording (`VHS`)

The reproducible [docs/demo.tape](docs/demo.tape) script records `lock`, `inspect`, `unlock`, and the `malaka-cli` TUI using [VHS](https://github.com/charmbracelet/vhs):

```sh
vhs docs/demo.tape
```

---

## Security & `.mlk` v1 Architecture

Malaka is built to keep cryptographic guarantees verifiable in code and CI rather than prose:

- **`.mlk` v1 Format ([SPEC.md](SPEC.md)):**
  - Fixed 56-byte little-endian header (`magic = "MLK\0"`, `version = 1`, `auth_mode`, `kdf_id`, `cipher_id`, `Argon2id` parameters `m = 65536 KiB`, `t = 3`, `p = 4`, `chunk_size = 65536`, 16-byte OS CSPRNG `salt`, 16-byte `nonce_prefix`).
  - Every chunk uses `XChaCha20-Poly1305` (256-bit key, 192-bit nonce) with the full 56-byte header bound as AAD and `nonce_prefix || le64(chunk_index | (is_final << 63))` to detect header tampering, reordering, duplication, and truncation (including 0-byte files).
  - Chunk 0 encrypts `u16_le(len) || basename_utf8`; decrypted basenames undergo strict path-traversal and reserved-device-name validation before file creation.
- **Memory & Code Hygiene ([SECURITY.md](SECURITY.md)):**
  - `#![forbid(unsafe_code)]` enforced in `malaka-core` and `malaka-cli`.
  - Passphrases, 256-bit derived keys, and plaintext chunk buffers are wrapped in `zeroize::Zeroizing<T>` and implement redacted `Debug` formatting.
- **Supply-Chain & Zero-Network Gate ([deny.toml](deny.toml)):**
  - CI enforces `cargo deny check` (banning networking/HTTP/TLS/WebSocket crates such as `reqwest`, `hyper`, `ureq`, `rustls`, and `openssl`, and restricting sources to `crates.io`) alongside `cargo audit`.

---

## Repository Layout

```text
malaka/
├── crates/
│   ├── malaka-core/       # Pure Rust .mlk v1 format, Argon2id + XChaCha20-Poly1305, naming, zxcvbn
│   ├── malaka-cli/        # Interactive ratatui TUI + clap CLI (lock, unlock, inspect)
│   └── malaka-desktop/    # Native GPUI desktop application
├── packaging/
│   ├── homebrew/          # Homebrew formula (malaka-cli.rb)
│   └── linux/             # Desktop entry (.desktop) and SVG icon
├── scripts/               # POSIX install.sh and Linux AppImage builder
├── docs/                  # VHS demo script (demo.tape)
├── SPEC.md                # .mlk v1 binary format specification
└── SECURITY.md            # Threat model and vulnerability disclosure policy
```

## License

Licensed under the **GNU Affero General Public License v3.0** ([LICENSE](LICENSE)).
