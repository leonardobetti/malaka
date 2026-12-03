# Malaka — Concept, Architecture & Landing Page Brief

> Source-of-truth concept document for Malaka (`AGPL-3.0-only`), structured to drive messaging, technical accuracy, and visual direction for the separate Malaka landing page repository.

---

## 1. Proposal & Problem Statement

Encrypting a single file before storing it locally or uploading it to cloud storage (Google Drive, iCloud, Dropbox, S3) still forces users into an awkward choice:

- **Legacy desktop tools (e.g., ZuluCrypt):** Built around disk volumes, LUKS/VeraCrypt container jargon, and dated multi-step dialogs. Overkill when a user just wants to protect one PDF, key backup, or photo.
- **Virtual-drive vault tools (e.g., Cryptomator):** Require vault initialization, virtual filesystem drivers (FUSE / WinFsp / WebDAV), background mount management, and extra recovery/sync friction.

**Malaka's proposal:** Make strong, post-quantum-margin symmetric file encryption as immediate as picking a file and entering a passphrase. No virtual drives, no background daemons, no accounts, and zero network connectivity.

- **Locking `alice.png`** produces a single self-contained **`alice.mlk`** file (hiding the original file extension inside encrypted metadata) while leaving `alice.png` untouched.
- **Unlocking `alice.mlk`** immediately inspects the unencrypted header to show which key type protects it (**Passphrase**, or Release 2 **PIN** / **FIDO2 USB**), verifies every chunk, and restores **`alice.png`** (auto-suffixing to `alice (1).png` if a collision exists).

---

## 2. Target Users & Release Scope

### Primary Audience
- Privacy-conscious individuals encrypting sensitive documents, media, or backups before storing them on cloud drives or removable media.
- Developers and power users who want both a native, low-friction desktop GUI and a fast scriptable CLI / colorful TUI sharing identical cryptographic behavior.

### Phased Product Scope

| Release | Surfaces | Authentication | Scope |
| --- | --- | --- | --- |
| **Release 1 (Shipped)** | Native Desktop GUI (`malaka-desktop` on macOS, Linux, Windows) + Terminal TUI & CLI (`malaka-cli`) | Passphrase (`Argon2id`) | Single regular file up to `1 GiB` (streaming architecture supports raising later without breaking `.mlk` v1) |
| **Release 2 (Planned)** | Mobile apps (iOS & Android via **Expo / React Native** + UniFFI) | Passphrase + **FIDO2 USB (`hmac-secret`)** + **PIN** (header `auth_mode` reserved in v1) | Cross-device mobile unlock/lock + hardware key support |

---

## 3. Design & UX Approach

Malaka is built from a **Design Engineer** perspective—treating security clarity and error prevention as core UX problems rather than afterthoughts.

### Visual Direction (Desktop GUI & TUI)
- **Linear + ArtsCraftLauncher inspiration:** Dark-first surface hierarchy (`#0B0D11` canvas, `#13161D` elevated card, `#1A1E28` interactive surface, `1px` `#252A36` hairlines), crisp `4px` maximum corner radius, and solid Radix Blue (`#0090FF`, hover `#3B9EFF`) actions paired with semantic Emerald/Amber/Rose status tokens.
- **Bubble Tea–inspired Terminal UI:** When `malaka-cli` runs without subcommands, it launches a full-screen keyboard-driven `ratatui` TUI (`Tab` / arrows to switch **Encrypt | Decrypt | Inspect**, live directory picker filtered to **folders + `.mlk` files** in Decrypt/Inspect modes, `Ctrl+R` mask toggle, and animated progress gauge).

### Intentional Safety & Craft Mechanics
1. **Hidden original filename & extension:** `alice.png` locks to `alice.mlk`. Passive cloud/disk inspection sees only `.mlk` and cannot tell whether the payload is an image, spreadsheet, or key backup.
2. **Pre-unlock Key Type inspection:** Selecting an `.mlk` file in Decrypt mode (GUI, TUI, or `malaka-cli inspect`) reads only the 56-byte unencrypted header and displays the **Key Type** badge (`Passphrase`, `FIDO2-HMAC`, or `PIN`) before prompting for credentials.
3. **Interactive `zxcvbn` passphrase meter:** Updates live on every keystroke with a 4-segment bar, strength label, estimated offline crack time, and actionable improvement hints—warning clearly on weak passphrases without hard-blocking user agency.
4. **Original file never modified:** Malaka writes a new encrypted/decrypted copy and leaves the source file intact. Every completed operation displays an explicit **OK** modal confirming the output path and reminding the user that the original file remains in its folder.
5. **Zero silent overwrites:** Collisions auto-suffix deterministically (`alice (1).mlk`, `alice (1).png`).

---

## 4. System Architecture

Malaka uses a **single-core, thin-adapter** Cargo workspace architecture so cryptographic logic, `.mlk` framing, filename sanitization, and collision rules have **one source of truth**:

```text
+-------------------------------------------------------------------+
|                        USER-FACING SHELLS                         |
|                                                                   |
|  malaka-desktop (R1)       malaka-cli (R1)       Expo Mobile (R2) |
|  GPUI native GUI           ratatui TUI + clap    React Native     |
|  (macOS / Linux / Win)     subcommands           via UniFFI (R2)  |
+--------------+---------------------+--------------------+---------+
               |                     |                    |
               v                     v                    v
+-------------------------------------------------------------------+
|                      malaka-core (Pure Rust)                      |
|  #![forbid(unsafe_code)]                                          |
|  - format.rs:   56-byte .mlk v1 header, inspect, DoS bounds       |
|  - crypto.rs:   Zeroizing Passphrase/DerivedKey, Argon2id, nonces |
|  - stream.rs:   64 KiB XChaCha20-Poly1305, atomic 0600 temp files |
|  - naming.rs:   1 GiB guard, basename sanitization, auto-suffix   |
|  - strength.rs: zxcvbn interactive passphrase scoring             |
+-------------------------------------------------------------------+
```

### Why `malaka-core` + Native Shells (vs. Electron / Tauri)
- **Zero bundled browser runtime:** `malaka-desktop` renders directly on the GPU (`gpui-ce` / `wgpu`) with native OS file pickers and drag-and-drop, avoiding Chromium IPC/webview attack surface and multi-hundred-MB Electron bloat.
- **Zero network capability by construction:** Why we chose `gpui-ce` over upstream `gpui`—upstream `gpui 0.2.2` pulls `gpui_http_client`/`zed-reqwest`/`rustls`, which violates Malaka's strict offline `deny.toml` ban. `gpui-ce 0.3.0` builds cleanly with zero HTTP/TLS client crates in the graph.
- **Mobile-ready core:** `malaka-core` has zero UI dependencies and uses `64 MiB` Argon2id memory so Release 2 `malaka-ffi` (UniFFI -> Swift/Kotlin -> Expo) can run the exact same `.mlk` v1 engine on iOS and Android without changing the format.

---

## 5. Technology Stack

| Layer | Technology | Role |
| --- | --- | --- |
| **Core Language** | Rust (Edition 2024, MSRV 1.85, managed via `mise`) | Memory-safe systems core and binaries |
| **KDF** | `argon2` (`Argon2id v1.3`, `m=65536 KiB`, `t=3`, `p=4`) | Memory-hard passphrase key derivation |
| **AEAD Cipher** | `chacha20poly1305` (`XChaCha20-Poly1305`, 256-bit key, 192-bit nonce) | Authenticated stream encryption |
| **CSPRNG** | `rand_core` (`OsRng` / `getrandom`) | Per-file 128-bit `salt` and `nonce_prefix` |
| **Secret Hygiene** | `zeroize` (`Zeroizing<T>`) | Deterministic memory wiping on drop |
| **Strength Meter** | `zxcvbn` | Live passphrase entropy & feedback |
| **Desktop GUI** | `gpui-ce 0.3.0` + `gpui_ce_platform 0.3.0` | Native GPU-accelerated UI (macOS, Linux, Windows) |
| **CLI & TUI** | `clap` v4 + `rpassword` + `ratatui` + `crossterm` | Scriptable CLI + interactive colorful TUI |
| **Quality & Supply Chain** | `BeautifulRust` clippy lints, `proptest`, `cargo-deny`, `cargo-audit` | Static guarantees, property testing, zero-network & advisory checks |

---

## 6. `.mlk` v1 Cryptography & Format Summary

Full byte-level spec: [SPEC.md](SPEC.md).

1. **56-Byte Unencrypted Header (Little-Endian, bound as AEAD AAD):**
   - `magic` (`"MLK\0"`), `version` (`0x01`), `auth_mode` (`0x01` Passphrase; `0x02` FIDO2-HMAC and `0x03` PIN reserved), `kdf_id` (`0x01` Argon2id), `cipher_id` (`0x01` XChaCha20-Poly1305), Argon2 parameters (`65536 KiB`, `t=3`, `p=4`), `chunk_size` (`65536` bytes), 16-byte `salt`, 16-byte `nonce_prefix`.
2. **Post-Quantum Posture:**
   - 256-bit symmetric keys (`XChaCha20-Poly1305`) retain ~128 bits of effective security against Grover's quantum search algorithm, paired with memory-hard `Argon2id`.
3. **Per-Chunk Nonce Schedule:**
   - `nonce = nonce_prefix[0..16] || le64(chunk_index | (is_final << 63))`
   - Chunk `0` encrypts `u16_le(len) || basename_utf8`.
   - Chunks `1..N` encrypt payload slices (`N = 1` empty final chunk even for 0-byte files).
   - Binding `header[0..56]` as AAD on every chunk and `chunk_index` + `is_final` into the nonce prevents header tampering, chunk reordering, duplication, truncation, and trailing-byte injection.

---

## 7. Threat Model & Security Controls

Full threat model: [SECURITY.md](SECURITY.md).

### Enforced Guarantees
- **Offline & Zero Network by Policy:** `deny.toml` fails CI if `reqwest`, `hyper`, `ureq`, `rustls`, `native-tls`, `openssl`, `tokio-tungstenite`, or HTTP server crates enter the dependency graph.
- **No `unsafe` in Core or CLI:** `#![forbid(unsafe_code)]` at crate root of `malaka-core` and `malaka-cli`.
- **Memory & Buffer Discipline:** `Passphrase`, `DerivedKey`, and chunk buffers wrap `zeroize::Zeroizing<T>` with redacted `Debug` formatting. Encryption reads directly from the bounded file handle (no `BufReader` copy), decryption writes directly to the temp file handle (no `BufWriter` copy), and TUI/GUI inputs avoid unzeroized frame copies while masked.
- **Atomic & Symlink-Safe I/O:** Outputs write to an exclusive (`create_new(true)` / `0600` on Unix) sibling temp file guarded by an RAII cleanup drop guard (plus thread `JoinHandle` cleanup on GUI/TUI exit) and commit atomically via `hard_link`.
- **Hostile Input & DoS Defenses:** Untrusted `.mlk` headers validate KDF/chunk bounds (`1024 <= chunk_size <= 16 MiB`, `m_kib <= 1 GiB`) before memory allocation or KDF execution. Decrypted Chunk 0 basenames (and encrypted inputs pre-KDF) reject path separators, NUL/control characters, `.` / `..`, drive prefixes, and Windows reserved device names (`CON`, `AUX`, `NUL`, `PRN`, `COM1`–`9`, `LPT1`–`9`).

### Explicit Non-Goals (Honest Boundaries)
- Does **not** protect against an already-compromised host (rootkits, keyloggers, active RAM scraping while unlocked).
- Cannot wipe OS swap/hibernation pages or transient UI toolkit glyph/IME caches when a passphrase is revealed.
- Does **not** hide approximate file size or filesystem timestamps (`mtime`/`ctime`).
- Zero-knowledge with **no key recovery**: a forgotten passphrase cannot be recovered.
- Leaves the original plaintext file intact (does not attempt SSD file shredding); managing/deleting the original remains the user's choice.

---

## 8. Key Advantages (Landing Page Messaging Pillars)

1. **Single-File Simplicity (`alice.png` -> `alice.mlk`):** No vaults to initialize, no virtual drive drivers to install, no mounted folders to babysit.
2. **Verifiably Offline:** Not just a marketing claim—enforced at compile/CI time via `deny.toml` banning all HTTP/TLS/network crates.
3. **Post-Quantum Symmetric Margin:** 256-bit `XChaCha20-Poly1305` + `Argon2id` + hidden original filename & extension.
4. **Identical Core Everywhere:** Native GPUI desktop app (`macOS`, `Linux`, `Windows`), colorful `ratatui` TUI + fast `malaka-cli`, and shared `.mlk` v1 format ready for Release 2 mobile & FIDO2 hardware keys.
5. **Open Source (`AGPL-3.0-only`) & Auditable:** Published binary spec ([SPEC.md](SPEC.md)), golden test vectors, property tests, and documented threat model ([SECURITY.md](SECURITY.md)).

---

## 9. Distribution Channels (Landing Page CTAs)

- **Shell Installer (Linux & macOS):**
  ```sh
  curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh
  # Or include the desktop app (.AppImage on Linux, Malaka.app on macOS):
  curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --with-desktop
  ```
- **Homebrew (`malaka-cli`):**
  ```sh
  brew install leonardobetti/tap/malaka-cli
  ```
- **Linux Desktop (`.AppImage`):** `Malaka-<version>-x86_64.AppImage` (verified with `SHA256SUMS.txt`)
- **macOS & Windows Desktop:** `Malaka-<version>-<arch>-apple-darwin.app.tar.gz` and `malaka-desktop-<version>-x86_64-pc-windows-msvc.zip`
- **From Source:** `mise exec -- cargo build --release --workspace`
