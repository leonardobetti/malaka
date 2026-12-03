# Malaka — Product Requirements & Implementation Plan

## 1. Goal & Product Positioning

Malaka is an open-source (`AGPL-3.0`), 100% offline file encryption and decryption tool for privacy-conscious users who want to protect local files or encrypt files before uploading to cloud storage.

### Why Malaka (vs. ZuluCrypt & Cryptomator)

- **vs. ZuluCrypt:** Replaces dated, jargon-heavy volume/container workflows with an immediate, modern, craft-focused UI.
- **vs. Cryptomator:** Eliminates virtual drives, FUSE/WinFsp/WebDAV mount friction, and vault ceremony. Pick a file, lock or unlock it, done.
- **Design Craft:** Designed as a flagship Design Engineer / AI Product Designer portfolio piece—native GPUI desktop app + a colorful, Bubble Tea–inspired Rust TUI (`ratatui`), keyboard-first flows, clear visual hierarchy, and zero-ambiguity feedback. *(A marketing landing page will live in a separate repository to keep this repo strictly offline with zero web code.)*

The smallest end-to-end outcome for Release 1: pick a single file in a native desktop GUI (or interactive TUI / CLI), enter a passphrase, produce an encrypted `.mlk` copy with its original extension hidden, or unlock an `.mlk` file (immediately displaying which key type protects it) back to its original filename and bytes, while leaving the original file untouched and confirming completion with an explicit **OK** dialog.

---

## 2. Locked Parameters & Hard Constraints

| Parameter | Decision |
| --- | --- |
| License | `AGPL-3.0` |
| Network & Telemetry | Zero network calls, zero telemetry, zero update pings, no web app |
| Runtime Dependencies | Zero external system binaries (no GPG, no OpenSSL). Self-contained compiled binaries only |
| Crypto Policy | Audited open-source Rust crates only (`argon2`, `chacha20poly1305`, `rand_core`/`getrandom`, `zeroize`, `zxcvbn`). No proprietary standards, no custom crypto primitives |
| Post-Quantum Posture | 256-bit symmetric AEAD (`XChaCha20-Poly1305`) + memory-hard `Argon2id` KDF (128-bit effective post-quantum security against Grover's algorithm) |
| Release 1 Targets | Desktop GUI (**macOS, Linux, Windows**) + CLI (`malaka-cli`) |
| Release 2 Targets | Mobile (**Android, iOS**) via **Expo (React Native)** calling `malaka-core` through **UniFFI**, plus **FIDO2 USB (`hmac-secret`)** and **PIN** auth modes |
| Release 1 Auth | Passphrase only (zero-knowledge, no recovery). Interactive strength meter (`zxcvbn`) with visual feedback and actionable hints; warns on weak passphrases without hard-blocking |
| File Scope | Single file per operation. Folders rejected with a clear message in v1 |
| Max File Size | `1 GiB` (`1,073,741,824` bytes) enforced before KDF/I/O; streaming chunked architecture allows raising this later without changing `.mlk` format |
| Output Extension & Naming | `alice.png` -> `alice.mlk` (original filename + extension encrypted inside `.mlk` metadata; restored on unlock) |
| Original File Policy | Original file is **never** modified or deleted. Completion modal explicitly notifies the user that the original file remains in the folder and requires clicking **OK** |
| Collision Policy | Never overwrite existing files. Auto-suffix deterministically (`alice (1).mlk`, `alice (2).mlk`, or on unlock `alice (1).png`) |
| Atomicity | Write to a sibling temp file and atomically rename on success. Errors or cancellation delete the temp file |

### Explicit Non-Goals (Release 1)

- No web application or browser extension
- No cloud storage integrations or sync
- No folder/batch encryption or archive compression
- No key recovery, password manager, or account system
- No FIDO2 hardware key or PIN unlock (reserved in `.mlk` header `auth_mode`, built in Release 2)

---

## 3. Architecture & Module Boundaries

One Rust Cargo workspace owns all core logic. Every UI surface is a thin adapter that calls `malaka-core` without duplicating crypto, naming, or validation rules.

```text
malaka/
├── Cargo.toml                  # Rust workspace root
├── LICENSE                     # AGPL-3.0
├── PRD.md                      # This document
├── crates/
│   ├── malaka-core/            # Pure Rust: crypto, .mlk format, streaming I/O, zxcvbn, auto-suffix
│   ├── malaka-cli/             # Thin Rust CLI (clap v4 + rpassword) sharing malaka-core
│   ├── malaka-desktop/         # Native GPUI desktop app (macOS, Linux, Windows)
│   └── malaka-ffi/             # (Release 2) UniFFI bindings over malaka-core for mobile
└── mobile/                     # (Release 2) Expo (React Native) Android & iOS app
```

### Ownership Rules

- **`malaka-core`** owns: `.mlk` header encoding/decoding, Argon2id key derivation, chunked XChaCha20-Poly1305 streaming, encrypted metadata block, 1 GiB size guard, directory rejection, collision-safe auto-suffix path resolution, atomic temp-file commit, passphrase strength scoring, progress/cancellation trait hooks, and `zeroize` cleanup of keys and passphrases.
- **`malaka-cli`** owns: both a **colorful, keyboard-navigated interactive TUI** (Bubble Tea–inspired, built with `ratatui` + `crossterm` when launched interactively) and fast scriptable subcommands (`malaka lock <file>`, `malaka unlock <file>`, `malaka inspect <file>` via `clap` v4 + `rpassword`). `inspect` displays `.mlk` header details including key type (`Passphrase`, `FIDO2`, or `PIN`). Zero crypto logic.
- **`malaka-desktop`** owns: GPUI window/views, native OS file picker + drag-and-drop, explicit Lock / Decrypt flow with automatic `.mlk` header inspection (displaying the detected **Key Type**: `Passphrase`, `PIN`, or `FIDO2 USB`), interactive passphrase strength meter UI, keyboard-first navigation (`Enter` / `Esc`), background worker thread dispatch, cancel button, and mandatory **OK** completion dialog. Zero crypto logic.

---

## 4. `.mlk` Binary Format Specification (v1)

All multi-byte integers are **little-endian**.

### 4.1 Unencrypted Header (Fixed 56 bytes, authenticated as AAD)

| Offset | Size | Field | Value (v1) |
| --- | --- | --- | --- |
| 0 | 4 | `magic` | `b"MLK\0"` (`0x4D 0x4C 0x4B 0x00`) |
| 4 | 1 | `version` | `0x01` |
| 5 | 1 | `auth_mode` | `0x01` = Passphrase (`0x02` = FIDO2-HMAC, `0x03` = PIN reserved for R2) |
| 6 | 1 | `kdf_id` | `0x01` = Argon2id |
| 7 | 1 | `cipher_id` | `0x01` = XChaCha20-Poly1305 |
| 8 | 4 | `argon2_m_kib` | `65536` (64 MiB — safe on both desktop and mobile) |
| 12 | 4 | `argon2_t_cost` | `3` iterations |
| 16 | 4 | `argon2_p_cost` | `4` lanes |
| 20 | 4 | `chunk_size` | `65536` (64 KiB plaintext chunks) |
| 24 | 16 | `salt` | CSPRNG 128-bit salt |
| 40 | 16 | `nonce_prefix` | CSPRNG 128-bit prefix (combined with 64-bit chunk counter + final flag to form 192-bit XChaCha20 nonce) |

### 4.2 Per-Chunk Nonce & AAD Construction

- For chunk index `i` (`u64`, starting at `0` for metadata block, `1..N` for file payload chunks):
  - 24-byte XChaCha20 nonce = `nonce_prefix[0..16] || (i as u64 with MSB set to 1 iff is_final_chunk)`.
  - AAD = full 56-byte header.
- Prevents header tampering, chunk reordering, chunk duplication, and stream truncation.

### 4.3 Encrypted Stream Layout

1. **Chunk 0 (Encrypted Metadata Block):**
   - Plaintext: `filename_len (u16) || original_filename_utf8 (bytes)` (basename only, e.g., `alice.png`; path traversal segments rejected on decode).
   - Stored as `ciphertext_len (u32) || ciphertext_with_16B_poly1305_tag`.
2. **Chunks 1..N (Encrypted File Payload):**
   - Each chunk encrypts up to `chunk_size` (64 KiB) plaintext bytes.
   - Final chunk sets the `is_final_chunk` MSB flag in the nonce.
   - A 0-byte file still produces 1 empty final payload chunk so truncation is always detectable.

---

## 5. Security Best Practices

Every security control below is enforced in code or CI—never left as prose.

- **Zero `unsafe` in core & CLI:** `#![forbid(unsafe_code)]` at crate root of `malaka-core` and `malaka-cli`.
- **Memory zeroization:** Wrap passphrases, derived 256-bit keys, and per-chunk plaintext buffers in `zeroize::Zeroizing<T>` so secrets are wiped deterministically on drop (including error/cancel paths).
- **No secret leakage:** Custom `Debug` implementations on secret types (redacted); passphrases, raw keys, and decrypted bytes must never appear in errors, logs, or panic messages.
- **OS CSPRNG only:** Generate salts and nonce prefixes exclusively via `getrandom` / `rand_core::OsRng`. Never reuse nonces.
- **Authenticated header & stream integrity:** Bind the full 56-byte header as AEAD AAD on every chunk; encode chunk index + `is_final` flag in the 192-bit nonce to prevent reordering, duplication, or truncation.
- **Hostile-input & path-traversal defense:** When decrypting chunk 0 metadata, reject any filename containing path separators (`/`, `\`), NUL bytes, `..`, drive letters, or reserved OS device names (`CON`, `NUL`, etc. on Windows). Only a safe basename is allowed.
- **Restrictive temp files & symlink safety:** Create sibling temp files with restrictive permissions (`0600` on Unix) and `O_CREAT | O_EXCL` (`create_new(true)`), never following symlinks, and delete the temp file automatically via RAII drop guard on any error or cancellation.
- **Supply-chain & zero-network gate:** Enforce `cargo deny` (banning networking crates like `reqwest`, `hyper`, `ureq`, `tokio-tungstenite`, checking licenses) and `cargo audit` (advisory DB) in CI.
- **Honest Threat Model (`SECURITY.md`):** Document both guarantees (at-rest confidentiality, tamper/truncation detection, hidden extension) and non-goals (compromised host/keylogger, file-size side channel, forgotten passphrases).

---

## 6. Cargo Cache & Disk Hygiene

Rust `target/` directories can easily grow to 5–20+ GB (especially with GPUI and cross-target builds). Enforce these rules from Phase 0:

- **Trim dev debug info in workspace `Cargo.toml`:**
  - `[profile.dev] debug = "line-tables-only"` (keeps useful backtraces at a fraction of full DWARF size)
  - `[profile.dev.package."*"] debug = 0` (dependencies rarely need debug symbols; cuts `target/` size dramatically)
  - `[profile.release] lto = "thin"`, `strip = "symbols"`, `codegen-units = 1`
- **Routine pruning:** Use `cargo-sweep` (`cargo sweep --time 7` or `cargo sweep --installed`) to remove stale build artifacts without wiping active incremental builds, and run `cargo clean` after completing each phase milestone.
- **Git hygiene:** `.gitignore` excludes `/target`, `*.tmp`, and scratch `.mlk` test outputs.

---

## 7. UX Flow & Visual Direction (Desktop GUI — Release 1)

- **Visual Direction:** Inspired by **Linear** (refined dark-first hierarchy, crisp 1px hairlines, tight intentional spacing, restrained high-contrast accent, keyboard-first precision) and **ArtsCraftLauncher** (crafted native desktop warmth, tactile status indicators, clean card/panel framing).

1. **Launch / Idle State:** Clean single-window view with clear **Encrypt** / **Decrypt** affordance, a primary **Select File** button, and drag-and-drop onto the window. Keyboard-first (`Enter` to confirm, `Esc` to cancel/back).
2. **File Selected:**
   - If folder: show inline error ("Folders are not supported yet. Please select a single file.").
   - If > 1 GiB: show inline error ("File exceeds the 1 GiB limit.").
   - If `.mlk` (verified via magic bytes `MLK\0`): enter **Decrypt** mode, immediately parse the 56-byte header, and display a prominent **Key Type badge** showing how the file was locked (**Passphrase**, **PIN**, or **FIDO2 USB**). If a Release 2 key type (`PIN` or `FIDO2`) is detected in Release 1, clearly state that this key type is not yet supported in v1.
   - Otherwise: enter **Encrypt** mode and preview output filename (e.g., `alice.mlk` or `alice (1).mlk`).
3. **Passphrase Entry:**
   - **Encrypt mode:** Passphrase input (masked + show/hide toggle), Confirm Passphrase input, and an **interactive strength meter** (4-segment color bar, strength label, estimated crack time, and live actionable feedback from `zxcvbn`). Weak passphrases show a clear amber warning but do not hard-block.
   - **Decrypt mode:** Shows the detected **Key Type** (`Passphrase` in R1) alongside a single passphrase input (masked + show/hide toggle).
4. **Processing State:** Non-blocking progress bar (bytes processed / total + stage label: "Deriving key..." -> "Encrypting..." / "Decrypting...") with a working **Cancel** button that aborts cleanly and deletes the temp file.
5. **Mandatory Completion Modal:**
   - Displays success status and exact output file path.
   - Explicitly states: *"The original file was left untouched in its folder."*
   - Requires the user to click **OK** (or press `Enter`) before returning to idle.

---

## 8. Implementation Phases (Verifiable Units)

Execution follows `principle-sequence-verifiable-units` and `principle-prove-it-works`, with Rust style and lints enforced by **BeautifulRust** (`rust-best-practices`, `rust-review`, `clippy.toml`, and `[workspace.lints]`). No phase starts until the previous phase passes its unit, live, and performance checks.

### Dependency Graph

```text
Phase 0 (Repo, Workspace, BeautifulRust Lints, Security & Cache Policy)
  └── Phase 1 (malaka-core: .mlk format, crypto, streaming, naming, zxcvbn)
        ├── Phase 2 (malaka-cli: thin CLI + cross-verification harness)
        └── Phase 3 (malaka-desktop: GPUI app, interactive strength meter, modal)
              └── Phase 4 (Release 1 Hardening: cross-OS builds, security audit, packaging)
                    └── Phase 5 (Release 2: malaka-ffi UniFFI + Expo Mobile + FIDO2/PIN)
```

---

### Phase 0 — Workspace, BeautifulRust Lints & Policy Scaffold
- **Depends on:** None
- **Files:** `Cargo.toml`, `clippy.toml`, `deny.toml`, `LICENSE` (AGPL-3.0), `.gitignore`, `crates/malaka-core/Cargo.toml`, `crates/malaka-cli/Cargo.toml`, `crates/malaka-desktop/Cargo.toml`
- **One change:** Initialize Rust workspace skeleton with AGPL-3.0 license, `BeautifulRust` `clippy.toml` + `[workspace.lints]`, Cargo cache-hygiene profiles (`debug = "line-tables-only"`, `debug = 0` for deps), and `deny.toml` banning networking crates.
- **Verification:**
  - [ ] **Unit:** `cargo check --workspace` and `cargo clippy --workspace --all-targets` succeed with zero warnings.
  - [ ] **Live:** `cargo tree` and `cargo deny check` confirm zero networking crates in the dependency graph.
  - [ ] **Perf:** Record initial `du -sh target/` baseline.

---

### Phase 1 — `malaka-core` (Crypto, `.mlk` v1 Format, Streaming, Naming, Spec & Fuzzing)
- **Depends on:** Phase 0
- **Files:** `SPEC.md`, `crates/malaka-core/src/{lib.rs, format.rs, crypto.rs, stream.rs, naming.rs, strength.rs, error.rs}`, `crates/malaka-core/tests/*`, `fuzz/`
- **One change:** Implement full `.mlk` v1 encrypt/decrypt/inspect engine with Argon2id + chunked XChaCha20-Poly1305, encrypted filename metadata, `inspect_header()` returning `AuthMode` (`Passphrase` / `Fido2` / `Pin`), 1 GiB cap, directory rejection, collision-safe auto-suffix, atomic `0600` temp-file commit, cancellation token, `zeroize` secret cleanup, `zxcvbn` strength scoring, plus `SPEC.md` with golden test vectors, `proptest` property tests, and `cargo-fuzz` parser harness.
- **Verification:**
  - [ ] **Unit:** Round-trip + `proptest` tests across 0-byte, 1-byte, 64 KiB boundary, arbitrary sizes, and unicode filenames; tamper tests (flipped header/ciphertext byte, truncated stream, reordered chunks, wrong passphrase); collision auto-suffix tests (`alice.mlk` -> `alice (1).mlk`); path-traversal filename rejection test; >1 GiB guard test; `inspect_header()` key-type detection test.
  - [ ] **Live:** Committed golden `.mlk` test vectors decrypt identically on every run; short `cargo-fuzz` smoke run against `.mlk` header/stream parser completes with zero panics.

---

### Phase 2 — `malaka-cli` (Colorful TUI + Blazing-Fast CLI)
- **Depends on:** Phase 1
- **Files:** `crates/malaka-cli/src/{main.rs, cli.rs, prompt.rs, tui/*}`
- **One change:** Build `malaka-cli` on top of `malaka-core` with two modes:
  1. **Interactive colorful TUI (`ratatui` + `crossterm`, Bubble Tea–inspired):** full keyboard navigation (`↑`/`↓`, `Tab`, `Enter`, `Esc`), file selection, detected Key Type badge on `.mlk` files, live colorful `zxcvbn` strength meter, animated progress bar, and explicit completion screen.
  2. **Scriptable CLI subcommands (`clap` v4 + `rpassword`):** `malaka lock <file>`, `malaka unlock <file>`, `malaka inspect <file>` (prints version, key type `Passphrase`/`FIDO2`/`PIN`, KDF, cipher, chunk size).
- **Verification:**
  - [ ] **Unit:** CLI argument parsing, `inspect` output formatting for all `AuthMode` variants, TUI state transitions, and exit-code tests (wrong passphrase, missing file, folder input, oversized file).
  - [ ] **Live:** End-to-end shell script runs `malaka lock alice.png` -> confirms `alice.mlk` created and `alice.png` untouched -> `malaka inspect alice.mlk` reports `Key Type: Passphrase` -> `malaka unlock alice.mlk` creates `alice (1).png` with identical SHA-256 -> interactive TUI smoke run verifies keyboard navigation and rendering.

---

### Phase 3 — `malaka-desktop` (GPUI Native GUI — Release 1)
- **Depends on:** Phase 1 (and Phase 2 for cross-compatibility testing)
- **Files:** `crates/malaka-desktop/src/{main.rs, app.rs, views/*, worker.rs}`
- **One change:** Build native GPUI desktop app with craft-focused visual design, Encrypt/Decrypt flow, file picker + drag-and-drop, immediate `.mlk` header inspection displaying the **Key Type** (`Passphrase` / `PIN` / `FIDO2 USB`), interactive `zxcvbn` passphrase strength meter, keyboard-first shortcuts, non-blocking progress + cancel, and mandatory **OK** completion modal noting the original file remains untouched.
- **Verification:**
  - [ ] **Unit:** UI state-machine tests (idle -> selected -> key-type badge shown -> running -> completed/error -> idle; cancel transition; mismatch passphrase guard).
  - [ ] **Live:** Launch real GPUI binary, pick `alice.png`, observe strength meter update live, lock to `alice.mlk`, verify completion modal requires **OK**, then select Decrypt -> pick `alice.mlk` -> verify `Passphrase` key type badge appears before entry -> unlock via both GUI and `malaka-cli` to prove 100% cross-compatibility, verify original file untouched.
  - [ ] **Responsiveness:** Main UI thread stays fluid during Argon2id + large-file encryption; Cancel aborts cleanly and removes the temp file.

---

### Phase 4 — Release 1 Hardening, Security Docs & Cross-Platform Packaging
- **Depends on:** Phase 2, Phase 3
- **Files:** `.github/workflows/{ci.yml,release.yml}`, `scripts/{install.sh,build-appimage.sh}`, `packaging/homebrew/malaka-cli.rb`, `packaging/linux/malaka-desktop.{desktop,svg}`, `README.md` (with GUI + TUI/CLI demo GIF guide), `SECURITY.md`
- **One change:** Cross-platform CI & release builds for macOS, Linux (including `.AppImage` for `malaka-desktop`), and Windows; `curl | sh` installer script (`install.sh`); Homebrew formula (`malaka-cli.rb`) for `malaka-cli`; CI enforcement of `cargo audit` + `cargo deny` (zero network crates); honest threat model in `SECURITY.md`; and portfolio-ready `README.md`.
- **Verification:**
  - [ ] **Unit:** `cargo test --workspace --release` and `cargo clippy --workspace --all-targets` green on Linux, macOS, and Windows.
  - [ ] **Live:** Built artifact on each OS runs offline (network disabled) and passes lock/inspect/unlock round-trip; `cargo deny check` and `cargo audit` pass cleanly in CI.

---

### Phase 5 — Release 2 Kickoff (Mobile Expo + UniFFI + FIDO2/PIN)
- **Depends on:** Release 1 shipped
- **Scope (high-level, to be grilled into its own detailed plan after R1):**
  - `crates/malaka-ffi`: UniFFI bindings exposing `malaka-core` to Swift (iOS) and Kotlin (Android).
  - `mobile/`: Expo (React Native) app with native document picker and matching UX flow.
  - `.mlk` auth extensions: `auth_mode = 0x02` (FIDO2 USB `hmac-secret`) and `auth_mode = 0x03` (PIN), backward-compatible with v1 passphrase `.mlk` files.

---

## 9. Open Items / To Validate Before Coding Phase 3

- **GPUI version & Linux/Windows packaging:** Before Phase 3, run a minimal GPUI hello-window prototype (per pstack `playbooks/prototype.md`) to pin the exact `gpui` crate version and confirm native file picker (`rfd` or GPUI's built-in prompt) works cleanly on Linux, macOS, and Windows.
