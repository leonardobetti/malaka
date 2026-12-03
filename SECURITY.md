# Security Policy & Threat Model

Malaka is an offline, single-file encryption tool (`AGPL-3.0-only`) designed to protect individual files at rest with zero network connectivity, zero telemetry, and zero external runtime binaries.

This document states both what Malaka guarantees and what it explicitly does **not** protect against.

---

## 1. Security Guarantees

Assuming an uncompromised host at the time of encryption/decryption and a strong user passphrase:

### 1.1 At-Rest Confidentiality (Local Disk, Backups & Cloud Storage)
- **Cipher & Key Derivation:** File contents and original filenames are encrypted using `XChaCha20-Poly1305` (256-bit key, 192-bit nonce) with a key derived from the passphrase via `Argon2id` (`m = 65536 KiB`, `t = 3`, `p = 4`) and a fresh 128-bit OS CSPRNG salt (`getrandom` / `OsRng`).
- **Hidden Original Filename & Extension:** Locking `alice.png` produces `alice.mlk`. The original basename and extension (`alice.png`) are stored inside encrypted Chunk 0 rather than in the plaintext header or outer filename, preventing passive storage inspection from identifying the original file type or extension.
- **Post-Quantum Margin:** Using a 256-bit symmetric AEAD (`XChaCha20-Poly1305`) alongside memory-hard `Argon2id` preserves ~128 bits of effective security against Grover's quantum search algorithm.

### 1.2 Header, Chunk & Stream Integrity
- **Header Authentication:** All 56 raw bytes of the `.mlk` v1 header are bound as Additional Authenticated Data (AAD) on every AEAD chunk. Any modification to `magic`, `version`, `auth_mode`, `kdf_id`, `cipher_id`, KDF parameters, `chunk_size`, `salt`, or `nonce_prefix` invalidates decryption.
- **Tamper, Reorder, Duplication & Truncation Detection:** Each chunk derives a unique 192-bit nonce from `nonce_prefix || le64(chunk_index | (is_final << 63))`. Even a 0-byte file emits one empty final payload chunk (`is_final = 1`). Bit-flips, chunk reordering, chunk duplication, stream truncation, or trailing garbage cause Poly1305 verification failure and abort decryption before any output file is committed.

### 1.3 Memory Safety & Secret Hygiene
- **Zero `unsafe` in Core & CLI:** `malaka-core` and `malaka-cli` enforce `#![forbid(unsafe_code)]`.
- **Deterministic Zeroization:** Passphrases, 256-bit derived keys, and per-chunk plaintext buffers are wrapped in `zeroize::Zeroizing<T>` so secrets are overwritten in memory on drop, including on error and cancellation paths.
- **No Secret Leakage:** Secret types implement redacted `Debug` formatting; passphrases, raw keys, and plaintext bytes are not included in errors, logs, or panic payloads.

### 1.4 Strictly Offline & Zero Telemetry
- Malaka performs zero network calls, update checks, or analytics.
- The workspace `deny.toml` enforces a compile/CI ban on networking, HTTP, TLS, and WebSocket crates (`reqwest`, `hyper`, `ureq`, `curl`, `surf`, `attohttpc`, `rustls`, `native-tls`, `openssl`, `tokio-tungstenite`, `tungstenite`, `axum`, `actix-web`), disallows wildcard dependency versions, and restricts sources to `https://github.com/rust-lang/crates.io-index`.

### 1.5 Atomic File Operations & Hostile-Input Defense
- **Exclusive Temp Files & Restrictive Permissions:** Outputs are written to a sibling temporary file created exclusively (`create_new(true)` / `O_CREAT | O_EXCL`, avoiding symlink-following overwrites) with `0600` permissions on Unix. An RAII drop guard deletes the temporary file on normal error returns, unwinding, or cooperative cancellation; the target path is committed atomically via `hard_link` (with `rename` fallback only on filesystems lacking hard-link support) after full authentication succeeds. Note that `SIGKILL`, `SIGINT` without signal handling, or `panic = "abort"` can bypass Rust destructors and leave a `.malaka-tmp-*` file on disk.
- **No Silent Overwrites:** Existing destination files are never overwritten; Malaka resolves non-colliding names deterministically (e.g., `alice (1).mlk`, `alice (1).png`).
- **Path-Traversal Defense:** Decrypted Chunk 0 filenames are validated as strict single-component basenames—rejecting empty strings, `/`, `\`, NUL bytes, control characters, `.`, `..`, Windows drive prefixes (`C:`), and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`)—before constructing any output path.
- **Header Bounds Validation (DoS Defense):** KDF memory/time/lane parameters and `chunk_size` in untrusted `.mlk` headers are bounds-checked before memory allocation or key derivation.

---

## 2. Explicit Non-Goals & Residual Risks

Users and integrators should account for the following limitations:

1. **Compromised Host / Active Malware / Privileged Attacker:** Malaka protects files at rest, not against an adversary already executing on the machine. Keyloggers, malicious accessibility/screen readers, root/administrator memory dumps during an active lock/unlock operation, or unauthorized access to the unlocked output file on disk can compromise secrets.
2. **Swap, Hibernation, Registers & UI Toolkit Buffers:** While `malaka-core` zeroes `Zeroizing<T>` heap buffers on drop, it cannot guarantee erasure of memory pages written to OS swap/hibernation files, CPU registers/caches, or transient UI toolkit widget buffers holding user input prior to submission.
3. **Weak User Passphrases:** An `.mlk` file stolen from local disk or cloud storage can be attacked offline. `Argon2id` (`64 MiB`, `t = 3`, `p = 4`) raises the cost per guess, and `zxcvbn` provides live strength feedback, but weak passphrases are warned rather than hard-blocked and remain susceptible to offline guessing.
4. **Metadata & Size Side Channels:** Malaka does not pad files to fixed size buckets. An observer with access to `.mlk` files can observe:
   - Approximate plaintext size (file size minus the 56-byte header, per-chunk 4-byte frame headers, 16-byte Poly1305 tags, and encrypted filename length),
   - Filesystem timestamps (`mtime`/`ctime`),
   - The unencrypted 56-byte header (`version`, `auth_mode`, KDF parameters, `chunk_size`, `salt`, `nonce_prefix`), and
   - The outer `.mlk` filename chosen at lock time (derived from the original stem, e.g., `alice.mlk` from `alice.png`, unless renamed by the user).
5. **No Key Recovery:** Malaka is strictly zero-knowledge with no master key, escrow, or recovery mechanism. If a passphrase is forgotten, the encrypted `.mlk` file is permanently unrecoverable.
6. **Original Unencrypted File Remains Intact:** By design, locking produces an `.mlk` copy and leaves the original plaintext file untouched in its folder. Malaka does **not** attempt file shredding/secure wiping (which is unreliable on SSD wear-leveling, copy-on-write filesystems, and cloud-sync folders). Managing or deleting the original plaintext file remains the user's responsibility.
7. **Release 1 Authentication Scope:** `.mlk` header `auth_mode` values `0x02` (`FIDO2-HMAC`) and `0x03` (`PIN`) are reserved for Release 2 and are not supported for lock/unlock in Release 1.

---

## 3. Supply-Chain & Build Verification

Security controls in this repository are verified with the following Cargo checks:

```bash
# Enforce zero networking crates, allowed licenses, and crates.io-only sources (via deny.toml)
cargo deny check

# Check Cargo.lock against the RustSec Advisory Database
cargo audit

# Enforce workspace lints (BeautifulRust + pedantic clippy rules)
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run workspace unit, property, and tamper tests
cargo test --workspace
```

---

## 4. Reporting a Vulnerability

**Do not open a public GitHub issue for an undisclosed security vulnerability.**

Please report suspected vulnerabilities privately using GitHub Security Advisories for this repository:

- **Report URL:** `https://github.com/leonardobetti/malaka/security/advisories/new`

When submitting a report, please include:
- Affected crate(s), release tag, or commit hash,
- Clear reproduction steps or a minimal proof-of-concept (including crafted `.mlk` test inputs if parser/crypto related),
- Expected vs. observed behavior and security impact assessment.

Once received, reports will be triaged, reproduced against the current `main` branch, and coordinated for a patch and advisory release prior to public disclosure.
