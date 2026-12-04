# `.mlk` Binary Format Specification (Version 1 & Version 2)

This document defines the `.mlk` encrypted file format used by Malaka (`malaka-core`, `malaka-cli`, and `malaka-desktop`).

- **Sections 1–8** define **Version 1 (`.mlk` v1)**: single-file authenticated encryption.
- **Section 9** defines **Version 2 (`.mlk` v2)**: extends v1 with directory encryption (streaming POSIX tar) and optional raw Deflate compression, while preserving full backward compatibility with v1.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. Design Goals & Conventions

- **Authenticated stream:** Every byte of the unencrypted header and every encrypted chunk is authenticated with `XChaCha20-Poly1305` (RFC 8439 + HChaCha20 192-bit nonce extension).
- **Hidden original filename:** The original filename and extension are encrypted inside Chunk 0 rather than stored in the plaintext header or outer filename (e.g., `alice.png` locks to `alice.mlk`).
- **Endianness:** All multi-byte integers (`u16`, `u32`, `u64`) **MUST** be encoded in **little-endian** byte order.
- **Single-file scope (v1):** One `.mlk` file encodes one regular file. Maximum plaintext size in Release 1 implementations is **1 GiB** (`1,073,741,824` bytes), enforced prior to key derivation and streaming I/O; the 63-bit wire chunk counter accommodates larger limits in future releases without changing the v1 format.

---

## 2. File Layout Overview

```text
+-----------------------------------------------------------------------+
|                         UNENCRYPTED HEADER (56 B)                     |
|                        (Bound as AEAD AAD to all chunks)              |
+--------+---------+-----------+---------+---------+--------------------+
| magic  | version | auth_mode | kdf_id  | cipher  | argon2_m_kib       |
| "MLK\0"|  0x01   |   0x01    |  0x01   |  0x01   |   65536 (u32_le)   |
|  4 B   |   1 B   |    1 B    |   1 B   |   1 B   |        4 B         |
+--------+---------+-----------+---------+---------+--------------------+
| argon2_t_cost | argon2_p_cost | chunk_size       | salt               |
|  3 (u32_le)   |  4 (u32_le)   | 65536 (u32_le)   | CSPRNG 128-bit     |
|      4 B      |      4 B      |       4 B        |       16 B         |
+---------------+---------------+------------------+--------------------+
| nonce_prefix                                                          |
| CSPRNG 128-bit                                                        |
| 16 B                                                                  |
+-----------------------------------------------------------------------+
|                       CHUNK 0: METADATA BLOCK                         |
|  nonce = nonce_prefix || le64(0 | (0 << 63))                          |
|  pt    = u16_le(name_len) || basename_utf8[0..name_len]               |
+-----------------------------------------------------------------------+
| u32_le(ct_len) | XChaCha20-Poly1305(pt) || 16B Poly1305 tag           |
|      4 B       |                  ct_len bytes                        |
+-----------------------------------------------------------------------+
|                    CHUNKS 1..N-1: PAYLOAD (NON-FINAL)                 |
|  nonce = nonce_prefix || le64(i | (0 << 63))   [1 <= i < N]           |
|  pt    = plaintext slice (chunk_size bytes)                           |
+-----------------------------------------------------------------------+
| u32_le(ct_len) | XChaCha20-Poly1305(pt) || 16B Poly1305 tag           |
|      4 B       |                  ct_len bytes                        |
+-----------------------------------------------------------------------+
|                    CHUNK N: FINAL PAYLOAD (REQUIRED)                  |
|  nonce = nonce_prefix || le64(N | (1 << 63))   [N >= 1]               |
|  pt    = 0 bytes (empty file) or 1..=chunk_size bytes                 |
+-----------------------------------------------------------------------+
| u32_le(ct_len) | XChaCha20-Poly1305(pt) || 16B Poly1305 tag           |
|      4 B       |                  ct_len bytes                        |
+-----------------------------------------------------------------------+
```

---

## 3. Unencrypted Header (Fixed 56 Bytes)

The header occupies byte offsets `0..56` of the `.mlk` file. The exact 56 raw header bytes **MUST** be passed as Additional Authenticated Data (AAD) to every `XChaCha20-Poly1305` operation.

| Offset | Size (B) | Type | Field | Valid / Canonical v1 Values | Description |
| --- | --- | --- | --- | --- | --- |
| `0` | `4` | `u8[4]` | `magic` | `0x4D 0x4C 0x4B 0x00` (`b"MLK\0"`) | Format signature. Decoders **MUST** reject any other byte sequence. |
| `4` | `1` | `u8` | `version` | `0x01` | Format version. v1 decoders **MUST** reject any other value. |
| `5` | `1` | `u8` | `auth_mode` | `0x01` (Passphrase), `0x02` (FIDO2-HMAC, R2), `0x03` (PIN, R2) | Key protection mode. `0x00` and `0x04..=0xFF` **MUST** be rejected. |
| `6` | `1` | `u8` | `kdf_id` | `0x01` (Argon2id) | Key derivation function identifier. Any other value **MUST** be rejected. |
| `7` | `1` | `u8` | `cipher_id` | `0x01` (XChaCha20-Poly1305) | AEAD cipher identifier. Any other value **MUST** be rejected. |
| `8` | `4` | `u32_le` | `argon2_m_kib` | `65536` (`64 MiB`) | Argon2id memory cost in KiB. |
| `12` | `4` | `u32_le` | `argon2_t_cost` | `3` | Argon2id time cost (iterations). |
| `16` | `4` | `u32_le` | `argon2_p_cost` | `4` | Argon2id parallelism (lanes). |
| `20` | `4` | `u32_le` | `chunk_size` | `65536` (`64 KiB`) | Maximum plaintext bytes per payload chunk. |
| `24` | `16` | `u8[16]` | `salt` | 128-bit OS CSPRNG | Fresh random salt per file. |
| `40` | `16` | `u8[16]` | `nonce_prefix` | 128-bit OS CSPRNG | Fresh random nonce prefix per file. |

### 3.1 `auth_mode` Semantics & Header Inspection

Decoders **MUST** support unauthenticated header inspection (`inspect`) to identify `version`, `auth_mode`, `kdf_id`, `cipher_id`, Argon2 parameters, and `chunk_size` without requiring key material.

| `auth_mode` | Name | Status in v1 / Release 1 |
| --- | --- | --- |
| `0x01` | Passphrase | Active. User passphrase UTF-8 bytes serve as KDF input. |
| `0x02` | FIDO2-HMAC | Reserved for Release 2. v1 inspection **MUST** report `FIDO2-HMAC`; v1 decryption **MUST** reject with an explicit unsupported-mode error. |
| `0x03` | PIN | Reserved for Release 2. v1 inspection **MUST** report `PIN`; v1 decryption **MUST** reject with an explicit unsupported-mode error. |
| `0x00`, `0x04..=0xFF` | Invalid | **MUST** be rejected during both inspection and decryption. |

### 3.2 Header Validation Bounds (DoS Defense)

Because the 56-byte header is read before authentication, a crafted `.mlk` file could specify extreme KDF or buffer sizes to exhaust memory or CPU. Before allocating memory or running the KDF, decoders **MUST** enforce:

1. `magic == b"MLK\0"` and `version == 0x01`.
2. `auth_mode`, `kdf_id`, and `cipher_id` are valid known constants.
3. Argon2id invariants (RFC 9106):
   - `argon2_t_cost >= 1`
   - `argon2_p_cost >= 1` and `argon2_p_cost <= 16_777_215` (`2^24 - 1`)
   - `argon2_m_kib >= 8 * argon2_p_cost`
4. Implementation-defined upper bounds on `argon2_m_kib` (e.g., `<= 1_048_576` KiB / 1 GiB), `argon2_t_cost`, and `argon2_p_cost` to prevent OOM/CPU DoS.
5. `chunk_size >= 1024` (or at minimum `> 0` and large enough for metadata) and `chunk_size <= 16_777_216` (`16 MiB` upper bound recommended for safe buffer allocation). Canonical v1 encoders **MUST** emit `chunk_size = 65536`.

---

## 4. Key Derivation (`Argon2id`)

### 4.1 Parameters

When `kdf_id == 0x01` and `auth_mode == 0x01`:

- **Algorithm:** Argon2id v1.3 (`0x13`, RFC 9106).
- **Password (`P`):** Raw UTF-8 bytes of the passphrase.
- **Salt (`S`):** 16 bytes from header `salt` (`header[24..40]`).
- **Secret (`K`) & Associated Data (`X`):** Empty (`0` bytes).
- **Memory cost (`m`):** `argon2_m_kib` (canonical v1: `65536` KiB = `64 MiB`).
- **Time cost (`t`):** `argon2_t_cost` (canonical v1: `3`).
- **Parallelism (`p`):** `argon2_p_cost` (canonical v1: `4`).
- **Output key length (`T`):** `32` bytes (`256` bits).

Encoders **MUST** generate `salt` and `nonce_prefix` independently from the operating system CSPRNG (`getrandom` / `OsRng`) for every encryption operation. Salts and nonce prefixes **MUST NOT** be reused across files or re-encryptions.

### 4.2 Parameter Rationale

- **Post-quantum symmetric margin:** A 256-bit `XChaCha20-Poly1305` key retains 128 bits of effective security against Grover's quantum search algorithm (`O(2^128)`), while `Argon2id` remains memory-bound rather than algebraically structured.
- **Mobile-safe memory bound:** `64 MiB` (`65536` KiB) exceeds GPU/ASIC fast-memory budgets while staying safely within iOS and Android application memory limits for Release 2 mobile clients.
- **Interactive latency:** `m=65536, t=3, p=4` completes in sub-second time on modern desktop and mobile CPUs while preserving strong per-guess cost for offline cracking.

---

## 5. Nonce Schedule & AAD Binding

### 5.1 Per-Chunk 192-bit Nonce

For chunk index `i` (`u64`, `0 <= i < 2^63`) and finality bit `is_final` (`0` or `1`):

```text
counter_with_flag = i | ((is_final as u64) << 63)

nonce[0..16]  = header.nonce_prefix[0..16]
nonce[16..24] = le64(counter_with_flag)
```

Because `le64` places the most significant byte at index `23`, `is_final = 1` sets bit `7` (`0x80`) of `nonce[23]`.

### 5.2 Chunk Numbering & Security Properties

- **Chunk `0` (Metadata):** `i = 0`, `is_final = 0`.
- **Chunks `1..N-1` (Non-final payload):** `i = 1, 2, ..., N-1`, `is_final = 0`.
- **Chunk `N` (Final payload):** `i = N` (`N >= 1`), `is_final = 1`.

**AAD Binding:** All 56 raw header bytes (`header[0..56]`) **MUST** be supplied as AAD to `XChaCha20-Poly1305` for Chunk `0` and every chunk `1..N`.

Together, the monotonic `i`, `is_final` MSB flag, and 56-byte header AAD guarantee:
1. **No nonce reuse:** Every chunk under a `nonce_prefix` has a distinct `(i, is_final)` pair.
2. **No header tampering:** Changing any header field (`version`, `auth_mode`, KDF params, `chunk_size`, `salt`, `nonce_prefix`) causes Poly1305 tag verification to fail on Chunk `0`.
3. **No reordering or duplication:** Moving or repeating chunk `k` at position `j != k` fails AEAD verification because `i` is bound into the nonce.
4. **No truncation or trailing injection:** Dropping trailing chunks or appending data changes which chunk is final (`is_final` mismatch), causing AEAD verification to fail.

---

## 6. Chunk Framing & Stream Layout

Every chunk in the stream is encoded as:

```text
chunk_frame := u32_le(ct_len) || ciphertext_and_tag[0..ct_len]
```

where `ciphertext_and_tag` is the `XChaCha20-Poly1305` output (`plaintext_len + 16` bytes, ciphertext concatenated with the 16-byte Poly1305 authentication tag).

### 6.1 Chunk 0 — Encrypted Metadata Block

- **Plaintext format:**
  ```text
  metadata_plaintext := u16_le(name_len) || basename_utf8[0..name_len]
  ```
- **Encoder requirements:**
  - `basename_utf8` **MUST** be a valid, sanitized UTF-8 basename (no directory components; see Section 7).
  - `name_len = basename_utf8.len()` (`1 <= name_len <= min(65535, chunk_size - 2)`).
  - Encrypted with `i = 0`, `is_final = 0`, `AAD = header[0..56]`.
- **Decoder requirements:**
  - Read `ct_len` (`u32_le`). Reject if `ct_len < 19` (`2 + 1 + 16`) or `ct_len > chunk_size + 16`.
  - Decrypt and verify tag using `i = 0`, `is_final = 0`, `AAD = header[0..56]`.
  - Parse `name_len = u16_le(pt[0..2])`. Reject if `name_len == 0` or `pt.len() != 2 + name_len`.
  - Decode `pt[2..]` as UTF-8 and enforce all basename sanitization rules (Section 7) before creating any output file.

### 6.2 Chunks 1..N — Encrypted Payload Stream

- **Non-empty files (`total_bytes > 0`):**
  - `N = ceil(total_bytes / chunk_size)`.
  - Chunks `1..N-1` each encrypt `chunk_size` bytes (`is_final = 0`, `ct_len = chunk_size + 16`).
  - Chunk `N` encrypts the remaining `1..=chunk_size` bytes (`is_final = 1`, `ct_len = pt_len + 16`).
- **0-byte file rule (`total_bytes == 0`):**
  - Encoders **MUST** emit `N = 1` empty final payload chunk: `pt_len = 0`, `ct_len = 16`, `is_final = 1`, containing the 16-byte Poly1305 tag over `b""` with `nonce(i = 1, is_final = 1)` and `AAD = header[0..56]`.
  - A valid `.mlk` v1 file **ALWAYS** contains Chunk 0 and at least one payload chunk (`Chunk 1`).
- **Streaming EOF lookahead on decode:**
  - After Chunk 0, if the stream is at EOF, the decoder **MUST** fail (missing payload / truncated stream).
  - For each payload chunk `i >= 1`:
    1. Read `ct_len` (`u32_le`). Reject if `ct_len < 16` or `ct_len > chunk_size + 16`.
    2. Read `ct_len` bytes into the chunk buffer. (Unexpected EOF mid-frame **MUST** fail.)
    3. Peek / probe for at least 1 additional byte in the input stream:
       - **If at EOF:** set `is_final = 1`. Decrypt and authenticate with `nonce(i, 1)`. If `i > 1` and `pt.len() == 0`, reject (only a 0-byte file at `i == 1` may have 0 plaintext bytes). Finish decoding.
       - **If more bytes follow:** set `is_final = 0`. Reject if `ct_len == 16` (non-final chunks **MUST NOT** be empty). Canonical encoders **MUST** emit `chunk_size` plaintext bytes (`ct_len == chunk_size + 16`) for all non-final chunks, and decoders **MAY** require `ct_len == chunk_size + 16` on non-final chunks. Decrypt and authenticate with `nonce(i, 0)`. Emit plaintext, increment `i` (rejecting overflow past `2^63 - 1`), and continue.

---

## 7. Basename Sanitization Rules

Chunk 0 metadata originates from untrusted file input. Both encoders (when reading input filename) and decoders (before writing the restored file) **MUST** validate that the filename is a safe single-component basename.

A decoder **MUST** reject any decoded filename that meets any of the following conditions:

1. Empty string (`""`).
2. Contains a NUL byte (`\0`) or any ASCII control character (`0x00..=0x1F`, `0x7F`).
3. Contains any path separator (`/` or `\`).
4. Equals `.` or `..`.
5. Contains a Windows drive prefix (e.g., `[A-Za-z]:` at start, or `:` anywhere if disallowed by platform policy) or UNC prefix.
6. Matches a Windows reserved device name (case-insensitive, comparing the full name or the stem before the first `.`, with trailing spaces or dots trimmed):
   - `CON`, `PRN`, `AUX`, `NUL`
   - `COM1`, `COM2`, `COM3`, `COM4`, `COM5`, `COM6`, `COM7`, `COM8`, `COM9`
   - `LPT1`, `LPT2`, `LPT3`, `LPT4`, `LPT5`, `LPT6`, `LPT7`, `LPT8`, `LPT9`

Only after sanitization passes may the decoder resolve the output path in the target directory (using collision-safe auto-suffixing, e.g., `alice (1).png`, never overwriting existing files).

---

## 8. Reference Pseudocode

### 8.1 Helper Functions

```text
fn make_nonce(nonce_prefix: [u8; 16], chunk_index: u64, is_final: bool) -> [u8; 24]:
    assert chunk_index < (1 << 63)
    flag = if is_final { 1 << 63 } else { 0 }
    counter = chunk_index | flag
    return nonce_prefix || le64(counter)

fn derive_key(passphrase_utf8: &[u8], header: &Header) -> [u8; 32]:
    return argon2id_v13(
        password = passphrase_utf8,
        salt     = header.salt,
        m_kib    = header.argon2_m_kib,
        t_cost   = header.argon2_t_cost,
        p_cost   = header.argon2_p_cost,
        out_len  = 32,
    )
```

### 8.2 Encoder

```text
fn encode_mlk(input_file, output_tmp_file, basename_utf8: &[u8], passphrase_utf8: &[u8]):
    assert is_valid_basename(basename_utf8)
    assert input_file.len() <= 1_073_741_824  // 1 GiB limit in v1

    salt         = os_csprng(16)
    nonce_prefix = os_csprng(16)

    header_bytes[0..4]   = b"MLK\0"
    header_bytes[4]      = 0x01           // version = 1
    header_bytes[5]      = 0x01           // auth_mode = Passphrase
    header_bytes[6]      = 0x01           // kdf_id = Argon2id
    header_bytes[7]      = 0x01           // cipher_id = XChaCha20-Poly1305
    header_bytes[8..12]  = le32(65536)    // argon2_m_kib
    header_bytes[12..16] = le32(3)        // argon2_t_cost
    header_bytes[16..20] = le32(4)        // argon2_p_cost
    header_bytes[20..24] = le32(65536)    // chunk_size
    header_bytes[24..40] = salt
    header_bytes[40..56] = nonce_prefix

    key = derive_key(passphrase_utf8, parsed(header_bytes))
    write_all(output_tmp_file, header_bytes)

    // Chunk 0: metadata
    meta_pt = le16(basename_utf8.len() as u16) || basename_utf8
    meta_ct = xchacha20_poly1305_seal(
        key   = key,
        nonce = make_nonce(nonce_prefix, 0, false),
        aad   = header_bytes,
        pt    = meta_pt,
    )
    write_all(output_tmp_file, le32(meta_ct.len() as u32) || meta_ct)

    // Chunks 1..N: payload
    if input_file.len() == 0:
        empty_ct = xchacha20_poly1305_seal(
            key   = key,
            nonce = make_nonce(nonce_prefix, 1, true),
            aad   = header_bytes,
            pt    = b"",
        )
        write_all(output_tmp_file, le32(16) || empty_ct)
    else:
        chunk_index = 1
        while let Some(buf) = read_up_to(input_file, 65536):
            is_final = at_eof(input_file)
            ct = xchacha20_poly1305_seal(
                key   = key,
                nonce = make_nonce(nonce_prefix, chunk_index, is_final),
                aad   = header_bytes,
                pt    = buf,
            )
            write_all(output_tmp_file, le32(ct.len() as u32) || ct)
            chunk_index += 1

    zeroize(key)
    fsync_and_atomic_rename(output_tmp_file, final_mlk_path)
```

### 8.3 Header Inspection & Decoder

```text
fn inspect_header(reader) -> Header:
    header_bytes = read_exact(reader, 56)
    assert header_bytes[0..4] == b"MLK\0"
    assert header_bytes[4] == 0x01
    assert header_bytes[5] in [0x01, 0x02, 0x03]
    assert header_bytes[6] == 0x01
    assert header_bytes[7] == 0x01
    // Parse little-endian u32 fields and validate KDF & chunk_size bounds
    return parsed(header_bytes)

fn decode_mlk(input_file, passphrase_utf8: &[u8]):
    header_bytes = read_exact(input_file, 56)
    header       = validate_header(header_bytes)
    if header.auth_mode != 0x01:
        return Err(UnsupportedAuthMode(header.auth_mode))

    key = derive_key(passphrase_utf8, header)

    // Chunk 0: metadata
    meta_ct_len = read_u32_le(input_file)
    assert 19 <= meta_ct_len <= header.chunk_size + 16
    meta_ct = read_exact(input_file, meta_ct_len)
    meta_pt = xchacha20_poly1305_open(
        key   = key,
        nonce = make_nonce(header.nonce_prefix, 0, false),
        aad   = header_bytes,
        ct    = meta_ct,
    )  // Authentication failure aborts immediately before creating any output file

    name_len = read_u16_le(meta_pt[0..2])
    assert name_len >= 1 && meta_pt.len() == 2 + name_len
    basename = decode_utf8(meta_pt[2..])
    assert is_valid_basename(basename)

    output_tmp_file = create_exclusive_0600_temp_file(target_dir)

    // Chunks 1..N: payload (at least 1 payload chunk required)
    if at_eof(input_file):
        delete(output_tmp_file)
        return Err(TruncatedStream)

    chunk_index = 1
    loop:
        ct_len = read_u32_le(input_file)
        assert 16 <= ct_len <= header.chunk_size + 16
        ct       = read_exact(input_file, ct_len)
        is_final = at_eof(input_file)

        if !is_final && ct_len == 16:
            delete(output_tmp_file)
            return Err(UnexpectedEmptyNonFinalChunk)
        if is_final && chunk_index > 1 && ct_len == 16:
            delete(output_tmp_file)
            return Err(UnexpectedEmptyFinalChunk)

        pt = xchacha20_poly1305_open(
            key   = key,
            nonce = make_nonce(header.nonce_prefix, chunk_index, is_final),
            aad   = header_bytes,
            ct    = ct,
        )  // Failure deletes output_tmp_file and aborts
        write_all(output_tmp_file, pt)
        zeroize(pt)

        if is_final:
            break
        chunk_index += 1
        assert chunk_index < (1 << 63)

    zeroize(key)
    final_path = resolve_non_colliding_path(target_dir, basename)
    fsync_and_atomic_rename(output_tmp_file, final_path)
```

---

## 9. Version 2 (`.mlk` v2) Specification

Version 2 extends the `.mlk` format to support folder encryption (via a streaming POSIX tar archive) and optional streaming compression (raw RFC 1951 Deflate), while reusing the v1 56-byte header structure, Argon2id key derivation, per-chunk 192-bit nonce schedule, and chunk framing.

### 9.1 Overview & Backward Compatibility

- **Backward compatibility:** A v2-capable decoder **MUST** accept and decode both `version = 0x01` (following Sections 1–8) and `version = 0x02` (following Section 9).
- **Forward rejection by v1 decoders:** Strict v1-only decoders reject `version = 0x02` per Section 3.
- **Header inspection:** Unauthenticated `inspect` **MUST** recognize both `version = 0x01` and `version = 0x02` and report all header parameters without requiring key material.
- **Hidden payload type & compression mode:** Neither `payload_kind` nor `compression_id` is stored in the unencrypted header; both are encrypted inside Chunk 0 so passive observers cannot distinguish single files from folders or detect compression settings from the header alone.

### 9.2 Unencrypted Header (Fixed 56 Bytes)

The v2 unencrypted header uses the exact same 56-byte layout as v1 (Section 3), with a single field change:

| Offset | Size (B) | Type | Field | Valid / Canonical v2 Values | Description |
| --- | --- | --- | --- | --- | --- |
| `4` | `1` | `u8` | `version` | `0x02` | Format version 2. |

All other header fields (`magic = b"MLK\0"`, `auth_mode`, `kdf_id`, `cipher_id`, `argon2_m_kib`, `argon2_t_cost`, `argon2_p_cost`, `chunk_size`, `salt`, `nonce_prefix`), header validation bounds (Section 3.2), Argon2id key derivation (Section 4), and per-chunk 192-bit nonce schedule (Section 5) are identical to v1.

**AAD Binding:** All 56 raw header bytes (including `version = 0x02`) **MUST** be supplied as AEAD AAD to `XChaCha20-Poly1305` for Chunk 0 and every payload chunk `1..N`. Modifying `version` between `0x01` and `0x02` invalidates Poly1305 authentication on Chunk 0.

### 9.3 Chunk 0 — Encrypted v2 Metadata Block

In `.mlk` v2, Chunk 0 (`i = 0`, `is_final = 0`, `AAD = header[0..56]`) encrypts the following plaintext layout:

```text
v2_metadata_plaintext := u8(payload_kind) || u8(compression_id) || u16_le(name_len) || root_name_utf8[0..name_len]
```

| Offset | Size (B) | Type | Field | Valid Values | Description |
| --- | --- | --- | --- | --- | --- |
| `0` | `1` | `u8` | `payload_kind` | `0x01` (`SingleFile`), `0x02` (`DirectoryTar`) | Payload encoding type. Any other value (`0x00`, `0x03..=0xFF`) **MUST** be rejected. |
| `1` | `1` | `u8` | `compression_id` | `0x00` (`None`), `0x01` (`Deflate`) | Payload compression algorithm. `0x01` is raw RFC 1951 DEFLATE (no zlib/gzip header or trailer, e.g., `flate2`/`miniz_oxide`). Any other value (`0x02..=0xFF`) **MUST** be rejected. |
| `2` | `2` | `u16_le` | `name_len` | `1..=min(65535, chunk_size - 4)` | Byte length of `root_name_utf8`. |
| `4` | `name_len` | `utf8` | `root_name_utf8` | Sanitized basename | Original file basename (for `SingleFile`) or root folder name (for `DirectoryTar`). |

- **Encoder requirements:**
  - `root_name_utf8` **MUST** be valid UTF-8 and **MUST** pass all Section 7 basename sanitization rules.
  - `name_len = root_name_utf8.len()` (`1 <= name_len <= min(65535, chunk_size - 4)`).
- **Decoder requirements:**
  - Read `ct_len` (`u32_le`). Reject if `ct_len < 21` (`1 + 1 + 2 + 1 + 16`) or `ct_len > chunk_size + 16`.
  - Decrypt and verify tag using `nonce(0, false)` and `AAD = header[0..56]`.
  - Verify `pt.len() >= 5`, `payload_kind in {0x01, 0x02}`, `compression_id in {0x00, 0x01}`.
  - Parse `name_len = u16_le(pt[2..4])`. Reject if `name_len == 0` or `pt.len() != 4 + name_len`.
  - Decode `pt[4..]` as UTF-8 and enforce all Section 7 basename sanitization rules before creating any output file or temporary directory.

### 9.4 Streaming Payload Semantics (Chunks 1..N)

Wire chunk framing (`u32_le(ct_len) || ciphertext_and_tag`), `nonce(i, is_final)`, the 0-byte payload rule (`N = 1` empty final chunk when the encoded payload stream is 0 bytes), and EOF lookahead rules are identical to Section 6.2.

The encrypted payload stream carried in Chunks `1..N` is formed in memory without writing intermediate plaintext archives to disk:

| `payload_kind` | `compression_id` | Encoding Pipeline (Streaming) |
| --- | --- | --- |
| `0x01` (`SingleFile`) | `0x00` (`None`) | `file bytes -> chunk(chunk_size) -> XChaCha20-Poly1305` |
| `0x01` (`SingleFile`) | `0x01` (`Deflate`) | `file bytes -> raw RFC 1951 Deflate -> chunk(chunk_size) -> XChaCha20-Poly1305` |
| `0x02` (`DirectoryTar`) | `0x00` (`None`) | `directory tree -> POSIX tar stream -> chunk(chunk_size) -> XChaCha20-Poly1305` |
| `0x02` (`DirectoryTar`) | `0x01` (`Deflate`) | `directory tree -> POSIX tar stream -> raw RFC 1951 Deflate -> chunk(chunk_size) -> XChaCha20-Poly1305` |

- **Decoding pipeline:** Chunks `1..N` are decrypted and authenticated in order, optionally passed through a raw RFC 1951 Deflate decoder when `compression_id == 0x01`, and streamed directly to the output file (`SingleFile`) or safe tar extractor (`DirectoryTar`).
- **`DirectoryTar` stream contents:** The decrypted (and decompressed if `compression_id == 0x01`) payload **MUST** be a standard POSIX tar stream containing only regular files and directories with relative paths (relative to `root_name_utf8`). Encoders **MUST NOT** emit absolute paths, `..` traversals, symlinks, hardlinks, FIFOs, sockets, or device nodes.

### 9.5 Archive Safety & Resource Limits on Decode

All tar and Deflate payload data **MUST** be treated as untrusted input until validated. A v2 decoder **MUST** enforce the following rules during streaming decode and abort immediately (deleting all temporary output) on any violation:

1. **Path sanitization (Tar Slip defense):**
   - Every archive entry path **MUST** be a non-empty relative path. Absolute paths (leading `/` or `\`), Windows drive or UNC prefixes, and parent-directory traversals (`..`) **MUST** be rejected.
   - Every normal path component of every archive entry **MUST** individually pass all Section 7 basename sanitization rules (non-empty, no NUL or ASCII control characters `0x00..=0x1F`/`0x7F`, no `/` or `\`, not `.` or `..`, no Windows drive prefix, and no Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
2. **Entry type allowlist:**
   - Only regular files and directories are permitted.
   - Symlinks, hardlinks, character devices, block devices, FIFOs, sockets, and any other special tar entry types **MUST** be rejected.
3. **Total extracted size limit (decompression bomb defense):**
   - Decoders **MUST** enforce `MAX_EXTRACTED_SIZE = 1 GiB` (`1,073,741,824` bytes) on cumulative decompressed/extracted output across the entire stream (for both `SingleFile` and `DirectoryTar`), aborting as soon as the limit is exceeded.
4. **Maximum entry count limit:**
   - For `DirectoryTar`, decoders **MUST** enforce a maximum of `100,000` tar entries and abort if exceeded.
5. **Full stream authentication before commit:**
   - Decoders **MUST** verify every AEAD chunk through the final chunk (`is_final = 1`) and confirm clean completion of the Deflate stream (when `compression_id == 0x01`) and tar stream before committing output to its final destination.

### 9.6 Output Collision Resolution & Atomic Commit

- **`SingleFile` (`0x01`):** Uses the same exclusive `0600` sibling temporary file, non-colliding filename resolution (`alice.png` -> `alice (1).png`), and atomic commit semantics as v1.
- **`DirectoryTar` (`0x02`):**
  - **Sibling temporary directory:** Decoders **MUST** extract all tar entries into an exclusively created sibling temporary directory inside the target parent directory (with restrictive permissions, e.g. `0700` on Unix) protected by an RAII cleanup guard so any authentication, decompression, or validation failure removes the temporary tree completely.
  - **Collision resolution:** Existing destination directories or files **MUST NOT** be overwritten or merged into. If `<root_name>` already exists in the target parent directory, the decoder **MUST** resolve a non-colliding directory name by appending sequential numeric suffixes: `folder` -> `folder (1)` -> `folder (2)`, etc.
  - **Atomic commit:** Only after the entire stream is authenticated and extracted without error does the decoder atomically move/rename the sibling temporary directory to the final resolved path.
