//! Streaming chunked XChaCha20-Poly1305 encryption and decryption with atomic temp-file commit.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::crypto::{
    ChunkKind, Passphrase, build_chunk_nonce, derive_key, random_nonce_prefix, random_salt,
};
use crate::error::MalakaError;
use crate::format::{AuthMode, HEADER_SIZE, HeaderInfo, POLY1305_TAG_LEN};
use crate::naming::{
    MAX_FILE_SIZE, resolve_lock_output_path, resolve_unlock_output_path,
    validate_decrypted_basename, validate_lock_file_handle, validate_unlock_file_handle,
};

/// Maximum plaintext byte length of a filename inside Chunk 0 metadata (`u16::MAX`).
const MAX_METADATA_NAME_LEN: usize = 65_535;

/// Poly1305 authentication tag length as `u32`.
const TAG_LEN_U32: u32 = 16;

/// Minimum ciphertext byte length of Chunk 0 (`u16` length + >=1B filename + Poly1305 tag).
const MIN_CHUNK0_CT_LEN: u32 = 2 + 1 + TAG_LEN_U32;

/// Maximum ciphertext byte length of Chunk 0 (`2 + 65535 + 16`).
const MAX_CHUNK0_CT_LEN: u32 = 2 + 65_535 + TAG_LEN_U32;

/// Current stage of an encryption or decryption operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperationStage {
    /// Deriving the 256-bit key via Argon2id.
    DerivingKey,
    /// Streaming and encrypting file chunks.
    Encrypting,
    /// Streaming and decrypting file chunks.
    Decrypting,
    /// Flushing and atomically committing the output file.
    Finalizing,
}

/// Progress snapshot emitted during encryption or decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgressUpdate {
    /// Current processing stage.
    pub stage: OperationStage,
    /// Payload bytes processed so far.
    pub bytes_processed: u64,
    /// Total expected input bytes.
    pub total_bytes: u64,
}

/// Encrypts a single file into a sibling `.mlk` v1 container, leaving the original untouched.
///
/// Uses Argon2id (`64 MiB`, `t=3`, `p=4`) and chunked XChaCha20-Poly1305 (`64 KiB` chunks).
/// Collision-safe naming produces `alice.mlk` or `alice (1).mlk` if the target already exists.
///
/// # Examples
///
/// ```no_run
/// use malaka_core::{encrypt_file, Passphrase};
///
/// # fn main() -> Result<(), malaka_core::MalakaError> {
/// let passphrase = Passphrase::new("correct-horse-battery-staple");
/// let out_path = encrypt_file("alice.png", &passphrase)?;
/// println!("Encrypted to {}", out_path.display());
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`MalakaError`] if the input is a directory, not a regular file, exceeds `1 GiB`,
/// fails key derivation or encryption, or encounters an I/O error. Any partial sibling temp
/// file is deleted automatically on error.
pub fn encrypt_file(
    input_path: impl AsRef<Path>,
    passphrase: &Passphrase,
) -> Result<PathBuf, MalakaError> {
    let never_cancel = AtomicBool::new(false);
    encrypt_file_with_progress(input_path, passphrase, &never_cancel, |_| {})
}

/// Encrypts a single file into a sibling `.mlk` v1 container with progress and cancellation hooks.
///
/// # Examples
///
/// ```no_run
/// use std::sync::atomic::AtomicBool;
/// use malaka_core::{encrypt_file_with_progress, Passphrase};
///
/// # fn main() -> Result<(), malaka_core::MalakaError> {
/// let cancel = AtomicBool::new(false);
/// let passphrase = Passphrase::new("correct-horse-battery-staple");
/// let out_path = encrypt_file_with_progress("alice.png", &passphrase, &cancel, |_progress| {})?;
/// assert!(out_path.exists());
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`MalakaError::Cancelled`] if `cancel` is set to `true`, or other [`MalakaError`]
/// variants on validation, cryptographic, or I/O failure. Partial temp files are removed on drop.
pub fn encrypt_file_with_progress<F>(
    input_path: impl AsRef<Path>,
    passphrase: &Passphrase,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    let salt = random_salt()?;
    let nonce_prefix = random_nonce_prefix()?;
    let header = HeaderInfo::new_v1_passphrase(salt, nonce_prefix);
    encrypt_file_with_header(
        input_path.as_ref(),
        passphrase,
        &header,
        cancel,
        on_progress,
    )
}

pub(crate) fn encrypt_file_with_header<F>(
    input_path: &Path,
    passphrase: &Passphrase,
    header: &HeaderInfo,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    check_cancelled(cancel)?;
    header.validate_limits()?;
    if header.auth_mode != AuthMode::Passphrase {
        return Err(MalakaError::AuthModeNotImplemented {
            mode: header.auth_mode,
        });
    }

    // Pre-check metadata before open so special files (e.g. Unix FIFOs) do not block on open,
    // then re-validate on the opened file handle to eliminate TOCTOU races.
    let _precheck = crate::naming::validate_lock_input(input_path)?;
    let input_file = File::open(input_path)?;
    let input = validate_lock_file_handle(input_path, &input_file)?;
    let name_bytes = input.file_name.as_bytes();
    let max_chunk_name_len = usize::try_from(header.chunk_size)
        .unwrap_or(MAX_METADATA_NAME_LEN)
        .saturating_sub(2)
        .min(MAX_METADATA_NAME_LEN);
    if name_bytes.len() > max_chunk_name_len {
        return Err(MalakaError::InvalidFilename {
            reason: "filename exceeds metadata chunk capacity",
        });
    }

    on_progress(ProgressUpdate {
        stage: OperationStage::DerivingKey,
        bytes_processed: 0,
        total_bytes: input.size_bytes,
    });
    check_cancelled(cancel)?;
    let key = derive_key(passphrase, header)?;
    check_cancelled(cancel)?;

    let (temp_file, guard) = TempFileGuard::create_sibling(&input.parent_dir)?;
    let mut writer = io::BufWriter::new(temp_file);
    // Read directly from the bounded handle (no BufReader) so plaintext never sits in
    // an un-zeroized standard library read buffer.
    let reader = input_file.take(MAX_FILE_SIZE + 1);

    encrypt_stream_inner(
        reader,
        &mut writer,
        header,
        &key,
        &input.file_name,
        input.size_bytes,
        cancel,
        &mut on_progress,
    )?;

    writer.flush()?;
    let file = writer
        .into_inner()
        .map_err(|err| MalakaError::Io(err.into_error()))?;
    file.sync_all()?;
    drop(file);

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        stage: OperationStage::Finalizing,
        bytes_processed: input.size_bytes,
        total_bytes: input.size_bytes,
    });

    guard.commit(|| resolve_lock_output_path(input_path))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal streaming helper keeps explicit input/output/progress arguments without a bag struct"
)]
fn encrypt_stream_inner<R: Read, W: Write, F: FnMut(ProgressUpdate)>(
    mut reader: R,
    writer: &mut W,
    header: &HeaderInfo,
    key: &crate::crypto::DerivedKey,
    original_filename: &str,
    total_bytes: u64,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<(), MalakaError> {
    let header_bytes = header.to_bytes();
    writer.write_all(&header_bytes)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let chunk_size =
        usize::try_from(header.chunk_size).map_err(|_| MalakaError::InvalidHeaderParams {
            reason: "chunk_size does not fit in platform usize",
        })?;

    // Chunk 0: encrypted metadata block (`u16_le(len) || utf8_basename`).
    let name_bytes = original_filename.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| MalakaError::InvalidFilename {
        reason: "filename exceeds 65535 bytes",
    })?;
    let mut meta_buf = Zeroizing::new(Vec::with_capacity(2 + name_bytes.len() + POLY1305_TAG_LEN));
    meta_buf.extend_from_slice(&name_len.to_le_bytes());
    meta_buf.extend_from_slice(name_bytes);
    write_encrypted_chunk(
        writer,
        &cipher,
        &header.nonce_prefix,
        &header_bytes,
        0,
        ChunkKind::Intermediate,
        &mut meta_buf,
    )?;

    let mut curr_buf = Zeroizing::new(Vec::with_capacity(chunk_size + POLY1305_TAG_LEN));
    let mut next_buf = Zeroizing::new(Vec::with_capacity(chunk_size + POLY1305_TAG_LEN));

    read_up_to(&mut reader, &mut curr_buf, chunk_size)?;
    if curr_buf.is_empty() {
        // 0-byte input produces 1 empty final payload chunk so truncation is always detectable.
        write_encrypted_chunk(
            writer,
            &cipher,
            &header.nonce_prefix,
            &header_bytes,
            1,
            ChunkKind::Final,
            &mut curr_buf,
        )?;
        on_progress(ProgressUpdate {
            stage: OperationStage::Encrypting,
            bytes_processed: 0,
            total_bytes,
        });
        return Ok(());
    }

    let mut chunk_index = 1_u64;
    let mut bytes_processed = 0_u64;

    loop {
        check_cancelled(cancel)?;
        read_up_to(&mut reader, &mut next_buf, chunk_size)?;
        let kind = if next_buf.is_empty() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };

        let plain_len =
            u64::try_from(curr_buf.len()).map_err(|_| MalakaError::InvalidHeaderParams {
                reason: "chunk length exceeds u64",
            })?;
        bytes_processed = bytes_processed.saturating_add(plain_len);
        if bytes_processed > MAX_FILE_SIZE {
            return Err(MalakaError::FileTooLarge {
                size: bytes_processed,
                max: MAX_FILE_SIZE,
            });
        }
        write_encrypted_chunk(
            writer,
            &cipher,
            &header.nonce_prefix,
            &header_bytes,
            chunk_index,
            kind,
            &mut curr_buf,
        )?;

        on_progress(ProgressUpdate {
            stage: OperationStage::Encrypting,
            bytes_processed,
            total_bytes,
        });

        if matches!(kind, ChunkKind::Final) {
            break;
        }

        std::mem::swap(&mut curr_buf, &mut next_buf);
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(MalakaError::ChunkIndexOverflow)?;
    }

    Ok(())
}

fn write_encrypted_chunk<W: Write>(
    writer: &mut W,
    cipher: &XChaCha20Poly1305,
    nonce_prefix: &[u8; 16],
    aad: &[u8; HEADER_SIZE],
    chunk_index: u64,
    kind: ChunkKind,
    buf: &mut Zeroizing<Vec<u8>>,
) -> Result<(), MalakaError> {
    let nonce_bytes = build_chunk_nonce(nonce_prefix, chunk_index, kind)?;
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .encrypt_in_place(&nonce, aad, &mut **buf)
        .map_err(|_| MalakaError::EncryptionFailed)?;

    let ct_len = u32::try_from(buf.len()).map_err(|_| MalakaError::EncryptionFailed)?;
    writer.write_all(&ct_len.to_le_bytes())?;
    writer.write_all(buf)?;
    Ok(())
}

/// Decrypts an `.mlk` v1 file to its original filename in the same folder, leaving `.mlk` untouched.
///
/// Enforces AEAD verification of the 56-byte header and all chunks, validates decrypted
/// filenames against path traversal and reserved names, and auto-suffixes on collision
/// (`alice (1).png`).
///
/// # Examples
///
/// ```no_run
/// use malaka_core::{decrypt_file, Passphrase};
///
/// # fn main() -> Result<(), malaka_core::MalakaError> {
/// let passphrase = Passphrase::new("correct-horse-battery-staple");
/// let out_path = decrypt_file("alice.mlk", &passphrase)?;
/// println!("Decrypted to {}", out_path.display());
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`MalakaError`] on wrong passphrase, header/ciphertext tampering, stream truncation,
/// unsafe decrypted filenames, unsupported `AuthMode`, or I/O errors.
pub fn decrypt_file(
    input_path: impl AsRef<Path>,
    passphrase: &Passphrase,
) -> Result<PathBuf, MalakaError> {
    let never_cancel = AtomicBool::new(false);
    decrypt_file_with_progress(input_path, passphrase, &never_cancel, |_| {})
}

/// Decrypts an `.mlk` v1 file with progress and cancellation hooks.
///
/// # Examples
///
/// ```no_run
/// use std::sync::atomic::AtomicBool;
/// use malaka_core::{decrypt_file_with_progress, Passphrase};
///
/// # fn main() -> Result<(), malaka_core::MalakaError> {
/// let cancel = AtomicBool::new(false);
/// let passphrase = Passphrase::new("correct-horse-battery-staple");
/// let out_path = decrypt_file_with_progress("alice.mlk", &passphrase, &cancel, |_progress| {})?;
/// assert!(out_path.exists());
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`MalakaError::Cancelled`] if `cancel` is set to `true`, or other [`MalakaError`]
/// variants on wrong passphrase, tampering, truncation, unsafe filenames, or I/O failure.
pub fn decrypt_file_with_progress<F>(
    input_path: impl AsRef<Path>,
    passphrase: &Passphrase,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    let input_path = input_path.as_ref();
    check_cancelled(cancel)?;
    let _precheck = crate::naming::validate_unlock_input(input_path)?;
    let input_file = File::open(input_path)?;
    let input = validate_unlock_file_handle(input_path, &input_file)?;

    let mut reader = io::BufReader::new(input_file);
    let header_bytes = read_header_exact(&mut reader)?;
    let header = HeaderInfo::from_bytes(&header_bytes)?;

    if header.auth_mode != AuthMode::Passphrase {
        return Err(MalakaError::AuthModeNotImplemented {
            mode: header.auth_mode,
        });
    }

    on_progress(ProgressUpdate {
        stage: OperationStage::DerivingKey,
        bytes_processed: 0,
        total_bytes: input.size_bytes,
    });
    check_cancelled(cancel)?;
    let key = derive_key(passphrase, &header)?;
    check_cancelled(cancel)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());

    // Authenticate and decode Chunk 0 before touching disk for the output temp file.
    let original_basename = read_and_decrypt_metadata(
        &mut reader,
        &cipher,
        &header.nonce_prefix,
        &header_bytes,
        header.chunk_size,
    )?;

    // Write directly to the temp file handle (no BufWriter) so plaintext chunks never sit
    // in an un-zeroized standard library heap buffer.
    let (mut temp_file, guard) = TempFileGuard::create_sibling(&input.parent_dir)?;

    decrypt_payload_chunks(
        &mut reader,
        &mut temp_file,
        &cipher,
        &header,
        &header_bytes,
        input.size_bytes,
        cancel,
        &mut on_progress,
    )?;

    temp_file.sync_all()?;
    drop(temp_file);

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        stage: OperationStage::Finalizing,
        bytes_processed: input.size_bytes,
        total_bytes: input.size_bytes,
    });

    guard.commit(|| resolve_unlock_output_path(&input.parent_dir, &original_basename))
}

fn read_and_decrypt_metadata<R: Read>(
    reader: &mut R,
    cipher: &XChaCha20Poly1305,
    nonce_prefix: &[u8; 16],
    header_bytes: &[u8; HEADER_SIZE],
    chunk_size: u32,
) -> Result<String, MalakaError> {
    let ct_len = read_opt_u32_le(reader)?.ok_or(MalakaError::UnexpectedEof)?;
    let max_chunk0_ct = chunk_size
        .saturating_add(TAG_LEN_U32)
        .min(MAX_CHUNK0_CT_LEN);
    if !(MIN_CHUNK0_CT_LEN..=max_chunk0_ct).contains(&ct_len) {
        return Err(MalakaError::InvalidChunkLength { length: ct_len });
    }

    let ct_len_usize =
        usize::try_from(ct_len).map_err(|_| MalakaError::InvalidChunkLength { length: ct_len })?;
    let mut buf = Zeroizing::new(vec![0_u8; ct_len_usize]);
    read_exact_or_eof(reader, &mut buf)?;

    let nonce_bytes = build_chunk_nonce(nonce_prefix, 0, ChunkKind::Intermediate)?;
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .decrypt_in_place(&nonce, header_bytes, &mut *buf)
        .map_err(|_| MalakaError::AuthenticationFailed)?;

    if buf.len() < 2 {
        return Err(MalakaError::InvalidMetadata);
    }
    let name_len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
    if buf.len() != 2 + name_len {
        return Err(MalakaError::InvalidMetadata);
    }
    let raw_name = std::str::from_utf8(&buf[2..]).map_err(|_| MalakaError::InvalidMetadata)?;
    let safe_name = validate_decrypted_basename(raw_name)?;
    Ok(safe_name.to_owned())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal streaming helper keeps explicit input/output/progress arguments without a bag struct"
)]
fn decrypt_payload_chunks<R: Read, W: Write, F: FnMut(ProgressUpdate)>(
    reader: &mut R,
    writer: &mut W,
    cipher: &XChaCha20Poly1305,
    header: &HeaderInfo,
    header_bytes: &[u8; HEADER_SIZE],
    total_input_bytes: u64,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<(), MalakaError> {
    let max_ct_len =
        header
            .chunk_size
            .checked_add(TAG_LEN_U32)
            .ok_or(MalakaError::InvalidHeaderParams {
                reason: "chunk_size overflow",
            })?;
    let max_ct_usize =
        usize::try_from(max_ct_len).map_err(|_| MalakaError::InvalidHeaderParams {
            reason: "chunk_size does not fit in platform usize",
        })?;

    let mut maybe_ct_len = read_opt_u32_le(reader)?;
    if maybe_ct_len.is_none() {
        return Err(MalakaError::UnexpectedEof);
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(max_ct_usize));
    let mut chunk_index = 1_u64;
    let mut bytes_processed = 0_u64;

    while let Some(ct_len) = maybe_ct_len {
        check_cancelled(cancel)?;
        if ct_len < TAG_LEN_U32 || ct_len > max_ct_len {
            return Err(MalakaError::InvalidChunkLength { length: ct_len });
        }

        let ct_usize = usize::try_from(ct_len)
            .map_err(|_| MalakaError::InvalidChunkLength { length: ct_len })?;
        buf.resize(ct_usize, 0);
        read_exact_or_eof(reader, &mut buf)?;

        // Peek at the next chunk length prefix so we know whether this chunk must authenticate
        // as Final (EOF follows) or Intermediate (more bytes follow). Any truncation or trailing
        // bytes will fail either framing or AEAD tag verification.
        let next_ct_len = match read_opt_u32_le(reader) {
            Ok(opt) => opt,
            Err(MalakaError::UnexpectedEof) => return Err(MalakaError::TrailingData),
            Err(err) => return Err(err),
        };
        let kind = if next_ct_len.is_none() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };

        if matches!(kind, ChunkKind::Intermediate) && ct_len == TAG_LEN_U32 {
            return Err(MalakaError::InvalidChunkLength { length: ct_len });
        }
        if matches!(kind, ChunkKind::Final) && chunk_index > 1 && ct_len == TAG_LEN_U32 {
            return Err(MalakaError::InvalidChunkLength { length: ct_len });
        }

        let nonce_bytes = build_chunk_nonce(&header.nonce_prefix, chunk_index, kind)?;
        let nonce = XNonce::from(nonce_bytes);
        cipher
            .decrypt_in_place(&nonce, header_bytes, &mut *buf)
            .map_err(|_| MalakaError::AuthenticationFailed)?;

        writer.write_all(&buf)?;
        let plain_len = u64::try_from(buf.len()).map_err(|_| MalakaError::InvalidHeaderParams {
            reason: "decrypted chunk exceeds u64",
        })?;
        bytes_processed = bytes_processed.saturating_add(plain_len);
        on_progress(ProgressUpdate {
            stage: OperationStage::Decrypting,
            bytes_processed,
            total_bytes: total_input_bytes,
        });

        maybe_ct_len = next_ct_len;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(MalakaError::ChunkIndexOverflow)?;
    }

    Ok(())
}

fn check_cancelled(cancel: &AtomicBool) -> Result<(), MalakaError> {
    if cancel.load(Ordering::Acquire) {
        Err(MalakaError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_header_exact<R: Read>(reader: &mut R) -> Result<[u8; HEADER_SIZE], MalakaError> {
    let mut buf = [0_u8; HEADER_SIZE];
    let mut read_total = 0_usize;
    while read_total < HEADER_SIZE {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => {
                if read_total >= 4 && buf[0..4] != crate::format::MAGIC {
                    return Err(MalakaError::InvalidMagic);
                }
                return Err(MalakaError::TruncatedHeader {
                    expected: HEADER_SIZE,
                    actual: read_total,
                });
            }
            Ok(n) => {
                read_total += n;
                if read_total >= 4 && buf[0..4] != crate::format::MAGIC {
                    return Err(MalakaError::InvalidMagic);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(MalakaError::Io(err)),
        }
    }
    Ok(buf)
}

fn read_up_to<R: Read>(
    reader: &mut R,
    buf: &mut Zeroizing<Vec<u8>>,
    max_bytes: usize,
) -> Result<(), MalakaError> {
    buf.resize(max_bytes, 0);
    let mut read_total = 0_usize;
    while read_total < max_bytes {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(MalakaError::Io(err)),
        }
    }
    buf.truncate(read_total);
    Ok(())
}

fn read_opt_u32_le<R: Read>(reader: &mut R) -> Result<Option<u32>, MalakaError> {
    let mut len_buf = [0_u8; 4];
    let mut read_total = 0_usize;
    while read_total < 4 {
        match reader.read(&mut len_buf[read_total..]) {
            Ok(0) => {
                return if read_total == 0 {
                    Ok(None)
                } else {
                    Err(MalakaError::UnexpectedEof)
                };
            }
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(MalakaError::Io(err)),
        }
    }
    Ok(Some(u32::from_le_bytes(len_buf)))
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), MalakaError> {
    let mut read_total = 0_usize;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => return Err(MalakaError::UnexpectedEof),
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(MalakaError::Io(err)),
        }
    }
    Ok(())
}

/// RAII guard for an exclusive sibling temp file (`0600` on Unix) that deletes itself on drop.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn create_sibling(dir: &Path) -> Result<(File, Self), MalakaError> {
        let pid = std::process::id();
        for _ in 0..32_u8 {
            let mut rand_bytes = [0_u8; 8];
            OsRng
                .try_fill_bytes(&mut rand_bytes)
                .map_err(|_| MalakaError::RandomGenerationFailed)?;
            let rand_hex = u64::from_le_bytes(rand_bytes);
            let candidate = dir.join(format!(".malaka-tmp-{pid}-{rand_hex:016x}.tmp"));

            match open_exclusive_temp(&candidate) {
                Ok(file) => {
                    return Ok((
                        file,
                        Self {
                            path: candidate,
                            armed: true,
                        },
                    ));
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(MalakaError::Io(err)),
            }
        }

        Err(MalakaError::OutputCollisionExhausted)
    }

    fn commit<F>(mut self, resolve_target: F) -> Result<PathBuf, MalakaError>
    where
        F: Fn() -> Result<PathBuf, MalakaError>,
    {
        for _ in 0..64_u8 {
            let target = resolve_target()?;
            match fs::hard_link(&self.path, &target) {
                Ok(()) => {
                    let _ = fs::remove_file(&self.path);
                    self.armed = false;
                    return Ok(target);
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::Unsupported | ErrorKind::PermissionDenied
                    ) =>
                {
                    // Fallback for filesystems without hard-link support (e.g. FAT32/exFAT).
                    if fs::symlink_metadata(&target).is_ok() {
                        continue;
                    }
                    fs::rename(&self.path, &target)?;
                    self.armed = false;
                    return Ok(target);
                }
                Err(err) => return Err(MalakaError::Io(err)),
            }
        }

        Err(MalakaError::OutputCollisionExhausted)
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_exclusive_temp(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    options.open(path)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::format::inspect_file;

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("malaka-stream-unit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    fn fast_header(chunk_size: u32, auth_mode: AuthMode) -> HeaderInfo {
        HeaderInfo::with_params(
            auth_mode,
            64,
            1,
            1,
            chunk_size,
            random_salt().expect("salt"),
            random_nonce_prefix().expect("nonce prefix"),
        )
        .expect("valid fast test header")
    }

    #[test]
    fn unimplemented_auth_modes_cannot_be_decrypted_in_v1() {
        let dir = test_dir("auth_mode");
        let mlk_path = dir.join("reserved.mlk");
        let header = fast_header(1024, AuthMode::Fido2);
        fs::write(&mlk_path, header.to_bytes()).expect("write reserved header");

        let info = inspect_file(&mlk_path).expect("inspect should succeed without passphrase");
        assert_eq!(
            info.auth_mode,
            AuthMode::Fido2,
            "must detect Fido2 auth mode"
        );

        let pass = Passphrase::new("anything");
        assert!(
            matches!(
                decrypt_file(&mlk_path, &pass),
                Err(MalakaError::AuthModeNotImplemented {
                    mode: AuthMode::Fido2
                })
            ),
            "decrypting Fido2 file in v1 must fail with AuthModeNotImplemented"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn output_file_has_restrictive_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = test_dir("perms");
        let src = dir.join("secret.txt");
        fs::write(&src, b"top secret").expect("write source");

        let pass = Passphrase::new("test-passphrase");
        let header = fast_header(1024, AuthMode::Passphrase);
        let cancel = AtomicBool::new(false);
        let locked = encrypt_file_with_header(&src, &pass, &header, &cancel, |_| {})
            .expect("encrypt should succeed");

        let mode = fs::metadata(&locked)
            .expect("stat locked file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "locked output file must have 0600 permissions");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypt_rejects_authenticated_path_traversal_metadata() {
        let dir = test_dir("traversal_e2e");
        let pass = Passphrase::new("attacker-passphrase");
        let header = fast_header(1024, AuthMode::Passphrase);
        let key = derive_key(&pass, &header).expect("derive key");
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let header_bytes = header.to_bytes();

        for evil_name in [
            "../evil.txt",
            "sub/evil.txt",
            "C:evil.txt",
            "CON.txt",
            "bad\0.txt",
        ] {
            let mlk_path = dir.join("crafted.mlk");
            let mut out = Vec::from(header_bytes);

            let name_bytes = evil_name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).expect("len fits u16");
            let mut meta = Zeroizing::new(Vec::new());
            meta.extend_from_slice(&name_len.to_le_bytes());
            meta.extend_from_slice(name_bytes);
            write_encrypted_chunk(
                &mut out,
                &cipher,
                &header.nonce_prefix,
                &header_bytes,
                0,
                ChunkKind::Intermediate,
                &mut meta,
            )
            .expect("write evil chunk 0");

            let mut payload = Zeroizing::new(b"pwned".to_vec());
            write_encrypted_chunk(
                &mut out,
                &cipher,
                &header.nonce_prefix,
                &header_bytes,
                1,
                ChunkKind::Final,
                &mut payload,
            )
            .expect("write chunk 1");

            fs::write(&mlk_path, out).expect("write crafted mlk");
            assert!(
                matches!(
                    decrypt_file(&mlk_path, &pass),
                    Err(MalakaError::InvalidFilename { .. })
                ),
                "evil metadata filename {evil_name:?} must be rejected on decrypt"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    fn parse_raw_chunks(data: &[u8]) -> ([u8; HEADER_SIZE], Vec<Vec<u8>>) {
        let mut header = [0_u8; HEADER_SIZE];
        header.copy_from_slice(&data[0..HEADER_SIZE]);

        let mut pos = HEADER_SIZE;
        let mut chunks = Vec::new();
        while pos < data.len() {
            let ct_len =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            let len_usize = usize::try_from(ct_len).expect("ct_len fits usize");
            chunks.push(data[pos..pos + len_usize].to_vec());
            pos += len_usize;
        }
        (header, chunks)
    }

    fn serialize_raw_chunks(header: &[u8; HEADER_SIZE], chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::from(*header);
        for chunk in chunks {
            let ct_len = u32::try_from(chunk.len()).expect("chunk len fits u32");
            out.extend_from_slice(&ct_len.to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn count_tmp_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(".malaka-tmp-"))
            })
            .count()
    }

    #[test]
    fn fast_boundary_sizes_and_unicode_dotfiles() {
        let dir = test_dir("fast_boundaries");
        let pass = Passphrase::new("boundary-test-pass");
        let cancel = AtomicBool::new(false);

        let exact_64k: Vec<u8> = (0..65_536_usize)
            .map(|i| u8::try_from(i % 251).expect("mod fits u8"))
            .collect();
        let plus_one: Vec<u8> = (0..65_537_usize)
            .map(|i| u8::try_from(i % 241).expect("mod fits u8"))
            .collect();
        let multi: Vec<u8> = (0..200_000_usize)
            .map(|i| u8::try_from(i % 199).expect("mod fits u8"))
            .collect();

        let cases: [(&str, &str, &[u8]); 7] = [
            ("zero", "empty.bin", &[]),
            ("one", "single.bin", &[0x7F]),
            ("exact64k", "exact64k.dat", &exact_64k),
            ("plus1", "plus1.dat", &plus_one),
            ("multi", "multi.dat", &multi),
            ("unicode", "résumé 📄 日本語.txt", b"unicode payload"),
            ("dotfile", ".malaka-dotfile", b"hidden config"),
        ];

        for (sub, filename, payload) in cases {
            let sub_dir = dir.join(sub);
            fs::create_dir_all(&sub_dir).expect("mkdir");
            let src = sub_dir.join(filename);
            fs::write(&src, payload).expect("write fixture");

            let header = fast_header(65_536, AuthMode::Passphrase);
            let mlk = encrypt_file_with_header(&src, &pass, &header, &cancel, |_| {})
                .expect("encrypt boundary fixture");
            fs::remove_file(&src).expect("remove source");

            let unlocked = decrypt_file(&mlk, &pass).expect("decrypt boundary fixture");
            assert_eq!(
                unlocked.file_name().and_then(|s| s.to_str()),
                Some(filename),
                "restored filename mismatch for {filename}"
            );
            assert_eq!(
                fs::read(&unlocked).expect("read unlocked"),
                payload,
                "restored payload mismatch for {filename}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    fn make_tamper_fixture(dir: &Path) -> (PathBuf, Passphrase, Vec<u8>) {
        let src = dir.join("payload.bin");
        let payload: Vec<u8> = (0..2500_usize)
            .map(|i| u8::try_from(i % 251).expect("mod fits u8"))
            .collect();
        fs::write(&src, &payload).expect("write payload");

        let pass = Passphrase::new("right-pass");
        let header = fast_header(1024, AuthMode::Passphrase);
        let cancel = AtomicBool::new(false);
        let mlk = encrypt_file_with_header(&src, &pass, &header, &cancel, |_| {})
            .expect("encrypt payload");
        fs::remove_file(&src).expect("remove source");

        let orig = fs::read(&mlk).expect("read mlk");
        (mlk, pass, orig)
    }

    #[test]
    fn fast_tamper_header_and_chunks() {
        let dir = test_dir("fast_tamper_bits");
        let (mlk, pass, orig) = make_tamper_fixture(&dir);
        let wrong = Passphrase::new("wrong-pass");

        assert!(
            matches!(
                decrypt_file(&mlk, &wrong),
                Err(MalakaError::AuthenticationFailed)
            ),
            "wrong passphrase must fail"
        );

        let (parsed_header, chunks) = parse_raw_chunks(&orig);
        assert_eq!(chunks.len(), 4, "expected metadata + 3 payload chunks");

        let tamper = dir.join("tamper.mlk");
        for offset in [0_usize, 4, 5, 6, 7, 8, 20, 25, 42] {
            let mut flipped = orig.clone();
            flipped[offset] ^= 0x01;
            fs::write(&tamper, &flipped).expect("write flipped header");
            assert!(
                decrypt_file(&tamper, &pass).is_err(),
                "header flip at offset {offset} must fail"
            );
        }

        for chunk_idx in 0..chunks.len() {
            let mut modified = chunks.clone();
            modified[chunk_idx][0] ^= 0x80;
            fs::write(&tamper, serialize_raw_chunks(&parsed_header, &modified))
                .expect("write flipped chunk");
            assert!(
                matches!(
                    decrypt_file(&tamper, &pass),
                    Err(MalakaError::AuthenticationFailed)
                ),
                "flipped chunk {chunk_idx} must fail authentication"
            );
        }

        assert_eq!(count_tmp_files(&dir), 0, "no temp files left behind");
        assert!(!dir.join("payload.bin").exists(), "no partial output left");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_truncation_reorder_duplicate_and_trailing() {
        let dir = test_dir("fast_stream_tamper");
        let (_mlk, pass, orig) = make_tamper_fixture(&dir);
        let (parsed_header, chunks) = parse_raw_chunks(&orig);
        let tamper = dir.join("tamper.mlk");

        fs::write(&tamper, &orig[..HEADER_SIZE]).expect("write header only");
        assert!(
            matches!(
                decrypt_file(&tamper, &pass),
                Err(MalakaError::UnexpectedEof)
            ),
            "header-only must fail"
        );

        fs::write(&tamper, &orig[..orig.len() - 1]).expect("write truncated tail");
        assert!(
            decrypt_file(&tamper, &pass).is_err(),
            "truncated tail must fail"
        );

        fs::write(
            &tamper,
            serialize_raw_chunks(&parsed_header, &chunks[0..chunks.len() - 1]),
        )
        .expect("write dropped final chunk");
        assert!(
            matches!(
                decrypt_file(&tamper, &pass),
                Err(MalakaError::AuthenticationFailed)
            ),
            "dropped final chunk must fail authentication"
        );

        let reordered = vec![
            chunks[0].clone(),
            chunks[2].clone(),
            chunks[1].clone(),
            chunks[3].clone(),
        ];
        fs::write(&tamper, serialize_raw_chunks(&parsed_header, &reordered))
            .expect("write reordered");
        assert!(
            matches!(
                decrypt_file(&tamper, &pass),
                Err(MalakaError::AuthenticationFailed)
            ),
            "reordered chunks must fail"
        );

        let duplicated = vec![
            chunks[0].clone(),
            chunks[1].clone(),
            chunks[1].clone(),
            chunks[2].clone(),
            chunks[3].clone(),
        ];
        fs::write(&tamper, serialize_raw_chunks(&parsed_header, &duplicated))
            .expect("write duplicated");
        assert!(
            matches!(
                decrypt_file(&tamper, &pass),
                Err(MalakaError::AuthenticationFailed)
            ),
            "duplicated chunk must fail"
        );

        for extra in [&[0xAA][..], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE][..]] {
            let mut trailing = orig.clone();
            trailing.extend_from_slice(extra);
            fs::write(&tamper, &trailing).expect("write trailing");
            assert!(
                decrypt_file(&tamper, &pass).is_err(),
                "trailing bytes len={} must fail",
                extra.len()
            );
        }

        assert_eq!(count_tmp_files(&dir), 0, "no temp files left behind");
        assert!(!dir.join("payload.bin").exists(), "no partial output left");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_cancel_cleans_up_temp_files() {
        let dir = test_dir("fast_cancel");
        let src = dir.join("cancel.bin");
        fs::write(&src, vec![0x33_u8; 4096]).expect("write source");
        let pass = Passphrase::new("cancel-pass");
        let header = fast_header(1024, AuthMode::Passphrase);

        let cancel_enc = AtomicBool::new(false);
        let enc = encrypt_file_with_header(&src, &pass, &header, &cancel_enc, |p| {
            if matches!(p.stage, OperationStage::Encrypting) {
                cancel_enc.store(true, Ordering::Release);
            }
        });
        assert!(
            matches!(enc, Err(MalakaError::Cancelled)),
            "encrypt must cancel"
        );
        assert_eq!(count_tmp_files(&dir), 0, "encrypt temp file cleaned up");

        let mlk = encrypt_file_with_header(&src, &pass, &header, &AtomicBool::new(false), |_| {})
            .expect("encrypt succeeds");
        fs::remove_file(&src).expect("remove source");

        let cancel_dec = AtomicBool::new(false);
        let dec = decrypt_file_with_progress(&mlk, &pass, &cancel_dec, |p| {
            if matches!(p.stage, OperationStage::Decrypting) {
                cancel_dec.store(true, Ordering::Release);
            }
        });
        assert!(
            matches!(dec, Err(MalakaError::Cancelled)),
            "decrypt must cancel"
        );
        assert_eq!(count_tmp_files(&dir), 0, "decrypt temp file cleaned up");
        assert!(
            !dir.join("cancel.bin").exists(),
            "cancelled output not committed"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn proptest_fast_kdf_roundtrip_arbitrary_bytes_and_chunk_sizes(
            payload in prop::collection::vec(any::<u8>(), 0..=4096),
            chunk_size in 1024_u32..=4096_u32,
        ) {
            let dir = test_dir("prop_fast");
            let src = dir.join("data.bin");
            fs::write(&src, &payload).expect("write payload");

            let pass = Passphrase::new("prop-test-passphrase");
            let header = fast_header(chunk_size, AuthMode::Passphrase);
            let cancel = AtomicBool::new(false);

            let mlk = encrypt_file_with_header(&src, &pass, &header, &cancel, |_| {})
                .expect("encrypt should succeed");
            let unlocked = decrypt_file(&mlk, &pass).expect("decrypt should succeed");

            let got = fs::read(&unlocked).expect("read unlocked");
            prop_assert_eq!(got, payload, "decrypted payload must match original");
            prop_assert_eq!(
                unlocked.file_name().and_then(|s| s.to_str()),
                Some("data (1).bin"),
                "collision auto-suffix expected when original still exists"
            );

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn rejects_empty_non_final_and_empty_trailing_final_chunks() {
        let dir = test_dir("empty_chunk_rules");
        let pass = Passphrase::new("chunk-rules-pass");
        let header = fast_header(1024, AuthMode::Passphrase);
        let key = derive_key(&pass, &header).expect("derive key");
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let header_bytes = header.to_bytes();

        let encode_meta = || {
            let name = b"msg.txt";
            let mut meta = Zeroizing::new(Vec::new());
            meta.extend_from_slice(&u16::try_from(name.len()).expect("u16").to_le_bytes());
            meta.extend_from_slice(name);
            let mut out = Vec::from(header_bytes);
            write_encrypted_chunk(
                &mut out,
                &cipher,
                &header.nonce_prefix,
                &header_bytes,
                0,
                ChunkKind::Intermediate,
                &mut meta,
            )
            .expect("write meta");
            out
        };

        // Empty intermediate chunk at i=1 followed by final "hi" at i=2 must fail.
        let mut bad_intermediate = encode_meta();
        let mut empty_mid = Zeroizing::new(Vec::new());
        write_encrypted_chunk(
            &mut bad_intermediate,
            &cipher,
            &header.nonce_prefix,
            &header_bytes,
            1,
            ChunkKind::Intermediate,
            &mut empty_mid,
        )
        .expect("write empty intermediate");
        let mut hi = Zeroizing::new(b"hi".to_vec());
        write_encrypted_chunk(
            &mut bad_intermediate,
            &cipher,
            &header.nonce_prefix,
            &header_bytes,
            2,
            ChunkKind::Final,
            &mut hi,
        )
        .expect("write final");
        let p_mid = dir.join("empty_mid.mlk");
        fs::write(&p_mid, bad_intermediate).expect("write fixture");
        assert!(
            matches!(
                decrypt_file(&p_mid, &pass),
                Err(MalakaError::InvalidChunkLength { .. })
            ),
            "empty intermediate chunk must be rejected"
        );

        // Non-empty i=1 followed by empty final at i=2 must fail.
        let mut bad_final = encode_meta();
        let mut hi2 = Zeroizing::new(b"hi".to_vec());
        write_encrypted_chunk(
            &mut bad_final,
            &cipher,
            &header.nonce_prefix,
            &header_bytes,
            1,
            ChunkKind::Intermediate,
            &mut hi2,
        )
        .expect("write i=1");
        let mut empty_final = Zeroizing::new(Vec::new());
        write_encrypted_chunk(
            &mut bad_final,
            &cipher,
            &header.nonce_prefix,
            &header_bytes,
            2,
            ChunkKind::Final,
            &mut empty_final,
        )
        .expect("write empty final i=2");
        let p_fin = dir.join("empty_fin_gt1.mlk");
        fs::write(&p_fin, bad_final).expect("write fixture");
        assert!(
            matches!(
                decrypt_file(&p_fin, &pass),
                Err(MalakaError::InvalidChunkLength { .. })
            ),
            "empty final chunk at i>1 must be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
