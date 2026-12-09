//! Streaming chunked XChaCha20-Poly1305 encryption and decryption with atomic temp-file commit.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::archive::{
    EncryptOptions, MAX_EXTRACTED_SIZE, extract_directory_archive, pack_directory_tar,
    resolve_compression, scan_directory_with_cancel, unwrap_malaka_io_error, wrap_malaka_io_error,
};
use crate::crypto::{
    ChunkKind, Passphrase, build_chunk_nonce, derive_key, random_nonce_prefix, random_salt,
};
use crate::error::MalakaError;
use crate::format::{
    AuthMode, CompressionId, FORMAT_VERSION_1, FORMAT_VERSION_2, HEADER_SIZE, HeaderInfo,
    POLY1305_TAG_LEN, PayloadKind,
};
use crate::naming::{
    MAX_FILE_SIZE, resolve_lock_output_path, resolve_lock_output_path_in_dir,
    resolve_unlock_directory_path, resolve_unlock_output_path, validate_decrypted_basename,
    validate_lock_file_handle, validate_lock_file_handle_with_override,
    validate_lock_input_with_override, validate_unlock_file_handle,
};

/// Maximum plaintext byte length of a filename inside Chunk 0 metadata (`u16::MAX`).
const MAX_METADATA_NAME_LEN: usize = 65_535;

/// Poly1305 authentication tag length as `u32`.
const TAG_LEN_U32: u32 = 16;

/// Minimum ciphertext byte length of v1 Chunk 0 (`u16` length + >=1B filename + Poly1305 tag).
const MIN_V1_CHUNK0_CT_LEN: u32 = 2 + 1 + TAG_LEN_U32;

/// Maximum ciphertext byte length of v1 Chunk 0 (`2 + 65535 + 16`).
const MAX_V1_CHUNK0_CT_LEN: u32 = 2 + 65_535 + TAG_LEN_U32;

/// Minimum ciphertext byte length of v2 Chunk 0 (`u8` kind + `u8` comp + `u16` len + >=1B name + tag).
const MIN_V2_CHUNK0_CT_LEN: u32 = 4 + 1 + TAG_LEN_U32;

/// Maximum ciphertext byte length of v2 Chunk 0 (`4 + 65535 + 16`).
const MAX_V2_CHUNK0_CT_LEN: u32 = 4 + 65_535 + TAG_LEN_U32;

/// Streaming copy buffer size for v2 single-file encryption/decryption (`64 KiB`).
const STREAM_COPY_BUF_SIZE: usize = 65_536;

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

/// Policy controlling which `.mlk` payload kinds are accepted during decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PayloadPolicy {
    /// Accepts both single files and directory archives (`.mlk` v1 and v2).
    #[default]
    Any,
    /// Accepts only single-file payloads; rejects `.mlk` v2 directory archives before extraction.
    SingleFileOnly,
}

/// Options controlling `.mlk` decryption behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct DecryptOptions {
    /// Policy controlling whether directory archive payloads are allowed.
    pub payload_policy: PayloadPolicy,
}

impl DecryptOptions {
    /// Creates decryption options with the specified [`PayloadPolicy`].
    #[must_use]
    pub const fn new(payload_policy: PayloadPolicy) -> Self {
        Self { payload_policy }
    }

    /// Returns a copy of these options with an updated [`PayloadPolicy`].
    #[must_use]
    pub const fn with_payload_policy(mut self, payload_policy: PayloadPolicy) -> Self {
        self.payload_policy = payload_policy;
        self
    }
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

/// Encrypts a single regular file OR a directory into a sibling `.mlk` v2 container with
/// configurable compression, progress updates, and cancellation support.
///
/// Leaves the original file or directory untouched. Directories are archived as streaming POSIX
/// tar payloads without writing any plaintext temporary files to disk.
///
/// # Errors
///
/// Returns [`MalakaError::Cancelled`] if `cancel` is set to `true`,
/// [`MalakaError::SymlinkNotSupported`] if the input or any directory entry is a symbolic link,
/// [`MalakaError::FileTooLarge`] if plaintext exceeds `1 GiB`, or other [`MalakaError`] variants
/// on validation, cryptographic, or I/O failure. Any partial sibling temp file is removed on drop.
pub fn encrypt_path_with_options<F>(
    input_path: impl AsRef<Path>,
    passphrase: &Passphrase,
    options: EncryptOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    let salt = random_salt()?;
    let nonce_prefix = random_nonce_prefix()?;
    let header = HeaderInfo::new_v2_passphrase(salt, nonce_prefix);
    encrypt_path_with_header(
        input_path.as_ref(),
        passphrase,
        &header,
        options,
        cancel,
        on_progress,
    )
}

/// Encrypts a single regular file into `output_dir` as an `.mlk` v2 container.
///
/// When `display_name_override` is `Some`, the validated override name is stored in encrypted
/// Chunk 0 metadata, used for smart compression extension detection, and used for the
/// collision-safe `.mlk` filename inside `output_dir`.
///
/// # Errors
///
/// Returns [`MalakaError::DirectoryNotSupported`] if `input_path` is a directory,
/// [`MalakaError::SymlinkNotSupported`] if `input_path` is a symbolic link,
/// [`MalakaError::InvalidFilename`] if the effective filename fails safety checks,
/// [`MalakaError::Cancelled`] if `cancel` is set to `true`, or other [`MalakaError`] variants
/// on validation, cryptographic, or I/O failure.
pub fn encrypt_file_to_dir<F>(
    input_path: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    display_name_override: Option<&str>,
    passphrase: &Passphrase,
    options: EncryptOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    let input_path = input_path.as_ref();
    let meta = fs::symlink_metadata(input_path)?;
    if meta.file_type().is_symlink() {
        return Err(MalakaError::SymlinkNotSupported);
    }
    if meta.is_dir() {
        return Err(MalakaError::DirectoryNotSupported);
    }
    encrypt_path_to_dir(
        input_path,
        output_dir,
        display_name_override,
        passphrase,
        options,
        cancel,
        on_progress,
    )
}

/// Encrypts a single regular file OR a directory into `output_dir` as an `.mlk` v2 container.
///
/// When `display_name_override` is `Some`, the validated override name is stored in encrypted
/// Chunk 0 metadata and used for the collision-safe `.mlk` filename inside `output_dir`.
///
/// # Errors
///
/// Returns [`MalakaError::Cancelled`] if `cancel` is set to `true`,
/// [`MalakaError::SymlinkNotSupported`] if the input or any directory entry is a symbolic link,
/// [`MalakaError::InvalidFilename`] if the effective name fails safety checks,
/// [`MalakaError::FileTooLarge`] if plaintext exceeds `1 GiB`, or other [`MalakaError`] variants
/// on validation, cryptographic, or I/O failure.
pub fn encrypt_path_to_dir<F>(
    input_path: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    display_name_override: Option<&str>,
    passphrase: &Passphrase,
    options: EncryptOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    let salt = random_salt()?;
    let nonce_prefix = random_nonce_prefix()?;
    let header = HeaderInfo::new_v2_passphrase(salt, nonce_prefix);
    encrypt_path_to_dir_with_header(
        input_path.as_ref(),
        Some(output_dir.as_ref()),
        display_name_override,
        passphrase,
        &header,
        options,
        cancel,
        on_progress,
    )
}

pub(crate) fn encrypt_path_with_header<F>(
    input_path: &Path,
    passphrase: &Passphrase,
    header: &HeaderInfo,
    options: EncryptOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    encrypt_path_to_dir_with_header(
        input_path,
        None,
        None,
        passphrase,
        header,
        options,
        cancel,
        on_progress,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threads explicit output directory, display name override, header, and progress callbacks"
)]
pub(crate) fn encrypt_path_to_dir_with_header<F>(
    input_path: &Path,
    output_dir: Option<&Path>,
    display_name_override: Option<&str>,
    passphrase: &Passphrase,
    header: &HeaderInfo,
    options: EncryptOptions,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    check_cancelled(cancel)?;
    header.validate_limits()?;
    if header.version != FORMAT_VERSION_2 {
        return Err(MalakaError::UnsupportedVersion {
            version: header.version,
        });
    }
    if header.auth_mode != AuthMode::Passphrase {
        return Err(MalakaError::AuthModeNotImplemented {
            mode: header.auth_mode,
        });
    }
    if let Some(dir) = output_dir {
        validate_output_dir(dir)?;
    }

    let meta = fs::symlink_metadata(input_path)?;
    if meta.file_type().is_symlink() {
        return Err(MalakaError::SymlinkNotSupported);
    }

    let max_chunk_name_len = usize::try_from(header.chunk_size)
        .unwrap_or(MAX_METADATA_NAME_LEN)
        .saturating_sub(4)
        .min(MAX_METADATA_NAME_LEN);

    if meta.is_dir() {
        return encrypt_directory_v2(
            input_path,
            output_dir,
            display_name_override,
            passphrase,
            header,
            options,
            max_chunk_name_len,
            cancel,
            &mut on_progress,
        );
    }

    if !meta.is_file() {
        return Err(MalakaError::NotARegularFile);
    }

    encrypt_single_file_v2(
        input_path,
        output_dir,
        display_name_override,
        passphrase,
        header,
        options,
        max_chunk_name_len,
        cancel,
        &mut on_progress,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper keeps explicit directory encryption parameters without a wrapper struct"
)]
fn encrypt_directory_v2<F: FnMut(ProgressUpdate)>(
    input_path: &Path,
    output_dir: Option<&Path>,
    display_name_override: Option<&str>,
    passphrase: &Passphrase,
    header: &HeaderInfo,
    options: EncryptOptions,
    max_chunk_name_len: usize,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<PathBuf, MalakaError> {
    let scan = scan_directory_with_cancel(input_path, cancel)?;
    let effective_dir_name = match display_name_override {
        Some(name) => validate_decrypted_basename(name)?.to_owned(),
        None => scan.dir_name,
    };
    if effective_dir_name.len() > max_chunk_name_len {
        return Err(MalakaError::InvalidFilename {
            reason: "directory name exceeds metadata chunk capacity",
        });
    }
    let target_dir = output_dir.unwrap_or(&scan.parent_dir);
    let (compression_id, deflate_level) =
        resolve_compression(options.compression, true, &effective_dir_name);

    on_progress(ProgressUpdate {
        stage: OperationStage::DerivingKey,
        bytes_processed: 0,
        total_bytes: scan.total_bytes,
    });
    check_cancelled(cancel)?;
    let key = derive_key(passphrase, header)?;
    check_cancelled(cancel)?;

    let (temp_file, guard) = TempFileGuard::create_sibling(target_dir)?;
    let mut writer = io::BufWriter::new(temp_file);
    let chunk_writer = start_v2_chunk_writer(
        &mut writer,
        header,
        &key,
        PayloadKind::DirectoryTar,
        compression_id,
        &effective_dir_name,
        cancel,
    )?;

    match compression_id {
        CompressionId::None => {
            let chunk_writer = pack_directory_tar(
                input_path,
                chunk_writer,
                scan.total_bytes,
                cancel,
                on_progress,
            )?;
            chunk_writer.finish()?;
        }
        CompressionId::Deflate => {
            let encoder = DeflateEncoder::new(chunk_writer, deflate_level);
            let encoder =
                pack_directory_tar(input_path, encoder, scan.total_bytes, cancel, on_progress)?;
            let chunk_writer = encoder.finish().map_err(unwrap_malaka_io_error)?;
            chunk_writer.finish()?;
        }
    }

    writer.flush()?;
    let file = writer
        .into_inner()
        .map_err(|err| MalakaError::Io(err.into_error()))?;
    file.sync_all()?;
    drop(file);

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        stage: OperationStage::Finalizing,
        bytes_processed: scan.total_bytes,
        total_bytes: scan.total_bytes,
    });

    guard.commit(|| {
        if output_dir.is_some() || display_name_override.is_some() {
            resolve_lock_output_path_in_dir(
                target_dir,
                &effective_dir_name,
                PayloadKind::DirectoryTar,
            )
        } else {
            resolve_lock_output_path(input_path)
        }
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper keeps explicit single-file encryption parameters without a wrapper struct"
)]
fn encrypt_single_file_v2<F: FnMut(ProgressUpdate)>(
    input_path: &Path,
    output_dir: Option<&Path>,
    display_name_override: Option<&str>,
    passphrase: &Passphrase,
    header: &HeaderInfo,
    options: EncryptOptions,
    max_chunk_name_len: usize,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<PathBuf, MalakaError> {
    let _precheck = validate_lock_input_with_override(input_path, display_name_override)?;
    let input_file = File::open(input_path)?;
    let input =
        validate_lock_file_handle_with_override(input_path, &input_file, display_name_override)?;
    if input.file_name.len() > max_chunk_name_len {
        return Err(MalakaError::InvalidFilename {
            reason: "filename exceeds metadata chunk capacity",
        });
    }
    let target_dir = output_dir.unwrap_or(&input.parent_dir);

    let (compression_id, deflate_level) =
        resolve_compression(options.compression, false, &input.file_name);

    on_progress(ProgressUpdate {
        stage: OperationStage::DerivingKey,
        bytes_processed: 0,
        total_bytes: input.size_bytes,
    });
    check_cancelled(cancel)?;
    let key = derive_key(passphrase, header)?;
    check_cancelled(cancel)?;

    let (temp_file, guard) = TempFileGuard::create_sibling(target_dir)?;
    let mut writer = io::BufWriter::new(temp_file);
    let chunk_writer = start_v2_chunk_writer(
        &mut writer,
        header,
        &key,
        PayloadKind::SingleFile,
        compression_id,
        &input.file_name,
        cancel,
    )?;

    let reader = input_file.take(MAX_FILE_SIZE + 1);
    match compression_id {
        CompressionId::None => {
            let mut chunk_writer = chunk_writer;
            copy_plaintext_for_v2_single_file(
                reader,
                &mut chunk_writer,
                input.size_bytes,
                cancel,
                on_progress,
            )?;
            chunk_writer.finish()?;
        }
        CompressionId::Deflate => {
            let mut encoder = DeflateEncoder::new(chunk_writer, deflate_level);
            copy_plaintext_for_v2_single_file(
                reader,
                &mut encoder,
                input.size_bytes,
                cancel,
                on_progress,
            )?;
            let chunk_writer = encoder.finish().map_err(unwrap_malaka_io_error)?;
            chunk_writer.finish()?;
        }
    }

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

    guard.commit(|| {
        if output_dir.is_some() || display_name_override.is_some() {
            resolve_lock_output_path_in_dir(target_dir, &input.file_name, PayloadKind::SingleFile)
        } else {
            resolve_lock_output_path(input_path)
        }
    })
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

/// Decrypts an `.mlk` v1 or v2 file with progress and cancellation hooks.
///
/// Transparently handles both v1 single-file containers and v2 containers (uncompressed or
/// DEFLATE-compressed single files and directory archives).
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
/// variants on wrong passphrase, tampering, truncation, unsafe filenames, decompression bombs,
/// or I/O failure.
pub fn decrypt_file_with_progress<F>(
    input_path: impl AsRef<Path>,
    passphrase: &Passphrase,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    decrypt_file_with_limit(
        input_path.as_ref(),
        passphrase,
        MAX_EXTRACTED_SIZE,
        cancel,
        on_progress,
    )
}

/// Decrypts an `.mlk` v1 or v2 file into `output_dir` with explicit [`DecryptOptions`].
///
/// When `options.payload_policy` is [`PayloadPolicy::SingleFileOnly`], `.mlk` v2 directory
/// archives are rejected with [`MalakaError::DirectoryPayloadNotSupported`] immediately after
/// authenticating Chunk 0 metadata and before writing any temporary files or extracting data.
///
/// # Errors
///
/// Returns [`MalakaError::DirectoryPayloadNotSupported`] when a directory archive is rejected
/// by `options.payload_policy`, [`MalakaError::Cancelled`] if `cancel` is set to `true`, or
/// other [`MalakaError`] variants on wrong passphrase, tampering, truncation, unsafe filenames,
/// decompression bombs, or I/O failure.
pub fn decrypt_file_to_dir<F>(
    input_path: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    passphrase: &Passphrase,
    options: DecryptOptions,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    decrypt_file_to_dir_with_limit(
        input_path.as_ref(),
        Some(output_dir.as_ref()),
        passphrase,
        options,
        MAX_EXTRACTED_SIZE,
        cancel,
        on_progress,
    )
}

pub(crate) fn decrypt_file_with_limit<F>(
    input_path: &Path,
    passphrase: &Passphrase,
    max_extracted_size: u64,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    decrypt_file_to_dir_with_limit(
        input_path,
        None,
        passphrase,
        DecryptOptions::default(),
        max_extracted_size,
        cancel,
        on_progress,
    )
}

pub(crate) fn decrypt_file_to_dir_with_limit<F>(
    input_path: &Path,
    output_dir: Option<&Path>,
    passphrase: &Passphrase,
    options: DecryptOptions,
    max_extracted_size: u64,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PathBuf, MalakaError>
where
    F: FnMut(ProgressUpdate),
{
    check_cancelled(cancel)?;
    if let Some(dir) = output_dir {
        validate_output_dir(dir)?;
    }
    let _precheck = crate::naming::validate_unlock_input(input_path)?;
    let input_file = File::open(input_path)?;
    let input = validate_unlock_file_handle(input_path, &input_file)?;
    let target_dir = output_dir.unwrap_or(&input.parent_dir);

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

    // Authenticate and decode Chunk 0 before touching disk for the output temp file/dir.
    let meta = read_and_decrypt_metadata(&mut reader, &cipher, &header, &header_bytes)?;

    if matches!(options.payload_policy, PayloadPolicy::SingleFileOnly)
        && meta.payload_kind == PayloadKind::DirectoryTar
    {
        return Err(MalakaError::DirectoryPayloadNotSupported);
    }

    if header.version == FORMAT_VERSION_1 {
        // Write directly to the temp file handle (no BufWriter) so plaintext chunks never sit
        // in an un-zeroized standard library heap buffer.
        let (mut temp_file, guard) = TempFileGuard::create_sibling(target_dir)?;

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

        return guard.commit(|| resolve_unlock_output_path(target_dir, &meta.root_name));
    }

    let mut chunk_reader = ChunkDecryptReader::new(
        &mut reader,
        &cipher,
        &header,
        &header_bytes,
        input.size_bytes,
        cancel,
        &mut on_progress,
    )?;

    decrypt_v2_payload(
        &mut chunk_reader,
        &meta,
        target_dir,
        input.size_bytes,
        max_extracted_size,
        cancel,
    )
}

fn decrypt_v2_payload<R: Read, F: FnMut(ProgressUpdate)>(
    chunk_reader: &mut ChunkDecryptReader<'_, R, F>,
    meta: &DecryptedMetadata,
    parent_dir: &Path,
    total_input_bytes: u64,
    max_extracted_size: u64,
    cancel: &AtomicBool,
) -> Result<PathBuf, MalakaError> {
    match meta.payload_kind {
        PayloadKind::SingleFile => {
            let (mut temp_file, guard) = TempFileGuard::create_sibling(parent_dir)?;
            let copy_res = match meta.compression {
                CompressionId::None => {
                    let mut bounded =
                        BoundedAntiBombReader::new(&mut *chunk_reader, max_extracted_size);
                    copy_decrypted_to_file(&mut bounded, &mut temp_file, cancel)
                }
                CompressionId::Deflate => {
                    let decoder = DeflateDecoder::new(&mut *chunk_reader);
                    let mut bounded = BoundedAntiBombReader::new(decoder, max_extracted_size);
                    copy_decrypted_to_file(&mut bounded, &mut temp_file, cancel)
                }
            };
            if let Err(err) = copy_res {
                return Err(resolve_stream_decrypt_error(
                    chunk_reader,
                    meta.compression,
                    err,
                ));
            }
            chunk_reader.finish_and_verify()?;

            temp_file.sync_all()?;
            drop(temp_file);

            check_cancelled(cancel)?;
            (chunk_reader.on_progress)(ProgressUpdate {
                stage: OperationStage::Finalizing,
                bytes_processed: total_input_bytes,
                total_bytes: total_input_bytes,
            });

            guard.commit(|| resolve_unlock_output_path(parent_dir, &meta.root_name))
        }
        PayloadKind::DirectoryTar => {
            let extract_res = match meta.compression {
                CompressionId::None => {
                    let bounded =
                        BoundedAntiBombReader::new(&mut *chunk_reader, max_extracted_size);
                    extract_directory_archive(bounded, parent_dir, cancel)
                }
                CompressionId::Deflate => {
                    let decoder = DeflateDecoder::new(&mut *chunk_reader);
                    let bounded = BoundedAntiBombReader::new(decoder, max_extracted_size);
                    extract_directory_archive(bounded, parent_dir, cancel)
                }
            };
            let dir_guard = match extract_res {
                Ok(guard) => guard,
                Err(err) => {
                    return Err(resolve_stream_decrypt_error(
                        chunk_reader,
                        meta.compression,
                        err,
                    ));
                }
            };

            // Authenticate any trailing tar padding and verify Final chunk + no TrailingData
            // BEFORE atomically committing the extracted directory.
            chunk_reader.finish_and_verify()?;

            check_cancelled(cancel)?;
            (chunk_reader.on_progress)(ProgressUpdate {
                stage: OperationStage::Finalizing,
                bytes_processed: total_input_bytes,
                total_bytes: total_input_bytes,
            });

            dir_guard.commit(|| resolve_unlock_directory_path(parent_dir, &meta.root_name))
        }
    }
}

struct DecryptedMetadata {
    payload_kind: PayloadKind,
    compression: CompressionId,
    root_name: String,
}

fn read_and_decrypt_metadata<R: Read>(
    reader: &mut R,
    cipher: &XChaCha20Poly1305,
    header: &HeaderInfo,
    header_bytes: &[u8; HEADER_SIZE],
) -> Result<DecryptedMetadata, MalakaError> {
    let ct_len = read_opt_u32_le(reader)?.ok_or(MalakaError::UnexpectedEof)?;
    let (min_ct, max_ct_cap) = if header.version == FORMAT_VERSION_1 {
        (MIN_V1_CHUNK0_CT_LEN, MAX_V1_CHUNK0_CT_LEN)
    } else {
        (MIN_V2_CHUNK0_CT_LEN, MAX_V2_CHUNK0_CT_LEN)
    };
    let max_chunk0_ct = header
        .chunk_size
        .saturating_add(TAG_LEN_U32)
        .min(max_ct_cap);
    if !(min_ct..=max_chunk0_ct).contains(&ct_len) {
        return Err(MalakaError::InvalidChunkLength { length: ct_len });
    }

    let ct_len_usize =
        usize::try_from(ct_len).map_err(|_| MalakaError::InvalidChunkLength { length: ct_len })?;
    let mut buf = Zeroizing::new(vec![0_u8; ct_len_usize]);
    read_exact_or_eof(reader, &mut buf)?;

    let nonce_bytes = build_chunk_nonce(&header.nonce_prefix, 0, ChunkKind::Intermediate)?;
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .decrypt_in_place(&nonce, header_bytes, &mut *buf)
        .map_err(|_| MalakaError::AuthenticationFailed)?;

    if header.version == FORMAT_VERSION_1 {
        if buf.len() < 2 {
            return Err(MalakaError::InvalidMetadata);
        }
        let name_len = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
        if buf.len() != 2 + name_len {
            return Err(MalakaError::InvalidMetadata);
        }
        let raw_name = std::str::from_utf8(&buf[2..]).map_err(|_| MalakaError::InvalidMetadata)?;
        let safe_name = validate_decrypted_basename(raw_name)?;
        return Ok(DecryptedMetadata {
            payload_kind: PayloadKind::SingleFile,
            compression: CompressionId::None,
            root_name: safe_name.to_owned(),
        });
    }

    if buf.len() < 4 {
        return Err(MalakaError::InvalidMetadata);
    }
    let payload_kind = PayloadKind::try_from(buf[0])?;
    let compression = CompressionId::try_from(buf[1])?;
    let name_len = usize::from(u16::from_le_bytes([buf[2], buf[3]]));
    if buf.len() != 4 + name_len {
        return Err(MalakaError::InvalidMetadata);
    }
    let raw_name = std::str::from_utf8(&buf[4..]).map_err(|_| MalakaError::InvalidMetadata)?;
    let safe_name = validate_decrypted_basename(raw_name)?;
    Ok(DecryptedMetadata {
        payload_kind,
        compression,
        root_name: safe_name.to_owned(),
    })
}

fn start_v2_chunk_writer<'a, W: Write>(
    writer: &'a mut W,
    header: &'a HeaderInfo,
    key: &crate::crypto::DerivedKey,
    payload_kind: PayloadKind,
    compression: CompressionId,
    root_name: &str,
    cancel: &'a AtomicBool,
) -> Result<ChunkEncryptWriter<'a, W>, MalakaError> {
    let header_bytes = header.to_bytes();
    writer.write_all(&header_bytes)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let chunk_size =
        usize::try_from(header.chunk_size).map_err(|_| MalakaError::InvalidHeaderParams {
            reason: "chunk_size does not fit in platform usize",
        })?;

    // v2 Chunk 0: `u8(payload_kind) || u8(compression_id) || u16_le(name_len) || root_name_utf8`.
    let name_bytes = root_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| MalakaError::InvalidFilename {
        reason: "filename exceeds 65535 bytes",
    })?;
    let mut meta_buf = Zeroizing::new(Vec::with_capacity(4 + name_bytes.len() + POLY1305_TAG_LEN));
    meta_buf.push(payload_kind.as_u8());
    meta_buf.push(compression.as_u8());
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

    Ok(ChunkEncryptWriter {
        writer,
        cipher,
        nonce_prefix: header.nonce_prefix,
        header_bytes,
        chunk_size,
        buf: Zeroizing::new(Vec::with_capacity(chunk_size + POLY1305_TAG_LEN)),
        chunk_index: 1,
        cancel,
    })
}

fn copy_plaintext_for_v2_single_file<R: Read, W: Write, F: FnMut(ProgressUpdate)>(
    mut reader: R,
    writer: &mut W,
    total_bytes: u64,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<(), MalakaError> {
    let mut buf = Zeroizing::new(vec![0_u8; STREAM_COPY_BUF_SIZE]);
    let mut bytes_processed = 0_u64;

    loop {
        check_cancelled(cancel)?;
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(MalakaError::Io(err)),
        };

        let n_u64 = u64::try_from(n).map_err(|_| MalakaError::InvalidHeaderParams {
            reason: "chunk length exceeds u64",
        })?;
        bytes_processed = bytes_processed.saturating_add(n_u64);
        if bytes_processed > MAX_FILE_SIZE {
            return Err(MalakaError::FileTooLarge {
                size: bytes_processed,
                max: MAX_FILE_SIZE,
            });
        }

        writer
            .write_all(&buf[..n])
            .map_err(unwrap_malaka_io_error)?;
        on_progress(ProgressUpdate {
            stage: OperationStage::Encrypting,
            bytes_processed,
            total_bytes,
        });
    }

    if bytes_processed == 0 {
        on_progress(ProgressUpdate {
            stage: OperationStage::Encrypting,
            bytes_processed: 0,
            total_bytes,
        });
    }

    Ok(())
}

fn copy_decrypted_to_file<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    cancel: &AtomicBool,
) -> Result<(), MalakaError> {
    let mut buf = Zeroizing::new(vec![0_u8; STREAM_COPY_BUF_SIZE]);
    loop {
        check_cancelled(cancel)?;
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(unwrap_malaka_io_error(err)),
        };
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

fn resolve_stream_decrypt_error<R: Read, F: FnMut(ProgressUpdate)>(
    chunk_reader: &mut ChunkDecryptReader<'_, R, F>,
    compression: CompressionId,
    err: MalakaError,
) -> MalakaError {
    if let Some(chunk_err) = chunk_reader.take_error() {
        return chunk_err;
    }
    if matches!(compression, CompressionId::Deflate) {
        if let MalakaError::Io(io_err) = &err {
            if matches!(
                io_err.kind(),
                ErrorKind::InvalidInput | ErrorKind::InvalidData | ErrorKind::UnexpectedEof
            ) {
                return MalakaError::DecompressionFailed;
            }
        }
    }
    err
}

/// Streaming `Write` adapter that frames and encrypts plaintext chunks on the fly.
///
/// Holds up to one `chunk_size` buffer in `Zeroizing<Vec<u8>>` so `finish()` can always tag the
/// last chunk with [`ChunkKind::Final`], matching the `.mlk` chunk framing specification.
struct ChunkEncryptWriter<'a, W: Write> {
    writer: &'a mut W,
    cipher: XChaCha20Poly1305,
    nonce_prefix: [u8; 16],
    header_bytes: [u8; HEADER_SIZE],
    chunk_size: usize,
    buf: Zeroizing<Vec<u8>>,
    chunk_index: u64,
    cancel: &'a AtomicBool,
}

impl<W: Write> ChunkEncryptWriter<'_, W> {
    fn flush_intermediate(&mut self) -> Result<(), MalakaError> {
        write_encrypted_chunk(
            self.writer,
            &self.cipher,
            &self.nonce_prefix,
            &self.header_bytes,
            self.chunk_index,
            ChunkKind::Intermediate,
            &mut self.buf,
        )?;
        self.buf.clear();
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(MalakaError::ChunkIndexOverflow)?;
        Ok(())
    }

    fn finish(mut self) -> Result<(), MalakaError> {
        check_cancelled(self.cancel)?;
        write_encrypted_chunk(
            self.writer,
            &self.cipher,
            &self.nonce_prefix,
            &self.header_bytes,
            self.chunk_index,
            ChunkKind::Final,
            &mut self.buf,
        )?;
        self.buf.clear();
        Ok(())
    }
}

impl<W: Write> Write for ChunkEncryptWriter<'_, W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        if total == 0 {
            return Ok(0);
        }
        if self.cancel.load(Ordering::Acquire) {
            return Err(wrap_malaka_io_error(MalakaError::Cancelled));
        }

        while !data.is_empty() {
            if self.buf.len() == self.chunk_size {
                self.flush_intermediate().map_err(wrap_malaka_io_error)?;
            }
            let space = self.chunk_size - self.buf.len();
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }

        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Streaming `Read` adapter that decrypts and authenticates `.mlk` payload chunks on demand.
struct ChunkDecryptReader<'a, R: Read, F: FnMut(ProgressUpdate)> {
    reader: &'a mut R,
    cipher: &'a XChaCha20Poly1305,
    nonce_prefix: [u8; 16],
    header_bytes: [u8; HEADER_SIZE],
    max_ct_len: u32,
    total_input_bytes: u64,
    cancel: &'a AtomicBool,
    on_progress: &'a mut F,
    plain_buf: Zeroizing<Vec<u8>>,
    plain_pos: usize,
    next_ct_len: Option<u32>,
    chunk_index: u64,
    bytes_processed: u64,
    finished: bool,
    last_error: Option<MalakaError>,
}

impl<'a, R: Read, F: FnMut(ProgressUpdate)> ChunkDecryptReader<'a, R, F> {
    fn new(
        reader: &'a mut R,
        cipher: &'a XChaCha20Poly1305,
        header: &HeaderInfo,
        header_bytes: &[u8; HEADER_SIZE],
        total_input_bytes: u64,
        cancel: &'a AtomicBool,
        on_progress: &'a mut F,
    ) -> Result<Self, MalakaError> {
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
        let first_ct_len = read_opt_u32_le(reader)?;
        if first_ct_len.is_none() {
            return Err(MalakaError::UnexpectedEof);
        }

        Ok(Self {
            reader,
            cipher,
            nonce_prefix: header.nonce_prefix,
            header_bytes: *header_bytes,
            max_ct_len,
            total_input_bytes,
            cancel,
            on_progress,
            plain_buf: Zeroizing::new(Vec::with_capacity(max_ct_usize)),
            plain_pos: 0,
            next_ct_len: first_ct_len,
            chunk_index: 1,
            bytes_processed: 0,
            finished: false,
            last_error: None,
        })
    }

    fn take_error(&mut self) -> Option<MalakaError> {
        self.last_error.take()
    }

    fn fill_next_chunk(&mut self) -> Result<bool, MalakaError> {
        if self.finished {
            return Ok(false);
        }
        check_cancelled(self.cancel)?;

        let Some(ct_len) = self.next_ct_len else {
            self.finished = true;
            return Ok(false);
        };

        if ct_len < TAG_LEN_U32 || ct_len > self.max_ct_len {
            return Err(MalakaError::InvalidChunkLength { length: ct_len });
        }
        let ct_usize = usize::try_from(ct_len)
            .map_err(|_| MalakaError::InvalidChunkLength { length: ct_len })?;
        self.plain_buf.resize(ct_usize, 0);
        read_exact_or_eof(self.reader, &mut self.plain_buf)?;

        let upcoming = match read_opt_u32_le(self.reader) {
            Ok(opt) => opt,
            Err(MalakaError::UnexpectedEof) => return Err(MalakaError::TrailingData),
            Err(err) => return Err(err),
        };
        let kind = if upcoming.is_none() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };

        if matches!(kind, ChunkKind::Intermediate) && ct_len == TAG_LEN_U32 {
            return Err(MalakaError::InvalidChunkLength { length: ct_len });
        }
        if matches!(kind, ChunkKind::Final) && self.chunk_index > 1 && ct_len == TAG_LEN_U32 {
            return Err(MalakaError::InvalidChunkLength { length: ct_len });
        }

        let nonce_bytes = build_chunk_nonce(&self.nonce_prefix, self.chunk_index, kind)?;
        let nonce = XNonce::from(nonce_bytes);
        self.cipher
            .decrypt_in_place(&nonce, &self.header_bytes, &mut *self.plain_buf)
            .map_err(|_| MalakaError::AuthenticationFailed)?;

        let plain_len =
            u64::try_from(self.plain_buf.len()).map_err(|_| MalakaError::InvalidHeaderParams {
                reason: "decrypted chunk exceeds u64",
            })?;
        self.bytes_processed = self.bytes_processed.saturating_add(plain_len);
        (self.on_progress)(ProgressUpdate {
            stage: OperationStage::Decrypting,
            bytes_processed: self.bytes_processed,
            total_bytes: self.total_input_bytes,
        });

        self.plain_pos = 0;
        self.next_ct_len = upcoming;
        if upcoming.is_none() {
            self.finished = true;
        }
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(MalakaError::ChunkIndexOverflow)?;

        Ok(true)
    }

    fn finish_and_verify(&mut self) -> Result<(), MalakaError> {
        if let Some(err) = self.last_error.take() {
            return Err(err);
        }
        while !self.finished {
            let _ = self.fill_next_chunk()?;
        }
        self.plain_buf.clear();
        self.plain_pos = 0;
        Ok(())
    }
}

impl<R: Read, F: FnMut(ProgressUpdate)> Read for ChunkDecryptReader<'_, R, F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.plain_pos >= self.plain_buf.len() {
            match self.fill_next_chunk() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(err) => {
                    self.last_error = Some(err);
                    return Err(io::Error::other("chunk decryption failed"));
                }
            }
        }
        let avail = &self.plain_buf[self.plain_pos..];
        let to_copy = out.len().min(avail.len());
        out[..to_copy].copy_from_slice(&avail[..to_copy]);
        self.plain_pos += to_copy;
        Ok(to_copy)
    }
}

/// Hard anti-bomb byte limiter that fails with [`MalakaError::FileTooLarge`] if the inner stream
/// produces more than `max_size` bytes.
struct BoundedAntiBombReader<R> {
    inner: R,
    remaining: u64,
    max_size: u64,
}

impl<R> BoundedAntiBombReader<R> {
    const fn new(inner: R, max_size: u64) -> Self {
        Self {
            inner,
            remaining: max_size,
            max_size,
        }
    }
}

impl<R: Read> Read for BoundedAntiBombReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0_u8; 1];
            loop {
                match self.inner.read(&mut probe) {
                    Ok(0) => return Ok(0),
                    Ok(_) => {
                        return Err(wrap_malaka_io_error(MalakaError::FileTooLarge {
                            size: self.max_size.saturating_add(1),
                            max: self.max_size,
                        }));
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }
        }

        let cap = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let to_read = buf.len().min(cap);
        let n = self.inner.read(&mut buf[..to_read])?;
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        self.remaining = self.remaining.saturating_sub(n_u64);
        Ok(n)
    }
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

fn validate_output_dir(output_dir: &Path) -> Result<(), MalakaError> {
    let meta = fs::metadata(output_dir)?;
    if !meta.is_dir() {
        return Err(MalakaError::Io(io::Error::new(
            ErrorKind::NotADirectory,
            "output directory path is not a directory",
        )));
    }
    Ok(())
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

    fn fast_v2_header(chunk_size: u32) -> HeaderInfo {
        let mut header = fast_header(chunk_size, AuthMode::Passphrase);
        header.version = FORMAT_VERSION_2;
        header
    }

    fn count_all_temp_artifacts(dir: &Path) -> usize {
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry.file_name().to_str().is_some_and(|name| {
                    name.starts_with(".malaka-tmp-") || name.starts_with(".malaka-dir-tmp-")
                })
            })
            .count()
    }

    fn inspect_v2_chunk0_metadata(mlk_path: &Path, pass: &Passphrase) -> DecryptedMetadata {
        let mut file = File::open(mlk_path).expect("open mlk");
        let header_bytes = read_header_exact(&mut file).expect("read header");
        let header = HeaderInfo::from_bytes(&header_bytes).expect("parse header");
        let key = derive_key(pass, &header).expect("derive key");
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        read_and_decrypt_metadata(&mut file, &cipher, &header, &header_bytes)
            .expect("decrypt chunk 0")
    }

    #[test]
    fn v2_single_file_auto_compresses_text_and_skips_jpg() {
        let dir = test_dir("v2_single_compression");
        let pass = Passphrase::new("v2-single-pass");
        let cancel = AtomicBool::new(false);

        // Highly compressible text file (128 KiB of repeated text).
        let txt_src = dir.join("notes.txt");
        let text_payload = "Malaka offline encryption engine v2 smart compression.\n"
            .repeat(2_400)
            .into_bytes();
        fs::write(&txt_src, &text_payload).expect("write notes.txt");

        let header_txt = fast_v2_header(65_536);
        let mlk_txt = encrypt_path_with_header(
            &txt_src,
            &pass,
            &header_txt,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt notes.txt");

        let info_txt = inspect_file(&mlk_txt).expect("inspect v2 mlk");
        assert_eq!(info_txt.version, FORMAT_VERSION_2, "must emit v2 header");

        let meta_txt = inspect_v2_chunk0_metadata(&mlk_txt, &pass);
        assert_eq!(
            meta_txt.payload_kind,
            PayloadKind::SingleFile,
            "kind mismatch"
        );
        assert_eq!(
            meta_txt.compression,
            CompressionId::Deflate,
            "Auto must compress .txt with Deflate"
        );

        let compressed_size = fs::metadata(&mlk_txt).expect("stat mlk").len();
        assert!(
            compressed_size < u64::try_from(text_payload.len()).expect("len u64") / 4,
            "compressed .mlk ({compressed_size}) should be much smaller than plaintext ({})",
            text_payload.len()
        );

        fs::remove_file(&txt_src).expect("remove txt source");
        let restored_txt = decrypt_file(&mlk_txt, &pass).expect("decrypt v2 txt");
        assert_eq!(restored_txt, txt_src, "restored txt path mismatch");
        assert_eq!(
            fs::read(&restored_txt).expect("read restored txt"),
            text_payload,
            "restored txt bytes mismatch"
        );

        // Already-compressed .jpg must stay CompressionId::None under Auto.
        let jpg_src = dir.join("photo.JPG");
        let jpg_payload: Vec<u8> = (0..20_000_usize)
            .map(|i| u8::try_from((i * 31 + 7) % 256).expect("byte"))
            .collect();
        fs::write(&jpg_src, &jpg_payload).expect("write photo.JPG");

        let header_jpg = fast_v2_header(65_536);
        let mlk_jpg = encrypt_path_with_header(
            &jpg_src,
            &pass,
            &header_jpg,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt photo.JPG");

        let meta_jpg = inspect_v2_chunk0_metadata(&mlk_jpg, &pass);
        assert_eq!(
            meta_jpg.compression,
            CompressionId::None,
            "Auto must skip compression for .JPG"
        );
        fs::remove_file(&jpg_src).expect("remove jpg source");
        let restored_jpg = decrypt_file(&mlk_jpg, &pass).expect("decrypt v2 jpg");
        assert_eq!(
            fs::read(&restored_jpg).expect("read restored jpg"),
            jpg_payload,
            "restored jpg bytes mismatch"
        );

        // 0-byte file with Deflate enabled must round-trip cleanly.
        let empty_src = dir.join("empty.txt");
        fs::write(&empty_src, b"").expect("write empty.txt");
        let header_empty = fast_v2_header(65_536);
        let mlk_empty = encrypt_path_with_header(
            &empty_src,
            &pass,
            &header_empty,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt empty.txt");
        fs::remove_file(&empty_src).expect("remove empty source");
        let restored_empty = decrypt_file(&mlk_empty, &pass).expect("decrypt empty.txt");
        assert!(
            fs::read(&restored_empty).expect("read empty").is_empty(),
            "restored empty file must be 0 bytes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_folder_roundtrip_nested_empty_dotfiles_unicode_and_collisions() {
        let dir = test_dir("v2_folder_roundtrip");
        let pass = Passphrase::new("v2-folder-pass");
        let cancel = AtomicBool::new(false);

        let root = dir.join("project v1.0");
        fs::create_dir_all(root.join("src/nested")).expect("mkdir nested");
        fs::create_dir_all(root.join("empty_sub/deep_empty")).expect("mkdir empty_sub");
        fs::write(root.join("README.md"), b"# Project\n".repeat(500)).expect("write readme");
        fs::write(root.join(".env"), b"MODE=offline\n").expect("write dotfile");
        fs::write(
            root.join("src/nested/résumé 📄.txt"),
            "日本語データ".as_bytes(),
        )
        .expect("write unicode file");

        let header = fast_v2_header(4_096);
        let mlk_path = encrypt_path_with_header(
            &root,
            &pass,
            &header,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt folder");
        assert_eq!(
            mlk_path,
            dir.join("project v1.0.mlk"),
            "dotted folder lock output must preserve full folder name"
        );

        let meta = inspect_v2_chunk0_metadata(&mlk_path, &pass);
        assert_eq!(
            meta.payload_kind,
            PayloadKind::DirectoryTar,
            "kind mismatch"
        );
        assert_eq!(
            meta.compression,
            CompressionId::Deflate,
            "compression mismatch"
        );
        assert_eq!(meta.root_name, "project v1.0", "root_name mismatch");

        // Decrypt while original folder still exists -> collision suffixes to `project v1.0 (1)`.
        let unlocked = decrypt_file(&mlk_path, &pass).expect("decrypt folder with collision");
        assert_eq!(
            unlocked,
            dir.join("project v1.0 (1)"),
            "collided folder unlock must suffix without splitting dots"
        );
        assert!(
            unlocked.join("empty_sub/deep_empty").is_dir(),
            "empty subdirectories must be preserved"
        );
        assert_eq!(
            fs::read(unlocked.join("README.md")).expect("read README"),
            b"# Project\n".repeat(500),
            "README contents mismatch"
        );
        assert_eq!(
            fs::read(unlocked.join(".env")).expect("read .env"),
            b"MODE=offline\n",
            "dotfile contents mismatch"
        );
        assert_eq!(
            fs::read(unlocked.join("src/nested/résumé 📄.txt")).expect("read unicode"),
            "日本語データ".as_bytes(),
            "unicode file contents mismatch"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "no temp files or dirs may remain"
        );

        // Empty root directory round-trip.
        let empty_root = dir.join("empty-root");
        fs::create_dir_all(&empty_root).expect("mkdir empty-root");
        let empty_header = fast_v2_header(4_096);
        let empty_mlk = encrypt_path_with_header(
            &empty_root,
            &pass,
            &empty_header,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt empty root");
        fs::remove_dir(&empty_root).expect("remove empty root");
        let restored_empty_root = decrypt_file(&empty_mlk, &pass).expect("decrypt empty root");
        assert_eq!(restored_empty_root, empty_root, "empty root path mismatch");
        assert!(
            restored_empty_root.is_dir(),
            "empty root must be a directory"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn craft_v2_mlk_with_raw_payload(
        mlk_path: &Path,
        pass: &Passphrase,
        payload_kind: PayloadKind,
        compression: CompressionId,
        root_name: &str,
        raw_payload: &[u8],
    ) {
        let header = fast_v2_header(4_096);
        let key = derive_key(pass, &header).expect("derive key");
        let cancel = AtomicBool::new(false);
        let mut out = Vec::new();
        let chunk_writer = start_v2_chunk_writer(
            &mut out,
            &header,
            &key,
            payload_kind,
            compression,
            root_name,
            &cancel,
        )
        .expect("start v2 writer");
        match compression {
            CompressionId::None => {
                let mut w = chunk_writer;
                w.write_all(raw_payload).expect("write payload");
                w.finish().expect("finish chunks");
            }
            CompressionId::Deflate => {
                let mut enc = DeflateEncoder::new(chunk_writer, flate2::Compression::best());
                enc.write_all(raw_payload).expect("write deflate payload");
                let w = enc.finish().expect("finish deflate");
                w.finish().expect("finish chunks");
            }
        }
        fs::write(mlk_path, out).expect("write crafted v2 mlk");
    }

    fn build_raw_tar_with_raw_header_path(
        raw_name_bytes: &[u8],
        entry_type: tar::EntryType,
        data: &[u8],
    ) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_size(u64::try_from(data.len()).expect("len u64"));
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        let raw = header.as_mut_bytes();
        raw[0..raw_name_bytes.len()].copy_from_slice(raw_name_bytes);
        header.set_cksum();

        let mut tar_bytes = Vec::new();
        tar_bytes.extend_from_slice(header.as_bytes());
        tar_bytes.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar_bytes.resize(tar_bytes.len() + (512 - rem), 0);
        }
        // Two 512-byte zero EOF blocks.
        tar_bytes.resize(tar_bytes.len() + 1024, 0);
        tar_bytes
    }

    #[test]
    fn v2_adversarial_tar_slip_absolute_path_and_symlink_entries_rejected() {
        let dir = test_dir("v2_adversarial_tar");
        let pass = Passphrase::new("adversarial-pass");

        // 1. Tar slip (`../evil.txt`).
        let slip_tar =
            build_raw_tar_with_raw_header_path(b"../evil.txt", tar::EntryType::Regular, b"pwn");
        let slip_mlk = dir.join("slip.mlk");
        craft_v2_mlk_with_raw_payload(
            &slip_mlk,
            &pass,
            PayloadKind::DirectoryTar,
            CompressionId::None,
            "victim",
            &slip_tar,
        );
        assert!(
            matches!(
                decrypt_file(&slip_mlk, &pass),
                Err(MalakaError::InvalidFilename { .. })
            ),
            "tar slip ../evil.txt must be rejected"
        );
        assert!(
            !dir.join("evil.txt").exists(),
            "tar slip must not write outside"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "temp dir must be cleaned up"
        );

        // 2. Absolute path (`/etc/passwd`).
        let abs_tar =
            build_raw_tar_with_raw_header_path(b"/etc/passwd", tar::EntryType::Regular, b"pwn");
        let abs_mlk = dir.join("abs.mlk");
        craft_v2_mlk_with_raw_payload(
            &abs_mlk,
            &pass,
            PayloadKind::DirectoryTar,
            CompressionId::Deflate,
            "victim",
            &abs_tar,
        );
        assert!(
            matches!(
                decrypt_file(&abs_mlk, &pass),
                Err(MalakaError::InvalidFilename { .. })
            ),
            "absolute path entry must be rejected"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "temp dir must be cleaned up"
        );

        // 3. Symlink entry inside tar archive.
        let sym_tar = build_raw_tar_with_raw_header_path(b"link.txt", tar::EntryType::Symlink, b"");
        let sym_mlk = dir.join("sym.mlk");
        craft_v2_mlk_with_raw_payload(
            &sym_mlk,
            &pass,
            PayloadKind::DirectoryTar,
            CompressionId::None,
            "victim",
            &sym_tar,
        );
        assert!(
            matches!(
                decrypt_file(&sym_mlk, &pass),
                Err(MalakaError::SymlinkNotSupported)
            ),
            "symlink tar entry must be rejected with SymlinkNotSupported"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "temp dir must be cleaned up"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_decompression_bomb_rejected_and_cleans_up_temp() {
        let dir = test_dir("v2_bomb");
        let pass = Passphrase::new("bomb-pass");
        let cancel = AtomicBool::new(false);

        // 256 KiB of zeros compresses to < 500 bytes via DEFLATE.
        let bomb_bytes = vec![0_u8; 256 * 1024];
        let single_bomb_mlk = dir.join("single_bomb.mlk");
        craft_v2_mlk_with_raw_payload(
            &single_bomb_mlk,
            &pass,
            PayloadKind::SingleFile,
            CompressionId::Deflate,
            "bomb.bin",
            &bomb_bytes,
        );
        assert!(
            fs::metadata(&single_bomb_mlk).expect("stat bomb").len() < 2048,
            "compressed bomb fixture should be tiny"
        );

        let res = decrypt_file_with_limit(&single_bomb_mlk, &pass, 64 * 1024, &cancel, |_| {});
        assert!(
            matches!(res, Err(MalakaError::FileTooLarge { .. })),
            "single-file decompression bomb exceeding limit must fail with FileTooLarge"
        );
        assert!(
            !dir.join("bomb.bin").exists(),
            "bomb output must not be committed"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "temp file must be cleaned up"
        );

        // Directory tar decompression bomb.
        let tar_bomb =
            build_raw_tar_with_raw_header_path(b"huge.bin", tar::EntryType::Regular, &bomb_bytes);
        let dir_bomb_mlk = dir.join("dir_bomb.mlk");
        craft_v2_mlk_with_raw_payload(
            &dir_bomb_mlk,
            &pass,
            PayloadKind::DirectoryTar,
            CompressionId::Deflate,
            "bomb_dir",
            &tar_bomb,
        );
        let res_dir = decrypt_file_with_limit(&dir_bomb_mlk, &pass, 64 * 1024, &cancel, |_| {});
        assert!(
            matches!(res_dir, Err(MalakaError::FileTooLarge { .. })),
            "directory decompression bomb exceeding limit must fail with FileTooLarge"
        );
        assert!(
            !dir.join("bomb_dir").exists(),
            "bomb dir must not be committed"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "temp dir must be cleaned up"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_folder_cancel_mid_operation_cleans_up_temp() {
        let dir = test_dir("v2_folder_cancel");
        let pass = Passphrase::new("cancel-folder-pass");
        let root = dir.join("big-folder");
        fs::create_dir_all(&root).expect("mkdir");
        for i in 0..8_u8 {
            let data = vec![i.wrapping_add(1); 16 * 1024];
            fs::write(root.join(format!("file_{i}.bin")), data).expect("write file");
        }

        // Cancel mid-encrypt.
        let cancel_enc = AtomicBool::new(false);
        let header = fast_v2_header(4_096);
        let enc_res = encrypt_path_with_header(
            &root,
            &pass,
            &header,
            EncryptOptions::default(),
            &cancel_enc,
            |progress| {
                if matches!(progress.stage, OperationStage::Encrypting)
                    && progress.bytes_processed > 0
                {
                    cancel_enc.store(true, Ordering::Release);
                }
            },
        );
        assert!(
            matches!(enc_res, Err(MalakaError::Cancelled)),
            "mid-folder encrypt cancel must return Cancelled"
        );
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "encrypt temp must be deleted"
        );

        // Encrypt fully, then cancel mid-decrypt.
        let never = AtomicBool::new(false);
        let mlk = encrypt_path_with_header(
            &root,
            &pass,
            &fast_v2_header(4_096),
            EncryptOptions::default(),
            &never,
            |_| {},
        )
        .expect("encrypt folder");
        fs::remove_dir_all(&root).expect("remove source folder");

        let cancel_dec = AtomicBool::new(false);
        let dec_res = decrypt_file_with_progress(&mlk, &pass, &cancel_dec, |progress| {
            if matches!(progress.stage, OperationStage::Decrypting) {
                cancel_dec.store(true, Ordering::Release);
            }
        });
        assert!(
            matches!(dec_res, Err(MalakaError::Cancelled)),
            "mid-folder decrypt cancel must return Cancelled"
        );
        assert!(!root.exists(), "cancelled folder decrypt must not commit");
        assert_eq!(
            count_all_temp_artifacts(&dir),
            0,
            "decrypt temp dir must be deleted"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn to_dir_override_and_collision_suffixing() {
        let dir = test_dir("to_dir_override_collisions");
        let src_dir = dir.join("src");
        let enc_out = dir.join("enc_out");
        let dec_out = dir.join("dec_out");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::create_dir_all(&enc_out).expect("mkdir enc_out");
        fs::create_dir_all(&dec_out).expect("mkdir dec_out");

        let pass = Passphrase::new("mobile-bridge-passphrase");
        let cancel = AtomicBool::new(false);

        let cached_src = src_dir.join("saf_tmp_98213.bin");
        let payload = b"Sensitive mobile document contents repeated ".repeat(200);
        fs::write(&cached_src, &payload).expect("write cached source");

        let mlk1 = encrypt_path_to_dir_with_header(
            &cached_src,
            Some(&enc_out),
            Some("Passport.txt"),
            &pass,
            &fast_v2_header(4_096),
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt_to_dir with override");
        assert_eq!(
            mlk1,
            enc_out.join("Passport.mlk"),
            "override display name must drive .mlk output name in output_dir"
        );

        let mlk2 = encrypt_path_to_dir_with_header(
            &cached_src,
            Some(&enc_out),
            Some("Passport.txt"),
            &pass,
            &fast_v2_header(4_096),
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("second encrypt_to_dir with collision");
        assert_eq!(
            mlk2,
            enc_out.join("Passport (1).mlk"),
            "colliding output in output_dir must auto-suffix"
        );

        let dec1 = decrypt_file_to_dir(
            &mlk1,
            &dec_out,
            &pass,
            DecryptOptions::new(PayloadPolicy::SingleFileOnly),
            &cancel,
            |_| {},
        )
        .expect("decrypt_file_to_dir single file");
        assert_eq!(
            dec1,
            dec_out.join("Passport.txt"),
            "decrypted file must restore override display name in output_dir"
        );
        assert_eq!(
            fs::read(&dec1).expect("read dec1"),
            payload,
            "decrypted payload mismatch"
        );

        let dec2 = decrypt_file_to_dir(
            &mlk2,
            &dec_out,
            &pass,
            DecryptOptions::new(PayloadPolicy::SingleFileOnly),
            &cancel,
            |_| {},
        )
        .expect("second decrypt_file_to_dir with collision");
        assert_eq!(
            dec2,
            dec_out.join("Passport (1).txt"),
            "colliding decrypted output in output_dir must auto-suffix"
        );

        let bad_override = encrypt_file_to_dir(
            &cached_src,
            &enc_out,
            Some("../evil.txt"),
            &pass,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        );
        assert!(
            matches!(bad_override, Err(MalakaError::InvalidFilename { .. })),
            "traversal override name must be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_file_policy_rejects_directory_archive() {
        let dir = test_dir("single_file_policy");
        let src_dir = dir.join("src");
        let enc_out = dir.join("enc_out");
        let dec_out = dir.join("dec_out");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::create_dir_all(&enc_out).expect("mkdir enc_out");
        fs::create_dir_all(&dec_out).expect("mkdir dec_out");

        let pass = Passphrase::new("mobile-bridge-passphrase");
        let cancel = AtomicBool::new(false);

        let folder = src_dir.join("my-folder");
        fs::create_dir_all(&folder).expect("mkdir folder");
        fs::write(folder.join("note.txt"), b"inside folder").expect("write note");
        let file_only_dir_err = encrypt_file_to_dir(
            &folder,
            &enc_out,
            None,
            &pass,
            EncryptOptions::default(),
            &cancel,
            |_| {},
        );
        assert!(
            matches!(file_only_dir_err, Err(MalakaError::DirectoryNotSupported)),
            "encrypt_file_to_dir must reject directories"
        );

        let folder_mlk = encrypt_path_to_dir_with_header(
            &folder,
            Some(&enc_out),
            Some("SharedDocs"),
            &pass,
            &fast_v2_header(4_096),
            EncryptOptions::default(),
            &cancel,
            |_| {},
        )
        .expect("encrypt folder to dir");
        assert_eq!(
            folder_mlk,
            enc_out.join("SharedDocs.mlk"),
            "folder override name must be used"
        );

        let rejected = decrypt_file_to_dir(
            &folder_mlk,
            &dec_out,
            &pass,
            DecryptOptions::new(PayloadPolicy::SingleFileOnly),
            &cancel,
            |_| {},
        );
        assert!(
            matches!(rejected, Err(MalakaError::DirectoryPayloadNotSupported)),
            "SingleFileOnly must reject DirectoryTar with DirectoryPayloadNotSupported, got {rejected:?}"
        );
        assert!(
            !dec_out.join("SharedDocs").exists(),
            "rejected directory must not be extracted"
        );
        assert_eq!(
            count_all_temp_artifacts(&dec_out),
            0,
            "rejected directory must leave zero temp artifacts"
        );

        let extracted = decrypt_file_to_dir(
            &folder_mlk,
            &dec_out,
            &pass,
            DecryptOptions::new(PayloadPolicy::Any),
            &cancel,
            |_| {},
        )
        .expect("PayloadPolicy::Any must extract folder");
        assert_eq!(
            extracted,
            dec_out.join("SharedDocs"),
            "folder path mismatch"
        );
        assert_eq!(
            fs::read(extracted.join("note.txt")).expect("read extracted note"),
            b"inside folder",
            "extracted folder contents mismatch"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
