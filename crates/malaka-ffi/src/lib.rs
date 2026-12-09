//! `UniFFI` mobile FFI bridge exposing `malaka-core` to Kotlin (Android) and Swift (iOS).
//!
//! All passphrases passed across FFI are immediately wrapped in `zeroize::Zeroizing<String>`
//! (via [`malaka_core::Passphrase`]) and are never logged or included in error messages.

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use malaka_core::{
    AuthMode, DecryptOptions, EncryptOptions, HeaderInfo, MalakaError, OperationStage, Passphrase,
    PassphraseStrength, PayloadPolicy, ProgressUpdate,
};
use thiserror::Error;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Authentication mode encoded in an `.mlk` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
#[expect(
    clippy::exhaustive_enums,
    reason = "UniFFI proc-macro enums must be exhaustive for Kotlin/Swift binding generation"
)]
pub enum FfiAuthMode {
    /// Passphrase-derived key via Argon2id (`0x01`).
    Passphrase,
    /// FIDO2 hardware key `hmac-secret` (`0x02`).
    Fido2,
    /// PIN-derived key (`0x03`).
    Pin,
}

impl From<AuthMode> for FfiAuthMode {
    fn from(mode: AuthMode) -> Self {
        match mode {
            AuthMode::Fido2 => Self::Fido2,
            AuthMode::Pin => Self::Pin,
            AuthMode::Passphrase | _ => Self::Passphrase,
        }
    }
}

/// Parsed `.mlk` file header metadata exposed to mobile clients.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHeaderInfo {
    /// Format version (`1` or `2`).
    pub version: u8,
    /// Authentication mode encoded in the header.
    pub auth_mode: FfiAuthMode,
    /// Human-readable KDF name (e.g. `"Argon2id"`).
    pub kdf_name: String,
    /// Human-readable cipher name (e.g. `"XChaCha20-Poly1305"`).
    pub cipher_name: String,
    /// Argon2id memory cost in KiB.
    pub argon2_m_kib: u32,
    /// Argon2id time cost (iterations).
    pub argon2_t_cost: u32,
    /// Argon2id parallelism (lanes).
    pub argon2_p_cost: u32,
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
}

impl From<HeaderInfo> for FfiHeaderInfo {
    fn from(header: HeaderInfo) -> Self {
        Self {
            version: header.version,
            auth_mode: FfiAuthMode::from(header.auth_mode),
            kdf_name: header.kdf_id.to_string(),
            cipher_name: header.cipher_id.to_string(),
            argon2_m_kib: header.argon2_m_kib,
            argon2_t_cost: header.argon2_t_cost,
            argon2_p_cost: header.argon2_p_cost,
            chunk_size: header.chunk_size,
        }
    }
}

/// Passphrase strength evaluation summary for mobile UI strength meters.
///
/// Never stores or returns the evaluated passphrase.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiStrengthSummary {
    /// Numeric strength score in `0..=4`.
    pub score: u8,
    /// Human-readable strength label (`"Very weak"` through `"Very strong"`).
    pub label: String,
    /// Estimated offline slow-hashing crack time display string.
    pub crack_time_display: String,
    /// Optional primary warning explaining why the passphrase is weak.
    pub warning: Option<String>,
    /// Actionable improvement suggestions.
    pub suggestions: Vec<String>,
}

impl From<PassphraseStrength> for FfiStrengthSummary {
    fn from(strength: PassphraseStrength) -> Self {
        Self {
            score: strength.score,
            label: strength.label.to_owned(),
            crack_time_display: strength.crack_time_display,
            warning: strength.warning,
            suggestions: strength.suggestions,
        }
    }
}

/// Current stage of a mobile encryption or decryption operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
#[expect(
    clippy::exhaustive_enums,
    reason = "UniFFI proc-macro enums must be exhaustive for Kotlin/Swift binding generation"
)]
pub enum FfiOperationStage {
    /// Deriving the 256-bit key via Argon2id.
    DerivingKey,
    /// Streaming and encrypting file chunks.
    Encrypting,
    /// Streaming and decrypting file chunks.
    Decrypting,
    /// Flushing and atomically committing the output file.
    Finalizing,
}

impl From<OperationStage> for FfiOperationStage {
    fn from(stage: OperationStage) -> Self {
        match stage {
            OperationStage::DerivingKey => Self::DerivingKey,
            OperationStage::Encrypting => Self::Encrypting,
            OperationStage::Decrypting => Self::Decrypting,
            OperationStage::Finalizing | _ => Self::Finalizing,
        }
    }
}

/// Progress snapshot emitted during encryption or decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiProgressUpdate {
    /// Current processing stage.
    pub stage: FfiOperationStage,
    /// Payload bytes processed so far.
    pub bytes_processed: u64,
    /// Total expected input bytes.
    pub total_bytes: u64,
}

impl From<ProgressUpdate> for FfiProgressUpdate {
    fn from(update: ProgressUpdate) -> Self {
        Self {
            stage: FfiOperationStage::from(update.stage),
            bytes_processed: update.bytes_processed,
            total_bytes: update.total_bytes,
        }
    }
}

/// Structured errors returned across the `UniFFI` boundary.
///
/// Messages are safe to display to end users and never contain passphrases or key material.
#[derive(Debug, Error, uniffi::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "UniFFI proc-macro error enums must be exhaustive for Kotlin/Swift binding generation"
)]
pub enum FfiError {
    /// Input does not start with the `MLK\0` magic bytes.
    #[error("{reason}")]
    InvalidMagic {
        /// Safe user-facing error message.
        reason: String,
    },
    /// `.mlk` format version is not supported.
    #[error("{reason}")]
    UnsupportedVersion {
        /// Version byte found in the header.
        version: u8,
        /// Safe user-facing error message.
        reason: String,
    },
    /// `.mlk` authentication mode is unknown or not yet supported.
    #[error("{reason}")]
    UnsupportedAuthMode {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Selected input is a directory, which is not supported on mobile.
    #[error("{reason}")]
    DirectoryNotSupported {
        /// Safe user-facing error message.
        reason: String,
    },
    /// `.mlk` v2 container holds an encrypted folder, which is supported on Desktop and CLI.
    #[error("{reason}")]
    DirectoryPayloadNotSupported {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Wrong passphrase or corrupted/tampered ciphertext.
    #[error("{reason}")]
    AuthenticationFailed {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Header or ciphertext framing/compression is invalid or truncated.
    #[error("{reason}")]
    CorruptedData {
        /// Safe user-facing error message.
        reason: String,
    },
    /// File exceeds the 1 GiB size limit.
    #[error("{reason}")]
    FileTooLarge {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Filename failed validation or path-traversal safety checks.
    #[error("{reason}")]
    InvalidFilename {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Operation was cancelled by the caller.
    #[error("{reason}")]
    Cancelled {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Filesystem or stream I/O error.
    #[error("{reason}")]
    IoError {
        /// Safe user-facing error message.
        reason: String,
    },
    /// Cryptographic runtime or internal error.
    #[error("{reason}")]
    InternalError {
        /// Safe user-facing error message.
        reason: String,
    },
}

impl From<MalakaError> for FfiError {
    fn from(err: MalakaError) -> Self {
        let reason = err.to_string();
        match err {
            MalakaError::InvalidMagic => Self::InvalidMagic { reason },
            MalakaError::UnsupportedVersion { version } => {
                Self::UnsupportedVersion { version, reason }
            }
            MalakaError::UnsupportedAuthMode { .. }
            | MalakaError::AuthModeNotImplemented { .. } => Self::UnsupportedAuthMode { reason },
            MalakaError::DirectoryNotSupported => Self::DirectoryNotSupported { reason },
            MalakaError::DirectoryPayloadNotSupported => {
                Self::DirectoryPayloadNotSupported { reason }
            }
            MalakaError::AuthenticationFailed => Self::AuthenticationFailed { reason },
            MalakaError::FileTooLarge { .. } => Self::FileTooLarge { reason },
            MalakaError::InvalidFilename { .. } => Self::InvalidFilename { reason },
            MalakaError::Cancelled => Self::Cancelled { reason },
            MalakaError::Io(_)
            | MalakaError::NotARegularFile
            | MalakaError::SymlinkNotSupported => Self::IoError { reason },
            MalakaError::TruncatedHeader { .. }
            | MalakaError::UnsupportedKdf { .. }
            | MalakaError::UnsupportedCipher { .. }
            | MalakaError::InvalidHeaderParams { .. }
            | MalakaError::UnexpectedEof
            | MalakaError::TrailingData
            | MalakaError::InvalidChunkLength { .. }
            | MalakaError::ChunkIndexOverflow
            | MalakaError::InvalidMetadata
            | MalakaError::UnsupportedPayloadKind { .. }
            | MalakaError::UnsupportedCompression { .. }
            | MalakaError::DecompressionFailed
            | MalakaError::InvalidArchive { .. }
            | MalakaError::TooManyEntries { .. } => Self::CorruptedData { reason },
            _ => Self::InternalError { reason },
        }
    }
}

/// Callback interface implemented by Kotlin/Swift callers to receive progress updates.
#[uniffi::export(callback_interface)]
pub trait FfiProgressListener: Send + Sync {
    /// Called on the worker thread whenever encryption/decryption progress advances.
    fn on_progress(&self, update: FfiProgressUpdate);
}

/// Inspects an `.mlk` header from raw leading bytes without requiring a passphrase.
///
/// # Errors
///
/// Returns [`FfiError`] if the magic bytes do not match, the header is truncated,
/// or header parameters violate safety bounds.
#[uniffi::export]
pub fn inspect_header_bytes(bytes: Vec<u8>) -> Result<FfiHeaderInfo, FfiError> {
    let header = malaka_core::inspect_reader(Cursor::new(bytes))?;
    Ok(FfiHeaderInfo::from(header))
}

/// Inspects an `.mlk` file header on disk without requiring a passphrase.
///
/// # Errors
///
/// Returns [`FfiError`] if the path cannot be opened, is not a regular file, or does
/// not contain a valid `.mlk` header.
#[uniffi::export]
pub fn inspect_header_file(path: String) -> Result<FfiHeaderInfo, FfiError> {
    let header = malaka_core::inspect_file(path)?;
    Ok(FfiHeaderInfo::from(header))
}

/// Evaluates passphrase strength using `zxcvbn` and wipes the passphrase buffer on drop.
#[uniffi::export]
pub fn evaluate_passphrase_strength(passphrase: String) -> FfiStrengthSummary {
    let secret = Zeroizing::new(passphrase);
    FfiStrengthSummary::from(malaka_core::evaluate_passphrase(secret.as_str()))
}

/// Cancellable handle for a single mobile encryption or decryption operation.
#[derive(Debug, uniffi::Object)]
pub struct FfiOperation {
    cancel: Arc<AtomicBool>,
}

#[uniffi::export]
impl FfiOperation {
    /// Creates a new uncanceled operation handle.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Requests cancellation of an in-flight operation.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    /// Encrypts a single regular file at `input_path` into `output_dir` as an `.mlk` v2 file.
    ///
    /// When `display_name` is non-empty, it overrides the filename stored in encrypted metadata
    /// and used for the `.mlk` output file in `output_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`FfiError`] on validation, cancellation, cryptographic, or I/O failure.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI exported methods receive owned Strings and Box<dyn Callback> across FFI"
    )]
    pub fn encrypt_file(
        &self,
        input_path: String,
        output_dir: String,
        display_name: String,
        passphrase: String,
        listener: Box<dyn FfiProgressListener>,
    ) -> Result<String, FfiError> {
        let secret = Passphrase::from(passphrase);
        let override_name = (!display_name.is_empty()).then_some(display_name.as_str());
        let out_path = malaka_core::encrypt_file_to_dir(
            &input_path,
            &output_dir,
            override_name,
            &secret,
            EncryptOptions::default(),
            &self.cancel,
            |update| listener.on_progress(FfiProgressUpdate::from(update)),
        )?;
        path_to_utf8_string(out_path)
    }

    /// Decrypts a single-file `.mlk` v1 or v2 container at `input_path` into `output_dir`.
    ///
    /// Enforces [`PayloadPolicy::SingleFileOnly`]: `.mlk` v2 directory archives are rejected
    /// cleanly with [`FfiError::DirectoryPayloadNotSupported`] before extraction.
    ///
    /// # Errors
    ///
    /// Returns [`FfiError`] on wrong passphrase, directory archive payload, tampering,
    /// cancellation, or I/O failure.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI exported methods receive owned Strings and Box<dyn Callback> across FFI"
    )]
    pub fn decrypt_file(
        &self,
        input_path: String,
        output_dir: String,
        passphrase: String,
        listener: Box<dyn FfiProgressListener>,
    ) -> Result<String, FfiError> {
        let secret = Passphrase::from(passphrase);
        let out_path = malaka_core::decrypt_file_to_dir(
            &input_path,
            &output_dir,
            &secret,
            DecryptOptions::new(PayloadPolicy::SingleFileOnly),
            &self.cancel,
            |update| listener.on_progress(FfiProgressUpdate::from(update)),
        )?;
        path_to_utf8_string(out_path)
    }
}

impl Default for FfiOperation {
    fn default() -> Self {
        Self::new()
    }
}

fn path_to_utf8_string(path: PathBuf) -> Result<String, FfiError> {
    path.into_os_string()
        .into_string()
        .map_err(|_| FfiError::InvalidFilename {
            reason: "output path is not valid UTF-8".to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Mutex;

    use super::*;

    struct RecordingListener {
        updates: Arc<Mutex<Vec<FfiProgressUpdate>>>,
    }

    impl FfiProgressListener for RecordingListener {
        fn on_progress(&self, update: FfiProgressUpdate) {
            if let Ok(mut guard) = self.updates.lock() {
                guard.push(update);
            }
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("malaka-ffi-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn strength_and_header_inspection_roundtrip() {
        let weak = evaluate_passphrase_strength("password123".to_owned());
        assert!(weak.score <= 1, "weak passphrase should score <= 1");
        assert!(
            weak.warning.is_some(),
            "weak passphrase should have warning"
        );

        let strong = evaluate_passphrase_strength("correct-horse-battery-staple-91!".to_owned());
        assert!(strong.score >= 3, "strong passphrase should score >= 3");

        let header = HeaderInfo::new_v2_passphrase([0x11; 16], [0x22; 16]);
        let info = inspect_header_bytes(header.to_bytes().to_vec()).expect("inspect valid header");
        assert_eq!(info.version, 2, "version mismatch");
        assert_eq!(
            info.auth_mode,
            FfiAuthMode::Passphrase,
            "auth mode mismatch"
        );
        assert_eq!(info.kdf_name, "Argon2id", "kdf name mismatch");
        assert_eq!(
            info.cipher_name, "XChaCha20-Poly1305",
            "cipher name mismatch"
        );

        let bad = inspect_header_bytes(b"NOT_MLK_HEADER".to_vec());
        assert!(
            matches!(bad, Err(FfiError::InvalidMagic { .. })),
            "non-MLK bytes must return InvalidMagic"
        );
    }

    #[test]
    fn ffi_operation_encrypt_decrypt_and_rejects_folder_archive() {
        let dir = test_dir("roundtrip_and_folder_reject");
        let src_dir = dir.join("src");
        let enc_dir = dir.join("enc");
        let dec_dir = dir.join("dec");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::create_dir_all(&enc_dir).expect("mkdir enc");
        fs::create_dir_all(&dec_dir).expect("mkdir dec");

        let src_file = src_dir.join("saf_cache_001.tmp");
        let payload = b"Malaka mobile FFI roundtrip secret bytes!".to_vec();
        fs::write(&src_file, &payload).expect("write src");

        let updates = Arc::new(Mutex::new(Vec::new()));
        let enc_op = FfiOperation::new();
        let mlk_path = enc_op
            .encrypt_file(
                src_file.to_string_lossy().into_owned(),
                enc_dir.to_string_lossy().into_owned(),
                "Invoice.txt".to_owned(),
                "ffi-test-passphrase-2026".to_owned(),
                Box::new(RecordingListener {
                    updates: Arc::clone(&updates),
                }),
            )
            .expect("ffi encrypt_file");
        assert_eq!(
            PathBuf::from(&mlk_path),
            enc_dir.join("Invoice.mlk"),
            "display_name must control .mlk filename"
        );
        assert!(
            !updates.lock().expect("lock updates").is_empty(),
            "encrypt_file must emit progress updates"
        );

        let inspected = inspect_header_file(mlk_path.clone()).expect("inspect_header_file");
        assert_eq!(inspected.version, 2, "encrypted file must be v2");

        let dec_op = FfiOperation::new();
        let dec_path = dec_op
            .decrypt_file(
                mlk_path.clone(),
                dec_dir.to_string_lossy().into_owned(),
                "ffi-test-passphrase-2026".to_owned(),
                Box::new(RecordingListener {
                    updates: Arc::new(Mutex::new(Vec::new())),
                }),
            )
            .expect("ffi decrypt_file");
        assert_eq!(
            PathBuf::from(&dec_path),
            dec_dir.join("Invoice.txt"),
            "decrypt_file must restore display_name"
        );
        assert_eq!(
            fs::read(&dec_path).expect("read decrypted"),
            payload,
            "decrypted payload mismatch"
        );

        // Wrong passphrase must map to FfiError::AuthenticationFailed.
        let wrong_op = FfiOperation::new();
        let wrong_res = wrong_op.decrypt_file(
            mlk_path,
            dec_dir.to_string_lossy().into_owned(),
            "wrong-passphrase".to_owned(),
            Box::new(RecordingListener {
                updates: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        assert!(
            matches!(wrong_res, Err(FfiError::AuthenticationFailed { .. })),
            "wrong passphrase must return AuthenticationFailed"
        );

        // Folder .mlk v2 archive created by desktop/CLI must be rejected cleanly on mobile.
        let folder = src_dir.join("desktop-folder");
        fs::create_dir_all(&folder).expect("mkdir folder");
        fs::write(folder.join("a.txt"), b"hello").expect("write a.txt");
        let never = AtomicBool::new(false);
        let folder_mlk = malaka_core::encrypt_path_to_dir(
            &folder,
            &enc_dir,
            None,
            &Passphrase::new("ffi-folder-pass"),
            EncryptOptions::default(),
            &never,
            |_| {},
        )
        .expect("encrypt folder with core");

        let folder_dec_op = FfiOperation::new();
        let folder_res = folder_dec_op.decrypt_file(
            folder_mlk.to_string_lossy().into_owned(),
            dec_dir.to_string_lossy().into_owned(),
            "ffi-folder-pass".to_owned(),
            Box::new(RecordingListener {
                updates: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        assert!(
            matches!(
                folder_res,
                Err(FfiError::DirectoryPayloadNotSupported { .. })
            ),
            "mobile FFI decrypt must reject folder archive with DirectoryPayloadNotSupported, got {folder_res:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
