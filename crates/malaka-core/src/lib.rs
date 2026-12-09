//! Core offline `.mlk` encryption, decryption, header inspection, and naming engine for Malaka.

#![forbid(unsafe_code)]

pub mod archive;
pub mod crypto;
pub mod error;
pub mod format;
pub mod naming;
pub mod stream;
pub mod strength;

pub use archive::{
    CompressionPolicy, DirectoryScan, EncryptOptions, MAX_ARCHIVE_ENTRIES, MAX_EXTRACTED_SIZE,
    is_already_compressed_extension, resolve_compression, scan_directory,
};
pub use crypto::{Passphrase, build_chunk_nonce, derive_key};
pub use error::MalakaError;
pub use format::{
    AuthMode, CipherId, CompressionId, FORMAT_VERSION_1, FORMAT_VERSION_2, HEADER_SIZE, HeaderInfo,
    KdfId, MAGIC, PayloadKind, inspect_file, inspect_reader,
};
pub use naming::{
    MAX_FILE_SIZE, resolve_lock_output_path, resolve_lock_output_path_in_dir,
    resolve_unlock_directory_path, resolve_unlock_output_path, validate_decrypted_basename,
};
pub use stream::{
    DecryptOptions, OperationStage, PayloadPolicy, ProgressUpdate, decrypt_file,
    decrypt_file_to_dir, decrypt_file_with_progress, encrypt_file, encrypt_file_to_dir,
    encrypt_file_with_progress, encrypt_path_to_dir, encrypt_path_with_options,
};
pub use strength::{PassphraseStrength, evaluate_passphrase};

/// Returns the `malaka-core` crate version.
#[must_use]
pub const fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
