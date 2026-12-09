//! Error types returned by `malaka-core` operations.

use thiserror::Error;

use crate::format::AuthMode;

/// Errors produced during `.mlk` encryption, decryption, inspection, or naming validation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MalakaError {
    /// Input file does not start with the `MLK\0` magic bytes.
    #[error("invalid file magic; expected an .mlk file")]
    InvalidMagic,

    /// `.mlk` format version is not supported by this build.
    #[error("unsupported .mlk format version {version}")]
    UnsupportedVersion {
        /// Version byte found in the `.mlk` header.
        version: u8,
    },

    /// `.mlk` authentication mode byte is unknown.
    #[error("unsupported authentication mode {auth_mode:#04x}")]
    UnsupportedAuthMode {
        /// Raw authentication mode byte found in the `.mlk` header.
        auth_mode: u8,
    },

    /// `.mlk` authentication mode is recognized but not implemented in v1.
    #[error("authentication mode {mode} is not yet supported in v1")]
    AuthModeNotImplemented {
        /// Recognized authentication mode from the `.mlk` header.
        mode: AuthMode,
    },

    /// `.mlk` KDF identifier byte is not supported.
    #[error("unsupported KDF identifier {kdf_id:#04x}")]
    UnsupportedKdf {
        /// Raw KDF identifier byte found in the `.mlk` header.
        kdf_id: u8,
    },

    /// `.mlk` cipher identifier byte is not supported.
    #[error("unsupported cipher identifier {cipher_id:#04x}")]
    UnsupportedCipher {
        /// Raw cipher identifier byte found in the `.mlk` header.
        cipher_id: u8,
    },

    /// `.mlk` header parameters violate safety or specification bounds.
    #[error("invalid header parameters: {reason}")]
    InvalidHeaderParams {
        /// Static description of the violated parameter constraint.
        reason: &'static str,
    },

    /// Input stream ended before a complete 56-byte `.mlk` header could be read.
    #[error("truncated .mlk header: expected {expected} bytes, got {actual}")]
    TruncatedHeader {
        /// Expected header byte count.
        expected: usize,
        /// Actual byte count read before EOF.
        actual: usize,
    },

    /// Input path refers to a directory, which is unsupported in v1.
    #[error("directories are not supported; select a single file")]
    DirectoryNotSupported,

    /// `.mlk` v2 container holds a directory archive, rejected under [`crate::PayloadPolicy::SingleFileOnly`].
    #[error(
        "This .mlk file contains an encrypted folder, which is currently supported on Malaka Desktop and CLI."
    )]
    DirectoryPayloadNotSupported,

    /// Input path is not a regular file.
    #[error("input path is not a regular file")]
    NotARegularFile,

    /// Input file exceeds the maximum allowed size.
    #[error("file size {size} bytes exceeds the {max} byte limit")]
    FileTooLarge {
        /// Observed size in bytes.
        size: u64,
        /// Maximum permitted size in bytes.
        max: u64,
    },

    /// Filename failed validation or path-traversal safety checks.
    #[error("invalid filename: {reason}")]
    InvalidFilename {
        /// Static description of why the filename was rejected.
        reason: &'static str,
    },

    /// OS random number generator failed while generating salt or nonce bytes.
    #[error("random number generation failed")]
    RandomGenerationFailed,

    /// Key derivation via Argon2id failed.
    #[error("key derivation failed")]
    KeyDerivationFailed,

    /// AEAD encryption failed for a chunk.
    #[error("encryption failed")]
    EncryptionFailed,

    /// AEAD authentication failed (wrong passphrase or corrupted/tampered data).
    #[error("decryption failed: wrong passphrase or corrupted data")]
    AuthenticationFailed,

    /// Encrypted stream ended prematurely before the final chunk.
    #[error("unexpected end of encrypted stream")]
    UnexpectedEof,

    /// Encrypted stream contains unexpected trailing bytes after the final chunk.
    #[error("unexpected trailing bytes after final chunk")]
    TrailingData,

    /// Chunk ciphertext length is outside valid framing bounds.
    #[error("invalid chunk ciphertext length {length}")]
    InvalidChunkLength {
        /// Length prefix read from the encrypted stream.
        length: u32,
    },

    /// Chunk index exceeded the 63-bit counter range.
    #[error("chunk index overflow")]
    ChunkIndexOverflow,

    /// Decrypted Chunk 0 metadata block is malformed.
    #[error("invalid encrypted metadata block")]
    InvalidMetadata,

    /// `.mlk` v2 payload kind byte is not supported.
    #[error("unsupported payload kind {payload_kind:#04x}")]
    UnsupportedPayloadKind {
        /// Raw payload kind byte found in Chunk 0 metadata.
        payload_kind: u8,
    },

    /// `.mlk` v2 compression identifier byte is not supported.
    #[error("unsupported compression identifier {compression_id:#04x}")]
    UnsupportedCompression {
        /// Raw compression identifier byte found in Chunk 0 metadata.
        compression_id: u8,
    },

    /// Input or archive entry is a symbolic link, which is not supported.
    #[error("symbolic links are not supported")]
    SymlinkNotSupported,

    /// Directory or archive exceeds the maximum allowed entry count.
    #[error("archive entry count {count} exceeds the {max} entry limit")]
    TooManyEntries {
        /// Observed entry count.
        count: usize,
        /// Maximum permitted entry count.
        max: usize,
    },

    /// Compressed payload stream failed decompression.
    #[error("decompression failed or stream is corrupted")]
    DecompressionFailed,

    /// Directory archive structure or entry failed validation.
    #[error("invalid directory archive: {reason}")]
    InvalidArchive {
        /// Static description of why the archive was rejected.
        reason: &'static str,
    },

    /// Could not find an unused collision-free output path.
    #[error("failed to resolve a unique output filename")]
    OutputCollisionExhausted,

    /// Operation was cancelled via the cancellation flag.
    #[error("operation cancelled")]
    Cancelled,

    /// Underlying filesystem or stream I/O error.
    #[error("I/O error")]
    Io(#[from] std::io::Error),
}
