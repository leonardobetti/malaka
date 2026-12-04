//! `.mlk` v1/v2 binary header encoding, decoding, and inspection.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::error::MalakaError;

/// Four-byte magic prefix identifying an `.mlk` file (`"MLK\0"`).
pub const MAGIC: [u8; 4] = *b"MLK\0";

/// `.mlk` binary format version 1.
pub const FORMAT_VERSION_1: u8 = 1;

/// `.mlk` binary format version 2 (supports directory archives and optional compression).
pub const FORMAT_VERSION_2: u8 = 2;

/// Exact byte length of an `.mlk` v1 unencrypted header.
pub const HEADER_SIZE: usize = 56;

/// Default Argon2id memory parameter in KiB (64 MiB).
pub const DEFAULT_ARGON2_M_KIB: u32 = 65_536;

/// Default Argon2id time cost (iterations).
pub const DEFAULT_ARGON2_T_COST: u32 = 3;

/// Default Argon2id parallelism (lanes).
pub const DEFAULT_ARGON2_P_COST: u32 = 4;

/// Default plaintext chunk size in bytes (64 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;

/// Length of the Argon2id salt in bytes.
pub const SALT_LEN: usize = 16;

/// Length of the `XChaCha20` nonce prefix in bytes.
pub const NONCE_PREFIX_LEN: usize = 16;

/// Length of the Poly1305 authentication tag in bytes.
pub const POLY1305_TAG_LEN: usize = 16;

/// Maximum permitted Argon2id memory cost on decrypt (1 GiB in KiB) to prevent memory exhaustion.
pub const MAX_ARGON2_M_KIB: u32 = 1_048_576;

/// Maximum permitted Argon2id iteration count on decrypt to prevent excessive CPU work.
pub const MAX_ARGON2_T_COST: u32 = 64;

/// Maximum permitted Argon2id parallelism on decrypt.
pub const MAX_ARGON2_P_COST: u32 = 64;

/// Maximum permitted chunk size in bytes on decrypt (16 MiB) to prevent memory exhaustion.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Minimum permitted chunk size in bytes (1 KiB) per `.mlk` v1 specification.
pub const MIN_CHUNK_SIZE: u32 = 1024;

/// Authentication mode encoded in byte 5 of the `.mlk` v1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthMode {
    /// Passphrase-derived key via Argon2id (`0x01`).
    Passphrase = 1,
    /// FIDO2 hardware key `hmac-secret` (`0x02`, reserved for Release 2).
    Fido2 = 2,
    /// PIN-derived key (`0x03`, reserved for Release 2).
    Pin = 3,
}

impl AuthMode {
    /// Returns the wire byte representation for this authentication mode.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Passphrase => 1,
            Self::Fido2 => 2,
            Self::Pin => 3,
        }
    }
}

impl From<AuthMode> for u8 {
    fn from(mode: AuthMode) -> Self {
        mode.as_u8()
    }
}

impl TryFrom<u8> for AuthMode {
    type Error = MalakaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Passphrase),
            2 => Ok(Self::Fido2),
            3 => Ok(Self::Pin),
            other => Err(MalakaError::UnsupportedAuthMode { auth_mode: other }),
        }
    }
}

impl fmt::Display for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passphrase => f.write_str("Passphrase"),
            Self::Fido2 => f.write_str("FIDO2-HMAC"),
            Self::Pin => f.write_str("PIN"),
        }
    }
}

/// Key derivation function identifier encoded in byte 6 of the `.mlk` v1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KdfId {
    /// Argon2id (`0x01`).
    Argon2id = 1,
}

impl KdfId {
    /// Returns the wire byte representation for this KDF identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Argon2id => 1,
        }
    }
}

impl From<KdfId> for u8 {
    fn from(id: KdfId) -> Self {
        id.as_u8()
    }
}

impl TryFrom<u8> for KdfId {
    type Error = MalakaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Argon2id),
            other => Err(MalakaError::UnsupportedKdf { kdf_id: other }),
        }
    }
}

impl fmt::Display for KdfId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argon2id => f.write_str("Argon2id"),
        }
    }
}

/// Authenticated cipher identifier encoded in byte 7 of the `.mlk` v1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CipherId {
    /// XChaCha20-Poly1305 (`0x01`).
    XChaCha20Poly1305 = 1,
}

impl CipherId {
    /// Returns the wire byte representation for this cipher identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::XChaCha20Poly1305 => 1,
        }
    }
}

impl From<CipherId> for u8 {
    fn from(id: CipherId) -> Self {
        id.as_u8()
    }
}

impl TryFrom<u8> for CipherId {
    type Error = MalakaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            other => Err(MalakaError::UnsupportedCipher { cipher_id: other }),
        }
    }
}

impl fmt::Display for CipherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XChaCha20Poly1305 => f.write_str("XChaCha20-Poly1305"),
        }
    }
}

/// Payload kind encoded in byte 0 of `.mlk` v2 Chunk 0 metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PayloadKind {
    /// Single file payload (`0x01`).
    SingleFile = 1,
    /// Directory archived as a POSIX tar stream (`0x02`).
    DirectoryTar = 2,
}

impl PayloadKind {
    /// Returns the wire byte representation for this payload kind.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::SingleFile => 1,
            Self::DirectoryTar => 2,
        }
    }
}

impl From<PayloadKind> for u8 {
    fn from(kind: PayloadKind) -> Self {
        kind.as_u8()
    }
}

impl TryFrom<u8> for PayloadKind {
    type Error = MalakaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::SingleFile),
            2 => Ok(Self::DirectoryTar),
            other => Err(MalakaError::UnsupportedPayloadKind {
                payload_kind: other,
            }),
        }
    }
}

impl fmt::Display for PayloadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SingleFile => f.write_str("SingleFile"),
            Self::DirectoryTar => f.write_str("DirectoryTar"),
        }
    }
}

/// Compression algorithm identifier encoded in byte 1 of `.mlk` v2 Chunk 0 metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompressionId {
    /// Uncompressed payload (`0x00`).
    None = 0,
    /// Raw DEFLATE compressed payload (`0x01`).
    Deflate = 1,
}

impl CompressionId {
    /// Returns the wire byte representation for this compression identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Deflate => 1,
        }
    }
}

impl From<CompressionId> for u8 {
    fn from(id: CompressionId) -> Self {
        id.as_u8()
    }
}

impl TryFrom<u8> for CompressionId {
    type Error = MalakaError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::Deflate),
            other => Err(MalakaError::UnsupportedCompression {
                compression_id: other,
            }),
        }
    }
}

impl fmt::Display for CompressionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Deflate => f.write_str("Deflate"),
        }
    }
}

/// Parsed 56-byte `.mlk` v1 file header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeaderInfo {
    /// Format version (`1` for v1).
    pub version: u8,
    /// Key authentication mode (`Passphrase`, `Fido2`, or `Pin`).
    pub auth_mode: AuthMode,
    /// Key derivation function identifier.
    pub kdf_id: KdfId,
    /// AEAD cipher identifier.
    pub cipher_id: CipherId,
    /// Argon2id memory cost in KiB.
    pub argon2_m_kib: u32,
    /// Argon2id time cost (iterations).
    pub argon2_t_cost: u32,
    /// Argon2id parallelism (lanes).
    pub argon2_p_cost: u32,
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
    /// Random 128-bit KDF salt.
    pub salt: [u8; SALT_LEN],
    /// Random 128-bit `XChaCha20` nonce prefix.
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl HeaderInfo {
    /// Creates a new v1 header with default Argon2id and chunk-size parameters.
    #[must_use]
    pub const fn new_v1_passphrase(
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Self {
        Self {
            version: FORMAT_VERSION_1,
            auth_mode: AuthMode::Passphrase,
            kdf_id: KdfId::Argon2id,
            cipher_id: CipherId::XChaCha20Poly1305,
            argon2_m_kib: DEFAULT_ARGON2_M_KIB,
            argon2_t_cost: DEFAULT_ARGON2_T_COST,
            argon2_p_cost: DEFAULT_ARGON2_P_COST,
            chunk_size: DEFAULT_CHUNK_SIZE,
            salt,
            nonce_prefix,
        }
    }

    /// Creates a new v2 header with default Argon2id and chunk-size parameters.
    #[must_use]
    pub const fn new_v2_passphrase(
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Self {
        Self {
            version: FORMAT_VERSION_2,
            auth_mode: AuthMode::Passphrase,
            kdf_id: KdfId::Argon2id,
            cipher_id: CipherId::XChaCha20Poly1305,
            argon2_m_kib: DEFAULT_ARGON2_M_KIB,
            argon2_t_cost: DEFAULT_ARGON2_T_COST,
            argon2_p_cost: DEFAULT_ARGON2_P_COST,
            chunk_size: DEFAULT_CHUNK_SIZE,
            salt,
            nonce_prefix,
        }
    }

    /// Creates a new v1 header with explicit parameters.
    ///
    /// # Errors
    ///
    /// Returns [`MalakaError::InvalidHeaderParams`] if the Argon2id or chunk-size
    /// parameters violate specification bounds.
    pub fn with_params(
        auth_mode: AuthMode,
        memory_kib: u32,
        time_cost: u32,
        lanes: u32,
        chunk_size: u32,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Result<Self, MalakaError> {
        let header = Self {
            version: FORMAT_VERSION_1,
            auth_mode,
            kdf_id: KdfId::Argon2id,
            cipher_id: CipherId::XChaCha20Poly1305,
            argon2_m_kib: memory_kib,
            argon2_t_cost: time_cost,
            argon2_p_cost: lanes,
            chunk_size,
            salt,
            nonce_prefix,
        };
        header.validate_limits()?;
        Ok(header)
    }

    /// Serializes the header into its exact 56-byte little-endian representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0_u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&MAGIC);
        out[4] = self.version;
        out[5] = self.auth_mode.as_u8();
        out[6] = self.kdf_id.as_u8();
        out[7] = self.cipher_id.as_u8();
        out[8..12].copy_from_slice(&self.argon2_m_kib.to_le_bytes());
        out[12..16].copy_from_slice(&self.argon2_t_cost.to_le_bytes());
        out[16..20].copy_from_slice(&self.argon2_p_cost.to_le_bytes());
        out[20..24].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[24..40].copy_from_slice(&self.salt);
        out[40..56].copy_from_slice(&self.nonce_prefix);
        out
    }

    /// Parses a 56-byte `.mlk` v1 header slice and validates `DoS` bounds.
    ///
    /// # Errors
    ///
    /// Returns [`MalakaError::InvalidMagic`], [`MalakaError::TruncatedHeader`],
    /// [`MalakaError::UnsupportedVersion`], [`MalakaError::UnsupportedAuthMode`],
    /// [`MalakaError::UnsupportedKdf`], [`MalakaError::UnsupportedCipher`], or
    /// [`MalakaError::InvalidHeaderParams`] if the header bytes are invalid or exceed bounds.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MalakaError> {
        if bytes.len() >= MAGIC.len() && bytes[0..4] != MAGIC {
            return Err(MalakaError::InvalidMagic);
        }
        if bytes.len() < HEADER_SIZE {
            return Err(MalakaError::TruncatedHeader {
                expected: HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        let version = bytes[4];
        if version != FORMAT_VERSION_1 && version != FORMAT_VERSION_2 {
            return Err(MalakaError::UnsupportedVersion { version });
        }
        let auth_mode = AuthMode::try_from(bytes[5])?;
        let kdf_id = KdfId::try_from(bytes[6])?;
        let cipher_id = CipherId::try_from(bytes[7])?;

        let memory_kib = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let time_cost = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let lanes = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let chunk_size = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

        let mut salt = [0_u8; SALT_LEN];
        salt.copy_from_slice(&bytes[24..40]);

        let mut nonce_prefix = [0_u8; NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&bytes[40..56]);

        let header = Self {
            version,
            auth_mode,
            kdf_id,
            cipher_id,
            argon2_m_kib: memory_kib,
            argon2_t_cost: time_cost,
            argon2_p_cost: lanes,
            chunk_size,
            salt,
            nonce_prefix,
        };
        header.validate_limits()?;
        Ok(header)
    }

    /// Validates header KDF and chunk-size parameters against DoS-safe bounds.
    ///
    /// # Errors
    ///
    /// Returns [`MalakaError::InvalidHeaderParams`] if any parameter is zero or
    /// exceeds safe memory/time/chunk bounds.
    pub fn validate_limits(&self) -> Result<(), MalakaError> {
        if self.argon2_p_cost == 0 || self.argon2_p_cost > MAX_ARGON2_P_COST {
            return Err(MalakaError::InvalidHeaderParams {
                reason: "argon2_p_cost out of bounds",
            });
        }
        let min_m_kib = self.argon2_p_cost.saturating_mul(8);
        if self.argon2_m_kib < min_m_kib || self.argon2_m_kib > MAX_ARGON2_M_KIB {
            return Err(MalakaError::InvalidHeaderParams {
                reason: "argon2_m_kib out of bounds",
            });
        }
        if self.argon2_t_cost == 0 || self.argon2_t_cost > MAX_ARGON2_T_COST {
            return Err(MalakaError::InvalidHeaderParams {
                reason: "argon2_t_cost out of bounds",
            });
        }
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(MalakaError::InvalidHeaderParams {
                reason: "chunk_size out of bounds",
            });
        }
        Ok(())
    }
}

/// Inspects an `.mlk` header from any [`Read`] stream without requiring a passphrase.
///
/// # Errors
///
/// Returns [`MalakaError`] if reading fails, the magic bytes do not match,
/// the header is truncated, or header fields use unsupported identifiers.
pub fn inspect_reader<R: Read>(mut reader: R) -> Result<HeaderInfo, MalakaError> {
    let mut buf = [0_u8; HEADER_SIZE];
    let mut read_total = 0_usize;

    while read_total < HEADER_SIZE {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => {
                read_total += n;
                if read_total >= MAGIC.len() && buf[0..4] != MAGIC {
                    return Err(MalakaError::InvalidMagic);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(MalakaError::Io(err)),
        }
    }

    HeaderInfo::from_bytes(&buf[..read_total])
}

/// Inspects an `.mlk` file header on disk without requiring a passphrase.
///
/// Rejects directories and non-regular files before reading the 56-byte header.
///
/// # Examples
///
/// ```no_run
/// # fn main() -> Result<(), malaka_core::MalakaError> {
/// let info = malaka_core::inspect_file("secret.mlk")?;
/// assert_eq!(info.version, 1);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`MalakaError::DirectoryNotSupported`] if `path` is a directory,
/// [`MalakaError::NotARegularFile`] if `path` is not a regular file, or header
/// parsing/I/O errors if the file cannot be read or is not a valid `.mlk` file.
pub fn inspect_file(path: impl AsRef<Path>) -> Result<HeaderInfo, MalakaError> {
    let path = path.as_ref();
    let meta = fs::metadata(path)?;
    if meta.is_dir() {
        return Err(MalakaError::DirectoryNotSupported);
    }
    if !meta.is_file() {
        return Err(MalakaError::NotARegularFile);
    }
    let file = File::open(path)?;
    let handle_meta = file.metadata()?;
    if handle_meta.is_dir() {
        return Err(MalakaError::DirectoryNotSupported);
    }
    if !handle_meta.is_file() {
        return Err(MalakaError::NotARegularFile);
    }
    inspect_reader(file)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn header_round_trip_exact_56_bytes() {
        let salt = [0x11_u8; SALT_LEN];
        let nonce_prefix = [0x22_u8; NONCE_PREFIX_LEN];
        let header = HeaderInfo::new_v1_passphrase(salt, nonce_prefix);
        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), HEADER_SIZE, "header must be exactly 56 bytes");
        assert_eq!(&bytes[0..4], b"MLK\0", "magic bytes mismatch");
        assert_eq!(bytes[4], 1, "version byte mismatch");
        assert_eq!(bytes[5], 1, "auth_mode byte mismatch");
        assert_eq!(bytes[6], 1, "kdf_id byte mismatch");
        assert_eq!(bytes[7], 1, "cipher_id byte mismatch");

        let parsed = HeaderInfo::from_bytes(&bytes).expect("valid header should parse");
        assert_eq!(parsed, header, "parsed header must equal original");
    }

    #[test]
    fn inspect_reader_detects_all_auth_modes() {
        for (byte, expected) in [
            (1_u8, AuthMode::Passphrase),
            (2_u8, AuthMode::Fido2),
            (3_u8, AuthMode::Pin),
        ] {
            let mut bytes = HeaderInfo::new_v1_passphrase([0xAA; 16], [0xBB; 16]).to_bytes();
            bytes[5] = byte;
            let info = inspect_reader(Cursor::new(bytes)).expect("header should inspect");
            assert_eq!(info.auth_mode, expected, "unexpected auth mode for {byte}");
        }
    }

    #[test]
    fn rejects_invalid_magic_and_truncated_headers() {
        let bad_magic = b"PNG\0extra_bytes_here";
        assert!(
            matches!(
                inspect_reader(Cursor::new(bad_magic)),
                Err(MalakaError::InvalidMagic)
            ),
            "non-MLK magic should return InvalidMagic"
        );

        let truncated = b"MLK\0\x01\x01\x01\x01";
        assert!(
            matches!(
                inspect_reader(Cursor::new(truncated)),
                Err(MalakaError::TruncatedHeader {
                    expected: 56,
                    actual: 8
                })
            ),
            "short MLK header should return TruncatedHeader"
        );
    }

    #[test]
    fn rejects_unsupported_ids_and_dos_bounds() {
        let mut bytes = HeaderInfo::new_v1_passphrase([1; 16], [2; 16]).to_bytes();
        bytes[4] = 99;
        assert!(
            matches!(
                HeaderInfo::from_bytes(&bytes),
                Err(MalakaError::UnsupportedVersion { version: 99 })
            ),
            "unknown version must fail"
        );

        let mut bad_mem = HeaderInfo::new_v1_passphrase([1; 16], [2; 16]);
        bad_mem.argon2_m_kib = u32::MAX;
        assert!(
            matches!(
                bad_mem.validate_limits(),
                Err(MalakaError::InvalidHeaderParams { .. })
            ),
            "excessive argon2 memory must fail validation"
        );

        let mut bad_chunk = HeaderInfo::new_v1_passphrase([1; 16], [2; 16]);
        bad_chunk.chunk_size = 512;
        assert!(
            matches!(
                bad_chunk.validate_limits(),
                Err(MalakaError::InvalidHeaderParams { .. })
            ),
            "sub-1024 chunk_size must fail validation"
        );

        let raw_bad_mem = bad_mem.to_bytes();
        assert!(
            matches!(
                inspect_reader(Cursor::new(raw_bad_mem)),
                Err(MalakaError::InvalidHeaderParams { .. })
            ),
            "inspect_reader must enforce DoS bounds"
        );
        assert_eq!(
            AuthMode::Fido2.to_string(),
            "FIDO2-HMAC",
            "AuthMode::Fido2 Display must match SPEC.md"
        );
    }

    #[test]
    fn v2_header_and_metadata_enums_round_trip() {
        let header = HeaderInfo::new_v2_passphrase([0x33; SALT_LEN], [0x44; NONCE_PREFIX_LEN]);
        let bytes = header.to_bytes();
        assert_eq!(
            bytes[4], FORMAT_VERSION_2,
            "v2 header version byte must be 2"
        );
        let parsed = HeaderInfo::from_bytes(&bytes).expect("v2 header should parse");
        assert_eq!(parsed, header, "parsed v2 header must equal original");

        assert_eq!(
            PayloadKind::try_from(1).expect("single file"),
            PayloadKind::SingleFile
        );
        assert_eq!(
            PayloadKind::try_from(2).expect("dir tar"),
            PayloadKind::DirectoryTar
        );
        assert!(
            matches!(
                PayloadKind::try_from(99),
                Err(MalakaError::UnsupportedPayloadKind { payload_kind: 99 })
            ),
            "unknown payload kind must fail"
        );
        assert_eq!(
            u8::from(PayloadKind::DirectoryTar),
            2,
            "PayloadKind u8 conversion mismatch"
        );
        assert_eq!(
            PayloadKind::SingleFile.to_string(),
            "SingleFile",
            "PayloadKind display mismatch"
        );

        assert_eq!(
            CompressionId::try_from(0).expect("none"),
            CompressionId::None
        );
        assert_eq!(
            CompressionId::try_from(1).expect("deflate"),
            CompressionId::Deflate
        );
        assert!(
            matches!(
                CompressionId::try_from(7),
                Err(MalakaError::UnsupportedCompression { compression_id: 7 })
            ),
            "unknown compression id must fail"
        );
        assert_eq!(
            u8::from(CompressionId::Deflate),
            1,
            "CompressionId u8 conversion mismatch"
        );
        assert_eq!(
            CompressionId::Deflate.to_string(),
            "Deflate",
            "CompressionId display mismatch"
        );
    }
}
