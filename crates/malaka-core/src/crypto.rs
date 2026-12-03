//! Secret wrappers, OS CSPRNG helpers, Argon2id key derivation, and chunk nonce construction.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::MalakaError;
use crate::format::{HeaderInfo, NONCE_PREFIX_LEN, SALT_LEN};

/// Length of a derived symmetric key in bytes (256 bits).
pub const DERIVED_KEY_LEN: usize = 32;

/// Length of an XChaCha20-Poly1305 nonce in bytes (192 bits).
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Bit position in the 64-bit chunk counter reserved for the final-chunk flag.
const FINAL_CHUNK_BIT_SHIFT: u32 = 63;

/// User passphrase wrapped in `Zeroizing<String>` with redacted `Debug` output.
///
/// Does not implement `Clone` to avoid accidental duplication of secret material.
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Wraps a passphrase string in zeroizing memory.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Returns the raw passphrase bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns the passphrase as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the passphrase is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the passphrase byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for Passphrase {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

/// 256-bit symmetric encryption key wrapped in `Zeroizing<[u8; 32]>`.
///
/// Does not implement `Clone` or `Copy` to avoid duplicating key material.
pub struct DerivedKey(Zeroizing<[u8; DERIVED_KEY_LEN]>);

impl DerivedKey {
    /// Wraps raw key material in zeroizing memory.
    #[must_use]
    pub fn new(bytes: [u8; DERIVED_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns a shared reference to the 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DERIVED_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey([REDACTED])")
    }
}

/// Indicates whether a chunk is an intermediate chunk or the final chunk of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChunkKind {
    /// Metadata chunk (index 0) or non-final payload chunk.
    Intermediate,
    /// Final payload chunk in the stream (sets bit 63 in the nonce counter).
    Final,
}

/// Generates a 16-byte salt from the OS cryptographically secure RNG.
///
/// # Errors
///
/// Returns [`MalakaError::RandomGenerationFailed`] if the OS CSPRNG fails.
pub fn random_salt() -> Result<[u8; SALT_LEN], MalakaError> {
    let mut salt = [0_u8; SALT_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| MalakaError::RandomGenerationFailed)?;
    Ok(salt)
}

/// Generates a 16-byte nonce prefix from the OS cryptographically secure RNG.
///
/// # Errors
///
/// Returns [`MalakaError::RandomGenerationFailed`] if the OS CSPRNG fails.
pub fn random_nonce_prefix() -> Result<[u8; NONCE_PREFIX_LEN], MalakaError> {
    let mut prefix = [0_u8; NONCE_PREFIX_LEN];
    OsRng
        .try_fill_bytes(&mut prefix)
        .map_err(|_| MalakaError::RandomGenerationFailed)?;
    Ok(prefix)
}

/// Derives a 256-bit key from `passphrase` using the Argon2id parameters in `header`.
///
/// Validates header KDF parameters against DoS-safe bounds before allocating memory.
///
/// # Errors
///
/// Returns [`MalakaError::InvalidHeaderParams`] if the header KDF parameters exceed
/// safe bounds, or [`MalakaError::KeyDerivationFailed`] if Argon2id fails.
pub fn derive_key(passphrase: &Passphrase, header: &HeaderInfo) -> Result<DerivedKey, MalakaError> {
    header.validate_limits()?;

    let params = Params::new(
        header.argon2_m_kib,
        header.argon2_t_cost,
        header.argon2_p_cost,
        Some(DERIVED_KEY_LEN),
    )
    .map_err(|_| MalakaError::InvalidHeaderParams {
        reason: "invalid Argon2id parameter combination",
    })?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; DERIVED_KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &header.salt, &mut *key)
        .map_err(|_| MalakaError::KeyDerivationFailed)?;

    Ok(DerivedKey(key))
}

/// Builds a 24-byte XChaCha20-Poly1305 nonce from a prefix, chunk index, and finality.
///
/// Layout: `nonce_prefix[0..16] || le64(chunk_index | (is_final_bit << 63))`.
///
/// # Errors
///
/// Returns [`MalakaError::ChunkIndexOverflow`] if `chunk_index` already uses bit 63.
pub fn build_chunk_nonce(
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_index: u64,
    kind: ChunkKind,
) -> Result<[u8; XCHACHA_NONCE_LEN], MalakaError> {
    let final_bit = 1_u64 << FINAL_CHUNK_BIT_SHIFT;
    if (chunk_index & final_bit) != 0 {
        return Err(MalakaError::ChunkIndexOverflow);
    }

    let tagged_index = match kind {
        ChunkKind::Intermediate => chunk_index,
        ChunkKind::Final => chunk_index | final_bit,
    };

    let mut nonce = [0_u8; XCHACHA_NONCE_LEN];
    nonce[0..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[NONCE_PREFIX_LEN..XCHACHA_NONCE_LEN].copy_from_slice(&tagged_index.to_le_bytes());
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets() {
        let pass = Passphrase::new("super-secret-passphrase-123");
        let pass_dbg = format!("{pass:?}");
        assert!(
            !pass_dbg.contains("super-secret"),
            "Passphrase Debug output must never leak plaintext"
        );
        assert_eq!(
            pass_dbg, "Passphrase([REDACTED])",
            "unexpected Debug format"
        );

        let key = DerivedKey::new([0xAB; DERIVED_KEY_LEN]);
        let key_dbg = format!("{key:?}");
        assert!(
            !key_dbg.contains("ab") && !key_dbg.contains("171"),
            "DerivedKey Debug output must never leak raw bytes"
        );
        assert_eq!(key_dbg, "DerivedKey([REDACTED])", "unexpected Debug format");
    }

    #[test]
    fn chunk_nonce_encodes_prefix_index_and_final_bit() {
        let prefix = [0x42_u8; NONCE_PREFIX_LEN];
        let nonce_meta =
            build_chunk_nonce(&prefix, 0, ChunkKind::Intermediate).expect("nonce 0 should build");
        assert_eq!(&nonce_meta[0..16], &prefix, "nonce prefix mismatch");
        assert_eq!(
            &nonce_meta[16..24],
            &0_u64.to_le_bytes(),
            "chunk 0 intermediate counter mismatch"
        );

        let nonce_final =
            build_chunk_nonce(&prefix, 5, ChunkKind::Final).expect("final nonce should build");
        let expected_counter = (5_u64 | (1_u64 << 63)).to_le_bytes();
        assert_eq!(
            &nonce_final[16..24],
            &expected_counter,
            "final bit must set MSB of little-endian 64-bit counter"
        );

        assert!(
            matches!(
                build_chunk_nonce(&prefix, 1_u64 << 63, ChunkKind::Intermediate),
                Err(MalakaError::ChunkIndexOverflow)
            ),
            "chunk index colliding with final bit must error"
        );
    }

    #[test]
    fn argon2_derivation_is_deterministic_and_salt_bound() {
        let pass = Passphrase::new("correct-horse-battery-staple");
        let h1 = HeaderInfo::with_params(
            crate::format::AuthMode::Passphrase,
            64,
            1,
            1,
            1024,
            [0x01; SALT_LEN],
            [0x02; NONCE_PREFIX_LEN],
        )
        .expect("valid test params");
        let mut h2 = h1.clone();
        h2.salt = [0x03; SALT_LEN];

        let k1a = derive_key(&pass, &h1).expect("kdf should succeed");
        let k1b = derive_key(&pass, &h1).expect("kdf should succeed");
        let k2 = derive_key(&pass, &h2).expect("kdf should succeed");

        assert_eq!(k1a.as_bytes(), k1b.as_bytes(), "KDF must be deterministic");
        assert_ne!(
            k1a.as_bytes(),
            k2.as_bytes(),
            "different salts must yield different keys"
        );
    }
}
