//! Core offline `.mlk` encryption, decryption, header inspection, and naming engine for Malaka.

#![forbid(unsafe_code)]

/// Crate version returned by scaffold smoke check.
pub const fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_package_version() {
        assert!(
            !core_version().is_empty(),
            "core version should be non-empty"
        );
    }
}
