//! Build-time trust policy validation shared by `ubm/build.rs` and tests.
//!
//! Production builds must pin at least one trusted manifest public key and a
//! rollback floor of at least 1. Duplicate key IDs are always rejected. An
//! explicit `UBM_BUILD_TEST_MODE=1` may relax the empty-trust and zero-serial
//! rules for compile-only or QEMU test builds.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BuildPolicyError {
    EmptyTrust,
    ZeroMinSerial,
    DuplicateKeyId,
}

impl BuildPolicyError {
    pub fn code(self) -> &'static str {
        match self {
            BuildPolicyError::EmptyTrust => "E_BUILD_EMPTY_TRUST",
            BuildPolicyError::ZeroMinSerial => "E_BUILD_ZERO_MIN_SERIAL",
            BuildPolicyError::DuplicateKeyId => "E_BUILD_DUPLICATE_KEY_ID",
        }
    }
}

/// Validate the trust list and rollback floor compiled into UBM.
///
/// `keys` is the parsed list of `(key_id, 32-byte public key)` entries.
/// `test_mode` must only be true when the build explicitly sets
/// `UBM_BUILD_TEST_MODE=1`.
pub fn validate_build_policy(
    keys: &[(&str, [u8; 32])],
    min_serial: u64,
    test_mode: bool,
) -> Result<(), BuildPolicyError> {
    for (i, (id, _)) in keys.iter().enumerate() {
        for (other_id, _) in keys.iter().skip(i + 1) {
            if id == other_id {
                return Err(BuildPolicyError::DuplicateKeyId);
            }
        }
    }
    if !test_mode {
        if keys.is_empty() {
            return Err(BuildPolicyError::EmptyTrust);
        }
        if min_serial == 0 {
            return Err(BuildPolicyError::ZeroMinSerial);
        }
    }
    Ok(())
}
