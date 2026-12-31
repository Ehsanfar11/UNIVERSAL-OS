//! Ed25519 signature verification through `ed25519-dalek`.
//!
//! Phase 5 used a hand-ported TweetNaCl verifier. Phase 6 replaces it with
//! the maintained `ed25519-dalek` crate (`no_std`, verification only) and
//! uses strict verification (`verify_strict`), which rejects non-canonical
//! `S` values and small-order public keys. There is no signing code in this
//! crate or in UBM.

use ed25519_dalek::{Signature, VerifyingKey};

/// Verify an Ed25519 signature. Returns `true` only when `sig` is a valid
/// 64-byte signature of `msg` under the 32-byte `public_key`.
///
/// Malformed public keys, malformed signatures and weak/small-order keys
/// fail closed and return `false`.
pub fn verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let vk = match VerifyingKey::from_bytes(public_key) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let signature = match Signature::from_slice(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify_strict(msg, &signature).is_ok()
}
