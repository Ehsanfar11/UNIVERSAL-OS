//! Signed UBM manifest verification and firmware boot-variable helpers.
//!
//! This crate is `no_std` so the UEFI application and the host test workspace
//! can share exactly the same code.
//!
//! - `sha512`: SHA-512 wrapper over RustCrypto `sha2` (used by tests).
//! - `ed25519`: Ed25519 strict verification through `ed25519-dalek`.
//! - `manifest`: canonical manifest text, header parsing (including the
//!   monotonic `serial` anti-rollback value) and signature verification
//!   against a pinned trust list.
//! - `policy`: build-time trust-list and rollback-floor validation.
//! - `bootvars`: BootOrder / BootNext variable parsing helpers.

#![no_std]

pub mod bootvars;
pub mod ed25519;
pub mod manifest;
pub mod policy;
pub mod sha512;
