# Phase 6 — Manifest Cryptography Audit

Date: 2026-12-29. Scope: Ed25519 verification, SHA-512, manifest canonicalization
and signature comparison used by UBM to verify `/EFI/UniversalOS/ubm.cfg`.

## 1. What was audited

Phase 5 introduced `crates/ubm-manifest`, a `no_std` crate with a hand-ported
TweetNaCl Ed25519 verifier (`src/ed25519.rs`) and a hand-written SHA-512
(`src/sha512.rs`). Phase 6 audited that code and replaced it.

## 2. Findings in the Phase 5 hand-written implementation

| Area | Finding | Severity |
|---|---|---|
| Scalar validation | `verify` did not reject `S >= L`; a signature with `S + L` (same scalar mod L) was accepted. Ed25519 malleability. | High |
| Public-key validation | `unpackneg` decoded any point on the curve; small-order / weak public keys were not rejected. | Medium |
| Comparison | `t == sig[0..32]` used slice equality; the Rust compiler does not guarantee constant-time equality for arrays. | Medium |
| Arithmetic | TweetNaCl-style `i64` limb arithmetic relies on bounded inputs; `mul_gf` and `car25519` depend on release-mode wrapping and have no overflow assertions. Correct for the tested vectors, fragile to maintain. | Medium |
| Input handling | Only fixed 32/64-byte arrays are passed; manifest signature length was checked (`SIG_LEN = 64`) before calling. Message length is unbounded (streaming). No memory unsafety found (no `unsafe`). | Info |
| Audit status | Not independently audited; only RFC 8032 TEST 1–3 and one OpenSSL signature were tested. | High (process) |
| Maintenance | Hand port has no upstream, no security advisories and no review trail. | Medium |

## 3. Replacement (Phase 6)

`crates/ubm-manifest/src/ed25519.rs` now calls `ed25519_dalek`:

- `ed25519-dalek = "=2.1.1"` with `default-features = false` (`no_std`, no
  signing, no RNG, no `alloc` needed for verification).
- `VerifyingKey::from_bytes()` decodes and validates the public key.
- `Signature::from_slice()` validates the 64-byte signature encoding.
- `verify_strict()` rejects non-canonical `S` and small-order public keys,
  and uses constant-time comparison from `subtle`.
- SHA-512 (`src/sha512.rs`) now wraps RustCrypto `sha2 = "0.10.8"`
  (resolved 0.10.9). The hand-written SHA-512 was removed.
- No signing code exists in the crate or in UBM; only public keys are pinned
  in the UBM build (`UBM_MANIFEST_TRUST`).

Resolved dependency versions (Cargo.lock): `ed25519-dalek 2.1.1`,
`ed25519 2.2.3`, `curve25519-dalek 4.1.4`, `subtle 2.6.1`, `sha2 0.10.9`,
`signature 2.2.0`. Version 2.1.1 is pinned because the workspace toolchain is
Rust 1.75 (`ed25519-dalek 2.2` needs Rust 1.81).

The crate still builds for `x86_64-unknown-uefi` (verified: UBM builds and
runs in OVMF).

## 4. Tests (crates/ubm-manifest/tests/vectors.rs)

- RFC 8032 TEST 1–3 (empty, 1-byte, 2-byte messages).
- OpenSSL cross-check manifest vector (public key + signature only; private
  key was in `/tmp` and deleted).
- Negative: flipped signature byte, wrong public key, all-zero signature,
  identity/small-order public key, all-zero public key, `S + L` malleable
  signature (rejected by `verify_strict`).
- Length boundaries: 64, 128, 129, 1024-byte messages signed by OpenSSL;
  verify succeeds and fails on last-byte change, truncation and extension.
- SHA-512 FIPS vectors and streaming across 7-byte chunks.
- Manifest tampering: changed priority, reordered fields, added/removed entry,
  tampered signature, short/oversized signature, unknown key, empty trust
  list, unsupported version/algorithm.
- Header parsing: missing/duplicate header, missing/duplicate/invalid
  `serial`, non-printable bytes, oversized canonical output.
- Anti-rollback: `serial=5` accepted with minimum 5; rejected with minimum 6
  and `u64::MAX` (`E_MANIFEST_ROLLBACK`).

Host run: `cargo test --workspace --locked` → 100 tests, 0 failed
(74 uhdm-model, 10 ubm-manifest vectors, 1 bootvars, 3 phase3 contracts,
5 fixtures, 7 os-catalog).

## 5. Manifest comparisons and error handling

- Signature is verified over the canonical bytes only; comments, CRLF and
  surrounding whitespace are excluded but every header/entry token is
  covered. Any change after signing gives `E_MANIFEST_BAD_SIGNATURE`.
- Header fields are parsed before the signature check, so a malformed header
  gives a distinct `E_MANIFEST_*` code and never falls through. The signature
  is checked before any entry or file is used.
- The trust list is a build input (`UBM_MANIFEST_TRUST`). Empty trust list
  fails closed (`E_MANIFEST_UNKNOWN_KEY`).
- Key ids must match `[A-Za-z0-9._-]{1,47}`; unknown ids are rejected.
- Signature file longer or shorter than 64 bytes is `E_MANIFEST_BAD_SIG_LENGTH`.
- Manifest file larger than 16 KiB is `E_MANIFEST_TOO_LARGE` (tested in
  scenario `p6_12_config_too_large`).
- Errors are fail-closed: UBM logs `UBM: manifest status=REJECTED reason=...`
  and resets to firmware; there is no fallback to an unsigned manifest when
  Secure Boot is enabled.

## 6. Limits

- No independent external cryptographic audit or formal verification was
  done. The security claim is: maintained library, strict verification,
  documented tests; not "audited cryptography".
- `cargo-audit` / advisory database scanning was not run in the offline
  sandbox; dependency versions are pinned by `Cargo.lock` and CI runs
  `--locked`.
- Side-channel resistance of the surrounding UBM parsing code (hex parsing,
  error branches) is not constant-time and is not secret-dependent (manifest
  and hashes are public).
- Key generation and private-key custody are out of scope for UBM; signing
  uses OpenSSL in test scripts with ephemeral keys in `/tmp`.

## 7. Status

| Item | Status |
|---|---|
| Hand-written Ed25519 replaced by `ed25519-dalek` strict verification | implemented, passed (host + UEFI build) |
| SHA-512 via `sha2` crate | implemented, passed |
| RFC 8032 / negative / boundary / tamper / rollback tests | passed (10 tests) |
| Constant-time comparison and canonical `S` handling | implemented by library; tested (`S+L`, small-order key) |
| Independent external security audit | untested (not performed) |
| Third-party dependency advisory scan (`cargo-audit`) | untested (not available offline) |
