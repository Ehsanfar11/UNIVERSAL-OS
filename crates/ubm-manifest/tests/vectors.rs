//! Known-answer and negative tests for SHA-512, Ed25519 and signed manifests.
//!
//! Phase 6: Ed25519 and SHA-512 now come from maintained crates
//! (`ed25519-dalek`, `sha2`). These tests cover RFC 8032 vectors, OpenSSL
//! cross-check vectors, non-canonical `S`, small-order public keys, input
//! length boundaries, tampering and anti-rollback.

use ubm_manifest::ed25519;
use ubm_manifest::manifest::{self, ManifestError};
use ubm_manifest::policy::{self, BuildPolicyError};
use ubm_manifest::sha512;

fn hex_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(clean.len() % 2 == 0);
    (0..clean.len() / 2)
        .map(|i| u8::from_str_radix(&clean[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hex_bytes(s).try_into().unwrap()
}

fn hex64(s: &str) -> [u8; 64] {
    hex_bytes(s).try_into().unwrap()
}

#[test]
fn sha512_matches_fips_vectors() {
    let h = sha512::sha512(b"");
    assert_eq!(
        h,
        hex64(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
    );
    let h = sha512::sha512(b"abc");
    assert_eq!(
        h,
        hex64(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    let long = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let h = sha512::sha512(long);
    assert_eq!(
        h,
        hex64(
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        )
    );
    // Streaming across block boundaries gives the same digest.
    let data: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    let mut stream = sha512::Sha512::new();
    for chunk in data.chunks(7) {
        stream.update(chunk);
    }
    assert_eq!(stream.finalize(), sha512::sha512(&data));
}

#[test]
fn ed25519_rfc8032_vectors_verify() {
    // RFC 8032 section 7.1, TEST 1 (empty message).
    let pk = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = hex64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert!(ed25519::verify(&pk, b"", &sig));

    // TEST 2 (one-byte message 0x72).
    let pk = hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let sig = hex64(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    assert!(ed25519::verify(&pk, &[0x72], &sig));
    assert!(!ed25519::verify(&pk, &[0x73], &sig));

    // TEST 3 (two-byte message 0xaf82).
    let pk = hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let sig = hex64(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );
    assert!(ed25519::verify(&pk, &[0xaf, 0x82], &sig));
}

#[test]
fn ed25519_rejects_flipped_signature_and_wrong_key() {
    let pk = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let mut sig = hex64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    sig[10] ^= 0x01;
    assert!(!ed25519::verify(&pk, b"", &sig));
    let other = hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let good = hex64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert!(!ed25519::verify(&other, b"", &good));
}

#[test]
fn ed25519_rejects_non_canonical_s_and_small_order_keys() {
    // RFC 8032 TEST 1 signature with S replaced by S + L (same reduced
    // scalar, non-canonical encoding). Strict verification must reject it.
    let pk = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let good = hex64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    // Group order L, little-endian.
    let l = hex_bytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    // Add L to the 32-byte little-endian S.
    let mut s_plus_l = [0u8; 32];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let v = good[32 + i] as u16 + l[i] as u16 + carry;
        s_plus_l[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0, "S + L must fit in 32 bytes for this vector");
    let mut malleable = good;
    malleable[32..64].copy_from_slice(&s_plus_l);
    assert!(!ed25519::verify(&pk, b"", &malleable));

    // Identity point (small order) and all-zero key must be rejected.
    let identity = hex32("0100000000000000000000000000000000000000000000000000000000000000");
    assert!(!ed25519::verify(&identity, b"", &good));
    assert!(!ed25519::verify(&[0u8; 32], b"", &good));
    // All-zero signature is never valid.
    assert!(!ed25519::verify(&pk, b"", &[0u8; 64]));
}

#[test]
fn ed25519_handles_message_length_boundaries() {
    // Signature by OpenSSL over repeated 'A' bytes of each length.
    let pk = hex32("6c7c1d9fc66a397840b17662b9763555705b905547b53cc4b353b21672deb5d6");
    let vectors: [(usize, &str); 4] = [
        (64, "c1c3e28076b794b3ca571890dd2a6df3fbd31bd5f6b9dc2c3115719aa9736573\
              1e0aa0db0b1a0f2cd5c66844d0e6e1a94d5c445b7ef95e629aaa260732880502"),
        (128, "a103baf921a666288627121cc630a081653d2c1d7b40939dbba2263d6d81640c\
               fd9f5db5dd883c9e66b8e2086756029067ad3525d4bf799fad2607c0bf597702"),
        (129, "af4f3639a1585fab0426ac095eabba42e6f574206f25e44d1b5e5670d7a0c10c\
               8e903dfdab0ab668c04ec1bef2de5aa68b06ed1d3b5666845886bc06d0f1a107"),
        (1024, "42be04ddb470342283fffd81627423d1843ec21311cc63ea9d454f8fcb75f5d8\
                b5a954475710183d66eceb7a90a233122ccbfad1b8f0ea9bd1f1faffff0f3f06"),
    ];
    for (len, sig_hex) in vectors {
        let msg = vec![b'A'; len];
        let sig = hex64(sig_hex);
        assert!(ed25519::verify(&pk, &msg, &sig), "length {len} should verify");
        let mut bad = msg.clone();
        bad[len - 1] = b'B';
        assert!(!ed25519::verify(&pk, &bad, &sig), "length {len} tamper must fail");
        // Truncated/extended message must fail too.
        if len > 0 {
            assert!(!ed25519::verify(&pk, &msg[..len - 1], &sig));
        }
        let mut longer = msg.clone();
        longer.push(b'A');
        assert!(!ed25519::verify(&pk, &longer, &sig));
    }
}

// Signed manifest vector generated with OpenSSL (Ed25519) in /tmp. Only the
// public key, signature and format are stored; the private key is not in the
// repository. Manifest format: header includes `serial=5`.
const TEST_MANIFEST_PUB: &str =
    "3f163b66dc5a185bebc93a9379a05ee82e05d7dcb4d011392911be549d0abbf4";
const TEST_MANIFEST_SIG: &str = "6d626bdfc162d3a246dfa1627b288a3cb1aa4fca2cdffceaa29c20a28fd9c4a8\
2c544bdcd547c6a157351bd651bcb898197f74b22077b55c52fb60ed02ac9e09";

fn signed_manifest_text() -> String {
    format!(
        "# test manifest comment\n\
         ubm-manifest version=1\n\
         alg=ed25519\n\
         key_id=uos-test-manifest-1\n\
         serial=5\n\
         entry id=linux-uki os=linux mode=native strategy=chainload_signed \
         loader=/EFI/UniversalOS/loaders/linux-uki.efi sha256={} priority=10 enabled=true\n",
        "a".repeat(64)
    )
}

fn trust() -> Vec<(&'static str, [u8; 32])> {
    vec![("uos-test-manifest-1", hex32(TEST_MANIFEST_PUB))]
}

#[test]
fn signed_manifest_accepts_valid_signature_and_comments_do_not_matter() {
    let mut out = [0u8; 4096];
    let n = manifest::verify_signed(
        signed_manifest_text().as_bytes(),
        &hex_bytes(TEST_MANIFEST_SIG),
        &trust(),
        5,
        &mut out,
    )
    .unwrap();
    let header = manifest::parse_header(&out[..n]).unwrap();
    assert_eq!(header.version, 1);
    assert_eq!(header.alg, "ed25519");
    assert_eq!(header.key_id, "uos-test-manifest-1");
    assert_eq!(header.serial, 5);
    assert_eq!(header.entries, 1);

    // Extra comment and whitespace do not change the canonical bytes.
    let with_extra_comment = format!(
        "# another comment\n\n   \n{}",
        signed_manifest_text()
    );
    let n2 = manifest::verify_signed(
        with_extra_comment.as_bytes(),
        &hex_bytes(TEST_MANIFEST_SIG),
        &trust(),
        0,
        &mut out,
    )
    .unwrap();
    assert_eq!(n, n2);
}

#[test]
fn manifest_anti_rollback_rejects_old_serial_and_accepts_min_serial() {
    let mut out = [0u8; 4096];
    let sig = hex_bytes(TEST_MANIFEST_SIG);
    let good = signed_manifest_text();
    // serial=5 with min_serial=5 is accepted.
    assert!(manifest::verify_signed(good.as_bytes(), &sig, &trust(), 5, &mut out).is_ok());
    // serial=5 with min_serial=6 is a validly signed rollout downgrade.
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig, &trust(), 6, &mut out),
        Err(ManifestError::Rollback)
    );
    // Very large min serials also reject.
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig, &trust(), u64::MAX, &mut out),
        Err(ManifestError::Rollback)
    );
}

#[test]
fn signed_manifest_rejects_every_tampering_case() {
    let mut out = [0u8; 4096];
    let sig = hex_bytes(TEST_MANIFEST_SIG);
    let good = signed_manifest_text();

    // 1. Changed effective content after signing (priority 10 -> 11).
    let changed = good.replace("priority=10", "priority=11");
    assert_eq!(
        manifest::verify_signed(changed.as_bytes(), &sig, &trust(), 0, &mut out),
        Err(ManifestError::BadSignature)
    );

    // 2. Reordered entry fields (same fields, different token order).
    let reordered = good.replace(
        "id=linux-uki os=linux mode=native",
        "os=linux id=linux-uki mode=native",
    );
    assert_eq!(
        manifest::verify_signed(reordered.as_bytes(), &sig, &trust(), 0, &mut out),
        Err(ManifestError::BadSignature)
    );

    // 3. Added entry.
    let added = format!(
        "{}entry id=second os=linux mode=native strategy=none priority=1 enabled=true\n",
        good
    );
    assert_eq!(
        manifest::verify_signed(added.as_bytes(), &sig, &trust(), 0, &mut out),
        Err(ManifestError::BadSignature)
    );

    // 4. Removed entry.
    let removed = "ubm-manifest version=1\nalg=ed25519\nkey_id=uos-test-manifest-1\nserial=5\n";
    assert_eq!(
        manifest::verify_signed(removed.as_bytes(), &sig, &trust(), 0, &mut out),
        Err(ManifestError::NoEntries)
    );

    // 5. Tampered signature bytes.
    let mut bad_sig = sig.clone();
    bad_sig[40] ^= 0x80;
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &bad_sig, &trust(), 0, &mut out),
        Err(ManifestError::BadSignature)
    );

    // 6. Short / malformed signature.
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig[..63], &trust(), 0, &mut out),
        Err(ManifestError::BadSigLength)
    );
    // Oversized signature is rejected as well.
    let mut long_sig = sig.clone();
    long_sig.push(0);
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &long_sig, &trust(), 0, &mut out),
        Err(ManifestError::BadSigLength)
    );

    // 7. Unknown key id (signature valid for a key that is not pinned).
    let other_trust = vec![("other-key", hex32(TEST_MANIFEST_PUB))];
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig, &other_trust, 0, &mut out),
        Err(ManifestError::UnknownKey)
    );

    // 8. Empty trust list (revoked / removed key) fails closed.
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig, &[], 0, &mut out),
        Err(ManifestError::UnknownKey)
    );

    // 9. Unsupported version / algorithm (also breaks the signature, but the
    //    header check runs first and gives a distinct code).
    let v2 = good.replace("version=1", "version=2");
    assert_eq!(
        manifest::verify_signed(v2.as_bytes(), &sig, &trust(), 0, &mut out),
        Err(ManifestError::UnsupportedVersion)
    );
    let gost = good.replace("alg=ed25519", "alg=rsa2048");
    assert_eq!(
        manifest::verify_signed(gost.as_bytes(), &sig, &trust(), 0, &mut out),
        Err(ManifestError::UnsupportedAlg)
    );
}

#[test]
fn manifest_header_rejects_missing_duplicate_and_unknown_fields() {
    let mut out = [0u8; 4096];

    // Missing header: legacy entry-only manifest.
    let legacy = "entry id=x os=linux mode=native strategy=none priority=1 enabled=true\n";
    assert_eq!(
        manifest::verify_signed(legacy.as_bytes(), &[], &trust(), 0, &mut out),
        Err(ManifestError::MissingHeader)
    );

    // Empty manifest.
    assert_eq!(
        manifest::verify_signed(b"# only a comment\n", &[], &trust(), 0, &mut out),
        Err(ManifestError::Empty)
    );

    // Extra header field after key_id (no serial line).
    let extra = "ubm-manifest version=1\nalg=ed25519\nkey_id=k\nextra=1\nentry id=x os=linux mode=native strategy=none priority=1 enabled=true\n";
    let mut canon = [0u8; 512];
    let n = manifest::canonicalize(extra.as_bytes(), &mut canon).unwrap();
    assert_eq!(
        manifest::parse_header(&canon[..n]).map(|_| ()),
        Err(ManifestError::UnknownField)
    );

    // Duplicate header line.
    let dup = "ubm-manifest version=1\nalg=ed25519\nkey_id=k\nkey_id=k\nentry id=x os=linux mode=native strategy=none priority=1 enabled=true\n";
    let n = manifest::canonicalize(dup.as_bytes(), &mut canon).unwrap();
    assert_eq!(
        manifest::parse_header(&canon[..n]).map(|_| ()),
        Err(ManifestError::DuplicateHeader)
    );

    // Missing serial line (entry directly after key_id).
    let no_serial = "ubm-manifest version=1\nalg=ed25519\nkey_id=k\nentry id=x os=linux mode=native strategy=none priority=1 enabled=true\n";
    let n = manifest::canonicalize(no_serial.as_bytes(), &mut canon).unwrap();
    assert_eq!(
        manifest::parse_header(&canon[..n]).map(|_| ()),
        Err(ManifestError::MissingHeader)
    );

    // Duplicate serial line.
    let dup_serial = "ubm-manifest version=1\nalg=ed25519\nkey_id=k\nserial=1\nserial=2\nentry id=x os=linux mode=native strategy=none priority=1 enabled=true\n";
    let n = manifest::canonicalize(dup_serial.as_bytes(), &mut canon).unwrap();
    assert_eq!(
        manifest::parse_header(&canon[..n]).map(|_| ()),
        Err(ManifestError::DuplicateHeader)
    );

    // Bad serial values: negative, hex, empty, overflow, trailing junk, '+'/space.
    for bad in ["-1", "0x10", "", "99999999999999999999999999", "1abc", "+1", "1 2"] {
        let text = format!(
            "ubm-manifest version=1\nalg=ed25519\nkey_id=k\nserial={bad}\nentry id=x os=linux mode=native strategy=none priority=1 enabled=true\n"
        );
        let n = manifest::canonicalize(text.as_bytes(), &mut canon).unwrap();
        assert_eq!(
            manifest::parse_header(&canon[..n]).map(|_| ()),
            Err(ManifestError::BadSerial),
            "serial={bad:?} must be rejected"
        );
    }

    // No entries.
    let empty_entries = "ubm-manifest version=1\nalg=ed25519\nkey_id=k\nserial=1\n";
    let n = manifest::canonicalize(empty_entries.as_bytes(), &mut canon).unwrap();
    assert_eq!(
        manifest::parse_header(&canon[..n]).map(|_| ()),
        Err(ManifestError::NoEntries)
    );

    // Invalid key id characters.
    let bad_key = "ubm-manifest version=1\nalg=ed25519\nkey_id=bad key!\nserial=1\nentry id=x os=linux mode=native strategy=none priority=1 enabled=true\n";
    let n = manifest::canonicalize(bad_key.as_bytes(), &mut canon).unwrap();
    assert_eq!(
        manifest::parse_header(&canon[..n]).map(|_| ()),
        Err(ManifestError::BadKeyId)
    );
}

#[test]
fn manifest_canonicalize_rejects_non_printable_and_oversize_input() {
    let mut out = [0u8; 32];
    // Non-printable bytes are rejected.
    assert_eq!(
        manifest::canonicalize(b"key_id=abc\x01\n", &mut out),
        Err(ManifestError::BadLine)
    );
    // Output buffer too small is fail-closed.
    assert_eq!(
        manifest::canonicalize(b"this line is definitely longer than 32 bytes\n", &mut out),
        Err(ManifestError::TooLarge)
    );
}


#[test]
fn build_policy_rejects_empty_trust_and_zero_min_serial_in_release() {
    let key = ("uos-key-1", hex32(TEST_MANIFEST_PUB));
    // Production policy: one key and min serial >= 1 is accepted.
    assert_eq!(policy::validate_build_policy(&[key], 1, false), Ok(()));
    assert_eq!(policy::validate_build_policy(&[key], 5, false), Ok(()));
    // Empty trust list is rejected unless test mode is explicit.
    assert_eq!(
        policy::validate_build_policy(&[], 5, false),
        Err(BuildPolicyError::EmptyTrust)
    );
    // MIN_SERIAL=0 is rejected in release, even with a key.
    assert_eq!(
        policy::validate_build_policy(&[key], 0, false),
        Err(BuildPolicyError::ZeroMinSerial)
    );
    // Explicit test mode allows empty trust and min serial 0.
    assert_eq!(policy::validate_build_policy(&[], 0, true), Ok(()));
    // Duplicate key IDs are rejected even in test mode.
    let dup = [key, ("uos-key-1", hex32(TEST_MANIFEST_PUB))];
    assert_eq!(
        policy::validate_build_policy(&dup, 1, false),
        Err(BuildPolicyError::DuplicateKeyId)
    );
    assert_eq!(
        policy::validate_build_policy(&dup, 0, true),
        Err(BuildPolicyError::DuplicateKeyId)
    );
    assert_eq!(BuildPolicyError::EmptyTrust.code(), "E_BUILD_EMPTY_TRUST");
    assert_eq!(BuildPolicyError::ZeroMinSerial.code(), "E_BUILD_ZERO_MIN_SERIAL");
    assert_eq!(BuildPolicyError::DuplicateKeyId.code(), "E_BUILD_DUPLICATE_KEY_ID");
}

#[test]
fn manifest_zero_and_downgraded_serial_and_empty_keys_rejected() {
    let mut out = [0u8; 4096];
    let sig = hex_bytes(TEST_MANIFEST_SIG);
    let good = signed_manifest_text(); // serial=5, key_id=uos-test-manifest-1
    // The signed serial=5 manifest is rejected by every higher floor.
    for floor in [6u64, 7, 100, u64::MAX] {
        assert_eq!(
            manifest::verify_signed(good.as_bytes(), &sig, &trust(), floor, &mut out),
            Err(ManifestError::Rollback),
            "serial 5 must fail rollback floor {floor}"
        );
    }
    // serial=0 is rejected by the production floor of 1.
    let zero = "ubm-manifest version=1\nalg=ed25519\nkey_id=uos-test-manifest-1\nserial=0\nentry id=linux-uki os=linux mode=native strategy=chainload_signed loader=/EFI/UniversalOS/loaders/linux-uki.efi sha256=0000000000000000000000000000000000000000000000000000000000000000 priority=10 enabled=true\n";
    let n = manifest::canonicalize(zero.as_bytes(), &mut out).unwrap();
    let header = manifest::parse_header(&out[..n]).unwrap();
    assert_eq!(header.serial, 0);
    assert_eq!(
        manifest::verify_signed(zero.as_bytes(), &sig, &trust(), 1, &mut out),
        Err(ManifestError::Rollback)
    );
    // Empty trust list: a correctly signed manifest still fails closed.
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig, &[], 1, &mut out),
        Err(ManifestError::UnknownKey)
    );
    // Wrong key id with a non-empty list also fails closed.
    let other = [("other-key", hex32(TEST_MANIFEST_PUB))];
    assert_eq!(
        manifest::verify_signed(good.as_bytes(), &sig, &other, 1, &mut out),
        Err(ManifestError::UnknownKey)
    );
}
