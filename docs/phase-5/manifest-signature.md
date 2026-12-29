# Phase 5 — Signed UBM Manifest (Step 2)

Status: implemented and tested in QEMU + OVMF (TCG) on 2026-12-29. Test keys
only; no production key exists and no real firmware variable was changed.

## 1. Goal

`/EFI/UniversalOS/ubm.cfg` is now authenticated with a real digital signature.
Any change to host-sensitive content, token order, entry order, added or
removed entries, or the signature itself makes verification fail. When Secure
Boot is on, an unsigned manifest is rejected with no fallback.

## 2. Format (`ubm-manifest version=1`)

Manifest file `/EFI/UniversalOS/ubm.cfg` (ASCII text):

```text
ubm-manifest version=1
alg=ed25519
key_id=uos-test-manifest-1
entry id=linux-uki os=linux mode=native strategy=chainload_signed loader=/EFI/UniversalOS/loaders/linux-uki.efi sha256=<64 lowercase hex> priority=10 enabled=true
```

- `ubm-manifest version=1` — format version (must be the first non-comment
  line; only version 1 is supported).
- `alg=ed25519` — signature algorithm; only Ed25519 (RFC 8032) is accepted.
- `key_id=<id>` — trust-list key identifier (`[A-Za-z0-9._-]{1,47}`).
- `entry ...` — same entry contract as Phase 4 (`id`, `os`, `mode`,
  `strategy`, optional `loader`/`sha256`/`profile`, `priority`, `enabled`).
  At least one entry is required.

Detached signature `/EFI/UniversalOS/ubm.cfg.sig`: exactly 64 raw bytes of
Ed25519 signature. Because the signature is in a separate file, it never
covers itself (no self-reference).

### Canonicalization

The signature covers the **canonical manifest bytes**:

1. split the file into lines on `\n`;
2. remove a trailing `\r`;
3. trim leading and trailing spaces and tabs;
4. drop empty lines and lines starting with `#`;
5. reject any byte outside printable ASCII (`0x20..=0x7e`);
6. join kept lines in file order, each followed by one `\n`.

Comments and insignificant whitespace are not authenticated (they have no
boot semantics). Every header field, token, field order and entry order is.

### Trust policy

`UBM_MANIFEST_TRUST` is a build input for `ubm/build.rs`:
`key_id:hex_pubkey[,key_id:hex_pubkey...]` (32-byte Ed25519 public keys). The
generated `TRUSTED_MANIFEST_KEYS` table is compiled into UBM. An unset or
empty value gives an empty trust list: every signed manifest fails closed with
`E_MANIFEST_UNKNOWN_KEY`. Multiple keys support rotation (see
`docs/phase-5/key-management-policy.md`); the test suite pins two keys and
proves one signed manifest per key.

### Validation policy

| Condition | Result | Code |
|---|---|---|
| No `ubm.cfg` | recovery | `E_CONFIG_NOT_FOUND` |
| `ubm.cfg.sig` present, signature valid, header valid | proceed with the canonical manifest | `UBM: manifest status=SIGNED ... sig=VALID` |
| `ubm.cfg.sig` missing, Secure Boot `ENABLED` | reject, no fallback | `E_MANIFEST_UNSIGNED` |
| `ubm.cfg.sig` missing, Secure Boot `DISABLED`/`UNKNOWN` (control only) | legacy unsigned manifest accepted and logged | `UBM: manifest status=UNSIGNED policy=legacy_allowed_secureboot_off` |
| Signature changed | reject | `E_MANIFEST_BAD_SIGNATURE` |
| Signature length not 64 | reject | `E_MANIFEST_BAD_SIG_LENGTH` |
| `key_id` not in pinned trust list | reject | `E_MANIFEST_UNKNOWN_KEY` |
| Version not 1 | reject | `E_MANIFEST_UNSUPPORTED_VERSION` |
| Algorithm not `ed25519` | reject | `E_MANIFEST_UNSUPPORTED_ALG` |
| Missing header fields | reject | `E_MANIFEST_MISSING_HEADER` / `E_MANIFEST_BAD_KEY_ID` |
| Repeated header field | reject | `E_MANIFEST_DUPLICATE_HEADER` |
| Unknown field/directive line | reject | `E_MANIFEST_UNKNOWN_FIELD` / `E_MANIFEST_BAD_LINE` |
| Empty manifest | reject | `E_MANIFEST_EMPTY` |
| No entries | reject | `E_MANIFEST_NO_ENTRIES` |
| Too large (> 16 KiB / canonical buffer) | reject | `E_MANIFEST_TOO_LARGE` |
| Malformed entry line / unknown entry field / duplicate id (in a signed manifest) | whole manifest rejected | `E_MANIFEST_CONTENT` with `code=<E_*>` |
| Entry passes structure but loader is missing/not PE/hash mismatch/unknown OS/disabled | per-entry reject or disable, as in Phase 4 | `E_FILE_NOT_FOUND`, `E_NOT_PE`, `E_HASH_MISMATCH`, `E_UNKNOWN_OS`, … |
| UKI rejected by firmware | recovery | `E_SECURE_BOOT_VERIFICATION_FAILED` |

Any `E_MANIFEST_*` rejection logs
`UBM: manifest status=REJECTED reason=<code>`, then
`UBM: recovery status=NO_VALID_BOOT_ENTRY reason=<code>`, then
`UBM: exit action=reset_cold mode=recovery` and resets to firmware.

The SHA-256 entry field remains an **integrity** check only; authenticity of
the manifest comes from the Ed25519 signature and authenticity of the UBM and
UKI comes from OVMF Secure Boot (`db`).

## 3. Implementation

| File | Role |
|---|---|
| `crates/ubm-manifest/src/sha512.rs` | SHA-512 (FIPS 180-4), no_std, no dependencies |
| `crates/ubm-manifest/src/ed25519.rs` | Ed25519 verification (RFC 8032), TweetNaCl-style arithmetic in Rust; verification only, no signing code |
| `crates/ubm-manifest/src/manifest.rs` | Canonicalization, header parsing, trust lookup, signature verification, error codes |
| `crates/ubm-manifest/tests/vectors.rs` | SHA-512 FIPS vectors, Ed25519 RFC 8032 vectors, OpenSSL cross-check vector, tamper/format tests |
| `ubm/build.rs` | Embeds the pinned trust list from `UBM_MANIFEST_TRUST` |
| `ubm/src/bin/ubm.rs` | Reads `ubm.cfg` + `ubm.cfg.sig`, applies the policy, parses entries |
| `schemas/ubm-manifest.schema.json` | JSON Schema descriptor of the manifest structure |
| `fixtures/ubm-manifest/placeholder-manifest-descriptor.json` | Placeholder fixture validated by `scripts/validate_schemas.py` |

## 4. Tests

### Host tests (`cargo test --workspace --locked`)

`crates/ubm-manifest/tests/vectors.rs`:

- SHA-512: empty string, `abc`, two-block FIPS vector.
- Ed25519: RFC 8032 TEST 1, 2, 3; flipped signature and wrong key rejected.
- Signed manifest (vector signed with OpenSSL in `/tmp`; only the public key
  and signature are in the repository):
  - valid signature accepted; comments/whitespace do not change canonical bytes;
  - content change, field reordering, added entry -> `E_MANIFEST_BAD_SIGNATURE`;
  - removed entry -> `E_MANIFEST_NO_ENTRIES`;
  - tampered signature bytes -> `E_MANIFEST_BAD_SIGNATURE`;
  - 63-byte signature -> `E_MANIFEST_BAD_SIG_LENGTH`;
  - unknown key id and empty trust list -> `E_MANIFEST_UNKNOWN_KEY`;
  - version 2 -> `E_MANIFEST_UNSUPPORTED_VERSION`;
  - `alg=rsa2048` -> `E_MANIFEST_UNSUPPORTED_ALG`;
  - missing header, empty manifest, extra header field, duplicate header,
    no entries, bad key id -> distinct errors.
- `bootvars`: BootOrder duplicate/odd-length detection, BootNext parsing.

### OVMF scenarios (`scripts/phase5_integrated_security.py`)

| Scenario | Manifest state | Expected | Result |
|---|---|---|---|
| `01_valid_signed_chain` | key 1, valid signature | signed manifest accepted, chain boots to userspace | PASS |
| `03_manifest_unsigned` | no `.sig`, Secure Boot on | `E_MANIFEST_UNSIGNED`, recovery | PASS |
| `04_manifest_bad_signature` | signature byte flipped | `E_MANIFEST_BAD_SIGNATURE`, recovery | PASS |
| `05_manifest_unknown_key` | unknown `key_id`, signed by untrusted key | `E_MANIFEST_UNKNOWN_KEY`, recovery | PASS |
| `12_manifest_duplicate_entry` | signed manifest with duplicate id | `E_MANIFEST_CONTENT` (`code=E_DUPLICATE_ID`), recovery | PASS |
| `13_config_corrupt` | signed manifest with unknown field | `E_MANIFEST_UNKNOWN_FIELD`, recovery | PASS |
| `22_valid_rotated_manifest_key` | key 2 (second pinned key), valid signature | accepted, boots to userspace | PASS |

(The Phase 4 harness `scripts/ovmf_secureboot_uki_proof.py` was updated to
produce signed manifests and re-run: all 6 scenarios PASS. The earlier Phase 4
`scripts/ovmf_proof.py` runs with Secure Boot off and its legacy unsigned
control manifest; all 5 scenarios PASS.)

## 5. Signing and reproducing

The integrated harness generates an Ed25519 key per run in
`/tmp/uos-phase5-security/keys`, signs the canonical manifest with
`openssl pkeyutl -sign -rawin`, builds UBM with
`UBM_MANIFEST_TRUST="key_id:pubhex,..."` and boots OVMF Secure Boot with a
fresh ESP per scenario. Private keys never leave `/tmp` and are never
committed; reports contain only public keys and fingerprints.

## 6. Limits

1. Test keys only; no production key, no HSM, no enrollment flow.
2. Canonicalization excludes comment lines and leading/trailing whitespace.
3. Ed25519 verification is a hand-ported TweetNaCl algorithm. It is checked
   against RFC 8032 vectors and against OpenSSL signatures, and exercised in
   OVMF, but it has not been independently audited. A reviewed crate
   (for example `ed25519-dalek` with `no_std`) is a reasonable replacement
   once the UEFI crate can take dependencies.
4. The legacy unsigned path exists only when Secure Boot is off/unknown and
   is logged; it is intended for control tests and must be removed for
   production builds.
5. No timestamp/expiry field: key validity and revocation are handled by the
   trust list and rotation policy, not by manifest dates.
