# Phase 6 — UBM Security Hardening

Date: 2026-12-29. Code: `ubm/src/bin/ubm.rs`, `ubm/src/lib.rs`,
`ubm/src/efi.rs`, `crates/ubm-manifest`. Tests: `cargo test` +
`scripts/phase6_integrated_security.py` + Phase 5 scenarios.

## 1. Input validation (manifest, paths, ids, priorities)

| Input | Check | Error / evidence |
|---|---|---|
| Config file absent / open / read error | `read_esp_file` error mapped | `E_CONFIG_NOT_FOUND` (`p6_11_config_missing`), `E_CONFIG_OPEN`, `E_CONFIG_READ` |
| Config size | empty or `>= 16384` bytes rejected before parsing | `E_MANIFEST_TOO_LARGE` (`p6_12_config_too_large` on 21 KB signed manifest) |
| Config bytes | canonicalization rejects non-printable ASCII; NUL/control bytes | `E_MANIFEST_BAD_LINE` (`manifest_canonicalize_rejects_non_printable...`) |
| Signature | exactly 64 bytes; detached raw Ed25519 | `E_MANIFEST_BAD_SIG_LENGTH` / `E_MANIFEST_BAD_SIGNATURE` |
| Header | mandatory `ubm-manifest version=1`, `alg=ed25519`, valid `key_id`, decimal `serial`; duplicates rejected | `E_MANIFEST_*` (`manifest_header_rejects...`) |
| Header version / alg | only version 1, ed25519 | `E_MANIFEST_UNSUPPORTED_VERSION` / `_ALG` |
| Serial | decimal u64; `serial < UBM_MANIFEST_MIN_SERIAL` rejected | `E_MANIFEST_BAD_SERIAL`, `E_MANIFEST_ROLLBACK` (`p6_05`) |
| Unknown header/field/directive | signed mode strict: any unexpected field rejects whole manifest | `E_MANIFEST_UNKNOWN_FIELD` (Phase 5 scenario 13) |
| Entry parse errors (malformed token, bad hex, bad priority) | signed mode strict: rejects whole manifest with sub-code | `E_MANIFEST_CONTENT code=E_PRIORITY_OUT_OF_RANGE` (`p6_09`), `E_BAD_FIELD`, `E_BAD_SHA256`, ... |
| Duplicate entry id | rejected in strict mode | `E_MANIFEST_CONTENT code=E_DUPLICATE_ID` (Phase 5 scenario 12) |
| Entry required fields | `id`, `os`, `mode`, `strategy` required; valid id charset/length | `E_MISSING_FIELD`, `E_INVALID_ENTRY_ID` |
| OS id | only `android`, `windows`, `linux`, `macos` | `E_UNKNOWN_OS` (Phase 5 scenario 18) |
| Mode / strategy / combination | `native|instant`, `chainload_signed|set_boot_next|none`; instant requires `none` + profile and forbids loader/sha; native chainload requires safe loader path + sha256 | `E_BAD_MODE`, `E_BAD_STRATEGY`, `E_STRATEGY_NOT_ALLOWED_FOR_INSTANT`, `E_LOADER_PATH_REQUIRED`, `E_SHA256_REQUIRED`, `E_PROFILE_*` |
| Priority | decimal `u32 <= 1000` | `E_PRIORITY_OUT_OF_RANGE` (`p6_09`) |
| Loader path | absolute `/EFI/...`, ends `.efi`, max 255, ASCII `[A-Za-z0-9._/-]`, no `//`, no `..`, no `./` | `E_BAD_LOADER_PATH` (`p6_08_path_traversal_rejected`) |
| PE image | MZ/PE, x86_64, PE32+, EFI application subsystem, section/entry/header bounds | `E_PE_*` (`validate_efi_app`, Phase 5 scenario 10 `E_NOT_PE`) |
| File hash | SHA-256 must equal manifest `sha256` | `E_HASH_MISMATCH` (`p6_10_replaced_boot_file_hash_mismatch`) |
| File read error | not found / open / read | `E_FILE_NOT_FOUND` (Phase 5 scenario 11) |
| Oversized image | `size == MAX_IMAGE` (64 MiB) rejected | `E_FILE_TOO_LARGE` |

## 2. Path traversal and file replacement (TOCTOU)

- The loader path is validated by `is_safe_loader_path()` before any file
  open; traversal (`..`, `./`, `//`, backslash, non-ASCII) is rejected.
  Scenario `p6_08` signs a manifest with
  `/EFI/UniversalOS/../BOOT/BOOTX64.EFI` → `E_BAD_LOADER_PATH`, no boot.
- **TOCTOU / verified-buffer property**: UBM reads the selected loader into a
  private in-memory buffer (`IMG_BUF`), validates PE structure and SHA-256,
  then calls `LoadImage(SourceBuffer = IMG_BUF, SourceSize = size)`.
  `LoadImage` hashes/copies the *same* buffer that was verified; the file is
  not re-opened between verification and load. Before `LoadImage`, UBM
  re-reads and re-verifies the selected entry and rejects mismatch
  (`SELECTED_FILE_RECHECK_FAILED` / `SELECTED_FILE_RECHECK_HASH_MISMATCH`),
  and measures that buffer. Scenario `p6_10` swaps the ESP UKI after signing
  the manifest → `E_HASH_MISMATCH`, no boot.
- Residual TOCTOU: between the manifest read and the loader read on a real
  FAT ESP, an attacker who can write the ESP can swap files; the SHA-256
  check catches any mismatch. The verified buffer is never re-read from disk
  after the check.

## 3. Fail-closed paths and no unsigned fallback

- Secure Boot on: missing signature file → `E_MANIFEST_UNSIGNED` and reset
  (Phase 5 scenario 03). There is no signature-less fallback path.
- Secure Boot on + invalid signature/unknown key/rejected header/entry →
  `manifest_reject` → `ResetSystem(EfiResetCold)` with recovery event.
- Secure Boot off/unknown (no `SecureBoot` variable, as in plain OVMF):
  unsigned legacy manifest is accepted only with
  `policy=legacy_allowed_secureboot_off` (Phase 5 scenario 17 control).
  **Production builds must remove this legacy path**; it remains for the
  Phase 4 Secure Boot-off proof only.
- All entries invalid/disabled → `ALL_ENTRIES_REJECTED_OR_DISABLED` →
  recovery reset (Phase 5 scenario 18).
- `LoadImage` rejection (unsigned/bad signature/untrusted key/tampered UKI)
  → `E_SECURE_BOOT_VERIFICATION_FAILED` (Phase 5 06–09; Phase 6 `p6_13` for a
  `uos.recovery=1` UKI signed outside `db`).
- `StartImage` failure → `START_IMAGE_FAILED` → recovery (Phase 5 scenario
  15 corrupt kernel).
- Recovery request by kernel command line does not bypass validation: the
  UKI is signature-checked by firmware before `/init` runs (`p6_13`).
- Manifest missing/corrupt/malformed header → reject before any entry use.

## 4. Memory and error handling

- All buffers are fixed-size static arrays (`CFG_BUF` 16 KiB, `CANON_BUF`
  16 KiB, `SIG_BUF` 128 B, `IMG_BUF` 64 MiB). Every copy is length-checked
  (`copy_field`, `canonicalize` output bound, image size `< MAX_IMAGE`).
- `panic_handler` prints `UBM_PANIC: ...` and halts (no unwinding). The
  no-TPM, bad-config, bad-file, bad-image, bad-manifest and killed-swtpm
  scenarios produced no panic.
- No dynamic allocation in UBM; allocation-failure injection is not
  applicable to UBM. OVMF allocation failures happen before UBM starts and
  are firmware behavior (not tested).
- `LoadImage` / `StartImage` non-success status is logged with the exact UEFI
  status and leads to recovery.
- No write API exists in `ubm/src/efi.rs` (no `SetVariable`, no file write,
  no disk write); ESP SHA-256 is unchanged in every scenario.

## 5. Limits

- The unsigned legacy manifest path when Secure Boot is off is still present
  (control path); remove it for production.
- Memory exhaustion / out-of-memory inside OVMF and a real-firmware
  `LoadImage` failure mode were not injected beyond the tested statuses.
- Path canonicalization is byte-level ASCII; Unicode/8.3 short-name aliasing
  on FAT is not tested. Firmware `SimpleFileSystem` path resolution is
  trusted.
- BootOrder/BootNext writes remain design-only (no write API).
