# Phase 5 — Integrated Security and Failure Test Report (Step 7)

Status: all 22 Phase 5 scenarios PASS in QEMU + OVMF (TCG) with Secure Boot
test keys, plus the Phase 4 regressions (6 Secure Boot + UKI scenarios, 5 UBM
OVMF scenarios) PASS. No real hardware, no real boot entry, no network, no
host change. Reproducible evidence is in `docs/phase-5/evidence/` and
`docs/phase-4/evidence/`.

## 1. Environment

| Item | Value |
|---|---|
| Sandbox host | Ubuntu 24.04.5 LTS, non-root, no `/dev/kvm` (TCG only); reference environment is Ubuntu 26.04.1 LTS |
| Emulator | QEMU 8.2.2 (`qemu-system-x86_64`, TCG), `-machine q35 -m 512 -smp 1`, no network, no display, `-no-reboot` |
| Firmware | OVMF 2024.02 `OVMF_CODE_4M.secboot.fd` (sha256 `1286f2a3...a48c0de8d`) with copied vars enrolled with test PK/KEK/db; `OVMF_CODE_4M.fd` for the Secure Boot off control |
| UBM | build `ubm-p5-1`, 43 520 bytes unsigned / 45 160 bytes signed; pinned trust list = two test Ed25519 manifest keys |
| Manifest | `ubm-manifest version=1`, `alg=ed25519`, detached 64-byte signature; test keys per run in `/tmp` |
| Linux UKI | systemd-stub (systemd 255), kernel `6.8.0-163-generic` (sha256 `6e7e0036...59e9e31`), stub sha256 `f3ff12dd...546b0d0`; ukify 255; sbsign/sbverify 0.9.4 |
| Userspace | Universal OS test userspace 0.2: busybox shell init in tmpfs root copied from initrd `/rootfs` |
| Tests | `scripts/phase5_integrated_security.py`, `scripts/ovmf_secureboot_uki_proof.py`, `scripts/ovmf_proof.py` |

Exact hashes of every input (UBM, manifest, signature, ESP before/after) and
UKI/initramfs artifact are in
`docs/phase-5/evidence/integrated-security-report.json`.

## 2. Scenario results

Each scenario records: expected state, actual result, QEMU exit code,
firmware state, UBM error codes, serial log, input/output hashes and
PASS/FAIL. "Firmware state" is the Secure Boot state logged by UBM, or the
firmware rejection line when UBM never started.

| # | Scenario | Expected | Actual | QEMU rc | Firmware state | UBM error code(s) | Log | Result |
|---|---|---|---|---|---|---|---|---|
| 1 | `01_valid_signed_chain` | signed UBM+manifest+UKI boots to userspace | kernel 6.8.0-163, tmpfs rootfs, `LINUX_USERS: REACHED`, event chain valid | 0 | `secureboot=ENABLED setupmode=USER` | none | `01_valid_signed_chain.serial.log` | PASS |
| 2 | `02_unsigned_ubm` | OVMF rejects unsigned UBM before it runs | `BdsDxe: failed to load Boot0001 ... Access Denied`, no UBM/UKI marker | -999 (20 s timeout at Boot Manager) | firmware rejected before UBM | `EFI_ACCESS_DENIED` (firmware) | `02_unsigned_ubm.serial.log` | PASS |
| 3 | `03_manifest_unsigned` | no unsigned fallback under Secure Boot | `manifest status=REJECTED`, recovery reset | 0 | `secureboot=ENABLED` | `E_MANIFEST_UNSIGNED` | `03_manifest_unsigned.serial.log` | PASS |
| 4 | `04_manifest_bad_signature` | tampered signature rejected | `E_MANIFEST_BAD_SIGNATURE`, recovery | 0 | `secureboot=ENABLED` | `E_MANIFEST_BAD_SIGNATURE` | `04_manifest_bad_signature.serial.log` | PASS |
| 5 | `05_manifest_unknown_key` | unknown key id rejected | `E_MANIFEST_UNKNOWN_KEY`, recovery | 0 | `secureboot=ENABLED` | `E_MANIFEST_UNKNOWN_KEY` | `05_manifest_unknown_key.serial.log` | PASS |
| 6 | `06_uki_unsigned` | unsigned UKI rejected by firmware | `LoadImage` `0x800000000000000f`, recovery | 0 | `secureboot=ENABLED` | `E_SECURE_BOOT_VERIFICATION_FAILED` | `06_uki_unsigned.serial.log` | PASS |
| 7 | `07_uki_bad_signature` | corrupted UKI signature rejected | same firmware rejection, recovery | 0 | `secureboot=ENABLED` | `E_SECURE_BOOT_VERIFICATION_FAILED` | `07_uki_bad_signature.serial.log` | PASS |
| 8 | `08_uki_untrusted_signer` | signer not in `db` rejected | same firmware rejection, recovery | 0 | `secureboot=ENABLED` | `E_SECURE_BOOT_VERIFICATION_FAILED` | `08_uki_untrusted_signer.serial.log` | PASS |
| 9 | `09_uki_tampered_after_signing` | content changed after signing (manifest hash matches) rejected | same firmware rejection, recovery | 0 | `secureboot=ENABLED` | `E_SECURE_BOOT_VERIFICATION_FAILED` | `09_uki_tampered_after_signing.serial.log` | PASS |
| 10 | `10_invalid_efi_file` | non-PE loader rejected | `reason=E_NOT_PE`, summary invalid=1, recovery | 0 | `secureboot=ENABLED` | `E_NOT_PE` | `10_invalid_efi_file.serial.log` | PASS |
| 11 | `11_boot_file_missing` | missing loader rejected | `reason=E_FILE_NOT_FOUND`, recovery | 0 | `secureboot=ENABLED` | `E_FILE_NOT_FOUND` | `11_boot_file_missing.serial.log` | PASS |
| 12 | `12_manifest_duplicate_entry` | duplicate id rejected fail-closed | `E_MANIFEST_CONTENT` `code=E_DUPLICATE_ID`, recovery | 0 | `secureboot=ENABLED` | `E_MANIFEST_CONTENT` (`E_DUPLICATE_ID`) | `12_manifest_duplicate_entry.serial.log` | PASS |
| 13 | `13_config_corrupt` | signed manifest with unknown field rejected | `E_MANIFEST_UNKNOWN_FIELD`, recovery | 0 | `secureboot=ENABLED` | `E_MANIFEST_UNKNOWN_FIELD` | `13_config_corrupt.serial.log` | PASS |
| 14 | `14_corrupt_initramfs` | corrupted initramfs: kernel fails before userspace | `Initramfs unpacking failed: ...` (no cpio magic / junk within compressed archive), `Kernel panic - not syncing: VFS: Unable to mount root fs` | 0 | `secureboot=ENABLED` | none (kernel panic) | `14_corrupt_initramfs.serial.log` | PASS |
| 15 | `15_kernel_execution_failure` | corrupted kernel inside signed UKI | `EFI stub: ERROR: Failed to decompress kernel`, `START_IMAGE_FAILED status=0x8000000000000001`, recovery reset | 0 | `secureboot=ENABLED` | `START_IMAGE_FAILED` | `15_kernel_execution_failure.serial.log` | PASS |
| 16 | `16_userspace_entry_failure` | `/sbin/init` cannot execute | switch_root done, `Kernel panic - not syncing: Attempted to kill init!`, no userspace | 0 | `secureboot=ENABLED` | none (kernel panic) | `16_userspace_entry_failure.serial.log` | PASS |
| 17 | `17_secure_boot_off_control` | control: Secure Boot off, unsigned UBM + legacy unsigned manifest + unsigned UKI boot | `secureboot status=UNKNOWN`, `manifest status=UNSIGNED policy=legacy_allowed_secureboot_off`, userspace reached | 0 | `secureboot=UNKNOWN setupmode=UNKNOWN` | none | `17_secure_boot_off_control.serial.log` | PASS |
| 18 | `18_recovery_all_options_failed` | all entries invalid: recovery to firmware | 3 invalid entries (hash/missing/unknown OS), `ALL_ENTRIES_REJECTED_OR_DISABLED`, reset | 0 | `secureboot=ENABLED` | `E_HASH_MISMATCH`, `E_FILE_NOT_FOUND`, `E_UNKNOWN_OS` | `18_recovery_all_options_failed.serial.log` | PASS |
| 19 | `19_userspace_no_rootfs` | no rootfs archive: recovery | `NO_ROOTFS`, `UOS_RECOVERY: ENTERED`, poweroff | 0 | `secureboot=ENABLED` | none | `19_userspace_no_rootfs.serial.log` | PASS |
| 20 | `20_userspace_no_init` | rootfs without `/sbin/init`: recovery | `NO_INIT_IN_ROOTFS`, recovery | 0 | `secureboot=ENABLED` | none | `20_userspace_no_init.serial.log` | PASS |
| 21 | `21_userspace_recovery_requested` | `uos.recovery=1` command line | `RECOVERY_REQUESTED`, recovery | 0 | `secureboot=ENABLED` | none | `21_userspace_recovery_requested.serial.log` | PASS |
| 22 | `22_valid_rotated_manifest_key` | second pinned manifest key verifies | signed by key 2 accepted, userspace reached | 0 | `secureboot=ENABLED` | none | `22_valid_rotated_manifest_key.serial.log` | PASS |

For every scenario: `esp_unchanged = true` (ESP image SHA-256 identical
before and after the QEMU run) and no host file outside `/tmp` is written.
`02_unsigned_ubm` times out at the OVMF Boot Manager prompt (expected
firmware behavior; UBM never executes). All event chains expected to be valid
were verified by recomputing the hash chain from the serial log.

## 3. Phase 4 regression

| Harness | Scenarios | Result | Report |
|---|---|---|---|
| `scripts/ovmf_secureboot_uki_proof.py` (updated to sign manifests with Ed25519) | 6: valid signed UKI, unsigned UKI, tampered UKI, untrusted signer, unsigned UBM, Secure Boot off control | 6/6 PASS | `docs/phase-4/evidence/secureboot-uki-proof-report.json` |
| `scripts/ovmf_proof.py` (Secure Boot off legacy control manifest, test payload) | 5: valid and rejects, all invalid recovery, missing config, tampered boot file, duplicate priority | 5/5 PASS | `docs/phase-4/evidence/ovmf-proof-report.json` |

Intentional behavior changes that the Phase 4 harnesses reflect:

- UBM build id is now `ubm-p5-1` (was `ubm-ovmf-proof-1`).
- The Secure Boot harness now produces `ubm-manifest version=1` signed
  manifests; its 6 scenarios still test the same acceptance/rejection cases.
- With Secure Boot off, the Phase 4 harness still uses the legacy unsigned
  control manifest (accepted only in that mode and logged).

## 4. Totals

| Suite | Scenarios | PASS | FAIL |
|---|---|---|---|
| Phase 5 integrated security | 22 | 22 | 0 |
| Phase 4 Secure Boot + UKI | 6 | 6 | 0 |
| Phase 4 UBM OVMF | 5 | 5 | 0 |
| **Total** | **33** | **33** | **0** |

## 5. Limits

1. All runs are QEMU + OVMF (TCG) with test keys; no real hardware, no KVM,
   no Surface Book 2, no HCD boot record.
2. Scenario 16 ends in a Linux kernel panic; "userspace entry failure" is
   proven by kernel panic and absence of userspace markers, not by a
   userspace-level error handler (none exists; the kernel panics as expected).
3. Scenario 15 is rejected by the UKI's EFI stub before the kernel starts; a
   kernel that starts and then crashes is not separately tested.
4. The event chain is per-segment software log (see
   `docs/phase-5/boot-event-logging.md`); measured boot is blocked.
5. BootOrder/BootNext were read from OVMF defaults; corrupted-BootOrder
   injection in OVMF is not tested (unit tests cover parsing).
6. Test keys are ephemeral and not a production trust setup.
