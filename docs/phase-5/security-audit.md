# Phase 5 — Security Audit of the UBM Boot Chain (Step 1)

Status: written 2026-12-29 for the Phase 5 isolated work. Scope: UBM source
(`ubm/`), shared manifest/Ed25519 crate (`crates/ubm-manifest`), the OVMF
harnesses (`scripts/ovmf_proof.py`, `scripts/ovmf_secureboot_uki_proof.py`,
`scripts/phase5_integrated_security.py`) and the tool setup script
(`scripts/setup_ovmf_env.sh`). No real hardware, no real boot entry and no
firmware variable on the host was touched. All claims below refer to QEMU +
OVMF (TCG) only.

## 1. Trust chain, firmware vs UBM responsibility

```text
[1] OVMF firmware (Secure Boot on, db = test certificate)
      |  verifies the PE signature of EFI/BOOT/BOOTX64.EFI (UBM) against db
      |  unsigned/tampered UBM -> "BdsDxe: failed to load ... Access Denied"
      v
[2] UBM (signed with the UBM/db key, read-only)
      |  reads SecureBoot, SetupMode, BootOrder, BootNext (GetVariable only)
      |  reads /EFI/UniversalOS/ubm.cfg and /EFI/UniversalOS/ubm.cfg.sig
      |  verifies the Ed25519 signature over the canonical manifest against
      |  the pinned trust list compiled into this UBM build
      |  parses entries, checks catalog/path/PE32+/SHA-256 (integrity only)
      |  calls LoadImage on the selected loader
      v
[3] OVMF firmware (inside LoadImage)
      |  verifies the PE signature of the Linux UKI against db
      |  unsigned/tampered/untrusted UKI -> EFI_ACCESS_DENIED (0x8000...000f)
      v
[4] Linux UKI (systemd-stub PE): embedded .linux, .initrd, .cmdline, .osrel
      |  systemd-stub verifies nothing itself under OVMF; it starts the kernel
      v
[5] Linux kernel (6.8.0-163-generic in the proof)
      |  unpacks the embedded initramfs, runs /init (rdinit=/init)
      v
[6] Universal OS diagnostic userspace (busybox-based init in a tmpfs root)
```

| Check | Performed by | Notes |
|---|---|---|
| Signature of UBM (`BOOTX64.EFI`) | OVMF firmware against `db` | UBM has no self-check; an unsigned UBM never reaches `efi_main` |
| Signature of the Linux UKI | OVMF firmware in `LoadImage` against `db` | UBM only reports the rejection (`E_SECURE_BOOT_VERIFICATION_FAILED`) |
| Manifest signature (Ed25519) | UBM (`crates/ubm-manifest`) against pinned public keys | Detached 64-byte `ubm.cfg.sig`, canonical manifest bytes |
| Manifest structure and entry contract | UBM | OS catalog, mode/strategy, path safety, field allow-list |
| Loader PE32+ `x86_64` EFI application structure | UBM | `validate_efi_app` |
| Loader SHA-256 | UBM | Integrity/contract check only; **not** a signature |
| Boot file size cap | UBM | 32 MiB `MAX_IMAGE` |
| Firmware state (`SecureBoot`, `SetupMode`, `BootOrder`, `BootNext`) | UBM reads, firmware owns | Read-only `GetVariable`; UBM has no `SetVariable` binding for writing |
| Recovery | UBM + firmware | UBM logs and calls `ResetSystem(EfiResetCold)`; firmware restarts boot order |

### SHA-256 is not a signature

The `sha256=` field in a manifest entry is a **hash** used for integrity and
consistency (the file on the ESP must match the manifest that was signed). It
is not a digital signature and is never described as one anywhere in code,
logs or docs. Authenticity comes only from:

- OVMF Secure Boot (`db`) for the UBM and the UKI, and
- the Ed25519 manifest signature for `ubm.cfg`.

## 2. Findings and fixes made in this phase

| # | Finding before Phase 5 | Severity | Fix in Phase 5 | Evidence |
|---|---|---|---|---|
| F1 | `ubm.cfg` was unsigned: anyone who could write the ESP could change the manifest (the loader still had to be signed in `db`, but entry selection, priority and SHA-256 pins were unprotected) | High | Signed manifest v1 with Ed25519, detached signature, pinned trust list in the UBM build; fail-closed when Secure Boot is on (no unsigned fallback); distinct `E_MANIFEST_*` codes | `docs/phase-5/manifest-signature.md`, scenarios 03–05, 12–13, 22 |
| F2 | Unknown directives/config lines were ignored with a log line; a malformed manifest could still boot another entry | Medium | In signed manifests every non-header line must be `entry ...`; unknown fields, duplicate ids and malformed entry tokens reject the whole manifest (`E_MANIFEST_UNKNOWN_FIELD`, `E_MANIFEST_CONTENT`) | scenarios 12, 13; `crates/ubm-manifest/tests/vectors.rs` |
| F3 | Entry token order/extra fields were not canonicalized, so a reordering attack or an appended duplicate field could be confusing | Medium | Canonical form = trimmed non-comment lines in file order; reordering entries or fields changes the signed bytes and fails verification. Extra fields in an entry line are rejected before signing in the strict path | `manifest_signature_accepts...`/`rejects_every_tampering_case` tests |
| F4 | The UBM had no visibility into firmware boot state/variables | Low | Read-only logging of `BootOrder` and `BootNext` plus duplicate/odd-length detection (`ubm_manifest::bootvars`) | scenario 01 log lines `UBM: bootorder status=...`, `UBM: bootnext status=...` |
| F5 | No boot event log; failures were free-form lines only | Medium | Hash-chained `UOS_BOOT_EVENT` lines emitted by UBM, the initramfs `/init` and the userspace `/sbin/init`; verified by the harness | scenario 01, 20, 21; `verify_event_chain` in `scripts/phase5_integrated_security.py` |
| F6 | `scripts/setup_ovmf_env.sh` returned "already present" when tools were missing (inverted condition) and did not record provenance | Medium (test rig) | Condition fixed; kernel package resolved or pinned; provenance (`.deb` SHA-256 + apt policy) and tool versions written to `/tmp/qroot/TOOL-PROVENANCE.txt` / `TOOL-VERSIONS.txt`; apt repository signature verification documented | `scripts/setup_ovmf_env.sh` |
| F7 | Old `ubm.rs` used `static mut` buffers plus unchecked casts and `unwrap_or("?")` on UTF-8; a very long path or line could be mis-parsed | Low | Bounds are enforced on every field copy (`copy_field`, `read_esp_file` stops at buffer length, `MAX_IMAGE` overflow check); non-ASCII bytes rejected in manifest lines; all `unsafe` use is limited to UEFI FFI calls and static buffers in a single-threaded UEFI app with no allocations | code review of `ubm/src/bin/ubm.rs`, `crates/ubm-manifest/src/manifest.rs` |

## 3. Bypass paths considered (and why they fail)

| Attack | Result |
|---|---|
| Replace `ubm.cfg` with an unsigned manifest and keep the signed UBM | Secure Boot on -> `E_MANIFEST_UNSIGNED`, recovery. The unsigned legacy path exists only when Secure Boot is explicitly off/unknown and is logged as `policy=legacy_allowed_secureboot_off` |
| Change `priority`/`loader`/`sha256` or add/remove an entry in a signed manifest | Canonical bytes change -> `E_MANIFEST_BAD_SIGNATURE` |
| Reorder entries or token order inside an entry | Canonical bytes change -> `E_MANIFEST_BAD_SIGNATURE` (or `E_MANIFEST_CONTENT` if the signer produced an invalid entry) |
| Sign with a key that is not pinned | `E_MANIFEST_UNKNOWN_KEY`; a pinned `key_id` with a different key gives `E_MANIFEST_BAD_SIGNATURE` |
| Downgrade manifest version or algorithm | `E_MANIFEST_UNSUPPORTED_VERSION` / `E_MANIFEST_UNSUPPORTED_ALG` |
| Point an entry at an unsigned/tampered/untrusted UKI while updating the manifest hash | Firmware `LoadImage` still rejects the UKI (`EFI_ACCESS_DENIED`), UBM logs `E_SECURE_BOOT_VERIFICATION_FAILED` |
| Replace the UBM with an unsigned/modified UBM | OVMF rejects `BOOTX64.EFI` before it runs ("Access Denied") |
| Add a duplicate `id` entry to shadow a valid one | Signed manifest: whole manifest rejected (`E_MANIFEST_CONTENT`, `code=E_DUPLICATE_ID`) |
| Path traversal in `loader` (`../`, absolute escape, non-`.efi`) | Rejected by `is_safe_loader_path` (`E_BAD_LOADER_PATH`) |
| Oversized loader file / oversized manifest | `MAX_IMAGE`/`MAX_CFG` caps; read loop stops at buffer end (`E_FILE_TOO_LARGE`, `E_MANIFEST_TOO_LARGE`) |
| Write via UBM | UBM has no `SetVariable` binding for writing, no file-write API, no `StopImage`/unload; only `GetVariable`, read-only `EFI_FILE_MODE_READ`, `LoadImage`, `StartImage`, `ResetSystem` |

## 4. Memory and input handling notes

- UBM is a single-threaded `no_std` UEFI application with fixed static
  buffers (`CFG_BUF` 16 KiB, `CANON_BUF` 16 KiB, `SIG_BUF` 128 B, `IMG_BUF`
  32 MiB, `SEEN_IDS` 32 x 64 B). There is no heap and no dynamic allocation.
- File reads stop at the buffer size; `size == MAX_IMAGE` is treated as
  "too large" rather than "exactly full" (the maximum accepted loader is one
  byte below 32 MiB).
- Manifest lines must be printable ASCII; non-ASCII or control bytes give
  `E_MANIFEST_BAD_LINE`.
- Field copies check length and ASCII before copying.
- The `trust::TRUSTED_MANIFEST_KEYS` table is generated at build time from
  `UBM_MANIFEST_TRUST` and compiled into the signed UBM; an empty variable
  gives an empty trust list, so every signed manifest fails closed.
- On a fatal error UBM logs the reason and calls `ResetSystem(EfiResetCold)`.
  The panic handler prints `UBM_PANIC` to COM1 and halts; it cannot reset.

## 5. Residual risks and limits

1. **Test keys only.** All keys (PK, KEK, db, manifest keys) are generated
   per run in `/tmp`. Key ownership, HSM/storage, rotation procedure and
   `dbx` revocation on real firmware are design-only
   (`docs/phase-5/key-management-policy.md`).
2. **Secure Boot is the root of trust.** If Secure Boot is off, an attacker
   who can flash the ESP can replace the UBM itself; the manifest signature
   only protects against manifest tampering, not against a replaced UBM.
3. **Unsigned legacy manifest control path.** When Secure Boot is off or
   firmware does not expose `SecureBoot` (`UNKNOWN`), an unsigned legacy
   manifest is accepted so the Phase 4 control scenarios keep working. This
   path is logged as `UBM: manifest status=UNSIGNED policy=legacy_allowed_secureboot_off`.
   It must be removed for production builds (a build flag is a possible
   follow-up; it is not implemented).
4. **No measured boot.** Nothing extends TPM PCRs; the boot event chain is a
   software log, not hardware-rooted (`docs/phase-5/measured-boot.md`).
5. **Event chain is per segment.** UBM, initramfs and `/sbin/init` each start
   a chain at `seq=1`; cross-segment binding needs measured boot.
6. **OVMF returns `EFI_ACCESS_DENIED`** for rejected UKIs; UBM treats both
   `EFI_ACCESS_DENIED` and `EFI_SECURITY_VIOLATION` as
   `E_SECURE_BOOT_VERIFICATION_FAILED`.
7. **TCG only, no KVM, no real hardware.** No timing or firmware-vendor
   specific behavior is claimed.
8. **Comments are outside the signature.** Canonicalization strips comment
   lines and insignificant whitespace; changing only those does not break
   verification. They carry no boot semantics.

## 6. Verification commands

```sh
cargo test --workspace --locked           # includes ubm-manifest vectors
python3 scripts/phase5_integrated_security.py   # 22 OVMF scenarios
python3 scripts/ovmf_secureboot_uki_proof.py    # Phase 4 regression (6)
python3 scripts/ovmf_proof.py                   # Phase 4 regression (5)
```
