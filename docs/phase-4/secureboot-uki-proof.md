# Phase 4 — Secure Boot Trust Chain and Linux UKI Execution (Isolated OVMF Proof)

Status: proof run on 2026-12-29. This is the isolated follow-up step agreed
after the first UBM OVMF proof. It does not touch the Surface Book 2, does
not change a real boot entry and makes no hardware support claim. Full P4 is
still not approved.

## 1. Owner direction and criterion

Owner direction: do not install on the Surface Book 2 and do not change a
real boot entry yet. First run an isolated step that proves the Secure Boot
trust chain and UKI execution. After that, decide about a controlled entry
into real-hardware Linux boot.

| Criterion | Result | Evidence |
|---|---|---|
| Secure Boot trust chain works in OVMF | PASS: OVMF boots with Secure Boot on using custom test keys enrolled offline in a copy of the OVMF vars file (`PK`, `KEK`, `db`); only images trusted by `db` run | `secureboot-uki-proof-report.json`, `sb_valid_signed_uki.serial.log` |
| Signed UBM runs as the trusted boot image | PASS: signed `BOOTX64.EFI` starts and logs `UBM: secureboot status=ENABLED setupmode=USER` | `sb_valid_signed_uki.serial.log` |
| Unsigned UBM is rejected before it runs | PASS: OVMF logs `BdsDxe: failed to load Boot0001 ... Access Denied`; no UBM marker and no UKI marker appear | `sb_rejects_unsigned_ubm.serial.log` |
| UBM chainloads a signed Linux UKI | PASS: UBM accepts the manifest entry (catalog, path, PE32+, SHA-256), calls `LoadImage`; firmware accepts the UKI signature against `db`; `systemd-stub` loads the embedded kernel and initrd | `sb_valid_signed_uki.serial.log` |
| The UKI reaches userspace | PASS: kernel logs `EFI stub: UEFI Secure Boot is enabled.` and `secureboot: Secure boot enabled`; `/init` runs as PID 1, prints `UKI_USERS: REACHED`, and powers off; QEMU exits 0 | `sb_valid_signed_uki.serial.log` |
| Unsigned, tampered and untrusted-signer UKI are rejected | PASS: the manifest SHA-256 matches the file in these tests, so only the signature check fails. `LoadImage` returns `0x800000000000000f`; UBM logs `E_SECURE_BOOT_VERIFICATION_FAILED` and starts nothing | `sb_rejects_unsigned_uki.serial.log`, `sb_rejects_tampered_uki.serial.log`, `sb_rejects_untrusted_signer.serial.log` |
| UBM recovers from the error path | PASS: UBM logs the recovery decision and calls `ResetSystem(EfiResetCold)`; QEMU exits 0 with `-no-reboot` | three rejection logs above |
| Rejection comes from Secure Boot, not from another fault | PASS (control): with Secure Boot off, the unsigned UBM and unsigned UKI boot and reach userspace; the kernel logs `secureboot: Secure boot disabled` | `sb_off_control.serial.log` |
| Host OS and ESP are not changed | PASS: the ESP image SHA-256 is identical before and after every run; QEMU runs unprivileged with `-net none` and no host-shared folder; UBM has no file-write, disk-write or `SetVariable` call; test keys stay in a copy of the OVMF vars file in `/tmp` | report `esp_unchanged = true` for all six scenarios |

## 2. Trust chain proved

```text
OVMF firmware (Secure Boot on, db = test certificate)
  -> EFI/BOOT/BOOTX64.EFI  = UBM, signed with the db key
       firmware verifies UBM against db; an unsigned UBM gives "Access Denied"
  -> UBM (read-only)
       reads /EFI/UniversalOS/ubm.cfg, validates the entry (catalog, mode,
       strategy, safe path, PE32+ x86_64 EFI application, SHA-256)
  -> LoadImage(EFI/UniversalOS/loaders/linux-uki.efi)
       firmware verifies the UKI signature against db
       unsigned / tampered / untrusted-signer UKI -> EFI_ACCESS_DENIED
       -> UBM logs E_SECURE_BOOT_VERIFICATION_FAILED and resets cold
  -> signed Linux UKI (systemd-stub PE with .linux, .initrd, .cmdline, .osrel)
  -> Linux 6.8.0-163-generic kernel with embedded initrd and command line
  -> initramfs /init (busybox) runs as PID 1, prints UKI_USERS markers
  -> poweroff, QEMU exits 0
```

The root of trust is the firmware signature check on the UBM and the UKI.
The manifest (`ubm.cfg`) is still **not signed**. Its SHA-256 field is an
integrity and contract check, not the root of trust. A changed manifest
could select a different image, but that image still has to be signed by a
key in `db` and match the entry contract. Signing the manifest is part of
full P4.

## 3. Environment and components

Sandbox: Ubuntu 24.04.5 (the P3 reference environment is Ubuntu 26.04.1 LTS;
this proof runs in the available sandbox), no root, no `/dev/kvm` (TCG only),
no network inside QEMU, no real hardware.

| Component | Version / note |
|---|---|
| QEMU | `qemu-system-x86_64` 8.2.2, TCG, `-machine q35 -m 512` |
| OVMF | `OVMF_CODE_4M.secboot.fd` (2024.02, sha256 `1286f2a3...a48c0de8d`); vars copy from `OVMF_VARS_4M.fd` with test keys enrolled by `virt-fw-vars` (`virt-firmware`, pip, no root) |
| Key enrollment | PK, KEK, db test certificates generated with OpenSSL 3 (RSA-2048, SHA-256) in `/tmp` on each run; private keys never enter the repository; only certificate fingerprints are recorded |
| UBM | unsigned 23 040 bytes / sha256 `b02ffa84...30cc921`; signed with db 24 680 bytes / sha256 `73e07a62...fa77c1` |
| systemd ukify | `ukify 255 (255.4-1ubuntu8.19)` from Ubuntu 24.04 `systemd-ukify`; stub `linuxx64.efi.stub` sha256 `f3ff12dd...546b0d0` |
| Linux kernel | Ubuntu `linux-image-unsigned-6.8.0-163-generic`, `6.8.0-163-generic`, sha256 `6e7e0036...59e9e31` |
| UKI | unsigned 16 321 024 bytes / sha256 `2ac3448e...29ccd68d0`; signed with db 16 322 664 bytes / sha256 `83931609...872e638c` |
| Initramfs | gzip cpio with `busybox-static` `/bin/busybox` and `/init`, sha256 `8c284be4...ea360b94`; command line `console=ttyS0 rdinit=/init panic=-1` |
| Signing tools | `sbsign` / `sbverify` 0.9.4 (`sbsigntool`), `virt-fw-vars` from `virt-firmware`, `cpio`, `mcopy`/`mmd`/`mkfs.fat` |
| Test key fingerprints | db cert sha256 `4ff2f42c...02a8c299`; rogue signer cert sha256 `db20646f...824d2a27` (not enrolled) |

Exact hashes, sizes, version strings and per-scenario results are in
`docs/phase-4/evidence/secureboot-uki-proof-report.json`.

## 4. Scenarios and results

All six scenarios passed in the last run (2026-12-29, report
`docs/phase-4/evidence/secureboot-uki-proof-report.json`).

| Scenario | Secure Boot | UBM / UKI on ESP | Result |
|---|---|---|---|
| `sb_valid_signed_uki` | on | signed UBM, signed UKI, matching manifest | UBM logs `secureboot status=ENABLED`; firmware accepts UKI; kernel + `/init` reach `UKI_USERS: REACHED`; QEMU exit 0 |
| `sb_rejects_unsigned_uki` | on | signed UBM, unsigned UKI, manifest hash matches the unsigned file | UBM entry `VALID`; `LoadImage` returns `0x800000000000000f`; `reason=E_SECURE_BOOT_VERIFICATION_FAILED stage=load_image`; recovery reset; QEMU exit 0 |
| `sb_rejects_tampered_uki` | on | signed UBM, signed UKI changed after signing, manifest hash matches tampered file | same rejection and recovery path; QEMU exit 0 |
| `sb_rejects_untrusted_signer` | on | signed UBM, UKI signed by a key not in `db`, manifest matches | same rejection and recovery path; QEMU exit 0 |
| `sb_rejects_unsigned_ubm` | on | unsigned UBM, signed UKI, matching manifest | OVMF logs `BdsDxe: failed to load Boot0001 ... Access Denied`; no UBM marker, no UKI marker. OVMF waits at the Boot Manager prompt, so the harness stops QEMU after 20 s (`qemu_exit_code = -999`) |
| `sb_off_control` | off | unsigned UBM, unsigned UKI, no SB | UBM logs `secureboot status=UNKNOWN setupmode=UNKNOWN`; kernel logs `secureboot: Secure boot disabled`; `/init` reaches `UKI_USERS: REACHED`; QEMU exit 0 |

For every scenario: `esp_unchanged = true` and no host file outside `/tmp`
is written. In the unsigned-UBM scenario the timeout is expected firmware
behaviour (waiting for a key press at the Boot Manager menu); it is not an
execution of UBM.

## 5. Reproduce

```sh
# 1. Get QEMU/OVMF/Secure Boot tools into /tmp (no root, no system install)
bash scripts/setup_ovmf_env.sh

# 2. Add the UEFI Rust target (once)
rustup target add x86_64-unknown-uefi

# 3. Build UBM + UKI and run the six Secure Boot/UKI scenarios
python3 scripts/ovmf_secureboot_uki_proof.py
```

The harness writes keys, UKIs, ESP images and vars copies to
`/tmp/ovmf-secureboot-uki-proof/` and evidence logs plus the report to
`docs/phase-4/evidence/`. It returns non-zero if any scenario fails.
The earlier proof still runs with `python3 scripts/ovmf_proof.py`.

## 6. Limits of this proof

1. **Test keys only.** PK, KEK, db and the rogue signer are generated
   in `/tmp` for this run. They are not Microsoft keys, not production keys
   and not in any host firmware trust store. Key enrollment in OVMF is done
   offline by `virt-fw-vars` on a vars copy; UBM writes no firmware variable.
   Key storage, user enrollment flow, key rotation and `dbx` revocation are
   not tested.
2. **Manifest is not signed.** `ubm.cfg` is still a plain file on the ESP.
   The signature check protects the UBM and the UKI, not the manifest text.
3. **Initramfs-only userspace.** `/init` is a busybox shell script that
   prints markers and powers off. No distribution root filesystem, no
   systemd userspace, no installed OS and no persistence are tested.
4. **No measured boot.** No TPM, no PCR extension, no remote attestation.
5. **No SDM boot event log, no `BootNext` write, no approval token** in this
   proof. The manifest/config signature and boot event log remain full P4.
6. **OVMF returns `EFI_ACCESS_DENIED` (0x800000000000000f)** from `LoadImage`
   for a rejected UKI, not `EFI_SECURITY_VIOLATION`. UBM logs both as
   `E_SECURE_BOOT_VERIFICATION_FAILED`.
7. **Unsigned UBM stops at firmware.** OVMF does not fall through to another
   entry in this test setup; it waits at the Boot Manager prompt. Fallback
   policy and firmware-menu handling are not implemented.
8. **TCG only.** No KVM, so speed and timing are not representative of a
   laptop. No real hardware, no Surface Book 2, no HCD boot record. All 16
   hardware features stay `untested`.
9. **Host-unchanged check is scoped.** It is shown by the unchanged ESP hash,
   the isolated unprivileged QEMU run and the absence of write calls in UBM.
   It is not a full host integrity audit.
10. **CI does not run this harness.** GitHub CI still runs schema validation
    and the host Rust tests only, because it has no QEMU/OVMF step.
11. **No commit or push.** All files remain uncommitted on the working branch.

## 7. What comes next (before any real hardware step)

- Sign the manifest/config (or pin the allowed entries inside the signed
  UBM) and add a boot event log with an approval-token gate for `BootNext`.
- Add a full signed userspace (distribution root filesystem) behind the UKI,
  not only a busybox initramfs.
- Decide key ownership and enrollment for real hardware; test key rotation
  and revocation (`dbx`) with owner-approved keys.
- With owner approval: controlled Linux boot test on the Surface Book 2 and
  the first signed HCD boot record.
- Add the proof harness to CI when a runner can provide QEMU and OVMF.
- Owner approval for full P4 kernel/bootloader scope (ADR-014 still applies).
