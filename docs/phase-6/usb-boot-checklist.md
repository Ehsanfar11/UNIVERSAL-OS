# Surface Book 2 USB Boot Checklist (no internal-disk changes)

Status: **NOT ACTIVE — the GO gate is LOCKED.** Phase 6.1 blockers F-01,
F-02 and F-03 are fixed in code (UBM build `ubm-p6-2`); unit tests, Python
integration suites, `cargo clippy`, `cargo audit` and GitHub Actions runs
`52873073873` (remediation commit `50db71b`), `52874395152` (commit
`4a51c6b`, 6/6 jobs green) and `52943536260` (commit `6b2a67c`, 6/6 jobs
green) are green. The experimental source snapshot `v0.6.0-phase6` is
prepared but not yet tagged; it is **not** cleared for hardware. F-04
(recovery/reset-loop note) and the five manual hardware checks below remain
open. The checklist stays inactive until the owner gives a separate
explicit written approval for the named device and date and all manual
hardware checks below are recorded. This checklist is the procedure for that later,
removable-media-only boot experiment. It is written in English so it can be
reviewed line by line before execution.

Scope rules:

1. The only writable target is one USB flash drive. **Never** write to the
   internal NVMe disk (`/dev/nvme*`), the internal ESP, any partition on it,
   or any firmware variable (`BootOrder`, `BootNext`, `Boot####`, PK, KEK,
   db, dbx, SecureBoot, SetupMode).
2. Do not run installers, partition tools or `dd` against an internal disk.
   The USB image is a self-contained FAT32 ESP with a diagnostic/Ubuntu-base
   initramfs; it must not mount internal disks.
3. Do not disable Secure Boot, enroll custom keys, reset firmware, or change
   boot order unless the owner gives a separate explicit written approval for
   that specific firmware change. Without such approval, use only a
   one-time boot menu; if the device cannot boot USB without a persistent
   boot-order change, **STOP** and report.
4. This test cannot prove hardware TPM sealing, attestation, Windows
   features or the 16 Surface Book 2 capabilities. All remain `untested`.
5. Read the Phase 6.1 audit first:
   [`pre-usb-security-and-release-audit.md`](pre-usb-security-and-release-audit.md).

## A. Entry gate (all boxes required before touching hardware)

- [ ] Owner wrote an explicit approval for a removable-media-only USB boot
      on the named Surface Book 2, with date and serial number.
- [ ] Phase 6.1 blockers F-01, F-02 and F-03 are verified closed at the
      exact commit to be tested: UBM build id `ubm-p6-2`, dynamic self-image
      path from `EFI_LOADED_IMAGE_PROTOCOL`, no static 64 MiB image buffer,
      and tests for: required TPM absent (`E_TPM_REQUIRED_ABSENT`), required
      TPM measurement failure (`E_TPM_MEASURE_FAILED`), self-image failure
      (`E_SELF_IMAGE_UNAVAILABLE`), and unsigned manifest / Secure Boot
      `UNKNOWN` rejection (`E_SECUREBOOT_UNKNOWN`).
- [ ] Phase 4/5/6 suites, Ubuntu guest, schema validation, secret scan,
      `cargo-audit` and a real GitHub Actions run are green for the exact
      commit to be tested.
- [ ] Release/build inputs are recorded: commit SHA, UBM unsigned/signed
      SHA-256 and size, UKI signed SHA-256 and size, manifest file SHA-256,
      `ubm.cfg.sig` SHA-256, and the pinned `UBM_MANIFEST_MIN_SERIAL` value.
- [ ] The UBM build used a non-empty trust list of owner-approved manifest
      public keys and `UBM_MANIFEST_MIN_SERIAL` greater than or equal to the
      last serial ever accepted on this device. `UBM_MANIFEST_TRUST=""` and
      `MIN_SERIAL=0` are forbidden for this test.
- [ ] The UBM build is a required-TPM production build: no `dev-*` Cargo
      features and no `UBM_BUILD_TEST_MODE=1` were set. Its log must show
      `tpm status=PRESENT pcr=8 policy=measure_and_log tpm_policy=required`.
      Optional-TPM (`dev-optional-tpm`) builds are not allowed for this test.
- [ ] The unsigned legacy manifest path and `dev-unsigned-manifest` feature
      are compiled out of this UBM build (F-03 fix); the console must never
      print `legacy_allowed` or `dev_unsigned_manifest`.
- [ ] Secure Boot must read `ENABLED`. A `SecureBoot=UNKNOWN` or `DISABLED`
      state must fail closed with `E_SECUREBOOT_UNKNOWN` /
      `E_SECUREBOOT_DISABLED`; stop and report if it appears.
- [ ] Firmware state is captured first (read-only): Secure Boot status,
      SetupMode, PK/KEK/db/dbx fingerprints, firmware version, and Windows
      BitLocker recovery key (both saved offline and verified readable).
- [ ] The owner knows how to use the device's one-time UEFI boot menu. If
      the device only offers a persistent boot-order change, stop here.
- [ ] The USB flash drive is empty, labelled, and its model/serial is
      recorded.

## B. Build and sign (on the build machine, keys never leave owner control)

- [ ] Build UBM with release settings (default Cargo features, no `--features`
      and no `UBM_BUILD_TEST_MODE`): non-empty owner trust list
      `UBM_MANIFEST_TRUST=<key_id>:<pubkey>` and
      `UBM_MANIFEST_MIN_SERIAL=<n>` with `n >= 1`. The build must fail if the
      trust list is empty, a key id is duplicated, or `MIN_SERIAL=0`.
- [ ] Create the manifest with `serial=<n>`, one `linux`/`native`/
      `chainload_signed` entry pointing to the signed UKI, its SHA-256, and
      priority. Sign the canonical manifest with the owner's offline manifest
      key; keep the private key offline and out of the repo and build logs.
- [ ] Build the signed UKI (kernel + initramfs + cmdline). Confirm the
      initramfs does **not** mount disks and does not run an installer.
- [ ] Sign UBM and the UKI with owner-controlled Secure Boot keys (or keys
      already enrolled in the device's `db`). If the device has only vendor
      `db` keys, the signed UBM cannot load under Secure Boot; do not enroll
      new keys under this checklist — stop and request separate approval.
- [ ] Run `sbverify --cert <db.crt>` on signed UBM and signed UKI; verify
      the unsigned UKI fails. Record all hashes in the test record.

## C. Prepare the USB drive (host, explicit device verification)

Run on a Linux host. Replace `/dev/sdX` only after the checks below. Stop on
any mismatch.

```sh
lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINTS
# Abort if TRAN is not "usb" or the device name starts with nvme, mmcblk,
# or any disk that is not the recorded USB stick.
DEV=/dev/sdX
lsblk -dno NAME,SIZE,MODEL,TRAN "$DEV"   # must show TRAN=usb
```

- [ ] All partitions of `DEV` are unmounted (`umount` if needed; never
      force-unmount a mounted internal disk).
- [ ] Create a fresh GPT with one FAT32 EFI System Partition on **that USB
      device only**. Use `wipefs`/`sgdisk`/`mkfs.fat` with `$DEV` and
      `$DEV"1"` after the `lsblk` check. Re-check `lsblk` afterwards.
- [ ] Mount the USB ESP and copy exactly:
      - `/EFI/BOOT/BOOTX64.EFI` — signed UBM (must be the signed file,
        verified with `sbverify` and SHA-256), and
      - `/EFI/UniversalOS/ubm.cfg`, `/EFI/UniversalOS/ubm.cfg.sig`,
        `/EFI/UniversalOS/loaders/linux-uki.efi` — signed manifest,
        signature and signed UKI.
- [ ] `sync`; unmount; verify with `mdir`/`mtype` or a read-only mount that
      the file SHA-256 values on the USB equal the build record.
- [ ] Eject the USB (`udisksctl unmount`/`eject` or `sync`). Label the stick
      with the commit and date.

## D. Boot the Surface Book 2 from USB (internal disk untouched)

- [ ] Power on with the USB stick inserted; enter the one-time UEFI boot
      menu (device manual / owner knowledge). Do not enter firmware setup to
      change settings, do not enroll keys, do not change boot order.
- [ ] Select only the USB entry for this one boot. Do not save any change to
      `BootOrder`/`BootNext`/NVRAM.
- [ ] If Secure Boot blocks UBM, or no USB entry is offered under Secure
      Boot, remove the USB and stop. Do not disable Secure Boot.
- [ ] Expected on-screen UBM output (capture photos or, if available, serial
      output to a host; do not rely on internal-disk logs):
      - `UBM: start build=ubm-p6-2 ...`
      - `UBM: secureboot status=ENABLED setupmode=USER`
      - `UBM: tpm status=PRESENT pcr=8 policy=measure_and_log tpm_policy=required`
      - `UBM: self_image path=/EFI/...` (the actual running image path from
        the loaded-image device path)
      - four `UBM: measure pcr=8 ... result=OK` lines (`ubm_policy`,
        `ubm_image`, `manifest`, `uki`)
      - `UBM: manifest status=SIGNED ... serial=<n> ... sig=VALID`
      - `UBM: entry id=... result=VALID ...`
      - `UBM: decision selected=...`
      - `UBM: exit action=reset_cold mode=normal` and the guest marker
        (`LINUX_USERS:` or `UBUNTU_GUEST:`).
- [ ] Stop and remove the USB immediately if any of these appear:
      `legacy_allowed`, `dev_unsigned_manifest`, `result=FAIL`,
      `result=SKIPPED`, `E_SELF_IMAGE_UNAVAILABLE`, `E_SECUREBOOT_*`,
      `E_MANIFEST_*`, `E_TPM_*`, `E_SECURE_BOOT_*`, `UBM_PANIC`,
      `mode=recovery`, or a Windows/BitLocker prompt that was not expected.
      Note: the virtual test used a virtual TPM; a real Surface Book 2 TPM
      may behave differently (PCR 8 support, firmware TCG2 version) — record
      the exact output and stop rather than retrying blindly.

## E. Inside the guest (read-only evidence collection)

- [ ] Confirm the guest is the expected diagnostic/Ubuntu-base initramfs and
      is running from RAM. Do not mount any `/dev/nvme*` partition, do not
      run an installer, do not write to any internal disk.
- [ ] Read and record PCR 8:
      `cat /sys/class/tpm/tpm0/pcr-sha256/8` (if available). Save the value
      with the UBM event ledger (photos/serial capture).
- [ ] If approved and available, capture hardware identifiers read-only
      (DMI product/BIOS, PCI/USB IDs) to the screen or serial console; do
      not write them to the internal disk. Capture the first boot event
      chain (`UOS_BOOT_EVENT ...`).
- [ ] Power off cleanly (`poweroff -f` or the initramfs shutdown path).
      Immediately remove the USB stick before the next power-on.

## F. After the test

- [ ] Boot Windows normally with the USB removed. Confirm no BitLocker
      recovery prompt; if prompted, use the saved recovery key and stop the
      experiment.
- [ ] In Windows, confirm the internal disk, ESP and boot configuration are
      unchanged (no new boot entries, same BitLocker state). Record the
      result.
- [ ] Verify the USB stick still contains only the test files; scan it on
      the Linux host if it was ever mounted writable by the guest.
- [ ] Store the complete test record: photos/serial text, PCR 8, event
      chain, artifact hashes, firmware state before/after, exact UBM build id
      and commit, date, operator, and any deviation.
- [ ] Update hardware status only for what was actually observed. Unless
      independently verified, keep all 16 Surface Book 2 features
      `untested`; a single successful boot is not hardware validation of TPM
      sealing, attestation or Windows features.

## G. Abort criteria (any one stops the test)

- Any command or menu would write `BootOrder`, `BootNext`, `Boot####`, PK,
  KEK, db or dbx, or change Secure Boot state.
- The only way to boot USB is a persistent boot-order/firmware change
  without separate written approval.
- The USB device is not clearly identified as removable (`TRAN=usb`), or
  its size/model does not match the recorded stick.
- The manifest is not `SIGNED`, `serial` is below the minimum, the trust
  list is empty, or `legacy_allowed` / `dev_unsigned_manifest` appears.
- Secure Boot is not `ENABLED`, or the log contains `E_SECUREBOOT_*`.
- TPM is absent, TPM measurement returns `FAIL`/`SKIPPED`, the UBM image
  path is unavailable (`E_SELF_IMAGE_UNAVAILABLE`), or the build is not a
  required-TPM production build.
- The guest attempts to touch an internal block device, or Windows shows a
  BitLocker recovery prompt.
- Reset loop: hold power, remove USB, boot the normal system, and report.
