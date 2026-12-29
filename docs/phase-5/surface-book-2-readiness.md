# Phase 5 — Surface Book 2 Hardware Readiness (Step 9)

Status: assessment and test plan only. **No installation, no real boot, no
Secure Boot change and no partition change was made on the Surface Book 2.**
All virtual results come from QEMU + OVMF (TCG) with test keys; they do not
prove hardware behavior. Per the project rule, every hardware feature stays
`untested` until a real hardware capture and a signed HCD record exist.

## 1. Device and rule

- Reference device: Microsoft Surface Book 2 (`config/reference-hardware.json`,
  status `reference_device_untested`, verification state
  `pending_real_extraction`).
- Known specs are claims only: Intel Core i7, 16 GB RAM, NVIDIA GTX 1050 +
  Intel integrated graphics, detachable display, touchscreen, touchpad,
  keyboard, stylus.
- Before any test, real identifiers must be extracted (`dmi`, `pci_ids`,
  `usb_ids`) into `fixtures/discovery/` (see
  `docs/phase-3/hardware-discovery-and-identification.md`).
- Two Linux profiles stay independent: `upstream-linux` and
  `linux-surface` (`config/reference-environment.json`). Nothing from one
  profile is claimed for the other.

## 2. Readiness matrix

| Area | What Phase 4/5 proved (virtual) | Hardware status | What is needed before a real test |
|---|---|---|---|
| UEFI x86_64 | OVMF 2024.02 boots signed UBM and signed Linux UKI; x86_64 PE32+ only | untested | Owner-approved USB/ESP test image, firmware UEFI mode confirmed on device |
| Secure Boot | custom test PK/KEK/db on OVMF vars copy; unsigned UBM/UKI rejected; manifest Ed25519 verified | untested | Owner decision on key enrollment or using Microsoft keys; test in Setup Mode; recovery plan for PK/KEK loss; BitLocker recovery key for the Windows install |
| Linux kernel | Ubuntu 6.8.0-163-generic starts from UKI to a busybox test userspace | untested | A distribution kernel + modules for real hardware (NVMe, USB, input); kernel/profile choice (upstream vs linux-surface) |
| UKI / systemd-stub | signed UKI with .linux/.initrd/.cmdline/.osrel boots in OVMF | untested | Real ESP layout, owner-approved write to a USB stick or spare partition only |
| Intel GPU | i915 is not loaded/needed in the test (no graphics) | untested | Kernel modules + firmware files; display output test; separate HCD record |
| NVIDIA GTX 1050 | not tested (no GPU in QEMU; no passthrough) | untested | Decide hybrid graphics policy (nouveau vs proprietary vs disabled); separate HCD record |
| Detachable display | not tested | untested | ACPI/EC behavior test across detach/attach; `linux-surface` patches likely needed |
| Touchscreen | not tested | untested | HID/ACPI identifiers from real capture; `linux-surface` IPTS driver path; separate record |
| Touchpad | not tested | untested | HID over I2C/PS2 identifiers; separate record |
| Keyboard | only serial console in test | untested | USB/Type Cover keyboard HID test; separate record |
| Stylus | not tested | untested | Pen HID/IPTS test; separate record |
| Wi-Fi | not tested (QEMU `-net none`) | untested | Firmware + driver from real PCI/USB IDs (Marvell/Cypress on Surface); kernel firmware files; separate record |
| Bluetooth | not tested | untested | USB ID capture; firmware; separate record |
| Audio | not tested (no HDA in QEMU) | untested | HDA codec IDs (Realtek on Surface); `linux-surface` quirk; separate record |
| Storage (NVMe) | no block device in the proof | untested | NVMe driver (built-in/module in initramfs), partition table untouched requirement |
| ACPI / power / sleep-resume | no ACPI suspend test | untested | `linux-surface` profile; s2idle/S3 behavior; battery/thermal tests; separate records |
| Camera / sensors | not in scope of the 16 features; not tested | untested | Only after real capture, if owner wants them |

No hardware capability is marked supported anywhere. Every one of the 16
features in `config/reference-hardware.json` remains `untested`.

## 3. Pre-test checklist (owner actions; none done yet)

1. **Backup and safety**
   - [ ] Windows BitLocker recovery key available (if BitLocker is enabled).
   - [ ] Full backup of the Surface Book 2; firmware update state recorded.
   - [ ] Confirm no change is planned to the internal disk in the first test.
2. **Capture real identifiers first (read-only, from a Linux live environment
   or Windows tools)**
   - [ ] `dmi` (system/product/BIOS versions), `pci_ids`, `usb_ids` recorded in
     `fixtures/discovery/`.
   - [ ] Firmware mode: UEFI, Secure Boot state, TPM 2.0 presence, existing
     BootOrder and BootNext logged (read-only).
3. **Test medium**
   - [ ] Prepare a signed kernel/UKI set for the chosen profile
     (`upstream-linux` or `linux-surface`) with an owner-provided manifest
     signing key pinned in a test UBM build.
   - [ ] Use a **USB stick or spare partition only**; never overwrite the
     internal ESP.
4. **Key decision (owner)**
   - [ ] Choose: keep Microsoft keys in `db` and sign UBM/UKI with a key
     enrolled through MOK/shim, or enroll custom PK/KEK/db (destructive to
     existing Secure Boot trust and possibly to BitLocker).
   - [ ] Recovery path documented if PK/KEK are lost.
5. **First boot test (needs separate owner approval)**
   - [ ] UBM runs from removable media under the chosen Secure Boot setup.
   - [ ] Signed UBM starts, manifest verifies, UKI starts, kernel logs appear
     on serial/framebuffer.
   - [ ] Reach a minimal userspace; record kernel version, boot time, serial
     log, hashes.
   - [ ] Produce the first **signed HCD boot record** for that exactly
     identified device, OS `linux`, kernel version and profile.
6. **Then per-feature tests**
   - [ ] One record per feature, one profile at a time; never mark a feature
     supported without its own signed HCD record.

## 4. Readiness verdict

| Question | Answer |
|---|---|
| Is the virtual chain ready enough to attempt a first real Linux UKI boot test? | Yes, on removable media with owner approval: signed UBM → signed manifest → signed UKI → kernel → minimal userspace works in OVMF; boot event logging and recovery work; SHA-256 hashes and the event chain are recorded |
| Is a real Ubuntu/Linux desktop ready? | No: the current userspace is a busybox diagnostic rootfs; no distro rootfs, no disk install, no GPU/Wi-Fi/input/audio drivers |
| Is Secure Boot key management for real hardware ready? | No: test keys only; owner key ownership/enrollment/rotation/recovery must be decided first |
| Are any Surface Book 2 features supported? | No — all 16 remain `untested`; no HCD record exists |
| Is measured boot ready? | No — blocked (no TPM test in this phase) |

## 5. Explicit non-goals for the next step

- No change to the Surface Book 2 internal ESP, BootOrder, BootNext, NVRAM,
  PK/KEK/db/dbx or partitions without a separate explicit owner instruction.
- No claim of Windows/Android/macOS boot on the device.
- No claim of touchscreen/stylus/GPU/Wi-Fi/audio/sleep support before HCD
  records.
