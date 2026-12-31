# Phase 6 — Linux Userspace Validation (Diagnostic Rootfs and Ubuntu Base Guest)

Date: 2026-12-29. Environment: QEMU 8.2.2 + OVMF 2024.02 (TCG) + swtpm;
all boot tests in isolated QEMU with test keys in `/tmp`. No real hardware.

## 1. Two userspace levels (kept distinct)

| | Busybox diagnostic rootfs (Phase 5) | Ubuntu Base guest (Phase 6) |
|---|---|---|
| Source | `busybox-static` 1.36.1 + POSIX shell `/sbin/init` built by `scripts/linux_userspace.py` | Official `ubuntu-base-24.04.5-base-amd64.tar.gz` (Ubuntu 24.04.5 LTS base, 30 028 293 bytes, sha256 `e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86`) |
| Purpose | Failure-path coverage: missing rootfs, missing init, bad init, corrupt initramfs, corrupt kernel, `uos.recovery=1`, event chain, TPM PCR read | Prove a real distribution root filesystem boots behind signed UBM + signed UKI |
| Init | busybox `/init` → tmpfs pivot → `/sbin/init` | bash `/init` as PID 1 |
| Packages | none | real dpkg database (`base-files 13ubuntu10.5`, `libc6 2.39-0ubuntu8.8`) |
| `/etc/os-release` | `Universal OS test userspace 0.2` | `Ubuntu 24.04.5 LTS` (`ID=ubuntu VERSION_ID=24.04`) |
| systemd PID 1 | no | **no** (systemd is not started; the base image is booted with a bash `/init` as PID 1) |
| Disk / network / graphics | no | no |

The Ubuntu base guest is **not** a full installed Ubuntu system. It is a real
Ubuntu root filesystem run as initramfs. systemd PID 1, kernel modules,
networking, graphics and an installed disk root are not tested.

## 2. Versions and hashes (recorded by the harnesses)

| Artifact | Version / SHA-256 | Size |
|---|---|---|
| Kernel | `6.8.0-163-generic`, sha256 `6e7e00364bf626ec648cf3dcf7c32c0baaad4f6602e366e740c5be8ac59e9e31` | — |
| systemd-stub | `linuxx64.efi.stub`, sha256 `f3ff12dda94ade395e46c69b542a6e731d19e2be63995c63f8929ad17546b0d0` | — |
| busybox | BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) | — |
| QEMU / OVMF | QEMU 8.2.2; OVMF 2024.02 (`secboot` sha256 `1286f2a3...`, `plain` `ad23261d...`) | — |
| swtpm / tpm2-tools | swtpm 0.7.3; tpm2-tools 5.6 | — |
| Diagnostic initramfs (normal) | sha256 `03440b5768401300cb5ec481c3c9bd1f97f67b3fd7596373f01dc7d8421a8762` | 2 217 427 B |
| Diagnostic UKI valid (unsigned) | sha256 `b8d7619cc1d9e0dfa22142bb5a2ac3f7bb115cd1208e078137afce991df2df4f` | 17 431 040 B |
| Diagnostic UKI valid (signed) | sha256 `9e77f0b532d710d01739e821811a5b8dbc85d8ff832b358dd6f294df66596081` | 17 432 680 B |
| Ubuntu 24.04 base initramfs | sha256 `bbcaea35c5608b7df504fa4d11bb7a5e972e4ea000851abf3514f46467d72de4` (changes between runs because directory timestamps are in the cpio) | 30 007 720 B |
| Ubuntu root filesystem (unpacked) | 108 538 328 bytes | 78 MiB |
| Ubuntu UKI (unsigned) | sha256 `0fa2baff99aba95838d8cebccf76817803cd08c11feb466807ecab6279ddd965` | 45 221 376 B |
| Ubuntu UKI (signed) | sha256 `b761c88983f7294593882cd0b8b0ec614074b6cdf78af5839785d23e0ba5710f` | 45 223 016 B |
| Ubuntu signed UBM | sha256 `57a44726d12dbb89a1487681f54611aee4307fbee6af80a07a4a65dd903aef92` (unsigned `12a120d6a472edc6ddab275ccb955a59d23a8421896fe1fb56a6942f3abab1a9`) | — |

Full input/output hashes and paths are stored in
`docs/phase-6/evidence/ubuntu-guest-report.json` and
`docs/phase-5/evidence/integrated-security-report.json`.

## 3. Ubuntu guest test result (`scripts/phase6_ubuntu_guest.py`)

Chain: signed UBM → signed manifest (`serial=7`, `UBM_MANIFEST_MIN_SERIAL=7`)
→ signed Ubuntu UKI → systemd-stub → Linux 6.8 → bash `/init` → poweroff.
Secure Boot on, swtpm TPM 2.0 present, `-m 1024`.

Observed serial markers (`p6_14_ubuntu_guest.serial.log`):

```text
UBM: start build=ubm-p6-1
UBM: secureboot status=ENABLED setupmode=USER
UBM: manifest status=SIGNED alg=ed25519 version=1 key_id=uos-test-manifest-old serial=7 entries=1 sig=VALID
UBM: tpm status=PRESENT pcr=8 policy=measure_and_log
UBM: measure pcr=8 label=uki sha256=... result=OK
EFI stub: UEFI Secure Boot is enabled.
Run /init as init process
UBUNTU_GUEST: init running as pid 1
UBUNTU_GUEST: os_release=Ubuntu 24.04.5 LTS id=ubuntu version=24.04
UBUNTU_GUEST: pkg=base-files 13ubuntu10.5
UBUNTU_GUEST: pkg=libc6 2.39-0ubuntu8.8
LINUX_TPM: pcr8=8c9b9039b51f9402ee3becd0dbe216801101b02a7fb879ec14cec79b6bbc6c2c
UBUNTU_GUEST: REACHED
reboot: Power down
```

- PCR 8 recomputed from the 4 UBM measurement events equals the guest PCR:
  `8c9b9039b51f9402ee3becd0dbe216801101b02a7fb879ec14cec79b6bbc6c2c
  (run `2026-12-29T23:25:57Z`; PCR changes with the generated initramfs hash).`
- Event hash chain valid; ESP image unchanged; QEMU exit code 0.
- Report: `docs/phase-6/evidence/ubuntu-guest-report.json` → PASS.

### Recovery after damaged Ubuntu userspace

`signed Ubuntu UKI with corrupted initramfs` (gzip bytes flipped, UKI
re-signed, manifest hash updated, TPM absent, Secure Boot on): kernel prints
`Initramfs unpacking failed`, no `UBUNTU_GUEST:` marker appears, event chain
valid, QEMU exits 0. The signed chain is still validated before the kernel
runs; a damaged root filesystem fails safe and runs no userspace. Report key
`recovery_case` + `p6_15_ubuntu_corrupt_rootfs.serial.log`.

## 4. Diagnostic userspace failures (Phase 5 scenarios, re-run in Phase 6)

22/22 PASS (`docs/phase-5/evidence/integrated-security-report.json`),
including: missing rootfs, missing `/sbin/init`, bad init interpreter,
recovery requested by cmdline, corrupt initramfs, corrupt kernel, and all
signature/config rejection scenarios. Recovery never bypasses validation.

## 5. Limits

- Ubuntu base guest uses bash as PID 1, not systemd; no systemd units, no
  kernel modules (the kernel is the test kernel with built-in drivers), no
  disk root, no networking, no graphics, no login.
- The 45 MB UKI required raising UBM `MAX_IMAGE` to 64 MiB; QEMU used 1 GiB
  RAM for this test. The busybox tests still use 512 MiB.
- Ubuntu tarball is downloaded from cdimage.ubuntu.com and checksum-pinned in
  the script; offline CI cannot run it without `/tmp` cache or download.
- Real hardware boot, hardware TPM, graphics, input, Wi-Fi remain untested.
