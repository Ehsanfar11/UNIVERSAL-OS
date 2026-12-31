# Phase 5 — Linux UKI and Test Userspace (Step 4)

Status: implemented and tested in QEMU + OVMF (TCG) on 2026-12-29. This is a
**test userspace**, not a distribution, not Ubuntu and not a general-purpose
Linux installation. Nothing was installed on real hardware.

## 1. What runs

```text
signed Linux UKI (systemd-stub PE)
  .linux   = Ubuntu linux-image-unsigned 6.8.0-163-generic (bzImage/EFI stub)
  .initrd  = gzip cpio: early /init + /bin/busybox + /rootfs tree
  .cmdline = console=ttyS0 rdinit=/init panic=-1
  .osrel   = "Universal OS Test Userspace" (ID=universal-os-test-userspace)
```

Boot sequence:

1. OVMF verifies the UKI signature against `db` in `LoadImage` (Phase 4).
2. `systemd-stub` (from `linuxx64.efi.stub`, systemd 255) starts the
   embedded kernel with the embedded initrd and command line.
3. Kernel unpacks the initramfs and runs `/init` as PID 1 (`rdinit=/init`).
4. Early `/init` (busybox sh):
   - mounts `devtmpfs`, `proc`, `sysfs`;
   - prints hash-chained `UOS_BOOT_EVENT` lines;
   - if `uos.recovery=1` on the command line -> recovery path;
   - checks `/rootfs/sbin/init`: missing rootfs -> `NO_ROOTFS` recovery;
     missing/not-executable init -> `NO_INIT_IN_ROOTFS` recovery;
   - creates a tmpfs at `/newroot`, copies `/rootfs` into it, moves
     `/dev`, `/proc`, `/sys`, and `switch_root`s to `/sbin/init`.
5. `/sbin/init` (documented POSIX shell init in the test rootfs):
   - records `userspace_start`, kernel/usercmdline/os-release markers;
   - proves the root filesystem is writable by writing `/var/log/boot.log`;
   - prints the list of tools and `LINUX_USERS: REACHED`;
   - powers off (`busybox poweroff -f`), so QEMU exits with code 0.

Markers printed on the serial console:

```text
LINUX_INIT: /sbin/init running as pid 1
LINUX_USERS: kernel=6.8.0-163-generic
LINUX_USERS: cmdline=console=ttyS0 rdinit=/init panic=-1
LINUX_USERS: os_release=NAME="Universal OS Test Userspace"
LINUX_USERS: rootfs=tmpfs
LINUX_USERS: var_log=boot ok kernel=6.8.0-163-generic
LINUX_USERS: tools=/bin/sh /bin/mount /bin/sha256sum
LINUX_USERS: tool_count=<N>
LINUX_USERS: REACHED
```

## 2. Components and versions

| Component | Value |
|---|---|
| Kernel | Ubuntu `linux-image-unsigned-6.8.0-163-generic`, version `6.8.0-163-generic` |
| systemd-stub | `linuxx64.efi.stub` from Ubuntu `systemd-boot-efi` 255 (255.4-1ubuntu8.19) |
| UKI builder | `ukify` 255 (`systemd-ukify`), run with `/tmp/sbtools-venv/bin/python` (pefile) |
| Initrd | gzip cpio, `busybox-static` (Ubuntu 24.04 `busybox-static`), one `cpio` archive combining early init and `/rootfs` |
| OS release | `NAME=Universal OS Test Userspace`, `ID=universal-os-test-userspace`, `VERSION_ID=0.2` |
| Signing | `sbsign`/`sbverify` 0.9.4 with the test `db` key |
| Test userspace | busybox applets: `sh ash ls cat echo printf mount umount mkdir cp mv rm ln chmod chown grep head tail wc awk sed sort cut tr uname dmesg sha256sum poweroff reboot switch_root sleep date env test true false ps kill sync touch df free id whoami pwd readlink find` |

Exact versions and SHA-256 hashes are recorded by the harness in
`docs/phase-5/evidence/integrated-security-report.json` (`artifacts`).

Builder script: `scripts/linux_userspace.py` (stand-alone and imported by the
integrated harness). It builds the rootfs tree, the initramfs variants and
seven UKI variants:

| Variant | Purpose |
|---|---|
| `valid` | normal combined initrd with `/rootfs` |
| `no_rootfs` | initrd without `/rootfs` tree |
| `no_init` | rootfs tree without `/sbin/init` |
| `bad_init_exec` | `/sbin/init` with a non-existent interpreter |
| `recovery_requested` | command line adds `uos.recovery=1` |
| `corrupt_initramfs` | gzip stream corrupted after the header |
| `corrupt_kernel` | kernel payload bytes zeroed (valid signature, broken kernel) |

Each variant is also built unsigned and signed with the test `db` key.

## 3. Tests and results (QEMU + OVMF)

| Requirement | Scenario | Result |
|---|---|---|
| Valid signed UKI runs | `01_valid_signed_chain` | PASS: kernel, initramfs and `/sbin/init` run, `LINUX_USERS: REACHED`, QEMU exit 0 |
| Kernel and initramfs detected | `01`: `LINUX_USERS: kernel=6.8.0-163-generic`, `UOS_INIT: early initramfs pid=1` | PASS |
| Reaches userspace | `01`, `17`, `22` | PASS |
| Kernel version and boot state recorded | `01`: markers + hash-chained `UOS_BOOT_EVENT` | PASS |
| Missing root filesystem handled | `19_userspace_no_rootfs` | PASS: `event=initramfs_rootfs result=MISSING code=NO_ROOTFS`, `UOS_RECOVERY: ENTERED`, poweroff |
| Missing init handled | `20_userspace_no_init` | PASS: `NO_INIT_IN_ROOTFS`, recovery |
| Recovery on boot failure | `21_userspace_recovery_requested` | PASS: `RECOVERY_REQUESTED`, recovery |
| Corrupted initramfs | `14_corrupt_initramfs` | PASS: `Initramfs unpacking failed: ...`, kernel panic, no userspace |
| Failed init execution | `16_userspace_entry_failure` | PASS: kernel panic `Attempted to kill init!`, no userspace |
| Corrupted kernel | `15_kernel_execution_failure` | PASS: `EFI stub: ERROR: Failed to decompress kernel`, UBM `START_IMAGE_FAILED`, recovery reset |
| Tampered / unsigned / untrusted UKI rejected | `06`–`09` | PASS: `E_SECURE_BOOT_VERIFICATION_FAILED` |

## 4. What is NOT provided (honest limits)

- **No systemd userspace and no Ubuntu guest.** The userspace is a busybox
  shell init in a tmpfs root assembled from one static binary. Building a
  bootable Ubuntu/systemd root filesystem needs `debootstrap`/root or a
  packaged cloud image plus distribution kernel modules; the sandbox has no
  root and no KVM, and the reference environment (Ubuntu 26.04.1 LTS) is not
  installed here. This remains **untested / not provided**.
- **No disk-backed root filesystem.** The rootfs is copied from the initrd to
  tmpfs; no block device, partition table, LVM/LUKS, fstab or persistence is
  tested. Wikipedia-style "installed Linux" behavior is out of scope here.
- **No package manager, no networking, no graphics, no login.**
- **No kernel modules** from the distribution (`virtio_blk` etc.); the test
  uses only built-in kernel features and the initramfs.
- **No TPM/measured boot** (see `docs/phase-5/measured-boot.md`).
- **Not representative of the Surface Book 2** (no real hardware, TCG only).

## 5. Reproduce

```sh
bash scripts/setup_ovmf_env.sh
rustup target add x86_64-unknown-uefi
python3 scripts/linux_userspace.py --out /tmp/uos-linux-userspace   # build UKIs only
python3 scripts/phase5_integrated_security.py                      # full boot tests
```
