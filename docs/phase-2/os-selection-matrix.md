# Phase 2 — OS Selection Matrix

Status: draft 1 (2026-12-28). Decision owner: project owner.
Machine-readable record: `config/os-catalog.json` (schema:
`schemas/os-catalog.schema.json`, Rust: `crates/uhdm-model/src/os.rs`).

This document records the official identity of the four operating systems.
It also records their kernels, architectures, source, licenses and a
separate Native/Instant feasibility assessment for each OS.

**Rule:** an "allowed" assessment below is a design assessment only. It is
not a hardware-support claim. No hardware is `supported` without a signed
HCD test record for that exact hardware, OS, kernel and driver.

## 1. Official OS identities

The project decision:

> Universal OS contains four independent operating systems: Android,
> Windows, Linux and macOS. They run through one shared management
> platform in two modes: Native Mode and Instant Mode.

| Field | Android | Windows | Linux | macOS |
|---|---|---|---|---|
| `os_id` | `android` | `windows` | `linux` | `macos` |
| Name | Android (AOSP) | Windows | Linux | macOS |
| Vendor | Google (AOSP) | Microsoft | Linux kernel community | Apple |
| Kernel family | `android-common` | `windows-nt` | `linux` | `xnu` |
| Kernel name | Android Common Kernel (Linux-based) | Windows NT Kernel | Linux Kernel | XNU Kernel |
| Kernel version form | Linux version of the ACK (`major.minor.patch`) | NT `10.0.<build>` (`10.0.<build>` in `major.minor.patch` form) | Linux `major.minor.patch` | XNU/Darwin `major.minor.patch` |
| Kernel version example | `6.1.0` | `10.0.26100` | `6.12.0` | `24.0.0` |
| ABI (`abi`) | `bionic` | `win32` | `linux` | `darwin` |
| Target architectures | `aarch64`, `x86_64`, `arm`, `riscv64` | `x86_64`, `aarch64` | `x86_64`, `aarch64`, `arm`, `i686`, `riscv64` | `aarch64`, `x86_64` |
| Source availability | open source | closed source | open source | partial source |

Notes:

- The kernel version is **not** the marketing release name. Windows 11 uses
  kernel 10.0.<build>. macOS marketing versions (for example macOS 26) map
  to separate XNU/Darwin versions. Android marketing versions map to
  separate ACK kernel versions. UHDM always keys tests on the kernel
  version in this table, not on the marketing name.
- The architecture list is the set of architectures the catalog accepts
  for this OS. It does not say that Universal OS already boots on all of
  them.

## 2. Official sources and licenses

Accessed 2026-12-28.

| OS | Official source | License status |
|---|---|---|
| Android | <https://android.googlesource.com/> ; ACK: <https://android.googlesource.com/kernel/common> | Most of AOSP is Apache-2.0. Kernel patches are GPL-2.0 with the Linux syscall exception. ACKs are downstream of Linux LTS with Android patches; 5.10+ are GKI. See <https://source.android.com/docs/setup/about/licenses> and <https://source.android.com/docs/core/architecture/kernel/android-common>. |
| Linux | <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git> | GPL-2.0-only with the Linux syscall note (`GPL-2.0 WITH Linux-syscall-note`). See the kernel `COPYING` and <https://docs.kernel.org/process/license-rules.html>. |
| Windows | <https://learn.microsoft.com/en-us/windows/> | Proprietary, closed source. The Windows NT kernel source is not public. Only official Microsoft documentation, tools, images and licenses may be used. |
| macOS | XNU: <https://github.com/apple-oss-distributions/xnu> | XNU is under APSL-2.0 and other per-file licenses. XNU source is only the kernel and some related components; it is **not** all of macOS (no full user space, frameworks, drivers or firmware). macOS itself is licensed under the Apple Software License Agreement. |

Consequences that bind the project:

1. **Android and Linux** use related Linux kernel code, but they stay two
   separate OSes with separate kernels, ABIs, user spaces and drivers.
   A Linux driver is never used as an Android driver, and the reverse.
2. **Windows** is used only through Microsoft's official channels and
   licenses. Universal OS does not modify or redistribute the Windows NT
   kernel or Windows installation media.
3. **macOS** is used only as permitted by Apple's license and only with
   Apple's official software. XNU source availability is not a license to
   run macOS on non-Apple hardware.

## 3. Kernel and architecture summary

### Android (AOSP)

- Kernel: Android Common Kernel (ACK), downstream of Linux LTS with
  Android patches. GKI kernels (5.10 and newer) separate the core kernel
  from vendor modules.
- Architectures: primarily `aarch64`; `x86_64` and `arm` are supported
  AOSP targets; `riscv64` is listed in the catalog as a future target.
- User space: Bionic libc, Android framework, ART runtime, HAL interfaces.
- Meaning for laptops: AOSP has no generic laptop image. A laptop needs a
  device port: kernel configuration, HAL/BSP, boot chain, drivers, power
  and thermal integration.

### Windows

- Kernel: Windows NT Kernel, version 10.0.<build>, closed source.
- Architectures: `x86_64` and `aarch64` (Windows on Arm). Arm64 Windows
  ISO images exist; Arm64 VMs cannot run on x64 Hyper-V hosts (Microsoft
  documentation).
- Firmware and security requirements for Windows 11: UEFI with Secure
  Boot capability, TPM 2.0, supported CPU list, 64 GB storage, 4 GB RAM,
  DirectX 12/WDDM 2.0 graphics. See
  <https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements>.
- Virtualization-based security (VBS) needs VT-x/AMD-V, SLAT
  (EPT/RVI), an IOMMU and TPM 2.0. See
  <https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs>.

### Linux

- Kernel: Linux Kernel from kernel.org, GPL-2.0-only with syscall note.
- Architectures: `x86_64`, `aarch64` (and others). Laptop target in this
  project: `x86_64` first, then `aarch64`.
- Drivers: in-kernel drivers plus optional modules and firmware files.
  Some devices need non-upstream patches or proprietary drivers.
- Boot: UEFI on modern laptops; signed loaders (shim + bootloader or UKI)
  where Secure Boot is on.

### macOS

- Kernel: XNU (Darwin), APSL-2.0 source. XNU is a hybrid kernel design
  (Mach + BSD), and this project uses "hybrid kernel architecture" in a
  different sense: see `hybrid-kernel-architecture.md`.
- Architectures: Apple silicon (`aarch64`) is the current target;
  `x86_64` covers Intel Macs.
- Apple Platform Security and Apple firmware control the boot chain on
  Apple hardware. A generic PC firmware boot path is not a supported macOS
  configuration and is not licensed.

## 4. Native Mode vs Instant Mode feasibility

Legend: `design_ready` = architecture and license permit it, hardware is
still untested; `conditional` = only when listed conditions hold;
`requires_port` = needs new OS porting work; `blocked` = not permitted.
Every assessment starts from the `untested` compatibility state.

| OS | Native Mode | Instant Mode |
|---|---|---|
| Android | **requires_port** — no generic laptop image; needs an x86_64 or arm64 device port (kernel, HAL/BSP, boot chain). | **conditional** — run a signed x86_64 AOSP guest on the Universal OS hypervisor with virtual devices; needs VT-x/AMD-V with SLAT. |
| Windows | **conditional** — boot an installed, licensed Windows with its own signed Windows Boot Manager; needs UEFI Secure Boot capability, TPM 2.0, a supported CPU, and a valid license. | **conditional** — licensed Windows guest; host must provide UEFI, virtual Secure Boot and virtual TPM 2.0; guest arch must equal host arch; valid license per instance. |
| Linux | **design_ready** — boot the kernel through a signed UEFI loader (UKI or shim + bootloader). | **design_ready** — Linux guest with virtio devices on the Universal OS hypervisor. |
| macOS | **conditional** — Apple-branded hardware only; Apple firmware keeps control of the boot chain. Blocked on non-Apple hardware. | **conditional** — Apple silicon Mac only, through Apple Virtualization framework; at most two additional macOS VM instances per Mac already running macOS; permitted purposes only. Blocked on non-Apple hardware. |

### 4.1 Development order (ADR-014)

Linux is the first operational development path for Native Mode and
Instant Mode. The shared platform stays OS-neutral, so Windows, Android
and macOS are added later behind the same contracts without rewriting the
core. The order is recorded in the catalog as `development_order`
(`linux`, `windows`, `android`, `macos`); the first entry is the
reference OS. This is a scheduling decision only: it does not change
independence, licenses or the feasibility values above. Details:
`linux-first-development.md`.

"Blocked on" codes recorded in the catalog:

- Windows Native: `non-uefi-firmware`, `missing-tpm-2.0`
- Windows Instant: `no-vtpm-2.0-support`
- macOS Native: `non-apple-hardware`
- macOS Instant: `non-apple-hardware`, `intel-mac-host`

## 5. Windows legal and technical limits (exact)

1. **Closed source kernel.** The Windows NT kernel and most Windows
   components are proprietary. Universal OS must not reverse-engineer,
   patch or redistribute them outside Microsoft's license terms.
2. **License for every instance.** The Windows license applies per
   installation. A virtual instance needs its own valid license or
   virtualization rights (for example Enterprise E3/E5, Education,
   Microsoft 365 or VDA, depending on the licensing program). Remote and
   local virtualization rights differ by program. See
   <https://www.microsoft.com/licensing/guidance/Windows-11-Licensing-for-Virtual-Desktops>
   and
   <https://www.microsoft.com/licensing/terms/en-US/product/WindowsDesktopOperatingSystem/all>.
   Procurement answers must come from the user or their licensing
   contact, not from this project.
3. **Hardware requirements are enforced.** Windows 11 requires UEFI with
   Secure Boot capability and TPM 2.0. A VM therefore needs virtual UEFI,
   virtual Secure Boot and a virtual TPM 2.0. Without vTPM 2.0, Instant
   Mode for Windows is blocked (`blocked_by_firmware_or_platform`).
4. **No cross-architecture emulation in this project.** An Arm64 Windows
   guest cannot run on an x64 hypervisor host through our design; it
   needs an Arm64 host.
5. **Driver signing.** Windows loads signed drivers on Secure Boot
   systems. Drivers shipped through UHDM must use Microsoft's official
   signing paths. Unsigned or unknown drivers resolve to
   `blocked_by_firmware_or_platform`.

## 6. macOS legal and technical limits (exact)

1. **Apple hardware only.** The macOS Software License Agreement does not
   permit installing, using or running macOS on a non-Apple-branded
   computer. Native Mode macOS on a non-Apple laptop is therefore
   **blocked by license**, not a technical backlog item.
2. **Virtualization is narrow.** The macOS SLA allows up to two additional
   copies or instances of macOS in virtual environments on an Apple-branded
   computer that is already running macOS, and only for software
   development, testing during development, macOS Server or personal
   non-commercial use. Apple's Virtualization framework documents macOS
   guests on Apple silicon. Hosting macOS VMs on non-Apple hardware, or
   building a VM farm, is outside the license. Check the SLA of the exact
   macOS release at implementation time: <https://www.apple.com/legal/sla/>.
3. **Partial source.** The XNU repository gives the kernel source under
   APSL-2.0 and other licenses. It does not provide Apple's proprietary
   user space, frameworks, drivers, firmware or graphics stack. Universal
   OS does not rebuild macOS from XNU.
4. **No macOS guest on non-Apple hardware.** Instant Mode for macOS is
   available only on Apple silicon Macs through Apple Virtualization
   framework, and only within the SLA limits. On every other machine the
   catalog records `blocked_on: non-apple-hardware`.
5. **Apple boot chain.** On Apple hardware, Apple firmware controls boot.
   Universal Boot Manager does not replace or modify it.

## 7. Open questions for the project owner

1. Which hardware generations are the first Native Mode targets for
   Linux and Windows (CPU vendor, firmware, TPM)?
2. Which Windows edition and license type does the project intend to
   support for Native and for Instant Mode?
3. Is Android Native Mode on a laptop a required deliverable, or only
   Android Instant Mode at first? (Native needs a device port.)
4. Are Apple silicon Macs in scope for macOS Instant Mode as an optional
   apple-only build, or is macOS Instant Mode out of scope until later?
5. How will the Universal OS Secure Boot keys and shim be managed?
