# Phase 2 — Hybrid Kernel Architecture

Status: draft 1 (2026-12-28). Design only. No kernel implementation is
approved or started by this document.

## 1. Meaning of "hybrid" in Universal OS

Universal OS is **hybrid at the platform level, not at the kernel level**.
One shared management platform carries four independent operating systems,
each with its own kernel:

| Environment | Kernel | Kernel form |
|---|---|---|
| Android | Android Common Kernel (Linux-based, GKI) | Monolithic Linux-derived kernel |
| Linux | Linux Kernel | Monolithic kernel |
| Windows | Windows NT Kernel | Hybrid NT kernel (Microsoft) |
| macOS | XNU | Hybrid Mach + BSD kernel (Apple) |

Universal OS does **not** merge these kernels, wrap them into one kernel,
or run one kernel as the base for another OS. Each OS keeps its own boot
chain, kernel, drivers, user space, file systems, applications and update
cycle. The platform shares only management functions: boot selection,
hardware discovery, driver policy, security policy, updates, recovery,
compatibility records and diagnostics.

Consequences:

- "Hybrid kernel architecture" here means **four native kernels + one
  management platform + two execution modes**. It does not mean a new
  kernel that mixes Linux, NT and XNU code.
- Linux and Android share kernel lineage upstream, but they are separate
  products with separate kernel builds, ABIs and driver sets.
- Windows and macOS kernels are closed or partial source. Universal OS
  treats them as black boxes behind documented interfaces and licenses.

## 2. Architecture layers

```
+--------------------------------------------------------------+
|                    User OS environments                      |
|  Android (AOSP)   Windows      Linux        macOS            |
|  Bionic/ART       NT user      glibc        Darwin user      |
|  ACK/GKI kernel   NT kernel    Linux kernel XNU kernel       |
+--------------------------------------------------------------+
         ^ Native: direct hardware       ^ Instant: guest VM
---------|-------------------------------|----------------------
+--------------------------------------------------------------+
|              Universal OS management platform                |
|  OEM (OS registry, profiles)   UBM (boot selection)          |
|  HVL (Instant Mode VMs)        SPM (disks, read-only by def.)|
|  UHDM (discovery + driver policy + OS adapters)              |
|  UIF (input)  SPM-Sec (policy/signing)  URM  HCD  SDM        |
|  Shared contracts + OS catalog (config/os-catalog.json)      |
+--------------------------------------------------------------+
         ^
+--------------------------------------------------------------+
|  Firmware: UEFI (x86_64 / aarch64)  or Apple firmware        |
+--------------------------------------------------------------+
```

## 3. Independence rules

These rules are hard invariants of the architecture:

1. **Kernel isolation.** Each OS uses its own unmodified (or
   OS-vendor-supported) kernel. Universal OS does not patch Windows or
   macOS kernels. Linux and Android kernels are built from their own
   official sources with their own configurations.
2. **No shared root file system.** Each OS has its own system partition
   or disk image and its own user data. No OS mounts another OS's system
   partition read-write.
3. **No shared drivers across kernels.** A driver package is built for
   exactly one `os_id + kernel_family + abi + architecture +
   kernel_versions`. A Linux `.ko` never loads on Android, even though
   both descend from Linux. This is enforced by UHDM target matching.
4. **One hardware owner at a time.** In Native Mode the running OS owns
   all hardware. In Instant Mode the hypervisor owns hardware; guests get
   virtual devices. Devices are never given to two kernels at once.
5. **Separate update and recovery cycles.** Each OS updates itself. The
   platform update manager handles only platform components and the
   four OS catalog/profiles, not OS internals.
6. **License boundary.** The platform never redistributes Apple or
   Microsoft software. OS images and licenses are user-supplied or
   acquired from the vendor through official channels.
7. **Fail-closed policy.** Unknown OS id, unknown kernel family, unknown
   architecture or missing HCD record never produces a support claim.

## 4. Per-OS environment model

For each OS the platform describes an **OsDescriptor** in the catalog:

- identity: `os_id`, name, vendor;
- kernel: `kernel_family`, kernel name, kernel version form;
- ABI and target architectures;
- source: availability and URLs, licenses;
- mode feasibility for Native and Instant, with conditions and blockers.

Static catalog data lives in `config/os-catalog.json`. Runtime data (which
OS is installed, on which partition, with which bootloader and version)
belongs to OEM and SPM and is read-only until the user approves a change.

### 4.1 Android (AOSP)

- Kernel family `android-common`, ABI `bionic`, architecture priority
  `aarch64` then `x86_64`.
- Native Mode needs a device port. This is a separate work stream and is
  not assumed.
- Instant Mode uses an x86_64 AOSP guest image with virtual devices.
- Android gets its own driver adapter. Android hardware support comes
  from the Android port's HAL/BSP and GKI modules, not from Linux modules.

### 4.2 Windows

- Kernel family `windows-nt`, ABI `win32`, architectures `x86_64`,
  `aarch64`.
- Native Mode boots an installed, licensed Windows through its own signed
  Windows Boot Manager. UBM selects the entry; it does not replace the
  Windows boot chain.
- Instant Mode needs virtual UEFI, virtual Secure Boot and virtual TPM
  2.0, plus a valid Windows license for the instance.
- Windows drivers come from the Windows adapter (official INF/PNP driver
  packages, signed through Microsoft's process).

### 4.3 Linux

- Kernel family `linux`, ABI `linux`, first target architecture `x86_64`.
- Native Mode boots a Linux kernel through a signed UEFI loader (UKI or
  shim + bootloader).
- Instant Mode runs a Linux guest with virtio devices.
- Linux is the reference OS for the first end-to-end UBM, UHDM and
  hypervisor work because it has no license gate and its source is open.

### 4.4 macOS

- Kernel family `xnu`, ABI `darwin`, architectures `aarch64` (Apple
  silicon) and `x86_64` (Intel Macs).
- Native Mode: Apple-branded hardware only; Apple firmware controls the
  boot chain. Not available on non-Apple hardware (`blocked` by license).
- Instant Mode: Apple silicon Macs only, through Apple Virtualization
  framework, within the macOS SLA limits documented in
  `os-selection-matrix.md`.
- Universal OS does not build macOS from XNU source. macOS system
  components stay owned by Apple.

## 5. Shared platform services: where they run

| Component | Native Mode | Instant Mode |
|---|---|---|
| UBM | Runs before the OS as a UEFI application on the ESP | Runs before the OS; selects an Instant entry |
| OEM | Reads the OS catalog and profiles from the platform partition | Reads OS catalog and guest profiles |
| HVL | Not active for the native OS | Owns hardware and runs guests |
| UHDM | Runs as an OS-native service with the adapter for that OS | Host-side service; guest driver needs go through the guest OS and its adapter |
| UIF | OS-native input services using the adapter for that OS | Host-side only for platform UI; guest input uses virtual HID devices |
| SPM | Read-only disk inspection; changes only with approval | Same, plus guest disk images |
| SPM-Sec | Policy, signatures, audit | Policy, signatures, audit, guest isolation policy |
| URM | Per-OS update and recovery entries | Platform image + guest snapshot rollback |
| HCD | Query and append test records | Same; passthrough requires a record |
| SDM | Boot and health events | Boot, VM and health events |

Native Mode OS services are built per OS. They call the same versioned
contracts but use the adapter for their own OS. One OS service cannot
drive another OS.

## 6. Hardware ownership and virtual devices

- **CPU:** In Native Mode the OS owns all cores. In Instant Mode the
  hypervisor schedules vCPUs on physical cores with Intel VT-x/AMD-V and
  SLAT (EPT/RVI). Arm64 hosts would use EL2 later; not part of the first
  implementation.
- **Memory:** The hypervisor owns memory and isolates guests through
  second-level address translation. Guest memory is never shared between
  guests.
- **Storage:** In Native Mode the OS owns the NVMe controller. In Instant
  Mode the hypervisor owns the controller and gives guests virtual
  block devices backed by preallocated, encrypted-by-policy image files
  or approved partitions.
- **Network:** Guests get virtio-net. Wi-Fi stays with the host unless an
  approved passthrough plan exists for an exact device and host.
- **Display and GPU:** Guests get a virtual display. GPU passthrough is
  off by default earlier in the project and needs an HCD record for the
  exact GPU, host and guest before it can be enabled.
- **Input (touch, stylus, keyboard, USB HID):** Host uses the device for
  platform UI. Guests get virtual input devices. Passing through a
  physical touchscreen or stylus to a guest is a later, tested feature.
- **Bluetooth and Wi-Fi:** Not passed through to guests by default.

## 7. Native vs Instant placement summary

| Aspect | Native Mode | Instant Mode |
|---|---|---|
| Kernel execution | Directly on hardware via UBM selection | Inside a VM controlled by HVL |
| Hardware drivers | Provided by the OS | Provided by the hypervisor; guests use virtual devices |
| Performance | Native | Virtualization overhead |
| Isolation between OSes | One active OS at a time | Several guests side by side, isolated by the hypervisor |
| License gate | Windows license per device; macOS Apple hardware only | Windows license per instance; macOS Apple hardware plus SLA limits |
| Passthrough | Not applicable (OS owns hardware) | Off by default; requires HCD record and IOMMU |

## 8. Non-goals for Phase 2 design

- No merged or rewritten kernel.
- No binary translation between CPU architectures in the first
  implementation (for example, no x86_64 guest on arm64 host).
- No Windows or macOS source reconstruction.
- No claim that Android, Windows or macOS boot on a generic laptop today.
- No thin hardware abstraction that hides OS ownership; each OS's
  hardware support stays with that OS's drivers and HCD records.
