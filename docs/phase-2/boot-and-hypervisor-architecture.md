# Phase 2 — Boot Manager and Hypervisor Architecture

Status: draft 1 (2026-12-28). Design only. No boot code or hypervisor code
is implemented in this phase.

## Part A — Universal Boot Manager (UBM)

### A.1 Role

UBM is a UEFI application that lets the user pick one of four OSes in one
of two modes:

- `native:<os-id>` — select the OS's own boot chain.
- `instant:<os-id>` — start a virtual machine for that OS through HVL.

UBM is a **selector and validator**, not an OS loader replacement for
signed vendor boot chains. It never writes the ESP or partition table
without an explicit approval token.

### A.2 Placement and build targets

- UBM lives on the EFI System Partition at a vendor path such as
  `\EFI\UniversalOS\ubm.efi`, with its read-only config in
  `\EFI\UniversalOS\config\`.
- Targets: `x86_64` UEFI first, `aarch64` UEFI later. The native
  hypervisor backend follows the same order.
- UBM is written in Rust (`no_std`-style UEFI application using the
  standard UEFI boot and runtime services), with small assembly stubs
  only where the architecture requires them.
- UBM is signed by the Universal OS key and enrolled through the user's
  firmware (MOK or own key) or a signed shim. Secure Boot stays on.
- On Apple hardware UBM is not in the boot path for macOS; Apple firmware
  owns it. UBM is not installed onto Apple firmware as a replacement.

### A.3 Boot entries

```
BootEntry {
  id: identifier
  os_id: "android" | "windows" | "linux" | "macos"
  mode: "native" | "instant"
  boot_strategy:          // see table below
  loader_path: optional   // ESP-relative path for the signed loader
  profile_ref: optional   // HVL guest profile for Instant entries
  priority: integer
  enabled: bool
  validated: bool         // set by ubm.validate_entry
}
```

Entries are validated against the OS catalog (`config/os-catalog.json`):
`os_id`, `kernel_family`, ABI, architectures and mode feasibility must
match. An entry that contradicts the catalog is disabled with a
diagnostic. For example, a macOS Native entry on non-Apple hardware is
disabled and logged as blocked by license and platform.

### A.4 Native boot strategies

| OS | Strategy | Reason |
|---|---|---|
| Linux | `chainload_signed` a UKI or shim + bootloader from the ESP | Open boot chain; Secure Boot stays intact when the loader is signed |
| Windows | `set_boot_next` to the existing Windows Boot Manager entry, then reboot | Windows keeps its own signed boot chain and BitLocker/measured-boot behavior; UBM does not wrap it |
| Android | `chainload_signed` a port-specific UEFI loader for that Android port | No generic Android laptop boot chain exists; only after a port exists |
| macOS | `none` (firmware_boot) | Apple firmware controls boot on Apple hardware; no UBM entry on non-Apple hardware |

Design choice: for Windows, UBM uses the firmware's `BootNext`/`BootOrder`
variables instead of replacing `bootmgfw.efi`. This preserves Secure Boot,
BitLocker measurements and Windows updates that repair its own boot
files. Chainloading the Windows Boot Manager is allowed only after a
future test proves the same security properties.

For Linux, direct chainload of a signed UKI is the default. The loader
must pass signature verification in firmware, or be verified by the shim.

### A.5 Instant boot flow

1. UBM lists entries and reads the guest profile reference.
2. UBM checks the host capability through HVL (`hvl.probe()`): CPU
   virtualization (Intel VT-x / AMD SVM), SLAT and IOMMU state.
3. If the CPU virtualization flag is missing, the Instant entry is
   disabled with a diagnostic. If IOMMU is missing, the entry can start
   only without passthrough.
4. UBM loads the signed Universal OS hypervisor image from the platform
   partition, passes a verified boot parameters structure and the guest
   profile, and transfers control.
5. HVL starts the guest and reports state to SDM. If the guest fails
   before the OS takes over, HVL returns control to UBM and logs a boot
   failure record.

### A.6 Configuration validation and recovery

- All UBM config and guest profiles are JSON with a schema version, strict
  parsing (unknown fields rejected) and a signature by a trusted key.
- UBM validates entries before display. Invalid or unsigned config fails
  closed: the entry is hidden and an error is logged.
- Recovery entries exist for each OS (`urm` owned) and for the platform.
  Recovery entries are always visible and cannot be removed by normal UI.
- Boot counter and last-boot-result are stored on the platform partition
  and reported to SDM. After repeated failures, UBM falls back to the
  recovery entry instead of looping.
- UBM never modifies OS partitions. Setting `BootNext` is the only
  firmware write, and it requires a selected entry in the boot menu.

### A.7 UBM read/write rule

| Operation | Write? | Approval |
|---|---|---|
| List entries, validate, probe capability | No | Not needed |
| Select next entry (`BootNext`) | Firmware variable | User menu action |
| Install or update UBM | ESP write | Approval token required |
| Edit partition table or delete entries | Disk/ESP write | Approval token required |

## Part B — Hypervisor and VM management (HVL)

### B.1 Backends

HVL has two backend classes. The guest profile names the backend, and the
catalog conditions decide what is allowed.

**1. `hvl-native` (Universal OS hypervisor, shipping default on x86_64):**

- Type-1 design: UBM loads it directly on the machine.
- Uses Intel VT-x (VMX) or AMD-V (SVM) with SLAT (EPT / RVI/NPT).
- Uses the IOMMU (Intel VT-d / AMD-Vi) for DMA isolation. Without an
  active IOMMU, passthrough is off.
- Two parts:
  - `hv-core`: small privileged core in Rust (`no_std`), one instance per
    CPU, handles VM exits, EPT/NPT, interrupts, timers and vCPU state.
  - `hv-vmm`: user-space VM manager in Rust that creates and configures
    guests, implements virtual devices (virtio-net, virtio-blk, virtual
    display, virtual input, UEFI/vTPM services) and persists VM state.
- Assembly is limited to entry stubs, context switch and CPU feature
  setup.

**2. `hvl-hosted` (vendor backend, only where the license or hardware
requires it):**

| Host | Backend | Use |
|---|---|---|
| Apple silicon Mac running macOS | Apple Virtualization framework | The only supported path for macOS guests; Linux guests on Apple hardware may also use it. From Apple documentation: macOS guests run on Apple silicon; Linux guests run on Apple silicon and Intel Macs; virtio devices; no documented GPU or PCI passthrough. |
| Linux host | KVM | Development and test only; not the shipping hypervisor. |
| Windows host | Hyper-V / WHPX | Development and test only; not the shipping hypervisor. |

`hvl-hosted` is never used to bypass a license restriction. In
particular, it does not make macOS guests runnable on non-Apple hardware.

### B.2 Capability probe

```
hvl.probe() -> {
  cpu_virt: "intel_vtx" | "amd_svm" | "apple_virt" | "none",
  slat: bool,
  iommu: "intel_vtd" | "amd_vi" | "smmuv3" | "none",
  backend: "hvl-native" | "hvl-hosted" | "none",
  passthrough_allowed: bool,
  reasons: string[]
}
```

`passthrough_allowed` is true only when CPU virtualization, SLAT, an
active IOMMU, a supported backend and an HCD test record for the exact
device, host and guest all exist.

### B.3 Guest profile

```
GuestProfile {
  profile_id, os_id,
  backend: "hvl-native" | "hvl-hosted",
  vcpus, memory_mb,
  firmware: "uefi" | "apple_virtualization",
  secure_boot: bool,          // virtual Secure Boot
  vtpm: bool,                 // virtual TPM 2.0
  disks: [ { image_ref, bus: "virtio_blk" | "nvme", size_gb } ],
  network: [ { model: "virtio_net" } ],
  display: "virtio_gpu" | "framebuffer",
  input: ["virtio_keyboard", "virtio_tablet"],
  passthrough: []             // empty by default
}
```

Profile constraints:

- `os_id` must exist in the OS catalog; the profile cannot invent an OS.
- Windows guest requires `firmware = uefi`, `secure_boot = true` and
  `vtpm = true` when Windows 11 requirements apply. If the backend cannot
  provide vTPM 2.0, the guest is refused as
  `blocked_by_firmware_or_platform`.
- macOS guest requires Apple hardware, `backend = hvl-hosted` (Apple
  Virtualization framework), Apple silicon and SLA limits: at most two
  additional macOS VM instances per Mac. The VMM counts running instances
  and refuses a third with a clear reason.
- Guest CPU architecture equals host CPU architecture. No emulation.
- `passthrough` is empty unless an HCD record and IOMMU support exist.

### B.4 VM lifecycle

```
define/validate profile -> hvl.start_guest -> running -> stop_guest
                                   |                        |
                                   +-> paused <-------------+
                                   +-> crash -> SDM record -> UBM recovery
```

- Start: verify profile signature, verify guest image signature/hash,
  reserve memory, allocate vCPUs, set up EPT/NPT, initialize virtual
  devices, start firmware (UEFI with optional virtual Secure Boot and
  vTPM).
- Stop: request ACPI shutdown, then power off after timeout. Guest
  memory is zeroed before reuse.
- Pause/resume: stops vCPU scheduling, keeps device state.
- Snapshots: per-guest disk snapshots with rollback through URM. Snapshot
  files are signed or hashed and verified before use.
- Failure: guest crash or triple fault is logged to SDM, the VM is
  stopped and UBM is offered a recovery entry. The host never blue-screens
  or panics because of a guest fault.

### B.5 Storage and network policy

- Guest disk images live on a platform data area. Default backing is a
  preallocated image file. Direct partition passthrough is off.
- Images have a declared size limit and are checked before growth.
- Guest network defaults to user-mode NAT through virtio-net. Bridged
  networking and Wi-Fi passthrough are separate, approved features.
- No guest can access another guest's images or the host platform
  partition.

### B.6 Device passthrough policy

- Default: **no passthrough**. Guests use virtual devices only.
- A passthrough plan exists only when all of these hold:
  1. CPU virtualization and SLAT active;
  2. IOMMU active and the device sits in its own isolated IOMMU group;
  3. an HCD `passed` record exists for the exact device, host firmware,
     guest OS, kernel and driver;
  4. the user approves the plan with an approval token.
- GPU passthrough needs vendor-specific reset and display handling that
  Linux VFIO exposes only for some devices. This is not claimed now.
  Until a record exists, the UHDM state stays `untested`.
- Touchscreen and stylus passthrough to a guest is out of the initial
  scope. The guest gets a virtual tablet/pointer device.

### B.7 Minimal interface summary

These extend the Phase 1 contracts and stay read-only except the
`approval_token` operations:

```
hvl.probe()                              -> VirtualizationCapability
hvl.validate_profile(profile)            -> ValidationReport
hvl.start_guest(profile_id, approval_token) -> GuestHandle
hvl.stop_guest(handle)                   -> Ok
hvl.snapshot(handle, approval_token)     -> SnapshotRecord
hvl.passthrough_plan(device_id, os_id)   -> PassthroughPlan
```

### B.8 What is explicitly not built in Phase 2

- No hypervisor code, no UEFI binary and no VM image.
- No nested virtualization support claim.
- No cross-architecture guest execution.
- No GPU, Wi-Fi, Bluetooth, touchscreen or stylus passthrough claim.
- No macOS guest on non-Apple hardware, under any backend.

## Sources

- Apple Virtualization framework: <https://developer.apple.com/documentation/virtualization>
  and <https://developer.apple.com/documentation/virtualization/virtualize-macos-on-a-mac>
- Linux VFIO (IOMMU-protected device access):
  <https://docs.kernel.org/driver-api/vfio.html>
- Linux x86 IOMMU support: <https://docs.kernel.org/arch/x86/iommu.html>
- Windows 11 minimum hardware requirements (UEFI, Secure Boot, TPM 2.0):
  <https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements>
- Windows VBS hardware requirements (VT-x/AMD-V, SLAT, IOMMU, TPM 2.0):
  <https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs>
