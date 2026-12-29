# Phase 2 — UHDM Integration Plan

Status: draft 1 (2026-12-28). Extends
[Phase 1 UHDM data model](../phase-1/uhdm-data-model.md) without breaking
it. Design only: no discovery adapter, driver installer or OS adapter code
is implemented in this phase.

## 1. What stays the same

The Phase 1 model is preserved:

- Eight compatibility states with the same precedence:
  `blocked_by_firmware_or_platform` > `unsupported` >
  `firmware_required` > `proprietary_driver_required` > `untested` >
  `supported_with_limitations` > `supported`; `detected_driver_missing`
  is decided before a candidate exists.
- `resolve()` stays a pure function and fails closed on invalid input.
- `supported` and `supported_with_limitations` still require an exact HCD
  `passed` record: same `os_id`, `kernel_family`, `kernel_version`,
  `driver_id`, `driver_version` and the exact observed hardware ID.
- `installable` is still true only for `supported`,
  `supported_with_limitations` and `proprietary_driver_required`.
- Placeholder fixtures stay as they are and are not hardware claims.

## 2. What is added in Phase 2

| Addition | Location | Purpose |
|---|---|---|
| OS catalog | `config/os-catalog.json` | Official identity, kernel family, ABI, architectures, licenses, source and mode feasibility for Android, Windows, Linux, macOS |
| OS catalog schema | `schemas/os-catalog.schema.json` | Strict contract for the catalog |
| OS catalog model | `crates/uhdm-model/src/os.rs` | `OsCatalog`, `OsEntry`, `ModeAssessment`; validation enforces exactly the four official ids |
| Resolver tests on official ids | `crates/uhdm-model/tests/os_catalog.rs` | Resolver works for each official OS context; Android and Linux are isolated; cross-OS manifests do not match |
| Schema validator | `scripts/validate_schemas.py` | Validates schemas and JSON data with JSON Schema 2020-12 |
| CI workflow | `.github/workflows/ci.yml` | Runs schema validation and `cargo test --workspace` |

### 2.1 Official targeting values for driver packages

A manifest `target` must use one of these combinations:

| OS | `os_id` | `kernel_family` | `abi` | Kernel versions are compared against |
|---|---|---|---|---|
| Android | `android` | `android-common` | `bionic` | Android Common Kernel version (e.g. `6.1.0`) |
| Windows | `windows` | `windows-nt` | `win32` | NT version `10.0.<build>` |
| Linux | `linux` | `linux` | `linux` | Linux kernel version (e.g. `6.12.0`) |
| macOS | `macos` | `xnu` | `darwin` | XNU/Darwin version (e.g. `24.0.0`) |

The resolver compares these values by exact string equality. A Linux
driver (`linux` + `linux` + `linux`) never matches an Android context
(`android` + `android-common` + `bionic`), and the reverse. Both descend
from Linux upstream; that does not make drivers interchangeable.

## 3. Per-OS Driver Adapters

UHDM does not parse or install OS driver formats itself. Each OS has one
adapter behind a common contract. Adapters are separate components. They
share only the common contract types from `uhdm-model` and the HCD.

### 3.1 Common adapter contract (planned)

```
adapter.discover()                  -> DeviceDescriptor[]   (read-only)
adapter.list_installed(os_context)  -> InstalledDriver[]
adapter.validate_package(manifest, files) -> PackageCheck
adapter.plan_install(package_id, device_id, os_context) -> InstallPlan
adapter.apply_install(plan_id, approval_token) -> InstallResult
adapter.rollback(change_id)         -> RollbackResult
```

Every adapter must:

1. Read only by default; write only on `apply_install` with an approval
   token and after an SPM-Sec audit record.
2. Verify the package signature and every artifact hash before use.
3. Report missing firmware as `firmware_required`, never install
   unverified firmware silently.
4. Hand every result to HCD/SDM; never mark `supported` itself.
5. Refuse a device or package whose target does not match its own OS.

### 3.2 Adapter designs

| Aspect | Android adapter | Windows adapter | Linux adapter | macOS adapter |
|---|---|---|---|---|
| Discovery source | Android port's HAL/uevent and kernel sysfs nodes | Windows PnP/SetupAPI device IDs (PCI, USB, ACPI HID) | `sysfs`, `/proc/bus/input/devices`, PCI/USB/ACPI modalias, read-only | `ioreg`/IOKit registry, system profiler data, read-only |
| Driver package form | Vendor kernel modules (GKI-compatible), firmware, HAL/BSP files | Signed driver package (INF + binaries + catalog), installed via official Windows APIs | Kernel modules (`.ko`) or DKMS packages plus firmware files | Apple-signed DriverKit/System Extension or kext only where Apple allows; no third-party kernel patching |
| Signing | Android port/vendor signature and platform verified boot policy | Microsoft signing requirements; Secure Boot blocks unsigned drivers | Distro/kernel key or MOK enrollment for modules; signed firmware | Apple signature/notarization; system extension approval by user |
| License handling | Vendor modules may be proprietary (`redistributable=false`) | Vendor packages are usually proprietary; source not public | Open-source or proprietary vendor driver; license recorded in manifest | Apple-only; distribution restricted by Apple terms |
| Firmware | In manifest; vendor firmware partition or GKI module path | In manifest; installed through the vendor package | `/lib/firmware`, bundled or vendor-supplied | Managed by Apple; Universal OS does not install macOS firmware |
| Rollback | Restore previous module/firmware set | Restore previous signed package or uninstall | Restore previous module/firmware; re-run depmod | Not a Universal OS responsibility; use Apple/system mechanisms |
| First target | After an Android laptop port exists | Windows Native/Instant driver path | Reference adapter for first implementation | Apple hardware only; keep minimal |

Notes:

- Adapters are thin. Kernel driver work stays with each OS's vendor
  ecosystem. UHDM only discovers, validates, matches, plans and records.
- The Android adapter never loads a Linux `.ko`. The Linux adapter never
  installs a Windows INF. The macOS adapter never injects a kext into an
  Apple system without Apple's signing path.

## 4. Hardware compatibility review

This section reviews the requested hardware classes for Intel and AMD
platforms. **No item is `supported` today.** The default state for every
device is `untested` (no HCD record), or `detected_driver_missing` when no
adapter/driver exists, or `blocked_by_firmware_or_platform` when a license
or firmware rule blocks it. "Expected path" below says which mechanism
would have to be tested, not that it works.

### 4.1 Native Mode

| Hardware | Android | Windows | Linux | macOS |
|---|---|---|---|---|
| Intel / AMD x86_64 CPU | Needs a laptop port; `requires_port` | Supported CPU list + UEFI + TPM 2.0 required; `untested` | Upstream support expected; `untested` | Not on non-Apple hardware: `blocked_by_firmware_or_platform` (license) |
| Arm64 CPU (optional target) | Needs vendor BSP/device tree; `untested` | Windows on Arm needs Arm64 image and drivers; `untested` | Needs device tree/ACPI and board support; `untested` | Apple silicon only; `untested` (no HCD) |
| UEFI firmware | Port-specific loader; `untested` | Secure Boot capable required; state `untested`; missing UEFI/SB blocks | Signed UKI or shim boot path; `untested` | Apple firmware, not UEFI PC path; `blocked` on non-Apple |
| NVMe storage | Needs port + kernel driver; `untested` | In-box storage driver; `untested` | In-kernel NVMe; `untested` | Apple storage stack on Apple hardware; `untested` |
| GPU | Port-specific GPU/Mesa work; `untested` | Vendor WDDM driver; `untested` | i915/xe, amdgpu, nouveau in kernel; NVIDIA proprietary driver is `proprietary_driver_required` if tested; `untested` | Apple GPU only; non-Apple `blocked` |
| Wi-Fi | Vendor HAL/firmware; `untested` | Vendor driver; `untested` | iwlwifi/mt76/ath drivers need firmware (state can be `firmware_required`); `untested` | Apple-supported cards only; `blocked` on non-Apple |
| Bluetooth | Vendor stack/firmware; `untested` | Vendor driver; `untested` | USB/PCIe controllers need firmware; `untested` | Apple hardware only; `untested` |
| USB | Port USB stack; `untested` | In-box xHCI stack; `untested` | xHCI stack; `untested` | Apple hardware only; `untested` |
| Touchscreen | Vendor HAL and input stack; `untested` | In-box HID/I2C-HID drivers; `untested` | i2c-hid/spi-hid/usb HID in kernel; vendor-specific panels (for example Surface IPTS) need non-upstream patches: `untested` | Apple hardware only; `untested` |
| Stylus | Vendor pen HAL; `untested` | Vendor/in-box pen drivers; `untested` | HID pen drivers where device follows HID; vendor protocols may need extra drivers; `untested` | Apple Pencil is not a macOS laptop input path; Apple hardware only |

### 4.2 Instant Mode

| Hardware | Online expectation | Default state |
|---|---|---|
| Intel VT-x / AMD-V + SLAT | Required for `hvl-native`; probe reports present or missing | Capability check, not a support claim |
| Intel VT-d / AMD-Vi IOMMU | Required for DMA isolation and any passthrough; missing IOMMU keeps passthrough off | Capability check |
| UEFI guest firmware | Needed for Windows guest, optional for Linux | `untested` |
| Virtual TPM 2.0 + virtual Secure Boot | Required for Windows 11 guest; absent means `blocked_by_firmware_or_platform` | Design requirement |
| NVMe / virtio-blk | Guest disk via virtual block device | `untested` |
| GPU | Virtual display only by default; GPU passthrough needs IOMMU and exact HCD record | `untested`, passthrough off |
| Wi-Fi | virtio-net NAT by default; no Wi-Fi passthrough | `untested` |
| Bluetooth | No passthrough by default | `untested` |
| USB | Virtual USB HID/touchscreen defaults; controller passthrough later only with HCD record | `untested` |
| Touchscreen / Stylus | Virtual tablet pointer only; physical passthrough not in initial scope | `untested` |

### 4.3 Surface Book 2 status

Surface Book 2 is a future reference device only. Nothing in this design
is tested on it. It is an Intel x86_64 laptop with a detachable tablet,
touchscreen and stylus. Its firmware, TPM, GPU and input devices all
require HCD test records before any compatibility statement. Vendor
firmware for some Surface devices may need extra Linux patches that are
not upstream; that would map to `firmware_required` or a
`supported_with_limitations` state only after real tests.

### 4.4 How a state changes from `untested`

1. A real device, OS, kernel version and driver version are tested.
2. A tester signs an HCD record with exact hardware IDs and observed
   results or limitations.
3. The record is appended to HCD and validated by schema and CI.
4. `resolve()` returns `supported`, `supported_with_limitations` or a
   negative state based on that record.

No vendor name, marketing claim or "same chip family" reasoning changes
the state.

## 5. Windows and macOS constraints in UHDM terms

| Rule | UHDM expression |
|---|---|
| macOS driver on non-Apple hardware | `blocked_by_firmware_or_platform` (reason: license/platform) |
| macOS guest on non-Apple hardware | Instant profile refused; catalog records `blocked_on: non-apple-hardware` |
| Windows unsigned driver under Secure Boot | Existing signature gate: `blocked_by_firmware_or_platform` |
| Windows driver package without license permission | `redistributable=false` => `proprietary_driver_required`; distribution tracked in manifest |
| Windows VM without vTPM 2.0 | Guest profile refused as `blocked_by_firmware_or_platform` |
| XNU source does not cover macOS drivers | macOS adapter never builds generic drivers from XNU; only Apple-signed mechanisms |
| Android vs Linux driver reuse | Resolver target mismatch => `detected_driver_missing` |

## 6. Schema validation in CI (done)

- `scripts/validate_schemas.py` validates:
  - every `schemas/*.schema.json` against the JSON Schema 2020-12
    meta-schema;
  - `config/os-catalog.json` against `schemas/os-catalog.schema.json`;
  - every `fixtures/drivers/*.json` against
    `schemas/driver-package.schema.json`;
  - every `fixtures/hcd/*.json` against `schemas/hcd-record.schema.json`.
- `.github/workflows/ci.yml` runs the script with `jsonschema==4.26.0` and
  runs `cargo test --workspace --locked`.
- Future manifests and HCD records submitted to the repository must live
  in the watched directories so CI validates them.

## 7. Not in this phase

- No hardware discovery code, no driver install code, no adapter binaries.
- No HCD records for real hardware.
- No claim of support for any laptop, including Surface Book 2.
