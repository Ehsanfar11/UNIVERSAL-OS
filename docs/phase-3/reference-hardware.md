# Phase 3 — Reference Hardware (Microsoft Surface Book 2)

Status: draft 1 (2026-12-28). Decision ADR-015. Reference target only: no
hardware feature is `supported` and no real test has run.

Machine-readable record: `config/reference-hardware.json` (schema:
`schemas/reference-hardware.schema.json`).

## 1. Device and known specifications

| Field | Known value (not verified identifiers) |
|---|---|
| Device | Microsoft Surface Book 2 |
| CPU | Intel Core i7 |
| RAM | 16 GB |
| GPU | NVIDIA GeForce GTX 1050 and Intel Integrated Graphics |
| Other | Detachable display, touchscreen, touchpad, keyboard, stylus support |

These are owner-provided marketing-level specifications. They are **not**
DMI strings, PCI IDs or USB IDs and must not be used as hardware
identifiers in HCD records or captures.

## 2. Required extraction before any test

Status in config: `verification.state = pending_real_extraction`. Before a
real test starts, extract and record the actual values:

1. **DMI**: manufacturer, product name, BIOS vendor and version, board
   name, CPU model, memory size.
2. **PCI IDs**: vendor, device, subsystem vendor, subsystem device and
   class for storage, GPU and network functions.
3. **USB IDs**: vendor, product and `bcdDevice` for USB and Bluetooth
   devices.

Read-only source examples on a Linux test environment (run only when the
real device is available):

```sh
# DMI (read-only)
cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name \
    /sys/class/dmi/id/bios_vendor /sys/class/dmi/id/bios_version
# PCI IDs (read-only)
lspci -nn
# USB IDs (read-only)
lsusb
```

The extracted data goes into a capture file with
`"capture_kind": "real"` under `fixtures/discovery/` in the
`schemas/hardware-capture.schema.json` shape. The capture is read-only
text; no disk, firmware or partition write is allowed.

## 3. Independent hardware features

Every feature below gets its own result. One feature passing never implies
another feature passes.

| Feature id | Label |
|---|---|
| `uefi_boot` | UEFI Boot |
| `nvme` | NVMe |
| `intel_gpu` | Intel GPU |
| `nvidia_gpu` | NVIDIA GPU |
| `wifi` | Wi-Fi |
| `bluetooth` | Bluetooth |
| `audio` | Audio |
| `usb` | USB |
| `touchscreen` | Touchscreen |
| `stylus` | Stylus |
| `touchpad` | Touchpad |
| `keyboard` | Keyboard |
| `battery_management` | Battery Management |
| `sleep_resume` | Sleep / Resume |
| `display_detachment` | Display Detachment |
| `thermal_management` | Thermal Management |

Each feature is tested under Profile A (`upstream-linux`) and, where
listed, Profile B (`linux-surface`). Profile results are separate reports
and must not be mixed.

## 4. Current status

- All 16 features: `untested`.
- Profiles: both `untested`.
- HCD records for `surface-book-2`: none.
- The reference device is not a support claim. A feature changes from
  `untested` only after a signed HCD record exists with exact hardware IDs,
  OS, kernel and driver versions (ADR-012).
