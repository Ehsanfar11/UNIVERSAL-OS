# Phase 3 — Hardware Discovery and Identification

Status: draft 1 (2026-12-28). Capture format, model and validation only: no
live discovery collector is implemented in this phase.

- Schema: `schemas/hardware-capture.schema.json`
- Rust model: `crates/uhdm-model/src/discovery.rs`
- Fixture: `fixtures/discovery/placeholder-mock-capture.json`

## 1. Capture format

A capture is strict JSON, read-only text:

| Field | Content |
|---|---|
| `schema_version` | `1` |
| `capture_id` | identifier |
| `captured_at` | RFC 3339 timestamp |
| `capture_kind` | `mock` (fixture) or `real` (real device) |
| `origin` | where the dump came from |
| `platform` | DMI text: `manufacturer`, `model`, `bios_version`; optional `bios_vendor`, `cpu`, `memory_mb` |
| `devices[]` | `device_id`, `device_class`, `hardware_ids[]`, optional `description` and `notes` |

Device classes: `uefi`, `storage`, `gpu`, `network`, `bluetooth`, `audio`,
`usb`, `touchscreen`, `stylus`, `touchpad`, `keyboard`, `display`,
`battery`, `thermal`, `other`.

## 2. Read-only discovery sources (design)

| OS | Intended read-only source | Status |
|---|---|---|
| Linux | `sysfs`, `/proc/bus/input/devices`, PCI/USB/ACPI modalias, DMI files | Adapter source planned; no collector built |
| Windows | PnP/SetupAPI device IDs (PCI, USB, ACPI HID) | Planned with Windows adapter |
| Android | Port HAL/uevent and kernel sysfs nodes | Needs Android port |
| macOS | IOKit/`ioreg` registry, system profiler data | Apple hardware only |

Discovery never writes disks, firmware or partitions. Parsing untrusted
input fails closed.

## 3. Identification rules

- All hardware IDs use the existing `HardwareId` shapes from
  `crates/uhdm-model/src/ids.rs`: lowercase 4-digit hex without `0x` for
  PCI/USB, uppercase ACPI HID/CID tokens, uppercase PnP ID, platform
  modalias.
- Observed IDs must pass `validate_observed()`: full identifiers, no
  wildcards, subsystem pairs complete, USB `bcd_device` only on observed
  IDs.
- DMI strings describe the platform. They are not hardware match IDs and
  never replace a bus ID.
- `HardwareCapture::device_descriptors()` converts the capture into
  `DeviceDescriptor` values for `resolve()`.
- Duplicate `device_id` values, empty device lists, bad timestamps and bad
  IDs are rejected.

## 4. Before real testing

The Surface Book 2 capture must use `capture_kind = real` and contain the
extracted DMI, PCI ID and USB ID values (see `reference-hardware.md`).
Until then only `mock` placeholder captures exist, and they are not
hardware claims.

## 5. Not in this phase

- No live hardware probe binary or sysfs parser.
- No real laptop capture.
- No driver installation or device write.
