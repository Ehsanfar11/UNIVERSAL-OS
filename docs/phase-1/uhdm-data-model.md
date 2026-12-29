# Phase 1 — UHDM Compatibility Data Model

Status: draft 1 (2026-12-28).
Reference implementation: `crates/uhdm-model` (Rust).
Schemas: `schemas/driver-package.schema.json`, `schemas/hcd-record.schema.json`.

## 1. Entities

| Entity | Meaning | Owner |
|---|---|---|
| `HardwareId` | A bus-specific hardware identifier or match rule | Discovery / manifest |
| `DeviceDescriptor` | One detected hardware device with its observed IDs | UHDM discovery |
| `OsContext` | Target OS, kernel family, kernel version, architecture, ABI | OEM |
| `DriverManifest` | Driver package metadata | Driver repository |
| `HcdRecord` | One test record for a laptop configuration | HCD |
| `Policy` | Secure Boot state, signature rule, trusted keys | SPM-Sec |
| `Resolution` | Compatibility state plus reasons and evidence | UHDM resolver |

## 2. Hardware identifiers

Every ID has a `bus` field. Variants and required fields:

| Bus | Fields | Match rule fields | Specificity |
|---|---|---|---|
| `pci`, `pcie` | `vendor`, `device` (4 hex), optional `class` (4 hex), `subsystem_vendor` + `subsystem_device` (pair) | same; `None` = wildcard | vendor+device = 2, subsystem pair = +2, class = +1 |
| `usb`, `usb_c`, `bluetooth_hid` | `vendor`, `product` (4 hex), optional `bcd_device` (4 hex) | `vendor`, `product` required; optional `bcd_device_min`/`bcd_device_max` | base 2, range = +1 |
| `acpi`, `i2c_hid`, `spi_hid` | `hid`, optional `cid` (uppercase ACPI IDs, 4-16 chars) | `hid` required, optional `cid` | base 2, cid = +1 |
| `ps2` | `pnp_id` (4-16 chars) | exact | 2 |
| `platform` | `modalias` (`a-z0-9:_.-`, 1-128 chars) | exact | 2 |

Rules:

- All hex fields are lowercase, no `0x`, exact length. Other forms are
  rejected (fail closed).
- A PCI rule must have both `vendor` and `device`, or `class` alone.
  Subsystem fields must appear as a pair and need `vendor` + `device`.
- A USB rule must have both `vendor` and `product`. A BCD range must have
  both `min` and `max` with `min <= max`.
- An observed device carries full IDs (no wildcard). A rule with a field set
  never matches an observed ID that lacks that field.
- Hardware IDs in a manifest must contain at least one matching constraint.

## 3. Driver manifest (driver package metadata)

Required top-level fields (`schema_version` = 1):

| Field | Purpose |
|---|---|
| `driver_id`, `version` | Identity (semver `major.minor.patch`) |
| `target` | `os_id`, `kernel_family`, `abi`, `architectures[]`, `kernel_versions[]` |
| `hardware_ids[]` | Rules for devices this driver targets |
| `dependencies[]` | Other drivers: `driver_id`, `version` constraint |
| `firmware[]` | `name`, `required`, `bundled`, optional `version_min`, optional `license` |
| `license` | `spdx`, `provenance {type, source}`, `redistributable` |
| `signature` | `scheme` (`ed25519`, `ecdsa_p256`, `x509`, `none`), `key_id`, `value` |
| `limitations[]` | `code`, `description`, optional `applies_to` (HardwareId rule) |
| `artifacts[]` | `path`, `sha256` (64 hex), `size_bytes` |

Provenance types: `upstream`, `vendor`, `independent`.

`kernel_versions[]` are constraint expressions. A candidate matches when
**one** expression is true. Grammar:

```
list      = expr ("," expr)*
expr      = comparator ("," comparator)*
comparator = (">=" | "<=" | ">" | "<" | "=") version
version   = number "." number "." number
```

Versions are compared as numeric triples. Example: `">= 5.15.0, < 6.9.0"`.
The kernel version itself must be a strict numeric triple.

## 4. Compatibility states

The eight states are defined below. Higher rows take precedence when
several conditions are true at the same time. All applicable conditions are
still listed in `Resolution.reasons`.

| Precedence | State | Condition (after a candidate is selected) | Installable by default |
|---|---|---|---|
| 1 | `blocked_by_firmware_or_platform` | Secure Boot or signature policy refuses the driver (unsigned or untrusted key), or an HCD test result is `blocked` | No |
| 2 | `unsupported` | HCD test result is `failed` or `unsupported` for this device, OS, kernel and driver version | No |
| 3 | `firmware_required` | A `required`, non-bundled firmware entry is not in the firmware inventory | No |
| 4 | `proprietary_driver_required` | The driver's license is not redistributable (`redistributable = false`) | Yes, with approval |
| 5 | `untested` | No HCD `passed` record exists for the exact device ID, OS, kernel version, driver ID and driver version | No |
| 6 | `supported_with_limitations` | Tested, and at least one limitation applies to this device | Yes |
| 7 | `supported` | Tested and no limitation applies | Yes |
| 8 | `detected_driver_missing` | No manifest matches device, OS, arch, ABI and kernel (precedes all rows above) | No |

Notes:

- `detected_driver_missing` is decided before a candidate exists, so it is
  checked first in the algorithm.
- A `signature` with `scheme = none` is untrusted. It is only accepted when
  the policy has `secure_boot = false` and `require_signature = false`.
- `untested` and `unsupported` are different: no data versus negative data.
- States never claim support from a vendor name or from "same hardware
  class". Only an exact HCD record produces `supported` or
  `supported_with_limitations`.

## 5. Resolution algorithm

Inputs: `OsContext`, `DeviceDescriptor`, list of `DriverManifest`, list of
`HcdRecord`, firmware inventory (names), `Policy`.

1. Validate inputs and manifests. Any invalid manifest returns an error
   (fail closed).
2. Keep manifests where `target.os_id`, `target.kernel_family`,
   `target.abi` equal the OS context, `architectures` contains the OS
   architecture, and at least one `kernel_versions` expression accepts the
   kernel version.
3. For each remaining manifest, find the matching `hardware_ids[]` rule with
   the highest specificity against any observed ID in the device.
4. If no manifest matches: return `detected_driver_missing`.
5. Keep only candidates at the maximum specificity. Sort by driver version
   (newest first), then `driver_id` (ascending). The first entry is the best
   candidate.
6. Split the top group into signature-passing and signature-blocked
   candidates. If all are blocked, return `blocked_by_firmware_or_platform`.
   If some pass, use the best of the passing group.
7. Look up HCD tests: `os_id`, `kernel_family`, `kernel_version` equal;
   `driver_id` and driver `version` equal; `hardware_id` equal to one of the
   device's observed IDs.
8. Apply the state table in precedence order. Collect every applicable
   reason. Set `installable` from the table.

Tie-breaking is deterministic. The resolver is a pure function.

## 6. HCD record schema

A record describes one tested laptop configuration:

- `record_id`, `tested_at` (RFC 3339), `tester { name, signer_id }`
- `platform`: `manufacturer`, `model`, `cpu`, `chipset`, `bios_version`,
  `gpu[]`, `storage[]`, `network[]`, `audio[]`, `touchscreen[]`,
  `touchpad[]`, `stylus[]`, `firmware[]`
- `os`: `os_id`, `kernel_family`, `kernel_version`
- `tests[]`: `driver_id`, `driver_version`, `hardware_id`, `result`
  (`passed`, `failed`, `blocked`, `unsupported`), `notes`,
  `limitations_observed[]`

A record without `tester.signer_id` is invalid. HCD is append-only.

## 7. Example (not a real OS)

```json
{
  "schema_version": 1,
  "driver_id": "example-device-driver",
  "version": "1.0.0",
  "target": {
    "os_id": "placeholder-os",
    "kernel_family": "placeholder-kernel",
    "abi": "placeholder-abi",
    "architectures": ["x86_64"],
    "kernel_versions": [">= 6.0.0, < 7.0.0"]
  }
}
```

Fixtures live under `fixtures/`. They are schema and resolver test data
only. They do not identify a real operating system or a real driver.
