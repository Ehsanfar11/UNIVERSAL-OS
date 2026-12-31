# Phase 3 — Hardware Testing Framework

Status: draft 1 (2026-12-28). Framework, schema and placeholder reports
only: no hardware test has run.

- Schema: `schemas/hardware-test-report.schema.json`
- Placeholder reports:
  - `fixtures/hardware-tests/placeholder-upstream-report.json`
  - `fixtures/hardware-tests/placeholder-surface-report.json`
- Profiles and features: `config/reference-environment.json`,
  `config/reference-hardware.json`

## 1. Report rules

One report is one profile on one reference device at one timestamp:

- `profile` is `upstream-linux` or `linux-surface`. Profiles never share a
  report. Mixed kernel results are invalid.
- `environment_ref` points to the reference environment id
  (`ubuntu-26.04.1-lts-x86_64`).
- `os_id`, `kernel_family` and `kernel_version` identify the exact OS and
  kernel. A kernel version must be three numeric parts (`major.minor.patch`).
- `tester` includes `name` and `signer_id`.
- `results[]` has one item per tested feature:
  `feature`, `result`, optional `evidence_ref`, `limitations_observed`,
  `notes`.
- Each feature gets an independent result: `passed`, `failed`, `blocked`,
  `unsupported` or `untested`. One passing feature never implies another.
- No duplicate feature items in one report; every feature not yet tested
  stays `untested` (or is absent, which also means untested).
- A report is **not** an HCD record. It documents raw test work. Only a
  signed HCD record with exact hardware ID, OS, kernel, driver and driver
  version changes a compatibility state (ADR-012).

## 2. Test matrix (16 independent features)

| Feature | Device class | Test focus | Evidence to keep |
|---|---|---|---|
| UEFI Boot | `uefi` | Firmware mode, Secure Boot state, boot entry selection | firmware settings and boot log |
| NVMe | `storage` | Controller detection, namespace visibility, non-destructive I/O check | PCI ID and kernel log |
| Intel GPU | `gpu` | Driver binding, display output, basic render | PCI ID, driver name/version, display state |
| NVIDIA GPU | `gpu` | Device detection, driver state (upstream or proprietary), limitations | PCI ID, driver name/version |
| Wi-Fi | `network` | Interface detection, firmware presence, scan and association with a test network | PCI/USB ID, firmware version, result |
| Bluetooth | `bluetooth` | Controller detection, firmware, adapter state | USB/PCI ID, firmware version |
| Audio | `audio` | Output and input device detection, playback and capture with a test source | device IDs, mixer state |
| USB | `usb` | Port enumeration and device attach/detach | USB IDs and port map |
| Touchscreen | `touchscreen` | Touch events, coordinates, multi-touch | ACPI/I2C-HID/SPI-HID ID, event log |
| Stylus | `stylus` | Pen events as the device declares them; pressure only if declared | HID/ACPI ID, event log |
| Touchpad | `touchpad` | Pointer motion, buttons, gestures | device ID, event log |
| Keyboard | `keyboard` | Key input, detachable keyboard attach/detach | device ID, event log |
| Battery Management | `battery` | Charge level, AC/battery switch, charge limits | sysfs/power report |
| Sleep / Resume | `battery` or `other` | Suspend, resume, wake source, failures | kernel log, failure codes |
| Display Detachment | `display` | Detach/attach, screen switch, input handoff | display and input state before/after |
| Thermal Management | `thermal` | Sensor readings, throttling, fan/power behavior | sensor dump, throttling log |

## 3. Procedure

1. Verify the device capture is `capture_kind = real` and all DMI, PCI ID
   and USB ID values are recorded.
2. Select one profile (`upstream-linux` or `linux-surface`) and record its
   kernel and patch/tool versions.
3. Run each feature separately and record its result immediately.
4. Save the report under `fixtures/hardware-tests/`; CI validates the
   schema.
5. For any `passed` feature on a concrete driver, submit a separate signed
   HCD record under `fixtures/hcd/` with exact hardware IDs, OS, kernel,
   driver and driver version. Without it the state stays `untested`.

## 4. Current status

All fixtures are placeholder reports with `hardware_ref = placeholder-laptop`
and every listed result `untested`. No Surface Book 2 test report exists.
