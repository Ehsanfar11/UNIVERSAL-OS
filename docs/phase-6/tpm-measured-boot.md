# Phase 6 — TPM 2.0 and Measured Boot (Virtual TPM, Isolated Environment)

Date: 2026-12-29. Environment: QEMU 8.2.2 + OVMF 2024.02 (TCG) + `swtpm`
0.7.3 virtual TPM 2.0 (`swtpm` and `tpm2-tools` 5.6 from Ubuntu 24.04
packages, extracted to `/tmp/qroot` without root). **This is a software TPM
emulator. It is not hardware TPM validation and not remote attestation.**

## 1. What is implemented

UBM (`ubm/src/bin/ubm.rs`, build `ubm-p6-2`) locates
`EFI_TCG2_PROTOCOL` with `LocateProtocol` and measures boot components with
`HashLogExtendEvent` (hash + PCR extend + TCG2 event log). Production builds
require the TPM (`tpm_policy=required`); see section 3 and the Phase 6.2
remediation below:

| Measurement (`label`) | Data | When |
|---|---|---|
| `ubm_policy` | `build=ubm-p6-2 secureboot=.. setupmode=.. trusted_keys=<n> min_serial=<n> tpm_policy=required` | start of UBM |
| `ubm_image` | bytes of the running UBM image, whose path is resolved from `EFI_LOADED_IMAGE_PROTOCOL` (no fixed `/EFI/BOOT/BOOTX64.EFI`); read into a bounded dynamic pool buffer | start of UBM |
| `manifest` | exact canonical manifest bytes used for the decision | after signature verification |
| `uki` | exact verified UKI buffer passed to `LoadImage` | immediately before `LoadImage` |

- PCR used: **PCR 8** (OS-defined; PCR 0–7 are used by firmware).
- Event type: `EV_IPL` (0x0D); EFI_TCG2_EVENT packed per UEFI spec
  (`HeaderSize=14`, `HeaderVersion=1`).
- Each measurement prints an event log line and appends it to the hash chain:
  `UBM: measure pcr=8 label=<l> sha256=<hex> result=OK|FAIL`
  and `UOS_BOOT_EVENT ... event=measure pcr=8 label=<l> sha256=<hex> result=...`.
- Expected PCR value: `PCR_i = SHA-256(PCR_{i-1} || digest_i)` starting from
  32 zero bytes.
- Production TPM policy is **required**: without a TPM UBM logs
  `UBM: tpm status=ABSENT pcr=8 policy=fail_closed tpm_policy=required` and
  fails closed with `E_TPM_REQUIRED_ABSENT`; a non-success
  `HashLogExtendEvent` fails closed inside UBM with `E_TPM_MEASURE_FAILED`.
  An explicit test-only Cargo feature `dev-optional-tpm` restores the old
  log-and-continue behaviour (`policy=continue_unmeasured tpm_policy=optional`,
  `measure ... result=SKIPPED reason=TPM_ABSENT`) for isolated QEMU controls.
  Measurements are recorded, **not sealed**; remote attestation is still not
  implemented.

## 2. PCR read-back and event-log reconciliation

The first-phase guest `/sbin/init` (busybox diagnostic userspace) and the
Ubuntu base guest `/init` read the kernel sysfs PCR value and print it:

```text
LINUX_TPM: pcr8=<64 hex digits>
```

The harness (`scripts/phase6_integrated_security.py`) recomputes the PCR from
the `measure ... result=OK` event ledger and compares it with the guest value.

Scenario `p6_01_tpm_valid_pcr_match` (valid signed chain, TPM present):
4 measured events (`ubm_policy`, `ubm_image`, `manifest`, `uki`), recomputed
PCR 8 equals the guest PCR 8 value. Scenario
`p6_02_changed_uki_changes_pcr` (different signed UKI with an extra command
line argument) uses the same flow and produces a different PCR 8 value. The
exact values for the latest run are in
`docs/phase-6/evidence/phase6-security-report.json`
(`scenarios[].actual.tpm.expected_pcr8` / `actual_pcr8`).

The harness also does a negative check: changing one digest in the parsed
event ledger makes the recomputed PCR not match the recorded PCR.

## 3. Failure / absence scenarios

| Scenario | Result |
|---|---|
| `p6_03_tpm_absent_required` — production build, no `-tpmdev` | `UBM: tpm status=ABSENT pcr=8 policy=fail_closed tpm_policy=required`; UBM fails closed itself with `reason=E_TPM_REQUIRED_ABSENT` before manifest/entry processing; no userspace |
| `p6_03b_optional_tpm_absent_control` — explicit `dev-optional-tpm` build, no `-tpmdev` | `policy=continue_unmeasured tpm_policy=optional`, all `measure ... SKIPPED reason=TPM_ABSENT`, guest prints `LINUX_TPM: pcr8=UNAVAILABLE`, valid chain boots to userspace |
| `p6_04_tpm_failure_injection` — production build, swtpm killed after `UBM: start` appears on serial | TPM was `PRESENT`; after a `PCR_Extend` fails (`result=FAIL tcg2_status=...`), UBM fails closed itself with `reason=E_TPM_MEASURE_FAILED stage=measure` before entry validation or `LoadImage`; UKI is not started; no panic, no hang; `LOAD_IMAGE_FAILED` never appears |
| `p6_16_self_image_unavailable` — explicit `dev-self-image-fail` fault-injection build | Self-image read fails; UBM logs `reason=E_SELF_IMAGE_UNAVAILABLE` and fails closed before manifest/entry processing |
| PCR mismatch (verifier negative test) | tampered ledger detected: recomputed PCR != recorded PCR |
| Tap `p6_01` / `p6_02` TPM present, Secure Boot on | 4 `result=OK` measurements, PCR match |

**Phase 6.1 audit correction (2026-12-30):** UBM had no explicit
required/optional TPM policy and did not itself fail closed on TPM absence
or on a failed measurement. In the old `p6_04`, UBM continued until
`LoadImage` failed (`reason=LOAD_IMAGE_FAILED`); recovery came from firmware
`LoadImage`, not a UBM policy. That was blocker **F-01** in
[`pre-usb-security-and-release-audit.md`](pre-usb-security-and-release-audit.md).

**Phase 6.2 remediation (build `ubm-p6-2`):** production builds now require
the TPM and fail closed in UBM for TPM absence (`E_TPM_REQUIRED_ABSENT`), a
failed `HashLogExtendEvent` (`E_TPM_MEASURE_FAILED`), and self-image
unavailability (`E_SELF_IMAGE_UNAVAILABLE`). The old continue path exists
only in the explicit `dev-optional-tpm` test build. The harness still kills
swtpm after the UBM banner so the failure happens mid-operation. See the
audit remediation section and the regenerated evidence logs.

## 4. Secure Boot vs Measured Boot vs Remote Attestation

| Concept | Question answered | Mechanism here | Status |
|---|---|---|---|
| **Secure Boot** | "May this code run?" | Firmware verifies PE signatures of UBM and UKI against `db`; rejects unsigned/bad/untrusted images (`EFI_ACCESS_DENIED`) | passed in OVMF |
| **Measured Boot** | "What code ran?" | UBM extends TPM 2.0 PCR 8 with the hashes of policy, UBM image, manifest and UKI; records an event ledger | passed with virtual TPM (`swtpm`) |
| **Remote Attestation** | "Can a remote party verify what ran?" | TPM quote (PCR selection + nonce signed by AK), event log replay, verifier policy | **not implemented / untested** |

Measured boot does not block boot; it records evidence. Secure Boot blocks
untrusted code. Remote attestation is a separate protocol that needs an
attestation key, a nonce and a verifier, and a real hardware TPM.

## 5. Limits

- `swtpm` is software; no hardware TPM 2.0 (Surface Book 2) was exercised.
- PCR 8 is extended by UBM directly; firmware pre-OS measurements (PCR 0–7,
  PCR 4 boot manager measurements) were not parsed or verified by the harness.
- The TCG2 firmware event log is generated by OVMF, but the harness verifies
  the UBM-ledger + guest PCR read-back, not a dump of the OVMF TCG2 log.
- No sealing / unsealing (e.g. LUKS/TPM keys) and no TPM NV counter.
- TCG2 event header must match the packed UEFI layout; this was verified in
  OVMF 2024.02 only.
- TPM failure injection covers a killed `swtpm` during UBM measurements
  (observed: `PRESENT` → OK → FAIL → fail-closed recovery). A TPM that
  returns garbage or a different TCG2 status code was not separately tested.
- Virtual TPM results must never be reported as hardware TPM validation.
