# Phase 3 (P3) — Exit Report

Date: 2026-12-28. Owner authorization: ADR-014 approved; P3 scope
authorized. No kernel, bootloader, hypervisor or adapter implementation was
started. No commit or push was made.

## 1. Delivered

### Decisions and configuration

- ADR-015 in `docs/phase-2/architecture-decisions.md`: Ubuntu 26.04.1 LTS
  `x86_64` as reference development environment only; two independent Linux
  profiles; Surface Book 2 as first reference hardware; 16 independent
  untested features.
- `config/reference-environment.json`: Ubuntu 26.04.1 LTS (`amd64`), official
  repository/website, official Linux kernel source, `upstream-linux` and
  `linux-surface` profiles, rules. `core_dependency` is `false`.
- `config/reference-hardware.json`: Surface Book 2 known specs,
  `pending_real_extraction` state with DMI/PCI/USB extraction required, 16
  features, two profiles, claim rule.

### Contracts (OS-neutral, keyed by `os_id`)

| Area | Schema | Rust model | Fixture |
|---|---|---|---|
| Guest profile | `schemas/guest-profile.schema.json` | `guest_profile.rs` | `fixtures/profiles/placeholder-linux-guest.json` |
| Driver adapter and install plan | `schemas/adapter-contract.schema.json` | `adapter.rs` | `fixtures/adapters/placeholder-install-plan.json` |
| Hardware discovery capture | `schemas/hardware-capture.schema.json` | `discovery.rs` | `fixtures/discovery/placeholder-mock-capture.json` |
| Hardware test report | `schemas/hardware-test-report.schema.json` | schema + docs | `fixtures/hardware-tests/placeholder-{upstream,surface}-report.json` |
| UBM boot entry | `schemas/ubm-entry.schema.json` | `ubm.rs` | `fixtures/ubm/placeholder-linux-native-entry.json` |
| Reference environment | `schemas/reference-environment.schema.json` | schema + integration test | `config/reference-environment.json` |
| Reference hardware | `schemas/reference-hardware.schema.json` | schema + integration test | `config/reference-hardware.json` |

Key contract behaviors implemented and tested:

- Guest profile validates against the catalog and host; Windows needs
  UEFI + Secure Boot + vTPM; macOS needs `hvl-hosted`, Apple silicon, and
  refuses above two additional instances; passthrough needs IOMMU and an
  HCD record; guest arch must equal host arch.
- `DriverAdapter` trait defines discover, list_installed, validate_package,
  plan_install, apply_install, rollback. `InstallPlan` requires
  `requires_approval = true`; apply needs a non-empty token and an
  installable resolution. `NotImplementedAdapter` returns
  `NOT_IMPLEMENTED_IN_THIS_BUILD` for every operation.
- `HardwareCapture` validates DMI/platform text, observed hardware IDs,
  unique device ids and RFC 3339 time; converts to `DeviceDescriptor`.
- `BootEntry` validates against the catalog, host capability gates and the
  list of implemented OSes; unbuilt OS is disabled with
  `not_implemented_in_this_build`; no write operation exists.
- CI: `scripts/validate_schemas.py` validates every schema, both new
  configs and all fixture directories; `cargo test --workspace --locked`
  runs unit and integration tests.

### Documents

`docs/phase-3/reference-environment.md`, `reference-hardware.md`,
`guest-profile-contract.md`, `driver-adapter-contract.md`,
`hardware-discovery-and-identification.md`, `hardware-testing-framework.md`,
`ubm-integration-contracts.md`, `hypervisor-comparison.md`, and this
report. `docs/phase-2/implementation-roadmap.md`, `README.md` and
`fixtures/README.md` are updated.

## 2. Checks run

| Check | Result |
|---|---|
| `/tmp/schema-venv/bin/python scripts/validate_schemas.py` | PASS: all schemas and data files valid (exit 0) |
| `cargo test --workspace --locked` | PASS: 89 tests (74 unit, 3 fixtures, 5 OS catalog, 7 Phase 3 contracts), 0 failed (exit 0) |

CI workflow (`.github/workflows/ci.yml`) was not executed on GitHub in this
environment.

## 3. What was not tested / limitations

1. **No real hardware test.** No DMI, PCI ID or USB ID was extracted from a
   Surface Book 2. Only placeholder `mock` captures and reports exist.
2. **All 16 features stay `untested`.** No `supported` or
   `supported_with_limitations` state exists for Surface Book 2. No HCD
   record exists for it.
3. **Ubuntu 26.04.1 LTS environment not installed or tested here** (sandbox
   has no target device, no QEMU/OVMF/xorriso, no EFI firmware). The
   reference environment is recorded configuration only.
4. **linux-surface project was not evaluated.** Its patches and tools were
   not fetched or reviewed. Profile B has no test results.
5. **No kernel, bootloader, hypervisor or driver adapter code.** No UEFI
   binary, no BootNext write, no guest boot, no vTPM 2.0 service, no
   passthrough. `hvl-native` is not implemented.
6. **Schema/contract tests only.** Models prove strict parsing and rule
   enforcement; they do not prove real OS behavior or real hardware.
7. **License and vendor facts** are carried from Phase 2 web sources and
   must be rechecked for each release before legal reliance.
8. **No commit or push.** All work remains uncommitted, waiting for owner
   instruction.

## 4. Recommendations to enter P4

P4 needs separate owner approval. Before P4 coding starts:

1. Provide the real test laptop (Surface Book 2 or the chosen x86_64
   machine) and extract DMI, PCI ID and USB ID into a `capture_kind = real`
   capture under `fixtures/discovery/`.
2. Pin the exact official Linux kernel version and the exact Ubuntu
   26.04.1 LTS image/checksum for P4; record them in the compatibility
   documents.
3. Provide a test environment with `qemu`, `ovmf` and `xorriso` (not
   present in this sandbox) for UBM smoke tests.
4. Confirm the Secure Boot key path (MOK or enrolled key) and the signed
   test UKI approach before any ESP write test.
5. Approve P4 scope explicitly: UBM prototype, UBM config/signature check,
   SDM boot event log, OVMF/QEMU harness, first signed HCD boot record.
6. Keep the read-only default and approval-token rule for every write; no
   support claim before the signed HCD record.

Suggested P4 exit criteria remain those in
`docs/phase-2/implementation-roadmap.md` section 2, P4.
