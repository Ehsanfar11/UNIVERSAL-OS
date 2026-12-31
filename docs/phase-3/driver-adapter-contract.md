# Phase 3 — Driver Adapter Contract

Status: draft 1 (2026-12-28). Contract, plan schema and trait definition
only: no OS adapter implementation is built.

- Schema: `schemas/adapter-contract.schema.json`
- Rust trait and types: `crates/uhdm-model/src/adapter.rs`
- Fixture: `fixtures/adapters/placeholder-install-plan.json`

## 1. Common operations

```text
adapter.discover()                              -> DeviceDescriptor[]   (read-only)
adapter.list_installed(os_context)              -> InstalledDriver[]
adapter.validate_package(manifest)              -> PackageCheck
adapter.plan_install(package_id, device_id, os) -> InstallPlan
adapter.apply_install(plan_id, approval_token)  -> InstallResult
adapter.rollback(change_id)                     -> RollbackResult
```

Trait `DriverAdapter` carries `adapter_id()` and `os_id()`. Every adapter
is one OS only and refuses packages whose target does not match its own
`os_id + kernel_family + abi`.

## 2. Rules

1. Read-only by default. Only `apply_install` is a write, and it requires a
   non-empty `approval_token` plus an SPM-Sec audit record.
2. `plan_install` is read-only. The plan includes the full `Resolution`
   state, every blocking reason, required firmware, dependencies and steps.
3. A plan with `resolution.installable = false` must be refused at apply
   time (`CAPABILITY_MISSING`).
4. Verify package signature and artifact hashes before install. Unsigned
   or untrusted packages resolve to `blocked_by_firmware_or_platform`.
5. Missing required firmware is `firmware_required`; never install
   unverified firmware silently.
6. Adapters hand results to HCD/SDM and never mark `supported` themselves.
7. No adapter parses another OS's driver format. A Linux `.ko` is never an
   Android driver, and the reverse.

## 3. Error codes

`INVALID_ARGUMENT`, `INVALID_HARDWARE_ID`, `UNSUPPORTED_SCHEMA`,
`NOT_FOUND`, `PERMISSION_DENIED`, `APPROVAL_REQUIRED`,
`CAPABILITY_MISSING`, `SIGNATURE_INVALID`, `NOT_IMPLEMENTED_IN_THIS_BUILD`,
`INTERNAL`.

## 4. Not-built OSes

`NotImplementedAdapter` is the fail-closed placeholder for an OS that is not
in the build. Every operation returns `NOT_IMPLEMENTED_IN_THIS_BUILD` with
the message `not implemented in this build for os_id '<id>'`. This keeps the
ADR-014 rule: an unbuilt OS is refused explicitly, never hidden and never
marked supported. Linux is the first adapter to implement in P4/P5; the
other three use this placeholder until their stages.

## 5. Install plan schema

Root object of `schemas/adapter-contract.schema.json`:

`plan_id`, `os_id`, `adapter_id`, `package_id`, `device_id`, `resolution`,
`steps[]` (`step_id`, `action`, `target`, `write`), `firmware_required[]`,
`requires_approval` (must be `true`).

`resolution` uses the eight compatibility states and the existing observed
hardware ID shapes. Common reply shapes (`installed_driver`,
`package_check`, `install_result`, `rollback_result`) are defined in the
schema `$defs`.

## 6. Not in this phase

- No Linux, Windows, Android or macOS adapter binary.
- No driver install, firmware write or rollback execution.
- No claim of support for any driver package or device.
