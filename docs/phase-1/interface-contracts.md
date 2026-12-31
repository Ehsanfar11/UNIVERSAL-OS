# Phase 1 — Interface Contracts

Status: draft 1 (2026-12-28).
Rules: every contract is versioned (`schema_version`). Requests and replies
are JSON documents. Untrusted fields are validated before use. Errors use one
error model.

## 1. Common rules

- All identifiers: lowercase ASCII, `^[a-z0-9][a-z0-9._-]{0,63}$`.
- All hardware IDs: normalized lowercase hexadecimal without `0x` prefix.
- All contracts are read-only unless the operation name starts with
  `apply` or `commit`.
- `apply` / `commit` operations require `approval_token` from the user and
  write an audit record through SPM-Sec.
- Unknown fields are rejected in manifests and records (strict parsing), to
  catch typos in untrusted input.

## 2. Error model

```json
{
  "schema_version": 1,
  "ok": false,
  "error": {
    "code": "INVALID_HARDWARE_ID",
    "message": "pci vendor id must be 4 hex digits",
    "component": "uhdm",
    "field": "hardware_ids[0].vendor"
  }
}
```

Error codes: `INVALID_ARGUMENT`, `INVALID_HARDWARE_ID`, `UNSUPPORTED_SCHEMA`,
`NOT_FOUND`, `PERMISSION_DENIED`, `APPROVAL_REQUIRED`, `CAPABILITY_MISSING`,
`SIGNATURE_INVALID`, `INTERNAL`.

## 3. Component contracts

Signatures are shown as language-neutral operations. `->` is the reply.

### 3.1 UHDM

```
uhdm.discover(filter?)             -> DeviceRecord[]
uhdm.resolve(device_id, os_target) -> Resolution
uhdm.plan_install(package_id, device_id, os_target) -> InstallPlan
uhdm.apply_install(plan_id, approval_token) -> InstallResult
uhdm.rollback(change_id)           -> RollbackResult
```

- `resolve` is pure: same inputs give the same output. It reads the HCD
  through its contract.
- `plan_install` is read-only. It lists files, firmware, dependencies and
  required privileges. `apply_install` is the only write step.
- `InstallPlan` must include the `Resolution` state and every blocking reason.

### 3.2 UBM (Boot Manager)

```
ubm.list_entries()                 -> BootEntry[]
ubm.validate_entry(entry_id)       -> ValidationReport
ubm.set_next(entry_id, approval_token) -> Ok
ubm.recovery_entries()             -> BootEntry[]
```

`BootEntry`: `{ id, os_id, mode: "native" | "instant", bootloader_ref,
config_path, priority, validated }`.
UBM read operations never write the ESP or partition table.

### 3.3 HVL (Hypervisor Layer)

```
hvl.probe()                        -> VirtualizationCapability
hvl.start_guest(os_id, profile_id, approval_token) -> GuestHandle
hvl.stop_guest(handle)             -> Ok
hvl.passthrough_plan(device_id, os_id) -> PassthroughPlan
```

`VirtualizationCapability`: `{ cpu_virt: "intel_vtx" | "amd_svm" | "none",
iommu: bool, passthrough_allowed: bool, reasons: string[] }`.
`passthrough_allowed` is true only when the CPU flag exists, IOMMU is active
and an HCD record for the device exists.

### 3.4 OEM (OS Environment Manager)

```
oem.list_os()                      -> OsDescriptor[]
oem.get_os(os_id)                  -> OsDescriptor
```

`OsDescriptor`: `{ os_id, name, kernel_family, kernel_versions[],
architectures[], source_root }`. Values come from the OS inventory only.

### 3.5 SPM (Storage & Partition Manager)

```
spm.inspect_disks()                -> DiskRecord[]     (read-only)
spm.plan_partition(change_request) -> PartitionPlan    (read-only)
spm.apply_partition(plan_id, approval_token) -> ChangeResult
```

Every `PartitionPlan` contains a backup plan and a rollback plan. Without
`approval_token`, `apply_partition` returns `APPROVAL_REQUIRED`.

### 3.6 SPM-Sec (Security & Permissions)

```
sec.verify_signature(artifact, signature) -> SignatureVerdict
sec.authorize(subject, action, resource)  -> AuthzDecision
sec.audit(record)                          -> Ok
```

### 3.7 URM (Update & Recovery Manager)

```
urm.create_recovery_point(scope)   -> RecoveryPoint
urm.rollback(point_id, approval_token) -> RollbackResult
urm.check_updates(component_id)    -> UpdateCandidate[]
```

Update candidates must pass signature verification and the HCD regression
gate before install.

### 3.8 HCD (Hardware Compatibility Database)

```
hcd.query(device_hardware_key, os_target, kernel_version) -> TestRecord[]
hcd.record(TestRecord)             -> Ok
```

HCD records are append-only. A record without signer identity is refused.

### 3.9 SDM (Diagnostics & Monitoring)

```
sdm.report(event)                  -> Ok
sdm.boot_failures()                -> BootFailure[]
```

Read-only for callers. SDM accepts events from all components.

### 3.10 UIF (Input Framework)

```
uif.list_devices()                 -> InputDevice[]
uif.configure(device_id, profile)  -> ConfigurationResult
```

UIF reports capabilities exactly as the device declares them. Missing
capability (for example pressure) is reported as absent, never assumed.

## 4. Versioning

- Contract version is an integer `schema_version`, starting at 1.
- A reader rejects a newer major schema with `UNSUPPORTED_SCHEMA`.
- New optional fields increment the minor part in the doc, not the integer.
