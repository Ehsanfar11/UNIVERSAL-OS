# Phase 1 — Architecture Specification

Status: draft 1 (2026-12-28). OS-specific values are pending OS inventory.
The four operating systems are not yet identified (see
[OS inventory](../phase-0-os-inventory.md)). This specification is
OS-neutral by design.

## 1. Scope

Universal OS is a platform layer with four independent, bootable operating
systems and two execution modes:

- **Native Mode**: an OS runs directly on the hardware.
- **Instant Mode**: an OS runs as a guest in a managed virtual machine.

The platform layer never replaces the OS kernels. Each OS keeps its own
kernel, drivers and release cycle.

## 2. Component map

| # | Component | Short name | Responsibility | Mode |
|---|---|---|---|---|
| 1 | Universal Boot Manager | UBM | Detect OSes, manage entries, validate configs, recovery entries | Pre-OS |
| 2 | Hypervisor Layer | HVL | Detect VT-x/AMD-V and IOMMU, run Instant Mode guests | Both |
| 3 | OS Environment Manager | OEM | Registry of the four OSes, images, per-OS launch profiles | Both |
| 4 | Storage & Partition Manager | SPM | Read-only disk inspection, partition plans, guarded changes | Both |
| 5 | Universal Hardware & Driver Manager | UHDM | Discover hardware, resolve and install drivers | Native |
| 6 | Universal Input Framework | UIF | Unified input devices (touch, pen, keyboard, mouse) | Native |
| 7 | Security & Permissions Manager | SPM-Sec | Policy, signatures, audit log, least privilege | Both |
| 8 | Update & Recovery Manager | URM | Updates, rollback, recovery points | Both |
| 9 | Hardware Compatibility Database | HCD | Tested hardware/OS/driver records | Both |
| 10 | System Diagnostics & Monitoring | SDM | Health, logs, boot-failure reports | Both |

Trust boundary: firmware output, ACPI tables, USB descriptors, PCI config
space, driver manifests and HCD records are **untrusted input** until
validated by a parser.

## 3. Dependency rules

- UHDM depends on: HCD, SPM-Sec, SDM. It does not parse OS-specific driver
  formats directly; each OS backend is an adapter.
- UIF depends on: UHDM (device discovery), SPM-Sec.
- UBM depends on: OEM (entry list), SPM (read-only partition inspection),
  URM (recovery entries), SDM (boot diagnostics). UBM never writes disks
  without approval.
- HVL depends on: OEM (guest profiles), SPM-Sec (isolation policy).
- URM depends on: SPM (backups), SPM-Sec (signed updates), HCD (regression
  gate).
- SDM is read-only to all components. Every component may emit records to it.
- Components do not call each other's internal functions. All calls use the
  versioned contracts in [interface-contracts.md](interface-contracts.md).

## 4. Two-mode model

### Native Mode

1. Firmware starts UBM.
2. UBM shows the OS entries. Each OS entry is `native:<os-id>`.
3. UBM validates the entry, then chainloads the OS bootloader.
4. In the OS, UHDM and UIF run as OS-native services that use the adapters
   for that OS.

### Instant Mode

1. UBM shows the OS entries. Each entry is `instant:<os-id>` with a guest
   profile from OEM.
2. UBM starts HVL with an isolated guest configuration (vCPU, memory,
   storage, network, display).
3. HVL reports virtualization capability. If VT-x/AMD-V is missing, the
   entry is disabled with a diagnostic. If IOMMU is missing, passthrough
   stays off.
4. Hardware passthrough (GPU, USB, audio, touchscreen) is off unless a
   matching HCD test record exists for the exact platform. Until then the
   guest gets emulated virtual devices only.

## 5. Module layout (planned)

```
crates/            Rust services (new code, safe parsers)
  uhdm-model/      Data model, matching and state rules (this phase)
drivers/           C drivers and OS adapters (later phases)
boot/              Boot code and assembly (later phases)
schemas/           JSON Schema contracts
docs/              Specifications
fixtures/          Test data
```

Language rule (from the master prompt): Rust for new services and parsers,
C for kernel interfaces and existing driver ecosystems, assembly for boot
and low-level CPU work. Mature components are not rewritten just to change
language.

## 6. Hard invariants

1. No disk write, format, resize or delete without an explicit approval
   token from the user; default is read-only.
2. No compatibility claim without an HCD test record for that hardware,
   OS, kernel and driver version.
3. No OS name, kernel or architecture is invented. They come from the
   OS inventory.
4. Drivers are never shared between OSes or kernel families unless an HCD
   record proves it for that exact combination.
5. Every unsafe parser input fails closed (error, not guess).
