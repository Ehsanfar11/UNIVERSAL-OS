# Phase 1 — Unit and Integration Test Strategy

Status: draft 1 (2026-12-28).

## 1. Unit tests (this phase)

Location: `crates/uhdm-model/src/*.rs`, run with `cargo test -p uhdm-model`.

Covered:

1. **Hardware ID parsing and validation** — accepted forms; rejected forms
   (uppercase hex, wrong length, `0x` prefix, half subsystem pair, BCD range
   with `min > max`, empty rule, bad ACPI ID characters).
2. **Kernel version constraints** — numeric compare (`6.10.0 > 6.9.0`),
   each operator, comma lists, malformed versions and expressions rejected.
3. **Matching and specificity** — wildcard vs specific rule, PCI class
   fallback, subsystem pair, USB BCD range, ACPI `hid` + `cid`, wrong bus,
   missing observed field.
4. **Resolver** — one test per compatibility state, plus checks for:
   - precedence (blocked beats unsupported, unsupported beats firmware,
     firmware beats proprietary, proprietary beats untested, untested beats
     supported),
   - deterministic tie-break between two matching drivers,
   - OS / kernel / arch / ABI filtering by OS context,
   - signature trust with Secure Boot on and off,
   - exact HCD record requirements (wrong kernel or driver version does not
     count as tested).
5. **Schema fixtures** — every JSON fixture parses into the strict model
   (unknown fields rejected).

## 2. Test data rules

- Fixtures use `placeholder-*` identities. They are not real OSes or real
  drivers. No fixture may be used as a compatibility claim.
- HCD fixtures carry a `signer_id`; records without it fail to parse.

## 3. Integration tests (later phases)

1. **Schema validation in CI** — validate all manifests and HCD records
   with a JSON Schema validator against `schemas/*.schema.json`.
2. **Mock discovery** — replay captured `sysfs`/`/proc`/PCI/ACPI dumps from
   laptops. No real hardware needed. Check that discovery output matches the
   captured device list and that parser errors fail closed.
3. **QEMU smoke tests** — boot UBM with two fake OS entries in Native and
   Instant mode. Use only when `qemu` and `xorriso` exist. Fake entries are
   test stubs, not OS implementations.
4. **Hypervisor capability tests** — probe inside QEMU with and without
   VT-x/AMD-V and IOMMU; check that Instant Mode disables itself with a clear
   diagnostic when capability is missing.
5. **Read-only guarantee tests** — run `spm.inspect_disks` and
   `uhdm.discover` on a test image; verify no writes (no timestamp or block
   change).
6. **Real hardware test records** — every `supported` claim needs a signed
   HCD record from a real laptop. Target: Surface Book 2 first, after the OS
   identities are known. Never before validation.
