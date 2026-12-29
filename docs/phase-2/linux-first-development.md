# Phase 2 — Linux-First Development on a Shared OS-Neutral Core

Status: draft 1 (2026-12-28). Design decision ADR-014. Design only: no
kernel, bootloader, hypervisor or adapter code is approved or started by
this document.

## 1. Decision

Linux (`x86_64` first) is the first operational development path for both
Native Mode and Instant Mode. The other three OSes (Windows, Android,
macOS) keep their official identities and plans. They are added later by
supplying OS-specific pieces behind the existing common contracts, without
rewriting the shared core.

Machine-readable record: `config/os-catalog.json` field
`development_order` = `["linux", "windows", "android", "macos"]`. The
first id is the reference OS (`OsCatalog::reference_os()`).

This is a scheduling decision. It does not change OS independence,
licenses, the compatibility-state rules or the rule that no hardware is
`supported` without a signed HCD record.

## 2. Why Linux first

| Reason | Detail |
|---|---|
| Open source and open license | Kernel and boot tools come from official repositories; GPL-2.0 with syscall note. No license gate like Windows or macOS. |
| Signed UEFI boot path exists | UKI or shim + bootloader keeps Secure Boot on. UBM only selects and chainloads. |
| Virtualization is ready | Linux guest with virtio block, net, display and input is the smallest complete Instant Mode target. |
| Driver model is open | Kernel modules (`.ko`) and firmware files can be tested in QEMU/OVMF before real hardware. |
| Lowest risk for the first end-to-end run | UBM, HVL, UHDM adapter, HCD and SDM can be proven together on one OS, then reused. |

## 3. What is built once (the shared core)

These parts are OS-neutral and contain no Linux-only concept. They are
built in P3–P5 and are reused by every later OS.

| Core part | OS-neutral contract |
|---|---|
| OS catalog | Four official ids, kernel family, ABI, architecture, modes, `development_order` |
| UBM entry model | `os_id`, `mode`, `boot_strategy`, `loader_path`, `profile_ref`; strategies `chainload_signed`, `set_boot_next`, `none` are all defined now |
| UBM validation | Entry must match the catalog; blocked or not-built OS is disabled with a reason |
| HVL lifecycle | `probe`, `validate_profile`, `start_guest`, `stop_guest`, `snapshot`; backend field `hvl-native` or `hvl-hosted` |
| Guest profile | Strict JSON keyed by `os_id`; architecture must equal host; `passthrough` empty by default |
| UHDM resolver | Pure function over `OsContext`; exact `os_id + kernel_family + abi` match |
| Adapter contract | `discover`, `list_installed`, `validate_package`, `plan_install`, `apply_install`, `rollback`; one adapter per OS |
| HCD and SDM | Records and events keyed by `os_id` |
| SPM / SPM-Sec | Read-only default, approval token for writes, OS-agnostic partition knowledge |
| CI contracts | Schema validation and `cargo test --workspace` for all four ids |

## 4. What each OS adds later (no core rewrite)

| OS | Added pieces | Core contracts touched |
|---|---|---|
| Linux (first) | Linux entry via `chainload_signed` UKI; Linux guest profile with virtio; Linux driver adapter | None (reference implementation) |
| Windows | Native entry via `set_boot_next` to the existing Windows Boot Manager; guest profile with `firmware: uefi`, `secure_boot: true`, `vtpm: true` plus vTPM 2.0 service in `hv-vmm`; Windows adapter for signed driver packages | Uses existing `set_boot_next` strategy, existing profile fields and existing adapter contract |
| Android | Port-specific signed UEFI loader via `chainload_signed`; AOSP guest profile; Android adapter for HAL/BSP and GKI modules | Uses existing `chainload_signed` strategy, existing profile and adapter contract |
| macOS | `hvl-hosted` backend (Apple Virtualization framework) on Apple silicon; macOS guest profile with SLA instance cap; minimal Apple-only adapter | Uses existing `hvl-hosted` backend field and profile; no change to `hvl-native` |

Additions go into `config/os-catalog.json`, `schemas/guest-profile.schema.json`
and per-OS adapter/backend modules. The catalog stays the source of truth
for what each OS may do and on which hardware.

## 5. Rules that keep the core reusable

1. **No Linux assumption in shared types.** Shared structs use `os_id`,
   `kernel_family`, `abi`, `architecture`; they never store `"linux"` as a
   constant. Linux values enter only through the catalog or an OS module.
2. **Every shared operation takes an `OsContext`.** No implicit "current
   OS = Linux" default in the resolver, adapter contract or HCD query.
3. **All four ids are always validated.** CI runs catalog and schema checks
   for all four OSes from the first Linux stage.
4. **Not-built is explicit.** An OS whose implementation is not in the
   build returns a clear "not implemented in this build" diagnostic
   (state stays `untested` or the catalog feasibility/blocker applies). It
   is never silently hidden and never marked supported.
5. **Boot strategies are fixed by the contract, not by the first OS.**
   `set_boot_next`, `chainload_signed` and `none` are defined in the boot
   entry model before any OS uses them.
6. **Hypervisor backends are pluggable.** `hvl-native` is the shipping
   backend; `hvl-hosted` exists in the interface from the start, so
   Apple hardware and development hosts need no core redesign.
7. **Guest profile is data, not code.** Per-OS requirements (Windows UEFI
   + vTPM, macOS SLA limits) are validation rules driven by the catalog,
   not branches inside the VMM device layer.
8. **Tests are parameterized by OS.** Resolver tests already run for all
   four ids; new adapter and profile tests take the OS id as input.
9. **Linux does not stand in for another OS.** A Linux driver, module or
   guest image never counts for Android, and a Linux boot entry never
   satisfies a Windows or macOS requirement.

## 6. Effect on the roadmap

- P3 (infrastructure) adds the OS-neutral guest profile schema and adapter
  contract first.
- P4 (Native Linux) and P5 (Instant Linux MVP) prove the core end to end.
- P6–P10 add Windows, Android and macOS pieces in the order in
  `development_order`, each behind the existing contracts.
- Stage gates, HCD rules and approval rules are unchanged. Every stage
  still needs owner approval.

## 7. Open questions for the project owner

1. Which Linux distribution or image is the first reference for Native
   Mode and for the Instant guest (for example a signed generic kernel
   with a minimal user space)?
2. Which x86_64 test laptop and firmware will be the first real hardware
   for the P4 Linux boot record once QEMU/OVMF tests pass?
