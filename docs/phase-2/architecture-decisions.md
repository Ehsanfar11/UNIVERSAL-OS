# Phase 2 — Architecture Decisions

Status: draft 1 (2026-12-28). Each decision is recorded as an ADR.
Accepted decisions can be changed only by a later ADR that names the
superseded one.

---

## ADR-001 — Four official OS identities in one catalog

**Status:** accepted

**Context:** Phase 0 found no OS implementation in the repository. The
project owner then fixed the four OSes: Android (AOSP), Windows, Linux
and macOS.

**Decision:** Record them once in `config/os-catalog.json` with ids
`android`, `windows`, `linux`, `macos`. The Rust model (`OsCatalog`)
accepts exactly these four ids in order and fails closed otherwise.
Kernel families are `android-common`, `windows-nt`, `linux`, `xnu`; ABIs
are `bionic`, `win32`, `linux`, `darwin`.

**Consequences:** Every component (UBM, OEM, UHDM, HVL) uses these ids.
No invented OS ids. New OS identities require a new ADR and catalog
schema change.

---

## ADR-002 — Android and Linux are separate OS environments

**Status:** accepted

**Context:** Android Common Kernel is derived from Linux LTS, so the
kernels share lineage.

**Decision:** Treat them as two independent OSes. Separate kernel family,
ABI, architecture targets, drivers and HCD records. UHDM matching
requires exact `os_id + kernel_family + abi`; a Linux driver never
matches an Android context.

**Consequences:** Extra adapter and test work for Android. No shortcut
by reusing Linux drivers. Isolation test added in
`crates/uhdm-model/tests/os_catalog.rs`.

---

## ADR-003 — No kernel modifications or redistribution outside license

**Status:** accepted

**Context:** Windows NT kernel is closed source; macOS is under Apple's
SLA with only XNU published under APSL-2.0; Linux and Android kernels
are open under GPL-2.0.

**Decision:** Universal OS never patches or redistributes Windows or
macOS kernels or images. OS sources used for Linux and Android come from
their official repositories. Any Windows or macOS software is obtained
through the vendor's official channels and licenses.

**Consequences:** No "custom kernel" claims for Windows/macOS. Driver
work for those OSes is limited to their official driver models and
signing paths.

---

## ADR-004 — macOS is blocked on non-Apple hardware

**Status:** accepted

**Context:** The macOS Software License Agreement does not permit
installing, using or running macOS on a non-Apple-branded computer.
Virtualization is limited to Apple-branded hardware already running
macOS, with a cap of two additional instances and limited purposes.

**Decision:** The OS catalog records `blocked_on: non-apple-hardware`
for macOS Native and Instant. UBM and HVL refuse macOS entries and
profiles on non-Apple hardware, independent of technical possibility.
macOS Instant Mode uses Apple Virtualization framework on Apple silicon
within the SLA limits.

**Consequences:** macOS is an optional Apple-only stage (P10). No
OpenCore-style workaround, no SMBIOS spoofing, no macOS guest on PC
hardware. Legal terms must be rechecked for the release selected.

---

## ADR-005 — Hybrid kernel means four native kernels plus one platform

**Status:** accepted

**Context:** "Hybrid kernel" could be read as merging kernels.

**Decision:** Universal OS keeps four separate kernels and shares only
the management platform (UBM, OEM, HVL, UHDM, UIF, SPM, SPM-Sec, URM,
HCD, SDM). No merged kernel, no common kernel binary.

**Consequences:** Clear ownership and license boundaries. More per-OS
adapter code. Hardware ownership stays with one OS or the hypervisor at
a time.

---

## ADR-006 — UEFI-first boot; vendor boot chains stay intact

**Status:** accepted

**Context:** Linux has a signed UEFI chain (UKI or shim); Windows has a
signed Windows Boot Manager; Apple hardware uses Apple firmware; Android
needs a port-specific chain.

**Decision:** UBM is a UEFI application that selects entries. For Windows
it sets `BootNext` to the existing Windows Boot Manager entry instead of
replacing it. For Linux it chainloads a signed UKI or shim + bootloader.
For Android it chainloads only a port-specific signed loader after a
port exists. For macOS UBM is not in the boot path. UBM never writes the
ESP without an approval token.

**Consequences:** Secure Boot, BitLocker and Windows boot repair keep
working. UBM needs key enrollment (MOK or enrolled key) and a signed
shim or its own signed binary.

---

## ADR-007 — Custom type-1 hypervisor for x86_64; vendor backends only where required

**Status:** accepted

**Context:** Instant Mode needs a Universal OS hypervisor, but Apple
hardware and macOS guests require Apple Virtualization framework, and
early development benefits from existing backends.

**Decision:** `hvl-native` is the shipping backend on x86_64: a type-1
hypervisor with a Rust privileged core plus a Rust user-space VMM using
Intel VT-x/AMD-V, EPT/NPT and IOMMU. `hvl-hosted` (Apple Virtualization
framework on Apple hardware, KVM on Linux, WHPX/Hyper-V on Windows for
development only) is allowed only where the platform requires it or for
tests. Arm64 native hypervisor support is deferred.

**Consequences:** Large implementation effort; staged approach starting
with a minimal Linux guest. No cross-architecture guest execution. No
claim of GPU or PCI passthrough.

---

## ADR-008 — Guest profiles are strict, gated and fail closed

**Status:** accepted

**Context:** Windows 11 needs UEFI, Secure Boot and TPM 2.0; macOS has
license caps; passthrough needs IOMMU and evidence.

**Decision:** Guest profiles are validated JSON (schema version, strict
fields, signed). Windows profile requires virtual Secure Boot and vTPM
2.0 where the OS requires it; missing capability refuses the guest as
`blocked_by_firmware_or_platform`. macOS profile is refused on non-Apple
hardware and beyond two additional instances. `passthrough` is empty by
default. Guest CPU architecture must equal host architecture.

**Consequences:** Some hosts cannot run Windows Instant Mode until vTPM
2.0 exists. Hypervisor must implement a vTPM service before P7.

---

## ADR-009 — Per-OS driver adapters, no shared drivers

**Status:** accepted

**Context:** Each OS has its own driver model, signing and packaging.

**Decision:** One adapter per OS behind a common contract. Adapters
discover, validate, plan, install with approval token, and roll back.
They never parse another OS's driver format. macOS adapter uses only
Apple-approved mechanisms.

**Consequences:** Four adapter implementations over time; Linux adapter
first, Windows next, Android after a port, macOS minimal on Apple
hardware.

---

## ADR-010 — Read-only by default with approval tokens

**Status:** accepted

**Context:** Disk, ESP or firmware writes can destroy user data or
security state.

**Decision:** All inspection and planning operations are read-only.
Writes (install, partition change, ESP update, snapshot restore,
passthrough enable) require an `approval_token` and create a
SPM-Sec audit record. UBM `BootNext` write happens only from an explicit
menu action.

**Consequences:** Two-step APIs; tests must verify no writes occur
without a token.

---

## ADR-011 — JSON Schema 2020-12 contracts validated in CI

**Status:** accepted

**Context:** Phase 1 shipped schemas without a validator.

**Decision:** All JSON contracts live in `schemas/` as JSON Schema
2020-12. `scripts/validate_schemas.py` validates schemas against the
meta-schema and validates `config/os-catalog.json` and fixtures.
`.github/workflows/ci.yml` runs it with `jsonschema==4.26.0` together
with `cargo test --workspace --locked`.

**Consequences:** Malformed catalog, driver manifest or HCD record fails
CI. Schema changes must keep the Rust model in sync.

---

## ADR-012 — No support claim without a signed HCD record

**Status:** accepted

**Context:** Vendor names and shared silicon are not evidence of
support. The sandbox has no real hardware to test.

**Decision:** The compatibility state stays `untested` (or another
non-supported state) until an HCD `passed` record exists for the exact
device ID, OS, kernel version, driver and version. Surface Book 2 is a
future reference device only. Documentation must never mark a hardware
feature `supported` without that record.

**Consequences:** Early releases show many `untested` items. Real
hardware testing needs owner-provided devices or a test lab.

---

## ADR-014 — Linux-first operational development on a shared OS-neutral core

**Status:** accepted

**Context:** The owner selected Linux as the first practical development
path to reduce project risk. Linux has open source, no license gate, a
signed UEFI boot path and virtio guest support. The other three OSes must
still be addable later without rewriting the core platform.

**Decision:** Linux (`x86_64` first) is the reference OS for the first
working Native Mode and Instant Mode. The order is recorded in
`config/os-catalog.json` as `development_order` (`linux`, `windows`,
`android`, `macos`); the first id is the reference OS. The shared core
(OS catalog, UBM entry model, HVL lifecycle, UHDM resolver, HCD, SDM,
SPM, contracts) stays OS-neutral: every interface is keyed by `os_id` and
contains no Linux-only assumption. An OS that is not built yet is refused
with an explicit "not implemented in this build" reason, never with a
support claim. Linux boot, its loader entry, its guest profile and its
driver adapter are one implementation of the common contracts, not
extensions to the core.

**Consequences:** Stages P4 and P5 use Linux only. Windows, Android and
macOS add catalog-driven pieces later (loader strategy, adapter, guest
profile, or `hvl-hosted` backend) without changing the core contracts.
Linux-first changes the order of work, not OS independence, licenses or
the HCD rule. Details: `linux-first-development.md`.

---

## ADR-013 — No cross-architecture guest execution

**Status:** accepted

**Context:** An Arm64 Windows guest cannot run on x64 Hyper-V; a
non-Apple Mac cannot run macOS; the scope is already large.

**Decision:** Instant Mode requires guest CPU architecture equal to host
architecture. No instruction-set emulation or binary translation in the
first implementation.

**Consequences:** Arm64 hosts and Arm64 guests are a separate later
target. Apple silicon macOS guest runs through Apple's framework, whose
own translation features are outside Universal OS scope.

---

## ADR-015 — Reference development environment, profiles and reference hardware

**Status:** accepted

**Context:** The owner closed the two open P2 questions: the reference
Linux distribution for development/testing and the first real test device.
Ubuntu and a specific laptop must not leak into the shared core design.

**Decision:** Ubuntu 26.04.1 LTS `x86_64`/`amd64` (official repository
<https://git.launchpad.net/ubuntu>, website <https://ubuntu.com/>) is the
reference development, build, integration and initial test environment
only. The shared core must not depend on Ubuntu or on any Linux
distribution. Kernel work uses official Linux kernel source and the
version fixed in the compatibility documents. Two independent Linux test
profiles exist: `upstream-linux` (distribution kernel, no Surface patches)
and `linux-surface` (reviewed patches/tools from
<https://github.com/linux-surface/linux-surface>); their results never
mix. Microsoft Surface Book 2 (Intel Core i7, 16 GB RAM, NVIDIA GeForce
GTX 1050, Intel Integrated Graphics, detachable display, touchscreen,
touchpad, keyboard, stylus) is the first reference test device. Before any
test, its real DMI, PCI ID and USB ID values must be extracted and
recorded. Sixteen hardware features each keep an independent result, and
all stay `untested` until a signed HCD record exists. Machine-readable
records: `config/reference-environment.json` and
`config/reference-hardware.json`.

**Consequences:** No Universal OS kernel is developed now. No Linux
driver is copied to Android or any other OS. Every OS keeps its own Driver
Adapter and hardware contract. Ubuntu and Surface results do not change
core contracts or create support claims. Details: `docs/phase-3/reference-environment.md`
and `docs/phase-3/reference-hardware.md`.
