# Phase 2 — Implementation Roadmap

Status: draft 1 (2026-12-28). Execution map for the next stages.

**Gate rule:** this roadmap does not authorize kernel, bootloader or
hypervisor implementation. Each stage starts only after the project owner
approves it. No stage skips the HCD evidence rule.

**Development order (ADR-014):** Linux is the first operational
development path for Native Mode and Instant Mode. The shared core stays
OS-neutral, so Windows, Android and macOS are added later behind the same
contracts without a core rewrite. See `linux-first-development.md`. The
order is recorded in `config/os-catalog.json` as `development_order`.

## 1. Stage overview

| Stage | Name | Status | Depends on | Needs approval to start |
|---|---|---|---|---|
| P0 | Repository and hardware audit | done | — | — |
| P1 | Architecture, interface contracts, UHDM model | done | P0 | — |
| P2 | OS identities, hybrid kernel design, UBM/HVL design, UHDM plan, CI | done (design) | P1, owner decision | — |
| P3 | Infrastructure: validators, schemas, adapter contracts, test harness (OS-neutral; Linux reference) | done (infrastructure) | P2 approval | yes |
| P4 | Native Mode: Linux on UEFI (UBM prototype + Linux boot) | in progress (OVMF proof only; full P4 not approved) | P3 | yes |
| P5 | Instant Mode MVP: Linux guest on `hvl-native` | planned | P4 | yes |
| P6 | Native Mode: Windows (licensed, own boot manager) | planned | P4 | yes |
| P7 | Instant Mode: Windows guest (UEFI + vTPM 2.0) | planned | P5, P6 | yes |
| P8 | Native Mode: Android laptop port (R&D, high risk) | planned | P4 | yes |
| P9 | Instant Mode: Android guest | planned | P5 | yes |
| P10 | macOS (Apple hardware only; framework backend) | planned | P5 | yes |
| P11 | Hardware depth: UIF, input, Wi-Fi/Bluetooth/GPU paths | planned | P4–P7 | yes |
| P12 | Hardening, recovery, release criteria | planned | P3–P11 | yes |

## 2. Stage details and test criteria

### P3 — Infrastructure (no kernel changes)

Status: done (2026-12-28, owner-approved scope). Exit report:
`docs/phase-3/p3-report.md`.

**Scope**
- Complete OS catalog model usage in OEM descriptor contract.
- Add adapter trait definitions and JSON schemas for adapter plans.
- Add capability probe contract and guest profile schema
  (`schemas/guest-profile.schema.json`).
- Add HCD record submission guide and a schema for HCD fixtures.
- Add mock discovery captures format (read-only text dumps, no hardware
  required).
- Keep every new shared type OS-neutral (keyed by `os_id`, no Linux
  constant in the core), per ADR-014.
- Keep CI: schema validation + `cargo test --workspace`.

**Test criteria (exit)**
- CI passes on every push and pull request.
- Catalog validation rejects: missing OS, duplicate OS, wrong order,
  unknown fields, bad URLs, bad kernel version examples.
- Every schema file validates against the 2020-12 meta-schema.
- All existing P1/P2 tests still pass unchanged.
- 100% of compatibility-state precedence tests still pass.
- Catalog validation rejects a `development_order` that is missing an
  OS id, repeats an id or names an unknown id; first entry is `linux`.
- No shared contract type or schema embeds a Linux-only default.

**Gate:** schema and model only. No boot code.

### P4 — Native Mode Linux (first boot; reference implementation)

Status: in progress (2026-12-29). Isolated OVMF proofs pass: the first UBM
OVMF proof (`docs/phase-4/ovmf-proof.md`), the Secure Boot + Linux UKI proof
with test keys (`docs/phase-4/secureboot-uki-proof.md`), and the Phase 5
follow-up (`docs/phase-5/final-report.md`): signed manifest (Ed25519),
busybox diagnostic userspace behind the UKI, hash-chained boot event log,
read-only BootOrder/BootNext logging, 22 integrated security scenarios
(33/33 PASS with Phase 4 regressions in QEMU/OVMF, TCG). Full P4 still needs
owner approval: TPM measured boot (blocked), BootNext write API with approval
token (design only), distribution userspace, real hardware boot record. No
real hardware and no real boot entry change yet.

**Owner acceptance criterion**
- UBM runs in OVMF, detects a valid boot file, rejects an invalid boot file,
  and recovers from the error path without changing the host operating
  system. Proof status: PASS for the test manifest and test boot file; see
  `docs/phase-4/ovmf-proof.md` section 7 for limits.
- Secure Boot trust chain + Linux UKI execution in OVMF: signed UBM runs under
  Secure Boot with test keys, firmware verifies a signed Linux UKI, the kernel
  reaches initramfs `/init` (userspace marker); unsigned/tampered/untrusted
  images and unsigned UBM are rejected; ESP and host unchanged. Proof status:
  PASS; see `docs/phase-4/secureboot-uki-proof.md` section 6 for limits.

**Scope**
- UBM prototype UEFI application (`x86_64`): list entries, validate
  entries against the catalog, chainload a signed Linux UKI, set
  `BootNext` for a test entry.
- UBM config model and signature check.
- SDM boot event log.
- QEMU/OVMF test harness: `scripts/ovmf_proof.py` and
  `scripts/ovmf_secureboot_uki_proof.py` (tools in `/tmp` via
  `scripts/setup_ovmf_env.sh`, no root).

**Test criteria (exit)**
- UBM boots in OVMF (QEMU) with Secure Boot test keys on and lists valid
  entries; invalid or unsigned config is hidden and logged.
- UBM chainloads a signed test Linux UKI to userspace in QEMU.
- Disk image is unchanged after read-only UBM operations (hash check).
- Without approval token, no ESP write occurs.
- A real laptop test produces the first signed HCD boot record (Linux
  native, exact kernel version).

**Gate:** QEMU tests pass. Real hardware tests need owner-provided
hardware.

### P5 — Instant Mode MVP: Linux guest

**Scope**
- `hv-core` and `hv-vmm` minimum: one vCPU, memory, virtio-blk,
  virtio-net, serial/framebuffer console, guest start/stop.
- `hvl.probe()` capability detection (VT-x/AMD-V, SLAT, IOMMU).
- UBM Instant entry flow and guest profile validation.
- Guest failure returns control to UBM.

**Test criteria (exit)**
- In a nested or emulated environment without CPU virtualization, Instant
  entry is disabled with a clear reason; no crash.
- With virtualization available, a signed Linux guest boots to userspace
  and shuts down cleanly.
- Guest crash is logged to SDM; UBM recovers; host is unaffected.
- Guest cannot read another VM's disk image or platform partition.
- Without IOMMU, `passthrough_allowed=false` and passthrough plans are
  refused.

**Gate:** QEMU nested-virt tests pass. Real-laptop native hypervisor
testing follows with owner approval.

### P6 — Native Mode Windows

**Scope**
- UBM entry for Windows using `set_boot_next` to the existing Windows
  Boot Manager entry.
- OEM detection of installed Windows (read-only), build number and boot
  entry.
- Validation that firmware is UEFI with Secure Boot capability and TPM
  2.0 present; otherwise entry is blocked with a reason.
- Recovery entries.

**Test criteria (exit)**
- On a test machine with licensed Windows, UBM selects Windows and the
  Windows Boot Manager starts Windows normally with Secure Boot on.
- BitLocker/measured boot behavior is unchanged (owner verifies).
- Disabling TPM or Secure Boot in firmware blocks the entry with the
  correct reason code.
- UBM makes no writes to the Windows partition.
- HCD boot record exists for that exact Windows build.

**Gate:** owner supplies a licensed test device and Windows license.
Never redistribute Windows media.

### P7 — Instant Mode Windows guest

**Scope**
- Virtual UEFI, virtual Secure Boot, virtual TPM 2.0 in `hv-core`/
  `hv-vmm`.
- Virtio block/net drivers available inside Windows guest (official
  signed driver packages).
- Windows guest profile enforcement (uefi + secure_boot + vtpm).
- License gate reported from the profile.

**Test criteria (exit)**
- Without vTPM 2.0 support, Windows 11 guest profile is refused as
  `blocked_by_firmware_or_platform`.
- With vTPM + virtual Secure Boot, a licensed Windows guest reaches the
  desktop and shuts down cleanly.
- Guest has no host disk or platform partition access.
- No GPU/Wi-Fi passthrough by default; no unsupported claims.

**Gate:** owner-approved Windows license and test hardware.

### P8 — Native Mode Android (high-risk R&D)

**Scope**
- Evaluate an x86_64 AOSP laptop port: GKI/ACK kernel, HAL/BSP, UEFI
  boot, display, storage, input, network.
- UBM chainloads the port's signed UEFI loader.
- Android driver adapter for port devices.

**Test criteria (exit)**
- Documented port scope and known gaps before coding.
- AOSP boots to Android UI on the reference laptop in a prototype.
- Touchscreen, stylus, Wi-Fi, Bluetooth each have separate test records
  or stay `untested`/`unsupported`.
- No Linux driver is reused for Android.

**Gate:** feasibility report approved before any port code. This stage
may be deferred without blocking other stages.

### P9 — Instant Mode Android guest

**Scope**
- Signed x86_64 AOSP guest image.
- Guest profile with virtual display/input/storage/network.
- Android adapter discovery inside guest path.

**Test criteria (exit)**
- Guest boots to Android UI and shuts down cleanly.
- Guest isolation tests pass (memory, disk, network defaults).
- Guest failure returns to UBM.

### P10 — macOS (Apple hardware only)

**Scope**
- Documented Apple Virtualization framework backend (`hvl-hosted`).
- macOS guest profile with SLA limits: Apple silicon, at most two
  additional macOS instances, permitted purposes.
- Hosted Linux guest optional on the same backend.
- No macOS on non-Apple hardware; catalog keeps `blocked_on`.

**Test criteria (exit)**
- On an Apple silicon Mac, a macOS guest starts through the framework
  within license limits; the third concurrent macOS guest is refused.
- Non-Apple hardware build never offers a macOS entry or guest profile.
- XNU source is not used to build macOS.
- Legal review is documented by the owner before release.

**Gate:** owner confirms Apple hardware and accepts Apple license terms.
This stage can be removed from a release without changing other stages.

### P11 — Hardware depth (UIF and passthrough)

**Scope**
- UIF input profiles per OS adapter; touch, stylus pressure/buttons only
  as the device declares.
- Firmware inventory so `firmware_required` resolves accurately.
- IOMMU group inspection and passthrough plans.
- Wi-Fi, Bluetooth, USB controller and GPU passthrough only behind HCD
  records and approval tokens.

**Test criteria (exit)**
- Each feature has a signed HCD record for exact hardware and OS; otherwise
  the resolver returns `untested`/`firmware_required`.
- Passthrough refusal when IOMMU is missing or the HCD record is absent.
- No support claim for Surface Book 2 or any laptop before tests.

### P12 — Hardening and release

**Scope**
- Security review of UBM, HVL, parsers, key management.
- Recovery tests: interrupted update, corrupted config, failed boot loop.
- Documentation: supported hardware list generated only from HCD records.
- Release checklist and rollback paths.

**Test criteria (exit)**
- Fuzz/negative tests for every untrusted parser fail closed.
- Approval token enforcement tested for every write operation.
- Recovery from failed boot and failed update verified.
- Release notes list only HCD-backed `supported` and
  `supported_with_limitations` items.

## 3. Cross-stage rules

1. **Linux-first, OS-neutral core (ADR-014).** Linux is the reference
   implementation of the common contracts. No shared type, schema or
   interface may assume Linux. An OS that is not built yet fails closed
   with an explicit "not implemented in this build" reason.
2. **No kernel implementation** (Linux/Android kernel changes, hypervisor
   kernel code, drivers) starts before owner approval for that stage.
3. **No commit or push** without owner request.
4. **Read-only default** for disks and firmware variables; approval token
   for every write.
5. **No hardware support claim** without a signed HCD record.
6. **License gates are design inputs**, not bugs to work around.
7. Each stage ends with a report of what was tested, what failed and what
   could not be tested.

## 4. Main risks

| Risk | Impact | Mitigation |
|---|---|---|
| Custom hypervisor is large work | Schedule | Start with minimal Linux guest; vendor backends for development only |
| No virtual TPM 2.0 | Windows Instant Mode blocked | Treat vTPM 2.0 as a P7 entry requirement; refuse guest without it |
| Secure Boot key management | Booting UBM and Linux loaders | Use MOK/enrolled keys in tests; document user enrollment |
| Android laptop port | High effort, uncertain | Separate R&D stage, can be deferred |
| macOS license limits | No non-Apple support | Catalog block; Apple-only optional stage |
| Unknown real hardware | No support claims | HCD evidence pipeline; owner-provided test devices |
| Sandbox lacks QEMU/OVMF/EFI | Cannot test boot locally | Install tools when available; keep tests mock-first; real tests need hardware |

## 5. Phase 6 isolated security status (2026-12-29)

Phase 4 (UBM + Secure Boot/UKI proofs) and Phase 5 (signed manifest, BusyBox
diagnostic userspace, 22 scenarios) are followed by Phase 6: Ed25519/SHA-512
library replacement, manifest serial anti-rollback, key rotation/revocation,
TPM 2.0 measured boot on virtual `swtpm` (PCR 8), UBM hardening, Ubuntu 24.04
base guest, and real CI. Results and limits: `docs/phase-6/final-report.md`.
No real hardware test and no firmware change were done; real Surface Book 2
boot needs separate owner approval. P7 (kernel work) still needs owner
approval.
