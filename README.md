# UNIVERSAL-OS

Universal OS is a unified laptop platform with four independent, bootable
operating systems and two execution modes: Native Mode (direct hardware
execution) and Instant Mode (managed virtualized execution).

## Status

Phase 0: repository and hardware audit. Phase 1: architecture and UHDM
data model (draft 1). Phase 2: OS selection, hybrid kernel architecture,
boot and hypervisor architecture, UHDM integration plan, roadmap and
architecture decisions (design only). Phase 3 (P3): OS-neutral contracts
for guest profiles, driver adapters, hardware discovery, hardware testing,
UBM entries and hypervisor comparison; reference environment (Ubuntu
26.04.1 LTS) and reference hardware (Surface Book 2) records; CI schema
validation.

Phase 4 (proof only): UBM OVMF proof and Secure Boot + signed Linux UKI
proof in QEMU/OVMF. Phase 5 (isolated follow-up, proof only): Ed25519-signed
manifest (`ubm-manifest version=1`), key management policy, busybox
diagnostic Linux userspace behind the UKI, hash-chained boot event log,
read-only BootOrder/BootNext logging, 22 integrated security and failure
scenarios plus Phase 4 regressions. Phase 6 (isolated follow-up, proof
only): hand-written Ed25519/SHA-512 replaced by maintained `ed25519-dalek`
strict verification and `sha2` (no_std), manifest `serial` anti-rollback,
key rotation/revocation tests, TPM 2.0 measured boot into PCR 8 with virtual
`swtpm` (UBM image, policy, manifest and UKI measured; guest reads PCR 8 and
matches the event ledger; absent TPM continues unmeasured; present-TPM
command failure is logged and recovery was observed via firmware
`LoadImage` failure — see Phase 6.1 audit F-01), UBM hardening scenarios (path
traversal, priority, replaced file, missing/oversized config, recovery cannot
bypass signature),
and a real Ubuntu 24.04.5 base guest booted behind the signed UBM + signed
UKI chain under Secure Boot + virtual TPM. Final isolated results: 100 Rust
tests, 22/22 Phase 5, 13/13 Phase 6, 6/6 Secure Boot + UKI, 5/5 OVMF proof,
Ubuntu guest + corrupt-rootfs recovery PASS, secret scan clean. Limits:
virtual TPM only (not hardware TPM validation), no remote attestation, no
production keys, BootNext write API is design only, unsigned legacy manifest
path remains only for Secure Boot-off control, Ubuntu guest is base rootfs
with bash PID 1 (not systemd). All 16 Surface Book 2 features stay `untested`.
No real hardware was touched. The Phase 6.1 pre-USB audit (2026-12-30)
found blockers F-01/F-02/F-03; the Phase 6.2 remediation (UBM build
`ubm-p6-2`) fixes them in code and adds tests for required TPM, dynamic
self-image measurement and fail-closed Secure Boot/unsigned manifest
handling. The USB GO gate stays **LOCKED** until the remediation commit has
a green GitHub Actions run and the owner gives separate explicit approval.

The four operating systems are now formally identified: **Android (AOSP)**,
**Windows**, **Linux** and **macOS** (see `config/os-catalog.json`).
Linux is the first operational development path (ADR-014), on a shared
OS-neutral core; Windows, Android and macOS are added later behind the
same contracts (order in `config/os-catalog.json` → `development_order`).
No operating system implementation is present in this repository yet.
Phase 2 is design and infrastructure only; kernel implementation waits for
owner approval.

## Documents

- [OS inventory (actual repository content)](docs/phase-0-os-inventory.md)
- [Phase 0 audit](docs/phase-0-audit.md)
- [Phase 1 architecture](docs/phase-1/architecture.md)
- [Phase 1 interface contracts](docs/phase-1/interface-contracts.md)
- [UHDM compatibility data model](docs/phase-1/uhdm-data-model.md)
- [Testing strategy](docs/phase-1/testing-strategy.md)

Phase 2:

- [OS selection matrix](docs/phase-2/os-selection-matrix.md)
- [Hybrid kernel architecture](docs/phase-2/hybrid-kernel-architecture.md)
- [Boot and hypervisor architecture](docs/phase-2/boot-and-hypervisor-architecture.md)
- [UHDM integration plan](docs/phase-2/uhdm-integration-plan.md)
- [Implementation roadmap](docs/phase-2/implementation-roadmap.md)
- [Architecture decisions](docs/phase-2/architecture-decisions.md)
- [Linux-first development](docs/phase-2/linux-first-development.md)

Phase 3:

- [P3 exit report](docs/phase-3/p3-report.md)
- [Reference environment](docs/phase-3/reference-environment.md)
- [Reference hardware](docs/phase-3/reference-hardware.md)
- [Guest profile contract](docs/phase-3/guest-profile-contract.md)
- [Driver adapter contract](docs/phase-3/driver-adapter-contract.md)
- [Hardware discovery and identification](docs/phase-3/hardware-discovery-and-identification.md)
- [Hardware testing framework](docs/phase-3/hardware-testing-framework.md)
- [UBM integration contracts](docs/phase-3/ubm-integration-contracts.md)
- [Hypervisor comparison](docs/phase-3/hypervisor-comparison.md)

Phase 6 (isolated follow-up, proof only):

- [Phase 6 final report](docs/phase-6/final-report.md)
- [Cryptography audit (Ed25519/SHA-512 replacement)](docs/phase-6/cryptography-audit.md)
- [TPM 2.0 and measured boot (virtual TPM)](docs/phase-6/tpm-measured-boot.md)
- [Key rotation, revocation and anti-rollback](docs/phase-6/key-rotation-and-revocation.md)
- [UBM security hardening](docs/phase-6/ubm-security-hardening.md)
- [Linux userspace validation (busybox + Ubuntu base guest)](docs/phase-6/linux-userspace-validation.md)
- [CI validation](docs/phase-6/ci-validation.md)
- [Phase 6.1 pre-USB security and release audit](docs/phase-6/pre-usb-security-and-release-audit.md)
- [USB boot checklist (no internal-disk changes)](docs/phase-6/usb-boot-checklist.md)
- [Phase 6 evidence reports (JSON)](docs/phase-6/evidence/)

Phase 5 (isolated follow-up, proof only):

- [Phase 5 final report](docs/phase-5/final-report.md)
- [Security audit](docs/phase-5/security-audit.md)
- [Signed manifest](docs/phase-5/manifest-signature.md)
- [Key management policy](docs/phase-5/key-management-policy.md)
- [Full Linux UKI and test userspace](docs/phase-5/full-linux-uki.md)
- [Measured boot (blocked)](docs/phase-5/measured-boot.md)
- [Boot event logging](docs/phase-5/boot-event-logging.md)
- [UBM and BootNext management](docs/phase-5/ubm-boot-management.md)
- [Integrated security test report](docs/phase-5/integrated-security-test-report.md)
- [Integrated security report (JSON)](docs/phase-5/evidence/integrated-security-report.json)
- [Reproducible builds and CI](docs/phase-5/reproducible-build.md)
- [Surface Book 2 readiness](docs/phase-5/surface-book-2-readiness.md)

Phase 4 (proof only):

- [UBM OVMF proof](docs/phase-4/ovmf-proof.md)
- [OVMF proof report](docs/phase-4/evidence/ovmf-proof-report.json)
- [Secure Boot + UKI OVMF proof](docs/phase-4/secureboot-uki-proof.md)
- [Secure Boot + UKI proof report](docs/phase-4/evidence/secureboot-uki-proof-report.json)

## Code and schemas

- `crates/uhdm-model` — Rust model: OS catalog, hardware IDs, driver
  manifest, HCD record, compatibility-state resolver; Phase 3 guest
  profile, driver adapter trait, hardware capture and UBM entry contract.
- `crates/ubm-manifest` — no_std crate shared with UBM: Ed25519 strict
  verification via `ed25519-dalek` 2.1.1, SHA-512 via `sha2`, manifest
  canonicalization, `serial` anti-rollback and signed-manifest verification,
  BootOrder/BootNext parsing; host tests with RFC 8032, OpenSSL cross-check,
  malleability/small-order and length-boundary vectors.
- `ubm/` — UEFI prototype (Rust `x86_64-unknown-uefi`, `no_std`, build
  `ubm-p6-1`): read-only boot manager with signed manifest verification,
  pinned manifest trust list (`UBM_MANIFEST_TRUST`) and minimum serial
  (`UBM_MANIFEST_MIN_SERIAL`), firmware state/BootOrder/BootNext read-only
  logging, hash-chained `UOS_BOOT_EVENT` log, TPM 2.0 PCR 8 measurement via
  `EFI_TCG2_PROTOCOL.HashLogExtendEvent`, signed Linux UKI chainload and a
  test boot file for the OVMF proofs.
- `config/os-catalog.json` — official identity, kernel, architecture and
  mode feasibility of Android, Windows, Linux and macOS.
- `config/reference-environment.json` — Ubuntu 26.04.1 LTS reference
  environment and the two independent Linux test profiles.
- `config/reference-hardware.json` — Surface Book 2 reference hardware and
  its 16 untested features.
- `schemas/` — `driver-package`, `hcd-record`, `os-catalog`, `guest-profile`,
  `adapter-contract`, `hardware-capture`, `hardware-test-report`,
  `ubm-entry`, `ubm-manifest`, `reference-environment`,
  `reference-hardware` JSON Schemas.
- `fixtures/` — placeholder test data (not real OSes, drivers or hardware)
- `scripts/validate_schemas.py` — validates schemas and JSON data.
- `scripts/linux_userspace.py` — builds the test userspace rootfs and the
  UKI variants (valid, no rootfs, no init, bad init, recovery, corrupt
  initramfs, corrupt kernel) with `ukify`.
- `scripts/phase5_integrated_security.py` — 22-scenario integrated security
  and failure suite in OVMF/QEMU with signed manifests and UKIs.
- `scripts/phase6_integrated_security.py` — 13-scenario Phase 6 suite: TPM
  measured boot (PCR 8 reconciliation), rotation/revocation/rollback, UBM
  hardening and recovery.
- `scripts/phase6_ubuntu_guest.py` — boots the official Ubuntu 24.04.5 base
  guest behind signed UBM + signed UKI with Secure Boot and virtual TPM,
  plus corrupt-rootfs recovery.
- `scripts/scan_secrets.py` — content + filename secret/key scan.
- `scripts/ovmf_secureboot_uki_proof.py` — Phase 4 Secure Boot + signed
  Linux UKI scenarios (now with signed manifests).
- `scripts/ovmf_proof.py` — Phase 4 UBM OVMF proof (Secure Boot off legacy
  control manifest).
- `scripts/setup_ovmf_env.sh` — gets QEMU/OVMF/Secure Boot tools in
  `/tmp/qroot` and `/tmp/sbtools-venv` without root, with provenance and
  version records.
- `.github/workflows/ci.yml` — schema validation, Rust tests, UBM UEFI
  build, UKI build + signature check, and OVMF security scenarios when the
  tools are available (artifacts uploaded; skipped tests are reported).

## Download / Release

- Source ZIP: <https://github.com/Ehsanfar11/UNIVERSAL-OS/archive/refs/heads/main.zip>
- Releases: <https://github.com/Ehsanfar11/UNIVERSAL-OS/releases>
- CI artifacts (reports, serial logs, tool versions): <https://github.com/Ehsanfar11/UNIVERSAL-OS/actions>
- Details and build instructions: [DOWNLOAD.md](DOWNLOAD.md)
- Persian overview / معرفی فارسی: [README.fa.md](README.fa.md)

## Build and test

```sh
cargo test --workspace
python -m pip install "jsonschema==4.26.0"
python scripts/validate_schemas.py
```

Rust 1.75 or newer. The first build downloads `serde` and `serde_json` from
crates.io.

OVMF proofs (need QEMU, OVMF and Secure Boot tools; see
`docs/phase-5/reproducible-build.md`):

```sh
bash scripts/setup_ovmf_env.sh
rustup target add x86_64-unknown-uefi

# Phase 5 integrated security suite (22 scenarios)
python3 scripts/phase5_integrated_security.py

# Phase 6 suite (13 scenarios, swtpm TPM) and Ubuntu 24.04 base guest
python3 scripts/phase6_integrated_security.py
python3 scripts/phase6_ubuntu_guest.py

# Phase 4 regressions
python3 scripts/ovmf_secureboot_uki_proof.py
python3 scripts/ovmf_proof.py
```

## Ground rules

- Never invent or rename the four operating systems.
- Never modify disks or partitions without explicit approval.
- Never claim hardware support (touchscreen, stylus, GPU passthrough) without
  hardware-specific testing.
- Drivers are not interchangeable between OSes or kernels.
