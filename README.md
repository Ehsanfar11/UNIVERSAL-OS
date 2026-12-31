# UNIVERSAL-OS

UNIVERSAL-OS is an open-source research project for a unified laptop boot and
operating-system platform with four independent, bootable operating systems
(Android, Windows, Linux and macOS) and two execution modes: Native Mode
(direct hardware execution) and Instant Mode (managed virtualized execution).
This repository currently contains architecture documents, the UHDM data
model, a UEFI boot manager prototype (UBM) and an isolated virtual-environment
verification harness; no complete operating system, kernel or hypervisor is
implemented yet.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://github.com/Ehsanfar11/UNIVERSAL-OS/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ehsanfar11/UNIVERSAL-OS/actions/workflows/ci.yml)
[![Status: Experimental / Pre-Hardware](https://img.shields.io/badge/Status-Experimental%20%2F%20Pre--Hardware-orange.svg)](#safety-notice)

## Safety Notice

> **This release is an experimental virtual-environment snapshot (QEMU/OVMF
> with virtual TPM `swtpm`). It is NOT cleared for real USB or Surface Book 2
> hardware. The hardware GO gate is LOCKED.**
>
> - All automated tests run in QEMU/OVMF with a virtual TPM. A virtual TPM is
>   not hardware TPM validation.
> - No real Surface Book 2 boot was attempted. No firmware variable, ESP,
>   partition or internal disk was changed.
> - All 16 Surface Book 2 hardware features remain `untested`.
> - A real hardware test needs a separate explicit written approval from the
>   owner and the procedure in
>   [docs/phase-6/usb-boot-checklist.md](docs/phase-6/usb-boot-checklist.md).
> - This repository and its releases contain no private keys, secrets,
>   certificates or compiled/signed `.efi` binaries.

## Current Status

Phases 0 through 3 provide the repository audit, architecture, UHDM data model
and OS-neutral contracts. Phases 4, 5 and 6 provide an isolated boot-chain
proof in QEMU/OVMF and the Phase 6.2 security remediation (UBM build
`ubm-p6-2`) with fail-closed TPM, Secure Boot and manifest policy.

Verified CI run [`52874395152`](https://github.com/Ehsanfar11/UNIVERSAL-OS/actions/runs/52874395152)
on commit `4a51c6b` is green: **6 of 6 jobs passed**, including the
`cargo-audit` 0.23.0 job with **0 vulnerabilities** in both lockfiles. The
local Phase 6.2 verification on the same code passed 102 workspace Rust tests,
3 UBM helper tests, clippy with `-D warnings`, schema validation, secret scan,
16/16 Phase 6 scenarios, 22/22 Phase 5 scenarios, 6/6 Secure Boot + UKI
scenarios, 5/5 OVMF proof scenarios, and the Ubuntu 24.04 base guest test.

The first tagged source snapshot `v0.6.0-phase6` is prepared as an
experimental virtual-environment snapshot only. Publication is pending the
owner merging PR #1 and a green CI run on `main`; no tag or GitHub Release
exists yet. See [DOWNLOAD.md](DOWNLOAD.md) for release assets and checksums.

## Architecture Overview

- **UBM (`ubm/`)** is a `no_std` UEFI application (`x86_64-unknown-uefi`) that
  runs after UEFI Secure Boot and acts as a read-only boot manager.
- **`crates/ubm-manifest`** is a shared `no_std` crate for Ed25519 strict
  signature verification (`ed25519-dalek`), SHA-512 (`sha2`), manifest
  canonicalization, `serial` anti-rollback checks and entry validation.
- **TPM 2.0 measured boot** extends PCR 8 through
  `EFI_TCG2_PROTOCOL.HashLogExtendEvent` for the UBM policy, UBM image,
  manifest and UKI.
- **Secure Boot + Linux UKI** chainloads the selected signed UKI with
  firmware verification.
- **`crates/uhdm-model`** holds the OS catalog, hardware IDs, driver manifest,
  HCD record and compatibility resolver.
- **Test harnesses (`scripts/`)** run the Phase 4/5/6 scenarios in QEMU/OVMF
  with a virtual TPM (`swtpm`).

```text
UEFI firmware (Secure Boot ENABLED)
        |
        v
UBM  /EFI/BOOT/BOOTX64.EFI  (read-only; no SetVariable or file writes)
        |
        +--> Read SecureBoot, SetupMode, BootOrder, BootNext (read-only)
        +--> Read /EFI/UniversalOS/ubm.cfg and ubm.cfg.sig
        |
        v
Ed25519 manifest verification (verify_strict, pinned trust list, min serial)
        |
        +--> Strict entry validation: path, OS/mode/strategy, priority,
        |    PE32+ x86-64 bounds, SHA-256 of selected boot file
        |
        v
TPM 2.0 measured boot (required policy; PCR 8)
        |
        +--> HashLogExtendEvent: ubm_policy, ubm_image, manifest, uki
        +--> TPM absent or extend failure => fail closed to recovery reset
        |
        v
LoadImage + StartImage: signed Linux UKI (Secure Boot verified)
        |
        v
Ubuntu 24.04 base guest / BusyBox diagnostic userspace
        |
        v
Hash-chained UOS_BOOT_EVENT log -> clean reset (or recovery cold reset)
```

## Repository Structure

- `.github/workflows/ci.yml` — GitHub Actions CI: schema validation, secret
  scan, Rust tests and clippy, `cargo-audit`, UBM UEFI build, UKI build,
  OVMF/QEMU/swtpm security suites.
- `config/` — OS catalog, reference environment and reference hardware
  records.
- `crates/ubm-manifest/` — shared `no_std` manifest, Ed25519/SHA-512 and
  anti-rollback verification crate.
- `crates/uhdm-model/` — UHDM Rust data model.
- `ubm/` — UEFI boot manager prototype and build-time policy (`build.rs`).
- `schemas/` — JSON Schemas for manifests, profiles, hardware records and
  contracts.
- `fixtures/` — placeholder test data (not real OS images, drivers or
  hardware captures).
- `scripts/` — build and verification scripts:
  `validate_schemas.py`, `scan_secrets.py`, `setup_ovmf_env.sh`,
  `linux_userspace.py`, `phase5_integrated_security.py`,
  `phase6_integrated_security.py`, `phase6_ubuntu_guest.py`,
  `ovmf_secureboot_uki_proof.py`, `ovmf_proof.py`.
- `docs/` — Phase 0–6 architecture, contracts, audits, evidence logs and
  reports.
- `Cargo.toml`, `Cargo.lock` — host workspace.
- `ubm/Cargo.toml`, `ubm/Cargo.lock` — UEFI workspace.

## Security Model Summary

- **Fail-closed TPM policy:** production UBM requires
  `EFI_TCG2_PROTOCOL`. TPM absent fails closed with `E_TPM_REQUIRED_ABSENT`;
  a failed `HashLogExtendEvent` fails closed with `E_TPM_MEASURE_FAILED`.
  Optional-TPM behaviour exists only behind the test-only `dev-optional-tpm`
  Cargo feature.
- **Fail-closed Secure Boot and manifest policy:** production UBM requires
  Secure Boot `ENABLED` and a signed manifest verified against the compiled
  trust list with a minimum `serial`. `SecureBoot` unreadable or disabled
  fails closed (`E_SECUREBOOT_UNKNOWN` / `E_SECUREBOOT_DISABLED`). The
  unsigned legacy manifest path is compiled only with the test-only
  `dev-unsigned-manifest` feature.
- **Build-time trust policy:** `ubm/build.rs` rejects an empty
  `UBM_MANIFEST_TRUST`, `UBM_MANIFEST_MIN_SERIAL=0`, and duplicate key IDs
  unless `UBM_BUILD_TEST_MODE=1` is explicitly set (duplicates are always
  rejected). Release builds fail closed at compile time.
- **Dynamic self-measurement:** UBM resolves its own image path from
  `EFI_LOADED_IMAGE_PROTOCOL` and reads it with bounded dynamic pool
  allocation (maximum 64 MiB). Missing metadata or a failed read fails closed
  with `E_SELF_IMAGE_UNAVAILABLE`.
- **Read-only ESP and boot state:** UBM has no file-write API and no
  `SetVariable` call. BootOrder, BootNext, SecureBoot and SetupMode are read
  only.
- **Dependency audit:** `cargo-audit` 0.23.0 runs in CI and reports
  **0 vulnerabilities** for `Cargo.lock` and `ubm/Cargo.lock`.
- **Offline-only private keys:** production manifest and Secure Boot private
  keys stay offline under owner control and never enter Git, build logs or
  release assets. Test keys are generated per run under `/tmp` and discarded.
- **Release hygiene:** public releases contain source archives and
  `SHA256SUMS` only, never compiled/signed `.efi` binaries, disk images,
  certificates or private keys.

Details: [Phase 6.1 pre-USB security and release audit (includes Phase 6.2
remediation)](docs/phase-6/pre-usb-security-and-release-audit.md) and
[Phase 6 final report](docs/phase-6/final-report.md).

## Quick Start and Local Testing

Requirements: Rust 1.75.0 with target `x86_64-unknown-uefi`, Python 3.12,
`jsonschema==4.26.0`, and for QEMU/OVMF tests network access to Ubuntu 24.04
packages. CI pins all Actions to full commit SHAs and the toolchain to
1.75.0.

Host tests, schema validation and secret scan:

```sh
cargo test --workspace --locked
python -m pip install "jsonschema==4.26.0"
python scripts/validate_schemas.py
python scripts/scan_secrets.py
```

Compile-only UEFI test build (explicit test mode; not a production build):

```sh
rustup target add x86_64-unknown-uefi
UBM_BUILD_TEST_MODE=1 UBM_MANIFEST_TRUST="" UBM_MANIFEST_MIN_SERIAL=0 \
  cargo build --release --target x86_64-unknown-uefi --manifest-path ubm/Cargo.toml
```

A production UBM build must omit `UBM_BUILD_TEST_MODE` and set a non-empty
owner trust list plus `UBM_MANIFEST_MIN_SERIAL` of 1 or more; otherwise the
build fails closed. Production keys are not included in this repository.

Isolated QEMU/OVMF/swtpm suites (tools are installed under `/tmp/qroot`
without root):

```sh
bash scripts/setup_ovmf_env.sh

python3 scripts/phase5_integrated_security.py
python3 scripts/phase6_integrated_security.py
python3 scripts/phase6_ubuntu_guest.py
python3 scripts/ovmf_secureboot_uki_proof.py
python3 scripts/ovmf_proof.py
```

These suites rebuild `ubm/target/x86_64-unknown-uefi/release/ubm.efi`, so run
them one at a time. Expected evidence is written under
`docs/phase-{4,5,6}/evidence/`.

## Download and Release

- [DOWNLOAD.md](DOWNLOAD.md) — release assets, build instructions and
  download rules.
- [Releases](https://github.com/Ehsanfar11/UNIVERSAL-OS/releases) — tagged
  source snapshots and `SHA256SUMS`.
- `v0.6.0-phase6` — prepared experimental virtual-environment snapshot,
  NOT for real hardware; pending owner merge and publication.
- [GitHub Actions](https://github.com/Ehsanfar11/UNIVERSAL-OS/actions) —
  CI runs and evidence artifacts.
- [README.fa.md](README.fa.md) — Persian overview.

## Documentation

- [Phase 6.1 pre-USB security and release audit](docs/phase-6/pre-usb-security-and-release-audit.md)
- [Phase 6 final report](docs/phase-6/final-report.md)
- [USB boot checklist (no internal-disk changes)](docs/phase-6/usb-boot-checklist.md)
- [TPM 2.0 measured boot (virtual TPM)](docs/phase-6/tpm-measured-boot.md)
- [Cryptography audit](docs/phase-6/cryptography-audit.md)
- [UBM security hardening](docs/phase-6/ubm-security-hardening.md)
- [License (Apache-2.0)](LICENSE)

## Roadmap and Remaining Hardware Gates

The hardware GO gate is **LOCKED**. Before any real Surface Book 2 USB test,
the following items remain open and need a separate explicit owner approval
and a manual hardware test record:

- **F-04 (open, design):** recovery is only a cold reset; there is no
  recovery image or on-screen reason UI, and a reset loop is possible if UBM
  stays first in `BootOrder`. The USB checklist mitigates this with one-time
  boot selection and USB removal.
- **Manual hardware check 1:** real UEFI firmware
  `EFI_LOADED_IMAGE_PROTOCOL` device path for UBM (dynamic self-image path
  and measurement).
- **Manual hardware check 2:** real TPM 2.0 presence,
  `HashLogExtendEvent` into PCR 8, and observed behavior if the firmware
  TCG2 differs from OVMF + `swtpm`.
- **Manual hardware check 3:** no hang or fault on real firmware without
  legacy COM1 (production UBM never writes port `0x3F8`).
- **Manual hardware check 4:** owner-controlled production signing keys,
  Secure Boot enrollment, and a signed UKI on the target device.
- **Manual hardware check 5:** actual USB boot under the checklist, with
  read-only ESP, unchanged internal disk/ESP/boot configuration, and
  unchanged BitLocker state after the test.

Other planned work, waiting for owner approval, includes the 16 untested
Surface Book 2 hardware features, a recovery UKI/UI, BootNext write API,
remote attestation and kernel/hypervisor implementation.

## Contributing and Security Reporting

This project is pre-hardware and accepts focused documentation, test and
contract improvements. Before opening a pull request or issue:

- Never include private keys, signing seeds, certificates, tokens or secrets.
- Never include real hardware identifiers (for example DMI/PCI/USB serials)
  or BitLocker recovery keys.
- Never attach compiled or signed `.efi` binaries, disk images or firmware
  variable dumps.
- Keep hardware claims honest: do not mark a hardware feature as supported
  without a recorded hardware test.

Report security problems privately to the repository owner through GitHub
instead of opening a public issue with exploit details or sensitive data.

## License

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
