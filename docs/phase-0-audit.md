# Phase 0 — Repository and Hardware Audit

Date: 2026-12-28
Branch: `freebuff/981754ad2662ba5388bd882f`
Source prompt: UNIVERSAL OS — Master Engineering Prompt v2.0

## 1. Repository state

| Item | Finding |
|---|---|
| Files in repo | `README.md` only (content: `# UNIVERSAL-OS`) |
| Commit history | `673bf80 Initial commit` (main), `d2f50fe Initial cloud project` |
| Remote branches | `main` only |
| Existing OS implementations | None found |
| Existing architecture docs | None found |
| Existing build system | None found |
| Existing tests | None found |

### Consequence

The four operating systems cannot be named from the repository, because the
repository contains no OS code, no names, and no kernel or architecture
information. The prompt forbids inventing or renaming them. Their identity
must come from the project owner before any OS-specific work starts.

## 2. Build environment (cloud workspace)

| Tool | State |
|---|---|
| gcc | 13.3.0 (Ubuntu 24.04) |
| make | 4.3 |
| python3 | 3.12.3 |
| node | v24.22.6 |
| rustc / cargo | Missing |
| clang | Missing |
| nasm | Missing |
| qemu-system-x86_64 | Missing |
| xorriso | Missing |

Host kernel: Linux 4.19.0-gvisor (x86_64 gVisor sandbox), 2 vCPUs, 4 GiB RAM,
8 GiB workspace disk. `vmx` appears in `/proc/cpuinfo` flags, but the
sandbox is a container, not bare metal.

## 3. Hardware audit position

A real hardware audit (UEFI, IOMMU, GPU, touchscreen, stylus, storage
controllers) cannot run in this cloud sandbox. The sandbox has:

- No EFI firmware directory.
- No `/sys/class/iommu` entries.
- No real device tree or PCI devices to inspect.

The first real hardware audit must run on a physical target laptop, for example
the planned early reference device (Surface Book 2). It is not tested and not
declared supported.

## 4. Constraints and risks

1. **OS identity unknown.** Blocking for Phases 1, 2, 3, 4, 6 and 7.
2. **Rust toolchain missing.** Rust is the preferred language for new system
   services. Install it from the official toolchain only when needed.
3. **No emulator/boot tooling.** `qemu` and `xorriso` are missing. Boot work
   cannot be tested until they are installed.
4. **No bare-metal access.** Secure Boot, VT-x/AMD-V, IOMMU and passthrough
   behavior cannot be validated here.
5. **No destructive disk operations.** The sandbox disk is 8 GiB and shared
   with the workspace. Partition code must stay read-only by default.

## 5. Next step (Phase 1 — minimal plan)

After the project owner supplies the four OS identities:

1. Write `docs/phase-1-architecture.md` with the component boundaries for the
   ten core components.
2. Define the UHDM driver manifest format and the eight compatibility states.
3. Define the Hardware Compatibility Database record format.
4. Add the Rust workspace layout and a first name-independent service
   (UHDM compatibility state model) with unit tests.
5. Record open questions and unresolved risks in this file.
