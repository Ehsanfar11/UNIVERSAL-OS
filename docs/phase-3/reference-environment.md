# Phase 3 — Reference Development Environment

Status: draft 1 (2026-12-28). Decision ADR-015. Design and configuration
only: this document does not authorize kernel, bootloader or hypervisor
code.

Machine-readable record: `config/reference-environment.json` (schema:
`schemas/reference-environment.schema.json`).

## 1. Owner decision

| Item | Value |
|---|---|
| Reference distribution | Ubuntu 26.04.1 LTS |
| Architecture | `x86_64` / `amd64` |
| Official repository | <https://git.launchpad.net/ubuntu> |
| Official website | <https://ubuntu.com/> |
| Role | Development, build, integration and initial test environment only |

Ubuntu is **not** the kernel of Universal OS and **not** an architecture
dependency of the shared core. The shared core stays OS-neutral and
distribution-neutral (ADR-014). Kernel work uses the official Linux kernel
source from kernel.org and the kernel version fixed in the project
compatibility documents; Ubuntu does not define the shared kernel.

## 2. Two independent Linux test profiles

Both profiles use Ubuntu 26.04.1 LTS `x86_64`, but their results are kept
separate and never mixed in one report.

### Profile A — `upstream-linux` (Upstream Linux Profile)

- Ubuntu 26.04.1 LTS `x86_64`.
- Official Linux kernel with no Surface-specific patches.
- Tests standard hardware and upstream driver behavior.
- Covers all 16 hardware features listed in `config/reference-hardware.json`.

### Profile B — `linux-surface` (Linux Surface Profile)

- Ubuntu 26.04.1 LTS `x86_64`.
- Linux kernel with reviewed patches from the official Linux Surface
  project: <https://github.com/linux-surface/linux-surface>.
- Reviews the project's kernel patches and tools.
- Focus areas: touchscreen, stylus, detachable display and power
  management (plus battery management).
- Patch set, kernel base and tool versions must be recorded in each test
  report before results are valid.

## 3. Rules that bind the project

1. Ubuntu is the reference development, build, integration and initial
   test environment only.
2. The Universal OS shared architecture must not depend on Ubuntu or on
   any Linux distribution.
3. Do not start a separate Universal OS kernel now. Use the official Linux
   kernel source and the version fixed in the compatibility documents.
4. Do not copy Linux drivers to Android or any other OS.
5. Every OS keeps its own Driver Adapter and hardware contract.
6. Unconfirmed capabilities stay `untested`.
7. Upstream and linux-surface profile results must not be mixed.

## 4. Open items for P4

1. Pin the exact official Linux kernel version for the first P4 test and
   record it in the compatibility documents. The catalog example
   (`6.12.0`) is not a fixed test version.
2. Fix the exact Ubuntu 26.04.1 LTS image/ISO and checksum used for the
   reference environment.
3. Record reviewed linux-surface release/patch set only when Profile B
   testing starts; do not mix patched results with Profile A.
