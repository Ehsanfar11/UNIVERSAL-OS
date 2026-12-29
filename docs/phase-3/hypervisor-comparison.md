# Phase 3 — Hypervisor Comparison

Status: draft 1 (2026-12-28). Comparison and decision record only. No
hypervisor code is built in P3.

## 1. Candidates

| Candidate | Type / host | Role in Universal OS | Virtual TPM 2.0 | IOMMU / passthrough | Main limits |
|---|---|---|---|---|---|
| `hvl-native` (Universal OS hypervisor) | Type-1, directly on x86_64 hardware; Rust `hv-core` + `hv-vmm` | **Shipping default** on x86_64 (ADR-007) | Not implemented yet; required before Windows Instant Mode (P7) | Uses Intel VT-d / AMD-Vi; passthrough off by default and only with IOMMU + HCD record + approval | Large implementation work; first MVP is one Linux guest (P5) |
| KVM | Linux kernel module on a Linux host | Development and test only, not a shipping backend | Depends on host tooling; not part of the shipping design | Host IOMMU dependent; test use only | Adds a Linux host dependency; cannot be the Universal OS shipping path |
| WHPX / Hyper-V | Windows host hypervisor | Development and test only, not a shipping backend | Host feature dependent; not part of the shipping design | Host IOMMU dependent; test use only | Adds a Windows host dependency; cannot be the Universal OS shipping path |
| Apple Virtualization framework | `hvl-hosted` on Apple hardware running macOS | Required path for macOS guests; Linux guests also possible on Apple hosts | Not assumed; verify at P10 | No documented GPU or PCI passthrough | Apple hardware only; macOS guest needs Apple silicon and SLA limits (max two additional instances, permitted purposes) |
| QEMU / OVMF | Emulator and virtual UEFI firmware | Test harness for P4/P5 boot tests only, not a hypervisor backend | Not a product path | Test use only | Not installed in the current sandbox; nested or emulated runs do not prove real CPU virtualization |

## 2. Evaluation criteria

1. **OS independence:** shipping backend must not require Linux or Windows
   as the host OS. `hvl-native` is the only candidate that meets this on
   x86_64 laptops.
2. **Guest OS coverage:** Linux first (P5), Windows guest needs UEFI,
   virtual Secure Boot and vTPM 2.0 (P7), Android guest later (P9), macOS
   only on Apple hardware through `hvl-hosted` (P10).
3. **Hardware isolation:** CPU virtualization with SLAT, active IOMMU for
   DMA isolation, no passthrough by default (Phase 2 HVL design).
4. **License and dependency:** KVM, WHPX and Apple framework are useful for
   development or platform requirements, but none is the shipping backend
   for all four OSes.
5. **Evidence:** every capability and passthrough claim needs probes and
   HCD records; emulator results are test evidence only.

## 3. Decision

ADR-007 stays unchanged:

- `hvl-native` is the shipping backend on x86_64.
- `hvl-hosted` is allowed where the platform or license requires it
  (Apple Virtualization framework) and for development tests (KVM, WHPX).
- QEMU/OVMF is test infrastructure, not a product backend.
- vTPM 2.0 is a P7 entry requirement; without it Windows Instant Mode is
  refused as `blocked_by_firmware_or_platform`.
- No cross-architecture guest execution (ADR-013).

## 4. What P5 must prove first

1. `hvl.probe()` reports missing VT-x/AMD-V or SLAT and disables Instant
   Mode with a clear reason; no crash.
2. On a capable host, a signed Linux guest boots through `hvl-native` with
   virtio devices and shuts down cleanly.
3. Without an active IOMMU, `passthrough_allowed = false` and passthrough
   plans are refused.
4. Guest failure returns control to UBM and writes an SDM event.

Sources: Phase 2 `boot-and-hypervisor-architecture.md` and
`architecture-decisions.md` (ADRs 007, 008, 013, 014).
