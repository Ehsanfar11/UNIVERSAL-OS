# Phase 5 — BootNext and Universal Boot Manager Management (Step 6)

Status: simulated/read-only part implemented and tested in QEMU + OVMF;
write API and real BootNext/Boot Entry changes are **design only** and
**not implemented**. No real BootNext, BootOrder, Boot Entry or NVRAM
variable was changed anywhere.

## 1. Part A — simulated environment (implemented)

UBM reads firmware boot variables read-only with `GetVariable` and logs them
without modifying anything:

```text
UBM: bootorder status=PRESENT entries=2 duplicate=false odd_length=false first_duplicate=0 truncated=false
UBM: bootnext status=ABSENT
```

- `BootOrder` is parsed as a little-endian `u16` array
  (`crates/ubm-manifest/src/bootvars.rs`):
  - entry count, odd-length detection, >32 entries truncation flag,
  - duplicate option detection (`duplicate=true`, `first_duplicate=<id>`).
- `BootNext` is parsed as one little-endian `u16`; wrong length is logged as
  `UBM: bootnext status=PRESENT INVALID length=<n>`.
- The same events are written to the hash-chained boot event log
  (`event=bootorder ...`, `event=bootnext ...`).
- Selection and return to firmware are simulated by the normal UBM flow:
  highest-priority valid entry is selected; on any error UBM logs the recovery
  reason and calls `ResetSystem(EfiResetCold)`, and QEMU (`-no-reboot`) exits
  with code 0. Recovery after failure of all options is tested in scenario
  `18_recovery_all_options_failed`.
- Host unit tests cover BootOrder duplicate, odd length, truncation and
  BootNext parsing (`cargo test -p ubm-manifest`).

Evidence: `docs/phase-5/evidence/01_valid_signed_chain.serial.log` shows
`BootOrder` present (OVMF default, 2 entries) and `BootNext` absent;
`18_recovery_all_options_failed.serial.log` shows recovery.

### Limits of Part A

- The OVMF default `BootOrder` was read, but a **corrupted/duplicate
  BootOrder** and a **present BootNext** were not injected into the OVMF vars
  file in this phase; duplicate/invalid handling is proven by unit tests only.
  Injecting them via `virt-fw-vars` is a follow-up.
- Boot entry validity (does `Boot0001` point to an existing device?) is not
  resolved by UBM; only the variable shape is checked.

## 2. Part B — real implementation design (not implemented)

### 2.1 Contract

UBM will never write a firmware variable directly as part of normal entry
validation. A write is a separate, explicit operation:

```text
Request:  set_boot_next(entry_id, approval_token, expected_current_boot_next)
Checks:   entry exists in a signed manifest, os/mode/strategy == set_boot_next,
          entry is enabled, firmware is UEFI with Secure Boot on,
          approval_token verifies (HMAC/Ed25519 over entry_id + nonce + expiry),
          expected_current_boot_next matches the current variable (compare-and-swap)
Action:   SetVariable("BootNext", signed approval record) once
Post:     log boot_event event=bootnext_write result=... ; reset cold
Fallback: UBM boots with the existing BootOrder on next start; no persistent
          BootOrder change is made
```

- `BootNext` is one-shot by UEFI design: after firmware consumes it, it is
  deleted and boot returns to `BootOrder`. That is the natural safe rollback.
- Refuse to write when:
  - Secure Boot is off or in Setup Mode (`SetupMode=1`),
  - the manifest is unsigned or invalid,
  - the approval token is missing, expired or for another entry,
  - the current `BootNext` already points somewhere else,
  - the entry strategy is not `set_boot_next`,
  - firmware reports variable write protection / authenticated variable
    errors (propagate and log the UEFI status).
- Write mechanism options (to be decided by the owner):
  - plain `SetVariable` (runtime, volatile) while `SecureBoot=1` for
    `BootNext` (non-authenticated variable), or
  - authenticated variable update (`SetVariable` with signature) if the
    firmware policy requires it.
- Every attempt (success or refusal) must append a boot event
  (`event=bootnext_write result=REFUSED|WRITTEN code=...`) and be visible on
  the serial console; a refusal is never silent.

### 2.2 Permissions and conditions

| Condition | Requirement |
|---|---|
| Firmware | UEFI 2.x with `RuntimeServices.SetVariable`; Secure Boot on |
| Manifest | `ubm-manifest version=1`, valid Ed25519 signature, entry `strategy=set_boot_next`, `os=windows` (the only current `set_boot_next` OS) |
| Approval | Owner-issued token bound to `entry_id`, valid only for one boot attempt; token verification key pinned in UBM build (separate from the manifest key) |
| Target entry | Must exist in firmware (`Boot####` matching the OS boot manager) — verification of the mapping is a separate, read-only step |
| Audit | Boot event log entry with token fingerprint (never the token itself) |
| Scope | `BootNext` only; never `BootOrder`, `PK`, `KEK`, `db`, `dbx` |

### 2.3 User confirmation and safe return

1. UI/CLI (future) shows the selected entry, OS and that a one-shot firmware
   boot override will be written.
2. Owner confirms; a single-use approval token is produced.
3. UBM writes `BootNext` only after all checks pass, resets cold.
4. Firmware boots the chosen entry once; if it fails, firmware continues with
   the normal `BootOrder` (existing Windows Boot Manager).
5. UBM's own recovery path (reset cold) never changes any boot variable.

### 2.4 Limitations of other boot managers (must be respected)

| OS / loader | Policy and limitation |
|---|---|
| **Windows Boot Manager** | Uses its own BCD store; `BootNext` points to the firmware `Boot####` entry that starts `bootmgfw.efi`. BitLocker/TPM sealing depends on Secure Boot state and boot measurements; changing firmware state or boot path can trigger BitLocker recovery. Windows updates can recreate/rename the firmware entry. UBM will only read it and point `BootNext` at it, never edit BCD. Requires TPM 2.0 present for Windows 11 profiles (catalog blocker `missing-tpm-2.0`). |
| **Linux (systemd-boot / GRUB / shim)** | `chainload_signed` from UBM is used instead of `BootNext` in the current design; shim + MOK enrollment adds a second trust chain and is out of scope. `BootNext` handoff to a distro bootloader is not implemented. Kernel/UKI must be signed by a key in `db`. |
| **macOS (Apple hardware only)** | Apple firmware boot policy is not UEFI Boot#### based for macOS: Startup Security / `bless` / Apple Virtualization framework rules apply; `BootNext` does not select macOS. Native macOS remains blocked by catalog (`non-apple-hardware`); no `BootNext` path is planned. |
| **Android (AOSP)** | UEFI x86_64 port would be chainloaded as a verified boot image; Android Verified Boot (AVB) is a separate chain. Not implemented; no `BootNext` use planned. |
| **Firmware quirks** | Some laptops ignore or rewrite `BootNext`; some protect `BootOrder` with authenticated variables. Real-hardware verification is required before claiming any support. |

### 2.5 Status

| Item | Status |
|---|---|
| Read-only BootOrder/BootNext logging in UBM | tested (scenario 01) |
| Duplicate/invalid BootOrder parsing | implemented, host unit tested; not injected in OVMF |
| Recovery after all options fail | tested (scenario 18) |
| `SetVariable` write API, approval token, BootNext write | design only — **not implemented** |
| Real BootNext / Boot Entry change | **not done** (owner approval required) |
| Windows / Linux / macOS / Android boot manager interplay | documented limitations only |
