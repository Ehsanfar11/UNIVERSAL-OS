# Phase 3 — UBM Integration Contracts

Status: draft 1 (2026-12-28). Contract and validation model only: no UEFI
application, boot code or firmware write is implemented.

- Schema: `schemas/ubm-entry.schema.json`
- Rust model: `crates/uhdm-model/src/ubm.rs`
- Fixture: `fixtures/ubm/placeholder-linux-native-entry.json`

## 1. Boot entry contract

| Field | Rule |
|---|---|
| `id` | identifier |
| `os_id` | `android`, `windows`, `linux`, `macos` only |
| `mode` | `native` or `instant` |
| `boot_strategy` | `chainload_signed`, `set_boot_next` or `none` |
| `loader_path` | optional ESP-relative safe path; required for native `chainload_signed`; forbidden for native `set_boot_next`/`none` and for Instant |
| `profile_ref` | guest profile reference; required for Instant, forbidden for Native |
| `priority` | integer 0–1000 |
| `enabled` | boolean |

All three strategies are defined before any OS uses them (ADR-014). The
same contract serves every OS:

- Linux Native uses `chainload_signed` with a signed UKI or shim loader.
- Windows Native uses `set_boot_next` to the existing Windows Boot Manager.
- Android Native uses `chainload_signed` only after a port exists.
- macOS Native uses `none`; Apple firmware owns the boot chain.
- Instant entries use `none` and reference a guest profile; UBM starts the
  hypervisor, not the OS loader.

## 2. Validation

`BootEntry::validate_against_catalog(catalog, host_capabilities, implemented_os_ids)`
returns a `ValidationReport` with `valid`, `enabled` and `reasons`. It is
pure and never writes firmware variables or the ESP.

Rules:

1. `os_id` must exist in `config/os-catalog.json`.
2. The mode feasibility for that OS and mode must not be `blocked`.
3. Catalog `blocked_on` codes are checked against host capabilities:
   - `non-uefi-firmware` needs UEFI firmware;
   - `missing-tpm-2.0` needs TPM 2.0;
   - `no-vtpm-2.0-support` needs a hypervisor vTPM 2.0 service;
   - `non-apple-hardware` needs Apple hardware;
   - `intel-mac-host` needs an Apple silicon host;
   - unknown codes fail closed.
4. Unmet gates disable the entry with `blocked_by_catalog` and the blocker
   code as detail.
5. An OS whose implementation is not in the build stays non-selectable and
   gets the explicit reason `not_implemented_in_this_build`.
6. Structure errors (`loader_path_required`, `loader_path_not_allowed`,
   `profile_ref_required`, `strategy_not_allowed_for_instant`, bad path or
   identifier) make the entry invalid.
7. UBM never writes the ESP or partition table. Only `set_boot_next` writes
   a firmware variable, and only from an explicit user menu action.

## 3. Read-only operations covered by the contract

```text
ubm.list_entries()               -> BootEntry[]
ubm.validate_entry(entry_id)     -> ValidationReport
ubm.set_next(entry_id, approval_token) -> Ok   (firmware variable write)
ubm.recovery_entries()           -> BootEntry[]
```

`set_next` is the only firmware write and needs the menu action/approval
token. No ESP write exists in P3.

## 4. Not in this phase

- No UEFI binary, no ESP layout tool, no BootNext write.
- No QEMU/OVMF test harness (P4).
- No claim that any OS entry boots today.
