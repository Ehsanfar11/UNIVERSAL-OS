# Phase 3 — Guest Profile Contract

Status: draft 1 (2026-12-28). Contract and validation model only: no
hypervisor or VM code is implemented.

- Schema: `schemas/guest-profile.schema.json`
- Rust model: `crates/uhdm-model/src/guest_profile.rs`
- Fixture: `fixtures/profiles/placeholder-linux-guest.json`

## 1. Shape

| Field | Rule |
|---|---|
| `schema_version` | `1` |
| `profile_id` | identifier |
| `os_id` | `android`, `windows`, `linux`, `macos` only |
| `architecture` | one of the catalog architectures; must equal host architecture |
| `backend` | `hvl-native` or `hvl-hosted` |
| `vcpus` | 1–64 |
| `memory_mb` | 256–1048576 |
| `firmware` | `uefi` or `apple_virtualization` |
| `secure_boot` | boolean (virtual Secure Boot) |
| `vtpm` | boolean (virtual TPM 2.0) |
| `disks` | at least one: `image_ref`, `bus` (`virtio_blk` or `nvme`), `size_gb` 1–65536 |
| `network` | list of `{ "model": "virtio_net" }` |
| `display` | `virtio_gpu` or `framebuffer` |
| `input` | unique items from `virtio_keyboard`, `virtio_tablet` |
| `passthrough` | device id list; empty by default |

Unknown fields are rejected by strict parsing.

## 2. OS-specific rules (keyed by `os_id`, not by core branches)

| OS | Rule |
|---|---|
| `windows` | Must use `firmware = uefi`, `secure_boot = true`, `vtpm = true`. A profile without them is refused; with no vTPM 2.0 service the guest is blocked, not silently changed. |
| `macos` | Must use `backend = hvl-hosted` and `firmware = apple_virtualization`. Refused on non-Apple hardware, on Intel Mac hosts, and when two additional macOS instances are already running (SLA cap). |
| `linux`, `android` | No extra hard rule in the profile. Catalog architecture and mode feasibility still apply; Android guest also needs a built guest image and adapter. |

## 3. Host checks (`GuestHostContext`)

- Guest architecture must equal host architecture (no emulation, ADR-013).
- `passthrough` must be empty unless the host has an active IOMMU **and**
  every listed device id has an exact HCD test record.
- OS id must exist in `config/os-catalog.json`; profile architecture must
  be listed for that OS in the catalog.
- Values are untrusted input: validate before use and fail closed.

## 4. Not in this phase

- No HVL profile loader, signature check, VMM device model or vTPM service.
- No running guest and no guest image.
- No support claim from a profile existing in the repository.
