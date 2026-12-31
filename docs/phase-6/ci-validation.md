# Phase 6 — CI Validation

Date: 2026-12-29. Workflow: `.github/workflows/ci.yml` (GitHub Actions,
pinned to `ubuntu-24.04`).

## 1. What the workflow runs

| Job | Steps | What it proves |
|---|---|---|
| `schema-validation` | checkout, Python 3.12, `pip install jsonschema==4.26.0`, `python scripts/validate_schemas.py`, `python scripts/scan_secrets.py` | Schemas/fixtures valid (incl. manifest `serial`); no private keys/certs/tokens in the tree |
| `rust-tests` | `dtolnay/rust-toolchain@stable`, `cargo test --workspace --locked` | 100 host tests (Ed25519/SHA-512 vectors, manifest tamper/rollback, UHDM model, contracts) |
| `uefi-ubm-build` | Rust with `x86_64-unknown-uefi`, `UBM_MANIFEST_TRUST=""`, `UBM_MANIFEST_MIN_SERIAL="0"`, release build, `sha256sum` | UBM and payload build for UEFI from the pinned `Cargo.lock` |
| `linux-uki-build` | apt install `sbsigntool systemd-boot-efi systemd-ukify busybox-static cpio openssl linux-image-virtual`, `scripts/linux_userspace.py --sign --manifest-key`, `sbverify` positive + negative check, upload report | UKI variants build and signature verification works (signed verifies, unsigned rejected) |
| `ovmf-security-tests` | `scripts/setup_ovmf_env.sh` (QEMU, OVMF, sbsign, ukify, busybox, swtpm, tpm2-tools in `/tmp/qroot`), then `phase5_integrated_security.py`, `phase6_integrated_security.py`, `phase6_ubuntu_guest.py`, `ovmf_secureboot_uki_proof.py`, `ovmf_proof.py`; upload tool provenance/versions and `docs/phase-{4,5,6}/evidence/` | Full OVMF/QEMU/swtpm security suites; skipped-tool reporting if setup fails on a runner |

CI uses only `contents: read`, no secrets, no hardware access. All keys are
generated per run in `/tmp` and uploaded evidence never contains private keys.

Tool versions and provenance come from `scripts/setup_ovmf_env.sh`
(`TOOL-PROVENANCE.txt`: Ubuntu `.deb` SHA-256 + apt policy;
`TOOL-VERSIONS.txt`: QEMU/OVMF/swtpm/tpm2-tools/sbsign/ukify/kernel hashes),
uploaded as artifacts.

## 2. Local pre-push verification (same commands as CI)

Run on 2026-12-29 in the sandbox (no root, TCG):

| Check | Result |
|---|---|
| `cargo test --workspace --locked` | 100 passed, 0 failed |
| `validate_schemas.py` | PASS |
| `scan_secrets.py` | clean (161 files) |
| `phase5_integrated_security.py` | 22/22 PASS |
| `phase6_integrated_security.py` | 13/13 PASS |
| `phase6_ubuntu_guest.py` | PASS (valid + corrupt-rootfs recovery) |
| `ovmf_secureboot_uki_proof.py` | 6/6 PASS |
| `ovmf_proof.py` | 5/5 PASS |

## 3. Real GitHub Actions result

**Run [`52636392703`](https://github.com/Ehsanfar11/UNIVERSAL-OS/actions/runs/52636392703)
(commit `cce831f`, pull request #1) completed with conclusion `success` at
`2026-12-29T23:33:18Z`.**

| Job | Result | Notes |
|---|---|---|
| JSON Schema validation | success | includes content secret scan |
| Rust tests | success | `cargo test --workspace --locked` |
| UBM UEFI build | success | `ubm.efi` + `ubm-payload.efi` built |
| Linux userspace and UKI build + signature check | success | `sbverify` accepts signed UKI and rejects unsigned UKI |
| OVMF security scenarios (QEMU, TCG) | success | tool setup + all five suites ran, none skipped |

OVMF job steps observed in run `52636392703`:

- Set up QEMU/OVMF/Secure Boot tools in /tmp (no root) — success
- Run Phase 5 integrated security suite — success (22/22 PASS)
- Run Phase 6 integrated security and TPM measured-boot suite — success (13/13 PASS)
- Run Phase 6 Ubuntu 24.04 base guest test — success (guest + corrupt-rootfs recovery PASS)
- Run Phase 4 Secure Boot + UKI regression — success (6/6 PASS)
- Run Phase 4 UBM OVMF regression — success (5/5 PASS)
- Report skipped OVMF tests — **skipped** (nothing was skipped)

Artifacts produced by that run:

| Artifact | ID | Size |
|---|---|---|
| `ovmf-evidence` (Phase 4/5/6 serial logs + JSON reports) | 18194320972 | 233 797 B |
| `linux-uki-build-report` | 18193273757 | 1 938 B |
| `linux-uki-build-log` | 18192934878 | 1 368 B |
| `ovmf-tool-provenance` (deb SHA-256 + tool versions) | 18191909567 | 2 834 B |

Runner environment: GitHub-hosted `ubuntu-24.04` (24.04.5), QEMU/OVMF/swtpm
from Ubuntu 24.04 packages installed under `/tmp/qroot` (same pinning as
local), TCG only (no KVM), no root, no secrets.

## 4. Problems found and fixed while making CI pass

Real CI runs exposed issues that local runs did not. All were fixed in the
workflow/scripts; the final run above is green.

1. `ubuntu-latest` was Ubuntu 26.04 with different package names: OVMF tool
   setup failed and the old workflow silently *skipped* the suites while
   still reporting success. Fixed: pin `ubuntu-24.04`; the OVMF job now fails
   if tool setup or checks fail (no silent skip); jobs have timeouts.
2. UKI job hung pulling `linux-image-virtual` on 26.04; fixed by the pinned
   runner. `ukify` also needed `pefile` and a system-stub fallback when
   `/tmp/qroot` is absent (`scripts/linux_userspace.py`).
3. `setup_ovmf_env.sh` aborted on a fresh host: the provenance block hashed
   an unmatched `/tmp/sbdebs/*.deb` glob under `set -euo pipefail`. Fixed
   with `nullglob` and hashing only existing files.
4. `/boot/vmlinuz-*` is root-only on GitHub runners; the UKI job now copies
   the generic kernel to `/tmp/kernel-test/` with `sudo` and passes it as
   `UKI_KERNEL`.
5. Phase 5 `14_corrupt_initramfs` depended on kernel panic wording and on
   "Run /init as init process" being absent. On the runner the kernel prints
   that line while probing fallback init paths and panics with "No working
   init found". The test now requires `Initramfs unpacking failed` and no
   userspace markers (`UOS_INIT:`, `LINUX_USERS:`).
6. Phase 6 `p6_04_tpm_failure_injection` killed `swtpm` 0.7 s after QEMU
   start; on the slower runner OVMF hung in TPM init with no serial output.
   The harness now kills `swtpm` only after `UBM: start` appears on serial,
   which is a real mid-operation failure: UBM logs TPM `PRESENT`, two
   measurements `OK`, then `result=FAIL tcg2_status=0x8000000000000003` and
   fails closed into recovery (`reset_cold mode=recovery`). See
   `docs/phase-6/tpm-measured-boot.md`.

Limits of CI: the runner has no hardware TPM, no Surface Book 2 hardware and
no KVM; all QEMU runs use TCG and virtual `swtpm`. CI evidence therefore
does not change any hardware-support status.
