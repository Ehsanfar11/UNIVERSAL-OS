# Phase 6 — CI Validation

Date: 2026-12-29. Workflow: `.github/workflows/ci.yml` (GitHub Actions,
`ubuntu-latest`).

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

See the live workflow run on GitHub:
`https://github.com/Ehsanfar11/UNIVERSAL-OS/actions`.

Recorded result of the first run triggered by the Phase 6 commit is in
section 4 below (updated after the run completed).

## 4. GitHub run record

_Pending first push of the Phase 6 branch._
