# Phase 5 — CI and Reproducible Builds (Step 8)

Status: written 2026-12-29. CI definitions were updated; local verification
was run on the sandbox host (Ubuntu 24.04.5, no root, no KVM). GitHub Actions
itself was not executed from the sandbox (no network push in this phase).

## 1. Check jobs

`.github/workflows/ci.yml` has these jobs:

| Job | What it runs | Needs QEMU/OVMF? |
|---|---|---|
| `schema-validation` | `python scripts/validate_schemas.py` with `jsonschema==4.26.0` | no |
| `rust-tests` | `cargo test --workspace --locked` (uhdm-model + ubm-manifest: SHA-512, Ed25519 RFC 8032, signed-manifest tamper tests, BootOrder tests) | no |
| `uefi-ubm-build` | `rustup target add x86_64-unknown-uefi`; builds `ubm` and `ubm-payload` with a pinned test manifest trust list; fails if the EFI outputs are missing | no |
| `linux-uki-build` | installs `sbsigntool`, `systemd-boot-efi`, `systemd-ukify`, `busybox-static`, `cpio`, `openssl`, a generic kernel; runs `scripts/linux_userspace.py --sign`; runs `sbverify` on signed and unsigned UKIs (signed must verify, unsigned must fail) | no QEMU; needs ukify/sbsign |
| `ovmf-security-tests` | runs `scripts/setup_ovmf_env.sh` (downloads/extracts QEMU + OVMF + tools to `/tmp/qroot`), then `scripts/phase5_integrated_security.py`, `scripts/ovmf_secureboot_uki_proof.py`, `scripts/ovmf_proof.py`; uploads serial logs + JSON reports as artifacts | yes |

The `ovmf-security-tests` job starts with a tool check step. If QEMU/OVMF or
another tool is missing (download failed or runner without the needed
packages), the step prints `MISSING TOOLS: ...` and the job reports
`skipped_missing_tools=true` in its summary instead of silently passing. The
non-OVMF jobs still run and gate the build.

Artifacts uploaded from the OVMF job:

- `docs/phase-5/evidence/*.serial.log` and `integrated-security-report.json`
- `docs/phase-4/evidence/*.serial.log`, `secureboot-uki-proof-report.json`,
  `ovmf-proof-report.json`
- `/tmp/qroot/TOOL-PROVENANCE.txt`, `/tmp/qroot/TOOL-VERSIONS.txt`

## 2. Tool setup script (`scripts/setup_ovmf_env.sh`)

- **Repeatable, no root:** downloads `.deb` packages with `apt-get` into
  `/tmp/apt-ubm`, extracts them into `/tmp/qroot` with `dpkg-deb -x`, and
  creates `/tmp/sbtools-venv` (`virt-firmware`, `pefile`). No system file is
  modified. It is idempotent (returns immediately when every tool exists).
- **Pinned versions + provenance:** tool versions are written to
  `/tmp/qroot/TOOL-VERSIONS.txt` (QEMU, OVMF SHA-256, sbsign, systemd stub
  SHA-256, kernel + SHA-256, busybox, Python). Every downloaded `.deb` and its
  SHA-256, plus the apt policy candidates, are written to
  `/tmp/qroot/TOOL-PROVENANCE.txt`.
- **Authenticity of downloads:** packages come only from the configured
  Ubuntu repositories through `apt-get`, which verifies repository signatures
  (`InRelease`/`Release` + package hashes) before download. No random URL,
  curl pipe or third-party binary is fetched. `virt-firmware` and `pefile`
  come from PyPI into an isolated venv in `/tmp` (install with pip; pin them
  in the release environment if stricter reproducibility is needed).
- **Kernel package:** `UBM_KERNEL_PKG` pins an exact
  `linux-image-unsigned-*` version; without a pin the script resolves the
  newest unsigned kernel from the repository and records it. The Phase 4/5
  evidence was produced with `linux-image-unsigned-6.8.0-163-generic`
  (`6.8.0-163-generic`).
- **No firmware/disk change:** the script writes only under `/tmp`; the OVMF
  vars file is always a copy; no QEMU run uses a host disk, network or shared
  folder.

## 3. Reproducing the Phase 5 result locally

```sh
# 1. Tools (no root, /tmp only)
bash scripts/setup_ovmf_env.sh

# 2. UEFI target
rustup target add x86_64-unknown-uefi

# 3. Host tests + schemas
cargo test --workspace --locked
python3 -m pip install "jsonschema==4.26.0"
python3 scripts/validate_schemas.py

# 4. Build userspace + UKIs only (sanity check)
python3 scripts/linux_userspace.py --out /tmp/uos-linux-userspace

# 5. Integrated Phase 5 suite (22 scenarios) and Phase 4 regressions
python3 scripts/phase5_integrated_security.py
python3 scripts/ovmf_secureboot_uki_proof.py
python3 scripts/ovmf_proof.py
```

Each harness builds UBM itself with its own `UBM_MANIFEST_TRUST` value, so
the UBM SHA-256 in each report corresponds to the binary that ran in that
harness. Test keys and work files are written under `/tmp` and are never
committed.

## 4. What is reproduced exactly, what is not

| Item | Reproducible? | Note |
|---|---|---|
| Signed manifest bytes + signature verification | yes (deterministic Ed25519) | harness signs per run; signature value differs per key, verification result is deterministic |
| SHA-256/Ed25519 unit vectors | yes | fixed vectors in `crates/ubm-manifest/tests/vectors.rs` |
| Rootfs tree / initrd / UKI structure | yes | scripts build from pinned tool + kernel versions; gzip uses `-n` (no timestamp) |
| UKI binary hash | bit-reproducible only with identical kernel, stub, initrd, cmdline, os-release and ukify version | recorded per run in the report |
| OVMF + QEMU behavior | deterministic for the checked markers | QEMU TCG; timings in logs vary |
| Test keys | no (new keys each run) | only public keys/fingerprints in reports |

## 5. Not covered by CI

- No job runs on the Surface Book 2 or any real hardware.
- No TPM/measured-boot job (blocked; see `docs/phase-5/measured-boot.md`).
- No macOS/Windows/Android build or boot job.
- Pushing this branch / opening a pull request was not done in this phase
  (owner approval required).
