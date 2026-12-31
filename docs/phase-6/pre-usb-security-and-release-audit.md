# Phase 6.1 — Pre-USB Security and Release Audit

Date: 2026-12-30 (UTC). Audited revision: commit
`7c794cfa2611d42af15b235f8841695c0dfda15d` on branch
`freebuff/981754ad2662ba5388bd882f` (PR #1), compared with `main` at
`673bf80dc4759ccf2ca0b763789992f189286d26` ("Initial commit").
This is an independent pre-USB audit of the Phase 6 baseline. No real
hardware was touched; no private or production key was created or enrolled;
no release or tag was created; no firmware variable, ESP or disk was changed.

**Result: NO-GO for a Surface Book 2 USB boot test at this revision.**
Three blocking findings must be fixed and re-tested first: F-01 (TPM policy),
F-02 (UBM self-image measurement), F-03 (unsigned legacy manifest accepted
when Secure Boot is not exactly `1`). The USB checklist is in
[`usb-boot-checklist.md`](usb-boot-checklist.md); it applies only after the
blockers are closed and the owner gives a separate explicit approval.

Tools used: `rustc`/`cargo` 1.75.0, `cargo-audit` 0.23.0 (binary SHA-256
`bff43720181d3927b7907cdb4f32026dd1d1f032b802278cab102f382d4d8ddc`),
RustSec advisory DB commit `55fbfd28e673c42dbf029e5ad0271f8b8c68d22f`
(2026-12-29T23:50:06+01:00), Python 3.12 with `jsonschema==4.26.0`.
Because the audit is a snapshot, rerun the dependency scan immediately before
cutting a release.

## 1. PR diff audit (`main...HEAD`)

`git diff --stat FETCH_HEAD...HEAD`: **167 files changed, 31 408 insertions,
1 deletion**, 10 commits. `main` contained only the initial `README.md`, so
almost the whole repository is added by PR #1.

| Category | Files | Notes |
|---|---|---|
| Rust source / tests | 27 `.rs` | `ubm`, `ubm-manifest`, `uhdm-model`; all reviewed for unsafe I/O and write APIs |
| Python harnesses | 8 `.py` | all test/build scripts; write only under `/tmp` or the tracked evidence directories |
| Shell / workflow | 1 `.sh`, 1 `.yml` | OVMF tool setup; one CI workflow |
| Manifests / locks | 5 `.toml`, 2 `Cargo.lock` | pinned dependencies, UEFI build is a separate workspace |
| Docs | 46 `.md` | Phase 0–6 docs, README, README.fa.md, DOWNLOAD.md |
| Evidence | 48 `.log`, 5 `.json` | serial logs and JSON reports only |
| Other | 1 `.gitignore` | build/cache ignores |

Tracked files are all text (no binary, archive, disk image, EFI binary,
certificate or key file). The largest tracked file is 41 774 bytes. The full
PR adds no `.efi`, `.img`, `.iso`, `.key`, `.pem`, `.crt` or similar file.

Behaviour scan of scripts:

- No host block-device write command: no `dd`, `sgdisk`, `parted`, `fdisk`,
  `efibootmgr` or `SetVariable` call exists in the scripts or UBM. `mkfs.fat`
  runs only on a 64 MiB image file (`esp.img`) inside `/tmp`; QEMU uses that
  image as its ESP.
- UBM has no `SetVariable` call and no file-write API. `ResetSystem` is the
  only runtime service called for control flow.
- The Ubuntu base tarball download is SHA-256 pinned
  (`e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86`);
  test keys are generated under `/tmp` and not written into the tree.
- ADR/README claims were checked against code; the TPM claim mismatch is
  recorded as F-01.

## 2. Dependency audit (Rust)

`Cargo.lock` (host workspace) contains 33 packages; `ubm/Cargo.lock` contains
25 packages. All are registry crates with checksums, no git or path
dependencies outside the workspace. Key crypto packages: `ed25519-dalek
2.1.1`, `ed25519 2.2.3`, `curve25519-dalek 4.1.4`, `sha2 0.10.9`, `signature
2.2.0`, `subtle 2.6.1` (exact pins from `Cargo.toml` plus `Cargo.lock`).

Commands run:

```sh
cargo-audit audit --no-fetch --db /tmp/p61/advisory-db --file Cargo.lock --json
cargo-audit audit --no-fetch --db /tmp/p61/advisory-db --file ubm/Cargo.lock --json
```

| Lockfile | Packages | Vulnerabilities | Warnings |
|---|---|---|---|
| `Cargo.lock` | 33 | **0** | 0 |
| `ubm/Cargo.lock` | 25 | **0** | 0 |

Additional checks: `cargo test --workspace --locked` → **100 passed, 0
failed**; `scripts/validate_schemas.py` → all schemas and data valid;
`scripts/scan_secrets.py` → 166 files scanned, `clean: true`, 0 findings.

Limits and findings:

- RustSec covers Rust crates only. QEMU, OVMF, `swtpm`, `tpm2-tools`, `sbsign`,
  `ukify`, the kernel and Python packages (`jsonschema`, `pefile`) come from
  Ubuntu 24.04 packages or pip and are not covered by `cargo-audit`.
- **F-07 (Medium):** `cargo-audit` is not a CI job; this scan is a one-off
  run. Add a CI job (pinned `cargo-audit` version and advisory DB snapshot)
  so a new advisory fails the build.
- **F-06 (Medium):** third-party Actions are pinned to floating tags
  (`actions/checkout@v4`, `actions/setup-python@v5`,
  `actions/upload-artifact@v4`, `dtolnay/rust-toolchain@stable`). For a
  release gate, pin each Action to a full commit SHA and pin the Rust version
  (CI currently uses `stable`, local toolchain is 1.75.0).

## 3. Anti-rollback policy (UBM + manifest)

Implemented and verified:

- Manifest header line 4 is mandatory `serial=<decimal u64>`; missing,
  duplicate, signed/hex/overflow values are `E_MANIFEST_BAD_SERIAL`
  (`crates/ubm-manifest/src/manifest.rs`, `parse_header`).
- `UBM_MANIFEST_MIN_SERIAL` is compiled into UBM by `ubm/build.rs`;
  `verify_signed()` rejects `header.serial < min_serial` with
  `E_MANIFEST_ROLLBACK` before any entry or file is used.
- The signature covers the canonical bytes (headers and entries); comments
  and insignificant whitespace are not covered. Signature verification is
  `ed25519_dalek::verify_strict` (rejects non-canonical `S` and small-order
  keys); the trust list is compiled in from `UBM_MANIFEST_TRUST`.
- Tested: `p6_05_manifest_rollback_rejected` (`serial=2`, minimum 5,
  validly signed → `E_MANIFEST_ROLLBACK`, no boot), host vector tests
  (boundary, `u64::MAX`, malformed serial) and `p6_06`/`p6_07` for revoked
  and rotated keys.

Limits and findings:

- The minimum is a build constant. Advancing it needs a new UBM build; there
  is no TPM NV monotonic counter. An attacker who can also boot the older UBM
  binary with a lower minimum is only stopped by Secure Boot `db` and, if
  verified, by PCR 8/attestation (attestation is not implemented).
- The rollback check runs before signature verification. A malformed or
  forged header can return `E_MANIFEST_ROLLBACK` instead of
  `E_MANIFEST_UNKNOWN_KEY`; this is an error-code oracle only and does not
  bypass any check, but verification order could be signature first.
- **F-05 (Medium):** `ubm/build.rs` silently accepts an empty
  `UBM_MANIFEST_TRUST` and `UBM_MANIFEST_MIN_SERIAL=0`. That is useful for
  compile-only CI, but a release build could be produced with no trusted key
  and no rollback floor. The build should fail for release unless test-mode
  is explicit, or the release checklist must verify the compiled trust list
  and minimum serial from the build log/hash. Duplicate key IDs in the trust
  list are also not rejected (first match wins).
- **F-03:** the unsigned manifest path bypasses the trust list and serial
  check entirely whenever Secure Boot is not exactly `1` (see section 5).

## 4. TPM policy: optional versus required

Current code (`ubm/src/bin/ubm.rs`, build `ubm-p6-1`):

| Condition | UBM behaviour | Evidence |
|---|---|---|
| TPM present, `HashLogExtendEvent` succeeds | Extends PCR 8 for `ubm_policy`, `ubm_image`, `manifest`, `uki`; guest reads PCR 8 | `p6_01`, `p6_02` |
| TPM absent | Logs `tpm status=ABSENT policy=continue_unmeasured`; all measurements `SKIPPED`; **boot continues** | `p6_03` |
| TPM present, measurement fails | Logs `measure ... result=FAIL` and **continues to the next step** (the `measure()` comment says a failure "does not stop the boot decision") | `p6_04` serial log |
| TPM present, `ubm_image` self-read fails | Logs `result=SKIPPED reason=SELF_FILE_UNAVAILABLE`; boot continues | code path only |

**F-01 (Blocker, High) — TPM is effectively optional at UBM level and the
documented fail-closed behaviour is indirect.**

`p6_04_tpm_failure_injection` does end in recovery, but the serial log shows
why: after `measure label=manifest result=FAIL`, UBM validates the entry,
decides, logs `measure label=uki result=FAIL`, and then calls `LoadImage`.
`LoadImage` returns `0x8000000000000003` (`EFI_DEVICE_ERROR`) — OVMF's
firmware TPM measurement of the loaded image fails because `swtpm` is dead —
so UBM logs `reason=LOAD_IMAGE_FAILED` and resets into recovery. UBM itself
did not stop on the failed PCR extend, and with an absent TPM it never
fails closed at all (`p6_03` boots). On another firmware, `LoadImage` may not
measure the image or may return a different status, so the recovery in
`p6_04` cannot be treated as UBM's TPM policy.

There is no build or runtime setting to choose `optional` or `required`.
The Phase 6 report, `tpm-measured-boot.md` and both READMEs overstated the
result ("UBM fails closed on TPM failure"). Those claims are corrected in
this audit; the measured-boot implementation itself is unchanged.

Required before USB:

1. Add an explicit build-time policy, e.g. `UBM_TPM_POLICY=required|optional`
   (default `required` for release builds; `optional` only for explicit test
   builds).
2. In `required` mode, fail closed into recovery when: TPM is absent; any
   `HashLogExtendEvent` returns non-success; or a required measurement (such
   as `ubm_image`) is skipped. Log a distinct reason code (e.g.
   `E_TPM_REQUIRED_ABSENT`, `E_TPM_MEASURE_FAILED`).
3. Bump the UBM build id, add required+absent and required+failure scenarios
   that expect UBM's own recovery reason (not `LOAD_IMAGE_FAILED`), rerun
   Phase 4/5/6 suites and CI, then update evidence and docs.

**F-02 (High) — UBM self-image measurement depends on a fixed path.**
`ubm_image` is measured by reading `/EFI/BOOT/BOOTX64.EFI`. If UBM is
launched from another path (for example `/EFI/UniversalOS/ubm.efi` or a
different filename), the read fails, the event is `SKIPPED`, and boot
continues. A required-policy build must fail closed on this or obtain its
own image buffer from the firmware `LOADED_IMAGE_PROTOCOL`.

Measured boot remains evidence, not enforcement: Secure Boot blocks
untrusted code; PCR 8 work is virtual-TPM-only (`swtpm`); PCR 0–7, remote
attestation, sealing and hardware TPM were not tested.

## 5. Trust chain and recovery paths

Validated chain (Secure Boot on, signed manifest, TPM either present or
optional): firmware verifies signed UBM → UBM reads `SecureBoot`,
`SetupMode`, `BootOrder`, `BootNext` (read-only) → reads manifest and
`ubm.cfg.sig` → verifies Ed25519/serial/key-id → strict entry parsing
(pattern, OS/mode/strategy combinations, priority ≤ 1000, safe loader path,
PE32+ x86-64 EFI app bounds, SHA-256) → selects highest-priority valid
enabled entry → re-reads, re-validates and re-hashes the selected buffer →
measures policy, UBM image, manifest, UKI → `LoadImage(SourceBuffer=IMG_BUF)`
→ `StartImage` → event log → `ResetSystem(EfiResetCold)`.

Recovery and failure paths reviewed:

| Path | Behaviour |
|---|---|
| Missing config / too large / bad header / bad signature / unknown key / rollback / invalid strict entry | `manifest_reject` → event log → `ResetSystem(EfiResetCold)`, no boot |
| All entries invalid/disabled | `ALL_ENTRIES_REJECTED_OR_DISABLED` → recovery reset |
| Selected file re-read or re-hash failure | recovery reset |
| `LoadImage` / `StartImage` failure, including Secure Boot rejection | logged with UEFI status → recovery reset |
| Recovery request via UKI command line (`uos.recovery=1`) | cannot bypass firmware UKI signature check (`p6_13`) |

Good properties confirmed: no write API; manifest strict mode rejects
unknown fields; verified buffer is the one passed to `LoadImage`; hash
recheck immediately before load; path traversal rejects `..`, `.`, `//`,
backslash and non-ASCII.

Findings:

- **F-03 (Blocker, High) — unsigned legacy manifest fallback.** In `run()`,
  `secure_boot_on` is `sb == Some(1)`. If the `SecureBoot` variable is `0`
  **or cannot be read (`UNKNOWN`)**, a manifest without `.sig` is accepted
  (`policy=legacy_allowed_secureboot_off`) with no signature, no trust list
  and no `serial` check. This was intended as a Phase 4/5 control when
  Secure Boot is off, but it is compiled into every UBM, and an `UNKNOWN`
  read fails open. Release UBM must compile this path out (feature flag or
  separate build) and treat `UNKNOWN` as fail-closed when enforcing signed
  manifests.
- **F-04 (Medium) — recovery is only a cold reset.** There is no recovery
  UKI, no on-screen reason UI and no BootNext write. If the firmware keeps
  UBM first in `BootOrder`, a rejected boot can reset in a loop until the
  user removes the USB device or selects another boot target. The USB
  checklist therefore requires one-time boot selection and removal of the
  USB stick before the next reset/boot.
- **F-05** and **F-01/F-02** above also apply to the trust chain.

## 6. Release file and artifact audit

Repository state:

- GitHub API on 2026-12-30: `GET /repos/Ehsanfar11/UNIVERSAL-OS/releases` →
  `[]`; `/tags` → `[]`. No release and no tag exist yet. PR #1 is open from
  `freebuff/981754ad2662ba5388bd882f` to `main`.
- `git ls-files` contains 167 text files only: 48 `.log`, 46 `.md`, 28
  `.json`, 27 `.rs`, 8 `.py`, 5 `.toml`, 2 `.lock`, 1 `.yml`, 1 `.sh`, 1
  `.gitignore`. No binaries, keys, certificates, EFI images or disk images.
- `scan_secrets.py`: 166 files scanned, 0 findings. The evidence JSON files
  contain only descriptive labels such as `private_key_location:
  "ephemeral /tmp work directory only (not committed)"`, never key material.
- A scan across all git revisions for PEM/OpenSSH/PGP private-key blocks,
  GitHub tokens and AWS key IDs found only the detector regexes inside
  `scripts/scan_secrets.py`; no secret was ever committed.

CI artifacts of the final green run `52638235918` (commit `7c794cf`) were
downloaded and inspected. ZIP SHA-256 values match the digests reported by
the GitHub API:

| Artifact | ID | Size | SHA-256 | Content |
|---|---|---|---|---|
| `linux-uki-build-log` | 18193554123 | 1 367 B | `a1976f7406c1f310068bb9a84f1a56488d696409b1664c6d2bf4c582578658c2` | pip/ukify output, `/tmp` paths and hashes |
| `linux-uki-build-report` | 18194896030 | 1 941 B | `9a44a82b9925c15902a3124f37bc58f68701213fc1394b677f2fb3f86af8ddd7` | JSON build report (paths, hashes, sizes) |
| `ovmf-evidence` | 18193299682 | 233 743 B | `6c9e813f4c718e12a4a359e02537cad9b21dcdb92ad0ee7c7fea8e14a27c5ffe` | 48 serial logs + 5 JSON reports |
| `ovmf-tool-provenance` | 18194337878 | 2 834 B | `45893d22cec41553b6ddd868a58efce6ed4da8b6fb277f614d7bc40bf7ff1aa0` | `.deb` SHA-256 list, tool versions |

All four were scanned for private-key blocks and token patterns: 0 findings.
Only JSON and `.txt`/`.log` files are present. Artifacts expire on
2027-03-29; a permanent release must attach copies or rebuild from the tagged
source.

Release gate rules (allowed / forbidden):

| Allowed in a release | Forbidden in a release |
|---|---|
| Source archive of the tagged commit | Private keys, seeds, `.key/.pem/.p12/.pfx/.jks/.der/.crt/.cer/.ppk` files |
| Docs, serial logs, JSON evidence, tool provenance, build report | Test keys or test certificates (even public/private pairs) |
| `SHA256SUMS` file and release notes stating test-only limits | Production-signed or test-signed EFI binaries presented as ready hardware images |
| CI artifacts verified by SHA-256 | Firmware variable dumps, disk images, tokens, CI secrets |

Findings:

- **F-06 (Medium):** floating Action tags and `stable` Rust in CI (see
  section 2).
- **F-07 (Medium):** no `cargo-audit` CI gate (see section 2).
- **F-08 (Low/process) — pending publication (2026-12-31):** no release,
  tag or `SHA256SUMS` exists yet. The first tagged source snapshot
  `v0.6.0-phase6` is prepared as an experimental virtual-environment
  snapshot with a planned attached `SHA256SUMS` for the generated source
  archives, labelled as not hardware validation. Publication is blocked on
  the owner merging PR #1 and creating the tag/release; evidence artifacts
  still expire in 90 days, so rebuild from the tagged source for permanent
  proof.
- `.gitignore` did not ignore key/certificate extensions; this audit adds
  ignore patterns for them. This is not a security boundary; the content
  scan remains the gate.

## 7. Findings summary

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| F-01 | **Blocker / High** | TPM policy | TPM is optional at UBM level; no required/optional setting; failure recovery in `p6_04` is caused by OVMF `LoadImage` failure, not UBM; docs overstated fail-closed | **Fixed in code (build `ubm-p6-2`)** — required by default; `dev-optional-tpm` test-only |
| F-02 | **High** | TPM policy | Self-image measurement reads fixed `/EFI/BOOT/BOOTX64.EFI`; missing file is `SKIPPED` and boot continues | **Fixed in code (build `ubm-p6-2`)** — dynamic loaded-image path; strict `E_SELF_IMAGE_UNAVAILABLE` |
| F-03 | **Blocker / High** | Trust chain | Unsigned legacy manifest accepted when `SecureBoot` is `0` or unreadable (`UNKNOWN`); bypasses signature/trust/serial | **Fixed in code (build `ubm-p6-2`)** — signed only; `E_SECUREBOOT_UNKNOWN`/`E_SECUREBOOT_DISABLED` fail closed |
| F-04 | Medium | Recovery | Recovery is only cold reset; no recovery image/UI; reset loop is possible if UBM stays first boot option | Open (design; checklist mitigates) |
| F-05 | Medium | Anti-rollback / build | Empty trust list, `MIN_SERIAL=0` and duplicate key IDs accepted silently at build time | **Fixed** — build fails closed unless `UBM_BUILD_TEST_MODE=1` |
| F-06 | Medium | Supply chain | CI Actions use floating tags; `stable` Rust in CI | **Fixed** — Actions pinned to full commit SHAs; Rust pinned to 1.75.0; pip pinned |
| F-07 | Medium | Dependencies | `cargo-audit` not in CI; scan is one-off | **Fixed** — `cargo-audit` 0.23.0 CI job with SHA-256-verified binary |
| F-08 | Low | Release | No release/tag/`SHA256SUMS`; CI artifacts expire | **Pending publication** — `v0.6.0-phase6` prepared; owner must merge PR #1 then create tag/release with `SHA256SUMS` (not hardware validation) |

Verified controls (no blocker):

- 100 Rust tests, schema validation and secret scan pass on audit date.
- `cargo-audit` 0 vulnerabilities / 0 warnings in both lockfiles with the
  RustSec DB snapshot of 2026-12-29.
- Ed25519 uses `verify_strict`; `serial` is mandatory and rollback is
  rejected; rotation/revocation tested.
- No secret, private key, certificate, binary or oversized artifact in the
  repository or in the four CI artifacts inspected; no secret in git
  history.
- UBM has no write API; path traversal, hash mismatch, strict fields,
  oversized/missing config, priority range and recovery-request bypass are
  rejected and tested.
- Every tracked file is text; no unsafe release artifact was published.

## 8. Go / No-Go decision

**No-Go for the Surface Book 2 USB boot test at commit `7c794cf`.** The
blockers are F-01, F-02 and F-03. The existing virtual-environment evidence
remains valid for what it actually tested, but it does not establish a
required-TPM policy or a production trust chain.

**Remediation status (build `ubm-p6-2`): the GO gate stays LOCKED.** F-01,
F-02, F-03, F-05, F-06 and F-07 are fixed in code, covered by tests, and the
remediation commit `50db71b` has a green GitHub Actions run
(`52873073873`); the final docs commit `4a51c6b` also passed 6/6 jobs in run
`52874395152`. F-04 (cold-reset recovery/reset-loop note) remains open, and
all five manual Surface Book 2 hardware checks below remain open. A USB boot
still needs the owner's separate explicit written approval for the named
device and the manual hardware checks
(see [`usb-boot-checklist.md`](usb-boot-checklist.md)). No real hardware,
firmware variable, ESP or internal disk was touched.

What changed for the remediation:

1. **F-01 — required TPM policy.** Production UBM requires an
   `EFI_TCG2_PROTOCOL`. TPM absent fails closed with
   `E_TPM_REQUIRED_ABSENT`; a non-success `HashLogExtendEvent` fails closed
   inside UBM with `E_TPM_MEASURE_FAILED` before any manifest entry or
   `LoadImage`. Only the explicit Cargo feature `dev-optional-tpm` restores
   the old log-and-continue behaviour for QEMU controls.
2. **F-02 — dynamic self-measurement.** UBM resolves its own image path from
   `EFI_LOADED_IMAGE_PROTOCOL` device path (`MEDIA_FILEPATH_DP`) and reads
   it into a dynamic pool buffer. Missing metadata, malformed path, or a
   failed/empty read fails closed with `E_SELF_IMAGE_UNAVAILABLE`.
3. **F-03 — signed manifest only.** Production UBM requires
   `SecureBoot=ENABLED`; `UNKNOWN` fails closed with `E_SECUREBOOT_UNKNOWN`
   and `DISABLED` with `E_SECUREBOOT_DISABLED`. A missing signature always
   fails closed with `E_MANIFEST_UNSIGNED`. The unsigned legacy path is only
   compiled in with the explicit `dev-unsigned-manifest` feature and logs a
   `WARNING ... test build only` line every time.
4. **F-05 — build-time trust policy.** `ubm/build.rs` rejects an empty
   `UBM_MANIFEST_TRUST`, `UBM_MANIFEST_MIN_SERIAL < 1`, and duplicate key
   IDs unless `UBM_BUILD_TEST_MODE=1` is explicitly set (duplicates are
   rejected even then). Release builds therefore fail closed at compile
   time. `verify_signed` keeps the `u64` serial floor; tests cover empty
   trust lists, zero and downgraded serials.
5. **Additional code bugs fixed.** `is_safe_loader_path` now splits segments
   and rejects `.`/`..`/empty segments at any position (including `/./`,
   `/../`, `/foo/./bar`, `/foo/../bar`, backslashes and `//`). The static
   64 MiB BSS image buffer was removed; entry and self-image reads use
   bounded (`<= 64 MiB`) dynamic UEFI pool allocation and are freed after
   use. Direct COM1 port `0x3F8` writes are compiled only with
   `dev-legacy-serial` (off by default in release builds).
6. **F-06/F-07 — CI hardening.** All Actions are pinned to full commit SHAs
   with version comments, Rust is pinned to 1.75.0, pip packages are pinned
   (`jsonschema==4.26.0`, `pefile==2024.8.26`), clippy runs with `-D
   warnings` for the workspace and the UEFI crate, and a `cargo-audit`
   0.23.0 job verifies the pinned binary SHA-256 and audits both lockfiles.

Verification recorded for build `ubm-p6-2` (see section 10):
workspace tests, UEFI helper tests, clippy (`-D warnings`), `cargo-audit`
(0 vulnerabilities), secret scan, schema validation, Phase 5/6 suites,
Phase 6 Ubuntu guest, Phase 4 Secure Boot+UKI and Phase 4 OVMF regressions,
and a green GitHub Actions run on the remediation commit. The detailed
results and commit are in section 10.

**Release decision:** do not label `v0.6.0-phase6` as production-ready or
hardware-validated. The tag/release `v0.6.0-phase6` is prepared as
**"v0.6.0-phase6 — Experimental Virtual-Environment Snapshot (NOT for real
USB / Surface Book 2 hardware yet)"** with planned attached `SHA256SUMS` for
the source archives and no keys, EFI binaries or disk images. Publication
still needs the owner to merge PR #1 (verified cleanly mergeable, LICENSE
preserved) and create the annotated tag/release. F-08 stays pending until
that publication; F-04 and the five manual hardware checks remain open, and
the hardware GO gate stays LOCKED.

## 9. Documentation corrections made by this audit

- `docs/phase-6/tpm-measured-boot.md`: `p6_04` row and text now state that
  UBM logs `FAIL` and continues, and recovery came from firmware
  `LoadImage` failure; F-01 is linked.
- `docs/phase-6/final-report.md`: `p6_04` wording and USB readiness section
  updated to the Phase 6.1 NO-GO and blocker list.
- `README.md`, `README.fa.md`: TPM claim corrected; audit and checklist
  links added; release wording made conditional.
- `DOWNLOAD.md`: release status and release-gate checklist added.
- `.gitignore`: key/certificate ignore patterns added.

## 10. Phase 6.2 remediation verification record (build `ubm-p6-2`)

Local verification (2026-12-30, isolated workspace; no real hardware):

| Check | Result |
|---|---|
| `cargo test --workspace --locked` | **102 passed, 0 failed** (includes new build-policy tests and empty-trust / zero / downgraded serial tests) |
| `cargo test --manifest-path ubm/Cargo.toml --lib` (test mode) | **3 passed, 0 failed** (`is_safe_loader_path`: `/./`, `/../`, `/foo/./bar`, `/foo/../bar`, backslash, `//`, normalized paths) |
| `cargo clippy --workspace --locked --all-targets -- -D warnings` | **no warnings** |
| UBM clippy (default production features, `dev-legacy-serial,dev-optional-tpm`, and all `dev-*` features) | **no warnings** |
| `cargo-audit` 0.23.0 (`Cargo.lock` 33 packages, `ubm/Cargo.lock` 25 packages) | **0 vulnerabilities, 0 warnings** |
| `scripts/validate_schemas.py` (jsonschema 4.26.0) | **all valid** |
| `scripts/scan_secrets.py` | **172 files, 0 findings, clean** |
| `scripts/phase6_integrated_security.py` | **16/16 PASS** |
| `scripts/phase5_integrated_security.py` | **22/22 PASS** |
| `scripts/ovmf_secureboot_uki_proof.py` | **6/6 PASS** |
| `scripts/ovmf_proof.py` | **5/5 PASS** |
| `scripts/phase6_ubuntu_guest.py` | **PASS** (Ubuntu 24.04 base guest + corrupt-rootfs recovery with TPM present) |
| ESP images | SHA-256 unchanged in every QEMU scenario |
| Production build policy | release build with empty trust list / `MIN_SERIAL=0` fails at build time (CI step verifies) |

New Phase 6 scenarios and what they prove:

- `p6_03_tpm_absent_required` (production build, no `-tpmdev`): UBM fails
  closed itself with `E_TPM_REQUIRED_ABSENT`; no manifest entry or userspace.
- `p6_03b_optional_tpm_absent_control` (explicit `dev-optional-tpm` build):
  old ABSENT/SKIPPED continue path still boots to userspace under the
  test-only feature.
- `p6_04_tpm_failure_injection` (production build, swtpm killed after UBM
  start): UBM logs `result=FAIL tcg2_status=...` and fails closed itself
  with `E_TPM_MEASURE_FAILED` before `LoadImage`; `LOAD_IMAGE_FAILED` never
  appears.
- `p6_16_self_image_unavailable` (explicit `dev-self-image-fail` fault
  injection): UBM fails closed with `E_SELF_IMAGE_UNAVAILABLE`.
- `p6_17_unsigned_manifest_secureboot_unknown` (production build, plain
  OVMF vars with `SecureBoot=UNKNOWN`, unsigned manifest): UBM fails closed
  with `E_SECUREBOOT_UNKNOWN`; `legacy_allowed` and `dev_unsigned_manifest`
  never appear.
- `p6_05`–`p6_13` (manifest rollback, revocation, rotation, traversal,
  priority, hash mismatch, config missing/too large, rogue recovery UKI) run
  with TPM present so the production required-TPM policy is satisfied
  before the manifest/entry checks; all still PASS.

Regenerated evidence is in `docs/phase-6/evidence/`,
`docs/phase-5/evidence/` and `docs/phase-4/evidence/` (new build id
`ubm-p6-2` in serial logs). The old `p6_03_tpm_absent_control` log was
removed and replaced by `p6_03_tpm_absent_required` and
`p6_03b_optional_tpm_absent_control`.

CI verification: GitHub Actions run
[`52873073873`](https://github.com/Ehsanfar11/UNIVERSAL-OS/actions/runs/52873073873)
completed **success** for remediation commit
`50db71b9454f5f056cbfc32f4d7b1c3cff126cb5` (all six jobs:
schema-validation, rust-tests + clippy, cargo-audit, uefi-ubm-build,
linux-uki-build, ovmf-security-tests; none skipped). The GO gate remains
**LOCKED**: all automated tests and CI checks above are green, but a real
USB boot still needs the owner's separate explicit written approval for the
named Surface Book 2 and date, plus the manual hardware verification items
below.

Remaining manual hardware verification (cannot be done locally and was not
done):

1. Real UEFI firmware `EFI_LOADED_IMAGE_PROTOCOL` device path for UBM on
   the Surface Book 2 (dynamic self-image path and measurement).
2. Real TPM 2.0 presence, `HashLogExtendEvent` into PCR 8, and observed
   behavior if the firmware TPM/TCG2 differs from OVMF + `swtpm`.
3. No hang/fault on real firmware without legacy COM1 (production build
   never writes port `0x3F8`).
4. Production signing keys (owner-controlled, not in Git), Secure Boot
   enrollment, and a signed UKI on the target device.
5. Actual USB boot, read-only ESP contents, unchanged internal disk/ESP/
   boot configuration, and BitLocker state after the test — only under the
   checklist and a separate explicit owner approval.

No binary, private key, certificate, EFI image or secret was added to the
repository. PR #1 is verified cleanly mergeable with `main` and preserves
`LICENSE`; CI run `52943536260` on commit `6b2a67c` passed 6/6 jobs. The
`v0.6.0-phase6` source snapshot is prepared for publication, but no tag or
release exists yet because the connected GitHub app cannot write tags,
releases or merges. The owner must merge PR #1, confirm green CI on `main`,
then create the annotated tag and release with `SHA256SUMS`. F-08 stays
pending; F-04 (recovery/reset-loop design) and the five manual Surface Book
2 hardware checks remain open and the hardware GO gate stays **LOCKED**.
