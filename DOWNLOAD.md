# Download and Release Guide / راهنمای دانلود و انتشار

This repository ships **source, build scripts, reports and serial-log
evidence**, not pre-built binaries. Binaries are rebuilt from source so every
artifact can be checked against the recorded hashes. No private key, test
key, signing certificate or secret is committed.

این مخزن شامل **سورس، اسکریپت‌های ساخت، گزارش‌ها و لاگ‌های سریال** است، نه
فایل‌های باینری آماده. همه باینری‌ها از سورس ساخته می‌شوند تا هش آن‌ها با
گزارش‌ها قابل بررسی باشد. هیچ کلید خصوصی، کلید تست، گواهی امضا یا Secret در
مخزن قرار ندارد.

## 1. Official download links / لینک‌های رسمی دانلود

| Resource | Link |
|---|---|
| Source code (main branch ZIP) | https://github.com/Ehsanfar11/UNIVERSAL-OS/archive/refs/heads/main.zip |
| Repository | https://github.com/Ehsanfar11/UNIVERSAL-OS |
| Releases (version tags and downloadable snapshots) | https://github.com/Ehsanfar11/UNIVERSAL-OS/releases |
| CI workflow runs + evidence artifacts (serial logs, JSON reports, tool versions) | https://github.com/Ehsanfar11/UNIVERSAL-OS/actions |
| Phase 6 final report | `docs/phase-6/final-report.md` |
| Phase 6 evidence reports (JSON) | `docs/phase-6/evidence/` |
| Phase 5 / Phase 4 regression evidence | `docs/phase-5/evidence/`, `docs/phase-4/evidence/` |

### Release artifacts / خروجی‌های انتشار

The CI workflow uploads these artifacts for every run:

- `ovmf-tool-provenance` — `.deb` SHA-256 provenance + tool versions;
- `ovmf-evidence` — serial logs and JSON reports for Phase 4, 5 and 6;
- `linux-uki-build-report` — UKI/initramfs build report with hashes.

Release status (2026-12-31): **no tag or GitHub Release exists yet.** The
first tagged source snapshot `v0.6.0-phase6` is prepared as
**"v0.6.0-phase6 — Experimental Virtual-Environment Snapshot (NOT for real
USB / Surface Book 2 hardware yet)"**. It is pending the owner merging PR #1
into `main` (verified cleanly mergeable with LICENSE preserved) and a green
CI run on `main`, then creating the annotated tag and releasing source
archives with an attached `SHA256SUMS` file. The release must contain no
compiled/signed `.efi` binaries, disk images, certificates or private keys.
Phase 6.1 blockers F-01/F-02/F-03 are fixed in the Phase 6.2 remediation
(UBM build `ubm-p6-2`); CI run `52943536260` on commit `6b2a67c` passed 6/6
jobs including `cargo-audit` 0.23.0 with 0 vulnerabilities. **The Surface
Book 2 USB GO gate stays LOCKED**: F-04 (reset-loop recovery limitation) and
the five manual Surface Book 2 hardware checks remain open. See
[`docs/phase-6/pre-usb-security-and-release-audit.md`](docs/phase-6/pre-usb-security-and-release-audit.md)
and [`docs/phase-6/usb-boot-checklist.md`](docs/phase-6/usb-boot-checklist.md).

Release assets must stay source/text/JSON/log or provenance only. Never
attach private keys, certificates, test keys or pre-signed EFI images. The
release page URL above is the single download page for those assets.

وضعیت انتشار (۲۰۲۶-۱۲-۳۱): هنوز هیچ تگ یا GitHub Release ساخته نشده است.
نسخه مبدأ `v0.6.0-phase6` با عنوان «نسخه آزمایشی محیط مجازی (هنوز برای USB
واقعی یا Surface Book 2 مناسب نیست)» آماده انتشار است و منتظر ادغام PR #1 در
`main` توسط مالک (بدون تعارض با LICENSE) و سبز شدن CI روی `main` است. پس از آن
تگ annotate و Release با آرشیوهای مبدأ و فایل `SHA256SUMS` ساخته می‌شود.
یافته‌های F-01/F-02/F-03 در بازسازی فاز ۶.۲ (UBM build `ubm-p6-2`) رفع شده‌اند و
اجرای CI با شناسه `52943536260` روی کامیت `6b2a67c` هر ۶ کار را با موفقیت گذراند
(شامل `cargo-audit` 0.23.0 با ۰ آسیب‌پذیری). **دروازه GO برای Surface Book 2
همچنان بسته است**: F-04 و پنج بررسی دستی سخت‌افزار Surface Book 2 باز هستند.
راهنما:
[`docs/phase-6/pre-usb-security-and-release-audit.md`](docs/phase-6/pre-usb-security-and-release-audit.md)
و [`docs/phase-6/usb-boot-checklist.md`](docs/phase-6/usb-boot-checklist.md).
هرگز کلید خصوصی، گواهی، کلید تست یا تصویر EFI امضاشده را پیوست نکنید.

## 2. Build from source / ساخت از سورس

Requirements: Rust 1.75+ with target `x86_64-unknown-uefi`, Python 3.12+,
`jsonschema==4.26.0`, and (for OVMF tests) network access to Ubuntu packages.

```sh
# host tests + schema + secret scan
cargo test --workspace --locked
python -m pip install "jsonschema==4.26.0"
python scripts/validate_schemas.py
python scripts/scan_secrets.py

# UEFI UBM compile-only test build (explicit test mode)
rustup target add x86_64-unknown-uefi
UBM_BUILD_TEST_MODE=1 UBM_MANIFEST_TRUST="" UBM_MANIFEST_MIN_SERIAL=0 \
  cargo build --release --target x86_64-unknown-uefi --manifest-path ubm/Cargo.toml
# -> ubm/target/x86_64-unknown-uefi/release/ubm.efi
# Production builds omit UBM_BUILD_TEST_MODE and require a non-empty owner
# trust list and UBM_MANIFEST_MIN_SERIAL >= 1.

# isolated QEMU + OVMF + swtpm tests (downloads tools to /tmp/qroot, no root)
bash scripts/setup_ovmf_env.sh
python3 scripts/phase5_integrated_security.py
python3 scripts/phase6_integrated_security.py
python3 scripts/phase6_ubuntu_guest.py
python3 scripts/ovmf_secureboot_uki_proof.py
python3 scripts/ovmf_proof.py
```

Expected reports are written under `docs/phase-{4,5,6}/evidence/`; compare
their hashes with the tables in `docs/phase-6/final-report.md`.

## 3. What is NOT downloadable / آنچه دانلود نمی‌شود

- No production keys, no test private keys, no certificates (generated in
  `/tmp` per run and discarded).
- No pre-signed production UBM/UKI images (signing needs owner keys).
- No Surface Book 2 firmware or disk image; no real hardware support package.
