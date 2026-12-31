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

Release status (2026-12-30): **no GitHub Release and no tag exist yet.**
Phase 6.1 blockers F-01/F-02/F-03 are fixed in code in the Phase 6.2
remediation (UBM build `ubm-p6-2`), but the USB GO gate stays **LOCKED**
until the remediation commit has a green GitHub Actions run and the owner
gives separate explicit approval. See
[`docs/phase-6/pre-usb-security-and-release-audit.md`](docs/phase-6/pre-usb-security-and-release-audit.md)
and [`docs/phase-6/usb-boot-checklist.md`](docs/phase-6/usb-boot-checklist.md).

To cut a GitHub Release with downloadable assets (owner action, after the
audit blockers are closed and CI is green): tag the commit
(`v0.6.0-phase6`), create a Release marked as an experimental
virtual-environment snapshot, attach `SHA256SUMS` plus the artifacts from
the latest green Actions run, and verify every attached file is text/JSON/log
or provenance only. Never attach private keys, certificates, test keys or
pre-signed EFI images. The release page URL above is the single download
page for those assets.

وضعیت انتشار (۲۰۲۶-۱۲-۳۰): هنوز هیچ Release یا تگی ساخته نشده است. یافته‌های
F-01/F-02/F-03 در بازسازی فاز ۶.۲ (UBM build `ubm-p6-2`) در کد رفع شده‌اند،
اما دروازه GO تا سبز شدن GitHub Actions روی همان کامیت و تأیید جداگانه مالک
بسته می‌ماند. راهنما:
[`docs/phase-6/pre-usb-security-and-release-audit.md`](docs/phase-6/pre-usb-security-and-release-audit.md)
و [`docs/phase-6/usb-boot-checklist.md`](docs/phase-6/usb-boot-checklist.md).

برای ساخت Release با فایل‌های قابل دانلود (توسط مالک پروژه، پس از رفع یافته‌ها
و سبز بودن CI): کامیت را با تگ `v0.6.0-phase6` علامت بزنید، Release را با
برچسب «نسخه آزمایشی محیط مجازی» بسازید، فایل `SHA256SUMS` و خروجی‌های Artifact
آخرین اجرای موفق CI را پیوست کنید و مطمئن شوید همه فایل‌ها فقط متن/JSON/لاگ یا
Provenance هستند. هرگز کلید خصوصی، گواهی، کلید تست یا تصویر EFI امضاشده را
پیوست نکنید. لینک صفحه Releases در بالا تنها صفحه دانلود این فایل‌هاست.

## 2. Build from source / ساخت از سورس

Requirements: Rust 1.75+ with target `x86_64-unknown-uefi`, Python 3.12+,
`jsonschema==4.26.0`, and (for OVMF tests) network access to Ubuntu packages.

```sh
# host tests + schema + secret scan
cargo test --workspace --locked
python -m pip install "jsonschema==4.26.0"
python scripts/validate_schemas.py
python scripts/scan_secrets.py

# UEFI UBM (test trust list; production trust list comes from owner keys)
rustup target add x86_64-unknown-uefi
UBM_MANIFEST_TRUST="" UBM_MANIFEST_MIN_SERIAL=0 \
  cargo build --release --target x86_64-unknown-uefi --manifest-path ubm/Cargo.toml
# -> ubm/target/x86_64-unknown-uefi/release/ubm.efi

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
