# UNIVERSAL-OS (یونیورسال او اس)

یونیورسال او اس یک پلتفرم یکپارچه برای لپ‌تاپ است که چهار سیستم‌عامل مستقل و
قابل بوت (اندروید، ویندوز، لینوکس، مک‌اواس) را با دو حالت اجرا ارائه می‌دهد:
**Native Mode** (اجرای مستقیم روی سخت‌افزار) و **Instant Mode** (اجرای
مدیریت‌شده در ماشین مجازی).

این مخزن در حال حاضر **طراحی، قراردادها، مدل داده و زنجیره بوت اثبات‌شده در
محیط مجازی** را دارد. هنوز هیچ سیستم‌عامل کاملی، هایپروایزر یا درایوری پیاده‌سازی
نشده و هیچ قابلیت سخت‌افزاری Surface Book 2 به‌عنوان «پشتیبانی‌شده» ثبت نشده است.

> نکته مهم: موفقیت تست‌ها در QEMU/OVMF (و TPM مجازی) **اثبات بوت روی سخت‌افزار
> واقعی نیست** و TPM مجازی **تأیید TPM سخت‌افزاری نیست**.

## وضعیت فازها

- **فاز ۰:** ممیزی مخزن و سخت‌افزار.
- **فاز ۱:** معماری و مدل داده UHDM.
- **فاز ۲:** انتخاب سیستم‌عامل‌ها، معماری هسته ترکیبی، معماری بوت و
  هایپروایزر، نقشه راه و تصمیم‌های معماری (فقط طراحی).
- **فاز ۳:** قراردادهای مستقل از سیستم‌عامل (پروفایل مهمان، آداپتور درایور،
  کشف سخت‌افزار، تست سخت‌افزار، ورودی‌های UBM)، محیط و سخت‌افزار مرجع،
  اعتبارسنجی Schema در CI.
- **فاز ۴:** اثبات UBM در OVMF و اثبات Secure Boot + UKI لینوکس امضاشده.
- **فاز ۵:** Manifest امضاشده با Ed25519، سیاست مدیریت کلید، فضای کاربر
  تشخیصی BusyBox، زنجیره هش‌دار رویدادهای بوت، خواندن فقط‌خواندنی
  BootOrder/BootNext، ۲۲ سناریوی امنیتی و خرابی.
- **فاز ۶ (این نسخه):** ممیزی و جایگزینی رمزنگاری Manifest، چرخه عمر کلید و
  ضدبازگشت، Measured Boot با TPM 2.0 مجازی، سخت‌سازی UBM، مهمان واقعی
  Ubuntu 24.04 و اجرای CI واقعی. این فاز روی سخت‌افزار واقعی اجرا نشده و
  هیچ پارتیشن، ESP، Boot Entry، BootNext، NVRAM یا Firmware تغییر نکرده است.

## فاز ۶ چه چیزی اضافه کرد؟

1. **رمزنگاری Manifest:** پیاده‌سازی دست‌نویس Ed25519 و SHA-512 حذف شد و با
   کتابخانه‌های نگهداری‌شده `ed25519-dalek 2.1.1` (با `verify_strict`، مناسب
   `no_std` و هدف UEFI) و `sha2 0.10.9` جایگزین شد. آسیب‌پذیری‌های
   پیاده‌سازی قبلی (نبود بررسی `S < L` و malleability، نبود رد کلیدهای
   small-order، مقایسه غیرقطعی) مستند و رفع شد. تست‌های RFC 8032، بردار
   OpenSSL، امضای malleable، کلید کوچک‌مرتبه، طول‌های مرزی و همه حالت‌های
   دست‌کاری Manifest اضافه شدند. ممیزی مستقل بیرونی انجام نشده است.
2. **چرخه عمر کلید و ضدبازگشت:** خط هدر `serial=<عدد>` به Manifest اضافه شد و
   UBM مقدار `UBM_MANIFEST_MIN_SERIAL` را در زمان ساخت تثبیت می‌کند. Manifest
   قدیمی با امضای معتبر رد می‌شود (`E_MANIFEST_ROLLBACK`). چرخش کلید با دو
   کلید در Trust List، ابطال کلید با حذف آن از Trust List، و خطای
   `E_MANIFEST_UNKNOWN_KEY` تست شدند. کلیدهای خصوصی فقط در `/tmp` ساخته و
   حذف می‌شوند و اسکن محتوایی `scripts/scan_secrets.py` هیچ کلید، گواهی یا
   توکنی در مخزن پیدا نکرد.
3. **TPM 2.0 و Measured Boot:** با `swtpm` و `tpm2-tools` در محیط ایزوله، UBM
   از طریق `EFI_TCG2_PROTOCOL.HashLogExtendEvent` چهار اندازه‌گیری (سیاست UBM،
   تصویر UBM، Manifest و UKI) را در PCR 8 ثبت می‌کند. مهمان مقدار PCR 8 را از
   sysfs کرنل می‌خواند و هارنس آن را با بازسازی زنجیره رویدادها مقایسه می‌کند.
   تغییر فایل بوت مقدار PCR را تغییر می‌دهد. در بازسازی فاز ۶.۲ (UBM build
   `ubm-p6-2`) سیاست TPM به‌صورت پیش‌فرض اجباری است: نبود TPM با خطای
   `E_TPM_REQUIRED_ABSENT` و شکست `HashLogExtendEvent` با خطای
   `E_TPM_MEASURE_FAILED` بوت را Fail-Closed متوقف می‌کند. رفتار قدیمی فقط با
   Cargo feature آزمایشی `dev-optional-tpm` فعال می‌شود. Remote Attestation
   پیاده‌سازی نشده است.
4. **سخت‌سازی UBM:** بررسی مسیرها (Path Traversal)، شناسه سیستم‌عامل،
   اولویت، اندازه Manifest، فایل جایگزین‌شده (TOCTOU/هش)، نبود فایل و
   رفتار Fail-Closed تست شد. فایل تأییدشده دقیقاً همان بافر درون‌حافظه‌ای است
   که به `LoadImage` داده می‌شود. درخواست Recovery نمی‌تواند بررسی امضای UKI
   را دور بزند.
5. **فضای کاربر لینوکس:** همراه با Rootfs تشخیصی BusyBox، یک مهمان واقعی
   **Ubuntu 24.04.5 Base** (از tarball رسمی با هش تثبیت‌شده) پشت زنجیره
   UBM امضاشده + UKI امضاشده با Secure Boot و TPM مجازی بوت شد و به
   `UBUNTU_GUEST: REACHED` رسید. خرابی Initramfs هم تست شد: کرنل قبل از
   اجرای هر فضای کاربری متوقف می‌شود. این مهمان PID 1 را Bash اجرا می‌کند
   (نه systemd) و سیستم نصب‌شده کامل نیست.
6. **CI واقعی:** گردش‌کار GitHub Actions شامل اعتبارسنجی Schema، اسکن Secret،
   ۱۰۲ تست Rust و clippy، `cargo-audit` 0.23.0، ساخت UBM برای UEFI، ساخت و
   بررسی امضای UKI و اجرای همه مجموعه‌های OVMF/QEMU/TPM است. اجرای CI با
   شناسه `52874395152` روی کامیت `4a51c6b` هر ۶ کار را با موفقیت گذراند
   (شامل `cargo-audit` با ۰ آسیب‌پذیری). خروجی‌ها و گزارش‌ها به‌صورت Artifact
   ذخیره می‌شوند.

## نتایج آزمون‌های نهایی (بازسازی فاز ۶.۲، محیط ایزوله، ۲۰۲۶-۱۲-۳۰)

| بررسی | نتیجه |
|---|---|
| `cargo test --workspace --locked` | ۱۰۲ تست، ۰ خطا |
| اعتبارسنجی Schema | PASS |
| اسکن Secret (`scan_secrets.py`) | پاک، ۰ مورد |
| مجموعه فاز ۶ (`phase6_integrated_security.py`) | ۱۶ از ۱۶ PASS |
| مهمان Ubuntu 24.04 + سناریوی خرابی Rootfs | PASS |
| مجموعه فاز ۵ (`phase5_integrated_security.py`) | ۲۲ از ۲۲ PASS |
| Secure Boot + UKI (`ovmf_secureboot_uki_proof.py`) | ۶ از ۶ PASS |
| اثبات OVMF (`ovmf_proof.py`) | ۵ از ۵ PASS |
| `cargo-audit` 0.23.0 | ۰ آسیب‌پذیری در هر دو Lockfile |

همه ESPها قبل و بعد از اجرا هش یکسان داشتند و هیچ فایل میزبان تغییر نکرد.
گزارش کامل و هش‌ها در `docs/phase-6/final-report.md` و
`docs/phase-6/evidence/` است.

گزارش ممیزی پیش از USB فاز ۶.۱ (۲۰۲۶-۱۲-۳۰):
[`docs/phase-6/pre-usb-security-and-release-audit.md`](docs/phase-6/pre-usb-security-and-release-audit.md)

چک‌لیست بوت USB بدون دست‌کاری دیسک داخلی:
[`docs/phase-6/usb-boot-checklist.md`](docs/phase-6/usb-boot-checklist.md)

## محدودیت‌ها و آنچه هنوز آماده نیست

- TPM مجازی (`swtpm`) فقط شبیه‌سازی است؛ TPM سخت‌افزاری، PCRهای ۰ تا ۷
  فریم‌ور و Remote Attestation تست نشده‌اند.
- ممیزی رمزنگاری مستقل بیرونی انجام نشده است؛ اسکن `cargo-audit` 0.23.0 در
  CI اجرا می‌شود و ۰ آسیب‌پذیری گزارش می‌دهد.
- مسیر قدیمی Manifest بدون امضا فقط با Cargo feature آزمایشی
  `dev-unsigned-manifest` کامپایل می‌شود و در نسخه تولیدی وجود ندارد.
- کلید تولیدی، HSM، ثبت کلید در سخت‌افزار و `dbx` پیاده‌سازی نشده است.
- نوشتن BootNext و توکن تأیید فقط طراحی است؛ هیچ متغیر فریم‌ور واقعی تغییر
  نکرده است.
- مهمان Ubuntu، Base Rootfs با Bash به‌عنوان PID 1 است؛ systemd، نصب روی دیسک،
  شبکه، گرافیک و درایورها تست نشده‌اند.
- همه ۱۶ قابلیت سخت‌افزاری Surface Book 2 همچنان `untested` هستند.

## آمادگی برای تست کنترل‌شده روی USB

زنجیره بوت در محیط مجازی آماده است: UBM امضاشده → Manifest امضاشده با
Ed25519 و Serial و Trust List تثبیت‌شده → اندازه‌گیری در PCR 8 → UKI امضاشده
(تأییدشده توسط Secure Boot) → فضای کاربر BusyBox یا Ubuntu Base → لاگ
رویدادهای هش‌دار → خاموشی/Recovery.

**وضعیت (۲۰۲۶-۱۲-۳۱): دروازه GO برای Surface Book 2 همچنان بسته (LOCKED)
است.** یافته‌های مسدودکننده F-01، F-02 و F-03 در بازسازی فاز ۶.۲ (UBM build
`ubm-p6-2`) رفع شده‌اند و CI روی کامیت `4a51c6b` (اجرای `52874395152`) سبز
است، اما نسخه `v0.6.0-phase6` فقط یک «نسخه آزمایشی محیط مجازی» است و برای
USB واقعی یا Surface Book 2 مجاز نیست. F-04 (Recovery فقط با ریست سرد و
احتمال حلقه ریست) و پنج بررسی دستی سخت‌افزار Surface Book 2 باز هستند.
آزمایش واقعی فقط پس از تأیید جداگانه مالک، طبق چک‌لیست فاز ۶.۱ و با شرایط زیر
انجام می‌شود:

1. فقط از رسانه قابل حمل (USB) استفاده شود؛ هیچ تغییری در دیسک داخلی، ESP،
   Boot Entry، BootNext، NVRAM یا Firmware انجام نشود.
2. مالک باید کلیدهای واقعی Secure Boot و کلید امضای Manifest را تعیین کند؛
   کلیدهای تولیدی در Git نیستند.
3. قبل از تست، کلید بازیابی BitLocker و وضعیت فریم‌ور ثبت شود و نسخه تست با
   Secure Boot روشن و Trust List تثبیت‌شده ساخته شود.
4. شناسه‌های واقعی سخت‌افزار (DMI/PCI/USB) و اولین رکورد HCD هنوز ثبت
   نشده‌اند.

تا دریافت تأیید جداگانه مالک، هیچ بوت واقعی روی Surface Book 2 انجام نمی‌شود.

## مجوز

این پروژه با مجوز Apache License 2.0 منتشر می‌شود؛ فایل [LICENSE](LICENSE) را
ببینید.

## دانلود و انتشار

- آخرین نسخه مبدأ با تگ (آزمایشی، محیط مجازی): <https://github.com/Ehsanfar11/UNIVERSAL-OS/releases/tag/v0.6.0-phase6>
- سورس (ZIP): <https://github.com/Ehsanfar11/UNIVERSAL-OS/archive/refs/heads/main.zip>
- صفحه Releaseها: <https://github.com/Ehsanfar11/UNIVERSAL-OS/releases>
- Artifactهای CI (گزارش‌ها، لاگ سریال، نسخه ابزارها): <https://github.com/Ehsanfar11/UNIVERSAL-OS/actions>
- راهنمای کامل: [DOWNLOAD.md](DOWNLOAD.md)
- نمای کلی انگلیسی: [README.md](README.md)

هیچ باینری آماده یا کلید خصوصی در مخزن قرار ندارد؛ همه چیز از سورس و با
اسکریپت‌های موجود ساخته می‌شود تا هش‌ها قابل بررسی باشند.

## ساخت و تست

```sh
# تست‌های میزبان، اعتبارسنجی Schema و اسکن Secret
cargo test --workspace --locked
python -m pip install "jsonschema==4.26.0"
python scripts/validate_schemas.py
python scripts/scan_secrets.py

# ساخت UBM برای UEFI (با Trust List تستی)
rustup target add x86_64-unknown-uefi
UBM_MANIFEST_TRUST="" UBM_MANIFEST_MIN_SERIAL=0 \
  cargo build --release --target x86_64-unknown-uefi --manifest-path ubm/Cargo.toml

# آماده‌سازی ابزارهای QEMU/OVMF/swtpm در /tmp/qroot (بدون دسترسی root)
bash scripts/setup_ovmf_env.sh

# مجموعه‌های آزمون ایزوله
python3 scripts/phase5_integrated_security.py
python3 scripts/phase6_integrated_security.py
python3 scripts/phase6_ubuntu_guest.py
python3 scripts/ovmf_secureboot_uki_proof.py
python3 scripts/ovmf_proof.py
```

## قواعد ثابت پروژه

- هیچ قابلیت سخت‌افزاری بدون تست واقعی «پشتیبانی‌شده» اعلام نمی‌شود.
- هیچ تغییر واقعی روی دیسک، پارتیشن، Boot Entry، BootNext، NVRAM یا
  Firmware بدون تأیید جداگانه مالک انجام نمی‌شود.
- بدون تأیید مالک وارد پیاده‌سازی Kernelها نمی‌شویم.
- کلید خصوصی هرگز وارد Git نمی‌شود.
- فایل‌های فاز صفر و یک حذف یا تخریب نمی‌شوند.
