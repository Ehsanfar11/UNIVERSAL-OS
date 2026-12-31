//! UBM UEFI prototype for the OVMF proofs (Phase 4 + Phase 5 + Phase 6).
//!
//! Read-only boot manager test application:
//! 1. reads firmware state (`SecureBoot`, `SetupMode`) and the boot variables
//!    `BootOrder`, `BootNext` (read-only),
//! 2. reads `/EFI/UniversalOS/ubm.cfg` and its detached Ed25519 signature
//!    `/EFI/UniversalOS/ubm.cfg.sig`,
//! 3. requires Secure Boot to be ENABLED and verifies the Ed25519 signature
//!    over the canonical manifest against the pinned trust list compiled into
//!    this build (fail-closed; an unsigned legacy manifest is only possible
//!    in an explicit `dev-unsigned-manifest` test build and logs a warning),
//!    enforces the pinned minimum manifest `serial` (anti-rollback),
//! 4. validates every entry against the fixed catalog list and this build,
//! 5. rejects invalid boot files with an explicit reason code,
//! 6. loads and starts only a valid, hash-matching PE32+ `x86_64` EFI app,
//! 7. on any error or empty list, logs the recovery decision and returns to
//!    firmware with ResetSystem(EfiResetCold),
//! 8. writes a hash-chained boot event log to the serial line
//!    (`UOS_BOOT_EVENT seq=.. prev=.. ..`),
//! 9. requires an EFI_TCG2_PROTOCOL and extends TPM 2.0 PCR 8 with the
//!    SHA-256 of the UBM policy bytes, the running UBM image (path taken from
//!    EFI_LOADED_IMAGE_PROTOCOL), the canonical manifest and the selected UKI
//!    (`event=measure ...` lines). Production builds fail closed when the
//!    TPM is absent, a measurement fails, or the running image path/file is
//!    unavailable. `dev-optional-tpm` is an explicit test-build opt-out.
//!
//! - Image files (UBM self-image and boot entries) are read into bounded
//!   dynamic UEFI pool buffers (max 64 MiB) and freed after use; there is no
//!   static 64 MiB BSS image buffer.
//! - Direct COM1 port writes are compiled only with `dev-legacy-serial`.
//!
//! It never writes a file, the ESP, a disk or a firmware variable.

#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::ptr;

use ubm_core::efi::*;
use ubm_core::sha256;
use ubm_core::{
    free_pool_buf, is_safe_loader_path, is_valid_id, loaded_image_file_path, log, raw_serial_line,
    read_esp_file, read_esp_file_alloc, reset_cold, validate_efi_app, FileError,
};
use ubm_manifest::bootvars;
use ubm_manifest::manifest;

mod trust {
    include!(concat!(env!("OUT_DIR"), "/trust.rs"));
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        raw_serial_line("UBM_PANIC: aborted; returning to firmware is not possible");
    }
    loop {
        core::hint::spin_loop();
    }
}

const BUILD_ID: &str = "ubm-p6-2";
const CONFIG_PATH: &str = "/EFI/UniversalOS/ubm.cfg";
const TPM_PCR: u32 = 8;
/// Compile-time TPM policy: production builds require TPM 2.0 and fail
/// closed on absence or measurement failure. Only the explicit
/// `dev-optional-tpm` test feature relaxes this.
const TPM_REQUIRED: bool = !cfg!(feature = "dev-optional-tpm");
const SIG_PATH: &str = "/EFI/UniversalOS/ubm.cfg.sig";
const MAX_CFG: usize = 16 * 1024;
/// Upper bound for one image file read into a dynamic pool buffer. Large
/// enough for a signed UKI (systemd-stub + Linux kernel + initrd), including
/// the 45 MB Ubuntu 24.04 base guest rootfs used in Phase 6.
const MAX_IMAGE: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 32;
const MAX_VAR: usize = 256;

static SECUREBOOT_NAME: [u16; 11] = [
    b'S' as u16, b'e' as u16, b'c' as u16, b'u' as u16, b'r' as u16, b'e' as u16,
    b'B' as u16, b'o' as u16, b'o' as u16, b't' as u16, 0,
];
static SETUPMODE_NAME: [u16; 10] = [
    b'S' as u16, b'e' as u16, b't' as u16, b'u' as u16, b'p' as u16,
    b'M' as u16, b'o' as u16, b'd' as u16, b'e' as u16, 0,
];
static BOOTORDER_NAME: [u16; 10] = [
    b'B' as u16, b'o' as u16, b'o' as u16, b't' as u16, b'O' as u16,
    b'r' as u16, b'd' as u16, b'e' as u16, b'r' as u16, 0,
];
static BOOTNEXT_NAME: [u16; 9] = [
    b'B' as u16, b'o' as u16, b'o' as u16, b't' as u16, b'N' as u16,
    b'e' as u16, b'x' as u16, b't' as u16, 0,
];

/// Read one firmware variable (read-only GetVariable) into `buf`.
unsafe fn read_var(st: *mut SystemTable, name: &[u16], buf: &mut [u8]) -> Option<usize> {
    let rt = &*(*st).runtime_services;
    let mut size: usize = buf.len();
    let mut attr: u32 = 0;
    let status = (rt.get_variable)(
        name.as_ptr(),
        &EFI_GLOBAL_VARIABLE_GUID,
        &mut attr,
        &mut size,
        buf.as_mut_ptr() as *mut core::ffi::c_void,
    );
    if status == EFI_SUCCESS && size <= buf.len() {
        Some(size)
    } else {
        None
    }
}

unsafe fn read_bool_var(st: *mut SystemTable, name: &[u16]) -> Option<u8> {
    let mut data = [0u8; 1];
    match read_var(st, name, &mut data) {
        Some(1) => Some(data[0]),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Hash-chained boot event log
// ---------------------------------------------------------------------------

struct TextBuf {
    buf: [u8; 240],
    len: usize,
}

impl TextBuf {
    fn new() -> Self {
        TextBuf {
            buf: [0; 240],
            len: 0,
        }
    }
}

impl Write for TextBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            let b = if (ch as u32) < 0x80 { ch as u8 } else { b'?' };
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

struct Chain {
    seq: u32,
    prev_hex: [u8; 64],
}

static mut CHAIN: Chain = Chain {
    seq: 0,
    prev_hex: [b'0'; 64],
};

/// Emit one hash-chained boot event:
/// `UOS_BOOT_EVENT seq=<n> prev=<16 hex> <text>`.
/// `digest_i = SHA256(hex_digest_{i-1} || text_i)`, `digest_0 = "0" * 64`.
fn emit_event(st: *mut SystemTable, args: fmt::Arguments) {
    let mut tb = TextBuf::new();
    let _ = fmt::write(&mut tb, args);
    let text = &tb.buf[..tb.len];
    unsafe {
        let chain = &mut *ptr::addr_of_mut!(CHAIN);
        chain.seq += 1;
        let mut prev_prefix = [b'0'; 16];
        prev_prefix.copy_from_slice(&chain.prev_hex[..16]);
        let mut input = [0u8; 64 + 240];
        input[..64].copy_from_slice(&chain.prev_hex);
        input[64..64 + text.len()].copy_from_slice(text);
        let digest = sha256::sha256(&input[..64 + text.len()]);
        let hex = sha256::hex(&digest);
        chain.prev_hex = hex;
        let prev_str = core::str::from_utf8(&prev_prefix).unwrap_or("0000000000000000");
        let text_str = core::str::from_utf8(text).unwrap_or("?");
        log!(
            st,
            "UOS_BOOT_EVENT seq={} prev={} {}",
            chain.seq,
            prev_str,
            text_str
        );
    }
}

// ---------------------------------------------------------------------------
// TPM 2.0 measured boot (EFI_TCG2_PROTOCOL.SubmitCommand -> TPM2_PCR_Extend)
// ---------------------------------------------------------------------------

#[repr(C)]
struct Tcg2Protocol {
    get_capability: *const core::ffi::c_void,
    get_event_log: *const core::ffi::c_void,
    hash_log_extend_event: unsafe extern "efiapi" fn(
        *mut Tcg2Protocol,
        u64,
        u64,
        u64,
        *mut u8,
    ) -> Status,
    submit_command: *const core::ffi::c_void,
    get_active_pcr_banks: *const core::ffi::c_void,
}

static mut TPM_PROTO: *mut Tcg2Protocol = ptr::null_mut();
const EV_IPL: u32 = 0x0000_000D;
/// EFI_TCG2_EVENT_HEADER (packed): HeaderSize u32, HeaderVersion u16,
/// PCRIndex u32, EventType u32 = 14 bytes; Event data follows.
const TCG2_EVENT_HEADER_SIZE: u32 = 14;

/// Log a fail-closed recovery decision and reset cold. No firmware variable,
/// disk or ESP write is performed.
unsafe fn recovery_reset(st: *mut SystemTable, reason: &str, stage: &str) -> ! {
    log!(
        st,
        "UBM: recovery status=NO_VALID_BOOT_ENTRY reason={}",
        reason
    );
    emit_event(
        st,
        format_args!("event=recovery reason={} stage={}", reason, stage),
    );
    log!(st, "UBM: exit action=reset_cold mode=recovery");
    reset_cold(st);
}

unsafe fn tpm_policy_str() -> &'static str {
    if TPM_REQUIRED {
        "required"
    } else {
        "optional"
    }
}

unsafe fn tpm_init(st: *mut SystemTable) {
    let bs = &*(*st).boot_services;
    let mut proto: *mut core::ffi::c_void = ptr::null_mut();
    let s = (bs.locate_protocol)(&EFI_TCG2_PROTOCOL_GUID, ptr::null(), &mut proto);
    let policy = tpm_policy_str();
    if s == EFI_SUCCESS && !proto.is_null() {
        TPM_PROTO = proto as *mut Tcg2Protocol;
        log!(
            st,
            "UBM: tpm status=PRESENT pcr={} policy=measure_and_log tpm_policy={}",
            TPM_PCR,
            policy
        );
        emit_event(
            st,
            format_args!(
                "event=tpm status=PRESENT pcr={} policy=measure_and_log tpm_policy={}",
                TPM_PCR, policy
            ),
        );
    } else {
        TPM_PROTO = ptr::null_mut();
        if TPM_REQUIRED {
            log!(
                st,
                "UBM: tpm status=ABSENT pcr={} policy=fail_closed tpm_policy=required",
                TPM_PCR
            );
            emit_event(
                st,
                format_args!(
                    "event=tpm status=ABSENT pcr={} policy=fail_closed tpm_policy=required",
                    TPM_PCR
                ),
            );
            recovery_reset(st, "E_TPM_REQUIRED_ABSENT", "tpm");
        }
        log!(
            st,
            "UBM: tpm status=ABSENT policy=continue_unmeasured tpm_policy=optional"
        );
        emit_event(
            st,
            format_args!(
                "event=tpm status=ABSENT pcr={} policy=continue_unmeasured tpm_policy=optional",
                TPM_PCR
            ),
        );
    }
}

/// Extend TPM PCR 8 with `data` through EFI_TCG2_PROTOCOL
/// `HashLogExtendEvent` (hash + PCR extend + TCG2 event log) and log the
/// measurement event.
///
/// Production policy (`TPM_REQUIRED`): a missing TPM protocol or a non-success
/// `HashLogExtendEvent` status fails closed with `E_TPM_MEASURE_FAILED`.
/// The explicit `dev-optional-tpm` test build logs `result=FAIL`/`SKIPPED`
/// and continues.
unsafe fn measure(st: *mut SystemTable, label: &str, data: &[u8]) {
    let proto = TPM_PROTO;
    if proto.is_null() {
        log!(
            st,
            "UBM: measure pcr={} label={} result=SKIPPED reason=TPM_ABSENT",
            TPM_PCR,
            label
        );
        emit_event(
            st,
            format_args!(
                "event=measure pcr={} label={} result=SKIPPED reason=TPM_ABSENT",
                TPM_PCR, label
            ),
        );
        if TPM_REQUIRED {
            recovery_reset(st, "E_TPM_MEASURE_FAILED", "measure");
        }
        return;
    }
    let digest = sha256::sha256(data);
    let dhex = sha256::hex(&digest);
    let dhex_str = core::str::from_utf8(&dhex).unwrap_or("?");
    // EFI_TCG2_EVENT (packed): Size u32, HeaderSize u32, HeaderVersion u16,
    // PCRIndex u32, EventType u32, then Event[label_len]. Size includes the
    // 4-byte Size field and the header: 4 + 14 + label_len.
    let mut ev = [0u8; 96];
    let mut label_len = label.len();
    if label_len > 64 {
        label_len = 64;
    }
    let total = 18 + label_len;
    ev[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    ev[4..8].copy_from_slice(&TCG2_EVENT_HEADER_SIZE.to_le_bytes());
    ev[8..10].copy_from_slice(&1u16.to_le_bytes());
    ev[10..14].copy_from_slice(&TPM_PCR.to_le_bytes());
    ev[14..18].copy_from_slice(&EV_IPL.to_le_bytes());
    ev[18..18 + label_len].copy_from_slice(&label.as_bytes()[..label_len]);
    let status = ((*proto).hash_log_extend_event)(
        proto,
        0,
        data.as_ptr() as u64,
        data.len() as u64,
        ev.as_mut_ptr(),
    );
    let result = if status == EFI_SUCCESS { "OK" } else { "FAIL" };
    log!(
        st,
        "UBM: measure pcr={} label={} sha256={} result={} tcg2_status=0x{:x}",
        TPM_PCR,
        label,
        dhex_str,
        result,
        status
    );
    emit_event(
        st,
        format_args!(
            "event=measure pcr={} label={} sha256={} result={}",
            TPM_PCR, label, dhex_str, result
        ),
    );
    if status != EFI_SUCCESS && TPM_REQUIRED {
        recovery_reset(st, "E_TPM_MEASURE_FAILED", "measure");
    }
}

// ---------------------------------------------------------------------------
// Manifest entry model
// ---------------------------------------------------------------------------

static mut CFG_BUF: [u8; MAX_CFG] = [0; MAX_CFG];
static mut CANON_BUF: [u8; MAX_CFG] = [0; MAX_CFG];
static mut SIG_BUF: [u8; 128] = [0; 128];
static mut SEEN_IDS: [[u8; 64]; MAX_ENTRIES] = [[0; 64]; MAX_ENTRIES];
static mut SEEN_COUNT: usize = 0;

#[derive(Clone, Copy)]
struct Entry {
    id: [u8; 64],
    os: [u8; 16],
    mode: [u8; 16],
    strategy: [u8; 32],
    loader: [u8; 256],
    sha: [u8; 64],
    profile: [u8; 64],
    priority: u32,
    enabled: bool,
    has_loader: bool,
    has_sha: bool,
    has_profile: bool,
}

impl Entry {
    fn empty() -> Self {
        Entry {
            id: [0; 64],
            os: [0; 16],
            mode: [0; 16],
            strategy: [0; 32],
            loader: [0; 256],
            sha: [0; 64],
            profile: [0; 64],
            priority: 0,
            enabled: true,
            has_loader: false,
            has_sha: false,
            has_profile: false,
        }
    }
}

fn cstr(bytes: &[u8]) -> &str {
    let mut n = 0;
    while n < bytes.len() && bytes[n] != 0 {
        n += 1;
    }
    core::str::from_utf8(&bytes[..n]).unwrap_or("?")
}

fn is_lower_hex_64(v: &[u8]) -> bool {
    v.len() == 64 && v.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn copy_field<const N: usize>(dst: &mut [u8; N], val: &[u8]) -> Result<(), &'static str> {
    if val.is_empty() || val.len() > N {
        return Err("E_BAD_FIELD");
    }
    if !val.iter().all(|b| b.is_ascii()) {
        return Err("E_BAD_FIELD");
    }
    dst[..val.len()].copy_from_slice(val);
    Ok(())
}

fn same_bytes(a: &[u8; 64]) -> bool {
    a.iter().any(|&b| b != 0)
}

fn same_bytes32(a: &[u8; 32]) -> bool {
    a.iter().any(|&b| b != 0)
}

fn same_bytes64(a: &[u8; 16]) -> bool {
    a.iter().any(|&b| b != 0)
}

fn parse_entry(rest: &[u8]) -> Result<Entry, &'static str> {
    let mut e = Entry::empty();
    let mut i = 0usize;
    let mut fields = 0usize;
    while i < rest.len() {
        while i < rest.len() && rest[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= rest.len() {
            break;
        }
        let start = i;
        while i < rest.len() && !rest[i].is_ascii_whitespace() {
            i += 1;
        }
        let tok = &rest[start..i];
        let eq = match tok.iter().position(|&b| b == b'=') {
            Some(p) => p,
            None => return Err("E_BAD_LINE"),
        };
        let key = &tok[..eq];
        let val = &tok[eq + 1..];
        if key.is_empty() || val.is_empty() {
            return Err("E_BAD_FIELD");
        }
        fields += 1;
        if key == b"id" {
            copy_field(&mut e.id, val)?;
            if !is_valid_id(val) {
                return Err("E_INVALID_ENTRY_ID");
            }
        } else if key == b"os" {
            copy_field(&mut e.os, val)?;
        } else if key == b"mode" {
            copy_field(&mut e.mode, val)?;
        } else if key == b"strategy" {
            copy_field(&mut e.strategy, val)?;
        } else if key == b"loader" {
            copy_field(&mut e.loader, val)?;
            e.has_loader = true;
        } else if key == b"sha256" {
            if !is_lower_hex_64(val) {
                return Err("E_BAD_SHA256");
            }
            e.sha.copy_from_slice(val);
            e.has_sha = true;
        } else if key == b"profile" {
            copy_field(&mut e.profile, val)?;
            e.has_profile = true;
        } else if key == b"priority" {
            let s = core::str::from_utf8(val).map_err(|_| "E_BAD_PRIORITY")?;
            let p: u32 = s.parse().map_err(|_| "E_BAD_PRIORITY")?;
            if p > 1000 {
                return Err("E_PRIORITY_OUT_OF_RANGE");
            }
            e.priority = p;
        } else if key == b"enabled" {
            if val == b"true" {
                e.enabled = true;
            } else if val == b"false" {
                e.enabled = false;
            } else {
                return Err("E_BAD_FIELD");
            }
        } else {
            return Err("E_BAD_FIELD");
        }
    }
    if fields == 0 {
        return Err("E_BAD_LINE");
    }
    if !same_bytes(&e.id)
        || !same_bytes64(&e.os)
        || !same_bytes64(&e.mode)
        || !same_bytes32(&e.strategy)
    {
        return Err("E_MISSING_FIELD");
    }
    Ok(e)
}

/// Structural contract checks. `Ok(())` means the entry structure is valid.
fn check_structure(e: &Entry) -> Result<(), &'static str> {
    let os = cstr(&e.os);
    if !matches!(os, "android" | "windows" | "linux" | "macos") {
        return Err("E_UNKNOWN_OS");
    }
    let mode = cstr(&e.mode);
    if !matches!(mode, "native" | "instant") {
        return Err("E_BAD_MODE");
    }
    let strategy = cstr(&e.strategy);
    if !matches!(strategy, "chainload_signed" | "set_boot_next" | "none") {
        return Err("E_BAD_STRATEGY");
    }
    if mode == "instant" {
        if strategy != "none" {
            return Err("E_STRATEGY_NOT_ALLOWED_FOR_INSTANT");
        }
        if e.has_loader {
            return Err("E_LOADER_PATH_NOT_ALLOWED");
        }
        if e.has_sha {
            return Err("E_SHA256_NOT_ALLOWED");
        }
        if !e.has_profile
            || !is_valid_id(
                &e.profile[..e.profile.iter().position(|&b| b == 0).unwrap_or(e.profile.len())],
            )
        {
            return Err("E_PROFILE_REF_REQUIRED");
        }
    } else {
        if e.has_profile {
            return Err("E_PROFILE_REF_NOT_ALLOWED");
        }
        if strategy == "chainload_signed" {
            if !e.has_loader {
                return Err("E_LOADER_PATH_REQUIRED");
            }
            if !is_safe_loader_path(
                &e.loader[..e.loader.iter().position(|&b| b == 0).unwrap_or(e.loader.len())],
            ) {
                return Err("E_BAD_LOADER_PATH");
            }
            if !e.has_sha {
                return Err("E_SHA256_REQUIRED");
            }
        } else {
            if e.has_loader {
                return Err("E_LOADER_PATH_NOT_ALLOWED");
            }
            if e.has_sha {
                return Err("E_SHA256_NOT_ALLOWED");
            }
        }
    }
    Ok(())
}

/// True when this build can act on the entry. The proof build implements only
/// Linux Native with `chainload_signed` (ADR-014). Everything else is
/// disabled with `not_implemented_in_this_build`.
fn is_implemented(e: &Entry) -> bool {
    cstr(&e.os) == "linux" && cstr(&e.mode) == "native" && cstr(&e.strategy) == "chainload_signed"
}

unsafe fn manifest_reject(st: *mut SystemTable, code: &str) -> ! {
    log!(st, "UBM: manifest status=REJECTED reason={}", code);
    emit_event(st, format_args!("event=manifest result=REJECTED code={}", code));
    recovery_reset(st, code, "manifest");
}

/// Fault-injection hook for the self-image path. Production builds always
/// return `None` (use the loaded-image device path); only the explicit
/// `dev-self-image-fail` test feature returns a missing path.
#[cfg(feature = "dev-self-image-fail")]
fn self_path_override(buf: &mut [u8; 256]) -> Option<usize> {
    let missing = b"/EFI/UniversalOS/__dev_missing_self__.efi";
    buf[..missing.len()].copy_from_slice(missing);
    Some(missing.len())
}

#[cfg(not(feature = "dev-self-image-fail"))]
fn self_path_override(_buf: &mut [u8; 256]) -> Option<usize> {
    None
}

unsafe fn run(st: *mut SystemTable, image: Handle) -> Status {
    log!(
        st,
        "UBM: start build={} mode=read-only catalog=[linux] implemented=[linux/native/chainload_signed]",
        BUILD_ID
    );
    let sb = read_bool_var(st, &SECUREBOOT_NAME);
    let setup = read_bool_var(st, &SETUPMODE_NAME);
    let sb_str = match sb {
        Some(1) => "ENABLED",
        Some(0) => "DISABLED",
        _ => "UNKNOWN",
    };
    let setup_str = match setup {
        Some(1) => "SETUP",
        Some(0) => "USER",
        _ => "UNKNOWN",
    };
    log!(
        st,
        "UBM: secureboot status={} setupmode={}",
        sb_str,
        setup_str
    );
    emit_event(
        st,
        format_args!(
            "event=firmware secureboot={} setupmode={}",
            sb_str, setup_str
        ),
    );
    emit_event(
        st,
        format_args!("event=ubm_start build={} mode=read-only", BUILD_ID),
    );
    // Secure Boot trust policy. Production builds require Secure Boot to be
    // ENABLED; an unreadable variable (UNKNOWN) or a disabled state fails
    // closed. Only the explicit `dev-unsigned-manifest` test feature allows
    // a Secure-Boot-off/unknown control run, and it logs a clear warning.
    if sb != Some(1) {
        if cfg!(feature = "dev-unsigned-manifest") {
            log!(
                st,
                "UBM: WARNING dev_unsigned_manifest feature active secureboot={} - test build only",
                sb_str
            );
            emit_event(
                st,
                format_args!(
                    "event=manifest warning=dev_unsigned_manifest secureboot={}",
                    sb_str
                ),
            );
        } else {
            let code = if sb.is_none() {
                "E_SECUREBOOT_UNKNOWN"
            } else {
                "E_SECUREBOOT_DISABLED"
            };
            log!(st, "UBM: secureboot policy=fail_closed reason={}", code);
            emit_event(
                st,
                format_args!("event=firmware policy=fail_closed reason={}", code),
            );
            recovery_reset(st, code, "secureboot");
        }
    }

    // TPM 2.0 measured boot: locate EFI_TCG2_PROTOCOL, measure the UBM policy
    // bytes and the running UBM image. Production builds require the TPM and
    // every measurement; see `TPM_REQUIRED`.
    tpm_init(st);
    {
        let mut policy = TextBuf::new();
        let _ = write!(
            &mut policy,
            "build={} secureboot={} setupmode={} trusted_keys={} min_serial={} tpm_policy={}",
            BUILD_ID,
            sb_str,
            setup_str,
            trust::TRUSTED_MANIFEST_KEYS.len(),
            trust::MIN_MANIFEST_SERIAL,
            tpm_policy_str()
        );
        measure(st, "ubm_policy", &policy.buf[..policy.len]);
    }
    {
        // Dynamic self-measurement: resolve the running image path from the
        // firmware EFI_LOADED_IMAGE_PROTOCOL device path instead of a fixed
        // /EFI/BOOT/BOOTX64.EFI path. Unavailable metadata/path is a strict
        // error (dev-self-image-fail injects a missing path in tests).
        let mut self_path_buf = [0u8; 256];
        let self_path_len = match self_path_override(&mut self_path_buf) {
            Some(n) => n,
            None => match loaded_image_file_path(st, image, &mut self_path_buf) {
                Some(n) => n,
                None => {
                    log!(
                        st,
                        "UBM: measure pcr={} label=ubm_image result=FAIL reason=E_SELF_IMAGE_UNAVAILABLE detail=loaded_image_path",
                        TPM_PCR
                    );
                    emit_event(
                        st,
                        format_args!(
                            "event=measure pcr={} label=ubm_image result=FAIL reason=E_SELF_IMAGE_UNAVAILABLE",
                            TPM_PCR
                        ),
                    );
                    recovery_reset(st, "E_SELF_IMAGE_UNAVAILABLE", "self_image");
                }
            },
        };
        let self_path = match core::str::from_utf8(&self_path_buf[..self_path_len]) {
            Ok(p) => p,
            Err(_) => recovery_reset(st, "E_SELF_IMAGE_UNAVAILABLE", "self_image"),
        };
        log!(st, "UBM: self_image path={}", self_path);
        match read_esp_file_alloc(st, image, self_path, MAX_IMAGE) {
            Ok((ptr, n)) if n > 0 => {
                let data = core::slice::from_raw_parts(ptr, n);
                measure(st, "ubm_image", data);
                free_pool_buf(st, ptr);
            }
            Ok((ptr, _)) => {
                free_pool_buf(st, ptr);
                log!(
                    st,
                    "UBM: measure pcr={} label=ubm_image result=FAIL reason=E_SELF_IMAGE_UNAVAILABLE detail=empty",
                    TPM_PCR
                );
                emit_event(
                    st,
                    format_args!(
                        "event=measure pcr={} label=ubm_image result=FAIL reason=E_SELF_IMAGE_UNAVAILABLE",
                        TPM_PCR
                    ),
                );
                recovery_reset(st, "E_SELF_IMAGE_UNAVAILABLE", "self_image");
            }
            Err(_) => {
                log!(
                    st,
                    "UBM: measure pcr={} label=ubm_image result=FAIL reason=E_SELF_IMAGE_UNAVAILABLE detail=read",
                    TPM_PCR
                );
                emit_event(
                    st,
                    format_args!(
                        "event=measure pcr={} label=ubm_image result=FAIL reason=E_SELF_IMAGE_UNAVAILABLE",
                        TPM_PCR
                    ),
                );
                recovery_reset(st, "E_SELF_IMAGE_UNAVAILABLE", "self_image");
            }
        }
    }

    // Read-only firmware boot variables.
    let mut var_buf = [0u8; MAX_VAR];
    match read_var(st, &BOOTORDER_NAME, &mut var_buf) {
        Some(n) => {
            let info = bootvars::parse_boot_order(&var_buf[..n]);
            log!(
                st,
                "UBM: bootorder status=PRESENT entries={} duplicate={} odd_length={} first_duplicate={} truncated={}",
                info.count,
                info.has_duplicate,
                info.odd_length,
                info.first_duplicate,
                info.truncated
            );
            emit_event(
                st,
                format_args!(
                    "event=bootorder entries={} duplicate={} odd_length={}",
                    info.count, info.has_duplicate, info.odd_length
                ),
            );
        }
        None => {
            log!(st, "UBM: bootorder status=ABSENT");
            emit_event(st, format_args!("event=bootorder entries=0 duplicate=false odd_length=false"));
        }
    }
    match read_var(st, &BOOTNEXT_NAME, &mut var_buf) {
        Some(n) => match bootvars::parse_boot_next(&var_buf[..n]) {
            Some(id) => {
                log!(st, "UBM: bootnext status=PRESENT id={}", id);
                emit_event(st, format_args!("event=bootnext status=PRESENT id={}", id));
            }
            None => {
                log!(st, "UBM: bootnext status=PRESENT INVALID length={}", n);
                emit_event(st, format_args!("event=bootnext status=INVALID length={}", n));
            }
        },
        None => {
            log!(st, "UBM: bootnext status=ABSENT");
            emit_event(st, format_args!("event=bootnext status=ABSENT"));
        }
    }

    // Read the manifest.
    let cfg = &mut *ptr::addr_of_mut!(CFG_BUF);
    let raw_size = match read_esp_file(st, image, CONFIG_PATH, cfg) {
        Ok(n) if n > 0 && n < MAX_CFG => n,
        Ok(_) => manifest_reject(st, "E_MANIFEST_TOO_LARGE"),
        Err(err) => {
            let code = match err {
                FileError::NotFound => "E_CONFIG_NOT_FOUND",
                FileError::Open => "E_CONFIG_OPEN",
                FileError::Read => "E_CONFIG_READ",
                FileError::TooLarge => "E_MANIFEST_TOO_LARGE",
            };
            log!(st, "UBM: config status=MISSING path={} reason={}", CONFIG_PATH, code);
            emit_event(st, format_args!("event=manifest result=MISSING code={}", code));
            log!(st, "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=CONFIG_MISSING");
            emit_event(st, format_args!("event=recovery reason=CONFIG_MISSING stage=manifest"));
            log!(st, "UBM: exit action=reset_cold mode=recovery");
            reset_cold(st);
        }
    };

    // Read the detached signature (optional legacy control path when SB is off).
    let sig_buf = &mut *ptr::addr_of_mut!(SIG_BUF);
    let sig_size = read_esp_file(st, image, SIG_PATH, sig_buf).ok();

    let mut cfg_size = raw_size;
    let mut skip_lines = 0usize;
    let mut strict = false;

    match sig_size {
        Some(sig_len) => {
            let canon = &mut *ptr::addr_of_mut!(CANON_BUF);
            match manifest::verify_signed(
                &cfg[..raw_size],
                &sig_buf[..sig_len],
                trust::TRUSTED_MANIFEST_KEYS,
                trust::MIN_MANIFEST_SERIAL,
                canon,
            ) {
                Ok(canon_len) => {
                    let header = match manifest::parse_header(&canon[..canon_len]) {
                        Ok(h) => h,
                        Err(e) => manifest_reject(st, e.code()),
                    };
                    cfg[..canon_len].copy_from_slice(&canon[..canon_len]);
                    cfg_size = canon_len;
                    skip_lines = 4;
                    strict = true;
                    log!(
                        st,
                        "UBM: manifest status=SIGNED alg={} version={} key_id={} serial={} entries={} sig=VALID",
                        header.alg,
                        header.version,
                        header.key_id,
                        header.serial,
                        header.entries
                    );
                    emit_event(
                        st,
                        format_args!(
                            "event=manifest result=VALID alg={} version={} serial={} entries={}",
                            header.alg, header.version, header.serial, header.entries
                        ),
                    );
                }
                Err(e) => manifest_reject(st, e.code()),
            }
        }
        None => {
            // Production builds never accept an unsigned manifest. The legacy
            // control path exists only when the explicit dev-only feature is
            // compiled in, and it logs a clear warning every time.
            if cfg!(feature = "dev-unsigned-manifest") && sb != Some(1) {
                log!(
                    st,
                    "UBM: WARNING dev_unsigned_manifest active - unsigned legacy manifest accepted (test build only) secureboot={}",
                    sb_str
                );
                log!(
                    st,
                    "UBM: manifest status=UNSIGNED policy=legacy_allowed_secureboot_off warning=DEV_BUILD secureboot={}",
                    sb_str
                );
                emit_event(
                    st,
                    format_args!(
                        "event=manifest result=UNSIGNED policy=dev_legacy_allowed warning=DEV_BUILD secureboot={}",
                        sb_str
                    ),
                );
            } else {
                manifest_reject(st, "E_MANIFEST_UNSIGNED");
            }
        }
    }
    log!(
        st,
        "UBM: config status=LOADED path={} bytes={} signed={}",
        CONFIG_PATH,
        cfg_size,
        strict
    );
    // Measure the exact manifest bytes used for the boot decision.
    measure(st, "manifest", &cfg[..cfg_size]);

    *ptr::addr_of_mut!(SEEN_COUNT) = 0;
    let mut total = 0usize;
    let mut valid = 0usize;
    let mut invalid = 0usize;
    let mut disabled = 0usize;
    let mut best = Entry::empty();
    let mut best_set = false;
    let mut best_priority = 0u32;
    let mut line_no = 0usize;

    let mut pos = 0usize;
    while pos < cfg_size {
        let start = pos;
        while pos < cfg_size && cfg[pos] != b'\n' {
            pos += 1;
        }
        let mut end = pos;
        if pos < cfg_size && cfg[pos] == b'\n' {
            pos += 1;
        }
        line_no += 1;
        if line_no <= skip_lines {
            continue;
        }
        let mut s = start;
        while s < end && cfg[s].is_ascii_whitespace() {
            s += 1;
        }
        while end > s && cfg[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        if s >= end || cfg[s] == b'#' {
            continue;
        }
        let line = &cfg[s..end];
        let is_entry = line.len() >= 6 && &line[..6] == b"entry " || line == b"entry";
        if !is_entry {
            if strict {
                manifest_reject(st, "E_MANIFEST_UNKNOWN_FIELD");
            }
            log!(
                st,
                "UBM: config line={} result=IGNORED reason=E_UNKNOWN_DIRECTIVE",
                line_no
            );
            continue;
        }
        let rest = if line.len() > 6 { &line[6..] } else { &[][..] };
        let parsed = parse_entry(rest);
        let e = match parsed {
            Ok(e) => e,
            Err(code) => {
                if strict {
                    log!(
                        st,
                        "UBM: manifest status=REJECTED reason=E_MANIFEST_CONTENT code={}",
                        code
                    );
                    manifest_reject(st, "E_MANIFEST_CONTENT");
                }
                total += 1;
                invalid += 1;
                log!(st, "UBM: entry id=? result=INVALID reason={}", code);
                continue;
            }
        };
        let id_str = cstr(&e.id);
        // Duplicate id check.
        let mut duplicate = false;
        let seen_count = *ptr::addr_of!(SEEN_COUNT);
        for n in 0..seen_count {
            let seen = &*(*ptr::addr_of!(SEEN_IDS)).as_ptr().add(n);
            if seen == &e.id {
                duplicate = true;
                break;
            }
        }
        if !duplicate && seen_count < MAX_ENTRIES {
            let slot = (*ptr::addr_of_mut!(SEEN_IDS)).as_mut_ptr().add(seen_count);
            *slot = e.id;
            *ptr::addr_of_mut!(SEEN_COUNT) = seen_count + 1;
        }
        if duplicate {
            if strict {
                log!(
                    st,
                    "UBM: manifest status=REJECTED reason=E_MANIFEST_CONTENT code=E_DUPLICATE_ID"
                );
                manifest_reject(st, "E_MANIFEST_CONTENT");
            }
            total += 1;
            invalid += 1;
            log!(
                st,
                "UBM: entry id={} result=INVALID reason=E_DUPLICATE_ID",
                id_str
            );
            continue;
        }
        total += 1;
        if let Err(code) = check_structure(&e) {
            invalid += 1;
            log!(
                st,
                "UBM: entry id={} result=INVALID reason={}",
                id_str,
                code
            );
            emit_event(
                st,
                format_args!("event=entry id={} result=INVALID code={}", id_str, code),
            );
            continue;
        }
        if !e.enabled {
            disabled += 1;
            log!(
                st,
                "UBM: entry id={} result=DISABLED reason=entry_disabled_by_config",
                id_str
            );
            emit_event(
                st,
                format_args!("event=entry id={} result=DISABLED reason=entry_disabled_by_config", id_str),
            );
            continue;
        }
        if !is_implemented(&e) {
            disabled += 1;
            log!(
                st,
                "UBM: entry id={} os={} mode={} strategy={} result=DISABLED reason=not_implemented_in_this_build",
                id_str,
                cstr(&e.os),
                cstr(&e.mode),
                cstr(&e.strategy)
            );
            emit_event(
                st,
                format_args!(
                    "event=entry id={} result=DISABLED reason=not_implemented_in_this_build",
                    id_str
                ),
            );
            continue;
        }

        let path = cstr(&e.loader);
        let (img_ptr, size) = match read_esp_file_alloc(st, image, path, MAX_IMAGE) {
            Ok(v) => v,
            Err(err) => {
                invalid += 1;
                let code = match err {
                    FileError::NotFound => "E_FILE_NOT_FOUND",
                    FileError::Open => "E_FILE_OPEN",
                    FileError::Read => "E_FILE_READ",
                    FileError::TooLarge => "E_FILE_TOO_LARGE",
                };
                log!(
                    st,
                    "UBM: entry id={} loader={} result=INVALID reason={}",
                    id_str,
                    path,
                    code
                );
                emit_event(
                    st,
                    format_args!("event=entry id={} result=INVALID code={}", id_str, code),
                );
                continue;
            }
        };
        let img = core::slice::from_raw_parts(img_ptr, size);
        let mut entry_error: Option<&'static str> = None;
        if let Err(code) = validate_efi_app(img) {
            entry_error = Some(code);
        } else {
            let digest = sha256::sha256(img);
            if !sha256::hex_matches(&digest, &e.sha) {
                entry_error = Some("E_HASH_MISMATCH");
            }
        }
        free_pool_buf(st, img_ptr);
        if let Some(code) = entry_error {
            invalid += 1;
            log!(
                st,
                "UBM: entry id={} loader={} result=INVALID reason={}",
                id_str,
                path,
                code
            );
            emit_event(
                st,
                format_args!("event=entry id={} result=INVALID code={}", id_str, code),
            );
            continue;
        }
        valid += 1;
        log!(
            st,
            "UBM: entry id={} os={} mode={} strategy={} loader={} result=VALID sha256={}",
            id_str,
            cstr(&e.os),
            cstr(&e.mode),
            cstr(&e.strategy),
            path,
            cstr(&e.sha)
        );
        emit_event(
            st,
            format_args!("event=entry id={} result=VALID os={} strategy={}", id_str, cstr(&e.os), cstr(&e.strategy)),
        );
        if !best_set || e.priority > best_priority {
            best = e;
            best_set = true;
            best_priority = e.priority;
        }
    }

    log!(
        st,
        "UBM: summary entries={} valid={} invalid={} disabled={}",
        total,
        valid,
        invalid,
        disabled
    );
    emit_event(
        st,
        format_args!(
            "event=manifest_summary entries={} valid={} invalid={} disabled={}",
            total, valid, invalid, disabled
        ),
    );

    if !best_set {
        log!(
            st,
            "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=ALL_ENTRIES_REJECTED_OR_DISABLED"
        );
        emit_event(
            st,
            format_args!("event=recovery reason=ALL_ENTRIES_REJECTED_OR_DISABLED stage=validation"),
        );
        log!(st, "UBM: exit action=reset_cold mode=recovery");
        reset_cold(st);
    }

    let selected_id = cstr(&best.id);
    let selected_path = cstr(&best.loader);
    log!(
        st,
        "UBM: decision selected={} priority={}",
        selected_id,
        best_priority
    );
    emit_event(
        st,
        format_args!("event=decision selected={} priority={}", selected_id, best_priority),
    );

    // Re-read the selected valid file into a fresh bounded pool buffer and
    // verify it again immediately before LoadImage.
    let (img_ptr, size) = match read_esp_file_alloc(st, image, selected_path, MAX_IMAGE) {
        Ok(v) => v,
        Err(_) => {
            emit_event(
                st,
                format_args!("event=recovery reason=SELECTED_FILE_RECOVERY_READ_FAILED stage=recheck"),
            );
            recovery_reset(st, "SELECTED_FILE_RECOVERY_READ_FAILED", "recheck");
        }
    };
    let img = core::slice::from_raw_parts(img_ptr, size);
    if validate_efi_app(img).is_err() {
        free_pool_buf(st, img_ptr);
        emit_event(
            st,
            format_args!("event=recovery reason=SELECTED_FILE_RECHECK_FAILED stage=recheck"),
        );
        recovery_reset(st, "SELECTED_FILE_RECHECK_FAILED", "recheck");
    }
    let digest = sha256::sha256(img);
    if !sha256::hex_matches(&digest, &best.sha) {
        free_pool_buf(st, img_ptr);
        emit_event(
            st,
            format_args!("event=recovery reason=SELECTED_FILE_RECHECK_HASH_MISMATCH stage=recheck"),
        );
        recovery_reset(st, "SELECTED_FILE_RECHECK_HASH_MISMATCH", "recheck");
    }
    // Measure the exact verified UKI buffer that is passed to LoadImage.
    measure(st, "uki", img);

    let bs = &*(*st).boot_services;
    let mut child: Handle = ptr::null_mut();
    let load_status = (bs.load_image)(0, image, ptr::null(), img.as_ptr(), size, &mut child);
    free_pool_buf(st, img_ptr);
    if load_status != EFI_SUCCESS || child.is_null() {
        if is_security_rejection(load_status) {
            log!(
                st,
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_SECURE_BOOT_VERIFICATION_FAILED stage=load_image status=0x{:x}",
                load_status
            );
            emit_event(
                st,
                format_args!(
                    "event=uki_load result=REJECTED code=E_SECURE_BOOT_VERIFICATION_FAILED stage=load_image status=0x{:x}",
                    load_status
                ),
            );
        } else {
            log!(
                st,
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=LOAD_IMAGE_FAILED status=0x{:x}",
                load_status
            );
            emit_event(
                st,
                format_args!(
                    "event=uki_load result=FAILED code=LOAD_IMAGE_FAILED status=0x{:x}",
                    load_status
                ),
            );
        }
        emit_event(st, format_args!("event=recovery stage=load_image"));
        log!(st, "UBM: exit action=reset_cold mode=recovery");
        reset_cold(st);
    }
    // A UKI (kernel) does not return to UBM on success; log the acceptance
    // before StartImage so the boot event log records the handover.
    emit_event(
        st,
        format_args!(
            "event=uki_load result=LOADED selected={} stage=start_image_pending",
            selected_id
        ),
    );
    let mut exit_data_size = 0usize;
    let mut exit_data: *mut u16 = ptr::null_mut();
    let start_status = (bs.start_image)(child, &mut exit_data_size, &mut exit_data);
    if start_status != EFI_SUCCESS {
        if is_security_rejection(start_status) {
            log!(
                st,
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=E_SECURE_BOOT_VERIFICATION_FAILED stage=start_image status=0x{:x}",
                start_status
            );
            emit_event(
                st,
                format_args!(
                    "event=uki_load result=REJECTED code=E_SECURE_BOOT_VERIFICATION_FAILED stage=start_image status=0x{:x}",
                    start_status
                ),
            );
        } else {
            log!(
                st,
                "UBM: recovery status=NO_VALID_BOOT_ENTRY reason=START_IMAGE_FAILED status=0x{:x}",
                start_status
            );
            emit_event(
                st,
                format_args!(
                    "event=uki_load result=FAILED code=START_IMAGE_FAILED status=0x{:x}",
                    start_status
                ),
            );
        }
        emit_event(st, format_args!("event=recovery stage=start_image"));
        log!(st, "UBM: exit action=reset_cold mode=recovery");
        reset_cold(st);
    }

    log!(
        st,
        "UBM: result status=BOOT_FILE_VALIDATED_AND_STARTED selected={}",
        selected_id
    );
    emit_event(
        st,
        format_args!(
            "event=uki_load result=ACCEPTED selected={} image=linux-uki",
            selected_id
        ),
    );
    log!(st, "UBM: exit action=reset_cold mode=normal");
    reset_cold(st);
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "efiapi" fn efi_main(image: Handle, st: *mut SystemTable) -> Status {
    unsafe { run(st, image) }
}
