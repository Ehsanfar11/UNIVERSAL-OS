//! Shared, read-only helpers for the UBM UEFI proof application.
//!
//! This crate is deliberately small and dependency-free (`no_std`). It offers:
//! - optional serial (COM1) logging (feature `dev-legacy-serial`, off by default),
//! - read-only access to files on the ESP through Simple File System,
//! - bounded dynamic pool allocation for image files (no static image buffer),
//! - strict PE32+ `x86_64` EFI application checks,
//! - SHA-256.
//!
//! It has no write API for files, disks or firmware variables.

#![no_std]

pub mod efi;
pub mod sha256;

use core::fmt::{self, Write};
use core::ffi::c_void;
use core::ptr;

use efi::*;

/// Write one byte to COM1 (0x3F8). Only compiled in with the explicit
/// `dev-legacy-serial` test/QEMU feature. Production builds do not touch raw
/// I/O ports: firmware without a legacy COM1 UART (for example some tablets)
/// must never be poked at port 0x3F8.
///
/// # Safety
/// Writes directly to I/O port 0x3F8. Call only on platforms with a legacy
/// COM1 UART (QEMU/test builds).
#[cfg(feature = "dev-legacy-serial")]
pub unsafe fn serial_byte(b: u8) {
    core::arch::asm!(
        "out dx, al",
        in("dx") 0x3F8u16,
        in("al") b,
        options(nomem, nostack, preserves_flags)
    );
}

/// No-op COM1 stub for production builds (raw port `0x3F8` is never touched).
///
/// # Safety
/// Always safe; the byte is ignored and no I/O port is written.
#[cfg(not(feature = "dev-legacy-serial"))]
pub unsafe fn serial_byte(_b: u8) {}

/// Direct serial line for panic output (no formatting, no recursion risk).
///
/// # Safety
/// No-op unless `dev-legacy-serial` is enabled; otherwise writes to COM1.
pub unsafe fn raw_serial_line(s: &str) {
    for b in s.bytes() {
        serial_byte(b);
    }
    serial_byte(b'\r');
    serial_byte(b'\n');
}

struct Logger {
    st: *mut SystemTable,
    wide: [u16; 512],
    len: usize,
}

impl Logger {
    fn flush_console(&mut self) {
        if self.len == 0 {
            return;
        }
        self.wide[self.len] = 0;
        unsafe {
            let st = &*self.st;
            if !st.con_out.is_null() {
                ((*st.con_out).output_string)(st.con_out, self.wide.as_ptr());
            }
        }
        self.len = 0;
    }

    fn push_byte(&mut self, b: u8) {
        if b == b'\n' {
            // Flush the text first, then send CRLF in its own call so OVMF's
            // serial console emits the line break.
            self.flush_console();
            let crlf = [b'\r' as u16, b'\n' as u16, 0u16];
            unsafe {
                let st = &*self.st;
                if !st.con_out.is_null() {
                    ((*st.con_out).output_string)(st.con_out, crlf.as_ptr());
                }
                // OVMF's serial terminal does not forward ConOut CR/LF to
                // COM1, so test builds send the line break to COM1 directly
                // as well. `serial_byte` is a no-op in production builds.
                serial_byte(b'\r');
                serial_byte(b'\n');
            }
        } else {
            if self.len + 1 > 510 {
                self.flush_console();
            }
            self.wide[self.len] = b as u16;
            self.len += 1;
        }
    }
}

impl Write for Logger {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            let b = if (ch as u32) < 0x80 { ch as u8 } else { b'?' };
            self.push_byte(b);
        }
        Ok(())
    }
}

/// Print one line through the UEFI console (UTF-16). OVMF mirrors this
/// console to COM1, so the QEMU serial log gets one copy of each line.
pub fn log_line(st: *mut SystemTable, args: fmt::Arguments) {
    let mut logger = Logger {
        st,
        wide: [0u16; 512],
        len: 0,
    };
    let _ = logger.write_fmt(args);
    logger.push_byte(b'\n');
    logger.flush_console();
}

#[macro_export]
macro_rules! log {
    ($st:expr, $($arg:tt)*) => {
        $crate::log_line($st, format_args!($($arg)*))
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileError {
    NotFound,
    Open,
    Read,
    TooLarge,
}

fn to_wide_path(path: &str, buf: &mut [u16; 320]) -> Option<usize> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() + 2 > buf.len() {
        return None;
    }
    let mut i = 0;
    if bytes[0] != b'/' {
        buf[i] = b'\\' as u16;
        i += 1;
    }
    for &b in bytes {
        if b == b'/' {
            buf[i] = b'\\' as u16;
        } else if b.is_ascii() && b != 0 {
            buf[i] = b as u16;
        } else {
            return None;
        }
        i += 1;
    }
    buf[i] = 0;
    Some(i)
}

unsafe fn open_esp_file(
    st: *mut SystemTable,
    image: Handle,
    path: &str,
) -> Result<(*mut FileProtocol, *mut FileProtocol), FileError> {
    let bs = &*(*st).boot_services;
    let mut li: *mut c_void = ptr::null_mut();
    if (bs.handle_protocol)(image, &EFI_LOADED_IMAGE_PROTOCOL_GUID, &mut li) != EFI_SUCCESS
        || li.is_null()
    {
        return Err(FileError::Open);
    }
    let device = (*(li as *mut LoadedImageProtocol)).device_handle;
    let mut sfs_ptr: *mut c_void = ptr::null_mut();
    if (bs.handle_protocol)(
        device,
        &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
        &mut sfs_ptr,
    ) != EFI_SUCCESS
        || sfs_ptr.is_null()
    {
        return Err(FileError::Open);
    }
    let sfs = &mut *(sfs_ptr as *mut SimpleFileSystemProtocol);
    let mut root: *mut FileProtocol = ptr::null_mut();
    if (sfs.open_volume)(sfs, &mut root) != EFI_SUCCESS || root.is_null() {
        return Err(FileError::Open);
    }

    let mut wide = [0u16; 320];
    if to_wide_path(path, &mut wide).is_none() {
        let _ = ((*root).close)(root);
        return Err(FileError::NotFound);
    }

    let mut file: *mut FileProtocol = ptr::null_mut();
    let open_status = ((*root).open)(
        root,
        &mut file,
        wide.as_ptr(),
        EFI_FILE_MODE_READ,
        0,
    );
    if open_status != EFI_SUCCESS || file.is_null() {
        let _ = ((*root).close)(root);
        return Err(FileError::NotFound);
    }
    Ok((root, file))
}

/// Read a whole file from the ESP (read-only) into `buf`.
/// Returns the number of bytes read, capped at `buf.len()`.
///
/// # Safety
/// `st` must be a valid UEFI SystemTable pointer and `image` the calling
/// image handle; `buf` must be valid for writes.
pub unsafe fn read_esp_file(
    st: *mut SystemTable,
    image: Handle,
    path: &str,
    buf: &mut [u8],
) -> Result<usize, FileError> {
    let (root, file) = open_esp_file(st, image, path)?;
    let mut total = 0usize;
    let result = loop {
        if total >= buf.len() {
            break Ok(total);
        }
        let mut want = buf.len() - total;
        let st2 = ((*file).read)(file, &mut want, buf.as_mut_ptr().add(total));
        if st2 != EFI_SUCCESS {
            break Err(FileError::Read);
        }
        if want == 0 {
            break Ok(total);
        }
        total += want;
    };
    let _ = ((*file).close)(file);
    let _ = ((*root).close)(root);
    result
}

/// Read a whole file from the ESP into a bounded dynamic UEFI pool buffer.
///
/// The file size comes from `EFI_FILE_INFO`; files larger than `max_len`
/// (or empty) are rejected before allocation. The caller must release the
/// returned pointer with [`free_pool_buf`]. On error nothing is allocated.
///
/// # Safety
/// `st` must be a valid UEFI SystemTable pointer and `image` the calling
/// image handle.
pub unsafe fn read_esp_file_alloc(
    st: *mut SystemTable,
    image: Handle,
    path: &str,
    max_len: usize,
) -> Result<(*mut u8, usize), FileError> {
    let (root, file) = open_esp_file(st, image, path)?;
    // EFI_FILE_INFO is 80 bytes + UTF-16 file name. 512 bytes is enough for
    // the short ESP paths used here; if firmware asks for more, fail closed.
    let mut info = [0u8; 512];
    let mut info_size = info.len();
    let st_info = ((*file).get_info)(
        file,
        &EFI_FILE_INFO_ID,
        &mut info_size,
        info.as_mut_ptr() as *mut c_void,
    );
    if st_info != EFI_SUCCESS || info_size < 16 || info_size > info.len() {
        let _ = ((*file).close)(file);
        let _ = ((*root).close)(root);
        return Err(FileError::Read);
    }
    let file_size = u64::from_le_bytes([
        info[8], info[9], info[10], info[11], info[12], info[13], info[14], info[15],
    ]);
    if file_size == 0 {
        let _ = ((*file).close)(file);
        let _ = ((*root).close)(root);
        return Err(FileError::Read);
    }
    if file_size > max_len as u64 {
        let _ = ((*file).close)(file);
        let _ = ((*root).close)(root);
        return Err(FileError::TooLarge);
    }
    let size = file_size as usize;
    let bs = &*(*st).boot_services;
    let mut pool: *mut c_void = ptr::null_mut();
    if (bs.allocate_pool)(EFI_LOADER_DATA, size, &mut pool) != EFI_SUCCESS || pool.is_null() {
        let _ = ((*file).close)(file);
        let _ = ((*root).close)(root);
        return Err(FileError::Read);
    }
    let buf = core::slice::from_raw_parts_mut(pool as *mut u8, size);
    let mut total = 0usize;
    let result = loop {
        if total >= size {
            break Ok((pool as *mut u8, size));
        }
        let mut want = size - total;
        let st2 = ((*file).read)(file, &mut want, buf.as_mut_ptr().add(total));
        if st2 != EFI_SUCCESS {
            break Err(FileError::Read);
        }
        if want == 0 {
            break Err(FileError::Read);
        }
        total += want;
    };
    let _ = ((*file).close)(file);
    let _ = ((*root).close)(root);
    if result.is_err() {
        let _ = (bs.free_pool)(pool);
    }
    result
}

/// Release a buffer returned by [`read_esp_file_alloc`].
///
/// # Safety
/// `st` must be valid and `ptr` must be null or a pointer returned by
/// `read_esp_file_alloc` and not yet freed.
pub unsafe fn free_pool_buf(st: *mut SystemTable, ptr: *mut u8) {
    if !ptr.is_null() {
        let bs = &*(*st).boot_services;
        let _ = (bs.free_pool)(ptr as *mut c_void);
    }
}

/// Resolve the running image path from `EFI_LOADED_IMAGE_PROTOCOL` using the
/// boot services of `st`. Writes an ASCII `/EFI/...` path into `out` and
/// returns its length, or `None` if the metadata is missing or malformed.
///
/// # Safety
/// `st` must be a valid UEFI SystemTable pointer and `image` the calling
/// image handle.
pub unsafe fn loaded_image_file_path(
    st: *mut SystemTable,
    image: Handle,
    out: &mut [u8; 256],
) -> Option<usize> {
    let bs = &*(*st).boot_services;
    let mut li: *mut c_void = ptr::null_mut();
    if (bs.handle_protocol)(image, &EFI_LOADED_IMAGE_PROTOCOL_GUID, &mut li) != EFI_SUCCESS
        || li.is_null()
    {
        return None;
    }
    let dp = (*(li as *mut LoadedImageProtocol)).file_path as *const u8;
    if dp.is_null() {
        return None;
    }
    let mut off = 0usize;
    let max_dp = 4096usize;
    loop {
        if off + 4 > max_dp {
            return None;
        }
        let node_type = *dp.add(off);
        let sub_type = *dp.add(off + 1);
        let len = u16::from_le_bytes([*dp.add(off + 2), *dp.add(off + 3)]) as usize;
        if len < 4 || off + len > max_dp {
            return None;
        }
        if node_type == END_DEVICE_PATH_TYPE {
            return None;
        }
        if node_type == MEDIA_DEVICE_PATH && sub_type == MEDIA_FILEPATH_DP {
            let path_len = len - 4;
            if path_len < 4 || path_len % 2 != 0 {
                return None;
            }
            let n_chars = path_len / 2;
            let mut n = 0usize;
            let mut buf = [0u8; 256];
            for i in 0..n_chars {
                let lo = *dp.add(off + 4 + 2 * i);
                let hi = *dp.add(off + 4 + 2 * i + 1);
                // Firmware may include the UTF-16 NUL terminator in the node.
                if lo == 0 && hi == 0 {
                    break;
                }
                if hi != 0 || lo == 0 {
                    return None;
                }
                let b = if lo == b'\\' { b'/' } else { lo };
                if !b.is_ascii() || b < 0x20 {
                    return None;
                }
                if n + 1 >= buf.len() {
                    return None;
                }
                buf[n] = b;
                n += 1;
            }
            if n < 6 || buf[0] != b'/' || buf[n - 1] == b'/' {
                return None;
            }
            out[..n].copy_from_slice(&buf[..n]);
            return Some(n);
        }
        off += len;
    }
}

fn le16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn le32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

/// Accept only a PE32+ `x86_64` EFI application image.
///
/// Error codes:
/// - `E_NOT_PE`: no MZ/PE signature or truncated header.
/// - `E_PE_BAD_MACHINE`: not `x86_64`.
/// - `E_PE_BAD_SECTIONS`: zero, too many or out-of-bounds section headers.
/// - `E_PE_BAD_OPTIONAL_HEADER`: missing or oversized PE32+ optional header.
/// - `E_PE_NOT_PE32_PLUS`: optional header magic is not `0x20B`.
/// - `E_PE_NOT_EFI_APPLICATION`: subsystem is not 10 (EFI application).
/// - `E_PE_BAD_ENTRY`: entry point outside the image.
/// - `E_PE_BAD_HEADERS`: header sizes are not plausible.
pub fn validate_efi_app(data: &[u8]) -> Result<(), &'static str> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err("E_NOT_PE");
    }
    let e_lfanew = le32(data, 0x3C) as usize;
    if e_lfanew < 0x40 || e_lfanew.checked_add(24).map_or(true, |v| v > data.len()) {
        return Err("E_NOT_PE");
    }
    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("E_NOT_PE");
    }
    let coff = e_lfanew + 4;
    let machine = le16(data, coff);
    let num_sections = le16(data, coff + 2) as usize;
    let opt_size = le16(data, coff + 16) as usize;
    if machine != 0x8664 {
        return Err("E_PE_BAD_MACHINE");
    }
    if num_sections == 0 || num_sections > 96 {
        return Err("E_PE_BAD_SECTIONS");
    }
    let opt = coff + 20;
    if opt_size < 0xF0 || opt.checked_add(opt_size).map_or(true, |v| v > data.len()) {
        return Err("E_PE_BAD_OPTIONAL_HEADER");
    }
    if le16(data, opt) != 0x20B {
        return Err("E_PE_NOT_PE32_PLUS");
    }
    let entry = le32(data, opt + 16) as usize;
    let size_of_image = le32(data, opt + 56) as usize;
    let size_of_headers = le32(data, opt + 60) as usize;
    let subsystem = le16(data, opt + 68) as u16;
    if subsystem != 10 {
        return Err("E_PE_NOT_EFI_APPLICATION");
    }
    if entry == 0 || entry >= size_of_image {
        return Err("E_PE_BAD_ENTRY");
    }
    if size_of_headers < 0x40 || size_of_headers > data.len() || size_of_image < size_of_headers {
        return Err("E_PE_BAD_HEADERS");
    }
    let sections = opt + opt_size;
    if sections
        .checked_add(num_sections.saturating_mul(40))
        .map_or(true, |v| v > data.len())
    {
        return Err("E_PE_BAD_SECTIONS");
    }
    Ok(())
}

/// Safe ESP-absolute loader path: starts with `/EFI/`, no `.` or `..`
/// segments, no empty segments (double slash or trailing slash), ASCII safe
/// characters only, ends with `.efi`, max 255 bytes.
///
/// Every path segment must match `[A-Za-z0-9._-]+`, must not be `.` or `..`,
/// and backslashes are rejected by the character check. This rejects
/// `/EFI/./x.efi`, `/EFI/../x.efi`, `/EFI//x.efi`, `/EFI/foo/./bar.efi`
/// and `/EFI/foo/../bar.efi` at any position and for any segment length.
pub fn is_safe_loader_path(path: &[u8]) -> bool {
    if path.len() < 6 || path.len() > 255 {
        return false;
    }
    if !path.starts_with(b"/EFI/") {
        return false;
    }
    if !path.ends_with(b".efi") {
        return false;
    }
    for &b in path {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')) {
            return false;
        }
    }
    // Split into segments after the leading '/'. Each segment must be
    // non-empty and must not be "." or "..".
    let mut seg_start = 1usize;
    let mut i = 1usize;
    while i <= path.len() {
        if i == path.len() || path[i] == b'/' {
            let seg = &path[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    true
}

/// Valid entry identifier: `[A-Za-z0-9._-]{1,63}`.
pub fn is_valid_id(id: &[u8]) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Call UEFI ResetSystem(EfiResetCold). Used to return to firmware after the
/// decision; no firmware variable or disk write is performed here.
///
/// # Safety
/// `st` must be a valid UEFI SystemTable pointer.
pub unsafe fn reset_cold(st: *mut SystemTable) -> ! {
    let rt = &*(*st).runtime_services;
    (rt.reset_system)(EFI_RESET_COLD, 0, 0, ptr::null());
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::is_safe_loader_path;

    #[test]
    fn accepts_normalized_loader_paths() {
        for p in [
            "/EFI/BOOT/BOOTX64.efi".as_bytes(),
            b"/EFI/UniversalOS/loaders/linux-uki.efi",
            b"/EFI/UniversalOS/a.b-c_d.efi",
            b"/EFI/a.efi",
        ] {
            assert!(is_safe_loader_path(p), "must accept {:?}", core::str::from_utf8(p));
        }
    }

    #[test]
    fn rejects_dot_and_dotdot_segments_anywhere() {
        for p in [
            b"/EFI/./BOOTX64.efi".as_slice(),
            b"/EFI/../BOOTX64.efi",
            b"/EFI/BOOT/./BOOTX64.EFI",
            b"/EFI/BOOT/../BOOTX64.EFI",
            b"/EFI/foo/./bar.efi",
            b"/EFI/foo/../bar.efi",
            b"/EFI/foo/bar/../baz.efi",
            b"/EFI/foo/bar/./baz.efi",
            b"/EFI/a/./b/c.efi",
        ] {
            assert!(!is_safe_loader_path(p), "must reject {:?}", core::str::from_utf8(p).unwrap_or("?"));
        }
    }

    #[test]
    fn rejects_backslashes_double_slashes_and_non_efi() {
        for p in [
            b"/EFI\\BOOT\\BOOTX64.EFI".as_slice(),
            b"/EFI//BOOTX64.EFI",
            b"/EFI/BOOT//BOOTX64.EFI",
            b"/EFI/BOOT/BOOTX64.EFI/",
            b"/EFI/BOOT/BOOTX64.BIN",
            b"/boot/BOOTX64.EFI",
            b"EFI/BOOT/BOOTX64.EFI",
        ] {
            assert!(!is_safe_loader_path(p), "must reject {:?}", core::str::from_utf8(p).unwrap_or("?"));
        }
        // "..." and "..efi" are ordinary names, not traversal segments.
        assert!(is_safe_loader_path(b"/EFI/BOOT/...efi"));
        assert!(is_safe_loader_path(b"/EFI/BOOT/..efi"));
    }
}
