//! Signed manifest format (`ubm-manifest version=1`).
//!
//! Canonical bytes
//! ---------------
//! The signature covers the *canonical* form of `/EFI/UniversalOS/ubm.cfg`:
//! every line with CR removed, leading/trailing spaces and tabs trimmed,
//! empty lines and lines starting with `#` removed, each kept line ended by
//! one `\n`. Comments and insignificant whitespace are therefore not
//! authenticated; every header field and every entry token is.
//!
//! Signed manifest layout (all lines non-empty, ASCII printable):
//!
//! ```text
//! ubm-manifest version=1
//! alg=ed25519
//! key_id=<trusted key id>
//! serial=<decimal monotonic manifest generation>
//! entry id=... os=... mode=... strategy=... [loader=...] [sha256=...] [profile=...] priority=... enabled=...
//! ```
//!
//! Anti-rollback: `serial` is a decimal `u64` that must be `>=` the minimum
//! serial pinned into the UBM build (`UBM_MANIFEST_MIN_SERIAL`). Production
//! builds require a minimum of at least 1 (see `ubm/build.rs`); `0` is only
//! allowed in an explicit test build (`UBM_BUILD_TEST_MODE=1`). A validly
//! signed manifest with a lower serial is rejected with `E_MANIFEST_ROLLBACK`
//! / `E_MANIFEST_BAD_SERIAL`.
//!
//! The detached signature is a raw 64-byte Ed25519 signature stored in
//! `/EFI/UniversalOS/ubm.cfg.sig`. It does not cover itself (no
//! self-reference). The signature is checked against a pinned trust list
//! compiled into UBM (key id -> 32-byte Ed25519 public key).

use crate::ed25519;

pub const MANIFEST_VERSION: u32 = 1;
pub const SIG_LEN: usize = 64;
pub const KEY_ID_MAX: usize = 47;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ManifestError {
    NotFound,
    Unsigned,
    UnsupportedVersion,
    UnsupportedAlg,
    MissingHeader,
    DuplicateHeader,
    BadKeyId,
    UnknownKey,
    BadLine,
    UnknownField,
    Empty,
    BadSigLength,
    BadSignature,
    NoEntries,
    TooLarge,
    BadSerial,
    Rollback,
}

impl ManifestError {
    /// Stable reason code written to the UBM boot log.
    pub fn code(self) -> &'static str {
        match self {
            ManifestError::NotFound => "E_MANIFEST_NOT_FOUND",
            ManifestError::Unsigned => "E_MANIFEST_UNSIGNED",
            ManifestError::UnsupportedVersion => "E_MANIFEST_UNSUPPORTED_VERSION",
            ManifestError::UnsupportedAlg => "E_MANIFEST_UNSUPPORTED_ALG",
            ManifestError::MissingHeader => "E_MANIFEST_MISSING_HEADER",
            ManifestError::DuplicateHeader => "E_MANIFEST_DUPLICATE_HEADER",
            ManifestError::BadKeyId => "E_MANIFEST_BAD_KEY_ID",
            ManifestError::UnknownKey => "E_MANIFEST_UNKNOWN_KEY",
            ManifestError::BadLine => "E_MANIFEST_BAD_LINE",
            ManifestError::UnknownField => "E_MANIFEST_UNKNOWN_FIELD",
            ManifestError::Empty => "E_MANIFEST_EMPTY",
            ManifestError::BadSigLength => "E_MANIFEST_BAD_SIG_LENGTH",
            ManifestError::BadSignature => "E_MANIFEST_BAD_SIGNATURE",
            ManifestError::NoEntries => "E_MANIFEST_NO_ENTRIES",
            ManifestError::TooLarge => "E_MANIFEST_TOO_LARGE",
            ManifestError::BadSerial => "E_MANIFEST_BAD_SERIAL",
            ManifestError::Rollback => "E_MANIFEST_ROLLBACK",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ManifestHeader<'a> {
    pub version: u32,
    pub alg: &'a str,
    pub key_id: &'a str,
    /// Monotonic manifest generation used for anti-rollback checks.
    pub serial: u64,
    /// Number of `entry ...` lines in the canonical manifest.
    pub entries: usize,
}

fn trim_ascii(line: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = line.len();
    while s < e && (line[s] == b' ' || line[s] == b'\t') {
        s += 1;
    }
    while e > s && (line[e - 1] == b' ' || line[e - 1] == b'\t') {
        e -= 1;
    }
    &line[s..e]
}

fn is_printable_ascii(line: &[u8]) -> bool {
    line.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

/// Write the canonical form of `raw` into `out`. Returns the canonical length.
pub fn canonicalize(raw: &[u8], out: &mut [u8]) -> Result<usize, ManifestError> {
    let mut len = 0usize;
    let mut pos = 0usize;
    while pos <= raw.len() {
        if pos == raw.len() {
            break;
        }
        let start = pos;
        while pos < raw.len() && raw[pos] != b'\n' {
            pos += 1;
        }
        let mut end = pos;
        if pos < raw.len() {
            pos += 1;
        }
        if end > start && raw[end - 1] == b'\r' {
            end -= 1;
        }
        let line = trim_ascii(&raw[start..end]);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        if !is_printable_ascii(line) {
            return Err(ManifestError::BadLine);
        }
        if len + line.len() + 1 > out.len() {
            return Err(ManifestError::TooLarge);
        }
        out[len..len + line.len()].copy_from_slice(line);
        out[len + line.len()] = b'\n';
        len += line.len() + 1;
    }
    if len == 0 {
        return Err(ManifestError::Empty);
    }
    Ok(len)
}

fn is_valid_key_id(id: &[u8]) -> bool {
    !id.is_empty()
        && id.len() <= KEY_ID_MAX
        && id
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn next_line<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= data.len() {
        return None;
    }
    let start = *pos;
    let mut end = start;
    while end < data.len() && data[end] != b'\n' {
        end += 1;
    }
    *pos = if end < data.len() { end + 1 } else { end };
    Some(&data[start..end])
}

/// Parse the canonical manifest header and count entries.
/// The caller has already verified the signature over `canonical`.
pub fn parse_header(canonical: &[u8]) -> Result<ManifestHeader<'_>, ManifestError> {
    let mut pos = 0usize;
    let first = next_line(canonical, &mut pos).ok_or(ManifestError::MissingHeader)?;
    if !first.starts_with(b"ubm-manifest ") {
        return Err(ManifestError::MissingHeader);
    }
    let rest = &first[b"ubm-manifest ".len()..];
    let version_str = core::str::from_utf8(rest).map_err(|_| ManifestError::BadLine)?;
    let version: u32 = match version_str.strip_prefix("version=") {
        Some(v) => v.parse().map_err(|_| ManifestError::UnsupportedVersion)?,
        None => return Err(ManifestError::MissingHeader),
    };
    if version != MANIFEST_VERSION {
        return Err(ManifestError::UnsupportedVersion);
    }

    let second = next_line(canonical, &mut pos).ok_or(ManifestError::MissingHeader)?;
    let alg = match second.strip_prefix(b"alg=") {
        Some(v) => core::str::from_utf8(v).map_err(|_| ManifestError::BadLine)?,
        None => {
            if second.starts_with(b"ubm-manifest ") {
                return Err(ManifestError::DuplicateHeader);
            }
            return Err(ManifestError::MissingHeader);
        }
    };
    if alg != "ed25519" {
        return Err(ManifestError::UnsupportedAlg);
    }

    let third = next_line(canonical, &mut pos).ok_or(ManifestError::MissingHeader)?;
    let key_id_bytes = match third.strip_prefix(b"key_id=") {
        Some(v) => v,
        None => {
            if third.starts_with(b"ubm-manifest ") || third.starts_with(b"alg=") {
                return Err(ManifestError::DuplicateHeader);
            }
            return Err(ManifestError::MissingHeader);
        }
    };
    if !is_valid_key_id(key_id_bytes) {
        return Err(ManifestError::BadKeyId);
    }
    let key_id = core::str::from_utf8(key_id_bytes).map_err(|_| ManifestError::BadKeyId)?;

    // Fourth header line: serial=<decimal u64> (required, no sign, no spaces).
    let fourth = next_line(canonical, &mut pos).ok_or(ManifestError::MissingHeader)?;
    let serial_bytes = match fourth.strip_prefix(b"serial=") {
        Some(v) => v,
        None => {
            if fourth.starts_with(b"ubm-manifest ")
                || fourth.starts_with(b"alg=")
                || fourth.starts_with(b"key_id=")
                || fourth.starts_with(b"serial=")
            {
                return Err(ManifestError::DuplicateHeader);
            }
            if fourth.starts_with(b"entry ") || fourth == b"entry" {
                return Err(ManifestError::MissingHeader);
            }
            return Err(ManifestError::UnknownField);
        }
    };
    if serial_bytes.is_empty() || !serial_bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(ManifestError::BadSerial);
    }
    let serial_str = core::str::from_utf8(serial_bytes).map_err(|_| ManifestError::BadSerial)?;
    let serial: u64 = serial_str.parse().map_err(|_| ManifestError::BadSerial)?;

    let mut entries = 0usize;
    while let Some(line) = next_line(canonical, &mut pos) {
        if line.starts_with(b"entry ") || line == b"entry" {
            entries += 1;
        } else if line.starts_with(b"ubm-manifest ")
            || line.starts_with(b"alg=")
            || line.starts_with(b"key_id=")
            || line.starts_with(b"serial=")
        {
            return Err(ManifestError::DuplicateHeader);
        } else if line.contains(&b'=') {
            return Err(ManifestError::UnknownField);
        } else {
            return Err(ManifestError::BadLine);
        }
    }
    if entries == 0 {
        return Err(ManifestError::NoEntries);
    }
    Ok(ManifestHeader {
        version,
        alg,
        key_id,
        serial,
        entries,
    })
}

/// Verify a signed manifest against the pinned trust list.
///
/// `trusted` is a list of `(key_id, 32-byte public key)` pairs compiled into
/// UBM. Returns the canonical manifest length on success. The header is
/// parsed first, the serial floor is enforced, and the Ed25519 signature is
/// then verified strictly (`verify_strict`) before any entry is used; an
/// empty trust list yields `E_MANIFEST_UNKNOWN_KEY` and any mismatch is
/// fail-closed.
pub fn verify_signed(
    raw: &[u8],
    sig: &[u8],
    trusted: &[(&str, [u8; 32])],
    min_serial: u64,
    canonical_out: &mut [u8],
) -> Result<usize, ManifestError> {
    let canonical_len = canonicalize(raw, canonical_out)?;
    let header = parse_header(&canonical_out[..canonical_len])?;
    if header.serial < min_serial {
        return Err(ManifestError::Rollback);
    }
    let mut pubkey: Option<[u8; 32]> = None;
    for (id, key) in trusted {
        if *id == header.key_id {
            pubkey = Some(*key);
            break;
        }
    }
    let pubkey = pubkey.ok_or(ManifestError::UnknownKey)?;
    if sig.len() != SIG_LEN {
        return Err(ManifestError::BadSigLength);
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig);
    if !ed25519::verify(&pubkey, &canonical_out[..canonical_len], &sig_arr) {
        return Err(ManifestError::BadSignature);
    }
    Ok(canonical_len)
}

/// Iterate the `entry ...` lines of a verified canonical manifest.
pub struct CanonicalLines<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CanonicalLines<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        CanonicalLines { data, pos: 0 }
    }
}

impl<'a> Iterator for CanonicalLines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        next_line(self.data, &mut self.pos)
    }
}
