//! Build script: pins the trusted manifest verification keys into UBM.
//!
//! `UBM_MANIFEST_TRUST` is a comma-separated list of `key_id:hex_pubkey`
//! entries (Ed25519 public keys, 32 bytes = 64 lowercase hex characters).
//! The value is a build input (trust policy), not a secret: only public keys
//! are embedded. If the variable is unset or empty, UBM has an empty trust
//! list and every signed manifest fails closed with `E_MANIFEST_UNKNOWN_KEY`.

use std::env;
use std::fs;
use std::path::PathBuf;

fn parse_hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(
        b.len() == 64,
        "UBM_MANIFEST_TRUST: public key must be 64 hex characters, got {}",
        b.len()
    );
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[2 * i] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (b[2 * i + 1] as char).to_digit(16).expect("hex digit") as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn main() {
    println!("cargo:rerun-if-env-changed=UBM_MANIFEST_TRUST");
    println!("cargo:rerun-if-env-changed=UBM_MANIFEST_MIN_SERIAL");
    let trust = env::var("UBM_MANIFEST_TRUST").unwrap_or_default();
    let min_serial_raw = env::var("UBM_MANIFEST_MIN_SERIAL").unwrap_or_else(|_| "0".to_string());
    let min_serial: u64 = min_serial_raw
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("UBM_MANIFEST_MIN_SERIAL must be a decimal u64: {min_serial_raw}"));
    let mut code = String::new();
    code.push_str(&format!("pub const MIN_MANIFEST_SERIAL: u64 = {min_serial};\n"));
    code.push_str("pub const TRUSTED_MANIFEST_KEYS: &[(&str, [u8; 32])] = &[\n");
    for raw in trust.split(',') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let mut parts = entry.splitn(2, ':');
        let id = parts.next().unwrap().trim();
        let hex = parts
            .next()
            .unwrap_or_else(|| panic!("UBM_MANIFEST_TRUST entry needs key_id:hex: {entry}"))
            .trim();
        assert!(
            !id.is_empty() && id.len() <= 47,
            "UBM_MANIFEST_TRUST: bad key id: {id}"
        );
        assert!(
            id.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')),
            "UBM_MANIFEST_TRUST: key id has invalid characters: {id}"
        );
        let key = parse_hex32(hex);
        let bytes: Vec<String> = key.iter().map(|b| format!("0x{b:02x}")).collect();
        code.push_str(&format!("    (\"{id}\", [{}]),\n", bytes.join(", ")));
    }
    code.push_str("];\n");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("trust.rs"), code).expect("write trust.rs");
}
