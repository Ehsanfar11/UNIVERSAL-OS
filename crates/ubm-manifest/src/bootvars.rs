//! Firmware boot variable helpers: `BootOrder` and `BootNext`.
//!
//! Read-only analysis used by UBM to log firmware boot state and detect
//! invalid or duplicate entries before any (future, approval-gated) write.

pub const BOOT_ORDER_MAX: usize = 32;

/// A parsed 16-bit Boot#### option number from BootOrder.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BootOrderInfo {
    pub count: usize,
    pub ids: [u16; BOOT_ORDER_MAX],
    pub truncated: bool,
    pub has_duplicate: bool,
    pub odd_length: bool,
    pub first_duplicate: u16,
}

/// Parse a BootOrder variable value (little-endian u16 array).
pub fn parse_boot_order(data: &[u8]) -> BootOrderInfo {
    let mut info = BootOrderInfo {
        count: 0,
        ids: [0; BOOT_ORDER_MAX],
        truncated: false,
        has_duplicate: false,
        odd_length: data.len() % 2 != 0,
        first_duplicate: 0,
    };
    let n = data.len() / 2;
    for i in 0..n {
        if i >= BOOT_ORDER_MAX {
            info.truncated = true;
            break;
        }
        let id = u16::from_le_bytes([data[2 * i], data[2 * i + 1]]);
        if !info.has_duplicate {
            for j in 0..info.count {
                if info.ids[j] == id {
                    info.has_duplicate = true;
                    info.first_duplicate = id;
                    break;
                }
            }
        }
        info.ids[info.count] = id;
        info.count += 1;
    }
    info
}

/// Parse a BootNext variable value (one little-endian u16).
pub fn parse_boot_next(data: &[u8]) -> Option<u16> {
    if data.len() == 2 {
        Some(u16::from_le_bytes([data[0], data[1]]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_order_detects_valid_and_duplicate_entries() {
        let data = [0x00u8, 0x00, 0x01, 0x00, 0x02, 0x00];
        let info = parse_boot_order(&data);
        assert_eq!(info.count, 3);
        assert_eq!(&info.ids[..3], &[0, 1, 2]);
        assert!(!info.has_duplicate);
        assert!(!info.odd_length);

        let dup = [0x00u8, 0x00, 0x01, 0x00, 0x00, 0x00];
        let info = parse_boot_order(&dup);
        assert!(info.has_duplicate);
        assert_eq!(info.first_duplicate, 0);

        let odd = [0x00u8, 0x00, 0x01];
        assert!(parse_boot_order(&odd).odd_length);

        assert_eq!(parse_boot_next(&[0x01, 0x00]), Some(1));
        assert_eq!(parse_boot_next(&[0x01]), None);
    }
}
