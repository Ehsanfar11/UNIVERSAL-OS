//! Bus-specific hardware identifiers and match rules.
//!
//! The same types describe a manifest match rule (optional fields are
//! wildcards) and an observed device ID (full identifiers). `validate_rule`
//! and `validate_observed` enforce the difference.

use serde::{Deserialize, Serialize};

use crate::error::ModelError;

fn err(field: &str, message: impl Into<String>) -> ModelError {
    ModelError::new(field, message)
}

fn is_hex4(value: &str) -> bool {
    value.len() == 4
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_hex4(field: &str, value: &str) -> Result<(), ModelError> {
    if is_hex4(value) {
        Ok(())
    } else {
        Err(err(field, "must be 4 lowercase hex digits without a 0x prefix"))
    }
}

fn hex4(field: &str, value: &str) -> Result<u16, ModelError> {
    check_hex4(field, value)?;
    u16::from_str_radix(value, 16).map_err(|_| err(field, "invalid hex value"))
}

fn is_acpi_token(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_uppercase() => {}
        _ => return false,
    }
    value.len() >= 4
        && value.len() <= 16
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_modalias(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    value.len() <= 128
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'-'))
}

/// PCI / PCIe identifier or rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PciId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
}

/// USB, USB-C or Bluetooth HID identifier or rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bcd_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bcd_device_min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bcd_device_max: Option<String>,
}

/// ACPI, I2C-HID or SPI-HID identifier or rule (HID and optional CID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpiId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

/// PS/2 PnP identifier or rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ps2Id {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pnp_id: Option<String>,
}

/// Platform modalias identifier or rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modalias: Option<String>,
}

/// A bus-tagged hardware identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "bus", rename_all = "snake_case")]
pub enum HardwareId {
    Pci(PciId),
    Pcie(PciId),
    Usb(UsbId),
    UsbC(UsbId),
    BluetoothHid(UsbId),
    Acpi(AcpiId),
    I2cHid(AcpiId),
    SpiHid(AcpiId),
    Ps2(Ps2Id),
    Platform(PlatformId),
}

fn opt_eq(rule: &Option<String>, observed: &Option<String>) -> bool {
    match rule {
        None => true,
        Some(r) => observed.as_deref() == Some(r.as_str()),
    }
}

fn validate_pci_rule(prefix: &str, id: &PciId) -> Result<(), ModelError> {
    let pair = (id.vendor.is_some(), id.device.is_some());
    if pair.0 != pair.1 {
        return Err(err(prefix, "vendor and device must be set together"));
    }
    if let Some(v) = &id.vendor {
        check_hex4(&format!("{prefix}.vendor"), v)?;
    }
    if let Some(d) = &id.device {
        check_hex4(&format!("{prefix}.device"), d)?;
    }
    if !pair.0 && id.class.is_none() {
        return Err(err(prefix, "needs vendor+device or class"));
    }
    match (&id.subsystem_vendor, &id.subsystem_device) {
        (Some(sv), Some(sd)) => {
            if !pair.0 {
                return Err(err(prefix, "subsystem IDs need vendor and device"));
            }
            check_hex4(&format!("{prefix}.subsystem_vendor"), sv)?;
            check_hex4(&format!("{prefix}.subsystem_device"), sd)?;
        }
        (None, None) => {}
        _ => {
            return Err(err(
                prefix,
                "subsystem_vendor and subsystem_device must be set together",
            ))
        }
    }
    if let Some(c) = &id.class {
        check_hex4(&format!("{prefix}.class"), c)?;
    }
    Ok(())
}

fn validate_pci_observed(prefix: &str, id: &PciId) -> Result<(), ModelError> {
    let vendor = id
        .vendor
        .as_deref()
        .ok_or_else(|| err(prefix, "observed PCI ID needs vendor"))?;
    let device = id
        .device
        .as_deref()
        .ok_or_else(|| err(prefix, "observed PCI ID needs device"))?;
    check_hex4(&format!("{prefix}.vendor"), vendor)?;
    check_hex4(&format!("{prefix}.device"), device)?;
    if let Some(c) = &id.class {
        check_hex4(&format!("{prefix}.class"), c)?;
    }
    match (&id.subsystem_vendor, &id.subsystem_device) {
        (Some(sv), Some(sd)) => {
            check_hex4(&format!("{prefix}.subsystem_vendor"), sv)?;
            check_hex4(&format!("{prefix}.subsystem_device"), sd)?;
        }
        (None, None) => {}
        _ => {
            return Err(err(
                prefix,
                "subsystem_vendor and subsystem_device must be set together",
            ))
        }
    }
    Ok(())
}

fn validate_usb_rule(prefix: &str, id: &UsbId) -> Result<(), ModelError> {
    let vendor = id
        .vendor
        .as_deref()
        .ok_or_else(|| err(prefix, "USB rule needs vendor"))?;
    let product = id
        .product
        .as_deref()
        .ok_or_else(|| err(prefix, "USB rule needs product"))?;
    check_hex4(&format!("{prefix}.vendor"), vendor)?;
    check_hex4(&format!("{prefix}.product"), product)?;
    if id.bcd_device.is_some() {
        return Err(err(prefix, "bcd_device is only valid on an observed ID"));
    }
    match (&id.bcd_device_min, &id.bcd_device_max) {
        (Some(min), Some(max)) => {
            let min = hex4(&format!("{prefix}.bcd_device_min"), min)?;
            let max = hex4(&format!("{prefix}.bcd_device_max"), max)?;
            if min > max {
                return Err(err(prefix, "bcd_device_min must not exceed bcd_device_max"));
            }
        }
        (None, None) => {}
        _ => {
            return Err(err(
                prefix,
                "bcd_device_min and bcd_device_max must be set together",
            ))
        }
    }
    Ok(())
}

fn validate_usb_observed(prefix: &str, id: &UsbId) -> Result<(), ModelError> {
    let vendor = id
        .vendor
        .as_deref()
        .ok_or_else(|| err(prefix, "observed USB ID needs vendor"))?;
    let product = id
        .product
        .as_deref()
        .ok_or_else(|| err(prefix, "observed USB ID needs product"))?;
    check_hex4(&format!("{prefix}.vendor"), vendor)?;
    check_hex4(&format!("{prefix}.product"), product)?;
    if let Some(bcd) = &id.bcd_device {
        check_hex4(&format!("{prefix}.bcd_device"), bcd)?;
    }
    if id.bcd_device_min.is_some() || id.bcd_device_max.is_some() {
        return Err(err(prefix, "bcd range fields are only valid on a rule"));
    }
    Ok(())
}

fn validate_acpi(prefix: &str, id: &AcpiId, require_hid: bool) -> Result<(), ModelError> {
    match &id.hid {
        Some(hid) => {
            if !is_acpi_token(hid) {
                return Err(err(
                    &format!("{prefix}.hid"),
                    "must be an uppercase ACPI ID (4-16 chars, letter then letters/digits)",
                ));
            }
        }
        None if require_hid => return Err(err(prefix, "ACPI ID needs hid")),
        None => {}
    }
    if let Some(cid) = &id.cid {
        if !is_acpi_token(cid) {
            return Err(err(
                &format!("{prefix}.cid"),
                "must be an uppercase ACPI ID (4-16 chars, letter then letters/digits)",
            ));
        }
    }
    Ok(())
}

fn pci_matches(rule: &PciId, observed: &PciId) -> bool {
    if rule.vendor.is_none() && rule.device.is_none() && rule.class.is_none() {
        return false;
    }
    opt_eq(&rule.vendor, &observed.vendor)
        && opt_eq(&rule.device, &observed.device)
        && opt_eq(&rule.class, &observed.class)
        && opt_eq(&rule.subsystem_vendor, &observed.subsystem_vendor)
        && opt_eq(&rule.subsystem_device, &observed.subsystem_device)
}

fn usb_matches(rule: &UsbId, observed: &UsbId) -> bool {
    if rule.vendor.is_none() || rule.product.is_none() {
        return false;
    }
    if !opt_eq(&rule.vendor, &observed.vendor) || !opt_eq(&rule.product, &observed.product) {
        return false;
    }
    match (&rule.bcd_device_min, &rule.bcd_device_max) {
        (Some(min), Some(max)) => {
            let min = match hex4("bcd_device_min", min) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let max = match hex4("bcd_device_max", max) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let observed_bcd = match observed.bcd_device.as_deref().and_then(|v| hex4("bcd_device", v).ok()) {
                Some(v) => v,
                None => return false,
            };
            observed_bcd >= min && observed_bcd <= max
        }
        (None, None) => true,
        _ => false,
    }
}

fn acpi_matches(rule: &AcpiId, observed: &AcpiId) -> bool {
    match &rule.hid {
        None => return false,
        Some(hid) => {
            if observed.hid.as_deref() != Some(hid.as_str()) {
                return false;
            }
        }
    }
    opt_eq(&rule.cid, &observed.cid)
}

impl HardwareId {
    /// Validate as a manifest match rule (wildcards allowed where documented).
    pub fn validate_rule(&self) -> Result<(), ModelError> {
        match self {
            HardwareId::Pci(id) => validate_pci_rule("hardware_id.pci", id),
            HardwareId::Pcie(id) => validate_pci_rule("hardware_id.pcie", id),
            HardwareId::Usb(id) => validate_usb_rule("hardware_id.usb", id),
            HardwareId::UsbC(id) => validate_usb_rule("hardware_id.usb_c", id),
            HardwareId::BluetoothHid(id) => validate_usb_rule("hardware_id.bluetooth_hid", id),
            HardwareId::Acpi(id) => validate_acpi("hardware_id.acpi", id, true),
            HardwareId::I2cHid(id) => validate_acpi("hardware_id.i2c_hid", id, true),
            HardwareId::SpiHid(id) => validate_acpi("hardware_id.spi_hid", id, true),
            HardwareId::Ps2(id) => match &id.pnp_id {
                Some(v) if is_acpi_token(v) => Ok(()),
                Some(_) => Err(err(
                    "hardware_id.ps2.pnp_id",
                    "must be an uppercase PnP ID (4-16 chars, letter then letters/digits)",
                )),
                None => Err(err("hardware_id.ps2", "PS/2 rule needs pnp_id")),
            },
            HardwareId::Platform(id) => match &id.modalias {
                Some(v) if is_modalias(v) => Ok(()),
                Some(_) => Err(err(
                    "hardware_id.platform.modalias",
                    "must be 1-128 chars of letters, digits, : _ . -",
                )),
                None => Err(err("hardware_id.platform", "platform rule needs modalias")),
            },
        }
    }

    /// Validate as an observed device ID (full identifiers, no wildcards).
    pub fn validate_observed(&self) -> Result<(), ModelError> {
        match self {
            HardwareId::Pci(id) => validate_pci_observed("hardware_id.pci", id),
            HardwareId::Pcie(id) => validate_pci_observed("hardware_id.pcie", id),
            HardwareId::Usb(id) => validate_usb_observed("hardware_id.usb", id),
            HardwareId::UsbC(id) => validate_usb_observed("hardware_id.usb_c", id),
            HardwareId::BluetoothHid(id) => validate_usb_observed("hardware_id.bluetooth_hid", id),
            HardwareId::Acpi(id) => validate_acpi("hardware_id.acpi", id, true),
            HardwareId::I2cHid(id) => validate_acpi("hardware_id.i2c_hid", id, true),
            HardwareId::SpiHid(id) => validate_acpi("hardware_id.spi_hid", id, true),
            HardwareId::Ps2(id) => match &id.pnp_id {
                Some(v) if is_acpi_token(v) => Ok(()),
                Some(_) => Err(err(
                    "hardware_id.ps2.pnp_id",
                    "must be an uppercase PnP ID (4-16 chars, letter then letters/digits)",
                )),
                None => Err(err("hardware_id.ps2", "observed PS/2 ID needs pnp_id")),
            },
            HardwareId::Platform(id) => match &id.modalias {
                Some(v) if is_modalias(v) => Ok(()),
                Some(_) => Err(err(
                    "hardware_id.platform.modalias",
                    "must be 1-128 chars of letters, digits, : _ . -",
                )),
                None => Err(err("hardware_id.platform", "observed platform ID needs modalias")),
            },
        }
    }

    /// Match score of a rule. More constraints = higher score.
    pub fn specificity(&self) -> u8 {
        match self {
            HardwareId::Pci(id) | HardwareId::Pcie(id) => {
                let mut score = 0;
                if id.vendor.is_some() && id.device.is_some() {
                    score += 2;
                }
                if id.class.is_some() {
                    score += 1;
                }
                if id.subsystem_vendor.is_some() && id.subsystem_device.is_some() {
                    score += 2;
                }
                score
            }
            HardwareId::Usb(id) | HardwareId::UsbC(id) | HardwareId::BluetoothHid(id) => {
                let mut score = 0;
                if id.vendor.is_some() && id.product.is_some() {
                    score += 2;
                }
                if id.bcd_device_min.is_some() && id.bcd_device_max.is_some() {
                    score += 1;
                }
                score
            }
            HardwareId::Acpi(id) | HardwareId::I2cHid(id) | HardwareId::SpiHid(id) => {
                let mut score = 0;
                if id.hid.is_some() {
                    score += 2;
                }
                if id.cid.is_some() {
                    score += 1;
                }
                score
            }
            HardwareId::Ps2(id) => {
                if id.pnp_id.is_some() {
                    2
                } else {
                    0
                }
            }
            HardwareId::Platform(id) => {
                if id.modalias.is_some() {
                    2
                } else {
                    0
                }
            }
        }
    }

    /// True when this rule matches the observed ID. Buses must be equal.
    pub fn matches(&self, observed: &HardwareId) -> bool {
        match (self, observed) {
            (HardwareId::Pci(r), HardwareId::Pci(o))
            | (HardwareId::Pcie(r), HardwareId::Pcie(o)) => pci_matches(r, o),
            (HardwareId::Usb(r), HardwareId::Usb(o))
            | (HardwareId::UsbC(r), HardwareId::UsbC(o))
            | (HardwareId::BluetoothHid(r), HardwareId::BluetoothHid(o)) => usb_matches(r, o),
            (HardwareId::Acpi(r), HardwareId::Acpi(o))
            | (HardwareId::I2cHid(r), HardwareId::I2cHid(o))
            | (HardwareId::SpiHid(r), HardwareId::SpiHid(o)) => acpi_matches(r, o),
            (HardwareId::Ps2(r), HardwareId::Ps2(o)) => {
                r.pnp_id.is_some() && r.pnp_id == o.pnp_id
            }
            (HardwareId::Platform(r), HardwareId::Platform(o)) => {
                r.modalias.is_some() && r.modalias == o.modalias
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<HardwareId, serde_json::Error> {
        serde_json::from_str(json)
    }

    fn pci(vendor: Option<&str>, device: Option<&str>) -> HardwareId {
        HardwareId::Pci(PciId {
            vendor: vendor.map(str::to_string),
            device: device.map(str::to_string),
            subsystem_vendor: None,
            subsystem_device: None,
            class: None,
        })
    }

    fn pci_obs(vendor: &str, device: &str, class: &str, subsys: Option<(&str, &str)>) -> HardwareId {
        HardwareId::Pci(PciId {
            vendor: Some(vendor.into()),
            device: Some(device.into()),
            subsystem_vendor: subsys.map(|s| s.0.into()),
            subsystem_device: subsys.map(|s| s.1.into()),
            class: Some(class.into()),
        })
    }

    #[test]
    fn accepts_valid_rules() {
        let cases = [
            r#"{"bus":"pci","vendor":"1af4","device":"1041"}"#,
            r#"{"bus":"pcie","class":"0300"}"#,
            r#"{"bus":"pci","vendor":"8086","device":"1234","subsystem_vendor":"17aa","subsystem_device":"2233"}"#,
            r#"{"bus":"usb","vendor":"046d","product":"c52b"}"#,
            r#"{"bus":"usb_c","vendor":"046d","product":"c52b","bcd_device_min":"0100","bcd_device_max":"0200"}"#,
            r#"{"bus":"bluetooth_hid","vendor":"004c","product":"1234"}"#,
            r#"{"bus":"acpi","hid":"MSHW0084"}"#,
            r#"{"bus":"i2c_hid","hid":"ELAN9008","cid":"PNP0C50"}"#,
            r#"{"bus":"spi_hid","hid":"WCOM9999"}"#,
            r#"{"bus":"ps2","pnp_id":"PNP0F13"}"#,
            r#"{"bus":"platform","modalias":"platform:example-device"}"#,
        ];
        for case in cases {
            let id = parse(case).unwrap_or_else(|e| panic!("parse {case}: {e}"));
            assert!(id.validate_rule().is_ok(), "rule {case} should be valid");
        }
    }

    #[test]
    fn rejects_invalid_rules() {
        let cases = [
            r#"{"bus":"pci","vendor":"1AF4","device":"1041"}"#,
            r#"{"bus":"pci","vendor":"0x1af4","device":"1041"}"#,
            r#"{"bus":"pci","vendor":"1af","device":"1041"}"#,
            r#"{"bus":"pci","vendor":"1af4"}"#,
            r#"{"bus":"pci","vendor":"1af4","device":"1041","subsystem_vendor":"17aa"}"#,
            r#"{"bus":"pci","subsystem_vendor":"17aa","subsystem_device":"2233"}"#,
            r#"{"bus":"pci"}"#,
            r#"{"bus":"pcie","vendor":"1af4","device":"1041","class":"zzzz"}"#,
            r#"{"bus":"usb","vendor":"046d"}"#,
            r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device_min":"0200","bcd_device_max":"0100"}"#,
            r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device_min":"0100"}"#,
            r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device":"0100"}"#,
            r#"{"bus":"acpi","hid":"mshw0084"}"#,
            r#"{"bus":"acpi","hid":"MS"}"#,
            r#"{"bus":"acpi","hid":"MSHW0084","cid":"BADC-ID"}"#,
            r#"{"bus":"acpi"}"#,
            r#"{"bus":"ps2","pnp_id":"pnp0f13"}"#,
            r#"{"bus":"platform","modalias":"/bad/path"}"#,
        ];
        for case in cases {
            let id = parse(case).unwrap_or_else(|e| panic!("parse {case}: {e}"));
            assert!(id.validate_rule().is_err(), "rule {case} should be invalid");
        }
    }

    #[test]
    fn rejects_structural_errors() {
        assert!(parse(r#"{"bus":"unknown","vendor":"1111"}"#).is_err());
        assert!(parse(r#"{"bus":"pci","vendor":"1af4","device":"1041","extra":1}"#).is_err());
        assert!(parse(r#"{"bus":"acpi","hid":"MSHW0084","extra":1}"#).is_err());
    }

    #[test]
    fn observed_validation() {
        let ok = parse(r#"{"bus":"pci","vendor":"1af4","device":"1041","class":"0200"}"#).unwrap();
        assert!(ok.validate_observed().is_ok());
        assert!(ok.validate_rule().is_ok());
        let incomplete = parse(r#"{"bus":"pci","class":"0200"}"#).unwrap();
        assert!(incomplete.validate_rule().is_ok());
        assert!(incomplete.validate_observed().is_err());
        let usb_range =
            parse(r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device_min":"0100","bcd_device_max":"0200"}"#)
                .unwrap();
        assert!(usb_range.validate_observed().is_err());
    }

    #[test]
    fn specificity_scores() {
        let class_only = parse(r#"{"bus":"pci","class":"0200"}"#).unwrap();
        let vendor_device = parse(r#"{"bus":"pci","vendor":"1af4","device":"1041"}"#).unwrap();
        let full = parse(
            r#"{"bus":"pci","vendor":"1af4","device":"1041","class":"0200","subsystem_vendor":"17aa","subsystem_device":"2233"}"#,
        )
        .unwrap();
        assert_eq!(class_only.specificity(), 1);
        assert_eq!(vendor_device.specificity(), 2);
        assert_eq!(full.specificity(), 5);
        let hid = parse(r#"{"bus":"i2c_hid","hid":"ELAN9008","cid":"PNP0C50"}"#).unwrap();
        assert_eq!(hid.specificity(), 3);
    }

    #[test]
    fn pci_matching() {
        let observed = pci_obs("1af4", "1041", "0200", Some(("17aa", "2233")));
        assert!(pci(Some("1af4"), Some("1041")).matches(&observed));
        let class_only = parse(r#"{"bus":"pci","class":"0200"}"#).unwrap();
        assert!(class_only.matches(&observed));
        assert!(!pci(Some("8086"), Some("1041")).matches(&observed));
        assert!(!pci(None, None).matches(&observed));
        let subsystem = parse(
            r#"{"bus":"pci","vendor":"1af4","device":"1041","subsystem_vendor":"17aa","subsystem_device":"9999"}"#,
        )
        .unwrap();
        assert!(!subsystem.matches(&observed));
        // A rule with subsystem IDs must not match an observation without them.
        let no_subsys = pci_obs("1af4", "1041", "0200", None);
        let subsystem_ok = parse(
            r#"{"bus":"pci","vendor":"1af4","device":"1041","subsystem_vendor":"17aa","subsystem_device":"2233"}"#,
        )
        .unwrap();
        assert!(subsystem_ok.matches(&pci_obs("1af4", "1041", "0200", Some(("17aa", "2233")))));
        assert!(!subsystem_ok.matches(&no_subsys));
        // A rule with class must not match an observation without class.
        let no_class = parse(r#"{"bus":"pci","vendor":"1af4","device":"1041"}"#).unwrap();
        let observed_no_class = pci(Some("1af4"), Some("1041"));
        assert!(!class_only.matches(&observed_no_class));
        assert!(no_class.matches(&observed_no_class));
    }

    #[test]
    fn bus_isolation() {
        let pci_rule = pci(Some("1af4"), Some("1041"));
        let usb_obs = parse(r#"{"bus":"usb","vendor":"1af4","product":"1041"}"#).unwrap();
        assert!(!pci_rule.matches(&usb_obs));
        let acpi_rule = parse(r#"{"bus":"acpi","hid":"MSHW0084"}"#).unwrap();
        let i2c_obs = parse(r#"{"bus":"i2c_hid","hid":"MSHW0084"}"#).unwrap();
        assert!(!acpi_rule.matches(&i2c_obs));
    }

    #[test]
    fn usb_range_matching() {
        let rule = parse(
            r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device_min":"0100","bcd_device_max":"0200"}"#,
        )
        .unwrap();
        let in_range = parse(r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device":"0150"}"#).unwrap();
        let out_of_range = parse(r#"{"bus":"usb","vendor":"046d","product":"c52b","bcd_device":"0300"}"#).unwrap();
        let unknown_bcd = parse(r#"{"bus":"usb","vendor":"046d","product":"c52b"}"#).unwrap();
        assert!(rule.matches(&in_range));
        assert!(!rule.matches(&out_of_range));
        assert!(!rule.matches(&unknown_bcd));
    }

    #[test]
    fn acpi_cid_matching() {
        let rule = parse(r#"{"bus":"i2c_hid","hid":"ELAN9008","cid":"PNP0C50"}"#).unwrap();
        let with_cid = parse(r#"{"bus":"i2c_hid","hid":"ELAN9008","cid":"PNP0C50"}"#).unwrap();
        let without_cid = parse(r#"{"bus":"i2c_hid","hid":"ELAN9008"}"#).unwrap();
        let other_cid = parse(r#"{"bus":"i2c_hid","hid":"ELAN9008","cid":"PNP0C51"}"#).unwrap();
        assert!(rule.matches(&with_cid));
        assert!(!rule.matches(&without_cid));
        assert!(!rule.matches(&other_cid));
    }
}
