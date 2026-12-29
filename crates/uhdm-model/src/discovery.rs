//! Read-only hardware discovery capture model.
//!
//! A capture holds DMI/platform text, observed hardware IDs and device
//! classes. It is textual input only; parsing never touches hardware. The
//! same shape is used for mock fixtures and real laptop captures.

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::hcd::is_rfc3339;
use crate::ids::HardwareId;
use crate::manifest::is_valid_identifier;
use crate::resolve::DeviceDescriptor;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureKind {
    Mock,
    Real,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    Uefi,
    Storage,
    Gpu,
    Network,
    Bluetooth,
    Audio,
    Usb,
    Touchscreen,
    Stylus,
    Touchpad,
    Keyboard,
    Display,
    Battery,
    Thermal,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformInfo {
    pub manufacturer: String,
    pub model: String,
    pub bios_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bios_vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedDevice {
    pub device_id: String,
    pub device_class: DeviceClass,
    pub hardware_ids: Vec<HardwareId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareCapture {
    pub schema_version: u32,
    pub capture_id: String,
    pub captured_at: String,
    pub capture_kind: CaptureKind,
    pub origin: String,
    pub platform: PlatformInfo,
    pub devices: Vec<ObservedDevice>,
}

fn check_text(field: &str, value: &str, max: usize) -> Result<(), ModelError> {
    if value.trim().is_empty() || value.len() > max {
        return Err(ModelError::new(
            field,
            format!("must be 1-{max} non-blank chars"),
        ));
    }
    Ok(())
}

impl HardwareCapture {
    /// Validate all fields. Fail closed on bad identifiers, timestamps,
    /// duplicate device ids or invalid observed hardware IDs.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != 1 {
            return Err(ModelError::new(
                "schema_version",
                format!("unsupported schema version {}", self.schema_version),
            ));
        }
        if !is_valid_identifier(&self.capture_id) {
            return Err(ModelError::new("capture_id", "invalid identifier"));
        }
        if !is_rfc3339(&self.captured_at) {
            return Err(ModelError::new(
                "captured_at",
                "must be RFC 3339 such as 2026-12-28T10:00:00Z",
            ));
        }
        check_text("origin", &self.origin, 256)?;

        let p = &self.platform;
        check_text("platform.manufacturer", &p.manufacturer, 256)?;
        check_text("platform.model", &p.model, 256)?;
        check_text("platform.bios_version", &p.bios_version, 256)?;
        if let Some(v) = &p.bios_vendor {
            check_text("platform.bios_vendor", v, 256)?;
        }
        if let Some(v) = &p.cpu {
            check_text("platform.cpu", v, 256)?;
        }
        if let Some(mem) = p.memory_mb {
            if mem == 0 {
                return Err(ModelError::new("platform.memory_mb", "must be greater than 0"));
            }
        }

        if self.devices.is_empty() {
            return Err(ModelError::new("devices", "must not be empty"));
        }
        for (i, device) in self.devices.iter().enumerate() {
            if !is_valid_identifier(&device.device_id) {
                return Err(ModelError::new(
                    format!("devices[{i}].device_id"),
                    "invalid identifier",
                ));
            }
            if self.devices[..i]
                .iter()
                .any(|d| d.device_id == device.device_id)
            {
                return Err(ModelError::new(
                    format!("devices[{i}].device_id"),
                    "duplicate device id",
                ));
            }
            if let Some(desc) = &device.description {
                if desc.len() > 256 {
                    return Err(ModelError::new(
                        format!("devices[{i}].description"),
                        "must be at most 256 chars",
                    ));
                }
            }
            if let Some(notes) = &device.notes {
                if notes.len() > 2000 {
                    return Err(ModelError::new(
                        format!("devices[{i}].notes"),
                        "must be at most 2000 chars",
                    ));
                }
            }
            if device.hardware_ids.is_empty() {
                return Err(ModelError::new(
                    format!("devices[{i}].hardware_ids"),
                    "must not be empty",
                ));
            }
            for (j, id) in device.hardware_ids.iter().enumerate() {
                id.validate_observed().map_err(|e| {
                    ModelError::new(
                        format!("devices[{i}].hardware_ids[{j}].{}", e.field),
                        e.message,
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Convert the capture into resolver device descriptors. Read-only.
    pub fn device_descriptors(&self) -> Vec<DeviceDescriptor> {
        self.devices
            .iter()
            .map(|d| DeviceDescriptor {
                device_id: d.device_id.clone(),
                hardware_ids: d.hardware_ids.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture_json() -> String {
        r#"{
          "schema_version": 1,
          "capture_id": "test-capture",
          "captured_at": "2026-12-28T10:00:00Z",
          "capture_kind": "mock",
          "origin": "unit test mock dump",
          "platform": {
            "manufacturer": "test-maker",
            "model": "test-model",
            "bios_version": "0.0.0"
          },
          "devices": [{
            "device_id": "test-device",
            "device_class": "storage",
            "hardware_ids": [{"bus": "pci", "vendor": "1af4", "device": "1042"}]
          }]
        }"#
        .to_string()
    }

    #[test]
    fn parses_validates_and_converts() {
        let c: HardwareCapture = serde_json::from_str(&capture_json()).unwrap();
        c.validate().unwrap();
        let devices = c.device_descriptors();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_id, "test-device");
        assert_eq!(devices[0].hardware_ids.len(), 1);
    }

    #[test]
    fn rejects_bad_values_fail_closed() {
        let mut c: HardwareCapture = serde_json::from_str(&capture_json()).unwrap();
        c.captured_at = "2026-12-28 10:00".into();
        assert!(c.validate().is_err());

        let mut c: HardwareCapture = serde_json::from_str(&capture_json()).unwrap();
        c.devices.push(c.devices[0].clone());
        assert!(c.validate().is_err());

        let mut c: HardwareCapture = serde_json::from_str(&capture_json()).unwrap();
        c.devices[0].hardware_ids =
            vec![serde_json::from_str(r#"{"bus":"pci","vendor":"1AF4","device":"1042"}"#).unwrap()];
        assert!(c.validate().is_err());

        let mut c: HardwareCapture = serde_json::from_str(&capture_json()).unwrap();
        c.devices[0].hardware_ids = vec![];
        assert!(c.validate().is_err());

        let json = capture_json().replace("\"origin\":", "\"extra\": true, \"origin\":");
        assert!(serde_json::from_str::<HardwareCapture>(&json).is_err());
    }
}
