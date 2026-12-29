//! Hardware Compatibility Database (HCD) record model.

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::ids::HardwareId;
use crate::manifest::is_valid_identifier;
use crate::version::Version;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tester {
    pub name: String,
    pub signer_id: String,
}

/// One laptop configuration. Names are free text; they are not OS identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformProfile {
    pub manufacturer: String,
    pub model: String,
    pub cpu: String,
    pub chipset: String,
    pub bios_version: String,
    #[serde(default)]
    pub gpu: Vec<String>,
    #[serde(default)]
    pub storage: Vec<String>,
    #[serde(default)]
    pub network: Vec<String>,
    #[serde(default)]
    pub audio: Vec<String>,
    #[serde(default)]
    pub touchscreen: Vec<String>,
    #[serde(default)]
    pub touchpad: Vec<String>,
    #[serde(default)]
    pub stylus: Vec<String>,
    #[serde(default)]
    pub firmware: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HcdOs {
    pub os_id: String,
    pub kernel_family: String,
    pub kernel_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestResult {
    Passed,
    Failed,
    Blocked,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HcdTest {
    pub driver_id: String,
    pub driver_version: String,
    pub hardware_id: HardwareId,
    pub result: TestResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default)]
    pub limitations_observed: Vec<String>,
}

/// Append-only test record. Needs a signer identity to be valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HcdRecord {
    pub schema_version: u32,
    pub record_id: String,
    pub tested_at: String,
    pub tester: Tester,
    pub platform: PlatformProfile,
    pub os: HcdOs,
    pub tests: Vec<HcdTest>,
}

/// RFC 3339 timestamp without fractional seconds: `YYYY-MM-DDTHH:MM:SSZ`
/// or with `+HH:MM` / `-HH:MM` offset.
pub(crate) fn is_rfc3339(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let shape_ok = b[..19].iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => *c == b'T',
        13 | 16 => *c == b':',
        _ => c.is_ascii_digit(),
    });
    if !shape_ok {
        return false;
    }
    let rest = &b[19..];
    rest == b"Z"
        || (rest.len() == 6
            && (rest[0] == b'+' || rest[0] == b'-')
            && rest[3] == b':'
            && rest[1..3].iter().all(|c| c.is_ascii_digit())
            && rest[4..6].iter().all(|c| c.is_ascii_digit()))
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl HcdRecord {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != 1 {
            return Err(ModelError::new(
                "schema_version",
                format!("unsupported schema version {}", self.schema_version),
            ));
        }
        if !is_valid_identifier(&self.record_id) {
            return Err(ModelError::new("record_id", "invalid identifier"));
        }
        if !is_rfc3339(&self.tested_at) {
            return Err(ModelError::new(
                "tested_at",
                "must be RFC 3339 such as 2026-12-28T10:00:00Z",
            ));
        }
        if self.tester.name.trim().is_empty() {
            return Err(ModelError::new("tester.name", "must not be empty"));
        }
        if self.tester.signer_id.trim().is_empty() {
            return Err(ModelError::new("tester.signer_id", "must not be empty"));
        }

        let p = &self.platform;
        for (field, value) in [
            ("platform.manufacturer", &p.manufacturer),
            ("platform.model", &p.model),
            ("platform.cpu", &p.cpu),
            ("platform.chipset", &p.chipset),
            ("platform.bios_version", &p.bios_version),
        ] {
            if value.trim().is_empty() {
                return Err(ModelError::new(field, "must not be empty"));
            }
        }

        if !is_valid_identifier(&self.os.os_id) {
            return Err(ModelError::new("os.os_id", "invalid identifier"));
        }
        if !is_valid_identifier(&self.os.kernel_family) {
            return Err(ModelError::new("os.kernel_family", "invalid identifier"));
        }
        Version::parse(&self.os.kernel_version)
            .map_err(|e| ModelError::new("os.kernel_version", e.message))?;

        if self.tests.is_empty() {
            return Err(ModelError::new("tests", "must not be empty"));
        }
        for (i, test) in self.tests.iter().enumerate() {
            if !is_valid_identifier(&test.driver_id) {
                return Err(ModelError::new(format!("tests[{i}].driver_id"), "invalid identifier"));
            }
            Version::parse(&test.driver_version)
                .map_err(|e| ModelError::new(format!("tests[{i}].driver_version"), e.message))?;
            test.hardware_id.validate_observed().map_err(|e| {
                ModelError::new(format!("tests[{i}].hardware_id.{}", e.field), e.message)
            })?;
            for (j, code) in test.limitations_observed.iter().enumerate() {
                if !is_valid_identifier(code) {
                    return Err(ModelError::new(
                        format!("tests[{i}].limitations_observed[{j}]"),
                        "invalid identifier",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate an optional signer signature value format (64 lowercase hex).
    pub fn is_valid_signature_value(value: &str) -> bool {
        is_hex64(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_json() -> String {
        r#"{
            "schema_version": 1,
            "record_id": "placeholder-record-1",
            "tested_at": "2026-12-28T10:00:00Z",
            "tester": {"name": "fixture", "signer_id": "fixture-signer"},
            "platform": {
                "manufacturer": "placeholder-maker",
                "model": "placeholder-model",
                "cpu": "placeholder-cpu",
                "chipset": "placeholder-chipset",
                "bios_version": "0.0.0"
            },
            "os": {
                "os_id": "placeholder-os",
                "kernel_family": "placeholder-kernel",
                "kernel_version": "6.5.0"
            },
            "tests": [{
                "driver_id": "placeholder-driver",
                "driver_version": "1.0.0",
                "hardware_id": {"bus": "pci", "vendor": "1af4", "device": "1041"},
                "result": "passed"
            }]
        }"#
        .to_string()
    }

    fn parse(value: &str) -> Result<HcdRecord, serde_json::Error> {
        serde_json::from_str(value)
    }

    #[test]
    fn parses_and_validates_record() {
        let r = parse(&record_json()).unwrap();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn requires_signer_id() {
        let json = record_json().replace("{\"name\": \"fixture\", \"signer_id\": \"fixture-signer\"}", "{\"name\": \"fixture\"}");
        assert!(parse(&json).is_err());
    }

    #[test]
    fn rejects_unknown_result_and_unknown_fields() {
        let bad_result = record_json().replace("\"result\": \"passed\"", "\"result\": \"probably_works\"");
        assert!(parse(&bad_result).is_err());

        let extra = record_json().replace("\"record_id\":", "\"os_name\": \"invented\", \"record_id\":");
        assert!(parse(&extra).is_err());
    }

    #[test]
    fn rejects_bad_values() {
        let mut r = parse(&record_json()).unwrap();
        r.tested_at = "2026-12-28 10:00".into();
        assert!(r.validate().is_err());

        let mut r = parse(&record_json()).unwrap();
        r.os.kernel_version = "6.5".into();
        assert!(r.validate().is_err());

        let mut r = parse(&record_json()).unwrap();
        r.tests[0].hardware_id = serde_json::from_str(r#"{"bus":"pci","class":"0200"}"#).unwrap();
        assert!(r.validate().is_err());

        let mut r = parse(&record_json()).unwrap();
        r.tests.clear();
        assert!(r.validate().is_err());

        let mut r = parse(&record_json()).unwrap();
        r.tester.signer_id = " ".into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn accepts_offset_timestamp() {
        let mut r = parse(&record_json()).unwrap();
        r.tested_at = "2026-12-28T10:00:00+03:30".into();
        assert!(r.validate().is_ok());
    }
}
