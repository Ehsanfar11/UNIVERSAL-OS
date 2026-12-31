//! Driver package metadata (manifest) model and validation.

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::ids::HardwareId;
use crate::version::{Constraint, Version};

/// Identifier rule: 1-64 chars, lowercase a-z / 0-9 first, then `. _ -`.
pub fn is_valid_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    match bytes.first() {
        Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit() => {}
        _ => return false,
    }
    bytes.len() <= 64
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn check_identifier(field: &str, value: &str) -> Result<(), ModelError> {
    if is_valid_identifier(value) {
        Ok(())
    } else {
        Err(ModelError::new(
            field,
            "must be 1-64 chars: lowercase a-z, 0-9, then . _ -",
        ))
    }
}

/// CPU architecture. OS names are never listed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Architecture {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
    #[serde(rename = "arm")]
    Arm,
    #[serde(rename = "i686")]
    I686,
    #[serde(rename = "riscv64")]
    Riscv64,
}

/// Target OS, kernel, ABI and CPU architectures of a driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverTarget {
    pub os_id: String,
    pub kernel_family: String,
    pub abi: String,
    pub architectures: Vec<Architecture>,
    pub kernel_versions: Vec<String>,
}

/// Another driver this driver depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub driver_id: String,
    pub version: String,
}

/// Firmware file needed by the driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareRequirement {
    pub name: String,
    pub required: bool,
    pub bundled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceType {
    Upstream,
    Vendor,
    Independent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    #[serde(rename = "type")]
    pub kind: ProvenanceType,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct License {
    pub spdx: String,
    pub provenance: Provenance,
    pub redistributable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme {
    Ed25519,
    EcdsaP256,
    X509,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub scheme: SignatureScheme,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limitation {
    pub code: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_to: Option<HardwareId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Driver package metadata. All fields are untrusted input until validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverManifest {
    pub schema_version: u32,
    pub driver_id: String,
    pub version: String,
    pub target: DriverTarget,
    pub hardware_ids: Vec<HardwareId>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    #[serde(default)]
    pub firmware: Vec<FirmwareRequirement>,
    pub license: License,
    pub signature: Signature,
    #[serde(default)]
    pub limitations: Vec<Limitation>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_safe_relative_path(value: &str) -> bool {
    if value.is_empty() || value.len() > 256 || value.starts_with('/') {
        return false;
    }
    value.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    })
}

fn is_firmware_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    match bytes.first() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    value.len() <= 128
        && !value.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn is_spdx(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'(' | b')' | b' '))
}

fn check_semver(field: &str, value: &str) -> Result<(), ModelError> {
    Version::parse(value)
        .map(|_| ())
        .map_err(|e| ModelError::new(field, e.message))
}

fn check_constraint(field: &str, value: &str) -> Result<(), ModelError> {
    Constraint::parse(value)
        .map(|_| ())
        .map_err(|e| ModelError::new(field, e.message))
}

impl DriverManifest {
    /// Validate every field. The first error is returned.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != 1 {
            return Err(ModelError::new(
                "schema_version",
                format!("unsupported schema version {}", self.schema_version),
            ));
        }
        check_identifier("driver_id", &self.driver_id)?;
        check_semver("version", &self.version)?;

        let t = &self.target;
        check_identifier("target.os_id", &t.os_id)?;
        check_identifier("target.kernel_family", &t.kernel_family)?;
        check_identifier("target.abi", &t.abi)?;
        if t.architectures.is_empty() {
            return Err(ModelError::new("target.architectures", "must not be empty"));
        }
        if t.kernel_versions.is_empty() {
            return Err(ModelError::new("target.kernel_versions", "must not be empty"));
        }
        for (i, expr) in t.kernel_versions.iter().enumerate() {
            check_constraint(&format!("target.kernel_versions[{i}]"), expr)?;
        }

        if self.hardware_ids.is_empty() {
            return Err(ModelError::new("hardware_ids", "must not be empty"));
        }
        for (i, id) in self.hardware_ids.iter().enumerate() {
            id.validate_rule()
                .map_err(|e| ModelError::new(format!("hardware_ids[{i}].{}", e.field), e.message))?;
        }

        for (i, dep) in self.dependencies.iter().enumerate() {
            check_identifier(&format!("dependencies[{i}].driver_id"), &dep.driver_id)?;
            check_constraint(&format!("dependencies[{i}].version"), &dep.version)?;
        }

        for (i, fw) in self.firmware.iter().enumerate() {
            if !is_firmware_name(&fw.name) {
                return Err(ModelError::new(
                    format!("firmware[{i}].name"),
                    "must be a safe file name (letters, digits, . _ + -)",
                ));
            }
            if let Some(v) = &fw.version_min {
                check_semver(&format!("firmware[{i}].version_min"), v)?;
            }
            if let Some(lic) = &fw.license {
                if !is_spdx(lic) {
                    return Err(ModelError::new(format!("firmware[{i}].license"), "invalid SPDX text"));
                }
            }
        }

        if !is_spdx(&self.license.spdx) {
            return Err(ModelError::new("license.spdx", "invalid SPDX identifier"));
        }
        if self.license.provenance.source.trim().is_empty() {
            return Err(ModelError::new("license.provenance.source", "must not be empty"));
        }

        match self.signature.scheme {
            SignatureScheme::None => {
                if self.signature.key_id.is_some() || self.signature.value.is_some() {
                    return Err(ModelError::new(
                        "signature",
                        "scheme none must not carry key_id or value",
                    ));
                }
            }
            _ => {
                match &self.signature.key_id {
                    Some(k) if !k.trim().is_empty() && k.len() <= 256 => {}
                    _ => return Err(ModelError::new("signature.key_id", "required for a signed package")),
                }
                match &self.signature.value {
                    Some(v) if !v.trim().is_empty() => {}
                    _ => return Err(ModelError::new("signature.value", "required for a signed package")),
                }
            }
        }

        for (i, lim) in self.limitations.iter().enumerate() {
            check_identifier(&format!("limitations[{i}].code"), &lim.code)?;
            if lim.description.trim().is_empty() {
                return Err(ModelError::new(format!("limitations[{i}].description"), "must not be empty"));
            }
            if let Some(rule) = &lim.applies_to {
                rule.validate_rule().map_err(|e| {
                    ModelError::new(format!("limitations[{i}].applies_to.{}", e.field), e.message)
                })?;
            }
        }

        for (i, art) in self.artifacts.iter().enumerate() {
            if !is_safe_relative_path(&art.path) {
                return Err(ModelError::new(
                    format!("artifacts[{i}].path"),
                    "must be a safe relative path",
                ));
            }
            if !is_sha256(&art.sha256) {
                return Err(ModelError::new(
                    format!("artifacts[{i}].sha256"),
                    "must be 64 lowercase hex digits",
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_json() -> String {
        r#"{
            "schema_version": 1,
            "driver_id": "placeholder-driver",
            "version": "1.0.0",
            "target": {
                "os_id": "placeholder-os",
                "kernel_family": "placeholder-kernel",
                "abi": "placeholder-abi",
                "architectures": ["x86_64"],
                "kernel_versions": [">= 6.0.0, < 7.0.0"]
            },
            "hardware_ids": [{"bus": "pci", "vendor": "1af4", "device": "1041"}],
            "license": {
                "spdx": "MIT",
                "provenance": {"type": "upstream", "source": "fixture"},
                "redistributable": true
            },
            "signature": {"scheme": "ed25519", "key_id": "key-1", "value": "AAAA"}
        }"#
        .to_string()
    }

    fn parse(value: &str) -> Result<DriverManifest, serde_json::Error> {
        serde_json::from_str(value)
    }

    #[test]
    fn parses_and_validates_minimal_manifest() {
        let m = parse(&base_json()).unwrap();
        assert!(m.validate().is_ok());
        assert!(m.dependencies.is_empty());
        assert!(m.artifacts.is_empty());
    }

    #[test]
    fn rejects_unknown_fields() {
        let json = base_json().replace(
            "\"version\": \"1.0.0\",",
            "\"version\": \"1.0.0\", \"os_name\": \"invented\",",
        );
        assert!(parse(&json).is_err());
    }

    #[test]
    fn rejects_bad_schema_version() {
        let mut m = parse(&base_json()).unwrap();
        m.schema_version = 2;
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_bad_identifiers_and_versions() {
        let mut m = parse(&base_json()).unwrap();
        m.driver_id = "Bad_ID".into();
        assert!(m.validate().is_err());

        let mut m = parse(&base_json()).unwrap();
        m.version = "1.0".into();
        assert!(m.validate().is_err());

        let mut m = parse(&base_json()).unwrap();
        m.target.kernel_versions = vec!["6.0.0".into()];
        assert!(m.validate().is_err());

        let mut m = parse(&base_json()).unwrap();
        m.target.architectures = vec![];
        assert!(m.validate().is_err());
    }

    #[test]
    fn rejects_empty_or_invalid_hardware_ids() {
        let mut m = parse(&base_json()).unwrap();
        m.hardware_ids = vec![];
        assert!(m.validate().is_err());

        let mut m = parse(&base_json()).unwrap();
        m.hardware_ids = vec![serde_json::from_str(r#"{"bus":"pci"}"#).unwrap()];
        assert!(m.validate().is_err());
    }

    #[test]
    fn signature_rules() {
        let mut m = parse(&base_json()).unwrap();
        m.signature = Signature { scheme: SignatureScheme::None, key_id: None, value: None };
        assert!(m.validate().is_ok());

        let mut m = parse(&base_json()).unwrap();
        m.signature = Signature { scheme: SignatureScheme::None, key_id: Some("key-1".into()), value: None };
        assert!(m.validate().is_err());

        let mut m = parse(&base_json()).unwrap();
        m.signature = Signature { scheme: SignatureScheme::X509, key_id: Some("key-1".into()), value: None };
        assert!(m.validate().is_err());
    }

    #[test]
    fn artifact_path_and_hash_rules() {
        let mut m = parse(&base_json()).unwrap();
        let ok_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        m.artifacts = vec![Artifact { path: "placeholder/driver.ko".into(), sha256: ok_hash.into(), size_bytes: 1 }];
        assert!(m.validate().is_ok());

        for bad_path in ["../escape.ko", "/abs.ko", "a//b.ko", "a/./b.ko", ""] {
            let mut m = parse(&base_json()).unwrap();
            m.artifacts = vec![Artifact { path: bad_path.into(), sha256: ok_hash.into(), size_bytes: 1 }];
            assert!(m.validate().is_err(), "path '{bad_path}' should be rejected");
        }

        let mut m = parse(&base_json()).unwrap();
        m.artifacts = vec![Artifact { path: "driver.ko".into(), sha256: "ABCD".into(), size_bytes: 1 }];
        assert!(m.validate().is_err());
    }

    #[test]
    fn firmware_rules() {
        let mut m = parse(&base_json()).unwrap();
        m.firmware = vec![FirmwareRequirement {
            name: "placeholder-firmware.bin".into(),
            required: true,
            bundled: false,
            version_min: Some("1.2.3".into()),
            license: Some("MIT".into()),
        }];
        assert!(m.validate().is_ok());

        let mut m = parse(&base_json()).unwrap();
        m.firmware = vec![FirmwareRequirement {
            name: "../firmware.bin".into(),
            required: true,
            bundled: false,
            version_min: None,
            license: None,
        }];
        assert!(m.validate().is_err());

        let mut m = parse(&base_json()).unwrap();
        m.firmware = vec![FirmwareRequirement {
            name: "placeholder-firmware.bin".into(),
            required: true,
            bundled: false,
            version_min: Some("1.2".into()),
            license: None,
        }];
        assert!(m.validate().is_err());
    }
}
