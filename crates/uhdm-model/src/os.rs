//! Official OS catalog: the four Universal OS identities, their kernels,
//! architectures, source, licenses and Native/Instant mode feasibility.
//!
//! Source of truth: `config/os-catalog.json` (schema:
//! `schemas/os-catalog.schema.json`). Design note: an allowed mode is a
//! design assessment only. It is never a hardware-support claim.

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::manifest::{is_valid_identifier, Architecture};
use crate::version::Version;

/// The four official OS ids, in catalog order. No other id is accepted.
pub const OFFICIAL_OS_IDS: [&str; 4] = ["android", "windows", "linux", "macos"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceAvailability {
    OpenSource,
    PartialSource,
    ClosedSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeFeasibility {
    /// Architecture and license permit it. Hardware still needs HCD tests.
    DesignReady,
    /// Permitted only when every listed condition holds.
    Conditional,
    /// Needs new OS porting work before it can run on a laptop.
    RequiresPort,
    /// Not permitted by license or platform.
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeAssessment {
    pub feasibility: ModeFeasibility,
    pub summary: String,
    #[serde(default)]
    pub conditions: Vec<String>,
    #[serde(default)]
    pub blocked_on: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsModes {
    pub native: ModeAssessment,
    pub instant: ModeAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsSource {
    pub availability: SourceAvailability,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_url: Option<String>,
    pub licenses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsEntry {
    pub os_id: String,
    pub name: String,
    pub vendor: String,
    pub kernel_family: String,
    pub kernel_name: String,
    pub kernel_version_note: String,
    pub kernel_version_example: String,
    pub abi: String,
    pub architectures: Vec<Architecture>,
    pub source: OsSource,
    pub modes: OsModes,
}

/// The OS catalog. Exactly the four official OSes must be present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsCatalog {
    pub schema_version: u32,
    /// Order in which the four OSes get their first working implementation.
    /// The first entry is the reference OS for the shared platform. This is
    /// a scheduling decision only; it does not change OS independence.
    pub development_order: Vec<String>,
    pub os: Vec<OsEntry>,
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

fn check_https_url(field: &str, value: &str) -> Result<(), ModelError> {
    if !value.starts_with("https://") || value.len() > 512 || value.contains(char::is_whitespace) {
        return Err(ModelError::new(field, "must be an https URL without spaces"));
    }
    Ok(())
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

fn check_mode(prefix: &str, mode: &ModeAssessment) -> Result<(), ModelError> {
    check_text(&format!("{prefix}.summary"), &mode.summary, 512)?;
    for (i, c) in mode.conditions.iter().enumerate() {
        check_text(&format!("{prefix}.conditions[{i}]"), c, 512)?;
    }
    for (i, c) in mode.blocked_on.iter().enumerate() {
        check_identifier(&format!("{prefix}.blocked_on[{i}]"), c)?;
    }
    match mode.feasibility {
        ModeFeasibility::Conditional | ModeFeasibility::RequiresPort => {
            if mode.conditions.is_empty() {
                return Err(ModelError::new(
                    format!("{prefix}.conditions"),
                    "must not be empty for conditional or requires_port",
                ));
            }
        }
        ModeFeasibility::Blocked => {
            if mode.blocked_on.is_empty() {
                return Err(ModelError::new(
                    format!("{prefix}.blocked_on"),
                    "must not be empty for blocked",
                ));
            }
        }
        ModeFeasibility::DesignReady => {}
    }
    Ok(())
}

impl OsEntry {
    pub fn validate(&self) -> Result<(), ModelError> {
        check_identifier("os_id", &self.os_id)?;
        check_text("name", &self.name, 128)?;
        check_text("vendor", &self.vendor, 128)?;
        check_identifier("kernel_family", &self.kernel_family)?;
        check_text("kernel_name", &self.kernel_name, 128)?;
        check_text("kernel_version_note", &self.kernel_version_note, 512)?;
        Version::parse(&self.kernel_version_example)
            .map_err(|e| ModelError::new("kernel_version_example", e.message))?;
        check_identifier("abi", &self.abi)?;

        if self.architectures.is_empty() {
            return Err(ModelError::new("architectures", "must not be empty"));
        }
        let mut seen = Vec::new();
        for (i, arch) in self.architectures.iter().enumerate() {
            if seen.contains(arch) {
                return Err(ModelError::new(
                    format!("architectures[{i}]"),
                    "duplicate architecture",
                ));
            }
            seen.push(*arch);
        }

        check_https_url("source.url", &self.source.url)?;
        if let Some(url) = &self.source.kernel_url {
            check_https_url("source.kernel_url", url)?;
        }
        if self.source.licenses.is_empty() {
            return Err(ModelError::new("source.licenses", "must not be empty"));
        }
        for (i, lic) in self.source.licenses.iter().enumerate() {
            check_text(&format!("source.licenses[{i}]"), lic, 128)?;
        }

        check_mode("modes.native", &self.modes.native)?;
        check_mode("modes.instant", &self.modes.instant)?;
        Ok(())
    }
}

impl OsCatalog {
    pub fn parse(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Validate the catalog. Fail closed: the four official OS ids must be
    /// present exactly once, in catalog order.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != 1 {
            return Err(ModelError::new(
                "schema_version",
                format!("unsupported schema version {}", self.schema_version),
            ));
        }
        if self.os.len() != OFFICIAL_OS_IDS.len() {
            return Err(ModelError::new(
                "os",
                format!("must contain exactly {} operating systems", OFFICIAL_OS_IDS.len()),
            ));
        }
        for (i, (entry, expected_id)) in
            self.os.iter().zip(OFFICIAL_OS_IDS.iter()).enumerate()
        {
            if entry.os_id != *expected_id {
                return Err(ModelError::new(
                    format!("os[{i}].os_id"),
                    format!(
                        "expected '{}' at this position; the catalog must list android, windows, linux, macos",
                        expected_id
                    ),
                ));
            }
            entry.validate()?;
        }
        if self.development_order.len() != OFFICIAL_OS_IDS.len() {
            return Err(ModelError::new(
                "development_order",
                format!(
                    "must contain each of the {} official OS ids exactly once",
                    OFFICIAL_OS_IDS.len()
                ),
            ));
        }
        for (i, id) in self.development_order.iter().enumerate() {
            if !OFFICIAL_OS_IDS.contains(&id.as_str()) {
                return Err(ModelError::new(
                    format!("development_order[{i}]"),
                    format!("unknown OS id '{id}'"),
                ));
            }
            if self.development_order[..i].contains(id) {
                return Err(ModelError::new(
                    format!("development_order[{i}]"),
                    format!("duplicate OS id '{id}'"),
                ));
            }
        }
        Ok(())
    }

    /// Look up one OS entry by id.
    pub fn get(&self, os_id: &str) -> Option<&OsEntry> {
        self.os.iter().find(|entry| entry.os_id == os_id)
    }

    /// The reference OS for the shared platform: the first id in
    /// `development_order`.
    pub fn reference_os(&self) -> Option<&OsEntry> {
        self.development_order.first().and_then(|id| self.get(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_json() -> String {
        r#"{
          "schema_version": 1,
          "development_order": ["linux", "windows", "android", "macos"],
          "os": [
            {
              "os_id": "android", "name": "Android (AOSP)", "vendor": "Google",
              "kernel_family": "android-common", "kernel_name": "ACK",
              "kernel_version_note": "Linux version", "kernel_version_example": "6.1.0",
              "abi": "bionic", "architectures": ["aarch64", "x86_64"],
              "source": {"availability": "open_source", "url": "https://android.googlesource.com/", "licenses": ["Apache-2.0"]},
              "modes": {
                "native": {"feasibility": "requires_port", "summary": "needs a port", "conditions": ["port"], "blocked_on": []},
                "instant": {"feasibility": "conditional", "summary": "guest", "conditions": ["virt"], "blocked_on": []}
              }
            },
            {
              "os_id": "windows", "name": "Windows", "vendor": "Microsoft",
              "kernel_family": "windows-nt", "kernel_name": "NT",
              "kernel_version_note": "NT version", "kernel_version_example": "10.0.26100",
              "abi": "win32", "architectures": ["x86_64"],
              "source": {"availability": "closed_source", "url": "https://learn.microsoft.com/en-us/windows/", "licenses": ["Proprietary"]},
              "modes": {
                "native": {"feasibility": "conditional", "summary": "boot", "conditions": ["license"], "blocked_on": ["missing-tpm-2.0"]},
                "instant": {"feasibility": "conditional", "summary": "vm", "conditions": ["license"], "blocked_on": ["no-vtpm-2.0-support"]}
              }
            },
            {
              "os_id": "linux", "name": "Linux", "vendor": "kernel community",
              "kernel_family": "linux", "kernel_name": "Linux",
              "kernel_version_note": "Linux version", "kernel_version_example": "6.12.0",
              "abi": "linux", "architectures": ["x86_64"],
              "source": {"availability": "open_source", "url": "https://git.kernel.org/", "licenses": ["GPL-2.0-only WITH Linux-syscall-note"]},
              "modes": {
                "native": {"feasibility": "design_ready", "summary": "boot", "conditions": [], "blocked_on": []},
                "instant": {"feasibility": "design_ready", "summary": "guest", "conditions": [], "blocked_on": []}
              }
            },
            {
              "os_id": "macos", "name": "macOS", "vendor": "Apple",
              "kernel_family": "xnu", "kernel_name": "XNU",
              "kernel_version_note": "XNU version", "kernel_version_example": "24.0.0",
              "abi": "darwin", "architectures": ["aarch64", "x86_64"],
              "source": {"availability": "partial_source", "url": "https://github.com/apple-oss-distributions/xnu", "licenses": ["APSL-2.0"]},
              "modes": {
                "native": {"feasibility": "conditional", "summary": "Apple only", "conditions": ["Apple hardware"], "blocked_on": ["non-apple-hardware"]},
                "instant": {"feasibility": "conditional", "summary": "Apple only", "conditions": ["Apple silicon"], "blocked_on": ["non-apple-hardware"]}
              }
            }
          ]
        }"#
        .to_string()
    }

    fn catalog() -> OsCatalog {
        OsCatalog::parse(&base_json()).unwrap()
    }

    #[test]
    fn accepts_the_four_official_os() {
        let c = catalog();
        assert!(c.validate().is_ok());
        assert_eq!(c.get("android").unwrap().kernel_family, "android-common");
        assert_eq!(c.get("windows").unwrap().kernel_family, "windows-nt");
        assert_eq!(c.get("linux").unwrap().kernel_family, "linux");
        assert_eq!(c.get("macos").unwrap().kernel_family, "xnu");
        assert!(c.get("other-os").is_none());
        assert_eq!(c.reference_os().unwrap().os_id, "linux");
    }

    #[test]
    fn rejects_invalid_development_order() {
        let mut c = catalog();
        c.development_order.pop();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.development_order[1] = "linux".into();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.development_order[0] = "other-os".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let json = base_json().replace("\"schema_version\": 1,", "\"schema_version\": 1, \"extra\": true,");
        assert!(OsCatalog::parse(&json).is_err());
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let mut c = catalog();
        c.schema_version = 2;
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_missing_duplicate_or_reordered_os() {
        let mut c = catalog();
        c.os.pop();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[1].os_id = "android".into();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os.swap(0, 1);
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_invalid_entries() {
        let mut c = catalog();
        c.os[0].architectures.clear();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[0].architectures = vec![Architecture::X86_64, Architecture::X86_64];
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[2].source.url = "http://example.invalid".into();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[2].kernel_version_example = "6.12".into();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[2].modes.native.summary = "  ".into();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[0].modes.native.conditions.clear();
        assert!(c.validate().is_err());

        let mut c = catalog();
        c.os[0].modes.native.feasibility = ModeFeasibility::Blocked;
        c.os[0].modes.native.blocked_on.clear();
        assert!(c.validate().is_err());
    }
}
