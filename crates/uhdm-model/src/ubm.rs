//! Universal Boot Manager (UBM) entry contract and validation against the OS
//! catalog (ADR-006, ADR-010, ADR-014).
//!
//! Validation is pure and read-only. It never writes the ESP or firmware
//! variables. An OS that is not built yet is disabled with the explicit reason
//! `not_implemented_in_this_build`.

use serde::{Deserialize, Serialize};

use crate::manifest::is_valid_identifier;
use crate::os::{ModeFeasibility, OsCatalog};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootMode {
    Native,
    Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootStrategy {
    ChainloadSigned,
    SetBootNext,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootEntry {
    pub id: String,
    pub os_id: String,
    pub mode: BootMode,
    pub boot_strategy: BootStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loader_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_ref: Option<String>,
    pub priority: u32,
    pub enabled: bool,
}

/// Host capability facts from real probes. Defaults are all false (fail
/// closed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostCapabilities {
    pub uefi_firmware: bool,
    pub tpm_2_0: bool,
    pub apple_hardware: bool,
    pub apple_silicon: bool,
    /// True when the hypervisor provides virtual TPM 2.0 support.
    pub vtpm_2_0_service: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationReason {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationReport {
    pub entry_id: String,
    pub os_id: String,
    pub mode: BootMode,
    /// Contract, catalog and host gates passed.
    pub valid: bool,
    /// Entry may be shown as selectable: valid, enabled in config, and the
    /// OS implementation is present in this build.
    pub enabled: bool,
    pub reasons: Vec<ValidationReason>,
}

fn reason(code: &str, detail: Option<String>) -> ValidationReason {
    ValidationReason {
        code: code.to_string(),
        detail,
    }
}

fn is_esp_relative_path(value: &str) -> bool {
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

/// Map a catalog `blocked_on` code to a host check. `None` means the blocker
/// is unknown and fails closed.
fn blocker_satisfied(code: &str, host: &HostCapabilities) -> Option<bool> {
    match code {
        "non-uefi-firmware" => Some(host.uefi_firmware),
        "missing-tpm-2.0" => Some(host.tpm_2_0),
        "no-vtpm-2.0-support" => Some(host.vtpm_2_0_service),
        "non-apple-hardware" => Some(host.apple_hardware),
        "intel-mac-host" => Some(host.apple_silicon),
        _ => None,
    }
}

impl BootEntry {
    /// Validate this entry against the OS catalog, host capabilities and the
    /// list of OS ids implemented in this build.
    pub fn validate_against_catalog(
        &self,
        catalog: &OsCatalog,
        host: &HostCapabilities,
        implemented_os_ids: &[&str],
    ) -> ValidationReport {
        let mut reasons: Vec<ValidationReason> = Vec::new();
        let mut valid = true;

        if !is_valid_identifier(&self.id) {
            valid = false;
            reasons.push(reason("invalid_entry_id", None));
        }
        if self.priority > 1000 {
            valid = false;
            reasons.push(reason("priority_out_of_range", None));
        }

        let os_entry = match catalog.get(&self.os_id) {
            Some(entry) => entry,
            None => {
                valid = false;
                reasons.push(reason(
                    "invalid_os_id",
                    Some(format!("'{}' is not in the OS catalog", self.os_id)),
                ));
                return ValidationReport {
                    entry_id: self.id.clone(),
                    os_id: self.os_id.clone(),
                    mode: self.mode,
                    valid,
                    enabled: false,
                    reasons,
                };
            }
        };

        match self.mode {
            BootMode::Native => match self.boot_strategy {
                BootStrategy::ChainloadSigned => match &self.loader_path {
                    Some(path) if is_esp_relative_path(path) => {}
                    Some(_) => {
                        valid = false;
                        reasons.push(reason("invalid_loader_path", None));
                    }
                    None => {
                        valid = false;
                        reasons.push(reason(
                            "loader_path_required",
                            Some("chainload_signed needs a signed loader".into()),
                        ));
                    }
                },
                BootStrategy::SetBootNext | BootStrategy::None => {
                    if self.loader_path.is_some() {
                        valid = false;
                        reasons.push(reason(
                            "loader_path_not_allowed",
                            Some(
                                "set_boot_next and none must not carry a loader_path".into(),
                            ),
                        ));
                    }
                }
            },
            BootMode::Instant => {
                if self.boot_strategy != BootStrategy::None {
                    valid = false;
                    reasons.push(reason(
                        "strategy_not_allowed_for_instant",
                        Some("Instant entries use boot_strategy none".into()),
                    ));
                }
                if self.loader_path.is_some() {
                    valid = false;
                    reasons.push(reason("loader_path_not_allowed", None));
                }
                match &self.profile_ref {
                    Some(p) if is_valid_identifier(p) => {}
                    Some(_) => {
                        valid = false;
                        reasons.push(reason("invalid_profile_ref", None));
                    }
                    None => {
                        valid = false;
                        reasons.push(reason(
                            "profile_ref_required",
                            Some("Instant entries need a guest profile".into()),
                        ));
                    }
                }
            }
        }
        if self.mode == BootMode::Native && self.profile_ref.is_some() {
            valid = false;
            reasons.push(reason(
                "profile_ref_not_allowed",
                Some("Native entries do not use a guest profile".into()),
            ));
        }

        let assessment = match self.mode {
            BootMode::Native => &os_entry.modes.native,
            BootMode::Instant => &os_entry.modes.instant,
        };
        if assessment.feasibility == ModeFeasibility::Blocked {
            valid = false;
            reasons.push(reason(
                "blocked_by_catalog",
                Some(format!("blocked_on: {}", assessment.blocked_on.join(", "))),
            ));
        } else {
            for code in &assessment.blocked_on {
                match blocker_satisfied(code, host) {
                    Some(true) => {}
                    Some(false) => {
                        valid = false;
                        reasons.push(reason("blocked_by_catalog", Some(code.clone())));
                    }
                    None => {
                        valid = false;
                        reasons.push(reason(
                            "blocked_by_catalog",
                            Some(format!("unknown blocker '{code}'")),
                        ));
                    }
                }
            }
        }

        let implemented = implemented_os_ids.contains(&self.os_id.as_str());
        if !implemented {
            reasons.push(reason(
                "not_implemented_in_this_build",
                Some(format!(
                    "os_id '{}' is not implemented in this build",
                    self.os_id
                )),
            ));
        }
        if !self.enabled {
            reasons.push(reason("entry_disabled_by_config", None));
        }

        ValidationReport {
            entry_id: self.id.clone(),
            os_id: self.os_id.clone(),
            mode: self.mode,
            valid,
            enabled: self.enabled && valid && implemented,
            reasons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> OsCatalog {
        let c = OsCatalog::parse(include_str!("../../../config/os-catalog.json")).unwrap();
        c.validate().unwrap();
        c
    }

    fn entry(os_id: &str, mode: BootMode, strategy: BootStrategy) -> BootEntry {
        BootEntry {
            id: format!("test-{os_id}-entry"),
            os_id: os_id.into(),
            mode,
            boot_strategy: strategy,
            loader_path: None,
            profile_ref: None,
            priority: 10,
            enabled: true,
        }
    }

    fn full_host() -> HostCapabilities {
        HostCapabilities {
            uefi_firmware: true,
            tpm_2_0: true,
            apple_hardware: true,
            apple_silicon: true,
            vtpm_2_0_service: true,
        }
    }

    #[test]
    fn linux_native_chainload_is_valid_only_when_implemented() {
        let mut e = entry("linux", BootMode::Native, BootStrategy::ChainloadSigned);
        e.loader_path = Some("EFI/UniversalOS/linux.efi".into());

        let not_built = e.validate_against_catalog(&catalog(), &full_host(), &[]);
        assert!(not_built.valid);
        assert!(!not_built.enabled);
        assert!(not_built
            .reasons
            .iter()
            .any(|r| r.code == "not_implemented_in_this_build"));

        let built = e.validate_against_catalog(&catalog(), &full_host(), &["linux"]);
        assert!(built.valid);
        assert!(built.enabled);
    }

    #[test]
    fn chainload_needs_a_safe_loader_path() {
        let e = entry("linux", BootMode::Native, BootStrategy::ChainloadSigned);
        assert!(!e.validate_against_catalog(&catalog(), &full_host(), &["linux"]).valid);

        let mut e = entry("linux", BootMode::Native, BootStrategy::ChainloadSigned);
        e.loader_path = Some("../escape.efi".into());
        assert!(!e.validate_against_catalog(&catalog(), &full_host(), &["linux"]).valid);
    }

    #[test]
    fn windows_native_uses_set_boot_next_and_host_gates() {
        let e = entry("windows", BootMode::Native, BootStrategy::SetBootNext);
        let blocked = e.validate_against_catalog(&catalog(), &HostCapabilities::default(), &["windows"]);
        assert!(!blocked.valid);
        assert!(!blocked.enabled);
        assert!(blocked
            .reasons
            .iter()
            .any(|r| r.code == "blocked_by_catalog" && r.detail.as_deref() == Some("non-uefi-firmware")));
        assert!(blocked
            .reasons
            .iter()
            .any(|r| r.code == "blocked_by_catalog" && r.detail.as_deref() == Some("missing-tpm-2.0")));

        let ok = e.validate_against_catalog(&catalog(), &full_host(), &["windows"]);
        assert!(ok.valid);
        assert!(ok.enabled);
    }

    #[test]
    fn instant_entry_needs_profile_and_vtpm_for_windows() {
        let mut e = entry("windows", BootMode::Instant, BootStrategy::None);
        assert!(!e.validate_against_catalog(&catalog(), &full_host(), &["windows"]).valid);

        e.profile_ref = Some("test-windows-guest".into());
        let mut host = full_host();
        host.vtpm_2_0_service = false;
        let blocked = e.validate_against_catalog(&catalog(), &host, &["windows"]);
        assert!(!blocked.valid);
        assert!(blocked
            .reasons
            .iter()
            .any(|r| r.detail.as_deref() == Some("no-vtpm-2.0-support")));

        let ok = e.validate_against_catalog(&catalog(), &full_host(), &["windows"]);
        assert!(ok.valid);
        assert!(ok.enabled);
    }

    #[test]
    fn macos_native_is_blocked_off_apple_hardware() {
        let e = entry("macos", BootMode::Native, BootStrategy::None);
        let blocked = e.validate_against_catalog(&catalog(), &HostCapabilities::default(), &["macos"]);
        assert!(!blocked.valid);
        assert!(blocked
            .reasons
            .iter()
            .any(|r| r.detail.as_deref() == Some("non-apple-hardware")));

        let ok = e.validate_against_catalog(&catalog(), &full_host(), &["macos"]);
        assert!(ok.valid);
        assert!(ok.enabled);
    }

    #[test]
    fn rejects_unknown_os_and_instant_with_non_none_strategy() {
        let mut e = entry("other-os", BootMode::Native, BootStrategy::None);
        let r = e.validate_against_catalog(&catalog(), &full_host(), &[]);
        assert!(!r.valid);
        assert!(r.reasons.iter().any(|x| x.code == "invalid_os_id"));

        e.os_id = "linux".into();
        e.mode = BootMode::Instant;
        e.profile_ref = Some("test-linux-guest".into());
        e.boot_strategy = BootStrategy::ChainloadSigned;
        let r = e.validate_against_catalog(&catalog(), &full_host(), &["linux"]);
        assert!(!r.valid);
        assert!(r
            .reasons
            .iter()
            .any(|x| x.code == "strategy_not_allowed_for_instant"));
    }
}
