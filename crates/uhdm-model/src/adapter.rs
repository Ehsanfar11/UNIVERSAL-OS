//! Common per-OS Driver Adapter contract (ADR-009, ADR-010, ADR-014).
//!
//! One adapter exists per OS behind this trait. The contract is OS-neutral:
//! every operation is keyed by `os_id` and the adapter reports its own
//! `os_id`. Adapters are thin; UHDM only discovers, validates, matches,
//! plans and records.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::ids::HardwareId;
use crate::manifest::{is_valid_identifier, DriverManifest};
use crate::resolve::{DeviceDescriptor, OsContext, Resolution};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterErrorCode {
    InvalidArgument,
    InvalidHardwareId,
    UnsupportedSchema,
    NotFound,
    PermissionDenied,
    ApprovalRequired,
    CapabilityMissing,
    SignatureInvalid,
    NotImplementedInThisBuild,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError {
    pub code: AdapterErrorCode,
    pub message: String,
    pub field: Option<String>,
}

impl AdapterError {
    pub fn new(code: AdapterErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            field: None,
        }
    }

    pub fn not_implemented(operation: &str, os_id: &str) -> Self {
        Self::new(
            AdapterErrorCode::NotImplementedInThisBuild,
            format!("{operation}: not implemented in this build for os_id '{os_id}'"),
        )
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for AdapterError {}

/// A write operation must carry a non-empty approval token (ADR-010).
pub fn require_approval_token(token: &str) -> Result<(), AdapterError> {
    if token.trim().is_empty() {
        return Err(AdapterError::new(
            AdapterErrorCode::ApprovalRequired,
            "approval_token is required for this write operation",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledDriver {
    pub driver_id: String,
    pub version: String,
    pub hardware_ids: Vec<HardwareId>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageIssue {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageCheck {
    pub driver_id: String,
    pub version: String,
    pub valid: bool,
    pub os_matches: bool,
    pub signature_valid: bool,
    pub issues: Vec<PackageIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStep {
    pub step_id: String,
    pub action: String,
    pub target: String,
    pub write: bool,
}

/// Read-only install plan. It includes the full resolution state and every
/// blocking reason. Applying it needs an approval token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallPlan {
    pub schema_version: u32,
    pub plan_id: String,
    pub os_id: String,
    pub adapter_id: String,
    pub package_id: String,
    pub device_id: String,
    pub resolution: Resolution,
    pub steps: Vec<PlanStep>,
    pub firmware_required: Vec<String>,
    pub requires_approval: bool,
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

fn check_firmware_name(field: &str, value: &str) -> Result<(), ModelError> {
    let bytes = value.as_bytes();
    match bytes.first() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => return Err(ModelError::new(field, "invalid firmware file name")),
    }
    if value.len() > 128
        || value.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(ModelError::new(field, "invalid firmware file name"));
    }
    Ok(())
}

impl InstallPlan {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != 1 {
            return Err(ModelError::new(
                "schema_version",
                format!("unsupported schema version {}", self.schema_version),
            ));
        }
        for (field, value) in [
            ("plan_id", &self.plan_id),
            ("os_id", &self.os_id),
            ("adapter_id", &self.adapter_id),
            ("package_id", &self.package_id),
            ("device_id", &self.device_id),
        ] {
            if !is_valid_identifier(value) {
                return Err(ModelError::new(field, "invalid identifier"));
            }
        }
        if !self.requires_approval {
            return Err(ModelError::new(
                "requires_approval",
                "an install plan must require an approval token",
            ));
        }
        if self.steps.is_empty() {
            return Err(ModelError::new("steps", "must not be empty"));
        }
        for (i, step) in self.steps.iter().enumerate() {
            if !is_valid_identifier(&step.step_id) {
                return Err(ModelError::new(
                    format!("steps[{i}].step_id"),
                    "invalid identifier",
                ));
            }
            if self.steps[..i].iter().any(|s| s.step_id == step.step_id) {
                return Err(ModelError::new(
                    format!("steps[{i}].step_id"),
                    "duplicate step id",
                ));
            }
            check_text(&format!("steps[{i}].action"), &step.action, 256)?;
            check_text(&format!("steps[{i}].target"), &step.target, 256)?;
        }
        for (i, name) in self.firmware_required.iter().enumerate() {
            check_firmware_name(&format!("firmware_required[{i}]"), name)?;
        }
        Ok(())
    }

    /// Check that this plan may be applied with the given approval token.
    pub fn check_apply(&self, approval_token: &str) -> Result<(), AdapterError> {
        self.validate().map_err(|e| {
            AdapterError::new(
                AdapterErrorCode::InvalidArgument,
                format!("invalid install plan: {e}"),
            )
        })?;
        if !self.resolution.installable {
            return Err(AdapterError::new(
                AdapterErrorCode::CapabilityMissing,
                format!(
                    "resolution state '{}' does not permit install",
                    self.resolution.state.as_str()
                ),
            ));
        }
        require_approval_token(approval_token)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallResult {
    pub plan_id: String,
    pub applied: bool,
    pub change_id: String,
    pub audit_record_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackResult {
    pub change_id: String,
    pub restored: bool,
    pub audit_record_id: String,
}

/// Common contract that each per-OS adapter implements.
///
/// Read-only: `discover`, `list_installed`, `validate_package`, `plan_install`.
/// Write: `apply_install` (needs an approval token) and `rollback`.
pub trait DriverAdapter {
    fn adapter_id(&self) -> &str;
    fn os_id(&self) -> &str;
    fn discover(&self) -> Result<Vec<DeviceDescriptor>, AdapterError>;
    fn list_installed(&self, os: &OsContext) -> Result<Vec<InstalledDriver>, AdapterError>;
    fn validate_package(&self, manifest: &DriverManifest) -> Result<PackageCheck, AdapterError>;
    fn plan_install(
        &self,
        package_id: &str,
        device_id: &str,
        os: &OsContext,
    ) -> Result<InstallPlan, AdapterError>;
    fn apply_install(
        &self,
        plan_id: &str,
        approval_token: &str,
    ) -> Result<InstallResult, AdapterError>;
    fn rollback(&self, change_id: &str) -> Result<RollbackResult, AdapterError>;
}

/// Adapter placeholder for an OS that is not implemented in this build.
/// Every operation fails closed with `NOT_IMPLEMENTED_IN_THIS_BUILD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotImplementedAdapter {
    adapter_id: String,
    os_id: String,
}

impl NotImplementedAdapter {
    pub fn new(adapter_id: impl Into<String>, os_id: impl Into<String>) -> Self {
        Self {
            adapter_id: adapter_id.into(),
            os_id: os_id.into(),
        }
    }
}

impl DriverAdapter for NotImplementedAdapter {
    fn adapter_id(&self) -> &str {
        &self.adapter_id
    }

    fn os_id(&self) -> &str {
        &self.os_id
    }

    fn discover(&self) -> Result<Vec<DeviceDescriptor>, AdapterError> {
        Err(AdapterError::not_implemented("discover", &self.os_id))
    }

    fn list_installed(&self, _os: &OsContext) -> Result<Vec<InstalledDriver>, AdapterError> {
        Err(AdapterError::not_implemented("list_installed", &self.os_id))
    }

    fn validate_package(
        &self,
        _manifest: &DriverManifest,
    ) -> Result<PackageCheck, AdapterError> {
        Err(AdapterError::not_implemented("validate_package", &self.os_id))
    }

    fn plan_install(
        &self,
        _package_id: &str,
        _device_id: &str,
        _os: &OsContext,
    ) -> Result<InstallPlan, AdapterError> {
        Err(AdapterError::not_implemented("plan_install", &self.os_id))
    }

    fn apply_install(
        &self,
        _plan_id: &str,
        _approval_token: &str,
    ) -> Result<InstallResult, AdapterError> {
        Err(AdapterError::not_implemented("apply_install", &self.os_id))
    }

    fn rollback(&self, _change_id: &str) -> Result<RollbackResult, AdapterError> {
        Err(AdapterError::not_implemented("rollback", &self.os_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Architecture;
    use crate::resolve::CompatibilityState;

    fn plan() -> InstallPlan {
        let resolution = Resolution {
            state: CompatibilityState::Supported,
            driver_id: Some("test-driver".into()),
            driver_version: Some("1.0.0".into()),
            hardware_id: None,
            specificity: Some(2),
            tested: true,
            installable: true,
            reasons: vec![],
        };
        InstallPlan {
            schema_version: 1,
            plan_id: "test-plan".into(),
            os_id: "test-os".into(),
            adapter_id: "test-adapter".into(),
            package_id: "test-driver".into(),
            device_id: "test-device".into(),
            resolution,
            steps: vec![PlanStep {
                step_id: "step-1".into(),
                action: "verify_package".into(),
                target: "test-driver@1.0.0".into(),
                write: false,
            }],
            firmware_required: vec![],
            requires_approval: true,
        }
    }

    #[test]
    fn valid_plan_requires_approval_token_to_apply() {
        let p = plan();
        assert!(p.validate().is_ok());
        assert_eq!(
            p.check_apply(" ").unwrap_err().code,
            AdapterErrorCode::ApprovalRequired
        );
        assert!(p.check_apply("owner-token").is_ok());
    }

    #[test]
    fn non_installable_plan_cannot_be_applied() {
        let mut p = plan();
        p.resolution.installable = false;
        p.resolution.state = CompatibilityState::Untested;
        assert_eq!(
            p.check_apply("owner-token").unwrap_err().code,
            AdapterErrorCode::CapabilityMissing
        );
    }

    #[test]
    fn rejects_plan_without_approval_requirement_or_with_duplicate_steps() {
        let mut p = plan();
        p.requires_approval = false;
        assert!(p.validate().is_err());

        let mut p = plan();
        p.steps.push(p.steps[0].clone());
        assert!(p.validate().is_err());

        let mut p = plan();
        p.firmware_required = vec!["../escape.bin".into()];
        assert!(p.validate().is_err());
    }

    #[test]
    fn not_implemented_adapter_fails_closed_for_every_os() {
        let os = OsContext {
            os_id: "linux".into(),
            kernel_family: "linux".into(),
            kernel_version: "6.12.0".into(),
            architecture: Architecture::X86_64,
            abi: "linux".into(),
        };
        for os_id in ["android", "windows", "linux", "macos"] {
            let adapter = NotImplementedAdapter::new("test-adapter", os_id);
            assert_eq!(adapter.os_id(), os_id);
            let err = adapter.discover().unwrap_err();
            assert_eq!(err.code, AdapterErrorCode::NotImplementedInThisBuild);
            assert!(err.message.contains("not implemented in this build"));
            assert_eq!(
                adapter.list_installed(&os).unwrap_err().code,
                AdapterErrorCode::NotImplementedInThisBuild
            );
        }
    }
}
