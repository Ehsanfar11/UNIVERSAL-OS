//! OS-neutral HVL guest profile contract (ADR-008, ADR-013, ADR-014).
//!
//! The profile is data keyed by `os_id`. Per-OS requirements come from the
//! OS catalog and from fixed contract rules, not from Linux-only defaults.

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::manifest::{is_valid_identifier, Architecture};
use crate::os::OsCatalog;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestBackend {
    HvlNative,
    HvlHosted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestFirmware {
    Uefi,
    AppleVirtualization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestDisplay {
    VirtioGpu,
    Framebuffer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskBus {
    VirtioBlk,
    Nvme,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestDisk {
    pub image_ref: String,
    pub bus: DiskBus,
    pub size_gb: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkModel {
    VirtioNet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestNetwork {
    pub model: NetworkModel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestInput {
    VirtioKeyboard,
    VirtioTablet,
}

/// Host facts checked against a guest profile. All fields are untrusted input
/// from the platform and must be filled from real probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestHostContext {
    pub architecture: Architecture,
    pub apple_hardware: bool,
    pub apple_silicon: bool,
    /// Additional macOS guest instances already running on this host.
    pub running_macos_instances: u32,
    pub iommu_active: bool,
    /// Device ids that have an exact HCD test record on this host.
    pub tested_passthrough_devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestProfile {
    pub schema_version: u32,
    pub profile_id: String,
    pub os_id: String,
    pub architecture: Architecture,
    pub backend: GuestBackend,
    pub vcpus: u32,
    pub memory_mb: u32,
    pub firmware: GuestFirmware,
    pub secure_boot: bool,
    pub vtpm: bool,
    pub disks: Vec<GuestDisk>,
    pub network: Vec<GuestNetwork>,
    pub display: GuestDisplay,
    pub input: Vec<GuestInput>,
    #[serde(default)]
    pub passthrough: Vec<String>,
}

impl GuestProfile {
    /// Validate the profile against the OS catalog and host facts. Fail closed.
    pub fn validate(&self, catalog: &OsCatalog, host: &GuestHostContext) -> Result<(), ModelError> {
        if self.schema_version != 1 {
            return Err(ModelError::new(
                "schema_version",
                format!("unsupported schema version {}", self.schema_version),
            ));
        }
        if !is_valid_identifier(&self.profile_id) {
            return Err(ModelError::new("profile_id", "invalid identifier"));
        }
        let entry = catalog.get(&self.os_id).ok_or_else(|| {
            ModelError::new(
                "os_id",
                format!("unknown OS id '{}': not in the OS catalog", self.os_id),
            )
        })?;
        if !entry.architectures.contains(&self.architecture) {
            return Err(ModelError::new(
                "architecture",
                format!(
                    "architecture {:?} is not listed for os_id '{}' in the catalog",
                    self.architecture, self.os_id
                ),
            ));
        }
        if self.architecture != host.architecture {
            return Err(ModelError::new(
                "architecture",
                "guest architecture must equal host architecture; no emulation",
            ));
        }
        if self.vcpus == 0 || self.vcpus > 64 {
            return Err(ModelError::new("vcpus", "must be 1-64"));
        }
        if self.memory_mb < 256 || self.memory_mb > 1_048_576 {
            return Err(ModelError::new("memory_mb", "must be 256-1048576"));
        }
        if self.disks.is_empty() {
            return Err(ModelError::new("disks", "must not be empty"));
        }
        for (i, disk) in self.disks.iter().enumerate() {
            if !is_valid_identifier(&disk.image_ref) {
                return Err(ModelError::new(
                    format!("disks[{i}].image_ref"),
                    "invalid identifier",
                ));
            }
            if disk.size_gb == 0 || disk.size_gb > 65_536 {
                return Err(ModelError::new(
                    format!("disks[{i}].size_gb"),
                    "must be 1-65536",
                ));
            }
        }
        for (i, input) in self.input.iter().enumerate() {
            if self.input[..i].contains(input) {
                return Err(ModelError::new(
                    format!("input[{i}]"),
                    "duplicate input device",
                ));
            }
        }

        // Per-OS requirements are contract rules keyed by os_id.
        if self.os_id == "windows" {
            if self.firmware != GuestFirmware::Uefi {
                return Err(ModelError::new("firmware", "Windows guest requires firmware uefi"));
            }
            if !self.secure_boot {
                return Err(ModelError::new(
                    "secure_boot",
                    "Windows guest requires virtual Secure Boot",
                ));
            }
            if !self.vtpm {
                return Err(ModelError::new(
                    "vtpm",
                    "Windows guest requires virtual TPM 2.0",
                ));
            }
        }
        if self.os_id == "macos" {
            if self.backend != GuestBackend::HvlHosted {
                return Err(ModelError::new(
                    "backend",
                    "macOS guest requires backend hvl-hosted",
                ));
            }
            if self.firmware != GuestFirmware::AppleVirtualization {
                return Err(ModelError::new(
                    "firmware",
                    "macOS guest requires firmware apple_virtualization",
                ));
            }
            if !host.apple_hardware {
                return Err(ModelError::new(
                    "os_id",
                    "macOS guest is blocked on non-Apple hardware",
                ));
            }
            if !host.apple_silicon {
                return Err(ModelError::new(
                    "os_id",
                    "macOS guest requires an Apple silicon host",
                ));
            }
            if host.running_macos_instances >= 2 {
                return Err(ModelError::new(
                    "os_id",
                    "macOS guest limit reached: at most two additional instances",
                ));
            }
        }

        if !self.passthrough.is_empty() {
            if !host.iommu_active {
                return Err(ModelError::new(
                    "passthrough",
                    "passthrough requires an active IOMMU",
                ));
            }
            for (i, device_id) in self.passthrough.iter().enumerate() {
                if !is_valid_identifier(device_id) {
                    return Err(ModelError::new(
                        format!("passthrough[{i}]"),
                        "invalid device identifier",
                    ));
                }
                if !host
                    .tested_passthrough_devices
                    .iter()
                    .any(|d| d == device_id)
                {
                    return Err(ModelError::new(
                        format!("passthrough[{i}]"),
                        format!("device '{device_id}' has no HCD test record"),
                    ));
                }
            }
        }
        Ok(())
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

    fn host() -> GuestHostContext {
        GuestHostContext {
            architecture: Architecture::X86_64,
            apple_hardware: false,
            apple_silicon: false,
            running_macos_instances: 0,
            iommu_active: false,
            tested_passthrough_devices: vec![],
        }
    }

    fn profile(os_id: &str) -> GuestProfile {
        serde_json::from_str(&format!(
            r#"{{
              "schema_version": 1,
              "profile_id": "test-{os_id}-guest",
              "os_id": "{os_id}",
              "architecture": "x86_64",
              "backend": "hvl-native",
              "vcpus": 2,
              "memory_mb": 2048,
              "firmware": "uefi",
              "secure_boot": false,
              "vtpm": false,
              "disks": [{{"image_ref": "test-image", "bus": "virtio_blk", "size_gb": 8}}],
              "network": [{{"model": "virtio_net"}}],
              "display": "virtio_gpu",
              "input": ["virtio_keyboard"],
              "passthrough": []
            }}"#
        ))
        .unwrap()
    }

    #[test]
    fn accepts_linux_guest_profile() {
        let p = profile("linux");
        assert!(p.validate(&catalog(), &host()).is_ok());
    }

    #[test]
    fn windows_guest_requires_uefi_secure_boot_and_vtpm() {
        let mut p = profile("windows");
        assert!(p.validate(&catalog(), &host()).is_err());

        p.firmware = GuestFirmware::Uefi;
        p.secure_boot = true;
        assert!(p.validate(&catalog(), &host()).is_err());

        p.vtpm = true;
        assert!(p.validate(&catalog(), &host()).is_ok());

        p.secure_boot = false;
        assert!(p.validate(&catalog(), &host()).is_err());
    }

    #[test]
    fn macos_guest_is_refused_off_apple_hardware_and_over_the_cap() {
        let mut p = profile("macos");
        p.backend = GuestBackend::HvlHosted;
        p.firmware = GuestFirmware::AppleVirtualization;
        assert!(p.validate(&catalog(), &host()).is_err());

        let mut apple = host();
        apple.apple_hardware = true;
        apple.architecture = Architecture::Aarch64;
        p.architecture = Architecture::Aarch64;
        assert!(p.validate(&catalog(), &apple).is_err(), "needs Apple silicon");

        apple.apple_silicon = true;
        assert!(p.validate(&catalog(), &apple).is_ok());

        apple.running_macos_instances = 2;
        assert!(p.validate(&catalog(), &apple).is_err());
    }

    #[test]
    fn guest_architecture_must_equal_host() {
        let p = profile("linux");
        let mut arm_host = host();
        arm_host.architecture = Architecture::Aarch64;
        assert!(p.validate(&catalog(), &arm_host).is_err());
    }

    #[test]
    fn passthrough_needs_iommu_and_hcd_record() {
        let mut p = profile("linux");
        p.passthrough = vec!["test-device".into()];
        assert!(p.validate(&catalog(), &host()).is_err());

        let mut iommu_host = host();
        iommu_host.iommu_active = true;
        assert!(p.validate(&catalog(), &iommu_host).is_err());

        iommu_host.tested_passthrough_devices = vec!["test-device".into()];
        assert!(p.validate(&catalog(), &iommu_host).is_ok());
    }

    #[test]
    fn rejects_unknown_os_and_unknown_fields() {
        let p = profile("other-os");
        assert!(p.validate(&catalog(), &host()).is_err());

        let json = r#"{
          "schema_version": 1, "profile_id": "p", "os_id": "linux",
          "architecture": "x86_64", "backend": "hvl-native",
          "vcpus": 1, "memory_mb": 512, "firmware": "uefi",
          "secure_boot": false, "vtpm": false,
          "disks": [{"image_ref": "i", "bus": "virtio_blk", "size_gb": 1}],
          "network": [], "display": "virtio_gpu", "input": [],
          "extra": true
        }"#;
        assert!(serde_json::from_str::<GuestProfile>(json).is_err());
    }
}
