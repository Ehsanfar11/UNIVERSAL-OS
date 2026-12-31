//! Compatibility-state resolution: pure function from device, OS context,
//! manifests, HCD records and policy to one of the eight states.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ModelError;
use crate::hcd::{HcdRecord, HcdTest, TestResult};
use crate::ids::HardwareId;
use crate::manifest::{is_valid_identifier, Architecture, DriverManifest, DriverTarget, SignatureScheme};
use crate::version::{Constraint, Version};

/// The eight compatibility states from the master prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityState {
    Supported,
    SupportedWithLimitations,
    DetectedDriverMissing,
    ProprietaryDriverRequired,
    FirmwareRequired,
    BlockedByFirmwareOrPlatform,
    Unsupported,
    Untested,
}

impl CompatibilityState {
    pub fn as_str(&self) -> &'static str {
        match self {
            CompatibilityState::Supported => "supported",
            CompatibilityState::SupportedWithLimitations => "supported_with_limitations",
            CompatibilityState::DetectedDriverMissing => "detected_driver_missing",
            CompatibilityState::ProprietaryDriverRequired => "proprietary_driver_required",
            CompatibilityState::FirmwareRequired => "firmware_required",
            CompatibilityState::BlockedByFirmwareOrPlatform => "blocked_by_firmware_or_platform",
            CompatibilityState::Unsupported => "unsupported",
            CompatibilityState::Untested => "untested",
        }
    }
}

impl fmt::Display for CompatibilityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target OS context. OS names come from the inventory, never from this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsContext {
    pub os_id: String,
    pub kernel_family: String,
    pub kernel_version: String,
    pub architecture: Architecture,
    pub abi: String,
}

impl OsContext {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_valid_identifier(&self.os_id) {
            return Err(ModelError::new("os.os_id", "invalid identifier"));
        }
        if !is_valid_identifier(&self.kernel_family) {
            return Err(ModelError::new("os.kernel_family", "invalid identifier"));
        }
        if !is_valid_identifier(&self.abi) {
            return Err(ModelError::new("os.abi", "invalid identifier"));
        }
        Version::parse(&self.kernel_version)
            .map_err(|e| ModelError::new("os.kernel_version", e.message))?;
        Ok(())
    }
}

/// A detected hardware device with its observed IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub device_id: String,
    pub hardware_ids: Vec<HardwareId>,
}

impl DeviceDescriptor {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.device_id.trim().is_empty() {
            return Err(ModelError::new("device.device_id", "must not be empty"));
        }
        if self.hardware_ids.is_empty() {
            return Err(ModelError::new("device.hardware_ids", "must not be empty"));
        }
        for (i, id) in self.hardware_ids.iter().enumerate() {
            id.validate_observed().map_err(|e| {
                ModelError::new(format!("device.hardware_ids[{i}].{}", e.field), e.message)
            })?;
        }
        Ok(())
    }
}

/// Signature and Secure Boot policy from SPM-Sec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub secure_boot: bool,
    pub require_signature: bool,
    pub trusted_key_ids: Vec<String>,
}

/// One reason code that contributed to the state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn reason(code: &str, detail: Option<String>) -> Reason {
    Reason {
        code: code.to_string(),
        detail,
    }
}

/// Result of a resolution. Pure data, safe to log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub state: CompatibilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_id: Option<HardwareId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub specificity: Option<u8>,
    pub tested: bool,
    pub installable: bool,
    pub reasons: Vec<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    InvalidOs(ModelError),
    InvalidDevice(ModelError),
    InvalidManifest(usize, ModelError),
    InvalidHcd(usize, ModelError),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolveError::InvalidOs(e) => write!(f, "invalid OS context: {e}"),
            ResolveError::InvalidDevice(e) => write!(f, "invalid device: {e}"),
            ResolveError::InvalidManifest(i, e) => write!(f, "invalid manifest [{i}]: {e}"),
            ResolveError::InvalidHcd(i, e) => write!(f, "invalid HCD record [{i}]: {e}"),
        }
    }
}

impl std::error::Error for ResolveError {}

struct Candidate<'a> {
    manifest: &'a DriverManifest,
    rule: HardwareId,
    specificity: u8,
}

fn target_matches(target: &DriverTarget, os: &OsContext, kernel: &Version) -> bool {
    if target.os_id != os.os_id || target.kernel_family != os.kernel_family || target.abi != os.abi {
        return false;
    }
    if !target.architectures.contains(&os.architecture) {
        return false;
    }
    target.kernel_versions.iter().any(|expr| match Constraint::parse(expr) {
        Ok(c) => c.accepts(kernel),
        Err(_) => false,
    })
}

fn signature_trusted(manifest: &DriverManifest, policy: &Policy) -> bool {
    let sig = &manifest.signature;
    if sig.scheme == SignatureScheme::None {
        return false;
    }
    let key_ok = match &sig.key_id {
        Some(k) => policy.trusted_key_ids.iter().any(|t| t == k),
        None => false,
    };
    let value_ok = sig.value.as_deref().map(|v| !v.trim().is_empty()).unwrap_or(false);
    key_ok && value_ok
}

fn parse_version(value: &str) -> Version {
    Version::parse(value).unwrap_or(Version {
        major: 0,
        minor: 0,
        patch: 0,
    })
}

/// Resolve the compatibility state of one device for one OS context.
///
/// Pure function: same inputs give the same output. Invalid input fails closed
/// with an error.
pub fn resolve(
    os: &OsContext,
    device: &DeviceDescriptor,
    manifests: &[DriverManifest],
    hcd: &[HcdRecord],
    available_firmware: &[String],
    policy: &Policy,
) -> Result<Resolution, ResolveError> {
    os.validate().map_err(ResolveError::InvalidOs)?;
    device.validate().map_err(ResolveError::InvalidDevice)?;
    for (i, m) in manifests.iter().enumerate() {
        m.validate()
            .map_err(|e| ResolveError::InvalidManifest(i, e))?;
    }
    for (i, r) in hcd.iter().enumerate() {
        r.validate().map_err(|e| ResolveError::InvalidHcd(i, e))?;
    }
    let kernel = Version::parse(&os.kernel_version).map_err(ResolveError::InvalidOs)?;

    // Steps 2 and 3: filter by target, then find the best matching rule.
    let mut candidates: Vec<Candidate> = Vec::new();
    for manifest in manifests {
        if !target_matches(&manifest.target, os, &kernel) {
            continue;
        }
        let mut best: Option<(HardwareId, u8)> = None;
        for rule in &manifest.hardware_ids {
            if !device.hardware_ids.iter().any(|observed| rule.matches(observed)) {
                continue;
            }
            let spec = rule.specificity();
            if best.as_ref().map_or(true, |(_, s)| spec > *s) {
                best = Some((rule.clone(), spec));
            }
        }
        if let Some((rule, specificity)) = best {
            candidates.push(Candidate {
                manifest,
                rule,
                specificity,
            });
        }
    }

    // Step 4: no candidate.
    if candidates.is_empty() {
        return Ok(Resolution {
            state: CompatibilityState::DetectedDriverMissing,
            driver_id: None,
            driver_version: None,
            hardware_id: None,
            specificity: None,
            tested: false,
            installable: false,
            reasons: vec![reason(
                "no_matching_driver",
                Some(format!(
                    "no manifest targets os_id={}, kernel_family={}, abi={}, arch={:?}, kernel {}",
                    os.os_id, os.kernel_family, os.abi, os.architecture, os.kernel_version
                )),
            )],
        });
    }

    // Step 5: keep the highest specificity, newest version, then driver_id.
    let max_spec = candidates.iter().map(|c| c.specificity).max().unwrap_or(0);
    candidates.retain(|c| c.specificity == max_spec);
    candidates.sort_by(|a, b| {
        parse_version(&b.manifest.version)
            .cmp(&parse_version(&a.manifest.version))
            .then_with(|| a.manifest.driver_id.cmp(&b.manifest.driver_id))
    });

    // Step 6: signature gate.
    let gate_active = policy.secure_boot || policy.require_signature;
    let (passing, blocked): (Vec<&Candidate>, Vec<&Candidate>) = candidates
        .iter()
        .partition(|c| !gate_active || signature_trusted(c.manifest, policy));
    let chosen = if passing.is_empty() {
        let blocked_best = blocked[0];
        let m = blocked_best.manifest;
        let code = if policy.secure_boot && m.signature.scheme == SignatureScheme::None {
            "secure_boot_unsigned_driver"
        } else {
            "signature_not_trusted"
        };
        let mut reasons = vec![
            reason(
                "driver_selected",
                Some(format!("{} {} at specificity {}", m.driver_id, m.version, blocked_best.specificity)),
            ),
            reason(code, m.signature.key_id.clone()),
        ];
        if policy.require_signature && !policy.trusted_key_ids.iter().any(|t| Some(t) == m.signature.key_id.as_ref()) {
            reasons.push(reason("signature_required_by_policy", None));
        }
        return Ok(Resolution {
            state: CompatibilityState::BlockedByFirmwareOrPlatform,
            driver_id: Some(m.driver_id.clone()),
            driver_version: Some(m.version.clone()),
            hardware_id: Some(blocked_best.rule.clone()),
            specificity: Some(blocked_best.specificity),
            tested: false,
            installable: false,
            reasons,
        });
    } else {
        passing[0]
    };

    // Step 7: exact HCD test lookup.
    let mut tests: Vec<&HcdTest> = Vec::new();
    for record in hcd {
        if record.os.os_id != os.os_id
            || record.os.kernel_family != os.kernel_family
            || record.os.kernel_version != os.kernel_version
        {
            continue;
        }
        for test in &record.tests {
            if test.driver_id == chosen.manifest.driver_id
                && test.driver_version == chosen.manifest.version
                && device.hardware_ids.iter().any(|o| *o == test.hardware_id)
            {
                tests.push(test);
            }
        }
    }
    let tested = tests.iter().any(|t| t.result == TestResult::Passed);
    let any_blocked = tests.iter().any(|t| t.result == TestResult::Blocked);
    let any_negative = tests
        .iter()
        .any(|t| matches!(t.result, TestResult::Failed | TestResult::Unsupported));

    let m = chosen.manifest;
    let mut reasons = vec![reason(
        "driver_selected",
        Some(format!("{} {} at specificity {}", m.driver_id, m.version, chosen.specificity)),
    )];
    if tested {
        reasons.push(reason("hcd_test_passed", None));
    }

    // Step 8: state table in precedence order.
    let available: BTreeSet<&str> = available_firmware.iter().map(String::as_str).collect();
    let missing: Vec<&str> = m
        .firmware
        .iter()
        .filter(|f| f.required && !f.bundled && !available.contains(f.name.as_str()))
        .map(|f| f.name.as_str())
        .collect();

    let (state, installable) = if any_blocked {
        reasons.push(reason("hcd_test_blocked", None));
        (CompatibilityState::BlockedByFirmwareOrPlatform, false)
    } else if any_negative {
        reasons.push(reason("hcd_test_negative", None));
        (CompatibilityState::Unsupported, false)
    } else if !missing.is_empty() {
        reasons.push(reason("firmware_missing", Some(missing.join(", "))));
        (CompatibilityState::FirmwareRequired, false)
    } else if !m.license.redistributable {
        reasons.push(reason("proprietary_driver_required", None));
        (CompatibilityState::ProprietaryDriverRequired, true)
    } else if !tested {
        reasons.push(reason("no_hcd_pass_record", None));
        (CompatibilityState::Untested, false)
    } else {
        let limitations: Vec<&str> = m
            .limitations
            .iter()
            .filter(|l| match &l.applies_to {
                None => true,
                Some(rule) => device.hardware_ids.iter().any(|o| rule.matches(o)),
            })
            .map(|l| l.code.as_str())
            .collect();
        if limitations.is_empty() {
            (CompatibilityState::Supported, true)
        } else {
            reasons.push(reason("limitations_apply", Some(limitations.join(", "))));
            (CompatibilityState::SupportedWithLimitations, true)
        }
    };

    Ok(Resolution {
        state,
        driver_id: Some(m.driver_id.clone()),
        driver_version: Some(m.version.clone()),
        hardware_id: Some(chosen.rule.clone()),
        specificity: Some(chosen.specificity),
        tested,
        installable,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcd::{HcdOs, PlatformProfile, Tester};
    use crate::ids::PciId;
    use crate::manifest::{
        Dependency, FirmwareRequirement, License, Limitation, Provenance, ProvenanceType, Signature,
    };

    fn os() -> OsContext {
        OsContext {
            os_id: "placeholder-os".into(),
            kernel_family: "placeholder-kernel".into(),
            kernel_version: "6.5.0".into(),
            architecture: Architecture::X86_64,
            abi: "placeholder-abi".into(),
        }
    }

    fn pci_id(vendor: &str, device: &str) -> HardwareId {
        HardwareId::Pci(PciId {
            vendor: Some(vendor.into()),
            device: Some(device.into()),
            subsystem_vendor: None,
            subsystem_device: None,
            class: None,
        })
    }

    fn device() -> DeviceDescriptor {
        DeviceDescriptor {
            device_id: "placeholder-device-1".into(),
            hardware_ids: vec![pci_id("1af4", "1041")],
        }
    }

    fn manifest(id: &str, version: &str) -> DriverManifest {
        DriverManifest {
            schema_version: 1,
            driver_id: id.into(),
            version: version.into(),
            target: DriverTarget {
                os_id: "placeholder-os".into(),
                kernel_family: "placeholder-kernel".into(),
                abi: "placeholder-abi".into(),
                architectures: vec![Architecture::X86_64],
                kernel_versions: vec![">= 6.0.0, < 7.0.0".into()],
            },
            hardware_ids: vec![pci_id("1af4", "1041")],
            dependencies: Vec::<Dependency>::new(),
            firmware: vec![],
            license: License {
                spdx: "MIT".into(),
                provenance: Provenance {
                    kind: ProvenanceType::Upstream,
                    source: "fixture".into(),
                },
                redistributable: true,
            },
            signature: Signature {
                scheme: SignatureScheme::Ed25519,
                key_id: Some("key-1".into()),
                value: Some("AAAA".into()),
            },
            limitations: vec![],
            artifacts: vec![],
        }
    }

    fn unsigned(mut m: DriverManifest) -> DriverManifest {
        m.signature = Signature {
            scheme: SignatureScheme::None,
            key_id: None,
            value: None,
        };
        m
    }

    fn policy() -> Policy {
        Policy {
            secure_boot: true,
            require_signature: true,
            trusted_key_ids: vec!["key-1".into()],
        }
    }

    fn no_gate() -> Policy {
        Policy::default()
    }

    fn platform() -> PlatformProfile {
        PlatformProfile {
            manufacturer: "placeholder-maker".into(),
            model: "placeholder-model".into(),
            cpu: "placeholder-cpu".into(),
            chipset: "placeholder-chipset".into(),
            bios_version: "0.0.0".into(),
            gpu: vec![],
            storage: vec![],
            network: vec![],
            audio: vec![],
            touchscreen: vec![],
            touchpad: vec![],
            stylus: vec![],
            firmware: vec![],
        }
    }

    fn record_full(m: &DriverManifest, result: TestResult, kernel: &str, hw: HardwareId) -> HcdRecord {
        HcdRecord {
            schema_version: 1,
            record_id: "fixture-record".into(),
            tested_at: "2026-12-28T10:00:00Z".into(),
            tester: Tester {
                name: "fixture".into(),
                signer_id: "fixture-signer".into(),
            },
            platform: platform(),
            os: HcdOs {
                os_id: "placeholder-os".into(),
                kernel_family: "placeholder-kernel".into(),
                kernel_version: kernel.into(),
            },
            tests: vec![HcdTest {
                driver_id: m.driver_id.clone(),
                driver_version: m.version.clone(),
                hardware_id: hw,
                result,
                notes: None,
                limitations_observed: vec![],
            }],
        }
    }

    fn record(m: &DriverManifest, result: TestResult) -> HcdRecord {
        record_full(m, result, "6.5.0", pci_id("1af4", "1041"))
    }

    fn run_with(
        os: &OsContext,
        device: &DeviceDescriptor,
        manifests: &[DriverManifest],
        records: &[HcdRecord],
        firmware: &[String],
        policy: &Policy,
    ) -> Resolution {
        resolve(os, device, manifests, records, firmware, policy).unwrap()
    }

    fn run(manifests: &[DriverManifest], records: &[HcdRecord]) -> Resolution {
        run_with(&os(), &device(), manifests, records, &[], &policy())
    }

    #[test]
    fn supported_requires_exact_hcd_pass() {
        let m = manifest("placeholder-driver", "1.0.0");
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::Supported);
        assert!(r.tested);
        assert!(r.installable);
        assert_eq!(r.driver_id.as_deref(), Some("placeholder-driver"));
        assert_eq!(r.specificity, Some(2));
    }

    #[test]
    fn untested_without_record_or_with_other_kernel() {
        let m = manifest("placeholder-driver", "1.0.0");
        let r = run(&[m.clone()], &[]);
        assert_eq!(r.state, CompatibilityState::Untested);
        assert!(!r.installable);
        assert!(!r.tested);

        let other_kernel = record_full(&m, TestResult::Passed, "6.6.0", pci_id("1af4", "1041"));
        let r = run(&[m.clone()], &[other_kernel]);
        assert_eq!(r.state, CompatibilityState::Untested);
    }

    #[test]
    fn hcd_record_needs_exact_driver_version_and_device() {
        let m = manifest("placeholder-driver", "1.0.0");
        let mut other_version = record(&m, TestResult::Passed);
        other_version.tests[0].driver_version = "1.0.1".into();
        let r = run(&[m.clone()], &[other_version]);
        assert_eq!(r.state, CompatibilityState::Untested);

        let other_device = record_full(&m, TestResult::Passed, "6.5.0", pci_id("8086", "1234"));
        let r = run(&[m.clone()], &[other_device]);
        assert_eq!(r.state, CompatibilityState::Untested);
    }

    #[test]
    fn detected_driver_missing_when_no_candidate() {
        let m = manifest("placeholder-driver", "1.0.0");
        let r = run(&[], &[]);
        assert_eq!(r.state, CompatibilityState::DetectedDriverMissing);
        assert!(!r.installable);
        assert!(r.reasons[0].code == "no_matching_driver");

        // Wrong device.
        let other = device_with(pci_id("8086", "1234"));
        let r = run_with(&os(), &other, &[m.clone()], &[record(&m, TestResult::Passed)], &[], &policy());
        assert_eq!(r.state, CompatibilityState::DetectedDriverMissing);
    }

    fn device_with(id: HardwareId) -> DeviceDescriptor {
        DeviceDescriptor {
            device_id: "placeholder-device-2".into(),
            hardware_ids: vec![id],
        }
    }

    #[test]
    fn filters_by_os_kernel_arch_and_abi() {
        let m = manifest("placeholder-driver", "1.0.0");
        let passed = record(&m, TestResult::Passed);

        let mut wrong_os = os();
        wrong_os.os_id = "other-os".into();
        assert_eq!(
            run_with(&wrong_os, &device(), &[m.clone()], &[passed.clone()], &[], &policy()).state,
            CompatibilityState::DetectedDriverMissing
        );

        let mut wrong_family = os();
        wrong_family.kernel_family = "other-kernel".into();
        assert_eq!(
            run_with(&wrong_family, &device(), &[m.clone()], &[passed.clone()], &[], &policy()).state,
            CompatibilityState::DetectedDriverMissing
        );

        let mut wrong_arch = os();
        wrong_arch.architecture = Architecture::Aarch64;
        assert_eq!(
            run_with(&wrong_arch, &device(), &[m.clone()], &[passed.clone()], &[], &policy()).state,
            CompatibilityState::DetectedDriverMissing
        );

        let mut wrong_abi = os();
        wrong_abi.abi = "other-abi".into();
        assert_eq!(
            run_with(&wrong_abi, &device(), &[m.clone()], &[passed.clone()], &[], &policy()).state,
            CompatibilityState::DetectedDriverMissing
        );

        let mut new_kernel = os();
        new_kernel.kernel_version = "7.0.0".into();
        assert_eq!(
            run_with(&new_kernel, &device(), &[m.clone()], &[passed.clone()], &[], &policy()).state,
            CompatibilityState::DetectedDriverMissing
        );

        let mut old_kernel = os();
        old_kernel.kernel_version = "5.15.0".into();
        assert_eq!(
            run_with(&old_kernel, &device(), &[m.clone()], &[passed], &[], &policy()).state,
            CompatibilityState::DetectedDriverMissing
        );
    }

    #[test]
    fn secure_boot_blocks_unsigned_driver() {
        let m = unsigned(manifest("placeholder-driver", "1.0.0"));
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::BlockedByFirmwareOrPlatform);
        assert!(!r.installable);
        assert!(r.reasons.iter().any(|x| x.code == "secure_boot_unsigned_driver"));
    }

    #[test]
    fn signature_gate_blocks_untrusted_key() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.signature.key_id = Some("unknown-key".into());
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::BlockedByFirmwareOrPlatform);
        assert!(r.reasons.iter().any(|x| x.code == "signature_not_trusted"));
    }

    #[test]
    fn unsigned_driver_allowed_without_gate() {
        let m = unsigned(manifest("placeholder-driver", "1.0.0"));
        let r = run_with(&os(), &device(), &[m.clone()], &[record(&m, TestResult::Passed)], &[], &no_gate());
        assert_eq!(r.state, CompatibilityState::Supported);

        let r = run_with(&os(), &device(), &[m.clone()], &[], &[], &no_gate());
        assert_eq!(r.state, CompatibilityState::Untested);
    }

    #[test]
    fn hcd_failed_or_unsupported_means_unsupported() {
        let m = manifest("placeholder-driver", "1.0.0");
        for result in [TestResult::Failed, TestResult::Unsupported] {
            let r = run(&[m.clone()], &[record(&m, result)]);
            assert_eq!(r.state, CompatibilityState::Unsupported, "result {:?}", result);
            assert!(!r.installable);
        }
    }

    #[test]
    fn hcd_blocked_means_blocked() {
        let m = manifest("placeholder-driver", "1.0.0");
        let r = run(&[m.clone()], &[record(&m, TestResult::Blocked)]);
        assert_eq!(r.state, CompatibilityState::BlockedByFirmwareOrPlatform);
        assert!(r.reasons.iter().any(|x| x.code == "hcd_test_blocked"));
    }

    #[test]
    fn firmware_required_until_present_or_bundled() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.firmware = vec![FirmwareRequirement {
            name: "placeholder-firmware.bin".into(),
            required: true,
            bundled: false,
            version_min: None,
            license: None,
        }];
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::FirmwareRequired);
        assert!(!r.installable);

        let r = run_with(
            &os(),
            &device(),
            &[m.clone()],
            &[record(&m, TestResult::Passed)],
            &["placeholder-firmware.bin".into()],
            &policy(),
        );
        assert_eq!(r.state, CompatibilityState::Supported);

        let mut bundled = m.clone();
        bundled.firmware[0].bundled = true;
        let r = run(&[bundled.clone()], &[record(&bundled, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::Supported);

        let mut optional = m.clone();
        optional.firmware[0].required = false;
        let r = run(&[optional.clone()], &[record(&optional, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::Supported);
    }

    #[test]
    fn proprietary_driver_state() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.license.redistributable = false;
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::ProprietaryDriverRequired);
        assert!(r.installable);
        assert!(r.tested);
    }

    #[test]
    fn limitations_produce_supported_with_limitations() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.limitations = vec![Limitation {
            code: "no_runtime_pm".into(),
            description: "Suspend is not supported on this device.".into(),
            applies_to: None,
        }];
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::SupportedWithLimitations);
        assert!(r.installable);
        assert!(r.reasons.iter().any(|x| x.code == "limitations_apply"));

        // A limitation for another device does not apply here.
        let mut other = m.clone();
        other.limitations[0].applies_to = Some(pci_id("8086", "1234"));
        let r = run(&[other.clone()], &[record(&other, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::Supported);

        // A limitation for this device applies.
        let mut same = m;
        same.limitations[0].applies_to = Some(pci_id("1af4", "1041"));
        let r = run(&[same.clone()], &[record(&same, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::SupportedWithLimitations);
    }

    #[test]
    fn precedence_blocked_beats_unsupported() {
        let m = unsigned(manifest("placeholder-driver", "1.0.0"));
        let r = run(&[m.clone()], &[record(&m, TestResult::Failed)]);
        assert_eq!(r.state, CompatibilityState::BlockedByFirmwareOrPlatform);
    }

    #[test]
    fn precedence_unsupported_beats_firmware() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.firmware = vec![FirmwareRequirement {
            name: "placeholder-firmware.bin".into(),
            required: true,
            bundled: false,
            version_min: None,
            license: None,
        }];
        let r = run(&[m.clone()], &[record(&m, TestResult::Failed)]);
        assert_eq!(r.state, CompatibilityState::Unsupported);
    }

    #[test]
    fn precedence_firmware_beats_proprietary() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.license.redistributable = false;
        m.firmware = vec![FirmwareRequirement {
            name: "placeholder-firmware.bin".into(),
            required: true,
            bundled: false,
            version_min: None,
            license: None,
        }];
        let r = run(&[m.clone()], &[record(&m, TestResult::Passed)]);
        assert_eq!(r.state, CompatibilityState::FirmwareRequired);
    }

    #[test]
    fn precedence_proprietary_beats_untested() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.license.redistributable = false;
        let r = run(&[m.clone()], &[]);
        assert_eq!(r.state, CompatibilityState::ProprietaryDriverRequired);
        assert!(!r.tested);
    }

    #[test]
    fn precedence_untested_beats_limitations() {
        let mut m = manifest("placeholder-driver", "1.0.0");
        m.limitations = vec![Limitation {
            code: "no_runtime_pm".into(),
            description: "Suspend is not supported on this device.".into(),
            applies_to: None,
        }];
        let r = run(&[m.clone()], &[]);
        assert_eq!(r.state, CompatibilityState::Untested);
    }

    #[test]
    fn tie_break_newest_version_then_driver_id() {
        let old = manifest("placeholder-driver-z", "1.0.0");
        let new_a = manifest("placeholder-driver-a", "1.2.0");
        let new_b = manifest("placeholder-driver-b", "1.2.0");
        let records = vec![
            record(&old, TestResult::Passed),
            record(&new_a, TestResult::Passed),
            record(&new_b, TestResult::Passed),
        ];
        let r = run(&[old.clone(), new_b.clone(), new_a.clone()], &records);
        assert_eq!(r.state, CompatibilityState::Supported);
        assert_eq!(r.driver_id.as_deref(), Some("placeholder-driver-a"));
        assert_eq!(r.driver_version.as_deref(), Some("1.2.0"));
    }

    #[test]
    fn more_specific_rule_wins_over_newer_version() {
        let mut generic = manifest("placeholder-driver-generic", "9.0.0");
        generic.hardware_ids = vec![serde_json::from_str(r#"{"bus":"pci","class":"0200"}"#).unwrap()];
        let observed_id: HardwareId = serde_json::from_str(
            r#"{"bus":"pci","vendor":"1af4","device":"1041","class":"0200"}"#,
        )
        .unwrap();
        let observed_device = device_with(observed_id.clone());
        let specific = manifest("placeholder-driver-specific", "1.0.0");
        let records = vec![
            record_full(&generic, TestResult::Passed, "6.5.0", observed_id.clone()),
            record_full(&specific, TestResult::Passed, "6.5.0", observed_id),
        ];
        let r = run_with(
            &os(),
            &observed_device,
            &[generic, specific.clone()],
            &records,
            &[],
            &policy(),
        );
        assert_eq!(r.state, CompatibilityState::Supported);
        assert_eq!(r.driver_id.as_deref(), Some("placeholder-driver-specific"));
        assert_eq!(r.specificity, Some(2));
    }

    #[test]
    fn trusted_candidate_wins_over_blocked_candidate_at_same_specificity() {
        let blocked_m = unsigned(manifest("placeholder-driver-a", "1.0.0"));
        let good_m = manifest("placeholder-driver-b", "1.0.0");
        let r = run(
            &[blocked_m.clone(), good_m.clone()],
            &[record(&good_m, TestResult::Passed)],
        );
        assert_eq!(r.state, CompatibilityState::Supported);
        assert_eq!(r.driver_id.as_deref(), Some("placeholder-driver-b"));
    }

    #[test]
    fn invalid_inputs_fail_closed() {
        let m = manifest("placeholder-driver", "1.0.0");
        let mut bad = m.clone();
        bad.schema_version = 99;
        let err = resolve(&os(), &device(), &[bad], &[], &[], &policy()).unwrap_err();
        assert!(matches!(err, ResolveError::InvalidManifest(0, _)));

        let bad_device = DeviceDescriptor {
            device_id: "placeholder-device-1".into(),
            hardware_ids: vec![],
        };
        assert!(matches!(
            resolve(&os(), &bad_device, &[m], &[], &[], &policy()).unwrap_err(),
            ResolveError::InvalidDevice(_)
        ));
    }
}
