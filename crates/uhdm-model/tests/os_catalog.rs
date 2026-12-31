//! Integration tests for the official OS catalog and UHDM resolution on all
//! four OS identities.
//!
//! Test manifests and HCD records below are in-memory test data only. They
//! are not driver packages, not hardware tests and not compatibility claims.

use std::fs;
use std::path::PathBuf;

use uhdm_model::os::{OsCatalog, OFFICIAL_OS_IDS};
use uhdm_model::{
    resolve, Architecture, CompatibilityState, DeviceDescriptor, DriverManifest, DriverTarget,
    HcdOs, HcdRecord, HcdTest, HardwareId, License, OsContext, PciId, PlatformProfile, Policy,
    Provenance, ProvenanceType, Signature, SignatureScheme, Tester, ModeFeasibility,
    SourceAvailability,
};

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(relative)
}

fn catalog() -> OsCatalog {
    let text = fs::read_to_string(repo_path("config/os-catalog.json")).unwrap();
    let catalog = OsCatalog::parse(&text).unwrap();
    catalog.validate().unwrap();
    catalog
}

#[test]
fn official_catalog_has_the_four_identified_oses() {
    let c = catalog();
    let ids: Vec<&str> = c.os.iter().map(|e| e.os_id.as_str()).collect();
    assert_eq!(ids, OFFICIAL_OS_IDS);

    let android = c.get("android").unwrap();
    assert_eq!(android.kernel_family, "android-common");
    assert_eq!(android.abi, "bionic");
    assert_eq!(android.source.availability, SourceAvailability::OpenSource);

    let windows = c.get("windows").unwrap();
    assert_eq!(windows.kernel_family, "windows-nt");
    assert_eq!(windows.abi, "win32");
    assert_eq!(windows.source.availability, SourceAvailability::ClosedSource);

    let linux = c.get("linux").unwrap();
    assert_eq!(linux.kernel_family, "linux");
    assert_eq!(linux.abi, "linux");
    assert_eq!(linux.source.availability, SourceAvailability::OpenSource);

    let macos = c.get("macos").unwrap();
    assert_eq!(macos.kernel_family, "xnu");
    assert_eq!(macos.abi, "darwin");
    assert_eq!(macos.source.availability, SourceAvailability::PartialSource);

    // macOS is blocked on non-Apple hardware in both modes.
    assert!(macos.modes.native.blocked_on.contains(&"non-apple-hardware".to_string()));
    assert!(macos.modes.instant.blocked_on.contains(&"non-apple-hardware".to_string()));
    // Android needs a port for Native Mode; Linux is design-ready for both.
    assert_eq!(android.modes.native.feasibility, ModeFeasibility::RequiresPort);
    assert_eq!(linux.modes.native.feasibility, ModeFeasibility::DesignReady);
    assert_eq!(linux.modes.instant.feasibility, ModeFeasibility::DesignReady);

    // Linux is the first operational development target (ADR-014).
    assert_eq!(c.reference_os().unwrap().os_id, "linux");
    assert_eq!(c.development_order.len(), 4);
}

fn hardware_id() -> HardwareId {
    HardwareId::Pci(PciId {
        vendor: Some("1af4".into()),
        device: Some("1041".into()),
        subsystem_vendor: None,
        subsystem_device: None,
        class: None,
    })
}

fn context_for(os_id: &str) -> OsContext {
    let c = catalog();
    let entry = c.get(os_id).unwrap();
    OsContext {
        os_id: entry.os_id.clone(),
        kernel_family: entry.kernel_family.clone(),
        kernel_version: entry.kernel_version_example.clone(),
        architecture: *entry.architectures.first().unwrap(),
        abi: entry.abi.clone(),
    }
}

/// In-memory test manifest for one OS. Not a real driver package.
fn test_manifest(os: &OsContext, kernel_versions: &str) -> DriverManifest {
    DriverManifest {
        schema_version: 1,
        driver_id: format!("test-{}-driver", os.os_id),
        version: "1.0.0".into(),
        target: DriverTarget {
            os_id: os.os_id.clone(),
            kernel_family: os.kernel_family.clone(),
            abi: os.abi.clone(),
            architectures: vec![os.architecture],
            kernel_versions: vec![kernel_versions.into()],
        },
        hardware_ids: vec![hardware_id()],
        dependencies: vec![],
        firmware: vec![],
        license: License {
            spdx: "MIT".into(),
            provenance: Provenance {
                kind: ProvenanceType::Upstream,
                source: "in-memory resolver test".into(),
            },
            redistributable: true,
        },
        signature: Signature {
            scheme: SignatureScheme::Ed25519,
            key_id: Some("test-key".into()),
            value: Some("AAAA".into()),
        },
        limitations: vec![],
        artifacts: vec![],
    }
}

/// In-memory HCD test record for one OS. Not a hardware test.
fn test_record(os: &OsContext, manifest: &DriverManifest) -> HcdRecord {
    HcdRecord {
        schema_version: 1,
        record_id: "test-record".into(),
        tested_at: "2026-12-28T10:00:00Z".into(),
        tester: Tester {
            name: "test".into(),
            signer_id: "test-signer".into(),
        },
        platform: PlatformProfile {
            manufacturer: "test-maker".into(),
            model: "test-model".into(),
            cpu: "test-cpu".into(),
            chipset: "test-chipset".into(),
            bios_version: "0.0.0".into(),
            gpu: vec![],
            storage: vec![],
            network: vec![],
            audio: vec![],
            touchscreen: vec![],
            touchpad: vec![],
            stylus: vec![],
            firmware: vec![],
        },
        os: HcdOs {
            os_id: os.os_id.clone(),
            kernel_family: os.kernel_family.clone(),
            kernel_version: os.kernel_version.clone(),
        },
        tests: vec![HcdTest {
            driver_id: manifest.driver_id.clone(),
            driver_version: manifest.version.clone(),
            hardware_id: hardware_id(),
            result: uhdm_model::TestResult::Passed,
            notes: None,
            limitations_observed: vec![],
        }],
    }
}

fn policy() -> Policy {
    Policy {
        secure_boot: true,
        require_signature: true,
        trusted_key_ids: vec!["test-key".into()],
    }
}

fn resolve_for(os: &OsContext, manifest: &DriverManifest, record: &HcdRecord) -> CompatibilityState {
    let device = DeviceDescriptor {
        device_id: "test-device".into(),
        hardware_ids: vec![hardware_id()],
    };
    resolve(os, &device, &[manifest.clone()], &[record.clone()], &[], &policy())
        .unwrap()
        .state
}

#[test]
fn resolver_works_for_each_official_os_context() {
    let ranges = [
        ("android", ">= 5.15.0, < 7.0.0"),
        ("windows", ">= 10.0.0, < 11.0.0"),
        ("linux", ">= 6.0.0, < 7.0.0"),
        ("macos", ">= 23.0.0, < 26.0.0"),
    ];
    for (os_id, range) in ranges {
        let os = context_for(os_id);
        let m = test_manifest(&os, range);
        let r = test_record(&os, &m);
        assert_eq!(
            resolve_for(&os, &m, &r),
            CompatibilityState::Supported,
            "resolver test data should resolve for {os_id}"
        );
    }
}

#[test]
fn android_and_linux_are_separate_os_contexts() {
    let linux = context_for("linux");
    let android = context_for("android");

    // A Linux driver manifest does not match an Android context, and the
    // reverse. Same kernel lineage does not make drivers interchangeable.
    let linux_manifest = test_manifest(&linux, ">= 6.0.0, < 7.0.0");
    let linux_record = test_record(&linux, &linux_manifest);
    assert_eq!(
        resolve_for(&android, &linux_manifest, &linux_record),
        CompatibilityState::DetectedDriverMissing
    );

    let android_manifest = test_manifest(&android, ">= 5.15.0, < 7.0.0");
    let android_record = test_record(&android, &android_manifest);
    assert_eq!(
        resolve_for(&linux, &android_manifest, &android_record),
        CompatibilityState::DetectedDriverMissing
    );
}

#[test]
fn windows_and_macos_manifest_do_not_match_other_oses() {
    let windows = context_for("windows");
    let macos = context_for("macos");
    let linux = context_for("linux");

    let win_manifest = test_manifest(&windows, ">= 10.0.0, < 11.0.0");
    let win_record = test_record(&windows, &win_manifest);
    assert_eq!(
        resolve_for(&linux, &win_manifest, &win_record),
        CompatibilityState::DetectedDriverMissing
    );

    let mac_manifest = test_manifest(&macos, ">= 23.0.0, < 26.0.0");
    let mac_record = test_record(&macos, &mac_manifest);
    assert_eq!(
        resolve_for(&linux, &mac_manifest, &mac_record),
        CompatibilityState::DetectedDriverMissing
    );
}

#[test]
fn wrong_architecture_for_os_is_driver_missing() {
    let linux = OsContext {
        os_id: "linux".into(),
        kernel_family: "linux".into(),
        kernel_version: "6.12.0".into(),
        architecture: Architecture::Aarch64,
        abi: "linux".into(),
    };
    let manifest = test_manifest(&linux, ">= 6.0.0, < 7.0.0");
    let record = test_record(&linux, &manifest);
    let other_arch = OsContext {
        architecture: Architecture::X86_64,
        ..linux.clone()
    };
    assert_eq!(
        resolve_for(&other_arch, &manifest, &record),
        CompatibilityState::DetectedDriverMissing
    );
}
