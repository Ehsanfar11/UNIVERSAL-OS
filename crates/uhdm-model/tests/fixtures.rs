//! Integration tests: fixtures parse, validate and resolve through the public API.

use std::fs;
use std::path::PathBuf;

use uhdm_model::{
    resolve, Architecture, CompatibilityState, DeviceDescriptor, DriverManifest, HcdRecord,
    HardwareId, OsContext, Policy,
};

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(relative)
}

#[test]
fn fixture_manifest_and_record_parse_and_validate() {
    let manifest_text =
        fs::read_to_string(repo_path("fixtures/drivers/placeholder-net-driver.json")).unwrap();
    let manifest: DriverManifest = serde_json::from_str(&manifest_text).unwrap();
    manifest.validate().unwrap();

    let record_text =
        fs::read_to_string(repo_path("fixtures/hcd/placeholder-laptop-record.json")).unwrap();
    let record: HcdRecord = serde_json::from_str(&record_text).unwrap();
    record.validate().unwrap();
}

#[test]
fn fixture_resolves_to_supported_with_limitations() {
    let manifest: DriverManifest = serde_json::from_str(
        &fs::read_to_string(repo_path("fixtures/drivers/placeholder-net-driver.json")).unwrap(),
    )
    .unwrap();
    let record: HcdRecord = serde_json::from_str(
        &fs::read_to_string(repo_path("fixtures/hcd/placeholder-laptop-record.json")).unwrap(),
    )
    .unwrap();

    let os = OsContext {
        os_id: "placeholder-os".into(),
        kernel_family: "placeholder-kernel".into(),
        kernel_version: "6.5.0".into(),
        architecture: Architecture::X86_64,
        abi: "placeholder-abi".into(),
    };
    let observed: HardwareId =
        serde_json::from_str(r#"{"bus":"pci","vendor":"1af4","device":"1041"}"#).unwrap();
    let device = DeviceDescriptor {
        device_id: "placeholder-net-device".into(),
        hardware_ids: vec![observed],
    };
    let policy = Policy {
        secure_boot: true,
        require_signature: true,
        trusted_key_ids: vec!["example-key-1".into()],
    };

    let resolution = resolve(&os, &device, &[manifest], &[record], &[], &policy).unwrap();
    assert_eq!(resolution.state, CompatibilityState::SupportedWithLimitations);
    assert!(resolution.installable);
    assert!(resolution.tested);
    assert!(resolution
        .reasons
        .iter()
        .any(|r| r.code == "limitations_apply"));
}

#[test]
fn schemas_are_valid_json_with_expected_header() {
    for name in [
        "schemas/driver-package.schema.json",
        "schemas/hcd-record.schema.json",
        "schemas/os-catalog.schema.json",
        "schemas/guest-profile.schema.json",
        "schemas/adapter-contract.schema.json",
        "schemas/hardware-capture.schema.json",
        "schemas/hardware-test-report.schema.json",
        "schemas/ubm-entry.schema.json",
        "schemas/reference-environment.schema.json",
        "schemas/reference-hardware.schema.json",
    ] {
        let text = fs::read_to_string(repo_path(name)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["$schema"], "https://json-schema.org/draft/2020-12/schema");
        assert!(value["$defs"].is_object(), "{name} needs $defs");
        assert!(value["properties"].is_object(), "{name} needs properties");
    }
}
