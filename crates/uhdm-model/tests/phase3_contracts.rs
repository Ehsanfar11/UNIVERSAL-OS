//! Phase 3 integration tests: the OS-neutral contract fixtures and the P3
//! reference environment/hardware configuration.
//!
//! Fixtures use `placeholder-*` identities and are not hardware claims.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use uhdm_model::{
    AdapterErrorCode, Architecture, BootEntry, DriverAdapter, GuestHostContext, GuestProfile,
    HardwareCapture, HostCapabilities, InstallPlan, ModeFeasibility, OsCatalog,
};

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn read_text(relative: &str) -> String {
    fs::read_to_string(repo_path(relative)).unwrap_or_else(|e| panic!("read {relative}: {e}"))
}

fn catalog() -> OsCatalog {
    let text = read_text("config/os-catalog.json");
    let catalog = OsCatalog::parse(&text).unwrap();
    catalog.validate().unwrap();
    catalog
}

#[test]
fn guest_profile_fixture_validates_for_reference_host() {
    let profile: GuestProfile =
        serde_json::from_str(&read_text("fixtures/profiles/placeholder-linux-guest.json")).unwrap();
    let host = GuestHostContext {
        architecture: Architecture::X86_64,
        apple_hardware: false,
        apple_silicon: false,
        running_macos_instances: 0,
        iommu_active: false,
        tested_passthrough_devices: vec![],
    };
    profile.validate(&catalog(), &host).unwrap();
    assert!(profile.passthrough.is_empty());
}

#[test]
fn adapter_plan_fixture_is_valid_and_needs_approval_token() {
    let plan: InstallPlan =
        serde_json::from_str(&read_text("fixtures/adapters/placeholder-install-plan.json"))
            .unwrap();
    plan.validate().unwrap();
    assert!(plan.requires_approval);

    let err = plan.check_apply("  ").unwrap_err();
    assert_eq!(err.code, AdapterErrorCode::ApprovalRequired);
    plan.check_apply("owner-approval-token").unwrap();
}

#[test]
fn discovery_capture_fixture_validates_and_converts_to_devices() {
    let capture: HardwareCapture =
        serde_json::from_str(&read_text("fixtures/discovery/placeholder-mock-capture.json"))
            .unwrap();
    capture.validate().unwrap();
    let devices = capture.device_descriptors();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.device_id == "placeholder-storage"));
    assert!(devices
        .iter()
        .any(|d| d.device_id == "placeholder-touchscreen"));
}

#[test]
fn ubm_entry_fixture_validates_and_unbuilt_os_is_disabled_with_reason() {
    let entry: BootEntry =
        serde_json::from_str(&read_text("fixtures/ubm/placeholder-linux-native-entry.json"))
            .unwrap();

    let built = entry.validate_against_catalog(&catalog(), &HostCapabilities::default(), &["linux"]);
    assert!(built.valid, "reasons: {:?}", built.reasons);
    assert!(built.enabled);

    let not_built = entry.validate_against_catalog(&catalog(), &HostCapabilities::default(), &[]);
    assert!(not_built.valid);
    assert!(!not_built.enabled);
    assert!(not_built
        .reasons
        .iter()
        .any(|r| r.code == "not_implemented_in_this_build"));
}

#[test]
fn not_implemented_adapter_fails_closed_for_windows() {
    let adapter = uhdm_model::NotImplementedAdapter::new("windows-adapter", "windows");
    let err = adapter.discover().unwrap_err();
    assert_eq!(err.code, AdapterErrorCode::NotImplementedInThisBuild);
    assert!(err.message.contains("not implemented in this build"));
}

#[test]
fn reference_environment_keeps_ubuntu_as_an_environment_only() {
    let value: Value =
        serde_json::from_str(&read_text("config/reference-environment.json")).unwrap();
    assert_eq!(value["role"], "development_environment_only");
    assert_eq!(value["core_dependency"], false);
    assert_eq!(value["distribution"]["name"], "Ubuntu");
    assert_eq!(value["distribution"]["version"], "26.04.1 LTS");
    assert_eq!(value["distribution"]["architecture"], "x86_64");
    assert_eq!(value["distribution"]["architecture_alias"], "amd64");
    assert_eq!(
        value["distribution"]["official_repository"],
        "https://git.launchpad.net/ubuntu"
    );
    assert_eq!(
        value["distribution"]["official_website"],
        "https://ubuntu.com/"
    );
    assert_eq!(value["kernel_source"]["os_id"], "linux");
    assert_eq!(
        value["kernel_source"]["source_url"],
        "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git"
    );

    let profiles = value["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 2);
    let by_id = |id: &str| {
        profiles
            .iter()
            .find(|p| p["profile_id"] == id)
            .unwrap_or_else(|| panic!("missing profile {id}"))
    };
    let upstream = by_id("upstream-linux");
    let surface = by_id("linux-surface");
    assert_eq!(upstream["surface_patches_allowed"], false);
    assert!(upstream.get("project_url").is_none());
    assert_eq!(surface["surface_patches_allowed"], true);
    assert_eq!(
        surface["project_url"],
        "https://github.com/linux-surface/linux-surface"
    );
    assert!(value["rules"].as_array().unwrap().len() >= 5);

    // The catalog reference OS stays linux and both mode assessments stay
    // design-ready; Ubuntu does not change the shared contract values.
    let catalog = catalog();
    assert_eq!(catalog.reference_os().unwrap().os_id, "linux");
    let linux = catalog.get("linux").unwrap();
    assert_eq!(linux.modes.native.feasibility, ModeFeasibility::DesignReady);
    assert_eq!(linux.modes.instant.feasibility, ModeFeasibility::DesignReady);
}

#[test]
fn reference_hardware_lists_sixteen_independent_untested_features() {
    let value: Value = serde_json::from_str(&read_text("config/reference-hardware.json")).unwrap();
    assert_eq!(value["device_id"], "surface-book-2");
    assert_eq!(value["status"], "reference_device_untested");
    assert_eq!(value["verification"]["state"], "pending_real_extraction");

    let required: BTreeSet<&str> = value["verification"]["required_before_testing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let expected_required: BTreeSet<&str> = ["dmi", "pci_ids", "usb_ids"].into_iter().collect();
    assert_eq!(required, expected_required);

    let features = value["features"].as_array().unwrap();
    assert_eq!(features.len(), 16);
    let ids: BTreeSet<&str> = features
        .iter()
        .map(|f| f["feature_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 16, "feature ids must be unique");
    let expected: BTreeSet<&str> = [
        "uefi_boot",
        "nvme",
        "intel_gpu",
        "nvidia_gpu",
        "wifi",
        "bluetooth",
        "audio",
        "usb",
        "touchscreen",
        "stylus",
        "touchpad",
        "keyboard",
        "battery_management",
        "sleep_resume",
        "display_detachment",
        "thermal_management",
    ]
    .into_iter()
    .collect();
    assert_eq!(ids, expected);

    let profiles: BTreeSet<&str> = value["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let expected_profiles: BTreeSet<&str> =
        ["upstream-linux", "linux-surface"].into_iter().collect();
    assert_eq!(profiles, expected_profiles);

    let specs = &value["known_specs"];
    assert_eq!(specs["memory_gb"], 16);
    assert_eq!(specs["cpu"], "Intel Core i7");
    let gpus: BTreeSet<&str> = specs["gpu"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(gpus.contains("NVIDIA GeForce GTX 1050"));
    assert!(gpus.contains("Intel Integrated Graphics"));

    // The record is a reference target only. No support claim is allowed.
    assert_eq!(value["claim_rule"].as_str().unwrap().contains("HCD"), true);

    // No real HCD record exists for this device yet.
    let hcd_dir = repo_path("fixtures/hcd");
    for entry in fs::read_dir(hcd_dir).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.contains("surface-book-2"));
    }
}
