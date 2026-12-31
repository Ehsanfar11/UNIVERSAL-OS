//! # uhdm-model
//!
//! Data model for the Universal Hardware & Driver Manager (UHDM):
//! hardware identifiers and match rules, driver package metadata, HCD test
//! records, and the compatibility-state resolver.
//!
//! Phase 3 adds the OS-neutral contracts: guest profile, driver adapter,
//! hardware discovery capture and UBM boot entries.
//!
//! Design rules:
//! - The four official OS identities live in the OS catalog
//!   (`config/os-catalog.json`, `os::OsCatalog`). No other OS is accepted.
//! - Every parser fails closed on invalid input.
//! - `resolve` is a pure function and returns one of the eight states.
//! - No state claims support without an exact HCD test record.
//! - Shared contract types are keyed by `os_id`; no OS is a default.
//!
//! Specifications: `docs/phase-1/uhdm-data-model.md`,
//! `docs/phase-2/uhdm-integration-plan.md` and `docs/phase-3/`.

pub mod adapter;
pub mod discovery;
pub mod error;
pub mod guest_profile;
pub mod hcd;
pub mod ids;
pub mod manifest;
pub mod os;
pub mod resolve;
pub mod ubm;
pub mod version;

pub use adapter::{
    require_approval_token, AdapterError, AdapterErrorCode, DriverAdapter, InstallPlan,
    InstallResult, InstalledDriver, NotImplementedAdapter, PackageCheck, PackageIssue, PlanStep,
    RollbackResult,
};
pub use discovery::{
    CaptureKind, DeviceClass, HardwareCapture, ObservedDevice, PlatformInfo,
};
pub use error::ModelError;
pub use guest_profile::{
    DiskBus, GuestBackend, GuestDisk, GuestDisplay, GuestFirmware, GuestHostContext, GuestInput,
    GuestNetwork, GuestProfile, NetworkModel,
};
pub use os::{
    ModeAssessment, ModeFeasibility, OsCatalog, OsEntry, OsModes, OsSource, SourceAvailability,
    OFFICIAL_OS_IDS,
};
pub use hcd::{HcdOs, HcdRecord, HcdTest, PlatformProfile, TestResult, Tester};
pub use ids::{AcpiId, HardwareId, PciId, PlatformId, Ps2Id, UsbId};
pub use manifest::{
    Architecture, Artifact, Dependency, DriverManifest, DriverTarget, FirmwareRequirement, License,
    Limitation, Provenance, ProvenanceType, Signature, SignatureScheme,
};
pub use resolve::{
    resolve, CompatibilityState, DeviceDescriptor, OsContext, Policy, Reason, Resolution,
    ResolveError,
};
pub use ubm::{
    BootEntry, BootMode, BootStrategy, HostCapabilities, ValidationReason, ValidationReport,
};
