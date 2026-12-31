//! Raw UEFI bindings needed by the UBM proof application.
//! Only read-only file access, LoadImage, StartImage and ResetSystem are
//! declared. No SetVariable and no file write API exists in this crate.

#![allow(dead_code)]

use core::ffi::c_void;

pub type Status = usize;
pub type Handle = *mut c_void;

pub const EFI_SUCCESS: Status = 0;
/// EFI_SECURITY_VIOLATION: the image failed the firmware signature check.
pub const EFI_SECURITY_VIOLATION: Status = 0x8000_0000_0000_001A;
/// EFI_ACCESS_DENIED: returned by OVMF `LoadImage` when Secure Boot is on and
/// the image is not signed by a key in `db`.
pub const EFI_ACCESS_DENIED: Status = 0x8000_0000_0000_000F;
pub const EFI_RESET_COLD: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: Guid = Guid {
    data1: 0x5B1B31A1,
    data2: 0x9562,
    data3: 0x11d2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: Guid = Guid {
    data1: 0x964e5b22,
    data2: 0x6459,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

/// EFI_TCG2_PROTOCOL (EDK2): used read-only-style to submit TPM 2.0 commands.
pub const EFI_TCG2_PROTOCOL_GUID: Guid = Guid {
    data1: 0x607f766c,
    data2: 0x7455,
    data3: 0x42be,
    data4: [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
};

/// EFI_GLOBAL_VARIABLE: GUID of `SecureBoot` and `SetupMode`.
pub const EFI_GLOBAL_VARIABLE_GUID: Guid = Guid {
    data1: 0x8be4df61,
    data2: 0x93ca,
    data3: 0x11d2,
    data4: [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
};

/// True when firmware rejected an image because of the Secure Boot policy.
pub fn is_security_rejection(status: Status) -> bool {
    status == EFI_SECURITY_VIOLATION || status == EFI_ACCESS_DENIED
}

pub type GetVariableFn = unsafe extern "efiapi" fn(
    *const u16,
    *const Guid,
    *mut u32,
    *mut usize,
    *mut c_void,
) -> Status;

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct SimpleTextOutputProtocol {
    pub reset: *const c_void,
    pub output_string: unsafe extern "efiapi" fn(*mut SimpleTextOutputProtocol, *const u16) -> Status,
    pub test_string: *const c_void,
    pub query_mode: *const c_void,
    pub set_attribute: *const c_void,
    pub clear_screen: *const c_void,
    pub set_cursor_position: *const c_void,
    pub enable_cursor: *const c_void,
    pub mode: *const c_void,
}

#[repr(C)]
pub struct RuntimeServices {
    pub hdr: TableHeader,
    pub get_time: *const c_void,
    pub set_time: *const c_void,
    pub get_wakeup_time: *const c_void,
    pub set_wakeup_time: *const c_void,
    pub set_virtual_address_map: *const c_void,
    pub convert_pointer: *const c_void,
    pub get_variable: GetVariableFn,
    pub get_next_variable_name: *const c_void,
    pub set_variable: *const c_void,
    pub get_next_high_monotonic_count: *const c_void,
    pub reset_system: unsafe extern "efiapi" fn(u32, Status, usize, *const c_void),
}

#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    pub raise_tpl: *const c_void,
    pub restore_tpl: *const c_void,
    pub allocate_pages: *const c_void,
    pub free_pages: *const c_void,
    pub get_memory_map: *const c_void,
    pub allocate_pool: AllocatePoolFn,
    pub free_pool: FreePoolFn,
    pub create_event: *const c_void,
    pub set_timer: *const c_void,
    pub wait_for_event: *const c_void,
    pub signal_event: *const c_void,
    pub close_event: *const c_void,
    pub check_event: *const c_void,
    pub install_protocol_interface: *const c_void,
    pub reinstall_protocol_interface: *const c_void,
    pub uninstall_protocol_interface: *const c_void,
    pub handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    pub reserved: *const c_void,
    pub register_protocol_notify: *const c_void,
    pub locate_handle: *const c_void,
    pub locate_device_path: *const c_void,
    pub install_configuration_table: *const c_void,
    pub load_image: unsafe extern "efiapi" fn(
        u32,
        Handle,
        *const c_void,
        *const u8,
        usize,
        *mut Handle,
    ) -> Status,
    pub start_image:
        unsafe extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> Status,
    pub exit: *const c_void,
    pub unload_image: *const c_void,
    pub exit_boot_services: *const c_void,
    pub get_next_monotonic_count: *const c_void,
    pub stall: *const c_void,
    pub set_watchdog_timer: *const c_void,
    pub connect_controller: *const c_void,
    pub disconnect_controller: *const c_void,
    pub open_protocol: *const c_void,
    pub close_protocol: *const c_void,
    pub open_protocol_information: *const c_void,
    pub protocols_per_handle: *const c_void,
    pub locate_handle_buffer: *const c_void,
    pub locate_protocol:
        unsafe extern "efiapi" fn(*const Guid, *const c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub con_in: *mut c_void,
    pub console_out_handle: Handle,
    pub con_out: *mut SimpleTextOutputProtocol,
    pub standard_error_handle: Handle,
    pub std_err: *mut SimpleTextOutputProtocol,
    pub runtime_services: *mut RuntimeServices,
    pub boot_services: *mut BootServices,
    pub num_table_entries: usize,
    pub config_table: *mut c_void,
}

#[repr(C)]
pub struct LoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: Handle,
    pub system_table: *mut SystemTable,
    pub device_handle: Handle,
    pub file_path: *const c_void,
    pub reserved: *const c_void,
    pub load_options_size: u32,
    pub load_options: *mut c_void,
    pub image_base: *mut c_void,
    pub image_size: u64,
    pub image_code_type: u32,
    pub image_data_type: u32,
    pub unload: *const c_void,
}

#[repr(C)]
pub struct SimpleFileSystemProtocol {
    pub revision: u64,
    pub open_volume:
        unsafe extern "efiapi" fn(*mut SimpleFileSystemProtocol, *mut *mut FileProtocol) -> Status,
}

#[repr(C)]
pub struct FileProtocol {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(
        *mut FileProtocol,
        *mut *mut FileProtocol,
        *const u16,
        u64,
        u64,
    ) -> Status,
    pub close: unsafe extern "efiapi" fn(*mut FileProtocol) -> Status,
    pub delete: *const c_void,
    pub read: unsafe extern "efiapi" fn(*mut FileProtocol, *mut usize, *mut u8) -> Status,
    pub write: *const c_void,
    pub get_position: *const c_void,
    pub set_position: *const c_void,
    pub get_info:
        unsafe extern "efiapi" fn(*mut FileProtocol, *const Guid, *mut usize, *mut c_void) -> Status,
    pub set_info: *const c_void,
    pub flush: *const c_void,
}

pub const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;

/// EFI_FILE_INFO_ID: {09576e92-6d3f-11d2-8e39-00a0c969723b}.
pub const EFI_FILE_INFO_ID: Guid = Guid {
    data1: 0x09576e92,
    data2: 0x6d3f,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

/// EFI_LOADER_DATA pool type.
pub const EFI_LOADER_DATA: u32 = 2;

/// EFI_DEVICE_PATH_PROTOCOL node header (packed 4-byte header).
pub const END_DEVICE_PATH_TYPE: u8 = 0x7f;
pub const MEDIA_DEVICE_PATH: u8 = 0x04;
pub const MEDIA_FILEPATH_DP: u8 = 0x04;

pub type AllocatePoolFn =
    unsafe extern "efiapi" fn(u32, usize, *mut *mut c_void) -> Status;
pub type FreePoolFn = unsafe extern "efiapi" fn(*mut c_void) -> Status;
