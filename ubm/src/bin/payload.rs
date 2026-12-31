//! Test boot file for the UBM OVMF proof.
//!
//! This is a PE32+ `x86_64` EFI application that acts as a stand-in boot file.
//! It is NOT Linux, NOT a kernel and NOT a bootloader. UBM validates it and
//! starts it through LoadImage/StartImage. It prints one marker line and
//! returns control to UBM.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use ubm_core::efi::{Handle, Status, SystemTable, EFI_SUCCESS};
use ubm_core::{log, raw_serial_line};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        raw_serial_line("UBM_PAYLOAD_PANIC");
    }
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "efiapi" fn efi_main(_image: Handle, st: *mut SystemTable) -> Status {
    log!(
        st,
        "UBM_PAYLOAD: EXECUTED test_boot_file=true kernel_started=false"
    );
    EFI_SUCCESS
}
