#![no_std]

extern crate alloc;

mod callbacks;
mod path_utils;
mod security;
mod state;

use alloc::vec::Vec;
use callbacks::{pre_create_callback, pre_set_info_callback};
use core::alloc::{GlobalAlloc, Layout};
use core::mem::zeroed;
use core::ptr::{addr_of_mut, null_mut};
use state::{
    cleanup_global_state, init_global_state, update_protected_paths, ProtectedPath, GLOBAL_STATE,
};
use wdk_sys::ntddk::*;
use wdk_sys::*;

// NonPagedPoolNx = 512 (из wdm.h)
const NON_PAGED_POOL_NX: POOL_TYPE = 512;
const IRP_MJ_OPERATION_END_VAL: u8 = 0x80;

struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(1) as u64;
        ExAllocatePoolWithTag(NON_PAGED_POOL_NX, size, u32::from_le_bytes(*b"FsPr")) as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if !ptr.is_null() {
            ExFreePoolWithTag(ptr as *mut core::ffi::c_void, u32::from_le_bytes(*b"FsPr"));
        }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: KernelAllocator = KernelAllocator;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[inline(always)]
unsafe fn initialize_object_attributes(
    p: *mut OBJECT_ATTRIBUTES,
    n: *mut UNICODE_STRING,
    a: u32,
    r: HANDLE,
    s: PSECURITY_DESCRIPTOR,
) {
    (*p).Length = core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32;
    (*p).RootDirectory = r;
    (*p).Attributes = a;
    (*p).ObjectName = n;
    (*p).SecurityDescriptor = s;
    (*p).SecurityQualityOfService = null_mut();
}

const OPERATION_REGISTRATION: [FLT_OPERATION_REGISTRATION; 3] = [
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_CREATE as u8,
        Flags: 0,
        PreOperation: Some(pre_create_callback),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_SET_INFORMATION as u8,
        Flags: 0,
        PreOperation: Some(pre_set_info_callback),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_OPERATION_END_VAL,
        Flags: 0,
        PreOperation: None,
        PostOperation: None,
        Reserved1: null_mut(),
    },
];

const CONTEXT_REGISTRATION: [FLT_CONTEXT_REGISTRATION; 1] = [FLT_CONTEXT_REGISTRATION {
    ContextType: FLT_CONTEXT_END as u16,
    Flags: 0,
    ContextCleanupCallback: None,
    Size: 0,
    PoolTag: 0,
    ContextAllocateCallback: None,
    ContextFreeCallback: None,
    Reserved1: null_mut(),
}];

#[export_name = "DriverEntry"]
pub unsafe extern "system" fn driver_entry(
    driver_object: PDRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    let mut status = init_global_state();
    if !NT_SUCCESS(status) {
        return status;
    }

    load_config_from_file();

    let registration = FLT_REGISTRATION {
        Size: core::mem::size_of::<FLT_REGISTRATION>() as u16,
        Version: FLT_REGISTRATION_VERSION as u16,
        Flags: 0,
        ContextRegistration: CONTEXT_REGISTRATION.as_ptr(),
        OperationRegistration: OPERATION_REGISTRATION.as_ptr(),
        FilterUnloadCallback: Some(filter_unload),
        InstanceSetupCallback: None,
        InstanceQueryTeardownCallback: None,
        InstanceTeardownStartCallback: None,
        InstanceTeardownCompleteCallback: None,
        GenerateFileNameCallback: None,
        NormalizeNameComponentCallback: None,
        NormalizeContextCleanupCallback: None,
        TransactionNotificationCallback: None,
        NormalizeNameComponentExCallback: None,
        SectionNotificationCallback: None,
    };

    status = FltRegisterFilter(
        driver_object,
        &registration,
        addr_of_mut!(GLOBAL_STATE.filter_handle),
    );
    if !NT_SUCCESS(status) {
        cleanup_global_state();
        return status;
    }

    status = setup_communication_port();
    if !NT_SUCCESS(status) {
        FltUnregisterFilter(GLOBAL_STATE.filter_handle);
        cleanup_global_state();
        return status;
    }

    status = FltStartFiltering(GLOBAL_STATE.filter_handle);
    if !NT_SUCCESS(status) {
        FltCloseCommunicationPort(GLOBAL_STATE.server_port);
        FltUnregisterFilter(GLOBAL_STATE.filter_handle);
        cleanup_global_state();
        return status;
    }

    STATUS_SUCCESS
}

unsafe extern "C" fn filter_unload(_flags: FLT_FILTER_UNLOAD_FLAGS) -> NTSTATUS {
    if !GLOBAL_STATE.server_port.is_null() {
        FltCloseCommunicationPort(GLOBAL_STATE.server_port);
    }
    if !GLOBAL_STATE.filter_handle.is_null() {
        FltUnregisterFilter(GLOBAL_STATE.filter_handle);
    }
    cleanup_global_state();
    STATUS_SUCCESS
}

/// Вычисляет длину UTF-16 представления строки на этапе компиляции
const fn utf16_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut len = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            i += 1;
            len += 1;
        } else if b < 0xE0 {
            i += 2;
            len += 1;
        } else if b < 0xF0 {
            i += 3;
            len += 1;
        } else {
            i += 4;
            len += 2; // суррогатная пара UTF-16
        }
    }
    len
}

/// Кодирует UTF-8 строку в массив `[u16; N]` на этапе компиляции
const fn encode_utf16_const<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut j = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let (cp, step) = if b0 < 0x80 {
            (b0, 1)
        } else if b0 < 0xE0 {
            let b1 = bytes[i + 1] as u32;
            (((b0 & 0x1F) << 6) | (b1 & 0x3F), 2)
        } else if b0 < 0xF0 {
            let b1 = bytes[i + 1] as u32;
            let b2 = bytes[i + 2] as u32;
            (((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F), 3)
        } else {
            let b1 = bytes[i + 1] as u32;
            let b2 = bytes[i + 2] as u32;
            let b3 = bytes[i + 3] as u32;
            (
                ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F),
                4,
            )
        };

        if cp <= 0xFFFF {
            out[j] = cp as u16;
            j += 1;
        } else {
            let v = cp - 0x10000;
            out[j] = (0xD800 + (v >> 10)) as u16;
            out[j + 1] = (0xDC00 + (v & 0x3FF)) as u16;
            j += 2;
        }
        i += step;
    }
    out
}


/// Удобный макрос для создания UTF-16 массива и UNICODE_STRING в compile-time
macro_rules! utf16 {
    ($s:expr) => {{
        const LEN: usize = utf16_len($s);
        const ARR: [u16; LEN] = encode_utf16_const::<LEN>($s);
        ARR
    }};
}

unsafe fn load_config_from_file() {
    let path_utf16 = utf16!(r"\SystemRoot\System32\drivers\fsprotector.cfg");

    let mut uni_path = UNICODE_STRING {
        Length: (path_utf16.len() * 2) as u16,
        MaximumLength: (path_utf16.len() * 2) as u16,
        Buffer: path_utf16.as_ptr() as *mut u16,
    };

    let mut obj_attr: OBJECT_ATTRIBUTES = zeroed();
    initialize_object_attributes(
        &mut obj_attr,
        &mut uni_path,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        null_mut(),
        null_mut(),
    );

    let mut file_handle: HANDLE = null_mut();
    let mut io_status: IO_STATUS_BLOCK = zeroed();

    let status = ZwCreateFile(
        &mut file_handle,
        GENERIC_READ | SYNCHRONIZE,
        &mut obj_attr,
        &mut io_status,
        null_mut(),
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT,
        null_mut(),
        0,
    );

    if !NT_SUCCESS(status) {
        return;
    }

    let mut raw_buf: Vec<u8> = Vec::with_capacity(65536);
    raw_buf.set_len(65536);

    let read_status = ZwReadFile(
        file_handle,
        null_mut(),
        None,
        null_mut(),
        &mut io_status,
        raw_buf.as_mut_ptr() as *mut core::ffi::c_void,
        65536,
        null_mut(),
        null_mut(),
    );

    ZwClose(file_handle);

    if NT_SUCCESS(read_status) && io_status.Information >= 2 {
        let byte_len = io_status.Information as usize;
        parse_and_apply_utf16_config(&raw_buf[..byte_len]);
    }
}

unsafe fn parse_and_apply_utf16_config(bytes: &[u8]) {
    let mut u16_words: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    let mut chunks = bytes.chunks_exact(2);

    if let Some(first) = chunks.next() {
        let val = u16::from_le_bytes([first[0], first[1]]);
        if val != 0xFEFF {
            u16_words.push(val);
        }
    }

    for chunk in chunks {
        u16_words.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }

    let mut paths = Vec::new();
    for line in u16_words.split(|&c| c == 0x000A || c == 0x000D) {
        if !line.is_empty() && line[0] == b'\\' as u16 {
            paths.push(ProtectedPath::from_utf16_slice(line));
        }
    }

    update_protected_paths(paths);
}

unsafe fn setup_communication_port() -> NTSTATUS {
    let port_name_utf16: [u16; 16] = [
        92, 70, 115, 80, 114, 111, 116, 101, 99, 116, 111, 114, 80, 111, 114, 116,
    ];
    let mut port_name = UNICODE_STRING {
        Length: (port_name_utf16.len() * 2) as u16,
        MaximumLength: (port_name_utf16.len() * 2) as u16,
        Buffer: port_name_utf16.as_ptr() as *mut u16,
    };

    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let status = FltBuildDefaultSecurityDescriptor(&mut sd, FLT_PORT_ALL_ACCESS);
    if !NT_SUCCESS(status) {
        return status;
    }

    let mut obj_attr: OBJECT_ATTRIBUTES = zeroed();
    initialize_object_attributes(
        &mut obj_attr,
        &mut port_name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        null_mut(),
        sd,
    );

    let port_status = FltCreateCommunicationPort(
        GLOBAL_STATE.filter_handle,
        addr_of_mut!(GLOBAL_STATE.server_port),
        &mut obj_attr,
        null_mut(),
        Some(port_connect_notify),
        Some(port_disconnect_notify),
        Some(port_message_notify),
        1,
    );

    FltFreeSecurityDescriptor(sd);
    port_status
}

unsafe extern "C" fn port_connect_notify(
    client_port: PFLT_PORT,
    _server_port_cookie: *mut core::ffi::c_void,
    _connection_context: *mut core::ffi::c_void,
    _size_of_context: u32,
    _connection_port_cookie: *mut *mut core::ffi::c_void,
) -> NTSTATUS {
    GLOBAL_STATE.client_port = client_port;
    STATUS_SUCCESS
}

unsafe extern "C" fn port_disconnect_notify(_connection_cookie: *mut core::ffi::c_void) {
    FltCloseClientPort(
        GLOBAL_STATE.filter_handle,
        addr_of_mut!(GLOBAL_STATE.client_port),
    );
}

unsafe extern "C" fn port_message_notify(
    _port_cookie: *mut core::ffi::c_void,
    input_buffer: *mut core::ffi::c_void,
    input_buffer_length: u32,
    _output_buffer: *mut core::ffi::c_void,
    _output_buffer_length: u32,
    return_output_buffer_length: *mut u32,
) -> NTSTATUS {
    if !return_output_buffer_length.is_null() {
        *return_output_buffer_length = 0;
    }

    if input_buffer.is_null() || input_buffer_length < 2 || input_buffer_length > 65536 {
        return STATUS_INVALID_PARAMETER;
    }

    let len = input_buffer_length as usize;
    let mut kernel_copy: Vec<u8> = Vec::with_capacity(len);
    kernel_copy.set_len(len);

    core::ptr::copy_nonoverlapping(input_buffer as *const u8, kernel_copy.as_mut_ptr(), len);
    parse_and_apply_utf16_config(&kernel_copy);

    STATUS_SUCCESS
}
