extern crate alloc;

use alloc::vec::Vec;
use core::mem::zeroed;
use core::ptr::{addr_of_mut, null_mut};
use wdk_sys::ntddk::*;
use wdk_sys::*;

pub struct ProtectedPath {
    pub buffer: Vec<u16>,
    pub is_device_specific: bool,
}

impl ProtectedPath {
    pub fn from_utf16_slice(slice: &[u16]) -> Self {
        let mut buffer = Vec::from(slice);
        // Убираем завершающий слеш, если это не корень "\"
        while buffer.last() == Some(&(b'\\' as u16)) && buffer.len() > 1 {
            buffer.pop();
        }

        // Проверяем, начинается ли путь с "\Device\" (в нижнем/верхнем регистре)
        let device_prefix: [u16; 8] = [
            b'\\' as u16, b'd' as u16, b'e' as u16, b'v' as u16,
            b'i' as u16, b'c' as u16, b'e' as u16, b'\\' as u16,
        ];

        let is_device_specific = if buffer.len() >= device_prefix.len() {
            buffer[..device_prefix.len()].iter().zip(device_prefix.iter()).all(|(&a, &b)| (a as u8).to_ascii_lowercase() == (b as u8))
        } else {
            false
        };

        Self {
            buffer,
            is_device_specific,
        }
    }

    pub fn as_unicode_string(&self) -> UNICODE_STRING {
        UNICODE_STRING {
            Length: (self.buffer.len() * 2) as u16,
            MaximumLength: (self.buffer.len() * 2) as u16,
            Buffer: self.buffer.as_ptr() as *mut u16,
        }
    }
}

pub struct GlobalConfig {
    pub resource: ERESOURCE,
    pub paths: Option<Vec<ProtectedPath>>,
    pub filter_handle: PFLT_FILTER,
    pub server_port: PFLT_PORT,
    pub client_port: PFLT_PORT,
}

pub static mut GLOBAL_STATE: GlobalConfig = GlobalConfig {
    resource: unsafe { zeroed() },
    paths: None,
    filter_handle: null_mut(),
    server_port: null_mut(),
    client_port: null_mut(),
};

pub unsafe fn init_global_state() -> NTSTATUS {
    GLOBAL_STATE.paths = Some(Vec::new());
    ExInitializeResourceLite(addr_of_mut!(GLOBAL_STATE.resource))
}

pub unsafe fn cleanup_global_state() {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(addr_of_mut!(GLOBAL_STATE.resource), TRUE as u8);
    GLOBAL_STATE.paths = None;
    ExReleaseResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
    KeLeaveCriticalRegion();

    ExDeleteResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
}

pub unsafe fn update_protected_paths(new_paths: Vec<ProtectedPath>) {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(addr_of_mut!(GLOBAL_STATE.resource), TRUE as u8);

    GLOBAL_STATE.paths = Some(new_paths);

    ExReleaseResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
    KeLeaveCriticalRegion();
}

pub unsafe fn with_shared_paths<F, R>(f: F) -> R
where
    F: FnOnce(&[ProtectedPath]) -> R,
{
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(addr_of_mut!(GLOBAL_STATE.resource), TRUE as u8);

    let result = match &*(&raw const GLOBAL_STATE.paths) {
        Some(vec) => f(vec.as_slice()),
        None => f(&[]),
    };

    ExReleaseResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
    KeLeaveCriticalRegion();
    result
}
