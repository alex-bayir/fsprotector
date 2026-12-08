extern crate alloc;

use crate::security::BinarySid;
use alloc::vec::Vec;
use core::mem::zeroed;
use core::ptr::{addr_of_mut, null_mut};
use wdk_sys::ntddk::*;
use wdk_sys::*;

pub struct ProtectedRule {
    pub buffer: Vec<u16>,
    pub is_device_specific: bool,
    pub has_wildcard: bool,
    pub hide: bool,
    pub deny: bool,
    pub allow: Vec<BinarySid>,
}

impl ProtectedRule {
    pub fn new(path: &str, hide: bool, deny: bool, allow: Vec<BinarySid>) -> Option<Self> {
        let trimmed = path.trim();
        if !trimmed.starts_with('\\') {
            return None;
        }

        let mut buffer: Vec<u16> = trimmed.encode_utf16().collect();
        while buffer.last() == Some(&(b'\\' as u16)) && buffer.len() > 1 {
            buffer.pop();
        }

        let has_wildcard = buffer.iter().any(|&c| c == b'*' as u16 || c == b'?' as u16);

        let device_prefix: [u16; 8] = [
            b'\\' as u16,
            b'd' as u16,
            b'e' as u16,
            b'v' as u16,
            b'i' as u16,
            b'c' as u16,
            b'e' as u16,
            b'\\' as u16,
        ];

        let is_device_specific = if buffer.len() >= device_prefix.len() {
            buffer[..device_prefix.len()]
                .iter()
                .zip(device_prefix.iter())
                .all(|(&a, &b)| (a as u8).to_ascii_lowercase() == (b as u8))
        } else {
            false
        };

        if has_wildcard {
            for ch in buffer.iter_mut() {
                if *ch >= b'a' as u16 && *ch <= b'z' as u16 {
                    *ch -= 32;
                } else {
                    *ch = unsafe { RtlUpcaseUnicodeChar(*ch) };
                }
            }
        }

        Some(Self {
            buffer,
            is_device_specific,
            has_wildcard,
            hide,
            deny,
            allow,
        })
    }

    pub fn as_unicode_string(&self) -> UNICODE_STRING {
        UNICODE_STRING {
            Length: (self.buffer.len() * 2) as u16,
            MaximumLength: (self.buffer.len() * 2) as u16,
            Buffer: self.buffer.as_ptr() as *mut u16,
        }
    }
}

pub struct ParsedConfig {
    pub bypass: Vec<BinarySid>,
    pub rules: Vec<ProtectedRule>,
}

pub struct GlobalConfig {
    pub resource: ERESOURCE,
    pub config: Option<ParsedConfig>,
    pub filter_handle: PFLT_FILTER,
    pub server_port: PFLT_PORT,
    pub client_port: PFLT_PORT,
}

pub static mut GLOBAL_STATE: GlobalConfig = GlobalConfig {
    resource: unsafe { zeroed() },
    config: None,
    filter_handle: null_mut(),
    server_port: null_mut(),
    client_port: null_mut(),
};

pub unsafe fn init_global_state() -> NTSTATUS {
    GLOBAL_STATE.config = Some(ParsedConfig {
        bypass: Vec::new(),
        rules: Vec::new(),
    });
    ExInitializeResourceLite(addr_of_mut!(GLOBAL_STATE.resource))
}

pub unsafe fn cleanup_global_state() {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(addr_of_mut!(GLOBAL_STATE.resource), TRUE as u8);
    GLOBAL_STATE.config = None;
    ExReleaseResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
    KeLeaveCriticalRegion();

    ExDeleteResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
}

pub unsafe fn update_config(new_config: ParsedConfig) {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(addr_of_mut!(GLOBAL_STATE.resource), TRUE as u8);

    GLOBAL_STATE.config = Some(new_config);

    ExReleaseResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
    KeLeaveCriticalRegion();
}

pub unsafe fn with_shared_config<F, R>(f: F) -> R
where
    F: FnOnce(&[BinarySid], &[ProtectedRule]) -> R,
{
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(addr_of_mut!(GLOBAL_STATE.resource), TRUE as u8);

    let result = match &*(&raw const GLOBAL_STATE.config) {
        Some(cfg) => f(cfg.bypass.as_slice(), cfg.rules.as_slice()),
        None => f(&[], &[]),
    };

    ExReleaseResourceLite(addr_of_mut!(GLOBAL_STATE.resource));
    KeLeaveCriticalRegion();
    result
}
