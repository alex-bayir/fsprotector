use crate::state::with_shared_paths;
use wdk_sys::ntddk::*;
use wdk_sys::*;

pub unsafe fn is_path_protected(target_path: *const UNICODE_STRING) -> bool {
    if target_path.is_null() || (*target_path).Length == 0 || (*target_path).Buffer.is_null() {
        return false;
    }

    with_shared_paths(|protected_list| {
        for protected in protected_list {
            let prefix = protected.as_unicode_string();
            if prefix.Length == 0 {
                continue;
            }

            if RtlPrefixUnicodeString(&prefix, target_path, TRUE as u8) != 0 {
                if (*target_path).Length == prefix.Length {
                    return true;
                }

                let char_index = (prefix.Length / 2) as usize;
                let next_char = *(*target_path).Buffer.add(char_index);
                if next_char == b'\\' as u16 {
                    return true;
                }
            }
        }
        false
    })
}
