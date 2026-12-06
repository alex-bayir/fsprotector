use crate::state::with_shared_paths;
use wdk_sys::ntddk::*;
use wdk_sys::*;

/// Извлекает путь относительно корня тома (например, из "\Device\HarddiskVolume2\Dir\File" -> "\Dir\File")
unsafe fn strip_volume_prefix(full_path: *const UNICODE_STRING) -> Option<UNICODE_STRING> {
    if full_path.is_null() || (*full_path).Buffer.is_null() || (*full_path).Length < 4 {
        return None;
    }

    let len_chars = ((*full_path).Length / 2) as usize;
    let slice = core::slice::from_raw_parts((*full_path).Buffer, len_chars);

    // Ищем третий слеш '\':
    // 0-й символ: '\' перед Device
    // 1-й слеш: после Device
    // 2-й слеш: после имени тома (HarddiskVolumeX)
    let mut slash_count = 0;
    for (i, &ch) in slice.iter().enumerate() {
        if ch == b'\\' as u16 {
            slash_count += 1;
            if slash_count == 3 {
                let remaining_chars = len_chars - i;
                return Some(UNICODE_STRING {
                    Length: (remaining_chars * 2) as u16,
                    MaximumLength: (remaining_chars * 2) as u16,
                    Buffer: (*full_path).Buffer.add(i),
                });
            }
        }
    }

    // Если слешей всего 2 (например, "\Device\HarddiskVolume2"), это корень тома "\"
    None
}

unsafe fn matches_prefix(prefix: &UNICODE_STRING, target: *const UNICODE_STRING) -> bool {
    if prefix.Length == 0 || (*target).Length < prefix.Length {
        return false;
    }

    if RtlPrefixUnicodeString(prefix, target, TRUE as u8) != 0 {
        // Точное совпадение файла или самой директории
        if (*target).Length == prefix.Length {
            return true;
        }
        // Совпадение вложенного файла/папки (следующий символ обязан быть '\')
        let char_index = (prefix.Length / 2) as usize;
        let next_char = *(*target).Buffer.add(char_index);
        if next_char == b'\\' as u16 {
            return true;
        }
    }
    false
}

pub unsafe fn is_path_protected(target_path: *const UNICODE_STRING) -> bool {
    if target_path.is_null() || (*target_path).Length == 0 || (*target_path).Buffer.is_null() {
        return false;
    }

    let volume_relative = strip_volume_prefix(target_path);

    with_shared_paths(|protected_list| {
        for protected in protected_list {
            let prefix = protected.as_unicode_string();
            if protected.is_device_specific {
                if matches_prefix(&prefix, target_path) {
                    return true;
                }
            } else if let Some(ref rel_target) = volume_relative {
                if matches_prefix(&prefix, rel_target) {
                    return true;
                }
            }
        }
        false
    })
}
