use crate::security::is_requestor_in_any_sid;
use crate::state::{with_shared_config, ProtectedRule};
use alloc::vec::Vec;
use core::ptr::null_mut;
use wdk_sys::ntddk::*;
use wdk_sys::*;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    Allow,
    DenyExact,
    DenyChild,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum PrefixMatch {
    None,
    Exact,
    Child,
}

unsafe fn strip_volume_prefix(full_path: *const UNICODE_STRING) -> Option<UNICODE_STRING> {
    if full_path.is_null() || (*full_path).Buffer.is_null() || (*full_path).Length < 4 {
        return None;
    }

    let len_chars = ((*full_path).Length / 2) as usize;
    let slice = core::slice::from_raw_parts((*full_path).Buffer, len_chars);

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
    None
}

unsafe fn matches_prefix(prefix: &UNICODE_STRING, target: *const UNICODE_STRING) -> PrefixMatch {
    if prefix.Length == 0 || (*target).Length < prefix.Length {
        return PrefixMatch::None;
    }

    if RtlPrefixUnicodeString(prefix, target, TRUE as u8) != 0 {
        if (*target).Length == prefix.Length {
            return PrefixMatch::Exact;
        }
        let char_index = (prefix.Length / 2) as usize;
        let next_char = *(*target).Buffer.add(char_index);
        if next_char == b'\\' as u16 {
            return PrefixMatch::Child;
        }
    }
    PrefixMatch::None
}

unsafe fn matches_wildcard(rule: &ProtectedRule, target: *const UNICODE_STRING) -> PrefixMatch {
    if rule.buffer.is_empty() || (*target).Length == 0 {
        return PrefixMatch::None;
    }

    // 1. Проверка точного совпадения (например, "\Users\*\secret.txt" или "\Users\*\Desktop")
    let mut exact_expr = rule.as_unicode_string();
    if FsRtlIsNameInExpression(&mut exact_expr, target as *mut UNICODE_STRING, TRUE as u8, null_mut()) != 0 {
        return PrefixMatch::Exact;
    }

    // 2. Проверка вложенных элементов (например, правило "\Users\*\Desktop", а запрос к "\Users\alex\Desktop\file.txt")
    let mut child_buf: Vec<u16> = Vec::with_capacity(rule.buffer.len() + 2);
    child_buf.extend_from_slice(&rule.buffer);
    if child_buf.last() != Some(&(b'\\' as u16)) {
        child_buf.push(b'\\' as u16);
    }
    child_buf.push(b'*' as u16);

    let mut child_expr = UNICODE_STRING {
        Length: (child_buf.len() * 2) as u16,
        MaximumLength: (child_buf.len() * 2) as u16,
        Buffer: child_buf.as_ptr() as *mut u16,
    };

    if FsRtlIsNameInExpression(&mut child_expr, target as *mut UNICODE_STRING, TRUE as u8, null_mut()) != 0 {
        return PrefixMatch::Child;
    }

    PrefixMatch::None
}

#[inline]
unsafe fn match_rule(rule: &ProtectedRule, target: *const UNICODE_STRING) -> PrefixMatch {
    if rule.has_wildcard {
        matches_wildcard(rule, target)
    } else {
        let prefix = rule.as_unicode_string();
        matches_prefix(&prefix, target)
    }
}

/// Проверяет, нужно ли блокировать доступ (IRP_MJ_CREATE / IRP_MJ_SET_INFORMATION)
pub unsafe fn evaluate_access(
    data: PFLT_CALLBACK_DATA,
    target_path: *const UNICODE_STRING,
) -> AccessDecision {
    if target_path.is_null() || (*target_path).Length == 0 || (*target_path).Buffer.is_null() {
        return AccessDecision::Allow;
    }

    let volume_relative = strip_volume_prefix(target_path);

    with_shared_config(|bypass, rules| {
        for rule in rules {
            if !rule.deny {
                continue;
            }

            let m = if rule.is_device_specific {
                match_rule(rule, target_path)
            } else if let Some(ref rel_target) = volume_relative {
                match_rule(rule, rel_target)
            } else {
                PrefixMatch::None
            };

            if m != PrefixMatch::None {
                if is_requestor_in_any_sid(data, bypass)
                    || is_requestor_in_any_sid(data, &rule.allow)
                {
                    return AccessDecision::Allow;
                }

                return match m {
                    PrefixMatch::Exact => AccessDecision::DenyExact,
                    PrefixMatch::Child => AccessDecision::DenyChild,
                    PrefixMatch::None => AccessDecision::Allow,
                };
            }
        }
        AccessDecision::Allow
    })
}

/// Проверяет, нужно ли скрывать элемент в листинге директории (IRP_MJ_DIRECTORY_CONTROL)
pub unsafe fn should_hide_path(
    data: PFLT_CALLBACK_DATA,
    target_path: *const UNICODE_STRING,
) -> bool {
    if target_path.is_null() || (*target_path).Length == 0 || (*target_path).Buffer.is_null() {
        return false;
    }

    let volume_relative = strip_volume_prefix(target_path);

    with_shared_config(|bypass, rules| {
        for rule in rules {
            if !rule.hide {
                continue;
            }

            let m = if rule.is_device_specific {
                match_rule(rule, target_path)
            } else if let Some(ref rel_target) = volume_relative {
                match_rule(rule, rel_target)
            } else {
                PrefixMatch::None
            };

            if m != PrefixMatch::None {
                if is_requestor_in_any_sid(data, bypass)
                    || is_requestor_in_any_sid(data, &rule.allow)
                {
                    return false;
                }
                return true;
            }
        }
        false
    })
}
