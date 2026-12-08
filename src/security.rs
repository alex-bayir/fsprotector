use alloc::vec::Vec;
use core::mem::zeroed;
use core::ptr::null_mut;
use wdk_sys::ntddk::*;
use wdk_sys::*;

const TOKEN_GROUPS_CLASS: i32 = 2;
const TOKEN_USER_CLASS: i32 = 1;

#[repr(C)]
struct SidAndAttributes {
    sid: PSID,
    attributes: u32,
}

#[repr(C)]
struct TokenGroups {
    group_count: u32,
    groups: [SidAndAttributes; 1],
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

/// Бинарное представление любого Windows SID в памяти ядра
#[derive(Clone)]
pub struct BinarySid {
    pub bytes: Vec<u8>,
}

impl BinarySid {
    /// Парсит строку вида "S-1-5-32-544" в бинарный SID Windows
    pub fn from_str(s: &str) -> Option<Self> {
        let s = s.trim();
        let rest = s.strip_prefix("S-").or_else(|| s.strip_prefix("s-"))?;
        let mut parts = rest.split('-');

        let revision: u8 = parts.next()?.parse().ok()?;
        let auth_str = parts.next()?;
        let id_auth: u64 = if let Some(hex) = auth_str
            .strip_prefix("0x")
            .or_else(|| auth_str.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).ok()?
        } else {
            auth_str.parse().ok()?
        };

        if id_auth > 0x0000_FFFF_FFFF_FFFF {
            return None;
        }

        let mut sub_auths = Vec::new();
        for p in parts {
            let val: u32 = p.parse().ok()?;
            sub_auths.push(val);
        }

        if sub_auths.is_empty() || sub_auths.len() > 15 {
            return None;
        }

        let mut bytes = Vec::with_capacity(8 + sub_auths.len() * 4);
        bytes.push(revision);
        bytes.push(sub_auths.len() as u8);
        let auth_be = id_auth.to_be_bytes();
        bytes.extend_from_slice(&auth_be[2..8]); // 6 байт IdentifierAuthority
        for sa in sub_auths {
            bytes.extend_from_slice(&sa.to_le_bytes());
        }

        Some(Self { bytes })
    }

    #[inline]
    pub fn as_psid(&self) -> PSID {
        self.bytes.as_ptr() as PSID
    }
}

/// Проверяет, принадлежит ли субъект запроса хотя бы одному SID из `allowed_sids`
pub unsafe fn is_requestor_in_any_sid(
    data: PFLT_CALLBACK_DATA,
    allowed_sids: &[BinarySid],
) -> bool {
    if allowed_sids.is_empty() {
        return false;
    }

    let iopb = (*data).Iopb;
    if iopb.is_null() {
        return false;
    }

    if (*iopb).MajorFunction == IRP_MJ_CREATE as u8 {
        let sec_ctx = (*iopb).Parameters.Create.SecurityContext;
        if !sec_ctx.is_null() && !(*sec_ctx).AccessState.is_null() {
            let subject_context = &mut (*(*sec_ctx).AccessState).SubjectSecurityContext;
            return check_subject_sids(subject_context, allowed_sids);
        }
    }

    let mut captured_ctx: SECURITY_SUBJECT_CONTEXT = zeroed();
    SeCaptureSubjectContext(&mut captured_ctx);
    let matched = check_subject_sids(&mut captured_ctx, allowed_sids);
    SeReleaseSubjectContext(&mut captured_ctx);

    matched
}

unsafe fn check_subject_sids(
    subject_context: *mut SECURITY_SUBJECT_CONTEXT,
    allowed_sids: &[BinarySid],
) -> bool {
    let token: PACCESS_TOKEN = if !(*subject_context).ClientToken.is_null() {
        (*subject_context).ClientToken
    } else {
        (*subject_context).PrimaryToken
    };

    if token.is_null() {
        return false;
    }

    // 1. Проверяем SID самого пользователя (TokenUser)
    let mut user_info: *mut core::ffi::c_void = null_mut();
    if NT_SUCCESS(SeQueryInformationToken(
        token,
        TOKEN_USER_CLASS,
        &mut user_info,
    )) && !user_info.is_null()
    {
        let tu = &*(user_info as *const TokenUser);
        if !tu.user.sid.is_null() {
            for target in allowed_sids {
                if RtlEqualSid(tu.user.sid, target.as_psid()) != 0 {
                    ExFreePool(user_info);
                    return true;
                }
            }
        }
        ExFreePool(user_info);
    }

    // 2. Проверяем все группы токена (TokenGroups, включая UAC Split Token и доменные группы)
    let mut groups_info: *mut core::ffi::c_void = null_mut();
    let status = SeQueryInformationToken(token, TOKEN_GROUPS_CLASS, &mut groups_info);
    if !NT_SUCCESS(status) || groups_info.is_null() {
        return false;
    }

    let tg = &*(groups_info as *const TokenGroups);
    let count = tg.group_count as usize;
    let groups_slice = core::slice::from_raw_parts(tg.groups.as_ptr(), count);

    let mut found = false;
    'outer: for entry in groups_slice {
        if !entry.sid.is_null() {
            for target in allowed_sids {
                if RtlEqualSid(entry.sid, target.as_psid()) != 0 {
                    found = true;
                    break 'outer;
                }
            }
        }
    }

    ExFreePool(groups_info);
    found
}
