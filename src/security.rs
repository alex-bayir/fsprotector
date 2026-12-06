use core::mem::zeroed;
use core::ptr::null_mut;
use wdk_sys::ntddk::*;
use wdk_sys::*;

// TOKEN_INFORMATION_CLASS::TokenGroups = 2
const TOKEN_GROUPS_CLASS: i32 = 2;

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

/// Бинарное представление SID S-1-5-32-544 (BUILTIN\Administrators)
#[repr(C)]
struct BuiltinAdminSid {
    revision: u8,
    sub_authority_count: u8,
    identifier_authority: [u8; 6],
    sub_authority: [u32; 2],
}

const ADMIN_SID: BuiltinAdminSid = BuiltinAdminSid {
    revision: 1,
    sub_authority_count: 2,
    identifier_authority: [0, 0, 0, 0, 0, 5], // SECURITY_NT_AUTHORITY
    sub_authority: [32, 544],                 // SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS
};

pub unsafe fn is_requestor_local_admin(data: PFLT_CALLBACK_DATA) -> bool {
    let iopb = (*data).Iopb;
    if iopb.is_null() {
        return false;
    }

    if (*iopb).MajorFunction == IRP_MJ_CREATE as u8 {
        let sec_ctx = (*iopb).Parameters.Create.SecurityContext;
        if !sec_ctx.is_null() && !(*sec_ctx).AccessState.is_null() {
            let subject_context = &mut (*(*sec_ctx).AccessState).SubjectSecurityContext;
            return check_subject_context(subject_context);
        }
    }

    let mut captured_ctx: SECURITY_SUBJECT_CONTEXT = zeroed();
    SeCaptureSubjectContext(&mut captured_ctx);
    let is_admin = check_subject_context(&mut captured_ctx);
    SeReleaseSubjectContext(&mut captured_ctx);

    is_admin
}

unsafe fn check_subject_context(subject_context: *mut SECURITY_SUBJECT_CONTEXT) -> bool {
    let token: PACCESS_TOKEN = if !(*subject_context).ClientToken.is_null() {
        (*subject_context).ClientToken
    } else {
        (*subject_context).PrimaryToken
    };

    if token.is_null() {
        return false;
    }

    // 1. Быстрая проверка (для служб SYSTEM, встроенного Administrator и повышенных процессов)
    if SeTokenIsAdmin(token) != 0 {
        return true;
    }

    // 2. Проверка наличия S-1-5-32-544 в TokenGroups (учитывает UAC Split Token и вложенные доменные группы)
    let mut groups_info: *mut core::ffi::c_void = null_mut();
    let status = SeQueryInformationToken(token, TOKEN_GROUPS_CLASS, &mut groups_info);

    if !NT_SUCCESS(status) || groups_info.is_null() {
        return false;
    }

    let tg = &*(groups_info as *const TokenGroups);
    let count = tg.group_count as usize;
    let groups_slice = core::slice::from_raw_parts(tg.groups.as_ptr(), count);
    let target_admin_sid = &ADMIN_SID as *const BuiltinAdminSid as PSID;

    let mut found_admin = false;
    for entry in groups_slice {
        if !entry.sid.is_null() && RtlEqualSid(entry.sid, target_admin_sid) != 0 {
            found_admin = true;
            break;
        }
    }

    ExFreePool(groups_info);
    found_admin
}
