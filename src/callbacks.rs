use crate::path_utils::{evaluate_access, should_hide_path, AccessDecision};
use core::ptr::null_mut;
use wdk_sys::ntddk::*;
use wdk_sys::*;

const KERNEL_MODE: i8 = 0;
const IRP_MN_QUERY_DIRECTORY: u8 = 0x01;
const FLT_PREOP_SUCCESS_WITH_CALLBACK_VAL: FLT_PREOP_CALLBACK_STATUS = 0;
const FLT_POSTOP_FINISHED_PROCESSING_VAL: FLT_POSTOP_CALLBACK_STATUS = 0;
const FLT_PREOP_SUCCESS_NO_CALLBACK_VAL: FLT_PREOP_CALLBACK_STATUS = 1;
const FLT_PREOP_COMPLETE_VAL: FLT_PREOP_CALLBACK_STATUS = 4;
const FLT_PREOP_DISALLOW_FASTIO_VAL: FLT_PREOP_CALLBACK_STATUS = 5;

const FILE_RENAME_INFORMATION: i32 = 10;
const FILE_LINK_INFORMATION: i32 = 11;
const FILE_DISPOSITION_INFORMATION: i32 = 13;
const FILE_DISPOSITION_INFORMATION_EX: i32 = 64;
const FILE_RENAME_INFORMATION_EX: i32 = 65;
const FILE_LINK_INFORMATION_EX: i32 = 72;
const FILE_DIRECTORY_INFORMATION_CLASS: i32 = 1;
const FILE_FULL_DIR_INFORMATION_CLASS: i32 = 2;
const FILE_BOTH_DIR_INFORMATION_CLASS: i32 = 3;
const FILE_NAMES_INFORMATION_CLASS: i32 = 12;
const FILE_ID_BOTH_DIR_INFORMATION_CLASS: i32 = 37;
const FILE_ID_FULL_DIR_INFORMATION_CLASS: i32 = 38;

const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC0000034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000003A_u32 as i32;

pub unsafe extern "C" fn pre_create_callback(
    data: PFLT_CALLBACK_DATA,
    _flt_objects: PCFLT_RELATED_OBJECTS,
    _completion_context: *mut *mut core::ffi::c_void,
) -> FLT_PREOP_CALLBACK_STATUS {
    if (*data).RequestorMode == KERNEL_MODE {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    let mut decision = check_data_access(data, FLT_FILE_NAME_NORMALIZED);
    if decision == AccessDecision::Allow {
        decision = check_data_access(data, FLT_FILE_NAME_OPENED);
    }

    match decision {
        AccessDecision::Allow => FLT_PREOP_SUCCESS_NO_CALLBACK_VAL,
        AccessDecision::DenyExact => {
            (*data).IoStatus.__bindgen_anon_1.Status = STATUS_OBJECT_NAME_NOT_FOUND;
            (*data).IoStatus.Information = 0;
            FLT_PREOP_COMPLETE_VAL
        }
        AccessDecision::DenyChild => {
            (*data).IoStatus.__bindgen_anon_1.Status = STATUS_OBJECT_PATH_NOT_FOUND;
            (*data).IoStatus.Information = 0;
            FLT_PREOP_COMPLETE_VAL
        }
    }
}

pub unsafe extern "C" fn pre_set_info_callback(
    data: PFLT_CALLBACK_DATA,
    flt_objects: PCFLT_RELATED_OBJECTS,
    _completion_context: *mut *mut core::ffi::c_void,
) -> FLT_PREOP_CALLBACK_STATUS {
    if (*data).RequestorMode == KERNEL_MODE {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    let iopb = (*data).Iopb;
    let file_info_class = (*iopb).Parameters.SetFileInformation.FileInformationClass;

    let is_sensitive_op = matches!(
        file_info_class,
        FILE_RENAME_INFORMATION
            | FILE_RENAME_INFORMATION_EX
            | FILE_LINK_INFORMATION
            | FILE_LINK_INFORMATION_EX
            | FILE_DISPOSITION_INFORMATION
            | FILE_DISPOSITION_INFORMATION_EX
    );

    if !is_sensitive_op {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    let mut decision = check_data_access(data, FLT_FILE_NAME_NORMALIZED);

    if decision == AccessDecision::Allow
        && matches!(
            file_info_class,
            FILE_RENAME_INFORMATION
                | FILE_RENAME_INFORMATION_EX
                | FILE_LINK_INFORMATION
                | FILE_LINK_INFORMATION_EX
        )
    {
        let info_buffer = (*iopb).Parameters.SetFileInformation.InfoBuffer;
        if !info_buffer.is_null() {
            let rename_info = info_buffer as *const FILE_RENAME_INFORMATION;
            let mut dest_name_info: PFLT_FILE_NAME_INFORMATION = null_mut();

            let status = FltGetDestinationFileNameInformation(
                (*flt_objects).Instance,
                (*flt_objects).FileObject,
                (*rename_info).RootDirectory,
                (*rename_info).FileName.as_ptr() as *mut u16,
                (*rename_info).FileNameLength,
                FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                &mut dest_name_info,
            );

            if NT_SUCCESS(status) && !dest_name_info.is_null() {
                decision = evaluate_access(data, &(*dest_name_info).Name);
                FltReleaseFileNameInformation(dest_name_info);
            }
        }
    }

    match decision {
        AccessDecision::Allow => FLT_PREOP_SUCCESS_NO_CALLBACK_VAL,
        AccessDecision::DenyExact => {
            (*data).IoStatus.__bindgen_anon_1.Status = STATUS_OBJECT_NAME_NOT_FOUND;
            (*data).IoStatus.Information = 0;
            FLT_PREOP_COMPLETE_VAL
        }
        AccessDecision::DenyChild => {
            (*data).IoStatus.__bindgen_anon_1.Status = STATUS_OBJECT_PATH_NOT_FOUND;
            (*data).IoStatus.Information = 0;
            FLT_PREOP_COMPLETE_VAL
        }
    }
}

unsafe fn check_data_access(data: PFLT_CALLBACK_DATA, name_options: u32) -> AccessDecision {
    let mut name_info: PFLT_FILE_NAME_INFORMATION = null_mut();
    let status = FltGetFileNameInformation(
        data,
        name_options | FLT_FILE_NAME_QUERY_DEFAULT,
        &mut name_info,
    );

    if !NT_SUCCESS(status) || name_info.is_null() {
        return AccessDecision::Allow;
    }

    FltParseFileNameInformation(name_info);
    let decision = evaluate_access(data, &(*name_info).Name);
    FltReleaseFileNameInformation(name_info);
    decision
}

pub unsafe extern "C" fn pre_dir_control_callback(
    data: PFLT_CALLBACK_DATA,
    _flt_objects: PCFLT_RELATED_OBJECTS,
    completion_context: *mut *mut core::ffi::c_void,
) -> FLT_PREOP_CALLBACK_STATUS {
    if (*data).RequestorMode == KERNEL_MODE {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    let iopb = (*data).Iopb;
    if (*iopb).MinorFunction != IRP_MN_QUERY_DIRECTORY {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    if ((*data).Flags & FLTFL_CALLBACK_DATA_FAST_IO_OPERATION) != 0 {
        return FLT_PREOP_DISALLOW_FASTIO_VAL;
    }

    if !NT_SUCCESS(FltLockUserBuffer(data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    let mut dir_name_info: PFLT_FILE_NAME_INFORMATION = null_mut();
    let status = FltGetFileNameInformation(
        data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &mut dir_name_info,
    );

    if !NT_SUCCESS(status) || dir_name_info.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    FltParseFileNameInformation(dir_name_info);
    *completion_context = dir_name_info as *mut core::ffi::c_void;

    FLT_PREOP_SUCCESS_WITH_CALLBACK_VAL
}

pub unsafe extern "C" fn post_dir_control_callback(
    data: PFLT_CALLBACK_DATA,
    _flt_objects: PCFLT_RELATED_OBJECTS,
    completion_context: *mut core::ffi::c_void,
    flags: FLT_POST_OPERATION_FLAGS,
) -> FLT_POSTOP_CALLBACK_STATUS {
    let dir_name_info = completion_context as PFLT_FILE_NAME_INFORMATION;
    if dir_name_info.is_null() {
        return FLT_POSTOP_FINISHED_PROCESSING_VAL;
    }

    let mut actual_bytes = (*data).IoStatus.Information as usize;
    if (flags & FLTFL_POST_OPERATION_DRAINING) != 0
        || !NT_SUCCESS((*data).IoStatus.__bindgen_anon_1.Status)
        || actual_bytes == 0
    {
        FltReleaseFileNameInformation(dir_name_info);
        return FLT_POSTOP_FINISHED_PROCESSING_VAL;
    }

    let iopb = (*data).Iopb;
    let dir_params = &(*iopb).Parameters.DirectoryControl.QueryDirectory;
    let info_class = dir_params.FileInformationClass;

    let (name_len_offset, name_offset) = match info_class {
        FILE_DIRECTORY_INFORMATION_CLASS => (60usize, 64usize),
        FILE_FULL_DIR_INFORMATION_CLASS => (60usize, 68usize),
        FILE_BOTH_DIR_INFORMATION_CLASS => (60usize, 94usize),
        FILE_NAMES_INFORMATION_CLASS => (8usize, 12usize),
        FILE_ID_BOTH_DIR_INFORMATION_CLASS => (60usize, 104usize),
        FILE_ID_FULL_DIR_INFORMATION_CLASS => (60usize, 80usize),
        _ => {
            FltReleaseFileNameInformation(dir_name_info);
            return FLT_POSTOP_FINISHED_PROCESSING_VAL;
        }
    };

    let buf_ptr = if !dir_params.MdlAddress.is_null() {
        let mdl = dir_params.MdlAddress;
        const MDL_MAPPED_TO_SYSTEM_VA: i16 = 0x0001;
        const MDL_SOURCE_IS_NONPAGED_POOL: i16 = 0x0004;
        if ((*mdl).MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) != 0 {
            (*mdl).MappedSystemVa as *mut u8
        } else {
            MmMapLockedPagesSpecifyCache(mdl, 0 as _, 1 as _, null_mut(), 0, 16) as *mut u8
        }
    } else {
        dir_params.DirectoryBuffer as *mut u8
    };

    if buf_ptr.is_null() {
        FltReleaseFileNameInformation(dir_name_info);
        return FLT_POSTOP_FINISHED_PROCESSING_VAL;
    }

    let parent_name = &(*dir_name_info).Name;
    if parent_name.Buffer.is_null() || parent_name.Length == 0 {
        FltReleaseFileNameInformation(dir_name_info);
        return FLT_POSTOP_FINISHED_PROCESSING_VAL;
    }

    let parent_chars = (parent_name.Length / 2) as usize;
    let parent_slice = core::slice::from_raw_parts(parent_name.Buffer, parent_chars);
    let has_trailing_slash = parent_slice.last() == Some(&(b'\\' as u16));

    let mut current_offset = 0usize;
    let mut prev_entry: *mut u8 = null_mut();
    let mut full_path_buf: alloc::vec::Vec<u16> = alloc::vec::Vec::with_capacity(512);
    let mut modified = false;

    loop {
        if current_offset + name_offset > actual_bytes {
            break;
        }

        let entry = buf_ptr.add(current_offset);
        let next_offset = *(entry as *const u32) as usize;
        let file_name_len = *(entry.add(name_len_offset) as *const u32) as usize;

        if current_offset + name_offset + file_name_len > actual_bytes {
            break;
        }

        let file_name_ptr = entry.add(name_offset) as *const u16;
        let file_name_chars = file_name_len / 2;
        let file_name_slice = core::slice::from_raw_parts(file_name_ptr, file_name_chars);
        let is_dot = (file_name_chars == 1 && file_name_slice[0] == b'.' as u16)
            || (file_name_chars == 2
                && file_name_slice[0] == b'.' as u16
                && file_name_slice[1] == b'.' as u16);
        let mut should_hide = false;
        if !is_dot && file_name_chars > 0 {
            full_path_buf.clear();
            full_path_buf.extend_from_slice(parent_slice);
            if !has_trailing_slash {
                full_path_buf.push(b'\\' as u16);
            }
            full_path_buf.extend_from_slice(file_name_slice);
            let full_uni = UNICODE_STRING {
                Length: (full_path_buf.len() * 2) as u16,
                MaximumLength: (full_path_buf.len() * 2) as u16,
                Buffer: full_path_buf.as_ptr() as *mut u16,
            };
            should_hide = should_hide_path(data, &full_uni);
        }
        if should_hide {
            modified = true;
            if !prev_entry.is_null() {
                if next_offset == 0 {
                    *(prev_entry as *mut u32) = 0;
                } else {
                    *(prev_entry as *mut u32) += next_offset as u32;
                }
            } else if next_offset == 0 {
                (*data).IoStatus.__bindgen_anon_1.Status = STATUS_NO_MORE_FILES;
                (*data).IoStatus.Information = 0;
                break;
            } else {
                let next_entry = entry.add(next_offset);
                let next_next_offset = *(next_entry as *const u32) as usize;
                let bytes_to_move = actual_bytes - (current_offset + next_offset);
                core::ptr::copy(next_entry, entry, bytes_to_move);
                if next_next_offset != 0 {
                    *(entry as *mut u32) = (next_next_offset + next_offset) as u32;
                }
                actual_bytes -= next_offset;
                (*data).IoStatus.Information = actual_bytes as u64;
                continue;
            }
        } else {
            prev_entry = entry;
        }
        if next_offset == 0 {
            break;
        }
        current_offset += next_offset;
    }
    FltReleaseFileNameInformation(dir_name_info);
    if modified {
        FltSetCallbackDataDirty(data);
    }
    FLT_POSTOP_FINISHED_PROCESSING_VAL
}
