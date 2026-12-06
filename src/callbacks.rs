use crate::path_utils::is_path_protected;
use crate::security::is_requestor_local_admin;
use core::ptr::null_mut;
use wdk_sys::ntddk::*;
use wdk_sys::*;

// Стандартные константы WDK (fltKernel.h / wdm.h), которые bindgen генерирует как non-rustified enum
const KERNEL_MODE: i8 = 0;
const FLT_PREOP_SUCCESS_NO_CALLBACK_VAL: FLT_PREOP_CALLBACK_STATUS = 1;
const FLT_PREOP_COMPLETE_VAL: FLT_PREOP_CALLBACK_STATUS = 4;

// Значения FILE_INFORMATION_CLASS из wdm.h
const FILE_RENAME_INFORMATION: i32 = 10;
const FILE_LINK_INFORMATION: i32 = 11;
const FILE_DISPOSITION_INFORMATION: i32 = 13;
const FILE_DISPOSITION_INFORMATION_EX: i32 = 64;
const FILE_RENAME_INFORMATION_EX: i32 = 65;
const FILE_LINK_INFORMATION_EX: i32 = 72;

pub unsafe extern "C" fn pre_create_callback(
    data: PFLT_CALLBACK_DATA,
    _flt_objects: PCFLT_RELATED_OBJECTS,
    _completion_context: *mut *mut core::ffi::c_void,
) -> FLT_PREOP_CALLBACK_STATUS {
    if (*data).RequestorMode == KERNEL_MODE {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    if !check_data_path(data, FLT_FILE_NAME_OPENED) {
        if !check_data_path(data, FLT_FILE_NAME_NORMALIZED) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
        }
    } else if !check_data_path(data, FLT_FILE_NAME_NORMALIZED) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    if is_requestor_local_admin(data) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    (*data).IoStatus.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
    (*data).IoStatus.Information = 0;
    FLT_PREOP_COMPLETE_VAL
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

    let mut blocked = check_data_path(data, FLT_FILE_NAME_NORMALIZED);

    if !blocked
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
                blocked = is_path_protected(&(*dest_name_info).Name);
                FltReleaseFileNameInformation(dest_name_info);
            }
        }
    }

    if !blocked {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    if is_requestor_local_admin(data) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK_VAL;
    }

    (*data).IoStatus.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
    (*data).IoStatus.Information = 0;
    FLT_PREOP_COMPLETE_VAL
}

unsafe fn check_data_path(data: PFLT_CALLBACK_DATA, name_options: u32) -> bool {
    let mut name_info: PFLT_FILE_NAME_INFORMATION = null_mut();
    let status = FltGetFileNameInformation(
        data,
        name_options | FLT_FILE_NAME_QUERY_DEFAULT,
        &mut name_info,
    );

    if !NT_SUCCESS(status) || name_info.is_null() {
        return false;
    }

    FltParseFileNameInformation(name_info);
    let result = is_path_protected(&(*name_info).Name);
    FltReleaseFileNameInformation(name_info);
    result
}
