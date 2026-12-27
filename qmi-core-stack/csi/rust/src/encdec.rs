// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! 7-byte QMI wire header codec and `libqmi_encdec.so` FFI bindings.

use core::ffi::c_void;

pub const QMI_HEADER_SIZE: usize = 7;

pub const QMI_REQUEST_CONTROL_FLAG: u8 = 0x00;
pub const QMI_RESPONSE_CONTROL_FLAG: u8 = 0x02;
pub const QMI_INDICATION_CONTROL_FLAG: u8 = 0x04;

pub const QMI_IDL_REQUEST: i32 = 0;
pub const QMI_IDL_RESPONSE: i32 = 1;
pub const QMI_IDL_INDICATION: i32 = 2;

pub const QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND: i32 = -43;

/// 7-byte QMI wire header (`cntl_flag: u8`, `txn_id: u16 LE`, `msg_id: u16 LE`, `msg_len: u16 LE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiHeader {
    pub cntl_flag: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    #[inline]
    pub const fn new(cntl_flag: u8, txn_id: u16, msg_id: u16, msg_len: u16) -> Self {
        Self {
            cntl_flag,
            txn_id,
            msg_id,
            msg_len,
        }
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        let txn = self.txn_id.to_le_bytes();
        let msg = self.msg_id.to_le_bytes();
        let len = self.msg_len.to_le_bytes();
        dst[0] = self.cntl_flag;
        dst[1] = txn[0];
        dst[2] = txn[1];
        dst[3] = msg[0];
        dst[4] = msg[1];
        dst[5] = len[0];
        dst[6] = len[1];
    }

    #[inline]
    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < QMI_HEADER_SIZE {
            return None;
        }
        Some(Self {
            cntl_flag: src[0],
            txn_id: u16::from_le_bytes([src[1], src[2]]),
            msg_id: u16::from_le_bytes([src[3], src[4]]),
            msg_len: u16::from_le_bytes([src[5], src[6]]),
        })
    }
}

#[cfg(not(test))]
pub mod idl {
    use core::ffi::c_void;

    use crate::abi::QmiIdlServiceObjectType;

    extern "C" {
        pub fn qmi_idl_get_service_id(
            service: QmiIdlServiceObjectType,
            service_id: *mut u32,
        ) -> i32;
        pub fn qmi_idl_get_idl_version(
            service: QmiIdlServiceObjectType,
            idl_version: *mut u32,
        ) -> i32;
        pub fn qmi_idl_get_max_service_len(
            service: QmiIdlServiceObjectType,
            service_len: *mut u32,
        ) -> i32;
        pub fn qmi_idl_get_max_message_len(
            service: QmiIdlServiceObjectType,
            msg_type: i32,
            message_id: u16,
            message_len: *mut u32,
        ) -> i32;
        pub fn qmi_idl_get_message_c_struct_len(
            service: QmiIdlServiceObjectType,
            msg_type: i32,
            message_id: u16,
            c_struct_len: *mut u32,
        ) -> i32;
        pub fn qmi_idl_message_encode(
            service: QmiIdlServiceObjectType,
            msg_type: i32,
            message_id: u16,
            p_src: *const c_void,
            src_len: u32,
            p_dst: *mut c_void,
            dst_len: u32,
            dst_encoded_len: *mut u32,
        ) -> i32;
        pub fn qmi_idl_message_decode(
            service: QmiIdlServiceObjectType,
            msg_type: i32,
            message_id: u16,
            p_src: *const c_void,
            src_len: u32,
            p_dst: *mut c_void,
            dst_len: u32,
        ) -> i32;
        pub fn qmi_idl_encode_resp_tlv(
            qmi_result: u16,
            qmi_error: u16,
            dst: *mut c_void,
            dst_len: u32,
        ) -> i32;
        pub fn qmi_idl_get_std_resp_tlv_len() -> u32;
    }
}

#[cfg(test)]
pub mod idl {
    use core::ffi::c_void;
    use core::ptr;

    use crate::abi::QmiIdlServiceObjectType;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct MockIdlServiceObject {
        pub service_id: u32,
        pub idl_version: u32,
        pub max_service_len: u32,
        pub req_c_struct_len: u32,
        pub resp_c_struct_len: u32,
        pub ind_c_struct_len: u32,
        pub max_message_len: u32,
        pub unknown_msg_id: u16,
        pub force_decode_rc: i32,
        pub force_encode_rc: i32,
    }

    impl Default for MockIdlServiceObject {
        fn default() -> Self {
            Self {
                service_id: 0x100,
                idl_version: 2,
                max_service_len: 128,
                req_c_struct_len: 8,
                resp_c_struct_len: 8,
                ind_c_struct_len: 8,
                max_message_len: 64,
                unknown_msg_id: 0xFFFF,
                force_decode_rc: 0,
                force_encode_rc: 0,
            }
        }
    }

    impl MockIdlServiceObject {
        pub fn as_handle(&mut self) -> QmiIdlServiceObjectType {
            (self as *mut Self).cast::<c_void>()
        }
    }

    #[inline]
    unsafe fn as_mock<'a>(service: QmiIdlServiceObjectType) -> Option<&'a MockIdlServiceObject> {
        if service.is_null() {
            None
        } else {
            Some(&*service.cast::<MockIdlServiceObject>())
        }
    }

    pub unsafe fn qmi_idl_get_service_id(
        service: QmiIdlServiceObjectType,
        service_id: *mut u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if service_id.is_null() {
            return -47;
        }
        *service_id = m.service_id;
        0
    }

    pub unsafe fn qmi_idl_get_idl_version(
        service: QmiIdlServiceObjectType,
        idl_version: *mut u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if idl_version.is_null() {
            return -47;
        }
        *idl_version = m.idl_version;
        0
    }

    pub unsafe fn qmi_idl_get_max_service_len(
        service: QmiIdlServiceObjectType,
        service_len: *mut u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if service_len.is_null() {
            return -47;
        }
        *service_len = m.max_service_len;
        0
    }

    pub unsafe fn qmi_idl_get_max_message_len(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        message_id: u16,
        message_len: *mut u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if message_len.is_null() {
            return -47;
        }
        if message_id == m.unknown_msg_id {
            return -43;
        }
        *message_len = m.max_message_len;
        0
    }

    pub unsafe fn qmi_idl_get_message_c_struct_len(
        service: QmiIdlServiceObjectType,
        msg_type: i32,
        message_id: u16,
        c_struct_len: *mut u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if c_struct_len.is_null() {
            return -47;
        }
        if message_id == m.unknown_msg_id {
            return -43;
        }
        *c_struct_len = match msg_type {
            0 => m.req_c_struct_len,
            1 => m.resp_c_struct_len,
            2 => m.ind_c_struct_len,
            _ => return -47,
        };
        0
    }

    pub unsafe fn qmi_idl_message_encode(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        message_id: u16,
        p_src: *const c_void,
        src_len: u32,
        p_dst: *mut c_void,
        dst_len: u32,
        dst_encoded_len: *mut u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if message_id == m.unknown_msg_id {
            return -43;
        }
        if m.force_encode_rc != 0 {
            return m.force_encode_rc;
        }
        if dst_encoded_len.is_null() {
            return -47;
        }
        if src_len == 0 {
            *dst_encoded_len = 0;
            return 0;
        }
        if p_src.is_null() || p_dst.is_null() {
            return -47;
        }
        if dst_len < src_len {
            return -41;
        }
        ptr::copy_nonoverlapping(p_src.cast::<u8>(), p_dst.cast::<u8>(), src_len as usize);
        *dst_encoded_len = src_len;
        0
    }

    pub unsafe fn qmi_idl_message_decode(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        message_id: u16,
        p_src: *const c_void,
        src_len: u32,
        p_dst: *mut c_void,
        dst_len: u32,
    ) -> i32 {
        let Some(m) = as_mock(service) else {
            return -47;
        };
        if message_id == m.unknown_msg_id {
            return -43;
        }
        if m.force_decode_rc != 0 {
            return m.force_decode_rc;
        }
        if !p_dst.is_null() && dst_len > 0 {
            ptr::write_bytes(p_dst.cast::<u8>(), 0, dst_len as usize);
        }
        let copy_len = (src_len as usize).min(dst_len as usize);
        if copy_len > 0 && !p_src.is_null() && !p_dst.is_null() {
            ptr::copy_nonoverlapping(p_src.cast::<u8>(), p_dst.cast::<u8>(), copy_len);
        }
        0
    }

    pub unsafe fn qmi_idl_encode_resp_tlv(
        qmi_result: u16,
        qmi_error: u16,
        dst: *mut c_void,
        dst_len: u32,
    ) -> i32 {
        if dst.is_null() || dst_len < 7 {
            return -47;
        }
        let out = dst.cast::<u8>();
        let r = qmi_result.to_le_bytes();
        let e = qmi_error.to_le_bytes();
        *out.add(0) = 0x02;
        *out.add(1) = 0x04;
        *out.add(2) = 0x00;
        *out.add(3) = r[0];
        *out.add(4) = r[1];
        *out.add(5) = e[0];
        *out.add(6) = e[1];
        0
    }

    pub fn qmi_idl_get_std_resp_tlv_len() -> u32 {
        7
    }
}

#[inline]
pub unsafe fn encode_std_resp_tlv(qmi_result: u16, qmi_error: u16, dst: &mut [u8]) -> i32 {
    idl::qmi_idl_encode_resp_tlv(
        qmi_result,
        qmi_error,
        dst.as_mut_ptr().cast::<c_void>(),
        dst.len() as u32,
    )
}
