//! 7-byte QMI wire header codec and `libqmi_encdec.so` FFI bindings.

use alloc::vec::Vec;
use core::ffi::c_void;

use crate::abi::{
    QmiIdlServiceObjectType, QMI_CLIENT_PARAM_ERR, QMI_MEMCOPY_ERROR, QMI_NO_ERR,
};

pub const QMI_HEADER_SIZE: usize = 7;

pub const QMI_REQUEST_CONTROL_FLAG: u8 = 0x00;
pub const QMI_RESPONSE_CONTROL_FLAG: u8 = 0x02;
pub const QMI_INDICATION_CONTROL_FLAG: u8 = 0x04;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmiIdlTypeOfMessage {
    Request = 0,
    Response = 1,
    Indication = 2,
}

impl QmiIdlTypeOfMessage {
    #[inline]
    pub const fn to_cntl_flag(self) -> u8 {
        match self {
            Self::Request => QMI_REQUEST_CONTROL_FLAG,
            Self::Response => QMI_RESPONSE_CONTROL_FLAG,
            Self::Indication => QMI_INDICATION_CONTROL_FLAG,
        }
    }

    #[inline]
    pub const fn from_cntl_flag(cntl_flag: u8) -> Option<Self> {
        match cntl_flag {
            QMI_REQUEST_CONTROL_FLAG => Some(Self::Request),
            QMI_RESPONSE_CONTROL_FLAG => Some(Self::Response),
            QMI_INDICATION_CONTROL_FLAG => Some(Self::Indication),
            _ => None,
        }
    }
}

/// 7-byte QMI wire header (`cntl_flag: u8`, `txn_id: u16 LE`, `msg_id: u16 LE`, `msg_len: u16 LE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub const fn encode(&self) -> [u8; QMI_HEADER_SIZE] {
        let txn = self.txn_id.to_le_bytes();
        let msg = self.msg_id.to_le_bytes();
        let len = self.msg_len.to_le_bytes();
        [
            self.cntl_flag,
            txn[0],
            txn[1],
            msg[0],
            msg[1],
            len[0],
            len[1],
        ]
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), i32> {
        if dst.len() < QMI_HEADER_SIZE {
            return Err(QMI_MEMCOPY_ERROR);
        }
        dst[..QMI_HEADER_SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self, i32> {
        if src.len() < QMI_HEADER_SIZE {
            return Err(QMI_CLIENT_PARAM_ERR);
        }
        Ok(Self {
            cntl_flag: src[0],
            txn_id: u16::from_le_bytes([src[1], src[2]]),
            msg_id: u16::from_le_bytes([src[3], src[4]]),
            msg_len: u16::from_le_bytes([src[5], src[6]]),
        })
    }

    pub fn build_frame(&self, payload: &[u8]) -> Result<Vec<u8>, i32> {
        let msg_len = u16::try_from(payload.len()).map_err(|_| QMI_CLIENT_PARAM_ERR)?;
        let header = Self { msg_len, ..*self };
        let mut frame = Vec::with_capacity(QMI_HEADER_SIZE + payload.len());
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    pub fn parse_frame(buf: &[u8]) -> Result<(Self, &[u8]), i32> {
        let header = Self::decode(buf)?;
        let total = QMI_HEADER_SIZE
            .checked_add(header.msg_len as usize)
            .ok_or(QMI_CLIENT_PARAM_ERR)?;
        if buf.len() < total {
            return Err(QMI_CLIENT_PARAM_ERR);
        }
        Ok((header, &buf[QMI_HEADER_SIZE..total]))
    }
}

#[cfg(not(test))]
pub mod encdec {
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
    }
}

#[cfg(test)]
pub mod encdec {
    use core::ffi::c_void;
    use core::ptr;

    use crate::abi::{
        QmiIdlServiceObjectType, QMI_CLIENT_PARAM_ERR, QMI_MEMCOPY_ERROR, QMI_NO_ERR,
    };

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct MockIdlServiceObject {
        pub service_id: u32,
        pub idl_version: u32,
        pub max_service_len: u32,
        pub max_message_len: u32,
        pub c_struct_len: u32,
        pub force_err: i32,
    }

    impl MockIdlServiceObject {
        pub fn as_handle(&mut self) -> QmiIdlServiceObjectType {
            (self as *mut Self).cast::<c_void>()
        }
    }

    #[inline]
    unsafe fn as_mock<'a>(service: QmiIdlServiceObjectType) -> Result<&'a MockIdlServiceObject, i32> {
        if service.is_null() {
            return Err(QMI_CLIENT_PARAM_ERR);
        }
        let mock = &*service.cast::<MockIdlServiceObject>();
        if mock.force_err != QMI_NO_ERR {
            return Err(mock.force_err);
        }
        Ok(mock)
    }

    pub unsafe fn qmi_idl_get_service_id(
        service: QmiIdlServiceObjectType,
        service_id: *mut u32,
    ) -> i32 {
        if service_id.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        match as_mock(service) {
            Ok(m) => {
                *service_id = m.service_id;
                QMI_NO_ERR
            }
            Err(e) => e,
        }
    }

    pub unsafe fn qmi_idl_get_idl_version(
        service: QmiIdlServiceObjectType,
        idl_version: *mut u32,
    ) -> i32 {
        if idl_version.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        match as_mock(service) {
            Ok(m) => {
                *idl_version = m.idl_version;
                QMI_NO_ERR
            }
            Err(e) => e,
        }
    }

    pub unsafe fn qmi_idl_get_max_service_len(
        service: QmiIdlServiceObjectType,
        service_len: *mut u32,
    ) -> i32 {
        if service_len.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        match as_mock(service) {
            Ok(m) => {
                *service_len = m.max_service_len;
                QMI_NO_ERR
            }
            Err(e) => e,
        }
    }

    pub unsafe fn qmi_idl_get_max_message_len(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        _message_id: u16,
        message_len: *mut u32,
    ) -> i32 {
        if message_len.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        match as_mock(service) {
            Ok(m) => {
                *message_len = m.max_message_len;
                QMI_NO_ERR
            }
            Err(e) => e,
        }
    }

    pub unsafe fn qmi_idl_get_message_c_struct_len(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        _message_id: u16,
        c_struct_len: *mut u32,
    ) -> i32 {
        if c_struct_len.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        match as_mock(service) {
            Ok(m) => {
                *c_struct_len = m.c_struct_len;
                QMI_NO_ERR
            }
            Err(e) => e,
        }
    }

    pub unsafe fn qmi_idl_message_encode(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        _message_id: u16,
        p_src: *const c_void,
        src_len: u32,
        p_dst: *mut c_void,
        dst_len: u32,
        dst_encoded_len: *mut u32,
    ) -> i32 {
        if let Err(e) = as_mock(service) {
            return e;
        }
        if dst_encoded_len.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        if src_len == 0 {
            *dst_encoded_len = 0;
            return QMI_NO_ERR;
        }
        if p_src.is_null() || p_dst.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        if dst_len < src_len {
            return QMI_MEMCOPY_ERROR;
        }
        ptr::copy_nonoverlapping(p_src.cast::<u8>(), p_dst.cast::<u8>(), src_len as usize);
        *dst_encoded_len = src_len;
        QMI_NO_ERR
    }

    pub unsafe fn qmi_idl_message_decode(
        service: QmiIdlServiceObjectType,
        _msg_type: i32,
        _message_id: u16,
        p_src: *const c_void,
        src_len: u32,
        p_dst: *mut c_void,
        dst_len: u32,
    ) -> i32 {
        if let Err(e) = as_mock(service) {
            return e;
        }
        if src_len == 0 {
            return QMI_NO_ERR;
        }
        if p_src.is_null() || p_dst.is_null() {
            return QMI_CLIENT_PARAM_ERR;
        }
        if dst_len < src_len {
            return QMI_MEMCOPY_ERROR;
        }
        ptr::copy_nonoverlapping(p_src.cast::<u8>(), p_dst.cast::<u8>(), src_len as usize);
        QMI_NO_ERR
    }
}

/// Safe wrapper helpers around `libqmi_encdec.so`.
pub unsafe fn idl_get_service_id(service_obj: QmiIdlServiceObjectType) -> Result<u32, i32> {
    if service_obj.is_null() {
        return Err(QMI_CLIENT_PARAM_ERR);
    }
    let mut id = 0u32;
    let rc = encdec::qmi_idl_get_service_id(service_obj, &mut id);
    if rc == QMI_NO_ERR {
        Ok(id)
    } else {
        Err(rc)
    }
}

pub unsafe fn idl_get_idl_version(service_obj: QmiIdlServiceObjectType) -> Result<u32, i32> {
    if service_obj.is_null() {
        return Err(QMI_CLIENT_PARAM_ERR);
    }
    let mut ver = 0u32;
    let rc = encdec::qmi_idl_get_idl_version(service_obj, &mut ver);
    if rc == QMI_NO_ERR {
        Ok(ver)
    } else {
        Err(rc)
    }
}

pub unsafe fn idl_get_max_message_len(
    service_obj: QmiIdlServiceObjectType,
    msg_type: QmiIdlTypeOfMessage,
    msg_id: u16,
) -> Result<u32, i32> {
    if service_obj.is_null() {
        return Err(QMI_CLIENT_PARAM_ERR);
    }
    let mut max_len = 0u32;
    let rc = encdec::qmi_idl_get_max_message_len(service_obj, msg_type as i32, msg_id, &mut max_len);
    if rc == QMI_NO_ERR {
        Ok(max_len)
    } else {
        Err(rc)
    }
}

pub unsafe fn idl_get_max_service_len(service_obj: QmiIdlServiceObjectType) -> Result<u32, i32> {
    if service_obj.is_null() {
        return Err(QMI_CLIENT_PARAM_ERR);
    }
    let mut max_len = 0u32;
    let rc = encdec::qmi_idl_get_max_service_len(service_obj, &mut max_len);
    if rc == QMI_NO_ERR {
        Ok(max_len)
    } else {
        Err(rc)
    }
}

pub unsafe fn idl_message_encode(
    service_obj: QmiIdlServiceObjectType,
    msg_type: i32,
    msg_id: u16,
    p_src: *const c_void,
    src_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
    dst_encoded_len: *mut u32,
) -> i32 {
    if service_obj.is_null() || dst_encoded_len.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }
    encdec::qmi_idl_message_encode(
        service_obj,
        msg_type,
        msg_id,
        p_src,
        src_len,
        p_dst,
        dst_len,
        dst_encoded_len,
    )
}

pub unsafe fn idl_message_decode(
    service_obj: QmiIdlServiceObjectType,
    msg_type: i32,
    msg_id: u16,
    p_src: *const c_void,
    src_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
) -> i32 {
    if service_obj.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }
    encdec::qmi_idl_message_decode(
        service_obj,
        msg_type,
        msg_id,
        p_src,
        src_len,
        p_dst,
        dst_len,
    )
}
