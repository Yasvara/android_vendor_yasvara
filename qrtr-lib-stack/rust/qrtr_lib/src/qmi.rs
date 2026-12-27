// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact table-driven QMI TLV encoder/decoder for userspace `libqrtr.so`
//! (`QMI_STRUCT = 10`, `QMI_STRING = 11`, basic types `3..=9`).

use core::ffi::{c_int, c_void};

use crate::abi::{
    QmiElemInfo, QrtrPacket, EFAULT, EINVAL, EMSGSIZE, NO_ARRAY, QMI_DATA_LEN, QMI_EOTI,
    QMI_HEADER_SIZE, QMI_OPT_FLAG, QMI_STRING, QMI_STRUCT, QMI_TLV_HEADER_SIZE, QRTR_TYPE_DATA,
    STATIC_ARRAY,
};
use crate::neon;

const MAX_NESTING_DEPTH: i32 = 16;

#[inline]
fn is_basic_type(dt: u32) -> bool {
    (3..=9).contains(&dt)
}

#[inline]
unsafe fn skip_to_next_elem(mut ei: *const QmiElemInfo, level: i32) -> *const QmiElemInfo {
    if level > 1 {
        return ei.add(1);
    }
    let tag = (*ei).tlv_type;
    loop {
        ei = ei.add(1);
        if (*ei).data_type == QMI_EOTI || (*ei).tlv_type != tag {
            return ei;
        }
    }
}

/// Computes minimum mandatory encoded byte length (returns `None` on overflow / depth violation).
unsafe fn qmi_calc_min_msg_len(mut ei: *const QmiElemInfo, level: i32) -> Option<u32> {
    if ei.is_null() {
        return Some(0);
    }
    if level > MAX_NESTING_DEPTH {
        return None;
    }

    let mut msg_len: u32 = 0;
    loop {
        let dt = (*ei).data_type;
        if dt == QMI_OPT_FLAG {
            ei = skip_to_next_elem(ei, level);
            continue;
        }
        if dt == QMI_EOTI {
            return Some(msg_len);
        }

        if dt == QMI_DATA_LEN {
            let dl_sz = if (*ei).elem_size == 1 { 1u32 } else { 2u32 };
            msg_len = msg_len.checked_add(dl_sz)?;
        } else if dt == QMI_STRUCT {
            let sub = qmi_calc_min_msg_len((*ei).ei_array as *const QmiElemInfo, level + 1)?;
            msg_len = msg_len.checked_add(sub)?;
            if level == 1 {
                msg_len = msg_len.checked_add(QMI_TLV_HEADER_SIZE as u32)?;
            }
        } else if dt == QMI_STRING {
            if level > 1 {
                let len_sz = if (*ei).elem_len > 0x100 { 2u32 } else { 1u32 };
                msg_len = msg_len.checked_add(len_sz)?;
            }
            let bytes = (*ei).elem_len.checked_mul((*ei).elem_size)?;
            msg_len = msg_len.checked_add(bytes)?;
            if level == 1 {
                msg_len = msg_len.checked_add(QMI_TLV_HEADER_SIZE as u32)?;
            }
        } else {
            let bytes = (*ei).elem_len.checked_mul((*ei).elem_size)?;
            msg_len = msg_len.checked_add(bytes)?;
            if level == 1 {
                msg_len = msg_len.checked_add(QMI_TLV_HEADER_SIZE as u32)?;
            }
        }

        ei = ei.add(1);
    }
}

#[inline]
unsafe fn qmi_encode_basic_elem(
    dst: *mut u8,
    src: *const u8,
    elem_len: u32,
    elem_size: u32,
) -> Result<u32, c_int> {
    let total = elem_len.checked_mul(elem_size).ok_or(-EINVAL)?;
    if total > 0 {
        neon::bulk_copy(dst, src, total as usize);
    }
    Ok(total)
}

unsafe fn qmi_encode_struct_elem(
    ei: *const QmiElemInfo,
    mut dst: *mut u8,
    mut src: *const u8,
    elem_len: u32,
    out_buf_len: u32,
    enc_level: i32,
) -> c_int {
    if enc_level > MAX_NESTING_DEPTH {
        return -EINVAL;
    }
    let nested = (*ei).ei_array as *const QmiElemInfo;
    let stride = (*ei).elem_size as usize;
    let mut encoded: u32 = 0;

    for _ in 0..elem_len {
        let Some(rem) = out_buf_len.checked_sub(encoded) else {
            return -EINVAL;
        };
        let rc = qmi_encode(nested, dst, src, rem, enc_level);
        if rc < 0 {
            return rc;
        }
        let step = rc as u32;
        let Some(next) = encoded.checked_add(step) else {
            return -EINVAL;
        };
        encoded = next;
        dst = dst.add(step as usize);
        src = src.add(stride);
    }

    encoded as c_int
}

unsafe fn qmi_encode_string_elem(
    ei: *const QmiElemInfo,
    dst: *mut u8,
    src: *const u8,
    out_buf_len: u32,
    enc_level: i32,
) -> c_int {
    let max_len = (*ei).elem_len;
    let elem_size = (*ei).elem_size;
    let scan_cap = (max_len as usize).saturating_add(1);
    let str_len_usize = neon::bounded_strnlen(src, scan_cap);
    if str_len_usize > max_len as usize {
        return -EINVAL;
    }
    let str_len = str_len_usize as u32;
    let Some(byte_len) = str_len.checked_mul(elem_size) else {
        return -EINVAL;
    };

    let prefix_len: u32 = if enc_level == 1 {
        let Some(needed) = byte_len.checked_add(QMI_TLV_HEADER_SIZE as u32) else {
            return -EINVAL;
        };
        if out_buf_len < needed {
            return -EINVAL;
        }
        0
    } else {
        let len_sz: u32 = if max_len > 0x100 { 2 } else { 1 };
        let Some(needed) = byte_len.checked_add(len_sz) else {
            return -EINVAL;
        };
        if out_buf_len < needed {
            return -EINVAL;
        }
        let len_le = str_len.to_le_bytes();
        neon::bulk_copy(dst, len_le.as_ptr(), len_sz as usize);
        len_sz
    };

    if byte_len > 0 {
        neon::bulk_copy(dst.add(prefix_len as usize), src, byte_len as usize);
    }

    match prefix_len.checked_add(byte_len) {
        Some(total) if total <= i32::MAX as u32 => total as c_int,
        _ => -EINVAL,
    }
}

unsafe fn qmi_encode(
    ei_array: *const QmiElemInfo,
    out_buf: *mut u8,
    in_c_struct: *const u8,
    out_buf_len: u32,
    enc_level: i32,
) -> c_int {
    if ei_array.is_null() || (*ei_array).data_type == QMI_EOTI {
        return 0;
    }
    if enc_level > MAX_NESTING_DEPTH {
        return -EINVAL;
    }

    let tlv_overhead: u32 = if enc_level == 1 {
        QMI_TLV_HEADER_SIZE as u32
    } else {
        0
    };
    let mut buf_tlv = out_buf;
    let mut buf_dst = out_buf.add(tlv_overhead as usize);

    let mut encoded_bytes: u32 = 0;
    let mut tlv_len: u32 = 0;
    let mut data_len_value: u32 = 0;
    let mut update_tlv_len = false;
    let mut ei = ei_array;

    while (*ei).data_type != QMI_EOTI {
        let offset = (*ei).offset as usize;
        let tlv_type = (*ei).tlv_type;

        let elem_count: u32 = match (*ei).array_type {
            STATIC_ARRAY => {
                data_len_value = (*ei).elem_len;
                data_len_value
            }
            NO_ARRAY => {
                data_len_value = 1;
                1
            }
            _ => {
                if data_len_value == 0 || data_len_value > (*ei).elem_len {
                    return -EINVAL;
                }
                data_len_value
            }
        };

        let dt = (*ei).data_type;
        if dt == QMI_OPT_FLAG {
            let flag = *in_c_struct.add(offset);
            if flag == 0 {
                ei = skip_to_next_elem(ei, enc_level);
            } else {
                ei = ei.add(1);
            }
        } else if dt == QMI_DATA_LEN {
            let elem_sz = (*ei).elem_size;
            if elem_sz == 0 || elem_sz > 4 {
                return -EINVAL;
            }
            let mut raw_len = [0u8; 4];
            neon::bulk_copy(raw_len.as_mut_ptr(), in_c_struct.add(offset), elem_sz as usize);
            data_len_value = u32::from_le_bytes(raw_len);

            let wire_len_sz: u32 = if elem_sz == 1 { 1 } else { 2 };
            let Some(needed) = encoded_bytes
                .checked_add(wire_len_sz)
                .and_then(|v| v.checked_add(tlv_overhead))
            else {
                return -EINVAL;
            };
            if out_buf_len < needed {
                return -EINVAL;
            }
            let val_bytes = data_len_value.to_le_bytes();
            neon::bulk_copy(buf_dst, val_bytes.as_ptr(), wire_len_sz as usize);

            encoded_bytes = match encoded_bytes.checked_add(wire_len_sz) {
                Some(v) => v,
                None => return -EINVAL,
            };
            tlv_len = match tlv_len.checked_add(wire_len_sz) {
                Some(v) => v,
                None => return -EINVAL,
            };
            buf_dst = buf_dst.add(wire_len_sz as usize);
            ei = ei.add(1);

            if data_len_value == 0 {
                ei = skip_to_next_elem(ei, enc_level);
                update_tlv_len = true;
            } else {
                // Keep TLV open for the immediately following array element.
                continue;
            }
        } else {
            let written: u32 = if is_basic_type(dt) {
                let Some(bytes) = elem_count.checked_mul((*ei).elem_size) else {
                    return -EINVAL;
                };
                let Some(needed) = encoded_bytes
                    .checked_add(bytes)
                    .and_then(|v| v.checked_add(tlv_overhead))
                else {
                    return -EINVAL;
                };
                if out_buf_len < needed {
                    return -EINVAL;
                }
                match qmi_encode_basic_elem(
                    buf_dst,
                    in_c_struct.add(offset),
                    elem_count,
                    (*ei).elem_size,
                ) {
                    Ok(n) => n,
                    Err(e) => return e,
                }
            } else if dt == QMI_STRUCT {
                let Some(rem) = out_buf_len
                    .checked_sub(encoded_bytes)
                    .and_then(|v| v.checked_sub(tlv_overhead))
                else {
                    return -EINVAL;
                };
                let rc = qmi_encode_struct_elem(
                    ei,
                    buf_dst,
                    in_c_struct.add(offset),
                    elem_count,
                    rem,
                    enc_level + 1,
                );
                if rc < 0 {
                    return rc;
                }
                rc as u32
            } else if dt == QMI_STRING {
                let Some(rem) = out_buf_len.checked_sub(encoded_bytes) else {
                    return -EINVAL;
                };
                let rc = qmi_encode_string_elem(
                    ei,
                    buf_dst,
                    in_c_struct.add(offset),
                    rem,
                    enc_level,
                );
                if rc < 0 {
                    return rc;
                }
                rc as u32
            } else {
                return -EINVAL;
            };

            encoded_bytes = match encoded_bytes.checked_add(written) {
                Some(v) => v,
                None => return -EINVAL,
            };
            tlv_len = match tlv_len.checked_add(written) {
                Some(v) => v,
                None => return -EINVAL,
            };
            buf_dst = buf_dst.add(written as usize);
            update_tlv_len = true;
            ei = ei.add(1);
        }

        if enc_level == 1 && update_tlv_len {
            if tlv_len > u16::MAX as u32 {
                return -EINVAL;
            }
            update_tlv_len = false;
            *buf_tlv = tlv_type;
            *buf_tlv.add(1) = (tlv_len & 0xff) as u8;
            *buf_tlv.add(2) = ((tlv_len >> 8) & 0xff) as u8;
            encoded_bytes = match encoded_bytes.checked_add(QMI_TLV_HEADER_SIZE as u32) {
                Some(v) => v,
                None => return -EINVAL,
            };
            tlv_len = 0;
            buf_tlv = buf_dst;
            buf_dst = buf_dst.add(QMI_TLV_HEADER_SIZE);
        }
    }

    if encoded_bytes > i32::MAX as u32 {
        return -EINVAL;
    }
    encoded_bytes as c_int
}

#[inline]
unsafe fn qmi_decode_basic_elem(
    dst: *mut u8,
    src: *const u8,
    elem_len: u32,
    elem_size: u32,
    in_buf_len: u32,
) -> c_int {
    let Some(total) = elem_len.checked_mul(elem_size) else {
        return -EINVAL;
    };
    if in_buf_len < total || total > i32::MAX as u32 {
        return -EINVAL;
    }
    if total > 0 {
        neon::bulk_copy(dst, src, total as usize);
    }
    total as c_int
}

unsafe fn qmi_decode_struct_elem(
    ei: *const QmiElemInfo,
    mut dst: *mut u8,
    mut src: *const u8,
    elem_len: u32,
    tlv_len: u32,
    dec_level: i32,
    in_buf_len: u32,
) -> c_int {
    if enc_depth_exceeded(dec_level) || in_buf_len < tlv_len {
        return -EINVAL;
    }

    let nested = (*ei).ei_array as *const QmiElemInfo;
    let stride = (*ei).elem_size as usize;
    let mut decoded: u32 = 0;
    let mut i: u32 = 0;

    while i < elem_len && decoded < tlv_len {
        let rc = qmi_decode(nested, dst, src, tlv_len - decoded, dec_level);
        if rc < 0 {
            return rc;
        }
        let step = rc as u32;
        let Some(next) = decoded.checked_add(step) else {
            return -EINVAL;
        };
        decoded = next;
        src = src.add(step as usize);
        dst = dst.add(stride);
        i += 1;
    }

    if dec_level < 3 {
        if decoded == tlv_len {
            return tlv_len as c_int;
        }
    } else if i >= elem_len && decoded <= tlv_len {
        return decoded as c_int;
    }

    -EFAULT
}

#[inline]
fn enc_depth_exceeded(level: i32) -> bool {
    level > MAX_NESTING_DEPTH
}

unsafe fn qmi_decode_string_elem(
    ei: *const QmiElemInfo,
    dst: *mut u8,
    src: *const u8,
    tlv_len: u32,
    dec_level: i32,
    in_buf_len: u32,
) -> c_int {
    let (str_len, prefix_len): (u32, u32) = if dec_level == 1 {
        (tlv_len, 0)
    } else {
        let len_sz: u32 = if (*ei).elem_len > 0x100 { 2 } else { 1 };
        let mut raw_len = [0u8; 4];
        let rc = qmi_decode_basic_elem(raw_len.as_mut_ptr(), src, 1, len_sz, in_buf_len);
        if rc < 0 {
            return rc;
        }
        (u32::from_le_bytes(raw_len), rc as u32)
    };

    if str_len > (*ei).elem_len {
        return -EINVAL;
    }
    if str_len > tlv_len {
        return -EFAULT;
    }

    let Some(rem) = in_buf_len.checked_sub(prefix_len) else {
        return -EINVAL;
    };
    let rc = qmi_decode_basic_elem(dst, src.add(prefix_len as usize), str_len, (*ei).elem_size, rem);
    if rc < 0 {
        return rc;
    }
    *dst.add(str_len as usize) = 0;

    match prefix_len.checked_add(rc as u32) {
        Some(total) if total <= i32::MAX as u32 => total as c_int,
        _ => -EINVAL,
    }
}

unsafe fn qmi_decode(
    ei_array: *const QmiElemInfo,
    out_c_struct: *mut u8,
    mut buf: *const u8,
    in_buf_len: u32,
    dec_level: i32,
) -> c_int {
    if in_buf_len == 0 {
        return 0;
    }
    if ei_array.is_null() || dec_level > MAX_NESTING_DEPTH {
        return -EINVAL;
    }

    let mut decoded_bytes: u32 = 0;
    let mut data_len_value: u32 = 0;
    let mut cur_ei = ei_array;

    while decoded_bytes < in_buf_len {
        let mut tlv_len: u32;

        if dec_level == 1 {
            let Some(hdr_end) = decoded_bytes.checked_add(QMI_TLV_HEADER_SIZE as u32) else {
                return -EINVAL;
            };
            if hdr_end > in_buf_len {
                return -EINVAL;
            }
            let tlv_type = *buf;
            tlv_len = u16::from_le_bytes([*buf.add(1), *buf.add(2)]) as u32;
            cur_ei = neon::find_ei(ei_array, tlv_type);

            if cur_ei.is_null() {
                if tlv_type <= 0x0f {
                    return -EINVAL;
                }
                // Unknown optional TLV (>= 0x10): skip cleanly.
                let Some(next) = hdr_end.checked_add(tlv_len) else {
                    return -EINVAL;
                };
                if next > in_buf_len {
                    return -EINVAL;
                }
                buf = buf.add(QMI_TLV_HEADER_SIZE + tlv_len as usize);
                decoded_bytes = next;
                continue;
            }

            buf = buf.add(QMI_TLV_HEADER_SIZE);
            decoded_bytes = hdr_end;
        } else {
            if (*cur_ei).data_type == QMI_EOTI {
                break;
            }
            tlv_len = in_buf_len - decoded_bytes;
        }

        let mut field_ptr = out_c_struct.add((*cur_ei).offset as usize);

        if (*cur_ei).data_type == QMI_OPT_FLAG {
            *field_ptr = 1;
            cur_ei = cur_ei.add(1);
            field_ptr = out_c_struct.add((*cur_ei).offset as usize);
        }

        if (*cur_ei).data_type == QMI_DATA_LEN {
            let dl_sz: u32 = if (*cur_ei).elem_size == 1 { 1 } else { 2 };
            let mut raw_len = [0u8; 4];
            let rc = qmi_decode_basic_elem(
                raw_len.as_mut_ptr(),
                buf,
                1,
                dl_sz,
                in_buf_len - decoded_bytes,
            );
            if rc < 0 {
                return rc;
            }
            if tlv_len < dl_sz {
                return -EINVAL;
            }
            data_len_value = u32::from_le_bytes(raw_len);
            // Bit-exact match with stock libqrtr.so: QMI IDL *_len fields are u32.
            *(field_ptr as *mut u32) = data_len_value;

            tlv_len -= dl_sz;
            decoded_bytes = match decoded_bytes.checked_add(rc as u32) {
                Some(v) => v,
                None => return -EINVAL,
            };
            buf = buf.add(rc as usize);
            cur_ei = cur_ei.add(1);
            field_ptr = out_c_struct.add((*cur_ei).offset as usize);
        }

        match (*cur_ei).array_type {
            STATIC_ARRAY => {
                data_len_value = (*cur_ei).elem_len;
            }
            NO_ARRAY => {
                data_len_value = 1;
            }
            _ => {
                if data_len_value > (*cur_ei).elem_len {
                    return -EINVAL;
                }
            }
        }

        let rem = in_buf_len - decoded_bytes;
        let dt = (*cur_ei).data_type;
        let rc = if is_basic_type(dt) {
            qmi_decode_basic_elem(field_ptr, buf, data_len_value, (*cur_ei).elem_size, rem)
        } else if dt == QMI_STRUCT {
            qmi_decode_struct_elem(
                cur_ei,
                field_ptr,
                buf,
                data_len_value,
                tlv_len,
                dec_level + 1,
                rem,
            )
        } else if dt == QMI_STRING {
            qmi_decode_string_elem(cur_ei, field_ptr, buf, tlv_len, dec_level, rem)
        } else {
            return -EINVAL;
        };

        if rc < 0 {
            return rc;
        }
        decoded_bytes = match decoded_bytes.checked_add(rc as u32) {
            Some(v) => v,
            None => return -EINVAL,
        };
        buf = buf.add(rc as usize);
        cur_ei = cur_ei.add(1);
    }

    if decoded_bytes > i32::MAX as u32 {
        return -EINVAL;
    }
    decoded_bytes as c_int
}

/// Bit-exact `qmi_encode_message`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qmi_encode_message(
    pkt: *mut QrtrPacket,
    msg_type: u32,
    msg_id: u32,
    txn_id: u32,
    c_struct: *const c_void,
    ei: *mut QmiElemInfo,
) -> isize {
    if pkt.is_null() {
        return -(EINVAL as isize);
    }
    let pkt_ref = &mut *pkt;
    if pkt_ref.data.is_null() {
        return -(EINVAL as isize);
    }

    let buf = pkt_ref.data as *mut u8;
    let cap = pkt_ref.data_len;

    let encoded: usize = if c_struct.is_null() {
        match qmi_calc_min_msg_len(ei as *const QmiElemInfo, 1) {
            Some(0) => {}
            _ => return -(EINVAL as isize),
        }
        if cap < QMI_HEADER_SIZE {
            return -(EMSGSIZE as isize);
        }
        0
    } else {
        if cap < QMI_HEADER_SIZE {
            return -(EMSGSIZE as isize);
        }
        let body_cap = (cap - QMI_HEADER_SIZE).min(u32::MAX as usize) as u32;
        let rc = qmi_encode(
            ei as *const QmiElemInfo,
            buf.add(QMI_HEADER_SIZE),
            c_struct as *const u8,
            body_cap,
            1,
        );
        if rc < 0 {
            return rc as isize;
        }
        rc as usize
    };

    if encoded > u16::MAX as usize {
        return -(EMSGSIZE as isize);
    }

    *buf = msg_type as u8;
    let txn_le = (txn_id as u16).to_le_bytes();
    let msg_le = (msg_id as u16).to_le_bytes();
    let len_le = (encoded as u16).to_le_bytes();
    *buf.add(1) = txn_le[0];
    *buf.add(2) = txn_le[1];
    *buf.add(3) = msg_le[0];
    *buf.add(4) = msg_le[1];
    *buf.add(5) = len_le[0];
    *buf.add(6) = len_le[1];

    let total = encoded + QMI_HEADER_SIZE;
    pkt_ref.pkt_type = QRTR_TYPE_DATA;
    pkt_ref.data_len = total;
    total as isize
}

/// Bit-exact `qmi_decode_header`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qmi_decode_header(
    pkt: *const QrtrPacket,
    msg_id: *mut u32,
) -> c_int {
    if pkt.is_null() || msg_id.is_null() {
        return -EINVAL;
    }
    let pkt_ref = &*pkt;
    if pkt_ref.data.is_null() || pkt_ref.data_len < QMI_HEADER_SIZE {
        return -EINVAL;
    }

    let buf = pkt_ref.data as *const u8;
    let hdr_msg_len = u16::from_le_bytes([*buf.add(5), *buf.add(6)]) as usize;
    if pkt_ref.data_len - QMI_HEADER_SIZE != hdr_msg_len {
        return -EINVAL;
    }

    *msg_id = u16::from_le_bytes([*buf.add(3), *buf.add(4)]) as u32;
    0
}

/// Bit-exact `qmi_decode_message`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qmi_decode_message(
    c_struct: *mut c_void,
    txn_id: *mut u32,
    pkt: *const QrtrPacket,
    msg_type: u32,
    msg_id: u32,
    ei: *mut QmiElemInfo,
) -> c_int {
    if c_struct.is_null() || ei.is_null() || pkt.is_null() {
        return -EINVAL;
    }
    let pkt_ref = &*pkt;
    if pkt_ref.data.is_null() || pkt_ref.data_len < QMI_HEADER_SIZE {
        return -EINVAL;
    }

    let buf = pkt_ref.data as *const u8;
    let hdr_type = *buf as u32;
    let hdr_txn = u16::from_le_bytes([*buf.add(1), *buf.add(2)]) as u32;
    let hdr_msg_id = u16::from_le_bytes([*buf.add(3), *buf.add(4)]) as u32;

    if hdr_type != msg_type || hdr_msg_id != msg_id {
        return -EINVAL;
    }
    if !txn_id.is_null() {
        *txn_id = hdr_txn;
    }

    let body_len = pkt_ref.data_len - QMI_HEADER_SIZE;
    if body_len > u32::MAX as usize {
        return -EINVAL;
    }
    qmi_decode(
        ei as *const QmiElemInfo,
        c_struct as *mut u8,
        buf.add(QMI_HEADER_SIZE),
        body_len as u32,
        1,
    )
}
