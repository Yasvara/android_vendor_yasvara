// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Shared Rust QRTR/QMI protocol crate for Yasvara OS vendor daemons.

pub mod log;
pub mod qmi;
pub mod qrtr;
pub mod sys;

#[cfg(test)]
mod tests {
    use crate::qmi::{
        find_tlv, read_result_tlv, QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_RESP,
        QMI_ERR_INVALID_ARG, QMI_ERR_NONE, QMI_RESULT_FAILURE, QMI_RESULT_SUCCESS,
    };
    use crate::qrtr::{QrtrCtrlPkt, QRTR_TYPE_NEW_SERVER};
    use crate::sys::crc32c;

    #[test]
    fn test_qrtr_ctrl_pkt_roundtrip() {
        let p = QrtrCtrlPkt::server(QRTR_TYPE_NEW_SERVER, 0x40, 0x101, 1, 42);
        let bytes = p.to_le_bytes();
        assert_eq!(bytes.len(), 20);
        assert_eq!(QrtrCtrlPkt::from_le_bytes(&bytes), Some(p));
        assert_eq!(QrtrCtrlPkt::from_le_bytes(&[1, 2, 3]), None);
    }

    #[test]
    fn test_qmi_codec_and_malformed_bounds() {
        let mut buf = [0u8; 64];
        let mut w = QmiWriter::new(&mut buf, QMI_CTL_RESP, 0x1234, 0x0021).unwrap();
        assert!(w.put_ok());
        assert!(w.put_u32(0x10, 0xDEAD_BEEF));
        assert!(w.put_tlv(0x11, b"yasvara"));
        let n = w.finish();

        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.ctl_flag, QMI_CTL_RESP);
        assert_eq!(hdr.txn_id, 0x1234);
        assert_eq!(hdr.msg_id, 0x0021);
        assert_eq!(
            read_result_tlv(payload),
            Some((QMI_RESULT_SUCCESS, QMI_ERR_NONE))
        );
        assert_eq!(find_tlv(payload, 0x11), Some(b"yasvara".as_slice()));

        // Truncated header / oversized TLV must never panic
        assert_eq!(QmiHeader::decode(&buf[..6]), None);
        let bad_tlv = [0x10u8, 0xFF, 0x00, 1, 2];
        assert_eq!(QmiTlvIter::new(&bad_tlv).count(), 0);

        // Error result helper
        let mut err_buf = [0u8; 32];
        let mut ew = QmiWriter::new(&mut err_buf, QMI_CTL_RESP, 1, 2).unwrap();
        assert!(ew.put_err(QMI_ERR_INVALID_ARG));
        let en = ew.finish();
        let (_, ep) = QmiHeader::decode(&err_buf[..en]).unwrap();
        assert_eq!(
            read_result_tlv(ep),
            Some((QMI_RESULT_FAILURE, QMI_ERR_INVALID_ARG))
        );
    }

    #[test]
    fn test_crc32c_rfc3720() {
        assert_eq!(crc32c(0, b"123456789"), 0xE306_9283);
    }
}
