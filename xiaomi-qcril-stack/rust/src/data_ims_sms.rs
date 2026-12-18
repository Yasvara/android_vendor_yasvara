//! Data, IMS, SMS retry (`0x26`), Cell-ID flicker guard, Auto TCP Keep-Alive, and UserAgent.

use core::ffi::{c_char, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::props::set_prop;
use crate::state::{active_slot_index, get_ril_process_instance_id, set_current_mcc_mnc, PthreadMutex};

pub const RIL_E_SUCCESS: u64 = 0;
pub const MAX_SUB_SLOTS: usize = 2;
pub const SMS_RP_CAUSE_NETWORK_OUT_OF_ORDER: i32 = 0x26;

const WMS_RESP_RP_CAUSE_VALID_OFFSET: usize = 0x18;
const WMS_RESP_RP_CAUSE_OFFSET: usize = 0x1c;
const MAX_MCC_MNC_LEN: usize = 7;

/// Ghidra-verified `xiaomi_qcril_sms_retry_need`:
/// checks `rp_cause_valid@+0x18 != 0 && rp_cause@+0x1c == 0x26` and `sub_id < 2`.
pub unsafe fn sms_retry_need_rs(sub_id: u32, wms_resp: *const u8, out_retry: *mut u8) -> u8 {
    let mut need_retry: u8 = 0;

    if !wms_resp.is_null() && (sub_id as usize) < MAX_SUB_SLOTS {
        let rp_cause_valid = ptr::read_unaligned(wms_resp.add(WMS_RESP_RP_CAUSE_VALID_OFFSET));
        let rp_cause = ptr::read_unaligned(wms_resp.add(WMS_RESP_RP_CAUSE_OFFSET) as *const i32);
        if rp_cause_valid != 0 && rp_cause == SMS_RP_CAUSE_NETWORK_OUT_OF_ORDER {
            need_retry = 1;
        }
    }

    if !out_retry.is_null() {
        ptr::write(out_retry, need_retry);
    }
    need_retry
}

static IMS_PDP_IND_COUNT: AtomicU64 = AtomicU64::new(0);
static IMS_PDP_LAST_STATUS: AtomicU32 = AtomicU32::new(0);

pub unsafe fn ims_pdp_status_unsol_rs(ind: *const c_void) {
    if ind.is_null() {
        return;
    }
    let status = ptr::read_unaligned(ind as *const u8) as u32;
    IMS_PDP_LAST_STATUS.store(status, Ordering::Release);
    IMS_PDP_IND_COUNT.fetch_add(1, Ordering::AcqRel);
}

static FOUR_FIVE_G_V1_COUNT: AtomicU64 = AtomicU64::new(0);
static FOUR_FIVE_G_V2_COUNT: AtomicU64 = AtomicU64::new(0);

pub unsafe fn update_four_point_fiveg_unsol_rs(ind: *const c_void, is_v2: bool) {
    if ind.is_null() {
        return;
    }
    if is_v2 {
        FOUR_FIVE_G_V2_COUNT.fetch_add(1, Ordering::AcqRel);
    } else {
        FOUR_FIVE_G_V1_COUNT.fetch_add(1, Ordering::AcqRel);
    }
}

static TCP_KA_IND_COUNT: AtomicU64 = AtomicU64::new(0);
static TCP_KA_LAST_MSG_ID: AtomicU32 = AtomicU32::new(0);
static TCP_KA_LAST_FIRST_BYTE: AtomicU8 = AtomicU8::new(0);

pub unsafe fn auto_tcp_ka_ind_cd_helper_rs(
    msg_id: u32,
    ind_buf: *const u8,
    ind_len: u32,
) -> u64 {
    TCP_KA_LAST_MSG_ID.store(msg_id, Ordering::Release);
    if !ind_buf.is_null() && ind_len > 0 {
        TCP_KA_LAST_FIRST_BYTE.store(ptr::read_unaligned(ind_buf), Ordering::Release);
    }
    TCP_KA_IND_COUNT.fetch_add(1, Ordering::AcqRel);
    RIL_E_SUCCESS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NrCellIdentity {
    pub valid: bool,
    pub mcc: [u8; 4],
    pub mnc: [u8; 4],
    pub nci: u64,
    pub tac: u32,
    pub pci: i32,
    pub earfcn: i32,
}

impl NrCellIdentity {
    const fn empty() -> Self {
        Self {
            valid: false,
            mcc: [0; 4],
            mnc: [0; 4],
            nci: 0,
            tac: 0,
            pci: -1,
            earfcn: -1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LteCellIdentity {
    pub valid: bool,
    pub mcc: [u8; 4],
    pub mnc: [u8; 4],
    pub ci: i32,
    pub tac: u32,
    pub pci: i32,
    pub earfcn: i32,
}

impl LteCellIdentity {
    const fn empty() -> Self {
        Self {
            valid: false,
            mcc: [0; 4],
            mnc: [0; 4],
            ci: -1,
            tac: 0,
            pci: -1,
            earfcn: -1,
        }
    }
}

static NR_CELL_STATE: PthreadMutex<[NrCellIdentity; MAX_SUB_SLOTS]> =
    PthreadMutex::new([NrCellIdentity::empty(), NrCellIdentity::empty()]);
static LTE_CELL_STATE: PthreadMutex<[LteCellIdentity; MAX_SUB_SLOTS]> =
    PthreadMutex::new([LteCellIdentity::empty(), LteCellIdentity::empty()]);

unsafe fn parse_plmn_part(src: *const c_char) -> Option<[u8; 4]> {
    if src.is_null() {
        return None;
    }
    let mut out = [0u8; 4];
    let mut len = 0usize;
    while len < 3 {
        let b = ptr::read(src.add(len)) as u8;
        if b == 0 {
            break;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        out[len] = b;
        len += 1;
    }
    if len == 0 || ptr::read(src.add(len)) != 0 {
        return None;
    }
    Some(out)
}

pub unsafe fn nr_update_ci_check_rs(
    mcc: *const c_char,
    mnc: *const c_char,
    nci: u64,
    tac: u32,
    pci: i32,
    earfcn: i32,
) -> bool {
    if nci == 0 || nci == u64::MAX || tac == u32::MAX || pci < 0 || earfcn < 0 {
        return false;
    }
    let (Some(mcc_b), Some(mnc_b)) = (parse_plmn_part(mcc), parse_plmn_part(mnc)) else {
        return false;
    };
    let slot = active_slot_index();
    let mut guard = NR_CELL_STATE.lock();
    guard[slot] = NrCellIdentity {
        valid: true,
        mcc: mcc_b,
        mnc: mnc_b,
        nci,
        tac,
        pci,
        earfcn,
    };
    true
}

pub unsafe fn lte_update_ci_check_rs(
    mcc: *const c_char,
    mnc: *const c_char,
    ci: i32,
    tac: u32,
    pci: i32,
    earfcn: i32,
) -> bool {
    if ci <= 0 || ci == i32::MAX || tac == u32::MAX || pci < 0 || earfcn < 0 {
        return false;
    }
    let (Some(mcc_b), Some(mnc_b)) = (parse_plmn_part(mcc), parse_plmn_part(mnc)) else {
        return false;
    };
    let slot = active_slot_index();
    let mut guard = LTE_CELL_STATE.lock();
    guard[slot] = LteCellIdentity {
        valid: true,
        mcc: mcc_b,
        mnc: mnc_b,
        ci,
        tac,
        pci,
        earfcn,
    };
    true
}

static UA_CARD_STATUS: AtomicI32 = AtomicI32::new(-1);
static UA_IMS_SUB_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn useragent_update_card_status_rs(status: i32) {
    UA_CARD_STATUS.store(status, Ordering::Release);
}

pub fn useragent_update_imssubactive_rs(active: bool) {
    UA_IMS_SUB_ACTIVE.store(active, Ordering::Release);
}

/// Concatenates `mcc + mnc` (up to 7 chars) and sets `ril.mcc.mnc0` or `ril.mcc.mnc1`.
pub unsafe fn useragent_update_mccmnc_rs(valid: bool, mcc: *const c_char, mnc: *const c_char) {
    if !valid || mcc.is_null() || mnc.is_null() {
        return;
    }

    let mut combined = [0u8; MAX_MCC_MNC_LEN];
    let mut len = 0usize;

    let mut i = 0usize;
    while len < MAX_MCC_MNC_LEN {
        let b = ptr::read(mcc.add(i)) as u8;
        if b == 0 {
            break;
        }
        combined[len] = b;
        len += 1;
        i += 1;
    }
    let mcc_len = len;

    let mut j = 0usize;
    while len < MAX_MCC_MNC_LEN {
        let b = ptr::read(mnc.add(j)) as u8;
        if b == 0 {
            break;
        }
        combined[len] = b;
        len += 1;
        j += 1;
    }

    if len == 0 {
        return;
    }

    if let Ok(full_str) = core::str::from_utf8(&combined[..len]) {
        let inst = get_ril_process_instance_id();
        let prop_key = if inst == 0 { "ril.mcc.mnc0" } else { "ril.mcc.mnc1" };
        let _ = set_prop(prop_key, full_str);

        if let (Ok(mcc_s), Ok(mnc_s)) = (
            core::str::from_utf8(&combined[..mcc_len]),
            core::str::from_utf8(&combined[mcc_len..len]),
        ) {
            set_current_mcc_mnc(if inst < 2 { inst } else { 0 }, mcc_s, mnc_s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::props::{test_mock_clear, test_mock_get};
    use crate::state::set_ril_process_instance_id;

    fn make_wms_resp(valid: u8, cause: i32) -> [u8; 0x24] {
        let mut buf = [0u8; 0x24];
        buf[WMS_RESP_RP_CAUSE_VALID_OFFSET] = valid;
        buf[WMS_RESP_RP_CAUSE_OFFSET..WMS_RESP_RP_CAUSE_OFFSET + 4]
            .copy_from_slice(&cause.to_ne_bytes());
        buf
    }

    #[test]
    fn test_sms_retry_0x26_and_null_safety() {
        let resp_ok = make_wms_resp(1, 0x26);
        let mut out = 0u8;
        assert_eq!(unsafe { sms_retry_need_rs(0, resp_ok.as_ptr(), &mut out) }, 1);
        assert_eq!(out, 1);

        let resp_other = make_wms_resp(1, 0x15);
        assert_eq!(unsafe { sms_retry_need_rs(0, resp_other.as_ptr(), &mut out) }, 0);
        assert_eq!(out, 0);

        assert_eq!(unsafe { sms_retry_need_rs(2, resp_ok.as_ptr(), &mut out) }, 0);
        assert_eq!(unsafe { sms_retry_need_rs(0, ptr::null(), &mut out) }, 0);
    }

    #[test]
    fn test_cell_id_and_useragent_mccmnc() {
        test_mock_clear();
        set_ril_process_instance_id(0);
        unsafe {
            assert!(nr_update_ci_check_rs(
                b"510\0".as_ptr().cast(),
                b"10\0".as_ptr().cast(),
                123456,
                100,
                50,
                620000
            ));
            assert!(!nr_update_ci_check_rs(
                b"510\0".as_ptr().cast(),
                b"10\0".as_ptr().cast(),
                0,
                100,
                50,
                620000
            ));
            useragent_update_mccmnc_rs(true, b"510\0".as_ptr().cast(), b"10\0".as_ptr().cast());
        }
        assert_eq!(test_mock_get("ril.mcc.mnc0").as_deref(), Some("51010"));
    }
}
