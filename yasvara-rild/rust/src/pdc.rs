//! QMI Persistent Device Configuration (`QMI_SVC_PDC = 0x24`) carrier MBN
//! discovery, matching, selection, and activation (`no_std` + `alloc`).
//!
//! Qualcomm modems require selecting and activating the matching `mcfg_sw.mbn`
//! per SIM MCC/MNC (e.g. Telkomsel `51010`, Indosat `51001`, XL `51011`,
//! Smartfren `51009`/`51028`, Tri `51089`, Jio `405840+`, or `ROW_Commercial`
//! fallback) so carrier-specific LTE/5G bands, VoLTE/IMS profiles, P-CSCF,
//! and SMS-over-SGs/IMS timers are active in MPSS.

use alloc::string::String;
use alloc::vec::Vec;

use crate::qmi_codecs::{
    decode_frame, find_tlv, parse_qmi_result, TlvBuilder, QMI_CTRL_IND, QMI_CTRL_RESP,
    QMI_RESULT_SUCCESS,
};

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

// Verified against SM8735 libqmiservices.so `pdc_qmi_idl_service_object_v01` (svc 0x24):
pub const QMI_PDC_INDICATION_REGISTER: u16 = 0x0020;
pub const QMI_PDC_CONFIG_CHANGE_IND: u16 = 0x0021;
pub const QMI_PDC_GET_SELECTED_CONFIG: u16 = 0x0022;
pub const QMI_PDC_SET_SELECTED_CONFIG: u16 = 0x0023;
pub const QMI_PDC_LIST_CONFIGS: u16 = 0x0024;
pub const QMI_PDC_DELETE_CONFIG: u16 = 0x0025;
pub const QMI_PDC_ACTIVATE_CONFIG: u16 = 0x0027;
pub const QMI_PDC_GET_CONFIG_INFO: u16 = 0x0028;
pub const QMI_PDC_DEACTIVATE_CONFIG: u16 = 0x002B;
pub const QMI_PDC_SET_FEATURE: u16 = 0x002E;

/// `pdc_config_type_enum_v01`: software MBN configuration (`mcfg_sw`).
pub const PDC_CONFIG_TYPE_MODEM_SW: u32 = 1;
/// `pdc_activation_type_enum_v01`: regular activation (`0`).
pub const PDC_ACTIVATION_REGULAR: u32 = 0;

pub const PDC_MAX_SLOTS: usize = 2;
/// Maximum number of MBN configs we inspect via `GET_CONFIG_INFO` to bound QRTR traffic.
const MAX_CONFIG_INFO_QUERIES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdcConfigEntry {
    pub config_id: Vec<u8>,
    pub description: String,
    pub version: u32,
    pub info_queried: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdcAction {
    GetConfigInfo {
        config_id: Vec<u8>,
        ind_token: u32,
    },
    GetSelectedConfig {
        slot: usize,
        ind_token: u32,
    },
    SetSelectedConfig {
        slot: usize,
        config_id: Vec<u8>,
        ind_token: u32,
    },
    ActivateConfig {
        slot: usize,
        ind_token: u32,
    },
}

// ---------------------------------------------------------------------------
// Wire Encoders (QMI PDC v01 IDL)
// ---------------------------------------------------------------------------

pub fn encode_pdc_indication_register(txn: u16) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_PDC_INDICATION_REGISTER, 16);
    b.push_u8(0x10, 1); // reg_config_change = true
    b.finish()
}

pub fn encode_pdc_list_configs(txn: u16, ind_token: u32, config_type: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_PDC_LIST_CONFIGS, 32);
    b.push_raw(0x10, &ind_token.to_le_bytes());
    b.push_raw(0x12, &config_type.to_le_bytes());
    b.push_u8(0x13, 1); // multi_support = true
    b.finish()
}

pub fn encode_pdc_get_config_info(
    txn: u16,
    ind_token: u32,
    config_type: u32,
    config_id: &[u8],
) -> Vec<u8> {
    let mut info = Vec::with_capacity(5 + config_id.len());
    info.extend_from_slice(&config_type.to_le_bytes());
    info.push(config_id.len().min(255) as u8);
    info.extend_from_slice(&config_id[..config_id.len().min(255)]);

    let mut b = TlvBuilder::new_request(txn, QMI_PDC_GET_CONFIG_INFO, 16 + info.len());
    b.push_raw(0x01, &info);
    b.push_raw(0x10, &ind_token.to_le_bytes());
    b.finish()
}

pub fn encode_pdc_get_selected_config(
    txn: u16,
    ind_token: u32,
    config_type: u32,
    slot: usize,
) -> Vec<u8> {
    let sub_id = slot as u32;
    let slot_id = slot as u32;
    let mut b = TlvBuilder::new_request(txn, QMI_PDC_GET_SELECTED_CONFIG, 36);
    b.push_raw(0x01, &config_type.to_le_bytes());
    b.push_raw(0x10, &ind_token.to_le_bytes());
    b.push_raw(0x11, &sub_id.to_le_bytes());
    b.push_raw(0x12, &slot_id.to_le_bytes());
    b.finish()
}

pub fn encode_pdc_set_selected_config(
    txn: u16,
    ind_token: u32,
    config_type: u32,
    config_id: &[u8],
    slot: usize,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(5 + config_id.len());
    info.extend_from_slice(&config_type.to_le_bytes());
    info.push(config_id.len().min(255) as u8);
    info.extend_from_slice(&config_id[..config_id.len().min(255)]);

    let sub_id = slot as u32;
    let slot_id = slot as u32;
    let mut b = TlvBuilder::new_request(txn, QMI_PDC_SET_SELECTED_CONFIG, 36 + info.len());
    b.push_raw(0x01, &info);
    b.push_raw(0x10, &ind_token.to_le_bytes());
    b.push_raw(0x11, &sub_id.to_le_bytes());
    b.push_raw(0x12, &slot_id.to_le_bytes());
    b.finish()
}

pub fn encode_pdc_activate_config(
    txn: u16,
    ind_token: u32,
    config_type: u32,
    slot: usize,
) -> Vec<u8> {
    let sub_id = slot as u32;
    let slot_id = slot as u32;
    let mut b = TlvBuilder::new_request(txn, QMI_PDC_ACTIVATE_CONFIG, 40);
    b.push_raw(0x01, &config_type.to_le_bytes());
    b.push_raw(0x10, &ind_token.to_le_bytes());
    b.push_raw(0x11, &PDC_ACTIVATION_REGULAR.to_le_bytes());
    b.push_raw(0x12, &sub_id.to_le_bytes());
    b.push_raw(0x13, &slot_id.to_le_bytes());
    b.finish()
}

// ---------------------------------------------------------------------------
// State Machine & Carrier Matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PdcManager {
    pub configs: Vec<PdcConfigEntry>,
    pub list_complete: bool,
    pub next_token: u32,
    /// `(ind_token, config_index)` for correlating `GET_CONFIG_INFO_IND`.
    pending_info: Vec<(u32, usize)>,
    /// `(ind_token, slot)` for correlating `GET_SELECTED_CONFIG_IND` / `SET_SELECTED_CONFIG_IND` / `ACTIVATE_CONFIG_IND`.
    pending_selected: Vec<(u32, usize)>,
    pending_set: Vec<(u32, usize)>,
    pending_activate: Vec<(u32, usize)>,
    /// Target `(mcc, mnc)` requested per slot.
    target_plmn: [(u16, u16); PDC_MAX_SLOTS],
    /// Last `(mcc, mnc)` that already completed verification/activation per slot.
    applied_plmn: [(u16, u16); PDC_MAX_SLOTS],
    /// Active `config_id` reported by modem per slot.
    active_config_id: [Option<Vec<u8>>; PDC_MAX_SLOTS],
}

impl Default for PdcManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PdcManager {
    pub fn new() -> Self {
        Self {
            configs: Vec::new(),
            list_complete: false,
            next_token: 1,
            pending_info: Vec::new(),
            pending_selected: Vec::new(),
            pending_set: Vec::new(),
            pending_activate: Vec::new(),
            target_plmn: [(0, 0); PDC_MAX_SLOTS],
            applied_plmn: [(0, 0); PDC_MAX_SLOTS],
            active_config_id: [None, None],
        }
    }

    pub fn reset(&mut self) {
        self.configs.clear();
        self.list_complete = false;
        self.pending_info.clear();
        self.pending_selected.clear();
        self.pending_set.clear();
        self.pending_activate.clear();
        self.applied_plmn = [(0, 0); PDC_MAX_SLOTS];
        self.active_config_id = [None, None];
    }

    pub fn alloc_token(&mut self) -> u32 {
        let t = self.next_token;
        self.next_token = self.next_token.wrapping_add(1).max(1);
        t
    }

    /// Registers a SIM/network `(mcc, mnc)` for `slot`. If configs are already
    /// discovered and this PLMN has not yet been reconciled on `slot`, returns
    /// a `GetSelectedConfig` action to check and switch MBN if needed.
    pub fn notify_slot_plmn(&mut self, slot: usize, mcc: u16, mnc: u16) -> Option<PdcAction> {
        if slot >= PDC_MAX_SLOTS || mcc == 0 {
            return None;
        }
        self.target_plmn[slot] = (mcc, mnc);
        if !self.list_complete || !self.pending_info.is_empty() {
            return None;
        }
        if self.applied_plmn[slot] == (mcc, mnc) {
            return None;
        }
        let tok = self.alloc_token();
        self.pending_selected.push((tok, slot));
        Some(PdcAction::GetSelectedConfig {
            slot,
            ind_token: tok,
        })
    }

    /// Processes a QMI PDC response or indication frame and returns follow-up actions.
    pub fn handle_frame(&mut self, frame: &[u8]) -> Vec<PdcAction> {
        let mut actions = Vec::new();
        let Some((hdr, payload)) = decode_frame(frame) else {
            return actions;
        };

        if hdr.ctrl_flags == QMI_CTRL_RESP {
            // Immediate RPC error checks; actual payload arrives in IND.
            let _ = parse_qmi_result(payload);
            return actions;
        }

        if hdr.ctrl_flags != QMI_CTRL_IND {
            return actions;
        }

        match hdr.msg_id {
            QMI_PDC_LIST_CONFIGS => {
                if let Some(v) = find_tlv(payload, 0x11) {
                    self.parse_config_list(v);
                }
                let more = find_tlv(payload, 0x12)
                    .and_then(|v| v.first().copied())
                    .unwrap_or(0);
                if more == 0 {
                    self.list_complete = true;
                    // Query descriptions for discovered SW configs (bounded).
                    let limit = self.configs.len().min(MAX_CONFIG_INFO_QUERIES);
                    for idx in 0..limit {
                        if !self.configs[idx].info_queried {
                            self.configs[idx].info_queried = true;
                            let tok = self.alloc_token();
                            self.pending_info.push((tok, idx));
                            actions.push(PdcAction::GetConfigInfo {
                                config_id: self.configs[idx].config_id.clone(),
                                ind_token: tok,
                            });
                        }
                    }
                }
            }
            QMI_PDC_GET_CONFIG_INFO => {
                let tok = find_tlv(payload, 0x10)
                    .and_then(|v| read_u32_le(v, 0))
                    .unwrap_or(0);
                if let Some(pos) = self.pending_info.iter().position(|&(t, _)| t == tok) {
                    let (_, idx) = self.pending_info.remove(pos);
                    if let Some(entry) = self.configs.get_mut(idx) {
                        if let Some(desc_bytes) = find_tlv(payload, 0x12) {
                            entry.description = crate::hw_simd::trim_ascii_modem_str(desc_bytes);
                        }
                        if let Some(ver_bytes) = find_tlv(payload, 0x13) {
                            if let Some(ver) = read_u32_le(ver_bytes, 0) {
                                entry.version = ver;
                            }
                        }
                    }
                }
                // Once all config descriptions are loaded, reconcile any waiting slots.
                if self.list_complete && self.pending_info.is_empty() {
                    for slot in 0..PDC_MAX_SLOTS {
                        let (mcc, mnc) = self.target_plmn[slot];
                        if mcc > 0 && self.applied_plmn[slot] != (mcc, mnc) {
                            let sel_tok = self.alloc_token();
                            self.pending_selected.push((sel_tok, slot));
                            actions.push(PdcAction::GetSelectedConfig {
                                slot,
                                ind_token: sel_tok,
                            });
                        }
                    }
                }
            }
            QMI_PDC_GET_SELECTED_CONFIG => {
                let tok = find_tlv(payload, 0x10)
                    .and_then(|v| read_u32_le(v, 0))
                    .unwrap_or(0);
                let slot = if let Some(pos) =
                    self.pending_selected.iter().position(|&(t, _)| t == tok)
                {
                    self.pending_selected.remove(pos).1
                } else {
                    0
                };
                if slot < PDC_MAX_SLOTS {
                    let active_id = find_tlv(payload, 0x11)
                        .and_then(parse_len_prefixed_bytes)
                        .map(|s| s.to_vec());
                    self.active_config_id[slot] = active_id.clone();

                    let (mcc, mnc) = self.target_plmn[slot];
                    if mcc > 0 {
                        let matched_id = self
                            .match_config_for_plmn(mcc, mnc)
                            .map(|t| t.config_id.clone());
                        if let Some(target_id) = matched_id {
                            if active_id.as_deref() == Some(target_id.as_slice()) {
                                // Already active on the matching carrier MBN!
                                self.applied_plmn[slot] = (mcc, mnc);
                            } else {
                                let set_tok = self.alloc_token();
                                self.pending_set.push((set_tok, slot));
                                actions.push(PdcAction::SetSelectedConfig {
                                    slot,
                                    config_id: target_id,
                                    ind_token: set_tok,
                                });
                            }
                        } else {
                            self.applied_plmn[slot] = (mcc, mnc);
                        }
                    }
                }
            }
            QMI_PDC_SET_SELECTED_CONFIG => {
                let tok = find_tlv(payload, 0x10)
                    .and_then(|v| read_u32_le(v, 0))
                    .unwrap_or(0);
                let ind_ok = find_tlv(payload, 0x02)
                    .and_then(|v| {
                        if v.len() >= 2 {
                            Some(u16::from_le_bytes([v[0], v[1]]) == QMI_RESULT_SUCCESS)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(true);
                if let Some(pos) = self.pending_set.iter().position(|&(t, _)| t == tok) {
                    let (_, slot) = self.pending_set.remove(pos);
                    if ind_ok && slot < PDC_MAX_SLOTS {
                        let act_tok = self.alloc_token();
                        self.pending_activate.push((act_tok, slot));
                        actions.push(PdcAction::ActivateConfig {
                            slot,
                            ind_token: act_tok,
                        });
                    }
                }
            }
            QMI_PDC_ACTIVATE_CONFIG => {
                let tok = find_tlv(payload, 0x10)
                    .and_then(|v| read_u32_le(v, 0))
                    .unwrap_or(0);
                let ind_ok = find_tlv(payload, 0x02)
                    .and_then(|v| {
                        if v.len() >= 2 {
                            Some(u16::from_le_bytes([v[0], v[1]]) == QMI_RESULT_SUCCESS)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(true);
                if let Some(pos) = self.pending_activate.iter().position(|&(t, _)| t == tok) {
                    let (_, slot) = self.pending_activate.remove(pos);
                    if ind_ok && slot < PDC_MAX_SLOTS {
                        self.applied_plmn[slot] = self.target_plmn[slot];
                    }
                }
            }
            QMI_PDC_CONFIG_CHANGE_IND => {
                // Modem reported a config change; nothing further to send.
            }
            _ => {}
        }

        actions
    }

    fn parse_config_list(&mut self, v: &[u8]) {
        if v.is_empty() {
            return;
        }
        let count = v[0] as usize;
        let mut off = 1usize;
        for _ in 0..count {
            if off + 5 > v.len() {
                break;
            }
            let cfg_type = read_u32_le(v, off).unwrap_or(0);
            let id_len = v[off + 4] as usize;
            off += 5;
            if off + id_len > v.len() {
                break;
            }
            let id = v[off..off + id_len].to_vec();
            off += id_len;
            if cfg_type == PDC_CONFIG_TYPE_MODEM_SW
                && !id.is_empty()
                && !self.configs.iter().any(|c| c.config_id == id)
            {
                self.configs.push(PdcConfigEntry {
                    config_id: id,
                    description: String::new(),
                    version: 0,
                    info_queried: false,
                });
            }
        }
    }

    /// Finds the best matching `mcfg_sw` configuration for `(mcc, mnc)`.
    pub fn match_config_for_plmn(&self, mcc: u16, mnc: u16) -> Option<&PdcConfigEntry> {
        let keywords = carrier_keywords_for_plmn(mcc, mnc);
        for kw in keywords {
            if let Some(entry) = self
                .configs
                .iter()
                .find(|c| matches_carrier_keyword(&c.description, kw))
            {
                return Some(entry);
            }
        }
        // Fallback to generic commercial / ROW / SEA / OpenMkt MBN.
        for fallback in ["row_commercial", "commercial", "oversea", "openmkt", "sea"] {
            if let Some(entry) = self
                .configs
                .iter()
                .find(|c| contains_ascii_icase(&c.description, fallback))
            {
                return Some(entry);
            }
        }
        None
    }
}

fn parse_len_prefixed_bytes(v: &[u8]) -> Option<&[u8]> {
    let &len = v.first()?;
    let n = len as usize;
    if v.len() >= 1 + n {
        Some(&v[1..1 + n])
    } else {
        None
    }
}

fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    hb.windows(nb.len()).any(|w| {
        w.iter()
            .zip(nb.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
    })
}

/// Matches `needle` against an MCFG description string case-insensitively.
/// Short keywords (<= 3 ASCII bytes, e.g. `"tri"`, `"xl"`, `"ais"`) require token
/// boundaries (start/end or non-alphanumeric separator) so `"tri"` never false-matches
/// `"Austria_Commercial"` or `"Electric"`.
fn matches_carrier_keyword(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    if needle.len() > 3 {
        return contains_ascii_icase(haystack, needle);
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    for start in 0..=hb.len() - nb.len() {
        let matched = hb[start..start + nb.len()]
            .iter()
            .zip(nb.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b.to_ascii_lowercase());
        if matched {
            let left_ok = start == 0 || !hb[start - 1].is_ascii_alphanumeric();
            let right_ok =
                start + nb.len() == hb.len() || !hb[start + nb.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn carrier_keywords_for_plmn(mcc: u16, mnc: u16) -> &'static [&'static str] {
    match (mcc, mnc) {
        // Indonesia (510) — verified against SM8735 MPSS MCFG_TRL descriptors
        (510, 10) => &["telkomsel", "tsel"],
        (510, 1) => &["indosat", "im3"],
        (510, 11) => &["axiata_idn", "xl_id", "xlaxiata", "axiata", "xl"],
        (510, 9) | (510, 28) => &["smartfren_vowifi", "smartfren"],
        (510, 89) => &["tri", "hutchison", "3id", "tri_id", "three_id"],
        // Philippines (515) — verified against SM8735 MPSS MCFG_TRL descriptors
        (515, 66) => &["dito_ph", "dito"],
        (515, 2) => &["globe_philippines", "globe_ph", "globe"],
        (515, 3) => &["smart_ph", "smart_philippines"],
        // Saudi Arabia (420) — exact SA suffixes avoid matching BH/IQ/JO/KW configs
        (420, 1) => &["stc_sa", "stc_ksa"],
        (420, 3) => &["mobily_sa", "mobily"],
        (420, 4) => &["zain_sa", "zain_ksa"],
        // GCC / Middle East (424 AE, 427 QA, 422 OM, 419 KW)
        (424, 2) => &["etisalat_ae"],
        (424, 3) => &["du_ae"],
        (427, 1) => &["ooredoo_qa"],
        (422, 3) => &["ooredoo_om"],
        (419, 2) => &["zain_kuwait", "zain_kw"],
        (419, 3) => &["ooredoo_kw"],
        (419, 4) => &["stc_kuw", "kuw_commercial"],
        // India (404/405)
        (405, 840..=874) => &["rjil", "jio", "reliance"],
        (404, 10) | (404, 40) | (404, 45) | (404, 49) => &["airtel"],
        // SEA neighbors
        (525, 1) => &["singtel"],
        (525, 5) => &["starhub"],
        (502, 12) => &["maxis"],
        (502, 19) => &["celcom"],
        (502, 16) => &["digi"],
        (520, 3) => &["ais"],
        (520, 4) => &["truemove", "true"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_telkomsel_and_row_fallback() {
        let mut mgr = PdcManager::new();
        mgr.configs.push(PdcConfigEntry {
            config_id: alloc::vec![0xAA, 0x01],
            description: String::from("ROW_Commercial"),
            version: 1,
            info_queried: true,
        });
        mgr.configs.push(PdcConfigEntry {
            config_id: alloc::vec![0xBB, 0x02],
            description: String::from("Telkomsel_ID_Commercial"),
            version: 2,
            info_queried: true,
        });

        let tsel = mgr.match_config_for_plmn(510, 10).unwrap();
        assert_eq!(tsel.config_id, alloc::vec![0xBB, 0x02]);

        let unknown = mgr.match_config_for_plmn(999, 99).unwrap();
        assert_eq!(unknown.config_id, alloc::vec![0xAA, 0x01]);
    }

    #[test]
    fn matches_ph_ksa_and_id_mbns_without_false_substring_collisions() {
        let mut mgr = PdcManager::new();
        for (id, desc) in [
            (1u8, "ROW_Commercial"),
            (2, "A1_Austria_Commercial"),
            (3, "TRI"),
            (4, "Axiata_IDN_Commercial"),
            (5, "DITO_PH_Commercial"),
            (6, "Globe_Philippines"),
            (7, "Smart_Cambodia_Commercial"),
            (8, "Smart_PH_Commercial"),
            (9, "STC_BH_Commercial"),
            (10, "STC_SA_Commercial"),
            (11, "Zain_IQ_Commercial"),
            (12, "Zain_SA_Commercial"),
            (13, "Mobily_SA_Commercial"),
        ] {
            mgr.configs.push(PdcConfigEntry {
                config_id: alloc::vec![id],
                description: String::from(desc),
                version: 1,
                info_queried: true,
            });
        }

        // Token-bounded "tri" matches "TRI" (id=3) and NEVER "A1_Austria_Commercial" (id=2).
        assert_eq!(mgr.match_config_for_plmn(510, 89).unwrap().config_id, alloc::vec![3]);
        assert_eq!(mgr.match_config_for_plmn(510, 11).unwrap().config_id, alloc::vec![4]);
        assert_eq!(mgr.match_config_for_plmn(515, 66).unwrap().config_id, alloc::vec![5]);
        assert_eq!(mgr.match_config_for_plmn(515, 2).unwrap().config_id, alloc::vec![6]);
        // Smart PH (51503) matches Smart_PH (id=8), never Smart_Cambodia (id=7).
        assert_eq!(mgr.match_config_for_plmn(515, 3).unwrap().config_id, alloc::vec![8]);
        // KSA stc (42001) & Zain (42004) match SA variants, never BH/IQ.
        assert_eq!(mgr.match_config_for_plmn(420, 1).unwrap().config_id, alloc::vec![10]);
        assert_eq!(mgr.match_config_for_plmn(420, 4).unwrap().config_id, alloc::vec![12]);
        assert_eq!(mgr.match_config_for_plmn(420, 3).unwrap().config_id, alloc::vec![13]);
    }
}
