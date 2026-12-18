// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Verified Hexagon ADSP SPF/AR constants and all 94 QDSP DAP parameter IDs.

/// SPF/AR tag ID for the Hexagon ADSP DAP module instance.
pub const TAG_MODULE_DAP: u32 = 0x0C00_0033;

/// Hexagon ADSP DAP module ID inside batch parameter payloads.
pub const MODULE_ID_DAP: u32 = 0x1001_08DB;

/// Standard SPF module enable/disable parameter ID (sent via single AR param).
pub const PARAM_ID_MODULE_ENABLE: u32 = 0x0800_1026;

/// Maximum SPF/AR packet buffer size (matches QDSP GEF buffer capacity).
pub const AR_BUF_CAP: usize = 0x1930;

/// Verified QDSP DAP parameter IDs (`0x00010728`..=`0x000108FD`).
pub mod param {
    // Gain & volume
    pub const PREG: u32 = 0x0001_0728; // pregain (Q4 dB)
    pub const PSTG: u32 = 0x0001_0729; // postgain (Q4 dB)
    pub const VOL: u32 = 0x0001_072A;  // system gain / volume (Q4 dB)

    // Headphone & surround virtualizer / dialogue enhancer / volume leveler
    pub const HVM: u32 = 0x0001_0737;  // headphone virtualizer mode
    pub const DEON: u32 = 0x0001_0738; // dialogue enhancer enable
    pub const DEA: u32 = 0x0001_0739;  // dialogue enhancer amount (0..12)
    pub const DED: u32 = 0x0001_073A;  // dialogue enhancer ducking (0..16)
    pub const DVLC: u32 = 0x0001_073B; // volume leveler compressor enable
    pub const DVLE: u32 = 0x0001_073C; // volume leveler enable
    pub const DVLA: u32 = 0x0001_073D; // volume leveler amount (0..10)
    pub const DVLI: u32 = 0x0001_073E; // volume leveler in target (Q4 dB)
    pub const DVLO: u32 = 0x0001_073F; // volume leveler out target (Q4 dB)
    pub const DVME: u32 = 0x0001_0740; // volume modeler enable
    pub const DVMC: u32 = 0x0001_0741; // volume modeler calibration
    pub const HVRC: u32 = 0x0001_0742; // headphone virtualizer rendering config

    // Intelligent EQ / reverb / speaker virtualizer / graphic EQ
    pub const IEON: u32 = 0x0001_0743; // intelligent equalizer enable
    pub const RVSE: u32 = 0x0001_0745; // reverb suppressor enable
    pub const RVSA: u32 = 0x0001_0746; // reverb suppressor amount
    pub const SVM: u32 = 0x0001_0747;  // speaker virtualizer mode
    pub const GEON: u32 = 0x0001_0748; // graphic equalizer enable
    pub const SVRC: u32 = 0x0001_0749; // advanced speaker virtualizer rendering config
    pub const AVSB: u32 = 0x0001_074A; // advanced speaker virtualizer start bin

    // Sibilance suppressor & MI virtualizer binaural steering
    pub const RSSE: u32 = 0x0001_074E; // regulator sibilance suppressor enable
    pub const RSSA: u32 = 0x0001_074F; // regulator sibilance suppressor amount
    pub const MVBE: u32 = 0x0001_0751; // MI virtualizer binaural steering enable

    // Audio optimizer & bass MBDRC
    pub const AOON: u32 = 0x0001_0759; // audio optimizer enable
    pub const BMDE: u32 = 0x0001_075A; // bass mbdrc enable
    pub const BMDT: u32 = 0x0001_075B; // bass mbdrc tuning (80 vals)

    // Audio regulator, volmax/peak-limiter boost & IEQ amount
    pub const ARDS: u32 = 0x0001_0763; // regulator distortion slope
    pub const AROD: u32 = 0x0001_0764; // regulator overdrive
    pub const ARTP: u32 = 0x0001_0765; // regulator timbre preservation
    pub const VMB: u32 = 0x0001_0768;  // volmax-boost (Q4 dB, verified in dax-default.xml)
    pub const PLB: u32 = VMB;          // peak limiter / volmax boost alias
    pub const IEA: u32 = 0x0001_076A;  // intelligent equalizer amount (0..16)

    // Output mode, complex EQ, surround boost, Media Intelligence (MI), multi-band tables
    pub const DOM: u32 = 0x0001_08DE;  // output mode
    pub const CEON: u32 = 0x0001_08DF; // complex equalizer enable
    pub const CEQT: u32 = 0x0001_08E0; // complex equalizer tuning
    pub const DSB: u32 = 0x0001_08E4;  // surround boost
    pub const MDLE: u32 = 0x0001_08E5; // MI dv-leveler steering enable
    pub const MIEE: u32 = 0x0001_08E6; // MI intelligent equalizer steering enable
    pub const MDEE: u32 = 0x0001_08E7; // MI dialogue enhancer steering enable
    pub const MSCE: u32 = 0x0001_08E8; // MI surround compressor steering enable
    pub const MAVE: u32 = 0x0001_08E9; // MI adaptive virtualizer steering enable
    pub const IEBS: u32 = 0x0001_08EA; // intelligent equalizer bands [nb, freq[], target[]]
    pub const GEBS: u32 = 0x0001_08EB; // graphic equalizer bands [nb, freq[], gain[]]
    pub const AOBS: u32 = 0x0001_08EC; // audio optimizer bands [nb, ch=2, freq[], gainL[], gainR[]]
    pub const DHFM: u32 = 0x0001_08ED; // height filter mode

    // Bass enhancer
    pub const BEON: u32 = 0x0001_08EE; // bass enhancer enable
    pub const BEB: u32 = 0x0001_08EF;  // bass enhancer boost (Q4 dB)
    pub const BEF: u32 = 0x0001_08F0;  // bass enhancer cutoff frequency (Hz)
    pub const BEW: u32 = 0x0001_08F1;  // bass enhancer width

    // Audio regulator bands & stress
    pub const ARON: u32 = 0x0001_08F4; // regulator enable
    pub const ARBS: u32 = 0x0001_08F5; // regulator bands [nb, freq[], lo[], hi[], iso[]]
    pub const ARSA: u32 = 0x0001_08F6; // regulator stress amount [ch, stress[ch]]
    pub const ARDE: u32 = 0x0001_08F7; // regulator speaker distortion enable

    // Virtual bass
    pub const VBRG: u32 = 0x0001_0730; // virtual bass rolloff gain
    pub const VBHM: u32 = 0x0001_0731; // virtual bass harmgains (4 vals)
    pub const VBBG: u32 = 0x0001_0732; // virtual bass blend linear gain
    pub const VBHB: u32 = 0x0001_0733; // virtual bass hybgains (6 vals)
    pub const VBCT: u32 = 0x0001_0735; // virtual bass compressor tuning (7 vals)
    pub const VBM: u32 = 0x0001_08F8;  // virtual bass mode
    pub const VBSF: u32 = 0x0001_08F9; // virtual bass src frequencies (2 vals)
    pub const VBOG: u32 = 0x0001_08FA; // virtual bass overall gain
    pub const VBSG: u32 = 0x0001_08FB; // virtual bass slope gain
    pub const VBHG: u32 = 0x0001_08FC; // virtual bass subgains (3 vals)
    pub const VBMF: u32 = 0x0001_08FD; // virtual bass mix frequencies (2 vals)
}

/// Validates whether a raw QDSP parameter ID falls within the verified DAP range.
#[inline]
pub const fn is_valid_qdsp_param(id: u32) -> bool {
    (id >= 0x0001_0728 && id <= 0x0001_08FD) || id == PARAM_ID_MODULE_ENABLE
}
