// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact Qualcomm Diag LSM C ABI structs, wire opcodes, constants, and compile-time
//! layout assertions (LP64 / ARM64 verified against Ghidra `re_libdiag.md`).

use core::ffi::{c_char, c_int, c_long, c_void};
use core::mem::{align_of, offset_of, size_of};

pub type Boolean = u8;
pub const TRUE: Boolean = 1;
pub const FALSE: Boolean = 0;

// ---------------------------------------------------------------------------
// Wire `data_type` values (Client <-> Daemon over SOCK_SEQPACKET / /dev/diag)
// ---------------------------------------------------------------------------

// Client -> Daemon data types
pub const EVENT_TYPE: u32 = 0x0000_0000;
pub const MSG_TYPE: u32 = 0x0000_0001;
pub const LOG_TYPE: u32 = 0x0000_0002;
pub const PKT_TYPE: u32 = 0x0000_0003;
pub const DELAYED_RSP_TYPE: u32 = 0x0000_0004;
pub const USER_SPACE_RAW_DATA_TYPE: u32 = 0x0000_0020;
pub const DCI_DATA_TYPE: u32 = 0x0000_0040;
pub const USER_SPACE_DATA_TYPE: u32 = 0x0000_0080;
pub const DCI_LOG_TYPE: u32 = 0x0000_0100;
pub const DCI_EVENT_TYPE: u32 = 0x0000_0200;
pub const DCI_PKT_RSP_TYPE: u32 = 0x0000_0400;

// Daemon -> Client frame types
pub const MSG_MASKS_TYPE: u32 = 0x0000_0001;
pub const LOG_MASKS_TYPE: u32 = 0x0000_0002;
pub const EVENT_MASKS_TYPE: u32 = 0x0000_0004;
pub const PKT_REQ_TYPE: u32 = 0x0000_0008;
pub const DEINIT_TYPE: u32 = 0x0000_0010;
pub const USER_SPACE_RX_DATA_TYPE: u32 = 0x0000_0020;
pub const DCI_RX_DATA_TYPE: u32 = 0x0000_0040;
pub const DCI_LOG_MASKS_TYPE: u32 = 0x0000_0100;
pub const DCI_EVENT_MASKS_TYPE: u32 = 0x0000_0200;
pub const DCI_PKT_TYPE: u32 = 0x0000_0400;
pub const HDLC_SUPPORT_TYPE: u32 = 0x0000_1000;
pub const DCI_BUFFERING_STATUS_TYPE: u32 = 0x0000_2000;
pub const DELAYED_RSP_ID_RSP_TYPE: u32 = 0x0000_4000;
pub const REMOTE_DEV_RSP_TYPE: u32 = 0x0001_0000;
pub const QUERY_CON_ALL_RSP_TYPE: u32 = 0x0001_6000;
pub const DCI_REG_CLIENT_RSP_TYPE: u32 = 0x0002_0000;
pub const QUERY_MD_PID_RSP_TYPE: u32 = 0x0003_2000;
pub const DCI_SUPPORT_RSP_TYPE: u32 = 0x0004_0000;
pub const REGISTER_CB_RSP_TYPE: u32 = 0x0006_4000;
pub const DCI_HEALTH_STATS_RSP_TYPE: u32 = 0x0008_0000;
pub const DCI_LOG_STATUS_RSP_TYPE: u32 = 0x0010_0000;
pub const SWITCH_LOGGING_RSP_TYPE: u32 = 0x0016_0000;
pub const DCI_EVENT_STATUS_RSP_TYPE: u32 = 0x0020_0000;
pub const TIMESTAMP_SWITCH_TYPE: u32 = 0x0032_0000;
pub const REAL_TIME_STATUS_RSP_TYPE: u32 = 0x0040_0000;
pub const TIMEOUT_CFG_TYPE: u32 = 0x0080_0000;
pub const REG_TABLE_RSP_TYPE: u32 = 0x1000_0000;
pub const DEBUG_ALL_RSP_TYPE: u32 = 0x2000_0000;
pub const DBG_MASK_UPDATE_TYPE: u32 = 0x4000_0000;

// ---------------------------------------------------------------------------
// IOCTL numbers & wire opcodes
// ---------------------------------------------------------------------------

pub const DIAG_IOCTL_COMMAND_REG: u32 = 0x00;
pub const DIAG_IOCTL_COMMAND_DEREG: u32 = 0x01;
pub const DIAG_IOCTL_SWITCH_LOGGING: u32 = 0x07;
pub const DIAG_IOCTL_GET_DELAYED_RSP_ID: u32 = 0x08;
pub const DIAG_IOCTL_LSM_DEINIT: u32 = 0x09;
pub const DIAG_IOCTL_DCI_DEINIT: u32 = 0x15;
pub const DIAG_IOCTL_DCI_SUPPORT: u32 = 0x16;
pub const DIAG_IOCTL_DCI_REG: u32 = 0x17;
pub const DIAG_IOCTL_DCI_HEALTH_STATS: u32 = 0x19;
pub const DIAG_IOCTL_DCI_LOG_STATUS: u32 = 0x1a;
pub const DIAG_IOCTL_DCI_EVENT_STATUS: u32 = 0x1b;
pub const DIAG_IOCTL_DCI_CLEAR_LOGS: u32 = 0x1c;
pub const DIAG_IOCTL_DCI_CLEAR_EVENTS: u32 = 0x1d;
pub const DIAG_IOCTL_REMOTE_DEV: u32 = 0x20; // remapped on wire to 0x33!
pub const DIAG_IOCTL_VOTE_REAL_TIME: u32 = 0x21;
pub const DIAG_IOCTL_GET_REAL_TIME: u32 = 0x22;
pub const DIAG_IOCTL_CONFIG_BUFFERING_TX_MODE: u32 = 0x23;
pub const DIAG_IOCTL_BUFFERING_DRAIN_IMMEDIATE: u32 = 0x24;
pub const DIAG_IOCTL_REGISTER_CALLBACK: u32 = 0x25;
pub const DIAG_IOCTL_HDLC_TOGGLE: u32 = 0x26;
pub const DIAG_IOCTL_QUERY_CON_ALL: u32 = 0x28;
pub const DIAG_IOCTL_QUERY_MD_PID: u32 = 0x29;
pub const DIAG_IOCTL_QUERY_PD_FEATUREMASK: u32 = 0x2a;
pub const DIAG_IOCTL_PASSTHRU_CONTROL: u32 = 0x2b;
pub const DIAG_IOCTL_HDLC_TOGGLE_MDM: u32 = 0x2c;
pub const DIAG_IOCTL_SET_OVERRIDE_PID: u32 = 0x2f;
pub const DIAG_IOCTL_UPDATE_QDSS_ETR1_SUP: u32 = 0x30;
pub const DIAG_IOCTL_VOTE_DCI_BUFFERING_MODE: u32 = 0x31;
pub const DIAG_IOCTL_DCI_DRAIN_IMMEDIATE: u32 = 0x32;
pub const DIAG_IOCTL_QUERY_REG_TABLE: u32 = 0x4b;
pub const DIAG_IOCTL_QUERY_DEBUG_ALL: u32 = 0x4c;
pub const DIAG_IOCTL_SET_DBG_MASK: u32 = 0x4d;
pub const DIAG_IOCTL_GET_STM_SUPPORT: u32 = 0x4e;

// Wire opcodes that differ from ioctl numbers
pub const WIRE_OP_COMMAND_REG: u32 = 0x05;
pub const WIRE_OP_COMMAND_DEREG: u32 = 0x06;
pub const WIRE_OP_REMOTE_DEV: u32 = 0x33;

// ---------------------------------------------------------------------------
// Diag command codes & limits
// ---------------------------------------------------------------------------

pub const DIAG_LOG_F: u8 = 0x10;
pub const DIAG_SUBSYS_CMD_F: u8 = 0x4b;
pub const DIAG_EVENT_REPORT_F: u8 = 0x60;
pub const DIAG_EXT_MSG_F: u8 = 0x79;
pub const DIAG_SUBSYS_CMD_VER_2_F: u8 = 0x80;
pub const DIAG_QSR_EXT_MSG_TERSE_F: u8 = 0x92;
pub const DIAG_DCI_CMD_RSP_CODE: u8 = 0x93;
pub const DIAG_DCI_DELAYED_RSP_CODE: u8 = 0x94;

pub const DIAGPKT_NO_SUBSYS_ID: u16 = 0xff;
pub const DIAGPKT_PATTERN: u32 = 0xDEAD_D00D;
pub const DIAGPKT_TAIL_CANARY: u16 = 0xADDE; // LE bytes [0xDE, 0xAD]

pub const MAX_LOG_PKT_SIZE: u32 = 0x3ffc; // 16380
pub const MAX_CMD_REQ_SIZE: u32 = 0x3ff7; // 16375
pub const MAX_CMD_RSP_SIZE: u32 = 0x3ffc; // 16380
pub const MAX_DIAGPKT_ALLOC_LEN: u32 = 0x4000; // 16384 (libats.so uses 15332!)
pub const MIN_LOG_ALLOC_LEN: u32 = 13; // 0x0d
pub const MAX_LOG_ALLOC_LEN: u32 = 0x3fff; // 16383

pub const MAX_EVENT_ID: u16 = 0x0d7f; // 3455 exclusive (0..=3454 valid)
pub const EVENT_MASK_SIZE: usize = 0x1b0; // 432 bytes
pub const DCI_EVENT_MASK_SIZE: usize = 0x200; // 512 bytes
pub const LOG_EQUIP_NUM: usize = 16;
pub const LOG_MASK_BYTES_PER_EQUIP: usize = 512;
pub const LOG_MASK_ENTRY_STRIDE: usize = 517; // 1 + 4 + 512
pub const DCI_LOG_MASK_ENTRY_STRIDE: usize = 514; // 1 + 1 + 512
pub const MSG_MASK_TBL_SIZE: usize = 28;
pub const MSG_MAX_SSIDS_PER_RANGE: usize = 200;

// ---------------------------------------------------------------------------
// DCI Return Codes
// ---------------------------------------------------------------------------

pub const DIAG_DCI_NO_ERROR: c_int = 1001; // 0x3e9
pub const DIAG_DCI_NO_REG: c_int = 1002; // 0x3ea
pub const DIAG_DCI_NO_MEM: c_int = 1003; // 0x3eb
pub const DIAG_DCI_NOT_SUPPORTED: c_int = 1004; // 0x3ec
pub const DIAG_DCI_HUGE_PACKET: c_int = 1005; // 0x3ed
pub const DIAG_DCI_SEND_DATA_FAIL: c_int = 1006; // 0x3ee
pub const DIAG_DCI_ERR_DEREG: c_int = 1007; // 0x3ef
pub const DIAG_DCI_PARAM_FAIL: c_int = 1008; // 0x3f0
pub const DIAG_DCI_DUP_CLIENT: c_int = 1009; // 0x3f1

pub const DIAG_DCI_VERSION: c_int = 1;
pub const DCI_MAX_REQ_LEN: usize = 0x4000;

// ---------------------------------------------------------------------------
// Logging / Log header structs
// ---------------------------------------------------------------------------

/// Packed 12-byte user-visible log header returned by `log_alloc`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct LogHdrType {
    pub len: u16,
    pub code: u16,
    pub ts: u64,
}

/// Packed 8-byte internal wire prefix immediately preceding `LogHdrType`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct LogWirePrefix {
    pub data_type: u32,
    pub cmd_code: u8,
    pub more: u8,
    pub outer_len: u16,
}

// ---------------------------------------------------------------------------
// Message & QShrink structs
// ---------------------------------------------------------------------------

/// 24-byte F3 message descriptor passed to `msg_send*` and `msg_sprintf`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgConstType {
    pub line: u16,
    pub ss_id: u16,
    pub ss_mask: u32,
    pub fmt: *const c_char,
    pub fname: *const c_char,
}

/// 16-byte QShrink v1 descriptor passed to `qsr_msg_send*`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgQsrConstType {
    pub line: u16,
    pub ss_id: u16,
    pub ss_mask: u32,
    pub msg_hash: u32,
}

// ---------------------------------------------------------------------------
// DiagPkt dispatch table & packet header structs
// ---------------------------------------------------------------------------

pub type DiagPktUserTableEntryFunc = Option<unsafe extern "C" fn(*mut c_void, u16) -> *mut c_void>;

/// 16-byte dispatch entry on ARM64 (4-byte pad before `func_ptr` at `+0x08`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiagPktUserTableEntryType {
    pub cmd_code_lo: u16,
    pub cmd_code_hi: u16,
    pub _pad: u32,
    pub func_ptr: DiagPktUserTableEntryFunc,
}

/// 24-byte user table descriptor passed to `diagpkt_tbl_reg` (`user_table` at `+0x10`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiagPktUserTableType {
    pub delay_flag: u16,
    pub cmd_code: u16,
    pub subsysid: u16,
    pub count: u16,
    pub proc_id: u16,
    pub _pad: [u16; 3],
    pub user_table: *const DiagPktUserTableEntryType,
}

/// 4-byte Subsystem V1 header (`cmd_code == 0x4b`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct DiagPktSubsysHdrType {
    pub command_code: u8,
    pub subsys_id: u8,
    pub subsys_cmd_code: u16,
}

/// 12-byte Subsystem V2 header (`cmd_code == 0x80`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct DiagPktSubsysHdrTypeV2 {
    pub command_code: u8,
    pub subsys_id: u8,
    pub subsys_cmd_code: u16,
    pub status: u32,
    pub delayed_rsp_id: u16,
    pub rsp_cnt: u16,
}

/// 32-byte (`0x20`) hidden prefix before pointers returned by `diagpkt_alloc`/`diagpkt_subsys_alloc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiagPktPrefix {
    pub data_type: u32,
    pub reserved: [u8; 16],
    pub pattern: u32,
    pub allocated_size: u32,
    pub cur_length: u32,
}

/// 8-byte hidden prefix before pointers returned by `diagpkt_subsys_alloc_v2_delay`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiagPktDelayPrefix {
    pub length: u32,
    pub data_type: u32,
}

// ---------------------------------------------------------------------------
// DCI Structs & Callback Types
// ---------------------------------------------------------------------------

pub type DciLogCb = Option<unsafe extern "C" fn(*mut u8, c_int)>;
pub type DciEventCb = Option<unsafe extern "C" fn(*mut u8, c_int)>;
pub type DciRspCb = Option<unsafe extern "C" fn(*mut u8, c_int, *mut c_void)>;
pub type DciBufferingModeCb = Option<unsafe extern "C" fn(u32)>;
pub type DiagUserCallback = Option<unsafe extern "C" fn(*mut u8, c_int, *mut c_void) -> c_int>;

/// 20-byte DCI health statistics struct passed to `diag_get_health_stats*`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct DiagDciHealthStats {
    pub dropped_logs: u32,
    pub dropped_events: u32,
    pub received_logs: u32,
    pub received_events: u32,
    pub reset_status: u32,
}

/// 12-byte DCI buffering mode configuration struct.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DiagDciBufferingTxMode {
    pub peripheral: u8,
    pub mode: u8,
    pub low_wm_val: u8,
    pub high_wm_val: u8,
}

// ---------------------------------------------------------------------------
// `time_genoff_operation` Structs (`libdrmtime.so` interposition)
// ---------------------------------------------------------------------------

pub const TIME_GENOFF_MAX_BASE: u32 = 18;
pub const TIME_GENOFF_UNIT_MSEC: u32 = 1;
pub const TIME_GENOFF_UNIT_SECS: u32 = 2;
pub const TIME_GENOFF_UNIT_JULIAN: u32 = 3;

pub const TIME_GENOFF_OP_SET: u32 = 0;
pub const TIME_GENOFF_OP_GET: u32 = 1;
pub const TIME_GENOFF_OP_IS_SET: u32 = 2;
pub const TIME_GENOFF_OP_DISABLE: u32 = 3;
pub const TIME_GENOFF_OP_ENABLE: u32 = 4;

/// 24-byte `time_genoff_info_type` struct on LP64.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TimeGenoffInfoType {
    pub base: u32,
    pub _pad0: u32,
    pub p_ts_val: *mut c_void,
    pub unit: u32,
    pub operation: u32,
}

/// Exact 32-byte wire packet exchanged with `"\0time_genoff"`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct TimeGenoffWirePacket {
    pub base: u32,
    pub unit: u32,
    pub operation: u32,
    pub reserved: u32,
    pub ts_val: u64,
    pub result: i32,
    pub pad: i32,
}

/// LP64 POSIX `struct tm` (56 bytes on both AArch64 Bionic and x86_64 glibc).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PosixTm {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
    pub tm_gmtoff: c_long,
    pub tm_zone: *const c_char,
}

impl Default for PosixTm {
    fn default() -> Self {
        Self {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        }
    }
}

// ---------------------------------------------------------------------------
// Compile-time ABI Layout Verification (LP64 / ARM64)
// ---------------------------------------------------------------------------

const _: () = {
    assert!(size_of::<LogHdrType>() == 12);
    assert!(size_of::<LogWirePrefix>() == 8);
    assert!(size_of::<MsgConstType>() == 24);
    assert!(offset_of!(MsgConstType, line) == 0);
    assert!(offset_of!(MsgConstType, ss_id) == 2);
    assert!(offset_of!(MsgConstType, ss_mask) == 4);
    assert!(offset_of!(MsgConstType, fmt) == 8);
    assert!(offset_of!(MsgConstType, fname) == 16);

    assert!(size_of::<MsgQsrConstType>() == 12);

    assert!(size_of::<DiagPktUserTableEntryType>() == 16);
    assert!(offset_of!(DiagPktUserTableEntryType, cmd_code_lo) == 0);
    assert!(offset_of!(DiagPktUserTableEntryType, cmd_code_hi) == 2);
    assert!(offset_of!(DiagPktUserTableEntryType, func_ptr) == 8);

    assert!(size_of::<DiagPktUserTableType>() == 24);
    assert!(offset_of!(DiagPktUserTableType, delay_flag) == 0);
    assert!(offset_of!(DiagPktUserTableType, cmd_code) == 2);
    assert!(offset_of!(DiagPktUserTableType, subsysid) == 4);
    assert!(offset_of!(DiagPktUserTableType, count) == 6);
    assert!(offset_of!(DiagPktUserTableType, proc_id) == 8);
    assert!(offset_of!(DiagPktUserTableType, user_table) == 16);

    assert!(size_of::<DiagPktSubsysHdrType>() == 4);
    assert!(size_of::<DiagPktSubsysHdrTypeV2>() == 12);
    assert!(size_of::<DiagPktPrefix>() == 0x20);
    assert!(offset_of!(DiagPktPrefix, pattern) == 0x14);
    assert!(offset_of!(DiagPktPrefix, allocated_size) == 0x18);
    assert!(offset_of!(DiagPktPrefix, cur_length) == 0x1c);
    assert!(size_of::<DiagPktDelayPrefix>() == 8);

    assert!(size_of::<DiagDciHealthStats>() == 20);
    assert!(size_of::<TimeGenoffInfoType>() == 24);
    assert!(offset_of!(TimeGenoffInfoType, p_ts_val) == 8);
    assert!(offset_of!(TimeGenoffInfoType, unit) == 16);
    assert!(offset_of!(TimeGenoffInfoType, operation) == 20);
    assert!(size_of::<TimeGenoffWirePacket>() == 32);
    assert!(offset_of!(TimeGenoffWirePacket, ts_val) == 16);
    assert!(offset_of!(TimeGenoffWirePacket, result) == 24);
    assert!(size_of::<PosixTm>() == 56);
    assert!(align_of::<DiagPktUserTableType>() == 8);
};
