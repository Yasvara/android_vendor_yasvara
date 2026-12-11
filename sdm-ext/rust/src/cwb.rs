//! Clean-room `#![no_std]` zero-alloc CWB Manager & Writeback Allocator state machine.
//!
//! Replaces Qualcomm `sdm::CwbManagerImpl` (31 funcs) + `sdm::WbAllocator` (22 funcs)
//! using fixed-size static ring queues (8 displays x 4 pending CWB requests) and
//! deterministic WB connector priority arbitration (`WFD > CWB_EXT > CWB_INT > OFFLINE_ROT`).

use crate::abi::{
    DisplayError_kErrorNone, DisplayError_kErrorNotSupported, DisplayError_kErrorParameters,
    DisplayError_kErrorResources,
};

pub const CWB_MAX_DISPLAYS: usize = 8;
pub const CWB_QUEUE_CAP: usize = 4;
pub const WB_MAX_CONNECTORS: usize = 2;

pub const WB_USAGE_NONE: u8 = 0;
pub const WB_USAGE_WFD: u8 = 1;
pub const WB_USAGE_CWB_EXTERNAL: u8 = 2;
pub const WB_USAGE_CWB_INTERNAL: u8 = 3;
pub const WB_USAGE_OFFLINE_ROT: u8 = 4;

pub const CWB_TAP_LM: u8 = 0;
pub const CWB_TAP_DSPP: u8 = 1;
pub const CWB_TAP_DEMURA: u8 = 2;

#[inline]
const fn wb_priority(usage: u8) -> u8 {
    match usage {
        WB_USAGE_WFD => 4,
        WB_USAGE_CWB_EXTERNAL => 3,
        WB_USAGE_CWB_INTERNAL => 2,
        WB_USAGE_OFFLINE_ROT => 1,
        _ => 0,
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasCwbRequest {
    pub req_id: u64,
    pub display_id: u32,
    pub client: u8,
    pub tap_point: u8,
    pub dither_en: u8,
    pub secure: u8,
    pub pu_as_cwb_roi: u8,
    pub _pad: [u8; 3],
    pub roi_left: f32,
    pub roi_top: f32,
    pub roi_right: f32,
    pub roi_bottom: f32,
}

#[derive(Copy, Clone)]
struct WbConnectorSlot {
    wb_id: i32,
    usage: u8,
    display_id: u32,
    locked: bool,
}

impl WbConnectorSlot {
    const fn empty() -> Self {
        Self {
            wb_id: -1,
            usage: WB_USAGE_NONE,
            display_id: 0,
            locked: false,
        }
    }
}

#[derive(Copy, Clone)]
struct CwbDispSlot {
    active: bool,
    display_id: u32,
    display_type: u8,
    secure_camera: bool,
    attached_wb: i32,
    head: u8,
    len: u8,
    queue: [YasCwbRequest; CWB_QUEUE_CAP],
}

impl CwbDispSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            display_id: 0,
            display_type: 0,
            secure_camera: false,
            attached_wb: -1,
            head: 0,
            len: 0,
            queue: [YasCwbRequest {
                req_id: 0,
                display_id: 0,
                client: 0,
                tap_point: 0,
                dither_en: 0,
                secure: 0,
                pu_as_cwb_roi: 0,
                _pad: [0; 3],
                roi_left: 0.0,
                roi_top: 0.0,
                roi_right: 0.0,
                roi_bottom: 0.0,
            }; CWB_QUEUE_CAP],
        }
    }
}

pub struct YasCwbEngine {
    wb_count: usize,
    wbs: [WbConnectorSlot; WB_MAX_CONNECTORS],
    displays: [CwbDispSlot; CWB_MAX_DISPLAYS],
}

impl YasCwbEngine {
    pub const fn new() -> Self {
        Self {
            wb_count: 1,
            wbs: [WbConnectorSlot::empty(); WB_MAX_CONNECTORS],
            displays: [CwbDispSlot::empty(); CWB_MAX_DISPLAYS],
        }
    }

    pub fn init(&mut self, wb_ids: &[i32]) {
        *self = Self::new();
        let n = wb_ids.len().min(WB_MAX_CONNECTORS);
        self.wb_count = n;
        let mut i = 0usize;
        while i < n {
            self.wbs[i].wb_id = wb_ids[i];
            i += 1;
        }
    }

    fn find_disp(&self, display_id: u32) -> Option<usize> {
        let mut i = 0usize;
        while i < CWB_MAX_DISPLAYS {
            if self.displays[i].active && self.displays[i].display_id == display_id {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub fn register_display(&mut self, display_id: u32, display_type: u8) -> i32 {
        if let Some(idx) = self.find_disp(display_id) {
            self.displays[idx].display_type = display_type;
            return DisplayError_kErrorNone;
        }
        let mut i = 0usize;
        while i < CWB_MAX_DISPLAYS {
            if !self.displays[i].active {
                self.displays[i] = CwbDispSlot::empty();
                self.displays[i].active = true;
                self.displays[i].display_id = display_id;
                self.displays[i].display_type = display_type;
                return DisplayError_kErrorNone;
            }
            i += 1;
        }
        DisplayError_kErrorResources
    }

    pub fn unregister_display(&mut self, display_id: u32) -> i32 {
        if let Some(idx) = self.find_disp(display_id) {
            let wb = self.displays[idx].attached_wb;
            if wb >= 0 {
                self.release_wb(wb);
            }
            self.displays[idx] = CwbDispSlot::empty();
        }
        DisplayError_kErrorNone
    }

    pub fn set_secure_camera(&mut self, display_id: u32, enabled: bool) {
        if let Some(idx) = self.find_disp(display_id) {
            self.displays[idx].secure_camera = enabled;
        }
    }

    pub fn enqueue(&mut self, req: &YasCwbRequest) -> i32 {
        if self.wb_count == 0 {
            return DisplayError_kErrorNotSupported;
        }
        let idx = match self.find_disp(req.display_id) {
            Some(i) => i,
            None => {
                if self.register_display(req.display_id, 0) != DisplayError_kErrorNone {
                    return DisplayError_kErrorResources;
                }
                match self.find_disp(req.display_id) {
                    Some(i) => i,
                    None => return DisplayError_kErrorResources,
                }
            }
        };
        let d = &mut self.displays[idx];
        if d.secure_camera && req.secure == 0 {
            return DisplayError_kErrorNotSupported;
        }
        if (d.len as usize) >= CWB_QUEUE_CAP {
            return DisplayError_kErrorResources;
        }
        let tail = ((d.head as usize) + (d.len as usize)) % CWB_QUEUE_CAP;
        d.queue[tail] = *req;
        d.len += 1;
        DisplayError_kErrorNone
    }

    pub fn has_pending(&self, display_id: u32) -> bool {
        match self.find_disp(display_id) {
            Some(i) => self.displays[i].len > 0,
            None => false,
        }
    }

    pub fn acquire_wb(&mut self, display_id: u32, usage: u8) -> i32 {
        if self.wb_count == 0 {
            return -1;
        }
        // 1. Reuse WB already locked for this display
        let mut i = 0usize;
        while i < self.wb_count {
            if self.wbs[i].locked && self.wbs[i].display_id == display_id {
                self.wbs[i].usage = usage;
                return self.wbs[i].wb_id;
            }
            i += 1;
        }
        // 2. Pick free WB
        i = 0;
        while i < self.wb_count {
            if !self.wbs[i].locked && self.wbs[i].wb_id >= 0 {
                self.wbs[i].locked = true;
                self.wbs[i].display_id = display_id;
                self.wbs[i].usage = usage;
                if let Some(didx) = self.find_disp(display_id) {
                    self.displays[didx].attached_wb = self.wbs[i].wb_id;
                }
                return self.wbs[i].wb_id;
            }
            i += 1;
        }
        // 3. Preempt strictly lower-priority WB
        let req_prio = wb_priority(usage);
        let mut victim: Option<usize> = None;
        let mut lowest_prio = req_prio;
        i = 0;
        while i < self.wb_count {
            let p = wb_priority(self.wbs[i].usage);
            if p < lowest_prio {
                lowest_prio = p;
                victim = Some(i);
            }
            i += 1;
        }
        if let Some(v) = victim {
            let old_disp = self.wbs[v].display_id;
            if let Some(od) = self.find_disp(old_disp) {
                self.displays[od].attached_wb = -1;
            }
            self.wbs[v].display_id = display_id;
            self.wbs[v].usage = usage;
            self.wbs[v].locked = true;
            if let Some(didx) = self.find_disp(display_id) {
                self.displays[didx].attached_wb = self.wbs[v].wb_id;
            }
            return self.wbs[v].wb_id;
        }
        -1
    }

    pub fn release_wb(&mut self, wb_id: i32) {
        let mut i = 0usize;
        while i < self.wb_count {
            if self.wbs[i].wb_id == wb_id {
                let disp = self.wbs[i].display_id;
                self.wbs[i].locked = false;
                self.wbs[i].usage = WB_USAGE_NONE;
                self.wbs[i].display_id = 0;
                if let Some(didx) = self.find_disp(disp) {
                    if self.displays[didx].attached_wb == wb_id {
                        self.displays[didx].attached_wb = -1;
                    }
                }
                return;
            }
            i += 1;
        }
    }

    pub fn dequeue_for_commit(&mut self, display_id: u32, out_req: &mut YasCwbRequest, out_wb_id: &mut i32) -> i32 {
        let idx = match self.find_disp(display_id) {
            Some(i) => i,
            None => return DisplayError_kErrorParameters,
        };
        if self.displays[idx].len == 0 {
            return DisplayError_kErrorResources;
        }
        let head = self.displays[idx].head as usize;
        let req = self.displays[idx].queue[head];
        let usage = if req.client == WB_USAGE_CWB_INTERNAL {
            WB_USAGE_CWB_INTERNAL
        } else {
            WB_USAGE_CWB_EXTERNAL
        };
        let wb_id = self.acquire_wb(display_id, usage);
        if wb_id < 0 {
            return DisplayError_kErrorResources;
        }
        self.displays[idx].head = ((head + 1) % CWB_QUEUE_CAP) as u8;
        self.displays[idx].len -= 1;
        *out_req = req;
        *out_wb_id = wb_id;
        DisplayError_kErrorNone
    }

    pub fn attached_wb(&self, display_id: u32) -> i32 {
        match self.find_disp(display_id) {
            Some(i) => self.displays[i].attached_wb,
            None => -1,
        }
    }

    pub fn teardown(&mut self, display_id: u32) -> bool {
        if let Some(idx) = self.find_disp(display_id) {
            let wb = self.displays[idx].attached_wb;
            self.displays[idx].head = 0;
            self.displays[idx].len = 0;
            if wb >= 0 {
                self.release_wb(wb);
                return true;
            }
        }
        false
    }
}
