// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{c_char, c_int, c_long, c_void, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::abi::{
    DsCmd, DsCmdqInfo, DsDllEl, DsExecOpts, ListLinkType, ListType, OrderedListLinkType,
    OrderedListType, QLinkType, QType, StmConstData, StmInputMap, StmPerInstConstData,
    StmStateMachine, StmStateMap, StmTransitionFn, Timespec, ORDERED_LIST_ASCENDING,
    ORDERED_LIST_DESCENDING, ORDERED_LIST_PUSH_BST, ORDERED_LIST_PUSH_SLT, STM_DEACTIVATED_STATE,
    STM_EBUSY, STM_EINACTIVE, STM_EINVALID_STATE, STM_ENOINSTANCE, STM_ENOTPROCESSED,
    STM_SAME_STATE, STM_SUCCESS,
};
use crate::cmdq::{
    ds_cmdq_alloc_cmd, ds_cmdq_deinit, ds_cmdq_enq, ds_cmdq_flush, ds_cmdq_init,
    ds_cmdq_release_cmd,
};
use crate::dll::{
    ds_dll_data, ds_dll_delete, ds_dll_delete_all, ds_dll_delete_node, ds_dll_deq, ds_dll_destroy,
    ds_dll_enq, ds_dll_free, ds_dll_init, ds_dll_insert, ds_dll_next, ds_dll_search,
};
use crate::neon;
use crate::ordered_list::{
    item_is_in_ordered_list, ordered_list_append, ordered_list_init, ordered_list_is_valid,
    ordered_list_linear_search, ordered_list_merge, ordered_list_peek_back,
    ordered_list_peek_front, ordered_list_peek_next, ordered_list_peek_prev, ordered_list_pop_back,
    ordered_list_pop_front, ordered_list_pop_item, ordered_list_push, ordered_list_size,
    ordered_list_split,
};
use crate::queue::{
    q_check, q_cnt, q_delete, q_delete_ext, q_destroy, q_get, q_init, q_insert, q_last_check,
    q_last_get, q_linear_delete, q_linear_delete_new, q_linear_search, q_link, q_m_put, q_next,
    q_put,
};
use crate::sl_list::{
    ds_sl_list_init, item_is_in_list, list_is_valid, list_linear_search, list_merge,
    list_peek_back, list_peek_front, list_peek_next, list_peek_prev, list_pop_back, list_pop_front,
    list_pop_item, list_push_after, list_push_back, list_push_before, list_push_front, list_size,
    list_split,
};
use crate::stm2::{
    stm2_activate, stm2_deactivate, stm2_get_child, stm2_get_debug_mask, stm2_get_error_string,
    stm2_get_instance, stm2_get_instance_num, stm2_get_last_calling_sm, stm2_get_last_input,
    stm2_get_last_input_name, stm2_get_name, stm2_get_num_instances, stm2_get_num_states,
    stm2_get_state, stm2_get_state_name, stm2_get_uid, stm2_get_user_data, stm2_instance_activate,
    stm2_instance_deactivate, stm2_instance_process_input, stm2_process_input,
    stm2_propagate_input, stm2_set_debug_mask, stm2_set_user_data,
};
use crate::sys;
use crate::target::{
    ds_get_epid, ds_get_kernel_version, ds_get_target_offtarget, ds_get_target_str,
    target_from_properties, target_from_soc_id, DATA_EP_TYPE_BAM_DMUX, DATA_EP_TYPE_EMBEDDED,
    DATA_EP_TYPE_PCIE, DS_TARGET_INVALID, DS_TARGET_LANAI, DS_TARGET_PAKALA, TARGET_NAMES,
};
use crate::util::{
    ds_atoi, ds_exec, ds_free, ds_get_num_bits_set_count, ds_get_proc_name, ds_hex_to_dec,
    ds_log_set_mask, ds_mac_addr_ntop, ds_mac_addr_pton, ds_malloc, ds_memscpy, ds_strdup,
    ds_strndup, ds_system_call, ds_time_diff, resolve_allowed_command,
};

#[test]
fn test_all_abi_sizes_and_offsets() {
    assert_eq!(core::mem::size_of::<ListType>(), 64);
    assert_eq!(core::mem::offset_of!(ListType, front_ptr), 0x00);
    assert_eq!(core::mem::offset_of!(ListType, back_ptr), 0x08);
    assert_eq!(core::mem::offset_of!(ListType, size), 0x10);
    assert_eq!(core::mem::offset_of!(ListType, lock), 0x18);

    assert_eq!(core::mem::size_of::<OrderedListType>(), 72);
    assert_eq!(core::mem::offset_of!(OrderedListType, list_type), 0x18);
    assert_eq!(core::mem::offset_of!(OrderedListType, lock), 0x20);
    assert_eq!(core::mem::size_of::<OrderedListLinkType>(), 24);

    // CRITICAL Bionic ABI layout: q_type::mutex MUST be at +0x14 (4-byte aligned, NOT +0x18)!
    assert_eq!(core::mem::size_of::<QType>(), 64);
    assert_eq!(core::mem::offset_of!(QType, link), 0x00);
    assert_eq!(core::mem::offset_of!(QType, cnt), 0x10);
    assert_eq!(core::mem::offset_of!(QType, mutex), 0x14);
    assert_eq!(core::mem::size_of::<QLinkType>(), 16);

    assert_eq!(core::mem::size_of::<DsDllEl>(), 24);
    assert_eq!(core::mem::size_of::<DsCmd>(), 24);
    assert_eq!(core::mem::size_of::<DsCmdqInfo>(), 128);
    assert_eq!(core::mem::offset_of!(DsCmdqInfo, cond), 0x20);
    assert_eq!(core::mem::offset_of!(DsCmdqInfo, mutx), 0x50);
    assert_eq!(core::mem::offset_of!(DsCmdqInfo, running), 0x78);

    assert_eq!(core::mem::size_of::<StmStateMachine>(), 48);
    assert_eq!(core::mem::size_of::<StmConstData>(), 80);
    assert_eq!(core::mem::size_of::<StmPerInstConstData>(), 24);
    assert_eq!(core::mem::size_of::<StmStateMap>(), 32);
    assert_eq!(core::mem::size_of::<StmInputMap>(), 16);

    assert_eq!(core::mem::size_of::<DsExecOpts>(), 88);
    assert_eq!(core::mem::offset_of!(DsExecOpts, timeout), 0x38);
    assert_eq!(core::mem::offset_of!(DsExecOpts, cmd_debug), 0x48);
    assert_eq!(core::mem::offset_of!(DsExecOpts, timeout_action), 0x4c);
    assert_eq!(core::mem::offset_of!(DsExecOpts, cmd_wrapper), 0x50);
}

#[test]
fn test_all_57_target_strings_and_all_112_soc_ids() {
    assert_eq!(TARGET_NAMES.len(), 57);
    let expected_names = [
        (0, "undefined"),
        (1, "msm"),
        (2, "msm8994"),
        (12, "mdm"),
        (18, "dpm_2_0"),
        (19, "jolokia"),
        (20, "msm8992"),
        (34, "SDM845"),
        (35, "msmnile"),
        (43, "off_target"),
        (47, "lahaina"),
        (48, "waipio"),
        (51, "kailua"),
        (52, "lanai"),
        (53, "blair"),
        (54, "monaco"),
        (55, "pakala"),
        (56, "parrot"),
    ];
    for &(id, name) in &expected_names {
        let s = unsafe { CStr::from_ptr(ds_get_target_str(id)) }.to_str().unwrap();
        assert_eq!(s, name, "target string mismatch for {id}");
    }
    for bad in [-1, -99, 57, 1000] {
        let s = unsafe { CStr::from_ptr(ds_get_target_str(bad)) }.to_str().unwrap();
        assert_eq!(s, "undefined");
    }
    assert_eq!(ds_get_target_offtarget(), DS_TARGET_INVALID);

    // Exhaustively verify all 110 stock soc_id mappings + 2 SM8735/kera extended mappings (686, 694).
    let expected_socs: &[(c_int, c_int)] = &[
        (251, 20),
        (245, 19), (258, 19), (259, 19), (262, 19), (275, 19), (353, 19), (354, 19),
        (234, 21), (235, 21), (236, 21), (237, 21), (238, 21),
        (264, 22),
        (246, 23), (302, 23), (305, 23), (310, 23), (315, 23),
        (266, 25), (278, 25),
        (293, 26), (338, 26), (349, 26),
        (279, 27), (283, 27), (284, 27), (285, 27), (286, 27),
        (290, 29), (296, 29), (297, 29), (298, 29), (299, 29),
        (294, 30), (303, 30), (308, 30), (309, 30), (386, 30), (416, 30), (436, 30),
        (292, 31),
        (313, 32),
        (320, 33),
        (321, 34),
        (339, 35),
        (317, 36), (345, 36),
        (318, 37), (385, 37),
        (336, 38), (360, 38), (393, 38),
        (355, 39), (365, 39), (394, 39), (407, 39), (417, 39), (441, 39),
        (443, 39), (444, 39), (469, 39), (473, 39), (487, 39), (518, 39),
        (361, 44),
        (356, 45),
        (400, 46), (434, 46), (440, 46), (459, 46), (476, 46),
        (415, 47), (439, 47), (450, 47), (475, 47), (497, 47),
        (457, 48), (482, 48),
        (506, 49), (530, 49), (540, 49), (552, 49),
        (519, 51), (536, 51), (600, 51), (601, 51),
        (557, 52), (577, 52), (614, 52), (632, 52), (655, 52), (659, 52), (681, 52),
        (686, 52), (694, 52),
        (454, 53), (472, 53), (507, 53), (578, 53),
        (486, 54),
        (618, 55), (639, 55), (0x100_026a, 55), (0x100_027f, 55),
        (537, 56), (568, 56), (581, 56), (613, 56), (633, 56), (653, 56), (663, 56),
    ];
    assert_eq!(expected_socs.len(), 112);
    for &(soc, tgt) in expected_socs {
        assert_eq!(target_from_soc_id(soc), tgt, "soc_id={soc}");
    }
    // SM8735 explicit checks
    for &sm8735_id in &[655, 659, 681, 686, 694] {
        assert_eq!(target_from_soc_id(sm8735_id), DS_TARGET_LANAI);
    }
    assert_eq!(target_from_soc_id(0x100_026a), DS_TARGET_PAKALA);
    assert_eq!(target_from_soc_id(0x100_027f), DS_TARGET_PAKALA);
    for &unmapped in &[-1, 0, 1, 233, 239, 682, 695, 9999] {
        assert_eq!(target_from_soc_id(unmapped), DS_TARGET_INVALID);
    }

    // Tier 3 property mapping checks
    assert_eq!(target_from_properties(b"msm", b"msm8994", b""), 2);
    assert_eq!(target_from_properties(b"msm", b"msm8916", b""), 18);
    assert_eq!(target_from_properties(b"msm", b"msm8916", b"dpm1"), 1);
    assert_eq!(target_from_properties(b"msm", b"msm8909", b""), 19);
    assert_eq!(target_from_properties(b"apq", b"", b""), 3);
    assert_eq!(target_from_properties(b"mdm", b"", b""), 12);
    assert_eq!(target_from_properties(b"mdm2", b"", b"fusion4_5_pcie"), 13);
    assert_eq!(target_from_properties(b"unknown", b"", b""), DS_TARGET_INVALID);
}

#[test]
fn test_sl_list_full_lifecycle() {
    #[repr(C)]
    struct Item {
        link: ListLinkType,
        id: u32,
    }
    unsafe extern "C" fn cmp_id(item: *mut c_void, val: *mut c_void) -> c_int {
        let it = &*(item as *const Item);
        let target = *(val as *const u32);
        i32::from(it.id == target)
    }

    let mut list1 = core::mem::MaybeUninit::<ListType>::zeroed();
    let mut list2 = core::mem::MaybeUninit::<ListType>::zeroed();
    let l1 = list1.as_mut_ptr();
    let l2 = list2.as_mut_ptr();

    let mut a = Item { link: ListLinkType { next_ptr: ptr::null_mut() }, id: 1 };
    let mut b = Item { link: ListLinkType { next_ptr: ptr::null_mut() }, id: 2 };
    let mut c = Item { link: ListLinkType { next_ptr: ptr::null_mut() }, id: 3 };
    let mut d = Item { link: ListLinkType { next_ptr: ptr::null_mut() }, id: 4 };

    unsafe {
        ds_sl_list_init(l1);
        ds_sl_list_init(l2);
        assert_eq!(list_is_valid(l1), 1);
        assert_eq!(list_size(l1), 0);
        assert!(list_pop_front(l1).is_null());

        list_push_back(l1, &mut b.link);
        list_push_front(l1, &mut a.link);
        list_push_after(l1, &mut d.link, &mut b.link);
        list_push_before(l1, &mut c.link, &mut d.link);
        // Order: a -> b -> c -> d
        assert_eq!(list_size(l1), 4);
        assert_eq!(list_is_valid(l1), 1);
        assert_eq!(item_is_in_list(l1, &mut c.link), 1);
        assert_eq!(list_peek_front(l1), (&mut a as *mut Item).cast());
        assert_eq!(list_peek_back(l1), (&mut d as *mut Item).cast());
        assert_eq!(list_peek_next(l1, &mut a.link), (&mut b as *mut Item).cast());
        assert_eq!(list_peek_prev(l1, &mut c.link), (&mut b as *mut Item).cast());
        assert!(list_peek_prev(l1, &mut a.link).is_null());

        let mut want = 3u32;
        let found = list_linear_search(l1, Some(cmp_id), (&mut want as *mut u32).cast());
        assert_eq!(found, (&mut c as *mut Item).cast());

        // Split at c: l1 = [a, b], l2 = [c, d]
        list_split(l1, &mut c.link, l2);
        assert_eq!(list_size(l1), 2);
        assert_eq!(list_size(l2), 2);
        assert_eq!(list_is_valid(l1), 1);
        assert_eq!(list_is_valid(l2), 1);

        // Merge back: l1 = [a, b, c, d], l2 = []
        list_merge(l1, l2);
        assert_eq!(list_size(l1), 4);
        assert_eq!(list_size(l2), 0);
        assert_eq!(list_is_valid(l1), 1);

        list_pop_item(l1, &mut b.link);
        assert_eq!(list_size(l1), 3);
        assert_eq!(list_pop_front(l1), (&mut a as *mut Item).cast());
        assert_eq!(list_pop_back(l1), (&mut d as *mut Item).cast());
        assert_eq!(list_pop_front(l1), (&mut c as *mut Item).cast());
        assert_eq!(list_size(l1), 0);
        assert_eq!(list_is_valid(l1), 1);
    }
}

#[test]
fn test_ordered_list_all_four_modes_and_merge_split() {
    #[repr(C)]
    struct Node {
        link: OrderedListLinkType,
        tag: u32,
    }
    let mk = |tag: u32| Node {
        link: OrderedListLinkType {
            next_ptr: ptr::null_mut(),
            prev_ptr: ptr::null_mut(),
            weight: 0,
        },
        tag,
    };

    unsafe {
        // 1. ASC | SLT (0x1001): equal weights inserted BEFORE existing
        let mut l_raw = core::mem::MaybeUninit::<OrderedListType>::zeroed();
        let l = l_raw.as_mut_ptr();
        ordered_list_init(l, ORDERED_LIST_ASCENDING, ORDERED_LIST_PUSH_SLT);
        let mut n1 = mk(1);
        let mut n2 = mk(2);
        let mut n3 = mk(3);
        let mut n4 = mk(4);
        ordered_list_push(l, &mut n1.link, 20);
        ordered_list_push(l, &mut n2.link, 10);
        ordered_list_push(l, &mut n3.link, 20); // tie -> BEFORE n1
        ordered_list_push(l, &mut n4.link, 30);
        assert_eq!(ordered_list_is_valid(l), 1);
        assert_eq!(ordered_list_size(l), 4);
        assert_eq!(item_is_in_ordered_list(l, &mut n3.link), 1);
        let order: Vec<u32> = (0..4)
            .map(|_| (*(ordered_list_pop_front(l) as *const Node)).tag)
            .collect();
        assert_eq!(order, vec![2, 3, 1, 4]);

        // 2. ASC | BST (0x2001): equal weights inserted AFTER existing
        ordered_list_init(l, ORDERED_LIST_ASCENDING, ORDERED_LIST_PUSH_BST);
        ordered_list_push(l, &mut n1.link, 20);
        ordered_list_push(l, &mut n2.link, 10);
        ordered_list_push(l, &mut n3.link, 20); // tie -> AFTER n1
        ordered_list_push(l, &mut n4.link, 30);
        let order: Vec<u32> = (0..4)
            .map(|_| (*(ordered_list_pop_front(l) as *const Node)).tag)
            .collect();
        assert_eq!(order, vec![2, 1, 3, 4]);

        // 3. DESC | SLT (0x1002): descending, ties BEFORE existing
        ordered_list_init(l, ORDERED_LIST_DESCENDING, ORDERED_LIST_PUSH_SLT);
        ordered_list_push(l, &mut n1.link, 20);
        ordered_list_push(l, &mut n2.link, 30);
        ordered_list_push(l, &mut n3.link, 20);
        ordered_list_push(l, &mut n4.link, 10);
        let order: Vec<u32> = (0..4)
            .map(|_| (*(ordered_list_pop_front(l) as *const Node)).tag)
            .collect();
        assert_eq!(order, vec![2, 3, 1, 4]);

        // 4. DESC | BST (0x2002): descending, ties AFTER existing
        ordered_list_init(l, ORDERED_LIST_DESCENDING, ORDERED_LIST_PUSH_BST);
        ordered_list_push(l, &mut n1.link, 20);
        ordered_list_push(l, &mut n2.link, 30);
        ordered_list_push(l, &mut n3.link, 20);
        ordered_list_push(l, &mut n4.link, 10);
        assert_eq!(ordered_list_peek_front(l), (&mut n2 as *mut Node).cast());
        assert_eq!(ordered_list_peek_back(l), (&mut n4 as *mut Node).cast());
        assert_eq!(ordered_list_peek_next(l, &mut n2.link), (&mut n1 as *mut Node).cast());
        assert_eq!(ordered_list_peek_prev(l, &mut n4.link), (&mut n3 as *mut Node).cast());

        // Split & merge & append & pop_item & pop_back & linear_search
        let mut l2_raw = core::mem::MaybeUninit::<OrderedListType>::zeroed();
        let l2 = l2_raw.as_mut_ptr();
        ordered_list_init(l2, ORDERED_LIST_DESCENDING, ORDERED_LIST_PUSH_BST);
        ordered_list_split(l, &mut n3.link, l2);
        assert_eq!(ordered_list_size(l), 2);
        assert_eq!(ordered_list_size(l2), 2);
        ordered_list_merge(l, l2);
        assert_eq!(ordered_list_size(l), 4);
        assert_eq!(ordered_list_size(l2), 0);

        ordered_list_pop_item(l, &mut n1.link);
        assert_eq!(ordered_list_size(l), 3);

        unsafe extern "C" fn match_tag(item: *mut c_void, val: *mut c_void) -> c_int {
            i32::from((*(item as *const Node)).tag == *(val as *const u32))
        }
        let mut want = 3u32;
        assert_eq!(
            ordered_list_linear_search(l, Some(match_tag), (&mut want as *mut u32).cast()),
            (&mut n3 as *mut Node).cast()
        );
        assert_eq!(ordered_list_pop_back(l), (&mut n4 as *mut Node).cast());

        ordered_list_push(l2, &mut n1.link, 5);
        ordered_list_append(l, l2);
        assert_eq!(ordered_list_size(l), 3);
        assert_eq!(ordered_list_size(l2), 0);
    }
}

#[test]
fn test_queue_and_linear_delete_no_deadlock() {
    #[repr(C)]
    struct QItem {
        link: QLinkType,
        id: u32,
    }
    static ACTION_COUNT: AtomicU32 = AtomicU32::new(0);
    unsafe extern "C" fn cmp_val(item: *mut c_void, val: *mut c_void) -> c_int {
        let it = &*(item as *const QItem);
        let want = if val.is_null() { 3 } else { *(val as *const u32) };
        i32::from(it.id == want)
    }
    unsafe extern "C" fn action_cb(item: *mut c_void, param: *mut c_void) {
        let it = &*(item as *const QItem);
        ACTION_COUNT.fetch_add(it.id + (param as usize as u32), Ordering::SeqCst);
    }

    let mut q1_raw = core::mem::MaybeUninit::<QType>::zeroed();
    let mut q2_raw = core::mem::MaybeUninit::<QType>::zeroed();
    let q1 = q1_raw.as_mut_ptr();
    let q2 = q2_raw.as_mut_ptr();

    let mut i1 = QItem { link: QLinkType { next_ptr: ptr::null_mut(), prev_ptr: ptr::null_mut() }, id: 1 };
    let mut i2 = QItem { link: QLinkType { next_ptr: ptr::null_mut(), prev_ptr: ptr::null_mut() }, id: 2 };
    let mut i3 = QItem { link: QLinkType { next_ptr: ptr::null_mut(), prev_ptr: ptr::null_mut() }, id: 3 };
    let mut i4 = QItem { link: QLinkType { next_ptr: ptr::null_mut(), prev_ptr: ptr::null_mut() }, id: 4 };

    unsafe {
        assert_eq!(q_init(q1), q1);
        assert_eq!(q_init(q2), q2);
        assert_eq!(q_link(ptr::null_mut(), &mut i1.link), &mut i1.link as *mut QLinkType);

        assert_eq!(q_put(q1, &mut i1.link), 0);
        assert_eq!(q_put(q1, &mut i3.link), 0);
        assert_eq!(q_insert(q1, &mut i2.link, &mut i3.link), 0);
        assert_eq!(q_cnt(q1), 3);
        assert_eq!(q_check(q1), (&mut i1 as *mut QItem).cast());
        assert_eq!(q_last_check(q1), (&mut i3 as *mut QItem).cast());
        assert_eq!(q_next(q1, &mut i1.link), (&mut i2 as *mut QItem).cast());
        assert!(q_next(q1, &mut i3.link).is_null());

        let mut target = 2u32;
        assert_eq!(
            q_linear_search(q1, Some(cmp_val), (&mut target as *mut u32).cast()),
            (&mut i2 as *mut QItem).cast()
        );

        // Stock libdsutils.so deadlocked here due to double pthread_mutex_lock!
        let deleted = q_linear_delete_new(
            q1,
            Some(cmp_val),
            (&mut target as *mut u32).cast(),
            Some(action_cb),
            10usize as *mut c_void,
        );
        assert_eq!(deleted, (&mut i2 as *mut QItem).cast());
        assert_eq!(q_cnt(q1), 2);
        assert_eq!(ACTION_COUNT.load(Ordering::SeqCst), 12);

        // Legacy q_linear_delete (matches id == 3 when cmp_val is NULL)
        let del3 = q_linear_delete(q1, Some(cmp_val), 100usize as *mut c_void, Some(action_cb));
        assert_eq!(del3, (&mut i3 as *mut QItem).cast());
        assert_eq!(q_cnt(q1), 1);
        assert_eq!(ACTION_COUNT.load(Ordering::SeqCst), 115);

        // Verify tail backlink is intact after middle/tail deletes
        assert_eq!(q_last_check(q1), (&mut i1 as *mut QItem).cast());

        // Move q2 -> q1 via q_m_put
        assert_eq!(q_put(q2, &mut i4.link), 0);
        assert_eq!(q_m_put(q1, q2), 0);
        assert_eq!(q_cnt(q1), 2);
        assert_eq!(q_cnt(q2), 0);
        assert_eq!(q_last_get(q1), (&mut i4 as *mut QItem).cast());
        assert_eq!(q_delete_ext(q1, &mut i1.link), 1);
        assert_eq!(q_cnt(q1), 0);
        assert!(q_get(q1).is_null());

        assert_eq!(q_put(q1, &mut i1.link), 0);
        assert_eq!(q_delete(q1, &mut i1.link), 0);
        assert_eq!(q_destroy(q1), 0);
        assert_eq!(q_destroy(q2), 0);
    }
}

#[test]
fn test_dll_and_cmdq_worker_roundtrip() {
    unsafe extern "C" fn cmp_ptr(a: *const c_void, b: *const c_void) -> c_long {
        (a as isize - b as isize) as c_long
    }

    unsafe {
        let head = ds_dll_init(ptr::null_mut());
        assert!(!head.is_null());
        let mut tail = ds_dll_enq(head, ptr::null_mut(), 11usize as *const c_void);
        tail = ds_dll_enq(tail, ptr::null_mut(), 33usize as *const c_void);
        let mid = ds_dll_insert(head, ptr::null_mut(), 22usize as *const c_void, 1);
        assert_eq!(ds_dll_data(mid), 22usize as *const c_void);

        let mut d: *const c_void = ptr::null();
        let n1 = ds_dll_next(head, &mut d);
        assert_eq!(d as usize, 11);
        let found = ds_dll_search(head, 22usize as *const c_void, Some(cmp_ptr));
        assert_eq!(found, mid);

        let del = ds_dll_delete(head, &mut tail, 22usize as *const c_void, Some(cmp_ptr));
        assert_eq!(del, mid);
        assert_eq!(ds_dll_data(del) as usize, 22);
        ds_dll_free(del);

        ds_dll_delete_node(head, &mut tail, n1);
        ds_dll_free(n1);

        let pop = ds_dll_deq(head, &mut tail, &mut d);
        assert_eq!(d as usize, 33);
        assert_eq!(tail, head);
        ds_dll_free(pop);
        ds_dll_destroy(head);

        // ds_dll_delete_all with heap-allocated payloads
        let h2 = ds_dll_init(ptr::null_mut());
        let p = ds_malloc(16);
        let _ = ds_dll_enq(h2, ptr::null_mut(), p);
        ds_dll_delete_all(h2);
    }

    // Command queue worker thread roundtrip + flush + deinit
    static EXEC_SUM: AtomicI32 = AtomicI32::new(0);
    static FREE_CNT: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn exec_fn(_cmd: *mut DsCmd, data: *mut c_void) {
        EXEC_SUM.fetch_add(data as isize as i32, Ordering::SeqCst);
    }
    unsafe extern "C" fn free_fn(cmd: *mut DsCmd, _data: *mut c_void) {
        FREE_CNT.fetch_add(1, Ordering::SeqCst);
        ds_cmdq_release_cmd(cmd);
    }

    let mut cmdq_raw = core::mem::MaybeUninit::<DsCmdqInfo>::zeroed();
    let cmdq = cmdq_raw.as_mut_ptr();
    unsafe {
        assert_eq!(ds_cmdq_init(cmdq, 4), 0);
        for v in 1..=5 {
            let cmd = ds_cmdq_alloc_cmd();
            assert!(!cmd.is_null());
            (*cmd).execute_f = Some(exec_fn);
            (*cmd).free_f = Some(free_fn);
            (*cmd).data = v as isize as *mut c_void;
            assert_eq!(ds_cmdq_enq(cmdq, cmd), 0);
        }

        let start = Instant::now();
        while FREE_CNT.load(Ordering::SeqCst) < 5 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(EXEC_SUM.load(Ordering::SeqCst), 15);
        assert_eq!(FREE_CNT.load(Ordering::SeqCst), 5);
        assert_eq!(ds_cmdq_flush(cmdq), 0);
        assert_eq!(ds_cmdq_deinit(cmdq), 0);

        // Immediate init -> deinit stress test (catches startup/shutdown race)
        for _ in 0..8 {
            assert_eq!(ds_cmdq_init(cmdq, 2), 0);
            assert_eq!(ds_cmdq_deinit(cmdq), 0);
        }
    }
}

#[test]
fn test_stm2_hierarchical_state_machine() {
    static HOOK_EVENTS: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn child_t0(sm: *mut StmStateMachine, _payload: *mut c_void) -> c_int {
        stm2_propagate_input(sm, 1);
        STM_SAME_STATE
    }
    unsafe extern "C" fn parent_t0(_sm: *mut StmStateMachine, _payload: *mut c_void) -> c_int {
        1
    }
    unsafe extern "C" fn parent_bad(_sm: *mut StmStateMachine, _payload: *mut c_void) -> c_int {
        99
    }
    unsafe extern "C" fn sm_entry(_sm: *mut StmStateMachine, _payload: *mut c_void) {}
    unsafe extern "C" fn sm_exit(_sm: *mut StmStateMachine, _payload: *mut c_void) {}
    unsafe extern "C" fn state_entry(_sm: *mut StmStateMachine, _prev: c_int, _payload: *mut c_void) {}
    unsafe extern "C" fn state_exit(_sm: *mut StmStateMachine, _next: c_int, _payload: *mut c_void) {}
    unsafe extern "C" fn dbg_hook(ev: u32, _sm: *mut StmStateMachine, _st: c_int, _p: *mut c_void) {
        HOOK_EVENTS.fetch_or(1u32 << ev, Ordering::SeqCst);
    }

    let c_s0_name = CString::new("CHILD_S0").unwrap();
    let p_s0_name = CString::new("PARENT_S0").unwrap();
    let p_s1_name = CString::new("PARENT_S1").unwrap();
    let ev0_name = CString::new("EV_GO").unwrap();
    let ev1_name = CString::new("EV_BAD").unwrap();
    let c_sm_name = CString::new("CHILD_SM").unwrap();
    let p_sm_name = CString::new("PARENT_SM").unwrap();

    let child_states = [StmStateMap {
        name: c_s0_name.as_ptr(),
        entry_fn: Some(state_entry),
        exit_fn: Some(state_exit),
        child_sm: ptr::null_mut(),
    }];
    let child_inputs = [StmInputMap {
        name: ev0_name.as_ptr(),
        input: 10,
        _pad: 0,
    }];
    let child_trans: [StmTransitionFn; 1] = [Some(child_t0)];
    let child_cd = StmConstData {
        num_instances: 1,
        num_states: 1,
        state_map_array: child_states.as_ptr(),
        num_inputs: 1,
        _pad0: 0,
        input_map_array: child_inputs.as_ptr(),
        transition_fn_array: child_trans.as_ptr(),
        entry_fn: Some(sm_entry),
        exit_fn: Some(sm_exit),
        error_fn: None,
        debug_hook_fn: Some(dbg_hook),
        initial_state: 0,
        _pad1: 0,
    };
    let child_pi = StmPerInstConstData {
        const_data: &child_cd,
        name: c_sm_name.as_ptr(),
        uid: 0x101,
        this_instance: 0,
    };
    let mut child_sm = StmStateMachine {
        pi_const_data: &child_pi,
        current_state: STM_DEACTIVATED_STATE,
        last_input_index: -1,
        last_calling_sm: ptr::null_mut(),
        propagate_input: 0,
        is_locked: 0,
        _pad0: [0; 6],
        user_data: ptr::null_mut(),
        debug_mask: 0,
        _pad1: 0,
    };

    let parent_states = [
        StmStateMap {
            name: p_s0_name.as_ptr(),
            entry_fn: Some(state_entry),
            exit_fn: Some(state_exit),
            child_sm: &mut child_sm,
        },
        StmStateMap {
            name: p_s1_name.as_ptr(),
            entry_fn: Some(state_entry),
            exit_fn: Some(state_exit),
            child_sm: ptr::null_mut(),
        },
    ];
    let parent_inputs = [
        StmInputMap { name: ev0_name.as_ptr(), input: 10, _pad: 0 },
        StmInputMap { name: ev1_name.as_ptr(), input: 11, _pad: 0 },
    ];
    let parent_trans: [StmTransitionFn; 4] = [
        Some(parent_t0), Some(parent_bad),
        None, Some(parent_bad),
    ];
    let parent_cd = StmConstData {
        num_instances: 1,
        num_states: 2,
        state_map_array: parent_states.as_ptr(),
        num_inputs: 2,
        _pad0: 0,
        input_map_array: parent_inputs.as_ptr(),
        transition_fn_array: parent_trans.as_ptr(),
        entry_fn: Some(sm_entry),
        exit_fn: Some(sm_exit),
        error_fn: None,
        debug_hook_fn: Some(dbg_hook),
        initial_state: 0,
        _pad1: 0,
    };
    let parent_pi = StmPerInstConstData {
        const_data: &parent_cd,
        name: p_sm_name.as_ptr(),
        uid: 0x202,
        this_instance: 0,
    };
    let mut parent_sm = StmStateMachine {
        pi_const_data: &parent_pi,
        current_state: STM_DEACTIVATED_STATE,
        last_input_index: -1,
        last_calling_sm: ptr::null_mut(),
        propagate_input: 0,
        is_locked: 0,
        _pad0: [0; 6],
        user_data: ptr::null_mut(),
        debug_mask: 0,
        _pad1: 0,
    };

    unsafe {
        assert_eq!(stm2_get_uid(&parent_sm), 0x202);
        assert_eq!(stm2_get_num_instances(&parent_sm), 1);
        assert_eq!(stm2_get_instance_num(&parent_sm), 0);
        assert_eq!(stm2_get_num_states(&parent_sm), 2);
        assert_eq!(stm2_get_instance(&mut parent_sm, 0), &mut parent_sm as *mut _);
        assert!(stm2_get_instance(&mut parent_sm, 1).is_null());
        assert_eq!(
            CStr::from_ptr(stm2_get_name(&parent_sm)).to_str().unwrap(),
            "PARENT_SM"
        );
        assert_eq!(
            CStr::from_ptr(stm2_get_state_name(&parent_sm, STM_SAME_STATE)).to_str().unwrap(),
            "DEACTIVATED"
        );
        assert_eq!(stm2_get_last_input(&parent_sm), -1);
        assert_eq!(
            CStr::from_ptr(stm2_get_last_input_name(&parent_sm)).to_str().unwrap(),
            "No Input Received"
        );

        // Inactive rejects input
        assert_eq!(
            stm2_process_input(ptr::null_mut(), &mut parent_sm, 10, ptr::null_mut()),
            STM_EINACTIVE
        );

        // Activate parent -> automatically activates child_sm in state 0
        assert_eq!(stm2_instance_activate(&mut parent_sm, 0, ptr::null_mut()), STM_SUCCESS);
        // Re-activating an already-active SM is an idempotent no-op returning STM_SUCCESS
        assert_eq!(stm2_activate(&mut parent_sm, ptr::null_mut()), STM_SUCCESS);
        assert_eq!(stm2_instance_activate(&mut parent_sm, 5, ptr::null_mut()), STM_ENOINSTANCE);
        assert_eq!(stm2_get_state(&parent_sm), 0);
        assert_eq!(stm2_get_state(&child_sm), 0);
        assert_eq!(stm2_get_child(&parent_sm, 0), &mut child_sm as *mut _);

        // Input 10 hits child_sm, propagates to parent_sm, transitions parent 0->1 and deactivates child!
        assert_eq!(
            stm2_instance_process_input(&mut parent_sm, &mut parent_sm, 0, 10, ptr::null_mut()),
            STM_SUCCESS
        );
        assert_eq!(stm2_get_state(&parent_sm), 1);
        assert_eq!(stm2_get_state(&child_sm), STM_DEACTIVATED_STATE);
        assert_eq!(stm2_get_last_input(&parent_sm), 10);
        assert_eq!(
            CStr::from_ptr(stm2_get_last_input_name(&parent_sm)).to_str().unwrap(),
            "EV_GO"
        );
        assert_eq!(stm2_get_last_calling_sm(&parent_sm), &mut parent_sm as *mut _);

        // Unhandled input in state 1 -> STM_ENOTPROCESSED
        assert_eq!(
            stm2_process_input(ptr::null_mut(), &mut parent_sm, 10, ptr::null_mut()),
            STM_ENOTPROCESSED
        );
        // Invalid next state -> STM_EINVALID_STATE
        assert_eq!(
            stm2_process_input(ptr::null_mut(), &mut parent_sm, 11, ptr::null_mut()),
            STM_EINVALID_STATE
        );

        stm2_set_debug_mask(&mut parent_sm, 0xCAFE);
        assert_eq!(stm2_get_debug_mask(&parent_sm), 0xCAFE);
        stm2_set_user_data(&mut parent_sm, 0x1234usize as *mut c_void);
        assert_eq!(stm2_get_user_data(&parent_sm), 0x1234usize as *mut c_void);

        assert_eq!(stm2_instance_deactivate(&mut parent_sm, 0, ptr::null_mut()), STM_SUCCESS);
        assert_eq!(stm2_get_state(&parent_sm), STM_DEACTIVATED_STATE);
        assert_eq!(stm2_deactivate(&mut parent_sm, ptr::null_mut()), STM_SUCCESS);

        // Verify all 6 debug hook event codes (0..=5) fired
        assert_eq!(HOOK_EVENTS.load(Ordering::SeqCst) & 0x3F, 0x3F);

        assert_eq!(
            CStr::from_ptr(stm2_get_error_string(STM_EBUSY)).to_str().unwrap(),
            "State Machine Busy"
        );
        assert_eq!(
            CStr::from_ptr(stm2_get_state_name(&parent_sm, 99)).to_str().unwrap(),
            "Invalid State"
        );
    }
}

#[test]
fn test_mac_neon_and_scalar_parity_plus_memset() {
    let valid_cases = [
        ("aa:bb:cc:dd:ee:ff", [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        ("AA:BB:CC:DD:EE:FF", [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        ("01-23-45-67-89-aB", [0x01, 0x23, 0x45, 0x67, 0x89, 0xab]),
        ("00:00:00:00:00:01", [0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
        ("f0:0d:be:ef:12:34", [0xf0, 0x0d, 0xbe, 0xef, 0x12, 0x34]),
    ];
    for &(s, expected) in &valid_cases {
        let cs = CString::new(s).unwrap();
        let mut mac = [0xFFu8; 6];
        assert_eq!(unsafe { ds_mac_addr_pton(cs.as_ptr(), mac.as_mut_ptr()) }, 1);
        assert_eq!(mac, expected);

        let raw17: &[u8; 17] = s.as_bytes().try_into().unwrap();
        assert_eq!(neon::mac_addr_pton_scalar(raw17), Some(expected));
        assert_eq!(neon::mac_addr_pton(raw17), Some(expected));

        let mut out_c = [0x55 as c_char; 18];
        unsafe { ds_mac_addr_ntop(mac.as_ptr(), out_c.as_mut_ptr()) };
        let formatted = unsafe { CStr::from_ptr(out_c.as_ptr()) }.to_str().unwrap();
        let expected_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            expected[0], expected[1], expected[2], expected[3], expected[4], expected[5]
        );
        assert_eq!(formatted, expected_str);

        let mut scalar_out = [0u8; 18];
        neon::mac_addr_ntop_scalar(&expected, &mut scalar_out);
        assert_eq!(&scalar_out[..17], expected_str.as_bytes());
        assert_eq!(scalar_out[17], 0);
    }

    // Invalid & all-zero MAC cases must return 0 and zero output buffer
    let invalid_cases = [
        "00:00:00:00:00:00",
        "00-00-00-00-00-00",
        "aa:bb:cc:dd:ee",
        "gg:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:fg",
        "aa.bb.cc.dd.ee.ff",
        "",
    ];
    for &s in &invalid_cases {
        let cs = CString::new(s).unwrap();
        let mut mac = [0x99u8; 6];
        assert_eq!(
            unsafe { ds_mac_addr_pton(cs.as_ptr(), mac.as_mut_ptr()) },
            0,
            "should reject {s:?}"
        );
        assert_eq!(mac, [0u8; 6]);
    }

    // ds_memset across all edge lengths (0..=257)
    for len in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 63, 64, 65, 128, 129, 257] {
        let mut a = vec![0xAAu8; len + 8];
        let mut b = vec![0xAAu8; len + 8];
        unsafe {
            neon::ds_memset(a.as_mut_ptr(), 0x5A, len);
            neon::ds_memset_scalar(b.as_mut_ptr(), 0x5A, len);
        }
        assert_eq!(a, b);
        assert!(a[..len].iter().all(|&x| x == 0x5A));
        assert!(a[len..].iter().all(|&x| x == 0xAA));
    }
}

#[test]
fn test_util_atoi_epid_time_bits_mem_log_exec() {
    // ds_atoi
    let check_atoi = |s: &str| {
        let c = CString::new(s).unwrap();
        unsafe { ds_atoi(c.as_ptr()) }
    };
    assert_eq!(unsafe { ds_atoi(ptr::null()) }, -1);
    assert_eq!(check_atoi("0"), 0);
    assert_eq!(check_atoi("  0"), 0);
    assert_eq!(check_atoi("42"), 42);
    assert_eq!(check_atoi("-17"), -17);
    assert_eq!(check_atoi("abc"), -1);
    assert_eq!(check_atoi(""), -1);

    // ds_get_epid
    let check_epid = |dev: &str| {
        let c = CString::new(dev).unwrap();
        let mut ep_type = 0;
        let mut epid = 0;
        unsafe { ds_get_epid(c.as_ptr(), &mut ep_type, &mut epid) };
        (ep_type, epid)
    };
    assert_eq!(check_epid("rmnet_mhi0"), (DATA_EP_TYPE_PCIE, 4));
    assert_eq!(check_epid("rmnet_ipa0"), (DATA_EP_TYPE_EMBEDDED, 1));
    assert_eq!(check_epid("rmnet0"), (DATA_EP_TYPE_BAM_DMUX, 0));
    assert_eq!(check_epid("wlan0"), (-1, -1));

    // ds_time_diff
    assert_eq!(
        ds_time_diff(
            Timespec { tv_sec: 10, tv_nsec: 200_000_000 },
            Timespec { tv_sec: 3, tv_nsec: 700_000_000 },
        ),
        Timespec { tv_sec: 6, tv_nsec: 500_000_000 }
    );
    assert_eq!(
        ds_time_diff(
            Timespec { tv_sec: 5, tv_nsec: 900 },
            Timespec { tv_sec: 5, tv_nsec: 100 },
        ),
        Timespec { tv_sec: 0, tv_nsec: 800 }
    );

    // Bitops & hex
    assert_eq!(ds_get_num_bits_set_count(0), 0);
    assert_eq!(ds_get_num_bits_set_count(0xFFFF_FFFF), 32);
    assert_eq!(ds_get_num_bits_set_count(0xA5A5_5A5A), 16);
    assert_eq!(ds_hex_to_dec(b'0' as c_char), 0);
    assert_eq!(ds_hex_to_dec(b'9' as c_char), 9);
    assert_eq!(ds_hex_to_dec(b'a' as c_char), 10);
    assert_eq!(ds_hex_to_dec(b'F' as c_char), 15);
    assert_eq!(ds_hex_to_dec(b'g' as c_char), -1);

    // Mem/Str
    unsafe {
        let s = CString::new("hello_yasvara").unwrap();
        let dup = ds_strdup(s.as_ptr());
        assert_eq!(CStr::from_ptr(dup).to_str().unwrap(), "hello_yasvara");
        ds_free(dup.cast());

        let ndup = ds_strndup(s.as_ptr(), 5);
        assert_eq!(CStr::from_ptr(ndup).to_str().unwrap(), "hello");
        ds_free(ndup.cast());

        let mut dst = [0u8; 4];
        let copied = ds_memscpy(dst.as_mut_ptr().cast(), 4, b"abcdef".as_ptr().cast(), 6);
        assert_eq!(copied, 4);
        assert_eq!(&dst, b"abcd");
    }

    // Kernel version & proc name
    unsafe {
        let mut kbuf = [0 as c_char; 64];
        assert_eq!(ds_get_kernel_version(kbuf.as_mut_ptr(), 64), 0);
        assert!(!CStr::from_ptr(kbuf.as_ptr()).to_bytes().is_empty());
        assert_eq!(ds_get_kernel_version(kbuf.as_mut_ptr(), 1), -1);

        let mut pbuf = [0 as c_char; 64];
        let pid = std::process::id() as c_int;
        assert_eq!(ds_get_proc_name(pid, pbuf.as_mut_ptr(), 64), 0);
        assert!(!CStr::from_ptr(pbuf.as_ptr()).to_bytes().is_empty());
    }

    // Logging mask
    unsafe {
        ptr::write_volatile(&raw mut sys::ds_log_mask, 1);
        let adb = CString::new("ADB").unwrap();
        let out = CString::new("stdout").unwrap();
        ds_log_set_mask(adb.as_ptr());
        ds_log_set_mask(out.as_ptr());
        assert_eq!(ptr::read_volatile(&raw const sys::ds_log_mask), 7);
    }

    // ds_system_call length mismatch vs match
    unsafe {
        let cmd = CString::new("true").unwrap();
        assert_eq!(ds_system_call(cmd.as_ptr(), 99), -1);
        assert_eq!(ds_system_call(cmd.as_ptr(), 4), 0);
    }

    // ds_exec allowlist & unknown command rejection (rc = 6)
    assert_eq!(
        resolve_allowed_command(b"iptables"),
        Some(&b"/system/bin/iptables-wrapper-1.0\0"[..])
    );
    assert_eq!(resolve_allowed_command(b"ip"), Some(&b"/system/bin/ip-wrapper-1.0\0"[..]));
    assert_eq!(resolve_allowed_command(b"sh"), None);
    unsafe {
        let bad = CString::new("sh -c id").unwrap();
        assert_eq!(ds_exec(bad.as_ptr(), ptr::null_mut(), 8), 6);
        assert_eq!(ds_exec(ptr::null(), ptr::null_mut(), 8), 1);
    }
}
