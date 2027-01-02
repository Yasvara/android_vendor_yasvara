// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Host verification tests for `yasvara_fastrpc`.

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::{c_char, c_void};
use core::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::default_listener::{
    build_launch_spec, listener1_close, listener1_open, listener1_register,
    LISTENER1_REGISTER_SCALAR, LISTENER1_SKEL_URI, RemoteTransportOps,
};
use crate::error::*;
use crate::ffi::{self, DspQueueBuffer};
use crate::ioctl::*;
use crate::listener::{
    apps_mem_skel_invoke, apps_remotectl_skel_invoke, apps_std_skel_invoke, mod_table_invoke,
    parse_mod_uri, AppsStdStat, HANDLE_APPS_MEM, HANDLE_APPS_REMOTECTL, HANDLE_APPS_STD,
};
use crate::rpcmem::{
    self, align_alloc_size, dma_heap_candidates, RPCMEM_DEFAULT_FLAGS, RPCMEM_HEAP_ID_CONTIG,
    RPCMEM_HEAP_ID_SECURE, RPCMEM_HEAP_ID_SYSTEM,
};
use crate::sandbox::{
    clear_test_sandbox_root, join_and_validate, normalize_abs_path, set_test_sandbox_root,
    validate_sandbox_path, DEFAULT_ADSP_LIBRARY_PATH,
};
use crate::sbuf::{
    pack_in_bufs, pack_out_bufs, pack_out_lens, unpack_in_bufs, unpack_out_bufs, unpack_out_lens,
    Sbuf,
};
use crate::scalars::*;
use crate::simd::{
    crc32_fastrpc_msb, crc32_ieee, crc32_ieee_scalar, crc32c, crc32c_scalar, fast_copy, fast_zero,
    find_delim_neon, find_delim_scalar, find_tag16_neon, find_tag16_scalar, EnvPathSplitter,
};
use crate::transport::{
    self, FastrpcAsyncDescriptor, RemoteRpcControlLatency, RemoteRpcControlUnsignedModule,
    RemoteRpcControlWakelock, RemoteRpcEffectiveDomainId, RemoteRpcGetDomain,
    RemoteRpcPdInitmemSize, RemoteRpcThreadParams, DSPRPC_CONTROL_UNSIGNED_MODULE,
    DSPRPC_GET_DOMAIN, FASTRPC_ASYNC_POLL, FASTRPC_GET_EFFECTIVE_DOMAIN_ID, FASTRPC_GET_URI,
    FASTRPC_PD_INITMEM_SIZE, FASTRPC_RESERVE_NEW_SESSION, FASTRPC_THREAD_PARAMS,
    REMOTE_MODE_PARALLEL, REMOTE_MODE_SERIAL,
};

// ============================================================================
// 1. Kernel Ioctl Numbers & Struct Layout Oracle Tests
// ============================================================================

#[test]
fn test_ioctl_numbers_match_sm8735_driver() {
    assert_eq!(FASTRPC_IOCTL_ALLOC_DMA_BUFF, 0xC010_5201);
    assert_eq!(FASTRPC_IOCTL_INVOKE, 0xC010_5203);
    assert_eq!(FASTRPC_IOCTL_INIT_ATTACH, 0x0000_5204);
    assert_eq!(FASTRPC_IOCTL_INIT_CREATE, 0xC018_5205);
    assert_eq!(FASTRPC_IOCTL_MMAP, 0xC020_5206);
    assert_eq!(FASTRPC_IOCTL_MUNMAP, 0xC010_5207);
    assert_eq!(FASTRPC_IOCTL_INIT_ATTACH_SNS, 0x0000_5208);
    assert_eq!(FASTRPC_IOCTL_INIT_CREATE_STATIC, 0xC010_5209);
    assert_eq!(FASTRPC_IOCTL_MEM_MAP, 0xC040_520A);
    assert_eq!(FASTRPC_IOCTL_MEM_UNMAP, 0xC030_520B);
    assert_eq!(FASTRPC_IOCTL_MULTIMODE_INVOKE, 0xC038_520C);
    assert_eq!(FASTRPC_IOCTL_GET_DSP_INFO, 0xC01C_520D);
    assert_eq!(DMA_HEAP_IOCTL_ALLOC, 0xC018_4800);
    assert_eq!(DMA_BUF_IOCTL_SYNC, 0x4008_6200);
}

#[test]
fn test_abi_sizes_parity() {
    let s = ffi::yasvara_fastrpc_abi_sizes();
    assert_eq!(s.remote_buf, 16);
    assert_eq!(s.remote_dma_handle, 8);
    assert_eq!(s.remote_arg, 16);
    assert_eq!(s.fastrpc_invoke, 16);
    assert_eq!(s.fastrpc_invoke_args, 24);
    assert_eq!(s.fastrpc_enhanced_invoke, 120);
    assert_eq!(s.fastrpc_init_create, 24);
    assert_eq!(s.fastrpc_init_create_static, 16);
    assert_eq!(s.fastrpc_req_mmap, 32);
    assert_eq!(s.fastrpc_req_munmap, 16);
    assert_eq!(s.fastrpc_mem_map, 64);
    assert_eq!(s.fastrpc_mem_unmap, 48);
    assert_eq!(s.fastrpc_multimode_invoke, 56);
    assert_eq!(s.fastrpc_capability, 28);
    assert_eq!(s.async_descriptor, 32);
    assert_eq!(s.dspqueue_buffer, 24);
    assert_eq!(ffi::control_struct_sizes(), [8, 12, 4, 4, 12, 8, 8, 24]);
}

// ============================================================================
// 2. Scalar Bit-Packing & Domain URI Parsing
// ============================================================================

#[test]
fn test_scalars_bit_packing() {
    let sc = remote_scalars_makex(3, 21, 5, 7, 2, 1);
    assert_eq!(remote_scalars_method_attr(sc), 3);
    assert_eq!(remote_scalars_method(sc), 21);
    assert_eq!(remote_scalars_inbufs(sc), 5);
    assert_eq!(remote_scalars_outbufs(sc), 7);
    assert_eq!(remote_scalars_inhandles(sc), 2);
    assert_eq!(remote_scalars_outhandles(sc), 1);
    assert_eq!(remote_scalars_length(sc), 15);

    // Verified `adsp_default_listener1_register` scalar `0x0200_0000`.
    assert_eq!(LISTENER1_REGISTER_SCALAR, 0x0200_0000);
    assert_eq!(remote_scalars_method(LISTENER1_REGISTER_SCALAR), 2);
    assert_eq!(remote_scalars_length(LISTENER1_REGISTER_SCALAR), 0);
}

#[test]
fn test_domain_uri_parsing() {
    assert_eq!(
        parse_domain_from_uri(b"file:///libfoo_skel.so?foo&_dom=adsp"),
        Some(ADSP_DOMAIN_ID)
    );
    assert_eq!(
        parse_domain_from_uri(b"file:///libfoo_skel.so?foo&_dom=cdsp"),
        Some(CDSP_DOMAIN_ID)
    );
    assert_eq!(
        parse_domain_from_uri(b"file:///libfoo_skel.so?foo&_dom=cdsp&_session=2"),
        Some(CDSP_DOMAIN_ID + (2 << 2))
    );
    assert_eq!(
        parse_domain_from_uri(b"file:///libfoo_skel.so?foo&_dom=cdsp1"),
        Some(CDSP1_DOMAIN_ID)
    );
    assert_eq!(
        parse_domain_from_uri(b"file:///libfoo_skel.so?foo&_dom=cdsp&_session=9"),
        None
    );
    assert_eq!(parse_domain_from_uri(b"file:///libfoo_skel.so"), None);

    assert_eq!(parse_standalone_domain(b"adsp"), Some(0));
    assert_eq!(parse_standalone_domain(b"mdsp"), Some(1));
    assert_eq!(parse_standalone_domain(b"sdsp"), Some(2));
    assert_eq!(parse_standalone_domain(b"cdsp"), Some(3));
    assert_eq!(parse_standalone_domain(b"cdsp1"), Some(4));
    assert_eq!(parse_standalone_domain(b"unknown"), None);
}

// ============================================================================
// 3. SIMD & CRC Parity Tests
// ============================================================================

#[test]
fn test_crc32_known_vectors_and_parity() {
    let vec_std = b"123456789";
    // Standard RFC 3720 CRC32C check value: 0xE3069283.
    assert_eq!(crc32c_scalar(0, vec_std), 0xE306_9283);
    assert_eq!(crc32c(0, vec_std), 0xE306_9283);

    // Standard IEEE 802.3 CRC32 check value: 0xCBF43926.
    assert_eq!(crc32_ieee_scalar(0, vec_std), 0xCBF4_3926);
    assert_eq!(crc32_ieee(0, vec_std), 0xCBF4_3926);

    // Test various lengths (0..=131) for SIMD/scalar parity and streaming init.
    for len in 0..=131usize {
        let data: Vec<u8> = (0..len).map(|i| ((i * 37) ^ 0x5A) as u8).collect();
        assert_eq!(crc32c(0, &data), crc32c_scalar(0, &data));
        assert_eq!(crc32_ieee(0, &data), crc32_ieee_scalar(0, &data));
        if len > 5 {
            let split = len / 2;
            let partial = crc32c(0, &data[..split]);
            assert_eq!(crc32c(partial, &data[split..]), crc32c(0, &data));
        }
    }

    // FastRPC MSB-first CRC32 (`0x04C11DB7`, init 0, no final XOR) determinism.
    let c1 = crc32_fastrpc_msb(vec_std);
    assert_ne!(c1, 0);
    assert_eq!(crc32_fastrpc_msb(&[]), 0);
}

#[test]
fn test_neon_delim_scanner_and_env_splitter() {
    let paths: Vec<&[u8]> = EnvPathSplitter::new(DEFAULT_ADSP_LIBRARY_PATH, b';', b':').collect();
    assert_eq!(
        paths,
        vec![
            &b"/odm/lib/rfsa/adsp"[..],
            &b"/vendor/lib/rfsa/adsp"[..],
            &b"/system/lib/rfsa/adsp"[..],
            &b"/system/vendor/lib/rfsa/adsp"[..],
            &b"/dsp"[..],
            &b"/vendor/lib64/rfs/dsp"[..],
            &b"/vendor/lib/rfsa/dsp"[..],
            &b"/vendor/dsp"[..],
        ]
    );

    // Parity check across every position from 0..64.
    for pos in 0..64usize {
        let mut buf = vec![b'a'; 64];
        buf[pos] = if pos % 2 == 0 { b';' } else { b':' };
        assert_eq!(
            find_delim_neon(&buf, b';', b':'),
            find_delim_scalar(&buf, b';', b':')
        );
        assert_eq!(find_delim_neon(&buf, b';', b':'), Some(pos));
    }
    let no_delim = [b'x'; 47];
    assert_eq!(find_delim_neon(&no_delim, b';', b':'), None);
}

#[test]
fn test_neon_tag16_and_copy_zero_parity() {
    let mut tags = [0xFFu8; 16];
    assert_eq!(find_tag16_neon(&tags, 0x42), None);
    for slot in 0..16 {
        tags.fill(0xFF);
        tags[slot] = 0x42;
        assert_eq!(find_tag16_neon(&tags, 0x42), Some(slot));
        assert_eq!(find_tag16_neon(&tags, 0x42), find_tag16_scalar(&tags, 0x42));
    }

    for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 259] {
        let src: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(13) as u8) ^ 0xA5).collect();
        let mut dst = vec![0xCCu8; len];
        fast_copy(&mut dst, &src);
        assert_eq!(dst, src);
        fast_zero(&mut dst);
        assert!(dst.iter().all(|&b| b == 0));
    }
}

// ============================================================================
// 4. Sbuf 8-byte Aligned Listener Wire Serialization Round-Trip
// ============================================================================

#[test]
fn test_sbuf_in_and_out_wire_roundtrip() {
    let mut in0 = [0x11u8, 0x22, 0x33, 0x44, 0x55];
    let mut in1 = [0xAAu8; 19];
    let mut out0_dst = [0u8; 7];
    let mut out1_dst = [0u8; 24];

    let mut caller_args = [
        RemoteArg {
            buf: RemoteBuf {
                pv: in0.as_mut_ptr().cast(),
                len: in0.len(),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: in1.as_mut_ptr().cast(),
                len: in1.len(),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: out0_dst.as_mut_ptr().cast(),
                len: out0_dst.len(),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: out1_dst.as_mut_ptr().cast(),
                len: out1_dst.len(),
            },
        },
    ];

    // Pass 1 (DSP side): pack in_bufs + out_lens.
    let mut sb_m = Sbuf::measuring();
    unsafe {
        pack_in_bufs(&mut sb_m, &caller_args[0..2]);
        pack_out_lens(&mut sb_m, &caller_args[2..4]);
    }
    let mut wire_in = vec![0u8; sb_m.needed()];
    let mut sb_w = Sbuf::new(0, wire_in.as_mut_ptr(), wire_in.len());
    unsafe {
        pack_in_bufs(&mut sb_w, &caller_args[0..2]);
        pack_out_lens(&mut sb_w, &caller_args[2..4]);
    }

    // Pass 2 (HLOS listener side): unpack in_bufs + out_lens, pack out_bufs.
    let mut hlos_args = [RemoteArg {
        buf: RemoteBuf {
            pv: ptr::null_mut(),
            len: 0,
        },
    }; 4];
    let mut sb_r = Sbuf::new(0, wire_in.as_mut_ptr(), wire_in.len());
    unpack_in_bufs(&mut sb_r, &mut hlos_args[0..2]);
    unpack_out_lens(&mut sb_r, &mut hlos_args[2..4]);

    unsafe {
        assert_eq!(hlos_args[0].buf.len, 5);
        assert_eq!(
            core::slice::from_raw_parts(hlos_args[0].buf.pv as *const u8, 5),
            &in0
        );
        assert_eq!(hlos_args[1].buf.len, 19);
        assert_eq!(
            core::slice::from_raw_parts(hlos_args[1].buf.pv as *const u8, 19),
            &in1
        );
        assert_eq!(hlos_args[2].buf.len, 7);
        assert_eq!(hlos_args[3].buf.len, 24);
    }

    let mut sb_om = Sbuf::measuring();
    pack_out_bufs(&mut sb_om, &mut hlos_args[2..4]);
    let mut wire_out = vec![0u8; sb_om.needed()];
    let mut sb_op = Sbuf::new(0, wire_out.as_mut_ptr(), wire_out.len());
    pack_out_bufs(&mut sb_op, &mut hlos_args[2..4]);

    // Simulate skeleton writing response payloads into the packed slots.
    unsafe {
        let s0 = core::slice::from_raw_parts_mut(hlos_args[2].buf.pv as *mut u8, 7);
        s0.copy_from_slice(b"YASVARA");
        let s1 = core::slice::from_raw_parts_mut(hlos_args[3].buf.pv as *mut u8, 24);
        s1.fill(0x5E);
    }

    // Pass 3 (DSP side): unpack out_bufs back into caller's buffers.
    let mut sb_u = Sbuf::new(0, wire_out.as_mut_ptr(), wire_out.len());
    let rc = unsafe { unpack_out_bufs(&mut sb_u, &mut caller_args[2..4]) };
    assert_eq!(rc, AEE_SUCCESS);
    assert_eq!(&out0_dst, b"YASVARA");
    assert!(out1_dst.iter().all(|&b| b == 0x5E));
}

// ============================================================================
// 5. Sandbox Path Traversal & Allowlist Enforcement
// ============================================================================

#[test]
fn test_sandbox_enforces_allowlist_and_blocks_traversal() {
    assert_eq!(
        validate_sandbox_path(b"/vendor/dsp/adsp/fastrpc_shell_0").unwrap(),
        b"/vendor/dsp/adsp/fastrpc_shell_0\0"
    );
    assert_eq!(
        validate_sandbox_path(b"/mnt/vendor/persist/sensors//registry/./sns_reg_version").unwrap(),
        b"/mnt/vendor/persist/sensors/registry/sns_reg_version\0"
    );
    assert_eq!(
        join_and_validate(b"/vendor/lib/rfsa/adsp", b"libfoo_skel.so").unwrap(),
        b"/vendor/lib/rfsa/adsp/libfoo_skel.so\0"
    );
    assert_eq!(
        validate_sandbox_path(b"/vendor/lib64/camera/aon_front_i_1.pb").unwrap(),
        b"/vendor/lib64/camera/aon_front_i_1.pb\0"
    );
    assert_eq!(
        join_and_validate(b"/dsp/adsp", b"./qsh_camera_model_fd_qqvga.so").unwrap(),
        b"/dsp/adsp/qsh_camera_model_fd_qqvga.so\0"
    );

    // Reject traversal, prefix spoofing, relative paths, sensitive paths, and NUL injection.
    assert_eq!(
        validate_sandbox_path(b"/vendor/dsp/../../etc/passwd"),
        Err(AEE_EPRIVLEVEL)
    );
    assert_eq!(
        validate_sandbox_path(b"/vendor/dsp_evil/payload.so"),
        Err(AEE_EPRIVLEVEL)
    );
    assert_eq!(
        validate_sandbox_path(b"/data/system/users/0/settings.xml"),
        Err(AEE_EPRIVLEVEL)
    );
    assert_eq!(
        validate_sandbox_path(b"relative/path.so"),
        Err(AEE_EPRIVLEVEL)
    );
    assert_eq!(
        normalize_abs_path(b"/vendor/dsp/a\0b"),
        Err(AEE_EBADPARM)
    );
}

// ============================================================================
// 6. Reverse-RPC End-to-End Dispatch: `apps_remotectl`, `apps_std`, `apps_mem`
// ============================================================================

#[test]
fn test_apps_remotectl_open_and_close() {
    let mut name = b"file:///libapps_std_skel.so?apps_std_skel_handle_invoke&_modver=1.0\0".to_vec();
    let mut dlerr = [0u8; 64];
    let mut prim_in = [name.len() as u32, dlerr.len() as u32];
    let mut prim_out = [0u32; 2];

    let mut pra = [
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_in.as_mut_ptr().cast(),
                len: 8,
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: name.as_mut_ptr().cast(),
                len: name.len(),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_out.as_mut_ptr().cast(),
                len: 8,
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: dlerr.as_mut_ptr().cast(),
                len: dlerr.len(),
            },
        },
    ];
    let rc = unsafe { mod_table_invoke(HANDLE_APPS_REMOTECTL, remote_scalars_make(0, 2, 2), pra.as_mut_ptr()) };
    assert_eq!(rc, AEE_SUCCESS);
    assert_eq!(prim_out[1], AEE_SUCCESS as u32);
    let opened_h = prim_out[0];
    assert!(opened_h >= 0x100);

    // Close the opened module handle via mid=1.
    let mut close_in = [opened_h, dlerr.len() as u32];
    let mut close_out = [0u32; 1];
    let mut pra_c = [
        RemoteArg {
            buf: RemoteBuf {
                pv: close_in.as_mut_ptr().cast(),
                len: 8,
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: close_out.as_mut_ptr().cast(),
                len: 4,
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: dlerr.as_mut_ptr().cast(),
                len: dlerr.len(),
            },
        },
    ];
    let rc2 = unsafe { apps_remotectl_skel_invoke(remote_scalars_make(1, 1, 2), pra_c.as_mut_ptr()) };
    assert_eq!(rc2, AEE_SUCCESS);
    assert_eq!(close_out[0], AEE_SUCCESS as u32);

    // Also verify dynamic skel URI parsing (`sns_registry` & `file:///...`).
    let p_plain = parse_mod_uri(b"sns_registry").unwrap();
    assert_eq!(p_plain.lib_name, b"libsns_registry_skel.so\0");
    assert_eq!(p_plain.sym_name, b"sns_registry_skel_invoke\0");
    assert!(!p_plain.is_modver_1_0);

    let p_uri = parse_mod_uri(b"file:///libsns_registry_skel.so?sns_registry_skel_invoke").unwrap();
    assert_eq!(p_uri.lib_name, b"libsns_registry_skel.so\0");
    assert_eq!(p_uri.sym_name, b"sns_registry_skel_invoke\0");
    assert!(!p_uri.is_modver_1_0);

    let p_v1 = parse_mod_uri(b"file:///libfoo_skel.so?foo_skel_handle_invoke&_modver=1.0").unwrap();
    assert_eq!(p_v1.lib_name, b"libfoo_skel.so\0");
    assert_eq!(p_v1.sym_name, b"foo_skel_handle_invoke\0");
    assert!(p_v1.is_modver_1_0);
}

#[test]
fn test_apps_std_full_filesystem_and_env_wire_flow() {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_root = std::env::temp_dir().join(format!(
        "yasvara_fastrpc_test_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).expect("create temp sandbox dir");
    let root_bytes = tmp_root.to_str().unwrap().as_bytes().to_vec();
    set_test_sandbox_root(&root_bytes);

    let file_path = format!("{}/sensor_reg.bin\0", tmp_root.to_str().unwrap()).into_bytes();
    let mut mode_wb = b"wb+\0".to_vec();
    let mut prim_in = [file_path.len() as u32, mode_wb.len() as u32];
    let mut prim_out = [0u32; 1];
    let mut file_path_mut = file_path.clone();

    // 1. fopen(file_path, "wb+") -> sin
    let mut pra_open = [
        RemoteArg { buf: RemoteBuf { pv: prim_in.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: file_path_mut.as_mut_ptr().cast(), len: file_path_mut.len() } },
        RemoteArg { buf: RemoteBuf { pv: mode_wb.as_mut_ptr().cast(), len: mode_wb.len() } },
        RemoteArg { buf: RemoteBuf { pv: prim_out.as_mut_ptr().cast(), len: 4 } },
    ];
    assert_eq!(
        unsafe { mod_table_invoke(HANDLE_APPS_STD, remote_scalars_make(0, 3, 1), pra_open.as_mut_ptr()) },
        AEE_SUCCESS
    );
    let sin = prim_out[0] as i32;
    assert!(sin > 0);

    // 2. fwrite(sin, "hello\nworld", 11)
    let mut payload = b"hello\nworld".to_vec();
    let mut wr_in = [sin as u32, payload.len() as u32];
    let mut wr_out = [0u32; 2];
    let mut pra_wr = [
        RemoteArg { buf: RemoteBuf { pv: wr_in.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: payload.as_mut_ptr().cast(), len: payload.len() } },
        RemoteArg { buf: RemoteBuf { pv: wr_out.as_mut_ptr().cast(), len: 8 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(5, 2, 1), pra_wr.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert_eq!(wr_out[0], 11);

    // 3. ftell(sin) == 11, flen(sin) == 11, rewind(sin), fseek, fread
    let mut tel_in = [sin as u32];
    let mut tel_out = [0u32; 1];
    let mut pra_tel = [
        RemoteArg { buf: RemoteBuf { pv: tel_in.as_mut_ptr().cast(), len: 4 } },
        RemoteArg { buf: RemoteBuf { pv: tel_out.as_mut_ptr().cast(), len: 4 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(8, 1, 1), pra_tel.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert_eq!(tel_out[0], 11);

    let mut flen_out = [0u64; 1];
    let mut pra_flen = [
        RemoteArg { buf: RemoteBuf { pv: tel_in.as_mut_ptr().cast(), len: 4 } },
        RemoteArg { buf: RemoteBuf { pv: flen_out.as_mut_ptr().cast(), len: 8 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(10, 1, 1), pra_flen.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert_eq!(flen_out[0], 11);

    // rewind (mid=11)
    let mut pra_rew = [RemoteArg { buf: RemoteBuf { pv: tel_in.as_mut_ptr().cast(), len: 4 } }];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(11, 1, 0), pra_rew.as_mut_ptr()) },
        AEE_SUCCESS
    );

    // fgets (mid=20) reads "hello\n"
    let mut line_buf = [0u8; 32];
    let mut fg_in = [sin as u32, line_buf.len() as u32];
    let mut fg_out = [0u32; 1];
    let mut pra_fg = [
        RemoteArg { buf: RemoteBuf { pv: fg_in.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: fg_out.as_mut_ptr().cast(), len: 4 } },
        RemoteArg { buf: RemoteBuf { pv: line_buf.as_mut_ptr().cast(), len: line_buf.len() } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(20, 1, 2), pra_fg.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert_eq!(&line_buf[..7], b"hello\n\0");

    // fread (mid=4) reads remaining "world"
    let mut rd_buf = [0u8; 16];
    let mut rd_in = [sin as u32, rd_buf.len() as u32];
    let mut rd_out = [0u32; 2];
    let mut pra_rd = [
        RemoteArg { buf: RemoteBuf { pv: rd_in.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: rd_out.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: rd_buf.as_mut_ptr().cast(), len: rd_buf.len() } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(4, 1, 2), pra_rd.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert_eq!(rd_out[0], 5);
    assert_eq!(rd_out[1], 1); // hit EOF
    assert_eq!(&rd_buf[..5], b"world");

    // 4. Extended mid=32 ftrunc(sin, 5) + extended mid=31 stat(file_path)
    let mut tr_in = [32u32, sin as u32, 5u32];
    let mut pra_tr = [RemoteArg { buf: RemoteBuf { pv: tr_in.as_mut_ptr().cast(), len: 12 } }];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(31, 1, 0), pra_tr.as_mut_ptr()) },
        AEE_SUCCESS
    );

    let mut st_in = [31u32, file_path_mut.len() as u32];
    let mut st_out = AppsStdStat::default();
    let mut pra_st = [
        RemoteArg { buf: RemoteBuf { pv: st_in.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: file_path_mut.as_mut_ptr().cast(), len: file_path_mut.len() } },
        RemoteArg { buf: RemoteBuf { pv: (&mut st_out as *mut AppsStdStat).cast(), len: 96 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(31, 2, 1), pra_st.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert_eq!(st_out.size, 5);

    // 5. fclose(sin) (mid=3)
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(3, 1, 0), pra_rew.as_mut_ptr()) },
        AEE_SUCCESS
    );

    // 6. Extended mid=34 fopen_fd + mid=35 fclose_fd (returns (dma_fd, file_len=5))
    let mut mode_r = b"r\0".to_vec();
    let mut fd_in = [34u32, file_path_mut.len() as u32, mode_r.len() as u32];
    let mut fd_out = [0i32; 2];
    let mut pra_fd = [
        RemoteArg { buf: RemoteBuf { pv: fd_in.as_mut_ptr().cast(), len: 12 } },
        RemoteArg { buf: RemoteBuf { pv: file_path_mut.as_mut_ptr().cast(), len: file_path_mut.len() } },
        RemoteArg { buf: RemoteBuf { pv: mode_r.as_mut_ptr().cast(), len: mode_r.len() } },
        RemoteArg { buf: RemoteBuf { pv: fd_out.as_mut_ptr().cast(), len: 8 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(31, 3, 1), pra_fd.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert!(fd_out[0] >= 1000 && fd_out[1] == 5);

    let mut fdc_in = [35u32, fd_out[0] as u32];
    let mut pra_fdc = [RemoteArg { buf: RemoteBuf { pv: fdc_in.as_mut_ptr().cast(), len: 8 } }];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(31, 1, 0), pra_fdc.as_mut_ptr()) },
        AEE_SUCCESS
    );

    // 6b. Extended mid=36 fopen_with_env_fd resolves `<dir>/adsp/<name>` too!
    let adsp_sub = tmp_root.join("adsp");
    std::fs::create_dir_all(&adsp_sub).expect("create adsp subdir");
    std::fs::write(adsp_sub.join("dsp_mod.so"), b"0123456789").expect("write dsp_mod.so");
    std::env::set_var("YASVARA_TEST_DSP_PATH", tmp_root.to_str().unwrap());
    let mut test_env = b"YASVARA_TEST_DSP_PATH\0".to_vec();
    let mut test_delim = b";\0".to_vec();
    let mut rel_name = b"./dsp_mod.so\0".to_vec();
    let mut efd_in = [
        36u32,
        test_env.len() as u32,
        test_delim.len() as u32,
        rel_name.len() as u32,
        mode_r.len() as u32,
    ];
    let mut efd_out = [0i32; 2];
    let mut pra_efd = [
        RemoteArg { buf: RemoteBuf { pv: efd_in.as_mut_ptr().cast(), len: 20 } },
        RemoteArg { buf: RemoteBuf { pv: test_env.as_mut_ptr().cast(), len: test_env.len() } },
        RemoteArg { buf: RemoteBuf { pv: test_delim.as_mut_ptr().cast(), len: test_delim.len() } },
        RemoteArg { buf: RemoteBuf { pv: rel_name.as_mut_ptr().cast(), len: rel_name.len() } },
        RemoteArg { buf: RemoteBuf { pv: mode_r.as_mut_ptr().cast(), len: mode_r.len() } },
        RemoteArg { buf: RemoteBuf { pv: efd_out.as_mut_ptr().cast(), len: 8 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(31, 5, 1), pra_efd.as_mut_ptr()) },
        AEE_SUCCESS
    );
    assert!(efd_out[0] >= 1000 && efd_out[1] == 10);
    let mut efdc_in = [35u32, efd_out[0] as u32];
    let mut pra_efdc = [RemoteArg { buf: RemoteBuf { pv: efdc_in.as_mut_ptr().cast(), len: 8 } }];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(31, 1, 0), pra_efdc.as_mut_ptr()) },
        AEE_SUCCESS
    );

    // 7. opendir / readdir / closedir (mids 26, 28, 27)
    let mut dir_path = format!("{}\0", tmp_root.to_str().unwrap()).into_bytes();
    let mut od_in = [dir_path.len() as u32];
    let mut od_out = [0u64; 1];
    let mut pra_od = [
        RemoteArg { buf: RemoteBuf { pv: od_in.as_mut_ptr().cast(), len: 4 } },
        RemoteArg { buf: RemoteBuf { pv: dir_path.as_mut_ptr().cast(), len: dir_path.len() } },
        RemoteArg { buf: RemoteBuf { pv: od_out.as_mut_ptr().cast(), len: 8 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(26, 2, 1), pra_od.as_mut_ptr()) },
        AEE_SUCCESS
    );
    let dh = od_out[0];
    assert!(dh > 0);

    let mut found_file = false;
    loop {
        let mut rd_dir_in = [dh];
        let mut rd_dir_out = [0u8; 264];
        let mut pra_rdd = [
            RemoteArg { buf: RemoteBuf { pv: rd_dir_in.as_mut_ptr().cast(), len: 8 } },
            RemoteArg { buf: RemoteBuf { pv: rd_dir_out.as_mut_ptr().cast(), len: 264 } },
        ];
        assert_eq!(
            unsafe { apps_std_skel_invoke(remote_scalars_make(28, 1, 1), pra_rdd.as_mut_ptr()) },
            AEE_SUCCESS
        );
        let beof = u32::from_le_bytes(rd_dir_out[260..264].try_into().unwrap());
        if beof != 0 {
            break;
        }
        let name_end = rd_dir_out[4..259].iter().position(|&b| b == 0).unwrap_or(0);
        if &rd_dir_out[4..4 + name_end] == b"sensor_reg.bin" {
            found_file = true;
        }
    }
    assert!(found_file);

    let mut cd_in = [dh];
    let mut pra_cd = [RemoteArg { buf: RemoteBuf { pv: cd_in.as_mut_ptr().cast(), len: 8 } }];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(27, 1, 0), pra_cd.as_mut_ptr()) },
        AEE_SUCCESS
    );

    // 8. Sandbox rejection via `apps_std_fopen("/etc/passwd", "r")`.
    let mut evil = b"/etc/passwd\0".to_vec();
    let mut evil_in = [evil.len() as u32, mode_r.len() as u32];
    let mut evil_out = [0u32; 1];
    let mut pra_evil = [
        RemoteArg { buf: RemoteBuf { pv: evil_in.as_mut_ptr().cast(), len: 8 } },
        RemoteArg { buf: RemoteBuf { pv: evil.as_mut_ptr().cast(), len: evil.len() } },
        RemoteArg { buf: RemoteBuf { pv: mode_r.as_mut_ptr().cast(), len: mode_r.len() } },
        RemoteArg { buf: RemoteBuf { pv: evil_out.as_mut_ptr().cast(), len: 4 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(0, 3, 1), pra_evil.as_mut_ptr()) },
        AEE_EPRIVLEVEL
    );

    // 9. `get_search_paths_with_env` (mid=21) filters existing directories.
    let mut env_name = b"YASVARA_TEST_DSP_PATH\0".to_vec();
    let mut delim = b";\0".to_vec();
    let mut p_lens = [64u32; 4];
    let mut p_in = [env_name.len() as u32, delim.len() as u32, 4u32];
    let mut p_out = [0u8; 6];
    let mut p_bufs = [[0u8; 64]; 4];
    let mut pra_sp = [
        RemoteArg { buf: RemoteBuf { pv: p_in.as_mut_ptr().cast(), len: 12 } },
        RemoteArg { buf: RemoteBuf { pv: env_name.as_mut_ptr().cast(), len: env_name.len() } },
        RemoteArg { buf: RemoteBuf { pv: delim.as_mut_ptr().cast(), len: delim.len() } },
        RemoteArg { buf: RemoteBuf { pv: p_lens.as_mut_ptr().cast(), len: 16 } },
        RemoteArg { buf: RemoteBuf { pv: p_out.as_mut_ptr().cast(), len: 6 } },
        RemoteArg { buf: RemoteBuf { pv: p_bufs[0].as_mut_ptr().cast(), len: 64 } },
        RemoteArg { buf: RemoteBuf { pv: p_bufs[1].as_mut_ptr().cast(), len: 64 } },
        RemoteArg { buf: RemoteBuf { pv: p_bufs[2].as_mut_ptr().cast(), len: 64 } },
        RemoteArg { buf: RemoteBuf { pv: p_bufs[3].as_mut_ptr().cast(), len: 64 } },
    ];
    assert_eq!(
        unsafe { apps_std_skel_invoke(remote_scalars_make(21, 4, 5), pra_sp.as_mut_ptr()) },
        AEE_SUCCESS
    );
    let num_paths = u32::from_le_bytes(p_out[0..4].try_into().unwrap());
    let max_path_len = u16::from_le_bytes(p_out[4..6].try_into().unwrap());
    assert!(num_paths >= 1);
    assert!(max_path_len > 0);

    clear_test_sandbox_root();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn test_apps_mem_validation() {
    // Reject zero-length `request_map64` (mid=2) cleanly.
    let mut prim_in = [0u8; 32];
    let mut prim_out = [0u8; 16];
    let mut pra = [
        RemoteArg { buf: RemoteBuf { pv: prim_in.as_mut_ptr().cast(), len: 32 } },
        RemoteArg { buf: RemoteBuf { pv: prim_out.as_mut_ptr().cast(), len: 16 } },
    ];
    assert_eq!(
        unsafe { mod_table_invoke(HANDLE_APPS_MEM, remote_scalars_make(2, 1, 1), pra.as_mut_ptr()) },
        AEE_EBADSIZE
    );
    // Reject invalid fd on `dma_handle_map` (mid=6).
    let mut dma_in = [0u32, 0, 4096];
    let mut pra_dma = [RemoteArg { buf: RemoteBuf { pv: dma_in.as_mut_ptr().cast(), len: 12 } }];
    assert_eq!(
        unsafe { apps_mem_skel_invoke(remote_scalars_make(6, 1, 0), pra_dma.as_mut_ptr()) },
        AEE_EBADPARM
    );
    // Unsupported method ID.
    assert_eq!(
        unsafe { apps_mem_skel_invoke(remote_scalars_make(15, 0, 0), ptr::null_mut()) },
        AEE_EUNSUPPORTED
    );
}

// ============================================================================
// 7. Rpcmem Tracking Table & Heap Candidate Tests
// ============================================================================

#[test]
fn test_rpcmem_table_and_heap_mapping() {
    assert_eq!(align_alloc_size(0), None);
    assert_eq!(align_alloc_size(1), Some(4096));
    assert_eq!(align_alloc_size(4096), Some(4096));
    assert_eq!(align_alloc_size(4097), Some(8192));

    assert_eq!(
        dma_heap_candidates(RPCMEM_HEAP_ID_SYSTEM)[0],
        b"/dev/dma_heap/system\0"
    );
    assert_eq!(
        dma_heap_candidates(RPCMEM_HEAP_ID_CONTIG)[0],
        b"/dev/dma_heap/qcom,cma-secure-cdsp\0"
    );
    assert_eq!(
        dma_heap_candidates(RPCMEM_HEAP_ID_SECURE)[0],
        b"/dev/dma_heap/qcom,secure-non-pixel\0"
    );

    rpcmem::rpcmem_init();
    let base: usize = 0x7000_1000;
    rpcmem::rpcmem_register_test_entry(base, 8192, 77, RPCMEM_DEFAULT_FLAGS);
    assert_eq!(rpcmem::rpcmem_to_fd(base as *mut c_void), 77);
    // Sub-range lookup for zero-copy `remote_handle_invoke`.
    let hit = rpcmem::rpcmem_find_containing(base + 512, 1024).unwrap();
    assert_eq!(hit.fd, 77);
    assert!(rpcmem::rpcmem_find_containing(base + 8192, 64).is_none());

    rpcmem::rpcmem_free(base as *mut c_void);
    assert_eq!(rpcmem::rpcmem_to_fd(base as *mut c_void), -1);
    rpcmem::rpcmem_deinit();
}

// ============================================================================
// 8. Session Control, Handle Control, Buffer Registration, and FFI Null Safety
// ============================================================================

#[test]
fn test_session_control_and_handle_control() {
    let mut tp = RemoteRpcThreadParams {
        domain: CDSP_DOMAIN_ID,
        prio: 120,
        stack_size: 65536,
    };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_session_control(
                FASTRPC_THREAD_PARAMS,
                (&mut tp as *mut RemoteRpcThreadParams).cast(),
                core::mem::size_of::<RemoteRpcThreadParams>() as u32,
            )
        },
        AEE_SUCCESS
    );

    let mut um = RemoteRpcControlUnsignedModule {
        domain: CDSP_DOMAIN_ID,
        enable: 1,
    };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_session_control(
                DSPRPC_CONTROL_UNSIGNED_MODULE,
                (&mut um as *mut RemoteRpcControlUnsignedModule).cast(),
                core::mem::size_of::<RemoteRpcControlUnsignedModule>() as u32,
            )
        },
        AEE_SUCCESS
    );

    let mut initmem = RemoteRpcPdInitmemSize {
        domain: CDSP_DOMAIN_ID,
        size: 0x0040_0000,
    };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_session_control(
                FASTRPC_PD_INITMEM_SIZE,
                (&mut initmem as *mut RemoteRpcPdInitmemSize).cast(),
                core::mem::size_of::<RemoteRpcPdInitmemSize>() as u32,
            )
        },
        AEE_SUCCESS
    );

    assert_eq!(
        unsafe { ffi::yasvara_remote_set_mode(CDSP_DOMAIN_ID, REMOTE_MODE_SERIAL) },
        AEE_SUCCESS
    );
    assert_eq!(
        unsafe { ffi::yasvara_remote_set_mode(CDSP_DOMAIN_ID, 99) },
        AEE_EINVALIDMODE
    );
    let snap = transport::get_domain_config_snapshot(CDSP_DOMAIN_ID);
    assert_eq!(snap, (true, 120, 65536, 0x0040_0000, REMOTE_MODE_SERIAL));
    assert_eq!(
        unsafe { ffi::yasvara_remote_set_mode(CDSP_DOMAIN_ID, REMOTE_MODE_PARALLEL) },
        AEE_SUCCESS
    );

    // Effective domain ID calculation (`domain + (session << 2)`).
    let mut eff = RemoteRpcEffectiveDomainId {
        domain_id: CDSP_DOMAIN_ID,
        session_id: 2,
        effective_domain_id: 0,
        reserved: [0; 3],
    };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_session_control(
                FASTRPC_GET_EFFECTIVE_DOMAIN_ID,
                (&mut eff as *mut RemoteRpcEffectiveDomainId).cast(),
                core::mem::size_of::<RemoteRpcEffectiveDomainId>() as u32,
            )
        },
        AEE_SUCCESS
    );
    assert_eq!(eff.effective_domain_id, 11);

    // Reserve new session + build URI (`FASTRPC_GET_URI`).
    let mut reserve_buf = [0i32; 10];
    reserve_buf[0] = CDSP_DOMAIN_ID;
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_session_control(
                FASTRPC_RESERVE_NEW_SESSION,
                reserve_buf.as_mut_ptr().cast(),
                40,
            )
        },
        AEE_SUCCESS
    );
    assert!(reserve_buf[1] >= 1 && reserve_buf[2] == CDSP_DOMAIN_ID + (reserve_buf[1] << 2));

    let mod_uri = b"file:///libqnn_skel.so?qnn\0";
    let mut out_uri = [0u8; 96];
    #[repr(C)]
    struct GetUriReq {
        domain_id: i32,
        session_id: i32,
        module_uri: *const c_char,
        uri: *mut c_char,
        uri_len: u32,
        _pad: [u32; 5],
    }
    let mut guri = GetUriReq {
        domain_id: CDSP_DOMAIN_ID,
        session_id: 1,
        module_uri: mod_uri.as_ptr().cast(),
        uri: out_uri.as_mut_ptr().cast(),
        uri_len: out_uri.len() as u32,
        _pad: [0; 5],
    };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_session_control(
                FASTRPC_GET_URI,
                (&mut guri as *mut GetUriReq).cast(),
                48,
            )
        },
        AEE_SUCCESS
    );
    let uri_len = out_uri.iter().position(|&b| b == 0).unwrap();
    assert_eq!(&out_uri[..uri_len], b"file:///libqnn_skel.so?qnn&_dom=cdsp&_session=1");

    // `DSPRPC_GET_DOMAIN` via `remote_handle_control`.
    let mut gd = RemoteRpcGetDomain { domain: -1 };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_handle_control(
                CDSP_DOMAIN_ID,
                DSPRPC_GET_DOMAIN,
                (&mut gd as *mut RemoteRpcGetDomain).cast(),
                4,
            )
        },
        AEE_SUCCESS
    );
    assert_eq!(gd.domain, CDSP_DOMAIN_ID);

    // Wrong size rejection for latency/wakelock control.
    let mut bad_lat = RemoteRpcControlLatency::default();
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_handle_control(
                ADSP_DOMAIN_ID,
                1,
                (&mut bad_lat as *mut RemoteRpcControlLatency).cast(),
                4,
            )
        },
        AEE_EBADPARM
    );
    let mut wl = RemoteRpcControlWakelock { enable: 1 };
    assert_eq!(
        unsafe {
            ffi::yasvara_remote_handle_control(
                ADSP_DOMAIN_ID,
                3,
                (&mut wl as *mut RemoteRpcControlWakelock).cast(),
                2,
            )
        },
        AEE_EBADPARM
    );
}

#[test]
fn test_registered_buf_and_ffi_null_safety() {
    let mut dummy = [0u8; 256];
    let p = dummy.as_mut_ptr().cast();
    unsafe {
        ffi::yasvara_remote_register_buf_attr2(p, 256, 42, FASTRPC_ATTR_COHERENT as i32);
    }
    assert_eq!(
        transport::lookup_registered_buf(p as usize + 16, 64),
        (42, FASTRPC_ATTR_COHERENT)
    );
    unsafe {
        ffi::yasvara_remote_register_buf_attr2(p, 256, -1, 0);
    }
    assert_eq!(transport::lookup_registered_buf(p as usize, 64), (-1, 0));

    // Null pointer & invalid argument checks across FFI surface.
    unsafe {
        let mut h32: RemoteHandle = 0;
        let mut h64: RemoteHandle64 = 0;
        assert_eq!(ffi::yasvara_remote_handle_open(0, ptr::null(), &mut h32), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_remote_handle64_open(0, ptr::null(), &mut h64), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_remote_handle_close(0, INVALID_HANDLE32), AEE_EBADHANDLE);
        assert_eq!(ffi::yasvara_remote_handle64_close(INVALID_HANDLE64), AEE_EBADHANDLE);
        assert_eq!(ffi::yasvara_remote_mmap(0, 1, 0, 0, 4096, ptr::null_mut()), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_remote_mmap64(0, 1, 0, 0, 4096, ptr::null_mut()), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_fastrpc_mmap(0, -1, ptr::null_mut(), 0, 4096, 2), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_fastrpc_mmap(0, 3, ptr::null_mut(), 16, 4096, 2), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_fastrpc_munmap(0, -1, ptr::null_mut(), 4096), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_remote_mem_map(0, 3, 0, 0, 4096, ptr::null_mut()), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_remote_mem_unmap(0, 0, 4096), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_remote_register_dma_handle_attr(-1, 4096, 0), AEE_EBADFD);
        assert_eq!(ffi::yasvara_fastrpc_async_get_status(0, 0, ptr::null_mut()), AEE_EBADPARM);
        assert_eq!(ffi::yasvara_fastrpc_release_async_job(0), AEE_EBADPARM);

        let mut desc = FastrpcAsyncDescriptor {
            async_type: FASTRPC_ASYNC_POLL,
            _pad0: 0,
            jobid: 0,
            cb_fn: None,
            cb_ctx: ptr::null_mut(),
        };
        assert_eq!(
            ffi::yasvara_remote_handle_invoke_async(0, INVALID_HANDLE32, &mut desc, 0, ptr::null_mut()),
            AEE_EBADHANDLE
        );
        let mut q: ffi::DspQueueT = ptr::null_mut();
        assert_eq!(
            ffi::yasvara_dspqueue_create(0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut q),
            AEE_EUNSUPPORTEDAPI
        );
        let b = DspQueueBuffer::default();
        assert_eq!(ffi::yasvara_dspqueue_write_noblock(ptr::null_mut(), 0, 1, &b, 0, ptr::null()), AEE_EBADPARM);
    }
}

// ============================================================================
// 9. `default_listener` Launch Spec & ABI Forwarding Tests
// ============================================================================

struct MockTransport {
    opened_uris: crate::sys::Mutex<Vec<Vec<u8>>>,
    invoked_scalars: crate::sys::Mutex<Vec<u32>>,
    closed_handles: crate::sys::Mutex<Vec<RemoteHandle64>>,
}

impl MockTransport {
    const fn new() -> Self {
        Self {
            opened_uris: crate::sys::Mutex::new(Vec::new()),
            invoked_scalars: crate::sys::Mutex::new(Vec::new()),
            closed_handles: crate::sys::Mutex::new(Vec::new()),
        }
    }
}

impl RemoteTransportOps for MockTransport {
    unsafe fn handle_open(&self, name: *const c_char, ph: *mut RemoteHandle) -> i32 {
        if let Some(s) = crate::sys::cstr_slice(name, 512) {
            self.opened_uris.lock().push(s.to_vec());
        }
        *ph = 5;
        AEE_SUCCESS
    }
    unsafe fn handle_invoke(&self, _h: RemoteHandle, sc: u32, _pra: *mut RemoteArg) -> i32 {
        self.invoked_scalars.lock().push(sc);
        AEE_SUCCESS
    }
    unsafe fn handle_close(&self, _h: RemoteHandle) -> i32 {
        AEE_SUCCESS
    }
    unsafe fn handle64_open(&self, name: *const c_char, ph: *mut RemoteHandle64) -> i32 {
        if let Some(s) = crate::sys::cstr_slice(name, 512) {
            self.opened_uris.lock().push(s.to_vec());
        }
        *ph = 0x1000_0001;
        AEE_SUCCESS
    }
    unsafe fn handle64_invoke(&self, _h: RemoteHandle64, sc: u32, _pra: *mut RemoteArg) -> i32 {
        self.invoked_scalars.lock().push(sc);
        AEE_SUCCESS
    }
    unsafe fn handle64_close(&self, h: RemoteHandle64) -> i32 {
        self.closed_handles.lock().push(h);
        AEE_SUCCESS
    }
}

#[test]
fn test_default_listener_launch_specs_and_listener1_abi() {
    // 1. `adsprpcd rootpd adsp`
    let spec_root = build_launch_spec(&[b"adsprpcd", b"rootpd", b"adsp"], ADSP_DOMAIN_ID).unwrap();
    assert_eq!(spec_root.domain, ADSP_DOMAIN_ID);
    assert_eq!(spec_root.attach_uri, b"'\":;./\\attachguestos&_dom=adsp\0");
    assert!(spec_root.listener1_uri.starts_with(LISTENER1_SKEL_URI));
    assert!(spec_root.listener1_uri.ends_with(b"&_dom=adsp\0"));
    assert_eq!(spec_root.eventfd_uri, b"'\":;./\\geteventfd&_dom=adsp\0");

    // 2. `sscrpcd sensorspd adsp`
    let spec_sns = build_launch_spec(&[b"sscrpcd", b"sensorspd", b"adsp"], ADSP_DOMAIN_ID).unwrap();
    assert_eq!(spec_sns.domain, ADSP_DOMAIN_ID);
    assert_eq!(spec_sns.attach_uri, b"'\":;./\\attachsensorspd&_dom=adsp\0");

    // 3. `audioadsprpcd audiopd`
    let spec_aud = build_launch_spec(&[b"audioadsprpcd", b"audiopd"], ADSP_DOMAIN_ID).unwrap();
    assert_eq!(spec_aud.domain, ADSP_DOMAIN_ID);
    assert_eq!(spec_aud.attach_uri, b"'\":;./\\createstaticpd:audiopd&_dom=adsp\0");

    // 4. `cdsprpcd` (no args, default CDSP domain)
    let spec_cdsp = build_launch_spec(&[b"cdsprpcd"], CDSP_DOMAIN_ID).unwrap();
    assert_eq!(spec_cdsp.domain, CDSP_DOMAIN_ID);
    assert_eq!(spec_cdsp.attach_uri, b"'\":;./\\attachguestos&_dom=cdsp\0");
    assert_eq!(spec_cdsp.eventfd_uri, b"'\":;./\\geteventfd&_dom=cdsp\0");

    // 5. `adsp_default_listener1_{open,register,close}` ABI forwarding (`mid=2`).
    let mock = MockTransport::new();
    let mut h64: RemoteHandle64 = INVALID_HANDLE64;
    unsafe {
        assert_eq!(
            listener1_open(&mock, b"file:///libadsp_default_listener1_skel.so?_dom=cdsp\0".as_ptr().cast(), &mut h64),
            AEE_SUCCESS
        );
        assert_eq!(h64, 0x1000_0001);
        assert_eq!(listener1_register(&mock, h64), AEE_SUCCESS);
        assert_eq!(listener1_close(&mock, h64), AEE_SUCCESS);
    }
    assert_eq!(*mock.invoked_scalars.lock(), vec![0x0200_0000]);
    assert_eq!(*mock.closed_handles.lock(), vec![0x1000_0001]);
}
