// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room Rust Qualcomm Bluetooth HAL core for Yasvara OS 17 (`onyx` / SM8735).
//!
//! Modules:
//! - [`h4_neon`]: ARMv9.2 NEON128 vectorized H4/IBS scanner (strictly zero SVE/SVE2),
//!   64-byte unrolled NEON frame copy, pre-allocated packet slabs, lock-free SPSC/MPSC rings,
//!   and zero-alloc streaming H4+IBS deframer.
//! - [`ibs`]: Lock-free atomic Qualcomm In-Band Sleep (IBS) FSM.
//! - [`patch`]: Orne (WCN7750) / Hamilton (WCN7850) firmware & NVM parser, hardware CRC32C
//!   digest (`yasvara_hw`), BD_ADDR resolution, and Xiaomi `onyx` RF calibration patcher.
//! - [`protocol`]: Bit-exact vendor HCI (`0xFCxx`/`0xFDxx`), ACL `0x0EDD`, FMD `0xFC37`,
//!   and LMP Event `0xFD63` wire codecs.
//! - [`btpower`]: Safe RAII `/dev/btpower` ioctl driver (`0xBFAD..0xBFB2`).
//! - [`uart`]: Non-blocking `/dev/ttyHS0` `termios2` (`BOTHER`, 8 Mbps) + GENI PM driver.
//! - [`wakelock`]: Pre-opened zero-alloc `"hal_bluetooth_lock"` sysfs wakelock.
//! - [`transport`]: Single-`epoll` + `CLOCK_MONOTONIC` `timerfd` UART engine & bringup.

pub mod btpower;
pub mod cp_bridge;
pub mod h4_neon;
pub mod ibs;
pub mod patch;
pub mod protocol;
pub mod transport;
pub mod uart;
pub mod wakelock;

#[cfg(test)]
mod tests {
    use crate::btpower::FmdOperationStruct;
    use crate::cp_bridge::{
        build_cp_cop_ver_pkt, translate_cp_packet, translate_kp_packet, BridgeAction,
        CopVersionInfo, BTM_CP_ADSP_STATE_IND, BTM_CP_CODEC_DMA_REQ, BTM_CP_CODEC_DMA_RSP,
        BTM_CP_COP_VER_IND, BTM_CP_MASTER_CONFIG_REQ, BTM_CP_MASTER_CONFIG_RSP,
        BTM_CP_MASTER_SHUTDOWN_REQ, BTM_CP_MASTER_SHUTDOWN_RSP, BTM_KP_ADSP_STATE_IND,
        BTM_KP_CODEC_CONFIG_DMA_REQ, BTM_KP_CODEC_CONFIG_DMA_RSP, BTM_KP_MASTER_CONFIG_REQ,
        BTM_KP_MASTER_CONFIG_RSP, BTM_KP_MASTER_SHUTDOWN_REQ, BTM_KP_MASTER_SHUTDOWN_RSP,
    };
    use crate::h4_neon::{
        copy_fast, find_first_ibs_neon, find_first_ibs_scalar, find_first_non_ibs_neon,
        find_first_non_ibs_scalar, find_u16_le_neon, H4Parser, H4Sink, MpscPacketRing, RingError,
        SpscPacketRing, H4_ACL, H4_CMD, H4_EVT, H4_ISO, H4_SCO, IBS_SLEEP_IND, IBS_WAKE_ACK,
        IBS_WAKE_IND, MAX_HCI_PACKET_LEN, MAX_INVALID_INDICATOR_BYTES,
    };
    use crate::ibs::{IbsFsm, RxState, TxState, MAX_WACK_RETRIES, RXD_WAKEUP_RETRY_STRIDE};
    use crate::patch::{
        inspect_patch_image, is_valid_bd_addr, parse_mac_str_to_lsb, patch_nvm_in_place,
        raw_mac_msb_to_lsb, resolve_firmware_set, wrap_nvm_with_calibration, NvmPatchConfig,
        PatchError, PatchKind, SocType, CHIPSET_HAMILTON_2_0, CHIPSET_ORNE_1_1, ONYX_TAG36_CN,
        ONYX_TAG36_GLOBAL, ONYX_TAG39, ONYX_TAG87,
    };
    use crate::protocol::{
        build_fmd_config_v2_cmd, build_fmd_set_mode_cmd, build_fmd_write_eids_cmd,
        build_lmp_event_hci_cmd, cmd_hci_reset, cmd_patch_config, cmd_patch_ver_req,
        cmd_pre_shutdown, cmd_set_baudrate, convert_lmp_event_id, frame_acl_patch_chunk,
        frame_edl_patch_chunk, is_get_dbg_info_cmd, is_lmp_async_event, is_lmp_register_event,
        match_command_complete, parse_board_id_event, parse_bqr_root_inflammation,
        parse_build_info_event, parse_lmp_async_event, parse_patch_ver_event, FmdConfig,
        ACL_PATCH_CHUNK_MAX, EDL_PATCH_CHUNK_MAX, FMD_WRITE_CHUNK_MAX, HCI_RESET_OPCODE,
        HCI_RESET_PAYLOAD, HCI_VS_EDL_OPCODE, HCI_VS_FMD_OPCODE, HCI_VS_PRE_SHUTDOWN_OPCODE,
        HCI_VS_PRE_SHUTDOWN_PAYLOAD, ORNE_ELF_PATCH_CONFIG_ACL_OPT, ORNE_NVM_PATCH_CONFIG_ACL_OPT,
    };
    use crate::uart::baud_code_to_bps;

    // -----------------------------------------------------------------------
    // 1. NEON128 vs Scalar IBS / H4 Scanner & Copy Parity Tests
    // -----------------------------------------------------------------------

    #[test]
    fn neon_ibs_scanner_parity_all_lengths_and_alignments() {
        for len in 0..=131 {
            let mut buf = vec![0x42u8; len];
            assert_eq!(find_first_ibs_neon(&buf), None);
            assert_eq!(find_first_ibs_scalar(&buf), None);
            assert_eq!(find_first_non_ibs_neon(&buf), if len == 0 { None } else { Some(0) });

            for pos in 0..len {
                for &ibs in &[IBS_WAKE_ACK, IBS_WAKE_IND, IBS_SLEEP_IND] {
                    buf[pos] = ibs;
                    assert_eq!(find_first_ibs_neon(&buf), Some(pos), "len={len} pos={pos} ibs=0x{ibs:02x}");
                    assert_eq!(find_first_ibs_neon(&buf), find_first_ibs_scalar(&buf));
                    buf[pos] = 0x42;
                }
            }
        }
    }

    #[test]
    fn neon_non_ibs_scanner_parity() {
        for len in 0..=97 {
            let mut buf = vec![IBS_WAKE_IND; len];
            assert_eq!(find_first_non_ibs_neon(&buf), None);
            assert_eq!(find_first_non_ibs_scalar(&buf), None);
            for pos in 0..len {
                buf[pos] = H4_EVT;
                assert_eq!(find_first_non_ibs_neon(&buf), Some(pos));
                assert_eq!(find_first_non_ibs_neon(&buf), find_first_non_ibs_scalar(&buf));
                buf[pos] = IBS_SLEEP_IND;
            }
        }
    }

    #[test]
    fn neon_byte_finder_and_copy_fast() {
        let mut src = vec![0u8; 1031];
        for (i, b) in src.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0xFF) as u8;
        }
        let mut dst = vec![0u8; src.len()];
        copy_fast(&mut dst, &src);
        assert_eq!(dst, src);

        let haystack: Vec<u8> = (0u8..=250).collect();
        for needle in [0u8, 15, 16, 31, 32, 63, 64, 127, 250, 255] {
            assert_eq!(
                find_u16_le_neon(&haystack, needle),
                haystack.iter().position(|&b| b == needle)
            );
        }
    }

    // -----------------------------------------------------------------------
    // 2. Streaming H4 + IBS Deframer Tests (Split Reads, ISO 14-bit, SSR)
    // -----------------------------------------------------------------------

    #[derive(Default)]
    struct TestSink {
        ibs_bytes: Vec<u8>,
        packets: Vec<(u8, Vec<u8>)>,
        out_of_sync: Vec<(u8, u32)>,
    }

    impl H4Sink for TestSink {
        fn on_ibs_byte(&mut self, byte: u8) {
            self.ibs_bytes.push(byte);
        }
        fn on_packet(&mut self, pkt_type: u8, payload: &[u8]) {
            self.packets.push((pkt_type, payload.to_vec()));
        }
        fn on_out_of_sync(&mut self, bad_byte: u8, invalid_count: u32) {
            self.out_of_sync.push((bad_byte, invalid_count));
        }
    }

    #[test]
    fn h4_parser_interleaved_ibs_and_all_packet_types() {
        let mut stream = Vec::new();
        // 20 consecutive IBS bytes (triggers NEON128 fast path)
        stream.extend_from_slice(&[IBS_WAKE_IND; 18]);
        stream.push(IBS_WAKE_ACK);
        // EVT: Command Complete for HCI Reset (0x0C03)
        stream.extend_from_slice(&[H4_EVT, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00]);
        stream.push(IBS_SLEEP_IND);
        // ACL: 2-byte LE length (3 bytes payload)
        stream.extend_from_slice(&[H4_ACL, 0x01, 0x20, 0x03, 0x00, 0xAA, 0xBB, 0xCC]);
        // SCO: 1-byte length (2 bytes payload)
        stream.extend_from_slice(&[H4_SCO, 0x02, 0x00, 0x02, 0x11, 0x22]);
        // ISO: 14-bit length mask (upper 2 RFU bits set: 0xC004 -> length 4!)
        stream.extend_from_slice(&[H4_ISO, 0x05, 0x00, 0x04, 0xC0, 0xDE, 0xAD, 0xBE, 0xEF]);
        // Zero-length Event payload
        stream.extend_from_slice(&[H4_EVT, 0xFF, 0x00]);
        // IBS byte inside payload MUST NOT be intercepted as IBS!
        stream.extend_from_slice(&[H4_EVT, 0x10, 0x03, IBS_WAKE_IND, IBS_WAKE_ACK, IBS_SLEEP_IND]);

        // Test both whole-buffer feed AND 1-byte, 3-byte, 7-byte fragmented feeds!
        for chunk_sz in [stream.len(), 1, 2, 3, 7, 17] {
            let mut parser = H4Parser::new(true);
            let mut sink = TestSink::default();
            for chunk in stream.chunks(chunk_sz) {
                parser.feed(chunk, &mut sink);
            }
            assert!(sink.out_of_sync.is_empty(), "chunk_sz={chunk_sz}");
            assert_eq!(sink.ibs_bytes.len(), 20, "chunk_sz={chunk_sz}");
            assert_eq!(sink.ibs_bytes[18], IBS_WAKE_ACK);
            assert_eq!(sink.ibs_bytes[19], IBS_SLEEP_IND);
            assert_eq!(sink.packets.len(), 6, "chunk_sz={chunk_sz}");
            assert_eq!(sink.packets[0], (H4_EVT, vec![0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00]));
            assert_eq!(sink.packets[1], (H4_ACL, vec![0x01, 0x20, 0x03, 0x00, 0xAA, 0xBB, 0xCC]));
            assert_eq!(sink.packets[2], (H4_SCO, vec![0x02, 0x00, 0x02, 0x11, 0x22]));
            assert_eq!(
                sink.packets[3],
                (H4_ISO, vec![0x05, 0x00, 0x04, 0xC0, 0xDE, 0xAD, 0xBE, 0xEF])
            );
            assert_eq!(sink.packets[4], (H4_EVT, vec![0xFF, 0x00]));
            assert_eq!(
                sink.packets[5],
                (H4_EVT, vec![0x10, 0x03, IBS_WAKE_IND, IBS_WAKE_ACK, IBS_SLEEP_IND])
            );
        }
    }

    #[test]
    fn h4_parser_out_of_sync_and_oversized_ssr() {
        let mut parser = H4Parser::new(true);
        let mut sink = TestSink::default();
        // 3 bad bytes followed by valid packet resets invalid counter!
        parser.feed(&[0x99, 0x88, 0x77, H4_EVT, 0x10, 0x01, 0x00], &mut sink);
        assert!(sink.out_of_sync.is_empty());
        assert_eq!(parser.invalid_byte_count(), 0);
        assert_eq!(sink.packets.len(), 1);

        // 4 consecutive invalid bytes trigger out-of-sync SSR!
        parser.feed(&[0x99, 0x88, 0x77, 0x66], &mut sink);
        assert_eq!(sink.out_of_sync, vec![(0x66, MAX_INVALID_INDICATOR_BYTES)]);

        // Oversized ACL packet (> 4096 B) triggers immediate SSR!
        let mut parser2 = H4Parser::new(true);
        let mut sink2 = TestSink::default();
        parser2.feed(&[H4_ACL, 0x01, 0x00, 0xFF, 0x1F], &mut sink2); // len = 8191 > 4096
        assert_eq!(sink2.out_of_sync.len(), 1);
    }

    // -----------------------------------------------------------------------
    // 3. Lock-Free SPSC / MPSC Packet Ring Tests
    // -----------------------------------------------------------------------

    #[test]
    fn spsc_and_mpsc_ring_wraparound_and_concurrency() {
        let ring = SpscPacketRing::<4>::new_boxed();
        assert!(ring.is_empty());

        for round in 0..20u8 {
            for i in 0..4u8 {
                let payload = [round, i, 0xAA, 0xBB];
                let was_empty = unsafe { ring.try_push_unchecked(H4_ACL, &payload) }.unwrap();
                assert_eq!(was_empty, i == 0);
            }
            assert_eq!(
                unsafe { ring.try_push_unchecked(H4_ACL, &[0]) },
                Err(RingError::Full)
            );
            for i in 0..4u8 {
                let mut seen = None;
                assert!(unsafe {
                    ring.try_pop_with_unchecked(|pt, pl| {
                        seen = Some((pt, pl.to_vec()));
                    })
                });
                assert_eq!(seen, Some((H4_ACL, vec![round, i, 0xAA, 0xBB])));
            }
            assert!(ring.is_empty());
        }

        // Oversized packet rejection
        let big = vec![0u8; MAX_HCI_PACKET_LEN + 1];
        assert_eq!(unsafe { ring.try_push_unchecked(H4_ACL, &big) }, Err(RingError::Oversized));

        // Multi-producer concurrency test on MpscPacketRing<64>
        let mpsc = std::sync::Arc::new(MpscPacketRing::<64>::new());
        let total_per_thread = 500u32;
        let threads = 4u32;
        let mut handles = Vec::new();
        for tid in 0..threads {
            let q = std::sync::Arc::clone(&mpsc);
            handles.push(std::thread::spawn(move || {
                for seq in 0..total_per_thread {
                    let msg = [(tid as u8), (seq & 0xFF) as u8, ((seq >> 8) & 0xFF) as u8];
                    loop {
                        match q.try_push(H4_CMD, &msg) {
                            Ok(_) => break,
                            Err(RingError::Full) => std::thread::yield_now(),
                            Err(e) => panic!("unexpected {e:?}"),
                        }
                    }
                }
            }));
        }

        let mut received = 0u32;
        while received < threads * total_per_thread {
            let ok = unsafe {
                mpsc.try_pop_with(|pt, pl| {
                    assert_eq!(pt, H4_CMD);
                    assert_eq!(pl.len(), 3);
                })
            };
            if ok {
                received += 1;
            } else {
                std::thread::yield_now();
            }
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(mpsc.is_empty());
    }

    // -----------------------------------------------------------------------
    // 4. Lock-Free IBS Atomic FSM Tests
    // -----------------------------------------------------------------------

    #[test]
    fn ibs_fsm_full_sleep_wake_rxd_and_ssr_lifecycle() {
        let fsm = IbsFsm::new(true, true);
        assert_eq!(fsm.tx_state(), TxState::Awake);
        assert_eq!(fsm.rx_state(), RxState::Awake);
        assert_eq!(fsm.clock_votes(), 0b11);

        // Idle timeout puts TX to sleep (`0xFE`), RX still awake -> clock stays ON!
        let a1 = fsm.on_idle_timeout(true);
        assert_eq!(a1.write_byte, Some(IBS_SLEEP_IND));
        assert_eq!(fsm.tx_state(), TxState::Asleep);
        assert!(!a1.arm_vote_off_timer);
        assert_eq!(fsm.clock_votes(), 0b10);

        // Controller sends RX SLEEP_IND (`0xFE`) -> votes drop to 0 -> arm 100ms vote-off + 150ms wakelock!
        let a2 = fsm.on_rx_ibs_byte(IBS_SLEEP_IND);
        assert_eq!(fsm.rx_state(), RxState::Asleep);
        assert_eq!(fsm.clock_votes(), 0);
        assert!(a2.arm_vote_off_timer);
        assert!(a2.arm_wakelock_release_timer);
        assert!(a2.rx_sleep_ind_received);
        assert!(a2.disarm_spurious_timer);

        // New TX packet wakes host: votes ON, wakelock acquired, SocRxDWakeup triggered, sends 0xFD, arms 10ms WACK!
        let a3 = fsm.prepare_tx();
        assert_eq!(fsm.tx_state(), TxState::Waking);
        assert!(a3.vote_clock_on);
        assert!(a3.acquire_wakelock);
        assert!(a3.trigger_rxd_wakeup);
        assert_eq!(a3.write_byte, Some(IBS_WAKE_IND));
        assert!(a3.arm_wack_timer);
        assert!(!a3.tx_ready_to_drain);

        // 9 WACK timeouts resend 0xFD without RxD; 10th triggers SocRxDWakeup!
        for i in 1..=RXD_WAKEUP_RETRY_STRIDE {
            let aw = fsm.on_wack_timeout();
            assert_eq!(aw.write_byte, Some(IBS_WAKE_IND));
            assert_eq!(aw.trigger_rxd_wakeup, i == RXD_WAKEUP_RETRY_STRIDE);
            assert!(!aw.wake_timeout_ssr);
        }

        // Controller replies WAKE_ACK (`0xFC`) -> TX Awake, ready to drain!
        let a4 = fsm.on_rx_ibs_byte(IBS_WAKE_ACK);
        assert_eq!(fsm.tx_state(), TxState::Awake);
        assert!(a4.disarm_wack_timer);
        assert!(a4.tx_ready_to_drain);

        // Controller sends WAKE_IND (`0xFD`) while RX asleep -> host replies 0xFC and arms 3000ms spurious timer.
        let a5 = fsm.on_rx_ibs_byte(IBS_WAKE_IND);
        assert_eq!(fsm.rx_state(), RxState::Awake);
        assert_eq!(a5.write_byte, Some(IBS_WAKE_ACK));
        assert!(a5.arm_spurious_timer);

        // Spurious wake timeout returns RX cleanly to Asleep.
        let a6 = fsm.on_spurious_wake_timeout();
        assert_eq!(fsm.rx_state(), RxState::Asleep);
        assert!(!a6.arm_vote_off_timer); // TX still awake

        // Force TX sleep -> both asleep -> vote off & wakelock release armed!
        let a7 = fsm.force_tx_sleep();
        assert_eq!(a7.write_byte, Some(IBS_SLEEP_IND));
        assert!(a7.arm_vote_off_timer);
        assert!(a7.arm_wakelock_release_timer);
        assert_eq!(fsm.clock_votes(), 0);

        // Exhaust WACK retries -> deterministic SSR!
        let _ = fsm.prepare_tx();
        for _ in 1..MAX_WACK_RETRIES {
            assert!(!fsm.on_wack_timeout().wake_timeout_ssr);
        }
        let ssr = fsm.on_wack_timeout();
        assert!(ssr.wake_timeout_ssr);
        assert!(ssr.disarm_wack_timer);
    }

    // -----------------------------------------------------------------------
    // 5. Patch / NVM / BD_ADDR / Onyx RF Calibration & HW CRC32C Tests
    // -----------------------------------------------------------------------

    fn append_nvm_tag(out: &mut Vec<u8>, tag_id: u16, payload: &[u8]) {
        out.extend_from_slice(&tag_id.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0u8; 8]); // flags/reserved
        out.extend_from_slice(payload);
    }

    fn build_synthetic_onyx_nvm() -> Vec<u8> {
        let mut body = Vec::new();
        append_nvm_tag(&mut body, 2, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        append_nvm_tag(&mut body, 17, &[0x15, 0x11, 0x22, 0x00, 0x2E, 0x00]); // data[1] = baud!
        append_nvm_tag(&mut body, 27, &[0x00, 0x00, 0x00, 0x00, 0x04, 0x00]); // data[4] bits 2..3 = 1 (rxd)
        append_nvm_tag(&mut body, 35, &vec![0xAAu8; 131]);
        append_nvm_tag(&mut body, 36, &vec![0x00u8; 108]);
        append_nvm_tag(&mut body, 39, &vec![0x00u8; 61]);
        append_nvm_tag(&mut body, 87, &vec![0x00u8; 160]);
        append_nvm_tag(&mut body, 217, &vec![0x00u8; 80]);

        let mut nvm = Vec::with_capacity(4 + body.len());
        let len = body.len();
        nvm.push(0x02);
        nvm.push((len & 0xFF) as u8);
        nvm.push(((len >> 8) & 0xFF) as u8);
        nvm.push(((len >> 16) & 0xFF) as u8);
        nvm.extend_from_slice(&body);
        nvm
    }

    #[test]
    fn patch_image_detection_and_onyx_nvm_patching_gl_and_cn() {
        // Firmware resolution for Orne (WCN7750) and Hamilton (WCN7850)
        assert_eq!(SocType::from_chipset_id("qcom,wcn7750-bt\0"), SocType::Orne);
        assert_eq!(SocType::Orne.max_baud_code(), 0x15);
        assert_eq!(SocType::Orne.max_baud_bps(), 8_000_000);
        assert_eq!(baud_code_to_bps(0x15), Some(8_000_000));
        assert_eq!(baud_code_to_bps(0x11), Some(3_200_000));
        let orne_fw = resolve_firmware_set(CHIPSET_ORNE_1_1, SocType::Orne);
        assert_eq!(orne_fw.primary_patch, "ornbtfw10.mbn");
        assert_eq!(orne_fw.fallback_patch, Some("ornbtfw10.tlv"));
        assert_eq!(orne_fw.nvm_file, "ornnv10.bin");
        let ham_fw = resolve_firmware_set(CHIPSET_HAMILTON_2_0, SocType::Hamilton);
        assert_eq!(ham_fw.primary_patch, "hmtbtfw20.tlv");
        assert_eq!(ham_fw.nvm_file, "hmtnv20.bin");

        // ELF container detection (`ornbtfw10.mbn`)
        let elf = [0x7F, b'E', b'L', b'F', 1, 1, 1, 0];
        let (kind, crc) = inspect_patch_image(&elf).unwrap();
        assert_eq!(kind, PatchKind::Elf { elf_class: 1, data_encoding: 1, file_version: 1 });
        assert_ne!(crc, 0);

        // BD_ADDR LSB-first reversal and sentinel rejection
        assert_eq!(parse_mac_str_to_lsb("12:5c:e3:a7:f0:86"), Some([0x86, 0xF0, 0xA7, 0xE3, 0x5C, 0x12]));
        assert_eq!(raw_mac_msb_to_lsb(&[0x12, 0x5C, 0xE3, 0xA7, 0xF0, 0x86]), Some([0x86, 0xF0, 0xA7, 0xE3, 0x5C, 0x12]));
        assert!(!is_valid_bd_addr(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
        assert!(!is_valid_bd_addr(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]));
        assert!(!is_valid_bd_addr(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]));
        assert!(!is_valid_bd_addr(&[0x00, 0x00, 0x00, 0x00, 0xBD, 0x00]));

        // Global onyx NVM patching
        let mut nvm_gl = build_synthetic_onyx_nvm();
        let bd = [0x86, 0xF0, 0xA7, 0xE3, 0x5C, 0x12];
        let rep = patch_nvm_in_place(
            &mut nvm_gl,
            &NvmPatchConfig {
                bd_addr_lsb: bd,
                baud_code: 0x15,
                sibs_enabled: true,
                onyx_rf_overwrite: true,
                is_cn_hwc: false,
                ble_rssi_offsets: [-2, 3],
            },
        )
        .unwrap();
        assert_eq!(rep.tags_scanned, 8);
        assert!(rep.bd_addr_patched);
        assert!(rep.baud_patched);
        assert!(rep.sibs_patched);
        assert!(rep.rxd_wakeup_enabled);
        assert_eq!(rep.onyx_tags_patched, 5);
        assert_ne!(rep.crc32c_before, rep.crc32c_after);

        // Verify Tag 2 BD_ADDR, Tag 17 data[1]==0x15, Tag 27 bit 0 set, Tag 36 GL, Tag 39, Tag 87, Tag 217
        assert_eq!(&nvm_gl[4 + 12..4 + 18], &bd);
        let t17_data = 4 + (12 + 6) + 12;
        assert_eq!(nvm_gl[t17_data + 1], 0x15);
        let t27_data = t17_data + 6 + 12;
        assert_eq!(nvm_gl[t27_data + 1] & 0x01, 0x01);
        let t35_data = t27_data + 6 + 12;
        assert_eq!(nvm_gl[t35_data + 116], 0x10);
        assert_eq!(nvm_gl[t35_data + 130], 0x0C);
        assert_eq!(nvm_gl[t35_data + 118], 0xAA); // untouched on GL
        let t36_data = t35_data + 131 + 12;
        assert_eq!(&nvm_gl[t36_data..t36_data + 108], &ONYX_TAG36_GLOBAL);
        let t39_data = t36_data + 108 + 12;
        assert_eq!(&nvm_gl[t39_data..t39_data + 61], &ONYX_TAG39);
        let t87_data = t39_data + 61 + 12;
        assert_eq!(&nvm_gl[t87_data..t87_data + 160], &ONYX_TAG87);
        let t217_data = t87_data + 160 + 12;
        assert!(nvm_gl[t217_data..t217_data + 40].iter().all(|&b| b == (0x15 - 2)));
        assert!(nvm_gl[t217_data + 40..t217_data + 80].iter().all(|&b| b == (0x10 + 3)));

        // CN HWC + calibration.bin type=0x04 wrapper patching
        let cal = {
            let mut body = Vec::new();
            append_nvm_tag(&mut body, 99, &[1, 2, 3, 4]);
            let mut v = vec![0x02, body.len() as u8, 0, 0];
            v.extend_from_slice(&body);
            v
        };
        let mut combined = wrap_nvm_with_calibration(&build_synthetic_onyx_nvm(), &cal).unwrap();
        let (ckind, _) = inspect_patch_image(&combined).unwrap();
        assert!(matches!(ckind, PatchKind::NvmWithCal { .. }));
        let rep_cn = patch_nvm_in_place(
            &mut combined,
            &NvmPatchConfig {
                bd_addr_lsb: bd,
                baud_code: 0x15,
                sibs_enabled: false,
                onyx_rf_overwrite: true,
                is_cn_hwc: true,
                ble_rssi_offsets: [0, 0],
            },
        )
        .unwrap();
        assert_eq!(rep_cn.tags_scanned, 9);
        assert!(!rep_cn.rxd_wakeup_enabled);
        let cn_t35_data = 4 + t35_data;
        assert_eq!(combined[cn_t35_data + 118], 0x0E);
        assert_eq!(combined[cn_t35_data + 120], 0x0E);
        let cn_t36_data = 4 + t36_data;
        assert_eq!(&combined[cn_t36_data..cn_t36_data + 108], &ONYX_TAG36_CN);

        // Truncated NVM error check
        assert!(matches!(
            patch_nvm_in_place(&mut [0x02, 0x10, 0x00, 0x00, 0x01], &NvmPatchConfig {
                bd_addr_lsb: bd,
                baud_code: 0x15,
                sibs_enabled: true,
                onyx_rf_overwrite: false,
                is_cn_hwc: false,
                ble_rssi_offsets: [0, 0],
            }),
            Err(PatchError::LengthMismatch { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // 6. Wire Protocol Codecs (EDL, ACL 0x0EDD, LMP 0xFD63, FMD 0xFC37, BQR)
    // -----------------------------------------------------------------------

    #[test]
    fn wire_protocol_codecs_and_abi_checks() {
        assert_eq!(core::mem::size_of::<FmdOperationStruct>(), 6);
        assert!(SocType::Orne.supports_power_retention());
        assert!(SocType::Hamilton.supports_power_retention());
        assert_eq!(cmd_patch_ver_req(), [0x01, 0x00, 0xFC, 0x01, 0x19]);
        assert_eq!(cmd_set_baudrate(0x15), [0x01, 0x48, 0xFC, 0x01, 0x15]);
        assert_eq!(cmd_hci_reset(), [0x01, 0x03, 0x0C, 0x00]);
        assert_eq!(HCI_RESET_PAYLOAD, [0x03, 0x0C, 0x00]);
        assert_eq!(cmd_pre_shutdown(), [0x01, 0x08, 0xFC, 0x00]);
        assert_eq!(HCI_VS_PRE_SHUTDOWN_PAYLOAD, [0x08, 0xFC, 0x00]);
        assert_eq!(
            match_command_complete(&[0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00], HCI_RESET_OPCODE),
            Some(0)
        );
        assert_eq!(
            match_command_complete(
                &[0x0E, 0x04, 0x01, 0x08, 0xFC, 0x00],
                HCI_VS_PRE_SHUTDOWN_OPCODE
            ),
            Some(0)
        );
        assert_eq!(
            cmd_patch_config(ORNE_ELF_PATCH_CONFIG_ACL_OPT),
            [0x01, 0x00, 0xFC, 0x05, 0x28, 0x11, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            cmd_patch_config(ORNE_NVM_PATCH_CONFIG_ACL_OPT),
            [0x01, 0x00, 0xFC, 0x05, 0x28, 0x14, 0x00, 0x00, 0x00]
        );

        // Unified PatchVerReq response for Orne 1.1 (`0x4026210000200100`)
        let ver_evt: [u8; 20] = [
            0x0E, 0x12, 0x01, 0x00, 0xFC, 0x00, 0x19, 0x00, // CC header
            0x20, 0x00, 0x00, 0x00, // product_id = 0x20
            0x01, 0x00, // patch_ver = 1
            0x00, 0x01, // rom_ver = 0x0100
            0x00, 0x21, 0x26, 0x40, // soc_ver = 0x40262100
        ];
        let v = parse_patch_ver_event(&ver_evt).unwrap();
        assert!(v.unified_hci);
        assert_eq!(v.chipset_ver, CHIPSET_ORNE_1_1);
        assert_eq!(v.soc_ver, 0x4026_2100);

        // Board ID & Build Info parsing
        let bid_evt = [0x0E, 0x08, 0x01, 0x00, 0xFC, 0x00, 0x23, 0x02, 0x00, 0x21];
        assert_eq!(parse_board_id_event(&bid_evt, true).as_deref(), Some("21"));
        let bid_evt2 = [0x0E, 0x08, 0x01, 0x00, 0xFC, 0x00, 0x23, 0x02, 0x02, 0x05];
        assert_eq!(parse_board_id_event(&bid_evt2, true).as_deref(), Some("0205"));

        let build_evt = [0x0E, 0x0A, 0x01, 0x00, 0xFC, 0x00, 0x20, 0x04, b'O', b'R', b'N', b'1'];
        assert_eq!(parse_build_info_event(&build_evt, true).as_deref(), Some("ORN1"));
        assert_eq!(match_command_complete(&build_evt, HCI_VS_EDL_OPCODE), Some(0));

        // ACL 0x0EDD chunk framing
        let mut acl_out = [0u8; 5 + ACL_PATCH_CHUNK_MAX];
        let n = frame_acl_patch_chunk(&[0xDE, 0xAD, 0xBE], &mut acl_out);
        assert_eq!(&acl_out[..n], &[0x02, 0xDD, 0x0E, 0x03, 0x00, 0xDE, 0xAD, 0xBE]);

        // EDL chunk framing
        let mut edl_out = [0u8; 6 + EDL_PATCH_CHUNK_MAX];
        let m = frame_edl_patch_chunk(&[0x11, 0x22], &mut edl_out);
        assert_eq!(&edl_out[..m], &[0x01, 0x00, 0xFC, 0x04, 0x1E, 0x02, 0x11, 0x22]);

        // LMP Event 0xFD63 + async 0xFF/0xD0 codec
        let lmp_cmd = build_lmp_event_hci_cmd(true, [1, 2, 3, 4, 5, 6], 0, 0x0000_0003);
        assert_eq!(lmp_cmd[..5], [0x63, 0xFD, 0x0E, 0x00, 0x01]);
        assert_eq!(lmp_cmd[13..17], [0x03, 0x00, 0x00, 0x00]);
        assert!(is_lmp_register_event(&[0x0F, 0x04, 0x00, 0x01, 0x63, 0xFD]));
        assert_eq!(convert_lmp_event_id(0xFF), 0x00);
        assert_eq!(convert_lmp_event_id(0x18), 0x01);

        let async_evt = [
            0xFF, 0x12, 0xD0, // VSE + sub 0xD0
            0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // addr_lsb
            0x01, // RANDOM
            0x01, // RX
            0x18, // raw -> 0x01 (LL_PHY_UPDATE_IND)
            0x07, // tx_id
            0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, // 1_000_000 us
        ];
        assert!(is_lmp_async_event(&async_evt));
        let parsed = parse_lmp_async_event(&async_evt).unwrap();
        assert_eq!(parsed.bt_time_us, 1_000_000);
        assert_eq!(parsed.lmp_event_id, 0x01);
        assert!(parsed.direction_rx);
        assert_eq!(parsed.transaction_id, 7);

        // FMD 0xFC37 codecs
        let mut fmd_cfg_buf = [0u8; 40];
        let flen = build_fmd_config_v2_cmd(2, 40, &FmdConfig::default(), &mut fmd_cfg_buf);
        assert_eq!(flen, 25);
        assert_eq!(u16::from_le_bytes([fmd_cfg_buf[0], fmd_cfg_buf[1]]), HCI_VS_FMD_OPCODE);
        assert_eq!(fmd_cfg_buf[3], 0x10);
        let mut fmd_wr = [0u8; 5 + FMD_WRITE_CHUNK_MAX];
        let wlen = build_fmd_write_eids_cmd(&[0xAB; 20], &mut fmd_wr);
        assert_eq!(wlen, 25);
        assert_eq!(fmd_wr[3], 0x11);
        assert_eq!(fmd_wr[4], 20);
        assert_eq!(build_fmd_set_mode_cmd(true), [0x37, 0xFC, 0x02, 0x12, 0x01]);

        // BQR & Get_DBG_INFO snoops
        assert!(is_get_dbg_info_cmd(&[0x5B, 0xFD, 0x00]));
        assert!(!is_get_dbg_info_cmd(&[0x5B, 0xFD, 0x02]));
        assert_eq!(
            parse_bqr_root_inflammation(&[0x5E, 0xFD, 0x07, 0x00, 0x10, 0, 0, 0, 0, 0]),
            Some(true)
        );
        assert_eq!(
            parse_bqr_root_inflammation(&[0x5E, 0xFD, 0x07, 0x01, 0x10, 0, 0, 0, 0, 0]),
            Some(false)
        );
    }

    // -----------------------------------------------------------------------
    // 7. KP (/dev/btfmcodec_dev) <-> CP (/dev/bt_cp_ctrl) Audio Proxy Bridge
    // -----------------------------------------------------------------------

    #[test]
    fn cp_audio_bridge_cop_ver_and_dma_translation() {
        // Synthetic HCI 0xFC17/0x19 CC response with 6 codec entries:
        // pairs (in_use, supported):
        //   0: (0x04 -> 3, 0x02 -> 2)
        //   1: (0x02 -> 2, 0x01 -> 1)
        //   2: (0x01 -> 2, 0x04 -> 3)
        //   3: (0x00 -> 0, 0x00 -> 0)
        //   4: (0x04 -> 3, 0x02 -> 2)
        //   5: (0x01 -> 2, 0x04 -> 3)
        let cop_evt: [u8; 20] = [
            0x0E, 0x12, 0x01, 0x17, 0xFC, 0x00, 0x19, // CC header + sub 0x19
            0x06, // num_codecs = 6
            0x04, 0x02, 0x02, 0x01, 0x01, 0x04, 0x00, 0x00, 0x04, 0x02, 0x01, 0x04,
        ];
        let cop = CopVersionInfo::parse_hci_event(&cop_evt).unwrap();
        assert_eq!(cop.as_bytes().len(), 13);
        // Sink (stream_id = 2): AAC(2) -> supp[0]=2, LDAC(5) -> supp[1]=1, LC3(6) -> supp[5]=3, SCO 16k(15) -> 4
        assert_eq!(cop.resolve_cop_ver(2, 44100, 2), 2);
        assert_eq!(cop.resolve_cop_ver(5, 96000, 2), 1);
        assert_eq!(cop.resolve_cop_ver(6, 48000, 2), 3);
        assert_eq!(cop.resolve_cop_ver(15, 16000, 2), 4);
        assert_eq!(cop.resolve_cop_ver(15, 32000, 2), 2);
        // Source (stream_id = 1): SBC/AAC(1,2) -> use[2]=2, LDAC(5) -> use[1]=2, SCO 8k(15) -> 4
        assert_eq!(cop.resolve_cop_ver(2, 44100, 1), 2);
        assert_eq!(cop.resolve_cop_ver(5, 48000, 1), 2);
        assert_eq!(cop.resolve_cop_ver(15, 8000, 1), 4);

        // XM_CP_COP_VER_IND framing
        let mut out = [0u8; 264];
        let n = build_cp_cop_ver_pkt(&cop, &mut out);
        assert_eq!(n, 8 + 13);
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_CP_COP_VER_IND);
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), 13);
        assert_eq!(&out[8..n], cop.as_bytes());

        // KP -> CP CODEC_CONFIG_DMA_REQ (19 B -> 20 B with appended cop_ver)
        let mut kp_dma = [0u8; 19];
        kp_dma[0..4].copy_from_slice(&BTM_KP_CODEC_CONFIG_DMA_REQ.to_le_bytes());
        kp_dma[4..8].copy_from_slice(&11u32.to_le_bytes());
        kp_dma[8] = 2; // stream_id = BTAUDIO_RX
        kp_dma[9..13].copy_from_slice(&44100u32.to_le_bytes());
        kp_dma[13] = 16; // bit_width
        kp_dma[14] = 1; // num_channels
        kp_dma[15] = 2; // codec_id = AAC
        kp_dma[16] = 5; // LPAIF_AUD
        kp_dma[17] = 1; // inf_index
        kp_dma[18] = 1; // active_channel_mask
        assert_eq!(translate_kp_packet(&kp_dma, &cop, &mut out), BridgeAction::SendToCp(20));
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_CP_CODEC_DMA_REQ);
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), 12);
        assert_eq!(&out[8..19], &kp_dma[8..19]);
        assert_eq!(out[19], 2); // appended cop_ver

        // CP -> KP CODEC_DMA_RSP (10 B -> 10 B)
        let mut cp_rsp = [0u8; 10];
        cp_rsp[0..4].copy_from_slice(&BTM_CP_CODEC_DMA_RSP.to_le_bytes());
        cp_rsp[4..8].copy_from_slice(&2u32.to_le_bytes());
        cp_rsp[8] = 2; // stream_id
        cp_rsp[9] = 0; // MSG_SUCCESS
        assert_eq!(translate_cp_packet(&cp_rsp, &mut out), BridgeAction::SendToKp(10));
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_KP_CODEC_CONFIG_DMA_RSP);
        assert_eq!(&out[8..10], &[2, 0]);

        // KP -> CP MASTER_CONFIG_REQ (21 B -> 22 B) & MASTER_SHUTDOWN_REQ (9 B -> 9 B)
        let mut kp_mcfg = [0u8; 21];
        kp_mcfg[0..4].copy_from_slice(&BTM_KP_MASTER_CONFIG_REQ.to_le_bytes());
        kp_mcfg[4..8].copy_from_slice(&13u32.to_le_bytes());
        kp_mcfg[8] = 2;
        kp_mcfg[13..17].copy_from_slice(&48000u32.to_le_bytes());
        kp_mcfg[20] = 5; // LDAC -> supp[1]=1
        assert_eq!(translate_kp_packet(&kp_mcfg, &cop, &mut out), BridgeAction::SendToCp(22));
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_CP_MASTER_CONFIG_REQ);
        assert_eq!(out[21], 1);

        let mut kp_sd = [0u8; 9];
        kp_sd[0..4].copy_from_slice(&BTM_KP_MASTER_SHUTDOWN_REQ.to_le_bytes());
        kp_sd[4..8].copy_from_slice(&1u32.to_le_bytes());
        kp_sd[8] = 2;
        assert_eq!(translate_kp_packet(&kp_sd, &cop, &mut out), BridgeAction::SendToCp(9));
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_CP_MASTER_SHUTDOWN_REQ);

        let mut cp_mrsp = [0u8; 10];
        cp_mrsp[0..4].copy_from_slice(&BTM_CP_MASTER_CONFIG_RSP.to_le_bytes());
        cp_mrsp[4..8].copy_from_slice(&2u32.to_le_bytes());
        cp_mrsp[8..10].copy_from_slice(&[2, 0]);
        assert_eq!(translate_cp_packet(&cp_mrsp, &mut out), BridgeAction::SendToKp(10));
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_KP_MASTER_CONFIG_RSP);

        cp_mrsp[0..4].copy_from_slice(&BTM_CP_MASTER_SHUTDOWN_RSP.to_le_bytes());
        assert_eq!(translate_cp_packet(&cp_mrsp, &mut out), BridgeAction::SendToKp(10));
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), BTM_KP_MASTER_SHUTDOWN_RSP);

        // ADSP online triggers CoP version re-sync
        let mut adsp_kp = [0u8; 12];
        adsp_kp[0..4].copy_from_slice(&BTM_KP_ADSP_STATE_IND.to_le_bytes());
        adsp_kp[4..8].copy_from_slice(&4u32.to_le_bytes());
        adsp_kp[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(translate_kp_packet(&adsp_kp, &cop, &mut out), BridgeAction::ResendCopToCp);

        // Live WCN7750 (Orne) GetCoPVersion vector captured on onyx:
        // [07, 00, 05, 02, 05, 01, 05, 04, 00, 02, 05, 04, 04, 04, 04]
        let orne_evt: [u8; 22] = [
            0x0E, 0x14, 0x01, 0x17, 0xFC, 0x00, 0x19, // CC header + sub 0x19
            0x07, // 7 codec entries
            0x00, 0x05, 0x02, 0x05, 0x01, 0x05, 0x04, 0x00, 0x02, 0x05, 0x04, 0x04, 0x04, 0x04,
        ];
        let orne_cop = CopVersionInfo::parse_hci_event(&orne_evt).unwrap();
        assert_eq!(orne_cop.as_bytes().len(), 15);
        assert_eq!(orne_cop.resolve_cop_ver(1, 44100, 2), 1); // AAC sink -> supported[0] (0x05 & 1 => 1)
        assert_eq!(orne_cop.resolve_cop_ver(5, 96000, 2), 1); // LDAC sink -> supported[1] (0x05 & 1 => 1)
        assert_eq!(orne_cop.resolve_cop_ver(6, 48000, 2), 3); // LC3 sink -> supported[5] (0x04 => 3)
        assert_eq!(orne_cop.resolve_cop_ver(15, 16000, 2), 4); // SCO 16k -> 4
        assert_eq!(orne_cop.resolve_cop_ver(15, 32000, 2), 1); // SCO SWB 32k -> supported[4] (0x05 => 1)

        let mut adsp_cp = [0u8; 9];
        adsp_cp[0..4].copy_from_slice(&BTM_CP_ADSP_STATE_IND.to_le_bytes());
        adsp_cp[4..8].copy_from_slice(&1u32.to_le_bytes());
        adsp_cp[8] = 1;
        assert_eq!(translate_cp_packet(&adsp_cp, &mut out), BridgeAction::ResendCopToCp);
    }
}
