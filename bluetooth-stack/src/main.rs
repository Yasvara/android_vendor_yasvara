// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara OS 17 clean-room Rust Bluetooth AIDL HAL daemon (`onyx` / SM8735).
//!
//! Single-process service co-hosting:
//! - `android.hardware.bluetooth.IBluetoothHci/default`
//! - `android.hardware.bluetooth.finder.IBluetoothFinder/default`
//! - `android.hardware.bluetooth.lmp_event.IBluetoothLmpEvent/default`

mod aidl_service;

use std::sync::Arc;

use android_hardware_bluetooth::aidl::android::hardware::bluetooth::IBluetoothHci::BnBluetoothHci;
use android_hardware_bluetooth_finder::aidl::android::hardware::bluetooth::finder::IBluetoothFinder::BnBluetoothFinder;
use android_hardware_bluetooth_lmp_event::aidl::android::hardware::bluetooth::lmp_event::IBluetoothLmpEvent::BnBluetoothLmpEvent;
use binder::{add_service, BinderFeatures, ProcessState};
use log::{error, info, warn, LevelFilter};

use aidl_service::{
    load_cp_supported, BluetoothFinderService, BluetoothHciService, BluetoothLmpEventService,
    SharedHalState,
};
use yasvara_bluetooth::btpower::{sync_btfmcodec_cp_support, BtPower};
use yasvara_bluetooth::cp_bridge::CpAudioBridge;

const HCI_SERVICE_NAME: &str = "android.hardware.bluetooth.IBluetoothHci/default";
const FINDER_SERVICE_NAME: &str = "android.hardware.bluetooth.finder.IBluetoothFinder/default";
const LMP_SERVICE_NAME: &str = "android.hardware.bluetooth.lmp_event.IBluetoothLmpEvent/default";

fn main() {
    android_logger::init_once(
        android_logger::Config::default()
            .with_tag("YasvaraBT")
            .with_max_level(LevelFilter::Info),
    );

    info!("Starting Yasvara Rust Bluetooth AIDL HAL service");

    // Non-fatal early chipset probe matching stock `bt_service_main` startup log.
    if let Ok(btp) = BtPower::open() {
        let soc = btp.detect_soc();
        let raw_id = btp.get_chipset_id().unwrap_or_default();
        info!("Detected Bluetooth SoC: {:?} ('{}')", soc, raw_id);
    }

    // Synchronize Connectivity Proxy flag with `/dev/btfmcodec_dev` (`0xBFAF`, defaults to true
    // on SM8735) and start the zero-alloc KP (`/dev/btfmcodec_dev`) <-> CP (`/dev/bt_cp_ctrl`)
    // audio offload bridge BEFORE registering AIDL services.
    let cp_supported = load_cp_supported();
    match sync_btfmcodec_cp_support(cp_supported) {
        Ok(()) => info!("Synced btfmcodec CP support flag (cp_supported={cp_supported})"),
        Err(e) => warn!("btfmcodec BTM_CP_UPDATE skipped/failed (non-fatal): {e}"),
    }
    let cp_bridge = if cp_supported {
        match CpAudioBridge::start() {
            Ok(bridge) => {
                info!("Started KP<->CP audio offload bridge (/dev/btfmcodec_dev <-> /dev/bt_cp_ctrl)");
                Some(bridge)
            }
            Err(e) => {
                error!("Failed starting CpAudioBridge: {e}");
                None
            }
        }
    } else {
        None
    };

    // Reserve 2 binder threads (HCI control + Finder/LMP) while data plane stays in
    // dedicated lock-free `bt_uart_epoll` & `bt_rx_dispatch` threads.
    ProcessState::set_thread_pool_max_thread_count(2);
    ProcessState::start_thread_pool();

    let shared = SharedHalState::new(cp_bridge);

    let hci_binder = BnBluetoothHci::new_binder(
        BluetoothHciService::new(Arc::clone(&shared)),
        BinderFeatures::default(),
    );
    if let Err(e) = add_service(HCI_SERVICE_NAME, hci_binder.as_binder()) {
        error!("Failed to register {HCI_SERVICE_NAME}: {e:?}");
        std::process::exit(1);
    }
    info!("Registered {HCI_SERVICE_NAME}");

    let finder_binder = BnBluetoothFinder::new_binder(
        BluetoothFinderService::new(Arc::clone(shared.fmd_state())),
        BinderFeatures::default(),
    );
    if let Err(e) = add_service(FINDER_SERVICE_NAME, finder_binder.as_binder()) {
        error!("Failed to register {FINDER_SERVICE_NAME}: {e:?}");
        std::process::exit(1);
    }
    info!("Registered {FINDER_SERVICE_NAME}");

    let lmp_binder = BnBluetoothLmpEvent::new_binder(
        BluetoothLmpEventService::new(Arc::clone(&shared)),
        BinderFeatures::default(),
    );
    if let Err(e) = add_service(LMP_SERVICE_NAME, lmp_binder.as_binder()) {
        error!("Failed to register {LMP_SERVICE_NAME}: {e:?}");
        std::process::exit(1);
    }
    info!("Registered {LMP_SERVICE_NAME}");

    ProcessState::join_thread_pool();
}
