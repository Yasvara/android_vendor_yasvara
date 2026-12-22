// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Full 3-subsystem Pure-Rust + ARM64 NEON rewrite of Qualcomm ssgtzd:
//   1. Core MinkIPC (ITzdRegister, ServiceOpener, AVMOpener, MinkModemOpener, CAppLoader, JSONC config)
//   2. QWES License Service (qteels_v01 QMI CSI 0x423, QwesOpener, QRKS, sysfs wakelocks)
//   3. SecureChannel (ssgsca QMI CCI 0x42b <-> QTEE tzsc TA)
//
// Drops libjsoncpp.so, libutils.so, libc++.so, libdsi_netctrl.so, and libqcbor.so.
// Zero SVE/SVE2 instructions — optimized for SM8735 (Snapdragon 8s Gen 4).

mod ssgtzd;

use crate::ssgtzd::mink_core::*;
use crate::ssgtzd::mink_types::*;
use crate::ssgtzd::qwes::init_qwes;
use crate::ssgtzd::sec_channel::init_secure_channel;
use std::time::Duration;
use yasvara_qtee_neon::crc32c;

const TA_CONFIG_PATH: &str = "/vendor/etc/ssg/ta_config.json";

fn main() {
    // Ignore SIGPIPE so disconnected Unix/QRTR clients never kill ssgtzd
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let sig = crc32c(0, b"ssgtzd_yasvara_v1");
    logi!(
        TAG_CORE,
        "Starting Yasvara Rust+NEON ssgtzd (3-subsystem, sig=0x{:08x})",
        sig
    );

    // 1. Load /vendor/etc/ssg/ta_config.json with NEON-accelerated JSONC parser
    let cfg = load_ta_config(TA_CONFIG_PATH);
    init_global_quota(&cfg);

    // 2. Acquire QTEE RootEnv (retry briefly during early-boot)
    let mut root_env = Object::NULL;
    for attempt in 1..=10 {
        match get_root_env() {
            Ok(env) => {
                root_env = env;
                break;
            }
            Err(e) => {
                logw!(TAG_CORE, "TZCom_getRootEnvObject attempt {} failed: {}", attempt, e);
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    if root_env.is_null() {
        loge!(TAG_CORE, "Fatal: could not obtain QTEE RootEnv");
        std::process::exit(1);
    }

    // 2b. Acquire QTEE ClientEnv for CRegisterTABufferCBO (libtaautoload) and CAppLoader preload
    let client_env = match get_client_env() {
        Ok(env) => env,
        Err(e) => {
            logw!(TAG_CORE, "TZCom_getClientEnvObject failed: {}, falling back to RootEnv", e);
            root_env
        }
    };

    // 3. Register TA autoload service hook (libtaautoload.so) with QTEE ClientEnv
    init_ta_autoload(client_env);

    // 4. Preload embedded & filesystem TAs from ta_config.json (kept alive for daemon lifetime)
    let _preloaded_tas = preload_tas(&cfg, client_env);

    // 5. Start Core MinkIPC Services
    let svc_mgr = ServiceManager::new();

    // 5a. AVMOpener on QRTR 0x1391 (5009)
    let avm_opener = avm_opener_new(std::sync::Arc::clone(&svc_mgr));
    let _avm_ipc = start_qrtr_service(QRTR_SVC_AVM_OPENER, avm_opener, "AVMOpener");

    // 5b. ServiceOpener on /dev/socket/ssgtzd_opener
    let opener_fd = unsafe { android_get_control_socket(c"ssgtzd_opener".as_ptr()) };
    let _opener_ipc = if opener_fd >= 0 {
        let opener = service_opener_new(std::sync::Arc::clone(&svc_mgr), root_env);
        let ipc = unsafe { MinkIPC_startServiceOnSocket(opener_fd, opener) };
        if ipc.is_null() {
            loge!(TAG_CORE, "ServiceOpener: MinkIPC_startServiceOnSocket failed");
        } else {
            logi!(TAG_CORE, "ServiceOpener (/dev/socket/ssgtzd_opener) online");
        }
        ipc
    } else {
        logw!(TAG_CORE, "android_get_control_socket(ssgtzd_opener) returned {}", opener_fd);
        core::ptr::null_mut()
    };

    // 5c. MinkModemOpener on QRTR 0x1395 (5013)
    let modem_opener = modem_opener_new();
    let _modem_ipc = start_qrtr_service(QRTR_SVC_MODEM_OPENER, modem_opener, "MinkModemOpener");

    // 5d. ITzdRegister on /dev/socket/ssgtzd (primary daemon socket)
    let tzd_fd = unsafe { android_get_control_socket(c"ssgtzd".as_ptr()) };
    let tzd_ipc = if tzd_fd >= 0 {
        let tzd_reg = tzd_register_new(root_env);
        let ipc = unsafe { MinkIPC_startServiceOnSocket(tzd_fd, tzd_reg) };
        if ipc.is_null() {
            loge!(TAG_CORE, "ITzdRegister: MinkIPC_startServiceOnSocket failed");
        } else {
            logi!(TAG_CORE, "ITzdRegister (/dev/socket/ssgtzd) online");
        }
        ipc
    } else {
        loge!(TAG_CORE, "android_get_control_socket(ssgtzd) returned {}", tzd_fd);
        core::ptr::null_mut()
    };

    // 6. Initialize Subsystem 2: QWES (qteels_v01 QMI CSI 0x423 + QRKS + wakelocks)
    init_qwes();

    // 7. Initialize Subsystem 3: SecureChannel (ssgsca QMI CCI 0x42b <-> tzsc TA)
    init_secure_channel();

    // 8. Block on primary MinkIPC service
    if !tzd_ipc.is_null() {
        unsafe {
            MinkIPC_join(tzd_ipc);
        }
    } else {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
}
