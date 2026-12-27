// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "yasvara_rild_ffi.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <type_traits>

// Compile-time layout & offset verification for every #[repr(C)] FFI struct.
static_assert(std::is_standard_layout_v<YasvaraRildIndication>);
static_assert(sizeof(YasvaraRildIndication) == 16);
static_assert(offsetof(YasvaraRildIndication, kind) == 0);
static_assert(offsetof(YasvaraRildIndication, slot) == 4);
static_assert(offsetof(YasvaraRildIndication, arg0) == 8);
static_assert(offsetof(YasvaraRildIndication, arg1) == 12);

static_assert(std::is_standard_layout_v<YasvaraRildDataCall>);
static_assert(sizeof(YasvaraRildDataCall) == 52);
static_assert(offsetof(YasvaraRildDataCall, cid) == 0);
static_assert(offsetof(YasvaraRildDataCall, slot) == 4);
static_assert(offsetof(YasvaraRildDataCall, active) == 8);
static_assert(offsetof(YasvaraRildDataCall, mtu_v4) == 12);
static_assert(offsetof(YasvaraRildDataCall, mtu_v6) == 16);
static_assert(offsetof(YasvaraRildDataCall, ifname) == 20);

static_assert(std::is_standard_layout_v<YasvaraRildDataCallNetInfo>);
static_assert(sizeof(YasvaraRildDataCallNetInfo) == 1168);
static_assert(offsetof(YasvaraRildDataCallNetInfo, cid) == 0);
static_assert(offsetof(YasvaraRildDataCallNetInfo, mtu_v4) == 4);
static_assert(offsetof(YasvaraRildDataCallNetInfo, mtu_v6) == 8);
static_assert(offsetof(YasvaraRildDataCallNetInfo, prefix_v4) == 12);
static_assert(offsetof(YasvaraRildDataCallNetInfo, prefix_v6) == 13);
static_assert(offsetof(YasvaraRildDataCallNetInfo, ipv4_addr) == 14);
static_assert(offsetof(YasvaraRildDataCallNetInfo, ipv6_addr) == 46);
static_assert(offsetof(YasvaraRildDataCallNetInfo, gateway_v4) == 110);
static_assert(offsetof(YasvaraRildDataCallNetInfo, gateway_v6) == 142);
static_assert(offsetof(YasvaraRildDataCallNetInfo, dns_v4) == 206);
static_assert(offsetof(YasvaraRildDataCallNetInfo, dns_v6) == 270);
static_assert(offsetof(YasvaraRildDataCallNetInfo, pcscf_v4) == 398);
static_assert(offsetof(YasvaraRildDataCallNetInfo, pcscf_v6) == 654);

static_assert(std::is_standard_layout_v<YasvaraRildVoiceCall>);
static_assert(sizeof(YasvaraRildVoiceCall) == 80);
static_assert(offsetof(YasvaraRildVoiceCall, index) == 0);
static_assert(offsetof(YasvaraRildVoiceCall, state) == 4);
static_assert(offsetof(YasvaraRildVoiceCall, is_mt) == 8);
static_assert(offsetof(YasvaraRildVoiceCall, is_emergency) == 12);
static_assert(offsetof(YasvaraRildVoiceCall, number) == 16);

static_assert(std::is_standard_layout_v<YasvaraRildSimApp>);
static_assert(sizeof(YasvaraRildSimApp) == 144);
static_assert(offsetof(YasvaraRildSimApp, app_type) == 0);
static_assert(offsetof(YasvaraRildSimApp, app_state) == 4);
static_assert(offsetof(YasvaraRildSimApp, pin1_state) == 8);
static_assert(offsetof(YasvaraRildSimApp, pin2_state) == 12);
static_assert(offsetof(YasvaraRildSimApp, aid_ptr) == 16);
static_assert(offsetof(YasvaraRildSimApp, app_label) == 80);

static_assert(std::is_standard_layout_v<YasvaraRildCardStatus>);
static_assert(sizeof(YasvaraRildCardStatus) == 1400);
static_assert(offsetof(YasvaraRildCardStatus, card_state) == 0);
static_assert(offsetof(YasvaraRildCardStatus, num_apps) == 20);
static_assert(offsetof(YasvaraRildCardStatus, apps) == 24);
static_assert(offsetof(YasvaraRildCardStatus, atr) == 1176);
static_assert(offsetof(YasvaraRildCardStatus, iccid) == 1304);
static_assert(offsetof(YasvaraRildCardStatus, eid) == 1336);

static_assert(std::is_standard_layout_v<YasvaraRildSignal>);
static_assert(sizeof(YasvaraRildSignal) == 40);
static_assert(offsetof(YasvaraRildSignal, gsm_rssi) == 0);
static_assert(offsetof(YasvaraRildSignal, nr5g_snr) == 36);

static_assert(std::is_standard_layout_v<YasvaraNetworkOperator>);
static_assert(sizeof(YasvaraNetworkOperator) == 120);
static_assert(offsetof(YasvaraNetworkOperator, alpha_long) == 0);
static_assert(offsetof(YasvaraNetworkOperator, alpha_short) == 64);
static_assert(offsetof(YasvaraNetworkOperator, numeric) == 96);
static_assert(offsetof(YasvaraNetworkOperator, status) == 112);
static_assert(offsetof(YasvaraNetworkOperator, rat) == 116);

static_assert(std::is_standard_layout_v<YasvaraPhonebookCapacity>);
static_assert(sizeof(YasvaraPhonebookCapacity) == 40);
static_assert(offsetof(YasvaraPhonebookCapacity, max_adn) == 0);
static_assert(offsetof(YasvaraPhonebookCapacity, max_anr_len) == 36);

static_assert(std::is_standard_layout_v<YasvaraCallForwardInfo>);
static_assert(sizeof(YasvaraCallForwardInfo) == 84);
static_assert(offsetof(YasvaraCallForwardInfo, status) == 0);
static_assert(offsetof(YasvaraCallForwardInfo, time_seconds) == 16);
static_assert(offsetof(YasvaraCallForwardInfo, number) == 20);

static_assert(std::is_standard_layout_v<YasvaraRildCaScell>);
static_assert(sizeof(YasvaraRildCaScell) == 16);
static_assert(offsetof(YasvaraRildCaScell, pci) == 0);
static_assert(offsetof(YasvaraRildCaScell, earfcn) == 4);
static_assert(offsetof(YasvaraRildCaScell, bandwidth_khz) == 8);
static_assert(offsetof(YasvaraRildCaScell, activated) == 12);

static_assert(std::is_standard_layout_v<YasvaraRildAbiSizes>);
static_assert(sizeof(YasvaraRildAbiSizes) == 44);

int main() {
    YasvaraRildAbiSizes rs{};
    yasvara_rild_get_abi_sizes(&rs);

    int failures = 0;
    auto check = [&](const char* name, uint32_t rust_sz, size_t cpp_sz) {
        if (rust_sz != cpp_sz) {
            std::fprintf(stderr, "ABI MISMATCH %s: rust=%u cpp=%zu\n", name, rust_sz, cpp_sz);
            ++failures;
        }
    };

    check("YasvaraRildIndication", rs.indication, sizeof(YasvaraRildIndication));
    check("YasvaraRildDataCall", rs.data_call, sizeof(YasvaraRildDataCall));
    check("YasvaraRildDataCallNetInfo", rs.data_call_net_info, sizeof(YasvaraRildDataCallNetInfo));
    check("YasvaraRildVoiceCall", rs.voice_call, sizeof(YasvaraRildVoiceCall));
    check("YasvaraRildSimApp", rs.sim_app, sizeof(YasvaraRildSimApp));
    check("YasvaraRildCardStatus", rs.card_status, sizeof(YasvaraRildCardStatus));
    check("YasvaraRildSignal", rs.signal, sizeof(YasvaraRildSignal));
    check("YasvaraNetworkOperator", rs.network_operator, sizeof(YasvaraNetworkOperator));
    check("YasvaraPhonebookCapacity", rs.phonebook_capacity, sizeof(YasvaraPhonebookCapacity));
    check("YasvaraCallForwardInfo", rs.call_forward_info, sizeof(YasvaraCallForwardInfo));
    check("YasvaraRildCaScell", rs.ca_scell, sizeof(YasvaraRildCaScell));

    if (failures > 0) {
        return 1;
    }
    std::printf("yasvara_rild_abi_check: PASS (11/11 structs exact Rust<->C++ ABI parity)\n");
    return 0;
}
