// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <aidl/android/hardware/radio/RadioError.h>
#include <aidl/android/hardware/radio/RadioIndicationType.h>
#include <aidl/android/hardware/radio/RadioResponseInfo.h>
#include <aidl/android/hardware/radio/RadioResponseType.h>

#include <cstdint>

namespace yasvara::rild {

constexpr int32_t kNumSimSlots = 2;

inline ::aidl::android::hardware::radio::RadioResponseInfo makeResponseInfo(
    int32_t serial,
    ::aidl::android::hardware::radio::RadioError err =
        ::aidl::android::hardware::radio::RadioError::NONE) {
    ::aidl::android::hardware::radio::RadioResponseInfo info{};
    info.type = ::aidl::android::hardware::radio::RadioResponseType::SOLICITED;
    info.serial = serial;
    info.error = err;
    return info;
}

// Live AOSP AIDL V3 service registration entrypoints
bool registerRadioModemServices();
bool registerRadioSimServices();
bool registerRadioConfigService();
bool registerRadioNetworkServices();
bool registerRadioDataServices();
bool registerRadioVoiceServices();
bool registerRadioMessagingServices();
bool registerRadioImsServices();

// Unsolicited indication dispatchers (invoked from qrtr_thread)
void dispatchRadioModemIndication(int32_t slot, int32_t radio_state);
void dispatchRadioModemResetIndication(int32_t slot, int32_t reason_code);
void dispatchRadioSimIndication(int32_t slot);
void dispatchRadioUiccAppsEnablementIndication(int32_t slot, bool enabled);
void dispatchRadioConfigSimSlotStatusIndication();
void dispatchRadioNetworkStateIndication(int32_t slot);
void dispatchRadioSignalIndication(int32_t slot, int32_t lte_rsrp, int32_t nr_rsrp);
void dispatchRadioDataCallListIndication(int32_t slot);
void dispatchRadioVoiceCallStateIndication(int32_t slot);
void dispatchRadioVoiceUssdIndication(int32_t slot);
void dispatchRadioNewSmsIndication(int32_t slot);

}  // namespace yasvara::rild
