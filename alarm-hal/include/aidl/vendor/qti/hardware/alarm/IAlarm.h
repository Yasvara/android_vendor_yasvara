//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include <android/binder_interface_utils.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>

namespace aidl::vendor::qti::hardware::alarm {

class IAlarm : public ::ndk::ICInterface {
public:
    static const char* descriptor;
    IAlarm();
    ~IAlarm() override;

    static inline const int32_t version = 1;
    static inline const std::string hash = "98d3fdcc5eae476e36d9932240c2f3c4fc6fc22f";

    static std::shared_ptr<IAlarm> fromBinder(const ::ndk::SpAIBinder& binder);
    static binder_status_t writeToParcel(AParcel* parcel, const std::shared_ptr<IAlarm>& instance);
    static binder_status_t readFromParcel(const AParcel* parcel, std::shared_ptr<IAlarm>* instance);
    static bool setDefaultImpl(const std::shared_ptr<IAlarm>& impl);
    static const std::shared_ptr<IAlarm>& getDefaultImpl();

    virtual ::ndk::ScopedAStatus cancelAlarm(int32_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus getAlarm(int64_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus getRtcTime(int64_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus setAlarm(int64_t in_time, int32_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus getInterfaceVersion(int32_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus getInterfaceHash(std::string* _aidl_return) = 0;

private:
    static std::shared_ptr<IAlarm> default_impl;
};

}  // namespace aidl::vendor::qti::hardware::alarm
