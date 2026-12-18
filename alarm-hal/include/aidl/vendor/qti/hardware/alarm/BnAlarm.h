//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#pragma once

#include <aidl/vendor/qti/hardware/alarm/IAlarm.h>
#include <android/binder_ibinder.h>

namespace aidl::vendor::qti::hardware::alarm {

class BnAlarm : public ::ndk::BnCInterface<IAlarm> {
public:
    BnAlarm();
    ~BnAlarm() override;

    ::ndk::ScopedAStatus getInterfaceVersion(int32_t* _aidl_return) final;
    ::ndk::ScopedAStatus getInterfaceHash(std::string* _aidl_return) final;

protected:
    ::ndk::SpAIBinder createBinder() override;
};

}  // namespace aidl::vendor::qti::hardware::alarm
