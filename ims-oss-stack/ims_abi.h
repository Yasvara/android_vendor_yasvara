// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Minimal ABI declarations for QTI vendor IMS runtime libraries
// (lib-imscommon.so, lib-imsdcservice.so, lib-imsrcsservice.so, lib-imsservice.so).

#pragma once

#include <cstddef>
#include <memory>
#include <string>

class ImsEvent;

// Polymorphic service interface implemented by ImsMain, ImsDcServiceMain,
// ImsServiceMain, and ImsRcsServiceMain.
// Vtable slot order (Itanium C++ ABI, verified against _ZTV7ImsMain and
// _ZTV16ImsDcServiceMain):
//   +0x00: ~IImsService() (D1)
//   +0x08: ~IImsService() (D0)
//   +0x10: initialize(IImsService*)
//   +0x18: startService()
//   +0x20: handleEvent(std::shared_ptr<ImsEvent>)
class IImsService {
public:
    virtual ~IImsService() = default;
    virtual void initialize(IImsService* parent) = 0;
    virtual void startService() = 0;
    virtual void handleEvent(std::shared_ptr<ImsEvent> event) = 0;
};

class ImsLog {
public:
    static constexpr int kLevelInfo = 1;
    static constexpr int kLevelDebug = 2;
    static constexpr int kLevelError = 4;

    static ImsLog* getInstance();
    bool isDebuggableBuild();
    static void printLog(int level, const char* file, int line, const char* fmt, ...)
            __attribute__((format(printf, 4, 5)));
};

class LocalLogBuffer {
public:
    void setBufferSize(size_t size);
    void startService();
    void setName(std::string name);
    void swapQueues();
    void captureLogDump(std::string reason);
};
