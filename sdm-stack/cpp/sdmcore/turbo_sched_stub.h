// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <utils/Looper.h>
#include <utils/Singleton.h>
#include <utils/Thread.h>

class TurboSchedStub : public android::Singleton<TurboSchedStub> {
 public:
  TurboSchedStub();
  ~TurboSchedStub();

  void sendMessage(int what);
  void removeMessage(int what);
  void getHwcSchedToken();
  void releaseHwcSchedToken();

  class H : public android::MessageHandler {
   public:
    void handleMessage(const android::Message &message) override;
    void handleGetHwcSchedToken();
    void handleReleaseHwcSchedToken();
  };

  static int mMetisDeviceFd;

 private:
  android::sp<H> mHandler;
  android::sp<android::Looper> mLooper;
  android::sp<android::Thread> mThread;
};
