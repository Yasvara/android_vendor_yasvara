// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "turbo_sched_stub.h"

#include <fcntl.h>
#include <log/log.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <utils/ThreadDefs.h>

#include <functional>

ANDROID_SINGLETON_STATIC_INSTANCE(TurboSchedStub);

int TurboSchedStub::mMetisDeviceFd = -1;

namespace {

constexpr int kMsgGetHwcSchedToken = 0;
constexpr int kMsgReleaseHwcSchedToken = 1;
constexpr unsigned long kMetisIoctlGetToken = 0x5510UL;
constexpr unsigned long kMetisIoctlReleaseToken = 0x5512UL;

class LooperThreadImpl : public android::Thread {
 public:
  explicit LooperThreadImpl(std::function<void()> fn) : android::Thread(true), fn_(std::move(fn)) {}

 protected:
  bool threadLoop() override {
    fn_();
    return true;
  }

 private:
  std::function<void()> fn_;
};

}  // namespace

void TurboSchedStub::H::handleMessage(const android::Message &message) {
  if (message.what == kMsgGetHwcSchedToken) {
    handleGetHwcSchedToken();
  } else if (message.what == kMsgReleaseHwcSchedToken) {
    handleReleaseHwcSchedToken();
  }
}

void TurboSchedStub::H::handleGetHwcSchedToken() {
  if (mMetisDeviceFd < 0) {
    mMetisDeviceFd = open("/dev/metis", O_RDWR);
  }
  if (mMetisDeviceFd >= 0) {
    ioctl(mMetisDeviceFd, kMetisIoctlGetToken, 0);
  }
}

void TurboSchedStub::H::handleReleaseHwcSchedToken() {
  if (mMetisDeviceFd >= 0) {
    ioctl(mMetisDeviceFd, kMetisIoctlReleaseToken, 0);
  }
}

TurboSchedStub::TurboSchedStub() {
  mMetisDeviceFd = open("/dev/metis", O_RDWR);
  mLooper = new android::Looper(false);
  mHandler = new H();
  android::sp<android::Looper> looper = mLooper;
  mThread = new LooperThreadImpl([looper]() {
    if (looper != nullptr) {
      looper->pollAll(-1, nullptr, nullptr, nullptr);
    }
  });
  mThread->run("mi_input_hwc_turbo", android::PRIORITY_URGENT_DISPLAY, 0);
}

TurboSchedStub::~TurboSchedStub() {
  if (mMetisDeviceFd >= 0) {
    close(mMetisDeviceFd);
    mMetisDeviceFd = -1;
  }
  if (mThread != nullptr) {
    mThread->requestExit();
    if (mLooper != nullptr) {
      mLooper->wake();
    }
    mThread->requestExitAndWait();
  }
}

void TurboSchedStub::sendMessage(int what) {
  if (mLooper != nullptr && mHandler != nullptr) {
    mLooper->sendMessage(mHandler, android::Message(what));
  }
}

void TurboSchedStub::removeMessage(int what) {
  if (mLooper != nullptr && mHandler != nullptr) {
    mLooper->removeMessages(mHandler, what);
  }
}

void TurboSchedStub::getHwcSchedToken() {
  sendMessage(kMsgGetHwcSchedToken);
}

void TurboSchedStub::releaseHwcSchedToken() {
  sendMessage(kMsgReleaseHwcSchedToken);
}
