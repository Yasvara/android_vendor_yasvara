#include "yas_dpps.h"

#include <errno.h>
#include <fcntl.h>
#include <log/log.h>
#include <string.h>
#include <unistd.h>

#ifndef LOG_TAG
#define LOG_TAG "YasvaraSDM"
#endif

namespace yasvara_sdm {

YasDppsControl::YasDppsControl(sdm::SocketHandler *socket_handler)
    : socket_handler_(socket_handler), sfd_(-1) {}

YasDppsControl::~YasDppsControl() {
  Clear();
}

void YasDppsControl::Init() {
  if (sfd_ >= 0 || !socket_handler_) {
    return;
  }
  sfd_ = socket_handler_->GetSocketFd(sdm::kDpps);
  if (sfd_ < 0) {
    return;
  }
  int flags = fcntl(sfd_, F_GETFL, 0);
  int new_flags = (flags < 0) ? O_NONBLOCK : (flags | O_NONBLOCK);
  if (fcntl(sfd_, F_SETFL, new_flags) != 0) {
    ALOGV("YasDppsControl::Init: set non-block failed: %s", strerror(errno));
  }
}

void YasDppsControl::Clear() {
  if (sfd_ >= 0) {
    ::close(sfd_);
    sfd_ = -1;
  }
}

int YasDppsControl::On() {
  static const std::string kCmdOn("dpps:on");
  return ApplyCommand(kCmdOn);
}

int YasDppsControl::Off() {
  static const std::string kCmdOff("dpps:off");
  return ApplyCommand(kCmdOff);
}

int YasDppsControl::ApplyCommand(const std::string &command) {
  Init();
  if (sfd_ < 0) {
    return -EINVAL;
  }
  ssize_t written = ::write(sfd_, command.data(), command.size());
  if (written <= 0) {
    ALOGE("YasDppsControl::ApplyCommand: failed to write '%s' (%s)",
          command.c_str(), strerror(errno));
    Clear();
    return -EINVAL;
  }
  return 0;
}

}  // namespace yasvara_sdm
