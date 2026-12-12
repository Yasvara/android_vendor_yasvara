// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 `/vendor/bin/power_off_alarm` — zero-heap POSIX RTC alarm daemon.
// Drop-in replacement for Qualcomm's proprietary `power_off_alarm` binary.
// Links only libcutils + libc (no libc++, no liblog).

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <fcntl.h>
#include <linux/capability.h>
#include <linux/rtc.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <cutils/android_reboot.h>
#include <cutils/klog.h>
#else
#define ANDROID_RB_RESTART2 0xdead0003
static inline int android_reboot(int, int, const char *) { return 0; }
#endif

#include "yasvara_charging_rs.h"

#ifndef CLOCK_BOOTTIME_ALARM
#define CLOCK_BOOTTIME_ALARM 9
#endif

#ifndef EPOLLWAKEUP
#define EPOLLWAKEUP (1U << 29)
#endif

#ifndef CAP_WAKE_ALARM
#define CAP_WAKE_ALARM 35
#endif

namespace {

void KmsgLog(int level, const char *fmt, ...) {
  char buf[256];
  int off = snprintf(buf, sizeof(buf), "<%d>PowerOffAlarm: ", level);
  if (off < 0 || static_cast<size_t>(off) >= sizeof(buf)) {
    return;
  }
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf + off, sizeof(buf) - static_cast<size_t>(off), fmt, ap);
  va_end(ap);
  if (n < 0) {
    return;
  }
  size_t total = static_cast<size_t>(off) + static_cast<size_t>(n);
  if (total >= sizeof(buf)) {
    total = sizeof(buf) - 1;
  }
  if (total > 0 && buf[total - 1] != '\n' && total + 1 < sizeof(buf)) {
    buf[total++] = '\n';
    buf[total] = '\0';
  }
#ifdef __ANDROID__
  klog_write(level, "%s", buf);
#else
  int fd = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t unused = ::write(fd, buf, total);
    (void)unused;
    ::close(fd);
  }
#endif
}

bool DropToWakeAlarmCap() {
  ::prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);

  struct __user_cap_header_struct hdr = {};
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;

  struct __user_cap_data_struct data[2] = {};
  const uint32_t wake_mask = 1u << (CAP_WAKE_ALARM - 32);
  data[1].effective = wake_mask;
  data[1].permitted = wake_mask;

  int rc = static_cast<int>(::syscall(SYS_capset, &hdr, data));
  if (rc < 0) {
    KmsgLog(3, "capset failed: %s, rc = %d", strerror(errno), rc);
    return false;
  }
  return true;
}

bool ReadRtcEpochFd(int fd, unsigned int ioctl_req, int64_t *out_sec) {
  struct rtc_time rt = {};
  if (::ioctl(fd, ioctl_req, &rt) < 0) {
    KmsgLog(3, "Unable to get time");
    return false;
  }
  int64_t sec = yas_poa_rtc_tm_to_utc_epoch(rt.tm_sec, rt.tm_min, rt.tm_hour,
                                            rt.tm_mday, rt.tm_mon, rt.tm_year);
  if (sec < 0) {
    KmsgLog(3, "Invalid seconds = %lld", static_cast<long long>(sec));
    return false;
  }
  *out_sec = sec;
  return true;
}

bool ReadRtcAlarmAndNow(int64_t *out_alarm_sec, int64_t *out_rtc_sec) {
  int fd = ::open("/dev/rtc0", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    KmsgLog(3, "Can't open rtc devfs node");
    return false;
  }
  bool ok = ReadRtcEpochFd(fd, RTC_ALM_READ, out_alarm_sec) && *out_alarm_sec > 0 &&
            ReadRtcEpochFd(fd, RTC_RD_TIME, out_rtc_sec) && *out_rtc_sec > 0;
  ::close(fd);
  return ok;
}

void TriggerAlarmReboot() {
  KmsgLog(6, "alarm time is up, reboot the phone!");
  android_reboot(ANDROID_RB_RESTART2, 0, "rtc");
}

int WaitForAlarmAndReboot(int64_t wait_sec) {
  int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) {
    KmsgLog(3, "epoll_create failed");
    return -1;
  }

  int tfd = ::timerfd_create(CLOCK_BOOTTIME_ALARM, TFD_CLOEXEC);
  if (tfd < 0) {
    KmsgLog(3, "timerfd_create failed %d", tfd);
    ::close(epfd);
    return -1;
  }

  struct epoll_event ev = {};
  ev.events = EPOLLIN | EPOLLWAKEUP;
  ev.data.fd = tfd;
  int rc = ::epoll_ctl(epfd, EPOLL_CTL_ADD, tfd, &ev);
  if (rc < 0) {
    KmsgLog(3, "epoll_ctl(EPOLL_CTL_ADD) failed");
    ::close(tfd);
    ::close(epfd);
    return -1;
  }

  struct itimerspec its = {};
  its.it_value.tv_sec = static_cast<time_t>(wait_sec);
  its.it_value.tv_nsec = 0;
  rc = ::timerfd_settime(tfd, 0, &its, nullptr);
  if (rc < 0) {
    KmsgLog(3, "timerfd_settime failed %d", rc);
    ::close(tfd);
    ::close(epfd);
    return -1;
  }

  struct epoll_event out_ev = {};
  for (;;) {
    int n = ::epoll_wait(epfd, &out_ev, 1, -1);
    if (n > 0) {
      TriggerAlarmReboot();
      ::close(tfd);
      ::close(epfd);
      return 0;
    }
    if (errno != EINTR) {
      KmsgLog(3, "Unable to wait on alarm: %s", strerror(errno));
      ::close(tfd);
      ::close(epfd);
      return -1;
    }
  }
}

}  // namespace

int main() {
  if (!DropToWakeAlarmCap()) {
    return -1;
  }

  int64_t alarm_sec = 0;
  int64_t rtc_sec = 0;
  if (!ReadRtcAlarmAndNow(&alarm_sec, &rtc_sec)) {
    KmsgLog(3, "Power off alarm daemon exits!");
    return -1;
  }

  KmsgLog(6, "alarm time in rtc is %lld, rtc time is %lld",
          static_cast<long long>(alarm_sec), static_cast<long long>(rtc_sec));

  struct timespec bt = {};
  int64_t boottime_sec = 0;
  if (::clock_gettime(CLOCK_BOOTTIME, &bt) == 0 && bt.tv_sec > 0) {
    boottime_sec = static_cast<int64_t>(bt.tv_sec);
  }

  int64_t wait_sec = 0;
  uint32_t action = yas_poa_evaluate(alarm_sec, rtc_sec, boottime_sec, &wait_sec);

  int ret = -1;
  if (action == YAS_POA_REBOOT_NOW) {
    TriggerAlarmReboot();
    ret = 0;
  } else if (action == YAS_POA_WAIT_ALARM) {
    ret = WaitForAlarmAndReboot(wait_sec);
  } else if (action == YAS_POA_MISSED) {
    KmsgLog(3, "alarm is missed");
    ret = -1;
  }

  if (ret < 0) {
    KmsgLog(3, "Power off alarm daemon exits!");
  }
  return ret;
}
