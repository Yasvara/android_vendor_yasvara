// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 `/vendor/bin/batterysecret` daemon.
// Zero-heap, zero-HIDL, zero-Binder POSIX netlink + sysfs shell delegating all
// SHA-256/HMAC-SHA256, device policy, and UVDM protocol logic to `#![no_std]` Rust.

#include "yasvara_charging_rs.h"

#include <cutils/klog.h>
#include <cutils/properties.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr const char *kLogPath = "/sys/class/xm_power/charge_log/write_log";
constexpr const char *kRealTypePath = "/sys/class/qcom-battery/real_type";
constexpr const char *kUsbOnlinePath = "/sys/class/power_supply/usb/online";
constexpr const char *kEuModelPath = "/sys/class/xm_power/charger/charger_common/is_eu_model";

constexpr const char *kFgAuthenticPath = "/sys/class/xm_power/fuelgauge/strategy_fg/authentic";
constexpr const char *kFgSlaveAuthenticPath =
    "/sys/class/xm_power/fuelgauge/strategy_fg/slave_authentic";
constexpr const char *kFgVerifyDigestPath =
    "/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest";
constexpr const char *kFgVerifySlaveFlagPath =
    "/sys/class/xm_power/fuelgauge/strategy_fg/verify_slave_flag";

constexpr const char *kPdDataRolePath = "/sys/class/xm_power/typec/strategy_pd_auth/data_role";
constexpr const char *kPdCurrentStatePath =
    "/sys/class/xm_power/typec/strategy_pd_auth/current_state";
constexpr const char *kPdIsAdapterPath = "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter";
constexpr const char *kPdVerifyProcessPath =
    "/sys/class/xm_power/typec/strategy_pd_auth/verify_process";
constexpr const char *kPdVerifiedPath = "/sys/class/xm_power/typec/strategy_pd_auth/verified";
constexpr const char *kPdRequestVdmPath =
    "/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd";
constexpr const char *kPdAdapterSvidPath =
    "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid";
constexpr const char *kPdAdapterIdPath = "/sys/class/xm_power/typec/strategy_pd_auth/adapter_id";
constexpr const char *kX1gIdProductPath = "/sys/bus/usb/devices/1-1/idProduct";

// Single static BSS uevent buffer (eliminates stock 64 KB malloc).
uint8_t g_uevent_buf[65536];

YasBsDeviceConfig g_cfg = {};
int g_fg_auth_master = 0;
int g_fg_auth_slave = 0;
int g_eu_model_done = 0;
int g_eu_region_attempts = 0;
int g_last_pdo2_evt = 0;

int g_pd_verify_done = 0;
uint32_t g_pd_auth = 0;
uint32_t g_pd_seed_idx = 0;
uint8_t g_pd_random_16[16] = {};
uint8_t g_pd_reverse_16[16] = {};

void bs_write_log(const char *fmt, ...) {
  int fd = open(kLogPath, O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    klog_write(3, "<3>batterysecret: open write_log fail: %s, err: %s\n", kLogPath,
               strerror(errno));
    return;
  }

  char buf[256];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
  va_end(ap);

  if (n > 0) {
    size_t len = static_cast<size_t>(n);
    if (len >= sizeof(buf) - 1) {
      len = sizeof(buf) - 2;
    }
    if (buf[len - 1] != '\n') {
      buf[len++] = '\n';
      buf[len] = '\0';
    }
    if (write(fd, buf, len) < 0) {
      klog_write(3, "<3>batterysecret: write log fail: %s\n", strerror(errno));
    }
  }
  close(fd);
}

int64_t monotonic_ms() {
  struct timespec ts = {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000 + static_cast<int64_t>(ts.tv_nsec) / 1000000;
}

void fill_random_bytes(uint8_t *dst, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t r = getrandom(dst + off, len - off, 0);
    if (r > 0) {
      off += static_cast<size_t>(r);
      continue;
    }
    if (r < 0 && errno == EINTR) {
      continue;
    }
    // Fallback if getrandom is unavailable on early boot
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      ssize_t ur = read(fd, dst + off, len - off);
      close(fd);
      if (ur > 0) {
        off += static_cast<size_t>(ur);
        continue;
      }
    }
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t s = static_cast<uint64_t>(ts.tv_nsec) ^ static_cast<uint64_t>(ts.tv_sec << 16);
    while (off < len) {
      s = s * 6364136223846793005ULL + 1442695040888963407ULL;
      dst[off++] = static_cast<uint8_t>(s >> 32);
    }
  }
}

ssize_t read_sysfs(const char *path, char *buf, size_t cap) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: Unable to open: '%s'", path);
    return -1;
  }
  memset(buf, 0, cap);
  ssize_t n = read(fd, buf, cap - 1);
  if (n < 0) {
    bs_write_log("batterysecret-E: Unable to read: '%s':%s", path, strerror(errno));
  }
  close(fd);
  return n;
}

int write_sysfs(const char *path, const char *data, size_t len) {
  int fd = open(path, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: Unable to open: '%s'", path);
    return -1;
  }
  ssize_t w = write(fd, data, len);
  if (w < 0) {
    bs_write_log("batterysecret-E: Unable to write: '%s':%s", path, strerror(errno));
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

int create_uevent_socket() {
  int sock = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  if (sock < 0) {
    bs_write_log("batterysecret-E: Unable to create uevent socket: '%s'", strerror(errno));
    return -5;
  }
  struct sockaddr_nl addr = {};
  addr.nl_family = AF_NETLINK;
  addr.nl_pid = static_cast<uint32_t>(getpid());
  addr.nl_groups = 0xffffffffU;
  if (bind(sock, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0) {
    bs_write_log("batterysecret-E: Unable to bind uevent socket: '%s'", strerror(errno));
    close(sock);
    return -5;
  }
  return sock;
}

void init_device_config() {
  char device[PROPERTY_VALUE_MAX] = {};
  char product[PROPERTY_VALUE_MAX] = {};
  char hwc[PROPERTY_VALUE_MAX] = {};
  int dlen = property_get("ro.product.device", device, "");
  int plen = property_get("ro.product.name", product, "");
  int hlen = property_get("ro.boot.hwc", hwc, "");
  yas_bs_resolve_device_config(
      reinterpret_cast<const uint8_t *>(device), dlen > 0 ? static_cast<size_t>(dlen) : 0,
      reinterpret_cast<const uint8_t *>(product), plen > 0 ? static_cast<size_t>(plen) : 0,
      reinterpret_cast<const uint8_t *>(hwc), hlen > 0 ? static_cast<size_t>(hlen) : 0, &g_cfg);
  bs_write_log(
      "batterysecret-E: Device :'%s',remove_current_compensation = %u, "
      "reverse_authentication = %u fold_panel = %u",
      device, g_cfg.remove_current_compensation, g_cfg.reverse_authentication, g_cfg.fold_panel);
}

int check_and_set_eu_model() {
  char product[PROPERTY_VALUE_MAX] = {};
  char region[PROPERTY_VALUE_MAX] = {};
  int plen = property_get("ro.product.name", product, "");
  int rlen = property_get("persist.vendor.region.charger", region, "");

  int32_t res = yas_bs_evaluate_eu_model(
      reinterpret_cast<const uint8_t *>(product), plen > 0 ? static_cast<size_t>(plen) : 0,
      reinterpret_cast<const uint8_t *>(region), rlen > 0 ? static_cast<size_t>(rlen) : 0);

  if (res < 0) {
    if (strcmp(region, "default") == 0) {
      g_eu_region_attempts = 0;
    }
    return 0;
  }

  g_eu_region_attempts++;
  if (g_eu_region_attempts > 2) {
    return 1;
  }

  char val[8];
  int len = snprintf(val, sizeof(val), "%d\n", res);
  if (len <= 0 || write_sysfs(kEuModelPath, val, static_cast<size_t>(len)) < 0) {
    g_eu_region_attempts = 0;
    return 0;
  }
  bs_write_log("batterysecret-E: xm_is_eu_model: set is_eu_model=%d", res);
  return res;
}

int read_fg_authentic_result(int is_slave) {
  const char *path = is_slave ? kFgSlaveAuthenticPath : kFgAuthenticPath;
  char buf[16];
  if (read_sysfs(path, buf, sizeof(buf)) < 0) {
    return 0;
  }
  return atoi(buf);
}

int calc_fg_digest(int is_slave) {
  char flag_buf[8];
  int flen = snprintf(flag_buf, sizeof(flag_buf), "%d\n", is_slave ? 1 : 0);
  if (flen > 0) {
    write_sysfs(kFgVerifySlaveFlagPath, flag_buf, static_cast<size_t>(flen));
  }

  uint8_t random_32[32];
  fill_random_bytes(random_32, sizeof(random_32));

  char challenge_hex[65] = {};
  yas_bs_hex_encode(random_32, sizeof(random_32), reinterpret_cast<uint8_t *>(challenge_hex), 64);

  int fd = open(kFgVerifyDigestPath, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: Unable to open: '%s'", kFgVerifyDigestPath);
    return 0;
  }

  if (write(fd, challenge_hex, 65) < 0) {
    close(fd);
    return 0;
  }
  usleep(2000000);
  lseek(fd, 0, SEEK_SET);

  char bq_hex[65] = {};
  ssize_t n = read(fd, bq_hex, 64);
  close(fd);
  if (n < 64) {
    return 0;
  }

  uint8_t expected[32] = {};
  uint8_t bq[32] = {};
  uint8_t ok = yas_bs_verify_fg_hmac(g_cfg.fg_key_index, random_32,
                                     reinterpret_cast<const uint8_t *>(bq_hex), 64, expected, bq);
  bs_write_log(ok ? "batterysecret-E: success cale the fg digest"
                  : "batterysecret-E: failed cale the fg digest");
  return ok ? 1 : 0;
}

int verify_fg_digest(int is_slave) {
  const char *path = is_slave ? kFgSlaveAuthenticPath : kFgAuthenticPath;
  int fd = open(path, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: Unable to open: '%s'", path);
    return 0;
  }
  int result = calc_fg_digest(is_slave);
  char out[8];
  int len = snprintf(out, sizeof(out), "%d\n", result);
  if (len > 0) {
    (void)write(fd, out, static_cast<size_t>(len));
  }
  close(fd);
  return result;
}

bool usbpd_connect_with_phone() {
  char buf[64];
  if (read_sysfs(kPdIsAdapterPath, buf, sizeof(buf)) < 0) {
    return false;
  }
  if (strncmp(buf, "false", 5) == 0) {
    bs_write_log("batterysecret-E: connect with phone not do authentic");
    return true;
  }
  return false;
}

bool usbpd_connect_with_x1g() {
  char buf[64];
  if (read_sysfs(kX1gIdProductPath, buf, sizeof(buf)) < 0) {
    return false;
  }
  if (strncmp(buf, "5083", 4) == 0 || strncmp(buf, "50b2", 4) == 0) {
    bs_write_log("batterysecret-E: connect with X1G to do rerun authentic");
    return true;
  }
  return false;
}

int check_pd_auth() {
  char pbuf[16];
  char vbuf[16];
  if (read_sysfs(kPdVerifyProcessPath, pbuf, sizeof(pbuf)) < 0) {
    return -1;
  }
  if (read_sysfs(kPdVerifiedPath, vbuf, sizeof(vbuf)) < 0) {
    return -1;
  }
  int proc = atoi(pbuf);
  int auth = atoi(vbuf);
  bs_write_log("batterysecret-E: verify_process =%d,pd_auth =%d", proc, auth);
  return (proc == 0 && auth == 1) ? 1 : 0;
}

void set_pd_verify_process(int active) {
  char buf[4] = {};
  snprintf(buf, sizeof(buf), "%d", active ? 1 : 0);
  if (write_sysfs(kPdVerifyProcessPath, buf, sizeof(buf)) == 0) {
    bs_write_log("batterysecret-E: set verify process %d", active ? 1 : 0);
  }
}

int request_dr_dfp() {
  int fd = open(kPdDataRolePath, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: unable to open: %s, err: %s", kPdDataRolePath, strerror(errno));
    return -1;
  }

  char buf[24];
  for (int check = 0; check < 5; check++) {
    memset(buf, 0, sizeof(buf));
    lseek(fd, 0, SEEK_SET);
    if (read(fd, buf, 20) < 0) {
      close(fd);
      return -1;
    }
    bs_write_log("batterysecret-I: data_role: %s", buf);
    if (strncmp(buf, "dfp", 3) != 0) {
      break;
    }
    usleep(100000);
    if (check == 4) {
      bs_write_log("batterysecret-E: no need dr swap");
      close(fd);
      return 0;
    }
  }

  if (write(fd, "dfp", 3) < 0) {
    bs_write_log("batterysecret-E: unable to write: dfp, err: %s", strerror(errno));
    close(fd);
    return -1;
  }

  int rc = 1;
  for (int i = 0; i < 10; i++) {
    usleep(100000);
    memset(buf, 0, sizeof(buf));
    lseek(fd, 0, SEEK_SET);
    if (read(fd, buf, 20) < 0) {
      close(fd);
      return -1;
    }
    if (strncmp(buf, "dfp", 3) == 0) {
      bs_write_log("batterysecret-E: data_role is: %s", buf);
      rc = 0;
      break;
    }
  }
  close(fd);
  return rc;
}

int usbpd_dr_swap() {
  char buf[72];
  if (read_sysfs(kPdCurrentStatePath, buf, sizeof(buf)) < 0) {
    return -1;
  }
  bs_write_log("batterysecret-E: current state %s", buf);
  if (strncmp(buf, "UNKNOWN", 7) == 0) {
    return -22;
  }
  if (strncmp(buf, "SNK_Ready", 9) == 0) {
    return request_dr_dfp();
  }
  if (strncmp(buf, "SRC_Ready", 9) == 0) {
    bs_write_log("batterysecret-E: phone current state'%s', do not do verify", buf);
    return -22;
  }
  usleep(100000);
  return -11;
}

int usbpd_send_vdm_cmd(uint32_t cmd, uint32_t timeout_ms) {
  if ((cmd == 8 && g_cfg.reverse_authentication == 0) ||
      (cmd == 7 && g_cfg.remove_current_compensation == 0)) {
    return 0;
  }

  // Wait for non-zero VDM state (ensure adapter is still plugged in).
  int fd = open(kPdRequestVdmPath, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: Unable to open: '%s'", kPdRequestVdmPath);
    return -1;
  }
  char vbuf[72];
  bool ready = false;
  for (int retry = 0; retry < 5; retry++) {
    memset(vbuf, 0, sizeof(vbuf));
    lseek(fd, 0, SEEK_SET);
    if (read(fd, vbuf, 70) < 0) {
      close(fd);
      return -1;
    }
    if (atoi(vbuf) != 0) {
      ready = true;
      break;
    }
    usleep(20000);
    bs_write_log("batterysecret-E: device plug out 0 0");
  }
  close(fd);
  if (!ready) {
    return -22;
  }

  // Verify Xiaomi SVID (0x2717).
  char svid_buf[72];
  if (read_sysfs(kPdAdapterSvidPath, svid_buf, sizeof(svid_buf)) < 0) {
    return -1;
  }
  if (!yas_bs_is_valid_xiaomi_svid(reinterpret_cast<const uint8_t *>(svid_buf), strlen(svid_buf))) {
    bs_write_log("batterysecret-E: adapter is invaled");
    return -22;
  }

  // Build request payload.
  char cmd_str[80] = {};
  int cmd_len = 0;
  if (cmd == 1 || cmd == 2 || cmd == 3 || cmd == 0xfe) {
    cmd_len = snprintf(cmd_str, sizeof(cmd_str), "%u,null", cmd);
  } else if (cmd == 4) {
    uint8_t rbyte = 0;
    fill_random_bytes(&rbyte, 1);
    g_pd_seed_idx = rbyte % 10;
    uint8_t seed[16];
    yas_bs_get_pd_seed(g_pd_seed_idx, seed);
    char hex[33] = {};
    yas_bs_hex_encode(seed, sizeof(seed), reinterpret_cast<uint8_t *>(hex), 32);
    cmd_len = snprintf(cmd_str, sizeof(cmd_str), "4,%s", hex);
  } else if (cmd == 5) {
    fill_random_bytes(g_pd_random_16, sizeof(g_pd_random_16));
    char hex[33] = {};
    yas_bs_hex_encode(g_pd_random_16, sizeof(g_pd_random_16),
                      reinterpret_cast<uint8_t *>(hex), 32);
    cmd_len = snprintf(cmd_str, sizeof(cmd_str), "5,%s", hex);
  } else if (cmd == 6 || cmd == 7) {
    cmd_len = snprintf(cmd_str, sizeof(cmd_str), "%u,0%u000000", cmd, g_pd_auth);
  } else if (cmd == 8) {
    if (g_pd_auth == 0) {
      return 0;
    }
    char hex[33] = {};
    yas_bs_hex_encode(g_pd_reverse_16, sizeof(g_pd_reverse_16),
                      reinterpret_cast<uint8_t *>(hex), 32);
    cmd_len = snprintf(cmd_str, sizeof(cmd_str), "8,%s", hex);
  } else {
    bs_write_log("batterysecret-E: cmd is not support: %u", cmd);
    return -22;
  }

  fd = open(kPdRequestVdmPath, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    bs_write_log("batterysecret-E: Unable to open: '%s'", kPdRequestVdmPath);
    return -1;
  }
  if (cmd_len > 0 && write(fd, cmd_str, static_cast<size_t>(cmd_len)) < 0) {
    bs_write_log("batterysecret-E: Unable to write: '%s'", cmd_str);
    close(fd);
    return -1;
  }

  const int64_t start_ms = monotonic_ms();
  usleep(10000);

  for (int retry = 0; retry < 500; retry++) {
    memset(vbuf, 0, sizeof(vbuf));
    lseek(fd, 0, SEEK_SET);
    if (read(fd, vbuf, 70) < 0) {
      close(fd);
      return -1;
    }

    int curr_state = atoi(vbuf);
    char resp[128] = {};
    (void)sscanf(vbuf, "%d,%127s", &curr_state, resp);

    if (curr_state == 0) {
      bs_write_log("batterysecret-E: retry: %d, curr_state: 0 0", retry);
      close(fd);
      return -22;
    }
    if (curr_state == static_cast<int>(cmd) + 100) {
      bs_write_log("batterysecret-E: cmd: %u, returned USBPD_UVDM_CMD_NAK", cmd);
      close(fd);
      return -100;
    }
    if (curr_state == static_cast<int>(cmd)) {
      if (cmd == 8 && g_cfg.reverse_authentication != 0) {
        bs_write_log("batterysecret-E: reverse authenticaon result:%d", atoi(resp));
      } else if (cmd == 5) {
        char id_buf[72];
        if (read_sysfs(kPdAdapterIdPath, id_buf, sizeof(id_buf)) >= 8) {
          uint8_t exp16[16] = {};
          uint8_t adp16[16] = {};
          uint8_t ok = yas_bs_verify_pd_hmac(
              g_pd_seed_idx, g_pd_random_16, reinterpret_cast<const uint8_t *>(id_buf),
              strlen(id_buf), reinterpret_cast<const uint8_t *>(resp), strlen(resp), exp16, adp16,
              g_pd_reverse_16);
          g_pd_auth = ok ? 1U : 0U;
          bs_write_log(ok ? "batterysecret-E: success to verify pd digest"
                          : "batterysecret-E: failed to verify pd digest");
        } else {
          g_pd_auth = 0;
        }
      }
      close(fd);
      return 0;
    }

    int64_t elapsed_ms = monotonic_ms() - start_ms;
    if (elapsed_ms > 200 && (curr_state % 50) != static_cast<int>(cmd)) {
      bs_write_log("batterysecret-E: cmd: %u, curr_state: %d, need resend cmd", cmd, curr_state);
      close(fd);
      return -11;
    }
    if (elapsed_ms >= static_cast<int64_t>(timeout_ms)) {
      bs_write_log("batterysecret-E: cmd: %u curr_state: %d, retry: %d, time_diff_ms: %lld", cmd,
                   curr_state, retry, static_cast<long long>(elapsed_ms));
      close(fd);
      return -100;
    }
    usleep(10000);
  }

  close(fd);
  return 0;
}

int usbpd_communication() {
  bs_write_log("batterysecret-E: conmunication begin");
  uint32_t count = yas_bs_vdm_step_count();
  int resend_counts[10] = {};

  for (uint32_t i = 0; i < count && i < 10; i++) {
    uint32_t action = yas_bs_vdm_step_action(&g_cfg, i);
    if (action == 1) {
      continue;
    }
    if (action == 2) {
      break;
    }
    YasBsVdmStep step = {};
    if (!yas_bs_get_vdm_step(i, &step)) {
      break;
    }
    bs_write_log("batterysecret-E: send cmd: %u, timeout_ms: %u, resend: %d", step.cmd,
                 step.timeout_ms, resend_counts[i]);
    int rc = usbpd_send_vdm_cmd(step.cmd, step.timeout_ms);
    if (rc < 0) {
      bs_write_log("batterysecret-E: failed send cmd: %u, rc: %d", step.cmd, rc);
      if (rc == -11 && resend_counts[i] < 1) {
        resend_counts[i]++;
        i--;
      } else if (i != 0 && rc != -100) {
        return rc;
      }
    }
  }
  return 0;
}

void verify_pd_digest(uint32_t real_type_idx) {
  if ((real_type_idx & ~1U) != 10U) {
    g_pd_verify_done = 0;
    g_pd_auth = 0;
    return;
  }
  bs_write_log("batterysecret-E: verify_pd_digest start,type: '%u'", real_type_idx);

  if (g_pd_verify_done != 0) {
    char vbuf[72];
    char obuf[72];
    if (read_sysfs(kPdRequestVdmPath, vbuf, sizeof(vbuf)) < 0 ||
        read_sysfs(kUsbOnlinePath, obuf, sizeof(obuf)) < 0) {
      return;
    }
    int vdm_state = atoi(vbuf);
    int usb_online = atoi(obuf);
    if (vdm_state == 0 && usb_online == 0) {
      bs_write_log("batterysecret-E: curr_state is disconnect");
      g_pd_verify_done = 0;
      g_pd_auth = 0;
      return;
    }
    if (vdm_state == 0 && g_pd_auth != 0) {
      bs_write_log(
          "batterysecret-E: curr_state is disconnect but pd_verified is pass, need redo auth");
      g_pd_verify_done = 0;
    }
    if (g_pd_verify_done != 0) {
      return;
    }
  }

  if (check_pd_auth() == 1) {
    return;
  }

  set_pd_verify_process(1);
  if (!usbpd_connect_with_phone()) {
    int rc = -1;
    for (int attempt = 0; attempt < 4; attempt++) {
      do {
        rc = usbpd_dr_swap();
      } while (rc == -11);
      if (rc >= 0) {
        break;
      }
    }
    if (rc == 0) {
      usbpd_communication();
    } else {
      g_pd_auth = 0;
    }
  } else {
    g_pd_auth = 0;
  }

  g_pd_verify_done = 1;
  bs_write_log("batterysecret-E: pd-auth: %u", g_pd_auth);
  set_pd_verify_process(0);

  char out[16] = {};
  int len = snprintf(out, sizeof(out), "%u", g_pd_auth);
  if (len > 0) {
    write_sysfs(kPdVerifiedPath, out, static_cast<size_t>(len));
  }
}

void handle_real_type_check(bool run_fg_auth_on_plug) {
  char buf[64];
  if (read_sysfs(kRealTypePath, buf, sizeof(buf)) < 0) {
    return;
  }
  uint32_t type_idx = yas_bs_parse_real_type(reinterpret_cast<const uint8_t *>(buf), strlen(buf));
  if (run_fg_auth_on_plug && type_idx != 0 && g_cfg.skip_fg_auth == 0) {
    if (g_fg_auth_master == 0) {
      g_fg_auth_master = verify_fg_digest(0);
    }
    if (g_cfg.fold_panel != 0 && g_fg_auth_slave == 0) {
      g_fg_auth_slave = verify_fg_digest(1);
    }
  }
  verify_pd_digest(type_idx);
}

void handle_uevent(const uint8_t *buf, size_t len) {
  uint32_t trig = yas_bs_parse_uevent_trigger(buf, len);
  if (trig == 0) {
    return;
  }
  if (trig == 1 && g_cfg.is_xuanyuan != 0) {
    if (!usbpd_connect_with_phone()) {
      if (g_last_pdo2_evt == 0 && usbpd_connect_with_x1g()) {
        g_pd_verify_done = 0;
        bs_write_log(
            "batterysecret-E: last_pdo2_evt:%d, pdo2_evt:1, verify_done:0, do authentic again...",
            g_last_pdo2_evt);
      }
      g_last_pdo2_evt = 1;
    } else {
      g_last_pdo2_evt = 0;
    }
  }
  handle_real_type_check(true);
}

}  // namespace

int main() {
  init_device_config();

  if (g_cfg.skip_fg_auth == 0) {
    g_fg_auth_master = read_fg_authentic_result(0);
    for (int i = 0; i < 9 && g_fg_auth_master != 1; i++) {
      g_fg_auth_master = verify_fg_digest(0);
    }
    if (g_cfg.fold_panel != 0) {
      usleep(1000000);
      g_fg_auth_slave = read_fg_authentic_result(1);
      for (int i = 0; i < 9 && g_fg_auth_slave != 1; i++) {
        g_fg_auth_slave = verify_fg_digest(1);
      }
    }
  }

  handle_real_type_check(false);

  int sock = create_uevent_socket();
  if (sock < 0) {
    bs_write_log("batterysecret-E: uevent socket create error: %d", sock);
    return sock;
  }

  while (true) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    int rc = select(sock + 1, &rfds, nullptr, nullptr, nullptr);
    if (rc < 0) {
      if (errno == EINTR) {
        bs_write_log("batterysecret-E: EINTR occurred");
        continue;
      }
      bs_write_log("batterysecret-E: select error: '%s'", strerror(errno));
      break;
    }
    if (FD_ISSET(sock, &rfds)) {
      memset(g_uevent_buf, 0, sizeof(g_uevent_buf));
      ssize_t n = recvfrom(sock, g_uevent_buf, sizeof(g_uevent_buf) - 1, 0, nullptr, nullptr);
      if (n < 0) {
        bs_write_log("batterysecret-E: recv error: '%s'", strerror(errno));
        close(sock);
        return -1;
      }
      handle_uevent(g_uevent_buf, static_cast<size_t>(n));
      if (g_cfg.support_eea_charge != 0 && g_eu_model_done == 0) {
        g_eu_model_done = check_and_set_eu_model();
      }
    }
  }

  bs_write_log("batterysecret-E: --- end battery info ---");
  close(sock);
  return 0;
}
