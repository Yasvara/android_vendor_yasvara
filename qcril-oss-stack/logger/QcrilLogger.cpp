/*
 * Copyright (C) 2026 The Yasvara Project
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Clean-room C++20 OSS replacement for libqcrilNrLogger.so.
 * Fast-paths QCRIL logging directly to Android liblog (LOG_ID_RADIO)
 * without libdiag.so overhead, with ARM64 HW __crc32cd logger-factory lookup.
 */

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include <sys/prctl.h>
#include <unistd.h>

#include <log/log.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#endif

// Global ABI-compatible log level name table (9 entries, 72 bytes on LP64).
const char* LogLevel_names[9] = {
    "ESSENTIAL ",
    "VERBOSE   ",
    "DEBUG     ",
    "INFO      ",
    "WARN      ",
    "HIGH      ",
    "FATAL     ",
    "ADDITIONAL",
    "MAX       ",
};

namespace qti::ril::logger {

enum LogLevel : int {
    LVL_ESSENTIAL  = 0,
    LVL_VERBOSE    = 1,
    LVL_DEBUG      = 2,
    LVL_INFO       = 3,
    LVL_WARN       = 4,
    LVL_HIGH       = 5,
    LVL_FATAL      = 6,
    LVL_ADDITIONAL = 7,
    LVL_MAX        = 8,
};

namespace {

constexpr uint32_t kCrc32cPoly = 0x82F63B78u;

constexpr uint32_t crc32cConstexpr(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char byte : sv) {
        crc ^= static_cast<uint32_t>(byte);
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (kCrc32cPoly & mask);
        }
    }
    return ~crc;
}

#if defined(__aarch64__)
[[gnu::target("crc")]] uint32_t hashLoggerName(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    const auto* ptr = reinterpret_cast<const uint8_t*>(sv.data());
    size_t remaining = sv.size();

    while (remaining >= 8) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32cd(crc, chunk);
        ptr += 8;
        remaining -= 8;
    }
    if (remaining >= 4) {
        uint32_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32cw(crc, chunk);
        ptr += 4;
        remaining -= 4;
    }
    if (remaining >= 2) {
        uint16_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32ch(crc, chunk);
        ptr += 2;
        remaining -= 2;
    }
    if (remaining == 1) {
        crc = __crc32cb(crc, *ptr);
    }
    return ~crc;
}
#else
inline uint32_t hashLoggerName(std::string_view sv) noexcept {
    return crc32cConstexpr(sv);
}
#endif

constexpr uint32_t kHashAndroid = crc32cConstexpr("android");
constexpr uint32_t kHashDiag    = crc32cConstexpr("diag");
constexpr uint32_t kHashStdout  = crc32cConstexpr("stdout");

static_assert(kHashAndroid != kHashDiag);
static_assert(kHashAndroid != kHashStdout);
static_assert(kHashDiag != kHashStdout);

constexpr int mapToAndroidPriority(LogLevel lvl) noexcept {
    switch (lvl) {
        case LVL_ESSENTIAL:
        case LVL_INFO:
            return ANDROID_LOG_INFO;
        case LVL_VERBOSE:
            return ANDROID_LOG_VERBOSE;
        case LVL_DEBUG:
        case LVL_ADDITIONAL:
            return ANDROID_LOG_DEBUG;
        case LVL_WARN:
            return ANDROID_LOG_WARN;
        case LVL_HIGH:
            return ANDROID_LOG_ERROR;
        case LVL_FATAL:
            return ANDROID_LOG_FATAL;
        case LVL_MAX:
        default:
            return ANDROID_LOG_DEBUG;
    }
}

inline const char* effectiveTag(const char* tag) noexcept {
    return (tag != nullptr && tag[0] != '\0') ? tag : "RILQ";
}

inline void writeRadioLog(LogLevel lvl, const char* tag, const char* msg) noexcept {
    __android_log_buf_write(LOG_ID_RADIO, mapToAndroidPriority(lvl),
                            effectiveTag(tag), msg != nullptr ? msg : "");
}

std::mutex& registryMutex() {
    static std::mutex mu;
    return mu;
}

std::mutex& loggerConfigMutex() {
    static std::mutex mu;
    return mu;
}

}  // namespace

class LoggerImpl {
  public:
    explicit LoggerImpl(const std::string& name);
    virtual ~LoggerImpl() = default;

    virtual void vlog(LogLevel lvl, const char* tag, const char* msg) = 0;

    void registerParam(const std::string& name, const std::string& description);

    const std::string& getName() const noexcept { return name_; }

  protected:
    std::string name_;
    LogLevel maxLevel_{LVL_MAX};
};

class LoggerFactory {
  public:
    explicit LoggerFactory(const std::string& name);
    LoggerFactory(const LoggerFactory& other);
    virtual ~LoggerFactory();

    virtual std::shared_ptr<LoggerImpl> getLoggerImpl() = 0;

    static std::map<std::string, LoggerFactory*>& loggerFactories();
    static LoggerFactory* getLoggerFactory(const std::string& name);
    static std::shared_ptr<LoggerImpl> getLogger(const std::string& name);

  protected:
    std::string name_;
};

class StdoutLogger : virtual public LoggerImpl {
  public:
    StdoutLogger();
    ~StdoutLogger() override = default;

    void vlog(LogLevel lvl, const char* tag, const char* msg) override;
};

class StdoutLoggerFactory : virtual public LoggerFactory {
  public:
    StdoutLoggerFactory() : LoggerFactory("stdout") {}
    ~StdoutLoggerFactory() override = default;

    std::shared_ptr<LoggerImpl> getLoggerImpl() override;

    static StdoutLoggerFactory& instance() {
        static StdoutLoggerFactory factory;
        return factory;
    }
};

namespace android {

class AndroidLogger : virtual public LoggerImpl {
  public:
    AndroidLogger();
    ~AndroidLogger() override = default;

    void vlog(LogLevel lvl, const char* tag, const char* msg) override;
};

class AndroidLoggerFactory : virtual public LoggerFactory {
  public:
    AndroidLoggerFactory();
    ~AndroidLoggerFactory() override;

    std::shared_ptr<LoggerImpl> getLoggerImpl() override;
    static std::shared_ptr<LoggerImpl> theLogger();

    static AndroidLoggerFactory factory;
};

}  // namespace android

namespace diag {

class DiagLogger : virtual public LoggerImpl {
  public:
    DiagLogger();
    ~DiagLogger() override;

    void vlog(LogLevel lvl, const char* tag, const char* msg) override;
};

class DiagLoggerFactory : virtual public LoggerFactory {
  public:
    DiagLoggerFactory();
    ~DiagLoggerFactory() override;

    std::shared_ptr<LoggerImpl> getLoggerImpl() override;
    static std::shared_ptr<LoggerImpl> theLogger();

    static DiagLoggerFactory factory;
};

}  // namespace diag

class Logger {
  public:
    static void init();
    static void log(LogLevel lvl, const char* tag, const char* fmt, ...);
    static void setParams(const std::string& name, ...);
    static bool setDefault(const std::string& name);

    static std::shared_ptr<LoggerImpl> defaultLogger;
    static bool debugLogger;
    static bool isAdditionalLogOn;
    static std::string prefix;
    static thread_local char log_buf[1024];
};

namespace {

std::atomic<LoggerImpl*> gActiveLogger{nullptr};

}  // namespace

// --- LoggerImpl ---

LoggerImpl::LoggerImpl(const std::string& name) : name_(name) {}

void LoggerImpl::registerParam(const std::string& /*name*/,
                               const std::string& /*description*/) {}

// --- LoggerFactory ---

std::map<std::string, LoggerFactory*>& LoggerFactory::loggerFactories() {
    static std::map<std::string, LoggerFactory*> factories;
    return factories;
}

LoggerFactory::LoggerFactory(const std::string& name) : name_(name) {
    std::lock_guard<std::mutex> lock(registryMutex());
    loggerFactories()[name_] = this;
}

LoggerFactory::LoggerFactory(const LoggerFactory& other) : name_(other.name_) {}

LoggerFactory::~LoggerFactory() {
    std::lock_guard<std::mutex> lock(registryMutex());
    auto& factories = loggerFactories();
    auto it = factories.find(name_);
    if (it != factories.end() && it->second == this) {
        factories.erase(it);
    }
}

LoggerFactory* LoggerFactory::getLoggerFactory(const std::string& name) {
    const std::string_view sv(name);
    switch (hashLoggerName(sv)) {
        case kHashAndroid:
            if (sv == "android") {
                return &android::AndroidLoggerFactory::factory;
            }
            break;
        case kHashDiag:
            if (sv == "diag") {
                return &diag::DiagLoggerFactory::factory;
            }
            break;
        case kHashStdout:
            if (sv == "stdout") {
                return &StdoutLoggerFactory::instance();
            }
            break;
        default:
            break;
    }

    std::lock_guard<std::mutex> lock(registryMutex());
    auto& factories = loggerFactories();
    auto it = factories.find(name);
    return (it != factories.end()) ? it->second : nullptr;
}

std::shared_ptr<LoggerImpl> LoggerFactory::getLogger(const std::string& name) {
    LoggerFactory* factory = getLoggerFactory(name);
    return (factory != nullptr) ? factory->getLoggerImpl() : nullptr;
}

// --- StdoutLogger / StdoutLoggerFactory ---

StdoutLogger::StdoutLogger() : LoggerImpl("stdout") {}

void StdoutLogger::vlog(LogLevel lvl, const char* tag, const char* msg) {
    const int idx = (lvl >= LVL_ESSENTIAL && lvl <= LVL_MAX) ? static_cast<int>(lvl) : 0;
    std::fprintf(stdout, "[%s:%s]: %s\n", LogLevel_names[idx],
                 effectiveTag(tag), msg != nullptr ? msg : "");
}

std::shared_ptr<LoggerImpl> StdoutLoggerFactory::getLoggerImpl() {
    static std::shared_ptr<LoggerImpl> impl = std::make_shared<StdoutLogger>();
    return impl;
}

// --- AndroidLogger / AndroidLoggerFactory ---

namespace android {

AndroidLogger::AndroidLogger() : LoggerImpl("android") {}

void AndroidLogger::vlog(LogLevel lvl, const char* tag, const char* msg) {
    writeRadioLog(lvl, tag, msg);
}

AndroidLoggerFactory::AndroidLoggerFactory() : LoggerFactory("android") {}

AndroidLoggerFactory::~AndroidLoggerFactory() = default;

std::shared_ptr<LoggerImpl> AndroidLoggerFactory::theLogger() {
    static std::shared_ptr<LoggerImpl> impl = std::make_shared<AndroidLogger>();
    return impl;
}

std::shared_ptr<LoggerImpl> AndroidLoggerFactory::getLoggerImpl() {
    return theLogger();
}

AndroidLoggerFactory AndroidLoggerFactory::factory;

}  // namespace android

// --- DiagLogger / DiagLoggerFactory (libdiag-free fast-path to liblog) ---

namespace diag {

DiagLogger::DiagLogger() : LoggerImpl("diag") {}

DiagLogger::~DiagLogger() = default;

void DiagLogger::vlog(LogLevel lvl, const char* tag, const char* msg) {
    writeRadioLog(lvl, tag, msg);
}

DiagLoggerFactory::DiagLoggerFactory() : LoggerFactory("diag") {}

DiagLoggerFactory::~DiagLoggerFactory() = default;

std::shared_ptr<LoggerImpl> DiagLoggerFactory::theLogger() {
    static std::shared_ptr<LoggerImpl> impl = std::make_shared<DiagLogger>();
    return impl;
}

std::shared_ptr<LoggerImpl> DiagLoggerFactory::getLoggerImpl() {
    return theLogger();
}

DiagLoggerFactory DiagLoggerFactory::factory;

}  // namespace diag

// --- Logger ---

std::shared_ptr<LoggerImpl> Logger::defaultLogger =
    android::AndroidLoggerFactory::theLogger();
bool Logger::debugLogger = false;
bool Logger::isAdditionalLogOn = false;
std::string Logger::prefix;
thread_local char Logger::log_buf[1024] = {};

void Logger::init() {
    std::lock_guard<std::mutex> lock(loggerConfigMutex());
    if (!defaultLogger) {
        defaultLogger = android::AndroidLoggerFactory::theLogger();
    }
    gActiveLogger.store(defaultLogger.get(), std::memory_order_release);
}

bool Logger::setDefault(const std::string& name) {
    std::shared_ptr<LoggerImpl> impl = LoggerFactory::getLogger(name);
    if (!impl) {
        writeRadioLog(LVL_HIGH, "libqcrilNrLogger",
                      "Unable to find LoggerFactory for requested logger");
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(loggerConfigMutex());
        defaultLogger = std::move(impl);
        gActiveLogger.store(defaultLogger.get(), std::memory_order_release);
    }

    log(LVL_INFO, "libqcrilNrLogger", "Setting logger to %s", name.c_str());
    return true;
}

void Logger::setParams(const std::string& /*name*/, ...) {}

void Logger::log(LogLevel lvl, const char* tag, const char* fmt, ...) {
    if (lvl == LVL_ADDITIONAL && !isAdditionalLogOn) {
        return;
    }
    if (fmt == nullptr) {
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    const int written = std::vsnprintf(log_buf, sizeof(log_buf), fmt, ap);
    va_end(ap);

    if (written < 0) {
        return;
    }

    const char* payload = log_buf;
    char prefixed_buf[sizeof(log_buf) + 128];
    if (!prefix.empty()) {
        std::snprintf(prefixed_buf, sizeof(prefixed_buf), "[%s] %s",
                      prefix.c_str(), log_buf);
        payload = prefixed_buf;
    }

    LoggerImpl* active = gActiveLogger.load(std::memory_order_acquire);
    if (active != nullptr) {
        active->vlog(lvl, tag, payload);
    } else {
        writeRadioLog(lvl, tag, payload);
    }
}

// --- Thread name helper ---

const char* qcril_get_thread_name() {
    thread_local char thread_name[16] = {};
    if (prctl(PR_GET_NAME, thread_name, 0, 0, 0) != 0) {
        thread_name[0] = '\0';
    } else {
        thread_name[sizeof(thread_name) - 1] = '\0';
    }
    return thread_name;
}

}  // namespace qti::ril::logger
