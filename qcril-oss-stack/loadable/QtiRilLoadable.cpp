// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room C++20 OSS replacement for libQtiRilLoadable.so.
//
// Design:
// - 100% mangled C++ ABI and byte-for-byte class layout parity with
//   qcrild_libqcrilnr.so and all vendor QTI RIL loadable consumers.
// - Standard POSIX dlopen(RTLD_NOW | RTLD_GLOBAL) / dlsym / dlclose.
// - ARM64 hardware CRC32C (__crc32cd / __crc32cb) fast hashing for
//   module-name and symbol-name lookups.
// - Zero proprietary dependencies (uses Android liblog instead of
//   proprietary libqcrilNrLogger.so).

#include <any>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <dlfcn.h>
#include <unistd.h>

#include <android/log.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#include <sys/auxv.h>
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif
#endif

// Forward declaration matching global C ABI struct returned by loadable_init().
struct LoadableHeader;

namespace {

constexpr const char* kLogTag = "RIL-PluginManager";

// Software CRC32C (Castagnoli, 0x82F63B78) fallback if HW CRC32 is absent.
[[maybe_unused]] uint32_t crc32cSoftware(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char c : sv) {
        crc ^= static_cast<uint32_t>(c);
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

#if defined(__aarch64__)
__attribute__((target("crc")))
uint32_t crc32cArm64Hw(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    const auto* ptr = reinterpret_cast<const uint8_t*>(sv.data());
    std::size_t len = sv.size();

    while (len >= 8) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32cd(crc, chunk);
        ptr += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32cw(crc, chunk);
        ptr += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32ch(crc, chunk);
        ptr += 2;
        len -= 2;
    }
    if (len == 1) {
        crc = __crc32cb(crc, *ptr);
    }
    return ~crc;
}

bool hasArm64HwCrc32() noexcept {
    static const bool supported = (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0;
    return supported;
}
#endif

inline uint32_t fastModuleNameCrc32(std::string_view name) noexcept {
#if defined(__aarch64__)
    if (__builtin_expect(hasArm64HwCrc32(), 1)) {
        return crc32cArm64Hw(name);
    }
#endif
    return crc32cSoftware(name);
}

// Empty-base-optimizable hash functor so std::unordered_map retains the exact
// 40-byte libc++ layout while hashing symbol/module names via HW __crc32cd.
struct Crc32StringHash {
    std::size_t operator()(const std::string& s) const noexcept {
        return static_cast<std::size_t>(fastModuleNameCrc32(s));
    }
};

// Internal CRC32C-indexed fast lookup cache for loaded module handles by name.
class ModuleFastIndex {
public:
    struct Entry {
        std::string name;
        std::string resolvedPath;
    };

    static ModuleFastIndex& instance() {
        static ModuleFastIndex idx;
        return idx;
    }

    void record(const std::string& name, const std::string& resolvedPath) {
        const uint32_t key = fastModuleNameCrc32(name);
        std::lock_guard<std::mutex> lock(mutex_);
        auto& bucket = buckets_[key];
        for (auto& e : bucket) {
            if (e.name == name) {
                e.resolvedPath = resolvedPath;
                return;
            }
        }
        bucket.push_back(Entry{name, resolvedPath});
    }

    bool lookup(const std::string& name, std::string& outPath) const {
        const uint32_t key = fastModuleNameCrc32(name);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = buckets_.find(key);
        if (it == buckets_.end()) {
            return false;
        }
        for (const auto& e : it->second) {
            if (e.name == name) {
                outPath = e.resolvedPath;
                return true;
            }
        }
        return false;
    }

    void erase(const std::string& name) {
        const uint32_t key = fastModuleNameCrc32(name);
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = buckets_.find(key);
        if (it == buckets_.end()) {
            return;
        }
        auto& bucket = it->second;
        for (auto bit = bucket.begin(); bit != bucket.end(); ++bit) {
            if (bit->name == name) {
                bucket.erase(bit);
                break;
            }
        }
        if (bucket.empty()) {
            buckets_.erase(it);
        }
    }

private:
    mutable std::mutex mutex_;
    std::unordered_map<uint32_t, std::vector<Entry>> buckets_;
};

}  // namespace

// Exported global helper matching:
// _Z11loadLibraryRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE
void* loadLibrary(const std::string& path) {
    return dlopen(path.c_str(), RTLD_NOW | RTLD_GLOBAL);
}

namespace QtiRil {
namespace Loadable {

class SearchPath {
public:
    static bool fileAccessible(std::string dir, std::string filename);
};

bool SearchPath::fileAccessible(std::string dir, std::string filename) {
    if (dir.empty()) {
        dir = ".";
    }
    std::string fullPath;
    fullPath.reserve(dir.size() + 1 + filename.size());
    fullPath.append(dir);
    fullPath.push_back('/');
    fullPath.append(filename);
    return access(fullPath.c_str(), R_OK) == 0;
}

class ModuleHandle : public std::enable_shared_from_this<ModuleHandle> {
public:
    template <typename Fn>
    class ModuleSym {
    public:
        ModuleSym(std::shared_ptr<ModuleHandle> mod, std::string symName, Fn* fnPtr)
            : module_(std::move(mod)), name_(std::move(symName)), fn_(fnPtr) {}

        Fn* get() const noexcept { return fn_; }

    private:
        std::shared_ptr<ModuleHandle> module_;  // +0x00 (16 bytes)
        std::string name_;                      // +0x10 (24 bytes)
        Fn* fn_;                                // +0x28 (8 bytes)
    };

    explicit ModuleHandle(std::string path);
    ~ModuleHandle();

    void* findSymbol(std::string symName);

    template <typename Fn>
    std::shared_ptr<ModuleSym<Fn>> getSymbol(const std::string& symName) {
        if (handle_ == nullptr) {
            return nullptr;
        }
        auto it = symbols_.find(symName);
        if (it != symbols_.end()) {
            if (auto* weakPtr = std::any_cast<std::weak_ptr<ModuleSym<Fn>>>(&it->second)) {
                if (auto locked = weakPtr->lock()) {
                    return locked;
                }
            }
        }

        void* rawSym = findSymbol(symName);
        if (rawSym == nullptr) {
            return nullptr;
        }

        auto* fnPtr = reinterpret_cast<Fn*>(rawSym);
        auto sym = std::make_shared<ModuleSym<Fn>>(shared_from_this(), symName, fnPtr);
        symbols_[symName] = std::weak_ptr<ModuleSym<Fn>>(sym);
        return sym;
    }

    bool isLoaded() const noexcept { return handle_ != nullptr; }

private:
    void* handle_;                                                    // +0x10 (8 bytes)
    std::unordered_map<std::string, std::any, Crc32StringHash> symbols_;  // +0x18 (40 bytes)
};

ModuleHandle::ModuleHandle(std::string path)
    : handle_(nullptr), symbols_() {
    handle_ = loadLibrary(path);
}

ModuleHandle::~ModuleHandle() {
    if (handle_ != nullptr) {
        dlclose(handle_);
        handle_ = nullptr;
    }
}

void* ModuleHandle::findSymbol(std::string symName) {
    if (handle_ == nullptr) {
        return nullptr;
    }
    return dlsym(handle_, symName.c_str());
}

// Binary-compatible layout with caller-constructed LoadableModule in qcrild_libqcrilnr.so.
struct LoadableModule {
    std::string name;                                                        // +0x00 (24 bytes)
    std::string searchPathRaw;                                               // +0x18 (24 bytes)
    std::vector<std::string> searchPaths;                                    // +0x30 (24 bytes)
    std::string fileName;                                                    // +0x48 (24 bytes)
    std::string fullPath;                                                    // +0x60 (24 bytes)
    std::shared_ptr<ModuleHandle> handle;                                    // +0x78 (16 bytes)
    std::shared_ptr<ModuleHandle::ModuleSym<LoadableHeader*()>> initSym;     // +0x88 (16 bytes)
    std::shared_ptr<ModuleHandle::ModuleSym<int()>> deinitSym;               // +0x98 (16 bytes)
    LoadableHeader* header;                                                  // +0xa8 (8 bytes)
};

class PluginRegistry {
public:
    struct PluginEntry {
        std::string name;                       // +0x00 (24 bytes)
        bool mandatory;                         // +0x18 (1 byte + 7 pad)
        std::size_t order;                      // +0x20 (8 bytes)
        std::shared_ptr<LoadableModule> module; // +0x28 (16 bytes)
    };

    PluginRegistry() = default;
    PluginRegistry(const PluginRegistry&) = default;
    PluginRegistry& operator=(const PluginRegistry&) = default;
    ~PluginRegistry() = default;

    void add(std::string name, std::shared_ptr<LoadableModule> module);
    void add(std::string name, std::shared_ptr<LoadableModule> module, bool mandatory,
             std::size_t order);
    std::size_t size();
    void foreach(std::function<void(std::string, std::shared_ptr<LoadableModule>, bool,
                                    std::size_t)> cb);

private:
    std::multimap<std::size_t, PluginEntry> plugins_;  // +0x00 (24 bytes)
};

void PluginRegistry::add(std::string name, std::shared_ptr<LoadableModule> module) {
    PluginEntry entry{std::move(name), false, 0, std::move(module)};
    plugins_.emplace(0, std::move(entry));
}

void PluginRegistry::add(std::string name, std::shared_ptr<LoadableModule> module, bool mandatory,
                         std::size_t order) {
    PluginEntry entry{std::move(name), mandatory, order, std::move(module)};
    plugins_.emplace(order, std::move(entry));
}

std::size_t PluginRegistry::size() {
    return plugins_.size();
}

void PluginRegistry::foreach(
    std::function<void(std::string, std::shared_ptr<LoadableModule>, bool, std::size_t)> cb) {
    if (!cb) {
        return;
    }
    for (const auto& kv : plugins_) {
        const PluginEntry& entry = kv.second;
        cb(entry.name, entry.module, entry.mandatory, entry.order);
    }
}

class PluginManager {
public:
    explicit PluginManager(const PluginRegistry& registry);

    void load();
    int init();
    int deinit();
    void unload();

private:
    PluginRegistry registry_;  // +0x00 (24 bytes)
};

PluginManager::PluginManager(const PluginRegistry& registry) : registry_(registry) {}

void PluginManager::load() {
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Loading plugins...");

    registry_.foreach([](std::string name, std::shared_ptr<LoadableModule> mod, bool mandatory,
                         std::size_t /*order*/) {
        if (!mod || mod->handle) {
            return;
        }

        __android_log_print(ANDROID_LOG_INFO, kLogTag, "Loading %s module %s",
                            mandatory ? "mandatory" : "optional", name.c_str());

        std::string resolvedPath;
        if (!ModuleFastIndex::instance().lookup(name, resolvedPath) ||
            access(resolvedPath.c_str(), R_OK) != 0) {
            resolvedPath.clear();
            for (const auto& dir : mod->searchPaths) {
                if (SearchPath::fileAccessible(dir, mod->fileName)) {
                    const std::string& effectiveDir = dir.empty() ? std::string(".") : dir;
                    resolvedPath.reserve(effectiveDir.size() + 1 + mod->fileName.size());
                    resolvedPath.append(effectiveDir);
                    resolvedPath.push_back('/');
                    resolvedPath.append(mod->fileName);
                    break;
                }
            }
            if (!resolvedPath.empty()) {
                ModuleFastIndex::instance().record(name, resolvedPath);
            }
        }

        if (!resolvedPath.empty()) {
            mod->fullPath = resolvedPath;
            mod->handle = std::make_shared<ModuleHandle>(mod->fullPath);
            if (mod->handle && mod->handle->isLoaded()) {
                mod->initSym = mod->handle->getSymbol<LoadableHeader*()>("loadable_init");
                mod->deinitSym = mod->handle->getSymbol<int()>("loadable_deinit");
            } else {
                mod->handle.reset();
            }
        }

        const bool loaded = (mod->handle != nullptr);
        if (mandatory && !loaded) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                                "Unable to load mandatory module %s", name.c_str());
            std::abort();
        }

        __android_log_print(ANDROID_LOG_DEBUG, kLogTag, "%s module %s %sloaded",
                            mandatory ? "Mandatory" : "Optional", name.c_str(),
                            loaded ? "" : "not ");
    });
}

int PluginManager::init() {
    registry_.foreach([](std::string /*name*/, std::shared_ptr<LoadableModule> mod,
                         bool /*mandatory*/, std::size_t /*order*/) {
        if (!mod || !mod->handle || !mod->initSym) {
            return;
        }
        auto* fn = mod->initSym->get();
        if (fn != nullptr) {
            mod->header = fn();
        }
    });
    return 0;
}

int PluginManager::deinit() {
    registry_.foreach([](std::string /*name*/, std::shared_ptr<LoadableModule> mod,
                         bool /*mandatory*/, std::size_t /*order*/) {
        if (!mod || !mod->handle || !mod->deinitSym) {
            return;
        }
        auto* fn = mod->deinitSym->get();
        if (fn != nullptr) {
            fn();
        }
    });
    return 0;
}

void PluginManager::unload() {
    registry_.foreach([](std::string name, std::shared_ptr<LoadableModule> mod,
                         bool /*mandatory*/, std::size_t /*order*/) {
        if (!mod || !mod->handle) {
            return;
        }
        mod->initSym.reset();
        mod->deinitSym.reset();
        mod->handle.reset();
        mod->header = nullptr;
        ModuleFastIndex::instance().erase(name);
    });
}

// Compile-time ABI layout verification against proprietary libQtiRilLoadable.so
// and qcrild_libqcrilnr.so (ARM64 Android 35 / libc++).
static_assert(sizeof(PluginRegistry::PluginEntry) == 0x38,
              "PluginEntry size mismatch");
static_assert(offsetof(PluginRegistry::PluginEntry, name) == 0x00,
              "PluginEntry::name offset mismatch");
static_assert(offsetof(PluginRegistry::PluginEntry, mandatory) == 0x18,
              "PluginEntry::mandatory offset mismatch");
static_assert(offsetof(PluginRegistry::PluginEntry, order) == 0x20,
              "PluginEntry::order offset mismatch");
static_assert(offsetof(PluginRegistry::PluginEntry, module) == 0x28,
              "PluginEntry::module offset mismatch");

static_assert(sizeof(PluginRegistry) == 0x18, "PluginRegistry size mismatch");
static_assert(sizeof(PluginManager) == 0x18, "PluginManager size mismatch");
static_assert(sizeof(ModuleHandle) == 0x40, "ModuleHandle size mismatch");
static_assert(sizeof(ModuleHandle::ModuleSym<LoadableHeader*()>) == 0x30,
              "ModuleSym<LoadableHeader*()> size mismatch");
static_assert(sizeof(ModuleHandle::ModuleSym<int()>) == 0x30,
              "ModuleSym<int()> size mismatch");

static_assert(sizeof(LoadableModule) == 0xb0, "LoadableModule size mismatch");
static_assert(offsetof(LoadableModule, name) == 0x00, "LoadableModule::name offset mismatch");
static_assert(offsetof(LoadableModule, searchPathRaw) == 0x18,
              "LoadableModule::searchPathRaw offset mismatch");
static_assert(offsetof(LoadableModule, searchPaths) == 0x30,
              "LoadableModule::searchPaths offset mismatch");
static_assert(offsetof(LoadableModule, fileName) == 0x48,
              "LoadableModule::fileName offset mismatch");
static_assert(offsetof(LoadableModule, fullPath) == 0x60,
              "LoadableModule::fullPath offset mismatch");
static_assert(offsetof(LoadableModule, handle) == 0x78,
              "LoadableModule::handle offset mismatch");
static_assert(offsetof(LoadableModule, initSym) == 0x88,
              "LoadableModule::initSym offset mismatch");
static_assert(offsetof(LoadableModule, deinitSym) == 0x98,
              "LoadableModule::deinitSym offset mismatch");
static_assert(offsetof(LoadableModule, header) == 0xa8,
              "LoadableModule::header offset mismatch");

}  // namespace Loadable
}  // namespace QtiRil
