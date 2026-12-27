// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoPlugin"

#include "mialgo_internal.h"

#include <dirent.h>
#include <dlfcn.h>
#include <cstring>

#include <log/log.h>

namespace mialgo2 {

// ---------------------------------------------------------------------------
// MPluginModule
// ---------------------------------------------------------------------------
MPluginModule& MPluginModule::getInstance() {
    static MPluginModule sInst;
    return sInst;
}

MPluginModule::MPluginModule() {
    loadPluginShardObject("common");
    loadPluginShardObject("streaming");
}

MPluginModule::~MPluginModule() {
    std::lock_guard<std::mutex> lk(mMutex);
    for (void* h : mHandles) {
        if (h) dlclose(h);
    }
    mHandles.clear();
}

void MPluginModule::scanFolder(const std::string& dir) {
    DIR* d = opendir(dir.c_str());
    if (!d) return;
    while (struct dirent* ent = readdir(d)) {
        const char* name = ent->d_name;
        if (std::strncmp(name, "com.xiaomi.plugin.", 18) != 0) continue;
        size_t len = std::strlen(name);
        if (len < 4 || std::strcmp(name + len - 3, ".so") != 0) continue;
        std::string fullPath = dir + "/" + name;
        if (!mScannedPaths.insert(fullPath).second) continue;
        void* h = dlopen(fullPath.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            ALOGW("MPluginModule: dlopen(%s) failed: %s", fullPath.c_str(), dlerror());
            continue;
        }
        mHandles.push_back(h);
        // Strip ".so" suffix to register logical plugin name
        std::string pluginName(name, len - 3);
        void* sym = dlsym(h, "getPluginWraper");
        if (!sym) sym = dlsym(h, "CreatePlugin");
        if (sym) {
            mFactories[pluginName] = reinterpret_cast<PluginWraper* (*)()>(sym);
        }
    }
    closedir(d);
}

void MPluginModule::registerPluginFactory(const std::string& name, PluginWraper* (*factory)()) {
    std::lock_guard<std::mutex> lk(mMutex);
    mFactories[name] = factory;
}

void MPluginModule::unregisterPluginFactory(const std::string& name) {
    std::lock_guard<std::mutex> lk(mMutex);
    mFactories.erase(name);
}

void MPluginModule::loadPluginShardObject(const std::string& group) {
    std::lock_guard<std::mutex> lk(mMutex);
    if (!mLoadedGroups.insert(group).second) return;
    scanFolder("/vendor/lib64/camera/plugins");
    scanFolder("/odm/lib64/camera/plugins");
    ALOGI("MPluginModule: loaded plugin shard group '%s' (handles=%zu)",
          group.c_str(), mHandles.size());
}

void MPluginModule::loadPluginProvider(const std::string& stage) {
    ALOGI("MPluginModule: provider stage '%s' ready", stage.c_str());
}

PluginWraper* MPluginModule::getPluginWraperByPluginName(const std::string& name) {
    std::lock_guard<std::mutex> lk(mMutex);
    auto it = mFactories.find(name);
    if (it != mFactories.end() && it->second) {
        return it->second();
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// CustomizationAdapter (loads stock `/vendor/lib64/libmialgoengine_custom.so`)
// ---------------------------------------------------------------------------
CustomizationAdapter& CustomizationAdapter::load() {
    static CustomizationAdapter sAdapter;
    return sAdapter;
}

CustomizationAdapter::CustomizationAdapter() {
    mHandle = dlopen("/vendor/lib64/libmialgoengine_custom.so", RTLD_NOW | RTLD_GLOBAL);
    if (!mHandle) {
        ALOGW("CustomizationAdapter: libmialgoengine_custom.so not loaded: %s", dlerror());
        return;
    }
    using GetInstanceFn = void* (*)();
    auto fn = reinterpret_cast<GetInstanceFn>(dlsym(mHandle, "GetInstance"));
    if (!fn) {
        ALOGW("CustomizationAdapter: GetInstance symbol missing");
        return;
    }
    mInstance = fn();
    if (mInstance) {
        // Call CustomizationManagerImpl::Init() at vtable slot [04] (+0x10 from vptr)
        void** vtbl = *reinterpret_cast<void***>(mInstance);
        using InitFn = int (*)(void*);
        auto initFn = reinterpret_cast<InitFn>(vtbl[2]);
        if (initFn) initFn(mInstance);
    }
    ALOGI("CustomizationAdapter: loaded libmialgoengine_custom.so instance=%p", mInstance);
}

void* CustomizationAdapter::getPrunerCustomization() const {
    if (!mInstance) return nullptr;
    void** vtbl = *reinterpret_cast<void***>(mInstance);
    using GetPrunerFn = void* (*)(void*);
    auto fn = reinterpret_cast<GetPrunerFn>(vtbl[3]);  // slot [05] = +0x18 from vptr
    return fn ? fn(mInstance) : nullptr;
}

void* CustomizationAdapter::getSessionCustomization() const {
    if (!mInstance) return nullptr;
    void** vtbl = *reinterpret_cast<void***>(mInstance);
    using GetSessionFn = void* (*)(void*);
    auto fn = reinterpret_cast<GetSessionFn>(vtbl[4]);  // slot [06] = +0x20 from vptr
    return fn ? fn(mInstance) : nullptr;
}

}  // namespace mialgo2
