// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "C2DolbyStore"

#include <C2Component.h>
#include <C2ComponentFactory.h>
#include <C2Config.h>
#include <C2DmaBufAllocator.h>
#include <log/log.h>
#include <util/C2InterfaceHelper.h>
#include <util/C2InterfaceUtils.h>

#include <dlfcn.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif

namespace android {

namespace {

constexpr uint32_t kCrc32cPoly = 0x82F63B78u;
constexpr uint64_t kCpuReadWriteUsage =
        static_cast<uint64_t>(C2MemoryUsage::CPU_READ) |
        static_cast<uint64_t>(C2MemoryUsage::CPU_WRITE);

constexpr uint32_t crc32cConstexpr(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char c : sv) {
        crc ^= c;
        for (int i = 0; i < 8; ++i) {
            crc = (crc >> 1) ^ (kCrc32cPoly & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

inline uint32_t crc32cRuntime(std::string_view sv) noexcept {
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
    uint32_t crc = 0xFFFFFFFFu;
    const auto* p = reinterpret_cast<const uint8_t*>(sv.data());
    size_t len = sv.size();

    while (len >= 8) {
        uint64_t chunk;
        std::memcpy(&chunk, p, sizeof(chunk));
        crc = __crc32cd(crc, chunk);
        p += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t chunk;
        std::memcpy(&chunk, p, sizeof(chunk));
        crc = __crc32cw(crc, chunk);
        p += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t chunk;
        std::memcpy(&chunk, p, sizeof(chunk));
        crc = __crc32ch(crc, chunk);
        p += 2;
        len -= 2;
    }
    if (len != 0) {
        crc = __crc32cb(crc, *p);
    }
    return ~crc;
#else
    return crc32cConstexpr(sv);
#endif
}

constexpr size_t kSlotAc4 = 0;
constexpr size_t kSlotDdp = 1;
constexpr size_t kNumDolbyLibs = 2;

constexpr std::array<const char*, kNumDolbyLibs> kDolbyLibPaths = {
    "libcodec2_soft_ac4dec.so",
    "libcodec2_soft_ddpdec.so",
};

struct KnownComponentEntry {
    uint32_t hash;
    std::string_view name;
    size_t slot;
};

constexpr KnownComponentEntry makeEntry(std::string_view name, size_t slot) noexcept {
    return KnownComponentEntry{crc32cConstexpr(name), name, slot};
}

constexpr std::array<KnownComponentEntry, 6> kKnownComponents = {{
    makeEntry("c2.dolby.ac4.decoder", kSlotAc4),
    makeEntry("OMX.dolby.ac4.decoder", kSlotAc4),
    makeEntry("c2.dolby.eac3.decoder", kSlotDdp),
    makeEntry("OMX.dolby.ac3.decoder", kSlotDdp),
    makeEntry("OMX.dolby.eac3.decoder", kSlotDdp),
    makeEntry("OMX.dolby.eac3-joc.decoder", kSlotDdp),
}};

class C2DolbyComponentStore final : public C2ComponentStore {
public:
    C2DolbyComponentStore();
    ~C2DolbyComponentStore() override = default;

    std::vector<std::shared_ptr<const C2Component::Traits>> listComponents() override;
    std::shared_ptr<C2ParamReflector> getParamReflector() const override;
    C2String getName() const override;
    c2_status_t querySupportedValues_sm(
            std::vector<C2FieldSupportedValuesQuery>& fields) const override;
    c2_status_t querySupportedParams_nb(
            std::vector<std::shared_ptr<C2ParamDescriptor>>* const params) const override;
    c2_status_t query_sm(
            const std::vector<C2Param*>& stackParams,
            const std::vector<C2Param::Index>& heapParamIndices,
            std::vector<std::unique_ptr<C2Param>>* const heapParams) const override;
    c2_status_t createInterface(
            C2String name,
            std::shared_ptr<C2ComponentInterface>* const interface) override;
    c2_status_t createComponent(
            C2String name,
            std::shared_ptr<C2Component>* const component) override;
    c2_status_t copyBuffer(
            std::shared_ptr<C2GraphicBuffer> src,
            std::shared_ptr<C2GraphicBuffer> dst) override;
    c2_status_t config_sm(
            const std::vector<C2Param*>& params,
            std::vector<std::unique_ptr<C2SettingResult>>* const failures) override;

private:
    struct ComponentModule final : public C2ComponentFactory,
                                   public std::enable_shared_from_this<ComponentModule> {
        ComponentModule() = default;
        ~ComponentModule() override;

        c2_status_t init(const char* libPath);

        c2_status_t createComponent(
                c2_node_id_t id,
                std::shared_ptr<C2Component>* component,
                ComponentDeleter deleter = std::default_delete<C2Component>()) override;
        c2_status_t createInterface(
                c2_node_id_t id,
                std::shared_ptr<C2ComponentInterface>* interface,
                InterfaceDeleter deleter = std::default_delete<C2ComponentInterface>()) override;

        std::shared_ptr<const C2Component::Traits> getTraits() const noexcept {
            return mTraits;
        }

    private:
        c2_status_t mInit = C2_NO_INIT;
        void* mLibHandle = nullptr;
        C2ComponentFactory::CreateCodec2FactoryFunc mCreateFactory = nullptr;
        C2ComponentFactory::DestroyCodec2FactoryFunc mDestroyFactory = nullptr;
        C2ComponentFactory* mComponentFactory = nullptr;
        std::shared_ptr<C2Component::Traits> mTraits;
    };

    struct ComponentLoader {
        explicit ComponentLoader(const char* libPath) noexcept : mLibPath(libPath) {}

        c2_status_t fetchModule(std::shared_ptr<ComponentModule>* module) {
            std::lock_guard<std::mutex> lock(mMutex);
            std::shared_ptr<ComponentModule> local = mModule.lock();
            if (local == nullptr) {
                local = std::make_shared<ComponentModule>();
                c2_status_t res = local->init(mLibPath);
                if (res != C2_OK) {
                    module->reset();
                    return res;
                }
                mModule = local;
            }
            *module = std::move(local);
            return C2_OK;
        }

    private:
        std::mutex mMutex;
        std::weak_ptr<ComponentModule> mModule;
        const char* mLibPath;
    };

    struct Interface final : public C2InterfaceHelper {
        std::shared_ptr<C2StoreIonUsageInfo> mIonUsageInfo;
        std::shared_ptr<C2StoreDmaBufUsageInfo> mDmaBufUsageInfo;

        explicit Interface(std::shared_ptr<C2ReflectorHelper> reflector)
            : C2InterfaceHelper(std::move(reflector)) {
            setDerivedInstance(this);

            struct Setter {
                static C2R setIonUsage(bool /*mayBlock*/, C2P<C2StoreIonUsageInfo>& me) {
                    me.set().heapMask = ~0;
                    me.set().allocFlags = 0;
                    me.set().minAlignment = 0;
                    return C2R::Ok();
                }

                static C2R setDmaBufUsage(bool /*mayBlock*/, C2P<C2StoreDmaBufUsageInfo>& me) {
                    const uint64_t usage = me.get().m.usage;
                    const char* heapName =
                            (C2DmaBufAllocator::system_uncached_supported() &&
                             !(usage & kCpuReadWriteUsage))
                                    ? "system-uncached"
                                    : "system";
                    std::strncpy(me.set().m.heapName, heapName, me.v.flexCount());
                    me.set().m.allocFlags = 0;
                    return C2R::Ok();
                }
            };

            addParameter(
                    DefineParam(mIonUsageInfo, "ion-usage")
                            .withDefault(new C2StoreIonUsageInfo())
                            .withFields({
                                    C2F(mIonUsageInfo, usage).flags({kCpuReadWriteUsage}),
                                    C2F(mIonUsageInfo, capacity).inRange(0, UINT32_MAX, 1024),
                                    C2F(mIonUsageInfo, heapMask).any(),
                                    C2F(mIonUsageInfo, allocFlags).flags({}),
                                    C2F(mIonUsageInfo, minAlignment).equalTo(0),
                            })
                            .withSetter(Setter::setIonUsage)
                            .build());

            addParameter(
                    DefineParam(mDmaBufUsageInfo, "dmabuf-usage")
                            .withDefault(C2StoreDmaBufUsageInfo::AllocShared(0))
                            .withFields({
                                    C2F(mDmaBufUsageInfo, m.usage).flags({kCpuReadWriteUsage}),
                                    C2F(mDmaBufUsageInfo, m.capacity).inRange(0, UINT32_MAX, 1024),
                                    C2F(mDmaBufUsageInfo, m.allocFlags).flags({}),
                                    C2F(mDmaBufUsageInfo, m.heapName).any(),
                            })
                            .withSetter(Setter::setDmaBufUsage)
                            .build());
        }
    };

    struct DynamicNameEntry {
        uint32_t hash;
        C2String name;
        size_t slot;
    };

    void visitComponents();
    c2_status_t findComponent(std::string_view name, std::shared_ptr<ComponentModule>* module);

    std::mutex mMutex;
    bool mVisited = false;
    std::array<ComponentLoader, kNumDolbyLibs> mLoaders;
    std::vector<DynamicNameEntry> mDynamicNames;
    std::vector<std::shared_ptr<const C2Component::Traits>> mComponentList;

    std::shared_ptr<C2ReflectorHelper> mReflector;
    Interface mInterface;
};

c2_status_t C2DolbyComponentStore::ComponentModule::init(const char* libPath) {
    mLibHandle = dlopen(libPath, RTLD_NOW | RTLD_NODELETE);
    if (mLibHandle == nullptr) {
        ALOGE("Could not dlopen %s: %s", libPath, dlerror());
        mInit = C2_NOT_FOUND;
        return mInit;
    }

    mCreateFactory = reinterpret_cast<C2ComponentFactory::CreateCodec2FactoryFunc>(
            dlsym(mLibHandle, "CreateCodec2Factory"));
    if (mCreateFactory == nullptr) {
        ALOGE("CreateCodec2Factory not found in %s: %s", libPath, dlerror());
        mInit = C2_CORRUPTED;
        return mInit;
    }

    mDestroyFactory = reinterpret_cast<C2ComponentFactory::DestroyCodec2FactoryFunc>(
            dlsym(mLibHandle, "DestroyCodec2Factory"));
    if (mDestroyFactory == nullptr) {
        ALOGE("DestroyCodec2Factory not found in %s: %s", libPath, dlerror());
        mInit = C2_CORRUPTED;
        return mInit;
    }

    mComponentFactory = mCreateFactory();
    if (mComponentFactory == nullptr) {
        ALOGE("Could not create factory in %s", libPath);
        mInit = C2_NO_MEMORY;
        return mInit;
    }

    mInit = C2_OK;

    std::shared_ptr<C2ComponentInterface> intf;
    c2_status_t res = createInterface(0, &intf);
    if (res != C2_OK || !intf) {
        ALOGW("Failed to create interface for %s: %d", libPath, res);
        return mInit;
    }

    std::shared_ptr<C2Component::Traits> traits(new (std::nothrow) C2Component::Traits);
    if (traits) {
        if (C2InterfaceUtils::FillTraitsFromInterface(traits.get(), intf)) {
            traits->rank = (traits->domain == C2Component::DOMAIN_AUDIO) ? 8 : 512;
            mTraits = std::move(traits);
        } else {
            ALOGW("Failed to fill traits from interface for %s", libPath);
        }
    }

    return mInit;
}

C2DolbyComponentStore::ComponentModule::~ComponentModule() {
    if (mDestroyFactory && mComponentFactory) {
        mDestroyFactory(mComponentFactory);
    }
    if (mLibHandle) {
        dlclose(mLibHandle);
    }
}

c2_status_t C2DolbyComponentStore::ComponentModule::createInterface(
        c2_node_id_t id,
        std::shared_ptr<C2ComponentInterface>* interface,
        InterfaceDeleter deleter) {
    interface->reset();
    if (mInit != C2_OK) {
        return mInit;
    }
    std::shared_ptr<ComponentModule> module = shared_from_this();
    return mComponentFactory->createInterface(
            id, interface, [module = std::move(module), deleter = std::move(deleter)](
                                   C2ComponentInterface* p) mutable {
                deleter(p);
                module.reset();
            });
}

c2_status_t C2DolbyComponentStore::ComponentModule::createComponent(
        c2_node_id_t id,
        std::shared_ptr<C2Component>* component,
        ComponentDeleter deleter) {
    component->reset();
    if (mInit != C2_OK) {
        return mInit;
    }
    std::shared_ptr<ComponentModule> module = shared_from_this();
    return mComponentFactory->createComponent(
            id, component, [module = std::move(module), deleter = std::move(deleter)](
                                   C2Component* p) mutable {
                deleter(p);
                module.reset();
            });
}

C2DolbyComponentStore::C2DolbyComponentStore()
    : mLoaders{{ComponentLoader(kDolbyLibPaths[kSlotAc4]),
                ComponentLoader(kDolbyLibPaths[kSlotDdp])}},
      mReflector(std::make_shared<C2ReflectorHelper>()),
      mInterface(mReflector) {}

c2_status_t C2DolbyComponentStore::copyBuffer(
        std::shared_ptr<C2GraphicBuffer> /*src*/,
        std::shared_ptr<C2GraphicBuffer> /*dst*/) {
    return C2_OMITTED;
}

c2_status_t C2DolbyComponentStore::query_sm(
        const std::vector<C2Param*>& stackParams,
        const std::vector<C2Param::Index>& heapParamIndices,
        std::vector<std::unique_ptr<C2Param>>* const heapParams) const {
    return mInterface.query(stackParams, heapParamIndices, C2_MAY_BLOCK, heapParams);
}

c2_status_t C2DolbyComponentStore::config_sm(
        const std::vector<C2Param*>& params,
        std::vector<std::unique_ptr<C2SettingResult>>* const failures) {
    return mInterface.config(params, C2_MAY_BLOCK, failures);
}

void C2DolbyComponentStore::visitComponents() {
    std::lock_guard<std::mutex> lock(mMutex);
    if (mVisited) {
        return;
    }
    mComponentList.reserve(kNumDolbyLibs);
    mDynamicNames.reserve(8);

    for (size_t slot = 0; slot < kNumDolbyLibs; ++slot) {
        std::shared_ptr<ComponentModule> module;
        if (mLoaders[slot].fetchModule(&module) == C2_OK && module) {
            std::shared_ptr<const C2Component::Traits> traits = module->getTraits();
            if (traits) {
                mComponentList.push_back(traits);
                mDynamicNames.push_back(
                        DynamicNameEntry{crc32cRuntime(traits->name), traits->name, slot});
                for (const C2String& alias : traits->aliases) {
                    mDynamicNames.push_back(DynamicNameEntry{crc32cRuntime(alias), alias, slot});
                }
            }
        }
    }
    mVisited = true;
}

std::vector<std::shared_ptr<const C2Component::Traits>> C2DolbyComponentStore::listComponents() {
    visitComponents();
    return mComponentList;
}

c2_status_t C2DolbyComponentStore::findComponent(
        std::string_view name, std::shared_ptr<ComponentModule>* module) {
    module->reset();
    const uint32_t hash = crc32cRuntime(name);

    // Fast path: O(1) HW CRC32C dispatch to the exact decoder .so without loading the sibling .so.
    for (const KnownComponentEntry& entry : kKnownComponents) {
        if (entry.hash == hash && entry.name == name) {
            return mLoaders[entry.slot].fetchModule(module);
        }
    }

    // Fallback: discover any additional runtime-advertised component names or aliases.
    visitComponents();
    for (const DynamicNameEntry& entry : mDynamicNames) {
        if (entry.hash == hash && entry.name == name) {
            return mLoaders[entry.slot].fetchModule(module);
        }
    }
    return C2_NOT_FOUND;
}

c2_status_t C2DolbyComponentStore::createComponent(
        C2String name, std::shared_ptr<C2Component>* const component) {
    component->reset();
    std::shared_ptr<ComponentModule> module;
    c2_status_t res = findComponent(name, &module);
    if (res == C2_OK) {
        res = module->createComponent(0, component);
    }
    return res;
}

c2_status_t C2DolbyComponentStore::createInterface(
        C2String name, std::shared_ptr<C2ComponentInterface>* const interface) {
    interface->reset();
    std::shared_ptr<ComponentModule> module;
    c2_status_t res = findComponent(name, &module);
    if (res == C2_OK) {
        res = module->createInterface(0, interface);
    }
    return res;
}

c2_status_t C2DolbyComponentStore::querySupportedParams_nb(
        std::vector<std::shared_ptr<C2ParamDescriptor>>* const params) const {
    return mInterface.querySupportedParams(params);
}

c2_status_t C2DolbyComponentStore::querySupportedValues_sm(
        std::vector<C2FieldSupportedValuesQuery>& fields) const {
    return mInterface.querySupportedValues(fields, C2_MAY_BLOCK);
}

C2String C2DolbyComponentStore::getName() const {
    return "vendor.componentStore.dolby";
}

std::shared_ptr<C2ParamReflector> C2DolbyComponentStore::getParamReflector() const {
    return mReflector;
}

}  // namespace

[[gnu::visibility("default")]]
std::shared_ptr<C2ComponentStore> GetCodec2DolbyComponentStore() {
    static std::mutex mutex;
    static std::weak_ptr<C2ComponentStore> sDolbyStore;
    std::lock_guard<std::mutex> lock(mutex);
    std::shared_ptr<C2ComponentStore> store = sDolbyStore.lock();
    if (store == nullptr) {
        store = std::make_shared<C2DolbyComponentStore>();
        sDolbyStore = store;
    }
    return store;
}

}  // namespace android
