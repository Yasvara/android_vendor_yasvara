/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "C2YasvaraAvcStore"

#include <C2Component.h>
#include <C2ComponentFactory.h>
#include <C2Config.h>
#include <C2PlatformSupport.h>
#include <log/log.h>
#include <media/stagefright/foundation/MediaDefs.h>
#include <util/C2InterfaceHelper.h>

#include <cstring>
#include <memory>
#include <vector>

namespace android {

::C2ComponentFactory* CreateYasvaraCodec2Factory(
        const std::shared_ptr<C2ReflectorHelper>& reflector);
extern "C" void DestroyCodec2Factory(::C2ComponentFactory* factory);

namespace {

constexpr char kStoreName[] = "yasvara_video";
constexpr char kAvcDecoderName[] = "c2.yasvara.avc.decoder";

class YasvaraAvcComponentStore : public C2ComponentStore {
public:
    YasvaraAvcComponentStore()
        : mReflectorHelper(std::make_shared<C2ReflectorHelper>()),
          mInterface(mReflectorHelper),
          mFactory(CreateYasvaraCodec2Factory(mReflectorHelper), DestroyCodec2Factory) {}

    C2String getName() const override { return kStoreName; }

    c2_status_t createComponent(C2String name,
                                std::shared_ptr<C2Component>* const component) override {
        if (name != kAvcDecoderName) {
            return C2_NOT_FOUND;
        }
        return mFactory->createComponent(0, component);
    }

    c2_status_t createInterface(C2String name,
                                std::shared_ptr<C2ComponentInterface>* const interface) override {
        if (name != kAvcDecoderName) {
            return C2_NOT_FOUND;
        }
        return mFactory->createInterface(0, interface);
    }

    std::vector<std::shared_ptr<const C2Component::Traits>> listComponents() override {
        auto traits = std::make_shared<C2Component::Traits>();
        traits->name = kAvcDecoderName;
        traits->domain = C2Component::DOMAIN_VIDEO;
        traits->kind = C2Component::KIND_DECODER;
        traits->rank = 1;
        traits->mediaType = MEDIA_MIMETYPE_VIDEO_AVC;
        traits->owner = kStoreName;
        return {traits};
    }

    c2_status_t copyBuffer(std::shared_ptr<C2GraphicBuffer>,
                           std::shared_ptr<C2GraphicBuffer>) override {
        return C2_OMITTED;
    }

    c2_status_t query_sm(const std::vector<C2Param*>& stackParams,
                         const std::vector<C2Param::Index>& heapParamIndices,
                         std::vector<std::unique_ptr<C2Param>>* const heapParams) const override {
        return mInterface.query(stackParams, heapParamIndices, C2_MAY_BLOCK, heapParams);
    }

    c2_status_t config_sm(const std::vector<C2Param*>& params,
                          std::vector<std::unique_ptr<C2SettingResult>>* const failures) override {
        return mInterface.config(params, C2_MAY_BLOCK, failures);
    }

    std::shared_ptr<C2ParamReflector> getParamReflector() const override {
        return mReflectorHelper;
    }

    c2_status_t querySupportedParams_nb(
            std::vector<std::shared_ptr<C2ParamDescriptor>>* const params) const override {
        return mInterface.querySupportedParams(params);
    }

    c2_status_t querySupportedValues_sm(
            std::vector<C2FieldSupportedValuesQuery>& fields) const override {
        return mInterface.querySupportedValues(fields, C2_MAY_BLOCK);
    }

private:
    class Interface : public C2InterfaceHelper {
    public:
        explicit Interface(const std::shared_ptr<C2ReflectorHelper>& helper)
            : C2InterfaceHelper(helper) {
            setDerivedInstance(this);
            addParameter(
                    DefineParam(mDmaBufUsageInfo, "dmabuf-usage")
                            .withDefault(C2StoreDmaBufUsageInfo::AllocShared(128))
                            .withFields({
                                    C2F(mDmaBufUsageInfo, m.usage)
                                            .flags({C2MemoryUsage::CPU_READ |
                                                    C2MemoryUsage::CPU_WRITE}),
                                    C2F(mDmaBufUsageInfo, m.capacity).inRange(0, UINT32_MAX, 1024),
                                    C2F(mDmaBufUsageInfo, m.allocFlags).flags({}),
                                    C2F(mDmaBufUsageInfo, m.heapName).any(),
                            })
                            .withSetter(SetDmaBufUsage)
                            .build());
        }

    private:
        static C2R SetDmaBufUsage(bool, C2P<C2StoreDmaBufUsageInfo>& me) {
            strncpy(me.set().m.heapName, "system", me.v.flexCount());
            me.set().m.allocFlags = 0;
            return C2R::Ok();
        }

        std::shared_ptr<C2StoreDmaBufUsageInfo> mDmaBufUsageInfo;
    };

    std::shared_ptr<C2ReflectorHelper> mReflectorHelper;
    Interface mInterface;
    std::shared_ptr<C2ComponentFactory> mFactory;
};

}  // namespace

extern "C" C2ComponentStore* CreateYasvaraAvcComponentStoreRaw() {
    return new YasvaraAvcComponentStore();
}

}  // namespace android
