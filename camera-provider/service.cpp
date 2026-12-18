#define LOG_TAG "vendor.qti.camera.provider-service_64"

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <sched.h>
#include <string>
#include <sys/system_properties.h>
#include <thread>
#include <unistd.h>

#include <aidl/android/hardware/camera/provider/ICameraProvider.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <binder/ProcessState.h>
#include <hidl/HidlTransportSupport.h>
#include <log/log.h>

namespace micam {
class AidlCameraProviderIntf {
public:
    static std::shared_ptr<aidl::android::hardware::camera::provider::ICameraProvider>
    CreateProvider(const std::string& instance);
};
}  // namespace micam

using aidl::android::hardware::camera::provider::ICameraProvider;

namespace {

constexpr auto kIdleShutdownGrace = std::chrono::seconds(25);
constexpr const char* kProviderSleepProp = "persist.sys.camera.provider_sleep";

bool isProviderSleepEnabled() {
    char value[PROP_VALUE_MAX] = {};
    const int len = __system_property_get(kProviderSleepProp, value);
    if (len <= 0) {
        return true;
    }
    if (std::strcmp(value, "0") == 0 || std::strcmp(value, "false") == 0 ||
        std::strcmp(value, "n") == 0 || std::strcmp(value, "no") == 0 ||
        std::strcmp(value, "off") == 0) {
        return false;
    }
    return true;
}

struct IdleShutdownController {
    std::mutex mutex;
    std::condition_variable cv;
    bool hasClients = true;
    uint64_t generation = 0;

    void onClientsChanged(bool active) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            hasClients = active;
            ++generation;
        }
        cv.notify_one();
    }

    [[noreturn]] void run() {
        std::unique_lock<std::mutex> lock(mutex);
        for (;;) {
            cv.wait(lock, [this]() { return !hasClients; });
            const uint64_t observedGen = generation;
            if (cv.wait_for(lock, kIdleShutdownGrace,
                            [this, observedGen]() { return hasClients || generation != observedGen; })) {
                continue;
            }
            if (hasClients) {
                continue;
            }
            lock.unlock();

            if (!isProviderSleepEnabled()) {
                lock.lock();
                continue;
            }

            // Atomically unregister only if servicemanager still sees zero clients.
            // Use _exit(EXIT_SUCCESS) instead of exit() because proprietary CamX worker
            // threads in camera.qcom.so / libmicamera_hal_core.so remain live at process
            // teardown and deadlock or abort on destroyed mutexes inside __cxa_finalize.
            if (AServiceManager_tryUnregister()) {
                ALOGI("Unregistered lazy camera provider after idle grace; exiting cleanly");
                _exit(EXIT_SUCCESS);
            }
            AServiceManager_reRegister();

            lock.lock();
        }
    }
};

IdleShutdownController& getIdleController() {
    static auto* controller = new IdleShutdownController();
    return *controller;
}

bool onActiveServicesChanged(bool hasClients, void* /*context*/) {
    getIdleController().onClientsChanged(hasClients);
    // Return true so AidlLazyServiceRegistrar does not invoke exit(0) directly.
    return true;
}

}  // namespace

int main() {
    sched_param param{};
    if (sched_getparam(0, &param) == 0) {
        int policy = sched_getscheduler(0);
        if (policy != -1) {
            if (sched_setscheduler(0, policy | SCHED_RESET_ON_FORK, &param) != 0) {
                ALOGW("Failed to set SCHED_RESET_ON_FORK: %s", std::strerror(errno));
            }
        } else {
            ALOGW("sched_getscheduler failed: %s", std::strerror(errno));
        }
    } else {
        ALOGW("sched_getparam failed: %s", std::strerror(errno));
    }

    android::ProcessState::initWithDriver("/dev/vndbinder");
    android::hardware::configureRpcThreadpool(6, true);

    ABinderProcess_setThreadPoolMaxThreadCount(6);
    ABinderProcess_startThreadPool();

    auto provider = micam::AidlCameraProviderIntf::CreateProvider("/vendor_qti/0");
    if (!provider) {
        ALOGE("Failed to create ICameraProvider instance /vendor_qti/0");
        return -ENODEV;
    }

    AServiceManager_setActiveServicesCallback(onActiveServicesChanged, nullptr);
    std::thread([]() { getIdleController().run(); }).detach();

    const std::string instance = std::string(ICameraProvider::descriptor) + "/vendor_qti/0";
    const binder_status_t status =
            AServiceManager_registerLazyService(provider->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register lazy service %s (status=%d)", instance.c_str(), status);
        return -ENODEV;
    }

    ALOGI("Registered lazy camera provider service: %s", instance.c_str());
    ABinderProcess_joinThreadPool();
    return EXIT_FAILURE;
}
