// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "RILD"

#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

#include <android/binder_process.h>
#include <cutils/properties.h>
#include <log/log.h>
#include <minijail.h>

namespace {

constexpr const char* kSeccompPolicyPath = "/vendor/etc/seccomp_policy/qcrilnr@2.0.policy";
constexpr const char* kDeviceInfoModulePath = "/vendor/lib64/deviceInfoServiceModuleNr.so";
constexpr const char* kLibArgsProp = "vendor.rild.libargs";
constexpr const char* kDefaultClientId = "0";
constexpr int kMaxRildInstances = 3;

}  // namespace

using RIL_Token = void*;
using RIL_Errno = int;
using RIL_TimedCallback = void (*)(void* param);

struct RIL_RadioFunctions;

struct RIL_Env {
    void (*OnRequestComplete)(RIL_Token t, RIL_Errno e, void* response, size_t responselen);
    void (*OnUnsolicitedResponse)(int unsolResponse, const void* data, size_t datalen);
    void (*RequestTimedCallback)(RIL_TimedCallback callback, void* param,
                                 const struct timeval* relativeTime);
    void (*OnRequestAck)(RIL_Token t);
};

extern "C" {

// qcrild_libqcrilnr.so
extern char ril_service_name[6];
extern char ril_service_name_base[6];

void RIL_setProcessInstanceId(int instanceId);
void RIL_dbInit(void);
void RIL_loadPlugins(void);
void RIL_startEventLoop(void);
void RIL_register(const RIL_RadioFunctions* callbacks);

void RIL_onRequestComplete(RIL_Token t, RIL_Errno e, void* response, size_t responselen);
void RIL_onUnsolicitedResponse(int unsolResponse, const void* data, size_t datalen);
void RIL_requestTimedCallback(RIL_TimedCallback callback, void* param,
                              const struct timeval* relativeTime);
void RIL_onRequestAck(RIL_Token t);

// libqcrilNr.so
const RIL_RadioFunctions* RIL_Init(const RIL_Env* env, int argc, char** argv);
void xiaomi_qcril_init(void);

// libATFWD.so
void* atfwdDaemonInit(void* arg);

__attribute__((visibility("default"))) void setupMinijail(const char* policyPath) {
    android::SetUpMinijail(std::string(policyPath), std::string{});
}

__attribute__((visibility("default"))) void killRIL(void) {
    RLOGE("sending kill signal to RIL");
    kill(getpid(), SIGKILL);
}

}  // extern "C"

namespace {

static RIL_Env s_rilEnv = {
    RIL_onRequestComplete,
    RIL_onUnsolicitedResponse,
    RIL_requestTimedCallback,
    RIL_onRequestAck,
};

void sigtermHandler(int /*signo*/) {
    RLOGE("Rcvd SIGTERM, sending SIGKILL");
    killRIL();
}

[[noreturn]] void usage(const char* prog) {
    fprintf(stderr, "Usage: %s -l <ril impl library> [-- <args for impl library>]\n", prog);
    exit(EXIT_FAILURE);
}

}  // namespace

int main(int argc, char** argv) {
    setupMinijail(kSeccompPolicyPath);

    RLOGD("Registering SIGTERM->SIGKILL handler");
    struct sigaction action {};
    action.sa_handler = sigtermHandler;
    if (sigaction(SIGTERM, &action, nullptr) == -1) {
        RLOGE("Failed to register sighandler, %s", strerror(errno));
    }

    RLOGD("**RIL Daemon Started**");
    RLOGD("**RILd param count=%d**", argc);

    umask(S_IRGRP | S_IWGRP | S_IXGRP | S_IROTH | S_IWOTH | S_IXOTH);

    const char* clientId = nullptr;
    bool hasLibArgs = false;
    int argIdx = 1;

    for (int i = 1; i < argc;) {
        if (strcmp(argv[i], "-l") == 0 && (argc - i) >= 2) {
            i += 2;
        } else if (strcmp(argv[i], "--") == 0) {
            argIdx = i + 1;
            hasLibArgs = true;
            break;
        } else if (strcmp(argv[i], "-c") == 0 && (argc - i) >= 2) {
            clientId = argv[i + 1];
            i += 2;
        } else {
            usage(argv[0]);
        }
    }

    if (clientId == nullptr) {
        clientId = kDefaultClientId;
    } else if (atoi(clientId) >= kMaxRildInstances) {
        RLOGE("Max Number of rild's supported is: %d", kMaxRildInstances);
        exit(0);
    }

    if (strncmp(clientId, kDefaultClientId, 2) != 0) {
        strlcpy(ril_service_name, ril_service_name_base, sizeof(ril_service_name));
        strlcat(ril_service_name, clientId, sizeof(ril_service_name));
    }

    RIL_setProcessInstanceId(atoi(clientId));
    RIL_dbInit();
    RIL_loadPlugins();
    RIL_startEventLoop();

    static char s_argOverrides[PROPERTY_VALUE_MAX] = {};
    std::vector<char*> rilArgv;
    rilArgv.push_back(argv[0]);

    if (hasLibArgs) {
        for (int i = argIdx; i < argc; ++i) {
            rilArgv.push_back(argv[i]);
        }
    } else {
        property_get(kLibArgsProp, s_argOverrides, "");
        char* saveptr = nullptr;
        for (char* tok = strtok_r(s_argOverrides, " ", &saveptr); tok != nullptr;
             tok = strtok_r(nullptr, " ", &saveptr)) {
            rilArgv.push_back(tok);
        }
    }

    rilArgv.push_back(const_cast<char*>("-c"));
    rilArgv.push_back(const_cast<char*>(clientId));

    const int rilArgc = static_cast<int>(rilArgv.size());
    RLOGD("RIL_Init argc = %d clientId = %s", rilArgc, rilArgv.back());

    void* dlHandle = dlopen(kDeviceInfoModulePath, RTLD_NOW);
    if (dlHandle != nullptr) {
        RLOGD("deviceInfoServiceModuleNr found and loaded");
    } else {
        RLOGE("deviceInfoServiceModuleNr dlopen failed ERROR:%s", dlerror());
    }

    if (strncmp(clientId, kDefaultClientId, 2) == 0) {
        RLOGD("Trying to init ATFWD for primary client");
        RLOGD("RIL_init initAtfwd creating thread");
        pthread_t atfwdThread = 0;
        const int ret = pthread_create(&atfwdThread, nullptr, atfwdDaemonInit, nullptr);
        RLOGD("RIL_init initAtfwd thread created %d", ret);
    } else {
        RLOGD("Not initing ATFWD for secondary client");
    }

    const RIL_RadioFunctions* funcs = RIL_Init(&s_rilEnv, rilArgc, rilArgv.data());
    RLOGD("RIL_Init rilInit completed");

    RIL_register(funcs);
    RLOGD("RIL_Init RIL_register completed");
    RLOGD("RIL_register_socket completed");

    RLOGD("xiaomi_qcril_init start");
    xiaomi_qcril_init();
    RLOGD("xiaomi_qcril_init completed");

    RLOGD("joinThreadPool Stable AIDL");
    ABinderProcess_joinThreadPool();

    RLOGD("RIL_Init starting sleep loop");
    while (true) {
        sleep(INT_MAX);
    }
}
