// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <pthread.h>
#include <utils/Thread.h>

#include <cstdint>

namespace android {

struct PanelInfo {
    char name[128];
    int width;
    int height;
    int refreshRate;
    int maxLuminance;
    int whiteX;
    int whiteY;
    uint32_t flags;
};

extern int disp_log_en;

class DisplayUtil {
public:
    static int matrix_inverse(float (*mat)[6]);
    static int parseLine(const char* src, const char* delim, char** tokens,
                         unsigned int maxTokens, unsigned int* outCount);
    static int getPanelName(int displayId, char* outName);
    static int getPanelInfo(int displayId, PanelInfo* outInfo);
    static int getDisplayMode(int displayId, PanelInfo* outInfo);
    static int readPanelMaxLuminance(int& outMaxLum);
    static int readWPMaxBrightness(long* outMax);
    static int readMaxBrightness(long* outMax);
    static int readPanelWhiteXYCoordinate(int& outX, int& outY);
    static int readPanelNTC(int* outTemp);
    static int readPanelTemp(int* outTemp);
    static int writePanelDsiCmds(char* cmd);
    static int writeDCBacklight(char* value);
    static int writeDualBacklight(char* value);
    static int writeDozeBrightness(char* value);

    static void cct_to_xy(double cct, double* outX, double* outY);
    static void xy_to_XYZ(double x, double y, double* outX, double* outY, double* outZ);
    static void xy_to_cct(double x, double y, double* outCct);
    static void xy_to_ulvl(double x, double y, double* outU, double* outV);
    static void ulvl_to_xy(double u, double v, double* outX, double* outY);

    static void registerCallback(void* cb);
    static bool isRegisterCallbackDone();
    static int onCallback(int eventType, int value, float f0, float f1, float f2);
    static void setDCParseCallbackEnable(bool enable);

    static void* mCallback;
    static pthread_mutex_t mCallbackLock;
    static bool mDCCBEnable;
};

class DisplayCountThread : public Thread {
public:
    explicit DisplayCountThread(int displayId);
    ~DisplayCountThread() override;

    static void* ThreadWrapperDisplayCount(void* arg);

    // Original symbol spelling preserved for ABI parity ("Dispay")
    int SaveDispayCount();
    int restoreDisplayCount();
    int registerPollEvent();

    status_t readyToRun() override;
    bool threadLoop() override;

private:
    int mDisplayId = 0;
    int mDispFeatureFd = -1;
    pthread_t mThread = 0;
    bool mThreadStarted = false;
    bool mMqsCaptureEnabled = false;
};

}  // namespace android
