// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Thin Binder client for `display.mistcservice` (codes 3,4,5,6,7,8,14)
// and `display.qservice` (codes 36, 5). Verified against Ghidra `libmi_dspp.so`.

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace yasvara::df {

inline constexpr const char* kMiStcServiceName = "display.mistcservice";
inline constexpr const char* kMiStcInterfaceDescriptor = "android.display.IMiStcService";
inline constexpr const char* kQServiceName = "display.qservice";
inline constexpr const char* kQServiceInterfaceDescriptor = "android.display.IQService";

// `display.mistcservice` transaction codes verified from `libmi_dspp.so`.
enum MiStcTxCode : uint32_t {
    kMiStcTxPcc = 3,
    kMiStcTxPaHsic = 4,
    kMiStcTxIgc = 5,
    kMiStcTxGc = 6,
    kMiStcTx3dLut = 7,
    kMiStcTxCustomLut = 8,
    kMiStcTxIgcDither = 14,
};

// `display.qservice` transaction codes verified from `libmi_dspp.so`.
enum QServiceTxCode : uint32_t {
    kQServiceTxRefresh = 5,
    kQServiceTxSetMode = 36,
};

// Structured payload representation for transport abstraction & host testing.
struct MiStcPayload {
    std::vector<int32_t> int32s;
    std::vector<float> floats;
    std::vector<double> doubles;
    std::vector<int32_t> int32_vec;
    bool has_int32_vec = false;
};

class IMiStcTransport {
public:
    virtual ~IMiStcTransport() = default;
    virtual int transactMiStc(uint32_t code, const MiStcPayload& payload) = 0;
    virtual int transactQService(uint32_t code, const MiStcPayload& payload) = 0;
};

class MiStcClient {
public:
    // Uses real Android libbinder transport if `transport` is nullptr.
    explicit MiStcClient(IMiStcTransport* transport = nullptr);
    ~MiStcClient();

    MiStcClient(const MiStcClient&) = delete;
    MiStcClient& operator=(const MiStcClient&) = delete;

    void setDryRun(bool dry_run) { dry_run_.store(dry_run, std::memory_order_release); }
    bool isDryRun() const { return dry_run_.load(std::memory_order_acquire); }

    // `display.mistcservice` operations
    int setPcc(int32_t display_id, const double matrix_4x4[16]);
    int setPcc3x3(int32_t display_id, const double matrix_3x3[9]);
    int disablePcc(int32_t display_id);

    int setPaHsic(int32_t display_id,
                  int32_t mode_flag,
                  int32_t hue,
                  float saturation,
                  float value,
                  float contrast,
                  float sat_thresh);
    int disablePa(int32_t display_id);

    int setIgc(int32_t display_id, int32_t index, int32_t flags, int32_t mode = -1);
    int disableIgc(int32_t display_id);

    int setGc(int32_t display_id, int32_t index, int32_t flags);
    int disableGc(int32_t display_id);

    int set3dLut(int32_t display_id, int32_t lut_id, int32_t mode, int32_t flags);
    int disable3dLut(int32_t display_id);

    int setCustomLut(int32_t display_id,
                     int32_t type,
                     int32_t flags,
                     std::vector<int32_t> lut_data);

    int setIgcDither(int32_t display_id, int32_t enable, int32_t strength);

    // `display.qservice` operations
    int setDisplayMode(int32_t display_id, int32_t pp_mode_id);
    int forceScreenRefresh(int32_t display_id = 0);

private:
    int sendMiStc(uint32_t code, const MiStcPayload& payload);
    int sendQService(uint32_t code, const MiStcPayload& payload);

    IMiStcTransport* transport_ = nullptr;
    bool owns_transport_ = false;
    std::atomic<bool> dry_run_{false};
};

}  // namespace yasvara::df
