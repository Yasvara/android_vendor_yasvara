// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++ header for libqdcm-algo.so (AArch64 LP64, NEON without SVE/SVE2).
// Targets exact dynamic symbol parity with stock libqdcm-algo.so.

#ifndef YASVARA_DISPLAY_COLOR_STACK_LIBQDCM_ALGO_QDCM_ALGO_H_
#define YASVARA_DISPLAY_COLOR_STACK_LIBQDCM_ALGO_QDCM_ALGO_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <type_traits>

struct pcc_coeff_data {
    uint32_t version = 0x118U;
    uint8_t enabled = 0U;
    uint8_t reserved[3] = {0U, 0U, 0U};
    double coeffs[34] = {};
};

static_assert(std::is_standard_layout_v<pcc_coeff_data>,
              "pcc_coeff_data must be standard-layout");
static_assert(sizeof(pcc_coeff_data) == 0x118U,
              "pcc_coeff_data size must match 0x118 ABI contract");

struct lut3d_info {
    uint32_t grid_size = 17U;
    uint32_t bit_width = 12U;
    uint32_t flags = 0U;
    uint32_t num_entries = 0U;
    uint16_t* r = nullptr;
    uint16_t* g = nullptr;
    uint16_t* b = nullptr;
};

static_assert(std::is_standard_layout_v<lut3d_info>,
              "lut3d_info must be standard-layout");

class GamutMerge {
 public:
    GamutMerge() = default;
    ~GamutMerge() = default;

    int Lut3DMerge(lut3d_info& base_lut, lut3d_info& overlay_lut, lut3d_info* out_lut);
    int MapOutputs(lut3d_info& base_lut, lut3d_info& overlay_lut, lut3d_info* out_lut);
    int MapOutputs(lut3d_info& base_lut, lut3d_info& overlay_lut, lut3d_info* out_lut,
                   double blend_factor);
    int Lut3DInterpolate(lut3d_info& lut_a, lut3d_info& lut_b, lut3d_info* out_lut,
                         double t);
    uint16_t Lut3D(float norm_input, lut3d_info* lut, unsigned short channel);
};

class PCCAssimilate {
 public:
    PCCAssimilate() = default;
    ~PCCAssimilate() = default;

    int AssimilateSet(const pcc_coeff_data* pcc_a,
                      const pcc_coeff_data* pcc_b,
                      const pcc_coeff_data* pcc_c,
                      const double* weights,
                      double attenuation,
                      pcc_coeff_data& out_pcc);
    int AssimilatePair(const pcc_coeff_data& primary,
                       const pcc_coeff_data& secondary,
                       pcc_coeff_data& out_pcc);
    int FillRHS(const pcc_coeff_data& lhs, const pcc_coeff_data& rhs);

 private:
    double rhs_matrix_[9] = {
        1.0, 0.0, 0.0,
        0.0, 1.0, 0.0,
        0.0, 0.0, 1.0,
    };
    double rhs_offset_[3] = {0.0, 0.0, 0.0};
};

namespace sdm {

struct GenericPayload {
    uint32_t version = 0U;
    uint32_t size = 0U;
    void* payload = nullptr;
};

}  // namespace sdm

namespace qdcm {

enum class QdcmAlgoOps : uint32_t {
    kOpPccMerge = 0U,
    kOpGamutMerge = 1U,
    kOpGamutInterpolate = 2U,
    kOpMax = 3U,
};

enum class QdcmAlgoParams : uint32_t {
    kParamVersion = 0U,
    kParamLogLevel = 1U,
    kParamDimmingFactor = 2U,
    kParamMax = 3U,
};

enum class QdcmStcOps : uint32_t {
    kStcOpPccMerge = 0U,
    kStcOpGamutMerge = 1U,
    kStcOpGamutInterpolate = 2U,
    kStcOpMax = 3U,
};

struct QdcmStcPayload {
    uint32_t version = 0U;
    uint32_t prop_id = 0U;
    uint32_t size = 0U;
    void* payload = nullptr;
};

struct PccMergeInPayload {
    const pcc_coeff_data* primary = nullptr;
    const pcc_coeff_data* secondary = nullptr;
    const pcc_coeff_data* tertiary = nullptr;
    const double* weights = nullptr;
    double attenuation = 1.0;
};

struct GamutMergeInPayload {
    lut3d_info* base_lut = nullptr;
    lut3d_info* overlay_lut = nullptr;
    double blend_factor = 1.0;
};

struct GamutInterpolateInPayload {
    lut3d_info* lut_a = nullptr;
    lut3d_info* lut_b = nullptr;
    double t = 0.5;
};

class QdcmAlgo {
 public:
    QdcmAlgo();
    virtual ~QdcmAlgo() = default;

    QdcmAlgo(const QdcmAlgo&) = delete;
    QdcmAlgo& operator=(const QdcmAlgo&) = delete;

    virtual int Init(const std::string& panel_name);
    virtual int DeInit();
    virtual int SetProperty(const QdcmStcPayload& in);
    virtual int GetProperty(QdcmStcPayload* out);
    virtual int ProcessOps(QdcmStcOps op, const QdcmStcPayload& in, QdcmStcPayload* out);
    virtual int ProcessPccMerge(const QdcmStcPayload& in, QdcmStcPayload* out);
    virtual int ProcessGamutMerge(const QdcmStcPayload& in, QdcmStcPayload* out);
    virtual int ProcessGamutInterpolate(const QdcmStcPayload& in, QdcmStcPayload* out);

 private:
    mutable std::mutex mutex_;
    std::string panel_name_;
    uint32_t log_level_ = 0U;
    double dimming_factor_ = 1.0;
    bool initialized_ = false;
    PCCAssimilate pcc_assimilate_;
    GamutMerge gamut_merge_;
};

class QdcmAlgoWrapper {
 public:
    QdcmAlgoWrapper();
    virtual ~QdcmAlgoWrapper();

    QdcmAlgoWrapper(const QdcmAlgoWrapper&) = delete;
    QdcmAlgoWrapper& operator=(const QdcmAlgoWrapper&) = delete;

    virtual int Init();
    virtual int Deinit();
    virtual int SetParameter(QdcmAlgoParams param, const sdm::GenericPayload& in);
    virtual int GetParameter(QdcmAlgoParams param, sdm::GenericPayload* out);
    virtual int ProcessOps(QdcmAlgoOps op, const sdm::GenericPayload& in,
                           sdm::GenericPayload* out);
    virtual int ProcessPccMerge(const sdm::GenericPayload& in, sdm::GenericPayload* out);
    virtual int ProcessGamutMerge(const sdm::GenericPayload& in, sdm::GenericPayload* out);
    virtual int ProcessGamutInterpolate(const sdm::GenericPayload& in, sdm::GenericPayload* out);

 private:
    mutable std::mutex mutex_;
    std::unique_ptr<QdcmAlgo> impl_;
    uint32_t version_ = 0x00020000U;
    uint32_t log_level_ = 0U;
    double dimming_factor_ = 1.0;
    bool initialized_ = false;
};

}  // namespace qdcm

extern "C" {
__attribute__((visibility("default")))
qdcm::QdcmAlgo* GetQdcmAlgoInterface(uint32_t major, uint32_t minor);

__attribute__((visibility("default")))
qdcm::QdcmAlgoWrapper* GetQdcmAlgoIntf();
}

#endif  // YASVARA_DISPLAY_COLOR_STACK_LIBQDCM_ALGO_QDCM_ALGO_H_
