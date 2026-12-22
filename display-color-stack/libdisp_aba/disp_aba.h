/*
 * Copyright (C) 2026 Yasvara OS Project
 * SPDX-License-Identifier: Apache-2.0
 *
 * Clean-room Adaptive Backlight & Ambient (ABA) library header:
 * CABL (Content Adaptive Backlight), FOSS (FOSS/OLED Power & Contrast),
 * and SVI (Sunlight Visibility Improvement) with AArch64 NEON acceleration
 * (ARMv9.2-A Cortex-A720/X4, strictly no SVE/SVE2) and scalar fallback.
 */

#ifndef YASVARA_DISPLAY_COLOR_STACK_DISP_ABA_H_
#define YASVARA_DISPLAY_COLOR_STACK_DISP_ABA_H_

#include <stddef.h>
#include <stdint.h>

#ifndef ABA_EXPORT
#define ABA_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Common ABA Status, Feature Flags, and State Enums
 * ========================================================================= */

typedef enum AbaStatusType {
  ABA_STATUS_SUCCESS = 0,
  ABA_STATUS_FAIL = 1,
  ABA_STATUS_BAD_PARAM = 2,
  ABA_STATUS_NOT_SUPPORTED = 3,
  ABA_STATUS_NO_MEMORY = 4,
  ABA_STATUS_INVALID_STATE = 5,
  ABA_STATUS_BUSY = 6,
  ABA_STATUS_MAX = 0x7FFFFFFF
} AbaStatusType;

typedef enum AbaFeatureType {
  ABA_FEATURE_NONE = 0x00,
  ABA_FEATURE_CABL = 0x01,
  ABA_FEATURE_FOSS = 0x02,
  ABA_FEATURE_SVI  = 0x04,
  ABA_FEATURE_ALL  = 0x07
} AbaFeatureType;

typedef enum AbaStateType {
  ABA_STATE_INACTIVE = 0,
  ABA_STATE_ACTIVE = 1,
  ABA_STATE_DISABLING = 2,
  ABA_STATE_SUSPENDED = 3,
  ABA_STATE_MAX = 0x7FFFFFFF
} AbaStateType;

typedef enum AbaQualityLevelType {
  ABA_QUALITY_LOW = 0,
  ABA_QUALITY_MEDIUM = 1,
  ABA_QUALITY_HIGH = 2,
  ABA_QUALITY_AUTO = 3,
  ABA_QUALITY_MAX = 0x7FFFFFFF
} AbaQualityLevelType;

typedef enum AbaFilterLevelType {
  ABA_FILTER_SPEED_LOW = 0,
  ABA_FILTER_SPEED_MEDIUM = 1,
  ABA_FILTER_SPEED_HIGH = 2,
  ABA_FILTER_SPEED_MAX = 0x7FFFFFFF
} AbaFilterLevelType;

#define ABA_HIST_BINS_DEFAULT   256U
#define ABA_LUT_LEN_DEFAULT     256U
#define ABA_LUT_MAX_VAL_8BIT    255U
#define ABA_LUT_MAX_VAL_10BIT   1023U
#define ABA_BL_MAX_DEFAULT      4095U
#define ABA_MAX_SEGMENTS        16U

/* =========================================================================
 * Core ABI Structs (Opaque-friendly flat layouts)
 * ========================================================================= */

typedef struct AbaHardwareInfoType {
  uint32_t uHistogramBins;
  uint32_t uHistogramComponents;
  uint32_t uLUTSize;
  uint32_t uLUTBitDepth;
  uint32_t uBacklightMaxLevel;
  uint32_t uPanelWidth;
  uint32_t uPanelHeight;
  uint32_t uReserved[4];
} AbaHardwareInfoType;

typedef struct AbaConfigInfoType {
  uint32_t eFeature;
  uint32_t uPanelId;
  void*    pConfigParameters;
  uint32_t uConfigSize;
} AbaConfigInfoType;

typedef struct AbaVersionType {
  uint32_t uMajor;
  uint32_t uMinor;
  uint32_t uPatch;
  uint32_t uBuild;
} AbaVersionType;

typedef struct CablInitialConfigType {
  uint32_t uQualityLevel;
  uint32_t uFilterStepSize;
  uint32_t uMinBacklightRatio;     /* Q10 (0..1024) */
  uint32_t uMaxBacklightRatio;     /* Q10 (0..1024) */
  uint32_t uPixelDistortionRate;   /* Q10 */
  uint32_t uSceneChangeThreshold;  /* Q10 */
  uint32_t uAmbientLightThreshold;
  uint32_t uSoftClippingSlope;     /* Q10 */
  uint32_t uLutType;
  uint32_t uReserved[8];
} CablInitialConfigType;

typedef struct FossInitialConfigType {
  uint32_t uPowerSaveTarget;       /* Q10 (0..1024) */
  uint32_t uFidelityTarget;        /* Q10 (0..1024) */
  uint32_t uMaxSlopeInc;           /* Q10 */
  uint32_t uBoostSlopeLimit;       /* Q10 */
  uint32_t uTemporalAlpha;         /* Q10 */
  uint32_t uSceneChangeThreshold;  /* Q10 */
  uint32_t uGradientThreshold;     /* Q10 */
  uint32_t uAmbientLightThreshold;
  uint32_t uContrastStrength;      /* Q10 */
  uint32_t uReserved[8];
} FossInitialConfigType;

typedef struct SviInitialConfigType {
  uint32_t uBrightnessStrength;    /* Q10 */
  uint32_t uContrastStrength;      /* Q10 */
  uint32_t uSensorFilterSpeed;
  uint32_t uAmbientLightMin;
  uint32_t uAmbientLightMax;
  uint32_t uBacklightMinRatio;     /* Q10 */
  uint32_t uTemporalAlpha;         /* Q10 */
  uint32_t uReserved[8];
} SviInitialConfigType;

typedef struct AbaProcessInfoType {
  uint32_t uFeatureMask;
  uint32_t uState;
  uint32_t uOriginalBacklight;
  uint32_t uOutputBacklight;
  uint32_t uBacklightScaleRatio;   /* Q10 */
  uint32_t uAmbientLightLevel;
  uint32_t bConverged;
  uint32_t bSceneChanged;
  uint32_t uLutDelta;
  uint32_t uPowerSaveRatio;        /* Q10 */
  uint32_t uFidelityScore;         /* Q10 */
  uint32_t uFrameCount;
} AbaProcessInfoType;

typedef struct AbaDebugInfoType {
  uint32_t uVersionMajor;
  uint32_t uVersionMinor;
  uint32_t uActiveFeatures;
  uint32_t uCablState;
  uint32_t uFossState;
  uint32_t uSviState;
  uint32_t uHistAbsDelta;
  uint32_t uGradientScore;
  uint32_t uCentroidMean;
  uint32_t uMedianBin;
  uint32_t uLastBacklightIn;
  uint32_t uLastBacklightOut;
  uint32_t uReserved[8];
} AbaDebugInfoType;

typedef struct AbaHistSegStateType {
  uint32_t uNumSegments;
  uint32_t uSegStart[ABA_MAX_SEGMENTS];
  uint32_t uSegEnd[ABA_MAX_SEGMENTS];
  uint32_t uSegCentroid[ABA_MAX_SEGMENTS];
  uint32_t uSegWeight[ABA_MAX_SEGMENTS];
} AbaHistSegStateType;

typedef struct AbaMedianStatType {
  uint32_t uMedianBin;
  uint32_t uLowQuartileBin;
  uint32_t uHighQuartileBin;
  uint32_t uMeanBin;
  uint32_t uTotalCount;
} AbaMedianStatType;

/* =========================================================================
 * OSAL & Global Symbols (11 + optional weak __cfi_check)
 * ========================================================================= */

ABA_EXPORT extern int32_t DISP_OSAL_LOG_LEVEL;

ABA_EXPORT void*   DISP_OSAL_Malloc(size_t size);
ABA_EXPORT void    DISP_OSAL_Free(void* ptr);
ABA_EXPORT void*   DISP_OSAL_MemCpy(void* dst, const void* src, size_t size);
ABA_EXPORT size_t  DISP_OSAL_MemCpyEx(void* dst, size_t dst_size, const void* src, size_t copy_size);
ABA_EXPORT void*   DISP_OSAL_MemSet(void* dst, int value, size_t size);
ABA_EXPORT void*   DISP_OSAL_MemZero(void* dst, size_t size);
ABA_EXPORT int     DISP_OSAL_StrCmp(const char* s1, const char* s2);
ABA_EXPORT int     DISP_OSAL_StrCmpSb(const char* s1, const char* s2, size_t max_len);
ABA_EXPORT char*   DISP_OSAL_StrCpy(char* dst, const char* src, size_t dst_size);
ABA_EXPORT size_t  memscpy(void* dst, size_t dst_size, const void* src, size_t copy_size);

/* =========================================================================
 * ABA Top-Level API (40 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType AbaCreateSession(void** ppHandle);
ABA_EXPORT AbaStatusType AbaInit(AbaConfigInfoType* pConfigInfo, void* pHandle);
ABA_EXPORT AbaStatusType AbaDeinit(void* pHandle);
ABA_EXPORT AbaStatusType AbaActivate(void* pHandle, uint32_t eFeature);
ABA_EXPORT AbaStatusType AbaDeactivate(void* pHandle, uint32_t eFeature);
ABA_EXPORT AbaStatusType AbaDeactivate2(void* pHandle, uint32_t eFeature, uint32_t bImmediate);
ABA_EXPORT AbaStatusType AbaDisable(void* pHandle, uint32_t eFeature);
ABA_EXPORT AbaStatusType AbaSuspend(void* pHandle, uint32_t eFeature);
ABA_EXPORT AbaStatusType AbaProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uHistLen,
                                    uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType AbaDeferredProcess(void* pHandle, const uint32_t* pHistogram,
                                            uint32_t uHistLen, uint32_t* pOutLut, uint32_t uLutLen);
ABA_EXPORT AbaStatusType AbaProcessRunningFeatures(void* pHandle, const uint32_t* pHistogram,
                                                   uint32_t uHistLen, uint32_t* pOutLut,
                                                   uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType AbaGetState(void* pHandle, uint32_t eFeature, AbaStateType* peState);
ABA_EXPORT AbaStatusType AbaGetVersion(AbaVersionType* pVersion);
ABA_EXPORT AbaStatusType AbaGetDefaultParams(AbaConfigInfoType* pConfigInfo);
ABA_EXPORT AbaStatusType AbaGetProcessInfo(void* pHandle, uint32_t eFeature, AbaProcessInfoType* pInfo);
ABA_EXPORT AbaStatusType AbaGetDebugInfo(void* pHandle, AbaDebugInfoType* pDebugInfo);
ABA_EXPORT AbaStatusType AbaIsConverged(void* pHandle, uint32_t eFeature, uint32_t* pbConverged);
ABA_EXPORT AbaStatusType AbaSetOriginalBacklightLevel(void* pHandle, uint32_t uBacklightLevel);
ABA_EXPORT AbaStatusType AbaSetQualityLevel(void* pHandle, uint32_t uQualityLevel);
ABA_EXPORT AbaStatusType AbaSetAmbientLightLevel(void* pHandle, uint32_t uAmbientLightLevel);
ABA_EXPORT AbaStatusType AbaSetAmbientLightThreshold(void* pHandle, uint32_t uThreshold);
ABA_EXPORT AbaStatusType AbaSetFilterLevel(void* pHandle, uint32_t uFilterLevel);
ABA_EXPORT AbaStatusType AbaDynamicConfigUpdate(void* pHandle, const AbaConfigInfoType* pConfigInfo);
ABA_EXPORT AbaStatusType AbaDynamicConfigValidate(const AbaConfigInfoType* pConfigInfo);
ABA_EXPORT AbaStatusType AbaAllocateTables(void* pHandle, uint32_t uHistBins, uint32_t uLutLen);
ABA_EXPORT AbaStatusType AbaFreeTables(void* pHandle);
ABA_EXPORT AbaStatusType AbaInitForCabl(void* pHandle, const CablInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType AbaInitForFoss(void* pHandle, const FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType AbaInitForSVI(void* pHandle, const SviInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType AbaInitStateTransition(void* pHandle, uint32_t eFeature, AbaStateType eTargetState);
ABA_EXPORT AbaStatusType AbaInitTransitionContextForCabl(void* pHandle);
ABA_EXPORT AbaStatusType AbaInitTransitionContextForFoss(void* pHandle);
ABA_EXPORT AbaStatusType AbaInitTransitionContextForSvi(void* pHandle);
ABA_EXPORT AbaStatusType AbaUpdateTransitionPendingSwitch(void* pHandle, uint32_t eFeature, uint32_t bPending);
ABA_EXPORT void          AbaLogIntList(const char* pTag, const uint32_t* pList, uint32_t uLen);
ABA_EXPORT AbaStatusType AbaLutScale(const uint32_t* pInLut, uint32_t* pOutLut, uint32_t uLen,
                                     uint32_t uScaleQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType AbaMapLut(const uint32_t* pInLut, uint32_t uInLen,
                                   uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType AbaMapLUT(const uint32_t* pInLut, uint32_t uInLen,
                                   uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType AbaPreprocessHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                                uint32_t uBins, uint32_t uScaleFactor);
ABA_EXPORT AbaStatusType AbaScaleHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                           uint32_t uBins, uint32_t uTargetSum);

/* =========================================================================
 * CABL API (23 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType InitializeCabl(void* pHandle, const CablInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType InitCablContext(void* pHandle);
ABA_EXPORT AbaStatusType IntializeDefaultCablParameters(CablInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType CABLDeinit(void* pHandle);
ABA_EXPORT AbaStatusType ActivateCABL(void* pHandle);
ABA_EXPORT AbaStatusType DeactivateCABL(void* pHandle);
ABA_EXPORT AbaStatusType DeactivateCABL2(void* pHandle, uint32_t bImmediate);
ABA_EXPORT AbaStatusType DisableCABL(void* pHandle);
ABA_EXPORT AbaStatusType GetCABLState(void* pHandle, AbaStateType* peState);
ABA_EXPORT AbaStatusType IsCABLConverged(void* pHandle, uint32_t* pbConverged);
ABA_EXPORT AbaStatusType SetCablOriginalLevel(void* pHandle, uint32_t uLevel);
ABA_EXPORT AbaStatusType SetCablQualityLevel(void* pHandle, uint32_t uQualityLevel);
ABA_EXPORT AbaStatusType CABLSetAmbientLightLevel(void* pHandle, uint32_t uAmbientLevel);
ABA_EXPORT AbaStatusType GetCablProcessingInfo(void* pHandle, AbaProcessInfoType* pInfo);
ABA_EXPORT AbaStatusType GetCablDebugInfo(void* pHandle, AbaDebugInfoType* pDebugInfo);
ABA_EXPORT uint32_t      GetCablSwitchPoint(void* pHandle);
ABA_EXPORT uint32_t      CablCalculateHistAbsDelta(const uint32_t* pCurrHist, const uint32_t* pPrevHist, uint32_t uBins);
ABA_EXPORT AbaStatusType CablMapLUT(const uint32_t* pInLut, uint32_t uInLen,
                                    uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType CablMedianFilter(const uint32_t* pIn, uint32_t* pOut, uint32_t uLen, uint32_t uWindow);
ABA_EXPORT AbaStatusType CablProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                     uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessCablForActiveState(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                                   uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessCablForDisablingState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                      uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessCablForInactiveState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                     uint32_t* pOutBacklight);

/* =========================================================================
 * FOSS API (48 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType InitializeFOSS(void* pHandle, const FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType InitializeDefaultFOSSParameters(FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType FOSSDeinit(void* pHandle);
ABA_EXPORT AbaStatusType ActivateFOSS(void* pHandle);
ABA_EXPORT AbaStatusType DeactivateFOSS(void* pHandle);
ABA_EXPORT AbaStatusType DeactivateFOSS2(void* pHandle, uint32_t bImmediate);
ABA_EXPORT AbaStatusType DisableFOSS(void* pHandle);
ABA_EXPORT AbaStatusType FOSSGetState(void* pHandle, AbaStateType* peState);
ABA_EXPORT AbaStatusType IsFOSSConverged(void* pHandle, uint32_t* pbConverged);
ABA_EXPORT AbaStatusType SetFOSSOriginalLevel(void* pHandle, uint32_t uLevel);
ABA_EXPORT AbaStatusType FOSSSetAmbientLightLevel(void* pHandle, uint32_t uAmbientLevel);
ABA_EXPORT AbaStatusType GetFossProcessingInfo(void* pHandle, AbaProcessInfoType* pInfo);
ABA_EXPORT uint32_t      GetFOSSSwitchPoint(void* pHandle);
ABA_EXPORT void          FOSSConfigParamLog(const FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType FOSSConfigParamRangeCheck(const FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType FossCopyConfigTables(FossInitialConfigType* pDst, const FossInitialConfigType* pSrc);
ABA_EXPORT AbaStatusType FossDynamicConfigUpdate(void* pHandle, const FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType FossDynamicConfigValidate(const FossInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType FOSSProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                     uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType FossCoreProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                         uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessFOSSForActiveState(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                                   uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessFOSSForDisablingState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                      uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessFOSSForInactiveState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                     uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType FOSSFrameStatistics(const uint32_t* pHistogram, uint32_t uBins, AbaMedianStatType* pStats);
ABA_EXPORT uint32_t      FOSSImageClassify(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT uint32_t      FossCalculateBoostingSlopeTotalInc(const uint32_t* pLut, uint32_t uLutLen);
ABA_EXPORT AbaStatusType FossCalculateBoostRegion(const uint32_t* pHistogram, uint32_t uBins,
                                                  uint32_t* pStartBin, uint32_t* pEndBin);
ABA_EXPORT uint32_t      FossCalculateBoostSlopeAdjust(uint32_t uBaseSlopeQ10, uint32_t uGradientScoreQ10,
                                                       uint32_t uMaxSlopeIncQ10);
ABA_EXPORT uint32_t      FossCalculateHistBaseSlopeGain(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT uint32_t      FossCalculateHistPerctTile(const uint32_t* pHistogram, uint32_t uBins, uint32_t uPercentile);
ABA_EXPORT uint32_t      FossCalculateHistSlopeGain(const uint32_t* pHistogram, uint32_t uBins, uint32_t uContrastQ10);
ABA_EXPORT AbaStatusType FossGenerateContrastLut(const uint32_t* pHistogram, uint32_t uBins,
                                                 uint32_t* pOutLut, uint32_t uLutLen,
                                                 uint32_t uContrastQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType FossGenerateLinearLut(uint32_t* pOutLut, uint32_t uLutLen,
                                               uint32_t uScaleQ10, uint32_t uMaxVal);
ABA_EXPORT uint32_t      FossGetApproxBoostPower(const uint32_t* pHistogram, const uint32_t* pLut,
                                                 uint32_t uLen, uint32_t uMaxVal);
ABA_EXPORT uint32_t      FossGetMaxSlopeIncThreshold(const FossInitialConfigType* pConfig, uint32_t uImageClass);
ABA_EXPORT AbaStatusType FossGetPowerAndFidelity(const uint32_t* pHistogram, const uint32_t* pLut,
                                                 uint32_t uLen, uint32_t uMaxVal,
                                                 uint32_t* pPowerQ10, uint32_t* pFidelityQ10);
ABA_EXPORT AbaStatusType FossGetPowerAndFidelity10(const uint32_t* pHistogram, const uint32_t* pLut,
                                                   uint32_t uLen, uint32_t* pPowerQ10, uint32_t* pFidelityQ10);
ABA_EXPORT AbaStatusType FossGetPowerInterpolateLut(const uint32_t* pLutA, const uint32_t* pLutB,
                                                    uint32_t* pOutLut, uint32_t uLen, uint32_t uAlphaQ10);
ABA_EXPORT uint32_t      FossGetTemporalFilterCoefficient(uint32_t uHistDeltaQ10, uint32_t uBaseAlphaQ10);
ABA_EXPORT uint32_t      FossGetTemporalFilterLutDelta(const uint32_t* pCurrLut, const uint32_t* pPrevLut, uint32_t uLen);
ABA_EXPORT uint32_t      FossGradientDetection(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT AbaStatusType FossHistCentroidMergeProcess(const uint32_t* pHistogram, uint32_t uBins,
                                                      AbaHistSegStateType* pSegState);
ABA_EXPORT uint32_t      FossHistLowCentroidVarianceMedianFixPt(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT AbaStatusType FossHistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uTargetSegments);
ABA_EXPORT AbaStatusType FossInitHistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uBins, uint32_t uInitSegments);
ABA_EXPORT AbaStatusType FossLutPowerLinearRefinement(const uint32_t* pHistogram, uint32_t* pLut,
                                                      uint32_t uLen, uint32_t uTargetPowerQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType FossLutPowerRefinement(const uint32_t* pHistogram, uint32_t* pLut,
                                                uint32_t uLen, uint32_t uTargetPowerQ10, uint32_t uMaxVal);
ABA_EXPORT uint32_t      FossSceneChangeDetection(const uint32_t* pCurrHist, const uint32_t* pPrevHist,
                                                  uint32_t uBins, uint32_t uThresholdQ10);

/* =========================================================================
 * SVI API (31 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType InitializeSVI(void* pHandle, const SviInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType IntializeDefaultSVIParameters(SviInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType SVIDeinit(void* pHandle);
ABA_EXPORT AbaStatusType ActivateSVI(void* pHandle);
ABA_EXPORT AbaStatusType DeactivateSVI(void* pHandle);
ABA_EXPORT AbaStatusType DeactivateSVI2(void* pHandle, uint32_t bImmediate);
ABA_EXPORT AbaStatusType DisableSVI(void* pHandle);
ABA_EXPORT AbaStatusType SVIGetState(void* pHandle, AbaStateType* peState);
ABA_EXPORT AbaStatusType IsSVIConverged(void* pHandle, uint32_t* pbConverged);
ABA_EXPORT AbaStatusType SetSviOriginalLevel(void* pHandle, uint32_t uLevel);
ABA_EXPORT AbaStatusType SVISetAmbientLightLevel(void* pHandle, uint32_t uAmbientLevel);
ABA_EXPORT AbaStatusType SVISetFilterLevel(void* pHandle, uint32_t uFilterLevel);
ABA_EXPORT AbaStatusType GetSviProcessingInfo(void* pHandle, AbaProcessInfoType* pInfo);
ABA_EXPORT uint32_t      GetSviSwitchPoint(void* pHandle);
ABA_EXPORT AbaStatusType SVIConfigParamRangeCheck(const SviInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType SviDynamicConfigUpdate(void* pHandle, const SviInitialConfigType* pConfig);
ABA_EXPORT AbaStatusType SVIProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                    uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessSVIForActiveState(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                                  uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessSVIForDisablingState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                     uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType ProcessSVIForInactiveState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                    uint32_t* pOutBacklight);
ABA_EXPORT AbaStatusType GenerateProcessHistogramForSVI(const uint32_t* pInHist, uint32_t* pOutHist, uint32_t uBins);
ABA_EXPORT AbaStatusType SVIBrightnessAdjustMedianMainFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                            uint32_t uAmbientLux, uint32_t* pBrightnessGainQ10);
ABA_EXPORT AbaStatusType SVIBrightnessContrastProcessFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                           uint32_t uAmbientLux, uint32_t uBrightnessStrengthQ10,
                                                           uint32_t uContrastStrengthQ10,
                                                           uint32_t* pOutLut, uint32_t uLutLen, uint32_t uMaxVal);
ABA_EXPORT uint32_t      SVICablProcessBacklight(uint32_t uOrigBacklight, uint32_t uCablRatioQ10,
                                                 uint32_t uAmbientLux, uint32_t uMaxBacklight);
ABA_EXPORT AbaStatusType SVIContrastAdjustMainFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                    uint32_t uContrastStrengthQ10,
                                                    uint32_t* pOutLut, uint32_t uLutLen, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType SVIFrameStatistics(const uint32_t* pHistogram, uint32_t uBins, AbaMedianStatType* pStats);
ABA_EXPORT uint32_t      SviGetTemporalVariousSpeedSize(uint32_t uFilterLevel, uint32_t uDeltaQ10);
ABA_EXPORT AbaStatusType SVIHistogramAdpativeSegmentation(const uint32_t* pHistogram, uint32_t uBins,
                                                          AbaHistSegStateType* pSegState);
ABA_EXPORT AbaStatusType SVIHistogramMedianFiltered(const uint32_t* pInHist, uint32_t* pOutHist, uint32_t uBins);
ABA_EXPORT AbaStatusType SviMedianFilter(const uint32_t* pIn, uint32_t* pOut, uint32_t uLen, uint32_t uWindow);
ABA_EXPORT AbaStatusType SVIScaleLutForRgbHistogram(const uint32_t* pInLut, uint32_t* pOutLut,
                                                    uint32_t uLen, uint32_t uWeightQ10, uint32_t uMaxVal);

/* =========================================================================
 * Shared Histogram / Curve / LUT / Temporal Helpers (53 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType ApplyLutToHistogram(const uint32_t* pInHist, const uint32_t* pLut,
                                             uint32_t* pOutHist, uint32_t uLen, uint32_t uMaxVal);
ABA_EXPORT uint32_t      AssignInitialGammaValCRCurveFixPt(uint32_t uMeanBin, uint32_t uBins);
ABA_EXPORT AbaStatusType CalContrastMapLutFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                uint32_t uGainQ10, uint32_t* pOutLut,
                                                uint32_t uLutLen, uint32_t uMaxVal);
ABA_EXPORT uint32_t      CalculateHistAbsErr(const uint32_t* pHistA, const uint32_t* pHistB, uint32_t uBins);
ABA_EXPORT uint32_t      CalculateMinBacklightRatio(const uint32_t* pHistogram, uint32_t uBins,
                                                    uint32_t uDistortionLimitQ10, uint32_t uFloorRatioQ10);
ABA_EXPORT AbaStatusType CalculateRGBChannelWeight(const uint32_t* pHistR, const uint32_t* pHistG,
                                                   const uint32_t* pHistB, uint32_t uBins,
                                                   uint32_t* pWeightRQ10, uint32_t* pWeightGQ10,
                                                   uint32_t* pWeightBQ10);
ABA_EXPORT uint32_t      CalHistogramSlopeGainFixPt(const uint32_t* pHistogram, uint32_t uBins, uint32_t uStrengthQ10);
ABA_EXPORT uint32_t      CentroidCalculation(const uint32_t* pHistogram, uint32_t uStartBin, uint32_t uEndBin);
ABA_EXPORT AbaStatusType CombineAbaLuts(const uint32_t* pLutA, const uint32_t* pLutB,
                                        uint32_t* pOutLut, uint32_t uLen, uint32_t uMaxVal);
ABA_EXPORT uint32_t      ContrastGainProcessBasedOnAmbientInput(uint32_t uAmbientLux, uint32_t uBaseGainQ10);
ABA_EXPORT AbaStatusType CopyConfig(void* pDst, const void* pSrc, size_t uSize);
ABA_EXPORT AbaStatusType FilterLut(const uint32_t* pCurrLut, uint32_t* pPrevLut, uint32_t uLen,
                                   uint32_t uAlphaQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType FinishABLProc(void* pHandle);
ABA_EXPORT uint32_t      GetInterpolateData(uint32_t uX, uint32_t uX0, uint32_t uY0, uint32_t uX1, uint32_t uY1);
ABA_EXPORT uint32_t      GetInterpPowerSaveRatio(uint32_t uBacklightRatioQ10, uint32_t uLutPowerQ10);
ABA_EXPORT uint32_t      GetLowCentroidGammaValCRCurveFixPt(uint32_t uLowCentroid, uint32_t uBins);
ABA_EXPORT uint32_t      GetLowpassLinearPowerLutVal(uint32_t uIndex, uint32_t uLen,
                                                     uint32_t uScaleQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType GetMedianHistInfo(const uint32_t* pHistogram, uint32_t uBins, AbaMedianStatType* pStats);
ABA_EXPORT uint32_t      GetMedianHistStatistic(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT uint32_t      GetMedianHistStatistic32(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT AbaStatusType GetPrevAndCurrHistStart(const uint32_t* pPrevHist, const uint32_t* pCurrHist,
                                                 uint32_t uBins, uint32_t* pPrevStart, uint32_t* pCurrStart);
ABA_EXPORT uint32_t      GetRgbHistogramComposeWeightBrightRegion(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT uint32_t      GetSubCentroid(const uint32_t* pHistogram, uint32_t uStartBin, uint32_t uEndBin);
ABA_EXPORT uint32_t      GetTemporalFilterCoefficient(uint32_t uDeltaQ10, uint32_t uBaseAlphaQ10);
ABA_EXPORT uint32_t      GetTemporalFilterLutDelta(const uint32_t* pCurrLut, const uint32_t* pPrevLut, uint32_t uLen);
ABA_EXPORT uint32_t      GetTemporalVariousSpeedSize(uint32_t uFilterLevel, uint32_t uDeltaQ10);
ABA_EXPORT uint32_t      GradientFactorCalculate(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT uint32_t      GradientScoreCalculate(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT AbaStatusType HighCentroidGammaCurveAdjustmentFixPt(uint32_t* pLut, uint32_t uLen,
                                                               uint32_t uCentroid, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType HistCentroidMergeProcess(const uint32_t* pHistogram, uint32_t uBins,
                                                  AbaHistSegStateType* pSegState);
ABA_EXPORT uint32_t      HistLowCentroidVarianceMedianFixPt(const uint32_t* pHistogram, uint32_t uBins);
ABA_EXPORT uint32_t      HistogramRegionCentroid(const uint32_t* pHistogram, uint32_t uStartBin, uint32_t uEndBin);
ABA_EXPORT uint32_t      HistSceneChangeDetectionFlexibleInput(const uint32_t* pCurrHist, const uint32_t* pPrevHist,
                                                               uint32_t uBins, uint32_t uThresholdQ10);
ABA_EXPORT AbaStatusType HistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uTargetSegments);
ABA_EXPORT AbaStatusType InitHistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uBins, uint32_t uInitSegments);
ABA_EXPORT AbaStatusType InitialCurveSegFixPt(uint32_t* pCurve, uint32_t uLen, uint32_t uGammaQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType InitializeStatusInfo(AbaProcessInfoType* pInfo);
ABA_EXPORT AbaStatusType InitializeTables(uint32_t* pLut, uint32_t uLutLen, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType InterpolateGammaLUTFixPt(const uint32_t* pInLut, uint32_t uInLen,
                                                  uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal);
ABA_EXPORT void          LogHistOrLUT(const char* pTag, const uint32_t* pData, uint32_t uLen);
ABA_EXPORT AbaStatusType LowCentroidGammaCurveAdjustmentFixPt(uint32_t* pLut, uint32_t uLen,
                                                              uint32_t uCentroid, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType LutScale(const uint32_t* pInLut, uint32_t* pOutLut, uint32_t uLen,
                                  uint32_t uScaleQ10, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType MapLUT(const uint32_t* pInLut, uint32_t uInLen,
                                uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType MedianFilter(const uint32_t* pIn, uint32_t* pOut, uint32_t uLen, uint32_t uWindow);
ABA_EXPORT uint32_t      PercentTileMean(const uint32_t* pHistogram, uint32_t uBins,
                                         uint32_t uLowPct, uint32_t uHighPct);
ABA_EXPORT AbaStatusType PreprocessHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                             uint32_t uBins, uint32_t uScaleFactor);
ABA_EXPORT AbaStatusType ProcessBacklightAndCutoff(const uint32_t* pHistogram, uint32_t uBins,
                                                   uint32_t uOrigBacklight, uint32_t uMinRatioQ10,
                                                   uint32_t* pOutBacklight, uint32_t* pCutoffBin);
ABA_EXPORT AbaStatusType RearrangeGammaCurveBasedOnTheContrastGird(uint32_t* pLut, uint32_t uLen,
                                                                   uint32_t uGridSteps, uint32_t uMaxVal);
ABA_EXPORT AbaStatusType RgbHistogramCompose(const uint32_t* pHistR, const uint32_t* pHistG,
                                             const uint32_t* pHistB, uint32_t* pOutHist, uint32_t uBins,
                                             uint32_t uWeightRQ10, uint32_t uWeightGQ10, uint32_t uWeightBQ10);
ABA_EXPORT AbaStatusType SceneChangeHistPreprocessFlexibleBin(const uint32_t* pInHist, uint32_t* pOutHist,
                                                              uint32_t uInBins, uint32_t uOutBins);
ABA_EXPORT AbaStatusType SceneChangeScaleHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                                   uint32_t uBins, uint32_t uTargetSum);
ABA_EXPORT const uint32_t* SelectHistogramChannel(const uint32_t* pHistR, const uint32_t* pHistG,
                                                  const uint32_t* pHistB, uint32_t uChannelIndex);
ABA_EXPORT AbaStatusType WriteUnityLut(uint32_t* pOutLut, uint32_t uLutLen, uint32_t uMaxVal);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif  /* YASVARA_DISPLAY_COLOR_STACK_DISP_ABA_H_ */
