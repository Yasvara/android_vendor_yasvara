// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Rust-backed `#![no_std]` SDM format lookup & O(1) color-metadata conversion (`libsdmutils.so`).
// Eliminates 7 std::unordered_map lookups per convertToLegacyColorMetadata call.

#include <errno.h>
#include <utils/formats.h>

#include <cstring>

#include "yasvara_display_rs.h"

#define __CLASS__ "FormatsUtils"

namespace sdm {

static_assert(sizeof(FormatTileSize) == sizeof(YasFormatTileSize), "FormatTileSize ABI mismatch");

namespace {

inline ColorPrimaries MapPrimariesFast(QtiColorPrimaries p) {
  switch (p) {
    case QtiColorPrimaries_BT709_5: return ColorPrimaries_BT709_5;
    case QtiColorPrimaries_BT470_6M: return ColorPrimaries_BT470_6M;
    case QtiColorPrimaries_BT601_6_625: return ColorPrimaries_BT601_6_625;
    case QtiColorPrimaries_BT601_6_525: return ColorPrimaries_BT601_6_525;
    case QtiColorPrimaries_SMPTE_240M: return ColorPrimaries_SMPTE_240M;
    case QtiColorPrimaries_GenericFilm: return ColorPrimaries_GenericFilm;
    case QtiColorPrimaries_BT2020: return ColorPrimaries_BT2020;
    case QtiColorPrimaries_SMPTE_ST428: return ColorPrimaries_SMPTE_ST428;
    case QtiColorPrimaries_AdobeRGB: return ColorPrimaries_AdobeRGB;
    case QtiColorPrimaries_DCIP3: return ColorPrimaries_DCIP3;
    case QtiColorPrimaries_EBU3213: return ColorPrimaries_EBU3213;
    case QtiColorPrimaries_Max: return ColorPrimaries_Max;
    default: return static_cast<ColorPrimaries>(0);
  }
}

inline ColorRange MapRangeFast(QtiColorRange r) {
  switch (r) {
    case QtiRange_Limited: return Range_Limited;
    case QtiRange_Full: return Range_Full;
    case QtiRange_Extended: return Range_Extended;
    case QtiRange_Max: return Range_Max;
    default: return static_cast<ColorRange>(0);
  }
}

inline GammaTransfer MapTransferFast(QtiGammaTransfer t) {
  switch (t) {
    case QtiTransfer_sRGB: return Transfer_sRGB;
    case QtiTransfer_Gamma2_2: return Transfer_Gamma2_2;
    case QtiTransfer_Gamma2_8: return Transfer_Gamma2_8;
    case QtiTransfer_SMPTE_170M: return Transfer_SMPTE_170M;
    case QtiTransfer_SMPTE_240M: return Transfer_SMPTE_240M;
    case QtiTransfer_Linear: return Transfer_Linear;
    case QtiTransfer_Log: return Transfer_Log;
    case QtiTransfer_Log_Sqrt: return Transfer_Log_Sqrt;
    case QtiTransfer_XvYCC: return Transfer_XvYCC;
    case QtiTransfer_BT1361: return Transfer_BT1361;
    case QtiTransfer_sYCC: return Transfer_sYCC;
    case QtiTransfer_BT2020_2_1: return Transfer_BT2020_2_1;
    case QtiTransfer_BT2020_2_2: return Transfer_BT2020_2_2;
    case QtiTransfer_SMPTE_ST2084: return Transfer_SMPTE_ST2084;
    case QtiTransfer_ST_428: return Transfer_ST_428;
    case QtiTransfer_HLG: return Transfer_HLG;
    case QtiTransfer_Max: return Transfer_Max;
    default: return static_cast<GammaTransfer>(0);
  }
}

inline MatrixCoEfficients MapMatrixFast(QtiMatrixCoEfficients m) {
  switch (m) {
    case QtiMatrixCoEff_Identity: return MatrixCoEff_Identity;
    case QtiMatrixCoEff_BT709_5: return MatrixCoEff_BT709_5;
    case QtiMatrixCoeff_FCC_73_682: return MatrixCoeff_FCC_73_682;
    case QtiMatrixCoEff_BT601_6_625: return MatrixCoEff_BT601_6_625;
    case QtiMatrixCoEff_BT601_6_525: return MatrixCoEff_BT601_6_525;
    case QtiMatrixCoEff_SMPTE240M: return MatrixCoEff_SMPTE240M;
    case QtiMatrixCoEff_YCgCo: return MatrixCoEff_YCgCo;
    case QtiMatrixCoEff_BT2020: return MatrixCoEff_BT2020;
    case QtiMatrixCoEff_BT2020Constant: return MatrixCoEff_BT2020Constant;
    case QtiMatrixCoEff_BT601_6_Unadjusted: return MatrixCoEff_BT601_6_Unadjusted;
    case QtiMatrixCoEff_DCIP3: return MatrixCoEff_DCIP3;
    case QtiMatrixCoEff_Chroma_NonConstant: return MatrixCoEff_Chroma_NonConstant;
    case QtiMatrixCoEff_Max: return MatrixCoEff_Max;
    default: return static_cast<MatrixCoEfficients>(0);
  }
}

}  // namespace

bool IsUBWCFormat(LayerBufferFormat format) {
  return yas_fmt_is_ubwc(static_cast<uint32_t>(format));
}

bool Is10BitFormat(LayerBufferFormat format) {
  return yas_fmt_is_10bit(static_cast<uint32_t>(format));
}

bool Is16BitFormat(LayerBufferFormat format) {
  return yas_fmt_is_16bit(static_cast<uint32_t>(format));
}

bool IsRgbFormat(const LayerBufferFormat &format) {
  return yas_fmt_is_rgb(static_cast<uint32_t>(format));
}

const char *GetFormatString(const LayerBufferFormat &format) {
  return yas_fmt_name(static_cast<uint32_t>(format));
}

BufferLayout GetBufferLayout(LayerBufferFormat format) {
  return static_cast<BufferLayout>(yas_fmt_buffer_layout(static_cast<uint32_t>(format)));
}

float GetBufferFormatBpp(LayerBufferFormat format) {
  return yas_fmt_bpp(static_cast<uint32_t>(format));
}

int GetCwbAlignmentFactor(LayerBufferFormat format) {
  return yas_fmt_cwb_alignment(static_cast<uint32_t>(format));
}

int GetBufferFormatTileSize(LayerBufferFormat format, FormatTileSize *tile_size) {
  return yas_fmt_tile_size(static_cast<uint32_t>(format),
                           reinterpret_cast<YasFormatTileSize *>(tile_size));
}

bool HasAlphaChannel(LayerBufferFormat format) {
  return yas_fmt_has_alpha(static_cast<uint32_t>(format));
}

bool IsWideColor(const QtiColorPrimaries &primary) {
  return primary == QtiColorPrimaries_DCIP3 || primary == QtiColorPrimaries_BT2020;
}

bool IsExtendedRange(LayerBuffer buffer) {
  return Is16BitFormat(buffer.format) && buffer.dataspace.range == QtiRange_Extended;
}

ColorMetaData convertToLegacyColorMetadata(const LayerBuffer *buffer) {
  ColorMetaData data = {};
  data.colorPrimaries = MapPrimariesFast(buffer->dataspace.colorPrimaries);
  data.range = MapRangeFast(buffer->dataspace.range);
  data.transfer = MapTransferFast(buffer->dataspace.transfer);
  data.matrixCoefficients = MapMatrixFast(buffer->matrixCoefficients);

  // mastering display
  data.masteringDisplayInfo.colorVolumeSEIEnabled =
      buffer->masteringDisplayInfo.colorVolumeSEIEnabled;
  data.masteringDisplayInfo.primaries.rgbPrimaries[0][0] =
      buffer->masteringDisplayInfo.primaryRed.x;
  data.masteringDisplayInfo.primaries.rgbPrimaries[0][1] =
      buffer->masteringDisplayInfo.primaryRed.y;
  data.masteringDisplayInfo.primaries.rgbPrimaries[1][0] =
      buffer->masteringDisplayInfo.primaryGreen.x;
  data.masteringDisplayInfo.primaries.rgbPrimaries[1][1] =
      buffer->masteringDisplayInfo.primaryGreen.y;
  data.masteringDisplayInfo.primaries.rgbPrimaries[2][0] =
      buffer->masteringDisplayInfo.primaryBlue.x;
  data.masteringDisplayInfo.primaries.rgbPrimaries[2][1] =
      buffer->masteringDisplayInfo.primaryBlue.y;
  data.masteringDisplayInfo.primaries.whitePoint[0] = buffer->masteringDisplayInfo.whitePoint.x;
  data.masteringDisplayInfo.primaries.whitePoint[1] = buffer->masteringDisplayInfo.whitePoint.y;
  data.masteringDisplayInfo.maxDisplayLuminance =
      buffer->masteringDisplayInfo.maxDisplayLuminance;
  data.masteringDisplayInfo.minDisplayLuminance =
      buffer->masteringDisplayInfo.minDisplayLuminance;

  // content light level
  data.contentLightLevel.lightLevelSEIEnabled = buffer->contentLightLevel.lightLevelSEIEnabled;
  data.contentLightLevel.maxContentLightLevel = buffer->contentLightLevel.maxContentLightLevel;
  data.contentLightLevel.maxPicAverageLightLevel =
      buffer->contentLightLevel.maxFrameAverageLightLevel;
  data.contentLightLevel.minPicAverageLightLevel = 0;

  // color remapping info
  data.cRI.criEnabled = buffer->cRI.criEnabled;
  data.cRI.crId = buffer->cRI.crId;
  data.cRI.crCancelFlag = buffer->cRI.crCancelFlag;
  data.cRI.crPersistenceFlag = buffer->cRI.crPersistenceFlag;
  data.cRI.crVideoSignalInfoPresentFlag = buffer->cRI.crVideoSignalInfoPresentFlag;
  data.cRI.crRange = buffer->cRI.crRange;
  data.cRI.crPrimaries = MapPrimariesFast(buffer->cRI.crPrimaries);
  data.cRI.crTransferFunction = MapTransferFast(buffer->cRI.crTransferFunction);
  data.cRI.crMatrixCoefficients = MapMatrixFast(buffer->cRI.crMatrixCoefficients);
  data.cRI.crInputBitDepth = buffer->cRI.crInputBitDepth;
  data.cRI.crOutputBitDepth = buffer->cRI.crOutputBitDepth;
  std::memcpy(&data.cRI.crPreLutNumValMinusOne, &buffer->cRI.crPreLutNumValMinusOne,
              sizeof(uint32_t) * 3);
  std::memcpy(&data.cRI.crPreLutCodedValue, &buffer->cRI.crPreLutCodedValue,
              sizeof(uint32_t) * 99);
  std::memcpy(&data.cRI.crPreLutTargetValue, &buffer->cRI.crPreLutTargetValue,
              sizeof(uint32_t) * 99);
  data.cRI.crMatrixPresentFlag = buffer->cRI.crMatrixPresentFlag;
  data.cRI.crLog2MatrixDenom = buffer->cRI.crLog2MatrixDenom;
  std::memcpy(&data.cRI.crCoefficients, &buffer->cRI.crCoefficients, sizeof(uint32_t) * 9);
  std::memcpy(&data.cRI.crPostLutNumValMinusOne, &buffer->cRI.crPostLutNumValMinusOne,
              sizeof(uint32_t) * 3);
  std::memcpy(&data.cRI.crPostLutCodedValue, &buffer->cRI.crPostLutCodedValue,
              sizeof(uint32_t) * 99);
  std::memcpy(&data.cRI.crPostLutTargetValue, &buffer->cRI.crPostLutTargetValue,
              sizeof(uint32_t) * 99);

  // dynamic metadata
  data.dynamicMetaDataValid = buffer->dynamicMetadata.dynamicMetaDataValid;
  data.dynamicMetaDataLen = buffer->dynamicMetadata.dynamicMetaDataLen;
  if (data.dynamicMetaDataLen > 0) {
    uint32_t copy_len = data.dynamicMetaDataLen;
    if (copy_len > sizeof(data.dynamicMetaDataPayload)) {
      copy_len = sizeof(data.dynamicMetaDataPayload);
    }
    std::memcpy(&data.dynamicMetaDataPayload, &buffer->dynamicMetadata.dynamicMetaDataPayload,
                copy_len);
  }

  return data;
}

}  // namespace sdm
