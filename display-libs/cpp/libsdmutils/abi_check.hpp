// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <core/display_interface.h>
#include <core/layer_stack.h>
#include <utils/formats.h>

#include <cstddef>

namespace yasvara_sdmutils_abi {
using namespace sdm;
static_assert(offsetof(Layer, composition) == 0xc60, "Layer::composition mismatch");
static_assert(offsetof(Layer, src_rect) == 0xc64, "Layer::src_rect mismatch");
static_assert(offsetof(LayerBuffer, format) == 0x14, "LayerBuffer::format mismatch");
static_assert(offsetof(LayerBuffer, dataspace) == 0x108, "LayerBuffer::dataspace mismatch");
static_assert(offsetof(CwbConfig, cwb_roi) == 0x04, "CwbConfig::cwb_roi mismatch");
static_assert(offsetof(CwbConfig, tap_point) == 0x24, "CwbConfig::tap_point mismatch");
static_assert(sizeof(ColorMetaData) == 0xaf4, "ColorMetaData sizeof mismatch");
}  // namespace yasvara_sdmutils_abi
