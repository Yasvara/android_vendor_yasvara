/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include <memory>

namespace dolby {

class DmsHal {
  public:
    virtual ~DmsHal() = default;
    static std::shared_ptr<DmsHal> create();
};

/*
 * Minimal shim for prebuilt Dolby Codec2 (`libdeccfg.so` -> `ddpdec`/`ac4dec`).
 * `DecDynamicConfig::connectService` checks for an empty `shared_ptr` and
 * cleanly falls back to static decoder defaults without needing `dms.service`.
 */
std::shared_ptr<DmsHal> DmsHal::create() {
    return {};
}

}  // namespace dolby
