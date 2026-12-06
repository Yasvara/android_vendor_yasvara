// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Extends CAF private/hw_events_interface.h with Xiaomi FINGERPRINT_EVENT.
#ifndef __HW_EVENTS_INTERFACE_H__
#define __HW_EVENTS_INTERFACE_H__

#include <inttypes.h>
#include <private/hw_info_types.h>
#include <map>
#include <utility>
#include <vector>

namespace sdm {

class HWEventHandler;
class HWInterface;

enum HWEvent {
  VSYNC = 0,
  EXIT,
  CEC_READ_MESSAGE,
  SHOW_BLANK_EVENT,
  THERMAL_LEVEL,
  IDLE_POWER_COLLAPSE,
  PINGPONG_TIMEOUT,
  PANEL_DEAD,
  HW_RECOVERY,
  HISTOGRAM,
  BACKLIGHT_EVENT,
  MMRM,
  POWER_EVENT,
  VM_RELEASE_EVENT,
  FINGERPRINT_EVENT,
  HW_EVENT_MAX,
};

class HWEventsInterface {
 public:
  virtual DisplayError Init(DisplayId display_id, uint32_t core_id, SDMDisplayType display_type,
                            HWEventHandler *event_handler,
                            const std::vector<HWEvent> &event_list) = 0;
  virtual DisplayError Deinit() = 0;
  virtual DisplayError SetEventState(HWEvent event, bool enable, void *aux = nullptr) = 0;

  static DisplayError Create(DisplayId display_id, SDMDisplayType display_type,
                             HWEventHandler *event_handler,
                             const std::map<uint32_t, std::vector<HWEvent>> &event_list,
                             std::vector<HWEventsInterface *> *intf);
  static DisplayError Destroy(std::vector<HWEventsInterface *> *intf);

 protected:
  virtual ~HWEventsInterface() {}
};

}  // namespace sdm

#endif  // __HW_EVENTS_INTERFACE_H__
