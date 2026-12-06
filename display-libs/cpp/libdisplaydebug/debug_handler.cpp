// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include <debug_handler.h>

namespace display {

class DefaultDebugHandler : public DebugHandler {
 public:
  void Error(const char *, ...) override {}
  void Warning(const char *, ...) override {}
  void Info(const char *, ...) override {}
  void Debug(const char *, ...) override {}
  void Verbose(const char *, ...) override {}
  void BeginTrace(const char *, const char *, const char *) override {}
  void EndTrace() override {}
  int GetProperty(const char *, int *) override { return -1; }
  int GetProperty(const char *, char *) override { return -1; }
};

DefaultDebugHandler g_default_debug_handler;
DebugHandler *DebugHandler::debug_handler_ = &g_default_debug_handler;
std::bitset<32> DebugHandler::log_mask_ = 0x1;

void DebugHandler::Set(DebugHandler *debug_handler) {
  debug_handler_ = debug_handler ? debug_handler : &g_default_debug_handler;
}

}  // namespace display
