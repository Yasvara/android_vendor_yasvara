#pragma once

#include <private/extension_interface.h>
#include <stdint.h>

namespace yasvara_sdm {

// Loads /vendor/lib64/libsdmextension_orig.so once (thread-safe).
// Returns nullptr if not present (e.g. standalone open-source mode).
void *GetOrigHandle();
void *ResolveOrigSym(const char *name);

sdm::DisplayError CreateOrigExtension(uint16_t version, sdm::ExtensionInterface **out);
sdm::DisplayError DestroyOrigExtension(sdm::ExtensionInterface *ext);

// Lock-free cached property reader (re-checks only when Android property serial advances).
uint32_t GetRustMask();    // persist.yasvara.sdm.rust_mask  (default 3: bit0=PU, bit1=Strategy)
uint32_t GetIdlePolicy();  // persist.yasvara.sdm.idle_policy (default 1: smart <=4 layers SDE)

}  // namespace yasvara_sdm
