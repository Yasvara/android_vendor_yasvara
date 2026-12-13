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
uint32_t GetRustMask();    // vendor.display.yasvara_rust_mask  (default 3: bit0=PU, bit1=Strategy)
uint32_t GetIdlePolicy();  // vendor.display.yasvara_idle_policy (default 1: smart <=4 layers SDE)

// Tracks the live CwbManagerInterface so Rust fast-paths delegate frames with pending CWB work.
void SetActiveCwbManager(sdm::CwbManagerInterface *mgr);
bool HasPendingCwbForDisplay(int32_t display_id);
void SetCwbCooldownForDisplay(int32_t display_id, uint32_t frames);
bool IsCwbCoolingDownForDisplay(int32_t display_id);
void SetColorCooldownForDisplay(int32_t display_id, uint32_t frames);
bool IsColorCoolingDownForDisplay(int32_t display_id);

// Monotonic per-display commit counter updated in YasResourceProxy::PostCommit so YasStrategy
// only permits cached-FBT after a real PresentDisplay/Commit has consumed the previous Validate.
void NotifyDisplayCommitted(int32_t display_id);
uint64_t GetDisplayCommitSeq(int32_t display_id);

}  // namespace yasvara_sdm
