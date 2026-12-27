// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <aidl/android/hardware/radio/RadioError.h>
#include <aidl/android/hardware/radio/RadioIndicationType.h>
#include <aidl/android/hardware/radio/RadioResponseInfo.h>
#include <aidl/android/hardware/radio/RadioResponseType.h>
#include <android/binder_auto_utils.h>
#include <android/binder_ibinder.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace yasvara::rild {

constexpr int32_t kNumSimSlots = 2;

struct ClientBindResult {
    bool same_binder = false;
    bool client_already_dead = false;
    uint64_t generation = 0;
};

// Race-free, zero-UAF, generation-guarded Binder client callback holder with
// AIBinder_DeathRecipient + AIBinder_DeathRecipient_setOnUnlinked.
// Strict lock order: caller cleanup_mutex (if any) -> bind_mutex -> state_->mutex.
// - `bind_mutex` serializes concurrent `bind()` / destructor unlink+link sequences.
// - `mutex` is never held across AIBinder_linkToDeath, AIBinder_unlinkToDeath,
//   death callbacks, or client Binder IPC.
// - `bind()` never invokes `on_death` reentrantly; if the new binder is already dead
//   (`STATUS_DEAD_OBJECT`), it clears callbacks, advances `generation`, and sets
//   `ClientBindResult::client_already_dead = true`.
template <typename RespT, typename IndT>
class ClientCallbackSlot {
  public:
    // Receives the generation of the client that died and a safe query function for
    // the current generation (avoids capturing raw `this` in death callbacks).
    using DeathCallback = std::function<void(uint64_t dead_gen, const std::function<uint64_t()>&)>;

    explicit ClientCallbackSlot(DeathCallback on_death = {})
        : state_(std::make_shared<State>(std::move(on_death))) {}

    ~ClientCallbackSlot() {
        std::lock_guard<std::mutex> bind_lock(state_->bind_mutex);
        ::ndk::SpAIBinder old_binder;
        void* old_cookie = nullptr;
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            ++state_->generation;
            state_->response.reset();
            state_->indication.reset();
            old_binder = state_->linked_binder;
            state_->linked_binder.set(nullptr);
            old_cookie = state_->linked_cookie;
            state_->linked_cookie = nullptr;
        }
        if (old_binder.get() != nullptr && old_cookie != nullptr) {
            AIBinder_unlinkToDeath(old_binder.get(), state_->recipient.get(), old_cookie);
        }
    }

    ClientBindResult bind(const std::shared_ptr<RespT>& in_resp,
                          const std::shared_ptr<IndT>& in_ind,
                          bool publish_indication = true) {
        std::lock_guard<std::mutex> bind_lock(state_->bind_mutex);

        ::ndk::SpAIBinder new_binder;
        if (in_resp) {
            new_binder = in_resp->asBinder();
        } else if (in_ind) {
            new_binder = in_ind->asBinder();
        }

        ::ndk::SpAIBinder old_binder;
        void* old_cookie = nullptr;
        uint64_t new_gen = 0;
        bool same_binder = false;
        bool already_dead = false;

        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            same_binder = (state_->linked_binder.get() != nullptr &&
                           new_binder.get() != nullptr &&
                           !AIBinder_lt(state_->linked_binder.get(), new_binder.get()) &&
                           !AIBinder_lt(new_binder.get(), state_->linked_binder.get()));
            new_gen = ++state_->generation;
            old_binder = state_->linked_binder;
            state_->linked_binder.set(nullptr);
            old_cookie = state_->linked_cookie;
            state_->linked_cookie = nullptr;
            state_->response = in_resp;
            state_->indication = publish_indication ? in_ind : nullptr;
        }

        if (old_binder.get() != nullptr && old_cookie != nullptr) {
            AIBinder_unlinkToDeath(old_binder.get(), state_->recipient.get(), old_cookie);
        }

        if (new_binder.get() != nullptr) {
            auto* cookie = new DeathCookie{state_, new_gen};
            // libbinder_ndk guarantees onBinderUnlinked fires exactly once per
            // AIBinder_linkToDeath call (even on error), so never delete cookie here.
            // Publish linked_binder/linked_cookie ONLY after STATUS_OK so a freed
            // cookie pointer can never be observed or passed to unlinkToDeath.
            binder_status_t st =
                AIBinder_linkToDeath(new_binder.get(), state_->recipient.get(), cookie);
            if (st == STATUS_OK) {
                bool still_current = false;
                {
                    std::lock_guard<std::mutex> lock(state_->mutex);
                    if (state_->generation == new_gen) {
                        state_->linked_binder = new_binder;
                        state_->linked_cookie = cookie;
                        still_current = true;
                    }
                }
                if (!still_current) {
                    AIBinder_unlinkToDeath(new_binder.get(), state_->recipient.get(), cookie);
                }
            } else if (st == STATUS_DEAD_OBJECT) {
                already_dead = true;
                std::lock_guard<std::mutex> lock(state_->mutex);
                if (state_->generation == new_gen) {
                    ++state_->generation;
                    state_->response.reset();
                    state_->indication.reset();
                    state_->linked_binder.set(nullptr);
                    state_->linked_cookie = nullptr;
                }
            }
        }

        return ClientBindResult{same_binder, already_dead, new_gen};
    }

    void publishIndication(const std::shared_ptr<IndT>& in_ind, uint64_t expected_gen) {
        std::lock_guard<std::mutex> lock(state_->mutex);
        if (state_->generation == expected_gen) {
            state_->indication = in_ind;
        }
    }

    std::shared_ptr<RespT> getResponse() const {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->response;
    }

    std::shared_ptr<IndT> getIndication() const {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->indication;
    }

    std::pair<std::shared_ptr<IndT>, uint64_t> getIndicationWithGen() const {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return {state_->indication, state_->generation};
    }

    uint64_t generation() const {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->generation;
    }

  private:
    struct State;
    struct DeathCookie {
        std::weak_ptr<State> state;
        uint64_t gen;
    };

    struct State {
        explicit State(DeathCallback cb)
            : on_death(std::move(cb)),
              recipient(AIBinder_DeathRecipient_new(&ClientCallbackSlot::onBinderDied)) {
            AIBinder_DeathRecipient_setOnUnlinked(
                recipient.get(), &ClientCallbackSlot::onBinderUnlinked);
        }

        DeathCallback on_death;
        ::ndk::ScopedAIBinder_DeathRecipient recipient;
        std::mutex bind_mutex;
        mutable std::mutex mutex;
        uint64_t generation = 0;
        std::shared_ptr<RespT> response;
        std::shared_ptr<IndT> indication;
        ::ndk::SpAIBinder linked_binder;
        void* linked_cookie = nullptr;
    };

    static void handleDeath(const std::shared_ptr<State>& st, uint64_t gen) {
        bool cleared = false;
        DeathCallback cb;
        {
            std::lock_guard<std::mutex> lock(st->mutex);
            if (st->generation == gen) {
                // Advance generation so publishIndication(gen) cannot resurrect dead proxy
                // and delayed death callbacks can detect whether a new client rebound.
                ++st->generation;
                st->response.reset();
                st->indication.reset();
                st->linked_binder.set(nullptr);
                st->linked_cookie = nullptr;
                cb = st->on_death;
                cleared = true;
            }
        }
        if (cleared && cb) {
            cb(gen, [st]() {
                std::lock_guard<std::mutex> lock(st->mutex);
                return st->generation;
            });
        }
    }

    static void onBinderDied(void* raw_cookie) {
        auto* cookie = static_cast<DeathCookie*>(raw_cookie);
        if (!cookie) return;
        if (auto st = cookie->state.lock()) {
            handleDeath(st, cookie->gen);
        }
    }

    static void onBinderUnlinked(void* raw_cookie) {
        delete static_cast<DeathCookie*>(raw_cookie);
    }

    std::shared_ptr<State> state_;
};

inline ::aidl::android::hardware::radio::RadioResponseInfo makeResponseInfo(
    int32_t serial,
    ::aidl::android::hardware::radio::RadioError err =
        ::aidl::android::hardware::radio::RadioError::NONE) {
    ::aidl::android::hardware::radio::RadioResponseInfo info{};
    info.type = ::aidl::android::hardware::radio::RadioResponseType::SOLICITED;
    info.serial = serial;
    info.error = err;
    return info;
}

// Live AOSP AIDL V3 service registration entrypoints
bool registerRadioModemServices();
bool registerRadioSimServices();
bool registerRadioConfigService();
bool registerRadioNetworkServices();
bool registerRadioDataServices();
bool registerRadioVoiceServices();
bool registerRadioMessagingServices();
bool registerRadioImsServices();

// Unsolicited indication dispatchers (invoked from qrtr_thread)
void dispatchRadioModemIndication(int32_t slot, int32_t radio_state);
void dispatchRadioModemResetIndication(int32_t slot, int32_t reason_code);
void dispatchRadioSimIndication(int32_t slot);
void dispatchRadioUiccAppsEnablementIndication(int32_t slot, bool enabled);
void dispatchRadioConfigSimSlotStatusIndication();
void dispatchRadioNetworkStateIndication(int32_t slot);
void dispatchRadioSignalIndication(int32_t slot, int32_t lte_rsrp, int32_t nr_rsrp);
void dispatchRadioLinkCapacityIndication(int32_t slot, int32_t dl_kbps, int32_t ul_kbps);
void dispatchRadioDataCallListIndication(int32_t slot);
void dispatchRadioVoiceCallStateIndication(int32_t slot);
void dispatchRadioVoiceUssdIndication(int32_t slot);
void dispatchRadioNewSmsIndication(int32_t slot);

}  // namespace yasvara::rild
