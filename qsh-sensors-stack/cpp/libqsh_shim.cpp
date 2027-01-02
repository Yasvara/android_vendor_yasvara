// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Binary-compatible C++ ABI shim for `/vendor/lib64/libqsh.so`.
//
// Exports the exact mangled symbols & object layouts verified in `qsh_spec.md` §1
// (`qsh_interface`, `qsh_qmi`, `qsh_glink`, `suid_lookup`, `is_qsh_glink_supported`)
// backed 100% by pure-Rust QRTR (`libyasvara_qsh_rs`), eliminating `libsnsapi.so`,
// `libqmi_cci.so`, and `libprotobuf-cpp-lite`.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <string>
#include <utility>
#include <vector>

#include "yasvara_qsh_ffi.h"

#define QSH_EXPORT __attribute__((visibility("default")))

// Exact 16-byte `sensor_uid` layout (passed in x1, x2 registers on AArch64 AAPCS64).
struct sensor_uid {
    uint64_t low;
    uint64_t high;
};
static_assert(sizeof(sensor_uid) == 16, "sensor_uid must be 16 bytes");
static_assert(sizeof(sensor_uid) == sizeof(QshSuidPod), "sensor_uid/QshSuidPod mismatch");

enum qsh_connection_type {
    QSH_CONN_QMI = 0,
    QSH_CONN_GLINK = 1,
};

struct qsh_conn_config {
    uint64_t raw;
};
static_assert(sizeof(qsh_conn_config) == 8, "qsh_conn_config must be 8 bytes");

struct qsh_glink_config {
    uint64_t raw;
};
static_assert(sizeof(qsh_glink_config) == 8, "qsh_glink_config must be 8 bytes");

enum qsh_interface_error {
    QSH_ERROR_NONE = 0,
    QSH_ERROR_SSR = 1,
    QSH_ERROR_INVALID_STATE = 2,
    QSH_ERROR_TRANSPORT_FAILURE = 3,
};

// Exact 2-arg `qsh_resp_cb` (`IFvjmE`) for 100% AAPCS64 compatibility with BOTH
// `yasvara-alsd` (1-arg lambda ignoring x2) AND stock callers (`libsensorcal`, `qsap_sensors`).
using qsh_resp_cb = std::function<void(uint32_t, uint64_t)>;
using qsh_error_cb = std::function<void(qsh_interface_error)>;
using qsh_event_cb = std::function<void(const uint8_t*, size_t, uint64_t)>;
using suid_cb = std::function<void(const std::string&, const std::vector<sensor_uid>&)>;

extern bool is_qsh_glink_supported();

class QSH_EXPORT qsh_interface {
public:
    virtual int register_cb(sensor_uid suid,
                            qsh_resp_cb resp_cb,
                            qsh_error_cb err_cb,
                            qsh_event_cb evt_cb) = 0;
    virtual int send_request(sensor_uid suid,
                             bool use_jumbo_request,
                             std::string pb_req_msg) = 0;
    virtual ~qsh_interface();

    static qsh_interface* create(qsh_connection_type type, qsh_conn_config cfg);
};

class QSH_EXPORT qsh_qmi : public qsh_interface {
public:
    qsh_qmi();
    ~qsh_qmi() override;

    int register_cb(sensor_uid suid,
                    qsh_resp_cb resp_cb,
                    qsh_error_cb err_cb,
                    qsh_event_cb evt_cb) override;
    int send_request(sensor_uid suid,
                     bool use_jumbo_request,
                     std::string pb_req_msg) override;

private:
    struct CallbackSlot {
        qsh_resp_cb resp_cb;
        qsh_error_cb err_cb;
        qsh_event_cb evt_cb;
    };

    static void OnResp(void* ctx, uint32_t resp_val, uint64_t /*cookie*/) {
        auto* slot = static_cast<CallbackSlot*>(ctx);
        if (slot != nullptr && slot->resp_cb) {
            slot->resp_cb(resp_val, 0);
        }
    }

    static void OnErr(void* ctx, int32_t err) {
        auto* slot = static_cast<CallbackSlot*>(ctx);
        if (slot != nullptr && slot->err_cb) {
            slot->err_cb(static_cast<qsh_interface_error>(err));
        }
    }

    static void OnEvt(void* ctx, const uint8_t* data, size_t len, uint64_t cookie) {
        auto* slot = static_cast<CallbackSlot*>(ctx);
        if (slot != nullptr && slot->evt_cb) {
            slot->evt_cb(data, len, cookie);
        }
    }

    QshClientHandle* _client = nullptr;
    std::mutex _cb_mu;
    std::vector<std::unique_ptr<CallbackSlot>> _cb_slots;
};

class QSH_EXPORT qsh_glink : public qsh_interface {
public:
    explicit qsh_glink(qsh_glink_config cfg);
    ~qsh_glink() override;

    int register_cb(sensor_uid suid,
                    qsh_resp_cb resp_cb,
                    qsh_error_cb err_cb,
                    qsh_event_cb evt_cb) override;
    int send_request(sensor_uid suid,
                     bool use_jumbo_request,
                     std::string pb_req_msg) override;
};

// Exact stock 80-byte (`0x50`) layout on AArch64 libc++; safely fits inside
// `yasvara-alsd`'s `alignas(16) uint8_t suid_obj[256]` placement-new buffer.
class QSH_EXPORT suid_lookup {
public:
    explicit suid_lookup(suid_cb cb);
    ~suid_lookup();

    void request_suid(std::string data_type, bool default_only = false);
    void handle_qsh_event(const uint8_t* data, size_t size, uint64_t ts);

private:
    static void check_layout() {
        static_assert(sizeof(suid_lookup) <= 256,
                      "suid_lookup must fit in 256B placement buffer");
#if defined(_LIBCPP_VERSION) && defined(__aarch64__)
        static_assert(sizeof(suid_lookup) == 80,
                      "suid_lookup must match stock 0x50 layout on AArch64 libc++");
        static_assert(alignof(suid_lookup) == 16,
                      "suid_lookup must be 16-byte aligned on AArch64 libc++");
        static_assert(offsetof(suid_lookup, _qsh_conn) == 0x30,
                      "suid_lookup::_qsh_conn offset mismatch");
        static_assert(offsetof(suid_lookup, _suid_lookup_suid) == 0x38,
                      "suid_lookup::_suid_lookup_suid offset mismatch");
        static_assert(offsetof(suid_lookup, _set_thread_name) == 0x48,
                      "suid_lookup::_set_thread_name offset mismatch");
#endif
    }

    suid_cb _cb;
    qsh_interface* _qsh_conn;
    sensor_uid _suid_lookup_suid;
    bool _set_thread_name;
};

// ============================================================================
// Out-of-line definitions guaranteeing exact exported dynamic symbols & vtables
// ============================================================================

__attribute__((weak, visibility("default"))) bool is_qsh_glink_supported() {
    return yasvara_qsh_is_glink_supported() != 0;
}

qsh_interface::~qsh_interface() = default;

qsh_interface* qsh_interface::create(qsh_connection_type type, qsh_conn_config cfg) {
    if (type == QSH_CONN_QMI) {
        return new qsh_qmi();
    }
    if (type == QSH_CONN_GLINK) {
        qsh_glink_config gcfg{cfg.raw};
        return new qsh_glink(gcfg);
    }
    return nullptr;
}

qsh_qmi::qsh_qmi() : _client(yasvara_qsh_client_create()) {}

qsh_qmi::~qsh_qmi() {
    // Destroy Rust client FIRST (joins reader thread) before freeing C++ callback slots.
    if (_client != nullptr) {
        yasvara_qsh_client_destroy(_client);
        _client = nullptr;
    }
    std::lock_guard<std::mutex> lk(_cb_mu);
    _cb_slots.clear();
}

int qsh_qmi::register_cb(sensor_uid suid,
                         qsh_resp_cb resp_cb,
                         qsh_error_cb err_cb,
                         qsh_event_cb evt_cb) {
    if (_client == nullptr) {
        return -1;
    }
    auto slot = std::make_unique<CallbackSlot>();
    slot->resp_cb = std::move(resp_cb);
    slot->err_cb = std::move(err_cb);
    slot->evt_cb = std::move(evt_cb);
    CallbackSlot* raw = slot.get();
    {
        std::lock_guard<std::mutex> lk(_cb_mu);
        _cb_slots.push_back(std::move(slot));
    }
    return yasvara_qsh_client_register_cb(
        _client,
        suid.low,
        suid.high,
        raw->resp_cb ? &qsh_qmi::OnResp : nullptr,
        raw->err_cb ? &qsh_qmi::OnErr : nullptr,
        raw->evt_cb ? &qsh_qmi::OnEvt : nullptr,
        raw);
}

int qsh_qmi::send_request(sensor_uid suid, bool use_jumbo_request, std::string pb_req_msg) {
    if (_client == nullptr) {
        return -1;
    }
    return yasvara_qsh_client_send_request(
        _client,
        suid.low,
        suid.high,
        use_jumbo_request ? 1u : 0u,
        reinterpret_cast<const uint8_t*>(pb_req_msg.data()),
        pb_req_msg.size());
}

qsh_glink::qsh_glink(qsh_glink_config /*cfg*/) {}

qsh_glink::~qsh_glink() = default;

int qsh_glink::register_cb(sensor_uid /*suid*/,
                           qsh_resp_cb /*resp_cb*/,
                           qsh_error_cb /*err_cb*/,
                           qsh_event_cb /*evt_cb*/) {
    return -1;
}

int qsh_glink::send_request(sensor_uid /*suid*/,
                            bool /*use_jumbo_request*/,
                            std::string /*pb_req_msg*/) {
    return -1;
}

suid_lookup::suid_lookup(suid_cb cb)
    : _cb(std::move(cb)),
      _qsh_conn(nullptr),
      _suid_lookup_suid{0xababababababababULL, 0xababababababababULL},
      _set_thread_name(true) {
    const qsh_connection_type conn_type =
        is_qsh_glink_supported() ? QSH_CONN_GLINK : QSH_CONN_QMI;
    _qsh_conn = qsh_interface::create(conn_type, qsh_conn_config{0});
    if (_qsh_conn != nullptr) {
        _qsh_conn->register_cb(
            _suid_lookup_suid,
            nullptr,
            nullptr,
            [this](const uint8_t* data, size_t size, uint64_t ts) {
                this->handle_qsh_event(data, size, ts);
            });
    }
}

suid_lookup::~suid_lookup() {
    delete _qsh_conn;
    _qsh_conn = nullptr;
}

void suid_lookup::request_suid(std::string data_type, bool default_only) {
    if (_qsh_conn == nullptr) {
        return;
    }
    uint8_t buf[256];
    const size_t n = yasvara_qsh_encode_suid_req(
        reinterpret_cast<const uint8_t*>(data_type.data()),
        data_type.size(),
        default_only ? 1u : 0u,
        buf,
        sizeof(buf));
    if (n == 0) {
        return;
    }
    const bool use_jumbo = data_type.empty();
    std::string payload(reinterpret_cast<const char*>(buf), n);
    (void)_qsh_conn->send_request(_suid_lookup_suid, use_jumbo, std::move(payload));
}

void suid_lookup::handle_qsh_event(const uint8_t* data, size_t size, uint64_t /*ts*/) {
    if (_set_thread_name) {
        _set_thread_name = false;
        (void)pthread_setname_np(pthread_self(), "suid_lookup");
    }
    if (data == nullptr || size == 0 || !_cb) {
        return;
    }
    auto visitor = [](void* ctx,
                      const uint8_t* dt_ptr,
                      size_t dt_len,
                      const QshSuidPod* suids_ptr,
                      size_t suids_len) {
        auto* self = static_cast<suid_lookup*>(ctx);
        if (self == nullptr || !self->_cb) {
            return;
        }
        std::string dt;
        if (dt_ptr != nullptr && dt_len > 0) {
            dt.assign(reinterpret_cast<const char*>(dt_ptr), dt_len);
        }
        std::vector<sensor_uid> suids;
        suids.reserve(suids_len);
        for (size_t i = 0; i < suids_len; ++i) {
            suids.push_back(sensor_uid{suids_ptr[i].low, suids_ptr[i].high});
        }
        self->_cb(dt, suids);
    };
    (void)yasvara_qsh_decode_suid_event(data, size, visitor, this);
}
