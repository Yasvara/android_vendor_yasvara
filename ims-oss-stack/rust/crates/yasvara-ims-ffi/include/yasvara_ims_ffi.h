// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// C-ABI interface for libyasvara_ims_ffi (yasvara-sip + yasvara-rtp bridge)
// matching NativeImsBridge.java wire protocol (PROTOCOL_MAGIC = 0x59494D53).

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Wire framing constants matching NativeImsBridge.java
#define YIMS_PROTOCOL_MAGIC 0x59494D53u /* "YIMS" */
#define YIMS_PROTOCOL_VERSION 1u
#define YIMS_HEADER_SIZE 24u
#define YIMS_MAX_PAYLOAD_BYTES (256u * 1024u)
#define YIMS_SOCKET_NAME "ims_ipc"

// Outbound command opcodes (Java YasvaraImsService -> native imsdaemon_yasvara)
#define YIMS_CMD_ENABLE_IMS 0x0001u
#define YIMS_CMD_DISABLE_IMS 0x0002u
#define YIMS_CMD_RESET_IMS 0x0003u
#define YIMS_CMD_UPDATE_CAPABILITIES 0x0004u
#define YIMS_CMD_TRIGGER_FULL_REG 0x0005u
#define YIMS_CMD_TRIGGER_DEREG 0x0006u
#define YIMS_CMD_UPDATE_SIP_DELEGATE_REG 0x0007u
#define YIMS_CMD_DEREG_SIP_DELEGATE 0x0008u

#define YIMS_CMD_CALL_START 0x0101u
#define YIMS_CMD_CALL_START_CONF 0x0102u
#define YIMS_CMD_CALL_ACCEPT 0x0103u
#define YIMS_CMD_CALL_REJECT 0x0104u
#define YIMS_CMD_CALL_TERMINATE 0x0105u
#define YIMS_CMD_CALL_HOLD 0x0106u
#define YIMS_CMD_CALL_RESUME 0x0107u
#define YIMS_CMD_CALL_MERGE 0x0108u
#define YIMS_CMD_CALL_UPDATE 0x0109u
#define YIMS_CMD_CALL_DEFLECT 0x010Au
#define YIMS_CMD_CALL_TRANSFER 0x010Bu
#define YIMS_CMD_CALL_MUTE 0x010Cu
#define YIMS_CMD_CALL_DTMF 0x010Du
#define YIMS_CMD_CALL_USSD 0x010Eu
#define YIMS_CMD_CALL_RTT 0x010Fu
#define YIMS_CMD_CALL_RTP_EXT 0x0110u
#define YIMS_CMD_CALL_ANBR 0x0111u
#define YIMS_CMD_CALL_CONF_PARTICIPANTS 0x0112u

#define YIMS_CMD_VIDEO_CONTROL 0x0201u
#define YIMS_CMD_SMS_SEND 0x0301u
#define YIMS_CMD_SMS_ACK 0x0302u
#define YIMS_CMD_SMS_ACK_REPORT 0x0303u
#define YIMS_CMD_SMS_MEMORY_AVAILABLE 0x0304u
#define YIMS_CMD_UT_REQUEST 0x0401u
#define YIMS_CMD_SRVCC_EVENT 0x0501u
#define YIMS_CMD_SIP_DELEGATE_CREATE 0x0601u
#define YIMS_CMD_SIP_DELEGATE_DESTROY 0x0602u
#define YIMS_CMD_SIP_DELEGATE_SEND 0x0603u
#define YIMS_CMD_TTY_MODE 0x0701u
#define YIMS_CMD_TB_CALL_WAITING 0x0702u

// Inbound event opcodes (native imsdaemon_yasvara -> Java YasvaraImsService)
#define YIMS_EVT_REG_STATE_CHANGED 0x8001u
#define YIMS_EVT_REG_URI_CHANGED 0x8002u
#define YIMS_EVT_CAPABILITY_STATUS 0x8003u
#define YIMS_EVT_INCOMING_CALL 0x8101u
#define YIMS_EVT_CALL_STATE_CHANGED 0x8102u
#define YIMS_EVT_SMS_SEND_RESULT 0x8301u
#define YIMS_EVT_SMS_RECEIVED 0x8302u
#define YIMS_EVT_SMS_STATUS_REPORT 0x8303u
#define YIMS_EVT_UT_RESPONSE 0x8401u
#define YIMS_EVT_SIP_DELEGATE_MESSAGE 0x8601u

// Status codes returned by FFI functions
#define YIMS_OK 0
#define YIMS_ERR_INVALID_ARG (-1)
#define YIMS_ERR_INVALID_FRAME (-2)
#define YIMS_ERR_UNKNOWN_OPCODE (-3)
#define YIMS_ERR_INTERNAL (-4)

typedef struct YasvaraImsEngine YasvaraImsEngine;

typedef void (*YasvaraImsEventCallback)(
        void* user_ctx,
        int32_t slot_id,
        uint32_t event_opcode,
        uint32_t token,
        const uint8_t* payload,
        size_t payload_len);

YasvaraImsEngine* yasvara_ims_engine_create(void);
void yasvara_ims_engine_destroy(YasvaraImsEngine* engine);

void yasvara_ims_engine_set_event_callback(
        YasvaraImsEngine* engine,
        YasvaraImsEventCallback cb,
        void* user_ctx);

int32_t yasvara_ims_engine_handle_command(
        YasvaraImsEngine* engine,
        int32_t slot_id,
        uint32_t opcode,
        uint32_t token,
        const uint8_t* payload,
        size_t payload_len);

int32_t yasvara_ims_engine_handle_frame(
        YasvaraImsEngine* engine,
        const uint8_t* frame,
        size_t frame_len);

size_t yasvara_ims_encode_frame(
        int32_t slot_id,
        uint32_t opcode,
        uint32_t token,
        const uint8_t* payload,
        size_t payload_len,
        uint8_t* out_buf,
        size_t out_cap);

int32_t yasvara_ims_decode_header(
        const uint8_t* hdr,
        size_t hdr_len,
        int32_t* out_slot_id,
        uint32_t* out_opcode,
        uint32_t* out_token,
        uint32_t* out_payload_len);

uint32_t yasvara_ims_engine_slot_reg_state(const YasvaraImsEngine* engine, int32_t slot_id);
uint32_t yasvara_ims_engine_active_call_count(const YasvaraImsEngine* engine, int32_t slot_id);
uint32_t yasvara_ims_engine_rtp_packet_count(const YasvaraImsEngine* engine, int32_t slot_id);

#ifdef __cplusplus
}
#endif
