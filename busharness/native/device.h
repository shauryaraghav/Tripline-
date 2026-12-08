/* busharness reference device in C: allocation-free, fixed-width integers, no globals.
 * Same behaviour as busharness/fsm.py (DeviceFSM); the Python side drives it through ctypes. */
#ifndef BUSHARNESS_DEVICE_H
#define BUSHARNESS_DEVICE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define BH_API __declspec(dllexport)
#else
#define BH_API __attribute__((visibility("default")))
#endif

#define BH_ABI_VERSION 1u
#define BH_FAULT_SEQ_BUG_AT 8u /* keep in sync with fsm.FAULT_SEQ_BUG_AT */

enum bh_state { BH_DISCONNECTED = 0, BH_HANDSHAKE, BH_IDLE, BH_ACTIVE, BH_FAULT_RECOVERY };
enum bh_kind { BH_LINK_UP = 0, BH_LINK_DOWN, BH_FRAME, BH_COMMAND, BH_TICK };
enum bh_reason { BH_OK = 0, BH_REJECT_STATE, BH_REJECT_CRC, BH_REJECT_STALE, BH_REJECT_TYPE, BH_REJECT_CMD };

/* bug mask: bit order must match _BUG_BITS in native/__init__.py */
enum {
    BH_BUG_ACCEPT_BAD_CRC = 1u << 0,
    BH_BUG_ACCEPT_STALE_SEQ = 1u << 1,
    BH_BUG_UNBOUNDED_RETRIES = 1u << 2,
    BH_BUG_BAD_TRANSITION = 1u << 3,
    BH_BUG_IGNORE_WATCHDOG = 1u << 4,
    BH_BUG_HS_TIMEOUT_OFF_BY_ONE = 1u << 5,
    BH_BUG_WATCHDOG_OFF_BY_ONE = 1u << 6,
    BH_BUG_FAULT_SEQ_NOT_RECORDED = 1u << 7
};

typedef struct {
    uint32_t max_retries;
    uint32_t handshake_timeout_ms;
    uint32_t watchdog_ms;
    uint32_t recovery_timeout_ms;
} bh_config_t;

typedef struct {
    bh_config_t cfg;
    uint32_t bugs;
    uint32_t retries;
    uint32_t timer_ms;
    uint32_t idle_ms;
    uint32_t last_seq;
    uint32_t fault_count;
    uint8_t state;
    uint8_t has_last_seq;
} bh_device_t;

typedef struct {
    uint32_t seq;
    uint32_t crc;         /* compared exactly against bh_checksum() */
    uint32_t dt_ms;       /* TICK only */
    const char *ftype;    /* NUL-terminated frame type tag, FRAME only */
    const char *cmd;      /* NUL-terminated command, COMMAND only */
    const uint8_t *payload;
    uint32_t payload_len;
    uint8_t kind;
} bh_event_t;

typedef struct {
    uint8_t accepted;
    uint8_t reason;
    uint8_t prev;
    uint8_t next;
} bh_result_t;

BH_API uint32_t bh_abi_version(void);
BH_API size_t bh_device_size(void);
BH_API size_t bh_event_size(void);
BH_API void bh_init(bh_device_t *d, const bh_config_t *cfg, uint32_t bugs);
BH_API void bh_step(bh_device_t *d, const bh_event_t *ev, bh_result_t *out);
BH_API uint32_t bh_checksum(uint32_t seq, const char *ftype, const uint8_t *payload, uint32_t len);

#ifdef __cplusplus
}
#endif
#endif
