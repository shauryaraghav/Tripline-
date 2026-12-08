#include "device.h"

#include <string.h>

static uint32_t sat_add(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    return s < a ? UINT32_MAX : s;
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t n) {
    size_t i;
    int k;
    for (i = 0; i < n; i++) {
        crc ^= p[i];
        for (k = 0; k < 8; k++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return crc;
}

/* 16-bit checksum: low 16 bits of CRC-32 over seq (u32 big endian), type tag, 0x00, payload. */
uint32_t bh_checksum(uint32_t seq, const char *ftype, const uint8_t *payload, uint32_t len) {
    uint8_t hdr[4];
    const uint8_t zero = 0;
    const char *tag = ftype ? ftype : "";
    uint32_t c = 0xFFFFFFFFu;
    hdr[0] = (uint8_t)(seq >> 24);
    hdr[1] = (uint8_t)(seq >> 16);
    hdr[2] = (uint8_t)(seq >> 8);
    hdr[3] = (uint8_t)seq;
    c = crc32_update(c, hdr, 4);
    c = crc32_update(c, (const uint8_t *)tag, strlen(tag));
    c = crc32_update(c, &zero, 1);
    if (payload && len) {
        c = crc32_update(c, payload, len);
    }
    return (~c) & 0xFFFFu;
}

uint32_t bh_abi_version(void) { return BH_ABI_VERSION; }
size_t bh_device_size(void) { return sizeof(bh_device_t); }
size_t bh_event_size(void) { return sizeof(bh_event_t); }

static int has_bug(const bh_device_t *d, uint32_t bit) { return (d->bugs & bit) != 0u; }

static void enter(bh_device_t *d, uint8_t s) {
    d->state = s;
    d->timer_ms = 0;
    d->idle_ms = 0;
    d->retries = 0;
    if (s == BH_DISCONNECTED || s == BH_HANDSHAKE) {
        d->has_last_seq = 0;
        d->last_seq = 0;
        d->fault_count = 0;
    }
}

static void record_seq(bh_device_t *d, uint32_t seq) {
    d->last_seq = seq;
    d->has_last_seq = 1;
}

static void retry(bh_device_t *d) {
    if (d->retries >= d->cfg.max_retries && !has_bug(d, BH_BUG_UNBOUNDED_RETRIES)) {
        enter(d, BH_DISCONNECTED);
    } else {
        d->retries = sat_add(d->retries, 1u);
        d->timer_ms = 0;
    }
}

static void on_tick(bh_device_t *d, uint32_t dt) {
    uint32_t limit;
    switch (d->state) {
    case BH_HANDSHAKE:
        d->timer_ms = sat_add(d->timer_ms, dt);
        limit = d->cfg.handshake_timeout_ms;
        if (has_bug(d, BH_BUG_HS_TIMEOUT_OFF_BY_ONE) ? d->timer_ms > limit : d->timer_ms >= limit) {
            retry(d);
        }
        break;
    case BH_FAULT_RECOVERY:
        d->timer_ms = sat_add(d->timer_ms, dt);
        if (d->timer_ms >= d->cfg.recovery_timeout_ms) {
            retry(d);
        }
        break;
    case BH_ACTIVE: {
        int hit;
        d->idle_ms = sat_add(d->idle_ms, dt);
        limit = d->cfg.watchdog_ms;
        hit = has_bug(d, BH_BUG_WATCHDOG_OFF_BY_ONE) ? d->idle_ms > limit : d->idle_ms >= limit;
        if (hit && !has_bug(d, BH_BUG_IGNORE_WATCHDOG)) {
            enter(d, BH_FAULT_RECOVERY);
        }
        break;
    }
    default:
        break;
    }
}

static uint8_t on_frame(bh_device_t *d, const bh_event_t *ev) {
    const char *tag = ev->ftype ? ev->ftype : "";
    int stale;
    if (!has_bug(d, BH_BUG_ACCEPT_BAD_CRC) &&
        bh_checksum(ev->seq, tag, ev->payload, ev->payload_len) != ev->crc) {
        return BH_REJECT_CRC;
    }
    if (d->state == BH_DISCONNECTED) {
        return BH_REJECT_STATE;
    }
    stale = d->has_last_seq && ev->seq <= d->last_seq;
    if (stale && !has_bug(d, BH_BUG_ACCEPT_STALE_SEQ)) {
        return BH_REJECT_STALE;
    }
    if (strcmp(tag, "HELLO_ACK") == 0) {
        if (d->state != BH_HANDSHAKE) {
            return BH_REJECT_STATE;
        }
        enter(d, BH_IDLE);
        record_seq(d, ev->seq);
    } else if (strcmp(tag, "TELEM") == 0) {
        if (d->state != BH_IDLE && d->state != BH_ACTIVE) {
            return BH_REJECT_STATE;
        }
        record_seq(d, ev->seq);
        d->idle_ms = 0;
    } else if (strcmp(tag, "FAULT") == 0) {
        if (d->state != BH_IDLE && d->state != BH_ACTIVE) {
            return BH_REJECT_STATE;
        }
        enter(d, BH_FAULT_RECOVERY);
        d->fault_count = sat_add(d->fault_count, 1u);
        if (!(has_bug(d, BH_BUG_FAULT_SEQ_NOT_RECORDED) && d->fault_count >= BH_FAULT_SEQ_BUG_AT)) {
            record_seq(d, ev->seq);
        }
    } else {
        return BH_REJECT_TYPE;
    }
    return BH_OK;
}

static uint8_t on_command(bh_device_t *d, const bh_event_t *ev) {
    const char *c = ev->cmd ? ev->cmd : "";
    if (strcmp(c, "START") == 0 && d->state == BH_IDLE) {
        enter(d, BH_ACTIVE);
    } else if (strcmp(c, "START") == 0 && d->state == BH_HANDSHAKE && has_bug(d, BH_BUG_BAD_TRANSITION)) {
        enter(d, BH_ACTIVE);
    } else if (strcmp(c, "STOP") == 0 && d->state == BH_ACTIVE) {
        enter(d, BH_IDLE);
    } else if (strcmp(c, "RESET") == 0 && d->state == BH_FAULT_RECOVERY) {
        enter(d, BH_IDLE);
    } else {
        return BH_REJECT_CMD;
    }
    return BH_OK;
}

void bh_init(bh_device_t *d, const bh_config_t *cfg, uint32_t bugs) {
    memset(d, 0, sizeof(*d));
    d->cfg = *cfg;
    d->bugs = bugs;
    d->state = BH_DISCONNECTED;
}

void bh_step(bh_device_t *d, const bh_event_t *ev, bh_result_t *out) {
    uint8_t reason = BH_OK;
    out->prev = d->state;
    switch (ev->kind) {
    case BH_LINK_UP:
        if (d->state == BH_DISCONNECTED) {
            enter(d, BH_HANDSHAKE);
        } else {
            reason = BH_REJECT_STATE;
        }
        break;
    case BH_LINK_DOWN:
        enter(d, BH_DISCONNECTED);
        break;
    case BH_TICK:
        on_tick(d, ev->dt_ms);
        break;
    case BH_FRAME:
        reason = on_frame(d, ev);
        break;
    case BH_COMMAND:
        reason = on_command(d, ev);
        break;
    default:
        reason = BH_REJECT_TYPE;
        break;
    }
    out->reason = reason;
    out->accepted = (uint8_t)(reason == BH_OK);
    out->next = d->state;
}
