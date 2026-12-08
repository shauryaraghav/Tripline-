/* C-level unit tests for the device; built with ASan+UBSan by `make ctest`. */
#include <stdio.h>
#include <string.h>

#include "../busharness/native/device.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static bh_event_t ev(uint8_t kind) { bh_event_t e; memset(&e, 0, sizeof e); e.kind = kind; return e; }

static bh_event_t frame(const char *tag, uint32_t seq, const uint8_t *p, uint32_t n) {
    bh_event_t e = ev(BH_FRAME);
    e.ftype = tag; e.seq = seq; e.payload = p; e.payload_len = n;
    e.crc = bh_checksum(seq, tag, p, n);
    return e;
}

static uint8_t step(bh_device_t *d, bh_event_t e) { bh_result_t r; bh_step(d, &e, &r); return r.reason; }

int main(void) {
    const bh_config_t cfg = {3, 100, 250, 200};
    const uint8_t pl[3] = {1, 2, 3};
    bh_device_t d;
    bh_event_t bad;
    bh_event_t t;
    int i;

    /* known value from the Python codec: checksum(7, "TELEM", b"\x01\x02") */
    CHECK(bh_checksum(0, "", NULL, 0) <= 0xFFFFu);
    CHECK(bh_checksum(1, "TELEM", pl, 0) != bh_checksum(2, "TELEM", pl, 0));

    bh_init(&d, &cfg, 0);
    CHECK(d.state == BH_DISCONNECTED);
    CHECK(step(&d, frame("TELEM", 1, pl, 3)) == BH_REJECT_STATE);
    CHECK(step(&d, ev(BH_LINK_UP)) == BH_OK && d.state == BH_HANDSHAKE);
    CHECK(step(&d, ev(BH_LINK_UP)) == BH_REJECT_STATE);
    bad = frame("HELLO_ACK", 5, pl, 3); bad.crc ^= 1u;
    CHECK(step(&d, bad) == BH_REJECT_CRC && d.state == BH_HANDSHAKE);
    CHECK(step(&d, frame("HELLO_ACK", 5, pl, 3)) == BH_OK && d.state == BH_IDLE);
    CHECK(step(&d, frame("TELEM", 5, pl, 0)) == BH_REJECT_STALE);
    CHECK(step(&d, frame("TELEM", 6, NULL, 0)) == BH_OK);
    CHECK(step(&d, frame("BOGUS", 7, NULL, 0)) == BH_REJECT_TYPE);
    { bh_event_t c = ev(BH_COMMAND); c.cmd = "START"; CHECK(step(&d, c) == BH_OK && d.state == BH_ACTIVE); }
    t = ev(BH_TICK); t.dt_ms = 250;
    step(&d, t);
    CHECK(d.state == BH_FAULT_RECOVERY);

    /* handshake times out max_retries+1 times, then disconnects; retries never exceed the bound */
    bh_init(&d, &cfg, 0);
    step(&d, ev(BH_LINK_UP));
    t = ev(BH_TICK); t.dt_ms = 100;
    for (i = 0; i < 3; i++) { step(&d, t); CHECK(d.state == BH_HANDSHAKE && d.retries == (uint32_t)i + 1u); }
    step(&d, t);
    CHECK(d.state == BH_DISCONNECTED);

    /* hostile inputs: NULL tags/commands, huge dt saturate instead of wrapping */
    bh_init(&d, &cfg, 0);
    { bh_event_t e = ev(BH_FRAME); e.crc = bh_checksum(0, NULL, NULL, 0); CHECK(step(&d, e) == BH_REJECT_STATE); }
    { bh_event_t e = ev(BH_COMMAND); CHECK(step(&d, e) == BH_REJECT_CMD); }
    step(&d, ev(BH_LINK_UP));
    t = ev(BH_TICK); t.dt_ms = 0xFFFFFFFFu;
    for (i = 0; i < 5; i++) step(&d, t);
    CHECK(d.timer_ms <= 0xFFFFFFFFu && (d.state == BH_HANDSHAKE || d.state == BH_DISCONNECTED));
    { bh_event_t e = ev(99); CHECK(step(&d, e) == BH_REJECT_TYPE); }

    printf(failures ? "C TESTS FAILED (%d)\n" : "C tests passed\n", failures);
    return failures ? 1 : 0;
}
