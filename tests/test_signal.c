/*
 * Copyright (c) 2026 Rafael Romão
 * SPDX-License-Identifier: MIT
 *
 * The signal characteristic's write handler: what a receiver may write, what
 * is refused, and what reaches the detector. The handler is a static function
 * of the file under test, so that file is included rather than linked.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "os_detection_internal.h"
#include "../src/os_detection_signal.c"

int fake_profile;

static int reports;
static uint8_t reported_profile;
static uint8_t reported_peer[ZMK_OS_SIGNAL_PEER_LEN];
static enum zmk_os reported_os;

void zmk_os_detection_report_signal(uint8_t profile_index, const uint8_t *peer, enum zmk_os os) {
    reports++;
    reported_profile = profile_index;
    memcpy(reported_peer, peer, sizeof(reported_peer));
    reported_os = os;
}

static ssize_t write_value(struct bt_conn *conn, const void *buf, uint16_t len, uint16_t offset) {
    return os_detection_signal_svc[1].write(conn, &os_detection_signal_svc[1], buf, len, offset,
                                            0);
}

int main(void) {
    const struct bt_gatt_attr *chrc = &os_detection_signal_svc[1];
    struct bt_conn dongle = {.dst = {.type = 1, .val = {10, 20, 30, 40, 50, 60}}};
    const uint8_t macos = ZMK_OS_MACOS, linux_ = ZMK_OS_LINUX, unknown = ZMK_OS_UNKNOWN;
    const uint8_t bad = 3;
    const uint8_t two[2] = {ZMK_OS_MACOS, 0};

    /* Only a receiver that has paired with this keyboard may write, and
     * nothing may read the value back. Anyone could otherwise tell the
     * keyboard what to believe, or learn what it believes. */
    assert(chrc->write != NULL && chrc->read == NULL);
    assert(chrc->perm & BT_GATT_PERM_WRITE_ENCRYPT);
    assert(!(chrc->perm & (BT_GATT_PERM_READ | BT_GATT_PERM_READ_ENCRYPT)));
    assert(chrc->props & BT_GATT_CHRC_WRITE);
    puts("signal characteristic is write-only and needs an encrypted link");

    fake_profile = 1;
    assert(write_value(&dongle, &macos, 0, 1) == BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET));
    assert(write_value(&dongle, &macos, 0, 0) == BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN));
    assert(write_value(&dongle, two, 2, 0) == BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN));
    assert(write_value(&dongle, &bad, 1, 0) == BT_GATT_ERR(BT_ATT_ERR_VALUE_NOT_ALLOWED));
    assert(reports == 0);
    puts("wrong offset, length or value is refused and reaches nothing");

    /* The receiver writes as soon as it has discovered the service, which can
     * be before ZMK has assigned its address to a profile. ZMK's own HID LED
     * write refuses the same way, and a receiver that sees an error retries. */
    fake_profile = -1;
    assert(write_value(&dongle, &macos, 1, 0) == BT_GATT_ERR(BT_ATT_ERR_UNLIKELY));
    assert(reports == 0);
    puts("a write before the peer has a profile is refused");

    fake_profile = 1;
    assert(write_value(&dongle, &macos, 1, 0) == 1);
    assert(reports == 1 && reported_profile == 1 && reported_os == ZMK_OS_MACOS);
    assert(memcmp(reported_peer, &dongle.dst, sizeof(reported_peer)) == 0);
    assert(write_value(&dongle, &linux_, 1, 0) == 1);
    assert(reports == 2 && reported_os == ZMK_OS_LINUX);
    assert(write_value(&dongle, &unknown, 1, 0) == 1);
    assert(reports == 3 && reported_os == ZMK_OS_UNKNOWN);
    puts("a valid write reaches the detector on the peer's profile, with the peer");

    puts("signal tests passed");
    return 0;
}
