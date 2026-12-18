/*
 * Copyright (c) 2026 Rafael Romão
 *
 * SPDX-License-Identifier: MIT
 */

#define DT_DRV_COMPAT zmk_os_detection

#include <zephyr/devicetree.h>

#if DT_HAS_COMPAT_STATUS_OKAY(DT_DRV_COMPAT)

#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/logging/log.h>

#include <zmk/ble.h>

#include "os_detection_internal.h"

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_LOG_LEVEL);

/*
 * A one-byte characteristic a receiver between the keyboard and the computer
 * writes to say which OS the computer runs -- see "signal" in
 * os_detection_internal.h for the wire format and for what the detector does
 * with it. A computer connected directly never writes it, so on those links
 * this is inert and the fingerprint decides, as it always did.
 *
 * The UUIDs are this module's own and are part of the protocol: a receiver
 * discovers the service by its UUID.
 */
#define SIGNAL_SERVICE_UUID BT_UUID_128_ENCODE(0xa559f391, 0xf76f, 0x470c, 0xa6de, 0x210f097cec9e)
#define SIGNAL_CHARACTERISTIC_UUID                                                                 \
    BT_UUID_128_ENCODE(0x7a6c1df8, 0x25a8, 0x484a, 0xb459, 0x8fde245f5868)

static struct bt_uuid_128 service_uuid = BT_UUID_INIT_128(SIGNAL_SERVICE_UUID);
static struct bt_uuid_128 characteristic_uuid = BT_UUID_INIT_128(SIGNAL_CHARACTERISTIC_UUID);

_Static_assert(sizeof(bt_addr_le_t) == ZMK_OS_SIGNAL_PEER_LEN,
               "the signal slot compares peers as raw bytes of this length");

static ssize_t write_signal(struct bt_conn *conn, const struct bt_gatt_attr *attr, const void *buf,
                            uint16_t len, uint16_t offset, uint8_t flags) {
    if (offset != 0) {
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    }
    if (len != 1) {
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    }

    enum zmk_os os;
    if (!zmk_os_signal_decode(*(const uint8_t *)buf, &os)) {
        return BT_GATT_ERR(BT_ATT_ERR_VALUE_NOT_ALLOWED);
    }

    /* The receiver writes as soon as it has discovered this service, which can
     * be before ZMK has put its address in a profile. ZMK's own HID LED write
     * refuses the same way (hog.c), and a receiver that sees the error writes
     * again. */
    const bt_addr_le_t *peer = bt_conn_get_dst(conn);
    int profile = zmk_ble_profile_index(peer);
    if (profile < 0) {
        return BT_GATT_ERR(BT_ATT_ERR_UNLIKELY);
    }

    LOG_DBG("os detection: signal profile=%d -> os=%d", profile, os);
    zmk_os_detection_report_signal(profile, (const uint8_t *)peer, os);
    return len;
}

/*
 * Write-only, and only over an encrypted link: a stranger in radio range must
 * not be able to tell the keyboard what to believe, and nothing needs to read
 * the value back.
 */
BT_GATT_SERVICE_DEFINE(os_detection_signal_svc, BT_GATT_PRIMARY_SERVICE(&service_uuid),
                       BT_GATT_CHARACTERISTIC(&characteristic_uuid.uuid,
                                              BT_GATT_CHRC_WRITE | BT_GATT_CHRC_WRITE_WITHOUT_RESP,
                                              BT_GATT_PERM_WRITE_ENCRYPT, NULL, write_signal,
                                              NULL));

#endif /* DT_HAS_COMPAT_STATUS_OKAY(DT_DRV_COMPAT) */
