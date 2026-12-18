/*
 * Copyright (c) 2026 Rafael Romão
 * SPDX-License-Identifier: MIT
 *
 * Just enough of Zephyr's GATT, ZMK's profile lookup and the logging macros to
 * compile src/os_detection_signal.c on a host and call its write handler.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define DT_HAS_COMPAT_STATUS_OKAY(compat) 1
#define LOG_MODULE_DECLARE(...)
#define LOG_DBG(...)
#define LOG_INF(...)
#define LOG_WRN(...)
#define LOG_ERR(...)

#define BT_ATT_ERR_INVALID_OFFSET 0x07
#define BT_ATT_ERR_UNLIKELY 0x0e
#define BT_ATT_ERR_INVALID_ATTRIBUTE_LEN 0x0d
#define BT_ATT_ERR_VALUE_NOT_ALLOWED 0x13
#define BT_GATT_ERR(err) (-(err))

#define BT_GATT_CHRC_WRITE 0x08
#define BT_GATT_CHRC_WRITE_WITHOUT_RESP 0x04
#define BT_GATT_CHRC_READ 0x02
#define BT_GATT_PERM_READ 0x01
#define BT_GATT_PERM_WRITE 0x02
#define BT_GATT_PERM_READ_ENCRYPT 0x04
#define BT_GATT_PERM_WRITE_ENCRYPT 0x08

typedef struct {
    uint8_t type;
    uint8_t val[6];
} bt_addr_le_t;

struct bt_conn {
    bt_addr_le_t dst;
};

struct bt_uuid {
    uint8_t type;
};
struct bt_uuid_128 {
    struct bt_uuid uuid;
    uint8_t val[16];
};

#define BT_UUID_128_ENCODE(...) __VA_ARGS__
#define BT_UUID_INIT_128(...) {.uuid = {.type = 2}}

struct bt_gatt_attr;
typedef ssize_t (*bt_gatt_attr_write_func_t)(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                                             const void *buf, uint16_t len, uint16_t offset,
                                             uint8_t flags);
typedef ssize_t (*bt_gatt_attr_read_func_t)(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                                            void *buf, uint16_t len, uint16_t offset);

struct bt_gatt_attr {
    const struct bt_uuid *uuid;
    bt_gatt_attr_read_func_t read;
    bt_gatt_attr_write_func_t write;
    uint8_t props;
    uint8_t perm;
};

/* One attribute per macro, with the service first and the value second, so a
 * test can find the value at index 1. The real macros expand a characteristic
 * into a declaration plus a value; only the value carries a handler. */
#define BT_GATT_PRIMARY_SERVICE(id) {.uuid = (const struct bt_uuid *)(id)}
#define BT_GATT_CHARACTERISTIC(id, props_, perm_, read_, write_, user)                             \
    {.uuid = (const struct bt_uuid *)(id), .read = (read_), .write = (write_), .props = (props_),  \
     .perm = (perm_)}
#define BT_GATT_SERVICE_DEFINE(name, ...) const struct bt_gatt_attr name[] = {__VA_ARGS__}

static inline const bt_addr_le_t *bt_conn_get_dst(const struct bt_conn *conn) { return &conn->dst; }

/* Set by the test: which profile the peer is assigned to, or -1. */
extern int fake_profile;
static inline int zmk_ble_profile_index(const bt_addr_le_t *addr) { return fake_profile; }
