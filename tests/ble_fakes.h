/*
 * Copyright (c) 2026 Rafael Romão
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define DT_HAS_COMPAT_STATUS_OKAY(compat) 1
#define CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS 1000
#define CONFIG_BT_MAX_CONN 2
#define ZMK_BLE_PROFILE_COUNT 2
#define BT_CONN_ROLE_PERIPHERAL 1
#define K_MSEC(ms) (ms)
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define CONTAINER_OF(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define LOG_MODULE_DECLARE(...)
#define LOG_DBG(...)
#define LOG_ERR(...)
#define SYS_INIT(function, level, priority) int init_observer(void) { return function(); }

struct bt_conn {
    uint8_t index;
    uint8_t role;
    int profile;
};

struct bt_conn_info {
    uint8_t role;
};

struct bt_gatt_attr {
    const int *uuid;
};

struct bt_conn_cb {
    void (*connected)(struct bt_conn *conn, uint8_t err);
    void (*disconnected)(struct bt_conn *conn, uint8_t reason);
};

enum bt_security_err { BT_SECURITY_ERR_SUCCESS, BT_SECURITY_ERR_AUTH_FAIL };

struct bt_conn_auth_info_cb {
    void (*pairing_complete)(struct bt_conn *conn, bool bonded);
    void (*pairing_failed)(struct bt_conn *conn, enum bt_security_err reason);
};

struct bt_gatt_cb {
    void (*att_mtu_updated)(struct bt_conn *conn, uint16_t tx, uint16_t rx);
};

struct bt_gatt_authorization_cb {
    bool (*read_authorize)(struct bt_conn *conn, const struct bt_gatt_attr *attr);
};

struct k_work {
    void (*handler)(struct k_work *work);
};

struct k_work_delayable {
    struct k_work work;
    int64_t due;
};

struct k_spinlock {
    int unused;
};
typedef int k_spinlock_key_t;

extern const int report_map, hids_info, pnp_id, appearance;
#define BT_UUID_HIDS_REPORT_MAP (&report_map)
#define BT_UUID_HIDS_INFO (&hids_info)
#define BT_UUID_DIS_PNP_ID (&pnp_id)
#define BT_UUID_GAP_APPEARANCE (&appearance)

static inline int bt_uuid_cmp(const int *a, const int *b) { return *a - *b; }
static inline uint8_t bt_conn_index(struct bt_conn *conn) { return conn->index; }
static inline const struct bt_conn *bt_conn_get_dst(struct bt_conn *conn) { return conn; }
static inline int zmk_ble_profile_index(const struct bt_conn *peer) { return peer->profile; }
static inline int bt_conn_get_info(struct bt_conn *conn, struct bt_conn_info *info) {
    info->role = conn->role;
    return 0;
}

static inline k_spinlock_key_t k_spin_lock(struct k_spinlock *lock) { return 0; }
static inline void k_spin_unlock(struct k_spinlock *lock, k_spinlock_key_t key) {}
static inline struct k_work_delayable *k_work_delayable_from_work(struct k_work *work) {
    return CONTAINER_OF(work, struct k_work_delayable, work);
}

int init_observer(void);
void bt_conn_cb_register(struct bt_conn_cb *callbacks);
int bt_conn_auth_info_cb_register(struct bt_conn_auth_info_cb *callbacks);
void bt_gatt_cb_register(struct bt_gatt_cb *callbacks);
int bt_gatt_authorization_cb_register(const struct bt_gatt_authorization_cb *callbacks);
void k_work_init_delayable(struct k_work_delayable *work, void (*handler)(struct k_work *));
int k_work_reschedule(struct k_work_delayable *work, int delay);
int k_work_cancel_delayable(struct k_work_delayable *work);
int64_t k_uptime_get(void);
