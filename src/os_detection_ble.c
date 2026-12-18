/*
 * Copyright (c) 2026 Rafael Romão
 *
 * SPDX-License-Identifier: MIT
 *
 * The BLE fingerprints below follow the signatures published by
 * cormoran/zmk-feature-os-detection (MIT), narrowed to the two operating
 * systems this module names. See the README for the full attribution.
 */

#define DT_DRV_COMPAT zmk_os_detection

#include <zephyr/devicetree.h>

#if DT_HAS_COMPAT_STATUS_OKAY(DT_DRV_COMPAT)

#include <string.h>

#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include <zmk/ble.h>

#include "os_detection_internal.h"

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_LOG_LEVEL);

/*
 * Observe reads at ATT authorization, after Zephyr checks permissions.
 * GAP Appearance and bt_gatt_attr_read() live in the same translation unit,
 * so a linker wrapper around bt_gatt_attr_read() misses Appearance reads.
 */

struct connection_state {
    struct bt_conn *conn;
    struct zmk_os_ble_stats stats;
    struct k_work_delayable settle;
    int64_t last_read;
    bool pending;
    bool settled;
};

static struct connection_state connections[CONFIG_BT_MAX_CONN];
static struct k_spinlock lock;

static void settle_work_handler(struct k_work *work) {
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);
    struct connection_state *state = CONTAINER_OF(dwork, struct connection_state, settle);
    k_spinlock_key_t key = k_spin_lock(&lock);

    if (!state->pending) {
        k_spin_unlock(&lock, key);
        return;
    }

    /* A new read can race with a settle handler that has already started. */
    int64_t remaining = state->last_read + CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS - k_uptime_get();
    if (remaining > 0) {
        k_work_reschedule(&state->settle, K_MSEC(remaining));
        k_spin_unlock(&lock, key);
        return;
    }

    int profile = zmk_ble_profile_index(bt_conn_get_dst(state->conn));
    if (profile < 0 || profile >= ZMK_BLE_PROFILE_COUNT) {
        /* Keep early discovery reads until ZMK assigns this peer a profile. */
        k_spin_unlock(&lock, key);
        return;
    }

    state->pending = false;
    state->settled = true;
    const struct zmk_os_ble_stats stats = state->stats;
    enum zmk_os detected = zmk_os_classify_ble(&stats);
    zmk_os_detection_report_ble(profile, detected);
    k_spin_unlock(&lock, key);

    LOG_DBG("os detection: ble profile=%d report_map=%u hids_info=%u pnp=%u appearance=%u "
            "mtu=%u -> os=%d",
            profile, stats.report_map, stats.hids_info, stats.pnp_id, stats.appearance,
            stats.att_mtu, detected);
}

static void observe(struct bt_conn *conn, const struct bt_gatt_attr *attr) {
    struct connection_state *state = &connections[bt_conn_index(conn)];
    k_spinlock_key_t key = k_spin_lock(&lock);
    if (state->conn != conn || state->settled) {
        k_spin_unlock(&lock, key);
        return;
    }

    if (bt_uuid_cmp(attr->uuid, BT_UUID_HIDS_REPORT_MAP) == 0) {
        state->stats.report_map++;
    } else if (bt_uuid_cmp(attr->uuid, BT_UUID_HIDS_INFO) == 0) {
        state->stats.hids_info++;
    } else if (bt_uuid_cmp(attr->uuid, BT_UUID_DIS_PNP_ID) == 0) {
        state->stats.pnp_id++;
    } else if (bt_uuid_cmp(attr->uuid, BT_UUID_GAP_APPEARANCE) == 0) {
        state->stats.appearance++;
    } else {
        k_spin_unlock(&lock, key);
        return;
    }

    state->pending = true;
    state->last_read = k_uptime_get();
    k_work_reschedule(&state->settle, K_MSEC(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS));
    k_spin_unlock(&lock, key);
}

static bool observe_read(struct bt_conn *conn, const struct bt_gatt_attr *attr) {
    observe(conn, attr);
    return true;
}

static const struct bt_gatt_authorization_cb authorization = {
    .read_authorize = observe_read,
};

static void on_connected(struct bt_conn *conn, uint8_t err) {
    struct bt_conn_info info;
    if (err || bt_conn_get_info(conn, &info) || info.role != BT_CONN_ROLE_PERIPHERAL) {
        return;
    }
    struct connection_state *state = &connections[bt_conn_index(conn)];
    k_spinlock_key_t key = k_spin_lock(&lock);
    state->conn = conn;
    state->settled = false;
    k_spin_unlock(&lock, key);
}

static void clear_discovery(struct bt_conn *conn, bool disconnected) {
    struct connection_state *state = &connections[bt_conn_index(conn)];
    k_spinlock_key_t key = k_spin_lock(&lock);
    if (state->conn == conn) {
        k_work_cancel_delayable(&state->settle);
        memset(&state->stats, 0, sizeof(state->stats));
        state->pending = false;
        if (disconnected) {
            state->conn = NULL;
        }
    }
    k_spin_unlock(&lock, key);
}

static void on_disconnected(struct bt_conn *conn, uint8_t reason) {
    clear_discovery(conn, true);
}

static void on_pairing_complete(struct bt_conn *conn, bool bonded) {
    if (!bonded) {
        clear_discovery(conn, false);
        return;
    }
    struct connection_state *state = &connections[bt_conn_index(conn)];
    k_spinlock_key_t key = k_spin_lock(&lock);
    if (state->conn == conn && state->pending) {
        /* Let ZMK's pairing callback publish the profile before resolving it. */
        k_work_reschedule(&state->settle, K_MSEC(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS));
    }
    k_spin_unlock(&lock, key);
}

static void on_pairing_failed(struct bt_conn *conn, enum bt_security_err reason) {
    clear_discovery(conn, false);
}

static struct bt_conn_cb conn_cb = {
    .connected = on_connected,
    .disconnected = on_disconnected,
};

static struct bt_conn_auth_info_cb auth_cb = {
    .pairing_complete = on_pairing_complete,
    .pairing_failed = on_pairing_failed,
};

/* Recorded for the log line only -- a possible future signal, since Apple and
 * BlueZ hosts negotiate different maximums, but not one this module acts on. */
static void on_mtu_updated(struct bt_conn *conn, uint16_t tx, uint16_t rx) {
    struct connection_state *state = &connections[bt_conn_index(conn)];
    k_spinlock_key_t key = k_spin_lock(&lock);
    if (state->conn == conn) {
        state->stats.att_mtu = rx;
    }
    k_spin_unlock(&lock, key);
}

static struct bt_gatt_cb gatt_cb = {
    .att_mtu_updated = on_mtu_updated,
};

static int os_detection_ble_init(void) {
    for (size_t i = 0; i < ARRAY_SIZE(connections); i++) {
        k_work_init_delayable(&connections[i].settle, settle_work_handler);
    }
    bt_conn_cb_register(&conn_cb);
    bt_conn_auth_info_cb_register(&auth_cb);
    bt_gatt_cb_register(&gatt_cb);
    int err = bt_gatt_authorization_cb_register(&authorization);
    if (err) {
        LOG_ERR("OS detection could not register its GATT read observer (%d)", err);
    }
    return err;
}

SYS_INIT(os_detection_ble_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);

#endif /* DT_HAS_COMPAT_STATUS_OKAY(DT_DRV_COMPAT) */
